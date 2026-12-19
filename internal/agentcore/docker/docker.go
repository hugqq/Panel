package docker

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"panel/internal/provider"
	"panel/internal/server/tasks"
	"panel/internal/store"
	"panel/internal/vault"
)

type PortSpec struct {
	HostIP        string `json:"host_ip"`
	HostPort      int    `json:"host_port"`
	ContainerPort int    `json:"container_port"`
	Protocol      string `json:"protocol"`
}

type NetworkSpec struct {
	Network    string `json:"network"`
	MacAddress string `json:"mac_address"`
	IPv4       string `json:"ipv4"`
	IPv6       string `json:"ipv6"`
}

type MountSpec struct {
	Type     string `json:"type"`
	Source   string `json:"source"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"read_only"`
}

type ExtraHostSpec struct {
	Hostname string `json:"hostname"`
	IP       string `json:"ip"`
}

type ResourcesSpec struct {
	NanoCPUs     int64 `json:"nano_cpus"`
	CPUShares    int64 `json:"cpu_shares"`
	MemoryBytes  int64 `json:"memory_bytes"`
	ShmSizeBytes int64 `json:"shm_size_bytes"`
}

type RestartPolicySpec struct {
	Name              string `json:"name"`
	MaximumRetryCount int    `json:"maximum_retry_count"`
}

type ContainerCreateSpec struct {
	Name            string            `json:"name"`
	Image           string            `json:"image"`
	ForcePull       bool              `json:"force_pull"`
	AutoRemove      bool              `json:"auto_remove"`
	PublishAllPorts bool              `json:"publish_all_ports"`
	Ports           []PortSpec        `json:"ports"`
	Networks        []NetworkSpec     `json:"networks"`
	Mounts          []MountSpec       `json:"mounts"`
	ExtraHosts      []ExtraHostSpec   `json:"extra_hosts"`
	Entrypoint      []string          `json:"entrypoint"`
	Command         []string          `json:"command"`
	WorkingDir      string            `json:"working_dir"`
	User            string            `json:"user"`
	OpenStdin       bool              `json:"open_stdin"`
	TTY             bool              `json:"tty"`
	Privileged      bool              `json:"privileged"`
	Resources       ResourcesSpec     `json:"resources"`
	Env             []string          `json:"env"`
	Labels          map[string]string `json:"labels"`
	RestartPolicy   RestartPolicySpec `json:"restart_policy"`
	CapAdd          []string          `json:"cap_add"`
	Devices         []string          `json:"devices"`
	GPUs            string            `json:"gpus"`
	PurgeMounts     []string          `json:"purge_mounts,omitempty"`
}

type ContainerSummary struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Image  string `json:"image"`
	State  string `json:"state"`
	Status string `json:"status"`
	Ports  string `json:"ports"`
}

type InspectInfo struct {
	ID         string              `json:"id"`
	Name       string              `json:"name"`
	Running    bool                `json:"running"`
	AutoRemove bool                `json:"auto_remove"`
	Spec       ContainerCreateSpec `json:"spec"`
}

var (
	ErrContainerNotFound = errors.New("container not found")
	reContainerRef       = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	reVolumeName         = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
)

func validateSafeDockerPurgeDir(p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", errors.New("path is required")
	}
	if strings.ContainsAny(p, " \t\r\n;|&$`<>\"'\\") {
		return "", fmt.Errorf("path contains unsafe characters: %s", p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return "", fmt.Errorf("path traversal is not allowed: %s", p)
		}
	}
	cleaned := path.Clean(p)
	if !strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("path must be absolute: %s", p)
	}
	switch cleaned {
	case "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64", "/opt", "/proc", "/root", "/run", "/sbin", "/sys", "/tmp", "/usr", "/var", "/var/lib", "/var/run", "/opt/panel", "/var/lib/panel", "/media", "/mnt", "/srv", "/data":
		return "", fmt.Errorf("refusing system or broad root directory for purge: %s", cleaned)
	}
	return cleaned, nil
}

func removeDockerDirEntries(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to purge symlink: %s", dir)
	}
	if !fi.IsDir() {
		return fmt.Errorf("refusing to purge non-directory: %s", dir)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := os.RemoveAll(filepath.Join(dir, entry.Name())); err != nil {
			return fmt.Errorf("remove %s: %w", filepath.Join(dir, entry.Name()), err)
		}
	}
	return nil
}

func purgeDockerDirContents(rawDir string) error {
	cleanDir, err := validateSafeDockerPurgeDir(rawDir)
	if err != nil {
		return err
	}
	return removeDockerDirEntries(cleanDir)
}

func validatePurgeMounts(spec ContainerCreateSpec) (bindDirs []string, volumes []string, err error) {
	if len(spec.PurgeMounts) == 0 {
		return nil, nil, nil
	}
	seen := make(map[string]bool, len(spec.PurgeMounts))
	for _, raw := range spec.PurgeMounts {
		src := strings.TrimSpace(raw)
		if src == "" || seen[src] {
			continue
		}
		seen[src] = true
		var matched *MountSpec
		for i := range spec.Mounts {
			ms := &spec.Mounts[i]
			mSrc := strings.TrimSpace(ms.Source)
			if mSrc == src || (strings.HasPrefix(src, "/") && strings.HasPrefix(mSrc, "/") && path.Clean(mSrc) == path.Clean(src)) {
				matched = ms
				break
			}
		}
		if matched == nil {
			return nil, nil, fmt.Errorf("purge mount %q does not match any configured mount", src)
		}
		if matched.ReadOnly {
			return nil, nil, fmt.Errorf("refusing to purge read-only mount %q", src)
		}
		if strings.HasPrefix(src, "/") || strings.EqualFold(matched.Type, "bind") {
			cleanDir, cerr := validateSafeDockerPurgeDir(src)
			if cerr != nil {
				return nil, nil, fmt.Errorf("purge mount %q: %w", src, cerr)
			}
			bindDirs = append(bindDirs, cleanDir)
		} else if reVolumeName.MatchString(src) {
			volumes = append(volumes, src)
		} else {
			return nil, nil, fmt.Errorf("invalid purge mount/volume name %q", src)
		}
	}
	return bindDirs, volumes, nil
}

func ValidateContainerRef(id string) (string, error) {
	s := strings.TrimSpace(id)
	if !reContainerRef.MatchString(s) {
		return "", fmt.Errorf("invalid container identifier: %q", id)
	}
	return s, nil
}

type ImageSummary struct {
	ID      string   `json:"id"`
	Tags    []string `json:"tags"`
	Size    int64    `json:"size"`
	Created int64    `json:"created"`
}

type Manager struct {
	prov provider.OSProvider
	st   *store.Store
}

func NewManager(prov provider.OSProvider, st *store.Store) *Manager {
	return &Manager{prov: prov, st: st}
}

func (m *Manager) Available() bool {
	return m.prov.DockerAvailable()
}

func (m *Manager) apiReq(method, path string, body any) ([]byte, int, error) {
	if runtime.GOOS == "windows" {
		return nil, 0, errors.New("use cli on windows")
	}
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, "http://docker"+path, r)
	if err != nil {
		return nil, 0, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := m.prov.DockerHTTPClient().Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return out, resp.StatusCode, nil
}

func (m *Manager) ListContainers() ([]ContainerSummary, error) {
	if !m.Available() {
		return []ContainerSummary{}, nil
	}
	if runtime.GOOS == "windows" {
		out, err := exec.Command("docker", "ps", "-a", "--format", "{{.ID}}|{{.Names}}|{{.Image}}|{{.State}}|{{.Status}}|{{.Ports}}").Output()
		if err != nil {
			return []ContainerSummary{}, nil
		}
		var list []ContainerSummary
		for _, ln := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			p := strings.SplitN(ln, "|", 6)
			if len(p) == 6 {
				list = append(list, ContainerSummary{ID: p[0], Name: p[1], Image: p[2], State: p[3], Status: p[4], Ports: p[5]})
			}
		}
		return list, nil
	}
	b, code, err := m.apiReq("GET", "/containers/json?all=true", nil)
	if err != nil || code >= 400 {
		return nil, fmt.Errorf("docker list containers failed (%d): %v", code, err)
	}
	var raw []struct {
		ID     string   `json:"Id"`
		Names  []string `json:"Names"`
		Image  string   `json:"Image"`
		State  string   `json:"State"`
		Status string   `json:"Status"`
		Ports  []struct {
			IP          string `json:"IP"`
			PrivatePort int    `json:"PrivatePort"`
			PublicPort  int    `json:"PublicPort"`
			Type        string `json:"Type"`
		} `json:"Ports"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	out := make([]ContainerSummary, 0, len(raw))
	for _, c := range raw {
		nm := ""
		if len(c.Names) > 0 {
			nm = strings.TrimPrefix(c.Names[0], "/")
		}
		var ps []string
		for _, pt := range c.Ports {
			if pt.PublicPort > 0 {
				ps = append(ps, fmt.Sprintf("%d:%d/%s", pt.PublicPort, pt.PrivatePort, pt.Type))
			} else {
				ps = append(ps, fmt.Sprintf("%d/%s", pt.PrivatePort, pt.Type))
			}
		}
		id := c.ID
		if len(id) > 12 {
			id = id[:12]
		}
		out = append(out, ContainerSummary{
			ID:     id,
			Name:   nm,
			Image:  c.Image,
			State:  c.State,
			Status: c.Status,
			Ports:  strings.Join(ps, ", "),
		})
	}
	return out, nil
}

func (m *Manager) ContainerAction(id, action string) error {
	cleanID, err := ValidateContainerRef(id)
	if err != nil {
		return err
	}
	id = cleanID
	switch action {
	case "start", "stop", "restart", "pause", "unpause":
	default:
		return errors.New("unsupported action")
	}
	if runtime.GOOS == "windows" {
		return exec.Command("docker", action, id).Run()
	}
	b, code, err := m.apiReq("POST", "/containers/"+id+"/"+action, nil)
	if err != nil {
		return err
	}
	if code >= 400 && code != 304 {
		return fmt.Errorf("docker %s failed: %s", action, string(b))
	}
	return nil
}

func (m *Manager) RemoveContainer(id string, force, removeVolumes bool) error {
	cleanID, err := ValidateContainerRef(id)
	if err != nil {
		return err
	}
	id = cleanID
	if runtime.GOOS == "windows" {
		args := []string{"rm"}
		if force {
			args = append(args, "-f")
		}
		if removeVolumes {
			args = append(args, "-v")
		}
		args = append(args, id)
		return exec.Command("docker", args...).Run()
	}
	q := fmt.Sprintf("/containers/%s?force=%t&v=%t", id, force, removeVolumes)
	b, code, err := m.apiReq("DELETE", q, nil)
	if err != nil {
		return err
	}
	if code >= 400 {
		return fmt.Errorf("docker rm failed: %s", string(b))
	}
	return nil
}

func (m *Manager) ContainerLogs(id string, tail int) (string, error) {
	cleanID, err := ValidateContainerRef(id)
	if err != nil {
		return "", err
	}
	if tail <= 0 {
		tail = 200
	}
	out, err := exec.Command("docker", "logs", "--tail", strconv.Itoa(tail), cleanID).CombinedOutput()
	return string(out), err
}

type rawInspectJSON struct {
	ID    string `json:"Id"`
	Name  string `json:"Name"`
	State struct {
		Running bool `json:"Running"`
	} `json:"State"`
	Config struct {
		Image      string            `json:"Image"`
		Env        []string          `json:"Env"`
		Cmd        []string          `json:"Cmd"`
		Entrypoint []string          `json:"Entrypoint"`
		WorkingDir string            `json:"WorkingDir"`
		User       string            `json:"User"`
		OpenStdin  bool              `json:"OpenStdin"`
		Tty        bool              `json:"Tty"`
		Labels     map[string]string `json:"Labels"`
		MacAddress string            `json:"MacAddress"`
	} `json:"Config"`
	HostConfig struct {
		AutoRemove      bool   `json:"AutoRemove"`
		PublishAllPorts bool   `json:"PublishAllPorts"`
		Privileged      bool   `json:"Privileged"`
		NetworkMode     string `json:"NetworkMode"`
		ExtraHosts      []string `json:"ExtraHosts"`
		NanoCpus        int64  `json:"NanoCpus"`
		CpuShares       int64  `json:"CpuShares"`
		Memory          int64  `json:"Memory"`
		ShmSize         int64  `json:"ShmSize"`
		RestartPolicy   struct {
			Name              string `json:"Name"`
			MaximumRetryCount int    `json:"MaximumRetryCount"`
		} `json:"RestartPolicy"`
		PortBindings map[string][]struct {
			HostIp   string `json:"HostIp"`
			HostPort string `json:"HostPort"`
		} `json:"PortBindings"`
	} `json:"HostConfig"`
	Mounts []struct {
		Type        string `json:"Type"`
		Name        string `json:"Name"`
		Source      string `json:"Source"`
		Destination string `json:"Destination"`
		RW          bool   `json:"RW"`
	} `json:"Mounts"`
	NetworkSettings struct {
		Networks map[string]struct {
			IPAMConfig *struct {
				IPv4Address string `json:"IPv4Address"`
				IPv6Address string `json:"IPv6Address"`
			} `json:"IPAMConfig"`
		} `json:"Networks"`
	} `json:"NetworkSettings"`
}

// ParseInspectJSON converts `docker inspect` (object or 1-element array) into InspectInfo.
func ParseInspectJSON(raw []byte) (InspectInfo, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return InspectInfo{}, ErrContainerNotFound
	}
	var r rawInspectJSON
	if trimmed[0] == '[' {
		var arr []rawInspectJSON
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return InspectInfo{}, fmt.Errorf("parse docker inspect array: %w", err)
		}
		if len(arr) == 0 {
			return InspectInfo{}, ErrContainerNotFound
		}
		r = arr[0]
	} else {
		if err := json.Unmarshal(trimmed, &r); err != nil {
			return InspectInfo{}, fmt.Errorf("parse docker inspect object: %w", err)
		}
	}

	name := strings.TrimPrefix(strings.TrimSpace(r.Name), "/")
	labels := make(map[string]string, len(r.Config.Labels))
	for k, v := range r.Config.Labels {
		labels[k] = v
	}

	// Parse PortBindings and collapse Linux dual-stack (0.0.0.0 + ::) into HostIP "".
	type portKey struct {
		cport int
		proto string
		hport int
	}
	grouped := make(map[portKey][]string)
	for key, bindings := range r.HostConfig.PortBindings {
		cpStr, proto, hasProto := strings.Cut(key, "/")
		cp, err := strconv.Atoi(cpStr)
		if err != nil || cp <= 0 {
			continue
		}
		if !hasProto || proto == "" {
			proto = "tcp"
		}
		for _, b := range bindings {
			hp, herr := strconv.Atoi(strings.TrimSpace(b.HostPort))
			if herr != nil || hp <= 0 {
				continue
			}
			k := portKey{cport: cp, proto: proto, hport: hp}
			grouped[k] = append(grouped[k], strings.TrimSpace(b.HostIp))
		}
	}
	var ports []PortSpec
	for k, hips := range grouped {
		hasV4Any := false
		hasV6Any := false
		for _, hip := range hips {
			if hip == "" || hip == "0.0.0.0" {
				hasV4Any = true
			} else if hip == "::" {
				hasV6Any = true
			}
		}
		if hasV4Any && hasV6Any && len(hips) == 2 {
			ports = append(ports, PortSpec{HostIP: "", HostPort: k.hport, ContainerPort: k.cport, Protocol: k.proto})
			continue
		}
		for _, hip := range hips {
			ports = append(ports, PortSpec{HostIP: hip, HostPort: k.hport, ContainerPort: k.cport, Protocol: k.proto})
		}
	}
	sort.Slice(ports, func(i, j int) bool {
		if ports[i].ContainerPort != ports[j].ContainerPort {
			return ports[i].ContainerPort < ports[j].ContainerPort
		}
		if ports[i].Protocol != ports[j].Protocol {
			return ports[i].Protocol < ports[j].Protocol
		}
		if ports[i].HostPort != ports[j].HostPort {
			return ports[i].HostPort < ports[j].HostPort
		}
		return ports[i].HostIP < ports[j].HostIP
	})

	// Parse networks: put NetworkMode first, then remaining networks sorted alphabetically.
	mode := strings.TrimSpace(r.HostConfig.NetworkMode)
	if mode == "default" {
		mode = "bridge"
	}
	buildNetSpec := func(nwName string, first bool) NetworkSpec {
		ns := NetworkSpec{Network: nwName}
		if first {
			ns.MacAddress = strings.TrimSpace(r.Config.MacAddress)
		}
		if ep, ok := r.NetworkSettings.Networks[nwName]; ok && ep.IPAMConfig != nil {
			ns.IPv4 = strings.TrimSpace(ep.IPAMConfig.IPv4Address)
			ns.IPv6 = strings.TrimSpace(ep.IPAMConfig.IPv6Address)
		}
		return ns
	}
	var networks []NetworkSpec
	seenNet := make(map[string]bool)
	if mode != "" {
		networks = append(networks, buildNetSpec(mode, true))
		seenNet[mode] = true
	}
	var extraNames []string
	for nwName := range r.NetworkSettings.Networks {
		if !seenNet[nwName] {
			extraNames = append(extraNames, nwName)
		}
	}
	sort.Strings(extraNames)
	for _, nwName := range extraNames {
		networks = append(networks, buildNetSpec(nwName, len(networks) == 0))
	}
	if len(networks) == 0 {
		networks = []NetworkSpec{{Network: "bridge"}}
	}

	// Parse mounts (volumes and bind mounts).
	var mounts []MountSpec
	for _, mt := range r.Mounts {
		if mt.Destination == "" || mt.Type == "tmpfs" {
			continue
		}
		src := mt.Source
		tp := mt.Type
		if tp == "volume" {
			if mt.Name != "" {
				src = mt.Name
			}
		} else if tp == "" {
			tp = "bind"
		}
		if src == "" {
			continue
		}
		mounts = append(mounts, MountSpec{
			Type:     tp,
			Source:   src,
			Target:   mt.Destination,
			ReadOnly: !mt.RW,
		})
	}
	sort.Slice(mounts, func(i, j int) bool {
		return mounts[i].Target < mounts[j].Target
	})

	// Parse extra hosts using Cut so IPv6 addresses remain intact.
	var extraHosts []ExtraHostSpec
	for _, eh := range r.HostConfig.ExtraHosts {
		if host, ip, ok := strings.Cut(eh, ":"); ok && host != "" && ip != "" {
			extraHosts = append(extraHosts, ExtraHostSpec{Hostname: host, IP: ip})
		}
	}

	rpName := strings.TrimSpace(r.HostConfig.RestartPolicy.Name)
	if rpName == "" {
		rpName = "no"
	}

	spec := ContainerCreateSpec{
		Name:            name,
		Image:           strings.TrimSpace(r.Config.Image),
		AutoRemove:      r.HostConfig.AutoRemove,
		PublishAllPorts: r.HostConfig.PublishAllPorts,
		Ports:           ports,
		Networks:        networks,
		Mounts:          mounts,
		ExtraHosts:      extraHosts,
		Entrypoint:      append([]string(nil), r.Config.Entrypoint...),
		Command:         append([]string(nil), r.Config.Cmd...),
		WorkingDir:      r.Config.WorkingDir,
		User:            r.Config.User,
		OpenStdin:       r.Config.OpenStdin,
		TTY:             r.Config.Tty,
		Privileged:      r.HostConfig.Privileged,
		Resources: ResourcesSpec{
			NanoCPUs:     r.HostConfig.NanoCpus,
			CPUShares:    r.HostConfig.CpuShares,
			MemoryBytes:  r.HostConfig.Memory,
			ShmSizeBytes: r.HostConfig.ShmSize,
		},
		Env:           append([]string(nil), r.Config.Env...),
		Labels:        labels,
		RestartPolicy: RestartPolicySpec{Name: rpName, MaximumRetryCount: r.HostConfig.RestartPolicy.MaximumRetryCount},
	}

	return InspectInfo{
		ID:         r.ID,
		Name:       name,
		Running:    r.State.Running,
		AutoRemove: r.HostConfig.AutoRemove,
		Spec:       spec,
	}, nil
}

func (m *Manager) InspectContainer(id string) (InspectInfo, error) {
	cleanID, err := ValidateContainerRef(id)
	if err != nil {
		return InspectInfo{}, err
	}
	if runtime.GOOS == "windows" {
		out, err := exec.Command("docker", "inspect", cleanID).CombinedOutput()
		if err != nil {
			s := string(out)
			if strings.Contains(s, "No such object") || strings.Contains(s, "No such container") {
				return InspectInfo{}, ErrContainerNotFound
			}
			return InspectInfo{}, fmt.Errorf("docker inspect failed: %s (%w)", strings.TrimSpace(s), err)
		}
		return ParseInspectJSON(out)
	}
	b, code, err := m.apiReq("GET", "/containers/"+url.PathEscape(cleanID)+"/json", nil)
	if code == http.StatusNotFound {
		return InspectInfo{}, ErrContainerNotFound
	}
	if err != nil || code >= 400 {
		return InspectInfo{}, fmt.Errorf("docker inspect failed (%d): %s %v", code, strings.TrimSpace(string(b)), err)
	}
	return ParseInspectJSON(b)
}

func buildRunArgs(spec ContainerCreateSpec) ([]string, []NetworkSpec, error) {
	return buildContainerArgs(spec, "run")
}

func buildContainerArgs(spec ContainerCreateSpec, subcmd string) ([]string, []NetworkSpec, error) {
	spec.Name = strings.TrimSpace(spec.Name)
	spec.Image = strings.TrimSpace(spec.Image)
	if spec.Image == "" {
		return nil, nil, errors.New("image is required")
	}
	if strings.HasPrefix(spec.Image, "-") {
		return nil, nil, errors.New("invalid image name")
	}
	if spec.Name != "" {
		if _, err := ValidateContainerRef(spec.Name); err != nil {
			return nil, nil, err
		}
	}

	args := []string{"run", "-d"}
	if subcmd == "create" {
		args = []string{"create"}
	}
	if spec.Name != "" {
		args = append(args, "--name", spec.Name)
	}
	if spec.AutoRemove {
		args = append(args, "--rm")
	}
	if spec.PublishAllPorts {
		args = append(args, "-P")
	} else {
		for _, p := range spec.Ports {
			if p.HostPort <= 0 || p.ContainerPort <= 0 {
				continue
			}
			proto := strings.TrimSpace(p.Protocol)
			if proto == "" {
				proto = "tcp"
			}
			hip := strings.TrimSpace(p.HostIP)
			var mapping string
			if hip == "" {
				mapping = fmt.Sprintf("%d:%d/%s", p.HostPort, p.ContainerPort, proto)
			} else {
				if strings.Contains(hip, ":") && !strings.HasPrefix(hip, "[") {
					hip = "[" + hip + "]"
				}
				mapping = fmt.Sprintf("%s:%d:%d/%s", hip, p.HostPort, p.ContainerPort, proto)
			}
			args = append(args, "-p", mapping)
		}
	}

	var extraNetworks []NetworkSpec
	primaryNetAdded := false
	for _, nw := range spec.Networks {
		nwName := strings.TrimSpace(nw.Network)
		if nwName == "" {
			continue
		}
		if !primaryNetAdded {
			primaryNetAdded = true
			args = append(args, "--network", nwName)
			if nw.IPv4 != "" {
				args = append(args, "--ip", nw.IPv4)
			}
			if nw.IPv6 != "" {
				args = append(args, "--ip6", nw.IPv6)
			}
			if nw.MacAddress != "" {
				args = append(args, "--mac-address", nw.MacAddress)
			}
		} else if nwName != "host" && nwName != "none" {
			extraNetworks = append(extraNetworks, nw)
		}
	}

	for _, mt := range spec.Mounts {
		if mt.Source == "" || mt.Target == "" {
			continue
		}
		ro := ""
		if mt.ReadOnly {
			ro = ":ro"
		}
		args = append(args, "-v", fmt.Sprintf("%s:%s%s", mt.Source, mt.Target, ro))
	}
	for _, eh := range spec.ExtraHosts {
		if eh.Hostname != "" && eh.IP != "" {
			args = append(args, "--add-host", fmt.Sprintf("%s:%s", eh.Hostname, eh.IP))
		}
	}
	if spec.WorkingDir != "" {
		args = append(args, "-w", spec.WorkingDir)
	}
	if spec.User != "" {
		args = append(args, "-u", spec.User)
	}
	if len(spec.Entrypoint) > 0 {
		args = append(args, "--entrypoint", spec.Entrypoint[0])
	}
	if spec.OpenStdin {
		args = append(args, "-i")
	}
	if spec.TTY {
		args = append(args, "-t")
	}
	if spec.Privileged {
		args = append(args, "--privileged")
	}
	if spec.Resources.NanoCPUs > 0 {
		args = append(args, "--cpus", fmt.Sprintf("%.2f", float64(spec.Resources.NanoCPUs)/1e9))
	}
	if spec.Resources.CPUShares > 0 {
		args = append(args, "--cpu-shares", strconv.FormatInt(spec.Resources.CPUShares, 10))
	}
	if spec.Resources.MemoryBytes > 0 {
		if mb := spec.Resources.MemoryBytes / (1024 * 1024); mb > 0 {
			args = append(args, "-m", fmt.Sprintf("%dm", mb))
		}
	}
	if spec.Resources.ShmSizeBytes > 0 {
		if mb := spec.Resources.ShmSizeBytes / (1024 * 1024); mb > 0 {
			args = append(args, "--shm-size", fmt.Sprintf("%dm", mb))
		}
	}
	for _, capName := range spec.CapAdd {
		if c := strings.TrimSpace(capName); c != "" && !strings.HasPrefix(c, "-") {
			args = append(args, "--cap-add", c)
		}
	}
	for _, dev := range spec.Devices {
		if d := strings.TrimSpace(dev); d != "" && !strings.HasPrefix(d, "-") {
			args = append(args, "--device", d)
		}
	}
	if g := strings.TrimSpace(spec.GPUs); g != "" && !strings.HasPrefix(g, "-") {
		args = append(args, "--gpus", g)
	}
	for _, e := range spec.Env {
		if strings.TrimSpace(e) != "" {
			args = append(args, "-e", e)
		}
	}
	labelKeys := make([]string, 0, len(spec.Labels))
	for k := range spec.Labels {
		if k != "" {
			labelKeys = append(labelKeys, k)
		}
	}
	sort.Strings(labelKeys)
	for _, k := range labelKeys {
		args = append(args, "-l", fmt.Sprintf("%s=%s", k, spec.Labels[k]))
	}
	if spec.RestartPolicy.Name != "" && !spec.AutoRemove {
		rp := spec.RestartPolicy.Name
		if rp == "on-failure" && spec.RestartPolicy.MaximumRetryCount > 0 {
			rp = fmt.Sprintf("on-failure:%d", spec.RestartPolicy.MaximumRetryCount)
		}
		args = append(args, "--restart", rp)
	}
	args = append(args, spec.Image)
	if len(spec.Entrypoint) > 1 {
		args = append(args, spec.Entrypoint[1:]...)
	}
	args = append(args, spec.Command...)
	return args, extraNetworks, nil
}

func (m *Manager) CreateContainer(spec ContainerCreateSpec) (string, error) {
	return m.createContainerWithState(spec, true)
}

func (m *Manager) createContainerWithState(spec ContainerCreateSpec, start bool) (string, error) {
	subcmd := "run"
	if !start {
		subcmd = "create"
	}
	args, extraNetworks, err := buildContainerArgs(spec, subcmd)
	if err != nil {
		return "", err
	}
	if spec.ForcePull {
		m.LoginMatchingRegistry(spec.Image)
		if out, err := exec.Command("docker", "pull", strings.TrimSpace(spec.Image)).CombinedOutput(); err != nil {
			return "", fmt.Errorf("docker pull: %s (%w)", string(out), err)
		}
	}

	out, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("docker run failed: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	newID := strings.TrimSpace(string(out))

	for _, nw := range extraNetworks {
		cArgs := []string{"network", "connect"}
		if nw.IPv4 != "" {
			cArgs = append(cArgs, "--ip", nw.IPv4)
		}
		if nw.IPv6 != "" {
			cArgs = append(cArgs, "--ip6", nw.IPv6)
		}
		cArgs = append(cArgs, nw.Network, newID)
		if cerrOut, cerr := exec.Command("docker", cArgs...).CombinedOutput(); cerr != nil {
			_ = m.RemoveContainer(newID, true, false)
			return "", fmt.Errorf("docker network connect %s failed: %s (%w)", nw.Network, strings.TrimSpace(string(cerrOut)), cerr)
		}
	}
	return newID, nil
}

// RecreateContainer replaces an existing container with updated config, rolling back on failure when possible.
func (m *Manager) RecreateContainer(id string, spec ContainerCreateSpec) (string, error) {
	old, err := m.InspectContainer(id)
	if err != nil {
		return "", err
	}
	spec.Name = strings.TrimSpace(spec.Name)
	if spec.Name == "" {
		spec.Name = old.Name
	}
	spec.Image = strings.TrimSpace(spec.Image)

	if _, _, err := buildContainerArgs(spec, "run"); err != nil {
		return "", err
	}
	purgeBinds, purgeVols, err := validatePurgeMounts(spec)
	if err != nil {
		return "", err
	}
	if spec.ForcePull {
		m.LoginMatchingRegistry(spec.Image)
		if out, err := exec.Command("docker", "pull", spec.Image).CombinedOutput(); err != nil {
			return "", fmt.Errorf("docker pull: %s (%w)", strings.TrimSpace(string(out)), err)
		}
		spec.ForcePull = false
	}

	if len(purgeBinds) > 0 || len(purgeVols) > 0 {
		if err := m.RemoveContainer(old.ID, true, false); err != nil {
			return "", fmt.Errorf("remove original container before purge failed: %w", err)
		}
		for _, d := range purgeBinds {
			if err := purgeDockerDirContents(d); err != nil {
				return "", fmt.Errorf("purge bind dir %s: %w", d, err)
			}
			if err := os.MkdirAll(d, 0o755); err != nil {
				return "", fmt.Errorf("recreate bind dir %s: %w", d, err)
			}
		}
		for _, v := range purgeVols {
			if out, err := exec.Command("docker", "volume", "rm", "-f", v).CombinedOutput(); err != nil {
				return "", fmt.Errorf("remove volume %s: %s (%w)", v, strings.TrimSpace(string(out)), err)
			}
		}
		newID, err := m.createContainerWithState(spec, old.Running)
		if err != nil {
			return "", fmt.Errorf("recreate failed after purging data: %w", err)
		}
		return newID, nil
	}

	if old.AutoRemove {
		if err := m.RemoveContainer(old.ID, true, false); err != nil {
			return "", fmt.Errorf("remove --rm container failed: %w", err)
		}
		newID, err := m.createContainerWithState(spec, old.Running)
		if err != nil {
			return "", fmt.Errorf("recreate failed (original --rm container could not be rolled back): %w", err)
		}
		return newID, nil
	}

	backupName := old.Name + "-panel-bak-" + vault.RandomHex(4)
	if out, err := exec.Command("docker", "rename", old.ID, backupName).CombinedOutput(); err != nil {
		return "", fmt.Errorf("docker rename backup failed: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	rollback := func() string {
		var rbErrs []string
		if out, rerr := exec.Command("docker", "rename", old.ID, old.Name).CombinedOutput(); rerr != nil {
			rbErrs = append(rbErrs, fmt.Sprintf("rename back: %s (%v)", strings.TrimSpace(string(out)), rerr))
		}
		if old.Running {
			if serr := m.ContainerAction(old.ID, "start"); serr != nil {
				rbErrs = append(rbErrs, fmt.Sprintf("restart original: %v", serr))
			}
		}
		return strings.Join(rbErrs, "; ")
	}

	if old.Running {
		if err := m.ContainerAction(old.ID, "stop"); err != nil {
			rb := rollback()
			if rb != "" {
				return "", fmt.Errorf("stop original failed (%w); rollback errors: %s", err, rb)
			}
			return "", fmt.Errorf("stop original failed: %w", err)
		}
	}

	newID, err := m.createContainerWithState(spec, old.Running)
	if err != nil {
		rb := rollback()
		if rb != "" {
			return "", fmt.Errorf("%w (rollback errors: %s)", err, rb)
		}
		return "", err
	}

	_ = m.RemoveContainer(old.ID, true, false)
	return newID, nil
}

// ParseDockerRun parses a raw `docker run ...` command string into ContainerCreateSpec.
func ParseDockerRun(raw string) ContainerCreateSpec {
	re := regexp.MustCompile(`"([^"]*)"|'([^']*)'|(\S+)`)
	matches := re.FindAllStringSubmatch(raw, -1)
	tokens := make([]string, 0, len(matches))
	for _, m := range matches {
		if m[1] != "" {
			tokens = append(tokens, m[1])
		} else if m[2] != "" {
			tokens = append(tokens, m[2])
		} else {
			tokens = append(tokens, m[3])
		}
	}

	spec := ContainerCreateSpec{
		Labels:        map[string]string{},
		RestartPolicy: RestartPolicySpec{Name: "no"},
	}
	// Expand --flag=val and combined short boolean flags (-it, -dP, etc.)
	expanded := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		if strings.HasPrefix(tok, "--") {
			if eq := strings.IndexByte(tok, '='); eq > 2 {
				expanded = append(expanded, tok[:eq], tok[eq+1:])
				continue
			}
		} else if len(tok) > 2 && strings.HasPrefix(tok, "-") && !strings.ContainsAny(tok[1:], "=") {
			allBool := true
			for _, ch := range tok[1:] {
				if !strings.ContainsRune("ditP", ch) {
					allBool = false
					break
				}
			}
			if allBool {
				for _, ch := range tok[1:] {
					expanded = append(expanded, "-"+string(ch))
				}
				continue
			}
		}
		expanded = append(expanded, tok)
	}
	tokens = expanded
	for i := 0; i < len(tokens); i++ {
		t := tokens[i]
		if t == "docker" || t == "run" || t == "-d" || t == "--detach" {
			continue
		}
		next := func() string {
			if i+1 < len(tokens) {
				i++
				return tokens[i]
			}
			return ""
		}
		switch {
		case t == "--name":
			spec.Name = next()
		case t == "--pull":
			spec.ForcePull = next() == "always"
		case t == "--rm":
			spec.AutoRemove = true
		case t == "-P" || t == "--publish-all":
			spec.PublishAllPorts = true
		case t == "-p" || t == "--publish":
			val := next()
			addrProto := strings.SplitN(val, "/", 2)
			proto := "tcp"
			if len(addrProto) == 2 {
				proto = addrProto[1]
			}
			parts := strings.Split(addrProto[0], ":")
			var hip string
			var hp, cp int
			if len(parts) == 3 {
				hip = parts[0]
				hp, _ = strconv.Atoi(parts[1])
				cp, _ = strconv.Atoi(parts[2])
			} else if len(parts) == 2 {
				hip = "0.0.0.0"
				hp, _ = strconv.Atoi(parts[0])
				cp, _ = strconv.Atoi(parts[1])
			}
			if hp > 0 && cp > 0 {
				spec.Ports = append(spec.Ports, PortSpec{HostIP: hip, HostPort: hp, ContainerPort: cp, Protocol: proto})
			}
		case t == "-v" || t == "--volume":
			vp := strings.Split(next(), ":")
			if len(vp) >= 2 {
				tp := "volume"
				if strings.HasPrefix(vp[0], "/") {
					tp = "bind"
				}
				spec.Mounts = append(spec.Mounts, MountSpec{Type: tp, Source: vp[0], Target: vp[1], ReadOnly: len(vp) >= 3 && vp[2] == "ro"})
			}
		case t == "--add-host":
			hp := strings.SplitN(next(), ":", 2)
			if len(hp) == 2 {
				spec.ExtraHosts = append(spec.ExtraHosts, ExtraHostSpec{Hostname: hp[0], IP: hp[1]})
			}
		case t == "-e" || t == "--env":
			spec.Env = append(spec.Env, next())
		case t == "-l" || t == "--label":
			kv := strings.SplitN(next(), "=", 2)
			if len(kv) == 2 {
				spec.Labels[kv[0]] = kv[1]
			}
		case t == "--network" || t == "--net":
			spec.Networks = append(spec.Networks, NetworkSpec{Network: next()})
		case t == "-w" || t == "--workdir":
			spec.WorkingDir = next()
		case t == "-u" || t == "--user":
			spec.User = next()
		case t == "--entrypoint":
			spec.Entrypoint = []string{next()}
		case t == "--restart":
			rp := strings.SplitN(next(), ":", 2)
			spec.RestartPolicy.Name = rp[0]
			if len(rp) == 2 {
				spec.RestartPolicy.MaximumRetryCount, _ = strconv.Atoi(rp[1])
			}
		case t == "--privileged":
			spec.Privileged = true
		case t == "-i" || t == "--interactive":
			spec.OpenStdin = true
		case t == "-t" || t == "--tty":
			spec.TTY = true
		case t == "--cpus":
			if f, err := strconv.ParseFloat(next(), 64); err == nil {
				spec.Resources.NanoCPUs = int64(f * 1e9)
			}
		case t == "--cpu-shares":
			if v, err := strconv.ParseInt(next(), 10, 64); err == nil {
				spec.Resources.CPUShares = v
			}
		case t == "-m" || t == "--memory":
			spec.Resources.MemoryBytes = parseDockerMem(next())
		case t == "--shm-size":
			spec.Resources.ShmSizeBytes = parseDockerMem(next())
		case t == "--cap-add":
			if c := strings.TrimSpace(next()); c != "" {
				spec.CapAdd = append(spec.CapAdd, c)
			}
		case t == "--device":
			if d := strings.TrimSpace(next()); d != "" {
				spec.Devices = append(spec.Devices, d)
			}
		case t == "--gpus":
			spec.GPUs = strings.TrimSpace(next())
		case !strings.HasPrefix(t, "-") && spec.Image == "":
			spec.Image = t
		case spec.Image != "":
			spec.Command = append(spec.Command, t)
		}
	}
	return spec
}

func (m *Manager) ListImages() ([]ImageSummary, error) {
	if !m.Available() {
		return []ImageSummary{}, nil
	}
	if runtime.GOOS == "windows" {
		out, err := exec.Command("docker", "images", "--format", "{{.ID}}|{{.Repository}}:{{.Tag}}|{{.Size}}").Output()
		if err != nil {
			return []ImageSummary{}, nil
		}
		var list []ImageSummary
		for _, ln := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			p := strings.SplitN(ln, "|", 3)
			if len(p) == 3 {
				list = append(list, ImageSummary{ID: p[0], Tags: []string{p[1]}})
			}
		}
		return list, nil
	}
	b, code, err := m.apiReq("GET", "/images/json", nil)
	if err != nil {
		return []ImageSummary{}, err
	}
	if code >= 400 {
		return []ImageSummary{}, fmt.Errorf("docker images (%d): %s", code, strings.TrimSpace(string(b)))
	}
	var raw []struct {
		ID       string   `json:"Id"`
		RepoTags []string `json:"RepoTags"`
		Size     int64    `json:"Size"`
		Created  int64    `json:"Created"`
	}
	_ = json.Unmarshal(b, &raw)
	out := make([]ImageSummary, 0, len(raw))
	for _, im := range raw {
		id := strings.TrimPrefix(im.ID, "sha256:")
		if len(id) > 12 {
			id = id[:12]
		}
		out = append(out, ImageSummary{ID: id, Tags: im.RepoTags, Size: im.Size, Created: im.Created})
	}
	return out, nil
}

func (m *Manager) Prune() (string, error) {
	out, err := exec.Command("docker", "system", "prune", "-f").CombinedOutput()
	return string(out), err
}

var dockerDaemonMu sync.Mutex

func parseDockerMem(raw string) int64 {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return 0
	}
	mult := int64(1)
	v = strings.TrimSuffix(v, "b")
	switch {
	case strings.HasSuffix(v, "g"):
		mult = 1024 * 1024 * 1024
		v = strings.TrimSuffix(v, "g")
	case strings.HasSuffix(v, "m"):
		mult = 1024 * 1024
		v = strings.TrimSuffix(v, "m")
	case strings.HasSuffix(v, "k"):
		mult = 1024
		v = strings.TrimSuffix(v, "k")
	}
	if f, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil && f > 0 {
		return int64(f * float64(mult))
	}
	return 0
}

func (m *Manager) ReadDaemonMirrors() []string {
	if runtime.GOOS != "linux" {
		return []string{}
	}
	dockerDaemonMu.Lock()
	defer dockerDaemonMu.Unlock()
	b, err := os.ReadFile("/etc/docker/daemon.json")
	if err != nil {
		return []string{}
	}
	var cfg struct {
		Mirrors []string `json:"registry-mirrors"`
	}
	if json.Unmarshal(b, &cfg) != nil || cfg.Mirrors == nil {
		return []string{}
	}
	return cfg.Mirrors
}

func (m *Manager) WriteDaemonMirrors(mirrors []string) error {
	_, err := m.WriteDaemonMirrorsOpt(mirrors, true)
	return err
}

func (m *Manager) WriteDaemonMirrorsOpt(mirrors []string, reload bool) (bool, error) {
	if runtime.GOOS != "linux" {
		return false, nil
	}
	dockerDaemonMu.Lock()
	defer dockerDaemonMu.Unlock()
	_ = os.MkdirAll("/etc/docker", 0o755)
	cfgPath := "/etc/docker/daemon.json"
	cfg := map[string]any{}
	if b, err := os.ReadFile(cfgPath); err == nil {
		_ = json.Unmarshal(b, &cfg)
	}
	if len(mirrors) == 0 {
		delete(cfg, "registry-mirrors")
	} else {
		cfg["registry-mirrors"] = mirrors
	}
	b, _ := json.MarshalIndent(cfg, "", "  ")
	if err := os.WriteFile(cfgPath, b, 0o644); err != nil {
		return false, err
	}
	if reload {
		if err := exec.Command("systemctl", "reload-or-restart", "docker").Run(); err == nil {
			return true, nil
		}
	}
	return false, nil
}

// SaveAndRunStack writes docker-compose.yml and decrypted .env (0600) and runs action.
func (m *Manager) SaveAndRunStack(name, yamlText, envText, action string) (string, error) {
	return m.SaveAndRunStackWithOptions(name, yamlText, envText, action, false)
}

func (m *Manager) SaveAndRunStackWithOptions(name, yamlText, envText, action string, purgeData bool) (string, error) {
	var b strings.Builder
	err := m.SaveAndRunStackStreamWithOptions(name, yamlText, envText, action, purgeData, func(s string) { b.WriteString(s) })
	return b.String(), err
}

func (m *Manager) SaveAndRunStackStream(name, yamlText, envText, action string, logf func(string)) error {
	return m.SaveAndRunStackStreamWithOptions(name, yamlText, envText, action, false, logf)
}

func (m *Manager) SaveAndRunStackStreamWithOptions(name, yamlText, envText, action string, purgeData bool, logf func(string)) error {
	if logf == nil {
		logf = func(string) {}
	}
	cleanName := regexp.MustCompile(`[^a-zA-Z0-9_-]`).ReplaceAllString(name, "")
	if cleanName == "" {
		return errors.New("invalid stack name")
	}
	workDir := filepath.Join(m.st.DataDir, "stacks", cleanName)
	if action == "up" && purgeData {
		composeFile := filepath.Join(workDir, "docker-compose.yml")
		if _, statErr := os.Stat(composeFile); statErr == nil && m.Available() {
			logf("Purging stack volumes and containers (docker compose down -v)...\n")
			if derr := tasks.RunCmdStream("docker", []string{"compose", "-f", composeFile, "down", "-v", "--remove-orphans"}, logf); derr != nil {
				logf(fmt.Sprintf("Warning: compose down -v returned error (continuing): %v\n", derr))
			}
		}
		if entries, rerr := os.ReadDir(workDir); rerr == nil {
			for _, entry := range entries {
				en := entry.Name()
				if en == "docker-compose.yml" || en == ".env" {
					continue
				}
				target := filepath.Join(workDir, en)
				if err := os.RemoveAll(target); err != nil {
					return fmt.Errorf("purge stack entry %s: %w", target, err)
				}
				logf(fmt.Sprintf("Removed stack data entry: %s\n", en))
			}
		}
	}
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(workDir, "docker-compose.yml"), []byte(yamlText), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(workDir, ".env"), []byte(envText), 0o600); err != nil {
		return err
	}
	envEnc, _ := m.st.Vault.Encrypt(envText)
	now := time.Now().Unix()
	id := "stk_" + vault.RandomHex(8)
	_, err := m.st.DB.Exec(`INSERT INTO compose_stacks(id, node_id, name, work_dir, compose_yaml, env_enc, status, created_at, updated_at)
		VALUES (?, 'local', ?, ?, ?, ?, 'stopped', ?, ?)
		ON CONFLICT(node_id, name) DO UPDATE SET compose_yaml=excluded.compose_yaml, env_enc=excluded.env_enc, updated_at=excluded.updated_at`,
		id, cleanName, workDir, yamlText, envEnc, now, now)
	if err != nil {
		return err
	}
	if action == "" || action == "save" {
		logf("saved\n")
		return nil
	}
	var args []string
	switch action {
	case "up":
		args = []string{"compose", "-f", filepath.Join(workDir, "docker-compose.yml"), "up", "-d"}
	case "down":
		args = []string{"compose", "-f", filepath.Join(workDir, "docker-compose.yml"), "down"}
	case "restart":
		args = []string{"compose", "-f", filepath.Join(workDir, "docker-compose.yml"), "restart"}
	case "pull":
		args = []string{"compose", "-f", filepath.Join(workDir, "docker-compose.yml"), "pull"}
	default:
		return errors.New("unsupported compose action")
	}
	err = tasks.RunCmdStream("docker", args, logf)
	if err == nil && action != "pull" {
		newSt := "running"
		if action == "down" {
			newSt = "stopped"
		}
		_, _ = m.st.DB.Exec(`UPDATE compose_stacks SET status=?, updated_at=? WHERE node_id='local' AND name=?`, newSt, time.Now().Unix(), cleanName)
	}
	return err
}

type ContainerStatItem struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	CPUPerc  string `json:"cpu_perc"`
	MemUsage string `json:"mem_usage"`
	MemPerc  string `json:"mem_perc"`
	NetIO    string `json:"net_io"`
	BlockIO  string `json:"block_io"`
}

func (m *Manager) ContainerStats() ([]ContainerStatItem, error) {
	if !m.Available() {
		return []ContainerStatItem{}, nil
	}
	out, err := exec.Command("docker", "stats", "--no-stream", "--format", "{{.ID}}|{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}|{{.MemPerc}}|{{.NetIO}}|{{.BlockIO}}").Output()
	if err != nil {
		return []ContainerStatItem{}, err
	}
	res := make([]ContainerStatItem, 0)
	for _, ln := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		p := strings.SplitN(strings.TrimSpace(ln), "|", 7)
		if len(p) == 7 {
			res = append(res, ContainerStatItem{
				ID: p[0], Name: p[1], CPUPerc: p[2], MemUsage: p[3], MemPerc: p[4], NetIO: p[5], BlockIO: p[6],
			})
		}
	}
	return res, nil
}

func (m *Manager) DeleteStack(idOrName string) error {
	var id, name, workDir string
	if err := m.st.DB.QueryRow(`SELECT id, name, work_dir FROM compose_stacks WHERE node_id='local' AND (id=? OR name=?) LIMIT 1`, idOrName, idOrName).Scan(&id, &name, &workDir); err != nil {
		return err
	}
	stacksRoot := filepath.Clean(filepath.Join(m.st.DataDir, "stacks"))
	cleanDir := filepath.Clean(workDir)
	if rel, err := filepath.Rel(stacksRoot, cleanDir); err == nil && rel != "." && !strings.HasPrefix(rel, "..") {
		composeFile := filepath.Join(cleanDir, "docker-compose.yml")
		if _, statErr := os.Stat(composeFile); statErr == nil && m.Available() {
			_ = exec.Command("docker", "compose", "-f", composeFile, "down").Run()
		}
		_ = os.RemoveAll(cleanDir)
	}
	_, err := m.st.DB.Exec(`DELETE FROM compose_stacks WHERE id=?`, id)
	return err
}

func (m *Manager) LoginMatchingRegistry(imageRef string) {
	if m == nil || m.st == nil || m.st.DB == nil {
		return
	}
	ref := strings.TrimSpace(imageRef)
	host := ""
	if idx := strings.IndexByte(ref, '/'); idx > 0 {
		cand := ref[:idx]
		if strings.Contains(cand, ".") || strings.Contains(cand, ":") || cand == "localhost" {
			host = strings.ToLower(cand)
		}
	}
	rows, err := m.st.DB.Query(`SELECT registry_url, username, password_enc FROM docker_registries WHERE username != '' AND password_enc != ''`)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var regURL, user, passEnc string
		if rows.Scan(&regURL, &user, &passEnc) != nil {
			continue
		}
		u := strings.TrimSpace(regURL)
		regHost := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://"), "/"))
		if slash := strings.IndexByte(regHost, '/'); slash > 0 {
			regHost = regHost[:slash]
		}
		if host != "" && regHost != host {
			continue
		}
		if host == "" && regHost != "docker.io" && regHost != "registry-1.docker.io" && regHost != "index.docker.io" {
			continue
		}
		pass, derr := m.st.Vault.Decrypt(passEnc)
		if derr != nil || pass == "" {
			continue
		}
		cmd := exec.Command("docker", "login", "--username", user, "--password-stdin", regHost)
		cmd.Stdin = strings.NewReader(pass)
		_, _ = cmd.CombinedOutput()
	}
}

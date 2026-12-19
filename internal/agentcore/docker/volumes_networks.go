package docker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os/exec"
	"runtime"
	"strings"

	"panel/internal/server/tasks"
)

type VolumeItem struct {
	Name       string   `json:"name"`
	Driver     string   `json:"driver"`
	Mountpoint string   `json:"mountpoint"`
	CreatedAt  string   `json:"created_at"`
	UsedBy     []string `json:"used_by"`
}

type NetworkItem struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Driver     string   `json:"driver"`
	Scope      string   `json:"scope"`
	Subnet     string   `json:"subnet"`
	Gateway    string   `json:"gateway"`
	Internal   bool     `json:"internal"`
	Containers []string `json:"containers"`
}

func ValidateImageRef(ref string) (string, error) {
	s := strings.TrimSpace(ref)
	if s == "" || len(s) > 256 || strings.HasPrefix(s, "-") || strings.ContainsAny(s, " \t\r\n;|&$`<>\"'\\") {
		return "", errors.New("invalid image reference")
	}
	return s, nil
}

func (m *Manager) PullImageStream(ref string, logf func(string)) error {
	return m.PullImageStreamContext(context.Background(), ref, logf)
}

func (m *Manager) PullImageStreamContext(ctx context.Context, ref string, logf func(string)) error {
	clean, err := ValidateImageRef(ref)
	if err != nil {
		return err
	}
	if logf == nil {
		logf = func(string) {}
	}
	if !m.Available() && runtime.GOOS != "linux" {
		logf(fmt.Sprintf("[win-mock] pulled %s\n", clean))
		return nil
	}
	m.LoginMatchingRegistry(clean)
	return tasks.RunCmdStreamContext(ctx, "docker", []string{"pull", clean}, logf)
}

func (m *Manager) RemoveImage(id string, force bool) error {
	clean := strings.TrimSpace(id)
	if clean == "" || strings.HasPrefix(clean, "-") || strings.ContainsAny(clean, " \t\r\n;|&$`<>\"'\\") {
		return errors.New("invalid image id")
	}
	if !m.Available() && runtime.GOOS != "linux" {
		return nil
	}
	if runtime.GOOS == "windows" {
		args := []string{"rmi"}
		if force {
			args = append(args, "-f")
		}
		args = append(args, clean)
		out, err := exec.Command("docker", args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("docker rmi: %s (%w)", strings.TrimSpace(string(out)), err)
		}
		return nil
	}
	q := fmt.Sprintf("/images/%s?force=%t", url.PathEscape(clean), force)
	b, code, err := m.apiReq("DELETE", q, nil)
	if err != nil {
		return err
	}
	if code >= 400 {
		return fmt.Errorf("docker rmi (%d): %s", code, string(b))
	}
	return nil
}

func (m *Manager) ExportImage(ref string, w io.Writer) error {
	clean, err := ValidateImageRef(ref)
	if err != nil {
		return err
	}
	cmd := exec.Command("docker", "save", clean)
	cmd.Stdout = w
	var errBuf strings.Builder
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("docker save: %s (%w)", strings.TrimSpace(errBuf.String()), err)
	}
	return nil
}

func (m *Manager) ImportImage(r io.Reader) (string, error) {
	if !m.Available() && runtime.GOOS != "linux" {
		_, _ = io.Copy(io.Discard, r)
		return "[win-mock] image imported", nil
	}
	cmd := exec.Command("docker", "load")
	cmd.Stdin = r
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("docker load: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	return strings.TrimSpace(string(out)), nil
}

func (m *Manager) ListVolumes() ([]VolumeItem, error) {
	if !m.Available() {
		return []VolumeItem{}, nil
	}
	if runtime.GOOS == "windows" {
		out, err := exec.Command("docker", "volume", "ls", "--format", "{{.Name}}|{{.Driver}}|{{.Mountpoint}}").Output()
		if err != nil {
			return []VolumeItem{}, nil
		}
		var list []VolumeItem
		for _, ln := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			p := strings.SplitN(ln, "|", 3)
			if len(p) == 3 && p[0] != "" {
				list = append(list, VolumeItem{Name: p[0], Driver: p[1], Mountpoint: p[2], UsedBy: []string{}})
			}
		}
		return list, nil
	}
	b, code, err := m.apiReq("GET", "/volumes", nil)
	if err != nil {
		return []VolumeItem{}, err
	}
	if code >= 400 {
		return []VolumeItem{}, fmt.Errorf("docker volumes (%d): %s", code, strings.TrimSpace(string(b)))
	}
	var resp struct {
		Volumes []struct {
			Name       string `json:"Name"`
			Driver     string `json:"Driver"`
			Mountpoint string `json:"Mountpoint"`
			CreatedAt  string `json:"CreatedAt"`
		} `json:"Volumes"`
	}
	_ = json.Unmarshal(b, &resp)

	// Map containers referencing volumes
	usedBy := make(map[string][]string)
	if cb, ccode, cerr := m.apiReq("GET", "/containers/json?all=true", nil); cerr == nil && ccode < 400 {
		var cs []struct {
			Names  []string `json:"Names"`
			Mounts []struct {
				Type string `json:"Type"`
				Name string `json:"Name"`
			} `json:"Mounts"`
		}
		if json.Unmarshal(cb, &cs) == nil {
			for _, c := range cs {
				cn := ""
				if len(c.Names) > 0 {
					cn = strings.TrimPrefix(c.Names[0], "/")
				}
				for _, mt := range c.Mounts {
					if mt.Name != "" && cn != "" {
						usedBy[mt.Name] = append(usedBy[mt.Name], cn)
					}
				}
			}
		}
	}

	out := make([]VolumeItem, 0, len(resp.Volumes))
	for _, v := range resp.Volumes {
		ub := usedBy[v.Name]
		if ub == nil {
			ub = []string{}
		}
		out = append(out, VolumeItem{
			Name:       v.Name,
			Driver:     v.Driver,
			Mountpoint: v.Mountpoint,
			CreatedAt:  v.CreatedAt,
			UsedBy:     ub,
		})
	}
	return out, nil
}

func (m *Manager) CreateVolume(name, driver string) error {
	clean := strings.TrimSpace(name)
	if clean == "" || strings.HasPrefix(clean, "-") || strings.ContainsAny(clean, " \t\r\n;|&$`<>\"'\\") {
		return errors.New("invalid volume name")
	}
	if driver == "" {
		driver = "local"
	}
	if !m.Available() && runtime.GOOS != "linux" {
		return nil
	}
	if runtime.GOOS == "windows" {
		out, err := exec.Command("docker", "volume", "create", "--driver", driver, clean).CombinedOutput()
		if err != nil {
			return fmt.Errorf("docker volume create: %s (%w)", strings.TrimSpace(string(out)), err)
		}
		return nil
	}
	b, code, err := m.apiReq("POST", "/volumes/create", map[string]any{"Name": clean, "Driver": driver})
	if err != nil {
		return err
	}
	if code >= 400 {
		return fmt.Errorf("docker volume create (%d): %s", code, string(b))
	}
	return nil
}

func (m *Manager) RemoveVolume(name string, force bool) error {
	clean := strings.TrimSpace(name)
	if clean == "" || strings.HasPrefix(clean, "-") || strings.ContainsAny(clean, " \t\r\n;|&$`<>\"'\\") {
		return errors.New("invalid volume name")
	}
	if !m.Available() && runtime.GOOS != "linux" {
		return nil
	}
	if runtime.GOOS == "windows" {
		args := []string{"volume", "rm"}
		if force {
			args = append(args, "-f")
		}
		args = append(args, clean)
		out, err := exec.Command("docker", args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("docker volume rm: %s (%w)", strings.TrimSpace(string(out)), err)
		}
		return nil
	}
	q := fmt.Sprintf("/volumes/%s?force=%t", url.PathEscape(clean), force)
	b, code, err := m.apiReq("DELETE", q, nil)
	if err != nil {
		return err
	}
	if code >= 400 {
		return fmt.Errorf("docker volume rm (%d): %s", code, string(b))
	}
	return nil
}

func (m *Manager) ListNetworks() ([]NetworkItem, error) {
	if !m.Available() {
		return []NetworkItem{}, nil
	}
	if runtime.GOOS == "windows" {
		out, err := exec.Command("docker", "network", "ls", "--format", "{{.ID}}|{{.Name}}|{{.Driver}}|{{.Scope}}").Output()
		if err != nil {
			return []NetworkItem{}, nil
		}
		var list []NetworkItem
		for _, ln := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			p := strings.SplitN(ln, "|", 4)
			if len(p) == 4 && p[1] != "" {
				list = append(list, NetworkItem{ID: p[0], Name: p[1], Driver: p[2], Scope: p[3], Containers: []string{}})
			}
		}
		return list, nil
	}
	b, code, err := m.apiReq("GET", "/networks", nil)
	if err != nil {
		return []NetworkItem{}, err
	}
	if code >= 400 {
		return []NetworkItem{}, fmt.Errorf("docker networks (%d): %s", code, strings.TrimSpace(string(b)))
	}
	var raw []struct {
		ID       string `json:"Id"`
		Name     string `json:"Name"`
		Driver   string `json:"Driver"`
		Scope    string `json:"Scope"`
		Internal bool   `json:"Internal"`
		IPAM     struct {
			Config []struct {
				Subnet  string `json:"Subnet"`
				Gateway string `json:"Gateway"`
			} `json:"Config"`
		} `json:"IPAM"`
		Containers map[string]struct {
			Name string `json:"Name"`
		} `json:"Containers"`
	}
	_ = json.Unmarshal(b, &raw)
	out := make([]NetworkItem, 0, len(raw))
	for _, n := range raw {
		id := n.ID
		if len(id) > 12 {
			id = id[:12]
		}
		sub, gw := "", ""
		if len(n.IPAM.Config) > 0 {
			sub = n.IPAM.Config[0].Subnet
			gw = n.IPAM.Config[0].Gateway
		}
		cs := make([]string, 0, len(n.Containers))
		for _, c := range n.Containers {
			if c.Name != "" {
				cs = append(cs, c.Name)
			}
		}
		out = append(out, NetworkItem{
			ID:         id,
			Name:       n.Name,
			Driver:     n.Driver,
			Scope:      n.Scope,
			Subnet:     sub,
			Gateway:    gw,
			Internal:   n.Internal,
			Containers: cs,
		})
	}
	return out, nil
}

func (m *Manager) CreateNetwork(name, driver, subnet, gateway string, internal bool) error {
	clean := strings.TrimSpace(name)
	if clean == "" || strings.HasPrefix(clean, "-") || strings.ContainsAny(clean, " \t\r\n;|&$`<>\"'\\") {
		return errors.New("invalid network name")
	}
	if driver == "" {
		driver = "bridge"
	}
	if !m.Available() && runtime.GOOS != "linux" {
		return nil
	}
	if runtime.GOOS == "windows" {
		args := []string{"network", "create", "--driver", driver}
		if subnet != "" {
			args = append(args, "--subnet", subnet)
		}
		if gateway != "" {
			args = append(args, "--gateway", gateway)
		}
		if internal {
			args = append(args, "--internal")
		}
		args = append(args, clean)
		out, err := exec.Command("docker", args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("docker network create: %s (%w)", strings.TrimSpace(string(out)), err)
		}
		return nil
	}
	payload := map[string]any{
		"Name":     clean,
		"Driver":   driver,
		"Internal": internal,
	}
	if strings.TrimSpace(subnet) != "" {
		cfg := map[string]string{"Subnet": strings.TrimSpace(subnet)}
		if strings.TrimSpace(gateway) != "" {
			cfg["Gateway"] = strings.TrimSpace(gateway)
		}
		payload["IPAM"] = map[string]any{"Config": []any{cfg}}
	}
	b, code, err := m.apiReq("POST", "/networks/create", payload)
	if err != nil {
		return err
	}
	if code >= 400 {
		return fmt.Errorf("docker network create (%d): %s", code, string(b))
	}
	return nil
}

func (m *Manager) RemoveNetwork(id string) error {
	clean := strings.TrimSpace(id)
	if strings.HasPrefix(clean, "-") || strings.ContainsAny(clean, " \t\r\n;|&$`<>\"'\\") {
		return errors.New("invalid network identifier")
	}
	switch clean {
	case "", "bridge", "host", "none":
		return errors.New("cannot remove built-in network")
	}
	if !m.Available() && runtime.GOOS != "linux" {
		return nil
	}
	if runtime.GOOS == "windows" {
		out, err := exec.Command("docker", "network", "rm", clean).CombinedOutput()
		if err != nil {
			return fmt.Errorf("docker network rm: %s (%w)", strings.TrimSpace(string(out)), err)
		}
		return nil
	}
	b, code, err := m.apiReq("DELETE", "/networks/"+url.PathEscape(clean), nil)
	if err != nil {
		return err
	}
	if code >= 400 {
		return fmt.Errorf("docker network rm (%d): %s", code, string(b))
	}
	return nil
}

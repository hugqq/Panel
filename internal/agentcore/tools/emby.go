package tools

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"panel/internal/server/tasks"
)

const (
	DefaultEmbyImage       = "amilys/embyserver:latest"
	DefaultQMediaSyncImage = "qicfan/qmediasync:latest"
	DefaultEmbyNetwork     = "panel-emby-115"
	metaKeyEmby            = "tool_emby_meta"
	metaKeyQMediaSync      = "tool_qmediasync_meta"
	defaultEmbyConfigDir   = "/opt/emby-115/emby/config"
	defaultQMSConfigDir    = "/opt/emby-115/qmediasync/config"
	defaultEmbyMediaDir    = "/opt/emby-115/media"
)

type EmbyLocalMount struct {
	HostPath      string `json:"host_path"`
	ContainerPath string `json:"container_path"`
	ReadOnly      bool   `json:"read_only,omitempty"`
}

type EmbyInstallOpts struct {
	ContainerName     string           `json:"container_name"`
	Image             string           `json:"image"`
	Port              int              `json:"port"`
	HTTPSPort         int              `json:"https_port"`
	ConfigDir         string           `json:"config_dir"`
	MediaDir          string           `json:"media_dir"`
	LocalMounts       []EmbyLocalMount `json:"local_mounts,omitempty"`
	TZ                string           `json:"tz"`
	EnableHWTranscode bool             `json:"enable_hw_transcode"`
	PurgeData         bool             `json:"purge_data,omitempty"`
	PurgeMedia        bool             `json:"purge_media,omitempty"`
}

type QMediaSyncInstallOpts struct {
	ContainerName  string `json:"container_name"`
	Image          string `json:"image"`
	WebPort        int    `json:"web_port"`
	ProxyPort      int    `json:"proxy_port"`
	HTTPSProxyPort int    `json:"https_proxy_port"`
	ConfigDir      string `json:"config_dir"`
	MediaDir       string `json:"media_dir"`
	TZ             string `json:"tz"`
	PurgeData      bool   `json:"purge_data,omitempty"`
	PurgeMedia     bool   `json:"purge_media,omitempty"`
}

type EmbyStackInstallOpts struct {
	InstallEmby       bool                  `json:"install_emby"`
	InstallQMediaSync bool                  `json:"install_qmediasync"`
	MediaDir          string                `json:"media_dir"`
	TZ                string                `json:"tz"`
	Emby              EmbyInstallOpts       `json:"emby"`
	QMediaSync        QMediaSyncInstallOpts `json:"qmediasync"`
}

type embyMeta struct {
	ContainerName     string           `json:"container_name"`
	Image             string           `json:"image"`
	Port              int              `json:"port"`
	HTTPSPort         int              `json:"https_port"`
	ConfigDir         string           `json:"config_dir"`
	MediaDir          string           `json:"media_dir"`
	LocalMounts       []EmbyLocalMount `json:"local_mounts,omitempty"`
	TZ                string           `json:"tz"`
	EnableHWTranscode bool             `json:"enable_hw_transcode"`
	Network           string           `json:"network"`
	InstalledAt       int64            `json:"installed_at"`
}

type qmsMeta struct {
	ContainerName  string `json:"container_name"`
	Image          string `json:"image"`
	WebPort        int    `json:"web_port"`
	ProxyPort      int    `json:"proxy_port"`
	HTTPSProxyPort int    `json:"https_proxy_port"`
	ConfigDir      string `json:"config_dir"`
	MediaDir       string `json:"media_dir"`
	TZ             string `json:"tz"`
	Network        string `json:"network"`
	InstalledAt    int64  `json:"installed_at"`
}

type EmbyStatus struct {
	Installed         bool             `json:"installed"`
	Running           bool             `json:"running"`
	ContainerState    string           `json:"container_state"`
	ContainerName     string           `json:"container_name"`
	Image             string           `json:"image"`
	Port              int              `json:"port"`
	HTTPSPort         int              `json:"https_port"`
	ConfigDir         string           `json:"config_dir"`
	MediaDir          string           `json:"media_dir"`
	LocalMounts       []EmbyLocalMount `json:"local_mounts,omitempty"`
	TZ                string           `json:"tz"`
	EnableHWTranscode bool             `json:"enable_hw_transcode"`
	Network           string           `json:"network"`
	CPUPct            float64          `json:"cpu_pct"`
	MemBytes          uint64           `json:"mem_bytes"`
	MemUsageText      string           `json:"mem_usage_text"`
	StartedAt         string           `json:"started_at"`
	InstalledAt       int64            `json:"installed_at"`
	HTTPOK            bool             `json:"http_ok"`
	HTTPStatus        int              `json:"http_status"`
}

type QMediaSyncStatus struct {
	Installed      bool    `json:"installed"`
	Running        bool    `json:"running"`
	ContainerState string  `json:"container_state"`
	ContainerName  string  `json:"container_name"`
	Image          string  `json:"image"`
	WebPort        int     `json:"web_port"`
	ProxyPort      int     `json:"proxy_port"`
	HTTPSProxyPort int     `json:"https_proxy_port"`
	ConfigDir      string  `json:"config_dir"`
	MediaDir       string  `json:"media_dir"`
	TZ             string  `json:"tz"`
	Network        string  `json:"network"`
	CPUPct         float64 `json:"cpu_pct"`
	MemBytes       uint64  `json:"mem_bytes"`
	MemUsageText   string  `json:"mem_usage_text"`
	StartedAt      string  `json:"started_at"`
	InstalledAt    int64   `json:"installed_at"`
	HTTPOK         bool    `json:"http_ok"`
	HTTPStatus     int     `json:"http_status"`
}

func validateContainerArg(val, field string) error {
	if strings.HasPrefix(val, "-") {
		return fmt.Errorf("%s cannot start with '-'", field)
	}
	return validateNoShellMeta(val, field)
}

func validatePortRange(port int, field string) error {
	if port < 1024 || port > 65535 {
		return fmt.Errorf("%s must be in 1024..65535", field)
	}
	return nil
}

// ValidateEmbyInstall validates and fills defaults for Emby Docker deployment options.
func ValidateEmbyInstall(opts *EmbyInstallOpts) error {
	if opts == nil {
		return errors.New("options required")
	}
	opts.ContainerName = strings.TrimSpace(opts.ContainerName)
	opts.Image = strings.TrimSpace(opts.Image)
	opts.ConfigDir = strings.TrimSpace(opts.ConfigDir)
	opts.MediaDir = strings.TrimSpace(opts.MediaDir)
	opts.TZ = strings.TrimSpace(opts.TZ)

	if opts.ContainerName == "" {
		opts.ContainerName = "emby"
	}
	if opts.Image == "" {
		opts.Image = DefaultEmbyImage
	}
	if opts.Port == 0 {
		opts.Port = 8096
	}
	if opts.ConfigDir == "" {
		opts.ConfigDir = defaultEmbyConfigDir
	}
	if opts.MediaDir == "" {
		opts.MediaDir = defaultEmbyMediaDir
	}
	if opts.TZ == "" {
		opts.TZ = "Asia/Shanghai"
	}

	if strings.HasPrefix(opts.ContainerName, "-") || !reContainerName.MatchString(opts.ContainerName) {
		return errors.New("container_name must match ^[a-zA-Z0-9_-]{1,48}$ and not start with '-'")
	}
	if len(opts.Image) > 255 {
		return errors.New("image length must be <= 255")
	}
	if err := validateContainerArg(opts.Image, "image"); err != nil {
		return err
	}
	if err := validatePortRange(opts.Port, "port"); err != nil {
		return err
	}
	if opts.HTTPSPort != 0 {
		if err := validatePortRange(opts.HTTPSPort, "https_port"); err != nil {
			return err
		}
		if opts.HTTPSPort == opts.Port {
			return errors.New("https_port and port must differ")
		}
	}
	cleanConfig, err := validateSafeAbsPath(opts.ConfigDir)
	if err != nil {
		return fmt.Errorf("config_dir: %w", err)
	}
	opts.ConfigDir = cleanConfig

	cleanMedia, err := validateSafeAbsPath(opts.MediaDir)
	if err != nil {
		return fmt.Errorf("media_dir: %w", err)
	}
	opts.MediaDir = cleanMedia

	if opts.ConfigDir == opts.MediaDir {
		return errors.New("config_dir and media_dir must differ")
	}
	if len(opts.LocalMounts) > 32 {
		return errors.New("local_mounts cannot exceed 32 entries")
	}
	normalizedMounts := make([]EmbyLocalMount, 0, len(opts.LocalMounts))
	seenContainerPaths := make(map[string]bool, len(opts.LocalMounts))
	for i, lm := range opts.LocalMounts {
		hostRaw := strings.TrimSpace(lm.HostPath)
		contRaw := strings.TrimSpace(lm.ContainerPath)
		if hostRaw == "" && contRaw == "" {
			continue
		}
		if hostRaw == "" || contRaw == "" {
			return fmt.Errorf("local_mounts[%d]: both host_path and container_path are required", i+1)
		}
		if strings.Contains(hostRaw, ":") || strings.Contains(contRaw, ":") {
			return fmt.Errorf("local_mounts[%d]: ':' is not allowed in mount paths", i+1)
		}
		cleanHost, err := validateSafeAbsPath(hostRaw)
		if err != nil {
			return fmt.Errorf("local_mounts[%d].host_path: %w", i+1, err)
		}
		if cleanHost == opts.ConfigDir {
			return fmt.Errorf("local_mounts[%d].host_path cannot equal config_dir", i+1)
		}
		cleanCont, err := validateSafeAbsPath(contRaw)
		if err != nil {
			return fmt.Errorf("local_mounts[%d].container_path: %w", i+1, err)
		}
		if cleanCont == "/config" || strings.HasPrefix(cleanCont, "/config/") ||
			cleanCont == "/media" ||
			cleanCont == "/system" || strings.HasPrefix(cleanCont, "/system/") ||
			cleanCont == "/app" {
			return fmt.Errorf("local_mounts[%d].container_path uses reserved path %s", i+1, cleanCont)
		}
		if seenContainerPaths[cleanCont] {
			return fmt.Errorf("local_mounts[%d].container_path duplicates %s", i+1, cleanCont)
		}
		seenContainerPaths[cleanCont] = true
		normalizedMounts = append(normalizedMounts, EmbyLocalMount{
			HostPath:      cleanHost,
			ContainerPath: cleanCont,
			ReadOnly:      lm.ReadOnly,
		})
	}
	opts.LocalMounts = normalizedMounts
	if opts.PurgeData {
		if _, err := validateSafePurgeDir(opts.ConfigDir); err != nil {
			return fmt.Errorf("config_dir: %w", err)
		}
		if !opts.PurgeMedia && isSameOrSubpath(opts.ConfigDir, opts.MediaDir) {
			return errors.New("config_dir contains media_dir; refusing to purge config_dir without purge_media")
		}
		for _, lm := range opts.LocalMounts {
			if isSameOrSubpath(opts.ConfigDir, lm.HostPath) {
				return fmt.Errorf("config_dir contains custom local mount %s; refusing to purge", lm.HostPath)
			}
		}
	}
	if opts.PurgeMedia {
		if _, err := validateSafePurgeDir(opts.MediaDir); err != nil {
			return fmt.Errorf("media_dir: %w", err)
		}
		if !opts.PurgeData && isSameOrSubpath(opts.MediaDir, opts.ConfigDir) {
			return errors.New("media_dir contains config_dir; refusing to purge media_dir without purge_data")
		}
		for _, lm := range opts.LocalMounts {
			if isSameOrSubpath(opts.MediaDir, lm.HostPath) {
				return fmt.Errorf("media_dir contains custom local mount %s; refusing to purge", lm.HostPath)
			}
		}
	}
	if err := validateContainerArg(opts.TZ, "tz"); err != nil {
		return err
	}
	return nil
}

// ValidateQMediaSyncInstall validates and fills defaults for QMediaSync Docker deployment options.
func ValidateQMediaSyncInstall(opts *QMediaSyncInstallOpts) error {
	if opts == nil {
		return errors.New("options required")
	}
	opts.ContainerName = strings.TrimSpace(opts.ContainerName)
	opts.Image = strings.TrimSpace(opts.Image)
	opts.ConfigDir = strings.TrimSpace(opts.ConfigDir)
	opts.MediaDir = strings.TrimSpace(opts.MediaDir)
	opts.TZ = strings.TrimSpace(opts.TZ)

	if opts.ContainerName == "" {
		opts.ContainerName = "qmediasync"
	}
	if opts.Image == "" {
		opts.Image = DefaultQMediaSyncImage
	}
	if opts.WebPort == 0 {
		opts.WebPort = 12333
	}
	if opts.ProxyPort == 0 {
		opts.ProxyPort = 8095
	}
	if opts.ConfigDir == "" {
		opts.ConfigDir = defaultQMSConfigDir
	}
	if opts.MediaDir == "" {
		opts.MediaDir = defaultEmbyMediaDir
	}
	if opts.TZ == "" {
		opts.TZ = "Asia/Shanghai"
	}

	if strings.HasPrefix(opts.ContainerName, "-") || !reContainerName.MatchString(opts.ContainerName) {
		return errors.New("container_name must match ^[a-zA-Z0-9_-]{1,48}$ and not start with '-'")
	}
	if len(opts.Image) > 255 {
		return errors.New("image length must be <= 255")
	}
	if err := validateContainerArg(opts.Image, "image"); err != nil {
		return err
	}
	if err := validatePortRange(opts.WebPort, "web_port"); err != nil {
		return err
	}
	if err := validatePortRange(opts.ProxyPort, "proxy_port"); err != nil {
		return err
	}
	if opts.WebPort == opts.ProxyPort {
		return errors.New("web_port and proxy_port must differ")
	}
	if opts.HTTPSProxyPort != 0 {
		if err := validatePortRange(opts.HTTPSProxyPort, "https_proxy_port"); err != nil {
			return err
		}
		if opts.HTTPSProxyPort == opts.WebPort || opts.HTTPSProxyPort == opts.ProxyPort {
			return errors.New("https_proxy_port must differ from web_port and proxy_port")
		}
	}
	cleanConfig, err := validateSafeAbsPath(opts.ConfigDir)
	if err != nil {
		return fmt.Errorf("config_dir: %w", err)
	}
	opts.ConfigDir = cleanConfig

	cleanMedia, err := validateSafeAbsPath(opts.MediaDir)
	if err != nil {
		return fmt.Errorf("media_dir: %w", err)
	}
	opts.MediaDir = cleanMedia

	if opts.ConfigDir == opts.MediaDir {
		return errors.New("config_dir and media_dir must differ")
	}
	if opts.PurgeData {
		if _, err := validateSafePurgeDir(opts.ConfigDir); err != nil {
			return fmt.Errorf("config_dir: %w", err)
		}
		if !opts.PurgeMedia && isSameOrSubpath(opts.ConfigDir, opts.MediaDir) {
			return errors.New("config_dir contains media_dir; refusing to purge config_dir without purge_media")
		}
	}
	if opts.PurgeMedia {
		if _, err := validateSafePurgeDir(opts.MediaDir); err != nil {
			return fmt.Errorf("media_dir: %w", err)
		}
		if !opts.PurgeData && isSameOrSubpath(opts.MediaDir, opts.ConfigDir) {
			return errors.New("media_dir contains config_dir; refusing to purge media_dir without purge_data")
		}
	}
	if err := validateContainerArg(opts.TZ, "tz"); err != nil {
		return err
	}
	return nil
}

// ValidateEmbyStackInstall validates and normalizes combined Emby + QMediaSync deployment options.
func ValidateEmbyStackInstall(opts *EmbyStackInstallOpts) error {
	if opts == nil {
		return errors.New("options required")
	}
	if !opts.InstallEmby && !opts.InstallQMediaSync {
		return errors.New("at least one tool must be selected")
	}
	opts.MediaDir = strings.TrimSpace(opts.MediaDir)
	opts.TZ = strings.TrimSpace(opts.TZ)

	if opts.MediaDir != "" {
		opts.Emby.MediaDir = opts.MediaDir
		opts.QMediaSync.MediaDir = opts.MediaDir
	}
	if opts.TZ != "" {
		opts.Emby.TZ = opts.TZ
		opts.QMediaSync.TZ = opts.TZ
	}

	if opts.InstallEmby {
		if err := ValidateEmbyInstall(&opts.Emby); err != nil {
			return fmt.Errorf("Emby: %w", err)
		}
	}
	if opts.InstallQMediaSync {
		if err := ValidateQMediaSyncInstall(&opts.QMediaSync); err != nil {
			return fmt.Errorf("QMediaSync: %w", err)
		}
	}

	if opts.InstallEmby && opts.InstallQMediaSync {
		if opts.Emby.ContainerName == opts.QMediaSync.ContainerName {
			return errors.New("Emby and QMediaSync container_name must differ")
		}
		if opts.Emby.ConfigDir == opts.QMediaSync.ConfigDir {
			return errors.New("Emby and QMediaSync config_dir must differ")
		}
		ports := map[int]string{}
		checkPort := func(p int, label string) error {
			if p == 0 {
				return nil
			}
			if prev, exists := ports[p]; exists {
				return fmt.Errorf("port %d collides between %s and %s", p, prev, label)
			}
			ports[p] = label
			return nil
		}
		for _, item := range []struct {
			port  int
			label string
		}{
			{opts.Emby.Port, "Emby HTTP"},
			{opts.Emby.HTTPSPort, "Emby HTTPS"},
			{opts.QMediaSync.WebPort, "QMediaSync WebUI"},
			{opts.QMediaSync.ProxyPort, "QMediaSync 302 Proxy"},
			{opts.QMediaSync.HTTPSProxyPort, "QMediaSync HTTPS Proxy"},
		} {
			if err := checkPort(item.port, item.label); err != nil {
				return err
			}
		}
	}
	return nil
}

// BuildEmbyRunArgs constructs the docker run argument list for Emby Server.
func BuildEmbyRunArgs(opts EmbyInstallOpts) []string {
	args := []string{
		"run", "-d",
		"--name", opts.ContainerName,
		"--restart", "unless-stopped",
		"--network", DefaultEmbyNetwork,
		"--add-host=host.docker.internal:host-gateway",
		"-e", "TZ=" + opts.TZ,
		"-e", "UID=0",
		"-e", "GID=0",
		"-e", "GIDLIST=0",
		"-v", opts.ConfigDir + ":/config",
		"-v", opts.MediaDir + ":/media",
	}
	for _, lm := range opts.LocalMounts {
		spec := lm.HostPath + ":" + lm.ContainerPath
		if lm.ReadOnly {
			spec += ":ro"
		}
		args = append(args, "-v", spec)
	}
	args = append(args, "-p", fmt.Sprintf("%d:8096", opts.Port))
	if opts.HTTPSPort > 0 {
		args = append(args, "-p", fmt.Sprintf("%d:8920", opts.HTTPSPort))
	}
	if opts.EnableHWTranscode {
		args = append(args, "--device", "/dev/dri:/dev/dri")
	}
	args = append(args, opts.Image)
	return args
}

// BuildQMediaSyncRunArgs constructs the docker run argument list for QMediaSync.
func BuildQMediaSyncRunArgs(opts QMediaSyncInstallOpts) []string {
	args := []string{
		"run", "-d",
		"--name", opts.ContainerName,
		"--restart", "unless-stopped",
		"--network", DefaultEmbyNetwork,
		"--add-host=host.docker.internal:host-gateway",
		"-e", "TZ=" + opts.TZ,
		"-v", opts.ConfigDir + ":/app/config",
		"-v", opts.MediaDir + ":/media",
		"-p", fmt.Sprintf("%d:12333", opts.WebPort),
		"-p", fmt.Sprintf("%d:8095", opts.ProxyPort),
	}
	if opts.HTTPSProxyPort > 0 {
		args = append(args, "-p", fmt.Sprintf("%d:8094", opts.HTTPSProxyPort))
	}
	args = append(args, opts.Image)
	return args
}

func driAvailable() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	_, err := os.Stat("/dev/dri")
	return err == nil
}

func ensureDockerNetwork(name string, appendLog func(string)) error {
	if err := exec.Command("docker", "network", "inspect", name).Run(); err == nil {
		return nil
	}
	appendLog(fmt.Sprintf("Creating Docker network %s...\n", name))
	return tasks.RunCmdStream("docker", []string{"network", "create", name}, appendLog)
}

func inspectDockerContainer(name string) (installed, running bool, state, startedAt, image string, cpuPct float64, memBytes uint64, memUsageText string) {
	if !dockerAvailable() || name == "" {
		return
	}
	out, err := exec.Command("docker", "inspect", name,
		"--format", "{{.State.Running}}|{{.State.Status}}|{{.State.StartedAt}}|{{.Config.Image}}").Output()
	if err != nil {
		return
	}
	parts := strings.Split(strings.TrimSpace(string(out)), "|")
	if len(parts) < 4 {
		return
	}
	installed = true
	state = parts[1]
	running = parts[0] == "true" && state == "running"
	startedAt = parts[2]
	image = parts[3]
	if !running {
		return
	}
	if statOut, err := exec.Command("docker", "stats", "--no-stream", "--format", "{{.CPUPerc}}|{{.MemUsage}}", name).Output(); err == nil {
		sp := strings.Split(strings.TrimSpace(string(statOut)), "|")
		if len(sp) >= 1 {
			cpuStr := strings.TrimSuffix(strings.TrimSpace(sp[0]), "%")
			if v, err := strconv.ParseFloat(cpuStr, 64); err == nil {
				cpuPct = v
			}
		}
		if len(sp) >= 2 {
			memUsageText = strings.TrimSpace(sp[1])
			usedPart, _, _ := strings.Cut(memUsageText, "/")
			memBytes = parseHumanMemBytes(usedPart)
		}
	}
	return
}

func probeLocalHTTP(rawURL string) (bool, int) {
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(rawURL)
	if err != nil {
		return false, 0
	}
	resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 400, resp.StatusCode
}

func (m *Manager) loadEmbyMeta() (embyMeta, bool) {
	raw := strings.TrimSpace(m.st.GetSetting(metaKeyEmby))
	if raw == "" {
		return embyMeta{}, false
	}
	var meta embyMeta
	if err := json.Unmarshal([]byte(raw), &meta); err != nil {
		return embyMeta{}, false
	}
	return meta, true
}

func (m *Manager) saveEmbyMeta(meta embyMeta) error {
	b, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	return m.st.SetSetting(metaKeyEmby, string(b), false)
}

func (m *Manager) loadQMSMeta() (qmsMeta, bool) {
	raw := strings.TrimSpace(m.st.GetSetting(metaKeyQMediaSync))
	if raw == "" {
		return qmsMeta{}, false
	}
	var meta qmsMeta
	if err := json.Unmarshal([]byte(raw), &meta); err != nil {
		return qmsMeta{}, false
	}
	return meta, true
}

func (m *Manager) saveQMSMeta(meta qmsMeta) error {
	b, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	return m.st.SetSetting(metaKeyQMediaSync, string(b), false)
}

func (m *Manager) defaultEmbyStatus() (EmbyStatus, bool) {
	meta, hasMeta := m.loadEmbyMeta()
	if !hasMeta {
		meta = embyMeta{
			ContainerName: "emby",
			Image:         DefaultEmbyImage,
			Port:          8096,
			ConfigDir:     defaultEmbyConfigDir,
			MediaDir:      defaultEmbyMediaDir,
			TZ:            "Asia/Shanghai",
			Network:       DefaultEmbyNetwork,
		}
	}
	if meta.Network == "" {
		meta.Network = DefaultEmbyNetwork
	}
	return EmbyStatus{
		ContainerState:    "not_installed",
		ContainerName:     meta.ContainerName,
		Image:             meta.Image,
		Port:              meta.Port,
		HTTPSPort:         meta.HTTPSPort,
		ConfigDir:         meta.ConfigDir,
		MediaDir:          meta.MediaDir,
		LocalMounts:       meta.LocalMounts,
		TZ:                meta.TZ,
		EnableHWTranscode: meta.EnableHWTranscode,
		Network:           meta.Network,
		InstalledAt:       meta.InstalledAt,
	}, hasMeta
}

func (m *Manager) defaultQMSStatus() (QMediaSyncStatus, bool) {
	meta, hasMeta := m.loadQMSMeta()
	if !hasMeta {
		meta = qmsMeta{
			ContainerName: "qmediasync",
			Image:         DefaultQMediaSyncImage,
			WebPort:       12333,
			ProxyPort:     8095,
			ConfigDir:     defaultQMSConfigDir,
			MediaDir:      defaultEmbyMediaDir,
			TZ:            "Asia/Shanghai",
			Network:       DefaultEmbyNetwork,
		}
	}
	if meta.Network == "" {
		meta.Network = DefaultEmbyNetwork
	}
	return QMediaSyncStatus{
		ContainerState: "not_installed",
		ContainerName:  meta.ContainerName,
		Image:          meta.Image,
		WebPort:        meta.WebPort,
		ProxyPort:      meta.ProxyPort,
		HTTPSProxyPort: meta.HTTPSProxyPort,
		ConfigDir:      meta.ConfigDir,
		MediaDir:       meta.MediaDir,
		TZ:             meta.TZ,
		Network:        meta.Network,
		InstalledAt:    meta.InstalledAt,
	}, hasMeta
}

func (m *Manager) fillEmbyStatus(st *EmbyStatus) {
	installed, running, state, startedAt, img, cpu, memBytes, memText := inspectDockerContainer(st.ContainerName)
	if !installed {
		return
	}
	st.Installed = true
	st.Running = running
	st.ContainerState = state
	st.StartedAt = startedAt
	if img != "" {
		st.Image = img
	}
	if !running {
		return
	}
	st.CPUPct = cpu
	st.MemBytes = memBytes
	st.MemUsageText = memText
	if st.Port > 0 {
		st.HTTPOK, st.HTTPStatus = probeLocalHTTP(fmt.Sprintf("http://127.0.0.1:%d/emby/System/Ping", st.Port))
	}
}

func (m *Manager) fillQMSStatus(st *QMediaSyncStatus) {
	installed, running, state, startedAt, img, cpu, memBytes, memText := inspectDockerContainer(st.ContainerName)
	if !installed {
		return
	}
	st.Installed = true
	st.Running = running
	st.ContainerState = state
	st.StartedAt = startedAt
	if img != "" {
		st.Image = img
	}
	if !running {
		return
	}
	st.CPUPct = cpu
	st.MemBytes = memBytes
	st.MemUsageText = memText
	if st.WebPort > 0 {
		st.HTTPOK, st.HTTPStatus = probeLocalHTTP(fmt.Sprintf("http://127.0.0.1:%d/", st.WebPort))
	}
}

// InstallEmby deploys amilys/embyserver in Docker on the shared Emby/115 bridge network.
func (m *Manager) InstallEmby(opts EmbyInstallOpts, appendLog func(string)) error {
	if err := ValidateEmbyInstall(&opts); err != nil {
		return err
	}

	if runtime.GOOS != "linux" {
		appendLog(fmt.Sprintf("[win-mock] Deploying Emby %s (%s) on :%d (purge_data=%v, purge_media=%v)\n", opts.Image, opts.ContainerName, opts.Port, opts.PurgeData, opts.PurgeMedia))
		if opts.PurgeData {
			appendLog(fmt.Sprintf("[win-mock] Purging Emby config directory %s...\n", opts.ConfigDir))
		}
		if opts.PurgeMedia {
			appendLog(fmt.Sprintf("[win-mock] Purging shared media directory %s...\n", opts.MediaDir))
		}
		_ = m.saveEmbyMeta(embyMeta{
			ContainerName:     opts.ContainerName,
			Image:             opts.Image,
			Port:              opts.Port,
			HTTPSPort:         opts.HTTPSPort,
			ConfigDir:         opts.ConfigDir,
			MediaDir:          opts.MediaDir,
			LocalMounts:       opts.LocalMounts,
			TZ:                opts.TZ,
			EnableHWTranscode: opts.EnableHWTranscode,
			Network:           DefaultEmbyNetwork,
			InstalledAt:       time.Now().Unix(),
		})
		appendLog("[win-mock] Emby deployed\n")
		return nil
	}

	if opts.EnableHWTranscode && !driAvailable() {
		return errors.New("hardware transcoding requested, but /dev/dri is not present on this host")
	}

	if err := m.ensureDocker(appendLog); err != nil {
		return err
	}
	if err := os.MkdirAll(opts.ConfigDir, 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(opts.MediaDir, 0o755); err != nil {
		return err
	}
	for _, lm := range opts.LocalMounts {
		if _, err := os.Stat(lm.HostPath); err != nil {
			if err := os.MkdirAll(lm.HostPath, 0o755); err != nil {
				return fmt.Errorf("create local mount dir %s: %w", lm.HostPath, err)
			}
			appendLog(fmt.Sprintf("Created missing local mount directory %s\n", lm.HostPath))
		}
	}
	if err := ensureDockerNetwork(DefaultEmbyNetwork, appendLog); err != nil {
		return err
	}

	appendLog(fmt.Sprintf("Pulling image %s...\n", opts.Image))
	if err := tasks.RunCmdStream("docker", []string{"pull", opts.Image}, appendLog); err != nil {
		return err
	}

	if prev, ok := m.loadEmbyMeta(); ok && prev.ContainerName != "" && prev.ContainerName != opts.ContainerName {
		appendLog(fmt.Sprintf("Removing previous Emby container %s...\n", prev.ContainerName))
		_ = exec.Command("docker", "rm", "-f", prev.ContainerName).Run()
	}
	_ = exec.Command("docker", "rm", "-f", opts.ContainerName).Run()

	if opts.PurgeData {
		appendLog(fmt.Sprintf("Purging Emby config directory %s...\n", opts.ConfigDir))
		if err := purgeDirContents(opts.ConfigDir); err != nil {
			return fmt.Errorf("purge config_dir: %w", err)
		}
		if err := os.MkdirAll(opts.ConfigDir, 0o755); err != nil {
			return err
		}
	}
	if opts.PurgeMedia {
		appendLog(fmt.Sprintf("Purging shared media directory %s...\n", opts.MediaDir))
		if err := purgeDirContents(opts.MediaDir); err != nil {
			return fmt.Errorf("purge media_dir: %w", err)
		}
		if err := os.MkdirAll(opts.MediaDir, 0o755); err != nil {
			return err
		}
	}

	appendLog(fmt.Sprintf("Starting container %s on port %d...\n", opts.ContainerName, opts.Port))
	if err := tasks.RunCmdStream("docker", BuildEmbyRunArgs(opts), appendLog); err != nil {
		return err
	}

	if err := m.saveEmbyMeta(embyMeta{
		ContainerName:     opts.ContainerName,
		Image:             opts.Image,
		Port:              opts.Port,
		HTTPSPort:         opts.HTTPSPort,
		ConfigDir:         opts.ConfigDir,
		MediaDir:          opts.MediaDir,
		LocalMounts:       opts.LocalMounts,
		TZ:                opts.TZ,
		EnableHWTranscode: opts.EnableHWTranscode,
		Network:           DefaultEmbyNetwork,
		InstalledAt:       time.Now().Unix(),
	}); err != nil {
		return err
	}

	pingURL := fmt.Sprintf("http://127.0.0.1:%d/emby/System/Ping", opts.Port)
	appendLog(fmt.Sprintf("Probing Emby HTTP endpoint %s...\n", pingURL))
	var probeOK bool
	var lastCode int
	for i := 0; i < 12; i++ {
		probeOK, lastCode = probeLocalHTTP(pingURL)
		if probeOK {
			break
		}
		time.Sleep(1 * time.Second)
	}
	if probeOK {
		appendLog(fmt.Sprintf("Emby HTTP probe OK (status=%d)\n", lastCode))
	} else {
		appendLog(fmt.Sprintf("Warning: Emby HTTP probe returned status=%d (container may still be initializing)\n", lastCode))
	}
	appendLog("Emby deployment finished.\n")
	return nil
}

// InstallQMediaSync deploys qicfan/qmediasync for 115 STRM generation and 302 direct playback.
func (m *Manager) InstallQMediaSync(opts QMediaSyncInstallOpts, appendLog func(string)) error {
	if err := ValidateQMediaSyncInstall(&opts); err != nil {
		return err
	}

	if runtime.GOOS != "linux" {
		appendLog(fmt.Sprintf("[win-mock] Deploying QMediaSync %s (%s) on WebUI :%d, 302 Proxy :%d (purge_data=%v, purge_media=%v)\n", opts.Image, opts.ContainerName, opts.WebPort, opts.ProxyPort, opts.PurgeData, opts.PurgeMedia))
		if opts.PurgeData {
			appendLog(fmt.Sprintf("[win-mock] Purging QMediaSync config directory %s...\n", opts.ConfigDir))
		}
		if opts.PurgeMedia {
			appendLog(fmt.Sprintf("[win-mock] Purging shared media directory %s...\n", opts.MediaDir))
		}
		_ = m.saveQMSMeta(qmsMeta{
			ContainerName:  opts.ContainerName,
			Image:          opts.Image,
			WebPort:        opts.WebPort,
			ProxyPort:      opts.ProxyPort,
			HTTPSProxyPort: opts.HTTPSProxyPort,
			ConfigDir:      opts.ConfigDir,
			MediaDir:       opts.MediaDir,
			TZ:             opts.TZ,
			Network:        DefaultEmbyNetwork,
			InstalledAt:    time.Now().Unix(),
		})
		appendLog("[win-mock] QMediaSync deployed\n")
		return nil
	}

	if err := m.ensureDocker(appendLog); err != nil {
		return err
	}
	if err := os.MkdirAll(opts.ConfigDir, 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(opts.MediaDir, 0o755); err != nil {
		return err
	}
	if err := ensureDockerNetwork(DefaultEmbyNetwork, appendLog); err != nil {
		return err
	}

	appendLog(fmt.Sprintf("Pulling image %s...\n", opts.Image))
	if err := tasks.RunCmdStream("docker", []string{"pull", opts.Image}, appendLog); err != nil {
		return err
	}

	if prev, ok := m.loadQMSMeta(); ok && prev.ContainerName != "" && prev.ContainerName != opts.ContainerName {
		appendLog(fmt.Sprintf("Removing previous QMediaSync container %s...\n", prev.ContainerName))
		_ = exec.Command("docker", "rm", "-f", prev.ContainerName).Run()
	}
	_ = exec.Command("docker", "rm", "-f", opts.ContainerName).Run()

	if opts.PurgeData {
		appendLog(fmt.Sprintf("Purging QMediaSync config directory %s...\n", opts.ConfigDir))
		if err := purgeDirContents(opts.ConfigDir); err != nil {
			return fmt.Errorf("purge config_dir: %w", err)
		}
		if err := os.MkdirAll(opts.ConfigDir, 0o755); err != nil {
			return err
		}
	}
	if opts.PurgeMedia {
		appendLog(fmt.Sprintf("Purging shared media directory %s...\n", opts.MediaDir))
		if err := purgeDirContents(opts.MediaDir); err != nil {
			return fmt.Errorf("purge media_dir: %w", err)
		}
		if err := os.MkdirAll(opts.MediaDir, 0o755); err != nil {
			return err
		}
	}

	appendLog(fmt.Sprintf("Starting container %s (WebUI :%d, 302 Proxy :%d)...\n", opts.ContainerName, opts.WebPort, opts.ProxyPort))
	if err := tasks.RunCmdStream("docker", BuildQMediaSyncRunArgs(opts), appendLog); err != nil {
		return err
	}

	if err := m.saveQMSMeta(qmsMeta{
		ContainerName:  opts.ContainerName,
		Image:          opts.Image,
		WebPort:        opts.WebPort,
		ProxyPort:      opts.ProxyPort,
		HTTPSProxyPort: opts.HTTPSProxyPort,
		ConfigDir:      opts.ConfigDir,
		MediaDir:       opts.MediaDir,
		TZ:             opts.TZ,
		Network:        DefaultEmbyNetwork,
		InstalledAt:    time.Now().Unix(),
	}); err != nil {
		return err
	}

	probeURL := fmt.Sprintf("http://127.0.0.1:%d/", opts.WebPort)
	appendLog(fmt.Sprintf("Probing QMediaSync WebUI %s...\n", probeURL))
	var probeOK bool
	var lastCode int
	for i := 0; i < 10; i++ {
		probeOK, lastCode = probeLocalHTTP(probeURL)
		if probeOK {
			break
		}
		time.Sleep(1 * time.Second)
	}
	if probeOK {
		appendLog(fmt.Sprintf("QMediaSync WebUI probe OK (status=%d)\n", lastCode))
	} else {
		appendLog(fmt.Sprintf("Warning: QMediaSync WebUI probe returned status=%d (container may still be booting)\n", lastCode))
	}
	appendLog(fmt.Sprintf("QMediaSync ready — WebUI :%d, 302 Proxy :%d (default initial login: admin / admin123; please change after first login).\n", opts.WebPort, opts.ProxyPort))
	return nil
}

func (m *Manager) actionDockerTool(defaultName, action string) error {
	switch action {
	case "start", "stop", "restart":
	default:
		return fmt.Errorf("invalid action: %s", action)
	}
	if runtime.GOOS != "linux" {
		return nil
	}
	out, err := exec.Command("docker", action, defaultName).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (m *Manager) ActionEmby(action string) error {
	name := "emby"
	if meta, ok := m.loadEmbyMeta(); ok && meta.ContainerName != "" {
		name = meta.ContainerName
	}
	return m.actionDockerTool(name, action)
}

func (m *Manager) ActionQMediaSync(action string) error {
	name := "qmediasync"
	if meta, ok := m.loadQMSMeta(); ok && meta.ContainerName != "" {
		name = meta.ContainerName
	}
	return m.actionDockerTool(name, action)
}

func (m *Manager) UninstallEmby(purgeData, purgeMedia bool, appendLog func(string)) error {
	meta, hasMeta := m.loadEmbyMeta()
	name := "emby"
	configDir := defaultEmbyConfigDir
	mediaDir := defaultEmbyMediaDir
	if hasMeta {
		if meta.ContainerName != "" {
			name = meta.ContainerName
		}
		if meta.ConfigDir != "" {
			configDir = meta.ConfigDir
		}
		if meta.MediaDir != "" {
			mediaDir = meta.MediaDir
		}
	}

	if runtime.GOOS != "linux" {
		appendLog(fmt.Sprintf("[win-mock] Uninstalling Emby %s (purge_data=%v, purge_media=%v)\n", name, purgeData, purgeMedia))
		_, _ = m.st.DB.Exec(`DELETE FROM settings WHERE key = ?`, metaKeyEmby)
		return nil
	}

	appendLog(fmt.Sprintf("Removing container %s...\n", name))
	_ = exec.Command("docker", "rm", "-f", name).Run()

	if purgeData {
		if cleanDir, err := validateSafeAbsPath(configDir); err == nil {
			appendLog(fmt.Sprintf("Purging Emby config directory %s...\n", cleanDir))
			_ = os.RemoveAll(cleanDir)
		}
	}
	if purgeMedia {
		if cleanMedia, err := validateSafeAbsPath(mediaDir); err == nil {
			appendLog(fmt.Sprintf("Purging shared media directory %s...\n", cleanMedia))
			_ = os.RemoveAll(cleanMedia)
		}
	}
	// Custom LocalMounts host directories are intentionally never deleted on uninstall.

	_ = exec.Command("docker", "network", "rm", DefaultEmbyNetwork).Run()
	_, _ = m.st.DB.Exec(`DELETE FROM settings WHERE key = ?`, metaKeyEmby)
	appendLog("Emby uninstalled.\n")
	return nil
}

func (m *Manager) UninstallQMediaSync(purgeData, purgeMedia bool, appendLog func(string)) error {
	meta, hasMeta := m.loadQMSMeta()
	name := "qmediasync"
	configDir := defaultQMSConfigDir
	mediaDir := defaultEmbyMediaDir
	if hasMeta {
		if meta.ContainerName != "" {
			name = meta.ContainerName
		}
		if meta.ConfigDir != "" {
			configDir = meta.ConfigDir
		}
		if meta.MediaDir != "" {
			mediaDir = meta.MediaDir
		}
	}

	if runtime.GOOS != "linux" {
		appendLog(fmt.Sprintf("[win-mock] Uninstalling QMediaSync %s (purge_data=%v, purge_media=%v)\n", name, purgeData, purgeMedia))
		_, _ = m.st.DB.Exec(`DELETE FROM settings WHERE key = ?`, metaKeyQMediaSync)
		return nil
	}

	appendLog(fmt.Sprintf("Removing container %s...\n", name))
	_ = exec.Command("docker", "rm", "-f", name).Run()

	if purgeData {
		if cleanDir, err := validateSafeAbsPath(configDir); err == nil {
			appendLog(fmt.Sprintf("Purging QMediaSync config directory %s...\n", cleanDir))
			_ = os.RemoveAll(cleanDir)
		}
	}
	if purgeMedia {
		if cleanMedia, err := validateSafeAbsPath(mediaDir); err == nil {
			appendLog(fmt.Sprintf("Purging shared media directory %s...\n", cleanMedia))
			_ = os.RemoveAll(cleanMedia)
		}
	}
	// Custom LocalMounts host directories are intentionally never deleted on uninstall.

	_ = exec.Command("docker", "network", "rm", DefaultEmbyNetwork).Run()
	_, _ = m.st.DB.Exec(`DELETE FROM settings WHERE key = ?`, metaKeyQMediaSync)
	appendLog("QMediaSync uninstalled.\n")
	return nil
}

func (m *Manager) LogsEmby() (string, error) {
	name := "emby"
	if meta, ok := m.loadEmbyMeta(); ok && meta.ContainerName != "" {
		name = meta.ContainerName
	}
	if runtime.GOOS != "linux" {
		return "[win-mock] emby docker logs unavailable on Windows", nil
	}
	out, err := exec.Command("docker", "logs", "--tail", "150", name).CombinedOutput()
	return string(out), err
}

func (m *Manager) LogsQMediaSync() (string, error) {
	name := "qmediasync"
	if meta, ok := m.loadQMSMeta(); ok && meta.ContainerName != "" {
		name = meta.ContainerName
	}
	if runtime.GOOS != "linux" {
		return "[win-mock] qmediasync docker logs unavailable on Windows", nil
	}
	out, err := exec.Command("docker", "logs", "--tail", "150", name).CombinedOutput()
	return string(out), err
}

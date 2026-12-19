package tools

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/mem"
	"github.com/shirou/gopsutil/v4/process"
	"golang.org/x/crypto/pbkdf2"

	"panel/internal/server/proxyhttp"
	"panel/internal/server/tasks"
	"panel/internal/store"
	"panel/internal/vault"
)

const (
	DefaultQBVersion   = "4.3.9"
	DefaultLTVersion   = "v1.2.20"
	DefaultVertexImage = "lswl/vertex:stable"
	QBManifestRef      = "6f2f83c436d73ac801053de8cb3910f6f57a9e1d"
	qbRawBase          = "https://raw.githubusercontent.com/jerry048/Dedicated-Seedbox/6f2f83c436d73ac801053de8cb3910f6f57a9e1d/Torrent%20Clients/qBittorrent"
)

const (
	metaKeyQB         = "tool_qb_meta"
	passKeyQB         = "tool_qb_pass"
	metaKeyVertex     = "tool_vertex_meta"
	passKeyVertex     = "tool_vertex_pass"
	qbBinaryPath      = "/usr/local/bin/qbittorrent-nox"
	qbSymlinkPath     = "/usr/bin/qbittorrent-nox"
	qbUnitPath        = "/etc/systemd/system/qbittorrent-nox.service"
	qbHomeDir         = "/opt/qbittorrent"
	qbConfPath        = "/opt/qbittorrent/.config/qBittorrent/qBittorrent.conf"
	defaultQBDownload = "/opt/qbittorrent/downloads"
	defaultVertexDir  = "/opt/vertex"
)

var (
	reUsername      = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,32}$`)
	reContainerName = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,48}$`)
)

// QBManifestEntry describes a pinned static qbittorrent-nox build from Dedicated-Seedbox.
type QBManifestEntry struct {
	QBVersion string
	LTVersion string
	Arch      string
	Family    string
	SHA256    string
}

// QBManifest holds all 34 verified qbittorrent-nox builds (17 QB/libtorrent pairs x amd64/arm64).
var QBManifest = []QBManifestEntry{
	{QBVersion: "4.1.9.1", LTVersion: "1_1_14", Arch: "amd64", Family: "legacy_41", SHA256: "b2bfaf0fc31f87ceafff276f004a81ed6179373b84cebf047eb7def9a222e500"},
	{QBVersion: "4.1.9.1", LTVersion: "1_1_14", Arch: "arm64", Family: "legacy_41", SHA256: "2f2376dfc1bf3a4645cc1c7b498ff2f0b18a22a73cd15385171bee0a5649029a"},
	{QBVersion: "4.2.5", LTVersion: "v1.2.20", Arch: "amd64", Family: "classic_pbkdf2", SHA256: "56dee662be42f272e470236b51449c3e9ecb858280901c546f2c0aa42e071a65"},
	{QBVersion: "4.2.5", LTVersion: "v1.2.20", Arch: "arm64", Family: "classic_pbkdf2", SHA256: "63c55d832cf981594455225ff7946345422f3aaeddbae364bd111a7eac8b4ecc"},
	{QBVersion: "4.3.9", LTVersion: "v1.2.20", Arch: "amd64", Family: "classic_pbkdf2", SHA256: "3dabfe162c9177570caa0eddc97b96e82a71c34199f71346c948c97801000b5e"},
	{QBVersion: "4.3.9", LTVersion: "v1.2.20", Arch: "arm64", Family: "classic_pbkdf2", SHA256: "54c398da5b7e33d2c997515805fe183a2dd5b41d32fcae22c5c77042f3a07894"},
	{QBVersion: "4.4.5", LTVersion: "v1.2.20", Arch: "amd64", Family: "modern_pbkdf2", SHA256: "ef2cf244df72022ea35f4eb70295cf532ca52776d04bbfe44e90fefb74594e5e"},
	{QBVersion: "4.4.5", LTVersion: "v1.2.20", Arch: "arm64", Family: "modern_pbkdf2", SHA256: "933dd0d0519f7316062dbc0a022fde7dd85588cae07abba72bea8ac47207ea6a"},
	{QBVersion: "4.4.5", LTVersion: "v2.0.16", Arch: "amd64", Family: "modern_pbkdf2", SHA256: "9ecdead093d83d8459fd77cbb4488f4ea69982211735f2b2f5464b251480fe7a"},
	{QBVersion: "4.4.5", LTVersion: "v2.0.16", Arch: "arm64", Family: "modern_pbkdf2", SHA256: "a29f59871d5d0ae50063799ed431f25715953dbf0bd53d612896a2ad0a9640c3"},
	{QBVersion: "4.5.5", LTVersion: "v1.2.20", Arch: "amd64", Family: "modern_pbkdf2", SHA256: "cb1a5cfd9c647e3ddd393b1b4c96835927ec925ae19248dbb0f7976bd29a0b06"},
	{QBVersion: "4.5.5", LTVersion: "v1.2.20", Arch: "arm64", Family: "modern_pbkdf2", SHA256: "3229b2c926c70744613f9071a11f40c22a789fd9d57be09c462909e174b46078"},
	{QBVersion: "4.5.5", LTVersion: "v2.0.16", Arch: "amd64", Family: "modern_pbkdf2", SHA256: "d33fc6e1297bcea33c99283262a10035f11898e64cb2ed4ad0beed8a26eab668"},
	{QBVersion: "4.5.5", LTVersion: "v2.0.16", Arch: "arm64", Family: "modern_pbkdf2", SHA256: "97b4f57fdf93469e7c75ac7a3219e2a0c0f9bbe19b650ec6600b31884ec1521a"},
	{QBVersion: "4.6.7", LTVersion: "v1.2.20", Arch: "amd64", Family: "modern_pbkdf2", SHA256: "3961ff136886f13332672d3aa63599ec45f929739e7ac9c36fe9a3fde39c85fb"},
	{QBVersion: "4.6.7", LTVersion: "v1.2.20", Arch: "arm64", Family: "modern_pbkdf2", SHA256: "583e2afe3c79ec70be78aec84ef1bfa40024dae3c27858e39f96610f21ab570a"},
	{QBVersion: "4.6.7", LTVersion: "v2.0.16", Arch: "amd64", Family: "modern_pbkdf2", SHA256: "815c76d635d1e733130bf968307a496be1efc7e06badf684c0126a60baf4f959"},
	{QBVersion: "4.6.7", LTVersion: "v2.0.16", Arch: "arm64", Family: "modern_pbkdf2", SHA256: "25f9d47bdee467e76a990f328eb709c1df3b41bb231525d8b4183a50c6ed85ae"},
	{QBVersion: "5.0.5", LTVersion: "v1.2.20", Arch: "amd64", Family: "modern_pbkdf2", SHA256: "69c3e1bda813f77004515024b7026ad563ab804cb31d2fd03658297d4c4f7859"},
	{QBVersion: "5.0.5", LTVersion: "v1.2.20", Arch: "arm64", Family: "modern_pbkdf2", SHA256: "f52d46b46b8fa91c3ec3f9f8ebb4545523c4a65e4321fc3251415aa171c9dbd4"},
	{QBVersion: "5.0.5", LTVersion: "v2.0.16", Arch: "amd64", Family: "modern_pbkdf2", SHA256: "bf2ec2d905dded13bec9d32758812945749612ce72d23029883278eed4167bf9"},
	{QBVersion: "5.0.5", LTVersion: "v2.0.16", Arch: "arm64", Family: "modern_pbkdf2", SHA256: "5c7002db41a92fdff359cc67d693a35ecf2691f5bf89093dc6ca3c4e9e52f525"},
	{QBVersion: "5.1.4", LTVersion: "v1.2.20", Arch: "amd64", Family: "modern_pbkdf2", SHA256: "2151c9bfa2dd4452bd9a12c89a9e0038b2ec1a7aaa548cedf11e2e881ca47179"},
	{QBVersion: "5.1.4", LTVersion: "v1.2.20", Arch: "arm64", Family: "modern_pbkdf2", SHA256: "54381805055bc0dbd33cfeb08e6fd9e8c04c6754ead84a660415dcfb97586db0"},
	{QBVersion: "5.1.4", LTVersion: "v2.0.16", Arch: "amd64", Family: "modern_pbkdf2", SHA256: "713a7ba5a114f9f0270384b11628c714ff6f953d7b8b424e8c4416910cc86757"},
	{QBVersion: "5.1.4", LTVersion: "v2.0.16", Arch: "arm64", Family: "modern_pbkdf2", SHA256: "88c7527376982348ea2219d89ada4a1007e4ea8dc525f5e965491974c112ea5a"},
	{QBVersion: "5.2.4", LTVersion: "v1.2.20", Arch: "amd64", Family: "modern_pbkdf2", SHA256: "234041dc6c7736fac0f6d909dfbec599048d6d03201e1c6ab279c2cea6ff9399"},
	{QBVersion: "5.2.4", LTVersion: "v1.2.20", Arch: "arm64", Family: "modern_pbkdf2", SHA256: "e1ea93ab69029d779e20ab91aa76a5539150bc0576ea1010494f6bd3fbc31991"},
	{QBVersion: "5.2.4", LTVersion: "v2.0.16", Arch: "amd64", Family: "modern_pbkdf2", SHA256: "d6111f8b21c6f36d822c13b4316ea3fb355e0ca4fc3448281b1b495d8e5b8225"},
	{QBVersion: "5.2.4", LTVersion: "v2.0.16", Arch: "arm64", Family: "modern_pbkdf2", SHA256: "db2e35cabe06b787562c0c95ed91d114264627094fefdd6202d994eb98b23131"},
	{QBVersion: "5.3.1", LTVersion: "v1.2.20", Arch: "amd64", Family: "modern_pbkdf2", SHA256: "26edfda0667ea55105aebbb02aa82b22773b3c21a19940a861a72603932801ac"},
	{QBVersion: "5.3.1", LTVersion: "v1.2.20", Arch: "arm64", Family: "modern_pbkdf2", SHA256: "5b0063b24486148433393b059854f4a26e0eeafba6ff87553f527522aab9d996"},
	{QBVersion: "5.3.1", LTVersion: "v2.1.3", Arch: "amd64", Family: "modern_pbkdf2", SHA256: "989d7894bdd48aceb94757a8c1955a5a20a138d452865b6919fd6584cb2b700d"},
	{QBVersion: "5.3.1", LTVersion: "v2.1.3", Arch: "arm64", Family: "modern_pbkdf2", SHA256: "deb0de6152b88192c10a33825631c6c9e33cfba85f0e36211993d54807d0f2a4"},
}

var qbVersionOrder = []string{
	"4.1.9.1", "4.2.5", "4.3.9", "4.4.5", "4.5.5", "4.6.7", "5.0.5", "5.1.4", "5.2.4", "5.3.1",
}

// DownloadURL returns the pinned GitHub raw download URL for this manifest entry.
func (e QBManifestEntry) DownloadURL() string {
	archDir := "x86_64"
	if e.Arch == "arm64" {
		archDir = "ARM64"
	}
	return fmt.Sprintf("%s/%s/qBittorrent-%s%%20-%%20libtorrent-%s/qbittorrent-nox", qbRawBase, archDir, e.QBVersion, e.LTVersion)
}

type QBVersionSpec struct {
	Version            string   `json:"version"`
	LibtorrentVersions []string `json:"libtorrent_versions"`
	Family             string   `json:"family"`
	Recommended        bool     `json:"recommended,omitempty"`
}

type ToolsCatalog struct {
	QBVersions             []QBVersionSpec `json:"qb_versions"`
	DefaultQBVersion       string          `json:"default_qb_version"`
	DefaultLTVersion       string          `json:"default_lt_version"`
	DefaultVertexImage     string          `json:"default_vertex_image"`
	DefaultEmbyImage       string          `json:"default_emby_image"`
	DefaultQMediaSyncImage string          `json:"default_qmediasync_image"`
	DefaultEmbyNetwork     string          `json:"default_emby_network"`
	ManifestRef            string          `json:"manifest_ref"`
	Arch                   string          `json:"arch"`
}

type QBInstallOpts struct {
	QBVersion    string `json:"qb_version"`
	LTVersion    string `json:"libtorrent_version"`
	WebPort      int    `json:"web_port"`
	IncomingPort int    `json:"incoming_port"`
	Username     string `json:"username"`
	Password     string `json:"password"`
	DownloadDir  string `json:"download_dir"`
	CacheMiB     int    `json:"cache_mib"`
}

type VertexInstallOpts struct {
	ContainerName      string `json:"container_name"`
	Image              string `json:"image"`
	Port               int    `json:"port"`
	DataDir            string `json:"data_dir"`
	Username           string `json:"username"`
	Password           string `json:"password"`
	TZ                 string `json:"tz"`
	RestoreZipURL      string `json:"restore_zip_url"`
	RestoreZipPassword string `json:"restore_zip_password"`
	PurgeData          bool   `json:"purge_data,omitempty"`
}

type qbMeta struct {
	Version      string `json:"version"`
	LTVersion    string `json:"libtorrent_version"`
	WebPort      int    `json:"web_port"`
	IncomingPort int    `json:"incoming_port"`
	Username     string `json:"username"`
	DownloadDir  string `json:"download_dir"`
	CacheMiB     int    `json:"cache_mib"`
	InstalledAt  int64  `json:"installed_at"`
}

type vertexMeta struct {
	ContainerName string `json:"container_name"`
	Image         string `json:"image"`
	Port          int    `json:"port"`
	DataDir       string `json:"data_dir"`
	Username      string `json:"username"`
	TZ            string `json:"tz"`
	InstalledAt   int64  `json:"installed_at"`
}

type QBStatus struct {
	Installed           bool    `json:"installed"`
	Running             bool    `json:"running"`
	ServiceState        string  `json:"service_state"`
	SubState            string  `json:"sub_state"`
	Version             string  `json:"version"`
	DetectedVersion     string  `json:"detected_version"`
	LTVersion           string  `json:"libtorrent_version"`
	WebPort             int     `json:"web_port"`
	IncomingPort        int     `json:"incoming_port"`
	Username            string  `json:"username"`
	DownloadDir         string  `json:"download_dir"`
	CacheMiB            int     `json:"cache_mib"`
	PID                 int32   `json:"pid"`
	CPUPct              float64 `json:"cpu_pct"`
	MemBytes            uint64  `json:"mem_bytes"`
	Uptime              string  `json:"uptime"`
	InstalledAt         int64   `json:"installed_at"`
	HasPassword         bool    `json:"has_password"`
	APIOK               bool    `json:"api_ok"`
	DLSpeed             int64   `json:"dl_speed"`
	UPSpeed             int64   `json:"up_speed"`
	DLTotal             int64   `json:"dl_total"`
	UPTotal             int64   `json:"up_total"`
	DHTNodes            int64   `json:"dht_nodes"`
	ConnectionStatus    string  `json:"connection_status"`
	TorrentsTotal       int     `json:"torrents_total"`
	TorrentsDownloading int     `json:"torrents_downloading"`
	TorrentsSeeding     int     `json:"torrents_seeding"`
	TorrentsPaused      int     `json:"torrents_paused"`
}

type VertexStatus struct {
	Installed      bool    `json:"installed"`
	Running        bool    `json:"running"`
	ContainerState string  `json:"container_state"`
	ContainerName  string  `json:"container_name"`
	Image          string  `json:"image"`
	Port           int     `json:"port"`
	DataDir        string  `json:"data_dir"`
	Username       string  `json:"username"`
	TZ             string  `json:"tz"`
	CPUPct         float64 `json:"cpu_pct"`
	MemBytes       uint64  `json:"mem_bytes"`
	MemUsageText   string  `json:"mem_usage_text"`
	StartedAt      string  `json:"started_at"`
	InstalledAt    int64   `json:"installed_at"`
	HasPassword    bool    `json:"has_password"`
	HTTPOK         bool    `json:"http_ok"`
	HTTPStatus     int     `json:"http_status"`
}

type ToolsStatus struct {
	QB              QBStatus         `json:"qbittorrent"`
	Vertex          VertexStatus     `json:"vertex"`
	Emby            EmbyStatus       `json:"emby"`
	QMediaSync      QMediaSyncStatus `json:"qmediasync"`
	DockerInstalled bool             `json:"docker_installed"`
	DRIAvailable    bool             `json:"dri_available"`
	HostIP          string           `json:"host_ip"`
	TotalMemMiB     uint64           `json:"total_mem_mib"`
	Arch            string           `json:"arch"`
}

// Manager manages qBittorrent, Vertex, NodeQuality, and iperf3 tools.
type Manager struct {
	st         *store.Store
	nqMu       sync.Mutex
	nqCancels  map[string]context.CancelFunc
	nqTargets  map[string]string
	ipfMu      sync.Mutex
	ipfCancels map[string]context.CancelFunc
	ipfSources map[string]string
	ipfSrvBusy map[string]bool
	ipfPubBusy bool
	ipfPubOnce sync.Once
	stopCh     chan struct{}
	stopOnce   sync.Once
}

func NewManager(st *store.Store) *Manager {
	m := &Manager{
		st:         st,
		nqCancels:  make(map[string]context.CancelFunc),
		nqTargets:  make(map[string]string),
		ipfCancels: make(map[string]context.CancelFunc),
		ipfSources: make(map[string]string),
		ipfSrvBusy: make(map[string]bool),
		stopCh:     make(chan struct{}),
	}
	m.MarkInterruptedNodeQualityRuns()
	m.MarkInterruptedIperf3Runs()
	return m
}

func (m *Manager) Stop() {
	m.stopOnce.Do(func() {
		if m.stopCh != nil {
			close(m.stopCh)
		}
	})
}

func normalizeArch(a string) string {
	switch a {
	case "amd64", "arm64":
		return a
	default:
		return "amd64"
	}
}

func LookupManifest(qbVersion, ltVersion, arch string) (QBManifestEntry, bool) {
	for _, e := range QBManifest {
		if e.QBVersion == qbVersion && e.LTVersion == ltVersion && e.Arch == arch {
			return e, true
		}
	}
	return QBManifestEntry{}, false
}

// Catalog returns all supported qBittorrent/libtorrent pairs and defaults.
func (m *Manager) Catalog() ToolsCatalog {
	arch := normalizeArch(runtime.GOARCH)
	specs := make([]QBVersionSpec, 0, len(qbVersionOrder))
	for _, ver := range qbVersionOrder {
		var lts []string
		family := ""
		for _, e := range QBManifest {
			if e.QBVersion == ver && e.Arch == arch {
				lts = append(lts, e.LTVersion)
				family = e.Family
			}
		}
		specs = append(specs, QBVersionSpec{
			Version:            ver,
			LibtorrentVersions: lts,
			Family:             family,
			Recommended:        ver == DefaultQBVersion,
		})
	}
	return ToolsCatalog{
		QBVersions:             specs,
		DefaultQBVersion:       DefaultQBVersion,
		DefaultLTVersion:       DefaultLTVersion,
		DefaultVertexImage:     DefaultVertexImage,
		DefaultEmbyImage:       DefaultEmbyImage,
		DefaultQMediaSyncImage: DefaultQMediaSyncImage,
		DefaultEmbyNetwork:     DefaultEmbyNetwork,
		ManifestRef:            QBManifestRef,
		Arch:                   runtime.GOARCH,
	}
}

func validateSafeAbsPath(p string) (string, error) {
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
	case "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64", "/opt", "/proc", "/root", "/run", "/sbin", "/sys", "/tmp", "/usr", "/var":
		return "", fmt.Errorf("refusing system root directory: %s", cleaned)
	}
	return cleaned, nil
}

func validateSafePurgeDir(p string) (string, error) {
	cleaned, err := validateSafeAbsPath(p)
	if err != nil {
		return "", err
	}
	switch cleaned {
	case "/opt/panel", "/var/lib/panel", "/var/lib", "/var/run", "/media", "/mnt", "/srv", "/data":
		return "", fmt.Errorf("refusing broad/sensitive directory for purge: %s", cleaned)
	}
	return cleaned, nil
}

func isSameOrSubpath(parent, child string) bool {
	p := path.Clean(parent)
	c := path.Clean(child)
	return c == p || strings.HasPrefix(c, p+"/")
}

func removeDirEntries(dir string) error {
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

func purgeDirContents(rawDir string) error {
	cleanDir, err := validateSafePurgeDir(rawDir)
	if err != nil {
		return err
	}
	return removeDirEntries(cleanDir)
}

func validateNoShellMeta(val, field string) error {
	if strings.ContainsAny(val, " \t\r\n;|&$`<>\"'\\") {
		return fmt.Errorf("%s contains unsafe characters", field)
	}
	return nil
}

// ValidateQBInstall validates and fills defaults for qBittorrent deployment options.
func ValidateQBInstall(opts *QBInstallOpts, arch string) (QBManifestEntry, error) {
	if opts == nil {
		return QBManifestEntry{}, errors.New("options required")
	}
	opts.QBVersion = strings.TrimSpace(opts.QBVersion)
	opts.LTVersion = strings.TrimSpace(opts.LTVersion)
	opts.Username = strings.TrimSpace(opts.Username)
	opts.DownloadDir = strings.TrimSpace(opts.DownloadDir)

	if opts.QBVersion == "" {
		opts.QBVersion = DefaultQBVersion
	}
	if opts.LTVersion == "" {
		if opts.QBVersion == DefaultQBVersion {
			opts.LTVersion = DefaultLTVersion
		} else {
			for _, e := range QBManifest {
				if e.QBVersion == opts.QBVersion && e.Arch == arch {
					opts.LTVersion = e.LTVersion
					break
				}
			}
		}
	}
	if opts.WebPort == 0 {
		opts.WebPort = 8080
	}
	if opts.IncomingPort == 0 {
		opts.IncomingPort = 6881
	}
	if opts.Username == "" {
		opts.Username = "admin"
	}
	if opts.DownloadDir == "" {
		opts.DownloadDir = defaultQBDownload
	}
	if opts.CacheMiB == 0 {
		opts.CacheMiB = 256
	}

	if arch != "amd64" && arch != "arm64" {
		return QBManifestEntry{}, fmt.Errorf("unsupported CPU architecture: %s (requires amd64 or arm64)", arch)
	}
	entry, ok := LookupManifest(opts.QBVersion, opts.LTVersion, arch)
	if !ok {
		return QBManifestEntry{}, fmt.Errorf("unsupported qBittorrent %s / libtorrent %s for %s", opts.QBVersion, opts.LTVersion, arch)
	}
	if opts.WebPort < 1024 || opts.WebPort > 65535 {
		return QBManifestEntry{}, fmt.Errorf("web_port must be in 1024..65535")
	}
	if opts.IncomingPort < 1024 || opts.IncomingPort > 65535 {
		return QBManifestEntry{}, fmt.Errorf("incoming_port must be in 1024..65535")
	}
	if opts.WebPort == opts.IncomingPort {
		return QBManifestEntry{}, errors.New("web_port and incoming_port must differ")
	}
	if !reUsername.MatchString(opts.Username) {
		return QBManifestEntry{}, errors.New("username must match ^[a-zA-Z0-9._-]{1,32}$")
	}
	cleanDir, err := validateSafeAbsPath(opts.DownloadDir)
	if err != nil {
		return QBManifestEntry{}, fmt.Errorf("download_dir: %w", err)
	}
	opts.DownloadDir = cleanDir
	if opts.CacheMiB < 16 {
		opts.CacheMiB = 16
	} else if opts.CacheMiB > 65536 {
		opts.CacheMiB = 65536
	}
	return entry, nil
}

// ValidateVertexInstall validates and fills defaults for Vertex Docker deployment options.
func ValidateVertexInstall(opts *VertexInstallOpts) error {
	if opts == nil {
		return errors.New("options required")
	}
	opts.ContainerName = strings.TrimSpace(opts.ContainerName)
	opts.Image = strings.TrimSpace(opts.Image)
	opts.DataDir = strings.TrimSpace(opts.DataDir)
	opts.Username = strings.TrimSpace(opts.Username)
	opts.TZ = strings.TrimSpace(opts.TZ)
	opts.RestoreZipURL = strings.TrimSpace(opts.RestoreZipURL)

	if opts.ContainerName == "" {
		opts.ContainerName = "vertex"
	}
	if opts.Image == "" {
		opts.Image = DefaultVertexImage
	}
	if opts.Port == 0 {
		opts.Port = 3000
	}
	if opts.DataDir == "" {
		opts.DataDir = defaultVertexDir
	}
	if opts.Username == "" {
		opts.Username = "admin"
	}
	if opts.TZ == "" {
		opts.TZ = "Asia/Shanghai"
	}

	if !reContainerName.MatchString(opts.ContainerName) {
		return errors.New("container_name must match ^[a-zA-Z0-9_-]{1,48}$")
	}
	if err := validateNoShellMeta(opts.Image, "image"); err != nil {
		return err
	}
	if opts.Port < 1024 || opts.Port > 65535 {
		return errors.New("port must be in 1024..65535")
	}
	cleanDir, err := validateSafeAbsPath(opts.DataDir)
	if err != nil {
		return fmt.Errorf("data_dir: %w", err)
	}
	if opts.PurgeData {
		if _, err := validateSafePurgeDir(cleanDir); err != nil {
			return fmt.Errorf("data_dir: %w", err)
		}
	}
	opts.DataDir = cleanDir
	if !reUsername.MatchString(opts.Username) {
		return errors.New("username must match ^[a-zA-Z0-9._-]{1,32}$")
	}
	if err := validateNoShellMeta(opts.TZ, "tz"); err != nil {
		return err
	}
	if opts.RestoreZipURL != "" {
		u, err := url.Parse(opts.RestoreZipURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("restore_zip_url must be a valid http(s) URL")
		}
	}
	return nil
}

// HashQBPassword generates the version-appropriate qBittorrent WebUI password config line.
func HashQBPassword(family, password string) (string, error) {
	if password == "" {
		return "", errors.New("password cannot be empty")
	}
	if family == "legacy_41" {
		sum := md5.Sum([]byte(password))
		return fmt.Sprintf(`WebUI\Password_ha1=@ByteArray(%s)`, hex.EncodeToString(sum[:])), nil
	}
	salt := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", err
	}
	dk := pbkdf2.Key([]byte(password), salt, 100000, 64, sha512.New)
	return fmt.Sprintf(`WebUI\Password_PBKDF2="@ByteArray(%s:%s)"`,
		base64.StdEncoding.EncodeToString(salt),
		base64.StdEncoding.EncodeToString(dk)), nil
}

// RenderQBConfig renders qBittorrent.conf for all supported version families (4.1.9.1 through 5.3.1).
func RenderQBConfig(family, qbVersion string, opts QBInstallOpts, passLine string) string {
	var b strings.Builder
	b.WriteString("[LegalNotice]\nAccepted=true\n\n")

	switch {
	case family == "legacy_41" || family == "classic_pbkdf2":
		b.WriteString("[Preferences]\n")
		b.WriteString("WebUI\\Enabled=true\n")
		b.WriteString(fmt.Sprintf("WebUI\\Port=%d\n", opts.WebPort))
		b.WriteString(fmt.Sprintf("WebUI\\Username=%s\n", opts.Username))
		b.WriteString(passLine + "\n")
		b.WriteString("WebUI\\HostHeaderValidation=false\n")
		b.WriteString("WebUI\\LocalHostAuth=false\n")
		b.WriteString(fmt.Sprintf("Connection\\PortRangeMin=%d\n", opts.IncomingPort))
		b.WriteString(fmt.Sprintf("Downloads\\SavePath=%s\n", opts.DownloadDir))
		b.WriteString(fmt.Sprintf("Downloads\\DiskWriteCacheSize=%d\n", opts.CacheMiB))
	case strings.HasPrefix(qbVersion, "5.3."):
		b.WriteString("[Application]\n")
		b.WriteString(fmt.Sprintf("MemoryWorkingSetLimit=%d\n\n", opts.CacheMiB))
		b.WriteString("[BitTorrent]\n")
		b.WriteString(fmt.Sprintf("Session\\DefaultSavePath=%s\n", opts.DownloadDir))
		b.WriteString(fmt.Sprintf("Session\\Port=%d\n\n", opts.IncomingPort))
		b.WriteString("[WebUI]\n")
		b.WriteString("Enabled=true\n")
		b.WriteString(fmt.Sprintf("Port=%d\n", opts.WebPort))
		b.WriteString(fmt.Sprintf("Username=%s\n", opts.Username))
		b.WriteString(strings.TrimPrefix(passLine, "WebUI\\") + "\n")
		b.WriteString("HostHeaderValidation=false\n")
		b.WriteString("LocalHostAuth=false\n")
	default:
		b.WriteString("[Application]\n")
		b.WriteString(fmt.Sprintf("MemoryWorkingSetLimit=%d\n\n", opts.CacheMiB))
		b.WriteString("[BitTorrent]\n")
		b.WriteString(fmt.Sprintf("Session\\DefaultSavePath=%s\n", opts.DownloadDir))
		b.WriteString(fmt.Sprintf("Session\\Port=%d\n\n", opts.IncomingPort))
		b.WriteString("[Preferences]\n")
		b.WriteString("WebUI\\Enabled=true\n")
		b.WriteString(fmt.Sprintf("WebUI\\Port=%d\n", opts.WebPort))
		b.WriteString(fmt.Sprintf("WebUI\\Username=%s\n", opts.Username))
		b.WriteString(passLine + "\n")
		b.WriteString("WebUI\\HostHeaderValidation=false\n")
		b.WriteString("WebUI\\LocalHostAuth=false\n")
	}
	return b.String()
}

func md5HexLower(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

func (m *Manager) loadQBMeta() (qbMeta, bool) {
	raw := strings.TrimSpace(m.st.GetSetting(metaKeyQB))
	if raw == "" {
		return qbMeta{}, false
	}
	var meta qbMeta
	if err := json.Unmarshal([]byte(raw), &meta); err != nil {
		return qbMeta{}, false
	}
	return meta, true
}

func (m *Manager) saveQBMeta(meta qbMeta) error {
	b, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	return m.st.SetSetting(metaKeyQB, string(b), false)
}

func (m *Manager) loadVertexMeta() (vertexMeta, bool) {
	raw := strings.TrimSpace(m.st.GetSetting(metaKeyVertex))
	if raw == "" {
		return vertexMeta{}, false
	}
	var meta vertexMeta
	if err := json.Unmarshal([]byte(raw), &meta); err != nil {
		return vertexMeta{}, false
	}
	return meta, true
}

func (m *Manager) saveVertexMeta(meta vertexMeta) error {
	b, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	return m.st.SetSetting(metaKeyVertex, string(b), false)
}

func (m *Manager) localHostIP() string {
	var ip string
	_ = m.st.DB.QueryRow(`SELECT public_ip FROM nodes WHERE is_local=1 LIMIT 1`).Scan(&ip)
	return strings.TrimSpace(ip)
}

func dockerAvailable() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	if _, err := exec.LookPath("docker"); err != nil {
		return false
	}
	_, err := os.Stat("/var/run/docker.sock")
	return err == nil
}

// Status returns combined live telemetry for qBittorrent and Vertex.
func (m *Manager) Status() ToolsStatus {
	var totalMiB uint64
	if vm, err := mem.VirtualMemory(); err == nil && vm != nil {
		totalMiB = vm.Total / (1024 * 1024)
	}

	out := ToolsStatus{
		DockerInstalled: dockerAvailable(),
		DRIAvailable:    driAvailable(),
		HostIP:          m.localHostIP(),
		TotalMemMiB:     totalMiB,
		Arch:            runtime.GOARCH,
	}

	qbMetaVal, hasQBMeta := m.loadQBMeta()
	qbPass := m.st.GetSetting(passKeyQB)
	out.QB = QBStatus{
		Version:      qbMetaVal.Version,
		LTVersion:    qbMetaVal.LTVersion,
		WebPort:      qbMetaVal.WebPort,
		IncomingPort: qbMetaVal.IncomingPort,
		Username:     qbMetaVal.Username,
		DownloadDir:  qbMetaVal.DownloadDir,
		CacheMiB:     qbMetaVal.CacheMiB,
		InstalledAt:  qbMetaVal.InstalledAt,
		HasPassword:  qbPass != "",
		ServiceState: "not_installed",
	}

	vMetaVal, hasVMeta := m.loadVertexMeta()
	vPass := m.st.GetSetting(passKeyVertex)
	if !hasVMeta {
		vMetaVal.ContainerName = "vertex"
		vMetaVal.Image = DefaultVertexImage
		vMetaVal.Port = 3000
		vMetaVal.DataDir = defaultVertexDir
		vMetaVal.Username = "admin"
		vMetaVal.TZ = "Asia/Shanghai"
	}
	out.Vertex = VertexStatus{
		ContainerName:  vMetaVal.ContainerName,
		Image:          vMetaVal.Image,
		Port:           vMetaVal.Port,
		DataDir:        vMetaVal.DataDir,
		Username:       vMetaVal.Username,
		TZ:             vMetaVal.TZ,
		InstalledAt:    vMetaVal.InstalledAt,
		HasPassword:    vPass != "",
		ContainerState: "not_installed",
	}

	embySt, hasEmbyMeta := m.defaultEmbyStatus()
	out.Emby = embySt
	qmsSt, hasQMSMeta := m.defaultQMSStatus()
	out.QMediaSync = qmsSt

	if runtime.GOOS != "linux" {
		if hasQBMeta {
			out.QB.Installed = true
			out.QB.ServiceState = "stopped"
		}
		if hasVMeta {
			out.Vertex.Installed = true
			out.Vertex.ContainerState = "stopped"
		}
		if hasEmbyMeta {
			out.Emby.Installed = true
			out.Emby.ContainerState = "stopped"
		}
		if hasQMSMeta {
			out.QMediaSync.Installed = true
			out.QMediaSync.ContainerState = "stopped"
		}
		return out
	}

	var wg sync.WaitGroup
	wg.Add(4)
	go func() {
		defer wg.Done()
		m.fillQBStatus(&out.QB, qbPass)
	}()
	go func() {
		defer wg.Done()
		m.fillVertexStatus(&out.Vertex)
	}()
	go func() {
		defer wg.Done()
		m.fillEmbyStatus(&out.Emby)
	}()
	go func() {
		defer wg.Done()
		m.fillQMSStatus(&out.QMediaSync)
	}()
	wg.Wait()
	return out
}

func (m *Manager) fillQBStatus(st *QBStatus, qbPass string) {
	_, binErr := os.Stat(qbBinaryPath)
	_, unitErr := os.Stat(qbUnitPath)
	if binErr != nil && unitErr != nil {
		return
	}
	st.Installed = true
	st.ServiceState = "stopped"

	if binErr == nil {
		if b, err := exec.Command(qbBinaryPath, "--version").Output(); err == nil {
			line := strings.TrimSpace(string(b))
			fields := strings.Fields(line)
			if len(fields) > 0 {
				last := strings.TrimPrefix(fields[len(fields)-1], "v")
				st.DetectedVersion = last
				if st.Version == "" {
					st.Version = last
				}
			}
		}
	}

	if out, err := exec.Command("systemctl", "show", "qbittorrent-nox",
		"--property=ActiveState,SubState,MainPID,MemoryCurrent,ActiveEnterTimestamp", "--no-page").Output(); err == nil {
		var enterTS string
		for _, line := range strings.Split(string(out), "\n") {
			k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
			if !ok {
				continue
			}
			switch k {
			case "ActiveState":
				if v != "" {
					st.ServiceState = v
				}
			case "SubState":
				st.SubState = v
			case "MainPID":
				if p, err := strconv.ParseInt(v, 10, 32); err == nil && p > 0 {
					st.PID = int32(p)
				}
			case "MemoryCurrent":
				if memVal, err := strconv.ParseUint(v, 10, 64); err == nil && memVal < (1<<60) {
					st.MemBytes = memVal
				}
			case "ActiveEnterTimestamp":
				enterTS = v
			}
		}
		st.Running = st.ServiceState == "active"
		if st.Running && enterTS != "" {
			if parsed, err := parseSystemdTime(enterTS); err == nil {
				st.Uptime = formatDurationShort(time.Since(parsed))
			}
		}
	}

	if st.Running && st.PID > 0 {
		if p, err := process.NewProcess(st.PID); err == nil {
			if cpuPct, err := p.CPUPercent(); err == nil {
				st.CPUPct = cpuPct
			}
			if mi, err := p.MemoryInfo(); err == nil && mi != nil && mi.RSS > 0 {
				st.MemBytes = mi.RSS
			}
		}
	}

	if st.Running && st.WebPort > 0 && st.Username != "" && qbPass != "" {
		m.queryQBWebAPI(st, qbPass)
	}
}

func (m *Manager) queryQBWebAPI(st *QBStatus, qbPass string) {
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Timeout: 2 * time.Second, Jar: jar}
	base := fmt.Sprintf("http://127.0.0.1:%d", st.WebPort)

	form := url.Values{}
	form.Set("username", st.Username)
	form.Set("password", qbPass)
	req, err := http.NewRequest(http.MethodPost, base+"/api/v2/auth/login", strings.NewReader(form.Encode()))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Referer", base)
	req.Header.Set("Origin", base)

	resp, err := client.Do(req)
	if err != nil {
		return
	}
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(bodyBytes), "Ok.") {
		return
	}
	st.APIOK = true

	if trResp, err := client.Get(base + "/api/v2/transfer/info"); err == nil {
		defer trResp.Body.Close()
		if trResp.StatusCode == 200 {
			var tr struct {
				DLInfoSpeed      int64  `json:"dl_info_speed"`
				UPInfoSpeed      int64  `json:"up_info_speed"`
				DLInfoData       int64  `json:"dl_info_data"`
				UPInfoData       int64  `json:"up_info_data"`
				DHTNodes         int64  `json:"dht_nodes"`
				ConnectionStatus string `json:"connection_status"`
			}
			if json.NewDecoder(io.LimitReader(trResp.Body, 16384)).Decode(&tr) == nil {
				st.DLSpeed = tr.DLInfoSpeed
				st.UPSpeed = tr.UPInfoSpeed
				st.DLTotal = tr.DLInfoData
				st.UPTotal = tr.UPInfoData
				st.DHTNodes = tr.DHTNodes
				st.ConnectionStatus = tr.ConnectionStatus
			}
		}
	}

	if listResp, err := client.Get(base + "/api/v2/torrents/info"); err == nil {
		defer listResp.Body.Close()
		if listResp.StatusCode == 200 {
			var items []struct {
				State string `json:"state"`
			}
			if json.NewDecoder(io.LimitReader(listResp.Body, 4*1024*1024)).Decode(&items) == nil {
				st.TorrentsTotal = len(items)
				for _, it := range items {
					switch it.State {
					case "downloading", "metaDL", "forcedDL", "stalledDL", "checkingDL", "allocating", "queuedDL":
						st.TorrentsDownloading++
					case "uploading", "forcedUP", "stalledUP", "checkingUP", "queuedUP":
						st.TorrentsSeeding++
					case "pausedDL", "pausedUP", "stoppedDL", "stoppedUP":
						st.TorrentsPaused++
					}
				}
			}
		}
	}
}

func (m *Manager) fillVertexStatus(st *VertexStatus) {
	if !dockerAvailable() || st.ContainerName == "" {
		return
	}
	out, err := exec.Command("docker", "inspect", st.ContainerName,
		"--format", "{{.State.Running}}|{{.State.Status}}|{{.State.StartedAt}}|{{.Config.Image}}").Output()
	if err != nil {
		return
	}
	parts := strings.Split(strings.TrimSpace(string(out)), "|")
	if len(parts) < 4 {
		return
	}
	st.Installed = true
	st.ContainerState = parts[1]
	st.Running = parts[0] == "true" && st.ContainerState == "running"
	st.StartedAt = parts[2]
	if parts[3] != "" {
		st.Image = parts[3]
	}

	if !st.Running {
		return
	}
	if statOut, err := exec.Command("docker", "stats", "--no-stream", "--format", "{{.CPUPerc}}|{{.MemUsage}}", st.ContainerName).Output(); err == nil {
		sp := strings.Split(strings.TrimSpace(string(statOut)), "|")
		if len(sp) >= 1 {
			cpuStr := strings.TrimSuffix(strings.TrimSpace(sp[0]), "%")
			if v, err := strconv.ParseFloat(cpuStr, 64); err == nil {
				st.CPUPct = v
			}
		}
		if len(sp) >= 2 {
			st.MemUsageText = strings.TrimSpace(sp[1])
			usedPart, _, _ := strings.Cut(st.MemUsageText, "/")
			st.MemBytes = parseHumanMemBytes(usedPart)
		}
	}

	if st.Port > 0 {
		client := &http.Client{Timeout: 2 * time.Second}
		resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/", st.Port))
		if err == nil {
			resp.Body.Close()
			st.HTTPStatus = resp.StatusCode
			st.HTTPOK = resp.StatusCode >= 200 && resp.StatusCode < 400
		}
	}
}

func parseHumanMemBytes(s string) uint64 {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0
	}
	var numStr strings.Builder
	var unitStr strings.Builder
	for _, r := range s {
		if (r >= '0' && r <= '9') || r == '.' {
			numStr.WriteRune(r)
		} else if r != ' ' {
			unitStr.WriteRune(r)
		}
	}
	val, err := strconv.ParseFloat(numStr.String(), 64)
	if err != nil {
		return 0
	}
	switch strings.ToLower(unitStr.String()) {
	case "b":
		return uint64(val)
	case "kib", "kb":
		return uint64(val * 1024)
	case "mib", "mb":
		return uint64(val * 1024 * 1024)
	case "gib", "gb":
		return uint64(val * 1024 * 1024 * 1024)
	default:
		return uint64(val)
	}
}

func parseSystemdTime(s string) (time.Time, error) {
	layouts := []string{
		"Mon 2006-01-02 15:04:05 MST",
		"Mon 2006-01-02 15:04:05 -0700",
		"2006-01-02 15:04:05 MST",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, strings.TrimSpace(s)); err == nil {
			return t, nil
		}
	}
	return time.Time{}, errors.New("unrecognized timestamp")
}

func formatDurationShort(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	secs := int64(d.Seconds())
	days := secs / 86400
	hours := (secs % 86400) / 3600
	mins := (secs % 3600) / 60
	if days > 0 {
		return fmt.Sprintf("%dd %dh", days, hours)
	}
	if hours > 0 {
		return fmt.Sprintf("%dh %dm", hours, mins)
	}
	return fmt.Sprintf("%dm", mins)
}

func (m *Manager) downloadFileVerified(urls []string, destPath, expectedSHA256 string, appendLog func(string)) error {
	client := proxyhttp.Client(m.st, 10*time.Minute)
	var lastErr error
	for _, u := range urls {
		if err := downloadSingleVerified(client, u, destPath, expectedSHA256, appendLog); err != nil {
			lastErr = err
			appendLog(err.Error() + "\n")
			continue
		}
		return nil
	}
	if lastErr == nil {
		lastErr = errors.New("all download URLs failed")
	}
	return lastErr
}

func downloadSingleVerified(client *http.Client, u, destPath, expectedSHA256 string, appendLog func(string)) error {
	appendLog(fmt.Sprintf("Downloading: %s\n", u))
	resp, err := client.Get(u)
	if err != nil {
		return fmt.Errorf("download error: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d from %s", resp.StatusCode, u)
	}

	f, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}

	h := sha256.New()
	mw := io.MultiWriter(f, h)
	buf := make([]byte, 64*1024)
	var total int64
	var nextLog int64 = 5 * 1024 * 1024
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := mw.Write(buf[:n]); werr != nil {
				f.Close()
				_ = os.Remove(destPath)
				return werr
			}
			total += int64(n)
			if total >= nextLog {
				appendLog(fmt.Sprintf("Downloaded %.1f MiB...\n", float64(total)/(1024*1024)))
				nextLog += 5 * 1024 * 1024
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			f.Close()
			_ = os.Remove(destPath)
			return rerr
		}
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(destPath)
		return err
	}

	gotSHA := hex.EncodeToString(h.Sum(nil))
	if expectedSHA256 != "" {
		if !strings.EqualFold(gotSHA, expectedSHA256) {
			_ = os.Remove(destPath)
			return fmt.Errorf("SHA-256 mismatch: expected %s, got %s", expectedSHA256, gotSHA)
		}
		appendLog(fmt.Sprintf("SHA-256 verified OK: %s (%.1f MiB)\n", gotSHA, float64(total)/(1024*1024)))
	} else {
		appendLog(fmt.Sprintf("Download complete (%.1f MiB)\n", float64(total)/(1024*1024)))
	}
	return nil
}

// InstallQB deploys or switches qBittorrent-nox using a pinned Dedicated-Seedbox static binary with SHA-256 verification.
func (m *Manager) InstallQB(opts QBInstallOpts, appendLog func(string)) error {
	entry, err := ValidateQBInstall(&opts, runtime.GOARCH)
	if err != nil {
		return err
	}

	pass := opts.Password
	if pass == "" {
		pass = m.st.GetSetting(passKeyQB)
	}
	if pass == "" {
		pass = vault.RandomHex(8)
	}

	if runtime.GOOS != "linux" {
		appendLog(fmt.Sprintf("[win-mock] Deploying qBittorrent %s (%s) on :%d\n", opts.QBVersion, opts.LTVersion, opts.WebPort))
		_ = m.saveQBMeta(qbMeta{
			Version:      opts.QBVersion,
			LTVersion:    opts.LTVersion,
			WebPort:      opts.WebPort,
			IncomingPort: opts.IncomingPort,
			Username:     opts.Username,
			DownloadDir:  opts.DownloadDir,
			CacheMiB:     opts.CacheMiB,
			InstalledAt:  time.Now().Unix(),
		})
		_ = m.st.SetSetting(passKeyQB, pass, true)
		appendLog("[win-mock] qBittorrent deployed\n")
		return nil
	}

	appendLog(fmt.Sprintf("Deploying qBittorrent %s (libtorrent %s, arch %s)...\n", entry.QBVersion, entry.LTVersion, entry.Arch))
	if err := exec.Command("id", "-u", "qbittorrent").Run(); err != nil {
		appendLog("Creating system user qbittorrent...\n")
		if err := tasks.RunCmdStream("useradd", []string{
			"--system", "--home-dir", qbHomeDir, "--create-home", "--shell", "/usr/sbin/nologin", "qbittorrent",
		}, appendLog); err != nil {
			return fmt.Errorf("create qbittorrent user: %w", err)
		}
	}

	if err := os.MkdirAll(filepath.Dir(qbConfPath), 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(opts.DownloadDir, 0o755); err != nil {
		return err
	}

	rawURL := entry.DownloadURL()
	urls := []string{rawURL}
	if m.st.GetSetting("network_region") == "cn" {
		urls = []string{"https://ghfast.top/" + rawURL, rawURL}
	}
	tmpFile, err := os.CreateTemp("", "panel-qb-*.dl")
	if err != nil {
		return err
	}
	tmpBin := tmpFile.Name()
	_ = tmpFile.Close()
	defer os.Remove(tmpBin)
	if err := m.downloadFileVerified(urls, tmpBin, entry.SHA256, appendLog); err != nil {
		return err
	}

	_ = exec.Command("systemctl", "stop", "qbittorrent-nox").Run()

	if err := copyFileAtomic(tmpBin, qbBinaryPath, 0o755); err != nil {
		return fmt.Errorf("install binary: %w", err)
	}
	_ = os.Remove(qbSymlinkPath)
	_ = os.Symlink(qbBinaryPath, qbSymlinkPath)

	passLine, err := HashQBPassword(entry.Family, pass)
	if err != nil {
		return err
	}
	confText := RenderQBConfig(entry.Family, entry.QBVersion, opts, passLine)
	if err := os.WriteFile(qbConfPath, []byte(confText), 0o600); err != nil {
		return fmt.Errorf("write config: %w", err)
	}
	appendLog(fmt.Sprintf("Wrote config %s (family=%s, web_port=%d, cache=%dMiB)\n", qbConfPath, entry.Family, opts.WebPort, opts.CacheMiB))

	unitText := fmt.Sprintf(`[Unit]
Description=qBittorrent-nox daemon (managed by Panel)
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
Type=simple
User=qbittorrent
Group=qbittorrent
Environment=HOME=%s
ExecStart=%s
LimitNOFILE=1048576
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
`, qbHomeDir, qbBinaryPath)
	if err := os.WriteFile(qbUnitPath, []byte(unitText), 0o644); err != nil {
		return fmt.Errorf("write systemd unit: %w", err)
	}

	if err := tasks.RunCmdStream("chown", []string{"-R", "qbittorrent:qbittorrent", qbHomeDir, opts.DownloadDir}, appendLog); err != nil {
		return fmt.Errorf("chown dirs: %w", err)
	}
	if err := tasks.RunCmdStream("systemctl", []string{"daemon-reload"}, appendLog); err != nil {
		return err
	}
	if err := tasks.RunCmdStream("systemctl", []string{"enable", "--now", "qbittorrent-nox"}, appendLog); err != nil {
		return err
	}

	if err := m.saveQBMeta(qbMeta{
		Version:      entry.QBVersion,
		LTVersion:    entry.LTVersion,
		WebPort:      opts.WebPort,
		IncomingPort: opts.IncomingPort,
		Username:     opts.Username,
		DownloadDir:  opts.DownloadDir,
		CacheMiB:     opts.CacheMiB,
		InstalledAt:  time.Now().Unix(),
	}); err != nil {
		return err
	}
	if err := m.st.SetSetting(passKeyQB, pass, true); err != nil {
		return err
	}

	// Probe WebUI + API auth cleanly
	appendLog(fmt.Sprintf("Probing qBittorrent WebUI on 127.0.0.1:%d...\n", opts.WebPort))
	probeOK := false
	for i := 0; i < 8; i++ {
		st := &QBStatus{Running: true, WebPort: opts.WebPort, Username: opts.Username}
		m.queryQBWebAPI(st, pass)
		if st.APIOK {
			probeOK = true
			break
		}
		time.Sleep(1 * time.Second)
	}
	if probeOK {
		appendLog("WebUI login check: OK\n")
	} else {
		appendLog("Warning: WebUI API login probe did not return Ok. within 8s (service may still be initializing)\n")
	}
	appendLog("qBittorrent deployment finished.\n")
	return nil
}

func copyFileAtomic(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

func (m *Manager) ActionQB(action string) error {
	switch action {
	case "start", "stop", "restart":
	default:
		return fmt.Errorf("invalid action: %s", action)
	}
	if runtime.GOOS != "linux" {
		return nil
	}
	out, err := exec.Command("systemctl", action, "qbittorrent-nox").CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (m *Manager) UninstallQB(purgeData bool, appendLog func(string)) error {
	meta, hasMeta := m.loadQBMeta()
	if runtime.GOOS != "linux" {
		appendLog(fmt.Sprintf("[win-mock] Uninstalling qBittorrent (purge_data=%v)\n", purgeData))
		_, _ = m.st.DB.Exec(`DELETE FROM settings WHERE key IN (?, ?)`, metaKeyQB, passKeyQB)
		return nil
	}

	appendLog("Stopping qbittorrent-nox service...\n")
	_ = exec.Command("systemctl", "stop", "qbittorrent-nox").Run()
	_ = exec.Command("systemctl", "disable", "qbittorrent-nox").Run()
	_ = os.Remove(qbUnitPath)
	_ = exec.Command("systemctl", "daemon-reload").Run()
	_ = os.Remove(qbBinaryPath)
	_ = os.Remove(qbSymlinkPath)

	if purgeData {
		appendLog(fmt.Sprintf("Purging config directory %s...\n", qbHomeDir))
		_ = os.RemoveAll(qbHomeDir)
		if hasMeta && meta.DownloadDir != "" {
			if cleanDir, err := validateSafeAbsPath(meta.DownloadDir); err == nil && cleanDir != qbHomeDir {
				appendLog(fmt.Sprintf("Purging download directory %s...\n", cleanDir))
				_ = os.RemoveAll(cleanDir)
			}
		}
	}

	_, _ = m.st.DB.Exec(`DELETE FROM settings WHERE key IN (?, ?)`, metaKeyQB, passKeyQB)
	appendLog("qBittorrent uninstalled.\n")
	return nil
}

func (m *Manager) LogsQB() (string, error) {
	if runtime.GOOS != "linux" {
		return "[win-mock] qbittorrent-nox journal logs unavailable on Windows", nil
	}
	out, err := exec.Command("journalctl", "-u", "qbittorrent-nox", "-n", "150", "--no-pager").CombinedOutput()
	return string(out), err
}

func (m *Manager) RevealQBPassword() (string, error) {
	pw := m.st.GetSetting(passKeyQB)
	if pw == "" {
		return "", errors.New("no stored password for qBittorrent")
	}
	return pw, nil
}

func (m *Manager) ensureDocker(appendLog func(string)) error {
	if dockerAvailable() {
		return nil
	}
	appendLog("Docker not detected, installing Docker Engine first...\n")
	region := m.st.GetSetting("network_region")
	cmd := "export DEBIAN_FRONTEND=noninteractive; curl -fsSL https://get.docker.com | sh && systemctl enable --now docker"
	if region == "cn" {
		cmd = "export DEBIAN_FRONTEND=noninteractive; curl -fsSL https://get.docker.com | sh -s docker --mirror Aliyun && systemctl enable --now docker"
	}
	if err := tasks.RunShellStream(cmd, appendLog); err != nil {
		return fmt.Errorf("install docker: %w", err)
	}
	return nil
}

// InstallVertex deploys Vertex in Docker with optional data.zip restore and credential setup.
func (m *Manager) InstallVertex(opts VertexInstallOpts, appendLog func(string)) error {
	userSuppliedPass := strings.TrimSpace(opts.Password) != ""
	if err := ValidateVertexInstall(&opts); err != nil {
		return err
	}

	pass := opts.Password
	if pass == "" && opts.RestoreZipURL == "" {
		pass = m.st.GetSetting(passKeyVertex)
		if pass == "" {
			pass = vault.RandomHex(8)
		}
	}

	if runtime.GOOS != "linux" {
		appendLog(fmt.Sprintf("[win-mock] Deploying Vertex %s (%s) on :%d (purge_data=%v)\n", opts.Image, opts.ContainerName, opts.Port, opts.PurgeData))
		if opts.PurgeData {
			appendLog(fmt.Sprintf("[win-mock] Purging Vertex data directory %s...\n", opts.DataDir))
		}
		_ = m.saveVertexMeta(vertexMeta{
			ContainerName: opts.ContainerName,
			Image:         opts.Image,
			Port:          opts.Port,
			DataDir:       opts.DataDir,
			Username:      opts.Username,
			TZ:            opts.TZ,
			InstalledAt:   time.Now().Unix(),
		})
		if pass != "" {
			_ = m.st.SetSetting(passKeyVertex, pass, true)
		}
		appendLog("[win-mock] Vertex deployed\n")
		return nil
	}

	if err := m.ensureDocker(appendLog); err != nil {
		return err
	}

	var tmpZip string
	if opts.RestoreZipURL != "" {
		tmpFile, terr := os.CreateTemp("", "panel-vertex-*.zip")
		if terr != nil {
			return fmt.Errorf("create temp restore file: %w", terr)
		}
		tmpZip = tmpFile.Name()
		_ = tmpFile.Close()
		defer os.Remove(tmpZip)
		if err := m.downloadFileVerified([]string{opts.RestoreZipURL}, tmpZip, "", appendLog); err != nil {
			return fmt.Errorf("download restore archive: %w", err)
		}
	}

	appendLog(fmt.Sprintf("Pulling image %s...\n", opts.Image))
	if err := tasks.RunCmdStream("docker", []string{"pull", opts.Image}, appendLog); err != nil {
		return err
	}

	if prev, ok := m.loadVertexMeta(); ok && prev.ContainerName != "" && prev.ContainerName != opts.ContainerName {
		appendLog(fmt.Sprintf("Removing previous Vertex container %s...\n", prev.ContainerName))
		_ = exec.Command("docker", "rm", "-f", prev.ContainerName).Run()
	}
	_ = exec.Command("docker", "rm", "-f", opts.ContainerName).Run()

	if opts.PurgeData {
		appendLog(fmt.Sprintf("Purging Vertex data directory %s...\n", opts.DataDir))
		if err := purgeDirContents(opts.DataDir); err != nil {
			return fmt.Errorf("purge data_dir: %w", err)
		}
	}
	if err := os.MkdirAll(opts.DataDir, 0o755); err != nil {
		return err
	}

	if tmpZip != "" {
		if err := m.extractRestoreZip(tmpZip, opts.DataDir, opts.RestoreZipPassword, appendLog); err != nil {
			return fmt.Errorf("extract restore archive: %w", err)
		}
	}

	appendLog(fmt.Sprintf("Starting container %s on port %d...\n", opts.ContainerName, opts.Port))
	if err := tasks.RunCmdStream("docker", []string{
		"run", "-d",
		"--name", opts.ContainerName,
		"--restart", "unless-stopped",
		"-e", "TZ=" + opts.TZ,
		"-v", opts.DataDir + ":/vertex",
		"-p", fmt.Sprintf("%d:3000", opts.Port),
		"--add-host=host.docker.internal:host-gateway",
		opts.Image,
	}, appendLog); err != nil {
		return err
	}

	if opts.RestoreZipURL == "" || userSuppliedPass {
		if err := m.patchVertexCredentials(opts, pass, appendLog); err != nil {
			return err
		}
	}

	if err := m.saveVertexMeta(vertexMeta{
		ContainerName: opts.ContainerName,
		Image:         opts.Image,
		Port:          opts.Port,
		DataDir:       opts.DataDir,
		Username:      opts.Username,
		TZ:            opts.TZ,
		InstalledAt:   time.Now().Unix(),
	}); err != nil {
		return err
	}
	if pass != "" {
		if err := m.st.SetSetting(passKeyVertex, pass, true); err != nil {
			return err
		}
	}

	appendLog(fmt.Sprintf("Probing Vertex HTTP endpoint on 127.0.0.1:%d...\n", opts.Port))
	client := &http.Client{Timeout: 2 * time.Second}
	var lastCode int
	for i := 0; i < 10; i++ {
		resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/", opts.Port))
		if err == nil {
			lastCode = resp.StatusCode
			resp.Body.Close()
			if lastCode >= 200 && lastCode < 400 {
				break
			}
		}
		time.Sleep(1 * time.Second)
	}
	if lastCode >= 200 && lastCode < 400 {
		appendLog(fmt.Sprintf("Vertex HTTP probe OK (status=%d)\n", lastCode))
	} else {
		appendLog(fmt.Sprintf("Warning: Vertex HTTP probe returned status=%d (container may still be booting)\n", lastCode))
	}
	appendLog("Vertex deployment finished.\n")
	return nil
}

func (m *Manager) extractRestoreZip(zipPath, destDir, zipPass string, appendLog func(string)) error {
	appendLog(fmt.Sprintf("Extracting restore archive into %s...\n", destDir))
	if zipPass == "" {
		r, err := zip.OpenReader(zipPath)
		if err != nil {
			return err
		}
		defer r.Close()
		cleanDest := filepath.Clean(destDir) + string(os.PathSeparator)
		for _, f := range r.File {
			target := filepath.Join(destDir, f.Name)
			if !strings.HasPrefix(filepath.Clean(target)+string(os.PathSeparator), cleanDest) && filepath.Clean(target) != filepath.Clean(destDir) {
				return fmt.Errorf("unsafe zip entry path: %s", f.Name)
			}
			if f.Mode()&os.ModeSymlink != 0 {
				continue
			}
			if f.FileInfo().IsDir() {
				if err := os.MkdirAll(target, 0o755); err != nil {
					return err
				}
				continue
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			rc, err := f.Open()
			if err != nil {
				return err
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
			if err != nil {
				rc.Close()
				return err
			}
			_, cerr := io.Copy(out, rc)
			out.Close()
			rc.Close()
			if cerr != nil {
				return cerr
			}
		}
		return nil
	}

	if _, err := exec.LookPath("unzip"); err != nil {
		if err := tasks.RunShellStream("export DEBIAN_FRONTEND=noninteractive; apt-get update -qq && apt-get install -y -qq unzip", appendLog); err != nil {
			return err
		}
	}
	if zOut, zerr := exec.Command("unzip", "-Z", zipPath).Output(); zerr == nil {
		for _, ln := range strings.Split(string(zOut), "\n") {
			if strings.HasPrefix(strings.TrimSpace(ln), "l") {
				return fmt.Errorf("unsafe symlink entry in zip archive")
			}
		}
	}
	listOut, err := exec.Command("unzip", "-Z1", zipPath).Output()
	if err != nil {
		return fmt.Errorf("inspect zip entries: %w", err)
	}
	for _, entry := range strings.Split(string(listOut), "\n") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.HasPrefix(entry, "/") || strings.Contains(entry, "..") {
			return fmt.Errorf("unsafe zip entry path: %s", entry)
		}
	}
	out, err := exec.Command("unzip", "-o", "-P", zipPass, zipPath, "-d", destDir).CombinedOutput()
	if err != nil {
		return fmt.Errorf("unzip: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (m *Manager) patchVertexCredentials(opts VertexInstallOpts, pass string, appendLog func(string)) error {
	settingPath := filepath.Join(opts.DataDir, "data", "setting.json")
	appendLog(fmt.Sprintf("Waiting for %s...\n", settingPath))
	for i := 0; i < 45; i++ {
		if _, err := os.Stat(settingPath); err == nil {
			break
		}
		time.Sleep(1 * time.Second)
	}

	if err := os.MkdirAll(filepath.Dir(settingPath), 0o755); err != nil {
		return err
	}
	dataMap := map[string]any{}
	if b, err := os.ReadFile(settingPath); err == nil && len(bytes.TrimSpace(b)) > 0 {
		if jerr := json.Unmarshal(b, &dataMap); jerr != nil {
			dataMap = map[string]any{}
		}
	}
	dataMap["username"] = opts.Username
	dataMap["password"] = md5HexLower(pass)

	encoded, err := json.MarshalIndent(dataMap, "", "  ")
	if err != nil {
		return err
	}
	tmpFile := settingPath + ".tmp"
	if err := os.WriteFile(tmpFile, encoded, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmpFile, settingPath); err != nil {
		_ = os.Remove(tmpFile)
		return err
	}
	_ = os.Remove(filepath.Join(opts.DataDir, "data", "password"))
	appendLog(fmt.Sprintf("Configured Vertex credentials for %s and restarting container...\n", opts.Username))
	return tasks.RunCmdStream("docker", []string{"restart", opts.ContainerName}, appendLog)
}

func (m *Manager) ActionVertex(action string) error {
	switch action {
	case "start", "stop", "restart":
	default:
		return fmt.Errorf("invalid action: %s", action)
	}
	meta, ok := m.loadVertexMeta()
	name := "vertex"
	if ok && meta.ContainerName != "" {
		name = meta.ContainerName
	}
	if runtime.GOOS != "linux" {
		return nil
	}
	out, err := exec.Command("docker", action, name).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (m *Manager) UninstallVertex(purgeData bool, appendLog func(string)) error {
	meta, hasMeta := m.loadVertexMeta()
	name := "vertex"
	dataDir := defaultVertexDir
	if hasMeta {
		if meta.ContainerName != "" {
			name = meta.ContainerName
		}
		if meta.DataDir != "" {
			dataDir = meta.DataDir
		}
	}

	if runtime.GOOS != "linux" {
		appendLog(fmt.Sprintf("[win-mock] Uninstalling Vertex %s (purge_data=%v)\n", name, purgeData))
		_, _ = m.st.DB.Exec(`DELETE FROM settings WHERE key IN (?, ?)`, metaKeyVertex, passKeyVertex)
		return nil
	}

	appendLog(fmt.Sprintf("Removing container %s...\n", name))
	_ = exec.Command("docker", "rm", "-f", name).Run()

	if purgeData {
		if cleanDir, err := validateSafeAbsPath(dataDir); err == nil {
			appendLog(fmt.Sprintf("Purging data directory %s...\n", cleanDir))
			_ = os.RemoveAll(cleanDir)
		}
	}

	_, _ = m.st.DB.Exec(`DELETE FROM settings WHERE key IN (?, ?)`, metaKeyVertex, passKeyVertex)
	appendLog("Vertex uninstalled.\n")
	return nil
}

func (m *Manager) LogsVertex() (string, error) {
	meta, ok := m.loadVertexMeta()
	name := "vertex"
	if ok && meta.ContainerName != "" {
		name = meta.ContainerName
	}
	if runtime.GOOS != "linux" {
		return "[win-mock] vertex docker logs unavailable on Windows", nil
	}
	out, err := exec.Command("docker", "logs", "--tail", "150", name).CombinedOutput()
	return string(out), err
}

func (m *Manager) RevealVertexPassword() (string, error) {
	pw := m.st.GetSetting(passKeyVertex)
	if pw == "" {
		return "", errors.New("no stored password for Vertex")
	}
	return pw, nil
}

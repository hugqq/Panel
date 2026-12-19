package disk

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"panel/internal/server/tasks"
	"panel/internal/store"
	"panel/internal/vault"
)

type SmartDisk struct {
	Device       string `json:"device"`
	Model        string `json:"model"`
	Size         string `json:"size"`
	DiskType     string `json:"disk_type"` // SSD / HDD / NVMe
	Health       string `json:"health"`    // PASSED / FAILED / UNKNOWN
	TempC        int    `json:"temp_c"`
	PowerOnHours int    `json:"power_on_hours"`
	WearPct      int    `json:"wear_pct"`
	SmartctlOK   bool   `json:"smartctl_ok"`
	RawOutput    string `json:"raw_output"`
}

type RemoteMount struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	MountType  string `json:"mount_type"` // nfs | smb | rclone
	SourceURI  string `json:"source_uri"`
	MountPoint string `json:"mount_point"`
	AutoMount  bool   `json:"auto_mount"`
	Mounted    bool   `json:"mounted"`
	Options    string `json:"options,omitempty"`
	CreatedAt  int64  `json:"created_at"`
}

var (
	reSMARTTemp  = regexp.MustCompile(`(?i)(?:Temperature(?:_Celsius)?|Composite|Current Drive Temperature)[:\s]+(\d+)`)
	reSMARTHours = regexp.MustCompile(`(?i)Power_On_Hours.*?(\d+)\s*$|Power On Hours:\s*([\d,]+)`)
	reSMARTWear  = regexp.MustCompile(`(?i)Percentage Used:\s*(\d+)%`)
	reNVMeNS     = regexp.MustCompile(`^(.*nvme\d+)n\d+$`)
)

func findSmartctl() (string, bool) {
	if p, err := exec.LookPath("smartctl"); err == nil && p != "" {
		return p, true
	}
	for _, cand := range []string{
		"/usr/sbin/smartctl",
		"/sbin/smartctl",
		"/usr/bin/smartctl",
		"/usr/local/sbin/smartctl",
		"/usr/local/bin/smartctl",
	} {
		if info, err := os.Stat(cand); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return cand, true
		}
	}
	return "", false
}

func parseSMARTOutput(txt string) (health string, tempC, powerOnHours, wearPct int) {
	health = "UNKNOWN"
	upper := strings.ToUpper(txt)
	switch {
	case strings.Contains(upper, "SELF-ASSESSMENT TEST RESULT: FAILED"),
		strings.Contains(upper, "SMART HEALTH STATUS: BAD"),
		strings.Contains(upper, "FAILED"):
		health = "FAILED"
	case strings.Contains(txt, "PASSED"),
		strings.Contains(upper, "SMART HEALTH STATUS: OK"),
		strings.Contains(txt, "OK"):
		health = "PASSED"
	}
	for _, rl := range strings.Split(txt, "\n") {
		trimmed := strings.TrimSpace(rl)
		if m := reSMARTTemp.FindStringSubmatch(rl); len(m) == 2 && tempC == 0 {
			tempC, _ = strconv.Atoi(m[1])
		}
		if m := reSMARTHours.FindStringSubmatch(trimmed); len(m) >= 2 && powerOnHours == 0 {
			num := m[1]
			if num == "" && len(m) >= 3 {
				num = strings.ReplaceAll(m[2], ",", "")
			}
			powerOnHours, _ = strconv.Atoi(num)
		}
		if m := reSMARTWear.FindStringSubmatch(trimmed); len(m) == 2 && wearPct == 0 {
			wearPct, _ = strconv.Atoi(m[1])
		}
	}
	return health, tempC, powerOnHours, wearPct
}

func InstallSmartmontoolsContext(ctx context.Context, logf func(string)) error {
	if logf == nil {
		logf = func(string) {}
	}
	if runtime.GOOS != "linux" {
		logf("[win-mock] smartmontools installed\n")
		return nil
	}
	if _, ok := findSmartctl(); ok {
		logf("[disk] smartctl is already installed\n")
		return nil
	}
	script := `set -e
if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get -o DPkg::Lock::Timeout=60 update && apt-get -o DPkg::Lock::Timeout=60 install -y --no-install-recommends smartmontools
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y smartmontools
elif command -v yum >/dev/null 2>&1; then
  yum install -y smartmontools
elif command -v apk >/dev/null 2>&1; then
  apk add --no-cache smartmontools
else
  echo "unsupported package manager (apt-get/dnf/yum/apk required)" >&2
  exit 1
fi
`
	if err := tasks.RunShellStreamContext(ctx, script, logf); err != nil {
		return err
	}
	if _, ok := findSmartctl(); !ok {
		return errors.New("smartmontools installed but smartctl binary not found")
	}
	return nil
}

func ScanSMART() ([]SmartDisk, bool) {
	if runtime.GOOS != "linux" {
		return []SmartDisk{
			{
				Device:       `\\.\PhysicalDrive0`,
				Model:        "NVMe Dev SSD (Windows Host)",
				Size:         "512G",
				DiskType:     "NVMe",
				Health:       "PASSED",
				TempC:        38,
				PowerOnHours: 1240,
				WearPct:      3,
				SmartctlOK:   true,
				RawOutput:    "[win-mock] smartctl -H -A -i simulated output\nSMART overall-health self-assessment test result: PASSED",
			},
		}, true
	}

	smartctlBin, hasSmartctl := findSmartctl()

	out, _ := exec.Command("lsblk", "-dn", "-o", "NAME,MODEL,SIZE,TYPE,ROTA").Output()
	var list []SmartDisk

	for _, ln := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Fields(ln)
		if len(fields) < 4 {
			continue
		}
		name := fields[0]
		if !regexp.MustCompile(`^[a-zA-Z0-9._-]+$`).MatchString(name) || strings.HasPrefix(name, "-") || strings.Contains(name, "..") {
			continue
		}
		typ := fields[len(fields)-2]
		rota := fields[len(fields)-1]
		size := fields[len(fields)-3]
		if typ != "disk" {
			continue
		}
		model := strings.Join(fields[1:len(fields)-3], " ")
		if model == "" {
			model = name
		}
		dtype := "SSD"
		if strings.HasPrefix(name, "nvme") {
			dtype = "NVMe"
		} else if rota == "1" {
			dtype = "HDD"
		}
		devPath := "/dev/" + name
		sd := SmartDisk{
			Device:     devPath,
			Model:      model,
			Size:       size,
			DiskType:   dtype,
			Health:     "UNKNOWN",
			SmartctlOK: hasSmartctl,
		}
		if hasSmartctl {
			raw, _ := exec.Command(smartctlBin, "-H", "-A", "-i", devPath).CombinedOutput()
			txt := string(raw)
			sd.RawOutput = txt
			sd.Health, sd.TempC, sd.PowerOnHours, sd.WearPct = parseSMARTOutput(txt)

			if dtype == "NVMe" && sd.Health == "UNKNOWN" && sd.TempC == 0 {
				if m := reNVMeNS.FindStringSubmatch(devPath); len(m) == 2 {
					ctrlPath := m[1]
					if _, statErr := os.Stat(ctrlPath); statErr == nil {
						ctrlRaw, _ := exec.Command(smartctlBin, "-d", "nvme", "-H", "-A", "-i", ctrlPath).CombinedOutput()
						ctrlTxt := string(ctrlRaw)
						h2, t2, p2, w2 := parseSMARTOutput(ctrlTxt)
						if h2 != "UNKNOWN" || t2 > 0 || p2 > 0 || w2 > 0 {
							sd.RawOutput = ctrlTxt
							sd.Health, sd.TempC, sd.PowerOnHours, sd.WearPct = h2, t2, p2, w2
						}
					}
				}
			}
		}
		list = append(list, sd)
	}
	return list, hasSmartctl
}

func isMountPointActive(st *store.Store, mp string) bool {
	if runtime.GOOS != "linux" {
		if st == nil {
			return false
		}
		raw := st.GetSetting("mock_remote_mounts")
		var m map[string]bool
		if raw != "" && json.Unmarshal([]byte(raw), &m) == nil {
			return m[mp]
		}
		return false
	}
	b, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return false
	}
	clean := filepath.Clean(mp)
	for _, ln := range strings.Split(string(b), "\n") {
		fs := strings.Fields(ln)
		if len(fs) >= 2 && filepath.Clean(fs[1]) == clean {
			return true
		}
	}
	return false
}

func setMockMountActive(st *store.Store, mp string, active bool) {
	if st == nil {
		return
	}
	m := make(map[string]bool)
	if raw := st.GetSetting("mock_remote_mounts"); raw != "" {
		_ = json.Unmarshal([]byte(raw), &m)
	}
	if active {
		m[mp] = true
	} else {
		delete(m, mp)
	}
	b, _ := json.Marshal(m)
	_ = st.SetSetting("mock_remote_mounts", string(b), false)
}

func ListRemoteMounts(st *store.Store) ([]RemoteMount, error) {
	rows, err := st.DB.Query(`SELECT id, name, mount_type, source_uri, mount_point, auto_mount, created_at FROM remote_mounts ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]RemoteMount, 0)
	for rows.Next() {
		var r RemoteMount
		var am int
		if rows.Scan(&r.ID, &r.Name, &r.MountType, &r.SourceURI, &r.MountPoint, &am, &r.CreatedAt) == nil {
			r.AutoMount = am == 1
			r.Mounted = isMountPointActive(st, r.MountPoint)
			out = append(out, r)
		}
	}
	return out, nil
}

func SaveRemoteMount(st *store.Store, r RemoteMount) (RemoteMount, error) {
	r.Name = strings.TrimSpace(r.Name)
	r.MountType = strings.ToLower(strings.TrimSpace(r.MountType))
	r.SourceURI = strings.TrimSpace(r.SourceURI)
	r.MountPoint = strings.TrimSpace(r.MountPoint)
	if r.Name == "" || r.SourceURI == "" || r.MountPoint == "" {
		return r, errors.New("name, source_uri, and mount_point are required")
	}
	switch r.MountType {
	case "nfs", "smb", "rclone":
	default:
		return r, errors.New("unsupported mount_type (expected nfs|smb|rclone)")
	}
	if r.ID == "" {
		r.ID = "mnt_" + vault.RandomHex(6)
	}
	enc, _ := st.Vault.Encrypt(r.Options)
	am := 0
	if r.AutoMount {
		am = 1
	}
	now := time.Now().Unix()
	_, err := st.DB.Exec(`INSERT INTO remote_mounts(id, name, mount_type, source_uri, mount_point, options_enc, auto_mount, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET name=excluded.name, mount_type=excluded.mount_type, source_uri=excluded.source_uri, mount_point=excluded.mount_point, options_enc=excluded.options_enc, auto_mount=excluded.auto_mount, updated_at=excluded.updated_at`,
		r.ID, r.Name, r.MountType, r.SourceURI, r.MountPoint, enc, am, now, now)
	if err != nil {
		return r, err
	}
	r.CreatedAt = now
	r.Options = ""
	r.Mounted = isMountPointActive(st, r.MountPoint)
	return r, nil
}

func MountRemote(st *store.Store, id string) error {
	var mt, src, mp, optsEnc string
	if err := st.DB.QueryRow(`SELECT mount_type, source_uri, mount_point, options_enc FROM remote_mounts WHERE id=?`, id).
		Scan(&mt, &src, &mp, &optsEnc); err != nil {
		return err
	}
	opts, _ := st.Vault.Decrypt(optsEnc)
	if runtime.GOOS != "linux" {
		setMockMountActive(st, mp, true)
		return nil
	}
	if err := os.MkdirAll(mp, 0o755); err != nil {
		return err
	}
	var cmd *exec.Cmd
	switch mt {
	case "nfs":
		args := []string{"-t", "nfs"}
		if opts != "" {
			args = append(args, "-o", opts)
		}
		args = append(args, src, mp)
		cmd = exec.Command("mount", args...)
	case "smb":
		args := []string{"-t", "cifs"}
		if opts != "" {
			args = append(args, "-o", opts)
		}
		args = append(args, src, mp)
		cmd = exec.Command("mount", args...)
	case "rclone":
		args := []string{"mount", src, mp, "--daemon", "--vfs-cache-mode", "writes"}
		if opts != "" {
			args = append(args, strings.Fields(opts)...)
		}
		cmd = exec.Command("rclone", args...)
	default:
		return errors.New("unsupported mount type")
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("mount %s: %s (%w)", mt, strings.TrimSpace(string(out)), err)
	}
	return nil
}

func UnmountRemote(st *store.Store, id string) error {
	var mp string
	if err := st.DB.QueryRow(`SELECT mount_point FROM remote_mounts WHERE id=?`, id).Scan(&mp); err != nil {
		return err
	}
	if runtime.GOOS != "linux" {
		setMockMountActive(st, mp, false)
		return nil
	}
	out, err := exec.Command("umount", mp).CombinedOutput()
	if err != nil {
		return fmt.Errorf("umount: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	return nil
}

func DeleteRemoteMount(st *store.Store, id string) error {
	_ = UnmountRemote(st, id)
	_, err := st.DB.Exec(`DELETE FROM remote_mounts WHERE id=?`, id)
	return err
}

func AutoMountAll(st *store.Store) {
	if st == nil || st.DB == nil || runtime.GOOS != "linux" {
		return
	}
	rows, err := st.DB.Query(`SELECT id, mount_point FROM remote_mounts WHERE auto_mount=1`)
	if err != nil {
		return
	}
	type item struct{ id, mp string }
	var pending []item
	for rows.Next() {
		var it item
		if rows.Scan(&it.id, &it.mp) == nil {
			pending = append(pending, it)
		}
	}
	_ = rows.Close()
	for _, it := range pending {
		if !isMountPointActive(st, it.mp) {
			_ = MountRemote(st, it.id)
		}
	}
}

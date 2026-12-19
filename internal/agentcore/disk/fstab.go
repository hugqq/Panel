package disk

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"panel/internal/agentcore/hostsys"
	"panel/internal/store"
	"panel/internal/vault"
)

type FstabEntry struct {
	LineNo     int    `json:"line_no"`
	Device     string `json:"device"`
	Mountpoint string `json:"mountpoint"`
	Fstype     string `json:"fstype"`
	Options    string `json:"options"`
	Dump       string `json:"dump"`
	Pass       string `json:"pass"`
	Managed    bool   `json:"managed"`
}

type BlockDevice struct {
	Name       string `json:"name"`
	Path       string `json:"path"`
	UUID       string `json:"uuid"`
	Fstype     string `json:"fstype"`
	Size       string `json:"size"`
	Mountpoint string `json:"mountpoint"`
	Label      string `json:"label"`
}

type FstabOverview struct {
	Path    string        `json:"path"`
	Entries []FstabEntry  `json:"entries"`
	Devices []BlockDevice `json:"devices"`
}

var protectedMountpoints = map[string]bool{
	"/":         true,
	"/boot":     true,
	"/boot/efi": true,
	"/etc":      true,
	"/usr":      true,
	"/var":      true,
	"/proc":     true,
	"/sys":      true,
	"/dev":      true,
}

var allowedFstypes = map[string]bool{
	"ext4":    true,
	"xfs":     true,
	"btrfs":   true,
	"ntfs":    true,
	"ntfs-3g": true,
	"exfat":   true,
	"vfat":    true,
	"nfs":     true,
	"nfs4":    true,
	"cifs":    true,
	"swap":    true,
	"auto":    true,
}

func isMockDiskMode() bool {
	return runtime.GOOS != "linux" || hostsys.ForceMock
}

func fstabPath(st *store.Store) string {
	if !isMockDiskMode() {
		return "/etc/fstab"
	}
	dir := filepath.Join(st.DataDir, "mock_etc")
	_ = os.MkdirAll(dir, 0o755)
	p := filepath.Join(dir, "fstab")
	if _, err := os.Stat(p); err != nil {
		seed := "# /etc/fstab: static file system information.\nUUID=11111111-2222-3333-4444-555555555555 / ext4 errors=remount-ro 0 1\n"
		_ = os.WriteFile(p, []byte(seed), 0o644)
	}
	return p
}

func snapshotFstab(st *store.Store, path, content, actor string) {
	if st == nil {
		return
	}
	_, _ = st.DB.Exec(
		`INSERT INTO config_snapshots(id, node_id, target_path, content, sha256, created_by, created_at) VALUES (?, 'local', ?, ?, ?, ?, ?)`,
		"snap_"+vault.RandomHex(6), path, content, vault.SHA256Hex(content), actor, time.Now().Unix(),
	)
	_, _ = st.DB.Exec(
		`DELETE FROM config_snapshots WHERE node_id='local' AND target_path=? AND id NOT IN (SELECT id FROM config_snapshots WHERE node_id='local' AND target_path=? ORDER BY created_at DESC LIMIT 5)`,
		path, path,
	)
}

func parseFstabLines(raw string) []FstabEntry {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	entries := make([]FstabEntry, 0)
	for i, ln := range lines {
		trimmed := strings.TrimSpace(ln)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		managed := strings.Contains(ln, "# panel-managed")
		code := trimmed
		if idx := strings.Index(code, "#"); idx >= 0 {
			code = strings.TrimSpace(code[:idx])
		}
		fields := strings.Fields(code)
		if len(fields) < 4 {
			continue
		}
		dump, pass := "0", "0"
		if len(fields) >= 5 {
			dump = fields[4]
		}
		if len(fields) >= 6 {
			pass = fields[5]
		}
		entries = append(entries, FstabEntry{
			LineNo:     i + 1,
			Device:     fields[0],
			Mountpoint: fields[1],
			Fstype:     fields[2],
			Options:    fields[3],
			Dump:       dump,
			Pass:       pass,
			Managed:    managed,
		})
	}
	return entries
}

func ListBlockDevices() []BlockDevice {
	if isMockDiskMode() {
		return []BlockDevice{
			{Name: "sda1", Path: "/dev/sda1", UUID: "11111111-2222-3333-4444-555555555555", Fstype: "ext4", Size: "40G", Mountpoint: "/", Label: "root"},
			{Name: "sdb1", Path: "/dev/sdb1", UUID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", Fstype: "ext4", Size: "200G", Mountpoint: "", Label: "data"},
		}
	}
	b, err := exec.Command("lsblk", "-J", "-o", "NAME,PATH,UUID,FSTYPE,SIZE,MOUNTPOINT,LABEL", "-p").Output()
	if err != nil {
		return []BlockDevice{}
	}
	var parsed struct {
		Blockdevices []struct {
			Name       string `json:"name"`
			Path       string `json:"path"`
			UUID       string `json:"uuid"`
			Fstype     string `json:"fstype"`
			Size       string `json:"size"`
			Mountpoint string `json:"mountpoint"`
			Label      string `json:"label"`
			Children   []struct {
				Name       string `json:"name"`
				Path       string `json:"path"`
				UUID       string `json:"uuid"`
				Fstype     string `json:"fstype"`
				Size       string `json:"size"`
				Mountpoint string `json:"mountpoint"`
				Label      string `json:"label"`
			} `json:"children"`
		} `json:"blockdevices"`
	}
	if json.Unmarshal(b, &parsed) != nil {
		return []BlockDevice{}
	}
	out := make([]BlockDevice, 0)
	for _, d := range parsed.Blockdevices {
		if d.Fstype != "" || d.UUID != "" {
			out = append(out, BlockDevice{Name: d.Name, Path: d.Path, UUID: d.UUID, Fstype: d.Fstype, Size: d.Size, Mountpoint: d.Mountpoint, Label: d.Label})
		}
		for _, ch := range d.Children {
			out = append(out, BlockDevice{Name: ch.Name, Path: ch.Path, UUID: ch.UUID, Fstype: ch.Fstype, Size: ch.Size, Mountpoint: ch.Mountpoint, Label: ch.Label})
		}
	}
	return out
}

func ListFstab(st *store.Store) (FstabOverview, error) {
	p := fstabPath(st)
	b, err := os.ReadFile(p)
	if err != nil {
		return FstabOverview{}, err
	}
	return FstabOverview{
		Path:    p,
		Entries: parseFstabLines(string(b)),
		Devices: ListBlockDevices(),
	}, nil
}

func validateNoSpace(s, name string) error {
	if s == "" || strings.ContainsAny(s, " \t\r\n#") {
		return fmt.Errorf("invalid %s", name)
	}
	return nil
}

func AddFstabEntry(st *store.Store, entry FstabEntry, actor string) error {
	entry.Device = strings.TrimSpace(entry.Device)
	entry.Mountpoint = strings.TrimSpace(entry.Mountpoint)
	entry.Fstype = strings.ToLower(strings.TrimSpace(entry.Fstype))
	entry.Options = strings.TrimSpace(entry.Options)
	entry.Dump = strings.TrimSpace(entry.Dump)
	entry.Pass = strings.TrimSpace(entry.Pass)

	if err := validateNoSpace(entry.Device, "device"); err != nil {
		return err
	}
	if err := validateNoSpace(entry.Mountpoint, "mountpoint"); err != nil {
		return err
	}
	if !allowedFstypes[entry.Fstype] {
		return fmt.Errorf("unsupported fstype: %s", entry.Fstype)
	}
	if entry.Fstype == "swap" {
		if entry.Mountpoint != "none" && entry.Mountpoint != "swap" && !strings.HasPrefix(entry.Mountpoint, "/") {
			return errors.New("invalid swap mountpoint")
		}
	} else {
		if !strings.HasPrefix(entry.Mountpoint, "/") {
			return errors.New("mountpoint must start with /")
		}
		cleanMP := filepath.ToSlash(filepath.Clean(entry.Mountpoint))
		if protectedMountpoints[cleanMP] {
			return fmt.Errorf("cannot add protected mountpoint %s", cleanMP)
		}
		entry.Mountpoint = cleanMP
	}

	if entry.Options == "" {
		entry.Options = "defaults,nofail"
	}
	if err := validateNoSpace(entry.Options, "options"); err != nil {
		return err
	}
	if entry.Dump == "" {
		entry.Dump = "0"
	}
	if entry.Pass == "" {
		entry.Pass = "2"
	}
	if (entry.Dump != "0" && entry.Dump != "1") || (entry.Pass != "0" && entry.Pass != "1" && entry.Pass != "2") {
		return errors.New("dump must be 0|1 and pass must be 0|1|2")
	}

	p := fstabPath(st)
	rawB, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	raw := strings.ReplaceAll(string(rawB), "\r\n", "\n")
	for _, ex := range parseFstabLines(raw) {
		if ex.Mountpoint == entry.Mountpoint && entry.Mountpoint != "none" && entry.Mountpoint != "swap" {
			return fmt.Errorf("mountpoint %s already exists in fstab", entry.Mountpoint)
		}
	}

	snapshotFstab(st, p, raw, actor)
	if !isMockDiskMode() && strings.HasPrefix(entry.Mountpoint, "/") {
		_ = os.MkdirAll(entry.Mountpoint, 0o755)
	}
	newLine := fmt.Sprintf("%s %s %s %s %s %s # panel-managed", entry.Device, entry.Mountpoint, entry.Fstype, entry.Options, entry.Dump, entry.Pass)
	if raw != "" && !strings.HasSuffix(raw, "\n") {
		raw += "\n"
	}
	if err := os.WriteFile(p, []byte(raw+newLine+"\n"), 0o644); err != nil {
		return err
	}
	if !isMockDiskMode() {
		if msg, verr := VerifyFstab(st); verr != nil {
			_ = os.WriteFile(p, rawB, 0o644)
			return fmt.Errorf("fstab verification failed (rolled back): %s", msg)
		}
	}
	return nil
}

func DeleteFstabEntry(st *store.Store, lineNo int, actor string) error {
	if lineNo <= 0 {
		return errors.New("invalid line number")
	}
	p := fstabPath(st)
	rawB, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	raw := strings.ReplaceAll(string(rawB), "\r\n", "\n")
	for _, ex := range parseFstabLines(raw) {
		if ex.LineNo == lineNo {
			if protectedMountpoints[ex.Mountpoint] {
				return fmt.Errorf("cannot delete protected mountpoint %s", ex.Mountpoint)
			}
			break
		}
	}
	lines := strings.Split(raw, "\n")
	if lineNo > len(lines) {
		return errors.New("line number out of range")
	}
	if strings.TrimSpace(lines[lineNo-1]) == "" || strings.HasPrefix(strings.TrimSpace(lines[lineNo-1]), "#") {
		return errors.New("target line is not an active fstab entry")
	}

	snapshotFstab(st, p, raw, actor)
	next := append(lines[:lineNo-1], lines[lineNo:]...)
	if err := os.WriteFile(p, []byte(strings.Join(next, "\n")), 0o644); err != nil {
		return err
	}
	if !isMockDiskMode() {
		if msg, verr := VerifyFstab(st); verr != nil {
			_ = os.WriteFile(p, rawB, 0o644)
			return fmt.Errorf("fstab verification failed (rolled back): %s", msg)
		}
	}
	return nil
}

func VerifyFstab(st *store.Store) (string, error) {
	if isMockDiskMode() {
		return "[mock] mount -a --fake OK", nil
	}
	out, err := exec.Command("mount", "-a", "--fake").CombinedOutput()
	msg := strings.TrimSpace(string(out))
	if err != nil {
		if msg == "" {
			msg = err.Error()
		}
		return msg, errors.New(msg)
	}
	if msg == "" {
		msg = "mount -a --fake OK"
	}
	return msg, nil
}

func MountAll(st *store.Store) (string, error) {
	if isMockDiskMode() {
		return "[mock] mount -a OK", nil
	}
	out, err := exec.Command("mount", "-a").CombinedOutput()
	msg := strings.TrimSpace(string(out))
	if err != nil {
		if msg == "" {
			msg = err.Error()
		}
		return msg, errors.New(msg)
	}
	if msg == "" {
		msg = "mount -a OK"
	}
	return msg, nil
}

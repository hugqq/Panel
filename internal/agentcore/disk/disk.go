package disk

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"time"

	gopsdisk "github.com/shirou/gopsutil/v4/disk"

	"panel/internal/provider"
	"panel/internal/store"
)

type MountInfo struct {
	Device      string  `json:"device"`
	Mountpoint  string  `json:"mountpoint"`
	Fstype      string  `json:"fstype"`
	Total       uint64  `json:"total"`
	Used        uint64  `json:"used"`
	Free        uint64  `json:"free"`
	UsedPercent float64 `json:"used_percent"`
}

type DirUsage struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
}

type CleanCandidate struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Path    string `json:"path"`
	Size    int64  `json:"size"`
	Checked bool   `json:"checked"`
}

func Mounts(prov provider.OSProvider) ([]MountInfo, error) {
	parts, err := gopsdisk.Partitions(false)
	if err != nil {
		return nil, err
	}
	var out []MountInfo
	seen := make(map[string]bool)
	for _, pt := range parts {
		if seen[pt.Mountpoint] {
			continue
		}
		seen[pt.Mountpoint] = true
		u, err := gopsdisk.Usage(pt.Mountpoint)
		if err != nil || u.Total == 0 {
			continue
		}
		out = append(out, MountInfo{
			Device:      pt.Device,
			Mountpoint:  pt.Mountpoint,
			Fstype:      pt.Fstype,
			Total:       u.Total,
			Used:        u.Used,
			Free:        u.Free,
			UsedPercent: float64(int(u.UsedPercent*10+0.5)) / 10,
		})
	}
	return out, nil
}

func Analyze(rootPath string) ([]DirUsage, error) {
	if rootPath == "" {
		if runtime.GOOS == "windows" {
			rootPath = `C:\`
		} else {
			rootPath = "/"
		}
	}
	entries, err := os.ReadDir(rootPath)
	if err != nil {
		return nil, err
	}
	var out []DirUsage
	for _, e := range entries {
		full := filepath.Join(rootPath, e.Name())
		var sz int64
		if !e.IsDir() {
			if info, err := e.Info(); err == nil {
				sz = info.Size()
			}
		} else {
			// Bounded quick walk (skip pseudo filesystems on Linux)
			if e.Name() == "proc" || e.Name() == "sys" || e.Name() == "dev" || e.Name() == "run" {
				continue
			}
			sz = quickDirSize(full, 2*time.Second)
		}
		out = append(out, DirUsage{Path: full, Size: sz})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Size > out[j].Size })
	if len(out) > 12 {
		out = out[:12]
	}
	return out, nil
}

func quickDirSize(dir string, budget time.Duration) int64 {
	var total int64
	deadline := time.Now().Add(budget)
	_ = filepath.WalkDir(dir, func(_ string, d os.DirEntry, err error) error {
		if err != nil || time.Now().After(deadline) {
			return filepath.SkipAll
		}
		if !d.IsDir() {
			if info, ierr := d.Info(); ierr == nil {
				total += info.Size()
			}
		}
		return nil
	})
	return total
}

func ScanGarbage(dataDir string) []CleanCandidate {
	var list []CleanCandidate
	addDir := func(id, name, path string, checked bool) {
		if _, err := os.Stat(path); err == nil {
			sz := quickDirSize(path, 800*time.Millisecond)
			list = append(list, CleanCandidate{ID: id, Name: name, Path: path, Size: sz, Checked: checked})
		}
	}
	if runtime.GOOS == "linux" {
		addDir("journal", "systemd-journald 日志", "/var/log/journal", true)
		addDir("apt", "APT 软件包缓存", "/var/cache/apt/archives", true)
		addDir("tmp", "系统临时目录 (/tmp 过期文件)", "/tmp", false)
	} else {
		addDir("tmp", "开发临时缓存", filepath.Join(dataDir, "tmp"), true)
	}
	addDir("trash", "Panel 回收站 (.panel_trash)", filepath.Join(dataDir, ".panel_trash"), false)
	return list
}

func ExecuteClean(dataDir string, ids []string) int64 {
	return ExecuteCleanWithStore(nil, dataDir, ids)
}

func ExecuteCleanWithStore(st *store.Store, dataDir string, ids []string) int64 {
	idSet := make(map[string]bool)
	for _, id := range ids {
		idSet[id] = true
	}
	var freed int64
	for _, c := range ScanGarbage(dataDir) {
		if !idSet[c.ID] {
			continue
		}
		if c.ID == "journal" && runtime.GOOS == "linux" {
			before := quickDirSize("/var/log/journal", 800*time.Millisecond)
			if err := exec.Command("journalctl", "--vacuum-time=7d").Run(); err == nil {
				after := quickDirSize("/var/log/journal", 800*time.Millisecond)
				if before > after {
					freed += before - after
				}
			}
			continue
		}
		if c.ID == "trash" || c.ID == "apt" || c.ID == "tmp" {
			entries, err := os.ReadDir(c.Path)
			if err == nil {
				for _, e := range entries {
					nm := e.Name()
					if c.ID == "apt" && (nm == "lock" || nm == "partial") {
						continue
					}
					if e.Type()&os.ModeSymlink != 0 {
						continue
					}
					full := filepath.Join(c.Path, nm)
					info, ierr := os.Lstat(full)
					if ierr != nil {
						continue
					}
					if c.ID == "tmp" {
						if info.Mode()&(os.ModeSocket|os.ModeNamedPipe) != 0 {
							continue
						}
						if time.Since(info.ModTime()) < 48*time.Hour {
							continue
						}
					}
					sz := info.Size()
					if info.IsDir() {
						sz = quickDirSize(full, 500*time.Millisecond)
					}
					if err := os.RemoveAll(full); err == nil {
						freed += sz
					}
				}
			}
			if c.ID == "trash" && st != nil && st.DB != nil {
				_, _ = st.DB.Exec(`DELETE FROM file_trash WHERE node_id='local'`)
			}
		}
	}
	return freed
}

package hostsys

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"panel/internal/store"
)

type LogFileEntry struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Size    int64  `json:"size"`
	ModTime int64  `json:"mod_time"`
	Kind    string `json:"kind"` // file | command
}

func logRoot(st *store.Store) string {
	if isMockMode() {
		dir := filepath.Join(st.DataDir, "mock_logs")
		_ = os.MkdirAll(dir, 0o755)
		seeds := map[string]string{
			"syslog":   "Dec 18 08:00:01 panel-host systemd[1]: Started Panel Server.\nDec 18 08:05:12 panel-host kernel: [    1.234] TCP: BBR enabled\n",
			"auth.log": "Dec 18 08:01:00 panel-host sshd[1234]: Accepted publickey for root from 10.0.0.1 port 55210\n",
			"panel.log": "2026-12-18T08:00:01Z INFO panel-server listening on :18888\n2026-12-18T08:00:02Z INFO agent hub ready on :19999\n",
		}
		for name, content := range seeds {
			p := filepath.Join(dir, name)
			if _, err := os.Stat(p); err != nil {
				_ = os.WriteFile(p, []byte(content), 0o644)
			}
		}
		return dir
	}
	return "/var/log"
}

var priorityLogOrder = map[string]int{
	"syslog":            1,
	"messages":          2,
	"auth.log":          3,
	"secure":            4,
	"kern.log":          5,
	"nginx/error.log":   6,
	"nginx/access.log":  7,
	"dpkg.log":          8,
	"ufw.log":           9,
	"panel.log":         10,
}

func isArchiveOrBinaryLog(name string) bool {
	low := strings.ToLower(name)
	for _, ext := range []string{".gz", ".xz", ".bz2", ".zip", ".zst", ".lz4", ".journal"} {
		if strings.HasSuffix(low, ext) {
			return true
		}
	}
	return false
}

func ListLogFiles(st *store.Store) ([]LogFileEntry, error) {
	entries := []LogFileEntry{
		{Name: "panel-server (面板日志)", Path: "cmd:panel", Kind: "command"},
		{Name: "dmesg (内核日志)", Path: "cmd:dmesg", Kind: "command"},
	}

	root := logRoot(st)
	var files []LogFileEntry
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return nil
		}
		if rel == "." {
			return nil
		}
		depth := strings.Count(filepath.ToSlash(rel), "/") + 1
		if d.IsDir() {
			if depth >= 2 {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || isArchiveOrBinaryLog(d.Name()) {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil || info.Size() > 512*1024*1024 {
			return nil
		}
		files = append(files, LogFileEntry{
			Name:    filepath.ToSlash(rel),
			Path:    p,
			Size:    info.Size(),
			ModTime: info.ModTime().Unix(),
			Kind:    "file",
		})
		return nil
	})

	sort.Slice(files, func(i, j int) bool {
		pi, okI := priorityLogOrder[files[i].Name]
		pj, okJ := priorityLogOrder[files[j].Name]
		if okI && okJ && pi != pj {
			return pi < pj
		}
		if okI != okJ {
			return okI
		}
		return files[i].Name < files[j].Name
	})
	if len(files) > 80 {
		files = files[:80]
	}
	return append(entries, files...), nil
}

func ReadLogFile(st *store.Store, target string, lines int, grep string) (string, error) {
	if lines <= 0 {
		lines = 200
	}
	if lines < 10 {
		lines = 10
	}
	if lines > 2000 {
		lines = 2000
	}
	target = strings.TrimSpace(target)
	if target == "" {
		return "", errors.New("log path is required")
	}

	if target == "cmd:panel" {
		if isMockMode() {
			b, _ := os.ReadFile(filepath.Join(logRoot(st), "panel.log"))
			return filterTailLines(string(b), lines, grep), nil
		}
		unit := "panel-server"
		if strings.Contains(filepath.Base(os.Args[0]), "panel-agent") {
			unit = "panel-agent"
		} else if exec.Command("systemctl", "is-active", "--quiet", "panel-server").Run() != nil && exec.Command("systemctl", "is-active", "--quiet", "panel-agent").Run() == nil {
			unit = "panel-agent"
		}
		out, err := exec.Command("journalctl", "-u", unit, "-n", strconv.Itoa(lines), "--no-pager").CombinedOutput()
		if err != nil && len(out) == 0 {
			return "", err
		}
		return filterTailLines(string(out), lines, grep), nil
	}
	if target == "cmd:dmesg" {
		if isMockMode() {
			return filterTailLines("[    0.000000] Linux mock kernel initialized\n[    1.234000] TCP: BBR enabled\n", lines, grep), nil
		}
		out, err := exec.Command("dmesg", "-T").CombinedOutput()
		if err != nil && len(out) == 0 {
			out, err = exec.Command("dmesg").CombinedOutput()
		}
		if err != nil && len(out) == 0 {
			return "", err
		}
		return filterTailLines(string(out), lines, grep), nil
	}

	if strings.Contains(target, "..") {
		return "", errors.New("invalid log path")
	}
	root := logRoot(st)
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", err
	}
	resolvedTarget, err := filepath.EvalSymlinks(target)
	if err != nil {
		return "", errors.New("log file not found")
	}
	if resolvedTarget == resolvedRoot || !strings.HasPrefix(resolvedTarget, resolvedRoot+string(filepath.Separator)) {
		return "", errors.New("path outside /var/log is forbidden")
	}
	info, err := os.Stat(resolvedTarget)
	if err != nil || !info.Mode().IsRegular() {
		return "", errors.New("not a regular log file")
	}

	f, err := os.Open(resolvedTarget)
	if err != nil {
		return "", err
	}
	defer f.Close()

	const maxTailBytes int64 = 2 * 1024 * 1024
	if info.Size() > maxTailBytes {
		_, _ = f.Seek(info.Size()-maxTailBytes, io.SeekStart)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxTailBytes))
	if err != nil {
		return "", err
	}
	return filterTailLines(string(b), lines, grep), nil
}

func filterTailLines(raw string, maxLines int, grep string) string {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	all := strings.Split(strings.TrimRight(raw, "\n"), "\n")
	gq := strings.ToLower(strings.TrimSpace(grep))
	var matched []string
	if gq == "" {
		matched = all
	} else {
		for _, ln := range all {
			if strings.Contains(strings.ToLower(ln), gq) {
				matched = append(matched, ln)
			}
		}
	}
	if len(matched) > maxLines {
		matched = matched[len(matched)-maxLines:]
	}
	return strings.Join(matched, "\n")
}

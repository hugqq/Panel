package hostsys

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
)

var rePkgName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.+_-]{0,127}$`)

type PackageInfo struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	NewVersion  string `json:"new_version"`
	Arch        string `json:"arch"`
	Status      string `json:"status"` // upgradable | installed | available
	Description string `json:"description"`
}

type PackageListResp struct {
	Manager         string        `json:"manager"` // apt | dnf | yum | apk | mock | none
	UpgradableCount int           `json:"upgradable_count"`
	InstalledCount  int           `json:"installed_count"`
	Items           []PackageInfo `json:"items"`
}

func DetectPkgManager() string {
	if isMockMode() {
		return "mock"
	}
	for _, pair := range [][2]string{
		{"apt-get", "apt"},
		{"dnf", "dnf"},
		{"yum", "yum"},
		{"apk", "apk"},
	} {
		if _, err := exec.LookPath(pair[0]); err == nil {
			return pair[1]
		}
	}
	return "none"
}

var mockPackages = []PackageInfo{
	{Name: "openssl", Version: "3.0.11-1~deb12u2", NewVersion: "3.0.15-1~deb12u1", Arch: "amd64", Status: "upgradable", Description: "Secure Sockets Layer toolkit - cryptographic utility"},
	{Name: "curl", Version: "7.88.1-10+deb12u5", NewVersion: "7.88.1-10+deb12u8", Arch: "amd64", Status: "upgradable", Description: "command line tool for transferring data with URL syntax"},
	{Name: "nginx", Version: "1.22.1-9", NewVersion: "1.26.2-1", Arch: "amd64", Status: "upgradable", Description: "small, powerful, scalable web/proxy server"},
	{Name: "ca-certificates", Version: "20230311", Arch: "all", Status: "installed", Description: "Common CA certificates"},
	{Name: "git", Version: "1:2.39.5-0+deb12u1", Arch: "amd64", Status: "installed", Description: "fast, scalable, distributed revision control system"},
	{Name: "htop", Version: "3.2.2-2", Arch: "amd64", Status: "available", Description: "interactive processes viewer"},
	{Name: "vim", Version: "2:9.0.1378-2", Arch: "amd64", Status: "available", Description: "Vi IMproved - enhanced vi editor"},
}

func ListPackages(mode, q string) (PackageListResp, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = "upgradable"
	}
	if mode != "upgradable" && mode != "installed" && mode != "search" {
		return PackageListResp{}, errors.New("mode must be upgradable, installed, or search")
	}
	q = strings.TrimSpace(q)
	if mode == "search" {
		if len(q) < 2 || !rePkgName.MatchString(q) {
			return PackageListResp{}, errors.New("search query must be >= 2 valid package characters")
		}
	}

	mgr := DetectPkgManager()
	resp := PackageListResp{Manager: mgr, Items: []PackageInfo{}}
	if mgr == "none" {
		return resp, nil
	}
	if mgr == "mock" {
		ql := strings.ToLower(q)
		for _, p := range mockPackages {
			if p.Status == "upgradable" {
				resp.UpgradableCount++
				resp.InstalledCount++
			} else if p.Status == "installed" {
				resp.InstalledCount++
			}
			if mode == "upgradable" && p.Status != "upgradable" {
				continue
			}
			if mode == "installed" && p.Status == "available" {
				continue
			}
			if ql != "" && !strings.Contains(strings.ToLower(p.Name), ql) && !strings.Contains(strings.ToLower(p.Description), ql) {
				continue
			}
			resp.Items = append(resp.Items, p)
		}
		return resp, nil
	}

	ql := strings.ToLower(q)
	filterMatch := func(p PackageInfo) bool {
		if ql == "" {
			return true
		}
		return strings.Contains(strings.ToLower(p.Name), ql) || strings.Contains(strings.ToLower(p.Description), ql)
	}

	switch mgr {
	case "apt":
		upList := parseAptUpgradable()
		resp.UpgradableCount = len(upList)
		if mode == "upgradable" {
			for _, p := range upList {
				if filterMatch(p) {
					resp.Items = append(resp.Items, p)
				}
			}
			return resp, nil
		}
		if mode == "installed" {
			upMap := make(map[string]string, len(upList))
			for _, p := range upList {
				upMap[p.Name] = p.NewVersion
			}
			out, err := exec.Command("dpkg-query", "-W", "-f=${Package}\t${Version}\t${Architecture}\t${binary:Summary}\n").Output()
			if err != nil {
				return resp, err
			}
			lines := strings.Split(strings.TrimSpace(string(out)), "\n")
			resp.InstalledCount = len(lines)
			for _, line := range lines {
				parts := strings.SplitN(line, "\t", 4)
				if len(parts) < 3 {
					continue
				}
				desc := ""
				if len(parts) == 4 {
					desc = strings.TrimSpace(parts[3])
				}
				nv := upMap[parts[0]]
				st := "installed"
				if nv != "" {
					st = "upgradable"
				}
				item := PackageInfo{
					Name:        parts[0],
					Version:     parts[1],
					NewVersion:  nv,
					Arch:        parts[2],
					Status:      st,
					Description: desc,
				}
				if filterMatch(item) {
					resp.Items = append(resp.Items, item)
					if len(resp.Items) >= 200 {
						break
					}
				}
			}
			return resp, nil
		}
		out, err := exec.Command("apt-cache", "search", "--names-only", q).Output()
		if err != nil {
			return resp, err
		}
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if line == "" {
				continue
			}
			parts := strings.SplitN(line, " - ", 2)
			name := strings.TrimSpace(parts[0])
			desc := ""
			if len(parts) == 2 {
				desc = strings.TrimSpace(parts[1])
			}
			resp.Items = append(resp.Items, PackageInfo{
				Name:        name,
				Status:      "available",
				Description: desc,
			})
			if len(resp.Items) >= 100 {
				break
			}
		}
		return resp, nil

	case "dnf", "yum":
		upList := parseDnfUpgradable(mgr)
		resp.UpgradableCount = len(upList)
		if mode == "upgradable" {
			for _, p := range upList {
				if filterMatch(p) {
					resp.Items = append(resp.Items, p)
				}
			}
			return resp, nil
		}
		if mode == "installed" {
			upMap := make(map[string]string, len(upList))
			for _, p := range upList {
				upMap[p.Name] = p.NewVersion
			}
			out, err := exec.Command("rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SUMMARY}\n").Output()
			if err != nil {
				return resp, err
			}
			lines := strings.Split(strings.TrimSpace(string(out)), "\n")
			resp.InstalledCount = len(lines)
			for _, line := range lines {
				parts := strings.SplitN(line, "\t", 4)
				if len(parts) < 3 {
					continue
				}
				desc := ""
				if len(parts) == 4 {
					desc = strings.TrimSpace(parts[3])
				}
				nv := upMap[parts[0]]
				st := "installed"
				if nv != "" {
					st = "upgradable"
				}
				item := PackageInfo{
					Name:        parts[0],
					Version:     parts[1],
					NewVersion:  nv,
					Arch:        parts[2],
					Status:      st,
					Description: desc,
				}
				if filterMatch(item) {
					resp.Items = append(resp.Items, item)
					if len(resp.Items) >= 200 {
						break
					}
				}
			}
			return resp, nil
		}
		out, err := exec.Command(mgr, "search", "-q", q).Output()
		if err != nil && len(out) == 0 {
			return resp, err
		}
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "=") || strings.HasPrefix(line, "Last metadata") {
				continue
			}
			parts := strings.SplitN(line, " : ", 2)
			if len(parts) < 2 {
				continue
			}
			nameArch := strings.TrimSpace(parts[0])
			name := nameArch
			arch := ""
			if idx := strings.LastIndex(nameArch, "."); idx > 0 {
				name = nameArch[:idx]
				arch = nameArch[idx+1:]
			}
			resp.Items = append(resp.Items, PackageInfo{
				Name:        name,
				Arch:        arch,
				Status:      "available",
				Description: strings.TrimSpace(parts[1]),
			})
			if len(resp.Items) >= 100 {
				break
			}
		}
		return resp, nil

	case "apk":
		upList := parseApkUpgradable()
		resp.UpgradableCount = len(upList)
		if mode == "upgradable" {
			for _, p := range upList {
				if filterMatch(p) {
					resp.Items = append(resp.Items, p)
				}
			}
			return resp, nil
		}
		if mode == "installed" {
			out, err := exec.Command("apk", "list", "--installed").Output()
			if err != nil {
				return resp, err
			}
			lines := strings.Split(strings.TrimSpace(string(out)), "\n")
			resp.InstalledCount = len(lines)
			for _, line := range lines {
				fields := strings.Fields(line)
				if len(fields) < 2 {
					continue
				}
				item := PackageInfo{
					Name:        fields[0],
					Arch:        fields[1],
					Status:      "installed",
					Description: strings.Join(fields[2:], " "),
				}
				if filterMatch(item) {
					resp.Items = append(resp.Items, item)
					if len(resp.Items) >= 200 {
						break
					}
				}
			}
			return resp, nil
		}
		out, err := exec.Command("apk", "search", "-v", q).Output()
		if err != nil {
			return resp, err
		}
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			parts := strings.SplitN(line, " - ", 2)
			desc := ""
			if len(parts) == 2 {
				desc = strings.TrimSpace(parts[1])
			}
			resp.Items = append(resp.Items, PackageInfo{
				Name:        strings.TrimSpace(parts[0]),
				Status:      "available",
				Description: desc,
			})
			if len(resp.Items) >= 100 {
				break
			}
		}
		return resp, nil
	}
	return resp, nil
}

func parseAptUpgradable() []PackageInfo {
	out, _ := exec.Command("apt", "list", "--upgradable").Output()
	var items []PackageInfo
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Listing") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		name := strings.SplitN(fields[0], "/", 2)[0]
		newVer := fields[1]
		arch := fields[2]
		oldVer := ""
		if idx := strings.Index(line, "upgradable from:"); idx >= 0 {
			oldVer = strings.TrimSpace(strings.TrimSuffix(line[idx+len("upgradable from:"):], "]"))
		}
		items = append(items, PackageInfo{
			Name:       name,
			Version:    oldVer,
			NewVersion: newVer,
			Arch:       arch,
			Status:     "upgradable",
		})
	}
	return items
}

func parseDnfUpgradable(mgr string) []PackageInfo {
	out, _ := exec.Command(mgr, "check-update", "-q").Output()
	var items []PackageInfo
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || strings.HasPrefix(line, "Last metadata") || strings.HasPrefix(line, "Obsoleting") {
			continue
		}
		nameArch := fields[0]
		name := nameArch
		arch := ""
		if idx := strings.LastIndex(nameArch, "."); idx > 0 {
			name = nameArch[:idx]
			arch = nameArch[idx+1:]
		}
		items = append(items, PackageInfo{
			Name:       name,
			NewVersion: fields[1],
			Arch:       arch,
			Status:     "upgradable",
		})
	}
	return items
}

func parseApkUpgradable() []PackageInfo {
	out, _ := exec.Command("apk", "version", "-l", "<").Output()
	var items []PackageInfo
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || strings.HasPrefix(line, "Installed:") {
			continue
		}
		items = append(items, PackageInfo{
			Name:       fields[0],
			Version:    fields[0],
			NewVersion: fields[2],
			Status:     "upgradable",
		})
	}
	return items
}

func ValidatePackageAction(action, pkg string) error {
	switch action {
	case "refresh", "upgrade_all":
		return nil
	case "install", "remove", "upgrade":
		pkg = strings.TrimSpace(pkg)
		if !rePkgName.MatchString(pkg) {
			return errors.New("invalid package name")
		}
		return nil
	default:
		return errors.New("unsupported package action (expected refresh|install|remove|upgrade|upgrade_all)")
	}
}

type pkgLogWriter struct {
	mu sync.Mutex
	fn func(string)
}

func (w *pkgLogWriter) Write(p []byte) (int, error) {
	if len(p) > 0 && w.fn != nil {
		w.mu.Lock()
		w.fn(string(p))
		w.mu.Unlock()
	}
	return len(p), nil
}

func RunPackageAction(action, pkg string, appendLog func(string)) error {
	action = strings.TrimSpace(action)
	pkg = strings.TrimSpace(pkg)
	if err := ValidatePackageAction(action, pkg); err != nil {
		return err
	}
	mgr := DetectPkgManager()
	if mgr == "mock" {
		if appendLog != nil {
			appendLog(fmt.Sprintf("[mock] %s %s\ncompleted.\n", action, pkg))
		}
		return nil
	}
	if mgr == "none" {
		return errors.New("no supported package manager detected (apt/dnf/yum/apk)")
	}

	var name string
	var args []string
	switch mgr {
	case "apt":
		name = "apt-get"
		switch action {
		case "refresh":
			args = []string{"-o", "DPkg::Lock::Timeout=30", "update"}
		case "install":
			args = []string{"-o", "DPkg::Lock::Timeout=30", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", "install", "-y", "--", pkg}
		case "remove":
			args = []string{"-o", "DPkg::Lock::Timeout=30", "remove", "-y", "--", pkg}
		case "upgrade":
			args = []string{"-o", "DPkg::Lock::Timeout=30", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", "install", "-y", "--only-upgrade", "--", pkg}
		case "upgrade_all":
			args = []string{"-o", "DPkg::Lock::Timeout=30", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", "upgrade", "-y"}
		}
	case "dnf", "yum":
		name = mgr
		switch action {
		case "refresh":
			args = []string{"makecache"}
		case "install":
			args = []string{"install", "-y", pkg}
		case "remove":
			args = []string{"remove", "-y", pkg}
		case "upgrade":
			args = []string{"upgrade", "-y", pkg}
		case "upgrade_all":
			args = []string{"upgrade", "-y"}
		}
	case "apk":
		name = "apk"
		switch action {
		case "refresh":
			args = []string{"update"}
		case "install":
			args = []string{"add", pkg}
		case "remove":
			args = []string{"del", pkg}
		case "upgrade":
			args = []string{"upgrade", pkg}
		case "upgrade_all":
			args = []string{"upgrade"}
		}
	}

	cmd := exec.Command(name, args...)
	if mgr == "apt" {
		cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	}
	w := &pkgLogWriter{fn: appendLog}
	cmd.Stdout = w
	cmd.Stderr = w
	return cmd.Run()
}

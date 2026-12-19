package cve

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"

	"panel/internal/server/proxyhttp"
	"panel/internal/server/tasks"
	"panel/internal/store"
	"panel/internal/vault"
)

type Finding struct {
	ID               string `json:"id"`
	Scope            string `json:"scope"`
	Package          string `json:"package"`
	Version          string `json:"version"`
	FixedVersion     string `json:"fixed_version,omitempty"`
	CandidateVersion string `json:"candidate_version,omitempty"`
	Upgradable       bool   `json:"upgradable"`
	Urgency          string `json:"urgency,omitempty"`
	Summary          string `json:"summary"`
	Severity         string `json:"severity"`
}

type SecurityUpdate struct {
	Package          string `json:"package"`
	CurrentVersion   string `json:"current_version"`
	CandidateVersion string `json:"candidate_version"`
	Suite            string `json:"suite"`
}

type ScanReport struct {
	PanelGoVersion  string           `json:"panel_go_version"`
	PanelModules    int              `json:"panel_modules"`
	PanelFindings   []Finding        `json:"panel_findings"`
	OSPackageCount  int              `json:"os_package_count"`
	OSFindings      []Finding        `json:"os_findings"`
	SecurityUpdates []SecurityUpdate `json:"security_updates"`
	UpgradableTotal int              `json:"upgradable_total"`
	ScannedAt       int64            `json:"scanned_at"`
}

type cachedVuln struct {
	Summary      string
	Details      string
	DBSeverity   string
	ByEcosystem  map[string]ecoInfo
	FetchedAt    time.Time
}

type ecoInfo struct {
	Urgency string
	Fixed   string
}

type Service struct {
	st        *store.Store
	cacheMu   sync.RWMutex
	vulnCache map[string]cachedVuln
}

func NewService(st *store.Store) *Service {
	return &Service{
		st:        st,
		vulnCache: make(map[string]cachedVuln),
	}
}

var reDebPkg = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.+:-]{0,127}$`)

// SanitizePackages validates Debian package names, deduplicates them, and returns a sorted slice.
func SanitizePackages(pkgs []string) ([]string, error) {
	seen := make(map[string]struct{}, len(pkgs))
	out := make([]string, 0, len(pkgs))
	for _, raw := range pkgs {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		if !reDebPkg.MatchString(p) {
			return nil, fmt.Errorf("invalid package name: %q", p)
		}
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out, nil
}

// MapOSVSeverity maps OSV ecosystem urgency and database severity into normalized severity labels.
func MapOSVSeverity(urgency, dbSeverity string) string {
	switch strings.ToLower(strings.TrimSpace(urgency)) {
	case "unimportant":
		return "UNIMPORTANT"
	case "high", "end-of-life":
		return "HIGH"
	case "medium":
		return "MEDIUM"
	case "low":
		return "LOW"
	}
	switch strings.ToUpper(strings.TrimSpace(dbSeverity)) {
	case "CRITICAL", "HIGH", "MEDIUM", "LOW":
		return strings.ToUpper(strings.TrimSpace(dbSeverity))
	case "MODERATE":
		return "MEDIUM"
	}
	return "UNKNOWN"
}

// ParseAptUpgradable extracts *-security updates and total upgradable count from `apt list --upgradable`.
func ParseAptUpgradable(output string) ([]SecurityUpdate, int) {
	updates := make([]SecurityUpdate, 0)
	total := 0
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "Listing") {
			continue
		}
		slash := strings.IndexByte(line, '/')
		if slash <= 0 {
			continue
		}
		pkg := strings.TrimSpace(line[:slash])
		rest := line[slash+1:]
		fields := strings.Fields(rest)
		if len(fields) < 2 {
			continue
		}
		suites := fields[0]
		cand := fields[1]
		cur := ""
		if idx := strings.Index(rest, "[upgradable from:"); idx >= 0 {
			tail := strings.TrimSpace(rest[idx+len("[upgradable from:"):])
			if end := strings.IndexByte(tail, ']'); end >= 0 {
				cur = strings.TrimSpace(tail[:end])
			}
		}
		total++
		isSec := false
		for _, s := range strings.Split(suites, ",") {
			s = strings.TrimSpace(s)
			if s == "security" || strings.HasSuffix(s, "-security") {
				isSec = true
				break
			}
		}
		if isSec {
			updates = append(updates, SecurityUpdate{
				Package:          pkg,
				CurrentVersion:   cur,
				CandidateVersion: cand,
				Suite:            suites,
			})
		}
	}
	sort.Slice(updates, func(i, j int) bool {
		return updates[i].Package < updates[j].Package
	})
	return updates, total
}

// ParseAptPolicy parses `apt-cache policy` output into pkg -> [installed, candidate].
func ParseAptPolicy(output string) map[string][2]string {
	res := make(map[string][2]string)
	curPkg := ""
	for _, raw := range strings.Split(output, "\n") {
		if raw == "" {
			continue
		}
		if raw[0] != ' ' && raw[0] != '\t' {
			trimmed := strings.TrimSpace(raw)
			if strings.HasSuffix(trimmed, ":") {
				curPkg = strings.TrimSuffix(trimmed, ":")
				if _, ok := res[curPkg]; !ok {
					res[curPkg] = [2]string{}
				}
			}
			continue
		}
		if curPkg == "" {
			continue
		}
		trimmed := strings.TrimSpace(raw)
		if strings.HasPrefix(trimmed, "Installed:") {
			v := res[curPkg]
			v[0] = strings.TrimSpace(strings.TrimPrefix(trimmed, "Installed:"))
			res[curPkg] = v
		} else if strings.HasPrefix(trimmed, "Candidate:") {
			v := res[curPkg]
			v[1] = strings.TrimSpace(strings.TrimPrefix(trimmed, "Candidate:"))
			res[curPkg] = v
		}
	}
	return res
}

func detectOSEcosystem() string {
	b, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return "Debian:13"
	}
	var id, ver string
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			id = strings.ToLower(v)
		case "VERSION_ID":
			ver = v
		}
	}
	switch id {
	case "debian":
		if ver != "" {
			return "Debian:" + ver
		}
		return "Debian:13"
	case "ubuntu":
		if ver != "" {
			return "Ubuntu:" + ver
		}
		return "Ubuntu:24.04"
	case "alpine":
		if ver != "" {
			parts := strings.Split(ver, ".")
			if len(parts) >= 2 {
				return "Alpine:v" + parts[0] + "." + parts[1]
			}
		}
		return "Alpine:v3.20"
	case "almalinux":
		return "AlmaLinux"
	case "rocky":
		return "Rocky Linux"
	case "centos", "rhel":
		return "Red Hat"
	}
	return "Debian:13"
}

func (s *Service) ListSecurityUpdates() ([]SecurityUpdate, int) {
	if runtime.GOOS != "linux" {
		return []SecurityUpdate{}, 0
	}
	out, err := exec.Command("env", "LC_ALL=C", "apt", "list", "--upgradable").Output()
	if err != nil {
		return []SecurityUpdate{}, 0
	}
	return ParseAptUpgradable(string(out))
}

func (s *Service) enrichAptCandidates(findings []Finding) {
	if runtime.GOOS != "linux" || len(findings) == 0 {
		return
	}
	var rawPkgs []string
	for _, f := range findings {
		if f.Scope == "os" && f.Package != "" {
			rawPkgs = append(rawPkgs, f.Package)
		}
	}
	pkgs, err := SanitizePackages(rawPkgs)
	if err != nil || len(pkgs) == 0 {
		return
	}
	args := []string{"LC_ALL=C", "apt-cache", "policy", "--"}
	args = append(args, pkgs...)
	out, err := exec.Command("env", args...).Output()
	if err != nil {
		return
	}
	pol := ParseAptPolicy(string(out))
	for i := range findings {
		if findings[i].Scope != "os" {
			continue
		}
		pair, ok := pol[findings[i].Package]
		if !ok {
			continue
		}
		inst, cand := pair[0], pair[1]
		findings[i].CandidateVersion = cand
		findings[i].Upgradable = inst != "" && inst != "(none)" && cand != "" && cand != "(none)" && cand != inst
	}
}

// enrichOSVFindings enriches CVE findings with details, severity/urgency, and fixed versions via OSV.dev.

func (s *Service) enrichOSVFindings(findings []Finding, osEcosystem string) {
	if len(findings) == 0 {
		return
	}
	seen := make(map[string]struct{}, len(findings))
	var ids []string
	for _, f := range findings {
		if f.ID == "" {
			continue
		}
		if _, ok := seen[f.ID]; !ok {
			seen[f.ID] = struct{}{}
			ids = append(ids, f.ID)
			if len(ids) >= 200 {
				break
			}
		}
	}
	client := proxyhttp.Client(s.st, 6*time.Second)

	jobs := make(chan string, len(ids))
	for _, id := range ids {
		jobs <- id
	}
	close(jobs)

	workers := 10
	if len(ids) < workers {
		workers = len(ids)
	}
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range jobs {
				s.cacheMu.RLock()
				cv, ok := s.vulnCache[id]
				s.cacheMu.RUnlock()
				if ok && time.Since(cv.FetchedAt) < 6*time.Hour {
					continue
				}
				resp, err := client.Get("https://api.osv.dev/v1/vulns/" + url.PathEscape(id))
				if err != nil {
					continue
				}
				if resp.StatusCode == 200 {
					var payload struct {
						Summary          string `json:"summary"`
						Details          string `json:"details"`
						DatabaseSpecific struct {
							Severity string `json:"severity"`
						} `json:"database_specific"`
						Affected []struct {
							Package struct {
								Ecosystem string `json:"ecosystem"`
							} `json:"package"`
							EcosystemSpecific struct {
								Urgency string `json:"urgency"`
							} `json:"ecosystem_specific"`
							Ranges []struct {
								Events []struct {
									Fixed string `json:"fixed"`
								} `json:"events"`
							} `json:"ranges"`
						} `json:"affected"`
					}
					if json.NewDecoder(resp.Body).Decode(&payload) == nil {
						byEco := make(map[string]ecoInfo, len(payload.Affected))
						for _, a := range payload.Affected {
							eco := strings.TrimSpace(a.Package.Ecosystem)
							if eco == "" {
								continue
							}
							fixed := ""
							for _, r := range a.Ranges {
								for _, ev := range r.Events {
									if ev.Fixed != "" {
										fixed = ev.Fixed
										break
									}
								}
								if fixed != "" {
									break
								}
							}
							if _, exists := byEco[eco]; !exists {
								byEco[eco] = ecoInfo{
									Urgency: strings.TrimSpace(a.EcosystemSpecific.Urgency),
									Fixed:   fixed,
								}
							}
						}
						s.cacheMu.Lock()
						if len(s.vulnCache) >= 2000 {
							var oldestKey string
							var oldestTS time.Time
							for k, v := range s.vulnCache {
								if time.Since(v.FetchedAt) >= 6*time.Hour {
									delete(s.vulnCache, k)
								} else if oldestKey == "" || v.FetchedAt.Before(oldestTS) {
									oldestKey = k
									oldestTS = v.FetchedAt
								}
							}
							if len(s.vulnCache) >= 2000 && oldestKey != "" {
								delete(s.vulnCache, oldestKey)
							}
						}
						s.vulnCache[id] = cachedVuln{
							Summary:     strings.TrimSpace(payload.Summary),
							Details:     strings.TrimSpace(payload.Details),
							DBSeverity:  strings.TrimSpace(payload.DatabaseSpecific.Severity),
							ByEcosystem: byEco,
							FetchedAt:   time.Now(),
						}
						s.cacheMu.Unlock()
					}
				}
				resp.Body.Close()
			}
		}()
	}
	wg.Wait()

	s.cacheMu.RLock()
	defer s.cacheMu.RUnlock()
	for i := range findings {
		cv, ok := s.vulnCache[findings[i].ID]
		if !ok {
			continue
		}
		targetEco := "Go"
		if findings[i].Scope == "os" {
			targetEco = osEcosystem
		}
		info, found := cv.ByEcosystem[targetEco]
		if !found {
			for eco, ei := range cv.ByEcosystem {
				if strings.HasPrefix(eco, strings.Split(targetEco, ":")[0]) {
					info = ei
					found = true
					break
				}
			}
		}
		if found {
			findings[i].Urgency = info.Urgency
			findings[i].FixedVersion = info.Fixed
		}
		findings[i].Severity = MapOSVSeverity(findings[i].Urgency, cv.DBSeverity)
		sum := cv.Summary
		if sum == "" && cv.Details != "" {
			oneLine := strings.Join(strings.Fields(cv.Details), " ")
			if len(oneLine) > 180 {
				oneLine = oneLine[:177] + "..."
			}
			sum = oneLine
		}
		if sum != "" {
			findings[i].Summary = sum
		}
	}
}

func severityRank(sev string) int {
	switch sev {
	case "CRITICAL":
		return 0
	case "HIGH":
		return 1
	case "MEDIUM":
		return 2
	case "LOW":
		return 3
	case "UNKNOWN":
		return 4
	case "UNIMPORTANT":
		return 5
	default:
		return 4
	}
}

func sortFindings(list []Finding) {
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].Upgradable != list[j].Upgradable {
			return list[i].Upgradable
		}
		ri, rj := severityRank(list[i].Severity), severityRank(list[j].Severity)
		if ri != rj {
			return ri < rj
		}
		if list[i].Package != list[j].Package {
			return list[i].Package < list[j].Package
		}
		return list[i].ID < list[j].ID
	})
}

func (s *Service) ScanNow() (ScanReport, error) {
	now := time.Now().Unix()
	osEco := detectOSEcosystem()
	rep := ScanReport{
		PanelGoVersion:  runtime.Version(),
		ScannedAt:       now,
		PanelFindings:   []Finding{},
		OSFindings:      []Finding{},
		SecurityUpdates: []SecurityUpdate{},
	}

	type osvPkg struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	}
	type osvQuery struct {
		Package osvPkg `json:"package"`
		Version string `json:"version"`
		BinPkg  string `json:"-"`
	}

	// 1. Panel Go SBOM query via OSV.dev
	var goQueries []osvQuery
	if bi, ok := debug.ReadBuildInfo(); ok {
		rep.PanelModules = len(bi.Deps)
		goQueries = append(goQueries, osvQuery{
			Package: osvPkg{Name: "stdlib", Ecosystem: "Go"},
			Version: strings.TrimPrefix(runtime.Version(), "go"),
		})
		for _, d := range bi.Deps {
			if len(goQueries) >= 40 {
				break
			}
			goQueries = append(goQueries, osvQuery{
				Package: osvPkg{Name: d.Path, Ecosystem: "Go"},
				Version: d.Version,
			})
		}
	}
	var scanErr error
	if len(goQueries) > 0 {
		var rawQ []any
		var binNames []string
		for _, q := range goQueries {
			rawQ = append(rawQ, map[string]any{"package": q.Package, "version": q.Version})
			binNames = append(binNames, q.Package.Name)
		}
		findings, qerr := s.queryOSVBatch("panel", rawQ, binNames)
		rep.PanelFindings = findings
		if qerr != nil {
			scanErr = qerr
		}
	}

	// 2. Host OS packages (Debian/Ubuntu dpkg-query, RHEL/CentOS rpm, Alpine apk)
	if runtime.GOOS == "linux" {
		var osQueries []any
		var binNames []string
		interesting := func(name string) bool {
			return strings.Contains(name, "openssh") || strings.Contains(name, "openssl") || strings.Contains(name, "libssl") ||
				strings.Contains(name, "curl") || strings.Contains(name, "nginx") || strings.Contains(name, "docker") ||
				strings.Contains(name, "systemd") || strings.Contains(name, "glibc") || strings.Contains(name, "libc6") ||
				strings.Contains(name, "sudo") || strings.Contains(name, "git")
		}
		if _, err := exec.LookPath("dpkg-query"); err == nil {
			out, derr := exec.Command("dpkg-query", "-W", "-f=${Package}\t${source:Package}\t${Version}\n").Output()
			if derr != nil {
				if scanErr == nil {
					scanErr = fmt.Errorf("dpkg-query failed: %w", derr)
				}
			} else {
				lines := strings.Split(strings.TrimSpace(string(out)), "\n")
				rep.OSPackageCount = len(lines)
				for _, ln := range lines {
					p := strings.SplitN(ln, "\t", 3)
					if len(p) != 3 {
						continue
					}
					binPkg := strings.TrimSpace(p[0])
					srcPkg := binPkg
					if fields := strings.Fields(p[1]); len(fields) > 0 && fields[0] != "" {
						srcPkg = fields[0]
					}
					ver := strings.TrimSpace(p[2])
					if interesting(binPkg) {
						osQueries = append(osQueries, map[string]any{
							"package": osvPkg{Name: srcPkg, Ecosystem: osEco},
							"version": ver,
						})
						binNames = append(binNames, binPkg)
					}
				}
			}
		} else if _, err := exec.LookPath("rpm"); err == nil {
			out, rerr := exec.Command("rpm", "-qa", "--qf", "%{NAME}\t%{SOURCERPM}\t%{VERSION}-%{RELEASE}\n").Output()
			if rerr != nil {
				if scanErr == nil {
					scanErr = fmt.Errorf("rpm failed: %w", rerr)
				}
			} else {
				lines := strings.Split(strings.TrimSpace(string(out)), "\n")
				rep.OSPackageCount = len(lines)
				for _, ln := range lines {
					p := strings.SplitN(ln, "\t", 3)
					if len(p) != 3 {
						continue
					}
					binPkg := strings.TrimSpace(p[0])
					ver := strings.TrimSpace(p[2])
					if interesting(binPkg) {
						osQueries = append(osQueries, map[string]any{
							"package": osvPkg{Name: binPkg, Ecosystem: osEco},
							"version": ver,
						})
						binNames = append(binNames, binPkg)
					}
				}
			}
		} else if _, err := exec.LookPath("apk"); err == nil {
			out, aerr := exec.Command("apk", "info", "-v").Output()
			if aerr != nil {
				if scanErr == nil {
					scanErr = fmt.Errorf("apk info failed: %w", aerr)
				}
			} else {
				lines := strings.Split(strings.TrimSpace(string(out)), "\n")
				rep.OSPackageCount = len(lines)
				for _, ln := range lines {
					ln = strings.TrimSpace(ln)
					if ln == "" {
						continue
					}
					parts := strings.Split(ln, "-")
					if len(parts) >= 3 {
						binPkg := strings.Join(parts[:len(parts)-2], "-")
						ver := strings.Join(parts[len(parts)-2:], "-")
						if interesting(binPkg) {
							osQueries = append(osQueries, map[string]any{
								"package": osvPkg{Name: binPkg, Ecosystem: osEco},
								"version": ver,
							})
							binNames = append(binNames, binPkg)
						}
					}
				}
			}
		}
		if len(osQueries) > 0 {
			findings, qerr := s.queryOSVBatch("os", osQueries, binNames)
			rep.OSFindings = findings
			if qerr != nil && scanErr == nil {
				scanErr = qerr
			}
		}
	}

	s.enrichOSVFindings(rep.PanelFindings, osEco)
	s.enrichOSVFindings(rep.OSFindings, osEco)
	s.enrichAptCandidates(rep.OSFindings)
	sortFindings(rep.PanelFindings)
	sortFindings(rep.OSFindings)
	rep.SecurityUpdates, rep.UpgradableTotal = s.ListSecurityUpdates()

	if scanErr != nil && len(rep.PanelFindings) == 0 && len(rep.OSFindings) == 0 {
		return rep, scanErr
	}

	panelJSON, _ := json.Marshal(rep.PanelFindings)
	osJSON, _ := json.Marshal(rep.OSFindings)
	_, _ = s.st.DB.Exec(`INSERT INTO cve_scans(id, node_id, scope, total_packages, vuln_count, high_count, findings_json, scanned_at) VALUES (?, 'local', 'panel', ?, ?, ?, ?, ?)`,
		"cve_"+vault.RandomHex(6), rep.PanelModules, len(rep.PanelFindings), countHigh(rep.PanelFindings), string(panelJSON), now)
	_, _ = s.st.DB.Exec(`INSERT INTO cve_scans(id, node_id, scope, total_packages, vuln_count, high_count, findings_json, scanned_at) VALUES (?, 'local', 'os', ?, ?, ?, ?, ?)`,
		"cve_"+vault.RandomHex(6), rep.OSPackageCount, len(rep.OSFindings), countHigh(rep.OSFindings), string(osJSON), now)

	return rep, nil
}

func (s *Service) Latest() ScanReport {
	rep := ScanReport{
		PanelGoVersion:  runtime.Version(),
		PanelFindings:   []Finding{},
		OSFindings:      []Finding{},
		SecurityUpdates: []SecurityUpdate{},
	}
	var pJSON, oJSON string
	var pTotal, oTotal int
	var pTS, oTS int64
	_ = s.st.DB.QueryRow(`SELECT total_packages, findings_json, scanned_at FROM cve_scans WHERE node_id='local' AND scope='panel' ORDER BY scanned_at DESC LIMIT 1`).Scan(&pTotal, &pJSON, &pTS)
	_ = s.st.DB.QueryRow(`SELECT total_packages, findings_json, scanned_at FROM cve_scans WHERE node_id='local' AND scope='os' ORDER BY scanned_at DESC LIMIT 1`).Scan(&oTotal, &oJSON, &oTS)
	rep.PanelModules = pTotal
	rep.OSPackageCount = oTotal
	if oTS > pTS {
		rep.ScannedAt = oTS
	} else {
		rep.ScannedAt = pTS
	}
	if pJSON != "" {
		_ = json.Unmarshal([]byte(pJSON), &rep.PanelFindings)
	}
	if oJSON != "" {
		_ = json.Unmarshal([]byte(oJSON), &rep.OSFindings)
	}
	s.enrichAptCandidates(rep.OSFindings)
	sortFindings(rep.PanelFindings)
	sortFindings(rep.OSFindings)
	rep.SecurityUpdates, rep.UpgradableTotal = s.ListSecurityUpdates()
	return rep
}

func (s *Service) queryOSVBatch(scope string, queries []any, pkgNames []string) ([]Finding, error) {
	payload, _ := json.Marshal(map[string]any{"queries": queries})
	client := proxyhttp.Client(s.st, 10*time.Second)
	resp, err := client.Post("https://api.osv.dev/v1/querybatch", "application/json", bytes.NewReader(payload))
	if err != nil {
		return []Finding{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return []Finding{}, fmt.Errorf("osv querybatch status %d", resp.StatusCode)
	}

	var batchResp struct {
		Results []struct {
			Vulns []struct {
				ID      string `json:"id"`
				Summary string `json:"summary"`
			} `json:"vulns"`
		} `json:"results"`
	}
	if derr := json.NewDecoder(resp.Body).Decode(&batchResp); derr != nil {
		return []Finding{}, derr
	}
	rawQueries, _ := json.Marshal(queries)
	var qItems []struct {
		Package struct {
			Name string `json:"name"`
		} `json:"package"`
		Version string `json:"version"`
	}
	_ = json.Unmarshal(rawQueries, &qItems)

	findings := make([]Finding, 0)
	for i, res := range batchResp.Results {
		if i >= len(qItems) {
			break
		}
		pkgName := qItems[i].Package.Name
		if i < len(pkgNames) && pkgNames[i] != "" {
			pkgName = pkgNames[i]
		}
		for _, v := range res.Vulns {
			sum := v.Summary
			if sum == "" {
				sum = "Known advisory detected in OSV.dev"
			}
			findings = append(findings, Finding{
				ID:       v.ID,
				Scope:    scope,
				Package:  pkgName,
				Version:  qItems[i].Version,
				Summary:  sum,
				Severity: "UNKNOWN",
			})
		}
	}
	return findings, nil
}

func (s *Service) FixPackage(pkg string) (string, error) {
	var b strings.Builder
	err := s.FixPackageStream(pkg, func(str string) { b.WriteString(str) })
	return b.String(), err
}

func (s *Service) FixPackageStream(pkg string, logf func(string)) error {
	return s.FixPackageStreamContext(context.Background(), pkg, logf)
}

func (s *Service) FixPackageStreamContext(ctx context.Context, pkg string, logf func(string)) error {
	return s.FixPackagesStreamContext(ctx, []string{pkg}, logf)
}

// FixPackagesStream upgrades one or more deduplicated Debian packages safely without shell interpolation,
// preserving existing modified configuration files and refreshing the CVE scan report afterward.
func (s *Service) FixPackagesStream(pkgs []string, logf func(string)) error {
	return s.FixPackagesStreamContext(context.Background(), pkgs, logf)
}

// FixPackagesStreamContext is the cancellable context-aware variant of FixPackagesStream.
func (s *Service) FixPackagesStreamContext(ctx context.Context, pkgs []string, logf func(string)) error {
	if logf == nil {
		logf = func(string) {}
	}
	clean, err := SanitizePackages(pkgs)
	if err != nil {
		return err
	}
	if len(clean) == 0 {
		return fmt.Errorf("no packages specified")
	}
	if runtime.GOOS != "linux" {
		logf(fmt.Sprintf("[win-mock] upgraded %d packages: %s\n", len(clean), strings.Join(clean, ", ")))
		return nil
	}
	logf(fmt.Sprintf("[cve] updating apt package index (%d unique packages to upgrade)...\n", len(clean)))
	if err := tasks.RunCmdStreamContext(ctx, "env", []string{
		"DEBIAN_FRONTEND=noninteractive",
		"apt-get", "-o", "DPkg::Lock::Timeout=120", "update",
	}, logf); err != nil {
		return err
	}
	args := []string{
		"DEBIAN_FRONTEND=noninteractive",
		"apt-get",
		"-o", "DPkg::Lock::Timeout=120",
		"-o", "Dpkg::Options::=--force-confdef",
		"-o", "Dpkg::Options::=--force-confold",
		"install", "-y", "--only-upgrade", "--",
	}
	args = append(args, clean...)
	logf(fmt.Sprintf("[cve] upgrading packages: %s\n", strings.Join(clean, " ")))
	if err := tasks.RunCmdStreamContext(ctx, "env", args, logf); err != nil {
		return err
	}
	logf("[cve] upgrade complete; re-scanning CVEs via OSV.dev...\n")
	if rep, err := s.ScanNow(); err == nil {
		logf(fmt.Sprintf("[cve] rescan done: panel=%d, os=%d, security_updates=%d\n", len(rep.PanelFindings), len(rep.OSFindings), len(rep.SecurityUpdates)))
	} else {
		logf(fmt.Sprintf("[cve] warning: rescan failed: %v\n", err))
	}
	return nil
}

// FixSecurityUpdatesStream upgrades all host packages with available *-security candidates.
func (s *Service) FixSecurityUpdatesStream(logf func(string)) error {
	return s.FixSecurityUpdatesStreamContext(context.Background(), logf)
}

// FixSecurityUpdatesStreamContext is the cancellable context-aware variant of FixSecurityUpdatesStream.
func (s *Service) FixSecurityUpdatesStreamContext(ctx context.Context, logf func(string)) error {
	if logf == nil {
		logf = func(string) {}
	}
	if runtime.GOOS != "linux" {
		logf("[win-mock] upgraded 0 security packages\n")
		return nil
	}
	logf("[cve] updating apt package index for security repositories...\n")
	if err := tasks.RunCmdStreamContext(ctx, "env", []string{
		"DEBIAN_FRONTEND=noninteractive",
		"apt-get", "-o", "DPkg::Lock::Timeout=120", "update",
	}, logf); err != nil {
		return err
	}
	secUpdates, _ := s.ListSecurityUpdates()
	if len(secUpdates) == 0 {
		logf("[cve] all security packages are already up to date.\n")
		return nil
	}
	pkgs := make([]string, 0, len(secUpdates))
	for _, u := range secUpdates {
		pkgs = append(pkgs, u.Package)
	}
	clean, err := SanitizePackages(pkgs)
	if err != nil {
		return err
	}
	logf(fmt.Sprintf("[cve] upgrading %d security packages: %s\n", len(clean), strings.Join(clean, " ")))
	args := []string{
		"DEBIAN_FRONTEND=noninteractive",
		"apt-get",
		"-o", "DPkg::Lock::Timeout=120",
		"-o", "Dpkg::Options::=--force-confdef",
		"-o", "Dpkg::Options::=--force-confold",
		"install", "-y", "--only-upgrade", "--",
	}
	args = append(args, clean...)
	if err := tasks.RunCmdStreamContext(ctx, "env", args, logf); err != nil {
		return err
	}
	logf("[cve] security upgrade complete; re-scanning CVEs via OSV.dev...\n")
	if rep, err := s.ScanNow(); err == nil {
		logf(fmt.Sprintf("[cve] rescan done: panel=%d, os=%d, security_updates=%d\n", len(rep.PanelFindings), len(rep.OSFindings), len(rep.SecurityUpdates)))
	} else {
		logf(fmt.Sprintf("[cve] warning: rescan failed: %v\n", err))
	}
	return nil
}

func countHigh(list []Finding) int {
	n := 0
	for _, f := range list {
		if f.Severity == "HIGH" || f.Severity == "CRITICAL" {
			n++
		}
	}
	return n
}

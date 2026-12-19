package process

import (
	"bufio"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

type ServiceDetail struct {
	Name          string `json:"name"`
	Load          string `json:"load"`
	ActiveState   string `json:"active_state"`
	SubState      string `json:"sub_state"`
	Desc          string `json:"desc"`
	Active        bool   `json:"active"`
	Enabled       bool   `json:"enabled"`
	UnitFileState string `json:"unit_file_state"`
	Custom        bool   `json:"custom"`
}

type JournalQuery struct {
	Unit     string
	Priority string
	Since    string
	Lines    int
	Grep     string
	Reverse  bool
}

var (
	reSystemdUnit = regexp.MustCompile(`^[a-zA-Z0-9@_.:-]{1,128}$`)
	coreUnits     = map[string]bool{
		"panel-server.service":     true,
		"panel-agent.service":      true,
		"panel-iperf3.service":     true,
		"panel-acme-renew.service": true,
		"ssh.service":              true,
		"sshd.service":             true,
		"docker.service":           true,
		"containerd.service":       true,
		"nginx.service":            true,
		"openresty.service":        true,
		"nftables.service":         true,
		"ufw.service":              true,
		"firewalld.service":        true,
		"cron.service":             true,
		"postgresql.service":       true,
		"mariadb.service":          true,
		"mysql.service":            true,
		"redis-server.service":     true,
		"wg-quick@wg0.service":     true,
	}
)

func ValidateUnitName(name string) error {
	s := strings.TrimSpace(name)
	if s == "" || strings.HasPrefix(s, "-") || !reSystemdUnit.MatchString(s) {
		return fmt.Errorf("invalid systemd unit name: %q", name)
	}
	return nil
}

func isCoreOrPanelUnit(name string) bool {
	if strings.HasPrefix(name, "panel-") {
		return true
	}
	return coreUnits[name]
}

func ParseUnitFiles(raw string) map[string]string {
	out := make(map[string]string)
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		fields := strings.Fields(strings.TrimSpace(sc.Text()))
		if len(fields) >= 2 {
			out[fields[0]] = fields[1]
		}
	}
	return out
}

func ParseSystemctlUnits(raw string, enabledMap map[string]string, showAll bool, q, stateFilter string) []ServiceDetail {
	q = strings.ToLower(strings.TrimSpace(q))
	stateFilter = strings.ToLower(strings.TrimSpace(stateFilter))
	out := make([]ServiceDetail, 0)
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		name := strings.TrimPrefix(fields[0], "●")
		name = strings.TrimSpace(name)
		if name == "" || !strings.Contains(name, ".service") {
			continue
		}
		load := fields[1]
		activeState := fields[2]
		subState := fields[3]
		desc := strings.Join(fields[4:], " ")
		custom := strings.HasPrefix(name, "panel-app-")
		if !showAll && q == "" && !isCoreOrPanelUnit(name) {
			continue
		}
		if stateFilter != "" && stateFilter != "all" {
			if strings.ToLower(activeState) != stateFilter {
				continue
			}
		}
		if q != "" && !strings.Contains(strings.ToLower(name), q) && !strings.Contains(strings.ToLower(desc), q) {
			continue
		}
		ufState := enabledMap[name]
		enabled := ufState == "enabled" || ufState == "enabled-runtime" || ufState == "static"
		out = append(out, ServiceDetail{
			Name:          name,
			Load:          load,
			ActiveState:   activeState,
			SubState:      subState,
			Desc:          desc,
			Active:        activeState == "active",
			Enabled:       enabled,
			UnitFileState: ufState,
			Custom:        custom,
		})
	}
	return out
}

func BuildJournalArgs(opts JournalQuery) ([]string, error) {
	args := []string{"--no-pager"}
	if u := strings.TrimSpace(opts.Unit); u != "" {
		if err := ValidateUnitName(u); err != nil {
			return nil, err
		}
		args = append(args, "-u", u)
	}
	if p := strings.ToLower(strings.TrimSpace(opts.Priority)); p != "" {
		switch p {
		case "emerg", "alert", "crit", "err", "warning", "notice", "info", "debug", "0", "1", "2", "3", "4", "5", "6", "7":
			args = append(args, "-p", p)
		default:
			return nil, errors.New("invalid journal priority")
		}
	}
	if sc := strings.ToLower(strings.TrimSpace(opts.Since)); sc != "" {
		sinceMap := map[string]string{
			"15m": "-15 minutes",
			"1h":  "-1 hour",
			"6h":  "-6 hours",
			"24h": "-24 hours",
			"7d":  "-7 days",
		}
		val, ok := sinceMap[sc]
		if !ok {
			return nil, errors.New("invalid since window")
		}
		args = append(args, "--since", val)
	}
	lines := opts.Lines
	if lines <= 0 {
		lines = 200
	}
	if lines > 1000 {
		lines = 1000
	}
	args = append(args, "-n", strconv.Itoa(lines))
	if opts.Reverse {
		args = append(args, "-r")
	}
	return args, nil
}

func FilterJournalLines(raw, grep string) string {
	g := strings.ToLower(strings.TrimSpace(grep))
	if g == "" {
		return raw
	}
	var kept []string
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		ln := sc.Text()
		if strings.Contains(strings.ToLower(ln), g) {
			kept = append(kept, ln)
		}
	}
	return strings.Join(kept, "\n")
}

//go:build linux

package provider

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/creack/pty"
	"github.com/shirou/gopsutil/v4/load"
	"github.com/shirou/gopsutil/v4/mem"
)

type linuxProvider struct {
	dataDir string
}

func New(dataDir string) OSProvider {
	return &linuxProvider{dataDir: dataDir}
}

func (p *linuxProvider) RootDiskPath() string { return "/" }

func (p *linuxProvider) LoadAvg() (float64, float64, float64) {
	avg, err := load.Avg()
	if err != nil {
		return 0, 0, 0
	}
	return avg.Load1, avg.Load5, avg.Load15
}

func (p *linuxProvider) DockerAvailable() bool {
	if _, err := os.Stat("/var/run/docker.sock"); err != nil {
		return false
	}
	c := p.DockerHTTPClient()
	resp, err := c.Get("http://docker/_ping")
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func (p *linuxProvider) DockerHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", "/var/run/docker.sock")
			},
		},
	}
}

func (p *linuxProvider) detectFirewallDriver() string {
	if _, err := exec.LookPath("nft"); err == nil {
		return "nftables"
	}
	if _, err := exec.LookPath("ufw"); err == nil {
		return "ufw"
	}
	if _, err := exec.LookPath("firewall-cmd"); err == nil {
		return "firewalld"
	}
	return "nftables"
}

func validateFirewallRuleArgs(proto, port, source string) (protos []string, cleanPort string, cleanSource string, isV6 bool, err error) {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "tcp":
		protos = []string{"tcp"}
	case "udp":
		protos = []string{"udp"}
	case "tcp+udp":
		protos = []string{"tcp", "udp"}
	default:
		return nil, "", "", false, fmt.Errorf("invalid protocol: %q", proto)
	}
	cleanPort = strings.TrimSpace(port)
	if cleanPort != "" {
		reP := regexp.MustCompile(`^(\d{1,5})(?:-(\d{1,5}))?$`)
		m := reP.FindStringSubmatch(cleanPort)
		if len(m) == 0 {
			return nil, "", "", false, fmt.Errorf("invalid port: %q", port)
		}
		p1, _ := strconv.Atoi(m[1])
		if p1 < 1 || p1 > 65535 {
			return nil, "", "", false, fmt.Errorf("port out of range: %q", port)
		}
		if m[2] != "" {
			p2, _ := strconv.Atoi(m[2])
			if p2 < p1 || p2 > 65535 {
				return nil, "", "", false, fmt.Errorf("port range invalid: %q", port)
			}
		}
	}
	cleanSource = strings.TrimSpace(source)
	if cleanSource != "" && cleanSource != "0.0.0.0/0" && cleanSource != "::/0" {
		if strings.Contains(cleanSource, "/") {
			ip, _, cerr := net.ParseCIDR(cleanSource)
			if cerr != nil || ip == nil {
				return nil, "", "", false, fmt.Errorf("invalid source CIDR: %q", source)
			}
			isV6 = ip.To4() == nil
		} else {
			ip := net.ParseIP(cleanSource)
			if ip == nil {
				return nil, "", "", false, fmt.Errorf("invalid source IP: %q", source)
			}
			isV6 = ip.To4() == nil
		}
	} else if cleanSource == "::/0" {
		isV6 = true
	}
	return protos, cleanPort, cleanSource, isV6, nil
}

func persistNFTTable() {
	out, err := exec.Command("nft", "list", "table", "inet", "panel_fw").Output()
	if err != nil {
		return
	}
	_ = os.MkdirAll("/etc/nftables.d", 0o755)
	_ = os.WriteFile("/etc/nftables.d/panel_fw.nft", append([]byte("flush table inet panel_fw\n"), out...), 0o644)
	if conf, rerr := os.ReadFile("/etc/nftables.conf"); rerr == nil && !strings.Contains(string(conf), "/etc/nftables.d/*.nft") {
		updated := strings.TrimRight(string(conf), "\n") + "\ninclude \"/etc/nftables.d/*.nft\"\n"
		_ = os.WriteFile("/etc/nftables.conf", []byte(updated), 0o644)
	}
}

func (p *linuxProvider) panelEffectivePorts() (sshPort, webPort, apiPort int) {
	sshPort = 22
	if cfg, err := p.ReadSSHDConfig(); err == nil && cfg.Port > 0 {
		sshPort = cfg.Port
	}
	webPort = 18888
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv("PANEL_WEB_PORT"))); err == nil && v > 0 && v <= 65535 {
		webPort = v
	}
	apiPort = 19999
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv("PANEL_API_PORT"))); err == nil && v > 0 && v <= 65535 {
		apiPort = v
	}
	return sshPort, webPort, apiPort
}

func (p *linuxProvider) FirewallStatus() (string, bool, []FirewallRule, error) {
	drv := p.detectFirewallDriver()
	switch drv {
	case "ufw":
		out, err := exec.Command("ufw", "status", "numbered").CombinedOutput()
		if err != nil {
			return drv, false, []FirewallRule{}, nil
		}
		txt := string(out)
		active := strings.Contains(txt, "Status: active")
		var rules []FirewallRule
		reUfw := regexp.MustCompile(`^\[\s*(\d+)\]\s+(\S+)\s+(ALLOW|DENY|REJECT)\s+(?:IN\s+)?(\S+)(?:\s+#\s*(.*))?$`)
		sc := bufio.NewScanner(strings.NewReader(txt))
		for sc.Scan() {
			m := reUfw.FindStringSubmatch(strings.TrimSpace(sc.Text()))
			if len(m) >= 5 {
				act := "ACCEPT"
				if m[3] != "ALLOW" {
					act = "DROP"
				}
				portProto := strings.Split(m[2], "/")
				portStr := portProto[0]
				protoStr := "TCP+UDP"
				if len(portProto) > 1 {
					protoStr = strings.ToUpper(portProto[1])
				}
				src := m[4]
				if src == "Anywhere" || src == "Anywhere(v6)" {
					src = "0.0.0.0/0"
				}
				note := "ufw"
				if len(m) > 5 && strings.TrimSpace(m[5]) != "" {
					note = strings.TrimSpace(m[5])
				}
				rules = append(rules, FirewallRule{
					ID: "ufw_" + m[1], Handle: m[1], Action: act, Proto: protoStr, Port: portStr, Source: src, Proc: "-", Note: note,
				})
			}
		}
		return drv, active, rules, nil
	case "firewalld":
		if exec.Command("firewall-cmd", "--state").Run() != nil {
			return drv, false, []FirewallRule{}, nil
		}
		var rules []FirewallRule
		if out, err := exec.Command("firewall-cmd", "--list-ports").Output(); err == nil {
			for i, tok := range strings.Fields(string(out)) {
				parts := strings.Split(tok, "/")
				if len(parts) == 2 {
					rules = append(rules, FirewallRule{
						ID: fmt.Sprintf("fwd_port_%d_%s", i, tok), Handle: tok, Action: "ACCEPT", Proto: strings.ToUpper(parts[1]), Port: parts[0], Source: "0.0.0.0/0", Proc: "-", Note: "firewalld",
					})
				}
			}
		}
		if out, err := exec.Command("firewall-cmd", "--list-rich-rules").Output(); err == nil {
			sc := bufio.NewScanner(strings.NewReader(string(out)))
			idx := 0
			for sc.Scan() {
				ln := strings.TrimSpace(sc.Text())
				if ln == "" {
					continue
				}
				idx++
				act := "ACCEPT"
				if strings.Contains(ln, "drop") || strings.Contains(ln, "reject") {
					act = "DROP"
				}
				src := "0.0.0.0/0"
				if sm := regexp.MustCompile(`source address="([^"]+)"`).FindStringSubmatch(ln); len(sm) == 2 {
					src = sm[1]
				}
				portStr, protoStr := "-", "TCP"
				if pm := regexp.MustCompile(`port port="([^"]+)" protocol="([^"]+)"`).FindStringSubmatch(ln); len(pm) == 3 {
					portStr = pm[1]
					protoStr = strings.ToUpper(pm[2])
				}
				rules = append(rules, FirewallRule{
					ID: "fwd_rich_" + strconv.Itoa(idx), Handle: ln, Action: act, Proto: protoStr, Port: portStr, Source: src, Proc: "-", Note: "firewalld",
				})
			}
		}
		return drv, true, rules, nil
	default:
		out, err := exec.Command("nft", "-a", "list", "table", "inet", "panel_fw").CombinedOutput()
		if err != nil {
			return drv, false, []FirewallRule{}, nil
		}
		var rules []FirewallRule
		rePort := regexp.MustCompile(`(?:(?:ip6?|ip)\s+saddr\s+(\S+)\s+)?(tcp|udp)\s+dport\s+\{?\s*([0-9,\-\s]+)\s*\}?.*?(accept|drop).*?#\s*handle\s+(\d+)`)
		reComment := regexp.MustCompile(`comment\s+"([^"]+)"`)
		curChain := "input"
		sc := bufio.NewScanner(strings.NewReader(string(out)))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if strings.HasPrefix(line, "chain ") {
				parts := strings.Fields(line)
				if len(parts) >= 2 {
					curChain = parts[1]
				}
				continue
			}
			if m := rePort.FindStringSubmatch(line); len(m) == 6 {
				src := strings.TrimSpace(m[1])
				if src == "" {
					src = "0.0.0.0/0"
				}
				act := "ACCEPT"
				if m[4] == "drop" {
					act = "DROP"
				}
				note := "panel_fw"
				if cm := reComment.FindStringSubmatch(line); len(cm) == 2 {
					note = cm[1]
				}
				rules = append(rules, FirewallRule{
					ID:     fmt.Sprintf("nft_%s_%s", curChain, m[5]),
					Handle: m[5],
					Action: act,
					Proto:  strings.ToUpper(m[2]),
					Port:   strings.ReplaceAll(strings.TrimSpace(m[3]), " ", ""),
					Source: src,
					Proc:   "-",
					Note:   note,
				})
			}
		}
		return drv, true, rules, nil
	}
}

func (p *linuxProvider) FirewallSetEnabled(enabled bool) error {
	drv := p.detectFirewallDriver()
	switch drv {
	case "ufw":
		if enabled {
			sshPort, webPort, apiPort := p.panelEffectivePorts()
			_ = exec.Command("ufw", "allow", strconv.Itoa(sshPort)+"/tcp").Run()
			_ = exec.Command("ufw", "allow", strconv.Itoa(webPort)+"/tcp").Run()
			_ = exec.Command("ufw", "allow", strconv.Itoa(apiPort)+"/tcp").Run()
			return exec.Command("ufw", "--force", "enable").Run()
		}
		return exec.Command("ufw", "disable").Run()
	case "firewalld":
		if enabled {
			if out, err := exec.Command("systemctl", "enable", "--now", "firewalld").CombinedOutput(); err != nil {
				return fmt.Errorf("firewalld enable: %s (%w)", string(out), err)
			}
			sshPort, webPort, apiPort := p.panelEffectivePorts()
			_ = exec.Command("firewall-cmd", "--permanent",
				"--add-port="+strconv.Itoa(sshPort)+"/tcp",
				"--add-port="+strconv.Itoa(webPort)+"/tcp",
				"--add-port="+strconv.Itoa(apiPort)+"/tcp").Run()
			return exec.Command("firewall-cmd", "--reload").Run()
		}
		return exec.Command("systemctl", "disable", "--now", "firewalld").Run()
	default:
		if !enabled {
			_ = exec.Command("nft", "delete", "table", "inet", "panel_fw").Run()
			_ = os.Remove("/etc/nftables.d/panel_fw.nft")
			return nil
		}
		sshPort, webPort, apiPort := p.panelEffectivePorts()
		script := fmt.Sprintf(`add table inet panel_fw
add chain inet panel_fw blacklist
add chain inet panel_fw input { type filter hook input priority 0; policy drop; }
add rule inet panel_fw input iif "lo" accept
add rule inet panel_fw input jump blacklist
add rule inet panel_fw input ct state established,related accept
add rule inet panel_fw input ip protocol icmp accept
add rule inet panel_fw input ip6 nexthdr ipv6-icmp accept
add rule inet panel_fw input tcp dport %d accept
add rule inet panel_fw input tcp dport %d accept
add rule inet panel_fw input tcp dport %d accept
`, sshPort, webPort, apiPort)
		cmd := exec.Command("nft", "-f", "-")
		cmd.Stdin = strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("nft init failed: %s (%w)", string(out), err)
		}
		persistNFTTable()
		return nil
	}
}

func (p *linuxProvider) FirewallAddRule(action, proto, port, source, note string) error {
	drv, enabled, _, _ := p.FirewallStatus()
	if !enabled {
		return errors.New("firewall is disabled; enable firewall first")
	}
	protos, cleanPort, cleanSource, isV6, err := validateFirewallRuleArgs(proto, port, source)
	if err != nil {
		return err
	}
	if cleanPort == "" {
		return errors.New("port is required")
	}
	isDrop := strings.EqualFold(action, "DROP") || strings.EqualFold(action, "DENY")
	sanitizedNote := strings.NewReplacer(`"`, "", `'`, "", "\n", " ", "\r", "").Replace(strings.TrimSpace(note))

	switch drv {
	case "ufw":
		verb := "allow"
		if isDrop {
			verb = "deny"
		}
		for _, pr := range protos {
			args := []string{verb}
			if cleanSource != "" && cleanSource != "0.0.0.0/0" && cleanSource != "::/0" {
				args = append(args, "from", cleanSource, "to", "any", "port", cleanPort, "proto", pr)
			} else {
				args = append(args, cleanPort+"/"+pr)
			}
			if sanitizedNote != "" {
				args = append(args, "comment", sanitizedNote)
			}
			if out, cerr := exec.Command("ufw", args...).CombinedOutput(); cerr != nil {
				return fmt.Errorf("ufw %s: %s (%w)", verb, string(out), cerr)
			}
		}
		return nil
	case "firewalld":
		actStr := "accept"
		if isDrop {
			actStr = "drop"
		}
		fam := "ipv4"
		if isV6 {
			fam = "ipv6"
		}
		for _, pr := range protos {
			if !isDrop && (cleanSource == "" || cleanSource == "0.0.0.0/0" || cleanSource == "::/0") {
				_ = exec.Command("firewall-cmd", "--permanent", "--add-port="+cleanPort+"/"+pr).Run()
			} else {
				srcClause := ""
				if cleanSource != "" && cleanSource != "0.0.0.0/0" && cleanSource != "::/0" {
					srcClause = fmt.Sprintf(`source address="%s" `, cleanSource)
				}
				rich := fmt.Sprintf(`rule family="%s" %sport port="%s" protocol="%s" %s`, fam, srcClause, cleanPort, pr, actStr)
				if out, cerr := exec.Command("firewall-cmd", "--permanent", "--add-rich-rule="+rich).CombinedOutput(); cerr != nil {
					return fmt.Errorf("firewalld add rule: %s (%w)", string(out), cerr)
				}
			}
		}
		return exec.Command("firewall-cmd", "--reload").Run()
	default:
		// Ensure blacklist chain exists on pre-existing panel_fw tables
		_ = exec.Command("nft", "add", "chain", "inet", "panel_fw", "blacklist").Run()
		act := "accept"
		targetChain := "input"
		if isDrop {
			act = "drop"
			targetChain = "blacklist"
		}
		var sb strings.Builder
		for _, pr := range protos {
			sb.WriteString("add rule inet panel_fw " + targetChain + " ")
			if cleanSource != "" && cleanSource != "0.0.0.0/0" && cleanSource != "::/0" {
				if isV6 {
					sb.WriteString("ip6 saddr " + cleanSource + " ")
				} else {
					sb.WriteString("ip saddr " + cleanSource + " ")
				}
			}
			sb.WriteString(fmt.Sprintf("%s dport %s %s", pr, cleanPort, act))
			if sanitizedNote != "" {
				sb.WriteString(fmt.Sprintf(" comment %q", sanitizedNote))
			}
			sb.WriteByte('\n')
		}
		cmd := exec.Command("nft", "-f", "-")
		cmd.Stdin = strings.NewReader(sb.String())
		if out, cerr := cmd.CombinedOutput(); cerr != nil {
			return fmt.Errorf("nft add rule: %s (%w)", string(out), cerr)
		}
		persistNFTTable()
		return nil
	}
}

func (p *linuxProvider) FirewallDeleteRule(id string) error {
	drv := p.detectFirewallDriver()
	switch drv {
	case "ufw":
		num := strings.TrimPrefix(id, "ufw_")
		if _, err := strconv.Atoi(num); err != nil {
			return errors.New("invalid ufw rule id")
		}
		out, err := exec.Command("ufw", "--force", "delete", num).CombinedOutput()
		if err != nil {
			return fmt.Errorf("ufw delete: %s (%w)", string(out), err)
		}
		return nil
	case "firewalld":
		if strings.HasPrefix(id, "fwd_port_") {
			parts := strings.SplitN(strings.TrimPrefix(id, "fwd_port_"), "_", 2)
			if len(parts) == 2 {
				_ = exec.Command("firewall-cmd", "--permanent", "--remove-port="+parts[1]).Run()
				return exec.Command("firewall-cmd", "--reload").Run()
			}
		}
		_, _, rules, _ := p.FirewallStatus()
		for _, r := range rules {
			if r.ID == id && r.Handle != "" {
				_ = exec.Command("firewall-cmd", "--permanent", "--remove-rich-rule="+r.Handle).Run()
				return exec.Command("firewall-cmd", "--reload").Run()
			}
		}
		return errors.New("firewalld rule not found")
	default:
		chain := ""
		handle := ""
		if strings.HasPrefix(id, "nft_blacklist_") {
			chain = "blacklist"
			handle = strings.TrimPrefix(id, "nft_blacklist_")
		} else if strings.HasPrefix(id, "nft_input_") {
			chain = "input"
			handle = strings.TrimPrefix(id, "nft_input_")
		} else {
			handle = strings.TrimPrefix(id, "nft_")
		}
		if _, err := strconv.Atoi(handle); err != nil {
			return errors.New("invalid rule id")
		}
		if chain != "" {
			out, err := exec.Command("nft", "delete", "rule", "inet", "panel_fw", chain, "handle", handle).CombinedOutput()
			if err != nil {
				return fmt.Errorf("nft delete rule: %s (%w)", string(out), err)
			}
			persistNFTTable()
			return nil
		}
		out, err := exec.Command("nft", "delete", "rule", "inet", "panel_fw", "input", "handle", handle).CombinedOutput()
		if err != nil {
			if out2, err2 := exec.Command("nft", "delete", "rule", "inet", "panel_fw", "blacklist", "handle", handle).CombinedOutput(); err2 == nil {
				persistNFTTable()
				return nil
			} else {
				return fmt.Errorf("nft delete rule: %s / %s (%w)", string(out), string(out2), err2)
			}
		}
		persistNFTTable()
		return nil
	}
}

func (p *linuxProvider) ListeningPorts() ([]ListeningPort, error) {
	out, err := exec.Command("ss", "-tulnp").Output()
	if err != nil {
		return []ListeningPort{}, nil
	}
	var res []ListeningPort
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	first := true
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if first {
			first = false
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		localAddr := fields[4]
		idx := strings.LastIndex(localAddr, ":")
		addr, port := localAddr, ""
		if idx >= 0 {
			addr = localAddr[:idx]
			port = localAddr[idx+1:]
		}
		proc := "-"
		if len(fields) >= 7 {
			if m := regexp.MustCompile(`"([^"]+)"`).FindStringSubmatch(fields[6]); len(m) == 2 {
				proc = m[1]
			}
		}
		res = append(res, ListeningPort{Proto: strings.ToUpper(fields[0]), Addr: addr, Port: port, Proc: proc})
	}
	return res, nil
}

func (p *linuxProvider) ListServices() ([]ServiceInfo, error) {
	out, err := exec.Command("systemctl", "list-units", "--type=service", "--all", "--no-pager", "--no-legend").Output()
	if err != nil {
		return []ServiceInfo{}, err
	}
	var list []ServiceInfo
	sc := bufio.NewScanner(strings.NewReader(string(out)))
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
		if name == "" {
			continue
		}
		active := fields[2] == "active"
		desc := strings.Join(fields[4:], " ")
		custom := strings.HasPrefix(name, "panel-app-")
		if custom || strings.Contains(name, "panel-") || name == "ssh.service" || name == "sshd.service" || name == "docker.service" || name == "nginx.service" || name == "openresty.service" || name == "nftables.service" || name == "cron.service" {
			list = append(list, ServiceInfo{Name: name, Desc: desc, Active: active, Enabled: true, Mem: "--", Custom: custom})
		}
	}
	return list, nil
}

func (p *linuxProvider) ServiceAction(name, action string) error {
	switch action {
	case "start", "stop", "restart", "enable", "disable":
		out, err := exec.Command("systemctl", action, name).CombinedOutput()
		if err != nil {
			return fmt.Errorf("systemctl %s %s: %s (%w)", action, name, string(out), err)
		}
		return nil
	default:
		return errors.New("unsupported service action")
	}
}

func (p *linuxProvider) ServiceLogs(name string, lines int) (string, error) {
	if lines <= 0 {
		lines = 100
	}
	out, err := exec.Command("journalctl", "-u", name, "-n", strconv.Itoa(lines), "--no-pager").CombinedOutput()
	return string(out), err
}

func (p *linuxProvider) CreateCustomService(name, workDir, execStart, user string) error {
	if strings.ContainsAny(name+workDir+execStart+user, "\r\n") {
		return errors.New("service parameters cannot contain newlines")
	}
	clean := regexp.MustCompile(`[^a-zA-Z0-9_-]`).ReplaceAllString(strings.TrimSuffix(name, ".service"), "")
	if clean == "" {
		return errors.New("invalid service name")
	}
	if !strings.HasPrefix(clean, "panel-app-") {
		clean = "panel-app-" + clean
	}
	if user == "" {
		user = "root"
	}
	unit := fmt.Sprintf(`[Unit]
Description=Panel Managed App (%s)
After=network.target

[Service]
Type=simple
User=%s
WorkingDirectory=%s
ExecStart=%s
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
`, clean, user, workDir, execStart)
	unitPath := filepath.Join("/etc/systemd/system", clean+".service")
	if err := os.WriteFile(unitPath, []byte(unit), 0o644); err != nil {
		return err
	}
	_ = exec.Command("systemctl", "daemon-reload").Run()
	out, err := exec.Command("systemctl", "enable", "--now", clean+".service").CombinedOutput()
	if err != nil {
		return fmt.Errorf("enable service: %s (%w)", string(out), err)
	}
	return nil
}

func (p *linuxProvider) DeleteCustomService(name string) error {
	clean := strings.TrimSpace(name)
	if !regexp.MustCompile(`^panel-app-[a-zA-Z0-9._-]+(\.service)?$`).MatchString(clean) || strings.Contains(clean, "..") {
		return errors.New("invalid panel-app-* service name")
	}
	_ = exec.Command("systemctl", "disable", "--now", clean).Run()
	_ = os.Remove(filepath.Join("/etc/systemd/system", clean))
	_ = exec.Command("systemctl", "daemon-reload").Run()
	return nil
}

func (p *linuxProvider) SwapStatus() (bool, uint64, string) {
	sm, err := mem.SwapMemory()
	if err != nil || sm.Total == 0 {
		return false, 0, "0 B"
	}
	return true, sm.Total, fmt.Sprintf("%.1f GiB", float64(sm.Total)/(1024*1024*1024))
}

func (p *linuxProvider) SwapCreate(sizeGB int) (string, error) {
	if sizeGB <= 0 || sizeGB > 16 {
		sizeGB = 2
	}
	if _, err := os.Stat("/swapfile"); err == nil {
		_ = exec.Command("swapoff", "/swapfile").Run()
		_ = os.Remove("/swapfile")
	}
	sz := fmt.Sprintf("%dG", sizeGB)
	if out, err := exec.Command("fallocate", "-l", sz, "/swapfile").CombinedOutput(); err != nil {
		countMB := sizeGB * 1024
		if ddOut, ddErr := exec.Command("dd", "if=/dev/zero", "of=/swapfile", "bs=1M", "count="+strconv.Itoa(countMB)).CombinedOutput(); ddErr != nil {
			return string(out) + " / " + string(ddOut), ddErr
		}
	}
	_ = os.Chmod("/swapfile", 0o600)
	if out, err := exec.Command("mkswap", "/swapfile").CombinedOutput(); err != nil {
		return string(out), err
	}
	if out, err := exec.Command("swapon", "/swapfile").CombinedOutput(); err != nil {
		return string(out), err
	}
	if fstab, rerr := os.ReadFile("/etc/fstab"); rerr == nil && !strings.Contains(string(fstab), "/swapfile ") {
		updated := strings.TrimRight(string(fstab), "\n") + "\n/swapfile none swap sw 0 0\n"
		_ = os.WriteFile("/etc/fstab", []byte(updated), 0o644)
	}
	return fmt.Sprintf("Swap %s created at /swapfile", sz), nil
}

func (p *linuxProvider) SwapRemove() (string, error) {
	_ = exec.Command("swapoff", "/swapfile").Run()
	_ = os.Remove("/swapfile")
	if fstab, rerr := os.ReadFile("/etc/fstab"); rerr == nil {
		var kept []string
		for _, ln := range strings.Split(string(fstab), "\n") {
			if strings.HasPrefix(strings.TrimSpace(ln), "/swapfile ") {
				continue
			}
			kept = append(kept, ln)
		}
		_ = os.WriteFile("/etc/fstab", []byte(strings.Join(kept, "\n")), 0o644)
	}
	return "Swap removed", nil
}

type linuxPTY struct {
	ptmx *os.File
	cmd  *exec.Cmd
}

func (l *linuxPTY) Read(b []byte) (int, error)  { return l.ptmx.Read(b) }
func (l *linuxPTY) Write(b []byte) (int, error) { return l.ptmx.Write(b) }
func (l *linuxPTY) Resize(cols, rows uint16) error {
	return pty.Setsize(l.ptmx, &pty.Winsize{Cols: cols, Rows: rows})
}
func (l *linuxPTY) Close() error {
	_ = l.ptmx.Close()
	if l.cmd.Process != nil {
		_ = l.cmd.Process.Kill()
		_, _ = l.cmd.Process.Wait()
	}
	return nil
}

func (p *linuxProvider) SpawnPTY() (PTYSession, error) {
	return p.SpawnPTYInDir("")
}

func (p *linuxProvider) SpawnPTYInDir(dir string) (PTYSession, error) {
	shell := "/bin/bash"
	if _, err := os.Stat(shell); err != nil {
		shell = "/bin/sh"
	}
	cmd := exec.Command(shell, "-l")
	cmd.Env = append(os.Environ(), "TERM=xterm-256color")
	if dir != "" {
		if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
			cmd.Dir = dir
		}
	}
	ptmx, err := pty.Start(cmd)
	if err != nil {
		return nil, err
	}
	return &linuxPTY{ptmx: ptmx, cmd: cmd}, nil
}

func (p *linuxProvider) SpawnExecPTY(name string, args ...string) (PTYSession, error) {
	cmd := exec.Command(name, args...)
	cmd.Env = append(os.Environ(), "TERM=xterm-256color")
	ptmx, err := pty.Start(cmd)
	if err != nil {
		return nil, err
	}
	return &linuxPTY{ptmx: ptmx, cmd: cmd}, nil
}

func parseSSHDFile(path string, seen map[string]bool, cfg *SSHDConfig, depth int) {
	if depth > 4 {
		return
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		key := strings.ToLower(fields[0])
		if key == "match" {
			break
		}
		if key == "include" {
			for _, pat := range fields[1:] {
				if !filepath.IsAbs(pat) {
					pat = filepath.Join("/etc/ssh", pat)
				}
				matches, _ := filepath.Glob(pat)
				for _, m := range matches {
					parseSSHDFile(m, seen, cfg, depth+1)
				}
			}
			continue
		}
		if seen[key] {
			continue
		}
		switch key {
		case "port":
			if v, err := strconv.Atoi(fields[1]); err == nil && v > 0 && v <= 65535 {
				cfg.Port = v
				seen[key] = true
			}
		case "permitrootlogin":
			cfg.PermitRoot = strings.ToLower(fields[1])
			seen[key] = true
		case "passwordauthentication":
			cfg.PasswordAuth = strings.EqualFold(fields[1], "yes")
			seen[key] = true
		case "pubkeyauthentication":
			cfg.PubkeyAuth = strings.EqualFold(fields[1], "yes")
			seen[key] = true
		}
	}
}

func hasAuthorizedKeys() bool {
	candidates := []string{"/root/.ssh/authorized_keys"}
	if home, err := os.UserHomeDir(); err == nil && home != "" && home != "/root" {
		candidates = append(candidates, filepath.Join(home, ".ssh", "authorized_keys"))
	}
	for _, p := range candidates {
		ak, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		for _, ln := range strings.Split(string(ak), "\n") {
			tr := strings.TrimSpace(ln)
			if tr == "" || strings.HasPrefix(tr, "#") {
				continue
			}
			if strings.Contains(tr, "ssh-") || strings.Contains(tr, "ecdsa-") || strings.Contains(tr, "sk-") {
				return true
			}
		}
	}
	return false
}

func (p *linuxProvider) ReadSSHDConfig() (SSHDConfig, error) {
	cfg := SSHDConfig{
		Port:         22,
		PermitRoot:   "yes",
		AuthMode:     "both",
		PasswordAuth: true,
		PubkeyAuth:   true,
	}
	seen := make(map[string]bool)
	for _, panelConf := range []string{"/etc/ssh/sshd_config.d/00-panel.conf", "/etc/ssh/sshd_config.d/99-panel.conf"} {
		if _, err := os.Stat(panelConf); err == nil {
			parseSSHDFile(panelConf, seen, &cfg, 0)
		}
	}
	parseSSHDFile("/etc/ssh/sshd_config", seen, &cfg, 0)
	switch {
	case cfg.PasswordAuth && cfg.PubkeyAuth:
		cfg.AuthMode = "both"
	case cfg.PasswordAuth && !cfg.PubkeyAuth:
		cfg.AuthMode = "password_only"
	case !cfg.PasswordAuth && cfg.PubkeyAuth:
		cfg.AuthMode = "key_only"
	default:
		cfg.AuthMode = "both"
		cfg.PasswordAuth = true
		cfg.PubkeyAuth = true
	}
	cfg.PubkeyReady = hasAuthorizedKeys()
	return cfg, nil
}

func (p *linuxProvider) WriteSSHDConfig(cfg SSHDConfig) error {
	prevCfg, _ := p.ReadSSHDConfig()
	if err := NormalizeSSHDConfig(&cfg); err != nil {
		return err
	}
	if cfg.AuthMode == "key_only" && !hasAuthorizedKeys() {
		return errors.New("anti-lockout guard: no valid public key in authorized_keys")
	}

	_ = os.MkdirAll("/etc/ssh/sshd_config.d", 0o755)
	mainPath := "/etc/ssh/sshd_config"
	prevMain, mainErr := os.ReadFile(mainPath)
	mainModified := false
	if mainErr == nil && !strings.Contains(string(prevMain), "sshd_config.d") {
		updated := "Include /etc/ssh/sshd_config.d/*.conf\n" + string(prevMain)
		if err := os.WriteFile(mainPath, []byte(updated), 0o644); err == nil {
			mainModified = true
		}
	}

	target := "/etc/ssh/sshd_config.d/00-panel.conf"
	prevDropIn, dropErr := os.ReadFile(target)
	yesNo := func(b bool) string {
		if b {
			return "yes"
		}
		return "no"
	}
	dropIn := fmt.Sprintf("# Managed by Panel\nPort %d\nPermitRootLogin %s\nPasswordAuthentication %s\nPubkeyAuthentication %s\nKbdInteractiveAuthentication %s\n",
		cfg.Port, cfg.PermitRoot, yesNo(cfg.PasswordAuth), yesNo(cfg.PubkeyAuth), yesNo(cfg.PasswordAuth))
	if err := os.WriteFile(target, []byte(dropIn), 0o644); err != nil {
		if mainModified {
			_ = os.WriteFile(mainPath, prevMain, 0o644)
		}
		return err
	}
	_ = os.Remove("/etc/ssh/sshd_config.d/99-panel.conf")

	out, err := exec.Command("sshd", "-t").CombinedOutput()
	if err != nil && strings.Contains(string(out), "KbdInteractiveAuthentication") {
		fallback := fmt.Sprintf("# Managed by Panel\nPort %d\nPermitRootLogin %s\nPasswordAuthentication %s\nPubkeyAuthentication %s\nChallengeResponseAuthentication %s\n",
			cfg.Port, cfg.PermitRoot, yesNo(cfg.PasswordAuth), yesNo(cfg.PubkeyAuth), yesNo(cfg.PasswordAuth))
		if werr := os.WriteFile(target, []byte(fallback), 0o644); werr == nil {
			out, err = exec.Command("sshd", "-t").CombinedOutput()
		}
	}
	if err != nil {
		if dropErr == nil {
			_ = os.WriteFile(target, prevDropIn, 0o644)
		} else {
			_ = os.Remove(target)
		}
		if mainModified {
			_ = os.WriteFile(mainPath, prevMain, 0o644)
		}
		return fmt.Errorf("sshd -t failed: %s (%w)", string(out), err)
	}

	if prevCfg.Port != cfg.Port {
		if _, fwOn, rules, ferr := p.FirewallStatus(); ferr == nil && fwOn {
			_ = p.FirewallAddRule("ACCEPT", "TCP", strconv.Itoa(cfg.Port), "0.0.0.0/0", "SSH")
			oldPort := strconv.Itoa(prevCfg.Port)
			for _, rl := range rules {
				if rl.Action == "ACCEPT" && rl.Port == oldPort && (rl.Note == "SSH" || rl.Note == "panel_fw") {
					_ = p.FirewallDeleteRule(rl.ID)
				}
			}
		}
	}
	reloaded := false
	for _, unit := range []string{"ssh", "sshd"} {
		if exec.Command("systemctl", "reload", unit).Run() == nil {
			reloaded = true
		}
	}
	if exec.Command("systemctl", "is-active", "--quiet", "ssh.socket").Run() == nil {
		if exec.Command("systemctl", "restart", "ssh.socket").Run() == nil {
			reloaded = true
		}
	}
	if !reloaded {
		return errors.New("sshd_config saved, but failed to reload ssh/sshd service")
	}
	return nil
}

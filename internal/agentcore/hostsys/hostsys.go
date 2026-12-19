package hostsys

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/host"
	gopsnet "github.com/shirou/gopsutil/v4/net"

	"panel/internal/store"
	"panel/internal/vault"
)

// ForceMock forces mock mode during unit tests on Linux CI without touching host state.
var ForceMock bool

func isMockMode() bool {
	return runtime.GOOS != "linux" || ForceMock
}

type InterfaceInfo struct {
	Name        string   `json:"name"`
	MAC         string   `json:"mac"`
	MTU         int      `json:"mtu"`
	Up          bool     `json:"up"`
	Flags       []string `json:"flags"`
	Addrs       []string `json:"addrs"`
	BytesRecv   uint64   `json:"bytes_recv"`
	BytesSent   uint64   `json:"bytes_sent"`
	PacketsRecv uint64   `json:"packets_recv"`
	PacketsSent uint64   `json:"packets_sent"`
}

type ConnStats struct {
	Established int `json:"established"`
	TimeWait    int `json:"time_wait"`
	CloseWait   int `json:"close_wait"`
	Listen      int `json:"listen"`
	SynRecv     int `json:"syn_recv"`
	TotalTCP    int `json:"total_tcp"`
	TotalUDP    int `json:"total_udp"`
}

type NetworkOverview struct {
	Interfaces []InterfaceInfo `json:"interfaces"`
	Gateway    string          `json:"gateway"`
	ConnStats  ConnStats       `json:"conn_stats"`
}

type SystemInfo struct {
	Hostname   string `json:"hostname"`
	OS         string `json:"os"`
	Platform   string `json:"platform"`
	Kernel     string `json:"kernel"`
	Arch       string `json:"arch"`
	Timezone   string `json:"timezone"`
	NTPEnabled bool   `json:"ntp_enabled"`
	LocalTime  string `json:"local_time"`
}

func NetworkInfo() NetworkOverview {
	ifaces, _ := gopsnet.Interfaces()
	ioList, _ := gopsnet.IOCounters(true)
	ioMap := make(map[string]gopsnet.IOCountersStat)
	for _, s := range ioList {
		ioMap[s.Name] = s
	}

	out := make([]InterfaceInfo, 0, len(ifaces))
	for _, inf := range ifaces {
		var addrs []string
		for _, a := range inf.Addrs {
			if a.Addr != "" {
				addrs = append(addrs, a.Addr)
			}
		}
		isUp := false
		for _, f := range inf.Flags {
			if strings.EqualFold(f, "up") {
				isUp = true
				break
			}
		}
		st := ioMap[inf.Name]
		if len(addrs) == 0 && st.BytesRecv == 0 && st.BytesSent == 0 {
			continue
		}
		out = append(out, InterfaceInfo{
			Name:        inf.Name,
			MAC:         inf.HardwareAddr,
			MTU:         inf.MTU,
			Up:          isUp,
			Flags:       inf.Flags,
			Addrs:       addrs,
			BytesRecv:   st.BytesRecv,
			BytesSent:   st.BytesSent,
			PacketsRecv: st.PacketsRecv,
			PacketsSent: st.PacketsSent,
		})
	}

	var cs ConnStats
	if tcpConns, err := gopsnet.Connections("tcp"); err == nil {
		cs.TotalTCP = len(tcpConns)
		for _, c := range tcpConns {
			switch strings.ToUpper(c.Status) {
			case "ESTABLISHED":
				cs.Established++
			case "TIME_WAIT":
				cs.TimeWait++
			case "CLOSE_WAIT":
				cs.CloseWait++
			case "LISTEN":
				cs.Listen++
			case "SYN_RECV":
				cs.SynRecv++
			}
		}
	}
	if udpConns, err := gopsnet.Connections("udp"); err == nil {
		cs.TotalUDP = len(udpConns)
	}

	gw := ""
	if runtime.GOOS == "linux" {
		if b, err := exec.Command("sh", "-c", "ip route show default 2>/dev/null | head -n1").Output(); err == nil {
			gw = strings.TrimSpace(string(b))
		}
	}

	return NetworkOverview{
		Interfaces: out,
		Gateway:    gw,
		ConnStats:  cs,
	}
}

func GetSystemInfo(st *store.Store) SystemInfo {
	hn, _ := os.Hostname()
	hi, _ := host.Info()
	info := SystemInfo{
		Hostname:   hn,
		OS:         runtime.GOOS,
		Arch:       runtime.GOARCH,
		Timezone:   time.Local.String(),
		NTPEnabled: true,
		LocalTime:  time.Now().Format("2006-01-02 15:04:05 MST"),
	}
	if hi != nil {
		info.Platform = strings.TrimSpace(hi.Platform + " " + hi.PlatformVersion)
		info.Kernel = hi.KernelVersion
	}
	if runtime.GOOS == "linux" {
		if out, err := exec.Command("timedatectl", "show", "-p", "Timezone", "--value").Output(); err == nil {
			if tz := strings.TrimSpace(string(out)); tz != "" {
				info.Timezone = tz
			}
		}
		if out, err := exec.Command("timedatectl", "show", "-p", "NTP", "--value").Output(); err == nil {
			info.NTPEnabled = strings.TrimSpace(string(out)) == "yes"
		}
	} else if st != nil {
		if mockHN := st.GetSetting("mock_hostname"); mockHN != "" {
			info.Hostname = mockHN
		}
		if mockTZ := st.GetSetting("mock_timezone"); mockTZ != "" {
			info.Timezone = mockTZ
		}
		if mockNTP := st.GetSetting("mock_ntp"); mockNTP != "" {
			info.NTPEnabled = mockNTP == "true"
		}
	}
	return info
}

var reTimezone = regexp.MustCompile(`^[A-Za-z0-9_/+.-]{1,64}$`)

func UpdateSystemInfo(st *store.Store, hostname, timezone string, ntp *bool) error {
	hostname = strings.TrimSpace(hostname)
	timezone = strings.TrimSpace(timezone)
	if hostname != "" && (len(hostname) > 64 || strings.ContainsAny(hostname, " \t\r\n/\\;|&$`\"'")) {
		return errors.New("invalid hostname")
	}
	if timezone != "" && (!reTimezone.MatchString(timezone) || strings.HasPrefix(timezone, "-") || strings.Contains(timezone, "..")) {
		return errors.New("invalid timezone")
	}
	if runtime.GOOS != "linux" {
		if st != nil {
			if hostname != "" {
				_ = st.SetSetting("mock_hostname", hostname, false)
			}
			if timezone != "" {
				_ = st.SetSetting("mock_timezone", timezone, false)
			}
			if ntp != nil {
				v := "false"
				if *ntp {
					v = "true"
				}
				_ = st.SetSetting("mock_ntp", v, false)
			}
		}
		return nil
	}
	if hostname != "" {
		if out, err := exec.Command("hostnamectl", "set-hostname", hostname).CombinedOutput(); err != nil {
			return fmt.Errorf("hostnamectl: %s (%w)", strings.TrimSpace(string(out)), err)
		}
	}
	if timezone != "" {
		if out, err := exec.Command("timedatectl", "set-timezone", timezone).CombinedOutput(); err != nil {
			return fmt.Errorf("timedatectl timezone: %s (%w)", strings.TrimSpace(string(out)), err)
		}
	}
	if ntp != nil {
		val := "false"
		if *ntp {
			val = "true"
		}
		if out, err := exec.Command("timedatectl", "set-ntp", val).CombinedOutput(); err != nil {
			return fmt.Errorf("timedatectl ntp: %s (%w)", strings.TrimSpace(string(out)), err)
		}
	}
	return nil
}

func netFilePaths(st *store.Store) (resolvPath, hostsPath string) {
	if runtime.GOOS == "linux" {
		return "/etc/resolv.conf", "/etc/hosts"
	}
	dir := filepath.Join(st.DataDir, "mock_etc")
	_ = os.MkdirAll(dir, 0o755)
	rp := filepath.Join(dir, "resolv.conf")
	hp := filepath.Join(dir, "hosts")
	if _, err := os.Stat(rp); err != nil {
		_ = os.WriteFile(rp, []byte("# Panel Dev Mock resolv.conf\nnameserver 1.1.1.1\nnameserver 8.8.8.8\n"), 0o644)
	}
	if _, err := os.Stat(hp); err != nil {
		_ = os.WriteFile(hp, []byte("127.0.0.1 localhost\n::1 localhost\n"), 0o644)
	}
	return rp, hp
}

func ReadNetworkFiles(st *store.Store) (map[string]string, error) {
	rp, hp := netFilePaths(st)
	rb, _ := os.ReadFile(rp)
	hb, _ := os.ReadFile(hp)
	return map[string]string{
		"resolv_path": rp,
		"resolv":      string(rb),
		"hosts_path":  hp,
		"hosts":       string(hb),
	}, nil
}

func WriteNetworkFile(st *store.Store, kind, content, actor string) (string, error) {
	rp, hp := netFilePaths(st)
	target := ""
	switch kind {
	case "resolv":
		target = rp
	case "hosts":
		target = hp
	default:
		return "", errors.New("invalid network file kind (expected resolv|hosts)")
	}
	if prev, err := os.ReadFile(target); err == nil && st != nil {
		_, _ = st.DB.Exec(`INSERT INTO config_snapshots(id, node_id, target_path, content, sha256, created_by, created_at)
			VALUES (?, 'local', ?, ?, ?, ?, ?)`,
			"snap_"+vault.RandomHex(6), target, string(prev), vault.SHA256Hex(string(prev)), actor, time.Now().Unix())
		_, _ = st.DB.Exec(`DELETE FROM config_snapshots WHERE node_id='local' AND target_path=? AND id NOT IN (SELECT id FROM config_snapshots WHERE node_id='local' AND target_path=? ORDER BY created_at DESC LIMIT 5)`, target, target)
	}
	if err := os.WriteFile(target, []byte(content), 0o644); err != nil {
		return target, err
	}
	return target, nil
}

func PowerAction(action string) (string, error) {
	switch action {
	case "reboot", "poweroff":
	default:
		return "", errors.New("unsupported power action (expected reboot|poweroff)")
	}
	if runtime.GOOS != "linux" {
		return fmt.Sprintf("[win-mock] %s scheduled (no-op on Windows dev host)", action), nil
	}
	flag := "-r"
	if action == "poweroff" {
		flag = "-h"
	}
	go func() {
		time.Sleep(1200 * time.Millisecond)
		_ = exec.Command("shutdown", flag, "now").Run()
	}()
	return fmt.Sprintf("host %s scheduled in 1s", action), nil
}

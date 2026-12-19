package hostsys

import (
	"fmt"
	"os"
	"os/exec"
	"strings"

	gopsnet "github.com/shirou/gopsutil/v4/net"
)

type RouteEntry struct {
	Destination string `json:"destination"`
	Gateway     string `json:"gateway"`
	Dev         string `json:"dev"`
	Protocol    string `json:"protocol"`
	Scope       string `json:"scope"`
	Metric      string `json:"metric"`
	Raw         string `json:"raw"`
}

type NeighborEntry struct {
	IP    string `json:"ip"`
	Dev   string `json:"dev"`
	MAC   string `json:"mac"`
	State string `json:"state"`
	Raw   string `json:"raw"`
}

type ActiveConn struct {
	Proto      string `json:"proto"`
	State      string `json:"state"`
	LocalAddr  string `json:"local_addr"`
	RemoteAddr string `json:"remote_addr"`
	PID        int32  `json:"pid"`
	Process    string `json:"process"`
}

type NetTablesResp struct {
	Routes      []RouteEntry    `json:"routes"`
	Neighbors   []NeighborEntry `json:"neighbors"`
	Connections []ActiveConn    `json:"connections"`
}

func NetworkTables(proto, state, q string) NetTablesResp {
	proto = strings.ToLower(strings.TrimSpace(proto))
	state = strings.ToUpper(strings.TrimSpace(state))
	ql := strings.ToLower(strings.TrimSpace(q))

	if isMockMode() {
		routes := []RouteEntry{
			{Destination: "default", Gateway: "10.0.0.1", Dev: "eth0", Protocol: "dhcp", Scope: "global", Metric: "100", Raw: "default via 10.0.0.1 dev eth0 proto dhcp metric 100"},
			{Destination: "10.0.0.0/24", Gateway: "-", Dev: "eth0", Protocol: "kernel", Scope: "link", Metric: "100", Raw: "10.0.0.0/24 dev eth0 proto kernel scope link src 10.0.0.2"},
			{Destination: "10.66.0.0/24", Gateway: "-", Dev: "wg0", Protocol: "kernel", Scope: "link", Metric: "-", Raw: "10.66.0.0/24 dev wg0 proto kernel scope link src 10.66.0.1"},
		}
		neighbors := []NeighborEntry{
			{IP: "10.0.0.1", Dev: "eth0", MAC: "aa:bb:cc:dd:ee:ff", State: "REACHABLE", Raw: "10.0.0.1 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE"},
			{IP: "10.0.0.254", Dev: "eth0", MAC: "11:22:33:44:55:66", State: "STALE", Raw: "10.0.0.254 dev eth0 lladdr 11:22:33:44:55:66 STALE"},
		}
		conns := []ActiveConn{
			{Proto: "tcp", State: "ESTABLISHED", LocalAddr: "10.0.0.2:443", RemoteAddr: "198.51.100.5:51234", PID: 1204, Process: "nginx"},
			{Proto: "tcp", State: "LISTEN", LocalAddr: "0.0.0.0:18888", RemoteAddr: "0.0.0.0:*", PID: 888, Process: "panel-server"},
			{Proto: "udp", State: "NONE", LocalAddr: "0.0.0.0:51820", RemoteAddr: "0.0.0.0:*", PID: 0, Process: "wireguard"},
		}
		return NetTablesResp{
			Routes:      routes,
			Neighbors:   neighbors,
			Connections: filterConns(conns, proto, state, ql),
		}
	}

	routes := append(parseIPRoutes(false), parseIPRoutes(true)...)
	neighbors := parseIPNeighbors()
	conns := collectActiveConns(proto, state, ql)
	return NetTablesResp{
		Routes:      routes,
		Neighbors:   neighbors,
		Connections: conns,
	}
}

func parseIPRoutes(ipv6 bool) []RouteEntry {
	args := []string{"route", "show"}
	if ipv6 {
		args = []string{"-6", "route", "show"}
	}
	b, err := exec.Command("ip", args...).Output()
	if err != nil {
		return nil
	}
	var out []RouteEntry
	for _, ln := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		fields := strings.Fields(ln)
		if len(fields) == 0 {
			continue
		}
		re := RouteEntry{
			Destination: fields[0],
			Gateway:     "-",
			Dev:         "-",
			Protocol:    "-",
			Scope:       "-",
			Metric:      "-",
			Raw:         ln,
		}
		for i := 1; i+1 < len(fields); i++ {
			switch fields[i] {
			case "via":
				re.Gateway = fields[i+1]
			case "dev":
				re.Dev = fields[i+1]
			case "proto":
				re.Protocol = fields[i+1]
			case "scope":
				re.Scope = fields[i+1]
			case "metric":
				re.Metric = fields[i+1]
			}
		}
		out = append(out, re)
	}
	return out
}

func parseIPNeighbors() []NeighborEntry {
	b, err := exec.Command("ip", "neigh", "show").Output()
	if err != nil {
		return nil
	}
	var out []NeighborEntry
	for _, ln := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		fields := strings.Fields(ln)
		if len(fields) == 0 {
			continue
		}
		ne := NeighborEntry{
			IP:    fields[0],
			Dev:   "-",
			MAC:   "-",
			State: fields[len(fields)-1],
			Raw:   ln,
		}
		for i := 1; i+1 < len(fields); i++ {
			switch fields[i] {
			case "dev":
				ne.Dev = fields[i+1]
			case "lladdr":
				ne.MAC = fields[i+1]
			}
		}
		out = append(out, ne)
	}
	return out
}

func collectActiveConns(proto, state, ql string) []ActiveConn {
	kind := "inet"
	if proto == "tcp" || proto == "udp" {
		kind = proto
	}
	list, err := gopsnet.Connections(kind)
	if err != nil {
		return []ActiveConn{}
	}
	procCache := make(map[int32]string)
	raw := make([]ActiveConn, 0, len(list))
	for _, c := range list {
		pName := "tcp"
		if c.Type == 2 {
			pName = "udp"
		}
		st := strings.ToUpper(strings.TrimSpace(c.Status))
		if st == "" {
			st = "NONE"
		}
		proc := ""
		if c.Pid > 0 {
			if cached, ok := procCache[c.Pid]; ok {
				proc = cached
			} else {
				if cb, rerr := os.ReadFile(fmt.Sprintf("/proc/%d/comm", c.Pid)); rerr == nil {
					proc = strings.TrimSpace(string(cb))
				}
				procCache[c.Pid] = proc
			}
		}
		lAddr := fmt.Sprintf("%s:%d", c.Laddr.IP, c.Laddr.Port)
		rAddr := fmt.Sprintf("%s:%d", c.Raddr.IP, c.Raddr.Port)
		if c.Raddr.IP == "" && c.Raddr.Port == 0 {
			rAddr = "*:*"
		}
		raw = append(raw, ActiveConn{
			Proto:      pName,
			State:      st,
			LocalAddr:  lAddr,
			RemoteAddr: rAddr,
			PID:        c.Pid,
			Process:    proc,
		})
	}
	return filterConns(raw, proto, state, ql)
}

func filterConns(list []ActiveConn, proto, state, ql string) []ActiveConn {
	out := make([]ActiveConn, 0, len(list))
	for _, c := range list {
		if proto != "" && proto != "all" && c.Proto != proto {
			continue
		}
		if state != "" && state != "ALL" && c.State != state {
			continue
		}
		if ql != "" {
			if !strings.Contains(strings.ToLower(c.LocalAddr), ql) &&
				!strings.Contains(strings.ToLower(c.RemoteAddr), ql) &&
				!strings.Contains(strings.ToLower(c.Process), ql) &&
				!strings.Contains(fmt.Sprintf("%d", c.PID), ql) {
				continue
			}
		}
		out = append(out, c)
		if len(out) >= 200 {
			break
		}
	}
	return out
}

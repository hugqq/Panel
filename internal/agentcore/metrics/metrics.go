package metrics

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/mem"
	gopsnet "github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/process"

	"panel/internal/provider"
	"panel/internal/store"
)

type Sample struct {
	TS            int64   `json:"ts"`
	CPUPct        float64 `json:"cpu_pct"`
	MemPct        float64 `json:"mem_pct"`
	MemUsedBytes  uint64  `json:"mem_used_bytes"`
	MemTotalBytes uint64  `json:"mem_total_bytes"`
	Load1         float64 `json:"load1"`
	Load5         float64 `json:"load5"`
	Load15        float64 `json:"load15"`
	NetRxBps      uint64  `json:"net_rx_bps"`
	NetTxBps      uint64  `json:"net_tx_bps"`
	DiskReadBps   uint64  `json:"disk_read_bps"`
	DiskWriteBps  uint64  `json:"disk_write_bps"`
}

type Overview struct {
	Hostname      string       `json:"hostname"`
	OS            string       `json:"os"`
	Platform      string       `json:"platform"`
	Kernel        string       `json:"kernel"`
	Arch          string       `json:"arch"`
	UptimeSec     uint64       `json:"uptime_sec"`
	UptimeText    string       `json:"uptime_text"`
	CPUCores      int          `json:"cpu_cores"`
	DiskUsed      uint64       `json:"disk_used"`
	DiskTotal     uint64       `json:"disk_total"`
	DiskPct       float64      `json:"disk_pct"`
	SwapActive    bool         `json:"swap_active"`
	SwapLabel     string       `json:"swap_label"`
	Latest        Sample       `json:"latest"`
	Series        []Sample     `json:"series"`
	TopProcesses  []TopProcess `json:"top_processes"`
}

type TopProcess struct {
	PID     int32   `json:"pid"`
	Name    string  `json:"name"`
	User    string  `json:"user"`
	CPUPct  float64 `json:"cpu_pct"`
	RSS     uint64  `json:"rss"`
}

type Collector struct {
	prov       provider.OSProvider
	st         *store.Store
	mu         sync.RWMutex
	ring       []Sample
	prevNetRx  uint64
	prevNetTx  uint64
	prevDiskR  uint64
	prevDiskW  uint64
	prevTime   time.Time
	lastRollup time.Time
	stopCh     chan struct{}
	stopOnce   sync.Once
	trafficFn  func(rxDelta, txDelta uint64)
}

func NewCollector(prov provider.OSProvider, st *store.Store) *Collector {
	c := &Collector{
		prov:     prov,
		st:       st,
		ring:     make([]Sample, 0, 120),
		prevTime: time.Now(),
		stopCh:   make(chan struct{}),
	}
	c.sampleOnce()
	return c
}

// SetTrafficRecorder attaches a callback invoked with incremental RX/TX byte deltas on each sample.
func (c *Collector) SetTrafficRecorder(fn func(rxDelta, txDelta uint64)) {
	c.mu.Lock()
	c.trafficFn = fn
	c.mu.Unlock()
}

func (c *Collector) Start() {
	go func() {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-c.stopCh:
				return
			case <-ticker.C:
				c.sampleOnce()
			}
		}
	}()
}

// Stop stops the background metric sampling goroutine cleanly.
func (c *Collector) Stop() {
	c.stopOnce.Do(func() {
		if c.stopCh != nil {
			close(c.stopCh)
		}
	})
}

func isVirtualNetIface(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" || n == "lo" || strings.HasPrefix(n, "loopback") {
		return true
	}
	for _, pre := range []string{"docker", "br-", "veth", "virbr", "wg", "tailscale", "cni", "flannel", "kube-ipvs", "tun", "tap"} {
		if strings.HasPrefix(n, pre) {
			return true
		}
	}
	return false
}

func (c *Collector) sampleOnce() {
	now := time.Now()
	cpuPcts, _ := cpu.Percent(0, false)
	cpuVal := 0.0
	if len(cpuPcts) > 0 {
		cpuVal = cpuPcts[0]
	}
	vm, _ := mem.VirtualMemory()
	var memPct float64
	var memUsed, memTotal uint64
	if vm != nil {
		memPct = vm.UsedPercent
		memUsed = vm.Used
		memTotal = vm.Total
	}
	l1, l5, l15 := c.prov.LoadAvg()

	var curRx, curTx uint64
	if ios, err := gopsnet.IOCounters(true); err == nil && len(ios) > 0 {
		matched := false
		for _, ioStat := range ios {
			if isVirtualNetIface(ioStat.Name) {
				continue
			}
			matched = true
			curRx += ioStat.BytesRecv
			curTx += ioStat.BytesSent
		}
		if !matched {
			if agg, aerr := gopsnet.IOCounters(false); aerr == nil && len(agg) > 0 {
				curRx = agg[0].BytesRecv
				curTx = agg[0].BytesSent
			}
		}
	} else if agg, err := gopsnet.IOCounters(false); err == nil && len(agg) > 0 {
		curRx = agg[0].BytesRecv
		curTx = agg[0].BytesSent
	}
	var curDR, curDW uint64
	if dios, err := disk.IOCounters(); err == nil {
		for _, v := range dios {
			curDR += v.ReadBytes
			curDW += v.WriteBytes
		}
	}

	elapsed := now.Sub(c.prevTime).Seconds()
	if elapsed <= 0.1 {
		elapsed = 2
	}
	var rxBps, txBps, drBps, dwBps uint64
	var rxDelta, txDelta uint64
	if c.prevNetRx > 0 && curRx >= c.prevNetRx {
		rxDelta = curRx - c.prevNetRx
		rxBps = uint64(float64(rxDelta) / elapsed)
	}
	if c.prevNetTx > 0 && curTx >= c.prevNetTx {
		txDelta = curTx - c.prevNetTx
		txBps = uint64(float64(txDelta) / elapsed)
	}
	if c.prevDiskR > 0 && curDR >= c.prevDiskR {
		drBps = uint64(float64(curDR-c.prevDiskR) / elapsed)
	}
	if c.prevDiskW > 0 && curDW >= c.prevDiskW {
		dwBps = uint64(float64(curDW-c.prevDiskW) / elapsed)
	}

	c.prevNetRx, c.prevNetTx = curRx, curTx
	c.prevDiskR, c.prevDiskW = curDR, curDW
	c.prevTime = now

	if rxDelta > 0 || txDelta > 0 {
		c.mu.RLock()
		tfn := c.trafficFn
		c.mu.RUnlock()
		if tfn != nil {
			tfn(rxDelta, txDelta)
		}
	}

	s := Sample{
		TS:            now.Unix(),
		CPUPct:        round1(cpuVal),
		MemPct:        round1(memPct),
		MemUsedBytes:  memUsed,
		MemTotalBytes: memTotal,
		Load1:         round2(l1),
		Load5:         round2(l5),
		Load15:        round2(l15),
		NetRxBps:      rxBps,
		NetTxBps:      txBps,
		DiskReadBps:   drBps,
		DiskWriteBps:  dwBps,
	}

	c.mu.Lock()
	c.ring = append(c.ring, s)
	if len(c.ring) > 120 {
		c.ring = c.ring[len(c.ring)-120:]
	}
	c.mu.Unlock()

	if c.st != nil && now.Sub(c.lastRollup) >= 30*time.Second {
		c.lastRollup = now
		_, _ = c.st.DB.Exec(`INSERT INTO metric_points(node_id, ts, cpu_pct, mem_pct, mem_used_bytes, mem_total_bytes, load1, load5, load15, net_rx_bps, net_tx_bps, disk_read_bps, disk_write_bps)
			VALUES ('local', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			s.TS, s.CPUPct, s.MemPct, s.MemUsedBytes, s.MemTotalBytes, s.Load1, s.Load5, s.Load15, s.NetRxBps, s.NetTxBps, s.DiskReadBps, s.DiskWriteBps)
		retDays := 7
		if raw := strings.TrimSpace(c.st.GetSetting("metrics_retention_days")); raw != "" {
			if v, perr := strconv.Atoi(raw); perr == nil && v >= 1 && v <= 365 {
				retDays = v
			}
		}
		cutoff := now.Add(-time.Duration(retDays) * 24 * time.Hour).Unix()
		_, _ = c.st.DB.Exec(`DELETE FROM metric_points WHERE ts < ?`, cutoff)
	}
}

func (c *Collector) Latest() Sample {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if len(c.ring) == 0 {
		return Sample{}
	}
	return c.ring[len(c.ring)-1]
}

func (c *Collector) Overview() Overview {
	hi, _ := host.Info()
	cores, _ := cpu.Counts(true)
	du, _ := disk.Usage(c.prov.RootDiskPath())
	swapOn, _, swapLabel := c.prov.SwapStatus()

	ov := Overview{
		CPUCores:   cores,
		SwapActive: swapOn,
		SwapLabel:  swapLabel,
		Latest:     c.Latest(),
	}
	if hi != nil {
		ov.Hostname = hi.Hostname
		ov.OS = hi.OS
		ov.Platform = fmt.Sprintf("%s %s", hi.Platform, hi.PlatformVersion)
		ov.Kernel = hi.KernelVersion
		ov.Arch = hi.KernelArch
		ov.UptimeSec = hi.Uptime
		d := time.Duration(hi.Uptime) * time.Second
		days := int(d.Hours()) / 24
		hrs := int(d.Hours()) % 24
		mins := int(d.Minutes()) % 60
		ov.UptimeText = fmt.Sprintf("%dd %02dh %02dm", days, hrs, mins)
	}
	if du != nil {
		ov.DiskUsed = du.Used
		ov.DiskTotal = du.Total
		ov.DiskPct = round1(du.UsedPercent)
	}
	c.mu.RLock()
	ov.Series = append([]Sample(nil), c.ring...)
	c.mu.RUnlock()

	ov.TopProcesses = topProcs(6)
	return ov
}

func (c *Collector) History(rangeStr string) ([]Sample, error) {
	dur := time.Hour
	switch rangeStr {
	case "6h":
		dur = 6 * time.Hour
	case "24h":
		dur = 24 * time.Hour
	case "7d":
		dur = 7 * 24 * time.Hour
	}
	if rangeStr == "live" || rangeStr == "" {
		c.mu.RLock()
		defer c.mu.RUnlock()
		return append([]Sample(nil), c.ring...), nil
	}
	since := time.Now().Add(-dur).Unix()
	rows, err := c.st.DB.Query(`SELECT ts, cpu_pct, mem_pct, mem_used_bytes, mem_total_bytes, load1, load5, load15, net_rx_bps, net_tx_bps, disk_read_bps, disk_write_bps
		FROM metric_points WHERE node_id = 'local' AND ts >= ? ORDER BY ts ASC`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var res []Sample
	for rows.Next() {
		var s Sample
		if err := rows.Scan(&s.TS, &s.CPUPct, &s.MemPct, &s.MemUsedBytes, &s.MemTotalBytes, &s.Load1, &s.Load5, &s.Load15, &s.NetRxBps, &s.NetTxBps, &s.DiskReadBps, &s.DiskWriteBps); err == nil {
			res = append(res, s)
		}
	}
	if len(res) == 0 {
		c.mu.RLock()
		res = append([]Sample(nil), c.ring...)
		c.mu.RUnlock()
	}
	return res, nil
}

func topProcs(limit int) []TopProcess {
	procs, err := process.Processes()
	if err != nil {
		return []TopProcess{}
	}
	var out []TopProcess
	for _, p := range procs {
		nm, err := p.Name()
		if err != nil || nm == "" {
			continue
		}
		cp, _ := p.CPUPercent()
		mi, _ := p.MemoryInfo()
		usr, _ := p.Username()
		var rss uint64
		if mi != nil {
			rss = mi.RSS
		}
		out = append(out, TopProcess{PID: p.Pid, Name: nm, User: usr, CPUPct: round1(cp), RSS: rss})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CPUPct != out[j].CPUPct {
			return out[i].CPUPct > out[j].CPUPct
		}
		return out[i].RSS > out[j].RSS
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func round1(v float64) float64 { return float64(int(v*10+0.5)) / 10 }
func round2(v float64) float64 { return float64(int(v*100+0.5)) / 100 }

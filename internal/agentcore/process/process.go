package process

import (
	"errors"
	"sort"
	"strings"

	"github.com/shirou/gopsutil/v4/process"
)

type ProcItem struct {
	PID     int32   `json:"pid"`
	PPID    int32   `json:"ppid"`
	Name    string  `json:"name"`
	User    string  `json:"user"`
	CPUPct  float64 `json:"cpu_pct"`
	RSS     uint64  `json:"rss"`
	Cmdline string  `json:"cmdline"`
}

func List(query string) ([]ProcItem, error) {
	procs, err := process.Processes()
	if err != nil {
		return nil, err
	}
	q := strings.ToLower(strings.TrimSpace(query))
	var out []ProcItem
	for _, p := range procs {
		nm, err := p.Name()
		if err != nil || nm == "" {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(nm), q) {
			continue
		}
		ppid, _ := p.Ppid()
		usr, _ := p.Username()
		cp, _ := p.CPUPercent()
		mi, _ := p.MemoryInfo()
		cmd, _ := p.Cmdline()
		var rss uint64
		if mi != nil {
			rss = mi.RSS
		}
		if len(cmd) > 120 {
			cmd = cmd[:120]
		}
		out = append(out, ProcItem{
			PID:     p.Pid,
			PPID:    ppid,
			Name:    nm,
			User:    usr,
			CPUPct:  float64(int(cp*10+0.5)) / 10,
			RSS:     rss,
			Cmdline: cmd,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CPUPct != out[j].CPUPct {
			return out[i].CPUPct > out[j].CPUPct
		}
		return out[i].RSS > out[j].RSS
	})
	if len(out) > 150 {
		out = out[:150]
	}
	return out, nil
}

func Kill(pid int32, force bool) error {
	if pid <= 1 {
		return errors.New("refusing to kill PID <= 1")
	}
	p, err := process.NewProcess(pid)
	if err != nil {
		return err
	}
	if force {
		return p.Kill()
	}
	return p.Terminate()
}

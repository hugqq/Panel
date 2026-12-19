package alerts

import (
	"fmt"
	"math"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"panel/internal/agentcore/metrics"
	"panel/internal/server/notify"
	"panel/internal/store"
	"panel/internal/vault"
)

type NodeMetric struct {
	NodeID   string
	NodeName string
	CPUPct   float64
	MemPct   float64
	DiskPct  float64
	Load1    float64
}

type ContainerState struct {
	ID     string
	Name   string
	State  string
	Status string
}

type Engine struct {
	st            *store.Store
	mc            *metrics.Collector
	notifySvc     *notify.Service
	nodeStatsFn   func() []NodeMetric
	containerFn   func() ([]ContainerState, error)
	nowFn         func() time.Time
	mu            sync.Mutex
	cooldown      map[string]time.Time
	breachCount   map[string]int
	breachSince   map[string]time.Time
	firing        map[string]bool
	lastNodes     map[string]string
	lastContainer map[string]ContainerState
	lastCertCheck time.Time
	stopCh        chan struct{}
	stopOnce      sync.Once
}

func NewEngine(st *store.Store, mc *metrics.Collector, notifySvc *notify.Service) *Engine {
	return &Engine{
		st:            st,
		mc:            mc,
		notifySvc:     notifySvc,
		nowFn:         time.Now,
		cooldown:      make(map[string]time.Time),
		breachCount:   make(map[string]int),
		breachSince:   make(map[string]time.Time),
		firing:        make(map[string]bool),
		lastNodes:     make(map[string]string),
		lastContainer: make(map[string]ContainerState),
		stopCh:        make(chan struct{}),
	}
}

func (e *Engine) SetNodeStatsProvider(fn func() []NodeMetric) {
	e.mu.Lock()
	e.nodeStatsFn = fn
	e.mu.Unlock()
}

func (e *Engine) SetContainerProvider(fn func() ([]ContainerState, error)) {
	e.mu.Lock()
	e.containerFn = fn
	e.mu.Unlock()
}

func (e *Engine) Start() {
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-e.stopCh:
				return
			case <-t.C:
				e.evaluate()
			}
		}
	}()
}

func (e *Engine) Stop() {
	e.stopOnce.Do(func() {
		if e.stopCh != nil {
			close(e.stopCh)
		}
	})
}

func (e *Engine) now() time.Time {
	if e.nowFn != nil {
		return e.nowFn()
	}
	return time.Now()
}

func (e *Engine) shouldFire(ruleKey string) bool {
	return e.shouldFireWithCooldown(ruleKey, 15*time.Minute)
}

func (e *Engine) shouldFireWithCooldown(ruleKey string, cd time.Duration) bool {
	now := e.now()
	e.mu.Lock()
	defer e.mu.Unlock()
	if prev, ok := e.cooldown[ruleKey]; ok && now.Sub(prev) < cd {
		return false
	}
	e.cooldown[ruleKey] = now
	return true
}

func parseThreshold(s string, def float64) float64 {
	v, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil || v <= 0 {
		return def
	}
	return v
}

func parseBoundedInt(s string, def, minVal, maxVal int) int {
	v, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return def
	}
	if v < minVal {
		return minVal
	}
	if maxVal > 0 && v > maxVal {
		return maxVal
	}
	return v
}

func (e *Engine) evalThreshold(ruleKey, nodeID, auditObj, title, body, recTitle, recBody string, val, limit float64, consec int, notifyRec bool) {
	if val >= limit {
		e.mu.Lock()
		e.breachCount[ruleKey]++
		cnt := e.breachCount[ruleKey]
		e.mu.Unlock()
		if cnt >= consec && e.shouldFire(ruleKey) {
			e.mu.Lock()
			e.firing[ruleKey] = true
			e.mu.Unlock()
			e.notifySvc.Broadcast("alert", title, body)
			e.st.RecordAlertEvent(nodeID, "threshold", "warn", title, body)
			e.st.WriteAudit("system", "alert-engine", "security", nodeID, "alerts", ruleKey, auditObj, "127.0.0.1", "alert-engine", 200, 0, "")
		}
		return
	}

	delta := 5.0
	if strings.Contains(ruleKey, "load") {
		delta = math.Min(5, limit*0.15)
	}
	hysteresis := math.Max(0, limit-delta)
	e.mu.Lock()
	e.breachCount[ruleKey] = 0
	wasFiring := e.firing[ruleKey] && val < hysteresis
	if wasFiring {
		e.firing[ruleKey] = false
		delete(e.cooldown, ruleKey)
	}
	e.mu.Unlock()

	if wasFiring && notifyRec && recTitle != "" {
		e.notifySvc.Broadcast("alert", recTitle, recBody)
		e.st.RecordAlertEvent(nodeID, "threshold", "recovery", recTitle, recBody)
		e.st.WriteAudit("system", "alert-engine", "security", nodeID, "alerts", ruleKey+"_recovered", auditObj, "127.0.0.1", "alert-engine", 200, 0, "")
	}
}

func (e *Engine) evaluate() {
	if e.st.GetSetting("alert_enabled") != "true" {
		return
	}
	cpuLimit := parseThreshold(e.st.GetSetting("alert_cpu_threshold"), 90)
	memLimit := parseThreshold(e.st.GetSetting("alert_mem_threshold"), 90)
	diskLimit := parseThreshold(e.st.GetSetting("alert_disk_threshold"), 90)
	consec := parseBoundedInt(e.st.GetSetting("alert_consec_count"), 3, 1, 20)
	notifyRec := e.st.GetSetting("alert_notify_recovery") != "false"
	certDaysLimit := parseBoundedInt(e.st.GetSetting("alert_cert_days"), 14, 1, 90)
	panelCertDaysLimit := parseBoundedInt(e.st.GetSetting("alert_panel_cert_days"), 2, 1, 30)
	containerExitEnabled := e.st.GetSetting("alert_container_exit") == "true"

	if e.mc != nil {
		ov := e.mc.Overview()
		e.evalThreshold(
			"cpu_high", "local", ov.Hostname,
			fmt.Sprintf("[Panel Alert] CPU 过高 (%.1f%%)", ov.Latest.CPUPct),
			fmt.Sprintf("主机 %s CPU 连续 %d 次达到 %.1f%% (阈值 %.0f%%)", ov.Hostname, consec, ov.Latest.CPUPct, cpuLimit),
			fmt.Sprintf("[Panel 恢复] CPU 恢复正常 (%.1f%%)", ov.Latest.CPUPct),
			fmt.Sprintf("主机 %s CPU 已降至 %.1f%%", ov.Hostname, ov.Latest.CPUPct),
			ov.Latest.CPUPct, cpuLimit, consec, notifyRec,
		)
		e.evalThreshold(
			"mem_high", "local", ov.Hostname,
			fmt.Sprintf("[Panel Alert] 内存过高 (%.1f%%)", ov.Latest.MemPct),
			fmt.Sprintf("主机 %s 内存连续 %d 次达到 %.1f%% (阈值 %.0f%%)", ov.Hostname, consec, ov.Latest.MemPct, memLimit),
			fmt.Sprintf("[Panel 恢复] 内存恢复正常 (%.1f%%)", ov.Latest.MemPct),
			fmt.Sprintf("主机 %s 内存已降至 %.1f%%", ov.Hostname, ov.Latest.MemPct),
			ov.Latest.MemPct, memLimit, consec, notifyRec,
		)
		e.evalThreshold(
			"disk_high", "local", ov.Hostname,
			fmt.Sprintf("[Panel Alert] 磁盘空间告警 (%.1f%%)", ov.DiskPct),
			fmt.Sprintf("主机 %s 根目录已使用 %.1f%% (阈值 %.0f%%)", ov.Hostname, ov.DiskPct, diskLimit),
			fmt.Sprintf("[Panel 恢复] 磁盘空间恢复正常 (%.1f%%)", ov.DiskPct),
			fmt.Sprintf("主机 %s 根目录使用率降至 %.1f%%", ov.Hostname, ov.DiskPct),
			ov.DiskPct, diskLimit, consec, notifyRec,
		)
	}

	e.mu.Lock()
	nsFn := e.nodeStatsFn
	cFn := e.containerFn
	e.mu.Unlock()

	if nsFn != nil {
		for _, nm := range nsFn() {
			label := nm.NodeName
			if label == "" {
				label = nm.NodeID
			}
			e.evalThreshold(
				"node_"+nm.NodeID+"_cpu", nm.NodeID, label,
				fmt.Sprintf("[Panel Alert] 节点 %s CPU 过高 (%.1f%%)", label, nm.CPUPct),
				fmt.Sprintf("受控节点 %s CPU 连续 %d 次达到 %.1f%% (阈值 %.0f%%)", label, consec, nm.CPUPct, cpuLimit),
				fmt.Sprintf("[Panel 恢复] 节点 %s CPU 恢复正常 (%.1f%%)", label, nm.CPUPct),
				fmt.Sprintf("受控节点 %s CPU 已降至 %.1f%%", label, nm.CPUPct),
				nm.CPUPct, cpuLimit, consec, notifyRec,
			)
			e.evalThreshold(
				"node_"+nm.NodeID+"_mem", nm.NodeID, label,
				fmt.Sprintf("[Panel Alert] 节点 %s 内存过高 (%.1f%%)", label, nm.MemPct),
				fmt.Sprintf("受控节点 %s 内存连续 %d 次达到 %.1f%% (阈值 %.0f%%)", label, consec, nm.MemPct, memLimit),
				fmt.Sprintf("[Panel 恢复] 节点 %s 内存恢复正常 (%.1f%%)", label, nm.MemPct),
				fmt.Sprintf("受控节点 %s 内存已降至 %.1f%%", label, nm.MemPct),
				nm.MemPct, memLimit, consec, notifyRec,
			)
			e.evalThreshold(
				"node_"+nm.NodeID+"_disk", nm.NodeID, label,
				fmt.Sprintf("[Panel Alert] 节点 %s 磁盘告警 (%.1f%%)", label, nm.DiskPct),
				fmt.Sprintf("受控节点 %s 根目录已使用 %.1f%% (阈值 %.0f%%)", label, nm.DiskPct, diskLimit),
				fmt.Sprintf("[Panel 恢复] 节点 %s 磁盘恢复正常 (%.1f%%)", label, nm.DiskPct),
				fmt.Sprintf("受控节点 %s 根目录使用率降至 %.1f%%", label, nm.DiskPct),
				nm.DiskPct, diskLimit, consec, notifyRec,
			)
		}
	}

	// Detect remote node disconnects & recoveries
	type nodeRow struct{ id, nm, st string }
	var nodeRows []nodeRow
	rows, err := e.st.DB.Query(`SELECT id, name, status FROM nodes WHERE is_local = 0`)
	if err == nil {
		for rows.Next() {
			var nr nodeRow
			if rows.Scan(&nr.id, &nr.nm, &nr.st) == nil {
				nodeRows = append(nodeRows, nr)
			}
		}
		_ = rows.Close()
	}
	for _, nr := range nodeRows {
		id, nm, st := nr.id, nr.nm, nr.st
		ruleKey := "node_down_" + id
		e.mu.Lock()
		prev := e.lastNodes[id]
		e.lastNodes[id] = st
		wasFiring := e.firing[ruleKey]
		e.mu.Unlock()
		if prev == "online" && st == "offline" && e.shouldFire(ruleKey) {
			e.mu.Lock()
			e.firing[ruleKey] = true
			e.mu.Unlock()
			title := fmt.Sprintf("[Panel Alert] 节点离线: %s", nm)
			body := fmt.Sprintf("受控节点 %s (%s) 连接中断", nm, id)
			e.notifySvc.Broadcast("alert", title, body)
			e.st.RecordAlertEvent(id, "node", "critical", title, body)
		} else if prev == "offline" && st == "online" && wasFiring {
			e.mu.Lock()
			e.firing[ruleKey] = false
			delete(e.cooldown, ruleKey)
			e.mu.Unlock()
			title := fmt.Sprintf("[Panel 恢复] 节点上线: %s", nm)
			body := fmt.Sprintf("受控节点 %s (%s) 已恢复在线", nm, id)
			e.st.RecordAlertEvent(id, "node", "recovery", title, body)
			if notifyRec {
				e.notifySvc.Broadcast("alert", title, body)
			}
		}
	}

	// Container unexpected exits
	if containerExitEnabled && cFn != nil {
		if containers, cerr := cFn(); cerr == nil {
			for _, c := range containers {
				key := c.ID
				if key == "" {
					key = c.Name
				}
				state := strings.ToLower(strings.TrimSpace(c.State))
				ruleKey := "container_exit_" + key
				e.mu.Lock()
				prev, seen := e.lastContainer[key]
				e.lastContainer[key] = c
				wasFiring := e.firing[ruleKey]
				e.mu.Unlock()

				prevState := strings.ToLower(strings.TrimSpace(prev.State))
				if seen && prevState == "running" && (state == "exited" || state == "dead") {
					// Treat non-(0) exit or dead state as unexpected exit
					if state == "dead" || !strings.Contains(c.Status, "Exited (0)") {
						if e.shouldFire(ruleKey) {
							e.mu.Lock()
							e.firing[ruleKey] = true
							e.mu.Unlock()
							e.notifySvc.Broadcast("alert",
								fmt.Sprintf("[Panel Alert] 容器异常退出: %s", c.Name),
								fmt.Sprintf("容器 %s (%s) 状态变为 %s (%s)", c.Name, c.ID, c.State, c.Status))
							e.st.WriteAudit("system", "alert-engine", "security", "local", "alerts", "container_exit", c.Name, "127.0.0.1", "alert-engine", 200, 0, "")
						}
					}
				} else if state == "running" && wasFiring {
					e.mu.Lock()
					e.firing[ruleKey] = false
					delete(e.cooldown, ruleKey)
					e.mu.Unlock()
					if notifyRec {
						e.notifySvc.Broadcast("alert",
							fmt.Sprintf("[Panel 恢复] 容器恢复运行: %s", c.Name),
							fmt.Sprintf("容器 %s (%s) 已重新运行", c.Name, c.ID))
					}
				}
			}
		}
	}

	e.evaluateCerts(certDaysLimit, panelCertDaysLimit)
	e.evaluateCustomRules(consec, notifyRec, nsFn)
}

func (e *Engine) evaluateCustomRules(consec int, notifyRec bool, nsFn func() []NodeMetric) {
	rows, err := e.st.DB.Query(`SELECT id, node_id, metric_type, threshold, duration_sec, cooldown_sec FROM alert_rules WHERE enabled=1`)
	if err != nil {
		return
	}
	type custRule struct {
		id, nodeID, metric string
		threshold          float64
		durationSec        int
		cooldownSec        int
	}
	var rules []custRule
	for rows.Next() {
		var r custRule
		if rows.Scan(&r.id, &r.nodeID, &r.metric, &r.threshold, &r.durationSec, &r.cooldownSec) == nil {
			rules = append(rules, r)
		}
	}
	_ = rows.Close()
	if len(rules) == 0 {
		e.mu.Lock()
		clear(e.breachSince)
		e.mu.Unlock()
		return
	}

	var allNodes []NodeMetric
	if e.mc != nil {
		ov := e.mc.Overview()
		allNodes = append(allNodes, NodeMetric{
			NodeID:   "local",
			NodeName: ov.Hostname,
			CPUPct:   ov.Latest.CPUPct,
			MemPct:   ov.Latest.MemPct,
			DiskPct:  ov.DiskPct,
			Load1:    ov.Latest.Load1,
		})
	}
	if nsFn != nil {
		allNodes = append(allNodes, nsFn()...)
	}

	now := e.now()
	activeKeys := make(map[string]bool)
	for _, r := range rules {
		for _, nm := range allNodes {
			if r.nodeID != "*" && r.nodeID != nm.NodeID {
				continue
			}
			var val float64
			switch r.metric {
			case "cpu":
				val = nm.CPUPct
			case "mem":
				val = nm.MemPct
			case "disk":
				val = nm.DiskPct
			case "load":
				val = nm.Load1
			default:
				continue
			}
			label := nm.NodeName
			if label == "" {
				label = nm.NodeID
			}
			rKey := "cust_" + r.id + "_" + nm.NodeID
			activeKeys[rKey] = true
			if val >= r.threshold {
				e.mu.Lock()
				e.breachCount[rKey]++
				cnt := e.breachCount[rKey]
				since, ok := e.breachSince[rKey]
				if !ok {
					since = now
					e.breachSince[rKey] = since
				}
				e.mu.Unlock()
				cd := time.Duration(r.cooldownSec) * time.Second
				if cd <= 0 {
					cd = 15 * time.Minute
				}
				durOK := r.durationSec <= 0 || now.Sub(since) >= time.Duration(r.durationSec)*time.Second
				if cnt >= consec && durOK && e.shouldFireWithCooldown(rKey, cd) {
					e.mu.Lock()
					e.firing[rKey] = true
					e.mu.Unlock()
					title := fmt.Sprintf("[Panel Alert] 规则告警 (%s %s)", label, strings.ToUpper(r.metric))
					body := fmt.Sprintf("节点 %s %s 达到 %.2f (自定义阈值 %.2f)", label, strings.ToUpper(r.metric), val, r.threshold)
					e.notifySvc.Broadcast("alert", title, body)
					e.st.RecordAlertEvent(nm.NodeID, "rule", "warn", title, body)
					_, _ = e.st.DB.Exec(`UPDATE alert_rules SET last_triggered_at=? WHERE id=?`, now.Unix(), r.id)
				}
			} else {
				delta := 5.0
				if r.metric == "load" {
					delta = math.Min(5, r.threshold*0.15)
				}
				recThresh := math.Max(0, r.threshold-delta)
				e.mu.Lock()
				e.breachCount[rKey] = 0
				delete(e.breachSince, rKey)
				wasFiring := e.firing[rKey] && val < recThresh
				if wasFiring {
					e.firing[rKey] = false
					delete(e.cooldown, rKey)
				}
				e.mu.Unlock()
				if wasFiring && notifyRec {
					title := fmt.Sprintf("[Panel 恢复] 规则恢复 (%s %s)", label, strings.ToUpper(r.metric))
					body := fmt.Sprintf("节点 %s %s 已恢复至 %.2f", label, strings.ToUpper(r.metric), val)
					e.notifySvc.Broadcast("alert", title, body)
					e.st.RecordAlertEvent(nm.NodeID, "rule", "recovery", title, body)
				}
			}
		}
	}
	e.mu.Lock()
	for k := range e.breachSince {
		if !activeKeys[k] {
			delete(e.breachSince, k)
			delete(e.breachCount, k)
			delete(e.firing, k)
			delete(e.cooldown, k)
		}
	}
	e.mu.Unlock()
}

func (e *Engine) evaluateCerts(certDaysLimit, panelCertDaysLimit int) {
	now := e.now()
	e.mu.Lock()
	shouldRun := e.lastCertCheck.IsZero() || now.Sub(e.lastCertCheck) >= time.Hour
	if shouldRun {
		e.lastCertCheck = now
	}
	e.mu.Unlock()
	if !shouldRun {
		return
	}

	nowUnix := now.Unix()
	if e.st.DataDir != "" {
		acmePath := filepath.Join(e.st.DataDir, "panel-acme.crt")
		if meta, err := vault.InspectCertFile(acmePath); err == nil && meta.NotAfter > 0 {
			thresh := certDaysLimit
			if meta.NotBefore > 0 && (meta.NotAfter-meta.NotBefore) <= 10*86400 {
				thresh = panelCertDaysLimit
			}
			remDays := int(math.Floor(float64(meta.NotAfter-nowUnix) / 86400.0))
			if meta.NotAfter-nowUnix <= int64(thresh)*86400 && e.shouldFireWithCooldown("cert_panel_acme", 24*time.Hour) {
				target := meta.Issuer
				if len(meta.IPAddresses) > 0 {
					target = meta.IPAddresses[0]
				} else if len(meta.DNSNames) > 0 {
					target = meta.DNSNames[0]
				}
				title := fmt.Sprintf("[Panel Alert] 面板 HTTPS 证书即将过期 (%s)", target)
				body := fmt.Sprintf("面板证书 (%s) 仅剩 %d 天到期（阈值 %d 天），请检查自动续期。", target, remDays, thresh)
				e.notifySvc.Broadcast("cert", title, body)
				e.st.RecordAlertEvent("local", "cert", "warn", title, body)
			}
		}
	}

	type certRow struct {
		id, dom string
		nb, na  int64
	}
	var certRows []certRow
	crows, cerr := e.st.DB.Query(`SELECT id, primary_domain, not_before, not_after FROM certificates WHERE not_after > 0`)
	if cerr == nil {
		for crows.Next() {
			var cr certRow
			if crows.Scan(&cr.id, &cr.dom, &cr.nb, &cr.na) == nil {
				certRows = append(certRows, cr)
			}
		}
		_ = crows.Close()
	}
	for _, cr := range certRows {
		thresh := certDaysLimit
		if cr.nb > 0 && (cr.na-cr.nb) <= 10*86400 {
			thresh = panelCertDaysLimit
		}
		if cr.na-nowUnix <= int64(thresh)*86400 && e.shouldFireWithCooldown("cert_exp_"+cr.id, 24*time.Hour) {
			days := int(math.Floor(float64(cr.na-nowUnix) / 86400.0))
			title := fmt.Sprintf("[Panel Alert] 证书即将过期: %s", cr.dom)
			body := fmt.Sprintf("域名 %s 证书剩余 %d 天到期（阈值 %d 天）", cr.dom, days, thresh)
			e.notifySvc.Broadcast("cert", title, body)
			e.st.RecordAlertEvent("local", "cert", "warn", title, body)
		}
	}
}

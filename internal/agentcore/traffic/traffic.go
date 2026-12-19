package traffic

import (
	"encoding/json"
	"math"
	"sync"
	"time"

	"panel/internal/store"
)

const settingKey = "traffic_quota_json"

type Config struct {
	Enabled             bool    `json:"enabled"`
	ResetDay            int     `json:"reset_day"`
	LimitGB             float64 `json:"limit_gb"`
	Mode                string  `json:"mode"` // both | tx_only | max_dir
	Warn80              bool    `json:"warn_80"`
	ActionPauseForwards bool    `json:"action_pause_forwards"`
	ActionPauseQB       bool    `json:"action_pause_qb"`
}

type DailyPoint struct {
	DayDate string `json:"day_date"`
	RxBytes int64  `json:"rx_bytes"`
	TxBytes int64  `json:"tx_bytes"`
}

type Summary struct {
	Config        Config       `json:"config"`
	CycleStart    string       `json:"cycle_start"`
	CycleEnd      string       `json:"cycle_end"`
	RxBytes       int64        `json:"rx_bytes"`
	TxBytes       int64        `json:"tx_bytes"`
	CountedBytes  int64        `json:"counted_bytes"`
	LimitBytes    int64        `json:"limit_bytes"`
	UsedPct       float64      `json:"used_pct"`
	QuotaExceeded bool         `json:"quota_exceeded"`
	Daily         []DailyPoint `json:"daily"`
}

type Manager struct {
	st            *store.Store
	OnQuotaAction func(stage string, usedBytes, limitBytes int64, cfg Config)

	mu            sync.Mutex
	pendingRx     uint64
	pendingTx     uint64
	lastWarnCycle string
	lastProtCycle string
	stopCh        chan struct{}
	stopOnce      sync.Once
}

func NewManager(st *store.Store) *Manager {
	return &Manager{
		st:     st,
		stopCh: make(chan struct{}),
	}
}

func defaultConfig() Config {
	return Config{
		Enabled:  false,
		ResetDay: 1,
		LimitGB:  1000,
		Mode:     "both",
		Warn80:   true,
	}
}

func normalizeConfig(c Config) Config {
	if c.ResetDay < 1 || c.ResetDay > 28 {
		c.ResetDay = 1
	}
	if c.LimitGB <= 0 {
		c.LimitGB = 1000
	}
	switch c.Mode {
	case "both", "tx_only", "max_dir":
	default:
		c.Mode = "both"
	}
	return c
}

func (m *Manager) GetConfig() Config {
	cfg := defaultConfig()
	if m.st == nil {
		return cfg
	}
	raw := m.st.GetSetting(settingKey)
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &cfg)
	}
	return normalizeConfig(cfg)
}

func (m *Manager) SaveConfig(c Config) (Config, error) {
	c = normalizeConfig(c)
	b, _ := json.Marshal(c)
	if err := m.st.SetSetting(settingKey, string(b), false); err != nil {
		return c, err
	}
	m.mu.Lock()
	m.lastWarnCycle = ""
	m.lastProtCycle = ""
	m.mu.Unlock()
	return c, nil
}

// AddDelta accumulates RX/TX byte deltas in memory and flushes once buffered traffic reaches 1 MiB.
func (m *Manager) AddDelta(rxDelta, txDelta uint64) {
	if rxDelta == 0 && txDelta == 0 {
		return
	}
	m.mu.Lock()
	m.pendingRx += rxDelta
	m.pendingTx += txDelta
	shouldFlush := (m.pendingRx + m.pendingTx) >= (1 << 20)
	m.mu.Unlock()
	if shouldFlush {
		m.Flush()
	}
}

// Flush persists buffered byte deltas into traffic_daily for today.
func (m *Manager) Flush() {
	if m.st == nil {
		return
	}
	m.mu.Lock()
	rx := m.pendingRx
	tx := m.pendingTx
	m.pendingRx = 0
	m.pendingTx = 0
	m.mu.Unlock()

	if rx == 0 && tx == 0 {
		return
	}
	now := time.Now()
	day := now.Format("2006-01-02")
	_, _ = m.st.DB.Exec(`INSERT INTO traffic_daily(node_id, day_date, rx_bytes, tx_bytes, updated_at)
		VALUES ('local', ?, ?, ?, ?)
		ON CONFLICT(node_id, day_date) DO UPDATE SET
		rx_bytes = rx_bytes + excluded.rx_bytes,
		tx_bytes = tx_bytes + excluded.tx_bytes,
		updated_at = excluded.updated_at`,
		day, int64(rx), int64(tx), now.Unix())
}

func (m *Manager) Start() {
	go func() {
		flushT := time.NewTicker(10 * time.Second)
		checkT := time.NewTicker(30 * time.Second)
		defer flushT.Stop()
		defer checkT.Stop()
		for {
			select {
			case <-m.stopCh:
				return
			case <-flushT.C:
				m.Flush()
			case <-checkT.C:
				m.CheckQuota()
			}
		}
	}()
}

func (m *Manager) Stop() {
	m.stopOnce.Do(func() {
		if m.stopCh != nil {
			close(m.stopCh)
		}
	})
}

func CycleWindow(now time.Time, resetDay int) (start, end time.Time) {
	if resetDay < 1 || resetDay > 28 {
		resetDay = 1
	}
	y, mon, d := now.Year(), now.Month(), now.Day()
	if d >= resetDay {
		start = time.Date(y, mon, resetDay, 0, 0, 0, 0, now.Location())
		end = start.AddDate(0, 1, 0)
	} else {
		end = time.Date(y, mon, resetDay, 0, 0, 0, 0, now.Location())
		start = end.AddDate(0, -1, 0)
	}
	return start, end
}

func CountedBytes(rx, tx int64, mode string) int64 {
	switch mode {
	case "tx_only":
		return tx
	case "max_dir":
		if rx > tx {
			return rx
		}
		return tx
	default:
		return rx + tx
	}
}

func (m *Manager) Summary() Summary {
	m.Flush()
	cfg := m.GetConfig()
	now := time.Now()
	start, end := CycleWindow(now, cfg.ResetDay)
	startStr := start.Format("2006-01-02")
	endStr := end.Format("2006-01-02")

	var rxSum, txSum int64
	if m.st != nil {
		_ = m.st.DB.QueryRow(`SELECT COALESCE(SUM(rx_bytes),0), COALESCE(SUM(tx_bytes),0) FROM traffic_daily WHERE node_id='local' AND day_date >= ? AND day_date < ?`,
			startStr, endStr).Scan(&rxSum, &txSum)
	}

	counted := CountedBytes(rxSum, txSum, cfg.Mode)
	limitBytes := int64(math.Round(cfg.LimitGB * 1024 * 1024 * 1024))
	usedPct := 0.0
	if limitBytes > 0 {
		usedPct = math.Round((float64(counted)/float64(limitBytes))*1000) / 10
	}

	since30 := now.AddDate(0, 0, -29).Format("2006-01-02")
	daily := make([]DailyPoint, 0)
	if m.st != nil {
		rows, err := m.st.DB.Query(`SELECT day_date, rx_bytes, tx_bytes FROM traffic_daily WHERE node_id='local' AND day_date >= ? ORDER BY day_date DESC LIMIT 31`, since30)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var p DailyPoint
				if rows.Scan(&p.DayDate, &p.RxBytes, &p.TxBytes) == nil {
					daily = append(daily, p)
				}
			}
		}
	}

	return Summary{
		Config:        cfg,
		CycleStart:    startStr,
		CycleEnd:      endStr,
		RxBytes:       rxSum,
		TxBytes:       txSum,
		CountedBytes:  counted,
		LimitBytes:    limitBytes,
		UsedPct:       usedPct,
		QuotaExceeded: cfg.Enabled && limitBytes > 0 && counted >= limitBytes,
		Daily:         daily,
	}
}

func (m *Manager) ResetCurrentCycle() error {
	m.mu.Lock()
	m.pendingRx = 0
	m.pendingTx = 0
	m.lastWarnCycle = ""
	m.lastProtCycle = ""
	m.mu.Unlock()
	if m.st == nil {
		return nil
	}
	cfg := m.GetConfig()
	start, end := CycleWindow(time.Now(), cfg.ResetDay)
	_, err := m.st.DB.Exec(`DELETE FROM traffic_daily WHERE node_id='local' AND day_date >= ? AND day_date < ?`,
		start.Format("2006-01-02"), end.Format("2006-01-02"))
	return err
}

func (m *Manager) CheckQuota() {
	sum := m.Summary()
	if !sum.Config.Enabled || sum.LimitBytes <= 0 {
		return
	}
	m.mu.Lock()
	warned := m.lastWarnCycle == sum.CycleStart
	protected := m.lastProtCycle == sum.CycleStart
	m.mu.Unlock()

	if sum.UsedPct >= 95.0 && !protected {
		m.mu.Lock()
		m.lastProtCycle = sum.CycleStart
		m.lastWarnCycle = sum.CycleStart
		m.mu.Unlock()
		if m.OnQuotaAction != nil {
			m.OnQuotaAction("protect_95", sum.CountedBytes, sum.LimitBytes, sum.Config)
		}
		return
	}
	if sum.Config.Warn80 && sum.UsedPct >= 80.0 && !warned {
		m.mu.Lock()
		m.lastWarnCycle = sum.CycleStart
		m.mu.Unlock()
		if m.OnQuotaAction != nil {
			m.OnQuotaAction("warn_80", sum.CountedBytes, sum.LimitBytes, sum.Config)
		}
	}
}

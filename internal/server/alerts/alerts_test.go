package alerts

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"panel/internal/server/notify"
	"panel/internal/store"
	"panel/internal/vault"
)

func openAlertTestStore(t *testing.T) (*store.Store, *notify.Service) {
	t.Helper()
	t.Setenv("PANEL_INIT_PASS", "AlertTest123!")
	dir := t.TempDir()
	v, err := vault.LoadOrInit(dir)
	if err != nil {
		t.Fatalf("vault: %v", err)
	}
	st, err := store.Open(dir, v)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	_ = st.SetSetting("alert_enabled", "true", false)
	return st, notify.NewService(st)
}

func TestEvalThresholdDebounceAndRecovery(t *testing.T) {
	st, ns := openAlertTestStore(t)
	eng := NewEngine(st, nil, ns)
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	eng.nowFn = func() time.Time { return now }

	// Consecutive threshold = 2: first breach does not fire
	eng.evalThreshold("cpu_high", "local", "h", "t", "b", "rt", "rb", 95, 90, 2, true)
	if eng.firing["cpu_high"] {
		t.Fatalf("should not fire on 1st consecutive breach")
	}

	// Second breach fires
	eng.evalThreshold("cpu_high", "local", "h", "t", "b", "rt", "rb", 95, 90, 2, true)
	if !eng.firing["cpu_high"] {
		t.Fatalf("expected firing=true on 2nd breach")
	}

	// Small drop within 5% hysteresis (88 >= 85) should NOT clear firing
	eng.evalThreshold("cpu_high", "local", "h", "t", "b", "rt", "rb", 88, 90, 2, true)
	if !eng.firing["cpu_high"] {
		t.Fatalf("expected firing to remain true within 5%% hysteresis")
	}

	// Drop below hysteresis (80 < 85) clears firing and records recovery audit
	eng.evalThreshold("cpu_high", "local", "h", "t", "b", "rt", "rb", 80, 90, 2, true)
	if eng.firing["cpu_high"] {
		t.Fatalf("expected firing=false after recovery below hysteresis")
	}
	var recCnt int
	_ = st.DB.QueryRow(`SELECT COUNT(1) FROM audit_logs WHERE action='cpu_high_recovered'`).Scan(&recCnt)
	if recCnt != 1 {
		t.Fatalf("expected 1 cpu_high_recovered audit row, got %d", recCnt)
	}
}

func TestCertExpiryAndProviders(t *testing.T) {
	st, ns := openAlertTestStore(t)
	_ = st.SetSetting("alert_cpu_threshold", "80", false)
	_ = st.SetSetting("alert_consec_count", "1", false)
	_ = st.SetSetting("alert_cert_days", "14", false)
	_ = st.SetSetting("alert_panel_cert_days", "2", false)
	_ = st.SetSetting("alert_container_exit", "true", false)

	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	eng := NewEngine(st, nil, ns)
	eng.nowFn = func() time.Time { return now }

	// Write a 6-day short-lived ACME cert with only ~24h remaining (< alert_panel_cert_days=2)
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "panel"},
		NotBefore:    now.Add(-5 * 24 * time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("203.0.113.10")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(filepath.Join(st.DataDir, "panel-acme.crt"), pemBytes, 0o644); err != nil {
		t.Fatalf("write acme cert: %v", err)
	}

	// Insert DB cert expiring in 10 days (< alert_cert_days=14)
	_, err = st.DB.Exec(
		`INSERT INTO certificates(id, primary_domain, domains_json, source, challenge_type, cert_pem, key_pem_enc, not_before, not_after, created_at, updated_at) VALUES (?, ?, '["example.com"]', 'acme', 'http-01', '', '', ?, ?, ?, ?)`,
		"crt_1", "example.com", now.Add(-60*24*time.Hour).Unix(), now.Add(10*24*time.Hour).Unix(), now.Unix(), now.Unix(),
	)
	if err != nil {
		t.Fatalf("insert cert: %v", err)
	}

	remoteCPU := 92.0
	containers := []ContainerState{{ID: "c1", Name: "app1", State: "running", Status: "Up 1h"}}
	eng.SetNodeStatsProvider(func() []NodeMetric {
		return []NodeMetric{{NodeID: "node_eu", NodeName: "EU", CPUPct: remoteCPU, MemPct: 40, DiskPct: 30}}
	})
	eng.SetContainerProvider(func() ([]ContainerState, error) {
		return containers, nil
	})

	eng.evaluate()

	if !eng.firing["node_node_eu_cpu"] {
		t.Fatalf("expected remote node CPU alert firing")
	}
	if _, ok := eng.cooldown["cert_panel_acme"]; !ok {
		t.Fatalf("expected panel-acme short-lived cert alert cooldown entry")
	}
	if _, ok := eng.cooldown["cert_exp_crt_1"]; !ok {
		t.Fatalf("expected DB cert expiry alert cooldown entry")
	}

	// Simulate unexpected container exit (ExitCode != 0)
	containers = []ContainerState{{ID: "c1", Name: "app1", State: "exited", Status: "Exited (137) 2 seconds ago"}}
	now = now.Add(30 * time.Second)
	eng.evaluate()
	if !eng.firing["container_exit_c1"] {
		t.Fatalf("expected container_exit_c1 firing after non-zero exit")
	}
}

func TestLoadRuleHysteresisAndDuration(t *testing.T) {
	st, ns := openAlertTestStore(t)
	_ = st.SetSetting("alert_enabled", "true", false)
	_ = st.SetSetting("alert_consec_count", "1", false)
	_ = st.SetSetting("alert_notify_recovery", "true", false)

	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	eng := NewEngine(st, nil, ns)
	eng.nowFn = func() time.Time { return now }

	_, err := st.DB.Exec(`INSERT INTO alert_rules(id, node_id, metric_type, threshold, duration_sec, cooldown_sec, enabled, created_at)
		VALUES ('alr_load1', 'node_a', 'load', 2.0, 60, 600, 1, ?)`, now.Unix())
	if err != nil {
		t.Fatalf("insert alert rule: %v", err)
	}

	curLoad := 2.5
	eng.SetNodeStatsProvider(func() []NodeMetric {
		return []NodeMetric{{NodeID: "node_a", NodeName: "NodeA", Load1: curLoad}}
	})

	// Initial breach starts duration timer, must not fire immediately (duration_sec=60)
	eng.evaluateCustomRules(1, true, eng.nodeStatsFn)
	rKey := "cust_alr_load1_node_a"
	if eng.firing[rKey] {
		t.Fatalf("expected load rule not to fire before duration_sec elapses")
	}

	// After 65s sustained breach, fires
	now = now.Add(65 * time.Second)
	eng.evaluateCustomRules(1, true, eng.nodeStatsFn)
	if !eng.firing[rKey] {
		t.Fatalf("expected load rule to fire after 65s")
	}

	// Hysteresis delta for load=2.0 is min(5, 2.0*0.15)=0.3 => recovery threshold 1.7
	curLoad = 1.8
	eng.evaluateCustomRules(1, true, eng.nodeStatsFn)
	if !eng.firing[rKey] {
		t.Fatalf("expected firing to remain true at load 1.8 (>= 1.7)")
	}

	curLoad = 1.5
	eng.evaluateCustomRules(1, true, eng.nodeStatsFn)
	if eng.firing[rKey] {
		t.Fatalf("expected load rule to recover at load 1.5 (< 1.7)")
	}
}

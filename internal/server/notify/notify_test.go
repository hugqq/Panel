package notify

import "testing"

func TestNotifyConfigAliasesAndMask(t *testing.T) {
	cfg := map[string]string{
		"smtp_addr":  "smtp.example.com:465",
		"username":   "alert@example.com",
		"server_url": "https://bark.example.com",
		"url":        "https://bark.example.com/secret_key_123",
		"secret":     "top-secret",
	}
	if got := firstNonEmpty(cfg, "smtp_host", "smtp_addr"); got != "smtp.example.com:465" {
		t.Fatalf("expected smtp_addr fallback, got %q", got)
	}
	if got := firstNonEmpty(cfg, "user", "username", "from"); got != "alert@example.com" {
		t.Fatalf("expected username fallback, got %q", got)
	}
	if got := firstNonEmpty(cfg, "server", "server_url"); got != "https://bark.example.com" {
		t.Fatalf("expected server_url fallback, got %q", got)
	}
	masked := maskConfig("bark", cfg)
	if masked["url"] == cfg["url"] || masked["secret"] == cfg["secret"] {
		t.Fatalf("expected bark url and secret to be masked, got %+v", masked)
	}
	if masked["server_url"] != cfg["server_url"] {
		t.Fatalf("expected non-secret server_url untouched, got %q", masked["server_url"])
	}
}

func TestMatchEventCanonicalAndAliases(t *testing.T) {
	if !MatchEvent(nil, "alert") {
		t.Fatalf("empty subscription should match any event")
	}
	if !MatchEvent([]string{"*"}, "backup") {
		t.Fatalf("wildcard subscription should match")
	}
	if !MatchEvent([]string{"alert_metric"}, "alert") || !MatchEvent([]string{"node_offline"}, "alert") {
		t.Fatalf("legacy alert aliases must match canonical 'alert'")
	}
	if !MatchEvent([]string{"cert_renew_fail"}, "cert") || !MatchEvent([]string{"backup_fail"}, "backup") || !MatchEvent([]string{"login_locked"}, "security") {
		t.Fatalf("legacy cert/backup/security aliases must match")
	}
	if MatchEvent([]string{"backup_fail"}, "alert") {
		t.Fatalf("non-matching subscription should return false")
	}
}

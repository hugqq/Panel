package website

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"panel/internal/agentcore/hostsys"
	"panel/internal/store"
	"panel/internal/vault"
)

func openTestWebsiteMgr(t *testing.T) (*store.Store, *Manager, string) {
	t.Helper()
	hostsys.ForceMock = true
	t.Cleanup(func() { hostsys.ForceMock = false })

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
	return st, NewManager(st), dir
}

func TestInjectHTTPInclude(t *testing.T) {
	raw := `user www-data;
events { worker_connections 1024; }
http {
    # include /etc/nginx/conf.d/*.conf;
    sendfile on;
}
stream {
    server { listen 9000; proxy_pass 127.0.0.1:9001; }
}`
	if hasConfDirInclude(raw, "/etc/nginx/conf.d") {
		t.Fatal("commented include should not be treated as active")
	}
	updated, changed, err := injectHTTPInclude(raw, "include /etc/nginx/conf.d/*.conf;")
	if err != nil || !changed {
		t.Fatalf("inject failed: changed=%v err=%v", changed, err)
	}
	httpIdx := strings.Index(updated, "http {")
	streamIdx := strings.Index(updated, "stream {")
	incIdx := strings.Index(updated, "include /etc/nginx/conf.d/*.conf;")
	if incIdx <= httpIdx || incIdx >= streamIdx {
		t.Fatalf("expected include inside http block before stream block:\n%s", updated)
	}
	if !hasConfDirInclude(updated, "/etc/nginx/conf.d") {
		t.Fatal("expected hasConfDirInclude true after injection")
	}
}

func TestCreatePreviewToggleDeleteSubConfig(t *testing.T) {
	st, mgr, _ := openTestWebsiteMgr(t)
	now := time.Now().Unix()

	// Seed a non-expired wildcard certificate
	if _, err := st.DB.Exec(
		`INSERT INTO certificates(id, primary_domain, domains_json, source, challenge_type, cert_pem, key_pem_enc, issuer, not_before, not_after, auto_renew, renew_status, created_at, updated_at)
		 VALUES('cert_w1', '*.example.com', '["*.example.com"]', 'upload', 'manual', 'CERTDATA', 'KEYDATA', 'TestCA', ?, ?, 0, 'ok', ?, ?)`,
		now-3600, now+86400*30, now, now,
	); err != nil {
		t.Fatalf("seed cert: %v", err)
	}

	if got := NormalizeProxyTarget("3000"); got != "http://127.0.0.1:3000" {
		t.Fatalf("NormalizeProxyTarget(3000) = %q", got)
	}
	if got := NormalizeProxyTarget(":8080/api"); got != "http://127.0.0.1:8080/api" {
		t.Fatalf("NormalizeProxyTarget(:8080/api) = %q", got)
	}

	prev, err := mgr.Preview(Site{
		Domains:          []string{"https://api.example.com/"},
		ProxyTarget:      "3000",
		WebsocketEnabled: false,
	})
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	if prev.MatchedCertDomain != "*.example.com" || !prev.Site.HTTPSEnabled {
		t.Fatalf("expected wildcard cert match in preview: %+v", prev)
	}
	if strings.Contains(prev.Conf, "Upgrade $http_upgrade") {
		t.Fatalf("expected no Upgrade header when websocket_enabled=false")
	}

	// Create with partial snippet in Conf -> promoted to .extra.conf and auto-included
	created, err := mgr.Create(Site{
		Name:             "*.example.com",
		Domains:          []string{"api.example.com"},
		ProxyTarget:      "https://127.0.0.1:8443",
		WebsocketEnabled: true,
		Conf:             "location /healthz { return 200 \"ok\"; }",
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if !strings.HasSuffix(filepath.ToSlash(created.VhostPath), "wildcard_example.com.conf") {
		t.Fatalf("unexpected safe vhost filename: %s", created.VhostPath)
	}
	if !strings.Contains(created.Conf, "proxy_ssl_server_name on;") {
		t.Fatalf("expected proxy_ssl_server_name on; for https upstream")
	}
	if !strings.Contains(created.Conf, "include "+filepath.ToSlash(created.ExtraConfPath)+";") {
		t.Fatalf("expected include extra conf directive in vhost:\n%s", created.Conf)
	}
	if _, err := os.Stat(created.ExtraConfPath); err != nil {
		t.Fatalf("expected extra conf file on disk: %v", err)
	}
	mainB, _ := os.ReadFile(created.MainConfPath)
	if !strings.Contains(string(mainB), "conf.d/*.conf;") {
		t.Fatalf("expected main nginx.conf updated with conf.d/*.conf include:\n%s", string(mainB))
	}

	// BindCert preserves extra conf include
	if err := mgr.BindCert(created.ID, "cert_w1", true, true); err != nil {
		t.Fatalf("BindCert: %v", err)
	}
	_, updatedConf, _, _, _, _ := mgr.GetConfDetail(created.ID)
	if !strings.Contains(updatedConf, filepath.ToSlash(created.ExtraConfPath)) || !strings.Contains(updatedConf, "return 301 https://") {
		t.Fatalf("BindCert lost extra include or force_https:\n%s", updatedConf)
	}

	// Toggle off -> .conf.disabled, on -> .conf
	if err := mgr.Toggle(created.ID); err != nil {
		t.Fatalf("toggle off: %v", err)
	}
	if _, err := os.Stat(created.VhostPath + ".disabled"); err != nil {
		t.Fatalf("expected .disabled file: %v", err)
	}
	if err := mgr.Toggle(created.ID); err != nil {
		t.Fatalf("toggle on: %v", err)
	}
	if _, err := os.Stat(created.VhostPath); err != nil {
		t.Fatalf("expected active .conf restored: %v", err)
	}

	// Duplicate name avoids overwriting first file
	dup, err := mgr.Create(Site{
		Name:        "*.example.com",
		Domains:     []string{"api2.example.com"},
		ProxyTarget: "4000",
	})
	if err != nil {
		t.Fatalf("create dup: %v", err)
	}
	if dup.VhostPath == created.VhostPath {
		t.Fatalf("expected distinct vhost path for duplicate name: %s", dup.VhostPath)
	}

	// Delete removes .conf and .extra.conf
	if err := mgr.Delete(created.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := os.Stat(created.VhostPath); !os.IsNotExist(err) {
		t.Fatalf("expected vhost file removed")
	}
	if _, err := os.Stat(created.ExtraConfPath); !os.IsNotExist(err) {
		t.Fatalf("expected extra conf file removed")
	}
}

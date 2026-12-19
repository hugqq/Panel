package store

import (
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
	_ "modernc.org/sqlite"

	"panel/internal/vault"
	"panel/internal/version"
)

const CurrentSchemaVersion = 2

// Store wraps the SQLite connection and Vault for encrypted credential storage.
type Store struct {
	DB      *sql.DB
	Vault   *vault.Vault
	DataDir string
}

// Open initializes SQLite (WAL mode), runs migrations, and seeds initial defaults.
func Open(dataDir string, v *vault.Vault) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	dbPath := filepath.Join(dataDir, "panel.db")
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)", filepath.ToSlash(dbPath))
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // Serialize writes cleanly on SQLite WAL

	if _, err := db.Exec(`PRAGMA busy_timeout=5000`); err != nil {
		_ = db.Close()
		return nil, err
	}

	var schemaVer int
	_ = db.QueryRow(`PRAGMA user_version`).Scan(&schemaVer)
	if schemaVer > CurrentSchemaVersion {
		_ = db.Close()
		return nil, fmt.Errorf("database schema version %d is newer than supported version %d; please upgrade panel-server", schemaVer, CurrentSchemaVersion)
	}

	if _, err := db.Exec(SchemaSQL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("apply schema: %w", err)
	}

	if schemaVer > 0 && schemaVer < CurrentSchemaVersion {
		if _, statErr := os.Stat(dbPath); statErr == nil {
			bakDir := filepath.Join(dataDir, "backups")
			_ = os.MkdirAll(bakDir, 0o700)
			_, _ = db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
			bakPath := filepath.Join(bakDir, fmt.Sprintf("pre-migrate-v%d-%d.db", schemaVer, time.Now().Unix()))
			_ = copyFileDirect(dbPath, bakPath)
		}
	}

	migrations := []struct {
		table, col, ddl string
	}{
		{"users", "role", "TEXT NOT NULL DEFAULT 'admin'"},
		{"users", "totp_pending_secret_enc", "TEXT NOT NULL DEFAULT ''"},
		{"users", "totp_recovery_codes_json", "TEXT NOT NULL DEFAULT '[]'"},
		{"users", "totp_last_step", "INTEGER NOT NULL DEFAULT 0"},
		{"nodes", "agent_secret_hash", "TEXT NOT NULL DEFAULT ''"},
		{"websites", "security_json", "TEXT NOT NULL DEFAULT '{}'"},
		{"websites", "extra_conf", "TEXT NOT NULL DEFAULT ''"},
		{"websites", "extra_conf_path", "TEXT NOT NULL DEFAULT ''"},
		{"websites", "options_json", "TEXT NOT NULL DEFAULT '{}'"},
		{"db_servers", "image", "TEXT NOT NULL DEFAULT ''"},
		{"db_servers", "config_json", "TEXT NOT NULL DEFAULT '{}'"},
		{"db_servers", "service_name", "TEXT NOT NULL DEFAULT ''"},
		{"db_servers", "conf_path", "TEXT NOT NULL DEFAULT ''"},
		{"config_snapshots", "sha256", "TEXT DEFAULT ''"},
		{"forward_rules", "target_port", "INTEGER NOT NULL DEFAULT 0"},
		{"forward_rules", "bind_addr", "TEXT NOT NULL DEFAULT ''"},
		{"forward_rules", "runtime_status", "TEXT NOT NULL DEFAULT 'active'"},
		{"forward_rules", "runtime_error", "TEXT DEFAULT ''"},
		{"uptime_monitors", "cert_days", "INTEGER NOT NULL DEFAULT -1"},
		{"uptime_monitors", "method", "TEXT NOT NULL DEFAULT 'GET'"},
		{"uptime_monitors", "headers_json", "TEXT NOT NULL DEFAULT '{}'"},
		{"uptime_monitors", "body", "TEXT NOT NULL DEFAULT ''"},
		{"uptime_monitors", "expect_codes", "TEXT NOT NULL DEFAULT ''"},
	}
	for _, m := range migrations {
		if err := ensureColumn(db, m.table, m.col, m.ddl); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("migrate %s.%s: %w", m.table, m.col, err)
		}
	}
	if schemaVer < CurrentSchemaVersion {
		_, _ = db.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, CurrentSchemaVersion))
	}

	s := &Store{DB: db, Vault: v, DataDir: dataDir}
	if err := s.seedDefaults(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("seed defaults: %w", err)
	}
	return s, nil
}

func ensureColumn(db *sql.DB, table, col, ddl string) error {
	rows, err := db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err == nil && strings.EqualFold(name, col) {
			return nil
		}
	}
	_, err = db.Exec(fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", table, col, ddl))
	return err
}

func (s *Store) Close() error {
	return s.DB.Close()
}

// HashPassword computes an Argon2id PHC string.
func HashPassword(pw string) string {
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	hash := argon2.IDKey([]byte(pw), salt, 2, 32*1024, 2, 32)
	return fmt.Sprintf("$argon2id$v=19$m=32768,t=2,p=2$%s$%s",
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash))
}

// VerifyPassword checks plaintext password against an Argon2id PHC string, honoring stored v/m/t/p parameters.
func VerifyPassword(pw, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var ver int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &ver); err != nil || ver != argon2.Version {
		return false
	}
	var mem, iter, par uint32
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &mem, &iter, &par); err != nil {
		return false
	}
	if mem < 1024 || mem > 512*1024 || iter < 1 || iter > 32 || par < 1 || par > 16 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) == 0 {
		return false
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(expected) == 0 {
		return false
	}
	actual := argon2.IDKey([]byte(pw), salt, iter, mem, uint8(par), uint32(len(expected)))
	return subtle.ConstantTimeCompare(actual, expected) == 1
}

func (s *Store) seedDefaults() error {
	now := time.Now().Unix()

	// 1. Default settings
	defaults := map[string]string{
		"panel_name":              "PANEL",
		"web_port":                "18888",
		"api_port":                "19999",
		"theme":                   "white",
		"network_region":          "global",
		"outbound_proxy":          "",
		"entrance_code":           "panel",
		"ip_whitelist":            "[]",
		"trusted_proxies":         "[]",
		"block_unmatched_domains": "true",
		"fw_protect_15s":          "true",
		"metrics_retention_days":  "7",
		"audit_retention_days":    "90",
	}
	for k, val := range defaults {
		_, err := s.DB.Exec(`INSERT OR IGNORE INTO settings(key, value, is_encrypted, updated_at) VALUES (?, ?, 0, ?)`, k, val, now)
		if err != nil {
			return err
		}
	}

	// 2. Local node
	hostName, _ := os.Hostname()
	if hostName == "" {
		hostName = "local"
	}
	_, err := s.DB.Exec(`INSERT OR IGNORE INTO nodes(id, name, is_local, public_ip, agent_port, region_mode, os, arch, agent_version, status, last_seen_at, created_at, updated_at)
		VALUES ('local', ?, 1, '127.0.0.1', 0, 'inherit', ?, ?, ?, 'online', ?, ?, ?)`,
		hostName, runtime.GOOS, runtime.GOARCH, version.Version, now, now, now)
	if err != nil {
		return err
	}
	_, _ = s.DB.Exec(`UPDATE nodes SET agent_version=?, os=?, arch=?, status='online', updated_at=? WHERE id='local'`,
		version.Version, runtime.GOOS, runtime.GOARCH, now)

	// 3. Initial admin user
	initPassPath := filepath.Join(s.DataDir, ".init_pass")
	fileInitPass := ""
	if b, rerr := os.ReadFile(initPassPath); rerr == nil {
		fileInitPass = strings.TrimSpace(string(b))
	}
	_ = os.Remove(initPassPath)

	var userCount int
	if err := s.DB.QueryRow(`SELECT COUNT(1) FROM users`).Scan(&userCount); err != nil {
		return err
	}
	if userCount == 0 {
		initPass := strings.TrimSpace(os.Getenv("PANEL_INIT_PASS"))
		if initPass == "" {
			initPass = fileInitPass
		}
		generated := false
		if initPass == "" {
			initPass = vault.RandomHex(16) // 32 hex chars (128-bit)
			generated = true
		}
		_, err := s.DB.Exec(`INSERT INTO users(id, username, password_hash, role, created_at, updated_at) VALUES ('usr_admin', 'admin', ?, 'admin', ?, ?)`,
			HashPassword(initPass), now, now)
		if err != nil {
			return err
		}
		if generated {
			initFile := filepath.Join(s.DataDir, "init_admin.txt")
			_ = os.WriteFile(initFile, []byte(fmt.Sprintf("username=admin\npassword=%s\nentrance=/panel\n", initPass)), 0o600)
			log.Printf("[PANEL] Initial admin created (username: admin, entrance: /panel). Credentials written to %s (mode 0600)", initFile)
		}
	}

	// 4. Default WireGuard network (disabled until deployed)
	_, err = s.DB.Exec(`INSERT OR IGNORE INTO wg_networks(id, interface_name, cidr, listen_port, hub_node_id, mtu, auto_firewall, enabled, updated_at)
		VALUES ('wg_default', 'wg0', '10.66.0.0/24', 51820, 'local', 1420, 1, 0, ?)`, now)
	if err != nil {
		return err
	}

	// 5. Default Local backup storage target
	localBakDir := filepath.Join(s.DataDir, "backups")
	_ = os.MkdirAll(localBakDir, 0o700)
	encCfg, _ := s.Vault.Encrypt(fmt.Sprintf(`{"path":%q}`, localBakDir))
	_, _ = s.DB.Exec(`INSERT OR IGNORE INTO storage_targets(id, name, type, config_enc, is_default, status, created_at, updated_at)
		VALUES ('st_local', '本地备份目录', 'local', ?, 1, 'ok', ?, ?)`, encCfg, now, now)

	// 6. Seed curated app templates (verified tags)
	for _, tpl := range builtinAppTemplates {
		_, _ = s.DB.Exec(`INSERT INTO app_templates(id, slug, name, category, version, compose_yaml, env_schema_json, is_builtin, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, '[]', 1, ?, ?)
			ON CONFLICT(id) DO UPDATE SET version=excluded.version, compose_yaml=excluded.compose_yaml, updated_at=excluded.updated_at WHERE app_templates.is_builtin=1`,
			"tpl_"+tpl.Slug, tpl.Slug, tpl.Name, tpl.Category, tpl.Version, tpl.ComposeYAML, now, now)
	}

	return nil
}

// GetSetting reads a plain or decrypted setting value.
func (s *Store) GetSetting(key string) string {
	var val string
	var isEnc int
	if err := s.DB.QueryRow(`SELECT value, is_encrypted FROM settings WHERE key = ?`, key).Scan(&val, &isEnc); err != nil {
		return ""
	}
	if isEnc == 1 {
		dec, err := s.Vault.Decrypt(val)
		if err != nil {
			log.Printf("[STORE] failed to decrypt setting %q: %v", key, err)
			return ""
		}
		return dec
	}
	return val
}

func copyFileDirect(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, cerr := io.Copy(out, in)
	if err := out.Close(); err != nil && cerr == nil {
		cerr = err
	}
	return cerr
}

// SafeBackup creates a consistent point-in-time SQLite snapshot using VACUUM INTO (with WAL-checkpoint fallback).
func (s *Store) SafeBackup(dstPath string) error {
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o700); err != nil {
		return err
	}
	_ = os.Remove(dstPath)
	escaped := strings.ReplaceAll(filepath.ToSlash(dstPath), "'", "''")
	if _, err := s.DB.Exec(`VACUUM INTO '` + escaped + `'`); err == nil {
		_ = os.Chmod(dstPath, 0o600)
		return nil
	}
	_, _ = s.DB.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	return copyFileDirect(filepath.Join(s.DataDir, "panel.db"), dstPath)
}

// ReadSchemaVersion reads PRAGMA user_version from an arbitrary SQLite file in read-only mode.
func ReadSchemaVersion(dbPath string) (int, error) {
	dsn := fmt.Sprintf("file:%s?mode=ro", filepath.ToSlash(dbPath))
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return 0, err
	}
	defer db.Close()
	var ver int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&ver); err != nil {
		return 0, err
	}
	return ver, nil
}

// PruneRetention enforces table retention limits across ephemeral/log/history tables.
func (s *Store) PruneRetention() {
	now := time.Now().Unix()
	_, _ = s.DB.Exec(`DELETE FROM sessions WHERE expires_at > 0 AND expires_at < ?`, now)
	_, _ = s.DB.Exec(`DELETE FROM ip_blacklist WHERE (banned_until > 0 AND banned_until <= ?) OR (banned_until = 0 AND last_attempt_at < ?)`, now, now-86400)

	auditDays := 90
	if raw := strings.TrimSpace(s.GetSetting("audit_retention_days")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 1 && n <= 3650 {
			auditDays = n
		}
	}
	_, _ = s.DB.Exec(`DELETE FROM audit_logs WHERE created_at < ?`, now-int64(auditDays)*86400)
	_, _ = s.DB.Exec(`DELETE FROM audit_logs WHERE id NOT IN (SELECT id FROM audit_logs ORDER BY id DESC LIMIT 50000)`)

	_, _ = s.DB.Exec(`DELETE FROM async_tasks WHERE status != 'running' AND started_at < ? AND id NOT IN (SELECT id FROM async_tasks ORDER BY started_at DESC LIMIT 500)`, now-30*86400)
	_, _ = s.DB.Exec(`DELETE FROM cron_job_runs WHERE started_at < ?`, now-90*86400)
	_, _ = s.DB.Exec(`DELETE FROM cve_scans WHERE scanned_at < ? AND id NOT IN (SELECT id FROM cve_scans ORDER BY scanned_at DESC LIMIT 200)`, now-90*86400)
	_, _ = s.DB.Exec(`DELETE FROM node_quality_runs WHERE status != 'running' AND started_at < ? AND id NOT IN (SELECT id FROM node_quality_runs ORDER BY started_at DESC LIMIT 200)`, now-90*86400)
	_, _ = s.DB.Exec(`DELETE FROM iperf3_runs WHERE status != 'running' AND started_at < ? AND id NOT IN (SELECT id FROM iperf3_runs ORDER BY started_at DESC LIMIT 200)`, now-90*86400)
	_, _ = s.DB.Exec(`DELETE FROM monitor_checks WHERE checked_at < ?`, now-30*86400)
	cutoffDay := time.Now().AddDate(0, 0, -400).Format("2006-01-02")
	_, _ = s.DB.Exec(`DELETE FROM traffic_daily WHERE day_date < ?`, cutoffDay)
	_, _ = s.DB.Exec(`PRAGMA wal_checkpoint(PASSIVE)`)
}

// AuditFilter defines paginated query filters for audit_logs.
type AuditFilter struct {
	Category string
	Module   string
	NodeID   string
	Query    string
	FromTS   int64
	ToTS     int64
	Page     int
	PageSize int
}

// AuditItem represents one audit_logs row.
type AuditItem struct {
	ID         int64  `json:"id"`
	Username   string `json:"username"`
	Category   string `json:"category"`
	NodeID     string `json:"node_id"`
	Module     string `json:"module"`
	Action     string `json:"action"`
	Target     string `json:"target"`
	IP         string `json:"ip"`
	StatusCode int    `json:"status_code"`
	LatencyMS  int64  `json:"latency_ms"`
	CreatedAt  int64  `json:"created_at"`
}

// QueryAudits returns paginated audit log entries and total match count.
func (s *Store) QueryAudits(f AuditFilter) ([]AuditItem, int, error) {
	if f.Page < 1 {
		f.Page = 1
	}
	if f.PageSize <= 0 {
		f.PageSize = 50
	}
	if f.PageSize > 200 {
		f.PageSize = 200
	}
	where := []string{"1=1"}
	var args []any
	if f.Category != "" && f.Category != "all" {
		if f.Category == "operation" || f.Category == "ops" {
			where = append(where, "category IN ('operation', 'ops')")
		} else {
			where = append(where, "category = ?")
			args = append(args, f.Category)
		}
	}
	if f.Module != "" && f.Module != "all" {
		where = append(where, "module = ?")
		args = append(args, f.Module)
	}
	if f.NodeID != "" && f.NodeID != "all" {
		where = append(where, "node_id = ?")
		args = append(args, f.NodeID)
	}
	if f.FromTS > 0 {
		where = append(where, "created_at >= ?")
		args = append(args, f.FromTS)
	}
	if f.ToTS > 0 {
		where = append(where, "created_at <= ?")
		args = append(args, f.ToTS)
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		like := "%" + q + "%"
		where = append(where, "(username LIKE ? OR action LIKE ? OR target LIKE ? OR ip LIKE ? OR module LIKE ?)")
		args = append(args, like, like, like, like, like)
	}
	whereSQL := strings.Join(where, " AND ")
	var total int
	if err := s.DB.QueryRow(`SELECT COUNT(1) FROM audit_logs WHERE `+whereSQL, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	offset := (f.Page - 1) * f.PageSize
	qArgs := append(append([]any{}, args...), f.PageSize, offset)
	rows, err := s.DB.Query(`SELECT id, username, category, node_id, module, action, target, ip, status_code, latency_ms, created_at FROM audit_logs WHERE `+whereSQL+` ORDER BY id DESC LIMIT ? OFFSET ?`, qArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]AuditItem, 0)
	for rows.Next() {
		var it AuditItem
		if rows.Scan(&it.ID, &it.Username, &it.Category, &it.NodeID, &it.Module, &it.Action, &it.Target, &it.IP, &it.StatusCode, &it.LatencyMS, &it.CreatedAt) == nil {
			out = append(out, it)
		}
	}
	return out, total, nil
}

// SetSetting upserts a setting, optionally encrypting with Vault.
func (s *Store) SetSetting(key, val string, encrypt bool) error {
	storeVal := val
	encFlag := 0
	if encrypt {
		var err error
		storeVal, err = s.Vault.Encrypt(val)
		if err != nil {
			return err
		}
		encFlag = 1
	}
	_, err := s.DB.Exec(`INSERT INTO settings(key, value, is_encrypted, updated_at) VALUES (?, ?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value, is_encrypted=excluded.is_encrypted, updated_at=excluded.updated_at`,
		key, storeVal, encFlag, time.Now().Unix())
	return err
}

// GetAllSettings returns non-sensitive or masked settings map.
func (s *Store) GetAllSettings() (map[string]string, error) {
	rows, err := s.DB.Query(`SELECT key, value, is_encrypted FROM settings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]string)
	for rows.Next() {
		var k, v string
		var enc int
		if err := rows.Scan(&k, &v, &enc); err == nil {
			if enc == 1 {
				out[k] = vault.Mask(v)
			} else {
				out[k] = v
			}
		}
	}
	return out, nil
}

// WriteAudit logs an audit entry asynchronously/cleanly.
func (s *Store) WriteAudit(userID, username, category, nodeID, module, action, target, ip, ua string, statusCode int, latencyMs int64, detail string) {
	if detail == "" {
		detail = "{}"
	}
	_, _ = s.DB.Exec(`INSERT INTO audit_logs(user_id, username, category, node_id, module, action, target, ip, user_agent, status_code, latency_ms, detail_json, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		userID, username, category, nodeID, module, action, target, ip, ua, statusCode, latencyMs, detail, time.Now().Unix())
}

// RecordAlertEvent persists an alert firing or recovery event and keeps the latest 500 entries.
func (s *Store) RecordAlertEvent(nodeID, category, level, title, message string) {
	if nodeID == "" {
		nodeID = "local"
	}
	if category == "" {
		category = "alert"
	}
	if level == "" {
		level = "warn"
	}
	_, _ = s.DB.Exec(`INSERT INTO alert_events(node_id, category, level, title, message, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		nodeID, category, level, title, message, time.Now().Unix())
	_, _ = s.DB.Exec(`DELETE FROM alert_events WHERE id NOT IN (SELECT id FROM alert_events ORDER BY id DESC LIMIT 500)`)
}

type builtinTemplate struct {
	Slug        string
	Name        string
	Category    string
	Version     string
	ComposeYAML string
}

var builtinAppTemplates = []builtinTemplate{
	{
		Slug: "openresty", Name: "OpenResty", Category: "Web / 网关", Version: "1.29.2.2",
		ComposeYAML: "services:\n  openresty:\n    image: openresty/openresty:alpine\n    restart: unless-stopped\n    ports:\n      - \"80:80\"\n      - \"443:443\"\n    volumes:\n      - ./conf.d:/etc/nginx/conf.d\n",
	},
	{
		Slug: "nginx", Name: "Nginx", Category: "Web / 反代", Version: "1.29.6",
		ComposeYAML: "services:\n  nginx:\n    image: nginx:stable-alpine\n    restart: unless-stopped\n    ports:\n      - \"80:80\"\n    volumes:\n      - ./html:/usr/share/nginx/html\n",
	},
	{
		Slug: "postgres", Name: "PostgreSQL", Category: "数据库", Version: "17-alpine",
		ComposeYAML: "services:\n  postgres:\n    image: postgres:17-alpine\n    restart: unless-stopped\n    ports:\n      - \"127.0.0.1:5432:5432\"\n    environment:\n      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:-panel_pg_pass}\n    volumes:\n      - ./pgdata:/var/lib/postgresql/data\n",
	},
	{
		Slug: "mysql", Name: "MySQL", Category: "数据库", Version: "8.4",
		ComposeYAML: "services:\n  mysql:\n    image: mysql:8.4\n    restart: unless-stopped\n    ports:\n      - \"127.0.0.1:3306:3306\"\n    environment:\n      MYSQL_ROOT_PASSWORD: ${MYSQL_ROOT_PASSWORD:-panel_mysql_pass}\n    volumes:\n      - ./mysqldata:/var/lib/mysql\n",
	},
	{
		Slug: "redis", Name: "Redis", Category: "缓存", Version: "7.4-alpine",
		ComposeYAML: "services:\n  redis:\n    image: redis:7.4-alpine\n    restart: unless-stopped\n    command: redis-server --appendonly yes\n    ports:\n      - \"127.0.0.1:6379:6379\"\n    volumes:\n      - ./redisdata:/data\n",
	},
	{
		Slug: "minio", Name: "MinIO S3", Category: "对象存储", Version: "latest",
		ComposeYAML: "services:\n  minio:\n    image: quay.io/minio/minio:latest\n    restart: unless-stopped\n    command: server /data --console-address \":9001\"\n    ports:\n      - \"127.0.0.1:9000:9000\"\n      - \"127.0.0.1:9001:9001\"\n    volumes:\n      - ./data:/data\n",
	},
	{
		Slug: "vaultwarden", Name: "Vaultwarden", Category: "密码库", Version: "latest",
		ComposeYAML: "services:\n  vaultwarden:\n    image: vaultwarden/server:latest\n    restart: unless-stopped\n    ports:\n      - \"127.0.0.1:8088:80\"\n    volumes:\n      - ./vw-data:/data\n",
	},
	{
		Slug: "uptime-kuma", Name: "Uptime Kuma", Category: "可用性监控", Version: "1",
		ComposeYAML: "services:\n  uptime-kuma:\n    image: louislam/uptime-kuma:1\n    restart: unless-stopped\n    ports:\n      - \"127.0.0.1:3001:3001\"\n    volumes:\n      - ./kuma-data:/app/data\n",
	},
}

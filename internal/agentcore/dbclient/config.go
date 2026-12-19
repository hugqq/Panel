package dbclient

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"panel/internal/vault"
)

type DBConfig struct {
	RemoteAccess bool   `json:"remote_access"`
	BindAddr     string `json:"bind_addr"`
	NewPassword  string `json:"new_password,omitempty"`
	CustomConf   string `json:"custom_conf"`
	MaxConnections int  `json:"max_connections"`

	// PostgreSQL
	SharedBuffers               string `json:"shared_buffers"`
	WorkMem                     string `json:"work_mem"`
	EffectiveCacheSize          string `json:"effective_cache_size"`
	MaxWorkerProcesses          int    `json:"max_worker_processes"`
	MaxParallelWorkers          int    `json:"max_parallel_workers"`
	MaxParallelWorkersPerGather int    `json:"max_parallel_workers_per_gather"`
	LogMinDurationStatementMs   int    `json:"log_min_duration_statement_ms"`

	// MySQL / MariaDB
	ThreadCacheSize      int    `json:"thread_cache_size"`
	ThreadHandling       string `json:"thread_handling"`
	ThreadPoolSize       int    `json:"thread_pool_size"`
	InnoDBBufferPoolSize string `json:"innodb_buffer_pool_size"`
	InnoDBIOThreads      int    `json:"innodb_io_threads"`
	MaxAllowedPacket     string `json:"max_allowed_packet"`
	SlowQueryLog         bool   `json:"slow_query_log"`
	LongQueryTime        int    `json:"long_query_time"`
	WaitTimeout          int    `json:"wait_timeout"`
	CharacterSet         string `json:"character_set"`

	// Redis
	MaxMemory        string `json:"maxmemory"`
	MaxMemoryPolicy  string `json:"maxmemory_policy"`
	IOThreads        int    `json:"io_threads"`
	IOThreadsDoReads bool   `json:"io_threads_do_reads"`
	AppendOnly       bool   `json:"appendonly"`
	AppendFsync      string `json:"appendfsync"`
	SaveRDB          bool   `json:"save_rdb"`
	TimeoutSec       int    `json:"timeout"`
	Databases        int    `json:"databases"`
}

type DBConfigResp struct {
	Server       Server   `json:"server"`
	Config       DBConfig `json:"config"`
	ConfigPath   string   `json:"config_path"`
	RenderedConf string   `json:"rendered_conf"`
	HasPassword  bool     `json:"has_password"`
	Recreated    bool     `json:"recreated,omitempty"`
	Message      string   `json:"message,omitempty"`
}

type DBConfigUpdateReq struct {
	Config       DBConfig `json:"config"`
	Host         string   `json:"host"`
	Port         int      `json:"port"`
	AdminUser    string   `json:"admin_user"`
	AutoFirewall bool     `json:"auto_firewall"`
}

var (
	reMemToken  = regexp.MustCompile(`^[0-9]+[kKmMgGtT][bB]?$`)
	rePGKey     = regexp.MustCompile(`^[a-z_][a-z0-9_.]{0,63}$`)
	validPolicy = map[string]bool{
		"noeviction": true, "allkeys-lru": true, "volatile-lru": true,
		"allkeys-lfu": true, "volatile-lfu": true, "allkeys-random": true,
		"volatile-random": true, "volatile-ttl": true,
	}
	validFsync = map[string]bool{"always": true, "everysec": true, "no": true}
	validChar  = map[string]bool{"utf8mb4": true, "utf8mb3": true, "latin1": true}
)

func DefaultDBConfig(engine, bindAddr string) DBConfig {
	bindAddr = strings.TrimSpace(bindAddr)
	if bindAddr == "" {
		bindAddr = "127.0.0.1"
	}
	cfg := DBConfig{
		RemoteAccess:                bindAddr != "127.0.0.1",
		BindAddr:                    bindAddr,
		MaxConnections:              200,
		SharedBuffers:               "256MB",
		WorkMem:                     "8MB",
		EffectiveCacheSize:          "512MB",
		MaxWorkerProcesses:          8,
		MaxParallelWorkers:          4,
		MaxParallelWorkersPerGather: 2,
		LogMinDurationStatementMs:   1000,
		ThreadCacheSize:             16,
		ThreadHandling:              "one-thread-per-connection",
		ThreadPoolSize:              0,
		InnoDBBufferPoolSize:        "256M",
		InnoDBIOThreads:             4,
		MaxAllowedPacket:            "64M",
		SlowQueryLog:                false,
		LongQueryTime:               2,
		WaitTimeout:                 28800,
		CharacterSet:                "utf8mb4",
		MaxMemory:                   "0",
		MaxMemoryPolicy:             "noeviction",
		IOThreads:                   1,
		IOThreadsDoReads:            false,
		AppendOnly:                  true,
		AppendFsync:                 "everysec",
		SaveRDB:                     true,
		TimeoutSec:                  0,
		Databases:                   16,
	}
	if engine == "redis" {
		cfg.MaxConnections = 10000
	} else if engine == "postgresql" {
		cfg.MaxConnections = 100
	}
	return cfg
}

func clampInt(v, minV, maxV, defV int) int {
	if v == 0 && defV != 0 {
		return defV
	}
	if v < minV {
		return minV
	}
	if v > maxV {
		return maxV
	}
	return v
}

func ValidateAndNormalizeDBConfig(engine string, cfg *DBConfig, hasPassword bool) error {
	engine = strings.ToLower(strings.TrimSpace(engine))
	if engine == "postgres" {
		engine = "postgresql"
	}
	cfg.BindAddr = strings.TrimSpace(cfg.BindAddr)
	if cfg.BindAddr == "" {
		if cfg.RemoteAccess {
			cfg.BindAddr = "0.0.0.0"
		} else {
			cfg.BindAddr = "127.0.0.1"
		}
	}
	if net.ParseIP(cfg.BindAddr) == nil {
		return fmt.Errorf("invalid bind_addr: %q", cfg.BindAddr)
	}
	cfg.RemoteAccess = cfg.BindAddr != "127.0.0.1"

	if strings.ContainsAny(cfg.NewPassword, "\r\n\x00") {
		return errors.New("password cannot contain newlines or NUL")
	}
	if strings.ContainsRune(cfg.CustomConf, '\x00') {
		return errors.New("custom_conf contains invalid NUL byte")
	}

	switch engine {
	case "postgresql":
		cfg.MaxConnections = clampInt(cfg.MaxConnections, 10, 5000, 100)
		cfg.SharedBuffers = strings.TrimSpace(cfg.SharedBuffers)
		if cfg.SharedBuffers == "" {
			cfg.SharedBuffers = "256MB"
		}
		cfg.WorkMem = strings.TrimSpace(cfg.WorkMem)
		if cfg.WorkMem == "" {
			cfg.WorkMem = "8MB"
		}
		cfg.EffectiveCacheSize = strings.TrimSpace(cfg.EffectiveCacheSize)
		if cfg.EffectiveCacheSize == "" {
			cfg.EffectiveCacheSize = "512MB"
		}
		for _, pair := range [][2]string{
			{"shared_buffers", cfg.SharedBuffers},
			{"work_mem", cfg.WorkMem},
			{"effective_cache_size", cfg.EffectiveCacheSize},
		} {
			if !reMemToken.MatchString(pair[1]) {
				return fmt.Errorf("invalid %s value %q (expected e.g. 256MB, 1GB)", pair[0], pair[1])
			}
		}
		cfg.MaxWorkerProcesses = clampInt(cfg.MaxWorkerProcesses, 1, 128, 8)
		cfg.MaxParallelWorkers = clampInt(cfg.MaxParallelWorkers, 0, 128, 4)
		cfg.MaxParallelWorkersPerGather = clampInt(cfg.MaxParallelWorkersPerGather, 0, 64, 2)
		if cfg.LogMinDurationStatementMs < -1 {
			cfg.LogMinDurationStatementMs = -1
		}

	case "mysql", "mariadb":
		cfg.MaxConnections = clampInt(cfg.MaxConnections, 10, 10000, 200)
		cfg.ThreadCacheSize = clampInt(cfg.ThreadCacheSize, 0, 1024, 16)
		if engine == "mysql" {
			cfg.ThreadHandling = "one-thread-per-connection"
			cfg.ThreadPoolSize = 0
		} else {
			cfg.ThreadHandling = strings.TrimSpace(cfg.ThreadHandling)
			if cfg.ThreadHandling != "pool-of-threads" {
				cfg.ThreadHandling = "one-thread-per-connection"
			}
			if cfg.ThreadPoolSize < 0 {
				cfg.ThreadPoolSize = 0
			}
			if cfg.ThreadPoolSize > 256 {
				cfg.ThreadPoolSize = 256
			}
		}
		cfg.InnoDBBufferPoolSize = strings.TrimSpace(cfg.InnoDBBufferPoolSize)
		if cfg.InnoDBBufferPoolSize == "" {
			cfg.InnoDBBufferPoolSize = "256M"
		}
		if !reMemToken.MatchString(cfg.InnoDBBufferPoolSize) {
			return fmt.Errorf("invalid innodb_buffer_pool_size %q (expected e.g. 256M, 1G)", cfg.InnoDBBufferPoolSize)
		}
		cfg.InnoDBIOThreads = clampInt(cfg.InnoDBIOThreads, 1, 64, 4)
		cfg.MaxAllowedPacket = strings.TrimSpace(cfg.MaxAllowedPacket)
		if cfg.MaxAllowedPacket == "" {
			cfg.MaxAllowedPacket = "64M"
		}
		if !reMemToken.MatchString(cfg.MaxAllowedPacket) {
			return fmt.Errorf("invalid max_allowed_packet %q (expected e.g. 64M)", cfg.MaxAllowedPacket)
		}
		if cfg.LongQueryTime < 0 {
			cfg.LongQueryTime = 2
		}
		if cfg.WaitTimeout < 10 {
			cfg.WaitTimeout = 28800
		}
		cfg.CharacterSet = strings.ToLower(strings.TrimSpace(cfg.CharacterSet))
		if cfg.CharacterSet == "" {
			cfg.CharacterSet = "utf8mb4"
		}
		if !validChar[cfg.CharacterSet] {
			return fmt.Errorf("unsupported character_set %q", cfg.CharacterSet)
		}

	case "redis":
		if cfg.BindAddr == "0.0.0.0" && !hasPassword && strings.TrimSpace(cfg.NewPassword) == "" {
			return errors.New("Redis requires a password when binding to 0.0.0.0 (remote access)")
		}
		cfg.MaxConnections = clampInt(cfg.MaxConnections, 10, 100000, 10000)
		cfg.MaxMemory = strings.TrimSpace(cfg.MaxMemory)
		if cfg.MaxMemory == "" {
			cfg.MaxMemory = "0"
		}
		if cfg.MaxMemory != "0" && !reMemToken.MatchString(cfg.MaxMemory) {
			return fmt.Errorf("invalid maxmemory %q (expected 0 or e.g. 512mb, 2gb)", cfg.MaxMemory)
		}
		cfg.MaxMemoryPolicy = strings.ToLower(strings.TrimSpace(cfg.MaxMemoryPolicy))
		if cfg.MaxMemoryPolicy == "" {
			cfg.MaxMemoryPolicy = "noeviction"
		}
		if !validPolicy[cfg.MaxMemoryPolicy] {
			return fmt.Errorf("invalid maxmemory_policy %q", cfg.MaxMemoryPolicy)
		}
		cfg.IOThreads = clampInt(cfg.IOThreads, 1, 16, 1)
		cfg.AppendFsync = strings.ToLower(strings.TrimSpace(cfg.AppendFsync))
		if cfg.AppendFsync == "" {
			cfg.AppendFsync = "everysec"
		}
		if !validFsync[cfg.AppendFsync] {
			return fmt.Errorf("invalid appendfsync %q", cfg.AppendFsync)
		}
		if cfg.TimeoutSec < 0 {
			cfg.TimeoutSec = 0
		}
		cfg.Databases = clampInt(cfg.Databases, 1, 256, 16)
	}
	return nil
}

func RenderDBConfig(engine string, cfg DBConfig, password string, maskPassword bool) string {
	return RenderDBConfigForMode(engine, "container", 0, cfg, password, maskPassword)
}

func RenderDBConfigForMode(engine, deployMode string, port int, cfg DBConfig, password string, maskPassword bool) string {
	engine = strings.ToLower(strings.TrimSpace(engine))
	if engine == "postgres" {
		engine = "postgresql"
	}
	isNative := strings.EqualFold(strings.TrimSpace(deployMode), "native")
	var b strings.Builder
	b.WriteString("# Managed by Panel\n")
	switch engine {
	case "postgresql":
		if isNative {
			listen := "'*'"
			if cfg.BindAddr == "127.0.0.1" {
				listen = "'127.0.0.1'"
			} else if cfg.BindAddr != "0.0.0.0" && cfg.BindAddr != "" {
				listen = fmt.Sprintf("'127.0.0.1,%s'", cfg.BindAddr)
			}
			b.WriteString(fmt.Sprintf("listen_addresses = %s\n", listen))
			if port > 0 {
				b.WriteString(fmt.Sprintf("port = %d\n", port))
			}
		} else {
			b.WriteString("listen_addresses = '*'\n")
		}
		b.WriteString(fmt.Sprintf("max_connections = %d\n", cfg.MaxConnections))
		b.WriteString(fmt.Sprintf("shared_buffers = '%s'\n", cfg.SharedBuffers))
		b.WriteString(fmt.Sprintf("work_mem = '%s'\n", cfg.WorkMem))
		b.WriteString(fmt.Sprintf("effective_cache_size = '%s'\n", cfg.EffectiveCacheSize))
		b.WriteString(fmt.Sprintf("max_worker_processes = %d\n", cfg.MaxWorkerProcesses))
		b.WriteString(fmt.Sprintf("max_parallel_workers = %d\n", cfg.MaxParallelWorkers))
		b.WriteString(fmt.Sprintf("max_parallel_workers_per_gather = %d\n", cfg.MaxParallelWorkersPerGather))
		b.WriteString(fmt.Sprintf("log_min_duration_statement = %d\n", cfg.LogMinDurationStatementMs))
	case "mysql", "mariadb":
		b.WriteString("[mysqld]\n")
		if isNative {
			bind := cfg.BindAddr
			if bind == "" {
				bind = "127.0.0.1"
			}
			b.WriteString(fmt.Sprintf("bind-address = %s\n", bind))
			if port > 0 {
				b.WriteString(fmt.Sprintf("port = %d\n", port))
			}
		} else {
			b.WriteString("bind-address = 0.0.0.0\n")
		}
		b.WriteString(fmt.Sprintf("character-set-server = %s\n", cfg.CharacterSet))
		b.WriteString(fmt.Sprintf("max_connections = %d\n", cfg.MaxConnections))
		b.WriteString(fmt.Sprintf("thread_cache_size = %d\n", cfg.ThreadCacheSize))
		if engine == "mariadb" {
			b.WriteString(fmt.Sprintf("thread_handling = %s\n", cfg.ThreadHandling))
			if cfg.ThreadHandling == "pool-of-threads" && cfg.ThreadPoolSize > 0 {
				b.WriteString(fmt.Sprintf("thread_pool_size = %d\n", cfg.ThreadPoolSize))
			}
		}
		b.WriteString(fmt.Sprintf("innodb_buffer_pool_size = %s\n", cfg.InnoDBBufferPoolSize))
		b.WriteString(fmt.Sprintf("innodb_read_io_threads = %d\n", cfg.InnoDBIOThreads))
		b.WriteString(fmt.Sprintf("innodb_write_io_threads = %d\n", cfg.InnoDBIOThreads))
		b.WriteString(fmt.Sprintf("max_allowed_packet = %s\n", cfg.MaxAllowedPacket))
		b.WriteString(fmt.Sprintf("wait_timeout = %d\n", cfg.WaitTimeout))
		if cfg.SlowQueryLog {
			b.WriteString("slow_query_log = 1\n")
			b.WriteString(fmt.Sprintf("long_query_time = %d\n", cfg.LongQueryTime))
		} else {
			b.WriteString("slow_query_log = 0\n")
		}
	case "redis":
		if isNative {
			switch cfg.BindAddr {
			case "0.0.0.0":
				b.WriteString("bind 0.0.0.0\n")
			case "", "127.0.0.1":
				b.WriteString("bind 127.0.0.1\n")
			default:
				b.WriteString(fmt.Sprintf("bind 127.0.0.1 %s\n", cfg.BindAddr))
			}
			p := port
			if p <= 0 {
				p = 6379
			}
			b.WriteString(fmt.Sprintf("port %d\n", p))
		} else {
			b.WriteString("bind 0.0.0.0\n")
			b.WriteString("port 6379\n")
		}
		if cfg.RemoteAccess {
			b.WriteString("protected-mode no\n")
		} else {
			b.WriteString("protected-mode yes\n")
		}
		if password != "" {
			shown := password
			if maskPassword {
				shown = "••••••••"
			}
			b.WriteString(fmt.Sprintf("requirepass %s\n", shown))
		}
		b.WriteString(fmt.Sprintf("maxclients %d\n", cfg.MaxConnections))
		b.WriteString(fmt.Sprintf("databases %d\n", cfg.Databases))
		b.WriteString(fmt.Sprintf("timeout %d\n", cfg.TimeoutSec))
		b.WriteString(fmt.Sprintf("maxmemory %s\n", cfg.MaxMemory))
		b.WriteString(fmt.Sprintf("maxmemory-policy %s\n", cfg.MaxMemoryPolicy))
		b.WriteString(fmt.Sprintf("io-threads %d\n", cfg.IOThreads))
		if cfg.IOThreads > 1 && cfg.IOThreadsDoReads {
			b.WriteString("io-threads-do-reads yes\n")
		} else {
			b.WriteString("io-threads-do-reads no\n")
		}
		if cfg.AppendOnly {
			b.WriteString("appendonly yes\n")
		} else {
			b.WriteString("appendonly no\n")
		}
		b.WriteString(fmt.Sprintf("appendfsync %s\n", cfg.AppendFsync))
		if cfg.SaveRDB {
			if isNative {
				b.WriteString("save \"\"\n")
			}
			b.WriteString("save 900 1\nsave 300 10\nsave 60 10000\n")
		} else {
			b.WriteString("save \"\"\n")
		}
	}
	if strings.TrimSpace(cfg.CustomConf) != "" {
		b.WriteString("\n# Custom Directives\n")
		b.WriteString(strings.TrimSpace(cfg.CustomConf) + "\n")
	}
	return b.String()
}

func (m *Manager) confFilePath(serverID, engine string) string {
	dir := filepath.Join(m.st.DataDir, "dbconf", serverID)
	_ = os.MkdirAll(dir, 0o755)
	switch engine {
	case "postgresql":
		return filepath.Join(dir, "postgresql.conf")
	case "mysql", "mariadb":
		return filepath.Join(dir, "99-panel.cnf")
	default:
		return filepath.Join(dir, "redis.conf")
	}
}

func decodeDBConfig(engine, bindAddr, rawJSON string) DBConfig {
	cfg := DefaultDBConfig(engine, bindAddr)
	if strings.TrimSpace(rawJSON) != "" && strings.TrimSpace(rawJSON) != "{}" {
		_ = json.Unmarshal([]byte(rawJSON), &cfg)
	}
	if cfg.BindAddr == "" {
		cfg.BindAddr = bindAddr
	}
	_ = ValidateAndNormalizeDBConfig(engine, &cfg, true)
	return cfg
}

func (m *Manager) GetServerConfig(serverID string) (DBConfigResp, error) {
	var s Server
	var pwEnc, cfgJSON, storedConfPath string
	err := m.st.DB.QueryRow(
		`SELECT id, node_id, name, engine, deploy_mode, host, port, admin_user, admin_password_enc, COALESCE(image,''), COALESCE(service_name,''), COALESCE(conf_path,''), COALESCE(config_json,'{}'), status FROM db_servers WHERE id=?`,
		serverID,
	).Scan(&s.ID, &s.NodeID, &s.Name, &s.Engine, &s.DeployMode, &s.Host, &s.Port, &s.AdminUser, &pwEnc, &s.Image, &s.ServiceName, &storedConfPath, &cfgJSON, &s.Status)
	if err != nil {
		return DBConfigResp{}, err
	}
	pw, _ := m.st.Vault.Decrypt(pwEnc)
	hasPw := pw != ""
	cfg := decodeDBConfig(s.Engine, s.Host, cfgJSON)
	confPath := ""
	rendered := ""
	if s.DeployMode == "container" || s.DeployMode == "native" {
		confPath = storedConfPath
		if confPath == "" {
			confPath = m.confFilePath(s.ID, s.Engine)
		}
		rendered = RenderDBConfigForMode(s.Engine, s.DeployMode, s.Port, cfg, pw, true)
	}
	return DBConfigResp{
		Server:       s,
		Config:       cfg,
		ConfigPath:   confPath,
		RenderedConf: rendered,
		HasPassword:  hasPw,
	}, nil
}

func buildPostgresFlags(cfg DBConfig) []string {
	flags := []string{
		"-c", fmt.Sprintf("max_connections=%d", cfg.MaxConnections),
		"-c", fmt.Sprintf("shared_buffers=%s", cfg.SharedBuffers),
		"-c", fmt.Sprintf("work_mem=%s", cfg.WorkMem),
		"-c", fmt.Sprintf("effective_cache_size=%s", cfg.EffectiveCacheSize),
		"-c", fmt.Sprintf("max_worker_processes=%d", cfg.MaxWorkerProcesses),
		"-c", fmt.Sprintf("max_parallel_workers=%d", cfg.MaxParallelWorkers),
		"-c", fmt.Sprintf("max_parallel_workers_per_gather=%d", cfg.MaxParallelWorkersPerGather),
		"-c", fmt.Sprintf("log_min_duration_statement=%d", cfg.LogMinDurationStatementMs),
	}
	for _, rawLine := range strings.Split(strings.ReplaceAll(cfg.CustomConf, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		k := strings.TrimSpace(parts[0])
		v := strings.Trim(strings.TrimSpace(parts[1]), `"'`)
		if rePGKey.MatchString(k) && !strings.ContainsAny(v, "\r\n\x00") {
			flags = append(flags, "-c", k+"="+v)
		}
	}
	return flags
}

func applyLivePasswordInContainer(engine, cname, adminUser, oldPw, newPw string) error {
	escaped := strings.ReplaceAll(newPw, `'`, `''`)
	switch engine {
	case "postgresql":
		if adminUser == "" {
			adminUser = "postgres"
		}
		sqlStr := fmt.Sprintf(`ALTER USER "%s" WITH PASSWORD '%s';`, strings.ReplaceAll(adminUser, `"`, `""`), escaped)
		cmd := exec.Command("docker", "exec", "-i", "-e", "PGPASSWORD="+oldPw, cname, "psql", "-U", adminUser)
		cmd.Stdin = strings.NewReader(sqlStr + "\n")
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("alter postgres password: %s (%w)", strings.TrimSpace(string(out)), err)
		}
	case "mysql", "mariadb":
		if adminUser == "" {
			adminUser = "root"
		}
		cli := "mysql"
		if engine == "mariadb" {
			cli = "mariadb"
		}
		sqlStr := fmt.Sprintf("ALTER USER '%s'@'%%' IDENTIFIED BY '%s'; FLUSH PRIVILEGES;", strings.ReplaceAll(adminUser, `'`, `''`), escaped)
		cmd := exec.Command("docker", "exec", "-i", "-e", "MYSQL_PWD="+oldPw, cname, cli, "-u"+adminUser)
		cmd.Stdin = strings.NewReader(sqlStr + "\n")
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("alter %s password: %s (%w)", engine, strings.TrimSpace(string(out)), err)
		}
	case "redis":
		args := []string{"exec", cname, "redis-cli"}
		if oldPw != "" {
			args = append(args, "-a", oldPw, "--no-auth-warning")
		}
		args = append(args, "CONFIG", "SET", "requirepass", newPw)
		if out, err := exec.Command("docker", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("redis config set password: %s (%w)", strings.TrimSpace(string(out)), err)
		}
	}
	return nil
}

func (m *Manager) inspectExistingMounts(cname, skipDest string) []string {
	out, err := exec.Command("docker", "inspect", "--format", "{{json .Mounts}}", cname).Output()
	if err != nil {
		return nil
	}
	var mounts []struct {
		Type        string `json:"Type"`
		Name        string `json:"Name"`
		Source      string `json:"Source"`
		Destination string `json:"Destination"`
		RW          bool   `json:"RW"`
	}
	if json.Unmarshal(out, &mounts) != nil {
		return nil
	}
	var args []string
	for _, mt := range mounts {
		if mt.Destination == "" || mt.Destination == skipDest {
			continue
		}
		src := mt.Source
		if mt.Type == "volume" && mt.Name != "" {
			src = mt.Name
		}
		if src == "" {
			continue
		}
		spec := src + ":" + mt.Destination
		if !mt.RW {
			spec += ":ro"
		}
		args = append(args, "-v", spec)
	}
	return args
}

func (m *Manager) snapshotDBConf(path, content string) {
	_, _ = m.st.DB.Exec(
		`INSERT INTO config_snapshots(id, node_id, target_path, content, sha256, created_by, created_at) VALUES (?, 'local', ?, ?, ?, 'admin', ?)`,
		"snap_"+vault.RandomHex(6), path, content, vault.SHA256Hex(content), time.Now().Unix(),
	)
	_, _ = m.st.DB.Exec(
		`DELETE FROM config_snapshots WHERE node_id='local' AND target_path=? AND id NOT IN (SELECT id FROM config_snapshots WHERE node_id='local' AND target_path=? ORDER BY created_at DESC LIMIT 5)`,
		path, path,
	)
}

func (m *Manager) UpdateServerConfig(serverID string, req DBConfigUpdateReq) (DBConfigResp, error) {
	var s Server
	var pwEnc, cid, img, cfgJSON, confPath string
	err := m.st.DB.QueryRow(
		`SELECT id, node_id, name, engine, deploy_mode, container_id, host, port, admin_user, admin_password_enc, COALESCE(image,''), COALESCE(service_name,''), COALESCE(conf_path,''), COALESCE(config_json,'{}'), status FROM db_servers WHERE id=?`,
		serverID,
	).Scan(&s.ID, &s.NodeID, &s.Name, &s.Engine, &s.DeployMode, &cid, &s.Host, &s.Port, &s.AdminUser, &pwEnc, &img, &s.ServiceName, &confPath, &cfgJSON, &s.Status)
	if err != nil {
		return DBConfigResp{}, err
	}
	s.Image = img
	oldPw, _ := m.st.Vault.Decrypt(pwEnc)
	newPw := strings.TrimSpace(req.Config.NewPassword)
	effectivePw := oldPw
	if newPw != "" {
		effectivePw = newPw
	}

	if s.DeployMode == "external" {
		if strings.ContainsAny(newPw, "\r\n\x00") {
			return DBConfigResp{}, errors.New("password cannot contain newlines or NUL")
		}
		if h := strings.TrimSpace(req.Host); h != "" {
			s.Host = h
		}
		if req.Port > 0 && req.Port <= 65535 {
			s.Port = req.Port
		}
		if u := strings.TrimSpace(req.AdminUser); u != "" {
			s.AdminUser = u
		}
		if newPw != "" {
			pwEnc, _ = m.st.Vault.Encrypt(newPw)
		}
		_, err := m.st.DB.Exec(
			`UPDATE db_servers SET host=?, port=?, admin_user=?, admin_password_enc=?, updated_at=? WHERE id=?`,
			s.Host, s.Port, s.AdminUser, pwEnc, time.Now().Unix(), s.ID,
		)
		if err != nil {
			return DBConfigResp{}, err
		}
		return DBConfigResp{
			Server:      s,
			Config:      decodeDBConfig(s.Engine, s.Host, cfgJSON),
			HasPassword: effectivePw != "",
			Message:     "外部实例仅更新连接凭据与地址信息",
		}, nil
	}

	cfg := req.Config
	if err := ValidateAndNormalizeDBConfig(s.Engine, &cfg, oldPw != ""); err != nil {
		return DBConfigResp{}, err
	}

	if s.DeployMode == "native" {
		targetConf := confPath
		if targetConf == "" || isMockDBMode() {
			targetConf = m.confFilePath(s.ID, s.Engine)
		}
		if err := os.MkdirAll(filepath.Dir(targetConf), 0o755); err != nil {
			return DBConfigResp{}, err
		}
		prevConf, prevErr := os.ReadFile(targetConf)
		if prevErr == nil {
			m.snapshotDBConf(targetConf, string(prevConf))
		}

		unmasked := RenderDBConfigForMode(s.Engine, "native", s.Port, cfg, effectivePw, false)
		if err := os.WriteFile(targetConf, []byte(unmasked), 0o644); err != nil {
			return DBConfigResp{}, err
		}

		if !isMockDBMode() {
			applyNativeFilePermissions(s.Engine, targetConf)
			env := DetectHostOS()
			ver := strings.TrimPrefix(s.Name, s.Engine+"-")
			svcFallback, _, mainConfPath, hbaPath := resolveNativeTargets(env, s.Engine, ver)
			if s.ServiceName == "" {
				s.ServiceName = svcFallback
			}

			var prevHBA []byte
			var hadHBA bool
			rollbackFiles := func() {
				if prevErr == nil {
					_ = os.WriteFile(targetConf, prevConf, 0o644)
					applyNativeFilePermissions(s.Engine, targetConf)
				} else {
					_ = os.Remove(targetConf)
				}
				if hadHBA && hbaPath != "" {
					_ = os.WriteFile(hbaPath, prevHBA, 0o640)
				}
			}

			if s.Engine == "postgresql" {
				if mainConfPath != "" {
					if _, serr := os.Stat(mainConfPath); serr == nil {
						_ = ensureLinePresent(mainConfPath, "include_dir = 'conf.d'")
					}
				}
				if hbaPath != "" {
					if hb, herr := os.ReadFile(hbaPath); herr == nil {
						prevHBA = hb
						hadHBA = true
						m.snapshotDBConf(hbaPath, string(hb))
						updatedHBA := syncPostgresHBARemote(string(hb), cfg.RemoteAccess)
						_ = os.WriteFile(hbaPath, []byte(updatedHBA), 0o640)
					}
				}
			} else if s.Engine == "redis" {
				if mainConfPath != "" {
					if _, serr := os.Stat(mainConfPath); serr == nil {
						_ = ensureLinePresent(mainConfPath, "include "+targetConf)
					}
				}
			}

			if newPw != "" || s.Engine == "mysql" || s.Engine == "mariadb" {
				if err := applyNativeLivePasswordAndRemote(s.Engine, s.Host, s.Port, s.AdminUser, oldPw, newPw, cfg.RemoteAccess); err != nil {
					rollbackFiles()
					return DBConfigResp{}, err
				}
			}

			if err := restartSystemdWithLog(s.ServiceName); err != nil {
				rollbackFiles()
				_ = exec.Command("systemctl", "restart", s.ServiceName).Run()
				return DBConfigResp{}, err
			}
		}

		cfg.NewPassword = ""
		cfgBytes, _ := json.Marshal(cfg)
		if newPw != "" {
			pwEnc, _ = m.st.Vault.Encrypt(newPw)
		}
		s.Host = cfg.BindAddr
		s.Status = "online"
		_, err = m.st.DB.Exec(
			`UPDATE db_servers SET host=?, admin_password_enc=?, conf_path=?, config_json=?, status='online', updated_at=? WHERE id=?`,
			s.Host, pwEnc, targetConf, string(cfgBytes), time.Now().Unix(), s.ID,
		)
		if err != nil {
			return DBConfigResp{}, err
		}
		return DBConfigResp{
			Server:       s,
			Config:       cfg,
			ConfigPath:   targetConf,
			RenderedConf: RenderDBConfigForMode(s.Engine, "native", s.Port, cfg, effectivePw, true),
			HasPassword:  effectivePw != "",
			Recreated:    false,
			Message:      "原生配置已写入并重启 systemd 服务",
		}, nil
	}

	confPath = m.confFilePath(s.ID, s.Engine)
	if prevB, rerr := os.ReadFile(confPath); rerr == nil {
		m.snapshotDBConf(confPath, string(prevB))
	}
	unmasked := RenderDBConfigForMode(s.Engine, "container", s.Port, cfg, effectivePw, false)
	mode := os.FileMode(0o644)
	if s.Engine == "redis" {
		mode = 0o600
	}
	if err := os.WriteFile(confPath, []byte(unmasked), mode); err != nil {
		return DBConfigResp{}, err
	}

	recreated := false
	if !isMockDBMode() {
		cname := fmt.Sprintf("panel-%s-%d", s.Engine, s.Port)
		if newPw != "" {
			if perr := applyLivePasswordInContainer(s.Engine, cname, s.AdminUser, oldPw, newPw); perr != nil {
				return DBConfigResp{}, fmt.Errorf("apply container password: %w", perr)
			}
		}
		if img == "" {
			ver := strings.TrimPrefix(s.Name, s.Engine+"-")
			switch s.Engine {
			case "postgresql":
				if ver == "" || ver == s.Name {
					ver = "17"
				}
				img = "postgres:" + ver
			case "mysql":
				if ver == "" || ver == s.Name {
					ver = "8.4"
				}
				img = "mysql:" + ver
			case "mariadb":
				if ver == "" || ver == s.Name {
					ver = "11.4"
				}
				img = "mariadb:" + ver
			default:
				if ver == "" || ver == s.Name {
					ver = "7.4"
				}
				img = "redis:" + ver
			}
		}

		skipDest := "/etc/mysql/conf.d/99-panel.cnf"
		cPort := 3306
		if s.Engine == "postgresql" {
			skipDest = ""
			cPort = 5432
		} else if s.Engine == "redis" {
			skipDest = "/usr/local/etc/redis/redis.conf"
			cPort = 6379
		}
		volArgs := m.inspectExistingMounts(cname, skipDest)
		if len(volArgs) == 0 {
			switch s.Engine {
			case "postgresql":
				volArgs = []string{"-v", cname + "-data:/var/lib/postgresql/data"}
			case "mysql", "mariadb":
				volArgs = []string{"-v", cname + "-data:/var/lib/mysql"}
			case "redis":
				volArgs = []string{"-v", cname + "-data:/data"}
			}
		}

		args := []string{
			"run", "-d", "--name", cname, "--restart", "unless-stopped",
			"-p", fmt.Sprintf("%s:%d:%d", cfg.BindAddr, s.Port, cPort),
		}
		args = append(args, volArgs...)
		switch s.Engine {
		case "postgresql":
			if effectivePw != "" {
				args = append(args, "-e", "POSTGRES_PASSWORD="+effectivePw)
			}
			args = append(args, img)
			args = append(args, buildPostgresFlags(cfg)...)
		case "mysql":
			if effectivePw != "" {
				args = append(args, "-e", "MYSQL_ROOT_PASSWORD="+effectivePw)
			}
			args = append(args, "-v", confPath+":/etc/mysql/conf.d/99-panel.cnf:ro", img)
		case "mariadb":
			if effectivePw != "" {
				args = append(args, "-e", "MARIADB_ROOT_PASSWORD="+effectivePw)
			}
			args = append(args, "-v", confPath+":/etc/mysql/conf.d/99-panel.cnf:ro", img)
		case "redis":
			args = append(args, "-v", confPath+":/usr/local/etc/redis/redis.conf:ro", img, "redis-server", "/usr/local/etc/redis/redis.conf")
		}

		backupName := cname + "-old-" + vault.RandomHex(3)
		_ = exec.Command("docker", "stop", cname).Run()
		hasOld := exec.Command("docker", "rename", cname, backupName).Run() == nil
		out, rerr := exec.Command("docker", args...).CombinedOutput()
		if rerr != nil {
			if hasOld {
				_ = exec.Command("docker", "rename", backupName, cname).Run()
				_ = exec.Command("docker", "start", cname).Run()
			}
			return DBConfigResp{}, fmt.Errorf("recreate container %s: %s (%w)", cname, strings.TrimSpace(string(out)), rerr)
		}
		if hasOld {
			_ = exec.Command("docker", "rm", "-f", backupName).Run()
		}
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		cid = strings.TrimSpace(lines[len(lines)-1])
		if len(cid) > 12 {
			cid = cid[:12]
		}
		recreated = true
	}

	cfg.NewPassword = ""
	cfgBytes, _ := json.Marshal(cfg)
	if newPw != "" {
		pwEnc, _ = m.st.Vault.Encrypt(newPw)
	}
	s.Host = cfg.BindAddr
	s.Status = "online"
	_, err = m.st.DB.Exec(
		`UPDATE db_servers SET host=?, container_id=?, admin_password_enc=?, config_json=?, status='online', updated_at=? WHERE id=?`,
		s.Host, cid, pwEnc, string(cfgBytes), time.Now().Unix(), s.ID,
	)
	if err != nil {
		return DBConfigResp{}, err
	}
	return DBConfigResp{
		Server:       s,
		Config:       cfg,
		ConfigPath:   confPath,
		RenderedConf: RenderDBConfigForMode(s.Engine, "container", s.Port, cfg, effectivePw, true),
		HasPassword:  effectivePw != "",
		Recreated:    recreated,
	}, nil
}

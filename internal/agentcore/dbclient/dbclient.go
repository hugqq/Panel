package dbclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"panel/internal/agentcore/hostsys"
	"panel/internal/server/tasks"
	"panel/internal/store"
	"panel/internal/vault"
)

func isMockDBMode() bool {
	return runtime.GOOS != "linux" || hostsys.ForceMock
}

func shQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func shellPipeCmd(cmdStr string) *exec.Cmd {
	if _, err := exec.LookPath("bash"); err == nil {
		return exec.Command("bash", "-c", "set -o pipefail; "+cmdStr)
	}
	return exec.Command("sh", "-c", cmdStr)
}

type Server struct {
	ID          string `json:"id"`
	NodeID      string `json:"node_id"`
	Name        string `json:"name"`
	Engine      string `json:"engine"`
	DeployMode  string `json:"deploy_mode"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	AdminUser   string `json:"admin_user"`
	Image       string `json:"image,omitempty"`
	ServiceName string `json:"service_name,omitempty"`
	Status      string `json:"status"`
}

type InstallOptions struct {
	Engine     string
	Version    string
	DeployMode string // container | native | external
	BindAddr   string
	Port       int
	External   bool
	Host       string
	AdminUser  string
	Password   string
	PurgeData  bool
}

type Manager struct {
	st *store.Store
}

func NewManager(st *store.Store) *Manager {
	return &Manager{st: st}
}

func (m *Manager) ListServers(engine string) ([]Server, error) {
	q := `SELECT id, node_id, name, engine, deploy_mode, container_id, host, port, admin_user, COALESCE(image,''), COALESCE(service_name,''), status FROM db_servers`
	var args []any
	engine = strings.ToLower(strings.TrimSpace(engine))
	if engine == "postgres" {
		engine = "postgresql"
	}
	if engine != "" {
		q += ` WHERE engine = ?`
		args = append(args, engine)
	}
	q += ` ORDER BY created_at DESC`
	rows, err := m.st.DB.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Server
	for rows.Next() {
		var s Server
		var cid string
		if rows.Scan(&s.ID, &s.NodeID, &s.Name, &s.Engine, &s.DeployMode, &cid, &s.Host, &s.Port, &s.AdminUser, &s.Image, &s.ServiceName, &s.Status) == nil {
			if !isMockDBMode() {
				switch s.DeployMode {
				case "container":
					cname := cid
					if cname == "" {
						cname = fmt.Sprintf("panel-%s-%d", s.Engine, s.Port)
					}
					if b, err := exec.Command("docker", "inspect", "-f", "{{.State.Running}}", cname).Output(); err == nil {
						if strings.TrimSpace(string(b)) == "true" {
							s.Status = "online"
						} else {
							s.Status = "stopped"
						}
					}
				case "native":
					if s.ServiceName != "" {
						if exec.Command("systemctl", "is-active", "--quiet", s.ServiceName).Run() == nil {
							s.Status = "online"
						} else {
							s.Status = "stopped"
						}
					}
				case "external":
					if c, derr := net.DialTimeout("tcp", net.JoinHostPort(connectHost(s.Host), strconv.Itoa(s.Port)), 400*time.Millisecond); derr == nil {
						_ = c.Close()
						s.Status = "online"
					} else {
						s.Status = "offline"
					}
				}
			}
			out = append(out, s)
		}
	}
	return out, nil
}

func (m *Manager) InstallOrRegister(engine, version, bindAddr string, port int, external bool, host, adminUser, password string) (Server, error) {
	var b strings.Builder
	return m.InstallOrRegisterStream(engine, version, bindAddr, port, external, host, adminUser, password, func(s string) {
		b.WriteString(s)
	})
}

func (m *Manager) InstallOrRegisterStream(engine, version, bindAddr string, port int, external bool, host, adminUser, password string, logf func(string)) (Server, error) {
	dm := "container"
	if external {
		dm = "external"
	}
	return m.Install(InstallOptions{
		Engine:     engine,
		Version:    version,
		DeployMode: dm,
		BindAddr:   bindAddr,
		Port:       port,
		External:   external,
		Host:       host,
		AdminUser:  adminUser,
		Password:   password,
	}, logf)
}

func (m *Manager) Install(opts InstallOptions, logf func(string)) (Server, error) {
	return m.InstallContext(context.Background(), opts, logf)
}

func (m *Manager) InstallContext(ctx context.Context, opts InstallOptions, logf func(string)) (Server, error) {
	if logf == nil {
		logf = func(string) {}
	}
	engine := strings.ToLower(strings.TrimSpace(opts.Engine))
	if engine == "postgres" {
		engine = "postgresql"
	}
	deployMode := strings.ToLower(strings.TrimSpace(opts.DeployMode))
	if opts.External {
		deployMode = "external"
	}
	if deployMode == "" {
		deployMode = "container"
	}
	if deployMode != "container" && deployMode != "native" && deployMode != "external" {
		return Server{}, fmt.Errorf("unsupported deploy_mode: %s", deployMode)
	}

	version := strings.TrimSpace(opts.Version)
	if version == "" {
		switch engine {
		case "postgresql":
			version = "17"
		case "mysql":
			version = "8.4"
		case "mariadb":
			version = "11.4"
		case "redis":
			if deployMode == "native" {
				version = "latest"
			} else {
				version = "7.4"
			}
		}
	}

	port := opts.Port
	if port <= 0 {
		switch engine {
		case "postgresql":
			port = 5432
		case "mysql", "mariadb":
			port = 3306
		default:
			port = 6379
		}
	}
	if port < 1 || port > 65535 {
		return Server{}, fmt.Errorf("invalid port: %d", port)
	}

	password := opts.Password
	if strings.ContainsAny(password, "\r\n\x00") {
		return Server{}, errors.New("password cannot contain newlines or NUL")
	}
	if password == "" {
		password = vault.RandomHex(8)
	}

	adminUser := strings.TrimSpace(opts.AdminUser)
	if deployMode == "native" || adminUser == "" {
		switch engine {
		case "postgresql":
			adminUser = "postgres"
		case "mysql", "mariadb":
			adminUser = "root"
		case "redis":
			if deployMode == "native" {
				adminUser = ""
			}
		}
	}
	if adminUser != "" && !reAdminUser.MatchString(adminUser) {
		return Server{}, fmt.Errorf("invalid admin_user %q", adminUser)
	}

	bindAddr := strings.TrimSpace(opts.BindAddr)
	if bindAddr == "" {
		bindAddr = "127.0.0.1"
	}
	if deployMode != "external" && net.ParseIP(bindAddr) == nil {
		return Server{}, fmt.Errorf("invalid bind_addr: %q", bindAddr)
	}

	host := strings.TrimSpace(opts.Host)
	if deployMode != "external" {
		host = bindAddr
	} else if host == "" {
		host = bindAddr
	}

	img := ""
	dataVolPath := ""
	switch engine {
	case "postgresql":
		img = "postgres:" + version
		dataVolPath = "/var/lib/postgresql/data"
	case "mysql":
		img = "mysql:" + version
		dataVolPath = "/var/lib/mysql"
	case "mariadb":
		img = "mariadb:" + version
		dataVolPath = "/var/lib/mysql"
	case "redis":
		img = "redis:" + version
		dataVolPath = "/data"
	default:
		return Server{}, fmt.Errorf("unsupported database engine: %s", engine)
	}

	id := "dbs_" + vault.RandomHex(6)
	containerID := ""
	serviceName := ""
	confPath := ""
	initCfg := DefaultDBConfig(engine, bindAddr)

	switch deployMode {
	case "external":
		img = ""
	case "native":
		img = ""
		if err := validateNativeVersion(engine, version); err != nil {
			return Server{}, err
		}
		var dupCnt int
		_ = m.st.DB.QueryRow(`SELECT COUNT(1) FROM db_servers WHERE node_id='local' AND deploy_mode='native' AND engine=?`, engine).Scan(&dupCnt)
		if dupCnt > 0 {
			return Server{}, fmt.Errorf("宿主机已存在原生安装的 %s 实例，暂不支持同机多原生实例", strings.ToUpper(engine))
		}
		if engine == "mysql" || engine == "mariadb" {
			other := "mariadb"
			if engine == "mariadb" {
				other = "mysql"
			}
			var otherCnt int
			_ = m.st.DB.QueryRow(`SELECT COUNT(1) FROM db_servers WHERE node_id='local' AND deploy_mode='native' AND engine=?`, other).Scan(&otherCnt)
			if otherCnt > 0 {
				return Server{}, fmt.Errorf("宿主机已原生安装 %s，与 %s 存在系统包/端口冲突，请改用容器部署", strings.ToUpper(other), strings.ToUpper(engine))
			}
		}

		if isMockDBMode() {
			env := DetectHostOS()
			serviceName, _, _, _ = resolveNativeTargets(env, engine, version)
			confPath = m.confFilePath(id, engine)
			rendered := RenderDBConfigForMode(engine, "native", port, initCfg, password, false)
			if err := os.WriteFile(confPath, []byte(rendered), 0o644); err != nil {
				return Server{}, err
			}
			logf(fmt.Sprintf("[mock] native %s %s installed (%s, %s:%d)\n", engine, version, serviceName, host, port))
		} else {
			env := DetectHostOS()
			if !env.NativeReady {
				return Server{}, errors.New(env.Reason)
			}
			script, err := buildNativeInstallScript(env, engine, version)
			if err != nil {
				return Server{}, err
			}
			logf(fmt.Sprintf("[db] installing native %s %s from official %s repo...\n", engine, version, env.Family))
			if err := tasks.RunShellStreamContext(ctx, script, logf); err != nil {
				return Server{}, fmt.Errorf("native install %s failed: %w", engine, err)
			}
			var mainConfPath, hbaPath string
			serviceName, confPath, mainConfPath, hbaPath = resolveNativeTargets(env, engine, version)
			if err := os.MkdirAll(filepath.Dir(confPath), 0o755); err != nil {
				return Server{}, err
			}
			if engine == "postgresql" {
				if mainConfPath != "" {
					if _, serr := os.Stat(mainConfPath); serr == nil {
						if err := ensureLinePresent(mainConfPath, "include_dir = 'conf.d'"); err != nil {
							return Server{}, err
						}
					}
				}
				if hbaPath != "" {
					if hb, herr := os.ReadFile(hbaPath); herr == nil {
						_ = os.WriteFile(hbaPath, []byte(syncPostgresHBARemote(string(hb), initCfg.RemoteAccess)), 0o640)
					}
				}
			} else if engine == "redis" && mainConfPath != "" {
				if _, serr := os.Stat(mainConfPath); serr == nil {
					if err := ensureLinePresent(mainConfPath, "include "+confPath); err != nil {
						return Server{}, err
					}
				}
			}
			rendered := RenderDBConfigForMode(engine, "native", port, initCfg, password, false)
			if err := os.WriteFile(confPath, []byte(rendered), 0o644); err != nil {
				return Server{}, err
			}
			applyNativeFilePermissions(engine, confPath)
			logf(fmt.Sprintf("[db] enabling systemd service %s...\n", serviceName))
			if out, err := exec.Command("systemctl", "enable", serviceName).CombinedOutput(); err != nil {
				return Server{}, fmt.Errorf("systemctl enable %s failed: %s (%w)", serviceName, strings.TrimSpace(string(out)), err)
			}
			logf(fmt.Sprintf("[db] starting %s with %s...\n", serviceName, confPath))
			if err := restartSystemdWithLog(serviceName); err != nil {
				return Server{}, err
			}
			waitNativeServiceReady(engine, adminUser, port)
			if err := initNativeAdminPassword(engine, adminUser, password, port, initCfg.RemoteAccess); err != nil {
				return Server{}, err
			}
		}

	case "container":
		if !reContainerVersion.MatchString(version) {
			return Server{}, fmt.Errorf("invalid container version %q", version)
		}
		if !isMockDBMode() {
			envArg := ""
			cPort := port
			var extraCmd []string
			switch engine {
			case "postgresql":
				envArg = "POSTGRES_PASSWORD=" + password
				cPort = 5432
			case "mysql":
				envArg = "MYSQL_ROOT_PASSWORD=" + password
				cPort = 3306
			case "mariadb":
				envArg = "MARIADB_ROOT_PASSWORD=" + password
				cPort = 3306
			case "redis":
				cPort = 6379
				if password != "" {
					extraCmd = []string{"redis-server", "--requirepass", password}
				}
			}
			cname := fmt.Sprintf("panel-%s-%d", engine, port)
			volName := cname + "-data"
			logf(fmt.Sprintf("[db] pulling image %s...\n", img))
			if err := tasks.RunCmdStreamContext(ctx, "docker", []string{"pull", img}, logf); err != nil {
				return Server{}, fmt.Errorf("docker pull %s failed: %w", img, err)
			}
			_ = exec.Command("docker", "rm", "-f", cname).Run()
			if opts.PurgeData {
				logf(fmt.Sprintf("[db] purging existing data volume %s...\n", volName))
				_ = exec.Command("docker", "volume", "rm", "-f", volName).Run()
			}
			args := []string{
				"run", "-d", "--name", cname, "--restart", "unless-stopped",
				"-p", fmt.Sprintf("%s:%d:%d", bindAddr, port, cPort),
				"-v", fmt.Sprintf("%s:%s", volName, dataVolPath),
			}
			if envArg != "" {
				args = append(args, "-e", envArg)
			}
			args = append(args, img)
			args = append(args, extraCmd...)
			logf(fmt.Sprintf("[db] starting container %s...\n", cname))
			if out, err := exec.Command("docker", args...).CombinedOutput(); err == nil {
				lines := strings.Split(strings.TrimSpace(string(out)), "\n")
				cid := strings.TrimSpace(lines[len(lines)-1])
				if len(cid) > 12 {
					cid = cid[:12]
				}
				containerID = cid
				logf(fmt.Sprintf("[db] container %s started (%s)\n", cname, cid))
			} else {
				return Server{}, fmt.Errorf("docker run %s failed: %s (%w)", img, strings.TrimSpace(string(out)), err)
			}
		} else if opts.PurgeData {
			logf(fmt.Sprintf("[mock] purging existing data volume panel-%s-%d-data...\n", engine, port))
		}
	}

	pwEnc, _ := m.st.Vault.Encrypt(password)
	now := time.Now().Unix()
	name := fmt.Sprintf("%s-%s", engine, version)
	cfgBytes, _ := json.Marshal(initCfg)
	if deployMode != "native" {
		_, _ = m.st.DB.Exec(`DELETE FROM db_servers WHERE node_id='local' AND host=? AND port=? AND deploy_mode!='native'`, host, port)
	}
	_, err := m.st.DB.Exec(`INSERT INTO db_servers(id, node_id, name, engine, deploy_mode, container_id, host, port, admin_user, admin_password_enc, image, service_name, conf_path, config_json, status, created_at, updated_at)
		VALUES (?, 'local', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'online', ?, ?)`,
		id, name, engine, deployMode, containerID, host, port, adminUser, pwEnc, img, serviceName, confPath, string(cfgBytes), now, now)
	return Server{
		ID: id, NodeID: "local", Name: name, Engine: engine, DeployMode: deployMode,
		Host: host, Port: port, AdminUser: adminUser, Image: img, ServiceName: serviceName, Status: "online",
	}, err
}

func (m *Manager) DeleteServer(id string, removeVolume ...bool) error {
	var eng, dm, cid, svcName, confPath string
	var port int
	if err := m.st.DB.QueryRow(`SELECT engine, port, deploy_mode, container_id, COALESCE(service_name,''), COALESCE(conf_path,'') FROM db_servers WHERE id=?`, id).
		Scan(&eng, &port, &dm, &cid, &svcName, &confPath); err == nil {
		if dm == "container" && !isMockDBMode() {
			if cid != "" {
				_ = exec.Command("docker", "rm", "-f", cid).Run()
			}
			cname := fmt.Sprintf("panel-%s-%d", eng, port)
			_ = exec.Command("docker", "rm", "-f", cname).Run()
			if len(removeVolume) > 0 && removeVolume[0] {
				_ = exec.Command("docker", "volume", "rm", "-f", cname+"-data").Run()
			}
		} else if dm == "native" && !isMockDBMode() {
			if svcName != "" {
				_ = exec.Command("systemctl", "disable", "--now", svcName).Run()
			}
			removeNativeManagedConfig(eng, confPath)
		}
	}
	_ = os.RemoveAll(filepath.Join(m.st.DataDir, "dbconf", id))
	_, err := m.st.DB.Exec(`DELETE FROM db_servers WHERE id=?`, id)
	return err
}

func (m *Manager) RevealPassword(id string) (string, error) {
	var enc string
	if err := m.st.DB.QueryRow(`SELECT admin_password_enc FROM db_servers WHERE id=?`, id).Scan(&enc); err != nil {
		return "", err
	}
	return m.st.Vault.Decrypt(enc)
}

func (m *Manager) RevealDatabasePassword(serverID, dbName string) (string, error) {
	dbName = strings.TrimSpace(dbName)
	if err := validateDBIdent(dbName); err != nil {
		return "", err
	}
	var enc string
	if err := m.st.DB.QueryRow(`SELECT COALESCE(password_enc,'') FROM db_databases WHERE server_id=? AND db_name=?`, serverID, dbName).Scan(&enc); err != nil {
		return "", err
	}
	if enc == "" {
		return "", errors.New("password not stored for this database")
	}
	return m.st.Vault.Decrypt(enc)
}

type DBDatabaseItem struct {
	ID        string `json:"id"`
	DBName    string `json:"db_name"`
	Username  string `json:"username"`
	Charset   string `json:"charset"`
	Password  string `json:"password,omitempty"`
	CreatedAt int64  `json:"created_at"`
}

func (m *Manager) ListDatabases(serverID string) ([]DBDatabaseItem, error) {
	rows, err := m.st.DB.Query(`SELECT id, db_name, username, charset, created_at FROM db_databases WHERE server_id=? ORDER BY created_at DESC`, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]DBDatabaseItem, 0)
	for rows.Next() {
		var d DBDatabaseItem
		if rows.Scan(&d.ID, &d.DBName, &d.Username, &d.Charset, &d.CreatedAt) == nil {
			out = append(out, d)
		}
	}
	return out, nil
}

func validateDBIdent(name string) error {
	if name == "" || len(name) > 64 {
		return errors.New("identifier must be 1..64 chars")
	}
	for _, r := range name {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-') {
			return fmt.Errorf("invalid identifier %q (allowed: a-zA-Z0-9_-)", name)
		}
	}
	return nil
}

func buildPostgresCreateDBSQL(dbName, dbUser, dbPass string) string {
	tag := "$p" + vault.RandomHex(4) + "$"
	for strings.Contains(dbPass, tag) || strings.Contains(dbUser, tag) {
		tag = "$p" + vault.RandomHex(4) + "$"
	}
	uIdent := strings.ReplaceAll(dbUser, `"`, `""`)
	dbIdent := strings.ReplaceAll(dbName, `"`, `""`)
	uLit := sqlEscapeSingle(dbUser)
	pwLit := sqlEscapeSingle(dbPass)
	return fmt.Sprintf("DO %s\nBEGIN\n  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '%s') THEN\n    EXECUTE format('CREATE USER %%I WITH PASSWORD %%L', '%s', '%s');\n  END IF;\nEND\n%s;\nCREATE DATABASE \"%s\" OWNER \"%s\";\n",
		tag, uLit, uLit, pwLit, tag, dbIdent, uIdent)
}

func (m *Manager) CreateDatabase(serverID, dbName, dbUser, dbPass string) (DBDatabaseItem, error) {
	var eng, dm, host, admUser, admPwEnc, cid string
	var port int
	if err := m.st.DB.QueryRow(`SELECT engine, deploy_mode, host, port, admin_user, admin_password_enc, container_id FROM db_servers WHERE id=?`, serverID).
		Scan(&eng, &dm, &host, &port, &admUser, &admPwEnc, &cid); err != nil {
		return DBDatabaseItem{}, err
	}
	dbName = strings.TrimSpace(dbName)
	dbUser = strings.TrimSpace(dbUser)
	if err := validateDBIdent(dbName); err != nil {
		return DBDatabaseItem{}, err
	}
	if dbUser == "" {
		dbUser = dbName
	}
	if err := validateDBIdent(dbUser); err != nil {
		return DBDatabaseItem{}, err
	}
	if dbPass == "" {
		dbPass = vault.RandomHex(8)
	}
	admPw, _ := m.st.Vault.Decrypt(admPwEnc)
	cname := cid
	if cname == "" {
		cname = fmt.Sprintf("panel-%s-%d", eng, port)
	}
	if !isMockDBMode() {
		if dm == "native" || dm == "external" {
			ch := connectHost(host)
			pStr := strconv.Itoa(port)
			switch eng {
			case "postgresql":
				sqlCmd := buildPostgresCreateDBSQL(dbName, dbUser, dbPass)
				cmd := exec.Command("psql", "-h", ch, "-p", pStr, "-U", admUser, "-v", "ON_ERROR_STOP=1")
				cmd.Env = append(os.Environ(), "PGPASSWORD="+admPw)
				cmd.Stdin = strings.NewReader(sqlCmd)
				if out, err := cmd.CombinedOutput(); err != nil {
					return DBDatabaseItem{}, fmt.Errorf("psql create db: %s (%w)", string(out), err)
				}
			case "mysql", "mariadb":
				cli := "mysql"
				if eng == "mariadb" {
					cli = "mariadb"
				}
				dbEsc := strings.ReplaceAll(dbName, "`", "``")
				uEsc := sqlEscapeSingle(dbUser)
				sqlCmd := fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s`; CREATE USER IF NOT EXISTS '%s'@'%%' IDENTIFIED BY '%s'; GRANT ALL PRIVILEGES ON `%s`.* TO '%s'@'%%'; FLUSH PRIVILEGES;",
					dbEsc, uEsc, sqlEscapeSingle(dbPass), dbEsc, uEsc)
				cmd := exec.Command(cli, "-h", ch, "-P", pStr, "-u"+admUser)
				if admPw != "" {
					cmd.Env = append(os.Environ(), "MYSQL_PWD="+admPw)
				}
				cmd.Stdin = strings.NewReader(sqlCmd + "\n")
				if out, err := cmd.CombinedOutput(); err != nil {
					return DBDatabaseItem{}, fmt.Errorf("%s create db: %s (%w)", cli, string(out), err)
				}
			}
		} else {
			switch eng {
			case "postgresql":
				sqlCmd := buildPostgresCreateDBSQL(dbName, dbUser, dbPass)
				cmd := exec.Command("docker", "exec", "-i", "-e", "PGPASSWORD", cname, "psql", "-U", admUser, "-v", "ON_ERROR_STOP=1")
				cmd.Env = append(os.Environ(), "PGPASSWORD="+admPw)
				cmd.Stdin = strings.NewReader(sqlCmd)
				if out, err := cmd.CombinedOutput(); err != nil {
					return DBDatabaseItem{}, fmt.Errorf("psql create db: %s (%w)", string(out), err)
				}
			case "mysql", "mariadb":
				cli := "mysql"
				if eng == "mariadb" {
					cli = "mariadb"
				}
				dbEsc := strings.ReplaceAll(dbName, "`", "``")
				uEsc := sqlEscapeSingle(dbUser)
				sqlCmd := fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s`; CREATE USER IF NOT EXISTS '%s'@'%%' IDENTIFIED BY '%s'; GRANT ALL PRIVILEGES ON `%s`.* TO '%s'@'%%'; FLUSH PRIVILEGES;",
					dbEsc, uEsc, sqlEscapeSingle(dbPass), dbEsc, uEsc)
				args := []string{"exec"}
				if admPw != "" {
					args = append(args, "-e", "MYSQL_PWD="+admPw)
				}
				args = append(args, cname, cli, "-u"+admUser, "-e", sqlCmd)
				out, err := exec.Command("docker", args...).CombinedOutput()
				if err != nil {
					return DBDatabaseItem{}, fmt.Errorf("%s create db: %s (%w)", cli, string(out), err)
				}
			}
		}
	}
	id := "dbd_" + vault.RandomHex(6)
	now := time.Now().Unix()
	charset := "utf8mb4"
	if eng == "postgresql" {
		charset = "UTF8"
	}
	pwEnc, _ := m.st.Vault.Encrypt(dbPass)
	_, err := m.st.DB.Exec(`INSERT INTO db_databases(id, server_id, db_name, username, password_enc, charset, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		id, serverID, dbName, dbUser, pwEnc, charset, now)
	return DBDatabaseItem{ID: id, DBName: dbName, Username: dbUser, Charset: charset, Password: dbPass, CreatedAt: now}, err
}

func (m *Manager) DeleteDatabase(serverID, dbName string) error {
	dbName = strings.TrimSpace(dbName)
	if err := validateDBIdent(dbName); err != nil {
		return err
	}
	var eng, dm, host, admUser, admPwEnc, cid string
	var port int
	if err := m.st.DB.QueryRow(`SELECT engine, deploy_mode, host, port, admin_user, admin_password_enc, container_id FROM db_servers WHERE id=?`, serverID).
		Scan(&eng, &dm, &host, &port, &admUser, &admPwEnc, &cid); err != nil {
		return err
	}
	admPw, _ := m.st.Vault.Decrypt(admPwEnc)
	cname := cid
	if cname == "" {
		cname = fmt.Sprintf("panel-%s-%d", eng, port)
	}
	if !isMockDBMode() {
		if dm == "native" || dm == "external" {
			ch := connectHost(host)
			pStr := strconv.Itoa(port)
			switch eng {
			case "postgresql":
				sqlCmd := fmt.Sprintf(`DROP DATABASE IF EXISTS "%s";`, strings.ReplaceAll(dbName, `"`, `""`))
				cmd := exec.Command("psql", "-h", ch, "-p", pStr, "-U", admUser, "-v", "ON_ERROR_STOP=1", "-c", sqlCmd)
				cmd.Env = append(os.Environ(), "PGPASSWORD="+admPw)
				if out, err := cmd.CombinedOutput(); err != nil {
					return fmt.Errorf("psql drop db: %s (%w)", string(out), err)
				}
			case "mysql", "mariadb":
				cli := "mysql"
				if eng == "mariadb" {
					cli = "mariadb"
				}
				sqlCmd := fmt.Sprintf("DROP DATABASE IF EXISTS `%s`;", strings.ReplaceAll(dbName, "`", "``"))
				cmd := exec.Command(cli, "-h", ch, "-P", pStr, "-u"+admUser, "-e", sqlCmd)
				if admPw != "" {
					cmd.Env = append(os.Environ(), "MYSQL_PWD="+admPw)
				}
				if out, err := cmd.CombinedOutput(); err != nil {
					return fmt.Errorf("%s drop db: %s (%w)", cli, string(out), err)
				}
			}
		} else {
			switch eng {
			case "postgresql":
				sqlCmd := fmt.Sprintf(`DROP DATABASE IF EXISTS "%s";`, strings.ReplaceAll(dbName, `"`, `""`))
				if out, err := exec.Command("docker", "exec", "-e", "PGPASSWORD="+admPw, cname, "psql", "-U", admUser, "-v", "ON_ERROR_STOP=1", "-c", sqlCmd).CombinedOutput(); err != nil {
					return fmt.Errorf("psql drop db: %s (%w)", string(out), err)
				}
			case "mysql", "mariadb":
				cli := "mysql"
				if eng == "mariadb" {
					cli = "mariadb"
				}
				sqlCmd := fmt.Sprintf("DROP DATABASE IF EXISTS `%s`;", strings.ReplaceAll(dbName, "`", "``"))
				args := []string{"exec"}
				if admPw != "" {
					args = append(args, "-e", "MYSQL_PWD="+admPw)
				}
				args = append(args, cname, cli, "-u"+admUser, "-e", sqlCmd)
				if out, err := exec.Command("docker", args...).CombinedOutput(); err != nil {
					return fmt.Errorf("%s drop db: %s (%w)", cli, string(out), err)
				}
			}
		}
	}
	_, err := m.st.DB.Exec(`DELETE FROM db_databases WHERE server_id=? AND db_name=?`, serverID, dbName)
	return err
}

func (m *Manager) RedisInspect(serverID, pattern string) (map[string]any, error) {
	if pattern == "" {
		pattern = "*"
	}
	var port int
	var dm, host, pwEnc, cid string
	if err := m.st.DB.QueryRow(`SELECT deploy_mode, host, port, admin_password_enc, container_id FROM db_servers WHERE id=?`, serverID).
		Scan(&dm, &host, &port, &pwEnc, &cid); err != nil {
		return nil, err
	}
	if isMockDBMode() {
		return map[string]any{"dbsize": "12", "keys": []string{"session:demo", "cache:cfg"}, "memory": "1.2 MiB"}, nil
	}
	pw, _ := m.st.Vault.Decrypt(pwEnc)
	var dbSizeOut, keysOut, memOut []byte
	if dm == "native" || dm == "external" {
		baseArgs := []string{"-h", connectHost(host), "-p", strconv.Itoa(port), "--no-auth-warning"}
		runRedis := func(extra ...string) []byte {
			cmd := exec.Command("redis-cli", append(baseArgs, extra...)...)
			if pw != "" {
				cmd.Env = append(os.Environ(), "REDISCLI_AUTH="+pw)
			}
			out, _ := cmd.Output()
			return out
		}
		dbSizeOut = runRedis("DBSIZE")
		keysOut = runRedis("--scan", "--pattern", pattern, "--count", "100")
		memOut = runRedis("INFO", "memory")
	} else {
		cname := cid
		if cname == "" {
			cname = fmt.Sprintf("panel-redis-%d", port)
		}
		runDockerRedis := func(extra ...string) []byte {
			args := []string{"exec"}
			if pw != "" {
				args = append(args, "-e", "REDISCLI_AUTH="+pw)
			}
			args = append(args, cname, "redis-cli", "--no-auth-warning")
			args = append(args, extra...)
			out, _ := exec.Command("docker", args...).Output()
			return out
		}
		dbSizeOut = runDockerRedis("DBSIZE")
		keysOut = runDockerRedis("--scan", "--pattern", pattern, "--count", "100")
		memOut = runDockerRedis("INFO", "memory")
	}
	var keys []string
	for _, ln := range strings.Split(strings.TrimSpace(string(keysOut)), "\n") {
		ln = strings.TrimSpace(ln)
		if ln != "" {
			keys = append(keys, ln)
		}
		if len(keys) >= 100 {
			break
		}
	}
	usedMem := "-"
	for _, ln := range strings.Split(string(memOut), "\n") {
		if strings.HasPrefix(ln, "used_memory_human:") {
			usedMem = strings.TrimSpace(strings.TrimPrefix(ln, "used_memory_human:"))
			break
		}
	}
	return map[string]any{
		"dbsize": strings.TrimSpace(string(dbSizeOut)),
		"keys":   keys,
		"memory": usedMem,
	}, nil
}

func (m *Manager) DumpServer(serverID, outPath string) error {
	var eng, dm, host, admUser, pwEnc, cid string
	var port int
	if err := m.st.DB.QueryRow(`SELECT engine, deploy_mode, host, port, admin_user, admin_password_enc, container_id FROM db_servers WHERE id=?`, serverID).
		Scan(&eng, &dm, &host, &port, &admUser, &pwEnc, &cid); err != nil {
		return err
	}
	if isMockDBMode() {
		return nil
	}
	pw, _ := m.st.Vault.Decrypt(pwEnc)
	var cmdStr string
	var cmdEnv []string
	if dm == "native" || dm == "external" {
		ch := connectHost(host)
		switch eng {
		case "postgresql":
			cmdEnv = append(cmdEnv, "PGPASSWORD="+pw)
			cmdStr = fmt.Sprintf("pg_dumpall -h %s -p %d -U %s | gzip > %s", shQuote(ch), port, shQuote(admUser), shQuote(outPath))
		case "mysql":
			cmdEnv = append(cmdEnv, "MYSQL_PWD="+pw)
			cmdStr = fmt.Sprintf("mysqldump --single-transaction --quick -h %s -P %d -u%s --all-databases | gzip > %s", shQuote(ch), port, shQuote(admUser), shQuote(outPath))
		case "mariadb":
			cmdEnv = append(cmdEnv, "MYSQL_PWD="+pw)
			cmdStr = fmt.Sprintf("mariadb-dump --single-transaction --quick -h %s -P %d -u%s --all-databases | gzip > %s", shQuote(ch), port, shQuote(admUser), shQuote(outPath))
		case "redis":
			if pw != "" {
				cmdEnv = append(cmdEnv, "REDISCLI_AUTH="+pw)
			}
			tmpRDB := fmt.Sprintf("/tmp/panel-redis-dump-%s.rdb", vault.RandomHex(6))
			cmdStr = fmt.Sprintf("redis-cli -h %s -p %d --no-auth-warning --rdb %s >/dev/null && gzip -c %s > %s; rc=$?; rm -f %s; exit $rc", shQuote(ch), port, shQuote(tmpRDB), shQuote(tmpRDB), shQuote(outPath), shQuote(tmpRDB))
		default:
			return fmt.Errorf("unsupported dump engine: %s", eng)
		}
	} else {
		cname := cid
		if cname == "" {
			cname = fmt.Sprintf("panel-%s-%d", eng, port)
		}
		switch eng {
		case "postgresql":
			cmdEnv = append(cmdEnv, "PGPASSWORD="+pw)
			cmdStr = fmt.Sprintf("docker exec -e PGPASSWORD %s pg_dumpall -U %s | gzip > %s", shQuote(cname), shQuote(admUser), shQuote(outPath))
		case "mysql":
			cmdEnv = append(cmdEnv, "MYSQL_PWD="+pw)
			cmdStr = fmt.Sprintf("docker exec -e MYSQL_PWD %s mysqldump --single-transaction --quick -u%s --all-databases | gzip > %s", shQuote(cname), shQuote(admUser), shQuote(outPath))
		case "mariadb":
			cmdEnv = append(cmdEnv, "MYSQL_PWD="+pw)
			cmdStr = fmt.Sprintf("docker exec -e MYSQL_PWD %s mariadb-dump --single-transaction --quick -u%s --all-databases | gzip > %s", shQuote(cname), shQuote(admUser), shQuote(outPath))
		case "redis":
			if pw != "" {
				cmdEnv = append(cmdEnv, "REDISCLI_AUTH="+pw)
			}
			tmpInside := "/tmp/panel-dump-" + vault.RandomHex(6) + ".rdb"
			cmdStr = fmt.Sprintf("docker exec -e REDISCLI_AUTH %s redis-cli --no-auth-warning --rdb %s >/dev/null && docker exec %s cat %s | gzip > %s; rc=$?; docker exec %s rm -f %s >/dev/null 2>&1 || true; exit $rc",
				shQuote(cname), shQuote(tmpInside), shQuote(cname), shQuote(tmpInside), shQuote(outPath), shQuote(cname), shQuote(tmpInside))
		default:
			return fmt.Errorf("unsupported dump engine: %s", eng)
		}
	}
	cmd := shellPipeCmd(cmdStr)
	if len(cmdEnv) > 0 {
		cmd.Env = append(os.Environ(), cmdEnv...)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("dump %s failed: %s (%w)", eng, string(out), err)
	}
	return nil
}

func (m *Manager) RestoreServer(serverID, archivePath string) error {
	if _, err := os.Stat(archivePath); err != nil {
		return err
	}
	var eng, dm, host, admUser, pwEnc, svcName, cid string
	var port int
	if err := m.st.DB.QueryRow(`SELECT engine, deploy_mode, host, port, admin_user, admin_password_enc, COALESCE(service_name,''), container_id FROM db_servers WHERE id=?`, serverID).
		Scan(&eng, &dm, &host, &port, &admUser, &pwEnc, &svcName, &cid); err != nil {
		return err
	}
	if isMockDBMode() {
		return nil
	}
	pw, _ := m.st.Vault.Decrypt(pwEnc)
	var cmdStr string
	var cmdEnv []string
	if dm == "native" || dm == "external" {
		ch := connectHost(host)
		switch eng {
		case "postgresql":
			cmdEnv = append(cmdEnv, "PGPASSWORD="+pw)
			cmdStr = fmt.Sprintf("gzip -dc %s | psql -v ON_ERROR_STOP=1 -h %s -p %d -U %s", shQuote(archivePath), shQuote(ch), port, shQuote(admUser))
		case "mysql":
			cmdEnv = append(cmdEnv, "MYSQL_PWD="+pw)
			cmdStr = fmt.Sprintf("gzip -dc %s | mysql -h %s -P %d -u%s", shQuote(archivePath), shQuote(ch), port, shQuote(admUser))
		case "mariadb":
			cmdEnv = append(cmdEnv, "MYSQL_PWD="+pw)
			cmdStr = fmt.Sprintf("gzip -dc %s | mariadb -h %s -P %d -u%s", shQuote(archivePath), shQuote(ch), port, shQuote(admUser))
		case "redis":
			if dm == "external" {
				return errors.New("RDB file restore is not supported for external Redis servers")
			}
			if svcName == "" {
				svcName, _, _, _ = resolveNativeTargets(DetectHostOS(), "redis", "")
			}
			cmdStr = fmt.Sprintf("systemctl stop %s && gzip -dc %s > /var/lib/redis/dump.rdb && (chown redis:redis /var/lib/redis/dump.rdb 2>/dev/null || true) && systemctl start %s", shQuote(svcName), shQuote(archivePath), shQuote(svcName))
		default:
			return fmt.Errorf("unsupported restore engine: %s", eng)
		}
	} else {
		cname := cid
		if cname == "" {
			cname = fmt.Sprintf("panel-%s-%d", eng, port)
		}
		switch eng {
		case "postgresql":
			cmdEnv = append(cmdEnv, "PGPASSWORD="+pw)
			cmdStr = fmt.Sprintf("gzip -dc %s | docker exec -i -e PGPASSWORD %s psql -v ON_ERROR_STOP=1 -U %s", shQuote(archivePath), shQuote(cname), shQuote(admUser))
		case "mysql":
			cmdEnv = append(cmdEnv, "MYSQL_PWD="+pw)
			cmdStr = fmt.Sprintf("gzip -dc %s | docker exec -i -e MYSQL_PWD %s mysql -u%s", shQuote(archivePath), shQuote(cname), shQuote(admUser))
		case "mariadb":
			cmdEnv = append(cmdEnv, "MYSQL_PWD="+pw)
			cmdStr = fmt.Sprintf("gzip -dc %s | docker exec -i -e MYSQL_PWD %s mariadb -u%s", shQuote(archivePath), shQuote(cname), shQuote(admUser))
		case "redis":
			tmpRDB := fmt.Sprintf("/tmp/panel-redis-restore-%s.rdb", vault.RandomHex(6))
			cmdStr = fmt.Sprintf("gzip -dc %s > %s && docker cp %s %s:/data/dump.rdb && docker restart %s; rc=$?; rm -f %s; exit $rc",
				shQuote(archivePath), shQuote(tmpRDB), shQuote(tmpRDB), shQuote(cname), shQuote(cname), shQuote(tmpRDB))
		default:
			return fmt.Errorf("unsupported restore engine: %s", eng)
		}
	}
	cmd := shellPipeCmd(cmdStr)
	if len(cmdEnv) > 0 {
		cmd.Env = append(os.Environ(), cmdEnv...)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("restore %s failed: %s (%w)", eng, string(out), err)
	}
	return nil
}

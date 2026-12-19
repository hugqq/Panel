package dbclient

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"panel/internal/agentcore/hostsys"
)

type HostEnvInfo struct {
	OSID       string `json:"os_id"`
	OSName     string `json:"os_name"`
	VersionID  string `json:"version_id"`
	Codename   string `json:"codename"`
	Family     string `json:"family"` // debian | rhel | unsupported
	PkgManager string `json:"pkg_manager"`
	HasSystemd bool   `json:"has_systemd"`
	HasDocker  bool   `json:"has_docker"`
	NativeReady bool  `json:"native_ready"`
	Reason     string `json:"reason,omitempty"`
}

var (
	reNativeVersion    = regexp.MustCompile(`^[0-9]+(\.[0-9]+){0,2}$`)
	reContainerVersion = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	reAdminUser        = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_-]{0,31}$`)
)

func parseOSRelease(content string) (id, name, versionID, codename string) {
	for _, raw := range strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		switch strings.TrimSpace(k) {
		case "ID":
			id = strings.ToLower(v)
		case "PRETTY_NAME":
			name = v
		case "NAME":
			if name == "" {
				name = v
			}
		case "VERSION_ID":
			versionID = v
		case "VERSION_CODENAME":
			codename = strings.ToLower(v)
		case "UBUNTU_CODENAME":
			if codename == "" {
				codename = strings.ToLower(v)
			}
		}
	}
	return id, name, versionID, codename
}

func DetectHostOS() HostEnvInfo {
	if isMockDBMode() {
		return HostEnvInfo{
			OSID:        "debian",
			OSName:      "Debian GNU/Linux 12 (bookworm)",
			VersionID:   "12",
			Codename:    "bookworm",
			Family:      "debian",
			PkgManager:  "apt",
			HasSystemd:  true,
			HasDocker:   true,
			NativeReady: true,
		}
	}

	b, _ := os.ReadFile("/etc/os-release")
	id, name, verID, codename := parseOSRelease(string(b))
	if name == "" {
		name = id
	}

	_, dockerErr := exec.LookPath("docker")
	hasDocker := dockerErr == nil

	_, systemdStatErr := os.Stat("/run/systemd/system")
	_, systemctlErr := exec.LookPath("systemctl")
	hasSystemd := systemdStatErr == nil && systemctlErr == nil

	pkgMgr := hostsys.DetectPkgManager()

	family := "unsupported"
	switch id {
	case "debian", "ubuntu":
		family = "debian"
	case "rhel", "rocky", "almalinux", "centos", "ol":
		family = "rhel"
	}

	ready := false
	reason := ""
	switch family {
	case "debian":
		if pkgMgr != "apt" {
			reason = "未检测到 apt-get 包管理器 (apt-get not found)"
		} else if !hasSystemd {
			reason = "当前环境未运行 systemd (systemd not active)"
		} else {
			ready = true
		}
	case "rhel":
		if pkgMgr != "dnf" && pkgMgr != "yum" {
			reason = "未检测到 dnf / yum 包管理器 (dnf/yum not found)"
		} else if !hasSystemd {
			reason = "当前环境未运行 systemd (systemd not active)"
		} else {
			ready = true
		}
	default:
		if id == "" {
			reason = "无法识别宿主机发行版 (/etc/os-release missing)"
		} else {
			reason = fmt.Sprintf("原生一键安装仅支持 Debian/Ubuntu 与 RHEL/Rocky/AlmaLinux/CentOS（当前: %s）", id)
		}
	}

	return HostEnvInfo{
		OSID:        id,
		OSName:      name,
		VersionID:   verID,
		Codename:    codename,
		Family:      family,
		PkgManager:  pkgMgr,
		HasSystemd:  hasSystemd,
		HasDocker:   hasDocker,
		NativeReady: ready,
		Reason:      reason,
	}
}

func connectHost(host string) string {
	h := strings.TrimSpace(host)
	if h == "" || h == "0.0.0.0" || h == "::" {
		return "127.0.0.1"
	}
	return h
}

func validateNativeVersion(engine, version string) error {
	if engine == "redis" && version == "latest" {
		return nil
	}
	if !reNativeVersion.MatchString(version) {
		return fmt.Errorf("invalid native version %q for %s", version, engine)
	}
	return nil
}

func buildNativeInstallScript(env HostEnvInfo, engine, version string) (string, error) {
	engine = strings.ToLower(strings.TrimSpace(engine))
	if engine == "postgres" {
		engine = "postgresql"
	}
	version = strings.TrimSpace(version)
	if err := validateNativeVersion(engine, version); err != nil {
		return "", err
	}
	if env.Family != "debian" && env.Family != "rhel" {
		return "", fmt.Errorf("unsupported host OS family for native install: %s", env.Family)
	}

	major := strings.SplitN(version, ".", 2)[0]

	if env.Family == "debian" {
		osID := env.OSID
		if osID != "ubuntu" {
			osID = "debian"
		}
		prefix := fmt.Sprintf(`set -eu
export DEBIAN_FRONTEND=noninteractive
APT="apt-get -o DPkg::Lock::Timeout=120 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold"
dpkg --configure -a || true
. /etc/os-release || true
OS_ID="%s"
CODENAME="${VERSION_CODENAME:-${UBUNTU_CODENAME:-%s}}"
if [ -z "$CODENAME" ]; then
  CODENAME="$(lsb_release -cs 2>/dev/null || echo bookworm)"
fi
$APT update
$APT install -y --no-install-recommends curl gnupg ca-certificates lsb-release
install -d -m 0755 /usr/share/keyrings /etc/apt/sources.list.d
`, osID, env.Codename)

		switch engine {
		case "postgresql":
			return prefix + fmt.Sprintf(`REL_URL="https://apt.postgresql.org/pub/repos/apt/dists/${CODENAME}-pgdg/Release"
if ! curl -fsSLI "$REL_URL" >/dev/null 2>&1; then
  echo "PostgreSQL official PGDG repository does not publish packages for ${OS_ID}/${CODENAME}" >&2
  exit 1
fi
curl -fsSL https://www.postgresql.org/media/keys/ACCC4CF8.asc | gpg --dearmor --yes -o /usr/share/keyrings/postgresql-pgdg.gpg
echo "deb [signed-by=/usr/share/keyrings/postgresql-pgdg.gpg] https://apt.postgresql.org/pub/repos/apt ${CODENAME}-pgdg main" > /etc/apt/sources.list.d/pgdg.list
$APT update
$APT install -y postgresql-%s postgresql-client-%s
if command -v pg_lsclusters >/dev/null 2>&1 && ! pg_lsclusters -h | awk '{print $1" "$2}' | grep -qx "%s main"; then
  pg_createcluster %s main --start
fi
`, major, major, major, major), nil

		case "mariadb":
			return prefix + fmt.Sprintf(`REL_URL="https://deb.mariadb.org/%s/${OS_ID}/dists/${CODENAME}/Release"
if ! curl -fsSLI "$REL_URL" >/dev/null 2>&1; then
  echo "MariaDB official repository does not publish %s for ${OS_ID}/${CODENAME}" >&2
  exit 1
fi
TMP_KEY="$(mktemp)"
curl -fsSL https://mariadb.org/mariadb_release_signing_key.pgp -o "$TMP_KEY"
if grep -q "BEGIN PGP PUBLIC KEY BLOCK" "$TMP_KEY" 2>/dev/null; then
  gpg --dearmor --yes -o /usr/share/keyrings/mariadb-keyring.gpg "$TMP_KEY"
else
  cp "$TMP_KEY" /usr/share/keyrings/mariadb-keyring.gpg
fi
rm -f "$TMP_KEY"
chmod 0644 /usr/share/keyrings/mariadb-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/mariadb-keyring.gpg] https://deb.mariadb.org/%s/${OS_ID} ${CODENAME} main" > /etc/apt/sources.list.d/mariadb.list
$APT update
$APT install -y mariadb-server mariadb-client
`, version, version, version), nil

		case "mysql":
			series := "mysql-" + version
			if version == "8.4" {
				series = "mysql-8.4-lts"
			}
			return prefix + fmt.Sprintf(`REL_URL="https://repo.mysql.com/apt/${OS_ID}/dists/${CODENAME}/Release"
if ! curl -fsSLI "$REL_URL" >/dev/null 2>&1; then
  echo "MySQL official APT repository does not publish packages for ${OS_ID}/${CODENAME}" >&2
  exit 1
fi
curl -fsSL https://repo.mysql.com/RPM-GPG-KEY-mysql-2023 | gpg --dearmor --yes -o /usr/share/keyrings/mysql-apt.gpg
echo "deb [signed-by=/usr/share/keyrings/mysql-apt.gpg] https://repo.mysql.com/apt/${OS_ID}/ ${CODENAME} %s" > /etc/apt/sources.list.d/mysql.list
$APT update
$APT install -y mysql-server
`, series), nil

		case "redis":
			pkgInstall := "$APT install -y redis"
			if version != "latest" {
				pkgInstall = fmt.Sprintf(`$APT install -y "redis=%s*" || $APT install -y redis`, version)
			}
			return prefix + fmt.Sprintf(`REL_URL="https://packages.redis.io/deb/dists/${CODENAME}/Release"
if ! curl -fsSLI "$REL_URL" >/dev/null 2>&1; then
  echo "Redis official APT repository does not publish packages for ${OS_ID}/${CODENAME}" >&2
  exit 1
fi
curl -fsSL https://packages.redis.io/gpg | gpg --dearmor --yes -o /usr/share/keyrings/redis-archive-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/redis-archive-keyring.gpg] https://packages.redis.io/deb ${CODENAME} main" > /etc/apt/sources.list.d/redis.list
$APT update
%s
`, pkgInstall), nil

		default:
			return "", fmt.Errorf("unsupported database engine: %s", engine)
		}
	}

	// RHEL / Rocky / AlmaLinux / CentOS / Oracle Linux
	pkgBin := "dnf"
	if env.PkgManager == "yum" {
		pkgBin = "yum"
	}
	elVer := strings.SplitN(env.VersionID, ".", 2)[0]
	if elVer == "" {
		elVer = "9"
	}
	prefix := fmt.Sprintf(`set -eu
PKG="%s"
EL_VER="%s"
RPM_ARCH="$(uname -m)"
`, pkgBin, elVer)

	switch engine {
	case "postgresql":
		return prefix + fmt.Sprintf(`$PKG install -y "https://download.postgresql.org/pub/repos/yum/reporpms/EL-${EL_VER}-${RPM_ARCH}/pgdg-redhat-repo-latest.noarch.rpm" || true
$PKG -qy module disable postgresql 2>/dev/null || true
$PKG install -y postgresql%s-server postgresql%s
if [ ! -f "/var/lib/pgsql/%s/data/PG_VERSION" ]; then
  /usr/pgsql-%s/bin/postgresql-%s-setup initdb
fi
`, major, major, major, major, major), nil

	case "mariadb":
		return prefix + fmt.Sprintf(`cat > /etc/yum.repos.d/mariadb.repo <<'EOF'
[mariadb]
name = MariaDB Official
baseurl = https://rpm.mariadb.org/%s/rhel/%s/$basearch
gpgkey = https://rpm.mariadb.org/RPM-GPG-KEY-MariaDB
gpgcheck = 1
module_hotfixes = 1
EOF
$PKG -qy module disable mariadb mysql 2>/dev/null || true
$PKG install -y MariaDB-server MariaDB-client
`, version, elVer), nil

	case "mysql":
		sub := "mysql-" + version + "-community"
		if version == "8.4" {
			sub = "mysql-8.4-community"
		}
		return prefix + fmt.Sprintf(`cat > /etc/yum.repos.d/mysql-community.repo <<'EOF'
[mysql-community]
name = MySQL %s Official
baseurl = https://repo.mysql.com/yum/%s/el/%s/$basearch/
enabled = 1
gpgcheck = 1
gpgkey = https://repo.mysql.com/RPM-GPG-KEY-mysql-2023
EOF
$PKG -qy module disable mysql mariadb 2>/dev/null || true
$PKG install -y mysql-community-server
`, version, sub, elVer), nil

	case "redis":
		return prefix + fmt.Sprintf(`cat > /etc/yum.repos.d/redis.repo <<'EOF'
[Redis]
name = Redis Official
baseurl = https://packages.redis.io/rpm/rhel%s
enabled = 1
gpgcheck = 1
gpgkey = https://packages.redis.io/gpg
EOF
$PKG install -y redis
`, elVer), nil

	default:
		return "", fmt.Errorf("unsupported database engine: %s", engine)
	}
}

func resolveNativeTargets(env HostEnvInfo, engine, version string) (serviceName, confPath, mainConfPath, pgHBAPath string) {
	major := strings.SplitN(strings.TrimSpace(version), ".", 2)[0]
	switch engine {
	case "postgresql":
		if env.Family == "rhel" {
			serviceName = "postgresql-" + major
			mainConfPath = "/var/lib/pgsql/" + major + "/data/postgresql.conf"
			confPath = "/var/lib/pgsql/" + major + "/data/conf.d/99-panel.conf"
			pgHBAPath = "/var/lib/pgsql/" + major + "/data/pg_hba.conf"
		} else {
			serviceName = "postgresql@" + major + "-main"
			mainConfPath = "/etc/postgresql/" + major + "/main/postgresql.conf"
			confPath = "/etc/postgresql/" + major + "/main/conf.d/99-panel.conf"
			pgHBAPath = "/etc/postgresql/" + major + "/main/pg_hba.conf"
			if !isMockDBMode() {
				if err := exec.Command("systemctl", "cat", serviceName).Run(); err != nil {
					serviceName = "postgresql"
				}
			}
		}
	case "mariadb":
		serviceName = "mariadb"
		if env.Family == "rhel" {
			confPath = "/etc/my.cnf.d/99-panel.cnf"
		} else {
			confPath = "/etc/mysql/mariadb.conf.d/99-panel.cnf"
			if !isMockDBMode() {
				if _, err := os.Stat("/etc/mysql/mariadb.conf.d"); err != nil {
					confPath = "/etc/mysql/conf.d/99-panel.cnf"
				}
			}
		}
	case "mysql":
		if env.Family == "rhel" {
			serviceName = "mysqld"
			confPath = "/etc/my.cnf.d/99-panel.cnf"
		} else {
			serviceName = "mysql"
			confPath = "/etc/mysql/conf.d/99-panel.cnf"
		}
	case "redis":
		if env.Family == "rhel" {
			serviceName = "redis"
			mainConfPath = "/etc/redis/redis.conf"
			if !isMockDBMode() {
				if _, err := os.Stat("/etc/redis/redis.conf"); err != nil {
					if _, err2 := os.Stat("/etc/redis.conf"); err2 == nil {
						mainConfPath = "/etc/redis.conf"
					}
				}
			}
			confPath = filepath.Join(filepath.Dir(mainConfPath), "panel.conf")
		} else {
			serviceName = "redis-server"
			mainConfPath = "/etc/redis/redis.conf"
			confPath = "/etc/redis/panel.conf"
		}
	}
	return serviceName, confPath, mainConfPath, pgHBAPath
}

func ensureLinePresent(path, line string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	content := strings.ReplaceAll(string(raw), "\r\n", "\n")
	trimmedTarget := strings.TrimSpace(line)
	for _, ln := range strings.Split(content, "\n") {
		if strings.TrimSpace(ln) == trimmedTarget {
			return nil
		}
	}
	if content != "" && !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	content += trimmedTarget + "\n"
	return os.WriteFile(path, []byte(content), 0o644)
}

func removeLineContaining(path, marker string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	out := make([]string, 0, len(lines))
	changed := false
	for _, ln := range lines {
		if strings.Contains(ln, marker) {
			changed = true
			continue
		}
		out = append(out, ln)
	}
	if !changed {
		return nil
	}
	return os.WriteFile(path, []byte(strings.Join(out, "\n")), 0o644)
}

func syncPostgresHBARemote(content string, remote bool) string {
	norm := strings.ReplaceAll(content, "\r\n", "\n")
	lines := strings.Split(norm, "\n")
	kept := make([]string, 0, len(lines))
	hasLocal := false
	for _, ln := range lines {
		if strings.Contains(ln, "# panel-managed-remote") {
			continue
		}
		if strings.Contains(ln, "127.0.0.1/32") && !strings.HasPrefix(strings.TrimSpace(ln), "#") {
			hasLocal = true
		}
		kept = append(kept, ln)
	}
	for len(kept) > 0 && strings.TrimSpace(kept[len(kept)-1]) == "" {
		kept = kept[:len(kept)-1]
	}
	if !hasLocal {
		kept = append(kept, "host all all 127.0.0.1/32 scram-sha-256 # panel-managed-local")
	}
	if remote {
		kept = append(kept, "host all all 0.0.0.0/0 scram-sha-256 # panel-managed-remote")
	}
	if len(kept) == 0 {
		return ""
	}
	return strings.Join(kept, "\n") + "\n"
}

func applyNativeFilePermissions(engine, confPath string) {
	if confPath == "" {
		return
	}
	switch engine {
	case "redis":
		_ = os.Chmod(confPath, 0o640)
		if grp, err := user.LookupGroup("redis"); err == nil {
			if gid, gerr := strconv.Atoi(grp.Gid); gerr == nil {
				_ = os.Chown(confPath, 0, gid)
			}
		}
	case "postgresql":
		_ = os.Chmod(confPath, 0o644)
		if usr, err := user.Lookup("postgres"); err == nil {
			uid, uerr := strconv.Atoi(usr.Uid)
			gid, gerr := strconv.Atoi(usr.Gid)
			if uerr == nil && gerr == nil {
				_ = os.Chown(filepath.Dir(confPath), uid, gid)
				_ = os.Chown(confPath, uid, gid)
			}
		}
	default:
		_ = os.Chmod(confPath, 0o644)
	}
}

func restartSystemdWithLog(serviceName string) error {
	if strings.TrimSpace(serviceName) == "" {
		return errors.New("empty systemd service name")
	}
	if out, err := exec.Command("systemctl", "restart", serviceName).CombinedOutput(); err != nil {
		jOut, _ := exec.Command("journalctl", "-u", serviceName, "-n", "30", "--no-pager").CombinedOutput()
		detail := strings.TrimSpace(string(out))
		if jt := strings.TrimSpace(string(jOut)); jt != "" {
			detail += "\n" + jt
		}
		return fmt.Errorf("systemctl restart %s failed: %s (%w)", serviceName, detail, err)
	}
	return nil
}

func parseMySQLTempPassword(logContent string) string {
	const needle = "A temporary password is generated for root@localhost:"
	idx := strings.LastIndex(logContent, needle)
	if idx < 0 {
		return ""
	}
	rest := logContent[idx+len(needle):]
	if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
		rest = rest[:nl]
	}
	return strings.TrimSpace(rest)
}

func waitNativeServiceReady(engine, adminUser string, port int) {
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		var err error
		switch engine {
		case "postgresql":
			err = exec.Command("su", "-s", "/bin/sh", "postgres", "-c", fmt.Sprintf("pg_isready -p %d", port)).Run()
		case "mariadb":
			err = exec.Command("mariadb-admin", "-u"+adminUser, "ping", "--silent").Run()
		case "mysql":
			err = exec.Command("mysqladmin", "-u"+adminUser, "ping", "--silent").Run()
			if err != nil {
				// On RHEL with expired temp password, socket file or systemd active means mysqld is up
				if b, rerr := os.ReadFile("/var/log/mysqld.log"); rerr == nil && parseMySQLTempPassword(string(b)) != "" {
					err = nil
				}
			}
		case "redis":
			err = exec.Command("redis-cli", "PING").Run()
		}
		if err == nil {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func sqlEscapeSingle(s string) string {
	return strings.ReplaceAll(s, `'`, `''`)
}

func initNativeAdminPassword(engine, adminUser, password string, port int, remote bool) error {
	if password == "" || engine == "redis" {
		return nil
	}
	escaped := sqlEscapeSingle(password)
	switch engine {
	case "postgresql":
		if adminUser == "" {
			adminUser = "postgres"
		}
		uQuoted := strings.ReplaceAll(adminUser, `"`, `""`)
		sqlStr := fmt.Sprintf(`ALTER USER "%s" WITH PASSWORD '%s';`, uQuoted, escaped)
		cmd := exec.Command("su", "-s", "/bin/sh", "postgres", "-c", fmt.Sprintf("psql -v ON_ERROR_STOP=1 -p %d", port))
		cmd.Stdin = strings.NewReader(sqlStr + "\n")
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("init postgresql password: %s (%w)", strings.TrimSpace(string(out)), err)
		}
	case "mariadb":
		if adminUser == "" {
			adminUser = "root"
		}
		uEsc := sqlEscapeSingle(adminUser)
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("ALTER USER '%s'@'localhost' IDENTIFIED VIA mysql_native_password USING PASSWORD('%s') OR unix_socket;\n", uEsc, escaped))
		if remote {
			sb.WriteString(fmt.Sprintf("CREATE USER IF NOT EXISTS '%s'@'%%' IDENTIFIED BY '%s';\n", uEsc, escaped))
			sb.WriteString(fmt.Sprintf("ALTER USER '%s'@'%%' IDENTIFIED BY '%s';\n", uEsc, escaped))
			sb.WriteString(fmt.Sprintf("GRANT ALL PRIVILEGES ON *.* TO '%s'@'%%' WITH GRANT OPTION;\n", uEsc))
		}
		sb.WriteString("FLUSH PRIVILEGES;\n")
		cmd := exec.Command("mariadb", "-u", adminUser)
		cmd.Stdin = strings.NewReader(sb.String())
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("init mariadb password: %s (%w)", strings.TrimSpace(string(out)), err)
		}
	case "mysql":
		if adminUser == "" {
			adminUser = "root"
		}
		uEsc := sqlEscapeSingle(adminUser)
		buildSQL := func(withRemote bool) string {
			var sb strings.Builder
			sb.WriteString(fmt.Sprintf("ALTER USER '%s'@'localhost' IDENTIFIED WITH caching_sha2_password BY '%s';\n", uEsc, escaped))
			if withRemote {
				sb.WriteString(fmt.Sprintf("CREATE USER IF NOT EXISTS '%s'@'%%' IDENTIFIED WITH caching_sha2_password BY '%s';\n", uEsc, escaped))
				sb.WriteString(fmt.Sprintf("ALTER USER '%s'@'%%' IDENTIFIED WITH caching_sha2_password BY '%s';\n", uEsc, escaped))
				sb.WriteString(fmt.Sprintf("GRANT ALL PRIVILEGES ON *.* TO '%s'@'%%' WITH GRANT OPTION;\n", uEsc))
			}
			sb.WriteString("FLUSH PRIVILEGES;\n")
			return sb.String()
		}
		cmd := exec.Command("mysql", "-u", adminUser)
		cmd.Stdin = strings.NewReader(buildSQL(remote))
		if out, err := cmd.CombinedOutput(); err != nil {
			// RHEL mysql-community-server generates a temporary password in /var/log/mysqld.log
			tmpPw := ""
			if b, rerr := os.ReadFile("/var/log/mysqld.log"); rerr == nil {
				tmpPw = parseMySQLTempPassword(string(b))
			}
			if tmpPw == "" {
				return fmt.Errorf("init mysql password: %s (%w)", strings.TrimSpace(string(out)), err)
			}
			cmd2 := exec.Command("mysql", "--connect-expired-password", "-u", adminUser)
			cmd2.Env = append(os.Environ(), "MYSQL_PWD="+tmpPw)
			cmd2.Stdin = strings.NewReader(buildSQL(remote))
			if out2, err2 := cmd2.CombinedOutput(); err2 != nil {
				return fmt.Errorf("init mysql password with temp password: %s (%w)", strings.TrimSpace(string(out2)), err2)
			}
		}
	}
	return nil
}

func applyNativeLivePasswordAndRemote(engine, host string, port int, adminUser, oldPw, newPw string, remote bool) error {
	effectivePw := oldPw
	if newPw != "" {
		effectivePw = newPw
	}
	escaped := sqlEscapeSingle(effectivePw)
	switch engine {
	case "postgresql":
		if newPw == "" {
			return nil
		}
		if adminUser == "" {
			adminUser = "postgres"
		}
		uQuoted := strings.ReplaceAll(adminUser, `"`, `""`)
		sqlStr := fmt.Sprintf(`ALTER USER "%s" WITH PASSWORD '%s';`, uQuoted, escaped)
		cmd := exec.Command("psql", "-h", connectHost(host), "-p", strconv.Itoa(port), "-U", adminUser, "-v", "ON_ERROR_STOP=1")
		cmd.Env = append(os.Environ(), "PGPASSWORD="+oldPw)
		cmd.Stdin = strings.NewReader(sqlStr + "\n")
		if out, err := cmd.CombinedOutput(); err != nil {
			// Fallback to local unix socket via su postgres
			cmd2 := exec.Command("su", "-s", "/bin/sh", "postgres", "-c", fmt.Sprintf("psql -v ON_ERROR_STOP=1 -p %d", port))
			cmd2.Stdin = strings.NewReader(sqlStr + "\n")
			if out2, err2 := cmd2.CombinedOutput(); err2 != nil {
				return fmt.Errorf("alter native postgresql password: %s / %s (%w)", strings.TrimSpace(string(out)), strings.TrimSpace(string(out2)), err)
			}
		}
	case "mariadb", "mysql":
		if adminUser == "" {
			adminUser = "root"
		}
		if newPw == "" && !remote {
			return nil
		}
		cli := "mysql"
		if engine == "mariadb" {
			cli = "mariadb"
		}
		uEsc := sqlEscapeSingle(adminUser)
		var sb strings.Builder
		if newPw != "" {
			if engine == "mariadb" {
				sb.WriteString(fmt.Sprintf("ALTER USER '%s'@'localhost' IDENTIFIED VIA mysql_native_password USING PASSWORD('%s') OR unix_socket;\n", uEsc, escaped))
			} else {
				sb.WriteString(fmt.Sprintf("ALTER USER '%s'@'localhost' IDENTIFIED BY '%s';\n", uEsc, escaped))
			}
		}
		if remote && effectivePw != "" {
			sb.WriteString(fmt.Sprintf("CREATE USER IF NOT EXISTS '%s'@'%%' IDENTIFIED BY '%s';\n", uEsc, escaped))
			sb.WriteString(fmt.Sprintf("ALTER USER '%s'@'%%' IDENTIFIED BY '%s';\n", uEsc, escaped))
			sb.WriteString(fmt.Sprintf("GRANT ALL PRIVILEGES ON *.* TO '%s'@'%%' WITH GRANT OPTION;\n", uEsc))
		} else if !remote {
			sb.WriteString(fmt.Sprintf("DROP USER IF EXISTS '%s'@'%%';\n", uEsc))
		}
		sb.WriteString("FLUSH PRIVILEGES;\n")
		if sb.Len() == len("FLUSH PRIVILEGES;\n") {
			return nil
		}
		cmd := exec.Command(cli, "-h", connectHost(host), "-P", strconv.Itoa(port), "-u"+adminUser)
		if oldPw != "" {
			cmd.Env = append(os.Environ(), "MYSQL_PWD="+oldPw)
		}
		cmd.Stdin = strings.NewReader(sb.String())
		if out, err := cmd.CombinedOutput(); err != nil {
			// Fallback via local socket as root
			cmd2 := exec.Command(cli, "-u", adminUser)
			if oldPw != "" {
				cmd2.Env = append(os.Environ(), "MYSQL_PWD="+oldPw)
			}
			cmd2.Stdin = strings.NewReader(sb.String())
			if out2, err2 := cmd2.CombinedOutput(); err2 != nil {
				return fmt.Errorf("alter native %s password/remote: %s / %s (%w)", engine, strings.TrimSpace(string(out)), strings.TrimSpace(string(out2)), err)
			}
		}
	}
	return nil
}

func removeNativeManagedConfig(engine, confPath string) {
	if engine == "redis" && confPath != "" {
		marker := "include " + confPath
		for _, mainPath := range []string{"/etc/redis/redis.conf", "/etc/redis.conf"} {
			_ = removeLineContaining(mainPath, marker)
		}
	}
	if engine == "postgresql" && confPath != "" {
		hbaPath := filepath.Join(filepath.Dir(filepath.Dir(confPath)), "pg_hba.conf")
		_ = removeLineContaining(hbaPath, "# panel-managed-remote")
	}
	if confPath != "" {
		_ = os.Remove(confPath)
	}
}

package dbclient

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"panel/internal/agentcore/hostsys"
	"panel/internal/store"
	"panel/internal/vault"
)

func openTestDBManager(t *testing.T) (*Manager, *store.Store) {
	t.Helper()
	dir := t.TempDir()
	v, err := vault.LoadOrInit(dir)
	if err != nil {
		t.Fatalf("vault init: %v", err)
	}
	st, err := store.Open(dir, v)
	if err != nil {
		t.Fatalf("store open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return NewManager(st), st
}

func TestBuildNativeInstallScript(t *testing.T) {
	debEnv := HostEnvInfo{
		OSID:       "debian",
		VersionID:  "12",
		Codename:   "bookworm",
		Family:     "debian",
		PkgManager: "apt",
		HasSystemd: true,
	}
	rhelEnv := HostEnvInfo{
		OSID:       "rocky",
		VersionID:  "9.4",
		Family:     "rhel",
		PkgManager: "dnf",
		HasSystemd: true,
	}

	cases := []struct {
		env      HostEnvInfo
		engine   string
		version  string
		wantSub  []string
		wantFail bool
	}{
		{debEnv, "postgresql", "17", []string{"apt.postgresql.org/pub/repos/apt", "postgresql-17", "postgresql-client-17"}, false},
		{debEnv, "mariadb", "11.4", []string{"deb.mariadb.org/11.4", "mariadb-server"}, false},
		{debEnv, "mysql", "8.4", []string{"repo.mysql.com/apt", "mysql-8.4-lts", "mysql-server"}, false},
		{debEnv, "redis", "latest", []string{"packages.redis.io/deb", "apt-get", "redis"}, false},
		{rhelEnv, "postgresql", "17", []string{"download.postgresql.org/pub/repos/yum", "postgresql17-server"}, false},
		{rhelEnv, "mariadb", "11.4", []string{"rpm.mariadb.org/11.4/rhel/9", "MariaDB-server"}, false},
		{rhelEnv, "mysql", "8.4", []string{"repo.mysql.com/yum/mysql-8.4-community/el/9", "mysql-community-server"}, false},
		{rhelEnv, "redis", "latest", []string{"packages.redis.io/rpm/rhel9", "redis"}, false},
		{debEnv, "postgresql", "17; rm -rf /", nil, true},
		{debEnv, "mysql", "8.4 && id", nil, true},
		{HostEnvInfo{Family: "unsupported"}, "postgresql", "17", nil, true},
	}

	for _, tc := range cases {
		script, err := buildNativeInstallScript(tc.env, tc.engine, tc.version)
		if tc.wantFail {
			if err == nil {
				t.Fatalf("expected error for (%s, %s, %s), got none", tc.env.Family, tc.engine, tc.version)
			}
			continue
		}
		if err != nil {
			t.Fatalf("unexpected error for (%s, %s, %s): %v", tc.env.Family, tc.engine, tc.version, err)
		}
		for _, sub := range tc.wantSub {
			if !strings.Contains(script, sub) {
				t.Fatalf("script for (%s, %s) missing %q:\n%s", tc.env.Family, tc.engine, sub, script)
			}
		}
	}
}

func TestRenderDBConfigForModeNative(t *testing.T) {
	cfgLocal := DefaultDBConfig("postgresql", "127.0.0.1")
	pgLocal := RenderDBConfigForMode("postgresql", "native", 5432, cfgLocal, "pw", false)
	if !strings.Contains(pgLocal, "listen_addresses = '127.0.0.1'") || !strings.Contains(pgLocal, "port = 5432") {
		t.Fatalf("unexpected native pg local conf:\n%s", pgLocal)
	}

	cfgWG := DefaultDBConfig("postgresql", "10.66.0.1")
	pgWG := RenderDBConfigForMode("postgresql", "native", 5432, cfgWG, "pw", false)
	if !strings.Contains(pgWG, "listen_addresses = '127.0.0.1,10.66.0.1'") {
		t.Fatalf("unexpected native pg wg conf:\n%s", pgWG)
	}

	cfgPub := DefaultDBConfig("mariadb", "0.0.0.0")
	cfgPub.ThreadHandling = "pool-of-threads"
	cfgPub.ThreadPoolSize = 8
	maPub := RenderDBConfigForMode("mariadb", "native", 3306, cfgPub, "pw", false)
	if !strings.Contains(maPub, "bind-address = 0.0.0.0") ||
		!strings.Contains(maPub, "port = 3306") ||
		!strings.Contains(maPub, "thread_handling = pool-of-threads") {
		t.Fatalf("unexpected native mariadb conf:\n%s", maPub)
	}

	cfgRd := DefaultDBConfig("redis", "10.66.0.1")
	rdConf := RenderDBConfigForMode("redis", "native", 6379, cfgRd, "RdSec!", true)
	if !strings.Contains(rdConf, "bind 127.0.0.1 10.66.0.1") ||
		!strings.Contains(rdConf, "port 6379") ||
		!strings.Contains(rdConf, "requirepass ••••••••") ||
		!strings.Contains(rdConf, "save \"\"\nsave 900 1") {
		t.Fatalf("unexpected native redis conf:\n%s", rdConf)
	}
}

func TestSyncPostgresHBARemote(t *testing.T) {
	base := "local all postgres peer\nhost all all 127.0.0.1/32 scram-sha-256\n"
	withRemote := syncPostgresHBARemote(base, true)
	if strings.Count(withRemote, "# panel-managed-remote") != 1 || !strings.Contains(withRemote, "0.0.0.0/0") {
		t.Fatalf("expected single remote rule:\n%s", withRemote)
	}
	// Idempotent re-apply
	withRemote2 := syncPostgresHBARemote(withRemote, true)
	if withRemote2 != withRemote {
		t.Fatalf("syncPostgresHBARemote not idempotent:\n%s\nvs\n%s", withRemote, withRemote2)
	}
	// Disable remote
	withoutRemote := syncPostgresHBARemote(withRemote, false)
	if strings.Contains(withoutRemote, "# panel-managed-remote") || strings.Contains(withoutRemote, "0.0.0.0/0") {
		t.Fatalf("expected remote rule removed:\n%s", withoutRemote)
	}
}

func TestNativeInstallConfigDeleteMock(t *testing.T) {
	hostsys.ForceMock = true
	defer func() { hostsys.ForceMock = false }()

	mgr, st := openTestDBManager(t)

	// 1. Default Debian container images when version is empty
	pgCont, err := mgr.Install(InstallOptions{Engine: "postgresql", Port: 5432}, nil)
	if err != nil {
		t.Fatalf("default pg container install: %v", err)
	}
	if pgCont.DeployMode != "container" || pgCont.Image != "postgres:17" || pgCont.Name != "postgresql-17" {
		t.Fatalf("expected postgres:17 Debian default, got %+v", pgCont)
	}

	rdCont, err := mgr.Install(InstallOptions{Engine: "redis", Port: 6379}, nil)
	if err != nil {
		t.Fatalf("default redis container install: %v", err)
	}
	if rdCont.DeployMode != "container" || rdCont.Image != "redis:7.4" || rdCont.Name != "redis-7.4" {
		t.Fatalf("expected redis:7.4 Debian default, got %+v", rdCont)
	}

	// 2. Native PG install
	pgNat, err := mgr.Install(InstallOptions{
		Engine:     "postgresql",
		Version:    "17",
		DeployMode: "native",
		BindAddr:   "127.0.0.1",
		Port:       5433,
		Password:   "NativePg123!",
	}, nil)
	if err != nil {
		t.Fatalf("native pg install: %v", err)
	}
	if pgNat.DeployMode != "native" || pgNat.ServiceName == "" || pgNat.AdminUser != "postgres" {
		t.Fatalf("unexpected native pg server: %+v", pgNat)
	}

	// 3. Reject duplicate native same-engine install
	if _, err := mgr.Install(InstallOptions{Engine: "postgresql", DeployMode: "native", Port: 5434}, nil); err == nil {
		t.Fatalf("expected duplicate native postgresql error")
	}

	// 4. Native MariaDB and MySQL mutual exclusion
	maNat, err := mgr.Install(InstallOptions{Engine: "mariadb", DeployMode: "native", Port: 3306}, nil)
	if err != nil {
		t.Fatalf("native mariadb install: %v", err)
	}
	if _, err := mgr.Install(InstallOptions{Engine: "mysql", DeployMode: "native", Port: 3307}, nil); err == nil {
		t.Fatalf("expected mysql vs mariadb native conflict error")
	}

	// 5. Get & Update native config
	resp, err := mgr.GetServerConfig(pgNat.ID)
	if err != nil {
		t.Fatalf("GetServerConfig native: %v", err)
	}
	if resp.ConfigPath == "" || !strings.Contains(resp.RenderedConf, "listen_addresses = '127.0.0.1'") {
		t.Fatalf("unexpected GetServerConfig native resp: %+v", resp)
	}

	upCfg := resp.Config
	upCfg.BindAddr = "0.0.0.0"
	upCfg.MaxConnections = 250
	upResp, err := mgr.UpdateServerConfig(pgNat.ID, DBConfigUpdateReq{Config: upCfg})
	if err != nil {
		t.Fatalf("UpdateServerConfig native: %v", err)
	}
	if upResp.Recreated || upResp.Server.Host != "0.0.0.0" || !strings.Contains(upResp.RenderedConf, "listen_addresses = '*'") {
		t.Fatalf("unexpected UpdateServerConfig native resp: %+v", upResp)
	}
	confBytes, err := os.ReadFile(filepath.Join(st.DataDir, "dbconf", pgNat.ID, "postgresql.conf"))
	if err != nil || !strings.Contains(string(confBytes), "max_connections = 250") {
		t.Fatalf("expected persisted native mock conf file, err=%v", err)
	}

	// 6. Delete native server cleans panel conf dir
	if err := mgr.DeleteServer(maNat.ID); err != nil {
		t.Fatalf("DeleteServer native: %v", err)
	}
	if _, err := os.Stat(filepath.Join(st.DataDir, "dbconf", maNat.ID)); !os.IsNotExist(err) {
		t.Fatalf("expected dbconf directory removed on delete")
	}
}

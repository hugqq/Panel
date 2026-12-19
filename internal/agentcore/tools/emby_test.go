package tools

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestValidateEmbyInstall(t *testing.T) {
	var opts EmbyInstallOpts
	if err := ValidateEmbyInstall(&opts); err != nil {
		t.Fatalf("unexpected error on defaults: %v", err)
	}
	if opts.ContainerName != "emby" ||
		opts.Image != DefaultEmbyImage ||
		opts.Port != 8096 ||
		opts.HTTPSPort != 0 ||
		opts.ConfigDir != defaultEmbyConfigDir ||
		opts.MediaDir != defaultEmbyMediaDir ||
		opts.TZ != "Asia/Shanghai" {
		t.Fatalf("unexpected Emby defaults: %+v", opts)
	}

	validMounts := EmbyInstallOpts{
		LocalMounts: []EmbyLocalMount{
			{HostPath: "", ContainerPath: ""},
			{HostPath: "/data/movies//", ContainerPath: "/local/movies/"},
			{HostPath: "/data/tv", ContainerPath: "/local/tv", ReadOnly: true},
		},
	}
	if err := ValidateEmbyInstall(&validMounts); err != nil {
		t.Fatalf("unexpected error on valid local mounts: %v", err)
	}
	if len(validMounts.LocalMounts) != 2 ||
		validMounts.LocalMounts[0].HostPath != "/data/movies" ||
		validMounts.LocalMounts[0].ContainerPath != "/local/movies" ||
		!validMounts.LocalMounts[1].ReadOnly {
		t.Fatalf("unexpected normalized mounts: %+v", validMounts.LocalMounts)
	}

	tooMany := make([]EmbyLocalMount, 33)
	for i := range tooMany {
		tooMany[i] = EmbyLocalMount{HostPath: "/data/a", ContainerPath: "/local/a"}
	}
	bad := []EmbyInstallOpts{
		{ContainerName: "-bad"},
		{ContainerName: "bad name"},
		{Image: "-leading-dash"},
		{Image: "amilys/embyserver:latest;rm -rf /"},
		{Port: 80},
		{Port: 8096, HTTPSPort: 8096},
		{HTTPSPort: 443},
		{ConfigDir: "/"},
		{ConfigDir: "/opt"},
		{MediaDir: "/opt/../etc"},
		{ConfigDir: "/opt/emby-115/same", MediaDir: "/opt/emby-115/same"},
		{TZ: "-Asia/Shanghai"},
		{LocalMounts: []EmbyLocalMount{{HostPath: "/data/movies", ContainerPath: ""}}},
		{LocalMounts: []EmbyLocalMount{{HostPath: "", ContainerPath: "/local/movies"}}},
		{LocalMounts: []EmbyLocalMount{{HostPath: "/data:1/movies", ContainerPath: "/local/movies"}}},
		{LocalMounts: []EmbyLocalMount{{HostPath: "/data/movies", ContainerPath: "/local:1/movies"}}},
		{LocalMounts: []EmbyLocalMount{{HostPath: "/data/movies", ContainerPath: "/config"}}},
		{LocalMounts: []EmbyLocalMount{{HostPath: "/data/movies", ContainerPath: "/config/sub"}}},
		{LocalMounts: []EmbyLocalMount{{HostPath: "/data/movies", ContainerPath: "/media"}}},
		{LocalMounts: []EmbyLocalMount{{HostPath: "/data/movies", ContainerPath: "/system"}}},
		{LocalMounts: []EmbyLocalMount{{HostPath: defaultEmbyConfigDir, ContainerPath: "/local/cfg"}}},
		{LocalMounts: []EmbyLocalMount{
			{HostPath: "/data/a", ContainerPath: "/local/same"},
			{HostPath: "/data/b", ContainerPath: "/local/same"},
		}},
		{LocalMounts: []EmbyLocalMount{{HostPath: "/etc", ContainerPath: "/local/etc"}}},
		{LocalMounts: []EmbyLocalMount{{HostPath: "/opt/../etc", ContainerPath: "/local/etc"}}},
		{LocalMounts: tooMany},
	}
	for i, tc := range bad {
		copyTC := tc
		if err := ValidateEmbyInstall(&copyTC); err == nil {
			t.Fatalf("case %d: expected error for %+v", i, tc)
		}
	}
}

func TestValidateQMediaSyncInstall(t *testing.T) {
	var opts QMediaSyncInstallOpts
	if err := ValidateQMediaSyncInstall(&opts); err != nil {
		t.Fatalf("unexpected error on defaults: %v", err)
	}
	if opts.ContainerName != "qmediasync" ||
		opts.Image != DefaultQMediaSyncImage ||
		opts.WebPort != 12333 ||
		opts.ProxyPort != 8095 ||
		opts.HTTPSProxyPort != 0 ||
		opts.ConfigDir != defaultQMSConfigDir ||
		opts.MediaDir != defaultEmbyMediaDir ||
		opts.TZ != "Asia/Shanghai" {
		t.Fatalf("unexpected QMediaSync defaults: %+v", opts)
	}

	bad := []QMediaSyncInstallOpts{
		{ContainerName: "-qms"},
		{Image: "qicfan/qmediasync:latest|cat"},
		{WebPort: 80},
		{ProxyPort: 443},
		{WebPort: 8095, ProxyPort: 8095},
		{WebPort: 12333, ProxyPort: 8095, HTTPSProxyPort: 12333},
		{WebPort: 12333, ProxyPort: 8095, HTTPSProxyPort: 8095},
		{ConfigDir: "/etc"},
		{MediaDir: "/opt/emby-115/same", ConfigDir: "/opt/emby-115/same"},
	}
	for i, tc := range bad {
		copyTC := tc
		if err := ValidateQMediaSyncInstall(&copyTC); err == nil {
			t.Fatalf("case %d: expected error for %+v", i, tc)
		}
	}
}

func TestValidateEmbyStackInstall(t *testing.T) {
	if err := ValidateEmbyStackInstall(&EmbyStackInstallOpts{}); err == nil {
		t.Fatalf("expected error when neither component is selected")
	}

	stack := EmbyStackInstallOpts{
		InstallEmby:       true,
		InstallQMediaSync: true,
		MediaDir:          "/srv/emby115/media",
		TZ:                "UTC",
	}
	if err := ValidateEmbyStackInstall(&stack); err != nil {
		t.Fatalf("unexpected stack validation error: %v", err)
	}
	if stack.Emby.MediaDir != "/srv/emby115/media" || stack.QMediaSync.MediaDir != "/srv/emby115/media" {
		t.Fatalf("expected shared media dir propagation, got emby=%q qms=%q", stack.Emby.MediaDir, stack.QMediaSync.MediaDir)
	}
	if stack.Emby.TZ != "UTC" || stack.QMediaSync.TZ != "UTC" {
		t.Fatalf("expected shared TZ propagation, got emby=%q qms=%q", stack.Emby.TZ, stack.QMediaSync.TZ)
	}

	badStacks := []EmbyStackInstallOpts{
		{
			InstallEmby:       true,
			InstallQMediaSync: true,
			Emby:              EmbyInstallOpts{ContainerName: "same"},
			QMediaSync:        QMediaSyncInstallOpts{ContainerName: "same"},
		},
		{
			InstallEmby:       true,
			InstallQMediaSync: true,
			Emby:              EmbyInstallOpts{ConfigDir: "/opt/emby-115/cfg"},
			QMediaSync:        QMediaSyncInstallOpts{ConfigDir: "/opt/emby-115/cfg"},
		},
		{
			InstallEmby:       true,
			InstallQMediaSync: true,
			Emby:              EmbyInstallOpts{Port: 8095},
			QMediaSync:        QMediaSyncInstallOpts{ProxyPort: 8095},
		},
		{
			InstallEmby:       true,
			InstallQMediaSync: true,
			Emby:              EmbyInstallOpts{Port: 8096, HTTPSPort: 12333},
			QMediaSync:        QMediaSyncInstallOpts{WebPort: 12333, ProxyPort: 8095},
		},
	}
	for i, tc := range badStacks {
		copyTC := tc
		if err := ValidateEmbyStackInstall(&copyTC); err == nil {
			t.Fatalf("stack case %d: expected collision error", i)
		}
	}
}

func TestBuildDockerRunArgs(t *testing.T) {
	embyOpts := EmbyInstallOpts{}
	if err := ValidateEmbyInstall(&embyOpts); err != nil {
		t.Fatal(err)
	}
	argsDefault := BuildEmbyRunArgs(embyOpts)
	if !slices.Contains(argsDefault, "panel-emby-115") ||
		!slices.Contains(argsDefault, "/opt/emby-115/emby/config:/config") ||
		!slices.Contains(argsDefault, "/opt/emby-115/media:/media") ||
		!slices.Contains(argsDefault, "8096:8096") ||
		!slices.Contains(argsDefault, DefaultEmbyImage) {
		t.Fatalf("unexpected default Emby args: %v", argsDefault)
	}
	if slices.Contains(argsDefault, "/dev/dri:/dev/dri") {
		t.Fatalf("did not expect /dev/dri when disabled: %v", argsDefault)
	}

	embyOpts.HTTPSPort = 8920
	embyOpts.EnableHWTranscode = true
	embyOpts.LocalMounts = []EmbyLocalMount{
		{HostPath: "/data/movies", ContainerPath: "/local/movies"},
		{HostPath: "/data/tv", ContainerPath: "/local/tv", ReadOnly: true},
	}
	argsHW := BuildEmbyRunArgs(embyOpts)
	joined := strings.Join(argsHW, " ")
	if !strings.Contains(joined, "-p 8920:8920") ||
		!strings.Contains(joined, "--device /dev/dri:/dev/dri") ||
		!strings.Contains(joined, "-v /data/movies:/local/movies") ||
		!strings.Contains(joined, "-v /data/tv:/local/tv:ro") {
		t.Fatalf("expected https port, /dev/dri, and local mounts in args: %s", joined)
	}

	qmsOpts := QMediaSyncInstallOpts{}
	if err := ValidateQMediaSyncInstall(&qmsOpts); err != nil {
		t.Fatal(err)
	}
	qmsArgs := BuildQMediaSyncRunArgs(qmsOpts)
	qmsJoined := strings.Join(qmsArgs, " ")
	if !strings.Contains(qmsJoined, "/opt/emby-115/qmediasync/config:/app/config") ||
		!strings.Contains(qmsJoined, "/opt/emby-115/media:/media") ||
		!strings.Contains(qmsJoined, "-p 12333:12333") ||
		!strings.Contains(qmsJoined, "-p 8095:8095") ||
		!strings.Contains(qmsJoined, DefaultQMediaSyncImage) {
		t.Fatalf("unexpected QMediaSync args: %s", qmsJoined)
	}

	qmsOpts.HTTPSProxyPort = 8094
	qmsArgsHTTPS := strings.Join(BuildQMediaSyncRunArgs(qmsOpts), " ")
	if !strings.Contains(qmsArgsHTTPS, "-p 8094:8094") {
		t.Fatalf("expected https proxy port in QMediaSync args: %s", qmsArgsHTTPS)
	}
}

func TestValidateSafePurgeDirAndRemoveEntries(t *testing.T) {
	for _, bad := range []string{"", "/", "/opt", "/opt/panel", "/var/lib/panel", "/var/lib", "/var/run", "/media", "/mnt", "/srv", "/data", "/opt/../etc"} {
		if _, err := validateSafePurgeDir(bad); err == nil {
			t.Fatalf("expected error for broad/unsafe purge dir %q", bad)
		}
	}
	for _, good := range []string{"/opt/emby-115/qmediasync/config", "/opt/emby-115/media", "/opt/vertex", "/data/custom-app"} {
		if got, err := validateSafePurgeDir(good); err != nil || got != good {
			t.Fatalf("expected %q accepted, got=%q err=%v", good, got, err)
		}
	}

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "sub", "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"a.txt", ".env", ".config/state.db", "sub/nested/file.yml"} {
		if err := os.WriteFile(filepath.Join(dir, rel), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := removeDirEntries(dir); err != nil {
		t.Fatalf("removeDirEntries: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("directory itself should remain: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected directory empty after purge, got %d entries", len(entries))
	}

	// Refuse regular file
	regFile := filepath.Join(dir, "plain.txt")
	if err := os.WriteFile(regFile, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := removeDirEntries(regFile); err == nil {
		t.Fatalf("expected error refusing to purge regular file")
	}

	// Refuse symlink when OS allows creating one
	symTarget := t.TempDir()
	symPath := filepath.Join(dir, "link")
	if err := os.Symlink(symTarget, symPath); err == nil {
		if err := removeDirEntries(symPath); err == nil {
			t.Fatalf("expected error refusing to purge symlink")
		}
	}
}

func TestValidatePurgeOverlapAndLocalMounts(t *testing.T) {
	// Emby: ConfigDir contains MediaDir without PurgeMedia -> reject
	embyBad := EmbyInstallOpts{
		ConfigDir: "/opt/app",
		MediaDir:  "/opt/app/media",
		PurgeData: true,
	}
	if err := ValidateEmbyInstall(&embyBad); err == nil {
		t.Fatalf("expected error when purging config_dir that contains media_dir")
	}
	// Emby: ConfigDir contains MediaDir WITH PurgeMedia -> allowed
	embyOK := embyBad
	embyOK.PurgeMedia = true
	if err := ValidateEmbyInstall(&embyOK); err != nil {
		t.Fatalf("expected allowed when both purged, got %v", err)
	}
	// Emby: LocalMount under MediaDir while purging MediaDir -> reject
	embyMountBad := EmbyInstallOpts{
		ConfigDir:   "/opt/emby-115/emby/config",
		MediaDir:    "/opt/emby-115/media",
		PurgeMedia:  true,
		LocalMounts: []EmbyLocalMount{{HostPath: "/opt/emby-115/media/local", ContainerPath: "/local"}},
	}
	if err := ValidateEmbyInstall(&embyMountBad); err == nil {
		t.Fatalf("expected error when purging media_dir containing custom local mount")
	}

	// QMediaSync: MediaDir contains ConfigDir without PurgeData -> reject
	qmsBad := QMediaSyncInstallOpts{
		ConfigDir:  "/opt/qms/data/config",
		MediaDir:   "/opt/qms/data",
		PurgeMedia: true,
	}
	if err := ValidateQMediaSyncInstall(&qmsBad); err == nil {
		t.Fatalf("expected error when purging media_dir that contains config_dir")
	}
	// QMediaSync: broad root refused on PurgeData
	qmsRoot := QMediaSyncInstallOpts{
		ConfigDir: "/opt/panel",
		PurgeData: true,
	}
	if err := ValidateQMediaSyncInstall(&qmsRoot); err == nil {
		t.Fatalf("expected error when purging /opt/panel")
	}
}

package docker

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestValidateContainerRef(t *testing.T) {
	if got, err := ValidateContainerRef(" redis-1_app.0 "); err != nil || got != "redis-1_app.0" {
		t.Fatalf("unexpected result for valid ref: got=%q err=%v", got, err)
	}
	for _, bad := range []string{"", "-bad", "bad name", "bad/name", "bad;id"} {
		if _, err := ValidateContainerRef(bad); err == nil {
			t.Fatalf("expected error for invalid container ref %q", bad)
		}
	}
}

func TestParseInspectJSON(t *testing.T) {
	singleObj := []byte(`{
		"Id": "abc123def456",
		"Name": "/redis-1-redis-1",
		"State": {"Running": true},
		"Config": {
			"Image": "redis:7.4-alpine",
			"Env": ["TZ=Asia/Shanghai", "ALLOW_EMPTY_PASSWORD=yes"],
			"Cmd": ["--appendonly", "yes"],
			"Entrypoint": ["docker-entrypoint.sh"],
			"WorkingDir": "/data",
			"User": "999:999",
			"OpenStdin": true,
			"Tty": false,
			"Labels": {"app": "redis", "com.docker.compose.project": "redis-1"}
		},
		"HostConfig": {
			"AutoRemove": false,
			"PublishAllPorts": false,
			"Privileged": false,
			"NetworkMode": "redis-1_default",
			"ExtraHosts": ["host.docker.internal:host-gateway", "v6host:2001:db8::1"],
			"NanoCpus": 1000000000,
			"Memory": 536870912,
			"RestartPolicy": {"Name": "unless-stopped", "MaximumRetryCount": 0},
			"PortBindings": {
				"6379/tcp": [
					{"HostIp": "0.0.0.0", "HostPort": "6379"},
					{"HostIp": "::", "HostPort": "6379"}
				],
				"8080/tcp": [
					{"HostIp": "127.0.0.1", "HostPort": "18080"}
				]
			}
		},
		"Mounts": [
			{"Type": "volume", "Name": "redis_vol", "Source": "/var/lib/docker/volumes/redis_vol/_data", "Destination": "/data", "RW": true},
			{"Type": "bind", "Source": "/opt/redis.conf", "Destination": "/usr/local/etc/redis/redis.conf", "RW": false},
			{"Type": "tmpfs", "Destination": "/tmp", "RW": true}
		],
		"NetworkSettings": {
			"Networks": {
				"redis-1_default": {
					"IPAMConfig": {"IPv4Address": "172.20.0.5"}
				},
				"bridge": {
					"IPAMConfig": null
				}
			}
		}
	}`)

	info, err := ParseInspectJSON(singleObj)
	if err != nil {
		t.Fatalf("ParseInspectJSON object failed: %v", err)
	}
	if info.Name != "redis-1-redis-1" || !info.Running || info.AutoRemove {
		t.Fatalf("unexpected top-level info: %+v", info)
	}
	if len(info.Spec.Ports) != 2 {
		t.Fatalf("expected 2 deduped ports, got %+v", info.Spec.Ports)
	}
	if info.Spec.Ports[0] != (PortSpec{HostIP: "", HostPort: 6379, ContainerPort: 6379, Protocol: "tcp"}) {
		t.Fatalf("expected dual-stack 6379 collapsed to empty HostIP, got %+v", info.Spec.Ports[0])
	}
	if info.Spec.Ports[1] != (PortSpec{HostIP: "127.0.0.1", HostPort: 18080, ContainerPort: 8080, Protocol: "tcp"}) {
		t.Fatalf("unexpected explicit 127.0.0.1 port: %+v", info.Spec.Ports[1])
	}
	if len(info.Spec.Networks) != 2 || info.Spec.Networks[0].Network != "redis-1_default" || info.Spec.Networks[0].IPv4 != "172.20.0.5" || info.Spec.Networks[1].Network != "bridge" || info.Spec.Networks[1].IPv4 != "" {
		t.Fatalf("unexpected networks: %+v", info.Spec.Networks)
	}
	if len(info.Spec.Mounts) != 2 || info.Spec.Mounts[0].Type != "volume" || info.Spec.Mounts[0].Source != "redis_vol" || info.Spec.Mounts[1].ReadOnly != true {
		t.Fatalf("unexpected mounts: %+v", info.Spec.Mounts)
	}
	if len(info.Spec.ExtraHosts) != 2 || info.Spec.ExtraHosts[1] != (ExtraHostSpec{Hostname: "v6host", IP: "2001:db8::1"}) {
		t.Fatalf("unexpected extra hosts: %+v", info.Spec.ExtraHosts)
	}

	// Also supports CLI JSON array output
	arrRaw := append(append([]byte("["), singleObj...), ']')
	arrInfo, err := ParseInspectJSON(arrRaw)
	if err != nil {
		t.Fatalf("ParseInspectJSON array failed: %v", err)
	}
	if !reflect.DeepEqual(info, arrInfo) {
		t.Fatalf("array parse differed from object parse")
	}
}

func TestBuildRunArgs(t *testing.T) {
	spec := ContainerCreateSpec{
		Name:  "demo",
		Image: "alpine:3.20",
		Ports: []PortSpec{
			{HostIP: "", HostPort: 6379, ContainerPort: 6379, Protocol: "tcp"},
			{HostIP: "::1", HostPort: 8080, ContainerPort: 80, Protocol: "tcp"},
		},
		Networks: []NetworkSpec{
			{Network: "net-a", IPv4: "10.0.0.2"},
			{Network: "net-b", IPv4: "10.0.1.2"},
		},
		Entrypoint: []string{"/bin/sh", "-c"},
		Command:    []string{"echo ok"},
		Resources: ResourcesSpec{
			MemoryBytes: 512 * 1024, // < 1 MiB -> ignored
		},
		Labels:        map[string]string{"b": "2", "a": "1"},
		RestartPolicy: RestartPolicySpec{Name: "unless-stopped"},
	}

	args, extraNets, err := buildRunArgs(spec)
	if err != nil {
		t.Fatalf("buildRunArgs failed: %v", err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--name demo",
		"-p 6379:6379/tcp",
		"-p [::1]:8080:80/tcp",
		"--network net-a --ip 10.0.0.2",
		"--entrypoint /bin/sh",
		"-l a=1 -l b=2",
		"--restart unless-stopped",
		"alpine:3.20 -c echo ok",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected %q in args %q", want, joined)
		}
	}
	if strings.Contains(joined, " -m ") {
		t.Fatalf("expected sub-1MiB memory to be omitted, got %q", joined)
	}
	if len(extraNets) != 1 || extraNets[0].Network != "net-b" {
		t.Fatalf("expected extra network net-b, got %+v", extraNets)
	}

	if _, _, err := buildRunArgs(ContainerCreateSpec{Image: "-bad"}); err == nil {
		t.Fatalf("expected error for leading-dash image")
	}
	if _, _, err := buildRunArgs(ContainerCreateSpec{Name: "bad name", Image: "alpine"}); err == nil {
		t.Fatalf("expected error for invalid container name")
	}
}

func TestValidateSafeDockerPurgeDirAndMounts(t *testing.T) {
	for _, bad := range []string{"", "/", "/opt", "/opt/panel", "/var/lib/panel", "/var/lib", "/var/run", "/media", "/mnt", "/srv", "/data", "/etc/../tmp"} {
		if _, err := validateSafeDockerPurgeDir(bad); err == nil {
			t.Fatalf("expected error for broad/unsafe docker purge dir %q", bad)
		}
	}

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".hidden"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".hidden", "data.db"), []byte("db"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.yml"), []byte("a: 1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := removeDockerDirEntries(dir); err != nil {
		t.Fatalf("removeDockerDirEntries: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("expected dir to persist: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected empty dir, got %d entries", len(entries))
	}

	symTarget := t.TempDir()
	symPath := filepath.Join(dir, "sym")
	if err := os.Symlink(symTarget, symPath); err == nil {
		if err := removeDockerDirEntries(symPath); err == nil {
			t.Fatalf("expected symlink refusal")
		}
	}

	// validatePurgeMounts rules
	baseSpec := ContainerCreateSpec{
		Mounts: []MountSpec{
			{Type: "bind", Source: "/opt/myapp/config", Target: "/config", ReadOnly: false},
			{Type: "bind", Source: "/opt/myapp/ro", Target: "/ro", ReadOnly: true},
			{Type: "bind", Source: "/var/run/docker.sock", Target: "/var/run/docker.sock", ReadOnly: false},
			{Type: "volume", Source: "myapp-data", Target: "/data", ReadOnly: false},
			{Type: "bind", Source: "/opt/panel", Target: "/panel", ReadOnly: false},
		},
	}

	okSpec := baseSpec
	okSpec.PurgeMounts = []string{"/opt/myapp/config/", "myapp-data", "myapp-data"}
	binds, vols, err := validatePurgeMounts(okSpec)
	if err != nil {
		t.Fatalf("expected valid purge mounts, got err=%v", err)
	}
	if len(binds) != 1 || binds[0] != "/opt/myapp/config" || len(vols) != 1 || vols[0] != "myapp-data" {
		t.Fatalf("unexpected binds=%v vols=%v", binds, vols)
	}

	for _, badSrc := range []string{"/opt/myapp/ro", "/opt/unmatched", "/opt/panel"} {
		s := baseSpec
		s.PurgeMounts = []string{badSrc}
		if _, _, err := validatePurgeMounts(s); err == nil {
			t.Fatalf("expected error purging mount %q", badSrc)
		}
	}
}

package tools

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestQBManifestCompleteness(t *testing.T) {
	if len(QBManifest) != 34 {
		t.Fatalf("expected 34 manifest entries, got %d", len(QBManifest))
	}
	seen := map[string]bool{}
	versions := map[string]bool{}
	pairs := map[string]bool{}

	for _, e := range QBManifest {
		if e.Arch != "amd64" && e.Arch != "arm64" {
			t.Fatalf("unexpected arch %q for %s %s", e.Arch, e.QBVersion, e.LTVersion)
		}
		switch e.Family {
		case "legacy_41", "classic_pbkdf2", "modern_pbkdf2":
		default:
			t.Fatalf("unexpected family %q", e.Family)
		}
		if len(e.SHA256) != 64 {
			t.Fatalf("invalid SHA256 length for %s %s %s: %d (%q)", e.QBVersion, e.LTVersion, e.Arch, len(e.SHA256), e.SHA256)
		}
		for _, c := range e.SHA256 {
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				t.Fatalf("non-hex char %q in SHA256 %s", c, e.SHA256)
			}
		}
		k := e.QBVersion + "|" + e.LTVersion + "|" + e.Arch
		if seen[k] {
			t.Fatalf("duplicate manifest entry: %s", k)
		}
		seen[k] = true
		versions[e.QBVersion] = true
		pairs[e.QBVersion+"|"+e.LTVersion] = true
	}

	if len(versions) != 10 {
		t.Fatalf("expected 10 qBittorrent versions, got %d", len(versions))
	}
	if len(pairs) != 17 {
		t.Fatalf("expected 17 (qb, libtorrent) pairs, got %d", len(pairs))
	}
	for _, arch := range []string{"amd64", "arm64"} {
		e, ok := LookupManifest(DefaultQBVersion, DefaultLTVersion, arch)
		if !ok {
			t.Fatalf("missing default %s/%s for %s", DefaultQBVersion, DefaultLTVersion, arch)
		}
		if e.Family != "classic_pbkdf2" {
			t.Fatalf("expected default 4.3.9 family classic_pbkdf2, got %s", e.Family)
		}
	}
}

func TestHashQBPassword(t *testing.T) {
	legacy, err := HashQBPassword("legacy_41", "secret123")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(legacy, `WebUI\Password_ha1=@ByteArray(`) || !strings.HasSuffix(legacy, ")") {
		t.Fatalf("unexpected legacy format: %s", legacy)
	}
	hexPart := strings.TrimSuffix(strings.TrimPrefix(legacy, `WebUI\Password_ha1=@ByteArray(`), ")")
	if len(hexPart) != 32 {
		t.Fatalf("expected 32 hex MD5, got %d (%s)", len(hexPart), hexPart)
	}

	p1, err := HashQBPassword("classic_pbkdf2", "secret123")
	if err != nil {
		t.Fatal(err)
	}
	p2, err := HashQBPassword("modern_pbkdf2", "secret123")
	if err != nil {
		t.Fatal(err)
	}
	if p1 == p2 {
		t.Fatalf("expected random salts to produce distinct hashes")
	}
	if !strings.HasPrefix(p1, `WebUI\Password_PBKDF2="@ByteArray(`) || !strings.HasSuffix(p1, `)"`) {
		t.Fatalf("unexpected pbkdf2 format: %s", p1)
	}
	inner := strings.TrimSuffix(strings.TrimPrefix(p1, `WebUI\Password_PBKDF2="@ByteArray(`), `)"`)
	parts := strings.Split(inner, ":")
	if len(parts) != 2 {
		t.Fatalf("expected salt:dk, got %s", inner)
	}
	salt, err := base64.StdEncoding.DecodeString(parts[0])
	if err != nil || len(salt) != 16 {
		t.Fatalf("expected 16-byte salt, got %d err=%v", len(salt), err)
	}
	dk, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil || len(dk) != 64 {
		t.Fatalf("expected 64-byte dk, got %d err=%v", len(dk), err)
	}
}

func TestRenderQBConfig(t *testing.T) {
	opts := QBInstallOpts{
		WebPort:      8080,
		IncomingPort: 6881,
		Username:     "admin",
		DownloadDir:  "/opt/qbittorrent/downloads",
		CacheMiB:     256,
	}

	c41 := RenderQBConfig("legacy_41", "4.1.9.1", opts, `WebUI\Password_ha1=@ByteArray(abc)`)
	if !strings.Contains(c41, "[LegalNotice]\nAccepted=true") || !strings.Contains(c41, "[Preferences]") || !strings.Contains(c41, "HostHeaderValidation=false") {
		t.Fatalf("bad 4.1.9.1 config:\n%s", c41)
	}

	c43 := RenderQBConfig("classic_pbkdf2", "4.3.9", opts, `WebUI\Password_PBKDF2="@ByteArray(x:y)"`)
	if !strings.Contains(c43, "[LegalNotice]\nAccepted=true") || !strings.Contains(c43, "[Preferences]") || !strings.Contains(c43, `Downloads\DiskWriteCacheSize=256`) {
		t.Fatalf("bad 4.3.9 config:\n%s", c43)
	}

	c52 := RenderQBConfig("modern_pbkdf2", "5.2.4", opts, `WebUI\Password_PBKDF2="@ByteArray(x:y)"`)
	if !strings.Contains(c52, "[Application]") || !strings.Contains(c52, "[BitTorrent]") || !strings.Contains(c52, "[Preferences]") {
		t.Fatalf("bad 5.2.4 config:\n%s", c52)
	}

	c53 := RenderQBConfig("modern_pbkdf2", "5.3.1", opts, `WebUI\Password_PBKDF2="@ByteArray(x:y)"`)
	if !strings.Contains(c53, "[WebUI]\nEnabled=true\nPort=8080\nUsername=admin\nPassword_PBKDF2=") {
		t.Fatalf("bad 5.3.1 config:\n%s", c53)
	}
}

func TestValidateInputs(t *testing.T) {
	// Default fill for qBittorrent
	var qb QBInstallOpts
	entry, err := ValidateQBInstall(&qb, "amd64")
	if err != nil {
		t.Fatalf("unexpected error on defaults: %v", err)
	}
	if entry.QBVersion != "4.3.9" || entry.LTVersion != "v1.2.20" {
		t.Fatalf("expected 4.3.9 / v1.2.20, got %s / %s", entry.QBVersion, entry.LTVersion)
	}

	// Reject bad ports / collisions / unknown version / bad username / traversal path
	badQB := []QBInstallOpts{
		{QBVersion: "9.9.9", LTVersion: "v1.2.20"},
		{QBVersion: "4.3.9", LTVersion: "v1.2.20", WebPort: 80},
		{QBVersion: "4.3.9", LTVersion: "v1.2.20", WebPort: 8080, IncomingPort: 8080},
		{QBVersion: "4.3.9", LTVersion: "v1.2.20", Username: "bad user"},
		{QBVersion: "4.3.9", LTVersion: "v1.2.20", DownloadDir: "/"},
		{QBVersion: "4.3.9", LTVersion: "v1.2.20", DownloadDir: "/opt/../etc"},
		{QBVersion: "4.3.9", LTVersion: "v1.2.20", DownloadDir: "/opt"},
	}
	for i, tc := range badQB {
		copyTC := tc
		if _, err := ValidateQBInstall(&copyTC, "amd64"); err == nil {
			t.Fatalf("case %d: expected validation error for %+v", i, tc)
		}
	}

	// Vertex defaults and rejections
	var v VertexInstallOpts
	if err := ValidateVertexInstall(&v); err != nil {
		t.Fatalf("unexpected vertex default error: %v", err)
	}
	if v.ContainerName != "vertex" || v.Image != DefaultVertexImage || v.Port != 3000 {
		t.Fatalf("unexpected vertex defaults: %+v", v)
	}
	badV := []VertexInstallOpts{
		{ContainerName: "bad name"},
		{Port: 443},
		{DataDir: "/etc"},
		{DataDir: "/opt/../var"},
		{RestoreZipURL: "file:///etc/passwd"},
		{Image: "lswl/vertex:stable;rm -rf /"},
	}
	for i, tc := range badV {
		copyTC := tc
		if err := ValidateVertexInstall(&copyTC); err == nil {
			t.Fatalf("vertex case %d: expected validation error for %+v", i, tc)
		}
	}
}

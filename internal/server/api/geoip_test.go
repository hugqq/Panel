package api

import "testing"

func TestNormalizeGeoProvider(t *testing.T) {
	cases := map[string]string{
		"":          "ipinfo",
		"  ":        "ipinfo",
		"ipinfo":    "ipinfo",
		"ipinfo.io": "ipinfo",
		"none":      "none",
		"ip-api":    "ip-api",
		"geojs":     "geojs",
		"unknown":   "",
	}
	for in, want := range cases {
		if got := normalizeGeoProvider(in); got != want {
			t.Fatalf("normalizeGeoProvider(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestIsPublicRoutableIP(t *testing.T) {
	for _, valid := range []string{"51.89.43.202", "94.249.163.110", "[189.24.108.212]:443", "2606:4700::1"} {
		if ip, ok := isPublicRoutableIP(valid); !ok || ip == "" {
			t.Fatalf("expected public IP %q accepted, got (%q, %v)", valid, ip, ok)
		}
	}
	for _, invalid := range []string{"", "localhost", "127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "100.64.0.1", "192.0.2.1", "198.51.100.1", "203.0.113.88"} {
		if ip, ok := isPublicRoutableIP(invalid); ok {
			t.Fatalf("expected non-public/reserved IP %q rejected, got %q", invalid, ip)
		}
	}
}

func TestParseGeoIPResponse(t *testing.T) {
	if cc, cn := parseGeoIPResponse("ipinfo", []byte(`{"ip":"51.89.43.202","country":"fr"}`)); cc != "FR" || cn != "FR" {
		t.Fatalf("ipinfo parse got (%q,%q), want (FR,FR)", cc, cn)
	}
	if cc, cn := parseGeoIPResponse("ip-api", []byte(`{"status":"success","countryCode":"de","country":"Germany"}`)); cc != "DE" || cn != "Germany" {
		t.Fatalf("ip-api parse got (%q,%q), want (DE,Germany)", cc, cn)
	}
	if cc, _ := parseGeoIPResponse("ip-api", []byte(`{"status":"fail","countryCode":"US"}`)); cc != "" {
		t.Fatalf("expected failed ip-api status to be rejected, got %q", cc)
	}
	if cc, cn := parseGeoIPResponse("geojs", []byte(`{"country":"br","name":"Brazil"}`)); cc != "BR" || cn != "Brazil" {
		t.Fatalf("geojs parse got (%q,%q), want (BR,Brazil)", cc, cn)
	}
	if cc, _ := parseGeoIPResponse("ipinfo", []byte(`{"country":"XX"}`)); cc != "" {
		t.Fatalf("expected XX country code rejected, got %q", cc)
	}
}

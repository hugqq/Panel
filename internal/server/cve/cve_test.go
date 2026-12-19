package cve

import (
	"reflect"
	"testing"
)

func TestSanitizePackages(t *testing.T) {
	got, err := SanitizePackages([]string{"curl", "curl", " openssl ", "", "libssl3:amd64", "g++"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{"curl", "g++", "libssl3:amd64", "openssl"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}

	bad := [][]string{
		{"-bad"},
		{"curl;rm"},
		{"a b"},
		{"../etc"},
		{"$(id)"},
	}
	for _, tc := range bad {
		if _, err := SanitizePackages(tc); err == nil {
			t.Fatalf("expected error for %v", tc)
		}
	}
}

func TestParseAptUpgradable(t *testing.T) {
	sample := `Listing...
apt-utils/stable,stable-security 3.0.4 amd64 [upgradable from: 3.0.3]
base-files/stable 13.8+deb13u8 amd64 [upgradable from: 13.8+deb13u6]
dbus-daemon/stable-security 1.16.6-0+deb13u1 amd64 [upgradable from: 1.16.2-2]
libc6/stable-security 2.41-12+deb13u6 amd64 [upgradable from: 2.41-12+deb13u3]
`
	sec, total := ParseAptUpgradable(sample)
	if total != 4 {
		t.Fatalf("expected total=4, got %d", total)
	}
	if len(sec) != 3 {
		t.Fatalf("expected 3 security updates, got %d (%+v)", len(sec), sec)
	}
	if sec[0].Package != "apt-utils" || sec[0].CurrentVersion != "3.0.3" || sec[0].CandidateVersion != "3.0.4" {
		t.Fatalf("unexpected first security update: %+v", sec[0])
	}
	if sec[1].Package != "dbus-daemon" || sec[2].Package != "libc6" {
		t.Fatalf("unexpected security update order: %+v", sec)
	}
}

func TestParseAptPolicy(t *testing.T) {
	sample := `curl:
  Installed: 8.14.1-2+deb13u7
  Candidate: 8.14.1-2+deb13u7
  Version table:
 *** 8.14.1-2+deb13u7 500
libc6:
  Installed: 2.41-12+deb13u3
  Candidate: 2.41-12+deb13u6
`
	pol := ParseAptPolicy(sample)
	if pol["curl"] != [2]string{"8.14.1-2+deb13u7", "8.14.1-2+deb13u7"} {
		t.Fatalf("unexpected curl policy: %v", pol["curl"])
	}
	if pol["libc6"] != [2]string{"2.41-12+deb13u3", "2.41-12+deb13u6"} {
		t.Fatalf("unexpected libc6 policy: %v", pol["libc6"])
	}
}

func TestMapOSVSeverity(t *testing.T) {
	if got := MapOSVSeverity("unimportant", "HIGH"); got != "UNIMPORTANT" {
		t.Fatalf("expected UNIMPORTANT, got %s", got)
	}
	if got := MapOSVSeverity("medium", ""); got != "MEDIUM" {
		t.Fatalf("expected MEDIUM, got %s", got)
	}
	if got := MapOSVSeverity("", "CRITICAL"); got != "CRITICAL" {
		t.Fatalf("expected CRITICAL, got %s", got)
	}
	if got := MapOSVSeverity("", "MODERATE"); got != "MEDIUM" {
		t.Fatalf("expected MEDIUM for MODERATE, got %s", got)
	}
	if got := MapOSVSeverity("", ""); got != "UNKNOWN" {
		t.Fatalf("expected UNKNOWN, got %s", got)
	}
}

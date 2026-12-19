package process

import (
	"reflect"
	"testing"
)

func TestValidateUnitName(t *testing.T) {
	valid := []string{"nginx.service", "wg-quick@wg0.service", "panel-app-demo.service", "postgresql@16-main.service"}
	for _, u := range valid {
		if err := ValidateUnitName(u); err != nil {
			t.Fatalf("expected valid unit %q, got err=%v", u, err)
		}
	}
	invalid := []string{"", " ", "-bad.service", "nginx;rm -rf /", "a/b.service"}
	for _, u := range invalid {
		if err := ValidateUnitName(u); err == nil {
			t.Fatalf("expected invalid unit %q to fail", u)
		}
	}
}

func TestParseSystemctlUnits(t *testing.T) {
	raw := `panel-server.service loaded active running Panel Server
ssh.service loaded active running OpenSSH Daemon
systemd-udevd.service loaded active running Rule-based Manager
broken-custom.service loaded failed failed Broken Custom Service
`
	uf := ParseUnitFiles(`panel-server.service enabled enabled
ssh.service disabled enabled
broken-custom.service disabled enabled
`)

	curated := ParseSystemctlUnits(raw, uf, false, "", "all")
	if len(curated) != 2 {
		t.Fatalf("expected 2 curated units, got %d (%+v)", len(curated), curated)
	}
	if !curated[0].Enabled || curated[1].Enabled {
		t.Fatalf("expected panel-server enabled and ssh disabled, got %+v", curated)
	}

	failed := ParseSystemctlUnits(raw, uf, true, "", "failed")
	if len(failed) != 1 || failed[0].Name != "broken-custom.service" {
		t.Fatalf("expected failed unit only, got %+v", failed)
	}

	searched := ParseSystemctlUnits(raw, uf, false, "udevd", "all")
	if len(searched) != 1 || searched[0].Name != "systemd-udevd.service" {
		t.Fatalf("expected query to surface matching unit, got %+v", searched)
	}
}

func TestBuildJournalArgsAndFilter(t *testing.T) {
	args, err := BuildJournalArgs(JournalQuery{
		Unit:     "panel-server.service",
		Priority: "err",
		Since:    "1h",
		Lines:    5000, // clamped to 1000
		Reverse:  true,
	})
	if err != nil {
		t.Fatalf("BuildJournalArgs: %v", err)
	}
	want := []string{"--no-pager", "-u", "panel-server.service", "-p", "err", "--since", "-1 hour", "-n", "1000", "-r"}
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("got args=%v, want=%v", args, want)
	}

	if _, err := BuildJournalArgs(JournalQuery{Priority: "bogus"}); err == nil {
		t.Fatalf("expected invalid priority error")
	}
	if _, err := BuildJournalArgs(JournalQuery{Since: "99y"}); err == nil {
		t.Fatalf("expected invalid since error")
	}

	filtered := FilterJournalLines("line one ERROR foo\nline two info ok\nline three error bar", "ERROR")
	wantLines := "line one ERROR foo\nline three error bar"
	if filtered != wantLines {
		t.Fatalf("FilterJournalLines got %q, want %q", filtered, wantLines)
	}
}

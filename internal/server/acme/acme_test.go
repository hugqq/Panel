package acme

import (
	"testing"
	"time"
)

func TestIsDueForRenewal(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC).Unix()

	if IsDueForRenewal(0, 0, now) {
		t.Fatalf("notAfter=0 should not be due")
	}
	if !IsDueForRenewal(now-80*86400, now-60, now) {
		t.Fatalf("already expired cert must be due")
	}

	// 90-day cert
	nb90 := now - 45*86400
	if IsDueForRenewal(nb90, now+45*86400, now) {
		t.Fatalf("90d cert with 45d left should not be due")
	}
	if !IsDueForRenewal(now-70*86400, now+20*86400, now) {
		t.Fatalf("90d cert with 20d left should be due")
	}

	// 6-day short-lived cert (renews within 3 days)
	if IsDueForRenewal(now-1*86400, now+5*86400, now) {
		t.Fatalf("6d cert with 5d left should not be due yet")
	}
	if !IsDueForRenewal(now-4*86400, now+2*86400, now) {
		t.Fatalf("6d cert with 2d left should be due")
	}
	if !IsDueForRenewal(now-11*43200, now+43200, now) {
		t.Fatalf("6d cert with 12h left should be due")
	}
}

package sshguard

import (
	"testing"

	"panel/internal/provider"
)

func TestSSHGuardIsMockDriver(t *testing.T) {
	if !isMockDriver("nftables (mock)") {
		t.Fatalf("expected 'nftables (mock)' to be detected as mock driver")
	}
	if !isMockDriver("mock") {
		t.Fatalf("expected 'mock' to be detected as mock driver")
	}
	if isMockDriver("nftables") || isMockDriver("ufw") {
		t.Fatalf("expected real firewall drivers not to be detected as mock")
	}
	drv, _, _, _ := provider.NewMock(t.TempDir()).FirewallStatus()
	if !isMockDriver(drv) {
		t.Fatalf("expected provider.NewMock FirewallStatus driver %q to be detected as mock", drv)
	}
}

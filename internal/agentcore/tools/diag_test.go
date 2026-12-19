package tools

import (
	"context"
	"net"
	"testing"
)

func TestValidateDiagTarget(t *testing.T) {
	valid := []string{"1.1.1.1", "::1", "github.com", "2001:db8::1"}
	for _, tgt := range valid {
		if _, err := ValidateDiagTarget(tgt); err != nil {
			t.Fatalf("expected valid target %q, got %v", tgt, err)
		}
	}
	invalid := []string{"", "   ", "-c", "1.1.1.1;id", "foo..bar", "host name"}
	for _, tgt := range invalid {
		if _, err := ValidateDiagTarget(tgt); err == nil {
			t.Fatalf("expected invalid target %q to fail", tgt)
		}
	}
}

func TestRunDiagTCPingAndValidation(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	res := RunDiag(context.Background(), DiagRequest{
		Type:       "tcping",
		Target:     "127.0.0.1",
		Port:       port,
		Count:      2,
		TimeoutSec: 2,
	})
	if !res.OK || res.Tool != "go-tcping" {
		t.Fatalf("expected tcping OK against %d, got %+v", port, res)
	}

	badPort := RunDiag(context.Background(), DiagRequest{Type: "tcping", Target: "127.0.0.1", Port: 0})
	if badPort.OK {
		t.Fatalf("expected tcping with port 0 to fail")
	}

	badDNS := RunDiag(context.Background(), DiagRequest{Type: "dns", Target: "example.com", RecordType: "BOGUS"})
	if badDNS.OK {
		t.Fatalf("expected unsupported DNS record type to fail")
	}
}

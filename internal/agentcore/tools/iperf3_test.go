package tools

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestValidateIperf3ServerReq(t *testing.T) {
	req := Iperf3ServerToggleReq{Enabled: true}
	if err := ValidateIperf3ServerReq(&req); err != nil {
		t.Fatalf("unexpected error for defaults: %v", err)
	}
	if req.TargetType != "local" || req.TargetID != "local" || req.Port != DefaultIperf3Port || req.AutoFirewall == nil || !*req.AutoFirewall {
		t.Fatalf("unexpected normalized defaults: %+v", req)
	}

	badPort := Iperf3ServerToggleReq{TargetType: "local", Port: 80}
	if err := ValidateIperf3ServerReq(&badPort); err == nil {
		t.Fatalf("expected error for privileged port 80")
	}

	missingID := Iperf3ServerToggleReq{TargetType: "node", Enabled: true}
	if err := ValidateIperf3ServerReq(&missingID); err == nil {
		t.Fatalf("expected error when node target_id is missing")
	}

	badType := Iperf3ServerToggleReq{TargetType: "ssh_custom"}
	if err := ValidateIperf3ServerReq(&badType); err == nil {
		t.Fatalf("expected error for unsupported target_type")
	}
}

func TestValidateIperf3StartReq(t *testing.T) {
	req := Iperf3StartReq{
		PeerType: "custom",
		PeerHost: " [2001:db8::1] ",
	}
	if err := ValidateIperf3StartReq(&req); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if req.PeerHost != "2001:db8::1" || req.PeerPort != DefaultIperf3Port || req.Options.Protocol != "tcp" || req.Options.Direction != "both" || req.Options.Duration != 10 || req.Options.Parallel != 1 {
		t.Fatalf("unexpected normalized request: %+v", req)
	}

	udpReq := Iperf3StartReq{
		PeerType: "custom",
		PeerHost: "speed.example.com",
		Options: Iperf3Options{
			Protocol:  "udp",
			Direction: "both",
			Duration:  15,
			Parallel:  4,
		},
	}
	if err := ValidateIperf3StartReq(&udpReq); err != nil {
		t.Fatalf("unexpected udp error: %v", err)
	}
	if udpReq.Options.Bitrate != "100M" {
		t.Fatalf("expected default UDP bitrate 100M, got %q", udpReq.Options.Bitrate)
	}

	badHosts := []string{"1.1.1.1;id", "-c", "host name", ""}
	for _, h := range badHosts {
		r := Iperf3StartReq{PeerType: "custom", PeerHost: h}
		if err := ValidateIperf3StartReq(&r); err == nil {
			t.Fatalf("expected error for unsafe/empty host %q", h)
		}
	}

	badDuration := Iperf3StartReq{PeerType: "custom", PeerHost: "1.1.1.1", Options: Iperf3Options{Duration: 120}}
	if err := ValidateIperf3StartReq(&badDuration); err == nil {
		t.Fatalf("expected error for duration > 60")
	}

	badBitrate := Iperf3StartReq{PeerType: "custom", PeerHost: "1.1.1.1", Options: Iperf3Options{Protocol: "udp", Bitrate: "100M;id"}}
	if err := ValidateIperf3StartReq(&badBitrate); err == nil {
		t.Fatalf("expected error for unsafe udp bitrate")
	}

	pubReq := Iperf3StartReq{
		PeerType:    "public",
		PeerHost:    "fra.speedtest.clouvider.net",
		PeerPort:    5202,
		PeerPortMin: 5200,
		PeerPortMax: 5209,
	}
	if err := ValidateIperf3StartReq(&pubReq); err != nil {
		t.Fatalf("unexpected public peer error: %v", err)
	}

	badRange := Iperf3StartReq{
		PeerType:    "public",
		PeerHost:    "fra.speedtest.clouvider.net",
		PeerPort:    5200,
		PeerPortMin: 5000,
		PeerPortMax: 5200,
	}
	if err := ValidateIperf3StartReq(&badRange); err == nil {
		t.Fatalf("expected error for port range > 100")
	}
}

func TestParseIperf3PhaseJSON(t *testing.T) {
	tcpRaw := []byte(`{
		"intervals": [
			{"sum": {"start": 0, "end": 1, "seconds": 1, "bytes": 125000000, "bits_per_second": 1000000000, "retransmits": 2}}
		],
		"end": {
			"sum_sent": {"seconds": 10, "bytes": 1250000000, "bits_per_second": 1000000000, "retransmits": 5},
			"sum_received": {"seconds": 10, "bytes": 1240000000, "bits_per_second": 992000000}
		}
	}`)
	tcpRes := ParseIperf3PhaseJSON("upload", "tcp", tcpRaw)
	if tcpRes.Error != "" || tcpRes.SenderBPS != 1000000000 || tcpRes.ReceiverBPS != 992000000 || tcpRes.Retransmits != 5 || len(tcpRes.Intervals) != 1 {
		t.Fatalf("unexpected TCP parse result: %+v", tcpRes)
	}

	udpRaw := []byte(`{
		"end": {
			"sum": {"seconds": 10, "bytes": 125000000, "bits_per_second": 100000000, "jitter_ms": 0.42, "lost_packets": 3, "packets": 10000, "lost_percent": 0.03}
		}
	}`)
	udpRes := ParseIperf3PhaseJSON("download", "udp", udpRaw)
	if udpRes.Error != "" || udpRes.ReceiverBPS != 100000000 || udpRes.JitterMs != 0.42 || udpRes.LostPackets != 3 || udpRes.LostPercent != 0.03 {
		t.Fatalf("unexpected UDP parse result: %+v", udpRes)
	}

	errRaw := []byte(`{"error": "unable to connect to server: Connection refused"}`)
	errRes := ParseIperf3PhaseJSON("upload", "tcp", errRaw)
	if !strings.Contains(errRes.Error, "Connection refused") || !strings.Contains(errRes.Error, "防火墙") {
		t.Fatalf("expected friendly connection hint, got %q", errRes.Error)
	}
}

func TestParseIperf3ServerStatus(t *testing.T) {
	raw := `some prefix
<<<PANEL_IPERF3_STATUS>>>
installed=1
version=iperf 3.18 (cJSON 1.7.15)
running=1
enabled=1
port=5209
pid=4321
uptime=12m
managed_by=systemd
<<<PANEL_IPERF3_STATUS_END>>>
`
	st, ok := ParseIperf3ServerStatus(raw, 5201)
	if !ok {
		t.Fatalf("expected parse success")
	}
	if !st.Installed || !st.Running || !st.Enabled || st.Port != 5209 || st.PID != 4321 || st.Uptime != "12m" || st.ManagedBy != "systemd" {
		t.Fatalf("unexpected parsed status: %+v", st)
	}
}

func TestIperf3StreamCollectorAndBundle(t *testing.T) {
	const token = "tok123"
	var visible strings.Builder
	c := NewIperf3StreamCollector(token, func(chunk string) {
		visible.WriteString(chunk)
	})

	payload := `{"end":{"sum_sent":{"seconds":5,"bytes":5000000,"bits_per_second":8000000},"sum_received":{"seconds":5,"bytes":5000000,"bits_per_second":8000000}}}`
	b64 := base64.StdEncoding.EncodeToString([]byte(payload))
	stream := "[panel-iperf3] running upload...\n" +
		"<<<PANEL_IPERF3_BUNDLE_BEGIN:" + token + ">>>\n" +
		"<<<PANEL_IPERF3_FILE:" + token + ":upload.json>>>\n" +
		b64 + "\n" +
		"<<<PANEL_IPERF3_FILE_END:" + token + ":upload.json>>>\n" +
		"<<<PANEL_IPERF3_BUNDLE_END:" + token + ">>>\n"

	c.WriteChunk([]byte(stream[:25]))
	c.WriteChunk([]byte(stream[25:]))
	c.Flush()

	if strings.Contains(visible.String(), b64) {
		t.Fatalf("base64 payload leaked into visible log")
	}
	if !strings.Contains(visible.String(), "[panel-iperf3] running upload...") {
		t.Fatalf("missing visible log line: %q", visible.String())
	}

	files := ParseIperf3Bundle(c.BundleRaw(), token)
	status, sum, res, errMsg := BuildIperf3Result(Iperf3Options{Protocol: "tcp", Direction: "upload", Duration: 5, Parallel: 1}, files, false)
	if status != "done" || errMsg != "" || res.Upload == nil || sum.UploadBPS != 8000000 || !strings.Contains(sum.Headline, "8.00 Mbps") {
		t.Fatalf("unexpected result: status=%s err=%q sum=%+v res=%+v", status, errMsg, sum, res)
	}
}

func TestBuildIperf3Scripts(t *testing.T) {
	srvOn := BuildIperf3ServerToggleScript(true, 5205, true)
	for _, want := range []string{
		"iperf3 iperf3/start_daemon boolean false",
		"systemctl disable --now iperf3",
		"/etc/systemd/system/panel-iperf3.service",
		"ExecStart=${BIN} -s -p ${PORT}",
		"PORT=5205",
		"emit_iperf3_status",
	} {
		if !strings.Contains(srvOn, want) {
			t.Fatalf("server toggle script missing %q", want)
		}
	}

	cli := BuildIperf3ClientScript("203.0.113.10", 5205, 5200, 5209, Iperf3Options{
		Protocol:  "udp",
		Direction: "both",
		Duration:  12,
		Parallel:  2,
		Bitrate:   "200M",
		IPVersion: "ipv4",
	}, "tk_abc")
	for _, want := range []string{
		"HOST='203.0.113.10'",
		"PORT=5205",
		"CANDIDATE_PORTS=(5205 5200 5201 5202 5203 5204 5206 5207 5208 5209)",
		"DUR=12",
		"PAR=2",
		"BITRATE='200M'",
		"retrying next port...",
		`run_phase "upload" "0"`,
		`run_phase "download" "1"`,
		"PANEL_IPERF3_BUNDLE_BEGIN",
	} {
		if !strings.Contains(cli, want) {
			t.Fatalf("client script missing %q", want)
		}
	}
}

func TestDefaultIperf3PublicNodes(t *testing.T) {
	nodes := DefaultIperf3PublicNodes()
	if len(nodes) != 20 {
		t.Fatalf("expected 20 default public nodes, got %d", len(nodes))
	}
	seenID := map[string]bool{}
	seenHost := map[string]bool{}
	for _, n := range nodes {
		if seenID[n.ID] || seenHost[n.Host] {
			t.Fatalf("duplicate node id or host: %+v", n)
		}
		seenID[n.ID] = true
		seenHost[n.Host] = true
		if _, err := ValidateIperf3Host(n.Host); err != nil {
			t.Fatalf("invalid host %q: %v", n.Host, err)
		}
		if IsDisallowedPublicHost(n.Host) {
			t.Fatalf("builtin node %q should not be disallowed", n.Host)
		}
		if n.PortMin < 1024 || n.PortMax < n.PortMin || n.HealthyPort != n.PortMin {
			t.Fatalf("invalid port config in %+v", n)
		}
	}
}

func TestIsDisallowedPublicHost(t *testing.T) {
	for _, bad := range []string{"127.0.0.1", "10.0.0.1", "100.64.0.1", "169.254.169.254", "192.168.1.1", "::1", "localhost", "mybox.local"} {
		if !IsDisallowedPublicHost(bad) {
			t.Fatalf("expected %q to be disallowed", bad)
		}
	}
	for _, good := range []string{"1.1.1.1", "fra.speedtest.clouvider.net"} {
		if IsDisallowedPublicHost(good) {
			t.Fatalf("expected %q to be allowed", good)
		}
	}
}

func TestParseIperf3PortRangeAndFeed(t *testing.T) {
	if p1, p2, ok := ParseIperf3PortRange("5200-5209"); !ok || p1 != 5200 || p2 != 5209 {
		t.Fatalf("unexpected range parse: %d..%d ok=%v", p1, p2, ok)
	}
	if p1, p2, ok := ParseIperf3PortRange("5201"); !ok || p1 != 5201 || p2 != 5201 {
		t.Fatalf("unexpected single parse: %d..%d ok=%v", p1, p2, ok)
	}
	if _, _, ok := ParseIperf3PortRange("5210-5200"); ok {
		t.Fatalf("expected invalid reversed range")
	}

	rawFeed := []byte(`[
		{"IP/HOST": "127.0.0.1", "PORT": "5201", "CONTINENT": "Europe", "COUNTRY": "DE", "SITE": "Local", "PROVIDER": "Bad"},
		{"IP/HOST": "192.168.1.10", "PORT": "5201", "CONTINENT": "Europe", "COUNTRY": "DE", "SITE": "LAN", "PROVIDER": "Bad"},
		{"IP/HOST": "fra.speedtest.clouvider.net", "PORT": "5200-5209", "CONTINENT": "Europe", "COUNTRY": "DE", "SITE": "Frankfurt", "PROVIDER": "Clouvider"},
		{"IP/HOST": "sgp.proof.ovh.net", "PORT": "5201-5210", "CONTINENT": "Asia", "COUNTRY": "SG", "SITE": "Singapore", "PROVIDER": "OVH"},
		{"IP/HOST": "160.242.19.254", "PORT": "9210-9240", "CONTINENT": "Africa", "COUNTRY": "AO", "SITE": "Luanda", "PROVIDER": "Paratus"}
	]`)
	parsed, err := ParseIperf3FeedJSON(rawFeed)
	if err != nil {
		t.Fatalf("ParseIperf3FeedJSON failed: %v", err)
	}
	if len(parsed) != 2 {
		t.Fatalf("expected 2 filtered AP/EU/NA public nodes, got %d: %+v", len(parsed), parsed)
	}
	if parsed[0].RegionCode != "EU" || parsed[1].RegionCode != "AP" {
		t.Fatalf("unexpected region mapping: %+v", parsed)
	}
}

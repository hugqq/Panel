package tools

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestValidateNodeQualityRequest(t *testing.T) {
	// Reject zero modules
	err := ValidateNodeQualityRequest(&NodeQualityStartReq{
		TargetType: "local",
		Options:    NodeQualityOptions{},
	})
	if err == nil {
		t.Fatal("expected error when no module is selected")
	}

	// Reject shell-injection province
	err = ValidateNodeQualityRequest(&NodeQualityStartReq{
		TargetType: "local",
		Options: NodeQualityOptions{
			Backroute:         true,
			BackrouteProvince: "广东;rm -rf /",
		},
	})
	if err == nil {
		t.Fatal("expected error for unsafe backroute_province")
	}

	// Reject command-substitution province
	err = ValidateNodeQualityRequest(&NodeQualityStartReq{
		TargetType: "local",
		Options: NodeQualityOptions{
			Backroute:         true,
			BackrouteProvince: "$(id)",
		},
	})
	if err == nil {
		t.Fatal("expected error for $(id) in backroute_province")
	}

	// Reject invalid hardware_mode
	err = ValidateNodeQualityRequest(&NodeQualityStartReq{
		TargetType: "local",
		Options: NodeQualityOptions{
			Hardware:     true,
			HardwareMode: "extreme",
		},
	})
	if err == nil {
		t.Fatal("expected error for invalid hardware_mode")
	}

	// Reject ssh_custom missing host or password
	err = ValidateNodeQualityRequest(&NodeQualityStartReq{
		TargetType: "ssh_custom",
		SSH:        &NodeQualitySSHInput{Host: "", AuthType: "password", Password: "abc"},
		Options:    NodeQualityOptions{IP: true},
	})
	if err == nil {
		t.Fatal("expected error for empty ssh host")
	}
	err = ValidateNodeQualityRequest(&NodeQualityStartReq{
		TargetType: "ssh_custom",
		SSH:        &NodeQualitySSHInput{Host: "1.2.3.4", AuthType: "password", Password: ""},
		Options:    NodeQualityOptions{IP: true},
	})
	if err == nil {
		t.Fatal("expected error for empty ssh password")
	}

	// Valid request with Chinese province and defaults
	req := &NodeQualityStartReq{
		TargetType: "ssh_custom",
		SSH: &NodeQualitySSHInput{
			Host:     "203.0.113.10",
			AuthType: "password",
			Password: "secret",
		},
		Options: NodeQualityOptions{
			Backroute:         true,
			BackrouteProvince: "广东",
		},
	}
	if err := ValidateNodeQualityRequest(req); err != nil {
		t.Fatalf("unexpected validation error: %v", err)
	}
	if req.Options.HardwareMode != "fast" || req.Options.IPVersion != "auto" || req.Options.Lang != "cn" {
		t.Fatalf("unexpected defaults: %+v", req.Options)
	}
	if req.SSH.Port != 22 || req.SSH.Username != "root" {
		t.Fatalf("unexpected ssh defaults: %+v", req.SSH)
	}
}

func TestBuildNodeQualityScript(t *testing.T) {
	opts := NodeQualityOptions{
		IP:                true,
		Net:               true,
		NetLowData:        true,
		Backroute:         true,
		BackrouteProvince: "上海",
		Hardware:          false,
		IPVersion:         "ipv4",
		Lang:              "en",
		Privacy:           true,
		ShowFullIP:        true,
	}
	script := BuildNodeQualityScript(opts, "tok123")

	for _, want := range []string{
		"mktemp -d /tmp/panel-nq.XXXXXX",
		"trap 'rm -rf \"$workdir\"' EXIT",
		"NQ_TOKEN='tok123'",
		"https://IP.Check.Place",
		"https://Net.Check.Place",
		"'-4'",
		"'-E'",
		"'-p'",
		"'-f'",
		"'-L'",
		"'-R' '上海' '-S' '123'",
		"<<<PANEL_NQ_BUNDLE_BEGIN:${NQ_TOKEN}>>>",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("expected script to contain %q", want)
		}
	}
	if strings.Contains(script, "https://Hardware.Check.Place") {
		t.Fatal("did not expect Hardware.Check.Place when Hardware=false")
	}
	if strings.Contains(script, "'-n'") {
		t.Fatal("did not expect -n flag outside BenchOS")
	}

	hwScript := BuildNodeQualityScript(NodeQualityOptions{
		Hardware:     true,
		HardwareMode: "verbose",
	}, "tok456")
	if !strings.Contains(hwScript, "https://Hardware.Check.Place") || !strings.Contains(hwScript, "'-V'") {
		t.Fatal("expected Hardware.Check.Place with -V flag")
	}
}

func TestNodeQualityBundleAndStreamCollector(t *testing.T) {
	token := "abc999"
	var stages []string
	var visible strings.Builder

	c := NewNodeQualityStreamCollector(token,
		func(mod, state string) {
			stages = append(stages, mod+":"+state)
		},
		func(chunk string) {
			visible.WriteString(chunk)
		},
	)

	b64Host := base64.StdEncoding.EncodeToString([]byte("hostname=test-vps\nos=Debian 12\n"))
	b64IP := base64.StdEncoding.EncodeToString([]byte(`{"Head":{"IP":"1.2.3.4"}}`))

	stream := "\x1b[32m[panel-nq] === START ip ===\x1b[0m\n" +
		"<<<PANEL_NQ_STAGE:abc999:ip:running>>>\n" +
		"Progress 10%\rProgress 100%\n" +
		"<<<PANEL_NQ_STAGE:abc999:ip:done>>>\n" +
		"<<<PANEL_NQ_BUNDLE_BEGIN:abc999>>>\n" +
		"<<<PANEL_NQ_FILE:abc999:host_info.txt>>>\n" +
		b64Host + "\n" +
		"<<<PANEL_NQ_FILE_END:abc999:host_info.txt>>>\n" +
		"<<<PANEL_NQ_FILE:abc999:ip.json>>>\n" +
		b64IP + "\n" +
		"<<<PANEL_NQ_FILE_END:abc999:ip.json>>>\n" +
		"<<<PANEL_NQ_BUNDLE_END:abc999>>>\n"

	// Feed in small chunks to verify line/bundle boundary handling
	for i := 0; i < len(stream); i += 17 {
		end := i + 17
		if end > len(stream) {
			end = len(stream)
		}
		c.WriteChunk([]byte(stream[i:end]))
	}
	c.Flush()

	if len(stages) != 2 || stages[0] != "ip:running" || stages[1] != "ip:done" {
		t.Fatalf("unexpected stages: %v", stages)
	}
	vis := visible.String()
	if strings.Contains(vis, b64Host) || strings.Contains(vis, "PANEL_NQ_STAGE") || strings.Contains(vis, "\x1b[") {
		t.Fatalf("visible log leaked bundle/markers/ANSI: %q", vis)
	}
	if !strings.Contains(vis, "Progress 100%") || strings.Contains(vis, "Progress 10%") {
		t.Fatalf("expected \\r overwrite collapse in visible log: %q", vis)
	}

	files := ParseNodeQualityBundle(c.BundleRaw(), token)
	if string(files["host_info.txt"]) != "hostname=test-vps\nos=Debian 12\n" {
		t.Fatalf("unexpected host_info.txt: %q", string(files["host_info.txt"]))
	}
	if string(files["ip.json"]) != `{"Head":{"IP":"1.2.3.4"}}` {
		t.Fatalf("unexpected ip.json: %q", string(files["ip.json"]))
	}
}

func TestParseNodeQualityReportAndMarkdown(t *testing.T) {
	ipDualStack := []byte(`{
		"Head":{"IP":"203.0.113.5","Time":"2026-12-16","Version":"v1"},
		"Info":{"ASN":"AS174","Organization":"Cogent","Type":"广播IP","City":{"Name":"Tokyo"},"Region":{"Code":"JP","Name":"Japan"},"RegisteredRegion":{"Code":"US","Name":"United States"}},
		"Score":{"IPQS":"25","SCAMALYTICS":"10","ipapi":"null"},
		"Factor":{"Proxy":{"IPQS":false,"IP2LOCATION":true},"VPN":{"IPQS":false},"CountryCode":{"IPQS":"JP","IPinfo":"JP"}},
		"Media":{"Netflix":{"Status":"Yes","Region":"JP","Type":"Native"},"ChatGPT":{"Status":"No","Region":"null","Type":"null"}},
		"Mail":{"Port25":false,"Gmail":false,"DNSBlacklist":{"Total":100,"Clean":98,"Marked":2,"Blacklisted":0}}
	}{
		"Head":{"IP":"2001:db8::1","Time":"2026-12-16","Version":"v1"},
		"Info":{"ASN":"AS174","Organization":"Cogent","Type":"原生IP","Region":{"Code":"JP","Name":"Japan"}},
		"Score":{"IPQS":"5"},
		"Factor":{},
		"Media":{"Netflix":{"Status":"Yes","Region":"JP","Type":"Native"}},
		"Mail":{"Port25":null}
	}`)

	netJSON := []byte(`{
		"Head":{"IP":"203.0.113.5","Time":"2026-12-16","Version":"v1"},
		"BGP":{"ASN":"174","Organization":"Cogent","IXCount":12,"UpstreamsCount":2,"PeersCount":50},
		"Local":{"TCPCongestionControl":"bbr","QueueDiscipline":"fq","NATDescribe":"Public IP"},
		"Connectivity":[{"ID":1,"ASN":174,"Org":"Cogent","IsTarget":true,"IsTier1":true,"IsUpstream":false}],
		"Delay":[
			{"Code":"BJ","Name":"北京","CT":{"Average":"150ms"},"CU":{"Average":"160ms"},"CM":{"Average":"170ms"}},
			{"Code":"SH","Name":"上海","CT":{"Average":130},"CU":{"Average":140},"CM":{"Average":150}}
		],
		"Speedtest":[{"City":"香港","Provider":"PCCW","ID":"1234","SendSpeed":500,"SendDelay":"35ms","ReceiveSpeed":800,"ReceiveDelay":"34ms"}],
		"Transfer":[]
	}`)

	hwJSON := []byte(`{
		"Head":{"IP":"203.0.113.5","Time":"2026-12-16","Version":"v1"},
		"OS":{"name":"Debian 12","kernel":"6.1.0","architecture":"x86_64","virtualization":{"type":"kvm"}},
		"CPU":{"model":"AMD EPYC 7763","benchmarks":{"sysbench":{"single":1850,"multi":3600}}},
		"Memory":{"summary":{"total":"2.0 GiB","used":"256 MiB"}},
		"Disk":{"benchmarks":{"fio":{"randread":{"4k":{"iops":45000,"bw":180000}}}}}
	}`)

	files := map[string][]byte{
		"host_info.txt":  []byte("hostname=jp-node\nos=Debian 12\narch=x86_64\nvirt=kvm\n"),
		"exit_codes.txt": []byte("ip=0,12\nnet=0,18\nbackroute=1,5\nhardware=0,20\n"),
		"ip.json":        ipDualStack,
		"net.json":       netJSON,
		"hardware.json":  hwJSON,
		"backroute.log":  []byte("\x1b[36mCT Beijing: CN2 GIA\x1b[0m\n1  10.0.0.1  0.5ms\n"),
	}

	opts := NodeQualityOptions{IP: true, Net: true, Backroute: true, Hardware: true}
	status, summary, rep := ParseNodeQualityReport(opts, "JP-Node", "root@203.0.113.5:22", files, false)

	if status != "partial" {
		t.Fatalf("expected partial status (backroute exit=1), got %q", status)
	}
	if summary.ModulesOK != 3 || summary.ModulesFailed != 1 {
		t.Fatalf("unexpected module counts: %+v", summary)
	}
	if len(rep.IP) != 2 || rep.IP[0].Version != "IPv4" || rep.IP[1].Version != "IPv6" {
		t.Fatalf("expected dual-stack IPv4+IPv6 IP reports, got %+v", rep.IP)
	}
	if rep.IP[0].Scores["ipapi"] != "" {
		t.Fatalf("expected literal 'null' string cleaned to empty, got %q", rep.IP[0].Scores["ipapi"])
	}
	if len(rep.Net) != 1 || rep.Net[0].DelayAvg.CT != "140ms" || rep.Net[0].DelayAvg.CU != "150ms" {
		t.Fatalf("unexpected delay avg: %+v", rep.Net)
	}
	if rep.Hardware == nil || len(rep.Hardware.Fio) != 1 || rep.Hardware.Fio[0].Mode != "randread" {
		t.Fatalf("unexpected hardware FIO: %+v", rep.Hardware)
	}
	if rep.Backroute == nil || len(rep.Backroute.SummaryLines) == 0 {
		t.Fatalf("expected backroute summary lines, got %+v", rep.Backroute)
	}

	md := RenderNodeQualityMarkdown("JP-Node", "root@203.0.113.5:22", 1765886400, 55, opts, summary, rep)
	for _, section := range []string{"# NodeQuality 节点测试报告", "## 硬件质量", "## IP 质量 (IPv4:", "## 网络质量 (IPv4:", "## 三网回程路由", "## 异常模块说明"} {
		if !strings.Contains(md, section) {
			t.Fatalf("expected markdown to contain %q", section)
		}
	}
}

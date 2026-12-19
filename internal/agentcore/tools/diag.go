package tools

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type DiagRequest struct {
	Type       string `json:"type"`        // ping | tcping | dns | mtr
	Target     string `json:"target"`      // hostname or IP
	Port       int    `json:"port"`        // for tcping (1-65535)
	RecordType string `json:"record_type"` // for dns: A | AAAA | CNAME | MX | TXT | NS | PTR
	Count      int    `json:"count"`       // 1-10
	TimeoutSec int    `json:"timeout_sec"` // 1-10
}

type DiagResult struct {
	OK         bool   `json:"ok"`
	Type       string `json:"type"`
	Target     string `json:"target"`
	Tool       string `json:"tool"`
	Summary    string `json:"summary"`
	Output     string `json:"output"`
	DurationMs int64  `json:"duration_ms"`
}

var reDiagTarget = regexp.MustCompile(`^[a-zA-Z0-9._:-]{1,253}$`)

func ValidateDiagTarget(raw string) (string, error) {
	t := strings.TrimSpace(raw)
	if t == "" || strings.HasPrefix(t, "-") || strings.Contains(t, "..") || !reDiagTarget.MatchString(t) {
		return "", fmt.Errorf("invalid diagnostic target: %q", raw)
	}
	return t, nil
}

func clampDiagOutput(s string) string {
	const maxBytes = 64 * 1024
	if len(s) > maxBytes {
		return s[:maxBytes] + "\n... [truncated]"
	}
	return s
}

func RunDiag(parentCtx context.Context, req DiagRequest) DiagResult {
	start := time.Now()
	dtype := strings.ToLower(strings.TrimSpace(req.Type))
	res := DiagResult{Type: dtype, Target: strings.TrimSpace(req.Target)}

	target, err := ValidateDiagTarget(req.Target)
	if err != nil {
		res.Summary = err.Error()
		res.Output = err.Error()
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}
	res.Target = target

	count := req.Count
	if count <= 0 {
		count = 4
	}
	if count > 10 {
		count = 10
	}
	timeoutSec := req.TimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = 3
	}
	if timeoutSec > 10 {
		timeoutSec = 10
	}

	ctx, cancel := context.WithTimeout(parentCtx, 30*time.Second)
	defer cancel()

	switch dtype {
	case "tcping":
		res.Tool = "go-tcping"
		if req.Port < 1 || req.Port > 65535 {
			res.Summary = "TCP port (1-65535) is required"
			res.Output = res.Summary
			break
		}
		addr := net.JoinHostPort(target, strconv.Itoa(req.Port))
		dialer := net.Dialer{Timeout: time.Duration(timeoutSec) * time.Second}
		var lines []string
		lines = append(lines, fmt.Sprintf("TCPing %s (%d probes, timeout %ds):", addr, count, timeoutSec))
		var okCnt int
		var minMs, maxMs, sumMs float64
	probeLoop:
		for i := 1; i <= count; i++ {
			t0 := time.Now()
			conn, derr := dialer.DialContext(ctx, "tcp", addr)
			rtt := float64(time.Since(t0).Microseconds()) / 1000.0
			if derr != nil {
				lines = append(lines, fmt.Sprintf("  #%d %s -> FAILED (%v)", i, addr, derr))
			} else {
				_ = conn.Close()
				okCnt++
				sumMs += rtt
				if okCnt == 1 || rtt < minMs {
					minMs = rtt
				}
				if rtt > maxMs {
					maxMs = rtt
				}
				lines = append(lines, fmt.Sprintf("  #%d %s -> open  time=%.2f ms", i, addr, rtt))
			}
			if i < count {
				select {
				case <-ctx.Done():
					break probeLoop
				case <-time.After(200 * time.Millisecond):
				}
			}
		}
		loss := float64(count-okCnt) * 100.0 / float64(count)
		if okCnt > 0 {
			avgMs := sumMs / float64(okCnt)
			res.OK = true
			res.Summary = fmt.Sprintf("%s: %d/%d open (loss %.0f%%), rtt min/avg/max = %.2f/%.2f/%.2f ms", addr, okCnt, count, loss, minMs, avgMs, maxMs)
		} else {
			res.Summary = fmt.Sprintf("%s: 0/%d open (100%% loss)", addr, count)
		}
		lines = append(lines, "", res.Summary)
		res.Output = strings.Join(lines, "\n")

	case "dns":
		res.Tool = "go-dns"
		rtype := strings.ToUpper(strings.TrimSpace(req.RecordType))
		if rtype == "" {
			rtype = "A"
		}
		dctx, dcancel := context.WithTimeout(ctx, time.Duration(timeoutSec+3)*time.Second)
		defer dcancel()
		r := net.DefaultResolver
		var lines []string
		switch rtype {
		case "A":
			ips, derr := r.LookupIP(dctx, "ip4", target)
			if derr != nil {
				lines = append(lines, "Lookup error: "+derr.Error())
			} else {
				for _, ip := range ips {
					lines = append(lines, ip.String())
				}
				res.OK = len(ips) > 0
			}
		case "AAAA":
			ips, derr := r.LookupIP(dctx, "ip6", target)
			if derr != nil {
				lines = append(lines, "Lookup error: "+derr.Error())
			} else {
				for _, ip := range ips {
					lines = append(lines, ip.String())
				}
				res.OK = len(ips) > 0
			}
		case "CNAME":
			cname, derr := r.LookupCNAME(dctx, target)
			if derr != nil {
				lines = append(lines, "Lookup error: "+derr.Error())
			} else {
				lines = append(lines, cname)
				res.OK = cname != ""
			}
		case "MX":
			mxs, derr := r.LookupMX(dctx, target)
			if derr != nil {
				lines = append(lines, "Lookup error: "+derr.Error())
			} else {
				for _, mx := range mxs {
					lines = append(lines, fmt.Sprintf("pref=%d host=%s", mx.Pref, mx.Host))
				}
				res.OK = len(mxs) > 0
			}
		case "TXT":
			txts, derr := r.LookupTXT(dctx, target)
			if derr != nil {
				lines = append(lines, "Lookup error: "+derr.Error())
			} else {
				lines = append(lines, txts...)
				res.OK = len(txts) > 0
			}
		case "NS":
			nss, derr := r.LookupNS(dctx, target)
			if derr != nil {
				lines = append(lines, "Lookup error: "+derr.Error())
			} else {
				for _, ns := range nss {
					lines = append(lines, ns.Host)
				}
				res.OK = len(nss) > 0
			}
		case "PTR":
			names, derr := r.LookupAddr(dctx, target)
			if derr != nil {
				lines = append(lines, "Lookup error: "+derr.Error())
			} else {
				lines = append(lines, names...)
				res.OK = len(names) > 0
			}
		default:
			res.Summary = "unsupported DNS record type: " + rtype
			res.Output = res.Summary
			res.DurationMs = time.Since(start).Milliseconds()
			return res
		}
		if len(lines) == 0 {
			lines = append(lines, "(no records returned)")
		}
		if res.OK {
			res.Summary = fmt.Sprintf("DNS %s %s -> %d record(s)", rtype, target, len(lines))
		} else {
			res.Summary = fmt.Sprintf("DNS %s %s failed: %s", rtype, target, lines[0])
		}
		res.Output = strings.Join(lines, "\n")

	case "ping":
		res.Tool = "ping"
		var cmd *exec.Cmd
		if runtime.GOOS == "windows" {
			cmd = exec.CommandContext(ctx, "ping", "-n", strconv.Itoa(count), "-w", strconv.Itoa(timeoutSec*1000), target)
		} else {
			cmd = exec.CommandContext(ctx, "ping", "-c", strconv.Itoa(count), "-W", strconv.Itoa(timeoutSec), target)
		}
		out, perr := cmd.CombinedOutput()
		res.Output = clampDiagOutput(strings.TrimSpace(string(out)))
		if perr == nil {
			res.OK = true
			res.Summary = fmt.Sprintf("ping %s (%d packets) succeeded", target, count)
		} else {
			if res.Output == "" {
				res.Output = perr.Error()
			}
			res.Summary = fmt.Sprintf("ping %s failed: %v", target, perr)
		}

	case "mtr":
		if _, err := exec.LookPath("mtr"); err == nil {
			res.Tool = "mtr"
			out, merr := exec.CommandContext(ctx, "mtr", "-rwzc", strconv.Itoa(count), target).CombinedOutput()
			res.Output = clampDiagOutput(strings.TrimSpace(string(out)))
			if merr == nil {
				res.OK = true
				res.Summary = fmt.Sprintf("mtr %s (%d cycles) complete", target, count)
			} else {
				if res.Output == "" {
					res.Output = merr.Error()
				}
				res.Summary = fmt.Sprintf("mtr %s failed: %v", target, merr)
			}
		} else if _, err := exec.LookPath("traceroute"); err == nil {
			res.Tool = "traceroute"
			out, terr := exec.CommandContext(ctx, "traceroute", "-n", "-m", "20", "-w", "2", target).CombinedOutput()
			res.Output = clampDiagOutput(strings.TrimSpace(string(out)))
			if terr == nil {
				res.OK = true
				res.Summary = fmt.Sprintf("traceroute %s complete", target)
			} else {
				res.Summary = fmt.Sprintf("traceroute %s failed: %v", target, terr)
			}
		} else if _, err := exec.LookPath("tracepath"); err == nil {
			res.Tool = "tracepath"
			out, terr := exec.CommandContext(ctx, "tracepath", "-n", target).CombinedOutput()
			res.Output = clampDiagOutput(strings.TrimSpace(string(out)))
			if terr == nil {
				res.OK = true
				res.Summary = fmt.Sprintf("tracepath %s complete", target)
			} else {
				res.Summary = fmt.Sprintf("tracepath %s failed: %v", target, terr)
			}
		} else {
			res.Tool = "mtr"
			res.Summary = "mtr / traceroute / tracepath not installed on this host"
			res.Output = res.Summary
		}

	default:
		res.Summary = "unsupported diagnostic type (expected ping, tcping, dns, mtr)"
		res.Output = res.Summary
	}

	res.DurationMs = time.Since(start).Milliseconds()
	return res
}

package tools

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	reANSICSI = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)
	reANSIOSC = regexp.MustCompile(`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)
	reANSIOth = regexp.MustCompile(`\x1b[@-Z\\-_]`)
)

// flexString unmarshals JSON string, number, bool, or null into a trimmed Go string.
type flexString string

func (f *flexString) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*f = ""
		return nil
	}
	if strings.HasPrefix(trimmed, `"`) {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			*f = flexString(cleanStr(trimmed))
			return nil
		}
		*f = flexString(cleanStr(s))
		return nil
	}
	*f = flexString(cleanStr(trimmed))
	return nil
}

func (f flexString) String() string {
	return string(f)
}

func cleanStr(s string) string {
	s = strings.TrimSpace(StripANSI(s))
	switch strings.ToLower(s) {
	case "", "null", "n/a", "none", "-":
		return ""
	default:
		return s
	}
}

func jsonMarshalBytes(v any) ([]byte, error) {
	return json.Marshal(v)
}

func jsonUnmarshalString(raw string, dst any) error {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	return json.Unmarshal([]byte(raw), dst)
}

// StripANSI removes CSI/OSC/single-char ANSI escape sequences.
func StripANSI(s string) string {
	s = reANSIOSC.ReplaceAllString(s, "")
	s = reANSICSI.ReplaceAllString(s, "")
	s = reANSIOth.ReplaceAllString(s, "")
	return s
}

// CleanTerminalText normalizes CRLF, resolves \r progress-bar overwrites, and strips ANSI codes.
func CleanTerminalText(s string) string {
	if s == "" {
		return ""
	}
	s = StripANSI(s)
	s = strings.ReplaceAll(s, "\r\n", "\n")
	lines := strings.Split(s, "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		if strings.ContainsRune(line, '\r') {
			parts := strings.Split(line, "\r")
			kept := ""
			for i := len(parts) - 1; i >= 0; i-- {
				if strings.TrimSpace(parts[i]) != "" {
					kept = parts[i]
					break
				}
			}
			line = kept
		}
		out = append(out, strings.TrimRight(line, " \t"))
	}
	return strings.Join(out, "\n")
}

func decodeJSONStream(raw []byte) []json.RawMessage {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var items []json.RawMessage
	for {
		var item json.RawMessage
		if err := dec.Decode(&item); err != nil {
			if err == io.EOF {
				break
			}
			break
		}
		if len(bytes.TrimSpace(item)) > 0 {
			items = append(items, item)
		}
	}
	return items
}

type NQModuleMeta struct {
	Status      string `json:"status"`
	ExitCode    int    `json:"exit_code"`
	DurationSec int64  `json:"duration_sec"`
	Error       string `json:"error,omitempty"`
}

type NQHeadInfo struct {
	IP      string `json:"ip"`
	Time    string `json:"time"`
	Version string `json:"version"`
}

type NQFactorStat struct {
	Flagged int      `json:"flagged"`
	Total   int      `json:"total"`
	Sources []string `json:"sources,omitempty"`
}

type NQMediaItem struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Region string `json:"region"`
	Type   string `json:"type"`
}

type NQDNSBL struct {
	Total       int `json:"total"`
	Clean       int `json:"clean"`
	Marked      int `json:"marked"`
	Blacklisted int `json:"blacklisted"`
}

type NQMailReport struct {
	Port25    *bool            `json:"port25,omitempty"`
	Providers map[string]*bool `json:"providers,omitempty"`
	DNSBL     *NQDNSBL         `json:"dnsbl,omitempty"`
}

type NQIPReport struct {
	Version     string                  `json:"version"` // "IPv4" | "IPv6"
	Head        NQHeadInfo              `json:"head"`
	Info        map[string]string       `json:"info"`
	TypeUsage   map[string]string       `json:"type_usage"`
	TypeCompany map[string]string       `json:"type_company"`
	Scores      map[string]string       `json:"scores"`
	Factors     map[string]NQFactorStat `json:"factors"`
	CountryDiff []string                `json:"country_codes,omitempty"`
	Media       []NQMediaItem           `json:"media"`
	Mail        NQMailReport            `json:"mail"`
}

type NQConnectivityNode struct {
	ID         int    `json:"id"`
	ASN        string `json:"asn"`
	Org        string `json:"org"`
	IsTarget   bool   `json:"is_target"`
	IsTier1    bool   `json:"is_tier1"`
	IsUpstream bool   `json:"is_upstream"`
}

type NQDelayRow struct {
	Code string `json:"code"`
	Name string `json:"name"`
	CT   string `json:"ct"`
	CU   string `json:"cu"`
	CM   string `json:"cm"`
}

type NQDelayAvg struct {
	CT string `json:"ct"`
	CU string `json:"cu"`
	CM string `json:"cm"`
}

type NQSpeedRow struct {
	City         string `json:"city"`
	Provider     string `json:"provider"`
	ID           string `json:"id"`
	SendSpeed    string `json:"send_speed"`
	SendDelay    string `json:"send_delay"`
	ReceiveSpeed string `json:"receive_speed"`
	ReceiveDelay string `json:"receive_delay"`
}

type NQTransferRow struct {
	City              string `json:"city"`
	SendSpeed         string `json:"send_speed"`
	SendRetransmits   string `json:"send_retransmits"`
	ReceiveSpeed      string `json:"receive_speed"`
	ReceiveRetransmit string `json:"receive_retransmits"`
	DelayAvg          string `json:"delay_avg"`
}

type NQNetReport struct {
	Version      string               `json:"version"` // "IPv4" | "IPv6"
	Head         NQHeadInfo           `json:"head"`
	BGP          map[string]string    `json:"bgp"`
	Local        map[string]string    `json:"local"`
	Connectivity []NQConnectivityNode `json:"connectivity"`
	Delay        []NQDelayRow         `json:"delay"`
	DelayAvg     NQDelayAvg           `json:"delay_avg"`
	Speedtest    []NQSpeedRow         `json:"speedtest"`
	Transfer     []NQTransferRow      `json:"transfer"`
}

type NQFioEntry struct {
	Mode      string   `json:"mode"`
	BlockSize string   `json:"block_size"`
	IOPS      *float64 `json:"iops,omitempty"`
	BWKBps    *float64 `json:"bw_kbps,omitempty"`
}

type NQHardwareReport struct {
	Head      NQHeadInfo        `json:"head"`
	OS        map[string]string `json:"os"`
	CPU       map[string]any    `json:"cpu"`
	Memory    map[string]any    `json:"memory"`
	Disk      map[string]any    `json:"disk"`
	Fio       []NQFioEntry      `json:"fio"`
	Benchmark map[string]any    `json:"benchmark"`
}

type NQBackrouteReport struct {
	Province     string   `json:"province,omitempty"`
	SummaryLines []string `json:"summary_lines"`
	RawText      string   `json:"raw_text"`
}

type NodeQualityReport struct {
	HostInfo  map[string]string          `json:"host_info"`
	Modules   map[string]NQModuleMeta    `json:"modules"`
	Hardware  *NQHardwareReport          `json:"hardware,omitempty"`
	IP        []NQIPReport               `json:"ip,omitempty"`
	Net       []NQNetReport              `json:"net,omitempty"`
	Backroute *NQBackrouteReport         `json:"backroute,omitempty"`
	Logs      map[string]string          `json:"logs,omitempty"`
	RawJSON   map[string]json.RawMessage `json:"raw_json,omitempty"`
}

type NodeQualitySummary struct {
	Headline      string `json:"headline"`
	IP            string `json:"ip,omitempty"`
	ASN           string `json:"asn,omitempty"`
	Location      string `json:"location,omitempty"`
	IPType        string `json:"ip_type,omitempty"`
	OS            string `json:"os,omitempty"`
	CPUModel      string `json:"cpu_model,omitempty"`
	Memory        string `json:"memory,omitempty"`
	AvgDelayCT    string `json:"avg_delay_ct,omitempty"`
	AvgDelayCU    string `json:"avg_delay_cu,omitempty"`
	AvgDelayCM    string `json:"avg_delay_cm,omitempty"`
	Port25        *bool  `json:"port25,omitempty"`
	MediaUnlocked int    `json:"media_unlocked"`
	MediaTotal    int    `json:"media_total"`
	RiskHighlight string `json:"risk_highlight,omitempty"`
	ModulesOK     int    `json:"modules_ok"`
	ModulesFailed int    `json:"modules_failed"`
	ModulesTotal  int    `json:"modules_total"`
}

// ParseNodeQualityReport transforms captured bundle files into structured report and summary.
func ParseNodeQualityReport(
	opts NodeQualityOptions,
	targetName, targetHost string,
	files map[string][]byte,
	cancelled bool,
) (string, NodeQualitySummary, NodeQualityReport) {
	selected := SelectedModules(opts)
	rep := NodeQualityReport{
		HostInfo: parseKeyValLines(string(files["host_info.txt"])),
		Modules:  make(map[string]NQModuleMeta, len(selected)),
		Logs:     make(map[string]string),
		RawJSON:  make(map[string]json.RawMessage),
	}

	exitCodes := parseExitCodes(string(files["exit_codes.txt"]))
	for _, mod := range selected {
		meta := NQModuleMeta{Status: "failed", ExitCode: -1}
		if ec, ok := exitCodes[mod]; ok {
			meta.ExitCode = ec.code
			meta.DurationSec = ec.duration
			if ec.code == 0 {
				meta.Status = "done"
			} else {
				meta.Error = fmt.Sprintf("script exited with code %d", ec.code)
			}
		} else if cancelled {
			meta.Status = "cancelled"
			meta.Error = "cancelled by user"
		} else {
			meta.Error = "module did not report completion"
		}
		rep.Modules[mod] = meta
	}

	for _, mod := range selected {
		logKey := mod + ".log"
		if rawLog, ok := files[logKey]; ok && len(rawLog) > 0 {
			cleaned := trimBlankLines(CleanTerminalText(string(rawLog)))
			if len(cleaned) > 256*1024 {
				cleaned = cleaned[len(cleaned)-256*1024:]
			}
			rep.Logs[mod] = cleaned
		}
	}

	// Parse IP Quality
	if opts.IP {
		if raw := files["ip.json"]; len(bytes.TrimSpace(raw)) > 0 {
			items := decodeJSONStream(raw)
			if len(items) > 0 {
				rep.RawJSON["ip"] = wrapJSONObjects(items)
				for _, item := range items {
					if parsed, err := parseIPJSON(item); err == nil {
						rep.IP = append(rep.IP, parsed)
					} else {
						markModuleParseWarn(&rep, "ip", err)
					}
				}
			} else {
				markModuleParseWarn(&rep, "ip", fmt.Errorf("empty or invalid ip.json"))
			}
		}
	}

	// Parse Net Quality
	if opts.Net {
		if raw := files["net.json"]; len(bytes.TrimSpace(raw)) > 0 {
			items := decodeJSONStream(raw)
			if len(items) > 0 {
				rep.RawJSON["net"] = wrapJSONObjects(items)
				for _, item := range items {
					if parsed, err := parseNetJSON(item); err == nil {
						rep.Net = append(rep.Net, parsed)
					} else {
						markModuleParseWarn(&rep, "net", err)
					}
				}
			} else {
				markModuleParseWarn(&rep, "net", fmt.Errorf("empty or invalid net.json"))
			}
		}
	}

	// Parse Backroute Trace (always from cleaned backroute.log, because Net.Check.Place omits route hops from JSON)
	if opts.Backroute {
		rawRoute := rep.Logs["backroute"]
		if rawRoute == "" {
			rawRoute = trimBlankLines(CleanTerminalText(string(files["backroute.log"])))
		}
		if rawRoute != "" {
			rep.Backroute = parseBackrouteLog(rawRoute, opts.BackrouteProvince)
		}
		if raw := files["backroute.json"]; len(bytes.TrimSpace(raw)) > 0 {
			items := decodeJSONStream(raw)
			if len(items) > 0 {
				rep.RawJSON["backroute"] = wrapJSONObjects(items)
			}
		}
	}

	// Parse Hardware Quality
	if opts.Hardware {
		if raw := files["hardware.json"]; len(bytes.TrimSpace(raw)) > 0 {
			items := decodeJSONStream(raw)
			if len(items) > 0 {
				rep.RawJSON["hardware"] = items[0]
				if hw, err := parseHardwareJSON(items[0]); err == nil {
					rep.Hardware = hw
				} else {
					markModuleParseWarn(&rep, "hardware", err)
				}
			} else {
				markModuleParseWarn(&rep, "hardware", fmt.Errorf("empty or invalid hardware.json"))
			}
		}
	}

	var summary NodeQualitySummary
	summary.ModulesTotal = len(selected)
	for _, mod := range selected {
		if rep.Modules[mod].Status == "done" {
			summary.ModulesOK++
		} else {
			summary.ModulesFailed++
		}
	}

	fillSummary(&summary, rep)

	var status string
	switch {
	case cancelled:
		status = "cancelled"
	case summary.ModulesTotal > 0 && summary.ModulesOK == summary.ModulesTotal:
		status = "done"
	case summary.ModulesOK > 0:
		status = "partial"
	default:
		status = "failed"
	}

	summary.Headline = buildSummaryHeadline(summary, rep, status)
	return status, summary, rep
}

func markModuleParseWarn(rep *NodeQualityReport, mod string, err error) {
	m := rep.Modules[mod]
	if m.Error == "" {
		m.Error = err.Error()
	} else {
		m.Error = m.Error + "; " + err.Error()
	}
	rep.Modules[mod] = m
}

type modExit struct {
	code     int
	duration int64
}

func parseExitCodes(raw string) map[string]modExit {
	out := make(map[string]modExit)
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		parts := strings.Split(v, ",")
		code, err := strconv.Atoi(strings.TrimSpace(parts[0]))
		if err != nil {
			continue
		}
		var dur int64
		if len(parts) > 1 {
			dur, _ = strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64)
		}
		out[strings.TrimSpace(k)] = modExit{code: code, duration: dur}
	}
	return out
}

func parseKeyValLines(raw string) map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		val := cleanStr(v)
		if val != "" {
			out[strings.TrimSpace(k)] = val
		}
	}
	return out
}

func wrapJSONObjects(items []json.RawMessage) json.RawMessage {
	if len(items) == 1 {
		return items[0]
	}
	b, _ := json.Marshal(items)
	return b
}

func inferIPVersion(ip string) string {
	if strings.Contains(ip, ":") {
		return "IPv6"
	}
	return "IPv4"
}

func parseIPJSON(raw json.RawMessage) (NQIPReport, error) {
	var doc struct {
		Head struct {
			IP      flexString `json:"IP"`
			Time    flexString `json:"Time"`
			Version flexString `json:"Version"`
		} `json:"Head"`
		Info struct {
			ASN          flexString `json:"ASN"`
			Organization flexString `json:"Organization"`
			Latitude     flexString `json:"Latitude"`
			Longitude    flexString `json:"Longitude"`
			TimeZone     flexString `json:"TimeZone"`
			Type         flexString `json:"Type"`
			City         struct {
				Name         flexString `json:"Name"`
				PostalCode   flexString `json:"PostalCode"`
				Subdivisions flexString `json:"Subdivisions"`
			} `json:"City"`
			Region struct {
				Code flexString `json:"Code"`
				Name flexString `json:"Name"`
			} `json:"Region"`
			Continent struct {
				Code flexString `json:"Code"`
				Name flexString `json:"Name"`
			} `json:"Continent"`
			RegisteredRegion struct {
				Code flexString `json:"Code"`
				Name flexString `json:"Name"`
			} `json:"RegisteredRegion"`
		} `json:"Info"`
		Type struct {
			Usage   map[string]flexString `json:"Usage"`
			Company map[string]flexString `json:"Company"`
		} `json:"Type"`
		Score  map[string]flexString            `json:"Score"`
		Factor map[string]map[string]any        `json:"Factor"`
		Media  map[string]map[string]flexString `json:"Media"`
		Mail   map[string]any                   `json:"Mail"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return NQIPReport{}, err
	}

	out := NQIPReport{
		Version: inferIPVersion(doc.Head.IP.String()),
		Head: NQHeadInfo{
			IP:      doc.Head.IP.String(),
			Time:    doc.Head.Time.String(),
			Version: doc.Head.Version.String(),
		},
		Info:        make(map[string]string),
		TypeUsage:   make(map[string]string),
		TypeCompany: make(map[string]string),
		Scores:      make(map[string]string),
		Factors:     make(map[string]NQFactorStat),
	}

	putInfo := func(k, v string) {
		if v != "" {
			out.Info[k] = v
		}
	}
	putInfo("asn", doc.Info.ASN.String())
	putInfo("org", doc.Info.Organization.String())
	putInfo("type", doc.Info.Type.String())
	putInfo("city", doc.Info.City.Name.String())
	putInfo("subdivision", doc.Info.City.Subdivisions.String())
	putInfo("region_code", doc.Info.Region.Code.String())
	putInfo("region_name", doc.Info.Region.Name.String())
	putInfo("reg_region_code", doc.Info.RegisteredRegion.Code.String())
	putInfo("reg_region_name", doc.Info.RegisteredRegion.Name.String())
	putInfo("continent", doc.Info.Continent.Name.String())
	putInfo("timezone", doc.Info.TimeZone.String())
	putInfo("lat", doc.Info.Latitude.String())
	putInfo("lon", doc.Info.Longitude.String())

	for k, v := range doc.Type.Usage {
		if s := v.String(); s != "" {
			out.TypeUsage[k] = s
		}
	}
	for k, v := range doc.Type.Company {
		if s := v.String(); s != "" {
			out.TypeCompany[k] = s
		}
	}
	for k, v := range doc.Score {
		if s := v.String(); s != "" {
			out.Scores[k] = s
		}
	}

	if ccMap, ok := doc.Factor["CountryCode"]; ok {
		seen := make(map[string]bool)
		for _, v := range ccMap {
			if s, ok := v.(string); ok {
				s = cleanStr(s)
				if s != "" && !seen[s] {
					seen[s] = true
					out.CountryDiff = append(out.CountryDiff, s)
				}
			}
		}
		sort.Strings(out.CountryDiff)
	}
	for _, cat := range []string{"Proxy", "VPN", "Tor", "Server", "Abuser", "Robot"} {
		srcMap, ok := doc.Factor[cat]
		if !ok {
			continue
		}
		stat := NQFactorStat{}
		for src, v := range srcMap {
			b, ok := v.(bool)
			if !ok {
				continue
			}
			stat.Total++
			if b {
				stat.Flagged++
				stat.Sources = append(stat.Sources, src)
			}
		}
		sort.Strings(stat.Sources)
		out.Factors[cat] = stat
	}

	mediaKeys := make([]string, 0, len(doc.Media))
	for k := range doc.Media {
		mediaKeys = append(mediaKeys, k)
	}
	sort.Strings(mediaKeys)
	for _, k := range mediaKeys {
		m := doc.Media[k]
		out.Media = append(out.Media, NQMediaItem{
			Name:   k,
			Status: m["Status"].String(),
			Region: m["Region"].String(),
			Type:   m["Type"].String(),
		})
	}

	out.Mail.Providers = make(map[string]*bool)
	for k, v := range doc.Mail {
		switch k {
		case "Port25":
			if b, ok := v.(bool); ok {
				bv := b
				out.Mail.Port25 = &bv
			}
		case "DNSBlacklist":
			if m, ok := v.(map[string]any); ok {
				out.Mail.DNSBL = &NQDNSBL{
					Total:       toInt(m["Total"]),
					Clean:       toInt(m["Clean"]),
					Marked:      toInt(m["Marked"]),
					Blacklisted: toInt(m["Blacklisted"]),
				}
			}
		default:
			if b, ok := v.(bool); ok {
				bv := b
				out.Mail.Providers[k] = &bv
			} else if v == nil {
				out.Mail.Providers[k] = nil
			}
		}
	}

	return out, nil
}

func parseNetJSON(raw json.RawMessage) (NQNetReport, error) {
	var doc struct {
		Head struct {
			IP      flexString `json:"IP"`
			Time    flexString `json:"Time"`
			Version flexString `json:"Version"`
		} `json:"Head"`
		BGP          map[string]flexString `json:"BGP"`
		Local        map[string]flexString `json:"Local"`
		Connectivity []struct {
			ID         int        `json:"ID"`
			ASN        flexString `json:"ASN"`
			Org        flexString `json:"Org"`
			IsTarget   bool       `json:"IsTarget"`
			IsTier1    bool       `json:"IsTier1"`
			IsUpstream bool       `json:"IsUpstream"`
		} `json:"Connectivity"`
		Delay []struct {
			Code flexString            `json:"Code"`
			Name flexString            `json:"Name"`
			CT   map[string]flexString `json:"CT"`
			CU   map[string]flexString `json:"CU"`
			CM   map[string]flexString `json:"CM"`
		} `json:"Delay"`
		Speedtest []struct {
			City         flexString `json:"City"`
			Provider     flexString `json:"Provider"`
			ID           flexString `json:"ID"`
			SendSpeed    flexString `json:"SendSpeed"`
			SendDelay    flexString `json:"SendDelay"`
			ReceiveSpeed flexString `json:"ReceiveSpeed"`
			ReceiveDelay flexString `json:"ReceiveDelay"`
		} `json:"Speedtest"`
		Transfer []struct {
			City              flexString            `json:"City"`
			SendSpeed         flexString            `json:"SendSpeed"`
			SendRetransmits   flexString            `json:"SendRetransmits"`
			ReceiveSpeed      flexString            `json:"ReceiveSpeed"`
			ReceiveRetransmit flexString            `json:"ReceiveRetransmits"`
			Delay             map[string]flexString `json:"Delay"`
		} `json:"Transfer"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return NQNetReport{}, err
	}

	out := NQNetReport{
		Version: inferIPVersion(doc.Head.IP.String()),
		Head: NQHeadInfo{
			IP:      doc.Head.IP.String(),
			Time:    doc.Head.Time.String(),
			Version: doc.Head.Version.String(),
		},
		BGP:   make(map[string]string),
		Local: make(map[string]string),
	}
	for k, v := range doc.BGP {
		if s := v.String(); s != "" {
			out.BGP[k] = s
		}
	}
	for k, v := range doc.Local {
		if s := v.String(); s != "" {
			out.Local[k] = s
		}
	}
	for _, c := range doc.Connectivity {
		out.Connectivity = append(out.Connectivity, NQConnectivityNode{
			ID:         c.ID,
			ASN:        c.ASN.String(),
			Org:        c.Org.String(),
			IsTarget:   c.IsTarget,
			IsTier1:    c.IsTier1,
			IsUpstream: c.IsUpstream,
		})
	}

	var sumCT, sumCU, sumCM float64
	var cntCT, cntCU, cntCM int
	for _, d := range doc.Delay {
		ct := d.CT["Average"].String()
		cu := d.CU["Average"].String()
		cm := d.CM["Average"].String()
		if v, ok := parseDelayNumber(ct); ok {
			sumCT += v
			cntCT++
		}
		if v, ok := parseDelayNumber(cu); ok {
			sumCU += v
			cntCU++
		}
		if v, ok := parseDelayNumber(cm); ok {
			sumCM += v
			cntCM++
		}
		out.Delay = append(out.Delay, NQDelayRow{
			Code: d.Code.String(),
			Name: d.Name.String(),
			CT:   ct,
			CU:   cu,
			CM:   cm,
		})
	}
	if cntCT > 0 {
		out.DelayAvg.CT = fmt.Sprintf("%.0fms", sumCT/float64(cntCT))
	}
	if cntCU > 0 {
		out.DelayAvg.CU = fmt.Sprintf("%.0fms", sumCU/float64(cntCU))
	}
	if cntCM > 0 {
		out.DelayAvg.CM = fmt.Sprintf("%.0fms", sumCM/float64(cntCM))
	}

	for _, sp := range doc.Speedtest {
		out.Speedtest = append(out.Speedtest, NQSpeedRow{
			City:         sp.City.String(),
			Provider:     sp.Provider.String(),
			ID:           sp.ID.String(),
			SendSpeed:    sp.SendSpeed.String(),
			SendDelay:    sp.SendDelay.String(),
			ReceiveSpeed: sp.ReceiveSpeed.String(),
			ReceiveDelay: sp.ReceiveDelay.String(),
		})
	}
	for _, tr := range doc.Transfer {
		out.Transfer = append(out.Transfer, NQTransferRow{
			City:              tr.City.String(),
			SendSpeed:         tr.SendSpeed.String(),
			SendRetransmits:   tr.SendRetransmits.String(),
			ReceiveSpeed:      tr.ReceiveSpeed.String(),
			ReceiveRetransmit: tr.ReceiveRetransmit.String(),
			DelayAvg:          tr.Delay["Average"].String(),
		})
	}
	return out, nil
}

func parseDelayNumber(s string) (float64, bool) {
	s = strings.TrimSpace(strings.TrimSuffix(strings.ToLower(s), "ms"))
	if s == "" {
		return 0, false
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || v <= 0 {
		return 0, false
	}
	return v, true
}

func parseHardwareJSON(raw json.RawMessage) (*NQHardwareReport, error) {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	hw := &NQHardwareReport{
		OS:        make(map[string]string),
		CPU:       asMap(doc["CPU"]),
		Memory:    asMap(doc["Memory"]),
		Disk:      asMap(doc["Disk"]),
		Benchmark: asMap(doc["Benchmark"]),
	}
	if head := asMap(doc["Head"]); head != nil {
		hw.Head = NQHeadInfo{
			IP:      cleanStr(fmt.Sprint(head["IP"])),
			Time:    cleanStr(fmt.Sprint(head["Time"])),
			Version: cleanStr(fmt.Sprint(head["Version"])),
		}
	}
	if osMap := asMap(doc["OS"]); osMap != nil {
		for _, k := range []string{"name", "kernel", "architecture", "uptime"} {
			if v, ok := osMap[k]; ok {
				if s := cleanStr(fmt.Sprint(v)); s != "" {
					hw.OS[k] = s
				}
			}
		}
		if virt := asMap(osMap["virtualization"]); virt != nil {
			if s := cleanStr(fmt.Sprint(virt["type"])); s != "" {
				hw.OS["virtualization"] = s
			}
			if s := cleanStr(fmt.Sprint(virt["kind"])); s != "" {
				hw.OS["virtualization_kind"] = s
			}
		}
	}
	if hw.Disk != nil {
		if benches := asMap(hw.Disk["benchmarks"]); benches != nil {
			if fioMap := asMap(benches["fio"]); fioMap != nil {
				hw.Fio = flattenFio(fioMap)
			}
		}
	}
	return hw, nil
}

func flattenFio(fioMap map[string]any) []NQFioEntry {
	var out []NQFioEntry
	modes := make([]string, 0, len(fioMap))
	for k := range fioMap {
		modes = append(modes, k)
	}
	sort.Strings(modes)
	for _, mode := range modes {
		bsMap := asMap(fioMap[mode])
		if bsMap == nil {
			continue
		}
		bss := make([]string, 0, len(bsMap))
		for bs := range bsMap {
			bss = append(bss, bs)
		}
		sort.Strings(bss)
		for _, bs := range bss {
			m := asMap(bsMap[bs])
			if m == nil {
				continue
			}
			entry := NQFioEntry{Mode: mode, BlockSize: bs}
			if v, ok := toFloatPtr(m["iops"]); ok {
				entry.IOPS = v
			}
			if v, ok := toFloatPtr(m["bw"]); ok {
				entry.BWKBps = v
			}
			out = append(out, entry)
		}
	}
	return out
}

func parseBackrouteLog(raw, province string) *NQBackrouteReport {
	lines := strings.Split(raw, "\n")
	var kept []string
	var summary []string
	seenSummary := make(map[string]bool)
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if t == "" {
			if len(kept) > 0 && kept[len(kept)-1] != "" {
				kept = append(kept, "")
			}
			continue
		}
		// Filter out interactive progress spinners / download banners
		if strings.HasPrefix(t, "[panel-nq]") || strings.Contains(t, "正在检测") || strings.Contains(t, "Checking Route") {
			continue
		}
		kept = append(kept, strings.TrimRight(l, " \t"))
		if (strings.Contains(t, "CT") || strings.Contains(t, "CU") || strings.Contains(t, "CM") ||
			strings.Contains(t, "电信") || strings.Contains(t, "联通") || strings.Contains(t, "移动") ||
			strings.Contains(t, "CN2") || strings.Contains(t, "CMIN2") || strings.Contains(t, "163") ||
			strings.Contains(t, "4837") || strings.Contains(t, "9929")) && !seenSummary[t] && len(summary) < 18 {
			seenSummary[t] = true
			summary = append(summary, t)
		}
	}
	return &NQBackrouteReport{
		Province:     province,
		SummaryLines: summary,
		RawText:      strings.TrimSpace(strings.Join(kept, "\n")),
	}
}

func fillSummary(s *NodeQualitySummary, rep NodeQualityReport) {
	if len(rep.IP) > 0 {
		ip0 := rep.IP[0]
		s.IP = ip0.Head.IP
		s.ASN = ip0.Info["asn"]
		locParts := make([]string, 0, 2)
		if rc := ip0.Info["region_code"]; rc != "" {
			locParts = append(locParts, rc)
		} else if rn := ip0.Info["region_name"]; rn != "" {
			locParts = append(locParts, rn)
		}
		if city := ip0.Info["city"]; city != "" {
			locParts = append(locParts, city)
		}
		s.Location = strings.Join(locParts, " · ")
		s.IPType = ip0.Info["type"]
		s.Port25 = ip0.Mail.Port25
		s.MediaTotal = len(ip0.Media)
		for _, m := range ip0.Media {
			st := strings.ToLower(m.Status)
			if strings.Contains(st, "yes") || strings.Contains(st, "unlock") || strings.Contains(st, "原生") || strings.Contains(st, "解锁") {
				s.MediaUnlocked++
			}
		}
		var flagged []string
		for _, k := range []string{"Proxy", "VPN", "Tor", "Abuser"} {
			if st, ok := ip0.Factors[k]; ok && st.Flagged > 0 {
				flagged = append(flagged, fmt.Sprintf("%s %d/%d", k, st.Flagged, st.Total))
			}
		}
		s.RiskHighlight = strings.Join(flagged, " · ")
	}
	if len(rep.Net) > 0 {
		n0 := rep.Net[0]
		if s.IP == "" {
			s.IP = n0.Head.IP
		}
		if s.ASN == "" && n0.BGP["ASN"] != "" {
			s.ASN = "AS" + strings.TrimPrefix(n0.BGP["ASN"], "AS")
		}
		s.AvgDelayCT = n0.DelayAvg.CT
		s.AvgDelayCU = n0.DelayAvg.CU
		s.AvgDelayCM = n0.DelayAvg.CM
	}
	if rep.Hardware != nil {
		s.OS = rep.Hardware.OS["name"]
		if rep.Hardware.CPU != nil {
			s.CPUModel = cleanStr(fmt.Sprint(rep.Hardware.CPU["model"]))
		}
		if rep.Hardware.Memory != nil {
			if sum := asMap(rep.Hardware.Memory["summary"]); sum != nil {
				s.Memory = cleanStr(fmt.Sprint(sum["total"]))
			}
		}
	}
	if s.OS == "" {
		s.OS = rep.HostInfo["os"]
	}
}

func buildSummaryHeadline(s NodeQualitySummary, rep NodeQualityReport, status string) string {
	var parts []string
	if s.ASN != "" {
		parts = append(parts, s.ASN)
	}
	if s.Location != "" {
		parts = append(parts, s.Location)
	}
	if s.AvgDelayCT != "" || s.AvgDelayCU != "" || s.AvgDelayCM != "" {
		ct := orDash(s.AvgDelayCT)
		cu := orDash(s.AvgDelayCU)
		cm := orDash(s.AvgDelayCM)
		parts = append(parts, fmt.Sprintf("延迟 %s/%s/%s", ct, cu, cm))
	}
	if s.MediaTotal > 0 {
		parts = append(parts, fmt.Sprintf("流媒体 %d/%d", s.MediaUnlocked, s.MediaTotal))
	}
	if len(parts) > 0 {
		return strings.Join(parts, " · ")
	}
	if s.OS != "" {
		return s.OS
	}
	return fmt.Sprintf("状态 %s (%d/%d 模块成功)", status, s.ModulesOK, s.ModulesTotal)
}

func orDash(v string) string {
	if v == "" {
		return "-"
	}
	return v
}

// RenderNodeQualityMarkdown formats a complete, shareable Markdown report.
func RenderNodeQualityMarkdown(
	targetName, targetHost string,
	startedAt, durationSec int64,
	opts NodeQualityOptions,
	summary NodeQualitySummary,
	rep NodeQualityReport,
) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("# NodeQuality 节点测试报告 — %s\n\n", targetName))
	if targetHost != "" {
		b.WriteString(fmt.Sprintf("- **目标地址**: `%s`\n", targetHost))
	}
	if summary.IP != "" {
		b.WriteString(fmt.Sprintf("- **出口 IP**: `%s`\n", summary.IP))
	}
	b.WriteString(fmt.Sprintf("- **测试时间**: %s (耗时 %ds)\n", time.Unix(startedAt, 0).Format("2006-01-02 15:04:05"), durationSec))
	if summary.Headline != "" {
		b.WriteString(fmt.Sprintf("- **综合摘要**: %s\n", summary.Headline))
	}
	b.WriteString("\n")

	if len(rep.HostInfo) > 0 {
		b.WriteString("## 主机基础信息\n\n| 项目 | 值 |\n| --- | --- |\n")
		for _, k := range []string{"hostname", "os", "kernel", "arch", "virt", "uptime"} {
			if v := rep.HostInfo[k]; v != "" {
				b.WriteString(fmt.Sprintf("| %s | %s |\n", k, mdEscape(v)))
			}
		}
		b.WriteString("\n")
	}

	if rep.Hardware != nil {
		b.WriteString("## 硬件质量\n\n")
		if rep.Hardware.CPU != nil {
			b.WriteString(fmt.Sprintf("- **CPU**: %s\n", cleanStr(fmt.Sprint(rep.Hardware.CPU["model"]))))
			if benches := asMap(rep.Hardware.CPU["benchmarks"]); benches != nil {
				if sb := asMap(benches["sysbench"]); sb != nil && (sb["single"] != nil || sb["multi"] != nil) {
					b.WriteString(fmt.Sprintf("- **Sysbench**: 单核 %v / 多核 %v\n", sb["single"], sb["multi"]))
				}
				if gb := asMap(benches["geekbench5"]); gb != nil && (gb["single"] != nil || gb["multi"] != nil) {
					b.WriteString(fmt.Sprintf("- **Geekbench 5**: 单核 %v / 多核 %v\n", gb["single"], gb["multi"]))
				}
			}
		}
		if rep.Hardware.Memory != nil {
			if sum := asMap(rep.Hardware.Memory["summary"]); sum != nil {
				b.WriteString(fmt.Sprintf("- **内存**: %v (已用 %v)\n", sum["total"], sum["used"]))
			}
		}
		if len(rep.Hardware.Fio) > 0 {
			b.WriteString("\n| 测试项 | 块大小 | 带宽 (KB/s) | IOPS |\n| --- | --- | --- | --- |\n")
			for _, f := range rep.Hardware.Fio {
				bw := "-"
				iops := "-"
				if f.BWKBps != nil {
					bw = fmt.Sprintf("%.1f", *f.BWKBps)
				}
				if f.IOPS != nil {
					iops = fmt.Sprintf("%.0f", *f.IOPS)
				}
				b.WriteString(fmt.Sprintf("| %s | %s | %s | %s |\n", f.Mode, f.BlockSize, bw, iops))
			}
		}
		b.WriteString("\n")
	}

	for _, ip := range rep.IP {
		b.WriteString(fmt.Sprintf("## IP 质量 (%s: %s)\n\n", ip.Version, orDash(ip.Head.IP)))
		b.WriteString("| 字段 | 值 |\n| --- | --- |\n")
		for _, pair := range [][2]string{
			{"ASN", ip.Info["asn"]},
			{"组织", ip.Info["org"]},
			{"地区", strings.Trim(ip.Info["region_name"]+" "+ip.Info["city"], " ")},
			{"注册地", ip.Info["reg_region_name"]},
			{"原生/广播", ip.Info["type"]},
		} {
			if pair[1] != "" {
				b.WriteString(fmt.Sprintf("| %s | %s |\n", pair[0], mdEscape(pair[1])))
			}
		}
		if len(ip.Scores) > 0 {
			b.WriteString("\n**风险评分**: ")
			keys := sortedKeys(ip.Scores)
			segs := make([]string, 0, len(keys))
			for _, k := range keys {
				segs = append(segs, fmt.Sprintf("%s=%s", k, ip.Scores[k]))
			}
			b.WriteString(strings.Join(segs, ", ") + "\n")
		}
		if len(ip.Media) > 0 {
			b.WriteString("\n| 流媒体 / AI | 状态 | 区域 | 类型 |\n| --- | --- | --- | --- |\n")
			for _, m := range ip.Media {
				b.WriteString(fmt.Sprintf("| %s | %s | %s | %s |\n", m.Name, orDash(m.Status), orDash(m.Region), orDash(m.Type)))
			}
		}
		if ip.Mail.Port25 != nil || ip.Mail.DNSBL != nil {
			p25 := "未知"
			if ip.Mail.Port25 != nil {
				if *ip.Mail.Port25 {
					p25 = "开放"
				} else {
					p25 = "阻断"
				}
			}
			b.WriteString(fmt.Sprintf("\n- **25 端口**: %s", p25))
			if ip.Mail.DNSBL != nil {
				b.WriteString(fmt.Sprintf(" · **DNSBL**: 正常 %d / 标记 %d / 黑名单 %d (共 %d)\n",
					ip.Mail.DNSBL.Clean, ip.Mail.DNSBL.Marked, ip.Mail.DNSBL.Blacklisted, ip.Mail.DNSBL.Total))
			} else {
				b.WriteString("\n")
			}
		}
		b.WriteString("\n")
	}

	for _, net := range rep.Net {
		b.WriteString(fmt.Sprintf("## 网络质量 (%s: %s)\n\n", net.Version, orDash(net.Head.IP)))
		if net.BGP["ASN"] != "" || net.BGP["Organization"] != "" {
			b.WriteString(fmt.Sprintf("- **BGP**: AS%s %s (IX=%s, Upstreams=%s, Peers=%s)\n",
				strings.TrimPrefix(net.BGP["ASN"], "AS"), net.BGP["Organization"],
				orDash(net.BGP["IXCount"]), orDash(net.BGP["UpstreamsCount"]), orDash(net.BGP["PeersCount"])))
		}
		if net.Local["TCPCongestionControl"] != "" || net.Local["NATDescribe"] != "" {
			b.WriteString(fmt.Sprintf("- **本机栈**: 拥塞控制 `%s` · 队列 `%s` · NAT `%s`\n",
				orDash(net.Local["TCPCongestionControl"]), orDash(net.Local["QueueDiscipline"]), orDash(net.Local["NATDescribe"])))
		}
		if net.DelayAvg.CT != "" || net.DelayAvg.CU != "" || net.DelayAvg.CM != "" {
			b.WriteString(fmt.Sprintf("- **三网平均延迟**: 电信 `%s` · 联通 `%s` · 移动 `%s`\n",
				orDash(net.DelayAvg.CT), orDash(net.DelayAvg.CU), orDash(net.DelayAvg.CM)))
		}
		if len(net.Delay) > 0 {
			b.WriteString("\n| 节点 | 电信 (CT) | 联通 (CU) | 移动 (CM) |\n| --- | --- | --- | --- |\n")
			for _, d := range net.Delay {
				b.WriteString(fmt.Sprintf("| %s | %s | %s | %s |\n", orDash(d.Name), orDash(d.CT), orDash(d.CU), orDash(d.CM)))
			}
		}
		if len(net.Speedtest) > 0 {
			b.WriteString("\n| 测速点 | 运营商 | 上传 | 下行 | 延迟 |\n| --- | --- | --- | --- | --- |\n")
			for _, sp := range net.Speedtest {
				b.WriteString(fmt.Sprintf("| %s | %s | %s | %s | %s |\n",
					orDash(sp.City), orDash(sp.Provider), orDash(sp.SendSpeed), orDash(sp.ReceiveSpeed), orDash(sp.ReceiveDelay)))
			}
		}
		if len(net.Transfer) > 0 {
			b.WriteString("\n| iPerf3 节点 | 发送 | 接收 | 平均延迟 |\n| --- | --- | --- | --- |\n")
			for _, tr := range net.Transfer {
				b.WriteString(fmt.Sprintf("| %s | %s | %s | %s |\n",
					orDash(tr.City), orDash(tr.SendSpeed), orDash(tr.ReceiveSpeed), orDash(tr.DelayAvg)))
			}
		}
		b.WriteString("\n")
	}

	if rep.Backroute != nil && rep.Backroute.RawText != "" {
		b.WriteString("## 三网回程路由\n\n```text\n")
		b.WriteString(rep.Backroute.RawText)
		b.WriteString("\n```\n\n")
	}

	var failedNotes []string
	for _, mod := range SelectedModules(opts) {
		if m, ok := rep.Modules[mod]; ok && m.Status != "done" {
			failedNotes = append(failedNotes, fmt.Sprintf("- `%s`: %s (%s)", mod, m.Status, orDash(m.Error)))
		}
	}
	if len(failedNotes) > 0 {
		b.WriteString("## 异常模块说明\n\n" + strings.Join(failedNotes, "\n") + "\n")
	}

	return strings.TrimSpace(b.String()) + "\n"
}

func trimBlankLines(s string) string {
	lines := strings.Split(s, "\n")
	out := make([]string, 0, len(lines))
	blanks := 0
	for _, l := range lines {
		if strings.TrimSpace(l) == "" {
			blanks++
			if blanks <= 1 {
				out = append(out, "")
			}
			continue
		}
		blanks = 0
		out = append(out, l)
	}
	return strings.TrimSpace(strings.Join(out, "\n"))
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func toInt(v any) int {
	switch t := v.(type) {
	case float64:
		return int(t)
	case int:
		return t
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(t))
		return n
	default:
		return 0
	}
}

func toFloatPtr(v any) (*float64, bool) {
	switch t := v.(type) {
	case float64:
		f := t
		return &f, true
	case int:
		f := float64(t)
		return &f, true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(t), 64)
		if err != nil {
			return nil, false
		}
		return &f, true
	default:
		return nil, false
	}
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func mdEscape(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

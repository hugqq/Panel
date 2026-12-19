package acme

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"panel/internal/server/proxyhttp"
	"panel/internal/store"
)

type DNSZone struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

type DNSRecord struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Name     string `json:"name"`
	Value    string `json:"value"`
	TTL      int    `json:"ttl"`
	Proxied  bool   `json:"proxied"`
	Priority int    `json:"priority"`
}

func loadDNSAccount(st *store.Store, accountID string) (prov string, creds map[string]string, err error) {
	var credEnc string
	if err := st.DB.QueryRow(`SELECT provider, credentials_enc FROM dns_accounts WHERE id=?`, accountID).Scan(&prov, &credEnc); err != nil {
		return "", nil, fmt.Errorf("dns account not found: %w", err)
	}
	dec, derr := st.Vault.Decrypt(credEnc)
	if derr != nil {
		return "", nil, fmt.Errorf("decrypt dns credentials: %w", derr)
	}
	creds = make(map[string]string)
	if err := json.Unmarshal([]byte(dec), &creds); err != nil {
		return "", nil, fmt.Errorf("invalid dns credentials json: %w", err)
	}
	return strings.ToLower(strings.TrimSpace(prov)), creds, nil
}

func cfToken(creds map[string]string) string {
	if t := strings.TrimSpace(creds["api_token"]); t != "" {
		return t
	}
	return strings.TrimSpace(creds["token"])
}

func dnspodToken(creds map[string]string) string {
	if t := strings.TrimSpace(creds["login_token"]); t != "" {
		return t
	}
	if creds["id"] != "" && creds["token"] != "" {
		return creds["id"] + "," + creds["token"]
	}
	return ""
}

func ListZones(st *store.Store, accountID string) ([]DNSZone, error) {
	prov, creds, err := loadDNSAccount(st, accountID)
	if err != nil {
		return nil, err
	}
	client := proxyhttp.Client(st, 15*time.Second)
	switch prov {
	case "cloudflare":
		tok := cfToken(creds)
		if tok == "" {
			return nil, errors.New("cloudflare api_token required")
		}
		req, _ := http.NewRequest("GET", "https://api.cloudflare.com/client/v4/zones?per_page=50", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		var out struct {
			Success bool `json:"success"`
			Result  []struct {
				ID     string `json:"id"`
				Name   string `json:"name"`
				Status string `json:"status"`
			} `json:"result"`
			Errors any `json:"errors"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		if !out.Success {
			return nil, fmt.Errorf("cloudflare zones failed: %v", out.Errors)
		}
		res := make([]DNSZone, 0, len(out.Result))
		for _, z := range out.Result {
			res = append(res, DNSZone{ID: z.ID, Name: z.Name, Status: z.Status})
		}
		return res, nil

	case "dnspod":
		tok := dnspodToken(creds)
		if tok == "" {
			return nil, errors.New("dnspod login_token required")
		}
		resp, err := client.PostForm("https://dnsapi.cn/Domain.List", url.Values{"login_token": {tok}, "format": {"json"}})
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		var out struct {
			Status struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"status"`
			Domains []struct {
				ID     json.RawMessage `json:"id"`
				Name   string          `json:"name"`
				Status string          `json:"status"`
			} `json:"domains"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		if out.Status.Code != "1" && out.Status.Code != "9" {
			return nil, fmt.Errorf("dnspod %s: %s", out.Status.Code, out.Status.Message)
		}
		res := make([]DNSZone, 0, len(out.Domains))
		for _, d := range out.Domains {
			res = append(res, DNSZone{ID: strings.Trim(string(d.ID), `"`), Name: d.Name, Status: d.Status})
		}
		return res, nil

	case "alidns":
		ak, sk := creds["access_key_id"], creds["access_key_secret"]
		if ak == "" || sk == "" {
			return nil, errors.New("alidns access_key_id and access_key_secret required")
		}
		b, err := aliDNSRequest(client, ak, sk, map[string]string{"Action": "DescribeDomains", "PageSize": "50"})
		if err != nil {
			return nil, err
		}
		var out struct {
			Message string `json:"Message"`
			Domains struct {
				Domain []struct {
					DomainID   string `json:"DomainId"`
					DomainName string `json:"DomainName"`
				} `json:"Domain"`
			} `json:"Domains"`
		}
		_ = json.Unmarshal(b, &out)
		if out.Message != "" && len(out.Domains.Domain) == 0 {
			return nil, errors.New(out.Message)
		}
		res := make([]DNSZone, 0, len(out.Domains.Domain))
		for _, d := range out.Domains.Domain {
			res = append(res, DNSZone{ID: d.DomainName, Name: d.DomainName, Status: "active"})
		}
		return res, nil

	default:
		return nil, fmt.Errorf("unsupported dns provider: %s", prov)
	}
}

func ListRecords(st *store.Store, accountID, domain, recType string) ([]DNSRecord, error) {
	prov, creds, err := loadDNSAccount(st, accountID)
	if err != nil {
		return nil, err
	}
	client := proxyhttp.Client(st, 15*time.Second)
	switch prov {
	case "cloudflare":
		tok := cfToken(creds)
		zoneID, err := cfFindZone(client, tok, domain)
		if err != nil {
			return nil, err
		}
		res := make([]DNSRecord, 0)
		for page := 1; page <= 5; page++ {
			u := fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/dns_records?per_page=100&page=%d", zoneID, page)
			if recType != "" {
				u += "&type=" + url.QueryEscape(recType)
			}
			req, _ := http.NewRequest("GET", u, nil)
			req.Header.Set("Authorization", "Bearer "+tok)
			resp, err := client.Do(req)
			if err != nil {
				return nil, err
			}
			var out struct {
				Success bool `json:"success"`
				Errors  any  `json:"errors"`
				Result  []struct {
					ID       string `json:"id"`
					Type     string `json:"type"`
					Name     string `json:"name"`
					Content  string `json:"content"`
					TTL      int    `json:"ttl"`
					Proxied  bool   `json:"proxied"`
					Priority int    `json:"priority"`
				} `json:"result"`
				ResultInfo struct {
					TotalPages int `json:"total_pages"`
				} `json:"result_info"`
			}
			_ = json.NewDecoder(resp.Body).Decode(&out)
			_ = resp.Body.Close()
			if resp.StatusCode >= 400 || !out.Success {
				return nil, fmt.Errorf("cloudflare list records HTTP %d: %v", resp.StatusCode, out.Errors)
			}
			for _, r := range out.Result {
				res = append(res, DNSRecord{ID: r.ID, Type: r.Type, Name: r.Name, Value: r.Content, TTL: r.TTL, Proxied: r.Proxied, Priority: r.Priority})
			}
			if page >= out.ResultInfo.TotalPages || len(out.Result) < 100 {
				break
			}
		}
		return res, nil

	case "dnspod":
		tok := dnspodToken(creds)
		res := make([]DNSRecord, 0)
		for offset := 0; offset < 500; offset += 100 {
			form := url.Values{"login_token": {tok}, "format": {"json"}, "domain": {domain}, "offset": {strconv.Itoa(offset)}, "length": {"100"}}
			if recType != "" {
				form.Set("record_type", recType)
			}
			resp, err := client.PostForm("https://dnsapi.cn/Record.List", form)
			if err != nil {
				return nil, err
			}
			var out struct {
				Status struct {
					Code    string `json:"code"`
					Message string `json:"message"`
				} `json:"status"`
				Records []struct {
					ID    string `json:"id"`
					Type  string `json:"type"`
					Name  string `json:"name"`
					Value string `json:"value"`
					TTL   string `json:"ttl"`
					MX    string `json:"mx"`
				} `json:"records"`
			}
			_ = json.NewDecoder(resp.Body).Decode(&out)
			_ = resp.Body.Close()
			if out.Status.Code == "10" {
				break
			}
			if out.Status.Code != "1" {
				return nil, fmt.Errorf("dnspod %s: %s", out.Status.Code, out.Status.Message)
			}
			for _, r := range out.Records {
				ttl, _ := strconv.Atoi(r.TTL)
				pri, _ := strconv.Atoi(r.MX)
				res = append(res, DNSRecord{ID: r.ID, Type: r.Type, Name: r.Name, Value: r.Value, TTL: ttl, Priority: pri})
			}
			if len(out.Records) < 100 {
				break
			}
		}
		return res, nil

	case "alidns":
		ak, sk := creds["access_key_id"], creds["access_key_secret"]
		res := make([]DNSRecord, 0)
		for page := 1; page <= 5; page++ {
			params := map[string]string{"Action": "DescribeDomainRecords", "DomainName": domain, "PageNumber": strconv.Itoa(page), "PageSize": "100"}
			if recType != "" {
				params["TypeKeyWord"] = recType
			}
			b, err := aliDNSRequest(client, ak, sk, params)
			if err != nil {
				return nil, err
			}
			var out struct {
				Message       string `json:"Message"`
				TotalCount    int    `json:"TotalCount"`
				DomainRecords struct {
					Record []struct {
						RecordID string `json:"RecordId"`
						Type     string `json:"Type"`
						RR       string `json:"RR"`
						Value    string `json:"Value"`
						TTL      int    `json:"TTL"`
						Priority int    `json:"Priority"`
					} `json:"Record"`
				} `json:"DomainRecords"`
			}
			_ = json.Unmarshal(b, &out)
			if out.Message != "" && len(out.DomainRecords.Record) == 0 {
				return nil, errors.New(out.Message)
			}
			for _, r := range out.DomainRecords.Record {
				res = append(res, DNSRecord{ID: r.RecordID, Type: r.Type, Name: r.RR, Value: r.Value, TTL: r.TTL, Priority: r.Priority})
			}
			if len(out.DomainRecords.Record) < 100 || len(res) >= out.TotalCount {
				break
			}
		}
		return res, nil
	default:
		return nil, fmt.Errorf("unsupported dns provider: %s", prov)
	}
}

func CreateRecord(st *store.Store, accountID, domain string, rec DNSRecord) (DNSRecord, error) {
	prov, creds, err := loadDNSAccount(st, accountID)
	if err != nil {
		return rec, err
	}
	if rec.TTL <= 0 {
		rec.TTL = 600
	}
	rec.Type = strings.ToUpper(strings.TrimSpace(rec.Type))
	client := proxyhttp.Client(st, 15*time.Second)

	switch prov {
	case "cloudflare":
		tok := cfToken(creds)
		zoneID, err := cfFindZone(client, tok, domain)
		if err != nil {
			return rec, err
		}
		payload := map[string]any{
			"type":    rec.Type,
			"name":    rec.Name,
			"content": rec.Value,
			"ttl":     rec.TTL,
			"proxied": rec.Proxied,
		}
		if (rec.Type == "MX" || rec.Type == "SRV") && rec.Priority > 0 {
			payload["priority"] = rec.Priority
		}
		body, _ := json.Marshal(payload)
		req, _ := http.NewRequest("POST", fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/dns_records", zoneID), bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return rec, err
		}
		defer resp.Body.Close()
		var out struct {
			Success bool `json:"success"`
			Result  struct {
				ID string `json:"id"`
			} `json:"result"`
			Errors any `json:"errors"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		if !out.Success {
			return rec, fmt.Errorf("cf create record: %v", out.Errors)
		}
		rec.ID = out.Result.ID
		return rec, nil

	case "dnspod":
		tok := dnspodToken(creds)
		sub := strings.TrimSuffix(rec.Name, "."+domain)
		if sub == domain || sub == "" {
			sub = "@"
		}
		form := url.Values{
			"login_token": {tok},
			"format":      {"json"},
			"domain":      {domain},
			"sub_domain":  {sub},
			"record_type": {rec.Type},
			"record_line": {"默认"},
			"value":       {rec.Value},
			"ttl":         {strconv.Itoa(rec.TTL)},
		}
		if rec.Priority > 0 {
			form.Set("mx", strconv.Itoa(rec.Priority))
		}
		resp, err := client.PostForm("https://dnsapi.cn/Record.Create", form)
		if err != nil {
			return rec, err
		}
		defer resp.Body.Close()
		var out struct {
			Status struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"status"`
			Record struct {
				ID string `json:"id"`
			} `json:"record"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		if out.Status.Code != "1" {
			return rec, fmt.Errorf("dnspod %s: %s", out.Status.Code, out.Status.Message)
		}
		rec.ID = out.Record.ID
		return rec, nil

	case "alidns":
		ak, sk := creds["access_key_id"], creds["access_key_secret"]
		rr := strings.TrimSuffix(rec.Name, "."+domain)
		if rr == domain || rr == "" {
			rr = "@"
		}
		params := map[string]string{
			"Action":     "AddDomainRecord",
			"DomainName": domain,
			"RR":         rr,
			"Type":       rec.Type,
			"Value":      rec.Value,
			"TTL":        strconv.Itoa(rec.TTL),
		}
		if rec.Priority > 0 {
			params["Priority"] = strconv.Itoa(rec.Priority)
		}
		b, err := aliDNSRequest(client, ak, sk, params)
		if err != nil {
			return rec, err
		}
		var out struct {
			RecordID string `json:"RecordId"`
			Message  string `json:"Message"`
		}
		_ = json.Unmarshal(b, &out)
		if out.RecordID == "" {
			return rec, fmt.Errorf("alidns: %s", out.Message)
		}
		rec.ID = out.RecordID
		return rec, nil
	default:
		return rec, fmt.Errorf("unsupported dns provider: %s", prov)
	}
}

func UpdateRecord(st *store.Store, accountID, domain, recID string, rec DNSRecord) error {
	prov, creds, err := loadDNSAccount(st, accountID)
	if err != nil {
		return err
	}
	if rec.TTL <= 0 {
		rec.TTL = 600
	}
	rec.Type = strings.ToUpper(strings.TrimSpace(rec.Type))
	client := proxyhttp.Client(st, 15*time.Second)

	switch prov {
	case "cloudflare":
		tok := cfToken(creds)
		zoneID, err := cfFindZone(client, tok, domain)
		if err != nil {
			return err
		}
		payload := map[string]any{
			"type":    rec.Type,
			"name":    rec.Name,
			"content": rec.Value,
			"ttl":     rec.TTL,
			"proxied": rec.Proxied,
		}
		if (rec.Type == "MX" || rec.Type == "SRV") && rec.Priority > 0 {
			payload["priority"] = rec.Priority
		}
		body, _ := json.Marshal(payload)
		req, _ := http.NewRequest("PUT", fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/dns_records/%s", zoneID, recID), bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		var out struct {
			Success bool `json:"success"`
			Errors  any  `json:"errors"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		if !out.Success {
			return fmt.Errorf("cf update record: %v", out.Errors)
		}
		return nil

	case "dnspod":
		tok := dnspodToken(creds)
		sub := strings.TrimSuffix(rec.Name, "."+domain)
		if sub == domain || sub == "" {
			sub = "@"
		}
		form := url.Values{
			"login_token": {tok}, "format": {"json"}, "domain": {domain}, "record_id": {recID},
			"sub_domain": {sub}, "record_type": {rec.Type}, "record_line": {"默认"},
			"value": {rec.Value}, "ttl": {strconv.Itoa(rec.TTL)},
		}
		if rec.Priority > 0 {
			form.Set("mx", strconv.Itoa(rec.Priority))
		}
		resp, err := client.PostForm("https://dnsapi.cn/Record.Modify", form)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		var out struct {
			Status struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"status"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		if out.Status.Code != "1" {
			return fmt.Errorf("dnspod %s: %s", out.Status.Code, out.Status.Message)
		}
		return nil

	case "alidns":
		ak, sk := creds["access_key_id"], creds["access_key_secret"]
		rr := strings.TrimSuffix(rec.Name, "."+domain)
		if rr == domain || rr == "" {
			rr = "@"
		}
		params := map[string]string{
			"Action": "UpdateDomainRecord", "RecordId": recID, "RR": rr, "Type": rec.Type,
			"Value": rec.Value, "TTL": strconv.Itoa(rec.TTL),
		}
		if rec.Priority > 0 {
			params["Priority"] = strconv.Itoa(rec.Priority)
		}
		b, err := aliDNSRequest(client, ak, sk, params)
		if err != nil {
			return err
		}
		var out struct {
			RecordID string `json:"RecordId"`
			Message  string `json:"Message"`
		}
		_ = json.Unmarshal(b, &out)
		if out.RecordID == "" {
			return fmt.Errorf("alidns: %s", out.Message)
		}
		return nil
	default:
		return fmt.Errorf("unsupported dns provider: %s", prov)
	}
}

func DeleteRecord(st *store.Store, accountID, domain, recID string) error {
	prov, creds, err := loadDNSAccount(st, accountID)
	if err != nil {
		return err
	}
	client := proxyhttp.Client(st, 15*time.Second)
	switch prov {
	case "cloudflare":
		tok := cfToken(creds)
		zoneID, err := cfFindZone(client, tok, domain)
		if err != nil {
			return err
		}
		req, _ := http.NewRequest("DELETE", fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/dns_records/%s", zoneID, recID), nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		var out struct {
			Success bool `json:"success"`
			Errors  any  `json:"errors"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		_ = resp.Body.Close()
		if resp.StatusCode >= 400 || !out.Success {
			return fmt.Errorf("cf delete record HTTP %d: %v", resp.StatusCode, out.Errors)
		}
		return nil

	case "dnspod":
		tok := dnspodToken(creds)
		resp, err := client.PostForm("https://dnsapi.cn/Record.Remove", url.Values{
			"login_token": {tok}, "format": {"json"}, "domain": {domain}, "record_id": {recID},
		})
		if err != nil {
			return err
		}
		var out struct {
			Status struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"status"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		_ = resp.Body.Close()
		if out.Status.Code != "1" {
			return fmt.Errorf("dnspod delete %s: %s", out.Status.Code, out.Status.Message)
		}
		return nil

	case "alidns":
		ak, sk := creds["access_key_id"], creds["access_key_secret"]
		b, err := aliDNSRequest(client, ak, sk, map[string]string{"Action": "DeleteDomainRecord", "RecordId": recID})
		if err != nil {
			return err
		}
		var out struct {
			RecordID string `json:"RecordId"`
			Message  string `json:"Message"`
		}
		_ = json.Unmarshal(b, &out)
		if out.Message != "" && out.RecordID == "" {
			return errors.New(out.Message)
		}
		return nil

	default:
		return fmt.Errorf("unsupported dns provider: %s", prov)
	}
}

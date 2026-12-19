package catalog

import (
	"encoding/json"
	"strings"
	"sync"
	"time"

	"panel/internal/server/proxyhttp"
	"panel/internal/store"
)

type cacheEntry struct {
	Versions  []string
	FetchedAt time.Time
}

type Service struct {
	st    *store.Store
	mu    sync.Mutex
	cache map[string]cacheEntry
}

func NewService(st *store.Store) *Service {
	return &Service{st: st, cache: make(map[string]cacheEntry)}
}

var fallbackCatalog = map[string][]string{
	"openresty":  {"1.29.2.2", "1.29.2.1", "1.27.1.2"},
	"nginx":      {"1.29.6", "1.29.5", "1.29.4"},
	"postgresql": {"17", "16", "15", "17-alpine", "16-alpine"},
	"postgres":   {"17", "16", "15", "17-alpine", "16-alpine"},
	"mysql":      {"8.4", "8.0"},
	"mariadb":    {"11.4", "10.11"},
	"redis":      {"7.4", "7", "7.4-alpine", "7-alpine"},
	"node":       {"v24.16.0", "v22.21.0", "v20.20.0"},
	"python":     {"3.13", "3.12", "3.11"},
	"go":         {"1.27.5", "1.26.8"},
}

// GetVersions fetches latest versions from official upstream APIs with 1h TTL cache.
func (s *Service) GetVersions(target string, refresh bool) []string {
	target = strings.ToLower(strings.TrimSpace(target))
	s.mu.Lock()
	if !refresh {
		if ce, ok := s.cache[target]; ok && time.Since(ce.FetchedAt) < time.Hour && len(ce.Versions) > 0 {
			s.mu.Unlock()
			return ce.Versions
		}
	}
	s.mu.Unlock()

	var vers []string
	switch target {
	case "node":
		vers = s.fetchNode()
	case "go":
		vers = s.fetchGo()
	}
	if len(vers) == 0 {
		vers = append([]string(nil), fallbackCatalog[target]...)
	}

	s.mu.Lock()
	s.cache[target] = cacheEntry{Versions: vers, FetchedAt: time.Now()}
	s.mu.Unlock()
	return vers
}

func (s *Service) fetchNode() []string {
	client := proxyhttp.Client(s.st, 6*time.Second)
	url := "https://nodejs.org/dist/index.json"
	if s.st.GetSetting("network_region") == "cn" {
		url = "https://npmmirror.com/mirrors/node/index.json"
	}
	resp, err := client.Get(url)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	var items []struct {
		Version string `json:"version"`
		LTS     any    `json:"lts"`
	}
	if json.NewDecoder(resp.Body).Decode(&items) != nil {
		return nil
	}
	var out []string
	seenMajor := make(map[string]bool)
	for _, it := range items {
		if strings.Contains(it.Version, "-") {
			continue
		}
		major := strings.SplitN(it.Version, ".", 2)[0]
		if seenMajor[major] {
			continue
		}
		seenMajor[major] = true
		out = append(out, it.Version)
		if len(out) >= 6 {
			break
		}
	}
	return out
}

func (s *Service) fetchGo() []string {
	client := proxyhttp.Client(s.st, 6*time.Second)
	url := "https://go.dev/dl/?mode=json"
	if s.st.GetSetting("network_region") == "cn" {
		url = "https://golang.google.cn/dl/?mode=json"
	}
	resp, err := client.Get(url)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	var items []struct {
		Version string `json:"version"`
		Stable  bool   `json:"stable"`
	}
	if json.NewDecoder(resp.Body).Decode(&items) != nil {
		return nil
	}
	var out []string
	for _, it := range items {
		if it.Stable {
			out = append(out, strings.TrimPrefix(it.Version, "go"))
		}
		if len(out) >= 4 {
			break
		}
	}
	return out
}

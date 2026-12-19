package proxyhttp

import (
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/proxy"

	"panel/internal/store"
)

var (
	trMu          sync.RWMutex
	trCache       = make(map[string]*http.Transport)
	badProxyWarn  = make(map[string]bool)
	directDefault = cloneDefaultTransport()
)

func cloneDefaultTransport() *http.Transport {
	if dt, ok := http.DefaultTransport.(*http.Transport); ok && dt != nil {
		return dt.Clone()
	}
	return &http.Transport{
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
}

func getTransportForProxy(rawProxy string) *http.Transport {
	rawProxy = strings.TrimSpace(rawProxy)
	if rawProxy == "" {
		return directDefault
	}
	trMu.RLock()
	tr, ok := trCache[rawProxy]
	trMu.RUnlock()
	if ok {
		return tr
	}

	u, err := url.Parse(rawProxy)
	if err != nil || u.Scheme == "" || u.Host == "" {
		trMu.Lock()
		if !badProxyWarn[rawProxy] {
			badProxyWarn[rawProxy] = true
			log.Printf("[PROXY] invalid outbound_proxy %q: falling back to direct", rawProxy)
		}
		trMu.Unlock()
		return directDefault
	}

	built := cloneDefaultTransport()
	scheme := strings.ToLower(u.Scheme)
	switch {
	case strings.HasPrefix(scheme, "socks5"):
		dialer, serr := proxy.FromURL(u, proxy.Direct)
		if serr != nil {
			trMu.Lock()
			if !badProxyWarn[rawProxy] {
				badProxyWarn[rawProxy] = true
				log.Printf("[PROXY] socks5 proxy init error (%v): falling back to direct", serr)
			}
			trMu.Unlock()
			return directDefault
		}
		if cd, ok := dialer.(proxy.ContextDialer); ok {
			built.DialContext = cd.DialContext
		}
	case scheme == "http" || scheme == "https":
		built.Proxy = http.ProxyURL(u)
	default:
		trMu.Lock()
		if !badProxyWarn[rawProxy] {
			badProxyWarn[rawProxy] = true
			log.Printf("[PROXY] unsupported proxy scheme %q: falling back to direct", scheme)
		}
		trMu.Unlock()
		return directDefault
	}

	trMu.Lock()
	if existing, ok := trCache[rawProxy]; ok {
		trMu.Unlock()
		return existing
	}
	if len(trCache) >= 16 {
		for k, old := range trCache {
			old.CloseIdleConnections()
			delete(trCache, k)
			if len(trCache) < 12 {
				break
			}
		}
	}
	trCache[rawProxy] = built
	trMu.Unlock()
	return built
}

// ClientDirect builds an *http.Client that always connects directly without outbound_proxy.
func ClientDirect(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	return &http.Client{Timeout: timeout, Transport: directDefault}
}

// Client builds an *http.Client honoring settings.outbound_proxy (http://, https://, socks5://, socks5h://).
func Client(st *store.Store, timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	rawProxy := ""
	if st != nil {
		rawProxy = strings.TrimSpace(st.GetSetting("outbound_proxy"))
	}
	return &http.Client{Timeout: timeout, Transport: getTransportForProxy(rawProxy)}
}

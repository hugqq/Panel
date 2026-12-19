package auth

import (
	"net"
	"net/http"
	"sync"
	"time"
)

type rateBucket struct {
	tokens float64
	last   time.Time
}

type ipRateLimiter struct {
	mu       sync.Mutex
	buckets  map[string]*rateBucket
	lastGC   time.Time
	rate     float64
	capacity float64
}

func newIPRateLimiter(ratePerSec, burst float64) *ipRateLimiter {
	return &ipRateLimiter{
		buckets:  make(map[string]*rateBucket),
		lastGC:   time.Now(),
		rate:     ratePerSec,
		capacity: burst,
	}
}

func (l *ipRateLimiter) allow(ip string) bool {
	if ip == "" {
		ip = "unknown"
	}
	if parsed := net.ParseIP(ip); parsed != nil && parsed.IsLoopback() {
		return true
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	if now.Sub(l.lastGC) > 5*time.Minute || len(l.buckets) > 4096 {
		cutoff := now.Add(-10 * time.Minute)
		for k, b := range l.buckets {
			if b.last.Before(cutoff) {
				delete(l.buckets, k)
			}
		}
		l.lastGC = now
	}

	b, ok := l.buckets[ip]
	if !ok {
		l.buckets[ip] = &rateBucket{tokens: l.capacity - 1, last: now}
		return true
	}
	elapsed := now.Sub(b.last).Seconds()
	b.tokens += elapsed * l.rate
	if b.tokens > l.capacity {
		b.tokens = l.capacity
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens -= 1
	return true
}

// RateLimit applies per-IP token-bucket throttling. Set unauth=true for login/2FA/entrance endpoints.
func (a *Service) RateLimit(unauth bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		lim := a.apiLimiter
		if unauth {
			lim = a.authLimiter
		}
		if lim != nil && !lim.allow(a.ClientIP(r)) {
			WriteJSON(w, http.StatusTooManyRequests, 42901, nil, "too many requests; please slow down")
			return
		}
		next(w, r)
	}
}

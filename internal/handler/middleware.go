package handler

import (
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const contentSecurityPolicy = "default-src 'none'; " +
	"script-src 'unsafe-inline'; style-src 'unsafe-inline'; " +
	"img-src 'self' data:; connect-src 'self'; " +
	"frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

// securityHeaders adds the response policy. hsts is set only when the public
// base URL is https, since a browser ignores the header over plaintext.
func securityHeaders(hsts bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()
			h.Set("Content-Security-Policy", contentSecurityPolicy)
			h.Set("X-Frame-Options", "DENY")
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("Referrer-Policy", "no-referrer")
			h.Set("Permissions-Policy", "interest-cohort=()")
			if hsts {
				h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
			}
			next.ServeHTTP(w, r)
		})
	}
}

// requestLog logs the path only. Query strings carry OAuth state and codes and
// must not reach the log.
func requestLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r)
		log.Printf("%s %s %d %s", r.Method, r.URL.Path, sw.status, time.Since(start).Round(time.Millisecond))
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (s *statusWriter) WriteHeader(code int) {
	if !s.wrote {
		s.status = code
		s.wrote = true
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusWriter) Write(b []byte) (int, error) {
	s.wrote = true
	return s.ResponseWriter.Write(b)
}

func limitBody(n int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, n)
			next.ServeHTTP(w, r)
		})
	}
}

func noStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
}

// limiter is a fixed-window per-key counter. It is deliberately small: it exists
// to bound work per client, not to be a precise traffic shaper.
const maxLimiterKeys = 50000

type limiter struct {
	limit  int
	window time.Duration
	mu     sync.Mutex
	hits   map[string]*hit
}

type hit struct {
	n     int
	reset time.Time
}

func newLimiter(limit int, window time.Duration) *limiter {
	l := &limiter{limit: limit, window: window, hits: make(map[string]*hit)}
	go l.janitor()
	return l
}

func (l *limiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	h, ok := l.hits[key]
	if !ok || now.After(h.reset) {
		if len(l.hits) >= maxLimiterKeys {
			l.sweep(now)
		}
		l.hits[key] = &hit{n: 1, reset: now.Add(l.window)}
		return true
	}
	if h.n >= l.limit {
		return false
	}
	h.n++
	return true
}

// sweep drops expired entries, and if the map is still full after that, drops
// entries arbitrarily until it is at ninety percent. Per-key correctness is
// worth less than not letting the limiter become the memory exhaustion it
// exists to prevent.
func (l *limiter) sweep(now time.Time) {
	for k, h := range l.hits {
		if now.After(h.reset) {
			delete(l.hits, k)
		}
	}
	for k := range l.hits {
		if len(l.hits) < maxLimiterKeys*9/10 {
			return
		}
		delete(l.hits, k)
	}
}

func (l *limiter) janitor() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		l.mu.Lock()
		now := time.Now()
		for k, h := range l.hits {
			if now.After(h.reset) {
				delete(l.hits, k)
			}
		}
		l.mu.Unlock()
	}
}

// limited wraps a handler with the per-client limit.
func (h *Handler) limited(l *limiter, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !l.allow(h.clientIP(r)) {
			noStore(w)
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
		next(w, r)
	}
}

// clientIP returns the peer address, or the X-Forwarded-For entry set by a
// trusted proxy. The header is ignored from untrusted peers.
func (h *Handler) clientIP(r *http.Request) string {
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		peer = r.RemoteAddr
	}
	if len(h.trustedProxies) == 0 {
		return peer
	}
	peerIP := net.ParseIP(peer)
	if peerIP == nil || !ipInNets(peerIP, h.trustedProxies) {
		return peer
	}
	parts := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
	// Walk from the right, skipping known proxies; the first address that is not
	// a trusted proxy is the client.
	for i := len(parts) - 1; i >= 0; i-- {
		ip := net.ParseIP(strings.TrimSpace(parts[i]))
		if ip == nil {
			continue
		}
		if !ipInNets(ip, h.trustedProxies) {
			return ip.String()
		}
	}
	return peer
}

func ipInNets(ip net.IP, nets []*net.IPNet) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

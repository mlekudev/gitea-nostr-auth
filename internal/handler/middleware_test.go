package handler

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestClientIPIgnoresUntrustedForwardedFor(t *testing.T) {
	h := &Handler{}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "8.8.8.8:1234"
	r.Header.Set("X-Forwarded-For", "1.2.3.4")
	if got := h.clientIP(r); got != "8.8.8.8" {
		t.Fatalf("clientIP = %q, want the peer address", got)
	}
}

func TestClientIPTrustsConfiguredProxy(t *testing.T) {
	_, proxyNet, err := net.ParseCIDR("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	h := &Handler{trustedProxies: []*net.IPNet{proxyNet}}

	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.0.0.5:1234"
	r.Header.Set("X-Forwarded-For", "1.2.3.4, 10.0.0.9")
	if got := h.clientIP(r); got != "1.2.3.4" {
		t.Fatalf("clientIP = %q, want the rightmost untrusted hop", got)
	}

	r = httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.0.0.5:1234"
	r.Header.Set("X-Forwarded-For", "not-an-ip, 1.2.3.4")
	if got := h.clientIP(r); got != "1.2.3.4" {
		t.Fatalf("clientIP = %q", got)
	}
}

func TestLimiterWindow(t *testing.T) {
	l := newLimiter(2, 50*time.Millisecond)
	if !l.allow("a") || !l.allow("a") {
		t.Fatal("limit reached before the budget")
	}
	if l.allow("a") {
		t.Fatal("limit not enforced")
	}
	if !l.allow("b") {
		t.Fatal("one key exhausted another")
	}
	time.Sleep(70 * time.Millisecond)
	if !l.allow("a") {
		t.Fatal("window did not reset")
	}
}

func TestSecurityHeaders(t *testing.T) {
	for _, tc := range []struct {
		hsts bool
		want string
	}{{true, "max-age="}, {false, ""}} {
		rec := httptest.NewRecorder()
		securityHeaders(tc.hsts)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})).ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
		if got := rec.Header().Get("Strict-Transport-Security"); (tc.want == "") != (got == "") {
			t.Errorf("hsts=%v: Strict-Transport-Security = %q", tc.hsts, got)
		}
		if got := rec.Header().Get("Content-Security-Policy"); got == "" {
			t.Error("missing CSP")
		}
		if got := rec.Header().Get("X-Frame-Options"); got != "DENY" {
			t.Errorf("X-Frame-Options = %q", got)
		}
		if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("X-Content-Type-Options = %q", got)
		}
	}
}

func TestNoStore(t *testing.T) {
	rec := httptest.NewRecorder()
	noStore(rec)
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
}

func TestLimiterBoundsItsOwnMap(t *testing.T) {
	l := newLimiter(10, time.Minute)
	for i := 0; i < maxLimiterKeys+1000; i++ {
		if !l.allow(fmt.Sprintf("203.0.113.%d", i)) {
			t.Fatalf("request %d refused under a ten per key limit", i)
		}
	}
	l.mu.Lock()
	n := len(l.hits)
	l.mu.Unlock()
	if n > maxLimiterKeys {
		t.Fatalf("limiter map holds %d keys, cap is %d", n, maxLimiterKeys)
	}
}

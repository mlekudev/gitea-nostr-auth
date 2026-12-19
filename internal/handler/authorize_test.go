package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func authorizeRequest(t *testing.T, h *Handler, query string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("GET", testIssuer+"/authorize"+query, nil)
	rec := httptest.NewRecorder()
	h.Authorize(rec, req)
	return rec
}

func authorizeQuery(t *testing.T, extra string) string {
	t.Helper()
	return "?client_id=" + testClientID + "&response_type=code&redirect_uri=" + url.QueryEscape(testRedirect) + extra
}

func TestAuthorizeRejectsBadRequests(t *testing.T) {
	h := newTestHandler(t)
	longPKCE := strings.Repeat("a", 200)
	tests := []struct {
		name  string
		query string
	}{
		{"missing client_id", "?response_type=code&redirect_uri=" + url.QueryEscape(testRedirect)},
		{"missing redirect_uri", "?client_id=" + testClientID + "&response_type=code"},
		{"wrong response_type", "?client_id=" + testClientID + "&response_type=token&redirect_uri=" + url.QueryEscape(testRedirect)},
		{"unregistered redirect_uri", "?client_id=" + testClientID + "&response_type=code&redirect_uri=" + url.QueryEscape("https://evil.example.com/cb")},
		{"unknown client", "?client_id=nope&response_type=code&redirect_uri=" + url.QueryEscape(testRedirect)},
		{"pkce plain", authorizeQuery(t, "&code_challenge=abc&code_challenge_method=plain")},
		{"pkce method without challenge", authorizeQuery(t, "&code_challenge_method=S256")},
		{"pkce challenge too short", authorizeQuery(t, "&code_challenge=abc&code_challenge_method=S256")},
		{"pkce challenge too long", authorizeQuery(t, "&code_challenge="+longPKCE+"&code_challenge_method=S256")},
		{"nonce too long", authorizeQuery(t, "&nonce="+strings.Repeat("n", 300))},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := authorizeRequest(t, h, tc.query)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400; body %s", rec.Code, rec.Body)
			}
		})
	}
}

func TestAuthorizeRendersChallenge(t *testing.T) {
	h := newTestHandler(t)
	rec := authorizeRequest(t, h, authorizeQuery(t, ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q", got)
	}
	m := noncePattern.FindStringSubmatch(rec.Body.String())
	if m == nil || len(m[1]) != 64 {
		t.Fatalf("no challenge in the page: %s", rec.Body)
	}
	if m2 := noncePattern.FindStringSubmatch(authorizeRequest(t, h, authorizeQuery(t, "")).Body.String()); m2 != nil && m2[1] == m[1] {
		t.Fatal("challenge nonce reused across requests")
	}
}

func TestAuthorizeAcceptsPKCE(t *testing.T) {
	h := newTestHandler(t)
	rec := authorizeRequest(t, h, authorizeQuery(t, "&code_challenge=abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG-_&code_challenge_method=S256&nonce=n1"))
	if rec.Code != http.StatusOK {
		t.Fatalf("valid PKCE rejected: %d %s", rec.Code, rec.Body)
	}
}

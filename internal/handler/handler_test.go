package handler

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"git.smesh.lol/orly/pkg/nostr/encoders/event"
	"git.smesh.lol/orly/pkg/nostr/encoders/tag"
	"git.smesh.lol/orly/pkg/nostr/interfaces/signer/p8k"

	"github.com/mlekudev/gitea-nostr-auth/internal/config"
	"github.com/mlekudev/gitea-nostr-auth/internal/nostr"
	"github.com/mlekudev/gitea-nostr-auth/internal/oauth2"
)

const (
	testSecret   = "0123456789abcdef0123456789abcdef"
	testClientID = "gitea"
	testRedirect = "https://gitea.example.com/user/oauth2/nostr/callback"
	testIssuer   = "https://auth.example.com"
)

func newTestHandler(t *testing.T) *Handler {
	t.Helper()
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080, BaseURL: testIssuer},
		OAuth2: config.OAuth2Config{SigningKey: signingKeyPEM(), Clients: []config.ClientConfig{{
			ClientID:     testClientID,
			ClientSecret: testSecret,
			RedirectURIs: []string{testRedirect},
		}}},
		Nostr: config.NostrConfig{
			ChallengeTTL:   60 * time.Second,
			FallbackRelays: []string{"wss://nos.lol/"},
			MaxUserRelays:  10,
		},
	}
	fetcher, err := nostr.NewFetcher(
		cfg.Nostr.FallbackRelays, false, cfg.Nostr.MaxUserRelays, cfg.Nostr.AllowedRelayHosts,
	)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := oauth2.NewSigner(signingKeyPEM())
	if err != nil {
		t.Fatal(err)
	}
	return &Handler{
		cfg:            cfg,
		store:          oauth2.NewMemoryStore(),
		fetcher:        fetcher,
		signer:         signer,
		authorizeLimit: newLimiter(1000, time.Minute),
		verifyLimit:    newLimiter(1000, time.Minute),
		tokenLimit:     newLimiter(1000, time.Minute),
		userinfoLimit:  newLimiter(1000, time.Minute),
	}
}

func newKey(t *testing.T) *p8k.Signer {
	t.Helper()
	k, err := p8k.New()
	if err != nil {
		t.Fatal(err)
	}
	if err := k.Generate(); err != nil {
		t.Fatal(err)
	}
	return k
}

func signEvent(t *testing.T, k *p8k.Signer, kind uint16, createdAt int64, tags *tag.S) *event.E {
	t.Helper()
	ev := &event.E{Kind: kind, CreatedAt: createdAt, Content: []byte(""), Tags: tags}
	if err := ev.Sign(k); err != nil {
		t.Fatal(err)
	}
	return ev
}

var noncePattern = regexp.MustCompile(`const challenge = "([0-9a-f]+)"`)

func issueNonce(t *testing.T, h *Handler) string {
	t.Helper()
	req := httptest.NewRequest("GET", testIssuer+"/authorize?client_id="+testClientID+
		"&response_type=code&state=st&redirect_uri="+url.QueryEscape(testRedirect), nil)
	rec := httptest.NewRecorder()
	h.Authorize(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("authorize status = %d, body %s", rec.Code, rec.Body)
	}
	m := noncePattern.FindStringSubmatch(rec.Body.String())
	if m == nil {
		t.Fatalf("no challenge in the login page: %s", rec.Body)
	}
	return m[1]
}

func postVerify(t *testing.T, h *Handler, body []byte) (*httptest.ResponseRecorder, VerifyResponse) {
	t.Helper()
	req := httptest.NewRequest("POST", testIssuer+"/verify", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.Verify(rec, req)
	var out VerifyResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("response is not JSON: %s", rec.Body)
	}
	return rec, out
}

func challengeTags(nonce string) *tag.S {
	return tag.NewS(
		tag.NewFromAny("u", testIssuer+"/authorize"),
		tag.NewFromAny("method", "POST"),
		tag.NewFromAny("challenge", nonce),
	)
}

func TestVerifyAcceptsAFreshSignature(t *testing.T) {
	h := newTestHandler(t)
	k := newKey(t)
	nonce := issueNonce(t, h)

	ev := signEvent(t, k, 27235, time.Now().Unix(), challengeTags(nonce))
	rec, out := postVerify(t, h, ev.Marshal(nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if !out.Success || out.RedirectURL == "" {
		t.Fatalf("verify rejected a valid event: %+v", out)
	}
	if !strings.HasPrefix(out.RedirectURL, testRedirect) || !strings.Contains(out.RedirectURL, "code=") {
		t.Fatalf("redirect_url = %q", out.RedirectURL)
	}
	if !strings.Contains(out.RedirectURL, "state=st") {
		t.Errorf("state not echoed: %q", out.RedirectURL)
	}
}

// Regression: an event whose ID is not the hash of its fields must never be
// accepted, even though its signature is valid over the stale ID. This is the
// defect that allowed any published event to be rewritten into a login.
func TestVerifyRejectsRewrittenEvent(t *testing.T) {
	h := newTestHandler(t)
	victim := newKey(t)
	nonce := issueNonce(t, h)

	note := signEvent(t, victim, 1, 1700000000, tag.NewS())
	forged := &event.E{
		ID:        note.ID,
		Pubkey:    note.Pubkey,
		Sig:       note.Sig,
		Kind:      27235,
		CreatedAt: time.Now().Unix(),
		Content:   []byte(""),
		Tags:      tag.NewS(tag.NewFromAny("challenge", nonce)),
	}
	_, out := postVerify(t, h, forged.Marshal(nil))
	if out.Success || out.RedirectURL != "" {
		t.Fatalf("rewritten event accepted: %+v", out)
	}
	if out.Error == "" {
		t.Fatal("rewritten event rejected without an error message")
	}
}

func TestVerifyRejectsWrongKind(t *testing.T) {
	h := newTestHandler(t)
	nonce := issueNonce(t, h)
	ev := signEvent(t, newKey(t), 1, time.Now().Unix(), challengeTags(nonce))
	_, out := postVerify(t, h, ev.Marshal(nil))
	if out.Success || !strings.Contains(out.Error, "kind") {
		t.Fatalf("wrong kind accepted: %+v", out)
	}
}

func TestVerifyRejectsStaleAndFutureTimestamps(t *testing.T) {
	h := newTestHandler(t)
	for name, ts := range map[string]int64{
		"stale":  time.Now().Add(-2 * time.Minute).Unix(),
		"future": time.Now().Add(2 * time.Minute).Unix(),
	} {
		t.Run(name, func(t *testing.T) {
			nonce := issueNonce(t, h)
			ev := signEvent(t, newKey(t), 27235, ts, challengeTags(nonce))
			_, out := postVerify(t, h, ev.Marshal(nil))
			if out.Success || !strings.Contains(out.Error, "timestamp") {
				t.Fatalf("timestamp %d accepted: %+v", ts, out)
			}
		})
	}
}

func TestVerifyRejectsUnknownAndReusedChallenge(t *testing.T) {
	h := newTestHandler(t)
	k := newKey(t)

	_, out := postVerify(t, h, signEvent(t, k, 27235, time.Now().Unix(), challengeTags("0000000000000000000000000000000000000000000000000000000000000000")).Marshal(nil))
	if out.Success || !strings.Contains(out.Error, "challenge") {
		t.Fatalf("unknown challenge accepted: %+v", out)
	}

	nonce := issueNonce(t, h)
	ev := signEvent(t, k, 27235, time.Now().Unix(), challengeTags(nonce))
	if _, out := postVerify(t, h, ev.Marshal(nil)); !out.Success {
		t.Fatalf("first use rejected: %+v", out)
	}
	if _, out := postVerify(t, h, ev.Marshal(nil)); out.Success || !strings.Contains(out.Error, "challenge") {
		t.Fatalf("challenge reused: %+v", out)
	}
}

func TestVerifyRejectsMissingChallengeTag(t *testing.T) {
	h := newTestHandler(t)
	ev := signEvent(t, newKey(t), 27235, time.Now().Unix(), tag.NewS(tag.NewFromAny("u", testIssuer)))
	_, out := postVerify(t, h, ev.Marshal(nil))
	if out.Success || !strings.Contains(out.Error, "challenge") {
		t.Fatalf("missing challenge tag accepted: %+v", out)
	}
}

func TestVerifyRejectsInvalidJSON(t *testing.T) {
	h := newTestHandler(t)
	_, out := postVerify(t, h, []byte(`{"kind":27235}`))
	if out.Success || out.Error == "" {
		t.Fatalf("invalid JSON accepted: %+v", out)
	}
}

func TestVerifyRejectsOversizedBody(t *testing.T) {
	h := newTestHandler(t)
	srv := httptest.NewServer(limitBody(1024)(http.HandlerFunc(h.Verify)))
	defer srv.Close()
	resp, err := http.Post(srv.URL, "application/json", strings.NewReader(strings.Repeat("a", 4096)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", resp.StatusCode)
	}
}

func TestTokenIssue(t *testing.T) {
	h := newTestHandler(t)
	code := issueCode(t, h, "", "")

	rec, out := exchange(t, h, code, "", "")
	if rec.Code != http.StatusOK || out.AccessToken == "" {
		t.Fatalf("token exchange failed: %d %+v", rec.Code, out)
	}
	if len(out.AccessToken) != 64 {
		t.Errorf("access token length = %d", len(out.AccessToken))
	}
	if out.TokenType != "Bearer" || out.ExpiresIn <= 0 {
		t.Errorf("token response = %+v", out)
	}
	if !verifyIDToken(t, h, out.IDToken) {
		t.Errorf("id_token does not verify against the JWKS: %s", out.IDToken)
	}
}

func TestTokenRejectsBadCredentials(t *testing.T) {
	h := newTestHandler(t)
	code := issueCode(t, h, "", "")
	if rec, out := exchange(t, h, code, "", "wrong-secret"); rec.Code != http.StatusUnauthorized || out.Error != "invalid_client" {
		t.Fatalf("wrong secret: %d %+v", rec.Code, out)
	}
	if rec, out := exchangeAs(t, h, "unknown", code, "", testSecret); rec.Code != http.StatusUnauthorized || out.Error != "invalid_client" {
		t.Fatalf("unknown client: %d %+v", rec.Code, out)
	}

	h.cfg.OAuth2.Clients[0].ClientSecret = ""
	code = issueCode(t, h, "", "")
	if rec, out := exchange(t, h, code, "", ""); rec.Code != http.StatusUnauthorized || out.Error != "invalid_client" {
		t.Fatalf("empty configured secret: %d %+v", rec.Code, out)
	}
}

func TestTokenRejectsReplayedCode(t *testing.T) {
	h := newTestHandler(t)
	code := issueCode(t, h, "", "")
	if _, out := exchange(t, h, code, "", ""); out.AccessToken == "" {
		t.Fatalf("first exchange failed: %+v", out)
	}
	if rec, out := exchange(t, h, code, "", ""); rec.Code != http.StatusBadRequest || out.Error != "invalid_grant" {
		t.Fatalf("replayed code: %d %+v", rec.Code, out)
	}
}

func TestTokenRejectsRedirectMismatch(t *testing.T) {
	h := newTestHandler(t)
	code := issueCode(t, h, "", "")
	form := tokenValues(code, "", testSecret)
	form.Set("redirect_uri", "https://evil.example.com/cb")
	req := httptest.NewRequest("POST", testIssuer+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.Token(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d", rec.Code)
	}
}

func TestTokenRejectsQueryStringParameters(t *testing.T) {
	h := newTestHandler(t)
	req := httptest.NewRequest("POST", testIssuer+"/token?code=x&client_id="+testClientID+"&client_secret="+testSecret, strings.NewReader(""))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.Token(rec, req)
	var out TokenResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if rec.Code != http.StatusBadRequest || !strings.Contains(out.ErrorDesc, "query string") {
		t.Fatalf("query string accepted: %d %+v", rec.Code, out)
	}
}

func TestTokenPKCE(t *testing.T) {
	h := newTestHandler(t)
	verifier := "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG-_"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	code := issueCode(t, h, challenge, "S256")
	if rec, out := exchange(t, h, code, "", ""); rec.Code != http.StatusBadRequest || out.Error != "invalid_grant" {
		t.Fatalf("missing verifier: %d %+v", rec.Code, out)
	}
	code = issueCode(t, h, challenge, "S256")
	if rec, out := exchange(t, h, code, "wrong-verifier-that-is-long-enough-000000000000", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("wrong verifier: %d %+v", rec.Code, out)
	}
	code = issueCode(t, h, challenge, "S256")
	if rec, out := exchange(t, h, code, verifier, ""); rec.Code != http.StatusOK || out.AccessToken == "" {
		t.Fatalf("correct verifier: %d %+v", rec.Code, out)
	}
}

func TestTokenAcceptsBasicAuth(t *testing.T) {
	h := newTestHandler(t)
	code := issueCode(t, h, "", "")
	form := tokenValues(code, "", "")
	form.Del("client_id")
	form.Del("client_secret")
	req := httptest.NewRequest("POST", testIssuer+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(testClientID, testSecret)
	rec := httptest.NewRecorder()
	h.Token(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("basic auth rejected: %d %s", rec.Code, rec.Body)
	}
}

func TestTokenSetsNoStore(t *testing.T) {
	h := newTestHandler(t)
	code := issueCode(t, h, "", "")
	rec, _ := exchange(t, h, code, "", "")
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q", got)
	}
}

func issueCode(t *testing.T, h *Handler, challenge, method string) string {
	t.Helper()
	c, err := h.store.CreateAuthCode(testClientID, testRedirect, "pubkeyhex", "st", "nonce", challenge, method)
	if err != nil {
		t.Fatal(err)
	}
	return c.Code
}

func tokenValues(code, verifier, secret string) url.Values {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"client_id":     {testClientID},
		"client_secret": {secret},
		"redirect_uri":  {testRedirect},
	}
	if verifier != "" {
		form.Set("code_verifier", verifier)
	}
	return form
}

func exchange(t *testing.T, h *Handler, code, verifier, secret string) (*httptest.ResponseRecorder, TokenResponse) {
	t.Helper()
	if secret == "" {
		secret = testSecret
	}
	return exchangeAs(t, h, testClientID, code, verifier, secret)
}

func exchangeAs(t *testing.T, h *Handler, clientID, code, verifier, secret string) (*httptest.ResponseRecorder, TokenResponse) {
	t.Helper()
	form := tokenValues(code, verifier, secret)
	if clientID != testClientID {
		form.Set("client_id", clientID)
	}
	req := httptest.NewRequest("POST", testIssuer+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.Token(rec, req)
	var out TokenResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("token response is not JSON: %s", rec.Body)
	}
	return rec, out
}

func verifyIDToken(t *testing.T, h *Handler, token string) bool {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	hb, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return false
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(hb, &header); err != nil || header.Alg != "RS256" {
		return false
	}
	for _, k := range h.signer.PublicJWKS().Keys {
		if k.Kid != header.Kid {
			continue
		}
		nb, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			return false
		}
		eb, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			return false
		}
		e := 0
		for _, b := range eb {
			e = e<<8 | int(b)
		}
		digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		sig, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil {
			return false
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: e}
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig) == nil
	}
	return false
}

func TestSecretMatchesRawAndEncoded(t *testing.T) {
	const s = "abc+def0123456789"
	if !secretMatches(s, s) {
		t.Fatal("raw secret rejected")
	}
	if !secretMatches(s, url.QueryEscape(s)) {
		t.Fatal("form-encoded secret rejected")
	}
	if secretMatches(s, "wrong") {
		t.Fatal("wrong secret accepted")
	}
}

var signingKeyPEM = sync.OnceValue(func() string {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	}))
})

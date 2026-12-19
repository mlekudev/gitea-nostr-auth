package oauth2

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestIDTokenIsSignedAndVerifiable(t *testing.T) {
	s, err := NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	tok, err := s.IDToken("https://auth.example.com", "gitea", "pubkeyhex", "npub0123456789ab", "nonce-1", time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts", len(parts))
	}
	hb, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(hb, &header); err != nil {
		t.Fatal(err)
	}
	if header.Alg != "RS256" {
		t.Fatalf("alg = %q, want RS256", header.Alg)
	}
	if header.Kid == "" {
		t.Fatal("kid is empty")
	}

	jwks := s.PublicJWKS()
	if len(jwks.Keys) != 1 || jwks.Keys[0].Kid != header.Kid {
		t.Fatalf("JWKS does not carry the signing kid: %+v", jwks)
	}
	k := jwks.Keys[0]
	nb, err := base64.RawURLEncoding.DecodeString(k.N)
	if err != nil {
		t.Fatal(err)
	}
	eb, err := base64.RawURLEncoding.DecodeString(k.E)
	if err != nil {
		t.Fatal(err)
	}
	e := 0
	for _, b := range eb {
		e = e<<8 | int(b)
	}
	pub := &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: e}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
		t.Fatalf("signature does not verify: %v", err)
	}

	pb, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(pb, &claims); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{
		"iss":                "https://auth.example.com",
		"aud":                "gitea",
		"sub":                "pubkeyhex",
		"nonce":              "nonce-1",
		"preferred_username": "npub0123456789ab",
	} {
		if got, _ := claims[k].(string); got != want {
			t.Errorf("claim %s = %q, want %q", k, got, want)
		}
	}
	exp, ok := claims["exp"].(float64)
	if !ok || exp <= float64(time.Now().Unix()) {
		t.Errorf("exp claim = %v", claims["exp"])
	}
}

func TestSignersDoNotShareKeys(t *testing.T) {
	a, err := NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	if a.PublicJWKS().Keys[0].Kid == b.PublicJWKS().Keys[0].Kid {
		t.Fatal("two signers produced the same kid")
	}
}

package oauth2

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"time"
)

// Signer issues RS256 id_tokens and publishes the matching JWKS. The key is
// generated at startup: tokens do not outlive the process, which is already true
// of every access token and code in this server, but it also means a restart
// invalidates id_tokens at relying parties that cache them.
type Signer struct {
	key *rsa.PrivateKey
	kid string
}

// NewSigner generates a fresh RSA-2048 signing key.
func NewSigner() (*Signer, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generate signing key: %w", err)
	}
	sum := sha256.Sum256(key.N.Bytes())
	kid := base64.RawURLEncoding.EncodeToString(sum[:8])
	return &Signer{key: key, kid: kid}, nil
}

type idTokenClaims struct {
	Issuer            string `json:"iss"`
	Subject           string `json:"sub"`
	Audience          string `json:"aud"`
	Expiry            int64  `json:"exp"`
	IssuedAt          int64  `json:"iat"`
	AuthTime          int64  `json:"auth_time"`
	Nonce             string `json:"nonce,omitempty"`
	PreferredUsername string `json:"preferred_username,omitempty"`
}

// IDToken returns a signed RS256 JWT for the given subject.
func (s *Signer) IDToken(
	issuer, audience, subject, username, nonce string,
	authTime time.Time,
	ttl time.Duration,
) (string, error) {
	now := time.Now()
	header := map[string]string{"alg": "RS256", "typ": "JWT", "kid": s.kid}
	claims := idTokenClaims{
		Issuer:            issuer,
		Subject:           subject,
		Audience:          audience,
		Expiry:            now.Add(ttl).Unix(),
		IssuedAt:          now.Unix(),
		AuthTime:          authTime.Unix(),
		Nonce:             nonce,
		PreferredUsername: username,
	}

	hb, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	cb, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hb) + "." +
		base64.RawURLEncoding.EncodeToString(cb)

	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, s.key, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// JWKS is the public key set for the discovery document.
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// JWK is one RSA public key.
type JWK struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// PublicJWKS returns the key set clients use to verify id_tokens.
func (s *Signer) PublicJWKS() JWKS {
	e := make([]byte, 4)
	binary.BigEndian.PutUint32(e, uint32(s.key.PublicKey.E))
	// Strip leading zero bytes of the exponent.
	for len(e) > 1 && e[0] == 0 {
		e = e[1:]
	}
	return JWKS{Keys: []JWK{{
		Kty: "RSA",
		Use: "sig",
		Kid: s.kid,
		Alg: "RS256",
		N:   base64.RawURLEncoding.EncodeToString(s.key.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString(e),
	}}}
}

package oauth2

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"time"
)

// MinSigningKeyBits is the smallest RSA key the signer accepts.
const MinSigningKeyBits = 2048

// Signer issues RS256 id_tokens and publishes the matching JWKS. The key is
// supplied by the operator, not generated: a key that changes on restart
// invalidates every id_token still in flight, and a key that appears on first
// run is a key nobody chose.
type Signer struct {
	key *rsa.PrivateKey
	kid string
}

// NewSigner parses a PEM encoded RSA private key, PKCS#1 or PKCS#8.
func NewSigner(keyPEM string) (*Signer, error) {
	if keyPEM == "" {
		return nil, fmt.Errorf(
			"no signing key: set oauth2.signing_key or OAUTH2_SIGNING_KEY; " +
				"generate one with: openssl genrsa 2048",
		)
	}
	block, _ := pem.Decode([]byte(keyPEM))
	if block == nil {
		return nil, fmt.Errorf("signing key is not PEM encoded")
	}
	var key *rsa.PrivateKey
	switch block.Type {
	case "RSA PRIVATE KEY":
		k, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse PKCS#1 signing key: %w", err)
		}
		key = k
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse PKCS#8 signing key: %w", err)
		}
		rk, ok := k.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("signing key is not RSA")
		}
		key = rk
	default:
		return nil, fmt.Errorf("unsupported signing key type %q", block.Type)
	}
	if key.N.BitLen() < MinSigningKeyBits {
		return nil, fmt.Errorf(
			"signing key is %d bits, minimum is %d", key.N.BitLen(), MinSigningKeyBits,
		)
	}
	if err := key.Validate(); err != nil {
		return nil, fmt.Errorf("signing key is invalid: %w", err)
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

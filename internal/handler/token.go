package handler

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/mlekudev/gitea-nostr-auth/internal/config"
	"github.com/mlekudev/gitea-nostr-auth/internal/nostr"
)

type TokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
	IDToken     string `json:"id_token,omitempty"`
	Error       string `json:"error,omitempty"`
	ErrorDesc   string `json:"error_description,omitempty"`
}

func (h *Handler) Token(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	noStore(w)

	// RFC 6749 requires the token request parameters in the body. Accepting them
	// in the query string puts client secrets and codes into proxy and browser
	// history.
	if r.URL.RawQuery != "" {
		writeTokenError(w, http.StatusBadRequest, "invalid_request", "token parameters must not be sent in the query string")
		return
	}

	if err := r.ParseForm(); err != nil {
		var tooLarge *http.MaxBytesError
		status := http.StatusBadRequest
		if errors.As(err, &tooLarge) {
			status = http.StatusRequestEntityTooLarge
		}
		writeTokenError(w, status, "invalid_request", "failed to parse form")
		return
	}

	clientID, clientSecret := extractClientCredentials(r)

	grantType := r.FormValue("grant_type")
	code := r.FormValue("code")
	redirectURI := r.FormValue("redirect_uri")

	if formClientID := r.FormValue("client_id"); formClientID != "" {
		clientID = formClientID
	}
	if formClientSecret := r.FormValue("client_secret"); formClientSecret != "" {
		clientSecret = formClientSecret
	}

	if grantType != "authorization_code" {
		writeTokenError(w, http.StatusBadRequest, "unsupported_grant_type", "only authorization_code is supported")
		return
	}

	client := h.cfg.GetClient(clientID)
	if client == nil {
		writeTokenError(w, http.StatusUnauthorized, "invalid_client", "unknown client_id")
		return
	}

	// A client configured without a secret must never authenticate. Comparing two
	// empty strings is a successful constant-time compare, so this is checked
	// explicitly.
	if len(client.ClientSecret) < config.MinClientSecretLen || clientSecret == "" {
		log.Printf("client %q has no usable secret; refusing token request", clientID)
		writeTokenError(w, http.StatusUnauthorized, "invalid_client", "client is not configured with a secret")
		return
	}
	if !secretMatches(client.ClientSecret, clientSecret) {
		writeTokenError(w, http.StatusUnauthorized, "invalid_client", "invalid client_secret")
		return
	}

	// Take the code: lookup and removal happen under one lock, so a code can only
	// be redeemed once.
	authCode, err := h.store.TakeAuthCode(code)
	if err != nil || authCode == nil {
		writeTokenError(w, http.StatusBadRequest, "invalid_grant", "invalid or expired authorization code")
		return
	}

	if authCode.ClientID != clientID {
		writeTokenError(w, http.StatusBadRequest, "invalid_grant", "code was not issued to this client")
		return
	}

	if authCode.RedirectURI != redirectURI {
		writeTokenError(w, http.StatusBadRequest, "invalid_grant", "redirect_uri mismatch")
		return
	}

	if authCode.CodeChallenge != "" {
		verifier := r.FormValue("code_verifier")
		if !pkcePattern.MatchString(verifier) {
			writeTokenError(w, http.StatusBadRequest, "invalid_grant", "code_verifier missing or malformed")
			return
		}
		sum := sha256.Sum256([]byte(verifier))
		computed := base64.RawURLEncoding.EncodeToString(sum[:])
		if subtle.ConstantTimeCompare([]byte(computed), []byte(authCode.CodeChallenge)) != 1 {
			writeTokenError(w, http.StatusBadRequest, "invalid_grant", "code_verifier does not match")
			return
		}
	}

	accessToken, err := h.store.CreateAccessToken(authCode.Pubkey, clientID)
	if err != nil {
		log.Printf("failed to create access token: %v", err)
		writeTokenError(w, http.StatusInternalServerError, "server_error", "failed to create token")
		return
	}

	username := nostr.UsernameFromPubkey(authCode.Pubkey)
	idToken, err := h.signer.IDToken(
		h.cfg.Server.BaseURL,
		clientID,
		authCode.Pubkey,
		username,
		authCode.Nonce,
		authCode.CreatedAt,
		time.Hour,
	)
	if err != nil {
		log.Printf("failed to sign id token: %v", err)
		writeTokenError(w, http.StatusInternalServerError, "server_error", "failed to sign id token")
		return
	}

	json.NewEncoder(w).Encode(TokenResponse{
		AccessToken: accessToken.Token,
		TokenType:   "Bearer",
		ExpiresIn:   int(time.Until(accessToken.ExpiresAt).Seconds()),
		IDToken:     idToken,
	})
}

func writeTokenError(w http.ResponseWriter, status int, code, desc string) {
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(TokenResponse{Error: code, ErrorDesc: desc})
}

// secretMatches compares the configured secret with the presented one. RFC 6749
// says Basic credentials are form-encoded, but not every client encodes them, and
// a raw space would decode to "+" the wrong way round, so both forms are tried.
func secretMatches(configured, presented string) bool {
	if subtle.ConstantTimeCompare([]byte(configured), []byte(presented)) == 1 {
		return true
	}
	dec, err := url.QueryUnescape(presented)
	if err != nil || dec == presented {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(configured), []byte(dec)) == 1
}

func extractClientCredentials(r *http.Request) (clientID, clientSecret string) {
	authHeader := r.Header.Get("Authorization")
	if strings.HasPrefix(authHeader, "Basic ") {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(authHeader, "Basic "))
		if err == nil {
			// RFC 6749 section 2.3.1: both halves are form-encoded.
			parts := strings.SplitN(string(decoded), ":", 2)
			if len(parts) == 2 {
				return parts[0], parts[1]
			}
		}
	}
	return "", ""
}

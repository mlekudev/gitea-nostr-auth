package handler

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"time"

	"git.smesh.lol/orly/pkg/nostr/encoders/event"
	"git.smesh.lol/orly/pkg/nostr/encoders/hex"
)

type VerifyResponse struct {
	Success     bool   `json:"success"`
	RedirectURL string `json:"redirect_url,omitempty"`
	Error       string `json:"error,omitempty"`
}

func (h *Handler) Verify(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	noStore(w)

	body, err := io.ReadAll(r.Body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
		}
		writeVerifyError(w, "invalid request body")
		return
	}

	var ev event.E
	if _, err := ev.Unmarshal(body); err != nil {
		writeVerifyError(w, "invalid event JSON")
		return
	}

	// Verify event kind (NIP-98 HTTP Auth)
	if ev.Kind != 27235 {
		writeVerifyError(w, "invalid event kind, expected 27235")
		return
	}

	// Verify timestamp is within window
	eventTime := time.Unix(ev.CreatedAt, 0)
	if time.Since(eventTime) > h.cfg.Nostr.ChallengeTTL {
		writeVerifyError(w, "event timestamp too old")
		return
	}
	if eventTime.After(time.Now().Add(time.Minute)) {
		writeVerifyError(w, "event timestamp in future")
		return
	}

	// The event ID must be the hash of the event fields. Verify() alone is not
	// sufficient: it can accept a signature over a stale ID attached to
	// rewritten fields.
	if !bytes.Equal(ev.ID, ev.GetIDBytes()) {
		writeVerifyError(w, "event id does not match fields")
		return
	}

	// Verify signature
	ok, err := ev.Verify()
	if err != nil || !ok {
		log.Printf("signature verification failed: %v", err)
		writeVerifyError(w, "invalid signature")
		return
	}

	// Extract challenge from tags
	var challengeNonce string
	if ev.Tags != nil {
		for _, t := range *ev.Tags {
			ss := t.ToSliceOfStrings()
			if len(ss) >= 2 && ss[0] == "challenge" {
				challengeNonce = ss[1]
				break
			}
		}
	}

	if challengeNonce == "" {
		writeVerifyError(w, "missing challenge tag")
		return
	}

	// Take the challenge: lookup and removal happen under one lock, so a nonce
	// can only produce one authorization code.
	challenge, err := h.store.TakeChallenge(challengeNonce)
	if err != nil || challenge == nil {
		writeVerifyError(w, "invalid or expired challenge")
		return
	}

	// Convert binary pubkey to hex string for storage
	pubkeyHex := string(hex.Enc(ev.Pubkey))

	authCode, err := h.store.CreateAuthCode(
		challenge.ClientID,
		challenge.RedirectURI,
		pubkeyHex,
		challenge.State,
		challenge.NonceOIDC,
		challenge.CodeChallenge,
		challenge.CodeChallengeMethod,
	)
	if err != nil {
		log.Printf("failed to create auth code: %v", err)
		writeVerifyError(w, "internal error")
		return
	}

	redirectURL, err := url.Parse(challenge.RedirectURI)
	if err != nil {
		log.Printf("invalid redirect URI: %v", err)
		writeVerifyError(w, "internal error")
		return
	}

	q := redirectURL.Query()
	q.Set("code", authCode.Code)
	if challenge.State != "" {
		q.Set("state", challenge.State)
	}
	redirectURL.RawQuery = q.Encode()

	json.NewEncoder(w).Encode(
		VerifyResponse{
			Success:     true,
			RedirectURL: redirectURL.String(),
		},
	)
}

func writeVerifyError(w http.ResponseWriter, msg string) {
	json.NewEncoder(w).Encode(VerifyResponse{Error: msg})
}

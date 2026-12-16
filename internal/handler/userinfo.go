package handler

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"

	"github.com/mlekudev/gitea-nostr-auth/internal/nostr"
)

type UserInfoResponse struct {
	Sub               string `json:"sub"`
	Name              string `json:"name,omitempty"`
	PreferredUsername string `json:"preferred_username"`
	Email             string `json:"email,omitempty"`
	EmailVerified     bool   `json:"email_verified"`
	Picture           string `json:"picture,omitempty"`
	Profile           string `json:"profile,omitempty"`
	Website           string `json:"website,omitempty"`
	// Nip05 is the identifier the user published in their profile. It is not
	// verified and is deliberately not mapped to email.
	Nip05     string `json:"nip05,omitempty"`
	Error     string `json:"error,omitempty"`
	ErrorDesc string `json:"error_description,omitempty"`
}

func (h *Handler) UserInfo(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	noStore(w)

	authHeader := r.Header.Get("Authorization")
	if !strings.HasPrefix(authHeader, "Bearer ") {
		writeUserInfoError(w, "missing or invalid Authorization header")
		return
	}

	token := strings.TrimPrefix(authHeader, "Bearer ")

	accessToken, err := h.store.GetAccessToken(token)
	if err != nil || accessToken == nil {
		writeUserInfoError(w, "token is invalid or expired")
		return
	}

	pubkey := accessToken.Pubkey
	npub := nostr.PubkeyToNpub(pubkey)

	log.Printf("Fetching profile for %s from relays...", nostr.TruncateNpub(npub))
	profile := h.fetcher.FetchProfile(r.Context(), pubkey)

	response := UserInfoResponse{
		Sub:               pubkey,
		PreferredUsername: nostr.UsernameFromPubkey(pubkey),
		Name:              nostr.TruncateNpub(npub),
		Email:             nostr.GeneratePlaceholderEmail(pubkey),
		EmailVerified:     false,
	}

	if profile != nil {
		log.Printf("Got profile for %s", nostr.TruncateNpub(npub))

		if display := profile.GetDisplayName(); display != "" {
			response.Name = nostr.SanitizeText(display, 64)
		}
		response.Picture = nostr.SanitizeURL(profile.Picture)
		response.Website = nostr.SanitizeURL(profile.Website)
		response.Profile = nostr.SanitizeText(profile.About, 512)
		response.Nip05 = nostr.SanitizeText(profile.Nip05, 128)
	}

	json.NewEncoder(w).Encode(response)
}

func writeUserInfoError(w http.ResponseWriter, desc string) {
	noStore(w)
	w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
	w.WriteHeader(http.StatusUnauthorized)
	json.NewEncoder(w).Encode(UserInfoResponse{
		Error:     "invalid_token",
		ErrorDesc: desc,
	})
}

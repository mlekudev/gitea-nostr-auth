package nostr

import (
	"net/url"
	"strings"
	"unicode"

	"git.smesh.lol/orly/pkg/nostr/encoders/bech32encoding"
	"git.smesh.lol/orly/pkg/nostr/encoders/hex"
)

// PubkeyToNpub converts a hex public key to bech32 npub format
func PubkeyToNpub(hexPubkey string) string {
	npub, err := bech32encoding.HexToNpub([]byte(hexPubkey))
	if err != nil {
		// If encoding fails, return truncated hex
		if len(hexPubkey) > 16 {
			return hexPubkey[:16] + "..."
		}
		return hexPubkey
	}
	return string(npub)
}

// NpubToPubkey converts a bech32 npub to hex public key
func NpubToPubkey(npub string) (string, error) {
	pkBytes, err := bech32encoding.NpubToBytes([]byte(npub))
	if err != nil {
		return "", err
	}
	return hex.Enc(pkBytes), nil
}

// TruncateNpub returns a shortened npub for display
func TruncateNpub(npub string) string {
	if len(npub) <= 20 {
		return npub
	}
	return npub[:12] + "..." + npub[len(npub)-8:]
}

// UsernameFromPubkey returns the account name for a pubkey: the fixed prefix
// "npub" plus the first 16 hex characters. It is deterministic, derived only
// from the key, safe for Gitea's username rules and impossible for a user to
// choose. Profile text must never determine an account name: doing so lets one
// user claim another user's handle before they register.
func UsernameFromPubkey(hexPubkey string) string {
	h := strings.ToLower(hexPubkey)
	if len(h) > 16 {
		h = h[:16]
	}
	if h == "" {
		return "npub"
	}
	return "npub" + h
}

// GenerateUsername is kept for compatibility; it is the same deterministic name.
func GenerateUsername(hexPubkey string) string {
	return UsernameFromPubkey(hexPubkey)
}

// GeneratePlaceholderEmail creates a non-routable placeholder address. The
// .invalid TLD is reserved by RFC 6761, so this can never collide with a real
// mailbox and cannot be used to link an account by email.
func GeneratePlaceholderEmail(hexPubkey string) string {
	return UsernameFromPubkey(hexPubkey) + "@nostr.invalid"
}

// SanitizeText strips control characters and truncates to max runes.
func SanitizeText(s string, max int) string {
	s = strings.Map(
		func(r rune) rune {
			if unicode.IsControl(r) {
				return -1
			}
			return r
		}, s,
	)
	s = strings.TrimSpace(s)
	if len([]rune(s)) > max {
		s = string([]rune(s)[:max])
	}
	return s
}

// SanitizeURL returns the URL only if it is a plain http(s) URL, otherwise "".
func SanitizeURL(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 512 {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return ""
	}
	if u.Host == "" {
		return ""
	}
	return u.String()
}

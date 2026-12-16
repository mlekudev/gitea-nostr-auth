package nostr

// Nip65Relay represents a relay from a user's NIP-65 relay list
type Nip65Relay struct {
	URL   string `json:"url"`
	Read  bool   `json:"read"`
	Write bool   `json:"write"`
}

// ProfileMetadata represents parsed kind 0 profile data
type ProfileMetadata struct {
	Pubkey      string `json:"pubkey"`
	Name        string `json:"name,omitempty"`
	DisplayName string `json:"display_name,omitempty"`
	Picture     string `json:"picture,omitempty"`
	Banner      string `json:"banner,omitempty"`
	About       string `json:"about,omitempty"`
	Website     string `json:"website,omitempty"`
	Nip05       string `json:"nip05,omitempty"`
	Lud06       string `json:"lud06,omitempty"`
	Lud16       string `json:"lud16,omitempty"`
}

// GetUsername returns the account name. It is derived from the pubkey only:
// profile text is attacker-chosen and must never decide an account name.
func (p *ProfileMetadata) GetUsername() string {
	return UsernameFromPubkey(p.Pubkey)
}

// GetDisplayName returns the best display name
func (p *ProfileMetadata) GetDisplayName() string {
	if p.DisplayName != "" {
		return p.DisplayName
	}
	if p.Name != "" {
		return p.Name
	}
	return TruncateNpub(PubkeyToNpub(p.Pubkey))
}

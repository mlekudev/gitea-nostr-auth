package config

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	// MinClientSecretLen is the shortest client secret the server will start with.
	MinClientSecretLen = 16
	// DefaultChallengeTTL is how long a login challenge stays valid.
	DefaultChallengeTTL = 60 * time.Second
	// DefaultMaxUserRelays caps how many relays are taken from a user's NIP-65 list.
	DefaultMaxUserRelays = 10
)

type Config struct {
	Server ServerConfig `yaml:"server"`
	OAuth2 OAuth2Config `yaml:"oauth2"`
	Nostr  NostrConfig  `yaml:"nostr"`
}

type ServerConfig struct {
	Port    int    `yaml:"port"`
	Host    string `yaml:"host"`
	BaseURL string `yaml:"base_url"`
	// TrustedProxies are CIDR ranges whose X-Forwarded-For header is honoured.
	// Empty means RemoteAddr is used and the header is ignored.
	TrustedProxies []string `yaml:"trusted_proxies"`
}

func (s ServerConfig) Address() string {
	host := s.Host
	if host == "" {
		host = "0.0.0.0"
	}
	return fmt.Sprintf("%s:%d", host, s.Port)
}

type OAuth2Config struct {
	Clients []ClientConfig `yaml:"clients"`
	// SigningKey is the PEM encoded RSA private key used to sign id_tokens.
	// There is no generated default: the operator supplies the key.
	SigningKey string `yaml:"signing_key"`
}

type ClientConfig struct {
	ClientID     string   `yaml:"client_id"`
	ClientSecret string   `yaml:"client_secret"`
	RedirectURIs []string `yaml:"redirect_uris"`
}

type NostrConfig struct {
	ChallengeTTL   time.Duration `yaml:"challenge_ttl"`
	FallbackRelays []string      `yaml:"fallback_relays"`
	// MaxUserRelays caps how many relays are taken from a user's NIP-65 list.
	MaxUserRelays int `yaml:"max_user_relays"`
	// AllowedRelayHosts, when non-empty, is the only set of hosts the server will
	// connect to. An entry is an exact host, or "*.example.com" for that host and
	// every subdomain of it.
	AllowedRelayHosts []string `yaml:"allowed_relay_hosts"`
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var cfg Config
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("failed to parse config: %w", err)
	}

	cfg.setDefaults()
	return &cfg, nil
}

// FromEnv builds a configuration from environment variables. A variable that is
// set but malformed is an error. A required variable that is not set is an
// error: falling back to a default here would hide a deployment that was never
// given the credentials it needs.
func FromEnv() (*Config, error) {
	cfg := &Config{}
	var missing []string

	// Server config
	if baseURL := os.Getenv("BASE_URL"); baseURL != "" {
		cfg.Server.BaseURL = baseURL
	} else {
		missing = append(missing, "BASE_URL")
	}
	if port := os.Getenv("PORT"); port != "" {
		p, err := strconv.Atoi(port)
		if err != nil {
			return nil, fmt.Errorf("PORT %q is not a number: %w", port, err)
		}
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("PORT %d is out of range 1-65535", p)
		}
		cfg.Server.Port = p
	} else {
		missing = append(missing, "PORT")
	}
	cfg.Server.Host = os.Getenv("HOST")
	if proxies := os.Getenv("TRUSTED_PROXIES"); proxies != "" {
		cfg.Server.TrustedProxies = splitTrim(proxies)
	}

	// OAuth2 client config (single client from env)
	clientID := os.Getenv("OAUTH2_CLIENT_ID")
	clientSecret := os.Getenv("OAUTH2_CLIENT_SECRET")
	redirectURIs := os.Getenv("OAUTH2_REDIRECT_URIS")
	cfg.OAuth2.SigningKey = os.Getenv("OAUTH2_SIGNING_KEY")
	if cfg.OAuth2.SigningKey == "" {
		missing = append(missing, "OAUTH2_SIGNING_KEY")
	}
	if clientID == "" {
		missing = append(missing, "OAUTH2_CLIENT_ID")
	}
	if clientSecret == "" {
		missing = append(missing, "OAUTH2_CLIENT_SECRET")
	}
	if redirectURIs == "" {
		missing = append(missing, "OAUTH2_REDIRECT_URIS")
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf(
			"environment is missing required variables: %s",
			strings.Join(missing, ", "),
		)
	}
	cfg.OAuth2.Clients = []ClientConfig{
		{
			ClientID:     clientID,
			ClientSecret: clientSecret,
			RedirectURIs: splitTrim(redirectURIs),
		},
	}

	// Nostr config
	if ttl := os.Getenv("NOSTR_CHALLENGE_TTL"); ttl != "" {
		d, err := time.ParseDuration(ttl)
		if err != nil {
			return nil, fmt.Errorf(
				"NOSTR_CHALLENGE_TTL %q is not a duration: %w", ttl, err,
			)
		}
		cfg.Nostr.ChallengeTTL = d
	}
	if relays := os.Getenv("NOSTR_FALLBACK_RELAYS"); relays != "" {
		cfg.Nostr.FallbackRelays = splitTrim(relays)
	}
	if n := os.Getenv("NOSTR_MAX_USER_RELAYS"); n != "" {
		v, err := strconv.Atoi(n)
		if err != nil {
			return nil, fmt.Errorf(
				"NOSTR_MAX_USER_RELAYS %q is not a number: %w", n, err,
			)
		}
		cfg.Nostr.MaxUserRelays = v
	}

	cfg.setDefaults()
	return cfg, nil
}

func splitTrim(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// DefaultFallbackRelays are well-known relays that aggregate profile data
var DefaultFallbackRelays = []string{
	"wss://nostr.wine/",
	"wss://nos.lol/",
	"wss://relay.primal.net/",
	"wss://purplepag.es/",
}

// setDefaults fills the fields that are genuinely optional. Port and BaseURL are
// not: Validate rejects a configuration that does not set both.
func (c *Config) setDefaults() {
	if c.Nostr.ChallengeTTL == 0 {
		c.Nostr.ChallengeTTL = DefaultChallengeTTL
	}
	if len(c.Nostr.FallbackRelays) == 0 {
		c.Nostr.FallbackRelays = DefaultFallbackRelays
	}
	if c.Nostr.MaxUserRelays <= 0 {
		c.Nostr.MaxUserRelays = DefaultMaxUserRelays
	}
}

// Validate refuses to start with a configuration that would be insecure or
// unusable. It is checked once at startup so that no request can arrive against
// an empty secret, a plaintext issuer or an unknown field.
func (c *Config) Validate() error {
	c.setDefaults()
	if c.Server.Port < 1 || c.Server.Port > 65535 {
		return fmt.Errorf("server.port must be between 1 and 65535, got %d", c.Server.Port)
	}
	if c.Server.BaseURL == "" {
		return fmt.Errorf("server.base_url is required")
	}

	base, err := url.Parse(c.Server.BaseURL)
	if err != nil {
		return fmt.Errorf("server.base_url is not a URL: %w", err)
	}
	if base.Host == "" {
		return fmt.Errorf(
			"server.base_url must be absolute, got %q", c.Server.BaseURL,
		)
	}
	if base.Scheme != "https" && !isLoopbackHost(base.Hostname()) {
		return fmt.Errorf(
			"server.base_url must use https outside localhost, got %q",
			c.Server.BaseURL,
		)
	}
	if base.Path != "" && base.Path != "/" {
		return fmt.Errorf(
			"server.base_url must not carry a path, got %q", c.Server.BaseURL,
		)
	}
	// A loopback base URL means the operator is running this locally. Do not
	// silently listen on every interface in that case.
	if c.Server.Host == "" && isLoopbackHost(base.Hostname()) {
		c.Server.Host = "127.0.0.1"
	}
	if c.OAuth2.SigningKey == "" {
		return fmt.Errorf(
			"oauth2.signing_key is required; generate one with: openssl genrsa 2048",
		)
	}
	if len(c.OAuth2.Clients) == 0 {
		return fmt.Errorf("oauth2.clients is empty")
	}
	seen := map[string]bool{}
	for i, cl := range c.OAuth2.Clients {
		if cl.ClientID == "" {
			return fmt.Errorf("oauth2.clients[%d].client_id is empty", i)
		}
		if seen[cl.ClientID] {
			return fmt.Errorf(
				"oauth2.clients[%d].client_id %q is duplicated", i, cl.ClientID,
			)
		}
		seen[cl.ClientID] = true
		if len(cl.ClientSecret) < MinClientSecretLen {
			return fmt.Errorf(
				"oauth2.clients[%d].client_secret is empty or shorter than %d bytes; "+
					"generate one with: openssl rand -hex 32", i,
				MinClientSecretLen,
			)
		}
		if len(cl.RedirectURIs) == 0 {
			return fmt.Errorf("oauth2.clients[%d].redirect_uris is empty", i)
		}
		for _, ru := range cl.RedirectURIs {
			u, err := url.Parse(ru)
			if err != nil {
				return fmt.Errorf(
					"oauth2.clients[%d].redirect_uris: %w", i, err,
				)
			}
			if u.Scheme != "https" && !(u.Scheme == "http" && isLoopbackHost(u.Hostname())) {
				return fmt.Errorf(
					"oauth2.clients[%d] redirect_uri %q must be https", i, ru,
				)
			}
			if u.Host == "" || u.Fragment != "" {
				return fmt.Errorf(
					"oauth2.clients[%d] redirect_uri %q is malformed", i, ru,
				)
			}
		}
	}
	if c.Nostr.ChallengeTTL < 10*time.Second || c.Nostr.ChallengeTTL > 5*time.Minute {
		return fmt.Errorf(
			"nostr.challenge_ttl must be between 10s and 5m, got %s",
			c.Nostr.ChallengeTTL,
		)
	}
	if len(c.Nostr.FallbackRelays) == 0 {
		return fmt.Errorf("nostr.fallback_relays is empty")
	}
	for _, r := range c.Nostr.FallbackRelays {
		if err := ValidateRelayURL(r); err != nil {
			return fmt.Errorf("nostr.fallback_relays: %w", err)
		}
	}
	for _, h := range c.Nostr.AllowedRelayHosts {
		if err := ValidateRelayHostPattern(h); err != nil {
			return fmt.Errorf("nostr.allowed_relay_hosts: %w", err)
		}
	}
	if len(c.Nostr.AllowedRelayHosts) > 0 {
		for _, r := range c.Nostr.FallbackRelays {
			u, err := url.Parse(r)
			if err != nil {
				return fmt.Errorf("nostr.fallback_relays: %w", err)
			}
			if !HostAllowed(u.Hostname(), c.Nostr.AllowedRelayHosts) {
				return fmt.Errorf(
					"nostr.fallback_relays: %q is not in nostr.allowed_relay_hosts", r,
				)
			}
		}
	}
	if c.Nostr.MaxUserRelays < 1 || c.Nostr.MaxUserRelays > 50 {
		return fmt.Errorf("nostr.max_user_relays must be between 1 and 50")
	}
	if _, err := c.TrustedProxyNets(); err != nil {
		return err
	}
	return nil
}

// TrustedProxyNets parses server.trusted_proxies.
func (c *Config) TrustedProxyNets() ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, s := range c.Server.TrustedProxies {
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			return nil, fmt.Errorf(
				"server.trusted_proxies: %q is not a CIDR", s,
			)
		}
		if ones, _ := n.Mask.Size(); ones == 0 {
			return nil, fmt.Errorf(
				"server.trusted_proxies: %q trusts every address, which makes "+
					"X-Forwarded-For spoofable", s,
			)
		}
		out = append(out, n)
	}
	return out, nil
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// ValidateRelayURL checks a relay address for shape: scheme, host, port and
// absence of userinfo. Plain ws is only accepted for a loopback or private host,
// which is the local development case. Address resolution and the public-range
// check happen at connect time, in the nostr package, so a DNS outage cannot stop
// startup.
func ValidateRelayURL(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return fmt.Errorf("empty relay URL")
	}
	u, err := url.Parse(s)
	if err != nil {
		return fmt.Errorf("relay %q: %w", raw, err)
	}
	switch u.Scheme {
	case "wss":
	case "ws":
		if !isPrivateHost(u.Hostname()) {
			return fmt.Errorf(
				"relay %q: ws is only allowed for loopback or private hosts", raw,
			)
		}
	default:
		return fmt.Errorf("relay %q: scheme must be wss or ws", raw)
	}
	if u.Host == "" || u.Hostname() == "" {
		return fmt.Errorf("relay %q: missing host", raw)
	}
	if u.User != nil {
		return fmt.Errorf("relay %q: userinfo is not allowed", raw)
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("relay %q: bad port", raw)
		}
	}
	return nil
}

// ValidateRelayHostPattern checks one allowed_relay_hosts entry: a hostname or
// IP, optionally prefixed with "*." to match that host and its subdomains.
func ValidateRelayHostPattern(s string) error {
	h := strings.TrimPrefix(strings.TrimSpace(strings.ToLower(s)), "*.")
	if h == "" {
		return fmt.Errorf("empty host in %q", s)
	}
	if len(h) > 253 {
		return fmt.Errorf("host %q is too long", s)
	}
	if strings.ContainsAny(h, "/:@?#[] \t") {
		return fmt.Errorf("host %q must be a bare host, not a URL", s)
	}
	if net.ParseIP(h) != nil {
		return nil
	}
	if strings.Contains(h, "..") || strings.HasPrefix(h, ".") ||
		strings.HasSuffix(h, ".") || strings.HasPrefix(h, "-") ||
		strings.HasSuffix(h, "-") || strings.Contains(h, ".-") ||
		strings.Contains(h, "-.") {
		return fmt.Errorf("host %q is malformed", s)
	}
	for _, r := range h {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '.' && r != '-' {
			return fmt.Errorf("host %q carries an invalid character", s)
		}
	}
	return nil
}

// isPrivateHost reports whether the host is loopback, private or link-local.
func isPrivateHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
}

// HostAllowed reports whether host matches the allowlist. An empty allowlist
// allows everything; the address rules still apply at dial time.
func HostAllowed(host string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	for _, a := range allowed {
		a = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(a)), ".")
		if strings.HasPrefix(a, "*.") {
			base := a[2:]
			if h == base || strings.HasSuffix(h, "."+base) {
				return true
			}
			continue
		}
		if h == a {
			return true
		}
	}
	return false
}

// HostExplicitlyAllowed reports whether host matches an exact, non-wildcard
// allowlist entry. Only these entries let a relay resolve to a private address:
// a wildcard is a name pattern, and a name can be rebound.
func HostExplicitlyAllowed(host string, allowed []string) bool {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	for _, a := range allowed {
		a = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(a)), ".")
		if a == "" || strings.HasPrefix(a, "*.") {
			continue
		}
		if h == a {
			return true
		}
	}
	return false
}

// PrivateHostPermitted reports whether the host is private and explicitly
// allowlisted, which is the only case where the public-address check is skipped.
func PrivateHostPermitted(host string, allowed []string) bool {
	return isPrivateHost(host) && HostExplicitlyAllowed(host, allowed)
}

func (c *Config) GetClient(clientID string) *ClientConfig {
	for i := range c.OAuth2.Clients {
		if c.OAuth2.Clients[i].ClientID == clientID {
			return &c.OAuth2.Clients[i]
		}
	}
	return nil
}

func (c *Config) ValidateRedirectURI(clientID, redirectURI string) bool {
	client := c.GetClient(clientID)
	if client == nil {
		return false
	}
	for _, uri := range client.RedirectURIs {
		if uri == redirectURI {
			return true
		}
	}
	return false
}

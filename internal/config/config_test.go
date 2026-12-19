package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	testSecret     = "0123456789abcdef0123456789abcdef"
	testSigningKey = "-----BEGIN RSA PRIVATE KEY----- (set in tests)"
)

func baseConfig() *Config {
	return &Config{
		Server: ServerConfig{Port: 8080, BaseURL: "https://auth.example.com"},
		OAuth2: OAuth2Config{SigningKey: testSigningKey, Clients: []ClientConfig{{
			ClientID:     "gitea",
			ClientSecret: testSecret,
			RedirectURIs: []string{"https://gitea.example.com/user/oauth2/nostr/callback"},
		}}},
		Nostr: NostrConfig{
			ChallengeTTL:   60 * time.Second,
			FallbackRelays: []string{"wss://nos.lol/"},
		},
	}
}

func TestValidateAcceptsValidConfig(t *testing.T) {
	if err := baseConfig().Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
}

func TestValidateAcceptsLoopbackHTTP(t *testing.T) {
	c := baseConfig()
	c.Server.BaseURL = "http://localhost:8080"
	c.OAuth2.Clients[0].RedirectURIs = []string{"http://127.0.0.1:3000/cb"}
	if err := c.Validate(); err != nil {
		t.Fatalf("loopback config rejected: %v", err)
	}
}

func TestValidateAcceptsLoopbackWSRelay(t *testing.T) {
	c := baseConfig()
	c.Nostr.FallbackRelays = []string{"ws://127.0.0.1:8080/"}
	c.Nostr.AllowedRelayHosts = []string{"127.0.0.1"}
	if err := c.Validate(); err != nil {
		t.Fatalf("loopback ws relay rejected: %v", err)
	}
}

func TestValidateRejectsPublicWSRelay(t *testing.T) {
	c := baseConfig()
	c.Nostr.FallbackRelays = []string{"ws://relay.example.com/"}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "loopback or private") {
		t.Fatalf("public ws relay accepted: %v", err)
	}
}

func TestValidateFillsOptionalDefaults(t *testing.T) {
	c := baseConfig()
	c.Nostr.ChallengeTTL = 0
	c.Nostr.FallbackRelays = nil
	c.Nostr.MaxUserRelays = 0
	if err := c.Validate(); err != nil {
		t.Fatalf("defaults rejected: %v", err)
	}
	if c.Nostr.ChallengeTTL != DefaultChallengeTTL {
		t.Errorf("ChallengeTTL = %s, want %s", c.Nostr.ChallengeTTL, DefaultChallengeTTL)
	}
	if len(c.Nostr.FallbackRelays) != len(DefaultFallbackRelays) {
		t.Errorf("FallbackRelays = %v, want the defaults", c.Nostr.FallbackRelays)
	}
	if c.Nostr.MaxUserRelays != DefaultMaxUserRelays {
		t.Errorf("MaxUserRelays = %d, want %d", c.Nostr.MaxUserRelays, DefaultMaxUserRelays)
	}
}

func TestValidateRejects(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{"port zero", func(c *Config) { c.Server.Port = 0 }, "server.port"},
		{"port negative", func(c *Config) { c.Server.Port = -1 }, "server.port"},
		{"port too large", func(c *Config) { c.Server.Port = 70000 }, "server.port"},
		{"base url missing", func(c *Config) { c.Server.BaseURL = "" }, "server.base_url is required"},
		{"base url plaintext", func(c *Config) { c.Server.BaseURL = "http://auth.example.com" }, "must use https"},
		{"base url with path", func(c *Config) { c.Server.BaseURL = "https://auth.example.com/auth" }, "must not carry a path"},
		{"no clients", func(c *Config) { c.OAuth2.Clients = nil }, "oauth2.clients is empty"},
		{"no signing key", func(c *Config) { c.OAuth2.SigningKey = "" }, "signing_key is required"},
		{"client id empty", func(c *Config) { c.OAuth2.Clients[0].ClientID = "" }, "client_id is empty"},
		{"duplicate client id", func(c *Config) { c.OAuth2.Clients = append(c.OAuth2.Clients, c.OAuth2.Clients[0]) }, "duplicated"},
		{"secret short", func(c *Config) { c.OAuth2.Clients[0].ClientSecret = "short" }, "client_secret"},
		{"secret empty", func(c *Config) { c.OAuth2.Clients[0].ClientSecret = "" }, "client_secret"},
		{"no redirect uris", func(c *Config) { c.OAuth2.Clients[0].RedirectURIs = nil }, "redirect_uris is empty"},
		{"redirect plaintext", func(c *Config) { c.OAuth2.Clients[0].RedirectURIs = []string{"http://gitea.example.com/cb"} }, "must be https"},
		{"redirect with fragment", func(c *Config) { c.OAuth2.Clients[0].RedirectURIs = []string{"https://gitea.example.com/cb#x"} }, "malformed"},
		{"ttl too short", func(c *Config) { c.Nostr.ChallengeTTL = time.Second }, "challenge_ttl"},
		{"ttl too long", func(c *Config) { c.Nostr.ChallengeTTL = 10 * time.Minute }, "challenge_ttl"},
		{"proxy not a cidr", func(c *Config) { c.Server.TrustedProxies = []string{"127.0.0.1"} }, "trusted_proxies"},
		{"relay scheme https", func(c *Config) { c.Nostr.FallbackRelays = []string{"https://relay.example.com"} }, "scheme"},
		{"relay scheme ws", func(c *Config) { c.Nostr.FallbackRelays = []string{"ws://relay.example.com"} }, "ws"},
		{"relay with userinfo", func(c *Config) { c.Nostr.FallbackRelays = []string{"wss://user:pass@relay.example.com"} }, "userinfo"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := baseConfig()
			tc.mutate(c)
			err := c.Validate()
			if err == nil {
				t.Fatalf("Validate accepted the config")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not mention %q", err, tc.want)
			}
		})
	}
}

func TestAddressDoesNotInventAPort(t *testing.T) {
	if got := (ServerConfig{Port: 9000, Host: "127.0.0.1"}).Address(); got != "127.0.0.1:9000" {
		t.Errorf("Address() = %q", got)
	}
	if got := (ServerConfig{Port: 9000}).Address(); got != "0.0.0.0:9000" {
		t.Errorf("Address() with empty host = %q", got)
	}
	if got := (ServerConfig{}).Address(); got != "0.0.0.0:0" {
		t.Errorf("Address() must not substitute a port, got %q", got)
	}
}

func TestLoadRejectsUnknownFields(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("server:\n  portt: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "portt") {
		t.Fatalf("unknown field accepted: %v", err)
	}
}

func TestLoadMissingFile(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "nope.yaml"))
	if !os.IsNotExist(err) {
		t.Fatalf("want IsNotExist, got %v", err)
	}
}

func TestLoadParsesFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	body := `server:
  port: 8080
  host: "127.0.0.1"
  base_url: "https://auth.example.com"
oauth2:
  clients:
    - client_id: "gitea"
      client_secret: "0123456789abcdef0123456789abcdef"
      redirect_uris:
        - "https://gitea.example.com/cb"
nostr:
  challenge_ttl: 45s
  fallback_relays:
    - "wss://nos.lol/"
  max_user_relays: 4
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Port != 8080 || cfg.Server.BaseURL != "https://auth.example.com" {
		t.Errorf("server section = %+v", cfg.Server)
	}
	if cfg.Nostr.ChallengeTTL != 45*time.Second || cfg.Nostr.MaxUserRelays != 4 {
		t.Errorf("nostr section = %+v", cfg.Nostr)
	}
}

func TestFromEnvRequiresEverything(t *testing.T) {
	for _, k := range []string{"PORT", "BASE_URL", "OAUTH2_CLIENT_ID", "OAUTH2_CLIENT_SECRET", "OAUTH2_REDIRECT_URIS", "OAUTH2_SIGNING_KEY"} {
		t.Setenv(k, "")
	}
	_, err := FromEnv()
	if err == nil {
		t.Fatal("empty environment accepted")
	}
	for _, k := range []string{"PORT", "BASE_URL", "OAUTH2_CLIENT_ID", "OAUTH2_CLIENT_SECRET", "OAUTH2_REDIRECT_URIS", "OAUTH2_SIGNING_KEY"} {
		if !strings.Contains(err.Error(), k) {
			t.Errorf("error %q does not name %s", err, k)
		}
	}
}

func TestFromEnvRejectsMalformedValues(t *testing.T) {
	setValidEnv(t)
	tests := []struct{ key, value string }{
		{"PORT", "abc"},
		{"PORT", "70000"},
		{"NOSTR_CHALLENGE_TTL", "60"},
		{"NOSTR_MAX_USER_RELAYS", "x"},
	}
	for _, tc := range tests {
		t.Run(tc.key+"="+tc.value, func(t *testing.T) {
			setValidEnv(t)
			t.Setenv(tc.key, tc.value)
			if _, err := FromEnv(); err == nil || !strings.Contains(err.Error(), tc.key) {
				t.Fatalf("malformed %s accepted: %v", tc.key, err)
			}
		})
	}
}

func TestFromEnvAcceptsCompleteEnvironment(t *testing.T) {
	setValidEnv(t)
	cfg, err := FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Port != 8080 || cfg.Server.BaseURL != "https://auth.example.com" {
		t.Errorf("server = %+v", cfg.Server)
	}
	if len(cfg.OAuth2.Clients) != 1 || cfg.OAuth2.Clients[0].ClientID != "gitea" {
		t.Errorf("clients = %+v", cfg.OAuth2.Clients)
	}
	if cfg.Nostr.ChallengeTTL != DefaultChallengeTTL || cfg.Nostr.MaxUserRelays != DefaultMaxUserRelays {
		t.Errorf("defaults not applied: %+v", cfg.Nostr)
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("environment config does not validate: %v", err)
	}
}

func setValidEnv(t *testing.T) {
	t.Helper()
	t.Setenv("PORT", "8080")
	t.Setenv("BASE_URL", "https://auth.example.com")
	t.Setenv("OAUTH2_CLIENT_ID", "gitea")
	t.Setenv("OAUTH2_CLIENT_SECRET", testSecret)
	t.Setenv("OAUTH2_REDIRECT_URIS", "https://gitea.example.com/cb")
	t.Setenv("OAUTH2_SIGNING_KEY", testSigningKey)
	t.Setenv("NOSTR_CHALLENGE_TTL", "")
	t.Setenv("NOSTR_FALLBACK_RELAYS", "")
	t.Setenv("NOSTR_MAX_USER_RELAYS", "")
}

func TestValidateRelayURL(t *testing.T) {
	tests := []struct {
		url string
		ok  bool
	}{
		{"wss://relay.example.com/", true},
		{"wss://relay.example.com:443/", true},
		{"ws://127.0.0.1:8080/", true},
		{"ws://localhost:8080/", true},
		{"ws://10.0.0.5:8080/", true},
		{"ws://[::1]:8080/", true},
		{"ws://relay.example.com/", false},
		{"https://relay.example.com/", false},
		{"wss://user:pass@relay.example.com/", false},
		{"wss://relay.example.com:70000/", false},
		{"", false},
		{"not a url", false},
	}
	for _, tc := range tests {
		err := ValidateRelayURL(tc.url)
		if (err == nil) != tc.ok {
			t.Errorf("ValidateRelayURL(%q) = %v", tc.url, err)
		}
	}
}

func TestPrivateHostPermitted(t *testing.T) {
	tests := []struct {
		host    string
		allowed []string
		want    bool
	}{
		{"127.0.0.1", []string{"127.0.0.1"}, true},
		{"127.0.0.1", []string{"127.0.0.1", "nos.lol"}, true},
		{"127.0.0.1", nil, false},
		{"127.0.0.1", []string{"*.127.0.0.1"}, false},
		{"relay.example.com", []string{"relay.example.com"}, false},
		{"10.0.0.5", []string{"*.example.com"}, false},
		{"localhost", []string{"localhost"}, true},
	}
	for _, tc := range tests {
		if got := PrivateHostPermitted(tc.host, tc.allowed); got != tc.want {
			t.Errorf("PrivateHostPermitted(%q, %v) = %v", tc.host, tc.allowed, got)
		}
	}
}

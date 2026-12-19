# gitea-nostr-auth

An OAuth2/OIDC provider that enables Nostr NIP-07 browser extension authentication for Gitea. Allows users to sign in to Gitea using their Nostr identity.

## Features

- **NIP-07 Authentication**: Uses browser extensions (Alby, nos2x, etc.) for signing
- **OAuth2/OIDC Compatible**: Works as a standard OpenID Connect provider for Gitea
- **Auto-Registration**: Automatically creates Gitea accounts for new Nostr users
- **Profile Fetching**: Fetches user profiles (name, picture, NIP-05) from Nostr relays
- **Smart Relay Discovery**: First fetches user's NIP-65 relay list, then queries those relays for profile
- **Caching**: 24-hour cache for relay lists and profiles to minimize relay queries

## Quick Start

### 1. Build

```bash
go build ./cmd/nostr-oauth2-server
```

### 2. Configure

Copy `config.example.yaml` to `config.yaml` and update:

```yaml
server:
  port: 8080
  base_url: "https://nostr-auth.example.com"

oauth2:
  clients:
    - client_id: "gitea"
      client_secret: "..."  # Required. Generate with: openssl rand -hex 32
      redirect_uris:
        - "https://gitea.example.com/user/oauth2/nostr/callback"
```

The server validates its configuration at startup and exits if a client has no
secret, if `base_url` is not https outside localhost, or if a relay URL is not a
`wss://` address.

### 3. Run

```bash
./nostr-oauth2-server -config config.yaml
```

Or with environment variables:

```bash
PORT=8080 \
BASE_URL=https://nostr-auth.example.com \
OAUTH2_CLIENT_ID=gitea \
OAUTH2_CLIENT_SECRET=your-secure-secret \
OAUTH2_REDIRECT_URIS=https://gitea.example.com/user/oauth2/nostr/callback \
./nostr-oauth2-server
```

Environment mode is used only when the `-config` file does not exist, and all
five of `PORT`, `BASE_URL`, `OAUTH2_CLIENT_ID`, `OAUTH2_CLIENT_SECRET` and
`OAUTH2_REDIRECT_URIS` are required. `port` and `base_url` have no defaults in
file mode either; the server refuses to start without both. Any missing or malformed variable is fatal
at startup; nothing falls back to a default.

### 4. Configure Gitea

Add the OAuth2 authentication source:

```bash
gitea admin auth add-oauth \
  --name "Nostr" \
  --provider openidConnect \
  --key "gitea" \
  --secret "your-secure-secret" \
  --auto-discover-url "https://nostr-auth.example.com/.well-known/openid-configuration"
```

Enable auto-registration in Gitea's `app.ini`:

```ini
[service]
DISABLE_REGISTRATION = false
ALLOW_ONLY_EXTERNAL_REGISTRATION = true
```

## Docker

```bash
docker build -t nostr-oauth2-server .
docker run -p 8080:8080 -v $(pwd)/config.yaml:/app/config.yaml:ro nostr-oauth2-server
```

The image contains no config and runs as an unprivileged user. Mount a config
file; the container refuses to start without a usable client secret.

## How It Works

### Authentication Flow

1. User clicks "Login with Nostr" on Gitea
2. Gitea redirects to nostr-oauth2-server's `/authorize` endpoint
3. Login page uses `window.nostr` (NIP-07) to get pubkey and sign a challenge
4. Server verifies signature and issues an OAuth2 authorization code
5. Gitea exchanges code for access token and fetches user info
6. User is logged in (or account is created if new)

### Profile Fetching

When Gitea requests user info, the server:

1. **Fetches NIP-65 relay list (kind 10002)** from fallback relays to find user's preferred relays
2. **Queries user's read relays + fallbacks** for their profile (kind 0), at most
   `nostr.max_user_relays` of the user's relays and 32 events per relay
3. **Extracts profile data**: display name, picture, website, about, NIP-05
4. **Caches results** for 24 hours; misses are cached for 5 minutes
5. **Verifies every event**: signature, `id == sha256(fields)`, and author

The account name (`preferred_username`) is always derived from the pubkey
(`npub` plus 16 hex characters), never from profile text, so one user cannot
claim another user's handle. The `email` claim is a non-routable placeholder at
`nostr.invalid`; NIP-05 is exposed as a separate unverified `nip05` claim and is
never asserted as an email address.

### Fallback Relays

Default relays used for initial queries (configurable):
- `wss://nostr.wine/`
- `wss://nos.lol/`
- `wss://relay.primal.net/`
- `wss://purplepag.es/`

## API Endpoints

| Endpoint | Description |
|----------|-------------|
| `/.well-known/openid-configuration` | OIDC discovery document |
| `/authorize` | OAuth2 authorization (shows login page) |
| `/verify` | Verify signed Nostr event |
| `/token` | Exchange auth code for access token |
| `/userinfo` | Get user profile (npub, username, email) |

## Security

- Challenges are single-use (removed atomically) and expire after
  `nostr.challenge_ttl` (60s by default)
- Events must be kind 27235, be signed by the presented pubkey, carry a fresh
  timestamp, and have `id` equal to the SHA-256 of their own fields
- Authorization codes are single-use (removed atomically) and carry the OIDC
  nonce and PKCE S256 challenge
- `id_token` is signed RS256 and the public key is published at
  `/.well-known/jwks.json`
- Client secrets are required (minimum 16 bytes, checked at startup), compared
  in constant time, and an empty secret is always rejected
- Client credentials are only accepted over the token endpoint; no CORS is
  served, because the flow is server to server plus a same-origin login page
- Relay URLs must be `wss://` and resolve to public addresses; loopback, private
  and link-local targets are refused unless `nostr.allow_private_relays` is on.
  The host is resolved once and the dial is pinned to the address that was
  checked, so a DNS server cannot answer differently to the check and the dial.
  `nostr.allowed_relay_hosts` narrows this further to an explicit host list
  (exact hosts or `*.example.com`); startup fails if a fallback relay is outside
  it
- Request bodies are capped, the HTTP server has read/write/idle timeouts, and
  each endpoint has a per-IP rate limit
- Responses carry a strict CSP, `frame-ancestors 'none'`, nosniff, no-referrer
  and `Cache-Control: no-store`
- `X-Forwarded-For` is honoured only from `server.trusted_proxies`
- Rate limits are per client address, so behind a reverse proxy
  `server.trusted_proxies` must contain the proxy or every client shares one
  bucket and one client can exhaust it for everyone
- HTTPS required in production; startup fails if `base_url` is plaintext
  outside localhost. A loopback `base_url` with no `host` binds 127.0.0.1
- The id_token signing key is generated per process: run one instance, and do
  not cache `/.well-known/jwks.json` across a restart (it is served `no-store`)

## Tests

```bash
go test ./...
```

The suite pins the security behaviour: configuration validation and the
environment loader fail closed, an event whose ID does not match its fields is
rejected, PKCE is enforced, challenges and codes are single use, relay hosts are
classified as public or not, id_tokens verify against the published JWKS, the
security headers are present, X-Forwarded-For is only honoured from trusted
proxies, and the rate-limit window resets.

## License

This is free and unencumbered software released into the public domain (Unlicense).

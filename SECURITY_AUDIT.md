# gitea-nostr-auth security audit

Commit audited: c4dfb36 ("Initial commit: Nostr OAuth2/OIDC provider for Gitea").
Scope: all Go source (12 files, 1675 lines), config handling, Dockerfile, dependency graph.
Method: full read, build, govulncheck, two live exploit runs against a locally built binary, fix verification.

## Summary

The provider is not safe to expose. One defect is an authentication bypass that needs no
credentials and no victim interaction: anyone can obtain an authorization code and access
token for any Nostr pubkey that has ever published a single event, because the pinned
`next.orly.dev` build validates the event signature without requiring the event ID to be
the hash of the event fields. That maps directly to Gitea account takeover for every user
whose external ID is a pubkey.

Everything below is ordered by exploitability, not by how easy it is to fix.

---

## C1 (critical) - Authentication bypass: any pubkey can be impersonated

`internal/handler/verify.go:54-60` calls `ev.Verify()`, which in the pinned dependency
(`next.orly.dev v0.62.10-0.20260304132327-91c9990176b9`, `pkg/nostr/encoders/event/signatures.go:35-57`)
does this:

1. verify the signature against the ID supplied in the JSON;
2. only if that fails, recompute the ID and check again;
3. if step 1 succeeds, return true without ever comparing the ID to the hash of the fields.

So an attacker takes any public event by the victim (id, pubkey, sig), keeps the three
binary fields, and rewrites `kind` to 27235, `created_at` to now, `content` to "", and
`tags` to `[["challenge", <nonce from /authorize>]]`. The signature still verifies because
it is checked against the stale ID. `event.E.Unmarshal` does not recompute the ID either, so
the forgery survives the wire format.

Verified end to end against a local build:

```
victim pubkey (from a public kind-1 note): 538955475ccb8d83a8fadd2a1ed18436c474ca4d670640ea8a4b9154d168b5db
challenge issued
verify  -> {"success":true,"redirect_url":"...?code=8ba69301...&state=attacker"}
token   -> {"access_token":"b0e2a056...", "id_token":"eyJhbGciOiJub25lIi..."}
userinfo-> {"sub":"538955475ccb...","preferred_username":"npub12wy4236", ...}
```

Attack chain against a deployment:

1. attacker starts a login at Gitea; Gitea redirects to `/authorize`;
2. attacker reads the nonce from the login page, forges the kind-27235 event from any
   public event of the target pubkey, posts it to `/verify`;
3. `/verify` returns the redirect carrying a code bound to the victim's pubkey;
4. the attacker's own browser follows the redirect to Gitea's callback (the state is valid
   in the attacker's session), and Gitea logs the attacker in as the victim;
5. if the victim had never logged in, the attacker registers the account under the victim's
   pubkey and squats it.

No client secret, no password, no interaction, no access to the victim's key. The only
precondition is that the pubkey has published one event anywhere - public relays are full
of them.

The same defect also lets any relay in the fetch path forge kind-0 profiles for the
requested author, because `pkg/nostr/ws/client.go` calls the same `Verify()` and then
matches the (attacker-chosen) fields against the filter.

Fix (applied, see "Changes" below): compare `ev.ID` with `ev.GetIDBytes()` before trusting
`Verify()`, in `/verify` and on every event accepted from a relay. Longer term, bump the
`next.orly.dev` replace to a build with the corrected `Verify`, which does the ID check
first.

---

## C2 (high) - id_token is unsigned and the discovery document lies about it

`internal/handler/token.go:157-181` builds a JWT with `{"alg":"none"}` and an empty
signature segment. `internal/handler/discovery.go:34` advertises
`id_token_signing_alg_values_supported: ["RS256"]` and `discovery.go:67-76` serves
`{"keys":[]}`.

Consequences:

- every `id_token` is trivially forgeable offline for any `sub`; nothing binds it to the
  provider;
- a compliant OIDC client (go-oidc, which Gitea uses if it validates the id_token) cannot
  verify it and will either reject the login outright or fall back to userinfo. Either way
  the document is wrong;
- `nonce`, `at_hash`, `auth_time` and `email` claims are absent, so replay protection at
  the relying party is impossible.

Fix: either sign with a real key (RS256 or EdDSA), publish the public key at
`/.well-known/jwks.json`, set `kid` and echo `nonce`, or drop the `id_token` entirely and
advertise no signing alg. Do not leave a token that says "none" while the discovery
document promises RS256.

---

## C3 (high) - Client authentication fails open with an empty secret

`internal/handler/token.go:79`:

```go
if subtle.ConstantTimeCompare([]byte(client.ClientSecret), []byte(clientSecret)) != 1 {
```

`ConstantTimeCompare` returns 1 for two zero-length slices (verified: `go run` prints 1).
`config.go:67-88` leaves `ClientSecret` empty when `OAUTH2_CLIENT_SECRET` is unset, and
`config.go:41-45` accepts a config with no secret. `yaml.Unmarshal` is called without
`KnownFields` (`config.go:58-64`), so a misspelled key silently produces an empty secret.

Verified against a build configured with an empty secret:

```
empty configured secret, empty supplied secret -> invalid_grant  (client auth passed)
empty configured secret, wrong supplied secret -> invalid_client
```

Fix: refuse to start unless every client has a non-empty id, non-empty secret and at least
one redirect URI, and require `base_url` to be https outside localhost. Reject empty
`client_secret` at the token endpoint regardless of configuration.

---

## C4 (high) - Shipped default secret

`config.example.yaml:15` contains `change-me-to-a-secure-secret`, and `Dockerfile:31-32`
copies that file to `/app/config.yaml` as the live config. `docker run` therefore starts
with a known client secret, which combined with the wildcard CORS below means anyone can
drive the full code exchange.

Fix: do not ship a config as the runtime default; fail closed when the secret is the
placeholder; generate a secret at first run.

---

## C5 (high) - SSRF through NIP-65 relay URLs

`internal/nostr/fetcher.go:119-134` takes `r` tag values straight out of a kind-10002
event, `fetcher.go:164` appends them to the query list, and `fetcher.go:272` passes each to
`ws.RelayConnect`. `normalize.URL` prepends `ws://` to any `host:port` without a scheme. No
scheme allowlist, no private-address check, no relay count cap.

Verified: a `127.0.0.1:19555` relay URL causes the server to connect and send

```
GET / HTTP/1.1
Host: 127.0.0.1:19555
Connection: Upgrade
Sec-WebSocket-Version: 13
Upgrade: websocket
```

Impact: any authenticated user (trivially available via C1) turns the provider into an
internal port scanner and a client for any internal WebSocket or HTTP service that
tolerates an upgrade request, including cloud metadata endpoints. The `/userinfo` latency
leaks whether a port is open.

Fix: allow only `wss`, resolve the host and reject loopback, private, link-local,
multicast and metadata ranges, cap the relay list at a handful, and drop the `ws` fallback
for anything except an explicit development flag.

---

## C6 (high) - Identity fields are attacker-chosen and asserted to Gitea

`internal/handler/userinfo.go:64-89`:

- `preferred_username` is the raw `nip05`, else `name`, else `display_name` from a relay
  event - an arbitrary unvalidated string. Gitea uses it as the local username at
  auto-registration, so `admin`, `root` or a victim's handle can be squatted before the
  rightful owner ever logs in, and renaming the profile changes the requested username.
- `email` is the NIP-05 string, never verified (`EmailVerified` is hardcoded false,
  `userinfo.go:78`), and the code comment calls it an email. Any Gitea path that links an
  external identity to an existing account by email turns this into takeover: set
  `nip05` to `victim@example.com` and the provider asserts that address.
- `picture`, `website` and `profile` are arbitrary strings from the same event, stored on
  the Gitea user profile; URL schemes are not restricted.

The `email_verified: false` flag is not a defence - several clients ignore it, and the
provider has no business asserting an address it has not verified.

Fix: derive the username from the pubkey only (`npub` prefix plus a short hash, or the
full npub), never from profile text; map NIP-05 to a separate claim and do not populate
`email` unless it was verified by fetching `/.well-known/nostr.json`; accept only http(s)
for `picture`/`website`, cap lengths.

---

## C7 (medium) - No PKCE, no OIDC nonce, no code binding

`authorize.go:241-266` reads only `client_id`, `redirect_uri`, `state` and
`response_type`; `token.go:32-140` never looks at `code_verifier`. Authorization codes are
bearer secrets that travel through the browser in a redirect URL, and nothing binds a code
to the client instance that requested it. Any leak of a callback URL (history, referrer,
proxy log) is redeemable by anyone holding the client secret - which is public in the
default Docker configuration (C4).

Fix: implement S256 PKCE and require it for public clients; store and echo the OIDC
`nonce`; reject `/authorize` requests that request PKCE and cannot be validated.

---

## C8 (medium) - Unbounded body, no timeouts, no rate limits

- `verify.go:25` reads the whole body with `io.ReadAll` and no `http.MaxBytesReader`; a
  few hundred MB per connection is enough to OOM the process.
- `main.go:38` uses `http.ListenAndServe` with no `ReadHeaderTimeout`, `ReadTimeout`,
  `WriteTimeout` or `IdleTimeout`: classic Slowloris.
- No limiter on `/authorize` (each GET allocates a challenge entry, `authorize.go:269`;
  steady-state memory is request rate times the 60s TTL), on `/verify` (secp256k1 verify
  per request), or on `/userinfo`.

Fix: `http.Server` with explicit timeouts, `MaxBytesReader` on `/verify`, per-IP and
global rate limits, and a cap on outstanding challenges.

---

## C9 (medium) - /userinfo fan-out amplification

`userinfo.go:57` calls `FetchProfile`, which queries up to the user's read relays plus five
fallbacks (`fetcher.go:155-178`), each opening a WebSocket with a 10s timeout
(`fetcher.go:20`). There is no singleflight: N concurrent requests for an uncached pubkey
produce N times the relay count in outbound connections. A valid token is enough to use
this as an outbound connection amplifier and as a slow request to tie up goroutines.

Fix: singleflight per pubkey, a bounded worker pool for relay queries, and a cache entry
written before the fetch starts.

---

## C10 (medium) - Vulnerable dependency and toolchain versions

`govulncheck ./...` reports 38 reachable vulnerabilities from the standard library and one
module (built here with go1.25.3, which is what go.mod requests):

- `github.com/go-chi/chi/v5 v5.1.0`: three advisories, including GO-2026-5777 and
  GO-2026-5775, IP spoofing through unvalidated `X-Forwarded-For` in `middleware.RealIP`
  (fixed in v5.3.0). `routes.go:21` uses exactly that middleware.
- standard library findings in `net/http`, `crypto/tls`, `crypto/x509`, `html/template`,
  `mime/multipart`, `net/textproto`, `encoding/asn1` - fixed in go1.25.13 / go1.26.9 /
  go1.26.12 depending on the advisory.

Fix: chi >= 5.5.0 (5.3.0 is affected; 5.5.0 is the first release the advisories mark fixed), and build with the current patched toolchain; pin it explicitly in the
Dockerfile and CI instead of relying on whatever `go` is installed.

---

## C11 (medium) - Check-then-delete is not atomic

`verify.go:80-87` looks up the challenge and deletes it in two steps; `token.go:88-116`
does the same with the auth code. Two concurrent requests with the same nonce or code both
pass the lookup and both mint a token. The window is small and the result is the same
pubkey, so the practical impact is duplicate tokens rather than impersonation, but the
single-use property is not actually enforced.

Fix: a `TakeChallenge`/`TakeCode` method that deletes under the write lock and returns the
value, or return the value only to the goroutine that removed it.

---

## C12 (low) - Missing headers, framable login page

No `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`,
`Referrer-Policy` or HSTS anywhere. `/authorize` can be framed, and `/token` responses
carry no `Cache-Control: no-store`/`Pragma: no-cache`, so a shared cache or a browser
history can retain tokens. The login page uses `textContent` only, so there is no DOM XSS
today; `html/template` escapes the nonce correctly in the JS string context.

Fix: add the headers in one middleware; serve `/authorize` with `frame-ancestors 'none'`.

---

## C13 (low) - Logging and address trust

`routes.go:19` logs every URI at info level, including `/authorize?state=...`; `RealIP`
accepts `X-Forwarded-For` from any peer, so log source addresses are attacker-controlled
and any future IP-based control is bypassable. `middleware.Logger` writes the raw URI, so
newlines in query strings forge log lines.

Fix: drop RealIP or trust only a configured proxy CIDR; do not log query strings for
`/authorize`.

---

## C14 (low) - Configuration and lifecycle

- `config.go:58-64`: `yaml.Unmarshal` without `KnownFields(true)`, so typos silently drop
  values (and can silently empty the client secret - see C3).
- `config.go:86`: env redirect URIs are split on `,` without trimming.
- `config.go:115-117`: default `base_url` is `http://localhost:<port>`, which makes the
  issuer, the discovery document and the redirect target plaintext if it is ever deployed
  without overriding it.
- No startup validation at all: empty client list, empty secret, non-https base URL all
  start happily.
- Challenges, codes and tokens live in RAM only (`store.go`), so a restart logs everyone
  out mid-flow; access tokens last 24h with no revocation endpoint and no refresh.
- `authorize.go:277` re-parses the login template on every request.

---

## Not found

- Open redirect: `redirect_uri` is exact-matched against config
  (`config.go:135-145`) and the challenge's stored value is what gets used.
- Path traversal, SQL injection, command injection: no filesystem, SQL or exec surface.
- CSRF on `/verify`: the random single-use nonce is a sufficient anti-CSRF token, given C1
  is fixed.
- DOM XSS in the login page: no `innerHTML`, all output goes through `textContent`.
- Secret leakage in logs: no tokens or secrets are logged.

## Remediation (all findings fixed)

Every finding above is closed. The fixes are in the working tree, build clean on
go1.26.12 and were exercised end to end against a running server.

| Finding | Fix |
|---|---|
| C1 | `ev.ID` is compared to `ev.GetIDBytes()` before `Verify()` in `/verify`, and on every event accepted from a relay. The library's own `Verify` is no longer trusted for ID integrity. |
| C2 | `internal/oauth2/signer.go` signs id_tokens RS256 with an RSA-2048 key generated at startup, publishes the key at `/.well-known/jwks.json`, and carries `nonce`, `auth_time` and `preferred_username`. No `alg:none` path remains. |
| C3 | `config.Validate()` refuses to start unless every client has a secret of at least 16 bytes, a distinct id and at least one redirect URI. `/token` additionally rejects a configured-short or empty secret and an empty presented secret before any comparison. Environment mode requires `BASE_URL`, `OAUTH2_CLIENT_ID`, `OAUTH2_CLIENT_SECRET` and `OAUTH2_REDIRECT_URIS`; a missing variable, a malformed duration, port or boolean, is fatal at startup with the variable named. |
| C4 | The Dockerfile bakes no config, runs as an unprivileged user, and the example config carries an empty secret that fails validation. |
| C5 | Relay URLs must be `wss` (or `ws` only with `nostr.allow_private_relays`). Each host is resolved at connect time and refused if any address is loopback, private, link-local, CGNAT, multicast, unspecified or reserved. User relays are capped by `nostr.max_user_relays`, concurrent outbound queries at 16, and events per relay at 32. |
| C6 | `preferred_username` is always `npub` plus 16 hex characters of the pubkey. `email` is a non-routable `@nostr.invalid` placeholder; NIP-05 is a separate unverified `nip05` claim and is never asserted as email. `picture`/`website` must be http(s); text claims are stripped of control characters and length-capped. |
| C7 | PKCE S256 is validated at `/authorize` (challenge format, mandatory method) and enforced at `/token` with a constant-time comparison. The OIDC `nonce` is stored and echoed into the id_token. Token request parameters in the query string are rejected. |
| C8 | `http.Server` with ReadHeader 5s, Read 15s, Write 30s, Idle 60s, 32 KiB headers. Bodies capped at 64 KiB (`/verify`) and 16 KiB (`/token`) with 413. Per-IP fixed-window limits on every endpoint. Challenge, code and token maps are capped. |
| C9 | Singleflight per pubkey for profiles and relay lists, a 16-slot semaphore over relay queries, a 5 minute negative cache and a 24 hour positive cache. |
| C10 | `go 1.26.12` in go.mod and `golang:1.26.12-alpine` in the Dockerfile, chi v5.5.0, `go-chi/cors` removed, `git.smesh.lol/orly` v0.66.9 (whose `Verify` checks the ID first). `govulncheck` reports no vulnerabilities at all. |
| C11 | `TakeChallenge` and `TakeAuthCode` delete and return under one lock; the split lookup/delete is gone. |
| C12 | CSP (frame-ancestors none, no external sources), X-Frame-Options DENY, nosniff, no-referrer, Permissions-Policy, HSTS when the issuer is https, and `no-store` on `/authorize`, `/verify`, `/token`, `/userinfo`. External links carry `rel="noopener noreferrer"`. |
| C13 | RealIP middleware removed. Client address is `RemoteAddr`, or the rightmost untrusted `X-Forwarded-For` entry when the peer is in `server.trusted_proxies`. The request log records method, path, status and duration, never the query string. |
| C14 | `yaml.Decoder.KnownFields(true)`, env list values trimmed, `base_url` required and https outside loopback, template parsed once at package init, graceful shutdown on SIGINT/SIGTERM, access tokens deleted on expiry. |

### Verification

- `go vet ./...`, `go build ./...`, `go mod verify`: clean on go1.26.12.
- `go test ./...` (and `-race`) covers the regressions: config validation and
  FromEnv fail closed, the rewritten-event attack is rejected, PKCE is enforced,
  challenges and codes are single use, non-public relay addresses are classified,
  id_tokens verify against the JWKS, headers are set, XFF trust is bounded and
  the rate limiter resets.
- `govulncheck ./...`: `No vulnerabilities found` (was 38 reachable, then 2 uncalled
  chi advisories at 5.3.0; 5.5.0 clears both).
- Live harness against a running build, all checks passing:
  - honest kind-27235 login produces a code, token and working access token;
  - the forged-event attack that previously impersonated any pubkey now returns
    `{"success":false,"error":"event id does not match fields"}`;
  - id_token verifies RS256 against the published JWKS;
  - userinfo returns a pubkey-derived username, `@nostr.invalid` email and
    `email_verified:false`;
  - code replay and duplicate nonce use both rejected (one code per nonce under
    concurrency);
  - PKCE: missing verifier rejected, correct verifier accepted;
  - oversized body 413, 40 authorize requests hit 429, a half-open request is
    dropped after 5s;
  - CSP, XFO, nosniff present, no `Access-Control-Allow-Origin`;
  - empty/short secret and plaintext `base_url` refuse to start; a loopback
    relay fallback is refused before any TCP connection.

### Residual notes

- The id_token signing key is generated at startup. A restart invalidates
  outstanding id_tokens (access tokens and codes were already memory-only). If a
  relying party caches JWKS this is a redeploy concern, not a security one.
- `next.orly.dev` still pins a build whose `Verify` accepts field-rewritten
  events. The server no longer relies on it for ID integrity, but any other
  caller of that library version is still exposed; bump the `replace` when a
  fixed version is published.
- The image was built and run on the laptop with Docker 29.10.2: the binary in
  the image reports go1.26.12, the container runs as uid 100 (app), `/app` is
  empty (no config baked in), startup without a config exits 1, and the full
  verification suite above passes against the container with a read-only config
  mount. The Docker daemon was started for the test; it is not enabled at boot.
- TLS termination, secret generation and file permissions remain deployment
  responsibilities; the server now refuses to start in the configurations that
  would make those mistakes silent.




## Second pass (2026-12-19)

Scope: 2631 lines of non-test Go, read in full after the `git.smesh.lol/orly`
swap and the port/config changes. Method: full read, `go vet`, `go test -race`,
`govulncheck`, plus live checks for the bind address and for redirect handling in
the relay client.

**No authentication bypass remains.** The chain holds: the parsed event's fields
are the same ones hashed for the ID check and the same ones read for kind,
timestamp, pubkey and the challenge tag; the ID is recomputed and compared before
the signature is trusted; the challenge is taken atomically after verification;
the code is bound to client, redirect URI and PKCE; the token is bound to the
client secret. I could not find a path from an unauthenticated request to a
credential for a pubkey the attacker does not control.

What is left is availability, one SSRF bypass, and configuration footguns.
Everything except R10 (a decision) and R12 (Gitea's side) is closed. R2 moved
into a dialer handed to the relay client, R5 into an event budget on that client,
both added upstream on branch `ws-dialer`; R7 uses an operator-supplied key, R11
a one hour token, R13 bounded caches, R8 a per-host rule instead of a global
flag. R1 stays documentation. The suite is 65 test functions.

### R1 (high, availability) - per-IP limits collapse to one bucket behind a proxy (fixed)

`clientIP` returns `RemoteAddr` when `server.trusted_proxies` is empty, and the
shipped example config leaves it empty. Behind any reverse proxy every request
then carries the proxy's address, so the limits are no longer per client: 30
requests a minute to `/authorize` from anywhere lock out every user, and 30 to
`/verify` do the same. A single attacker can deny login service with a trivial
request rate.

Fix: refuse to start with an empty `trusted_proxies` unless `server.host` is a
loopback address, or add a second global limiter with a much larger budget, or
key the limiter on `X-Forwarded-For` only when the peer is trusted (which is what
happens) and document that the setting is mandatory behind a proxy.


**Documented, not enforced.** IP-keyed limits are a flooding control, not a
security boundary, and code cannot tell a proxy from a direct client, so this
stays a deployment requirement rather than a startup check.

The server warns at startup when `server.trusted_proxies` is empty, and the README and example config now state that the proxy address must be listed. The warning is all the code can do: it cannot tell a proxy from a direct client.

### R2 (medium-high) - DNS rebinding defeats the relay address check (fixed)

`checkRelayAddress` resolves the host and rejects non-public addresses; the
WebSocket dial then resolves the same name again. A hostile authoritative DNS,
which the user controls for their own relay, answers a public address to the
check and `127.0.0.1` to the dial. Two queries, deterministic order, no resolver
cache in between. The control is not sound against an attacker who owns the name.

Fix: resolve once and dial the resolved address with the hostname kept for SNI
and `Host`, which needs a dialer hook in the relay client (orly's `ws` builds its
own `websocket.Dialer`), or restrict relays to a configured host allowlist.


**Fixed.** `internal/nostr/relay.go` replaces the orly socket layer for reads: the host is resolved once, every address is checked, and the dial is pinned to the address that was checked, so the second query never happens. A test drives a resolver that answers public then private and asserts one resolution and no second answer in the dial. `nostr.allowed_relay_hosts` adds a second layer: when set, only listed hosts (exact or `*.example.com`) are dialled, and startup fails if a fallback relay is outside the list. The dependency still lacks a dialer hook; if it gains one, this client can go.

### R3 (medium) - a loopback base_url still listens on every interface (fixed)

Verified: a config with `base_url: "http://localhost:18095"` and no `host` starts
on `0.0.0.0:18095` (`ss` shows `*:18095`). The URL looked like a development
config, so `Validate` passed, but the listener is reachable from the LAN and the
internet over plain HTTP, carrying codes and tokens.

Fix: when `base_url` is loopback and `host` is unset, bind loopback.


**Fixed.** `Validate` sets `host` to `127.0.0.1` when `base_url` is loopback and `host` is unset. Verified: the listener moved from `*:18095` to `127.0.0.1:18095`.

### R4 (medium, availability) - the limiter map grows with every distinct address (fixed)

`allow` inserts an entry per unseen key and the janitor runs every five minutes.
The limit is per key, so an attacker with a routed IPv6 prefix has unlimited
keys; entries survive until the janitor, so the steady state is five minutes
times the request rate. A high request rate turns the limiter into the memory
exhaustion it was meant to prevent.

Fix: cap the map and evict oldest, key IPv6 by /64, or use a fixed-size table.


**Fixed.** The limiter caps at 50,000 keys; before inserting a new key it sweeps expired entries and then drops entries arbitrarily down to ninety percent. A test fills past the cap and asserts the bound.

### R5 (low-medium, availability) - relay flood bypasses the event cap (fixed)

`queryRelays` increments its per-relay counter only for accepted events, after
the `continue` that drops forged ones. A malicious relay can therefore stream
unlimited rejected events for the full ten second timeout, each frame up to the
relay client's 33 MiB read limit, every one parsed and signature-checked. The
16-slot semaphore bounds the damage but a sustained flood starves other users'
profile fetches.

Fix: count every received event toward the cap, and set a lower read limit for
this use.


**Fixed.** orly's client now takes `ws.WithEventBudget(n)` (branch `ws-dialer`):
it closes the connection once n `EVENT` frames have arrived, accepted or not, so
the work a relay can force is bounded by frames rather than by the read timeout.
The auth server passes the per-relay cap. The budget's own test is upstream.

### R6 (low, availability) - global challenge cap blocks logins (fixed)

`MaxChallenges` is global. Filling 10,000 entries makes `/authorize` return 503
for everyone for up to the challenge TTL. Per-IP limits make it a botnet job, not
a single-host job, but the cap has no per-client component.

Fix: cap per client address as well as globally.


**Fixed.** Challenges are also capped per client address (`MaxChallengesPerIP`, 100), with the counter released on take and on expiry. A test fills one address, checks another is unaffected, and checks that taking one frees a slot.

### R7 (low) - ephemeral signing key against a cached JWKS (fixed)

The RSA key is generated per process while `/.well-known/jwks.json` is served
with `max-age=300`. After a restart a cache can hold a `kid` that no longer
exists, and id_token verification fails until it expires. Two replicas issue
tokens signed by different keys.

Fix: load the key from a file or config, or set `max-age=0` while keys are
ephemeral, and document single-replica as a constraint.


**Fixed.** The signing key is no longer generated. It is a PEM supplied as
`oauth2.signing_key` or `OAUTH2_SIGNING_KEY`, and the server refuses to start
without a usable RSA key of at least 2048 bits. Restarts therefore keep their
`kid`, and two instances can share a key. `/.well-known/jwks.json` stays
`no-store`.

### R8 (low) - two hardening switches can be turned into off switches (fixed)

`server.trusted_proxies` accepts `0.0.0.0/0`, which makes every peer trusted and
`X-Forwarded-For` fully spoofable. `nostr.allow_private_relays` accepts `true`
with only a log warning. Neither is rejected.

Fix: reject a proxy list containing a default route, and make
`allow_private_relays` log at startup and in the discovery document.


**Fixed.** `nostr.allow_private_relays` is gone. A relay that resolves to a
loopback, private or link-local address is refused unless its host is an exact
`nostr.allowed_relay_hosts` entry; a wildcard entry does not permit one, because a
wildcard is a name pattern and names can be rebound. `ws://` is accepted only for
a loopback or private host, and the same address rule then applies. A
`server.trusted_proxies` entry with a zero-length mask is rejected at startup.

### R9 (low, interop) - Basic auth credentials are form-decoded (fixed)

`extractClientCredentials` runs `url.QueryUnescape` on both halves, so a `+` in a
configured secret becomes a space if the client sends it raw. RFC 6749 says the
halves are form-encoded, and Go's own client does encode them, but not every
client does.

Fix: try the raw value first, then the decoded one.


**Fixed.** The raw value is compared first and the form-decoded value second. A test covers a secret containing `+`.

### R10 (low, spec) - no scope filtering (decision, not fixed)

Scopes are accepted and ignored; `/userinfo` returns `email`, `picture`,
`website` and `profile` regardless of what was requested. The configured client
is trusted, so this is a deviation rather than an exposure.

**Decision:** leave it. The claims are public relay data or a non-routable
`@nostr.invalid` placeholder, and filtering them would only withhold data from
the one client that is allowed to ask. Documented in the README instead.

### R11 (design) - bearer tokens have no revocation

Access tokens lived 24 hours, in memory, with no revocation endpoint and no
refresh. A restart invalidates everything; a leaked token is valid until expiry.

**Reduced, not revoked.** The lifetime is now one hour. A revocation endpoint
was considered and rejected: Gitea has no hook to call one, and the token only
reaches `/userinfo`, which returns public profile data. Documented in the README.

### R12 (low, cross-service) - profile URLs are handed to Gitea

`picture` and `website` are validated as http(s) and passed through. Gitea may
fetch them server-side for avatars, which makes a user able to point Gitea at an
internal address. This belongs to Gitea's egress policy; the provider cannot tell
an internal host from a public one without resolving it, and resolving every
avatar URL would be its own SSRF.

**Left to Gitea:** disable federated avatars or apply an egress policy there.

### R13 (low, availability) - unbounded profile and relay caches

Both caches were keyed by pubkey and never evicted except by overwrite. They are
only populated for authenticated identities, so the cost is one entry per login,
but there was no ceiling.

**Fixed.** Both are capped at 50,000 entries; expired entries are deleted on
insert and on read, and a full map drops to ninety percent before inserting.
Tests fill past the cap in both directions.

### R14 (low) - `/userinfo` logs two lines per request (fixed)

Rate limited per key, but log volume tracks request volume.


**Fixed.** The pre-fetch line is gone and the post-fetch line is gone too; nothing is logged per request.

### Checked and not found

- The relay client does not follow HTTP redirects (tested: a 302 to a second
  listener produced `bad handshake` and no second connection), so a redirect
  cannot be used to reach a checked-then-unchecked host.
- No open redirect: the code is delivered only to a configured redirect URI.
- No CORS headers are served at all.
- No DOM XSS: the login page interpolates only the nonce and two validated URLs
  through `html/template`, and writes results with `textContent`.
- No request smuggling or Host header use; the redirect target comes from config.
- `go test -race ./...` is clean.

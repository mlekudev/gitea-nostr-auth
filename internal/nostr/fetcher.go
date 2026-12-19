package nostr

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net"
	"net/url"
	"sync"
	"time"

	"git.smesh.lol/orly/pkg/nostr/encoders/event"
	"git.smesh.lol/orly/pkg/nostr/encoders/filter"
	"git.smesh.lol/orly/pkg/nostr/encoders/hex"
	"git.smesh.lol/orly/pkg/nostr/encoders/kind"
	"git.smesh.lol/orly/pkg/nostr/encoders/tag"
	"git.smesh.lol/orly/pkg/nostr/utils/normalize"
	"git.smesh.lol/orly/pkg/nostr/ws"

	"github.com/mlekudev/gitea-nostr-auth/internal/config"
)

const (
	// FetchTimeout is how long to wait for relay responses
	FetchTimeout = 10 * time.Second
	// CacheTTL is how long to cache relay lists and profiles
	CacheTTL = 24 * time.Hour
	// MissTTL is how long a failed lookup is remembered.
	MissTTL = 5 * time.Minute
	// maxEventsPerQuery bounds what one relay may hand back.
	maxEventsPerQuery = 32
	// maxConcurrentQueries bounds outbound relay connections across all requests.
	maxConcurrentQueries = 16
	// MaxCachedProfiles and MaxCachedRelayLists bound the caches.
	MaxCachedProfiles   = 50000
	MaxCachedRelayLists = 50000
)

// Fetcher handles fetching relay lists and profiles from Nostr relays
type Fetcher struct {
	fallbackRelays []string
	maxUserRelays  int
	allowedHosts   []string

	relayCache    map[string]*relayListCacheEntry
	profileCache  map[string]*profileCacheEntry
	relayFlight   map[string]*relayCall
	profileFlight map[string]*profileCall

	sem chan struct{}
	mu  sync.Mutex
}

type relayListCacheEntry struct {
	Relays    []Nip65Relay
	FetchedAt time.Time
}

type profileCacheEntry struct {
	Profile   *ProfileMetadata
	FetchedAt time.Time
}

type relayCall struct {
	done   chan struct{}
	relays []Nip65Relay
}

type profileCall struct {
	done    chan struct{}
	profile *ProfileMetadata
}

// NewFetcher creates a Fetcher. Fallback relay addresses are validated before
// the server starts; per-connection address checks happen at dial time.
func NewFetcher(
	fallbackRelays []string, maxUserRelays int, allowedHosts []string,
) (*Fetcher, error) {
	for _, r := range fallbackRelays {
		if err := config.ValidateRelayURL(r); err != nil {
			return nil, err
		}
	}
	for _, h := range allowedHosts {
		if err := config.ValidateRelayHostPattern(h); err != nil {
			return nil, err
		}
	}
	if maxUserRelays < 1 {
		maxUserRelays = config.DefaultMaxUserRelays
	}
	return &Fetcher{
		fallbackRelays: fallbackRelays,
		maxUserRelays:  maxUserRelays,
		allowedHosts:   allowedHosts,
		relayCache:     make(map[string]*relayListCacheEntry),
		profileCache:   make(map[string]*profileCacheEntry),
		relayFlight:    make(map[string]*relayCall),
		profileFlight:  make(map[string]*profileCall),
		sem:            make(chan struct{}, maxConcurrentQueries),
	}, nil
}

// newPubkeyFilter builds a filter for a given kind and hex pubkey with a limit.
func newPubkeyFilter(k int, pubkey string, limit uint) *filter.F {
	pubkeyBytes, err := hex.Dec(pubkey)
	if err != nil {
		return nil
	}
	lim := limit
	return &filter.F{
		Kinds:   kind.NewS(kind.New(k)),
		Authors: tag.NewFromBytesSlice(pubkeyBytes),
		Limit:   &lim,
	}
}

// FetchRelayList fetches a user's NIP-65 relay list (kind 10002)
func (f *Fetcher) FetchRelayList(
	ctx context.Context, pubkey string,
) []Nip65Relay {
	f.mu.Lock()
	if entry, ok := f.relayCache[pubkey]; ok && time.Since(entry.FetchedAt) < CacheTTL {
		f.mu.Unlock()
		return entry.Relays
	}
	if call, ok := f.relayFlight[pubkey]; ok {
		f.mu.Unlock()
		select {
		case <-call.done:
			return call.relays
		case <-ctx.Done():
			return nil
		}
	}
	call := &relayCall{done: make(chan struct{})}
	f.relayFlight[pubkey] = call
	f.mu.Unlock()

	defer func() {
		f.mu.Lock()
		delete(f.relayFlight, pubkey)
		f.mu.Unlock()
		close(call.done)
	}()

	call.relays = f.doFetchRelayList(ctx, pubkey)

	f.mu.Lock()
	f.relayCache[pubkey] = &relayListCacheEntry{
		Relays: call.relays, FetchedAt: time.Now(),
	}
	f.mu.Unlock()
	return call.relays
}

func (f *Fetcher) doFetchRelayList(
	ctx context.Context, pubkey string,
) []Nip65Relay {
	ctx, cancel := context.WithTimeout(ctx, FetchTimeout)
	defer cancel()

	ff := newPubkeyFilter(10002, pubkey, 10)
	if ff == nil {
		return nil
	}
	author, err := hex.Dec(pubkey)
	if err != nil {
		return nil
	}

	events := f.queryRelays(ctx, f.fallbackRelays, ff, author, 10002)
	if len(events) == 0 {
		return nil
	}

	// Get the most recent event
	var latest *event.E
	for _, ev := range events {
		if latest == nil || ev.CreatedAt > latest.CreatedAt {
			latest = ev
		}
	}
	if latest == nil {
		return nil
	}

	// Parse relay tags
	var relays []Nip65Relay
	if latest.Tags != nil {
		for _, t := range *latest.Tags {
			ss := t.ToSliceOfStrings()
			if len(ss) >= 2 && ss[0] == "r" {
				relay := Nip65Relay{
					URL:   ss[1],
					Read:  true,
					Write: true,
				}
				if len(ss) >= 3 {
					switch ss[2] {
					case "read":
						relay.Write = false
					case "write":
						relay.Read = false
					}
				}
				relays = append(relays, relay)
				if len(relays) >= f.maxUserRelays {
					break
				}
			}
		}
	}

	return relays
}

// FetchProfile fetches a user's profile metadata (kind 0) using the user's
// NIP-65 read relays plus the configured fallbacks. Concurrent calls for the same
// pubkey share one fetch.
func (f *Fetcher) FetchProfile(
	ctx context.Context, pubkey string,
) *ProfileMetadata {
	f.mu.Lock()
	if entry, ok := f.profileCache[pubkey]; ok {
		ttl := CacheTTL
		if entry.Profile == nil {
			ttl = MissTTL
		}
		if time.Since(entry.FetchedAt) < ttl {
			f.mu.Unlock()
			return entry.Profile
		}
	}
	if call, ok := f.profileFlight[pubkey]; ok {
		f.mu.Unlock()
		select {
		case <-call.done:
			return call.profile
		case <-ctx.Done():
			return nil
		}
	}
	call := &profileCall{done: make(chan struct{})}
	f.profileFlight[pubkey] = call
	f.mu.Unlock()

	defer func() {
		f.mu.Lock()
		delete(f.profileFlight, pubkey)
		f.mu.Unlock()
		close(call.done)
	}()

	relayURLs := f.relayURLsFor(ctx, pubkey)
	call.profile = f.doFetchProfile(ctx, pubkey, relayURLs)

	f.storeProfile(pubkey, call.profile)
	return call.profile
}

// storeProfile caches a profile, bounding the map. A flood of logins must not be
// able to grow the cache without limit.
func (f *Fetcher) storeProfile(pubkey string, p *ProfileMetadata) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.profileCache) >= MaxCachedProfiles {
		f.pruneProfilesLocked(time.Now())
	}
	f.profileCache[pubkey] = &profileCacheEntry{Profile: p, FetchedAt: time.Now()}
}

func (f *Fetcher) pruneProfilesLocked(now time.Time) {
	for k, e := range f.profileCache {
		ttl := CacheTTL
		if e.Profile == nil {
			ttl = MissTTL
		}
		if now.Sub(e.FetchedAt) > ttl {
			delete(f.profileCache, k)
		}
	}
	for k := range f.profileCache {
		if len(f.profileCache) < MaxCachedProfiles*9/10 {
			return
		}
		delete(f.profileCache, k)
	}
}

// storeRelayList caches a relay list, bounding the map the same way.
func (f *Fetcher) storeRelayList(pubkey string, relays []Nip65Relay) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.relayCache) >= MaxCachedRelayLists {
		f.pruneRelayListsLocked(time.Now())
	}
	f.relayCache[pubkey] = &relayListCacheEntry{Relays: relays, FetchedAt: time.Now()}
}

func (f *Fetcher) pruneRelayListsLocked(now time.Time) {
	for k, e := range f.relayCache {
		if now.Sub(e.FetchedAt) > CacheTTL {
			delete(f.relayCache, k)
		}
	}
	for k := range f.relayCache {
		if len(f.relayCache) < MaxCachedRelayLists*9/10 {
			return
		}
		delete(f.relayCache, k)
	}
}

func (f *Fetcher) relayURLsFor(ctx context.Context, pubkey string) []string {
	userRelays := f.FetchRelayList(ctx, pubkey)

	relayURLs := make([]string, 0, len(userRelays)+len(f.fallbackRelays))
	seen := make(map[string]bool)

	for _, r := range userRelays {
		if !r.Read || seen[r.URL] {
			continue
		}
		if err := config.ValidateRelayURL(r.URL); err != nil {
			log.Printf(
				"ignoring relay %q from %s: %v", truncateURL(r.URL), pubkey,
				err,
			)
			continue
		}
		if !f.relayHostAllowed(r.URL) {
			log.Printf(
				"ignoring relay %q from %s: host is not in allowed_relay_hosts",
				truncateURL(r.URL), pubkey,
			)
			continue
		}
		relayURLs = append(relayURLs, r.URL)
		seen[r.URL] = true
	}

	for _, u := range f.fallbackRelays {
		if !seen[u] {
			relayURLs = append(relayURLs, u)
			seen[u] = true
		}
	}
	return relayURLs
}

func (f *Fetcher) doFetchProfile(
	ctx context.Context, pubkey string, relayURLs []string,
) *ProfileMetadata {
	ctx, cancel := context.WithTimeout(ctx, FetchTimeout)
	defer cancel()

	ff := newPubkeyFilter(0, pubkey, 10)
	if ff == nil {
		return nil
	}
	author, err := hex.Dec(pubkey)
	if err != nil {
		return nil
	}

	events := f.queryRelays(ctx, relayURLs, ff, author, 0)
	if len(events) == 0 {
		return nil
	}

	// Get the most recent event
	var latest *event.E
	for _, ev := range events {
		if latest == nil || ev.CreatedAt > latest.CreatedAt {
			latest = ev
		}
	}
	if latest == nil {
		return nil
	}

	// Parse profile content
	var content map[string]interface{}
	if err := json.Unmarshal(latest.Content, &content); err != nil {
		log.Printf(
			"failed to parse profile content for %s: %v", truncate(pubkey), err,
		)
		return nil
	}

	profile := &ProfileMetadata{Pubkey: pubkey}

	if v, ok := content["name"].(string); ok {
		profile.Name = SanitizeText(v, 64)
	}
	if v, ok := content["display_name"].(string); ok {
		profile.DisplayName = SanitizeText(v, 64)
	}
	if v, ok := content["displayName"].(string); ok && profile.DisplayName == "" {
		profile.DisplayName = SanitizeText(v, 64)
	}
	if v, ok := content["picture"].(string); ok {
		profile.Picture = SanitizeURL(v)
	}
	if v, ok := content["banner"].(string); ok {
		profile.Banner = SanitizeURL(v)
	}
	if v, ok := content["about"].(string); ok {
		profile.About = SanitizeText(v, 512)
	}
	if v, ok := content["website"].(string); ok {
		profile.Website = SanitizeURL(v)
	}
	if v, ok := content["nip05"].(string); ok {
		profile.Nip05 = SanitizeText(v, 128)
	}
	if v, ok := content["lud06"].(string); ok {
		profile.Lud06 = SanitizeText(v, 512)
	}
	if v, ok := content["lud16"].(string); ok {
		profile.Lud16 = SanitizeText(v, 128)
	}

	return profile
}

// queryRelays queries multiple relays and collects events.
func (f *Fetcher) queryRelays(
	ctx context.Context, relayURLs []string, ff *filter.F, author []byte, expectedKind uint16,
) []*event.E {
	var (
		events   []*event.E
		eventsMu sync.Mutex
		wg       sync.WaitGroup
	)

	for _, raw := range relayURLs {
		wg.Add(1)
		go func(relayURL string) {
			defer wg.Done()

			select {
			case f.sem <- struct{}{}:
				defer func() { <-f.sem }()
			case <-ctx.Done():
				return
			}

			relay, err := ws.RelayConnect(
				ctx, relayURL,
				ws.WithDialer(f.dial),
				ws.WithEventBudget(maxEventsPerQuery),
			)
			if err != nil {
				log.Printf("relay %q: %v", truncateURL(relayURL), err)
				return
			}
			defer relay.Close()

			sub, err := relay.Subscribe(ctx, filter.NewS(ff))
			if err != nil {
				return
			}
			defer sub.Unsub()

			count := 0
			for {
				select {
				case ev, ok := <-sub.Events:
					if !ok {
						return
					}
					// Defence in depth: the client verifies the signature and
					// the event ID, and applies the filter, but the author and
					// the ID are checked again here.
					if ev.Kind != expectedKind {
						continue
					}
					if !bytes.Equal(ev.Pubkey, author) {
						continue
					}
					if !bytes.Equal(ev.ID, ev.GetIDBytes()) {
						continue
					}
					eventsMu.Lock()
					events = append(events, ev)
					n := len(events)
					eventsMu.Unlock()
					count++
					if count >= maxEventsPerQuery || n >= maxEventsPerQuery*4 {
						return
					}
				case <-sub.EndOfStoredEvents:
					return
				case <-ctx.Done():
					return
				}
			}
		}(raw)
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-ctx.Done():
	}

	return events
}

// relayHostAllowed applies the configured host allowlist to a relay URL.
func (f *Fetcher) relayHostAllowed(raw string) bool {
	u, err := url.Parse(string(normalize.URL(raw)))
	if err != nil {
		return false
	}
	return config.HostAllowed(u.Hostname(), f.allowedHosts)
}

// IsPublicIP reports whether an address is globally routable.
func IsPublicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() ||
		ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil {
		switch {
		case ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127: // 100.64.0.0/10 CGNAT
			return false
		case ip4[0] == 192 && ip4[1] == 0 && ip4[2] == 0: // 192.0.0.0/24
			return false
		case ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19): // 198.18.0.0/15
			return false
		case ip4[0] >= 240: // reserved and broadcast
			return false
		}
	}
	return true
}

func truncateURL(u string) string {
	if len(u) > 80 {
		return u[:80] + "..."
	}
	return u
}

func truncate(s string) string {
	if len(s) > 16 {
		return s[:16] + "..."
	}
	return s
}

// GetCachedProfile returns a cached profile if available and not expired
func (f *Fetcher) GetCachedProfile(pubkey string) *ProfileMetadata {
	f.mu.Lock()
	defer f.mu.Unlock()

	if entry, ok := f.profileCache[pubkey]; ok {
		ttl := CacheTTL
		if entry.Profile == nil {
			ttl = MissTTL
		}
		if time.Since(entry.FetchedAt) < ttl {
			return entry.Profile
		}
		delete(f.profileCache, pubkey)
	}
	return nil
}

// GetCachedRelayList returns a cached relay list if available and not expired
func (f *Fetcher) GetCachedRelayList(pubkey string) []Nip65Relay {
	f.mu.Lock()
	defer f.mu.Unlock()

	if entry, ok := f.relayCache[pubkey]; ok {
		if time.Since(entry.FetchedAt) < CacheTTL {
			return entry.Relays
		}
		delete(f.relayCache, pubkey)
	}
	return nil
}

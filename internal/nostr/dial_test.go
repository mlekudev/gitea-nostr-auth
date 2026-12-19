package nostr

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"git.smesh.lol/orly/pkg/nostr/encoders/event"
	"git.smesh.lol/orly/pkg/nostr/encoders/hex"
	"git.smesh.lol/orly/pkg/nostr/encoders/tag"
	"git.smesh.lol/orly/pkg/nostr/interfaces/signer/p8k"
)

func testKey(t *testing.T) *p8k.Signer {
	t.Helper()
	k, err := p8k.New()
	if err != nil {
		t.Fatal(err)
	}
	if err := k.Generate(); err != nil {
		t.Fatal(err)
	}
	return k
}

func TestDialAddressRefusesNonPublicWithoutAllowlist(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for _, addr := range []string{"127.0.0.1:1", "10.0.0.1:1", "[::1]:1", "169.254.169.254:1"} {
		if _, err := dialAddress(ctx, "tcp", addr, nil, net.DefaultResolver.LookupIPAddr); err == nil {
			t.Errorf("dialAddress(%q) did not refuse", addr)
		}
	}
}

// The address that is checked must be the address that is dialled. A resolver
// that answers differently on a second query is the DNS rebinding attack.
func TestDialAddressResolvesOnce(t *testing.T) {
	calls := 0
	resolve := func(ctx context.Context, host string) ([]net.IPAddr, error) {
		calls++
		if calls == 1 {
			return []net.IPAddr{{IP: net.ParseIP("203.0.113.10")}}, nil
		}
		return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	_, err := dialAddress(ctx, "tcp", "rebind.example:443", nil, resolve)
	if calls != 1 {
		t.Fatalf("resolver called %d times, want 1", calls)
	}
	if err != nil && strings.Contains(err.Error(), "non-public") {
		t.Fatalf("the dial used a second answer: %v", err)
	}
}

func TestDialAddressAllowsExplicitPrivateHost(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan struct{}, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- struct{}{}
			c.Close()
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := dialAddress(
		ctx, "tcp", ln.Addr().String(), []string{"127.0.0.1"}, net.DefaultResolver.LookupIPAddr,
	)
	if err != nil {
		t.Fatalf("explicit private host refused: %v", err)
	}
	conn.Close()
	select {
	case <-accepted:
	case <-time.After(time.Second):
		t.Fatal("listener never accepted")
	}
}

func TestDialAddressRefusesWildcardPrivate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := dialAddress(
		ctx, "tcp", "127.0.0.1:1", []string{"*.0.0.1"}, net.DefaultResolver.LookupIPAddr,
	); err == nil || !strings.Contains(err.Error(), "non-public") {
		t.Fatalf("wildcard allowlist permitted a private address: %v", err)
	}
}

func TestQueryRelaysKeepsOnlyMatchingEvents(t *testing.T) {
	author := testKey(t)
	other := testKey(t)
	now := time.Now().Unix()

	good := &event.E{Kind: 0, CreatedAt: now, Content: []byte(`{"name":"x"}`), Tags: tag.NewS()}
	if err := good.Sign(author); err != nil {
		t.Fatal(err)
	}
	foreign := &event.E{Kind: 0, CreatedAt: now, Content: []byte(`{"name":"y"}`), Tags: tag.NewS()}
	if err := foreign.Sign(other); err != nil {
		t.Fatal(err)
	}
	note := &event.E{Kind: 1, CreatedAt: now - 100, Content: []byte("n"), Tags: tag.NewS()}
	if err := note.Sign(author); err != nil {
		t.Fatal(err)
	}
	forged := &event.E{
		ID: note.ID, Pubkey: note.Pubkey, Sig: note.Sig,
		Kind: 0, CreatedAt: now, Content: []byte(`{"name":"forged"}`), Tags: tag.NewS(),
	}

	srv := eventServer(t, [][]byte{good.Marshal(nil), forged.Marshal(nil), foreign.Marshal(nil)})
	f, err := NewFetcher(nil, 10, []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	ff := newPubkeyFilter(0, hex.Enc(good.Pubkey), 10)
	if ff == nil {
		t.Fatal("filter")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	evs := f.queryRelays(ctx, []string{srv.URL}, ff, good.Pubkey, 0)
	if len(evs) != 1 {
		t.Fatalf("got %d events, want 1", len(evs))
	}
	if !strings.Contains(string(evs[0].Content), `"name":"x"`) {
		t.Fatalf("wrong event kept: %s", evs[0].Content)
	}
}

// eventServer streams the given events after reading the REQ, then sends EOSE.
func eventServer(t *testing.T, events [][]byte) *httptest.Server {
	t.Helper()
	up := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		_, req, err := c.ReadMessage()
		if err != nil {
			return
		}
		var arr []json.RawMessage
		if json.Unmarshal(req, &arr) != nil || len(arr) < 2 {
			return
		}
		var sub string
		if json.Unmarshal(arr[1], &sub) != nil {
			return
		}
		for _, ev := range events {
			msg := []byte(`["EVENT","` + sub + `",`)
			msg = append(msg, ev...)
			msg = append(msg, ']')
			if err := c.WriteMessage(websocket.TextMessage, msg); err != nil {
				return
			}
		}
		_ = c.WriteMessage(websocket.TextMessage, []byte(`["EOSE","`+sub+`"]`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

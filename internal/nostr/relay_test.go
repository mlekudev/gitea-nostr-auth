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

func TestDialRelayRefusesNonPublicAddress(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for _, raw := range []string{
		"wss://127.0.0.1:1/",
		"wss://10.0.0.1:1/",
		"wss://[::1]:1/",
		"ws://127.0.0.1:1/",
	} {
		if _, err := dialRelay(ctx, raw, false, nil); err == nil {
			t.Errorf("dialRelay(%q) did not refuse", raw)
		}
	}
}

// The address that is checked must be the address that is dialled. A resolver
// that answers differently on the second query is the DNS rebinding attack.
func TestRelayAddressIsResolvedOnce(t *testing.T) {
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

	_, err := dialRelayResolve(ctx, "wss://rebind.example:443/", false, nil, resolve)
	if calls != 1 {
		t.Fatalf("resolver called %d times, want 1", calls)
	}
	if err != nil && strings.Contains(err.Error(), "non-public") {
		t.Fatalf("the dial used a second answer: %v", err)
	}
}

func TestQueryRelayFiltersEvents(t *testing.T) {
	author := testKey(t)
	other := testKey(t)
	now := time.Now().Unix()

	good := &event.E{Kind: 0, CreatedAt: now, Content: []byte(`{"name":"x"}`), Tags: tag.NewS()}
	if err := good.Sign(author); err != nil {
		t.Fatal(err)
	}

	// A valid event by someone else.
	foreign := &event.E{Kind: 0, CreatedAt: now, Content: []byte(`{"name":"y"}`), Tags: tag.NewS()}
	if err := foreign.Sign(other); err != nil {
		t.Fatal(err)
	}

	// A published event rewritten into a kind-0 for the target author.
	note := &event.E{Kind: 1, CreatedAt: now - 100, Content: []byte("note"), Tags: tag.NewS()}
	if err := note.Sign(author); err != nil {
		t.Fatal(err)
	}
	forged := &event.E{
		ID: note.ID, Pubkey: note.Pubkey, Sig: note.Sig,
		Kind: 0, CreatedAt: now, Content: []byte(`{"name":"forged"}`), Tags: tag.NewS(),
	}

	srv, _ := relayServer(t, [][]byte{
		good.Marshal(nil),
		forged.Marshal(nil),
		foreign.Marshal(nil),
	})
	defer srv.Close()

	ff := newPubkeyFilter(0, hex.Enc(good.Pubkey), 10)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	evs, err := queryRelay(ctx, srv.URL, ff, good.Pubkey, 0, 32, true, nil)
	if err != nil {
		t.Fatalf("queryRelay: %v", err)
	}
	if len(evs) != 1 {
		t.Fatalf("got %d events, want 1", len(evs))
	}
	if !strings.Contains(string(evs[0].Content), `"name":"x"`) {
		t.Fatalf("wrong event kept: %s", evs[0].Content)
	}
}

func TestQueryRelayCountsRejectedEvents(t *testing.T) {
	author := testKey(t)
	note := &event.E{Kind: 1, CreatedAt: 1700000000, Content: []byte("n"), Tags: tag.NewS()}
	if err := note.Sign(author); err != nil {
		t.Fatal(err)
	}
	forged := &event.E{
		ID: note.ID, Pubkey: note.Pubkey, Sig: note.Sig,
		Kind: 0, CreatedAt: time.Now().Unix(), Content: []byte("f"), Tags: tag.NewS(),
	}
	body := forged.Marshal(nil)
	var many [][]byte
	for i := 0; i < 50; i++ {
		many = append(many, body)
	}
	srv, _ := relayServer(t, many)
	defer srv.Close()

	ff := newPubkeyFilter(0, hex.Enc(note.Pubkey), 10)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	evs, err := queryRelay(ctx, srv.URL, ff, note.Pubkey, 0, 5, true, nil)
	if err != nil {
		t.Fatalf("queryRelay: %v", err)
	}
	if len(evs) != 0 {
		t.Fatalf("kept %d forged events", len(evs))
	}
}

// relayServer streams the given events after reading the REQ, then sends EOSE.
func relayServer(t *testing.T, events [][]byte) (*httptest.Server, *[]string) {
	t.Helper()
	subs := &[]string{}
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
		var label, sub string
		_ = json.Unmarshal(arr[0], &label)
		_ = json.Unmarshal(arr[1], &sub)
		*subs = append(*subs, label)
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
	return srv, subs
}

func TestDialRelayHonoursAllowlist(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := dialRelay(ctx, "wss://127.0.0.1:1/", true, []string{"example.com"}); err == nil ||
		!strings.Contains(err.Error(), "allowed_relay_hosts") {
		t.Fatalf("allowlist ignored: %v", err)
	}
}

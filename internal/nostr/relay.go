package nostr

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"time"

	"github.com/gorilla/websocket"

	"git.smesh.lol/orly/pkg/nostr/encoders/event"
	"git.smesh.lol/orly/pkg/nostr/encoders/filter"
	"git.smesh.lol/orly/pkg/nostr/utils/normalize"

	"github.com/mlekudev/gitea-nostr-auth/internal/config"
)

// dialRelay opens a websocket to raw. The host is resolved once, every address is
// checked, and the dial is pinned to an address that was checked. Resolving in
// the dialer is the point: a hostile DNS cannot answer a public address to the
// check and a private one to the dial, which is what happens when the check and
// the dial resolve the name separately.
func dialRelay(
	ctx context.Context, raw string, allowPrivate bool, allowedHosts []string,
) (*websocket.Conn, error) {
	return dialRelayResolve(
		ctx, raw, allowPrivate, allowedHosts, net.DefaultResolver.LookupIPAddr,
	)
}

// resolveFunc is the resolver seam, so the single-resolution property can be
// tested without a live DNS server.
type resolveFunc func(ctx context.Context, host string) ([]net.IPAddr, error)

func dialRelayResolve(
	ctx context.Context, raw string, allowPrivate bool, allowedHosts []string,
	resolve resolveFunc,
) (*websocket.Conn, error) {
	u, err := url.Parse(string(normalize.URL(raw)))
	if err != nil {
		return nil, err
	}
	switch u.Scheme {
	case "wss":
	case "ws":
		if !allowPrivate {
			return nil, fmt.Errorf("relay %q: ws is not allowed", raw)
		}
	default:
		return nil, fmt.Errorf("relay %q: unsupported scheme %q", raw, u.Scheme)
	}

	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("relay %q: missing host", raw)
	}
	if !config.HostAllowed(host, allowedHosts) {
		return nil, fmt.Errorf("relay %q: host is not in allowed_relay_hosts", raw)
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "wss" {
			port = "443"
		} else {
			port = "80"
		}
	}

	ips, err := resolve(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", host, err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no addresses for %s", host)
	}
	if !allowPrivate {
		for _, ip := range ips {
			if !IsPublicIP(ip.IP) {
				return nil, fmt.Errorf("%s resolves to non-public address %s", host, ip.IP)
			}
		}
	}

	netDial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		var lastErr error
		for _, ip := range ips {
			conn, err := (&net.Dialer{}).DialContext(
				ctx, network, net.JoinHostPort(ip.IP.String(), port),
			)
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}

	d := &websocket.Dialer{
		HandshakeTimeout: FetchTimeout,
		NetDialContext:   netDial,
		TLSClientConfig:  &tls.Config{MinVersion: tls.VersionTLS12},
	}
	conn, _, err := d.DialContext(ctx, u.String(), nil)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// queryRelay fetches up to max events of one kind by one author from one relay.
// Every frame received counts toward max, whether or not it survives the filters,
// so a relay cannot hold the slot open by streaming rejects.
func queryRelay(
	ctx context.Context, raw string, ff *filter.F, author []byte,
	expectedKind uint16, max int, allowPrivate bool, allowedHosts []string,
) ([]*event.E, error) {
	conn, err := dialRelay(ctx, raw, allowPrivate, allowedHosts)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			conn.Close()
		case <-stop:
		}
	}()

	subID, err := randomSubID()
	if err != nil {
		return nil, err
	}

	req := make([]byte, 0, 128)
	req = append(req, `["REQ","`...)
	req = append(req, subID...)
	req = append(req, `",`...)
	req = append(req, ff.Marshal(nil)...)
	req = append(req, ']')

	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if err := conn.WriteMessage(websocket.TextMessage, req); err != nil {
		return nil, err
	}

	var out []*event.E
	received := 0
	for {
		_ = conn.SetReadDeadline(time.Now().Add(FetchTimeout))
		_, msg, err := conn.ReadMessage()
		if err != nil {
			// A relay that closes after sending events is not a failure.
			if len(out) > 0 {
				return out, nil
			}
			return out, err
		}
		var arr []json.RawMessage
		if err := json.Unmarshal(msg, &arr); err != nil || len(arr) < 2 {
			continue
		}
		var label string
		if err := json.Unmarshal(arr[0], &label); err != nil {
			continue
		}
		switch label {
		case "EOSE", "CLOSED":
			var id string
			if json.Unmarshal(arr[1], &id) == nil && id == subID {
				return out, nil
			}
		case "EVENT":
			if len(arr) < 3 {
				continue
			}
			var id string
			if json.Unmarshal(arr[1], &id) != nil || id != subID {
				continue
			}
			received++
			if received > max {
				return out, nil
			}
			var ev event.E
			if _, err := ev.Unmarshal(arr[2]); err != nil {
				continue
			}
			if ev.Kind != expectedKind {
				continue
			}
			if !bytes.Equal(ev.Pubkey, author) {
				continue
			}
			if !bytes.Equal(ev.ID, ev.GetIDBytes()) {
				continue
			}
			if ok, err := ev.Verify(); err != nil || !ok {
				continue
			}
			out = append(out, &ev)
		}
	}
}

func randomSubID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

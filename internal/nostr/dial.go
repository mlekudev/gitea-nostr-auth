package nostr

import (
	"context"
	"fmt"
	"net"

	"github.com/mlekudev/gitea-nostr-auth/internal/config"
)

// resolveFunc is the resolver seam, so the single-resolution property can be
// tested without a live DNS server.
type resolveFunc func(ctx context.Context, host string) ([]net.IPAddr, error)

// dialAddress resolves the target once, applies the allowlist and the
// public-address rule, and dials the address it checked. Dialling the resolved
// address is the point: a hostile DNS cannot answer a public address to a check
// and a private one to the dial if there is only one lookup.
func dialAddress(
	ctx context.Context, network, addr string, allowed []string, resolve resolveFunc,
) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if !config.HostAllowed(host, allowed) {
		return nil, fmt.Errorf("%s: host is not in allowed_relay_hosts", host)
	}

	ips, err := resolve(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", host, err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no addresses for %s", host)
	}

	// The public-address rule only applies to hosts the operator did not name
	// explicitly. An exact allowlist entry for a loopback or private address is
	// a deliberate development decision, stated per host.
	if !config.PrivateHostPermitted(host, allowed) {
		for _, ip := range ips {
			if !IsPublicIP(ip.IP) {
				return nil, fmt.Errorf("%s resolves to non-public address %s", host, ip.IP)
			}
		}
	}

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

// dial is the Fetcher's dialer, handed to the relay client with ws.WithDialer.
func (f *Fetcher) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	return dialAddress(ctx, network, addr, f.allowedHosts, net.DefaultResolver.LookupIPAddr)
}

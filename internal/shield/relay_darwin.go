package shield

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"
)

// StartTLSRelay reserves both addresses before hosts can point at either one.
func StartTLSRelay(domains func() []string) (*TLSRelay, func(), error) {
	v4, err := net.Listen("tcp4", "127.0.0.1:443")
	if err != nil {
		return nil, nil, err
	}
	v6, err := net.Listen("tcp6", "[::1]:443")
	if err != nil {
		v4.Close()
		return nil, nil, err
	}
	r := &TLSRelay{tunnel: verifiedTunnelIndex, domains: domains, dial: dialThroughTunnel}
	go r.serve(v4)
	go r.serve(v6)
	return r, func() { r.setTunnel(0); v4.Close(); v6.Close() }, nil
}

func verifiedTunnelIndex() int {
	name := routeIface(CheckIP, false)
	if !strings.HasPrefix(name, "utun") {
		return 0
	}
	i, err := net.InterfaceByName(name)
	if err != nil || i.Flags&net.FlagUp == 0 {
		return 0
	}
	return i.Index
}

// TunnelChecker confirms the exit country on a socket bound to the interface the relay will use.
type TunnelChecker struct{ Checker }

func (c TunnelChecker) Check(ctx context.Context, cfg Config, full bool) CheckResult {
	idx := verifiedTunnelIndex()
	if idx == 0 {
		return CheckResult{Reason: "нет туннеля VPN"}
	}
	result := c.Checker.Check(context.WithValue(ctx, tunnelContextKey{}, idx), cfg, full)
	result.TunnelIndex = idx
	return result
}

func dialThroughTunnel(ctx context.Context, index int, host string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	d := net.Dialer{Control: bindIface(index, false)}
	// Resolve independently of our own hosts entries, over the same VPN socket policy.
	ips, err := dnsIPs(ctx, &d, "tcp4", "1.1.1.1:53", host, false)
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		if !ip.IsGlobalUnicast() || ip.IsPrivate() {
			continue
		}
		c, err := d.DialContext(ctx, "tcp4", net.JoinHostPort(ip.String(), "443"))
		if err == nil {
			return c, nil
		}
	}
	return nil, fmt.Errorf("%s: нет соединения через VPN", host)
}

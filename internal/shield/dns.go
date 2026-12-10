package shield

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Query an explicit resolver over TCP. net.Resolver.LookupIP may return our own hosts entries.
func dnsIPs(ctx context.Context, dialer *net.Dialer, network, addr, host string, v6 bool) ([]net.IP, error) {
	name, err := dnsmessage.NewName(host + ".")
	if err != nil {
		return nil, err
	}
	typ := dnsmessage.TypeA
	if v6 {
		typ = dnsmessage.TypeAAAA
	}
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 1, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: name, Type: typ, Class: dnsmessage.ClassINET}}}
	wire, err := q.Pack()
	if err != nil {
		return nil, err
	}
	c, err := dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(wire))), wire...)); err != nil {
		return nil, err
	}
	var size uint16
	if err = binary.Read(c, binary.BigEndian, &size); err != nil {
		return nil, err
	}
	wire = make([]byte, size)
	if _, err = io.ReadFull(c, wire); err != nil {
		return nil, err
	}
	var answer dnsmessage.Message
	if err = answer.Unpack(wire); err != nil {
		return nil, err
	}
	if !answer.Response || answer.ID != q.ID || answer.RCode != dnsmessage.RCodeSuccess {
		return nil, fmt.Errorf("DNS: %v", answer.RCode)
	}
	var ips []net.IP
	for _, a := range answer.Answers {
		switch v := a.Body.(type) {
		case *dnsmessage.AResource:
			if !v6 {
				ips = append(ips, net.IP(v.A[:]))
			}
		case *dnsmessage.AAAAResource:
			if v6 {
				ips = append(ips, net.IP(v.AAAA[:]))
			}
		}
	}
	return ips, nil
}

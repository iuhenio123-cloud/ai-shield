package shield

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
)

// Use lo0 in place of a VPN. Read the actual macOS socket option before sending DNS.
func TestBoundRelayDNS(t *testing.T) {
	iface, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		var size uint16
		if binary.Read(c, binary.BigEndian, &size) != nil {
			return
		}
		wire := make([]byte, size)
		if _, err := io.ReadFull(c, wire); err != nil {
			return
		}
		var msg dnsmessage.Message
		if msg.Unpack(wire) != nil || len(msg.Questions) != 1 {
			return
		}
		msg.Response = true
		q := msg.Questions[0]
		msg.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 10}}}}
		wire, err = msg.Pack()
		if err == nil {
			c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(wire))), wire...))
		}
	}()
	d := &net.Dialer{Control: bindIface(iface.Index, false)}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ips, err := dnsIPs(ctx, d, "tcp4", listener.Addr().String(), "chatgpt.com", false)
	if err != nil || len(ips) != 1 || ips[0].String() != "192.0.2.10" {
		t.Fatalf("DNS: %v %v", ips, err)
	}
	c, err := d.DialContext(ctx, "tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	raw, err := c.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var got int
	var sockErr error
	if err = raw.Control(func(fd uintptr) { got, sockErr = unix.GetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF) }); err != nil || sockErr != nil || got != iface.Index {
		t.Fatalf("bound interface %d, want %d (%v, %v)", got, iface.Index, err, sockErr)
	}
}

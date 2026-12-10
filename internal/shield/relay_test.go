package shield

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// The only network endpoints in this test are ephemeral loopback listeners.
// The virtual resolver reads the engine's temporary hosts file at every new dial.
func TestVPNDropDuringResponse(t *testing.T) {
	rig := newRig(t, "US")
	rig.e.Hosts.Domains = func() []string { return Domains }
	ordinaryContinue := make(chan struct{})
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/stream" {
			fmt.Fprintln(w, "ok")
			return
		}
		fmt.Fprintln(w, "first")
		w.(http.Flusher).Flush()
		if req.Host == "ordinary.test" {
			select {
			case <-ordinaryContinue:
				fmt.Fprintln(w, "second")
			case <-req.Context().Done():
			}
			return
		}
		select {
		case <-req.Context().Done():
		case <-time.After(8 * time.Second):
		}
	}))
	defer origin.Close()
	tunnelIndex := 7
	relay := &TLSRelay{domains: rig.e.Hosts.Domains, tunnel: func() int { return tunnelIndex }, dial: func(ctx context.Context, idx int, _ string) (net.Conn, error) {
		if idx != 7 {
			return nil, fmt.Errorf("unexpected tunnel %d", idx)
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", origin.Listener.Addr().String())
	}}
	rig.e.Relay = relay
	rig.ch.tunnelIndex = 7
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	defer relay.setTunnel(0)
	go relay.serve(l)
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DisableKeepAlives: true, DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
		data, err := os.ReadFile(rig.hosts)
		if err != nil {
			return nil, err
		}
		host, _, _ := net.SplitHostPort(addr)
		target := origin.Listener.Addr().String()
		switch {
		case strings.Contains(string(data), "\n0.0.0.0 "+host+"\n"):
			return nil, fmt.Errorf("blocked %s", host)
		case strings.Contains(string(data), "\n127.0.0.1 "+host+"\n"):
			target = l.Addr().String()
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", target)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 6 * time.Second}
	stream := func(host string) (*bufio.Reader, io.Closer) {
		t.Helper()
		resp, err := client.Get("https://" + host + "/stream")
		if err != nil {
			t.Fatal(err)
		}
		reader := bufio.NewReader(resp.Body)
		if line, err := reader.ReadString('\n'); line != "first\n" || err != nil {
			t.Fatalf("%s: %q %v", host, line, err)
		}
		return reader, resp.Body
	}
	get := func(host string, wantOK bool) {
		t.Helper()
		resp, err := client.Get("https://" + host + "/")
		if resp != nil {
			defer resp.Body.Close()
		}
		if (err == nil) != wantOK {
			t.Fatalf("%s: %v", host, err)
		}
	}
	rig.step()
	var streams []*bufio.Reader
	for _, host := range []string{"chatgpt.com", "api.openai.com", "gemini.google.com", "api2.cursor.sh"} {
		s, body := stream(host)
		defer body.Close()
		streams = append(streams, s)
	}
	ordinary, body := stream("ordinary.test")
	defer body.Close()
	tunnelIndex = 0     // even when the rest of the network signature is the same
	req := rig.e.Tick() // close streams before receiving any country-check result
	if req == nil {
		t.Fatal("expected network change")
	}
	start := time.Now()
	for _, s := range streams {
		if _, err := s.ReadByte(); err == nil || time.Since(start) > time.Second {
			t.Fatalf("stream survived drop: %v", err)
		}
	}
	close(ordinaryContinue)
	if line, err := ordinary.ReadString('\n'); line != "second\n" || err != nil {
		t.Fatalf("ordinary stream: %q %v", line, err)
	}
	get("ordinary.test", true)
	get("chatgpt.com", false)
	rig.e.Apply(req, CheckResult{OK: false})
	get("api.openai.com", false)
	tunnelIndex = 7
	rig.sig = "vpn-returned"
	rig.step()
	get("chatgpt.com", true)
	get("ordinary.test", true)
}

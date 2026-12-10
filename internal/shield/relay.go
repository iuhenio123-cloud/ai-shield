package shield

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"time"
)

// TLSRelay forwards encrypted streams for the names mapped to localhost in hosts.
// Each verified tunnel has a separate lifetime. Closing it also cancels pending dials.
type TLSRelay struct {
	tunnel  func() int
	domains func() []string
	dial    func(context.Context, int, string) (net.Conn, error)
	mu      sync.Mutex
	index   int
	ctx     context.Context
	cancel  context.CancelFunc
}

func (r *TLSRelay) setTunnel(index int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.index == index {
		return
	}
	if r.cancel != nil {
		r.cancel()
	}
	r.index = index
	if index != 0 {
		r.ctx, r.cancel = context.WithCancel(context.Background())
	}
}

// A tunnel can be replaced without changing its address or name.
func (r *TLSRelay) tunnelChanged() bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	index := r.index
	r.mu.Unlock()
	return r.tunnel() != index
}

func (r *TLSRelay) serve(l net.Listener) {
	slots := make(chan struct{}, 128)
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			go func() { defer func() { <-slots }(); r.forward(c) }()
		default:
			c.Close()
		}
	}
}

type helloConn struct {
	net.Conn
	reader io.Reader
}

func (c helloConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

// Inspect ClientHello without sending a handshake or alert to the client.
func (c helloConn) Write(p []byte) (int, error) { return len(p), nil }

func (r *TLSRelay) forward(client net.Conn) {
	defer client.Close()
	r.mu.Lock()
	ctx, index := r.ctx, r.index
	r.mu.Unlock()
	if index == 0 {
		return
	}
	stopClient := context.AfterFunc(ctx, func() { client.Close() })
	defer stopClient()
	client.SetReadDeadline(time.Now().Add(8 * time.Second))
	var prefix bytes.Buffer
	var host string
	peek := helloConn{client, io.TeeReader(io.LimitReader(client, 128<<10), &prefix)}
	done := errors.New("client hello read")
	server := tls.Server(peek, &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		host = strings.ToLower(strings.TrimSuffix(h.ServerName, "."))
		return nil, done
	}})
	if err := server.HandshakeContext(ctx); !errors.Is(err, done) || !slices.Contains(r.domains(), host) {
		return
	}
	client.SetReadDeadline(time.Time{})
	up, err := r.dial(ctx, index, host)
	if err != nil {
		return
	}
	defer up.Close()
	stopUp := context.AfterFunc(ctx, func() { up.Close() })
	defer stopUp()
	if ctx.Err() != nil {
		return
	}
	if _, err := prefix.WriteTo(up); err != nil {
		return
	}
	go func() { io.Copy(up, client); up.Close() }()
	io.Copy(client, up)
}

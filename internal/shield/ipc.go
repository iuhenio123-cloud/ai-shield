package shield

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// Служба и значок говорят по HTTP через локальный сокет (Mac) или именованный канал (Windows).
// Наружу ничего не слушается.

func Handler(e *Engine, lg *Log) http.Handler {
	m := http.NewServeMux()
	js := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(v)
	}
	m.HandleFunc("GET /status", func(w http.ResponseWriter, r *http.Request) { js(w, e.Status()) })
	m.HandleFunc("POST /pause", func(w http.ResponseWriter, r *http.Request) {
		min, _ := strconv.Atoi(r.URL.Query().Get("min"))
		e.Pause(time.Duration(min) * time.Minute)
		js(w, e.Status())
	})
	m.HandleFunc("POST /resume", func(w http.ResponseWriter, r *http.Request) { e.Resume(); js(w, e.Status()) })
	m.HandleFunc("POST /check", func(w http.ResponseWriter, r *http.Request) { e.CheckNow(); js(w, e.Status()) })
	m.HandleFunc("POST /config", func(w http.ResponseWriter, r *http.Request) {
		var c Config
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&c); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if err := e.SetConfig(c); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		js(w, e.Status())
	})
	m.HandleFunc("POST /leaks", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		js(w, e.Leaks(ctx))
	})
	m.HandleFunc("GET /log", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("n"))
		if n <= 0 || n > 2000 {
			n = 300
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, lg.Tail(n))
	})
	return m
}

func Serve(ctx context.Context, l net.Listener, h http.Handler) {
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
	go func() { <-ctx.Done(); srv.Close() }()
	srv.Serve(l)
}

// Client — значок в меню.
type Client struct {
	Dial func(ctx context.Context) (net.Conn, error)
	hc   *http.Client
}

func NewClient(dial func(ctx context.Context) (net.Conn, error)) *Client {
	c := &Client{Dial: dial}
	c.hc = &http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{
		DialContext:       func(ctx context.Context, _, _ string) (net.Conn, error) { return dial(ctx) },
		DisableKeepAlives: true,
	}}
	return c
}

func (c *Client) do(method, path string, q url.Values, body any, out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytesReader(b)
	}
	u := "http://aishield" + path
	if q != nil {
		u += "?" + q.Encode()
	}
	req, _ := http.NewRequest(method, u, rd)
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("служба ответила %d: %s", resp.StatusCode, b)
	}
	if s, ok := out.(*string); ok {
		b, err := io.ReadAll(resp.Body)
		*s = string(b)
		return err
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

func (c *Client) Status() (Status, error) {
	var s Status
	return s, c.do("GET", "/status", nil, nil, &s)
}
func (c *Client) Pause(min int) error {
	return c.do("POST", "/pause", url.Values{"min": {strconv.Itoa(min)}}, nil, nil)
}

// Leaks — полный прогон проверок (несколько секунд).
func (c *Client) Leaks() (*Report, error) {
	var r Report
	old := c.hc.Timeout
	c.hc.Timeout = 20 * time.Second
	defer func() { c.hc.Timeout = old }()
	return &r, c.do("POST", "/leaks", nil, nil, &r)
}
func (c *Client) Resume() error            { return c.do("POST", "/resume", nil, nil, nil) }
func (c *Client) CheckNow() error          { return c.do("POST", "/check", nil, nil, nil) }
func (c *Client) SetConfig(x Config) error { return c.do("POST", "/config", nil, x, nil) }
func (c *Client) Log(n int) (string, error) {
	var s string
	return s, c.do("GET", "/log", url.Values{"n": {strconv.Itoa(n)}}, nil, &s)
}

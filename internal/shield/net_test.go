package shield

import (
	"context"
	"net"
	"os"
	"testing"
)

// Сетевой тест, только руками: AISHIELD_NETTEST=en0 go test -run TestBoundTrace ./internal/shield
// Прозванивает claude.ai строго через указанный интерфейс (мимо VPN, если это Wi-Fi).
func TestBoundTrace(t *testing.T) {
	name := os.Getenv("AISHIELD_NETTEST")
	if name == "" {
		t.Skip("сетевой тест: задайте AISHIELD_NETTEST=<интерфейс>")
	}
	i, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := traceAt(context.Background(), CheckHost, CheckIP, false, i.Index)
	t.Logf("через %s: loc=%s ip=%s err=%v", name, tr["loc"], tr["ip"], err)
	if tr["loc"] == "" {
		t.Fatal("нет ответа")
	}
}

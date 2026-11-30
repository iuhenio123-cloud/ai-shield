package shield

import (
	"context"

	"golang.org/x/sys/windows"
)

var (
	iphlpapi        = windows.NewLazySystemDLL("iphlpapi.dll")
	procRouteChange = iphlpapi.NewProc("NotifyRouteChange")
	procAddrChange  = iphlpapi.NewProc("NotifyAddrChange")
)

// WatchNet — синхронные NotifyRouteChange/NotifyAddrChange: возвращаются, как только таблица
// маршрутов или адреса изменились (VPN поднялся или упал, сменился Wi-Fi).
func WatchNet(ctx context.Context, changed func()) {
	for _, p := range []*windows.LazyProc{procRouteChange, procAddrChange} {
		if p.Find() != nil {
			continue
		}
		go func(p *windows.LazyProc) {
			for ctx.Err() == nil {
				if r, _, _ := p.Call(0, 0); r != 0 {
					return
				}
				changed()
			}
		}(p)
	}
}

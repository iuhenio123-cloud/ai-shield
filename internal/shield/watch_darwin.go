package shield

import (
	"context"

	"golang.org/x/sys/unix"
)

// WatchNet — маршрутный сокет ядра: любое изменение маршрутов, адресов или интерфейсов
// (VPN поднялся или упал, сменился Wi-Fi) приходит сюда сразу.
func WatchNet(ctx context.Context, changed func()) {
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err != nil {
		return
	}
	go func() { <-ctx.Done(); unix.Close(fd) }()
	buf := make([]byte, 8192)
	for {
		n, err := unix.Read(fd, buf)
		if err != nil {
			return
		}
		if n >= 4 {
			switch buf[3] { // rtm_type
			case unix.RTM_ADD, unix.RTM_DELETE, unix.RTM_CHANGE, unix.RTM_NEWADDR, unix.RTM_DELADDR, unix.RTM_IFINFO:
				changed()
			}
		}
	}
}

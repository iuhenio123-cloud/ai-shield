package shield

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// bindIface — привязать сокет к сетевому интерфейсу (IP_BOUND_IF): запрос пойдёт именно через него.
func bindIface(idx int, v6 bool) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			if v6 {
				serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, idx)
			} else {
				serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, idx)
			}
		})
		if err != nil {
			return err
		}
		return serr
	}
}

const canBind = true

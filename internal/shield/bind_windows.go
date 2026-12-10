package shield

import (
	"encoding/binary"
	"syscall"

	"golang.org/x/sys/windows"
)

const ipUnicastIf = 31 // IP_UNICAST_IF

// bindIface — отправлять через заданный интерфейс (IP_UNICAST_IF, индекс в сетевом порядке байт).
func bindIface(idx int, v6 bool) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			if v6 {
				serr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, ipUnicastIf, idx)
				return
			}
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], uint32(idx))
			serr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipUnicastIf, int(binary.LittleEndian.Uint32(b[:])))
		})
		if err != nil {
			return err
		}
		return serr
	}
}

const canBind = true

package shield

import (
	"net"
	"strings"
)

func verifiedTunnelIndex() int {
	name := routeIface(CheckIP, false)
	if !strings.HasPrefix(name, "utun") {
		return 0
	}
	i, err := net.InterfaceByName(name)
	if err != nil || i.Flags&net.FlagUp == 0 {
		return 0
	}
	return i.Index
}

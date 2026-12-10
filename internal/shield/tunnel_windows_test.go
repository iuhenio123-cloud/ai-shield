package shield

import (
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsVPNInterface(t *testing.T) {
	tests := []struct {
		name, description string
		status            uint32
		flags             uint8
		want              bool
	}{
		{"wireguard", "WireGuard Tunnel", windows.IfOperStatusUp, 0, true},
		{"amnezia", "AmneziaWG Tunnel #2", windows.IfOperStatusUp, 0, true},
		{"wintun", "Wintun Userspace Tunnel", windows.IfOperStatusUp, 0, true},
		{"openvpn", "OpenVPN Data Channel Offload", windows.IfOperStatusUp, 0, true},
		{"inactive", "WireGuard Tunnel", windows.IfOperStatusDown, 0, false},
		{"physical", "WireGuard Tunnel", windows.IfOperStatusUp, 1, false},
		{"virtual ethernet", "Hyper-V Virtual Ethernet Adapter", windows.IfOperStatusUp, 0, false},
		{"transition tunnel", "Microsoft Teredo Tunneling Adapter", windows.IfOperStatusUp, 0, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			desc, err := windows.UTF16FromString(test.description)
			if err != nil {
				t.Fatal(err)
			}
			iface := windows.MibIfRow2{OperStatus: test.status, InterfaceAndOperStatusFlags: test.flags}
			copy(iface.Description[:], desc)
			if got := isVPNInterface(iface); got != test.want {
				t.Fatalf("isVPNInterface(%q) = %v, want %v", test.description, got, test.want)
			}
		})
	}
}

func TestWindowsBestInterfaceLoopback(t *testing.T) {
	idx := bestIPv4Interface([4]byte{127, 0, 0, 1})
	iface := windows.MibIfRow2{InterfaceIndex: idx}
	if idx == 0 || !readInterfaceState(&iface) {
		t.Fatal("Windows did not return a route to loopback")
	}
	if iface.Type != windows.IF_TYPE_SOFTWARE_LOOPBACK || isVPNInterface(iface) {
		t.Fatal("the loopback route must never qualify as a VPN")
	}
}

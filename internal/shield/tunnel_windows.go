package shield

import (
	"net/netip"
	"regexp"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procBestInterface  = iphlpapi.NewProc("GetBestInterfaceEx")
	procInterfaceInfo  = iphlpapi.NewProc("GetIfEntry2")
	procInterfaceState = iphlpapi.NewProc("GetIfEntry2Ex")
)

func bestIPv4Interface(addr [4]byte) uint32 {
	if procBestInterface.Find() != nil {
		return 0
	}
	dst := windows.RawSockaddrInet4{Family: windows.AF_INET, Addr: addr}
	var idx uint32
	result, _, _ := procBestInterface.Call(uintptr(unsafe.Pointer(&dst)), uintptr(unsafe.Pointer(&idx)))
	if result != 0 {
		return 0
	}
	return idx
}

func verifiedTunnelIndex() int {
	// CheckIP is the same IPv4 destination used by the country check.
	idx := bestIPv4Interface(netip.MustParseAddr(CheckIP).As4())
	if idx == 0 {
		return 0
	}
	iface := windows.MibIfRow2{InterfaceIndex: idx}
	if !readInterfaceState(&iface) || !isVPNInterface(iface) {
		return 0
	}
	return int(idx)
}

func readInterfaceState(iface *windows.MibIfRow2) bool {
	if procInterfaceState.Find() == nil {
		return windows.GetIfEntry2Ex(windows.MibIfTableNormalWithoutStatistics, iface) == nil
	}
	// GetIfEntry2Ex was introduced in Windows 10 version 1703.
	if procInterfaceInfo.Find() != nil {
		return false
	}
	result, _, _ := procInterfaceInfo.Call(uintptr(unsafe.Pointer(iface)))
	return result == 0
}

// Windows VPN drivers can expose virtual Ethernet or proprietary interfaces.
// Use the driver description, not the user-editable adapter name.
var vpnDriver = regexp.MustCompile(`(?i)^(WireGuard Tunnel|AmneziaWG Tunnel|Wintun Userspace Tunnel|OpenVPN Data Channel Offload|TAP-Windows Adapter V9)( #[0-9]+)?$`)

func isVPNInterface(iface windows.MibIfRow2) bool {
	const hardwareInterface = 1 // HardwareInterface in InterfaceAndOperStatusFlags
	if iface.OperStatus != windows.IfOperStatusUp || iface.InterfaceAndOperStatusFlags&hardwareInterface != 0 {
		return false
	}
	return vpnDriver.MatchString(windows.UTF16ToString(iface.Description[:]))
}

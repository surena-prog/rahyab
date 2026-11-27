//go:build darwin

package tunnel

import (
	"os"

	"golang.zx2c4.com/wireguard/tun"
)

// TUNFromFD adopts a utun descriptor (iOS/macOS NEPacketTunnelProvider).
func TUNFromFD(fd int, mtu int) (tun.Device, error) {
	if mtu == 0 {
		mtu = 1280
	}
	return tun.CreateTUNFromFile(os.NewFile(uintptr(fd), "utun"), mtu)
}

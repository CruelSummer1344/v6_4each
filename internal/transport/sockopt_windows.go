//go:build windows

package transport

import (
	"net"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Winsock2 IPPROTO_IPV6 IPV6_TCLASS socket option (ws2ipdef.h).
const (
	winIPV6TClass  = 39
	dscpCS4Gaming  = 0x80 // DSCP CS4 (32 << 2): low-latency interactive gaming / media
)

// tuneUDPSocket configures Windows UDP socket options for low-latency gaming transport:
// disables ICMPv6 port-unreachable WSAECONNRESET read errors and marks DSCP CS4 (best-effort).
func tuneUDPSocket(conn *net.UDPConn) {
	if conn == nil {
		return
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		h := windows.Handle(fd)
		var zero uint32
		var bytesReturned uint32
		_ = windows.WSAIoctl(
			h,
			windows.SIO_UDP_CONNRESET,
			(*byte)(unsafe.Pointer(&zero)),
			4,
			nil,
			0,
			&bytesReturned,
			nil,
			0,
		)
		_ = windows.SetsockoptInt(h, windows.IPPROTO_IPV6, winIPV6TClass, dscpCS4Gaming)
	})
}

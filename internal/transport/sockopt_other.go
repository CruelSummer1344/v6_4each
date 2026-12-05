//go:build !windows

package transport

import "net"

func tuneUDPSocket(*net.UDPConn) {}

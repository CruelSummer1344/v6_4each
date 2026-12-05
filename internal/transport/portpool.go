package transport

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
)

const (
	safePortMin = 32768
	safePortMax = 59999
)

func isReservedOrNoisyPort(p uint16) bool {
	switch {
	case p == 51820: // Known WireGuard default
		return true
	case p == 34987: // RoN DP8
		return true
	case p >= 6112 && p <= 6119: // War3
		return true
	case p >= 27015 && p <= 27030: // CS 1.6 / Valve
		return true
	case p >= 6881 && p <= 6999: // BitTorrent / PCDN noisy range
		return true
	}
	return false
}

// PickAndBindRandomHighPort binds an IPv6 UDP socket explicitly to stableV6 on a randomly
// selected non-fingerprint high port (32768..59999), avoiding well-known VPN/game/P2P ports.
func PickAndBindRandomHighPort(stableV6 netip.Addr) (*net.UDPConn, uint16, error) {
	ip := net.ParseIP(stableV6.String())
	if ip == nil {
		return nil, 0, fmt.Errorf("invalid IPv6 address: %v", stableV6)
	}
	span := uint32(safePortMax - safePortMin + 1)
	for attempt := 0; attempt < 24; attempt++ {
		var b [2]byte
		_, _ = rand.Read(b[:])
		candidate := uint16(safePortMin + uint32(binary.BigEndian.Uint16(b[:]))%span)
		if isReservedOrNoisyPort(candidate) {
			continue
		}
		conn, err := net.ListenUDP("udp6", &net.UDPAddr{IP: ip, Port: int(candidate)})
		if err == nil {
			return conn, candidate, nil
		}
	}
	// Fallback to OS ephemeral high port if random attempts collided.
	conn, err := net.ListenUDP("udp6", &net.UDPAddr{IP: ip, Port: 0})
	if err != nil {
		return nil, 0, err
	}
	port := uint16(conn.LocalAddr().(*net.UDPAddr).Port)
	return conn, port, nil
}

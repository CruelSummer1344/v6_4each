// Package icmpx implements application-layer IPv4+ICMPv4 echo probes with a magic payload
// for verifying virtual-IP unicast tunnel routing and engine packet dispatch end-to-end.
//
// Only packets matching the V6EICMP1 magic and valid ICMPv4 checksum are intercepted inside
// Engine.handleInboundTunnelPacket; ordinary ICMP packets (such as OS ping.exe or game traffic)
// flow untouched to/from the virtual NIC.
package icmpx

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

const (
	icmpMagic = "V6EICMP1"

	icmpEchoReply   = 0
	icmpEchoRequest = 8

	icmpPayloadLen = len(icmpMagic) + 8 + 4 // magic + unix-nano (BE64) + run id (BE32)
	icmpMinLen     = 20 + 8 + icmpPayloadLen
)

// ErrNotV6EICMP is returned by Parse when the packet is not one of our probes.
var ErrNotV6EICMP = errors.New("not a v6_4each ICMP echo probe")

// Probe identifies one in-flight probe.
type Probe struct {
	Ident uint16
	Seq   uint16
	RunID uint32
}

// BuildEchoRequest creates an IPv4 + ICMP echo request (type 8) carrying the magic payload.
func BuildEchoRequest(src, dst netip.Addr, probe Probe, sentUnixNano int64) []byte {
	if !src.Is4() || !dst.Is4() {
		return nil
	}
	totalLen := icmpMinLen
	pkt := make([]byte, totalLen)
	sb, db := src.As4(), dst.As4()

	pkt[0] = 0x45
	pkt[1] = 0x00
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(pkt[4:6], uint16(probe.RunID>>16)^probe.Seq)
	pkt[6] = 0x40 // DF
	pkt[7] = 0x00
	pkt[8] = 64 // TTL
	pkt[9] = 1  // ICMP
	copy(pkt[12:16], sb[:])
	copy(pkt[16:20], db[:])
	binary.BigEndian.PutUint16(pkt[10:12], checksum(pkt[:20]))

	icmp := pkt[20:]
	icmp[0] = icmpEchoRequest
	icmp[1] = 0
	binary.BigEndian.PutUint16(icmp[4:6], probe.Ident)
	binary.BigEndian.PutUint16(icmp[6:8], probe.Seq)
	copy(icmp[8:], icmpMagic)
	binary.BigEndian.PutUint64(icmp[16:], uint64(sentUnixNano))
	binary.BigEndian.PutUint32(icmp[24:], probe.RunID)
	binary.BigEndian.PutUint16(icmp[2:4], checksum(icmp))
	return pkt
}

// BuildEchoReply converts a verified request into an echo reply (type 0), swapping src/dst.
func BuildEchoReply(request []byte) []byte {
	if len(request) < icmpMinLen || request[0]>>4 != 4 {
		return nil
	}
	ihl := int(request[0]&0x0F) * 4
	if ihl < 20 || ihl+8+icmpPayloadLen > len(request) {
		return nil
	}
	out := make([]byte, len(request))
	copy(out, request)
	copy(out[12:16], request[16:20])
	copy(out[16:20], request[12:16])
	binary.BigEndian.PutUint16(out[4:6], binary.BigEndian.Uint16(request[4:6])^0xFFFF)
	out[ihl] = icmpEchoReply
	out[ihl+1] = 0
	binary.BigEndian.PutUint16(out[10:12], 0)
	binary.BigEndian.PutUint16(out[10:12], checksum(out[:ihl]))
	binary.BigEndian.PutUint16(out[ihl+2:ihl+4], 0)
	binary.BigEndian.PutUint16(out[ihl+2:ihl+4], checksum(out[ihl:]))
	return out
}

// IsEchoRequest performs a fast structural check on the inbound tunnel path before Parse.
func IsEchoRequest(pkt []byte) bool {
	if len(pkt) < icmpMinLen || pkt[0]>>4 != 4 || pkt[9] != 1 {
		return false
	}
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < 20 || ihl+8+icmpPayloadLen > len(pkt) || pkt[ihl] != icmpEchoRequest {
		return false
	}
	return string(pkt[ihl+8:ihl+8+len(icmpMagic)]) == icmpMagic
}

// Parse verifies checksum and parses a magic ICMP echo request or reply.
func Parse(pkt []byte) (probe Probe, sentUnixNano int64, isReply bool, err error) {
	if len(pkt) < icmpMinLen || pkt[0]>>4 != 4 {
		return Probe{}, 0, false, ErrNotV6EICMP
	}
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < 20 || pkt[9] != 1 || ihl+8+icmpPayloadLen > len(pkt) {
		return Probe{}, 0, false, ErrNotV6EICMP
	}
	icmp := pkt[ihl:]
	if icmp[0] != icmpEchoRequest && icmp[0] != icmpEchoReply {
		return Probe{}, 0, false, ErrNotV6EICMP
	}
	if string(icmp[8:8+len(icmpMagic)]) != icmpMagic {
		return Probe{}, 0, false, ErrNotV6EICMP
	}
	if checksum(icmp) != 0 {
		return Probe{}, 0, false, ErrNotV6EICMP
	}
	return Probe{
			Ident: binary.BigEndian.Uint16(icmp[4:6]),
			Seq:   binary.BigEndian.Uint16(icmp[6:8]),
			RunID: binary.BigEndian.Uint32(icmp[24:28]),
		},
		int64(binary.BigEndian.Uint64(icmp[16:24])),
		icmp[0] == icmpEchoReply,
		nil
}

func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 > 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

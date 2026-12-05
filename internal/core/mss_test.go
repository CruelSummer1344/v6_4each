package core

import (
	"encoding/binary"
	"testing"
)

func buildTestIPv4TCPSYN(src, dst [4]byte, syn bool, opts []byte) []byte {
	tcpLen := 20 + len(opts)
	totLen := 20 + tcpLen
	pkt := make([]byte, totLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totLen))
	pkt[8] = 64
	pkt[9] = 6 // TCP
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	ipSum := OnesComplementSum(0, pkt[:20])
	binary.BigEndian.PutUint16(pkt[10:12], ^ipSum)

	tcp := pkt[20:]
	binary.BigEndian.PutUint16(tcp[0:2], 51234)
	binary.BigEndian.PutUint16(tcp[2:4], 25565)
	tcp[12] = byte((tcpLen / 4) << 4)
	if syn {
		tcp[13] = 0x02 // SYN
	} else {
		tcp[13] = 0x10 // ACK
	}
	binary.BigEndian.PutUint16(tcp[14:16], 65535)
	copy(tcp[20:], opts)
	recomputeIPv4TCPChecksum(pkt, 20, tcp)
	return pkt
}

func verifyIPv4AndTCPChecksums(t *testing.T, pkt []byte) {
	t.Helper()
	if s := OnesComplementSum(0, pkt[:20]); s != 0xffff {
		t.Fatalf("bad IPv4 checksum fold: 0x%04x", s)
	}
	tcp := pkt[20:]
	var pseudo [12]byte
	copy(pseudo[0:4], pkt[12:16])
	copy(pseudo[4:8], pkt[16:20])
	pseudo[9] = 6
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(tcp)))
	s := OnesComplementSum(0, pseudo[:])
	s = OnesComplementSum(s, tcp)
	if s != 0xffff {
		t.Fatalf("bad TCP checksum fold: 0x%04x", s)
	}
}

func TestClampIPv4TCPMSS(t *testing.T) {
	src := [4]byte{10, 66, 0, 2}
	dst := [4]byte{10, 66, 0, 1}

	// 1. Standard even-aligned SYN MSS=1460 -> clamped to 1116 with valid checksums
	syn := buildTestIPv4TCPSYN(src, dst, true, []byte{2, 4, 0x05, 0xb4})
	if !ClampIPv4TCPMSS(syn, DefaultMaxTCPMSS) {
		t.Fatal("expected SYN MSS=1460 to be clamped")
	}
	if got := binary.BigEndian.Uint16(syn[42:44]); got != DefaultMaxTCPMSS {
		t.Fatalf("expected MSS=%d, got %d", DefaultMaxTCPMSS, got)
	}
	verifyIPv4AndTCPChecksums(t, syn)

	// 2. Odd-aligned MSS option preceded by NOP + followed by Timestamp padding (4-byte aligned TCP options)
	oddOpts := []byte{
		1, 2, 4, 0x05, 0xb4, // NOP + MSS=1460
		4, 2, 1, // SACK-permitted + NOP
	}
	synOdd := buildTestIPv4TCPSYN(src, dst, true, oddOpts)
	if !ClampIPv4TCPMSS(synOdd, DefaultMaxTCPMSS) {
		t.Fatal("expected odd-aligned SYN MSS to be clamped")
	}
	if got := binary.BigEndian.Uint16(synOdd[43:45]); got != DefaultMaxTCPMSS {
		t.Fatalf("expected odd-aligned MSS=%d, got %d", DefaultMaxTCPMSS, got)
	}
	verifyIPv4AndTCPChecksums(t, synOdd)

	// 3. Smaller MSS (536 <= 1116) must stay untouched
	smallSyn := buildTestIPv4TCPSYN(src, dst, true, []byte{2, 4, 0x02, 0x18})
	if ClampIPv4TCPMSS(smallSyn, DefaultMaxTCPMSS) {
		t.Fatal("did not expect MSS=536 to be modified")
	}
	verifyIPv4AndTCPChecksums(t, smallSyn)

	// 4. Non-SYN ACK packet must stay untouched
	ack := buildTestIPv4TCPSYN(src, dst, false, []byte{2, 4, 0x05, 0xb4})
	if ClampIPv4TCPMSS(ack, DefaultMaxTCPMSS) {
		t.Fatal("did not expect non-SYN packet to be modified")
	}

	// 5. Malformed zero-length option must return safely without hanging
	bad := buildTestIPv4TCPSYN(src, dst, true, []byte{2, 0, 0x05, 0xb4})
	if ClampIPv4TCPMSS(bad, DefaultMaxTCPMSS) {
		t.Fatal("did not expect malformed option packet to clamp")
	}
}

package icmpx

import (
	"bytes"
	"net/netip"
	"testing"
)

func TestEchoRequestReplyRoundTrip(t *testing.T) {
	src := netip.MustParseAddr("10.66.0.1")
	dst := netip.MustParseAddr("10.66.0.2")
	probe := Probe{Ident: 0x1234, Seq: 7, RunID: 0xDEADBEEF}

	req := BuildEchoRequest(src, dst, probe, 1700000000000000000)
	if req == nil {
		t.Fatal("BuildEchoRequest returned nil")
	}
	if !IsEchoRequest(req) {
		t.Fatal("IsEchoRequest must recognize our own request")
	}
	p, sentNs, isReply, err := Parse(req)
	if err != nil || isReply {
		t.Fatalf("Parse(request) = %+v %d reply=%v err=%v", p, sentNs, isReply, err)
	}
	if p != probe || sentNs != 1700000000000000000 {
		t.Fatalf("probe fields not preserved: %+v ns=%d", p, sentNs)
	}
	if !bytes.Equal(req[12:16], []byte{10, 66, 0, 1}) || !bytes.Equal(req[16:20], []byte{10, 66, 0, 2}) {
		t.Fatal("src/dst not set")
	}

	reply := BuildEchoReply(req)
	if reply == nil {
		t.Fatal("BuildEchoReply returned nil")
	}
	if IsEchoRequest(reply) {
		t.Fatal("reply must not be classified as a request")
	}
	rp, rNs, rIsReply, err := Parse(reply)
	if err != nil || !rIsReply {
		t.Fatalf("Parse(reply) = %+v ns=%d reply=%v err=%v", rp, rNs, rIsReply, err)
	}
	if rp != probe || rNs != 1700000000000000000 {
		t.Fatalf("reply mismatch: %+v ns=%d", rp, rNs)
	}
	if !bytes.Equal(reply[12:16], []byte{10, 66, 0, 2}) || !bytes.Equal(reply[16:20], []byte{10, 66, 0, 1}) {
		t.Fatal("reply must swap src/dst")
	}
}

func TestPlainICMPIsIgnored(t *testing.T) {
	plain := make([]byte, 20+8+4)
	plain[0] = 0x45
	plain[3] = 32
	plain[8] = 64
	plain[9] = 1
	plain[20] = 8
	if IsEchoRequest(plain) {
		t.Fatal("plain ping must not be treated as a probe")
	}
	if _, _, _, err := Parse(plain); err == nil {
		t.Fatal("Parse must reject plain ping")
	}

	req := BuildEchoRequest(netip.MustParseAddr("10.66.0.1"), netip.MustParseAddr("10.66.0.2"), Probe{Ident: 1, Seq: 1, RunID: 1}, 1)
	req[22] ^= 0xFF
	if _, _, _, err := Parse(req); err == nil {
		t.Fatal("Parse must reject bad checksum")
	}
}

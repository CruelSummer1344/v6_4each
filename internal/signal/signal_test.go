package signal

import (
	"net/netip"
	"testing"

	"v6_4each/internal/core"
)

func TestJoinCodeRoundtrip(t *testing.T) {
	s := NewCompactSignaler()
	in := core.PeerDescriptor{
		PeerID:      "peer-host",
		Name:        "Host",
		PubKeyB64:   "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		StableV6:    netip.MustParseAddr("240e:446:e03:b6fc:8012:532b:2447:65ab"),
		Port:        51820,
		VirtualIP:   netip.MustParseAddr("10.66.0.1"),
		InboundOpen: true,
		RoomID:      "war3-night",
		Role:        "host",
	}
	code, err := s.EncodeJoinCode(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := s.DecodeJoinCode(code)
	if err != nil {
		t.Fatal(err)
	}
	if out.VirtualIP != in.VirtualIP || out.StableV6 != in.StableV6 || out.Port != in.Port {
		t.Fatalf("mismatch: %+v vs %+v", out, in)
	}
}

func TestJoinCodeDualStackAndLANOnly(t *testing.T) {
	s := NewCompactSignaler()

	// 1. Dual-stack: global IPv6 + local LAN IPv4
	dual := core.PeerDescriptor{
		PeerID:    "peer-dual",
		Name:      "Anchor",
		PubKeyB64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		StableV6:  netip.MustParseAddr("240e:446:e03:b6fc:8012:532b:2447:65ab"),
		Port:      51820,
		LANAddrs:  []string{"192.168.1.10:51820"},
		VirtualIP: netip.MustParseAddr("10.66.0.1"),
		Role:      "host",
	}
	code, err := s.EncodeJoinCode(dual)
	if err != nil {
		t.Fatalf("encode dual-stack: %v", err)
	}
	gotDual, err := s.DecodeJoinCode(code)
	if err != nil {
		t.Fatalf("decode dual-stack: %v", err)
	}
	if len(gotDual.LANAddrs) != 1 || gotDual.LANAddrs[0] != "192.168.1.10:51820" {
		t.Fatalf("expected LANAddrs preserved, got %+v", gotDual.LANAddrs)
	}

	// 2. LAN-only single-egress client: no IPv6, valid LAN IPv4 + VirtualIP
	lanOnly := core.PeerDescriptor{
		PeerID:    "peer-lan",
		Name:      "LANClient",
		PubKeyB64: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
		Port:      51821,
		LANAddrs:  []string{"192.168.1.20:51821"},
		VirtualIP: netip.MustParseAddr("10.66.0.2"),
		Role:      "peer",
	}
	lanCode, err := s.EncodeJoinCode(lanOnly)
	if err != nil {
		t.Fatalf("encode lan-only: %v", err)
	}
	gotLAN, err := s.DecodeJoinCode(lanCode)
	if err != nil {
		t.Fatalf("decode lan-only: %v", err)
	}
	if gotLAN.StableV6.IsValid() {
		t.Fatalf("expected empty StableV6 for lan-only code, got %v", gotLAN.StableV6)
	}
	if len(gotLAN.LANAddrs) != 1 || gotLAN.LANAddrs[0] != "192.168.1.20:51821" || gotLAN.VirtualIP != lanOnly.VirtualIP {
		t.Fatalf("lan-only roundtrip mismatch: %+v", gotLAN)
	}

	// 3. Invalid: neither IPv6 nor LANAddrs
	bad := core.PeerDescriptor{
		PeerID:    "peer-bad",
		Name:      "NoAddr",
		PubKeyB64: "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",
		VirtualIP: netip.MustParseAddr("10.66.0.3"),
	}
	if _, err := s.EncodeJoinCode(bad); err == nil {
		t.Fatal("expected error encoding descriptor without IPv6 or LANAddrs")
	}
}

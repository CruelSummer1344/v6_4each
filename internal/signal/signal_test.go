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

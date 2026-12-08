package core

import (
	"net/netip"
	"testing"
)

func TestSameCellularPoolDetection(t *testing.T) {
	// Real 2026-12-08 field addresses: two China Unicom 4G/5G devices in the same /32 pool vs China Telecom 4G/5G.
	unicomWinB := netip.MustParseAddr("2408:8418:1060:368:5829:a39e:8a72:ea93")
	unicomMac := netip.MustParseAddr("2408:8418:d10:bec:827:beb:cb15:c65f")
	telecomWinA := netip.MustParseAddr("240e:446:d08:1297:6caf:5c8c:d93a:a9ff")
	unicomBroadband := netip.MustParseAddr("2408:8218:1060:368::1")

	same, carrier, pool := CheckSameCellularPool(unicomWinB, unicomMac)
	if !same || carrier != "中国联通 4G/5G" || pool != "2408:8418::/32" {
		t.Fatalf("expected same China Unicom cellular pool, got same=%v carrier=%q pool=%q", same, carrier, pool)
	}
	if same2, _, _ := CheckSameCellularPool(unicomWinB, telecomWinA); same2 {
		t.Fatal("cross-carrier Unicom vs Telecom must NOT trigger same-cellular-pool")
	}
	if same3, _, _ := CheckSameCellularPool(unicomWinB, unicomBroadband); same3 {
		t.Fatal("cellular 2408:84xx vs fixed broadband 2408:82xx must NOT trigger same-cellular-pool")
	}
}

func TestSameIPv6OnLinkAndLANMatching(t *testing.T) {
	a := netip.MustParseAddr("240e:3b1:1234:5678::11")
	b := netip.MustParseAddr("240e:3b1:1234:5678::22")
	c := netip.MustParseAddr("240e:3b1:1234:9999::22")
	if !CheckSameIPv6OnLink(a, b) {
		t.Fatal("expected same /64 on-link true")
	}
	if CheckSameIPv6OnLink(a, c) {
		t.Fatal("expected different /64 on-link false")
	}

	localPrefs := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}
	matched := MatchPeerLANEndpoints(localPrefs, []string{
		"10.66.0.1:52866",    // virtual LAN must be rejected
		"198.18.0.1:52866",   // Clash fake-ip must be rejected
		"192.168.50.9:52866", // different subnet
		"192.168.1.88:52866", // matching LAN!
	})
	if len(matched) != 1 || matched[0].String() != "192.168.1.88:52866" {
		t.Fatalf("unexpected matched LAN endpoints: %+v", matched)
	}
}

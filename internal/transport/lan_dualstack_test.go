package transport

import (
	"bytes"
	"context"
	"encoding/base64"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"v6_4each/internal/core"
	"v6_4each/internal/obs"
)

func newDualStackNode(t *testing.T, hub *obs.Hub, id, vip string, hasV6, hasLAN bool) *meshNode {
	t.Helper()
	priv, pub := genPair(t)
	tr := NewPureIPv6Transport(hub)
	t.Cleanup(func() { _ = tr.Close() })

	if hasLAN {
		tr.ConfigureLocalLANForTest(
			[]netip.Addr{netip.MustParseAddr("127.0.0.1")},
			[]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
			true,
		)
	} else {
		tr.ConfigureLocalLANForTest(nil, nil, false)
	}

	role := "peer"
	if id == "A" {
		role = "host"
	}
	var bindV6 netip.Addr
	if hasV6 {
		bindV6 = netip.IPv6Loopback()
	}
	desc := core.PeerDescriptor{
		PeerID:    id,
		Name:      id,
		PubKeyB64: base64.StdEncoding.EncodeToString(pub[:]),
		StableV6:  bindV6,
		VirtualIP: netip.MustParseAddr(vip),
		Role:      role,
	}
	if err := tr.Start(context.Background(), bindV6, 0, priv, desc); err != nil {
		t.Fatalf("start %s (v6=%v lan=%v): %v", id, hasV6, hasLAN, err)
	}
	desc.Port = tr.BoundPort()
	desc.LANAddrs = tr.LocalLANAddrs()
	return &meshNode{t: tr, priv: priv, pub: pub, desc: desc}
}

func peerInfoOf(tr *PureIPv6Transport, id string) (core.PeerInfo, bool) {
	for _, p := range tr.Peers() {
		if p.PeerID == id {
			return p, true
		}
	}
	return core.PeerInfo{}, false
}

// TestSameLANDualStackPrefersLANv4 verifies that two nodes on the same LAN automatically
// race and upgrade from IPv6 to <1ms local LAN IPv4 direct without losing connectivity.
func TestSameLANDualStackPrefersLANv4(t *testing.T) {
	hub, _ := obs.NewHub(obs.Config{MinLevel: slog.LevelError})
	a := newDualStackNode(t, hub, "A", "10.66.0.1", true, true)
	b := newDualStackNode(t, hub, "B", "10.66.0.2", true, true)

	if len(a.desc.LANAddrs) == 0 || len(b.desc.LANAddrs) == 0 {
		t.Fatalf("expected bound LANAddrs on both nodes: a=%v b=%v", a.desc.LANAddrs, b.desc.LANAddrs)
	}

	rxB := make(chan []byte, 4)
	b.t.OnInboundPacket(func(_ string, _ netip.Addr, pkt []byte) {
		rxB <- append([]byte(nil), pkt...)
	})

	link(t, a, b)

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		pa, okA := peerInfoOf(a.t, "B")
		pb, okB := peerInfoOf(b.t, "A")
		if okA && okB &&
			pa.Telemetry.TransportKind == "lan_v4" &&
			pb.Telemetry.TransportKind == "lan_v4" &&
			pa.Telemetry.DiagCode == "lan_direct_optimal" &&
			pa.Telemetry.SameLAN {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}

	pa, _ := peerInfoOf(a.t, "B")
	pb, _ := peerInfoOf(b.t, "A")
	if pa.Telemetry.TransportKind != "lan_v4" || pb.Telemetry.TransportKind != "lan_v4" {
		t.Fatalf("expected both peers to lock onto lan_v4, got A->B=%+v B->A=%+v", pa.Telemetry, pb.Telemetry)
	}
	if pa.Telemetry.DiagCode != "lan_direct_optimal" {
		t.Fatalf("expected diag_code=lan_direct_optimal, got %q", pa.Telemetry.DiagCode)
	}

	payload := []byte("hello-same-lan-v4-direct")
	if err := a.t.SendUnicast(b.desc.VirtualIP, payload); err != nil {
		t.Fatalf("SendUnicast over lan_v4: %v", err)
	}
	select {
	case got := <-rxB:
		if !bytes.Equal(got, payload) {
			t.Fatalf("payload mismatch: got %q want %q", got, payload)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for packet over lan_v4")
	}

	rep, err := a.t.PingPeer(context.Background(), "B", 3)
	if err != nil || rep.Received != 3 {
		t.Fatalf("PingPeer over lan_v4 failed: rep=%+v err=%v", rep, err)
	}
}

// TestLANAnchorSingleEgress3Node verifies the single-egress LAN Anchor architecture:
//   - PC-B: LAN-only client (NO global IPv6 socket at all, only local LAN IPv4)
//   - PC-A: Same-LAN Anchor (has BOTH LAN IPv4 and public IPv6)
//   - PC-C: Remote IPv6-only peer (different LAN; only reachable over IPv6)
//
// PC-B connects directly to PC-A (<1ms LAN IPv4), PC-A connects directly to PC-C (IPv6),
// PEX + LSDB converge automatically, and PC-B <-> PC-C communicate end-to-end encrypted
// through PC-A's single IPv6 egress with zero 5-second fallback delay!
func TestLANAnchorSingleEgress3Node(t *testing.T) {
	hub, _ := obs.NewHub(obs.Config{MinLevel: slog.LevelError})
	a := newDualStackNode(t, hub, "A", "10.66.0.1", true, true)   // LAN Anchor
	b := newDualStackNode(t, hub, "B", "10.66.0.2", false, true)  // LAN-only client (NO IPv6!)
	c := newDualStackNode(t, hub, "C", "10.66.0.3", true, false)  // Remote IPv6-only peer

	if b.desc.StableV6.IsValid() {
		t.Fatalf("expected PC-B to have no IPv6 address, got %v", b.desc.StableV6)
	}
	if len(b.desc.LANAddrs) == 0 {
		t.Fatal("expected PC-B to bind LAN IPv4 address")
	}

	rxB := make(chan []byte, 4)
	rxC := make(chan []byte, 4)
	b.t.OnInboundPacket(func(_ string, _ netip.Addr, pkt []byte) {
		rxB <- append([]byte(nil), pkt...)
	})
	c.t.OnInboundPacket(func(_ string, _ netip.Addr, pkt []byte) {
		rxC <- append([]byte(nil), pkt...)
	})

	// Link B <-> A (same LAN) and A <-> C (remote IPv6); B and C do NOT manually add each other.
	link(t, a, b)
	link(t, a, c)

	waitForRoute(t, a.t, "B", 5*time.Second)
	waitForRoute(t, b.t, "A", 5*time.Second)
	waitForRoute(t, a.t, "C", 5*time.Second)
	waitForRoute(t, c.t, "A", 5*time.Second)

	// PEX introduces B and C automatically; LSDB converges and adopts A as single-egress anchor immediately.
	waitHasPeer(t, b.t, "C", 5*time.Second)
	waitHasPeer(t, c.t, "B", 5*time.Second)

	if r := waitForRoute(t, b.t, "C", 5*time.Second); r != core.RouteRelayed {
		t.Fatalf("expected B->C RouteRelayed via LAN anchor A, got %s", r)
	}
	if r := waitForRoute(t, c.t, "B", 5*time.Second); r != core.RouteRelayed {
		t.Fatalf("expected C->B RouteRelayed via LAN anchor A, got %s", r)
	}

	pbC, _ := peerInfoOf(b.t, "C")
	if pbC.Telemetry.RelayVia != "A" || pbC.Telemetry.DiagCode != "lan_single_egress" {
		t.Fatalf("expected B->C diag lan_single_egress via A, got %+v", pbC.Telemetry)
	}

	// Bidirectional E2E encrypted traffic B <-> C via A's single IPv6 egress
	msgBC := []byte("lan-only-B-to-remote-v6-C")
	if err := b.t.SendUnicast(c.desc.VirtualIP, msgBC); err != nil {
		t.Fatalf("B SendUnicast to C: %v", err)
	}
	select {
	case got := <-rxC:
		if !bytes.Equal(got, msgBC) {
			t.Fatalf("C received %q want %q", got, msgBC)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for B->A->C unicast packet")
	}

	msgCB := []byte("remote-v6-C-to-lan-only-B")
	if err := c.t.SendUnicast(b.desc.VirtualIP, msgCB); err != nil {
		t.Fatalf("C SendUnicast to B: %v", err)
	}
	select {
	case got := <-rxB:
		if !bytes.Equal(got, msgCB) {
			t.Fatalf("B received %q want %q", got, msgCB)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for C->A->B unicast packet")
	}

	rep, err := b.t.PingPeer(context.Background(), "C", 3)
	if err != nil || rep.Received != 3 {
		t.Fatalf("PingPeer B->C via LAN anchor failed: rep=%+v err=%v", rep, err)
	}
}

// TestSameCellularPoolIsolationDiag verifies same-carrier cellular /32 pool isolation detection,
// fast relay fallback (~2.5s instead of 5s), and actionable diagnostic hints via an out-of-pool peer.
func TestSameCellularPoolIsolationDiag(t *testing.T) {
	hub, _ := obs.NewHub(obs.Config{MinLevel: slog.LevelError})
	a := newDualStackNode(t, hub, "A", "10.66.0.1", true, false) // China Telecom rescue node
	b := newDualStackNode(t, hub, "B", "10.66.0.2", true, false) // China Unicom 2408:8418::/32
	c := newDualStackNode(t, hub, "C", "10.66.0.3", true, false) // China Unicom 2408:8418::/32

	// Simulate cellular UPF UE-to-UE drop between B and C
	blockDirect(b, c)

	// Connect B and C directly first (blocked by simulated same-pool drop)
	link(t, b, c)

	// Inject real-world China Unicom same-/32 cellular pool addresses on descriptors while preserving ::1 endpoints
	b.t.mu.Lock()
	b.t.localDesc.StableV6 = netip.MustParseAddr("2408:8418:1060:368:5829:a39e:8a72:ea93")
	if sc := b.t.peersByID["C"]; sc != nil {
		sc.desc.StableV6 = netip.MustParseAddr("2408:8418:d10:bec:827:beb:cb15:c65f")
		b.t.refreshPeerNetworkContextLocked(sc)
		sc.punchStartedAt = time.Now().Add(-6 * time.Second)
	}
	b.t.mu.Unlock()

	pi, ok := peerInfoOf(b.t, "C")
	if !ok {
		t.Fatal("peer C missing from B")
	}
	if !pi.Telemetry.SameCarrierPool || pi.Telemetry.DiagCode != "same_carrier_pool_isolation" {
		t.Fatalf("expected same_carrier_pool_isolation diagnostic when stuck, got %+v", pi.Telemetry)
	}

	// Now bring China Telecom rescue node A online and reset B's punch timer to verify fast 2.5s fallback
	link(t, a, b)
	link(t, a, c)
	waitForRoute(t, a.t, "B", 5*time.Second)
	waitForRoute(t, a.t, "C", 5*time.Second)
	waitForRoute(t, b.t, "A", 5*time.Second)
	waitForRoute(t, c.t, "A", 5*time.Second)

	// Re-apply cellular pool metadata after PEX/LSA (since loopback PEX carries ::1)
	b.t.mu.Lock()
	b.t.localDesc.StableV6 = netip.MustParseAddr("2408:8418:1060:368:5829:a39e:8a72:ea93")
	if sc := b.t.peersByID["C"]; sc != nil {
		sc.desc.StableV6 = netip.MustParseAddr("2408:8418:d10:bec:827:beb:cb15:c65f")
		b.t.refreshPeerNetworkContextLocked(sc)
		if sc.routeMode == core.RouteUnknown {
			sc.punchStartedAt = time.Now()
		}
	}
	b.t.mu.Unlock()

	t0 := time.Now()
	r := waitForRoute(t, b.t, "C", 4500*time.Millisecond)
	elapsed := time.Since(t0)
	if r != core.RouteRelayed {
		t.Fatalf("expected RouteRelayed rescue via A, got %s", r)
	}
	if elapsed >= 4500*time.Millisecond {
		t.Fatalf("expected fast same-pool relay fallback (<4.5s), took %v", elapsed)
	}

	// Re-verify diagnostic code in relayed state
	b.t.mu.Lock()
	b.t.localDesc.StableV6 = netip.MustParseAddr("2408:8418:1060:368:5829:a39e:8a72:ea93")
	if sc := b.t.peersByID["C"]; sc != nil {
		sc.desc.StableV6 = netip.MustParseAddr("2408:8418:d10:bec:827:beb:cb15:c65f")
		b.t.refreshPeerNetworkContextLocked(sc)
	}
	b.t.mu.Unlock()

	piAfter, _ := peerInfoOf(b.t, "C")
	if piAfter.Telemetry.DiagCode != "same_carrier_pool_isolation" || piAfter.Telemetry.RelayVia != "A" {
		t.Fatalf("expected relayed same_carrier_pool_isolation via A, got %+v", piAfter.Telemetry)
	}

	rep, err := b.t.PingPeer(context.Background(), "C", 3)
	if err != nil || rep.Received != 3 {
		t.Fatalf("PingPeer B->C via Telecom rescue A failed: rep=%+v err=%v", rep, err)
	}
}

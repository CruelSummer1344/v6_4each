package transport

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"v6_4each/internal/core"
	"v6_4each/internal/obs"
)

type meshNode struct {
	t    *PureIPv6Transport
	priv [32]byte
	pub  [32]byte
	desc core.PeerDescriptor
}

func newMeshNode(t *testing.T, hub *obs.Hub, id, vip string) *meshNode {
	t.Helper()
	priv, pub := genPair(t)
	tr := NewPureIPv6Transport(hub)
	t.Cleanup(func() { _ = tr.Close() })
	role := "peer"
	if id == "A" {
		role = "host"
	}
	desc := core.PeerDescriptor{
		PeerID:    id,
		Name:      id,
		PubKeyB64: base64.StdEncoding.EncodeToString(pub[:]),
		StableV6:  netip.IPv6Loopback(),
		VirtualIP: netip.MustParseAddr(vip),
		Role:      role,
	}
	if err := tr.Start(context.Background(), netip.IPv6Loopback(), 0, priv, desc); err != nil {
		t.Fatalf("start %s: %v", id, err)
	}
	desc.Port = tr.BoundPort()
	return &meshNode{t: tr, priv: priv, pub: pub, desc: desc}
}

func link(t *testing.T, a, b *meshNode) {
	t.Helper()
	if err := a.t.UpsertPeer(b.desc); err != nil {
		t.Fatalf("a upsert b: %v", err)
	}
	if err := b.t.UpsertPeer(a.desc); err != nil {
		t.Fatalf("b upsert a: %v", err)
	}
}

func routeOf(tr *PureIPv6Transport, id string) core.PeerRouteMode {
	for _, p := range tr.Peers() {
		if p.PeerID == id {
			return p.Telemetry.RouteMode
		}
	}
	return ""
}

func waitForRoute(t *testing.T, tr *PureIPv6Transport, id string, timeout time.Duration) core.PeerRouteMode {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		switch r := routeOf(tr, id); r {
		case core.RouteDirect, core.RoutePunched, core.RouteRelayed:
			return r
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("peer %s never established route (last=%s)", id, routeOf(tr, id))
	return ""
}

func hasPeer(tr *PureIPv6Transport, id string) bool {
	for _, p := range tr.Peers() {
		if p.PeerID == id {
			return true
		}
	}
	return false
}

func waitHasPeer(t *testing.T, tr *PureIPv6Transport, id string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if hasPeer(tr, id) {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("peer %s never appeared in table", id)
}

func TestMeshPEXIntroducesThirdMember(t *testing.T) {
	hub, _ := obs.NewHub(obs.Config{MinLevel: 0})
	a := newMeshNode(t, hub, "A", "10.66.0.1")
	b := newMeshNode(t, hub, "B", "10.66.0.2")
	c := newMeshNode(t, hub, "C", "10.66.0.3")

	link(t, a, b)
	waitForRoute(t, a.t, "B", 5*time.Second)
	waitForRoute(t, b.t, "A", 5*time.Second)

	link(t, a, c)
	waitForRoute(t, a.t, "C", 5*time.Second)
	waitForRoute(t, c.t, "A", 5*time.Second)

	waitHasPeer(t, b.t, "C", 5*time.Second)
	waitHasPeer(t, c.t, "B", 5*time.Second)
	waitForRoute(t, b.t, "C", 8*time.Second)
	waitForRoute(t, c.t, "B", 8*time.Second)

	rep, err := b.t.PingPeer(context.Background(), "C", 3)
	if err != nil || rep.Received != 3 {
		t.Fatalf("B->C ping after PEX: rep=%+v err=%v", rep, err)
	}
}

func TestMeshPEXSkipsDuplicateVIP(t *testing.T) {
	hub, _ := obs.NewHub(obs.Config{MinLevel: 0})
	a := newMeshNode(t, hub, "A", "10.66.0.1")
	b := newMeshNode(t, hub, "B", "10.66.0.2")
	c := newMeshNode(t, hub, "C", "10.66.0.2")

	if err := a.t.UpsertPeer(b.desc); err != nil {
		t.Fatalf("A should accept B first: %v", err)
	}
	if err := a.t.UpsertPeer(c.desc); err == nil || !strings.Contains(err.Error(), "冲突") {
		t.Fatalf("expected duplicate-VIP rejection, got: %v", err)
	}
	if hasPeer(a.t, "C") {
		t.Fatal("C must not be in A's table after strict UpsertPeer rejection")
	}

	d := newMeshNode(t, hub, "D", "10.66.0.1")
	if err := a.t.UpsertPeer(d.desc); err == nil || !strings.Contains(err.Error(), "冲突") {
		t.Fatalf("expected local-VIP rejection, got: %v", err)
	}

	link(t, a, b)
	waitForRoute(t, a.t, "B", 5*time.Second)
	raw, _ := json.Marshal([]core.PeerDescriptor{c.desc})
	a.t.handlePeerExchange(raw)
	time.Sleep(80 * time.Millisecond)
	if hasPeer(a.t, "C") {
		t.Fatal("PEX must skip a candidate whose VIP collides with an existing peer")
	}
	if owner := a.t.byVIPOwner("10.66.0.2"); owner != "B" {
		t.Fatalf("byVIP[10.66.0.2] must still be B, got %q", owner)
	}
}

func TestMeshHostQuarantineResolvesDuplicateVIPWithoutRepaste(t *testing.T) {
	hub, _ := obs.NewHub(obs.Config{MinLevel: 0})
	a := newMeshNode(t, hub, "A", "10.66.0.1")
	b := newMeshNode(t, hub, "B", "10.66.0.2")
	c := newMeshNode(t, hub, "C", "10.66.0.2")

	link(t, a, b)
	waitForRoute(t, a.t, "B", 5*time.Second)
	waitForRoute(t, b.t, "A", 5*time.Second)

	// Host A admits C in quarantine with suggested VIP 10.66.0.3 while C punches A.
	if err := a.t.UpsertPeerPendingVIP(c.desc, "10.66.0.3", "与 B 冲突"); err != nil {
		t.Fatalf("UpsertPeerPendingVIP: %v", err)
	}
	if err := c.t.UpsertPeer(a.desc); err != nil {
		t.Fatalf("C upsert A: %v", err)
	}
	if owner := a.t.byVIPOwner("10.66.0.2"); owner != "B" {
		t.Fatalf("byVIP[10.66.0.2] must stay B while C is quarantined, got %q", owner)
	}
	if hasPeer(b.t, "C") {
		t.Fatal("quarantined C must not be announced to B via PEX before conflict resolution")
	}

	// C must receive host's VIP suggestion automatically upon handshake.
	var sugg *core.VIPSuggestion
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if sugg = c.t.PendingVIPSuggestion(); sugg != nil {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if sugg == nil || sugg.SuggestedVIP != "10.66.0.3" {
		t.Fatalf("expected C to receive auto VIP suggestion 10.66.0.3, got %+v", sugg)
	}

	// Simulate C applying 10.66.0.3 and self-announcing via PEX (fixed sendPEXLocked allows len==1!).
	c.t.ClearVIPSuggestion()
	c.t.mu.Lock()
	c.t.localDesc.VirtualIP = netip.MustParseAddr("10.66.0.3")
	c.t.mu.Unlock()
	if err := c.t.AnnounceSelf(); err != nil {
		t.Fatalf("C AnnounceSelf: %v", err)
	}

	// Host A must promote C to 10.66.0.3 and PEX must introduce B<->C automatically.
	waitHasPeer(t, b.t, "C", 5*time.Second)
	waitHasPeer(t, c.t, "B", 5*time.Second)
	waitForRoute(t, b.t, "C", 8*time.Second)
	waitForRoute(t, c.t, "B", 8*time.Second)

	if owner := a.t.byVIPOwner("10.66.0.3"); owner != "C" {
		t.Fatalf("expected A byVIP[10.66.0.3] == C after self-PEX promotion, got %q", owner)
	}
	if owner := a.t.byVIPOwner("10.66.0.2"); owner != "B" {
		t.Fatalf("expected A byVIP[10.66.0.2] == B, got %q", owner)
	}
}

func TestMeshVIPRekeyOnUpdate(t *testing.T) {
	hub, _ := obs.NewHub(obs.Config{MinLevel: 0})
	a := newMeshNode(t, hub, "A", "10.66.0.1")
	b := newMeshNode(t, hub, "B", "10.66.0.2")
	link(t, a, b)
	waitForRoute(t, a.t, "B", 5*time.Second)
	waitForRoute(t, b.t, "A", 5*time.Second)

	got := make(chan []byte, 2)
	b.t.OnInboundPacket(func(_ string, _ netip.Addr, pkt []byte) { got <- pkt })
	if err := a.t.SendUnicast(netip.MustParseAddr("10.66.0.2"), []byte("old-vip")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-got:
	case <-time.After(2 * time.Second):
		t.Fatal("B did not receive packet on its original VIP")
	}

	newDesc := b.desc
	newDesc.VirtualIP = netip.MustParseAddr("10.66.0.9")
	if err := a.t.UpsertPeer(newDesc); err != nil {
		t.Fatalf("UpsertPeer with new VIP: %v", err)
	}
	if owner := a.t.byVIPOwner("10.66.0.9"); owner != "B" {
		t.Fatalf("byVIP[10.66.0.9] must be B, got %q", owner)
	}
	if owner := a.t.byVIPOwner("10.66.0.2"); owner != "" {
		t.Fatalf("stale byVIP[10.66.0.2] must be removed, got %q", owner)
	}
	if err := a.t.SendUnicast(netip.MustParseAddr("10.66.0.2"), []byte("x")); err == nil {
		t.Fatal("sending to old VIP must fail after re-key")
	}
	if err := a.t.SendUnicast(netip.MustParseAddr("10.66.0.9"), []byte("new-vip")); err != nil {
		t.Fatalf("SendUnicast to new VIP: %v", err)
	}
	select {
	case pkt := <-got:
		if string(pkt) != "new-vip" {
			t.Fatalf("unexpected payload %q", pkt)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("B did not receive packet on new VIP")
	}
}

func TestMeshMatrixRoundTripAndNotInTable(t *testing.T) {
	hub, _ := obs.NewHub(obs.Config{MinLevel: 0})
	a := newMeshNode(t, hub, "A", "10.66.0.1")
	b := newMeshNode(t, hub, "B", "10.66.0.2")
	c := newMeshNode(t, hub, "C", "10.66.0.3")
	link(t, a, b)
	link(t, a, c)
	waitForRoute(t, a.t, "B", 5*time.Second)
	waitForRoute(t, a.t, "C", 5*time.Second)
	waitHasPeer(t, b.t, "C", 5*time.Second)
	waitForRoute(t, b.t, "C", 8*time.Second)
	waitForRoute(t, c.t, "B", 8*time.Second)

	own, err := a.t.RunMatrixTest(context.Background(), 3)
	if err != nil {
		t.Fatalf("RunMatrixTest: %v", err)
	}
	if len(own) != 2 {
		t.Fatalf("A's own row should have 2 cells, got %d", len(own))
	}

	deadline := time.Now().Add(15 * time.Second)
	var rows map[string]core.MatrixReport
	for time.Now().Before(deadline) {
		rows = map[string]core.MatrixReport{}
		for _, r := range a.t.MatrixSnapshot() {
			rows[r.FromPeerID] = r
		}
		if rb, okB := rows["B"]; okB && len(rb.Rows) == 2 {
			if rc, okC := rows["C"]; okC && len(rc.Rows) == 2 {
				break
			}
		}
		time.Sleep(80 * time.Millisecond)
	}
	rb := rows["B"]
	rc := rows["C"]
	if cell := findCell(rb, "C"); cell == nil || !cell.OK {
		t.Fatalf("B->C cell must be OK, got %+v", cell)
	}
	if cell := findCell(rc, "B"); cell == nil || !cell.OK {
		t.Fatalf("C->B cell must be OK, got %+v", cell)
	}

	// Verify ghost target reports not_in_table.
	b.t.mu.RLock()
	sess := b.t.peersByID["A"]
	b.t.mu.RUnlock()
	rawReq, _ := json.Marshal(matrixRequest{ReqID: 4242, Count: 1, Targets: []string{"A", "ghost"}})
	b.t.handleMatrixRequest(sess, rawReq)

	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, r := range a.t.MatrixSnapshot() {
			if r.FromPeerID == "B" {
				if g := findCell(r, "ghost"); g != nil && g.Reason == "not_in_table" && !g.OK {
					return
				}
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("B's ghost not_in_table report never reached A")
}

func findCell(r core.MatrixReport, to string) *core.MatrixCell {
	for i := range r.Rows {
		if r.Rows[i].ToPeerID == to {
			return &r.Rows[i]
		}
	}
	return nil
}

func (t *PureIPv6Transport) byVIPOwner(vip string) string {
	addr, err := netip.ParseAddr(vip)
	if err != nil {
		return fmt.Sprintf("bad addr %q", vip)
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if s, ok := t.byVIP[addr]; ok && s != nil {
		return s.desc.PeerID
	}
	return ""
}

func TestQuarantineRestartReEvaluatesVIPAndSelfPEX(t *testing.T) {
	hub, _ := obs.NewHub(obs.Config{MinLevel: 0})
	a := newMeshNode(t, hub, "A", "10.66.0.1")
	b := newMeshNode(t, hub, "B", "10.66.0.1")
	a.desc.GameID = "war3_124e"
	b.desc.GameID = "generic_lan"

	// Simulate pre-fix mutual quarantine on both ends claiming 10.66.0.1.
	if err := a.t.UpsertPeerPendingVIP(b.desc, "10.66.0.2", "冲突"); err != nil {
		t.Fatalf("a UpsertPeerPendingVIP: %v", err)
	}
	if err := b.t.UpsertPeerPendingVIP(a.desc, "10.66.0.2", "冲突"); err != nil {
		t.Fatalf("b UpsertPeerPendingVIP: %v", err)
	}

	// Now B switches to 10.66.0.2 and restarts transport (mirrors ApplyVIPSuggestion).
	_ = b.t.Close()
	b.desc.VirtualIP = netip.MustParseAddr("10.66.0.2")
	b.desc.Role = "peer"
	if err := b.t.Start(context.Background(), netip.IPv6Loopback(), 0, b.priv, b.desc); err != nil {
		t.Fatalf("B restart: %v", err)
	}
	b.desc.Port = b.t.BoundPort()

	// Right after Restart on 10.66.0.2, B must have cleared A's quarantine locally.
	if owner := b.t.byVIPOwner("10.66.0.1"); owner != "A" {
		t.Fatalf("B Restart must clear A's vipConflict against 10.66.0.2, got owner %q", owner)
	}

	waitForRoute(t, b.t, "A", 5*time.Second)
	waitForRoute(t, a.t, "B", 5*time.Second)
	if err := b.t.AnnounceSelf(); err != nil {
		t.Fatalf("B AnnounceSelf: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if a.t.byVIPOwner("10.66.0.2") == "B" {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if owner := a.t.byVIPOwner("10.66.0.2"); owner != "B" {
		t.Fatalf("A must un-quarantine B to 10.66.0.2 via forceSelf PEX, got owner %q", owner)
	}

	// Verify live GameID propagation via UpdateLocalGame + AnnounceSelf.
	b.t.UpdateLocalGame("war3_124e")
	_ = b.t.AnnounceSelf()
	deadline = time.Now().Add(3 * time.Second)
	var bGame string
	for time.Now().Before(deadline) {
		for _, p := range a.t.Peers() {
			if p.PeerID == "B" {
				bGame = p.GameID
			}
		}
		if bGame == "war3_124e" {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if bGame != "war3_124e" {
		t.Fatalf("expected A to learn B's switched GameID 'war3_124e' via PEX, got %q", bGame)
	}
}

func TestPunchAckRejectsStartupRTTOutlier(t *testing.T) {
	hub, _ := obs.NewHub(obs.Config{MinLevel: 0})
	a := newMeshNode(t, hub, "A", "10.66.0.1")
	b := newMeshNode(t, hub, "B", "10.66.0.2")
	if err := a.t.UpsertPeer(b.desc); err != nil {
		t.Fatal(err)
	}

	scBA, err := NewSessionCrypto(b.priv, a.pub)
	if err != nil {
		t.Fatal(err)
	}
	b.t.mu.RLock()
	bTag := b.t.localTag
	b.t.mu.RUnlock()

	sendFakeAck := func(age time.Duration) {
		var core12 [12]byte
		binary.BigEndian.PutUint64(core12[0:8], uint64(time.Now().Add(-age).UnixNano()))
		body := PackControlWithPadding(core12[:])
		var frameBuf [512]byte
		frame := SealInto(frameBuf[:0], scBA, msgPunchAck, bTag, a.pub, 0, false, body)
		a.t.handleRawFrame(frame, netip.AddrPortFrom(netip.IPv6Loopback(), b.desc.Port), "", 0)
	}

	// Simulated ~3100ms startup queue outlier must NOT set rttMs=3100.
	sendFakeAck(3100 * time.Millisecond)
	for _, p := range a.t.Peers() {
		if p.PeerID == "B" && p.Telemetry.RTTMs != 0 {
			t.Fatalf("expected >1500ms punchAck outlier ignored for RTT seed, got %.1f ms", p.Telemetry.RTTMs)
		}
	}

	// Normal 24ms punchAck sample must be accepted cleanly.
	sendFakeAck(24 * time.Millisecond)
	var gotRTT float64
	for _, p := range a.t.Peers() {
		if p.PeerID == "B" {
			gotRTT = p.Telemetry.RTTMs
		}
	}
	if gotRTT <= 0 || gotRTT >= 100 {
		t.Fatalf("expected valid RTT sample (~24ms), got %.1f ms", gotRTT)
	}
}

func blockDirect(a, b *meshNode) {
	tagA := TagFromPubKey(a.pub)
	tagB := TagFromPubKey(b.pub)
	a.t.mu.Lock()
	if a.t.testDropDirect == nil {
		a.t.testDropDirect = make(map[PeerTag]bool)
	}
	a.t.testDropDirect[tagB] = true
	a.t.mu.Unlock()
	b.t.mu.Lock()
	if b.t.testDropDirect == nil {
		b.t.testDropDirect = make(map[PeerTag]bool)
	}
	b.t.testDropDirect[tagA] = true
	b.t.mu.Unlock()
}

func TestRouterMultiHop5NodeChain(t *testing.T) {
	hub, _ := obs.NewHub(obs.Config{MinLevel: slog.LevelError})
	a := newMeshNode(t, hub, "A", "10.66.0.1")
	b := newMeshNode(t, hub, "B", "10.66.0.2")
	c := newMeshNode(t, hub, "C", "10.66.0.3")
	d := newMeshNode(t, hub, "D", "10.66.0.4")
	e := newMeshNode(t, hub, "E", "10.66.0.5")

	// Allow up to 3 intermediate hops on all 5 nodes.
	cfg3 := core.ResolveRoutingConfig(core.RoomConfig{})
	cfg3.MaxRelayHops = 3
	for _, n := range []*meshNode{a, b, c, d, e} {
		n.t.UpdateRoutingConfig(cfg3)
	}

	// Simulate strict regional firewalls: ONLY adjacent chain pairs (A-B, B-C, C-D, D-E) can talk directly!
	nodes := []*meshNode{a, b, c, d, e}
	for i := 0; i < len(nodes); i++ {
		for j := i + 2; j < len(nodes); j++ {
			blockDirect(nodes[i], nodes[j])
		}
	}

	// Build a linear chain: A <-> B <-> C <-> D <-> E.
	link(t, a, b)
	link(t, b, c)
	link(t, c, d)
	link(t, d, e)
	waitForRoute(t, a.t, "B", 5*time.Second)
	waitForRoute(t, b.t, "A", 5*time.Second)
	waitForRoute(t, b.t, "C", 5*time.Second)
	waitForRoute(t, c.t, "B", 5*time.Second)
	waitForRoute(t, c.t, "D", 5*time.Second)
	waitForRoute(t, d.t, "C", 5*time.Second)
	waitForRoute(t, d.t, "E", 5*time.Second)
	waitForRoute(t, e.t, "D", 5*time.Second)

	// Register non-adjacent peers (as learned from PEX/join codes); direct UDP is blocked by firewall above.
	for i := 0; i < len(nodes); i++ {
		for j := 0; j < len(nodes); j++ {
			if i == j || i-j == 1 || j-i == 1 {
				continue
			}
			_ = nodes[i].t.UpsertPeer(nodes[j].desc)
		}
	}

	// Trigger immediate LSA publish across all nodes so 3-hop topology converges without waiting 10s.
	now := time.Now()
	for _, n := range nodes {
		n.t.mu.Lock()
		n.t.publishLSALocked(now)
		n.t.mu.Unlock()
	}

	// Fast-forward A's punchStartedAt past relayFallbackThresh so A adopts the 3-hop route immediately.
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		a.t.mu.Lock()
		if s := a.t.peersByID["E"]; s != nil && s.routeMode == core.RouteUnknown {
			s.punchStartedAt = time.Now().Add(-relayFallbackThresh - time.Second)
		}
		a.t.mu.Unlock()
		a.t.tickMaintenance(time.Now())
		if routeOf(a.t, "E") == core.RouteRelayed {
			break
		}
		time.Sleep(80 * time.Millisecond)
	}
	if r := routeOf(a.t, "E"); r != core.RouteRelayed {
		t.Fatalf("expected A->E to adopt 3-hop RouteRelayed, got %s", r)
	}

	// Verify A->E telemetry reports 3 hops via B.
	var hops int
	var via string
	for _, p := range a.t.Peers() {
		if p.PeerID == "E" {
			hops = p.Telemetry.RelayHops
			via = p.Telemetry.RelayVia
		}
	}
	if via != "B" || hops != 3 {
		t.Fatalf("expected A->E via B with 3 hops, got via=%s hops=%d", via, hops)
	}

	// Verify end-to-end PingPeer AND 1480B IPv4 datagram across A -> B -> C -> D -> E!
	rep, err := a.t.PingPeer(context.Background(), "E", 3)
	if err != nil || rep.Received != 3 {
		t.Fatalf("3-hop PingPeer A->E failed: rep=%+v err=%v", rep, err)
	}

	gotCh := make(chan []byte, 2)
	e.t.OnInboundPacket(func(srcPeerID string, srcVIP netip.Addr, pkt []byte) {
		if srcPeerID == "A" && srcVIP == a.desc.VirtualIP {
			gotCh <- append([]byte(nil), pkt...)
		}
	})
	bigPkt := bytes.Repeat([]byte{0x5A}, 1480)
	if err := a.t.SendUnicast(e.desc.VirtualIP, bigPkt); err != nil {
		t.Fatalf("A SendUnicast 1480B to E failed: %v", err)
	}
	select {
	case got := <-gotCh:
		if !bytes.Equal(got, bigPkt) {
			t.Fatalf("3-hop reassembled payload mismatch: got %d bytes", len(got))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for 1480B packet across 3-hop chain A->B->C->D->E")
	}
}

func TestDecentralizedHostOfflineFailover(t *testing.T) {
	hub, _ := obs.NewHub(obs.Config{MinLevel: slog.LevelError})
	hostA := newMeshNode(t, hub, "A", "10.66.0.1")
	peerB := newMeshNode(t, hub, "B", "10.66.0.2")
	peerC := newMeshNode(t, hub, "C", "10.66.0.3")
	peerD := newMeshNode(t, hub, "D", "10.66.0.4")

	// Firewall blocks direct UDP between B and C (both must relay via A or D).
	blockDirect(peerB, peerC)

	link(t, peerB, hostA)
	link(t, peerC, hostA)
	link(t, peerB, peerD)
	link(t, peerC, peerD)
	waitForRoute(t, peerB.t, "A", 5*time.Second)
	waitForRoute(t, peerC.t, "A", 5*time.Second)
	waitForRoute(t, peerB.t, "D", 5*time.Second)
	waitForRoute(t, peerC.t, "D", 5*time.Second)

	_ = peerB.t.UpsertPeer(peerC.desc)
	_ = peerC.t.UpsertPeer(peerB.desc)

	// Publish LSAs from A and D.
	now := time.Now()
	for _, n := range []*meshNode{hostA, peerB, peerC, peerD} {
		n.t.mu.Lock()
		n.t.publishLSALocked(now)
		n.t.mu.Unlock()
	}
	time.Sleep(150 * time.Millisecond)

	// Force B->C onto host A first, then kill host A completely!
	peerB.t.mu.Lock()
	if s := peerB.t.peersByID["C"]; s != nil {
		s.routeMode = core.RouteRelayed
		s.relayViaID = "A"
		s.relayHops = 1
		s.relaySwitchedAt = time.Now()
	}
	peerB.t.mu.Unlock()

	_ = hostA.t.Close()

	// Expire A on B and run maintenance -> B must fail over to D without Host A!
	stale := time.Now().Add(-peerLostThresh - time.Second)
	peerB.t.mu.Lock()
	if sA := peerB.t.peersByID["A"]; sA != nil {
		sA.lastSeenNs.Store(stale.UnixNano())
		sA.lastDirectSeenNs.Store(stale.UnixNano())
	}
	peerB.t.mu.Unlock()
	peerB.t.tickMaintenance(time.Now())

	var via string
	for _, p := range peerB.t.Peers() {
		if p.PeerID == "C" {
			via = p.Telemetry.RelayVia
		}
	}
	if via != "D" {
		t.Fatalf("expected B->C to fail over to peer D after host A went offline, got relay_via=%q", via)
	}

	rep, err := peerB.t.PingPeer(context.Background(), "C", 3)
	if err != nil || rep.Received != 3 {
		t.Fatalf("B->C ping after host A offline failover failed: rep=%+v err=%v", rep, err)
	}
}

func TestRelayedIdleNo180msDeadlock(t *testing.T) {
	hub, _ := obs.NewHub(obs.Config{MinLevel: slog.LevelDebug})
	_, pubRelay := genPair(t)
	_, pubTarget := genPair(t)

	tr := NewPureIPv6Transport(hub)
	base := time.Now()

	tr.mu.Lock()
	tr.localDesc.PeerID = "self"
	tr.peersByID["relay1"] = &peerSession{
		desc:      core.PeerDescriptor{PeerID: "relay1", InboundOpen: true},
		pubKey:    pubRelay,
		routeMode: core.RouteDirect,
		rttMs:     25,
	}
	tr.peersByID["relay1"].lastSeenNs.Store(base.UnixNano())

	tr.peersByID["target"] = &peerSession{
		desc:            core.PeerDescriptor{PeerID: "target"},
		pubKey:          pubTarget,
		routeMode:       core.RouteRelayed,
		relayViaID:      "relay1",
		relayHops:       1,
		relaySwitchedAt: base.Add(-peerLostThresh - time.Second),
	}
	tr.peersByID["target"].lastSeenNs.Store(base.Add(-peerLostThresh - time.Second).UnixNano())
	tr.mu.Unlock()

	tr.router.IngestLSA(LinkStateAdv{From: "relay1", Seq: 1, Links: []LinkMetric{{PeerID: "target", RTTMs: 25}}}, base)

	// Simulate 200 consecutive 180ms ticks (~36 seconds) while relay1 keeps failing to deliver target traffic.
	for i := 0; i < 200; i++ {
		now := base.Add(time.Duration(i) * 180 * time.Millisecond)
		// Keep relay1's own direct link alive (exact condition that triggered the old 180ms infinite loop!).
		tr.peersByID["relay1"].lastSeenNs.Store(now.UnixNano())
		tr.tickMaintenance(now)
	}

	degradedCount := 0
	for _, rec := range hub.Recorder.Snapshot(500) {
		if strings.Contains(rec.Message, "relay path degraded") {
			degradedCount++
		}
	}
	if degradedCount > 2 {
		t.Fatalf("expected <=2 'relay path degraded' logs over 36s (no 180ms thrash loop), got %d", degradedCount)
	}
}

func TestSyncPunchOverRelayBreaksStrictSPI(t *testing.T) {
	hub, _ := obs.NewHub(obs.Config{MinLevel: slog.LevelError})
	a := newMeshNode(t, hub, "A", "10.66.0.1")
	b := newMeshNode(t, hub, "B", "10.66.0.2")
	c := newMeshNode(t, hub, "C", "10.66.0.3")

	link(t, a, b)
	link(t, b, c)
	waitForRoute(t, a.t, "B", 5*time.Second)
	waitForRoute(t, b.t, "A", 5*time.Second)
	waitForRoute(t, b.t, "C", 5*time.Second)
	waitForRoute(t, c.t, "B", 5*time.Second)

	// Put A and C in each other's tables as RouteRelayed via B with REAL endpoints (simulating SPI pinhole ready).
	_ = a.t.UpsertPeer(c.desc)
	_ = c.t.UpsertPeer(a.desc)
	a.t.mu.Lock()
	if s := a.t.peersByID["C"]; s != nil {
		s.routeMode = core.RouteRelayed
		s.relayViaID = "B"
		s.relayHops = 1
		s.relaySwitchedAt = time.Now()
	}
	a.t.mu.Unlock()
	c.t.mu.Lock()
	if s := c.t.peersByID["A"]; s != nil {
		s.routeMode = core.RouteRelayed
		s.relayViaID = "B"
		s.relayHops = 1
		s.relaySwitchedAt = time.Now()
	}
	c.t.mu.Unlock()

	// Trigger synchronized hole punch over relay from A -> C.
	if err := a.t.TriggerPunch("C"); err != nil {
		t.Fatalf("TriggerPunch: %v", err)
	}

	// Both sides must upgrade from RouteRelayed to RoutePunched/RouteDirect within 2s!
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		ra := routeOf(a.t, "C")
		rc := routeOf(c.t, "A")
		if (ra == core.RouteDirect || ra == core.RoutePunched) && (rc == core.RouteDirect || rc == core.RoutePunched) {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("expected sync punch to upgrade A<->C to direct/punched, got A->C=%s C->A=%s", routeOf(a.t, "C"), routeOf(c.t, "A"))
}

func TestMixedLegacyAndNewPeerThreeNodeMesh(t *testing.T) {
	hub, _ := obs.NewHub(obs.Config{MinLevel: slog.LevelError})
	a := newMeshNode(t, hub, "A", "10.66.0.1")
	b := newMeshNode(t, hub, "B", "10.66.0.2")
	legacyC := newMeshNode(t, hub, "C", "10.66.0.3")

	// Firewall blocks direct UDP between A and C.
	blockDirect(a, legacyC)

	link(t, a, b)
	link(t, b, legacyC)
	waitForRoute(t, a.t, "B", 5*time.Second)
	waitForRoute(t, b.t, "A", 5*time.Second)
	waitForRoute(t, b.t, "C", 5*time.Second)
	waitForRoute(t, legacyC.t, "B", 5*time.Second)

	// Simulate C being an older Windows/macOS client: B marks C as !supportsRoutedRelay,
	// and C has NO LSDB entries (relies purely on reverseHint + legacy 0x05 envelope).
	b.t.mu.Lock()
	if s := b.t.peersByID["C"]; s != nil {
		s.supportsRoutedRelay = false
	}
	b.t.mu.Unlock()
	legacyC.t.router.Reset()

	_ = a.t.UpsertPeer(legacyC.desc)
	_ = legacyC.t.UpsertPeer(a.desc)

	// B publishes LSA advertising [A, C]; A discovers A->B->C via B's LSA.
	b.t.mu.Lock()
	b.t.publishLSALocked(time.Now())
	b.t.mu.Unlock()
	time.Sleep(100 * time.Millisecond)

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		a.t.mu.Lock()
		if s := a.t.peersByID["C"]; s != nil && s.routeMode == core.RouteUnknown {
			s.punchStartedAt = time.Now().Add(-relayFallbackThresh - time.Second)
		}
		a.t.mu.Unlock()
		a.t.tickMaintenance(time.Now())
		if routeOf(a.t, "C") == core.RouteRelayed {
			break
		}
		time.Sleep(60 * time.Millisecond)
	}
	if routeOf(a.t, "C") != core.RouteRelayed {
		t.Fatalf("expected A to adopt relay via B to legacy peer C, got %s", routeOf(a.t, "C"))
	}

	// Re-ensure B treats C as legacy (0x05 final hop) right before ping.
	b.t.mu.Lock()
	if s := b.t.peersByID["C"]; s != nil {
		s.supportsRoutedRelay = false
	}
	b.t.mu.Unlock()

	rep, err := a.t.PingPeer(context.Background(), "C", 3)
	if err != nil || rep.Received != 3 {
		t.Fatalf("mixed legacy/new 3-node mesh PingPeer A->C failed: rep=%+v err=%v", rep, err)
	}
}

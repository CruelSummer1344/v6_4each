package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"v6_4each/internal/core"
	"v6_4each/internal/obs"
	"v6_4each/internal/vnic"
)

type loopbackProbe struct{}

func (loopbackProbe) InspectLocal(context.Context, uint16) (core.SelfProbeReport, error) {
	return core.SelfProbeReport{
		HasGlobalV6:   true,
		StableV6:      "::1",
		OutboundOK:    true,
		PortPreserved: true,
		Conflicts:     core.ConflictReport{HasTunConflict: true, ProxyName: "FlClash"},
	}, nil
}
func (loopbackProbe) DetectConflicts(context.Context) (core.ConflictReport, error) {
	return core.ConflictReport{HasTunConflict: true, ProxyName: "FlClash"}, nil
}
func (loopbackProbe) ResolveAAAA(context.Context, string, netip.Addr) ([]netip.Addr, error) {
	return nil, nil
}

func makeUDPPacket(src, dst [4]byte, sport, dport uint16, payload []byte) []byte {
	total := 20 + 8 + len(payload)
	pkt := make([]byte, total)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	pkt[8] = 64
	pkt[9] = 17
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	binary.BigEndian.PutUint16(pkt[20:22], sport)
	binary.BigEndian.PutUint16(pkt[22:24], dport)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(8+len(payload)))
	copy(pkt[28:], payload)
	return vnic.RewriteIPv4UDP(pkt, src, dst)
}

func TestEndToEndTwoEnginesOverIPv6Loopback(t *testing.T) {
	hubA, _ := obs.NewHub(obs.Config{MinLevel: slog.LevelDebug})
	hubB, _ := obs.NewHub(obs.Config{MinLevel: slog.LevelDebug})

	nicA := vnic.NewMockNIC()
	nicB := vnic.NewMockNIC()
	engA, _, err := buildEngineWithDeps(hubA, loopbackProbe{}, nicA)
	if err != nil {
		t.Fatal(err)
	}
	engB, _, err := buildEngineWithDeps(hubB, loopbackProbe{}, nicB)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := engA.Start(ctx, core.RoomConfig{
		LocalName:    "HostA",
		Role:         "host",
		Subnet:       netip.MustParsePrefix("10.66.0.0/16"),
		LocalVIP:     netip.MustParseAddr("10.66.0.1"),
		ListenPort:   0, // Auto random high port (32768..59999)
		ActiveGameID: "cs16_p47",
		BridgeMode:   "sendto_redirect",
		DryRun:       true,
	}); err != nil {
		t.Fatal(err)
	}
	defer engA.Stop(context.Background())

	if err := engB.Start(ctx, core.RoomConfig{
		LocalName:    "PeerB",
		Role:         "peer",
		Subnet:       netip.MustParsePrefix("10.66.0.0/16"),
		LocalVIP:     netip.MustParseAddr("10.66.0.2"),
		ListenPort:   0, // Auto random high port (32768..59999)
		ActiveGameID: "cs16_p47",
		BridgeMode:   "sendto_redirect",
		DryRun:       true,
	}); err != nil {
		t.Fatal(err)
	}
	defer engB.Stop(context.Background())

	if pA := engA.Status().Room.ListenPort; pA < 32768 || pA > 59999 || pA == 51820 {
		t.Fatalf("expected random high port for A, got %d", pA)
	}
	if pB := engB.Status().Room.ListenPort; pB < 32768 || pB > 59999 || pB == 51820 {
		t.Fatalf("expected random high port for B, got %d", pB)
	}

	if _, err := engA.AddJoinCode(ctx, engB.Status().LocalJoinCode); err != nil {
		t.Fatal(err)
	}
	if _, err := engB.AddJoinCode(ctx, engA.Status().LocalJoinCode); err != nil {
		t.Fatal(err)
	}

	// 1) CS 1.6 A2S_INFO directed broadcast (10.66.0.2 -> 10.66.255.255:27015) from B arrives at A with src=10.66.0.2
	a2s := append([]byte{0xff, 0xff, 0xff, 0xff, 0x54}, []byte("Source Engine Query\x00")...)
	nicB.InjectOutbound(makeUDPPacket([4]byte{10, 66, 0, 2}, [4]byte{10, 66, 255, 255}, 63572, 27015, a2s))

	got := waitNICPacket(t, nicA)
	info, ok := vnic.ParseIPv4UDP(got)
	if !ok || info.SrcIP != [4]byte{10, 66, 0, 2} || info.DstPort != 27015 || !bytes.Equal(info.Payload, a2s) {
		t.Fatalf("unexpected CS 1.6 packet at A: %+v", info)
	}

	// 2) Switch to War3 1.24e and verify bidirectional F7 2F -> F7 30 discovery
	if err := engA.SwitchGame(ctx, "war3_124e"); err != nil {
		t.Fatal(err)
	}
	if err := engB.SwitchGame(ctx, "war3_124e"); err != nil {
		t.Fatal(err)
	}
	w3Search := []byte{0xf7, 0x2f, 0x10, 0x00, 'W', '3', 'X', 'P', 0x18, 0, 0, 0, 0, 0, 0, 0}
	nicB.InjectOutbound(makeUDPPacket([4]byte{10, 66, 0, 2}, [4]byte{10, 66, 255, 255}, 6112, 6112, w3Search))
	gotW3 := waitNICPacket(t, nicA)
	w3Info, ok := vnic.ParseIPv4UDP(gotW3)
	if !ok || w3Info.DstPort != 6112 || !bytes.Equal(w3Info.Payload, w3Search) {
		t.Fatalf("unexpected War3 packet at A: %+v", w3Info)
	}

	// 3) Switch to RoN DP8 & verify 1440B unicast frame traverses IPv6 PMTU chunking intact
	if err := engA.SwitchGame(ctx, "ron_tp"); err != nil {
		t.Fatal(err)
	}
	if err := engB.SwitchGame(ctx, "ron_tp"); err != nil {
		t.Fatal(err)
	}
	bigDP8 := bytes.Repeat([]byte{0x5A}, 1440)
	nicA.InjectOutbound(makeUDPPacket([4]byte{10, 66, 0, 1}, [4]byte{10, 66, 0, 2}, 34987, 34987, bigDP8))

	gotBig := waitNICPacket(t, nicB)
	bigInfo, ok := vnic.ParseIPv4UDP(gotBig)
	if !ok || bigInfo.DstPort != 34987 || !bytes.Equal(bigInfo.Payload, bigDP8) {
		t.Fatalf("unexpected RoN 1440B packet at B: ok=%v len=%d", ok, len(bigInfo.Payload))
	}

	if hubB.Tap.Snapshot().CapturedOut < 2 || hubA.Tap.Snapshot().InjectedIn < 2 {
		t.Fatalf("expected PacketTap telemetry on discovery broadcasts: A=%+v B=%+v", hubA.Tap.Snapshot(), hubB.Tap.Snapshot())
	}

	// 4) Generic LAN mode relays arbitrary non-OS-noise game UDP broadcast (e.g. 7777) and skips OS noise (137)
	if err := engA.SwitchGame(ctx, "generic_lan"); err != nil {
		t.Fatal(err)
	}
	if err := engB.SwitchGame(ctx, "generic_lan"); err != nil {
		t.Fatal(err)
	}
	nicB.InjectOutbound(makeUDPPacket([4]byte{10, 66, 0, 2}, [4]byte{10, 66, 255, 255}, 7777, 7777, []byte("GENERIC_ROOM_OPEN")))
	gotGen := waitNICPacket(t, nicA)
	genInfo, ok := vnic.ParseIPv4UDP(gotGen)
	if !ok || genInfo.DstPort != 7777 || string(genInfo.Payload) != "GENERIC_ROOM_OPEN" {
		t.Fatalf("unexpected generic_lan packet at A: %+v", genInfo)
	}

	// 5) Active multi-packet PingAllPeers verifies end-to-end encrypted latency probe
	pings, err := engA.PingAllPeers(ctx, 4)
	if err != nil || len(pings) != 1 || pings[0].Received != 4 || pings[0].LossPct != 0 {
		t.Fatalf("unexpected PingAllPeers result: pings=%+v err=%v", pings, err)
	}
}

func waitNICPacket(t *testing.T, nic *vnic.MockNIC) []byte {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if p, ok := nic.DrainInbound(); ok {
			return p
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out waiting for inbound packet on MockNIC")
	return nil
}

func TestPersistenceAndPEXAndRebind(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	hubA, _ := obs.NewHub(obs.Config{MinLevel: slog.LevelDebug})
	hubB, _ := obs.NewHub(obs.Config{MinLevel: slog.LevelDebug})
	hubC, _ := obs.NewHub(obs.Config{MinLevel: slog.LevelDebug})

	stateA := filepath.Join(t.TempDir(), "stateA.json")
	engA, _, err := buildEngineWithState(hubA, loopbackProbe{}, vnic.NewMockNIC(), stateA)
	if err != nil {
		t.Fatal(err)
	}
	engB, _, err := buildEngineWithState(hubB, loopbackProbe{}, vnic.NewMockNIC(), filepath.Join(t.TempDir(), "stateB.json"))
	if err != nil {
		t.Fatal(err)
	}
	engC, _, err := buildEngineWithState(hubC, loopbackProbe{}, vnic.NewMockNIC(), filepath.Join(t.TempDir(), "stateC.json"))
	if err != nil {
		t.Fatal(err)
	}

	if err := engA.Start(ctx, core.RoomConfig{LocalName: "HostA", Role: "host", LocalVIP: netip.MustParseAddr("10.66.0.1"), DryRun: true}); err != nil {
		t.Fatal(err)
	}
	origCodeA := engA.Status().LocalJoinCode
	origPortA := engA.Status().Room.ListenPort

	if err := engB.Start(ctx, core.RoomConfig{LocalName: "PeerB", Role: "peer", LocalVIP: netip.MustParseAddr("10.66.0.2"), DryRun: true}); err != nil {
		t.Fatal(err)
	}
	if err := engC.Start(ctx, core.RoomConfig{LocalName: "PeerC", Role: "peer", LocalVIP: netip.MustParseAddr("10.66.0.3"), DryRun: true}); err != nil {
		t.Fatal(err)
	}

	// Only star topology with HostA (B and C do NOT add each other's join codes)
	if _, err := engA.AddJoinCode(ctx, engB.Status().LocalJoinCode); err != nil {
		t.Fatal(err)
	}
	if _, err := engA.AddJoinCode(ctx, engC.Status().LocalJoinCode); err != nil {
		t.Fatal(err)
	}
	if _, err := engB.AddJoinCode(ctx, origCodeA); err != nil {
		t.Fatal(err)
	}
	if _, err := engC.AddJoinCode(ctx, origCodeA); err != nil {
		t.Fatal(err)
	}

	// 1) Wait for encrypted PEX over A to introduce B <-> C directly
	deadline := time.Now().Add(4 * time.Second)
	pexReady := false
	for time.Now().Before(deadline) {
		if len(engB.Status().Peers) >= 2 && len(engC.Status().Peers) >= 2 {
			pings, err := engB.PingAllPeers(ctx, 2)
			if err == nil && len(pings) == 2 && pings[0].Received > 0 && pings[1].Received > 0 {
				pexReady = true
				break
			}
		}
		time.Sleep(80 * time.Millisecond)
	}
	if !pexReady {
		t.Fatalf("PEX did not establish full B<->C mesh in time: B=%+v C=%+v", engB.Status().Peers, engC.Status().Peers)
	}

	// 2) Restart engA from stateA.json: verify persistent identity, port reuse, and cached peer recovery
	_ = engA.Stop(context.Background())
	engA2, _, err := buildEngineWithState(hubA, loopbackProbe{}, vnic.NewMockNIC(), stateA)
	if err != nil {
		t.Fatal(err)
	}
	if err := engA2.Start(ctx, core.RoomConfig{LocalName: "HostA", Role: "host", LocalVIP: netip.MustParseAddr("10.66.0.1"), DryRun: true}); err != nil {
		t.Fatal(err)
	}
	defer engA2.Stop(context.Background())

	if engA2.Status().LocalJoinCode != origCodeA || engA2.Status().Room.ListenPort != origPortA {
		t.Fatalf("expected persisted identity/port (%d), got (%d) code match=%v", origPortA, engA2.Status().Room.ListenPort, engA2.Status().LocalJoinCode == origCodeA)
	}
	if len(engA2.Status().Peers) != 2 {
		t.Fatalf("expected 2 restored cached peers on restart, got %d", len(engA2.Status().Peers))
	}
	pingsAfterRestart, err := engA2.PingAllPeers(ctx, 2)
	if err != nil || len(pingsAfterRestart) != 2 || pingsAfterRestart[0].Received == 0 || pingsAfterRestart[1].Received == 0 {
		t.Fatalf("expected auto-reconnect ping to cached peers after restart, got %+v err=%v", pingsAfterRestart, err)
	}

	// 3) ResetIdentity clears persisted peers and rotates keys cleanly
	_ = engB.Stop(context.Background())
	_ = engC.Stop(context.Background())
	if err := engA2.ResetIdentity(ctx); err != nil {
		t.Fatal(err)
	}
	if len(engA2.Status().Peers) != 0 || engA2.Status().Running {
		t.Fatalf("expected clean state after ResetIdentity, got running=%v peers=%d", engA2.Status().Running, len(engA2.Status().Peers))
	}
}

func TestEndToEndGamePathICMPEcho(t *testing.T) {
	hubA, _ := obs.NewHub(obs.Config{MinLevel: slog.LevelDebug})
	hubB, _ := obs.NewHub(obs.Config{MinLevel: slog.LevelDebug})
	nicA, nicB := vnic.NewMockNIC(), vnic.NewMockNIC()
	engA, _, err := buildEngineWithDeps(hubA, loopbackProbe{}, nicA)
	if err != nil {
		t.Fatal(err)
	}
	engB, _, err := buildEngineWithDeps(hubB, loopbackProbe{}, nicB)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	startCfg := func(name, role, vip string) core.RoomConfig {
		return core.RoomConfig{
			LocalName: name, Role: role, Subnet: netip.MustParsePrefix("10.66.0.0/16"),
			LocalVIP: netip.MustParseAddr(vip), ActiveGameID: "generic_lan", DryRun: true,
		}
	}
	if err := engA.Start(ctx, startCfg("HostA", "host", "10.66.0.1")); err != nil {
		t.Fatal(err)
	}
	defer engA.Stop(context.Background())
	if err := engB.Start(ctx, startCfg("PeerB", "peer", "10.66.0.2")); err != nil {
		t.Fatal(err)
	}
	defer engB.Stop(context.Background())

	if _, err := engA.AddJoinCode(ctx, engB.Status().LocalJoinCode); err != nil {
		t.Fatal(err)
	}
	if _, err := engB.AddJoinCode(ctx, engA.Status().LocalJoinCode); err != nil {
		t.Fatal(err)
	}

	peerB := engA.Status().Peers[0].PeerID
	rep, err := engA.VnicEchoTest(ctx, peerB, 3)
	if err != nil {
		t.Fatalf("VnicEchoTest: %v", err)
	}
	if !rep.OK || rep.RTTMs < 0 || rep.RTTMs > 1000 {
		t.Fatalf("expected OK echo, got %+v", rep)
	}
	if len(engA.Status().PathTests) == 0 || !engA.Status().PathTests[0].OK {
		t.Fatalf("PathTests not exposed on Status(): %+v", engA.Status().PathTests)
	}

	// Ordinary ICMP echo from a game must reach the remote virtual NIC untouched.
	plain := make([]byte, 32)
	plain[0] = 0x45
	binary.BigEndian.PutUint16(plain[2:4], uint16(len(plain)))
	plain[8] = 64
	plain[9] = 1
	copy(plain[12:16], []byte{10, 66, 0, 2})
	copy(plain[16:20], []byte{10, 66, 0, 1})
	plain[20] = 8
	nicB.InjectOutbound(plain)
	got := waitNICPacket(t, nicA)
	if len(got) != len(plain) || got[9] != 1 || got[20] != 8 || bytes.Contains(got, []byte("V6EICMP1")) {
		t.Fatalf("plain ICMP echo altered or dropped: %x", got)
	}

	if _, err := engA.RunMatrixTest(ctx, 2); err != nil {
		t.Fatalf("RunMatrixTest: %v", err)
	}
	selfA := engB.Status().Peers[0].PeerID
	selfB := engA.Status().Peers[0].PeerID
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		var okSelf, okRemote bool
		for _, r := range engA.Status().Matrix {
			for _, cell := range r.Rows {
				if !cell.OK {
					continue
				}
				if r.FromPeerID == selfA && cell.ToPeerID == selfB {
					okSelf = true
				}
				if r.FromPeerID == selfB && cell.ToPeerID == selfA {
					okRemote = true
				}
			}
		}
		if okSelf && okRemote {
			return
		}
		time.Sleep(80 * time.Millisecond)
	}
	t.Fatalf("matrix rows never completed: %+v", engA.Status().Matrix)
}

func TestEndToEndDuplicateVIPAutoResolutionAndPeerRejection(t *testing.T) {
	hubA, _ := obs.NewHub(obs.Config{MinLevel: slog.LevelDebug})
	hubB, _ := obs.NewHub(obs.Config{MinLevel: slog.LevelDebug})
	hubC, _ := obs.NewHub(obs.Config{MinLevel: slog.LevelDebug})
	engA, _, _ := buildEngineWithDeps(hubA, loopbackProbe{}, vnic.NewMockNIC())
	engB, _, _ := buildEngineWithDeps(hubB, loopbackProbe{}, vnic.NewMockNIC())
	engC, _, _ := buildEngineWithDeps(hubC, loopbackProbe{}, vnic.NewMockNIC())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	startCfg := func(name, role, vip string) core.RoomConfig {
		return core.RoomConfig{
			LocalName: name, Role: role, Subnet: netip.MustParsePrefix("10.66.0.0/16"),
			LocalVIP: netip.MustParseAddr(vip), ActiveGameID: "generic_lan", DryRun: true,
		}
	}
	mustStart := func(e *core.Engine, cfg core.RoomConfig) {
		if err := e.Start(ctx, cfg); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = e.Stop(context.Background()) })
	}
	mustStart(engA, startCfg("HostA", "host", "10.66.0.1"))
	mustStart(engB, startCfg("PeerB", "peer", "10.66.0.2"))
	mustStart(engC, startCfg("PeerC", "peer", "10.66.0.2"))

	// Host A connects with B (.2), and B connects with A.
	if _, err := engA.AddJoinCode(ctx, engB.Status().LocalJoinCode); err != nil {
		t.Fatal(err)
	}
	if _, err := engB.AddJoinCode(ctx, engA.Status().LocalJoinCode); err != nil {
		t.Fatal(err)
	}

	// Non-host peer B strictly rejects adding another peer claiming 10.66.0.2.
	if _, err := engB.AddJoinCode(ctx, engC.Status().LocalJoinCode); err == nil || !strings.Contains(err.Error(), "冲突") {
		t.Fatalf("expected non-host duplicate-VIP rejection, got %v", err)
	}

	// Host A admits C (.2) in conflict quarantine and C pastes A's code.
	if _, err := engA.AddJoinCode(ctx, engC.Status().LocalJoinCode); err != nil {
		t.Fatalf("host quarantine add C: %v", err)
	}
	if _, err := engC.AddJoinCode(ctx, engA.Status().LocalJoinCode); err != nil {
		t.Fatal(err)
	}

	// C must automatically receive Host A's 10.66.0.3 VIP suggestion upon handshake.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if s := engC.Status().VIPSuggest; s != nil && s.SuggestedVIP == "10.66.0.3" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if s := engC.Status().VIPSuggest; s == nil || s.SuggestedVIP != "10.66.0.3" {
		t.Fatalf("expected C to receive auto VIP suggestion 10.66.0.3, got %+v", s)
	}

	// C applies the suggestion once -> restarts -> self-announces via PEX -> Host promotes C ->
	// Host introduces B<->C automatically WITHOUT anyone re-pasting join codes!
	stAfterApply, err := engC.ApplyVIPSuggestion(ctx)
	if err != nil {
		t.Fatalf("ApplyVIPSuggestion: %v", err)
	}
	if stAfterApply.Room.LocalVIP.String() != "10.66.0.3" {
		t.Fatalf("expected C local VIP 10.66.0.3, got %s", stAfterApply.Room.LocalVIP)
	}

	deadline = time.Now().Add(8 * time.Second)
	meshReady := false
	for time.Now().Before(deadline) {
		if len(engB.Status().Peers) == 2 && len(engC.Status().Peers) == 2 {
			pings, err := engB.PingAllPeers(ctx, 2)
			if err == nil && len(pings) == 2 && pings[0].Received > 0 && pings[1].Received > 0 {
				meshReady = true
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !meshReady {
		t.Fatalf("3-node auto-resolved mesh did not converge: A=%+v B=%+v C=%+v",
			engA.Status().Peers, engB.Status().Peers, engC.Status().Peers)
	}

	// Verify Start() refuses colliding local VIP against cached peer on B.
	if err := engB.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if err := engB.Start(ctx, startCfg("PeerB", "peer", "10.66.0.1")); err == nil || !strings.Contains(err.Error(), "冲突") {
		t.Fatalf("expected Start() to refuse local VIP colliding with cached peer, got %v", err)
	}
}

func TestEndToEndTCPMSSClampingOverTunnel(t *testing.T) {
	hubA, _ := obs.NewHub(obs.Config{MinLevel: slog.LevelDebug})
	hubB, _ := obs.NewHub(obs.Config{MinLevel: slog.LevelDebug})
	nicA := vnic.NewMockNIC()
	nicB := vnic.NewMockNIC()
	engA, _, _ := buildEngineWithDeps(hubA, loopbackProbe{}, nicA)
	engB, _, _ := buildEngineWithDeps(hubB, loopbackProbe{}, nicB)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := engA.Start(ctx, core.RoomConfig{
		LocalName: "Host", Role: "host", Subnet: netip.MustParsePrefix("10.66.0.0/16"),
		LocalVIP: netip.MustParseAddr("10.66.0.1"), ActiveGameID: "generic_lan",
	}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = engA.Stop(context.Background()) }()
	if err := engB.Start(ctx, core.RoomConfig{
		LocalName: "Peer", Role: "peer", Subnet: netip.MustParsePrefix("10.66.0.0/16"),
		LocalVIP: netip.MustParseAddr("10.66.0.2"), ActiveGameID: "generic_lan",
	}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = engB.Stop(context.Background()) }()

	if _, err := engA.AddJoinCode(ctx, engB.Status().LocalJoinCode); err != nil {
		t.Fatal(err)
	}
	if _, err := engB.AddJoinCode(ctx, engA.Status().LocalJoinCode); err != nil {
		t.Fatal(err)
	}
	if st := engA.Status(); st.NIC.MTU != 1500 {
		t.Fatalf("expected generic_lan default MTU=1500, got %d", st.NIC.MTU)
	}

	// Build a TCP SYN packet (10.66.0.1 -> 10.66.0.2) advertising standard MSS=1460
	syn := make([]byte, 44)
	syn[0] = 0x45
	binary.BigEndian.PutUint16(syn[2:4], 44)
	syn[8] = 64
	syn[9] = 6
	copy(syn[12:16], []byte{10, 66, 0, 1})
	copy(syn[16:20], []byte{10, 66, 0, 2})
	binary.BigEndian.PutUint16(syn[10:12], ^core.OnesComplementSum(0, syn[:20]))
	binary.BigEndian.PutUint16(syn[20:22], 50000)
	binary.BigEndian.PutUint16(syn[22:24], 25565)
	syn[32] = 6 << 4 // 24-byte TCP header
	syn[33] = 0x02   // SYN
	copy(syn[40:44], []byte{2, 4, 0x05, 0xb4}) // MSS = 1460
	var pseudo [12]byte
	copy(pseudo[0:4], syn[12:16])
	copy(pseudo[4:8], syn[16:20])
	pseudo[9] = 6
	binary.BigEndian.PutUint16(pseudo[10:12], 24)
	tSum := core.OnesComplementSum(0, pseudo[:])
	tSum = core.OnesComplementSum(tSum, syn[20:44])
	binary.BigEndian.PutUint16(syn[36:38], ^tSum)

	nicA.InjectOutbound(syn)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if pkt, ok := nicB.DrainInbound(); ok {
			if len(pkt) == 44 && pkt[9] == 6 && pkt[33] == 0x02 {
				gotMSS := binary.BigEndian.Uint16(pkt[42:44])
				if gotMSS != core.DefaultMaxTCPMSS {
					t.Fatalf("expected clamped MSS=%d, got %d", core.DefaultMaxTCPMSS, gotMSS)
				}
				vSum := core.OnesComplementSum(0, pseudo[:])
				vSum = core.OnesComplementSum(vSum, pkt[20:44])
				if vSum != 0xffff {
					t.Fatalf("expected valid TCP checksum 0xffff after MSS clamp, got 0x%04x", vSum)
				}
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("timed out waiting for clamped TCP SYN at peer B")
}

package transport

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"v6_4each/internal/core"
	"v6_4each/internal/obs"
)

const (
	// Anti-DPI / Anti-Scanner / Stepped Fast-Punch timing parameters
	punchTickInterval    = 180 * time.Millisecond
	punchFastDuration    = 2 * time.Second
	punchFastInterval    = 150 * time.Millisecond
	punchMedInterval     = 450 * time.Millisecond
	punchBurstDuration   = 15 * time.Second
	punchSlowInterval    = 5 * time.Second
	punchCircuitBreaker  = 120 * time.Second

	punchKeepalive       = 6 * time.Second  // Only emitted if no game packet sent for 6s
	steadyKeepalive      = 12 * time.Second // Only emitted if idle for 12s
	relayFallbackThresh  = 5 * time.Second
	relayReprobeInterval = 8 * time.Second // Background make-before-break direct recovery probe
	peerLostThresh       = 25 * time.Second
	pexFreshSeenWindow   = 60 * time.Second
	pexFreshAddedWindow  = 120 * time.Second

	// Anti-PCDN room guards
	maxPeersPerRoom = 12
	maxRelayTargets = 6
)

// txFramePool holds 4 KiB stack-sized byte arrays for zero-allocation in-place AEAD TX framing.
var txFramePool = sync.Pool{
	New: func() any {
		return new([4096]byte)
	},
}

type peerSession struct {
	desc            core.PeerDescriptor
	pubKey          [32]byte
	tag             PeerTag
	crypto          *SessionCrypto
	reasm           *Reassembler
	endpoint        netip.AddrPort
	routeMode       core.PeerRouteMode
	relayViaID      string
	rttMs           float64
	rttVarMs        float64
	lossPct         float64
	txPkts          atomic.Uint64
	rxPkts          atomic.Uint64
	txBytes         atomic.Uint64
	rxBytes         atomic.Uint64
	lastSentNs      atomic.Int64 // UnixNano; 0 == never
	lastSeenNs      atomic.Int64 // UnixNano; 0 == never
	addedAt         time.Time
	lastPEXSent     time.Time
	lastSuggestSent time.Time
	lastPunchSent   time.Time
	lastReprobe     time.Time
	punchStartedAt  time.Time
	punchSent       uint64
	punchAcked      uint64
	vipConflict     bool
	suggestedVIP    string
	conflictReason  string
	pendingSelfPEX  bool
	initPingRunning bool
}

func (s *peerSession) recordTx(n int, now time.Time) {
	s.txPkts.Add(1)
	s.txBytes.Add(uint64(n))
	s.lastSentNs.Store(now.UnixNano())
}

func (s *peerSession) recordRx(n int, now time.Time) {
	s.rxPkts.Add(1)
	s.rxBytes.Add(uint64(n))
	s.lastSeenNs.Store(now.UnixNano())
}

func (s *peerSession) lastSentTime() time.Time {
	if ns := s.lastSentNs.Load(); ns > 0 {
		return time.Unix(0, ns)
	}
	return time.Time{}
}

func (s *peerSession) lastSeenTime() time.Time {
	if ns := s.lastSeenNs.Load(); ns > 0 {
		return time.Unix(0, ns)
	}
	return time.Time{}
}

// PureIPv6Transport implements explicit-bind IPv6 UDP transport with obfuscated headers,
// random high-port selection, AEAD encryption, PMTU-safe chunking, bounded SPI punching,
// business-traffic keepalive suppression, roaming, PEX discovery, mesh matrix, and bounded peer relay.
type PureIPv6Transport struct {
	hub *obs.Hub
	log *slog.Logger

	mu           sync.RWMutex
	conn         *net.UDPConn
	localPub     [32]byte
	localTag     PeerTag
	localDesc    core.PeerDescriptor
	privKey      [32]byte
	peersByID    map[string]*peerSession
	byTag        map[PeerTag]*peerSession
	byVIP        map[netip.Addr]*peerSession
	onInbound    func(srcPeerID string, srcVIP netip.Addr, ipv4Packet []byte)
	onPeersChg   func()
	runCtx       context.Context
	cancel       context.CancelFunc
	readCancel   context.CancelFunc
	pingMu       sync.Mutex
	pendingPings map[uint64]chan time.Time
	matrix       *matrixStore
	vipSuggestMu sync.Mutex
	vipSuggest   *core.VIPSuggestion
}

// NewPureIPv6Transport creates a pure-IPv6 peer transport instance.
func NewPureIPv6Transport(hub *obs.Hub) *PureIPv6Transport {
	return &PureIPv6Transport{
		hub:          hub,
		log:          hub.Component("transport"),
		peersByID:    make(map[string]*peerSession),
		byTag:        make(map[PeerTag]*peerSession),
		byVIP:        make(map[netip.Addr]*peerSession),
		pendingPings: make(map[uint64]chan time.Time),
		matrix:       newMatrixStore(),
	}
}

func bindExplicitV6(localStableV6 netip.Addr, listenPort uint16) (*net.UDPConn, uint16, error) {
	if listenPort == 0 {
		conn, port, err := PickAndBindRandomHighPort(localStableV6)
		if err != nil {
			return nil, 0, fmt.Errorf("random high-port bind [%s] failed: %w", localStableV6, err)
		}
		_ = conn.SetReadBuffer(4 * 1024 * 1024)
		_ = conn.SetWriteBuffer(4 * 1024 * 1024)
		tuneUDPSocket(conn)
		return conn, port, nil
	}
	la := &net.UDPAddr{IP: net.ParseIP(localStableV6.String()), Port: int(listenPort)}
	conn, err := net.ListenUDP("udp6", la)
	if err != nil {
		return nil, 0, fmt.Errorf("explicit bind [%s]:%d failed: %w", localStableV6, listenPort, err)
	}
	_ = conn.SetReadBuffer(4 * 1024 * 1024)
	_ = conn.SetWriteBuffer(4 * 1024 * 1024)
	tuneUDPSocket(conn)
	return conn, listenPort, nil
}

// Start binds the UDP socket explicitly to localStableV6 (picking a safe random high port when listenPort == 0)
// and re-hydrates any pre-loaded cached peer sessions with the active keypair.
func (t *PureIPv6Transport) Start(ctx context.Context, localStableV6 netip.Addr, listenPort uint16, privKey [32]byte, localDesc core.PeerDescriptor) error {
	if !localStableV6.IsValid() || !localStableV6.Is6() {
		return fmt.Errorf("invalid IPv6 address: %v", localStableV6)
	}
	priv, err := ecdh.X25519().NewPrivateKey(privKey[:])
	if err != nil {
		return err
	}
	var localPub [32]byte
	copy(localPub[:], priv.PublicKey().Bytes())
	localTag := TagFromPubKey(localPub)

	conn, boundPort, err := bindExplicitV6(localStableV6, listenPort)
	if err != nil {
		return err
	}
	listenPort = boundPort

	localDesc.StableV6 = localStableV6
	localDesc.Port = listenPort
	runCtx, cancel := context.WithCancel(ctx)
	readCtx, readCancel := context.WithCancel(runCtx)

	t.mu.Lock()
	t.conn = conn
	t.privKey = privKey
	t.localPub = localPub
	t.localTag = localTag
	t.localDesc = localDesc
	t.runCtx = runCtx
	t.cancel = cancel
	t.readCancel = readCancel

	now := time.Now()
	t.byVIP = make(map[netip.Addr]*peerSession)
	for _, s := range t.peersByID {
		sc, err := NewSessionCrypto(privKey, s.pubKey)
		if err == nil {
			s.crypto = sc
		}
		s.reasm = NewReassembler()
		s.routeMode = core.RouteUnknown
		s.relayViaID = ""
		s.punchStartedAt = now
		s.pendingSelfPEX = true
		s.initPingRunning = false
		s.rttMs = 0
		s.rttVarMs = 0
		s.punchSent = 0
		s.punchAcked = 0
		s.lossPct = 0
		if s.addedAt.IsZero() {
			s.addedAt = now
		}
		// Reset prior VIP quarantine before re-evaluating against the updated localDesc.VirtualIP.
		s.vipConflict = false
	}
	for _, s := range t.peersByID {
		if _, _, conflict := t.vipConflictLocked(s.desc); conflict {
			s.vipConflict = true
		} else {
			s.suggestedVIP = ""
			s.conflictReason = ""
			if s.desc.VirtualIP.IsValid() {
				t.byVIP[s.desc.VirtualIP] = s
			}
		}
		t.sendControlLocked(s, msgPunch, makePunchPayload(s))
	}
	t.mu.Unlock()

	if localDesc.VirtualIP.IsValid() {
		t.vipSuggestMu.Lock()
		if t.vipSuggest != nil && t.vipSuggest.SuggestedVIP == localDesc.VirtualIP.String() {
			t.vipSuggest = nil
		}
		t.vipSuggestMu.Unlock()
	}

	t.log.Info("pure-ipv6 obfuscated transport listening",
		"bind", conn.LocalAddr().String(),
		"port", listenPort,
		"peer_tag", fmt.Sprintf("%x", localTag),
	)

	go t.readLoop(readCtx, conn)
	go t.maintenanceLoop(runCtx)
	return nil
}

// Rebind atomically switches the underlying UDP socket to a new local IPv6 address (e.g. prefix change)
// while preserving session keys and triggering immediate SPI punches to inform peers of the new endpoint.
func (t *PureIPv6Transport) Rebind(ctx context.Context, newStableV6 netip.Addr, listenPort uint16) (uint16, error) {
	if !newStableV6.IsValid() || !newStableV6.Is6() {
		return 0, fmt.Errorf("invalid IPv6 address: %v", newStableV6)
	}
	newConn, newPort, err := bindExplicitV6(newStableV6, listenPort)
	if err != nil && listenPort != 0 {
		// Fall back to fresh safe random high port if previous port is unavailable on the new prefix.
		newConn, newPort, err = bindExplicitV6(newStableV6, 0)
	}
	if err != nil {
		return 0, err
	}

	t.mu.Lock()
	parentCtx := t.runCtx
	if parentCtx == nil {
		parentCtx = ctx
	}
	oldConn := t.conn
	oldReadCancel := t.readCancel
	readCtx, readCancel := context.WithCancel(parentCtx)

	t.conn = newConn
	t.readCancel = readCancel
	t.localDesc.StableV6 = newStableV6
	t.localDesc.Port = newPort
	t.mu.Unlock()

	if oldReadCancel != nil {
		oldReadCancel()
	}
	if oldConn != nil {
		_ = oldConn.Close()
	}

	go t.readLoop(readCtx, newConn)

	t.mu.Lock()
	now := time.Now()
	for _, s := range t.peersByID {
		if s.routeMode == core.RouteUnreachable {
			s.routeMode = core.RouteUnknown
		}
		s.punchStartedAt = now
		t.sendControlLocked(s, msgPunch, makePunchPayload(s))
	}
	t.mu.Unlock()

	t.log.Info("transport rebound to updated IPv6 endpoint", "bind", newConn.LocalAddr().String(), "port", newPort)
	return newPort, nil
}

// BoundPort returns the actual UDP port bound by the socket.
func (t *PureIPv6Transport) BoundPort() uint16 {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.conn == nil {
		return 0
	}
	if ua, ok := t.conn.LocalAddr().(*net.UDPAddr); ok {
		return uint16(ua.Port)
	}
	return 0
}

func (t *PureIPv6Transport) vipConflictLocked(desc core.PeerDescriptor) (kind, ownerID string, conflict bool) {
	if !desc.VirtualIP.IsValid() {
		return "", "", false
	}
	if t.localDesc.VirtualIP.IsValid() && desc.VirtualIP == t.localDesc.VirtualIP {
		return "local", t.localDesc.PeerID, true
	}
	for id, s := range t.peersByID {
		if id == desc.PeerID || s.vipConflict {
			continue
		}
		if s.desc.VirtualIP.IsValid() && s.desc.VirtualIP == desc.VirtualIP {
			return "peer", id, true
		}
	}
	return "", "", false
}

// LocalVIPConflict reports whether a candidate local VIP collides with any active cached peer.
func (t *PureIPv6Transport) LocalVIPConflict(candidate netip.Addr) (string, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if !candidate.IsValid() {
		return "", false
	}
	for id, s := range t.peersByID {
		if s.vipConflict {
			continue
		}
		if s.desc.VirtualIP.IsValid() && s.desc.VirtualIP == candidate {
			return id, true
		}
	}
	return "", false
}

func (t *PureIPv6Transport) rekeyVIPLocked(s *peerSession, oldVIP netip.Addr) {
	if oldVIP.IsValid() {
		if cur, ok := t.byVIP[oldVIP]; ok && cur == s {
			delete(t.byVIP, oldVIP)
		}
	}
	if !s.vipConflict && s.desc.VirtualIP.IsValid() {
		t.byVIP[s.desc.VirtualIP] = s
	}
}

func vipConflictError(desc core.PeerDescriptor, kind, ownerID string, peers map[string]*peerSession) error {
	if kind == "local" {
		return fmt.Errorf("队友「%s」的虚拟 IP %s 与本机虚拟 IP 冲突，请修改虚拟 IP 后重发加入码", desc.Name, desc.VirtualIP.String())
	}
	ownerName := ownerID
	if s, ok := peers[ownerID]; ok && s.desc.Name != "" {
		ownerName = s.desc.Name
	}
	return fmt.Errorf("队友「%s」的虚拟 IP %s 与已有成员「%s」冲突，请让对方修改虚拟 IP 或由房主点击「自动分配 IP」", desc.Name, desc.VirtualIP.String(), ownerName)
}

// UpsertPeer registers or updates a peer (enforcing room size limit and virtual-IP uniqueness).
func (t *PureIPv6Transport) UpsertPeer(desc core.PeerDescriptor) error {
	return t.upsertPeerInternal(desc, false, "", "")
}

// UpsertPeerPendingVIP admits a duplicate-VIP peer in quarantine (without binding byVIP or PEX
// gossip) so the host can still punch and push suggestedVIP over the encrypted tunnel.
func (t *PureIPv6Transport) UpsertPeerPendingVIP(desc core.PeerDescriptor, suggestedVIP, reason string) error {
	return t.upsertPeerInternal(desc, true, suggestedVIP, reason)
}

func (t *PureIPv6Transport) upsertPeerInternal(desc core.PeerDescriptor, allowQuarantine bool, suggestedVIP, reason string) error {
	pubSlice, err := base64.StdEncoding.DecodeString(desc.PubKeyB64)
	if err != nil || len(pubSlice) != 32 {
		return fmt.Errorf("invalid peer pubkey for %s", desc.PeerID)
	}
	var pub [32]byte
	copy(pub[:], pubSlice)
	tag := TagFromPubKey(pub)

	t.mu.Lock()
	kind, ownerID, conflict := t.vipConflictLocked(desc)
	if conflict && !allowQuarantine {
		err := vipConflictError(desc, kind, ownerID, t.peersByID)
		t.mu.Unlock()
		return err
	}

	now := time.Now()
	if old, ok := t.peersByID[desc.PeerID]; ok {
		oldVIP := old.desc.VirtualIP
		wasConflicted := old.vipConflict
		old.desc = desc
		old.pubKey = pub
		old.endpoint = netip.AddrPortFrom(desc.StableV6, desc.Port)
		old.punchStartedAt = now
		if old.routeMode == core.RouteUnreachable {
			old.routeMode = core.RouteUnknown
		}
		old.vipConflict = conflict
		if conflict {
			old.suggestedVIP = suggestedVIP
			old.conflictReason = reason
		} else {
			old.suggestedVIP = ""
			old.conflictReason = ""
		}
		t.rekeyVIPLocked(old, oldVIP)
		t.sendControlLocked(old, msgPunch, makePunchPayload(old))
		if conflict && suggestedVIP != "" && old.routeMode != core.RouteUnknown && old.routeMode != core.RouteUnreachable {
			_ = t.sendVIPSuggestionLocked(old, suggestedVIP, reason)
		} else if !conflict && (wasConflicted || oldVIP != desc.VirtualIP) && len(t.peersByID) > 1 {
			t.broadcastPEXLocked(old, now)
		}
		t.mu.Unlock()
		t.notifyPeersChanged()
		return nil
	}

	if len(t.peersByID) >= maxPeersPerRoom {
		t.mu.Unlock()
		return fmt.Errorf("room peer limit reached (%d max; anti-PCDN guard)", maxPeersPerRoom)
	}

	var sc *SessionCrypto
	if t.privKey != ([32]byte{}) {
		sc, err = NewSessionCrypto(t.privKey, pub)
		if err != nil {
			t.mu.Unlock()
			return err
		}
	}
	sess := &peerSession{
		desc:           desc,
		pubKey:         pub,
		tag:            tag,
		crypto:         sc,
		reasm:          NewReassembler(),
		endpoint:       netip.AddrPortFrom(desc.StableV6, desc.Port),
		routeMode:      core.RouteUnknown,
		punchStartedAt: now,
		addedAt:        now,
		vipConflict:    conflict,
		suggestedVIP:   suggestedVIP,
		conflictReason: reason,
		pendingSelfPEX: true,
	}
	t.peersByID[desc.PeerID] = sess
	t.byTag[tag] = sess
	if !conflict && desc.VirtualIP.IsValid() {
		t.byVIP[desc.VirtualIP] = sess
	}

	t.sendControlLocked(sess, msgPunch, makePunchPayload(sess))
	if !conflict && len(t.peersByID) > 1 {
		t.broadcastPEXLocked(sess, now)
	}
	t.mu.Unlock()
	t.notifyPeersChanged()
	return nil
}

// OnPeersChanged registers a callback triggered when PEX adds/updates peers or an endpoint roams.
func (t *PureIPv6Transport) OnPeersChanged(handler func()) {
	t.mu.Lock()
	t.onPeersChg = handler
	t.mu.Unlock()
}

func (t *PureIPv6Transport) notifyPeersChanged() {
	t.mu.RLock()
	cb := t.onPeersChg
	t.mu.RUnlock()
	if cb != nil {
		go cb()
	}
}

// UpdateLocalGame updates the active game ID carried in local PEX announcements.
func (t *PureIPv6Transport) UpdateLocalGame(gameID string) {
	t.mu.Lock()
	t.localDesc.GameID = gameID
	t.mu.Unlock()
}

// AnnounceSelf pushes the local descriptor over PEX to every connected peer immediately.
func (t *PureIPv6Transport) AnnounceSelf() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.conn == nil {
		return errors.New("transport not started")
	}
	now := time.Now()
	for _, s := range t.peersByID {
		s.pendingSelfPEX = true
		if s.routeMode != core.RouteUnknown && s.routeMode != core.RouteUnreachable {
			t.sendPEXLocked(s, now, true)
		}
	}
	return nil
}

// RemovePeer removes a peer from active routing, crypto tables, and matrix cache.
func (t *PureIPv6Transport) RemovePeer(peerID string) error {
	t.mu.Lock()
	if s, ok := t.peersByID[peerID]; ok {
		delete(t.peersByID, peerID)
		delete(t.byTag, s.tag)
		if cur, ok2 := t.byVIP[s.desc.VirtualIP]; ok2 && cur == s {
			delete(t.byVIP, s.desc.VirtualIP)
		}
	}
	t.mu.Unlock()
	if t.matrix != nil {
		t.matrix.remove(peerID)
	}
	return nil
}

// TriggerPunch resets the backoff circuit breaker and immediately fires a SPI probe.
func (t *PureIPv6Transport) TriggerPunch(peerID string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	s, ok := t.peersByID[peerID]
	if !ok {
		return fmt.Errorf("peer %s not found", peerID)
	}
	s.punchStartedAt = time.Now()
	if s.routeMode == core.RouteUnreachable {
		s.routeMode = core.RouteUnknown
	}
	t.sendControlLocked(s, msgPunch, makePunchPayload(s))
	return nil
}

// PingPeer sends count encrypted probes over the peer's active IPv6 path (direct/punched/relayed)
// and computes exact RTT, jitter, packet loss, and a human-readable connectivity verdict.
func (t *PureIPv6Transport) PingPeer(ctx context.Context, peerID string, count int) (core.PeerPingReport, error) {
	if count <= 0 {
		count = 5
	}
	if count > 20 {
		count = 20
	}

	t.mu.Lock()
	s, ok := t.peersByID[peerID]
	started := t.conn != nil
	if !ok {
		t.mu.Unlock()
		return core.PeerPingReport{}, fmt.Errorf("peer %s not found", peerID)
	}
	if !started {
		t.mu.Unlock()
		return core.PeerPingReport{}, errors.New("transport not started (请先启动组网)")
	}
	if s.routeMode == core.RouteUnreachable {
		s.routeMode = core.RouteUnknown
		s.punchStartedAt = time.Now()
	}
	rep := core.PeerPingReport{
		PeerID:    s.desc.PeerID,
		PeerName:  s.desc.Name,
		VIP:       s.desc.VirtualIP.String(),
		Endpoint:  s.endpoint.String(),
		RouteMode: s.routeMode,
		Sent:      count,
	}
	t.mu.Unlock()

	rtts := make([]float64, 0, count)
	for i := 0; i < count; i++ {
		if ctx.Err() != nil {
			break
		}
		var tokBytes [8]byte
		_, _ = rand.Read(tokBytes[:])
		token := binary.BigEndian.Uint64(tokBytes[:])
		ch := make(chan time.Time, 1)

		t.pingMu.Lock()
		t.pendingPings[token] = ch
		t.pingMu.Unlock()

		t0 := time.Now()
		err := t.sendEncryptedToSession(s, msgPingProbe, PackControlWithPadding(tokBytes[:]))
		if err == nil {
			timer := time.NewTimer(900 * time.Millisecond)
			select {
			case t1 := <-ch:
				rtts = append(rtts, float64(t1.Sub(t0).Microseconds())/1000.0)
			case <-timer.C:
			case <-ctx.Done():
			}
			timer.Stop()
		}

		t.pingMu.Lock()
		delete(t.pendingPings, token)
		t.pingMu.Unlock()

		if i+1 < count && ctx.Err() == nil {
			gap := time.NewTimer(70 * time.Millisecond)
			select {
			case <-gap.C:
			case <-ctx.Done():
			}
			gap.Stop()
		}
	}

	rep.Received = len(rtts)
	if rep.Sent > 0 {
		rep.LossPct = float64(rep.Sent-rep.Received) / float64(rep.Sent) * 100.0
	}

	var sum, prev, jitterSum float64
	for idx, r := range rtts {
		if idx == 0 || r < rep.MinMs {
			rep.MinMs = r
		}
		if r > rep.MaxMs {
			rep.MaxMs = r
		}
		sum += r
		if idx > 0 {
			jitterSum += math.Abs(r - prev)
		}
		prev = r
	}
	if len(rtts) > 0 {
		rep.AvgMs = sum / float64(len(rtts))
	}
	if len(rtts) > 1 {
		rep.JitterMs = jitterSum / float64(len(rtts)-1)
	}

	t.mu.Lock()
	rep.RouteMode = s.routeMode
	rep.Endpoint = s.endpoint.String()
	if rep.Received > 0 {
		s.rttMs = rep.AvgMs
	}
	s.lossPct = rep.LossPct
	t.mu.Unlock()

	switch {
	case rep.Received == 0:
		rep.Verdict = "探针全丢包：对方未启动引擎、未互加加入码，或受双方对称 NAT 拦截"
	case rep.LossPct > 0:
		rep.Verdict = fmt.Sprintf("连通但不稳定（丢包 %.0f%% · 平均 %.1f ms）", rep.LossPct, rep.AvgMs)
	case rep.RouteMode == core.RouteDirect:
		rep.Verdict = fmt.Sprintf("IPv6 直连全通 · 平均 %.1f ms (抖动 %.1f ms)", rep.AvgMs, rep.JitterMs)
	case rep.RouteMode == core.RoutePunched:
		rep.Verdict = fmt.Sprintf("SPI 同步打洞直连 · 平均 %.1f ms (抖动 %.1f ms)", rep.AvgMs, rep.JitterMs)
	case rep.RouteMode == core.RouteRelayed:
		rep.Verdict = fmt.Sprintf("同房开放节点中继 · 平均 %.1f ms (抖动 %.1f ms)", rep.AvgMs, rep.JitterMs)
	default:
		rep.Verdict = fmt.Sprintf("互通正常 · 平均 %.1f ms (抖动 %.1f ms)", rep.AvgMs, rep.JitterMs)
	}
	return rep, nil
}

// OnInboundPacket registers the callback invoked for decrypted, reassembled IPv4 packets.
func (t *PureIPv6Transport) OnInboundPacket(handler func(srcPeerID string, srcVIP netip.Addr, ipv4Packet []byte)) {
	t.mu.Lock()
	t.onInbound = handler
	t.mu.Unlock()
}

// SendUnicast sends an IPv4 packet to the peer owning dstVIP, chunking if > MaxInnerChunk.
func (t *PureIPv6Transport) SendUnicast(dstVIP netip.Addr, ipv4Packet []byte) error {
	t.mu.RLock()
	s := t.byVIP[dstVIP]
	t.mu.RUnlock()
	if s == nil {
		return fmt.Errorf("no peer owns virtual ip %s", dstVIP)
	}
	return t.sendPacketToSession(s, ipv4Packet)
}

// SendBroadcast fans out an IPv4 packet to every active, non-conflicted peer.
func (t *PureIPv6Transport) SendBroadcast(ipv4Packet []byte) error {
	t.mu.RLock()
	sessions := make([]*peerSession, 0, len(t.peersByID))
	for _, s := range t.peersByID {
		if s.routeMode != core.RouteUnreachable && !s.vipConflict {
			sessions = append(sessions, s)
		}
	}
	t.mu.RUnlock()

	var lastErr error
	for _, s := range sessions {
		if err := t.sendPacketToSession(s, ipv4Packet); err != nil {
			lastErr = err
		}
	}
	return lastErr
}

func (t *PureIPv6Transport) sendPacketToSession(s *peerSession, ipv4Packet []byte) error {
	// Zero-copy single-chunk fast path for <= MaxInnerChunk (1170B) packets, covering
	// 100% of MSS-clamped TCP traffic and >99% of game UDP traffic with 0 heap allocations.
	if len(ipv4Packet) > 0 && len(ipv4Packet) <= MaxInnerChunk {
		return t.sendPreparedFrameToSession(s, msgData, 0x00, true, ipv4Packet)
	}
	chunks := ChunkPacket(ipv4Packet)
	if len(chunks) == 0 {
		return errors.New("packet exceeds max fragmentation size")
	}
	multiFrag := len(chunks) > 1
	for _, chunk := range chunks {
		if multiFrag && t.hub.Tap != nil {
			t.hub.Tap.AddFragmentSent()
		}
		if err := t.sendPreparedFrameToSession(s, msgData, 0, false, chunk); err != nil {
			return err
		}
	}
	return nil
}

func (t *PureIPv6Transport) sendEncryptedToSession(s *peerSession, msgType byte, plain []byte) error {
	return t.sendPreparedFrameToSession(s, msgType, 0, false, plain)
}

func (t *PureIPv6Transport) sendPreparedFrameToSession(s *peerSession, msgType byte, prefixByte byte, hasPrefix bool, payload []byte) error {
	t.mu.RLock()
	conn := t.conn
	localTag := t.localTag
	sc := s.crypto
	targetAddr := s.endpoint
	sTag := s.tag
	sPub := s.pubKey
	var relayCrypto *SessionCrypto
	var relayPub [32]byte
	var relayAddr netip.AddrPort
	if s.routeMode == core.RouteRelayed && s.relayViaID != "" {
		if relayPeer := t.peersByID[s.relayViaID]; relayPeer != nil {
			relayCrypto = relayPeer.crypto
			relayPub = relayPeer.pubKey
			relayAddr = relayPeer.endpoint
		}
	}
	t.mu.RUnlock()

	if conn == nil {
		return errors.New("transport not started")
	}
	if sc == nil {
		return errors.New("session key not ready")
	}

	innerPtr := txFramePool.Get().(*[4096]byte)
	defer txFramePool.Put(innerPtr)
	frame := SealInto(innerPtr[:0], sc, msgType, localTag, sPub, prefixByte, hasPrefix, payload)

	if relayCrypto != nil && relayAddr.IsValid() {
		outerPtr := txFramePool.Get().(*[4096]byte)
		defer txFramePool.Put(outerPtr)
		frame = SealRelayInto(outerPtr[:0], relayCrypto, localTag, relayPub, sTag, frame)
		targetAddr = relayAddr
	}

	if !targetAddr.IsValid() {
		return errors.New("peer endpoint invalid")
	}
	n, err := conn.WriteToUDPAddrPort(frame, targetAddr)
	if err == nil {
		s.recordTx(n, time.Now())
	}
	return err
}

func makePunchPayload(s *peerSession) []byte {
	var core [12]byte
	binary.BigEndian.PutUint64(core[0:8], uint64(time.Now().UnixNano()))
	s.punchSent++
	binary.BigEndian.PutUint32(core[8:12], uint32(s.punchSent))
	return PackControlWithPadding(core[:])
}

func (t *PureIPv6Transport) sendControlLocked(s *peerSession, msgType byte, paddedPayload []byte) {
	if t.conn == nil || s.crypto == nil || !s.endpoint.IsValid() {
		return
	}
	bufPtr := txFramePool.Get().(*[4096]byte)
	frame := SealInto(bufPtr[:0], s.crypto, msgType, t.localTag, s.pubKey, 0, false, paddedPayload)
	n, err := t.conn.WriteToUDPAddrPort(frame, s.endpoint)
	txFramePool.Put(bufPtr)
	now := time.Now()
	if err == nil {
		s.recordTx(n, now)
	}
	if msgType == msgPunch {
		s.lastPunchSent = now
	}
}

func pexCandidateFresh(s *peerSession, now time.Time) bool {
	if s.vipConflict {
		return false
	}
	lastSeen := s.lastSeenTime()
	if lastSeen.IsZero() {
		return !s.addedAt.IsZero() && now.Sub(s.addedAt) <= pexFreshAddedWindow
	}
	return now.Sub(lastSeen) <= pexFreshSeenWindow
}

func (t *PureIPv6Transport) pexListLocked(recipient *peerSession, now time.Time) []core.PeerDescriptor {
	list := make([]core.PeerDescriptor, 0, len(t.peersByID)+1)
	self := t.localDesc
	if t.conn != nil {
		if ua, ok := t.conn.LocalAddr().(*net.UDPAddr); ok {
			self.StableV6 = netip.AddrFrom16([16]byte(ua.IP.To16()))
			self.Port = uint16(ua.Port)
		}
	}
	list = append(list, self)
	for id, s := range t.peersByID {
		if id == recipient.desc.PeerID || !pexCandidateFresh(s, now) {
			continue
		}
		d := s.desc
		if s.endpoint.IsValid() {
			d.StableV6 = s.endpoint.Addr()
			d.Port = s.endpoint.Port()
		}
		list = append(list, d)
	}
	return list
}

func (t *PureIPv6Transport) sendPEXLocked(recipient *peerSession, now time.Time, forceSelf bool) {
	if t.conn == nil || recipient.crypto == nil || !recipient.endpoint.IsValid() {
		return
	}
	if (recipient.vipConflict && !forceSelf) || recipient.routeMode == core.RouteUnknown || recipient.routeMode == core.RouteUnreachable {
		return
	}
	var list []core.PeerDescriptor
	if recipient.vipConflict {
		// Disclose only self when forceSelf is requested for a quarantined peer (e.g. after resolving our own VIP).
		list = []core.PeerDescriptor{t.localDesc}
	} else {
		list = t.pexListLocked(recipient, now)
	}
	if len(list) <= 1 && !forceSelf {
		return
	}
	b, err := json.Marshal(list)
	if err != nil || len(b) > 8192 {
		return
	}
	if err := t.sendEncryptedLocked(recipient, msgPeerExchange, b); err == nil {
		recipient.lastPEXSent = now
		recipient.pendingSelfPEX = false
	}
}

func (t *PureIPv6Transport) broadcastPEXLocked(subject *peerSession, now time.Time) {
	if subject.vipConflict {
		return
	}
	for id, s := range t.peersByID {
		if id == subject.desc.PeerID || s.vipConflict {
			continue
		}
		if s.routeMode == core.RouteUnknown || s.routeMode == core.RouteUnreachable {
			continue
		}
		t.sendPEXLocked(s, now, false)
	}
}

func (t *PureIPv6Transport) handlePeerExchange(body []byte) {
	if len(body) == 0 || len(body) > 8192 {
		return
	}
	var list []core.PeerDescriptor
	if err := json.Unmarshal(body, &list); err != nil {
		return
	}

	changed := false
	now := time.Now()
	var promoted []*peerSession

	t.mu.Lock()
	selfID := t.localDesc.PeerID
	selfPub := t.localPub
	privKey := t.privKey

	for _, cand := range list {
		if cand.PeerID == "" || cand.PeerID == selfID {
			continue
		}
		if !cand.StableV6.IsValid() || cand.StableV6.IsUnspecified() || cand.Port == 0 || !cand.VirtualIP.IsValid() {
			continue
		}
		pubSlice, err := base64.StdEncoding.DecodeString(cand.PubKeyB64)
		if err != nil || len(pubSlice) != 32 {
			continue
		}
		var pub [32]byte
		copy(pub[:], pubSlice)
		if pub == selfPub {
			continue
		}

		newEP := netip.AddrPortFrom(cand.StableV6, cand.Port)
		if old, exists := t.peersByID[cand.PeerID]; exists {
			if old.pubKey != pub {
				continue
			}
			oldVIP := old.desc.VirtualIP
			if cand.VirtualIP != oldVIP || old.vipConflict {
				if kind, ownerID, conflict := t.vipConflictLocked(cand); conflict {
					t.log.Warn("PEX: peer virtual IP still conflicts; keeping quarantined/previous entry",
						"peer", cand.PeerID, "vip", cand.VirtualIP.String(), "conflict", kind, "owner", ownerID)
				} else {
					wasConflicted := old.vipConflict
					old.desc.VirtualIP = cand.VirtualIP
					old.desc.Name = cand.Name
					old.desc.Role = cand.Role
					old.desc.GameID = cand.GameID
					old.desc.InboundOpen = cand.InboundOpen
					old.vipConflict = false
					old.suggestedVIP = ""
					old.conflictReason = ""
					t.rekeyVIPLocked(old, oldVIP)
					changed = true
					t.log.Info("updated peer virtual IP via PEX", "peer", cand.PeerID, "old", oldVIP.String(), "new", cand.VirtualIP.String(), "cleared_conflict", wasConflicted)
					if wasConflicted || oldVIP != cand.VirtualIP {
						promoted = append(promoted, old)
					}
				}
			} else {
				if old.desc.Name != cand.Name || old.desc.Role != cand.Role || old.desc.GameID != cand.GameID || old.desc.InboundOpen != cand.InboundOpen {
					changed = true
				}
				old.desc.Name = cand.Name
				old.desc.Role = cand.Role
				old.desc.GameID = cand.GameID
				old.desc.InboundOpen = cand.InboundOpen
			}
			if (old.routeMode == core.RouteUnknown || old.routeMode == core.RouteUnreachable) && newEP != old.endpoint {
				old.endpoint = newEP
				old.desc.StableV6 = cand.StableV6
				old.desc.Port = cand.Port
				old.routeMode = core.RouteUnknown
				old.punchStartedAt = now
				t.sendControlLocked(old, msgPunch, makePunchPayload(old))
				changed = true
				t.log.Info("updated peer endpoint via PEX", "peer", cand.PeerID, "endpoint", newEP.String())
			}
			continue
		}

		if len(t.peersByID) >= maxPeersPerRoom || privKey == ([32]byte{}) {
			continue
		}
		if kind, ownerID, conflict := t.vipConflictLocked(cand); conflict {
			t.log.Warn("PEX: skipping peer with duplicate virtual IP",
				"peer", cand.PeerID, "name", cand.Name, "vip", cand.VirtualIP.String(), "conflict", kind, "owner", ownerID)
			continue
		}
		sc, err := NewSessionCrypto(privKey, pub)
		if err != nil {
			continue
		}
		tag := TagFromPubKey(pub)
		sess := &peerSession{
			desc:           cand,
			pubKey:         pub,
			tag:            tag,
			crypto:         sc,
			reasm:          NewReassembler(),
			endpoint:       newEP,
			routeMode:      core.RouteUnknown,
			punchStartedAt: now,
			addedAt:        now,
			pendingSelfPEX: true,
		}
		t.peersByID[cand.PeerID] = sess
		t.byTag[tag] = sess
		t.byVIP[cand.VirtualIP] = sess
		t.sendControlLocked(sess, msgPunch, makePunchPayload(sess))
		changed = true
		t.log.Info("discovered peer via PEX", "peer", cand.PeerID, "name", cand.Name, "endpoint", newEP.String(), "vip", cand.VirtualIP.String())
	}
	for _, p := range promoted {
		t.sendPEXLocked(p, now, true)
		t.broadcastPEXLocked(p, now)
	}
	t.mu.Unlock()

	if changed {
		t.notifyPeersChanged()
	}
}

func (t *PureIPv6Transport) readLoop(ctx context.Context, conn *net.UDPConn) {
	buf := make([]byte, 4096)
	for {
		n, ap, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		if n < wireHeaderLen+1+16 {
			continue
		}
		if ap.IsValid() {
			ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		}
		t.handleRawFrame(buf[:n], ap, false)
	}
}

func (t *PureIPv6Transport) needsFrameTransitionLocked(sess *peerSession, remoteAP netip.AddrPort, viaRelay bool, now time.Time) bool {
	roamed := !viaRelay && remoteAP.IsValid() && remoteAP != sess.endpoint
	needPromote := !viaRelay && (sess.routeMode == core.RouteUnknown || sess.routeMode == core.RouteRelayed || sess.routeMode == core.RouteUnreachable)
	needSelfPEX := sess.pendingSelfPEX && sess.routeMode != core.RouteUnknown && sess.routeMode != core.RouteUnreachable
	needVIPSuggest := sess.vipConflict && sess.suggestedVIP != "" && now.Sub(sess.lastSuggestSent) >= 6*time.Second && sess.routeMode != core.RouteUnknown && sess.routeMode != core.RouteUnreachable
	return roamed || needPromote || needSelfPEX || needVIPSuggest
}

func (t *PureIPv6Transport) applyFrameTransitionLocked(sess *peerSession, remoteAP netip.AddrPort, viaRelay bool, now time.Time) bool {
	notifyChange := false
	if !viaRelay && remoteAP.IsValid() && remoteAP != sess.endpoint {
		t.log.Info("peer endpoint roamed", "peer", sess.desc.PeerID, "old", sess.endpoint.String(), "new", remoteAP.String())
		sess.endpoint = remoteAP
		sess.desc.StableV6 = remoteAP.Addr()
		sess.desc.Port = remoteAP.Port()
		if !sess.vipConflict && len(t.peersByID) > 1 {
			for _, other := range t.peersByID {
				if other != sess && !other.vipConflict && other.routeMode != core.RouteUnknown && other.routeMode != core.RouteUnreachable && now.Sub(other.lastPEXSent) >= 2*time.Second {
					t.sendPEXLocked(other, now, false)
				}
			}
		}
		notifyChange = true
	}
	if !viaRelay && (sess.routeMode == core.RouteUnknown || sess.routeMode == core.RouteRelayed || sess.routeMode == core.RouteUnreachable) {
		if sess.desc.InboundOpen {
			sess.routeMode = core.RouteDirect
		} else {
			sess.routeMode = core.RoutePunched
		}
		sess.relayViaID = ""
		t.log.Info("peer direct path established", "peer", sess.desc.PeerID, "mode", sess.routeMode, "endpoint", sess.endpoint.String())
		if sess.vipConflict && sess.suggestedVIP != "" {
			_ = t.sendVIPSuggestionLocked(sess, sess.suggestedVIP, sess.conflictReason)
		}
		if sess.vipConflict && sess.pendingSelfPEX {
			t.sendPEXLocked(sess, now, true)
		} else if !sess.vipConflict {
			t.sendPEXLocked(sess, now, sess.pendingSelfPEX)
			if len(t.peersByID) > 1 {
				t.broadcastPEXLocked(sess, now)
			}
			if !sess.initPingRunning && t.runCtx != nil {
				sess.initPingRunning = true
				ctx := t.runCtx
				peerID := sess.desc.PeerID
				go t.probeInitialRTT(ctx, peerID)
			}
		}
		notifyChange = true
	} else {
		if sess.pendingSelfPEX && sess.routeMode != core.RouteUnknown && sess.routeMode != core.RouteUnreachable {
			t.sendPEXLocked(sess, now, true)
		}
		if sess.vipConflict && sess.suggestedVIP != "" && now.Sub(sess.lastSuggestSent) >= 6*time.Second && sess.routeMode != core.RouteUnknown && sess.routeMode != core.RouteUnreachable {
			_ = t.sendVIPSuggestionLocked(sess, sess.suggestedVIP, sess.conflictReason)
		}
	}
	return notifyChange
}

func (t *PureIPv6Transport) probeInitialRTT(ctx context.Context, peerID string) {
	defer func() {
		t.mu.Lock()
		if s, ok := t.peersByID[peerID]; ok {
			s.initPingRunning = false
		}
		t.mu.Unlock()
	}()
	timer := time.NewTimer(80 * time.Millisecond)
	select {
	case <-timer.C:
	case <-ctx.Done():
		timer.Stop()
		return
	}
	if rep, err := t.PingPeer(ctx, peerID, 2); err == nil && rep.Received > 0 {
		t.notifyPeersChanged()
	}
}

func (t *PureIPv6Transport) handleRawFrame(pkt []byte, remoteAP netip.AddrPort, viaRelay bool) {
	t.mu.RLock()
	localPub := t.localPub
	localTag := t.localTag
	cb := t.onInbound
	t.mu.RUnlock()

	senderTag, counter, aad, ct, err := UnmaskHeader(pkt, localPub)
	if err != nil {
		return
	}

	t.mu.RLock()
	sess := t.byTag[senderTag]
	t.mu.RUnlock()
	if sess == nil || sess.crypto == nil {
		return
	}

	plain, err := sess.crypto.OpenInPlace(counter, aad, ct)
	if err != nil || len(plain) < 1 {
		t.log.Debug("drop unauthenticated packet", "sender_tag", fmt.Sprintf("%x", senderTag), "err", err)
		return
	}
	msgType := plain[0]
	body := plain[1:]

	now := time.Now()
	sess.recordRx(len(pkt), now)

	t.mu.RLock()
	needSlowPath := t.needsFrameTransitionLocked(sess, remoteAP, viaRelay, now)
	t.mu.RUnlock()

	notifyChange := false
	if needSlowPath {
		t.mu.Lock()
		notifyChange = t.applyFrameTransitionLocked(sess, remoteAP, viaRelay, now)
		t.mu.Unlock()
	}

	if notifyChange {
		t.notifyPeersChanged()
	}

	switch msgType {
	case msgPunch:
		coreBytes, err := UnpackControlWithPadding(body, 12)
		if err != nil {
			return
		}
		t.mu.RLock()
		conn := t.conn
		ep := sess.endpoint
		sc := sess.crypto
		pub := sess.pubKey
		t.mu.RUnlock()
		if conn != nil && sc != nil && ep.IsValid() {
			ackPayload := PackControlWithPadding(coreBytes)
			bufPtr := txFramePool.Get().(*[4096]byte)
			ackFrame := SealInto(bufPtr[:0], sc, msgPunchAck, localTag, pub, 0, false, ackPayload)
			n, err := conn.WriteToUDPAddrPort(ackFrame, ep)
			txFramePool.Put(bufPtr)
			if err == nil {
				sess.recordTx(n, time.Now())
			}
		}
	case msgPunchAck:
		coreBytes, err := UnpackControlWithPadding(body, 12)
		if err != nil {
			return
		}
		sentNs := int64(binary.BigEndian.Uint64(coreBytes[0:8]))
		rtt := float64(time.Now().UnixNano()-sentNs) / float64(time.Millisecond)
		if rtt >= 0 && rtt < 5000 {
			t.mu.Lock()
			if rtt < 1500 {
				if sess.rttMs == 0 {
					sess.rttMs = rtt
					sess.rttVarMs = rtt / 2.0
				} else {
					diff := math.Abs(rtt - sess.rttMs)
					sess.rttVarMs = sess.rttVarMs*0.75 + diff*0.25
					sess.rttMs = sess.rttMs*0.875 + rtt*0.125
				}
			}
			sess.punchAcked++
			if sess.punchSent > 0 {
				loss := (1.0 - float64(sess.punchAcked)/float64(sess.punchSent)) * 100
				if loss < 0 {
					loss = 0
				}
				sess.lossPct = loss
			}
			t.mu.Unlock()
		}
	case msgKeepalive:
		_, _ = UnpackControlWithPadding(body, 4)
	case msgPingProbe:
		tok, err := UnpackControlWithPadding(body, 8)
		if err != nil {
			return
		}
		_ = t.sendEncryptedToSession(sess, msgPingAck, PackControlWithPadding(tok))
	case msgPingAck:
		tok, err := UnpackControlWithPadding(body, 8)
		if err != nil {
			return
		}
		token := binary.BigEndian.Uint64(tok)
		nowTs := time.Now()
		t.pingMu.Lock()
		ch := t.pendingPings[token]
		t.pingMu.Unlock()
		if ch != nil {
			select {
			case ch <- nowTs:
			default:
			}
		}
	case msgPeerExchange:
		t.handlePeerExchange(body)
	case msgMatrixRequest:
		t.handleMatrixRequest(sess, body)
	case msgMatrixAck:
	case msgMatrixReport:
		t.handleMatrixReport(sess, body)
	case msgVIPSuggest:
		t.handleVIPSuggest(sess, body)
	case msgRelayEnvelope:
		if len(body) < 8+wireHeaderLen+1+16 {
			return
		}
		var targetTag PeerTag
		copy(targetTag[:], body[0:8])
		inner := body[8:]
		if targetTag == localTag {
			t.handleRawFrame(inner, netip.AddrPort{}, true)
			return
		}
		t.mu.RLock()
		targetSess := t.byTag[targetTag]
		conn := t.conn
		peerCount := len(t.peersByID)
		var targetEP netip.AddrPort
		var targetPub [32]byte
		var targetCrypto *SessionCrypto
		if targetSess != nil {
			targetEP = targetSess.endpoint
			targetPub = targetSess.pubKey
			targetCrypto = targetSess.crypto
		}
		t.mu.RUnlock()
		// Anti-PCDN relay guard: only relay inside small authenticated room.
		if targetSess != nil && targetCrypto != nil && conn != nil && targetEP.IsValid() && peerCount <= maxRelayTargets+2 {
			fwdPtr := txFramePool.Get().(*[4096]byte)
			fwd := SealRelayInto(fwdPtr[:0], targetCrypto, localTag, targetPub, targetTag, inner)
			n, err := conn.WriteToUDPAddrPort(fwd, targetEP)
			txFramePool.Put(fwdPtr)
			if err == nil {
				targetSess.recordTx(n, time.Now())
			}
		}
	case msgData:
		full, complete, timeouts := sess.reasm.Feed(body)
		if timeouts > 0 && t.hub.Tap != nil {
			for i := 0; i < timeouts; i++ {
				t.hub.Tap.AddFragmentTimeout()
			}
		}
		if complete {
			if len(body) > 0 && body[0] == 0x01 && t.hub.Tap != nil {
				t.hub.Tap.AddFragmentReassembled()
			}
			if cb != nil {
				cb(sess.desc.PeerID, sess.desc.VirtualIP, full)
			}
		}
	}
}

func jitterMs(maxJitter int) time.Duration {
	if maxJitter <= 0 {
		return 0
	}
	var b [1]byte
	_, _ = rand.Read(b[:])
	return time.Duration(int(b[0])%maxJitter) * time.Millisecond
}

func (t *PureIPv6Transport) maintenanceLoop(ctx context.Context) {
	timer := time.NewTimer(punchTickInterval)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-timer.C:
			t.tickMaintenance(now)
			timer.Reset(punchTickInterval + jitterMs(30))
		}
	}
}

// pickBestRelayLocked selects the live InboundOpen peer (excluding excludeID) with the lowest
// measured RTT and packet loss, avoiding random Go map iteration over high-latency relays.
func (t *PureIPv6Transport) pickBestRelayLocked(excludeID string, now time.Time) string {
	bestID := ""
	bestScore := math.MaxFloat64
	for id, s := range t.peersByID {
		if id == excludeID || !s.desc.InboundOpen || s.vipConflict {
			continue
		}
		lastSeen := s.lastSeenTime()
		if lastSeen.IsZero() || now.Sub(lastSeen) >= peerLostThresh {
			continue
		}
		score := s.rttMs
		if score <= 0 {
			score = 999.0 // Unmeasured candidate loses to any measured low-RTT relay
		}
		score += s.lossPct * 20.0
		if bestID == "" || score < bestScore {
			bestID = id
			bestScore = score
		}
	}
	return bestID
}

func (t *PureIPv6Transport) emitIdleKeepaliveAndPEXLocked(s *peerSession, peerTotal int, idleThresh time.Duration, now time.Time) {
	// Suppress redundant keepalive while game traffic is actively flowing.
	if now.Sub(s.lastSentTime()) >= idleThresh {
		var nonceTag [4]byte
		_, _ = rand.Read(nonceTag[:])
		t.sendControlLocked(s, msgKeepalive, PackControlWithPadding(nonceTag[:]))
	}
	if peerTotal > 1 && now.Sub(s.lastPEXSent) >= 14*time.Second {
		t.sendPEXLocked(s, now, false)
	}
	if s.vipConflict && s.suggestedVIP != "" && now.Sub(s.lastSuggestSent) >= 8*time.Second {
		_ = t.sendVIPSuggestionLocked(s, s.suggestedVIP, s.conflictReason)
	}
}

func (t *PureIPv6Transport) switchToRelayOrRepunchLocked(s *peerSession, now time.Time, reason string) {
	if bestRelay := t.pickBestRelayLocked(s.desc.PeerID, now); bestRelay != "" {
		s.routeMode = core.RouteRelayed
		s.relayViaID = bestRelay
		s.lastReprobe = now
		t.log.Warn(reason+"; switching to best-RTT peer relay", "peer", s.desc.PeerID, "relay_via", bestRelay)
		return
	}
	s.routeMode = core.RouteUnknown
	s.relayViaID = ""
	s.punchStartedAt = now
}

func (t *PureIPv6Transport) tickMaintenance(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()

	peerTotal := len(t.peersByID)
	for _, s := range t.peersByID {
		switch s.routeMode {
		case core.RouteUnknown:
			elapsed := now.Sub(s.punchStartedAt)
			if elapsed > punchCircuitBreaker {
				if bestRelay := t.pickBestRelayLocked(s.desc.PeerID, now); bestRelay != "" {
					s.routeMode = core.RouteRelayed
					s.relayViaID = bestRelay
					s.lastReprobe = now
					t.log.Warn("punch timeout; using best-RTT open-peer relay", "peer", s.desc.PeerID, "relay_via", bestRelay)
				} else {
					s.routeMode = core.RouteUnreachable
					t.log.Warn("punch circuit breaker tripped (120s); halting probes to avoid scanner behavior", "peer", s.desc.PeerID)
				}
				continue
			}
			if elapsed > relayFallbackThresh {
				if bestRelay := t.pickBestRelayLocked(s.desc.PeerID, now); bestRelay != "" {
					s.routeMode = core.RouteRelayed
					s.relayViaID = bestRelay
					s.lastReprobe = now
					t.log.Warn("direct/punch slow; switching to best-RTT open-peer relay", "peer", s.desc.PeerID, "relay_via", bestRelay)
					continue
				}
			}
			if elapsed <= punchFastDuration {
				if s.lastPunchSent.IsZero() || now.Sub(s.lastPunchSent) >= punchFastInterval {
					t.sendControlLocked(s, msgPunch, makePunchPayload(s))
				}
			} else if elapsed <= punchBurstDuration {
				if s.lastPunchSent.IsZero() || now.Sub(s.lastPunchSent) >= punchMedInterval {
					t.sendControlLocked(s, msgPunch, makePunchPayload(s))
				}
			} else if now.Sub(s.lastSentTime()) >= punchSlowInterval {
				t.sendControlLocked(s, msgPunch, makePunchPayload(s))
			}

		case core.RoutePunched:
			t.emitIdleKeepaliveAndPEXLocked(s, peerTotal, punchKeepalive, now)
			if lastSeen := s.lastSeenTime(); !lastSeen.IsZero() && now.Sub(lastSeen) > peerLostThresh {
				t.switchToRelayOrRepunchLocked(s, now, "punched path expired")
			}

		case core.RouteDirect:
			t.emitIdleKeepaliveAndPEXLocked(s, peerTotal, steadyKeepalive, now)
			if lastSeen := s.lastSeenTime(); !lastSeen.IsZero() && now.Sub(lastSeen) > peerLostThresh {
				t.switchToRelayOrRepunchLocked(s, now, "direct path stale")
			}

		case core.RouteRelayed:
			t.emitIdleKeepaliveAndPEXLocked(s, peerTotal, steadyKeepalive, now)
			// Make-before-break recovery: probe peer's direct IPv6 endpoint periodically
			// so relayed pairs auto-upgrade back to zero-hop direct P2P when reachable.
			if s.lastReprobe.IsZero() || now.Sub(s.lastReprobe) >= relayReprobeInterval {
				s.lastReprobe = now
				t.sendControlLocked(s, msgPunch, makePunchPayload(s))
			}
			relayAlive := false
			if rp := t.peersByID[s.relayViaID]; rp != nil {
				if rSeen := rp.lastSeenTime(); !rSeen.IsZero() && now.Sub(rSeen) < peerLostThresh {
					relayAlive = true
				}
			}
			lastSeen := s.lastSeenTime()
			if !relayAlive || (!lastSeen.IsZero() && now.Sub(lastSeen) > peerLostThresh) {
				t.switchToRelayOrRepunchLocked(s, now, "relay path degraded")
			}

		case core.RouteUnreachable:
			// Circuit breaker open: stay silent until TriggerPunch or peer descriptor update.
		}
	}
}

// Peers returns current peer descriptors and telemetry snapshots.
func (t *PureIPv6Transport) Peers() []core.PeerInfo {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]core.PeerInfo, 0, len(t.peersByID))
	for _, s := range t.peersByID {
		out = append(out, core.PeerInfo{
			PeerDescriptor: s.desc,
			Telemetry: core.PeerTelemetry{
				PeerID:         s.desc.PeerID,
				RouteMode:      s.routeMode,
				RelayVia:       s.relayViaID,
				Endpoint:       s.endpoint.String(),
				RTTMs:          s.rttMs,
				RTTVarMs:       s.rttVarMs,
				LossPct:        s.lossPct,
				TxPackets:      s.txPkts.Load(),
				RxPackets:      s.rxPkts.Load(),
				TxBytes:        s.txBytes.Load(),
				RxBytes:        s.rxBytes.Load(),
				LastSeen:       s.lastSeenTime(),
				AddedAt:        s.addedAt,
				VIPConflict:    s.vipConflict,
				SuggestedVIP:   s.suggestedVIP,
				ConflictReason: s.conflictReason,
			},
		})
	}
	return out
}

// Close shuts down the UDP socket and maintenance loops while keeping cached peer list intact.
func (t *PureIPv6Transport) Close() error {
	t.mu.Lock()
	cancel := t.cancel
	readCancel := t.readCancel
	conn := t.conn
	t.cancel = nil
	t.readCancel = nil
	t.runCtx = nil
	t.conn = nil
	t.mu.Unlock()

	if readCancel != nil {
		readCancel()
	}
	if cancel != nil {
		cancel()
	}
	if conn != nil {
		return conn.Close()
	}
	return nil
}

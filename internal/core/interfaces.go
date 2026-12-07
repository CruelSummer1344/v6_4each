package core

import (
	"context"
	"net/netip"
)

// AddressProbe discovers local stable IPv6 addresses, tests outbound/port preservation,
// and detects TUN proxy / DNS hijacking conflicts.
type AddressProbe interface {
	InspectLocal(ctx context.Context, bindPort uint16) (SelfProbeReport, error)
	DetectConflicts(ctx context.Context) (ConflictReport, error)
	ResolveAAAA(ctx context.Context, host string, bypassDNS netip.Addr) ([]netip.Addr, error)
}

// FirewallProvider manages host firewall safety, peer IPv6 whitelisting, and virtual NIC Private profile.
type FirewallProvider interface {
	EnsureProtected(ctx context.Context) error
	ConfigureVirtualNIC(ctx context.Context, ifAlias string, allowUDPPorts []uint16) error
	SyncPeerWhitelist(ctx context.Context, localUDPPort uint16, peerV6s []netip.Addr) error
	Cleanup(ctx context.Context) error
	Status(ctx context.Context) (FirewallStatus, error)
}

// Signaler handles join-code encoding/decoding and optional peer-hosted room coordination (no VPS).
type Signaler interface {
	EncodeJoinCode(desc PeerDescriptor) (string, error)
	DecodeJoinCode(code string) (PeerDescriptor, error)
	StartCoordinator(ctx context.Context, bindV6 netip.Addr, port uint16, onUpdate func([]PeerDescriptor)) error
	StopCoordinator() error
}

// PeerTransport handles explicit-bind pure-IPv6 UDP sockets, AEAD session crypto,
// PMTU fragmentation/reassembly for MTU>=1500, SPI hole punching, and open-peer fallback relay.
type PeerTransport interface {
	Start(ctx context.Context, localStableV6 netip.Addr, listenPort uint16, privKey [32]byte, localDesc PeerDescriptor) error
	Rebind(ctx context.Context, newStableV6 netip.Addr, listenPort uint16) (uint16, error)
	BoundPort() uint16
	UpsertPeer(desc PeerDescriptor) error
	UpsertPeerPendingVIP(desc PeerDescriptor, suggestedVIP, reason string) error
	LocalVIPConflict(candidate netip.Addr) (ownerID string, conflict bool)
	UpdateLocalGame(gameID string)
	AnnounceSelf() error
	RemovePeer(peerID string) error
	SendUnicast(dstVIP netip.Addr, ipv4Packet []byte) error
	SendBroadcast(ipv4Packet []byte) error
	OnInboundPacket(handler func(srcPeerID string, srcVIP netip.Addr, ipv4Packet []byte))
	OnPeersChanged(handler func())
	Peers() []PeerInfo
	TriggerPunch(peerID string) error
	PingPeer(ctx context.Context, peerID string, count int) (PeerPingReport, error)
	RunMatrixTest(ctx context.Context, count int) ([]MatrixCell, error)
	MatrixSnapshot() []MatrixReport
	SendVIPSuggestion(peerID, suggestedVIP, reason string) error
	PendingVIPSuggestion() *VIPSuggestion
	ClearVIPSuggestion()
	UpdateRoutingConfig(cfg ResolvedRoutingConfig)
	Topology() TopologySnapshot
	Close() error
}

// VirtualNIC abstracts the L3 TUN adapter (WinTun in production, in-memory mock in tests/dry-run).
type VirtualNIC interface {
	Open(ctx context.Context, alias string, localPrefix netip.Prefix, mtu int, metric int) error
	ReadPacket(buf []byte) (int, error)
	WritePacket(pkt []byte) error
	Info() NICInfo
	Close() error
}

// BroadcastBridge resolves Windows single-NIC limited-broadcast (255.255.255.255) routing
// and preserves reachable virtual sender IPs for War3 / CS 1.6 / RoN.
type BroadcastBridge interface {
	Name() string
	Prepare(ctx context.Context, nic VirtualNIC, game GameProfile, conflicts ConflictReport) error
	ProcessOutbound(pkt []byte, game GameProfile, localVIP netip.Addr) (isBroadcast bool, fanout []byte, drop bool)
	PrepareInbound(pkt []byte, srcVIP netip.Addr, localVIP netip.Addr, game GameProfile) (out []byte, ok bool)
	Teardown(ctx context.Context) error
}

// NetWatcher detects network adapter / cellular IPv6 prefix changes to trigger roaming recovery.
type NetWatcher interface {
	Watch(ctx context.Context, initialV6 netip.Addr, onChange func(oldV6, newV6 netip.Addr)) error
}

// GameRepo stores declarative GameProfile definitions.
type GameRepo interface {
	List() []GameProfile
	Get(id string) (GameProfile, bool)
	Upsert(p GameProfile) error
}

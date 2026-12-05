# Architecture

v6_4Each ("v6lan" is the binary name) is a layer-3 virtual LAN over public IPv6. This document explains how the pieces fit together; see [protocol.md](protocol.md) for wire formats and [development.md](development.md) for building and testing.

## Big picture

```mermaid
flowchart TB
  subgraph Host["Host machine (Windows, admin)"]
    Game["Legacy game<br/>(IPv4 LAN broadcast)"]
    NIC["WinTun adapter<br/>v6lan · 10.66.0.0/16 · MTU 1500"]
    Engine["core.Engine<br/>room state · game rules · MSS clamp · mesh"]
    TX["transport<br/>AEAD · punch · PEX · relay · frag"]
    UI["internal/ui<br/>HTTP + SSE on 127.0.0.1:17640"]
    Probe["probe<br/>IPv6 · STUN · TUN conflicts"]
    Game <--> NIC
    NIC <--> Engine
    Engine <--> TX
    Engine --> UI
    Probe --> Engine
  end
  TX <-- "public IPv6 UDP<br/>random high port" --> Peer["Peer's transport"]
  Peer <-. "v6e:// join code<br/>(any chat app)" .-> Engine
```

Every dependency is an interface in [`internal/core/interfaces.go`](../internal/core/interfaces.go) and is injected through `core.EngineDeps`. That is what makes the engine testable on `[::1]` with `MockNIC` and `loopbackProbe` (see `cmd/v6lan/e2e_test.go`), and it is where a macOS/Linux NIC backend plugs in.

## Package map

| Package | Responsibility | Key types |
|---|---|---|
| `cmd/v6lan` | CLI entry and subcommands; constructs the Windows probe/NIC and the bridge map | `main`, `buildEngineWithStateAndDryRun` |
| `internal/core` | Contracts, room lifecycle, game switching, broadcast routing, mesh/VIP, MSS clamping, ICMP echo path tests, persistent state | `Engine`, `EngineDeps`, `RoomConfig`, `GameProfile`, `PeerInfo`, `EngineStatus` |
| `internal/transport` | Pure-IPv6 UDP transport: AEAD sessions, stepped hole punching, relay fallback, PEX, N×N matrix, PMTU fragmentation | `PureIPv6Transport`, `SessionCrypto` |
| `internal/vnic` | WinTun adapter, `MockNIC`, IPv4/UDP rewriting, multicast forwarding, `metric` & `sendto_redirect` bridges | `WinTunNIC`, `MockNIC`, `MetricWinTunBridge`, `SendtoRedirectBridge` |
| `internal/probe` | Interface enumeration, STUN port preservation, DNS bypass, proxy/TUN conflict detection (Win32 `winipcfg`, Windows-only build) | `WindowsProbe` |
| `internal/signal` | `v6e://` join-code codec (zlib + base64url JSON) | `CompactSignaler` |
| `internal/games` | Embedded declarative game profiles | `Repo` |
| `internal/ui` | Local HTTP API, SSE event stream, static web console | `Server` |
| `internal/diagtest` | Standalone IPv6 TCP+UDP echo server and client for reachability checks | `Manager` |
| `internal/obs` | slog hub, in-memory flight recorder, rotating JSONL sink, packet tap | `Hub`, `FlightRecorder`, `PacketTap` |
| `internal/icmpx` | ICMPv4 echo request/reply used by in-tunnel path tests | `Probe` |
| `internal/firewall` | `FirewallProvider` contract; currently a logging stub | `StubFirewallProvider` |
| `internal/watcher` | Detects stable-IPv6 changes (polls `AddressProbe` every 5 s) | `PollingNetWatcher` |
| `internal/relay` | Placeholder for a user-space IPv6→127.0.0.1 port-forward fallback (no admin); `Run` returns "not implemented" | `Config` |
| `hook/sendto_redirect` | Optional 32-bit IAT hook DLL (C) for games behind a proxy TUN | — |
| `android/` | Kotlin/Compose test peer implementing the same wire protocol | — |

## Room lifecycle

1. **Probe** — `Engine.RunProbe` asks `AddressProbe.InspectLocal` for the stable global IPv6 address, admin status, STUN port preservation and TUN conflicts. The UI shows this as "preflight".
2. **Start** — `Engine.Start(RoomConfig)` loads/creates the X25519 identity (`state_store.go`), opens the `VirtualNIC` with `10.66.0.0/16` + the chosen MTU, starts the transport bound to `[stableV6]:port`, selects a `BroadcastBridge`, registers a `NetWatcher`, and writes the local join code.
3. **Join** — `AddJoinCode` decodes a peer's `PeerDescriptor`, rejects self/cloned identities and double-host conflicts, then `Transport.UpsertPeer` starts the hole-punch state machine.
4. **Data path** — packets from the TUN adapter go through `processOutboundNICPacket`: broadcast/multicast → bridge; unicast → MSS clamp on SYN → `Transport.SendUnicast` (chunked ≤1170 B, sealed, sent). Inbound frames are decrypted, reassembled, rewritten (`RewriteIPv4UDP` so the game sees a real LAN source), and injected.
5. **Mesh** — peers exchange descriptors via PEX (`msgPeerExchange`), the host can suggest/auto-assign VIPs (`engine_mesh.go`), and anyone can run `RunMatrixTest` / `VnicEchoTestAll`.
6. **Roam** — when the watcher sees a new prefix, `Engine.handlePrefixChanged` calls `Transport.Rebind`, announces the new endpoint and refreshes the join code.
7. **Stop** — adapter closed, firewall cleanup, state persisted (saved peers reconnect on next start without re-exchanging codes).

## Routing modes per peer

| `PeerTelemetry.RouteMode` | Meaning | How it is reached |
|---|---|---|
| `direct` | Peer accepts inbound UDP on its global IPv6 | First `msgPunch` answered |
| `punched` | Both sides behind SPI firewalls; simultaneous sends opened the state | Stepped punch (`150 ms → 450 ms → 5 s`), `msgPunchAck` |
| `relayed` | Neither can reach the other directly; traffic goes via an open-inbound room member | `msgRelayEnvelope`; re-probed every 8 s and upgraded to direct when possible |
| `unreachable` | 120 s circuit breaker tripped | Stops probing (anti-scanner) until `TriggerPunch` |

## MTU strategy

| Layer | Value | Why |
|---|---|---|
| WinTun adapter | 1500 (default) or 1170 (`open_world` / manual) | Legacy DirectPlay titles expect a 1500 MTU |
| Tunnel chunk (`MaxInnerChunk`) | 1170 | Fits in the IPv6 minimum PMTU of 1280 with UDP + AEAD overhead, so no outer fragmentation black holes |
| TCP MSS (SYN / SYN-ACK) | 1116 | `1170 − 20 (IP) − 32 (TCP + timestamps)` rounded down to a 4-byte boundary; a full-size TCP segment then never needs two chunks |

## Observability

`obs.Hub` is created once in `main` and handed to every component. It provides:

- a `slog.Logger` per component (`hub.Component("transport")`),
- a ring-buffer **flight recorder** dumped on demand,
- a rotating JSONL file sink under `logs/` (never shipped in releases), and
- a **packet tap** that mirrors every TUN in/out and tunnel in/out frame for the UI's packet view.

## Platform boundary

The repository is a **Windows application** today: `cmd/v6lan/main.go` builds with `probe.WindowsProbe` and `vnic.WinTunNIC`, and `internal/probe` / `wintun_windows.go` carry `//go:build windows`. The following packages have **no** OS-specific imports and are meant to be reused verbatim by ports:

`internal/transport` (only `sockopt_windows.go` is tagged; `sockopt_other.go` is a no-op stub), `internal/signal`, `internal/core`, `internal/obs`, `internal/icmpx`, `internal/games`, `internal/ui`, `internal/diagtest`.

A macOS (`utun`) or Linux (TUN) port therefore needs: a `core.VirtualNIC` implementation, a `core.AddressProbe` implementation (or a thin one — `engine_test.go`'s `loopbackProbe` is a 20-line example), and a different `buildEngineForState` — ideally behind a `//go:build` tag so `main` keeps building for Windows. Ports are developed on separate branches; see [CONTRIBUTING.md › Platform ports](../CONTRIBUTING.md#platform-ports).

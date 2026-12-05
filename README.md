# v6_4Each

V6_4Each 是一个基于 Go 的纯 IPv6 异地局域网联机工具：无需服务器，加密 P2P 直连，并适配只支持 IPv4 的经典 PC 游戏。

**Serverless IPv6 virtual LAN for legacy PC games** — host a LAN game, share a `v6e://` join code, and play together over the public IPv6 internet. No VPN account, no relay server, no port forwarding.

> 没有公网 IPv4、没有服务器、不想开会员 —— 只要双方有 IPv6，就能让只会「局域网广播」的老游戏以为彼此坐在同一个机房里。

[![Go](https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Platform](https://img.shields.io/badge/Windows-10%20%7C%2011%20x64-0078D6?logo=windows11&logoColor=white)](#platform-status)
[![Android](https://img.shields.io/badge/Android-test%20peer-3DDC84?logo=android&logoColor=white)](android/)
[![macOS / Linux](https://img.shields.io/badge/macOS%20%7C%20Linux-planned-lightgrey?logo=apple)](#platform-status)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![WinTun](https://img.shields.io/badge/WinTun-0.14.1%20bundled-8B1A1A)](docs/wintun.md)

---

## Why

Classic LAN titles — Warcraft III, CS 1.6, Rise of Nations, Red Alert 2, Age of Empires, Minecraft Java "Open to LAN" — discover hosts by spraying UDP broadcast / multicast packets across `255.255.255.255`. That works in an internet café and nowhere else.

The usual workarounds are a hosted VPN (Radmin / Hamachi / ZeroTier / Tailscale) or a rented VPS relay, which means an account, a subscription cap, or a hop through a third party.

**v6_4Each takes a different route:** residential ISPs in many regions now hand out public IPv6 to every household, and home routers are *stateful* firewalls — inbound is dropped, but once both sides send a packet to each other's `<global-v6>:<port>`, the SPI state lets traffic through in both directions. v6_4Each turns that into an encrypted L3 virtual NIC so old games never know they are not on the same switch.

```mermaid
flowchart LR
  subgraph PC-A["Host PC · 10.66.0.1"]
    G1["War3 / CS 1.6 / RoN"] --> T1["WinTun v6lan (MTU 1500)"]
    T1 --> E1["v6lan engine<br/>MSS clamp · broadcast bridge"]
  end
  subgraph PC-B["Peer PC · 10.66.0.2"]
    G2["Game client"] --> T2["WinTun v6lan"]
    E2["v6lan engine"] --> T2
  end
  E1 -- "X25519 · AES-256-GCM<br/>public IPv6 UDP · hole-punched" --> E2
```

## Features

- **Pure IPv6 peer-to-peer** — no signaling server, no relay VPS, no account. Peers are exchanged with a compact `v6e://` join code (zlib + base64url JSON of your public key, IPv6 address, port and virtual IP).
- **SPI hole punching** — stepped fast punch (`150 ms → 450 ms → 5 s`) with a 120 s circuit breaker. Falls back to relaying through an open-inbound room member (`RouteRelayed`) when both ends are behind symmetric NAT, and transparently upgrades back to direct once the direct path comes up (make-before-break).
- **Encrypted by default** — X25519 ECDH → directional AES-256-GCM, 64-packet sliding-window replay protection, and a 24-byte randomised header with no magic bytes so the tunnel does not advertise itself on the wire.
- **Real virtual NIC** — WinTun L3 adapter with IPv4/UDP checksum rewrite, directed-broadcast handling, and Minecraft Java `224.0.2.60:4445` multicast discovery forwarding.
- **Game-aware profiles** — declarative rules per title (discovery ports, MTU, broadcast direction, subnet mask), plus a generic mode that forwards all non-noise UDP broadcasts and lets you add custom ports.
- **Zero-tuning MTU strategy** — adapter stays at a game-friendly `1500`, the tunnel splits payloads at `1170 B` (safe inside the IPv6 `1280` minimum PMTU), and TCP `MSS` is clamped to `1116` on SYN so TCP games never double-fragment.
- **Mesh with PEX** — add everyone on the host; peers discover each other automatically. Includes VIP conflict detection, host-driven auto IP reassignment, an N×N connectivity matrix, and in-tunnel ICMP echo path tests.
- **Web UI, no install** — a local-only web console at `http://127.0.0.1:17640` (opened as an app window) with live telemetry, preflight diagnostics, a built-in IPv6 TCP/UDP test server, and log/packet taps.
- **Survives network changes** — polling watcher detects IPv6 prefix drift (hotspot / redial) and rebinds the transport without dropping the room.
- **Android test peer** — `android/` ships a Kotlin client that speaks the same wire protocol, so a phone on 4G/5G can join a room as a cross-carrier test peer without root or VpnService.

## Platform status

Releases are **per-platform**: one artifact per supported target (see **Releases** on the GitHub page). The transport, crypto, signalling, mesh and UI packages are plain Go with no OS-specific imports; the virtual-NIC and interface-enumeration layers are Windows-only today.

| Platform | Status | Artifact |
|---|---|---|
| **Windows 10/11 x64** | ✅ Working (WinTun adapter) | `v6lan-<ver>-win64.zip` — `v6lan.exe` (UAC-aware) + official `wintun.dll` |
| **Android** | 🧪 Test peer (`android/`, Kotlin) — joins rooms, punches, pings; **no TUN**, so Android games cannot play through it yet | `v6Tester-<ver>-debug.apk` |
| **macOS** | 🗓 Planned (`utun` backend) | — |
| **Linux** | 🗓 Planned (TUN backend) | — |

macOS / Linux work is expected to happen on separate branches (`darwin`/`linux` NIC backends behind `//go:build` tags); the `core.VirtualNIC` and `core.AddressProbe` interfaces in [`internal/core/interfaces.go`](internal/core/interfaces.go) are the extension points. Open an issue first if you want to take one on.

## Requirements

| | |
|---|---|
| OS | Windows 10 / 11 **x64** (WinTun driver) |
| Admin | **Required** to create the virtual adapter (not for `-dry-run`) |
| Network | Global unicast IPv6 on **both** ends (check with `v6lan probe`) |
| Runtime | `wintun.dll` — bundled at `drivers/wintun.dll`, must sit next to `v6lan.exe` or in `./drivers/` (see [docs/wintun.md](docs/wintun.md)) |
| Build | Go 1.26+, Git. Android: JDK 17, Android SDK 35 |

## Requirements

| | |
|---|---|
| OS | Windows 10 / 11 **x64** for real play; macOS/Linux build in dry-run mode only (see above) |
| Admin | **Required** on Windows to create the virtual adapter (not for `-dry-run`) |
| Network | Global unicast IPv6 on **both** ends (check with `v6lan probe`) |
| Runtime | `wintun.dll` — bundled at `drivers/wintun.dll`, must sit next to `v6lan.exe` or in `./drivers/` (see [docs/wintun.md](docs/wintun.md)) |
| Build | Go 1.26+, Git. Android: JDK 17, Android SDK 35 |

## Quick start

### 1. Build

```powershell
git clone https://github.com/Idealist-7/v6_4each.git
cd v6_4Each
go build -o v6lan.exe ./cmd/v6lan          # drivers\wintun.dll is already in the repo
```

Or grab `v6lan-<ver>-win64.zip` from **Releases** — prebuilt `v6lan.exe` + `wintun.dll`. The Android test peer APK is built from `android/`.

### 2. Run it

```powershell
.\v6lan.exe
```

Double-clicking is enough: the release exe carries an embedded manifest (`requireAdministrator`), so Windows shows the UAC prompt and the WinTun adapter can be created. The console opens at `http://127.0.0.1:17640`.

> A plain `go build` does **not** embed the manifest (it is added by `scripts/build-release.ps1` / the release workflow via `mt.exe`). If you built it yourself, right-click → *Run as administrator*, or run `scripts\embed-manifest.ps1` on your exe.

No admin rights or just testing connectivity? `.\v6lan.exe ui -dry-run` runs the whole UI, signaling and connectivity tests with an in-memory NIC.

### 3. Host & join

1. **Host** keeps the default *create room · host* role → virtual IP `10.66.0.1`. **Peers** switch to *join room · teammate* → `10.66.0.2`, `.3`, …
2. Pick the game profile (or *generic LAN*), click **Start**.
3. Copy your **`v6e://…`** join code and send it to your friends (any chat app). Paste theirs into the input and press Enter.
4. When the peer card shows **direct P2P** or **SPI punched**, open the game → LAN → the host's room is listed. Everyone's LAN IP is the `10.66.0.x` shown in the UI.

> **3+ players:** the host adds everyone; PEX introduces the teammates to each other automatically. If two peers collide on `10.66.0.2`, the host clicks **auto-assign IP** and the affected peer confirms the yellow banner — no new codes needed.

## Command-line usage

```
v6lan [ui|probe|host|join|test-server|test-peer]
```

| Subcommand | Purpose |
|---|---|
| `ui` *(default)* | Web console. `-addr 127.0.0.1:17640` `-dry-run` `-no-open` `-state <path>` |
| `probe` | Print a JSON readiness report: global IPv6, STUN port preservation, TUN/proxy conflicts. `-port 0` |
| `host` / `join` | Headless room. `-name` `-vip` `-port 0` `-game <id>` `-bridge auto\|metric\|sendto_redirect` `-peer <v6e://…>` `-dry-run` `-state` |
| `test-server` | Standalone IPv6 TCP+UDP echo server for checking inbound reachability. `-port` `-vip` `-loopback` |
| `test-peer` | Probe a `test-server` endpoint. `-target [2408:…]:38800` `-count 6` |

Node identity (X25519 key, port, cached peers) is persisted at `%AppData%\v6_4Each\v6lan_state.json` — never ship that file to anyone; use **Reset keys** in the UI to regenerate.

## How it works

```
Game ──IPv4──▶ WinTun "v6lan" (10.66.0.0/16, MTU 1500)
                   │
                   ├─ 255.255.255.255 / 224.0.2.60 ──▶ BroadcastBridge (metric | sendto_redirect) ──▶ all peers
                   └─ unicast 10.66.x.y ──▶ MSS clamp (SYN) ──▶ chunk ≤1170B ──▶ AES-256-GCM ──▶ public IPv6 UDP
```

| Package | Role |
|---|---|
| `cmd/v6lan` | Entry point, subcommands, default state path |
| `internal/core` | Interfaces, room state machine, game switching, mesh/VIP logic, MSS clamping |
| `internal/transport` | IPv6 UDP transport, AEAD sessions, hole punching, relay fallback, PEX, matrix, fragmentation |
| `internal/vnic` | WinTun adapter, mock NIC, packet rewriting, broadcast bridges |
| `internal/probe` | IPv6 enumeration, STUN port-preservation, proxy/TUN conflict detection |
| `internal/signal` | `v6e://` join-code codec |
| `internal/games` | Embedded game profiles (`profiles.json`) |
| `internal/ui` | Local HTTP API + SSE + static web console |
| `internal/diagtest` | IPv6 TCP/UDP test server & client |
| `internal/obs` | slog hub, flight recorder, rotating JSONL, packet tap |
| `internal/icmpx` | ICMPv4 echo over the virtual network |
| `internal/firewall`, `internal/watcher`, `internal/relay` | Firewall stub, IPv6 change watcher, placeholder user-space relay |
| `hook/sendto_redirect` | Optional 32-bit IAT hook DLL source for games behind a proxy TUN |
| `android/` | Kotlin/Compose test peer implementing the same wire protocol |

Deeper material lives in [`docs/`](docs/): [architecture](docs/architecture.md), [wire protocol & crypto](docs/protocol.md), [game profiles](docs/game-profiles.md), [troubleshooting](docs/troubleshooting.md), [development guide](docs/development.md), [WinTun](docs/wintun.md).

## Supported games

| Profile | Titles | Notes |
|---|---|---|
| `war3_124e` | Warcraft III 1.24e | UDP 6112 bidirectional broadcast |
| `cs16_p47` | Counter-Strike 1.6 (protocol 47) | UDP 27015–27020; everyone on `10.66.0.0/16` |
| `ron_tp` | Rise of Nations: Thrones & Patriots (DirectPlay 8) | UDP 34987, MTU 1500 — **start v6lan before the game** |
| `open_world` | Minecraft Java/Bedrock, Palworld, VC:MP, dedicated servers | MTU 1170, MC multicast discovery, direct `10.66.0.1:port` |
| `generic_lan` | Red Alert 2, AoE, StarCraft, L4D, … | All non-noise UDP broadcasts + multicast, custom ports |

Details and per-game gotchas: [docs/game-profiles.md](docs/game-profiles.md).

## Development

```powershell
go test -count=1 -race ./...                                        # full suite
go test -run=^$ -bench=SendUnicast -benchtime=1s ./internal/transport
go vet ./...
```

Code is plain Go with no CGO for the main binary. Everything is wired through the interfaces in `internal/core/interfaces.go`. See [docs/development.md](docs/development.md) and [CONTRIBUTING.md](CONTRIBUTING.md).

### Known limitations

- **Windows x64 only** for the virtual NIC. The transport, signaling and mesh code are portable; macOS (`utun`) / Linux (TUN) backends are planned on separate branches.
- **IPv6 mandatory.** If your ISP is IPv4-only you need a different tool. `v6lan probe` tells you in one command.
- The firewall provider is a **stub** — it will not add Windows Firewall rules or set the adapter to *Private*. See [troubleshooting](docs/troubleshooting.md) if inbound UDP is blocked.
- `StartCoordinator` (host-run HTTP signaling) is not implemented; rooms bootstrap via `v6e://` codes and PEX. `internal/relay` (user-space port-forward fallback without admin) is a placeholder.
- The `sendto_redirect` hook DLL is source-only and patches only modules loaded at process start.
- The Android app is a test peer, not a playable client (no `VpnService`/TUN).
- The Android app is a test peer, not a playable client (no `VpnService`/TUN).

## Security notes

- Every data frame is encrypted and authenticated per peer; the header carries no magic bytes and the sender tag/counter are XOR-masked with a per-packet salt. Replay is rejected via a 64-packet window.
- Join codes reveal your public IPv6 address and UDP port to whoever you share them with — treat them like an address, share them over a private channel, and **reset keys** if you leak one.
- The web UI binds to `127.0.0.1` only and has no authentication; do not expose it with `-addr 0.0.0.0`.
- Windows Firewall: see `docs/troubleshooting.md` for the one-liner that sets the adapter to *Private*.

## License

MIT © 2026 Idealist-7 — see [LICENSE](LICENSE).

Third-party components keep their own licences:

- **WinTun** — `drivers/wintun.dll` (0.14.1, x64) is the unmodified, WireGuard-signed binary from [wintun.net](https://wintun.net/), redistributed under its *Prebuilt Binaries License*: see [`drivers/wintun-LICENSE.txt`](drivers/wintun-LICENSE.txt). Do not modify or re-sign it.
- **Go modules** — `golang.org/x/*`, `golang.zx2c4.com/wintun`, `golang.zx2c4.com/wireguard/windows/tunnel/winipcfg` (Apache-2.0); see `go.sum`.
- **Android** — Tink, AndroidX, kotlinx.* (Apache-2.0).

---

<sub>Not affiliated with any game publisher. Game titles are trademarks of their respective owners and are used for identification only.</sub>

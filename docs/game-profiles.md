# Game profiles

Games are described declaratively in [`internal/games/profiles.json`](../internal/games/profiles.json) (embedded into the binary). The engine reads `discovery_ports`, `broadcast_all_ports`, `allow_multicast`, `virtual_mtu`, `requires_mtu_1500`, `broadcast_direction` and `min_subnet_prefix` to decide what to forward and which adapter MTU to use. Custom ports for *generic LAN* mode can be added at runtime through the UI (`ConfigureGenericGame`) and are synced to the room via PEX.

All players in a room should select the **same profile**; the web UI shows a "rule mismatch" banner with a one-click sync when they differ.

## Built-in profiles

| ID | Title | Discovery | Broadcast | MTU | Notes |
|---|---|---|---|---|---|
| `war3_124e` | Warcraft III: The Frozen Throne **1.24e** | UDP **6112** | bidirectional | 1500 | Host emits a `F7 30` game-info broadcast every ~5 s. Wait 5–8 s on the LAN screen. Same `Game.dll` version on every machine. |
| `cs16_p47` | Counter-Strike 1.6 (Half-Life 1.1.2.5, **protocol 47**, build 3262) | UDP **27015–27020** | client → host | 1500 | `sv_lan 1` requires the first two IP octets to match ⇒ everyone on `10.66.0.0/16`. Clients only send the discovery broadcast when *Refresh* is clicked: start the server first, then refresh. |
| `ron_tp` | Rise of Nations: Thrones & Patriots (DirectPlay 8) | UDP **34987** | bidirectional per NIC | **1500 (required)** | DP8 enumerates adapters at process start and sends ~1.4 KB frames. **Start v6lan (adapter created) before launching the game**, or the `v6lan` NIC is never bound. |
| `open_world` | Minecraft Java/Bedrock, Palworld, VC:MP, dedicated servers | UDP **4445** (MC multicast `224.0.2.60:4445`) | bidirectional | **1170** | Lower MTU to avoid fragmentation for large UDP; MC "Open to LAN" discovery is forwarded and rewritten to the host's `localVIP`. Palworld (UDP 8211), VC:MP (UDP 5192) and MC can also be joined directly via `10.66.0.1:<port>`. |
| `generic_lan` | Red Alert 2, Age of Empires I/II, StarCraft, Left 4 Dead, … | **all non-noise UDP broadcasts** + multicast | bidirectional | 1500 | Forwards every broadcast except OS noise (DHCP 67/68, NetBIOS 137–139, DHCPv6 546/547, SSDP 1900, WSD 3702, mDNS 5353, LLMNR 5355). Add custom ports in the UI if a game is not discovered. |

## Broadcast direction

| Value | Meaning |
|---|---|
| `client_to_host` | Only clients' discovery broadcasts are forwarded to the host (CS 1.6: the server browser expects this) |
| `bidirectional` | Discovery broadcasts are forwarded to every peer |
| `bidirectional_per_nic` | Like `bidirectional`, plus the bridge deduplicates per source NIC (DirectPlay 8 sends once per adapter) |

## Limited broadcast vs. directed broadcast

Games send discovery to `255.255.255.255`. Windows routes that out of the interface with the **lowest IPv4 metric that owns a default route** — normally the real NIC, but a proxy/accelerator TUN (FlClash, Mihomo, v2rayN, UU, LeiGod…) with metric 0/1 will capture it instead. Two bridges handle this:

| Bridge | How | When |
|---|---|---|
| `metric` | Give `v6lan` a competitive interface metric; the engine rewrites `255.255.255.255` from the TUN to every peer and rewrites inbound to the game as a real LAN broadcast | Default; no injection |
| `sendto_redirect` | For games that **also** listen on `0.0.0.0`, the optional [`hook/sendto_redirect`](../hook/sendto_redirect) DLL rewrites their `sendto(255.255.255.255:6112/27015-27020/34987)` to the directed broadcast `10.66.255.255`, which bypasses the competing TUN | When a low-metric TUN cannot be paused |

> Even without any bridge, **Direct IP connect** (`10.66.0.1:<port>`) always works because unicast is never subject to broadcast routing.

## MTU modes (`RoomConfig.MTUMode`)

| Mode | Adapter MTU | Use |
|---|---|---|
| `auto` *(default)* | Profile's `virtual_mtu`, else 1500 | Recommended. TCP is MSS-clamped to 1116 regardless, so TCP games never double-fragment at 1500. |
| `1500` | 1500 | Legacy DirectPlay titles that check for a 1500 MTU |
| `1170` | 1170 | Pure-UDP games that send many 1200–1480 B datagrams and show stutter from fragmentation |

## Adding a profile

1. Add an entry to `internal/games/profiles.json` (`id`, `name`, `version_hint`, `discovery_ports`, `broadcast_direction`, `min_subnet_prefix`, `bind_mode`, `pre_launch_hint`, optional `virtual_mtu` / `requires_mtu_1500` / `allow_multicast` / `executable_hint`).
2. Run `go test ./...` (the repo parses the embedded JSON on construction).
3. Open a PR with the game name, version and the capture that showed the discovery port(s).

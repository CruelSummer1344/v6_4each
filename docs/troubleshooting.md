# Troubleshooting

Run `v6lan probe` (or the **preflight** page in the UI) first — it answers 80 % of the questions below in one JSON blob: admin?, global IPv6?, stable address?, STUN port preserved?, TUN conflict?

## "Create WinTun adapter denied" / "wintun.dll not found"

- **Denied**: the process is not elevated. The **release** exe carries an embedded `requireAdministrator` manifest and prompts automatically; an exe you built with plain `go build` does not — right-click → *Run as administrator*, or run `scripts\embed-manifest.ps1` on it (see [development.md](development.md)).
- **Not found**: `wintun.dll` must sit next to `v6lan.exe` or in `.\drivers\`. The release zip ships it in `drivers\`; keep the folder layout.

## "The room list in the game is empty" but the UI shows *direct / punched*

| Check | Fix |
|---|---|
| Same profile on every machine? | Yellow **rule mismatch** banner → *sync rules*, or switch everyone to *generic LAN*. |
| Dry-run off? | Real play needs the `v6lan` adapter: diagnostics must show `WinTun running`, not `MockNIC`. |
| Windows Firewall classifies `v6lan` as **Public** | Adapters without a default gateway land in *Public*, which drops inbound. Run as admin: `Set-NetConnectionProfile -InterfaceAlias "v6lan" -NetworkCategory Private` (the firewall provider is a stub — see [development.md](development.md) "Help wanted"). |
| A proxy/accelerator TUN with metric ≤ `v6lan` | Pause it, or choose `sendto_redirect`, or connect via **Direct IP** `10.66.0.1:<port>`. |
| Rise of Nations | Start v6lan **before** the game (DP8 binds adapters at launch). |
| CS 1.6 | Everyone on `10.66.0.0/16`, same protocol (47); start the server, *then* click Refresh. |

Open **Logs → TAP packets** in the UI: you should see `TAP-OUT` when the game broadcasts and `TAP-IN` on the other machine when it is injected.

## Peer stays in "handshaking" or "circuit breaker sleeping"

1. Both sides: preflight must show a **stable global IPv6** and **STUN port preserved**.
2. Click **sync punch** on the peer card (both sides send simultaneously → opens SPI state).
3. Check that Windows Firewall / third-party AV is not blocking `v6lan.exe` UDP.
4. Carrier-grade NAT (both sides non-preserved ports, no open inbound) ⇒ a third member with open inbound is needed for `relayed`.
5. Check **Logs → route** for the route mode and `last seen`.

## "Node identity conflict" / "this is your own join code"

You pasted your own code, or two machines share a `v6lan_state.json`. **Never copy `%AppData%\v6_4Each\v6lan_state.json` between PCs** — it contains the private key. On the affected machine: *Settings → reset keys / clear cache*, restart, exchange fresh codes.

## "Both players are the host" / virtual IP conflict

One room has exactly one host (`10.66.0.1`). Teammates switch to *join room* (`10.66.0.2`, `.3`, …). If two teammates collided on `10.66.0.2`, the host clicks **auto-assign IP**; the affected peer confirms the banner (*apply & restart*) — no new codes needed.

## `Test-NetConnection` to the peer fails but the tunnel works

Expected. Home routers drop **unsolicited** inbound but allow traffic once SPI state exists. `test-server` is only meaningful when the target has open inbound (e.g. a phone on 5G, or after a hole punch). Use **全员互通测试 / matrix** instead.

## The tunnel works but there is stutter / periodic freezes

- Switch the profile to `open_world` or set MTU `1170` for pure-UDP games sending >1170 B datagrams.
- Check the peer card for loss; wired > Wi-Fi for RTS titles.
- `Logs → packet tap` will show `fragment` reassembly timeouts if fragments are being lost.

## IPv6 prefix changes (hotspot, redial, Wi-Fi ↔ Ethernet)

The watcher polls every 5 s; on change the transport rebinds, announces the new endpoint and refreshes your join code. Peers that have you saved will follow the announcement; new peers need the new code.

## Antivirus flags `sendto_redirect32.dll`

The default `metric` mode injects nothing. The hook DLL is **not shipped**; if you build and inject it yourself, add it to your AV whitelist.

## DNS hijack (fake-IP) breaks AAAA lookups

`probe.ResolveAAAA` and the STUN probe use IPv6 **literals** (`2400:3200::1`, `2606:4700:49::`) precisely to bypass this. Don't use hostnames when reasoning about reachability.

## Where things live

| What | Where |
|---|---|
| Node identity + saved peers | `%AppData%\v6_4Each\v6lan_state.json` (private key — never share) |
| Logs | `logs\` next to the working directory (rotating JSONL) |
| UI | `http://127.0.0.1:17640` |
| Adapter | `v6lan`, `10.66.0.0/16`, MTU 1500/1170 |

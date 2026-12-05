# Development guide

## Prerequisites

| Tool | Version | Notes |
|---|---|---|
| Go | 1.26+ | `go.mod` declares `go 1.26.0` |
| Git | any | |
| Windows 10/11 x64 | — | Required: the WinTun adapter and `internal/probe` are Windows-only |
| `golangci-lint` | latest | optional, CI runs it |
| JDK 17 + Android SDK 35 | — | only for `android/` |

No CGO is needed for the main binary. Dependencies are intentionally few: `golang.org/x/crypto`, `golang.org/x/sys`, `golang.zx2c4.com/wintun`, `golang.zx2c4.com/wireguard/windows/tunnel/winipcfg`.

## Build & run

```powershell
go build -o v6lan.exe .\cmd\v6lan        # debug
.\v6lan.exe ui -dry-run                   # UI + signaling + connectivity, no admin, no driver
.\v6lan.exe                               # real adapter (run as admin)
```

Release packaging (tests → build → embed UAC manifest → zip with the bundled WinTun): `powershell -ExecutionPolicy Bypass -File scripts\build-release.ps1 -Version 0.1.0`.

> `go build` alone yields an exe **without** the `requireAdministrator` manifest (the Go toolchain only auto-embeds `.syso` resources, not `.manifest`). `cmd/v6lan/v6lan.manifest` is attached by `scripts/embed-manifest.ps1` (Windows SDK `mt.exe`) during release packaging. For a dev build just run it from an elevated shell or use `-dry-run`.

## Test

```powershell
go test -count=1 -race ./...                                        # full suite (what CI runs)
go test -count=1 -race -run TestEndToEnd ./cmd/v6lan                # two full engines over [::1]
go test -run=^$ -bench=SendUnicast -benchtime=1s ./internal/transport
go vet ./...
```

> The tree is not uniformly `gofmt`-clean. Format the files you touch; please don't reformat untouched ones in the same PR.

### What the suite covers

| Package | Highlights |
|---|---|
| `cmd/v6lan` | `TestEndToEndTwoEnginesOverIPv6Loopback` (CS 1.6, War3, RoN 1440 B frames through two real engines), persistence + PEX + rebind, ICMP echo over the virtual network, duplicate-VIP auto resolution, `TestEndToEndTCPMSSClampingOverTunnel` (MSS 1460 → 1116) |
| `internal/core` | lifecycle & conflict-driven bridge selection, dynamic dry-run, cloned-identity vs self join code, dual-host rejection, `ResolveVirtualMTU`, `ClampIPv4TCPMSS` |
| `internal/transport` | `TestSealIntoAndOpenInPlaceWireCompat`, `TestSelfHealingRoutingAndBestRelaySelection`, quarantine/VIP re-evaluation, `TestPunchAckRejectsStartupRTTOutlier`, PEX / matrix / MTU-1500 loopback |
| `internal/vnic` | broadcast rewriting, `MockNIC` reopen lifecycle, `TestMinecraftMulticastDiscoveryBridge` |
| `internal/signal`, `icmpx`, `obs`, `probe`, `ui`, `diagtest` | codec round-trips, ICMP probes, flight recorder, read-only Windows probe, HTTP handlers, TCP6/UDP6 echo |
| `android/` | `GoInteropTest` (byte-exact against `ref_vectors.json` produced by Go), `MeshProtocolTest`, `PunchSessionStateTest` |

`android/app/src/test/resources/ref_vectors.json` was produced by an ad-hoc `go run` program using `internal/transport` (`SealFrame` / `PackControlWithPadding` / `NewSessionCrypto`) and `internal/signal` (`EncodeJoinCode`). If you change the wire format, regenerate it with the same calls and make `GoInteropTest.kt` pass — a checked-in `cmd/genrefvectors` for this is a welcome contribution.

### Benchmark reference (i7-12650H, Windows 11, `-race` suite green)

| `BenchmarkTransportSendUnicast` | ns/op | MB/s | B/op | allocs/op |
|---|---|---|---|---|
| 1170 B (single chunk, zero-copy in-place AEAD) | 5 429 | 215.5 | 1 316 | 3 |
| 1480 B (fragmented) | 11 430 | 129.5 | 5 314 | 11 |

## Manual test plan

1. **Single machine, dry run** — `.\v6lan.exe ui -dry-run`; second instance with `-addr 127.0.0.1:17641 -state node2.json`. Exchange codes → *direct*; run preflight, path test, matrix.
2. **Cross-network with a phone** — `android/` app on **4G/5G with Wi-Fi off**; exchange codes with the PC; confirm *SPI punched*; run *all ping* and the matrix.
3. **Two Windows PCs, real adapter** — release exe (UAC prompt) or an elevated shell on both; set `v6lan` to *Private*; per-game checks from [game-profiles.md](game-profiles.md).
4. **Roaming** — switch the phone between Wi-Fi and cellular; verify the endpoint updates and the session survives.

> Same-LAN tests are misleading: both machines on one router never traverse the SPI firewalls the tool exists to cross.

## Code conventions

- Everything crosses `internal/core/interfaces.go`; platform-specific code stays in `//go:build windows` files (`probe.go`, `wintun_windows.go`, `sockopt_windows.go`). Keep the portable packages OS-free — they are what a macOS/Linux port reuses.
- Inject `*obs.Hub` and log with `hub.Component("name")`; state transitions must leave a trace.
- Bind every outbound IPv6 socket explicitly to the stable address; pick ports from the high pool; never loop probes endlessly (anti-scanner circuit breakers).
- Every new module ships with `-race`-clean tests.
- UI assets in `internal/ui/assets` are plain DOM, no inline styles, no build step.
- A few comments in `internal/firewall`, `internal/watcher`, `internal/relay`, `internal/signal` refer to a historical hand-off document that is no longer in the tree; they describe work that is still open (see *Help wanted*).

## Help wanted

| Area | Status | Where |
|---|---|---|
| Windows Firewall provider (`HNetCfg.FwPolicy2`, set adapter to *Private*, peer whitelist rules) | stub | `internal/firewall` |
| Win32 `NotifyUnicastIpAddressChange` watcher | 5 s polling | `internal/watcher` |
| Host-run signaling coordinator (`StartCoordinator`) | not implemented; `v6e://` + PEX cover the flow | `internal/signal` |
| `sendto_redirect` DLL: `LoadLibrary*` IAT hook + dynamic port sync | source only, initial modules only | `hook/sendto_redirect` |
| User-space IPv6→127.0.0.1 port-forward fallback (no admin) | placeholder (`Run` returns an error) | `internal/relay` |
| **macOS `utun`** and **Linux TUN** NIC backends | separate branch; needs `core.VirtualNIC` + `core.AddressProbe` | `internal/vnic`, `cmd/v6lan` |
| Full Android client (not just the test peer) | test peer only | `android/` |
| `cmd/genrefvectors` for Android interop vectors | ad-hoc | — |

See [CONTRIBUTING.md](../CONTRIBUTING.md) for the PR workflow.

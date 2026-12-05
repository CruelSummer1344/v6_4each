# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Open-source repository layout: README, `docs/` (architecture, protocol, game profiles, troubleshooting, WinTun, development), CONTRIBUTING, CHANGELOG, MIT licence, issue/PR templates.
- CI: Windows build + `go vet` + tests with `-race`, golangci-lint, Android JVM unit tests.
- Release workflow producing per-platform artifacts — `v6lan-<ver>-win64.zip` (`v6lan.exe` with embedded `requireAdministrator` manifest + official WinTun driver) and `v6Tester-<ver>-debug.apk`.
- `scripts/build-release.ps1` (tests → build → embed UAC manifest → package), `scripts/embed-manifest.ps1` (mt.exe wrapper with verification) and `scripts/fetch-wintun.ps1` (SHA-256 + Authenticode pinned, for upgrading WinTun).
- `drivers/wintun-LICENSE.txt` (WinTun prebuilt-binary licence, reproduced because the DLL is redistributed).

### Changed
- `v6Tester_android/` → `android/`; removed the bundled development hand-off notes and the user manual (content rewritten into README + `docs/`).

## [0.3.0] – 2026 (pre-open-source)

### Added
- Mesh features: VIP conflict detection with host-driven auto assignment, PEX peer exchange, N×N connectivity matrix, in-tunnel ICMP echo path tests.
- Zero-copy in-place AES-256-GCM (`SealInto`/`OpenInPlace`), stack-derived header masks, `netip.AddrPort` UDP I/O, Windows socket tuning (`SIO_UDP_CONNRESET=0`, DSCP CS4).
- Stepped fast hole punching (150 ms → 450 ms → 5 s) with 120 s circuit breaker; make-before-break relay → direct upgrade; RFC 6298 RTT; best-relay selection by `rtt + loss`.
- Symmetric TCP MSS clamping (≤ 1116) so MTU-1500 adapters never double-fragment TCP.
- `generic_lan` (all non-noise broadcasts + custom ports) and `open_world` (1170 MTU, Minecraft `224.0.2.60:4445` multicast discovery) profiles.
- Game-profile sync over PEX with mismatch banner; dual-host rejection; cloned-identity detection; `%AppData%` state path.
- Android test peer `v6Tester` 0.3.0-mesh (Kotlin/Compose, Tink X25519) with Go interop tests.

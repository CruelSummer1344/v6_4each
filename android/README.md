# v6Tester — Android test peer

A Kotlin / Jetpack Compose app that speaks the **same wire protocol** as the Windows `v6lan` engine, so a phone on **4G/5G** can act as a genuine cross-carrier peer for testing SPI hole punching, latency, jitter and roaming — without root, without `VpnService`, and without a second PC.

> This is a **test client**, not a full Android port: it does not create a TUN interface, so Android games cannot use it to play yet. A full client (VpnService-based `core.VirtualNIC`) is on the roadmap — see the root README "Platform status".

## Features

| Mode | What it does |
|---|---|
| **Self-check** | Enumerates global IPv6 on active interfaces, distinguishes cellular (`rmnet_data*`, `ccmni*`) vs Wi-Fi, flags temporary addresses, identifies the carrier by prefix, runs an RFC 5389 STUN port-preservation probe against `[2606:4700:49::]:3478`. |
| **Test server / client** (compatible with `v6lan test-server` / `test-peer`) | Listen on a random high port with TCP6 + UDP6 and report who connected; or probe a PC's test server for TCP connect time and UDP RTT / jitter / loss. |
| **Punched peer** (compatible with `v6lan` rooms) | Generate / paste `v6e://` join codes, X25519 + AES-256-GCM sessions, stepped hole punching with 120 s breaker, `0x06/0x07` ping so the PC's "ping all" works, PEX, VIP suggestions, connectivity matrix, network-change rebinding. |
| **Live log** | Filterable log of socket binds, punch/ack RTT, roaming events. |

## Build

```bash
cd android
gradle assembleDebug            # app/build/outputs/apk/debug/app-debug.apk
gradle testDebugUnitTest        # GoInteropTest / MeshProtocolTest / PunchSessionStateTest (JVM, no device)
```

Requirements: JDK 17, Android SDK 35 (`local.properties` with `sdk.dir` is git-ignored). AGP 8.5.2, Kotlin 2.0.20, Compose BOM 2024.09.

## Using it with the Windows host

1. Phone: turn **Wi-Fi off**, use cellular data. Open *Self-check* → confirm `port preserved ✓` (if the carrier rewrites ports, only *relayed* mode will work).
2. PC: `.\v6lan.exe` (dry-run is fine for transport tests) → *Start* → copy your `v6e://` code.
3. Phone: *Punched peer* → paste the PC code → *Start / punch*. Copy the phone's code back into the PC UI → *join*.
4. PC peer card should go to **SPI punched**; run *ping all* and the matrix.

## Protocol fidelity

Wire format, key derivation and message types are specified in [`docs/protocol.md`](../docs/protocol.md). `app/src/test/java/com/v64each/tester/wire/GoInteropTest.kt` decrypts frames produced by the Go implementation using `ref_vectors.json`; if that test is green, the app is interoperable at the byte level.

## Package map

```
app/src/main/java/com/v64each/tester/
├── net/IPv6Inspector.kt     # interface enumeration, cellular vs Wi-Fi, STUN
├── net/DiagTestEngine.kt    # TCP6 + UDP6 test server / client (v6lan test-server protocol)
├── wire/JoinCodeCodec.kt    # v6e:// zlib + base64url + JSON
├── wire/WireCrypto.kt       # Tink X25519 → AES-256-GCM, 64-packet replay window
├── wire/FrameCodec.kt       # 24-byte masked header, PackControlWithPadding
├── wire/PeerTable.kt        # peer descriptors, PEX, VIP logic
├── wire/PunchSession.kt     # UDP6 bound session, punch state machine, ping, roaming
├── ui/MainScreen.kt         # Compose UI (3 tabs)
└── MainViewModel.kt         # StateFlow, NetworkCallback
```

Licence: MIT, same as the root project. Dependencies (Tink, AndroidX, kotlinx.*) are Apache-2.0.

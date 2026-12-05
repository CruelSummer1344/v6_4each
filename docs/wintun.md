# WinTun

`v6lan` creates its virtual adapter with [WinTun](https://wintun.net/) — the L3 TUN driver used by WireGuard for Windows.

## What is bundled

| File | What |
|---|---|
| `drivers/wintun.dll` | **Unmodified** official WinTun **0.14.1** x64 binary from [wintun.net/builds](https://wintun.net/builds/), EV-signed by *WireGuard LLC*. SHA-256 `E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE`. |
| `drivers/wintun-LICENSE.txt` | WireGuard's *Prebuilt Binaries License*, reproduced verbatim because the DLL is redistributed. |

The Go module `golang.zx2c4.com/wintun` (Apache-2.0, in `go.mod`) is only the loader/binding; at runtime it calls `wintun.dll`. `internal/vnic/wintun_windows.go → preloadWinTunDLL` looks for the DLL next to `v6lan.exe`, then in `.\drivers\`, then in the working directory — so a checkout or a release zip works without any extra step.

## Rules when redistributing

- Keep the DLL **unmodified** and keep `wintun-LICENSE.txt` next to it (or in the archive). Do not re-sign or patch it — the licence forbids it.
- Verify what you ship: `Get-AuthenticodeSignature .\drivers\wintun.dll` must report `Valid` with signer *WireGuard LLC*.
- `scripts/fetch-wintun.ps1` downloads the official archive, checks SHA-256 (`07C25618…F24EF51` for 0.14.1) **and** the Authenticode signature, and copies the DLL into a target directory. Use it to **upgrade** WinTun (bump `-Version` and `-Sha256` after verifying upstream), or to refresh `drivers/` if it ever goes missing.

## Requirements at runtime

- Windows 10 / 11 **x64** (an arm64 `wintun.dll` exists upstream; this project has not been tested on it).
- **Administrator** rights to create the adapter (`CreateAdapter` returns *Access is denied* otherwise). `-dry-run` uses an in-memory NIC and needs neither.
- The adapter appears as `v6lan` with `10.66.0.0/16`. Windows may classify it as *Public*; see [troubleshooting.md](troubleshooting.md).

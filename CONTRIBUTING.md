# Contributing

Thanks for your interest in v6_4Each. This document is short on purpose.

## Before you start

- **Issues first** for anything larger than a typo: open one describing the problem / proposal so we can agree on scope. Tag it with `good first issue` if you want a pointer to where to start.
- **Platform ports** (macOS `utun`, Linux TUN, full Android client) happen on **separate branches** — `main` is the stable Windows engine. Keep `main` building and green; don't mix a port with unrelated refactors.
- **Wire-format changes** must update [docs/protocol.md](docs/protocol.md) **and** regenerate `android/app/src/test/resources/ref_vectors.json`; `GoInteropTest.kt` is the gate.
- **Game profiles**: add to `internal/games/profiles.json` with a capture-backed port list; see [docs/game-profiles.md](docs/game-profiles.md).

## Development loop

```powershell
go test -count=1 -race ./...
go vet ./...
go build -o v6lan.exe .\cmd\v6lan
.\v6lan.exe ui -dry-run
```

If you have `golangci-lint` installed, run `golangci-lint run`; the config is in `.golangci.yml`. Please **do not** reformat files you are not otherwise changing — the tree is not uniformly gofmt'd and whitespace-only diffs bury the real change.

## Pull requests

1. Fork, create a topic branch from `main`.
2. Make the change with tests (`-race`-clean). Bug fixes should include a regression test where feasible.
3. Update docs if behaviour changed (README, `docs/*.md`).
4. Run `scripts\build-release.ps1 -SkipTests` if you touched build/release paths, to make sure the zip still has the right shape (no `v6lan_state.json`, no `logs/`).
5. Open the PR against `main`. Fill in the template; keep the title imperative and ≤ 72 chars.
6. By contributing you agree that your contributions are licensed under the MIT License.

### Commit messages

Conventional-ish: `type(scope): summary` — e.g. `transport: reject punch-ack RTT outliers`, `vnic(wintun): retry adapter open after sleep`, `docs: add macOS roadmap`. Body explains *why*.

## Code review checklist

- [ ] New dependencies justified (the project keeps the dependency list tiny on purpose)
- [ ] No new `net.Listen("udp", ":port")` without an explicit bind to the stable address
- [ ] Logs for every state transition; no secrets/keys in logs
- [ ] No blocking work on the UI's HTTP handlers or the transport read loop
- [ ] Tests pass with `-race`; `go vet` clean; Windows build green
- [ ] Docs updated; changelog entry if user-visible

## Platform ports

`main` is the **stable Windows engine**. Ports (macOS `utun`, Linux TUN, a full Android client with `VpnService`) live on their own branches (`port/darwin`, `port/linux`, `port/android-full`) so that `main` stays releasable while the work is in progress:

- Implement `core.VirtualNIC` (and, if you want better diagnostics, `core.AddressProbe`) in a `*_darwin.go` / `*_linux.go` file and wire it in `cmd/v6lan/main.go`.
- Keep the portable packages (`transport`, `signal`, `core`, `obs`, `icmpx`, `games`, `ui`) free of OS-specific imports; `transport/sockopt_other.go` already shows the `//go:build` pattern.
- Open a tracking issue first; a draft PR against `main` early is welcome so the port is visible.

## Reporting security issues

Please **do not** open public issues for vulnerabilities. Use GitHub's private *"Report a vulnerability"* link on the **Security** tab. The tunnel's threat model is in [docs/protocol.md §7](docs/protocol.md).

## Roadmap alignment

Maintainers' current priorities are in [docs/development.md → Help wanted](docs/development.md#help-wanted). PRs targeting those areas get the fastest review. The macOS/Linux NIC backends are the biggest open items — if you want to take one on, open an issue first so we can settle the design (`core.VirtualNIC` + a richer `AddressProbe`).

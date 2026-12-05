## Summary

<!-- What does this PR change and why? Reference the issue: "Fixes #123" / "Part of #123". -->

## Type of change

- [ ] Bug fix (non-breaking, with regression test)
- [ ] New feature / platform backend
- [ ] New game profile (`internal/games/profiles.json`)
- [ ] Wire-format change — I updated `docs/protocol.md` **and** regenerated `android/app/src/test/resources/ref_vectors.json`
- [ ] Docs / CI / tooling only

## Checklist

- [ ] `go test -count=1 -race ./...` passes on Windows
- [ ] `go vet ./...` and `gofmt -l .` are clean
- [ ] Cross-compile for `darwin/arm64` and `linux/amd64` still works (CI will confirm)
- [ ] No OS-specific code in portable packages (`transport`, `signal`, `core`, `obs`, `icmpx`, `games`, `ui`)
- [ ] New sockets bind explicitly to the stable IPv6 address; no unbounded probe loops
- [ ] No private keys, `v6lan_state.json`, logs or personal paths in the diff
- [ ] README / `docs/*` updated if behaviour changed
- [ ] `CHANGELOG.md` entry added under **Unreleased** if user-visible

## Verification

<!-- How did you test it? e.g.
- Two engines over `[::1]` (`go test -race -run TestEndToEnd ./cmd/v6lan`)
- PC ↔ Android v6Tester on 5G: route mode went to *SPI punched*, ping avg 38 ms, matrix all green
- Real adapter, game X: room visible, 4 players, 2 h session
-->

## Screenshots / logs

<!-- Optional. Redact IPv6 addresses and never paste v6lan_state.json. -->

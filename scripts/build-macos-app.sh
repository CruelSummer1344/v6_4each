#!/bin/bash
# Build a native macOS .app. The window is system WebKit (WKWebView), and the
# page is the same local console the process serves on 127.0.0.1.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
out="${1:-"$root/dist/v6_4Each.app"}"
mkdir -p "$out/Contents/MacOS" "$out/Contents/Resources"
cp "$root/packaging/macos/Info.plist" "$out/Contents/Info.plist"

cd "$root"
CGO_ENABLED=1 go build -o "$out/Contents/MacOS/v6lan" ./cmd/v6lan
CGO_ENABLED=1 go build -o "$root/v6lan" ./cmd/v6lan
chmod +x "$out/Contents/MacOS/v6lan" "$root/v6lan"

if command -v codesign >/dev/null 2>&1; then
	codesign --force --sign - "$out" >/dev/null
fi

echo "built $out"
echo "built $root/v6lan"

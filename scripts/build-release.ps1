# Build release artifacts locally.
#   -Windows  : runs tests, builds v6lan.exe, fetches the official WinTun driver, zips
#   -Android  : builds the v6Tester debug APK (requires JDK 17 + Android SDK 35)
# Without a switch both are attempted in order (Android skipped if gradle is unavailable).
#
# Usage:  powershell -ExecutionPolicy Bypass -File scripts\build-release.ps1 [-Version 0.1.0] [-SkipTests] [-Windows|-Android]
[CmdletBinding()]
param(
    [string]$Version  = '',
    [switch]$SkipTests,
    [switch]$Windows,
    [switch]$Android
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root 'dist'
if (-not $Version) {
    Push-Location $root
    try { $Version = (git describe --tags --always --dirty 2>$null) } finally { Pop-Location }
    if (-not $Version) { $Version = 'dev' }
}
$doWin = (-not $Windows -and -not $Android) -or $Windows
$doAnd = (-not $Windows -and -not $Android) -or $Android

# ------------------------------------------------------------------ Windows
if ($doWin) {
    Push-Location $root
    try {
        if (-not $SkipTests) {
            Write-Host '==> go test -race ./...'
            go test -count=1 -race ./...
            if ($LASTEXITCODE -ne 0) { throw 'tests failed' }
        }

        $out = Join-Path $dist "v6lan-$Version-win64"
        if (Test-Path $out) { Remove-Item $out -Recurse -Force }
        New-Item -ItemType Directory -Force -Path $out | Out-Null

        Write-Host "==> go build ($Version)"
        go build -trimpath -ldflags '-s -w' -o (Join-Path $out 'v6lan.exe') .\cmd\v6lan
        if ($LASTEXITCODE -ne 0) { throw 'build failed' }

        Write-Host '==> Embed UAC manifest (requireAdministrator) so the exe prompts for elevation on launch'
        . (Join-Path $PSScriptRoot 'embed-manifest.ps1')
        Embed-Manifest -Exe (Join-Path $out 'v6lan.exe') -Manifest (Join-Path $root 'cmd\v6lan\v6lan.manifest')

        Write-Host '==> WinTun (bundled)'
        New-Item -ItemType Directory -Force (Join-Path $out 'drivers') | Out-Null
        Copy-Item (Join-Path $root 'drivers\wintun.dll'), (Join-Path $root 'drivers\wintun-LICENSE.txt') (Join-Path $out 'drivers')
        $sig = Get-AuthenticodeSignature (Join-Path $out 'drivers\wintun.dll')
        if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'WireGuard') { throw "drivers\wintun.dll signature is '$($sig.Status)' - refusing to package" }

        Copy-Item (Join-Path $root 'README.md'), (Join-Path $root 'LICENSE') $out

        $zip = "$out.zip"
        if (Test-Path $zip) { Remove-Item $zip -Force }
        Compress-Archive -Path (Join-Path $out '*') -DestinationPath $zip -CompressionLevel Optimal

        Write-Host ''
        Write-Host 'Release contents (must NOT contain v6lan_state.json or logs/):'
        Get-ChildItem $out -Recurse -File | ForEach-Object { '  ' + $_.FullName.Substring($out.Length + 1) }
        Write-Host "==> $zip"
    } finally { Pop-Location }
}

# ------------------------------------------------------------------ Android
if ($doAnd) {
    $gradle = Get-Command gradle -ErrorAction SilentlyContinue
    if (-not $gradle) {
        Write-Warning 'gradle not found on PATH - skipping Android APK (build it in Android Studio or with the CI workflow)'
    } else {
        Push-Location (Join-Path $root 'android')
        try {
            Write-Host '==> gradle testDebugUnitTest assembleDebug'
            gradle testDebugUnitTest assembleDebug --no-daemon
            if ($LASTEXITCODE -ne 0) { throw 'android build failed' }
            New-Item -ItemType Directory -Force -Path $dist | Out-Null
            Copy-Item 'app\build\outputs\apk\debug\*.apk' (Join-Path $dist "v6Tester-$Version-debug.apk") -Force
            Write-Host "==> $dist\v6Tester-$Version-debug.apk"
        } finally { Pop-Location }
    }
}

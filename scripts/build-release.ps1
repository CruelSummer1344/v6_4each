# Build the Windows release locally: tests -> go build -> embed UAC manifest -> package
# v6lan.exe + drivers\wintun.dll (+licence) + README + LICENSE into dist\v6lan-<Version>-win64.zip
#
# Usage:  powershell -ExecutionPolicy Bypass -File scripts\build-release.ps1 [-Version 0.3.1] [-SkipTests]
[CmdletBinding()]
param(
    [string]$Version  = '',
    [switch]$SkipTests
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root 'dist'
if (-not $Version) {
    Push-Location $root
    try { $Version = (git describe --tags --always --dirty 2>$null) } finally { Pop-Location }
    if (-not $Version) { $Version = 'dev' }
}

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

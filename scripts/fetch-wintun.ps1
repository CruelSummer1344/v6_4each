# Downloads the official, signed WinTun release archive from wintun.net, verifies SHA-256 + the
# Authenticode signature, and copies the x64 wintun.dll into a target directory.
#
# The repository already bundles drivers\wintun.dll (0.14.1). Use this script to UPGRADE WinTun
# (bump -Version and -Sha256 after verifying https://www.wintun.net/) or to restore the file.
#
# Usage:
#   powershell -ExecutionPolicy Bypass -File scripts\fetch-wintun.ps1            # -> drivers\wintun.dll
#   powershell -ExecutionPolicy Bypass -File scripts\fetch-wintun.ps1 -Version 0.14.1 -OutDir dist\drivers

[CmdletBinding()]
param(
    [string]$Version = '0.14.1',
    [string]$OutDir  = (Join-Path (Split-Path -Parent $PSScriptRoot) 'drivers'),
    # SHA-256 of the official wintun-0.14.1.zip as published at wintun.net/builds (verified 2026-12).
    # Bump together with -Version after re-verifying the upstream archive.
    [string]$Sha256  = '07C256185D6EE3652E09FA55C0B673E2624B565E02C4B9091C79CA7D2F24EF51'
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$url = "https://www.wintun.net/builds/wintun-$Version.zip"
$tmp = Join-Path ([IO.Path]::GetTempPath()) "wintun-$Version-$PID.zip"

Write-Host "Downloading $url"
Invoke-WebRequest -Uri $url -OutFile $tmp -UseBasicParsing

if ($Sha256 -and $Sha256 -ne 'SKIP') {
    $actual = (Get-FileHash -Algorithm SHA256 $tmp).Hash
    if ($actual -ne $Sha256) {
        Remove-Item $tmp -Force
        throw "SHA-256 mismatch for wintun-$Version.zip`n  expected: $Sha256`n  actual:   $actual`nUpdate -Sha256 after verifying the upstream archive at https://www.wintun.net/"
    }
}

$extract = Join-Path ([IO.Path]::GetTempPath()) "wintun-$Version-extract-$PID"
if (Test-Path $extract) { Remove-Item $extract -Recurse -Force }
Expand-Archive -Path $tmp -DestinationPath $extract -Force
Remove-Item $tmp -Force

$src = Join-Path $extract "wintun\bin\amd64\wintun.dll"
if (-not (Test-Path $src)) { throw "wintun.dll (amd64) not found inside archive: $extract" }

# Defence in depth: the extracted DLL must carry a valid WireGuard LLC Authenticode signature.
$sig = Get-AuthenticodeSignature $src
if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'WireGuard') {
    Remove-Item $extract -Recurse -Force
    throw "Extracted wintun.dll signature is '$($sig.Status)' ($($sig.SignerCertificate.Subject)); refusing to install."
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
Copy-Item $src -Destination (Join-Path $OutDir 'wintun.dll') -Force
Remove-Item $extract -Recurse -Force

Write-Host "wintun.dll $Version -> $(Join-Path $OutDir 'wintun.dll')"
Write-Host "SHA256: $((Get-FileHash -Algorithm SHA256 (Join-Path $OutDir 'wintun.dll')).Hash)"

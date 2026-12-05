# Embeds an application manifest (UAC requireAdministrator, DPI awareness) into a Windows PE
# executable using mt.exe from the Windows SDK, then extracts it back to verify.
# No third-party tooling, no code change: the manifest is a resource, the Go source is untouched.
#
# Usage:  Embed-Manifest -Exe dist\v6lan\v6lan.exe -Manifest cmd\v6lan\v6lan.manifest
#
# mt.exe is always invoked through cmd.exe because Windows PowerShell 5.1 mis-parses mt.exe's
# "-inputresource:<file>;#1" syntax (':' and ';' are treated as parameter separators).
#
# Note: the Go linker already embeds a default manifest (asInvoker). That is why verification
# checks for the *content* (requireAdministrator), not merely for the presence of a resource.

function Find-MtExe {
    $mt = Get-Command mt.exe -ErrorAction SilentlyContinue
    if ($mt) { return $mt.Source }
    $roots = @("${env:ProgramFiles(x86)}\Windows Kits\10\bin", "$env:ProgramFiles\Windows Kits\10\bin") | Where-Object { Test-Path $_ }
    foreach ($root in $roots) {
        $hit = Get-ChildItem $root -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending | ForEach-Object {
            $c = Join-Path $_.FullName 'x64\mt.exe'
            if (Test-Path $c) { $c } else { Join-Path $_.FullName 'x86\mt.exe' }
        } | Where-Object { Test-Path $_ } | Select-Object -First 1
        if ($hit) { return $hit }
    }
    throw "mt.exe not found. Install the Windows SDK (Desktop development with C++ > Windows SDK signing tools) or add its bin\x64 directory to PATH."
}

function Invoke-Mt {
    param([string]$MtExe, [string[]]$MtArgs)
    $quoted = ($MtArgs | ForEach-Object { '"' + ($_ -replace '"', '\"') + '"' }) -join ' '
    $cmdLine = '/c ""' + $MtExe + '" ' + $quoted + '"'
    $errFile = [IO.Path]::GetTempFileName()
    try {
        $p = Start-Process -FilePath $env:ComSpec -ArgumentList $cmdLine -NoNewWindow -Wait -PassThru -RedirectStandardError $errFile
        $stderr = Get-Content $errFile -Raw -ErrorAction SilentlyContinue
        if ($p.ExitCode -ne 0) {
            throw "mt.exe exit code $($p.ExitCode): $stderr"
        }
    } finally {
        Remove-Item $errFile -Force -ErrorAction SilentlyContinue
    }
}

function Get-EmbeddedManifest {
    param([string]$MtExe, [string]$Exe)
    $tmp = [IO.Path]::GetTempFileName()
    try {
        Invoke-Mt -MtExe $MtExe -MtArgs @('-nologo', "-inputresource:$Exe;#1", "-out:$tmp")
        return (Get-Content $tmp -Raw -ErrorAction Stop)
    } finally {
        Remove-Item $tmp -Force -ErrorAction SilentlyContinue
    }
}

function Embed-Manifest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Exe,
        [Parameter(Mandatory)][string]$Manifest
    )

    $Exe = (Resolve-Path $Exe).Path
    $Manifest = (Resolve-Path $Manifest).Path
    $mt = Find-MtExe

    # Embed as resource id #1 (required for .exe files).
    Invoke-Mt -MtExe $mt -MtArgs @('-nologo', '-manifest', $Manifest, "-outputresource:$Exe;#1")

    # Verify by extracting resource #1 back out and checking for the UAC level.
    $back = Get-EmbeddedManifest -MtExe $mt -Exe $Exe
    if ($back -notmatch 'requestedExecutionLevel\s+level="requireAdministrator"') {
        throw "manifest verification failed: requireAdministrator not found in $Exe"
    }
    Write-Host "Embedded + verified manifest ($([IO.Path]::GetFileName($Manifest))) -> $Exe"
}

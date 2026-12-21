#Requires -Version 5.1
<#
.SYNOPSIS
    Build a release-ready Windows distribution zip for Claude Guard.
.DESCRIPTION
    Compiles native C# helpers with /warnaserror and packages windows/ + VERSION + LICENSE
    into dist/claude-guard-windows-v<version>.zip with a companion SHA-256 checksum.
#>
[CmdletBinding()]
param(
    [string]$Version = "",
    [string]$OutDir = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
if (-not $Version) {
    $Version = (Get-Content -LiteralPath (Join-Path $RepoRoot "VERSION") -Raw).Trim()
}
$Version = $Version.TrimStart("v")
if (-not $OutDir) {
    $OutDir = Join-Path $RepoRoot "dist"
}
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

$StageRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("claude-guard-win-pkg-" + [guid]::NewGuid().ToString("N"))
$PkgDir = Join-Path $StageRoot "claude-guard-windows"
New-Item -ItemType Directory -Path $PkgDir -Force | Out-Null

try {
    Copy-Item -Path (Join-Path $RepoRoot "windows\*") -Destination $PkgDir -Recurse -Force
    # Exclude tests and __pycache__ from end-user distribution zip
    Get-ChildItem -Path $PkgDir -Recurse -Directory -Filter "__pycache__" | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    Copy-Item -LiteralPath (Join-Path $RepoRoot "VERSION") -Destination (Join-Path $PkgDir "VERSION") -Force
    Copy-Item -LiteralPath (Join-Path $RepoRoot "LICENSE") -Destination (Join-Path $PkgDir "LICENSE") -Force
    Copy-Item -LiteralPath (Join-Path $RepoRoot "SECURITY.md") -Destination (Join-Path $PkgDir "SECURITY.md") -Force

    # Pre-compile native .NET helpers into bin/ for fast verification & offline install
    $csc = Join-Path $env:WINDIR "Microsoft.NET\Framework64\v4.0.30319\csc.exe"
    if (Test-Path -LiteralPath $csc) {
        $binDir = Join-Path $PkgDir "bin"
        $srcDir = Join-Path $PkgDir "src"
        $outClaude = Join-Path $binDir "claude.exe"
        $outGuardCli = Join-Path $binDir "claude-guard.exe"
        $outGate = Join-Path $binDir "gate-client.exe"
        $outProbe = Join-Path $binDir "guard-probe.exe"

        & $csc /nologo /warnaserror /optimize+ /target:exe "/out:$outClaude" (Join-Path $srcDir "ClaudeShim.cs")
        if ($LASTEXITCODE -ne 0) { throw "Failed to compile ClaudeShim.cs" }
        Copy-Item -LiteralPath $outClaude -Destination $outGuardCli -Force

        & $csc /nologo /warnaserror /optimize+ /target:exe "/out:$outGate" (Join-Path $srcDir "GateClient.cs")
        if ($LASTEXITCODE -ne 0) { throw "Failed to compile GateClient.cs" }

        & $csc /nologo /warnaserror /optimize+ /target:exe "/out:$outProbe" (Join-Path $srcDir "GuardProbe.cs")
        if ($LASTEXITCODE -ne 0) { throw "Failed to compile GuardProbe.cs" }
    }

    $ZipPath = Join-Path $OutDir "claude-guard-windows-v$Version.zip"
    if (Test-Path -LiteralPath $ZipPath) {
        Remove-Item -LiteralPath $ZipPath -Force
    }
    Compress-Archive -Path (Join-Path $PkgDir "*") -DestinationPath $ZipPath -CompressionLevel Optimal
    $hash = (Get-FileHash -LiteralPath $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Output "==> Built: $ZipPath"
    Write-Output "==> SHA256: $hash"
}
finally {
    if (Test-Path -LiteralPath $StageRoot) {
        Remove-Item -LiteralPath $StageRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}

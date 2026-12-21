#Requires -RunAsAdministrator
<#
.SYNOPSIS
    One-line remote bootstrap installer for Claude Guard (Windows 10 / 11).
.EXAMPLE
    irm https://raw.githubusercontent.com/Logic-Abraxas/claude-wsl-guard/main/windows/bootstrap.ps1 | iex
#>
[CmdletBinding()]
param(
    [string]$Version = "latest",
    [string]$Repo = "Logic-Abraxas/claude-wsl-guard"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$apiUrl = if ($Version -eq "latest") {
    "https://api.github.com/repos/$Repo/releases/latest"
} else {
    $tag = if ($Version.StartsWith("v")) { $Version } else { "v$Version" }
    "https://api.github.com/repos/$Repo/releases/tags/$tag"
}

Write-Output "==> Querying GitHub Release: $apiUrl"
$headers = @{ "User-Agent" = "claude-guard-bootstrap" }
$rel = Invoke-RestMethod -Uri $apiUrl -Headers $headers
$zipAsset = $rel.assets | Where-Object { $_.name -like "claude-guard-windows-*.zip" } | Select-Object -First 1
$sumAsset = $rel.assets | Where-Object { $_.name -eq "SHA256SUMS.txt" } | Select-Object -First 1

if (-not $zipAsset) {
    throw "No Windows release zip found in release $($rel.tag_name)."
}

$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("claude-guard-bootstrap-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null

try {
    $zipPath = Join-Path $tmpDir $zipAsset.name
    Write-Output "==> Downloading $($zipAsset.name)..."
    Invoke-WebRequest -Uri $zipAsset.browser_download_url -OutFile $zipPath -Headers $headers

    if ($sumAsset) {
        $sumPath = Join-Path $tmpDir "SHA256SUMS.txt"
        Invoke-WebRequest -Uri $sumAsset.browser_download_url -OutFile $sumPath -Headers $headers
        $expectedLine = Get-Content -LiteralPath $sumPath | Where-Object { $_ -match [regex]::Escape($zipAsset.name) } | Select-Object -First 1
        if ($expectedLine) {
            $expected = ($expectedLine -split '\s+')[0].ToLowerInvariant()
            $actual = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($actual -ne $expected) {
                throw "SHA256 mismatch for $($zipAsset.name): expected $expected, got $actual"
            }
            Write-Output "[OK] Verified SHA256: $actual"
        }
    }

    $extractDir = Join-Path $tmpDir "pkg"
    Expand-Archive -LiteralPath $zipPath -DestinationPath $extractDir -Force
    $installer = Join-Path $extractDir "install.ps1"
    if (-not (Test-Path -LiteralPath $installer)) {
        throw "install.ps1 not found in extracted package."
    }
    Write-Output "==> Running Windows Guard installer..."
    & powershell -NoProfile -ExecutionPolicy Bypass -File $installer
    exit $LASTEXITCODE
}
finally {
    if (Test-Path -LiteralPath $tmpDir) {
        Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

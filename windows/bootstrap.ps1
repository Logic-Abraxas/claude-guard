# One-line remote bootstrap installer for Claude Guard (Windows 10 / 11).
# Usage (Administrator PowerShell):
#   irm https://raw.githubusercontent.com/Logic-Abraxas/claude-guard/main/windows/bootstrap.ps1 | iex

function Invoke-ClaudeGuardBootstrap {
    [CmdletBinding()]
    param(
        [string]$Version = "latest",
        [string]$Repo = "Logic-Abraxas/claude-guard"
    )

    Set-StrictMode -Version Latest
    $ErrorActionPreference = "Stop"
    $ProgressPreference = "SilentlyContinue"

    # Check Administrator privilege BEFORE downloading (works reliably under irm ... | iex
    # without terminating the caller's PowerShell tab).
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Host ""
        Write-Host "[ERROR] Claude Windows Guard requires Administrator privileges to configure Windows Defender Firewall (WFP) and ProgramData ACLs." -ForegroundColor Red
        Write-Host "[TIP] Right-click Windows Start -> open 'Terminal (Admin)' or 'PowerShell (Administrator)', then re-run this command." -ForegroundColor Yellow
        Write-Host ""
        return
    }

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
        if ($LASTEXITCODE -ne 0) {
            throw "Windows Guard installer exited with code $LASTEXITCODE."
        }
    }
    finally {
        if (Test-Path -LiteralPath $tmpDir) {
            Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

$_cgVersion = if ($env:CLAUDE_GUARD_VERSION) { $env:CLAUDE_GUARD_VERSION } else { "latest" }
$_cgRepo = if ($env:CLAUDE_GUARD_REPO) { $env:CLAUDE_GUARD_REPO } else { "Logic-Abraxas/claude-guard" }
Invoke-ClaudeGuardBootstrap -Version $_cgVersion -Repo $_cgRepo

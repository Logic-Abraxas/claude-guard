#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Manage Windows Defender Firewall (WFP) outbound Fail-Closed rules for Claude Windows Guard.
.DESCRIPTION
    Applies, inspects, verifies, or removes ONLY rules in Group "Claude Windows Guard".
    Never flushes or modifies any unrelated Windows Firewall rules.
#>
[CmdletBinding()]
param(
    [ValidateSet("apply", "remove", "status", "verify")]
    [string]$Action = "status",
    [string]$ClaudeExe = "",
    [string]$ProbeExe = "C:\ProgramData\ClaudeWindowsGuard\bin\guard-probe.exe",
    [int]$UpstreamPort = 10808,
    [int]$GuardProxyPort = 18960
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$GroupName = "Claude Windows Guard"
$InstallMetaPath = "C:\ProgramData\ClaudeWindowsGuard\install-meta.json"

function Resolve-TargetClaudeExe {
    param([string]$ExplicitPath)
    if ($ExplicitPath -and (Test-Path -LiteralPath $ExplicitPath)) {
        return (Resolve-Path -LiteralPath $ExplicitPath).Path
    }
    if (Test-Path -LiteralPath $InstallMetaPath) {
        try {
            $meta = Get-Content -LiteralPath $InstallMetaPath -Raw | ConvertFrom-Json
            if ($meta.real_claude_bin -and (Test-Path -LiteralPath $meta.real_claude_bin)) {
                return (Resolve-Path -LiteralPath $meta.real_claude_bin).Path
            }
        } catch {}
    }
    $defaultNative = Join-Path $env:USERPROFILE ".local\bin\claude.exe"
    if (Test-Path -LiteralPath $defaultNative) {
        return (Resolve-Path -LiteralPath $defaultNative).Path
    }
    return ""
}

function Remove-GuardRules {
    $existing = Get-NetFirewallRule -Group $GroupName -ErrorAction SilentlyContinue
    if ($existing) {
        $count = @($existing).Count
        $existing | Remove-NetFirewallRule
        Write-Output "[OK] Removed $count firewall rule(s) in group '$GroupName'."
    } else {
        Write-Output "[INFO] No existing rules found in group '$GroupName'."
    }
}

function Add-TargetRules {
    param(
        [string]$Tag,
        [string]$ProgramPath
    )

    $resolved = (Resolve-Path -LiteralPath $ProgramPath).Path

    # 1. Block ALL non-loopback IPv4 (TCP + UDP + ICMP + QUIC + DNS + STUN + NTP + LAN + Metadata)
    #    Exclude ONLY 127.0.0.1 (used by Guard Proxy 18960, Gate 18411, and DoH 18053).
    $ipv4BlockedRanges = @(
        "0.0.0.0-127.0.0.0",
        "127.0.0.2-255.255.255.255"
    )
    New-NetFirewallRule `
        -Name "ClaudeGuard-$Tag-Block-IPv4-NonLoopback" `
        -DisplayName "ClaudeGuard [$Tag] Block IPv4 Non-Loopback" `
        -Group $GroupName `
        -Direction Outbound `
        -Action Block `
        -Profile Any `
        -Enabled True `
        -Program $resolved `
        -Protocol Any `
        -RemoteAddress $ipv4BlockedRanges `
        -ErrorAction Stop | Out-Null

    # 2. Block ALL IPv6 outbound (two /1 halves cover 100% of IPv6; New-NetFirewallRule rejects /0)
    try {
        New-NetFirewallRule `
            -Name "ClaudeGuard-$Tag-Block-IPv6-All" `
            -DisplayName "ClaudeGuard [$Tag] Block All IPv6" `
            -Group $GroupName `
            -Direction Outbound `
            -Action Block `
            -Profile Any `
            -Enabled True `
            -Program $resolved `
            -Protocol Any `
            -RemoteAddress @("::/1", "8000::/1") `
            -ErrorAction Stop | Out-Null
    } catch {
        New-NetFirewallRule `
            -Name "ClaudeGuard-$Tag-Block-IPv6-All" `
            -DisplayName "ClaudeGuard [$Tag] Block All IPv6" `
            -Group $GroupName `
            -Direction Outbound `
            -Action Block `
            -Profile Any `
            -Enabled True `
            -Program $resolved `
            -Protocol Any `
            -RemoteAddress @(
                "0000:0000:0000:0000:0000:0000:0000:0000-7fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
                "8000:0000:0000:0000:0000:0000:0000:0000-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
            ) `
            -ErrorAction Stop | Out-Null
    }

    # 3. Defense-in-depth loopback TCP rule for known proxy/DNS ports on 127.0.0.1
    $tcpBypassPorts = @(
        "53", "853", "1080", "2080", "2081", "4780", "6960",
        "7890", "7891", "7892", "7897", "7898", "8080", "9090",
        "10808", "10809", "10810", "12334", "17890", "20170", "20171", "33210"
    )
    if ($tcpBypassPorts -notcontains "$UpstreamPort" -and $UpstreamPort -ne $GuardProxyPort) {
        $tcpBypassPorts += "$UpstreamPort"
    }
    $tcpBypassPorts = $tcpBypassPorts | Where-Object { $_ -ne "$GuardProxyPort" } | Select-Object -Unique

    New-NetFirewallRule `
        -Name "ClaudeGuard-$Tag-Block-Loopback-Bypass-TCP" `
        -DisplayName "ClaudeGuard [$Tag] Block Loopback Direct Proxy/DNS TCP" `
        -Group $GroupName `
        -Direction Outbound `
        -Action Block `
        -Profile Any `
        -Enabled True `
        -Program $resolved `
        -Protocol TCP `
        -RemoteAddress @("127.0.0.1") `
        -RemotePort $tcpBypassPorts `
        -ErrorAction Stop | Out-Null

    # 4. Defense-in-depth loopback UDP rule for DNS/NTP/STUN/proxy ports on 127.0.0.1
    $udpBypassPorts = @(
        "53", "123", "853", "1080", "3478", "6960",
        "7890", "7897", "10808", "10809", "19302"
    )
    if ($udpBypassPorts -notcontains "$UpstreamPort") {
        $udpBypassPorts += "$UpstreamPort"
    }
    $udpBypassPorts = $udpBypassPorts | Select-Object -Unique

    New-NetFirewallRule `
        -Name "ClaudeGuard-$Tag-Block-Loopback-Bypass-UDP" `
        -DisplayName "ClaudeGuard [$Tag] Block Loopback Direct Proxy/DNS/STUN UDP" `
        -Group $GroupName `
        -Direction Outbound `
        -Action Block `
        -Profile Any `
        -Enabled True `
        -Program $resolved `
        -Protocol UDP `
        -RemoteAddress @("127.0.0.1") `
        -RemotePort $udpBypassPorts `
        -ErrorAction Stop | Out-Null

    Write-Output "[OK] Applied 4 Fail-Closed outbound rules for [$Tag] => $resolved"
}

function Show-GuardStatus {
    Write-Output "=== Windows Firewall Services ==="
    Get-Service BFE, mpssvc | Select-Object Name, Status | Format-Table -AutoSize
    Write-Output "=== Windows Firewall Profiles ==="
    Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction | Format-Table -AutoSize
    Write-Output "=== Claude Windows Guard Rules ==="
    $rules = Get-NetFirewallRule -Group $GroupName -ErrorAction SilentlyContinue
    if (-not $rules) {
        Write-Output "(none)"
        return
    }
    foreach ($r in $rules) {
        $app = ($r | Get-NetFirewallApplicationFilter).Program
        $addr = ($r | Get-NetFirewallAddressFilter).RemoteAddress -join ","
        $port = ($r | Get-NetFirewallPortFilter)
        Write-Output ("  {0} | Enabled={1} | Action={2} | Proto={3} | Program={4} | Remote={5} | RPort={6}" -f $r.Name, $r.Enabled, $r.Action, $port.Protocol, $app, $addr, ($port.RemotePort -join ","))
    }
}

switch ($Action) {
    "remove" {
        Remove-GuardRules
    }
    "status" {
        Show-GuardStatus
    }
    "verify" {
        $bfe = (Get-Service BFE).Status
        $fwSvc = (Get-Service mpssvc).Status
        $profiles = Get-NetFirewallProfile
        $disabled = @($profiles | Where-Object { -not $_.Enabled })
        $rules = @(Get-NetFirewallRule -Group $GroupName -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -eq "True" -and $_.Action -eq "Block" -and $_.Direction -eq "Outbound" })
        if ($bfe -ne "Running" -or $fwSvc -ne "Running" -or $disabled.Count -gt 0 -or $rules.Count -lt 8) {
            Write-Error "Firewall verification failed: BFE=$bfe mpssvc=$fwSvc DisabledProfiles=$($disabled.Count) ActiveGuardRules=$($rules.Count)"
            exit 2
        }
        Write-Output "[OK] Firewall verified: BFE=Running, mpssvc=Running, AllProfilesEnabled=True, ActiveGuardRules=$($rules.Count)"
    }
    "apply" {
        # Ensure BFE and Windows Defender Firewall are running and enabled
        foreach ($svcName in @("BFE", "mpssvc")) {
            $svc = Get-Service $svcName
            if ($svc.Status -ne "Running") {
                Start-Service $svcName
            }
        }
        $disabledProfiles = @(Get-NetFirewallProfile | Where-Object { -not $_.Enabled })
        if ($disabledProfiles.Count -gt 0) {
            Write-Warning ("Enabling disabled Windows Firewall profile(s): " + (($disabledProfiles | Select-Object -ExpandProperty Name) -join ", "))
            Set-NetFirewallProfile -Profile Domain, Public, Private -Enabled True
        }

        $targetClaude = Resolve-TargetClaudeExe -ExplicitPath $ClaudeExe
        if (-not $targetClaude) {
            throw "Could not find real claude.exe. Pass -ClaudeExe <path>."
        }
        if (-not (Test-Path -LiteralPath $ProbeExe)) {
            throw "Could not find guard-probe.exe at $ProbeExe. Run install.ps1 first."
        }

        Remove-GuardRules
        Add-TargetRules -Tag "Claude" -ProgramPath $targetClaude
        Add-TargetRules -Tag "Probe" -ProgramPath $ProbeExe

        # Also lock any versioned native binaries under ~/.local/share/claude/versions/* if executable
        $claudeDirParent = Split-Path -Parent (Split-Path -Parent $targetClaude)
        $versionsDir = Join-Path $claudeDirParent "share\claude\versions"
        if (Test-Path -LiteralPath $versionsDir) {
            $idx = 0
            Get-ChildItem -LiteralPath $versionsDir -File -ErrorAction SilentlyContinue | ForEach-Object {
                $idx++
                Add-TargetRules -Tag "ClaudeVer$idx" -ProgramPath $_.FullName
            }
        }
        Write-Output "[OK] Claude Windows Guard firewall rules applied cleanly."
    }
}

#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Cleanly uninstall Claude Windows Guard without touching unrelated firewall rules or user ~/.claude data.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$InstallBase = "C:\ProgramData\ClaudeWindowsGuard"
$BinDir = Join-Path $InstallBase "bin"
$ManagedPath = "C:\Program Files\ClaudeCode\managed-settings.json"
$TaskName = "ClaudeWindowsGuardDaemon"
$GroupName = "Claude Windows Guard"

Write-Output "==> Stopping Guard daemon if running..."
$guardCli = Join-Path $BinDir "claude-guard.exe"
if (Test-Path -LiteralPath $guardCli) {
    try { & $guardCli daemon stop | Out-Null } catch {}
}

Write-Output "==> Removing logon Scheduled Task '$TaskName'..."
Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue

Write-Output "==> Removing ONLY firewall rules in group '$GroupName'..."
$rules = Get-NetFirewallRule -Group $GroupName -ErrorAction SilentlyContinue
if ($rules) {
    $count = @($rules).Count
    $rules | Remove-NetFirewallRule
    Write-Output "[OK] Removed $count firewall rule(s)."
} else {
    Write-Output "[INFO] No Claude Windows Guard firewall rules found."
}

Write-Output "==> Removing $BinDir from HKCU:\Environment\Path..."
$regPath = "HKCU:\Environment"
$cur = (Get-ItemProperty -Path $regPath -Name Path -ErrorAction SilentlyContinue).Path
if ($cur) {
    $filtered = @($cur -split ";" | Where-Object { $_ -and ($_.Trim().TrimEnd("\") -ine $BinDir.TrimEnd("\")) })
    Set-ItemProperty -Path $regPath -Name Path -Value ($filtered -join ";")
    try {
        $sig = '[DllImport("user32.dll", SetLastError=true, CharSet=CharSet.Auto)] public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);'
        $t = Add-Type -MemberDefinition $sig -Name Win32EnvBroadcastUninstall -Namespace ClaudeGuard -PassThru -ErrorAction SilentlyContinue
        if ($t) {
            [UIntPtr]$r = [UIntPtr]::Zero
            $t::SendMessageTimeout([IntPtr]0xffff, 0x1A, [UIntPtr]::Zero, "Environment", 2, 3000, [ref]$r) | Out-Null
        }
    } catch {}
}

Write-Output "==> Checking managed-settings.json..."
if (Test-Path -LiteralPath $ManagedPath) {
    $raw = Get-Content -LiteralPath $ManagedPath -Raw -ErrorAction SilentlyContinue
    if ($raw -and $raw -match "ClaudeWindowsGuard") {
        Remove-Item -LiteralPath $ManagedPath -Force
        Write-Output "[OK] Removed Guard-managed $ManagedPath"
    } else {
        Write-Output "[INFO] Preserved $ManagedPath (not managed by Claude Windows Guard)."
    }
}

Write-Output "==> Removing $InstallBase..."
if (Test-Path -LiteralPath $InstallBase) {
    Remove-Item -LiteralPath $InstallBase -Recurse -Force
    Write-Output "[OK] Removed $InstallBase"
}

Write-Output ""
Write-Output "Claude Windows Guard has been uninstalled."
Write-Output "Note: Your official claude.exe and ~/.claude user data were preserved."

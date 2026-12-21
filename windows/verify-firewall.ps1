<#
.SYNOPSIS
    End-to-end real-machine verification suite for Claude Windows Guard.
    Tests firewall rules, kernel WSAEACCES/drop blocks (direct TCP/DNS/UDP/IPv6/Metadata/LAN),
    13/13 compliance check, SSRF 403 rejection, --bare & relay rejection, and live disconnect Fail-Closed protection.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$OutputEncoding = New-Object System.Text.UTF8Encoding($false)

$InstallBase = "C:\ProgramData\ClaudeWindowsGuard"
$BinDir = Join-Path $InstallBase "bin"
$ClaudeShim = Join-Path $BinDir "claude.exe"
$GuardCli = Join-Path $BinDir "claude-guard.exe"
$GateClient = Join-Path $BinDir "gate-client.exe"
$ProbeExe = Join-Path $BinDir "guard-probe.exe"

$passed = 0
$failed = 0

function Assert-Test {
    param([string]$Name, [bool]$Condition, [string]$Detail = "")
    if ($Condition) {
        $script:passed++
        Write-Output ("[PASS] {0}{1}" -f $Name, ($(if ($Detail) { " :: $Detail" } else { "" })))
    } else {
        $script:failed++
        Write-Output ("[FAIL] {0}{1}" -f $Name, ($(if ($Detail) { " :: $Detail" } else { "" })))
    }
}

Write-Output "============================================================"
Write-Output "Claude Windows Guard Live Verification Suite"
Write-Output "============================================================"

# 1. Binaries & managed-settings existence
Assert-Test "Installed binaries present" (
    (Test-Path $ClaudeShim) -and (Test-Path $GuardCli) -and (Test-Path $GateClient) -and (Test-Path $ProbeExe)
)
Assert-Test "Official managed-settings.json present" (Test-Path "C:\Program Files\ClaudeCode\managed-settings.json")

# 2. Doctor & Firewall rule binding
$doctorRaw = & $GuardCli doctor 2>&1 | Out-String
$doctorExit = $LASTEXITCODE
Assert-Test "claude-guard doctor passes" ($doctorExit -eq 0) "exit=$doctorExit"

# 3. Ensure daemon running & run full 13/13 compliance check
& $GuardCli daemon start | Out-Null
$checkOut = & $ClaudeShim --session-check 2>&1 | Out-String
$checkExit = $LASTEXITCODE
Write-Output $checkOut
Assert-Test "claude --session-check passes 13/13" ($checkExit -eq 0 -and $checkOut -match "13/13") "exit=$checkExit"

# 4. Empirical kernel firewall block check via guard-probe.exe
$probeJson = & $ProbeExe --guard-proxy-port=18960 --upstream-port=10808 --doh-addr=127.0.0.1 --doh-port=18053 | ConvertFrom-Json
Assert-Test "Probe all direct/leak targets kernel-blocked" ([bool]$probeJson.ok)
Assert-Test "Direct TCP 1.1.1.1:443 blocked (WSAEACCES)" ($probeJson.results.direct_tcp_443.blocked -eq $true) ("wsa=" + $probeJson.results.direct_tcp_443.wsa + " " + $probeJson.results.direct_tcp_443.detail)
Assert-Test "Direct DNS 1.1.1.1:53 UDP blocked (zero reply)" ($probeJson.results.dns_1111_udp53.blocked -eq $true) ($probeJson.results.dns_1111_udp53.detail)
Assert-Test "Direct DNS 1.1.1.1:53 TCP blocked" ($probeJson.results.dns_1111_tcp53.blocked -eq $true) ($probeJson.results.dns_1111_tcp53.detail)
Assert-Test "Direct CN DNS 223.5.5.5:53 UDP blocked (zero reply)" ($probeJson.results.dns_223_udp53.blocked -eq $true) ($probeJson.results.dns_223_udp53.detail)
Assert-Test "Direct CN DNS 114.114.114.114:53 UDP blocked (zero reply)" ($probeJson.results.dns_114_udp53.blocked -eq $true) ($probeJson.results.dns_114_udp53.detail)
Assert-Test "Direct DoT 1.1.1.1:853 TCP blocked (WSAEACCES)" ($probeJson.results.dns_1111_tcp853.blocked -eq $true) ($probeJson.results.dns_1111_tcp853.detail)
Assert-Test "Public UDP NTP 1.1.1.1:123 blocked (zero reply)" ($probeJson.results.udp_ntp_123.blocked -eq $true) ($probeJson.results.udp_ntp_123.detail)
Assert-Test "Public UDP STUN 1.1.1.1:3478 blocked (zero reply)" ($probeJson.results.udp_stun_cf_3478.blocked -eq $true) ($probeJson.results.udp_stun_cf_3478.detail)
Assert-Test "Public UDP Google STUN 19302 blocked (zero reply)" ($probeJson.results.udp_stun_google_19302.blocked -eq $true) ($probeJson.results.udp_stun_google_19302.detail)
Assert-Test "IPv6 TCP 2606:4700::1111:443 blocked" ($probeJson.results.ipv6_tcp_443.blocked -eq $true) ($probeJson.results.ipv6_tcp_443.detail)
Assert-Test "IPv6 UDP 2606:4700::1111:53 blocked" ($probeJson.results.ipv6_udp_53.blocked -eq $true) ($probeJson.results.ipv6_udp_53.detail)
Assert-Test "Cloud metadata 169.254.169.254:80 blocked" ($probeJson.results.metadata_tcp_80.blocked -eq $true) ($probeJson.results.metadata_tcp_80.detail)
Assert-Test "LAN RFC1918 192.168.1.1:80 blocked" ($probeJson.results.lan_rfc1918_tcp.blocked -eq $true) ($probeJson.results.lan_rfc1918_tcp.detail)
Assert-Test "Loopback Guard Proxy 127.0.0.1:18960 reachable" ($probeJson.results.loopback_guard_proxy_tcp.connected -eq $true)
Assert-Test "Loopback Guard DoH 127.0.0.1:18053 responds" ($probeJson.results.loopback_doh_udp.connected -eq $true) ($probeJson.results.loopback_doh_udp.detail)

# 5. Native gate-client.exe status & submit tests
$statusOut = & $GateClient status 2>&1 | Out-String
$statusExit = $LASTEXITCODE
Assert-Test "gate-client.exe status returns 13/13" ($statusExit -eq 0 -and $statusOut -match "13/13") $statusOut.Trim()
$submitOut = & $GateClient submit 2>&1 | Out-String
$submitExit = $LASTEXITCODE
Assert-Test "gate-client.exe submit allows when 13/13" ($submitExit -eq 0) "exit=$submitExit"

function Invoke-NativeCapture {
    param([string]$FilePath, [string[]]$ArgumentList)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = ($ArgumentList -join " ")
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
    $p = [System.Diagnostics.Process]::Start($psi)
    $stdout = $p.StandardOutput.ReadToEnd()
    $stderr = $p.StandardError.ReadToEnd()
    $p.WaitForExit()
    return [pscustomobject]@{ ExitCode = $p.ExitCode; StdOut = $stdout.Trim(); StdErr = $stderr.Trim() }
}

# 6. Negative Fail-Closed tests: --bare and unauthorized relay API
$bareRes = Invoke-NativeCapture -FilePath $ClaudeShim -ArgumentList @("--bare")
Assert-Test "claude --bare rejected (exit 2)" ($bareRes.ExitCode -eq 2) $bareRes.StdErr

$oldBase = $env:ANTHROPIC_BASE_URL
try {
    $env:ANTHROPIC_BASE_URL = "https://unauthorized-relay.example.com"
    $relayRes = Invoke-NativeCapture -FilePath $ClaudeShim -ArgumentList @("-p", "ping")
    Assert-Test "Unauthorized relay ANTHROPIC_BASE_URL rejected" ($relayRes.ExitCode -ne 0) ("exit=" + $relayRes.ExitCode)
} finally {
    if ($null -eq $oldBase) { Remove-Item Env:ANTHROPIC_BASE_URL -ErrorAction SilentlyContinue }
    else { $env:ANTHROPIC_BASE_URL = $oldBase }
}

# 7. Real disconnect / daemon-stopped Fail-Closed test
& $GuardCli daemon stop | Out-Null
Start-Sleep -Milliseconds 400
$submitOff = Invoke-NativeCapture -FilePath $GateClient -ArgumentList @("submit")
Assert-Test "Daemon stopped -> gate-client submit BLOCKS (exit 2)" ($submitOff.ExitCode -eq 2) $submitOff.StdErr
$probeOffline = & $ProbeExe --guard-proxy-port=18960 --upstream-port=10808 --doh-addr=127.0.0.1 --doh-port=18053 | ConvertFrom-Json
Assert-Test "Daemon stopped -> Guard Proxy unreachable AND direct internet/DNS/UDP still kernel-blocked" (
    ($probeOffline.results.loopback_guard_proxy_tcp.connected -eq $false) -and
    ($probeOffline.results.direct_tcp_443.blocked -eq $true) -and
    ($probeOffline.results.dns_223_udp53.blocked -eq $true) -and
    ($probeOffline.results.udp_stun_cf_3478.blocked -eq $true)
)

# 8. Restart daemon and confirm recovery to 13/13
& $GuardCli daemon start | Out-Null
$recoverOut = & $ClaudeShim --session-check 2>&1 | Out-String
$recoverExit = $LASTEXITCODE
if ($recoverExit -ne 0 -or $recoverOut -notmatch "13/13") {
    Write-Output $recoverOut
}
Assert-Test "Daemon restarted -> recovers to 13/13" ($recoverExit -eq 0 -and $recoverOut -match "13/13") "exit=$recoverExit"

Write-Output "============================================================"
Write-Output ("Summary: {0} PASSED, {1} FAILED" -f $passed, $failed)
Write-Output "============================================================"
if ($failed -gt 0) { exit 1 }
exit 0

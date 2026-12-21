#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Install Claude Windows Guard on Windows 10/11 (Administrator required).
.DESCRIPTION
    1. Detects the real official Claude Code CLI (claude.exe) and Python 3.9+ runtime.
    2. Installs Guard modules to C:\ProgramData\ClaudeWindowsGuard with hardened NTFS ACLs.
    3. Compiles native tiny C# helpers (claude.exe, claude-guard.exe, gate-client.exe, guard-probe.exe)
       using built-in .NET Framework csc.exe (zero external build tools required).
    4. Installs official managed policy at C:\Program Files\ClaudeCode\managed-settings.json.
    5. Applies Fail-Closed Windows Defender Firewall (WFP) outbound rules to real claude.exe and guard-probe.exe.
    6. Prepends C:\ProgramData\ClaudeWindowsGuard\bin to User PATH so `claude` always enters the Guard.
    7. Registers a logon Scheduled Task to keep the Guard Daemon ready across sessions.
#>
[CmdletBinding()]
param(
    [string]$ClaudeBin = "",
    [string]$PythonExe = "",
    [string]$TargetProfile = "",
    [int]$UpstreamPort = 10808,
    [int]$GuardProxyPort = 18960,
    [switch]$ForceConfig,
    [switch]$SkipTask
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoWinDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$InstallBase = "C:\ProgramData\ClaudeWindowsGuard"
$BinDir = Join-Path $InstallBase "bin"
$GuardDir = Join-Path $InstallBase "guard"
$SrcDir = Join-Path $InstallBase "src"
$ManagedDir = "C:\Program Files\ClaudeCode"
$ManagedPath = Join-Path $ManagedDir "managed-settings.json"
$TaskName = "ClaudeWindowsGuardDaemon"

if (-not $TargetProfile) {
    $TargetProfile = $env:USERPROFILE
}

function Find-RealClaudeExe {
    param([string]$Explicit, [string]$UserProf)
    $candidates = @()
    if ($Explicit) { $candidates += $Explicit }
    $candidates += @(
        (Join-Path $UserProf ".local\bin\claude.exe"),
        (Join-Path $UserProf "AppData\Local\Programs\claude\claude.exe"),
        (Join-Path $UserProf "AppData\Local\AnthropicClaude\claude.exe"),
        (Join-Path $UserProf "AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\bin\claude.exe")
    )
    foreach ($c in $candidates) {
        if ($c -and (Test-Path -LiteralPath $c)) {
            $res = (Resolve-Path -LiteralPath $c).Path
            if (-not $res.StartsWith($InstallBase, [System.StringComparison]::OrdinalIgnoreCase)) {
                return $res
            }
        }
    }
    return ""
}

function Find-PythonExe {
    param([string]$Explicit)
    if ($Explicit -and (Test-Path -LiteralPath $Explicit)) {
        return (Resolve-Path -LiteralPath $Explicit).Path
    }
    $cmd = Get-Command python.exe -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source -and (Test-Path -LiteralPath $cmd.Source)) {
        return $cmd.Source
    }
    foreach ($fallback in @("C:\Python312\python.exe", "C:\Python311\python.exe", "C:\Python310\python.exe")) {
        if (Test-Path -LiteralPath $fallback) { return $fallback }
    }
    return ""
}

function Broadcast-EnvironmentChange {
    try {
        $sig = '[DllImport("user32.dll", SetLastError=true, CharSet=CharSet.Auto)] public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);'
        $t = Add-Type -MemberDefinition $sig -Name Win32EnvBroadcast -Namespace ClaudeGuard -PassThru -ErrorAction SilentlyContinue
        if ($t) {
            [UIntPtr]$r = [UIntPtr]::Zero
            $t::SendMessageTimeout([IntPtr]0xffff, 0x1A, [UIntPtr]::Zero, "Environment", 2, 3000, [ref]$r) | Out-Null
        }
    } catch {}
}

function Ensure-UserPathFront {
    param([string]$DirToPrepend)
    $regPath = "HKCU:\Environment"
    $cur = (Get-ItemProperty -Path $regPath -Name Path -ErrorAction SilentlyContinue).Path
    $parts = @()
    if ($cur) {
        $parts = @($cur -split ";" | Where-Object { $_ -and ($_.Trim().TrimEnd("\") -ine $DirToPrepend.TrimEnd("\")) })
    }
    $newPath = (@($DirToPrepend) + $parts) -join ";"
    Set-ItemProperty -Path $regPath -Name Path -Value $newPath
    Broadcast-EnvironmentChange
    Write-Output "[OK] Prepended $DirToPrepend to HKCU:\Environment\Path"
}

function Set-HardenedAcl {
    param([string]$PathToLock)
    $acl = Get-Acl -LiteralPath $PathToLock
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($rule in @($acl.Access)) {
        $acl.RemoveAccessRule($rule) | Out-Null
    }
    $flags = [System.Security.AccessControl.InheritanceFlags]"ContainerInherit,ObjectInherit"
    $prop = [System.Security.AccessControl.PropagationFlags]::None
    $allow = [System.Security.AccessControl.AccessControlType]::Allow

    $sidSystem = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-18")
    $sidAdmins = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")
    $sidUsers  = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-545")

    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sidSystem, "FullControl", $flags, $prop, $allow)))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sidAdmins, "FullControl", $flags, $prop, $allow)))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sidUsers, "ReadAndExecute", $flags, $prop, $allow)))
    Set-Acl -LiteralPath $PathToLock -AclObject $acl
}

Write-Output "============================================================"
Write-Output "Claude Windows Guard Installer"
Write-Output "============================================================"

$realClaude = Find-RealClaudeExe -Explicit $ClaudeBin -UserProf $TargetProfile
if (-not $realClaude) {
    throw "Real official Claude Code CLI (claude.exe) not found. Install it first via: irm https://claude.ai/install.ps1 | iex"
}
$realPython = Find-PythonExe -Explicit $PythonExe
if (-not $realPython) {
    throw "Python 3.9+ not found. Pass -PythonExe <path>."
}

Write-Output "==> Target profile  : $TargetProfile"
Write-Output "==> Real claude.exe : $realClaude"
Write-Output "==> Python runtime  : $realPython"

# Stop running daemon before overwriting binaries
$oldCli = Join-Path $BinDir "claude-guard.exe"
if (Test-Path -LiteralPath $oldCli) {
    try { & $oldCli daemon stop | Out-Null } catch {}
}

# 1. Copy Guard files into C:\ProgramData\ClaudeWindowsGuard
New-Item -ItemType Directory -Path $InstallBase, $BinDir, $GuardDir, $SrcDir -Force | Out-Null
Copy-Item -Path (Join-Path $RepoWinDir "guard\*") -Destination $GuardDir -Recurse -Force
Copy-Item -Path (Join-Path $RepoWinDir "bin\*") -Destination $BinDir -Force
Copy-Item -Path (Join-Path $RepoWinDir "src\*") -Destination $SrcDir -Force
Copy-Item -Path (Join-Path $RepoWinDir "run_launcher.py") -Destination (Join-Path $InstallBase "run_launcher.py") -Force
Copy-Item -Path (Join-Path $RepoWinDir "run_daemon.py") -Destination (Join-Path $InstallBase "run_daemon.py") -Force
Copy-Item -Path (Join-Path $RepoWinDir "run_measure.py") -Destination (Join-Path $InstallBase "run_measure.py") -Force
Copy-Item -Path (Join-Path $RepoWinDir "firewall.ps1") -Destination (Join-Path $InstallBase "firewall.ps1") -Force
Copy-Item -Path (Join-Path $RepoWinDir "config.example.toml") -Destination (Join-Path $InstallBase "config.example.toml") -Force
$verFile = Join-Path $RepoWinDir "VERSION"
if (-not (Test-Path -LiteralPath $verFile)) {
    $verFile = Join-Path (Split-Path -Parent $RepoWinDir) "VERSION"
}
$guardVersion = "1.0.0"
if (Test-Path -LiteralPath $verFile) {
    $guardVersion = (Get-Content -LiteralPath $verFile -Raw).Trim()
    Copy-Item -LiteralPath $verFile -Destination (Join-Path $InstallBase "VERSION") -Force
} else {
    [System.IO.File]::WriteAllText((Join-Path $InstallBase "VERSION"), "$guardVersion`n", (New-Object System.Text.UTF8Encoding($false)))
}
$sysConfigPath = Join-Path $InstallBase "config.toml"
if ($ForceConfig -or (-not (Test-Path -LiteralPath $sysConfigPath))) {
    $cfgRaw = Get-Content -LiteralPath (Join-Path $RepoWinDir "config.example.toml") -Raw
    $cfgRaw = $cfgRaw -replace "(?m)^v2rayn_port\s*=\s*\d+", "v2rayn_port = $UpstreamPort"
    $cfgRaw = $cfgRaw -replace "(?m)^guard_proxy_port\s*=\s*\d+", "guard_proxy_port = $GuardProxyPort"
    [System.IO.File]::WriteAllText($sysConfigPath, $cfgRaw, (New-Object System.Text.UTF8Encoding($false)))
}

# 2. Compile tiny native .NET helpers via Windows built-in csc.exe
$csc = Join-Path $env:WINDIR "Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if (-not (Test-Path -LiteralPath $csc)) {
    throw "Built-in .NET compiler not found at $csc"
}
Write-Output "==> Compiling native Guard shims and kernel probe via csc.exe..."
$outClaude = Join-Path $BinDir "claude.exe"
$outGuardCli = Join-Path $BinDir "claude-guard.exe"
$outGate = Join-Path $BinDir "gate-client.exe"
$outProbe = Join-Path $BinDir "guard-probe.exe"
$srcClaude = Join-Path $SrcDir "ClaudeShim.cs"
$srcGate = Join-Path $SrcDir "GateClient.cs"
$srcProbe = Join-Path $SrcDir "GuardProbe.cs"

& $csc /nologo /optimize+ /target:exe "/out:$outClaude" $srcClaude
if ($LASTEXITCODE -ne 0) { throw "Failed to compile claude.exe shim" }
Copy-Item -LiteralPath $outClaude -Destination $outGuardCli -Force

& $csc /nologo /optimize+ /target:exe "/out:$outGate" $srcGate
if ($LASTEXITCODE -ne 0) { throw "Failed to compile gate-client.exe" }

& $csc /nologo /optimize+ /target:exe "/out:$outProbe" $srcProbe
if ($LASTEXITCODE -ne 0) { throw "Failed to compile guard-probe.exe" }

# Pre-compile Python bytecode for faster startup
& $realPython -I -m compileall -q $GuardDir

# 3. Write install metadata
$meta = [ordered]@{
    version          = $guardVersion
    installed_at     = (Get-Date).ToString("o")
    install_base     = $InstallBase
    real_claude_bin  = $realClaude
    python_exe       = $realPython
    probe_exe        = (Join-Path $BinDir "guard-probe.exe")
    gate_client_exe  = (Join-Path $BinDir "gate-client.exe")
    upstream_port    = $UpstreamPort
    guard_proxy_port = $GuardProxyPort
    gate_port        = 18411
    doh_port         = 18053
}
$metaJson = $meta | ConvertTo-Json -Depth 4
[System.IO.File]::WriteAllText((Join-Path $InstallBase "install-meta.json"), $metaJson, (New-Object System.Text.UTF8Encoding($false)))

# 4. Install official Windows managed-settings.json (C:\Program Files\ClaudeCode\managed-settings.json)
Write-Output "==> Installing official managed policy: $ManagedPath"
New-Item -ItemType Directory -Path $ManagedDir -Force | Out-Null
$managedRaw = Get-Content -LiteralPath (Join-Path $RepoWinDir "managed-settings.json") -Raw
[System.IO.File]::WriteAllText($ManagedPath, $managedRaw, (New-Object System.Text.UTF8Encoding($false)))

# 5. Harden NTFS ACLs (Admin-only write, Users ReadAndExecute)
Write-Output "==> Hardening NTFS ACLs on $InstallBase and $ManagedDir..."
Set-HardenedAcl -PathToLock $InstallBase
Set-HardenedAcl -PathToLock $ManagedDir

# 6. Apply Windows Defender Firewall Fail-Closed Outbound Rules
Write-Output "==> Applying Windows Defender Firewall outbound rules..."
& (Join-Path $InstallBase "firewall.ps1") `
    -Action apply `
    -ClaudeExe $realClaude `
    -ProbeExe (Join-Path $BinDir "guard-probe.exe") `
    -UpstreamPort $UpstreamPort `
    -GuardProxyPort $GuardProxyPort

# 7. Prepend C:\ProgramData\ClaudeWindowsGuard\bin to User PATH
Ensure-UserPathFront -DirToPrepend $BinDir

# 8. Register Logon Scheduled Task (optional, on by default)
if (-not $SkipTask) {
    Write-Output "==> Registering logon Scheduled Task '$TaskName'..."
    try {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
        $pythonw = Join-Path (Split-Path -Parent $realPython) "pythonw.exe"
        $taskPython = if (Test-Path -LiteralPath $pythonw) { $pythonw } else { $realPython }
        $taskAction = New-ScheduledTaskAction `
            -Execute $taskPython `
            -Argument ("-I `"" + (Join-Path $InstallBase "run_daemon.py") + "`"") `
            -WorkingDirectory $InstallBase
        $taskTrigger = New-ScheduledTaskTrigger -AtLogOn
        $taskSettings = New-ScheduledTaskSettingsSet `
            -AllowStartIfOnBatteries `
            -DontStopIfGoingOnBatteries `
            -ExecutionTimeLimit (New-TimeSpan -Seconds 0) `
            -MultipleInstances IgnoreNew
        Register-ScheduledTask `
            -TaskName $TaskName `
            -Action $taskAction `
            -Trigger $taskTrigger `
            -Settings $taskSettings `
            -Description "Claude Windows Guard local authorized HTTPS proxy, DoH resolver, and 13-point gate daemon." `
            -Force | Out-Null
        Write-Output "[OK] Registered Scheduled Task '$TaskName'."
    } catch {
        Write-Warning "Could not register Scheduled Task (daemon will still auto-start on demand): $($_.Exception.Message)"
    }
}

Write-Output ""
Write-Output "============================================================"
Write-Output "Claude Windows Guard installation complete!"
Write-Output "============================================================"
Write-Output "Open a NEW PowerShell/CMD terminal and verify:"
Write-Output "  where.exe claude"
Write-Output "  claude --version"
Write-Output "  claude --session-check"
Write-Output "  claude-guard doctor"

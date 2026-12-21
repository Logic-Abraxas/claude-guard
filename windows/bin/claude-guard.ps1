$ErrorActionPreference = 'Stop'
$GuardBin = Split-Path -Parent $MyInvocation.MyCommand.Path
$GuardExe = Join-Path $GuardBin 'claude-guard.exe'
if (Test-Path -LiteralPath $GuardExe) {
    & $GuardExe @args
    exit $LASTEXITCODE
}
$GuardHome = Split-Path -Parent $GuardBin
$env:PYTHONUTF8 = '1'
& python -I (Join-Path $GuardHome 'run_launcher.py') --guard-cli @args
exit $LASTEXITCODE

@echo off
setlocal
set "GUARD_HOME=%~dp0.."
if exist "%~dp0claude-guard.exe" (
    "%~dp0claude-guard.exe" %*
    exit /b %ERRORLEVEL%
)
set "PYTHONUTF8=1"
python -I "%GUARD_HOME%\run_launcher.py" --guard-cli %*
exit /b %ERRORLEVEL%

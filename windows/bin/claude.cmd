@echo off
setlocal
set "GUARD_HOME=%~dp0.."
if exist "%~dp0claude.exe" (
    "%~dp0claude.exe" %*
    exit /b %ERRORLEVEL%
)
set "PYTHONUTF8=1"
python -I "%GUARD_HOME%\run_launcher.py" %*
exit /b %ERRORLEVEL%

@echo off
"%~dp0claude-guard.exe" browser %*
exit /b %ERRORLEVEL%

@echo off
setlocal
set "BIN=%~dp0CyberVault.exe"
if "%CYBERVAULT_NO_ELEVATE%"=="1" (
  "%BIN%" --no-elevate %*
  exit /b %ERRORLEVEL%
)
net session >nul 2>&1
if %ERRORLEVEL% EQU 0 (
  "%BIN%" %*
) else (
  powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%BIN%' -Verb RunAs"
)

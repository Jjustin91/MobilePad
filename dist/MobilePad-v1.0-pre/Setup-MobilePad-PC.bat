@echo off
setlocal
title MobilePad PC Setup

:: Check for Administrator privileges; self-elevate cleanly via UAC if needed
net session >nul 2>&1
if %errorlevel% neq 0 (
  echo Requesting Administrator permission to configure Windows Firewall...
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -WorkingDirectory '%~dp0' -Verb RunAs"
  exit /b
)

set "APP_DIR=%~dp0"
if "%APP_DIR:~-1%"=="\" set "APP_DIR=%APP_DIR:~0,-1%"

echo ================================================
echo   MobilePad v1.0-pre - One-Time PC Setup
echo ================================================
echo.

echo [1/3] Configuring Windows Firewall (Private Network: UDP 47801 + TCP 47800)...
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$ErrorActionPreference='Stop'; " ^
  "if (-not (Get-NetFirewallRule -DisplayName 'MobilePad UDP 47801' -ErrorAction SilentlyContinue)) { " ^
  "  New-NetFirewallRule -DisplayName 'MobilePad UDP 47801' -Direction Inbound -Protocol UDP -LocalPort 47801 -Action Allow -Profile Private | Out-Null; " ^
  "  Write-Host '  + Added firewall rule: MobilePad UDP 47801' " ^
  "} else { Write-Host '  [OK] Firewall rule already exists: MobilePad UDP 47801' }; " ^
  "if (-not (Get-NetFirewallRule -DisplayName 'MobilePad TCP 47800' -ErrorAction SilentlyContinue)) { " ^
  "  New-NetFirewallRule -DisplayName 'MobilePad TCP 47800' -Direction Inbound -Protocol TCP -LocalPort 47800 -Action Allow -Profile Private | Out-Null; " ^
  "  Write-Host '  + Added firewall rule: MobilePad TCP 47800' " ^
  "} else { Write-Host '  [OK] Firewall rule already exists: MobilePad TCP 47800' }"
echo.

echo [2/3] Creating 'MobilePad PC' shortcut on Desktop...
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$ws = New-Object -ComObject WScript.Shell; " ^
  "$desktop = [Environment]::GetFolderPath('Desktop'); " ^
  "$lnk = $ws.CreateShortcut((Join-Path $desktop 'MobilePad PC.lnk')); " ^
  "$lnk.TargetPath = '%APP_DIR%\MobilePad-PC.exe'; " ^
  "$lnk.Arguments = '--pin-core 2'; " ^
  "$lnk.WorkingDirectory = '%APP_DIR%'; " ^
  "$lnk.IconLocation = '%APP_DIR%\MobilePad.ico,0'; " ^
  "$lnk.Description = 'MobilePad Low-Latency PC Companion'; " ^
  "$lnk.Save(); " ^
  "Write-Host ('  [OK] Created Desktop shortcut: ' + (Join-Path $desktop 'MobilePad PC.lnk'))"
echo.

echo [3/3] Checking ViGEmBus driver (optional, only required for Xbox 360 Gamepad mode)...
sc query ViGEmBus >nul 2>&1
if %errorlevel% equ 0 (
  echo   [OK] ViGEmBus virtual Xbox 360 controller driver is installed!
) else (
  echo   [INFO] ViGEmBus not detected.
  echo          Mouse, Keyboard, and Gyro Aiming already work without it.
  echo          For Virtual Xbox 360 Gamepad mode, install ViGEmBus from:
  echo          https://github.com/nefarius/ViGEmBus/releases
)

echo.
echo ================================================
echo   Setup Complete!
echo   Double-click 'MobilePad PC' on your Desktop to start.
echo ================================================
echo.
pause

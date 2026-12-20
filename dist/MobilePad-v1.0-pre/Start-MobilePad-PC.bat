@echo off
setlocal
title MobilePad PC Companion
cd /d "%~dp0"
"%~dp0MobilePad-PC.exe" --pin-core 2 %*
if %errorlevel% neq 0 (
  echo.
  echo MobilePad PC exited with error code %errorlevel%.
  pause
)

@echo off
setlocal
title Install MobilePad APK to Android Phone

set "APK=%~dp0MobilePad-v1.0-pre.apk"
if not exist "%APK%" (
  echo [ERROR] Could not find "%APK%".
  pause
  exit /b 1
)

set "ADB_EXE=adb"
where adb >nul 2>&1
if %errorlevel% neq 0 (
  if exist "%LOCALAPPDATA%\Android\Sdk\platform-tools\adb.exe" (
    set "ADB_EXE=%LOCALAPPDATA%\Android\Sdk\platform-tools\adb.exe"
  ) else (
    echo ADB was not found on this PC.
    echo No problem! Just copy "MobilePad-v1.0-pre.apk" to your phone via USB or Quick Share,
    echo then tap the APK file on your phone to install it directly.
    echo.
    pause
    exit /b 0
  )
)

echo Checking connected Android phone over USB...
"%ADB_EXE%" devices
echo.
echo Installing MobilePad-v1.0-pre.apk (if prompted on your phone screen, tap Install)...
"%ADB_EXE%" install -r "%APK%"
if %errorlevel% neq 0 (
  echo.
  echo [TIP] If the install failed with signature mismatch because a debug build was installed earlier,
  echo       uninstall the old MobilePad app on your phone first, then run this again.
  echo       On Xiaomi / POCO / HyperOS, also ensure "Install via USB" is enabled or copy the APK to your phone.
) else (
  echo.
  echo [OK] MobilePad installed! You can unplug USB or launch MobilePad directly from your phone home screen.
)
echo.
pause

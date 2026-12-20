================================================================
  MobilePad v1.0-pre  (Plug & Play Standalone Package)
================================================================

No Node.js, no Metro server, no Rust toolchain, and no terminal
commands required! Everything is pre-bundled and ready to run.

----------------------------------------------------------------
STEP 1 — Install the Android App (Standalone APK)
----------------------------------------------------------------
Option A (Easiest — works on any phone):
  1. Copy "MobilePad-v1.0-pre.apk" onto your Android phone
     (USB file transfer, Quick Share, Google Drive, etc.).
  2. Tap the APK on your phone and tap "Install".
     (If you previously installed an older debug dev-client build,
      uninstall it first so Android installs the standalone release.)

Option B (USB Debugging):
  Double-click "Install-Phone-APK.bat" while your phone is
  connected via USB.

----------------------------------------------------------------
STEP 2 — One-Time PC Setup
----------------------------------------------------------------
  Double-click "Setup-MobilePad-PC.bat"
    - Allows MobilePad UDP 47801 + TCP 47800 in Windows Firewall
    - Creates a "MobilePad PC" icon on your Desktop
    - Checks if ViGEmBus is installed (only needed for Xbox 360 Gamepad mode)

----------------------------------------------------------------
STEP 3 — Pair & Play!
----------------------------------------------------------------
  1. Double-click "MobilePad PC" on your Desktop
     (or double-click "MobilePad-PC.exe" in this folder).
  2. Open MobilePad on your phone and tap "Scan QR" to scan
     the QR code shown on your PC.
  3. Pick a layout (FPS Default, Gamepad Dual-Stick, Simple Keyboard,
     Desktop Pad, or create your own in "Edit") and tap "Play"
     for full-screen gaming! Press Android Back anytime for the menu.

----------------------------------------------------------------
TIPS
----------------------------------------------------------------
- Lowest latency (~1.2 ms one-way): Turn on USB Tethering on your
  phone and enter your PC's USB tether IP in MobilePad.
- Wireless (~2.0 ms one-way): Connect phone & PC to the same 5 GHz Wi-Fi
  (MobilePad auto-discovers your PC over mDNS automatically).
- Live Sensitivity & Deadzone: Open "Settings" inside the MobilePad
  phone app (or type `sens 1.5` / `gyro 18` / `settings` on PC).
- Switching PC mode: Type `mode gamepad` or `mode mk` in the PC
  companion window without disconnecting.
- Battery tip (Xiaomi/POCO/Samsung/OnePlus): In MobilePad -> Settings,
  set Android Battery Optimization to "Unrestricted" for zero Wi-Fi spikes.

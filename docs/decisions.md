# Architecture & Implementation Decisions

This file records decisions made where `SPEC.md` left implementation details open or ambiguous.

---

## M0 Decisions

### 1. SipHash-2-4 key and tag byte order
- **Decision:** Parse the 128-bit session key `key[0..16]` as two little-endian `u64` words (`k0 = u64::from_le_bytes(key[0..8])`, `k1 = u64::from_le_bytes(key[8..16])`), feed raw bytes `0..41` directly into SipHash-2-4 (`Hasher::write`, not slice length-prefixed `Hash::hash`), and write the 64-bit output to bytes `41..49` in **little-endian** byte order.
- **Why:** Matches SPEC section 5 ("All integers little-endian") and the official Aumasson & Bernstein (2012) reference vector (`key = 00..0f`, `msg = 00..0e` → `e5 45 be 49 61 ca 29 a1`). Verified identically in both Rust (`siphasher::sip::SipHasher24`) and pure zero-allocation Kotlin (`PacketWriter.kt`).

### 2. Fixed M0 test key
- **Decision:** Use `[0x00, 0x01, ..., 0x0F]` (Base64 `AAECAwQFBgcICQoLDA0ODw==`) as the fixed test key for Milestone M0 only, documented in `protocol/PROTOCOL.md`.
- **Why:** Matches the standard SipHash test key, makes hex dumps easy to inspect, and will be replaced by HKDF-SHA256 pairing keys in M3.

### 3. 64-bit button map allocation & M0 hardcoded button
- **Decision:** Defined all 64 bits in `protocol/PROTOCOL.md` (bits `0..15` gamepad with bit 15 `RESERVED_15`, bits `16..20` mouse, bits `21..63` 43 fixed IBM PC Set 1 keyboard scancodes covering all 26 letters `A–Z`, digits `1–5`, `Escape`, `Backspace`, `Tab`, `Enter`, `ControlLeft`, `ShiftLeft`, `AltLeft`, `Space`, and `ArrowUp/Down/Left/Right`, using `0xE0xx` to denote extended keys). M0's single full-screen button maps to bit `0` (`GAMEPAD_A`).
- **Why:** Gives a complete, unit-tested round-tripping scancode table ready for M1 `SendInput` while staying within the 43-bit keyboard budget of v1.

### 4. Echo packet sequence space independence
- **Decision:** Echo requests (`0x12`) and replies (`0x13`) carry an independent sequence number (`seq`) and echo both `seq` and `ts_us` unchanged, without modifying the input stream's `last_seq` freshness state on the PC receiver.
- **Why:** Prevents high-rate echo probes (100 Hz live / 1000 Hz benchmark) from interfering with input packet freshness checks or falsely dropping concurrent button packets.

### 5. Debug-build packet printing without violating PC receiver hot-path hard rules
- **Decision:** In `pc/crates/receiver`, the `TIME_CRITICAL` receiver loop never calls `println!`, `format!`, locks, or heap allocations—even in debug builds. Instead, `#[cfg(debug_assertions)]` enables a preallocated 256-slot lock-free SPSC ring buffer (`DebugRingProducer` / `DebugRingConsumer`). The receiver pushes decoded packets lock-free (dropping if full) and the main CLI thread prints them off the hot path. In `--release` builds, the ring buffer is compiled out completely.
- **Why:** Satisfies both M0 Deliverable 3 ("prints decoded packets (debug builds only)") and the hard rule ("No logging, allocation, locks, or string formatting in ... the PC receiver loop").

### 6. Session reset on 500 ms failsafe timeout
- **Decision:** After 500 ms with no valid input packet, `UdpReceiver` resets `SessionState` (`initialized = false`, `last_buttons = 0`).
- **Why:** Prepares the M1 failsafe hook and guarantees a reconnecting phone starting from `seq = 1` is accepted immediately rather than rejected as stale.

### 7. Android echo sender sharing the connected `DatagramChannel`
- **Decision:** `SenderThread` owns all writes to the connected `DatagramChannel` (both event-driven input packets and scheduled echo requests), while a dedicated `MobilePadEchoRx` thread blocks on `channel.read()` on the same socket and a background `MobilePadStats` thread computes and emits telemetry to JS at 4 Hz.
- **Why:** Eliminates multi-writer socket contention, guarantees zero allocations/locks/logs on both hot-path threads, keeps echo traffic on the exact same UDP 4-tuple and `IP_TOS=0xB8` path as input traffic, and keeps JS completely out of the touch/UDP loop.

### 8. Jitter and packet loss formulas
- **Decision:**
  - **Jitter:** mean absolute difference between consecutive RTT samples in chronological order across the window (`mean(|rtt[i] - rtt[i-1]|)`).
  - **Packet loss (live 1000-sample window):** percentage of the last up to 1,000 sent echo probes that have not received a reply, excluding probes sent less than 200 ms ago (in-flight grace window) so healthy in-flight packets are not reported as lost.
  - **30 s benchmark loss:** `(sent - received) / sent * 100%` evaluated after a 250 ms post-send drain grace window.
- **Why:** Simple, deterministic, lock-free to collect, and avoids false loss spikes during active probing.

### 9. Expo SDK 58 / React Native 0.88 New Architecture configuration
- **Decision:** Did not add deprecated `newArchEnabled: true` in `app/app.json` because Expo SDK 58 (`react-native` `0.88.2`) runs exclusively on New Architecture and removed `newArchEnabled` from `ExpoConfig`. Verified in generated Android `gradle.properties`.
- **Why:** Matches SDK 58 schema cleanly without `expo-doctor` config warnings.

### 10. Zero unapproved dependencies
- **Decision:** Added only crates listed in `SPEC.md` section 2 (`siphasher` in `protocol`, `windows` in `receiver`, none in `control` or `app`; CLI args parsed with `std::env::args` and Ctrl+C handled via `windows` `SetConsoleCtrlHandler`). On Android, implemented SipHash-2-4 directly in pure Kotlin (`PacketWriter.kt`) with only standard JDK/Android SDK + `expo-modules-core` and `junit:junit:4.13.2` (`testImplementation` only, matching `expo-secure-store` / `expo-camera`).
- **Why:** Strictly enforces "Use only dependencies listed in spec section 2. Ask before adding others."

---

## M1 Decisions

### 11. Preserving `last_seq` across 500 ms failsafe timeouts (strict replay rejection)
- **Decision:** Split `SessionState` tracking into `seq_initialized` (monotonic across the receiver's lifetime) and `motion_synced` (reset on 500 ms failsafe timeout). On failsafe timeout, `on_failsafe_timeout()` returns the held button bitmask for `SendInput` release and clears `motion_synced`, but **preserves `last_seq`**. On Android, `InputEngine.nextInputSeq()` is process-monotonic across reconnects.
- **Why:** Guarantees replaying any captured packet is rejected even after an idle gap > 500 ms, while preventing cursor jumps on the first genuinely fresh packet after failsafe. (In M3, new authenticated sessions will reset `SessionState` cleanly when a fresh session key is negotiated.)

### 12. Failsafe enforcement during continuous echo traffic
- **Decision:** Check `maybe_trigger_failsafe` not only on socket read timeout, but also on incoming `EchoRequest` and `Input` packets.
- **Why:** Because the phone sends 100 Hz echo probes on the same UDP socket, `recv_from` wakes every 10 ms and would otherwise never hit the 500 ms read timeout if input packets stopped while echo continued.

### 13. Single batched `SendInput` per packet with PC-side fractional sensitivity accumulator
- **Decision:** `WindowsSendInputInjector` builds all keyboard scancode events (`KEYEVENTF_SCANCODE` + `KEYEVENTF_EXTENDEDKEY` for `0xE0xx`), mouse button transitions, relative mouse motion, and wheel ticks into a stack-allocated `[INPUT; 64]` buffer and executes **one** `SendInput` syscall per packet. Mouse deltas are scaled on the PC by `--sensitivity` with a `f32` fractional remainder accumulator (`rem_x`, `rem_y`) so sub-pixel motion is never dropped.
- **Why:** Complies with SPEC section 4 rule 5 and section 9 ("one `SendInput` call (batched) ... per packet", zero allocations on the receiver thread).

### 14. Debug-only fault injection flags
- **Decision:** Added `--drop-pct`, `--dup-pct`, and `--reorder-pct` behind `#[cfg(debug_assertions)]` using a stack-only `xorshift64` PRNG in `receiver_loop`. Fault injection applies to `Input` packets only (leaving echo telemetry intact) and compiles out completely in `--release` builds.
- **Why:** Implements SPEC section 11 fault injection and M1's 30% packet-drop verification without adding any runtime cost or external PRNG crate.

### 15. M1 hardcoded native controls & Android instrumented test
- **Decision:** Kept dynamic JSON layouts out of M1 (reserved for M2) and rendered hardcoded `W/A/S/D`, `SPACE`, `LMB`, `RMB`, and a relative mouse drag pad directly in `ControllerView.kt` using preallocated arrays and `requestUnbufferedDispatch` + historical samples. Added `PacketWriterInstrumentedTest.kt` using SDK 58's `androidx.test.ext:junit:1.3.0` and `androidx.test:runner:1.7.0` (`androidTestImplementation` only).
- **Why:** Enables immediate end-to-end PC keyboard/mouse injection and 30%-loss testing on real hardware while strictly staying within Milestone M1 scope.

---

## M2 Decisions

### 16. Compact binary layout format (`MPL1`)
- **Decision:** Defined a fixed-stride little-endian binary format (`MPL1`): 8-byte header (`magic="MPL1"`, `version=1`, `mode`, `orientation`, `element_count <= 64`) followed by 48-byte fixed element records (`type`, `shape`, `behavior`, `flags`, `action_kind`, `param0`, `param1`, `label_len`, `x/y/w/h/deadzone` `f32`, `reserved`, 16-byte padded UTF-8 label).
- **Why:** Allows single-pass parsing off the hot path in `CompiledLayout.kt`, flat primitive arrays for zero-allocation hit-testing/drawing in `ControllerView.kt`, and atomic live layout swaps without touching or restarting `SenderThread`.

### 17. Reverse-Z hit-testing order
- **Decision:** Elements are drawn in array order (`0..count-1`) and hit-tested in reverse order (`count-1 downTo 0`).
- **Why:** Lets FPS layouts place a large background Look touchpad first and overlay action buttons (Fire/Aim/Jump) on top of it so tapping a button wins over the underlying touchpad.

### 18. Zero-allocation ~30 ms `tap` pulse implementation
- **Decision:** Implemented button `behavior: "tap"` via lock-free `tapButtons: AtomicLong` + `tapDeadlinesNs: AtomicLongArray(64)` in `InputEngine.kt`, expired directly in `SenderThread.runSenderLoop()` with `sleepNs` clamped to the earliest active tap deadline.
- **Why:** Achieves accurate ~30 ms button pulses without `Handler.postDelayed`, `Runnable` allocations, locks, or extra threads in `onTouchEvent`.

### 19. Analog stick Y-axis & WASD 8-way diagonal threshold
- **Decision:** Inverted screen Y (`ay = -uy * scaled * 32767`) for analog `left_stick`/`right_stick` so pushing a thumb UP outputs positive Y (Xbox 360 / XInput / ViGEm standard). For `wasd` joysticks and `dpad`, used `sin(22.5°) ≈ 0.3827` on the unit direction vector beyond the radial deadzone so cardinal and 45° diagonal inputs (e.g. W+D) activate evenly across octants.
- **Why:** Matches standard PC game & Xbox controller conventions and gives natural 8-way movement on touchscreens.

---

## M3 Decisions

### 20. Zero unapproved crates for HKDF-SHA256, CSPRNG, Base64url, and TCP JSON
- **Decision:** Implemented RFC 5869 HKDF-SHA256 (verified against FIPS 180-4 SHA-256 and RFC 5869 Appendix A.1), Base64url, and flat TCP line-JSON parsing directly in `pc/crates/protocol` & `pc/crates/control`, and used Windows `BCryptGenRandom` via the already-approved `windows` crate (`Win32_Security_Cryptography`). On Android, used built-in `javax.crypto.Mac("HmacSHA256")`, `java.net.Socket`, and `android.net.nsd.NsdManager`.
- **Why:** Keeps dependencies strictly within `SPEC.md` section 2 (`windows`, `mdns-sd`, `siphasher`, `qrcode`, `tokio`, `expo-secure-store`, `expo-camera`).

### 21. Proof-of-possession TCP `HELLO` & one-time QR token consumption
- **Decision:** The phone never sends the raw 128-bit pairing secret over TCP; instead it derives `session_key = HKDF-SHA256(secret, "mobilepad v1")` and sends `proof = SipHash-2-4(session_key, "mobilepad-hello:" || device_id)` in `HELLO`. Once a phone pairs against an active QR code, the one-time QR secret is consumed until the user runs `pair` again.
- **Why:** Prevents passive sniffing of the raw secret on LAN and blocks unauthorized devices from pairing silently or reusing a stale QR code.

### 22. Lock-free multi-device `KeyRing` with instant revocation on the PC receiver hot path
- **Decision:** Shared an `Arc<KeyRing>` (16 atomic key slots + monotonic `version: AtomicU64`) between the Tokio control server and the `TIME_CRITICAL` receiver thread. The receiver performs a single `Acquire` load of `version` and refreshes a stack-local cache only on pair/revoke events; if the active device was revoked, held inputs are released immediately and all subsequent packets from that key are silently dropped.
- **Why:** Preserves zero locks, zero allocations, and zero logging in `receiver_loop` while guaranteeing a revoked device can immediately no longer move the mouse or hold keys.

### 23. Android mDNS API 34+ compatibility & `MulticastLock`
- **Decision:** `MdnsDiscovery.kt` branches on `Build.VERSION.SDK_INT >= 34` to use `NsdManager.registerServiceInfoCallback` (falling back to `resolveService` on API 24–33) and acquires `WifiManager.MulticastLock` while browsing `_mobilepad._tcp.`.
- **Why:** Avoids deprecated NSD callbacks on Android 14/15 devices (such as POCO F5 Android 15) and prevents OEM Wi-Fi filters from dropping mDNS multicast replies.

---

## M4 Decisions

### 24. Wire bit 15 (`GYRO_ENABLE`) and display-aligned `gyro_x/y/z` sign convention
- **Decision:** Assigned previously reserved bit 15 of `buttons` (`0x8000`) to `GYRO_ENABLE`. `SensorThread.kt` remaps raw Android gyroscope rates `[ωx, ωy, ωz]` according to `Display.rotation` (`ROTATION_0/90/180/270`) using $\dot{\vec{n}} = \vec{\omega} \times (0, 0, -1)$ so wire `gyro_x` is always display-right (`+dx`) and `gyro_y` is always display-down (`+dy`) regardless of phone orientation.
- **Why:** Keeps aiming direction consistent in portrait, landscape-left, and landscape-right while leaving all sensitivity, deadzone, bias, and smoothing parameters on the PC.

### 25. PC 25 ms stillness/bias gate over 400 Hz `0.01°` gyro quantization
- **Decision:** Because a single quantized `±1 cdeg` (`0.01°`) increment over a 2.5 ms (400 Hz) packet has an instantaneous rate of `4.0 deg/s`, `GyroProcessor` tracks a 25 ms activity/bias estimator across all packets (including `0`-delta packets) to gate the radial deadzone (`1.2 deg/s` default), then scales the raw un-smoothed angle delta when `gyro_smoothing == 0.0`.
- **Why:** Guarantees zero drift accumulation when stationary at 400 Hz while adding zero smoothing lag during active aiming.

---

## M5 Decisions

### 26. Virtual Xbox 360 backend via `vigem-client` with lazy/on-demand plug-in and lock-free mode switching
- **Decision:** Added `vigem-client` (pure Rust, approved in `SPEC.md` §2) in `pc/crates/receiver` and wrapped it in `ModeSwitchingInjector` (`HybridInjector`) alongside `WindowsSendInputInjector`. Starting in `--mode mouse_keyboard` (default) does NOT require ViGEmBus or attach an unused virtual controller; starting with `--mode gamepad` or running `mode gamepad` at the CLI attaches a virtual wired Xbox 360 controller off the hot path and transfers ownership to the `TIME_CRITICAL` receiver via a single lock-free `AtomicPtr` (`GamepadHandoff`), performing zero allocations, zero deallocations, and zero locks on the receiver thread. Switching modes releases held inputs on the previous backend immediately; missing ViGEmBus fails cleanly with `https://github.com/nefarius/ViGEmBus/releases`.
- **Why:** Keeps Mouse/Keyboard users unaffected by missing ViGEmBus or phantom controllers while giving Gamepad users instant zero-alloc `DeviceIoControl` updates and seamless runtime `mode mk` / `mode gamepad` switching.

### 27. Unconditional failsafe release for analog-stick-only and trigger-only gamepad states
- **Decision:** Updated `receiver_loop` failsafe, session-switch, key-revocation, and shutdown paths to invoke `injector.release_buttons(held)` unconditionally even when `held == 0`, so `ViGEmGamepad::reset_neutral()` always centers deflected analog sticks (`lx/ly/rx/ry`) and zeroes triggers (`lt/rt`) when no digital buttons were held.
- **Why:** Satisfies `SPEC.md` §5 ("If no packet is received for 500 ms, release all held buttons/keys and zero sticks") while `WindowsSendInputInjector` still skips `SendInput` when `held == 0`.

---

## M6 Decisions

### 28. Zero new npm dependencies for profile persistence, drag/resize editor, and JSON file import/export
- **Decision:** Stored user profiles in `<documentDirectory>/mobilepad_profiles_v1.json` via Expo SDK 58's already-bundled native `FileSystem` module (`requireOptionalNativeModule('FileSystem')`), implemented drag/resize directly with React Native's built-in `PanResponder`, and implemented JSON import/export via Android's native SAF file/folder pickers (`FileSystem.pickFileAsync` / `pickDirectoryAsync`) plus React Native `Share.share` and a direct clipboard paste/copy text box.
- **Why:** Strictly obeys `SPEC.md` §14 rule 6 (zero unapproved packages), avoids `expo-secure-store`'s 2 KB size warning for large custom layouts, keeps touch-to-UDP hot paths completely untouched, and works immediately over Metro without an APK rebuild.

### 29. Four built-in templates plus Blank canvas and snap-to-grid editing
- **Decision:** Added `PRESET_SIMPLE_KEYBOARD` alongside `PRESET_FPS`, `PRESET_GAMEPAD`, and `PRESET_DESKTOP` (fulfilling SPEC §7's FPS / gamepad / simple keyboard templates), plus a `Blank` from-scratch option, optional 2% / 5% snap grid, fine 1% position/size steppers, and `Send Back` / `Bring Front` z-order controls in `LayoutEditorScreen`.
- **Why:** Lets users build a clean, aligned custom layout from scratch (including buttons overlaid on top of a background Look touchpad) in well under 3 minutes and push it live to native `ControllerView` immediately via `compileLayout` + `setLayout`.

---

## M7 Decisions

### 30. Small UDP socket buffers (`16 KB`), DSCP EF (`0xB8`) kernel readback, and optional PC core affinity
- **Decision:** Configured `SO_RCVBUF` / `SO_SNDBUF` to `16,384` bytes on Android `DatagramChannel` and `SO_RCVBUF = 16,384` bytes + `IP_TOS = 0xB8` on Windows `UdpSocket` (via `windows` crate `Win32_Networking_WinSock`), reading back actual kernel options for runtime verification in the PC startup banner and Android Settings diagnostics. Added `--pin-core <N>` on PC using `SetThreadAffinityMask`.
- **Why:** Prevents stale datagrams from queuing in oversized OS buffers, proves DSCP EF (`0xB8`) marking is applied on Android, and lets users pin the `TIME_CRITICAL` receiver thread to a dedicated core for lower tail jitter.

### 31. Auto-renewed WakeLock lease & Settings-controlled echo probe overhead
- **Decision:** Replaced the fixed 1-hour `WakeLock` timeout with a 15-minute lease renewed every 5 minutes off the hot path in `runStatsLoop()`, and tied continuous 100 Hz echo probing to the persisted **Debug Latency Overlay** toggle in Settings (stopping background echo probes when the overlay is disabled, while still running 1000 Hz during explicit 30 s benchmarks). Added **p99 consecutive jitter** (`jitterP99Ms`) to `BenchmarkSummary`.
- **Why:** Prevents wake-lock expiration during long soak sessions, removes unnecessary radio wakeups during gameplay when diagnostics aren't needed, and reports exact p99 jitter for M7 acceptance verification.

### 32. In-app OEM battery optimization warning, anti-cheat disclosure, and sticky immersive fullscreen
- **Decision:** Added `getDeviceDiagnostics()` + `openBatteryOptimizationSettings()` + `setImmersiveMode(true)` in `MobilepadNativeModule.kt` and exposed them in `SettingsModal.tsx` alongside the `SPEC.md` §12 anti-cheat and Windows Firewall documentation.
- **Why:** Directly warns users on aggressive OEM ROMs (e.g., Xiaomi/HyperOS) if battery restrictions are active, documents anti-cheat boundaries transparently, and provides full edge-to-edge playable screen space.

---

## Post-M7 Enhancements

### 33. Lock-free live PC sensitivity/deadzone tuning with persisted `settings.tsv` and authenticated TCP `SETTINGS` sync
- **Decision:** Added `AtomicInjectionSettings` (six `AtomicU32` bit-packed `f32`s + monotonic `AtomicU64` version) shared between the UDP receiver hot path, PC interactive CLI (`sens`, `gyro`, `gyro-dz`, `smooth`, `deadzone`, `settings`, `reset-settings`), and TCP control channel (`SETTINGS {"device_id","proof",...}` verified with the paired HKDF-SHA256 proof; `HELLO` `OK` now also returns active tuning values). Values sanitize safely and persist in `<data_dir>/settings.tsv`. Phone `SettingsModal` displays live thumb-friendly controls synced over debounced TCP 47800.
- **Why:** Preserves `SPEC.md` §4 rules 4 & 5 completely — zero locking/allocation on the UDP receiver hot path (one `Acquire` load of `version` per packet) and 100% of mouse/gyro/deadzone math remains on the PC while giving players instant tuning from either phone or PC without disconnecting.

### 34. Lock-free native WASD joystick counter-strafe (instant stop on release)
- **Decision:** Implemented `WasdCounterStrafe` inside `mobilepad-native` (Kotlin) driven strictly by `TYPE_JOYSTICK` elements with `ACTION_WASD`, tracking X (`A`/`D`) and Y (`W`/`S`) axes independently with a `75 ms` minimum-hold filter and configurable `20–150 ms` opposite-key brake pulse (`0 ms` = OFF by default). Uses `InputEngine`'s existing lock-free `tapButtons` / `SenderThread.expireTaps` nanosecond deadline timer with strict pre-cancel / static-set / post-cancel / trigger ordering so opposing keys (`W`+`S` or `A`+`D`) never overlap or gap on the wire.
- **Why:** Keeps counter-strafing isolated to WASD joysticks (never misfiring on regular keyboard buttons or chat), adds zero allocations/locks/threads on the hot path, and remains OFF by default with clear competitive anti-cheat guidance in Settings.

### 35. Multi-touch Look Pad stability & zero-tearing mouse motion
- **Decision:** Enforced single-finger ownership on `TYPE_TOUCHPAD` (ignoring accidental 2nd/palm touches while aiming), processed active Look Pad pointers continuously during `ACTION_POINTER_DOWN`/`ACTION_POINTER_UP` with a zero-lag capacitive crosstalk spike guard (`TouchpadFilter`), packed `mouseX`/`mouseY` into one atomic 64-bit `AtomicLong` (`mouseXY`) to eliminate diagonal tearing across UDP packets, offloaded button haptics asynchronously via a preallocated `Runnable` (plus a Settings toggle), throttled redundant joystick `invalidate()` redraws to ≥ 2% knob travel, and separated `MOUSEEVENTF_MOVE` from mouse button flags inside PC `SendInput`'s single batched call.
- **Why:** Eliminates Look Pad stutters, freezes, diagonal staircasing, and capacitive aim spikes when pressing multiple buttons simultaneously during fast FPS gameplay.









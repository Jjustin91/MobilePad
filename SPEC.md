# SPEC: MobilePad — Low-Latency Phone-as-Mouse/Keyboard/Gamepad for PC

> Working title: **MobilePad** (rename freely).
> Audience: an AI coding agent (and a human reviewer). Build in the milestone order given. Do not skip ahead.

---

## 1. Goal

A mobile app that turns a phone into a customizable PC controller (mouse + keyboard layout, gamepad layout, touchpad, gyro aiming) with the **lowest practical input latency**, similar in concept to OMNI by Tugeru.

**Design principle:** JavaScript is never in the input hot path. React Native/Expo handles UI, layout editing, and settings only. Touch handling, sensor reading, packet building, and UDP sending all run natively.

### Target latency (phone input → PC injection, excluding game/OS)
| Transport | Target |
|---|---|
| USB tethering | 4–8 ms |
| 5 GHz Wi-Fi | 8–20 ms (jitter-dependent) |

"Zero latency" is not achievable and must not be claimed in UI or marketing. Use "ultra-low latency".

### Non-goals (v1)
- iOS support (port later; Android first)
- macOS/Linux PC companion
- Cloud relay / internet play
- Bluetooth HID mode
- Anti-cheat bypass or any attempt to evade anti-cheat

---

## 2. Tech Stack

| Component | Choice |
|---|---|
| Phone app UI | Expo (React Native, **New Architecture enabled**), TypeScript, **development builds** (`expo-dev-client`), NOT Expo Go |
| Phone native hot path | Custom **Expo Module** (`expo-modules-api`), Kotlin, Android only for v1 |
| PC companion | **Rust** (Windows 10/11), crates: `windows`, `mdns-sd`, `siphasher`, `qrcode`, `tokio` (control channel only, NOT in hot path) |
| Virtual gamepad | **ViGEmBus** (via `vigem-client` crate or equivalent) |
| Mouse/keyboard injection | `SendInput` (default); optional Interception driver backend later |
| Transport (input) | UDP, connected socket, no retransmits |
| Transport (control/pairing) | TCP |

---

## 3. Repository Layout

```
mobilepad/
├─ SPEC.md
├─ protocol/
│  └─ PROTOCOL.md              # packet layout (mirrors section 5), test vectors
├─ app/                        # Expo app
│  ├─ app.json / eas.json
│  ├─ src/
│  │  ├─ screens/              # Home, Pair, Play, LayoutEditor, Settings
│  │  ├─ layout/               # layout types, validation, compiler (JSON → compact binary)
│  │  ├─ store/                # profiles, persistence (MMKV or AsyncStorage)
│  │  └─ native/               # TS bindings for the native module
│  └─ modules/
│     └─ mobilepad-native/     # Expo Module (Kotlin)
│        └─ android/src/main/java/.../
│           ├─ ControllerView.kt
│           ├─ InputEngine.kt
│           ├─ SensorThread.kt
│           ├─ SenderThread.kt
│           └─ PacketWriter.kt
└─ pc/                         # Rust workspace
   ├─ Cargo.toml
   └─ crates/
      ├─ protocol/             # packet parse/build, MAC, shared with tests
      ├─ receiver/             # UDP hot path + injection
      ├─ control/              # TCP pairing, mDNS, settings
      └─ app/                  # tray UI / CLI entry point
```

---

## 4. High-Level Architecture

```
PHONE (Android)                                     PC (Windows)
┌─────────────────────────────┐              ┌───────────────────────────────┐
│ Expo/RN (NOT hot path)      │              │ Companion (Rust)              │
│  layout editor, profiles,   │              │                               │
│  pairing UI, settings       │              │ Receiver thread (TIME_CRIT)   │
│     │ compiled layout       │              │  recv → verify MAC → drop     │
│     ▼ (on change only)      │     UDP      │  stale → diff state →         │
│ Native Expo Module          │   ~49 B      │  SendInput / ViGEm            │
│  ControllerView (touch)  ───┼────────────► │                               │
│  SensorThread (gyro)        │ USB tether   │ Control thread (TCP + mDNS)   │
│  InputState (atomics)       │  or 5GHz     │  pairing, settings            │
│  SenderThread (UDP)         │              └───────────────────────────────┘
└─────────────────────────────┘
```

### Hard rules
1. No touch or sensor event may cross the React Native bridge/JS thread.
2. No allocation, locking, or logging in the hot path (phone sender, phone sensor/touch callbacks, PC receiver).
3. Input state is **full-state, not events**: every packet carries complete button state and cumulative motion counters, so any lost packet is repaired by the next.
4. Never retransmit old input. Only newest state matters.
5. Sensitivity, smoothing, deadzones, and curves live on the **PC**, so users tune them without touching the phone.

---

## 5. Wire Protocol v1

All integers **little-endian**. Input datagram = **49 bytes**.

| Offset | Size | Field | Type | Notes |
|---|---|---|---|---|
| 0 | 1 | `ver_type` | u8 | high nibble = version (1), low nibble = type: `0x1` input, `0x2` echo request, `0x3` echo reply |
| 1 | 2 | `seq` | u16 | wrapping sequence number |
| 3 | 4 | `ts_us` | u32 | sender monotonic microseconds (wraps), for latency measurement |
| 7 | 8 | `buttons` | u64 | bitmask, full state (see button map below) |
| 15 | 2 | `lx` | i16 | left stick X |
| 17 | 2 | `ly` | i16 | left stick Y |
| 19 | 2 | `rx` | i16 | right stick X |
| 21 | 2 | `ry` | i16 | right stick Y |
| 23 | 1 | `lt` | u8 | left trigger |
| 24 | 1 | `rt` | u8 | right trigger |
| 25 | 4 | `mouse_x` | i32 | **cumulative** counter, wrapping |
| 29 | 4 | `mouse_y` | i32 | **cumulative** counter, wrapping |
| 33 | 2 | `wheel` | i16 | **cumulative** counter, wrapping |
| 35 | 2 | `gyro_x` | i16 | **cumulative**, units of 0.01°, wrapping |
| 37 | 2 | `gyro_y` | i16 | same |
| 39 | 2 | `gyro_z` | i16 | same |
| 41 | 8 | `tag` | [u8;8] | SipHash-2-4 (128-bit key) over bytes `0..41` |

### Receiver rules
- Verify `tag`; silently drop on failure (no response, no logging in hot path).
- `seq` freshness uses wrapping comparison: accept if `(seq - last_seq) as i16 > 0`. Otherwise drop.
- Deltas: `delta = current.wrapping_sub(last)` for `mouse_*`, `wheel`, `gyro_*` (use matching integer width).
- On first valid packet of a session, set `last = current` and emit **no** motion (avoids a jump).
- If no packet is received for **500 ms**, release all held buttons/keys and zero sticks (failsafe against stuck input).

### Sender rules
- Event-driven: a send is triggered by any input change. Multiple changes between wakeups coalesce into one packet.
- Also send a **heartbeat packet every 10 ms** (100 Hz) while any button is held or sensors are active, and every **250 ms** when idle, so state self-heals and the failsafe does not trigger.
- Request gyro at 400 Hz, no batching. Accumulate into counters; do not send raw samples.

### Echo (latency measurement)
- Phone sends type `0x2` with `ts_us`; PC replies type `0x3` echoing `ts_us` unchanged (same MAC rules).
- Phone computes RTT = `now_us - ts_us`. One-way estimate = RTT / 2. Expose in a debug overlay.

### Button map (bit index in `buttons`)
Define in `protocol/PROTOCOL.md` as a single table used by both sides. Suggested allocation:
- bits 0–15: gamepad (A, B, X, Y, LB, RB, LS, RS, Start, Back, Guide, DPad U/D/L/R, reserved)
- bits 16–20: mouse (L, R, M, X1, X2)
- bits 21–63: keyboard keys, mapped by a fixed table of scancodes → bit index (agent: generate this table and unit-test round-tripping; up to 43 simultaneously-trackable keys is sufficient for v1, extra keys use a second mapping page flagged in a future protocol version)

### Security
- Pairing produces a 128-bit random secret. Session key = HKDF-SHA256(secret, info = `"mobilepad v1"`).
- PC rejects any packet with a bad tag. Unpaired devices get no response.
- The PC companion must have a visible "paired devices" list with revoke.

---

## 6. Pairing & Discovery (control channel)

1. PC companion shows a **QR code** encoding: `mobilepad://<pc_ip>:<tcp_port>?s=<base64url secret>&n=<pc name>`.
2. Phone scans the QR, opens TCP to `pc_ip:tcp_port`, sends `HELLO { device_name, protocol_version }`.
3. PC replies `OK { udp_port }`. Both derive the session key from the secret. Phone stores `{pc_name, ip, tcp_port, secret}` securely (Android Keystore-backed storage, e.g. `expo-secure-store`).
4. On later launches, phone finds the PC via **mDNS** (`_mobilepad._tcp.local`) and reconnects with the stored secret, no QR needed.
5. Default ports: TCP `47800`, UDP `47801` (configurable).
6. USB tethering: no special code. The phone simply targets the PC's tether-interface IP. Provide a manual IP entry fallback.

---

## 7. Layout System

Layouts are authored and stored as JSON on the phone, edited in React Native, and **compiled** to a compact binary structure pushed to the native `ControllerView` on change (never per touch).

### Layout JSON (v1)
```json
{
  "version": 1,
  "name": "FPS Default",
  "orientation": "landscape",
  "mode": "mouse_keyboard",
  "elements": [
    {
      "id": "btn_jump",
      "type": "button",
      "shape": "circle",
      "x": 0.88, "y": 0.70, "w": 0.10, "h": 0.18,
      "label": "Jump",
      "action": { "kind": "key", "code": "Space" },
      "behavior": "hold",
      "haptic": true
    },
    {
      "id": "stick_move",
      "type": "joystick",
      "x": 0.08, "y": 0.55, "w": 0.22, "h": 0.40,
      "action": { "kind": "wasd" },
      "deadzone": 0.1
    },
    {
      "id": "pad_look",
      "type": "touchpad",
      "x": 0.50, "y": 0.0, "w": 0.50, "h": 0.65,
      "action": { "kind": "mouse_move" }
    },
    {
      "id": "gyro_toggle",
      "type": "button",
      "shape": "rect",
      "x": 0.45, "y": 0.05, "w": 0.08, "h": 0.12,
      "action": { "kind": "gyro_enable" },
      "behavior": "toggle"
    }
  ]
}
```

- Coordinates are **normalized (0–1)** of the screen, so layouts survive different phones.
- Element types v1: `button` (circle/rect), `joystick` (wasd, left_stick, right_stick), `touchpad` (mouse_move, scroll), `dpad`.
- Button `behavior`: `hold`, `toggle`, `tap` (pulse ~30 ms).
- Action kinds: `key`, `mouse_button`, `gamepad_button`, `gamepad_axis`, `wasd`, `mouse_move`, `scroll`, `gyro_enable`.
- Native side does hit-testing, draws pressed state, and fires haptics on touch-down **before** the packet is sent.

### Layout editor (RN)
- Drag, resize, add/delete elements, per-element property panel.
- Profiles: create, duplicate, rename, delete, export/import as JSON (share via file/clipboard).
- Include 2–3 built-in templates (FPS, gamepad, simple keyboard).

---

## 8. Android Native Module (`mobilepad-native`)

### Exposed to JS
```ts
NativeModule.setLayout(compiled: ArrayBuffer): void
NativeModule.connect(host: string, port: number, keyBase64: string): void
NativeModule.disconnect(): void
NativeModule.setGyroEnabled(on: boolean): void
NativeModule.startEchoProbe(): void
// events (low frequency only): onConnectionState, onLatencyStats(rttMs, jitterMs, lossPct)
// native view: <ControllerView />
```

### Components
- **ControllerView.kt**: custom `View`. On `ACTION_DOWN` call `requestUnbufferedDispatch(event)`. Read **all historical samples** via `getHistoricalX/Y` on every `ACTION_MOVE`. Hit-test against the compiled layout. Draw pressed states directly. Trigger haptics instantly.
- **InputEngine.kt**: maps pointers to elements, owns the shared input state. State is **lock-free** (atomics / `VarHandle`): button bitmask, axes, cumulative mouse/wheel counters, cumulative gyro counters. No allocation after init.
- **SensorThread.kt**: `HandlerThread` at `THREAD_PRIORITY_URGENT_AUDIO`; register gyroscope at 2500 µs (400 Hz) with `maxReportLatency = 0`. Request `HIGH_SAMPLING_RATE_SENSORS` permission (required for >200 Hz on Android 12+). Integrate angular velocity × dt into counters (0.01° units). Call `sender.kick()`.
- **SenderThread.kt**: dedicated thread, `THREAD_PRIORITY_URGENT_AUDIO`. Connected `DatagramChannel`, preallocated direct `ByteBuffer`, `IP_TOS = 0xB8`. Loop: park until kicked or heartbeat timeout → build packet from state → compute SipHash tag → `write()`. Also receives echo replies on the same socket via a second small thread.
- **Power/network**: partial wake lock + `WifiLock(WIFI_MODE_FULL_LOW_LATENCY)` (Android 10+) while connected. Keep screen on during play (`FLAG_KEEP_SCREEN_ON`). Foreground service is optional for v1.

### Hot-path constraints (enforce in code review)
- No `Log.*`, no string formatting, no object allocation, no JS calls in: `onTouchEvent`, sensor callback, sender loop.
- Debug counters must be plain atomics read by a low-frequency timer.

---

## 9. PC Companion (Rust)

### Receiver thread
- Dedicated OS thread, `SetThreadPriority(THREAD_PRIORITY_TIME_CRITICAL)`, call `timeBeginPeriod(1)`, optionally pin to a core.
- Blocking `recv` on a bound UDP socket (large receive buffer not needed; small queue is preferable so stale packets don't accumulate. Drain and use only the newest if multiple are queued).
- Pipeline: parse → verify MAC → freshness check → compute deltas → apply settings (sensitivity, smoothing, deadzone) → **one** `SendInput` call (batched) or one ViGEm report update per packet.
- No logging, allocation, or UI interaction on this thread. Stats via atomics read by a UI timer.
- Failsafe: if 500 ms pass without a valid packet, release all inputs (use `recv` timeout).

### Injection modes
- **Mouse/Keyboard**: `SendInput` with `KEYEVENTF_SCANCODE` for keys, `MOUSEEVENTF_MOVE` (relative) for mouse, `MOUSEEVENTF_WHEEL`. Diff `buttons` vs previous state to emit only changes.
- **Gamepad**: ViGEmBus virtual Xbox 360 controller; map sticks/triggers/buttons directly. Show a clear error with install link if ViGEmBus is missing.
- Gyro → mouse: `gyro_delta × sensitivity` (per-axis), with optional smoothing (low-pass, off by default) and an on/off toggle driven by the `gyro_enable` action bit.

### Control thread (async, off hot path)
- TCP pairing server, mDNS advertisement, QR generation, paired-device list, settings persistence (TOML/JSON), echo replies are handled on the **receiver** thread (they are trivial) to keep RTT honest.

### PC UI (v1 minimal)
- System tray app or simple window: connection status, QR pairing, paired devices (revoke), sensitivity sliders, mode select (mouse/keyboard vs gamepad), live latency/loss stats.

---

## 10. Milestones (build in this order)

Each milestone has acceptance criteria. Do not start the next until the current passes.

### M0 — Skeleton & measurement harness
- Monorepo scaffold, Expo dev build runs on an Android device, Rust workspace builds on Windows.
- Native module with one hardcoded full-screen button that sends the real packet format (MAC may be a fixed test key) at event time.
- PC receiver prints packets (debug build only) and replies to echo.
- **Accept:** round-trip echo works; debug overlay on phone shows RTT, median/p99/jitter over 1000 samples, for both USB tether and Wi-Fi. Record baseline numbers in `docs/benchmarks.md`.

### M1 — Real protocol & injection
- `protocol` crate with parse/build/MAC + unit tests and shared test vectors (`protocol/PROTOCOL.md`) that the Kotlin `PacketWriter` must also match byte-for-byte (add an instrumented test).
- Receiver: freshness check, cumulative-delta logic, failsafe, `SendInput` keyboard + mouse buttons + relative mouse movement.
- **Accept:** hardcoded buttons type keys on PC; dropping 30% of packets (simulate) causes no stuck keys and no lost mouse movement; replaying captured packets is rejected.

### M2 — Native touch surface & layouts
- `ControllerView` with hit-testing, multitouch, unbuffered dispatch, historical samples, instant press feedback + haptics.
- Layout JSON schema, validator, compiler → binary, `setLayout` bridge.
- Elements: button, joystick (WASD + analog), touchpad (mouse move, scroll).
- **Accept:** two thumbs can hold WASD joystick and move the mouse touchpad simultaneously; no JS calls occur during touch (verify with a profiler/trace); layout changes apply without restarting the connection.

### M3 — Pairing & discovery
- QR pairing, key derivation, secure storage, mDNS reconnect, manual-IP fallback, paired-device list/revoke on PC.
- **Accept:** fresh install pairs in under 10 seconds; revoked device can no longer move the mouse; wrong-key packets are dropped.

### M4 — Gyro
- `SensorThread`, cumulative gyro counters, PC-side gyro→mouse with sensitivity + optional smoothing, `gyro_enable` toggle element.
- **Accept:** gyro aiming works at ≥200 Hz effective rate on test device; no drift accumulation when phone is still (deadzone/bias handling on PC); toggle reliably enables/disables.

### M5 — Gamepad mode
- ViGEm virtual Xbox 360 pad; layout `mode: "gamepad"`; analog sticks, triggers, d-pad.
- **Accept:** Windows "Set up USB game controllers" shows the pad responding correctly; a gamepad test site/game reads all inputs.

### M6 — Layout editor & profiles
- Drag/resize editor, property panel, templates, profile CRUD, JSON import/export.
- **Accept:** a user can build a custom layout from scratch in under 3 minutes and use it immediately.

### M7 — Polish & latency tuning
- Heartbeat tuning, `WifiLock`, wake lock, DSCP marking verified, receiver thread priority/affinity, debug latency overlay toggle in Settings.
- Benchmarks re-run and compared with M0; document results.
- **Accept:** USB tethering median one-way estimate ≤ 3 ms network portion; p99 jitter documented.

---

## 11. Testing Strategy

- **Unit tests**: protocol encode/decode, MAC, wrapping arithmetic (seq, counters), button diffing, layout validation.
- **Cross-language test vectors**: fixed input → exact expected bytes; run in both Rust and Kotlin.
- **Fault injection**: PC-side option to randomly drop/reorder/duplicate packets in a debug build; verify no stuck keys, no cursor drift.
- **Soak test**: 1 hour continuous connection; no memory growth, no thread starvation.
- **Latency benchmark mode**: echo probe at 1000 Hz for 30 s, output histogram (median, p95, p99, max).

---

## 12. Known Risks / Notes

- **Anti-cheat**: many competitive games block `SendInput`/virtual devices. Document this clearly in-app. Do not add evasion features.
- **Android OEM variability**: touch sampling rate, sensor rates, and background restrictions differ per device. Detect and display actual sensor rate; warn if battery optimization is enabled for the app.
- **iOS (future)**: no equivalent of `requestUnbufferedDispatch`, and gyro rate is limited; plan a Swift module with the same interface and protocol. Out of scope for v1.
- **USB tethering on iPhone/Windows** requires Apple drivers; again out of scope for v1.
- **Windows firewall**: companion must prompt/guide the user to allow UDP/TCP on private networks.
- **Wrapping math**: all counters/seq use wrapping arithmetic. Test wraparound explicitly.

---

## 13. Definition of Done (v1)

- Android app + Windows companion installable and documented.
- Pairs via QR, reconnects automatically, works over USB tethering and 5 GHz Wi-Fi.
- Mouse/keyboard mode and gamepad mode both functional with custom layouts and gyro aiming.
- Measured latency numbers documented honestly in `docs/benchmarks.md`.
- No JS involvement in the touch → UDP path, verified.

---

## 14. Instructions to the Coding Agent

1. Read this entire spec before writing code.
2. Work milestone by milestone. At the end of each, summarize what passed against the acceptance criteria.
3. When a spec detail is ambiguous, choose the simplest option that preserves the hard rules in section 4 and note the decision in `docs/decisions.md`.
4. Never introduce JS, logging, locks, or allocations into hot paths listed in sections 8 and 9.
5. Keep the protocol definition in one place (`protocol/PROTOCOL.md`) and make both implementations match it.
6. Ask before adding dependencies not listed in section 2.
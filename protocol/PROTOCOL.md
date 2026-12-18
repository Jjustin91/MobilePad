# MobilePad Wire Protocol v1

This document is the single source of truth for the MobilePad UDP wire protocol shared by both the Android native module (`app/modules/mobilepad-native`) and the Windows PC companion (`pc/crates/protocol`).

---

## 1. Datagram Layout (49 bytes, little-endian)

All multi-byte integers are encoded in **little-endian** byte order. Every UDP datagram (input, echo request, echo reply) has a fixed length of **49 bytes**. Default UDP port: **`47801`**.

| Offset | Size | Field | Type | Notes |
|---:|---:|---|---|---|
| 0 | 1 | `ver_type` | `u8` | High nibble = version (`1`); low nibble = type: `0x1` input (`0x11`), `0x2` echo request (`0x12`), `0x3` echo reply (`0x13`) |
| 1 | 2 | `seq` | `u16` | Wrapping sequence number |
| 3 | 4 | `ts_us` | `u32` | Sender monotonic microseconds (wraps at $2^{32}$), used for RTT measurement |
| 7 | 8 | `buttons` | `u64` | Full-state bitmask (see Section 3) |
| 15 | 2 | `lx` | `i16` | Left stick X (`-32768..=32767`) |
| 17 | 2 | `ly` | `i16` | Left stick Y (`-32768..=32767`) |
| 19 | 2 | `rx` | `i16` | Right stick X (`-32768..=32767`) |
| 21 | 2 | `ry` | `i16` | Right stick Y (`-32768..=32767`) |
| 23 | 1 | `lt` | `u8` | Left trigger (`0..=255`) |
| 24 | 1 | `rt` | `u8` | Right trigger (`0..=255`) |
| 25 | 4 | `mouse_x` | `i32` | Cumulative relative mouse X counter, wrapping |
| 29 | 4 | `mouse_y` | `i32` | Cumulative relative mouse Y counter, wrapping |
| 33 | 2 | `wheel` | `i16` | Cumulative scroll wheel counter, wrapping |
| 35 | 2 | `gyro_x` | `i16` | Cumulative display-aligned yaw (`+` = aim right), units of `0.01°`, wrapping |
| 37 | 2 | `gyro_y` | `i16` | Cumulative display-aligned pitch (`+` = aim down), units of `0.01°`, wrapping |
| 39 | 2 | `gyro_z` | `i16` | Cumulative display-aligned roll (`+` = clockwise), units of `0.01°`, wrapping |
| 41 | 8 | `tag` | `[u8; 8]` | SipHash-2-4 (128-bit key) over raw bytes `0..41`, stored little-endian |

---

## 2. Authentication (SipHash-2-4) & Rules

- **Key schedule:** A 128-bit session key `key[0..16]` is parsed into two little-endian `u64` words:
  - `k0 = u64::from_le_bytes(key[0..8])`
  - `k1 = u64::from_le_bytes(key[8..16])`
- **MAC computation:** Compute standard SipHash-2-4 (Aumasson & Bernstein, 2012) over raw bytes `0..41` (41 bytes, no length prefix beyond SipHash's own final-block byte count). Write the 64-bit output to bytes `41..49` in **little-endian** order.
- **Verification order:** Check length == 49, verify `tag` in constant time, then parse `ver_type` and payload fields. Silently drop any packet with invalid length, bad MAC, unknown version, or unknown type.
- **Input freshness (`type = 0x1`):** Accept iff `(seq.wrapping_sub(last_seq) as i16) > 0` (after the first packet of a session). Drop stale/duplicate input packets.
- **Cumulative deltas (`type = 0x1`):** `delta = current.wrapping_sub(last)` using matching signed integer width (`i32` for `mouse_x`/`mouse_y`, `i16` for `wheel`/`gyro_*`). On the first valid packet of a session (or after a 500 ms failsafe timeout), initialize `last = current` and emit **zero** motion.
- **Echo (`type = 0x2` → `0x3`):**
  - Phone sends `ver_type = 0x12` with `seq` and `ts_us` (payload bytes `7..41` zeroed).
  - PC verifies the MAC on the receiver thread and immediately replies with `ver_type = 0x13`, echoing `seq` and `ts_us` unchanged (payload bytes `7..41` zeroed), authenticated with the same session key.
  - Echo requests use an independent sequence space and do not mutate the input stream's `last_seq`.
  - Phone computes `rtt_us = (now_us.wrapping_sub(ts_us))` as unsigned 32-bit microseconds; one-way estimate = `rtt_us / 2`.
- **Sender cadence:** Event-driven on input changes (coalesced), plus heartbeat every **10 ms** while any button is held or sensors are active, and every **250 ms** when idle. Never retransmit old input.
- **Failsafe:** If no valid input packet arrives for **500 ms**, the PC releases all held inputs, zeroes sticks, and resets session tracking.

---

## 3. Button Map (`buttons: u64`)

Bit `i` corresponds to mask `1u64 << i`.

### Bits 0–15: Gamepad

| Bit | Mask | Name | Notes |
|---:|---|---|---|
| 0 | `0x0000_0000_0000_0001` | `GAMEPAD_A` | Also used as the M0 hardcoded test button |
| 1 | `0x0000_0000_0000_0002` | `GAMEPAD_B` | |
| 2 | `0x0000_0000_0000_0004` | `GAMEPAD_X` | |
| 3 | `0x0000_0000_0000_0008` | `GAMEPAD_Y` | |
| 4 | `0x0000_0000_0000_0010` | `GAMEPAD_LB` | Left bumper |
| 5 | `0x0000_0000_0000_0020` | `GAMEPAD_RB` | Right bumper |
| 6 | `0x0000_0000_0000_0040` | `GAMEPAD_LS` | Left stick click |
| 7 | `0x0000_0000_0000_0080` | `GAMEPAD_RS` | Right stick click |
| 8 | `0x0000_0000_0000_0100` | `GAMEPAD_START` | |
| 9 | `0x0000_0000_0000_0200` | `GAMEPAD_BACK` | |
| 10 | `0x0000_0000_0000_0400` | `GAMEPAD_GUIDE` | |
| 11 | `0x0000_0000_0000_0800` | `GAMEPAD_DPAD_UP` | |
| 12 | `0x0000_0000_0000_1000` | `GAMEPAD_DPAD_DOWN` | |
| 13 | `0x0000_0000_0000_2000` | `GAMEPAD_DPAD_LEFT` | |
| 14 | `0x0000_0000_0000_4000` | `GAMEPAD_DPAD_RIGHT` | |
| 15 | `0x0000_0000_0000_8000` | `GYRO_ENABLE` | Gyro-to-mouse active toggle/hold bit (M4+) |

### Bits 16–20: Mouse

| Bit | Mask | Name |
|---:|---|---|
| 16 | `0x0000_0000_0001_0000` | `MOUSE_LEFT` |
| 17 | `0x0000_0000_0002_0000` | `MOUSE_RIGHT` |
| 18 | `0x0000_0000_0004_0000` | `MOUSE_MIDDLE` |
| 19 | `0x0000_0000_0008_0000` | `MOUSE_X1` |
| 20 | `0x0000_0000_0010_0000` | `MOUSE_X2` |

### Bits 21–63: Keyboard (43 fixed PC Set 1 scancodes)

Scancodes with high byte `0xE0` denote extended keys (`KEYEVENTF_EXTENDEDKEY` in Windows `SendInput`).

| Bit | Name | Set 1 Scancode | Bit | Name | Set 1 Scancode |
|---:|---|---|---:|---|---|
| 21 | `Escape` | `0x0001` | 43 | `KeyD` | `0x0020` |
| 22 | `Digit1` | `0x0002` | 44 | `KeyF` | `0x0021` |
| 23 | `Digit2` | `0x0003` | 45 | `KeyG` | `0x0022` |
| 24 | `Digit3` | `0x0004` | 46 | `KeyH` | `0x0023` |
| 25 | `Digit4` | `0x0005` | 47 | `KeyJ` | `0x0024` |
| 26 | `Digit5` | `0x0006` | 48 | `KeyK` | `0x0025` |
| 27 | `Backspace` | `0x000E` | 49 | `KeyL` | `0x0026` |
| 28 | `Tab` | `0x000F` | 50 | `ShiftLeft` | `0x002A` |
| 29 | `KeyQ` | `0x0010` | 51 | `KeyZ` | `0x002C` |
| 30 | `KeyW` | `0x0011` | 52 | `KeyX` | `0x002D` |
| 31 | `KeyE` | `0x0012` | 53 | `KeyC` | `0x002E` |
| 32 | `KeyR` | `0x0013` | 54 | `KeyV` | `0x002F` |
| 33 | `KeyT` | `0x0014` | 55 | `KeyB` | `0x0030` |
| 34 | `KeyY` | `0x0015` | 56 | `KeyN` | `0x0031` |
| 35 | `KeyU` | `0x0016` | 57 | `KeyM` | `0x0032` |
| 36 | `KeyI` | `0x0017` | 58 | `AltLeft` | `0x0038` |
| 37 | `KeyO` | `0x0018` | 59 | `Space` | `0x0039` |
| 38 | `KeyP` | `0x0019` | 60 | `ArrowUp` | `0xE048` |
| 39 | `Enter` | `0x001C` | 61 | `ArrowDown` | `0xE050` |
| 40 | `ControlLeft` | `0x001D` | 62 | `ArrowLeft` | `0xE04B` |
| 41 | `KeyA` | `0x001E` | 63 | `ArrowRight` | `0xE04D` |
| 42 | `KeyS` | `0x001F` | | | |

---

## 4. Test Vectors

All test vectors below use the **M0 fixed test key** (development/testing only; replaced by HKDF-SHA256 pairing keys in M3):

- **Key (hex, 16 bytes):** `00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f`
- **Key (`k0`, `k1` LE `u64`):** `k0 = 0x0706050403020100`, `k1 = 0x0f0e0d0c0b0a0908`
- **Key (Base64):** `AAECAwQFBgcICQoLDA0ODw==`

### Reference SipHash-2-4 Sanity Check (Aumasson & Bernstein, 2012)
- Input (15 bytes): `00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e`
- Expected tag (LE 8 bytes): `e5 45 be 49 61 ca 29 a1` (`0xa129ca6149be45e5`)

### Vector 1 — Input Packet (Button Pressed + Mixed Signed Values)

**Fields:**
- `ver_type = 0x11` (`Input`), `seq = 1`, `ts_us = 1000000` (`0x000f4240`)
- `buttons = 0x0000000000000001` (`GAMEPAD_A`)
- `lx = 1234`, `ly = -5678`, `rx = 32767`, `ry = -32768`
- `lt = 128`, `rt = 255`
- `mouse_x = 42`, `mouse_y = -17`, `wheel = 3`
- `gyro_x = 100`, `gyro_y = -250`, `gyro_z = 5`

**Authenticated payload (`0..41`, 41 bytes):**
```text
11 01 00 40 42 0f 00 01 00 00 00 00 00 00 00 d2
04 d2 e9 ff 7f 00 80 80 ff 2a 00 00 00 ef ff ff
ff 03 00 64 00 06 ff 05 00
```

**Expected full packet (`0..49`, 49 bytes):**
```text
11 01 00 40 42 0f 00 01 00 00 00 00 00 00 00 d2
04 d2 e9 ff 7f 00 80 80 ff 2a 00 00 00 ef ff ff
ff 03 00 64 00 06 ff 05 00 72 c7 7d 2f e7 6d 4d
aa
```

### Vector 2 — Input Packet (`seq` Wraparound Boundary + High Key Bits + Extreme Counters)

**Fields:**
- `ver_type = 0x11` (`Input`), `seq = 65535` (`0xffff`), `ts_us = 4294967294` (`0xfffffffe`)
- `buttons = 0x8800000000200000` (bits 21 `Escape`, 59 `Space`, 63 `ArrowRight`)
- `lx = 0`, `ly = 0`, `rx = 0`, `ry = 0`, `lt = 0`, `rt = 0`
- `mouse_x = 2147483647` (`i32::MAX`), `mouse_y = -2147483648` (`i32::MIN`), `wheel = -32768` (`i16::MIN`)
- `gyro_x = 32767` (`i16::MAX`), `gyro_y = -32768` (`i16::MIN`), `gyro_z = -1`

**Authenticated payload (`0..41`, 41 bytes):**
```text
11 ff ff fe ff ff ff 00 00 20 00 00 00 00 88 00
00 00 00 00 00 00 00 00 00 ff ff ff 7f 00 00 00
80 00 80 ff 7f 00 80 ff ff
```

**Expected full packet (`0..49`, 49 bytes):**
```text
11 ff ff fe ff ff ff 00 00 20 00 00 00 00 88 00
00 00 00 00 00 00 00 00 00 ff ff ff 7f 00 00 00
80 00 80 ff 7f 00 80 ff ff c1 8e a8 3a fa fb 68
d0
```

### Vector 3 — Echo Request (`type = 0x2`)

**Fields:**
- `ver_type = 0x12` (`EchoRequest`), `seq = 42` (`0x002a`), `ts_us = 305419896` (`0x12345678`)
- All other payload fields = `0`

**Authenticated payload (`0..41`, 41 bytes):**
```text
12 2a 00 78 56 34 12 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00 00
```

**Expected full packet (`0..49`, 49 bytes):**
```text
12 2a 00 78 56 34 12 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00 00 08 29 61 bb 06 df 7b
85
```

### Vector 4 — Echo Reply (`type = 0x3`, Echoing Vector 3 `ts_us` Unchanged)

**Fields:**
- `ver_type = 0x13` (`EchoReply`), `seq = 42` (`0x002a`), `ts_us = 305419896` (`0x12345678`)
- All other payload fields = `0`

**Authenticated payload (`0..41`, 41 bytes):**
```text
13 2a 00 78 56 34 12 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00 00
```

**Expected full packet (`0..49`, 49 bytes):**
```text
13 2a 00 78 56 34 12 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00 00 19 eb ae 7d 0d 88 ef
bf
```

### Vector 5 — HKDF-SHA256 Session Key Derivation & TCP `HELLO` Proof (M3+)

Per SPEC section 5 & RFC 5869:
- `secret` (16 bytes): `00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f` (`base64url = AAECAwQFBgcICQoLDA0ODw`)
- `salt`: empty (`[0u8; 32]` per RFC 5869 §2.2)
- `info`: `"mobilepad v1"` (12 ASCII bytes)
- **Derived 16-byte session key (`HKDF-SHA256[0..16]`):**
  ```text
  25 e0 76 1e bb c1 7e de 88 91 f3 e7 ed ef da 65
  ```
- **TCP `HELLO` proof** (`SipHash-2-4(session_key, "mobilepad-hello:" || device_id)`, LE hex) for `device_id = "device-test-01"`:
  ```text
  9927a0ae12d86d12
  ```

---

## 5. Pairing & Control Handshake (TCP `47800`, mDNS `_mobilepad._tcp.local.`)

- **QR URI:** `mobilepad://<pc_ip>:<tcp_port>?s=<base64url_secret>&n=<url_encoded_pc_name>`
- **mDNS service:** `_mobilepad._tcp.local.` advertising TCP port `47800` with TXT properties `v=1`, `udp=<udp_port>`, `name=<pc_name>`.
- **TCP line-delimited protocol (off hot path):**
  - Client sends: `HELLO {"device_id":"<id>","device_name":"<name>","protocol_version":1,"proof":"<16-hex>"}\n`
  - Server replies on authorized pair/reconnect: `OK {"udp_port":47801,"pc_name":"<pc_name>"}\n`
  - Server replies on unauthorized/revoked/bad version: `ERR {"code":"<reason>","message":"<detail>"}\n`


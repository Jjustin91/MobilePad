//! MobilePad Wire Protocol v1
//!
//! Fixed 49-byte little-endian UDP datagram format with a 64-bit SipHash-2-4 MAC.
//! See `/protocol/PROTOCOL.md` for the authoritative byte layout, button bit map,
//! and cross-language test vectors.

use core::hash::Hasher;
use siphasher::sip::SipHasher24;

pub mod kdf;

/// Protocol major version encoded in the high nibble of `ver_type`.
pub const PROTOCOL_VERSION: u8 = 1;

/// Exact byte length of every MobilePad v1 UDP datagram.
pub const PACKET_SIZE: usize = 49;

/// Byte offset where the 8-byte SipHash-2-4 MAC tag starts (and number of authenticated bytes).
pub const TAG_OFFSET: usize = 41;

/// Default UDP port for input and echo datagrams.
pub const DEFAULT_UDP_PORT: u16 = 47801;

/// Default TCP port for control/pairing (used in M3+).
pub const DEFAULT_TCP_PORT: u16 = 47800;

/// Fixed 128-bit test key for Milestone M0 ONLY.
/// Replaced by HKDF-SHA256 pairing keys in Milestone M3.
/// Base64 encoding: `"AAECAwQFBgcICQoLDA0ODw=="`.
pub const M0_TEST_KEY: [u8; 16] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
];

/// Packet type encoded in the low nibble of `ver_type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PacketType {
    Input = 0x1,
    EchoRequest = 0x2,
    EchoReply = 0x3,
}

impl PacketType {
    #[inline]
    pub const fn to_ver_type(self) -> u8 {
        (PROTOCOL_VERSION << 4) | (self as u8)
    }

    #[inline]
    pub const fn from_ver_type(ver_type: u8) -> Result<Self, ParseError> {
        let ver = ver_type >> 4;
        if ver != PROTOCOL_VERSION {
            return Err(ParseError::UnsupportedVersion(ver));
        }
        match ver_type & 0x0F {
            0x1 => Ok(PacketType::Input),
            0x2 => Ok(PacketType::EchoRequest),
            0x3 => Ok(PacketType::EchoReply),
            other => Err(ParseError::UnknownPacketType(other)),
        }
    }
}

/// Decoded MobilePad v1 datagram payload (excluding MAC tag).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet {
    pub packet_type: PacketType,
    pub seq: u16,
    pub ts_us: u32,
    pub buttons: u64,
    pub lx: i16,
    pub ly: i16,
    pub rx: i16,
    pub ry: i16,
    pub lt: u8,
    pub rt: u8,
    pub mouse_x: i32,
    pub mouse_y: i32,
    pub wheel: i16,
    pub gyro_x: i16,
    pub gyro_y: i16,
    pub gyro_z: i16,
}

impl Default for Packet {
    #[inline]
    fn default() -> Self {
        Self {
            packet_type: PacketType::Input,
            seq: 0,
            ts_us: 0,
            buttons: 0,
            lx: 0,
            ly: 0,
            rx: 0,
            ry: 0,
            lt: 0,
            rt: 0,
            mouse_x: 0,
            mouse_y: 0,
            wheel: 0,
            gyro_x: 0,
            gyro_y: 0,
            gyro_z: 0,
        }
    }
}

impl Packet {
    /// Construct an echo request packet carrying `seq` and `ts_us` with zeroed input fields.
    #[inline]
    pub const fn echo_request(seq: u16, ts_us: u32) -> Self {
        Self {
            packet_type: PacketType::EchoRequest,
            seq,
            ts_us,
            buttons: 0,
            lx: 0,
            ly: 0,
            rx: 0,
            ry: 0,
            lt: 0,
            rt: 0,
            mouse_x: 0,
            mouse_y: 0,
            wheel: 0,
            gyro_x: 0,
            gyro_y: 0,
            gyro_z: 0,
        }
    }

    /// Construct an echo reply packet echoing `seq` and `ts_us` unchanged.
    #[inline]
    pub const fn echo_reply(seq: u16, ts_us: u32) -> Self {
        Self {
            packet_type: PacketType::EchoReply,
            seq,
            ts_us,
            buttons: 0,
            lx: 0,
            ly: 0,
            rx: 0,
            ry: 0,
            lt: 0,
            rt: 0,
            mouse_x: 0,
            mouse_y: 0,
            wheel: 0,
            gyro_x: 0,
            gyro_y: 0,
            gyro_z: 0,
        }
    }
}

/// Errors returned when parsing or authenticating an incoming datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    InvalidLength(usize),
    InvalidMac,
    UnsupportedVersion(u8),
    UnknownPacketType(u8),
}

/// Pre-parsed 128-bit SipHash-2-4 session key (`k0`, `k1` in little-endian).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SessionKey {
    pub k0: u64,
    pub k1: u64,
}

impl SessionKey {
    #[inline]
    pub const fn from_bytes(key: &[u8; 16]) -> Self {
        let k0 = u64::from_le_bytes([
            key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7],
        ]);
        let k1 = u64::from_le_bytes([
            key[8], key[9], key[10], key[11], key[12], key[13], key[14], key[15],
        ]);
        Self { k0, k1 }
    }

    #[inline]
    pub const fn m0_test_key() -> Self {
        Self::from_bytes(&M0_TEST_KEY)
    }

    /// Compute the 8-byte little-endian SipHash-2-4 MAC tag over `data`.
    #[inline]
    pub fn compute_tag(&self, data: &[u8]) -> [u8; 8] {
        let mut hasher = SipHasher24::new_with_keys(self.k0, self.k1);
        hasher.write(data);
        hasher.finish().to_le_bytes()
    }
}

/// Constant-time comparison for 8-byte MAC tags.
#[inline]
fn ct_eq_8(a: &[u8], b: &[u8; 8]) -> bool {
    let mut diff = 0u8;
    let mut i = 0;
    while i < 8 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

/// Encode `packet` into `out` (49 bytes, little-endian) and sign bytes `0..41` with `key`.
/// Zero allocations.
#[inline]
pub fn encode_into(packet: &Packet, key: &SessionKey, out: &mut [u8; PACKET_SIZE]) {
    out[0] = packet.packet_type.to_ver_type();
    out[1..3].copy_from_slice(&packet.seq.to_le_bytes());
    out[3..7].copy_from_slice(&packet.ts_us.to_le_bytes());
    out[7..15].copy_from_slice(&packet.buttons.to_le_bytes());
    out[15..17].copy_from_slice(&packet.lx.to_le_bytes());
    out[17..19].copy_from_slice(&packet.ly.to_le_bytes());
    out[19..21].copy_from_slice(&packet.rx.to_le_bytes());
    out[21..23].copy_from_slice(&packet.ry.to_le_bytes());
    out[23] = packet.lt;
    out[24] = packet.rt;
    out[25..29].copy_from_slice(&packet.mouse_x.to_le_bytes());
    out[29..33].copy_from_slice(&packet.mouse_y.to_le_bytes());
    out[33..35].copy_from_slice(&packet.wheel.to_le_bytes());
    out[35..37].copy_from_slice(&packet.gyro_x.to_le_bytes());
    out[37..39].copy_from_slice(&packet.gyro_y.to_le_bytes());
    out[39..41].copy_from_slice(&packet.gyro_z.to_le_bytes());

    let tag = key.compute_tag(&out[..TAG_OFFSET]);
    out[TAG_OFFSET..PACKET_SIZE].copy_from_slice(&tag);
}

/// Encode `packet` into a stack-allocated 49-byte array.
#[inline]
pub fn encode(packet: &Packet, key: &SessionKey) -> [u8; PACKET_SIZE] {
    let mut buf = [0u8; PACKET_SIZE];
    encode_into(packet, key, &mut buf);
    buf
}

/// Verify the length, SipHash-2-4 MAC tag, version, and type, then parse a 49-byte datagram.
/// MAC verification runs before parsing header/payload fields. Zero allocations.
#[inline]
pub fn parse(bytes: &[u8], key: &SessionKey) -> Result<Packet, ParseError> {
    if bytes.len() != PACKET_SIZE {
        return Err(ParseError::InvalidLength(bytes.len()));
    }

    let expected_tag = key.compute_tag(&bytes[..TAG_OFFSET]);
    if !ct_eq_8(&bytes[TAG_OFFSET..PACKET_SIZE], &expected_tag) {
        return Err(ParseError::InvalidMac);
    }

    let packet_type = PacketType::from_ver_type(bytes[0])?;

    Ok(Packet {
        packet_type,
        seq: u16::from_le_bytes([bytes[1], bytes[2]]),
        ts_us: u32::from_le_bytes([bytes[3], bytes[4], bytes[5], bytes[6]]),
        buttons: u64::from_le_bytes([
            bytes[7], bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
        ]),
        lx: i16::from_le_bytes([bytes[15], bytes[16]]),
        ly: i16::from_le_bytes([bytes[17], bytes[18]]),
        rx: i16::from_le_bytes([bytes[19], bytes[20]]),
        ry: i16::from_le_bytes([bytes[21], bytes[22]]),
        lt: bytes[23],
        rt: bytes[24],
        mouse_x: i32::from_le_bytes([bytes[25], bytes[26], bytes[27], bytes[28]]),
        mouse_y: i32::from_le_bytes([bytes[29], bytes[30], bytes[31], bytes[32]]),
        wheel: i16::from_le_bytes([bytes[33], bytes[34]]),
        gyro_x: i16::from_le_bytes([bytes[35], bytes[36]]),
        gyro_y: i16::from_le_bytes([bytes[37], bytes[38]]),
        gyro_z: i16::from_le_bytes([bytes[39], bytes[40]]),
    })
}

/// Wrapping sequence freshness check per SPEC section 5:
/// accept iff `(seq - last_seq) as i16 > 0`.
#[inline]
pub const fn is_seq_fresh(seq: u16, last_seq: u16) -> bool {
    (seq.wrapping_sub(last_seq) as i16) > 0
}

/// Wrapping delta for cumulative 32-bit counters (`mouse_x`, `mouse_y`).
#[inline]
pub const fn wrapping_delta_i32(current: i32, last: i32) -> i32 {
    current.wrapping_sub(last)
}

/// Wrapping delta for cumulative 16-bit counters (`wheel`, `gyro_x/y/z`).
#[inline]
pub const fn wrapping_delta_i16(current: i16, last: i16) -> i16 {
    current.wrapping_sub(last)
}

/// Motion deltas and full-state gamepad values extracted from a fresh input packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InputDelta {
    /// Elapsed sender microseconds since the previous accepted input packet (0 on first packet).
    pub dt_us: u32,
    pub mouse_dx: i32,
    pub mouse_dy: i32,
    pub wheel_delta: i16,
    pub gyro_dx: i16,
    pub gyro_dy: i16,
    pub gyro_dz: i16,
    pub gyro_enabled: bool,
    pub buttons_pressed: u64,
    pub buttons_released: u64,
    /// Authoritative full button bitmask from the packet (used by full-state gamepad injection).
    pub buttons: u64,
    pub lx: i16,
    pub ly: i16,
    pub rx: i16,
    pub ry: i16,
    pub lt: u8,
    pub rt: u8,
}

/// Lock-free / allocation-free session tracker for wrapping `seq` and cumulative counters.
///
/// - On the first valid input packet (or first fresh packet after a 500 ms failsafe timeout),
///   syncs cumulative counters with **zero** motion delta to prevent cursor jumps.
/// - Preserves `last_seq` across failsafe timeouts so replaying any previously captured
///   packet from the session is always rejected.
#[derive(Debug, Clone, Copy, Default)]
pub struct SessionState {
    seq_initialized: bool,
    motion_synced: bool,
    last_seq: u16,
    last_ts_us: u32,
    last_buttons: u64,
    last_mouse_x: i32,
    last_mouse_y: i32,
    last_wheel: i16,
    last_gyro_x: i16,
    last_gyro_y: i16,
    last_gyro_z: i16,
}

impl SessionState {
    #[inline]
    pub const fn new() -> Self {
        Self {
            seq_initialized: false,
            motion_synced: false,
            last_seq: 0,
            last_ts_us: 0,
            last_buttons: 0,
            last_mouse_x: 0,
            last_mouse_y: 0,
            last_wheel: 0,
            last_gyro_x: 0,
            last_gyro_y: 0,
            last_gyro_z: 0,
        }
    }

    /// Trigger the 500 ms failsafe: clear held buttons and motion baseline while keeping
    /// `last_seq` intact so captured packets cannot be replayed after an idle gap.
    /// Returns the bitmask of buttons that were held and must now be released.
    #[inline]
    pub fn on_failsafe_timeout(&mut self) -> u64 {
        let held = self.last_buttons;
        self.last_buttons = 0;
        self.motion_synced = false;
        held
    }

    /// Full reset (used only when starting a brand-new authenticated session/key).
    #[inline]
    pub fn reset(&mut self) {
        self.seq_initialized = false;
        self.motion_synced = false;
        self.last_buttons = 0;
    }

    /// Apply an input packet. Returns `None` if `seq` is stale/duplicate (replay rejected).
    /// On the first valid packet (or first packet after failsafe), motion deltas are zero
    /// and any pressed bits appear in `buttons_pressed`.
    #[inline]
    pub fn apply_input(&mut self, pkt: &Packet) -> Option<InputDelta> {
        if self.seq_initialized && !is_seq_fresh(pkt.seq, self.last_seq) {
            return None;
        }

        let gyro_enabled = (pkt.buttons & (1u64 << buttons::GYRO_ENABLE)) != 0;

        let delta = if !self.motion_synced {
            InputDelta {
                dt_us: 0,
                mouse_dx: 0,
                mouse_dy: 0,
                wheel_delta: 0,
                gyro_dx: 0,
                gyro_dy: 0,
                gyro_dz: 0,
                gyro_enabled,
                buttons_pressed: pkt.buttons,
                buttons_released: 0,
                buttons: pkt.buttons,
                lx: pkt.lx,
                ly: pkt.ly,
                rx: pkt.rx,
                ry: pkt.ry,
                lt: pkt.lt,
                rt: pkt.rt,
            }
        } else {
            let changed = pkt.buttons ^ self.last_buttons;
            InputDelta {
                dt_us: pkt.ts_us.wrapping_sub(self.last_ts_us),
                mouse_dx: wrapping_delta_i32(pkt.mouse_x, self.last_mouse_x),
                mouse_dy: wrapping_delta_i32(pkt.mouse_y, self.last_mouse_y),
                wheel_delta: wrapping_delta_i16(pkt.wheel, self.last_wheel),
                gyro_dx: wrapping_delta_i16(pkt.gyro_x, self.last_gyro_x),
                gyro_dy: wrapping_delta_i16(pkt.gyro_y, self.last_gyro_y),
                gyro_dz: wrapping_delta_i16(pkt.gyro_z, self.last_gyro_z),
                gyro_enabled,
                buttons_pressed: changed & pkt.buttons,
                buttons_released: changed & self.last_buttons,
                buttons: pkt.buttons,
                lx: pkt.lx,
                ly: pkt.ly,
                rx: pkt.rx,
                ry: pkt.ry,
                lt: pkt.lt,
                rt: pkt.rt,
            }
        };

        self.seq_initialized = true;
        self.motion_synced = true;
        self.last_seq = pkt.seq;
        self.last_ts_us = pkt.ts_us;
        self.last_buttons = pkt.buttons;
        self.last_mouse_x = pkt.mouse_x;
        self.last_mouse_y = pkt.mouse_y;
        self.last_wheel = pkt.wheel;
        self.last_gyro_x = pkt.gyro_x;
        self.last_gyro_y = pkt.gyro_y;
        self.last_gyro_z = pkt.gyro_z;

        Some(delta)
    }

    #[inline]
    pub const fn last_buttons(&self) -> u64 {
        self.last_buttons
    }

    #[inline]
    pub const fn is_fresh(&self, seq: u16) -> bool {
        !self.seq_initialized || is_seq_fresh(seq, self.last_seq)
    }
}

/// Bit indices in the 64-bit `buttons` bitmask (authoritative table shared with `PROTOCOL.md`).
pub mod buttons {
    // Bits 0..=15: Gamepad
    pub const GAMEPAD_A: u8 = 0;
    pub const GAMEPAD_B: u8 = 1;
    pub const GAMEPAD_X: u8 = 2;
    pub const GAMEPAD_Y: u8 = 3;
    pub const GAMEPAD_LB: u8 = 4;
    pub const GAMEPAD_RB: u8 = 5;
    pub const GAMEPAD_LS: u8 = 6;
    pub const GAMEPAD_RS: u8 = 7;
    pub const GAMEPAD_START: u8 = 8;
    pub const GAMEPAD_BACK: u8 = 9;
    pub const GAMEPAD_GUIDE: u8 = 10;
    pub const GAMEPAD_DPAD_UP: u8 = 11;
    pub const GAMEPAD_DPAD_DOWN: u8 = 12;
    pub const GAMEPAD_DPAD_LEFT: u8 = 13;
    pub const GAMEPAD_DPAD_RIGHT: u8 = 14;
    pub const GYRO_ENABLE: u8 = 15;
    /// Legacy alias for bit 15.
    pub const RESERVED_15: u8 = GYRO_ENABLE;

    // Bits 16..=20: Mouse
    pub const MOUSE_LEFT: u8 = 16;
    pub const MOUSE_RIGHT: u8 = 17;
    pub const MOUSE_MIDDLE: u8 = 18;
    pub const MOUSE_X1: u8 = 19;
    pub const MOUSE_X2: u8 = 20;

    // Bits 21..=63: Keyboard (43 fixed Set 1 PC AT scancodes)
    pub const KEY_BIT_START: u8 = 21;
    pub const KEY_BIT_COUNT: usize = 43;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct KeyMapping {
        pub bit: u8,
        pub name: &'static str,
        /// IBM PC Set 1 make scancode. High byte `0xE0` marks extended keys (`KEYEVENTF_EXTENDEDKEY`).
        pub scancode: u16,
    }

    pub const KEY_MAP: [KeyMapping; KEY_BIT_COUNT] = [
        KeyMapping { bit: 21, name: "Escape", scancode: 0x0001 },
        KeyMapping { bit: 22, name: "Digit1", scancode: 0x0002 },
        KeyMapping { bit: 23, name: "Digit2", scancode: 0x0003 },
        KeyMapping { bit: 24, name: "Digit3", scancode: 0x0004 },
        KeyMapping { bit: 25, name: "Digit4", scancode: 0x0005 },
        KeyMapping { bit: 26, name: "Digit5", scancode: 0x0006 },
        KeyMapping { bit: 27, name: "Backspace", scancode: 0x000E },
        KeyMapping { bit: 28, name: "Tab", scancode: 0x000F },
        KeyMapping { bit: 29, name: "KeyQ", scancode: 0x0010 },
        KeyMapping { bit: 30, name: "KeyW", scancode: 0x0011 },
        KeyMapping { bit: 31, name: "KeyE", scancode: 0x0012 },
        KeyMapping { bit: 32, name: "KeyR", scancode: 0x0013 },
        KeyMapping { bit: 33, name: "KeyT", scancode: 0x0014 },
        KeyMapping { bit: 34, name: "KeyY", scancode: 0x0015 },
        KeyMapping { bit: 35, name: "KeyU", scancode: 0x0016 },
        KeyMapping { bit: 36, name: "KeyI", scancode: 0x0017 },
        KeyMapping { bit: 37, name: "KeyO", scancode: 0x0018 },
        KeyMapping { bit: 38, name: "KeyP", scancode: 0x0019 },
        KeyMapping { bit: 39, name: "Enter", scancode: 0x001C },
        KeyMapping { bit: 40, name: "ControlLeft", scancode: 0x001D },
        KeyMapping { bit: 41, name: "KeyA", scancode: 0x001E },
        KeyMapping { bit: 42, name: "KeyS", scancode: 0x001F },
        KeyMapping { bit: 43, name: "KeyD", scancode: 0x0020 },
        KeyMapping { bit: 44, name: "KeyF", scancode: 0x0021 },
        KeyMapping { bit: 45, name: "KeyG", scancode: 0x0022 },
        KeyMapping { bit: 46, name: "KeyH", scancode: 0x0023 },
        KeyMapping { bit: 47, name: "KeyJ", scancode: 0x0024 },
        KeyMapping { bit: 48, name: "KeyK", scancode: 0x0025 },
        KeyMapping { bit: 49, name: "KeyL", scancode: 0x0026 },
        KeyMapping { bit: 50, name: "ShiftLeft", scancode: 0x002A },
        KeyMapping { bit: 51, name: "KeyZ", scancode: 0x002C },
        KeyMapping { bit: 52, name: "KeyX", scancode: 0x002D },
        KeyMapping { bit: 53, name: "KeyC", scancode: 0x002E },
        KeyMapping { bit: 54, name: "KeyV", scancode: 0x002F },
        KeyMapping { bit: 55, name: "KeyB", scancode: 0x0030 },
        KeyMapping { bit: 56, name: "KeyN", scancode: 0x0031 },
        KeyMapping { bit: 57, name: "KeyM", scancode: 0x0032 },
        KeyMapping { bit: 58, name: "AltLeft", scancode: 0x0038 },
        KeyMapping { bit: 59, name: "Space", scancode: 0x0039 },
        KeyMapping { bit: 60, name: "ArrowUp", scancode: 0xE048 },
        KeyMapping { bit: 61, name: "ArrowDown", scancode: 0xE050 },
        KeyMapping { bit: 62, name: "ArrowLeft", scancode: 0xE04B },
        KeyMapping { bit: 63, name: "ArrowRight", scancode: 0xE04D },
    ];

    #[inline]
    pub fn bit_to_scancode(bit: u8) -> Option<u16> {
        if bit < KEY_BIT_START {
            return None;
        }
        KEY_MAP.get((bit - KEY_BIT_START) as usize).map(|m| m.scancode)
    }

    #[inline]
    pub fn scancode_to_bit(scancode: u16) -> Option<u8> {
        KEY_MAP.iter().find(|m| m.scancode == scancode).map(|m| m.bit)
    }

    #[inline]
    pub fn name_to_bit(name: &str) -> Option<u8> {
        KEY_MAP.iter().find(|m| m.name == name).map(|m| m.bit)
    }

    #[inline]
    pub fn bit_to_name(bit: u8) -> Option<&'static str> {
        if bit < KEY_BIT_START {
            return None;
        }
        KEY_MAP.get((bit - KEY_BIT_START) as usize).map(|m| m.name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Official SipHash-2-4 reference vector from Aumasson & Bernstein (2012), Appendix A.
    /// Key = 00..0f, Message = 00..0e (15 bytes), Expected = 0xa129ca6149be45e5 (LE: e5 45 be 49 61 ca 29 a1).
    #[test]
    fn siphash24_reference_vector() {
        let key = SessionKey::m0_test_key();
        let msg: [u8; 15] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
        ];
        let tag = key.compute_tag(&msg);
        assert_eq!(tag, [0xE5, 0x45, 0xBE, 0x49, 0x61, 0xCA, 0x29, 0xA1]);
        assert_eq!(u64::from_le_bytes(tag), 0xA129_CA61_49BE_45E5);
    }

    #[test]
    fn encode_parse_roundtrip_all_fields() {
        let key = SessionKey::m0_test_key();
        let pkt = Packet {
            packet_type: PacketType::Input,
            seq: 12345,
            ts_us: 0xDEAD_BEEF,
            buttons: 0x0123_4567_89AB_CDEF,
            lx: -12345,
            ly: 23456,
            rx: -32768,
            ry: 32767,
            lt: 17,
            rt: 244,
            mouse_x: -987_654_321,
            mouse_y: 123_456_789,
            wheel: -42,
            gyro_x: 1000,
            gyro_y: -2000,
            gyro_z: 3000,
        };
        let bytes = encode(&pkt, &key);
        assert_eq!(bytes.len(), PACKET_SIZE);
        let decoded = parse(&bytes, &key).expect("valid packet should parse");
        assert_eq!(decoded, pkt);
    }

    #[test]
    fn reject_bad_mac_length_version_and_type() {
        let key = SessionKey::m0_test_key();
        let pkt = Packet::echo_request(1, 500);
        let mut bytes = encode(&pkt, &key);

        // Wrong length
        assert_eq!(parse(&bytes[..48], &key), Err(ParseError::InvalidLength(48)));
        let mut long = [0u8; 50];
        long[..49].copy_from_slice(&bytes);
        assert_eq!(parse(&long, &key), Err(ParseError::InvalidLength(50)));

        // Wrong key
        let wrong_key = SessionKey::from_bytes(&[0xFF; 16]);
        assert_eq!(parse(&bytes, &wrong_key), Err(ParseError::InvalidMac));

        // Flipped bit in payload
        bytes[10] ^= 0x01;
        assert_eq!(parse(&bytes, &key), Err(ParseError::InvalidMac));
        bytes[10] ^= 0x01;

        // Flipped bit in tag
        bytes[48] ^= 0x80;
        assert_eq!(parse(&bytes, &key), Err(ParseError::InvalidMac));
        bytes[48] ^= 0x80;

        // Bad version with valid MAC
        bytes[0] = 0x21; // version 2, type 1
        let tag = key.compute_tag(&bytes[..TAG_OFFSET]);
        bytes[TAG_OFFSET..].copy_from_slice(&tag);
        assert_eq!(parse(&bytes, &key), Err(ParseError::UnsupportedVersion(2)));

        // Unknown packet type with valid MAC
        bytes[0] = 0x14; // version 1, type 4
        let tag = key.compute_tag(&bytes[..TAG_OFFSET]);
        bytes[TAG_OFFSET..].copy_from_slice(&tag);
        assert_eq!(parse(&bytes, &key), Err(ParseError::UnknownPacketType(4)));
    }

    #[test]
    fn seq_wraparound_freshness() {
        // Normal increment
        assert!(is_seq_fresh(1, 0));
        assert!(is_seq_fresh(100, 99));

        // Duplicate / older rejected
        assert!(!is_seq_fresh(0, 0));
        assert!(!is_seq_fresh(99, 100));

        // Wraparound 0xFFFF -> 0x0000 and 0x0001
        assert!(is_seq_fresh(0, 0xFFFF));
        assert!(is_seq_fresh(1, 0xFFFF));
        assert!(is_seq_fresh(10, 0xFFFA));

        // Stale packet from before wraparound rejected after wrap
        assert!(!is_seq_fresh(0xFFFF, 0));
        assert!(!is_seq_fresh(0xFFFE, 5));

        // Exact half-space boundary
        assert!(is_seq_fresh(32767, 0));
        assert!(!is_seq_fresh(32768, 0)); // i16::MIN (-32768) is not > 0
        assert!(!is_seq_fresh(32769, 0));
    }

    #[test]
    fn counter_wraparound_and_session_state() {
        assert_eq!(wrapping_delta_i32(i32::MIN, i32::MAX), 1);
        assert_eq!(wrapping_delta_i32(i32::MAX, i32::MIN), -1);
        assert_eq!(wrapping_delta_i16(i16::MIN, i16::MAX), 1);
        assert_eq!(wrapping_delta_i16(i16::MAX, i16::MIN), -1);

        let mut session = SessionState::new();

        // First packet sets baseline and emits zero motion
        let p0 = Packet {
            packet_type: PacketType::Input,
            seq: 0xFFFE,
            buttons: 1u64 << buttons::GAMEPAD_A,
            mouse_x: i32::MAX - 2,
            mouse_y: i32::MIN + 1,
            wheel: i16::MAX,
            gyro_x: i16::MAX,
            gyro_y: i16::MIN,
            gyro_z: 0,
            ..Packet::default()
        };
        let d0 = session.apply_input(&p0).expect("first packet accepted");
        assert_eq!(d0.mouse_dx, 0);
        assert_eq!(d0.mouse_dy, 0);
        assert_eq!(d0.wheel_delta, 0);
        assert_eq!(d0.gyro_dx, 0);
        assert_eq!(d0.buttons_pressed, 1u64 << buttons::GAMEPAD_A);
        assert_eq!(d0.buttons_released, 0);

        // Next packet wraps seq across 0xFFFF -> 0x0001 and wraps counters
        let p1 = Packet {
            packet_type: PacketType::Input,
            seq: 0x0001,
            buttons: 1u64 << buttons::MOUSE_LEFT,
            mouse_x: i32::MIN + 3, // delta = +6
            mouse_y: i32::MAX - 2, // delta = -4
            wheel: i16::MIN + 1,   // delta = +2
            gyro_x: i16::MIN,      // delta = +1
            gyro_y: i16::MAX,      // delta = -1
            gyro_z: -5,            // delta = -5
            ..Packet::default()
        };
        let d1 = session.apply_input(&p1).expect("wrapped seq accepted");
        assert_eq!(d1.mouse_dx, 6);
        assert_eq!(d1.mouse_dy, -4);
        assert_eq!(d1.wheel_delta, 2);
        assert_eq!(d1.gyro_dx, 1);
        assert_eq!(d1.gyro_dy, -1);
        assert_eq!(d1.gyro_dz, -5);
        assert_eq!(d1.buttons_pressed, 1u64 << buttons::MOUSE_LEFT);
        assert_eq!(d1.buttons_released, 1u64 << buttons::GAMEPAD_A);

        // Stale packet from before wrap is rejected
        let stale = Packet {
            seq: 0xFFFF,
            ..p1
        };
        assert_eq!(session.apply_input(&stale), None);
    }

    #[test]
    fn failsafe_releases_held_buttons_and_still_rejects_replays() {
        let mut session = SessionState::new();
        let w_bit = 1u64 << buttons::name_to_bit("KeyW").unwrap();
        let lmb_bit = 1u64 << buttons::MOUSE_LEFT;

        let p1 = Packet {
            seq: 50,
            buttons: w_bit | lmb_bit,
            mouse_x: 100,
            mouse_y: -50,
            ..Packet::default()
        };
        let d1 = session.apply_input(&p1).expect("p1 accepted");
        assert_eq!(d1.buttons_pressed, w_bit | lmb_bit);
        assert_eq!(d1.mouse_dx, 0);

        // Failsafe triggers after 500 ms idle: returns held buttons and clears motion sync
        let released = session.on_failsafe_timeout();
        assert_eq!(released, w_bit | lmb_bit);
        assert_eq!(session.last_buttons(), 0);

        // Replaying captured packet p1 (or older seq) MUST still be rejected after failsafe
        assert_eq!(session.apply_input(&p1), None);
        assert_eq!(
            session.apply_input(&Packet { seq: 49, ..p1 }),
            None
        );

        // Next genuinely fresh packet after failsafe is accepted with zero cursor jump
        let p2 = Packet {
            seq: 51,
            buttons: w_bit,
            mouse_x: 9999,
            mouse_y: -8888,
            ..Packet::default()
        };
        let d2 = session.apply_input(&p2).expect("fresh p2 accepted");
        assert_eq!(d2.mouse_dx, 0);
        assert_eq!(d2.mouse_dy, 0);
        assert_eq!(d2.buttons_pressed, w_bit);
        assert_eq!(d2.buttons_released, 0);

        // Subsequent packet resumes normal cumulative deltas
        let p3 = Packet {
            seq: 52,
            buttons: 0,
            mouse_x: 10010,
            mouse_y: -8895,
            ..Packet::default()
        };
        let d3 = session.apply_input(&p3).expect("p3 accepted");
        assert_eq!(d3.mouse_dx, 11);
        assert_eq!(d3.mouse_dy, -7);
        assert_eq!(d3.buttons_pressed, 0);
        assert_eq!(d3.buttons_released, w_bit);
    }

    #[test]
    fn button_map_scancode_roundtrip() {
        assert_eq!(buttons::KEY_MAP.len(), 43);
        for (idx, entry) in buttons::KEY_MAP.iter().enumerate() {
            let expected_bit = buttons::KEY_BIT_START + idx as u8;
            assert_eq!(entry.bit, expected_bit);
            assert_eq!(buttons::bit_to_scancode(entry.bit), Some(entry.scancode));
            assert_eq!(buttons::scancode_to_bit(entry.scancode), Some(entry.bit));
            assert_eq!(buttons::name_to_bit(entry.name), Some(entry.bit));
            assert_eq!(buttons::bit_to_name(entry.bit), Some(entry.name));
        }
        // Non-keyboard bits return None
        assert_eq!(buttons::bit_to_scancode(0), None);
        assert_eq!(buttons::bit_to_scancode(20), None);
        assert_eq!(buttons::bit_to_scancode(64), None);
        assert_eq!(buttons::scancode_to_bit(0xFFFF), None);
    }

    #[test]
    fn protocol_test_vectors_exact_bytes() {
        let key = SessionKey::m0_test_key();

        // Vector 1: Input packet (GAMEPAD_A pressed, signed axes & counters)
        let v1 = Packet {
            packet_type: PacketType::Input,
            seq: 1,
            ts_us: 1_000_000,
            buttons: 1u64 << buttons::GAMEPAD_A,
            lx: 1234,
            ly: -5678,
            rx: 32767,
            ry: -32768,
            lt: 128,
            rt: 255,
            mouse_x: 42,
            mouse_y: -17,
            wheel: 3,
            gyro_x: 100,
            gyro_y: -250,
            gyro_z: 5,
        };
        let expected_v1: [u8; PACKET_SIZE] = [
            0x11, 0x01, 0x00, 0x40, 0x42, 0x0f, 0x00,
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xd2, 0x04, 0xd2, 0xe9, 0xff, 0x7f, 0x00, 0x80,
            0x80, 0xff,
            0x2a, 0x00, 0x00, 0x00, 0xef, 0xff, 0xff, 0xff,
            0x03, 0x00, 0x64, 0x00, 0x06, 0xff, 0x05, 0x00,
            0x72, 0xc7, 0x7d, 0x2f, 0xe7, 0x6d, 0x4d, 0xaa,
        ];
        assert_eq!(encode(&v1, &key), expected_v1);
        assert_eq!(parse(&expected_v1, &key), Ok(v1));

        // Vector 2: Input packet (seq=0xFFFF wraparound boundary, high key bits, min/max counters)
        let v2 = Packet {
            packet_type: PacketType::Input,
            seq: 0xFFFF,
            ts_us: 0xFFFF_FFFE,
            buttons: (1u64 << 21) | (1u64 << 59) | (1u64 << 63),
            lx: 0,
            ly: 0,
            rx: 0,
            ry: 0,
            lt: 0,
            rt: 0,
            mouse_x: i32::MAX,
            mouse_y: i32::MIN,
            wheel: i16::MIN,
            gyro_x: i16::MAX,
            gyro_y: i16::MIN,
            gyro_z: -1,
        };
        let expected_v2: [u8; PACKET_SIZE] = [
            0x11, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff,
            0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x88,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
            0xff, 0xff, 0xff, 0x7f, 0x00, 0x00, 0x00, 0x80,
            0x00, 0x80, 0xff, 0x7f, 0x00, 0x80, 0xff, 0xff,
            0xc1, 0x8e, 0xa8, 0x3a, 0xfa, 0xfb, 0x68, 0xd0,
        ];
        assert_eq!(encode(&v2, &key), expected_v2);
        assert_eq!(parse(&expected_v2, &key), Ok(v2));

        // Vector 3: Echo Request (type 0x2)
        let v3 = Packet::echo_request(42, 0x1234_5678);
        let expected_v3: [u8; PACKET_SIZE] = [
            0x12, 0x2a, 0x00, 0x78, 0x56, 0x34, 0x12,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x08, 0x29, 0x61, 0xbb, 0x06, 0xdf, 0x7b, 0x85,
        ];
        assert_eq!(encode(&v3, &key), expected_v3);
        assert_eq!(parse(&expected_v3, &key), Ok(v3));

        // Vector 4: Echo Reply (type 0x3, echoing seq & ts_us unchanged)
        let v4 = Packet::echo_reply(42, 0x1234_5678);
        let expected_v4: [u8; PACKET_SIZE] = [
            0x13, 0x2a, 0x00, 0x78, 0x56, 0x34, 0x12,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x19, 0xeb, 0xae, 0x7d, 0x0d, 0x88, 0xef, 0xbf,
        ];
        assert_eq!(encode(&v4, &key), expected_v4);
        assert_eq!(parse(&expected_v4, &key), Ok(v4));
    }

    #[test]
    fn session_state_forwards_full_gamepad_state() {
        let mut session = SessionState::new();
        let mask0 = (1u64 << buttons::GAMEPAD_A) | (1u64 << buttons::GAMEPAD_DPAD_UP);
        let p0 = Packet {
            seq: 1,
            buttons: mask0,
            lx: -16384,
            ly: 32767,
            rx: 8000,
            ry: -32768,
            lt: 120,
            rt: 255,
            ..Packet::default()
        };
        let d0 = session.apply_input(&p0).expect("first packet");
        assert_eq!(d0.buttons, mask0);
        assert_eq!(d0.lx, -16384);
        assert_eq!(d0.ly, 32767);
        assert_eq!(d0.rx, 8000);
        assert_eq!(d0.ry, -32768);
        assert_eq!(d0.lt, 120);
        assert_eq!(d0.rt, 255);

        let mask1 = 1u64 << buttons::GAMEPAD_Y;
        let p1 = Packet {
            seq: 2,
            buttons: mask1,
            lx: 0,
            ly: 0,
            rx: 100,
            ry: -200,
            lt: 0,
            rt: 64,
            ..Packet::default()
        };
        let d1 = session.apply_input(&p1).expect("second packet");
        assert_eq!(d1.buttons, mask1);
        assert_eq!(d1.lx, 0);
        assert_eq!(d1.ly, 0);
        assert_eq!(d1.rx, 100);
        assert_eq!(d1.ry, -200);
        assert_eq!(d1.lt, 0);
        assert_eq!(d1.rt, 64);
    }
}

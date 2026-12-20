//! ViGEmBus virtual Xbox 360 gamepad backend (Milestone M5).
//!
//! Enforces SPEC sections 4 & 9:
//! - Maps wire sticks (`lx`, `ly`, `rx`, `ry`), triggers (`lt`, `rt`), D-Pad (bits 11..=14),
//!   and Xbox 360 buttons (bits 0..=10) directly from the 49-byte packet.
//! - PC-side radial stick deadzone (`--stick-deadzone`).
//! - Hot path (`update_from_delta` / `reset_neutral`) performs ONE `DeviceIoControl` report
//!   update per state change with ZERO heap allocations, ZERO locks, and ZERO logging.
//! - Returns a clear error with the official ViGEmBus download link when the driver is missing.

use std::fmt;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

use protocol::{buttons, InputDelta};

use crate::inject::InputInjector;

/// Official ViGEmBus installer releases page shown when the driver is missing (SPEC section 9).
pub const VIGEMBUS_DOWNLOAD_URL: &str = "https://github.com/nefarius/ViGEmBus/releases";

// Standard XInput / Xbox 360 button bit flags (verified against `vigem_client::XButtons`).
pub const XBOX_DPAD_UP: u16 = 0x0001;
pub const XBOX_DPAD_DOWN: u16 = 0x0002;
pub const XBOX_DPAD_LEFT: u16 = 0x0004;
pub const XBOX_DPAD_RIGHT: u16 = 0x0008;
pub const XBOX_START: u16 = 0x0010;
pub const XBOX_BACK: u16 = 0x0020;
pub const XBOX_LEFT_THUMB: u16 = 0x0040;
pub const XBOX_RIGHT_THUMB: u16 = 0x0080;
pub const XBOX_LEFT_SHOULDER: u16 = 0x0100;
pub const XBOX_RIGHT_SHOULDER: u16 = 0x0200;
pub const XBOX_GUIDE: u16 = 0x0400;
pub const XBOX_A: u16 = 0x1000;
pub const XBOX_B: u16 = 0x2000;
pub const XBOX_X: u16 = 0x4000;
pub const XBOX_Y: u16 = 0x8000;

/// Platform-independent representation of a single Xbox 360 gamepad report.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GamepadReport {
    pub buttons: u16,
    pub left_trigger: u8,
    pub right_trigger: u8,
    pub thumb_lx: i16,
    pub thumb_ly: i16,
    pub thumb_rx: i16,
    pub thumb_ry: i16,
}

/// Errors returned when initializing the virtual ViGEmBus Xbox 360 controller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ViGEmError {
    DriverMissing,
    DriverAccessDenied(u32),
    DriverVersionMismatch,
    NoFreeSlot,
    UnsupportedPlatform,
    Other(String),
}

impl fmt::Display for ViGEmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ViGEmError::DriverMissing => write!(
                f,
                "ViGEmBus driver is not installed (required for Gamepad mode).\n\
                 Install ViGEmBus from:\n  {VIGEMBUS_DOWNLOAD_URL}\n\
                 (Download and run ViGEmBus_1.22.0_x64_x86_arm64.exe as Administrator, then restart MobilePad.)"
            ),
            ViGEmError::DriverAccessDenied(code) => write!(
                f,
                "ViGEmBus driver was found, but access failed (Win32 error {code}).\n\
                 Ensure the ViGEmBus driver is enabled in Device Manager or reinstall from:\n  {VIGEMBUS_DOWNLOAD_URL}"
            ),
            ViGEmError::DriverVersionMismatch => write!(
                f,
                "Installed ViGEmBus driver version is incompatible.\n\
                 Please install the latest ViGEmBus release from:\n  {VIGEMBUS_DOWNLOAD_URL}"
            ),
            ViGEmError::NoFreeSlot => write!(
                f,
                "ViGEmBus reported no free virtual controller slots. Unplug unused virtual controllers and retry."
            ),
            ViGEmError::UnsupportedPlatform => {
                write!(f, "ViGEmBus virtual Xbox 360 gamepad is supported on Windows only.")
            }
            ViGEmError::Other(msg) => write!(f, "ViGEmBus error: {msg}"),
        }
    }
}

impl std::error::Error for ViGEmError {}

/// Map MobilePad wire `buttons` bitmask (bits 0..=14) to XInput / Xbox 360 `wButtons` flags.
/// Ignores bit 15 (`GYRO_ENABLE`) and mouse/keyboard bits (`16..=63`). Zero allocations.
#[inline]
pub const fn map_buttons_to_xinput(mask: u64) -> u16 {
    let mut out = 0u16;
    if (mask & (1u64 << buttons::GAMEPAD_A)) != 0 {
        out |= XBOX_A;
    }
    if (mask & (1u64 << buttons::GAMEPAD_B)) != 0 {
        out |= XBOX_B;
    }
    if (mask & (1u64 << buttons::GAMEPAD_X)) != 0 {
        out |= XBOX_X;
    }
    if (mask & (1u64 << buttons::GAMEPAD_Y)) != 0 {
        out |= XBOX_Y;
    }
    if (mask & (1u64 << buttons::GAMEPAD_LB)) != 0 {
        out |= XBOX_LEFT_SHOULDER;
    }
    if (mask & (1u64 << buttons::GAMEPAD_RB)) != 0 {
        out |= XBOX_RIGHT_SHOULDER;
    }
    if (mask & (1u64 << buttons::GAMEPAD_LS)) != 0 {
        out |= XBOX_LEFT_THUMB;
    }
    if (mask & (1u64 << buttons::GAMEPAD_RS)) != 0 {
        out |= XBOX_RIGHT_THUMB;
    }
    if (mask & (1u64 << buttons::GAMEPAD_START)) != 0 {
        out |= XBOX_START;
    }
    if (mask & (1u64 << buttons::GAMEPAD_BACK)) != 0 {
        out |= XBOX_BACK;
    }
    if (mask & (1u64 << buttons::GAMEPAD_GUIDE)) != 0 {
        out |= XBOX_GUIDE;
    }
    if (mask & (1u64 << buttons::GAMEPAD_DPAD_UP)) != 0 {
        out |= XBOX_DPAD_UP;
    }
    if (mask & (1u64 << buttons::GAMEPAD_DPAD_DOWN)) != 0 {
        out |= XBOX_DPAD_DOWN;
    }
    if (mask & (1u64 << buttons::GAMEPAD_DPAD_LEFT)) != 0 {
        out |= XBOX_DPAD_LEFT;
    }
    if (mask & (1u64 << buttons::GAMEPAD_DPAD_RIGHT)) != 0 {
        out |= XBOX_DPAD_RIGHT;
    }
    out
}

/// Apply optional PC-side radial deadzone (`0.0..=0.5`) to an analog stick `(x, y)` pair.
/// Exact passthrough when `deadzone <= 0.0`. Zero allocations.
#[inline]
pub fn apply_radial_deadzone(x: i16, y: i16, deadzone: f32) -> (i16, i16) {
    let dz = deadzone.clamp(0.0, 0.5);
    if dz <= 0.0 || (x == 0 && y == 0) {
        return (x, y);
    }
    let nx = (x as f32) / 32767.0;
    let ny = (y as f32) / 32767.0;
    let mag = (nx * nx + ny * ny).sqrt();
    if mag <= dz {
        return (0, 0);
    }
    let scaled = ((mag - dz) / (1.0 - dz)).clamp(0.0, 1.0);
    let ux = nx / mag;
    let uy = ny / mag;
    let ox = (ux * scaled * 32767.0).round().clamp(-32768.0, 32767.0) as i16;
    let oy = (uy * scaled * 32767.0).round().clamp(-32768.0, 32767.0) as i16;
    (ox, oy)
}

/// Convert a full-state [`InputDelta`] into an Xbox 360 [`GamepadReport`]. Zero allocations.
#[inline]
pub fn delta_to_gamepad_report(delta: &InputDelta, stick_deadzone: f32) -> GamepadReport {
    let (lx, ly) = apply_radial_deadzone(delta.lx, delta.ly, stick_deadzone);
    let (rx, ry) = apply_radial_deadzone(delta.rx, delta.ry, stick_deadzone);
    GamepadReport {
        buttons: map_buttons_to_xinput(delta.buttons),
        left_trigger: delta.lt,
        right_trigger: delta.rt,
        thumb_lx: lx,
        thumb_ly: ly,
        thumb_rx: rx,
        thumb_ry: ry,
    }
}

/// Abstract virtual gamepad backend so mode-switching and failsafe logic can be unit-tested
/// deterministically without requiring ViGEmBus on the test host.
pub trait GamepadSink: Send + 'static {
    /// Submit the latest full-state gamepad inputs. Returns 1 if a report was emitted, 0 otherwise.
    fn update_from_delta(&mut self, delta: &InputDelta) -> u32;

    /// Immediately center all sticks, zero triggers, and release all buttons.
    fn reset_neutral(&mut self) -> u32;

    /// Update PC-side radial stick deadzone (`0.0..=0.5`) live on the hot path (zero allocations).
    #[inline]
    fn set_stick_deadzone(&mut self, _deadzone: f32) {}
}

/// Lock-free, zero-hot-path-allocation handoff slot allowing the off-hot-path control/CLI
/// thread to attach a freshly plugged-in virtual gamepad to a running receiver thread.
pub struct GamepadHandoff<G: GamepadSink> {
    pending: AtomicPtr<G>,
    installed: AtomicBool,
}

impl<G: GamepadSink> Default for GamepadHandoff<G> {
    fn default() -> Self {
        Self::new()
    }
}

impl<G: GamepadSink> GamepadHandoff<G> {
    pub const fn new() -> Self {
        Self {
            pending: AtomicPtr::new(ptr::null_mut()),
            installed: AtomicBool::new(false),
        }
    }

    /// Record that a gamepad is already owned by the receiver (e.g. attached at startup).
    #[inline]
    pub fn mark_installed(&self) {
        self.installed.store(true, Ordering::Release);
    }

    /// Returns true if a virtual gamepad has already been attached to the receiver.
    #[inline]
    pub fn is_installed(&self) -> bool {
        self.installed.load(Ordering::Acquire)
    }

    /// Off-hot-path: transfer ownership of `gamepad` to the receiver thread.
    /// Returns `Err(gamepad)` if a gamepad is already installed or pending.
    pub fn install(&self, gamepad: G) -> Result<(), G> {
        if self.installed.swap(true, Ordering::AcqRel) {
            return Err(gamepad);
        }
        let raw = Box::into_raw(Box::new(gamepad));
        if self
            .pending
            .compare_exchange(ptr::null_mut(), raw, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            let recovered = unsafe { *Box::from_raw(raw) };
            return Err(recovered);
        }
        Ok(())
    }

    /// Hot-path (receiver thread): single atomic load in the steady state; takes ownership
    /// of the pre-boxed gamepad with ZERO allocations and ZERO deallocations.
    #[inline]
    pub fn take_if_pending(&self) -> Option<Box<G>> {
        if self.pending.load(Ordering::Acquire).is_null() {
            return None;
        }
        let raw = self.pending.swap(ptr::null_mut(), Ordering::AcqRel);
        if raw.is_null() {
            None
        } else {
            Some(unsafe { Box::from_raw(raw) })
        }
    }
}

impl<G: GamepadSink> Drop for GamepadHandoff<G> {
    fn drop(&mut self) {
        let raw = *self.pending.get_mut();
        if !raw.is_null() {
            unsafe {
                drop(Box::from_raw(raw));
            }
        }
    }
}

#[cfg(windows)]
mod win_vigem {
    use super::*;
    use vigem_client::{Client, Error as VigemClientError, TargetId, XButtons, XGamepad, Xbox360Wired};

    #[inline]
    fn to_xgamepad(report: GamepadReport) -> XGamepad {
        XGamepad {
            buttons: XButtons(report.buttons),
            left_trigger: report.left_trigger,
            right_trigger: report.right_trigger,
            thumb_lx: report.thumb_lx,
            thumb_ly: report.thumb_ly,
            thumb_rx: report.thumb_rx,
            thumb_ry: report.thumb_ry,
        }
    }

    fn map_vigem_err(err: VigemClientError) -> ViGEmError {
        match err {
            VigemClientError::BusNotFound => ViGEmError::DriverMissing,
            VigemClientError::BusAccessFailed(code) => ViGEmError::DriverAccessDenied(code),
            VigemClientError::BusVersionMismatch => ViGEmError::DriverVersionMismatch,
            VigemClientError::NoFreeSlot => ViGEmError::NoFreeSlot,
            other => ViGEmError::Other(other.to_string()),
        }
    }

    /// Virtual wired Xbox 360 controller backed by ViGEmBus.
    /// Dropping cleanly unplugs the virtual device from Windows.
    pub struct ViGEmGamepad {
        target: Xbox360Wired<Client>,
        stick_deadzone: f32,
        last_report: XGamepad,
        has_submitted: bool,
    }

    impl ViGEmGamepad {
        /// Connect to ViGEmBus, plug in a virtual Xbox 360 controller, wait until ready,
        /// and submit an initial neutral report. Must be called OFF the receiver hot path.
        pub fn connect(stick_deadzone: f32) -> Result<Self, ViGEmError> {
            let client = Client::connect().map_err(map_vigem_err)?;
            let mut target = Xbox360Wired::new(client, TargetId::XBOX360_WIRED);
            target.plugin().map_err(map_vigem_err)?;
            target.wait_ready().map_err(map_vigem_err)?;

            let neutral = XGamepad::default();
            let _ = target.update(&neutral);

            Ok(Self {
                target,
                stick_deadzone: stick_deadzone.clamp(0.0, 0.5),
                last_report: neutral,
                has_submitted: true,
            })
        }

        /// Best-effort XInput user index (0..=3) for startup status display (off hot path).
        pub fn user_index(&mut self) -> Option<u32> {
            self.target.get_user_index().ok()
        }
    }

    impl GamepadSink for ViGEmGamepad {
        #[inline]
        fn update_from_delta(&mut self, delta: &InputDelta) -> u32 {
            let report = to_xgamepad(delta_to_gamepad_report(delta, self.stick_deadzone));
            if self.has_submitted && report == self.last_report {
                return 0;
            }
            if self.target.update(&report).is_ok() {
                self.last_report = report;
                self.has_submitted = true;
                1
            } else {
                0
            }
        }

        #[inline]
        fn reset_neutral(&mut self) -> u32 {
            let neutral = XGamepad::default();
            if self.has_submitted && self.last_report == neutral {
                return 0;
            }
            if self.target.update(&neutral).is_ok() {
                self.last_report = neutral;
                self.has_submitted = true;
                1
            } else {
                0
            }
        }

        #[inline]
        fn set_stick_deadzone(&mut self, deadzone: f32) {
            self.stick_deadzone = deadzone.clamp(0.0, 0.5);
        }
    }

    impl InputInjector for ViGEmGamepad {
        #[inline]
        fn inject_delta(&mut self, delta: &InputDelta) -> u32 {
            self.update_from_delta(delta)
        }

        #[inline]
        fn release_buttons(&mut self, _held_buttons: u64) -> u32 {
            self.reset_neutral()
        }
    }
}

#[cfg(windows)]
pub use win_vigem::ViGEmGamepad;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_every_gamepad_wire_bit_to_exact_xinput_flag() {
        let pairs: &[(u8, u16)] = &[
            (buttons::GAMEPAD_A, XBOX_A),
            (buttons::GAMEPAD_B, XBOX_B),
            (buttons::GAMEPAD_X, XBOX_X),
            (buttons::GAMEPAD_Y, XBOX_Y),
            (buttons::GAMEPAD_LB, XBOX_LEFT_SHOULDER),
            (buttons::GAMEPAD_RB, XBOX_RIGHT_SHOULDER),
            (buttons::GAMEPAD_LS, XBOX_LEFT_THUMB),
            (buttons::GAMEPAD_RS, XBOX_RIGHT_THUMB),
            (buttons::GAMEPAD_START, XBOX_START),
            (buttons::GAMEPAD_BACK, XBOX_BACK),
            (buttons::GAMEPAD_GUIDE, XBOX_GUIDE),
            (buttons::GAMEPAD_DPAD_UP, XBOX_DPAD_UP),
            (buttons::GAMEPAD_DPAD_DOWN, XBOX_DPAD_DOWN),
            (buttons::GAMEPAD_DPAD_LEFT, XBOX_DPAD_LEFT),
            (buttons::GAMEPAD_DPAD_RIGHT, XBOX_DPAD_RIGHT),
        ];

        let mut all_wire = 0u64;
        let mut all_xbox = 0u16;
        for &(wire_bit, expected_flag) in pairs {
            let mask = 1u64 << wire_bit;
            assert_eq!(
                map_buttons_to_xinput(mask),
                expected_flag,
                "wire bit {wire_bit} mismatch"
            );
            all_wire |= mask;
            all_xbox |= expected_flag;
        }
        assert_eq!(map_buttons_to_xinput(all_wire), all_xbox);

        // Non-gamepad bits (bit 15 GYRO_ENABLE, mouse bits 16..=20, keyboard bits 21..=63) MUST be ignored
        let non_gamepad_bits = !((1u64 << 15) - 1);
        assert_eq!(map_buttons_to_xinput(non_gamepad_bits), 0);
        assert_eq!(map_buttons_to_xinput(non_gamepad_bits | all_wire), all_xbox);
    }

    #[cfg(windows)]
    #[test]
    fn xbox_constants_match_vigem_client_xbuttons() {
        use vigem_client::XButtons;
        assert_eq!(XBOX_DPAD_UP, XButtons::UP);
        assert_eq!(XBOX_DPAD_DOWN, XButtons::DOWN);
        assert_eq!(XBOX_DPAD_LEFT, XButtons::LEFT);
        assert_eq!(XBOX_DPAD_RIGHT, XButtons::RIGHT);
        assert_eq!(XBOX_START, XButtons::START);
        assert_eq!(XBOX_BACK, XButtons::BACK);
        assert_eq!(XBOX_LEFT_THUMB, XButtons::LTHUMB);
        assert_eq!(XBOX_RIGHT_THUMB, XButtons::RTHUMB);
        assert_eq!(XBOX_LEFT_SHOULDER, XButtons::LB);
        assert_eq!(XBOX_RIGHT_SHOULDER, XButtons::RB);
        assert_eq!(XBOX_GUIDE, XButtons::GUIDE);
        assert_eq!(XBOX_A, XButtons::A);
        assert_eq!(XBOX_B, XButtons::B);
        assert_eq!(XBOX_X, XButtons::X);
        assert_eq!(XBOX_Y, XButtons::Y);
    }

    #[test]
    fn radial_deadzone_passthrough_and_rescaling() {
        // Zero deadzone = exact passthrough including i16::MIN
        assert_eq!(apply_radial_deadzone(-32768, 32767, 0.0), (-32768, 32767));
        assert_eq!(apply_radial_deadzone(1234, -5678, 0.0), (1234, -5678));

        // Inside 0.20 radial deadzone -> zeroed
        assert_eq!(apply_radial_deadzone(3000, -3000, 0.20), (0, 0));

        // Halfway between 0.20 and 1.00 (= 0.60 along +X) -> rescaled to 0.50 (~16384)
        let (ox, oy) = apply_radial_deadzone((0.60 * 32767.0) as i16, 0, 0.20);
        assert!((ox - 16384).abs() <= 2, "expected ~16384, got {ox}");
        assert_eq!(oy, 0);

        // Full deflection -> full deflection
        assert_eq!(apply_radial_deadzone(32767, 0, 0.20), (32767, 0));
        assert_eq!(apply_radial_deadzone(0, -32767, 0.20), (0, -32767));
    }

    #[test]
    fn delta_to_gamepad_report_maps_sticks_triggers_and_buttons() {
        let delta = InputDelta {
            buttons: (1u64 << buttons::GAMEPAD_A)
                | (1u64 << buttons::GAMEPAD_RB)
                | (1u64 << buttons::GAMEPAD_DPAD_LEFT)
                | (1u64 << buttons::GYRO_ENABLE)
                | (1u64 << buttons::MOUSE_LEFT),
            lx: -12000,
            ly: 24000,
            rx: 32767,
            ry: -32768,
            lt: 64,
            rt: 255,
            ..InputDelta::default()
        };
        let report = delta_to_gamepad_report(&delta, 0.0);
        assert_eq!(
            report,
            GamepadReport {
                buttons: XBOX_A | XBOX_RIGHT_SHOULDER | XBOX_DPAD_LEFT,
                left_trigger: 64,
                right_trigger: 255,
                thumb_lx: -12000,
                thumb_ly: 24000,
                thumb_rx: 32767,
                thumb_ry: -32768,
            }
        );
    }

    #[test]
    fn missing_driver_error_contains_official_install_link() {
        let msg = ViGEmError::DriverMissing.to_string();
        assert!(msg.contains(VIGEMBUS_DOWNLOAD_URL));
        assert!(msg.contains("ViGEmBus"));
    }

    struct DummyPad {
        id: u32,
    }
    impl GamepadSink for DummyPad {
        fn update_from_delta(&mut self, _delta: &InputDelta) -> u32 {
            1
        }
        fn reset_neutral(&mut self) -> u32 {
            1
        }
    }

    #[test]
    fn gamepad_handoff_transfers_once_without_duplicates() {
        let handoff = GamepadHandoff::<DummyPad>::new();
        assert!(!handoff.is_installed());
        assert!(handoff.take_if_pending().is_none());

        assert!(handoff.install(DummyPad { id: 42 }).is_ok());
        assert!(handoff.is_installed());
        // Second install is rejected cleanly
        assert!(handoff.install(DummyPad { id: 99 }).is_err());

        let taken = handoff.take_if_pending().expect("pending pad");
        assert_eq!(taken.id, 42);
        assert!(handoff.take_if_pending().is_none());
        assert!(handoff.is_installed());
    }
}

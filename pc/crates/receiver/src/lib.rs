//! Low-latency UDP receiver hot path + batched `SendInput` injection for MobilePad PC companion.
//!
//! Hard rules enforced in `receiver_loop`:
//! - No logging or string formatting.
//! - No heap allocations.
//! - No locks or blocking synchronization.
//! - Echo replies (`0x2` -> `0x3`) are sent immediately on the receiver thread.
//! - Dedicated OS thread raised to `THREAD_PRIORITY_TIME_CRITICAL` with `timeBeginPeriod(1)`.

pub mod gamepad;
pub mod inject;
pub mod keyring;

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU16, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use protocol::{
    encode_into, parse, Packet, PacketType, SessionKey, SessionState, PACKET_SIZE,
};

pub use gamepad::{
    apply_radial_deadzone, delta_to_gamepad_report, map_buttons_to_xinput, GamepadHandoff,
    GamepadReport, GamepadSink, ViGEmError, VIGEMBUS_DOWNLOAD_URL,
};
#[cfg(windows)]
pub use gamepad::ViGEmGamepad;
pub use inject::{
    AtomicInjectionSettings, InjectionMode, InjectionSettings, InputInjector,
    ModeSwitchingInjector, NoopInjector,
};
#[cfg(windows)]
pub use inject::{HybridInjector, WindowsSendInputInjector};
pub use keyring::{AuthorizedKeyEntry, KeyRing, MAX_AUTHORIZED_KEYS};

#[cfg(debug_assertions)]
use std::cell::UnsafeCell;
#[cfg(debug_assertions)]
use std::sync::atomic::AtomicUsize;

/// Failsafe idle timeout from SPEC sections 5 & 9.
pub const FAILSAFE_TIMEOUT: Duration = Duration::from_millis(500);

/// Small UDP receive socket buffer (SPEC section 9: prevent stale packets from queuing).
pub const UDP_RECV_BUFFER_BYTES: i32 = 16_384;

/// DSCP EF (46 << 2 = 0xB8) IP_TOS value matching Android SenderThread.
pub const DSCP_EF_TOS: i32 = 0xB8;

/// Debug-only fault injection settings (SPEC section 11). Compiled out in `--release`.
#[cfg(debug_assertions)]
#[derive(Debug, Clone, Copy)]
pub struct FaultInjectionConfig {
    /// Percentage (`0..=100`) of valid input packets randomly dropped.
    pub drop_pct: u8,
    /// Percentage (`0..=100`) of valid input packets duplicated to test replay/stale filtering.
    pub dup_pct: u8,
    /// Percentage (`0..=100`) of valid input packets delayed by 1 packet to test out-of-order filtering.
    pub reorder_pct: u8,
    /// Deterministic PRNG seed (non-zero).
    pub seed: u64,
}

#[cfg(debug_assertions)]
impl Default for FaultInjectionConfig {
    fn default() -> Self {
        Self {
            drop_pct: 0,
            dup_pct: 0,
            reorder_pct: 0,
            seed: 0x9E37_79B9_7F4A_7C15,
        }
    }
}

#[cfg(debug_assertions)]
impl FaultInjectionConfig {
    #[inline]
    pub const fn is_enabled(&self) -> bool {
        self.drop_pct > 0 || self.dup_pct > 0 || self.reorder_pct > 0
    }
}

/// Fast zero-alloc xorshift64 PRNG for debug-only fault injection.
#[cfg(debug_assertions)]
struct XorShift64(u64);

#[cfg(debug_assertions)]
impl XorShift64 {
    #[inline]
    fn new(seed: u64) -> Self {
        Self(if seed == 0 { 0x9E37_79B9_7F4A_7C15 } else { seed })
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    #[inline]
    fn roll_pct(&mut self, pct: u8) -> bool {
        if pct == 0 {
            return false;
        }
        if pct >= 100 {
            return true;
        }
        (self.next_u64() % 100) < (pct as u64)
    }
}

/// Lock-free atomic statistics updated by the receiver hot path and read off-thread.
pub struct ReceiverStats {
    pub input_packets: AtomicU64,
    pub injected_events: AtomicU64,
    pub echo_replies: AtomicU64,
    pub invalid_packets: AtomicU64,
    pub stale_packets: AtomicU64,
    pub failsafe_resets: AtomicU64,
    pub last_buttons: AtomicU64,
    pub last_seq: AtomicU16,
    pub priority_elevated: AtomicBool,
    pub timer_period_set: AtomicBool,
    pub pinned_core: AtomicI32,
    pub rcvbuf_bytes: AtomicI32,
    pub ip_tos: AtomicI32,
    #[cfg(debug_assertions)]
    pub fault_dropped: AtomicU64,
    #[cfg(debug_assertions)]
    pub fault_duplicated: AtomicU64,
    #[cfg(debug_assertions)]
    pub fault_reordered: AtomicU64,
    #[cfg(debug_assertions)]
    pub debug_ring_dropped: AtomicU64,
}

impl Default for ReceiverStats {
    fn default() -> Self {
        Self {
            input_packets: AtomicU64::new(0),
            injected_events: AtomicU64::new(0),
            echo_replies: AtomicU64::new(0),
            invalid_packets: AtomicU64::new(0),
            stale_packets: AtomicU64::new(0),
            failsafe_resets: AtomicU64::new(0),
            last_buttons: AtomicU64::new(0),
            last_seq: AtomicU16::new(0),
            priority_elevated: AtomicBool::new(false),
            timer_period_set: AtomicBool::new(false),
            pinned_core: AtomicI32::new(-1),
            rcvbuf_bytes: AtomicI32::new(0),
            ip_tos: AtomicI32::new(-1),
            #[cfg(debug_assertions)]
            fault_dropped: AtomicU64::new(0),
            #[cfg(debug_assertions)]
            fault_duplicated: AtomicU64::new(0),
            #[cfg(debug_assertions)]
            fault_reordered: AtomicU64::new(0),
            #[cfg(debug_assertions)]
            debug_ring_dropped: AtomicU64::new(0),
        }
    }
}

/// Snapshot of receiver statistics for display off the hot path.
#[derive(Debug, Clone, Copy, Default)]
pub struct ReceiverStatsSnapshot {
    pub input_packets: u64,
    pub injected_events: u64,
    pub echo_replies: u64,
    pub invalid_packets: u64,
    pub stale_packets: u64,
    pub failsafe_resets: u64,
    pub last_buttons: u64,
    pub last_seq: u16,
    pub priority_elevated: bool,
    pub timer_period_set: bool,
    pub pinned_core: i32,
    pub rcvbuf_bytes: i32,
    pub ip_tos: i32,
    #[cfg(debug_assertions)]
    pub fault_dropped: u64,
    #[cfg(debug_assertions)]
    pub fault_duplicated: u64,
    #[cfg(debug_assertions)]
    pub fault_reordered: u64,
}

impl ReceiverStats {
    pub fn snapshot(&self) -> ReceiverStatsSnapshot {
        ReceiverStatsSnapshot {
            input_packets: self.input_packets.load(Ordering::Relaxed),
            injected_events: self.injected_events.load(Ordering::Relaxed),
            echo_replies: self.echo_replies.load(Ordering::Relaxed),
            invalid_packets: self.invalid_packets.load(Ordering::Relaxed),
            stale_packets: self.stale_packets.load(Ordering::Relaxed),
            failsafe_resets: self.failsafe_resets.load(Ordering::Relaxed),
            last_buttons: self.last_buttons.load(Ordering::Relaxed),
            last_seq: self.last_seq.load(Ordering::Relaxed),
            priority_elevated: self.priority_elevated.load(Ordering::Relaxed),
            timer_period_set: self.timer_period_set.load(Ordering::Relaxed),
            pinned_core: self.pinned_core.load(Ordering::Relaxed),
            rcvbuf_bytes: self.rcvbuf_bytes.load(Ordering::Relaxed),
            ip_tos: self.ip_tos.load(Ordering::Relaxed),
            #[cfg(debug_assertions)]
            fault_dropped: self.fault_dropped.load(Ordering::Relaxed),
            #[cfg(debug_assertions)]
            fault_duplicated: self.fault_duplicated.load(Ordering::Relaxed),
            #[cfg(debug_assertions)]
            fault_reordered: self.fault_reordered.load(Ordering::Relaxed),
        }
    }
}

/// Debug-only lock-free SPSC ring buffer so decoded packets can be printed on a
/// separate low-priority thread without any logging, locking, formatting, or
/// allocation inside the receiver hot path.
#[cfg(debug_assertions)]
pub mod debug_ring {
    use super::*;

    const RING_CAP: usize = 256;
    const RING_MASK: usize = RING_CAP - 1;

    #[derive(Clone, Copy)]
    pub struct DebugPacketEvent {
        pub packet: Packet,
        pub src: SocketAddr,
    }

    impl Default for DebugPacketEvent {
        fn default() -> Self {
            Self {
                packet: Packet::default(),
                src: SocketAddr::from(([0, 0, 0, 0], 0)),
            }
        }
    }

    struct RingInner {
        slots: [UnsafeCell<DebugPacketEvent>; RING_CAP],
        head: AtomicUsize,
        tail: AtomicUsize,
    }

    unsafe impl Sync for RingInner {}

    pub struct DebugRingProducer {
        inner: Arc<RingInner>,
    }

    pub struct DebugRingConsumer {
        inner: Arc<RingInner>,
    }

    unsafe impl Send for DebugRingProducer {}
    unsafe impl Send for DebugRingConsumer {}

    pub fn channel() -> (DebugRingProducer, DebugRingConsumer) {
        let slots = std::array::from_fn(|_| UnsafeCell::new(DebugPacketEvent::default()));
        let inner = Arc::new(RingInner {
            slots,
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
        });
        (
            DebugRingProducer {
                inner: Arc::clone(&inner),
            },
            DebugRingConsumer { inner },
        )
    }

    impl DebugRingProducer {
        #[inline]
        pub fn try_push(&self, ev: DebugPacketEvent) -> bool {
            let tail = self.inner.tail.load(Ordering::Relaxed);
            let head = self.inner.head.load(Ordering::Acquire);
            if tail.wrapping_sub(head) >= RING_CAP {
                return false;
            }
            unsafe {
                *self.inner.slots[tail & RING_MASK].get() = ev;
            }
            self.inner.tail.store(tail.wrapping_add(1), Ordering::Release);
            true
        }
    }

    impl DebugRingConsumer {
        #[inline]
        pub fn try_pop(&self) -> Option<DebugPacketEvent> {
            let head = self.inner.head.load(Ordering::Relaxed);
            let tail = self.inner.tail.load(Ordering::Acquire);
            if head == tail {
                return None;
            }
            let ev = unsafe { *self.inner.slots[head & RING_MASK].get() };
            self.inner.head.store(head.wrapping_add(1), Ordering::Release);
            Some(ev)
        }
    }
}

/// RAII guard for Windows 1 ms system timer resolution (`timeBeginPeriod(1)`).
struct TimerResolutionGuard {
    active: bool,
}

impl TimerResolutionGuard {
    #[cfg(windows)]
    fn acquire() -> Self {
        use windows::Win32::Media::{timeBeginPeriod, TIMERR_NOERROR};
        let ok = unsafe { timeBeginPeriod(1) } == TIMERR_NOERROR;
        Self { active: ok }
    }

    #[cfg(not(windows))]
    fn acquire() -> Self {
        Self { active: false }
    }
}

impl Drop for TimerResolutionGuard {
    #[cfg(windows)]
    fn drop(&mut self) {
        if self.active {
            use windows::Win32::Media::timeEndPeriod;
            unsafe {
                timeEndPeriod(1);
            }
        }
    }

    #[cfg(not(windows))]
    fn drop(&mut self) {}
}

#[cfg(windows)]
fn elevate_current_thread_priority() -> bool {
    use windows::Win32::System::Threading::{
        GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_TIME_CRITICAL,
    };
    unsafe { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL).is_ok() }
}

#[cfg(not(windows))]
fn elevate_current_thread_priority() -> bool {
    false
}

/// Optionally pin the dedicated receiver thread to a specific logical CPU core (SPEC section 9).
#[cfg(windows)]
fn pin_current_thread_to_core(core_index: usize) -> bool {
    use windows::Win32::System::Threading::{GetCurrentThread, SetThreadAffinityMask};
    if core_index >= (usize::BITS as usize) {
        return false;
    }
    let mask = 1usize << core_index;
    unsafe { SetThreadAffinityMask(GetCurrentThread(), mask) != 0 }
}

#[cfg(not(windows))]
fn pin_current_thread_to_core(_core_index: usize) -> bool {
    false
}

/// Configure a small UDP receive buffer (`SO_RCVBUF = 16 KB`) and DSCP EF (`IP_TOS = 0xB8`).
/// Returns `(actual_rcvbuf_bytes, actual_ip_tos_or_neg1)`.
#[cfg(windows)]
fn configure_udp_socket(socket: &UdpSocket) -> (i32, i32) {
    use std::os::windows::io::AsRawSocket;
    use windows::Win32::Networking::WinSock::{
        getsockopt, setsockopt, IPPROTO_IP, IP_TOS, SOCKET, SOL_SOCKET, SO_RCVBUF,
    };

    let sock = SOCKET(socket.as_raw_socket() as usize);

    // 1. Keep receive queue small so stale packets don't accumulate (SPEC section 9)
    let rcvbuf_req = UDP_RECV_BUFFER_BYTES.to_ne_bytes();
    unsafe {
        let _ = setsockopt(sock, SOL_SOCKET, SO_RCVBUF, Some(&rcvbuf_req));
    }
    let mut rcvbuf_out = [0u8; 4];
    let mut rcvbuf_len = rcvbuf_out.len() as i32;
    let actual_rcvbuf = unsafe {
        if getsockopt(
            sock,
            SOL_SOCKET,
            SO_RCVBUF,
            windows::core::PSTR(rcvbuf_out.as_mut_ptr()),
            &mut rcvbuf_len,
        ) == 0
        {
            i32::from_ne_bytes(rcvbuf_out)
        } else {
            0
        }
    };

    // 2. Mark outgoing echo replies with DSCP EF (0xB8) where OS policy permits
    let tos_req = DSCP_EF_TOS.to_ne_bytes();
    unsafe {
        let _ = setsockopt(sock, IPPROTO_IP.0, IP_TOS, Some(&tos_req));
    }
    let mut tos_out = [0u8; 4];
    let mut tos_len = tos_out.len() as i32;
    let actual_tos = unsafe {
        if getsockopt(
            sock,
            IPPROTO_IP.0,
            IP_TOS,
            windows::core::PSTR(tos_out.as_mut_ptr()),
            &mut tos_len,
        ) == 0
        {
            i32::from_ne_bytes(tos_out)
        } else {
            -1
        }
    };

    (actual_rcvbuf, actual_tos)
}

#[cfg(not(windows))]
fn configure_udp_socket(_socket: &UdpSocket) -> (i32, i32) {
    (0, -1)
}

/// Configuration for [`UdpReceiver`].
#[derive(Clone)]
pub struct ReceiverConfig {
    pub bind_addr: SocketAddr,
    pub key_ring: Arc<KeyRing>,
    pub inject: bool,
    pub settings: InjectionSettings,
    /// Optional logical CPU core index to pin the receiver thread (`SetThreadAffinityMask`).
    pub pin_core: Option<usize>,
    #[cfg(debug_assertions)]
    pub fault: FaultInjectionConfig,
}

impl ReceiverConfig {
    /// Convenience constructor with a single pre-authorized key (used by tests).
    pub fn new(bind_addr: SocketAddr, key: SessionKey) -> Self {
        Self::with_key_ring(bind_addr, Arc::new(KeyRing::with_single_key(key)))
    }

    /// Constructor backed by a shared lock-free [`KeyRing`] managed by `control`.
    pub fn with_key_ring(bind_addr: SocketAddr, key_ring: Arc<KeyRing>) -> Self {
        Self {
            bind_addr,
            key_ring,
            inject: true,
            settings: InjectionSettings::default(),
            pin_core: None,
            #[cfg(debug_assertions)]
            fault: FaultInjectionConfig::default(),
        }
    }
}

/// Handle to a running UDP receiver thread.
pub struct UdpReceiver {
    local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    stats: Arc<ReceiverStats>,
    join_handle: Option<JoinHandle<()>>,
    #[cfg(debug_assertions)]
    debug_rx: Option<debug_ring::DebugRingConsumer>,
}

impl UdpReceiver {
    /// Bind the UDP socket and spawn the dedicated `TIME_CRITICAL` receiver thread
    /// using Windows `SendInput` (when `config.inject == true`) or [`NoopInjector`].
    pub fn start(config: ReceiverConfig) -> io::Result<Self> {
        #[cfg(windows)]
        if config.inject {
            let settings = config.settings;
            return Self::start_with_injector(config, WindowsSendInputInjector::new(settings));
        }
        Self::start_with_injector(config, NoopInjector)
    }

    /// Bind the UDP socket and spawn the dedicated `TIME_CRITICAL` receiver thread
    /// with a caller-supplied [`InputInjector`] (used by tests and custom backends).
    pub fn start_with_injector<I: InputInjector>(
        config: ReceiverConfig,
        injector: I,
    ) -> io::Result<Self> {
        let socket = UdpSocket::bind(config.bind_addr)?;
        socket.set_read_timeout(Some(FAILSAFE_TIMEOUT))?;
        let (actual_rcvbuf, actual_tos) = configure_udp_socket(&socket);
        let local_addr = socket.local_addr()?;

        let stop = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(ReceiverStats::default());
        stats.rcvbuf_bytes.store(actual_rcvbuf, Ordering::Relaxed);
        stats.ip_tos.store(actual_tos, Ordering::Relaxed);

        #[cfg(debug_assertions)]
        let (debug_tx, debug_rx) = debug_ring::channel();

        let thread_stop = Arc::clone(&stop);
        let thread_stats = Arc::clone(&stats);
        let key_ring = Arc::clone(&config.key_ring);
        let pin_core = config.pin_core;
        #[cfg(debug_assertions)]
        let fault = config.fault;

        let join_handle = thread::Builder::new()
            .name("mobilepad-rx".to_string())
            .spawn(move || {
                let _timer_guard = TimerResolutionGuard::acquire();
                thread_stats
                    .timer_period_set
                    .store(_timer_guard.active, Ordering::Relaxed);

                let elevated = elevate_current_thread_priority();
                thread_stats
                    .priority_elevated
                    .store(elevated, Ordering::Relaxed);

                if let Some(core_idx) = pin_core {
                    if pin_current_thread_to_core(core_idx) {
                        thread_stats
                            .pinned_core
                            .store(core_idx as i32, Ordering::Relaxed);
                    }
                }

                receiver_loop(
                    socket,
                    key_ring,
                    injector,
                    &thread_stop,
                    &thread_stats,
                    #[cfg(debug_assertions)]
                    fault,
                    #[cfg(debug_assertions)]
                    debug_tx,
                );
            })?;

        Ok(Self {
            local_addr,
            stop,
            stats,
            join_handle: Some(join_handle),
            #[cfg(debug_assertions)]
            debug_rx: Some(debug_rx),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn stats(&self) -> &Arc<ReceiverStats> {
        &self.stats
    }

    pub fn stop_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stop)
    }

    #[cfg(debug_assertions)]
    pub fn take_debug_consumer(&mut self) -> Option<debug_ring::DebugRingConsumer> {
        self.debug_rx.take()
    }

    /// Signal the receiver thread to stop, wake `recv_from`, and wait for clean shutdown
    /// (which also releases any held keys/mouse buttons).
    pub fn stop_and_join(mut self) {
        self.stop.store(true, Ordering::Release);
        if let Ok(wake) = UdpSocket::bind("127.0.0.1:0") {
            let target = SocketAddr::from(([127, 0, 0, 1], self.local_addr.port()));
            let _ = wake.send_to(&[0u8; 1], target);
        }
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for UdpReceiver {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }
}

#[inline]
fn handle_echo_request(
    socket: &UdpSocket,
    key: &SessionKey,
    pkt: &Packet,
    src: SocketAddr,
    reply_buf: &mut [u8; PACKET_SIZE],
    stats: &ReceiverStats,
    #[cfg(debug_assertions)] debug_tx: &debug_ring::DebugRingProducer,
) {
    let reply = Packet::echo_reply(pkt.seq, pkt.ts_us);
    encode_into(&reply, key, reply_buf);
    stats.echo_replies.fetch_add(1, Ordering::Release);
    let _ = socket.send_to(reply_buf, src);

    #[cfg(debug_assertions)]
    {
        if !debug_tx.try_push(debug_ring::DebugPacketEvent { packet: *pkt, src }) {
            stats.debug_ring_dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[inline]
fn process_input_packet<I: InputInjector>(
    key_id: u64,
    key_epoch: u64,
    pkt: &Packet,
    src: SocketAddr,
    active_session_key: &mut Option<(u64, u64)>,
    session: &mut SessionState,
    injector: &mut I,
    stats: &ReceiverStats,
    session_active: &mut bool,
    last_input_at: &mut Instant,
    #[cfg(debug_assertions)] debug_tx: &debug_ring::DebugRingProducer,
) {
    // Switching to a different paired device OR a fresh authenticated reconnect epoch
    // resets session tracking and releases prior held buttons/keys AND analog sticks cleanly.
    if *active_session_key != Some((key_id, key_epoch)) {
        let held = session.on_failsafe_timeout();
        if *session_active || held != 0 {
            let emitted = injector.release_buttons(held);
            if emitted > 0 {
                stats
                    .injected_events
                    .fetch_add(emitted as u64, Ordering::Relaxed);
            }
        }
        session.reset();
        *active_session_key = Some((key_id, key_epoch));
    }

    let delta = match session.apply_input(pkt) {
        Some(d) => d,
        None => {
            stats.stale_packets.fetch_add(1, Ordering::Relaxed);
            return;
        }
    };

    *session_active = true;
    *last_input_at = Instant::now();
    stats.input_packets.fetch_add(1, Ordering::Relaxed);
    stats.last_buttons.store(pkt.buttons, Ordering::Relaxed);
    stats.last_seq.store(pkt.seq, Ordering::Relaxed);

    let emitted = injector.inject_delta(&delta);
    if emitted > 0 {
        stats
            .injected_events
            .fetch_add(emitted as u64, Ordering::Relaxed);
    }

    #[cfg(debug_assertions)]
    {
        if !debug_tx.try_push(debug_ring::DebugPacketEvent { packet: *pkt, src }) {
            stats.debug_ring_dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
    #[cfg(not(debug_assertions))]
    let _ = src;
}

#[inline]
fn maybe_trigger_failsafe<I: InputInjector>(
    session: &mut SessionState,
    injector: &mut I,
    stats: &ReceiverStats,
    session_active: &mut bool,
    last_input_at: Instant,
) {
    if *session_active && last_input_at.elapsed() >= FAILSAFE_TIMEOUT {
        let held = session.on_failsafe_timeout();
        // Always invoke release_buttons even when `held == 0` so analog sticks/triggers zero cleanly.
        let emitted = injector.release_buttons(held);
        if emitted > 0 {
            stats
                .injected_events
                .fetch_add(emitted as u64, Ordering::Relaxed);
        }
        *session_active = false;
        stats.last_buttons.store(0, Ordering::Relaxed);
        stats.failsafe_resets.fetch_add(1, Ordering::Relaxed);
    }
}

/// Authenticate a datagram against the stack-local authorized key cache.
/// Tries `last_key_idx` first (single SipHash in the common 1-device case). Zero allocations.
#[inline]
fn authenticate_packet(
    bytes: &[u8],
    local_keys: &[AuthorizedKeyEntry],
    last_key_idx: &mut usize,
) -> Option<(AuthorizedKeyEntry, Packet)> {
    let count = local_keys.len();
    if count == 0 {
        return None;
    }
    let first = (*last_key_idx).min(count - 1);
    let entry0 = local_keys[first];
    if let Ok(pkt) = parse(bytes, &entry0.key) {
        return Some((entry0, pkt));
    }
    for (idx, &entry) in local_keys.iter().enumerate() {
        if idx == first {
            continue;
        }
        if let Ok(pkt) = parse(bytes, &entry.key) {
            *last_key_idx = idx;
            return Some((entry, pkt));
        }
    }
    None
}

#[inline]
fn refresh_local_keys<I: InputInjector>(
    key_ring: &KeyRing,
    local_keys: &mut [AuthorizedKeyEntry; MAX_AUTHORIZED_KEYS],
    local_count: &mut usize,
    local_version: &mut u64,
    active_session_key: &mut Option<(u64, u64)>,
    session: &mut SessionState,
    injector: &mut I,
    stats: &ReceiverStats,
    session_active: &mut bool,
) {
    let cur_ver = key_ring.version();
    if cur_ver == *local_version {
        return;
    }
    *local_count = key_ring.snapshot_into(local_keys);
    *local_version = cur_ver;

    // Instant revocation OR authenticated TCP reconnect (epoch bumped): release held inputs and reset session.
    if let Some((active_id, active_epoch)) = *active_session_key {
        let still_same_session = local_keys[..*local_count]
            .iter()
            .any(|e| e.slot_id == active_id && e.epoch == active_epoch);
        if !still_same_session {
            let held = session.on_failsafe_timeout();
            // Always release even if `held == 0` so deflected analog sticks/triggers zero immediately.
            let emitted = injector.release_buttons(held);
            if emitted > 0 {
                stats
                    .injected_events
                    .fetch_add(emitted as u64, Ordering::Relaxed);
            }
            session.reset();
            *active_session_key = None;
            *session_active = false;
            stats.last_buttons.store(0, Ordering::Relaxed);
        }
    }
}

/// Hot-path UDP receive + multi-device MAC authentication + batched injection loop.
///
/// Enforced invariants:
/// - ZERO heap allocations
/// - ZERO locks
/// - ZERO logging or string formatting
fn receiver_loop<I: InputInjector>(
    socket: UdpSocket,
    key_ring: Arc<KeyRing>,
    mut injector: I,
    stop: &AtomicBool,
    stats: &ReceiverStats,
    #[cfg(debug_assertions)] fault: FaultInjectionConfig,
    #[cfg(debug_assertions)] debug_tx: debug_ring::DebugRingProducer,
) {
    let mut recv_buf = [0u8; 64];
    let mut reply_buf = [0u8; PACKET_SIZE];
    let mut session = SessionState::new();
    let mut session_active = false;
    let mut last_input_at = Instant::now();

    let mut local_keys = [AuthorizedKeyEntry::default(); MAX_AUTHORIZED_KEYS];
    let mut local_count = 0usize;
    let mut local_version = 0u64;
    let mut active_session_key: Option<(u64, u64)> = None;
    let mut last_key_idx = 0usize;

    refresh_local_keys(
        &key_ring,
        &mut local_keys,
        &mut local_count,
        &mut local_version,
        &mut active_session_key,
        &mut session,
        &mut injector,
        stats,
        &mut session_active,
    );

    #[cfg(debug_assertions)]
    let mut prng = XorShift64::new(fault.seed);
    #[cfg(debug_assertions)]
    let mut held_reorder: Option<(AuthorizedKeyEntry, Packet, SocketAddr)> = None;

    while !stop.load(Ordering::Acquire) {
        match socket.recv_from(&mut recv_buf) {
            Ok((len, src)) => {
                if stop.load(Ordering::Acquire) {
                    break;
                }

                // Single atomic load in the steady state; refreshes immediately on pair/reconnect/revoke.
                refresh_local_keys(
                    &key_ring,
                    &mut local_keys,
                    &mut local_count,
                    &mut local_version,
                    &mut active_session_key,
                    &mut session,
                    &mut injector,
                    stats,
                    &mut session_active,
                );

                let (matched_entry, pkt) = match authenticate_packet(
                    &recv_buf[..len],
                    &local_keys[..local_count],
                    &mut last_key_idx,
                ) {
                    Some(v) => v,
                    None => {
                        // Silently drop unauthenticated / wrong-key / revoked packets (no response, no log).
                        stats.invalid_packets.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                };

                match pkt.packet_type {
                    PacketType::EchoRequest => {
                        maybe_trigger_failsafe(
                            &mut session,
                            &mut injector,
                            stats,
                            &mut session_active,
                            last_input_at,
                        );
                        handle_echo_request(
                            &socket,
                            &matched_entry.key,
                            &pkt,
                            src,
                            &mut reply_buf,
                            stats,
                            #[cfg(debug_assertions)]
                            &debug_tx,
                        );
                    }
                    PacketType::Input => {
                        maybe_trigger_failsafe(
                            &mut session,
                            &mut injector,
                            stats,
                            &mut session_active,
                            last_input_at,
                        );

                        #[cfg(debug_assertions)]
                        if fault.is_enabled() {
                            if prng.roll_pct(fault.drop_pct) {
                                stats.fault_dropped.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                            if held_reorder.is_none() && prng.roll_pct(fault.reorder_pct) {
                                held_reorder = Some((matched_entry, pkt, src));
                                stats.fault_reordered.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                            process_input_packet(
                                matched_entry.slot_id,
                                matched_entry.epoch,
                                &pkt,
                                src,
                                &mut active_session_key,
                                &mut session,
                                &mut injector,
                                stats,
                                &mut session_active,
                                &mut last_input_at,
                                &debug_tx,
                            );
                            if prng.roll_pct(fault.dup_pct) {
                                stats.fault_duplicated.fetch_add(1, Ordering::Relaxed);
                                process_input_packet(
                                    matched_entry.slot_id,
                                    matched_entry.epoch,
                                    &pkt,
                                    src,
                                    &mut active_session_key,
                                    &mut session,
                                    &mut injector,
                                    stats,
                                    &mut session_active,
                                    &mut last_input_at,
                                    &debug_tx,
                                );
                            }
                            if let Some((old_entry, old_pkt, old_src)) = held_reorder.take() {
                                process_input_packet(
                                    old_entry.slot_id,
                                    old_entry.epoch,
                                    &old_pkt,
                                    old_src,
                                    &mut active_session_key,
                                    &mut session,
                                    &mut injector,
                                    stats,
                                    &mut session_active,
                                    &mut last_input_at,
                                    &debug_tx,
                                );
                            }
                            continue;
                        }

                        // Drain queued datagrams and act on the newest fresh input packet.
                        let matched_pair = (matched_entry.slot_id, matched_entry.epoch);
                        let is_fresh_first =
                            active_session_key != Some(matched_pair) || session.is_fresh(pkt.seq);
                        let mut newest_input: Option<(AuthorizedKeyEntry, Packet, SocketAddr)> =
                            if is_fresh_first {
                                Some((matched_entry, pkt, src))
                            } else {
                                stats.stale_packets.fetch_add(1, Ordering::Relaxed);
                                None
                            };
                        let mut queued_echoes: [(SessionKey, Packet, SocketAddr); 8] =
                            [(matched_entry.key, Packet::default(), src); 8];
                        let mut queued_echo_count = 0usize;

                        if socket.set_nonblocking(true).is_ok() {
                            let mut drained = 0u32;
                            while drained < 32 {
                                match socket.recv_from(&mut recv_buf) {
                                    Ok((dlen, dsrc)) => {
                                        drained += 1;
                                        match authenticate_packet(
                                            &recv_buf[..dlen],
                                            &local_keys[..local_count],
                                            &mut last_key_idx,
                                        ) {
                                            Some((dentry, dpkt)) => match dpkt.packet_type {
                                                PacketType::EchoRequest => {
                                                    if queued_echo_count < queued_echoes.len() {
                                                        queued_echoes[queued_echo_count] =
                                                            (dentry.key, dpkt, dsrc);
                                                        queued_echo_count += 1;
                                                    } else {
                                                        handle_echo_request(
                                                            &socket,
                                                            &dentry.key,
                                                            &dpkt,
                                                            dsrc,
                                                            &mut reply_buf,
                                                            stats,
                                                            #[cfg(debug_assertions)]
                                                            &debug_tx,
                                                        );
                                                    }
                                                }
                                                PacketType::Input => {
                                                    let dpair = (dentry.slot_id, dentry.epoch);
                                                    let fresh_vs_session =
                                                        active_session_key != Some(dpair)
                                                            || session.is_fresh(dpkt.seq);
                                                    if !fresh_vs_session {
                                                        stats
                                                            .stale_packets
                                                            .fetch_add(1, Ordering::Relaxed);
                                                    } else {
                                                        match newest_input {
                                                            Some((cur_entry, cur, _))
                                                                if cur_entry.slot_id
                                                                    == dentry.slot_id
                                                                    && cur_entry.epoch
                                                                        == dentry.epoch
                                                                    && !protocol::is_seq_fresh(
                                                                        dpkt.seq, cur.seq,
                                                                    ) =>
                                                            {
                                                                stats.stale_packets.fetch_add(
                                                                    1,
                                                                    Ordering::Relaxed,
                                                                );
                                                            }
                                                            _ => {
                                                                newest_input =
                                                                    Some((dentry, dpkt, dsrc));
                                                            }
                                                        }
                                                    }
                                                }
                                                PacketType::EchoReply => {}
                                            },
                                            None => {
                                                stats
                                                    .invalid_packets
                                                    .fetch_add(1, Ordering::Relaxed);
                                            }
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }
                            let _ = socket.set_nonblocking(false);
                        }

                        if let Some((final_entry, final_pkt, final_src)) = newest_input {
                            process_input_packet(
                                final_entry.slot_id,
                                final_entry.epoch,
                                &final_pkt,
                                final_src,
                                &mut active_session_key,
                                &mut session,
                                &mut injector,
                                stats,
                                &mut session_active,
                                &mut last_input_at,
                                #[cfg(debug_assertions)]
                                &debug_tx,
                            );
                        }

                        for &(ekey, epkt, esrc) in &queued_echoes[..queued_echo_count] {
                            handle_echo_request(
                                &socket,
                                &ekey,
                                &epkt,
                                esrc,
                                &mut reply_buf,
                                stats,
                                #[cfg(debug_assertions)]
                                &debug_tx,
                            );
                        }
                    }
                    PacketType::EchoReply => {}
                }
            }
            Err(err)
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.kind() == io::ErrorKind::TimedOut =>
            {
                refresh_local_keys(
                    &key_ring,
                    &mut local_keys,
                    &mut local_count,
                    &mut local_version,
                    &mut active_session_key,
                    &mut session,
                    &mut injector,
                    stats,
                    &mut session_active,
                );
                maybe_trigger_failsafe(
                    &mut session,
                    &mut injector,
                    stats,
                    &mut session_active,
                    last_input_at,
                );
            }
            Err(_) => {
                if stop.load(Ordering::Acquire) {
                    break;
                }
            }
        }
    }

    // Clean shutdown failsafe: never leave a key, mouse button, or gamepad stick/trigger stuck on exit.
    let held_on_exit = session.on_failsafe_timeout();
    let _ = injector.release_buttons(held_on_exit);
    stats.last_buttons.store(0, Ordering::Relaxed);
}

/// Install a Windows Ctrl+C console handler that sets `stop` to `true`.
#[cfg(windows)]
pub fn install_ctrl_c_handler(stop: Arc<AtomicBool>) -> bool {
    use std::sync::OnceLock;
    use windows::Win32::Foundation::BOOL;
    use windows::Win32::System::Console::SetConsoleCtrlHandler;

    static CTRL_STOP: OnceLock<Arc<AtomicBool>> = OnceLock::new();
    let _ = CTRL_STOP.set(stop);

    unsafe extern "system" fn handler(_ctrl_type: u32) -> BOOL {
        if let Some(flag) = CTRL_STOP.get() {
            flag.store(true, Ordering::Release);
            BOOL(1)
        } else {
            BOOL(0)
        }
    }

    unsafe { SetConsoleCtrlHandler(Some(handler), true).is_ok() }
}

#[cfg(not(windows))]
pub fn install_ctrl_c_handler(_stop: Arc<AtomicBool>) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol::{buttons, encode, InputDelta};
    use std::sync::atomic::AtomicI64;

    #[derive(Default)]
    struct MockInjectorState {
        held_buttons: AtomicU64,
        total_dx: AtomicI64,
        total_dy: AtomicI64,
        total_wheel: AtomicI64,
        inject_calls: AtomicU64,
        release_calls: AtomicU64,
        press_events: AtomicU64,
        release_events: AtomicU64,
    }

    struct MockInjector {
        state: Arc<MockInjectorState>,
    }

    impl InputInjector for MockInjector {
        fn inject_delta(&mut self, delta: &InputDelta) -> u32 {
            self.state.inject_calls.fetch_add(1, Ordering::Relaxed);
            self.state
                .total_dx
                .fetch_add(delta.mouse_dx as i64, Ordering::Relaxed);
            self.state
                .total_dy
                .fetch_add(delta.mouse_dy as i64, Ordering::Relaxed);
            self.state
                .total_wheel
                .fetch_add(delta.wheel_delta as i64, Ordering::Relaxed);

            let prev = self.state.held_buttons.load(Ordering::Relaxed);
            let next = (prev | delta.buttons_pressed) & !delta.buttons_released;
            self.state.held_buttons.store(next, Ordering::Relaxed);

            let pressed_n = delta.buttons_pressed.count_ones();
            let released_n = delta.buttons_released.count_ones();
            self.state
                .press_events
                .fetch_add(pressed_n as u64, Ordering::Relaxed);
            self.state
                .release_events
                .fetch_add(released_n as u64, Ordering::Relaxed);

            pressed_n
                + released_n
                + u32::from(delta.mouse_dx != 0 || delta.mouse_dy != 0)
                + u32::from(delta.wheel_delta != 0)
        }

        fn release_buttons(&mut self, held_buttons: u64) -> u32 {
            self.state.release_calls.fetch_add(1, Ordering::Relaxed);
            let prev = self.state.held_buttons.load(Ordering::Relaxed);
            self.state
                .held_buttons
                .store(prev & !held_buttons, Ordering::Relaxed);
            let released_n = held_buttons.count_ones();
            self.state
                .release_events
                .fetch_add(released_n as u64, Ordering::Relaxed);
            released_n
        }
    }

    fn sync_barrier(client: &UdpSocket, addr: SocketAddr, key: &SessionKey, seq: u16) {
        let barrier = Packet::echo_request(seq, 0xCAFE_0000 | (seq as u32));
        client.send_to(&encode(&barrier, key), addr).unwrap();
        let mut buf = [0u8; 64];
        loop {
            let (n, _) = client.recv_from(&mut buf).expect("barrier echo reply");
            let reply = parse(&buf[..n], key).expect("valid barrier reply");
            if reply.packet_type == PacketType::EchoReply && reply.seq == seq {
                return;
            }
        }
    }

    #[test]
    fn receiver_verifies_input_drops_bad_mac_and_replies_to_echo() {
        let key = SessionKey::m0_test_key();
        let mock_state = Arc::new(MockInjectorState::default());
        let cfg = ReceiverConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)), key);
        #[allow(unused_mut)]
        let mut rx = UdpReceiver::start_with_injector(
            cfg,
            MockInjector {
                state: Arc::clone(&mock_state),
            },
        )
        .expect("receiver binds localhost");
        let addr = rx.local_addr();

        let client = UdpSocket::bind("127.0.0.1:0").expect("client binds");
        client
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();

        let mut bad = encode(&Packet::echo_request(1, 1111), &key);
        bad[48] ^= 0xFF;
        client.send_to(&bad, addr).unwrap();

        let echo_req = Packet::echo_request(77, 0x1234_5678);
        client.send_to(&encode(&echo_req, &key), addr).unwrap();

        let mut reply_buf = [0u8; 64];
        let (n, _) = client.recv_from(&mut reply_buf).expect("echo reply");
        let reply = parse(&reply_buf[..n], &key).expect("echo reply MAC valid");
        assert_eq!(reply.packet_type, PacketType::EchoReply);
        assert_eq!(reply.seq, 77);
        assert_eq!(reply.ts_us, 0x1234_5678);

        let input_pkt = Packet {
            packet_type: PacketType::Input,
            seq: 10,
            ts_us: 5000,
            buttons: 1u64 << buttons::GAMEPAD_A,
            ..Packet::default()
        };
        let encoded_input = encode(&input_pkt, &key);
        client.send_to(&encoded_input, addr).unwrap();
        sync_barrier(&client, addr, &key, 78);
        client.send_to(&encoded_input, addr).unwrap();
        sync_barrier(&client, addr, &key, 79);

        let snap = rx.stats().snapshot();
        assert_eq!(snap.invalid_packets, 1);
        assert_eq!(snap.echo_replies, 3);
        assert_eq!(snap.input_packets, 1);
        assert_eq!(snap.stale_packets, 1);
        assert_eq!(snap.last_buttons, 1u64 << buttons::GAMEPAD_A);
        assert_eq!(snap.last_seq, 10);
        #[cfg(windows)]
        {
            assert!(snap.priority_elevated);
            assert!(snap.timer_period_set);
        }

        #[cfg(debug_assertions)]
        {
            let consumer = rx.take_debug_consumer().unwrap();
            let mut seen = Vec::new();
            while let Some(ev) = consumer.try_pop() {
                seen.push(ev.packet);
            }
            assert_eq!(seen.len(), 4);
            assert_eq!(seen[0].packet_type, PacketType::EchoRequest);
            assert_eq!(seen[1], input_pkt);
        }

        rx.stop_and_join();
        assert_eq!(mock_state.held_buttons.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn m1_thirty_percent_packet_drop_no_stuck_keys_no_lost_mouse_movement() {
        let key = SessionKey::m0_test_key();
        let mock_state = Arc::new(MockInjectorState::default());

        #[allow(unused_mut)]
        let mut cfg = ReceiverConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)), key);
        #[cfg(debug_assertions)]
        {
            cfg.fault = FaultInjectionConfig {
                drop_pct: 30,
                dup_pct: 10,
                reorder_pct: 10,
                seed: 0xDEAD_BEEF_1234_5678,
            };
        }

        let rx = UdpReceiver::start_with_injector(
            cfg,
            MockInjector {
                state: Arc::clone(&mock_state),
            },
        )
        .unwrap();
        let addr = rx.local_addr();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();

        let w_bit = 1u64 << buttons::name_to_bit("KeyW").unwrap();
        let space_bit = 1u64 << buttons::name_to_bit("Space").unwrap();
        let lmb_bit = 1u64 << buttons::MOUSE_LEFT;

        let mut seq: u16 = 0xFF90;
        let mut mx: i32 = i32::MAX - 250;
        let mut my: i32 = i32::MIN + 250;
        let mut wh: i16 = i16::MAX - 20;

        for _ in 0..10 {
            seq = seq.wrapping_add(1);
            let p = Packet {
                seq,
                mouse_x: mx,
                mouse_y: my,
                wheel: wh,
                ..Packet::default()
            };
            client.send_to(&encode(&p, &key), addr).unwrap();
        }
        sync_barrier(&client, addr, &key, 1);

        let mut expected_total_dx: i64 = 0;
        let mut expected_total_dy: i64 = 0;
        let mut expected_total_wh: i64 = 0;

        let mut drop_rng: u64 = 0x1234_5678_9ABC_DEF0;
        for step in 0..400u32 {
            seq = seq.wrapping_add(1);
            let dx = ((step % 7) as i32) - 2;
            let dy = 3 - ((step % 5) as i32);
            let dw: i16 = if step % 20 == 0 { 1 } else { 0 };

            mx = mx.wrapping_add(dx);
            my = my.wrapping_add(dy);
            wh = wh.wrapping_add(dw);
            expected_total_dx += dx as i64;
            expected_total_dy += dy as i64;
            expected_total_wh += dw as i64;

            let btns = match (step / 25) % 4 {
                0 => w_bit,
                1 => w_bit | lmb_bit,
                2 => space_bit,
                _ => 0,
            };

            drop_rng ^= drop_rng << 13;
            drop_rng ^= drop_rng >> 7;
            drop_rng ^= drop_rng << 17;
            #[cfg(not(debug_assertions))]
            if (drop_rng % 100) < 30 {
                continue;
            }

            let p = Packet {
                seq,
                buttons: btns,
                mouse_x: mx,
                mouse_y: my,
                wheel: wh,
                ..Packet::default()
            };
            client.send_to(&encode(&p, &key), addr).unwrap();
        }

        for _ in 0..15 {
            seq = seq.wrapping_add(1);
            let p = Packet {
                seq,
                buttons: 0,
                mouse_x: mx,
                mouse_y: my,
                wheel: wh,
                ..Packet::default()
            };
            client.send_to(&encode(&p, &key), addr).unwrap();
        }
        sync_barrier(&client, addr, &key, 2);

        let snap = rx.stats().snapshot();
        #[cfg(debug_assertions)]
        {
            assert!(snap.fault_dropped > 50);
            assert!(snap.fault_duplicated > 0);
            assert!(snap.fault_reordered > 0);
        }

        assert_eq!(mock_state.held_buttons.load(Ordering::Relaxed), 0);
        assert_eq!(snap.last_buttons, 0);
        assert_eq!(mock_state.total_dx.load(Ordering::Relaxed), expected_total_dx);
        assert_eq!(mock_state.total_dy.load(Ordering::Relaxed), expected_total_dy);
        assert_eq!(mock_state.total_wheel.load(Ordering::Relaxed), expected_total_wh);

        rx.stop_and_join();
    }

    #[test]
    fn m1_replaying_captured_packets_is_rejected() {
        let key = SessionKey::m0_test_key();
        let mock_state = Arc::new(MockInjectorState::default());

        let rx = UdpReceiver::start_with_injector(
            ReceiverConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)), key),
            MockInjector {
                state: Arc::clone(&mock_state),
            },
        )
        .unwrap();
        let addr = rx.local_addr();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();

        let w_bit = 1u64 << buttons::name_to_bit("KeyW").unwrap();

        let captured_1 = encode(
            &Packet {
                seq: 100,
                buttons: w_bit,
                mouse_x: 10,
                ..Packet::default()
            },
            &key,
        );
        let captured_2 = encode(
            &Packet {
                seq: 101,
                buttons: 0,
                mouse_x: 35,
                ..Packet::default()
            },
            &key,
        );

        client.send_to(&captured_1, addr).unwrap();
        sync_barrier(&client, addr, &key, 1);
        client.send_to(&captured_2, addr).unwrap();
        sync_barrier(&client, addr, &key, 2);

        let calls_before_replay = mock_state.inject_calls.load(Ordering::Relaxed);
        assert_eq!(mock_state.total_dx.load(Ordering::Relaxed), 25);

        client.send_to(&captured_1, addr).unwrap();
        client.send_to(&captured_2, addr).unwrap();
        sync_barrier(&client, addr, &key, 3);

        assert_eq!(mock_state.inject_calls.load(Ordering::Relaxed), calls_before_replay);
        assert_eq!(mock_state.held_buttons.load(Ordering::Relaxed), 0);
        assert_eq!(rx.stats().snapshot().stale_packets, 2);

        thread::sleep(Duration::from_millis(600));
        client.send_to(&captured_1, addr).unwrap();
        sync_barrier(&client, addr, &key, 4);

        assert_eq!(mock_state.inject_calls.load(Ordering::Relaxed), calls_before_replay);
        assert_eq!(mock_state.held_buttons.load(Ordering::Relaxed), 0);
        assert_eq!(rx.stats().snapshot().stale_packets, 3);

        rx.stop_and_join();
    }

    #[test]
    fn m1_failsafe_releases_held_keys_and_mouse_buttons_after_500ms() {
        let key = SessionKey::m0_test_key();
        let mock_state = Arc::new(MockInjectorState::default());

        let rx = UdpReceiver::start_with_injector(
            ReceiverConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)), key),
            MockInjector {
                state: Arc::clone(&mock_state),
            },
        )
        .unwrap();
        let addr = rx.local_addr();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();

        let held_mask = (1u64 << buttons::name_to_bit("KeyW").unwrap())
            | (1u64 << buttons::name_to_bit("Space").unwrap())
            | (1u64 << buttons::MOUSE_LEFT)
            | (1u64 << buttons::MOUSE_RIGHT);

        let pkt = encode(
            &Packet {
                seq: 1,
                buttons: held_mask,
                ..Packet::default()
            },
            &key,
        );
        client.send_to(&pkt, addr).unwrap();
        sync_barrier(&client, addr, &key, 1);

        assert_eq!(mock_state.held_buttons.load(Ordering::Relaxed), held_mask);

        thread::sleep(Duration::from_millis(700));
        sync_barrier(&client, addr, &key, 2);

        assert_eq!(mock_state.held_buttons.load(Ordering::Relaxed), 0);
        assert!(mock_state.release_calls.load(Ordering::Relaxed) >= 1);
        assert!(rx.stats().snapshot().failsafe_resets >= 1);

        rx.stop_and_join();
    }

    /// M3 Acceptance Test: Revoked device releases held keys immediately and can no longer move mouse;
    /// wrong-key packets are dropped silently.
    #[test]
    fn m3_revoked_device_cannot_move_mouse_and_wrong_key_is_dropped() {
        let key_ring = Arc::new(KeyRing::new());
        let good_key = protocol::kdf::derive_session_key(&[0x11; 16]);
        let wrong_key = protocol::kdf::derive_session_key(&[0x22; 16]);
        let device_slot = key_ring.add_key(good_key).expect("add paired key");

        let mock_state = Arc::new(MockInjectorState::default());
        let rx = UdpReceiver::start_with_injector(
            ReceiverConfig::with_key_ring(
                SocketAddr::from(([127, 0, 0, 1], 0)),
                Arc::clone(&key_ring),
            ),
            MockInjector {
                state: Arc::clone(&mock_state),
            },
        )
        .unwrap();
        let addr = rx.local_addr();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();

        let w_bit = 1u64 << buttons::name_to_bit("KeyW").unwrap();

        // 1. Wrong-key packet is dropped silently (zero mouse movement, zero buttons)
        let wrong_pkt = encode(
            &Packet {
                seq: 1,
                buttons: w_bit,
                mouse_x: 500,
                ..Packet::default()
            },
            &wrong_key,
        );
        client.send_to(&wrong_pkt, addr).unwrap();
        sync_barrier(&client, addr, &good_key, 1);
        assert_eq!(mock_state.inject_calls.load(Ordering::Relaxed), 0);
        assert_eq!(rx.stats().snapshot().invalid_packets, 1);

        // 2. Paired device establishes baseline + moves mouse & holds KeyW
        client
            .send_to(
                &encode(
                    &Packet {
                        seq: 1,
                        buttons: w_bit,
                        mouse_x: 100,
                        ..Packet::default()
                    },
                    &good_key,
                ),
                addr,
            )
            .unwrap();
        sync_barrier(&client, addr, &good_key, 2);
        client
            .send_to(
                &encode(
                    &Packet {
                        seq: 2,
                        buttons: w_bit,
                        mouse_x: 140,
                        ..Packet::default()
                    },
                    &good_key,
                ),
                addr,
            )
            .unwrap();
        sync_barrier(&client, addr, &good_key, 3);
        assert_eq!(mock_state.total_dx.load(Ordering::Relaxed), 40);
        assert_eq!(mock_state.held_buttons.load(Ordering::Relaxed), w_bit);

        // 3. Revoke device immediately via KeyRing
        assert!(key_ring.remove_key(device_slot));

        // Send another mouse move from the revoked device -> triggers key refresh, releases KeyW, and drops packet!
        client
            .send_to(
                &encode(
                    &Packet {
                        seq: 3,
                        buttons: w_bit,
                        mouse_x: 500,
                        ..Packet::default()
                    },
                    &good_key,
                ),
                addr,
            )
            .unwrap();

        // Add a second authorized device solely as a sync barrier to ensure packet 3 was processed
        let admin_key = protocol::kdf::derive_session_key(&[0x33; 16]);
        let _admin_slot = key_ring.add_key(admin_key).unwrap();
        sync_barrier(&client, addr, &admin_key, 4);

        // Revoked device MUST have had held KeyW released AND moved mouse by ZERO extra pixels!
        assert_eq!(mock_state.held_buttons.load(Ordering::Relaxed), 0);
        assert_eq!(mock_state.total_dx.load(Ordering::Relaxed), 40);
        assert!(rx.stats().snapshot().invalid_packets >= 2);

        rx.stop_and_join();
    }

    /// M5 Acceptance Test: Gamepad mode maps analog sticks, triggers, D-Pad, and buttons over UDP,
    /// and 500 ms failsafe zeros deflected analog sticks even when no buttons are held.
    #[test]
    fn m5_gamepad_packet_injection_and_stick_only_failsafe_neutral_reset() {
        use std::sync::atomic::AtomicU8;
        use std::sync::Mutex;

        #[derive(Default)]
        struct PadRecorder {
            last_report: GamepadReport,
            updates: u32,
            resets: u32,
        }
        struct RecordingPad(Arc<Mutex<PadRecorder>>);
        impl GamepadSink for RecordingPad {
            fn update_from_delta(&mut self, delta: &InputDelta) -> u32 {
                let mut g = self.0.lock().unwrap();
                g.last_report = delta_to_gamepad_report(delta, 0.0);
                g.updates += 1;
                1
            }
            fn reset_neutral(&mut self) -> u32 {
                let mut g = self.0.lock().unwrap();
                g.last_report = GamepadReport::default();
                g.resets += 1;
                1
            }
        }

        let key = SessionKey::m0_test_key();
        let pad_rec = Arc::new(Mutex::new(PadRecorder::default()));
        let mode = Arc::new(AtomicU8::new(InjectionMode::Gamepad as u8));
        let handoff = Arc::new(GamepadHandoff::<RecordingPad>::new());

        let injector = ModeSwitchingInjector::new(
            NoopInjector,
            Arc::clone(&mode),
            Arc::clone(&handoff),
            Some(RecordingPad(Arc::clone(&pad_rec))),
        );

        let rx = UdpReceiver::start_with_injector(
            ReceiverConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)), key),
            injector,
        )
        .unwrap();
        let addr = rx.local_addr();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();

        // 1. Send full gamepad state: A + DPadUp + sticks + triggers
        let pkt1 = Packet {
            seq: 1,
            buttons: (1u64 << buttons::GAMEPAD_A) | (1u64 << buttons::GAMEPAD_DPAD_UP),
            lx: -20000,
            ly: 32767,
            rx: 15000,
            ry: -32768,
            lt: 128,
            rt: 255,
            ..Packet::default()
        };
        client.send_to(&encode(&pkt1, &key), addr).unwrap();
        sync_barrier(&client, addr, &key, 1);

        {
            let g = pad_rec.lock().unwrap();
            assert_eq!(g.updates, 1);
            assert_eq!(
                g.last_report.buttons,
                gamepad::XBOX_A | gamepad::XBOX_DPAD_UP
            );
            assert_eq!(g.last_report.thumb_lx, -20000);
            assert_eq!(g.last_report.thumb_ly, 32767);
            assert_eq!(g.last_report.thumb_rx, 15000);
            assert_eq!(g.last_report.thumb_ry, -32768);
            assert_eq!(g.last_report.left_trigger, 128);
            assert_eq!(g.last_report.right_trigger, 255);
        }

        // 2. Deflect left stick ONLY (buttons == 0), then let 500 ms failsafe fire
        let pkt2 = Packet {
            seq: 2,
            buttons: 0,
            lx: 32767,
            ly: 0,
            ..Packet::default()
        };
        client.send_to(&encode(&pkt2, &key), addr).unwrap();
        sync_barrier(&client, addr, &key, 2);
        assert_eq!(pad_rec.lock().unwrap().last_report.thumb_lx, 32767);

        thread::sleep(Duration::from_millis(650));
        sync_barrier(&client, addr, &key, 3);

        {
            let g = pad_rec.lock().unwrap();
            assert!(g.resets >= 1, "expected stick-only failsafe neutral reset");
            assert_eq!(g.last_report, GamepadReport::default());
        }

        rx.stop_and_join();
    }

    /// M7 Acceptance Test: Receiver thread priority, optional core affinity, and small UDP SO_RCVBUF.
    #[test]
    fn m7_receiver_thread_priority_affinity_and_socket_tuning() {
        let key = SessionKey::m0_test_key();
        let mut cfg = ReceiverConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)), key);
        cfg.pin_core = Some(0);

        let rx = UdpReceiver::start_with_injector(cfg, NoopInjector).unwrap();
        let addr = rx.local_addr();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        sync_barrier(&client, addr, &key, 1);

        let snap = rx.stats().snapshot();
        #[cfg(windows)]
        {
            assert!(snap.priority_elevated, "TIME_CRITICAL priority must be active");
            assert!(snap.timer_period_set, "1 ms timer period must be active");
            assert_eq!(snap.pinned_core, 0, "receiver thread should pin to core 0");
            assert!(
                snap.rcvbuf_bytes >= UDP_RECV_BUFFER_BYTES,
                "unexpected SO_RCVBUF: {}",
                snap.rcvbuf_bytes
            );
        }

        rx.stop_and_join();
    }
}

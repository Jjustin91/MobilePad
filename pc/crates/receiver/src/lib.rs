//! Low-latency UDP receiver hot path for MobilePad PC companion.
//!
//! Hard rules enforced in `receiver_loop`:
//! - No logging or string formatting.
//! - No heap allocations.
//! - No locks or blocking synchronization.
//! - Echo replies (`0x2` -> `0x3`) are sent immediately on the receiver thread.
//! - Dedicated OS thread raised to `THREAD_PRIORITY_TIME_CRITICAL` with `timeBeginPeriod(1)`.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use protocol::{
    encode_into, parse, Packet, PacketType, SessionKey, SessionState, PACKET_SIZE,
};

#[cfg(debug_assertions)]
use std::cell::UnsafeCell;
#[cfg(debug_assertions)]
use std::sync::atomic::AtomicUsize;

/// Failsafe idle timeout from SPEC section 5/9.
pub const FAILSAFE_TIMEOUT: Duration = Duration::from_millis(500);

/// Lock-free atomic statistics updated by the receiver hot path and read off-thread.
#[derive(Default)]
pub struct ReceiverStats {
    pub input_packets: AtomicU64,
    pub echo_replies: AtomicU64,
    pub invalid_packets: AtomicU64,
    pub stale_packets: AtomicU64,
    pub failsafe_resets: AtomicU64,
    pub last_buttons: AtomicU64,
    pub last_seq: AtomicU16,
    pub priority_elevated: AtomicBool,
    pub timer_period_set: AtomicBool,
    #[cfg(debug_assertions)]
    pub debug_ring_dropped: AtomicU64,
}

/// Snapshot of receiver statistics for display off the hot path.
#[derive(Debug, Clone, Copy, Default)]
pub struct ReceiverStatsSnapshot {
    pub input_packets: u64,
    pub echo_replies: u64,
    pub invalid_packets: u64,
    pub stale_packets: u64,
    pub failsafe_resets: u64,
    pub last_buttons: u64,
    pub last_seq: u16,
    pub priority_elevated: bool,
    pub timer_period_set: bool,
}

impl ReceiverStats {
    pub fn snapshot(&self) -> ReceiverStatsSnapshot {
        ReceiverStatsSnapshot {
            input_packets: self.input_packets.load(Ordering::Relaxed),
            echo_replies: self.echo_replies.load(Ordering::Relaxed),
            invalid_packets: self.invalid_packets.load(Ordering::Relaxed),
            stale_packets: self.stale_packets.load(Ordering::Relaxed),
            failsafe_resets: self.failsafe_resets.load(Ordering::Relaxed),
            last_buttons: self.last_buttons.load(Ordering::Relaxed),
            last_seq: self.last_seq.load(Ordering::Relaxed),
            priority_elevated: self.priority_elevated.load(Ordering::Relaxed),
            timer_period_set: self.timer_period_set.load(Ordering::Relaxed),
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

    // Safety: RingInner is only ever accessed through a single DebugRingProducer
    // (writing at `tail`) and a single DebugRingConsumer (reading at `head`),
    // synchronized with Acquire/Release atomics.
    unsafe impl Sync for RingInner {}

    pub struct DebugRingProducer {
        inner: Arc<RingInner>,
    }

    pub struct DebugRingConsumer {
        inner: Arc<RingInner>,
    }

    // Safety: Single-producer / single-consumer split guarantees unique ownership of each end.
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
        /// Lock-free, allocation-free push. Returns `false` if full (drops newest).
        #[inline]
        pub fn try_push(&self, ev: DebugPacketEvent) -> bool {
            let tail = self.inner.tail.load(Ordering::Relaxed);
            let head = self.inner.head.load(Ordering::Acquire);
            if tail.wrapping_sub(head) >= RING_CAP {
                return false;
            }
            // Safety: `tail & RING_MASK` is strictly owned by the producer until `tail` advances.
            unsafe {
                *self.inner.slots[tail & RING_MASK].get() = ev;
            }
            self.inner.tail.store(tail.wrapping_add(1), Ordering::Release);
            true
        }
    }

    impl DebugRingConsumer {
        /// Lock-free pop called off the hot path by the debug printer thread.
        #[inline]
        pub fn try_pop(&self) -> Option<DebugPacketEvent> {
            let head = self.inner.head.load(Ordering::Relaxed);
            let tail = self.inner.tail.load(Ordering::Acquire);
            if head == tail {
                return None;
            }
            // Safety: `head & RING_MASK` is immutable for the producer until `head` advances.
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

/// Configuration for [`UdpReceiver`].
#[derive(Debug, Clone, Copy)]
pub struct ReceiverConfig {
    pub bind_addr: SocketAddr,
    pub key: SessionKey,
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
    /// Bind the UDP socket and spawn the dedicated `TIME_CRITICAL` receiver thread.
    pub fn start(config: ReceiverConfig) -> io::Result<Self> {
        let socket = UdpSocket::bind(config.bind_addr)?;
        socket.set_read_timeout(Some(FAILSAFE_TIMEOUT))?;
        let local_addr = socket.local_addr()?;

        let stop = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(ReceiverStats::default());

        #[cfg(debug_assertions)]
        let (debug_tx, debug_rx) = debug_ring::channel();

        let thread_stop = Arc::clone(&stop);
        let thread_stats = Arc::clone(&stats);
        let key = config.key;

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

                receiver_loop(
                    socket,
                    key,
                    &thread_stop,
                    &thread_stats,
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

    /// Take the debug packet consumer (debug builds only).
    #[cfg(debug_assertions)]
    pub fn take_debug_consumer(&mut self) -> Option<debug_ring::DebugRingConsumer> {
        self.debug_rx.take()
    }

    /// Signal the receiver thread to stop and wait for it to finish.
    pub fn stop_and_join(mut self) {
        self.stop.store(true, Ordering::Release);
        // Send a tiny wake datagram to localhost if bound to a reachable address so recv_from unblocks promptly.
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

/// Hot-path UDP receive loop.
///
/// Enforced invariants:
/// - ZERO heap allocations
/// - ZERO locks
/// - ZERO logging or string formatting
fn receiver_loop(
    socket: UdpSocket,
    key: SessionKey,
    stop: &AtomicBool,
    stats: &ReceiverStats,
    #[cfg(debug_assertions)] debug_tx: debug_ring::DebugRingProducer,
) {
    let mut recv_buf = [0u8; 64];
    let mut reply_buf = [0u8; PACKET_SIZE];
    let mut session = SessionState::new();
    let mut session_active = false;
    let mut last_input_at = Instant::now();

    while !stop.load(Ordering::Acquire) {
        match socket.recv_from(&mut recv_buf) {
            Ok((len, src)) => {
                if stop.load(Ordering::Acquire) {
                    break;
                }

                let pkt = match parse(&recv_buf[..len], &key) {
                    Ok(p) => p,
                    Err(_) => {
                        // Silently drop invalid/unauthenticated datagrams (no response, no logging).
                        stats.invalid_packets.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                };

                match pkt.packet_type {
                    PacketType::Input => {
                        if session.apply_input(&pkt).is_none() {
                            stats.stale_packets.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        session_active = true;
                        last_input_at = Instant::now();
                        stats.input_packets.fetch_add(1, Ordering::Relaxed);
                        stats.last_buttons.store(pkt.buttons, Ordering::Relaxed);
                        stats.last_seq.store(pkt.seq, Ordering::Relaxed);

                        #[cfg(debug_assertions)]
                        {
                            if !debug_tx.try_push(debug_ring::DebugPacketEvent {
                                packet: pkt,
                                src,
                            }) {
                                stats.debug_ring_dropped.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                    PacketType::EchoRequest => {
                        // Reply immediately on the receiver thread with ts_us and seq unchanged.
                        let reply = Packet::echo_reply(pkt.seq, pkt.ts_us);
                        encode_into(&reply, &key, &mut reply_buf);
                        let _ = socket.send_to(&reply_buf, src);
                        stats.echo_replies.fetch_add(1, Ordering::Relaxed);

                        #[cfg(debug_assertions)]
                        {
                            if !debug_tx.try_push(debug_ring::DebugPacketEvent {
                                packet: pkt,
                                src,
                            }) {
                                stats.debug_ring_dropped.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                    PacketType::EchoReply => {
                        // PC companion does not expect echo replies; ignore silently.
                    }
                }
            }
            Err(err)
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.kind() == io::ErrorKind::TimedOut =>
            {
                if session_active && last_input_at.elapsed() >= FAILSAFE_TIMEOUT {
                    session.reset();
                    session_active = false;
                    stats.last_buttons.store(0, Ordering::Relaxed);
                    stats.failsafe_resets.fetch_add(1, Ordering::Relaxed);
                }
            }
            Err(_) => {
                // On Windows, ICMP port-unreachable can produce WSAECONNRESET (10054) on UDP sockets.
                // Never exit the receiver loop on transient socket errors.
                if stop.load(Ordering::Acquire) {
                    break;
                }
            }
        }
    }
}

/// Install a Windows Ctrl+C console handler that sets `stop` to `true`.
/// Uses only the `windows` crate (no extra dependencies).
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
    use protocol::{buttons, encode};

    #[test]
    fn receiver_verifies_input_drops_bad_mac_and_replies_to_echo() {
        let key = SessionKey::m0_test_key();
        let mut rx = UdpReceiver::start(ReceiverConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            key,
        })
        .expect("receiver binds localhost");
        let addr = rx.local_addr();

        let client = UdpSocket::bind("127.0.0.1:0").expect("client binds");
        client
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();

        // 1. Send bad-MAC packet: should be silently dropped (no echo reply)
        let mut bad = encode(&Packet::echo_request(1, 1111), &key);
        bad[48] ^= 0xFF;
        client.send_to(&bad, addr).unwrap();

        // 2. Send valid EchoRequest: should receive EchoReply with exact ts_us & seq
        let echo_req = Packet::echo_request(77, 0x1234_5678);
        client.send_to(&encode(&echo_req, &key), addr).unwrap();

        let mut reply_buf = [0u8; 64];
        let (n, _) = client
            .recv_from(&mut reply_buf)
            .expect("echo reply should arrive");
        let reply = parse(&reply_buf[..n], &key).expect("echo reply MAC valid");
        assert_eq!(reply.packet_type, PacketType::EchoReply);
        assert_eq!(reply.seq, 77);
        assert_eq!(reply.ts_us, 0x1234_5678);

        // 3. Send valid Input packet and a stale duplicate
        let input_pkt = Packet {
            packet_type: PacketType::Input,
            seq: 10,
            ts_us: 5000,
            buttons: 1u64 << buttons::GAMEPAD_A,
            ..Packet::default()
        };
        let encoded_input = encode(&input_pkt, &key);
        client.send_to(&encoded_input, addr).unwrap();
        client.send_to(&encoded_input, addr).unwrap(); // stale duplicate

        // Send a second echo as a synchronization barrier so we know the receiver processed prior packets
        let barrier = Packet::echo_request(78, 9999);
        client.send_to(&encode(&barrier, &key), addr).unwrap();
        let (n2, _) = client.recv_from(&mut reply_buf).unwrap();
        let reply2 = parse(&reply_buf[..n2], &key).unwrap();
        assert_eq!(reply2.ts_us, 9999);

        let snap = rx.stats().snapshot();
        assert_eq!(snap.invalid_packets, 1);
        assert_eq!(snap.echo_replies, 2);
        assert_eq!(snap.input_packets, 1);
        assert_eq!(snap.stale_packets, 1);
        assert_eq!(snap.last_buttons, 1u64 << buttons::GAMEPAD_A);
        assert_eq!(snap.last_seq, 10);
        #[cfg(windows)]
        {
            assert!(snap.priority_elevated);
            assert!(snap.timer_period_set);
        }

        // In debug builds, verify decoded packets arrived via the lock-free debug ring
        #[cfg(debug_assertions)]
        {
            let consumer = rx.take_debug_consumer().unwrap();
            let mut seen = Vec::new();
            while let Some(ev) = consumer.try_pop() {
                seen.push(ev.packet);
            }
            assert_eq!(seen.len(), 3); // echo 77, input 10, echo 78
            assert_eq!(seen[0].packet_type, PacketType::EchoRequest);
            assert_eq!(seen[1], input_pkt);
            assert_eq!(seen[2].seq, 78);
        }

        rx.stop_and_join();
    }
}

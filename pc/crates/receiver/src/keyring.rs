//! Lock-free authorized session key table shared between the async control thread
//! (`pc/crates/control`) and the `TIME_CRITICAL` UDP receiver hot path (`pc/crates/receiver`).
//!
//! Hot-path invariants:
//! - Receiver thread NEVER locks a mutex and NEVER allocates.
//! - Control thread mutations (pair / revoke) bump `version` with Release ordering so
//!   the receiver refreshes its stack-local key cache on the very next packet or timeout.

use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::Mutex;

use protocol::SessionKey;

/// Maximum simultaneously authorized paired devices active in the UDP receiver.
pub const MAX_AUTHORIZED_KEYS: usize = 16;

const SLOT_EMPTY: u8 = 0;
const SLOT_ACTIVE: u8 = 1;
const SLOT_UPDATING: u8 = 2;

struct KeySlot {
    state: AtomicU8,
    slot_id: AtomicU64,
    epoch: AtomicU64,
    k0: AtomicU64,
    k1: AtomicU64,
}

impl KeySlot {
    fn new() -> Self {
        Self {
            state: AtomicU8::new(SLOT_EMPTY),
            slot_id: AtomicU64::new(0),
            epoch: AtomicU64::new(0),
            k0: AtomicU64::new(0),
            k1: AtomicU64::new(0),
        }
    }
}

/// Stack-copied entry used by the receiver hot path.
#[derive(Debug, Clone, Copy, Default)]
pub struct AuthorizedKeyEntry {
    pub slot_id: u64,
    pub epoch: u64,
    pub key: SessionKey,
}

/// Lock-free (reader side) multi-device key table with instant revocation.
pub struct KeyRing {
    version: AtomicU64,
    next_id: AtomicU64,
    slots: [KeySlot; MAX_AUTHORIZED_KEYS],
    /// Serializes control-thread writes ONLY. Never acquired by the receiver hot path.
    write_guard: Mutex<()>,
}

impl Default for KeyRing {
    fn default() -> Self {
        Self::new()
    }
}

impl KeyRing {
    pub fn new() -> Self {
        Self {
            version: AtomicU64::new(1),
            next_id: AtomicU64::new(1),
            slots: std::array::from_fn(|_| KeySlot::new()),
            write_guard: Mutex::new(()),
        }
    }

    /// Create a `KeyRing` pre-populated with a single key (used by tests and `--dev-test-key`).
    pub fn with_single_key(key: SessionKey) -> Self {
        let ring = Self::new();
        ring.add_key(key);
        ring
    }

    /// Monotonic version checked by the receiver hot path via a single atomic load.
    #[inline]
    pub fn version(&self) -> u64 {
        self.version.load(Ordering::Acquire)
    }

    /// Authorize a new session key (called off hot path by control thread).
    /// Returns a unique `slot_id` handle for later instant revocation, or `None` if full.
    pub fn add_key(&self, key: SessionKey) -> Option<u64> {
        let _guard = self.write_guard.lock().unwrap_or_else(|e| e.into_inner());
        for slot in &self.slots {
            if slot.state.load(Ordering::Relaxed) == SLOT_EMPTY {
                let id = self.next_id.fetch_add(1, Ordering::Relaxed);
                slot.state.store(SLOT_UPDATING, Ordering::Release);
                slot.slot_id.store(id, Ordering::Relaxed);
                slot.epoch.store(1, Ordering::Relaxed);
                slot.k0.store(key.k0, Ordering::Relaxed);
                slot.k1.store(key.k1, Ordering::Relaxed);
                slot.state.store(SLOT_ACTIVE, Ordering::Release);
                self.version.fetch_add(1, Ordering::Release);
                return Some(id);
            }
        }
        None
    }

    /// Bump a paired device's `session_epoch` after a verified TCP `HELLO` reconnect
    /// so the UDP receiver resets `SessionState` cleanly (e.g. if the phone app restarted
    /// and reset its `seq` counter to 1). Still preserves strict replay rejection on UDP.
    pub fn bump_session_epoch(&self, slot_id: u64) -> bool {
        let _guard = self.write_guard.lock().unwrap_or_else(|e| e.into_inner());
        for slot in &self.slots {
            if slot.state.load(Ordering::Relaxed) == SLOT_ACTIVE
                && slot.slot_id.load(Ordering::Relaxed) == slot_id
            {
                slot.epoch.fetch_add(1, Ordering::Release);
                self.version.fetch_add(1, Ordering::Release);
                return true;
            }
        }
        false
    }

    /// Instantly revoke the key identified by `slot_id` (called off hot path by control thread).
    /// Zeroes key material and bumps `version` so the receiver drops packets immediately.
    pub fn remove_key(&self, slot_id: u64) -> bool {
        let _guard = self.write_guard.lock().unwrap_or_else(|e| e.into_inner());
        for slot in &self.slots {
            if slot.state.load(Ordering::Relaxed) == SLOT_ACTIVE
                && slot.slot_id.load(Ordering::Relaxed) == slot_id
            {
                slot.state.store(SLOT_EMPTY, Ordering::Release);
                slot.slot_id.store(0, Ordering::Relaxed);
                slot.epoch.store(0, Ordering::Relaxed);
                slot.k0.store(0, Ordering::Relaxed);
                slot.k1.store(0, Ordering::Relaxed);
                self.version.fetch_add(1, Ordering::Release);
                return true;
            }
        }
        false
    }

    /// Remove all authorized keys immediately.
    pub fn clear(&self) {
        let _guard = self.write_guard.lock().unwrap_or_else(|e| e.into_inner());
        for slot in &self.slots {
            slot.state.store(SLOT_EMPTY, Ordering::Release);
            slot.slot_id.store(0, Ordering::Relaxed);
            slot.epoch.store(0, Ordering::Relaxed);
            slot.k0.store(0, Ordering::Relaxed);
            slot.k1.store(0, Ordering::Relaxed);
        }
        self.version.fetch_add(1, Ordering::Release);
    }

    /// Lock-free, zero-allocation snapshot into a stack-allocated receiver cache.
    #[inline]
    pub fn snapshot_into(&self, out: &mut [AuthorizedKeyEntry; MAX_AUTHORIZED_KEYS]) -> usize {
        let mut count = 0usize;
        for slot in &self.slots {
            if slot.state.load(Ordering::Acquire) != SLOT_ACTIVE {
                continue;
            }
            let id = slot.slot_id.load(Ordering::Acquire);
            let epoch = slot.epoch.load(Ordering::Acquire);
            let k0 = slot.k0.load(Ordering::Relaxed);
            let k1 = slot.k1.load(Ordering::Relaxed);
            // Re-verify slot stayed active and unchanged during our lock-free read
            if slot.state.load(Ordering::Acquire) == SLOT_ACTIVE
                && slot.slot_id.load(Ordering::Acquire) == id
                && id != 0
            {
                out[count] = AuthorizedKeyEntry {
                    slot_id: id,
                    epoch,
                    key: SessionKey { k0, k1 },
                };
                count += 1;
            }
        }
        count
    }
}

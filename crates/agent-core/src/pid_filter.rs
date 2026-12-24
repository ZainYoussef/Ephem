use arc_swap::ArcSwap;
use parking_lot::Mutex;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

/// Number of `AtomicU64` words in the primary bitset (1024 * 64 = 65,536 bits = 8 KB).
/// Covers Windows PIDs aligned to multiples of 4 in `0..262_144`.
const BITSET_WORDS: usize = 1024;
const BITSET_MAX_PID: u32 = (BITSET_WORDS as u32) * 64 * 4;

/// Lock-free O(1) hot-path PID filter covering arbitrary 32-bit Windows PIDs.
///
/// - Multiple-of-4 PIDs `< 262_144` use a single `Ordering::Relaxed` bit load on an 8 KB bitset.
/// - Non-multiples-of-4 or PIDs `>= 262_144` live in an `ArcSwap<HashSet<u32>>` guarded by an
///   `overflow_non_empty: AtomicBool` fast flag so empty overflow checks avoid `ArcSwap::load`.
/// - Mutation methods maintain reference counts per PID so brief PID-reuse overlap never clears
///   a newly started tracked process's bit.
pub struct PidFilter {
    bitset: Box<[AtomicU64; BITSET_WORDS]>,
    overflow_non_empty: AtomicBool,
    overflow: ArcSwap<HashSet<u32>>,
    refcounts: Mutex<HashMap<u32, u32>>,
}

impl Default for PidFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl PidFilter {
    pub fn new() -> Self {
        let mut words = Vec::with_capacity(BITSET_WORDS);
        for _ in 0..BITSET_WORDS {
            words.push(AtomicU64::new(0));
        }
        let boxed_slice: Box<[AtomicU64]> = words.into_boxed_slice();
        let bitset: Box<[AtomicU64; BITSET_WORDS]> = boxed_slice
            .try_into()
            .unwrap_or_else(|_| unreachable!("BITSET_WORDS length guaranteed"));
        Self {
            bitset,
            overflow_non_empty: AtomicBool::new(false),
            overflow: ArcSwap::from_pointee(HashSet::new()),
            refcounts: Mutex::new(HashMap::new()),
        }
    }

    #[inline]
    pub fn is_tracked_hot(&self, pid: u32) -> bool {
        if (pid & 3) == 0 && pid < BITSET_MAX_PID {
            let idx = (pid >> 2) as usize;
            let word = idx >> 6;
            let bit = idx & 63;
            return (self.bitset[word].load(Ordering::Relaxed) & (1u64 << bit)) != 0;
        }
        if !self.overflow_non_empty.load(Ordering::Relaxed) {
            return false;
        }
        let guard = self.overflow.load();
        guard.contains(&pid)
    }

    /// Increment refcount for `pid` and publish it as tracked.
    pub fn insert(&self, pid: u32) {
        let mut counts = self.refcounts.lock();
        let count = counts.entry(pid).or_insert(0);
        *count = count.saturating_add(1);
        if *count > 1 {
            return;
        }

        if (pid & 3) == 0 && pid < BITSET_MAX_PID {
            let idx = (pid >> 2) as usize;
            let word = idx >> 6;
            let bit = idx & 63;
            self.bitset[word].fetch_or(1u64 << bit, Ordering::Release);
        } else {
            let mut next = (**self.overflow.load()).clone();
            next.insert(pid);
            self.overflow.store(Arc::new(next));
            self.overflow_non_empty.store(true, Ordering::Release);
        }
    }

    /// Decrement refcount for `pid`; clears the bit/overflow entry only when refcount reaches 0.
    pub fn remove(&self, pid: u32) {
        let mut counts = self.refcounts.lock();
        let Some(count) = counts.get_mut(&pid) else {
            return;
        };
        if *count > 1 {
            *count -= 1;
            return;
        }
        counts.remove(&pid);

        if (pid & 3) == 0 && pid < BITSET_MAX_PID {
            let idx = (pid >> 2) as usize;
            let word = idx >> 6;
            let bit = idx & 63;
            self.bitset[word].fetch_and(!(1u64 << bit), Ordering::Release);
        } else {
            let mut next = (**self.overflow.load()).clone();
            next.remove(&pid);
            let is_non_empty = !next.is_empty();
            self.overflow.store(Arc::new(next));
            self.overflow_non_empty
                .store(is_non_empty, Ordering::Release);
        }
    }

    pub fn tracked_pid_count(&self) -> usize {
        self.refcounts.lock().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bitset_aligned_pids() {
        let f = PidFilter::new();
        assert!(!f.is_tracked_hot(4));
        assert!(!f.is_tracked_hot(12340));
        f.insert(4);
        f.insert(12340);
        assert!(f.is_tracked_hot(4));
        assert!(f.is_tracked_hot(12340));
        assert!(!f.is_tracked_hot(8));
        f.remove(4);
        assert!(!f.is_tracked_hot(4));
        assert!(f.is_tracked_hot(12340));
    }

    #[test]
    fn overflow_unaligned_and_large_pids() {
        let f = PidFilter::new();
        assert!(!f.overflow_non_empty.load(Ordering::Relaxed));
        f.insert(7);
        f.insert(300_000);
        assert!(f.overflow_non_empty.load(Ordering::Relaxed));
        assert!(f.is_tracked_hot(7));
        assert!(f.is_tracked_hot(300_000));
        assert!(!f.is_tracked_hot(9));
        f.remove(7);
        assert!(!f.is_tracked_hot(7));
        assert!(f.overflow_non_empty.load(Ordering::Relaxed));
        f.remove(300_000);
        assert!(!f.is_tracked_hot(300_000));
        assert!(!f.overflow_non_empty.load(Ordering::Relaxed));
    }

    #[test]
    fn refcount_protects_overlapping_pid_reuse() {
        let f = PidFilter::new();
        f.insert(4000);
        f.insert(4000);
        assert_eq!(f.tracked_pid_count(), 1);
        f.remove(4000);
        assert!(f.is_tracked_hot(4000));
        f.remove(4000);
        assert!(!f.is_tracked_hot(4000));
        assert_eq!(f.tracked_pid_count(), 0);
    }
}


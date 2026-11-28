//! Epoch-bucketed cryptographic idempotency (paper §2.2).
//!
//! ```text
//! K_idem(s, id, tau) = SHA-256( s || id || floor(tau / 300) )
//! ```

use crate::schema::Source;
use crate::sha256_hex;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};

/// Epoch quantization window `Delta W` in seconds (300 s).
pub const WINDOW_SECONDS: u64 = 300;
/// Active key retention horizon in seconds (86,400 s).
pub const RETENTION_SECONDS: u64 = 86_400;
/// Number of 300-second epochs retained before expiration.
pub const RETENTION_BUCKETS: u64 = RETENTION_SECONDS / WINDOW_SECONDS;

/// Computes `floor(tau / 300)` from a millisecond Unix timestamp.
pub fn bucket_of(timestamp_unix_ms: u64) -> u64 {
    timestamp_unix_ms / 1_000 / WINDOW_SECONDS
}

/// Canonical preimage: UTF-8 source || UTF-8 event_id || big-endian u64 bucket.
pub fn idempotency_preimage(source: Source, event_id: &str, bucket: u64) -> Vec<u8> {
    let mut preimage = Vec::with_capacity(source.as_str().len() + event_id.len() + 8);
    preimage.extend_from_slice(source.as_str().as_bytes());
    preimage.extend_from_slice(event_id.as_bytes());
    preimage.extend_from_slice(&bucket.to_be_bytes());
    preimage
}

/// Computes `K_idem` as raw 32-byte SHA-256 digest.
pub fn idempotency_key(source: Source, event_id: &str, bucket: u64) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(idempotency_preimage(source, event_id, bucket));
    hasher.finalize().into()
}

/// Computes `K_idem` as lowercase 64-character hex.
pub fn idempotency_key_hex(source: Source, event_id: &str, bucket: u64) -> String {
    sha256_hex(&idempotency_preimage(source, event_id, bucket))
}

/// Bounded `O(1)` expected-time duplicate-suppression store.
#[derive(Debug, Default)]
pub struct DedupStore {
    keys: HashMap<[u8; 32], u64>,
    order: VecDeque<[u8; 32]>,
}

impl DedupStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts `key` if absent. Returns `true` for first sighting, `false` for duplicate.
    pub fn insert_if_absent(&mut self, key: [u8; 32], bucket: u64) -> bool {
        if self.keys.contains_key(&key) {
            return false;
        }
        self.keys.insert(key, bucket);
        self.order.push_back(key);
        true
    }

    pub fn contains(&self, key: &[u8; 32]) -> bool {
        self.keys.contains_key(key)
    }

    /// Retires buckets strictly older than `current_bucket - RETENTION_BUCKETS`.
    pub fn expire(&mut self, current_bucket: u64) -> usize {
        if current_bucket <= RETENTION_BUCKETS {
            return 0;
        }
        let horizon = current_bucket - RETENTION_BUCKETS;
        let mut retired = 0usize;
        while let Some(front) = self.order.front().copied() {
            let bucket = self.keys.get(&front).copied().unwrap_or(horizon + 1);
            if bucket >= horizon {
                break;
            }
            self.order.pop_front();
            self.keys.remove(&front);
            retired += 1;
        }
        retired
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_and_key_invariants() {
        assert_eq!(bucket_of(0), 0);
        assert_eq!(bucket_of(299_999), 0);
        assert_eq!(bucket_of(300_000), 1);
        assert_eq!(bucket_of(1_700_000_000_000), 5_666_666);

        let a = idempotency_key(Source::PolicyGuard, "id-1", 42);
        let b = idempotency_key(Source::PolicyGuard, "id-1", 42);
        let c = idempotency_key(Source::Prometheus, "id-1", 42);
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn dedup_and_expiry_work_correctly() {
        let mut store = DedupStore::new();
        let old = idempotency_key(Source::PolicyGuard, "old", 1);
        let fresh = idempotency_key(Source::PolicyGuard, "fresh", 1_000);
        assert!(store.insert_if_absent(old, 1));
        assert!(!store.insert_if_absent(old, 1));
        assert!(store.insert_if_absent(fresh, 1_000));
        assert_eq!(store.expire(1_000), 1);
        assert!(!store.contains(&old));
        assert!(store.contains(&fresh));
    }
}

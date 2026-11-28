//! # Idempotent Telemetry Mesh Bridge
//!
//! Standalone Rust reference implementation accompanying:
//! *"Mantra: Deterministic Line-Rate Telemetry Normalization and Idempotent
//! Off-Grid Radio Mesh Escalation"* (November 2026).
//!
//! Projects heterogeneous telemetry streams onto 12 orthogonal logical topics
//! (`topic/00`..`topic/11`), suppresses duplicate retries in `O(1)` via
//! epoch-bucketed SHA-256 idempotency (`Delta W = 300 s`), enforces a
//! `CVSS >= 9.0` responsible-disclosure sequestration gate, routes surviving
//! events through a three-tier durable fallback chain (primary memory/HTTP bus
//! -> POSIX `fdatasync` WAL -> 180-byte Sub-GHz LoRa binary framing), and
//! chains tamper-evident SHA-256 audit receipts.

#![forbid(unsafe_code)]

pub mod auth;
pub mod embargo;
pub mod frame;
pub mod idempotency;
pub mod pipeline;
pub mod receipt;
pub mod schema;
pub mod sink;
pub mod stats;

pub use embargo::{disclosure_for, requires_operator_for, Disclosure, EMBARGO_CVSS_THRESHOLD};
pub use frame::{RadioAction, RadioFrame, FRAME_LEN};
pub use idempotency::{bucket_of, idempotency_key_hex, DedupStore, WINDOW_SECONDS};
pub use pipeline::{Outcome, PendingEscalation, Pipeline, PipelineConfig, RawEvent};
pub use receipt::{AuditReceipt, ReceiptSeed, GENESIS_HASH};
pub use schema::{uuid_v4, CanonicalEvent, EventType, Severity, Source, Topic, TOPICS};
pub use stats::{LatencySamples, LatencySnapshot, StageStats};

use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

/// Computes the raw 32-byte SHA-256 digest of `bytes`.
pub fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

/// Computes the lowercase hexadecimal SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
    let digest = sha256_bytes(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(HEX_DIGITS[(byte >> 4) as usize] as char);
        out.push(HEX_DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Wall-clock milliseconds since the Unix epoch.
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Fail-closed screen rejecting common credential prefixes from telemetry fields.
pub fn contains_secret_pattern(text: &str) -> bool {
    if text.len() < 4 {
        return false;
    }
    let prefixes: [&str; 12] = [
        concat!("sk", "-ant-"),
        concat!("sk", "-proj-"),
        concat!("sk", "-live-"),
        concat!("gl", "pat-"),
        concat!("gh", "p_"),
        concat!("gh", "o_"),
        concat!("gh", "u_"),
        concat!("gh", "s_"),
        concat!("github_", "pat_"),
        concat!("xox", "b-"),
        concat!("xox", "p-"),
        concat!("-----BEGIN ", "PRIVATE ", "KEY-----"),
    ];
    if prefixes.iter().any(|p| text.contains(p)) {
        return true;
    }
    let sk_prefix = concat!("sk", "-");
    if let Some(pos) = text.find(sk_prefix) {
        let bytes = text.as_bytes();
        let boundary_ok = pos == 0 || !bytes[pos - 1].is_ascii_alphanumeric();
        let rest = &bytes[pos + 3..];
        if boundary_ok && rest.len() >= 16 {
            let tok_len = rest
                .iter()
                .take_while(|c| c.is_ascii_alphanumeric() || **c == b'_' || **c == b'-')
                .count();
            if tok_len >= 16 {
                let tok = &rest[..tok_len];
                let has_digit = tok.iter().any(|c| c.is_ascii_digit());
                let has_upper = tok.iter().any(|c| c.is_ascii_uppercase());
                let has_lower = tok.iter().any(|c| c.is_ascii_lowercase());
                if has_digit || (has_upper && has_lower) {
                    return true;
                }
            }
        }
    }
    false
}

//! Chained SHA-256 audit receipt log and integrity verification.

use crate::{contains_secret_pattern, sha256_hex};
use serde::{Deserialize, Serialize};

/// Genesis chain hash preceding sequence 0.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Parameters used to mint one chained `AuditReceipt`.
#[derive(Debug, Clone)]
pub struct ReceiptSeed<'a> {
    pub seq: u64,
    pub prev_hash: &'a str,
    pub timestamp_unix_ms: u64,
    pub service_id: &'a str,
    pub action: &'a str,
    pub decision: &'a str,
    pub reason: &'a str,
    pub topic_id: u8,
    pub context_digest: &'a str,
    pub input_commitment: &'a str,
}

/// Cryptographically chained audit receipt for one telemetry routing decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditReceipt {
    pub seq: u64,
    pub prev_hash: String,
    pub timestamp_unix_ms: u64,
    pub service_id: String,
    pub action: String,
    pub decision: String,
    pub reason: String,
    pub topic_id: u8,
    pub context_digest: String,
    pub input_commitment: String,
    pub receipt_hash: String,
}

#[derive(Serialize)]
struct ReceiptHashBody<'a> {
    seq: u64,
    prev_hash: &'a str,
    timestamp_unix_ms: u64,
    service_id: &'a str,
    action: &'a str,
    decision: &'a str,
    reason: &'a str,
    topic_id: u8,
    context_digest: &'a str,
    input_commitment: &'a str,
}

impl AuditReceipt {
    /// Builds a chained `AuditReceipt`, failing closed if any field contains a secret pattern.
    pub fn build(seed: ReceiptSeed<'_>) -> Result<Self, String> {
        for field in [
            seed.prev_hash,
            seed.service_id,
            seed.action,
            seed.decision,
            seed.reason,
            seed.context_digest,
            seed.input_commitment,
        ] {
            if contains_secret_pattern(field) {
                return Err("secret-like pattern rejected from audit receipt".to_string());
            }
        }
        let body = ReceiptHashBody {
            seq: seed.seq,
            prev_hash: seed.prev_hash,
            timestamp_unix_ms: seed.timestamp_unix_ms,
            service_id: seed.service_id,
            action: seed.action,
            decision: seed.decision,
            reason: seed.reason,
            topic_id: seed.topic_id,
            context_digest: seed.context_digest,
            input_commitment: seed.input_commitment,
        };
        let serialized = serde_json::to_string(&body).map_err(|e| e.to_string())?;
        let receipt_hash = sha256_hex(serialized.as_bytes());
        Ok(Self {
            seq: seed.seq,
            prev_hash: seed.prev_hash.to_string(),
            timestamp_unix_ms: seed.timestamp_unix_ms,
            service_id: seed.service_id.to_string(),
            action: seed.action.to_string(),
            decision: seed.decision.to_string(),
            reason: seed.reason.to_string(),
            topic_id: seed.topic_id,
            context_digest: seed.context_digest.to_string(),
            input_commitment: seed.input_commitment.to_string(),
            receipt_hash,
        })
    }

    /// Recomputes and verifies `self.receipt_hash`.
    pub fn verify(&self) -> bool {
        let body = ReceiptHashBody {
            seq: self.seq,
            prev_hash: &self.prev_hash,
            timestamp_unix_ms: self.timestamp_unix_ms,
            service_id: &self.service_id,
            action: &self.action,
            decision: &self.decision,
            reason: &self.reason,
            topic_id: self.topic_id,
            context_digest: &self.context_digest,
            input_commitment: &self.input_commitment,
        };
        serde_json::to_string(&body)
            .map(|s| sha256_hex(s.as_bytes()) == self.receipt_hash)
            .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_chain_verifies_and_detects_tampering() {
        let r0 = AuditReceipt::build(ReceiptSeed {
            seq: 0,
            prev_hash: GENESIS_HASH,
            timestamp_unix_ms: 1_700_000_000_000,
            service_id: "telemetry-bridge",
            action: "gate_request",
            decision: "ALLOW",
            reason: "public-path",
            topic_id: 0,
            context_digest: &"a".repeat(64),
            input_commitment: &"b".repeat(64),
        })
        .expect("build r0");
        assert!(r0.verify());

        let mut tampered = r0.clone();
        tampered.decision = "DENY".to_string();
        assert!(!tampered.verify());
    }
}

//! Canonical 12-topic bounded telemetry schema (paper §2.1).
//!
//! ```text
//! sigma = < c in C_12, s in Source, id in UUID, tau in R+, phi in {0,1}, p >
//! ```
//!
//! Logical topics are addressed by stable wire IDs `0..=11` mapped cleanly
//! to technical topic identifiers `topic/00` through `topic/11`.

use crate::{contains_secret_pattern, sha256_hex};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Maximum number of scalar metrics permitted in the bounded payload `p`.
pub const MAX_METRICS: usize = 32;
/// Maximum byte length of a metric key.
pub const MAX_METRIC_KEY_LEN: usize = 64;
/// Maximum absolute scalar value permitted.
pub const MAX_METRIC_ABS: f64 = 1e12;
/// Maximum byte length of a policy label.
pub const MAX_POLICY_LABEL_LEN: usize = 64;
/// Maximum byte length of a correlation token.
pub const MAX_CORRELATION_LEN: usize = 128;

/// Twelve orthogonal logical routing partitions `C_12` (`topic/00`..`topic/11`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Topic {
    /// `topic/00` — Primary control-plane & orchestration telemetry.
    Topic00,
    /// `topic/01` — Security audit telemetry.
    Topic01,
    /// `topic/02` — Infrastructure operations telemetry.
    Topic02,
    /// `topic/03` — Security findings & advisories.
    Topic03,
    /// `topic/04` — Resource accounting & budget telemetry.
    Topic04,
    /// `topic/05` — Execution latency & strategy telemetry.
    Topic05,
    /// `topic/06` — Consensus & validator telemetry.
    Topic06,
    /// `topic/07` — Simulation & benchmark telemetry.
    Topic07,
    /// `topic/08` — Edge & hardware sensor telemetry.
    Topic08,
    /// `topic/09` — Off-grid Sub-GHz radio mesh gateway telemetry.
    Topic09,
    /// `topic/10` — Policy & compliance telemetry.
    Topic10,
    /// `topic/11` — Immutable audit receipt telemetry.
    Topic11,
}

/// Ordered array of all 12 topics. Index equals wire topic ID (`0..=11`).
pub const TOPICS: [Topic; 12] = [
    Topic::Topic00,
    Topic::Topic01,
    Topic::Topic02,
    Topic::Topic03,
    Topic::Topic04,
    Topic::Topic05,
    Topic::Topic06,
    Topic::Topic07,
    Topic::Topic08,
    Topic::Topic09,
    Topic::Topic10,
    Topic::Topic11,
];

impl Topic {
    /// Wire partition ID in `0..=11`.
    pub fn id(self) -> u8 {
        TOPICS.iter().position(|t| *t == self).unwrap_or(0) as u8
    }

    /// Canonical `topic/XX` identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Topic::Topic00 => "topic/00",
            Topic::Topic01 => "topic/01",
            Topic::Topic02 => "topic/02",
            Topic::Topic03 => "topic/03",
            Topic::Topic04 => "topic/04",
            Topic::Topic05 => "topic/05",
            Topic::Topic06 => "topic/06",
            Topic::Topic07 => "topic/07",
            Topic::Topic08 => "topic/08",
            Topic::Topic09 => "topic/09",
            Topic::Topic10 => "topic/10",
            Topic::Topic11 => "topic/11",
        }
    }

    /// Parses a `topic/00`..`topic/11` identifier.
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        TOPICS.iter().copied().find(|t| t.as_str() == trimmed)
    }

    /// Parses a wire partition ID (`0..=11`).
    pub fn from_id(id: u8) -> Option<Self> {
        TOPICS.get(id as usize).copied()
    }
}

impl fmt::Display for Topic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Normalized event source `s`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    XdpEbpf,
    Prometheus,
    ContractEvent,
    AuditPipeline,
    RadioGateway,
    PolicyGuard,
    MeshBridge,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Source::XdpEbpf => "xdp_ebpf",
            Source::Prometheus => "prometheus",
            Source::ContractEvent => "contract_event",
            Source::AuditPipeline => "audit_pipeline",
            Source::RadioGateway => "radio_gateway",
            Source::PolicyGuard => "policy_guard",
            Source::MeshBridge => "mesh_bridge",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let needle = raw.trim();
        [
            Source::XdpEbpf,
            Source::Prometheus,
            Source::ContractEvent,
            Source::AuditPipeline,
            Source::RadioGateway,
            Source::PolicyGuard,
            Source::MeshBridge,
        ]
        .into_iter()
        .find(|s| s.as_str() == needle)
    }
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Event taxonomy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventType {
    SecurityFinding,
    TelemetryAlert,
    KernelEvent,
    GateRequest,
    ExecutionMetric,
}

impl EventType {
    pub fn as_str(self) -> &'static str {
        match self {
            EventType::SecurityFinding => "security_finding",
            EventType::TelemetryAlert => "telemetry_alert",
            EventType::KernelEvent => "kernel_event",
            EventType::GateRequest => "gate_request",
            EventType::ExecutionMetric => "execution_metric",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let needle = raw.trim();
        [
            EventType::SecurityFinding,
            EventType::TelemetryAlert,
            EventType::KernelEvent,
            EventType::GateRequest,
            EventType::ExecutionMetric,
        ]
        .into_iter()
        .find(|t| t.as_str() == needle)
    }
}

/// Event severity level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Warn,
    Error,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warn => "warn",
            Severity::Error => "error",
            Severity::Critical => "critical",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let needle = raw.trim();
        [
            Severity::Info,
            Severity::Warn,
            Severity::Error,
            Severity::Critical,
        ]
        .into_iter()
        .find(|s| s.as_str() == needle)
    }
}

/// Canonical bounded telemetry event tuple `sigma`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CanonicalEvent {
    pub topic: Topic,
    pub source: Source,
    pub event_id: String,
    pub timestamp_unix_ms: u64,
    pub requires_operator: bool,
    pub event_type: EventType,
    pub severity: Severity,
    pub metrics: BTreeMap<String, f64>,
    pub context_digest: String,
    pub evidence_digest: String,
    pub policy_label: String,
    pub correlation_token: String,
    pub cvss: Option<f64>,
    pub idempotency_key: String,
    pub idempotency_bucket: u64,
}

fn is_lower_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_uuid(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() != 5 {
        return false;
    }
    let widths = [8usize, 4, 4, 4, 12];
    if !parts
        .iter()
        .zip(widths.iter())
        .all(|(p, w)| p.len() == *w && p.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return false;
    }
    let version = u8::from_str_radix(&parts[2][0..1], 16).unwrap_or(0);
    let variant = u8::from_str_radix(&parts[3][0..1], 16).unwrap_or(0);
    version == 4 && (0x8..=0xb).contains(&variant)
}

fn is_metric_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_METRIC_KEY_LEN
        && key
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        && !key.starts_with('_')
        && !key.ends_with('_')
}

fn is_policy_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_POLICY_LABEL_LEN
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

impl CanonicalEvent {
    /// Fail-closed validation of all schema bounds and secret-screening invariants.
    pub fn validate(&self) -> Result<(), String> {
        if !is_uuid(&self.event_id) {
            return Err("event_id is not a valid UUIDv4".to_string());
        }
        if self.timestamp_unix_ms == 0 {
            return Err("timestamp_unix_ms must be non-zero".to_string());
        }
        if self.metrics.len() > MAX_METRICS {
            return Err(format!(
                "metrics cardinality {} exceeds bound {MAX_METRICS}",
                self.metrics.len()
            ));
        }
        for (key, value) in &self.metrics {
            if !is_metric_key(key) {
                return Err(format!("metric key violates charset: {key}"));
            }
            if !value.is_finite() || value.abs() > MAX_METRIC_ABS {
                return Err(format!("metric {key} exceeds finite magnitude bound"));
            }
        }
        for (name, digest) in [
            ("context_digest", &self.context_digest),
            ("evidence_digest", &self.evidence_digest),
            ("idempotency_key", &self.idempotency_key),
        ] {
            if digest.len() != 64 || !is_lower_hex(digest) {
                return Err(format!("{name} must be 64 lowercase hex characters"));
            }
        }
        if !is_policy_label(&self.policy_label) {
            return Err("policy_label violates charset or length bound".to_string());
        }
        if self.correlation_token.is_empty()
            || self.correlation_token.len() > MAX_CORRELATION_LEN
            || self
                .correlation_token
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err("correlation_token violates format or length bound".to_string());
        }
        if let Some(score) = self.cvss {
            if !score.is_finite() || !(0.0..=10.0).contains(&score) {
                return Err("cvss must be finite and within 0.0..=10.0".to_string());
            }
        }
        for field in [
            self.event_id.as_str(),
            self.context_digest.as_str(),
            self.evidence_digest.as_str(),
            self.policy_label.as_str(),
            self.correlation_token.as_str(),
        ] {
            if contains_secret_pattern(field) {
                return Err("secret-like pattern rejected from canonical event".to_string());
            }
        }
        Ok(())
    }

    /// SHA-256 hex digest of the canonical serialized event.
    pub fn digest_hex(&self) -> String {
        match serde_json::to_vec(self) {
            Ok(bytes) => sha256_hex(&bytes),
            Err(_) => sha256_hex(self.event_id.as_bytes()),
        }
    }

    /// Truncated 128-bit (16-byte) audit fingerprint embedded in 180-byte radio frames.
    pub fn fingerprint(&self) -> [u8; 16] {
        let hex = self.digest_hex();
        let mut out = [0u8; 16];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap_or(0);
        }
        out
    }
}

static UUID_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Generates a RFC-4122 version-4 formatted event UUID using monotonic SHA-256 mixing.
pub fn uuid_v4() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let counter = UUID_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id() as u64;

    let mut hasher = <sha2::Sha256 as sha2::Digest>::new();
    sha2::Digest::update(&mut hasher, nanos.to_le_bytes());
    sha2::Digest::update(&mut hasher, pid.to_le_bytes());
    sha2::Digest::update(&mut hasher, counter.to_le_bytes());
    let digest = sha2::Digest::finalize(hasher);

    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;

    let hex: Vec<String> = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        hex[0..4].concat(),
        hex[4..6].concat(),
        hex[6..8].concat(),
        hex[8..10].concat(),
        hex[10..16].concat()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> CanonicalEvent {
        CanonicalEvent {
            topic: Topic::Topic00,
            source: Source::PolicyGuard,
            event_id: uuid_v4(),
            timestamp_unix_ms: 1_700_000_000_000,
            requires_operator: false,
            event_type: EventType::GateRequest,
            severity: Severity::Info,
            metrics: BTreeMap::from([("latency_ms".to_string(), 0.21)]),
            context_digest: "a".repeat(64),
            evidence_digest: "b".repeat(64),
            policy_label: "policy-v1".to_string(),
            correlation_token: "corr-0001".to_string(),
            cvss: None,
            idempotency_key: "c".repeat(64),
            idempotency_bucket: 5_666_666,
        }
    }

    #[test]
    fn topic_ids_are_stable_and_dense() {
        for (expected, topic) in TOPICS.iter().enumerate() {
            assert_eq!(topic.id() as usize, expected);
            assert_eq!(Topic::from_id(expected as u8), Some(*topic));
            assert_eq!(Topic::parse(topic.as_str()), Some(*topic));
        }
        assert_eq!(Topic::from_id(12), None);
        assert_eq!(Topic::parse("topic/99"), None);
    }

    #[test]
    fn uuid_v4_is_well_formed_and_unique() {
        let a = uuid_v4();
        let b = uuid_v4();
        assert!(is_uuid(&a));
        assert_ne!(a, b);
    }

    #[test]
    fn validates_bounds_and_screens_secrets() {
        sample().validate().expect("sample valid");

        let mut bad_key = sample();
        bad_key.metrics.insert("Bad Key".to_string(), 1.0);
        assert!(bad_key.validate().is_err());

        let mut bad_secret = sample();
        bad_secret.correlation_token =
            concat!("sk", "-", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789").to_string();
        assert!(bad_secret.validate().is_err());
    }
}

//! Six-stage deterministic telemetry bridge pipeline:
//!
//! ```text
//! auth -> bounds -> disclosure -> normalize -> idempotency -> dispatch
//! ```

use crate::auth::{constant_time_eq, decode_hex, hmac_sha256};
use crate::embargo::{disclosure_for, requires_operator_for, Disclosure};
use crate::frame::{RadioAction, RadioFrame};
use crate::idempotency::{bucket_of, idempotency_key_hex, DedupStore};
use crate::receipt::{AuditReceipt, ReceiptSeed, GENESIS_HASH};
use crate::schema::{CanonicalEvent, EventType, Severity, Source, Topic};
use crate::sink::{EventSink, RadioSpoolSink};
use crate::stats::{LatencySnapshot, StageStats};
use crate::{now_unix_ms, sha256_hex};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Instant;

/// Raw untrusted telemetry event entering the normalization pipeline.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawEvent {
    #[serde(default = "default_topic")]
    pub topic: String,
    #[serde(default = "default_source")]
    pub source: String,
    #[serde(default)]
    pub event_id: Option<String>,
    #[serde(default)]
    pub timestamp_unix_ms: Option<u64>,
    pub event_type: String,
    #[serde(default = "default_severity")]
    pub severity: String,
    #[serde(default)]
    pub metrics: BTreeMap<String, f64>,
    #[serde(default)]
    pub context_digest: Option<String>,
    #[serde(default)]
    pub evidence_digest: Option<String>,
    #[serde(default = "default_policy")]
    pub policy_label: String,
    #[serde(default)]
    pub correlation_token: Option<String>,
    #[serde(default)]
    pub cvss: Option<f64>,
    #[serde(default)]
    pub hmac_tag: Option<String>,
    #[serde(default)]
    pub payload: Option<String>,
}

fn default_topic() -> String {
    "topic/00".to_string()
}

fn default_source() -> String {
    "policy_guard".to_string()
}

fn default_severity() -> String {
    "info".to_string()
}

fn default_policy() -> String {
    "policy-v1".to_string()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum Outcome {
    Accepted {
        event: CanonicalEvent,
        sinks: Vec<String>,
        tier: &'static str,
        radio_frame: Option<String>,
        receipt_hash: String,
    },
    Embargoed {
        event: CanonicalEvent,
        store: String,
        radio_frame: Option<String>,
        receipt_hash: String,
    },
    Duplicate {
        idempotency_key: String,
    },
    Rejected {
        stage: &'static str,
        reason: String,
    },
    Quarantined {
        nonce: u64,
        reason: String,
    },
}

#[derive(Debug, Clone)]
pub struct PipelineConfig {
    pub hmac_key: Option<Vec<u8>>,
    pub require_auth: bool,
    pub embargo_dir: Option<PathBuf>,
    pub radio_spool_dir: Option<PathBuf>,
    pub default_policy_label: String,
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            hmac_key: None,
            require_auth: true,
            embargo_dir: None,
            radio_spool_dir: None,
            default_policy_label: default_policy(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingEscalation {
    pub nonce: u64,
    pub event_id: String,
    pub idempotency_key: String,
    pub fingerprint: String,
    pub epoch_bucket: u32,
    pub created_unix_ms: u64,
}

pub struct Pipeline {
    config: PipelineConfig,
    sinks: Vec<Box<dyn EventSink>>,
    wal: Option<Box<dyn EventSink>>,
    radio: Option<RadioSpoolSink>,
    dedup: DedupStore,
    stats: StageStats,
    receipt_seq: u64,
    receipt_prev: String,
    pending: Vec<PendingEscalation>,
    quarantined: Vec<PendingEscalation>,
}

impl Pipeline {
    pub fn new(config: PipelineConfig) -> Self {
        let radio = config.radio_spool_dir.as_deref().map(RadioSpoolSink::new);
        Self {
            config,
            sinks: Vec::new(),
            wal: None,
            radio,
            dedup: DedupStore::new(),
            stats: StageStats::new(),
            receipt_seq: 0,
            receipt_prev: GENESIS_HASH.to_string(),
            pending: Vec::new(),
            quarantined: Vec::new(),
        }
    }

    pub fn with_sink(mut self, sink: Box<dyn EventSink>) -> Self {
        self.sinks.push(sink);
        self
    }

    pub fn with_wal(mut self, wal: Box<dyn EventSink>) -> Self {
        self.wal = Some(wal);
        self
    }

    pub fn with_radio_spool(mut self, dir: PathBuf) -> Self {
        self.radio = Some(RadioSpoolSink::new(&dir));
        self
    }

    pub fn stats(&self) -> &StageStats {
        &self.stats
    }

    pub fn stage_snapshot(&self, stage: &str) -> Option<LatencySnapshot> {
        self.stats.snapshot(stage)
    }

    pub fn dedup_keys(&self) -> usize {
        self.dedup.len()
    }

    pub fn pending(&self) -> &[PendingEscalation] {
        &self.pending
    }

    pub fn quarantined(&self) -> &[PendingEscalation] {
        &self.quarantined
    }

    /// Processes a single raw event through all six deterministic stages.
    pub fn ingest(&mut self, raw: &RawEvent) -> Outcome {
        let started = Instant::now();

        // Stage 1: auth
        if let Some(key) = self.config.hmac_key.clone() {
            let mut unsigned = raw.clone();
            unsigned.hmac_tag = None;
            let body = match serde_json::to_vec(&unsigned) {
                Ok(bytes) => bytes,
                Err(err) => {
                    return self.reject("auth", format!("event is not serializable: {err}"))
                }
            };
            let expected_hex = raw.hmac_tag.clone().unwrap_or_default();
            let expected = match decode_hex(&expected_hex) {
                Some(bytes) => bytes,
                None => return self.reject("auth", "missing or malformed HMAC tag".to_string()),
            };
            let actual = hmac_sha256(&key, &body);
            if !constant_time_eq(&actual, &expected) {
                return self.reject("auth", "HMAC-SHA256 tag mismatch".to_string());
            }
        } else if self.config.require_auth && raw.hmac_tag.is_some() {
            return self.reject(
                "auth",
                "event carries an HMAC tag but no key is configured".to_string(),
            );
        }
        self.stats
            .record("auth", started.elapsed().as_nanos() as u64);

        // Stage 2: bounds
        let started = Instant::now();
        let topic = match Topic::parse(&raw.topic) {
            Some(topic) => topic,
            None => return self.reject("bounds", format!("unknown topic: {}", raw.topic)),
        };
        let source = match Source::parse(&raw.source) {
            Some(source) => source,
            None => return self.reject("bounds", format!("unknown source: {}", raw.source)),
        };
        let event_type = match EventType::parse(&raw.event_type) {
            Some(event_type) => event_type,
            None => {
                return self.reject("bounds", format!("unknown event type: {}", raw.event_type))
            }
        };
        let severity = match Severity::parse(&raw.severity) {
            Some(severity) => severity,
            None => return self.reject("bounds", format!("unknown severity: {}", raw.severity)),
        };
        self.stats
            .record("bounds", started.elapsed().as_nanos() as u64);

        // Stage 3: disclosure
        let started = Instant::now();
        let disclosure = disclosure_for(raw.cvss);
        let requires_operator = requires_operator_for(raw.cvss);
        self.stats
            .record("disclosure", started.elapsed().as_nanos() as u64);

        // Stage 4: normalize
        let started = Instant::now();
        let timestamp_unix_ms = raw.timestamp_unix_ms.unwrap_or_else(now_unix_ms);
        let event_id = raw.event_id.clone().unwrap_or_else(crate::schema::uuid_v4);
        let bucket = bucket_of(timestamp_unix_ms);
        let idempotency = idempotency_key_hex(source, &event_id, bucket);
        let context_digest = raw
            .context_digest
            .clone()
            .unwrap_or_else(|| sha256_hex(idempotency.as_bytes()));
        let evidence_digest = raw
            .evidence_digest
            .clone()
            .unwrap_or_else(|| sha256_hex(event_id.as_bytes()));
        let correlation_token = raw
            .correlation_token
            .clone()
            .unwrap_or_else(|| format!("corr-{event_id}"));

        let event = CanonicalEvent {
            topic,
            source,
            event_id,
            timestamp_unix_ms,
            requires_operator,
            event_type,
            severity,
            metrics: raw.metrics.clone(),
            context_digest,
            evidence_digest,
            policy_label: if raw.policy_label.is_empty() {
                self.config.default_policy_label.clone()
            } else {
                raw.policy_label.clone()
            },
            correlation_token,
            cvss: raw.cvss,
            idempotency_key: idempotency.clone(),
            idempotency_bucket: bucket,
        };

        if let Err(reason) = event.validate() {
            return self.reject("normalize", reason);
        }
        self.stats
            .record("normalize", started.elapsed().as_nanos() as u64);

        // Stage 5: idempotency
        let started = Instant::now();
        let key_bytes = match decode_hex(&idempotency) {
            Some(bytes) if bytes.len() == 32 => {
                let mut key = [0u8; 32];
                key.copy_from_slice(&bytes);
                key
            }
            _ => return self.reject("idempotency", "idempotency digest malformed".to_string()),
        };
        self.dedup.expire(bucket);
        if !self.dedup.insert_if_absent(key_bytes, bucket) {
            self.stats
                .record("idempotency", started.elapsed().as_nanos() as u64);
            return Outcome::Duplicate {
                idempotency_key: idempotency,
            };
        }
        self.stats
            .record("idempotency", started.elapsed().as_nanos() as u64);

        // Stage 6: dispatch
        let started = Instant::now();
        match disclosure {
            Disclosure::Embargo => {
                let store = match &self.config.embargo_dir {
                    Some(dir) => dir.clone(),
                    None => {
                        return self.reject(
                            "dispatch",
                            "embargo invariant triggered without embargo_dir configured".to_string(),
                        )
                    }
                };
                if let Err(err) = std::fs::create_dir_all(&store) {
                    return self.reject("dispatch", format!("embargo store mkdir failed: {err}"));
                }
                let path = store.join(format!("{}.json", event.event_id));
                let body = match serde_json::to_vec_pretty(&event) {
                    Ok(body) => body,
                    Err(err) => {
                        return self
                            .reject("dispatch", format!("embargo serialization failed: {err}"))
                    }
                };
                if let Err(err) = std::fs::write(&path, body) {
                    return self.reject("dispatch", format!("embargo write failed: {err}"));
                }

                let radio_frame = self.spool_radio(&event, raw.payload.as_deref().unwrap_or(""));
                let receipt_hash = self.mint_receipt(&event, "EMBARGO", "cvss>=9.0");
                self.stats
                    .record("dispatch", started.elapsed().as_nanos() as u64);
                Outcome::Embargoed {
                    event,
                    store: path.display().to_string(),
                    radio_frame,
                    receipt_hash,
                }
            }
            Disclosure::Public => {
                let mut accepted = Vec::new();
                let mut failures = Vec::new();
                for sink in self.sinks.iter_mut() {
                    match sink.dispatch(&event) {
                        Ok(()) => accepted.push(sink.name().to_string()),
                        Err(err) => failures.push(format!("{}: {err}", sink.name())),
                    }
                }
                let tier = if failures.is_empty() && !accepted.is_empty() {
                    "tier1"
                } else {
                    match self.wal.as_mut() {
                        Some(wal) => match wal.dispatch(&event) {
                            Ok(()) => {
                                accepted.push(wal.name().to_string());
                                "tier2"
                            }
                            Err(err) => {
                                failures.push(format!("{}: {err}", wal.name()));
                                "failed"
                            }
                        },
                        None => "failed",
                    }
                };
                if tier == "failed" {
                    self.stats
                        .record("dispatch", started.elapsed().as_nanos() as u64);
                    return self.reject(
                        "dispatch",
                        format!("no sink accepted the event: {}", failures.join("; ")),
                    );
                }

                let radio_frame = if event.requires_operator {
                    self.spool_radio(&event, raw.payload.as_deref().unwrap_or(""))
                } else {
                    None
                };
                let receipt_hash = self.mint_receipt(&event, "ALLOW", "public-path");
                self.stats
                    .record("dispatch", started.elapsed().as_nanos() as u64);
                Outcome::Accepted {
                    event,
                    sinks: accepted,
                    tier,
                    radio_frame,
                    receipt_hash,
                }
            }
        }
    }

    /// Resolves a pending Tier 3 operator escalation via signed ACK or ABORT.
    pub fn resolve_escalation(&mut self, nonce: u64, acknowledged: bool) -> Outcome {
        let Some(index) = self.pending.iter().position(|p| p.nonce == nonce) else {
            return Outcome::Rejected {
                stage: "escalation",
                reason: format!("unknown escalation nonce {nonce}"),
            };
        };
        let escalation = self.pending.remove(index);
        if acknowledged {
            Outcome::Accepted {
                event: CanonicalEvent {
                    topic: Topic::Topic09,
                    source: Source::RadioGateway,
                    event_id: escalation.event_id.clone(),
                    timestamp_unix_ms: now_unix_ms(),
                    requires_operator: false,
                    event_type: EventType::GateRequest,
                    severity: Severity::Info,
                    metrics: BTreeMap::new(),
                    context_digest: escalation.fingerprint.clone(),
                    evidence_digest: escalation.idempotency_key.clone(),
                    policy_label: self.config.default_policy_label.clone(),
                    correlation_token: escalation.event_id.clone(),
                    cvss: None,
                    idempotency_key: escalation.idempotency_key.clone(),
                    idempotency_bucket: u64::from(escalation.epoch_bucket),
                },
                sinks: vec!["radio".to_string()],
                tier: "tier3",
                radio_frame: None,
                receipt_hash: escalation.idempotency_key.clone(),
            }
        } else {
            self.quarantined.push(escalation.clone());
            Outcome::Quarantined {
                nonce: escalation.nonce,
                reason: "operator aborted escalation".to_string(),
            }
        }
    }

    /// Transitions expired challenge windows (> `timeout_ms`) to fail-closed quarantine.
    pub fn expire_escalations(&mut self, timeout_ms: u64) -> usize {
        let now = now_unix_ms();
        let mut expired = Vec::new();
        self.pending.retain(|pending| {
            if now.saturating_sub(pending.created_unix_ms) > timeout_ms {
                expired.push(pending.clone());
                false
            } else {
                true
            }
        });
        let count = expired.len();
        self.quarantined.extend(expired);
        count
    }

    fn spool_radio(&mut self, event: &CanonicalEvent, payload: &str) -> Option<String> {
        let radio = self.radio.as_mut()?;
        let action = match event.cvss {
            Some(score) if score >= 9.0 => RadioAction::IsolateNode,
            _ => RadioAction::NotifyOperator,
        };
        let fp = event.fingerprint();
        let nonce = u64::from_be_bytes([fp[0], fp[1], fp[2], fp[3], fp[4], fp[5], fp[6], fp[7]]);
        let frame = RadioFrame::new(
            event.topic,
            event.idempotency_bucket,
            fp,
            action,
            nonce,
            payload.as_bytes(),
        );
        let path = radio.spool(&frame, event).ok()?;
        self.pending.push(PendingEscalation {
            nonce,
            event_id: event.event_id.clone(),
            idempotency_key: event.idempotency_key.clone(),
            fingerprint: hex(&fp),
            epoch_bucket: event.idempotency_bucket as u32,
            created_unix_ms: event.timestamp_unix_ms,
        });
        Some(path.display().to_string())
    }

    fn mint_receipt(&mut self, event: &CanonicalEvent, decision: &str, reason: &str) -> String {
        let seed = ReceiptSeed {
            seq: self.receipt_seq,
            prev_hash: &self.receipt_prev,
            timestamp_unix_ms: event.timestamp_unix_ms,
            service_id: "telemetry-mesh-bridge",
            action: event.event_type.as_str(),
            decision,
            reason,
            topic_id: event.topic.id(),
            context_digest: &event.context_digest,
            input_commitment: &event.idempotency_key,
        };
        let hash = AuditReceipt::build(seed)
            .map(|r| r.receipt_hash)
            .unwrap_or_default();
        self.receipt_seq += 1;
        self.receipt_prev = hash.clone();
        hash
    }

    fn reject(&mut self, stage: &'static str, reason: String) -> Outcome {
        Outcome::Rejected { stage, reason }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::encode_hex;
    use crate::schema::uuid_v4;
    use crate::sink::InMemorySink;

    fn raw() -> RawEvent {
        RawEvent {
            topic: "topic/00".to_string(),
            source: "policy_guard".to_string(),
            event_id: Some(uuid_v4()),
            timestamp_unix_ms: Some(1_700_000_000_000),
            event_type: "gate_request".to_string(),
            severity: "info".to_string(),
            metrics: BTreeMap::from([("latency_ms".to_string(), 0.21)]),
            context_digest: None,
            evidence_digest: None,
            policy_label: "policy-v1".to_string(),
            correlation_token: None,
            cvss: None,
            hmac_tag: None,
            payload: None,
        }
    }

    fn pipeline() -> Pipeline {
        Pipeline::new(PipelineConfig {
            hmac_key: None,
            require_auth: false,
            ..PipelineConfig::default()
        })
        .with_sink(Box::new(InMemorySink::new()))
    }

    #[test]
    fn accepts_valid_event_and_suppresses_duplicates() {
        let mut pipe = pipeline();
        let event = raw();
        match pipe.ingest(&event) {
            Outcome::Accepted { tier, sinks, .. } => {
                assert_eq!(tier, "tier1");
                assert_eq!(sinks, vec!["memory".to_string()]);
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
        assert!(matches!(pipe.ingest(&event), Outcome::Duplicate { .. }));
        assert_eq!(pipe.dedup_keys(), 1);
    }

    #[test]
    fn verifies_hmac_tag_and_fails_closed_on_mismatch() {
        let key = b"test-hmac-key".to_vec();
        let mut pipe = Pipeline::new(PipelineConfig {
            hmac_key: Some(key.clone()),
            require_auth: true,
            ..PipelineConfig::default()
        })
        .with_sink(Box::new(InMemorySink::new()));

        let mut bad = raw();
        bad.hmac_tag = Some("00".repeat(32));
        assert!(matches!(
            pipe.ingest(&bad),
            Outcome::Rejected { stage: "auth", .. }
        ));

        let mut good = raw();
        let bytes = serde_json::to_vec(&good).unwrap();
        good.hmac_tag = Some(encode_hex(&hmac_sha256(&key, &bytes)));
        assert!(matches!(pipe.ingest(&good), Outcome::Accepted { .. }));
    }

    #[test]
    fn cvss_nine_embargoes_and_spools_180b_radio_frame() {
        let dir = std::env::temp_dir().join(format!("telemetry-embargo-{}", uuid_v4()));
        let mut pipe = Pipeline::new(PipelineConfig {
            require_auth: false,
            embargo_dir: Some(dir.clone()),
            radio_spool_dir: Some(dir.join("radio")),
            ..PipelineConfig::default()
        })
        .with_sink(Box::new(InMemorySink::new()));

        let mut event = raw();
        event.topic = "topic/03".to_string();
        event.event_type = "security_finding".to_string();
        event.cvss = Some(9.8);
        match pipe.ingest(&event) {
            Outcome::Embargoed {
                store, radio_frame, ..
            } => {
                assert!(std::path::Path::new(&store).exists());
                let rf = radio_frame.expect("radio frame spooled");
                assert_eq!(std::fs::metadata(&rf).unwrap().len(), 180);
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
        assert_eq!(pipe.pending().len(), 1);
        let nonce = pipe.pending()[0].nonce;
        assert!(matches!(
            pipe.resolve_escalation(nonce, false),
            Outcome::Quarantined { .. }
        ));
        assert_eq!(pipe.quarantined().len(), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn falls_back_to_wal_on_tier1_failure() {
        struct FailingSink;
        impl EventSink for FailingSink {
            fn name(&self) -> &str {
                "failing"
            }
            fn dispatch(&mut self, _event: &CanonicalEvent) -> Result<(), String> {
                Err("connection refused".to_string())
            }
        }
        let dir = std::env::temp_dir().join(format!("telemetry-wal-fb-{}", uuid_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut pipe = Pipeline::new(PipelineConfig {
            require_auth: false,
            ..PipelineConfig::default()
        })
        .with_sink(Box::new(FailingSink))
        .with_wal(Box::new(
            crate::sink::FileSink::open("wal", &dir.join("journal.jsonl")).unwrap(),
        ));
        match pipe.ingest(&raw()) {
            Outcome::Accepted { tier, .. } => assert_eq!(tier, "tier2"),
            other => panic!("unexpected outcome: {other:?}"),
        }
        std::fs::remove_dir_all(&dir).ok();
    }
}

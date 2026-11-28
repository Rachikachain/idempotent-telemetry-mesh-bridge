//! `mantra-bench` — reproducible latency/throughput benchmark harness for the
//! 6-stage deterministic telemetry bridge pipeline.

#![forbid(unsafe_code)]

use idempotent_telemetry_mesh_bridge::idempotency::{bucket_of, idempotency_key_hex};
use idempotent_telemetry_mesh_bridge::pipeline::{Outcome, Pipeline, PipelineConfig, RawEvent};
use idempotent_telemetry_mesh_bridge::schema::{uuid_v4, Source};
use idempotent_telemetry_mesh_bridge::sink::{FileSink, InMemorySink};
use idempotent_telemetry_mesh_bridge::stats::LatencySamples;
use serde_json::json;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Instant;

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn ns_to_us(nanos: u64) -> f64 {
    nanos as f64 / 1_000.0
}

fn snapshot_json(samples: &LatencySamples) -> serde_json::Value {
    let snap = samples.snapshot();
    json!({
        "count": snap.count,
        "p50_us": ns_to_us(snap.p50_ns),
        "p90_us": ns_to_us(snap.p90_ns),
        "p99_us": ns_to_us(snap.p99_ns),
        "max_us": ns_to_us(snap.max_ns),
        "mean_us": ns_to_us(snap.mean_ns),
        "throughput_per_sec": snap.throughput_per_sec(),
    })
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if has_flag(&args, "--help") || has_flag(&args, "-h") {
        println!(
            "mantra-bench — telemetry bridge latency/throughput harness\n\
             OPTIONS:\n\
             \x20   --events N        total events in burst (default 100000)\n\
             \x20   --dup-ratio R     duplicate injection ratio in [0,1) (default 0.985)\n\
             \x20   --out FILE        write JSON benchmark report to FILE"
        );
        return;
    }

    let events: usize = flag(&args, "--events")
        .and_then(|v| v.parse().ok())
        .unwrap_or(100_000);
    let dup_ratio: f64 = flag(&args, "--dup-ratio")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0.985);
    let out = flag(&args, "--out").map(PathBuf::from);

    let wal_path = std::env::temp_dir().join(format!("mantra-bench-{}.jsonl", uuid_v4()));
    let mut pipeline = Pipeline::new(PipelineConfig {
        require_auth: false,
        ..PipelineConfig::default()
    })
    .with_sink(Box::new(InMemorySink::new()))
    .with_wal(Box::new(
        FileSink::open("wal", &wal_path).expect("wal sink"),
    ));

    let unique_events = ((1.0 - dup_ratio) * events as f64).ceil().max(1.0) as usize;
    let mut pool: Vec<RawEvent> = Vec::with_capacity(unique_events);
    for i in 0..unique_events {
        pool.push(RawEvent {
            topic: "topic/00".to_string(),
            source: "policy_guard".to_string(),
            event_id: Some(uuid_v4()),
            timestamp_unix_ms: Some(1_700_000_000_000 + i as u64),
            event_type: "gate_request".to_string(),
            severity: "info".to_string(),
            metrics: BTreeMap::from([
                ("latency_ms".to_string(), 0.21),
                ("queue_depth".to_string(), (i % 32) as f64),
            ]),
            context_digest: None,
            evidence_digest: None,
            policy_label: "policy-v1".to_string(),
            correlation_token: Some(format!("bench-corr-{i:08}")),
            cvss: None,
            hmac_tag: None,
            payload: Some(format!("bench payload {i}")),
        });
    }

    let mut key_samples = LatencySamples::new();
    for event in pool.iter().take(1_000) {
        let id = event.event_id.clone().unwrap_or_default();
        let started = Instant::now();
        let _ = idempotency_key_hex(Source::PolicyGuard, &id, bucket_of(1_700_000_000_000));
        key_samples.record(started.elapsed().as_nanos() as u64);
    }

    let mut schema_samples = LatencySamples::new();
    for event in pool.iter().take(1_000) {
        let started = Instant::now();
        let _ = serde_json::to_string(event).expect("serialize");
        schema_samples.record(started.elapsed().as_nanos() as u64);
    }

    let burst_started = Instant::now();
    let mut accepted = 0u64;
    let mut duplicates = 0u64;
    let mut rejected = 0u64;
    for i in 0..events {
        let event = &pool[i % pool.len()];
        match pipeline.ingest(event) {
            Outcome::Accepted { .. } => accepted += 1,
            Outcome::Duplicate { .. } => duplicates += 1,
            Outcome::Rejected { .. } => rejected += 1,
            _ => {}
        }
    }
    let burst_elapsed = burst_started.elapsed();

    let stages = pipeline.stats().snapshots();
    let stage_json: serde_json::Value = json!(stages
        .iter()
        .map(|(name, snap)| (
            name.clone(),
            json!({
                "count": snap.count,
                "p50_us": ns_to_us(snap.p50_ns),
                "p90_us": ns_to_us(snap.p90_ns),
                "p99_us": ns_to_us(snap.p99_ns),
                "max_us": ns_to_us(snap.max_ns),
                "throughput_per_sec": snap.throughput_per_sec(),
            })
        ))
        .collect::<serde_json::Map<String, serde_json::Value>>());

    let report = json!({
        "harness": "mantra-bench",
        "host": {
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "cpus": std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1),
        },
        "workload": {
            "events": events,
            "unique_events": unique_events,
            "requested_duplicate_ratio": dup_ratio,
            "observed_duplicate_ratio": duplicates as f64 / events as f64,
            "accepted": accepted,
            "duplicates_suppressed": duplicates,
            "rejected": rejected,
            "burst_wall_seconds": burst_elapsed.as_secs_f64(),
            "end_to_end_events_per_sec": events as f64 / burst_elapsed.as_secs_f64(),
        },
        "microbench": {
            "pure_sha256_key": snapshot_json(&key_samples),
            "schema_json_serialize": snapshot_json(&schema_samples),
        },
        "pipeline_stages": stage_json,
    });

    let rendered = serde_json::to_string_pretty(&report).expect("render report");
    println!("{rendered}");
    if let Some(path) = out {
        std::fs::write(&path, rendered.as_bytes()).expect("write report");
    }
    std::fs::remove_file(&wal_path).ok();
}

//! `telemetry-bridge` — CLI for ingesting JSONL telemetry, encoding 180-byte
//! Sub-GHz mesh frames, and listing the 12 logical routing topics.

#![forbid(unsafe_code)]

use idempotent_telemetry_mesh_bridge::frame::{RadioAction, RadioFrame};
use idempotent_telemetry_mesh_bridge::pipeline::{Outcome, Pipeline, PipelineConfig, RawEvent};
use idempotent_telemetry_mesh_bridge::schema::{uuid_v4, Topic};
use idempotent_telemetry_mesh_bridge::sink::{FileSink, HttpSink, InMemorySink, ValkeySink};
use std::io::{BufRead, BufReader, Read};
use std::path::PathBuf;
use std::time::Duration;

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn usage() {
    println!(
        "telemetry-bridge — deterministic telemetry normalization & idempotent mesh bridge\n\
         USAGE:\n\
         \x20   telemetry-bridge ingest [--input FILE] [--wal PATH] [--valkey HOST:PORT] [--http HOST:PORT] [--embargo-dir DIR] [--radio-spool DIR] [--no-auth] [--summary]\n\
         \x20   telemetry-bridge frame [--topic topic/01] [--action ISOLATE_NODE] [--payload TEXT] [--nonce N]\n\
         \x20   telemetry-bridge topics"
    );
}

fn build_pipeline(args: &[String]) -> Result<Pipeline, String> {
    let mut config = PipelineConfig::default();
    let key_env = flag(args, "--hmac-key-env").unwrap_or_else(|| "TELEMETRY_HMAC_KEY".to_string());
    if !has_flag(args, "--no-auth") {
        if let Ok(val) = std::env::var(&key_env) {
            if !val.trim().is_empty() {
                config.hmac_key = Some(val.into_bytes());
                config.require_auth = true;
            } else {
                config.require_auth = false;
            }
        } else {
            config.require_auth = false;
        }
    } else {
        config.hmac_key = None;
        config.require_auth = false;
    }

    if let Some(dir) = flag(args, "--embargo-dir") {
        config.embargo_dir = Some(PathBuf::from(dir));
    }
    if let Some(dir) = flag(args, "--radio-spool") {
        config.radio_spool_dir = Some(PathBuf::from(dir));
    }

    let mut pipeline = Pipeline::new(config);
    if let Some(addr) = flag(args, "--valkey") {
        let stream = flag(args, "--valkey-stream").unwrap_or_else(|| "telemetry".to_string());
        pipeline = pipeline.with_sink(Box::new(ValkeySink::new(
            "valkey",
            &addr,
            &stream,
            Duration::from_millis(500),
        )));
    }
    if let Some(addr) = flag(args, "--http") {
        let path = flag(args, "--http-path").unwrap_or_else(|| "/ingest".to_string());
        pipeline = pipeline.with_sink(Box::new(HttpSink::new(
            "http",
            &addr,
            &path,
            Duration::from_millis(500),
        )));
    }
    if let Some(path) = flag(args, "--wal") {
        pipeline = pipeline.with_wal(Box::new(FileSink::open("wal", std::path::Path::new(&path))?));
    }
    if !has_flag(args, "--valkey") && !has_flag(args, "--http") {
        pipeline = pipeline.with_sink(Box::new(InMemorySink::new()));
    }
    if let Some(dir) = flag(args, "--radio-spool") {
        pipeline = pipeline.with_radio_spool(PathBuf::from(dir));
    }
    Ok(pipeline)
}

fn ingest(args: &[String]) -> Result<i32, String> {
    let mut pipeline = build_pipeline(args)?;
    let mut reader: Box<dyn Read> = match flag(args, "--input") {
        Some(path) => Box::new(std::fs::File::open(&path).map_err(|e| format!("open {path}: {e}"))?),
        None => Box::new(std::io::stdin()),
    };

    let mut counts = [0u64; 5];
    for line in BufReader::new(&mut reader).lines() {
        let line = line.map_err(|e| format!("read failed: {e}"))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        counts[4] += 1;
        let raw: RawEvent = match serde_json::from_str(trimmed) {
            Ok(raw) => raw,
            Err(err) => {
                let outcome = Outcome::Rejected {
                    stage: "parse",
                    reason: format!("invalid JSON: {err}"),
                };
                println!("{}", serde_json::to_string(&outcome).unwrap_or_default());
                counts[3] += 1;
                continue;
            }
        };
        let outcome = pipeline.ingest(&raw);
        match &outcome {
            Outcome::Accepted { .. } => counts[0] += 1,
            Outcome::Embargoed { .. } => counts[1] += 1,
            Outcome::Duplicate { .. } => counts[2] += 1,
            Outcome::Rejected { .. } => counts[3] += 1,
            Outcome::Quarantined { .. } => {}
        }
        println!("{}", serde_json::to_string(&outcome).unwrap_or_default());
    }

    if has_flag(args, "--summary") {
        let summary = serde_json::json!({
            "lines": counts[4],
            "accepted": counts[0],
            "embargoed": counts[1],
            "duplicate": counts[2],
            "rejected": counts[3],
            "dedup_keys": pipeline.dedup_keys(),
            "stages": pipeline.stats().snapshots(),
        });
        println!("{}", serde_json::to_string_pretty(&summary).unwrap_or_default());
    }
    Ok(if counts[3] > 0 { 3 } else { 0 })
}

fn frame_cmd(args: &[String]) -> Result<i32, String> {
    let topic = Topic::parse(&flag(args, "--topic").unwrap_or_else(|| "topic/01".into()))
        .ok_or_else(|| "unknown topic (expected topic/00..topic/11)".to_string())?;
    let action =
        RadioAction::parse(&flag(args, "--action").unwrap_or_else(|| "NOTIFY_OPERATOR".into()))
            .ok_or_else(|| "unknown action".to_string())?;
    let payload = flag(args, "--payload").unwrap_or_default();
    let nonce = flag(args, "--nonce")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or_else(|| {
            let id = uuid_v4();
            let b = id.as_bytes();
            u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
        });
    let frame = RadioFrame::new(
        topic,
        idempotent_telemetry_mesh_bridge::bucket_of(idempotent_telemetry_mesh_bridge::now_unix_ms()),
        [0u8; 16],
        action,
        nonce,
        payload.as_bytes(),
    );
    let bytes = frame.encode();
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    println!(
        "{}",
        serde_json::json!({
            "length": bytes.len(),
            "topic": topic.as_str(),
            "topic_id": topic.id(),
            "action": action.as_str(),
            "nonce": nonce,
            "hex": hex,
        })
    );
    Ok(0)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || has_flag(&args, "--help") || has_flag(&args, "-h") {
        usage();
        std::process::exit(if args.is_empty() { 2 } else { 0 });
    }
    let res = match args[0].as_str() {
        "ingest" => ingest(&args[1..]),
        "frame" => frame_cmd(&args[1..]),
        "topics" => {
            for t in idempotent_telemetry_mesh_bridge::TOPICS {
                println!("{}\t{}", t.id(), t.as_str());
            }
            Ok(0)
        }
        other => Err(format!("unknown command: {other}")),
    };
    match res {
        Ok(code) => std::process::exit(code),
        Err(err) => {
            eprintln!("telemetry-bridge: {err}");
            std::process::exit(2);
        }
    }
}

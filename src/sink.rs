//! Tiered durable routing sinks and POSIX `fdatasync` local WAL (paper §2.4).

use crate::frame::RadioFrame;
use crate::schema::CanonicalEvent;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Downstream telemetry dispatch sink.
pub trait EventSink: Send {
    fn name(&self) -> &str;
    fn dispatch(&mut self, event: &CanonicalEvent) -> Result<(), String>;
}

/// In-memory sink for unit testing and offline benchmarking.
#[derive(Debug, Default)]
pub struct InMemorySink {
    events: Vec<CanonicalEvent>,
}

impl InMemorySink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn events(&self) -> &[CanonicalEvent] {
        &self.events
    }
}

impl EventSink for InMemorySink {
    fn name(&self) -> &str {
        "memory"
    }

    fn dispatch(&mut self, event: &CanonicalEvent) -> Result<(), String> {
        self.events.push(event.clone());
        Ok(())
    }
}

/// Tier 2 append-only JSONL write-ahead log flushed via POSIX `fdatasync` (`sync_data`).
#[derive(Debug)]
pub struct FileSink {
    name: String,
    path: PathBuf,
    file: File,
}

impl FileSink {
    pub fn open(name: &str, path: &Path) -> Result<Self, String> {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| format!("cannot open sink {}: {e}", path.display()))?;
        Ok(Self {
            name: name.to_string(),
            path: path.to_path_buf(),
            file,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl EventSink for FileSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn dispatch(&mut self, event: &CanonicalEvent) -> Result<(), String> {
        let mut line = serde_json::to_string(event).map_err(|e| e.to_string())?;
        line.push('\n');
        self.file
            .write_all(line.as_bytes())
            .map_err(|e| format!("wal append failed: {e}"))?;
        self.file
            .sync_data()
            .map_err(|e| format!("wal fdatasync failed: {e}"))?;
        Ok(())
    }
}

/// Tier 1 local HTTP/1.1 ingress sink (caller-specified `host:port`).
#[derive(Debug)]
pub struct HttpSink {
    name: String,
    addr: String,
    path: String,
    timeout: Duration,
}

impl HttpSink {
    pub fn new(name: &str, addr: &str, path: &str, timeout: Duration) -> Self {
        Self {
            name: name.to_string(),
            addr: addr.to_string(),
            path: path.to_string(),
            timeout,
        }
    }
}

impl EventSink for HttpSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn dispatch(&mut self, event: &CanonicalEvent) -> Result<(), String> {
        let body = serde_json::to_vec(event).map_err(|e| e.to_string())?;
        let addr = self
            .addr
            .to_socket_addrs()
            .map_err(|e| format!("http sink resolve failed: {e}"))?
            .next()
            .ok_or_else(|| "http sink address did not resolve".to_string())?;
        let mut stream = TcpStream::connect_timeout(&addr, self.timeout)
            .map_err(|e| format!("http sink connect failed: {e}"))?;
        stream
            .set_write_timeout(Some(self.timeout))
            .map_err(|e| e.to_string())?;
        let header = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.path,
            self.addr,
            body.len()
        );
        stream
            .write_all(header.as_bytes())
            .map_err(|e| format!("http sink header failed: {e}"))?;
        stream
            .write_all(&body)
            .map_err(|e| format!("http sink body failed: {e}"))?;
        stream
            .flush()
            .map_err(|e| format!("http sink flush failed: {e}"))?;
        let mut response = [0u8; 64];
        let read = stream
            .read(&mut response)
            .map_err(|e| format!("http sink read failed: {e}"))?;
        if read == 0 {
            return Err("http sink closed without response".to_string());
        }
        let status = String::from_utf8_lossy(&response[..read]);
        if !status.contains(" 2") {
            return Err(format!("http sink returned non-2xx: {status}"));
        }
        Ok(())
    }
}

/// Tier 1 Valkey / Redis Streams sink using dependency-free RESP `XADD`.
#[derive(Debug)]
pub struct ValkeySink {
    name: String,
    addr: String,
    stream: String,
    timeout: Duration,
}

impl ValkeySink {
    pub fn new(name: &str, addr: &str, stream: &str, timeout: Duration) -> Self {
        Self {
            name: name.to_string(),
            addr: addr.to_string(),
            stream: stream.to_string(),
            timeout,
        }
    }

    pub fn resp_command(stream: &str, event: &CanonicalEvent) -> Result<Vec<u8>, String> {
        let payload = serde_json::to_string(event).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        let args: [&[u8]; 6] = [
            b"XADD",
            stream.as_bytes(),
            b"*",
            b"event",
            b"payload",
            payload.as_bytes(),
        ];
        out.extend_from_slice(format!("*{}\r\n", args.len()).as_bytes());
        for arg in args {
            out.extend_from_slice(format!("${}\r\n", arg.len()).as_bytes());
            out.extend_from_slice(arg);
            out.extend_from_slice(b"\r\n");
        }
        Ok(out)
    }
}

impl EventSink for ValkeySink {
    fn name(&self) -> &str {
        &self.name
    }

    fn dispatch(&mut self, event: &CanonicalEvent) -> Result<(), String> {
        let command = Self::resp_command(&self.stream, event)?;
        let addr = self
            .addr
            .to_socket_addrs()
            .map_err(|e| format!("valkey resolve failed: {e}"))?
            .next()
            .ok_or_else(|| "valkey address did not resolve".to_string())?;
        let mut stream = TcpStream::connect_timeout(&addr, self.timeout)
            .map_err(|e| format!("valkey connect failed: {e}"))?;
        stream
            .set_write_timeout(Some(self.timeout))
            .map_err(|e| e.to_string())?;
        stream
            .set_read_timeout(Some(self.timeout))
            .map_err(|e| e.to_string())?;
        stream
            .write_all(&command)
            .map_err(|e| format!("valkey write failed: {e}"))?;
        stream.flush().map_err(|e| e.to_string())?;
        let mut response = [0u8; 64];
        let read = stream
            .read(&mut response)
            .map_err(|e| format!("valkey read failed: {e}"))?;
        if read == 0 {
            return Err("valkey closed without response".to_string());
        }
        if response[0] == b'-' {
            return Err(format!(
                "valkey error: {}",
                String::from_utf8_lossy(&response[..read]).trim()
            ));
        }
        Ok(())
    }
}

/// Tier 3 radio DM spool sink writing the 180-byte binary frame + JSON sidecar.
#[derive(Debug)]
pub struct RadioSpoolSink {
    dir: PathBuf,
    sent: usize,
}

impl RadioSpoolSink {
    pub fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
            sent: 0,
        }
    }

    pub fn sent(&self) -> usize {
        self.sent
    }

    pub fn spool(&mut self, frame: &RadioFrame, event: &CanonicalEvent) -> Result<PathBuf, String> {
        std::fs::create_dir_all(&self.dir).map_err(|e| format!("radio spool mkdir failed: {e}"))?;
        let stem = format!("{}-{}", event.timestamp_unix_ms, event.event_id);
        let frame_path = self.dir.join(format!("{stem}.frame"));
        let meta_path = self.dir.join(format!("{stem}.json"));
        std::fs::write(&frame_path, frame.encode())
            .map_err(|e| format!("radio spool write failed: {e}"))?;
        let meta = serde_json::json!({
            "event_id": event.event_id,
            "topic": event.topic.as_str(),
            "event_type": event.event_type.as_str(),
            "severity": event.severity.as_str(),
            "policy_label": event.policy_label,
            "correlation_token": event.correlation_token,
            "idempotency_key": event.idempotency_key,
            "context_digest": event.context_digest,
            "evidence_digest": event.evidence_digest,
            "cvss": event.cvss,
            "action": frame.action_kind().map(|a| a.as_str()),
            "nonce": frame.nonce,
            "epoch_bucket": frame.epoch_bucket,
        });
        std::fs::write(
            &meta_path,
            serde_json::to_vec_pretty(&meta).unwrap_or_default(),
        )
        .map_err(|e| format!("radio spool metadata failed: {e}"))?;
        self.sent += 1;
        Ok(frame_path)
    }
}

/// Replays an append-only JSONL WAL file into canonical events.
pub fn replay_jsonl(path: &Path) -> Result<Vec<CanonicalEvent>, String> {
    let file =
        File::open(path).map_err(|e| format!("cannot open journal {}: {e}", path.display()))?;
    let reader = BufReader::new(file);
    let mut out = Vec::new();
    for (idx, line) in reader.lines().enumerate() {
        let line = line.map_err(|e| format!("journal read failed: {e}"))?;
        if line.trim().is_empty() {
            continue;
        }
        let event = serde_json::from_str::<CanonicalEvent>(&line)
            .map_err(|e| format!("journal line {} is invalid: {e}", idx + 1))?;
        out.push(event);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{uuid_v4, EventType, Severity, Source, Topic};
    use std::collections::BTreeMap;

    fn event() -> CanonicalEvent {
        CanonicalEvent {
            topic: Topic::Topic00,
            source: Source::PolicyGuard,
            event_id: uuid_v4(),
            timestamp_unix_ms: 1_700_000_000_000,
            requires_operator: false,
            event_type: EventType::GateRequest,
            severity: Severity::Info,
            metrics: BTreeMap::new(),
            context_digest: "a".repeat(64),
            evidence_digest: "b".repeat(64),
            policy_label: "policy-v1".to_string(),
            correlation_token: "corr-1".to_string(),
            cvss: None,
            idempotency_key: "c".repeat(64),
            idempotency_bucket: 5_666_666,
        }
    }

    #[test]
    fn file_sink_roundtrips_through_wal() {
        let dir = std::env::temp_dir().join(format!("telemetry-wal-{}", uuid_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("journal.jsonl");
        let mut sink = FileSink::open("wal", &path).unwrap();
        sink.dispatch(&event()).unwrap();
        sink.dispatch(&event()).unwrap();
        let replayed = replay_jsonl(&path).unwrap();
        assert_eq!(replayed.len(), 2);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn valkey_resp_and_radio_spool_work() {
        let command = ValkeySink::resp_command("telemetry", &event()).unwrap();
        let text = String::from_utf8_lossy(&command);
        assert!(text.starts_with("*6\r\n$4\r\nXADD\r\n"));

        let dir = std::env::temp_dir().join(format!("telemetry-radio-{}", uuid_v4()));
        let frame = RadioFrame::new(
            Topic::Topic03,
            42,
            [1u8; 16],
            crate::frame::RadioAction::NotifyOperator,
            7,
            b"payload",
        );
        let mut spool = RadioSpoolSink::new(&dir);
        let path = spool.spool(&frame, &event()).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 180);
        assert_eq!(spool.sent(), 1);
        std::fs::remove_dir_all(&dir).ok();
    }
}

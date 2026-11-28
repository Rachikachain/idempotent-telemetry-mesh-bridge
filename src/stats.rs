//! Exact nearest-rank latency and throughput accounting for pipeline stages.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Nearest-rank percentile of an ascending nanosecond sample slice.
pub fn percentile(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let rank = (p * sorted.len() as f64).ceil() as usize;
    let index = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[index]
}

#[derive(Debug, Default, Clone)]
pub struct LatencySamples {
    nanos: Vec<u64>,
}

impl LatencySamples {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&mut self, nanos: u64) {
        self.nanos.push(nanos);
    }

    pub fn len(&self) -> usize {
        self.nanos.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nanos.is_empty()
    }

    pub fn snapshot(&self) -> LatencySnapshot {
        let mut sorted = self.nanos.clone();
        sorted.sort_unstable();
        let total: u128 = sorted.iter().map(|n| *n as u128).sum();
        LatencySnapshot {
            count: sorted.len(),
            p50_ns: percentile(&sorted, 0.50),
            p90_ns: percentile(&sorted, 0.90),
            p99_ns: percentile(&sorted, 0.99),
            max_ns: sorted.last().copied().unwrap_or(0),
            mean_ns: if sorted.is_empty() {
                0
            } else {
                (total / sorted.len() as u128) as u64
            },
            total_ns: total as u64,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LatencySnapshot {
    pub count: usize,
    pub p50_ns: u64,
    pub p90_ns: u64,
    pub p99_ns: u64,
    pub max_ns: u64,
    pub mean_ns: u64,
    pub total_ns: u64,
}

impl LatencySnapshot {
    pub fn throughput_per_sec(&self) -> f64 {
        if self.total_ns == 0 {
            return 0.0;
        }
        self.count as f64 / (self.total_ns as f64 / 1e9)
    }
}

#[derive(Debug, Default, Clone)]
pub struct StageStats {
    stages: BTreeMap<String, LatencySamples>,
}

impl StageStats {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&mut self, stage: &str, nanos: u64) {
        self.stages
            .entry(stage.to_string())
            .or_default()
            .record(nanos);
    }

    pub fn snapshot(&self, stage: &str) -> Option<LatencySnapshot> {
        self.stages.get(stage).map(|s| s.snapshot())
    }

    pub fn snapshots(&self) -> BTreeMap<String, LatencySnapshot> {
        self.stages
            .iter()
            .map(|(name, samples)| (name.clone(), samples.snapshot()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nearest_rank_percentiles_and_snapshot() {
        let sorted = vec![1u64, 2, 3, 4, 5, 6, 7, 8, 9, 10];
        assert_eq!(percentile(&sorted, 0.5), 5);
        assert_eq!(percentile(&sorted, 0.9), 9);
        assert_eq!(percentile(&sorted, 0.99), 10);

        let mut samples = LatencySamples::new();
        for value in 1..=100u64 {
            samples.record(value);
        }
        let snap = samples.snapshot();
        assert_eq!(snap.count, 100);
        assert_eq!(snap.p50_ns, 50);
        assert!(snap.throughput_per_sec() > 0.0);
    }
}

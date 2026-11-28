# Idempotent Telemetry Mesh Bridge (Mantra Architecture)

[![License](https://img.shields.io/badge/License-Apache--2.0-green.svg)](LICENSE)

Standalone, zero-unsafe (`#![forbid(unsafe_code)]`) Rust reference implementation and benchmark suite accompanying the manuscript draft:

> **Axel Domingo Padilla Arriaga**, *"Mantra: Deterministic Line-Rate Telemetry Normalization and Idempotent Off-Grid Radio Mesh Escalation"* (November 2026).

## Architecture Overview

To bridge the six-order-of-magnitude rate impedance mismatch between host event buses ($10^3$–$10^5$ events/s) and encrypted Sub-GHz LoRa mesh links ($< 5\text{ kbps}$, $\approx 200\text{ B}$ MTU), every incoming telemetry record traverses six fail-closed stages:

```text
auth (HMAC-SHA256) -> bounds (12 topics, scalar caps, secret screen)
  -> disclosure (CVSS >= 9.0 embargo gate) -> normalize (canonical tuple + chained receipt)
  -> idempotency (SHA-256 over 300 s epoch bucket) -> dispatch (Tier 1 bus -> Tier 2 WAL -> Tier 3 180 B frame)
```

1. **12 Orthogonal Logical Topics (`topic/00`..`topic/11`):** Dense wire IDs `0..=11` with bounded scalar metrics (`MAX_METRICS = 32`), RFC-4122 UUIDv4 validation, and fail-closed credential prefix screening.
2. **Epoch-Bucketed Cryptographic Idempotency:**
   $$K_{\text{idem}}(s, id, \tau) = \text{SHA-256}\!\left(s \;\parallel\; id \;\parallel\; \left\lfloor \frac{\tau}{300} \right\rfloor\right), \qquad \lambda_{\text{out}} \le \frac{1}{300\text{ s}} = 3.33 \times 10^{-3}\text{ ev/s per signature}.$$
3. **Confidentiality-Preserving Disclosure Gate (`CVSS >= 9.0`):** Critical security advisories are sequestered locally into an isolated append-only store, suppressed from public sinks, and packed into 180-byte binary frames for encrypted operator escalation.
4. **Compact 180-Byte Binary Framing:** Fixed layout (`0x4D 0x54 0x01` header, flags, topic ID, 4-byte epoch bucket, 16-byte SHA-256 audit fingerprint, 2-byte action opcode, 8-byte challenge nonce, 145-byte TLV body) fitting within Sub-GHz LoRa PKI payload ceilings.

## Recorded Host Benchmark (`bench/mantra_bench.json`, 4-Core Linux x86_64)

100,000-event burst at 98.5% requested duplicate injection ratio (`98,499` duplicates suppressed, `1,501` unique accepted, `0` rejected; wall time `4.598 s`, sustained `21,750.89 events/s`):

| Pipeline Stage | $P_{50}$ ($\mu$s) | $P_{99}$ ($\mu$s) | Throughput |
|---|---:|---:|---:|
| HMAC Auth Gate | 0.186 | 0.260 | 5.24M ev/s |
| Disclosure Filter | 0.161 | 0.197 | 5.70M ev/s |
| Schema Bounds Check | 1.989 | 2.546 | 463,086 ev/s |
| Idempotency Dedup | 2.487 | 3.149 | 375,063 ev/s |
| Canonical Normalization | 32.395 | 60.490 | 28,899 ev/s |
| Downstream Dispatch ($n=1,501$) | 47.543 | 273.985 | 16,388 ev/s |

## Offline Verification & Benchmarking

```bash
# Run unit & integration test suite
cargo test

# Reproduce the 100,000-event burst benchmark locally
cargo run --release --bin mantra-bench -- --events 100000 --dup-ratio 0.985
```

## License

Apache License 2.0. See [LICENSE](LICENSE).

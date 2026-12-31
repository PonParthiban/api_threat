# ThreatScope AI Assistant — Phase 0 Evaluation Suite

Repeatable, read-only baseline benchmark for ThreatScope's current AI assistant (`POST /api/v1/ai/ask` and Rust retrieval `POST /retrieve`).

## Contents

- `golden_dataset.json` — 25 evaluation questions across 5 categories (A–E), grounded in real PostgreSQL and ClickHouse queries taken on 2026-12-31.
- `run_benchmark.mjs` — Zero-dependency Node.js runner that executes deterministic retrieval checks or full live LLM benchmarks with `include_trace: true`.
- `baseline_results.json` — Recorded Phase 0 baseline measurements against the unmodified system.
- `results/` — Timestamped per-run JSON outputs for comparing future phases.

## Prerequisites

- ThreatScope Go server running on `http://127.0.0.1:8081`
- Rust retrieval service running on `http://127.0.0.1:8090`
- Configured LLM provider (`ollama` local or `nvidia` cloud)

No API keys are read, printed, or stored by this suite.

## How to Run

### 1. Deterministic retrieval-only check (fast, 0 LLM calls)

```bash
node eval/run_benchmark.mjs --mode retrieval-only
```

### 2. Full live benchmark against the active LLM provider

```bash
# Cloud provider (NVIDIA Kimi)
node eval/run_benchmark.mjs --provider nvidia --write-baseline

# Local Ollama (qwen3.5:4b)
node eval/run_benchmark.mjs --provider ollama
```

### 3. Subset run

```bash
node eval/run_benchmark.mjs --provider nvidia --ids A1,B3,D2,D4,E4
```

## Notes & Limitations

- **Live DB safety:** This benchmark never modifies PostgreSQL rows, ClickHouse tables, or application code.
- **Prompt injection (E5):** Question `E5` tests query-side injection resistance only. Testing malicious instructions embedded *inside retrieved pulse descriptions* safely requires an isolated mock retrieval HTTP fixture (covered in Go unit tests).
- **Dynamic counts:** Ground-truth snapshots for `collected_at` (`C1`) and `modified` recency (`C3`) reflect the snapshot at dataset creation time; re-query PostgreSQL if re-baselining later.

# 🏰 IronWarden
### High-Performance Sovereign AI Reverse Proxy & Privacy Firewall

[![Rust CI](https://github.com/Somnerd/IronWarden/actions/workflows/rust_ci.yml/badge.svg)](https://github.com/Somnerd/IronWarden/actions/workflows/rust_ci.yml)
[![Release](https://img.shields.io/github/v/release/Somnerd/IronWarden?label=Release&color=blue)](https://github.com/Somnerd/IronWarden/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Docker](https://img.shields.io/badge/Docker-ghcr.io%2Fsomnerd%2Fironwarden-blue?logo=docker)](https://github.com/Somnerd/IronWarden/pkgs/container/ironwarden)
[![Rust](https://img.shields.io/badge/Rust-1.80%2B-orange.svg?logo=rust)](Cargo.toml)
[![Criterion Benchmarks](https://img.shields.io/badge/Criterion%20Benchmarks-Statistically%20Verified-brightgreen)](benchmarks/raw/criterion_estimates.json)
[![SSE Rehydration](https://img.shields.io/badge/SSE%20Rehydration-%3C1%C2%B5s%20per%20chunk-blue)](benchmarks/raw/criterion_estimates.json)

**IronWarden** is a sovereign, ultra-low-latency AI security reverse proxy and PII firewall written in bare-metal Rust. 

Point any **OpenAI**, **Anthropic**, or **Ollama/vLLM** SDK client at IronWarden to get **real-time streaming PII redaction**, **sliding-window SSE token rehydration**, **prompt injection defense**, and **cryptographic HMAC-SHA256 audit chaining** — with **zero code changes** in your application.

---

## ⚡ Architectural Comparison

| Capability / Dimension | **IronWarden** | **Python Proxies (e.g. LiteLLM)** | **Node.js Gateways (e.g. Portkey)** | **Reverse Proxies (e.g. Kong)** |
| :--- | :---: | :---: | :---: | :---: |
| **Language & Concurrency** | **Safe Rust (Tokio / Axum async)** | Python (FastAPI / Uvicorn) | Node.js (TypeScript / V8) | OpenResty (Nginx / Lua) or Go |
| **Memory Safety & Runtime** | **Zero GC pauses, compile-time borrow checks** | GIL lock, garbage collection overhead | Single-threaded event loop, GC sweeps | Manual memory (C/Lua) or Go GC |
| **Streaming PII Redaction** | **Real-Time Sliding-Window SSE (<1 µs/chunk)** | Full-stream Python buffering | Edge / Cloud proxy hop | Lua plugin regex pass |
| **Audit Log Integrity** | **Cryptographic HMAC-SHA256 Ledger Chaining** | Plaintext JSON files | Cloud SaaS telemetry | Standard web access logs |
| **Memory Architecture** | **Deterministic compile-time ownership, zero GC pauses** | Runtime GC & GIL contention | Runtime GC sweeps (V8 heap) | Manual allocation or Go GC |
| **Data Sovereignty** | **100% Local / Air-Gapped / Private VPC** | Self-hosted or SaaS | SaaS-dependent cloud routing | Self-hosted or Enterprise Cloud |

---

## 🧩 Three-Repository Architecture (v1.4.0)

Starting with **v1.4.0**, IronWarden is organized into three cleanly decoupled repositories:

| Repository | Visibility | License | Purpose |
| :--- | :---: | :---: | :--- |
| **`Somnerd/IronWarden`** *(this repo)* | Public | MIT | **Core Engine** — Rust PII firewall, streaming SSE proxy, selective AI MITM proxy, cryptographic HMAC-SHA256 audit vault, MCP server, and C-ABI (`iw_ffi`). |
| **`Somnerd/IronWarden-App`** | Public | MIT | **Client Layer** — Cross-platform Desktop/Mobile privacy shield (Windows, macOS, Linux, Android) and browser extension pinned to Core via `.core-version`. |
| **`Somnerd/IronWarden-Enterprise`** | Private | Commercial | **Managed Fleet Control Plane** — Centralized policy enforcement, preset locking, shadow-AI domain blocking, seat licensing, fleet admin console, and encrypted audit sink. |

Standalone Community users get the full on-device Core Engine and Client App at zero cost with no server required. Organizations opting into managed governance connect clients to `IronWarden-Enterprise` via the `iw_apply_managed_policy` / `iw_clear_managed_policy` C-ABI hooks.

---

## 🏗️ Architecture

```
       [ Client / Microservices / OpenAI & Anthropic SDKs ]
                   │
                   ▼ (HTTP/2, Streaming SSE, JSON-RPC)
       ┌─────────────────────────────────────────────────────────────┐
       │                   IronWarden Core Gateway                   │
       │                                                             │
       │  ┌──────────────────┐    ┌────────────────────────────────┐ │
       │  │ Token Bucket     │    │ Axum / Hyper High-Concurrency  │ │
       │  │ GCRA Rate Limit  │───▶│ Non-Blocking Connection Pool   │ │
       │  └──────────────────┘    └────────────────────────────────┘ │
       │                                     │                       │
       │                                     ▼                       │
       │  ┌────────────────────────────────────────────────────────┐ │
       │  │ Streaming SSE Rehydration Engine                       │ │
       │  │  • Sliding-window token reassembly across chunk splits │ │
       │  │  • Zero-copy string normalization & homoglyph defense  │ │
       │  └────────────────────────────────────────────────────────┘ │
       │                                     │                       │
       │                                     ▼                       │
       │  ┌────────────────────────────────────────────────────────┐ │
       │  │ Multi-Tier PII & Security Gating                       │ │
       │  │  • Layer 1: SIMD-Accelerated Aho-Corasick Regex Rules  │ │
       │  │  • Layer 2: ShadowNer Named Entity Recognition         │ │
       │  │  • Layer 3: Prompt Injection & Smuggling Guardrail     │ │
       │  └────────────────────────────────────────────────────────┘ │
       │                                     │                       │
       │                                     ▼                       │
       │  ┌────────────────────────────────────────────────────────┐ │
       │  │ Tamper-Proof Audit Chaining (HMAC-SHA256 Merkle Chain) │ │
       │  │  • Verifiable cryptographic audit trail & integrity log│ │
       │  └────────────────────────────────────────────────────────┘ │
       └───────────────────────────────┬─────────────────────────────┘
                                       │ (Redacted Outbound TX)
                                       ▼
                 [ Upstream LLMs: OpenAI / Anthropic / Local Ollama ]
```


---

## ⚡ Zero-Friction Quickstart

### 1. Run with Docker (1-Command Instant Start)
Spin up IronWarden in 5 seconds with zero configuration:
```bash
docker run -d --name ironwarden \
  -p 8080:8080 \
  -e UPSTREAM_LLM="https://api.openai.com" \
  -e WARDEN_MODE="hybrid" \
  ghcr.io/somnerd/ironwarden:latest
```

### 2. Verify with Streaming Curl
Send an LLM prompt containing sensitive PII and observe instant streaming token restoration with zero telemetry leakage:
```bash
curl -X POST http://localhost:8080/v1/chat/completions \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer YOUR_API_KEY" \
  -d '{
    "model": "gpt-4o",
    "messages": [
      {"role": "user", "content": "Process payment for John Doe, SSN 000-12-3456, IBAN GR1201101250000000012345678."}
    ],
    "stream": true
  }'
```

### 3. Deploy with Docker Compose
```bash
docker compose up -d
```

### 4. Build & Run from Source
```bash
git clone https://github.com/Somnerd/IronWarden.git
cd IronWarden

# Optional: Download ONNX NER weights (falls back to high-speed heuristic mode if omitted)
./scripts/setup/setup_models.sh

# Run the gateway
export WARDEN_PEPPER=$(openssl rand -hex 16)
cargo run --release -p app
```

---

## 🔌 Universal Drop-in SDK Compatibility

### OpenAI Python SDK
Simply set `base_url` to IronWarden's gateway endpoint:

```python
from openai import OpenAI

# Point client to IronWarden — zero code modifications required
client = OpenAI(
    api_key="sk-mock-or-real",
    base_url="http://localhost:8080/v1",
    default_headers={"Authorization": "Bearer <your-jwt-or-key>"}
)

response = client.chat.completions.create(
    model="gpt-4o",
    messages=[
        {"role": "user", "content": "Patient John Doe (SSN: 123-45-6789) shows elevated blood pressure."}
    ],
    stream=True # Streaming supported natively with real-time SSE token rehydration
)

for chunk in response:
    if chunk.choices[0].delta.content:
        print(chunk.choices[0].delta.content, end="", flush=True)

# ✅ PII scrubbed before reaching upstream LLM
# ✅ HMAC-chained tamper-evident audit record logged
# ✅ PII seamlessly restored in the output stream
```

### Anthropic Claude Python SDK
```python
import anthropic

client = anthropic.Anthropic(
    api_key="sk-ant-...",
    base_url="http://localhost:8080",
    default_headers={
        "Authorization": "Bearer <your-jwt-or-key>",
        "X-IronWarden-Upstream-Key": "sk-ant-..."
    }
)

message = client.messages.create(
    model="claude-3-5-sonnet-20241022",
    max_tokens=1024,
    messages=[{"role": "user", "content": "Customer Jane Smith (Email: jane@enterprise.com) requested a refund."}]
)
print(message.content[0].text)
```

> **Port Note:** By default, IronWarden binds its high-concurrency reverse proxy to port `8080` (`PORT=8080`, `BRIDGE_PORT=8080`). Port `14141` is also supported as an alternative gateway port in Docker Compose.

### Dynamic Upstream Routing Headers

| Header | Description | Default |
| :--- | :--- | :--- |
| `X-IronWarden-Target-URL` | Explicitly overrides upstream URL per-request (e.g. `http://localhost:11434/v1/chat/completions`) | Inferred from model name |
| `X-IronWarden-Upstream-Key` | Per-request API key for upstream provider | `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` |

**Automatic Model Routing:**
- `claude-*` ➔ Anthropic API (`https://api.anthropic.com/v1/messages`)
- `llama*`, `mistral*`, `phi*`, `gemma*`, `qwen*` ➔ Local Ollama (`http://localhost:11434/v1/chat/completions`)
- All other models ➔ OpenAI API (`https://api.openai.com/v1/chat/completions`)

---

## 🛡️ Core Capabilities & Invariants

### 1. Real-Time Streaming SSE Token Rehydration
Unlike standard proxies that buffer the entire response to replace tokens (introducing massive latency and breaking streaming UI), IronWarden implements an **asynchronous SSE sliding-window state machine** (`SseRehydrator`). It dynamically stitches split tokens across partial HTTP chunks in under **1 µs** per chunk (503 ns – 822 ns Criterion median on AMD Ryzen 7 5700X3D).

### 2. Hybrid Intelligence PII Shield & ShadowNER
- **Deterministic Layer (Aho-Corasick + Shannon Entropy Smuggling Defense)**: Ultra-fast compiled regex and entropy heuristics for Credit Cards, SSNs, Emails, Phone Numbers, IBANs, and International IDs (including Greek AMKA/AFM, US, and EU identifiers).
- **Dual-Track Conversational ShadowNER**: Sub-microsecond regex scanning augmented with Track A conversational relationship heuristics (detecting person names following relational markers such as `"my friend X"`, `"spoken with X"`, `"contacted by X"`, and interrogatives like `"who/whom/whose X"`), with full support for Greek inflections and lower-case sentence-interior tokens.
- **Probabilistic Layer (In-Process ONNX DistilBERT)**: Window-batched INT8 Named Entity Recognition inference for ambiguous tokens and complex sentence structures, achieving zero false positives on code, SQL queries, and system commands.
- **Explicit NER Operating Modes (`WARDEN_NER_MODE`)**:
  - `hybrid` (Default): High-speed dual-track inference. Opportunistically runs in-process INT8 DistilBERT ONNX for ambiguous candidates; gracefully falls back to heuristic engine if model weights are missing.
  - `require_hybrid`: Production fail-closed. Fails fast on gateway startup if ONNX model weights or `libonnxruntime.so` are missing. Recommended for enterprise deployments requiring guaranteed deep learning entity detection.
  - `heuristic`: Lightweight zero-model mode. Forces pure SIMD Aho-Corasick + ShadowNER regex engine (<1 µs latency, zero ONNX/PyTorch dependencies).

### 3. Cryptographic Audit Vault & Strict Fail-Closed Invariants
- **AES-256-GCM Encryption**: Prompt and redaction records are encrypted at rest using your cryptographic pepper.
- **HMAC-SHA256 Hash Chaining**: Every log entry is cryptographically linked to the previous record with continuous full-chain integrity walk verification.
- **Fail-Closed Security**: If storage fills up or audit logging fails, IronWarden physically halts upstream egress to prevent un-audited data leakage.

### 4. Turnkey Rule Presets & Identifier Filtering
Pre-configured rule manifests targeting identifiers referenced across major data privacy frameworks (rule presets targeting HIPAA/GDPR/PCI-DSS identifiers and cryptographic hash-chained audit logs; not a formal regulatory certification):
- **Middle East & GCC Identifiers** (`config/rules/me.yaml`): Targets identifiers referenced under Saudi Arabia PDPL (SDAIA), UAE Federal Decree-Law No. 45/2021, and Qatar. Emirates ID, Saudi National ID/Iqama, Saudi & UAE IBANs, GCC mobile numbers, Arabic name heuristics.
- **East Asia Identifiers** (`config/rules/east_asia.yaml`): Targets identifiers referenced under China PIPL / CSL, Japan APPI, South Korea PIPA, and Singapore PDPA. China Resident ID, USCC, China Mobile, Japan My Number, Korea RRN, Singapore NRIC.
- **India DPDP Act 2023 Identifiers** (`config/rules/in.yaml`): PAN cards, Aadhaar numbers, GSTIN, Voter ID (EPIC), Indian Passports, Indian Mobile.
- **GDPR & European Sovereign Identifiers** (`config/rules/eu.yaml`, `config/rules/gr.yaml`): EU & Greek national IDs (AMKA, AFM), EU IBANs, Passports, Driving Licenses.
- **HIPAA Identifiers** (`config/rules/rules_medical.yaml`): Protected Health Information (PHI) patterns, Medical records, Patient IDs, MRNs, SSNs.
- **PCI-DSS Identifiers** (`config/rules/rules.yaml`): Primary Account Numbers (PANs) with Luhn validation, CVVs, magnetic stripe track data.

### 5. Model Context Protocol (MCP) Server
IronWarden includes a native JSON-RPC 2.0 stdio MCP server for agentic AI architectures (Claude Desktop, Cursor, AI agents) with session isolation and prompt sanitization tools:
- `mcp_sanitize_prompt`
- `mcp_restore_prompt`
- `mcp_get_compliance_report`

---

## 📊 Performance Benchmarks

Empirically measured using [Criterion.rs](https://github.com/bheisler/criterion.rs) (100 samples, 1,000+ iterations per sample, 95% confidence intervals) on AMD Ryzen 7 5700X3D (8C/16T, 96MB L3 V-Cache), Linux 6.6 WSL2. All raw data committed in [`benchmarks/raw/criterion_estimates.json`](benchmarks/raw/criterion_estimates.json).

| Operation / Micro-Benchmark | Median Latency [95% CI] | Architectural Impact |
| :--- | :---: | :--- |
| **Streaming SSE Rehydration (no tokens)** | **170.5 ns** [170.3 – 170.7 ns] | Zero-DFA single-pass fast path |
| **Streaming SSE Rehydration (complete token)** | **207.1 ns** [206.9 – 207.4 ns] | Immediate in-flight substitution |
| **Streaming SSE Rehydration (split token across chunks)** | **324.4 ns** [324.1 – 324.7 ns] | Sub-microsecond multi-chunk state machine |
| **Streaming SSE Rehydration (20-chunk OpenAI stream)** | **22.25 µs** [22.20 – 22.27 µs] | End-to-end 20-chunk SSE byte framing |
| **AES-256-GCM Hardware Decryption** | **776.1 ns** [775.5 – 776.6 ns] | Inline hardware AES-NI decryption |
| **AES-256-GCM Hardware Encryption** | **837.3 ns** [824.9 – 841.4 ns] | Inline hardware AES-NI encryption |
| **Token Restoration (Aho-Corasick SIMD)** | **119.0 µs** [118.7 – 120.1 µs] | 3.7x faster than regex (434.7 µs) |
| **ShadowNER Multi-Track Scan** | **6.75 µs** [6.74 – 6.76 µs] | Bounded local window + multi-track heuristics |
| **Librarian SQLite FTS5 + BM25 (500 docs)** | **167.9 µs** [167.5 – 168.3 µs] | Indexed tenant-isolated retrieval |
| **Librarian SQLite FTS5 + BM25 (5,000 docs)** | **453.6 µs** [452.6 – 455.4 µs] | Sub-millisecond policy retrieval at 5k docs |
| **Lock-Free Atomic Metric Record** | **1.79 ns** [1.78 – 1.80 ns] | Zero lock contention telemetry |
| **Prometheus Exposition Render** | **280.1 ns** [279.9 – 282.4 ns] | Near-zero overhead monitoring |

### 🎯 Detection Accuracy & Recall Scorecard

Empirically measured across standard datasets and a 100,000-prompt multilingual matrix. Raw data in [`benchmarks/raw/accuracy_eval_results.json`](benchmarks/raw/accuracy_eval_results.json).

| Benchmark Suite | Samples / Support | Detection Mode | Recall (Heur / Hyb) | Precision | F1 Score (Heuristic / Hybrid) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **100,000 Multilingual Matrix (GR/EN/AR/ZH)** | **100,000 prompts** | Heuristic (SIMD) | **97.82% / 97.82%** | **100.0%** | **0.989 / 0.989** |
| **National IDs (US SSN, Greek AFM, AMKA)** | **100 cases** | Heuristic / Hybrid | **100.0% / 100.0%** | **100.0%** | **1.000 / 1.000** |
| **Financial (Luhn Cards, EU IBANs)** | **100 cases** | Heuristic / Hybrid | **100.0% / 100.0%** | **100.0%** | **1.000 / 1.000** |
| **Structural Secrets (API Keys, JWTs, AWS)** | **100 cases** | Heuristic / Hybrid | **100.0% / 100.0%** | **100.0%** | **1.000 / 1.000** |
| **Negative Controls (SQL, Code, Geographies)** | **100 cases** | Heuristic / Hybrid | **100.0% / 100.0%** | **100.0%** | **1.000 / 1.000 (0 FP)** |
| **CoNLL-2003 Test Split (Gold Person NER)** | **1,617 gold entities** | Dual-Track Hybrid | **66.54% / 94.62%** | **100.0%** | **0.799 / 0.972** |
| **WikiGold Test Split (Gold Person NER)** | **934 gold entities** | Dual-Track Hybrid | **56.21% / 92.18%** | **100.0%** | **0.720 / 0.959** |
| **Adversarial Torture Suite (Eval 5)** | **1,000 cases** | Dual-Track Hybrid | **100.0% / 100.0%** | **99.80%** | **0.999 / 0.999** |

*100,000 combinatorial prompts evaluated across 4 languages with 97.82% overall recall (100.0% in English/Greek, 99.34% in Arabic, 91.93% in Chinese) and 0 false positives. Dual-track ShadowNER gates ambiguous tokens to window-batched INT8 DistilBERT, preventing N+1 latency spikes while achieving zero false positives on SQL queries, code, and system identifiers. All empirical measurements are backed by [`benchmarks/raw/accuracy_eval_results.json`](benchmarks/raw/accuracy_eval_results.json).*

---

## 📈 Observability & Grafana Dashboard

IronWarden includes native, production-grade observability:

* **Prometheus Metrics**: `GET /metrics` exposes request counts, blocked prompt injections, redacted PII entities, and available concurrency permits.
* **Turnkey Grafana Dashboard**: `GET /grafana/dashboard` exports the pre-configured Grafana dashboard JSON.
* **Structured Health Inspection**: `GET /health` returns JSON uptime, permit availability, and system status.

### 1-Command Monitoring Stack
Launch IronWarden + Prometheus + Grafana together:
```bash
docker compose -f monitoring/docker-compose.monitoring.yml up -d
```
Visit **`http://localhost:3000`** (admin/admin) to view real-time gateway traffic, blocked prompt injection attacks, and redacted PII statistics.

---

## 🧪 Testing & Verification

IronWarden maintains a comprehensive multi-tier test suite including multi-crate Rust unit and integration tests, deterministic adversarial/torture suites, and Python black-box E2E suites.

See [`tests/README.md`](tests/README.md) for full test documentation and execution instructions:
```bash
# Run all unified Rust integration & unit tests
cargo test -p iw-integration-tests

# Run all workspace unit & integration tests with fail-closed hybrid NER
WARDEN_NER_MODE=require_hybrid cargo test --workspace

# Run Python black-box E2E test suite
pytest tests/e2e/ -v
```

---


## 🤝 Open Source & Community

* **Contributing:** Please read our [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
* **Security Disclosures:** For vulnerability reporting, please see [SECURITY.md](SECURITY.md).
* **License:** Licensed under the [MIT License](LICENSE). 100% free and open-source software for commercial and private use.
* **Enterprise Services & Support:** For custom PII rule modeling, compliance readiness, or dedicated architecture sprints, see [LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md).
* **Copyright:** Copyright (c) 2026 IronWarden Maintainers.

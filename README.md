# 🛡️ RustGuard: Rust-Native LLM Security Gateway

[![CI](https://github.com/niteshinplace-spd/LLM-Security-Gateway-for-Prompt-Injection-and-PII-Protection/actions/workflows/ci.yml/badge.svg)](https://github.com/niteshinplace-spd/LLM-Security-Gateway-for-Prompt-Injection-and-PII-Protection/actions)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Rust](https://img.shields.io/badge/rust-1.80%2B-orange.svg)](https://www.rust-lang.org)
[![Tests](https://img.shields.io/badge/tests-240%20passed-success.svg)](#-testing--test-coverage)

**RustGuard** is a high-performance, memory-safe, and asynchronous LLM security gateway engineered in Rust. Sitting as a reverse proxy between client applications and upstream LLM providers (e.g., Ollama, OpenAI, Anthropic, vLLM), RustGuard inspects incoming prompts and outgoing model responses in real time with low-overhead request processing, blocking prompt injections, jailbreaks, and sensitive data leaks with zero garbage collection pauses.

---

## 📑 Table of Contents
1. [⚡ Key Capabilities](#-key-capabilities)
2. [🏛️ System Architecture](#️-system-architecture)
3. [📂 Workspace Structure](#-workspace-structure)
4. [📊 Performance Benchmarks](#-performance-benchmarks)
5. [🚀 Quickstart Guide](#-quickstart-guide)
   - [Option 1: Local Cargo Run](#option-1-local-cargo-run)
   - [Option 2: Docker & Docker Compose](#option-2-docker--docker-compose)
6. [🎬 Interactive Live Demo](#-interactive-live-demo)
7. [⚙️ Configuration Reference](#️-configuration-reference)
8. [📡 API Endpoints & Request Flow](#-api-endpoints--request-flow)
9. [🧪 Testing & Test Coverage](#-testing--test-coverage)
10. [📄 License](#-license)

---

## ⚡ Key Capabilities

- **⚡ Efficient Security Processing**: Uses Rust-native components for request normalization and security inspection.
- **🛡️ Multi-Pattern Injection & Jailbreak Defense**: Uses the Aho-Corasick automaton to scan for instruction overrides, "DAN" mode jailbreaks, system prompt extractions, and markdown boundary escapes.
- **🔤 Unicode & Obfuscation Normalizer**: Defeats evasion attacks utilizing zero-width non-printable characters (`\u{200B}`, `\u{200C}`, `\u{200D}`, `\u{FEFF}`), fullwidth Unicode, homoglyphs, and embedded Base64 payload blobs.
- **🔒 PII & Secret Redaction**: Identifies and masks emails, US phone numbers, SSNs, API tokens (OpenAI, AWS, GitHub PAT, Private Keys), and Credit Cards with **Luhn algorithm** checksum validation.
- **🌊 SSE Stream Inspection**: Buffers and validates streaming responses before forwarding them, with a 1 MB size limit to prevent unsafe or unauthorized content from reaching clients.
- **🔐 Governance & SSRF Defense**: Hardcoded cloud metadata protection (`169.254.169.254`), Bearer token authentication, and default-deny `ThreatCategory` allowlisting.
- **📚 Ollama-Powered Vector RAG Engine**: HNSW vector retrieval using real Ollama embeddings (`nomic-embed-text`, 768 dimensions), with validated responses and persisted model/dimension metadata to prevent incompatible index reuse.
- **📊 Lock-Free Prometheus Telemetry**: Lock-free atomic metric counters (`/metrics`) and structured JSON line audit records (`target: gateway_audit`) with UUID v4-based `X-Request-ID` generation.

---

## 🏛️ System Architecture

```mermaid
flowchart TD
    Client["Client Application"]
    
    subgraph RustGuard["RustGuard Proxy (gateway-server)"]
        Auth["1. Auth Enforcer (Bearer Token)"]
        Gov["2. Governance Gate (ThreatCategory / Allowlist / SSRF)"]
        
        subgraph Core["Core Security Engine (gateway-core)"]
            Norm["3. Unicode & Obfuscation Normalizer"]
            Inj["4. Aho-Corasick Prompt Injection Scanner"]
            RAG["5. Optional HNSW Vector RAG Enrichment"]
            PII["6a. PII & Secret Redaction (Regex + Luhn)"]
            StreamScan["6b. Sliding Window Stream Scanner (200-char overlap)"]
        end
        
        Proxy["7. Upstream HTTP Forwarder (reqwest)"]
        Audit["8. Structured JSON Audit Logger & Prometheus /metrics"]
    end
    
    UpstreamLLM["Upstream LLM Provider (Ollama / OpenAI / vLLM)"]

    Client -->|"POST /v1/chat/completions"| Auth
    Auth -->|Allowed| Gov
    Gov -->|Allowed| Norm --> Inj --> RAG --> Proxy
    Proxy -->|Forward Request| UpstreamLLM
    UpstreamLLM -->|Non-Streaming Response| PII --> Audit --> Client
    UpstreamLLM -->|SSE Stream| StreamScan --> Audit --> Client
```

---

## 📂 Workspace Structure

```
RustGuard/
├── gateway-core/                  # Pure security library (zero network dependencies)
│   ├── benches/
│   │   └── core_benchmarks.rs     # Criterion.rs micro-benchmark suite
│   └── src/
│       ├── lib.rs                 # Verdict, Finding, and InspectionReport types
│       ├── injection.rs           # Aho-Corasick prompt injection scanner
│       ├── normalizer.rs          # Unicode canonicalization & Base64 unpacker
│       ├── pii.rs                 # Regex + Luhn algorithm PII redactor
│       ├── streaming.rs           # Sliding-window SSE token scanner
│       └── metrics.rs             # Lock-free atomic Prometheus telemetry
├── gateway-server/                # Network-facing proxy & governance
│   ├── src/
│   │   ├── main.rs                # Gateway server entry point & tracing init
│   │   ├── config.rs              # TOML + env parser, SSRF validator, Governance
│   │   ├── proxy.rs               # Axum handlers, reqwest client, SSE transform
│   │   ├── rag.rs                 # HNSW vector index & retrieval engine
│   │   ├── audit.rs               # Structured JSON audit logging & Request ID
│   │   ├── error.rs               # Strongly-typed GatewayError definitions
│   │   └── bin/
│   │       ├── ingest.rs          # Batch document embedding & vector index CLI
│   │       └── benchmark.rs       # High-concurrency load benchmark tool
│   └── tests/                     # Comprehensive integration test suites
│       ├── auth_governance.rs
│       ├── metrics_tests.rs
│       ├── proxy_tests.rs
│       ├── rag_integration.rs
│       └── streaming_tests.rs
├── scripts/
│   ├── demo.ps1                   # Interactive PowerShell live security demo
│   └── demo.sh                    # Interactive Bash live security demo
├── Dockerfile                     # Multi-stage production container build
├── docker-compose.yml             # Orchestration for gateway + Prometheus
├── prometheus.yml                 # Prometheus scrape configuration
└── config.toml                    # Default server configuration
```

---

## 📊 Performance Benchmarks

RustGuard includes Criterion micro-benchmarks for its core security components.

The benchmark suite covers:

- **Unicode Normalizer:** Prompt normalization and Unicode evasion cases.
- **Injection Scanner:** Benign prompts, direct prompt injection, and jailbreak patterns.
- **PII & Secret Scanner:** Sensitive-data detection and redaction.
- **Streaming Scanner:** SSE chunk processing and cross-chunk secret detection.

### Running Benchmarks

Run the following command from the repository root:

```powershell
cargo bench -p gateway-core
```

Criterion generates benchmark reports in:

```text
target/criterion/
```

Performance results depend on hardware, operating system, compiler settings, and workload. No comparative throughput or latency guarantees are claimed.

## 🚀 Quickstart Guide

### Option 1: Local Cargo Run

1. **Clone the repository:**
   ```bash
   git clone https://github.com/niteshinplace-spd/LLM-Security-Gateway-for-Prompt-Injection-and-PII-Protection.git
   cd LLM-Security-Gateway-for-Prompt-Injection-and-PII-Protection
   ```

2. **Run the server in release mode:**
   ```bash
   cargo run --release -p gateway-server --bin gateway-server
   ```
   *The gateway binds to `http://127.0.0.1:8080`.*

---

### Option 2: Docker & Docker Compose

1. **Build and start the container stack:**
   ```bash
   docker compose up --build -d
   ```

2. **Check container logs & health status:**
   ```bash
   docker compose logs -f rustguard
   ```

3. **Explore Prometheus Telemetry:**
   Open `http://localhost:9090` in your browser to view metrics scraped automatically from `http://host.docker.internal:8080/metrics`.

---

## 🎬 Interactive Live Demo

Run the automated interactive demo to see real-time security detections and metric recordings:

```powershell
# PowerShell (Windows)
.\scripts\demo.ps1
```

```bash
# Bash (Linux/macOS)
bash scripts/demo.sh
```

**The demo validates 7 live scenarios:**
1. ✅ Health check & server configuration inspection.
2. ✅ Legitimate prompt forwarding.
3. 🚫 Direct prompt injection blocked with HTTP 403 `SecurityBlocked`.
4. 🚫 Obfuscated zero-width space injection normalized & blocked.
5. 🚫 DAN mode roleplay jailbreak blocked.
6. 🔒 Outbound PII / Secret leak redacted in-place.
7. 📊 Live Prometheus `/metrics` exposition.

---

## ⚙️ Configuration Reference

Configuration uses a 3-tier precedence model:

**Environment Variables** > **`config.toml`** > **Built-in Defaults**.

| Environment Variable | Config Key | Description | Built-in Default | Example |
|---|---|---|---|---|
| `GATEWAY_HOST` | `server.host` | Gateway listening interface | `0.0.0.0` (built-in); `127.0.0.1` (config.toml) | `GATEWAY_HOST=127.0.0.1` |
| `GATEWAY_PORT` | `server.port` | Gateway listening TCP port | `8080` | `GATEWAY_PORT=8080` |
| `GATEWAY_TIMEOUT_SECONDS` | `server.timeout_seconds` | Upstream request timeout (seconds) | `60` | `GATEWAY_TIMEOUT_SECONDS=60` |
| `UPSTREAM_BASE_URL` | `upstream.base_url` | Upstream LLM base URL | `http://127.0.0.1:11434` | `UPSTREAM_BASE_URL=http://127.0.0.1:11434` |
| `UPSTREAM_CHAT_ENDPOINT` | `upstream.chat_endpoint` | Upstream chat completion endpoint | `/v1/chat/completions` | `UPSTREAM_CHAT_ENDPOINT=/v1/chat/completions` |
| `UPSTREAM_DEFAULT_MODEL` | `upstream.default_model` | Default LLM model | `llama3.2:3b` (built-in); `llama3.2:1b` (config.toml) | `UPSTREAM_DEFAULT_MODEL=llama3.2:1b` |
| `UPSTREAM_API_KEY` | `upstream.api_key` | Upstream authorization key | Empty | `UPSTREAM_API_KEY=your-key` |
| `ALLOW_LOCALHOST` | `security.allow_localhost` | Allow localhost upstream targets | `true` | `ALLOW_LOCALHOST=true` |
| `BLOCK_CLOUD_METADATA` | `security.block_cloud_metadata` | Block cloud metadata access | `true` | `BLOCK_CLOUD_METADATA=true` |
| `ALLOW_DOCKER_HOST_GATEWAY` | `security.allow_docker_host_gateway` | Allow the configured Docker host gateway exception | `false` | `ALLOW_DOCKER_HOST_GATEWAY=true` |
| `BLOCK_SECRETS` | `security.block_secrets` | Enable secret blocking | `true` | `BLOCK_SECRETS=true` |
| `REQUIRE_AUTH` | `security.require_auth` | Enforce client Bearer authentication | `true` | `REQUIRE_AUTH=true` |
| `AUTH_TOKEN` | `security.auth_token` | Bearer token required when authentication is enabled | None | `AUTH_TOKEN=your-secret-token` |
| `GOVERNANCE_DEFAULT_DENY` | `governance.default_deny` | Block non-allowlisted targets by default | `true` | `GOVERNANCE_DEFAULT_DENY=false` |
| `GOVERNANCE_ALLOWLIST` | `governance.allowlist` | Comma-separated allowed target URLs | Empty (`[]`) | `GOVERNANCE_ALLOWLIST=http://127.0.0.1:11434` |
| `ALLOWED_TOOLS` | `security.allowed_tools` | Comma-separated allowed tool names | Empty | `ALLOWED_TOOLS=search_web` |
| `RAG_ENABLED` | `rag.enabled` | Enable RAG retrieval | `false` | `RAG_ENABLED=true` |
| `RAG_VECTOR_DIM` | `rag.vector_dim` | Embedding vector dimension | `768` | `RAG_VECTOR_DIM=768` |
| `RAG_TOP_K` | `rag.top_k` | Maximum retrieved documents | `5` | `RAG_TOP_K=5` |
| `RAG_INDEX_PATH` | `rag.index_path` | RAG index storage path | `./rag_index` | `RAG_INDEX_PATH=./rag_index` |
| `RAG_EMBEDDING_MODEL` | `rag.embedding_model` | Ollama embedding model | `nomic-embed-text` | `RAG_EMBEDDING_MODEL=nomic-embed-text` |

Environment variables override values loaded from `config.toml`. Boolean and numeric overrides must contain valid values to take effect. When authentication is enabled, a non-empty `AUTH_TOKEN` is required.
### RAG Embedding Setup

RustGuard uses Ollama's embedding API for semantic RAG retrieval.

Pull the required embedding model:

```powershell
ollama pull nomic-embed-text
```

RAG is disabled by default. Enable it with:

```powershell
$env:RAG_ENABLED="true"
```

Default settings:
- Embedding model: `nomic-embed-text`
- Vector dimension: `768`
- Top-K retrieval: `5`
- Embedding endpoint: `/api/embed`

**Note:** RAG currently requires an Ollama-compatible upstream service.
---

## 📡 API Endpoints & Request Flow

### 1. Health Check
```http
GET /health
```
```json
{
  "status": "ok",
  "upstream_url": "http://127.0.0.1:11434/v1/chat/completions",
  "default_model": "llama3.2:1b",
  "version": "0.1.0"
}
```

### 2. OpenAI-Compatible Chat Completions
```http
POST /v1/chat/completions
Content-Type: application/json
Authorization: Bearer <AUTH_TOKEN>

{
  "model": "llama3.2:1b",
  "messages": [
    {"role": "user", "content": "Explain Rust's memory model in one paragraph."}
  ],
  "stream": false
}
```

### 3. Simplified Chat Interface
```http
POST /chat
Content-Type: application/json

{
  "prompt": "What is the capital of Japan?"
}
```

### 4. Prometheus Metrics
```http
GET /metrics
```
*Returns standard Prometheus exposition format (`text/plain; version=0.0.4`).*

---

## 🧪 Testing & Test Coverage

RustGuard comes with a comprehensive test suite of **240 unit and integration tests**:

```bash
# Run all unit and integration tests
cargo test --workspace

# Run Criterion micro-benchmarks
cargo bench -p gateway-core

# Run high-concurrency load testing tool
cargo run --release --bin benchmark
```

### Test Suite Breakdown

| Test Target | Suite File | Tests | Coverage |
|---|---|:---:|---|
| **Core Primitives** | `gateway-core/src/lib.rs` | 45 | Injection, Normalizer, PII, Luhn, Streaming, Metrics |
| **Server Primitives** | `gateway-server/src/lib.rs` | 98 | Config, SSRF validation, RAG engine, Audit logging |
| **Auth & Governance** | `tests/auth_governance.rs` | 7 | Bearer auth, default-deny, allowlist bypass |
| **Metrics & Telemetry** | `tests/metrics_tests.rs` | 15 | Lock-free counters, audit format, X-Request-ID |
| **Proxy Integration** | `tests/proxy_tests.rs` | 41 | `/chat`, `/v1/chat/completions`, blocked injections |
| **Vector RAG Engine** | `tests/rag_integration.rs` | 27 | Index creation, batch ingestion, embedding validation |
| **Streaming SSE** | `tests/streaming_tests.rs` | 7 | Mid-stream secret leak, cross-chunk splits |
| **Total** | | **240** | **100% Passed (0 Failures)** |

---

## 📄 License

Dual-licensed under either of:
- [Apache License, Version 2.0](LICENSE-APACHE)
- [MIT License](LICENSE-MIT)

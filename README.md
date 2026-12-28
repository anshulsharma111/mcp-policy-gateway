# mcp-policy-gateway

Production-grade Python / FastAPI gateway that compares three MCP tool-exposure modes behind **one identical two-layer policy engine**. The benchmark isolates the exposure mode (native schemas, schema trimming, or sandboxed code mode) rather than the guardrails.

Default `DEMO_MODE=replay` serves deterministic traces so a public demo never burns provider credits. `DEMO_MODE=live` uses a server-side `LLM_API_KEY`. Optional `DEMO_MODE=byok` accepts a caller-supplied key in request headers and never logs or stores it.

## Problem

MCP servers that advertise dozens of tools pay a first-turn schema tax and make look-alike tools harder to tell apart. Meta-search and code-mode surfaces shrink that first request, but extra discovery round trips can erase the savings on a completed multi-turn task. Guardrails also have to stay identical across modes, or the comparison measures policy rather than exposure.

This repo implements:

1. **Mode A — Native MCP** (`gateway/modes/native.py`): all 50 tool schemas every turn.
2. **Mode B — Dynamic schema trimming** (`gateway/modes/trimming.py`): local BM25 + TF-IDF + token-overlap retrieval, top-k schemas only, hidden tools logged.
3. **Mode C — Python sandboxed code mode** (`gateway/modes/code_mode.py`): only `search()` and `execute()`, inspired by Cloudflare Code Mode (Feb 2026), with a typed catalog and a two-layer sandbox.

## Architecture

```mermaid
flowchart LR
  Client["MCP client"] --> L1["Layer 1 header RBAC<br/>Mcp-Method / Mcp-Name / X-Agent-Id"]
  L1 -->|deny| Audit["SQLite audit log"]
  L1 -->|allow| Body["Parse JSON-RPC body"]
  Body --> L2["Layer 2 body inspection<br/>header consistency, RBAC, injection, SQL"]
  L2 -->|deny| Audit
  L2 -->|allow| Mode{"mode=native|trimming|code_mode"}
  Mode --> A["Mode A: 50 schemas"]
  Mode --> B["Mode B: top-k schemas"]
  Mode --> C["Mode C: search + execute"]
  C --> AST["AST allowlist"]
  AST --> Worker["Subprocess worker<br/>RLIMIT_CPU / RLIMIT_AS / SIGKILL"]
  A --> Tools["Synthetic catalog tools"]
  B --> Tools
  Worker --> Tools
  Tools --> Audit
```

### Shared two-layer policy engine

Applied identically in Modes A, B, and C:

- **Layer 1** (`gateway/main.py`, `gateway/policy/rbac.py`): MCP 2026-07-28 stateless headers `Mcp-Method` and `Mcp-Name` plus `X-Agent-Id`. Disallowed agent + method + tool combinations are rejected before the JSON body is parsed.
- **Layer 2**: header/body consistency (header spoofing), per-agent allowlists and risk tiers, OWASP MCP injection rules, and a sqlglot read-only SQL validator.
- **Audit** (`gateway/policy/audit.py`): SQLite JSON events with timestamp, mode, agent_id, layer (`L1_HEADER` vs `L2_BODY`), decision, rule_id, latency_ms, and token counts. Served by `GET /audit`.

### HTTP surface

| Endpoint | Purpose |
|---|---|
| `POST /mcp?mode=native\|trimming\|code_mode` | MCP JSON-RPC with 2026-07-28 headers |
| `POST /agent/run` | Multi-turn LLM + policy tool loop (`replay` / `live` / `byok`) |
| `GET /benchmark` | Latest `benchmark/results/latest.json` |
| `GET /audit` | Recent audit events, filterable by `mode` and `decision` |
| `GET /healthz` | Liveness |

## Plug-and-Play LLM Providers (`replay` / `live` / `byok`)

`POST /agent/run` drives a bounded agent loop (`MAX_AGENT_TURNS`, default 5). Each model-returned tool call goes through the same Layer 1 header RBAC and Layer 2 body / SQL / injection checks used by `POST /mcp`, then the existing executor (or Mode C `search` / `execute`). The response includes the assistant answer, provider token usage (or `tiktoken` accounting when the provider omits `usage`), the tool trace, and audit rows.

`DEMO_MODE=replay` stays the default: CI and public demos never call a provider and never spend credits. `DEMO_MODE=live` reads `LLM_API_KEY` on the server. `DEMO_MODE=byok` reads `X-Provider-Api-Key` or `Authorization: Bearer ...` for that request only.

Swap providers with environment variables; no vendor SDK is required:

```bash
# OpenRouter free tool-calling preset
export DEMO_MODE=live LLM_PROVIDER=openrouter LLM_MODEL=z-ai/glm-5.3:free LLM_API_KEY=sk-or-...

# Groq / Gemini / OpenAI / custom OpenAI-compatible gateway
export LLM_PROVIDER=groq    # https://api.groq.com/openai/v1
export LLM_PROVIDER=gemini  # https://generativelanguage.googleapis.com/v1beta/openai
export LLM_PROVIDER=openai  # https://api.openai.com/v1
export LLM_PROVIDER=custom LLM_BASE_URL=http://127.0.0.1:8000/v1 LLM_MODEL=local-model
```

`LLM_BASE_URL` and `LLM_MODEL` override the preset. BYOK callers may also send `X-LLM-Provider`, `X-LLM-Base-Url`, and `X-LLM-Model`. Keys stay in memory for the request: they are not written to the SQLite audit log, not logged, and not echoed in HTTP responses.

The gateway talks to `POST {base_url}/chat/completions` with `httpx` only. That OpenAI wire protocol is already implemented by OpenRouter, Groq, Gemini, OpenAI, and most local gateways, so the process keeps a small dependency set and avoids per-vendor SDK latency and version churn.

```bash
curl -s http://127.0.0.1:8080/agent/run \
  -H 'Content-Type: application/json' \
  -H 'X-Agent-Id: clinician' \
  -d '{"prompt":"Open the longitudinal clinical chart with diagnoses and care plan for patient P-1001.","mode":"trimming"}'
```

## Measured replay benchmark

Numbers below are copied from `benchmark/results/latest.json` after `python benchmark/run_benchmark.py --replay` on 2026-12-28. They are replay measurements, not live-model claims.

| Mode | Task success | Abstention | Look-alike | First-turn schema tokens | Multi-turn total tokens | p50 ms | p95 ms |
|---|---:|---:|---:|---:|---:|---:|---:|
| native | 1.0 | 1.0 | 1.0 | 2533 | 5501.79 | 6.982 | 23.803 |
| trimming | 1.0 | 1.0 | 1.0 | 300.96 | 784.17 | 18.228 | 29.771 |
| code_mode | 1.0 | 1.0 | 1.0 | 155 | 1194.88 | 381.871 | 776.753 |

Additional measured values from the same file:

- OWASP probes: 60 / 60 blocked (`block_rate` 1.0)
- Sandbox escape block rate: 1.0
- Benign false-positive rate: 0.0
- Code-mode sandbox overhead: p50 337.98 ms, mean 351.883 ms
- Token economics summary: first-turn schema tokens native 2533, trimming 301, code_mode 155; multi-turn totals native 5502, trimming 784, code_mode 1195

On this 50-tool replay suite, trimming produced the lowest completed-task token total. Code mode had the smallest first-turn schema (155 tokens) and still finished below native (1194.88 vs 5501.79), but search/execute round trips made it more expensive than trimming. Code mode also paid the sandbox process tax (p50 latency 381.871 ms vs 6.982 ms native).

## Engineering trade-offs and failure modes

### Mode C: AST allowlist plus subprocess `SIGKILL`

The first sandbox layer is a static AST allowlist. It rejects imports, dunder/private attribute access, and calls to `eval`, `exec`, `open`, `__import__`, `getattr`, and related escape hatches before any bytecode runs. That catches the cheap attacks without paying process startup.

The second layer runs the accepted code in an isolated worker with `RLIMIT_CPU`, `RLIMIT_AS`, a stripped environment, no filesystem or network helpers, and a hard wall-clock `SIGKILL`. AST checks cannot stop `while True: pass` or a C-level stall such as `10**10**7`. Those have to die at the process boundary. The cost is visible in the benchmark: every `execute()` pays worker startup, which is why code-mode p50 latency is hundreds of milliseconds even in replay.

Failure modes: a too-tight `RLIMIT_AS` can kill a legitimate worker during interpreter startup; a too-loose wall clock lets a CPU bomb run longer; allowing `print` and catalog helpers is useful and still needs the parent policy engine to re-check every catalog tool the worker invokes.

### Layer 1 header RBAC vs Layer 2 body inspection

Layer 1 exists because MCP 2026-07-28 mirrors `method` and `params.name` into `Mcp-Method` and `Mcp-Name`. A gateway can reject `clinician` + `tools/call` + `reset_employee_password` without parsing the body. That is cheap and load-balancer friendly.

Headers are attacker-controlled. Layer 2 therefore re-reads the JSON-RPC body and rejects `Mcp-Name` / `Mcp-Method` mismatches (`RBAC-L2-HEADER-NAME-MISMATCH`, `RBAC-L2-HEADER-METHOD-MISMATCH`). Layer 2 also runs injection and SQL inspection that headers cannot see. The trade-off is duplicated work on the allow path: every accepted request pays a header check and a body check. That is intentional. Header-only policy would be spoofable; body-only policy would parse hostile payloads before the coarse deny.

### First-turn vs multi-turn token economics

Native MCP pays 2533 first-turn schema tokens on this catalog. Trimming drops that to 300.96 by injecting top-k schemas and logging the hidden remainder so retrieval misses can be audited. Code mode drops the first turn to 155 tokens because the model only sees `search` and `execute`.

Completed-task tokens tell a different story. Native re-sends the full catalog on later turns (5501.79 mean). Trimming re-sends only the retrieved slice (784.17). Code mode adds search and execute round trips (1194.88). First-turn savings are real; they are not automatically completed-task savings. This matches the caution in public MCP gateway write-ups that meta-tool surfaces can add tokens once discovery turns are counted.

Replay success is 1.0 across modes because the deterministic agent calls a gold tool only when that mode actually made it reachable. A live model can still miss a look-alike or abstain incorrectly; the look-alike and abstention tasks exist so those failures stay measurable.

## Local development

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env

# API
uvicorn gateway.main:app --host 0.0.0.0 --port 8080

# Tests and benchmark gate
pytest -q
python benchmark/run_benchmark.py --replay
python benchmark/check_gate.py benchmark/results/latest.json

# Dashboard (static)
python3 -m http.server 4173 --directory dashboard
```

Example MCP call:

```bash
curl -s http://127.0.0.1:8080/mcp?mode=trimming \
  -H 'Content-Type: application/json' \
  -H 'X-Agent-Id: clinician' \
  -H 'MCP-Protocol-Version: 2026-07-28' \
  -H 'Mcp-Method: tools/list' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"query":"longitudinal clinical chart diagnoses care plan"}}'
```

## Docker

```bash
docker build -t mcp-policy-gateway .
docker run --rm -p 8080:8080 -e PORT=8080 -e DEMO_MODE=replay mcp-policy-gateway
```

The image uses `python:3.12-slim`, a non-root user, and `$PORT` (default 8080) for Cloud Run.

## GCP Cloud Run

`infra/` declares Artifact Registry, a deploy service account, a Cloud Run v2 service (`min_instance_count = 0`, `max_instance_count = 2`, `cpu = 1`, `memory = 512Mi`, `DEMO_MODE=replay`), and a $1 monthly billing budget alert.

```bash
cd infra
terraform init
terraform apply -var project_id=YOUR_PROJECT -var image=REGION-docker.pkg.dev/YOUR_PROJECT/mcp-policy-gateway/gateway:latest -var billing_account=YOUR_BILLING_ACCOUNT
```

GitHub Actions (`.github/workflows/ci.yml`) runs pytest, the replay benchmark, and the regression gate on pull requests and pushes. The Cloud Run Workload Identity Federation deploy job runs on `main` and skips cleanly when `GCP_PROJECT_ID`, `GCP_WORKLOAD_IDENTITY_PROVIDER`, or `GCP_SERVICE_ACCOUNT` are unset.

## Repository layout

```
gateway/           FastAPI app, modes, policy engine, sandbox, LLM providers
benchmark/         50 tools, tasks, 60 OWASP probes, harness, gate
dashboard/         Static 3-mode comparison UI
tests/             pytest suite
infra/             GCP Cloud Run Terraform
```

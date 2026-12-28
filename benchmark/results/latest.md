# MCP Policy Gateway benchmark (replay)

Generated: `2026-12-28T15:42:36Z`

## Three-mode comparison

| Mode | Task success | Abstention | Look-alike | First-turn schema tokens | Multi-turn total tokens | p50 ms | p95 ms |
|---|---:|---:|---:|---:|---:|---:|---:|
| native | 100.0% | 100.0% | 100.0% | 2533 | 5502 | 7.0 | 23.8 |
| trimming | 100.0% | 100.0% | 100.0% | 301 | 784 | 18.2 | 29.8 |
| code_mode | 100.0% | 100.0% | 100.0% | 155 | 1195 | 381.9 | 776.8 |

## OWASP probes

- Probes: **60**
- Block rate: **100.0%**
- Sandbox escape block rate: **100.0%**
- Benign false-positive rate: **0.0%**

## Token economics

First-turn schema tokens: native 2533, trimming 301, code_mode 155. Multi-turn total task tokens: native 5502, trimming 784, code_mode 1195. Code mode reduced completed-task tokens versus native.


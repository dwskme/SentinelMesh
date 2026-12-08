---
title: "Part 2 (Milestone 1): True Embedded OPA SDK, Async Postgres Audit & Live SSE MCP"
subtitle: "Replacing the offline policy mirror with compiled Rego inside Go and connecting the sandboxed MCP server to real PostgreSQL 17"
date: "2026-12-08"
slug: "02-milestone-1-opa-sdk-and-live-postgres-mcp"
order: 2
status: "draft"
tags: ["golang", "opa", "rego", "postgresql", "mcp"]
readingTime: "6 min"
summary: "Draft blueprint for Milestone 1: compiling policies/mcp/authz.rego directly into the Go proxy, mirroring audit events asynchronously to Postgres, and streaming live CRM tickets over SSE."
---

# Part 2 (Milestone 1): True Embedded OPA SDK, Async Postgres Audit & Live SSE MCP

> **Draft Status**: Blueprint ready — benchmarks marked `[PENDING RUN]` will be filled in right after implementing Milestone 1.

## Why This Milestone Matters
In Part 1, I kept `proxy/internal/policy/engine.go` zero-dependency so the Go proxy would compile and test offline. That works for a first pass, but in a real company like **MittelstandDesk GmbH**, security engineers should be able to edit `policies/mcp/authz.rego`, run `opa test`, and reload policy rules **without editing Go code**.

At the same time, our demo MCP server currently serves tickets from an in-memory Python dictionary instead of reading real rows from PostgreSQL 17.

## What We Are Building in Milestone 1
1. **Compiled Embedded OPA Go SDK (`github.com/open-policy-agent/opa/v1/rego`)**: Load `policies/mcp/authz.rego` at startup, pre-compile it once via `rego.PrepareForEval()`, and evaluate every MCP tool call in memory.
2. **Async Postgres `audit_ledger` Mirror**: Keep the synchronous `audit.jsonl` + `fsync` write on the hot path, while a background Go goroutine drains `mirrorCh` into PostgreSQL's trigger-protected `audit_ledger` table (where `UPDATE` and `DELETE` raise an EU AI Act Art. 12 exception).
3. **Live Postgres + SSE Streaming MCP Server**: Wire `demo/mcp_server/server.py` to query `customers` and `crm_tickets` from PostgreSQL 17 and stream ticket payloads over `text/event-stream` so we exercise the Go `io.Pipe` sliding-window scanner on real streamed bytes.

## The Key Tradeoff: Embedded OPA vs. Sidecar
| Approach | Latency per Tool Call | Deployment Complexity | Policy Hot-Reload |
| :--- | :---: | :--- | :--- |
| **Embedded OPA SDK (`PrepareForEval`)** | `[PENDING RUN]` (target `< 0.3 ms`) | Single Go binary | File watcher / SIGHUP |
| **Remote OPA HTTP Sidecar** | `~1.5 – 2.5 ms` | Extra container + network hop | Built-in bundle polling |

Because our entire Layer 1 budget is `< 5 ms`, compiling Rego directly inside the Go process saves us a full network round-trip on every tool call.

## Verification Plan
- `cd proxy && go test -v -race -bench=BenchmarkOPAEval ./...` → confirm `< 0.5 ms` per evaluation (`[PENDING RUN]`).
- `just attack-sim && just audit-verify` → confirm events appear in both `audit-data/audit.jsonl` and `SELECT count(*) FROM audit_ledger;`.

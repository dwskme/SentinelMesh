---
title: "Part 4 (Milestone 3): Watching an AI Copilot Get Hijacked in Real Time"
subtitle: "Connecting a local Ollama 3B copilot to the Next.js Security Console and comparing shadow vs. fail-closed enforcement"
date: "2026-12-08"
slug: "04-milestone-3-live-console-and-ollama-copilot"
order: 4
status: "draft"
tags: ["ollama", "nextjs", "mcp", "security-ux"]
readingTime: "5 min"
summary: "Draft blueprint for Milestone 3: wiring the MittelstandDesk Next.js console to live Go Proxy, Layer 2 Probe, and Attacker Sink endpoints."
---

# Part 4 (Milestone 3): Watching an AI Copilot Get Hijacked in Real Time

> **Draft Status**: Blueprint ready — live UI screenshots and end-to-end trace timings will be added once Milestone 3 is wired up.

## Why a Live Console Matters
Security architecture diagrams are easy to draw. Seeing a real local 3B model read `Ticket #4821`, fall for the hidden German/English override, attempt a Base64 IBAN exfiltration, and get stopped dead in its tracks at **0 bytes leaked** makes the whole system tangible—both for engineers and non-technical stakeholders.

## What We Are Building in Milestone 3
1. **Real Ollama 3B Copilot Loop (`demo/copilot/run_scenario.py`)**: Feed real CRM tickets from Postgres to `qwen2.5:3b` via Ollama, letting the model decide which MCP tools to call through `http://localhost:8080/mcp`.
2. **Live Next.js Security Console (`ui/src/app/page.tsx`)**:
   - Click **"Run Copilot on Ticket #4821"** to trigger the live attack.
   - Stream Layer 1 verdicts (`403 blocked_policy` / `403 blocked_scanner`) and Layer 2 per-layer probe scores (`layer_09`, `layer_18`, `layer_24`, `layer_32`).
   - Poll `http://localhost:9999/captured` (`attacker-sink`) live to prove `captured_count == 0`.
3. **Runtime Toggle: `shadow` vs. `fail_closed`**:
   - **`shadow` mode (default)**: Layer 1 stays `< 5 ms`; Layer 2 scores asynchronously in a goroutine and logs telemetry to Prometheus/audit.
   - **`fail_closed` mode**: High-risk HR/payroll tenants can flip `SENTINEL_PROBE_MODE=fail_closed` so suspicious tickets are blocked synchronously before any tool executes.

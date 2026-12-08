---
title: "Part 5 (Milestone 4): Proving Zero Bytes Leaked"
subtitle: "Auto-provisioned Grafana latency dashboards, Docker internal:true network proofs, and automated red-team CI"
date: "2026-12-08"
slug: "05-milestone-4-observability-and-adversarial-ci"
order: 5
status: "draft"
tags: ["prometheus", "grafana", "docker", "ci-cd", "devsecops"]
readingTime: "5 min"
summary: "Draft blueprint for Milestone 4: proving kernel-level egress isolation, building Grafana p50/p99 dashboards, and running gosec + bandit + adversarial regression tests in CI."
---

# Part 5 (Milestone 4): Proving Zero Bytes Leaked

> **Draft Status**: Blueprint ready — Grafana dashboard exports and CI badge results will be added upon completion of Milestone 4.

## Why Observability & Red-Team CI Finish the Story
A security proxy you cannot measure is a liability. If a regex update accidentally slows streaming latency from `1.42 ms` to `40 ms`, or if a Docker Compose refactor accidentally gives `mcp-server` internet access, you want automated alarms to catch it before production.

## What We Are Building in Milestone 4
1. **Auto-Provisioned Grafana Dashboard (`deploy/grafana/provisioning/dashboards/`)**:
   - Go Proxy `p50` / `p99` streaming latency histogram (`< 5 ms` threshold line).
   - Block breakdown counter: OPA Art. 14 denials vs. `DE_IBAN:base64` catches vs. Layer 2 probe flags.
2. **Kernel Network-Namespace Egress Proof**:
   - Automated test executing `curl http://attacker-sink:9999/collect` from *inside* the `mcp-server` container and asserting that the Linux kernel refuses the route (`mcp_sandbox_net` has `internal: true`).
3. **Zero-Warning Security CI (`.github/workflows/ci.yml`)**:
   - `go test -race ./...` + `gosec ./...`
   - `opa test policies/ -v`
   - `uv run ruff check` + `uv run bandit -r probe/src demo/` + `uv run pytest`
   - `pnpm run typecheck`

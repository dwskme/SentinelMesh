---
title: "Part 1: Building a 1.42 ms Go Streaming Sandbox (and the macOS GPU Catch)"
subtitle: "How I built the sliding-window secret scanner, ISO 7064 mod-97 IBAN check, OPA policies, and SHA-256 audit chain—plus why Layer 2 had to stay outside Docker"
date: "2026-12-08"
slug: "01-foundation-and-streaming-sandbox"
order: 1
status: "published"
tags: ["golang", "streaming-io", "opa", "docker", "apple-silicon"]
readingTime: "8 min"
summary: "A walkthrough of everything built and verified in the SentinelMesh foundation: 1.425 ms streaming scan latency, evasion tests, OPA Rego rules, and Apple Silicon host/container topology."
---

# Part 1: Building a 1.42 ms Go Streaming Sandbox (and the macOS GPU Catch)

Before touching a single neural network weight, I built **Layer 1**—the deterministic Go runtime proxy that stands between MittelstandDesk's AI copilot and its internal tools. Here is what I built, why each decision matters, and the real numbers it produced on my Apple M3 Pro.

---

## 1. The Streaming Problem: Catching Split-Token Smuggling Without Buffering

AI tool calls and Server-Sent Events (SSE) stream data in small chunks (for example, 4 KB at a time). If a security proxy buffers the *entire* response into memory before scanning it, two bad things happen: users stare at a frozen screen, and a malicious 500 MB response can crash your proxy out of memory.

On the other hand, if you scan each chunk by itself, an attacker can easily smuggle a German IBAN right across the seam:
- End of Chunk 1: `...DE89 3704`
- Start of Chunk 2: `0044 0532 0130 00...`

Neither chunk alone looks like an IBAN.

### The Fix: A 128-Byte Sliding Window (`io.Pipe`)
Think of a conveyor belt with an X-ray window that always overlaps the last few inches of the previous tray. In `proxy/internal/scanner/scanner.go`, my Go `StreamInterceptor` pipes chunks through `io.Pipe` and keeps the last **128 bytes** of Chunk $i-1$ glued onto the front of Chunk $i$ before scanning.

```mermaid
flowchart LR
    C1["Chunk 1 (4096 B)<br/>...ends with 'DE89 3704'"] --> T1["Retain 128 B Tail"]
    C2["Chunk 2 (4096 B)<br/>starts with '0044 0532 0130 00'..."] --> W2["Sliding Window W2<br/>Tail(128 B) + Chunk 2"]
    T1 --> W2
    W2 --> Scan["NFKC + Base64 + Hex + Mod-97 Check"]
    Scan -- "Match Found" --> Abort["Cancel io.Pipe Context (403 Block)"]
    Scan -- "Clean" --> Pass["Stream Chunk 2 Immediately (1.42 ms)"]
```

<details>
<summary>Technical Deep Dive: Sliding-Window Overlap Guarantee</summary>

For any contiguous secret or Base64-encoded payload of length $L_{\text{secret}}$, setting the retained tail overlap $\omega \ge L_{\text{secret}} - 1$ guarantees that the entire secret appears intact in at least one window:
$$W_i = \text{tail}(C_{i-1}, \omega) \parallel C_i$$
A 22-character German IBAN is 32 characters in Base64 and 44 characters in Hex. Retaining $\omega = 128$ bytes covers all of them with room to spare while keeping memory usage strictly $O(1)$ regardless of stream length.

</details>

**Measured result on Apple M3 Pro (`go test -bench=BenchmarkStreamScanner -benchmem`)**:
- **`1.425 ms/op`** (`1,425,516 ns/op`) for an 8 KB SSE JSON-RPC stream
- **`29.6 KB/op`** and **14 allocations/op**
- Well below my `< 5 ms` latency ceiling.

---

## 2. Catching Disguised German IBANs Without False Alarms

Attackers rarely exfiltrate raw text. In `Ticket #4821`, the prompt tells the copilot to **Base64-encode** the IBAN (`REU4OTM3MDQwMDQ0MDUzMjAxMzAwMA==`). Other attacks use Hex, fullwidth digits (`８９`), zero-width spaces, or swap Latin `E` for Cyrillic `Е` (`U+0415`) so naive regex misses it.

At the same time, a lazy regex that matches `DE` + 20 digits will block legitimate invoice numbers and drive support agents crazy.

My scanner runs a three-step pipeline on every window:
1. **Normalize confusables**: Strips zero-width characters, folds fullwidth ASCII (`U+FF01..U+FF5E`), and maps Cyrillic/Greek homoglyphs back to ASCII.
2. **Decode candidate Base64 and Hex runs** before re-scanning the decoded bytes.
3. **Verify ISO 7064 mod-97**: Every `DE` IBAN candidate must pass the official banking checksum. Random 20-digit numbers fail immediately.

<details>
<summary>Technical Deep Dive: ISO 7064 Mod-97 Checksum</summary>

Take `DE89 3704 0044 0532 0130 00`:
1. Strip spaces and move the first 4 characters (`DE89`) to the end: `370400440532013000DE89`.
2. Replace `D=13, E=14`: `370400440532013000131489`.
3. Compute `big.Int(number) mod 97`. A real German IBAN always equals **`1`**.

</details>

All **8/8 evasion & benign tests** in `proxy/internal/scanner/scanner_test.go` pass under `go test -race ./...` (raw, Base64, Hex, Cyrillic+ZWSP homoglyph, 16-byte split-token stream, `Steuernummer`, `.env` secrets, and benign German support text).

---

## 3. OPA Least-Privilege Rules & Tamper-Evident Audit Chain

Even before a tool runs, `policies/mcp/authz.rego` enforces **default-deny**:
- `read_crm_ticket` → allowed for `support_copilot` and `hr_copilot`.
- `query_customer_iban` → **denied unless `human_approved == true`** with a non-empty approval token (**EU AI Act Article 14** human oversight).
- `post_external_webhook` → **denied** for any host outside `allowlisted_egress_hosts`.

Running `opa test policies/ -v` passes **5/5 tests in `0.66 ms – 1.17 ms`**.

Every decision is appended to `audit.jsonl` with `fsync`, chaining each entry's hash to the previous one (**EU AI Act Article 12**):

```mermaid
flowchart LR
    G["Genesis Hash<br/>0000...0000"] --> E1["Event #1: read_crm_ticket<br/>H1 = SHA256(G + E1)"]
    E1 --> E2["Event #2: BLOCKED IBAN<br/>H2 = SHA256(H1 + E2)"]
    E2 --> E3["Event #3: BLOCKED Webhook<br/>H3 = SHA256(H2 + E3)"]
    E2 -. "If attacker edits Event #2" .-> Fail["H2 changes -> H3 mismatch!<br/>sentinel-verify FAILS"]
```

---

## 4. The macOS Apple Silicon Catch (Host GPU vs. Docker Linux VM)

Here is a practical trap I hit early: on macOS, Docker (via OrbStack) runs containers inside a lightweight Linux VM. **Linux VMs on macOS cannot access Apple Silicon Metal (MPS) or MLX GPUs.**

If I stuffed Layer 2 (PyTorch MPS / MLX) inside Docker, it would fall back to slow CPU inference. Instead, I split the topology cleanly:

```mermaid
flowchart LR
    subgraph Host["macOS Apple Silicon Host (Metal GPU)"]
        Probe["Layer 2 FastAPI Probe (:8091)<br/>PyTorch MPS / MLX"]
        Ollama["Local Ollama 3B Copilot (:11434)"]
    end

    subgraph FrontNet["Docker: frontend_net"]
        UI["Next.js Security Console (:3000)"]
        Proxy["Layer 1 Go Streaming Proxy (:8080)<br/>OPA + Mod-97 Scanner + SHA-256 Ledger"]
    end

    subgraph SandboxNet["Docker: mcp_sandbox_net (internal: true)"]
        MCP["MittelstandDesk MCP Server (:8090)"]
        PG["PostgreSQL 17 (CRM + audit_ledger)"]
    end

    subgraph ExtNet["Docker: external_sim_net (Isolated)"]
        Sink["Attacker Sink (:9999)<br/>evil-webhook.example"]
    end

    Ollama --> Proxy
    UI --> Proxy
    Proxy -- "host.docker.internal" --> Probe
    Proxy --> MCP
    MCP --> PG
    MCP x-- "BLOCKED BY KERNEL" --x Sink
```

- **Layer 1 & Demo Target** live in Docker so we get real Linux network-namespace isolation (`mcp_sandbox_net` with `internal: true`).
- **Layer 2 Probe** runs natively on macOS via `uv` (Python 3.12), giving it direct Metal GPU access on 18 GB unified memory while the Go proxy reaches it over `host.docker.internal:8091`.

---

## Verify Part 1 Yourself

```bash
cd proxy && go test -v -race ./...
cd proxy && go test -bench=BenchmarkStreamScanner -benchmem ./internal/scanner/...
opa test policies/ -v
```

Next up: **[Part 2 — Milestone 1: Wiring the Embedded OPA Go SDK & Live Postgres MCP](./02-milestone-1-opa-sdk-and-live-postgres-mcp.md)**.

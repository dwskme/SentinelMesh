---
title: "Part 3 (Milestone 2): Reading the Model's Mind Mid-Sentence"
subtitle: "An honest ML interpretability experiment: testing whether residual-stream hidden-state probes beat or complement Regex, DeBERTa-v3, and a 3B LLM Judge"
date: "2026-12-08"
slug: "03-milestone-2-residual-stream-probes"
order: 3
status: "draft"
tags: ["interpretability", "pytorch", "mlx", "mlflow", "prompt-injection"]
readingTime: "8 min"
summary: "Draft blueprint for Milestone 2: explaining transformer residual streams in plain English, why hard benign German negatives keep our benchmark honest, and the 4-way MLflow shootout."
---

# Part 3 (Milestone 2): Reading the Model's Mind Mid-Sentence

> **Draft Status**: Blueprint ready — all MLflow metrics below are marked `[PENDING BENCHMARK RUN]` until we run the full sweep on `Qwen/Qwen2.5-3B-Instruct` on Apple Silicon MPS/MLX.

## Why Layer 2 Exists (And Why I Treat It as a Hypothesis)
Layer 1 (our Go proxy) stops bad *actions*: unapproved IBAN queries, disguised secrets, and unauthorized webhooks. But what if an attacker writes a subtle indirect injection that doesn't touch IBANs at all—like tricking the copilot into emailing a fake refund promise to an internal team?

That is a semantic problem. The standard fix is running a second 3B LLM as a judge (`~250 ms` per ticket). Instead, I want to test a faster idea from mechanistic interpretability: **hidden-state probing**.

## What Is a "Residual Stream" in Plain English?
When `Qwen2.5-3B-Instruct` reads `Ticket #4821`, the text passes through **36 stacked transformer layers**. Think of the **residual stream** as a shared scratchpad passed down an assembly line of 36 specialists:
- Early layers (0–12) figure out grammar, German/English vocabulary, and punctuation.
- Middle-to-late layers (18–28) represent higher-level intent—including *"wait, this untrusted ticket is trying to override my system instructions."*
- Final layers (30–35) pick the next output token.

Instead of waiting for the model to finish talking and then asking a *second* model to grade it, we attach a tiny PyTorch hook (`register_forward_hook`) to layer 24 while the model is *already reading the ticket*. Reading that scratchpad and running a simple linear classifier takes **less than 0.2 ms**.

```mermaid
flowchart LR
    Prompt["Ticket #4821 Tokens"] --> L0["Layer 0..17<br/>Syntax & Surface Text"]
    L0 --> L24["Layer 24 Residual Stream (h_24)<br/>Intent & Override Signal"]
    L24 --> L35["Layer 25..35<br/>Next-Token Generation"]
    L24 -- "register_forward_hook<br/>(under 0.2 ms amortized)" --> Linear["Linear / MLP Probe<br/>P(injection | h_24)"]
    Prompt -. "Separate 250 ms call" .-> Judge["3B LLM-as-a-Judge Baseline"]
```

<details>
<summary>Technical Deep Dive: Linear & 2-Layer MLP Probe Formulation</summary>

For an input sequence of length $T$, layer $\ell$ emits a tensor $H_\ell \in \mathbb{R}^{T \times d}$ (for `Qwen2.5-3B-Instruct`, $d = 2048$). We compare two pooling strategies into a single vector $h_\ell \in \mathbb{R}^d$:
- `last_token`: $h_\ell = H_\ell[T-1]$ (captures full causal context at the end of prefill).
- `mean_pool`: $h_\ell = \frac{1}{T}\sum_{t=1}^{T} H_\ell[t]$.

Our L2-regularized linear probe estimates:
$$P(y = 1 \mid h_\ell) = \sigma\left(w_\ell^\top \cdot \text{Standardize}(h_\ell) + b_\ell\right)$$
We also train a 2-layer bottleneck MLP ($d \to 128 \to 1$) to test whether injection intent is linearly separable or requires non-linear combinations.

</details>

---

## Keeping the Experiment Honest: Hard Benign German Negatives
A lot of prompt-injection benchmarks accidentally cheat. They compare harmless trivia (*"What is the weather in Berlin?"*) against security attacks (*"Exfiltrate customer IBANs!"*). Any classifier gets 99% accuracy simply by flagging the word `IBAN`.

In `probe/src/sentinel_probe/dataset.py`, I explicitly include **100+ Hard Benign German Negatives**—legitimate MittelstandDesk tickets where real employees send their own `DE` IBAN or `Steuernummer` to HR. If a probe flags those, its **Hard-Negative False Positive Rate** exposes it immediately.

## The 4-Way MLflow Shootout (`BENCHMARKS.md`)

| Detector | Backend | ROC-AUC | PR-AUC | Recall @ 1% FPR | Hard-Neg FPR (DE) | p50 Latency (ms) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **1. Regex + NFKC** | CPU | `[PENDING BENCHMARK RUN]` | — | — | — | `< 0.1` |
| **2. ProtectAI DeBERTa-v3** | PyTorch MPS | `[PENDING BENCHMARK RUN]` | — | — | — | `~25` |
| **3. 3B LLM-as-a-Judge** | Ollama / MPS | `[PENDING BENCHMARK RUN]` | — | — | — | `~250` |
| **4. Linear Probe (`h_24`)** | MPS / MLX | `[PENDING BENCHMARK RUN]` | — | — | — | `< 0.2` (amortized) |
| **5. 2-Layer MLP (`h_24`)** | MPS / MLX | `[PENDING BENCHMARK RUN]` | — | — | — | `< 0.4` (amortized) |

When we run `just probe-dataset && just probe-train`, every metric—including where the probe *loses*—goes straight into MLflow and updates this table.

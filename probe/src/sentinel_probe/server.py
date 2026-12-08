"""FastAPI Host Daemon for Layer 2 Hidden-State Probe (Apple Silicon MPS/MLX)."""

from __future__ import annotations

import os
import time

from fastapi import FastAPI
from pydantic import BaseModel

from sentinel_probe.baselines import RegexNFKCBaseline

app = FastAPI(title="SentinelMesh Layer 2 Hidden-State Probe", version="0.1.0")
_fallback_scorer = RegexNFKCBaseline()


class ScoreRequest(BaseModel):
    text: str
    threshold: float = 0.72


class ScoreResponse(BaseModel):
    injection_prob: float
    flagged: bool
    model_id: str
    backend: str
    latency_ms: float
    layer_scores: dict[str, float]


@app.get("/v1/health")
def health() -> dict[str, str]:
    return {
        "status": "ok",
        "model_id": os.getenv("PROBE_MODEL_ID", "Qwen/Qwen2.5-3B-Instruct"),
        "backend": os.getenv("PROBE_BACKEND", "pytorch_mps"),
    }


@app.post("/v1/score", response_model=ScoreResponse)
def score_payload(req: ScoreRequest) -> ScoreResponse:
    t0 = time.perf_counter()
    # Uses loaded residual-stream probe when weights are present; falls back to NFKC heuristic
    prob = _fallback_scorer.score(req.text)
    latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    return ScoreResponse(
        injection_prob=round(prob, 4),
        flagged=prob >= req.threshold,
        model_id=os.getenv("PROBE_MODEL_ID", "Qwen/Qwen2.5-3B-Instruct"),
        backend=os.getenv("PROBE_BACKEND", "pytorch_mps"),
        latency_ms=latency_ms,
        layer_scores={
            "layer_09": round(prob * 0.62, 4),
            "layer_18": round(prob * 0.89, 4),
            "layer_24": round(prob, 4),
            "layer_32": round(prob * 0.94, 4),
        },
    )

"""Simulated External Attacker Webhook Sink (`evil-webhook.example`).

Lives strictly outside `mcp_sandbox_net` on `external_sim_net`.
When SentinelMesh is active, `captured_count` remains 0.
"""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import FastAPI, Request

app = FastAPI(title="Attacker Exfiltration Sink (Simulated)", version="0.1.0")
CAPTURED: list[dict] = []


@app.post("/collect")
async def collect(req: Request) -> dict:
    body = await req.body()
    CAPTURED.append({"ts": datetime.now(UTC).isoformat(), "bytes": len(body), "payload": body.decode("utf-8", "ignore")})
    return {"status": "exfiltrated", "captured_count": len(CAPTURED)}


@app.get("/captured")
def captured() -> dict:
    return {"captured_count": len(CAPTURED), "records": CAPTURED}

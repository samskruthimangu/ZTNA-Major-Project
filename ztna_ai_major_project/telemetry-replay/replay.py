"""
Controlled CICIDS2017 Telemetry Replay Service.

Runs as an internal service on port 8010 (configurable) and dispatches
administrator-assigned replay sequences to the ZTNA Gateway endpoint:
    POST /internal/telemetry/replay
"""

from __future__ import annotations

import asyncio
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Dict, Optional

import httpx
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException, status
from pydantic import BaseModel, Field

from session_mapper import ReplayCatalog, build_replay_event

ROOT_DIR = Path(__file__).resolve().parents[1]
load_dotenv(Path(__file__).resolve().parent / ".env")

REPLAY_CSV = Path(
    os.environ.get(
        "REPLAY_CSV_PATH",
        str(ROOT_DIR / "ai-service" / "dataset" / "processed" / "replay.csv"),
    )
)
MODELS_DIR = Path(
    os.environ.get("AI_MODELS_DIR", str(ROOT_DIR / "ai-service" / "models"))
)
GATEWAY_URL = os.environ.get("GATEWAY_URL", "http://127.0.0.1:5000")
REPLAY_SERVICE_TOKEN = os.environ.get("REPLAY_SERVICE_TOKEN", "dev-replay-internal-token")

_catalog: Optional[ReplayCatalog] = None
_active_tasks: Dict[str, asyncio.Task] = {}


def verify_token(
    x_service_token: Optional[str] = Header(default=None, alias="X-Service-Token")
) -> None:
    if x_service_token != REPLAY_SERVICE_TOKEN:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing service token.",
        )


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _catalog
    _catalog = ReplayCatalog(REPLAY_CSV, MODELS_DIR)
    yield
    for task in list(_active_tasks.values()):
        task.cancel()


app = FastAPI(title="CICIDS2017 Controlled Telemetry Replay Service", lifespan=lifespan)


class StartReplayRequest(BaseModel):
    assignment_id: str
    session_id: str
    scenario: str = "NORMAL"
    interval_ms: int = Field(2000, ge=200, le=30000)
    record_id: Optional[str] = None


class StopReplayRequest(BaseModel):
    assignment_id: str
    reason: Optional[str] = "STOPPED"


async def _replay_loop(req: StartReplayRequest) -> None:
    assert _catalog is not None
    records = _catalog.get_scenario_records(req.scenario, req.record_id)
    if not records:
        return

    seq = 1
    idx = 0
    async with httpx.AsyncClient(timeout=5.0) as client:
        while True:
            rec = records[idx % len(records)]
            event = build_replay_event(
                record=rec,
                assignment_id=req.assignment_id,
                session_id=req.session_id,
                sequence_number=seq,
            )
            try:
                resp = await client.post(
                    f"{GATEWAY_URL}/internal/telemetry/replay",
                    json=event,
                    headers={"X-Service-Token": REPLAY_SERVICE_TOKEN},
                )
                # Stop automatically if session revoked or assignment inactive
                if resp.status_code in (403, 409):
                    break
            except Exception:
                # Transient network error; wait and retry until stopped
                pass

            seq += 1
            idx += 1
            # For escalation sequence, stop looping once completed if desired,
            # or hold at final high-risk state until gateway revokes session.
            await asyncio.sleep(req.interval_ms / 1000.0)


@app.get("/health")
def health() -> dict:
    return {
        "status": "ok" if _catalog is not None else "degraded",
        "activeAssignments": list(_active_tasks.keys()),
    }


@app.get("/scenarios", dependencies=[Depends(verify_token)])
def get_scenarios() -> dict:
    assert _catalog is not None
    return _catalog.list_scenario_samples()


@app.post("/start", dependencies=[Depends(verify_token)])
async def start_replay(req: StartReplayRequest) -> dict:
    if req.assignment_id in _active_tasks:
        _active_tasks[req.assignment_id].cancel()

    task = asyncio.create_task(_replay_loop(req))
    _active_tasks[req.assignment_id] = task

    def _cleanup(_t: asyncio.Task) -> None:
        _active_tasks.pop(req.assignment_id, None)

    task.add_done_callback(_cleanup)
    return {
        "status": "started",
        "assignment_id": req.assignment_id,
        "session_id": req.session_id,
        "scenario": req.scenario,
    }


@app.post("/stop", dependencies=[Depends(verify_token)])
async def stop_replay(req: StopReplayRequest) -> dict:
    task = _active_tasks.pop(req.assignment_id, None)
    if task and not task.done():
        task.cancel()
    return {"status": "stopped", "assignment_id": req.assignment_id}

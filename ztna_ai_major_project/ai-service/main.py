"""
FastAPI AI Anomaly and Trust Engine (Policy Decision Point).

Exposes:
    GET  /health
    GET  /model-info
    POST /predict-risk
"""

from __future__ import annotations

import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException, status

from inference import InferenceEngine
from schemas import PredictRiskRequest, PredictRiskResponse

load_dotenv(Path(__file__).resolve().parent / ".env")

MODELS_DIR = Path(
    os.environ.get("AI_MODELS_DIR", str(Path(__file__).resolve().parent / "models"))
)
AI_SERVICE_TOKEN = os.environ.get("AI_SERVICE_TOKEN", "dev-ai-internal-token")

_engine: Optional[InferenceEngine] = None
_startup_error: Optional[str] = None


def get_engine() -> InferenceEngine:
    if _engine is None:
        detail = _startup_error or "AI InferenceEngine is not initialized."
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=detail,
        )
    return _engine


def verify_service_token(
    x_service_token: Optional[str] = Header(default=None, alias="X-Service-Token")
) -> None:
    if not AI_SERVICE_TOKEN:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="AI_SERVICE_TOKEN is not configured.",
        )
    if x_service_token != AI_SERVICE_TOKEN:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing internal service token.",
        )


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _engine, _startup_error
    try:
        _engine = InferenceEngine(MODELS_DIR)
        _startup_error = None
    except Exception as exc:  # pragma: no cover - surfaced via /health and 503
        _engine = None
        _startup_error = str(exc)
    yield


app = FastAPI(
    title="ZTNA AI Anomaly & Trust Engine (PDP)",
    version="1.0.0",
    lifespan=lifespan,
)


@app.get("/health")
def health() -> dict:
    if _engine is None:
        return {
            "status": "degraded",
            "model_loaded": False,
            "error": _startup_error,
        }
    return {
        "status": "ok",
        "model_loaded": True,
        "model_version": _engine.model_version,
    }


@app.get("/model-info", dependencies=[Depends(verify_service_token)])
def model_info(engine: InferenceEngine = Depends(get_engine)) -> dict:
    return {
        "model_version": engine.model_version,
        "metadata": engine.metadata,
        "policy_config": engine.policy_config,
    }


@app.post(
    "/predict-risk",
    response_model=PredictRiskResponse,
    dependencies=[Depends(verify_service_token)],
)
def predict_risk(
    payload: PredictRiskRequest,
    engine: InferenceEngine = Depends(get_engine),
) -> PredictRiskResponse:
    return engine.predict(payload)

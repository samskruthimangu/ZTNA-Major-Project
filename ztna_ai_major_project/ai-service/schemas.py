"""Pydantic schemas for the FastAPI AI Anomaly & Trust Engine (PDP)."""

from __future__ import annotations

import math
from typing import Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator


class FlowFeatures(BaseModel):
    """Exact 4 network-flow features matching training feature order."""

    model_config = ConfigDict(extra="forbid")

    flow_duration: float = Field(..., ge=0.0, description="Flow Duration (microseconds)")
    total_fwd_packets: float = Field(..., ge=0.0, description="Total Forward Packets")
    flow_bytes_s: float = Field(..., ge=0.0, description="Flow Bytes/s")
    packet_length_mean: float = Field(..., ge=0.0, description="Packet Length Mean (bytes)")

    @field_validator("*")
    @classmethod
    def check_finite(cls, v: float) -> float:
        if not math.isfinite(v):
            raise ValueError("Feature value must be finite")
        return float(v)


class GatewayContext(BaseModel):
    """Gateway-observed application and session context."""

    model_config = ConfigDict(extra="forbid")

    requests_in_10s_window: int = Field(0, ge=0)
    failed_auth_attempts: int = Field(0, ge=0)
    failed_mfa_attempts: int = Field(0, ge=0)
    unfamiliar_device: bool = False
    ip_changed: bool = False
    device_id: Optional[str] = None
    observed_ip: Optional[str] = None


class PredictRiskRequest(BaseModel):
    """Risk-assessment request sent from the ZTNA Gateway (PEP) to the PDP."""

    model_config = ConfigDict(extra="forbid")

    request_id: str = Field(..., min_length=1)
    session_id: str = Field(..., min_length=1)
    replay_record_id: Optional[str] = None
    features: FlowFeatures
    context: GatewayContext = Field(default_factory=GatewayContext)
    telemetry_timestamp: str = Field(..., min_length=1)
    telemetry_source: str = Field(..., min_length=1)
    model_version: Optional[str] = None


class FeatureSensitivityItem(BaseModel):
    feature: str
    observed_value: float
    benign_reference_value: float
    score_without_feature_deviation: float
    score_delta: float


class RiskExplanation(BaseModel):
    explanation_type: str = "sensitivity_based_not_causal"
    contextual_contributions: Dict[str, float]
    risk_increasing_factors: List[str]
    feature_sensitivity: List[FeatureSensitivityItem]


class PredictRiskResponse(BaseModel):
    request_id: str
    session_id: str
    raw_anomaly_score: float
    normalized_anomaly_indicator: float
    contextual_risk: float
    overall_risk_score: float
    risk_level: Literal["LOW", "MEDIUM", "HIGH"]
    recommended_decision: Literal["ALLOW", "CHALLENGE", "DENY"]
    decision_reasons: List[str]
    explanation: RiskExplanation
    model_version: str
    inference_latency_ms: float

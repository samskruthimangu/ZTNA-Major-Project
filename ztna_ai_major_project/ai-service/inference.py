"""
Model Loading, Isolation Forest Inference, and Sensitivity-Based Explainability.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Dict, List

import joblib
import numpy as np

from preprocess import FEATURE_ORDER
from risk_engine import (
    compute_combined_risk,
    compute_contextual_risk,
    recommend_policy,
)
from schemas import (
    FeatureSensitivityItem,
    FlowFeatures,
    PredictRiskRequest,
    PredictRiskResponse,
    RiskExplanation,
)
from train import normalize_scores


class InferenceEngine:
    """Loads trained artifacts once at startup and serves risk predictions."""

    def __init__(self, models_dir: Path) -> None:
        self.models_dir = models_dir
        required_files = [
            models_dir / "anomaly_model.joblib",
            models_dir / "scaler.joblib",
            models_dir / "score_calibration.json",
            models_dir / "policy_config.json",
            models_dir / "model_metadata.json",
        ]
        missing = [str(p) for p in required_files if not p.exists()]
        if missing:
            raise FileNotFoundError(
                f"Missing required model artifacts: {missing}. Run train.py first."
            )

        self.model = joblib.load(models_dir / "anomaly_model.joblib")
        self.scaler = joblib.load(models_dir / "scaler.joblib")
        self.calibration: Dict = json.loads(
            (models_dir / "score_calibration.json").read_text(encoding="utf-8")
        )
        self.policy_config: Dict = json.loads(
            (models_dir / "policy_config.json").read_text(encoding="utf-8")
        )
        self.metadata: Dict = json.loads(
            (models_dir / "model_metadata.json").read_text(encoding="utf-8")
        )

        # Verify feature order consistency
        saved_order = self.metadata.get("feature_order")
        if saved_order != FEATURE_ORDER:
            raise ValueError(
                f"Incompatible model feature order: {saved_order} != {FEATURE_ORDER}"
            )

        self.lower_bound = float(self.calibration["lower_bound"])
        self.upper_bound = float(self.calibration["upper_bound"])
        self.model_version = str(self.metadata.get("model_version", "1.0.0"))
        self.benign_reference: Dict[str, float] = (
            self.metadata.get("preprocessing", {}).get("benign_reference_medians")
            or {f: 0.0 for f in FEATURE_ORDER}
        )

    def _score_vector(self, vec: np.ndarray) -> tuple[float, float]:
        """Return (raw_anomaly_score, normalized_anomaly_indicator) for shape (1, 4)."""
        scaled = self.scaler.transform(vec)
        raw = float(-self.model.score_samples(scaled)[0])
        norm = float(
            normalize_scores(
                np.array([raw]), self.lower_bound, self.upper_bound
            )[0]
        )
        return raw, norm

    def _compute_feature_sensitivity(
        self, features: FlowFeatures, base_norm: float
    ) -> List[FeatureSensitivityItem]:
        """
        Replace one feature at a time with its benign training reference median
        and measure the change in normalized anomaly score (sensitivity, not causal).
        """
        base_values = [getattr(features, f) for f in FEATURE_ORDER]
        items: List[FeatureSensitivityItem] = []

        for idx, feat in enumerate(FEATURE_ORDER):
            perturbed = list(base_values)
            ref_val = float(self.benign_reference.get(feat, 0.0))
            perturbed[idx] = ref_val
            _, perturbed_norm = self._score_vector(
                np.array([perturbed], dtype=np.float64)
            )
            delta = round(base_norm - perturbed_norm, 4)
            items.append(
                FeatureSensitivityItem(
                    feature=feat,
                    observed_value=round(float(base_values[idx]), 4),
                    benign_reference_value=round(ref_val, 4),
                    score_without_feature_deviation=round(perturbed_norm, 4),
                    score_delta=delta,
                )
            )
        return items

    def predict(self, req: PredictRiskRequest) -> PredictRiskResponse:
        t0 = time.perf_counter()

        vec = np.array(
            [[getattr(req.features, f) for f in FEATURE_ORDER]],
            dtype=np.float64,
        )
        raw_score, norm_score = self._score_vector(vec)

        contextual_risk, contributions, risk_factors = compute_contextual_risk(
            req.context, self.policy_config
        )
        overall_risk = compute_combined_risk(norm_score, contextual_risk)
        decision, risk_level = recommend_policy(overall_risk, self.policy_config)

        sensitivity = self._compute_feature_sensitivity(req.features, norm_score)

        reasons: List[str] = []
        anomaly_thr = float(
            self.calibration.get("anomaly_classification_threshold", 0.5)
        )
        if norm_score >= anomaly_thr:
            reasons.append(
                f"Network-flow anomaly indicator ({norm_score:.3f}) exceeds classification threshold ({anomaly_thr:.2f})"
            )
        elif norm_score >= 0.30:
            reasons.append(
                f"Moderate network-flow anomaly indicator ({norm_score:.3f})"
            )
        else:
            reasons.append(
                f"Network-flow anomaly indicator within normal range ({norm_score:.3f})"
            )

        reasons.extend(risk_factors)

        top_sensitive = sorted(
            [s for s in sensitivity if s.score_delta > 0.02],
            key=lambda x: x.score_delta,
            reverse=True,
        )
        for item in top_sensitive[:2]:
            reasons.append(
                f"Sensitivity: {item.feature}={item.observed_value} contributed +{item.score_delta:.3f} vs benign median ({item.benign_reference_value})"
            )

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        return PredictRiskResponse(
            request_id=req.request_id,
            session_id=req.session_id,
            raw_anomaly_score=round(raw_score, 6),
            normalized_anomaly_indicator=round(norm_score, 4),
            contextual_risk=contextual_risk,
            overall_risk_score=overall_risk,
            risk_level=risk_level,
            recommended_decision=decision,
            decision_reasons=reasons,
            explanation=RiskExplanation(
                explanation_type="sensitivity_based_not_causal",
                contextual_contributions=contributions,
                risk_increasing_factors=risk_factors,
                feature_sensitivity=sensitivity,
            ),
            model_version=self.model_version,
            inference_latency_ms=latency_ms,
        )

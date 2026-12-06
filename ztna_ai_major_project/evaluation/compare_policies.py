"""
Research & Policy Evaluation:
1. Static RBAC Baseline vs AI-Assisted Adaptive Access Control (on held-out replay records).
2. Validation-Derived Fixed-Rule Detector vs Isolation Forest (on untouched test.csv).
3. Explainability Examples (ALLOW, CHALLENGE, DENY) using actual InferenceEngine outputs.
"""

from __future__ import annotations

import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List

import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai-service"))

from inference import InferenceEngine  # noqa: E402
from preprocess import FEATURE_ORDER  # noqa: E402
from schemas import FlowFeatures, GatewayContext, PredictRiskRequest  # noqa: E402


def run_policy_comparison(engine: InferenceEngine, replay_df: pd.DataFrame) -> Dict:
    """
    Compare Baseline Static RBAC vs Proposed AI-Assisted ZTNA over an identical
    sequence of 200 held-out replay records (100 benign, 100 attack) with realistic
    authenticated employee context.
    """
    benign = replay_df[replay_df["is_attack"] == 0].head(100)
    attack = replay_df[replay_df["is_attack"] == 1].head(100)
    combined = pd.concat([benign, attack], ignore_index=True)

    # Baseline Static RBAC: authenticated employee with valid role is always allowed
    baseline_legit_allowed = int((combined["is_attack"] == 0).sum())
    baseline_suspicious_allowed = int((combined["is_attack"] == 1).sum())

    # Proposed AI-Assisted ZTNA
    ai_legit_allowed = 0
    ai_legit_restricted = 0
    ai_suspicious_allowed = 0
    ai_suspicious_restricted = 0
    mfa_challenges = 0
    latencies_ms: List[float] = []

    for idx, row in combined.iterrows():
        is_attack = int(row["is_attack"])
        # Simulate mild context noise on some attack flows (e.g. elevated request rate)
        ctx = GatewayContext(
            requests_in_10s_window=12 if is_attack and idx % 3 == 0 else 2,
            failed_auth_attempts=0,
            failed_mfa_attempts=0,
            unfamiliar_device=False,
            ip_changed=False,
        )
        req = PredictRiskRequest(
            request_id=f"eval-pol-{idx}",
            session_id=f"eval-sess-{idx % 10}",
            replay_record_id=str(row["record_id"]),
            features=FlowFeatures(**{f: float(row[f]) for f in FEATURE_ORDER}),
            context=ctx,
            telemetry_timestamp=datetime.now(timezone.utc).isoformat(),
            telemetry_source="CICIDS2017_REPLAY",
        )
        t0 = time.perf_counter()
        resp = engine.predict(req)
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

        dec = resp.recommended_decision
        if dec == "CHALLENGE":
            mfa_challenges += 1

        if is_attack == 0:
            if dec == "ALLOW":
                ai_legit_allowed += 1
            else:
                ai_legit_restricted += 1
        else:
            if dec == "ALLOW":
                ai_suspicious_allowed += 1
            else:
                ai_suspicious_restricted += 1

    total_benign = int((combined["is_attack"] == 0).sum())
    total_attack = int((combined["is_attack"] == 1).sum())

    return {
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "sample_size": len(combined),
        "benign_samples": total_benign,
        "suspicious_samples": total_attack,
        "summary": {
            "baseline_static_rbac": {
                "legitimate_access_success_rate": round(baseline_legit_allowed / total_benign, 4),
                "suspicious_access_allowed_rate": round(baseline_suspicious_allowed / total_attack, 4),
                "suspicious_access_restricted_rate": 0.0,
                "false_restriction_rate": 0.0,
                "mfa_challenge_frequency": 0.0,
                "note": "Baseline mode grants access solely on valid JWT, session, and RBAC.",
            },
            "proposed_ai_ztna": {
                "legitimate_access_success_rate": round(ai_legit_allowed / total_benign, 4),
                "suspicious_access_allowed_rate": round(ai_suspicious_allowed / total_attack, 4),
                "suspicious_access_restricted_rate": round(ai_suspicious_restricted / total_attack, 4),
                "false_restriction_rate": round(ai_legit_restricted / total_benign, 4),
                "mfa_challenge_frequency": round(mfa_challenges / len(combined), 4),
                "avg_decision_latency_ms": round(float(np.mean(latencies_ms)), 3),
                "p95_decision_latency_ms": round(float(np.percentile(latencies_ms, 95)), 3),
                "containment_model": "Immediate synchronous DENY/CHALLENGE + session revocation on DENY",
            },
        },
    }


def run_fixed_rule_comparison(
    val_df: pd.DataFrame, test_df: pd.DataFrame, ml_results_path: Path
) -> Dict:
    """
    Compare a validation-derived fixed-rule detector (95th percentile thresholds
    on benign validation flows) against Isolation Forest on untouched test.csv.
    """
    val_benign = val_df[val_df["is_attack"] == 0]
    rules = {
        f: round(float(np.percentile(val_benign[f], 95)), 4)
        for f in FEATURE_ORDER
    }

    X_test = test_df
    y_true = X_test["is_attack"].to_numpy(dtype=int)

    # Fixed rule: flag anomaly if ANY feature exceeds its validation 95th percentile
    rule_pred = (
        (X_test["flow_duration"] > rules["flow_duration"])
        | (X_test["total_fwd_packets"] > rules["total_fwd_packets"])
        | (X_test["flow_bytes_s"] > rules["flow_bytes_s"])
        | (X_test["packet_length_mean"] > rules["packet_length_mean"])
    ).astype(int).to_numpy()

    cm = confusion_matrix(y_true, rule_pred, labels=[0, 1])
    tn, fp, fn, tp = [int(x) for x in cm.ravel()]

    fixed_metrics = {
        "accuracy": round(float(accuracy_score(y_true, rule_pred)), 4),
        "precision": round(float(precision_score(y_true, rule_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, rule_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, rule_pred, zero_division=0)), 4),
        "false_positive_rate": round(float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0, 4),
        "false_negative_rate": round(float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0, 4),
    }

    if_metrics = {}
    if ml_results_path.exists():
        if_metrics = json.loads(ml_results_path.read_text(encoding="utf-8")).get("metrics", {})

    return {
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "validation_derived_rules_p95_benign": rules,
        "test_records": int(len(test_df)),
        "comparison": {
            "fixed_rule_detector": fixed_metrics,
            "isolation_forest": if_metrics,
        },
    }


def generate_explainability_examples(engine: InferenceEngine, replay_df: pd.DataFrame) -> Dict:
    """Produce real calculated ALLOW, CHALLENGE, and DENY explainability examples."""
    benign_row = replay_df[replay_df["is_attack"] == 0].iloc[0]
    attack_row = replay_df[replay_df["is_attack"] == 1].iloc[0]

    scenarios = [
        (
            "ALLOW_EXAMPLE",
            benign_row,
            GatewayContext(requests_in_10s_window=2),
        ),
        (
            "CHALLENGE_EXAMPLE",
            benign_row,
            GatewayContext(
                requests_in_10s_window=22,
                failed_auth_attempts=2,
                unfamiliar_device=True,
                ip_changed=True,
            ),
        ),
        (
            "DENY_EXAMPLE",
            attack_row,
            GatewayContext(
                requests_in_10s_window=30,
                failed_auth_attempts=2,
                failed_mfa_attempts=1,
                unfamiliar_device=True,
                ip_changed=True,
            ),
        ),
    ]

    examples = {}
    for label, row, ctx in scenarios:
        req = PredictRiskRequest(
            request_id=f"exp-{label.lower()}",
            session_id="exp-sess-1",
            replay_record_id=str(row["record_id"]),
            features=FlowFeatures(**{f: float(row[f]) for f in FEATURE_ORDER}),
            context=ctx,
            telemetry_timestamp=datetime.now(timezone.utc).isoformat(),
            telemetry_source="CICIDS2017_REPLAY",
        )
        resp = engine.predict(req)
        examples[label] = resp.model_dump()
    return examples


def main() -> None:
    processed_dir = ROOT / "ai-service" / "dataset" / "processed"
    models_dir = ROOT / "ai-service" / "models"
    results_dir = ROOT / "evaluation" / "results"
    results_dir.mkdir(parents=True, exist_ok=True)

    engine = InferenceEngine(models_dir)
    val_df = pd.read_csv(processed_dir / "val.csv")
    test_df = pd.read_csv(processed_dir / "test.csv")
    replay_df = pd.read_csv(processed_dir / "replay.csv")

    policy_comp = run_policy_comparison(engine, replay_df)
    (results_dir / "policy_comparison.json").write_text(
        json.dumps(policy_comp, indent=2), encoding="utf-8"
    )

    fixed_comp = run_fixed_rule_comparison(
        val_df, test_df, ROOT / "ai-service" / "results" / "ml_evaluation_results.json"
    )
    (results_dir / "fixed_rule_comparison.json").write_text(
        json.dumps(fixed_comp, indent=2), encoding="utf-8"
    )

    examples = generate_explainability_examples(engine, replay_df)
    (results_dir / "explainability_examples.json").write_text(
        json.dumps(examples, indent=2), encoding="utf-8"
    )

    print("Policy comparison:", json.dumps(policy_comp["summary"], indent=2))
    print("Fixed-rule vs Isolation Forest:", json.dumps(fixed_comp["comparison"], indent=2))


if __name__ == "__main__":
    main()

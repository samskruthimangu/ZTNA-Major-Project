"""
Isolation Forest Training and Validation-Based Score Calibration.

Trains StandardScaler and IsolationForest exclusively on the benign training
partition, then calibrates raw anomaly scores (-model.score_samples) and
selects the anomaly-classification threshold using the validation partition.

Note: Isolation Forest is tree-based and does not inherently require feature
scaling; StandardScaler is included to maintain a uniform, reproducible
preprocessing pipeline across training, validation, testing, and inference.
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import f1_score, precision_score, recall_score, roc_auc_score
from sklearn.preprocessing import StandardScaler

from preprocess import FEATURE_ORDER, FEATURE_UNITS

MODEL_VERSION = "1.0.0"
RANDOM_SEED = 42


def normalize_scores(
    raw_scores: np.ndarray, lower_bound: float, upper_bound: float
) -> np.ndarray:
    """Map raw anomaly scores into [0, 1] using validation-derived bounds."""
    span = upper_bound - lower_bound
    if span <= 1e-12:
        return np.zeros_like(raw_scores, dtype=float)
    return np.clip((raw_scores - lower_bound) / span, 0.0, 1.0)


def select_validation_threshold(
    norm_scores: np.ndarray, y_true: np.ndarray
) -> Tuple[float, Dict]:
    """Select the anomaly-classification threshold on validation data maximizing F1."""
    best_threshold = 0.50
    best_f1 = -1.0
    best_metrics: Dict = {}

    for thr in np.arange(0.10, 0.91, 0.01):
        thr = round(float(thr), 2)
        y_pred = (norm_scores >= thr).astype(int)
        f1 = float(f1_score(y_true, y_pred, zero_division=0))
        if f1 > best_f1:
            best_f1 = f1
            prec = float(precision_score(y_true, y_pred, zero_division=0))
            rec = float(recall_score(y_true, y_pred, zero_division=0))
            fp = int(((y_pred == 1) & (y_true == 0)).sum())
            tn = int(((y_pred == 0) & (y_true == 0)).sum())
            fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
            best_threshold = thr
            best_metrics = {
                "threshold": thr,
                "precision": round(prec, 4),
                "recall": round(rec, 4),
                "f1_score": round(f1, 4),
                "false_positive_rate": round(fpr, 4),
            }

    return best_threshold, best_metrics


def train_and_calibrate(
    processed_dir: Path,
    models_dir: Path,
    max_train_rows: int = 250000,
) -> Dict:
    """Train Isolation Forest on benign training data and calibrate on validation data."""
    train_path = processed_dir / "train.csv"
    val_path = processed_dir / "val.csv"
    manifest_path = processed_dir / "split_manifest.json"

    if not train_path.exists() or not val_path.exists():
        raise FileNotFoundError(
            f"Processed partitions not found in {processed_dir}. Run preprocess.py first."
        )

    train_df = pd.read_csv(train_path)
    val_df = pd.read_csv(val_path)

    if len(train_df) == 0:
        raise ValueError("Training partition is empty.")
    if (train_df["is_attack"] != 0).any():
        raise ValueError("Training partition must contain only BENIGN records.")

    # Deterministic subsample if training set is huge so training stays fast on a laptop
    if len(train_df) > max_train_rows:
        train_fit_df = train_df.sample(n=max_train_rows, random_state=RANDOM_SEED)
    else:
        train_fit_df = train_df

    X_train = train_fit_df[FEATURE_ORDER].to_numpy(dtype=np.float64)
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)

    model = IsolationForest(
        n_estimators=150,
        contamination="auto",
        random_state=RANDOM_SEED,
        n_jobs=-1,
    )
    model.fit(X_train_scaled)

    # Validation calibration (never using test partition)
    X_val = val_df[FEATURE_ORDER].to_numpy(dtype=np.float64)
    y_val = val_df["is_attack"].to_numpy(dtype=int)
    X_val_scaled = scaler.transform(X_val)
    val_raw_scores = -model.score_samples(X_val_scaled)

    # Robust percentile bounds from validation scores
    val_benign_scores = val_raw_scores[y_val == 0]
    lower_bound = float(
        np.percentile(val_benign_scores if len(val_benign_scores) > 0 else val_raw_scores, 5)
    )
    upper_bound = float(np.percentile(val_raw_scores, 99))
    if upper_bound <= lower_bound:
        upper_bound = float(np.max(val_raw_scores))

    val_norm_scores = normalize_scores(val_raw_scores, lower_bound, upper_bound)
    best_thr, val_metrics = select_validation_threshold(val_norm_scores, y_val)
    val_roc_auc = (
        round(float(roc_auc_score(y_val, val_norm_scores)), 4)
        if len(np.unique(y_val)) > 1
        else None
    )
    val_metrics["roc_auc"] = val_roc_auc

    # Benign training reference medians for sensitivity-based explainability
    benign_reference = {
        feat: round(float(train_fit_df[feat].median()), 6)
        for feat in FEATURE_ORDER
    }

    models_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, models_dir / "anomaly_model.joblib")
    joblib.dump(scaler, models_dir / "scaler.joblib")

    calibration = {
        "method": "validation_percentile_min_max_clipped",
        "lower_percentile_description": "5th percentile of validation benign raw anomaly scores",
        "upper_percentile_description": "99th percentile of all validation raw anomaly scores",
        "lower_bound": round(lower_bound, 8),
        "upper_bound": round(upper_bound, 8),
        "anomaly_classification_threshold": best_thr,
        "validation_metrics": val_metrics,
        "note": (
            "Normalized score is an anomaly indicator in [0, 1], not a calibrated "
            "attack probability."
        ),
    }
    (models_dir / "score_calibration.json").write_text(
        json.dumps(calibration, indent=2), encoding="utf-8"
    )

    policy_config = {
        "model_version": MODEL_VERSION,
        "combined_risk_formula": "R = A + (1 - A) * C",
        "access_policy_thresholds": {
            "allow_below": 0.40,
            "challenge_below": 0.70,
            "deny_at_or_above": 0.70,
        },
        "contextual_weights": {
            "request_frequency": 0.30,
            "failed_auth_attempts": 0.25,
            "failed_mfa_attempts": 0.25,
            "unfamiliar_device": 0.10,
            "ip_change": 0.10,
        },
        "contextual_limits": {
            "window_seconds": 10,
            "req_freq_low": 5,
            "req_freq_high": 25,
            "failed_auth_saturation": 3,
            "failed_mfa_saturation": 3,
        },
        "telemetry_freshness_seconds": 120,
        "step_up_mfa_validity_seconds": 300,
    }
    (models_dir / "policy_config.json").write_text(
        json.dumps(policy_config, indent=2), encoding="utf-8"
    )

    split_info = {}
    if manifest_path.exists():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        split_info = manifest.get("partitions", {})

    metadata = {
        "model_version": MODEL_VERSION,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "algorithm": "IsolationForest",
        "model_parameters": {
            "n_estimators": 150,
            "contamination": "auto",
            "random_state": RANDOM_SEED,
        },
        "random_seed": RANDOM_SEED,
        "feature_order": FEATURE_ORDER,
        "feature_units": FEATURE_UNITS,
        "feature_limitations": (
            "Only 4 flow-level features are used; payload content, port semantics, "
            "and multi-flow temporal sequences are outside this feature subset."
        ),
        "preprocessing": {
            "scaler": "StandardScaler",
            "scaling_note": (
                "Isolation Forest is tree-based and does not inherently require "
                "scaling; StandardScaler is fit exclusively on benign training data "
                "for pipeline consistency."
            ),
            "benign_reference_medians": benign_reference,
        },
        "training_rows_total": int(len(train_df)),
        "training_rows_fit": int(len(train_fit_df)),
        "partitions_summary": split_info,
        "calibration": calibration,
    }
    (models_dir / "model_metadata.json").write_text(
        json.dumps(metadata, indent=2), encoding="utf-8"
    )

    return metadata


def main() -> None:
    base_dir = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description="Train Isolation Forest for ZTNA.")
    parser.add_argument(
        "--processed-dir",
        type=Path,
        default=base_dir / "dataset" / "processed",
    )
    parser.add_argument(
        "--models-dir",
        type=Path,
        default=base_dir / "models",
    )
    args = parser.parse_args()

    meta = train_and_calibrate(args.processed_dir, args.models_dir)
    print(f"Training complete. Model version: {meta['model_version']}")
    print(f"Fit rows (benign): {meta['training_rows_fit']}")
    print(f"Validation metrics: {json.dumps(meta['calibration']['validation_metrics'])}")


if __name__ == "__main__":
    main()

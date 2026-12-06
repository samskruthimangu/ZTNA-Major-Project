"""
Offline Machine-Learning Evaluation on Untouched CICIDS2017 Test Partition.

Evaluates the trained Isolation Forest model and validation-selected anomaly
threshold on held-out test records. Saves numerical metrics, confusion matrix,
and distribution/ROC charts to ai-service/results/.
"""

from __future__ import annotations

import argparse
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)

from preprocess import FEATURE_ORDER
from train import normalize_scores


def evaluate_model(
    processed_dir: Path,
    models_dir: Path,
    results_dir: Path,
) -> Dict:
    """Evaluate trained model on untouched test.csv and save metrics and plots."""
    test_path = processed_dir / "test.csv"
    model_path = models_dir / "anomaly_model.joblib"
    scaler_path = models_dir / "scaler.joblib"
    cal_path = models_dir / "score_calibration.json"
    meta_path = models_dir / "model_metadata.json"

    for p in [test_path, model_path, scaler_path, cal_path, meta_path]:
        if not p.exists():
            raise FileNotFoundError(f"Required artifact or dataset missing: {p}")

    test_df = pd.read_csv(test_path)
    model = joblib.load(model_path)
    scaler = joblib.load(scaler_path)
    calibration = json.loads(cal_path.read_text(encoding="utf-8"))
    metadata = json.loads(meta_path.read_text(encoding="utf-8"))

    lower_bound = float(calibration["lower_bound"])
    upper_bound = float(calibration["upper_bound"])
    threshold = float(calibration["anomaly_classification_threshold"])

    X_test = test_df[FEATURE_ORDER].to_numpy(dtype=np.float64)
    y_test = test_df["is_attack"].to_numpy(dtype=int)

    t0 = time.perf_counter()
    X_test_scaled = scaler.transform(X_test)
    raw_scores = -model.score_samples(X_test_scaled)
    norm_scores = normalize_scores(raw_scores, lower_bound, upper_bound)
    total_batch_sec = time.perf_counter() - t0

    # Measure single-record inference latency over 200 samples
    sample_n = min(200, len(X_test))
    latencies_ms = []
    for i in range(sample_n):
        row = X_test[i : i + 1]
        s0 = time.perf_counter()
        _ = -model.score_samples(scaler.transform(row))
        latencies_ms.append((time.perf_counter() - s0) * 1000.0)

    y_pred = (norm_scores >= threshold).astype(int)
    cm = confusion_matrix(y_test, y_pred, labels=[0, 1])
    tn, fp, fn, tp = [int(x) for x in cm.ravel()]

    acc = float(accuracy_score(y_test, y_pred))
    prec = float(precision_score(y_test, y_pred, zero_division=0))
    rec = float(recall_score(y_test, y_pred, zero_division=0))
    f1 = float(f1_score(y_test, y_pred, zero_division=0))
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0
    roc_auc = float(roc_auc_score(y_test, norm_scores)) if len(np.unique(y_test)) > 1 else None

    benign_scores = norm_scores[y_test == 0]
    attack_scores = norm_scores[y_test == 1]

    results_dir.mkdir(parents=True, exist_ok=True)

    # 1. Anomaly score distribution plot
    plt.figure(figsize=(8, 4.5))
    plt.hist(benign_scores, bins=50, alpha=0.65, label="Benign", density=True, color="#22d3ee")
    plt.hist(attack_scores, bins=50, alpha=0.65, label="Attack", density=True, color="#f43f5e")
    plt.axvline(threshold, color="#facc15", linestyle="--", linewidth=1.8, label=f"Threshold ({threshold})")
    plt.title("Normalized Anomaly Indicator Distribution (Untouched Test Set)")
    plt.xlabel("Normalized Anomaly Indicator (0-1)")
    plt.ylabel("Density")
    plt.legend()
    plt.tight_layout()
    plt.savefig(results_dir / "score_distribution.png", dpi=150)
    plt.close()

    # 2. Confusion matrix plot
    fig, ax = plt.subplots(figsize=(5, 4.5))
    im = ax.imshow(cm, cmap="Blues")
    ax.set_xticks([0, 1])
    ax.set_yticks([0, 1])
    ax.set_xticklabels(["Pred Benign", "Pred Anomaly"])
    ax.set_yticklabels(["True Benign", "True Anomaly"])
    for i in range(2):
        for j in range(2):
            ax.text(j, i, f"{cm[i, j]:,}", ha="center", va="center", color="black")
    ax.set_title("Isolation Forest Confusion Matrix (Test Set)")
    fig.colorbar(im, ax=ax)
    plt.tight_layout()
    plt.savefig(results_dir / "confusion_matrix.png", dpi=150)
    plt.close()

    # 3. ROC curve
    if roc_auc is not None:
        fpr_curve, tpr_curve, _ = roc_curve(y_test, norm_scores)
        plt.figure(figsize=(6, 4.5))
        plt.plot(fpr_curve, tpr_curve, color="#06b6d4", lw=2, label=f"ROC-AUC = {roc_auc:.4f}")
        plt.plot([0, 1], [0, 1], color="gray", linestyle="--", lw=1)
        plt.title("ROC Curve — Isolation Forest (Untouched Test Set)")
        plt.xlabel("False Positive Rate")
        plt.ylabel("True Positive Rate")
        plt.legend(loc="lower right")
        plt.tight_layout()
        plt.savefig(results_dir / "roc_curve.png", dpi=150)
        plt.close()

    report = {
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "model_version": metadata.get("model_version"),
        "dataset_partition": "test.csv (untouched held-out days)",
        "test_records": int(len(test_df)),
        "benign_records": int((y_test == 0).sum()),
        "attack_records": int((y_test == 1).sum()),
        "anomaly_classification_threshold": threshold,
        "metrics": {
            "accuracy": round(acc, 4),
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1_score": round(f1, 4),
            "false_positive_rate": round(fpr, 4),
            "false_negative_rate": round(fnr, 4),
            "roc_auc": round(roc_auc, 4) if roc_auc is not None else None,
        },
        "confusion_matrix": {
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "tp": tp,
        },
        "score_distribution_summary": {
            "benign_mean": round(float(np.mean(benign_scores)), 4),
            "benign_p95": round(float(np.percentile(benign_scores, 95)), 4),
            "attack_mean": round(float(np.mean(attack_scores)), 4),
            "attack_p50": round(float(np.percentile(attack_scores, 50)), 4),
        },
        "inference_latency": {
            "batch_total_seconds": round(total_batch_sec, 4),
            "single_record_mean_ms": round(float(np.mean(latencies_ms)), 3),
            "single_record_p95_ms": round(float(np.percentile(latencies_ms, 95)), 3),
        },
        "protocol_note": (
            "Labels were used exclusively for offline metric computation on untouched test.csv. "
            "Threshold and calibration bounds were fixed from val.csv prior to test evaluation."
        ),
    }

    (results_dir / "ml_evaluation_results.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    return report


def main() -> None:
    base_dir = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description="Evaluate Isolation Forest on test set.")
    parser.add_argument("--processed-dir", type=Path, default=base_dir / "dataset" / "processed")
    parser.add_argument("--models-dir", type=Path, default=base_dir / "models")
    parser.add_argument("--results-dir", type=Path, default=base_dir / "results")
    args = parser.parse_args()

    report = evaluate_model(args.processed_dir, args.models_dir, args.results_dir)
    print("ML Evaluation complete:")
    print(json.dumps(report["metrics"], indent=2))
    print("Confusion matrix:", report["confusion_matrix"])


if __name__ == "__main__":
    main()

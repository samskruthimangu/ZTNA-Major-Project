"""Unit tests for CICIDS2017 preprocessing, ML calibration, risk engine, FastAPI PDP, and replay mapper."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ai-service"))
sys.path.insert(0, str(ROOT / "telemetry-replay"))

from preprocess import FEATURE_ORDER, load_and_clean_csv, run_preprocessing  # noqa: E402
from train import normalize_scores  # noqa: E402
from risk_engine import compute_combined_risk, compute_contextual_risk, recommend_policy  # noqa: E402
from schemas import GatewayContext  # noqa: E402
from main import app  # noqa: E402
from session_mapper import ReplayCatalog, build_replay_event  # noqa: E402


def test_preprocessing_cleaning_and_leakage_prevention(tmp_path: Path):
    raw_dir = tmp_path / "raw"
    out_dir = tmp_path / "processed"
    raw_dir.mkdir()

    # Create synthetic CSVs named after Monday (train) and Wednesday (test)
    # Include NaN, Inf, negative invalid row, and a duplicate row that overlaps across train & test
    monday = pd.DataFrame(
        {
            " Flow Duration ": [100, 200, np.nan, 300, -5],
            " Total Fwd Packets": [2, 4, 1, 5, 2],
            "Flow Bytes/s ": [1000.0, 2000.0, 500.0, np.inf, 100.0],
            " Packet Length Mean": [50.0, 60.0, 40.0, 70.0, 20.0],
            " Label": ["BENIGN", "BENIGN", "BENIGN", "BENIGN", "BENIGN"],
        }
    )
    wednesday = pd.DataFrame(
        {
            "Flow Duration": [100, 5000, 5000],
            "Total Fwd Packets": [2, 50, 50],
            "Flow Bytes/s": [1000.0, 950000.0, 950000.0],
            "Packet Length Mean": [50.0, 400.0, 400.0],
            "Label": ["BENIGN", "DoS Hulk", "DoS Hulk"],
        }
    )
    monday.to_csv(raw_dir / "Monday-WorkingHours.pcap_ISCX.csv", index=False)
    wednesday.to_csv(raw_dir / "Wednesday-workingHours.pcap_ISCX.csv", index=False)

    manifest = run_preprocessing(raw_dir, out_dir)
    # Monday had 5 raw rows: 1 NaN, 1 Inf, 1 negative -> 2 clean benign rows
    assert manifest["partitions"]["train"]["rows"] == 2
    # Wednesday had 3 raw rows: 1 cross-partition overlap with Monday (100,2,1000,50) + 1 within-partition dup -> 1 row
    assert manifest["partitions"]["test"]["rows"] == 1
    assert manifest["partitions"]["test"]["cross_partition_overlap_removed"] == 1
    assert manifest["partitions"]["test"]["within_partition_duplicates_removed"] == 1


def test_score_normalization_and_combined_risk_formula():
    norm = normalize_scores(np.array([0.3, 0.5, 0.7, 0.9]), lower_bound=0.4, upper_bound=0.8)
    assert np.allclose(norm, [0.0, 0.25, 0.75, 1.0])

    # R = A + (1 - A) * C
    assert compute_combined_risk(0.0, 0.0) == 0.0
    assert compute_combined_risk(0.5, 0.5) == 0.75
    assert compute_combined_risk(1.0, 0.8) == 1.0

    assert recommend_policy(0.39) == ("ALLOW", "LOW")
    assert recommend_policy(0.40) == ("CHALLENGE", "MEDIUM")
    assert recommend_policy(0.69) == ("CHALLENGE", "MEDIUM")
    assert recommend_policy(0.70) == ("DENY", "HIGH")


def test_contextual_risk_deterministic():
    low_ctx = GatewayContext(requests_in_10s_window=2)
    c_low, _, factors_low = compute_contextual_risk(low_ctx)
    assert c_low == 0.0
    assert factors_low == []

    high_ctx = GatewayContext(
        requests_in_10s_window=30,
        failed_auth_attempts=3,
        failed_mfa_attempts=3,
        unfamiliar_device=True,
        ip_changed=True,
    )
    c_high, contrib, factors_high = compute_contextual_risk(high_ctx)
    assert c_high == 1.0
    assert len(factors_high) == 5
    assert sum(contrib.values()) == pytest.approx(1.0, abs=1e-4)


def test_fastapi_pdp_endpoints_and_auth():
    with TestClient(app) as client:
        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["model_loaded"] is True

        # Unauthenticated request rejected
        unauth = client.post("/predict-risk", json={})
        assert unauth.status_code == 401

        # Dataset label rejected by strict schema
        bad_payload = {
            "request_id": "r1",
            "session_id": "s1",
            "features": {
                "flow_duration": 100.0,
                "total_fwd_packets": 2.0,
                "flow_bytes_s": 5000.0,
                "packet_length_mean": 40.0,
            },
            "telemetry_timestamp": "2026-12-04T00:00:00Z",
            "telemetry_source": "CICIDS2017_REPLAY",
            "label": "BENIGN",
        }
        rejected = client.post(
            "/predict-risk",
            headers={"X-Service-Token": "dev-ai-internal-token"},
            json=bad_payload,
        )
        assert rejected.status_code == 422

        # Valid request returns prediction + sensitivity explanation
        valid_payload = {
            "request_id": "r2",
            "session_id": "s1",
            "features": {
                "flow_duration": 100.0,
                "total_fwd_packets": 2.0,
                "flow_bytes_s": 5000.0,
                "packet_length_mean": 40.0,
            },
            "context": {
                "requests_in_10s_window": 1,
                "failed_auth_attempts": 0,
                "failed_mfa_attempts": 0,
                "unfamiliar_device": False,
                "ip_changed": False,
            },
            "telemetry_timestamp": "2026-12-04T00:00:00Z",
            "telemetry_source": "CICIDS2017_REPLAY",
        }
        ok = client.post(
            "/predict-risk",
            headers={"X-Service-Token": "dev-ai-internal-token"},
            json=valid_payload,
        )
        assert ok.status_code == 200
        body = ok.json()
        assert body["recommended_decision"] in ("ALLOW", "CHALLENGE", "DENY")
        assert body["explanation"]["explanation_type"] == "sensitivity_based_not_causal"
        assert len(body["explanation"]["feature_sensitivity"]) == 4


def test_replay_event_strips_labels():
    replay_csv = ROOT / "ai-service" / "dataset" / "processed" / "replay.csv"
    models_dir = ROOT / "ai-service" / "models"
    catalog = ReplayCatalog(replay_csv, models_dir)
    records = catalog.get_scenario_records("NORMAL")
    assert len(records) > 0
    evt = build_replay_event(
        record=records[0],
        assignment_id="asgn-1",
        session_id="sess-1",
        sequence_number=1,
    )
    assert "label" not in evt
    assert "is_attack" not in evt
    assert evt["telemetry_source"] == "CICIDS2017_REPLAY"
    assert list(evt["features"].keys()) == FEATURE_ORDER

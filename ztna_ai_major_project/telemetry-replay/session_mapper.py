"""
Controlled CICIDS2017 Replay Partition Loader & Session Event Builder.

Reads ONLY the held-out demonstration replay partition (replay.csv).
Never transmits dataset labels or label-derived fields in runtime replay events.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

import joblib
import numpy as np
import pandas as pd

FEATURE_ORDER = [
    "flow_duration",
    "total_fwd_packets",
    "flow_bytes_s",
    "packet_length_mean",
]


class ReplayCatalog:
    """Manages held-out CICIDS2017 replay records and scenario sequences."""

    def __init__(self, replay_csv: Path, models_dir: Path) -> None:
        if not replay_csv.exists():
            raise FileNotFoundError(f"Replay partition not found: {replay_csv}")

        self.df = pd.read_csv(replay_csv)
        if len(self.df) == 0:
            raise ValueError("Replay partition is empty.")

        # Score offline with trained model solely to organize demonstration scenarios
        model = joblib.load(models_dir / "anomaly_model.joblib")
        scaler = joblib.load(models_dir / "scaler.joblib")
        cal = json.loads((models_dir / "score_calibration.json").read_text(encoding="utf-8"))
        low = float(cal["lower_bound"])
        high = float(cal["upper_bound"])

        X = self.df[FEATURE_ORDER].to_numpy(dtype=np.float64)
        raw = -model.score_samples(scaler.transform(X))
        span = max(high - low, 1e-12)
        self.df["_offline_indicator"] = np.clip((raw - low) / span, 0.0, 1.0)

        self.normal_pool = self.df[
            (self.df["is_attack"] == 0) & (self.df["_offline_indicator"] < 0.30)
        ].reset_index(drop=True)
        if len(self.normal_pool) == 0:
            self.normal_pool = self.df[self.df["is_attack"] == 0].reset_index(drop=True)

        self.moderate_pool = self.df[
            (self.df["_offline_indicator"] >= 0.42) & (self.df["_offline_indicator"] < 0.68)
        ].reset_index(drop=True)
        if len(self.moderate_pool) == 0:
            self.moderate_pool = self.df[self.df["_offline_indicator"] >= 0.35].reset_index(drop=True)

        self.high_pool = self.df[self.df["_offline_indicator"] >= 0.72].reset_index(drop=True)
        if len(self.high_pool) == 0:
            self.high_pool = self.df.sort_values("_offline_indicator", ascending=False).head(200).reset_index(drop=True)

    def get_scenario_records(
        self, scenario: str, record_id: Optional[str] = None
    ) -> List[Dict]:
        """Return an ordered list of sanitized feature records (no labels)."""
        if record_id:
            match = self.df[self.df["record_id"] == record_id]
            if len(match) > 0:
                return [self._row_to_clean_record(match.iloc[0])]

        scenario_upper = scenario.upper()
        if scenario_upper == "NORMAL":
            rows = self.normal_pool.head(30)
            return [self._row_to_clean_record(r) for _, r in rows.iterrows()]
        if scenario_upper == "MODERATE_ANOMALY":
            rows = self.moderate_pool.head(20)
            return [self._row_to_clean_record(r) for _, r in rows.iterrows()]
        if scenario_upper == "HIGH_ANOMALY":
            rows = self.high_pool.head(15)
            return [self._row_to_clean_record(r) for _, r in rows.iterrows()]
        if scenario_upper == "NORMAL_TO_SUSPICIOUS":
            seq = []
            for _, r in self.normal_pool.head(3).iterrows():
                seq.append(self._row_to_clean_record(r))
            for _, r in self.moderate_pool.head(2).iterrows():
                seq.append(self._row_to_clean_record(r))
            for _, r in self.high_pool.head(5).iterrows():
                seq.append(self._row_to_clean_record(r))
            return seq
        raise ValueError(f"Unknown replay scenario: {scenario}")

    def list_scenario_samples(self) -> Dict:
        return {
            "scenarios": [
                {
                    "name": "NORMAL",
                    "description": "Benign held-out CICIDS2017 flows (low anomaly indicator)",
                    "availableCount": int(len(self.normal_pool)),
                    "sampleRecordIds": self.normal_pool["record_id"].head(5).tolist(),
                },
                {
                    "name": "MODERATE_ANOMALY",
                    "description": "Moderately anomalous held-out CICIDS2017 flows (medium indicator)",
                    "availableCount": int(len(self.moderate_pool)),
                    "sampleRecordIds": self.moderate_pool["record_id"].head(5).tolist(),
                },
                {
                    "name": "HIGH_ANOMALY",
                    "description": "Highly anomalous held-out CICIDS2017 flows (high indicator)",
                    "availableCount": int(len(self.high_pool)),
                    "sampleRecordIds": self.high_pool["record_id"].head(5).tolist(),
                },
                {
                    "name": "NORMAL_TO_SUSPICIOUS",
                    "description": "Controlled escalation sequence: 3 normal -> 2 moderate -> 5 high anomaly flows",
                    "availableCount": 10,
                    "sampleRecordIds": [],
                },
            ]
        }

    @staticmethod
    def _row_to_clean_record(row: pd.Series) -> Dict:
        """Strip all dataset labels; return only record_id and the 4 flow features."""
        return {
            "record_id": str(row["record_id"]),
            "features": {
                "flow_duration": float(row["flow_duration"]),
                "total_fwd_packets": float(row["total_fwd_packets"]),
                "flow_bytes_s": float(row["flow_bytes_s"]),
                "packet_length_mean": float(row["packet_length_mean"]),
            },
        }


def build_replay_event(
    *,
    record: Dict,
    assignment_id: str,
    session_id: str,
    sequence_number: int,
    event_id: Optional[str] = None,
    replay_timestamp: Optional[str] = None,
) -> Dict:
    """Construct a sanitized runtime replay event payload (no labels)."""
    return {
        "event_id": event_id or f"rpl-{uuid.uuid4()}",
        "record_id": record["record_id"],
        "assignment_id": assignment_id,
        "session_id": session_id,
        "sequence_number": sequence_number,
        "replay_timestamp": replay_timestamp or datetime.now(timezone.utc).isoformat(),
        "telemetry_source": "CICIDS2017_REPLAY",
        "features": record["features"],
    }

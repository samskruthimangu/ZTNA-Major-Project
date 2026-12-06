"""
CICIDS2017 Dataset Discovery, Validation, Cleaning, and Leakage-Resistant Partitioning.

Uses the exact four initial network-flow features:
    1. Flow Duration        -> flow_duration      (microseconds)
    2. Total Fwd Packets    -> total_fwd_packets  (count)
    3. Flow Bytes/s         -> flow_bytes_s       (bytes/second)
    4. Packet Length Mean   -> packet_length_mean (bytes)

Source-day partitioning prevents temporal and capture-group leakage across
train, validation, test, and demonstration replay splits.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import numpy as np
import pandas as pd

FEATURE_MAP: Dict[str, str] = {
    "flow duration": "flow_duration",
    "total fwd packets": "total_fwd_packets",
    "flow bytes/s": "flow_bytes_s",
    "packet length mean": "packet_length_mean",
}

FEATURE_ORDER: List[str] = [
    "flow_duration",
    "total_fwd_packets",
    "flow_bytes_s",
    "packet_length_mean",
]

FEATURE_UNITS: Dict[str, str] = {
    "flow_duration": "microseconds",
    "total_fwd_packets": "packets",
    "flow_bytes_s": "bytes/second",
    "packet_length_mean": "bytes",
}

# Source-day aware partition assignment (disjoint capture sessions)
DEFAULT_PARTITION_RULES: Dict[str, str] = {
    "monday-workinghours": "train",
    "tuesday-workinghours": "val",
    "thursday-workinghours-morning-webattacks": "val",
    "friday-workinghours-morning": "val",
    "wednesday-workinghours": "test",
    "thursday-workinghours-afternoon-infilteration": "test",
    "friday-workinghours-afternoon-portscan": "test",
    "friday-workinghours-afternoon-ddos": "replay",
}


def normalize_column_name(col: str) -> str:
    """Normalize a CSV column header by stripping and collapsing whitespace."""
    return re.sub(r"\s+", " ", col.strip().lower())


def discover_csv_files(dataset_dir: Path) -> List[Path]:
    """Discover CICIDS2017 CSV files in the given directory."""
    if not dataset_dir.exists() or not dataset_dir.is_dir():
        return []
    return sorted(dataset_dir.glob("*.csv"))


def assign_partition_by_filename(filename: str) -> str:
    """Assign a CSV file to train, val, test, or replay based on source-day."""
    lower_name = filename.lower()
    for prefix, partition in DEFAULT_PARTITION_RULES.items():
        if prefix in lower_name:
            return partition
    # Deterministic fallback hash if an unknown filename is supplied
    digest = int(hashlib.sha256(lower_name.encode("utf-8")).hexdigest(), 16)
    return ["train", "val", "test", "replay"][digest % 4]


def _feature_signature(df: pd.DataFrame) -> pd.Series:
    """Create a deterministic string signature of the 4 rounded feature values."""
    rounded = df[FEATURE_ORDER].round(6).astype(str)
    return rounded.agg("|".join, axis=1)


def load_and_clean_csv(
    csv_path: Path,
) -> Tuple[pd.DataFrame, Dict[str, int]]:
    """
    Load a single CICIDS2017 CSV, validate required columns, clean invalid/inf/NaN rows,
    and preserve source_file and stable record_id.
    """
    stats = {
        "raw_rows": 0,
        "missing_or_nan_rows": 0,
        "infinite_rows": 0,
        "negative_invalid_rows": 0,
        "clean_rows": 0,
    }

    # Read header first to map normalized column names to exact original column names
    header_df = pd.read_csv(csv_path, nrows=0, encoding="utf-8", encoding_errors="replace")
    norm_to_orig: Dict[str, str] = {}
    for orig_col in header_df.columns:
        norm = normalize_column_name(orig_col)
        if norm not in norm_to_orig:
            norm_to_orig[norm] = orig_col

    required_norms = list(FEATURE_MAP.keys()) + ["label"]
    missing = [c for c in required_norms if c not in norm_to_orig]
    if missing:
        raise ValueError(
            f"Missing required columns in {csv_path.name}: {missing}"
        )

    usecols = [norm_to_orig[c] for c in required_norms]
    df = pd.read_csv(
        csv_path,
        usecols=usecols,
        encoding="utf-8",
        encoding_errors="replace",
        low_memory=False,
    )
    stats["raw_rows"] = len(df)

    # Rename to internal canonical names
    rename_map = {norm_to_orig[k]: v for k, v in FEATURE_MAP.items()}
    rename_map[norm_to_orig["label"]] = "label"
    df = df.rename(columns=rename_map)

    # Preserve stable record_id using original 0-based row index in source file
    stem = csv_path.stem.replace(".pcap_ISCX", "")
    df["source_file"] = csv_path.name
    df["record_id"] = [f"{stem}_{i}" for i in range(len(df))]

    # Normalize label text
    df["label"] = df["label"].astype(str).str.strip()
    df["is_attack"] = (df["label"].str.upper() != "BENIGN").astype(int)

    # Convert features to uniform float64 numeric type
    for feat in FEATURE_ORDER:
        df[feat] = pd.to_numeric(df[feat], errors="coerce").astype(np.float64)

    # Detect and drop infinite values
    inf_mask = np.isinf(df[FEATURE_ORDER]).any(axis=1)
    stats["infinite_rows"] = int(inf_mask.sum())
    df = df.loc[~inf_mask].copy()

    # Detect and drop NaN / missing values
    nan_mask = df[FEATURE_ORDER].isna().any(axis=1) | (df["label"] == "") | (df["label"].str.lower() == "nan")
    stats["missing_or_nan_rows"] = int(nan_mask.sum())
    df = df.loc[~nan_mask].copy()

    # Detect and drop physically invalid negative values for duration, counts, byte rates, lengths
    neg_mask = (
        (df["flow_duration"] < 0)
        | (df["total_fwd_packets"] < 0)
        | (df["flow_bytes_s"] < 0)
        | (df["packet_length_mean"] < 0)
    )
    stats["negative_invalid_rows"] = int(neg_mask.sum())
    df = df.loc[~neg_mask].copy()

    stats["clean_rows"] = len(df)
    ordered_cols = ["record_id", "source_file", *FEATURE_ORDER, "label", "is_attack"]
    return df[ordered_cols].reset_index(drop=True), stats


def run_preprocessing(
    dataset_dir: Path,
    output_dir: Path,
    max_replay_benign: int = 5000,
    max_replay_attack: int = 5000,
) -> Dict:
    """
    Execute full CICIDS2017 preprocessing and leakage-resistant partitioning.
    Returns the split manifest dictionary.
    """
    csv_files = discover_csv_files(dataset_dir)
    if not csv_files:
        raise FileNotFoundError(
            f"No CICIDS2017 CSV files found in {dataset_dir}. "
            "Place genuine CICIDS2017 CSV files in Datasets/ and re-run."
        )

    output_dir.mkdir(parents=True, exist_ok=True)

    partition_frames: Dict[str, List[pd.DataFrame]] = {
        "train": [],
        "val": [],
        "test": [],
        "replay": [],
    }
    file_stats: Dict[str, Dict] = {}

    for csv_path in csv_files:
        partition = assign_partition_by_filename(csv_path.name)
        df_clean, stats = load_and_clean_csv(csv_path)
        stats["assigned_partition"] = partition
        file_stats[csv_path.name] = stats
        partition_frames[partition].append(df_clean)

    partitions: Dict[str, pd.DataFrame] = {}
    within_partition_dups: Dict[str, int] = {}

    for part_name, frames in partition_frames.items():
        if frames:
            combined = pd.concat(frames, ignore_index=True)
        else:
            combined = pd.DataFrame(
                columns=["record_id", "source_file", *FEATURE_ORDER, "label", "is_attack"]
            )

        # Within-partition deduplication on 4 features + label
        before = len(combined)
        combined = combined.drop_duplicates(subset=[*FEATURE_ORDER, "label"]).reset_index(drop=True)
        within_partition_dups[part_name] = before - len(combined)
        partitions[part_name] = combined

    # Train partition uses exclusively BENIGN records
    train_df = partitions["train"]
    train_non_benign_excluded = int((train_df["is_attack"] != 0).sum())
    train_df = train_df[train_df["is_attack"] == 0].reset_index(drop=True)
    partitions["train"] = train_df

    # Cross-partition leakage prevention: remove any feature signature from val/test/replay
    # that already appeared in an earlier priority partition (train > val > test > replay).
    seen_signatures = set(_feature_signature(partitions["train"]))
    cross_partition_removed: Dict[str, int] = {"train": 0}

    for part_name in ["val", "test", "replay"]:
        df_part = partitions[part_name]
        if len(df_part) == 0:
            cross_partition_removed[part_name] = 0
            continue
        sigs = _feature_signature(df_part)
        keep_mask = ~sigs.isin(seen_signatures)
        removed = int((~keep_mask).sum())
        cross_partition_removed[part_name] = removed
        df_part = df_part.loc[keep_mask].reset_index(drop=True)
        partitions[part_name] = df_part
        seen_signatures.update(sigs.loc[keep_mask])

    # Create a balanced, manageable replay pool from the held-out replay partition
    # while preserving full replay partition if smaller than caps.
    replay_df = partitions["replay"]
    if len(replay_df) > 0:
        benign_replay = replay_df[replay_df["is_attack"] == 0]
        attack_replay = replay_df[replay_df["is_attack"] == 1]
        if len(benign_replay) > max_replay_benign:
            benign_replay = benign_replay.sample(n=max_replay_benign, random_state=42)
        if len(attack_replay) > max_replay_attack:
            attack_replay = attack_replay.sample(n=max_replay_attack, random_state=42)
        partitions["replay"] = (
            pd.concat([benign_replay, attack_replay], ignore_index=True)
            .sort_values("record_id")
            .reset_index(drop=True)
        )

    # Save processed CSVs
    saved_paths: Dict[str, str] = {}
    partition_summary: Dict[str, Dict] = {}

    for part_name, df_part in partitions.items():
        out_path = output_dir / f"{part_name}.csv"
        df_part.to_csv(out_path, index=False)
        saved_paths[part_name] = str(out_path)
        label_counts = df_part["label"].value_counts().to_dict()
        partition_summary[part_name] = {
            "rows": int(len(df_part)),
            "benign_rows": int((df_part["is_attack"] == 0).sum()),
            "attack_rows": int((df_part["is_attack"] == 1).sum()),
            "within_partition_duplicates_removed": within_partition_dups[part_name],
            "cross_partition_overlap_removed": cross_partition_removed[part_name],
            "label_distribution": {str(k): int(v) for k, v in label_counts.items()},
            "source_files": sorted(df_part["source_file"].unique().tolist()) if len(df_part) > 0 else [],
        }

    manifest = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "dataset_dir": str(dataset_dir.resolve()),
        "splitting_strategy": "source_day_disjoint_with_cross_partition_feature_deduplication",
        "feature_order": FEATURE_ORDER,
        "feature_units": FEATURE_UNITS,
        "train_non_benign_excluded": train_non_benign_excluded,
        "file_stats": file_stats,
        "partitions": partition_summary,
        "saved_files": saved_paths,
    }

    manifest_path = output_dir / "split_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def main() -> None:
    default_dataset_dir = Path(__file__).resolve().parents[2] / "Datasets"
    default_output_dir = Path(__file__).resolve().parent / "dataset" / "processed"

    parser = argparse.ArgumentParser(description="Preprocess CICIDS2017 CSV files.")
    parser.add_argument(
        "--dataset-dir",
        type=Path,
        default=Path(os.environ.get("CICIDS_DATASET_DIR", str(default_dataset_dir))),
        help="Directory containing raw CICIDS2017 CSV files.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=default_output_dir,
        help="Directory to write processed partitions and split_manifest.json.",
    )
    args = parser.parse_args()

    manifest = run_preprocessing(args.dataset_dir, args.output_dir)
    print("Preprocessing completed successfully.")
    for name, info in manifest["partitions"].items():
        print(
            f"  {name:6s}: {info['rows']:7d} rows "
            f"(benign={info['benign_rows']}, attack={info['attack_rows']}, "
            f"cross_dup_removed={info['cross_partition_overlap_removed']})"
        )


if __name__ == "__main__":
    main()

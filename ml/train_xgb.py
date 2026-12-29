"""Train and evaluate XGBoost on DistriNet improved CIC-IDS2017.

Rules strictly enforced:
- Map all '*- Attempted' labels to 'BENIGN'.
- Drop duplicates on feature columns.
- Exclude id, Flow ID, Src IP, Src Port, Dst IP, Dst Port, Timestamp, Label, Attempted Category.
- Sort by Timestamp and split by time (70/15/15) WITHIN EACH class — never random split.
- No SMOTE, no ensemble, no deep learning.
- Report per-class precision, recall, F1, false-positive rate, and known misses honestly.
- Export held-out Portscan feature vectors for the deterministic replay demo.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

import numpy as np
import pandas as pd
import xgboost as xgb
from sklearn.metrics import precision_recall_fscore_support

ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "ml" / "data"
ARTIFACTS_DIR = ROOT / "ml" / "artifacts"
ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)

EXCLUDE_COLS = {
    "id",
    "Flow ID",
    "Src IP",
    "Src Port",
    "Dst IP",
    "Dst Port",
    "Timestamp",
    "Label",
    "Attempted Category",
}

MAX_BENIGN_PER_DAY = 60_000  # Keeps training fast on a single laptop while preserving temporal coverage
MAX_ATTACK_ROWS_PER_CLASS = 35_000  # Caps giant DoS/Portscan classes in order across time


def load_and_clean() -> tuple[pd.DataFrame, list[str]]:
    csv_files = sorted(DATA_DIR.glob("*.csv"))
    assert csv_files, f"No CSV files found in {DATA_DIR}"
    frames: list[pd.DataFrame] = []
    feature_cols: list[str] | None = None

    for path in csv_files:
        print(f"Loading {path.name}...")
        df = pd.read_csv(path, low_memory=False)
        raw_rows = len(df)
        if feature_cols is None:
            feature_cols = [c for c in df.columns if c not in EXCLUDE_COLS]
        # Treat all 'Attempted' labels as BENIGN
        df["Label"] = df["Label"].astype(str).apply(
            lambda x: "BENIGN" if "Attempted" in x else x.strip()
        )
        # Keep only Timestamp, Label, and numeric feature columns
        keep = ["Timestamp", "Label"] + feature_cols
        df = df[keep].copy()
        df["Timestamp"] = pd.to_datetime(df["Timestamp"], errors="coerce")
        df = df.dropna(subset=["Timestamp"])
        lost_ts = raw_rows - len(df)
        # Convert features to numeric float32, sanitize inf/nan
        for c in feature_cols:
            df[c] = pd.to_numeric(df[c], errors="coerce").astype(np.float32)
        df[feature_cols] = df[feature_cols].replace([np.inf, -np.inf], np.nan).fillna(0.0)
        # Drop exact feature duplicates within day
        before_dedup = len(df)
        df = df.drop_duplicates(subset=feature_cols + ["Label"])
        lost_dedup = before_dedup - len(df)
        print(
            f"  {path.name}: raw={raw_rows:,} | lost_timestamp={lost_ts:,} | "
            f"lost_dedup={lost_dedup:,} | remaining={len(df):,}"
        )
        df = df.sort_values("Timestamp")

        # Subsample BENIGN uniformly along time so laptop RAM/CPU stays healthy
        benign = df[df["Label"] == "BENIGN"]
        attacks = df[df["Label"] != "BENIGN"]
        if len(benign) > MAX_BENIGN_PER_DAY:
            idx = np.linspace(0, len(benign) - 1, MAX_BENIGN_PER_DAY, dtype=int)
            benign = benign.iloc[idx]
        frames.append(pd.concat([benign, attacks], ignore_index=True))

    full = pd.concat(frames, ignore_index=True)
    assert feature_cols is not None

    # Drop constant columns
    non_const = [c for c in feature_cols if full[c].nunique(dropna=False) > 1]
    dropped = sorted(set(feature_cols) - set(non_const))
    print(f"Dropped {len(dropped)} constant columns: {dropped}")

    # Cap huge attack classes evenly across time
    parts: list[pd.DataFrame] = []
    for label, grp in full.groupby("Label"):
        grp = grp.sort_values("Timestamp")
        if label != "BENIGN" and len(grp) > MAX_ATTACK_ROWS_PER_CLASS:
            idx = np.linspace(0, len(grp) - 1, MAX_ATTACK_ROWS_PER_CLASS, dtype=int)
            grp = grp.iloc[idx]
        parts.append(grp)
    full = pd.concat(parts, ignore_index=True)
    return full, non_const


def temporal_split(df: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Split 70% train / 15% val / 15% test strictly by Timestamp WITHIN each class."""
    trains, vals, tests = [], [], []
    for label, grp in df.groupby("Label"):
        grp = grp.sort_values("Timestamp")
        n = len(grp)
        if n < 5:
            # Tiny classes go into train+test note (cannot meaningfully 3-way split)
            trains.append(grp)
            continue
        t_end = max(1, int(n * 0.70))
        v_end = max(t_end + 1, int(n * 0.85))
        if v_end >= n:
            v_end = n - 1
        trains.append(grp.iloc[:t_end])
        vals.append(grp.iloc[t_end:v_end])
        tests.append(grp.iloc[v_end:])
    return (
        pd.concat(trains, ignore_index=True),
        pd.concat(vals, ignore_index=True),
        pd.concat(tests, ignore_index=True),
    )


def main() -> None:
    t0 = time.time()
    df, feature_cols = load_and_clean()
    print(f"Cleaned dataset: {len(df):,} rows, {len(feature_cols)} features, {df['Label'].nunique()} classes")

    train_df, val_df, test_df = temporal_split(df)
    print(f"Split sizes (temporal per class): train={len(train_df):,}, val={len(val_df):,}, test={len(test_df):,}")

    labels_sorted = sorted(train_df["Label"].unique())
    label_to_id = {lbl: i for i, lbl in enumerate(labels_sorted)}
    id_to_label = {i: lbl for lbl, i in label_to_id.items()}

    X_train = train_df[feature_cols].to_numpy(dtype=np.float32)
    y_train = train_df["Label"].map(label_to_id).to_numpy(dtype=np.int32)
    X_val = val_df[feature_cols].to_numpy(dtype=np.float32)
    y_val = val_df["Label"].map(label_to_id).to_numpy(dtype=np.int32)
    X_test = test_df[feature_cols].to_numpy(dtype=np.float32)
    y_test = test_df["Label"].map(label_to_id).to_numpy(dtype=np.int32)

    model = xgb.XGBClassifier(
        objective="multi:softprob",
        num_class=len(labels_sorted),
        n_estimators=180,
        max_depth=6,
        learning_rate=0.1,
        subsample=0.8,
        colsample_bytree=0.8,
        tree_method="hist",
        eval_metric="mlogloss",
        random_state=42,
        n_jobs=4,
    )
    print("Training XGBoost...")
    model.fit(X_train, y_train, eval_set=[(X_val, y_val)], verbose=False)

    print("Evaluating on held-out temporal test split...")
    y_pred = model.predict(X_test)
    p, r, f1, supp = precision_recall_fscore_support(
        y_test, y_pred, labels=list(range(len(labels_sorted))), zero_division=0
    )

    per_class = []
    known_misses = []
    for i, lbl in enumerate(labels_sorted):
        tp = int(np.sum((y_test == i) & (y_pred == i)))
        fp = int(np.sum((y_test != i) & (y_pred == i)))
        fn = int(np.sum((y_test == i) & (y_pred != i)))
        tn = int(np.sum((y_test != i) & (y_pred != i)))
        fpr = round(float(fp / max(1, fp + tn)), 6)
        entry = {
            "class": lbl,
            "support": int(supp[i]),
            "precision": round(float(p[i]), 4),
            "recall": round(float(r[i]), 4),
            "f1": round(float(f1[i]), 4),
            "fpr": fpr,
            "tp": tp,
            "fp": fp,
            "fn": fn,
        }
        per_class.append(entry)
        if supp[i] > 0 and r[i] < 0.50:
            known_misses.append({"class": lbl, "support": int(supp[i]), "recall": round(float(r[i]), 4)})

    # Overall binary attack vs benign FPR and attack miss rate (attack predicted as BENIGN)
    benign_id = label_to_id["BENIGN"]
    actual_benign = y_test == benign_id
    pred_attack = y_pred != benign_id
    actual_attack = y_test != benign_id
    pred_benign = y_pred == benign_id
    overall_fpr = round(float(np.sum(actual_benign & pred_attack) / max(1, np.sum(actual_benign))), 6)
    overall_attack_miss_rate = round(
        float(np.sum(actual_attack & pred_benign) / max(1, np.sum(actual_attack))), 6
    )

    # Save artifacts
    model.save_model(str(ARTIFACTS_DIR / "xgb_model.json"))
    with (ARTIFACTS_DIR / "feature_cols.json").open("w", encoding="utf-8") as fh:
        json.dump(feature_cols, fh, indent=2)
    with (ARTIFACTS_DIR / "label_map.json").open("w", encoding="utf-8") as fh:
        json.dump({str(k): v for k, v in id_to_label.items()}, fh, indent=2)

    # Export 12 real held-out Portscan rows for deterministic replay
    ps_rows = test_df[test_df["Label"] == "Portscan"].head(12)
    heldout_portscan = [
        {c: round(float(row[c]), 6) for c in feature_cols} for _, row in ps_rows.iterrows()
    ]
    with (ARTIFACTS_DIR / "heldout_replay.json").open("w", encoding="utf-8") as fh:
        json.dump({"portscan_features": heldout_portscan}, fh)

    report = {
        "model": "XGBClassifier (hist, no SMOTE, no ensemble)",
        "dataset": "DistriNet improved CIC-IDS2017",
        "split_method": "70/15/15 temporal split within each class",
        "attempted_policy": "All '*- Attempted' labels mapped to BENIGN",
        "excluded_columns": sorted(EXCLUDE_COLS),
        "feature_count": len(feature_cols),
        "train_rows": int(len(train_df)),
        "val_rows": int(len(val_df)),
        "test_rows": int(len(test_df)),
        "overall_benign_fpr": overall_fpr,
        "overall_attack_miss_rate": overall_attack_miss_rate,
        "per_class": per_class,
        "known_misses": known_misses,
        "training_seconds": round(time.time() - t0, 1),
    }
    with (ARTIFACTS_DIR / "eval_report.json").open("w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)

    print(
        f"\nDone in {report['training_seconds']}s | overall benign FPR={overall_fpr:.4%} | "
        f"overall attack miss rate={overall_attack_miss_rate:.4%}"
    )
    print(f"Known misses (recall < 0.50): {known_misses}")
    for row in per_class:
        print(f"  {row['class']:<28s} sup={row['support']:5d} P={row['precision']:.3f} R={row['recall']:.3f} F1={row['f1']:.3f} FPR={row['fpr']:.4f}")


if __name__ == "__main__":
    main()

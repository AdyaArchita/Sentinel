"""Application configuration and feature flags for Sentinel.

P1/P2 features (ML, SHAP, LLM summary) are guarded by flags so P0 always runs.
"""
from __future__ import annotations

import os
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
CONTRACTS_DIR = ROOT_DIR / "contracts"
TOPOLOGY_PATH = CONTRACTS_DIR / "topology.json"
ML_ARTIFACTS_DIR = ROOT_DIR / "ml" / "artifacts"
MODEL_PATH = ML_ARTIFACTS_DIR / "xgb_model.json"
FEATURES_PATH = ML_ARTIFACTS_DIR / "feature_cols.json"
LABEL_MAP_PATH = ML_ARTIFACTS_DIR / "label_map.json"
HELDOUT_REPLAY_PATH = ML_ARTIFACTS_DIR / "heldout_replay.json"
EVAL_REPORT_PATH = ML_ARTIFACTS_DIR / "eval_report.json"
DB_PATH = Path(os.getenv("SENTINEL_DB_PATH", str(ROOT_DIR / "sentinel.db")))

# Feature flags (P1/P2 degrade cleanly without breaking P0)
ENABLE_ML = os.getenv("SENTINEL_ENABLE_ML", "true").lower() in ("1", "true", "yes")
ENABLE_SHAP = os.getenv("SENTINEL_ENABLE_SHAP", "true").lower() in ("1", "true", "yes")
ENABLE_LLM = os.getenv("SENTINEL_ENABLE_LLM", "true").lower() in ("1", "true", "yes")
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")
OPENAI_MODEL = os.getenv("SENTINEL_LLM_MODEL", "gpt-4o-mini")

# Replay timing
REPLAY_TICK_SEC = float(os.getenv("SENTINEL_REPLAY_TICK_SEC", "0.35"))
REPLAY_SPEED = float(os.getenv("SENTINEL_REPLAY_SPEED", "2.0"))

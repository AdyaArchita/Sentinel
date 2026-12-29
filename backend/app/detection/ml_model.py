"""Layer 1: XGBoost per-flow classifier with graceful fallback if model is absent."""
from __future__ import annotations

import json
import logging
from typing import Optional

from ..config import ENABLE_ML, FEATURES_PATH, LABEL_MAP_PATH, MODEL_PATH
from ..models import Alert, Flow
from .explain import explain_prediction

logger = logging.getLogger(__name__)


class MLDetector:
    def __init__(self) -> None:
        self.model = None
        self.feature_cols: list[str] = []
        self.label_map: dict[int, str] = {}
        self.loaded = False
        self._seq = 0
        self._alerted_pairs: set[tuple[str, str, str]] = set()
        if ENABLE_ML:
            self._try_load()

    def reset(self) -> None:
        self._seq = 0
        self._alerted_pairs.clear()

    def _try_load(self) -> None:
        if not (MODEL_PATH.exists() and FEATURES_PATH.exists() and LABEL_MAP_PATH.exists()):
            logger.info("ML artifacts not found yet; running rules-only mode.")
            return
        try:
            import xgboost as xgb  # type: ignore

            model = xgb.XGBClassifier()
            model.load_model(str(MODEL_PATH))
            with FEATURES_PATH.open("r", encoding="utf-8") as fh:
                self.feature_cols = json.load(fh)
            with LABEL_MAP_PATH.open("r", encoding="utf-8") as fh:
                raw_map = json.load(fh)
                self.label_map = {int(k): v for k, v in raw_map.items()}
            self.model = model
            self.loaded = True
            logger.info("Loaded XGBoost model with %d features and %d classes.", len(self.feature_cols), len(self.label_map))
        except Exception as exc:  # pragma: no cover - defensive fallback
            logger.warning("Failed to load ML model (%s); continuing rules-only.", exc)
            self.loaded = False

    def predict_flow(self, flow: Flow) -> Optional[Alert]:
        """Run XGBoost strictly on flow.features (no IPs, ports, timestamps, or IDs)."""
        if not self.loaded or self.model is None or flow.phase == "baseline":
            return None
        if not flow.features:
            return None

        import numpy as np

        vec = np.array([[float(flow.features.get(c, 0.0)) for c in self.feature_cols]], dtype=np.float32)
        vec = np.nan_to_num(vec, nan=0.0, posinf=0.0, neginf=0.0)
        probs = self.model.predict_proba(vec)[0]
        pred_idx = int(np.argmax(probs))
        pred_label = self.label_map.get(pred_idx, "BENIGN")
        conf = float(probs[pred_idx])

        if pred_label == "BENIGN" or conf < 0.65:
            return None

        dedup_key = (flow.src_host, flow.dst_host, pred_label)
        if dedup_key in self._alerted_pairs:
            return None
        self._alerted_pairs.add(dedup_key)

        self._seq += 1
        mitre_id, mitre_name = _label_to_mitre(pred_label)
        shap_feats = explain_prediction(self.model, vec, self.feature_cols, pred_idx)

        explanation = f"XGBoost classified flow as {pred_label} ({conf:.0%} probability)."
        if shap_feats:
            top = shap_feats[0]
            explanation += f" Top driver: {top.plain_english}"

        return Alert(
            alert_id=f"ml-{self._seq:04d}",
            event_ids=[flow.flow_id],
            sim_time_sec=flow.sim_time_sec,
            layer="ml",
            detector="xgboost_flow_classifier",
            severity="high" if pred_label in ("Portscan", "Infiltration - Portscan") else "medium",
            confidence=round(conf, 4),
            title=f"ML detected {pred_label}: {flow.src_host} → {flow.dst_host}",
            src_host=flow.src_host,
            dst_host=flow.dst_host,
            username=None,
            mitre_id=mitre_id,
            mitre_name=mitre_name,
            data_origin=flow.data_origin,
            explanation=explanation,
            shap_features=shap_feats,
            raw_evidence={
                "model": "xgboost",
                "predicted_class": pred_label,
                "probability": round(conf, 4),
                "feature_count": len(self.feature_cols),
            },
        )


def _label_to_mitre(label: str) -> tuple[Optional[str], Optional[str]]:
    low = label.lower()
    if "portscan" in low:
        return "T1046", "Network Service Discovery"
    if "patator" in low or "brute force" in low:
        return "T1110", "Brute Force"
    if "dos" in low or "ddos" in low:
        return "T1498", "Network Denial of Service"
    if "infiltration" in low:
        return "T1021", "Remote Services"
    return None, None

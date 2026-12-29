"""SHAP plain-English feature explanations for XGBoost flow alerts."""
from __future__ import annotations

import logging
from typing import Any

from ..config import ENABLE_SHAP
from ..models import ShapFeature

logger = logging.getLogger(__name__)

_explainer_cache: dict[int, Any] = {}

FEATURE_GLOSSARY: dict[str, str] = {
    "Flow Duration": "how long the connection lasted",
    "Total Fwd Packet": "number of outbound packets sent",
    "Total Bwd packets": "number of reply packets received",
    "Flow Bytes/s": "data transfer rate (bytes per second)",
    "Flow Packets/s": "packet rate (packets per second)",
    "SYN Flag Count": "number of connection-initiation (SYN) flags",
    "RST Flag Count": "number of abrupt reset (RST) flags",
    "Fwd RST Flags": "abrupt connection-reset (RST) flags sent by the source",
    "Bwd RST Flags": "abrupt connection-reset (RST) flags sent by the receiver",
    "PSH Flag Count": "number of immediate-push (PSH) flags",
    "ACK Flag Count": "number of acknowledgment (ACK) flags",
    "FIN Flag Count": "number of connection-close (FIN) flags",
    "Average Packet Size": "average packet size in bytes",
    "Packet Length Mean": "mean packet payload length",
    "FWD Init Win Bytes": "initial TCP window size from the sender",
    "Bwd Init Win Bytes": "initial TCP window size from the receiver",
    "Flow IAT Mean": "average gap between consecutive packets",
    "Down/Up Ratio": "ratio of download to upload packets",
}


def explain_prediction(model: Any, vec: Any, feature_cols: list[str], class_idx: int, top_k: int = 4) -> list[ShapFeature]:
    if not ENABLE_SHAP:
        return []
    try:
        import numpy as np
        import shap  # type: ignore

        key = id(model)
        explainer = _explainer_cache.get(key)
        if explainer is None:
            explainer = shap.TreeExplainer(model)
            _explainer_cache[key] = explainer

        shap_vals = explainer.shap_values(vec)
        if isinstance(shap_vals, list):
            vals = np.array(shap_vals[class_idx])[0]
        elif hasattr(shap_vals, "ndim") and shap_vals.ndim == 3:
            vals = shap_vals[0, :, class_idx]
        else:
            vals = np.array(shap_vals)[0]

        order = np.argsort(np.abs(vals))[::-1][:top_k]
        out: list[ShapFeature] = []
        for idx in order:
            name = feature_cols[int(idx)]
            impact = float(vals[int(idx)])
            fval = float(vec[0, int(idx)])
            direction = "pushed toward" if impact >= 0 else "pushed away from"
            gloss = FEATURE_GLOSSARY.get(name, f"feature '{name}'")
            out.append(
                ShapFeature(
                    feature=name,
                    value=round(fval, 3),
                    impact=round(impact, 4),
                    plain_english=f"{name}={fval:.1f} ({gloss}) {direction} attack ({impact:+.2f})",
                )
            )
        return out
    except Exception as exc:  # pragma: no cover - defensive fallback
        logger.debug("SHAP explanation skipped: %s", exc)
        return []

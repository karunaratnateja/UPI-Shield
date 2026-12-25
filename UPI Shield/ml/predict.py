"""Cached ML prediction module for UPI Shield.

Loads `ml/saved_model/rf_url_model.joblib` safely without retraining on Streamlit reruns.
If no trained model exists, honestly reports that ML training is pending a labelled dataset.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import streamlit as st

from ml.feature_extraction import extract_url_features

ML_DIR = Path(__file__).resolve().parent
SAVED_MODEL_DIR = ML_DIR / "saved_model"
MODEL_PATH = SAVED_MODEL_DIR / "rf_url_model.joblib"
METRICS_PATH = SAVED_MODEL_DIR / "model_metrics.json"
METADATA_PATH = ML_DIR / "model_metadata.json"


@st.cache_resource(show_spinner=False)
def _load_cached_model(model_path_str: str, mtime: float) -> Any:
    """Load trained joblib model once per file modification time."""
    return joblib.load(model_path_str)


def get_model_status() -> dict[str, Any]:
    """Return availability and evaluation metadata of the trained ML model."""
    if not MODEL_PATH.exists():
        return {
            "available": False,
            "status": "ML Training Pending (No labelled dataset trained yet)",
            "metrics": None,
        }

    metrics = None
    meta_file = METADATA_PATH if METADATA_PATH.exists() else METRICS_PATH
    if meta_file.exists():
        try:
            metrics = json.loads(meta_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            metrics = None

    return {
        "available": True,
        "status": "Trained Random Forest Classifier Active",
        "metrics": metrics,
    }


def predict_url_fraud(url: str) -> dict[str, Any]:
    """Predict phishing/fraud probability for an HTTP/HTTPS URL if a trained model exists."""
    if not MODEL_PATH.exists():
        return {
            "available": False,
            "status": "ML training pending — operating in rule-based + threat-intel mode.",
            "fraud_probability": None,
            "predicted_label": None,
        }

    try:
        mtime = MODEL_PATH.stat().st_mtime
        clf = _load_cached_model(str(MODEL_PATH), mtime)
        features = np.array([extract_url_features(url)], dtype=float)
        proba = clf.predict_proba(features)[0]
        fraud_prob = float(proba[1]) if len(proba) > 1 else float(proba[0])
        pred_label = int(fraud_prob >= 0.5)
        return {
            "available": True,
            "status": "Trained Random Forest Classifier",
            "fraud_probability": round(fraud_prob, 4),
            "predicted_label": pred_label,
        }
    except Exception as exc:
        return {
            "available": False,
            "status": f"Trained model could not be loaded ({type(exc).__name__}).",
            "fraud_probability": None,
            "predicted_label": None,
        }

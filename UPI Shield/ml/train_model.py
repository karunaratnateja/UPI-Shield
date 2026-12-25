"""ML dataset validation, model training, comparison & evaluation for UPI Shield.

Requires a legitimate, documented, labelled CSV dataset placed in `data/datasets/`
(default: `data/datasets/url_fraud_dataset.csv`) with URL and binary label columns.

Intentionally refuses to invent synthetic training data or fabricated accuracy metrics.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ml.evaluate import evaluate_classifier
from ml.feature_extraction import FEATURE_NAMES, extract_url_features

DATASETS_DIR = PROJECT_ROOT / "data" / "datasets"
DEFAULT_DATASET_PATH = DATASETS_DIR / "url_fraud_dataset.csv"
SAVED_MODEL_DIR = PROJECT_ROOT / "ml" / "saved_model"
MODEL_PATH = SAVED_MODEL_DIR / "rf_url_model.joblib"
METRICS_PATH = SAVED_MODEL_DIR / "model_metrics.json"
METADATA_PATH = PROJECT_ROOT / "ml" / "model_metadata.json"

LABEL_MAP = {
    "0": 0, "legitimate": 0, "benign": 0, "safe": 0, "good": 0, "ham": 0,
    "1": 1, "phishing": 1, "malicious": 1, "fraud": 1, "bad": 1, "spam": 1,
}


def find_dataset_path() -> Path | None:
    """Locate a CSV dataset in `data/datasets/` if present."""
    if DEFAULT_DATASET_PATH.exists():
        return DEFAULT_DATASET_PATH
    if DATASETS_DIR.exists():
        csvs = sorted(DATASETS_DIR.glob("*.csv"))
        if csvs:
            return csvs[0]
    return None


def load_and_validate_dataset(dataset_path: Path) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Load, validate, and clean a labelled URL dataset without fabricating rows."""
    if not dataset_path.exists():
        raise FileNotFoundError(
            f"Labelled dataset not found at {dataset_path}. "
            "Place a documented CSV with 'url' and 'label' columns in data/datasets/."
        )

    df = pd.read_csv(dataset_path)
    cols_lower = {c.lower().strip(): c for c in df.columns}
    url_col = cols_lower.get("url")
    label_col = cols_lower.get("label") or cols_lower.get("status") or cols_lower.get("class")

    if not url_col or not label_col:
        raise ValueError("Dataset CSV must contain 'url' and 'label' (or 'status'/'class') columns.")

    raw_count = int(len(df))
    work = df[[url_col, label_col]].rename(columns={url_col: "url", label_col: "raw_label"})
    missing_count = int(work.isna().any(axis=1).sum())
    work = work.dropna(subset=["url", "raw_label"]).copy()

    work["url"] = work["url"].astype(str).str.strip()
    work = work[work["url"] != ""]
    dup_count = int(work.duplicated(subset=["url"]).sum())
    work = work.drop_duplicates(subset=["url"]).copy()

    def _map_label(val: Any) -> int | None:
        key = str(val).strip().lower()
        if key in LABEL_MAP:
            return LABEL_MAP[key]
        try:
            num = int(float(key))
            return num if num in (0, 1) else None
        except ValueError:
            return None

    work["label"] = work["raw_label"].apply(_map_label)
    invalid_labels = int(work["label"].isna().sum())
    work = work.dropna(subset=["label"]).copy()
    work["label"] = work["label"].astype(int)

    if len(work) < 20:
        raise ValueError(
            f"Dataset has only {len(work)} valid unique rows after cleaning; at least 20 are required."
        )

    counts = work["label"].value_counts().to_dict()
    if len(counts) < 2:
        raise ValueError("Dataset must contain both legitimate (0) and phishing/fraudulent (1) samples.")

    pos = int(counts.get(1, 0))
    neg = int(counts.get(0, 0))
    ratio = round(min(pos, neg) / max(pos, neg), 4)

    report = {
        "dataset_file": dataset_path.name,
        "dataset_scope": "URL lexical/structural classification (legitimate vs. phishing/malicious URLs; not all phishing URLs are UPI-specific).",
        "raw_rows": raw_count,
        "missing_rows_dropped": missing_count,
        "duplicate_urls_dropped": dup_count,
        "invalid_labels_dropped": invalid_labels,
        "clean_rows": int(len(work)),
        "class_distribution": {"legitimate_0": neg, "malicious_1": pos},
        "minority_majority_ratio": ratio,
        "imbalanced_warning": ratio < 0.35,
    }
    return work[["url", "label"]], report


def train_and_evaluate(dataset_path: Path | None = None) -> dict[str, Any]:
    """Train RandomForestClassifier (primary) and compare LogisticRegression & DecisionTree."""
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.linear_model import LogisticRegression
    from sklearn.model_selection import train_test_split
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import StandardScaler
    from sklearn.tree import DecisionTreeClassifier

    resolved = dataset_path or find_dataset_path()
    if resolved is None:
        raise FileNotFoundError(
            f"No CSV dataset found in {DATASETS_DIR}. "
            "Training skipped; place a labelled CSV (url, label) in data/datasets/."
        )

    clean_df, data_report = load_and_validate_dataset(resolved)
    X = np.array([extract_url_features(u) for u in clean_df["url"]], dtype=float)
    y = clean_df["label"].values

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    # Primary model: Random Forest
    rf = RandomForestClassifier(
        n_estimators=200,
        max_depth=14,
        random_state=42,
        class_weight="balanced",
        n_jobs=1,
    )
    rf.fit(X_train, y_train)
    rf_metrics = evaluate_classifier(y_test, rf.predict(X_test))

    # Comparison models (Pipeline with StandardScaler prevents data leakage)
    lr = Pipeline([
        ("scaler", StandardScaler()),
        ("clf", LogisticRegression(max_iter=1000, class_weight="balanced", random_state=42)),
    ])
    lr.fit(X_train, y_train)
    lr_metrics = evaluate_classifier(y_test, lr.predict(X_test))

    dt = DecisionTreeClassifier(max_depth=12, class_weight="balanced", random_state=42)
    dt.fit(X_train, y_train)
    dt_metrics = evaluate_classifier(y_test, dt.predict(X_test))

    metadata = {
        "primary_model": "RandomForestClassifier",
        "feature_names": FEATURE_NAMES,
        "feature_count": len(FEATURE_NAMES),
        "train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "dataset": data_report,
        "accuracy": rf_metrics["accuracy"],
        "precision": rf_metrics["precision"],
        "recall": rf_metrics["recall"],
        "f1_score": rf_metrics["f1_score"],
        "confusion_matrix": rf_metrics["confusion_matrix"],
        "model_comparison": {
            "RandomForestClassifier": rf_metrics,
            "LogisticRegression": lr_metrics,
            "DecisionTreeClassifier": dt_metrics,
        },
    }

    SAVED_MODEL_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(rf, MODEL_PATH)
    METRICS_PATH.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    METADATA_PATH.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    return metadata


if __name__ == "__main__":
    try:
        res = train_and_evaluate()
        print("Model trained & evaluated successfully:")
        print(json.dumps(res, indent=2))
    except Exception as exc:
        print(f"ML training pending: {exc}")
        sys.exit(1)

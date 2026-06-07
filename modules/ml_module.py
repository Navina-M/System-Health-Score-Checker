"""
Machine Learning Module
Trains a Random Forest + XGBoost ensemble on synthetic security feature data,
predicts risk level and security score, and supports anomaly detection.
"""

import os
import json
import joblib
import numpy as np
from pathlib import Path
from datetime import datetime

try:
    from sklearn.ensemble import RandomForestClassifier, RandomForestRegressor
    from sklearn.preprocessing import LabelEncoder
    from sklearn.model_selection import train_test_split
    from sklearn.metrics import classification_report, mean_absolute_error
    import xgboost as xgb
    ML_AVAILABLE = True
except ImportError:
    ML_AVAILABLE = False

MODEL_DIR = Path(__file__).parent.parent / "ml"
RF_CLF_PATH = MODEL_DIR / "rf_classifier.pkl"
XGB_REG_PATH = MODEL_DIR / "xgb_regressor.pkl"
LABEL_ENC_PATH = MODEL_DIR / "label_encoder.pkl"
META_PATH = MODEL_DIR / "model_meta.json"

FEATURE_NAMES = [
    "firewall_active",
    "antivirus_active",
    "total_processes",
    "suspicious_processes",
    "open_ports",
    "suspicious_ports",
    "network_connections",
    "external_connections",
    "suspicious_connections",
    "usb_devices",
    "updates_available",
    "pending_updates",
]

LABELS = ["Low", "Medium", "High", "Critical"]


def generate_training_data(n_samples: int = 5000) -> tuple:
    """
    Generate synthetic training data that mirrors real security postures.
    Each sample is a feature vector + risk label + numeric score.
    """
    np.random.seed(42)
    X, y_labels, y_scores = [], [], []

    for _ in range(n_samples):
        firewall = np.random.choice([0, 1], p=[0.25, 0.75])
        antivirus = np.random.choice([0, 1], p=[0.3, 0.7])
        total_proc = np.random.randint(30, 300)
        sus_proc = np.random.poisson(0.3) if antivirus else np.random.poisson(1.5)
        sus_proc = int(min(sus_proc, 15))
        open_ports = np.random.randint(1, 40)
        sus_ports = np.random.poisson(0.1) if firewall else np.random.poisson(0.8)
        sus_ports = int(min(sus_ports, 5))
        net_conn = np.random.randint(10, 200)
        ext_conn = np.random.randint(0, net_conn // 3)
        sus_conn = np.random.poisson(0.05) if firewall else np.random.poisson(0.5)
        sus_conn = int(min(sus_conn, 10))
        usb_count = np.random.poisson(0.8)
        updates_avail = np.random.choice([0, 1], p=[0.4, 0.6])
        pending_upd = np.random.randint(0, 30) if updates_avail else 0

        penalty = 0
        if not firewall:
            penalty += 25
        if not antivirus:
            penalty += 20
        penalty += min(sus_proc * 5, 15)
        penalty += min(sus_ports * 8, 15)
        penalty += min(max(0, open_ports - 10) * 1.5, 10)
        penalty += min(sus_conn * 5, 10)
        penalty += min(pending_upd * 1.5, 10)
        penalty += min(usb_count * 1, 5)

        score = max(0, 100 - penalty + np.random.normal(0, 3))
        score = round(min(100, max(0, score)), 1)

        if score >= 75:
            label = "Low"
        elif score >= 55:
            label = "Medium"
        elif score >= 30:
            label = "High"
        else:
            label = "Critical"

        X.append([
            firewall, antivirus, total_proc, sus_proc,
            open_ports, sus_ports, net_conn, ext_conn, sus_conn,
            usb_count, updates_avail, pending_upd
        ])
        y_labels.append(label)
        y_scores.append(score)

    return np.array(X), np.array(y_labels), np.array(y_scores)


def train_models(verbose: bool = True) -> dict:
    """Train RF classifier + XGBoost regressor and persist them to disk."""
    if not ML_AVAILABLE:
        return {"success": False, "error": "scikit-learn / xgboost not installed"}

    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    if verbose:
        print("[ML] Generating synthetic training data …")
    X, y_labels, y_scores = generate_training_data(n_samples=5000)

    le = LabelEncoder()
    le.fit(LABELS)
    y_enc = le.transform(y_labels)

    X_train, X_test, yl_train, yl_test, ys_train, ys_test = train_test_split(
        X, y_enc, y_scores, test_size=0.2, random_state=42, stratify=y_enc
    )

    if verbose:
        print("[ML] Training Random Forest classifier …")
    rf_clf = RandomForestClassifier(
        n_estimators=200, max_depth=12, min_samples_leaf=2,
        class_weight="balanced", random_state=42, n_jobs=-1
    )
    rf_clf.fit(X_train, yl_train)
    clf_accuracy = rf_clf.score(X_test, yl_test)

    if verbose:
        print("[ML] Training XGBoost regressor …")
    xgb_reg = xgb.XGBRegressor(
        n_estimators=300, max_depth=6, learning_rate=0.05,
        subsample=0.8, colsample_bytree=0.8, random_state=42,
        verbosity=0
    )
    xgb_reg.fit(X_train, ys_train)
    ys_pred = xgb_reg.predict(X_test)
    reg_mae = mean_absolute_error(ys_test, ys_pred)

    joblib.dump(rf_clf, RF_CLF_PATH)
    joblib.dump(xgb_reg, XGB_REG_PATH)
    joblib.dump(le, LABEL_ENC_PATH)

    meta = {
        "trained_at": datetime.now().isoformat(),
        "n_samples": 5000,
        "clf_accuracy": round(clf_accuracy * 100, 2),
        "reg_mae": round(reg_mae, 2),
        "feature_names": FEATURE_NAMES,
        "labels": LABELS,
        "feature_importances": dict(
            zip(FEATURE_NAMES, [round(float(v), 4) for v in rf_clf.feature_importances_])
        )
    }
    with open(META_PATH, "w") as f:
        json.dump(meta, f, indent=2)

    if verbose:
        print(f"[ML] Classifier accuracy: {clf_accuracy * 100:.1f}%")
        print(f"[ML] Regressor MAE: {reg_mae:.2f} points")
        print("[ML] Models saved.")

    return {
        "success": True,
        "clf_accuracy": round(clf_accuracy * 100, 2),
        "reg_mae": round(reg_mae, 2),
        "meta": meta
    }


def _load_models():
    """Load pre-trained models from disk, training if not present."""
    if not (RF_CLF_PATH.exists() and XGB_REG_PATH.exists()):
        train_models(verbose=False)
    rf_clf = joblib.load(RF_CLF_PATH)
    xgb_reg = joblib.load(XGB_REG_PATH)
    le = joblib.load(LABEL_ENC_PATH)
    return rf_clf, xgb_reg, le


def predict(features: list) -> dict:
    """
    Run ML inference on a feature vector extracted from a scan.

    Returns predicted risk label, confidence, predicted score,
    and per-feature importance.
    """
    if not ML_AVAILABLE:
        return {
            "available": False,
            "error": "ML libraries not installed",
            "predicted_label": None,
            "predicted_score": None,
        }

    try:
        rf_clf, xgb_reg, le = _load_models()
    except Exception as e:
        return {"available": False, "error": str(e), "predicted_label": None, "predicted_score": None}

    X = np.array(features).reshape(1, -1)

    label_idx = rf_clf.predict(X)[0]
    label = le.inverse_transform([label_idx])[0]
    probas = rf_clf.predict_proba(X)[0]
    label_proba = dict(zip(le.inverse_transform(range(len(probas))), [round(float(p) * 100, 1) for p in probas]))
    confidence = round(float(max(probas)) * 100, 1)

    predicted_score = float(xgb_reg.predict(X)[0])
    predicted_score = round(min(100, max(0, predicted_score)), 1)

    with open(META_PATH) as f:
        meta = json.load(f)
    importances = meta.get("feature_importances", {})

    return {
        "available": True,
        "predicted_label": label,
        "confidence": confidence,
        "label_probabilities": label_proba,
        "predicted_score": predicted_score,
        "feature_importances": importances,
        "model_accuracy": meta.get("clf_accuracy"),
        "model_mae": meta.get("reg_mae"),
        "trained_at": meta.get("trained_at"),
    }


def get_model_info() -> dict:
    """Return metadata about the currently trained models."""
    if not ML_AVAILABLE:
        return {"available": False}
    if not META_PATH.exists():
        return {"available": False, "trained": False}
    with open(META_PATH) as f:
        meta = json.load(f)
    return {"available": True, "trained": True, **meta}


def anomaly_score(features: list) -> dict:
    """
    Simple anomaly score based on distance from 'normal' security profile.
    The normal profile: firewall on, antivirus on, no suspicious items, few updates.
    """
    normal = [1, 1, 100, 0, 5, 0, 50, 5, 0, 1, 0, 0]
    feats = np.array(features, dtype=float)
    norm = np.array(normal, dtype=float)

    weights = np.array([5, 4, 0.01, 3, 0.2, 5, 0.02, 0.1, 4, 0.5, 2, 0.3])
    distance = float(np.sqrt(np.sum(weights * (feats - norm) ** 2)))
    anomaly_pct = min(100, round(distance / 15 * 100, 1))

    return {
        "anomaly_score": anomaly_pct,
        "is_anomalous": anomaly_pct > 60,
        "description": (
            "System behaviour significantly deviates from a normal security profile"
            if anomaly_pct > 60
            else "System behaviour is within normal range"
        )
    }

"""
Scikit-learn Random Forest & Logistic Regression threat classification module
for URL, UPI, and APK feature vectors.
"""
from dataclasses import dataclass
from typing import Dict, List
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler


@dataclass
class EnsemblePrediction:
    logistic_regression_score: int
    random_forest_score: int
    ensemble_score: int
    classification: str


def _build_training_dataset(n_features: int, seed: int = 42):
    rng = np.random.default_rng(seed)
    X_safe = rng.binomial(1, 0.08, size=(120, n_features)).astype(float)
    X_malicious = rng.binomial(1, 0.65, size=(120, n_features)).astype(float)
    X_malicious[:, 0] = rng.binomial(1, 0.85, size=120)
    X = np.vstack([X_safe, X_malicious])
    y = np.array([0] * 120 + [1] * 120)
    return X, y


class ThreatMlModels:
    def __init__(self) -> None:
        self.url_scaler = StandardScaler()
        X_url, y_url = _build_training_dataset(14, seed=42)
        X_url_scaled = self.url_scaler.fit_transform(X_url)

        self.url_lr = LogisticRegression(max_iter=500, random_state=42).fit(X_url_scaled, y_url)
        self.url_rf = RandomForestClassifier(n_estimators=100, max_depth=6, random_state=42).fit(X_url, y_url)

    def predict_url(self, feature_vector: List[float]) -> EnsemblePrediction:
        arr = np.array([feature_vector], dtype=float)
        lr_prob = float(self.url_lr.predict_proba(self.url_scaler.transform(arr))[0][1])
        rf_prob = float(self.url_rf.predict_proba(arr)[0][1])

        lr_score = round(lr_prob * 100)
        rf_score = round(rf_prob * 100)
        ensemble = min(100, max(0, round(lr_score * 0.48 + rf_score * 0.52)))
        verdict = "MALICIOUS" if ensemble >= 70 else ("SUSPICIOUS" if ensemble >= 32 else "SAFE")
        return EnsemblePrediction(lr_score, rf_score, ensemble, verdict)


if __name__ == "__main__":
    models = ThreatMlModels()
    sample_phish = [1, 0.6, 2, 0, 0, 0, 1, 0, 1, 2, 0, 1, 1, 0]
    print("Sample phishing URL prediction:", models.predict_url(sample_phish))

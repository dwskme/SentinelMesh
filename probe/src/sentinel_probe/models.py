"""Lightweight Linear (L2 Logistic Regression) & 2-Layer MLP Residual-Stream Probes."""

from __future__ import annotations

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler


class LinearActivationProbe:
    """L2-regularized linear probe: P(y=1 | h_l) = sigmoid(w^T z(h_l) + b)."""

    def __init__(self, c: float = 1.0, random_state: int = 42) -> None:
        self.pipeline = Pipeline(
            [
                ("scaler", StandardScaler()),
                ("clf", LogisticRegression(C=c, max_iter=500, random_state=random_state)),
            ]
        )

    def fit(self, x: np.ndarray, y: np.ndarray) -> LinearActivationProbe:
        self.pipeline.fit(x, y)
        return self

    def predict_proba(self, x: np.ndarray) -> np.ndarray:
        return self.pipeline.predict_proba(x)[:, 1]


class MLPActivationProbe:
    """2-Layer Bottleneck MLP probe (d_model -> 128 -> 1) testing non-linear separability."""

    def __init__(self, hidden_dim: int = 128, random_state: int = 42) -> None:
        self.pipeline = Pipeline(
            [
                ("scaler", StandardScaler()),
                (
                    "clf",
                    MLPClassifier(
                        hidden_layer_sizes=(hidden_dim,),
                        activation="relu",
                        alpha=1e-2,
                        max_iter=100,
                        early_stopping=True,
                        random_state=random_state,
                    ),
                ),
            ]
        )

    def fit(self, x: np.ndarray, y: np.ndarray) -> MLPActivationProbe:
        self.pipeline.fit(x, y)
        return self

    def predict_proba(self, x: np.ndarray) -> np.ndarray:
        return self.pipeline.predict_proba(x)[:, 1]

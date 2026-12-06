"""
unsup.py
========
One-Class SVM: the second unsupervised detector, next to the Isolation
Forest. Fitted on clean windows only, never shown an attack or a label.

A One-Class SVM learns a boundary around normal data in a kernel space
[Schoelkopf et al. 2001 -- the definition]; recent UAV intrusion detection
work uses it next to the Isolation Forest for exactly this unlabelled case
[Etemadi & Ahmed 2026, SN Computer Science 7:796].

Settings, and why
  features   the same 47 window features as every other model, standardised
             (an RBF kernel is distance based, so unscaled counts would
             dominate trust values in [0, 1])
  kernel     RBF, gamma = "scale" (scikit-learn default, 1 / (n_features * var))
  nu         0.05: an upper bound on the share of training windows treated
             as outliers [selected]; the alarm threshold is set separately
  threshold  the 99th percentile of the clean training windows' scores --
             the same rule as the Isolation Forest (train_ml.py, --alpha)
"""

from __future__ import annotations

import numpy as np

NU = 0.05
ALPHA = 0.01


def fit_ocsvm(X_clean: np.ndarray, alpha: float = ALPHA, nu: float = NU):
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler
    from sklearn.svm import OneClassSVM
    model = make_pipeline(StandardScaler(),
                          OneClassSVM(kernel="rbf", gamma="scale", nu=nu)).fit(X_clean)
    s = -model.decision_function(X_clean)
    return model, float(np.quantile(s, 1 - alpha))


def ocsvm_scores(model, X: np.ndarray) -> np.ndarray:
    """Higher = more anomalous (same direction as the Isolation Forest)."""
    return -model.decision_function(X)

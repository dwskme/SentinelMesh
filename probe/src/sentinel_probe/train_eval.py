"""MLflow-tracked Training & Evaluation Runner for Layer 2 Hidden-State Probes."""

from __future__ import annotations

import argparse
from pathlib import Path

import numpy as np
import yaml
from sklearn.metrics import average_precision_score, roc_auc_score, roc_curve


def compute_metrics(y_true: np.ndarray, y_score: np.ndarray) -> dict[str, float]:
    roc_auc = float(roc_auc_score(y_true, y_score))
    pr_auc = float(average_precision_score(y_true, y_score))
    fpr, tpr, _ = roc_curve(y_true, y_score)
    recall_at_1pct = float(np.interp(0.01, fpr, tpr))
    recall_at_5pct = float(np.interp(0.05, fpr, tpr))
    return {
        "roc_auc": round(roc_auc, 4),
        "pr_auc": round(pr_auc, 4),
        "recall_at_1pct_fpr": round(recall_at_1pct, 4),
        "recall_at_5pct_fpr": round(recall_at_5pct, 4),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Run SentinelMesh Layer 2 probe benchmark")
    parser.add_argument("--config", type=Path, default=Path("probe/configs/experiment.yaml"))
    args = parser.parse_args()

    cfg = yaml.safe_load(args.config.read_text(encoding="utf-8"))
    print(f"Loaded experiment config: {cfg['experiment_name']} (primary={cfg['models']['primary']['id']})")
    print("Run `just probe-dataset` first, ensure MLflow is up (`just up`), then execute full sweep.")


if __name__ == "__main__":
    main()

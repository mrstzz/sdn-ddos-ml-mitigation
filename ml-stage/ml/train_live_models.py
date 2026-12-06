"""Treina modelos separados com sessões locais; preserva os modelos CICDDoS2019."""

import argparse
import hashlib
import json
import time
from pathlib import Path

import joblib
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import SVC
from sklearn.tree import DecisionTreeClassifier

from live_features import FEATURES


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    data = pd.read_csv(args.dataset)
    train = data[data["split"] == "train"]
    validation = data[data["split"] == "validation"]
    if set(train["session"]) & set(validation["session"]):
        raise ValueError("Vazamento entre sessões de treino e validação")
    if set(train["target"]) != {0, 1} or set(validation["target"]) != {0, 1}:
        raise ValueError("Treino e validação precisam conter as duas classes")
    models = {
        "decision_tree": DecisionTreeClassifier(max_depth=8, class_weight="balanced", random_state=42),
        "random_forest": RandomForestClassifier(n_estimators=50, max_depth=10,
                                                class_weight="balanced", n_jobs=1, random_state=42),
        "svm": make_pipeline(StandardScaler(), SVC(kernel="rbf", class_weight="balanced")),
    }
    args.output.mkdir(parents=True, exist_ok=False)
    results = {}
    for name, model in models.items():
        start = time.perf_counter()
        model.fit(train[FEATURES], train["target"])
        elapsed = time.perf_counter() - start
        pred = model.predict(validation[FEATURES])
        results[name] = {
            "training_s": elapsed, "validation_windows": len(validation),
            "accuracy": accuracy_score(validation["target"], pred),
            "precision": precision_score(validation["target"], pred, zero_division=0),
            "recall": recall_score(validation["target"], pred, zero_division=0),
            "f1": f1_score(validation["target"], pred, zero_division=0),
            "confusion_matrix_labels_0_1": confusion_matrix(validation["target"], pred, labels=[0, 1]).tolist(),
        }
        joblib.dump({"schema": "mininet_windows_v1", "name": name, "features": FEATURES,
                     "model": model, "sklearn_version": sklearn.__version__,
                     "dataset_sha256": hashlib.sha256(args.dataset.read_bytes()).hexdigest()},
                    args.output / (name + ".joblib"))
    manifest = {"schema": "mininet_windows_v1", "features": FEATURES,
                "train_sessions": sorted(train["session"].unique().tolist()),
                "validation_sessions": sorted(validation["session"].unique().tolist()),
                "train_windows": len(train), "results": results,
                "limitation": "Validação de sessões Mininet; não equivale ao CICDDoS2019"}
    (args.output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()

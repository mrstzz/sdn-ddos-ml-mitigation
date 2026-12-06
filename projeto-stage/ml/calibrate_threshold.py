"""Congela um limiar usando somente amostras benignas de TREINO anteriores."""

import argparse
import csv
import hashlib
import json
from pathlib import Path

from live_features import FEATURES


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    with args.dataset.open(newline="") as file:
        rows = [row for row in csv.DictReader(file) if row["split"] == "train" and row["target"] == "0"]
    if not rows:
        raise ValueError("Sem amostras benignas de treino")
    maximum = max(float(row["packets_per_second"]) for row in rows)
    config = {"schema": "mininet_windows_v1", "name": "threshold", "features": FEATURES,
              "cutoff_pps": maximum * 1.5, "benign_train_max_pps": maximum,
              "calibration": "1.5 * max(pps em janelas benignas de treino); corte estritamente maior",
              "calibration_windows": len(rows), "calibration_sessions": sorted({row["session"] for row in rows}),
              "dataset_sha256": hashlib.sha256(args.dataset.read_bytes()).hexdigest(),
              "test_data_used": False}
    with args.output.open("x") as file:
        json.dump(config, file, indent=2)
        file.write("\n")
    print(json.dumps(config, indent=2))


if __name__ == "__main__":
    main()

"""Bateria C0-C5 do projeto: dois ataques distribuídos, intensidades e repetições."""

import argparse
import hashlib
import json
import os
import random
import shutil
import signal
import subprocess
import sys
import time
import uuid
from pathlib import Path

from run_ml_experiment import ROOT, VENV_PYTHON, MODELS, evaluate, json_file
from run_operational_experiment import describe, save_rows

sys.path.insert(0, str(ROOT / "ml"))
from evaluation_metrics import from_counts


METRICS = ["during_throughput_mbps", "legitimate_rtt_ms", "legitimate_loss_pct",
           "controller_cpu_mean_pct", "controller_rss_peak_mib", "sensor_cpu_mean_pct", "sensor_rss_peak_mib",
           "first_attack_packet_to_all_decisions_ms", "first_attack_packet_to_all_barriers_ms",
           "decision_to_barrier_mean_ms"]


def aggregate(rows):
    groups = {}
    for row in rows:
        key = "%s/%s/%spps" % (row["case"], row["scenario"], row["requested_rate_pps"])
        groups.setdefault(key, []).append(row)
    result = {}
    for key, members in groups.items():
        group = {"trials": len(members), "passed": sum(row["status"] == "PASS" for row in members),
                 "failed": sum(row["status"] != "PASS" for row in members)}
        for metric in METRICS:
            group[metric] = describe(row.get(metric) for row in members)
        for metric in ("accuracy", "precision", "recall", "f1", "false_positive_rate"):
            group[metric + "_per_trial"] = describe(row.get("predictive_metrics", {}).get(metric) for row in members)
        valid = [row["predictive_metrics"] for row in members if row.get("predictive_metrics")]
        if valid:
            group["predictive_pooled_counts"] = from_counts(**{
                key: sum(row[key] for row in valid) for key in ("tp", "tn", "fp", "fn")})
        result[key] = group
    return {"trials_completed": len(rows), "passed": sum(row["status"] == "PASS" for row in rows),
            "groups": result, "unit_of_replication": "uma rede + controlador + sensor novos por repetição",
            "note": "Janelas dentro da mesma sessão não são repetições independentes"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--models-dir", type=Path, required=True)
    parser.add_argument("--calibration-dataset", type=Path)
    parser.add_argument("--repetitions", type=int, default=3)
    parser.add_argument("--rates", type=int, nargs="+", default=[750, 1500])
    args = parser.parse_args()
    if os.geteuid() != 0 or args.repetitions < 1 or any(not 100 <= rate <= 3000 for rate in args.rates):
        parser.error("Execute com sudo; repetitions >= 1; rates entre 100 e 3000 pps")
    if len(set(args.rates)) != len(args.rates):
        parser.error("Não repita valores em rates")
    args.models_dir = args.models_dir.resolve()
    dataset = (args.calibration_dataset or ROOT / "results" / args.models_dir.name / "local_dataset.csv").resolve()
    os.environ["LC_ALL"] = "C"
    from mininet.log import setLogLevel
    setLogLevel("warning")
    output = ROOT / "results" / ("project_" + time.strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:6])
    output.mkdir()
    threshold = output / "threshold.json"
    subprocess.run([str(VENV_PYTHON), str(ROOT / "ml/calibrate_threshold.py"),
                    "--dataset", str(dataset), "--output", str(threshold)], check=True, cwd=ROOT)
    sources = [ROOT / name for name in [
        "controller/switch.py", "controller/ml_switch.py", "controller/monitor.py",
        "ml/live_features.py", "ml/live_sensor.py", "ml/calibrate_threshold.py", "ml/evaluation_metrics.py",
        "tools/run_project_experiment.py", "tools/run_ml_experiment.py", "tools/run_operational_experiment.py",
        "tools/ml_traffic.py"]]
    for source in sources:
        target = output / "sources" / source.relative_to(ROOT)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
    modes = [("C1", "no_mitigation", None), ("C2", "threshold", threshold)] + [
        ("C%d" % (3 + i), name, args.models_dir / (name + ".joblib")) for i, name in enumerate(MODELS)]
    schedule = []
    for rep in range(1, args.repetitions + 1):
        block = [{"case": "C0", "model": "no_mitigation", "path": None,
                  "scenario": "benign", "rate": 0, "repetition": rep}]
        for rate in args.rates:
            for scenario in ["distributed_udp", "distributed_syn"]:
                block += [dict(case=case, model=name, path=str(path) if path else None,
                               scenario=scenario, rate=rate, repetition=rep) for case, name, path in modes]
        random.Random(2026 + rep).shuffle(block)
        schedule += block
    json_file(output / "protocol.json", {
        "cases": {"C0": "normal sem defesa", "C1": "ataque sem defesa", "C2": "limiar",
                  "C3": "Decision Tree", "C4": "Random Forest", "C5": "SVM"},
        "repetitions": args.repetitions, "rates_requested_pps_per_host": args.rates,
        "attacker_count": 3, "victim": "10.0.0.5", "client": "10.0.0.4",
        "attack_duration_s": 6, "window_s": 0.5, "drop_hard_timeout_s": 30,
        "topology": "5 hosts, 1 OVS, links de 10 Mbit/s", "legitimate_target_mbps": 6,
        "calibration_dataset": str(dataset), "models_dir": str(args.models_dir),
        "dataset_sha256": hashlib.sha256(dataset.read_bytes()).hexdigest(),
        "model_hashes": {name: hashlib.sha256((args.models_dir / (name + ".joblib")).read_bytes()).hexdigest() for name in MODELS},
        "source_hashes": {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest() for path in sources},
        "schedule": schedule, "randomization": "blocos por repetição; seed=2026+rep",
        "predictive_unit": "janelas ativas completas entre +1.0s e +5.5s da fase de carga",
        "time_origin": "primeiro pacote de ataque observado em userspace; não é início do processo gerador",
        "environment_bridges_at_start": subprocess.check_output(["ovs-vsctl", "list-br"], text=True).split(),
    })
    print("Bateria: %s; %d avaliações" % (output, len(schedule)), flush=True)
    rows = []

    def interrupted(_signum, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupted)
    try:
        for index, item in enumerate(schedule, 1):
            folder = output / ("trial_%03d_%s_%s_%dpps_r%d" % (
                index, item["case"], item["scenario"], item["rate"], item["repetition"]))
            try:
                row = evaluate(folder, item["scenario"], Path(item["path"]) if item["path"] else None,
                               item["repetition"], rate=item["rate"] or 1500)
            except Exception as exc:
                row = {"scenario": item["scenario"], "model": item["model"], "repetition": item["repetition"],
                       "status": "ERROR", "error": str(exc)}
            row.update(case=item["case"], requested_rate_pps=item["rate"], folder=folder.name)
            rows.append(row)
            json_file(output / ("trial_%03d.json" % index), row)
            print("[%d/%d] %s %s %dpps r%d %s %s" % (
                index, len(schedule), item["case"], item["scenario"], item["rate"],
                item["repetition"], row["status"], row.get("error", "")), flush=True)
            if row["status"] == "ERROR":
                break
    except KeyboardInterrupt:
        print("Interrompido; resultados parciais preservados", flush=True)
    finally:
        json_file(output / "trials.json", rows)
        summary = aggregate(rows)
        summary.update(trials_planned=len(schedule), complete=len(rows) == len(schedule))
        json_file(output / "summary.json", summary)
        if rows:
            flat = []
            for row in rows:
                record = {key: row.get(key) for key in ["case", "model", "scenario", "requested_rate_pps",
                          "repetition", "status", "error", *METRICS, "false_block_events", "failed_openflow_events"]}
                record.update({"predictive_" + key: value for key, value in row.get("predictive_metrics", {}).items()})
                flat.append(record)
            fields = list(dict.fromkeys(key for row in flat for key in row))
            save_rows(output / "trials.csv", [{key: row.get(key) for key in fields} for row in flat])
        print("Resultados: %s; %d/%d PASS" % (output, summary["passed"], len(rows)), flush=True)
    return 0 if len(rows) == len(schedule) and all(row["status"] == "PASS" for row in rows) else 1


if __name__ == "__main__":
    sys.exit(main())

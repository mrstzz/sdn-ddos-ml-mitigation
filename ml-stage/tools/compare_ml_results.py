"""Consolida baterias ML e referência sem mitigação em CSV, sem ocultar falhas."""

import argparse
import csv
import json
import statistics
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runs", type=Path, nargs="+")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    rows = []
    for folder in args.runs:
        for trial in json.loads((folder / "trials.json").read_text()):
            events = [event for event in trial.get("evidence", []) if event.get("detected")]
            rows.append({"run": folder.name, "model": trial["model"], "scenario": trial["scenario"],
                         "repetition": trial["repetition"], "status": trial["status"],
                         "error": trial.get("error", ""),
                         "throughput_mbps": trial.get("during_throughput_mbps"),
                         "rtt_ms": trial.get("legitimate_rtt_ms"),
                         "loss_pct": trial.get("legitimate_loss_pct"),
                         "false_block_events": trial.get("false_block_events"),
                         "confirmed_attackers": len(events),
                         "inference_ms_mean": statistics.mean(e["inference_ms"] for e in events) if events else None,
                         "first_packet_to_barrier_ms_mean": statistics.mean(e["first_observed_packet_to_barrier_ms"] for e in events) if events else None,
                         "controller_barrier_ms_mean": statistics.mean(e["controller_barrier_ms"] for e in events) if events else None,
                         "post_barrier_ingress": sum(e["post_barrier_ingress_packets"] for e in events),
                         "post_barrier_delivered": sum(e["post_barrier_delivered_packets"] for e in events),
                         "controller_cpu_pct": trial.get("controller_cpu_mean_pct"),
                         "sensor_cpu_pct": trial.get("sensor_cpu_mean_pct"),
                         "controller_rss_mib": trial.get("controller_rss_peak_mib"),
                         "sensor_rss_mib": trial.get("sensor_rss_peak_mib")})
    if not rows:
        parser.error("Nenhuma avaliação encontrada")
    rows.sort(key=lambda row: (row["scenario"], row["model"], row["repetition"]))
    with args.output.open("x", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    print("%d avaliações em %s" % (len(rows), args.output))


if __name__ == "__main__":
    main()

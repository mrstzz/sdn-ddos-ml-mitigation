"""Métricas de janelas ativas rotuladas pelo estímulo, sem usar rótulos na inferência."""


def from_counts(tp, tn, fp, fn):
    n = tp + tn + fp + fn
    return {"tp": tp, "tn": tn, "fp": fp, "fn": fn, "windows": n,
            "accuracy": (tp + tn) / n if n else None,
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None,
            "f1": 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None,
            "false_positive_rate": fp / (fp + tn) if fp + tn else None}


def score_windows(rows, attackers, start_ns, end_ns):
    counts = {"tp": 0, "tn": 0, "fp": 0, "fn": 0}
    inactive = 0
    for row in rows:
        if int(row["window_start_ns"]) < start_ns or int(row["window_end_ns"]) > end_ns:
            continue
        if int(row["packets"]) == 0:
            inactive += 1
            continue
        if row["prediction"] not in ("0", "1"):
            raise ValueError("Janela ativa sem predição binária")
        actual, predicted = row["src_ip"] in attackers, row["prediction"] == "1"
        key = ("tp" if predicted else "fn") if actual else ("fp" if predicted else "tn")
        counts[key] += 1
    return dict(from_counts(**counts), inactive_windows_excluded=inactive)

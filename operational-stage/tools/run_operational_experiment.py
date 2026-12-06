"""Repete a mitigação controlada sem usar ou limpar a topologia interativa."""

import argparse
import csv
import hashlib
import json
import math
import os
import re
import signal
import socket
import statistics
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
PROBE = ROOT / "tools/operational_probe.py"


def read_rows(path):
    if not path.exists():
        return []
    with path.open(newline="", encoding="utf-8") as file:
        return list(csv.DictReader(file))


def save_rows(path, rows):
    if not rows:
        return
    with path.open("x", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def ping_summary(text):
    counts = re.search(r"(\d+) packets transmitted, (\d+) received", text)
    rtt = re.search(r"(?:rtt|round-trip).*?= ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)", text)
    if not counts:
        raise RuntimeError("Saída do ping inválida: " + text[-500:])
    sent, received = map(int, counts.groups())
    return {
        "sent": sent, "received": received,
        "loss_pct": 100 * (sent - received) / sent if sent else 100.0,
        "rtt_avg_ms": float(rtt.group(2)) if rtt else None,
    }


def assess_probes(sent, received, event):
    """Detecta interrupção persistente; não confunde Barrier com dataplane."""
    tx = {int(row["seq"]): int(row["sent_monotonic_ns"]) for row in sent}
    rx = {int(row["seq"]): row for row in received if row["src_ip"] == "10.0.0.1"}
    trigger = int(event["trigger_monotonic_ns"])
    barrier = int(event["barrier_reply_monotonic_ns"])
    before = [seq for seq, stamp in tx.items() if stamp < trigger]
    after = [seq for seq, stamp in tx.items() if stamp > barrier]
    last_rx_seq = max(rx, default=-1)
    tail = [seq for seq in sorted(tx) if seq > last_rx_seq]
    last_rx = tx.get(last_rx_seq)
    first_missing = tx[tail[0]] if tail else None
    return {
        "probe_sent": len(tx), "probe_received": len(rx),
        "probe_before_trigger_sent": len(before),
        "probe_before_trigger_received": sum(seq in rx for seq in before),
        "probe_after_barrier_sent": len(after),
        "probe_after_barrier_received": sum(seq in rx for seq in after),
        "consecutive_missing_tail": len(tail),
        "last_delivered_send_ns": last_rx,
        "first_missing_tail_send_ns": first_missing,
        "observed_cutoff_lower_ms": (last_rx - min(tx.values())) / 1e6 if last_rx else None,
        "observed_cutoff_upper_ms": (first_missing - min(tx.values())) / 1e6 if first_missing else None,
        "observed_probe_gap_ms": (first_missing - last_rx) / 1e6 if first_missing and last_rx else None,
        "dataplane_pass": bool(before and rx and len(after) >= 5 and len(tail) >= 5
                               and all(seq not in rx for seq in after)),
    }


def stop_process(process):
    if process is None:
        return
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=4)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=4)


def wait_for(predicate, timeout, message, controller=None):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if controller is not None and controller.poll() is not None:
            raise RuntimeError("Controlador encerrou; consulte controller.log")
        if predicate():
            return
        time.sleep(0.05)
    raise RuntimeError(message)


def controller_listening(port):
    for line in Path("/proc/net/tcp").read_text().splitlines()[1:]:
        fields = line.split()
        if fields[1] == "0100007F:%04X" % port and fields[3] == "0A":
            return True
    return False


class ResourceSampler(threading.Thread):
    def __init__(self, pid, path):
        super().__init__(daemon=True)
        self.pid, self.path = pid, path
        self.done = threading.Event()
        self.rows = []
        self.error = None

    def run(self):
        previous = None
        ticks = os.sysconf("SC_CLK_TCK")
        page = os.sysconf("SC_PAGE_SIZE")
        try:
            while not self.done.is_set():
                stat = Path("/proc/%s/stat" % self.pid).read_text().rsplit(")", 1)[1].split()
                stamp = time.monotonic_ns()
                cpu_seconds = (int(stat[11]) + int(stat[12])) / ticks
                cpu = (100 * (cpu_seconds - previous[1]) /
                       ((stamp - previous[0]) / 1e9)) if previous else None
                self.rows.append({
                    "monotonic_ns": stamp, "cpu_pct_one_core": cpu,
                    "rss_mib": int(stat[21]) * page / (1024 ** 2),
                })
                previous = stamp, cpu_seconds
                self.done.wait(0.1)
        except (OSError, ValueError) as exc:
            self.error = str(exc)
        finally:
            save_rows(self.path, self.rows)


def ovs(*args):
    return subprocess.check_output(["ovs-ofctl", "-O", "OpenFlow13", *args], text=True)


def run_trial(args, trial, output):
    from mininet.link import TCLink
    from mininet.net import Mininet
    from mininet.node import OVSSwitch, RemoteController

    token = uuid.uuid4().hex[:5]
    switch_name = "tm" + token
    folder = output / ("trial_%03d" % trial)
    folder.mkdir()
    event_path = folder / "mitigation_events.csv"
    processes = []
    net = controller = sampler = None
    log_file = None
    try:
        # Recusa colisão; nunca remove um switch pertencente a outra sessão.
        bridges = subprocess.check_output(["ovs-vsctl", "list-br"], text=True).split()
        if switch_name in bridges:
            raise RuntimeError("Colisão inesperada de nome de switch")
        with socket.socket() as check:
            check.bind(("127.0.0.1", args.port))
        env = dict(os.environ, LC_ALL="C", TCC_RUN_ID=folder.name,
                   TCC_TEST_TRIGGER="1", TCC_TEST_TRIGGER_DELAY=str(args.delay),
                   TCC_MITIGATION_CSV=str(event_path),
                   TCC_FLOW_STATS_CSV=str(folder / "flow_stats.csv"),
                   TCC_LABEL="CONTROLLED_MITIGATION")
        log_file = (folder / "controller.log").open("x")
        controller = subprocess.Popen([
            str(ROOT / ".venv/bin/osken-manager"), "--ofp-listen-host", "127.0.0.1",
            "--ofp-tcp-listen-port", str(args.port),
            "controller/switch.py", "controller/monitor.py"
        ], cwd=ROOT, env=env, stdout=log_file, stderr=subprocess.STDOUT)
        wait_for(lambda: controller_listening(args.port), 15,
                 "Controlador não abriu a porta OpenFlow", controller)
        sampler = ResourceSampler(controller.pid, folder / "controller_resources.csv")
        sampler.start()
        net = Mininet(controller=None, switch=OVSSwitch, link=TCLink,
                      autoSetMacs=True, build=False)
        net.addController("c" + token, controller=RemoteController,
                          ip="127.0.0.1", port=args.port)
        switch = net.addSwitch(switch_name, protocols="OpenFlow13", dpid="0000000000000001")
        hosts = {}
        for number in range(1, 6):
            host = net.addHost("t%s%d" % (token, number), ip="10.0.0.%d/24" % number)
            net.addLink(host, switch)
            hosts[number] = host
        net.build()
        net.start()
        wait_for(lambda: "priority=0" in ovs("dump-flows", switch_name),
                 15, "Switch não recebeu table-miss", controller)
        for host in hosts.values():
            for other in hosts.values():
                if other is not host:
                    host.setARP(other.IP(), other.MAC())
        h1, h4, h5 = hosts[1], hosts[4], hosts[5]
        warmup = h4.cmd("LC_ALL=C ping -n -c 2 -i 0.1 -W 1 10.0.0.5")
        if ping_summary(warmup)["received"] != 2:
            raise RuntimeError("Cliente legítimo sem conectividade no aquecimento")
        baseline_start = time.monotonic_ns()
        baseline_text = h4.cmd("LC_ALL=C ping -n -c 10 -i 0.1 -W 1 10.0.0.5")
        baseline_end = time.monotonic_ns()
        (folder / "legitimate_before.txt").write_text(baseline_text)
        baseline = ping_summary(baseline_text)

        receiver = h5.popen([sys.executable, str(PROBE), "receive",
                            "--output", str(folder / "probe_received.csv"),
                            "--ready", str(folder / "receiver.ready")],
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        processes.append(receiver)
        wait_for(lambda: (folder / "receiver.ready").exists(), 5,
                 "Receptor UDP não iniciou", controller)
        count = math.ceil(args.duration / args.interval)
        ping_count = math.ceil(args.duration / 0.1)
        test_start = time.monotonic_ns()
        legitimate = h4.popen(["ping", "-n", "-c", str(ping_count), "-i", "0.1",
                              "-W", "1", "10.0.0.5"], env=dict(os.environ, LC_ALL="C"),
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        processes.append(legitimate)
        sender = h1.popen([sys.executable, str(PROBE), "send", "--count", str(count),
                          "--interval", str(args.interval),
                          "--output", str(folder / "probe_sent.csv")],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        processes.append(sender)
        sender_text = sender.communicate(timeout=args.duration + 5)[0]
        if sender.returncode:
            raise RuntimeError("Sonda transmissora falhou: " + sender_text)
        legitimate_text = legitimate.communicate(timeout=5)[0]
        test_end = time.monotonic_ns()
        time.sleep(0.2)
        if receiver.poll() is not None:
            raise RuntimeError("Receptor UDP encerrou prematuramente")
        stop_process(receiver)
        (folder / "legitimate_during.txt").write_text(legitimate_text)
        during = ping_summary(legitimate_text)
        wait_for(lambda: bool(read_rows(event_path)), 6, "Nenhuma métrica de Barrier", controller)
        events = read_rows(event_path)
        if len(events) != 1 or events[0]["status"] != "confirmed":
            raise RuntimeError("Esperada uma única decisão confirmada: " + str(events))
        event = events[0]
        flows = ovs("dump-flows", switch_name)
        (folder / "flows_after.txt").write_text(flows)
        drop_line = next((line for line in flows.splitlines()
                          if "priority=100" in line and "nw_src=10.0.0.1" in line
                          and "nw_dst=10.0.0.5" in line and "actions=drop" in line), "")
        packet_match = re.search(r"n_packets=(\d+)", drop_line)
        dropped = int(packet_match.group(1)) if packet_match else 0
        probes = assess_probes(read_rows(folder / "probe_sent.csv"),
                               read_rows(folder / "probe_received.csv"), event)
        row = {
            "trial": trial, "status": "PASS", "trigger": "controlled_ip",
            "configured_delay_s": args.delay, "probe_interval_s": args.interval,
            "controller_send_ms": float(event["send_ms"]),
            "controller_barrier_ms": float(event["barrier_ms"]),
            "probe_start_to_trigger_ms": (
                int(event["trigger_monotonic_ns"]) -
                int(read_rows(folder / "probe_sent.csv")[0]["sent_monotonic_ns"])
            ) / 1e6,
            "probe_start_to_barrier_ms": (
                int(event["barrier_reply_monotonic_ns"]) -
                int(read_rows(folder / "probe_sent.csv")[0]["sent_monotonic_ns"])
            ) / 1e6,
            "drop_rule_present": bool(drop_line), "switch_dropped_packets": dropped,
            **probes,
            "legitimate_before_loss_pct": baseline["loss_pct"],
            "legitimate_before_rtt_ms": baseline["rtt_avg_ms"],
            "legitimate_during_loss_pct": during["loss_pct"],
            "legitimate_during_rtt_ms": during["rtt_avg_ms"],
            "baseline_start_ns": baseline_start, "baseline_end_ns": baseline_end,
            "test_start_ns": test_start, "test_end_ns": test_end,
        }
        if not (probes["dataplane_pass"] and drop_line and dropped > 0
                and baseline["loss_pct"] == 0 and during["loss_pct"] == 0):
            row["status"] = "FAIL"
        return row
    finally:
        try:
            for process in reversed(processes):
                stop_process(process)
        finally:
            try:
                if net is not None:
                    net.stop()
            finally:
                if sampler is not None:
                    sampler.done.set()
                    sampler.join(timeout=3)
                stop_process(controller)
                if log_file is not None:
                    log_file.close()


def describe(values):
    values = sorted(float(v) for v in values if v is not None)
    if not values:
        return None
    return {"n": len(values), "mean": statistics.mean(values),
            "stddev": statistics.stdev(values) if len(values) > 1 else None,
            "min": values[0], "median": statistics.median(values),
            "p95_nearest_rank": values[math.ceil(0.95 * len(values)) - 1], "max": values[-1]}


def summarize(rows, output):
    passed = [row for row in rows if row["status"] == "PASS"]
    summary = {"trials": len(rows), "passed": len(passed),
               "failed": len(rows) - len(passed), "successful_trials_only": {}}
    for name in ("controller_send_ms", "controller_barrier_ms",
                 "probe_start_to_trigger_ms", "probe_start_to_barrier_ms", "observed_probe_gap_ms",
                 "legitimate_before_rtt_ms", "legitimate_during_rtt_ms",
                 "controller_test_cpu_mean_pct", "controller_test_rss_peak_mib"):
        summary["successful_trials_only"][name] = describe(row.get(name) for row in passed)
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    return summary


def collect_resource_summary(row, folder):
    samples = read_rows(folder / "controller_resources.csv")
    if len(samples) < 2:
        raise RuntimeError("Amostragem de CPU/RAM ausente ou insuficiente")
    for label, start, end in (("baseline", row["baseline_start_ns"], row["baseline_end_ns"]),
                              ("test", row["test_start_ns"], row["test_end_ns"])):
        phase = [s for s in samples if start <= int(s["monotonic_ns"]) <= end]
        cpu = [float(s["cpu_pct_one_core"]) for s in phase if s["cpu_pct_one_core"]]
        if not cpu:
            raise RuntimeError("Sem amostras de CPU/RAM na fase " + label)
        row["controller_%s_cpu_mean_pct" % label] = statistics.mean(cpu) if cpu else None
        row["controller_%s_rss_peak_mib" % label] = max(
            (float(s["rss_mib"]) for s in phase), default=None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repetitions", type=int, default=20)
    parser.add_argument("--duration", type=float, default=4.0)
    parser.add_argument("--interval", type=float, default=0.05)
    parser.add_argument("--delay", type=float, default=1.0)
    parser.add_argument("--port", type=int, default=16633)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repetitions < 1 or not all(math.isfinite(v) and v > 0 for v in
                                      (args.duration, args.interval, args.delay)):
        parser.error("repetitions, duration, interval e delay devem ser positivos e finitos")
    if args.duration < args.delay + max(1.0, 6 * args.interval) or args.duration > 20:
        parser.error("duration deve deixar sondas antes/depois do gatilho e ser <= 20s")
    if args.delay < args.interval * 3 or not 1024 <= args.port <= 65535:
        parser.error("delay deve cobrir pelo menos 3 sondas; port deve ser 1024..65535")
    if os.geteuid() != 0:
        parser.error("Execute com sudo python3 tools/run_operational_experiment.py")
    os.environ["LC_ALL"] = "C"
    output = (args.output or ROOT / "results" / (
        "operational_" + datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:6]
    )).resolve()
    output.mkdir(parents=True, exist_ok=False)
    metadata = {
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "arguments": {key: str(value) if isinstance(value, Path) else value
                      for key, value in vars(args).items()},
        "scenario": "controlled_ip; sondas UDP de baixa taxa; sem inferencia ML",
        "clock": "time.monotonic_ns; processos compartilham o kernel Linux",
        "cpu": "processo OS-Ken + monitor; 100% equivale a um núcleo",
        "ovs_bridges_before_run": subprocess.check_output(["ovs-vsctl", "list-br"], text=True).split(),
        "python_version": sys.version,
        "ovs_version": subprocess.check_output(["ovs-ofctl", "--version"], text=True).strip(),
        "sources_sha256": {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
                           for path in [ROOT / "controller/switch.py", ROOT / "controller/monitor.py",
                                        Path(__file__).resolve(), PROBE]},
    }
    (output / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n")
    from mininet.log import setLogLevel
    setLogLevel("warning")

    def interrupt(_signum, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupt)
    rows = []
    try:
        for trial in range(1, args.repetitions + 1):
            try:
                row = run_trial(args, trial, output)
                collect_resource_summary(row, output / ("trial_%03d" % trial))
            except Exception as exc:
                row = {"trial": trial, "status": "ERROR", "error": str(exc)}
            rows.append(row)
            (output / ("trial_%03d.json" % trial)).write_text(json.dumps(row, indent=2) + "\n")
            print("[%d/%d] %s %s" % (trial, args.repetitions, row["status"],
                  row.get("error", "Barrier %.3f ms" % row.get("controller_barrier_ms", 0))), flush=True)
            if row["status"] == "ERROR":
                break
    except KeyboardInterrupt:
        print("Interrompido; resultados parciais preservados.", flush=True)
    finally:
        if rows:
            fields = list(dict.fromkeys(key for row in rows for key in row))
            normalized = [{key: row.get(key) for key in fields} for row in rows]
            save_rows(output / "trials.csv", normalized)
        summary = summarize(rows, output)
        print("Resultados: %s\n%d/%d PASS" % (output, summary["passed"], len(rows)), flush=True)
    return 0 if len(rows) == args.repetitions and all(r["status"] == "PASS" for r in rows) else 1


if __name__ == "__main__":
    sys.exit(main())

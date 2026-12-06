"""Coleta, treina e compara ML ao vivo em redes Mininet isoladas e limitadas."""

import argparse
import csv
import hashlib
import json
import os
import random
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import uuid
from contextlib import ExitStack
from pathlib import Path

from run_operational_experiment import (
    ResourceSampler, controller_listening, describe, ovs, ping_summary,
    read_rows, save_rows, stop_process, wait_for,
)


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ml"))
from live_features import FEATURES, HOSTS
from evaluation_metrics import score_windows

VENV_PYTHON = ROOT / ".venv/bin/python"
SCENARIOS = ["benign", "udp", "syn", "distributed_udp", "distributed_syn"]
MODELS = ["decision_tree", "random_forest", "svm"]


def json_file(path, value):
    with path.open("x") as file:
        json.dump(value, file, indent=2)
        file.write("\n")


def attackers_for(scenario):
    return [] if scenario == "benign" else ([1, 2, 3] if scenario.startswith("distributed_") else [1])


class Session:
    def __init__(self, folder, model=None):
        self.folder, self.model = folder, model
        self.processes, self.samplers = [], []
        self.net = None
        self.stack = ExitStack()
        self.token = uuid.uuid4().hex[:5]
        self.switch_name = "lm" + self.token
        self.socket_dir = None

    def launch(self, command, host=None, log_name=None, **kwargs):
        if log_name:
            log = self.stack.enter_context((self.folder / log_name).open("x"))
            kwargs.update(stdout=log, stderr=subprocess.STDOUT)
        process = (host.popen if host is not None else subprocess.Popen)(command, **kwargs)
        self.processes.append(process)
        return process

    def sample(self, process, name):
        sampler = ResourceSampler(process.pid, self.folder / (name + "_resources.csv"))
        sampler.start()
        self.samplers.append(sampler)

    def __enter__(self):
        from mininet.link import TCLink
        from mininet.net import Mininet
        from mininet.node import OVSSwitch, RemoteController
        self.folder.mkdir()
        try:
            self.socket_dir = self.stack.enter_context(tempfile.TemporaryDirectory(prefix="tcc-ml-"))
            decision_socket = str(Path(self.socket_dir) / "decision.sock")
            with socket.socket() as check:
                check.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                check.bind(("127.0.0.1", 17633))
            env = dict(os.environ, LC_ALL="C", TCC_TEST_TRIGGER="0",
                       TCC_RUN_ID=self.folder.name,
                       TCC_MITIGATION_CSV=str(self.folder / "mitigation_events.csv"),
                       TCC_FLOW_STATS_CSV=str(self.folder / "flow_stats.csv"),
                       TCC_DECISION_SOCKET=decision_socket,
                       TCC_LIVE_MODEL=self.model.stem if self.model else "collect")
            self.controller = self.launch([
                str(ROOT / ".venv/bin/osken-manager"), "--ofp-listen-host", "127.0.0.1",
                "--ofp-tcp-listen-port", "17633",
                "controller/ml_switch.py" if self.model else "controller/switch.py",
                "controller/monitor.py"
            ], cwd=ROOT, env=env, log_name="controller.log")
            wait_for(lambda: controller_listening(17633), 15, "Controlador não iniciou", self.controller)
            self.sample(self.controller, "controller")
            bridges = subprocess.check_output(["ovs-vsctl", "list-br"], text=True).split()
            if self.switch_name in bridges:
                raise RuntimeError("Colisão de switch; nenhum recurso existente foi removido")
            self.net = Mininet(controller=None, switch=OVSSwitch, link=TCLink,
                               autoSetMacs=True, build=False)
            self.net.addController("lc" + self.token, controller=RemoteController,
                                   ip="127.0.0.1", port=17633)
            switch = self.net.addSwitch(self.switch_name, protocols="OpenFlow13",
                                        dpid="0000000000000001")
            self.hosts = {}
            for number in range(1, 6):
                host = self.net.addHost("m%s%d" % (self.token, number), ip="10.0.0.%d/24" % number)
                self.net.addLink(host, switch, bw=10)
                self.hosts[number] = host
            self.net.build()
            self.net.start()
            wait_for(lambda: "priority=0" in ovs("dump-flows", self.switch_name),
                     15, "Sem table-miss", self.controller)
            self.net.staticArp()
            if ping_summary(self.hosts[4].cmd("LC_ALL=C ping -c 2 -i 0.1 -W 1 10.0.0.5"))["received"] != 2:
                raise RuntimeError("Sem conectividade legítima inicial")
            self.launch(["iperf3", "-s", "-B", "10.0.0.5", "-p", "15201"],
                        host=self.hosts[5], log_name="iperf_server.log")
            self.launch([sys.executable, str(ROOT / "tools/ml_traffic.py"), "receive"],
                        host=self.hosts[5], log_name="udp_receiver.log")
            command = [str(VENV_PYTHON), str(ROOT / "ml/live_sensor.py"),
                       "--interfaces", *[self.switch_name + "-eth%d" % i for i in range(1, 5)],
                       "--victim-interface", self.switch_name + "-eth5",
                       "--output", str(self.folder / "windows.csv"),
                       "--ready", str(self.folder / "sensor.ready"), "--duration", "20"]
            if self.model:
                command += ["--model-file", str(self.model), "--decision-socket", decision_socket]
            self.sensor = self.launch(command, cwd=ROOT, log_name="sensor.log")
            self.sample(self.sensor, "sensor")
            wait_for(lambda: (self.folder / "sensor.ready").exists(), 15,
                     "Sensor não iniciou; consulte sensor.log", self.sensor)
            time.sleep(0.1)
            return self
        except BaseException:
            self.close()
            raise

    def close(self):
        for sampler in self.samplers:
            sampler.done.set()
            sampler.join(timeout=3)
        try:
            for process in reversed(self.processes):
                if process is not getattr(self, "controller", None):
                    stop_process(process)
        finally:
            try:
                if self.net is not None:
                    self.net.stop()
            finally:
                try:
                    stop_process(getattr(self, "controller", None))
                finally:
                    self.stack.close()

    def __exit__(self, *args):
        self.close()

    def udp(self, number, rate, size, duration):
        return self.launch([sys.executable, str(ROOT / "tools/ml_traffic.py"), "send",
                            "--rate", str(rate), "--size", str(size), "--duration", str(duration)],
                           host=self.hosts[number], log_name="udp_h%d.log" % number)

    def traffic(self, scenario, rate, size, duration, benign_rate=20):
        for number in range(1, 4):
            if number not in attackers_for(scenario):
                self.udp(number, benign_rate if number != 3 else 5, 96 + number * 32, duration)
            elif scenario in ("syn", "distributed_syn"):
                self.launch(["hping3", "-n", "-S", "-p", "8080", "-i", "u%d" % int(1e6 / rate),
                             "-c", str(int(rate * duration)), "10.0.0.5"], host=self.hosts[number],
                            log_name="syn_h%d.log" % number)
            else:
                self.udp(number, rate, size, duration)

    def iperf(self, duration, bitrate, filename):
        return self.launch(["iperf3", "-c", "10.0.0.5", "-p", "15201", "-t", str(duration),
                            "-b", bitrate, "-J"], host=self.hosts[4], log_name=filename)


def resource_metrics(folder, start, end):
    result = {}
    for name in ("controller", "sensor"):
        rows = [row for row in read_rows(folder / (name + "_resources.csv"))
                if start <= int(row["monotonic_ns"]) <= end]
        cpu = [float(row["cpu_pct_one_core"]) for row in rows if row["cpu_pct_one_core"]]
        if len(cpu) < 2:
            raise RuntimeError("CPU/RAM sem amostras suficientes: " + name)
        result[name + "_cpu_mean_pct"] = statistics.mean(cpu)
        result[name + "_rss_peak_mib"] = max(float(row["rss_mib"]) for row in rows)
    return result


def collect(folder, scenario, variant):
    with Session(folder) as session:
        iperf = session.iperf(6, ["3M", "5M", "7M"][variant], "legitimate.json")
        start = time.monotonic_ns()
        session.traffic(scenario, [600, 1200, 1800][variant], [128, 512, 900][variant], 6,
                        benign_rate=[5, 35, 90][variant])
        time.sleep(6.2)
        if iperf.poll() not in (0, None) or session.sensor.poll() is not None:
            raise RuntimeError("Falha de processo durante coleta")
        end = time.monotonic_ns()
        stop_process(session.sensor)
        rows = read_rows(folder / "windows.csv")
        if any(int(row["capture_kernel_drops"]) for row in rows):
            raise RuntimeError("Captura perdeu pacotes; sessão não serve para treinamento")
        chosen = []
        attackers = {"10.0.0.%d" % i for i in attackers_for(scenario)}
        for row in rows:
            if int(row["window_start_ns"]) >= start + 1_000_000_000 and int(row["window_end_ns"]) <= end - 300_000_000:
                chosen.append({"session": folder.name, "scenario": scenario,
                               "split": "validation" if variant == 1 else "train",
                               "target": int(row["src_ip"] in attackers),
                               **{name: float(row[name]) for name in FEATURES}})
        if not chosen:
            raise RuntimeError("Sessão sem janelas completas")
        json_file(folder / "scenario.json", {"scenario": scenario, "variant": variant,
                                             "start_ns": start, "end_ns": end, "windows": len(chosen)})
        return chosen


def throughput(path):
    result = json.loads(path.read_text())
    if result.get("error"):
        raise RuntimeError("iperf: " + result["error"])
    return result["end"]["sum_received"]["bits_per_second"] / 1e6


def evaluate(folder, scenario, model, repetition, rate=1500, size=384):
    with Session(folder, model) as session:
        before = session.iperf(2, "6M", "throughput_before.json")
        before.wait(timeout=5)
        if before.returncode:
            raise RuntimeError("iperf de referência falhou")
        baseline_mbps = throughput(folder / "throughput_before.json")
        ping = session.launch(["ping", "-n", "-i", "0.1", "-c", "60", "-W", "1", "10.0.0.5"],
                              host=session.hosts[4], log_name="legitimate_ping.txt",
                              env=dict(os.environ, LC_ALL="C"))
        test_start = time.monotonic_ns()
        iperf = session.iperf(6, "6M", "throughput_during.json")
        attack_start = time.monotonic_ns()
        session.traffic(scenario, rate, size, 6)
        iperf.wait(timeout=10)
        ping.wait(timeout=4)
        time.sleep(0.7)
        end = time.monotonic_ns()
        stop_process(session.sensor)
        if iperf.returncode:
            raise RuntimeError("iperf durante a carga falhou")
        rows = read_rows(folder / "windows.csv")
        events = read_rows(folder / "mitigation_events.csv")
        flows = ovs("dump-flows", session.switch_name)
        (folder / "flows_after.txt").write_text(flows)
        ping_result = ping_summary((folder / "legitimate_ping.txt").read_text())
        attackers = {"10.0.0.%d" % i for i in attackers_for(scenario)}
        bad_events = [event for event in events if event["src_ip"] not in attackers or event["status"] != "confirmed"]
        capture_drops = max((int(row["capture_kernel_drops"]) for row in rows), default=0)
        evidence = []
        for ip in sorted(attackers):
            if model is None:
                traffic_rows = [row for row in rows if row["src_ip"] == ip
                                and int(row["window_start_ns"]) > attack_start + 1_000_000_000
                                and int(row["window_end_ns"]) < attack_start + 5_500_000_000]
                evidence.append({"src_ip": ip, "detected": False,
                                 "unmitigated_delivered_packets": sum(int(row["delivered_packets"]) for row in traffic_rows)})
                continue
            matching = [event for event in events if event["src_ip"] == ip and event["status"] == "confirmed"]
            if len(matching) != 1:
                evidence.append({"src_ip": ip, "detected": False})
                continue
            event = matching[0]
            decision = next((row for row in rows if row["decision_id"] == event["decision_id"]), None)
            if not decision or decision["prediction"] != "1":
                raise RuntimeError("Bloqueio sem decisão ML correspondente")
            barrier = int(event["barrier_reply_monotonic_ns"])
            active_rows = [row for row in rows if row["src_ip"] == ip and int(row["first_packet_ns"]) >= attack_start]
            first_packet = min((int(row["first_packet_ns"]) for row in active_rows if int(row["packets"])), default=0)
            after = [row for row in rows if row["src_ip"] == ip and int(row["window_start_ns"]) > barrier
                     and int(row["window_end_ns"]) < attack_start + 5_500_000_000]
            delivered = sum(int(row["delivered_packets"]) for row in after)
            ingress = sum(int(row["packets"]) for row in after)
            drop_line = next((line for line in flows.splitlines() if "priority=100" in line
                              and "nw_src=" + ip + "," in line and "actions=drop" in line), "")
            evidence.append({"src_ip": ip, "detected": True, "inference_ms": float(decision["inference_ms"]),
                             "first_observed_packet_to_decision_ms": (int(event["inference_end_ns"]) - first_packet) / 1e6,
                             "first_observed_packet_to_barrier_ms": (barrier - first_packet) / 1e6,
                             "first_observed_packet_ns": first_packet,
                             "decision_ns": int(event["inference_end_ns"]),
                             "barrier_ns": barrier,
                             "decision_to_barrier_ms": (barrier - int(event["inference_end_ns"])) / 1e6,
                             "window_close_to_decision_ms": (int(event["inference_end_ns"]) - int(event["window_end_ns"])) / 1e6,
                             "controller_barrier_ms": float(event["barrier_ms"]),
                             "post_barrier_ingress_packets": ingress, "post_barrier_delivered_packets": delivered,
                             "drop_rule_present": bool(drop_line),
                             "dataplane_pass": bool(len(after) >= 2 and ingress > 0 and delivered == 0 and drop_line)})
        result = {"scenario": scenario, "model": model.stem if model else "no_mitigation", "repetition": repetition,
                  "requested_pps_per_attacker": rate if attackers else 0,
                  "udp_payload_bytes": size,
                  "mitigation_enabled": bool(model),
                  "baseline_throughput_mbps": baseline_mbps,
                  "during_throughput_mbps": throughput(folder / "throughput_during.json"),
                  "legitimate_loss_pct": ping_result["loss_pct"],
                  "legitimate_rtt_ms": ping_result["rtt_avg_ms"], "capture_kernel_drops": capture_drops,
                  "false_block_events": sum(event["src_ip"] not in attackers for event in events),
                  "failed_openflow_events": sum(event["status"] != "confirmed" for event in events),
                  "legitimate_false_positive_windows": sum(
                      row["prediction"] == "1" for row in rows if row["src_ip"] not in attackers
                      and int(row["window_start_ns"]) >= test_start) if model else None,
                  "evidence": evidence,
                  "attack_start_ns": attack_start, "test_start_ns": test_start, "test_end_ns": end}
        stable = [row for row in rows if int(row["window_start_ns"]) >= attack_start + 1_000_000_000
                  and int(row["window_end_ns"]) <= attack_start + 5_500_000_000]
        result["observed_attack_pps_mean_per_host"] = {
            ip: statistics.mean(float(row["packets_per_second"]) for row in stable if row["src_ip"] == ip)
            for ip in sorted(attackers)
        }
        if model is not None:
            result["predictive_metrics"] = score_windows(
                rows, attackers, attack_start + 1_000_000_000, attack_start + 5_500_000_000)
            detected = [item for item in evidence if item.get("detected")]
            if len(detected) == len(attackers) and detected:
                onset = min(item["first_observed_packet_ns"] for item in detected)
                result["first_attack_packet_to_all_decisions_ms"] = (max(item["decision_ns"] for item in detected) - onset) / 1e6
                result["first_attack_packet_to_all_barriers_ms"] = (max(item["barrier_ns"] for item in detected) - onset) / 1e6
                result["decision_to_barrier_mean_ms"] = statistics.mean(item["decision_to_barrier_ms"] for item in detected)
        result["status"] = "PASS" if (not bad_events and not capture_drops and ping_result["loss_pct"] == 0
                                         and len(evidence) == len(attackers)
                                         and all(item.get("dataplane_pass") for item in evidence)) else "FAIL"
        if model is None:
            result["status"] = "PASS" if (not events and not capture_drops and
                                             all(item["unmitigated_delivered_packets"] > 0 for item in evidence)) else "FAIL"
    result.update(resource_metrics(folder, test_start, end))
    return result


def summarize(results):
    groups = {}
    for model in [*MODELS, "no_mitigation"]:
        for scenario in SCENARIOS:
            rows = [row for row in results if row.get("model") == model and row.get("scenario") == scenario]
            if not rows:
                continue
            events = [item for row in rows for item in row.get("evidence", []) if item.get("detected")]
            group = {"trials": len(rows), "passed": sum(row["status"] == "PASS" for row in rows)}
            for name in ("baseline_throughput_mbps", "during_throughput_mbps", "legitimate_loss_pct",
                         "legitimate_rtt_ms", "controller_cpu_mean_pct", "sensor_cpu_mean_pct",
                         "controller_rss_peak_mib", "sensor_rss_peak_mib"):
                group[name] = describe(row.get(name) for row in rows)
            for name in ("inference_ms", "first_observed_packet_to_decision_ms",
                         "first_observed_packet_to_barrier_ms", "controller_barrier_ms"):
                group[name] = describe(item[name] for item in events)
            groups[model + "/" + scenario] = group
    return {"trials": len(results), "passed": sum(row["status"] == "PASS" for row in results),
            "groups": groups, "warning": "Amostra Mininet local; não mede generalização CICDDoS2019 ou DDoS de produção"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--collect", action="store_true", help="Coletar sessões e treinar modelos novos")
    parser.add_argument("--models-dir", type=Path)
    parser.add_argument("--repetitions", type=int, default=1)
    parser.add_argument("--include-control", action="store_true", help="Também executar carga sem mitigação")
    parser.add_argument("--control-only", action="store_true", help="Executar somente a referência sem mitigação")
    parser.add_argument("--scenarios", nargs="+", choices=SCENARIOS, default=SCENARIOS)
    args = parser.parse_args()
    if os.geteuid() != 0 or args.repetitions < 1:
        parser.error("Execute com sudo e repetitions >= 1")
    if not args.collect and not args.models_dir and not args.control_only:
        parser.error("Use --collect ou informe --models-dir")
    os.environ["LC_ALL"] = "C"
    from mininet.log import setLogLevel
    setLogLevel("warning")
    name = "ml_live_" + time.strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:6]
    output = ROOT / "results" / name
    output.mkdir()
    model_hashes = {path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                    for path in (ROOT / "ml/models").glob("*_12f.joblib")}
    source_paths = [ROOT / "controller/switch.py", ROOT / "controller/ml_switch.py",
                    ROOT / "ml/live_sensor.py", ROOT / "ml/live_features.py",
                    ROOT / "ml/train_live_models.py", ROOT / "tools/ml_traffic.py", Path(__file__).resolve()]
    for path in source_paths:
        target = output / "sources" / path.relative_to(ROOT)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, target)
    json_file(output / "metadata.json", {
        "window_s": 0.5, "features": FEATURES, "link_mbps": 10,
        "test_udp_pps_per_host": 1500, "test_udp_payload_bytes": 384,
        "decision_path": "packet capture -> ML prediction -> Unix socket -> OpenFlow DROP -> Barrier",
        "original_cicddos_models_sha256": model_hashes,
        "source_sha256": {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
                          for path in source_paths},
        "clock": "monotonic_ns do mesmo kernel; captura em userspace",
        "ovs_bridges_before_run": subprocess.check_output(["ovs-vsctl", "list-br"], text=True).split(),
    })
    print("Resultados: " + str(output), flush=True)
    results = []
    try:
        if args.collect:
            configs = [(scenario, variant) for scenario in ["benign", "udp", "syn"] for variant in range(3)]
            random.Random(42).shuffle(configs)
            dataset = []
            for index, (scenario, variant) in enumerate(configs, 1):
                folder = output / ("collect_%02d_%s_v%d" % (index, scenario, variant))
                dataset += collect(folder, scenario, variant)
                print("[coleta %d/9] %s v%d" % (index, scenario, variant), flush=True)
            save_rows(output / "local_dataset.csv", dataset)
            args.models_dir = ROOT / "ml/models" / name
            subprocess.run([str(VENV_PYTHON), str(ROOT / "ml/train_live_models.py"),
                            "--dataset", str(output / "local_dataset.csv"),
                            "--output", str(args.models_dir)], check=True, cwd=ROOT)
        if args.models_dir:
            args.models_dir = args.models_dir.resolve()
            json_file(output / "models_used.json", {
                "directory": str(args.models_dir),
                "hashes": {m: hashlib.sha256((args.models_dir / (m + ".joblib")).read_bytes()).hexdigest() for m in MODELS}})
        selected_models = [None] if args.control_only else MODELS + ([None] if args.include_control else [])
        configs = [(m, s, rep) for rep in range(1, args.repetitions + 1) for m in selected_models for s in args.scenarios]
        random.Random(77).shuffle(configs)
        for index, (model, scenario, repetition) in enumerate(configs, 1):
            label = model or "no_mitigation"
            folder = output / ("eval_%02d_%s_%s_r%d" % (index, label, scenario, repetition))
            try:
                row = evaluate(folder, scenario, args.models_dir / (model + ".joblib") if model else None, repetition)
            except Exception as exc:
                row = {"model": label, "scenario": scenario, "repetition": repetition,
                       "status": "ERROR", "error": str(exc)}
            results.append(row)
            json_file(output / ("eval_%02d.json" % index), row)
            print("[avaliação %d/%d] %s %s %s %s" %
                  (index, len(configs), label, scenario, row["status"], row.get("error", "")), flush=True)
            if row["status"] == "ERROR":
                break
    finally:
        json_file(output / "summary.json", summarize(results))
        json_file(output / "trials.json", results)
        if results:
            flat = [{k: v for k, v in row.items() if k != "evidence"} for row in results]
            fields = list(dict.fromkeys(key for row in flat for key in row))
            save_rows(output / "trials.csv", [{k: row.get(k) for k in fields} for row in flat])
        for path in (ROOT / "ml/models").glob("*_12f.joblib"):
            if hashlib.sha256(path.read_bytes()).hexdigest() != model_hashes[path.name]:
                raise RuntimeError("Modelo original alterado inesperadamente")
        print("Resultados preservados: " + str(output), flush=True)
    return 0 if results and len(results) == len(configs) and all(row["status"] == "PASS" for row in results) else 1


if __name__ == "__main__":
    sys.exit(main())

"""Captura IPv4 local, classifica janelas e envia somente decisões ML ao OS-Ken."""

import argparse
import csv
import json
import selectors
import signal
import socket
import struct
import time
import uuid
from pathlib import Path

from live_features import FEATURES, HOSTS, ThresholdDetector, Window, parse_packet


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interfaces", nargs=4, required=True)
    parser.add_argument("--victim-interface", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--ready", type=Path, required=True)
    parser.add_argument("--window", type=float, default=0.5)
    parser.add_argument("--duration", type=float, default=8)
    parser.add_argument("--model-file", type=Path)
    parser.add_argument("--decision-socket")
    args = parser.parse_args()
    if not 0.1 <= args.window <= 5 or args.duration < args.window:
        parser.error("Janela deve ser 0.1..5s; duração deve cobrir uma janela")
    model = bundle = pd = None
    if args.model_file:
        import pandas as pd
        if args.model_file.suffix == ".json":
            bundle = json.loads(args.model_file.read_text())
            if bundle.get("name") != "threshold":
                raise ValueError("Configuração JSON não é um limiar")
            model = ThresholdDetector(bundle["cutoff_pps"])
        else:
            import joblib
            bundle = joblib.load(args.model_file)
            model = bundle["model"]
        if bundle["features"] != FEATURES or bundle["schema"] != "mininet_windows_v1":
            raise ValueError("Schema do modelo incompatível")
    running = True

    def stop(_signum, _frame):
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    fields = ["window_start_ns", "window_end_ns", "src_ip", "packets", "first_packet_ns",
              "last_packet_ns", *FEATURES, "delivered_packets", "delivered_first_ns",
              "delivered_last_ns", "capture_kernel_drops", "prediction", "model",
              "inference_start_ns", "inference_end_ns", "inference_ms", "decision_id",
              "decision_sent_ns", "decision_accepted", "decision_error"]
    selector = selectors.DefaultSelector()
    sockets = []
    try:
        for interface in [*args.interfaces, args.victim_interface]:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
            sock.bind((interface, 0))
            sock.setblocking(False)
            selector.register(sock, selectors.EVENT_READ, interface == args.victim_interface)
            sockets.append(sock)
        with args.output.open("x", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, fieldnames=fields)
            writer.writeheader()
            file.flush()
            start_ns = time.monotonic_ns()
            end_ns = start_ns + int(args.window * 1e9)
            deadline_ns = start_ns + int(args.duration * 1e9)
            windows = {ip: Window() for ip in HOSTS}
            deliveries = {ip: Window() for ip in HOSTS}
            blocked_until = {}
            args.ready.touch(exist_ok=False)
            while running and time.monotonic_ns() < deadline_ns:
                for key, _mask in selector.select(max(0, (end_ns - time.monotonic_ns()) / 1e9)):
                    # Limite por socket evita que um emissor impeça o fechamento da janela.
                    for _ in range(256):
                        try:
                            packet, address = key.fileobj.recvfrom(65535)
                        except BlockingIOError:
                            break
                        stamp = time.monotonic_ns()
                        outgoing = address[2] == socket.PACKET_OUTGOING
                        if outgoing != key.data:
                            continue
                        parsed = parse_packet(packet)
                        if parsed and parsed[0] in windows and parsed[1] == "10.0.0.5":
                            (deliveries if key.data else windows)[parsed[0]].add(parsed, stamp)
                now = time.monotonic_ns()
                if now < end_ns:
                    continue
                actual_end_ns = now
                drops = sum(struct.unpack("II", sock.getsockopt(263, 6, 8))[1] for sock in sockets)
                for ip, window in windows.items():
                    delivery = deliveries[ip]
                    row = dict.fromkeys(fields, "")
                    row.update(window_start_ns=start_ns, window_end_ns=actual_end_ns,
                               src_ip=ip, packets=window.packets, first_packet_ns=window.first_ns,
                               last_packet_ns=window.last_ns,
                               delivered_packets=delivery.packets, delivered_first_ns=delivery.first_ns,
                               delivered_last_ns=delivery.last_ns, capture_kernel_drops=drops,
                               **window.features((actual_end_ns - start_ns) / 1e9))
                    if model is not None:
                        frame = pd.DataFrame([[row[name] for name in FEATURES]], columns=FEATURES)
                        inference_start = time.monotonic_ns()
                        prediction = int(model.predict(frame)[0])
                        inference_end = time.monotonic_ns()
                        row.update(prediction=prediction, model=bundle["name"],
                                   inference_start_ns=inference_start, inference_end_ns=inference_end,
                                   inference_ms=(inference_end - inference_start) / 1e6)
                        if (prediction == 1 and window.packets and args.decision_socket
                                and blocked_until.get(ip, 0) < inference_end):
                            decision = {name: row[name] for name in (
                                "window_start_ns", "window_end_ns", "first_packet_ns",
                                "src_ip", "model", "inference_start_ns", "inference_end_ns")}
                            decision.update(dst_ip="10.0.0.5", prediction=1,
                                            decision_id=uuid.uuid4().hex,
                                            decision_sent_ns=time.monotonic_ns())
                            row.update(decision_id=decision["decision_id"],
                                       decision_sent_ns=decision["decision_sent_ns"])
                            try:
                                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                                    client.settimeout(1)
                                    client.connect(args.decision_socket)
                                    client.sendall((json.dumps(decision) + "\n").encode())
                                    reply = json.loads(client.makefile("rb").readline(4096))
                                row["decision_accepted"] = bool(reply.get("accepted"))
                                if reply.get("accepted"):
                                    blocked_until[ip] = inference_end + 30_000_000_000
                                else:
                                    row["decision_error"] = reply.get("error", "Decisão rejeitada")
                            except (OSError, ValueError) as exc:
                                row["decision_accepted"] = False
                                row["decision_error"] = str(exc)
                    writer.writerow(row)
                file.flush()
                start_ns = actual_end_ns
                end_ns = start_ns + int(args.window * 1e9)
                windows = {ip: Window() for ip in HOSTS}
                deliveries = {ip: Window() for ip in HOSTS}
    finally:
        selector.close()
        for sock in sockets:
            sock.close()


if __name__ == "__main__":
    main()

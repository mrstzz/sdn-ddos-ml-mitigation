"""Sondas UDP de baixa taxa; timestamps monotônicos do mesmo kernel Linux."""

import argparse
import csv
import signal
import socket
import struct
import time
from pathlib import Path


PAYLOAD = struct.Struct("!4sIQ")
MAGIC = b"TCC1"


def send(args):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        with args.output.open("x", newline="", encoding="utf-8") as file:
            writer = csv.writer(file)
            writer.writerow(["seq", "sent_monotonic_ns"])
            start = time.monotonic()
            for seq in range(args.count):
                time.sleep(max(0, start + seq * args.interval - time.monotonic()))
                sent_ns = time.monotonic_ns()
                sock.sendto(PAYLOAD.pack(MAGIC, seq, sent_ns), (args.ip, args.port))
                writer.writerow([seq, sent_ns])
                file.flush()


def receive(args):
    running = True

    def stop(_signum, _frame):
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((args.ip, args.port))
        sock.settimeout(0.1)
        with args.output.open("x", newline="", encoding="utf-8") as file:
            writer = csv.writer(file)
            writer.writerow(["seq", "sent_monotonic_ns", "received_monotonic_ns", "src_ip"])
            file.flush()
            args.ready.touch(exist_ok=False)
            while running:
                try:
                    data, address = sock.recvfrom(2048)
                except socket.timeout:
                    continue
                received_ns = time.monotonic_ns()
                if len(data) != PAYLOAD.size:
                    continue
                magic, seq, sent_ns = PAYLOAD.unpack(data)
                if magic == MAGIC:
                    writer.writerow([seq, sent_ns, received_ns, address[0]])
                    file.flush()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    sender = sub.add_parser("send")
    sender.add_argument("--ip", default="10.0.0.5")
    sender.add_argument("--port", type=int, default=19005)
    sender.add_argument("--output", type=Path, required=True)
    sender.add_argument("--count", type=int, default=80)
    sender.add_argument("--interval", type=float, default=0.05)
    receiver = sub.add_parser("receive")
    receiver.add_argument("--ip", default="10.0.0.5")
    receiver.add_argument("--port", type=int, default=19005)
    receiver.add_argument("--output", type=Path, required=True)
    receiver.add_argument("--ready", type=Path, required=True)
    args = parser.parse_args()
    if args.mode == "send":
        if args.count < 1 or args.interval <= 0:
            parser.error("count e interval devem ser positivos")
        send(args)
    else:
        receive(args)


if __name__ == "__main__":
    main()

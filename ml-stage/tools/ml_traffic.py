"""UDP a taxa limitada, exclusivamente entre hosts do laboratório Mininet."""

import argparse
import signal
import socket
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["send", "receive"])
    parser.add_argument("--rate", type=float, default=1000)
    parser.add_argument("--size", type=int, default=512)
    parser.add_argument("--duration", type=float, default=6)
    args = parser.parse_args()
    if not 0 < args.rate <= 3000 or not 16 <= args.size <= 1200 or not 0 < args.duration <= 60:
        parser.error("Limites do laboratório: taxa 0..3000 pps, payload 16..1200, duração 0..60s")
    running = True

    def stop(_signum, _frame):
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, stop)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        if args.mode == "receive":
            sock.bind(("10.0.0.5", 19005))
            sock.settimeout(0.1)
            while running:
                try:
                    sock.recvfrom(2048)
                except socket.timeout:
                    pass
        else:
            start = time.monotonic()
            seq = 0
            while running and time.monotonic() - start < args.duration:
                sock.sendto(b"T" * args.size, ("10.0.0.5", 19005))
                seq += 1
                time.sleep(max(0, start + seq / args.rate - time.monotonic()))


if __name__ == "__main__":
    main()

"""Características próprias de janelas Mininet; não são features CICFlowMeter."""

import socket
import struct


FEATURES = ["packets_per_second", "bytes_per_second", "mean_ip_packet_bytes",
            "tcp_syn_ratio", "udp_ratio", "icmp_ratio"]
HOSTS = ["10.0.0.%d" % i for i in range(1, 5)]


class ThresholdDetector:
    """Referência por taxa de pacotes; usa a mesma janela e ação de mitigação."""

    def __init__(self, packets_per_second):
        self.cutoff = float(packets_per_second)

    def predict(self, frame):
        return [int(value > self.cutoff) for value in frame["packets_per_second"]]


def parse_packet(data):
    if len(data) < 34 or data[12:14] != b"\x08\x00":
        return None
    ihl = (data[14] & 15) * 4
    if data[14] >> 4 != 4 or ihl < 20 or len(data) < 14 + ihl:
        return None
    size = struct.unpack_from("!H", data, 16)[0]
    if size < ihl or len(data) < 14 + size:
        return None
    src = socket.inet_ntoa(data[26:30])
    dst = socket.inet_ntoa(data[30:34])
    protocol = data[23]
    fragment_offset = struct.unpack_from("!H", data, 20)[0] & 0x1FFF
    syn = False
    if protocol == 6 and fragment_offset == 0 and len(data) >= 14 + ihl + 20:
        flags = data[14 + ihl + 13]
        syn = bool(flags & 2 and not flags & 16)
    return src, dst, size, protocol, syn


class Window:
    def __init__(self):
        self.packets = self.bytes = self.syn = self.udp = self.icmp = 0
        self.first_ns = self.last_ns = 0

    def add(self, parsed, stamp):
        _, _, size, protocol, syn = parsed
        self.packets += 1
        self.bytes += size
        self.syn += syn
        self.udp += protocol == 17
        self.icmp += protocol == 1
        if not self.first_ns:
            self.first_ns = stamp
        self.last_ns = stamp

    def features(self, duration):
        n = self.packets
        return dict(zip(FEATURES, [
            n / duration, self.bytes / duration, self.bytes / n if n else 0,
            self.syn / n if n else 0, self.udp / n if n else 0, self.icmp / n if n else 0
        ]))

"""Verifica extração e ausência de atalhos de bloqueio no app ML."""

import importlib.util
import io
import json
import logging
import struct
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ml"))
from live_features import FEATURES, Window, parse_packet


def ipv4(protocol=6, flags=2):
    eth = b"\0" * 12 + b"\x08\x00"
    ip = bytearray(20)
    ip[0] = 0x45
    struct.pack_into("!H", ip, 2, 40)
    ip[9] = protocol
    ip[12:16] = b"\x0a\0\0\x04"
    ip[16:20] = b"\x0a\0\0\x05"
    transport = bytearray(20)
    transport[13] = flags
    return eth + bytes(ip) + bytes(transport)


class FeatureTests(unittest.TestCase):
    def test_syn_ack_is_not_counted_as_syn_only(self):
        self.assertTrue(parse_packet(ipv4(flags=2))[-1])
        self.assertFalse(parse_packet(ipv4(flags=18))[-1])

    def test_window_rates_and_idle_features(self):
        window = Window()
        self.assertEqual(list(window.features(0.5)), FEATURES)
        self.assertEqual(sum(window.features(0.5).values()), 0)
        window.add(parse_packet(ipv4()), 100)
        window.add(parse_packet(ipv4(protocol=17)), 200)
        features = window.features(0.5)
        self.assertEqual(features["packets_per_second"], 4)
        self.assertEqual(features["bytes_per_second"], 160)
        self.assertEqual(features["tcp_syn_ratio"], 0.5)
        self.assertEqual(features["udp_ratio"], 0.5)

    def test_truncated_and_non_ipv4_are_rejected(self):
        self.assertIsNone(parse_packet(ipv4()[:30]))
        self.assertIsNone(parse_packet(b"\0" * 60))


spec = importlib.util.spec_from_file_location("ml_switch_test", ROOT / "controller/ml_switch.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class Connection(io.BytesIO):
    def __init__(self, decision):
        super().__init__()
        self.request = io.BytesIO((json.dumps(decision) + "\n").encode())
        self.reply = b""

    def settimeout(self, timeout):
        pass

    def makefile(self, mode):
        return self.request

    def sendall(self, data):
        self.reply += data


class DecisionTests(unittest.TestCase):
    def setUp(self):
        self.app = object.__new__(module.TCCMLSwitch)
        self.app.model_name = "decision_tree"
        self.app.datapaths = {1: SimpleNamespace(id=1)}
        self.app.logger = logging.getLogger("ml_test")
        self.app.bloquear_ip = Mock()
        self.decision = dict(prediction=1, model="decision_tree", src_ip="10.0.0.4", dst_ip="10.0.0.5",
                             window_start_ns=100, window_end_ns=200, inference_start_ns=210,
                             inference_end_ns=220, decision_sent_ns=230, decision_id="example")

    def test_no_legitimate_ip_whitelist_masks_false_positive(self):
        connection = Connection(self.decision)
        with patch.object(module.time, "monotonic_ns", return_value=240):
            self.app._receive_decision(connection, None)
        self.app.bloquear_ip.assert_called_once()
        self.assertEqual(self.app.bloquear_ip.call_args.args[1], "10.0.0.4")
        self.assertTrue(json.loads(connection.reply)["accepted"])

    def test_benign_prediction_never_installs_drop(self):
        self.decision["prediction"] = 0
        connection = Connection(self.decision)
        self.app._receive_decision(connection, None)
        self.app.bloquear_ip.assert_not_called()

    def test_out_of_order_timestamps_are_rejected(self):
        self.decision["inference_end_ns"] = 150
        connection = Connection(self.decision)
        with patch.object(module.time, "monotonic_ns", return_value=240):
            self.app._receive_decision(connection, None)
        self.app.bloquear_ip.assert_not_called()


if __name__ == "__main__":
    unittest.main()

"""Regressões de medição: confirmação, falhas e perda transitória."""

import csv
import importlib.util
import logging
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


switch_module = load("tcc_switch_metrics_test", ROOT / "controller/switch.py")
runner = load("tcc_operational_runner_test", ROOT / "tools/run_operational_experiment.py")


class FakeDatapath:
    from os_ken.ofproto import ofproto_v1_3 as ofproto
    from os_ken.ofproto import ofproto_v1_3_parser as ofproto_parser

    def __init__(self):
        self.id = 1
        self.xid = 0
        self.sent = []

    def set_xid(self, msg):
        self.xid += 1
        msg.xid = self.xid

    def send_msg(self, msg):
        self.sent.append(msg)
        return True


class MitigationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.app = object.__new__(switch_module.TCCSwitch)
        self.app.logger = logging.getLogger("mitigation_test")
        self.app.pending_blocks = {}
        self.app.active_blocks = {}
        self.app.run_id = "test"
        self.app.metrics_path = Path(self.temp.name) / "events.csv"
        self.dp = FakeDatapath()

    def send(self):
        with patch.object(switch_module.hub, "spawn_after"):
            self.app.bloquear_ip(self.dp, "10.0.0.1")

    def rows(self):
        with self.app.metrics_path.open(newline="") as file:
            return list(csv.DictReader(file))

    def test_barrier_correlates_xid_and_deduplicates(self):
        self.send()
        self.send()
        self.assertEqual(len(self.dp.sent), 2)
        self.assertEqual(self.dp.sent[0].priority, 100)
        self.assertEqual(self.dp.sent[0].hard_timeout, 30)
        self.assertEqual(self.dp.sent[0].instructions[0].actions, [])
        self.assertFalse(self.app.metrics_path.exists())
        self.app.barrier_reply_handler(SimpleNamespace(msg=SimpleNamespace(datapath=self.dp, xid=999)))
        self.assertFalse(self.app.metrics_path.exists())
        self.app.barrier_reply_handler(SimpleNamespace(msg=self.dp.sent[1]))
        rows = self.rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["status"], "confirmed")
        self.assertGreaterEqual(float(rows[0]["barrier_ms"]), float(rows[0]["send_ms"]))

    def test_openflow_error_is_never_confirmed(self):
        self.send()
        self.app.openflow_error_handler(SimpleNamespace(msg=SimpleNamespace(
            datapath=self.dp, xid=self.dp.sent[0].xid, type=3, code=1)))
        self.app.barrier_reply_handler(SimpleNamespace(msg=self.dp.sent[1]))
        self.assertEqual([row["status"] for row in self.rows()], ["openflow_error"])
        self.assertFalse(self.app.active_blocks)

    def test_timeout_is_not_zero_latency_success(self):
        self.send()
        self.app._barrier_timeout(next(iter(self.app.pending_blocks)))
        self.assertEqual(self.rows()[0]["status"], "timeout")
        self.assertEqual(self.rows()[0]["barrier_ms"], "")

    def test_closed_connection_is_a_send_failure(self):
        with patch.object(self.dp, "send_msg", return_value=False):
            self.send()
        self.assertEqual(self.rows()[0]["status"], "send_error")
        self.assertFalse(self.app.active_blocks)


class AnalysisTests(unittest.TestCase):
    def test_transient_missing_packet_is_not_mitigation(self):
        sent = [{"seq": str(i), "sent_monotonic_ns": str(1000 + i * 100)} for i in range(12)]
        received = [dict(row, src_ip="10.0.0.1") for row in sent if row["seq"] != "4"]
        event = {"trigger_monotonic_ns": "1350", "barrier_reply_monotonic_ns": "1400"}
        result = runner.assess_probes(sent, received, event)
        self.assertFalse(result["dataplane_pass"])
        self.assertIsNone(result["first_missing_tail_send_ns"])

    def test_persistent_missing_tail_and_timestamp_bounds(self):
        sent = [{"seq": str(i), "sent_monotonic_ns": str(1000 + i * 100)} for i in range(12)]
        received = [dict(row, src_ip="10.0.0.1") for row in reversed(sent[:4])]
        event = {"trigger_monotonic_ns": "1350", "barrier_reply_monotonic_ns": "1400"}
        result = runner.assess_probes(sent, received, event)
        self.assertTrue(result["dataplane_pass"])
        self.assertEqual(result["last_delivered_send_ns"], 1300)
        self.assertEqual(result["first_missing_tail_send_ns"], 1400)


if __name__ == "__main__":
    unittest.main()

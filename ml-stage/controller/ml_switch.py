"""Learning switch com decisões ML recebidas de sensor local, por socket Unix."""

import json
import os
import socket
import time
from pathlib import Path

from os_ken import utils
from os_ken.controller import ofp_event
from os_ken.controller.handler import MAIN_DISPATCHER, DEAD_DISPATCHER, set_ev_cls
from os_ken.lib import hub


TCCSwitch = utils.import_module(str(Path(__file__).with_name("switch.py"))).TCCSwitch


class TCCMLSwitch(TCCSwitch):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # Este app nunca usa o gatilho fixo de teste do switch original.
        self.test_trigger = False
        self.datapaths = {}
        self.model_name = os.environ["TCC_LIVE_MODEL"]
        path = os.environ["TCC_DECISION_SOCKET"]
        if Path(path).exists():
            raise RuntimeError("Socket de decisão já existe: " + path)
        self.decision_server = hub.StreamServer((path, 0), self._receive_decision)
        os.chmod(path, 0o600)
        self.threads.append(hub.spawn(self.decision_server.serve_forever))

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def ml_state_change(self, ev):
        if ev.state == MAIN_DISPATCHER:
            self.datapaths[ev.datapath.id] = ev.datapath
        else:
            self.datapaths.pop(ev.datapath.id, None)

    def _receive_decision(self, connection, _address):
        with connection:
            connection.settimeout(2)
            try:
                raw = connection.makefile("rb").readline(4097)
                if len(raw) > 4096 or not raw.endswith(b"\n"):
                    raise ValueError("Decisão excede o limite ou está incompleta")
                decision = json.loads(raw)
                received_ns = time.monotonic_ns()
                if decision.get("prediction") != 1 or decision.get("model") != self.model_name:
                    raise ValueError("Predição/modelo inválido")
                if decision.get("src_ip") not in {"10.0.0.%d" % i for i in range(1, 5)}:
                    raise ValueError("Origem fora da topologia de experimento")
                if decision.get("dst_ip") != "10.0.0.5":
                    raise ValueError("Destino fora da topologia de experimento")
                times = [int(decision[key]) for key in (
                    "window_start_ns", "window_end_ns", "inference_start_ns",
                    "inference_end_ns", "decision_sent_ns"
                )]
                if times != sorted(times) or received_ns - times[-1] > 5_000_000_000:
                    raise ValueError("Timestamps inválidos ou decisão antiga")
                if times[-1] > received_ns or not decision.get("decision_id"):
                    raise ValueError("Decisão inválida")
                datapath = self.datapaths.get(1)
                if datapath is None:
                    raise RuntimeError("Switch ainda não conectado")
                decision["controller_received_ns"] = received_ns
                self.bloquear_ip(datapath, decision["src_ip"], context=decision)
                connection.sendall(b'{"accepted":true}\n')
            except (ValueError, KeyError, TypeError, OSError, RuntimeError) as exc:
                self.logger.error("Decisão ML rejeitada: %s", exc)
                try:
                    connection.sendall((json.dumps({"accepted": False, "error": str(exc)}) + "\n").encode())
                except OSError:
                    pass

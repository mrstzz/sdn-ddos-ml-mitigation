import csv
import math
import os
import time
import uuid
from pathlib import Path

from os_ken.base import app_manager
from os_ken.controller import ofp_event
from os_ken.controller.handler import (
    CONFIG_DISPATCHER,
    DEAD_DISPATCHER,
    MAIN_DISPATCHER,
    set_ev_cls,
)
from os_ken.ofproto import ofproto_v1_3
from os_ken.lib import hub
from os_ken.lib.packet import packet
from os_ken.lib.packet import ipv4
from os_ken.lib.packet import ethernet
from os_ken.lib.packet import ether_types


class TCCSwitch(app_manager.OSKenApp):

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        self.mac_to_port = {}
        self.pending_blocks = {}
        self.active_blocks = {}
        self.test_first_seen = {}
        self.run_id = os.getenv("TCC_RUN_ID", "manual")
        self.test_trigger = os.getenv("TCC_TEST_TRIGGER", "1") == "1"
        self.test_delay = float(os.getenv("TCC_TEST_TRIGGER_DELAY", "0"))
        if not math.isfinite(self.test_delay) or self.test_delay < 0:
            raise ValueError("TCC_TEST_TRIGGER_DELAY deve ser finito e >= 0")
        self.metrics_path = Path(os.getenv(
            "TCC_MITIGATION_CSV", "results/mitigation_events.csv"
        ))

    def _save_mitigation(self, record, status, error=""):
        """Uma linha por decisão; falhas nunca entram como sucesso."""
        row = dict(record)
        row.update(status=status, error=error)
        fields = [
            "run_id", "event_id", "status", "trigger", "dpid",
            "src_ip", "dst_ip", "hard_timeout", "trigger_monotonic_ns",
            "flowmod_enqueued_monotonic_ns", "barrier_reply_monotonic_ns",
            "send_ms", "barrier_ms", "error"
        ]
        if record.get("trigger") in ("ml", "threshold"):
            fields.extend([
                "model", "decision_id", "window_start_ns", "window_end_ns", "first_packet_ns",
                "inference_start_ns", "inference_end_ns", "decision_sent_ns", "controller_received_ns"
            ])
        try:
            self.metrics_path.parent.mkdir(parents=True, exist_ok=True)
            with self.metrics_path.open("a", newline="", encoding="utf-8") as file:
                writer = csv.DictWriter(file, fieldnames=fields, extrasaction="ignore")
                if file.tell() == 0:
                    writer.writeheader()
                writer.writerow(row)
        except OSError:
            self.logger.exception("Falha ao gravar métricas de mitigação")

    def _finish_pending(self, key, status, error=""):
        record = self.pending_blocks.pop(key, None)
        if record is None:
            return
        if status != "confirmed":
            self.active_blocks.pop(record["block_key"], None)
        self._save_mitigation(record, status, error)

    def _barrier_timeout(self, key):
        if key in self.pending_blocks:
            self.logger.error("MITIGACAO: Barrier sem resposta em 5 segundos")
            self._finish_pending(key, "timeout", "Barrier sem resposta em 5s")

    @set_ev_cls(ofp_event.EventOFPBarrierReply, MAIN_DISPATCHER)
    def barrier_reply_handler(self, ev):
        reply_ns = time.monotonic_ns()
        key = (id(ev.msg.datapath), ev.msg.xid)
        record = self.pending_blocks.get(key)
        if record is None:
            return
        record["barrier_reply_monotonic_ns"] = reply_ns
        record["barrier_ms"] = (
            reply_ns - record["trigger_monotonic_ns"]
        ) / 1_000_000
        self.logger.warning(
            "MITIGACAO: processamento confirmado por Barrier em %.3f ms",
            record["barrier_ms"]
        )
        self._finish_pending(key, "confirmed")

    @set_ev_cls(ofp_event.EventOFPErrorMsg, [CONFIG_DISPATCHER, MAIN_DISPATCHER])
    def openflow_error_handler(self, ev):
        msg = ev.msg
        self.logger.error(
            "OpenFlow error: dpid=%s xid=%s type=%s code=%s",
            msg.datapath.id, msg.xid, msg.type, msg.code
        )
        for key, record in list(self.pending_blocks.items()):
            if key[0] == id(msg.datapath) and msg.xid in (
                key[1], record["flowmod_xid"]
            ):
                self._finish_pending(
                    key, "openflow_error", "type=%s code=%s" % (msg.type, msg.code)
                )

    @set_ev_cls(ofp_event.EventOFPStateChange, DEAD_DISPATCHER)
    def mitigation_disconnect_handler(self, ev):
        for key in list(self.pending_blocks):
            if key[0] == id(ev.datapath):
                self._finish_pending(key, "disconnected", "Switch desconectado")
        for key in list(self.active_blocks):
            if key[0] == id(ev.datapath):
                self.active_blocks.pop(key, None)
        for key in list(self.test_first_seen):
            if key[0] == id(ev.datapath):
                self.test_first_seen.pop(key, None)

    @set_ev_cls(
        ofp_event.EventOFPSwitchFeatures,
        CONFIG_DISPATCHER
    )
    def switch_features_handler(self, ev):

        datapath = ev.msg.datapath
        parser = datapath.ofproto_parser
        ofproto = datapath.ofproto

        # Table-miss:
        # qualquer pacote desconhecido vai para o controlador.
        match = parser.OFPMatch()

        actions = [
            parser.OFPActionOutput(
                ofproto.OFPP_CONTROLLER,
                ofproto.OFPCML_NO_BUFFER
            )
        ]

        # Importante: table-miss NÃO deve expirar.
        self.add_flow(
            datapath,
            priority=0,
            match=match,
            actions=actions,
            idle_timeout=0
        )

        self.logger.info(
            "Switch conectado: dpid=%s",
            datapath.id
        )

    def add_flow(
        self,
        datapath,
        priority,
        match,
        actions,
        idle_timeout=0
    ):

        parser = datapath.ofproto_parser
        ofproto = datapath.ofproto

        instructions = [
            parser.OFPInstructionActions(
                ofproto.OFPIT_APPLY_ACTIONS,
                actions
            )
        ]

        mod = parser.OFPFlowMod(
            datapath=datapath,
            priority=priority,
            match=match,
            instructions=instructions,
            idle_timeout=idle_timeout
        )

        datapath.send_msg(mod)

    def bloquear_ip(
        self,
        datapath,
        src_ip,
        dst_ip="10.0.0.5",
        timeout=30,
        context=None
    ):
        """Envia DROP e Barrier; a confirmação é registrada no callback."""

        inicio_ns = time.monotonic_ns()
        block_key = (id(datapath), src_ip, dst_ip)
        if self.active_blocks.get(block_key, 0) > inicio_ns:
            return

        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        match = parser.OFPMatch(
            eth_type=ether_types.ETH_TYPE_IP,
            ipv4_src=src_ip,
            ipv4_dst=dst_ip
        )

        # Lista vazia de actions = DROP.
        instructions = [
            parser.OFPInstructionActions(
                ofproto.OFPIT_APPLY_ACTIONS,
                []
            )
        ]

        mod = parser.OFPFlowMod(
            datapath=datapath,
            priority=100,
            match=match,
            instructions=instructions,
            hard_timeout=timeout
        )

        datapath.set_xid(mod)
        barrier = parser.OFPBarrierRequest(datapath)
        datapath.set_xid(barrier)
        key = (id(datapath), barrier.xid)
        record = {
            "run_id": self.run_id,
            "event_id": uuid.uuid4().hex,
            "trigger": "controlled_ip",
            "dpid": datapath.id,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "hard_timeout": timeout,
            "trigger_monotonic_ns": inicio_ns,
            "flowmod_xid": mod.xid,
            "block_key": block_key,
        }
        if context:
            for name in (
                "model", "decision_id", "window_start_ns", "window_end_ns",
                "first_packet_ns", "inference_start_ns", "inference_end_ns",
                "decision_sent_ns", "controller_received_ns"
            ):
                record[name] = context.get(name, "")
            record["trigger"] = "threshold" if context.get("model") == "threshold" else "ml"
        self.pending_blocks[key] = record
        self.active_blocks[block_key] = inicio_ns + int(timeout * 1_000_000_000)
        try:
            if datapath.send_msg(mod) is False:
                raise RuntimeError("Conexão recusou o FlowMod")
            sent_ns = time.monotonic_ns()
            record["flowmod_enqueued_monotonic_ns"] = sent_ns
            record["send_ms"] = (sent_ns - inicio_ns) / 1_000_000
            if datapath.send_msg(barrier) is False:
                raise RuntimeError("Conexão recusou o Barrier")
        except Exception as exc:
            self._finish_pending(key, "send_error", str(exc))
            self.logger.exception("MITIGACAO: falha no envio da regra")
            return
        hub.spawn_after(5, self._barrier_timeout, key)

        self.logger.warning(
            "MITIGACAO: bloqueando %s -> %s por %ss",
            src_ip,
            dst_ip,
            timeout
        )

    @set_ev_cls(
        ofp_event.EventOFPPacketIn,
        MAIN_DISPATCHER
    )
    def packet_in_handler(self, ev):

        msg = ev.msg
        datapath = msg.datapath

        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        in_port = msg.match["in_port"]

        pkt = packet.Packet(msg.data)

        eth = pkt.get_protocol(
            ethernet.ethernet
        )

        if eth is None:
            return

        # Ignora LLDP
        if eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return

        ip_pkt = pkt.get_protocol(ipv4.ipv4)

        # Gatilho temporário para validar a mitigação OpenFlow:
        # h1 = atacante; h5 = vítima.
        controlled_flow = bool(
            self.test_trigger
            and ip_pkt
            and ip_pkt.src == "10.0.0.1"
            and ip_pkt.dst == "10.0.0.5"
        )
        if controlled_flow:
            key = (id(datapath), ip_pkt.src, ip_pkt.dst)
            now = time.monotonic_ns()
            first_seen = self.test_first_seen.setdefault(key, now)
            ready = (now - first_seen) / 1_000_000_000 >= self.test_delay
        else:
            ready = False

        # O atraso existe apenas no experimento controlado, nunca é tempo de ML.
        if ready:
            inicio = time.perf_counter()

            self.bloquear_ip(
                datapath,
                src_ip=ip_pkt.src,
                dst_ip=ip_pkt.dst,
                timeout=30
            )

            tempo_ms = (time.perf_counter() - inicio) * 1000
            self.logger.warning(
                "MITIGACAO: chamada de envio concluida em %.3f ms",
                tempo_ms
            )
            return

        src = eth.src
        dst = eth.dst

        dpid = datapath.id

        self.mac_to_port.setdefault(
            dpid,
            {}
        )

        # Aprende de qual porta veio o MAC.
        self.mac_to_port[dpid][src] = in_port

        # Se conhece destino → encaminha para porta correta.
        # Senão → flood.
        out_port = self.mac_to_port[dpid].get(
            dst,
            ofproto.OFPP_FLOOD
        )

        actions = [
            parser.OFPActionOutput(
                out_port
            )
        ]

        # Só instala regra se já conhece o destino.
        if out_port != ofproto.OFPP_FLOOD and not controlled_flow:

            match = parser.OFPMatch(
                in_port=in_port,
                eth_src=src,
                eth_dst=dst
            )

            self.add_flow(
                datapath,
                priority=1,
                match=match,
                actions=actions,
                idle_timeout=30
            )

            self.logger.info(
                "FLOW: %s -> %s | %s -> %s",
                src,
                dst,
                in_port,
                out_port
            )

        # Envia o pacote que originou o PacketIn.
        data = None

        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data

        out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=msg.buffer_id,
            in_port=in_port,
            actions=actions,
            data=data
        )

        datapath.send_msg(out)

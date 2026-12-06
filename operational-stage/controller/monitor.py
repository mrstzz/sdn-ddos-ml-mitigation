import csv
import os
import time
from pathlib import Path

from os_ken.base import app_manager
from os_ken.controller import ofp_event
from os_ken.controller.handler import (
    MAIN_DISPATCHER,
    DEAD_DISPATCHER,
    set_ev_cls,
)
from os_ken.lib import hub
from os_ken.ofproto import ofproto_v1_3


MONITOR_INTERVAL = 1

CSV_PATH = Path(os.getenv("TCC_FLOW_STATS_CSV", "data/raw/flow_stats.csv"))

# Podemos mudar isso ao executar:
#
# TCC_LABEL=BENIGN
# TCC_LABEL=UDP_FLOOD
# TCC_LABEL=SYN_FLOOD
LABEL = os.getenv("TCC_LABEL", "UNLABELED")


class TCCMonitor(app_manager.OSKenApp):

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        # Switches atualmente conectados ao controlador
        self.datapaths = {}

        # Guarda a medição anterior de cada fluxo.
        #
        # key -> {
        #   packet_count,
        #   byte_count,
        #   timestamp
        # }
        self.previous_stats = {}

        CSV_PATH.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        self._create_csv()

        # Thread que ficará solicitando estatísticas
        self.monitor_thread = hub.spawn(
            self._monitor
        )

    # ----------------------------------------------------------
    # CSV
    # ----------------------------------------------------------

    def _create_csv(self):

        if CSV_PATH.exists():
            return

        with CSV_PATH.open(
            mode="w",
            newline="",
            encoding="utf-8"
        ) as file:

            writer = csv.writer(file)

            writer.writerow([
                "timestamp",
                "label",

                "dpid",
                "priority",

                "in_port",

                "eth_src",
                "eth_dst",
                "eth_type",

                "ipv4_src",
                "ipv4_dst",
                "ip_proto",

                "tcp_src",
                "tcp_dst",

                "udp_src",
                "udp_dst",

                "duration_sec",

                "packet_count",
                "byte_count",

                "packets_per_second",
                "bytes_per_second",

                "average_packet_size"
            ])

    # ----------------------------------------------------------
    # REGISTRA / REMOVE SWITCH
    # ----------------------------------------------------------

    @set_ev_cls(
        ofp_event.EventOFPStateChange,
        [
            MAIN_DISPATCHER,
            DEAD_DISPATCHER
        ]
    )
    def _state_change_handler(self, ev):

        datapath = ev.datapath

        if ev.state == MAIN_DISPATCHER:

            if datapath.id not in self.datapaths:

                self.logger.info(
                    "Switch conectado: %016x",
                    datapath.id
                )

                self.datapaths[
                    datapath.id
                ] = datapath

        elif ev.state == DEAD_DISPATCHER:

            if datapath.id in self.datapaths:

                self.logger.info(
                    "Switch desconectado: %016x",
                    datapath.id
                )

                del self.datapaths[
                    datapath.id
                ]

    # ----------------------------------------------------------
    # LOOP DE MONITORAMENTO
    # ----------------------------------------------------------

    def _monitor(self):

        while True:

            for datapath in list(
                self.datapaths.values()
            ):
                self._request_flow_stats(
                    datapath
                )

            hub.sleep(
                MONITOR_INTERVAL
            )

    # ----------------------------------------------------------
    # ENVIA FLOW STATS REQUEST
    # ----------------------------------------------------------

    def _request_flow_stats(
        self,
        datapath
    ):

        parser = (
            datapath.ofproto_parser
        )

        request = (
            parser.OFPFlowStatsRequest(
                datapath
            )
        )

        datapath.send_msg(
            request
        )

    # ----------------------------------------------------------
    # RECEBE FLOW STATS
    # ----------------------------------------------------------

    @set_ev_cls(
        ofp_event.EventOFPFlowStatsReply,
        MAIN_DISPATCHER
    )
    def _flow_stats_reply_handler(
        self,
        ev
    ):

        datapath = ev.msg.datapath

        dpid = datapath.id

        now = time.time()

        for stat in ev.msg.body:

            # Ignora table-miss
            #
            # priority=0 é a regra padrão
            if stat.priority == 0:
                continue

            match = dict(
                stat.match.items()
            )

            in_port = match.get(
                "in_port"
            )

            eth_src = match.get(
                "eth_src"
            )

            eth_dst = match.get(
                "eth_dst"
            )

            eth_type = match.get(
                "eth_type"
            )

            ipv4_src = match.get(
                "ipv4_src"
            )

            ipv4_dst = match.get(
                "ipv4_dst"
            )

            ip_proto = match.get(
                "ip_proto"
            )

            tcp_src = match.get(
                "tcp_src"
            )

            tcp_dst = match.get(
                "tcp_dst"
            )

            udp_src = match.get(
                "udp_src"
            )

            udp_dst = match.get(
                "udp_dst"
            )

            packet_count = (
                stat.packet_count
            )

            byte_count = (
                stat.byte_count
            )

            duration_sec = (
                stat.duration_sec
            )

            # Identificador único do fluxo
            flow_key = (
                dpid,
                stat.priority,
                tuple(
                    sorted(
                        match.items()
                    )
                )
            )

            previous = (
                self.previous_stats.get(
                    flow_key
                )
            )

            packets_per_second = 0.0
            bytes_per_second = 0.0

            if previous:

                elapsed = (
                    now
                    -
                    previous[
                        "timestamp"
                    ]
                )

                if elapsed > 0:

                    delta_packets = (
                        packet_count
                        -
                        previous[
                            "packet_count"
                        ]
                    )

                    delta_bytes = (
                        byte_count
                        -
                        previous[
                            "byte_count"
                        ]
                    )

                    # Em caso de reset do fluxo
                    if delta_packets < 0:
                        delta_packets = 0

                    if delta_bytes < 0:
                        delta_bytes = 0

                    packets_per_second = (
                        delta_packets
                        /
                        elapsed
                    )

                    bytes_per_second = (
                        delta_bytes
                        /
                        elapsed
                    )

            if packet_count > 0:

                average_packet_size = (
                    byte_count
                    /
                    packet_count
                )

            else:

                average_packet_size = 0

            self.previous_stats[
                flow_key
            ] = {
                "packet_count": packet_count,
                "byte_count": byte_count,
                "timestamp": now
            }

            self._save_row(
                timestamp=now,
                dpid=dpid,
                priority=stat.priority,

                in_port=in_port,

                eth_src=eth_src,
                eth_dst=eth_dst,
                eth_type=eth_type,

                ipv4_src=ipv4_src,
                ipv4_dst=ipv4_dst,
                ip_proto=ip_proto,
                tcp_src=tcp_src,
                tcp_dst=tcp_dst,

                udp_src=udp_src,
                udp_dst=udp_dst,

                duration_sec=duration_sec,

                packet_count=packet_count,
                byte_count=byte_count,

                packets_per_second=packets_per_second,
                bytes_per_second=bytes_per_second,

                average_packet_size=average_packet_size
            )

            self.logger.info(
                "FLOW "
                "dpid=%s "
                "src=%s "
                "dst=%s "
                "packets=%d "
                "bytes=%d "
                "pps=%.2f "
                "bps=%.2f",
                dpid,
                ipv4_src or eth_src,
                ipv4_dst or eth_dst,
                packet_count,
                byte_count,
                packets_per_second,
                bytes_per_second
            )

    # ----------------------------------------------------------
    # SALVA CSV
    # ----------------------------------------------------------

    def _save_row(
        self,
        timestamp,
        dpid,
        priority,

        in_port,

        eth_src,
        eth_dst,
        eth_type,

        ipv4_src,
        ipv4_dst,
        ip_proto,
        tcp_src,
        tcp_dst,

        udp_src,
        udp_dst,


        duration_sec,

        packet_count,
        byte_count,

        packets_per_second,
        bytes_per_second,

        average_packet_size
    ):

        with CSV_PATH.open(
            mode="a",
            newline="",
            encoding="utf-8"
        ) as file:

            writer = csv.writer(
                file
            )

            writer.writerow([
                timestamp,
                LABEL,

                dpid,
                priority,

                in_port,

                eth_src,
                eth_dst,
                eth_type,

                ipv4_src,
                ipv4_dst,
                ip_proto,
                tcp_src,
                tcp_dst,

                udp_src,
                udp_dst,

                duration_sec,

                packet_count,
                byte_count,

                round(
                    packets_per_second,
                    4
                ),

                round(
                    bytes_per_second,
                    4
                ),

                round(
                    average_packet_size,
                    4
                )
            ])

import time

from os_ken.base import app_manager
from os_ken.controller import ofp_event
from os_ken.controller.handler import (
    CONFIG_DISPATCHER,
    MAIN_DISPATCHER,
    set_ev_cls,
)
from os_ken.ofproto import ofproto_v1_3
from os_ken.lib.packet import packet
from os_ken.lib.packet import ipv4
from os_ken.lib.packet import ethernet
from os_ken.lib.packet import ether_types


class TCCSwitch(app_manager.OSKenApp):

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        self.mac_to_port = {}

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
        timeout=30
    ):
        """Instala uma regra OpenFlow DROP temporária para um fluxo IPv4."""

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

        datapath.send_msg(mod)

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
        if (
            ip_pkt
            and ip_pkt.src == "10.0.0.1"
            and ip_pkt.dst == "10.0.0.5"
        ):
            inicio = time.perf_counter()

            self.bloquear_ip(
                datapath,
                src_ip=ip_pkt.src,
                dst_ip=ip_pkt.dst,
                timeout=30
            )

            tempo_ms = (time.perf_counter() - inicio) * 1000
            self.logger.warning(
                "MITIGACAO: regra instalada em %.3f ms",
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
        if out_port != ofproto.OFPP_FLOOD:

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

"""
flow_manager.py
---------------
Abstraksi instalasi OpenFlow flow entries untuk Transparent Firewall.
Mengimplementasikan Figure 5 dalam Tsuchiya et al. (2018).

Prioritas flow:
  TABLE_MISS = 0  | ARP    = 5
  ALLOW      = 20 | DROP   = 30
"""

from qos_manager import QoSManager, get_dscp

PRIORITY_TABLE_MISS = 0
PRIORITY_ARP        = 5
PRIORITY_ALLOW      = 20
PRIORITY_DROP       = 30

_DEFAULT_ZONE_CFG = {"idle": 30, "hard": 300}


class FlowManager(object):

    def __init__(self, logger, qos_mgr):
        self.logger  = logger
        self.qos_mgr = qos_mgr

    # ── Instalasi flow ────────────────────────────────────────────────────────

    def install_table_miss(self, datapath):
        """Pasang table-miss: semua paket tanpa match dikirim ke controller."""
        ofproto = datapath.ofproto
        parser  = datapath.ofproto_parser

        match   = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                          ofproto.OFPCML_NO_BUFFER)]
        inst    = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        self._send_flow_mod(datapath, PRIORITY_TABLE_MISS, match, inst, 0, 0)
        self.logger.info(
            "[FlowMgr] Table-miss dipasang | dpid=%016x | "
            "Semua paket tanpa match dikirim ke controller",
            datapath.id,
        )

    def install_allow_flow(self, datapath, in_port, src_ip, dst_ip, out_port,
                           ip_proto=None, dst_port=None,
                           src_zone=None, dst_zone=None, zone_cfg=None):
        """Pasang flow ALLOW dengan QoS (Meter + DSCP marking)."""
        ofproto  = datapath.ofproto
        parser   = datapath.ofproto_parser

        cfg      = zone_cfg  or _DEFAULT_ZONE_CFG
        dst_zone = dst_zone  or "UNKNOWN"
        src_zone = src_zone  or "UNKNOWN"

        match_fields = {
            "in_port":  in_port,
            "eth_type": 0x0800,
            "ipv4_src": src_ip,
            "ipv4_dst": dst_ip,
        }
        if ip_proto is not None:
            match_fields["ip_proto"] = ip_proto
        if dst_port is not None and ip_proto in (6, 17):
            match_fields["tcp_dst" if ip_proto == 6 else "udp_dst"] = dst_port

        dscp  = get_dscp(src_zone, dst_zone, dst_port)
        inst  = self.qos_mgr.build_allow_instructions(
            datapath, dst_zone, dscp, out_port)
        match = parser.OFPMatch(**match_fields)

        datapath.send_msg(parser.OFPFlowMod(
            datapath=datapath,
            priority=PRIORITY_ALLOW,
            match=match,
            instructions=inst,
            idle_timeout=cfg["idle"],
            hard_timeout=cfg["hard"],
            flags=ofproto.OFPFF_SEND_FLOW_REM,
        ))
        self.logger.debug(
            "[FlowMgr] Flow ALLOW dipasang | %s(%s) -> %s(%s) | "
            "proto=%s port=%s | DSCP=%d | idle=%ds hard=%ds | dpid=%016x",
            src_ip, src_zone, dst_ip, dst_zone,
            ip_proto, dst_port, dscp,
            cfg["idle"], cfg["hard"], datapath.id,
        )

    def install_drop_flow(self, datapath, in_port, src_ip, dst_ip):
        """Pasang flow DROP permanen (prioritas 30, tidak expired)."""
        parser = datapath.ofproto_parser

        match = parser.OFPMatch(
            in_port=in_port,
            eth_type=0x0800,
            ipv4_src=src_ip,
            ipv4_dst=dst_ip,
        )
        datapath.send_msg(parser.OFPFlowMod(
            datapath=datapath,
            priority=PRIORITY_DROP,
            match=match,
            instructions=[],
            idle_timeout=0,
            hard_timeout=0,
        ))
        self.logger.debug(
            "[FlowMgr] Flow DROP dipasang | %s -> %s | "
            "Permanen (idle=0 hard=0) | dpid=%016x",
            src_ip, dst_ip, datapath.id,
        )

    def install_arp_flow(self, datapath, in_port, src_mac, dst_mac, out_port):
        """Pasang flow ARP — selalu diizinkan untuk resolusi MAC."""
        ofproto = datapath.ofproto
        parser  = datapath.ofproto_parser

        match   = parser.OFPMatch(
            in_port=in_port,
            eth_type=0x0806,
            eth_src=src_mac,
            eth_dst=dst_mac,
        )
        actions = [parser.OFPActionOutput(out_port)]
        inst    = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        self._send_flow_mod(datapath, PRIORITY_ARP, match, inst, idle_timeout=60)

    # ── Packet Out ────────────────────────────────────────────────────────────

    def send_packet_out(self, datapath, msg, in_port, out_port):
        """Teruskan paket yang ditahan di controller (Figure 5: 'Sends Packet Out')."""
        ofproto = datapath.ofproto
        parser  = datapath.ofproto_parser

        actions = [parser.OFPActionOutput(out_port)]
        data    = msg.data if msg.buffer_id == ofproto.OFP_NO_BUFFER else None

        datapath.send_msg(parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=msg.buffer_id,
            in_port=in_port,
            actions=actions,
            data=data,
        ))

    # ── Internal ──────────────────────────────────────────────────────────────

    def _send_flow_mod(self, datapath, priority, match, instructions,
                       idle_timeout=0, hard_timeout=0):
        parser = datapath.ofproto_parser
        datapath.send_msg(parser.OFPFlowMod(
            datapath=datapath,
            priority=priority,
            match=match,
            instructions=instructions,
            idle_timeout=idle_timeout,
            hard_timeout=hard_timeout,
        ))

"""
flow_manager.py
---------------
Abstraksi instalasi OpenFlow flow entries untuk Transparent Firewall.
Mengimplementasikan perilaku dari Figure 5 dalam Tsuchiya et al. (2018).

Update (QoS):
  install_allow_flow() kini menerima src_zone, dst_zone, dan zone_cfg
  untuk meneruskan ke QoSManager:
    - zone_cfg  : idle/hard timeout zona-specific dari temporal_filter
    - dst_zone  : menentukan meter ID yang dipakai
    - src_zone  : bersama dst_zone menentukan nilai DSCP

  FlowManager tidak lagi mengimport konstanta IDLE/HARD dari temporal_filter,
  karena nilai tersebut kini per-zona dan dioper dari caller.

Prioritas flow:
  PRIORITY_TABLE_MISS = 0
  PRIORITY_ARP        = 5
  PRIORITY_ALLOW      = 20
  PRIORITY_DROP       = 30

Kompatibilitas: Python 3.8+ (Ryu SDN Framework)
"""

from qos_manager import QoSManager, get_dscp

PRIORITY_TABLE_MISS = 0
PRIORITY_ARP        = 5
PRIORITY_ALLOW      = 20
PRIORITY_DROP       = 30

# Fallback jika zone_cfg tidak tersedia
_DEFAULT_ZONE_CFG = {"idle": 30, "hard": 300}


class FlowManager(object):
    """
    Mengelola instalasi dan penghapusan OpenFlow flow entries.
    Seluruh interaksi dengan ofproto/parser dipusatkan di sini.

    QoSManager di-inject melalui konstruktor agar testable dan
    mudah diganti tanpa mengubah FlowManager.
    """

    def __init__(self, logger, qos_mgr):
        self.logger  = logger
        self.qos_mgr = qos_mgr

    # ── Instalasi flow ───────────────────────────────────────────────────

    def install_table_miss(self, datapath):
        """
        Pasang flow table-miss: semua paket tanpa match dikirim ke controller.
        Kondisi awal: 'all communications are virtually closed' (Section 3.2).
        """
        ofproto = datapath.ofproto
        parser  = datapath.ofproto_parser

        match   = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                          ofproto.OFPCML_NO_BUFFER)]
        inst    = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        self._send_flow_mod(datapath, PRIORITY_TABLE_MISS, match, inst, 0, 0)
        self.logger.info("[FlowMgr] Table-miss installed: dpid=%016x", datapath.id)

    def install_allow_flow(self, datapath, in_port, src_ip, dst_ip, out_port,
                           ip_proto=None, dst_port=None,
                           src_zone=None, dst_zone=None, zone_cfg=None):
        """
        Pasang flow ALLOW dengan QoS (Meter + DSCP marking).

        Flow dipasang dengan idle_timeout dan hard_timeout dari zone_cfg,
        dan instruksi mencakup OFPInstructionMeter + OFPActionSetField(ip_dscp).

        Args:
            datapath  : switch datapath
            in_port   : port asal
            src_ip    : IP sumber
            dst_ip    : IP tujuan
            out_port  : port keluar
            ip_proto  : nomor protokol IP (6=TCP, 17=UDP, 1=ICMP, None=any)
            dst_port  : port tujuan layer-4 (atau None)
            src_zone  : zona sumber, untuk pemilihan DSCP
            dst_zone  : zona tujuan, untuk pemilihan Meter ID + DSCP
            zone_cfg  : dict dari temporal_filter (kunci: idle, hard, ...)
        """
        ofproto  = datapath.ofproto
        parser   = datapath.ofproto_parser

        cfg      = zone_cfg  or _DEFAULT_ZONE_CFG
        dst_zone = dst_zone  or "UNKNOWN"
        src_zone = src_zone  or "UNKNOWN"

        # --- Match fields ---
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

        match = parser.OFPMatch(**match_fields)

        # --- QoS: hitung DSCP, bangun instructions via QoSManager ---
        dscp  = get_dscp(src_zone, dst_zone, dst_port)
        inst  = self.qos_mgr.build_allow_instructions(
            datapath, dst_zone, dscp, out_port
        )

        mod = parser.OFPFlowMod(
            datapath=datapath,
            priority=PRIORITY_ALLOW,
            match=match,
            instructions=inst,
            idle_timeout=cfg["idle"],
            hard_timeout=cfg["hard"],
            flags=ofproto.OFPFF_SEND_FLOW_REM,
        )
        datapath.send_msg(mod)
        self.logger.debug(
            "[FlowMgr] ALLOW+QoS: %s(%s)->%s(%s) proto=%s dport=%s "
            "out=%s idle=%ds hard=%ds DSCP=%d Meter=%s dpid=%016x",
            src_ip, src_zone, dst_ip, dst_zone,
            ip_proto, dst_port, out_port,
            cfg["idle"], cfg["hard"], dscp,
            "none" if dst_zone == "UNKNOWN" else dst_zone,
            datapath.id,
        )

    def install_drop_flow(self, datapath, in_port, src_ip, dst_ip):
        """
        Pasang flow DROP permanen.
        Prioritas 30 > ALLOW (20). idle_timeout=0: tidak akan expired.
        """
        parser = datapath.ofproto_parser

        match = parser.OFPMatch(
            in_port=in_port,
            eth_type=0x0800,
            ipv4_src=src_ip,
            ipv4_dst=dst_ip,
        )
        mod = parser.OFPFlowMod(
            datapath=datapath,
            priority=PRIORITY_DROP,
            match=match,
            instructions=[],
            idle_timeout=0,
            hard_timeout=0,
        )
        datapath.send_msg(mod)
        self.logger.debug("[FlowMgr] DROP (permanent): %s->%s dpid=%016x",
                          src_ip, dst_ip, datapath.id)

    def install_arp_flow(self, datapath, in_port, src_mac, dst_mac, out_port):
        """ARP selalu diizinkan agar resolusi MAC berfungsi."""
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
        self._send_flow_mod(datapath, PRIORITY_ARP, match, inst, 60, 0)

    # ── Packet Out ───────────────────────────────────────────────────────

    def send_packet_out(self, datapath, msg, in_port, out_port):
        """
        Teruskan paket yang ditahan di controller ke port tujuan.
        Sesuai Figure 5: 'Sends Packet Out' setelah flow di-install.
        """
        ofproto = datapath.ofproto
        parser  = datapath.ofproto_parser

        actions = [parser.OFPActionOutput(out_port)]
        data    = msg.data if msg.buffer_id == ofproto.OFP_NO_BUFFER else None

        out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=msg.buffer_id,
            in_port=in_port,
            actions=actions,
            data=data,
        )
        datapath.send_msg(out)

    # ── Internal ─────────────────────────────────────────────────────────

    def _send_flow_mod(self, datapath, priority, match, instructions,
                       idle_timeout=0, hard_timeout=0):
        """Helper umum untuk mengirim OFPFlowMod."""
        parser = datapath.ofproto_parser
        datapath.send_msg(parser.OFPFlowMod(
            datapath=datapath,
            priority=priority,
            match=match,
            instructions=instructions,
            idle_timeout=idle_timeout,
            hard_timeout=hard_timeout,
        ))

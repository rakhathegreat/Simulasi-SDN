"""
purdue_firewall_app.py
----------------------
Ryu SDN Controller: Transparent Firewall + QoS + IDS — Purdue Model ICS.

Pipeline per paket IPv4:
  [IDS] -> [Spatial] -> [Temporal] -> [Allow + QoS]

Standar logging:
  Format  : [MODUL] AKSI | SRC(ZONA) -> DST(ZONA) | proto/port | keterangan
  Level   : DEBUG (trace), INFO (normal flow), WARNING (blocked), CRITICAL (attack)
"""

import time as _time

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, arp, ipv4, tcp, udp

from zone_classifier import classify_zone
from spatial_filter import is_spatially_allowed
from temporal_filter import is_temporally_allowed, notify_flow_removed
from qos_manager import QoSManager, get_dscp, get_qos_summary, METER_ID
from flow_manager import FlowManager
from access_control import get_acl_summary
from ids_engine import IDSEngine, get_ids_summary

PROTO_NAME = {1: "ICMP", 6: "TCP", 17: "UDP"}
PROTO_ICMP = 1
PROTO_TCP  = 6
PROTO_UDP  = 17

IDS_STATS_INTERVAL = 60   # detik antar log statistik periodik IDS


class PurdueTransparentFirewall(app_manager.RyuApp):
    """
    Ryu App: Transparent SDN Firewall + QoS + IDS untuk jaringan ICS Purdue Model.
    Jalankan: cd purdue_firewall_v3 && ryu-manager purdue_firewall_app.py
    """

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(PurdueTransparentFirewall, self).__init__(*args, **kwargs)

        self.mac_to_port   = {}
        self.qos_mgr       = QoSManager(self.logger)
        self.flow_mgr      = FlowManager(self.logger, self.qos_mgr)
        self.ids           = IDSEngine(self.logger)
        self._ids_last_log = 0

        self.logger.info("=" * 62)
        self.logger.info("[Firewall] Purdue Transparent SDN Firewall v3 dimulai")
        self.logger.info("[Firewall] Referensi: Tsuchiya et al. (2018) JIEM 11(2)")
        self.logger.info("[Firewall] Modul aktif:")
        self.logger.info("[Firewall]   zone_classifier  — klasifikasi zona ISA/IEC 62443")
        self.logger.info("[Firewall]   access_control   — ACL whitelist + blacklist")
        self.logger.info("[Firewall]   spatial_filter   — filter adjacency antar zona")
        self.logger.info("[Firewall]   temporal_filter  — connection state + rate limit")
        self.logger.info("[Firewall]   qos_manager      — OpenFlow Meter + DSCP marking")
        self.logger.info("[Firewall]   flow_manager     — instalasi OpenFlow flow entry")
        self.logger.info("[Firewall]   ids_engine       — IDS DDoS / PortScan / Botnet")
        self.logger.info("=" * 62)

        for line in get_acl_summary():
            self.logger.info(line)
        for line in get_qos_summary():
            self.logger.info(line)
        for line in get_ids_summary():
            self.logger.info(line)

    # ── Switch terhubung ─────────────────────────────────────────────────────

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        self.logger.info(
            "[Firewall] Switch terhubung | dpid=%016x | "
            "Memasang table-miss flow dan OpenFlow Meter",
            datapath.id,
        )
        self.flow_mgr.install_table_miss(datapath)
        self.qos_mgr.ensure_meters(datapath)

    # ── Packet-In ────────────────────────────────────────────────────────────

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg      = ev.msg
        datapath = msg.datapath
        dpid     = datapath.id
        in_port  = msg.match["in_port"]
        ofproto  = datapath.ofproto

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        if eth is None:
            return
        if eth.ethertype == 0x88cc:   # abaikan LLDP
            return

        src_mac = eth.src
        dst_mac = eth.dst

        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][src_mac] = in_port
        out_port = self.mac_to_port[dpid].get(dst_mac) or ofproto.OFPP_FLOOD

        arp_pkt = pkt.get_protocol(arp.arp)
        ip_pkt  = pkt.get_protocol(ipv4.ipv4)

        if arp_pkt:
            self._handle_arp(datapath, msg, in_port, src_mac, dst_mac, out_port)
        elif ip_pkt:
            self._handle_ipv4(datapath, msg, in_port, out_port, ip_pkt, pkt)
        else:
            self.flow_mgr.send_packet_out(datapath, msg, in_port, out_port)

        self._maybe_log_ids_stats()

    # ── Flow Removed ─────────────────────────────────────────────────────────

    @set_ev_cls(ofp_event.EventOFPFlowRemoved, MAIN_DISPATCHER)
    def flow_removed_handler(self, ev):
        msg   = ev.msg
        match = msg.match

        if match.get("eth_type") != 0x0800:
            return

        src_ip = match.get("ipv4_src")
        dst_ip = match.get("ipv4_dst")
        if not (src_ip and dst_ip):
            return

        conn = notify_flow_removed(src_ip, dst_ip)
        reason_map = {
            0: "IDLE_TIMEOUT",
            1: "HARD_TIMEOUT",
            2: "DELETE",
            3: "GROUP_DELETE",
        }
        reason = reason_map.get(msg.reason, "UNKNOWN({})".format(msg.reason))

        if conn:
            self.logger.info(
                "[FlowMgr] Flow dihapus | %s -> %s | "
                "Alasan: %s | Durasi: %.1fs | Paket: %d | Bytes: %d",
                src_ip, dst_ip, reason,
                msg.duration_sec, msg.packet_count, msg.byte_count,
            )
        else:
            self.logger.debug(
                "[FlowMgr] Flow dihapus | %s -> %s | "
                "Alasan: %s | Tidak ada state tercatat",
                src_ip, dst_ip, reason,
            )

    # ── Meter Stats Reply ─────────────────────────────────────────────────────

    @set_ev_cls(ofp_event.EventOFPMeterStatsReply, MAIN_DISPATCHER)
    def meter_stats_reply_handler(self, ev):
        zone_by_id = {v: k for k, v in METER_ID.items()}
        self.logger.info("[QoS] ─── Statistik Bandwidth per Zona ───")
        for stat in ev.msg.body:
            zone = zone_by_id.get(stat.meter_id, "UNKNOWN")
            band = stat.band_stats[0] if stat.band_stats else None
            self.logger.info(
                "[QoS] Zona %-12s | Meter %d | "
                "Masuk: %d pkt / %d bytes | "
                "Di-drop: %d pkt / %d bytes | "
                "Aktif: %ds",
                zone, stat.meter_id,
                stat.packet_in_count, stat.byte_in_count,
                band.packet_band_count if band else 0,
                band.byte_band_count   if band else 0,
                stat.duration_sec,
            )

    # ── Handler internal ──────────────────────────────────────────────────────

    def _handle_arp(self, datapath, msg, in_port, src_mac, dst_mac, out_port):
        """ARP selalu diizinkan agar resolusi MAC berfungsi."""
        self.flow_mgr.install_arp_flow(datapath, in_port, src_mac, dst_mac, out_port)
        self.flow_mgr.send_packet_out(datapath, msg, in_port, out_port)

    def _handle_ipv4(self, datapath, msg, in_port, out_port, ip_pkt, pkt):
        """
        Pipeline IPv4:
          [1] IDS      — DDoS / PortScan / Botnet
          [2] Spatial  — zone adjacency + ACL
          [3] Temporal — connection state + rate limit
          [4] Allow    — install flow + QoS (Meter + DSCP)
        """
        src_ip   = ip_pkt.src
        dst_ip   = ip_pkt.dst
        ip_proto = ip_pkt.proto
        src_zone = classify_zone(src_ip)
        dst_zone = classify_zone(dst_ip)
        dst_port = self._extract_dst_port(pkt, ip_proto)
        pkt_size = len(msg.data)
        proto_name = PROTO_NAME.get(ip_proto, "proto{}".format(ip_proto))

        # SYN flag (untuk deteksi SYN Flood)
        flags_syn = False
        if ip_proto == PROTO_TCP:
            tcp_pkt   = pkt.get_protocol(tcp.tcp)
            flags_syn = bool(
                tcp_pkt
                and (tcp_pkt.bits & 0x02)
                and not (tcp_pkt.bits & 0x10)
            )

        # ── [1] IDS ───────────────────────────────────────────────────────────
        alert = self.ids.inspect(
            src_ip, dst_ip, ip_proto,
            dst_port=dst_port,
            flags_syn=flags_syn,
            pkt_size=pkt_size,
        )
        if alert:
            action = self.ids.handle_alert(
                alert, datapath, in_port, self.flow_mgr)
            if action == "hard_blocked":
                return

        # ── [2] Spatial ───────────────────────────────────────────────────────
        s_ok, s_reason = is_spatially_allowed(
            src_ip, dst_ip, dst_port=dst_port, ip_proto=ip_proto,
        )
        if not s_ok:
            self.logger.warning(
                "[Spatial] BLOKIR | %s(%s) -> %s(%s) | %s port=%s | "
                "Alasan: %s",
                src_ip, src_zone, dst_ip, dst_zone,
                proto_name, dst_port, s_reason,
            )
            self.flow_mgr.install_drop_flow(datapath, in_port, src_ip, dst_ip)
            return

        # ── [3] Temporal ──────────────────────────────────────────────────────
        t_ok, t_reason, zone_cfg = is_temporally_allowed(src_ip, dst_ip)
        if not t_ok:
            self.logger.warning(
                "[Temporal] BLOKIR | %s(%s) -> %s(%s) | %s port=%s | "
                "Alasan: %s",
                src_ip, src_zone, dst_ip, dst_zone,
                proto_name, dst_port, t_reason,
            )
            return

        # ── [4] Allow + QoS ───────────────────────────────────────────────────
        dscp = get_dscp(src_zone, dst_zone, dst_port)
        self.logger.info(
            "[Firewall] IZINKAN | %s(%s) -> %s(%s) | %s port=%s | "
            "DSCP=%d Meter=%s | idle=%ds hard=%ds",
            src_ip, src_zone, dst_ip, dst_zone,
            proto_name, dst_port,
            dscp, METER_ID.get(dst_zone, "none"),
            zone_cfg.get("idle", 0), zone_cfg.get("hard", 0),
        )
        self.flow_mgr.install_allow_flow(
            datapath, in_port, src_ip, dst_ip, out_port,
            ip_proto=ip_proto,
            dst_port=dst_port,
            src_zone=src_zone,
            dst_zone=dst_zone,
            zone_cfg=zone_cfg,
        )
        self.flow_mgr.send_packet_out(datapath, msg, in_port, out_port)

    def _maybe_log_ids_stats(self):
        """Log ringkasan IDS setiap IDS_STATS_INTERVAL detik."""
        now = _time.time()
        if now - self._ids_last_log < IDS_STATS_INTERVAL:
            return
        self._ids_last_log = now
        s = self.ids.get_stats()
        self.logger.info(
            "[IDS] Statistik (5 menit terakhir) | "
            "Total alert: %d | IP di-block: %d | "
            "Per jenis: %s | Per severity: %s",
            s.get("total_5min", 0),
            s.get("blocked_ips", 0),
            s.get("by_type",     {}),
            s.get("by_severity", {}),
        )

    @staticmethod
    def _extract_dst_port(pkt, ip_proto):
        if ip_proto == PROTO_TCP:
            t = pkt.get_protocol(tcp.tcp)
            return t.dst_port if t else None
        if ip_proto == PROTO_UDP:
            u = pkt.get_protocol(udp.udp)
            return u.dst_port if u else None
        return None

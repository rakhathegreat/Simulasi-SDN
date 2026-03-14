"""
qos_manager.py
--------------
Quality of Service untuk jaringan ICS Purdue Model.

Dua mekanisme QoS:

1. DSCP Marking (Differentiated Services Code Point, RFC 2474)
   Menandai setiap paket IPv4 yang di-ALLOW dengan nilai DSCP sesuai
   zona dan protokol, menggunakan OFPActionSetField(ip_dscp=...).
   Switch/router downstream menggunakan nilai ini untuk penjadwalan
   antrian tanpa perlu membaca isi paket.

   Kelas DSCP yang digunakan:
     EF   (46) - Expedited Forwarding : PLC/sensor Modbus real-time
     AF41 (34) - Assured Forwarding 4 : SCADA/Historian OPC UA
     AF21 (18) - Assured Forwarding 2 : Enterprise user traffic
     BE   ( 0) - Best Effort          : default / zona tidak dikenal

2. OpenFlow Meter (Token Bucket per zona tujuan, RFC 2698)
   Membatasi bandwidth agregat per zona langsung di data plane switch.
   Paket yang melebihi batas rate di-drop oleh switch sendiri (bukan
   ke controller), sehingga tidak menambah beban controller.

   Meter ID:
     1 = FIELD       10 Mbps   sensor/aktuator, bandwidth terbatas
     2 = CONTROL     50 Mbps   PLC/HMI, traffic deterministic
     3 = OPERATION  200 Mbps   SCADA, Historian, polling besar
     4 = ENTERPRISE 500 Mbps   user bisnis, paling fleksibel

   Meter dipasang ke switch saat EventOFPSwitchFeatures (koneksi awal).
   Statistik meter dapat diminta via request_meter_stats().

Kompatibilitas: Python 3.8+ (Ryu SDN Framework)
"""

from zone_classifier import classify_zone

# ---------------------------------------------------------------------------
# Konstanta DSCP
# ---------------------------------------------------------------------------

DSCP_EF   = 46    # Expedited Forwarding - latency terendah
DSCP_AF41 = 34    # Assured Forwarding kelas 4 prioritas 1
DSCP_AF21 = 18    # Assured Forwarding kelas 2 prioritas 1
DSCP_BE   =  0    # Best Effort - default

# ---------------------------------------------------------------------------
# Konfigurasi Meter per zona
# ---------------------------------------------------------------------------

# Meter ID (harus >= 1, unik per datapath)
METER_ID = {
    "FIELD":      1,
    "CONTROL":    2,
    "OPERATION":  3,
    "ENTERPRISE": 4,
}

# Rate limit dalam kbps
METER_RATE_KBPS = {
    "FIELD":       10_000,    #  10 Mbps
    "CONTROL":     50_000,    #  50 Mbps
    "OPERATION":  200_000,    # 200 Mbps
    "ENTERPRISE": 500_000,    # 500 Mbps
}

# Burst size = 10x rate agar burst singkat tidak langsung di-drop
METER_BURST_KBPS = {k: v * 10 for k, v in METER_RATE_KBPS.items()}

# ---------------------------------------------------------------------------
# DSCP per zona (default, bisa di-override oleh protokol)
# ---------------------------------------------------------------------------

ZONE_DSCP = {
    "FIELD":      DSCP_EF,
    "CONTROL":    DSCP_EF,
    "OPERATION":  DSCP_AF41,
    "ENTERPRISE": DSCP_AF21,
    "UNKNOWN":    DSCP_BE,
}

# Override DSCP berdasarkan port tujuan (lebih spesifik dari default zona)
PROTO_DSCP_OVERRIDE = {
    502:   DSCP_EF,     # Modbus/TCP - real-time control
    44818: DSCP_EF,     # EtherNet/IP - real-time control
    4840:  DSCP_AF41,   # OPC UA - delay-sensitive
    102:   DSCP_AF41,   # S7comm (Siemens) - delay-sensitive
    3389:  DSCP_AF21,   # RDP - interactive
    80:    DSCP_AF21,   # HTTP - enterprise
    443:   DSCP_AF21,   # HTTPS - enterprise
}


# ---------------------------------------------------------------------------
# Public API: DSCP
# ---------------------------------------------------------------------------

def get_dscp(src_zone, dst_zone, dst_port=None):
    """
    Hitung nilai DSCP untuk satu flow berdasarkan zona dan protokol.

    Prioritas penentuan DSCP:
      1. Override per-port (lebih spesifik, mengalahkan default zona)
      2. Default zona: min(src_dscp, dst_dscp) — pilih yang paling kritikal

    Args:
        src_zone : zona sumber (str, contoh: "FIELD")
        dst_zone : zona tujuan (str, contoh: "CONTROL")
        dst_port : port tujuan (int atau None)

    Returns:
        int: nilai DSCP 6-bit (0-63)
    """
    if dst_port and dst_port in PROTO_DSCP_OVERRIDE:
        return PROTO_DSCP_OVERRIDE[dst_port]

    src_dscp = ZONE_DSCP.get(src_zone, DSCP_BE)
    dst_dscp = ZONE_DSCP.get(dst_zone, DSCP_BE)
    return min(src_dscp, dst_dscp)


# ---------------------------------------------------------------------------
# Public API: ringkasan konfigurasi
# ---------------------------------------------------------------------------

def get_qos_summary():
    """
    Mengembalikan ringkasan konfigurasi QoS sebagai list string.
    Dipanggil saat startup controller untuk logging.
    """
    sep = "=" * 62
    rows = [sep, "  QoS Configuration", sep]
    for zone in ("FIELD", "CONTROL", "OPERATION", "ENTERPRISE"):
        rows.append(
            "  {:<12s} | Meter={} | Rate={:>4}Mbps Burst={:>5}Mbps | DSCP={:2d}".format(
                zone,
                METER_ID[zone],
                METER_RATE_KBPS[zone]  // 1000,
                METER_BURST_KBPS[zone] // 1000,
                ZONE_DSCP[zone],
            )
        )
    rows.append(sep)
    overrides = ", ".join(
        "port{}->DSCP{}".format(p, d)
        for p, d in sorted(PROTO_DSCP_OVERRIDE.items())
    )
    rows.append("  Proto overrides : " + overrides)
    return rows


# ---------------------------------------------------------------------------
# QoSManager class
# ---------------------------------------------------------------------------

class QoSManager(object):
    """
    Mengelola instalasi OpenFlow Meter dan konstruksi instruksi QoS.

    Dipanggil oleh FlowManager agar logika QoS terpisah dari
    logika firewall (separation of concerns).

    Penggunaan:
        qos_mgr = QoSManager(logger)

        # Saat switch terhubung:
        qos_mgr.ensure_meters(datapath)

        # Saat membangun flow ALLOW:
        instructions = qos_mgr.build_allow_instructions(
            datapath, dst_zone, dscp, out_port
        )

        # Untuk monitoring (opsional):
        qos_mgr.request_meter_stats(datapath)
    """

    def __init__(self, logger):
        self.logger = logger
        # { dpid: set(meter_id) } — track meter yang sudah dipasang
        self._installed = {}

    # ── Meter lifecycle ─────────────────────────────────────────────────

    def ensure_meters(self, datapath):
        """
        Pasang semua 4 meter ke switch.
        Dipanggil saat EventOFPSwitchFeatures.
        Idempotent: tidak pasang ulang jika dpid sudah tercatat.
        """
        dpid = datapath.id
        if dpid in self._installed:
            return
        self._installed[dpid] = set()
        for zone, meter_id in METER_ID.items():
            self._add_meter(
                datapath,
                meter_id,
                METER_RATE_KBPS[zone],
                METER_BURST_KBPS[zone],
                zone,
            )

    def _add_meter(self, datapath, meter_id, rate_kbps, burst_kbps, zone):
        """
        Kirim OFPMeterMod ADD dengan satu band DROP.
        Paket yang melebihi rate_kbps di-drop di switch.
        """
        ofproto = datapath.ofproto
        parser  = datapath.ofproto_parser

        band = parser.OFPMeterBandDrop(
            rate=rate_kbps,
            burst_size=burst_kbps,
        )
        mod = parser.OFPMeterMod(
            datapath=datapath,
            command=ofproto.OFPMC_ADD,
            flags=ofproto.OFPMF_KBPS,
            meter_id=meter_id,
            bands=[band],
        )
        datapath.send_msg(mod)
        self._installed[datapath.id].add(meter_id)

        self.logger.info(
            "[QoS] Meter %d installed  zone=%-12s  "
            "rate=%dMbps  burst=%dMbps  dpid=%016x",
            meter_id, zone,
            rate_kbps  // 1000,
            burst_kbps // 1000,
            datapath.id,
        )

    # ── Instruction builder ─────────────────────────────────────────────

    def build_allow_instructions(self, datapath, dst_zone, dscp, out_port):
        """
        Bangun daftar OFP instructions untuk flow ALLOW yang sudah
        lolos spatial dan temporal filter.

        Struktur instruksi (urutan wajib di OpenFlow 1.3):
          [OFPInstructionMeter]           <- bandwidth cap (jika ada meter)
          [OFPInstructionActions]
              OFPActionSetField(ip_dscp)  <- tandai DSCP di header IP
              OFPActionOutput(out_port)   <- teruskan ke port tujuan

        CATATAN: Meter HARUS muncul sebelum Actions. Jika dibalik,
        switch akan menolak OFPFlowMod dengan error BAD_INSTRUCTION.

        Args:
            datapath : switch datapath
            dst_zone : zona tujuan sebagai string
            dscp     : nilai DSCP 6-bit (gunakan get_dscp())
            out_port : port output switch

        Returns:
            list[OFPInstruction]
        """
        ofproto = datapath.ofproto
        parser  = datapath.ofproto_parser

        instructions = []

        meter_id = METER_ID.get(dst_zone)
        if meter_id:
            instructions.append(
                parser.OFPInstructionMeter(meter_id=meter_id)
            )

        actions = [
            parser.OFPActionSetField(ip_dscp=dscp),
            parser.OFPActionOutput(out_port),
        ]
        instructions.append(
            parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)
        )

        return instructions

    # ── Statistics ──────────────────────────────────────────────────────

    def request_meter_stats(self, datapath):
        """
        Minta statistik semua meter dari switch.
        Response datang via EventOFPMeterStatsReply di purdue_firewall_app.py.

        Berguna untuk monitoring bandwidth penggunaan per zona.
        """
        parser = datapath.ofproto_parser
        datapath.send_msg(
            parser.OFPMeterStatsRequest(
                datapath=datapath,
                meter_id=0xffffffff,  # 0xffffffff = semua meter
            )
        )

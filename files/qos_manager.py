"""
qos_manager.py
--------------
Quality of Service untuk jaringan ICS Purdue Model.

Dua mekanisme:
  1. DSCP Marking     — tandai IP header tiap paket ALLOW sesuai zona/protokol
  2. OpenFlow Meter   — batasi bandwidth agregat per zona di data-plane switch
"""

from zone_classifier import classify_zone

# ── DSCP ──────────────────────────────────────────────────────────────────────
DSCP_EF   = 46    # Expedited Forwarding  — real-time (FIELD, CONTROL)
DSCP_AF41 = 34    # Assured Forwarding 41 — delay-sensitive (OPERATION)
DSCP_AF21 = 18    # Assured Forwarding 21 — business (ENTERPRISE)
DSCP_BE   =  0    # Best Effort           — default / tidak dikenal

# ── Meter ─────────────────────────────────────────────────────────────────────
METER_ID = {"FIELD": 1, "CONTROL": 2, "OPERATION": 3, "ENTERPRISE": 4}

METER_RATE_KBPS = {
    "FIELD":       10_000,
    "CONTROL":     50_000,
    "OPERATION":  200_000,
    "ENTERPRISE": 500_000,
}
METER_BURST_KBPS = {k: v * 10 for k, v in METER_RATE_KBPS.items()}

ZONE_DSCP = {
    "FIELD":      DSCP_EF,
    "CONTROL":    DSCP_EF,
    "OPERATION":  DSCP_AF41,
    "ENTERPRISE": DSCP_AF21,
    "UNKNOWN":    DSCP_BE,
}

PROTO_DSCP_OVERRIDE = {
    502:   DSCP_EF,    # Modbus/TCP
    44818: DSCP_EF,    # EtherNet/IP
    4840:  DSCP_AF41,  # OPC UA
    102:   DSCP_AF41,  # S7comm
    3389:  DSCP_AF21,  # RDP
    80:    DSCP_AF21,  # HTTP
    443:   DSCP_AF21,  # HTTPS
}

DSCP_CLASS_NAME = {
    DSCP_EF:   "EF  (Expedited Forwarding — real-time)",
    DSCP_AF41: "AF41 (Assured Forwarding 4.1 — delay-sensitive)",
    DSCP_AF21: "AF21 (Assured Forwarding 2.1 — bisnis)",
    DSCP_BE:   "BE   (Best Effort — default)",
}


def get_dscp(src_zone, dst_zone, dst_port=None):
    """
    Hitung DSCP untuk satu flow.
    Port override mengalahkan default zona; min(src,dst) jika tidak ada override.
    """
    if dst_port and dst_port in PROTO_DSCP_OVERRIDE:
        return PROTO_DSCP_OVERRIDE[dst_port]
    src_dscp = ZONE_DSCP.get(src_zone, DSCP_BE)
    dst_dscp = ZONE_DSCP.get(dst_zone, DSCP_BE)
    return min(src_dscp, dst_dscp)


def get_qos_summary():
    sep = "=" * 62
    rows = [sep, "  QoS — Konfigurasi Meter dan DSCP", sep]
    for zone in ("FIELD", "CONTROL", "OPERATION", "ENTERPRISE"):
        dscp = ZONE_DSCP[zone]
        rows.append(
            "  {:<12s} | Meter {:d} | Rate {:>4d} Mbps  Burst {:>5d} Mbps "
            "| DSCP {:2d} ({})".format(
                zone,
                METER_ID[zone],
                METER_RATE_KBPS[zone]  // 1000,
                METER_BURST_KBPS[zone] // 1000,
                dscp,
                "EF" if dscp == DSCP_EF else
                "AF41" if dscp == DSCP_AF41 else
                "AF21" if dscp == DSCP_AF21 else "BE",
            )
        )
    rows.append(sep)
    overrides = "  ".join(
        "port {:>5d}->DSCP {:2d}".format(p, d)
        for p, d in sorted(PROTO_DSCP_OVERRIDE.items())
    )
    rows.append("  Override per protokol : " + overrides)
    return rows


class QoSManager(object):
    """Instalasi OpenFlow Meter dan konstruksi instruksi ALLOW + QoS."""

    def __init__(self, logger):
        self.logger    = logger
        self._installed = {}

    def ensure_meters(self, datapath):
        """Pasang semua 4 meter ke switch. Idempotent per dpid."""
        dpid = datapath.id
        if dpid in self._installed:
            return
        self._installed[dpid] = set()
        for zone, meter_id in METER_ID.items():
            self._add_meter(
                datapath, meter_id,
                METER_RATE_KBPS[zone], METER_BURST_KBPS[zone], zone,
            )

    def _add_meter(self, datapath, meter_id, rate_kbps, burst_kbps, zone):
        ofproto = datapath.ofproto
        parser  = datapath.ofproto_parser

        band = parser.OFPMeterBandDrop(rate=rate_kbps, burst_size=burst_kbps)
        datapath.send_msg(parser.OFPMeterMod(
            datapath=datapath,
            command=ofproto.OFPMC_ADD,
            flags=ofproto.OFPMF_KBPS,
            meter_id=meter_id,
            bands=[band],
        ))
        self._installed[datapath.id].add(meter_id)
        self.logger.info(
            "[QoS] Meter dipasang | Zona %-12s | Meter %d | "
            "Rate %d Mbps | Burst %d Mbps | dpid=%016x",
            zone, meter_id,
            rate_kbps  // 1000,
            burst_kbps // 1000,
            datapath.id,
        )

    def build_allow_instructions(self, datapath, dst_zone, dscp, out_port):
        """
        Bangun OFP instruction list untuk flow ALLOW:
          [OFPInstructionMeter] (bandwidth cap)
          [OFPInstructionActions: SetField(ip_dscp) + Output]

        Meter HARUS mendahului Actions (OpenFlow 1.3 spec).
        """
        ofproto = datapath.ofproto
        parser  = datapath.ofproto_parser

        instructions = []
        meter_id = METER_ID.get(dst_zone)
        if meter_id:
            instructions.append(parser.OFPInstructionMeter(meter_id=meter_id))

        actions = [
            parser.OFPActionSetField(ip_dscp=dscp),
            parser.OFPActionOutput(out_port),
        ]
        instructions.append(
            parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)
        )
        return instructions

    def request_meter_stats(self, datapath):
        """Request statistik semua meter dari switch (response via EventOFPMeterStatsReply)."""
        parser = datapath.ofproto_parser
        datapath.send_msg(
            parser.OFPMeterStatsRequest(
                datapath=datapath,
                meter_id=0xffffffff,
            )
        )

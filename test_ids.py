"""
test_ids.py
-----------
Pengujian unit komprehensif untuk modul IDS purdue_firewall_v3.

Seksi:
  1. DDoS Detection    — SYN flood, UDP flood, ICMP flood, volume flood
  2. Port Scan         — horizontal, vertical, slow scan
  3. Botnet            — C2 beaconing, lateral movement, brute force
  4. AlertManager      — dedup, eskalasi severity
  5. IDSEngine fasad   — urutan detektor, no-detect (negatif palsu)
  6. handle_alert      — aksi per severity (log/soft/hard block)
  7. Edge cases        — multicast, loopback, unknown proto

Jalankan:
  python3 test_ids.py
  python3 test_ids.py -v
"""

import sys
import time
import math
import types
import traceback
import importlib.util

# ─────────────────────────────────────────────────────────────────────────────
# Mock Ryu
# ─────────────────────────────────────────────────────────────────────────────

def _mock_ryu():
    for mod in [
        "ryu", "ryu.base", "ryu.base.app_manager",
        "ryu.controller", "ryu.controller.ofp_event",
        "ryu.controller.handler",
        "ryu.ofproto", "ryu.ofproto.ofproto_v1_3",
        "ryu.lib", "ryu.lib.packet",
        "ryu.lib.packet.packet", "ryu.lib.packet.ethernet",
        "ryu.lib.packet.arp",   "ryu.lib.packet.ipv4",
        "ryu.lib.packet.tcp",   "ryu.lib.packet.udp",
    ]:
        m = types.ModuleType(mod)
        sys.modules[mod] = m
    stub = object()
    sys.modules["ryu.base.app_manager"].RyuApp = object
    sys.modules["ryu.controller.handler"].set_ev_cls = (
        lambda *a, **k: (lambda f: f))
    sys.modules["ryu.controller.handler"].CONFIG_DISPATCHER = "cfg"
    sys.modules["ryu.controller.handler"].MAIN_DISPATCHER   = "main"
    sys.modules["ryu.ofproto.ofproto_v1_3"].OFP_VERSION     = 4
    for attr in ["EventOFPSwitchFeatures", "EventOFPPacketIn",
                 "EventOFPFlowRemoved",    "EventOFPMeterStatsReply"]:
        setattr(sys.modules["ryu.controller.ofp_event"], attr, stub)

_mock_ryu()

# ─────────────────────────────────────────────────────────────────────────────
# Load modules
# ─────────────────────────────────────────────────────────────────────────────

V3 = "/mnt/user-data/outputs/purdue_firewall_v3"
V2 = "/mnt/user-data/outputs/purdue_firewall_v2"

def _load(name, path=V3):
    spec = importlib.util.spec_from_file_location(
        name, "{}/{}.py".format(path, name))
    m = importlib.util.module_from_spec(spec)
    sys.modules[name] = m
    spec.loader.exec_module(m)
    return m

_load("zone_classifier", V2)
_load("access_control",  V2)
_load("spatial_filter",  V2)
_load("qos_manager",     V3)
_load("temporal_filter", V3)
_load("flow_manager",    V3)
_load("ids_engine",      V3)

from ids_engine import (
    IDSEngine, AlertManager, Alert,
    DDoSDetector, PortScanDetector, BotnetDetector,
    get_ids_summary,
    SEV_INFO, SEV_WARNING, SEV_CRITICAL,
    DDOS_SYN_RATE_THRESHOLD, DDOS_UDP_RATE_THRESHOLD,
    DDOS_ICMP_RATE_THRESHOLD, DDOS_BYTES_RATE_THRESHOLD,
    DDOS_WINDOW_SECONDS,
    SCAN_UNIQUE_PORTS_THRESHOLD, SCAN_UNIQUE_HOSTS_THRESHOLD,
    SCAN_WINDOW_SECONDS,
    BOTNET_BRUTE_ATTEMPTS, BOTNET_BRUTE_WINDOW,
    BOTNET_LATERAL_HOSTS_THRESH,
    BOTNET_BEACON_MIN_COUNT, BOTNET_BEACON_JITTER_MAX,
)

# ─────────────────────────────────────────────────────────────────────────────
# Test runner
# ─────────────────────────────────────────────────────────────────────────────

VERBOSE = "-v" in sys.argv
_passed = 0
_failed = 0


def section(name):
    print("\n{}\n  {}\n{}".format("─" * 58, name, "─" * 58))


def test(desc, fn):
    global _passed, _failed
    try:
        fn()
        _passed += 1
        print("  PASS  {}".format(desc))
    except Exception as e:
        _failed += 1
        print("  FAIL  {} — {}".format(desc, e))
        if VERBOSE:
            traceback.print_exc()


def check(cond, msg="assertion failed"):
    if not cond:
        raise AssertionError(msg)


# ─────────────────────────────────────────────────────────────────────────────
# 1. DDoS Detection
# ─────────────────────────────────────────────────────────────────────────────

section("1. DDoS Detection")


def t_syn_flood_detected():
    d = DDoSDetector()
    alert = None
    # Kirim SYN melebihi threshold dalam window
    n = int(DDOS_SYN_RATE_THRESHOLD * DDOS_WINDOW_SECONDS) + 10
    for _ in range(n):
        alert = d.inspect("10.0.4.12", "10.0.2.2", 6, 502, flags_syn=True)
        if alert:
            break
    check(alert is not None, "SYN flood harus terdeteksi")
    check(alert.threat_type == "DDOS_SYN_FLOOD",
          "threat_type harus DDOS_SYN_FLOOD, got {}".format(alert.threat_type))
    check(alert.severity == SEV_CRITICAL, "severity harus CRITICAL")
    check("syn_rate" in alert.details, "details harus punya syn_rate")

test("SYN Flood terdeteksi sebagai DDOS_SYN_FLOOD CRITICAL", t_syn_flood_detected)


def t_syn_no_flood_below_threshold():
    d = DDoSDetector()
    alert = None
    # Kirim tepat di bawah threshold
    n = max(1, int(DDOS_SYN_RATE_THRESHOLD * DDOS_WINDOW_SECONDS) - 20)
    for _ in range(n):
        alert = d.inspect("10.0.1.1", "10.0.2.2", 6, 502, flags_syn=True)
    check(alert is None, "Di bawah threshold tidak boleh ada alert")

test("SYN di bawah threshold tidak di-flag", t_syn_no_flood_below_threshold)


def t_udp_flood_detected():
    d = DDoSDetector()
    alert = None
    n = int(DDOS_UDP_RATE_THRESHOLD * DDOS_WINDOW_SECONDS) + 10
    for _ in range(n):
        alert = d.inspect("10.0.4.12", "10.0.3.7", 17, 4840)
        if alert:
            break
    check(alert is not None, "UDP flood harus terdeteksi")
    check(alert.threat_type == "DDOS_UDP_FLOOD", "harus UDP_FLOOD")
    check(alert.severity == SEV_CRITICAL, "severity CRITICAL")

test("UDP Flood terdeteksi sebagai DDOS_UDP_FLOOD CRITICAL", t_udp_flood_detected)


def t_icmp_flood_detected():
    d = DDoSDetector()
    alert = None
    n = int(DDOS_ICMP_RATE_THRESHOLD * DDOS_WINDOW_SECONDS) + 5
    for _ in range(n):
        alert = d.inspect("10.0.4.12", "10.0.2.2", 1, None)
        if alert:
            break
    check(alert is not None, "ICMP flood harus terdeteksi")
    check(alert.threat_type == "DDOS_ICMP_FLOOD", "harus ICMP_FLOOD")
    check(alert.severity == SEV_WARNING, "ICMP flood severity WARNING")

test("ICMP Flood terdeteksi sebagai DDOS_ICMP_FLOOD WARNING", t_icmp_flood_detected)


def t_volume_flood_detected():
    # Loop Python murni terlalu lambat (>5s) untuk mengisi window 5s dengan
    # 166k paket. Inject timestamp secara langsung ke _byte_ts.
    import time as _t
    from collections import deque
    d = DDoSDetector()
    now = _t.time()
    pkt_size = 1500
    # Hitung berapa paket dibutuhkan agar rate >= threshold dalam window
    n_needed = int(DDOS_BYTES_RATE_THRESHOLD * DDOS_WINDOW_SECONDS / pkt_size) + 100
    # Isi deque secara langsung (semua dalam 1 detik terakhir)
    dq = deque()
    for i in range(n_needed):
        ts = now - (DDOS_WINDOW_SECONDS - 1) + (i / n_needed)
        dq.append((ts, pkt_size))
    d._byte_ts["10.0.3.7"] = dq
    # Satu inspect lagi untuk trigger pengecekan
    alert = d.inspect("10.0.4.12", "10.0.3.7", 6, 4840,
                      flags_syn=False, pkt_size=pkt_size)
    check(alert is not None and alert.threat_type == "DDOS_VOLUME_FLOOD",
          "Volume flood harus terdeteksi, got: {}".format(
              alert.threat_type if alert else "None"))
    check("byte_rate_mbps" in alert.details,
          "details harus punya byte_rate_mbps")

test("Volume Flood (byte rate) terdeteksi sebagai DDOS_VOLUME_FLOOD", t_volume_flood_detected)


def t_syn_requires_syn_flag():
    d = DDoSDetector()
    # Kirim TCP tanpa SYN flag -> tidak boleh trigger SYN flood
    n = int(DDOS_SYN_RATE_THRESHOLD * DDOS_WINDOW_SECONDS) + 50
    alert = None
    for _ in range(n):
        alert = d.inspect("10.0.4.12", "10.0.2.2", 6, 502, flags_syn=False)
    check(alert is None or alert.threat_type != "DDOS_SYN_FLOOD",
          "TCP non-SYN tidak boleh trigger SYN flood")

test("TCP tanpa SYN flag tidak trigger SYN flood detector", t_syn_requires_syn_flag)


# ─────────────────────────────────────────────────────────────────────────────
# 2. Port Scan Detection
# ─────────────────────────────────────────────────────────────────────────────

section("2. Port Scan Detection")


def t_horizontal_scan_detected():
    ps = PortScanDetector()
    alert = None
    src, dst = "10.0.4.12", "10.0.2.2"
    for port in range(1, SCAN_UNIQUE_PORTS_THRESHOLD + 5):
        alert = ps.inspect(src, dst, port)
        if alert:
            break
    check(alert is not None, "Horizontal scan harus terdeteksi")
    check(alert.threat_type == "PORTSCAN_HORIZONTAL",
          "harus PORTSCAN_HORIZONTAL, got {}".format(alert.threat_type))
    check(alert.severity == SEV_WARNING, "severity WARNING")
    check("unique_ports" in alert.details, "details harus punya unique_ports")

test("Horizontal scan (banyak port ke satu host) terdeteksi", t_horizontal_scan_detected)


def t_vertical_scan_detected():
    ps = PortScanDetector()
    alert = None
    src = "10.0.4.12"
    for i in range(SCAN_UNIQUE_HOSTS_THRESHOLD + 3):
        dst = "10.0.2.{}".format(i + 1)
        alert = ps.inspect(src, dst, 80)
        if alert:
            break
    check(alert is not None, "Vertical scan harus terdeteksi")
    check(alert.threat_type == "PORTSCAN_VERTICAL",
          "harus PORTSCAN_VERTICAL, got {}".format(alert.threat_type))

test("Vertical scan (banyak host di-probe) terdeteksi", t_vertical_scan_detected)


def t_no_scan_single_port():
    ps = PortScanDetector()
    # Akses berulang ke satu port yang sama -> bukan scan
    alert = None
    for _ in range(50):
        alert = ps.inspect("10.0.1.1", "10.0.2.2", 502)
    check(alert is None,
          "Koneksi berulang ke satu port bukan scan")

test("Koneksi berulang ke satu port tidak di-flag sebagai scan", t_no_scan_single_port)


def t_scan_alert_has_required_fields():
    ps = PortScanDetector()
    for port in range(1, SCAN_UNIQUE_PORTS_THRESHOLD + 5):
        alert = ps.inspect("10.0.4.12", "10.0.2.2", port)
        if alert:
            break
    check(alert is not None, "Alert harus ada")
    for key in ("unique_ports", "threshold", "window_s", "example_port"):
        check(key in alert.details,
              "details horizontal harus punya key '{}'".format(key))

test("Alert horizontal scan punya detail lengkap", t_scan_alert_has_required_fields)


# ─────────────────────────────────────────────────────────────────────────────
# 3. Botnet Detection
# ─────────────────────────────────────────────────────────────────────────────

section("3. Botnet Detection")


def t_brute_force_detected():
    bd = BotnetDetector()
    alert = None
    src, dst = "10.0.4.12", "10.0.2.2"
    for _ in range(BOTNET_BRUTE_ATTEMPTS + 5):
        alert = bd.inspect(src, dst, 6, 22)   # SSH
        if alert:
            break
    check(alert is not None, "Brute force SSH harus terdeteksi")
    check(alert.threat_type == "BOTNET_BRUTE_FORCE",
          "harus BOTNET_BRUTE_FORCE, got {}".format(alert.threat_type))
    check(alert.severity == SEV_CRITICAL, "severity CRITICAL")
    check(alert.details.get("service") == "SSH",
          "service harus SSH")

test("Brute force SSH (port 22) terdeteksi sebagai BOTNET_BRUTE_FORCE", t_brute_force_detected)


def t_brute_force_rdp():
    bd = BotnetDetector()
    alert = None
    for _ in range(BOTNET_BRUTE_ATTEMPTS + 5):
        alert = bd.inspect("10.0.4.12", "10.0.4.10", 6, 3389)
        if alert:
            break
    check(alert is not None, "Brute force RDP harus terdeteksi")
    check(alert.details.get("service") == "RDP", "service harus RDP")

test("Brute force RDP (port 3389) terdeteksi", t_brute_force_rdp)


def t_lateral_movement_detected():
    bd = BotnetDetector()
    alert = None
    src = "10.0.1.1"
    for i in range(BOTNET_LATERAL_HOSTS_THRESH + 3):
        # Kunjungi host internal berbeda di berbagai zona
        dst = "10.0.{}.{}".format((i % 4) + 1, (i + 1) % 10 + 1)
        alert = bd.inspect(src, dst, 6, 502)
        if alert:
            break
    check(alert is not None, "Lateral movement harus terdeteksi")
    check(alert.threat_type == "BOTNET_LATERAL_MOVEMENT",
          "harus LATERAL_MOVEMENT, got {}".format(alert.threat_type))
    check(alert.severity == SEV_CRITICAL, "severity CRITICAL")

test("Lateral movement (banyak host internal) terdeteksi", t_lateral_movement_detected)


def t_beaconing_detected():
    bd = BotnetDetector()
    # Simulasi beacon: koneksi ke IP external dengan interval sangat reguler
    # CV harus di bawah threshold (sangat periodik)
    src     = "10.0.1.1"
    dst_ext = "8.8.8.8"   # IP external (Google DNS — contoh)
    interval = 30   # detik, periodik sempurna

    # Manipulasi timestamp langsung ke buffer beacon
    now = time.time()
    for i in range(BOTNET_BEACON_MIN_COUNT + 2):
        ts = now - (BOTNET_BEACON_MIN_COUNT + 2 - i) * interval
        bd._beacon_ts[src][dst_ext].append(ts)

    # Satu inspect lagi untuk trigger check
    alert = bd.inspect(src, dst_ext, 6, 80)
    check(alert is not None,
          "C2 beaconing periodik harus terdeteksi")
    check(alert.threat_type == "BOTNET_C2_BEACONING",
          "harus C2_BEACONING, got {}".format(
              alert.threat_type if alert else "None"))
    check(alert.details.get("cv", 1) <= BOTNET_BEACON_JITTER_MAX,
          "CV harus di bawah threshold")

test("C2 Beaconing (koneksi periodik ke IP external) terdeteksi", t_beaconing_detected)


def t_beaconing_not_flagged_jittery():
    bd = BotnetDetector()
    src     = "10.0.1.1"
    dst_ext = "1.1.1.1"

    # Koneksi tidak periodik (interval acak)
    now = time.time()
    import random
    random.seed(42)
    t = now - 3600
    for _ in range(BOTNET_BEACON_MIN_COUNT + 5):
        t += random.uniform(10, 500)   # interval sangat bervariasi
        bd._beacon_ts[src][dst_ext].append(t)

    alert = bd.inspect(src, dst_ext, 6, 443)
    check(alert is None or alert.threat_type != "BOTNET_C2_BEACONING",
          "Koneksi tidak periodik tidak boleh di-flag sebagai beaconing")

test("Koneksi tidak periodik tidak di-flag sebagai beaconing", t_beaconing_not_flagged_jittery)


def t_no_brute_non_auth_port():
    bd = BotnetDetector()
    alert = None
    # Port bukan auth (502 = Modbus) -> tidak trigger brute force
    for _ in range(BOTNET_BRUTE_ATTEMPTS + 10):
        alert = bd.inspect("10.0.4.12", "10.0.2.2", 6, 502)
    # Pastikan tidak ada alert brute force
    brute_alert = alert if (alert and alert.threat_type == "BOTNET_BRUTE_FORCE") else None
    check(brute_alert is None,
          "Port 502 tidak boleh trigger brute force detector")

test("Port non-auth (502) tidak trigger brute force", t_no_brute_non_auth_port)


# ─────────────────────────────────────────────────────────────────────────────
# 4. AlertManager
# ─────────────────────────────────────────────────────────────────────────────

section("4. AlertManager — dedup dan eskalasi")

import logging
_logger = logging.getLogger("test_ids")
_logger.addHandler(logging.NullHandler())


def t_alert_dedup():
    am = AlertManager(_logger)
    a1 = Alert("DDOS_SYN_FLOOD", "10.0.4.12", "10.0.2.2", SEV_CRITICAL, {})
    a2 = Alert("DDOS_SYN_FLOOD", "10.0.4.12", "10.0.2.2", SEV_CRITICAL, {})

    _, is_new1 = am.add(a1)
    _, is_new2 = am.add(a2)

    check(is_new1, "Alert pertama harus is_new=True")
    check(not is_new2, "Alert duplikat harus is_new=False")

test("Alert duplikat di-dedup (is_new=False)", t_alert_dedup)


def t_alert_escalation():
    am = AlertManager(_logger)
    am.ESCALATE_COUNT = 3

    # Alert pertama: count=1
    a = Alert("PORTSCAN_HORIZONTAL", "10.0.4.12", "10.0.2.2", SEV_WARNING, {})
    am.add(a)

    # Tambah sampai eskalasi terjadi (count == ESCALATE_COUNT)
    escalated_reg, escalated_new = None, False
    for _ in range(am.ESCALATE_COUNT):
        a2 = Alert("PORTSCAN_HORIZONTAL", "10.0.4.12", "10.0.2.2", SEV_WARNING, {})
        reg, is_new = am.add(a2)
        if is_new and reg.severity == SEV_CRITICAL:
            escalated_reg, escalated_new = reg, is_new

    check(escalated_reg is not None,
          "Eskalasi ke CRITICAL harus terjadi dalam {} iterasi".format(am.ESCALATE_COUNT))
    check(escalated_reg.severity == SEV_CRITICAL,
          "Severity harus CRITICAL saat eskalasi")
    check(escalated_new,
          "is_new harus True saat eskalasi")

test("Alert berulang di-eskalasi ke CRITICAL", t_alert_escalation)


def t_alert_different_src_not_deduped():
    am = AlertManager(_logger)
    a1 = Alert("DDOS_SYN_FLOOD", "10.0.4.12", "10.0.2.2", SEV_CRITICAL, {})
    a2 = Alert("DDOS_SYN_FLOOD", "10.0.4.11", "10.0.2.2", SEV_CRITICAL, {})
    _, is_new1 = am.add(a1)
    _, is_new2 = am.add(a2)
    check(is_new1 and is_new2, "IP sumber berbeda tidak di-dedup")

test("Alert dari IP berbeda tidak di-dedup", t_alert_different_src_not_deduped)


def t_alert_get_stats():
    am = AlertManager(_logger)
    am.add(Alert("DDOS_SYN_FLOOD",     "10.0.4.12", "10.0.2.2", SEV_CRITICAL, {}))
    am.add(Alert("PORTSCAN_HORIZONTAL", "10.0.4.12", "10.0.2.3", SEV_WARNING,  {}))
    stats = am.get_stats()
    check("total_5min"  in stats, "stats harus punya total_5min")
    check("by_type"     in stats, "stats harus punya by_type")
    check("by_severity" in stats, "stats harus punya by_severity")
    check("blocked_ips" in stats, "stats harus punya blocked_ips")
    check(stats["total_5min"] >= 2, "total harus >= 2")

test("get_stats() mengembalikan statistik yang benar", t_alert_get_stats)


def t_mark_blocked():
    am = AlertManager(_logger)
    check(not am.is_blocked("10.0.4.12"), "belum di-block")
    am.mark_blocked("10.0.4.12")
    check(am.is_blocked("10.0.4.12"), "harus di-block setelah mark_blocked")

test("mark_blocked() dan is_blocked() bekerja", t_mark_blocked)


# ─────────────────────────────────────────────────────────────────────────────
# 5. IDSEngine fasad
# ─────────────────────────────────────────────────────────────────────────────

section("5. IDSEngine — fasad utama")


def t_engine_returns_none_normal_traffic():
    ids = IDSEngine(_logger)
    # Satu paket normal -> tidak ada alert
    result = ids.inspect("10.0.1.1", "10.0.2.2", 6, 502, flags_syn=True)
    check(result is None, "Paket tunggal normal tidak boleh menghasilkan alert")

test("Satu paket normal tidak trigger alert", t_engine_returns_none_normal_traffic)


def t_engine_detects_syn_flood():
    ids = IDSEngine(_logger)
    alert = None
    n = int(DDOS_SYN_RATE_THRESHOLD * DDOS_WINDOW_SECONDS) + 15
    for _ in range(n):
        alert = ids.inspect("10.0.4.12", "10.0.2.2", 6, 502, flags_syn=True)
        if alert:
            break
    check(alert is not None, "IDSEngine harus mendeteksi SYN flood")
    check(alert.threat_type == "DDOS_SYN_FLOOD", "harus SYN flood")

test("IDSEngine mendeteksi SYN flood via fasad", t_engine_detects_syn_flood)


def t_engine_detects_port_scan():
    ids = IDSEngine(_logger)
    alert = None
    for port in range(1, SCAN_UNIQUE_PORTS_THRESHOLD + 10):
        alert = ids.inspect("10.0.4.12", "10.0.2.2", 6, port)
        if alert:
            break
    check(alert is not None, "IDSEngine harus mendeteksi port scan")
    check("PORTSCAN" in alert.threat_type,
          "harus PORTSCAN, got {}".format(alert.threat_type))

test("IDSEngine mendeteksi horizontal port scan via fasad", t_engine_detects_port_scan)


def t_engine_dedup_returns_none():
    ids = IDSEngine(_logger)
    # Buat alert pertama
    n = int(DDOS_SYN_RATE_THRESHOLD * DDOS_WINDOW_SECONDS) + 15
    first_alert = None
    for _ in range(n):
        first_alert = ids.inspect("10.0.4.9", "10.0.2.2", 6, 502, flags_syn=True)
        if first_alert:
            break
    check(first_alert is not None, "Alert pertama harus ada")

    # Duplikat segera -> harus None (sudah di-dedup)
    dup = ids.inspect("10.0.4.9", "10.0.2.2", 6, 502, flags_syn=True)
    check(dup is None, "Alert duplikat harus di-dedup (return None)")

test("IDSEngine men-dedup alert duplikat (return None)", t_engine_dedup_returns_none)


def t_engine_skips_loopback():
    ids = IDSEngine(_logger)
    result = ids.inspect("10.0.1.1", "10.0.1.1", 6, 502)
    check(result is None, "Loopback (src==dst) harus dilewati")

test("Loopback (src==dst) tidak diproses IDS", t_engine_skips_loopback)


def t_engine_skips_multicast():
    ids = IDSEngine(_logger)
    result = ids.inspect("10.0.1.1", "224.0.0.1", 17, 5353)
    check(result is None, "Multicast tidak boleh di-flag")

test("Multicast (224.x.x.x) tidak diproses IDS", t_engine_skips_multicast)


def t_engine_skips_broadcast():
    ids = IDSEngine(_logger)
    result = ids.inspect("10.0.1.1", "255.255.255.255", 17, 67)
    check(result is None, "Broadcast tidak boleh di-flag")

test("Broadcast (255.255.255.255) tidak diproses IDS", t_engine_skips_broadcast)


# ─────────────────────────────────────────────────────────────────────────────
# 6. handle_alert — aksi per severity
# ─────────────────────────────────────────────────────────────────────────────

section("6. handle_alert() — aksi per severity")


class _MockFlowManager:
    """Mock FlowManager untuk test tanpa datapath nyata."""
    def __init__(self):
        self.drops = []
    def install_drop_flow(self, dp, in_port, src_ip, dst_ip):
        self.drops.append((src_ip, dst_ip))


class _MockDatapath:
    id = 1


def t_handle_info_only_logs():
    ids   = IDSEngine(_logger)
    alert = Alert("TEST_ALERT", "10.0.4.12", "10.0.2.2", SEV_INFO, {})
    fm    = _MockFlowManager()
    action = ids.handle_alert(alert, _MockDatapath(), 1, fm)
    check(action == "logged", "INFO harus return 'logged', got '{}'".format(action))
    check(len(fm.drops) == 0, "INFO tidak boleh install DROP flow")

test("Severity INFO -> hanya log, tidak install flow", t_handle_info_only_logs)


def t_handle_warning_soft_block():
    ids   = IDSEngine(_logger)
    alert = Alert("PORTSCAN_HORIZONTAL", "10.0.4.12", "10.0.2.2", SEV_WARNING, {})
    fm    = _MockFlowManager()
    action = ids.handle_alert(alert, _MockDatapath(), 1, fm)
    check(action == "soft_blocked",
          "WARNING harus return 'soft_blocked', got '{}'".format(action))
    check(len(fm.drops) == 0, "WARNING tidak install DROP flow")

test("Severity WARNING -> soft_blocked, tidak install flow", t_handle_warning_soft_block)


def t_handle_critical_hard_block():
    ids   = IDSEngine(_logger)
    alert = Alert("DDOS_SYN_FLOOD", "10.0.4.12", "10.0.2.2", SEV_CRITICAL, {})
    fm    = _MockFlowManager()
    action = ids.handle_alert(alert, _MockDatapath(), 1, fm)
    check(action == "hard_blocked",
          "CRITICAL harus return 'hard_blocked', got '{}'".format(action))
    check(len(fm.drops) == 1, "CRITICAL harus install DROP flow")
    check(fm.drops[0][0] == "10.0.4.12", "DROP harus untuk src IP yang benar")

test("Severity CRITICAL -> hard_blocked, install DROP flow", t_handle_critical_hard_block)


def t_handle_critical_not_double_blocked():
    ids   = IDSEngine(_logger)
    fm    = _MockFlowManager()
    alert = Alert("DDOS_SYN_FLOOD", "10.0.4.12", "10.0.2.2", SEV_CRITICAL, {})
    # Block dua kali
    ids.handle_alert(alert, _MockDatapath(), 1, fm)
    ids.handle_alert(alert, _MockDatapath(), 1, fm)
    check(len(fm.drops) == 1,
          "IP yang sama tidak boleh di-DROP dua kali: got {} drops".format(len(fm.drops)))

test("IP yang sama tidak di-block dua kali (idempotent)", t_handle_critical_not_double_blocked)


# ─────────────────────────────────────────────────────────────────────────────
# 7. get_ids_summary
# ─────────────────────────────────────────────────────────────────────────────

section("7. get_ids_summary() — output logging startup")


def t_summary_has_all_sections():
    s = " ".join(get_ids_summary())
    for keyword in ("DDoS", "Port Scan", "Botnet", "SYN", "UDP", "ICMP",
                    "Horizontal", "Vertical", "Beacon", "Lateral", "Brute"):
        check(keyword in s, "Summary harus menyebut '{}'".format(keyword))

test("Summary mencakup DDoS / Port Scan / Botnet dan semua sub-tipe", t_summary_has_all_sections)


def t_summary_has_threshold_values():
    s = " ".join(get_ids_summary())
    check(str(DDOS_SYN_RATE_THRESHOLD)  in s, "Summary harus menyebut SYN threshold")
    check(str(SCAN_UNIQUE_PORTS_THRESHOLD) in s, "Summary harus menyebut scan threshold")
    check(str(BOTNET_BRUTE_ATTEMPTS)    in s, "Summary harus menyebut brute threshold")

test("Summary menyebut nilai threshold konfigurasi", t_summary_has_threshold_values)


# ─────────────────────────────────────────────────────────────────────────────
# 8. Alert object
# ─────────────────────────────────────────────────────────────────────────────

section("8. Alert object — struktur dan repr")


def t_alert_has_required_attributes():
    a = Alert("DDOS_SYN_FLOOD", "10.0.4.12", "10.0.2.2",
              SEV_CRITICAL, {"rate": 150})
    check(a.threat_type == "DDOS_SYN_FLOOD", "threat_type")
    check(a.src_ip      == "10.0.4.12",      "src_ip")
    check(a.dst_ip      == "10.0.2.2",       "dst_ip")
    check(a.severity    == SEV_CRITICAL,      "severity")
    check(a.details     == {"rate": 150},    "details")
    check(a.count       == 1,               "count awal=1")
    check(isinstance(a.timestamp, float),   "timestamp float")

test("Alert memiliki semua atribut yang diperlukan", t_alert_has_required_attributes)


def t_alert_repr_contains_key_info():
    a   = Alert("DDOS_SYN_FLOOD", "10.0.4.12", "10.0.2.2", SEV_CRITICAL, {})
    rep = str(a)
    check("CRITICAL"     in rep, "repr harus menyebut severity")
    check("SYN_FLOOD"    in rep, "repr harus menyebut threat type")
    check("10.0.4.12"    in rep, "repr harus menyebut src IP")

test("repr(Alert) mengandung severity, threat type, dan src IP", t_alert_repr_contains_key_info)


# ─────────────────────────────────────────────────────────────────────────────
# Ringkasan
# ─────────────────────────────────────────────────────────────────────────────

total = _passed + _failed
print()
print("=" * 58)
print("  Hasil Pengujian IDS")
print("=" * 58)
print("  PASS : {} / {}".format(_passed, total))
print("  FAIL : {} / {}".format(_failed, total))
print("=" * 58)
if _failed == 0:
    print("  Semua test PASSED!")
else:
    print("  {} test GAGAL.".format(_failed))
print()
sys.exit(0 if _failed == 0 else 1)

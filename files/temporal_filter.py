"""
temporal_filter.py
------------------
Temporal Filtering sesuai Tsuchiya et al. (2018) Section 3.2.

"The access rules are only enabled when a connection is required.
 If there is no communication for a certain time, the Firewall deletes
 the added match rules and the instructions."

Mekanisme:
  1. Connection State Tracker : lacak sesi aktif per (src_ip, dst_ip)
  2. Idle Timeout Management  : sinkronisasi dengan idle_timeout switch
  3. Rate Limiting            : cegah SYN flood dan SHODAN-style scanning

Update (zone-aware):
  Parameter temporal (idle, hard, max_conn, max_pkt) berbeda per zona
  tujuan. Enterprise menggunakan timeout panjang karena pengguna manusia
  bisa idle beberapa menit; Field/Control menggunakan timeout ketat karena
  koneksi mesin-ke-mesin bersifat burst singkat.

Kompatibilitas: Python 3.8+ (Ryu SDN Framework)
"""

import time
from collections import defaultdict

from zone_classifier import classify_zone

# ---------------------------------------------------------------------------
# Konfigurasi temporal per zona tujuan
#
# Rasional perbedaan nilai:
#   FIELD / CONTROL  : koneksi mesin-ke-mesin, burst singkat,
#                      zona paling kritikal -> timeout ketat.
#   OPERATION        : SCADA/Historian polling terjadwal, lebih longgar.
#   ENTERPRISE       : sesi pengguna manusia (browser, RDP, email),
#                      idle bisa menit -> timeout panjang.
#                      Rate limit tetap aktif untuk insider threat.
# ---------------------------------------------------------------------------

ZONE_TEMPORAL_CONFIG = {
    "FIELD": {
        "idle":     30,
        "hard":     300,
        "max_conn": 10,
        "max_pkt":  1000,
        "window":   60,
    },
    "CONTROL": {
        "idle":     30,
        "hard":     300,
        "max_conn": 10,
        "max_pkt":  1000,
        "window":   60,
    },
    "OPERATION": {
        "idle":     60,
        "hard":     600,
        "max_conn": 20,
        "max_pkt":  2000,
        "window":   60,
    },
    "ENTERPRISE": {
        "idle":     300,
        "hard":     3600,
        "max_conn": 50,
        "max_pkt":  10000,
        "window":   60,
    },
    "UNKNOWN": {
        "idle":     10,
        "hard":     60,
        "max_conn": 3,
        "max_pkt":  100,
        "window":   60,
    },
}


def get_zone_temporal_config(dst_ip):
    """
    Ambil konfigurasi temporal berdasarkan zona tujuan.

    Returns:
        Tuple (cfg: dict, zone: str)
    """
    zone = classify_zone(dst_ip)
    cfg  = ZONE_TEMPORAL_CONFIG.get(zone, ZONE_TEMPORAL_CONFIG["UNKNOWN"])
    return cfg, zone


# ---------------------------------------------------------------------------
# ConnectionState
# ---------------------------------------------------------------------------

class ConnectionState(object):
    """State sebuah koneksi aktif antara pasangan src-dst IP."""

    def __init__(self, src_ip, dst_ip, cfg):
        self.src_ip       = src_ip
        self.dst_ip       = dst_ip
        self.cfg          = cfg
        self.first_seen   = time.time()
        self.last_seen    = time.time()
        self.packet_count = 0

    def update(self):
        self.last_seen = time.time()
        self.packet_count += 1

    def is_idle(self):
        return (time.time() - self.last_seen) >= self.cfg["idle"]

    def is_expired(self):
        return (time.time() - self.first_seen) >= self.cfg["hard"]


# ---------------------------------------------------------------------------
# State internal modul
# ---------------------------------------------------------------------------

_active_connections  = {}
_connection_attempts = defaultdict(list)
_packet_timestamps   = defaultdict(list)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def is_temporally_allowed(src_ip, dst_ip):
    """
    Periksa apakah koneksi src_ip -> dst_ip diizinkan secara temporal.

    Menggunakan konfigurasi zona tujuan agar parameter disesuaikan
    dengan karakteristik traffic setiap zona.

    Args:
        src_ip : IP address sumber (str)
        dst_ip : IP address tujuan (str)

    Returns:
        Tuple (allowed: bool, reason: str, cfg: dict)
        cfg dikembalikan agar flow_manager memakai idle/hard timeout
        yang tepat saat memasang OFPFlowMod.
    """
    _cleanup_expired_state()

    cfg, dst_zone = get_zone_temporal_config(dst_ip)
    key = (src_ip, dst_ip)

    if key in _active_connections:
        conn = _active_connections[key]
        if not conn.is_idle() and not conn.is_expired():
            conn.update()
            return (
                True,
                "[Temporal][{z}] Active: {s}->{d} ({p} pkts, idle={i:.0f}s cfg)".format(
                    z=dst_zone, s=src_ip, d=dst_ip,
                    p=conn.packet_count, i=cfg["idle"]
                ),
                cfg,
            )
        _active_connections.pop(key, None)

    rate_ok, rate_reason = _check_connection_rate(src_ip, dst_ip, cfg)
    if not rate_ok:
        return False, "[Temporal][{}] {}".format(dst_zone, rate_reason), cfg

    pkt_ok, pkt_reason = _check_packet_rate(src_ip, dst_ip, cfg)
    if not pkt_ok:
        return False, "[Temporal][{}] {}".format(dst_zone, pkt_reason), cfg

    _active_connections[key] = ConnectionState(src_ip, dst_ip, cfg)
    _connection_attempts[key].append(time.time())

    return (
        True,
        "[Temporal][{z}] New: {s}->{d} (idle={i}s hard={h}s)".format(
            z=dst_zone, s=src_ip, d=dst_ip,
            i=cfg["idle"], h=cfg["hard"]
        ),
        cfg,
    )


def notify_flow_removed(src_ip, dst_ip):
    """
    Dipanggil saat EventOFPFlowRemoved dari switch.
    Sinkronisasi state controller dengan switch.

    Returns:
        ConnectionState yang dihapus, atau None.
    """
    return _active_connections.pop((src_ip, dst_ip), None)


def get_active_connections():
    """Kembalikan daftar koneksi aktif untuk monitoring."""
    _cleanup_expired_state()
    result = []
    for (src, dst), conn in _active_connections.items():
        result.append({
            "src_ip":   src,
            "dst_ip":   dst,
            "duration": round(time.time() - conn.first_seen, 1),
            "idle_s":   round(time.time() - conn.last_seen, 1),
            "packets":  conn.packet_count,
            "cfg_idle": conn.cfg["idle"],
            "cfg_hard": conn.cfg["hard"],
        })
    return result


def reset_all_state():
    """Reset semua state (untuk testing atau restart)."""
    _active_connections.clear()
    _connection_attempts.clear()
    _packet_timestamps.clear()


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _check_connection_rate(src_ip, dst_ip, cfg):
    key    = (src_ip, dst_ip)
    cutoff = time.time() - cfg["window"]
    _connection_attempts[key] = [t for t in _connection_attempts[key] if t > cutoff]
    count  = len(_connection_attempts[key])
    if count >= cfg["max_conn"]:
        return False, "Connection rate exceeded: {}->{} ({}/{} in {}s)".format(
            src_ip, dst_ip, count, cfg["max_conn"], cfg["window"]
        )
    return True, "Connection rate OK"


def _check_packet_rate(src_ip, dst_ip, cfg):
    key    = (src_ip, dst_ip)
    cutoff = time.time() - cfg["window"]
    _packet_timestamps[key] = [t for t in _packet_timestamps[key] if t > cutoff]
    _packet_timestamps[key].append(time.time())
    count  = len(_packet_timestamps[key])
    if count > cfg["max_pkt"]:
        return False, "Packet rate exceeded (scan?): {}->{} ({}/{} in {}s)".format(
            src_ip, dst_ip, count, cfg["max_pkt"], cfg["window"]
        )
    return True, "Packet rate OK"


def _cleanup_expired_state():
    expired = [k for k, c in _active_connections.items() if c.is_idle() or c.is_expired()]
    for k in expired:
        _active_connections.pop(k, None)

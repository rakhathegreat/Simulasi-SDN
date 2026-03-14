"""
spatial_filter.py
-----------------
Implementasi Spatial Filtering sesuai Tsuchiya et al. (2018) Section 3.3.

Menggabungkan dua lapisan pemeriksaan:
  1. Zone Adjacency Check  : defence-in-depth ISA/IEC 62443
  2. Whitelist / ACL Check : ekuivalen OPC UA Access Control Server

Kompatibilitas: Python 3.8+ (Ryu SDN Framework)
"""
from __future__ import annotations

from zone_classifier import classify_zone, is_adjacent, get_zone_level
from access_control import is_blacklisted, is_whitelisted, CRITICAL_ZONES

# Protocol number ICMP
PROTO_ICMP = 1


def is_spatially_allowed(src_ip, dst_ip, dst_port=None, ip_proto=None):
    """
    Menentukan apakah komunikasi dari src_ip ke dst_ip diizinkan
    berdasarkan aturan spatial filtering.

    Urutan pemeriksaan:
      1. Zona tidak dikenal -> blokir
      2. Blacklist + zona kritikal -> blokir
      3. Intra-zona -> izinkan
      4. Non-adjacent zones -> blokir
      5. ICMP antar zona bersebelahan -> izinkan
      6. Whitelist ACL -> izinkan jika match, blokir jika tidak

    Args:
        src_ip   : IP address sumber (str)
        dst_ip   : IP address tujuan (str)
        dst_port : Port tujuan (int atau None)
        ip_proto : Nomor protokol IP (int atau None)

    Returns:
        Tuple (allowed: bool, reason: str)
    """
    src_zone = classify_zone(src_ip)
    dst_zone = classify_zone(dst_ip)

    # --- Pemeriksaan 1: Zona tidak dikenal ---
    if src_zone == "UNKNOWN" or dst_zone == "UNKNOWN":
        return False, "[Spatial] Unknown zone: src={} dst={}".format(src_zone, dst_zone)

    # --- Pemeriksaan 2: Blacklist (attacker IP) ---
    if is_blacklisted(src_ip) and dst_zone in CRITICAL_ZONES:
        return False, "[Spatial] Blacklisted IP {} blocked from critical zone {}".format(
            src_ip, dst_zone
        )

    # --- Pemeriksaan 3: Intra-zona ---
    if src_zone == dst_zone:
        return True, "[Spatial] Intra-zone allowed: {}".format(src_zone)

    # --- Pemeriksaan 4: Defence-in-depth (hanya zona bersebelahan) ---
    if not is_adjacent(src_zone, dst_zone):
        return False, "[Spatial] Non-adjacent zones blocked: {}(L{}) -> {}(L{})".format(
            src_zone, get_zone_level(src_zone),
            dst_zone, get_zone_level(dst_zone),
        )

    # --- Pemeriksaan 5: ICMP diizinkan antar zona bersebelahan ---
    if ip_proto == PROTO_ICMP:
        return True, "[Spatial] ICMP allowed: {} -> {}".format(src_zone, dst_zone)

    # --- Pemeriksaan 6: Whitelist ACL ---
    allowed, reason = is_whitelisted(src_ip, dst_ip, dst_port)
    if allowed:
        return True, "[Spatial] {}".format(reason)

    return False, "[Spatial] Port {} not whitelisted: {} -> {} ({}->{})" .format(
        dst_port, src_zone, dst_zone, src_ip, dst_ip
    )

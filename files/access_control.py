"""
access_control.py
-----------------
Modul Access Control List (ACL) berbasis whitelist, mengadaptasi konsep
OPC UA Access Control Server (ACS) dari Tsuchiya et al. (2018) Section 3.3.

Kompatibilitas: Python 3.8+ (Ryu SDN Framework)
"""
from __future__ import annotations

from zone_classifier import classify_zone, is_adjacent

# ---------------------------------------------------------------------------
# Whitelist entries
# Format: list of dict dengan src_prefix, dst_prefix, ports, description
# ---------------------------------------------------------------------------
_WHITELIST = [
    # Field <-> Control (Level 0 <-> Level 1)
    {
        "src_prefix": "10.0.1.",
        "dst_prefix": "10.0.2.",
        "ports": {502, 44818},      # Modbus/TCP, EtherNet/IP
        "description": "Field sensors -> PLC (Modbus/EtherNet-IP)",
    },
    {
        "src_prefix": "10.0.2.",
        "dst_prefix": "10.0.1.",
        "ports": {502, 44818},
        "description": "PLC -> Field actuators (Modbus/EtherNet-IP)",
    },
    # Control <-> Operation (Level 1 <-> Level 2)
    {
        "src_prefix": "10.0.2.",
        "dst_prefix": "10.0.3.",
        "ports": {4840, 102},       # OPC UA, S7comm
        "description": "PLC/HMI -> SCADA/MES (OPC UA)",
    },
    {
        "src_prefix": "10.0.3.",
        "dst_prefix": "10.0.2.",
        "ports": {4840},
        "description": "SCADA/MES -> PLC (OPC UA read/write)",
    },
    # Operation <-> Enterprise (Level 2 <-> Level 3)
    {
        "src_prefix": "10.0.3.",
        "dst_prefix": "10.0.4.",
        "ports": {4840, 80, 443},   # OPC UA + HTTP/HTTPS
        "description": "SCADA/Historian -> Enterprise (OPC UA, HTTP)",
    },
    {
        "src_prefix": "10.0.4.",
        "dst_prefix": "10.0.3.",
        "ports": {4840, 3389},      # OPC UA + RDP
        "description": "Enterprise -> SCADA (OPC UA, RDP engineering)",
    },
]

# ---------------------------------------------------------------------------
# IP yang masuk blacklist (attacker, diblokir ke zona kritikal)
# ---------------------------------------------------------------------------
BLACKLISTED_IPS = {
    "10.0.4.12",   # h12 - Attacker Host
}

CRITICAL_ZONES = {"FIELD", "CONTROL", "OPERATION"}


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def is_blacklisted(ip_addr):
    """Mengecek apakah IP terdaftar sebagai attacker/blacklisted."""
    return ip_addr in BLACKLISTED_IPS


def is_whitelisted(src_ip, dst_ip, dst_port=None):
    """
    Mengecek apakah pasangan src_ip->dst_ip (dan port) ada di whitelist ACL.

    Args:
        src_ip   : IP address sumber
        dst_ip   : IP address tujuan
        dst_port : Port tujuan (int), atau None untuk mengabaikan pengecekan port

    Returns:
        Tuple (allowed: bool, reason: str)
    """
    for entry in _WHITELIST:
        src_match = src_ip.startswith(entry["src_prefix"])
        dst_match = dst_ip.startswith(entry["dst_prefix"])

        if src_match and dst_match:
            if dst_port is None or dst_port in entry["ports"]:
                return True, "Whitelist match: {}".format(entry["description"])

    return False, "No whitelist entry for {}->{}  port={}".format(src_ip, dst_ip, dst_port)


def add_whitelist_entry(src_prefix, dst_prefix, ports, description=""):
    """Menambahkan entri whitelist baru secara dinamis."""
    _WHITELIST.append({
        "src_prefix": src_prefix,
        "dst_prefix": dst_prefix,
        "ports": set(ports),
        "description": description or "{} -> {}".format(src_prefix, dst_prefix),
    })


def add_blacklist_ip(ip_addr):
    """Menambahkan IP ke blacklist secara dinamis."""
    BLACKLISTED_IPS.add(ip_addr)


def remove_blacklist_ip(ip_addr):
    """Menghapus IP dari blacklist secara dinamis."""
    BLACKLISTED_IPS.discard(ip_addr)


def get_acl_summary():
    """Mengembalikan ringkasan ACL untuk logging/debugging."""
    lines = ["=== ACL Whitelist ==="]
    for i, entry in enumerate(_WHITELIST, 1):
        ports_str = ", ".join(str(p) for p in sorted(entry["ports"]))
        lines.append(
            "  [{}] {}* -> {}*  ports=[{}]  | {}".format(
                i,
                entry["src_prefix"],
                entry["dst_prefix"],
                ports_str,
                entry["description"],
            )
        )
    lines.append("=== Blacklist: {} ===".format(sorted(BLACKLISTED_IPS)))
    return lines

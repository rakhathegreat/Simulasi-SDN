"""
zone_classifier.py
------------------
Klasifikasi zona berdasarkan ISA/IEC 62443 seperti yang direferensikan
dalam Tsuchiya et al. (2018) "SDN Firewall for Industry 4.0":

  Level 0 - Field     : I/O devices, sensors, actuators
  Level 1 - Control   : PLCs, HMIs
  Level 2 - Operation : MES, SCADA, Historian, Engineering Workstation
  Level 3 - Enterprise: ERP, Admin, Corporate systems

Referensi Figure 2 (Zone segmentation of Enterprise & ICS - ISA/IEC 62443)

Kompatibilitas: Python 3.8+ (Ryu SDN Framework)
"""
from __future__ import annotations

# ---------------------------------------------------------------------------
# Mapping subnet prefix -> zona (sesuai topologi perdue_topology.py)
# ---------------------------------------------------------------------------
ZONE_PREFIXES = {
    "10.0.1.": "FIELD",       # Level 0: IO devices
    "10.0.2.": "CONTROL",     # Level 1: PLC, HMI
    "10.0.3.": "OPERATION",   # Level 2: SCADA, MES, Historian
    "10.0.4.": "ENTERPRISE",  # Level 3: ERP, Admin, Corporate
}

# Hierarki numerik zona (Level 0 = terbawah, paling kritikal)
ZONE_HIERARCHY = ["FIELD", "CONTROL", "OPERATION", "ENTERPRISE"]

# Pasangan zona yang boleh berkomunikasi (hanya level bersebelahan)
ALLOWED_ZONE_PAIRS = {
    ("FIELD",      "CONTROL"),
    ("CONTROL",    "FIELD"),
    ("CONTROL",    "OPERATION"),
    ("OPERATION",  "CONTROL"),
    ("OPERATION",  "ENTERPRISE"),
    ("ENTERPRISE", "OPERATION"),
}


def classify_zone(ip_addr):
    """
    Mengklasifikasikan IP address ke zona ISA/IEC 62443.
    Returns: Nama zona, atau "UNKNOWN" jika tidak cocok.
    """
    for prefix, zone in ZONE_PREFIXES.items():
        if ip_addr.startswith(prefix):
            return zone
    return "UNKNOWN"


def get_zone_level(zone):
    """
    Mengembalikan level numerik zona (0-3), atau -1 jika tidak dikenal.
    """
    try:
        return ZONE_HIERARCHY.index(zone)
    except ValueError:
        return -1


def is_adjacent(src_zone, dst_zone):
    """
    Mengecek apakah dua zona bersebelahan dalam hierarki Purdue.
    """
    return (src_zone, dst_zone) in ALLOWED_ZONE_PAIRS

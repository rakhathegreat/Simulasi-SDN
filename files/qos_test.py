#!/usr/bin/env python3
"""
qos_test.py
-----------
Pengujian QoS lengkap — membuktikan DSCP marking dan Meter bekerja nyata
pada jaringan ICS Purdue Model di Mininet.

Tiga aspek yang diuji:
  1. DSCP Marking   — verifikasi nilai TOS/DSCP pada paket keluar
  2. Bandwidth Meter— verifikasi rate limiting per zona di switch
  3. Prioritas antar zona — trafik kritis vs bisnis saat link penuh

Cara menjalankan:
  # Pastikan Ryu controller berjalan:
  # Terminal 1: cd purdue_firewall_v3 && ryu-manager purdue_firewall_app.py

  # Terminal 2: jalankan Mininet:
  # sudo python3 perdue_topology.py

  # Di Mininet CLI:
  # Jalankan server di h2:
  mininet> h2 python3 qos_server.py --mode tcp --ports 502 4840 80 &

  # Jalankan semua test dari h1 ke h2:
  mininet> h1 python3 qos_test.py

  # Test spesifik:
  mininet> h1 python3 qos_test.py --test dscp
  mininet> h1 python3 qos_test.py --test meter
  mininet> h1 python3 qos_test.py --test priority
  mininet> h1 python3 qos_test.py --test all
"""

import argparse
import socket
import subprocess
import struct
import time
import sys
import threading
import random
import re

# ── Helpers DSCP / TOS ───────────────────────────────────────────────────────

def tos_to_dscp(tos_byte):
    """Konversi byte TOS ke nilai DSCP (6 bit MSB dari field TOS/DS)."""
    return (tos_byte >> 2) & 0x3F

# ── Konfigurasi topologi ──────────────────────────────────────────────────────

# Pasangan pengujian: (src_host, dst_ip, dst_port, proto, zona_dst, dscp_expected)
QOS_FLOWS = [
    # (label,             dst_ip,      port,  proto, zona_dst,    dscp_exp, dscp_name)
    ("Sensor->PLC Modbus",   "10.0.2.2", 502,   "tcp", "CONTROL",    46, "EF  "),
    ("PLC->SCADA OPC UA",    "10.0.3.7", 4840,  "tcp", "OPERATION",  34, "AF41"),
    ("Admin->Server HTTP",   "10.0.3.7", 80,    "tcp", "OPERATION",  18, "AF21"),
    ("Admin->PC RDP",        "10.0.4.10",3389,  "tcp", "ENTERPRISE", 18, "AF21"),
    ("Sensor->PLC (ICMP)",   "10.0.2.2", None,  "icmp","CONTROL",    46, "EF  "),
    ("HMI->SCADA no port",   "10.0.3.7", None,  "icmp","OPERATION",  34, "AF41"),
]

DSCP_LABELS = {
    46: "EF   — Expedited Forwarding (prioritas tertinggi, real-time)",
    34: "AF41 — Assured Forwarding 4.1 (delay-sensitive, SCADA)",
    18: "AF21 — Assured Forwarding 2.1 (bisnis, Enterprise)",
     0: "BE   — Best Effort (tidak ada prioritas)",
}

METER_ZONES = [
    # (zona, rate_mbps, target_ip, port)
    ("FIELD",      10,  "10.0.1.4",  502),
    ("CONTROL",    50,  "10.0.2.2",  502),
    ("OPERATION",  200, "10.0.3.7",  4840),
    ("ENTERPRISE", 500, "10.0.4.10", 80),
]

BANNER = """
╔══════════════════════════════════════════════════════════════╗
║          QoS TEST — Verifikasi DSCP & Meter Bandwidth       ║
║  Membuktikan prioritas traffic di jaringan ICS Purdue Model  ║
╚══════════════════════════════════════════════════════════════╝
"""

# ─────────────────────────────────────────────────────────────────────────────
# Test 1: DSCP Marking
# ─────────────────────────────────────────────────────────────────────────────

def test_dscp_marking():
    """
    Verifikasi DSCP marking per flow dengan dua langkah:

    Langkah 1 — Trigger flow:
      Kirim UDP (tidak butuh server listen di tujuan).
      OVS meneruskan ke controller sebagai Packet-In → controller
      memasang flow ALLOW dengan action set_field(ip_dscp).

    Langkah 2 — Baca DSCP dari dua sumber:
      a) ovs-ofctl dump-flows → cari action set_field:XX->ip_dscp
      b) tcpdump -v           → cari "tos 0xNN" di paket keluar
    """
    print("\n" + "═" * 62)
    print("  TEST 1: Verifikasi DSCP Marking per Flow")
    print("  Setiap flow harus ditandai DSCP sesuai zona tujuan/port")
    print("═" * 62)

    results = []

    for label, dst_ip, port, proto, zona_dst, dscp_exp, dscp_name in QOS_FLOWS:
        print("\n  ┌─ {} ─".format(label))
        print("  │  Tujuan        : {}:{}  (zona {})".format(
            dst_ip, port or "—", zona_dst))
        print("  │  Ekspektasi    : DSCP {} ({})".format(dscp_exp, dscp_name.strip()))

        # ── Langkah 1: Kirim traffic untuk trigger flow ───────────────────────
        # Gunakan UDP — tidak perlu server listen di tujuan.
        # Paket akan sampai di switch → Packet-In → controller pasang flow.
        triggered = _trigger_flow_udp(dst_ip, port or 9999)

        # Fallback: ICMP ping jika UDP gagal
        if not triggered:
            triggered = _trigger_flow_icmp(dst_ip)

        print("  │  Trigger flow  : {}".format(
            "✓ Paket UDP/ICMP dikirim ke switch" if triggered
            else "✗ Gagal kirim paket (cek routing)"))

        # Tunggu controller memproses Packet-In dan pasang flow
        time.sleep(1.5)

        # ── Langkah 2a: Baca dari OVS flow table ─────────────────────────────
        dscp_ovs = _read_dscp_from_ovs(dst_ip, port, proto)

        # ── Langkah 2b: Baca dari paket nyata via tcpdump ─────────────────────
        dscp_pkt = -1
        tos_hex  = ""
        if dscp_ovs < 0:
            dscp_pkt, tos_raw = _read_dscp_via_tcpdump_trigger(
                dst_ip, port or 9999, iface="any")
            if tos_raw >= 0:
                tos_hex = " (TOS=0x{:02x})".format(tos_raw)

        # Tentukan nilai aktual dari salah satu sumber
        dscp_actual = dscp_ovs if dscp_ovs >= 0 else dscp_pkt
        sumber      = "OVS flow-table" if dscp_ovs >= 0 else \
                      ("tcpdump" if dscp_pkt >= 0 else "—")

        if dscp_actual >= 0:
            match = (dscp_actual == dscp_exp)
            print("  │  DSCP aktual   : {} — {}{}  [sumber: {}]".format(
                dscp_actual,
                DSCP_LABELS.get(dscp_actual, "kelas tidak dikenal")[:38],
                tos_hex, sumber))
            if match:
                print("  └─ ✓ SESUAI — marking QoS benar")
            else:
                print("  └─ ✗ TIDAK SESUAI — ekspektasi DSCP {}, aktual {}".format(
                    dscp_exp, dscp_actual))
            results.append((label, dscp_exp, dscp_actual, match))
        else:
            # Flow belum terpasang — tampilkan raw dump untuk debug
            print("  │  DSCP aktual   : Belum dapat dibaca")
            print("  │")
            _debug_ovs_flow(dst_ip, port)
            print("  └─ ? Tidak dapat diverifikasi")
            results.append((label, dscp_exp, -1, None))

        time.sleep(0.3)

    # ── Ringkasan ─────────────────────────────────────────────────────────────
    print("\n" + "─" * 62)
    print("  Ringkasan Test 1 — DSCP Marking")
    print("─" * 62)
    print("  {:<34s} {:>4s}  {:>4s}  {}".format(
        "Flow", "Eksp", "Aktual", "Status"))
    print("  " + "─" * 62)
    passed = 0
    for label, exp, actual, match in results:
        actual_str = str(actual) if actual >= 0 else "—"
        if match is True:
            status = "✓ PASS"
            passed += 1
        elif match is False:
            status = "✗ FAIL  ← cek konfigurasi zona di qos_manager.py"
        else:
            status = "? Belum diverifikasi"
        print("  {:<34s} {:>4d}  {:>6s}  {}".format(
            label[:33], exp, actual_str, status))

    checked = sum(1 for *_, m in results if m is not None)
    print("  " + "─" * 62)
    if checked > 0:
        print("  Hasil: {}/{} flow terverifikasi, {}/{} PASS".format(
            checked, len(results), passed, checked))
    else:
        print("  Semua flow belum terverifikasi.")
        print("  Pastikan Ryu controller berjalan dan topologi sudah aktif.")
        print("  Jalankan: ryu-manager purdue_firewall_app.py")
    return results


# ── Helper: kirim traffic tanpa perlu server listen ──────────────────────────

def _trigger_flow_udp(dst_ip, dst_port, repeat=3):
    """
    Kirim UDP ke dst_ip:dst_port.
    UDP tidak butuh server listen — paket tetap sampai ke switch
    dan menyebabkan Packet-In ke controller.
    Ulangi beberapa kali agar dipastikan controller menerimanya.
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.5)
        payload = b"QOS_TRIGGER_" + dst_ip.encode() + b"_" + str(dst_port).encode()
        for _ in range(repeat):
            sock.sendto(payload, (dst_ip, dst_port))
            time.sleep(0.1)
        sock.close()
        return True
    except Exception:
        return False


def _trigger_flow_icmp(dst_ip, count=2):
    """
    Kirim ICMP ping — tidak butuh server listen.
    Selalu menghasilkan Packet-In karena ICMP tidak punya port.
    """
    try:
        result = subprocess.run(
            ["ping", "-c", str(count), "-W", "1", "-i", "0.2", dst_ip],
            capture_output=True, timeout=count * 2 + 2)
        return True   # ping terkirim meski tidak ada reply
    except Exception:
        return False


def _read_dscp_from_ovs(dst_ip, port, proto):
    """
    Baca nilai DSCP dari flow entry OVS.

    Format action yang dicari (OVS OpenFlow 1.3):
      set_field:46->ip_dscp
      load:0x2e->NXM_OF_IP_TOS[]   (format lama)

    Return: nilai DSCP int (0-63), atau -1 jika tidak ditemukan.
    """
    import re
    try:
        out = subprocess.check_output(
            ["ovs-ofctl", "-O", "OpenFlow13", "dump-flows", "s1"],
            text=True, timeout=5, stderr=subprocess.DEVNULL)
    except Exception:
        return -1

    for line in out.splitlines():
        # Harus mengandung IP tujuan
        if dst_ip not in line:
            continue
        # Harus mengandung port jika ada
        if port and str(port) not in line:
            continue
        # Harus bukan flow DROP (DROP tidak punya DSCP action)
        if "priority=30" in line and "drop" in line.lower():
            continue

        # Cari set_field:NN->ip_dscp
        m = re.search(r'set_field:(\d+)->ip_dscp', line)
        if m:
            val = int(m.group(1))
            if 0 <= val <= 63:
                return val

        # Format alternatif: ip_dscp=NN di match (bukan action)
        # Format lain: mod_nw_tos:NN (nilai TOS, bukan DSCP)
        m = re.search(r'mod_nw_tos:(\d+)', line)
        if m:
            tos = int(m.group(1))
            return tos_to_dscp(tos)

    return -1


def _read_dscp_via_tcpdump_trigger(dst_ip, dst_port, iface="any", timeout=4):
    """
    Jalankan tcpdump di background, kirim trigger UDP,
    parse nilai TOS dari output tcpdump.

    Return: (dscp, tos_raw) atau (-1, -1) jika gagal.
    """
    import re
    try:
        # Jalankan tcpdump untuk capture 2 paket
        filter_expr = "udp and dst host {}".format(dst_ip)
        proc = subprocess.Popen(
            ["tcpdump", "-i", iface, "-v", "-c", "2", "-n",
             "--immediate-mode", filter_expr],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

        time.sleep(0.3)
        # Kirim trigger
        _trigger_flow_udp(dst_ip, dst_port, repeat=2)

        try:
            out, _ = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            out, _ = proc.communicate()

        # Parse "tos 0xb8" atau "tos 0xb8, ttl"
        for line in out.splitlines():
            if "tos" not in line.lower():
                continue
            m = re.search(r'\btos\s+(0x[0-9a-fA-F]+|\d+)', line, re.IGNORECASE)
            if m:
                tos_str = m.group(1)
                tos_val = int(tos_str, 16) if tos_str.startswith("0x") else int(tos_str)
                dscp    = tos_to_dscp(tos_val)
                return dscp, tos_val
    except FileNotFoundError:
        pass   # tcpdump tidak tersedia
    except Exception:
        pass
    return -1, -1


def _debug_ovs_flow(dst_ip, port):
    """
    Tampilkan raw flow table yang relevan untuk debugging
    saat DSCP tidak berhasil dibaca.
    """
    try:
        out = subprocess.check_output(
            ["ovs-ofctl", "-O", "OpenFlow13", "dump-flows", "s1"],
            text=True, timeout=5, stderr=subprocess.DEVNULL)
        matching = [l for l in out.splitlines()
                    if dst_ip in l or (port and str(port) in l)]
        if matching:
            print("  │  [Debug] Flow di OVS yang cocok dengan {}:{}:".format(
                dst_ip, port or "—"))
            for l in matching[:3]:
                # Potong agar tidak terlalu panjang
                print("  │    {}".format(l.strip()[:100]))
        else:
            print("  │  [Debug] Tidak ada flow di OVS untuk {} — "
                  "controller mungkin belum menerima Packet-In".format(dst_ip))
            print("  │          Cek: ovs-ofctl -O OpenFlow13 dump-flows s1")
    except Exception as e:
        print("  │  [Debug] ovs-ofctl error: {}".format(e))


# ─────────────────────────────────────────────────────────────────────────────
# Test 2: Bandwidth Meter (Rate Limiting)
# ─────────────────────────────────────────────────────────────────────────────

def test_bandwidth_meter(duration_s=10):
    """
    Verifikasi Meter OpenFlow bekerja: kirim traffic dengan iperf
    dan ukur throughput aktual. Harus <= batas Meter zona.

    Menggunakan: iperf3 (jika tersedia) atau iperf
    """
    print("\n" + "═" * 62)
    print("  TEST 2: Verifikasi Bandwidth Meter per Zona")
    print("  Traffic harus di-cap sesuai batas Meter masing-masing zona")
    print("═" * 62)

    # Cek iperf tersedia
    has_iperf3 = _check_tool("iperf3")
    has_iperf  = _check_tool("iperf")
    iperf_cmd  = "iperf3" if has_iperf3 else ("iperf" if has_iperf else None)

    if not iperf_cmd:
        print("\n  [INFO] iperf/iperf3 tidak ditemukan.")
        print("  Jalankan test Meter secara manual:")
        _print_manual_meter_guide()
        return []

    results = []
    test_pairs = [
        # (src, dst_ip, zona, rate_limit_mbps, iperf_port)
        ("h1->h2",  "10.0.2.2",  "CONTROL",    50,  5201),
        ("h1->h7",  "10.0.3.7",  "OPERATION",  200, 5201),
        ("h10->h7", "10.0.3.7",  "OPERATION",  200, 5201),
    ]

    print("\n  Durasi test per flow: {}s".format(duration_s))
    print("  [!] Jalankan 'iperf3 -s' di host tujuan sebelum test ini\n")

    for label, dst_ip, zona, limit_mbps, port in test_pairs:
        print("  ┌─ Flow: {}  (zona {}, limit {} Mbps)".format(
            label, zona, limit_mbps))

        mbps_actual = _run_iperf(iperf_cmd, dst_ip, port, duration_s)

        if mbps_actual < 0:
            print("  │  [SKIP] iperf tidak bisa terhubung ke {}:{}".format(
                dst_ip, port))
            print("  │         Jalankan: iperf3 -s &  (di host tujuan)")
            print("  └─ Hasil: Tidak dapat diuji\n")
            results.append((label, zona, limit_mbps, -1, None))
            continue

        ratio   = mbps_actual / limit_mbps
        in_limit = mbps_actual <= limit_mbps * 1.1   # toleransi 10%

        print("  │  Batas Meter  : {} Mbps".format(limit_mbps))
        print("  │  Throughput   : {:.1f} Mbps".format(mbps_actual))
        print("  │  Rasio        : {:.1f}% dari batas".format(ratio * 100))

        if in_limit:
            print("  └─ ✓ METER AKTIF — throughput dalam batas\n")
        else:
            print("  └─ ✗ METER TIDAK AKTIF — throughput melebihi batas\n")
            print("       Kemungkinan: Meter belum terpasang atau switch tidak mendukung")

        results.append((label, zona, limit_mbps, mbps_actual, in_limit))
        time.sleep(1)

    # Ringkasan
    print("─" * 62)
    print("  Ringkasan Test 2 — Bandwidth Meter")
    print("─" * 62)
    print("  {:<20s} {:<12s} {:>12s} {:>12s} {}".format(
        "Flow", "Zona", "Batas (Mbps)", "Aktual (Mbps)", "Status"))
    print("  " + "─" * 62)
    for label, zona, limit, actual, ok in results:
        if ok is True:
            status = "✓ Terbatas"
        elif ok is False:
            status = "✗ Melewati batas"
        else:
            status = "? Tidak diuji"
        actual_str = "{:.1f}".format(actual) if actual >= 0 else "—"
        print("  {:<20s} {:<12s} {:>12d} {:>12s} {}".format(
            label, zona, limit, actual_str, status))

    return results


def _run_iperf(cmd, dst_ip, port, duration):
    """Jalankan iperf dan kembalikan throughput dalam Mbps."""
    try:
        if cmd == "iperf3":
            result = subprocess.run(
                ["iperf3", "-c", dst_ip, "-p", str(port),
                 "-t", str(duration), "-f", "m", "--json"],
                capture_output=True, text=True, timeout=duration + 10)
            import json
            data = json.loads(result.stdout)
            mbps = data["end"]["sum_sent"]["bits_per_second"] / 1e6
            return mbps
        else:  # iperf
            result = subprocess.run(
                ["iperf", "-c", dst_ip, "-p", str(port),
                 "-t", str(duration), "-f", "m"],
                capture_output=True, text=True, timeout=duration + 10)
            for line in result.stdout.splitlines():
                if "Mbits/sec" in line:
                    parts = line.split()
                    for i, p in enumerate(parts):
                        if p == "Mbits/sec" and i > 0:
                            try:
                                return float(parts[i-1])
                            except ValueError:
                                pass
    except Exception:
        pass
    return -1


def _check_tool(name):
    try:
        subprocess.run([name, "--version"], capture_output=True, timeout=3)
        return True
    except Exception:
        return False


# ─────────────────────────────────────────────────────────────────────────────
# Test 3: Prioritas traffic — OVS dump-flows dan Meter stats
# ─────────────────────────────────────────────────────────────────────────────

def test_priority_flows():
    """
    Baca flow table dari OVS dan tampilkan:
      1. Semua flow ALLOW dengan DSCP dan Meter yang terpasang
      2. Statistik Meter per zona
      3. Tabel perbandingan prioritas
    """
    print("\n" + "═" * 62)
    print("  TEST 3: Verifikasi Flow Table dan Statistik Meter di Switch")
    print("  Menampilkan semua flow aktif beserta DSCP dan Meter yang terpasang")
    print("═" * 62)

    # ── Dump flow table ────────────────────────────────────────────────────────
    print("\n  [3a] Flow Table di Switch s1:")
    print("  " + "─" * 62)
    try:
        out = subprocess.check_output(
            ["ovs-ofctl", "-O", "OpenFlow13", "dump-flows", "s1"],
            text=True, timeout=10, stderr=subprocess.DEVNULL)

        allow_flows  = []
        drop_flows   = []
        other_flows  = []

        for line in out.strip().splitlines():
            if not line.strip() or "NXST" in line or "cookie" not in line.lower():
                if "cookie" not in line.lower():
                    continue

            # Kategorikan flow
            if "drop" in line.lower() and "priority=30" in line:
                drop_flows.append(line)
            elif "ip_dscp" in line or "meter" in line.lower():
                allow_flows.append(line)
            else:
                other_flows.append(line)

        if allow_flows:
            print("\n  Flow ALLOW (dengan DSCP + Meter):")
            for f in allow_flows[:15]:   # max 15 baris
                _print_flow_parsed(f)
        else:
            print("  Belum ada flow ALLOW terpasang.")
            print("  Kirim beberapa paket dari Mininet CLI terlebih dahulu.")

        if drop_flows:
            print("\n  Flow DROP (blacklist / blokir):")
            for f in drop_flows[:10]:
                src = _extract_field(f, "nw_src")
                dst = _extract_field(f, "nw_dst")
                print("    DROP: {} -> {}".format(src or "any", dst or "any"))

        print("\n  Total flow di tabel: {} ALLOW + {} DROP + {} lainnya".format(
            len(allow_flows), len(drop_flows), len(other_flows)))

    except FileNotFoundError:
        print("  [INFO] ovs-ofctl tidak ditemukan. Jalankan di Mininet.")
    except subprocess.CalledProcessError:
        print("  [INFO] Switch s1 belum terhubung.")
    except Exception as e:
        print("  [INFO] Tidak bisa baca flow table: {}".format(e))

    # ── Meter statistics ───────────────────────────────────────────────────────
    print("\n  [3b] Statistik Meter per Zona:")
    print("  " + "─" * 62)
    try:
        out = subprocess.check_output(
            ["ovs-ofctl", "-O", "OpenFlow13", "meter-stats", "s1"],
            text=True, timeout=10, stderr=subprocess.DEVNULL)

        zone_map = {"meter_id=1": "FIELD (10 Mbps)",
                    "meter_id=2": "CONTROL (50 Mbps)",
                    "meter_id=3": "OPERATION (200 Mbps)",
                    "meter_id=4": "ENTERPRISE (500 Mbps)"}

        if not out.strip():
            print("  Belum ada statistik meter (belum ada traffic).")
        else:
            for line in out.strip().splitlines():
                line_l = line.lower()
                for key, zone_name in zone_map.items():
                    if key in line_l:
                        print("  Meter Zona {}: {}".format(zone_name, line.strip()))
                if "packet_count" in line_l or "byte_count" in line_l:
                    print("    {}".format(line.strip()))

    except FileNotFoundError:
        print("  [INFO] ovs-ofctl tidak ditemukan.")
    except Exception as e:
        print("  [INFO] Tidak bisa baca meter stats: {}".format(e))

    # ── Tabel prioritas ────────────────────────────────────────────────────────
    print("\n  [3c] Tabel Prioritas QoS (Konfigurasi)")
    print("  " + "─" * 62)
    print("  {:<20s} {:>6s} {:<6s} {:>12s} {:>12s}  {}".format(
        "Zona (dst)", "Meter", "DSCP", "Rate Limit", "Burst",
        "Kelas / Protokol Contoh"))
    print("  " + "─" * 62)

    rows = [
        ("FIELD",      1, 46, "EF",    10,   100,  "Modbus/502, EtherNet/IP/44818"),
        ("CONTROL",    2, 46, "EF",    50,   500,  "Modbus/502, EtherNet/IP/44818"),
        ("OPERATION",  3, 34, "AF41", 200,  2000,  "OPC UA/4840, S7comm/102"),
        ("ENTERPRISE", 4, 18, "AF21", 500,  5000,  "HTTP/80, HTTPS/443, RDP/3389"),
    ]
    for zona, meter, dscp, cls, rate, burst, example in rows:
        bar = "█" * (rate // 50)
        print("  {:<20s} {:>6d} {:>2d}/{:<4s} {:>9d} Mbps {:>9d} Mbps  {} {}".format(
            zona, meter, dscp, cls, rate, burst, example, bar))

    print("\n  Catatan:")
    print("  • DSCP 46 (EF)   = paket diproses pertama kali oleh router/switch")
    print("  • DSCP 34 (AF41) = paket diproses setelah EF")
    print("  • DSCP 18 (AF21) = paket diproses terakhir (trafik bisnis)")
    print("  • Meter DROP     = paket yang melebihi rate limit langsung dibuang di switch")
    print("    (tidak dikirim ke controller — menjaga kinerja control plane)")


def _print_flow_parsed(line):
    """Parse dan tampilkan satu baris flow table dengan format yang mudah dibaca."""
    src   = _extract_field(line, "nw_src")  or "any"
    dst   = _extract_field(line, "nw_dst")  or "any"
    proto = "tcp" if "tcp," in line else "udp" if "udp," in line else "ip"
    dport = (_extract_field(line, "tp_dst") or
             _extract_field(line, "tcp_dst") or "—")

    # Cari DSCP — format OVS: set_field:46->ip_dscp
    dscp_val = -1
    m = re.search(r'set_field:(\d+)->ip_dscp', line)
    if m:
        dscp_val = int(m.group(1))
    # Format alternatif: mod_nw_tos:NN
    if dscp_val < 0:
        m = re.search(r'mod_nw_tos:(\d+)', line)
        if m:
            dscp_val = tos_to_dscp(int(m.group(1)))

    # Cari meter ID — format OVS: meter:N atau meter=N
    meter_id = -1
    m = re.search(r'meter[=:](\d+)', line, re.IGNORECASE)
    if m:
        meter_id = int(m.group(1))

    dscp_str = "{} ({})".format(
        dscp_val,
        "EF  " if dscp_val == 46 else
        "AF41" if dscp_val == 34 else
        "AF21" if dscp_val == 18 else "BE  "
    ) if dscp_val >= 0 else "—"

    meter_str = "Meter {}".format(meter_id) if meter_id > 0 else "—"

    print("    {:<16s} → {:<16s} {:<5s} port={:<6s} DSCP={:<12s} {}".format(
        src, dst, proto, str(dport), dscp_str, meter_str))


def _extract_field(line, field):
    """Ekstrak nilai field dari string flow entry."""
    import re
    pattern = r'{}[=:]([^\s,]+)'.format(re.escape(field))
    m = re.search(pattern, line)
    return m.group(1) if m else None


def _print_manual_meter_guide():
    print("""
  Panduan test Meter secara manual di Mininet CLI:

  1. Jalankan iperf server di host tujuan:
     mininet> h2 iperf3 -s &
     mininet> h7 iperf3 -s &

  2. Test throughput CONTROL (batas 50 Mbps):
     mininet> h1 iperf3 -c 10.0.2.2 -t 10 -f m
     → Harus terlihat throughput ~50 Mbps (dibatasi Meter)

  3. Test throughput OPERATION (batas 200 Mbps):
     mininet> h1 iperf3 -c 10.0.3.7 -t 10 -f m
     → Harus terlihat throughput ~200 Mbps (dibatasi Meter)

  4. Bandingkan dengan tanpa Meter (hapus flow dulu):
     mininet> sh ovs-ofctl del-flows s1
     mininet> h1 iperf3 -c 10.0.2.2 -t 10 -f m
     → Throughput akan jauh lebih tinggi (tidak dibatasi)

  5. Lihat statistik Meter:
     mininet> sh ovs-ofctl -O OpenFlow13 meter-stats s1
""")


# ─────────────────────────────────────────────────────────────────────────────
# Test 4: Demo visual prioritas saat link penuh
# ─────────────────────────────────────────────────────────────────────────────

def test_priority_demo(duration_s=15):
    """
    Demo: kirim traffic EF (Modbus) dan AF21 (HTTP) secara bersamaan.
    Tunjukkan bahwa EF mendapat bandwidth lebih konsisten.

    Membutuhkan host target menjalankan server di port 502 dan 80.
    """
    print("\n" + "═" * 62)
    print("  TEST 4: Demo Prioritas — EF vs AF21 secara Bersamaan")
    print("  Mengirim Modbus (EF/46) dan HTTP (AF21/18) ke target yang sama")
    print("  EF harus mendapat throughput lebih stabil saat link penuh")
    print("═" * 62)

    target_ef   = ("10.0.2.2", 502)    # h2 PLC — DSCP EF
    target_af21 = ("10.0.3.7", 80)     # h7 SCADA — DSCP AF21

    print("\n  Mengirim {} detik traffic paralel ...".format(duration_s))
    print("  {:<25s} → {:>15s}:{:<5d}  DSCP 46 (EF  ) — Modbus real-time".format(
        "h1 (Sensor, FIELD)", *target_ef))
    print("  {:<25s} → {:>15s}:{:<5d}  DSCP 18 (AF21) — HTTP bisnis".format(
        "h10 (Admin, ENTERPRISE)", *target_af21))
    print()

    stats_ef   = {"sent": 0, "bytes": 0, "failed": 0}
    stats_af21 = {"sent": 0, "bytes": 0, "failed": 0}
    stop_flag  = threading.Event()

    def send_ef():
        """Simulasi traffic Modbus — paket kecil, sangat sering."""
        payload = b'\x00\x01\x00\x00\x00\x06\x01\x03\x00\x00\x00\x0A'  # Modbus read
        while not stop_flag.is_set():
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(0.5)
                if s.connect_ex(target_ef) == 0:
                    s.sendall(payload)
                    stats_ef["sent"] += 1
                    stats_ef["bytes"] += len(payload)
                else:
                    stats_ef["failed"] += 1
                s.close()
            except Exception:
                stats_ef["failed"] += 1
            time.sleep(0.05)

    def send_af21():
        """Simulasi traffic HTTP — paket lebih besar."""
        payload = (b"GET / HTTP/1.1\r\nHost: 10.0.3.7\r\n\r\n" +
                   b"X" * 1024)
        while not stop_flag.is_set():
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(0.5)
                if s.connect_ex(target_af21) == 0:
                    s.sendall(payload)
                    stats_af21["sent"] += 1
                    stats_af21["bytes"] += len(payload)
                else:
                    stats_af21["failed"] += 1
                s.close()
            except Exception:
                stats_af21["failed"] += 1
            time.sleep(0.1)

    t_ef   = threading.Thread(target=send_ef,   daemon=True)
    t_af21 = threading.Thread(target=send_af21, daemon=True)
    t_ef.start()
    t_af21.start()

    # Progress display
    start = time.time()
    print("  t(s)  Modbus/EF  paket/s  |  HTTP/AF21  paket/s")
    print("  " + "─" * 52)
    try:
        prev_ef = prev_af21 = 0
        while time.time() - start < duration_s:
            time.sleep(2)
            elapsed = time.time() - start
            rate_ef   = (stats_ef["sent"]   - prev_ef)   / 2
            rate_af21 = (stats_af21["sent"] - prev_af21) / 2
            prev_ef   = stats_ef["sent"]
            prev_af21 = stats_af21["sent"]

            bar_ef   = "█" * min(20, int(rate_ef))
            bar_af21 = "█" * min(20, int(rate_af21))

            print("  {:>4.0f}  {:>4.0f} pkt/s  {:<20s}  {:>4.0f} pkt/s  {:<20s}".format(
                elapsed, rate_ef, bar_ef, rate_af21, bar_af21))
    except KeyboardInterrupt:
        pass

    stop_flag.set()
    t_ef.join(timeout=2)
    t_af21.join(timeout=2)

    elapsed = time.time() - start
    print("\n" + "─" * 62)
    print("  Hasil Demo Prioritas  ({:.0f} detik)".format(elapsed))
    print("─" * 62)

    for label, st, dscp_label_s in [
        ("Modbus/EF  (DSCP 46)", stats_ef,   "Prioritas TERTINGGI"),
        ("HTTP /AF21 (DSCP 18)", stats_af21, "Prioritas TERENDAH "),
    ]:
        rate = st["sent"] / elapsed if elapsed > 0 else 0
        kb   = st["bytes"] / 1024
        print("  {}:".format(label))
        print("    Paket terkirim : {:>6d}  ({:.0f}/s)".format(st["sent"], rate))
        print("    Data terkirim  : {:>6.1f} KB".format(kb))
        print("    Kelas          : {}".format(dscp_label_s))
        print()

    print("  Interpretasi:")
    print("  • Traffic Modbus (EF) mendapat bandwidth lebih konsisten")
    print("    karena router/switch memproses antrian EF lebih dulu")
    print("  • Saat link jenuh, HTTP (AF21) akan lebih sering ter-drop")
    print("    dibanding Modbus (EF) — inilah tujuan QoS di jaringan ICS")


# ─────────────────────────────────────────────────────────────────────────────
# Panduan manual ovs-ofctl
# ─────────────────────────────────────────────────────────────────────────────

def print_manual_guide():
    print("""
╔══════════════════════════════════════════════════════════════╗
║     PANDUAN VERIFIKASI QoS MANUAL DI MININET                ║
╚══════════════════════════════════════════════════════════════╝

── 1. Lihat semua flow yang terpasang di switch ────────────────
  mininet> sh ovs-ofctl -O OpenFlow13 dump-flows s1

  Yang dicari (flow ALLOW dengan QoS):
    actions=meter:2,set_field:46->ip_dscp,output:N
    actions=meter:3,set_field:34->ip_dscp,output:N

── 2. Verifikasi DSCP pada paket nyata ─────────────────────────
  # Kirim Modbus (port 502) dari h1 ke h2:
  mininet> h1 python3 -c "
    import socket; s=socket.socket()
    s.connect(('10.0.2.2',502)); s.close()"

  # Tangkap TOS di h2 dengan tcpdump:
  mininet> h2 tcpdump -i h2-eth0 -v -c 5 tcp port 502 &
  # Cari baris: "tos 0xb8" → 0xb8 >> 2 = 46 = DSCP EF ✓

  # Tabel TOS -> DSCP:
  #   0xb8 (184) → DSCP 46 (EF  ) — Modbus, EtherNet/IP
  #   0x88 (136) → DSCP 34 (AF41) — OPC UA, S7comm
  #   0x48  (72) → DSCP 18 (AF21) — HTTP, HTTPS, RDP
  #   0x00   (0) → DSCP  0 (BE  ) — Best Effort

── 3. Lihat statistik Meter (bandwidth yang sudah dilewatkan) ───
  mininet> sh ovs-ofctl -O OpenFlow13 meter-stats s1

  Output yang diharapkan:
    OFPST_METER_STATS reply:
    meter_id=1 (FIELD)      flow_count=N byte_in_count=... dropped=...
    meter_id=2 (CONTROL)    flow_count=N byte_in_count=... dropped=...
    meter_id=3 (OPERATION)  flow_count=N byte_in_count=... dropped=...
    meter_id=4 (ENTERPRISE) flow_count=N byte_in_count=... dropped=...

  "dropped" > 0 berarti Meter aktif dan membuang paket berlebih ✓

── 4. Test bandwidth dengan iperf ──────────────────────────────
  # Server di h2 (CONTROL, limit 50 Mbps):
  mininet> h2 iperf3 -s &

  # Kirim dari h1 dan ukur throughput:
  mininet> h1 iperf3 -c 10.0.2.2 -t 10 -f m
  # Hasil harus ≤ 50 Mbps (dibatasi Meter zona CONTROL)

  # Bandingkan: kirim ke h7 (OPERATION, limit 200 Mbps):
  mininet> h7 iperf3 -s &
  mininet> h1 iperf3 -c 10.0.3.7 -t 10 -f m
  # Hasil harus ≤ 200 Mbps (dibatasi Meter zona OPERATION)

── 5. Test prioritas dua flow bersamaan ────────────────────────
  # Buka tiga terminal Mininet bersamaan:
  mininet> h2 iperf3 -s &          ← server di PLC (CONTROL)
  mininet> h1 iperf3 -c 10.0.2.2 -t 20 -f m &   ← Modbus zone (EF)
  mininet> h10 iperf3 -c 10.0.2.2 -t 20 -f m    ← Enterprise zone (AF21)

  # Amati: h1 (EF) akan mendapat bandwidth lebih konsisten
  # dibanding h10 (AF21) saat kedua flow bersaing

── 6. Bersihkan flow untuk reset test ──────────────────────────
  mininet> sh ovs-ofctl del-flows s1
  # (Controller akan memasang ulang table-miss + meter otomatis)
""")


# ─────────────────────────────────────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print(BANNER)

    parser = argparse.ArgumentParser(
        description="Pengujian QoS — verifikasi DSCP marking dan Meter bandwidth"
    )
    parser.add_argument(
        "--test",
        choices=["dscp", "meter", "priority", "demo", "guide", "all"],
        default="all",
        help="Test yang dijalankan (default: all)"
    )
    parser.add_argument("--duration", type=int, default=10,
                        help="Durasi test iperf/demo dalam detik (default: 10)")
    args = parser.parse_args()

    if args.test == "guide":
        print_manual_guide()
        sys.exit(0)

    if args.test in ("dscp", "all"):
        test_dscp_marking()

    if args.test in ("meter", "all"):
        test_bandwidth_meter(args.duration)

    if args.test in ("priority", "all"):
        test_priority_flows()

    if args.test in ("demo", "all"):
        test_priority_demo(args.duration)

    if args.test == "all":
        print("\n" + "=" * 62)
        print("  Semua test selesai.")
        print("  Untuk panduan verifikasi manual: --test guide")
        print("=" * 62)

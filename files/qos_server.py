#!/usr/bin/env python3
"""
qos_server.py
-------------
Server penerima traffic untuk pengujian QoS.
Jalankan di host tujuan sebelum qos_test.py dikirim dari sumber.

Mendukung:
  - TCP server (untuk tes Modbus port 502, OPC UA 4840, HTTP 80, RDP 3389)
  - UDP server (untuk tes UDP flooding & metering)
  - Mode sniff DSCP — baca nilai TOS/DSCP dari setiap paket yang masuk

Cara pakai (dari Mininet CLI):
  # Server TCP multi-port di h2 (PLC):
  mininet> h2 python3 qos_server.py --mode tcp --ports 502 4840 80

  # Server UDP di h7 (SCADA):
  mininet> h7 python3 qos_server.py --mode udp --port 4840

  # Sniff DSCP langsung di interface (butuh root):
  mininet> h2 python3 qos_server.py --mode sniff --iface h2-eth0
"""

import argparse
import socket
import threading
import time
import sys
import struct

BANNER = """
╔══════════════════════════════════════════════════════════╗
║             QoS Test Server — Traffic Receiver          ║
╚══════════════════════════════════════════════════════════╝
"""

# ── DSCP decoder ─────────────────────────────────────────────────────────────

DSCP_LABELS = {
    46: "EF   (Expedited Forwarding — real-time)",
    34: "AF41 (Assured Forwarding 4.1 — delay-sensitive)",
    18: "AF21 (Assured Forwarding 2.1 — bisnis)",
     0: "BE   (Best Effort — default)",
}

def dscp_label(dscp_val):
    return DSCP_LABELS.get(dscp_val,
           "DSCP {:2d} (kelas tidak dikenal)".format(dscp_val))

def tos_to_dscp(tos_byte):
    """Konversi byte TOS ke nilai DSCP (6 bit MSB dari field TOS)."""
    return (tos_byte >> 2) & 0x3F


# ── TCP Server ────────────────────────────────────────────────────────────────

class TCPServer(threading.Thread):
    """TCP server satu port — catat koneksi masuk dan ukuran data."""

    def __init__(self, port, label=""):
        super().__init__(daemon=True)
        self.port  = port
        self.label = label or "port {}".format(port)
        self.count = 0

    def run(self):
        try:
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("0.0.0.0", self.port))
            srv.listen(50)
            print("  [TCP] Mendengarkan {}  ({})".format(self.port, self.label))
            while True:
                conn, addr = srv.accept()
                self.count += 1
                data = b""
                try:
                    while True:
                        chunk = conn.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                except Exception:
                    pass
                conn.close()
                print("  [TCP:{:<5d}] Koneksi #{:4d} dari {:>15s} | "
                      "{:>6d} bytes diterima | {}".format(
                          self.port, self.count,
                          "{}:{}".format(*addr),
                          len(data), self.label))
        except Exception as e:
            print("  [TCP:{}] ERROR: {}".format(self.port, e))


# ── UDP Server ────────────────────────────────────────────────────────────────

class UDPServer(threading.Thread):
    """UDP server — catat paket masuk dan laju penerimaan."""

    def __init__(self, port, label=""):
        super().__init__(daemon=True)
        self.port   = port
        self.label  = label or "port {}".format(port)
        self.count  = 0
        self.bytes  = 0
        self._start = time.time()

    def run(self):
        try:
            srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("0.0.0.0", self.port))
            print("  [UDP] Mendengarkan {}  ({})".format(self.port, self.label))
            while True:
                data, addr = srv.recvfrom(65535)
                self.count += 1
                self.bytes += len(data)
                elapsed = time.time() - self._start
                rate_pps = self.count / elapsed
                rate_bps = self.bytes * 8 / elapsed / 1000
                if self.count % 100 == 0:
                    print("  [UDP:{:<5d}] {:>6d} paket | {:>8.0f} pkt/s | "
                          "{:>8.1f} Kbps | dari {}:{}".format(
                              self.port, self.count, rate_pps, rate_bps,
                              *addr))
        except Exception as e:
            print("  [UDP:{}] ERROR: {}".format(self.port, e))


# ── DSCP Sniffer ──────────────────────────────────────────────────────────────

def run_sniff(iface):
    """
    Tangkap paket raw dan baca nilai DSCP dari header IP.
    Perlu hak akses root (raw socket).
    Mengelompokkan paket per nilai DSCP untuk menunjukkan distribusi traffic.
    """
    print("\n  [Sniff] Menangkap paket di interface: {}".format(iface))
    print("  [Sniff] Tekan Ctrl+C untuk berhenti dan lihat ringkasan\n")

    try:
        sock = socket.socket(
            socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
        sock.bind((iface, 0))
    except PermissionError:
        print("  [ERROR] Sniff memerlukan root. Jalankan dengan sudo.")
        sys.exit(1)
    except OSError as e:
        print("  [ERROR] Interface '{}' tidak ditemukan: {}".format(iface, e))
        sys.exit(1)

    # Statistik per DSCP
    dscp_stats = {}   # dscp_val -> {"count": N, "bytes": B, "src_set": set}
    total_pkts = 0
    start_time = time.time()

    print("  {:<6s} {:<7s} {:<18s} {:<18s} {:>8s} {}".format(
        "#", "DSCP", "SRC IP", "DST IP", "SIZE", "Kelas"))
    print("  " + "─" * 72)

    try:
        while True:
            raw, _ = sock.recvfrom(65535)

            # Skip ethernet header (14 bytes)
            if len(raw) < 14 + 20:
                continue
            ip_hdr = raw[14:34]

            try:
                ihl     = (ip_hdr[0] & 0x0F) * 4
                tos     = ip_hdr[1]
                length  = struct.unpack("!H", ip_hdr[2:4])[0]
                proto   = ip_hdr[9]
                src_ip  = socket.inet_ntoa(ip_hdr[12:16])
                dst_ip  = socket.inet_ntoa(ip_hdr[16:20])
            except Exception:
                continue

            dscp = tos_to_dscp(tos)
            total_pkts += 1

            if dscp not in dscp_stats:
                dscp_stats[dscp] = {"count": 0, "bytes": 0, "src_set": set()}
            dscp_stats[dscp]["count"] += 1
            dscp_stats[dscp]["bytes"] += length
            dscp_stats[dscp]["src_set"].add(src_ip)

            label = dscp_label(dscp)
            print("  {:>5d}  {:>2d}/{:<3s}  {:>15s}  {:>15s}  {:>6d}B  {}".format(
                total_pkts,
                dscp,
                "EF" if dscp == 46 else
                "A41" if dscp == 34 else
                "A21" if dscp == 18 else "BE ",
                src_ip, dst_ip, length, label,
            ))

    except KeyboardInterrupt:
        pass

    # Ringkasan
    elapsed = time.time() - start_time
    print("\n" + "=" * 62)
    print("  Ringkasan DSCP Sniffer  ({:.1f} detik)".format(elapsed))
    print("=" * 62)
    print("  {:<6s} {:<28s} {:>8s} {:>12s} {:>8s}".format(
        "DSCP", "Kelas", "Paket", "Total Bytes", "% Traffic"))
    print("  " + "─" * 66)
    for dscp_val in sorted(dscp_stats.keys(), reverse=True):
        st   = dscp_stats[dscp_val]
        pct  = st["count"] / total_pkts * 100 if total_pkts > 0 else 0
        bar  = "█" * int(pct / 5)
        print("  {:>2d}/{:<3s}  {:<28s} {:>8d} {:>12d}B {:>6.1f}%  {}".format(
            dscp_val,
            "EF  " if dscp_val == 46 else
            "AF41" if dscp_val == 34 else
            "AF21" if dscp_val == 18 else "BE  ",
            dscp_label(dscp_val)[:27],
            st["count"], st["bytes"], pct, bar,
        ))
    print("  " + "─" * 66)
    print("  Total: {} paket dari {} sumber unik".format(
        total_pkts, len({ip for st in dscp_stats.values()
                         for ip in st["src_set"]})))
    print("=" * 62)


# ── Main ──────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print(BANNER)

    parser = argparse.ArgumentParser(
        description="QoS Test Server — penerima traffic pengujian QoS"
    )
    parser.add_argument("--mode",  choices=["tcp", "udp", "both", "sniff"],
                        default="both",
                        help="Mode server: tcp, udp, both, atau sniff (default: both)")
    parser.add_argument("--ports", type=int, nargs="+",
                        default=[502, 4840, 80, 3389, 22],
                        help="Port TCP yang didengarkan (default: 502 4840 80 3389 22)")
    parser.add_argument("--port",  type=int, default=4840,
                        help="Port UDP tunggal (default: 4840)")
    parser.add_argument("--iface", default="eth0",
                        help="Interface untuk mode sniff (default: eth0)")
    args = parser.parse_args()

    if args.mode == "sniff":
        run_sniff(args.iface)
        sys.exit(0)

    PORT_LABELS = {
        502:  "Modbus/TCP",
        4840: "OPC UA",
        80:   "HTTP",
        443:  "HTTPS",
        3389: "RDP",
        22:   "SSH",
        23:   "Telnet",
        102:  "S7comm",
    }

    threads = []

    if args.mode in ("tcp", "both"):
        for p in args.ports:
            t = TCPServer(p, PORT_LABELS.get(p, ""))
            t.start()
            threads.append(t)

    if args.mode in ("udp", "both"):
        t = UDPServer(args.port, PORT_LABELS.get(args.port, ""))
        t.start()
        threads.append(t)

    print("\n  Server aktif. Tekan Ctrl+C untuk berhenti.\n")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n  [Server] Berhenti.")

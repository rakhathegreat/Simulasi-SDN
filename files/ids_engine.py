"""
ids_engine.py
-------------
Intrusion Detection System (IDS) untuk jaringan ICS Purdue Model.

Mendeteksi tiga kategori serangan:
  1. DDoS    — SYN Flood, UDP Flood, ICMP Flood, Volume Flood
  2. Scan    — Horizontal, Vertical, Slow Port Scan
  3. Botnet  — C2 Beaconing, Lateral Movement, Brute Force

Standar logging:
  Format  : [IDS] AKSI | JENIS_SERANGAN | SRC -> DST | Deskripsi | Detail
  Level   : WARNING (suspicious/soft), CRITICAL (attack confirmed/hard block)
  Aksi    : ALERT, BLOCK, ESCALATE
"""

import time
import math
from collections import defaultdict, deque

from zone_classifier import classify_zone

# ─────────────────────────────────────────────────────────────────────────────
# Threshold konfigurasi
# ─────────────────────────────────────────────────────────────────────────────

DDOS_SYN_RATE_THRESHOLD    = 100
DDOS_UDP_RATE_THRESHOLD    = 500
DDOS_ICMP_RATE_THRESHOLD   = 200
DDOS_BYTES_RATE_THRESHOLD  = 50_000_000
DDOS_WINDOW_SECONDS        = 5

SCAN_UNIQUE_PORTS_THRESHOLD = 15
SCAN_UNIQUE_HOSTS_THRESHOLD = 10
SCAN_WINDOW_SECONDS         = 30
SCAN_SLOW_WINDOW_SECONDS    = 300
SCAN_SLOW_PORT_THRESHOLD    = 30

BOTNET_BEACON_MIN_INTERVAL  = 10
BOTNET_BEACON_MAX_INTERVAL  = 3600
BOTNET_BEACON_JITTER_MAX    = 0.15
BOTNET_BEACON_MIN_COUNT     = 5
BOTNET_LATERAL_HOSTS_THRESH = 8
BOTNET_LATERAL_WINDOW       = 120
BOTNET_BRUTE_ATTEMPTS       = 20
BOTNET_BRUTE_WINDOW         = 60

BRUTE_FORCE_PORTS = {22, 23, 3389, 5900, 21, 5985}
BRUTE_PORT_NAME   = {
    21: "FTP", 22: "SSH", 23: "Telnet",
    3389: "RDP", 5900: "VNC", 5985: "WinRM",
}

SEV_INFO     = "INFO"
SEV_WARNING  = "WARNING"
SEV_CRITICAL = "CRITICAL"

# ─────────────────────────────────────────────────────────────────────────────
# Kamus deskripsi dan rekomendasi per jenis serangan
# ─────────────────────────────────────────────────────────────────────────────

ATTACK_DESCRIPTION = {
    "DDOS_SYN_FLOOD":
        "TCP SYN Flood — banjir paket SYN tanpa melengkapi handshake "
        "untuk menghabiskan connection-state table pada host target",
    "DDOS_UDP_FLOOD":
        "UDP Flood — banjir paket UDP tanpa handshake ke satu tujuan "
        "untuk menghabiskan bandwidth dan CPU target",
    "DDOS_ICMP_FLOOD":
        "ICMP Ping Flood — banjir Echo Request untuk menghabiskan "
        "bandwidth jaringan dan CPU host target",
    "DDOS_VOLUME_FLOOD":
        "DDoS Volumetrik — laju byte sangat tinggi dari satu sumber "
        "ke satu tujuan, bertujuan menyumbat antrian switch/router",
    "PORTSCAN_HORIZONTAL":
        "Horizontal Port Scan — pemetaan port terbuka pada satu host "
        "target, fase reconnaissance pra-eksploitasi",
    "PORTSCAN_VERTICAL":
        "Vertical/Network Scan — pemetaan host aktif di seluruh subnet, "
        "bertujuan menemukan target potensial",
    "PORTSCAN_SLOW":
        "Slow/Stealth Scan — scan lambat untuk menghindari deteksi "
        "berbasis rate; indikasi aktor yang sabar dan terencana",
    "BOTNET_C2_BEACONING":
        "C2 Beaconing — heartbeat sangat periodik ke IP eksternal, "
        "indikasi host sudah terkompromi dan terhubung ke C&C server",
    "BOTNET_LATERAL_MOVEMENT":
        "Lateral Movement — host internal mengunjungi banyak host ICS "
        "dalam waktu singkat; penyebaran aktif pasca-kompromi",
    "BOTNET_BRUTE_FORCE":
        "Credential Brute Force — percobaan login massal ke layanan "
        "autentikasi; bertujuan mendapatkan akses tidak sah",
}

ATTACK_RECOMMENDATION = {
    "DDOS_SYN_FLOOD":
        "Blokir IP sumber | Aktifkan SYN cookie di target | "
        "Terapkan rate-limit TCP SYN di switch upstream",
    "DDOS_UDP_FLOOD":
        "Blokir IP sumber | Terapkan rate-limit UDP di switch | "
        "Verifikasi Meter QoS zona yang terdampak",
    "DDOS_ICMP_FLOOD":
        "Monitor dan catat | Pertimbangkan blokir ICMP dari Enterprise "
        "ke zona operasional jika berlanjut",
    "DDOS_VOLUME_FLOOD":
        "Blokir IP sumber | Periksa statistik Meter QoS zona | "
        "Koordinasi dengan upstream provider jika reflective attack",
    "PORTSCAN_HORIZONTAL":
        "Catat untuk analisis | Eskalasi otomatis jika scan berlanjut | "
        "Audit apakah ada layanan yang seharusnya tidak terbuka",
    "PORTSCAN_VERTICAL":
        "Catat untuk analisis | Isolasi subnet jika scan masif | "
        "Identifikasi apakah scanner adalah host internal atau eksternal",
    "PORTSCAN_SLOW":
        "Catat — kemungkinan fase reconnaissance pra-serangan | "
        "Perketat monitoring host yang sama dalam 24 jam ke depan",
    "BOTNET_C2_BEACONING":
        "ISOLASI HOST SEGERA | Audit proses yang berjalan di host | "
        "Lakukan forensik jaringan | Notifikasi tim keamanan ICS",
    "BOTNET_LATERAL_MOVEMENT":
        "ISOLASI HOST SEGERA | Periksa semua host yang dikunjungi | "
        "Cek integritas konfigurasi PLC/HMI/SCADA | Notifikasi SOC",
    "BOTNET_BRUTE_FORCE":
        "Blokir IP sumber | Audit log autentikasi di host target | "
        "Pertimbangkan multi-factor authentication jika belum ada",
}


# ─────────────────────────────────────────────────────────────────────────────
# Alert
# ─────────────────────────────────────────────────────────────────────────────

class Alert(object):
    """Representasi satu kejadian deteksi ancaman."""

    def __init__(self, threat_type, src_ip, dst_ip, severity, details):
        self.threat_type = threat_type
        self.src_ip      = src_ip
        self.dst_ip      = dst_ip
        self.severity    = severity
        self.details     = details
        self.timestamp   = time.time()
        self.count       = 1

    def __repr__(self):
        return "[IDS][{sev}][{t}] {s} -> {d} | {det}".format(
            sev=self.severity, t=self.threat_type,
            s=self.src_ip, d=self.dst_ip, det=self.details,
        )


# ─────────────────────────────────────────────────────────────────────────────
# AlertManager
# ─────────────────────────────────────────────────────────────────────────────

class AlertManager(object):

    DEDUP_WINDOW    = 30
    ESCALATE_COUNT  = 3
    MAX_ALERT_STORE = 1000

    def __init__(self, logger):
        self.logger   = logger
        self._store   = {}
        self._history = deque(maxlen=self.MAX_ALERT_STORE)
        self._blocked = set()

    def add(self, alert):
        key = (alert.threat_type, alert.src_ip, alert.dst_ip)
        now = time.time()

        if key in self._store:
            existing = self._store[key]
            if (now - existing.timestamp) <= self.DEDUP_WINDOW:
                existing.count += 1
                if (existing.count >= self.ESCALATE_COUNT
                        and existing.severity != SEV_CRITICAL):
                    existing.severity  = SEV_CRITICAL
                    existing.timestamp = now
                    desc = ATTACK_DESCRIPTION.get(existing.threat_type, "-")
                    self.logger.warning(
                        "[IDS] ESCALATE | %s | %s -> %s | "
                        "Deskripsi: %s | "
                        "Terdeteksi %d kali dalam %ds — dinaikkan ke CRITICAL",
                        existing.threat_type,
                        alert.src_ip, alert.dst_ip,
                        desc,
                        existing.count, self.DEDUP_WINDOW,
                    )
                    return existing, True
                return existing, False
            del self._store[key]

        self._store[key] = alert
        self._history.append(alert)
        return alert, True

    def is_blocked(self, ip):
        return ip in self._blocked

    def mark_blocked(self, ip):
        self._blocked.add(ip)

    def get_recent(self, seconds=60):
        cutoff = time.time() - seconds
        return [a for a in self._history if a.timestamp >= cutoff]

    def get_stats(self):
        recent  = self.get_recent(300)
        by_type = defaultdict(int)
        by_sev  = defaultdict(int)
        for a in recent:
            by_type[a.threat_type] += a.count
            by_sev[a.severity]     += a.count
        return {
            "total_5min":  sum(a.count for a in recent),
            "by_type":     dict(by_type),
            "by_severity": dict(by_sev),
            "blocked_ips": len(self._blocked),
        }


# ─────────────────────────────────────────────────────────────────────────────
# DDoS Detector
# ─────────────────────────────────────────────────────────────────────────────

class DDoSDetector(object):

    def __init__(self):
        self._syn_ts  = defaultdict(deque)
        self._udp_ts  = defaultdict(deque)
        self._icmp_ts = defaultdict(deque)
        self._byte_ts = defaultdict(deque)

    def inspect(self, src_ip, dst_ip, ip_proto, dst_port,
                flags_syn=False, pkt_size=64):
        now = time.time()
        w   = DDOS_WINDOW_SECONDS

        if ip_proto == 6 and flags_syn:
            dq = self._syn_ts[src_ip]
            dq.append(now)
            self._trim(dq, now, w)
            rate = len(dq) / w
            if rate >= DDOS_SYN_RATE_THRESHOLD:
                return Alert("DDOS_SYN_FLOOD", src_ip, dst_ip, SEV_CRITICAL, {
                    "syn_per_sec": round(rate, 1),
                    "threshold":   DDOS_SYN_RATE_THRESHOLD,
                    "window_s":    w,
                })

        if ip_proto == 17:
            dq = self._udp_ts[(src_ip, dst_ip)]
            dq.append(now)
            self._trim(dq, now, w)
            rate = len(dq) / w
            if rate >= DDOS_UDP_RATE_THRESHOLD:
                return Alert("DDOS_UDP_FLOOD", src_ip, dst_ip, SEV_CRITICAL, {
                    "pkt_per_sec": round(rate, 1),
                    "threshold":   DDOS_UDP_RATE_THRESHOLD,
                    "dst_port":    dst_port,
                    "window_s":    w,
                })

        if ip_proto == 1:
            dq = self._icmp_ts[src_ip]
            dq.append(now)
            self._trim(dq, now, w)
            rate = len(dq) / w
            if rate >= DDOS_ICMP_RATE_THRESHOLD:
                return Alert("DDOS_ICMP_FLOOD", src_ip, dst_ip, SEV_WARNING, {
                    "pkt_per_sec": round(rate, 1),
                    "threshold":   DDOS_ICMP_RATE_THRESHOLD,
                    "window_s":    w,
                })

        dq = self._byte_ts[dst_ip]
        dq.append((now, pkt_size))
        self._trim_bytes(dq, now, w)
        byte_rate = sum(b for _, b in dq) / w
        if byte_rate >= DDOS_BYTES_RATE_THRESHOLD:
            return Alert("DDOS_VOLUME_FLOOD", src_ip, dst_ip, SEV_CRITICAL, {
                "mbps":            round(byte_rate / 1e6, 2),
                "threshold_mbps":  DDOS_BYTES_RATE_THRESHOLD / 1e6,
                "window_s":        w,
            })

        return None

    @staticmethod
    def _trim(dq, now, window):
        cutoff = now - window
        while dq and dq[0] < cutoff:
            dq.popleft()

    @staticmethod
    def _trim_bytes(dq, now, window):
        cutoff = now - window
        while dq and dq[0][0] < cutoff:
            dq.popleft()


# ─────────────────────────────────────────────────────────────────────────────
# Port Scan Detector
# ─────────────────────────────────────────────────────────────────────────────

class PortScanDetector(object):

    def __init__(self):
        self._h_ports = defaultdict(lambda: {"ports": set(), "ts": deque()})
        self._v_hosts = defaultdict(lambda: {"hosts": set(), "ts": deque()})
        self._slow    = defaultdict(deque)

    def inspect(self, src_ip, dst_ip, dst_port):
        if dst_port is None:
            return None

        now      = time.time()
        src_zone = classify_zone(src_ip)
        key      = (src_ip, dst_ip)

        # Horizontal
        hd = self._h_ports[key]
        hd["ts"].append(now)
        hd["ports"].add(dst_port)
        self._trim_ts(hd["ts"], now, SCAN_WINDOW_SECONDS)
        if hd["ts"] and (now - hd["ts"][0]) > SCAN_WINDOW_SECONDS:
            hd["ports"].clear()
        if len(hd["ports"]) >= SCAN_UNIQUE_PORTS_THRESHOLD:
            n = len(hd["ports"])
            hd["ports"].clear()
            return Alert("PORTSCAN_HORIZONTAL", src_ip, dst_ip, SEV_WARNING, {
                "unique_ports": n,
                "threshold":    SCAN_UNIQUE_PORTS_THRESHOLD,
                "window_s":     SCAN_WINDOW_SECONDS,
                "last_port":    dst_port,
                "src_zone":     src_zone,
            })

        # Vertical
        vd = self._v_hosts[src_ip]
        vd["ts"].append(now)
        vd["hosts"].add(dst_ip)
        self._trim_ts(vd["ts"], now, SCAN_WINDOW_SECONDS)
        if len(vd["hosts"]) >= SCAN_UNIQUE_HOSTS_THRESHOLD:
            n = len(vd["hosts"])
            vd["hosts"].clear()
            return Alert("PORTSCAN_VERTICAL", src_ip, dst_ip, SEV_WARNING, {
                "unique_hosts": n,
                "threshold":    SCAN_UNIQUE_HOSTS_THRESHOLD,
                "window_s":     SCAN_WINDOW_SECONDS,
                "src_zone":     src_zone,
            })

        # Slow
        sd = self._slow[key]
        sd.append((now, dst_port))
        self._trim_slow(sd, now)
        unique_slow = len(set(p for _, p in sd))
        if unique_slow >= SCAN_SLOW_PORT_THRESHOLD:
            sd.clear()
            return Alert("PORTSCAN_SLOW", src_ip, dst_ip, SEV_WARNING, {
                "unique_ports": unique_slow,
                "threshold":    SCAN_SLOW_PORT_THRESHOLD,
                "window_s":     SCAN_SLOW_WINDOW_SECONDS,
                "src_zone":     src_zone,
            })

        return None

    @staticmethod
    def _trim_ts(dq, now, window):
        cutoff = now - window
        while dq and dq[0] < cutoff:
            dq.popleft()

    @staticmethod
    def _trim_slow(dq, now):
        cutoff = now - SCAN_SLOW_WINDOW_SECONDS
        while dq and dq[0][0] < cutoff:
            dq.popleft()


# ─────────────────────────────────────────────────────────────────────────────
# Botnet Detector
# ─────────────────────────────────────────────────────────────────────────────

class BotnetDetector(object):

    def __init__(self):
        self._beacon_ts = defaultdict(lambda: defaultdict(deque))
        self._lateral   = defaultdict(lambda: {"hosts": set(), "ts": deque()})
        self._brute_ts  = defaultdict(deque)

    def inspect(self, src_ip, dst_ip, ip_proto, dst_port):
        now      = time.time()
        src_zone = classify_zone(src_ip)
        dst_zone = classify_zone(dst_ip)

        # C2 Beaconing
        if self._is_external(dst_ip):
            dq = self._beacon_ts[src_ip][dst_ip]
            dq.append(now)
            while len(dq) > 60:
                dq.popleft()
            alert = self._check_beaconing(src_ip, dst_ip, dq, src_zone)
            if alert:
                return alert

        # Lateral Movement
        if dst_zone != "UNKNOWN" and src_zone != "UNKNOWN":
            ld = self._lateral[src_ip]
            ld["ts"].append(now)
            ld["hosts"].add(dst_ip)
            self._trim_ts(ld["ts"], now, BOTNET_LATERAL_WINDOW)
            if len(ld["hosts"]) >= BOTNET_LATERAL_HOSTS_THRESH:
                n = len(ld["hosts"])
                ld["hosts"].clear()
                return Alert("BOTNET_LATERAL_MOVEMENT", src_ip, dst_ip, SEV_CRITICAL, {
                    "hosts_visited": n,
                    "threshold":     BOTNET_LATERAL_HOSTS_THRESH,
                    "window_s":      BOTNET_LATERAL_WINDOW,
                    "src_zone":      src_zone,
                })

        # Brute Force
        if dst_port in BRUTE_FORCE_PORTS:
            dq = self._brute_ts[(src_ip, dst_ip, dst_port)]
            dq.append(now)
            self._trim_ts(dq, now, BOTNET_BRUTE_WINDOW)
            if len(dq) >= BOTNET_BRUTE_ATTEMPTS:
                n       = len(dq)
                service = BRUTE_PORT_NAME.get(dst_port, str(dst_port))
                dq.clear()
                return Alert("BOTNET_BRUTE_FORCE", src_ip, dst_ip, SEV_CRITICAL, {
                    "service":    service,
                    "port":       dst_port,
                    "attempts":   n,
                    "threshold":  BOTNET_BRUTE_ATTEMPTS,
                    "window_s":   BOTNET_BRUTE_WINDOW,
                })

        return None

    def _check_beaconing(self, src_ip, dst_ip, dq, src_zone):
        if len(dq) < BOTNET_BEACON_MIN_COUNT:
            return None

        times     = list(dq)
        intervals = [times[i+1] - times[i] for i in range(len(times) - 1)]
        if not intervals:
            return None

        mean_int = sum(intervals) / len(intervals)
        if not (BOTNET_BEACON_MIN_INTERVAL <= mean_int <= BOTNET_BEACON_MAX_INTERVAL):
            return None

        std_dev = math.sqrt(
            sum((x - mean_int) ** 2 for x in intervals) / len(intervals)
        )
        cv = std_dev / mean_int if mean_int > 0 else 1.0

        if cv <= BOTNET_BEACON_JITTER_MAX:
            return Alert("BOTNET_C2_BEACONING", src_ip, dst_ip, SEV_CRITICAL, {
                "beacon_count":    len(dq),
                "interval_avg_s":  round(mean_int, 1),
                "cv":              round(cv, 4),
                "cv_threshold":    BOTNET_BEACON_JITTER_MAX,
                "src_zone":        src_zone,
            })
        return None

    @staticmethod
    def _is_external(ip):
        return not (ip.startswith("10.") or ip.startswith("172.16.")
                    or ip.startswith("172.17.") or ip.startswith("192.168."))

    @staticmethod
    def _trim_ts(dq, now, window):
        cutoff = now - window
        while dq and dq[0] < cutoff:
            dq.popleft()


# ─────────────────────────────────────────────────────────────────────────────
# IDSEngine — fasad utama
# ─────────────────────────────────────────────────────────────────────────────

class IDSEngine(object):

    def __init__(self, logger):
        self.logger    = logger
        self.alert_mgr = AlertManager(logger)
        self._ddos     = DDoSDetector()
        self._portscan = PortScanDetector()
        self._botnet   = BotnetDetector()

    def inspect(self, src_ip, dst_ip, ip_proto,
                dst_port=None, flags_syn=False, pkt_size=64):
        if src_ip == dst_ip:
            return None
        if dst_ip.startswith("224.") or dst_ip == "255.255.255.255":
            return None

        alert = self._ddos.inspect(
            src_ip, dst_ip, ip_proto, dst_port, flags_syn, pkt_size)
        if alert:
            return self._register(alert)

        if dst_port is not None:
            alert = self._portscan.inspect(src_ip, dst_ip, dst_port)
            if alert:
                return self._register(alert)

        alert = self._botnet.inspect(src_ip, dst_ip, ip_proto, dst_port)
        if alert:
            return self._register(alert)

        return None

    def handle_alert(self, alert, datapath, in_port, flow_mgr):
        """
        Catat dan tindaki alert sesuai severity.
        Return: "logged" | "soft_blocked" | "hard_blocked"
        """
        desc = ATTACK_DESCRIPTION.get(alert.threat_type, "Serangan tidak dikenal")
        rec  = ATTACK_RECOMMENDATION.get(alert.threat_type, "Tinjau manual")

        if alert.severity == SEV_INFO:
            self.logger.info(
                "[IDS] ALERT | %-26s | %s -> %s | "
                "Deskripsi: %s | Data: %s",
                alert.threat_type,
                alert.src_ip, alert.dst_ip,
                desc, alert.details,
            )
            return "logged"

        if alert.severity == SEV_WARNING:
            self.logger.warning(
                "[IDS] ALERT | %-26s | %s -> %s | "
                "Deskripsi: %s | "
                "Data: %s | "
                "Rekomendasi: %s",
                alert.threat_type,
                alert.src_ip, alert.dst_ip,
                desc, alert.details, rec,
            )
            return "soft_blocked"

        # CRITICAL
        if not self.alert_mgr.is_blocked(alert.src_ip):
            self.alert_mgr.mark_blocked(alert.src_ip)
            flow_mgr.install_drop_flow(
                datapath, in_port, alert.src_ip, alert.dst_ip)
            self.logger.critical(
                "[IDS] BLOCK  | %-26s | %s -> %s | "
                "Deskripsi: %s | "
                "Data: %s | "
                "Rekomendasi: %s | "
                "Status: Flow DROP dipasang ke switch",
                alert.threat_type,
                alert.src_ip, alert.dst_ip,
                desc, alert.details, rec,
            )
        else:
            self.logger.critical(
                "[IDS] BLOCK  | %-26s | %s -> %s | "
                "Deskripsi: %s | "
                "Status: IP sudah di-block sebelumnya — paket dibuang",
                alert.threat_type,
                alert.src_ip, alert.dst_ip,
                desc,
            )
        return "hard_blocked"

    def get_stats(self):
        return self.alert_mgr.get_stats()

    def _register(self, alert):
        registered, is_new = self.alert_mgr.add(alert)
        return registered if is_new else None


# ─────────────────────────────────────────────────────────────────────────────
# Startup summary
# ─────────────────────────────────────────────────────────────────────────────

def get_ids_summary():
    sep = "=" * 62
    return [
        sep,
        "  IDS — Threshold Konfigurasi",
        sep,
        "  [DDoS]",
        "    SYN Flood    >= {:>4}/s dari satu src   (window {}s)".format(
            DDOS_SYN_RATE_THRESHOLD,  DDOS_WINDOW_SECONDS),
        "    UDP Flood    >= {:>4}/s src->dst pair   (window {}s)".format(
            DDOS_UDP_RATE_THRESHOLD,  DDOS_WINDOW_SECONDS),
        "    ICMP Flood   >= {:>4}/s dari satu src   (window {}s)".format(
            DDOS_ICMP_RATE_THRESHOLD, DDOS_WINDOW_SECONDS),
        "    Vol. Flood   >= {:.0f} MB/s ke satu dst (window {}s)".format(
            DDOS_BYTES_RATE_THRESHOLD / 1e6, DDOS_WINDOW_SECONDS),
        "  [Port Scan]",
        "    Horizontal   >= {:>2} port unik ke satu host (window {}s)".format(
            SCAN_UNIQUE_PORTS_THRESHOLD, SCAN_WINDOW_SECONDS),
        "    Vertical     >= {:>2} host unik dari satu src (window {}s)".format(
            SCAN_UNIQUE_HOSTS_THRESHOLD, SCAN_WINDOW_SECONDS),
        "    Slow Scan    >= {:>2} port dalam {}s".format(
            SCAN_SLOW_PORT_THRESHOLD, SCAN_SLOW_WINDOW_SECONDS),
        "  [Botnet]",
        "    C2 Beaconing   CV <= {} koneksi periodik ke IP eksternal".format(
            BOTNET_BEACON_JITTER_MAX),
        "    Lateral Mv   >= {:>2} host internal baru dalam {}s".format(
            BOTNET_LATERAL_HOSTS_THRESH, BOTNET_LATERAL_WINDOW),
        "    Brute Force  >= {:>2} attempt ke port auth dalam {}s".format(
            BOTNET_BRUTE_ATTEMPTS, BOTNET_BRUTE_WINDOW),
        "    Port auth    : {}".format(
            "  ".join("{}/{}".format(p, BRUTE_PORT_NAME[p])
                      for p in sorted(BRUTE_FORCE_PORTS))),
        sep,
    ]

import time
import math
from collections import defaultdict, deque
 
from zone_classifier import classify_zone
 
# ─────────────────────────────────────────────────────────────────────────────
# Konstanta konfigurasi IDS
# ─────────────────────────────────────────────────────────────────────────────
 
# ── DDoS thresholds ──────────────────────────────────────────────────────────
DDOS_SYN_RATE_THRESHOLD    = 100   # SYN/detik dari satu src
DDOS_UDP_RATE_THRESHOLD    = 500   # UDP pkt/detik ke satu dst
DDOS_ICMP_RATE_THRESHOLD   = 200   # ICMP pkt/detik dari satu src
DDOS_BYTES_RATE_THRESHOLD  = 50_000_000  # 50 MB/s ke satu dst (bytes/detik)
DDOS_WINDOW_SECONDS        = 5     # window pengamatan DDoS (pendek, real-time)
 
# ── Port Scan thresholds ──────────────────────────────────────────────────────
SCAN_UNIQUE_PORTS_THRESHOLD = 15   # port berbeda ke dst yang sama dalam window
SCAN_UNIQUE_HOSTS_THRESHOLD = 10   # host berbeda yang di-probe dalam window
SCAN_WINDOW_SECONDS         = 30   # window pengamatan scanning
SCAN_SLOW_WINDOW_SECONDS    = 300  # window untuk slow scan (5 menit)
SCAN_SLOW_PORT_THRESHOLD    = 30   # port berbeda dalam window lambat
 
# ── Botnet thresholds ─────────────────────────────────────────────────────────
BOTNET_BEACON_MIN_INTERVAL   = 10   # detik minimum antar beacon (terlalu regular)
BOTNET_BEACON_MAX_INTERVAL   = 3600 # detik maksimum antar beacon
BOTNET_BEACON_JITTER_MAX     = 0.15 # max jitter relatif (15%) untuk deteksi periodik
BOTNET_BEACON_MIN_COUNT      = 5    # minimal berapa kali sebelum flag
BOTNET_LATERAL_HOSTS_THRESH  = 8    # host internal baru yang dikunjungi dalam window
BOTNET_LATERAL_WINDOW        = 120  # detik window lateral movement
BOTNET_BRUTE_ATTEMPTS        = 20   # koneksi ke port auth dalam window
BOTNET_BRUTE_WINDOW          = 60   # detik window brute force
BOTNET_EXTERNAL_SUBNETS = {         # subnet ICS yang dikenal (internal)
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
}
 
# Port yang sensitif untuk brute force
BRUTE_FORCE_PORTS = {22, 23, 3389, 5900, 21, 5985}
 
# ── Severity levels ───────────────────────────────────────────────────────────
SEV_INFO     = "INFO"
SEV_WARNING  = "WARNING"
SEV_CRITICAL = "CRITICAL"
 
 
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
        return "[IDS][{sev}][{t}] {s}->{d} | {det}".format(
            sev=self.severity,
            t=self.threat_type,
            s=self.src_ip,
            d=self.dst_ip,
            det=self.details,
        )
 
 
# ─────────────────────────────────────────────────────────────────────────────
# AlertManager — dedup + eskalasi
# ─────────────────────────────────────────────────────────────────────────────
 
class AlertManager(object):
    """
    Menyimpan dan mengelola alert IDS.
 
    Deduplication: alert yang sama (threat_type + src + dst) dalam
    DEDUP_WINDOW detik digabung, counter naik.
 
    Eskalasi: jika alert yang sama muncul lebih dari ESCALATE_COUNT kali,
    severity di-upgrade ke CRITICAL.
    """
 
    DEDUP_WINDOW    = 30    # detik
    ESCALATE_COUNT  = 3     # berapa kali sebelum eskalasi ke CRITICAL
    MAX_ALERT_STORE = 1000  # batas memori
 
    def __init__(self, logger):
        self.logger  = logger
        self._store  = {}        # key -> Alert (aktif)
        self._history = deque(maxlen=self.MAX_ALERT_STORE)
        self._blocked = set()    # IP yang sudah di-block
 
    def add(self, alert):
        """
        Tambah alert. Return (alert, is_new):
          is_new=True  -> alert baru, perlu diproses
          is_new=False -> duplikat, sudah di-log sebelumnya
        """
        key = (alert.threat_type, alert.src_ip, alert.dst_ip)
        now = time.time()
 
        if key in self._store:
            existing = self._store[key]
            age = now - existing.timestamp
            if age <= self.DEDUP_WINDOW:
                existing.count += 1
                # Eskalasi jika sering
                if (existing.count >= self.ESCALATE_COUNT
                        and existing.severity != SEV_CRITICAL):
                    existing.severity = SEV_CRITICAL
                    existing.timestamp = now
                    self.logger.warning(
                        "[IDS][ESCALATE] %s: %s->%s sudah %d kali -> CRITICAL",
                        alert.threat_type, alert.src_ip, alert.dst_ip,
                        existing.count,
                    )
                    return existing, True   # eskalasi = perlu aksi baru
                return existing, False
            else:
                # Window expired -> treat as new
                del self._store[key]
 
        self._store[key]  = alert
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
        recent = self.get_recent(300)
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
    """
    Mendeteksi SYN flood, UDP flood, ICMP flood, dan volume flood.
 
    Menggunakan sliding window berbasis timestamp list.
    Cukup ringan untuk inspeksi per-paket.
    """
 
    def __init__(self):
        # SYN: (src_ip) -> deque of timestamps
        self._syn_ts      = defaultdict(lambda: deque())
        # UDP: (src_ip, dst_ip) -> deque of timestamps
        self._udp_ts      = defaultdict(lambda: deque())
        # ICMP: (src_ip) -> deque of timestamps
        self._icmp_ts     = defaultdict(lambda: deque())
        # Bytes: (dst_ip) -> deque of (timestamp, bytes)
        self._byte_ts     = defaultdict(lambda: deque())
 
    def inspect(self, src_ip, dst_ip, ip_proto, dst_port, flags_syn=False, pkt_size=64):
        """
        Periksa satu paket untuk indikasi DDoS.
 
        Args:
            flags_syn : True jika paket TCP dengan flag SYN (bukan SYN-ACK)
            pkt_size  : ukuran paket dalam byte
 
        Returns:
            Alert atau None
        """
        now = time.time()
        w   = DDOS_WINDOW_SECONDS
 
        # ── SYN Flood ────────────────────────────────────────────────
        if ip_proto == 6 and flags_syn:
            dq = self._syn_ts[src_ip]
            dq.append(now)
            self._trim(dq, now, w)
            rate = len(dq) / w
            if rate >= DDOS_SYN_RATE_THRESHOLD:
                return Alert(
                    "DDOS_SYN_FLOOD", src_ip, dst_ip, SEV_CRITICAL,
                    {"syn_rate": round(rate, 1), "threshold": DDOS_SYN_RATE_THRESHOLD,
                     "window_s": w},
                )
 
        # ── UDP Flood ─────────────────────────────────────────────────
        if ip_proto == 17:
            key = (src_ip, dst_ip)
            dq  = self._udp_ts[key]
            dq.append(now)
            self._trim(dq, now, w)
            rate = len(dq) / w
            if rate >= DDOS_UDP_RATE_THRESHOLD:
                return Alert(
                    "DDOS_UDP_FLOOD", src_ip, dst_ip, SEV_CRITICAL,
                    {"udp_rate": round(rate, 1), "threshold": DDOS_UDP_RATE_THRESHOLD,
                     "dst_port": dst_port, "window_s": w},
                )
 
        # ── ICMP Flood ────────────────────────────────────────────────
        if ip_proto == 1:
            dq = self._icmp_ts[src_ip]
            dq.append(now)
            self._trim(dq, now, w)
            rate = len(dq) / w
            if rate >= DDOS_ICMP_RATE_THRESHOLD:
                return Alert(
                    "DDOS_ICMP_FLOOD", src_ip, dst_ip, SEV_WARNING,
                    {"icmp_rate": round(rate, 1), "threshold": DDOS_ICMP_RATE_THRESHOLD,
                     "window_s": w},
                )
 
        # ── Volume / Byte Flood ───────────────────────────────────────
        dq = self._byte_ts[dst_ip]
        dq.append((now, pkt_size))
        self._trim_bytes(dq, now, w)
        total_bytes = sum(b for _, b in dq)
        byte_rate   = total_bytes / w
        if byte_rate >= DDOS_BYTES_RATE_THRESHOLD:
            return Alert(
                "DDOS_VOLUME_FLOOD", src_ip, dst_ip, SEV_CRITICAL,
                {"byte_rate_mbps": round(byte_rate / 1e6, 2),
                 "threshold_mbps": DDOS_BYTES_RATE_THRESHOLD / 1e6,
                 "window_s": w},
            )
 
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
    """
    Mendeteksi horizontal scan (banyak port ke satu host),
    vertical/network scan (banyak host dalam subnet),
    dan slow scan (scan lambat tapi konsisten).
    """
 
    def __init__(self):
        # Horizontal: (src, dst) -> set of ports dalam window
        self._h_ports  = defaultdict(lambda: {"ports": set(), "ts": deque()})
        # Vertical: src -> set of dst dalam window
        self._v_hosts  = defaultdict(lambda: {"hosts": set(), "ts": deque()})
        # Slow scan: (src, dst) -> deque of (ts, port) dalam window panjang
        self._slow     = defaultdict(lambda: deque())
 
    def inspect(self, src_ip, dst_ip, dst_port):
        """
        Periksa potensi port scanning.
 
        Returns:
            Alert atau None
        """
        if dst_port is None:
            return None
 
        now = time.time()
 
        # ── Horizontal Port Scan ──────────────────────────────────────
        key = (src_ip, dst_ip)
        hd  = self._h_ports[key]
        hd["ts"].append(now)
        hd["ports"].add(dst_port)
        self._trim_ts(hd["ts"], now, SCAN_WINDOW_SECONDS)
        # Hapus port yang sudah di luar window (approx: reset per window)
        if hd["ts"] and (now - hd["ts"][0]) > SCAN_WINDOW_SECONDS:
            hd["ports"].clear()
        n_ports = len(hd["ports"])
        if n_ports >= SCAN_UNIQUE_PORTS_THRESHOLD:
            hd["ports"].clear()   # reset setelah alert
            return Alert(
                "PORTSCAN_HORIZONTAL", src_ip, dst_ip, SEV_WARNING,
                {"unique_ports": n_ports,
                 "threshold": SCAN_UNIQUE_PORTS_THRESHOLD,
                 "window_s": SCAN_WINDOW_SECONDS,
                 "example_port": dst_port},
            )
 
        # ── Vertical / Network Scan ───────────────────────────────────
        src_zone = classify_zone(src_ip)
        dst_zone = classify_zone(dst_ip)
        # Scan internal lebih mencurigakan jika cross-zona
        vd = self._v_hosts[src_ip]
        vd["ts"].append(now)
        vd["hosts"].add(dst_ip)
        self._trim_ts(vd["ts"], now, SCAN_WINDOW_SECONDS)
        n_hosts = len(vd["hosts"])
        if n_hosts >= SCAN_UNIQUE_HOSTS_THRESHOLD:
            vd["hosts"].clear()
            return Alert(
                "PORTSCAN_VERTICAL", src_ip, dst_ip, SEV_WARNING,
                {"unique_hosts": n_hosts,
                 "threshold": SCAN_UNIQUE_HOSTS_THRESHOLD,
                 "window_s": SCAN_WINDOW_SECONDS,
                 "src_zone": src_zone},
            )
 
        # ── Slow Scan ─────────────────────────────────────────────────
        sd = self._slow[key]
        sd.append((now, dst_port))
        self._trim_slow(sd, now)
        unique_slow = len(set(p for _, p in sd))
        if unique_slow >= SCAN_SLOW_PORT_THRESHOLD:
            sd.clear()
            return Alert(
                "PORTSCAN_SLOW", src_ip, dst_ip, SEV_WARNING,
                {"unique_ports_slow": unique_slow,
                 "threshold": SCAN_SLOW_PORT_THRESHOLD,
                 "window_s": SCAN_SLOW_WINDOW_SECONDS},
            )
 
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
    """
    Mendeteksi perilaku botnet:
      1. C2 Beaconing    : koneksi periodic ke IP di luar subnet ICS
      2. Lateral Movement: satu host menghubungi banyak host internal baru
      3. Brute Force     : banyak koneksi ke port autentikasi
 
    Beaconing detection menggunakan analisis inter-arrival time:
    jika koefisien variasi (CV = std/mean) rendah, koneksi sangat reguler
    -> indikasi heartbeat bot.
    """
 
    def __init__(self):
        # Beaconing: src -> deque of timestamps koneksi ke dst external
        self._beacon_ts   = defaultdict(lambda: defaultdict(deque))
        # Lateral: src -> set of internal dst dalam window
        self._lateral     = defaultdict(lambda: {"hosts": set(), "ts": deque()})
        # Brute: (src, dst, port) -> deque of timestamps
        self._brute_ts    = defaultdict(lambda: deque())
 
    def inspect(self, src_ip, dst_ip, ip_proto, dst_port):
        """
        Periksa potensi aktivitas botnet.
 
        Returns:
            Alert atau None
        """
        now = time.time()
 
        # ── C2 Beaconing ──────────────────────────────────────────────
        if self._is_external(dst_ip):
            dq = self._beacon_ts[src_ip][dst_ip]
            dq.append(now)
            # Simpan max 60 titik (1 jam @ 1/menit)
            while len(dq) > 60:
                dq.popleft()
            alert = self._check_beaconing(src_ip, dst_ip, dq)
            if alert:
                return alert
 
        # ── Lateral Movement ──────────────────────────────────────────
        dst_zone = classify_zone(dst_ip)
        src_zone = classify_zone(src_ip)
        if dst_zone != "UNKNOWN" and src_zone != "UNKNOWN":
            ld = self._lateral[src_ip]
            ld["ts"].append(now)
            ld["hosts"].add(dst_ip)
            self._trim_ts(ld["ts"], now, BOTNET_LATERAL_WINDOW)
            n_hosts = len(ld["hosts"])
            if n_hosts >= BOTNET_LATERAL_HOSTS_THRESH:
                ld["hosts"].clear()
                return Alert(
                    "BOTNET_LATERAL_MOVEMENT", src_ip, dst_ip, SEV_CRITICAL,
                    {"unique_internal_hosts": n_hosts,
                     "threshold": BOTNET_LATERAL_HOSTS_THRESH,
                     "window_s": BOTNET_LATERAL_WINDOW,
                     "src_zone": src_zone},
                )
 
        # ── Credential Brute Force ────────────────────────────────────
        if dst_port in BRUTE_FORCE_PORTS:
            key = (src_ip, dst_ip, dst_port)
            dq  = self._brute_ts[key]
            dq.append(now)
            self._trim_ts(dq, now, BOTNET_BRUTE_WINDOW)
            n = len(dq)
            if n >= BOTNET_BRUTE_ATTEMPTS:
                dq.clear()
                port_name = {22: "SSH", 23: "Telnet", 3389: "RDP",
                             5900: "VNC", 21: "FTP", 5985: "WinRM"}.get(dst_port, str(dst_port))
                return Alert(
                    "BOTNET_BRUTE_FORCE", src_ip, dst_ip, SEV_CRITICAL,
                    {"port": dst_port, "service": port_name,
                     "attempts": n, "threshold": BOTNET_BRUTE_ATTEMPTS,
                     "window_s": BOTNET_BRUTE_WINDOW},
                )
 
        return None
 
    def _check_beaconing(self, src_ip, dst_ip, dq):
        """
        Analisis inter-arrival time untuk deteksi beaconing.
        Jika CV (koefisien variasi) < threshold -> sangat periodik -> bot.
        """
        if len(dq) < BOTNET_BEACON_MIN_COUNT:
            return None
 
        times = list(dq)
        intervals = [times[i+1] - times[i] for i in range(len(times)-1)]
 
        if not intervals:
            return None
 
        mean_interval = sum(intervals) / len(intervals)
 
        # Hanya flag jika interval masuk range yang masuk akal untuk C2
        if not (BOTNET_BEACON_MIN_INTERVAL <= mean_interval <= BOTNET_BEACON_MAX_INTERVAL):
            return None
 
        # Hitung standar deviasi
        variance = sum((x - mean_interval) ** 2 for x in intervals) / len(intervals)
        std_dev  = math.sqrt(variance)
        cv       = std_dev / mean_interval if mean_interval > 0 else 1.0
 
        if cv <= BOTNET_BEACON_JITTER_MAX:
            return Alert(
                "BOTNET_C2_BEACONING", src_ip, dst_ip, SEV_CRITICAL,
                {"mean_interval_s": round(mean_interval, 1),
                 "cv": round(cv, 3),
                 "cv_threshold": BOTNET_BEACON_JITTER_MAX,
                 "beacon_count": len(dq),
                 "note": "Traffic sangat periodik ke IP external"},
            )
        return None
 
    @staticmethod
    def _is_external(ip):
        """Cek apakah IP di luar subnet ICS internal."""
        return not (
            ip.startswith("10.")
            or ip.startswith("172.16.") or ip.startswith("172.17.")
            or ip.startswith("192.168.")
        )
 
    @staticmethod
    def _trim_ts(dq, now, window):
        cutoff = now - window
        while dq and dq[0] < cutoff:
            dq.popleft()
 
 
# ─────────────────────────────────────────────────────────────────────────────
# IDSEngine — fasad utama
# ─────────────────────────────────────────────────────────────────────────────
 
class IDSEngine(object):
    """
    Fasad utama IDS. Dipanggil dari purdue_firewall_app per Packet-In.
 
    Cara pakai:
        ids = IDSEngine(logger)
 
        # Di packet_in_handler, setelah MAC learning:
        alert = ids.inspect(
            src_ip, dst_ip, ip_proto, dst_port,
            flags_syn=True, pkt_size=len(msg.data)
        )
        if alert:
            ids.handle_alert(alert, datapath, in_port, src_ip, dst_ip, flow_mgr)
    """
 
    def __init__(self, logger):
        self.logger         = logger
        self.alert_mgr      = AlertManager(logger)
        self._ddos          = DDoSDetector()
        self._portscan      = PortScanDetector()
        self._botnet        = BotnetDetector()
 
    def inspect(self, src_ip, dst_ip, ip_proto,
                dst_port=None, flags_syn=False, pkt_size=64):
        """
        Inspeksi satu paket. Jalankan semua detektor secara berurutan.
        Detektor DDoS diutamakan karena paling kritis.
 
        Returns:
            Alert object jika terdeteksi ancaman, None jika aman.
        """
        # Lewati traffic loopback / multicast
        if src_ip == dst_ip:
            return None
        if dst_ip.startswith("224.") or dst_ip == "255.255.255.255":
            return None
 
        # 1. DDoS (prioritas tertinggi)
        alert = self._ddos.inspect(
            src_ip, dst_ip, ip_proto, dst_port,
            flags_syn=flags_syn, pkt_size=pkt_size,
        )
        if alert:
            return self._register(alert)
 
        # 2. Port Scanning
        if dst_port is not None:
            alert = self._portscan.inspect(src_ip, dst_ip, dst_port)
            if alert:
                return self._register(alert)
 
        # 3. Botnet
        alert = self._botnet.inspect(src_ip, dst_ip, ip_proto, dst_port)
        if alert:
            return self._register(alert)
 
        return None
 
    def handle_alert(self, alert, datapath, in_port, flow_mgr):
        """
        Ambil tindakan berdasarkan severity alert.
 
          INFO     -> hanya log
          WARNING  -> log + tandai (soft block di temporal)
          CRITICAL -> log + install DROP flow permanen
 
        Returns:
            str: "logged" | "soft_blocked" | "hard_blocked"
        """
        if alert.severity == SEV_INFO:
            self.logger.info(str(alert))
            return "logged"
 
        if alert.severity == SEV_WARNING:
            self.logger.warning(str(alert))
            return "soft_blocked"
 
        # CRITICAL: hard block
        self.logger.error(
            "[IDS][HARD_BLOCK] %s: %s -> %s | %s",
            alert.threat_type, alert.src_ip, alert.dst_ip, alert.details,
        )
        if not self.alert_mgr.is_blocked(alert.src_ip):
            self.alert_mgr.mark_blocked(alert.src_ip)
            flow_mgr.install_drop_flow(
                datapath, in_port, alert.src_ip, alert.dst_ip
            )
        return "hard_blocked"
 
    def get_stats(self):
        """Kembalikan statistik IDS untuk monitoring."""
        return self.alert_mgr.get_stats()
 
    def _register(self, alert):
        """Daftarkan ke AlertManager, kembalikan alert jika baru/eskalasi."""
        registered, is_new = self.alert_mgr.add(alert)
        return registered if is_new else None
 
 
# ─────────────────────────────────────────────────────────────────────────────
# Ringkasan konfigurasi (untuk logging startup)
# ─────────────────────────────────────────────────────────────────────────────
 
def get_ids_summary():
    sep = "=" * 62
    return [
        sep,
        "  IDS Configuration",
        sep,
        "  DDoS",
        "    SYN Flood   : >={}/s per src (window {}s)".format(
            DDOS_SYN_RATE_THRESHOLD, DDOS_WINDOW_SECONDS),
        "    UDP Flood   : >={}/s per src->dst (window {}s)".format(
            DDOS_UDP_RATE_THRESHOLD, DDOS_WINDOW_SECONDS),
        "    ICMP Flood  : >={}/s per src (window {}s)".format(
            DDOS_ICMP_RATE_THRESHOLD, DDOS_WINDOW_SECONDS),
        "    Vol Flood   : >={:.0f}MB/s ke satu dst (window {}s)".format(
            DDOS_BYTES_RATE_THRESHOLD / 1e6, DDOS_WINDOW_SECONDS),
        "  Port Scan",
        "    Horizontal  : >={} port ke satu dst (window {}s)".format(
            SCAN_UNIQUE_PORTS_THRESHOLD, SCAN_WINDOW_SECONDS),
        "    Vertical    : >={} host unik dari satu src (window {}s)".format(
            SCAN_UNIQUE_HOSTS_THRESHOLD, SCAN_WINDOW_SECONDS),
        "    Slow Scan   : >={} port dalam {}s".format(
            SCAN_SLOW_PORT_THRESHOLD, SCAN_SLOW_WINDOW_SECONDS),
        "  Botnet",
        "    C2 Beacon   : CV<={} koneksi periodik ke IP external".format(
            BOTNET_BEACON_JITTER_MAX),
        "    Lateral Mv  : >={} host internal baru dalam {}s".format(
            BOTNET_LATERAL_HOSTS_THRESH, BOTNET_LATERAL_WINDOW),
        "    Brute Force : >={} koneksi ke port auth dalam {}s".format(
            BOTNET_BRUTE_ATTEMPTS, BOTNET_BRUTE_WINDOW),
        "  Brute ports : {}".format(
            ", ".join(str(p) for p in sorted(BRUTE_FORCE_PORTS))),
        sep,
    ]

import time
import threading
import re
import subprocess
from collections import defaultdict, deque

from config import (
    PORT_SCAN_THRESHOLD, PORT_SCAN_WINDOW,
    SYN_FLOOD_THRESHOLD, SYN_FLOOD_WINDOW,
    BRUTE_FORCE_THRESHOLD, BRUTE_FORCE_WINDOW,
    BRUTE_FORCE_COOLDOWN,
    TRAFFIC_ANOMALY_MULTIPLIER, TRAFFIC_ANOMALY_COOLDOWN, TRAFFIC_ANOMALY_MIN_BYTE_RATE,
    CONNECTION_CLEANUP_INTERVAL,
)
from backend.models import BlacklistManager

APP_PROTO_MAP = {
    80: "HTTP", 443: "HTTPS", 8080: "HTTP",
    53: "DNS", 853: "DNS-over-TLS",
    22: "SSH", 21: "FTP", 23: "Telnet",
    25: "SMTP", 587: "SMTP", 465: "SMTPS",
    110: "POP3", 995: "POP3S",
    143: "IMAP", 993: "IMAPS",
    3389: "RDP", 5900: "VNC",
    67: "DHCP", 68: "DHCP",
    123: "NTP", 161: "SNMP",
    3306: "MySQL", 5432: "PostgreSQL",
    6379: "Redis", 27017: "MongoDB",
}

# Mini OUI database for common vendors
OUI_DB = {
    "00037F": "Cisco",
    "000C29": "VMware",
    "005056": "VMware",
    "000569": "VMware",
    "001C42": "Parallels",
    "00163E": "Xerox",
    "00215A": "Microsoft XBox",
    "001DD8": "Dell",
    "00A0C9": "Intel",
    "001B21": "Intel",
    "001111": "Intel",
    "B8AE6E": "Apple",
    "BCAEC5": "Apple",
    "ACCF85": "Apple",
    "F0D5BF": "Apple",
    "A4D1D2": "Apple",
    "C81EE7": "Apple",
    "DCA632": "Apple",
    "10A932": "Apple",
    "48E7DA": "Apple",
    "649EF3": "Apple",
    "04F069": "Apple",
    "0026B0": "Apple",
    "A8B859": "Apple",
    "F8E788": "Samsung",
    "38C986": "Samsung",
    "400D10": "Samsung",
    "0025A9": "Samsung",
    "001EE6": "Samsung",
    "ECBBAE": "Samsung",
    "F04DA2": "Samsung",
    "205476": "LG",
    "904717": "LG",
    "A81242": "Google",
    "8CB64E": "Google",
    "18B193": "Google",
    "3C5A37": "Huawei",
    "60B3C4": "Huawei",
    "24337C": "Xiaomi",
    "9C65F0": "Xiaomi",
    "48EB30": "TP-Link",
    "E8DE27": "TP-Link",
    "D45251": "TP-Link",
    "088D2B": "TP-Link",
    "0896AD": "TP-Link",
    "50C7BF": "TP-Link",
    "C025A3": "TP-Link",
    "0CCD7B": "Netgear",
    "981CD8": "Asus",
    "48A936": "Sony",
    "0025AE": "HTC",
    "A0086F": "HMD/Nokia",
    "4C8BEF": "Intel",
    "4C5254": "Prologix",
    "001583": "Raspberry Pi",
    "B82A72": "Raspberry Pi",
    "DCA4CA": "Raspberry Pi",
    "E45F01": "Raspberry Pi",
    "000039": "IBM",
    "00137B": "Hewlett-Packard",
    "98F0AB": "Aruba",
    "2486F4": "Amazon",
    "4C4BFC": "Amazon",
    "049226": "Amazon",
    "7404F1": "Intelbras",
    "001F29": "Huawei",
    "0C1B2F": "Cisco",
    "0050C2": "Cisco",
    "F8E903": "Cisco",
    "0420D4": "Ubiquiti",
    "9055AE": "Zyxel",
    "AC51D5": "MikroTik",
    "640980": "MikroTik",
    "100D7F": "MikroTik",
    "002298": "D-Link",
    "1C5F2B": "D-Link",
    "7C5A1C": "Sagemcom",
    "2C3A28": "Tenda",
    "F8D111": "Meraki",
    "88753D": "Arris",
    "400E2E": "Technicolor",
    "A414D8": "Xerox",
    "645E9C": "HP",
    "1C1B0D": "Dell",
}


def classify_ip(ip):
    if ip.startswith("10.") or ip.startswith("192.168."):
        return "Local"
    if ip.startswith("172."):
        try:
            second = int(ip.split(".")[1])
            if 16 <= second <= 31:
                return "Local"
        except ValueError:
            pass
    if ip.startswith("127.") or ip == "localhost":
        return "Loopback"
    if ip in ("N/A", "", None):
        return "Unknown"
    return "Public"


def oui_lookup(mac: str) -> str | None:
    if not mac or len(mac) < 8:
        return None
    prefix = mac.replace(":", "").replace("-", "").upper()[:6]
    return OUI_DB.get(prefix)


def classify_os(ttl: int | None, vendor_class: str | None, user_agent: str | None) -> tuple:
    combined = []

    if ttl:
        if ttl <= 64:
            combined.extend(["Linux"])
        elif ttl <= 128:
            combined.append("Windows")
        elif ttl <= 255:
            combined.append("Network Device")

    if vendor_class:
        vc = vendor_class.lower()
        if "msft" in vc or "windows" in vc:
            if "Windows" not in combined:
                combined.append("Windows")
        elif "android" in vc:
            if "Linux" not in combined:
                combined.append("Linux")
            combined.append("Android")
        elif "linux" in vc or "dhcpcd" in vc:
            combined.append("Linux")
        elif "iphone" in vc or "ipad" in vc or "darwin" in vc:
            combined.append("iOS")
        elif "iOS" not in combined:
            combined.append("iOS")

    if user_agent:
        ua = user_agent.lower()
        if "windows" in ua:
            if "Windows" not in combined:
                combined.append("Windows")
        elif "android" in ua:
            if "Android" not in combined:
                combined.append("Android")
            if "Linux" not in combined:
                combined.append("Linux")
        elif "iphone" in ua or "ipad" in ua or "ios" in ua:
            combined.append("iOS")
        elif "macintosh" in ua or "mac os" in ua:
            combined.append("macOS")
        elif "linux" in ua:
            if "Linux" not in combined:
                combined.append("Linux")
        elif "crkey" in ua or "cros" in ua:
            combined.append("ChromeOS")

    os_type = " | ".join(sorted(set(combined), key=lambda x: ["Windows", "Linux", "macOS", "Android", "iOS", "Network Device", "ChromeOS"].index(x) if x in ["Windows", "Linux", "macOS", "Android", "iOS", "Network Device", "ChromeOS"] else 99)) if combined else None

    device_type = None
    if os_type:
        ot = os_type.lower()
        if "android" in ot:
            device_type = "Mobile"
        elif "ios" in ot:
            device_type = "Mobile"
        elif "windows" in ot and "server" not in ot:
            device_type = "PC"
        elif "macos" in ot or "macintosh" in ot:
            device_type = "PC"
        elif "network" in ot:
            device_type = "Network"
        elif ot == "linux" and (user_agent or vendor_class):
            device_type = "PC" if "mobile" in (user_agent or "") else "Server/Linux"
        elif ot == "linux":
            pass  # keep None — no extra info to guess device type

    return os_type, device_type


class Detector:
    def __init__(self):
        self._lock = threading.Lock()

        self._port_scan: dict[str, dict] = {}
        self._syn_tracker: defaultdict[str, deque] = defaultdict(lambda: deque(maxlen=5000))
        self._rate_tracker: defaultdict[str, deque] = defaultdict(lambda: deque(maxlen=5000))
        self._byte_tracker: deque[tuple[float, int]] = deque(maxlen=3600)

        self._last_anomaly_time = 0.0
        self._brute_cooldowns: dict[str, float] = {}

        self._connections: dict[tuple[str, str, int], dict] = {}
        self._ip_stats: dict[str, dict] = {}
        self._last_cleanup = time.time()

        self._proto_counts: dict[str, int] = defaultdict(int)
        self._app_proto_counts: dict[str, int] = defaultdict(int)

        # ARP cache: ip -> (mac, timestamp)
        self._arp_cache: dict[str, tuple[str, float]] = {}
        self._last_arp_alert: dict[str, float] = {}

        # Device tracking
        self._devices: dict[str, dict] = {}

        # Per-IP OS hints
        self._ttl_per_ip: dict[str, list[int]] = defaultdict(list)
        self._vendor_class_per_ip: dict[str, str] = {}
        self._user_agent_per_ip: dict[str, str] = {}

        # ARP spoofing targets (IPs to block at network level)
        self._arp_spoof_targets: set[str] = set()
        self._gateway_ip: str | None = None
        self._capture_iface: str | None = None
        self._block_verify: dict[str, str] = {}  # ip -> "verifying" | "blocked" | "partial"
        self._my_mac: str | None = None  # our own MAC, used for ARP spoofing
        self._monitor_all: bool = False  # ARP spoof all devices for full traffic visibility
        self._geo_cache: dict[str, dict] = {}  # ip -> {lat, lon, country, city}

        # Read Windows ARP table in background
        self._arp_reader_running = True
        t = threading.Thread(target=self._arp_table_loop, daemon=True)
        t.start()
        # Active network discovery via ARP probing
        t2 = threading.Thread(target=self._network_scan_loop, daemon=True)
        t2.start()
        # ARP spoofing loop for blocked + monitored devices
        t3 = threading.Thread(target=self._arp_spoof_loop, daemon=True)
        t3.start()

    def _arp_table_loop(self):
        while self._arp_reader_running:
            self._read_arp_table()
            time.sleep(30)

    def _read_arp_table(self):
        try:
            out = subprocess.check_output(
                ["arp", "-a"], shell=True, text=True, stderr=subprocess.STDOUT
            )
            now = time.time()
            with self._lock:
                for line in out.splitlines():
                    m = re.search(
                        r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{17})",
                        line,
                    )
                    if m:
                        ip = m.group(1)
                        mac = m.group(2).replace("-", ":").upper()
                        if ip not in self._arp_cache:
                            self._arp_cache[ip] = (mac, now)
                            if ip not in self._devices:
                                self._devices[ip] = self._new_device(ip, mac, now)
                            else:
                                self._devices[ip]["mac"] = mac
        except Exception:
            pass

    def _new_device(self, ip, mac, now):
        vendor = oui_lookup(mac) if mac else None
        return {
            "ip": ip,
            "mac": mac,
            "hostname": None,
            "vendor": vendor,
            "os_type": None,
            "device_type": None,
            "first_seen": now,
            "last_seen": now,
            "bytes_sent": 0,
            "packets_sent": 0,
            "connections": 0,
        }

    def _network_scan_loop(self):
        while self._arp_reader_running:
            try:
                self._arp_probe()
            except Exception:
                pass
            time.sleep(60)

    def _arp_probe(self):
        import socket as _socket
        try:
            s = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()
        except Exception:
            return
        base = ".".join(local_ip.split(".")[:3])
        try:
            from scapy.all import srp, Ether, ARP, conf
            conf.verb = 0
            ans, _ = srp(
                Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=f"{base}.0/24"),
                timeout=4, verbose=0
            )
            now = time.time()
            new_ips = []
            with self._lock:
                for _, recv in ans:
                    ip = recv.psrc
                    mac = recv.hwsrc
                    if ip == local_ip:
                        continue
                    if ip not in self._devices:
                        self._devices[ip] = self._new_device(ip, mac, now)
                        new_ips.append(ip)
                    elif not self._devices[ip]["mac"]:
                        self._devices[ip]["mac"] = mac
            # Ping new devices on separate threads to get TTL for OS detection
            if new_ips:
                import concurrent.futures
                with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
                    list(ex.map(self._ping_for_ttl, new_ips))
        except Exception:
            pass

    def _ping_for_ttl(self, ip):
        try:
            out = subprocess.run(
                ["ping", "-n", "1", "-w", "1500", ip],
                capture_output=True, text=True, timeout=3
            ).stdout
            m = re.search(r"TTL=(\d+)", out, re.I)
            if m:
                ttl = int(m.group(1))
                self._ttl_per_ip[ip].append(ttl)
                with self._lock:
                    if ip in self._devices:
                        self._update_device_os(ip)
        except Exception:
            pass

    def _update_device_os(self, ip):
        dev = self._devices.get(ip)
        if not dev:
            return
        ttl_vals = self._ttl_per_ip.get(ip, [])
        avg_ttl = round(sum(ttl_vals) / len(ttl_vals)) if ttl_vals else None
        vc = self._vendor_class_per_ip.get(ip)
        ua = self._user_agent_per_ip.get(ip)
        os_type, device_type = classify_os(avg_ttl, vc, ua)
        dev["os_type"] = os_type
        dev["device_type"] = device_type

    def set_interface(self, iface: str):
        self._capture_iface = iface
        from scapy.all import get_if_hwaddr
        try:
            self._my_mac = get_if_hwaddr(iface).upper()
        except Exception:
            pass

    def start_monitor_all(self):
        if self._monitor_all:
            return
        self._monitor_all = True
        self._set_ip_forwarding(True)
        print("[*] Monitor All: ARP spoofing all devices + IP forwarding enabled")

    def stop_monitor_all(self):
        if not self._monitor_all:
            return
        self._monitor_all = False
        self._set_ip_forwarding(False)
        print("[*] Monitor All: ARP spoofing stopped, IP forwarding disabled")

    def _set_ip_forwarding(self, enable):
        iface = self._capture_iface
        if not iface:
            return
        try:
            state = "enabled" if enable else "disabled"
            subprocess.run(
                ["netsh", "interface", "ipv4", "set", "interface", iface,
                 f"forwarding={state}"],
                capture_output=True, text=True, timeout=5
            )
        except Exception:
            pass

    def start_arp_spoof(self, target_ip):
        with self._lock:
            self._arp_spoof_targets.add(target_ip)
            self._block_verify[target_ip] = "verifying"
        threading.Thread(target=self._verify_block, args=(target_ip,), daemon=True).start()

    def stop_arp_spoof(self, target_ip):
        with self._lock:
            self._arp_spoof_targets.discard(target_ip)
            self._block_verify.pop(target_ip, None)

    def _verify_block(self, target_ip):
        time.sleep(2)
        try:
            r = subprocess.run(
                ["ping", "-n", "1", "-w", "1500", target_ip],
                capture_output=True, text=True, timeout=3
            )
            with self._lock:
                self._block_verify[target_ip] = "partial" if r.returncode == 0 else "blocked"
        except Exception:
            with self._lock:
                self._block_verify[target_ip] = "partial"

    def _get_gateway_ip(self):
        if self._gateway_ip:
            return self._gateway_ip
        try:
            out = subprocess.check_output(
                ["route", "print", "0.0.0.0"],
                shell=True, text=True, stderr=subprocess.STDOUT
            )
            for line in out.splitlines():
                m = re.search(r"0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)", line)
                if m:
                    self._gateway_ip = m.group(1)
                    return self._gateway_ip
        except Exception:
            pass
        self._gateway_ip = "192.168.1.1"
        return self._gateway_ip

    def _arp_spoof_loop(self):
        from scapy.all import Ether, ARP, conf
        import socket as _socket
        our_ip_cache = None
        while self._arp_reader_running:
            try:
                gw = self._get_gateway_ip()
                iface = self._capture_iface
                our_mac = self._my_mac
                if not gw or not iface or not our_mac:
                    time.sleep(5)
                    continue
                if not our_ip_cache:
                    try:
                        s = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
                        s.connect(("8.8.8.8", 80))
                        our_ip_cache = s.getsockname()[0]
                        s.close()
                    except Exception:
                        our_ip_cache = "0.0.0.0"
                targets = []
                monitor_targets = []
                gw_mac = None
                with self._lock:
                    targets = list(self._arp_spoof_targets)
                    cached = self._arp_cache.get(gw)
                    if cached:
                        gw_mac = cached[0]
                    if self._monitor_all:
                        for ip, dev in self._devices.items():
                            if ip not in self._arp_spoof_targets and ip != gw and ip != our_ip_cache:
                                monitor_targets.append(ip)
                # Send to blocked targets every 1s
                for t_ip in targets:
                    t_mac = None
                    with self._lock:
                        dev = self._devices.get(t_ip)
                        if dev:
                            t_mac = dev.get("mac")
                    if not t_mac:
                        continue
                    try:
                        conf.verb = 0
                        from scapy.all import sendp
                        # Spoof victim: "gateway is at OUR_MAC"
                        pkt_victim = Ether(dst=t_mac, src=our_mac) / ARP(
                            op=2, hwsrc=our_mac,
                            psrc=gw, hwdst=t_mac, pdst=t_ip
                        )
                        sendp(pkt_victim, iface=iface, verbose=0)
                        # Also spoof gateway: "victim is at OUR_MAC"
                        if gw_mac:
                            pkt_gw = Ether(dst=gw_mac, src=our_mac) / ARP(
                                op=2, hwsrc=our_mac,
                                psrc=t_ip, hwdst=gw_mac, pdst=gw
                            )
                            sendp(pkt_gw, iface=iface, verbose=0)
                    except Exception:
                        pass
                # Spoof all non-blocked devices every 3s for monitoring
                if self._monitor_all and monitor_targets:
                    for t_ip in monitor_targets:
                        t_mac = None
                        with self._lock:
                            dev = self._devices.get(t_ip)
                            if dev:
                                t_mac = dev.get("mac")
                        if not t_mac:
                            continue
                        try:
                            pkt_v = Ether(dst=t_mac, src=our_mac) / ARP(
                                op=2, hwsrc=our_mac, psrc=gw, hwdst=t_mac, pdst=t_ip
                            )
                            sendp(pkt_v, iface=iface, verbose=0)
                            if gw_mac:
                                pkt_g = Ether(dst=gw_mac, src=our_mac) / ARP(
                                    op=2, hwsrc=our_mac, psrc=t_ip, hwdst=gw_mac, pdst=gw
                                )
                                sendp(pkt_g, iface=iface, verbose=0)
                        except Exception:
                            pass
                time.sleep(1)
            except Exception:
                time.sleep(5)

    def _classify_proto(self, pkt) -> str:
        from scapy.layers.inet import TCP, UDP, ICMP
        if pkt.haslayer(TCP):
            return "TCP"
        if pkt.haslayer(UDP):
            return "UDP"
        if pkt.haslayer(ICMP):
            return "ICMP"
        return "Other"

    def _get_app_proto(self, dport, sport) -> str | None:
        return APP_PROTO_MAP.get(dport) or APP_PROTO_MAP.get(sport)

    def _cleanup_old(self):
        now = time.time()
        cutoff = now - max(PORT_SCAN_WINDOW, SYN_FLOOD_WINDOW, BRUTE_FORCE_WINDOW) - 1
        stale = [ip for ip, data in self._port_scan.items() if data["first_seen"] < cutoff]
        for ip in stale:
            del self._port_scan[ip]

    def _cleanup_connections(self):
        now = time.time()
        cutoff = now - CONNECTION_CLEANUP_INTERVAL
        stale = [key for key, data in self._connections.items() if data["last_seen"] < cutoff]
        for key in stale:
            del self._connections[key]
        cutoff_arp = now - 600
        stale_arp = [ip for ip, (_, t) in self._arp_cache.items() if t < cutoff_arp]
        for ip in stale_arp:
            del self._arp_cache[ip]

    def analyze_arp(self, pkt) -> list[dict]:
        alerts = []
        from scapy.layers.l2 import ARP
        if not pkt.haslayer(ARP):
            return alerts
        arp = pkt[ARP]
        if arp.op != 2:
            return alerts
        ip = arp.psrc
        mac = arp.hwsrc.upper()
        now = time.time()
        with self._lock:
            if self._my_mac and mac == self._my_mac:
                return alerts
            if ip in self._arp_cache:
                old_mac, _ = self._arp_cache[ip]
                if old_mac != mac:
                    last_alert = self._last_arp_alert.get(ip, 0)
                    if now - last_alert > BRUTE_FORCE_COOLDOWN:
                        self._last_arp_alert[ip] = now
                        alerts.append({
                            "alert_type": "ARP Spoofing",
                            "severity": "critical",
                            "source_ip": ip, "dest_ip": "",
                            "dest_port": None,
                            "description": f"ARP Spoofing: {ip} MAC changed {old_mac} -> {mac}",
                        })
            self._arp_cache[ip] = (mac, now)

            if ip not in self._devices:
                self._devices[ip] = self._new_device(ip, mac, now)
            else:
                self._devices[ip]["mac"] = mac
                if not self._devices[ip]["vendor"]:
                    v = oui_lookup(mac)
                    if v:
                        self._devices[ip]["vendor"] = v
                self._devices[ip]["last_seen"] = now
        return alerts

    def analyze_packet(self, pkt) -> list[dict]:
        alerts = []
        if not hasattr(pkt, "haslayer"):
            return alerts

        from scapy.layers.inet import IP, TCP, UDP

        if not pkt.haslayer(IP):
            return alerts

        ip_layer = pkt[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        packet_len = len(pkt)
        now = time.time()

        with self._lock:
            if BlacklistManager.is_blacklisted(src_ip):
                alerts.append({
                    "alert_type": "Blacklist Match",
                    "severity": "critical",
                    "source_ip": src_ip, "dest_ip": dst_ip,
                    "dest_port": None,
                    "description": f"Blacklisted IP detected: {src_ip}",
                })

            self._byte_tracker.append((now, packet_len))

            # Track TTL
            self._ttl_per_ip[src_ip].append(ip_layer.ttl)
            if len(self._ttl_per_ip[src_ip]) > 10:
                self._ttl_per_ip[src_ip] = self._ttl_per_ip[src_ip][-10:]

            # Device tracking
            if src_ip not in self._devices:
                mac = self._arp_cache.get(src_ip, (None,))[0]
                self._devices[src_ip] = self._new_device(src_ip, mac, now)
            self._devices[src_ip]["last_seen"] = now
            self._devices[src_ip]["bytes_sent"] += packet_len
            self._devices[src_ip]["packets_sent"] += 1

            # DHCP parsing for hostname + vendor class
            if pkt.haslayer(UDP):
                udp = pkt[UDP]
                if udp.sport in (67, 68) or udp.dport in (67, 68):
                    try:
                        from scapy.layers.dhcp import DHCP
                        if pkt.haslayer(DHCP):
                            dhcp = pkt[DHCP]
                            for opt in dhcp.options:
                                if isinstance(opt, tuple) and len(opt) >= 2:
                                    if opt[0] == 12:  # Hostname
                                        hn = opt[1]
                                        if isinstance(hn, bytes):
                                            hn = hn.decode("utf-8", errors="ignore")
                                        if hn:
                                            self._devices[src_ip]["hostname"] = hn
                                    elif opt[0] == 60:  # Vendor class
                                        vc = opt[1]
                                        if isinstance(vc, bytes):
                                            vc = vc.decode("utf-8", errors="ignore")
                                        if vc:
                                            self._vendor_class_per_ip[src_ip] = vc
                                            self._update_device_os(src_ip)
                    except ImportError:
                        pass

            proto = self._classify_proto(pkt)
            self._proto_counts[proto] += 1

            dst_port = None
            if pkt.haslayer(TCP):
                tcp = pkt[TCP]
                dst_port = tcp.dport
                app_proto = self._get_app_proto(tcp.dport, tcp.sport)
                if app_proto:
                    self._app_proto_counts[app_proto] += 1

                con_key = (src_ip, dst_ip, dst_port)
                if con_key not in self._connections:
                    self._connections[con_key] = {
                        "src_ip": src_ip, "dst_ip": dst_ip,
                        "dst_port": dst_port, "proto": "TCP",
                        "app_proto": app_proto,
                        "bytes": 0, "packets": 0,
                        "first_seen": now, "last_seen": now,
                    }
                con = self._connections[con_key]
                con["bytes"] += packet_len
                con["packets"] += 1
                con["last_seen"] = now

                self._ip_stats.setdefault(src_ip, {
                    "ip": src_ip, "bytes_sent": 0, "packets_sent": 0,
                    "first_seen": now, "last_seen": now,
                })
                s = self._ip_stats[src_ip]
                s["bytes_sent"] += packet_len
                s["packets_sent"] += 1
                s["last_seen"] = now

                # Extract HTTP User-Agent
                if dst_port in (80, 8080, 443, 8443) and pkt.haslayer(TCP):
                    try:
                        raw = pkt[TCP].payload
                        if raw:
                            payload = bytes(raw)
                            ua_match = re.search(rb"User-Agent:\s*(.+?)\r\n", payload)
                            if ua_match:
                                ua = ua_match.group(1).decode("utf-8", errors="ignore")
                                if ua:
                                    self._user_agent_per_ip[src_ip] = ua
                                    self._update_device_os(src_ip)
                    except Exception:
                        pass

                # Port Scan
                if src_ip not in self._port_scan:
                    self._port_scan[src_ip] = {"ports": set(), "first_seen": now, "last_clean": now}
                ps = self._port_scan[src_ip]
                ps["ports"].add(dst_port)
                if len(ps["ports"]) >= PORT_SCAN_THRESHOLD and now - ps["first_seen"] <= PORT_SCAN_WINDOW:
                    alerts.append({
                        "alert_type": "Port Scan",
                        "severity": "high",
                        "source_ip": src_ip, "dest_ip": dst_ip,
                        "dest_port": dst_port,
                        "description": f"Port Scan: {src_ip} scanned {len(ps['ports'])} ports in {now - ps['first_seen']:.1f}s",
                    })
                    self._port_scan[src_ip] = {"ports": {dst_port}, "first_seen": now, "last_clean": now}

                # SYN Flood
                if tcp.flags & 0x02 and not (tcp.flags & 0x10):
                    syn_times = self._syn_tracker[src_ip]
                    syn_times.append(now)
                    cutoff = now - SYN_FLOOD_WINDOW
                    while syn_times and syn_times[0] < cutoff:
                        syn_times.popleft()
                    if len(syn_times) >= SYN_FLOOD_THRESHOLD:
                        alerts.append({
                            "alert_type": "SYN Flood",
                            "severity": "critical",
                            "source_ip": src_ip, "dest_ip": dst_ip,
                            "dest_port": dst_port,
                            "description": f"DoS Suspect: {src_ip} {len(syn_times)} SYN packets in {SYN_FLOOD_WINDOW}s",
                        })
                        self._syn_tracker[src_ip].clear()

            elif pkt.haslayer(UDP):
                udp = pkt[UDP]
                dst_port = udp.dport
                app_proto = self._get_app_proto(udp.dport, udp.sport)
                if app_proto:
                    self._app_proto_counts[app_proto] += 1

                con_key = (src_ip, dst_ip, dst_port)
                if con_key not in self._connections:
                    self._connections[con_key] = {
                        "src_ip": src_ip, "dst_ip": dst_ip,
                        "dst_port": dst_port, "proto": "UDP",
                        "app_proto": app_proto,
                        "bytes": 0, "packets": 0,
                        "first_seen": now, "last_seen": now,
                    }
                con = self._connections[con_key]
                con["bytes"] += packet_len
                con["packets"] += 1
                con["last_seen"] = now

            # Brute Force
            last_bf = self._brute_cooldowns.get(src_ip, 0)
            if now - last_bf > BRUTE_FORCE_COOLDOWN:
                req_times = self._rate_tracker[src_ip]
                req_times.append(now)
                cutoff = now - BRUTE_FORCE_WINDOW
                while req_times and req_times[0] < cutoff:
                    req_times.popleft()
                if len(req_times) >= BRUTE_FORCE_THRESHOLD:
                    self._brute_cooldowns[src_ip] = now
                    alerts.append({
                        "alert_type": "Brute Force",
                        "severity": "high",
                        "source_ip": src_ip, "dest_ip": dst_ip,
                        "dest_port": dst_port,
                        "description": f"Brute Force / Flood: {src_ip} sent {len(req_times)} packets in {BRUTE_FORCE_WINDOW}s",
                    })
                    self._rate_tracker[src_ip].clear()

            self._update_device_os(src_ip)

            if now - self._last_cleanup > CONNECTION_CLEANUP_INTERVAL:
                self._cleanup_connections()
                self._last_cleanup = now
            self._cleanup_old()

        return alerts

    def check_traffic_anomaly(self, current_bytes_per_sec: float) -> list[dict]:
        alerts = []
        now = time.time()
        cutoff = now - 60
        with self._lock:
            recent = [b for t, b in self._byte_tracker if t >= cutoff]
        if not recent:
            return alerts
        avg = sum(recent) / len(recent)
        if (avg > 0 and current_bytes_per_sec > avg * TRAFFIC_ANOMALY_MULTIPLIER
                and current_bytes_per_sec > TRAFFIC_ANOMALY_MIN_BYTE_RATE
                and now - self._last_anomaly_time > TRAFFIC_ANOMALY_COOLDOWN):
            self._last_anomaly_time = now
            ratio = current_bytes_per_sec / avg
            alerts.append({
                "alert_type": "Traffic Anomaly",
                "severity": "medium",
                "source_ip": "N/A", "dest_ip": "N/A",
                "dest_port": None,
                "description": f"Traffic anomaly: current rate ({current_bytes_per_sec:.0f} B/s) is {ratio:.1f}x the average",
            })
        return alerts

    def get_protocol_distribution(self) -> dict:
        with self._lock:
            total = sum(self._proto_counts.values()) or 1
            return {p: round(c / total * 100, 1) for p, c in sorted(self._proto_counts.items(), key=lambda x: -x[1])}

    def get_app_protocol_distribution(self) -> list[dict]:
        with self._lock:
            total = sum(self._app_proto_counts.values()) or 1
            return [{"protocol": p, "count": c, "percent": round(c / total * 100, 1)} for p, c in sorted(self._app_proto_counts.items(), key=lambda x: -x[1])]

    def get_top_talkers(self, n=10) -> list[dict]:
        with self._lock:
            return [{"ip": s["ip"], "bytes_sent": s["bytes_sent"], "packets_sent": s["packets_sent"], "geo": classify_ip(s["ip"])} for s in sorted(self._ip_stats.values(), key=lambda x: x["bytes_sent"], reverse=True)[:n]]

    def get_active_connections(self) -> list[dict]:
        with self._lock:
            now = time.time()
            result = [{
                "src_ip": c["src_ip"], "dst_ip": c["dst_ip"], "dst_port": c["dst_port"],
                "proto": c["proto"], "app_proto": c.get("app_proto"),
                "bytes": c["bytes"], "packets": c["packets"],
                "age_sec": round(now - c["first_seen"], 1), "idle_sec": round(now - c["last_seen"], 1),
                "src_geo": classify_ip(c["src_ip"]), "dst_geo": classify_ip(c["dst_ip"]),
            } for c in self._connections.values()]
            result.sort(key=lambda c: c["bytes"], reverse=True)
            return result

    def get_ip_stats(self) -> list[dict]:
        with self._lock:
            now = time.time()
            return sorted([{"ip": s["ip"], "bytes_sent": s["bytes_sent"], "packets_sent": s["packets_sent"], "age_sec": round(now - s["first_seen"], 1), "geo": classify_ip(s["ip"])} for s in self._ip_stats.values()], key=lambda s: s["bytes_sent"], reverse=True)

    def _is_multicast(self, ip):
        return ip.startswith("224.") or ip.startswith("239.") or ip.startswith("255.") or ip == "0.0.0.0"

    def get_devices(self) -> list[dict]:
        with self._lock:
            now = time.time()
            result = []
            for ip, dev in self._devices.items():
                if self._is_multicast(ip):
                    continue
                con_count = sum(1 for c in self._connections.values() if c["src_ip"] == ip)
                result.append({
                    "ip": dev["ip"], "mac": dev["mac"], "hostname": dev["hostname"],
                    "vendor": dev["vendor"], "os_type": dev.get("os_type"),
                    "device_type": dev.get("device_type"),
                    "bytes_sent": dev["bytes_sent"], "packets_sent": dev["packets_sent"],
                    "connections": con_count,
                    "first_seen": round(now - dev["first_seen"], 1),
                    "last_seen": round(now - dev["last_seen"], 1),
                    "active": (now - dev["last_seen"]) < 60,
                    "blocked": BlacklistManager.is_blacklisted(dev["ip"]),
                    "block_status": self._block_verify.get(dev["ip"]),
                    "geo": classify_ip(dev["ip"]),
                })
            result.sort(key=lambda d: d["bytes_sent"], reverse=True)
            return result

    def get_device_connections(self, ip: str) -> list[dict]:
        with self._lock:
            now = time.time()
            result = [{
                "src_ip": c["src_ip"], "dst_ip": c["dst_ip"], "dst_port": c["dst_port"],
                "proto": c["proto"], "app_proto": c.get("app_proto"),
                "bytes": c["bytes"], "packets": c["packets"],
                "age_sec": round(now - c["first_seen"], 1), "idle_sec": round(now - c["last_seen"], 1),
                "direction": "out" if c["src_ip"] == ip else "in",
            } for c in self._connections.values() if c["src_ip"] == ip or c["dst_ip"] == ip]
            result.sort(key=lambda c: c["bytes"], reverse=True)
            return result

    def _resolve_geo(self, ip):
        if self._is_multicast(ip):
            return {"lat": 0, "lon": 0, "country": "?", "city": ""}
        cached = self._geo_cache.get(ip)
        if cached:
            return cached
        try:
            import urllib.request, json as _json
            url = f"http://ip-api.com/json/{ip}?fields=status,lat,lon,country,city&lang=en"
            resp = urllib.request.urlopen(url, timeout=2).read()
            data = _json.loads(resp)
            if data.get("status") == "success":
                geo = {"lat": data["lat"], "lon": data["lon"], "country": data.get("country",""), "city": data.get("city","")}
                self._geo_cache[ip] = geo
                return geo
        except Exception:
            pass
        geo = {"lat": 0, "lon": 0, "country": "?", "city": ""}
        self._geo_cache[ip] = geo
        return geo

    def get_map_data(self) -> dict:
        with self._lock:
            conns = list(self._connections.values())
        unique_ips = set()
        for c in conns:
            unique_ips.add(c["src_ip"])
            unique_ips.add(c["dst_ip"])
        geo_map = {}
        for ip in list(unique_ips)[:50]:
            geo_map[ip] = self._resolve_geo(ip)
        flows = [{
            "src_ip": c["src_ip"], "dst_ip": c["dst_ip"],
            "src_geo": geo_map.get(c["src_ip"], {"lat":0,"lon":0,"country":"?","city":""}),
            "dst_geo": geo_map.get(c["dst_ip"], {"lat":0,"lon":0,"country":"?","city":""}),
            "proto": c["proto"], "bytes": c["bytes"], "packets": c["packets"],
            "age_sec": round(time.time() - c["first_seen"], 1),
        } for c in conns[:100]]
        return {"flows": flows, "geo_cache": geo_map}

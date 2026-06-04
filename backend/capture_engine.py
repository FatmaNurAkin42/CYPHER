import time
import threading
from datetime import datetime

from config import CAPTURE_TIMEOUT, CAPTURE_INTERFACE
from backend.detector import Detector
from backend.models import AlertManager, TrafficStatsManager


class CaptureEngine:
    def __init__(self, socketio=None):
        self.socketio = socketio
        self.detector = Detector()
        self._running = False
        self._packet_count = 0
        self._byte_count = 0
        self._last_stats_time = time.time()
        self._selected_iface = None
        self._capture_active = False
        self._npcap_found = None
        self._last_error = None
        self._total_packets = 0
        self._total_bytes = 0
        self._last_packet_time = None
        self._stats_lock = threading.Lock()

    def start(self):
        self._running = True
        heartbeat = threading.Thread(target=self._heartbeat_loop, daemon=True)
        heartbeat.start()
        self._check_npcap()
        iface = self._resolve_interface()
        if iface is None:
            self._last_error = "No valid network interface found. Install Npcap and run as Administrator."
            while self._running:
                time.sleep(1)
        else:
            self._selected_iface = iface
            self.detector.set_interface(iface)
            print(f"[*] Listening on interface: {iface}")
            print("[*] Monitor All is off by default. Start it from the UI/API when needed.")
            self._capture_loop()

    def stop(self):
        self._running = False
        self.detector.stop_monitor_all()

    def _heartbeat_loop(self):
        while self._running:
            time.sleep(1)
            now = time.time()
            if now - self._last_stats_time >= 1.0:
                self._emit_stats(now)

    def _check_npcap(self):
        import os
        try:
            for path_dir in os.environ.get("PATH", "").split(";"):
                dll = os.path.join(path_dir.strip(), "wpcap.dll")
                if os.path.exists(dll):
                    self._npcap_found = True
                    return True
            if os.path.exists(r"C:\Windows\System32\wpcap.dll") or os.path.exists(r"C:\Windows\SysWOW64\wpcap.dll"):
                self._npcap_found = True
                return True
            self._npcap_found = False
            self._last_error = "Npcap not detected. Packet capture requires Npcap."
            print("[!] Npcap not detected. Packet capture requires Npcap.")
            print("[!] Download from https://npcap.com and install with 'WinPcap API-compatible Mode'.")
            return False
        except Exception as e:
            self._npcap_found = False
            self._last_error = f"Npcap check failed: {e}"
            return False

    def _resolve_interface(self):
        if CAPTURE_INTERFACE:
            return CAPTURE_INTERFACE
        try:
            from scapy.all import conf
            if conf.iface and str(conf.iface) != "lo":
                print(f"[*] Using default interface: {conf.iface}")
                return str(conf.iface)
        except Exception:
            pass
        try:
            from scapy.all import IFACES
            for iface in IFACES:
                desc = str(iface)
                if "Loopback" in desc or "lo" in desc.lower():
                    continue
                if iface.ip and not iface.ip.startswith("127."):
                    print(f"[*] Selected interface: {iface.name} ({iface.ip})")
                    return iface.name or iface.description
            if len(IFACES) > 0:
                first = IFACES[0]
                print(f"[*] Fallback interface: {first.name}")
                return first.name or first.description
        except Exception as e:
            print(f"[!] Interface detection error: {e}")
        try:
            import netifaces
            gateways = netifaces.gateways()
            default = gateways.get("default", {})
            gw_iface = default.get(netifaces.AF_INET, [None, None])[1]
            if gw_iface:
                addrs = netifaces.ifaddresses(gw_iface)
                if netifaces.AF_INET in addrs:
                    print(f"[*] Using netifaces interface: {gw_iface}")
                    return gw_iface
        except ImportError:
            pass
        except Exception as e:
            print(f"[!] netifaces error: {e}")
        print("[!] No valid network interface found.")
        print("[!] Install Npcap from https://npcap.com and run as Admin.")
        return None

    def _capture_loop(self):
        try:
            from scapy.all import sniff
            self._capture_active = True
            self._last_error = None
            sniff(
                store=False,
                iface=self._selected_iface,
                prn=self._handle_packet,
                stop_filter=lambda _: not self._running,
            )
        except PermissionError:
            self._last_error = "Administrator privileges required. Run PowerShell as Administrator."
            print("[!] Administrator privileges required (run as Admin)")
        except ImportError as e:
            self._last_error = f"Scapy import error: {e}"
            print(f"[!] Scapy import error: {e}")
        except Exception as e:
            self._last_error = f"Capture error: {e}"
            print(f"[!] Capture error: {e}")
            if "No such device" in str(e) or "no iface" in str(e).lower():
                print("[!] Interface not found. Install Npcap from https://npcap.com")
        finally:
            self._capture_active = False
            self._running = False

    def _handle_packet(self, pkt):
        if not self._running:
            return
        try:
            from scapy.layers.inet import IP
            from scapy.layers.l2 import ARP

            pkt_len = len(pkt)
            with self._stats_lock:
                self._total_packets += 1
                self._total_bytes += pkt_len
                self._last_packet_time = time.time()

            # ARP handling
            if pkt.haslayer(ARP):
                arp_alerts = self.detector.analyze_arp(pkt)
                for alert_data in arp_alerts:
                    alert = AlertManager.add_alert(**alert_data)
                    print(f"[ALERT] {alert['severity'].upper()}: {alert['type']} - {alert['description']}")
                    if self.socketio:
                        self.socketio.emit("new_alert", alert)
                return

            if not pkt.haslayer(IP):
                return

            with self._stats_lock:
                self._packet_count += 1
                self._byte_count += pkt_len

            alerts = self.detector.analyze_packet(pkt)
            for alert_data in alerts:
                alert = AlertManager.add_alert(**alert_data)
                print(f"[ALERT] {alert['severity'].upper()}: {alert['type']} - {alert['description']}")
                if self.socketio:
                    self.socketio.emit("new_alert", alert)

        except Exception as e:
            print(f"[!] Packet processing error: {e}")

    def _emit_stats(self, now=None):
        with self._stats_lock:
            if now is None:
                now = time.time()
            elapsed = now - self._last_stats_time
            if elapsed <= 0:
                elapsed = 0.001
            pkt_rate = self._packet_count / elapsed
            byte_rate = self._byte_count / elapsed

            ts = datetime.now().isoformat()
            TrafficStatsManager.add_record(ts, self._packet_count, self._byte_count, pkt_rate, byte_rate)

            anomaly_alerts = self.detector.check_traffic_anomaly(byte_rate)
            for a in anomaly_alerts:
                alert = AlertManager.add_alert(**a)
                print(f"[ALERT] {alert['severity'].upper()}: {alert['type']} - {alert['description']}")
                if self.socketio:
                    self.socketio.emit("new_alert", alert)

            if self.socketio:
                self.socketio.emit("traffic_update", {
                    "packet_rate": round(pkt_rate, 1),
                    "byte_rate": round(byte_rate, 1),
                    "packet_count": self._packet_count,
                    "byte_count": self._byte_count,
                    "total_packets": self._total_packets,
                    "total_bytes": self._total_bytes,
                    "total_alerts": AlertManager.get_alert_count(),
                    "connections": self.detector.get_active_connections(),
                    "ip_stats": self.detector.get_ip_stats(),
                    "protocol_distribution": self.detector.get_protocol_distribution(),
                    "app_protocols": self.detector.get_app_protocol_distribution(),
                    "top_talkers": self.detector.get_top_talkers(10),
                })

            self._packet_count = 0
            self._byte_count = 0
            self._last_stats_time = now

    def is_capture_ready(self):
        return bool(self._running and self._capture_active and self._selected_iface)

    def get_status(self):
        with self._stats_lock:
            total_packets = self._total_packets
            total_bytes = self._total_bytes
            last_packet_time = self._last_packet_time
        return {
            "running": self._running,
            "capture_active": self._capture_active,
            "capture_ready": self.is_capture_ready(),
            "interface": self._selected_iface,
            "npcap_found": self._npcap_found,
            "last_error": self._last_error,
            "total_packets": total_packets,
            "total_bytes": total_bytes,
            "last_packet_age_sec": round(time.time() - last_packet_time, 1) if last_packet_time else None,
        }


import threading
import time
import re
from collections import defaultdict
import logging
from typing import Dict, Set

logger = logging.getLogger(__name__)

try:
    from scapy.all import AsyncSniffer, IP, TCP, ARP, Raw, conf
    conf.verb = 0
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

class DeepSecurityEngine:
    def __init__(self):
        self.running = False
        self.sniffer = None
        
        # Track connections for Port Scanning
        # IP -> set of destination ports
        self.port_scan_tracker: Dict[str, Set[int]] = defaultdict(set)
        self.last_clean_time = time.time()
        
        # DPI Regexes
        # Look for SQLi patterns: UNION SELECT, OR 1=1 (with variations)
        self.sqli_pattern = re.compile(br'(?i)(union\s+select|or\s+1\s*=\s*1|drop\s+table)', re.IGNORECASE)
        # Look for XSS: <script>
        self.xss_pattern = re.compile(br'(?i)(<\s*script\s*>)', re.IGNORECASE)
        
        # Callback to intrusion system (NetworkScanner)
        self.scanner_ref = None
        
    def start(self, scanner_ref, iface):
        if not SCAPY_AVAILABLE:
            print("Scapy not available. Deep Security Engine disabled.")
            return
            
        if self.running:
            return
            
        self.scanner_ref = scanner_ref
        self.running = True
        
        # AsyncSniffer runs in a separate thread efficiently
        self.sniffer = AsyncSniffer(iface=iface, prn=self._process_packet, store=0)
        self.sniffer.start()
        print(f"[+] AI Deep Security Engine Started on interface {iface}")
        
    def stop(self):
        self.running = False
        if self.sniffer:
            self.sniffer.stop()

    def _process_packet(self, packet):
        if not self.running: return
        
        current_time = time.time()
        
        # Periodically clean the port scan tracker (e.g., every 5 seconds)
        if current_time - self.last_clean_time > 5:
            self.port_scan_tracker.clear()
            self.last_clean_time = current_time

        # 1. ARP Spoofing / MITM Detection
        if ARP in packet and packet[ARP].op == 2: # 'is-at' (response)
            sender_ip = packet[ARP].psrc
            sender_mac = packet[ARP].hwsrc.upper()
            
            # If someone is claiming to be the gateway IP (192.168.137.1)
            # but we know they are not the gateway (our own MAC)
            gateway_ip = self.scanner_ref.get_local_ip()
            gateway_mac = self.scanner_ref.get_mac_for_interface()
            
            if gateway_ip and sender_ip == gateway_ip and gateway_mac and sender_mac != gateway_mac:
                self._trigger_alert(
                    sender_mac, 
                    sender_ip, 
                    "ARP Spoofing / MITM", 
                    "Device is transmitting fake ARP replies claiming to be the Network Gateway."
                )
                
        if IP in packet:
            src_ip = packet[IP].src
            # Skip outward traffic from gateway itself for alerts
            if src_ip == self.scanner_ref.get_local_ip():
                return
                
            # 2. Port Scanning Detection (TCP SYN)
            if TCP in packet:
                # If SYN flag is set
                if packet[TCP].flags & 0x02:
                    dst_port = packet[TCP].dport
                    self.port_scan_tracker[src_ip].add(dst_port)
                    
                    if len(self.port_scan_tracker[src_ip]) > 20: 
                        # Touched > 20 ports in 5 seconds
                        target_mac = self._get_mac_from_ip(src_ip)
                        if target_mac:
                            self._trigger_alert(
                                target_mac, src_ip, "Port Scan Reconnaissance", 
                                f"Device is rapidly probing network ports (Nmap/Scanner behavior detected)."
                            )
                        self.port_scan_tracker[src_ip].clear() # Reset to avoid alert spam
                        
                # 3. Deep Packet Inspection (DPI)
                if Raw in packet:
                    payload = packet[Raw].load
                    # Check SQLi
                    if self.sqli_pattern.search(payload):
                        target_mac = self._get_mac_from_ip(src_ip)
                        if target_mac:
                            self._trigger_alert(
                                target_mac, src_ip, "SQL Injection (DPI)", 
                                "Deep Packet Inspection discovered an Application-Layer SQL Injection payload."
                            )
                    # Check XSS
                    elif self.xss_pattern.search(payload):
                        target_mac = self._get_mac_from_ip(src_ip)
                        if target_mac:
                            self._trigger_alert(
                                target_mac, src_ip, "Cross-Site Scripting XSS (DPI)", 
                                "Deep Packet Inspection discovered an Application-Layer XSS payload."
                            )
                        
    def _get_mac_from_ip(self, ip) -> str:
        if not self.scanner_ref: return None
        for mac, dev in self.scanner_ref.device_dict.items():
            if dev.get('ip') == ip:
                return mac
        return None

    def _trigger_alert(self, mac: str, ip: str, attack_type: str, reason: str):
        if not mac or not self.scanner_ref: return
        
        mac_upper = mac.upper()
        device = self.scanner_ref.device_dict.get(mac_upper)
        
        # We don't re-alert or block if already blocked
        if device and device.get('status') == 'blocked':
            return
            
        print(f"[!!!] ADVANCED THREAT DETECTED: {attack_type} from {ip} ({mac})")
        
        # Log to intrusion system
        if device:
            import time as _time
            alert = {
                "level": "CRITICAL",
                "type": "DEEP_SECURITY_MITIGATION",
                "message": f"Auto-blocked {attack_type} attacker: {device.get('hostname', ip)} ({ip})",
                "device": device,
                "timestamp": _time.time(),
                "prevention": reason
            }
            # Deduplicate alerts
            if not any(a.get('device', {}).get('mac') == mac_upper and a.get('type') == 'DEEP_SECURITY_MITIGATION' for a in self.scanner_ref.intrusions):
                self.scanner_ref.intrusions.append(alert)
                
            # Block the device
            self.scanner_ref.block_device(mac_upper)

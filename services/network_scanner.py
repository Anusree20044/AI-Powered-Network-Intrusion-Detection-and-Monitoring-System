import socket
import psutil
import time
import subprocess
from typing import List, Dict, Any, Optional
from datetime import datetime
import threading
import logging

# Configure logging
# Configure custom logger to bypass Uvicorn root logger overrides completely
ACTIVE_SESSION_ID = None

from services.deep_security import DeepSecurityEngine

def log_event(level: str, message: str):
    import time
    from services.database import Database
    timestamp_str = time.strftime('%Y-%m-%d %H:%M:%S')
    log_line = f"{timestamp_str} - [{level}] - {message}"
    print(log_line)
    
    if ACTIVE_SESSION_ID is not None:
        try:
            Database.add_system_log(ACTIVE_SESSION_ID, level, message, time.time())
        except Exception as e:
            print(f"Log DB error: {e}")

class SimpleLogger:
    def info(self, msg): log_event("INFO", msg)
    def warning(self, msg): log_event("WARNING", msg)
    def error(self, msg): log_event("ERROR", msg)
    def exception(self, msg): log_event("ERROR", msg)

logger = SimpleLogger()

# Mute uvicorn access logs to keep the console clean
logging.getLogger("uvicorn.access").setLevel(logging.WARNING)

# Try to import scapy for ARP scanning
try:
    from scapy.all import ARP, Ether, srp, conf
    SCAPY_AVAILABLE = True
    # Disable scapy verbose output
    conf.verb = 0
except ImportError:
    SCAPY_AVAILABLE = False
    print("Warning: scapy not available. Install with: pip install scapy")

class NetworkScanner:
    # Configuration constants
    DEVICE_OFFLINE_TIMEOUT = 30   # Mark device offline after 30 seconds
    DEVICE_REMOVAL_TIMEOUT = 120  # Remove device after 120 seconds
    ARP_RETRY_ATTEMPTS = 3  # Number of retry attempts for ARP scan
    ARP_RETRY_DELAY = 2  # Seconds to wait between retries
    
    def __init__(self):
        self.devices = []
        self.device_dict = {}  # MAC -> device mapping for faster lookups
        self.known_devices = set()  # MAC addresses of known devices
        self.intrusions = []
        self.scanning = False
        self.scan_thread = None
        self.use_arp = SCAPY_AVAILABLE
        self.arp_failures = 0  # Track consecutive ARP failures
        self.arp_successes = 0  # Track consecutive ARP successes
        self._arp_block_threads = {}  # IP -> thread for ARP blocking
        self._arp_block_flags = {}    # IP -> bool flag to control blocking
        self._hostname_cache = {}     # IP -> hostname cache to avoid repeated DNS lookups
        self.deep_security = DeepSecurityEngine()
        
    def get_local_ip(self) -> Optional[str]:
        """Get the local IP address — ONLY returns hotspot interface (192.168.137.x)
        Returns None if no hotspot interface is found."""
        try:
            # Only use hotspot interface (Windows hotspot uses 192.168.137.x)
            interfaces = psutil.net_if_addrs()
            for iface_name, addresses in interfaces.items():
                for addr in addresses:
                    if addr.family == socket.AF_INET and addr.address.startswith("192.168.137."):
                        return addr.address
            
            # No hotspot found — return None so callers know to skip
            return None
        except:
            return None
    
    def get_network_prefix(self, ip: str) -> str:
        """Get network prefix from IP (e.g., 192.168.1.0/24)"""
        parts = ip.split('.')
        return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
    
    def get_mac_for_interface(self) -> str:
        """Get MAC address for the primary network interface"""
        try:
            interfaces = psutil.net_if_addrs()
            for interface_name, addresses in interfaces.items():
                for addr in addresses:
                    if addr.family == psutil.AF_LINK:  # MAC address
                        mac = addr.address
                        if mac and mac != '00:00:00:00:00:00':
                            return mac.upper()
        except:
            pass
        return None
    
    def scan_network_arp(self) -> List[Dict[str, Any]]:
        """
        Network scan using ARP — ONLY scans the hotspot subnet (192.168.137.0/24)
        Returns empty list if hotspot is not active.
        """
        if not SCAPY_AVAILABLE:
            logger.warning("Scapy not available, falling back to simple scan")
            return self.scan_network_simple()
        
        devices = []
        try:
            local_ip = self.get_local_ip()
            if not local_ip:
                # No hotspot active — don't scan WiFi network
                return []
            
            network = self.get_network_prefix(local_ip)
            
            # Find the interface name for the hotspot IP
            iface_name = None
            try:
                for name, addrs in psutil.net_if_addrs().items():
                    for addr in addrs:
                        if addr.family == socket.AF_INET and addr.address == local_ip:
                            iface_name = name
                            break
                    if iface_name:
                        break
            except:
                pass
                
            if not iface_name:
                logger.warning(f"Could not find interface for hotspot IP {local_ip}")
                return []
        except Exception as e:
            logger.error(f"Error preparing scan: {e}")
            return []
        
        # Retry logic for ARP scanning
        last_error = None
        for attempt in range(self.ARP_RETRY_ATTEMPTS):
            try:
                # Create ARP request packet
                arp = ARP(pdst=network)
                ether = Ether(dst="ff:ff:ff:ff:ff:ff")
                packet = ether/arp
                
                # Send packet and get responses (timeout 3 seconds)
                # Explicitly pass iface if found
                if iface_name:
                    result = srp(packet, timeout=3, verbose=0, iface=iface_name)[0]
                else:
                    result = srp(packet, timeout=3, verbose=0)[0]
                
                # Success! Reset failure counter
                self.arp_failures = 0
                self.arp_successes += 1
                if self.arp_successes == 1:
                    logger.info(f"ARP scanning active on network {network} using interface {iface_name}")
                
                break  # Exit retry loop on success
                
            except PermissionError as e:
                last_error = e
                logger.error(f"ARP scan permission denied (attempt {attempt + 1}/{self.ARP_RETRY_ATTEMPTS}). Run as administrator.")
                if attempt < self.ARP_RETRY_ATTEMPTS - 1:
                    time.sleep(self.ARP_RETRY_DELAY * (attempt + 1))  # Exponential backoff
                continue
            except Exception as e:
                last_error = e
                logger.error(f"ARP scan error (attempt {attempt + 1}/{self.ARP_RETRY_ATTEMPTS}): {e}")
                if attempt < self.ARP_RETRY_ATTEMPTS - 1:
                    time.sleep(self.ARP_RETRY_DELAY * (attempt + 1))  # Exponential backoff
                continue
        else:
            # All retries failed
            self.arp_failures += 1
            self.arp_successes = 0
            if self.arp_failures == 1:
                logger.warning(f"ARP scanning failed after {self.ARP_RETRY_ATTEMPTS} attempts. Falling back to simple scan.")
            return self.scan_network_simple()
        
        try:
            
            # Track seen IPs and collect raw results first
            seen_ips = set()
            raw_results = []  # (ip, mac) tuples
            
            for sent, received in result:
                ip = received.psrc
                mac = received.hwsrc.upper()
                if ip in seen_ips:
                    continue
                seen_ips.add(ip)
                raw_results.append((ip, mac))
            
            # Batch-resolve hostnames concurrently (instead of one-by-one)
            import concurrent.futures
            ips_to_resolve = [
                ip for ip, mac in raw_results
                if ip != local_ip and ip not in self._hostname_cache
            ]
            if ips_to_resolve:
                with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(ips_to_resolve))) as executor:
                    future_map = {executor.submit(socket.gethostbyaddr, ip): ip for ip in ips_to_resolve}
                    for future in concurrent.futures.as_completed(future_map, timeout=2.0):
                        ip = future_map[future]
                        try:
                            self._hostname_cache[ip] = future.result(timeout=0.1)[0]
                        except:
                            self._hostname_cache[ip] = "Unknown Device"
            
            # Build device entries from raw results
            for ip, mac in raw_results:
                hostname = self._hostname_cache.get(ip, "Unknown Device")
                
                # Get vendor info (first 3 octets of MAC identify manufacturer)
                vendor = self.get_vendor_from_mac(mac)
                
                # Check if this is the local machine
                is_local = (ip == local_ip)
                
                # Check if this is a new device
                is_new = mac not in self.known_devices and not is_local
                
                # Preserve blocked status if device is currently blocked
                existing_status = None
                if mac in self.device_dict:
                    existing_status = self.device_dict[mac].get('status')
                
                if is_local:
                    device_status = "trusted"
                elif existing_status == "blocked":
                    device_status = "blocked"  # Preserve blocked status
                elif is_new:
                    device_status = "unknown"
                else:
                    device_status = "trusted"
                
                device = {
                    "ip": ip,
                    "mac": mac,
                    "hostname": hostname if not is_local else socket.gethostname(),
                    "vendor": "This Device" if is_local else vendor,
                    "status": device_status,
                    "first_seen": time.time(),
                    "last_seen": time.time()
                }
                
                devices.append(device)
                
                # Auto-trust local device
                if is_local:
                    self.known_devices.add(mac)
                
                # Create intrusion alert for new devices
                if is_new:
                    self.create_intrusion_alert(device)
            
            return devices
            
        except Exception as e:
            # This catches errors in processing the results, not in sending the ARP request
            logger.error(f"Error processing ARP scan results: {e}")
            return devices  # Return whatever devices we managed to collect
    
    def scan_network_simple(self) -> List[Dict[str, Any]]:
        """
        Simple network scan using psutil — only shows devices on the hotspot subnet.
        Returns empty list if hotspot is not active.
        """
        devices = []
        local_ip = self.get_local_ip()
        
        # No hotspot active — don't show WiFi devices
        if not local_ip:
            return []
        
        hotspot_prefix = self.get_network_prefix(local_ip).replace('.0/24', '.')  # e.g. "192.168.137."
        
        # Get network connections
        connections = psutil.net_connections()
        
        # Track unique IPs we've seen
        seen_ips = set()
        
        # Add this machine (the hotspot host)
        try:
            hostname = socket.gethostname()
            mac = self.get_mac_for_interface()
            
            device = {
                "ip": local_ip,
                "mac": mac or "Unknown",
                "hostname": hostname,
                "vendor": "This Device",
                "status": "trusted",
                "first_seen": time.time(),
                "last_seen": time.time()
            }
            devices.append(device)
            seen_ips.add(local_ip)
            
            if mac:
                self.known_devices.add(mac)
        except:
            pass
        
        # Only include devices on the hotspot subnet
        for conn in connections:
            if conn.raddr:
                remote_ip = conn.raddr.ip
                
                # Only include IPs on the hotspot subnet (192.168.137.x)
                if remote_ip in seen_ips or not remote_ip.startswith(hotspot_prefix):
                    continue
                    
                seen_ips.add(remote_ip)
                
                try:
                    try:
                        import concurrent.futures
                        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
                            future = executor.submit(socket.gethostbyaddr, remote_ip)
                            hostname = future.result(timeout=1.0)[0]
                    except:
                        hostname = "Unknown"
                    
                    mac = self.generate_pseudo_mac(remote_ip)
                    is_new = mac not in self.known_devices
                    
                    device = {
                        "ip": remote_ip,
                        "mac": mac,
                        "hostname": hostname,
                        "vendor": "Unknown",
                        "status": "unknown" if is_new else "trusted",
                        "first_seen": time.time(),
                        "last_seen": time.time()
                    }
                    
                    devices.append(device)
                    
                    if is_new:
                        self.create_intrusion_alert(device)
                        
                except Exception as e:
                    continue
        
        return devices
    
    def is_local_ip(self, ip: str) -> bool:
        """Check if IP is in local network range"""
        try:
            parts = ip.split('.')
            # Check for private IP ranges
            if parts[0] == '10':
                return True
            if parts[0] == '172' and 16 <= int(parts[1]) <= 31:
                return True
            if parts[0] == '192' and parts[1] == '168':
                return True
            if parts[0] == '127':  # localhost
                return True
        except:
            pass
        return False
    
    def generate_pseudo_mac(self, ip: str) -> str:
        """Generate a pseudo-MAC address based on IP for identification"""
        # This is not a real MAC, but a consistent identifier
        parts = ip.split('.')
        return f"02:00:{int(parts[0]):02x}:{int(parts[1]):02x}:{int(parts[2]):02x}:{int(parts[3]):02x}".upper()
    
    def get_vendor_from_mac(self, mac: str) -> str:
        """Get vendor name from MAC address (API removed)"""
        return "Unknown Vendor"
    
    def _merge_devices(self, new_devices: List[Dict[str, Any]]):
        """
        Merge new scan results with existing devices
        - Update existing devices with new last_seen time
        - Add new devices
        - Mark devices as offline if not seen recently
        - Remove devices not seen for DEVICE_REMOVAL_TIMEOUT
        """
        current_time = time.time()
        new_device_macs = set()
        
        # Process new devices
        for device in new_devices:
            mac = device['mac'].upper()
            new_device_macs.add(mac)
            
            if mac in self.device_dict:
                # Update existing device
                existing = self.device_dict[mac]
                existing['last_seen'] = current_time
                existing['ip'] = device['ip']  # IP might change
                existing['hostname'] = device['hostname']
                # Don't overwrite 'blocked' status from scan results
                if existing['status'] != 'blocked':
                    existing['status'] = device['status']
                # Mark as online if it was offline
                if existing.get('online') == False:
                    existing['online'] = True
                    logger.info(f"Device back online: {device['hostname']} ({device['ip']})")
            else:
                # Add new device
                device['first_seen'] = current_time
                device['last_seen'] = current_time
                device['online'] = True
                self.device_dict[mac] = device
                self.create_intrusion_alert(device)
                log_event("NEW DEVICE", f"New device detected: {device['hostname']} ({device['ip']}) - MAC: {mac}")
        
        # Update status of devices not seen in this scan
        devices_to_remove = []
        for mac, device in self.device_dict.items():
            if mac not in new_device_macs:
                time_since_seen = current_time - device['last_seen']
                
                # Mark as offline if not seen for DEVICE_OFFLINE_TIMEOUT
                if time_since_seen > self.DEVICE_OFFLINE_TIMEOUT and device.get('online', True):
                    device['online'] = False
                    logger.info(f"Device offline: {device['hostname']} ({device['ip']})")
                
                # Mark for removal if not seen for DEVICE_REMOVAL_TIMEOUT
                if time_since_seen > self.DEVICE_REMOVAL_TIMEOUT:
                    devices_to_remove.append(mac)
        
        # Remove old devices
        for mac in devices_to_remove:
            device = self.device_dict.pop(mac)
            logger.info(f"Removing device: {device['hostname']} ({device['ip']}) - not seen for {self.DEVICE_REMOVAL_TIMEOUT}s")
        
        # Update the devices list
        self.devices = list(self.device_dict.values())
    
    def create_intrusion_alert(self, device: Dict[str, Any]):
        """Create an intrusion alert for a new device"""
        # Check if alert already exists for this device
        for alert in self.intrusions:
            if alert.get('device', {}).get('mac') == device['mac']:
                return  # Alert already exists
        
        alert = {
            "level": "WARNING",
            "type": "NEW_DEVICE",
            "message": f"New device detected: {device['hostname']} ({device['ip']})",
            "device": device,
            "timestamp": time.time(),
            "prevention": f"Review device details and mark as trusted if recognized. IP: {device['ip']}, MAC: {device['mac']}"
        }
        self.intrusions.append(alert)
    
    def mitigate_active_ddos(self):
        """Sniff packets for a brief period to identify the top bandwidth user and automatically block them."""
        logger.info("[!] Anomalous bandwidth detected! Initiating 1.5-second targeted packet sniff...")
        try:
            from scapy.all import sniff, IP, TCP, UDP, ICMP
            from collections import defaultdict
            import time
            
            # Get the hotspot interface to sniff on
            iface = self._get_hotspot_iface()
            if not iface:
                logger.warning("Cannot sniff — hotspot interface not found.")
                return
            
            # Map IPs to total bytes processed
            ip_bytes = defaultdict(int)
            # Map IPs to specific protocol packets
            ip_protocols = defaultdict(lambda: {"TCP_SYN": 0, "UDP": 0, "ICMP": 0, "OTHER": 0})
            
            def packet_callback(packet):
                if IP in packet:
                    src = packet[IP].src
                    dst = packet[IP].dst
                    length = len(packet)
                    
                    protocol_type = "OTHER"
                    if TCP in packet and packet[TCP].flags & 0x02: # SYN flag
                        protocol_type = "TCP_SYN"
                    elif UDP in packet:
                        protocol_type = "UDP"
                    elif ICMP in packet:
                        protocol_type = "ICMP"
                    
                    # Track traffic within the hotspot subnet (ignoring the gateway itself as a target)
                    if src.startswith("192.168.137.") and src != "192.168.137.1":
                        ip_bytes[src] += length
                        ip_protocols[src][protocol_type] += 1
                    if dst.startswith("192.168.137.") and dst != "192.168.137.1":
                        ip_bytes[dst] += length
                        ip_protocols[dst][protocol_type] += 1
            
            # Sniff 1.5 seconds of live traffic on the HOTSPOT interface
            logger.info(f"[!] Sniffing on interface: {iface}")
            sniff(timeout=1.5, prn=packet_callback, store=0, iface=iface)
            
            if not ip_bytes:
                logger.warning("Packet sniff completed, but no internal traffic was captured.")
                return
                
            # Identify the IP consuming the most bandwidth
            culprit_ip = max(ip_bytes.items(), key=lambda x: x[1])[0]
            top_bytes = ip_bytes[culprit_ip]
            
            # Determine attack vector
            proto_counts = ip_protocols[culprit_ip]
            attack_vector = "Generic Volumetric"
            max_proto = max(proto_counts.items(), key=lambda x: x[1])
            if max_proto[1] > 0:
                if max_proto[0] == "TCP_SYN": attack_vector = "TCP SYN Flood"
                elif max_proto[0] == "UDP": attack_vector = "UDP Flood"
                elif max_proto[0] == "ICMP": attack_vector = "ICMP Ping Flood"

            logger.info(f"[!] Identified top talker: {culprit_ip} with {top_bytes} bytes in 1.5s ({attack_vector} vector)")
            
            # Match the IP to a MAC address and block
            for mac, device in self.device_dict.items():
                if device.get('ip') == culprit_ip:
                    if device.get('status') == 'trusted':
                        log_event("TRUSTED", f"Target {culprit_ip} is marked explicitly as trusted, skipping auto-block.")
                        return
                    if device.get('status') == 'blocked':
                        logger.info(f"Target {culprit_ip} is already blocked.")
                        return
                        
                    log_event("BLOCKED", f"[!!!] Auto-blocking {attack_vector} culprit device {culprit_ip} (MAC: {mac})")
                    self.block_device(mac)
                    
                    # Log as an intrusion
                    alert = {
                        "level": "CRITICAL",
                        "type": "AUTO_MITIGATION",
                        "message": f"Auto-blocked {attack_vector} DoS culprit: {device.get('hostname', culprit_ip)} ({culprit_ip})",
                        "device": device,
                        "timestamp": time.time(),
                        "prevention": f"Device exceeded bandwidth/PPS thresholds and was automatically blocked by the sniffer."
                    }
                    self.intrusions.append(alert)
                    return
                    
            logger.warning(f"Could not locate MAC address in registry for culprit IP {culprit_ip}.")
            
        except Exception as e:
            logger.error(f"Error during packet sniffing mitigation sequence: {e}")
    
    def start_scanning(self):
        """Start background scanning"""
        if not self.scanning:
            self.scanning = True
            self.scan_thread = threading.Thread(target=self._scan_loop, daemon=True)
            self.scan_thread.start()
            scan_method = 'ARP scanning (full network)' if self.use_arp else 'simple scanning (active connections only)'
            logger.info(f"Network scanner started. Using {scan_method}")
            logger.info(f"Device persistence: offline after {self.DEVICE_OFFLINE_TIMEOUT}s, removed after {self.DEVICE_REMOVAL_TIMEOUT}s")
            
            # Start Deep Security Engine
            def _start_dse():
                import time
                time.sleep(2)
                iface = self._get_hotspot_iface()
                if iface:
                    self.deep_security.start(self, iface)
            threading.Thread(target=_start_dse, daemon=True).start()
    
    def _scan_loop(self):
        """Background scanning loop — only scans hotspot network"""
        while self.scanning:
            try:
                local_ip = self.get_local_ip()
                if not local_ip:
                    # No hotspot active, clear devices and wait
                    if self.devices:
                        logger.info("Hotspot not active — no devices to scan. Waiting...")
                        self.devices = []
                        self.device_dict = {}
                    time.sleep(10)
                    continue
                
                if self.use_arp:
                    new_devices = self.scan_network_arp()
                else:
                    new_devices = self.scan_network_simple()
                
                # Merge new devices with existing ones
                self._merge_devices(new_devices)
                
            except Exception as e:
                logger.error(f"Scan loop error: {e}")
            time.sleep(3)  # Scan every 3 seconds
    
    def stop_scanning(self):
        """Stop background scanning"""
        self.scanning = False
        self.deep_security.stop()
    
    def get_devices(self) -> List[Dict[str, Any]]:
        """Get list of detected devices"""
        return self.devices
    
    def get_device_count(self) -> int:
        """Get count of detected devices"""
        return len(self.devices)
    
    def get_intrusions(self) -> List[Dict[str, Any]]:
        """Get list of intrusion alerts"""
        return self.intrusions
    
    def trust_device(self, mac: str):
        """Mark a device as trusted, remove all blocking layers"""
        mac_upper = mac.upper()
        self.known_devices.add(mac_upper)
        
        iface_name = self._get_hotspot_iface()
        
        # Update device status and remove static ARP
        for device in self.devices:
            if device['mac'].upper() == mac_upper:
                device['status'] = 'trusted'
                self._remove_static_arp_block(device['ip'], iface_name)
                break
        
        # Also check device_dict
        if mac_upper in self.device_dict:
            device = self.device_dict[mac_upper]
            device['status'] = 'trusted'
            self._remove_static_arp_block(device['ip'], iface_name)
        
        # Remove intrusion alerts for this device
        self.intrusions = [i for i in self.intrusions if i.get('device', {}).get('mac', '').upper() != mac_upper]
        
        # Immediately sync the devices list so the API reflects the change
        self.devices = list(self.device_dict.values())
    
    def block_device(self, mac: str):
        """Block a device using Static ARP poisoning on the ICS gateway"""
        mac_upper = mac.upper()
        
        device = None
        for d in self.devices:
            if d['mac'].upper() == mac_upper:
                device = d
                break
        
        if not device and mac_upper in self.device_dict:
            device = self.device_dict[mac_upper]
        
        if not device:
            return False
        
        device['status'] = 'blocked'
        if mac_upper in self.device_dict:
            self.device_dict[mac_upper]['status'] = 'blocked'
        
        target_ip = device['ip']
        iface_name = self._get_hotspot_iface()
        
        # Static ARP poisoning on OUR machine drops return packets to the device instantly
        success = self._add_static_arp_block(target_ip, iface_name)
        
        if success:
            logger.info(
                f"🚫 Device BLOCKED: {device.get('hostname', 'Unknown')} ({target_ip}) - MAC: {mac_upper} "
                f"[Static ARP: ✅]"
            )
            import time
            alert = {
                "level": "CRITICAL",
                "type": "MANUAL_BLOCK",
                "message": f"Manually blocked device: {device.get('hostname', 'Unknown')} ({target_ip})",
                "device": device,
                "timestamp": time.time(),
                "prevention": "Device internet access severed via Static ARP route."
            }
            # Only add if not already present
            if not any(a.get('device', {}).get('mac') == mac_upper and a.get('type') in ['MANUAL_BLOCK', 'AUTO_MITIGATION'] for a in self.intrusions):
                self.intrusions.append(alert)
        else:
            logger.warning(f"⚠️ Could not block {target_ip}. Run as Administrator!")
        
        # Immediately sync the devices list so the API reflects the change
        self.devices = list(self.device_dict.values())
        
        return success
    
    def unblock_device(self, mac: str):
        """Unblock a device and mark it as unknown"""
        mac_upper = mac.upper()
        
        device = None
        for d in self.devices:
            if d['mac'].upper() == mac_upper:
                device = d
                break
        
        if not device and mac_upper in self.device_dict:
            device = self.device_dict[mac_upper]
        
        if not device:
            return False
            
        # Optional: remove from known devices if it was there
        if mac_upper in self.known_devices:
            self.known_devices.remove(mac_upper)
            
        device['status'] = 'unknown'
        if mac_upper in self.device_dict:
            self.device_dict[mac_upper]['status'] = 'unknown'
        
        target_ip = device['ip']
        iface_name = self._get_hotspot_iface()
        
        # Remove the static ARP block
        success = self._remove_static_arp_block(target_ip, iface_name)
        
        if success:
            logger.info(f"✅ Device UNBLOCKED: {device.get('hostname', 'Unknown')} ({target_ip}) - MAC: {mac_upper}")
            import time
            alert = {
                "level": "INFO",
                "type": "MANUAL_UNBLOCK",
                "message": f"Manually unblocked device: {device.get('hostname', 'Unknown')} ({target_ip})",
                "device": device,
                "timestamp": time.time(),
                "prevention": "Device internet access restored. Marked as unknown."
            }
            self.intrusions.append(alert)
        else:
            logger.warning(f"⚠️ Could not unblock {target_ip}. Might not be blocked.")
        
        # Immediately sync the devices list so the API reflects the change
        self.devices = list(self.device_dict.values())
        
        return success
    
    def _get_hotspot_iface(self) -> str:
        """Get the hotspot network interface name"""
        try:
            local_ip = self.get_local_ip()
            for name, addrs in psutil.net_if_addrs().items():
                for addr in addrs:
                    if addr.family == socket.AF_INET and addr.address == local_ip:
                        return name
        except:
            pass
        return None
    
    def _add_static_arp_block(self, target_ip: str, iface_name: str) -> bool:
        """
        Add a static ARP entry on OUR machine mapping the target's IP to a fake MAC.
        This is the most effective block because:
        - ICS can't route response packets back to the device (fake MAC doesn't exist)
        - TCP handshakes fail (SYN-ACK can't be delivered)
        - Static entries persist and aren't overwritten by dynamic ARP
        """
        try:
            if not iface_name:
                logger.warning("Could not determine hotspot interface for static ARP")
                return False
            
            fake_mac = "de-ad-be-ef-00-00"
            
            # First delete any existing entry for this IP
            subprocess.run(
                ["netsh", "interface", "ipv4", "delete", "neighbors",
                 iface_name, target_ip],
                capture_output=True, timeout=10
            )
            
            # Add static ARP entry: target_ip -> fake MAC
            result = subprocess.run(
                ["netsh", "interface", "ipv4", "add", "neighbors",
                 iface_name, target_ip, fake_mac],
                capture_output=True, text=True, timeout=10
            )
            
            if result.returncode == 0:
                log_event("BLOCKED", f"✅ Static ARP block added: {target_ip} -> {fake_mac} on {iface_name}")
                return True
            else:
                logger.warning(f"Static ARP add failed: {result.stderr.strip()}")
                return False
                
        except Exception as e:
            logger.error(f"Failed to add static ARP for {target_ip}: {e}")
            return False
    
    def _remove_static_arp_block(self, target_ip: str, iface_name: str) -> bool:
        """Remove the static ARP entry to restore connectivity"""
        try:
            if not iface_name:
                return False
            
            result = subprocess.run(
                ["netsh", "interface", "ipv4", "delete", "neighbors",
                 iface_name, target_ip],
                capture_output=True, text=True, timeout=10
            )
            
            logger.info(f"✅ Static ARP entry removed for {target_ip}")
            return True
            
        except Exception as e:
            logger.error(f"Failed to remove static ARP for {target_ip}: {e}")
            return False
    
    
    
    

# Global scanner instance
from services.database import Database
ACTIVE_SESSION_ID = Database.create_session()

scanner = NetworkScanner()
scanner.start_scanning()


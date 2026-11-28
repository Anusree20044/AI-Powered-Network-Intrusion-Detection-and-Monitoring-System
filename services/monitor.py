import psutil
import socket
import time
import threading
from typing import Dict, Any, Optional, Callable
import math
from collections import deque

class NetworkMonitor:
    MIN_BW_THRESHOLD = 5.0      # Minimum Mbps baseline to prevent alerts on tiny spikes
    MIN_PPS_THRESHOLD = 500     # Minimum PPS baseline
    SNIFF_COOLDOWN = 2          # seconds between sniff triggers (fast reaction)
    ALERT_DEDUP_WINDOW = 3      # seconds — suppress duplicate high-traffic alerts
    MONITOR_INTERVAL = 2        # seconds — how often the background loop checks traffic

    def __init__(self):
        self.last_io = None
        self.last_time = time.time()
        self.history = []
        self.alerts = []
        self.last_sniff_time = 0.0
        self._last_alert_time = 0.0
        self._sniff_in_progress = False
        self._hotspot_iface = None       # cached interface name
        self._sniff_callback = None      # function to call when anomaly detected
        self._monitor_thread = None
        self._monitoring = False
        
        # Statistical AI Data
        self.bw_history = deque(maxlen=60)
        self.pps_history = deque(maxlen=60)
        
        # Latest computed stats (updated by background thread)
        self._latest_stats = {
            "bytes_sent": 0, "bytes_recv": 0,
            "packets_sent": 0, "packets_recv": 0,
            "upload_speed_mbps": 0.0, "download_speed_mbps": 0.0,
            "upload_pps": 0, "download_pps": 0,
            "timestamp": time.time(), "hotspot_active": False
        }

    # ------------------------------------------------------------------
    # Hotspot interface helpers
    # ------------------------------------------------------------------

    def _find_hotspot_interface(self) -> Optional[str]:
        """Find the network interface serving the hotspot (192.168.137.x)."""
        try:
            for iface_name, addresses in psutil.net_if_addrs().items():
                for addr in addresses:
                    if addr.family == socket.AF_INET and addr.address.startswith("192.168.137."):
                        return iface_name
        except Exception:
            pass
        return None

    def _get_hotspot_io(self):
        """Get net_io_counters for the hotspot interface only."""
        iface = self._find_hotspot_interface()
        if not iface:
            self._hotspot_iface = None
            return None
        self._hotspot_iface = iface
        try:
            per_nic = psutil.net_io_counters(pernic=True)
            return per_nic.get(iface)
        except Exception:
            return None

    def get_hotspot_iface_name(self) -> Optional[str]:
        """Return the cached hotspot interface name (used by scanner for sniffing)."""
        return self._hotspot_iface

    # ------------------------------------------------------------------
    # Sniff callback registration
    # ------------------------------------------------------------------

    def set_sniff_callback(self, callback: Callable):
        """Register a function to call when anomalous traffic is detected.
        Signature: callback() — runs in a separate thread."""
        self._sniff_callback = callback

    # ------------------------------------------------------------------
    # Background monitoring (independent of frontend polling)
    # ------------------------------------------------------------------

    def start_monitoring(self):
        """Start the background monitoring thread."""
        if self._monitoring:
            return
        self._monitoring = True
        self._monitor_thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self._monitor_thread.start()

    def stop_monitoring(self):
        self._monitoring = False

    def _monitor_loop(self):
        """Background loop: check hotspot traffic every MONITOR_INTERVAL seconds
        and auto-trigger sniffing when threshold is exceeded."""
        while self._monitoring:
            try:
                self._update_stats()
            except Exception:
                pass
            time.sleep(self.MONITOR_INTERVAL)

    def _safe_mean(self, data):
        if not data: return 0.0
        return sum(data) / len(data)

    def _safe_std(self, data, mean):
        if len(data) < 2: return 0.0
        variance = sum((x - mean) ** 2 for x in data) / (len(data) - 1)
        return math.sqrt(variance)

    def _update_stats(self):
        """Core stats computation — called by background thread."""
        current_time = time.time()
        current_io = self._get_hotspot_io()

        # No hotspot active
        if current_io is None:
            self.last_io = None
            self.last_time = current_time
            stats = {
                "bytes_sent": 0, "bytes_recv": 0,
                "packets_sent": 0, "packets_recv": 0,
                "upload_speed_mbps": 0.0, "download_speed_mbps": 0.0,
                "upload_pps": 0, "download_pps": 0,
                "timestamp": current_time, "hotspot_active": False
            }
            self._latest_stats = stats
            self._append_history(stats)
            return stats

        if self.last_io is None:
            self.last_io = current_io
            self.last_time = current_time
            stats = {
                "bytes_sent": current_io.bytes_sent, "bytes_recv": current_io.bytes_recv,
                "packets_sent": current_io.packets_sent, "packets_recv": current_io.packets_recv,
                "upload_speed_mbps": 0.0, "download_speed_mbps": 0.0,
                "upload_pps": 0, "download_pps": 0,
                "timestamp": current_time, "hotspot_active": True
            }
            self._latest_stats = stats
            return stats

        elapsed = current_time - self.last_time
        if elapsed <= 0:
            elapsed = 1

        bytes_sent = current_io.bytes_sent - self.last_io.bytes_sent
        bytes_recv = current_io.bytes_recv - self.last_io.bytes_recv
        packets_sent = current_io.packets_sent - self.last_io.packets_sent
        packets_recv = current_io.packets_recv - self.last_io.packets_recv

        sent_speed = (bytes_sent * 8) / (1024 * 1024) / elapsed
        recv_speed = (bytes_recv * 8) / (1024 * 1024) / elapsed
        
        sent_pps = packets_sent / elapsed
        recv_pps = packets_recv / elapsed

        self.last_io = current_io
        self.last_time = current_time

        stats = {
            "bytes_sent": current_io.bytes_sent,
            "bytes_recv": current_io.bytes_recv,
            "packets_sent": current_io.packets_sent,
            "packets_recv": current_io.packets_recv,
            "upload_speed_mbps": round(sent_speed, 2),
            "download_speed_mbps": round(recv_speed, 2),
            "upload_pps": round(sent_pps),
            "download_pps": round(recv_pps),
            "timestamp": current_time,
            "hotspot_active": True
        }

        # --- AI Statistical Anomaly Detection ---
        # Keep rolling history
        peak_current_bw = max(recv_speed, sent_speed)
        peak_current_pps = max(recv_pps, sent_pps)
        
        self.bw_history.append(peak_current_bw)
        self.pps_history.append(peak_current_pps)

        # Calculate Mean and StdDev (99.7% Rule for Anomaly Detection)
        mean_bw = self._safe_mean(self.bw_history)
        std_bw = self._safe_std(self.bw_history, mean_bw)
        
        mean_pps = self._safe_mean(self.pps_history)
        std_pps = self._safe_std(self.pps_history, mean_pps)

        # Dynamic baselines (using z-score > 3, with a floor to prevent false positives)
        dynamic_bw_threshold = max(self.MIN_BW_THRESHOLD, mean_bw + (3 * std_bw))
        dynamic_pps_threshold = max(self.MIN_PPS_THRESHOLD, mean_pps + (3 * std_pps))

        is_bandwidth_high = peak_current_bw > dynamic_bw_threshold
        is_pps_high = peak_current_pps > dynamic_pps_threshold
        
        if is_bandwidth_high or is_pps_high:
            peak = peak_current_bw
            peak_pps = peak_current_pps

            # Only trigger DDoS mitigation if there are actual client devices connected
            # (Device count > 1 means the server AND at least one client)
            try:
                from services.network_scanner import scanner
                device_count = scanner.get_device_count()
            except ImportError:
                device_count = 0

            if device_count > 1:
                # Trigger sniff with cooldown
                if (not self._sniff_in_progress
                        and current_time - self.last_sniff_time > self.SNIFF_COOLDOWN
                        and self._sniff_callback is not None):
                    self.last_sniff_time = current_time
                    self._sniff_in_progress = True
                    # Run sniff in a separate thread so the monitor loop isn't blocked
                    threading.Thread(target=self._run_sniff, daemon=True).start()

            # Deduplicated alert
            if current_time - self._last_alert_time > self.ALERT_DEDUP_WINDOW:
                prevention_msg = "Targeted packet sniff initiated to identify culprit device." if device_count > 1 else "Only server active. Traffic is safe."
                
                alert_reason = []
                if is_bandwidth_high: alert_reason.append(f"{round(peak, 2)} Mbps (Stat Anomaly)")
                if is_pps_high: alert_reason.append(f"{round(peak_pps)} PPS (Stat Anomaly)")
                
                alert = {
                    "level": "WARNING",
                    "message": f"AI Anomaly detected: {' | '.join(alert_reason)}",
                    "timestamp": current_time,
                    "prevention": prevention_msg
                }
                self.alerts.append(alert)
                self._last_alert_time = current_time

        self._latest_stats = stats
        self._append_history(stats)
        return stats

    def _run_sniff(self):
        """Execute the registered sniff callback and reset the guard flag."""
        try:
            if self._sniff_callback:
                self._sniff_callback()
        finally:
            self._sniff_in_progress = False

    def _append_history(self, stats):
        self.history.append(stats)
        if len(self.history) > 60:
            self.history.pop(0)

    # ------------------------------------------------------------------
    # Public API (called by FastAPI routes)
    # ------------------------------------------------------------------

    def get_network_stats(self) -> Dict[str, Any]:
        """Return the latest stats snapshot computed by the background thread."""
        return dict(self._latest_stats)

    def mark_sniff_started(self):
        self._sniff_in_progress = True

    def mark_sniff_finished(self):
        self._sniff_in_progress = False

    def get_history(self):
        return self.history

    def get_alerts(self):
        return self.alerts

monitor = NetworkMonitor()

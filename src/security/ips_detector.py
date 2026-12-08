import time
from collections import defaultdict

class IPSDetector:
    def __init__(self, scan_limit=10, syn_limit=50, window=5):
        self.scan_tracker = defaultdict(list)
        self.syn_tracker = defaultdict(list)
        self.scan_limit = scan_limit
        self.syn_limit = syn_limit
        self.window = window

    def check_attack(self, src_ip, dst_port, flags):
        now = time.time()
        if flags == "S":
            # SYN Flood Check
            self.syn_tracker[src_ip] = [t for t in self.syn_tracker[src_ip] if now - t < self.window]
            self.syn_tracker[src_ip].append(now)
            if len(self.syn_tracker[src_ip]) > self.syn_limit:
                return True, "SYN Flood Attack Detected"

            # Port Scan Check
            self.scan_tracker[src_ip] = [(t, p) for t, p in self.scan_tracker[src_ip] if now - t < self.window]
            self.scan_tracker[src_ip].append((now, dst_port))
            unique_ports = set(p for _, p in self.scan_tracker[src_ip])
            if len(unique_ports) > self.scan_limit:
                return True, f"Port Scan Detected ({len(unique_ports)} ports)"

        return False, "Clean"

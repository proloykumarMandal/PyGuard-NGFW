import time
import yaml
from netfilterqueue import NetfilterQueue
from scapy.all import IP, TCP, Raw
from src.core.state_tracker import StateTracker
from src.security.ips_detector import IPSDetector
from src.security.dpi_inspector import DPIInspector

with open("rules.yaml", "r") as f:
    config = yaml.safe_load(f)

BLOCKED_IPS = set(config.get("blocked_ips", []))
BLOCKED_PORTS = set(config.get("blocked_ports", []))
LOG_FILE = config["firewall_settings"]["log_file"]

state_tracker = StateTracker()
ips = IPSDetector(
    scan_limit=config["ips_thresholds"]["port_scan_limit"],
    syn_limit=config["ips_thresholds"]["syn_flood_limit"],
    window=config["ips_thresholds"]["time_window_seconds"]
)
dpi = DPIInspector(signatures=config.get("dpi_signatures", []))

def log_event(action, src_ip, dst_port, reason):
    timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
    entry = f"{timestamp},{action},{src_ip},{dst_port},{reason}\n"
    print(f"[{timestamp}] [{action}] {src_ip}:{dst_port} -> {reason}")
    with open(LOG_FILE, "a") as f:
        f.write(entry)

def process_packet(packet):
    pkt = IP(packet.get_payload())
    src_ip = pkt.src
    dst_ip = pkt.dst

    if src_ip in BLOCKED_IPS:
        log_event("DROP", src_ip, "N/A", "Blacklisted IP")
        packet.drop()
        return

    if pkt.haslayer(TCP):
        src_port = pkt[TCP].sport
        dst_port = pkt[TCP].dport
        flags = pkt[TCP].flags

        if dst_port in BLOCKED_PORTS:
            log_event("DROP", src_ip, dst_port, "Blocked Port")
            packet.drop()
            return

        # 1. IPS Check
        is_attack, reason = ips.check_attack(src_ip, dst_port, flags)
        if is_attack:
            BLOCKED_IPS.add(src_ip)
            log_event("AUTO-BAN", src_ip, dst_port, reason)
            packet.drop()
            return

        # 2. DPI Payload Check
        if pkt.haslayer(Raw):
            is_malicious, dpi_reason = dpi.inspect_payload(pkt[Raw].load)
            if is_malicious:
                log_event("DROP-DPI", src_ip, dst_port, dpi_reason)
                packet.drop()
                return

        # 3. Stateful Check (External traffic)
        if src_ip != "127.0.0.1":
            if not state_tracker.track_tcp(src_ip, src_port, dst_ip, dst_port, flags):
                log_event("DROP", src_ip, dst_port, "Out-of-state TCP Packet")
                packet.drop()
                return

    packet.accept()

if __name__ == "__main__":
    with open(LOG_FILE, "w") as f:
        f.write("Timestamp,Action,Source_IP,Dest_Port,Reason\n")

    nfqueue = NetfilterQueue()
    nfqueue.bind(1, process_packet)
    print("[*] PyGuard-NGFW Running... Press Ctrl+C to stop.")
    try:
        nfqueue.run()
    except KeyboardInterrupt:
        print("\n[*] Shutting down firewall...")
    finally:
        nfqueue.unbind()

from src.core.state_tracker import StateTracker
from src.security.ips_detector import IPSDetector
from src.security.dpi_inspector import DPIInspector

def test_state_tracker():
    tracker = StateTracker()
    assert tracker.track_tcp("10.0.0.1", 1234, "10.0.0.2", 80, "S") is True
    assert tracker.track_tcp("10.0.0.2", 80, "10.0.0.1", 1234, "SA") is True
    assert tracker.track_tcp("10.0.0.9", 5555, "10.0.0.2", 80, "A") is False

def test_dpi_inspector():
    dpi = DPIInspector(["' OR 1=1", "<script>"])
    assert dpi.inspect_payload(b"GET /login?user=' OR 1=1")[0] is True
    assert dpi.inspect_payload(b"GET /index.html")[0] is False

def test_ips_port_scan():
    ips = IPSDetector(scan_limit=3, syn_limit=50, window=5)
    for port in range(1, 5):
        attack, _ = ips.check_attack("192.168.1.100", port, "S")
    assert attack is True

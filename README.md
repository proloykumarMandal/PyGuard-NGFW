# 🛡️ PyGuard-NGFW: Stateful Firewall, DPI & Automated IPS

![CI Status](https://github.com)
![Python](https://shields.io)
![Platform](https://shields.io)
![License](https://shields.io)

**PyGuard-NGFW** is an enterprise-inspired, user-space Next-Generation Firewall (NGFW) and Intrusion Prevention System (IPS) built for Linux. Using `NetfilterQueue` and `Scapy`, it intercepts live kernel traffic to enforce stateful TCP tracking, inspect packet payloads (DPI), and autonomously block network attacks in real time.

## ✨ Core Security Capabilities
* **Stateful Packet Inspection (SPI):** Tracks full TCP 3-way handshakes (`SYN` -> `SYN-ACK` -> `ACK`) to block out-of-state or spoofed packets.
* **Deep Packet Inspection (DPI):** Scans raw TCP payloads to detect and drop application-layer attacks like SQL Injection (`' OR 1=1`) and XSS (`<script>`).
* **Automated IPS Engine:** Detects **Port Scans** and **SYN Floods** within configurable time windows and dynamically blacklists malicious IPs.
* **Real-Time SOC Dashboard:** Interactive Streamlit web interface displaying live threat metrics, attack breakdowns, and packet drop logs.

## 🏗️ System Architecture
```text
[Network Traffic] ---> [Linux Kernel (iptables NFQUEUE)] ---> [PyGuard Engine]
                                                                 ├── 1. Blacklist & Port Check (YAML)
                                                                 ├── 2. IPS Engine (Port Scan / SYN Flood)
                                                                 ├── 3. DPI Engine (Payload Signature Scan)
                                                                 ├── 4. TCP State Tracker (SPI)
                                                                 └── 5. Decision: ACCEPT / DROP + SOC Log
```

## 🚀 Quick Start (Linux)
```bash
# 1. Install system & Python dependencies
sudo apt update && sudo apt install -y build-essential python3-dev libnetfilter-queue-dev
git clone https://github.com
cd PyGuard-NGFW
pip3 install -r requirements.txt

# 2. Route incoming traffic to NFQUEUE & start firewall
sudo iptables -I INPUT -j NFQUEUE --queue-num 1
sudo PYTHONPATH=. python3 src/core/engine.py

# 3. Launch SOC Dashboard (in a new terminal)
streamlit run src/dashboard/app.py
```
*(Note: Run `sudo iptables -F` after stopping the firewall to flush routing rules.)*

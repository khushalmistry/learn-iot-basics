# IoT Network Traffic Analysis

## Learning Objectives
- Capture and analyze IoT device network traffic comprehensively
- Identify anomalous communication patterns and data exfiltration
- Use Wireshark, tcpdump, and specialized IoT traffic tools
- Perform man-in-the-middle attacks on IoT protocols
- Decode proprietary and custom IoT protocols

## 1. Traffic Capture Fundamentals

### 1.1 Capture Methods for IoT Networks

#### Passive Sniffing
```bash
# Monitor mode on wireless interface
sudo airmon-ng start wlan0

# Capture all traffic on IoT VLAN
sudo tcpdump -i eth0 -w iot_capture.pcap -v

# Capture with specific BPF filter for IoT ports
sudo tcpdump -i any port 1883 or port 8883 or port 5683 or port 5684 -w iot_protocols.pcap

# Ring buffer capture (continuous monitoring)
sudo tcpdump -i eth0 -w iot_traffic_%Y%m%d_%H%M%S.pcap -G 3600 -W 24
```

#### Active Interception (MITM)
```bash
# ARP spoofing with arpspoof
sudo arpspoof -i eth0 -t <device_ip> <gateway_ip>
sudo arpspoof -i eth0 -t <gateway_ip> <device_ip>

# Using ettercap for MITM
sudo ettercap -T -q -i eth0 -M arp:remote /<device_ip>// /<gateway_ip>//

# mitmproxy for HTTP/HTTPS interception
mitmproxy --mode transparent --listen-port 8080 --ssl-insecure

# Using Bettercap
sudo bettercap -iface eth0
> net.probe on
> set arp.spoof.targets <device_ip>
> arp.spoof on
> net.sniff on
```

#### Network Tap Setup
```
Physical Network Tap:
┌────────┐     ┌──────────┐     ┌─────────┐
│IoT     │────>│ Network  │────>│ Gateway │
│Device  │<────│   Tap    │<────│/Router  │
└────────┘     └────┬─────┘     └─────────┘
                    │
                    v
              ┌──────────┐
              │ Analysis  │
              │ Workstation│
              └──────────┘
```

### 1.2 Wireshark IoT Analysis

#### Custom IoT Display Filters
```
# MQTT traffic
mqtt
mqtt.msgtype == 3  # PUBLISH messages
mqtt.topic contains "password"
mqtt.msg matches "(?i)(admin|root|password)"

# CoAP traffic
coap
coap.code == 0x02  # POST requests
coap.opt.uri_path contains "config"

# DNS queries from IoT devices
dns && ip.src == 10.0.0.0/24
dns.qry.name contains "amazonaws.com"

# TLS analysis
tls.handshake.type == 1  # Client Hello
tls.handshake.extensions_server_name contains "iot"
tls.record.version == 0x0301  # TLS 1.0 (weak)

# Modbus (ICS/SCADA)
modbus
modbus.func_code == 5  # Write Single Coil

# BACnet (Building Automation)
bacnet
```

#### IoT Protocol Dissectors
```lua
-- Custom Wireshark dissector for proprietary IoT protocol
local iot_proto = Proto("custom_iot", "Custom IoT Protocol")

local f_cmd = ProtoField.uint8("custom_iot.cmd", "Command", base.HEX)
local f_len = ProtoField.uint16("custom_iot.len", "Length", base.DEC)
local f_data = ProtoField.bytes("custom_iot.data", "Data")
local f_checksum = ProtoField.uint16("custom_iot.checksum", "Checksum", base.HEX)

iot_proto.fields = { f_cmd, f_len, f_data, f_checksum }

function iot_proto.dissector(buffer, pinfo, tree)
    pinfo.cols.protocol = "CUSTOM_IOT"
    local subtree = tree:add(iot_proto, buffer(), "Custom IoT Protocol")
    subtree:add(f_cmd, buffer(0,1))
    subtree:add(f_len, buffer(1,2))
    local data_len = buffer(1,2):uint()
    if data_len > 0 then
        subtree:add(f_data, buffer(3, data_len))
    end
    subtree:add(f_checksum, buffer(3 + data_len, 2))
end

local tcp_table = DissectorTable.get("tcp.port")
tcp_table:add(12345, iot_proto)
```

### 1.3 Automated Traffic Analysis with Zeek
```bash
# Install Zeek
sudo apt install zeek

# Analyze pcap file
zeek -r iot_capture.pcap

# Custom Zeek script for IoT anomaly detection
# iot-monitor.zeek
@load base/frameworks/notice

module IoTMonitor;

export {
    redef enum Notice::Type += {
        IoT_Unusual_Port,
        IoT_Large_Transfer,
        IoT_DNS_Anomaly,
        IoT_New_Connection,
    };

    const iot_subnet = 10.0.1.0/24;
    const allowed_ports: set[port] = { 80/tcp, 443/tcp, 1883/tcp, 8883/tcp, 53/udp, 123/udp };
}

event connection_established(c: connection) {
    if (c$id$orig_h in iot_subnet) {
        if (c$id$resp_p !in allowed_ports) {
            NOTICE([
                $note=IoT_Unusual_Port,
                $msg=fmt("IoT device %s connected to unusual port %s", c$id$orig_h, c$id$resp_p),
                $conn=c
            ]);
        }
    }
}
```

## 2. Protocol-Specific Analysis

### 2.1 HTTP/HTTPS Analysis
```bash
# Extract HTTP objects from pcap
tshark -r capture.pcap --export-objects http,exported_objects/

# Find credentials in HTTP traffic
tshark -r capture.pcap -Y "http.request.method == POST" \
  -T fields -e ip.src -e http.host -e http.request.uri -e http.file_data

# SSL/TLS stripping detection
tshark -r capture.pcap -Y "http.request.uri contains \"login\" or http.request.uri contains \"password\""

# Certificate analysis
tshark -r capture.pcap -Y "tls.handshake.type == 11" \
  -T fields -e x509sat.uTF8String -e x509ce.dNSName

# Decrypt HTTPS with SSLKEYLOGFILE
SSLKEYLOGFILE=/tmp/sslkeys.log curl https://iot-device.local
tshark -r capture.pcap -o tls.keylog_file:/tmp/sslkeys.log
```

### 2.2 DNS Analysis for IoT
```bash
# Extract all DNS queries from IoT devices
tshark -r capture.pcap -Y "dns.flags.response == 0 && ip.src == 10.0.1.0/24" \
  -T fields -e ip.src -e dns.qry.name -e dns.qry.type | sort -u

# Find DNS tunneling indicators
tshark -r capture.pcap -Y "dns" -T fields -e dns.qry.name | \
  awk '{print length, $0}' | sort -rn | head -20

# Detect DGA (Domain Generation Algorithm) domains
tshark -r capture.pcap -Y "dns.flags.rcode == 3" \
  -T fields -e dns.qry.name | sort | uniq -c | sort -rn

# DNS rebinding detection
tshark -r capture.pcap -Y "dns.a" \
  -T fields -e dns.qry.name -e dns.a | \
  awk '{if ($2 ~ /^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01]))/) print "REBINDING: " $0}'
```

### 2.3 Cloud Communication Analysis
```python
#!/usr/bin/env python3
"""Analyze IoT device cloud communications"""

from scapy.all import *
from collections import defaultdict
import json

class IoTCloudAnalyzer:
    def __init__(self, pcap_file):
        self.packets = rdpcap(pcap_file)
        self.connections = defaultdict(lambda: {"count": 0, "bytes": 0, "ports": set()})
        self.dns_queries = defaultdict(list)
        self.suspicious = []

    def analyze(self):
        for pkt in self.packets:
            if IP in pkt:
                src = pkt[IP].src
                dst = pkt[IP].dst
                if self._is_iot_device(src):
                    key = f"{src} -> {dst}"
                    self.connections[key]["count"] += 1
                    self.connections[key]["bytes"] += len(pkt)
                    if TCP in pkt:
                        self.connections[key]["ports"].add(pkt[TCP].dport)

            if DNS in pkt and pkt[DNS].qr == 0:
                query = pkt[DNS].qd.qname.decode()
                self.dns_queries[pkt[IP].src].append(query)

        self._detect_anomalies()
        return self._generate_report()

    def _is_iot_device(self, ip):
        return ip.startswith("10.0.1.")

    def _detect_anomalies(self):
        for conn, data in self.connections.items():
            if data["bytes"] > 10_000_000:
                self.suspicious.append(f"Large data transfer: {conn} ({data['bytes']} bytes)")
            if len(data["ports"]) > 10:
                self.suspicious.append(f"Many ports used: {conn} ({len(data['ports'])} ports)")

        for device, queries in self.dns_queries.items():
            unique_domains = set(q.split('.')[-3] for q in queries if len(q.split('.')) >= 3)
            if len(unique_domains) > 50:
                self.suspicious.append(f"Excessive unique domains from {device}: {len(unique_domains)}")

    def _generate_report(self):
        return {
            "total_connections": len(self.connections),
            "top_talkers": sorted(self.connections.items(), key=lambda x: x[1]["bytes"], reverse=True)[:10],
            "suspicious_activity": self.suspicious,
            "dns_summary": {k: len(v) for k, v in self.dns_queries.items()}
        }

analyzer = IoTCloudAnalyzer("iot_capture.pcap")
report = analyzer.analyze()
print(json.dumps(report, indent=2, default=str))
```

## 3. Man-in-the-Middle Techniques

### 3.1 SSL/TLS Interception
```bash
# Generate CA certificate for MITM
openssl req -new -x509 -days 365 -extensions v3_ca \
  -keyout ca-key.pem -out ca-cert.pem -subj "/CN=IoT MITM CA"

# mitmproxy with custom CA
mitmproxy --mode transparent \
  --set confdir=~/.mitmproxy \
  --ssl-insecure \
  --set block_global=false

# SSLsplit for transparent interception
sslsplit -D -l connections.log \
  -j /tmp/sslsplit/ -S /tmp/sslsplit/logdir/ \
  -k ca-key.pem -c ca-cert.pem \
  ssl 0.0.0.0 8443 tcp 0.0.0.0 8080

# iptables redirect for transparent proxy
sudo iptables -t nat -A PREROUTING -i eth0 -p tcp --dport 443 -j REDIRECT --to-port 8443
sudo iptables -t nat -A PREROUTING -i eth0 -p tcp --dport 80 -j REDIRECT --to-port 8080
```

### 3.2 Protocol Downgrade Attacks
```python
#!/usr/bin/env python3
"""Force IoT device to use weaker protocols"""

from scapy.all import *
from netfilterqueue import NetfilterQueue
import re

def process_packet(pkt):
    data = pkt.get_payload()
    ip = IP(data)

    # Detect TLS Client Hello and modify
    if Raw in ip and ip[TCP].dport == 443:
        payload = bytes(ip[Raw])
        # Check for TLS Client Hello (0x16 0x03)
        if payload[0:2] == b'\x16\x03':
            # Remove strong cipher suites, keep weak ones
            print(f"[*] Intercepted TLS handshake from {ip.src}")
            # Implementation: modify supported_versions extension
            # to remove TLS 1.3, force TLS 1.2 or lower

    pkt.accept()

# Setup iptables queue
# sudo iptables -I FORWARD -p tcp --dport 443 -j NFQUEUE --queue-num 1
nfqueue = NetfilterQueue()
nfqueue.bind(1, process_packet)
nfqueue.run()
```

## 4. Data Exfiltration Detection

### 4.1 Behavioral Analysis
```python
#!/usr/bin/env python3
"""Detect data exfiltration from IoT devices"""

import pandas as pd
from scapy.all import *
from datetime import datetime
import numpy as np

class ExfiltrationDetector:
    def __init__(self, pcap_file, iot_subnet="10.0.1.0/24"):
        self.packets = rdpcap(pcap_file)
        self.iot_subnet = iot_subnet
        self.baseline = {}
        self.alerts = []

    def build_baseline(self, training_hours=24):
        """Build normal behavior baseline"""
        flows = {}
        for pkt in self.packets:
            if IP in pkt:
                src = pkt[IP].src
                if self._in_subnet(src):
                    ts = float(pkt.time)
                    hour = datetime.fromtimestamp(ts).hour
                    key = (src, hour)
                    if key not in flows:
                        flows[key] = {"bytes_out": 0, "packets": 0, "unique_dst": set()}
                    flows[key]["bytes_out"] += len(pkt)
                    flows[key]["packets"] += 1
                    flows[key]["unique_dst"].add(pkt[IP].dst)

        # Calculate baseline statistics
        for device_hour, data in flows.items():
            device = device_hour[0]
            if device not in self.baseline:
                self.baseline[device] = {"avg_bytes": [], "avg_packets": [], "avg_dst": []}
            self.baseline[device]["avg_bytes"].append(data["bytes_out"])
            self.baseline[device]["avg_packets"].append(data["packets"])
            self.baseline[device]["avg_dst"].append(len(data["unique_dst"]))

        for device in self.baseline:
            for metric in self.baseline[device]:
                values = self.baseline[device][metric]
                self.baseline[device][metric] = {
                    "mean": np.mean(values),
                    "std": np.std(values),
                    "threshold": np.mean(values) + 3 * np.std(values)
                }

    def detect(self):
        """Detect anomalous exfiltration patterns"""
        self.build_baseline()
        # Check for deviations from baseline
        for device, metrics in self.baseline.items():
            for metric_name, stats in metrics.items():
                if stats["std"] == 0:
                    continue
                print(f"[*] {device} - {metric_name}: mean={stats['mean']:.0f}, threshold={stats['threshold']:.0f}")
        return self.alerts

    def _in_subnet(self, ip):
        return ip.startswith("10.0.1.")

detector = ExfiltrationDetector("iot_capture.pcap")
alerts = detector.detect()
```

## 5. Hands-On Lab: Complete Traffic Analysis

### Lab Setup
```bash
# Create isolated IoT analysis network
sudo docker network create --subnet=10.0.1.0/24 iot-lab

# Run vulnerable IoT simulator
sudo docker run -d --network iot-lab --ip 10.0.1.10 --name iot-device \
  iotgoat/iotgoat:latest

# Run MQTT broker
sudo docker run -d --network iot-lab --ip 10.0.1.20 --name mqtt-broker \
  -p 1883:1883 eclipse-mosquitto

# Run analysis workstation
sudo docker run -it --network iot-lab --ip 10.0.1.100 --name analyst \
  --cap-add NET_ADMIN --cap-add NET_RAW \
  kalilinux/kali-rolling
```

### Exercise: Full Protocol Analysis
1. Capture 10 minutes of IoT device traffic
2. Identify all protocols in use
3. Extract any credentials transmitted in cleartext
4. Map all external endpoints the device communicates with
5. Identify any suspicious or anomalous patterns
6. Write custom Wireshark dissector for any unknown protocols
7. Generate a comprehensive traffic analysis report

## Summary
- Master traffic capture with tcpdump, Wireshark, and network taps
- Analyze IoT-specific protocols (MQTT, CoAP, Modbus, BACnet)
- Perform MITM attacks and SSL/TLS interception
- Detect data exfiltration and anomalous behavior
- Write custom protocol dissectors and analysis scripts
- Use Zeek for automated network monitoring

---
*Next: [API Security Testing](api-security-testing.md)*

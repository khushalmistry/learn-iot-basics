# Custom Scripts and Automation for IoT Pentesting

## Module Overview

Automation is essential for efficient IoT security assessments. This module provides ready-to-use scripts and frameworks for common IoT pentesting tasks, plus guidance on building your own automation tools.

**Prerequisites:** Python 3 proficiency, Bash scripting, Modules 1-12

---

## 1. Reconnaissance Automation

### 1.1 IoT Device Discovery Script

```python
#!/usr/bin/env python3
"""iot_discover.py - Automated IoT device discovery on local network"""

import nmap
import json
import sys
from datetime import datetime

class IoTDiscovery:
    def __init__(self, target_range):
        self.scanner = nmap.PortScanner()
        self.target = target_range
        self.results = []
        
        # Common IoT ports
        self.iot_ports = {
            23: 'Telnet',
            80: 'HTTP',
            443: 'HTTPS',
            554: 'RTSP',
            1883: 'MQTT',
            8883: 'MQTT-TLS',
            5683: 'CoAP',
            8080: 'HTTP-Alt',
            8443: 'HTTPS-Alt',
            502: 'Modbus',
            102: 'S7comm',
            44818: 'EtherNet/IP',
            47808: 'BACnet',
            4840: 'OPC-UA',
            8123: 'Home-Assistant',
            1900: 'UPnP/SSDP',
            5353: 'mDNS',
            6667: 'IRC',
        }
    
    def scan(self):
        """Run port scan on target range"""
        ports = ','.join(str(p) for p in self.iot_ports.keys())
        print(f"[*] Scanning {self.target} on IoT ports...")
        
        self.scanner.scan(
            hosts=self.target,
            ports=ports,
            arguments='-sV -sC --open -T4'
        )
        
        for host in self.scanner.all_hosts():
            device = {
                'ip': host,
                'hostname': self.scanner[host].hostname(),
                'state': self.scanner[host].state(),
                'open_ports': [],
                'services': [],
                'iot_indicators': []
            }
            
            for proto in self.scanner[host].all_protocols():
                ports = self.scanner[host][proto].keys()
                for port in sorted(ports):
                    port_info = self.scanner[host][proto][port]
                    if port_info['state'] == 'open':
                        service = {
                            'port': port,
                            'protocol': self.iot_ports.get(port, 'Unknown'),
                            'service': port_info.get('name', ''),
                            'product': port_info.get('product', ''),
                            'version': port_info.get('version', ''),
                        }
                        device['open_ports'].append(port)
                        device['services'].append(service)
            
            # Identify IoT indicators
            device['iot_indicators'] = self.classify_device(device)
            self.results.append(device)
        
        return self.results
    
    def classify_device(self, device):
        """Classify device type based on open ports and services"""
        indicators = []
        ports = set(device['open_ports'])
        
        if 554 in ports:
            indicators.append('IP Camera (RTSP)')
        if 1883 in ports or 8883 in ports:
            indicators.append('MQTT Device/Broker')
        if 502 in ports:
            indicators.append('Modbus (ICS/SCADA)')
        if 102 in ports:
            indicators.append('Siemens S7 (ICS)')
        if 47808 in ports:
            indicators.append('BACnet (Building Automation)')
        if 23 in ports:
            indicators.append('Telnet Enabled (HIGH RISK)')
        if 8123 in ports:
            indicators.append('Home Assistant')
        if 5683 in ports:
            indicators.append('CoAP Device')
        if 80 in ports and not (443 in ports):
            indicators.append('HTTP Only (No TLS)')
        
        return indicators
    
    def report(self, output_file=None):
        """Generate discovery report"""
        report = {
            'scan_date': datetime.now().isoformat(),
            'target': self.target,
            'total_hosts': len(self.results),
            'devices': self.results
        }
        
        if output_file:
            with open(output_file, 'w') as f:
                json.dump(report, f, indent=2)
            print(f"[+] Report saved to {output_file}")
        
        # Print summary
        print(f"\n{'='*60}")
        print(f"IoT Discovery Report - {report['scan_date']}")
        print(f"{'='*60}")
        print(f"Target: {self.target}")
        print(f"Devices found: {len(self.results)}")
        
        for device in self.results:
            print(f"\n--- {device['ip']} ({device['hostname'] or 'unknown'}) ---")
            print(f"  Open ports: {device['open_ports']}")
            for svc in device['services']:
                print(f"  {svc['port']}/{svc['protocol']}: "
                      f"{svc['product']} {svc['version']}")
            if device['iot_indicators']:
                print(f"  IoT Indicators:")
                for ind in device['iot_indicators']:
                    print(f"    [!] {ind}")

if __name__ == '__main__':
    target = sys.argv[1] if len(sys.argv) > 1 else '192.168.1.0/24'
    scanner = IoTDiscovery(target)
    scanner.scan()
    scanner.report('iot_discovery.json')
```

### 1.2 MQTT Reconnaissance

```python
#!/usr/bin/env python3
"""mqtt_recon.py - MQTT broker reconnaissance and topic enumeration"""

import paho.mqtt.client as mqtt
import sys
import time
import json
from collections import defaultdict

class MQTTRecon:
    def __init__(self, broker, port=1883):
        self.broker = broker
        self.port = port
        self.topics = defaultdict(list)
        self.message_count = 0
        self.client = mqtt.Client(client_id="iot_recon")
        self.client.on_connect = self.on_connect
        self.client.on_message = self.on_message
    
    def on_connect(self, client, userdata, flags, rc):
        codes = {
            0: "Connected",
            1: "Incorrect protocol",
            2: "Invalid client ID",
            3: "Server unavailable",
            4: "Bad credentials",
            5: "Not authorized"
        }
        print(f"[*] Connection: {codes.get(rc, 'Unknown')}")
        if rc == 0:
            # Subscribe to all topics
            client.subscribe('#', qos=0)
            client.subscribe('$SYS/#', qos=0)
            print("[+] Subscribed to # and $SYS/#")
    
    def on_message(self, client, userdata, msg):
        self.message_count += 1
        payload = msg.payload.decode(errors='replace')[:200]
        self.topics[msg.topic].append({
            'payload': payload,
            'qos': msg.qos,
            'retain': msg.retain
        })
        print(f"  [{msg.topic}] {payload[:80]}")
    
    def try_anonymous(self):
        """Test anonymous access"""
        print(f"[*] Testing anonymous access to {self.broker}:{self.port}")
        try:
            self.client.connect(self.broker, self.port, keepalive=60)
            self.client.loop_start()
            return True
        except Exception as e:
            print(f"[-] Anonymous failed: {e}")
            return False
    
    def try_credentials(self, username, password):
        """Test specific credentials"""
        print(f"[*] Trying {username}:{password}")
        client = mqtt.Client()
        client.username_pw_set(username, password)
        try:
            client.connect(self.broker, self.port, keepalive=10)
            client.disconnect()
            print(f"[+] Valid: {username}:{password}")
            return True
        except:
            return False
    
    def brute_force(self):
        """Test common MQTT credentials"""
        creds = [
            ('', ''), ('admin', 'admin'), ('admin', 'password'),
            ('admin', '1234'), ('mqtt', 'mqtt'), ('user', 'user'),
            ('guest', 'guest'), ('iot', 'iot'), ('test', 'test'),
            ('mosquitto', 'mosquitto'), ('admin', 'public'),
        ]
        for user, passwd in creds:
            if self.try_credentials(user, passwd):
                return (user, passwd)
        return None
    
    def monitor(self, duration=30):
        """Monitor topics for specified duration"""
        print(f"[*] Monitoring for {duration} seconds...")
        time.sleep(duration)
        self.client.loop_stop()
        self.client.disconnect()
    
    def report(self):
        """Print findings"""
        print(f"\n{'='*60}")
        print(f"MQTT Recon Report - {self.broker}:{self.port}")
        print(f"{'='*60}")
        print(f"Total messages captured: {self.message_count}")
        print(f"Unique topics: {len(self.topics)}")
        print(f"\nTopics discovered:")
        for topic, messages in sorted(self.topics.items()):
            print(f"  {topic} ({len(messages)} messages)")
            if messages:
                print(f"    Last: {messages[-1]['payload'][:60]}")

if __name__ == '__main__':
    broker = sys.argv[1] if len(sys.argv) > 1 else 'localhost'
    recon = MQTTRecon(broker)
    if recon.try_anonymous():
        recon.monitor(duration=30)
        recon.report()
    else:
        print("[*] Trying common credentials...")
        recon.brute_force()
```

---

## 2. Firmware Analysis Automation

### 2.1 Firmware Security Scanner

```bash
#!/bin/bash
# firmware_scan.sh - Automated firmware security analysis

FIRMWARE=$1
OUTPUT_DIR="fw_analysis_$(date +%Y%m%d_%H%M%S)"

if [ -z "$FIRMWARE" ]; then
    echo "Usage: $0 <firmware_file>"
    exit 1
fi

mkdir -p "$OUTPUT_DIR"
echo "[*] Analyzing: $FIRMWARE"
echo "[*] Output: $OUTPUT_DIR"

# File info
echo "[*] File identification..."
file "$FIRMWARE" > "$OUTPUT_DIR/file_info.txt"
md5sum "$FIRMWARE" >> "$OUTPUT_DIR/file_info.txt"
sha256sum "$FIRMWARE" >> "$OUTPUT_DIR/file_info.txt"

# Entropy analysis
echo "[*] Entropy analysis..."
binwalk -E "$FIRMWARE" > "$OUTPUT_DIR/entropy.txt" 2>&1

# Extract filesystem
echo "[*] Extracting firmware..."
binwalk -Me "$FIRMWARE" -C "$OUTPUT_DIR/extracted" 2>&1 | tee "$OUTPUT_DIR/extraction.txt"

# Find the extracted filesystem root
FS_ROOT=$(find "$OUTPUT_DIR/extracted" -name "squashfs-root" -o -name "rootfs" | head -1)
if [ -z "$FS_ROOT" ]; then
    FS_ROOT=$(find "$OUTPUT_DIR/extracted" -name "etc" -type d | head -1)
    FS_ROOT=$(dirname "$FS_ROOT")
fi

if [ -z "$FS_ROOT" ]; then
    echo "[-] Could not find filesystem root"
    exit 1
fi
echo "[+] Filesystem root: $FS_ROOT"

# Search for credentials
echo "[*] Searching for credentials..."
{
    echo "=== /etc/passwd ==="
    cat "$FS_ROOT/etc/passwd" 2>/dev/null
    echo -e "\n=== /etc/shadow ==="
    cat "$FS_ROOT/etc/shadow" 2>/dev/null
    echo -e "\n=== Hardcoded passwords ==="
    grep -r "password\|passwd\|secret\|api_key\|token" "$FS_ROOT/etc/" 2>/dev/null
    echo -e "\n=== SSH keys ==="
    find "$FS_ROOT" -name "*.pem" -o -name "*.key" -o -name "id_rsa*" -o -name "authorized_keys" 2>/dev/null
} > "$OUTPUT_DIR/credentials.txt"

# Search for encryption keys
echo "[*] Searching for crypto keys..."
{
    grep -rl "BEGIN.*PRIVATE KEY\|BEGIN CERTIFICATE\|BEGIN RSA" "$FS_ROOT" 2>/dev/null
    find "$FS_ROOT" -name "*.pem" -o -name "*.crt" -o -name "*.key" -o -name "*.p12" 2>/dev/null
} > "$OUTPUT_DIR/crypto_keys.txt"

# Search for URLs and IPs
echo "[*] Extracting URLs and IPs..."
{
    echo "=== URLs ==="
    grep -roh 'https\?://[^[:space:]"'\'']*' "$FS_ROOT" 2>/dev/null | sort -u
    echo -e "\n=== IP Addresses ==="
    grep -roh '[0-9]\{1,3\}\.[0-9]\{1,3\}\.[0-9]\{1,3\}\.[0-9]\{1,3\}' "$FS_ROOT" 2>/dev/null | sort -u
} > "$OUTPUT_DIR/network_indicators.txt"

# Check binary security features
echo "[*] Checking binary security..."
{
    find "$FS_ROOT" -type f -executable | while read bin; do
        filetype=$(file "$bin")
        if echo "$filetype" | grep -q "ELF"; then
            echo "=== $bin ==="
            checksec --file="$bin" 2>/dev/null || echo "(checksec not available)"
        fi
    done
} > "$OUTPUT_DIR/binary_security.txt"

# Identify services/daemons
echo "[*] Identifying services..."
{
    echo "=== Init scripts ==="
    ls -la "$FS_ROOT/etc/init.d/" 2>/dev/null
    echo -e "\n=== RC scripts ==="
    cat "$FS_ROOT/etc/rc.local" 2>/dev/null
    echo -e "\n=== Web servers ==="
    find "$FS_ROOT" -name "httpd*" -o -name "lighttpd*" -o -name "nginx*" -o -name "uhttpd*" 2>/dev/null
    echo -e "\n=== Listening configs ==="
    grep -r "listen\|bind\|port" "$FS_ROOT/etc/" 2>/dev/null | grep -v Binary
} > "$OUTPUT_DIR/services.txt"

# Summary
echo ""
echo "===================================="
echo "Firmware Analysis Complete"
echo "===================================="
echo "Results in: $OUTPUT_DIR/"
echo "  file_info.txt       - File identification and hashes"
echo "  entropy.txt         - Entropy analysis"
echo "  extraction.txt      - Extraction log"
echo "  credentials.txt     - Passwords, keys, tokens"
echo "  crypto_keys.txt     - Certificates and keys"
echo "  network_indicators.txt - URLs and IPs"
echo "  binary_security.txt - Binary hardening check"
echo "  services.txt        - Services and daemons"
```

---

## 3. Exploitation Helpers

### 3.1 Default Credential Checker

```python
#!/usr/bin/env python3
"""iot_cred_check.py - Check IoT devices for default credentials"""

import requests
import telnetlib
import paramiko
import sys
import json
from concurrent.futures import ThreadPoolExecutor

# Default credential database
IOT_CREDS = {
    'generic': [
        ('admin', 'admin'), ('admin', 'password'), ('admin', '1234'),
        ('admin', '12345'), ('admin', ''), ('root', 'root'),
        ('root', 'admin'), ('root', ''), ('root', 'password'),
        ('user', 'user'), ('guest', 'guest'),
    ],
    'hikvision': [
        ('admin', '12345'), ('admin', 'admin12345'),
    ],
    'dahua': [
        ('admin', 'admin'), ('888888', '888888'), ('666666', '666666'),
    ],
    'axis': [
        ('root', 'pass'), ('root', 'root'),
    ],
    'ubiquiti': [
        ('ubnt', 'ubnt'), ('admin', 'admin'),
    ],
    'mikrotik': [
        ('admin', ''), ('admin', 'admin'),
    ],
    'dlink': [
        ('admin', ''), ('admin', 'admin'), ('Admin', ''),
    ],
    'tplink': [
        ('admin', 'admin'),
    ],
}

def check_http(host, port, username, password, timeout=5):
    """Check HTTP basic auth"""
    try:
        for scheme in ['http', 'https']:
            url = f"{scheme}://{host}:{port}/"
            r = requests.get(url, auth=(username, password),
                           timeout=timeout, verify=False)
            if r.status_code == 200:
                return True
    except:
        pass
    return False

def check_telnet(host, username, password, timeout=5):
    """Check Telnet credentials"""
    try:
        tn = telnetlib.Telnet(host, 23, timeout=timeout)
        tn.read_until(b"login: ", timeout=timeout)
        tn.write(username.encode() + b"\n")
        tn.read_until(b"assword: ", timeout=timeout)
        tn.write(password.encode() + b"\n")
        result = tn.read_some().decode(errors='ignore')
        tn.close()
        if '#' in result or '$' in result or 'Welcome' in result:
            return True
    except:
        pass
    return False

def check_ssh(host, username, password, timeout=5):
    """Check SSH credentials"""
    try:
        ssh = paramiko.SSHClient()
        ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        ssh.connect(host, username=username, password=password,
                   timeout=timeout, look_for_keys=False)
        ssh.close()
        return True
    except:
        return False

def scan_device(host, vendor='generic'):
    """Scan a device for default credentials"""
    results = []
    creds = IOT_CREDS.get(vendor, []) + IOT_CREDS['generic']
    
    for username, password in creds:
        # Try HTTP
        for port in [80, 443, 8080, 8443]:
            if check_http(host, port, username, password):
                results.append({
                    'host': host,
                    'service': f'HTTP:{port}',
                    'username': username,
                    'password': password
                })
        
        # Try Telnet
        if check_telnet(host, username, password):
            results.append({
                'host': host,
                'service': 'Telnet:23',
                'username': username,
                'password': password
            })
        
        # Try SSH
        if check_ssh(host, username, password):
            results.append({
                'host': host,
                'service': 'SSH:22',
                'username': username,
                'password': password
            })
    
    return results

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("Usage: python3 iot_cred_check.py <target> [vendor]")
        sys.exit(1)
    
    target = sys.argv[1]
    vendor = sys.argv[2] if len(sys.argv) > 2 else 'generic'
    
    print(f"[*] Checking {target} with {vendor} credentials...")
    findings = scan_device(target, vendor)
    
    if findings:
        print(f"\n[!] DEFAULT CREDENTIALS FOUND:")
        for f in findings:
            print(f"  {f['service']} - {f['username']}:{f['password']}")
    else:
        print("[+] No default credentials found")
```

### 3.2 BLE Device Scanner

```python
#!/usr/bin/env python3
"""ble_scanner.py - BLE device discovery and enumeration"""

import asyncio
from bleak import BleakScanner, BleakClient
import sys

async def scan_devices(duration=10):
    """Discover BLE devices"""
    print(f"[*] Scanning for BLE devices ({duration}s)...")
    devices = await BleakScanner.discover(timeout=duration)
    
    print(f"\n[+] Found {len(devices)} devices:")
    for d in sorted(devices, key=lambda x: x.rssi or -100, reverse=True):
        print(f"  {d.address}  RSSI:{d.rssi:>4}  {d.name or '(unnamed)'}")
    
    return devices

async def enumerate_device(address):
    """Enumerate services and characteristics"""
    print(f"\n[*] Connecting to {address}...")
    try:
        async with BleakClient(address, timeout=15) as client:
            print(f"[+] Connected: {client.is_connected}")
            
            services = client.services
            for service in services:
                print(f"\n  Service: {service.uuid}")
                print(f"    Description: {service.description}")
                
                for char in service.characteristics:
                    props = ', '.join(char.properties)
                    print(f"    Char: {char.uuid}")
                    print(f"      Properties: {props}")
                    
                    if 'read' in char.properties:
                        try:
                            value = await client.read_gatt_char(char.uuid)
                            # Try to decode as string
                            try:
                                decoded = value.decode('utf-8')
                                print(f"      Value (str): {decoded}")
                            except:
                                print(f"      Value (hex): {value.hex()}")
                        except Exception as e:
                            print(f"      Read error: {e}")
    except Exception as e:
        print(f"[-] Connection failed: {e}")

async def main():
    devices = await scan_devices()
    
    if len(sys.argv) > 1 and sys.argv[1] == '--enum':
        for device in devices:
            if device.name:  # Only enumerate named devices
                await enumerate_device(device.address)

if __name__ == '__main__':
    asyncio.run(main())
```

---

## 4. Reporting Automation

### 4.1 Finding Report Generator

```python
#!/usr/bin/env python3
"""report_gen.py - Generate pentest findings in markdown format"""

import json
import sys
from datetime import datetime

class ReportGenerator:
    def __init__(self, client_name, assessor):
        self.client = client_name
        self.assessor = assessor
        self.findings = []
    
    def add_finding(self, title, severity, cvss, cwe,
                    device, description, poc, impact,
                    remediation, references=None):
        finding = {
            'id': f'IOT-{datetime.now().year}-{len(self.findings)+1:03d}',
            'title': title,
            'severity': severity,
            'cvss': cvss,
            'cwe': cwe,
            'device': device,
            'description': description,
            'poc': poc,
            'impact': impact,
            'remediation': remediation,
            'references': references or []
        }
        self.findings.append(finding)
        return finding['id']
    
    def generate_markdown(self):
        """Generate full report in markdown"""
        report = []
        report.append(f"# IoT Penetration Test Report")
        report.append(f"## {self.client}")
        report.append(f"**Date:** {datetime.now().strftime('%Y-%m-%d')}")
        report.append(f"**Assessor:** {self.assessor}")
        report.append(f"**Classification:** CONFIDENTIAL")
        report.append("")
        
        # Executive summary
        report.append("## Executive Summary")
        sev_counts = {}
        for f in self.findings:
            sev_counts[f['severity']] = sev_counts.get(f['severity'], 0) + 1
        
        report.append(f"A total of **{len(self.findings)}** vulnerabilities "
                      f"were identified:")
        for sev in ['Critical', 'High', 'Medium', 'Low', 'Informational']:
            if sev in sev_counts:
                report.append(f"- **{sev}:** {sev_counts[sev]}")
        report.append("")
        
        # Detailed findings
        report.append("## Detailed Findings")
        for f in self.findings:
            report.append(f"\n### {f['id']}: {f['title']}")
            report.append(f"| Field | Value |")
            report.append(f"|-------|-------|")
            report.append(f"| Severity | **{f['severity']}** |")
            report.append(f"| CVSS | {f['cvss']} |")
            report.append(f"| CWE | {f['cwe']} |")
            report.append(f"| Device | {f['device']} |")
            report.append(f"\n**Description:**\n{f['description']}")
            report.append(f"\n**Proof of Concept:**\n```\n{f['poc']}\n```")
            report.append(f"\n**Impact:**\n{f['impact']}")
            report.append(f"\n**Remediation:**\n{f['remediation']}")
            if f['references']:
                report.append(f"\n**References:**")
                for ref in f['references']:
                    report.append(f"- {ref}")
        
        return '\n'.join(report)
    
    def save(self, filename):
        md = self.generate_markdown()
        with open(filename, 'w') as f:
            f.write(md)
        print(f"[+] Report saved to {filename}")

# Example usage
if __name__ == '__main__':
    rg = ReportGenerator("Example Corp", "IoT Security Team")
    
    rg.add_finding(
        title="Default Credentials on IP Camera",
        severity="Critical",
        cvss="9.8 (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)",
        cwe="CWE-798",
        device="Hikvision DS-2CD2142FWD-I (FW 5.4.5)",
        description="Camera accessible with factory default credentials admin/12345.",
        poc="1. Browse to http://camera-ip\n2. Login: admin / 12345\n3. Full admin access granted",
        impact="Unauthorized surveillance, camera control, network pivot.",
        remediation="Change default password immediately. Enforce strong passwords.",
        references=["OWASP IoT I1", "CWE-798"]
    )
    
    rg.save("pentest_report.md")
```

---

## 5. Monitoring and Defense Scripts

### 5.1 IoT Network Monitor

```python
#!/usr/bin/env python3
"""iot_monitor.py - Monitor IoT network for anomalies"""

from scapy.all import *
from collections import defaultdict
import time
import logging

logging.basicConfig(
    filename='iot_monitor.log',
    level=logging.WARNING,
    format='%(asctime)s - %(levelname)s - %(message)s'
)

class IoTMonitor:
    def __init__(self, iot_subnet='192.168.10.0/24'):
        self.iot_subnet = iot_subnet
        self.connection_counts = defaultdict(int)
        self.scan_detect = defaultdict(set)
        self.dns_queries = defaultdict(list)
        self.thresholds = {
            'connections_per_min': 50,
            'unique_ports_per_min': 20,
            'dns_queries_per_min': 100,
        }
        self.start_time = time.time()
    
    def process_packet(self, pkt):
        if not pkt.haslayer(IP):
            return
        
        src = pkt[IP].src
        dst = pkt[IP].dst
        
        # Only monitor IoT subnet
        if not any(src.startswith(p) for p in ['192.168.10.']):
            return
        
        # Track connections
        self.connection_counts[src] += 1
        
        # Detect scanning (many different destination ports)
        if pkt.haslayer(TCP) and pkt[TCP].flags == 'S':
            self.scan_detect[src].add(pkt[TCP].dport)
            if len(self.scan_detect[src]) > self.thresholds['unique_ports_per_min']:
                msg = f"SCAN DETECTED: {src} -> {len(self.scan_detect[src])} unique ports"
                logging.warning(msg)
                print(f"[!] {msg}")
        
        # Monitor DNS
        if pkt.haslayer(DNS) and pkt[DNS].qr == 0:
            query = pkt[DNS].qd.qname.decode(errors='ignore')
            self.dns_queries[src].append(query)
            if len(self.dns_queries[src]) > self.thresholds['dns_queries_per_min']:
                msg = f"HIGH DNS: {src} -> {len(self.dns_queries[src])} queries"
                logging.warning(msg)
                print(f"[!] {msg}")
        
        # Detect telnet/IRC from IoT (botnet indicator)
        if pkt.haslayer(TCP):
            dport = pkt[TCP].dport
            if dport in [23, 2323, 6667, 6668, 4444]:
                msg = f"SUSPICIOUS PORT: {src} -> {dst}:{dport}"
                logging.critical(msg)
                print(f"[!!!] {msg}")
        
        # Reset counters every minute
        if time.time() - self.start_time > 60:
            self.connection_counts.clear()
            self.scan_detect.clear()
            self.dns_queries.clear()
            self.start_time = time.time()
    
    def start(self, interface='eth0'):
        print(f"[*] Monitoring IoT network on {interface}...")
        print(f"[*] IoT subnet: {self.iot_subnet}")
        sniff(iface=interface, prn=self.process_packet, store=0)

if __name__ == '__main__':
    monitor = IoTMonitor()
    monitor.start()
```

---

## 6. Utility Scripts

### 6.1 Firmware Hash Database

```bash
#!/bin/bash
# fw_hashdb.sh - Build hash database from extracted firmware

FS_ROOT=$1
OUTPUT="firmware_hashes.json"

if [ -z "$FS_ROOT" ]; then
    echo "Usage: $0 <extracted_filesystem_root>"
    exit 1
fi

echo "[" > "$OUTPUT"
FIRST=true

find "$FS_ROOT" -type f | while read file; do
    MD5=$(md5sum "$file" | cut -d' ' -f1)
    SHA256=$(sha256sum "$file" | cut -d' ' -f1)
    SIZE=$(stat -c%s "$file")
    FTYPE=$(file -b "$file")
    REL_PATH=${file#$FS_ROOT}
    
    if [ "$FIRST" = true ]; then
        FIRST=false
    else
        echo "," >> "$OUTPUT"
    fi
    
    cat >> "$OUTPUT" << ENTRY
  {
    "path": "$REL_PATH",
    "md5": "$MD5",
    "sha256": "$SHA256",
    "size": $SIZE,
    "type": "$FTYPE"
  }
ENTRY
done

echo "]" >> "$OUTPUT"
echo "[+] Hash database saved to $OUTPUT"
```

### 6.2 Serial Port Logger

```python
#!/usr/bin/env python3
"""serial_logger.py - Log UART output from IoT device"""

import serial
import sys
from datetime import datetime

def log_serial(port='/dev/ttyUSB0', baud=115200, logfile='serial.log'):
    """Capture and log serial output"""
    try:
        ser = serial.Serial(port, baud, timeout=1)
        print(f"[*] Logging {port} @ {baud} baud -> {logfile}")
        print("[*] Press Ctrl+C to stop")
        
        with open(logfile, 'a') as f:
            f.write(f"\n=== Session {datetime.now().isoformat()} ===\n")
            while True:
                data = ser.readline()
                if data:
                    line = data.decode(errors='replace').strip()
                    timestamp = datetime.now().strftime('%H:%M:%S.%f')[:-3]
                    entry = f"[{timestamp}] {line}"
                    print(entry)
                    f.write(entry + '\n')
                    f.flush()
    except serial.SerialException as e:
        print(f"[-] Serial error: {e}")
    except KeyboardInterrupt:
        print("\n[*] Stopped")
        ser.close()

if __name__ == '__main__':
    port = sys.argv[1] if len(sys.argv) > 1 else '/dev/ttyUSB0'
    baud = int(sys.argv[2]) if len(sys.argv) > 2 else 115200
    log_serial(port, baud)
```

---

## References

```
Script Collections:
- SecLists (github.com/danielmiessler/SecLists)
- PayloadsAllTheThings (github.com/swisskyrepo)
- IoTSecurity101 (github.com/V33RU/IoTSecurity101)
- Awesome-IoT-Hacks (github.com/nebgnahz/awesome-iot-hacks)

Python Libraries:
- scapy: Packet manipulation
- paho-mqtt: MQTT client
- pymodbus: Modbus client
- bleak: BLE client
- python-nmap: Nmap wrapper
- paramiko: SSH client
- pyserial: Serial port
- pwntools: Exploit development

Bash Resources:
- Advanced Bash Scripting Guide
- ShellCheck (linting)
- Bash Automated Testing System (bats)
```

---

*Next: [Module 15 - Hands-On Labs](../15-labs/beginner-labs.md)*

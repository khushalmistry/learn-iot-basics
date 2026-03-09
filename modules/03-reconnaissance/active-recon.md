# Active Reconnaissance

## Learning Objectives
- Perform comprehensive network scanning of IoT devices
- Enumerate services and identify vulnerabilities
- Map IoT device communication patterns
- Fingerprint IoT operating systems and services

---

## 2.1 Network Discovery

### Finding IoT Devices on the Network

```bash
# ARP scan - fastest way to find devices on local network
sudo arp-scan -l
sudo arp-scan 192.168.1.0/24

# Nmap ping sweep
nmap -sn 192.168.1.0/24

# Nmap with MAC vendor identification
nmap -sn 192.168.1.0/24 | grep -B2 "Espressif\|Tuya\|Shenzhen\|Xiaomi\|TP-Link\|Ring\|Amazon"

# Identify IoT devices by MAC OUI
# Download OUI database: https://standards-oui.ieee.org/oui/oui.csv
# Common IoT MAC prefixes:
# 24:62:AB - Espressif (ESP32/ESP8266)
# D8:F1:5B - Espressif
# 7C:9E:BD - Espressif
# 60:01:94 - Espressif
# 50:02:91 - Tuya
# B4:E6:2D - Xiaomi
# 68:57:2D - TP-Link
# 50:C7:BF - TP-Link

# mDNS/Bonjour discovery
avahi-browse -alr
# Discovers services like:
# _http._tcp (web interfaces)
# _mqtt._tcp (MQTT brokers)
# _coap._udp (CoAP services)
# _hap._tcp (HomeKit devices)
# _googlecast._tcp (Chromecast)
# _airplay._tcp (AirPlay devices)

# SSDP/UPnP discovery
gssdp-discover --timeout=5
# Or use miranda
python3 miranda.py
msearch
host list
```

### Passive Network Monitoring

Before actively scanning, passively observe device behavior:

```bash
# Capture all traffic from IoT VLAN/subnet
sudo tcpdump -i eth0 -w iot_capture.pcap net 192.168.1.0/24

# Watch DNS requests (reveals what services devices contact)
sudo tcpdump -i eth0 port 53 -nn

# Example DNS queries from IoT devices:
# smart-plug → api.tuya.com (Tuya cloud)
# camera     → p2p.xiongmaitech.com (XiongMai P2P)
# thermostat → oasis.octopus.energy (energy API)
# alexa      → device-metrics-us.amazon.com (telemetry)

# Watch for broadcast/multicast traffic
sudo tcpdump -i eth0 broadcast or multicast

# Monitor MQTT traffic (if broker is on network)
sudo tcpdump -i eth0 port 1883 -A
```

---

## 2.2 Port Scanning

### Comprehensive IoT Port Scan

```bash
# Full TCP port scan with service detection
sudo nmap -sV -sC -p- -T4 --open target_ip -oA iot_scan

# Quick scan of common IoT ports
sudo nmap -sV -p 21,22,23,25,53,80,81,443,554,1883,1900,\
2323,4443,5000,5353,5555,5683,6668,7547,8000,8080,8443,\
8883,9090,9100,49152,50000 target_ip

# UDP scan (critical - many IoT protocols use UDP)
sudo nmap -sU -sV --top-ports 100 target_ip

# Aggressive scan with OS detection and scripts
sudo nmap -A -T4 --script=default,vuln target_ip
```

### IoT-Specific Port Reference

| Port | Protocol | Service | Pentest Notes |
|------|----------|---------|---------------|
| 21 | TCP | FTP | Often no auth, firmware uploads |
| 22 | TCP | SSH/Dropbear | Brute force, key reuse |
| 23 | TCP | Telnet | Default creds (Mirai targets this) |
| 80 | TCP | HTTP | Web admin panel, command injection |
| 81 | TCP | HTTP Alt | Alternate web interface |
| 443 | TCP | HTTPS | Web admin (check cert) |
| 554 | TCP | RTSP | Camera streams, often no auth |
| 1883 | TCP | MQTT | Message broker, often no auth |
| 1900 | UDP | SSDP/UPnP | Device discovery, port forwarding abuse |
| 2323 | TCP | Telnet Alt | Alternative telnet port |
| 4443 | TCP | HTTPS Alt | IoT management interfaces |
| 5000 | TCP | UPnP/API | Various IoT services |
| 5353 | UDP | mDNS | Service discovery |
| 5555 | TCP | Android ADB | Android-based IoT (TV, car) |
| 5683 | UDP | CoAP | IoT application protocol |
| 6668 | TCP | IRC | Some IoT botnets |
| 7547 | TCP | TR-069 | ISP remote management (routers) |
| 8080 | TCP | HTTP Alt | Web interface alternate |
| 8443 | TCP | HTTPS Alt | Secure alternate interface |
| 8883 | TCP | MQTT TLS | Encrypted MQTT |
| 9090 | TCP | HTTP Alt | Management interfaces |
| 9100 | TCP | JetDirect | Printers (yes, they're IoT) |
| 49152 | TCP | UPnP | UPnP services |
| 50000 | TCP | Various | Custom IoT services |

### Service Fingerprinting

```bash
# Banner grabbing
nc -v target_ip 80
HEAD / HTTP/1.0

# Telnet banner
nc -v target_ip 23
# Many IoT devices show vendor info in the banner:
# "BusyBox v1.27.2 built-in shell (ash)"
# "TP-LINK Telnet"

# SSH fingerprinting
ssh -v target_ip 2>&1 | grep "SSH-"
# "SSH-2.0-dropbear_2017.75" → Dropbear version reveals firmware age

# HTTP fingerprinting
curl -v http://target_ip/ 2>&1 | grep -i "server:\|x-powered"
# "Server: GoAhead-Webs" → Common embedded web server
# "Server: lighttpd/1.4.45"
# "Server: boa/0.94.13" → Very old, many CVEs

# MQTT fingerprinting
mosquitto_sub -h target_ip -t '$SYS/#' -v
# Reveals broker version, uptime, connected clients

# RTSP fingerprinting (cameras)
nmap -sV -p 554 --script=rtsp-url-brute target_ip
curl -v rtsp://target_ip:554/
```

---

## 2.3 Service Enumeration

### Web Interface Enumeration

```bash
# Directory brute forcing
gobuster dir -u http://target_ip -w /usr/share/wordlists/dirb/common.txt -x php,cgi,html,json

# Common IoT web paths to check manually
curl http://target_ip/cgi-bin/
curl http://target_ip/goform/
curl http://target_ip/HNAP1/          # Home Network Administration Protocol
curl http://target_ip/api/            # REST API
curl http://target_ip/api/v1/         # Versioned API
curl http://target_ip/setup.cgi
curl http://target_ip/debug.html      # Debug pages left in production
curl http://target_ip/info.php        # PHP info
curl http://target_ip/config.json     # Configuration files
curl http://target_ip/system_info     # System information
curl http://target_ip/firmware        # Firmware download
curl http://target_ip/.htpasswd       # Leaked credentials
curl http://target_ip/backup/         # Backup files

# Nikto scan
nikto -h http://target_ip

# Check for common default credentials
# admin:admin, admin:password, admin:1234, root:root
# admin: (blank), user:user, guest:guest
# Vendor-specific: Check vendor documentation
```

### MQTT Enumeration

```bash
# Check if MQTT requires authentication
mosquitto_sub -h target_ip -t '#' -v
# If this works → No authentication required!

# System topic enumeration
mosquitto_sub -h target_ip -t '$SYS/#' -v
# Reveals:
# $SYS/broker/version → Mosquitto version
# $SYS/broker/uptime → How long running
# $SYS/broker/clients/connected → Number of clients
# $SYS/broker/messages/received → Message count

# Topic discovery (subscribe to everything)
mosquitto_sub -h target_ip -t '#' -v --retained-only
# Wait and watch for all active topics

# Common IoT MQTT topics
# home/+/temperature
# home/+/humidity
# device/+/status
# device/+/command
# device/+/firmware/update
# +/+/config
```

### UPnP Enumeration

```bash
# UPnP discovery and exploitation
# Using upnpc
upnpc -l          # List port mappings
upnpc -s          # Get connection status

# Using Miranda (UPnP exploitation framework)
python3 miranda.py
msearch           # Discover UPnP devices
host list         # List found hosts
host get 0        # Get device details
host summary 0    # Summary of services

# Check for IGD (Internet Gateway Device) actions
# Can add port forwarding rules!
upnpc -a internal_ip internal_port external_port TCP

# Common UPnP attacks:
# 1. Add port forwarding to expose internal services
# 2. Change DNS settings
# 3. Retrieve WiFi credentials
# 4. Discover internal network topology
```

### RTSP Camera Enumeration

```bash
# Discover RTSP streams
nmap -p 554 --script rtsp-url-brute target_ip

# Common RTSP URLs to try
rtsp://target_ip:554/
rtsp://target_ip:554/live
rtsp://target_ip:554/stream1
rtsp://target_ip:554/h264
rtsp://target_ip:554/ch01/main
rtsp://target_ip:554/cam/realmonitor?channel=1&subtype=0
rtsp://target_ip:554/onvif1

# ONVIF camera enumeration
python3 -c "
from onvif import ONVIFCamera
cam = ONVIFCamera('target_ip', 80, 'admin', 'password')
info = cam.devicemgmt.GetDeviceInformation()
print(info)
"

# VLC to view RTSP stream
vlc rtsp://admin:password@target_ip:554/stream1
```

---

## 2.4 Traffic Analysis

### Capturing IoT Device Traffic

```bash
# Method 1: ARP Spoofing (MitM)
# Intercept traffic between IoT device and gateway
sudo arpspoof -i eth0 -t iot_device_ip gateway_ip &
sudo arpspoof -i eth0 -t gateway_ip iot_device_ip &
sudo tcpdump -i eth0 -w capture.pcap host iot_device_ip

# Method 2: Bettercap (more elegant)
sudo bettercap -iface eth0
> net.probe on
> set arp.spoof.targets iot_device_ip
> arp.spoof on
> net.sniff on
> set net.sniff.output /tmp/iot_capture.pcap

# Method 3: WiFi monitor mode (passive, no ARP spoof needed)
sudo airmon-ng start wlan0
sudo airodump-ng wlan0mon
# Find target AP channel
sudo airodump-ng -c CHANNEL --bssid AP_MAC -w capture wlan0mon

# Method 4: Network tap / port mirror
# Configure managed switch to mirror IoT port to monitoring port
# Most reliable, no detection risk
```

### Traffic Analysis with Wireshark

```
Wireshark display filters for IoT:

# All traffic to/from IoT device
ip.addr == iot_device_ip

# HTTP requests
http.request and ip.src == iot_device_ip

# DNS queries (what domains does the device contact?)
dns.qry.name and ip.src == iot_device_ip

# MQTT messages
mqtt

# Unencrypted data
!(tls) and ip.addr == iot_device_ip

# Firmware update traffic
http.request.uri contains "update" or http.request.uri contains "firmware"

# Look for credentials in plaintext
http.authbasic
http contains "password"
mqtt contains "password"

# TLS certificate analysis
tls.handshake.type == 11  # Certificate message
```

### What to Look For in Traffic

```
Critical findings checklist:
□ Plaintext credentials (HTTP Basic Auth, MQTT, Telnet)
□ Unencrypted sensitive data (PII, telemetry, commands)
□ Firmware update mechanism (HTTP vs HTTPS, signed?)
□ Cloud endpoints contacted (for later API testing)
□ Certificate pinning (or lack thereof)
□ Hardcoded IP addresses (DNS vs hardcoded)
□ NTP servers used (time-based token attacks?)
□ Broadcast/multicast traffic (device discovery info)
□ Heartbeat/keepalive patterns (timing analysis)
□ Third-party analytics/tracking SDKs
```

---

## 2.5 Automated Scanning Tools

### IoT-Specific Scanners

```bash
# IoTSeeker - Default credential scanner
git clone https://github.com/rapid7/IoTSeeker.git
cd IoTSeeker
perl iotseeker.pl

# Routersploit - Router exploitation framework
pip3 install routersploit
rsf > use scanners/autopwn
rsf > set target target_ip
rsf > run

# Firmadyne - Automated firmware emulation + scanning
git clone https://github.com/firmadyne/firmadyne.git
# (See Module 05 for detailed setup)

# Cameradar - RTSP stream discovery
docker run --rm -t ullaakut/cameradar \
  -t target_subnet/24 -p 554,8554
```

---

## Exercises

### Exercise 2.1: Network Discovery
1. Scan your home network: `sudo arp-scan -l`
2. Identify all IoT devices by MAC vendor
3. Run a full port scan against one IoT device
4. Document all open ports and services
5. Attempt default credentials on any web interface found

### Exercise 2.2: Traffic Capture
1. Set up a MitM position between an IoT device and your gateway
2. Capture 30 minutes of traffic
3. Analyze in Wireshark:
   - What DNS queries does the device make?
   - Is any traffic unencrypted?
   - What cloud services does it communicate with?
   - Can you see any credentials or tokens?

### Exercise 2.3: MQTT Exploration
1. Find an open MQTT broker using Shodan: `port:1883 -authentication`
2. Subscribe to all topics: `mosquitto_sub -h broker_ip -t '#' -v`
3. Document the topic hierarchy
4. What types of data are being transmitted?
5. **DO NOT inject/publish any messages** (observe only!)

---

## Key Takeaways
- IoT devices often expose numerous unnecessary services
- UDP scanning is critical -- many IoT protocols are UDP-based
- Traffic analysis reveals cloud endpoints, credentials, and data flows
- MQTT and RTSP are frequently deployed without authentication
- Always scan both TCP and UDP port ranges

## Next Lesson
[Hardware Reconnaissance](hardware-recon.md) -- Physical device examination, PCB analysis, and component identification.

---

## References
- Nmap: https://nmap.org/book/
- RouterSploit: https://github.com/threat9/routersploit
- MQTT Security: https://www.hivemq.com/mqtt-security-fundamentals/
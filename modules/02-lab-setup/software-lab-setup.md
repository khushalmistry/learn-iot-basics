# Software Lab Setup

## Learning Objectives
- Configure a complete IoT pentesting virtual machine
- Install and verify all essential software tools
- Set up network monitoring and analysis environments
- Prepare firmware analysis and reverse engineering toolkits

---

## 2.1 Operating System Setup

### Option A: Kali Linux (Recommended)

Kali is the standard penetration testing distribution with most tools pre-installed.

**VM Setup:**
```bash
# Download Kali VM image
# https://www.kali.org/get-kali/#kali-virtual-machines

# VirtualBox settings:
# - RAM: 4GB minimum (8GB recommended)
# - CPU: 2 cores minimum (4 recommended)
# - Disk: 80GB minimum
# - Network: Bridged adapter (to see IoT devices on same network)
# - USB: Enable USB 3.0 controller + add filters for your hardware tools

# After first boot, update everything
sudo apt update && sudo apt full-upgrade -y

# Install IoT-specific tools not in default Kali
sudo apt install -y \
  binwalk \
  firmware-mod-kit \
  flashrom \
  openocd \
  minicom \
  screen \
  sigrok \
  pulseview \
  gqrx-sdr \
  gnuradio \
  ubertooth \
  hackrf \
  inspectrum \
  mosquitto-clients \
  python3-pip

# Python IoT tools
pip3 install \
  pwntools \
  angr \
  unicorn \
  capstone \
  keystone-engine \
  ubi_reader \
  pyserial \
  bleak \
  scapy
```

### Option B: AttifyOS

Purpose-built IoT pentesting OS with tools pre-configured.

```bash
# Download from: https://github.com/adi0x90/attifyos
# Comes with:
# - Firmware analysis tools (binwalk, firmware-mod-kit)
# - Hardware tools (OpenOCD, flashrom)
# - Wireless tools (GNURadio, gqrx)
# - Android testing tools
# All pre-configured and ready to use
```

### Option C: Custom Ubuntu Setup

For those who prefer building from scratch:

```bash
# Start with Ubuntu 22.04 LTS
# Install essential development tools
sudo apt install -y build-essential git cmake python3-pip \
  python3-venv libusb-1.0-0-dev libssl-dev zlib1g-dev \
  liblzma-dev liblzo2-dev

# Then install each tool category individually (detailed below)
```

---

## 2.2 Firmware Analysis Toolkit

### Binwalk - Firmware Extraction
```bash
# Install (if not already in Kali)
sudo apt install binwalk

# Or install from source for latest features
git clone https://github.com/ReFirmLabs/binwalk.git
cd binwalk
sudo python3 setup.py install

# Install optional dependencies for full extraction
sudo apt install mtd-utils gzip bzip2 tar arj lhasa p7zip \
  p7zip-full cabextract cramfsswap squashfs-tools \
  sleuthkit default-jdk lzop srecord

# Basic usage
binwalk firmware.bin              # Scan firmware
binwalk -e firmware.bin           # Extract contents
binwalk -Me firmware.bin          # Recursive extraction
binwalk -E firmware.bin           # Entropy analysis (detect encryption)
```

### EMBA - Embedded Firmware Analyzer
```bash
# Clone and install
git clone https://github.com/e-m-b-a/emba.git
cd emba
sudo ./installer.sh -d           # Full installation (Docker-based)

# Run analysis
sudo ./emba -f /path/to/firmware.bin -l ~/emba_logs

# EMBA checks for:
# - Known CVEs in binaries
# - Hardcoded credentials
# - Crypto keys and certificates
# - Dangerous function usage
# - Configuration issues
# - License violations
```

### Firmwalker
```bash
git clone https://github.com/craigz28/firmwalker.git
cd firmwalker

# Run on extracted filesystem
./firmwalker.sh /path/to/extracted/filesystem/

# Searches for:
# - etc/shadow and etc/passwd
# - SSL certificates and keys
# - Configuration files
# - Database files
# - Shell scripts with credentials
# - URLs and IP addresses
```

### Firmware Mod Kit
```bash
sudo apt install firmware-mod-kit

# Extract firmware
extract-firmware.sh firmware.bin

# Modify files in the extracted filesystem
# ... make your changes ...

# Rebuild firmware
build-firmware.sh firmware-extracted/
```

---

## 2.3 Reverse Engineering Setup

### Ghidra (NSA Reverse Engineering Suite)
```bash
# Download from: https://ghidra-sre.org/
# Requires Java JDK 17+
sudo apt install openjdk-17-jdk

# Extract and run
unzip ghidra_*.zip
cd ghidra_*
./ghidraRun

# Useful Ghidra plugins for IoT:
# - SVD Loader (for ARM peripheral registers)
# - Firmware Utils
# - RTOS analysis scripts
```

**Ghidra tips for IoT firmware:**
- Import as raw binary if file format unknown
- Set processor to ARM (little endian) for most IoT devices
- Use "Auto Analysis" but also manually define functions
- Search for strings to find credentials, URLs, keys
- Check for cross-references to dangerous functions: system(), exec(), strcpy()

### Radare2 / Cutter
```bash
# Install Radare2
sudo apt install radare2

# Or install latest from source
git clone https://github.com/radareorg/radare2.git
cd radare2
sys/install.sh

# Install Cutter (GUI frontend)
# Download AppImage from: https://cutter.re/

# Basic usage
r2 firmware.bin
[0x00000000]> aaa        # Analyze all
[0x00000000]> afl        # List functions
[0x00000000]> iz         # List strings
[0x00000000]> / password # Search for string
```

### GDB + GEF (for debugging emulated firmware)
```bash
# Install GDB with multi-arch support
sudo apt install gdb-multiarch

# Install GEF (GDB Enhanced Features)
bash -c "$(curl -fsSL https://gef.blah.cat/sh)"

# For ARM debugging
gdb-multiarch -q firmware_binary
gef> set architecture arm
gef> target remote :1234  # Connect to QEMU gdb stub
```

---

## 2.4 Emulation Environment

### QEMU - Firmware Emulation
```bash
# Install QEMU with all architectures
sudo apt install qemu-system qemu-user qemu-user-static

# Emulate ARM binary
qemu-arm-static -L /path/to/rootfs ./binary

# Full system emulation
qemu-system-arm \
  -M versatilepb \
  -kernel kernel.img \
  -initrd rootfs.img \
  -append "root=/dev/ram0 console=ttyAMA0" \
  -nographic

# With GDB stub for debugging
qemu-arm-static -g 1234 ./binary
# Then in another terminal:
gdb-multiarch -q ./binary
(gdb) target remote :1234
```

### FirmAE - Automated Firmware Emulation
```bash
git clone https://github.com/pr0v3rbs/FirmAE.git
cd FirmAE
./install.sh

# Emulate a firmware image
sudo ./run.sh -r VENDOR firmware.bin

# FirmAE handles:
# - Filesystem extraction
# - NVRAM emulation
# - Network interface setup
# - Service startup
# - Web interface access
```

### Firmware Analysis Toolkit (FAT)
```bash
git clone https://github.com/attify/firmware-analysis-toolkit.git
cd firmware-analysis-toolkit
./setup.sh

# Emulate firmware
python3 fat.py firmware.bin

# Combines:
# - Firmadyne for emulation
# - Binwalk for extraction
# - Automated analysis pipeline
```

---

## 2.5 Network Analysis Tools

### Wireshark Configuration for IoT
```bash
sudo apt install wireshark

# Add user to wireshark group (for non-root capture)
sudo usermod -aG wireshark $USER
# Log out and back in

# Useful display filters for IoT:
# mqtt                    - All MQTT traffic
# coap                    - All CoAP traffic  
# mqtt.topic contains "home"  - MQTT topic filter
# tcp.port == 1883       - MQTT default port
# udp.port == 5683       - CoAP default port
# http.request.method == "POST"  - HTTP POST requests
# tls.handshake          - TLS handshake analysis
```

### MQTT Testing Tools
```bash
# Install Mosquitto clients
sudo apt install mosquitto mosquitto-clients

# Subscribe to all topics (reconnaissance)
mosquitto_sub -h broker_ip -t '#' -v

# Subscribe to specific topic
mosquitto_sub -h broker_ip -t 'home/+/temperature'

# Publish a message (injection test)
mosquitto_pub -h broker_ip -t 'home/lock/command' -m 'unlock'

# With credentials
mosquitto_sub -h broker_ip -t '#' -v -u username -P password

# MQTT Explorer (GUI)
# Download from: https://mqtt-explorer.com/
# Great for visualizing topic hierarchies
```

### Nmap IoT Scanning
```bash
# Comprehensive IoT scan
nmap -sV -sC -p- -A --script=default,vuln target_ip

# Quick scan for common IoT ports
nmap -sV -p 22,23,80,443,554,1883,5683,8080,8443,8883,49152 target_ip

# Scan entire subnet for IoT devices
nmap -sn 192.168.1.0/24

# IoT-specific NSE scripts
nmap --script mqtt-subscribe -p 1883 target_ip
nmap --script http-default-accounts -p 80 target_ip
nmap --script rtsp-url-brute -p 554 target_ip

# UDP scan (critical for CoAP, mDNS, SSDP)
nmap -sU -p 53,67,123,161,5353,5683,1900 target_ip
```

### Burp Suite Setup for IoT
```bash
# Burp Suite Community is included in Kali
# Launch: burpsuite

# IoT-specific Burp configuration:
# 1. Proxy listener on 0.0.0.0:8080 (not just 127.0.0.1)
# 2. Install CA cert on mobile devices for HTTPS interception
# 3. Invisible proxying for non-proxy-aware IoT devices
# 4. Disable automatic form submission (IoT web UIs can be fragile)

# Useful extensions for IoT:
# - JSON Beautifier
# - JWT Editor
# - Autorize (for access control testing)
# - Logger++ (for comprehensive logging)
```

---

## 2.6 Network Configuration for IoT Testing

### Isolated Test Network

```
Internet
    |
    v
[Main Router] ---- Your main network (keep separate!)
    |
    v
[Test Router/AP] ---- IoT test network (192.168.100.0/24)
    |
    +-- [IoT Device 1]  192.168.100.10
    +-- [IoT Device 2]  192.168.100.11
    +-- [Kali VM]        192.168.100.50 (bridged adapter)
    +-- [MitM Proxy]     192.168.100.1  (router = your proxy)
```

**Setting up transparent proxy:**
```bash
# On Kali VM, set up IP forwarding
echo 1 | sudo tee /proc/sys/net/ipv4/ip_forward

# ARP spoof to intercept IoT device traffic
sudo arpspoof -i eth0 -t 192.168.100.10 192.168.100.1

# Or use Bettercap for a cleaner approach
sudo bettercap -iface eth0
> net.probe on
> set arp.spoof.targets 192.168.100.10
> arp.spoof on
> set net.sniff.local true
> net.sniff on
```

### DNS Interception
```bash
# For capturing firmware update requests
# Run a DNS server that responds with your IP
sudo apt install dnsmasq

# Edit /etc/dnsmasq.conf
# address=/update.vendor.com/192.168.100.50

sudo systemctl restart dnsmasq

# Set IoT device to use your DNS (via DHCP or manually)
```

---

## Exercises

### Exercise 2.1: VM Setup
1. Install Kali Linux in VirtualBox/VMware
2. Install all tools listed in Section 2.2-2.5
3. Verify each tool launches without errors
4. Create a snapshot labeled "IoT_Lab_Baseline"

### Exercise 2.2: Network Lab
1. Set up an isolated test network
2. Connect an IoT device (smart plug, camera, etc.)
3. Run nmap against the device and document all open ports
4. Capture 10 minutes of device traffic in Wireshark
5. Identify all endpoints the device communicates with

### Exercise 2.3: MQTT Practice
1. Install Mosquitto broker on your Kali VM
2. Create a test topic "home/sensor/temperature"
3. Write a Python script to publish random temperature values
4. Subscribe and observe the messages
5. Try subscribing with wildcard `#` to see all topics

---

## Key Takeaways
- Kali Linux provides the best out-of-the-box IoT pentesting environment
- Firmware analysis requires specialized extraction and emulation tools
- Network isolation is critical -- never test IoT devices on your production network
- Practice with MQTT broker setup to understand IoT messaging

## Next Lesson
[Safety & Electrical Fundamentals](safety-electrical-fundamentals.md) -- Essential safety knowledge before handling hardware.

---

## References
- Kali Linux: https://www.kali.org/
- EMBA Firmware Analyzer: https://github.com/e-m-b-a/emba
- Ghidra: https://ghidra-sre.org/
- FirmAE: https://github.com/pr0v3rbs/FirmAE
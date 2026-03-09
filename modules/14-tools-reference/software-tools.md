# Software Tools for IoT Pentesting

## Module Overview

This reference catalogs the essential software tools for every phase of an IoT penetration test -- from firmware extraction to cloud API testing. Tools are organized by assessment phase with installation notes and usage tips.

**Prerequisites:** Linux command-line proficiency, Modules 1-6

---

## 1. Operating Systems and Distributions

```
Recommended Distributions:

Kali Linux (Primary)
- Most IoT pentest tools pre-installed
- Regular updates, large community
- ARM version for Raspberry Pi
- WSL2 compatible
- Download: kali.org

AttifyOS
- Purpose-built for IoT pentesting
- Pre-configured IoT-specific tools
- Based on Ubuntu
- Download: attify.com

REMnux
- Malware analysis focused
- Ideal for IoT malware reverse engineering
- QEMU multi-arch pre-configured
- Download: remnux.org

Parrot Security
- Alternative to Kali
- Lighter resource usage
- Good tool selection
- Download: parrotsec.org
```

---

## 2. Firmware Analysis Tools

### 2.1 Extraction and Unpacking

```
binwalk
- Purpose: Firmware extraction, file carving
- Install: sudo apt install binwalk
- Usage: binwalk -e firmware.bin
- Key flags:
  -e: Extract
  -M: Recursive extraction (matryoshka)
  -E: Entropy analysis
  --signature: Scan for signatures only

firmware-mod-kit
- Purpose: Unpack/repack firmware images
- Install: git clone https://github.com/rampageX/firmware-mod-kit
- Usage: ./extract-firmware.sh firmware.bin
- Supports: SquashFS, CramFS, JFFS2, YAFFS2

ubi_reader
- Purpose: UBI/UBIFS filesystem extraction
- Install: pip3 install ubi-reader
- Usage: ubireader_extract_images firmware.bin

jefferson
- Purpose: JFFS2 filesystem extraction
- Install: pip3 install jefferson
- Usage: jefferson firmware.jffs2 -d output_dir

sasquatch
- Purpose: SquashFS with non-standard signatures
- Install: Build from source (firmware-analysis-toolkit)
- Handles vendor-modified SquashFS headers

unblob
- Purpose: Modern firmware extraction (replaces binwalk)
- Install: pip3 install unblob
- Usage: unblob firmware.bin --output extracted/
- Better format support than binwalk
```

### 2.2 Static Analysis

```
Ghidra
- Purpose: Disassembly, decompilation, reverse engineering
- Install: Download from ghidra-sre.org
- Architectures: ARM, MIPS, x86, AArch64, PPC, etc.
- Key features:
  - Free, NSA-developed
  - Decompiler for all architectures
  - Python/Java scripting
  - Collaborative analysis support

radare2 / rizin
- Purpose: CLI reverse engineering framework
- Install: sudo apt install radare2
- Usage: r2 -A binary
- Key commands:
  afl: list functions
  pdf: disassemble function
  iz: list strings
  axt: cross-references

IDA Pro / IDA Free
- Purpose: Industry-standard disassembler
- IDA Free: Limited but functional (x86/ARM)
- IDA Pro: Full features, expensive (~$1500+)
- Best decompiler for ARM/MIPS

Binary Ninja
- Purpose: Modern reverse engineering platform
- Cloud version free for basic use
- Good API for scripting
- Intermediate price (~$300 personal)

strings / FLOSS
- strings: Extract ASCII/Unicode strings
- FLOSS: FireEye Labs Obfuscated String Solver
- Install FLOSS: pip3 install floss
- Finds encoded/obfuscated strings

Checksec
- Purpose: Check binary security features
- Install: pip3 install checksec.py
- Checks: NX, ASLR, PIE, stack canaries, RELRO
- Usage: checksec --file=binary
```

### 2.3 Dynamic Analysis and Emulation

```
QEMU
- Purpose: Multi-architecture emulation
- Install: sudo apt install qemu-user-static qemu-system-*
- Modes:
  User-mode: Run single binary (qemu-arm-static ./binary)
  System-mode: Full OS emulation
- Architectures: ARM, MIPS, MIPSEL, AArch64, PPC, SPARC, RISC-V

Firmadyne
- Purpose: Automated firmware emulation
- Emulates full Linux-based firmware images
- Automatic network configuration
- Install: github.com/firmadyne/firmadyne

FirmAE (Firmware Analysis and Emulation)
- Purpose: Improved Firmadyne
- Better emulation success rate
- Easier setup
- Install: github.com/pr0v3rbs/FirmAE

Unicorn Engine
- Purpose: Lightweight CPU emulator framework
- Install: pip3 install unicorn
- Emulate specific code snippets
- Great for decryption routine analysis

GDB-multiarch
- Purpose: Cross-architecture debugging
- Install: sudo apt install gdb-multiarch
- Works with QEMU remote debugging
- GEF/pwndbg plugins recommended

strace / ltrace
- Purpose: System call / library call tracing
- Usage: qemu-arm-static -strace ./binary
- Reveals file access, network calls, IPC
```

---

## 3. Network Analysis Tools

### 3.1 Discovery and Scanning

```
nmap
- Purpose: Network discovery, port scanning, service detection
- Install: sudo apt install nmap
- IoT-relevant scripts:
  --script=mqtt-subscribe
  --script=coap-resources
  --script=modbus-discover
  --script=bacnet-info
  --script=s7-info
  --script=rtsp-url-brute
  --script=upnp-info

Masscan
- Purpose: High-speed port scanning
- Install: sudo apt install masscan
- Usage: masscan -p 80,443,1883,8883 192.168.0.0/16 --rate=1000
- Faster than nmap for large subnets

Shodan CLI
- Purpose: Internet-wide IoT device search
- Install: pip3 install shodan
- Usage: shodan search "port:1883 mqtt"
- API key required

Zmap
- Purpose: Internet-wide single-port scanning
- Install: sudo apt install zmap
- Scans entire IPv4 in minutes
```

### 3.2 Protocol-Specific Tools

```
MQTT:
- mosquitto-clients: pub/sub testing
  Install: sudo apt install mosquitto-clients
  Usage: mosquitto_sub -h broker -t '#' -v
- mqtt-explorer: GUI MQTT client
- MQTT.fx: Desktop MQTT testing tool

CoAP:
- coap-client (libcoap): CoAP request tool
  Install: sudo apt install libcoap2-bin
  Usage: coap-client -m get coap://target/.well-known/core
- Copper (Cu): Firefox CoAP addon

Modbus:
- pymodbus: Python Modbus library
  Install: pip3 install pymodbus
- mbtget: CLI Modbus client
- ModRSsim2: Modbus simulator

BLE:
- gatttool: BLE GATT interaction
- bluetoothctl: BlueZ BLE management
- bleak: Python async BLE library
  Install: pip3 install bleak
- Bettercap: BLE enumeration and MITM

Zigbee:
- KillerBee: Zigbee security framework
  Install: github.com/riverloopsec/killerbee
  Tools: zbstumbler, zbdump, zbreplay
- Wireshark: Zigbee dissector built-in

UPnP/SSDP:
- miranda: UPnP exploration tool
- upnp-inspector: UPnP device browser
- gssdp-discover: SSDP discovery
```

### 3.3 Traffic Analysis

```
Wireshark
- Purpose: Packet capture and analysis (GUI)
- Install: sudo apt install wireshark
- IoT filters:
  mqtt, coap, modbus, s7comm, bacnet,
  zigbee, bluetooth, lwm2m, opcua

tcpdump
- Purpose: CLI packet capture
- Usage: tcpdump -i eth0 -w capture.pcap
- Lightweight, scriptable

Zeek (formerly Bro)
- Purpose: Network security monitoring framework
- Generates structured logs from traffic
- Protocol-aware analysis
- IoT protocol analyzers available

Bettercap
- Purpose: Network attack and monitoring
- MITM, ARP spoofing, BLE, WiFi
- Install: sudo apt install bettercap
- Web UI for real-time monitoring

mitmproxy
- Purpose: HTTP/HTTPS interception proxy
- Install: pip3 install mitmproxy
- Usage: mitmproxy --mode transparent
- Great for IoT cloud API analysis
```

---

## 4. Web and API Testing

```
Burp Suite
- Purpose: Web application security testing
- Community edition: Free
- Professional: $449/year
- Use for: IoT web interfaces, cloud APIs, mobile app APIs

Postman / Insomnia
- Purpose: API testing and exploration
- Useful for REST API testing on IoT cloud services
- Collection sharing for team assessments

SQLMap
- Purpose: SQL injection automation
- Install: sudo apt install sqlmap
- Use for: IoT web admin panels, historian databases

Nikto
- Purpose: Web server vulnerability scanner
- Install: sudo apt install nikto
- Useful for IoT device web interfaces

ffuf / gobuster
- Purpose: Web content discovery
- Install: sudo apt install ffuf
- Discover hidden API endpoints on IoT devices
```

---

## 5. Exploitation Frameworks

```
Metasploit Framework
- Purpose: Exploitation framework
- IoT-relevant modules:
  auxiliary/scanner/scada/*
  auxiliary/scanner/mqtt/*
  exploit/linux/misc/* (embedded Linux)
  exploit/multi/http/* (IoT web interfaces)

RouteSploit
- Purpose: Embedded device exploitation
- Install: github.com/threat9/routersploit
- Modules for routers, cameras, NAS devices
- Credential scanning, exploit modules

Expliot Framework
- Purpose: IoT exploitation framework
- Install: pip3 install expliot
- Protocols: MQTT, CoAP, BLE, Zigbee, Modbus
- Plugin architecture for custom modules

pwntools
- Purpose: CTF and exploit development
- Install: pip3 install pwntools
- ARM/MIPS exploit writing support
- ROP chain generation

ROPgadget / ropper
- Purpose: ROP gadget finder
- Install: pip3 install ROPgadget
- Multi-architecture support
- Essential for IoT binary exploitation
```

---

## 6. Wireless Tools

```
Aircrack-ng Suite
- Purpose: WiFi security auditing
- Tools: airmon-ng, airodump-ng, aireplay-ng, aircrack-ng
- Install: sudo apt install aircrack-ng

Kismet
- Purpose: Wireless network detector and sniffer
- WiFi, Bluetooth, Zigbee, and more
- Install: sudo apt install kismet
- Web-based UI

GNU Radio
- Purpose: SDR signal processing framework
- Install: sudo apt install gnuradio
- Build custom decoders/encoders
- Flowgraph-based visual programming

Universal Radio Hacker (URH)
- Purpose: SDR protocol analysis
- Install: pip3 install urh
- Capture, analyze, and replay RF signals
- Protocol reverse engineering GUI

gqrx
- Purpose: SDR receiver
- Install: sudo apt install gqrx-sdr
- Spectrum visualization
- Works with RTL-SDR, HackRF, etc.

rtl_433
- Purpose: Decode radio signals from ISM band devices
- Supports 200+ device protocols
- Weather stations, tire pressure, door sensors
- Install: sudo apt install rtl-433
```

---

## 7. Password and Credential Tools

```
Hydra
- Purpose: Network login brute-forcer
- Protocols: telnet, SSH, HTTP, FTP, MQTT, etc.
- Install: sudo apt install hydra
- Usage: hydra -l admin -P passwords.txt telnet://target

Hashcat
- Purpose: Password hash cracking (GPU)
- Install: sudo apt install hashcat
- Crack firmware-extracted password hashes

John the Ripper
- Purpose: Password cracking (CPU)
- Install: sudo apt install john
- Good for embedded system hash formats

CeWL
- Purpose: Custom wordlist generator
- Crawls websites to build targeted wordlists
- Useful for vendor-specific password guessing

SecLists
- Purpose: Collection of security wordlists
- Default credentials, passwords, usernames
- Install: sudo apt install seclists
- Includes IoT default credential lists
```

---

## 8. Mobile App Analysis

```
Android:
- apktool: APK decompilation/recompilation
- jadx: Java decompiler for APK
- Frida: Dynamic instrumentation
- Objection: Frida-powered exploration
- drozer: Android security testing

iOS:
- Frida: Dynamic instrumentation
- class-dump: Objective-C header extraction
- Hopper: Disassembler (macOS)
- SSL Kill Switch: Certificate pinning bypass

Cross-Platform:
- Burp Suite: API traffic interception
- mitmproxy: HTTPS interception
- Charles Proxy: HTTP debugging proxy
- Postman: API testing
```

---

## 9. Tool Installation Script

```bash
#!/bin/bash
# IoT Pentest Tool Installer for Ubuntu/Kali
# Run with: chmod +x install_tools.sh && sudo ./install_tools.sh

echo "[*] Updating system..."
sudo apt update && sudo apt upgrade -y

echo "[*] Installing core tools..."
sudo apt install -y \
  nmap masscan wireshark tcpdump \
  binwalk firmware-mod-kit \
  radare2 gdb-multiarch \
  qemu-user-static qemu-system-arm qemu-system-mips \
  python3-pip git curl wget \
  aircrack-ng kismet \
  mosquitto-clients \
  hydra john hashcat \
  sqlmap nikto ffuf \
  minicom screen picocom \
  flashrom openocd \
  arduino platformio

echo "[*] Installing Python tools..."
pip3 install \
  pymodbus bleak pwntools \
  ropper ROPgadget \
  mitmproxy frida-tools objection \
  unicorn capstone keystone-engine \
  scapy python-nmap \
  unblob ubi-reader jefferson

echo "[*] Installing Ghidra..."
GHIDRA_VERSION="11.0"
wget -q "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_${GHIDRA_VERSION}_build/ghidra_${GHIDRA_VERSION}_PUBLIC.zip"
unzip -q ghidra_${GHIDRA_VERSION}_PUBLIC.zip -d /opt/
ln -sf /opt/ghidra_${GHIDRA_VERSION}_PUBLIC/ghidraRun /usr/local/bin/ghidra

echo "[*] Installing RouteSploit..."
git clone https://github.com/threat9/routersploit.git /opt/routersploit
cd /opt/routersploit && pip3 install -r requirements.txt

echo "[*] Installing KillerBee..."
pip3 install killerbee

echo "[*] Done! All IoT pentest tools installed."
```

---

## References

```
Tool Collections:
- SecTools.org (top security tools)
- Kali Linux tool listing (tools.kali.org)
- OWASP Testing Tools
- AttifyOS tool list

Keep Updated:
- Follow tool GitHub repos for updates
- Subscribe to security tool newsletters
- Check for new Nmap scripts regularly
- Update Metasploit modules weekly
```

---

*Next: [Custom Scripts](custom-scripts.md)*

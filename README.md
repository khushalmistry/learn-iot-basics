# IoT Penetration Testing Course

> A comprehensive, hands-on course covering every aspect of IoT security testing -- from hardware hacking to cloud exploitation. 16 modules, 50+ detailed lessons, 20+ hands-on labs.

---

## Course Overview

The Internet of Things (IoT) is projected to reach **30+ billion connected devices by 2030**, yet IoT security remains one of the most neglected areas in cybersecurity. From smart home devices leaking credentials over plaintext protocols to industrial control systems vulnerable to remote exploitation, the IoT attack surface is vast and growing.

This course provides a **structured, practical approach** to IoT penetration testing. You will learn to identify, exploit, and report vulnerabilities across the entire IoT stack -- hardware, firmware, network, wireless, web interfaces, APIs, and cloud backends.

### What Makes This Course Different

- **Full-stack coverage**: Hardware (UART, JTAG, SPI, I2C) through cloud backends
- **Hands-on labs**: 20+ practical exercises with step-by-step walkthroughs
- **Real-world tools**: Every tool used by professional IoT pentesters
- **Current**: Covers 2024-2025 attack techniques, OWASP IoT Top 10 (2024)
- **Domain-specific**: Dedicated modules for automotive, medical, ICS/SCADA, smart home
- **Career-focused**: Certification guidance and career roadmap

---

## Prerequisites

### Required Knowledge
- Linux command line proficiency (comfortable with bash, file system navigation, package management)
- Basic networking concepts (TCP/IP, DNS, DHCP, subnetting, Wireshark basics)
- Fundamentals of web application security (HTTP, cookies, authentication)
- Basic programming skills (Python preferred; some C/Assembly exposure helpful)

### Recommended (Not Required)
- Experience with traditional penetration testing (web/network)
- Basic electronics knowledge (voltage, current, resistance)
- Familiarity with embedded systems or microcontrollers (Arduino/Raspberry Pi)

### Hardware Requirements
| Item | Approximate Cost | Purpose |
|------|-----------------|---------|
| Laptop (8GB+ RAM, 50GB+ free) | -- | Main workstation |
| USB-to-TTL Serial Adapter (FTDI/CP2102) | $5-15 | UART communication |
| Logic Analyzer (Saleae clone or DSLogic) | $10-50 | Protocol analysis |
| Bus Pirate or Tigard | $30-50 | Multi-protocol interface |
| Software Defined Radio (RTL-SDR v3) | $25-35 | Radio frequency analysis |
| HackRF One (optional) | $300 | TX/RX radio hacking |
| Flipper Zero (optional) | $170 | Multi-tool for RF/NFC/IR |
| nRF52840 Dongle or Ubertooth One | $30-120 | BLE sniffing |
| Multimeter | $15-30 | Electrical measurements |
| Soldering iron + accessories | $30-60 | Hardware modification |
| Practice IoT devices (old routers, smart plugs, IP cameras) | $10-50 | Target devices |

**Estimated minimum hardware budget: ~$150-300**

### Software Requirements
- VirtualBox or VMware (free)
- Kali Linux / AttifyOS / Firmware Analysis Toolkit
- Ghidra (free, NSA reverse engineering suite)
- Binwalk, Firmwalker, EMBA
- Wireshark, Burp Suite Community
- Arduino IDE, PlatformIO
- Python 3.x with pip

---

## Learning Path

```
Phase 1: Foundations (Modules 01-03)          ~2 weeks
  |-- IoT fundamentals, lab setup, reconnaissance
  v
Phase 2: Hardware & Firmware (Modules 04-06)  ~3 weeks
  |-- Hardware hacking, firmware extraction, analysis
  v
Phase 3: Network & Wireless (Modules 07-08)  ~2 weeks
  |-- Protocol exploitation, wireless hacking
  v
Phase 4: Application Layer (Modules 09-10)   ~2 weeks
  |-- Web/API exploitation, reverse engineering
  v
Phase 5: Advanced (Modules 11-13)            ~2 weeks
  |-- Exploitation, specialized domains, malware
  v
Phase 6: Professional (Modules 14-16)        ~1 week
  |-- Reporting, tools mastery, labs, career
```

**Total estimated time: 12 weeks (part-time) / 6 weeks (full-time)**

---

## Module Index

| # | Module | Files | Key Topics |
|---|--------|-------|------------|
| 01 | [IoT Fundamentals & Attack Surface](modules/01-iot-fundamentals/) | 3 | IoT ecosystem, architectures, OWASP IoT Top 10, threat modeling |
| 02 | [Lab Setup & Safety](modules/02-lab-setup/) | 3 | Hardware lab, software lab, electrical safety, ESD protection |
| 03 | [Reconnaissance & OSINT](modules/03-reconnaissance/) | 3 | Passive recon, active scanning, hardware reconnaissance |
| 04 | [Hardware Hacking](modules/04-hardware-hacking/) | 4 | UART, SPI, JTAG/SWD, I2C exploitation |
| 05 | [Firmware Analysis](modules/05-firmware-analysis/) | 4 | Extraction, static analysis, emulation, binary exploitation |
| 06 | [Network Protocol Exploitation](modules/06-network-protocols/) | 4 | MQTT, CoAP, traffic analysis, API testing |
| 07 | [Wireless Protocol Hacking](modules/07-wireless-hacking/) | 5 | WiFi, BLE, Zigbee, LoRaWAN, SDR |
| 08 | [Web & API Exploitation](modules/08-web-api/) | 3 | IoT web interfaces, API attacks, cloud backends |
| 09 | [Reverse Engineering](modules/09-reverse-engineering/) | 3 | Ghidra, ARM/MIPS analysis, crypto analysis |
| 10 | [Exploitation & Post-Exploitation](modules/10-exploitation/) | 3 | Vulnerability exploitation, privesc, persistence |
| 11 | [Specialized IoT Domains](modules/11-specialized-domains/) | 4 | Automotive, medical devices, ICS/SCADA, smart home |
| 12 | [IoT Malware & Botnets](modules/12-malware-botnets/) | 2 | Malware analysis, botnet defense |
| 13 | [Reporting & Disclosure](modules/13-reporting/) | 2 | Pentest reports, responsible disclosure, CVE process |
| 14 | [Tools Reference](modules/14-tools-reference/) | 3 | Hardware tools, software tools, cheatsheets |
| 15 | [Hands-On Labs](modules/15-labs/) | 3 | Beginner, intermediate, advanced labs (20+ exercises) |
| 16 | [Career & Certifications](modules/16-career/) | 1 | PIPA, OSCP, career roadmap |

**Total: 16 modules, 50 lesson files**

---

## Tools Used in This Course

### Hardware Tools
| Tool | Purpose | Module |
|------|---------|--------|
| Bus Pirate / Tigard | Multi-protocol (UART/SPI/I2C/JTAG) | 04 |
| Logic Analyzer | Digital signal analysis | 04, 05 |
| FTDI/CP2102 USB-TTL | Serial communication | 04 |
| JTAGulator | JTAG pin discovery | 04 |
| Saleae Logic Pro | Advanced protocol decode | 04 |
| RTL-SDR v3 | Radio frequency reception | 07 |
| HackRF One | TX/RX SDR platform | 07 |
| Ubertooth One | Bluetooth sniffing | 07 |
| Flipper Zero | Multi-tool (Sub-GHz, NFC, IR, RFID) | 07 |
| nRF52840 Dongle | BLE sniffing/injection | 07 |
| KillerBee (ApiMote) | Zigbee exploitation | 07 |
| Multimeter | Electrical measurements | 02, 04 |
| Oscilloscope | Signal analysis | 04 |
| Hot air rework station | Chip removal | 04, 05 |
| CH341A Programmer | SPI flash reading | 04, 05 |

### Software Tools
| Tool | Purpose | Module |
|------|---------|--------|
| Binwalk | Firmware extraction | 05 |
| EMBA | Firmware security analyzer | 05 |
| Firmwalker | Firmware content analysis | 05 |
| Ghidra | Reverse engineering | 05, 09 |
| IDA Free | Disassembly | 09 |
| Radare2/Cutter | Binary analysis | 09 |
| QEMU | Firmware emulation | 05 |
| FirmAE | Full system emulation | 05 |
| Firmware Analysis Toolkit | Automated analysis | 05 |
| Nmap | Network scanning | 03 |
| Wireshark | Packet capture | 06 |
| Burp Suite | Web/API testing | 06, 08 |
| MQTT Explorer | MQTT analysis | 06 |
| mosquitto_pub/sub | MQTT testing | 06 |
| Aircrack-ng | WiFi auditing | 07 |
| Bettercap | Network attacks | 07 |
| GATTTool / BLE CTF | BLE exploitation | 07 |
| GNU Radio | SDR signal processing | 07 |
| Metasploit | Exploitation framework | 10 |
| OpenOCD | Debug interface | 04 |
| Shodan / Censys | IoT device search | 03 |
| AttifyOS | IoT pentesting OS | 02 |

---

## How to Use This Course

### Self-Paced Study
1. Follow the modules in order (they build on each other)
2. Complete all hands-on exercises in each module before moving on
3. Use the labs in Module 15 to test your skills
4. Reference Module 14 (Tools) whenever you need command syntax

### Instructor-Led
This course can be delivered as a 5-day intensive or 12-week part-time program. See [course-outline.md](course-outline.md) for a detailed schedule with time estimates per topic.

### Quick Reference
Jump to any module folder for self-contained lessons. Each file includes:
- Learning objectives
- Detailed theory with diagrams
- Step-by-step practical exercises
- Tool commands with expected output
- Challenge exercises
- References and further reading

---

## Legal Disclaimer

> **WARNING**: The techniques taught in this course are intended for authorized security testing only. Always obtain proper written authorization before testing any device or network you do not own. Unauthorized access to computer systems is illegal in most jurisdictions.

This course is provided for educational purposes. The authors are not responsible for misuse of the information contained herein. By using this material, you agree to:
- Only test devices and networks you own or have explicit written permission to test
- Follow all applicable local, state, and federal laws
- Practice responsible disclosure when vulnerabilities are discovered
- Respect the privacy and property of others

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines on submitting improvements, corrections, or new content.

## License

This course is released under the [MIT License](LICENSE). You are free to use, modify, and distribute this material with attribution.

---

**Created by [iotwizz](https://github.com/iotwizz)** | Star this repo if you find it useful!

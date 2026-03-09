# Passive Reconnaissance & OSINT for IoT

## Learning Objectives
- Gather intelligence on IoT devices without direct interaction
- Use Shodan, Censys, and other IoT search engines effectively
- Extract valuable information from FCC filings and documentation
- Leverage OSINT techniques specific to IoT targets

---

## 1.1 IoT OSINT Methodology

Passive reconnaissance is the first phase of any IoT pentest. The goal is to gather as much information as possible about the target device and its ecosystem **without touching the device or its network**.

```
IoT Passive Recon Workflow:
┌─────────────────────────────────────────────┐
│ 1. Product Research                          │
│    └── Vendor website, manuals, datasheets   │
│                                              │
│ 2. FCC/Regulatory Filings                    │
│    └── Internal photos, schematics, RF specs │
│                                              │
│ 3. Firmware Downloads                        │
│    └── Vendor support pages, FTP servers     │
│                                              │
│ 4. IoT Search Engines                        │
│    └── Shodan, Censys, ZoomEye, FOFA         │
│                                              │
│ 5. Vulnerability Databases                   │
│    └── CVE, Exploit-DB, vendor advisories    │
│                                              │
│ 6. Code Repositories                         │
│    └── GitHub, leaked source, SDKs           │
│                                              │
│ 7. Community Research                        │
│    └── Teardowns, blog posts, forums         │
└─────────────────────────────────────────────┘
```

---

## 1.2 Product Research

### Vendor Documentation Mining

Start with the manufacturer's official resources:

```
Information to collect:
□ Product datasheet / spec sheet
□ User manual / quick start guide
□ Admin guide / technical documentation
□ Network architecture diagrams
□ Default credentials (often in manuals!)
□ Supported protocols and ports
□ Mobile app name and version
□ Cloud service endpoints
□ Firmware download page
□ API documentation (if public)
□ SDK documentation
□ Open source license notices (reveals software components)
```

**Google dorks for IoT product intelligence:**
```
# Find manuals and documentation
site:vendor.com filetype:pdf "admin guide"
site:vendor.com filetype:pdf "default password"
site:vendor.com filetype:pdf "network diagram"

# Find firmware downloads
site:vendor.com filetype:bin OR filetype:img OR filetype:zip "firmware"
intitle:"index of" "firmware" vendor_name

# Find configuration examples
site:vendor.com filetype:cfg OR filetype:conf
"default password" "vendor_name" "model_name"

# Find exposed admin panels
intitle:"login" "vendor_name" "model_name"
inurl:"/cgi-bin/" "vendor_name"

# Find open directories with firmware
intitle:"Index of /" "firmware" "vendor_name"
intitle:"Index of /" ".bin" "vendor_name"
```

### Open Source License Notices

Many IoT vendors are required to publish open source license notices (GPL, LGPL). These reveal the exact software components and versions used:

```
# Search for GPL notices
site:vendor.com "open source" OR "GPL" OR "license"
site:vendor.com "third party" "software"

# Example findings from a router's GPL notice:
# - Linux kernel 4.4.60 (→ search for CVEs)
# - BusyBox v1.27.2 (→ multiple known vulnerabilities)
# - OpenSSL 1.0.2k (→ end of life, many CVEs)
# - lighttpd 1.4.45 (→ check for vulnerabilities)
# - dropbear 2017.75 (→ SSH implementation bugs)

# This gives you a complete software bill of materials (SBOM)!
```

---

## 1.3 FCC/Regulatory Filings

The FCC (Federal Communications Commission) requires all wireless devices sold in the US to be certified. These filings contain **goldmines of information** including:
- Internal photos of the PCB
- Schematics (sometimes)
- Block diagrams
- RF test reports
- User manuals

### Searching FCC Filings

```
1. Find the FCC ID
   - Look on the device label (usually on bottom/back)
   - Format: ABC-XXXXXXX (grantee code + product code)
   - Or search by vendor/product name

2. Search at:
   - https://fcc.io/ (easiest interface)
   - https://apps.fcc.gov/oetcf/eas/reports/GenericSearch.cfm

3. Download everything:
   - Internal Photos: Shows PCB, chip layout, antenna design
   - External Photos: Physical design
   - Test Report: RF frequencies, power levels, modulation
   - Block Diagram: System architecture overview
   - User Manual: Often includes default passwords
   - Label: FCC ID placement, model numbers
```

**What to look for in internal photos:**
```
From FCC internal photos, identify:
□ Main processor/SoC (read chip markings)
□ Flash memory chip (type, size, manufacturer)
□ RAM chip
□ WiFi/BLE/Zigbee module (model number)
□ UART header (look for 4-pin headers)
□ JTAG header (look for 10/20-pin headers)
□ Test points (labeled or unlabeled pads)
□ Antenna design and connectors
□ Power supply circuitry
□ Debug LEDs
```

### Other Regulatory Databases

| Region | Database | URL |
|--------|----------|-----|
| USA | FCC | https://fcc.io/ |
| Canada | ISED (IC) | https://www.ic.gc.ca/ |
| EU | CE / RED | Vendor declaration of conformity |
| UK | UKCA | Product safety databases |
| Japan | MIC/TELEC | https://www.telec.or.jp/ |
| Australia | ACMA | https://www.acma.gov.au/ |
| South Korea | KC | https://www.rra.go.kr/ |

---

## 1.4 IoT Search Engines

### Shodan -- The Search Engine for IoT

Shodan indexes internet-facing devices and their banners. It's the most powerful IoT reconnaissance tool.

```bash
# Shodan CLI setup
pip3 install shodan
shodan init YOUR_API_KEY

# Basic searches
shodan search "webcam"
shodan search "default password"
shodan search "Server: GoAhead-Webs"  # Common IoT web server

# Search by product/vendor
shodan search "product:Hikvision"
shodan search "product:Dahua"
shodan search "org:target_company"

# Protocol-specific searches
shodan search "port:1883 MQTT"          # MQTT brokers
shodan search "port:5683"               # CoAP services
shodan search "port:502 modbus"         # Modbus/ICS
shodan search "port:47808 BACnet"       # Building automation
shodan search "port:554 RTSP"           # IP cameras

# Vulnerability searches
shodan search "vuln:CVE-2021-36260"     # Hikvision command injection
shodan search "http.title:\"DVR Login\"" # DVR systems

# Geographic searches
shodan search "webcam country:US city:\"New York\""

# Shodan Facets (statistics)
shodan stats --facets org "port:1883"   # Who runs MQTT brokers?
shodan stats --facets country "product:Hikvision"
```

**Shodan filters reference:**

| Filter | Example | Description |
|--------|---------|-------------|
| `port:` | `port:1883` | Search by port number |
| `product:` | `product:nginx` | Search by product banner |
| `os:` | `os:"Linux 3.x"` | Search by operating system |
| `country:` | `country:US` | Filter by country |
| `city:` | `city:"London"` | Filter by city |
| `org:` | `org:"Amazon"` | Filter by organization |
| `net:` | `net:192.168.0.0/16` | Filter by IP range |
| `hostname:` | `hostname:".edu"` | Filter by hostname |
| `http.title:` | `http.title:"admin"` | Filter by HTML title |
| `http.html:` | `http.html:"login"` | Filter by HTML content |
| `ssl.cert.subject.cn:` | `ssl.cert.subject.cn:"vendor"` | Filter by SSL cert |
| `vuln:` | `vuln:CVE-2021-xxxxx` | Search for CVE |
| `has_screenshot:true` | - | Devices with screenshots |

### Censys

Censys provides more detailed certificate and host information:

```bash
# Censys CLI
pip3 install censys
censys config  # Enter API credentials

# Search for IoT devices
censys search "services.port=1883 and services.mqtt"
censys search "services.tls.certificates.leaf.subject.common_name:vendor"
censys search "services.http.response.html_title:\"Smart Home\""

# Certificate intelligence
# Find all devices using a specific vendor's certificate
censys search "services.tls.certificates.leaf.subject.organization:\"IoT Vendor\""
```

### Other IoT Search Tools

| Tool | Focus | URL |
|------|-------|-----|
| **ZoomEye** | Chinese devices, extensive | https://www.zoomeye.org/ |
| **FOFA** | Chinese IoT search engine | https://fofa.info/ |
| **Netlas** | Network intelligence | https://netlas.io/ |
| **LeakIX** | Exposed services & leaks | https://leakix.net/ |
| **GreyNoise** | Scanner/attacker identification | https://www.greynoise.io/ |
| **Wigle.net** | WiFi/BLE network mapping | https://wigle.net/ |
| **nrich** | IP enrichment (Shodan CLI alt) | https://gitlab.com/shodan-public/nrich |

---

## 1.5 Vulnerability Research

### CVE Databases

```bash
# Search for known IoT vulnerabilities
# NVD (National Vulnerability Database)
# https://nvd.nist.gov/vuln/search
# Search: vendor_name product_name

# Exploit-DB
searchsploit "router vendor_name"
searchsploit "camera model_name"
searchsploit "smart plug"
searchsploit "IoT"

# GitHub Advisory Database
# https://github.com/advisories
# Search by vendor or product

# Vendor-specific security advisories
# Most major IoT vendors publish advisories:
# TP-Link, Netgear, D-Link, Hikvision, etc.
```

### IoT Vulnerability Aggregators

| Resource | Description |
|----------|-------------|
| **IoT CVE List** | https://www.cvedetails.com/ (filter by vendor) |
| **VulnDB** | Commercial vulnerability database |
| **Full Disclosure** | https://seclists.org/fulldisclosure/ |
| **Packet Storm** | https://packetstormsecurity.com/ |
| **IoT Security Foundation** | https://www.iotsecurityfoundation.org/ |

---

## 1.6 Source Code & SDK Research

### GitHub Intelligence Gathering

```bash
# Search for vendor SDKs and leaked code
# https://github.com/search

# Vendor SDK searches
"vendor_name" "api_key" OR "secret" OR "password"
"vendor_name" filename:config
"vendor_name" "mqtt" OR "coap" OR "firmware"

# Device-specific searches
"model_name" "root" OR "admin" OR "password"
"model_name" filename:.bin OR filename:.img

# IoT platform SDKs (often contain API details)
"tuya" "client_id" OR "secret_key"
"smartlife" "api" OR "token"
"vendor_name" "ota" OR "update" OR "firmware"

# Git history might contain accidentally committed secrets
# Clone repo and search history:
git log --all -p | grep -i "password\|secret\|key\|token"
```

### Binary & Firmware Intelligence

```bash
# Search for firmware files
# Vendor FTP servers (sometimes open)
ftp://ftp.vendor.com/firmware/

# Google dorks for firmware
intitle:"index of" ".bin" "vendor_name" "firmware"
inurl:"/firmware/" filetype:bin
inurl:"/download/" "vendor_name" filetype:zip "firmware"

# Firmware archives
# https://github.com/OWASP/IoTGoat (practice firmware)
# https://github.com/scriptingxss/IoTGoat
```

---

## 1.7 Community & Teardown Research

### Teardown Resources

Before opening a device yourself, check if someone has already documented it:

| Resource | What You'll Find |
|----------|-----------------|
| **iFixit** | Professional teardowns with high-res photos |
| **FCC internal photos** | PCB photos from certification |
| **YouTube teardowns** | Video walkthroughs of device internals |
| **Blog posts** | Security researchers' findings |
| **Hackaday** | Hardware hacking community projects |
| **Reddit (r/reverseengineering, r/netsec)** | Discussion and findings |
| **Twitter/X (#IoTSecurity)** | Real-time security research |

```
# Search for existing research
"device_name" "teardown" OR "disassembly" OR "hardware"
"device_name" "UART" OR "root shell" OR "firmware dump"
"device_name" "vulnerability" OR "CVE" OR "exploit"
"device_name" site:hackaday.com
"device_name" site:blog.attify.com
```

---

## Exercises

### Exercise 1.1: Shodan IoT Hunt
1. Create a free Shodan account (https://account.shodan.io/)
2. Search for MQTT brokers with no authentication: `port:1883 -authentication`
3. Find IP cameras with default web interfaces: `http.title:"DVR Login"`
4. Search for industrial devices: `port:502 "Schneider"`
5. Document 5 interesting findings (without accessing any device!)

### Exercise 1.2: FCC Research
1. Find 3 IoT devices in your home
2. Locate the FCC ID on each device
3. Download the FCC filing for each (internal photos, test report)
4. From the internal photos, identify:
   - Main processor/SoC
   - Flash memory chip
   - Any visible debug headers
   - WiFi/BLE module

### Exercise 1.3: Complete Passive Recon
Choose an IoT product (e.g., Wyze Cam, TP-Link Smart Plug, Ring Doorbell) and perform complete passive recon:
1. Product specs and documentation
2. FCC filing analysis
3. Shodan/Censys search for exposed instances
4. Known CVEs and exploits (searchsploit)
5. GitHub search for SDKs/leaked code
6. Community teardown research
7. Compile everything into a passive recon report

---

## Key Takeaways
- Passive recon can reveal 60-80% of the attack surface without touching the device
- FCC filings are goldmines -- always check internal photos
- Shodan/Censys reveal how many similar devices are exposed globally
- Open source license notices provide a free SBOM
- Always check for existing teardowns and vulnerability research

## Next Lesson
[Active Reconnaissance](active-recon.md) -- Network scanning, service enumeration, and active device fingerprinting.

---

## References
- Shodan: https://www.shodan.io/
- Censys: https://censys.io/
- FCC ID Search: https://fcc.io/
- Exploit-DB: https://www.exploit-db.com/
- OWASP IoT Project: https://owasp.org/www-project-internet-of-things/
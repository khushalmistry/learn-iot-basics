# Attack Surface Mapping & OWASP IoT Top 10

## Learning Objectives
- Systematically map the complete attack surface of an IoT system
- Understand and apply the OWASP IoT Top 10
- Create threat models specific to IoT devices
- Prioritize attack vectors based on risk

---

## 3.1 IoT Attack Surface Framework

The IoT attack surface is significantly broader than traditional IT systems. We categorize it into seven domains:

```
                    ┌──────────────────────┐
                    │   IoT ATTACK SURFACE │
                    └──────────┬───────────┘
           ┌──────────┬───────┼───────┬──────────┐
           ▼          ▼       ▼       ▼          ▼
      ┌────────┐ ┌────────┐ ┌────┐ ┌──────┐ ┌───────┐
      │Hardware│ │Firmware│ │Net │ │Radio │ │Web/API│
      │        │ │        │ │work│ │      │ │       │
      └───┬────┘ └───┬────┘ └─┬──┘ └──┬───┘ └───┬───┘
          │          │        │       │         │
          ▼          ▼        ▼       ▼         ▼
      ┌────────┐ ┌────────────────────────┐ ┌───────┐
      │Mobile  │ │    Cloud Backend       │ │Supply │
      │  App   │ │                        │ │ Chain │
      └────────┘ └────────────────────────┘ └───────┘
```

### Domain 1: Hardware Attack Surface

| Attack Vector | Description | Tools | Risk |
|--------------|-------------|-------|------|
| **UART Console** | Serial debug port left active | USB-TTL adapter, screen/minicom | Critical |
| **JTAG/SWD** | Debug interface for flash read/write | JTAGulator, OpenOCD | Critical |
| **SPI Flash** | Direct memory chip reading | CH341A, flashrom | High |
| **I2C Bus** | Inter-chip communication sniffing | Bus Pirate, logic analyzer | Medium |
| **Test Points** | Undocumented PCB test pads | Multimeter, oscilloscope | Variable |
| **Physical Tampering** | Case opening, component removal | Screwdrivers, heat gun, soldering | Medium |
| **Side-Channel** | Power analysis, EM emanations | ChipWhisperer, oscilloscope | High |
| **Fault Injection** | Voltage/clock glitching | ChipWhisperer, custom hardware | High |

### Domain 2: Firmware Attack Surface

| Attack Vector | Description | Tools | Risk |
|--------------|-------------|-------|------|
| **Hardcoded Credentials** | Passwords/keys in firmware | Binwalk, strings, Firmwalker | Critical |
| **Command Injection** | Unsanitized input to system() | Ghidra, manual testing | Critical |
| **Buffer Overflow** | Memory corruption in C/C++ code | GDB, Ghidra, QEMU | High |
| **Insecure Update** | Unsigned OTA, HTTP download | Wireshark, MitM proxy | Critical |
| **Encryption Keys** | Hardcoded AES/RSA keys | Binwalk, entropy analysis | Critical |
| **Debug Symbols** | Symbols left in production binary | readelf, Ghidra | Medium |
| **Known CVEs** | Outdated libraries (OpenSSL, busybox) | EMBA, Firmwalker | High |
| **Configuration Files** | Plaintext configs with secrets | Manual analysis | High |

### Domain 3: Network Attack Surface

| Attack Vector | Description | Tools | Risk |
|--------------|-------------|-------|------|
| **Open Ports** | Unnecessary services exposed | Nmap, Masscan | High |
| **Telnet/SSH** | Remote access with weak auth | Hydra, Medusa | Critical |
| **MQTT (1883)** | Unauth message broker | MQTT Explorer, mosquitto_sub | High |
| **CoAP (5683)** | Unauth resource access | coap-client, Copper (CoAP) | High |
| **UPnP (1900)** | Automatic port forwarding | upnpc, Miranda | High |
| **HTTP (80/443)** | Admin web interface | Burp Suite, Nikto | High |
| **DNS** | DNS rebinding attacks | Singularity, custom | Medium |
| **mDNS/SSDP** | Device/service discovery | Avahi, Wireshark | Low |

### Domain 4: Wireless/Radio Attack Surface

| Attack Vector | Description | Tools | Risk |
|--------------|-------------|-------|------|
| **WiFi** | Deauth, evil twin, WPA cracking | Aircrack-ng, Bettercap | High |
| **BLE** | Sniffing, GATT manipulation, replay | nRF Connect, Ubertooth, GATTTool | High |
| **Zigbee** | Key sniffing, replay, injection | KillerBee, Wireshark | High |
| **Z-Wave** | Downgrade to S0, decryption | Z-Wave sniffer, Scapy | Medium |
| **Sub-GHz RF** | Replay, brute force, jamming | HackRF, Flipper Zero, RTL-SDR | High |
| **LoRaWAN** | ABP key extraction, replay | LoRa SDR, ChirpStack | Medium |
| **NFC/RFID** | Cloning, relay attacks | Proxmark3, Flipper Zero | Medium |
| **Infrared** | Command replay, brute force | Flipper Zero, Arduino + IR LED | Low |

### Domain 5: Web/API Attack Surface

| Attack Vector | Description | Tools | Risk |
|--------------|-------------|-------|------|
| **Authentication Bypass** | Default creds, auth logic flaws | Burp Suite, manual | Critical |
| **Command Injection** | OS command via web parameters | Burp Suite, curl | Critical |
| **XSS** | JavaScript injection in UI | Burp Suite, XSStrike | Medium |
| **CSRF** | Unauthorized actions via user browser | Burp Suite, manual | Medium |
| **IDOR** | Access other users' devices | Burp Suite, manual | High |
| **API Key Leaks** | Keys exposed in client-side code | grep, Burp Suite | High |
| **Insecure Direct Object Reference** | Predictable resource IDs | Burp Intruder | High |
| **Lack of Rate Limiting** | Brute force, enumeration | Hydra, Burp Intruder | Medium |

### Domain 6: Mobile Application Attack Surface

| Attack Vector | Description | Tools | Risk |
|--------------|-------------|-------|------|
| **Hardcoded Secrets** | API keys, credentials in APK/IPA | JADX, MobSF, APKTool | Critical |
| **Certificate Pinning Bypass** | MitM on app traffic | Frida, Objection | High |
| **Insecure Storage** | Tokens/passwords in shared prefs | adb, Objection | High |
| **Intent/URL Scheme Abuse** | Deep link exploitation | Drozer, manual | Medium |
| **Binary Protections** | No obfuscation, debug enabled | APKTool, JADX | Medium |

### Domain 7: Cloud/Backend Attack Surface

| Attack Vector | Description | Tools | Risk |
|--------------|-------------|-------|------|
| **S3/Blob Misconfiguration** | Public storage buckets | aws cli, GrayhatWarfare | Critical |
| **API Gateway Bypass** | Direct backend access | Burp Suite, curl | High |
| **SSRF** | Server-side request forgery | Burp Suite | High |
| **Insecure Deserialization** | RCE via object manipulation | ysoserial, custom | Critical |
| **Weak JWT** | Token forgery, algorithm confusion | jwt.io, jwt_tool | High |
| **Device Impersonation** | Fake device registration | Custom scripts | High |

---

## 3.2 OWASP IoT Top 10 -- Detailed Breakdown

### I1: Weak, Guessable, or Hardcoded Passwords

**Description**: Use of easily brute-forced, publicly available, or unchangeable credentials including backdoor accounts and hardcoded passwords in firmware or client software.

**Examples**:
- Default admin:admin on web interface
- Hardcoded root password in firmware: `root:7ujMko0vizxv` (Mirai)
- API keys embedded in mobile app
- SSH keys shared across all devices of same model
- Recovery/backdoor accounts (support, debug, service)

**Testing Approach**:
```bash
# Extract firmware and search for credentials
binwalk -e firmware.bin
grep -rn "password\|passwd\|pwd\|secret\|key\|token" _firmware.bin.extracted/

# Check default credentials
hydra -L users.txt -P passwords.txt target ssh
hydra -L users.txt -P passwords.txt target telnet

# Search in strings
strings firmware.bin | grep -i "passw\|secret\|key\|token\|api"
```

**Remediation**:
- Unique per-device credentials generated during manufacturing
- Force password change on first setup
- No hardcoded credentials in firmware
- Certificate-based authentication for device-to-cloud

---

### I2: Insecure Network Services

**Description**: Unnecessary or insecure network services running on the device, especially those exposed to the internet, that compromise confidentiality, integrity, or availability.

**Examples**:
- Telnet running on port 23 with no rate limiting
- UPnP exposing internal services to the internet
- FTP server for firmware updates
- Debugging services (GDB stub) left enabled
- Undocumented open ports

**Testing Approach**:
```bash
# Full port scan
nmap -sV -sC -p- -A target_device

# UDP scan (don't forget UDP!)
nmap -sU -p- --min-rate=1000 target_device

# Service version detection
nmap -sV --version-intensity 5 target_device

# Check for UPnP
upnpc -l
python3 miranda.py
```

**Remediation**:
- Disable all unnecessary services
- Use firewall rules to restrict access
- Implement network segmentation
- Regular port audits

---

### I3: Insecure Ecosystem Interfaces

**Description**: Insecure web, backend API, cloud, or mobile interfaces in the ecosystem outside the device that allow compromise of the device or its related components.

**Examples**:
- Web admin panel with SQL injection
- Cloud API with broken access control (IDOR)
- Mobile app leaking API keys
- No rate limiting on authentication endpoints
- GraphQL introspection enabled in production

**Testing Approach**:
```bash
# Web interface testing
nikto -h http://device.local
dirb http://device.local /usr/share/dirb/wordlists/common.txt

# API testing
curl -X GET http://device.local/api/v1/devices
curl -X GET http://device.local/api/v1/users/1  # IDOR test

# Mobile app analysis
jadx -d output/ app.apk
grep -rn "api\|key\|secret\|password\|http" output/
```

---

### I4: Lack of Secure Update Mechanism

**Description**: Lack of ability to securely update the device, including lack of firmware validation, lack of secure delivery (non-encrypted in transit), lack of anti-rollback mechanisms, and lack of notifications of security changes due to updates.

**Examples**:
- Firmware downloaded over HTTP (no TLS)
- No signature verification on firmware images
- Update server vulnerable to DNS hijacking
- No rollback protection (can downgrade to vulnerable version)
- Update credentials hardcoded in device

**Testing Approach**:
```bash
# Capture firmware update traffic
# Set up MitM proxy and trigger update
mitmproxy --mode transparent

# Check if firmware is signed
binwalk firmware.bin  # Look for signature headers
openssl dgst -verify pubkey.pem -signature sig firmware.bin

# Try serving modified firmware
# Replace update URL via DNS spoofing
# Modify firmware and check if device accepts it
```

**Remediation**:
- HTTPS for firmware delivery with certificate validation
- Cryptographic signature verification (RSA/ECDSA)
- Secure boot chain verification
- Anti-rollback protection (version counter in OTP fuse)
- Automatic update capability with user notification

---

### I5: Use of Insecure or Outdated Components

**Description**: Use of deprecated or insecure software components/libraries that could allow the device to be compromised, including insecure customization of OS platforms and use of third-party software or hardware from a compromised supply chain.

**Examples**:
- BusyBox with known CVEs
- OpenSSL 1.0.x (end of life)
- Linux kernel 3.x without security patches
- Vulnerable JavaScript libraries in web interface
- Third-party SDK with known vulnerabilities

**Testing Approach**:
```bash
# Extract firmware and check versions
binwalk -e firmware.bin
# Find busybox version
./busybox | head -1

# Automated scanning
emba -f firmware.bin -l ~/emba_logs

# Check for known CVEs
searchsploit busybox 1.27
searchsploit "lighttpd 1.4"
```

---

### I6: Insufficient Privacy Protection

**Description**: User's personal information stored on the device or in the ecosystem that is used insecurely, improperly, or without permission.

**Examples**:
- Camera uploading video to unencrypted cloud storage
- Device collecting location data without consent
- PII stored in plaintext on device flash
- Analytics SDKs sharing data with third parties
- No data deletion capability when device is reset

**Testing Approach**:
- Capture and analyze all device traffic for PII
- Examine stored data on device (flash dump)
- Review mobile app permissions and data collection
- Check cloud storage access controls
- Test factory reset completeness

---

### I7: Insecure Data Transfer and Storage

**Description**: Lack of encryption or access control of sensitive data anywhere within the ecosystem, including at rest, in transit, or during processing.

**Examples**:
- MQTT messages in plaintext (port 1883)
- WiFi password stored unencrypted in flash
- API tokens in mobile app shared preferences
- Telemetry data transmitted over HTTP
- Cloud database without encryption at rest

**Testing Approach**:
```bash
# Capture traffic
tcpdump -i eth0 -w capture.pcap host device_ip
wireshark capture.pcap  # Look for plaintext data

# Check MQTT encryption
mosquitto_sub -h broker -t '#' -v  # If this works, no auth!

# Dump device storage
# Via UART shell:
cat /etc/config/*
find / -name "*.conf" -o -name "*.cfg" -o -name "*.key" | xargs grep -l "pass\|key\|secret"
```

---

### I8: Lack of Device Management

**Description**: Lack of security support on devices deployed in production, including asset management, update management, secure decommissioning, systems monitoring, and response capabilities.

**Examples**:
- No inventory of deployed devices
- No mechanism to push security patches
- Devices cannot be remotely decommissioned
- No logging or monitoring capability
- No way to revoke compromised device credentials

---

### I9: Insecure Default Settings

**Description**: Devices or systems shipped with insecure default settings or that lack the ability to make the system more secure by restricting operators from modifying configurations.

**Examples**:
- Default admin credentials (admin/admin, root/root)
- WiFi AP mode enabled by default
- All services enabled (Telnet, FTP, SSH)
- UPnP enabled by default
- Debugging interfaces active in production
- Overly permissive firewall rules

---

### I10: Lack of Physical Hardening

**Description**: Lack of physical hardening measures, allowing potential attackers to gain sensitive information that can help in a future remote attack or take local control of the device.

**Examples**:
- UART/JTAG ports accessible without opening case
- Exposed test pads with labels
- No tamper detection/response
- Removable storage without encryption
- No epoxy over debug ports
- PCB silkscreen labels identifying all pins

---

## 3.3 Attack Surface Mapping Methodology

### Step-by-Step Process

```
STEP 1: Physical Examination
  └── Open the device
  └── Photograph PCB (both sides)
  └── Identify all ICs (read part numbers)
  └── Locate debug headers (UART, JTAG, SWD)
  └── Identify flash/EEPROM chips
  └── Note test points and unpopulated headers

STEP 2: Network Reconnaissance
  └── Connect device to monitored network
  └── Full TCP/UDP port scan
  └── Service version identification
  └── Banner grabbing
  └── Protocol identification
  └── DNS requests monitoring

STEP 3: Traffic Analysis
  └── Capture all device traffic (first 24 hours)
  └── Identify all endpoints contacted
  └── Map protocols used
  └── Check for plaintext data
  └── Identify authentication mechanisms
  └── Look for firmware update checks

STEP 4: Firmware Analysis
  └── Download/extract firmware
  └── Identify file system type
  └── Extract and analyze file system
  └── Search for credentials and keys
  └── Identify running services
  └── Check component versions

STEP 5: Wireless Analysis
  └── Identify all radio interfaces
  └── Capture wireless traffic
  └── Analyze pairing/provisioning
  └── Test for replay attacks
  └── Check encryption implementation

STEP 6: Application Analysis
  └── Test web interface (if present)
  └── Reverse engineer mobile app
  └── Map cloud API endpoints
  └── Test authentication/authorization
  └── Fuzz inputs

STEP 7: Document Everything
  └── Create attack surface matrix
  └── Prioritize by risk (CVSS)
  └── Map to OWASP IoT Top 10
  └── Plan exploitation phase
```

---

## 3.4 Attack Surface Matrix Template

Use this template for every IoT engagement:

| # | Domain | Component | Interface | Protocol | Auth | Encryption | Finding | CVSS | Priority |
|---|--------|-----------|-----------|----------|------|------------|---------|------|----------|
| 1 | Hardware | PCB | UART | Serial 115200 | None | None | Root shell | 9.8 | Critical |
| 2 | Network | Web UI | HTTP:80 | HTTP | admin:admin | None | Default creds | 9.8 | Critical |
| 3 | Network | MQTT | TCP:1883 | MQTT | None | None | Unauth subscribe | 8.1 | High |
| 4 | Wireless | BLE | GATT | BLE 4.2 | Pairing | AES-CCM | Replay possible | 7.5 | High |
| 5 | Firmware | Update | OTA | HTTP | Token | None | MitM possible | 8.6 | High |
| 6 | Cloud | API | HTTPS:443 | REST | JWT | TLS 1.2 | IDOR on /devices | 7.5 | High |
| 7 | Mobile | App | HTTPS | REST | OAuth | TLS 1.2 | Cert pin bypass | 5.9 | Medium |

---

## Exercises

### Exercise 3.1: Complete Attack Surface Map
Select an IoT device you own and create a complete attack surface matrix using the template above. Document at least 10 attack vectors across all 7 domains.

### Exercise 3.2: OWASP IoT Top 10 Assessment
For the same device, assess which of the OWASP IoT Top 10 categories apply:
1. For each applicable category, provide specific evidence
2. Rate the severity (Critical/High/Medium/Low)
3. Suggest a remediation for each finding

### Exercise 3.3: Threat Model
Create a STRIDE threat model for an IoT baby monitor:
- **S**poofing: Can an attacker impersonate the device/user?
- **T**ampering: Can data be modified in transit?
- **R**epudiation: Are actions logged and attributable?
- **I**nformation Disclosure: Can sensitive data be leaked?
- **D**enial of Service: Can the device be rendered unavailable?
- **E**levation of Privilege: Can an attacker gain higher access?

---

## Key Takeaways
- IoT attack surfaces span 7 domains: hardware, firmware, network, wireless, web/API, mobile, cloud
- The OWASP IoT Top 10 provides a structured framework for assessment
- Systematic attack surface mapping ensures thorough coverage
- Always document findings in a structured matrix for prioritization

## Next Module
[Module 02: Lab Setup & Safety](../02-lab-setup/hardware-lab-setup.md)

---

## References
- OWASP IoT Top 10: https://owasp.org/www-project-internet-of-things-top-10/
- OWASP IoT Attack Surface Areas: https://owasp.org/www-project-internet-of-things/
- IoT Security Testing Guide: https://www.iotvillage.org/
- STRIDE Threat Modeling: https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats
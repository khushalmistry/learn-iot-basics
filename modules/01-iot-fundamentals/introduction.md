# Module 01: Introduction to IoT Security

## Learning Objectives
- Understand the IoT ecosystem and its security implications
- Identify the key differences between IoT and traditional IT security
- Recognize the scale and impact of IoT vulnerabilities
- Understand the IoT security landscape and threat actors

---

## 1.1 What is the Internet of Things?

The Internet of Things (IoT) refers to the network of physical objects -- "things" -- embedded with sensors, software, and connectivity that enables them to collect and exchange data. Unlike traditional computing devices, IoT devices are purpose-built for specific functions and often operate with minimal human interaction.

### Defining Characteristics of IoT Devices

| Characteristic | Description | Security Impact |
|---------------|-------------|-----------------|
| **Constrained Resources** | Limited CPU, RAM, storage | Cannot run full security stacks |
| **Always Connected** | 24/7 network connectivity | Persistent attack surface |
| **Physical Access** | Deployed in accessible locations | Hardware tampering possible |
| **Long Lifespan** | 5-15+ year deployment cycles | Outdated firmware, end-of-life software |
| **Mass Deployment** | Thousands of identical devices | One vulnerability = thousands compromised |
| **Headless Operation** | No screen/keyboard for user interaction | Difficult to update/patch |
| **Cost Sensitivity** | Aggressive price competition | Security sacrificed for margins |

### IoT by the Numbers

- **30.9 billion** connected IoT devices projected by 2025 (Statista)
- **57%** of IoT devices are vulnerable to medium or high-severity attacks (Palo Alto Networks)
- **98%** of IoT device traffic is unencrypted (Unit 42)
- **83%** of IoT devices run on unsupported operating systems (Microsoft)
- Average cost of an IoT-related data breach: **$4.73 million** (IBM)

---

## 1.2 IoT Ecosystem Components

An IoT system is not a single device -- it's an ecosystem of interconnected components, each presenting unique attack surfaces.

```
┌─────────────────────────────────────────────────────────┐
│                    IoT ECOSYSTEM                         │
│                                                          │
│  ┌──────────┐    ┌──────────┐    ┌──────────────────┐   │
│  │  DEVICE   │───▶│ GATEWAY  │───▶│   CLOUD/SERVER   │   │
│  │  Layer    │    │  Layer   │    │     Layer        │   │
│  │           │    │          │    │                  │   │
│  │ Sensors   │    │ Hub/Edge │    │ APIs, Storage    │   │
│  │ Actuators │    │ Router   │    │ Analytics        │   │
│  │ MCU/SoC   │    │ Protocol │    │ User Management  │   │
│  │ Firmware  │    │ Translate│    │ OTA Updates      │   │
│  └──────────┘    └──────────┘    └──────────────────┘   │
│       │                                    │             │
│       │          ┌──────────┐              │             │
│       └─────────▶│  MOBILE  │◀─────────────┘             │
│                  │   APP    │                            │
│                  │          │                            │
│                  │ Control  │                            │
│                  │ Config   │                            │
│                  │ Monitor  │                            │
│                  └──────────┘                            │
└─────────────────────────────────────────────────────────┘
```

### Device Layer
The physical IoT device containing:
- **Microcontroller (MCU) or System-on-Chip (SoC)**: The brain (e.g., ESP32, STM32, ARM Cortex)
- **Sensors**: Temperature, humidity, motion, GPS, camera, accelerometer
- **Actuators**: Motors, relays, LEDs, speakers
- **Communication modules**: WiFi, BLE, Zigbee, LoRa, cellular
- **Firmware**: Embedded software (often Linux-based or RTOS)
- **Debug interfaces**: UART, JTAG, SWD (often left exposed)
- **Storage**: Flash memory, EEPROM, SD cards

### Gateway Layer
Bridges device protocols to internet protocols:
- **Protocol translation**: Zigbee-to-IP, BLE-to-WiFi, LoRa-to-TCP
- **Edge computing**: Local data processing before cloud transmission
- **Device management**: Local orchestration of multiple devices
- **Examples**: SmartThings Hub, Philips Hue Bridge, industrial PLCs

### Cloud/Server Layer
Backend infrastructure providing:
- **Device management**: Registration, provisioning, OTA updates
- **Data storage**: Time-series databases, data lakes
- **APIs**: REST/GraphQL for mobile apps and third-party integrations
- **Analytics**: ML/AI processing, dashboards, alerting
- **User management**: Authentication, authorization, multi-tenancy

### Mobile Application Layer
User-facing control interface:
- **Device configuration**: WiFi setup, pairing, naming
- **Remote control**: On/off, schedules, automation rules
- **Monitoring**: Real-time data, alerts, notifications
- **Account management**: Registration, sharing, permissions

---

## 1.3 IoT vs Traditional IT Security

Understanding why IoT security is fundamentally different from traditional IT security is crucial for effective penetration testing.

| Aspect | Traditional IT | IoT |
|--------|---------------|-----|
| **Update mechanism** | Automated patch management | Manual firmware updates, often never updated |
| **Computing resources** | Abundant CPU/RAM | Severely constrained (KB of RAM) |
| **Encryption** | TLS everywhere, full crypto stacks | Often plaintext, weak or no crypto |
| **Physical security** | Data centers, locked rooms | Deployed in public/accessible areas |
| **Lifespan** | 3-5 year refresh cycles | 10-20 year deployments |
| **Standardization** | Well-defined protocols (HTTP/TCP) | Fragmented (MQTT, CoAP, Zigbee, BLE, LoRa) |
| **Attack surface** | Network + software | Network + software + hardware + radio + firmware |
| **Logging/monitoring** | SIEM, EDR, extensive logging | Minimal or no logging capability |
| **Authentication** | Active Directory, SSO, MFA | Default credentials, no auth, hardcoded keys |
| **Supply chain** | Vetted vendors, SBOMs emerging | Components from dozens of vendors, no SBOMs |

### Key Takeaway for Pentesters
IoT pentesting requires a **multi-disciplinary skill set** that spans:
1. **Hardware security** (electronics, soldering, logic analysis)
2. **Firmware analysis** (reverse engineering, binary exploitation)
3. **Network security** (protocol analysis, traffic manipulation)
4. **Radio/wireless security** (RF analysis, protocol exploitation)
5. **Web/API security** (application testing, cloud security)

---

## 1.4 IoT Threat Landscape

### Threat Actors

| Actor | Motivation | Typical Targets | Sophistication |
|-------|-----------|-----------------|----------------|
| **Script Kiddies** | Fun, bragging rights | Default credential devices, Shodan-exposed | Low |
| **Cybercriminals** | Financial gain | Botnets (DDoS-for-hire), ransomware, cryptomining | Medium |
| **Hacktivists** | Political/social cause | Critical infrastructure, corporate IoT | Medium |
| **Nation States** | Espionage, sabotage | ICS/SCADA, military IoT, telecom | Very High |
| **Competitors** | Corporate espionage | Industrial IoT, trade secrets | Medium-High |
| **Insiders** | Revenge, financial | Any accessible system | Variable |
| **Researchers** | Knowledge, responsible disclosure | Any device with interesting attack surface | High |

### Notable IoT Security Incidents

#### Mirai Botnet (2016)
- **What**: Malware that scanned for IoT devices with default credentials (Telnet)
- **Impact**: Compromised 600,000+ devices; DDoS attack took down Dyn DNS, disrupting Twitter, Netflix, Reddit, GitHub
- **Root cause**: Default/hardcoded credentials, exposed Telnet
- **Lesson**: The most basic vulnerability at massive scale causes catastrophic damage

#### Stuxnet (2010)
- **What**: Sophisticated worm targeting Siemens SCADA systems in Iranian nuclear facilities
- **Impact**: Destroyed ~1,000 uranium enrichment centrifuges
- **Root cause**: USB propagation, PLC exploitation, zero-day chain
- **Lesson**: IoT/ICS attacks can cause physical destruction

#### Verkada Camera Breach (2021)
- **What**: 150,000+ security cameras accessed via hardcoded credentials in the cloud
- **Impact**: Live feeds from hospitals, prisons, Tesla factories exposed
- **Root cause**: Super admin account with hardcoded credentials
- **Lesson**: Cloud backend security is as critical as device security

#### Jeep Cherokee Hack (2015)
- **What**: Researchers remotely controlled a Jeep's steering, braking, and transmission via the Uconnect system
- **Impact**: 1.4 million vehicles recalled
- **Root cause**: Cellular-connected infotainment with no network segmentation to CAN bus
- **Lesson**: IoT connectivity without proper segmentation is life-threatening

#### Ring Doorbell Incidents (2019-2020)
- **What**: Attackers accessed Ring cameras via credential stuffing, harassed families
- **Impact**: Lawsuits, FTC investigation, $5.8M settlement
- **Root cause**: No MFA enforcement, credential reuse
- **Lesson**: Consumer IoT devices need strong authentication by default

---

## 1.5 IoT Security Frameworks

### OWASP IoT Top 10 (2024 Update)
We cover this in detail in the next lesson. Key categories:
1. Weak/Guessable/Hardcoded Passwords
2. Insecure Network Services
3. Insecure Ecosystem Interfaces
4. Lack of Secure Update Mechanism
5. Use of Insecure or Outdated Components
6. Insufficient Privacy Protection
7. Insecure Data Transfer and Storage
8. Lack of Device Management
9. Insecure Default Settings
10. Lack of Physical Hardening

### Other Key Frameworks
- **NIST IR 8259**: IoT Device Cybersecurity Capability Core Baseline
- **ETSI EN 303 645**: European standard for consumer IoT security
- **IoT Security Foundation**: Best Practice Guidelines
- **IEC 62443**: Industrial automation and control systems security
- **FDA Premarket Guidance**: Medical device cybersecurity

---

## 1.6 The IoT Penetration Testing Methodology

Throughout this course, we follow a structured methodology adapted from OWASP and PTES:

```
1. RECONNAISSANCE
   ├── Passive (OSINT, documentation, FCC filings)
   ├── Active (network scanning, service enumeration)
   └── Hardware (PCB inspection, component identification)

2. ATTACK SURFACE MAPPING
   ├── Hardware interfaces (UART, JTAG, SPI, I2C)
   ├── Firmware (extraction points, update mechanisms)
   ├── Network services (open ports, protocols)
   ├── Wireless interfaces (WiFi, BLE, Zigbee, RF)
   ├── Web/API interfaces (admin panels, APIs)
   ├── Mobile application (APK/IPA analysis)
   └── Cloud backend (API endpoints, storage)

3. VULNERABILITY ANALYSIS
   ├── Known CVEs and public exploits
   ├── Configuration weaknesses
   ├── Cryptographic flaws
   └── Logic/design vulnerabilities

4. EXPLOITATION
   ├── Proof of concept development
   ├── Privilege escalation
   ├── Lateral movement
   └── Data extraction

5. POST-EXPLOITATION
   ├── Persistence mechanisms
   ├── Pivoting to other devices/networks
   └── Impact demonstration

6. REPORTING
   ├── Executive summary
   ├── Technical findings with evidence
   ├── Risk ratings (CVSS)
   └── Remediation recommendations
```

---

## Exercises

### Exercise 1.1: IoT Device Inventory
List 10 IoT devices in your home or workplace. For each, identify:
- What data it collects
- How it connects (WiFi, BLE, Zigbee, etc.)
- Whether it has been updated since purchase
- What would happen if it were compromised

### Exercise 1.2: Threat Modeling
Choose one device from Exercise 1.1 and create a basic threat model:
1. Draw the data flow diagram (device -> gateway -> cloud -> app)
2. Identify trust boundaries
3. List potential threats at each boundary (STRIDE model)
4. Rate each threat (likelihood x impact)

### Exercise 1.3: Research an IoT Breach
Find a recent IoT security incident (2023-2025) not covered above. Write a brief analysis covering:
- What was the device/system?
- What was the vulnerability?
- What was the impact?
- How could it have been prevented?

---

## Key Takeaways
- IoT security spans hardware, firmware, network, wireless, web, and cloud layers
- Traditional IT security approaches are insufficient for IoT
- The attack surface is massive and growing exponentially
- A structured methodology is essential for thorough testing

## Next Lesson
[IoT Architecture Deep Dive](iot-architecture.md) -- Understanding edge, fog, and cloud architectures and their security implications.

---

## References
- OWASP IoT Top 10: https://owasp.org/www-project-internet-of-things-top-10/
- NIST IR 8259: https://csrc.nist.gov/publications/detail/nistir/8259/final
- ETSI EN 303 645: https://www.etsi.org/deliver/etsi_en/303600_303699/303645/
- Mirai Botnet Analysis: https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/antonakakis
- Unit 42 IoT Threat Report: https://unit42.paloaltonetworks.com/iot-threat-report/
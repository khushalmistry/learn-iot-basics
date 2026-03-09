# IoT Architecture Deep Dive

## Learning Objectives
- Understand the three primary IoT architecture models
- Identify security implications of each architecture layer
- Analyze real-world IoT architecture patterns
- Map architecture components to attack surfaces

---

## 2.1 IoT Architecture Models

### Three-Tier Architecture (Traditional)

```
┌─────────────────────────────────────────────┐
│              CLOUD TIER                      │
│  ┌─────────────────────────────────────┐    │
│  │  Application Servers                │    │
│  │  Databases (SQL, NoSQL, Time-series)│    │
│  │  API Gateways                       │    │
│  │  Analytics / ML Engines             │    │
│  │  Device Management Platform         │    │
│  │  OTA Update Server                  │    │
│  │  User Authentication (OAuth/SAML)   │    │
│  └─────────────────────────────────────┘    │
│         ▲                ▲                   │
│         │  HTTPS/MQTT    │  WebSocket        │
│         │                │                   │
├─────────┼────────────────┼───────────────────┤
│         │   NETWORK TIER │                   │
│  ┌──────┴────────────────┴──────┐           │
│  │  Gateways / Routers          │           │
│  │  Protocol Translation        │           │
│  │  Local Processing            │           │
│  │  Message Brokers             │           │
│  │  Firewall / NAT              │           │
│  └──────────────────────────────┘           │
│         ▲                ▲                   │
│         │  Zigbee/BLE    │  WiFi/LoRa        │
│         │                │                   │
├─────────┼────────────────┼───────────────────┤
│         │  PERCEPTION    │                   │
│  ┌──────┴────────────────┴──────┐           │
│  │  Sensors & Actuators         │           │
│  │  Embedded Controllers (MCU)  │           │
│  │  Local Storage (Flash/EEPROM)│           │
│  │  Communication Modules       │           │
│  │  Debug Interfaces            │           │
│  └──────────────────────────────┘           │
└─────────────────────────────────────────────┘
```

**Security implications by tier:**

| Tier | Attack Vectors | Common Vulnerabilities |
|------|---------------|----------------------|
| **Cloud** | API exploitation, credential attacks, data breach | Broken auth, IDOR, injection, misconfigured storage |
| **Network** | MitM, protocol exploitation, traffic sniffing | Unencrypted traffic, weak protocols, no mutual auth |
| **Perception** | Hardware tampering, firmware extraction, side-channel | Debug ports exposed, hardcoded credentials, no secure boot |

### Edge/Fog Computing Architecture

Modern IoT increasingly pushes computation to the edge to reduce latency and bandwidth:

```
┌──────────────────────────────────────────────┐
│                CLOUD LAYER                    │
│  Global analytics, long-term storage,         │
│  model training, centralized management       │
├──────────────────────────────────────────────┤
│                FOG LAYER                      │
│  Regional processing, real-time analytics,    │
│  local decision-making, model inference       │
│  (e.g., on-premise servers, edge gateways)    │
├──────────────────────────────────────────────┤
│                EDGE LAYER                     │
│  Immediate processing on device/gateway,      │
│  sensor fusion, filtering, local actuation    │
│  (e.g., Raspberry Pi, NVIDIA Jetson, MCU)     │
├──────────────────────────────────────────────┤
│              DEVICE LAYER                     │
│  Raw data collection, basic I/O               │
│  (sensors, actuators, simple MCUs)            │
└──────────────────────────────────────────────┘
```

**Security considerations for edge/fog:**
- Edge devices often run full Linux -- larger attack surface than bare-metal MCUs
- Fog nodes may store credentials for multiple downstream devices
- Compromising one fog node can cascade to hundreds of edge devices
- Edge AI models can be poisoned or extracted (model theft)
- More powerful edge devices = more attack tools available to attacker post-compromise

### Microservices / Containerized IoT Architecture

Enterprise and industrial IoT increasingly uses containerized deployments:

```
Device Fleet ──▶ MQTT/AMQP Broker ──▶ ┌──────────────────┐
                                       │ API Gateway       │
                                       │ (Kong/Ambassador) │
                                       └────────┬─────────┘
                                                │
                    ┌───────────────────────────┼──────────────────┐
                    ▼                           ▼                  ▼
            ┌──────────────┐          ┌──────────────┐    ┌──────────────┐
            │ Device Mgmt  │          │ Data Pipeline│    │ User Auth    │
            │ Service      │          │ Service      │    │ Service      │
            │ (K8s pod)    │          │ (K8s pod)    │    │ (K8s pod)    │
            └──────────────┘          └──────────────┘    └──────────────┘
                    │                         │                    │
                    ▼                         ▼                    ▼
            ┌──────────────┐          ┌──────────────┐    ┌──────────────┐
            │ Device DB    │          │ TimescaleDB  │    │ User DB      │
            │ (PostgreSQL) │          │ / InfluxDB   │    │ (PostgreSQL) │
            └──────────────┘          └──────────────┘    └──────────────┘
```

**Security implications:**
- Container escape vulnerabilities
- Inter-service communication security (mTLS)
- Secret management (Vault, K8s secrets)
- RBAC misconfigurations in orchestrators
- API gateway bypass attacks

---

## 2.2 Communication Protocol Stack

IoT devices use a variety of protocols at each layer of the network stack:

### Protocol Comparison

| Protocol | Layer | Range | Data Rate | Power | Security | Use Case |
|----------|-------|-------|-----------|-------|----------|----------|
| **WiFi** | Network | 50-100m | 1-1000 Mbps | High | WPA2/WPA3 | Cameras, smart home |
| **BLE** | Link | 10-30m | 1-2 Mbps | Very Low | AES-CCM | Wearables, sensors |
| **Zigbee** | Network | 10-100m | 250 kbps | Very Low | AES-128 | Home automation |
| **Z-Wave** | Network | 30-100m | 100 kbps | Low | S2 (AES-128) | Home automation |
| **LoRaWAN** | Network | 2-15 km | 0.3-50 kbps | Very Low | AES-128 | Smart city, agriculture |
| **NB-IoT** | Cellular | Carrier | 250 kbps | Low | LTE security | Metering, tracking |
| **MQTT** | Application | Internet | N/A | N/A | TLS optional | Telemetry, messaging |
| **CoAP** | Application | Internet | N/A | N/A | DTLS optional | Resource-constrained |
| **HTTP/REST** | Application | Internet | N/A | N/A | TLS | Web interfaces, APIs |
| **AMQP** | Application | Internet | N/A | N/A | TLS/SASL | Enterprise messaging |
| **Modbus** | Application | Serial/TCP | N/A | N/A | None | Industrial (legacy) |

### Application Layer Protocol Deep Dive

#### MQTT (Message Queuing Telemetry Transport)
```
Publisher ──▶ MQTT Broker ──▶ Subscriber
  (sensor)    (mosquitto)     (dashboard)

Topics:  home/livingroom/temperature
         factory/line1/motor/status
         device/+/firmware/update    (+ = single-level wildcard)
         device/#                    (# = multi-level wildcard)
```
- **Default port**: 1883 (plaintext), 8883 (TLS)
- **Common issues**: No authentication, wildcard subscriptions, plaintext
- **Pentest focus**: Subscribe to `#` to see all messages, inject to actuator topics

#### CoAP (Constrained Application Protocol)
```
Client ──▶ CoAP Server (on device)
GET  coap://device.local/sensor/temp
PUT  coap://device.local/actuator/led
POST coap://device.local/config
```
- **Default port**: 5683 (UDP)
- **Common issues**: No DTLS, no authentication, resource discovery via `.well-known/core`
- **Pentest focus**: Enumerate resources, modify device config, amplification attacks

---

## 2.3 Data Flow Analysis for Security Testing

When pentesting an IoT system, mapping the complete data flow is critical. Here's a template:

```
Data Flow: Temperature Monitoring System

[Sensor] ──(I2C)──▶ [MCU/ESP32]
                         │
                    (WiFi/MQTT)
                         │
                         ▼
                  [MQTT Broker]  ◀──(Subscribe)── [Mobile App]
                    (cloud)
                         │
                    (Internal)
                         ▼
                  [Time-series DB]
                         │
                    (HTTP API)
                         ▼
                  [Web Dashboard]

Attack Points:
1. I2C bus     → Sensor spoofing, data injection
2. WiFi        → Sniffing, deauth, evil twin
3. MQTT        → Topic enumeration, injection, no auth
4. Cloud API   → Auth bypass, IDOR, injection
5. Mobile App  → Hardcoded keys, cert pinning bypass
6. Web UI      → XSS, CSRF, command injection
7. MCU         → UART shell, firmware extraction
```

### Real-World Architecture Example: Smart Home

```
┌─────────── HOME NETWORK ───────────────┐
│                                         │
│  [Smart Lock] ──BLE──▶ [Hub] ──WiFi──▶ [Router] ──▶ Internet
│  [IP Camera]  ──WiFi──────────────────▶ [Router]      │
│  [Smart Bulb] ──Zigbee─▶ [Hub]                        │
│  [Thermostat] ──WiFi──────────────────▶ [Router]      │
│  [Smart Plug] ──WiFi──────────────────▶ [Router]      │
│                                                        │
└────────────────────────────────────────────────────────┘
                                                    │
                                                    ▼
                                           ┌──────────────┐
                                           │ Vendor Cloud  │
                                           │ (AWS/Azure)   │
                                           │ MQTT + REST   │
                                           └──────┬───────┘
                                                  │
                                                  ▼
                                           ┌──────────────┐
                                           │  Mobile App   │
                                           │  (User)       │
                                           └──────────────┘
```

**Attack surface enumeration for this architecture:**

| Component | Interface | Attack Vectors |
|-----------|-----------|---------------|
| Smart Lock | BLE | Replay attacks, BLE sniffing, fuzzing |
| Hub | WiFi, Zigbee, BLE | Firmware extraction, UART access, protocol attacks |
| IP Camera | WiFi, HTTP, RTSP | Default creds, RTSP stream hijack, command injection |
| Router | WiFi, Ethernet | WiFi attacks, DNS hijacking, UPnP exploitation |
| Vendor Cloud | HTTPS, MQTT | API exploitation, account takeover, data breach |
| Mobile App | HTTPS | Reverse engineering, API key extraction, MitM |

---

## 2.4 Architecture Security Patterns

### Secure IoT Architecture Best Practices

1. **Defense in Depth**: Multiple layers of security at each tier
2. **Least Privilege**: Devices only communicate what's necessary
3. **Secure Boot Chain**: Hardware root of trust through verified boot
4. **Mutual Authentication**: Both device and cloud verify identity (mTLS, X.509 certs)
5. **End-to-End Encryption**: TLS/DTLS for all data in transit
6. **Network Segmentation**: IoT devices on isolated VLANs/subnets
7. **Zero Trust**: Every request verified regardless of source
8. **Secure OTA Updates**: Signed firmware with rollback protection

### What Pentesters Look For (Architecture-Level Findings)

- No network segmentation between IoT and corporate network
- Cloud APIs accessible without device authentication
- Plaintext protocols (MQTT without TLS, HTTP instead of HTTPS, Telnet)
- Single point of failure (one compromised hub = all devices compromised)
- No device identity management (devices share credentials)
- OTA updates over HTTP without signature verification
- Backend using shared API keys instead of per-device certificates

---

## Exercises

### Exercise 2.1: Architecture Diagram
Choose an IoT product (e.g., Ring doorbell, Nest thermostat, Philips Hue) and:
1. Draw the complete architecture diagram
2. Identify all communication protocols used
3. Mark every attack surface point
4. Highlight the most critical attack vectors

### Exercise 2.2: Protocol Analysis
For the same product:
1. What application-layer protocol does it likely use (MQTT, CoAP, HTTP)?
2. Is the communication encrypted?
3. How does the device authenticate to the cloud?
4. Can you find any Shodan/Censys results for similar devices?

---

## Key Takeaways
- IoT architectures range from simple three-tier to complex edge/fog/cloud models
- Every layer and protocol presents unique attack vectors
- Data flow mapping is the foundation of effective IoT pentesting
- Modern architectures (containers, microservices) bring cloud-native security concerns

## Next Lesson
[Attack Surface Mapping](attack-surface-mapping.md) -- Systematic approach to identifying every attack vector in an IoT system.

---

## References
- IoT Architecture Best Practices: https://docs.aws.amazon.com/iot/latest/developerguide/iot-security-best-practices.html
- Azure IoT Reference Architecture: https://learn.microsoft.com/en-us/azure/architecture/reference-architectures/iot
- MQTT Protocol Specification: https://mqtt.org/mqtt-specification/
# IoT Compliance and Regulatory Frameworks

## Module Overview

IoT security doesn't exist in a vacuum -- regulatory requirements, industry standards, and compliance frameworks define the minimum security bar for connected devices. This module covers the key frameworks every IoT security professional must understand.

**Prerequisites:** Module 13a (Pentest Reporting), general security knowledge

**Learning Objectives:**
- Map IoT security requirements across major regulatory frameworks
- Apply OWASP IoT Top 10 in real assessments
- Understand ETSI EN 303 645 and its global impact
- Navigate sector-specific IoT regulations (medical, automotive, industrial)
- Integrate compliance requirements into penetration test scoping and reporting

---

## 1. OWASP IoT Top 10

### 1.1 Overview

```
OWASP IoT Top 10 (2018):

I1: Weak, Guessable, or Hardcoded Passwords
    - Default credentials that can't be changed
    - Hardcoded backdoor accounts
    - Brute-forceable passwords

I2: Insecure Network Services
    - Unnecessary open ports
    - Unencrypted services exposed to network
    - Vulnerable to buffer overflow or DoS

I3: Insecure Ecosystem Interfaces
    - Web, API, cloud, mobile interfaces lacking security
    - Missing authentication/authorization
    - Lack of input validation and encryption

I4: Lack of Secure Update Mechanism
    - No firmware validation on updates
    - Unencrypted update delivery
    - No anti-rollback protection
    - No notification of security patches

I5: Use of Insecure or Outdated Components
    - Deprecated libraries and frameworks
    - Vulnerable OS components
    - Insecure third-party software/hardware

I6: Insufficient Privacy Protection
    - Personal data collection without consent
    - Insecure data storage
    - Lack of data minimization

I7: Insecure Data Transfer and Storage
    - Unencrypted data in transit
    - Sensitive data stored without encryption
    - Improper key management

I8: Lack of Device Management
    - No asset management for deployed devices
    - No monitoring of device fleet
    - No capability to update or decommission

I9: Insecure Default Settings
    - Devices ship with insecure defaults
    - No ability to harden configuration
    - No security-focused setup wizard

I10: Lack of Physical Hardening
    - Exposed debug interfaces
    - No tamper detection
    - Easy firmware extraction
```

### 1.2 Mapping Findings to OWASP IoT

```
Pentest Finding -> OWASP IoT Mapping:

Finding                              | OWASP IoT
-------------------------------------|----------
Default admin password on camera     | I1
Telnet service enabled               | I2
Cloud API missing authentication     | I3
Firmware update over HTTP            | I4
OpenSSL 1.0.1 (Heartbleed)          | I5
Device collects unnecessary PII      | I6
MQTT traffic unencrypted             | I7
No remote management capability      | I8
UPnP enabled by default              | I9
UART console with root access        | I10
```

---

## 2. ETSI EN 303 645

### 2.1 The Standard

```
ETSI EN 303 645: Cyber Security for Consumer IoT

Scope: Consumer IoT devices (smart home, wearables, toys, etc.)
Status: European standard, basis for UK PSTI Act and EU CRA
Type: Baseline security requirements (13 provisions)

The 13 Provisions:

1. No Universal Default Passwords
   - Each device must have unique password OR
   - User must set password during setup
   - No factory default "admin/admin"

2. Implement a Vulnerability Disclosure Policy
   - Public point of contact for reporting
   - Timely acknowledgment of reports
   - Status updates on reported vulnerabilities

3. Keep Software Updated
   - Timely security updates
   - Clear update support period
   - Automatic or easy update mechanism

4. Securely Store Credentials and Security-Sensitive Data
   - Encrypted storage
   - No hardcoded credentials in source code
   - Secure key storage mechanisms

5. Communicate Securely
   - Encrypt data in transit (TLS/DTLS)
   - Use current best-practice cryptography
   - No deprecated algorithms (DES, RC4, MD5)

6. Minimize Exposed Attack Surfaces
   - Disable unused services
   - Close unnecessary ports
   - Principle of least privilege

7. Ensure Software Integrity
   - Verify firmware updates via signing
   - Alert on unauthorized changes
   - Secure boot where feasible

8. Ensure Personal Data Protection
   - GDPR-aligned data handling
   - Privacy by design
   - Data minimization

9. Make Systems Resilient to Outages
   - Graceful degradation without cloud
   - Local functionality maintained
   - Recovery from power/network loss

10. Examine System Telemetry Data
    - Log security-relevant events
    - Monitoring capability
    - Anomaly detection where feasible

11. Make it Easy to Delete User Data
    - Clear mechanism for data deletion
    - Factory reset removes all user data
    - Account deletion removes cloud data

12. Make Installation and Maintenance Easy
    - Secure setup guidance
    - Security best practices documentation
    - Simple update process

13. Validate Input Data
    - Input validation on all interfaces
    - Handle malformed data gracefully
    - No command injection vulnerabilities
```

### 2.2 Assessment Checklist

```
ETSI EN 303 645 Assessment Checklist:

Provision 1 - Passwords:
[ ] No universal default passwords exist
[ ] Password policy enforced (complexity, length)
[ ] Brute-force protection implemented
[ ] Password change mechanism exists

Provision 2 - Vulnerability Disclosure:
[ ] Published vulnerability disclosure policy
[ ] Security contact information available
[ ] Defined response timelines
[ ] CVE assignment capability

Provision 3 - Software Updates:
[ ] OTA update mechanism exists
[ ] Support period communicated to users
[ ] Updates delivered securely (signed, encrypted)
[ ] Update status visible to users

Provision 4 - Credential Storage:
[ ] Credentials encrypted at rest
[ ] No hardcoded secrets in firmware
[ ] Secure element/TPM used (if available)
[ ] Key rotation supported

Provision 5 - Secure Communication:
[ ] TLS 1.2+ for all network communication
[ ] Certificate validation implemented
[ ] No deprecated cipher suites
[ ] Perfect forward secrecy supported

Provision 6 - Attack Surface:
[ ] Unused ports and services disabled
[ ] Debug interfaces disabled in production
[ ] Network services minimized
[ ] Code runs with minimum privileges

[Provisions 7-13 follow similar checklist format]
```

---

## 3. Regional Regulations

### 3.1 EU Cyber Resilience Act (CRA)

```
EU Cyber Resilience Act (2024):

Scope: ALL products with digital elements sold in EU
Timeline: Phased enforcement 2025-2027
Impact: Mandatory CE marking for cybersecurity

Key Requirements:
- Security by design and default
- Vulnerability handling process
- Free security updates for product lifetime
- SBOM (Software Bill of Materials) required
- Incident reporting to ENISA within 24 hours
- Conformity assessment based on risk class

Product Categories:
- Default: Self-assessment (most consumer IoT)
- Class I: Third-party assessment or harmonized standard
  (Identity management, routers, smart meters, etc.)
- Class II: Third-party assessment required
  (Firewalls, CPUs, smartcards, industrial IoT, etc.)

Penalties:
- Up to EUR 15 million or 2.5% global turnover
- Product withdrawal from EU market

Implications for Pentesters:
- Assess against CRA essential requirements
- Document SBOM analysis
- Verify vulnerability disclosure process
- Test update mechanisms thoroughly
```

### 3.2 UK Product Security (PSTI) Act

```
UK PSTI Act (2024 - Effective April 29, 2024):

Scope: Consumer connectable products sold in UK
Based on: ETSI EN 303 645 (first 3 provisions)

Three Mandatory Requirements:
1. No default passwords (must be unique per device)
2. Published vulnerability disclosure policy
3. Transparency on security update support period

Enforcement:
- Office for Product Safety and Standards (OPSS)
- Fines up to GBP 10 million or 4% global revenue
- Product recall/withdrawal orders
- Compliance notices with mandatory timelines

Statement of Compliance:
- Must accompany every product
- Available to consumers before purchase
- Includes minimum security update period
```

### 3.3 US IoT Regulations

```
US IoT Regulatory Landscape:

1. IoT Cybersecurity Improvement Act (2020)
   - Federal government IoT procurement
   - Requires NIST-based standards
   - Vulnerability disclosure for federal IoT

2. NIST IR 8259 Series
   - IR 8259: Foundational activities for manufacturers
   - IR 8259A: IoT device cybersecurity capability core
   - IR 8259B: IoT non-technical supporting capability core
   - IR 8259C: Federal profile
   - IR 8259D: Federal profile for non-technical

3. California SB-327 (2020)
   - First US state IoT security law
   - Requires "reasonable security features"
   - Unique passwords or user-set-on-first-use

4. FCC Cyber Trust Mark (Voluntary, 2024+)
   - Voluntary labeling program
   - Based on NIST criteria
   - Consumer-facing security label
   - Annual renewal required

5. FDA Cybersecurity (Medical Devices)
   - Pre-market submission requirements
   - SBOM mandatory for medical devices
   - Vulnerability management plans
   - Post-market monitoring
```

---

## 4. Sector-Specific Standards

### 4.1 Medical IoT

```
Medical Device / Healthcare IoT Standards:

1. FDA Pre-market Guidance (2023)
   - Threat modeling required
   - SBOM mandatory
   - Vulnerability disclosure plan
   - Security architecture documentation
   - Pentesting and security testing evidence

2. IEC 62443 (Industrial/Medical)
   - Security levels SL1-SL4
   - Component, system, and process requirements
   - Risk assessment methodology

3. HIPAA (if handling PHI)
   - Technical safeguards (encryption, access control)
   - Administrative safeguards (risk assessment)
   - Physical safeguards (device security)

4. MDR/IVDR (EU Medical Device Regulation)
   - Cybersecurity as part of device safety
   - Post-market surveillance requirements
   - Incident reporting obligations

Pentest Considerations for Medical IoT:
- Patient safety is paramount
- Testing in clinical environment requires extra care
- Availability requirements may limit test scope
- Data classified as PHI/health data
- Regulatory reporting may be required for findings
```

### 4.2 Automotive IoT

```
Automotive/Connected Vehicle Standards:

1. UN R155 / R156
   - R155: Cyber Security Management System (CSMS)
   - R156: Software Update Management System (SUMS)
   - Mandatory for type approval in EU, Japan, Korea

2. ISO/SAE 21434
   - Automotive cybersecurity engineering
   - Threat Analysis and Risk Assessment (TARA)
   - Full lifecycle security management
   - Supply chain cybersecurity

3. ISO 11452 / ISO 7637
   - Electromagnetic compatibility
   - Relevant for wireless attack surfaces

Assessment Areas:
- In-vehicle network (CAN bus, Ethernet)
- V2X communication (V2V, V2I)
- Telematics and connectivity (4G/5G, WiFi)
- OBD-II port security
- Key fob / immobilizer security
- OTA update integrity
- Infotainment system isolation
```

### 4.3 Industrial IoT (IIoT)

```
Industrial IoT Standards:

1. IEC 62443 (Primary Standard)
   - Part 2-1: Security management system
   - Part 3-3: System security requirements
   - Part 4-1: Secure product development
   - Part 4-2: Component security requirements

   Security Levels:
   - SL 1: Protection against casual violation
   - SL 2: Protection against intentional violation (low resources)
   - SL 3: Protection against sophisticated attack
   - SL 4: Protection against state-sponsored attack

2. NIST SP 800-82
   - Guide to ICS Security
   - Covers SCADA, DCS, PLCs
   - Risk assessment methodology

3. NERC CIP (Power Grid)
   - CIP-003 to CIP-014
   - Critical infrastructure protection
   - Electronic security perimeters
   - Incident reporting requirements

4. ISA-99 (now IEC 62443)
   - Zones and conduits model
   - Security levels by zone
```

---

## 5. Security Certification Programs

### 5.1 IoT Security Certifications for Products

```
Product Certification Programs:

1. PSA Certified (Arm)
   - Level 1: Security assessment questionnaire
   - Level 2: Lab-based evaluation
   - Level 3: Substantial security evaluation
   - Focus: Silicon and platform security

2. SESIP (GlobalPlatform)
   - Security Evaluation Standard for IoT Platforms
   - 5 levels based on Common Criteria
   - Reusable security evaluations

3. ioXt Alliance
   - SmartCert for consumer IoT
   - Based on 8 security principles
   - Vendor self-assessment + third-party validation

4. UL 2900 (now UL IoT Security Rating)
   - UL 2900-1: General requirements
   - UL 2900-2-1: Healthcare
   - UL 2900-2-2: Industrial control
   - Includes pentesting and source code analysis

5. Common Criteria (ISO 15408)
   - EAL1-EAL7 evaluation levels
   - Protection Profiles for IoT
   - Government and enterprise procurement
```

### 5.2 Professional Certifications

```
Relevant Professional Certifications:

IoT-Specific:
- GIAC GICSP (Global Industrial Cyber Security Professional)
- ISA/IEC 62443 Cybersecurity Certificate Program
- IoT Security Foundation certifications

General Pentest (applicable to IoT):
- OSCP (Offensive Security Certified Professional)
- GPEN (GIAC Penetration Tester)
- CEH (Certified Ethical Hacker)
- CREST CRT/CCT

Hardware/Embedded:
- CHES (Cryptographic Hardware and Embedded Systems)
- Vendor-specific hardware security training

ICS/SCADA:
- GICSP (GIAC Industrial Cyber Security Professional)
- GRID (GIAC Response and Industrial Defense)
- CSSA (Certified SCADA Security Architect)
```

---

## 6. Integrating Compliance into Assessments

### 6.1 Scoping with Compliance

```
Compliance-Aware Assessment Scoping:

Step 1: Identify applicable regulations
  - Where is the product sold? (EU, UK, US, etc.)
  - What sector? (Consumer, medical, industrial, automotive)
  - What data does it handle? (PII, PHI, financial)

Step 2: Map regulatory requirements to test cases
  Regulation             | Test Focus
  -----------------------|----------------------------------
  ETSI EN 303 645        | 13 provisions mapped to test cases
  EU CRA                 | Essential requirements + SBOM
  UK PSTI                | Passwords, VDP, update period
  FDA Cybersecurity      | Threat model validation, SBOM
  IEC 62443              | Security level verification

Step 3: Add compliance testing to scope
  - Standard pentest methodology PLUS
  - Compliance-specific test cases
  - Evidence collection for certification
  - Gap analysis against framework requirements

Step 4: Report format
  - Standard pentest findings PLUS
  - Compliance status for each requirement
  - Pass/Fail/Partial for each provision
  - Remediation mapped to compliance gaps
```

### 6.2 Compliance Report Section Template

```
Compliance Assessment Summary:

Framework: ETSI EN 303 645
Product: [Device Name v1.2]
Assessment Date: [Date]
Assessor: [Organization]

Provision                              | Status  | Notes
---------------------------------------|---------|------------------
1. No default passwords                | PASS    | Unique per device
2. Vulnerability disclosure policy     | FAIL    | No public policy
3. Keep software updated               | PARTIAL | OTA exists, no timeline
4. Securely store credentials           | PASS    | Encrypted keystore
5. Communicate securely                | PARTIAL | TLS 1.2, weak ciphers
6. Minimize attack surface             | FAIL    | Telnet, debug port
7. Ensure software integrity           | PASS    | Signed firmware
8. Ensure data protection              | PARTIAL | Missing consent flow
9. Resilience to outages               | PASS    | Local fallback works
10. Examine telemetry                  | FAIL    | No logging
11. Easy data deletion                 | PARTIAL | Factory reset, no cloud
12. Easy installation/maintenance      | PASS    | Good documentation
13. Validate input data                | FAIL    | Command injection found

Overall: 4 PASS | 5 PARTIAL | 4 FAIL
Compliance Status: NON-COMPLIANT
Critical Gaps: Provisions 2, 6, 10, 13
```

---

## 7. Lab Exercises

### Lab 7.1: ETSI EN 303 645 Assessment
```
Objective: Assess a device against ETSI EN 303 645

Setup:
- Smart home device (bulb, plug, or camera)
- Assessment checklist from Section 2.2

Steps:
1. Review all 13 provisions
2. Test each provision against the device
3. Document evidence for each finding
4. Create compliance assessment table
5. Write gap analysis with remediation

Deliverable: Complete ETSI compliance report
```

### Lab 7.2: Compliance-Integrated Pentest Report
```
Objective: Write a report combining pentest + compliance

Given: A set of pentest findings from previous labs

Steps:
1. Map each finding to OWASP IoT Top 10
2. Map findings to ETSI EN 303 645 provisions
3. Identify compliance gaps vs. security findings
4. Create unified report with both perspectives
5. Present remediation prioritized by both risk AND compliance

Deliverable: Integrated security + compliance report
```

---

## References and Resources

```
Standards and Regulations:
- OWASP IoT Top 10 (owasp.org/www-project-internet-of-things)
- ETSI EN 303 645 (etsi.org)
- EU Cyber Resilience Act (EC digital-strategy)
- UK PSTI Act (legislation.gov.uk)
- NIST IR 8259 series (nist.gov)
- IEC 62443 series (iec.ch)
- ISO/SAE 21434 (iso.org)

Guidance:
- ENISA IoT Security Guidelines
- IoT Security Foundation Best Practice Guides
- GSMA IoT Security Guidelines
- CSA IoT Security Controls Framework

Tools:
- Compliance tracking spreadsheets
- SBOM generators (Syft, CycloneDX)
- Vulnerability databases (NVD, CVE)
- Policy templates (IoTSF)

Certification Bodies:
- PSA Certified (psacertified.org)
- ioXt Alliance (ioxtalliance.org)
- UL (ul.com/iot-security)
- GlobalPlatform SESIP (globalplatform.org)
```

---

*Next: [Module 14 - Tools Reference](../14-tools-reference/hardware-tools.md)*

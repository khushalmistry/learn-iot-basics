# Hardware Tools for IoT Pentesting

## Module Overview

The right hardware tools are essential for IoT security assessments. This reference covers the must-have tools for hardware hacking, wireless analysis, and embedded device testing, organized by budget and use case.

**Prerequisites:** Modules 1-4 (fundamentals and hardware hacking)

---

## 1. Essential Starter Kit ($200-500)

### 1.1 Multi-Protocol Analyzers

```
Bus Pirate v3.6 / v5 (~$30-50)
- Protocols: UART, SPI, I2C, JTAG, 1-Wire
- Use: Protocol sniffing, bus interaction, firmware dumps
- Interface: USB serial terminal
- Community: Large, extensive documentation
- Limitations: Slow speeds, not suitable for high-speed buses

USB-to-Serial Adapters (~$5-15 each)
- FTDI FT232RL: Most reliable, 3.3V/5V
- CP2102: Budget option, works well
- CH340G: Cheapest, Linux driver issues sometimes
- Use: UART console access, serial debugging
- Tip: Get one with selectable voltage (1.8V/3.3V/5V)

Logic Analyzer (~$10-150)
- Saleae Logic 8 ($500 - professional)
- DSLogic Plus ($150 - good mid-range)
- Clone 24MHz 8-channel ($10 - basic)
- Use: Protocol decoding, timing analysis
- Software: PulseView (open source), Saleae Logic 2
```

### 1.2 Soldering and Probing

```
Soldering Station (~$50-100)
- Hakko FX-888D (professional standard)
- TS100/TS80 (portable, USB-C powered)
- Pinecil (budget-friendly, open source)
- Tip: Get fine tips (conical, chisel) for small SMD work

Probing Equipment (~$30-50)
- Test hooks / IC clips (Pomona, E-Z Hook)
- PCB probe needles / pogo pins
- Magnifying glass or USB microscope
- Multimeter (basic: $20, Fluke: $100+)
- Helping hands / PCB holder

Wire and Connectors (~$20)
- Dupont jumper wires (M-M, M-F, F-F)
- 30AWG wire wrap wire
- Header pins (various pitch: 2.54mm, 1.27mm)
- Breadboard
```

### 1.3 Flash Memory Tools

```
Flash Programmers:

CH341A Programmer (~$5-10)
- Reads: SPI NOR flash (25xxx series)
- Software: flashrom, ch341prog, AsProgrammer
- CAUTION: Default is 5V, many chips need 3.3V
- Mod: Add voltage regulator or use 3.3V adapter board

FT2232H Breakout (~$15-30)
- Protocols: SPI, I2C, JTAG, UART
- Higher speed than Bus Pirate
- Works with flashrom, OpenOCD
- Dual-channel for simultaneous operations

SOP8/SOP16 Test Clips (~$5-10)
- Clip directly onto flash chips
- No desoldering required (sometimes)
- SOIC-8, SOIC-16, WSON-8 adapters
- Tip: Clean chip pins first for reliable connection

Dediprog SF100/SF600 (~$300-500)
- Professional SPI flash programmer
- Very fast read/write speeds
- In-circuit programming support
- Used in production environments
```

---

## 2. Wireless Analysis Tools

### 2.1 WiFi

```
WiFi Adapters for Pentesting:

Alfa AWUS036ACH (~$50)
- Dual-band 2.4/5 GHz, AC1200
- Chipset: Realtek RTL8812AU
- Monitor mode + packet injection
- Best all-around WiFi adapter

Alfa AWUS036AXML (~$60)
- WiFi 6E (6 GHz support)
- Chipset: MediaTek MT7921AU
- Latest standard support
- Linux driver improving

Panda PAU09 (~$20)
- Dual-band, budget option
- Good Linux support
- Smaller form factor

TP-Link TL-WN722N v1 (~$15, v1 ONLY)
- Atheros AR9271 chipset
- Excellent monitor mode support
- WARNING: v2/v3 use Realtek, don't work

Tools:
- Aircrack-ng suite
- Kismet
- Wireshark
- hostapd-wpe (evil twin)
```

### 2.2 Bluetooth / BLE

```
Bluetooth Analysis Tools:

Ubertooth One (~$120)
- Full Bluetooth Classic sniffer
- 2.4 GHz spectrum analyzer
- BLE sniffing capability
- Open source hardware and firmware
- Software: ubertooth-tools, Kismet

nRF52840 Dongle (~$10-15)
- Nordic Semiconductor
- BLE sniffer (nRF Sniffer firmware)
- Works with Wireshark plugin
- Very affordable BLE analysis
- Software: nRF Connect, Wireshark

CSR 4.0 USB Dongle (~$5)
- Basic BLE scanning
- Works with gatttool, bluetoothctl
- Limited sniffing capability
- Good for device enumeration

BtleJuice (~free, software)
- BLE MITM framework
- Requires 2 BLE adapters
- Proxy between device and app
```

### 2.3 Zigbee / Z-Wave / Sub-GHz

```
Zigbee Tools:

TI CC2531 USB Dongle (~$10-15)
- Zigbee sniffer
- Flash with sniffer firmware
- Works with Wireshark (whsniff)
- KillerBee compatible
- Channels: 11-26 (2.4 GHz)

ApiMote (~$50, when available)
- Purpose-built for Zigbee security
- KillerBee framework native support
- Packet injection capable
- Better than CC2531 for attacks

Z-Wave / Sub-GHz:

YARD Stick One (~$100)
- Sub-GHz transceiver (300-928 MHz)
- Z-Wave, garage doors, key fobs
- Supports multiple modulations
- Software: rfcat, RfCat

HackRF One (~$300-350)
- 1 MHz to 6 GHz
- Half-duplex SDR
- Wide frequency range
- TX and RX capability
- Software: GNU Radio, gqrx, Universal Radio Hacker

RTL-SDR V3 (~$25-30)
- 24 MHz to 1.766 GHz
- Receive only (no TX)
- Budget spectrum analysis
- Good for recon and analysis
- Software: gqrx, SDR#, rtl_433

Flipper Zero (~$170)
- All-in-one multi-tool
- Sub-GHz, NFC, RFID, IR, GPIO
- Bluetooth, WiFi (dev board)
- Great for quick assessments
- Active community and firmware
```

### 2.4 LoRa / LPWAN

```
LoRa Analysis:

Heltec WiFi LoRa 32 (~$20)
- ESP32 + SX1276 LoRa
- 433/868/915 MHz options
- WiFi + BLE + LoRa
- Arduino/PlatformIO programmable

RAK Wireless RAK811 (~$15)
- LoRaWAN module
- AT command interface
- Good for protocol testing

For LoRa sniffing:
- Use HackRF One or RTL-SDR
- gr-lora (GNU Radio LoRa decoder)
- LoRa demodulation possible with SDR
```

---

## 3. Debug and JTAG Tools

### 3.1 JTAG/SWD Debuggers

```
JTAG/SWD Debug Probes:

Segger J-Link EDU (~$60, educational)
- Industry standard JTAG/SWD
- Wide device support
- Fast, reliable
- Software: J-Link Commander, Ozone
- Educational license restriction

Black Magic Probe (~$60-75)
- Open source JTAG/SWD debugger
- Built-in GDB server (no OpenOCD needed)
- ARM Cortex-M primary target
- UART bridge included
- Firmware is open source

ST-Link V2 (~$5-15)
- STMicroelectronics programmer
- SWD for STM32 family
- Works with OpenOCD for other chips
- Very affordable
- Clone versions widely available

Raspberry Pi (~$35-75)
- Can be used as JTAG adapter
- OpenOCD supports RPi GPIO
- Also useful as: WiFi AP, network tap,
  SSH jump host, UART bridge
- Pi Pico ($4): SWD probe firmware available

OpenOCD Compatible:
- FT2232H-based adapters
- Tigard ($50) - multi-protocol
- Bus Pirate (slow but works)
```

---

## 4. Specialized IoT Tools

### 4.1 Network Analysis

```
Network Tools:

Shark Jack (~$60, Hak5)
- Portable network implant
- Automated pentest payloads
- Ethernet-based attacks
- Battery-powered, pocket-sized

LAN Turtle (~$60, Hak5)
- Covert network implant
- USB-Ethernet adapter form factor
- VPN pivot, packet capture
- Persistent network access

Packet Squirrel (~$60, Hak5)
- Inline Ethernet MITM
- Transparent packet capture
- Cloud C2 capable
- USB-powered

GL.iNet Travel Router (~$25-75)
- Portable OpenWrt router
- Pocket-sized WiFi pentesting
- VPN client built-in
- Useful for IoT network isolation
```

### 4.2 RFID/NFC

```
RFID/NFC Tools:

Proxmark3 RDV4 (~$300)
- Gold standard for RFID/NFC
- Low and high frequency
- Read, write, clone, emulate
- Supports: Mifare, HID, EM410x, T5577, etc.
- Long-range antenna options

Proxmark3 Easy (~$50-80)
- Budget Proxmark3 clone
- Same firmware as RDV4
- Reduced antenna performance
- Good for learning

ACR122U (~$30-40)
- USB NFC reader/writer
- PC/SC compliant
- Works with libnfc
- Good for Mifare operations
- Limited compared to Proxmark

Flipper Zero (~$170)
- NFC and 125kHz RFID built-in
- Read and emulate common cards
- Good for quick assessments
- Less capable than Proxmark for advanced attacks
```

---

## 5. Tool Comparison Matrix

```
Budget Planning Guide:

Starter Kit (~$200):
- USB-UART adapter (CP2102) .............. $5
- Logic analyzer (8ch clone) ............. $10
- Bus Pirate v3.6 ........................ $30
- CH341A SPI programmer .................. $5
- SOP8 test clips ........................ $5
- Soldering iron (TS100/Pinecil) ......... $50
- RTL-SDR V3 ............................. $25
- nRF52840 dongle ........................ $10
- Alfa WiFi adapter ...................... $50
- Miscellaneous (wires, clips, etc.) ..... $20

Intermediate Kit (add ~$500):
- Saleae Logic 8 ......................... $500
  OR DSLogic Plus ........................ $150
- HackRF One ............................. $350
- Ubertooth One .......................... $120
- Flipper Zero ........................... $170
- J-Link EDU ............................. $60
- Tigard multi-protocol .................. $50

Professional Kit (add ~$1500):
- Proxmark3 RDV4 ......................... $300
- YARD Stick One ......................... $100
- Saleae Logic Pro 16 .................... $1500
- Dediprog SF600 ......................... $500
- Riscure tools .......................... $$$
- ChipWhisperer (side-channel) ........... $250
- JTAGulator ............................. $170
```

---

## 6. Lab Setup Recommendations

### 6.1 Workbench Setup

```
IoT Pentesting Workbench:

1. ESD Safety
   - Anti-static mat on work surface
   - ESD wrist strap
   - Grounded workbench
   - ESD-safe storage for components

2. Physical Layout
   - Soldering area (with fume extractor)
   - Electronics workspace (magnification)
   - Computer station (multiple monitors)
   - Storage for tools and targets

3. Computer Setup
   - Primary: Linux workstation (Kali/Ubuntu)
   - Secondary: Windows (for vendor tools)
   - VM host for isolated analysis
   - Raspberry Pi collection (various tasks)

4. Target Devices for Practice
   - Used routers (TP-Link, Netgear, D-Link)
   - Old IP cameras
   - Smart plugs / bulbs
   - Arduino / ESP32 boards (build targets)
   - DVID (Damn Vulnerable IoT Device)
```

---

## References and Resources

```
Where to Buy:
- Hacker Warehouse (hackerwarehouse.com)
- Hak5 (shop.hak5.org)
- Great Scott Gadgets (greatscottgadgets.com)
- Dangerous Prototypes (dangerousprototypes.com)
- Adafruit / SparkFun (general electronics)
- Amazon / AliExpress (budget clones)

Open Source Hardware:
- Bus Pirate (dangerousprototypes.com)
- HackRF One (greatscottgadgets.com)
- Proxmark3 (proxmark.com)
- Ubertooth (ubertooth.sourceforge.net)
- Black Magic Probe (black-magic.org)
- Flipper Zero (flipperzero.one)

Community:
- /r/hardwarehacking
- Hackaday.io
- EEVblog forums
- Hardware hacking village at DEF CON
```

---

*Next: [Software Tools](software-tools.md)*

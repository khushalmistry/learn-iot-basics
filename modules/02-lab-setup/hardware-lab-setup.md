# Hardware Lab Setup

## Learning Objectives
- Build a complete IoT hardware hacking workstation
- Understand the purpose of each hardware tool
- Set up safe working practices for electronics
- Configure hardware tools for common IoT interfaces

---

## 1.1 Essential Hardware Tools

### Tier 1: Absolute Minimum (~$100-150)

These are the bare minimum tools to start hardware hacking:

#### USB-to-TTL Serial Adapter ($5-15)
The most important tool for IoT hacking. Connects your laptop to device UART consoles.

**Recommended models:**
- **FTDI FT232RL** - Industry standard, reliable, wide voltage support
- **CP2102** - Budget option, works well for most devices
- **CH340G** - Cheapest option, adequate for beginners

**Key specifications:**
| Feature | FTDI FT232RL | CP2102 | CH340G |
|---------|-------------|--------|--------|
| Voltage levels | 1.8V, 2.5V, 3.3V, 5V | 3.3V, 5V | 3.3V, 5V |
| Max baud rate | 3 Mbps | 921600 | 2 Mbps |
| Driver support | Excellent | Good | Good |
| Price | $10-15 | $3-8 | $2-5 |
| Reliability | Excellent | Good | Fair |

**Setup (Linux):**
```bash
# Check if adapter is recognized
dmesg | tail -20
# Should see: "FTDI USB Serial Device converter now attached to ttyUSB0"

# Install screen for serial communication
sudo apt install screen

# Connect to device (common baud rates: 9600, 38400, 57600, 115200)
sudo screen /dev/ttyUSB0 115200

# Alternative: minicom
sudo apt install minicom
sudo minicom -s  # Configure serial port settings
```

**Wiring diagram:**
```
USB-TTL Adapter          IoT Device
+--------------+        +--------------+
| TX  ----------+------->| RX           |
| RX  ----------+<-------| TX           |
| GND ----------+<------>| GND          |
| VCC          |        | VCC          |
| (DO NOT      |        |              |
|  CONNECT!)   |        |              |
+--------------+        +--------------+

WARNING: NEVER connect VCC between adapter and device!
    This can damage the device or your adapter.
    Only connect TX, RX, and GND.
```

#### Logic Analyzer ($10-50)
Captures and decodes digital signals (UART, SPI, I2C, JTAG).

**Recommended models:**
- **Saleae Logic clone (24MHz, 8-channel)** - $10-15, great for beginners
- **DSLogic Plus** - $150, professional features at reasonable price
- **Saleae Logic Pro 8** - $500, industry standard (worth it for professionals)

**Software setup:**
```bash
# For Saleae clones, use PulseView (open source)
sudo apt install sigrok pulseview

# Launch
pulseview

# For genuine Saleae
# Download from: https://www.saleae.com/downloads/
chmod +x Logic-*.AppImage
./Logic-*.AppImage
```

**Common decode protocols to configure:**
- UART: Baud rate, data bits (8), parity (none), stop bits (1)
- SPI: CPOL, CPHA, bit order (MSB first), CS active low
- I2C: Address mode (7-bit), speed (100/400 kHz)
- JTAG: TCK frequency

#### Multimeter ($15-30)
Essential for identifying voltages, continuity, and pin functions.

**Required features:**
- DC voltage measurement (0-20V range)
- Continuity/buzzer mode
- Resistance measurement
- Diode test mode

**How to use for IoT hacking:**
```
Identifying UART pins on unknown header:
1. Set multimeter to DC voltage mode
2. Power on the device
3. Measure each pin against GND:
   - VCC pin: Steady 3.3V or 5V
   - TX pin: Fluctuating voltage (data being sent)
   - RX pin: Steady high voltage (waiting for input)
   - GND pin: 0V (use continuity test against known ground)

Identifying pin voltages:
- 3.3V logic: Common in modern IoT (ESP32, ARM Cortex)
- 5V logic: Arduino, older devices
- 1.8V logic: Some newer SoCs

WARNING: Always check voltage BEFORE connecting anything!
    Connecting a 3.3V device to 5V can destroy it.
```

#### Jumper Wires & Breadboard ($5-10)
- Male-to-male jumper wires (for breadboard connections)
- Male-to-female jumper wires (for connecting to PCB headers)
- Female-to-female jumper wires (for pin-to-pin connections)
- Solderless breadboard (for prototyping connections)

#### Precision Screwdriver Set ($10-20)
- Phillips #00, #0, #1
- Pentalobe (for Apple devices)
- Torx T5, T6, T8, T10
- Tri-wing (for Nintendo, some IoT)
- Spudger/pry tools (for snapping open cases)

**Recommended:** iFixit Mako or Manta precision bit set

---

### Tier 2: Intermediate Setup (~$200-400 additional)

#### Bus Pirate v3.6/v4 ($30-35)
Multi-protocol interface tool. Supports UART, SPI, I2C, JTAG, 1-Wire.

```bash
# Connect via serial
sudo screen /dev/ttyUSB0 115200

# Bus Pirate menu
HiZ>m    # Select mode
1. HiZ
2. 1-WIRE
3. UART
4. I2C
5. SPI
6. 2-WIRE
7. 3-WIRE
8. KEYB
9. LCD
10. PIC
x. exit(without change)

# Example: I2C scan for devices
I2C>[ 0x00    # Send start, address 0
I2C>(1)       # Scan - lists all responding addresses
```

#### Tigard ($50)
Modern alternative to Bus Pirate. USB-C, faster, better JTAG support.

**Features:**
- UART (up to 12 Mbps)
- SPI (up to 8 MHz)
- I2C (up to 400 kHz)
- JTAG/SWD
- Automatic voltage level shifting (1.8V-5V)

```bash
# Tigard shows up as dual serial port
ls /dev/ttyUSB*
# /dev/ttyUSB0 - FTDI Channel A (JTAG/SWD)
# /dev/ttyUSB1 - FTDI Channel B (UART)

# UART connection
sudo screen /dev/ttyUSB1 115200

# For JTAG/SWD, use OpenOCD
openocd -f interface/ftdi/tigard.cfg -f target/stm32f1x.cfg
```

#### JTAGulator ($170)
Automated JTAG/UART pin discovery tool. Invaluable when facing unknown pin headers.

```
# Connect all unknown pins to JTAGulator channels
# Power on JTAGulator via USB

# UART discovery
> u           # UART passthrough mode
> Enter target voltage: 3.3
> Number of channels: 4
# JTAGulator will test all pin combinations

# JTAG discovery  
> j           # JTAG identification
> Enter target voltage: 3.3
> Number of channels: 8
# Brute-forces all pin combinations looking for JTAG IDCODE
```

#### SPI Flash Programmer - CH341A ($5-15)
Reads and writes SPI flash memory chips directly.

```bash
# Install flashrom
sudo apt install flashrom

# Identify the chip (clip CH341A onto the SPI chip)
sudo flashrom -p ch341a_spi

# Read the flash contents
sudo flashrom -p ch341a_spi -r firmware_dump.bin

# Verify read (always read twice and compare)
sudo flashrom -p ch341a_spi -r firmware_dump2.bin
md5sum firmware_dump.bin firmware_dump2.bin
# Hashes should match!

# Write modified firmware back
sudo flashrom -p ch341a_spi -w modified_firmware.bin
```

#### SOIC Clip / Test Clip ($5-15)
Clips onto SPI flash chips without desoldering. Essential for in-circuit reading.

**Types:**
- SOIC-8: For 8-pin SPI flash (most common in IoT)
- SOIC-16: For 16-pin flash chips
- Pomona 5250: Professional grade SOIC-8 clip

**Usage tips:**
- Clean the chip pins with isopropyl alcohol before clipping
- Ensure solid contact on all pins
- Power off the device OR isolate the chip from the main circuit
- Read twice and compare hashes to verify good connection

#### Soldering Station ($30-60)
Required for connecting to test points, removing components.

**Recommended for beginners:**
- **Hakko FX-888D** ($100) - Professional quality, excellent thermal recovery
- **KSGER T12** ($40-60) - Budget-friendly, very capable
- **Pinecil** ($26) - Portable, USB-C powered, open source

**Essential supplies:**
- Solder wire (0.5mm-0.8mm, 60/40 or 63/37 tin-lead for beginners)
- Flux (no-clean flux pen)
- Solder wick (for desoldering)
- Solder sucker/desoldering pump
- PCB holder/helping hands
- Tip tinner
- Brass wire tip cleaner

---

### Tier 3: Advanced Setup (~$500-1500 additional)

#### Software Defined Radio - RTL-SDR v3 ($25-35)
Receive-only SDR for analyzing wireless signals (433 MHz, 868 MHz, 915 MHz, etc.).

```bash
# Install SDR software
sudo apt install rtl-sdr gqrx-sdr

# Test the device
rtl_test -t

# Scan frequencies with GQRX
gqrx
# Set frequency to 433.92 MHz (common IoT frequency)
# Set gain appropriately (usually 20-40 dB)
```

#### HackRF One ($300-350)
Full TX/RX SDR for radio hacking. Can transmit signals (for replay attacks, jamming research).

```bash
# Install HackRF tools
sudo apt install hackrf

# Test the device
hackrf_info

# Record a signal
hackrf_transfer -r capture.raw -f 433920000 -s 2000000 -g 40

# Replay a signal
hackrf_transfer -t capture.raw -f 433920000 -s 2000000 -x 40
```

#### Flipper Zero ($170)
Multi-tool for hardware security testing. Handles Sub-GHz, NFC, RFID, IR, GPIO, iButton.

**Capabilities for IoT pentesting:**
- **Sub-GHz**: Capture/replay 300-928 MHz signals (garage doors, sensors, remotes)
- **NFC**: Read/write/emulate NFC tags (NTAG, Mifare)
- **RFID 125 kHz**: Read/clone low-frequency cards
- **Infrared**: Capture/replay IR commands (TVs, ACs, IoT devices)
- **GPIO**: UART bridge, I2C, SPI via GPIO pins
- **USB**: BadUSB (HID attacks)

#### Proxmark3 ($60-300)
Advanced RFID/NFC research tool for access control testing.

#### Ubertooth One ($120)
Bluetooth sniffing and analysis for BLE security research.

```bash
# Install Ubertooth tools
sudo apt install ubertooth

# Scan for BLE devices
ubertooth-btle -s

# Follow a specific BLE device
ubertooth-btle -f -t AA:BB:CC:DD:EE:FF
```

#### ChipWhisperer Nano ($50) / ChipWhisperer Husky ($550)
Side-channel analysis and fault injection platform.

---

## 1.2 Workstation Layout

```
+-------------------------------------------------------------+
|                    IoT HACKING WORKSTATION                    |
|                                                              |
|  +--------------+  +--------------+  +------------------+   |
|  |   LAPTOP     |  | ESD MAT      |  | PARTS STORAGE    |   |
|  |   (Kali VM)  |  |              |  |                  |   |
|  |              |  | [Soldering]  |  | Bins for:        |   |
|  | USB Hub -----+--| [Target Dev] |  | - Jumper wires   |   |
|  | connected to:|  | [Logic Anal] |  | - Adapters       |   |
|  | - FTDI       |  | [Multimeter] |  | - Spare chips    |   |
|  | - Logic Ana  |  |              |  | - Clips          |   |
|  | - Bus Pirate |  | [PCB Holder] |  | - Screws         |   |
|  | - SDR        |  |              |  |                  |   |
|  +--------------+  +--------------+  +------------------+   |
|                                                              |
|  +------------------------------------------------------+   |
|  | POWER: Bench power supply, USB power meter            |   |
|  | SAFETY: ESD wrist strap, safety glasses, ventilation  |   |
|  | LIGHT: Desk lamp with magnifier, USB microscope       |   |
|  +------------------------------------------------------+   |
+-------------------------------------------------------------+
```

**Essential accessories:**
- **ESD mat and wrist strap**: Prevents static damage to sensitive components
- **USB microscope** ($20-40): Inspect PCBs, read tiny chip markings
- **Helping hands / PCB holder**: Third hand for soldering and probing
- **Good lighting**: Desk lamp with magnifier lens
- **Ventilation**: Small fan or fume extractor for soldering
- **Bench power supply** (optional, $50-100): Precise voltage/current control for powering devices

---

## 1.3 Organizing Your IoT Targets

### Building a Target Device Collection

The best way to learn is on real devices. Here's where to find cheap practice targets:

| Source | What to Look For | Price Range |
|--------|-----------------|-------------|
| **Thrift stores** | Old routers, IP cameras, smart plugs | $2-10 |
| **eBay/AliExpress** | Specific vulnerable models, dev boards | $5-30 |
| **Garage sales** | Smart home hubs, old IoT devices | $1-5 |
| **Corporate e-waste** | Enterprise IoT, industrial equipment | Free-$20 |
| **Amazon refurbished** | Smart speakers, cameras | $10-30 |
| **Dev boards** | ESP32, Raspberry Pi, STM32 | $5-40 |

### Recommended Starter Targets

| Device | Why It's Good for Practice | Common Findings |
|--------|---------------------------|-----------------|
| **TP-Link Smart Plug** | Simple, WiFi-based, web interface | Default creds, UART access, plaintext MQTT |
| **Wyze Cam v2** | Camera with RTSP, well-documented | UART root shell, firmware extraction |
| **Old WiFi Router** | Complex firmware, many services | UART, multiple CVEs, command injection |
| **ESP32 Dev Board** | Build your own vulnerable IoT device | Learn by building intentionally vulnerable targets |
| **Raspberry Pi** | Full Linux, GPIO for hardware practice | Build CTF-style challenges |
| **Damn Vulnerable IoT Device (DVID)** | Purpose-built training device | Intentional vulnerabilities across all categories |

---

## Exercises

### Exercise 1.1: Build Your Minimum Kit
Order or gather the Tier 1 tools listed above. Document:
- Each tool you acquired
- Total cost
- Setup verification (plug in each tool, verify it's recognized by your OS)

### Exercise 1.2: UART First Contact
Using your USB-TTL adapter:
1. Connect to an Arduino or ESP32 dev board
2. Open a serial connection at 115200 baud
3. Send and receive data
4. Try different baud rates and observe the output

### Exercise 1.3: Logic Analyzer Practice
Using your logic analyzer and PulseView:
1. Capture UART traffic between two Arduinos
2. Decode the traffic using the UART protocol decoder
3. Capture I2C traffic from a sensor (e.g., BME280)
4. Decode the I2C addresses and data

---

## Key Takeaways
- Start with Tier 1 tools (~$100-150) and expand as needed
- USB-TTL serial adapter is your most important tool
- Always check voltages before connecting anything
- Real devices from thrift stores are the best practice targets
- Build a proper workstation with ESD protection

## Next Lesson
[Software Lab Setup](software-lab-setup.md) -- Setting up your virtual machines, pentesting OS, and software tools.

---

## References
- IoT Hardware Hacking Tools: https://github.com/nebgnahz/awesome-iot-hacks
- Saleae Logic Analyzer: https://www.saleae.com/
- Bus Pirate Documentation: http://dangerousprototypes.com/docs/Bus_Pirate
- Tigard: https://github.com/tigard-tools/tigard
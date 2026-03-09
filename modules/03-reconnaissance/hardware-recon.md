# Hardware Reconnaissance

## Learning Objectives
- Safely open and examine IoT device hardware
- Identify key components on a PCB (processors, memory, debug interfaces)
- Read IC markings and find datasheets
- Locate and identify UART, JTAG, SPI, and I2C interfaces
- Document hardware findings systematically

---

## 3.1 Physical Device Examination

### Opening IoT Devices

```
Step-by-step process:

1. PHOTOGRAPH the device from all angles (before opening)
   - Document labels, FCC IDs, model numbers
   - Note screw locations (check under labels, rubber feet, stickers)

2. REMOVE external screws
   - Common types: Phillips, Torx (T5-T10), Pentalobe, Tri-wing
   - Some screws are hidden under:
     □ Rubber feet (peel gently)
     □ Stickers/labels
     □ Battery compartment
     □ Decorative panels

3. SEPARATE the case
   - Use plastic spudgers, NOT metal tools
   - Work around the seam slowly
   - Watch for ribbon cables between halves
   - Some devices use ultrasonic welding (may need to cut)
   - Note clip locations for reassembly

4. DOCUMENT immediately
   - Photograph PCB top and bottom (high resolution)
   - Photograph close-ups of all ICs
   - Note any text/labels on the PCB silkscreen
   - Mark the orientation for reassembly
```

### What to Photograph

```
Priority photos (take these first):
□ Full PCB top side (entire board visible)
□ Full PCB bottom side
□ Close-up of main SoC/CPU (read every line of text)
□ Close-up of flash/EEPROM chips
□ Close-up of RAM chip
□ Any pin headers (labeled or unlabeled)
□ Any unpopulated (empty) header pads
□ Test points (small circular pads)
□ Antenna connections and modules
□ Power supply section
□ Any silkscreen labels (TX, RX, GND, VCC, JTAG, etc.)
```

---

## 3.2 Component Identification

### Reading IC Markings

Every integrated circuit has markings that identify it. Learning to read these is a core skill.

```
Typical IC marking format:

    ┌─────────────┐
    │  VENDOR LOGO │  ← Manufacturer logo
    │  PART NUMBER │  ← Main identification
    │  DATE CODE   │  ← Manufacturing date (YYWW format)
    │  LOT/BATCH   │  ← Production batch
    │  COUNTRY     │  ← Country of origin (optional)
    └─────────────┘

Example - ESP32:
    ┌─────────────┐
    │  [Espressif] │  ← Espressif logo
    │  ESP32-D0WDQ6│  ← Part number (dual-core, 4MB)
    │  2038        │  ← Year 2020, Week 38
    │  CHN         │  ← Made in China
    └─────────────┘

Example - Flash chip:
    ┌─────────────┐
    │  WINBOND     │  ← Winbond manufacturer
    │  25Q128JVSQ  │  ← 128Mbit (16MB) SPI flash
    │  2105        │  ← Date code
    └─────────────┘
```

### Common IoT Processors/SoCs

| Chip | Architecture | Common Use | Debug |
|------|-------------|-----------|-------|
| **ESP32** | Xtensa LX6 | WiFi/BLE devices | JTAG, UART |
| **ESP8266** | Xtensa L106 | Budget WiFi devices | UART |
| **nRF52840** | ARM Cortex-M4 | BLE devices | SWD |
| **STM32F1xx** | ARM Cortex-M3 | Industrial IoT | SWD/JTAG |
| **STM32F4xx** | ARM Cortex-M4 | Higher-end IoT | SWD/JTAG |
| **MT7621** | MIPS1004Kc | WiFi routers | JTAG, UART |
| **MT7628** | MIPS24KEc | Budget routers | JTAG, UART |
| **RTL8196E** | MIPS | Realtek routers | JTAG, UART |
| **BCM47xx** | ARM/MIPS | Broadcom routers | JTAG, UART |
| **Hi3516** | ARM Cortex-A7 | IP cameras | UART |
| **Hi3518** | ARM9 | Budget cameras | UART |
| **Ambarella** | ARM Cortex-A9 | High-end cameras | UART |
| **CC2530** | 8051 | Zigbee devices | Debug Wire |
| **CC2652** | ARM Cortex-M4 | Zigbee/Thread | JTAG |
| **RK3288/RK3399** | ARM Cortex-A | Android IoT, smart displays | UART |

### Common Flash Memory Chips

| Marking Pattern | Type | Size | Interface |
|----------------|------|------|-----------|
| **W25Q32** | SPI NOR Flash | 4MB | SPI |
| **W25Q64** | SPI NOR Flash | 8MB | SPI |
| **W25Q128** | SPI NOR Flash | 16MB | SPI |
| **W25Q256** | SPI NOR Flash | 32MB | SPI |
| **MX25L128** | SPI NOR Flash | 16MB | SPI |
| **GD25Q64** | SPI NOR Flash | 8MB | SPI |
| **S25FL128** | SPI NOR Flash | 16MB | SPI |
| **K9F1G08** | NAND Flash | 128MB | Parallel |
| **MT29F** | NAND Flash | Various | Parallel |
| **24C02** | I2C EEPROM | 256 bytes | I2C |
| **24C256** | I2C EEPROM | 32KB | I2C |
| **93C46** | SPI EEPROM | 128 bytes | SPI |

### Finding Datasheets

```
Datasheet search resources (in order of reliability):

1. Manufacturer's website
   - Search "[part number] datasheet" on vendor site
   - Most reliable, most complete

2. Datasheet aggregators
   - https://www.alldatasheet.com/
   - https://www.datasheetcatalog.com/
   - https://www.mouser.com/ (search part number)
   - https://www.digikey.com/ (search part number)
   - https://octopart.com/ (cross-references too)

3. Google search
   - "[exact part number] datasheet filetype:pdf"
   - "[part number] pinout"
   - "[part number] reference manual"

What to look for in datasheets:
□ Pin diagrams / pinouts
□ Communication interfaces (UART, SPI, I2C, JTAG)
□ Default UART baud rate
□ Boot modes and boot pin configurations
□ Memory map
□ Debug interface specifications
□ Voltage levels (3.3V vs 5V vs 1.8V)
□ Block diagram (internal architecture)
```

---

## 3.3 Identifying Debug Interfaces

### UART Identification

UART is the most commonly found and most useful debug interface on IoT devices. It often provides a root shell.

```
How to find UART on a PCB:

VISUAL IDENTIFICATION:
1. Look for 4-pin headers (GND, VCC, TX, RX)
   - Sometimes labeled on silkscreen
   - Sometimes unpopulated (just solder pads)
   
2. Look for 3-pin headers (GND, TX, RX)
   - VCC omitted (device self-powered)

3. Common header patterns:
   ○ ○ ○ ○    ← 4 inline pins
   
   ○ ○        ← 2x2 grid
   ○ ○
   
   ○ ○ ○      ← 3 inline pins

ELECTRICAL IDENTIFICATION (with multimeter):
1. Set multimeter to DC voltage, power on device
2. GND pin: 0V, continuity to ground plane/shield
3. VCC pin: Steady 3.3V or 5V
4. TX pin: Fluctuating voltage during boot (data being sent)
5. RX pin: Steady high voltage (pulled up, waiting for input)

LOGIC ANALYZER CONFIRMATION:
1. Connect logic analyzer to suspected TX pin
2. Power cycle the device
3. In PulseView, add UART decoder
4. Try common baud rates: 9600, 38400, 57600, 115200
5. If you see readable ASCII text → you found TX!

AUTOMATED DISCOVERY:
JTAGulator → u (UART scan mode)
- Tests all pin combinations
- Identifies TX/RX automatically
- Reports baud rate
```

### JTAG/SWD Identification

```
JTAG Header Patterns:

Standard 20-pin ARM JTAG:        Compact 10-pin:
┌─────────────────────┐         ┌───────────────┐
│ 1  VCC    2  VCC    │         │ 1 VCC  2 SWDIO│
│ 3  nTRST  4  GND    │         │ 3 GND  4 SWCLK│
│ 5  TDI    6  GND    │         │ 5 GND  6 SWO  │
│ 7  TMS    8  GND    │         │ 7 --   8 NC   │
│ 9  TCK    10 GND    │         │ 9 GND  10 nRST│
│ 11 RTCK   12 GND    │         └───────────────┘
│ 13 TDO    14 GND    │
│ 15 nSRST  16 GND    │    SWD (Serial Wire Debug):
│ 17 DBGRQ  18 GND    │    Only needs 2 signals:
│ 19 DBGACK 20 GND    │    - SWDIO (data)
│                      │    - SWCLK (clock)
└─────────────────────┘    + GND

Finding JTAG without labels:
1. Look for groups of 4-5+ pins in a row
2. Use JTAGulator to brute-force pin assignments
3. Look for test points near the processor
4. Check datasheet for processor's JTAG pin locations
5. Trace PCB traces from processor to potential headers

Verification with JTAGulator:
> j                          # JTAG identification scan
> Enter target voltage: 3.3
> Enter number of channels: 8
> Scanning...
> TDI: CH2, TDO: CH5, TCK: CH3, TMS: CH4
> Device ID: 0x4BA00477     # ARM Cortex JTAG ID
```

### SPI Flash Identification

```
SPI flash chips are typically:
- 8-pin SOIC package (most common)
- Located near the main processor
- Have markings like: W25Q128, MX25L64, GD25Q32

Pin 1 identification:
- Dot/circle on the package
- Notch on one end
- Pin 1 is at top-left when notch is at top

Standard SOIC-8 SPI flash pinout:
     ┌────────┐
CS  ─┤1      8├─ VCC
DO  ─┤2      7├─ HOLD
WP  ─┤3      6├─ CLK
GND ─┤4      5├─ DI
     └────────┘

Reading SPI flash in-circuit:
1. Power OFF the device (or isolate VCC)
2. Attach SOIC-8 clip to the chip
3. Connect clip to CH341A programmer or Bus Pirate
4. Read with flashrom:
   sudo flashrom -p ch341a_spi -r dump.bin
5. Read again and verify:
   sudo flashrom -p ch341a_spi -r dump2.bin
   md5sum dump.bin dump2.bin  # Must match!
```

### I2C Device Discovery

```bash
# Using Bus Pirate in I2C mode
I2C> (1)    # Scan for devices
# Returns list of responding I2C addresses:
# 0x50 (EEPROM)
# 0x68 (RTC)
# 0x76 (BME280 sensor)

# Using Linux i2c-tools (if you have shell access)
i2cdetect -y 0
# Shows grid of all responding addresses

# Common I2C addresses in IoT:
# 0x20-0x27: I/O expanders (PCF8574)
# 0x48-0x4F: Temperature sensors (LM75, TMP102)
# 0x50-0x57: EEPROMs (24Cxx) ← May contain configs/keys!
# 0x68: RTC (DS1307/DS3231)
# 0x76-0x77: Pressure/temp sensors (BME280, BMP280)
# 0x3C-0x3D: OLED displays (SSD1306)

# Reading I2C EEPROM (example with Bus Pirate)
I2C> [0xA0 0x00 0x00]    # Write address 0x0000
I2C> [0xA1 r:256]        # Read 256 bytes
```

---

## 3.4 PCB Analysis Techniques

### Trace Following

```
When you need to find where a signal goes:

1. VISUAL TRACING
   - Follow copper traces on the PCB
   - Use magnification (USB microscope, magnifying glass)
   - Traces may go to the other side via vias (small holes)

2. CONTINUITY TESTING
   - Use multimeter continuity mode
   - Touch one probe to known pin
   - Touch other probe to suspected destination
   - Beep = connected

3. BOARD PHOTOGRAPHY + ENHANCEMENT
   - Take high-res photos
   - Use image editing to enhance contrast
   - Overlay top and bottom images to trace through-board connections

4. X-RAY (advanced)
   - Reveals internal PCB layers
   - Shows connections in multi-layer boards
   - Available at some hackerspaces/universities
```

### Identifying Unpopulated Components

```
Many IoT devices have "empty" spots on the PCB where
components COULD be placed but weren't. These are goldmines:

DNP (Do Not Populate) headers:
- UART header pads without pin headers soldered
  → Solder your own pin headers!
- JTAG pads without connector
  → Solder wires or use test probes
- EEPROM pads for optional storage
- Debug LED locations

How to identify DNP pads:
1. Look for footprints without components
2. Check silkscreen labels (J1, J2, TP1, etc.)
3. Compare against the FCC internal photos
4. Look for matching pad patterns to known connectors:
   - 4-pad inline → Probably UART
   - 10 or 20-pad dual-row → Probably JTAG
   - 2-pad → Possibly SWD
```

---

## 3.5 Hardware Recon Report Template

```markdown
# Hardware Reconnaissance Report
## Device: [Vendor Model]

### Physical
- Dimensions: [x × y × z mm]
- Weight: [g]
- Case: [material, screws, clips, sealed]
- FCC ID: [id]

### PCB Overview
- Board revision: [if printed on silkscreen]
- Layers: [2/4/6 layer estimate]
- Manufacturing date: [if visible]

### Components Identified

#### Main Processor
- Part: [full part number]
- Architecture: [ARM/MIPS/Xtensa/etc.]
- Datasheet: [URL]
- Known debug interfaces: [UART/JTAG/SWD]

#### Flash Memory
- Part: [full part number]
- Type: [SPI NOR/NAND/eMMC]
- Size: [MB]
- Interface: [SPI/parallel/eMMC]
- In-circuit readable: [yes/no]

#### RAM
- Part: [full part number]
- Size: [MB]
- Type: [DDR2/DDR3/SDRAM]

#### Wireless Module
- Part: [full part number]
- Protocols: [WiFi/BLE/Zigbee/etc.]
- Antenna: [PCB trace/external/chip]

### Debug Interfaces Found
| Interface | Pins | Location | Verified |
|-----------|------|----------|----------|
| UART | GND:TP3 TX:TP4 RX:TP5 | Near SoC | Yes, 115200 baud |
| JTAG | TBD | J2 header | Not yet tested |
| SPI Flash | SOIC-8 | U4 | Readable with clip |

### Test Points
| Label | Voltage | Suspected Function |
|-------|---------|-------------------|
| TP1 | 3.3V | VCC |
| TP2 | 0V | GND |
| TP3 | 0V | GND |
| TP4 | Fluctuating | UART TX |
| TP5 | 3.3V steady | UART RX |

### Photos
- [ ] PCB top overview
- [ ] PCB bottom overview
- [ ] Main SoC close-up
- [ ] Flash chip close-up
- [ ] Debug interface close-up
- [ ] All labels/markings
```

---

## Exercises

### Exercise 3.1: Component Identification
1. Open an old router or IoT device
2. Identify the main SoC, flash memory, and RAM chips
3. Find datasheets for each identified chip
4. Determine the SoC's architecture (ARM, MIPS, etc.)
5. List all communication interfaces from the datasheet

### Exercise 3.2: UART Discovery
1. Using a multimeter, identify GND, VCC, TX, and RX pins
2. Connect a USB-TTL adapter (TX→RX, RX→TX, GND→GND)
3. Open a serial terminal at 115200 baud
4. Power cycle the device and capture the boot log
5. Attempt to interact (press Enter, try common commands)

### Exercise 3.3: Full Hardware Recon
Complete the Hardware Recon Report Template for a device of your choice:
1. Open and photograph the device
2. Identify all major ICs
3. Find and test the UART interface
4. Identify the SPI flash chip
5. Document all findings in the template

---

## Key Takeaways
- Physical examination reveals debug interfaces that provide deep device access
- Reading IC markings and finding datasheets is an essential skill
- UART is the most commonly found and exploited debug interface
- Always photograph and document everything during hardware recon
- FCC filings may provide internal photos before you even open the device

## Next Module
[Module 04: Hardware Hacking](../04-hardware-hacking/uart-exploitation.md)

---

## References
- IC Identification Guide: https://learn.sparkfun.com/
- Flashrom Supported Devices: https://www.flashrom.org/Supported_devices
- JTAGulator: https://github.com/grandideastudio/jtagulator
- AllDatasheet: https://www.alldatasheet.com/
# Safety & Electrical Fundamentals

## Learning Objectives
- Understand electrical safety when working with IoT hardware
- Learn ESD (Electrostatic Discharge) prevention techniques
- Master basic electronics concepts needed for hardware hacking
- Practice safe soldering and desoldering techniques

---

## 3.1 Electrical Safety

### Voltage, Current, and Resistance (Ohm's Law)

Before touching any hardware, understand the basics:

```
V = I x R

Where:
  V = Voltage (Volts) - The "pressure" pushing electrons
  I = Current (Amps)  - The "flow" of electrons
  R = Resistance (Ohms) - Opposition to flow

Examples:
  3.3V logic level, 20mA LED current, 165 Ohm resistor
  V = 0.020A x 165 Ohm = 3.3V
```

### Dangerous Voltages and Currents

| Voltage | Risk Level | Common Source |
|---------|-----------|---------------|
| 0-12V DC | Generally safe | IoT devices, batteries, USB |
| 12-48V DC | Caution | PoE, some industrial IoT, LED strips |
| 48-120V DC | Dangerous | Industrial equipment, solar |
| 120-240V AC | **LETHAL** | Mains power, smart plugs, light switches |

**Critical safety rules:**
1. **NEVER work on mains-powered devices while plugged in**
2. Even after unplugging, capacitors can hold lethal charge for hours
3. Smart switches, smart plugs, and any mains-connected device require extreme caution
4. When in doubt, use a multimeter to verify 0V before touching anything
5. Some PoE (Power over Ethernet) devices carry 48V -- check before probing

### Capacitor Discharge Warning

```
WARNING: DANGER: CAPACITORS STORE ENERGY AFTER POWER IS REMOVED

Common high-voltage capacitors found in IoT:
- Power supplies: 100-400V electrolytic caps
- Camera flash circuits: 300V+
- Motor drivers: Variable, potentially high

Safe discharge procedure:
1. Unplug the device
2. Wait 5+ minutes
3. Use a discharge resistor (1k Ohm - 10k Ohm, 2W+) across cap terminals
4. Verify 0V with multimeter before handling
5. Use insulated tools when probing near large capacitors
```

---

## 3.2 ESD (Electrostatic Discharge) Prevention

Static electricity can destroy semiconductor components. A human can generate 15,000V+ just by walking across a carpet -- but it only takes 100V to damage a MOSFET.

### ESD Damage Levels

| Component | Damage Threshold | Common IoT Usage |
|-----------|-----------------|------------------|
| MOSFET | 100-200V | Power management, switching |
| CMOS IC | 250-500V | Microcontrollers, SoCs |
| EPROM/Flash | 300-500V | Firmware storage |
| JFET | 140-10,000V | Analog circuits |
| Op-amp | 190-2,500V | Sensor interfaces |
| Bipolar transistor | 380-7,000V | General purpose |

**Note:** ESD damage is often **latent** -- the device works initially but fails prematurely. You might damage a device during testing and never know it.

### ESD Prevention Measures

```
ESSENTIAL (Always):
[x] ESD mat on workbench (connected to ground)
[x] ESD wrist strap (connected to mat or ground)
[x] Touch grounded metal before handling boards
[x] Store PCBs in anti-static bags

GOOD PRACTICE:
[x] Wear ESD-safe shoes/heel straps in carpeted areas
[x] Use anti-static bins for components
[x] Maintain 40-60% humidity in workspace
[x] Handle PCBs by edges, avoid touching components

AVOID:
[ ] Synthetic clothing while working on electronics
[ ] Plastic bags near open boards
[ ] Styrofoam packaging near components
[ ] Sliding across chair/seat while connected to device
```

### Grounding Your Workspace

```
                    Wall Outlet (Ground Pin)
                         |
                         v
                  +--------------+
                  | ESD Ground   |
                  | Point/Plug   |
                  +------+-------+
                         |
              +----------+----------+
              v          v          v
        +----------+ +--------+ +--------+
        | ESD Mat  | | Wrist  | | Heel   |
        | (bench)  | | Strap  | | Strap  |
        +----------+ +--------+ +--------+

Note: ESD ground is NOT the same as equipment ground.
Use proper ESD grounding points, not random metal objects.
The ground pin of a wall outlet (3rd pin) works if the
building is properly wired.
```

---

## 3.3 Essential Electronics for IoT Hacking

### Logic Levels

Most IoT devices use 3.3V or 5V logic levels. Understanding these is critical for connecting tools without damaging devices.

```
3.3V Logic (Most modern IoT):
  HIGH: 2.0V - 3.3V
  LOW:  0V - 0.8V
  Used by: ESP32, ARM Cortex-M, most modern SoCs

5V Logic (Older/Arduino):
  HIGH: 2.0V - 5.0V
  LOW:  0V - 0.8V
  Used by: Arduino Uno, older microcontrollers, some sensors

1.8V Logic (Advanced SoCs):
  HIGH: ~1.2V - 1.8V
  LOW:  0V - ~0.6V
  Used by: Some newer ARM Cortex-A, FPGA I/O banks

CRITICAL: Never connect 5V signals to 3.3V or 1.8V devices!
    This WILL damage or destroy the target.
    
    Solution: Use a level shifter or voltage divider
    
    5V to 3.3V voltage divider:
    5V --[1k Ohm]--+-->  3.3V output
                   |
                 [2k Ohm]
                   |
                  GND
```

### Common Bus Protocols

Quick reference for the protocols you'll encounter in IoT:

#### UART (Universal Asynchronous Receiver/Transmitter)
```
Pins: TX, RX, GND (minimum 3 wires)
Voltage: Usually 3.3V or 5V
Speed: 9600, 19200, 38400, 57600, 115200 baud (common)
Format: 8N1 (8 data bits, no parity, 1 stop bit) - most common

Signal:
    +---+   +---+       +---+   +-------+
    |   |   |   |       |   |   |       |
----+   +---+   +-------+   +---+       +----
    Start D0  D1  D2  D3  D4  D5  D6  D7  Stop
    bit                                     bit

Why pentesters care:
- Often provides root shell access
- Bootloader access (U-Boot)
- Debug messages during boot
- System logs with sensitive info
```

#### SPI (Serial Peripheral Interface)
```
Pins: MOSI, MISO, SCK, CS (minimum 4 wires)
Voltage: Usually 3.3V
Speed: 1-100+ MHz
Mode: CPOL/CPHA (4 modes, Mode 0 most common)

Connections:
  Master          Slave
  +-----+        +-----+
  | MOSI+------->| MOSI|  (Master Out, Slave In)
  | MISO|<-------+ MISO|  (Master In, Slave Out)
  | SCK +------->| SCK |  (Clock)
  | CS  +------->| CS  |  (Chip Select, active LOW)
  +-----+        +-----+

Why pentesters care:
- Flash memory chips use SPI (firmware extraction!)
- Can read entire firmware without desoldering
- Can write modified firmware back
```

#### I2C (Inter-Integrated Circuit)
```
Pins: SDA, SCL (minimum 2 wires + GND)
Voltage: Usually 3.3V
Speed: 100 kHz (standard), 400 kHz (fast), 1 MHz (fast+)
Addressing: 7-bit (128 addresses) or 10-bit

Bus topology (multiple devices share 2 wires):
                 +------+   +------+   +------+
  SDA -----------+Device+---+Device+---+Device|
  SCL -----------+  0x48+---+  0x68+---+  0x76|
                 +------+   +------+   +------+
  Each device has unique address

Why pentesters care:
- Sensor data interception
- EEPROM reading (may contain configs/keys)
- Device impersonation on the bus
```

#### JTAG (Joint Test Action Group)
```
Pins: TDI, TDO, TCK, TMS, TRST (optional) = 4-5 wires + GND
Voltage: Usually 3.3V
Purpose: Debug, programming, boundary scan

Connections:
  Debugger         Target
  +------+        +------+
  | TDI  +------->| TDI  |  (Test Data In)
  | TDO  |<-------+ TDO  |  (Test Data Out)
  | TCK  +------->| TCK  |  (Test Clock)
  | TMS  +------->| TMS  |  (Test Mode Select)
  | TRST +------->| TRST |  (Test Reset, optional)
  +------+        +------+

Why pentesters care:
- Full processor control (halt, step, breakpoint)
- Memory read/write access
- Flash dumping (entire firmware)
- Bypassing secure boot (in some cases)
- Considered the "god mode" of hardware hacking
```

---

## 3.4 Soldering Fundamentals

### When You Need to Solder for IoT Pentesting

| Task | Why | Difficulty |
|------|-----|-----------|
| Attaching wires to test points | Access UART/JTAG on small pads | Beginner |
| Adding pin headers | Make connections repeatable | Beginner |
| Chip removal (desoldering) | Access SPI flash underneath | Intermediate |
| Bodge wires | Rerouting signals for analysis | Intermediate |
| Chip replacement | Swapping flash with modified firmware | Advanced |

### Basic Soldering Technique

```
1. PREPARATION
   - Clean the tip with brass sponge
   - Tin the tip (apply small amount of solder)
   - Clean the target pads with flux and isopropyl alcohol
   - Secure the PCB in a holder

2. SOLDERING PROCESS
   Temperature: 320-370 C for leaded solder
                350-400 C for lead-free solder

   Step 1: Touch iron tip to BOTH the pad AND the wire/component lead
   Step 2: Wait 1-2 seconds for heat transfer
   Step 3: Apply solder to the JOINT (not the iron)
   Step 4: Solder should flow and form a shiny cone
   Step 5: Remove solder, then remove iron
   Step 6: Don't move the joint for 2-3 seconds

   Good joint: Shiny, concave, smooth
   Bad joint:  Dull, blobby, cracked (= cold joint)

3. DESOLDERING
   - Apply flux to the joint
   - Heat with iron
   - Use solder wick: Press heated wick onto joint to absorb solder
   - Or use solder sucker: Heat joint, quickly apply sucker
   - For ICs: Use hot air rework station (set to ~300 C for leaded)
```

### Safety While Soldering

```
ALWAYS:
[x] Work in ventilated area (flux fumes are irritating)
[x] Use a fume extractor or fan
[x] Wash hands after soldering (especially leaded solder)
[x] Wear safety glasses (solder can splatter)
[x] Use a proper iron stand
[x] Turn off iron when not in use

NEVER:
[ ] Touch the iron tip (up to 400 C!)
[ ] Leave a hot iron unattended
[ ] Solder near flammable materials
[ ] Eat or drink at the soldering station
[ ] Breathe flux fumes directly
```

---

## 3.5 Working Safely with IoT Devices

### Pre-Test Safety Checklist

Before beginning any IoT hardware test:

```
[ ] 1. Identify power source and voltage
     - Battery powered? What voltage?
     - Mains powered? DO NOT open while plugged in!
     - PoE? Check for 48V

[ ] 2. Open the device carefully
     - Remove all screws (check under labels/feet)
     - Use plastic spudgers, not metal tools
     - Watch for ribbon cables when separating halves
     - Photograph everything before and after

[ ] 3. Visual inspection
     - Identify all ICs (photograph and note part numbers)
     - Locate debug headers (labeled or unlabeled)
     - Find test points
     - Note antenna connections
     - Look for regulatory labels (FCC ID useful for docs)

[ ] 4. Measure before connecting
     - Check logic levels with multimeter
     - Identify GND points (continuity to shield/chassis)
     - Verify pin voltages before connecting any tool
     - Never assume -- always measure

[ ] 5. ESD precautions
     - Wrist strap connected
     - ESD mat in place
     - Handle by edges
```

### Device Documentation Template

For every device you test, document:

```markdown
# Device: [Name/Model]
## Hardware Info
- Manufacturer: 
- Model: 
- FCC ID: 
- Main SoC: 
- Flash: [type/size]
- RAM: 
- Power: [voltage/source]

## Interfaces Found
- [ ] UART: [pin locations, baud rate]
- [ ] JTAG/SWD: [pin locations]
- [ ] SPI Flash: [chip model, pin count]
- [ ] I2C: [devices found]
- [ ] USB: [type, debug mode?]

## Network Info
- WiFi: [yes/no, WPA version]
- BLE: [yes/no, version]
- Zigbee: [yes/no]
- Ethernet: [yes/no]
- Open ports: [list]

## Photos
- [ ] PCB top
- [ ] PCB bottom
- [ ] Close-up of main SoC
- [ ] Close-up of flash chip
- [ ] Debug headers
```

---

## Exercises

### Exercise 3.1: Safety Setup
1. Set up your ESD protection (mat + wrist strap)
2. Verify your grounding with a multimeter (should show near-0 ohms to ground)
3. Practice safe capacitor discharge on an old power supply board

### Exercise 3.2: Multimeter Practice
1. Measure the output voltage of a USB port (should be ~5V)
2. Measure a AA battery (should be ~1.5V)
3. Use continuity mode to trace a wire
4. Measure the resistance of a known resistor (e.g., 1k Ohm)

### Exercise 3.3: Soldering Practice
1. Get a practice PCB kit (search "soldering practice kit" on Amazon/AliExpress, $3-5)
2. Solder 10 through-hole resistors
3. Solder 5 through-hole LEDs
4. Desolder 3 components using solder wick
5. Attempt one surface-mount component (0805 size)

### Exercise 3.4: Device Teardown
1. Open an old/spare electronic device (old router, broken smart plug, etc.)
2. Fill out the Device Documentation Template
3. Photograph the PCB and identify all major ICs
4. Use a multimeter to find GND, VCC, and potential UART pins
5. Research each IC's part number and find datasheets

---

## Key Takeaways
- Always identify voltages before connecting anything
- ESD protection is not optional -- it prevents latent device damage
- Understanding logic levels prevents destroying target devices
- UART, SPI, I2C, and JTAG are the four key hardware protocols
- Document everything during hardware examination

## Next Module
[Module 03: Reconnaissance & OSINT](../03-reconnaissance/passive-recon.md)

---

## References
- ESD Association Standards: https://www.esda.org/
- SparkFun Electronics Tutorials: https://learn.sparkfun.com/
- Adafruit Learning System: https://learn.adafruit.com/
- JTAG Explained: https://www.xjtag.com/about-jtag/jtag-a-technical-overview/
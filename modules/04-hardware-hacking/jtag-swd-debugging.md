# JTAG/SWD Debugging & Exploitation

## Learning Objectives
- Understand JTAG and SWD debug protocols and their security implications
- Identify and connect to JTAG/SWD interfaces on IoT devices
- Use OpenOCD, JTAGulator, and other debug tools
- Extract firmware, set breakpoints, and manipulate device state via debug interfaces
- Bypass security mechanisms using JTAG/SWD access

---

## 3.1 Understanding JTAG

JTAG (Joint Test Action Group, IEEE 1149.1) is a debug and test interface found on most processors. It provides **god-mode access** to the CPU: full memory read/write, processor halt/step, breakpoints, and flash programming.

### JTAG Signals

```
Standard JTAG uses 4-5 signals:

TCK  (Test Clock)       - Clock signal, synchronizes all operations
TMS  (Test Mode Select) - Controls the TAP state machine
TDI  (Test Data In)     - Data sent TO the target
TDO  (Test Data Out)    - Data received FROM the target
TRST (Test Reset)       - Optional, resets the TAP controller

Signal flow:
┌──────────────┐              ┌──────────────┐
│   Debugger   │──── TCK ────▶│   Target     │
│  (OpenOCD +  │──── TMS ────▶│  (IoT SoC)   │
│   adapter)   │──── TDI ────▶│              │
│              │◀──── TDO ────│              │
│              │──── TRST ───▶│  (optional)  │
│              │──── GND ────▶│              │
└──────────────┘              └──────────────┘
```

### JTAG TAP State Machine

```
The JTAG controller is a state machine navigated via TMS:

                    ┌────────────────┐
              ┌────▶│  Test-Logic-   │◀────┐
              │     │    Reset       │     │
              │     └───────┬────────┘     │
              │    TMS=0    │              │TMS=1
              │             ▼              │
              │     ┌────────────────┐     │
              │     │  Run-Test/     │─────┘
              │     │    Idle        │
              │     └───────┬────────┘
              │    TMS=1    │
              │             ▼
              │     ┌───────────────────────┐
              │     │    Select-DR-Scan     │
              │     └───────┬───────────────┘
              │             │ TMS=0
              │             ▼
              │     ┌────────────────┐
              │     │  Capture-DR    │
              │     └───────┬────────┘
              │             │  ...continues to
              │             ▼  Shift-DR, Exit-DR,
              │     ┌────────────────┐
              │     │   Shift-DR     │ ← Data transfer happens here
              │     └────────────────┘

Key states for pentesting:
- Shift-DR: Read/write data registers (memory access)
- Shift-IR: Select which operation to perform
- Run-Test/Idle: Execute operations
```

### JTAG vs SWD

```
SWD (Serial Wire Debug) is ARM's 2-wire alternative to JTAG:

┌──────────────────────────────────────────────────┐
│ Feature        │ JTAG          │ SWD             │
├────────────────┼───────────────┼─────────────────┤
│ Wires          │ 4-5 + GND     │ 2 + GND         │
│ Signals        │ TCK,TMS,TDI,  │ SWCLK, SWDIO    │
│                │ TDO,(TRST)    │                  │
│ Architecture   │ Any           │ ARM only         │
│ Speed          │ Fast          │ Faster           │
│ Daisy-chain    │ Yes           │ No (single dev)  │
│ Pin count      │ More          │ Fewer (easier)   │
│ OpenOCD support│ Yes           │ Yes              │
│ Common in IoT  │ MIPS routers  │ ARM Cortex-M/A   │
└──────────────────────────────────────────────────┘

SWD Connections:
Debugger         Target
┌────────┐      ┌────────┐
│ SWCLK  ├─────▶│ SWCLK  │  (Clock)
│ SWDIO  ├◀────▶│ SWDIO  │  (Bidirectional data)
│ GND    ├──────│ GND    │
│ (nRST) ├─────▶│ nRST   │  (Optional reset)
└────────┘      └────────┘
```

---

## 3.2 Finding JTAG/SWD on IoT Devices

### Visual Identification

```
Look for these header patterns on the PCB:

20-pin ARM JTAG (standard):
┌──┬──┬──┬──┬──┬──┬──┬──┬──┬──┐
│1 │2 │3 │4 │5 │6 │7 │8 │9 │10│  (2 rows of 10)
├──┼──┼──┼──┼──┼──┼──┼──┼──┼──┤
│11│12│13│14│15│16│17│18│19│20│
└──┴──┴──┴──┴──┴──┴──┴──┴──┴──┘

10-pin Cortex Debug (compact):
┌──┬──┬──┬──┬──┐
│1 │2 │3 │4 │5 │  (2 rows of 5)
├──┼──┼──┼──┼──┤
│6 │7 │8 │9 │10│
└──┴──┴──┴──┴──┘

5-pin SWD minimal:
○ ○ ○ ○ ○
(VCC, SWDIO, SWCLK, GND, nRST)

4-pin SWD ultra-minimal:
○ ○ ○ ○
(SWDIO, SWCLK, GND, nRST)

Also look for:
- Unpopulated header footprints (pads without pins)
- Test points near the main processor
- Silkscreen labels: JTAG, SWD, DBG, DEBUG, J-LINK, TCK, TMS, etc.
- Tag-Connect footprint (6 small pads in specific pattern)
```

### Automated Pin Discovery with JTAGulator

```bash
# JTAGulator connects via USB serial
sudo screen /dev/ttyUSB0 115200

# Set target voltage
> v
> Target voltage: 3.3

# JTAG scan (brute-force all pin combinations)
> j
> Number of channels to scan: 8
# Connect up to 8 unknown pins to JTAGulator CH0-CH7
# JTAGulator tests all possible pin assignments

# Output example:
# TDI: CH2
# TDO: CH5  
# TCK: CH3
# TMS: CH4
# Device ID: 0x4BA00477 (ARM Cortex-M4)
# FOUND!

# UART scan (also useful)
> u
> Number of channels: 4
# Finds UART TX/RX and baud rate

# SWD scan
> s
> Number of channels: 4
# Finds SWDIO and SWCLK
```

### Manual Pin Discovery

```bash
# If you don't have a JTAGulator, use a multimeter + logic analyzer:

Step 1: Identify GND
- Continuity test against known ground (USB shield, power jack -)
- Multiple GND pins are common in JTAG headers

Step 2: Identify VCC  
- Steady 3.3V (sometimes 1.8V for newer SoCs)

Step 3: Identify TCK (clock)
- Connect logic analyzer to remaining pins
- Look for periodic square wave when debugger is connected
- Or use oscilloscope -- TCK shows regular clock pattern

Step 4: Identify TMS
- Usually held high (logic 1) at idle
- Changes state when JTAG operations occur

Step 5: Identify TDI/TDO
- TDI: Debugger drives this line
- TDO: Target drives this line
- Swap and test if JTAG operations fail

Step 6: Verify with OpenOCD
# Try your pin assignment -- if JTAG works, you got it right
```

---

## 3.3 Connecting via OpenOCD

OpenOCD (Open On-Chip Debugger) is the primary tool for JTAG/SWD access.

### Debug Adapters

```
Common debug adapters for IoT:

Budget:
- ST-Link V2 clone ($3-5) -- SWD only, ARM Cortex
- FT2232H breakout ($10-15) -- JTAG + SWD, versatile
- Bus Pirate ($30) -- Slow JTAG, multi-protocol

Mid-range:
- Tigard ($50) -- JTAG + SWD + UART + SPI
- Black Magic Probe ($60) -- GDB-native, no OpenOCD needed

Professional:
- Segger J-Link ($300+) -- Fastest, best compatibility
- FTDI-based adapters -- Various configurations
```

### OpenOCD Configuration

```bash
# Install OpenOCD
sudo apt install openocd

# Basic OpenOCD invocation:
openocd -f interface/ADAPTER.cfg -f target/TARGET.cfg

# Examples for common IoT targets:

# ARM Cortex-M with ST-Link
openocd -f interface/stlink.cfg -f target/stm32f1x.cfg

# ARM Cortex-M with FTDI adapter
openocd -f interface/ftdi/tigard.cfg -f target/stm32f4x.cfg

# ARM Cortex-A (Linux-based IoT)
openocd -f interface/ftdi/tigard.cfg -f target/bcm2835.cfg

# MIPS (routers)
openocd -f interface/ftdi/tigard.cfg -f target/ar9344.cfg

# ESP32 (Xtensa)
openocd -f interface/ftdi/tigard.cfg -f target/esp32.cfg
```

### OpenOCD Commands

```bash
# After OpenOCD connects, use telnet to interact:
telnet localhost 4444

# Halt the processor
> halt
# Target halted. State: halted

# Read memory (firmware extraction!)
> mdw 0x08000000 256
# Dumps 256 words (1024 bytes) starting at 0x08000000

# Dump entire flash to file
> dump_image firmware.bin 0x08000000 0x100000
# Dumps 1MB starting at flash base address

# Write memory
> mww 0x20000000 0xDEADBEEF
# Write word 0xDEADBEEF to RAM address

# Read registers
> reg
# Shows all CPU registers (R0-R15, CPSR, etc.)

# Set breakpoint
> bp 0x08001234 4 hw
# Hardware breakpoint at address 0x08001234

# Resume execution
> resume

# Reset the target
> reset

# Step one instruction
> step

# Flash programming
> flash write_image erase modified_firmware.bin 0x08000000
# Write modified firmware to flash

# Flash protection check
> flash protect_check 0
# Shows which flash sectors are protected
```

### GDB Integration

```bash
# OpenOCD also provides a GDB server on port 3333
# In another terminal:

gdb-multiarch firmware.elf
(gdb) target remote :3333
(gdb) monitor halt
(gdb) info registers
(gdb) x/10i $pc          # Disassemble from program counter
(gdb) break main          # Set breakpoint at main()
(gdb) continue
(gdb) x/10x 0x20000000   # Examine memory
(gdb) set {int}0x20000000 = 0x41414141  # Write memory

# Step through code
(gdb) stepi              # Step one instruction
(gdb) nexti              # Step over function calls
(gdb) backtrace          # Show call stack

# With GEF (GDB Enhanced Features):
gef> vmmap               # Memory map
gef> heap chunks         # Heap analysis
gef> checksec            # Security features check
```

---

## 3.4 JTAG/SWD Exploitation Techniques

### Firmware Extraction

```bash
# The primary use: dump the entire firmware

# Method 1: OpenOCD dump_image
openocd -f interface/stlink.cfg -f target/stm32f4x.cfg \
  -c "init" \
  -c "halt" \
  -c "dump_image firmware.bin 0x08000000 0x200000" \
  -c "exit"
# Dumps 2MB of flash memory

# Method 2: GDB + binary dump
gdb-multiarch
(gdb) target remote :3333
(gdb) dump binary memory firmware.bin 0x08000000 0x08200000

# Method 3: Read memory word by word (fallback)
openocd -f interface/stlink.cfg -f target/stm32f4x.cfg
> mdw 0x08000000 0x80000
# Redirect output to file, then convert hex to binary
```

### Bypassing Read Protection

```bash
# Many MCUs have Read-Out Protection (RDP) to prevent firmware dumping
# ARM Cortex-M: RDP Level 0 (no protection), Level 1, Level 2

# Check protection level
> stm32f4x lock_check 0
# or
> flash protect_check 0

# RDP Level 1 bypass techniques:

# Technique 1: Voltage glitching
# Use ChipWhisperer to glitch the RDP check
# Brief voltage drop during boot can skip the protection check

# Technique 2: Cold boot attack
# Some devices don't clear SRAM on reset
# Halt CPU immediately after reset, read SRAM for decrypted data

# Technique 3: Debug port reactivation
# Some devices only disable debug in software
# Erasing the option bytes may re-enable debug (but also erases flash)

# Technique 4: Partial reads through side channels
# DMA-based reads may bypass flash read protection in some chips
# MCU-specific -- research the specific chip's errata

# RDP Level 2 (permanent):
# Cannot be bypassed without chip decapping and FIB (Focused Ion Beam)
# This is a physical attack requiring expensive equipment ($10K+)

# STM32 mass erase to remove RDP (loses firmware but re-enables debug):
openocd -f interface/stlink.cfg -f target/stm32f1x.cfg \
  -c "init" \
  -c "halt" \
  -c "stm32f1x mass_erase 0" \
  -c "exit"
```

### Runtime Manipulation

```bash
# With JTAG/SWD, you can modify device behavior in real-time

# Example: Bypass authentication check
# 1. Set breakpoint at authentication function
> bp 0x08012345 4 hw

# 2. When breakpoint hits, check return value register
> reg r0
# r0 = 0x00000000 (authentication failed)

# 3. Modify return value to indicate success
> reg r0 0x00000001

# 4. Remove breakpoint and continue
> rbp 0x08012345
> resume
# Device now thinks authentication succeeded!

# Example: Extract encryption keys from RAM
# 1. Set breakpoint after key is loaded into memory
# 2. Halt and dump the RAM region
> dump_image key_region.bin 0x20001000 0x100

# Example: Patch firmware in RAM (volatile, lost on reboot)
# 1. Halt the CPU
> halt
# 2. Modify instruction (e.g., change conditional branch to unconditional)
> mwh 0x08012346 0xE000  # ARM Thumb: unconditional branch
# 3. Resume
> resume
```

### Secure Boot Bypass

```bash
# Some devices verify firmware signature during boot
# JTAG can potentially bypass this:

# Method 1: Halt before signature check
# Set breakpoint at the verification function
# Modify the return value to "signature valid"

# Method 2: Patch the verification code in RAM
# After firmware is loaded to RAM but before verification
# NOP out the verification call

# Method 3: Modify the public key in memory
# Replace the vendor's public key with your own
# Sign your modified firmware with your private key

# Method 4: Boot from alternative location
# Use JTAG to modify boot pins/fuses
# Boot from UART/USB bootloader instead of flash
```

---

## 3.5 SWD-Specific Techniques

### SWD with ST-Link

```bash
# ST-Link V2 clones are the cheapest SWD adapters ($3-5)
# Only works with ARM Cortex devices

# Connection:
# ST-Link    Target
# SWDIO  →   SWDIO
# SWCLK  →   SWCLK  
# GND    →   GND
# 3.3V   →   (optional, provides power)

# Using OpenOCD
openocd -f interface/stlink.cfg -f target/stm32f1x.cfg

# Using st-flash (simpler for read/write)
sudo apt install stlink-tools

# Read flash
st-flash read firmware.bin 0x08000000 0x100000

# Write flash
st-flash write modified.bin 0x08000000

# Erase flash
st-flash erase

# Using st-info for device information
st-info --probe
# Shows: chip-id, flash size, SRAM size, page size
```

---

## Exercises

### Exercise 3.1: JTAG/SWD Discovery
1. Obtain a development board (STM32 Nucleo, ESP32 DevKit, etc.)
2. Identify the debug header pins
3. Connect a debug adapter (ST-Link or FTDI)
4. Use OpenOCD to connect and read device ID

### Exercise 3.2: Firmware Extraction via JTAG
1. Connect to the target via OpenOCD
2. Halt the processor
3. Dump the entire flash memory to a file
4. Analyze the dump with binwalk and strings

### Exercise 3.3: Runtime Manipulation
1. Write a simple program that checks a password
2. Flash it to a dev board
3. Use GDB over JTAG to:
   - Set a breakpoint at the comparison
   - Observe the password in registers/memory
   - Modify the comparison result to bypass authentication

### Exercise 3.4: SWD Firmware Modification
1. Dump firmware from an STM32 board
2. Modify a string in the binary (e.g., change a banner message)
3. Write the modified firmware back
4. Verify the modification took effect

---

## Key Takeaways
- JTAG/SWD provides the deepest level of device access -- full CPU control
- JTAGulator automates the tedious process of finding debug pins
- OpenOCD + GDB is the standard toolchain for JTAG/SWD exploitation
- Read protection can sometimes be bypassed, but Level 2 is nearly impossible
- Runtime manipulation via JTAG can bypass authentication and security checks
- Even "locked" devices may have SWD accessible for mass erase

## Next Lesson
[I2C Bus Analysis](i2c-analysis.md) -- Sniffing and attacking inter-chip communication.

---

## References
- OpenOCD Documentation: https://openocd.org/doc/html/
- JTAG Overview: https://www.xjtag.com/about-jtag/jtag-a-technical-overview/
- JTAGulator: https://github.com/grandideastudio/jtagulator
- ARM Debug Interface: https://developer.arm.com/documentation/ihi0031/
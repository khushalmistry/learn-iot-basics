# I2C Bus Analysis & Attacks

## Learning Objectives
- Understand the I2C protocol and its role in IoT devices
- Sniff I2C traffic between components on a PCB
- Read and write I2C EEPROM devices for data extraction
- Perform I2C device impersonation and injection attacks
- Identify security-relevant data transmitted over I2C

---

## 4.1 I2C Protocol Fundamentals

I2C (Inter-Integrated Circuit), also written as IIC or I2C, is a multi-master, multi-slave serial bus used for short-distance communication between components on a PCB. In IoT devices, I2C connects:
- **EEPROMs** (store configuration, serial numbers, keys)
- **Sensors** (temperature, humidity, accelerometer, gyroscope)
- **RTCs** (Real-Time Clocks)
- **Display controllers** (OLED, LCD)
- **GPIO expanders**
- **Crypto chips** (ATECC608, TPM modules)

### I2C Signal Basics

```
I2C uses only 2 signals (+ ground):

SDA (Serial Data)   - Bidirectional data line
SCL (Serial Clock)  - Clock line (driven by master)

Bus topology (shared bus, multiple devices):
         ┌──────────┐
    VCC──┤Pull-up R ├──┬──────────────────────────
         └──────────┘  │
    VCC──┤Pull-up R ├──┼──────────────────────────
         └──────────┘  │       │       │       │
                      SDA     SDA     SDA     SDA
                      SCL     SCL     SCL     SCL
                    ┌─────┐ ┌─────┐ ┌─────┐ ┌─────┐
                    │Master│ │Slave│ │Slave│ │Slave│
                    │ CPU  │ │EEPROM│ │Sensor│ │RTC │
                    │      │ │0x50 │ │0x76 │ │0x68│
                    └─────┘ └─────┘ └─────┘ └─────┘

Each device has a unique 7-bit address (0x00-0x7F)
Some devices support 10-bit addressing (rare)

Speed modes:
- Standard: 100 kHz
- Fast: 400 kHz
- Fast Plus: 1 MHz
- High Speed: 3.4 MHz
```

### I2C Transaction Format

```
I2C Write transaction:
┌───────┬─────────────┬─────┬────────┬─────┬────────┬─────┬───────┐
│ START │ Address + W  │ ACK │ Reg/Cmd│ ACK │  Data  │ ACK │ STOP  │
│  (S)  │ 1010000 + 0 │ (A) │  0x00  │ (A) │  0xFF  │ (A) │  (P)  │
└───────┴─────────────┴─────┴────────┴─────┴────────┴─────┴───────┘

I2C Read transaction:
┌───────┬─────────────┬─────┬────────┬─────┬───────┬─────────────┬─────┬──────┬──────┬───────┐
│ START │ Address + W  │ ACK │ Reg    │ ACK │ Re-   │ Address + R │ ACK │ Data │ NACK │ STOP  │
│  (S)  │ 1010000 + 0 │ (A) │ 0x00   │ (A) │ START │ 1010000 + 1 │ (A) │ 0xAB │ (NA) │  (P)  │
└───────┴─────────────┴─────┴────────┴─────┴───────┴─────────────┴─────┴──────┴──────┴───────┘

Key elements:
- START condition: SDA goes LOW while SCL is HIGH
- Address byte: 7-bit address + R/W bit (0=write, 1=read)
- ACK/NACK: Receiver acknowledges each byte
- STOP condition: SDA goes HIGH while SCL is HIGH
```

---

## 4.2 Sniffing I2C Traffic

### Using a Logic Analyzer

```bash
# Connect logic analyzer:
# CH0 → SDA (data line)
# CH1 → SCL (clock line)
# GND → Device GND

# In PulseView (sigrok):
# 1. Set sample rate to 2-10 MHz (10x+ the I2C clock speed)
# 2. Add I2C decoder:
#    - SDA → CH0
#    - SCL → CH1
# 3. Power on / operate the device
# 4. Capture and analyze

# What you'll see:
# [Start] [Address: 0x50 Write] [ACK] [Data: 0x00 0x00] [ACK]
# [Start] [Address: 0x50 Read] [ACK] [Data: 0x48 0x65 0x6C 0x6C 0x6F] [NACK] [Stop]
# Decoded: Writing to EEPROM at 0x50, then reading "Hello" back
```

### Using Bus Pirate

```bash
# Enter I2C mode
sudo screen /dev/ttyUSB0 115200
HiZ> m
> 4  # Select I2C

# Configure speed
I2C> (1)  # ~5kHz
I2C> (2)  # ~50kHz
I2C> (3)  # ~100kHz
I2C> (4)  # ~400kHz

# Scan for devices on the bus
I2C> (1)
# Scanning I2C bus...
# Found device at address 0x50 (EEPROM)
# Found device at address 0x68 (RTC)
# Found device at address 0x76 (Sensor)

# Read from device (example: EEPROM at 0x50)
I2C> [0xA0 0x00 0x00]     # Write: Set read address to 0x0000
I2C> [0xA1 r:16]          # Read: Get 16 bytes
# Output: 0x48 0x65 0x6C 0x6C 0x6F ... (ASCII: "Hello...")

# Write to device
I2C> [0xA0 0x00 0x00 0x41 0x42 0x43]  # Write "ABC" at address 0x0000
```

### Using Linux I2C Tools

```bash
# If you have shell access to the IoT device:

# Detect I2C buses
ls /dev/i2c-*
# /dev/i2c-0
# /dev/i2c-1

# Scan for devices
i2cdetect -y 0
#      0  1  2  3  4  5  6  7  8  9  a  b  c  d  e  f
# 00:          -- -- -- -- -- -- -- -- -- -- -- -- --
# 10: -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- --
# 20: -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- --
# 30: -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- --
# 40: -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- --
# 50: 50 -- -- -- -- -- -- -- -- -- -- -- -- -- -- --  ← EEPROM!
# 60: -- -- -- -- -- -- -- -- 68 -- -- -- -- -- -- --  ← RTC
# 70: -- -- -- -- -- -- 76 --                           ← Sensor

# Read a single byte from device 0x50, register 0x00
i2cget -y 0 0x50 0x00

# Read a block of data
i2cdump -y 0 0x50
# Dumps all 256 registers from the device

# Write a byte
i2cset -y 0 0x50 0x00 0x41  # Write 0x41 ('A') to register 0x00
```

---

## 4.3 EEPROM Exploitation

I2C EEPROMs are high-value targets in IoT devices. They often store:
- Device configuration
- Serial numbers and MAC addresses
- Calibration data
- **WiFi credentials**
- **Encryption keys**
- **Certificates**
- Feature flags and license data

### Reading EEPROM Contents

```bash
# Using Bus Pirate - dump entire 24C256 EEPROM (32KB)
# Address: 0x50 (A0/A1/A2 pins all grounded)

# Python script for full EEPROM dump via Bus Pirate:
import serial
import time

ser = serial.Serial('/dev/ttyUSB0', 115200, timeout=1)

def read_eeprom(bus_address, start, length):
    data = bytearray()
    for offset in range(0, length, 16):
        addr = start + offset
        addr_high = (addr >> 8) & 0xFF
        addr_low = addr & 0xFF
        
        # Write address
        cmd = f"[{hex(bus_address)} {hex(addr_high)} {hex(addr_low)}]"
        ser.write(f"{cmd}\n".encode())
        time.sleep(0.05)
        
        # Read 16 bytes
        cmd = f"[{hex(bus_address | 1)} r:16]"
        ser.write(f"{cmd}\n".encode())
        time.sleep(0.1)
        
        response = ser.read(1000).decode('utf-8', errors='replace')
        # Parse response for data bytes
        # ... (parse hex values from Bus Pirate output)
    
    return data

# Dump 32KB EEPROM
firmware = read_eeprom(0xA0, 0x0000, 32768)
with open('eeprom_dump.bin', 'wb') as f:
    f.write(firmware)

# Using i2c-tools (if shell access available):
# Dump all data
for addr in range(0, 32768, 256):
    i2cdump -y 0 0x50 b >> eeprom_dump.hex
```

### Analyzing EEPROM Contents

```bash
# After dumping the EEPROM:

# Check for readable strings
strings eeprom_dump.bin

# Look for common patterns:
# WiFi credentials: SSID and PSK in plaintext
# MAC addresses: 6-byte patterns (XX:XX:XX:XX:XX:XX)
# Certificates: "-----BEGIN CERTIFICATE-----"
# Keys: "-----BEGIN RSA PRIVATE KEY-----"
# URLs: "http://" or "mqtt://"

# Hex dump analysis
xxd eeprom_dump.bin | less

# Look for structured data:
# - JSON configuration
# - Key-value pairs
# - TLV (Type-Length-Value) encoded data
# - Binary structures with magic bytes

# Example finding:
# 00000100: 5353 4944 3d4d 7948 6f6d 6557 6946 69  SSID=MyHomeWiFi
# 00000110: 5053 4b3d 5375 7065 7253 6563 7265 7431 PSK=SuperSecret1
# ← WiFi credentials in plaintext!
```

### Modifying EEPROM Data

```bash
# Example: Change device configuration stored in EEPROM

# 1. Dump original
i2cdump -y 0 0x50 > original.hex

# 2. Identify the data to modify (from analysis)
# e.g., Device ID at offset 0x0010, Admin flag at 0x0080

# 3. Write modified values
# Enable admin mode (change byte at 0x0080 from 0x00 to 0x01)
i2cset -y 0 0x50 0x80 0x01

# Or use Bus Pirate:
I2C> [0xA0 0x00 0x80 0x01]  # Write 0x01 at address 0x0080

# 4. Reboot device to apply changes
# The device reads EEPROM at boot and applies configuration

# Common modifications:
# - Enable debug/admin modes
# - Change device serial number
# - Modify feature flags (unlock premium features)
# - Change network configuration
# - Replace encryption keys with known keys
```

---

## 4.4 I2C Attack Techniques

### Device Impersonation

```python
# Using a microcontroller (Arduino/ESP32) as a fake I2C slave
# to impersonate a sensor or EEPROM

# Arduino I2C slave example (impersonate sensor at 0x76):
"""
#include <Wire.h>

void setup() {
  Wire.begin(0x76);  // Join bus as slave at address 0x76
  Wire.onRequest(requestHandler);
  Wire.onReceive(receiveHandler);
}

void requestHandler() {
  // Return fake sensor data
  byte fakeTemp[] = {0x00, 0x80, 0x00};  // Fake temperature: 128C
  Wire.write(fakeTemp, 3);
}

void receiveHandler(int numBytes) {
  // Log what the master sends
  while (Wire.available()) {
    byte b = Wire.read();
    Serial.print(b, HEX);
    Serial.print(" ");
  }
  Serial.println();
}

void loop() {
  delay(100);
}
"""

# Attack scenarios:
# 1. Replace sensor with fake sensor → spoof readings
# 2. Impersonate EEPROM → feed modified config to CPU
# 3. Man-in-the-middle → intercept and modify data
```

### Bus Sniffing and Injection

```python
# Real-time I2C monitoring and injection using Python + logic analyzer

# Monitor I2C bus and detect specific patterns
# When pattern detected, inject modified response

# Example: Monitor for crypto chip communication
# and capture key material

# Using Glasgow Interface Explorer or similar tool
# that supports both monitoring and injection
```

### Crypto Chip Attacks

```
Some IoT devices use I2C crypto chips for key storage:
- ATECC608A/B (Microchip)
- OPTIGA Trust (Infineon)  
- SE050 (NXP)

These chips are designed to be tamper-resistant, but:
1. The I2C bus itself is unencrypted
2. Commands and responses can be sniffed
3. Side-channel attacks may extract keys
4. Improper implementation may leak information

Attacking approach:
1. Identify the crypto chip model
2. Download the datasheet and command reference
3. Sniff I2C traffic during normal operations
4. Analyze command/response patterns
5. Look for implementation errors:
   - Keys transmitted in plaintext during provisioning
   - Challenge-response with weak random numbers
   - Unused security features (zone locking, etc.)
```

---

## 4.5 Common I2C Devices in IoT

| Address | Device | Security Relevance |
|---------|--------|--------------------|
| 0x20-0x27 | PCF8574 I/O Expander | Control GPIO pins (relays, LEDs) |
| 0x48-0x4F | LM75/TMP102 Temp Sensor | Spoof environmental data |
| 0x50-0x57 | 24Cxx EEPROM | **Config, keys, credentials** |
| 0x58-0x5F | ATECC608 Crypto | **Encryption keys, certificates** |
| 0x60 | ATECC608 (alt) | **Crypto operations** |
| 0x68 | DS1307/DS3231 RTC | Time manipulation attacks |
| 0x69 | MPU6050 IMU | Motion data spoofing |
| 0x76-0x77 | BME280/BMP280 | Environmental data spoofing |
| 0x3C-0x3D | SSD1306 OLED | Display manipulation |
| 0x29 | VL53L0X Distance | Spoofed distance readings |

---

## Exercises

### Exercise 4.1: I2C Device Discovery
1. Connect a logic analyzer to a device's I2C bus
2. Identify all devices by address using PulseView's I2C decoder
3. Match addresses to known device types using the table above
4. Find the datasheets for each identified device

### Exercise 4.2: EEPROM Dump
1. Identify an EEPROM on an IoT device (look for 24Cxx series)
2. Connect via Bus Pirate or direct I2C adapter
3. Dump the entire EEPROM contents
4. Analyze for credentials, keys, or configuration data

### Exercise 4.3: Sensor Spoofing
1. Set up an I2C temperature sensor (BME280) with an Arduino
2. Use a second Arduino to impersonate the sensor
3. Feed fake temperature readings to the master
4. Observe the impact on the system

### Exercise 4.4: EEPROM Modification
1. Dump EEPROM from a device that stores WiFi config
2. Identify the WiFi credential storage format
3. Modify the SSID/password to point to your test AP
4. Write the modified data back
5. Verify the device connects to your test network

---

## Key Takeaways
- I2C EEPROMs are goldmines for credentials and configuration data
- The I2C bus is unencrypted -- all traffic is readable with a logic analyzer
- Device impersonation enables sensor spoofing and data injection
- Even crypto chips can be vulnerable to implementation flaws on the I2C bus
- Configuration stored in EEPROM can be modified for privilege escalation

## Next Module
[Module 05: Firmware Analysis](../05-firmware-analysis/firmware-acquisition.md)

---

## References
- I2C Specification: https://www.nxp.com/docs/en/user-guide/UM10204.pdf
- Bus Pirate I2C: http://dangerousprototypes.com/docs/I2C
- ATECC608 Datasheet: https://www.microchip.com/en-us/product/ATECC608A
- i2c-tools: https://i2c.wiki.kernel.org/index.php/I2C_Tools

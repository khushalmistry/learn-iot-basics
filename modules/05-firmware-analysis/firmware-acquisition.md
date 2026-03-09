# Firmware Acquisition Methods

## Learning Objectives
- Extract firmware from IoT devices using multiple techniques
- Download firmware from vendor sources and update mechanisms
- Intercept Over-the-Air (OTA) firmware updates
- Choose the right extraction method based on available access

---

## 1.1 Firmware Acquisition Overview

Firmware extraction is a critical skill -- you can't analyze what you don't have. There are multiple paths to obtaining IoT firmware, ranging from simple downloads to complex hardware extraction.

```
Firmware Acquisition Decision Tree:

Is firmware downloadable from vendor?
├── YES → Download from vendor website/FTP
│         (Easiest method, always try first)
│
├── NO → Can you intercept OTA updates?
│   ├── YES → MitM the update process
│   │         (Requires network access)
│   │
│   ├── NO → Do you have shell access (UART/SSH)?
│   │   ├── YES → Dump flash from shell
│   │   │         (dd, mtd tools, flash_dump)
│   │   │
│   │   ├── NO → Can you access SPI flash?
│   │   │   ├── YES → Read with CH341A/Bus Pirate
│   │   │   │         (See Module 04)
│   │   │   │
│   │   │   ├── NO → Can you access JTAG/SWD?
│   │   │   │   ├── YES → Dump via OpenOCD
│   │   │   │   │         (See Module 04)
│   │   │   │   │
│   │   │   │   └── NO → Advanced techniques
│   │   │   │             (eMMC, NAND, chip-off)
│   │   │   └──
│   │   └──
│   └──
└──
```

---

## 1.2 Method 1: Vendor Downloads

The easiest and most common method. Always try this first.

```bash
# Check vendor support/downloads page
# Common URL patterns:
https://www.vendor.com/support/downloads
https://www.vendor.com/firmware
https://download.vendor.com/
ftp://ftp.vendor.com/

# Google dorks for firmware files
site:vendor.com filetype:bin "firmware"
site:vendor.com filetype:img "update"
site:vendor.com filetype:zip "firmware" "model_name"
intitle:"index of" "firmware" "vendor_name"
intitle:"index of" ".bin" "model"

# Check FTP servers (some vendors have open FTP)
ftp ftp.vendor.com
# Try anonymous login
# Browse /firmware/ or /download/ directories

# Firmware archive sites
# Some community sites archive firmware images:
# - https://github.com/OWASP/IoTGoat (practice firmware)
# - Vendor GPL source releases (for Linux-based devices)

# After downloading:
file firmware.bin           # Identify file type
md5sum firmware.bin         # Record hash
binwalk firmware.bin        # Quick scan
binwalk -E firmware.bin     # Entropy analysis
```

### Identifying Firmware File Formats

```bash
# Common firmware packaging formats:

# 1. Raw flash image (most common)
file firmware.bin
# firmware.bin: data
# → Likely a raw flash dump containing bootloader + kernel + rootfs

# 2. Compressed archive
file firmware.zip
# firmware.zip: Zip archive data
# → Extract and analyze contents

# 3. Vendor-specific format with header
hexdump -C firmware.bin | head -20
# Look for magic bytes at the start:
# 27 05 19 56 → U-Boot image (uImage)
# 68 73 71 73 → SquashFS filesystem
# 1F 8B 08    → Gzip compressed
# 42 5A 68    → Bzip2 compressed
# FD 37 7A 58 → XZ compressed
# 5D 00 00    → LZMA compressed
# d0 0d fe ed → Device Tree Blob (DTB)

# 4. ELF binary (bare-metal firmware)
file firmware.elf
# firmware.elf: ELF 32-bit LSB executable, ARM

# 5. Intel HEX or Motorola S-Record
file firmware.hex
# firmware.hex: ASCII text
# → Convert to binary: objcopy -I ihex -O binary firmware.hex firmware.bin
```

---

## 1.3 Method 2: OTA Update Interception

Many IoT devices check for firmware updates over the network. Intercepting this process can yield firmware images.

```bash
# Step 1: Set up MitM position
# ARP spoof between device and gateway
sudo arpspoof -i eth0 -t device_ip gateway_ip &
sudo arpspoof -i eth0 -t gateway_ip device_ip &

# Step 2: Capture traffic during update check
sudo tcpdump -i eth0 -w update_capture.pcap host device_ip

# Step 3: Trigger update check
# Power cycle the device (many check on boot)
# Or trigger from the web interface / mobile app

# Step 4: Analyze captured traffic
tshark -r update_capture.pcap -Y "http.request" -T fields -e http.request.full_uri
# Example output:
# http://update.vendor.com/firmware/MODEL/latest.bin
# https://api.vendor.com/v1/devices/MODEL/firmware?version=1.2.3

# Step 5: Download the firmware
wget http://update.vendor.com/firmware/MODEL/latest.bin

# For HTTPS (TLS) traffic:
# Option A: Use mitmproxy with custom CA
mitmproxy --mode transparent
# Install mitmproxy CA cert on the device if possible

# Option B: SSL strip (if device doesn't validate certs)
# Many IoT devices don't properly validate TLS certificates!
sudo bettercap -iface eth0
> set arp.spoof.targets device_ip
> arp.spoof on
> set net.sniff.local true
> net.sniff on

# Option C: DNS hijack update server
# Point update domain to your server
echo "ADDRESS=/update.vendor.com/YOUR_IP" >> /etc/dnsmasq.conf
sudo systemctl restart dnsmasq
# Serve the update request from your web server
# Capture the firmware request details
```

### Common OTA Patterns

```
Pattern 1: Simple HTTP download
Device → GET http://update.vendor.com/fw/v2.1.3.bin → Firmware

Pattern 2: API-based check + download
Device → GET https://api.vendor.com/check?model=X&version=2.0
Server → {"update_available": true, "url": "https://cdn.vendor.com/fw.bin"}
Device → GET https://cdn.vendor.com/fw.bin → Firmware

Pattern 3: MQTT-based notification
Broker → Publish to device/MODEL/update topic → {"version": "2.1", "url": "..."}
Device → Downloads from URL

Pattern 4: Encrypted + signed update
Device → Downloads encrypted .enc file
Device → Decrypts with embedded key → Verifies signature → Installs
(Harder but key may be in firmware or mobile app)
```

---

## 1.4 Method 3: Shell-Based Extraction

If you have shell access via UART, SSH, or Telnet:

```bash
# Check flash partition layout
cat /proc/mtd
# dev:    size   erasesize  name
# mtd0: 00040000 00010000 "Bootloader"
# mtd1: 00010000 00010000 "Config"
# mtd2: 00010000 00010000 "Factory"
# mtd3: 00f80000 00010000 "Firmware"
# mtd4: 00e50000 00010000 "rootfs"
# mtd5: 00130000 00010000 "rootfs_data"

# Also check:
cat /proc/partitions
mount
df -h
ls -la /dev/mtd*

# Dump a specific partition
dd if=/dev/mtd3 of=/tmp/firmware.bin bs=1

# Or use nanddump for NAND flash
nanddump -f /tmp/firmware.bin /dev/mtd3

# For entire flash
dd if=/dev/mtdblock0 of=/tmp/full_flash.bin bs=65536

# Transfer the dump to your machine:

# Method 1: Netcat (fastest)
# On your machine:
nc -l -p 4444 > firmware.bin
# On device:
cat /tmp/firmware.bin | nc YOUR_IP 4444

# Method 2: TFTP
# On your machine: start TFTP server
# On device:
tftp -p -l /tmp/firmware.bin YOUR_IP

# Method 3: SCP (if SSH available)
scp root@device_ip:/tmp/firmware.bin ./firmware.bin

# Method 4: Base64 over serial (when no network)
base64 /tmp/firmware.bin > /tmp/fw_b64.txt
# Copy text from terminal, then decode:
base64 -d fw_b64.txt > firmware.bin

# Method 5: HTTP upload
# On your machine:
python3 -c "
from http.server import HTTPServer, BaseHTTPRequestHandler
class H(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers['Content-Length'])
        data = self.rfile.read(length)
        open('firmware.bin','wb').write(data)
        self.send_response(200)
        self.end_headers()
HTTPServer(('0.0.0.0', 8080), H).serve_forever()
"
# On device:
curl -X POST --data-binary @/tmp/firmware.bin http://YOUR_IP:8080/upload
```

---

## 1.5 Method 4: Hardware Extraction

When no software access is available:

```bash
# SPI Flash (covered in detail in Module 04)
sudo flashrom -p ch341a_spi -r firmware.bin

# eMMC extraction (newer devices)
# eMMC uses SD card-like protocol
# Method 1: eMMC reader adapter ($5-15)
# Method 2: Boot device into eMMC mass storage mode

# NAND Flash (more complex)
# Requires specific NAND programmer
# Raw NAND has bad blocks and ECC -- more complex to handle
# Tools: NANDReader, SNANDer

# Chip-off (last resort)
# Remove the flash chip from PCB
# Read with appropriate programmer
# May damage the device (non-reversible)
```

---

## 1.6 Method 5: Mobile App Analysis

IoT mobile apps sometimes contain firmware images or update URLs:

```bash
# Android APK analysis
# Download APK from device or APKPure/APKMirror
jadx -d decompiled/ app.apk

# Search for firmware URLs
grep -rn "firmware\|update\|.bin\|.img\|ota" decompiled/

# Search for embedded firmware
find decompiled/ -name "*.bin" -o -name "*.img" -o -name "*.fw"

# Check assets directory
ls -la decompiled/resources/assets/

# iOS IPA analysis
unzip app.ipa -d extracted/
find extracted/ -name "*.bin" -o -name "*.fw" -o -name "*.img"
```

---

## Exercises

### Exercise 1.1: Firmware Download
1. Choose 3 IoT device brands (TP-Link, Netgear, D-Link)
2. Find and download firmware for one model from each
3. Verify file integrity (check hash if provided)
4. Run `binwalk` on each and document the contents

### Exercise 1.2: OTA Interception
1. Set up MitM position on your test network
2. Connect an IoT device and trigger an update check
3. Capture the traffic and identify the update URL
4. Download the firmware from the captured URL

### Exercise 1.3: Shell-Based Dump
1. Connect to a device via UART (from Module 04)
2. Map the flash partitions using /proc/mtd
3. Dump the firmware partition using dd
4. Transfer the dump to your analysis machine via netcat

---

## Key Takeaways
- Always try vendor downloads first -- it's the easiest path
- OTA interception works when vendors use HTTP or weak TLS validation
- Shell-based extraction gives direct access to individual partitions
- Hardware extraction (SPI/eMMC/chip-off) is the fallback for locked devices
- Mobile apps often contain firmware URLs or embedded update files

## Next Lesson
[Static Firmware Analysis](static-analysis.md) -- Extracting and analyzing firmware contents without running it.

---

## References
- Binwalk: https://github.com/ReFirmLabs/binwalk
- Firmware Extraction Guide: https://blog.attify.com/getting-firmware/
- OWASP IoT Firmware Analysis: https://owasp.org/www-project-internet-of-things/

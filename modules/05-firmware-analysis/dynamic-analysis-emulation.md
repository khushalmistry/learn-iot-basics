# Dynamic Analysis & Firmware Emulation

## Learning Objectives
- Emulate IoT firmware using QEMU and FirmAE
- Perform dynamic analysis on running firmware
- Debug firmware binaries in emulated environments
- Identify runtime vulnerabilities through fuzzing and testing

---

## 3.1 Why Emulate Firmware?

Static analysis reveals what's IN the firmware. Dynamic analysis reveals what the firmware DOES at runtime. Emulation lets you run firmware without the physical device.

```
Benefits of emulation:
✓ Test without physical hardware
✓ Debug with GDB (breakpoints, memory inspection)
✓ Fuzz network services safely
✓ Modify and test firmware behavior
✓ Scale testing across many firmware versions
✓ Snapshot and restore state

Limitations:
✗ Hardware peripherals not available
✗ Some services won't start without specific hardware
✗ Timing-dependent code may behave differently
✗ Custom SoC features can't be emulated
```

---

## 3.2 QEMU User-Mode Emulation

Run individual binaries from the firmware filesystem:

```bash
# Install QEMU with multi-arch support
sudo apt install qemu-user-static

# Copy the binary and required libraries from extracted firmware
# Example: Running an ARM binary

# Method 1: Using qemu-user-static with -L flag
qemu-arm-static -L ./squashfs-root/ ./squashfs-root/usr/sbin/httpd

# Method 2: Using chroot
sudo cp $(which qemu-arm-static) ./squashfs-root/usr/bin/
sudo chroot ./squashfs-root/ /bin/sh
# Now you're inside the firmware's filesystem
# Run binaries as if on the device:
/usr/sbin/httpd
/usr/sbin/telnetd

# Method 3: Fix missing libraries
# If binary won't run due to missing libs:
export LD_LIBRARY_PATH=./squashfs-root/lib:./squashfs-root/usr/lib
qemu-arm-static -L ./squashfs-root/ ./squashfs-root/bin/vulnerable_binary

# Common architectures:
# ARM:       qemu-arm-static
# ARM64:     qemu-aarch64-static
# MIPS:      qemu-mips-static (big-endian)
# MIPS LE:   qemu-mipsel-static (little-endian)
# PowerPC:   qemu-ppc-static
# x86:       qemu-i386-static (rarely needed)

# Check what architecture you need:
file squashfs-root/bin/busybox
# ELF 32-bit MSB executable, MIPS → use qemu-mips-static
# ELF 32-bit LSB executable, ARM → use qemu-arm-static
```

### Debugging with QEMU + GDB

```bash
# Start binary with GDB server
qemu-arm-static -g 1234 -L ./squashfs-root/ ./squashfs-root/usr/sbin/httpd

# In another terminal, connect GDB
gdb-multiarch ./squashfs-root/usr/sbin/httpd
(gdb) set architecture arm
(gdb) target remote :1234
(gdb) info registers
(gdb) break main
(gdb) continue

# With GEF for enhanced output:
gef> vmmap                    # Memory layout
gef> checksec                 # Security features (NX, PIE, canary)
gef> search-pattern "admin"   # Find string in memory
gef> heap chunks              # Heap analysis
```

---

## 3.3 Full System Emulation with QEMU

Emulate an entire Linux-based firmware image:

```bash
# QEMU system emulation (full virtual machine)

# ARM system
qemu-system-arm \
  -M versatilepb \
  -kernel vmlinuz \
  -initrd rootfs.cpio.gz \
  -append "root=/dev/ram0 console=ttyAMA0" \
  -nographic \
  -net nic -net user,hostfwd=tcp::8080-:80

# MIPS system
qemu-system-mipsel \
  -M malta \
  -kernel vmlinux \
  -drive file=rootfs.ext2,format=raw \
  -append "root=/dev/sda console=ttyS0" \
  -nographic \
  -net nic -net user,hostfwd=tcp::8080-:80

# Port forwarding:
# hostfwd=tcp::8080-:80    → Access device web UI at localhost:8080
# hostfwd=tcp::2222-:22    → Access SSH at localhost:2222
# hostfwd=tcp::1883-:1883  → Access MQTT

# Network bridging (for more realistic testing):
# Create a tap interface
sudo ip tuntap add tap0 mode tap
sudo ip link set tap0 up
sudo ip addr add 192.168.100.1/24 dev tap0

qemu-system-arm \
  -M versatilepb \
  -kernel vmlinuz \
  -initrd rootfs.cpio.gz \
  -append "root=/dev/ram0" \
  -nographic \
  -net nic -net tap,ifname=tap0,script=no
# Device will get IP on 192.168.100.x subnet
```

---

## 3.4 FirmAE - Automated Firmware Emulation

FirmAE automates the complex process of emulating Linux-based IoT firmware:

```bash
# Install FirmAE
git clone https://github.com/pr0v3rbs/FirmAE.git
cd FirmAE
./install.sh

# Run emulation
sudo ./run.sh -r VENDOR firmware.bin

# FirmAE handles:
# 1. Firmware extraction (binwalk)
# 2. Architecture detection
# 3. Kernel selection
# 4. NVRAM emulation (critical for IoT devices)
# 5. Network interface configuration
# 6. Service startup
# 7. Web interface accessibility

# After successful emulation:
# Web interface available at http://192.168.0.1
# Telnet/SSH if enabled
# All network services running

# Check emulation status
sudo ./run.sh -c VENDOR firmware.bin
# Shows running processes, open ports, accessible services

# Debug mode (more verbose)
sudo ./run.sh -d VENDOR firmware.bin
```

### Firmadyne (FirmAE's predecessor)

```bash
# Firmadyne - original automated emulation framework
git clone https://github.com/firmadyne/firmadyne.git
cd firmadyne
./setup.sh

# Process firmware
./sources/extractor/extractor.py -b BRAND -sql 127.0.0.1 \
  -np -nk "firmware.bin" images

# Identify architecture
./scripts/getArch.sh ./images/1.tar.gz

# Create QEMU image
./scripts/makeImage.sh 1

# Infer network configuration
./scripts/inferNetwork.sh 1

# Run emulation
./scratch/1/run.sh

# Firmadyne limitations vs FirmAE:
# - Less reliable NVRAM handling
# - Fewer devices emulate successfully
# - FirmAE adds timeout handling and better NVRAM simulation
```

---

## 3.5 Dynamic Testing Techniques

### Web Interface Testing (Emulated)

```bash
# After firmware is emulated and web interface is accessible:

# Spider/crawl the web interface
gospider -s http://192.168.0.1 -d 3 -o spider_output

# Automated vulnerability scanning
nikto -h http://192.168.0.1
wapiti -u http://192.168.0.1

# Manual testing with Burp Suite
# Configure browser proxy to Burp
# Browse the web interface
# Check for:
# - Command injection in form fields
# - Authentication bypass
# - Path traversal
# - XSS in device name/settings fields

# Test CGI scripts directly
curl http://192.168.0.1/cgi-bin/luci
curl http://192.168.0.1/goform/set_power -d "power=on;id"
curl "http://192.168.0.1/cgi-bin/test.cgi?cmd=ls"

# Fuzz web parameters
ffuf -u http://192.168.0.1/cgi-bin/FUZZ -w /usr/share/wordlists/dirb/common.txt
wfuzz -z file,/usr/share/wfuzz/wordlist/Injections/All_attack.txt \
  "http://192.168.0.1/goform/set_name?name=FUZZ"
```

### Network Service Fuzzing

```bash
# Fuzz running services in the emulated environment

# Boofuzz - network protocol fuzzer
pip3 install boofuzz

# Example: Fuzz HTTP server
python3 << 'EOF'
from boofuzz import *

session = Session(target=Target(
    connection=TCPSocketConnection("192.168.0.1", 80)))

s_initialize("HTTP-Request")
s_static("GET ")
s_string("/index.html")
s_static(" HTTP/1.1\r\n")
s_static("Host: ")
s_string("192.168.0.1")
s_static("\r\n\r\n")

session.connect(s_get("HTTP-Request"))
session.fuzz()
EOF

# AFL (American Fuzzy Lop) for binary fuzzing
# Requires recompilation with AFL instrumentation
# Or use QEMU mode for black-box fuzzing

# AFL with QEMU mode (no source needed)
afl-fuzz -Q -i input_dir -o output_dir -- \
  qemu-arm-static -L ./squashfs-root/ ./squashfs-root/usr/sbin/target_binary @@
```

### Runtime Memory Analysis

```bash
# While firmware is emulated, analyze memory for secrets

# Connect GDB to QEMU
gdb-multiarch
(gdb) target remote :1234

# Dump process memory
(gdb) info proc mappings
# Find heap and stack regions
(gdb) dump binary memory heap_dump.bin 0x40000000 0x40100000

# Search for credentials in memory
strings heap_dump.bin | grep -i "password\|admin\|key\|secret\|token"

# Monitor memory for key operations
# Set watchpoint on suspicious addresses
(gdb) watch *0x20001000    # Break when address is written
(gdb) continue
# When triggered, examine what's being stored
(gdb) x/32x $sp           # Examine stack
```

---

## 3.6 NVRAM Emulation

Many IoT devices store configuration in NVRAM. Emulation requires NVRAM simulation.

```bash
# NVRAM stores key-value pairs like:
# admin_passwd=password123
# wifi_ssid=HomeNetwork
# device_name=SmartCam
# firmware_version=2.1.3

# FirmAE handles NVRAM automatically, but for manual emulation:

# Method 1: LD_PRELOAD NVRAM interception
# Intercept nvram_get() calls with a custom library
gcc -shared -fPIC -o nvram_hook.so nvram_hook.c
# nvram_hook.c returns values from a text file

# Method 2: Create /dev/nvram or /tmp/nvram
# Some firmware reads from these locations

# Method 3: Patch the binary
# Replace nvram_get calls with hardcoded returns
# Using Ghidra to identify and patch

# Default NVRAM values often reveal:
# - Default passwords
# - Network configuration
# - Feature flags
# - Cloud server endpoints
```

---

## Exercises

### Exercise 3.1: User-Mode Emulation
1. Extract a firmware filesystem (use TP-Link or Netgear)
2. Identify the architecture (ARM, MIPS)
3. Run BusyBox using qemu-*-static
4. Try running the web server binary
5. Debug a binary with GDB over QEMU

### Exercise 3.2: Full System Emulation
1. Install FirmAE
2. Emulate a router firmware image
3. Access the web interface from your browser
4. Run nmap against the emulated device
5. Test default credentials on all services

### Exercise 3.3: Dynamic Vulnerability Testing
1. With firmware emulated, run nikto against the web interface
2. Test for command injection in form fields
3. Attempt path traversal attacks
4. Fuzz one CGI endpoint with wfuzz
5. Document all vulnerabilities found

---

## Key Takeaways
- QEMU user-mode runs individual binaries; system-mode emulates the whole device
- FirmAE significantly improves emulation success rates for IoT firmware
- Dynamic testing catches vulnerabilities invisible to static analysis
- NVRAM emulation is critical for proper firmware behavior
- Fuzzing emulated services is safe and effective for finding crashes

## Next Lesson
[Binary Exploitation in IoT](binary-exploitation.md) -- Exploiting memory corruption vulnerabilities in IoT firmware.

---

## References
- QEMU: https://www.qemu.org/
- FirmAE: https://github.com/pr0v3rbs/FirmAE
- Firmadyne: https://github.com/firmadyne/firmadyne
- Boofuzz: https://github.com/jtpereyda/boofuzz

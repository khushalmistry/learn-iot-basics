# Static Firmware Analysis

## Learning Objectives
- Extract and analyze firmware filesystem contents
- Identify hardcoded credentials, keys, and secrets
- Detect vulnerable software components and outdated libraries
- Use automated tools for comprehensive firmware scanning
- Perform entropy analysis to detect encryption

---

## 2.1 Firmware Extraction with Binwalk

Binwalk is the primary tool for firmware extraction. It identifies and extracts embedded file systems, compressed archives, and other components.

```bash
# Basic scan (identify contents)
binwalk firmware.bin
# Output:
# DECIMAL       HEXADECIMAL     DESCRIPTION
# 0             0x0             uImage header, header size: 64 bytes
# 64            0x40            LZMA compressed data
# 1048576       0x100000        Squashfs filesystem, little endian, version 4.0
# 15728640      0xF00000        JFFS2 filesystem

# Extract all recognized components
binwalk -e firmware.bin
# Creates: _firmware.bin.extracted/

# Recursive extraction (extract within extracted)
binwalk -Me firmware.bin
# More thorough -- extracts nested archives

# Entropy analysis (detect encryption/compression)
binwalk -E firmware.bin
# High entropy (close to 1.0) = encrypted or compressed
# Low entropy (close to 0.0) = plaintext or sparse data
# Mixed = typical firmware (some compressed, some plaintext)

# Entropy visualization
binwalk -E firmware.bin --save
# Generates entropy graph image

# Specific extraction
binwalk --dd="squashfs:squashfs" firmware.bin     # Extract only squashfs
binwalk --dd=".*" firmware.bin                     # Extract everything
```

### Understanding Entropy Analysis

```
Entropy Graph Interpretation:

Entropy
1.0 ┤ ████████████████          ████████████
    │ ████████████████          ████████████
0.8 ┤ ████████████████          ████████████
    │ ████████████████          ████████████
0.6 ┤ ████████████████   ████  ████████████
    │                    ████
0.4 ┤                    ████
    │                    ████
0.2 ┤     ██
    │     ██
0.0 ┤─────────────────────────────────────────
    Bootloader  Kernel  Config  Rootfs  Art/Cal
    (mixed)    (compr)  (plain) (compr) (data)

- Flat high entropy (0.95-1.0) across entire file = ENCRYPTED
  → Cannot extract without decryption key
  → Key might be in bootloader, UART shell, or mobile app

- Sections of high entropy = compressed regions
- Sections of low entropy = plaintext data, configs, strings
- Consistent medium entropy = binary code
```

### Filesystem Extraction

```bash
# After binwalk extraction, you'll find various filesystems:

# SquashFS (most common in IoT)
unsquashfs squashfs-root
# Or:
sasquatch squashfs-root    # For non-standard SquashFS

# JFFS2
jefferson -d jffs2_output/ firmware_jffs2.bin
# Or:
jffs2reader --dump firmware_jffs2.bin

# CramFS
cramfsck -x cramfs_output/ firmware_cramfs.bin

# UBIFS (newer NAND-based devices)
ubireader_extract_files firmware_ubi.bin

# YAFFS2
unyaffs firmware_yaffs2.img

# ext2/ext3/ext4
mkdir mnt && sudo mount -o loop,ro firmware_ext.img mnt/

# If extraction fails:
# 1. Check if firmware is encrypted (entropy analysis)
# 2. Try sasquatch (handles vendor-modified SquashFS)
# 3. Try different endianness flags
# 4. Manual extraction with dd at identified offsets
```

---

## 2.2 Manual Analysis

### Credential Hunting

```bash
# Enter the extracted filesystem
cd _firmware.bin.extracted/squashfs-root/

# Password files
cat etc/shadow
cat etc/passwd
# Look for: root:$1$...:0:0:root:/root:/bin/sh
# Crack with: john --wordlist=rockyou.txt shadow_hashes

# Hardcoded credentials in config files
grep -rn "password\|passwd\|pwd\|secret\|credential" etc/ 2>/dev/null
grep -rn "admin\|root\|user\|login" etc/ 2>/dev/null

# Web interface credentials
find . -name "*.php" -o -name "*.lua" -o -name "*.cgi" | \
  xargs grep -l "password\|passwd\|auth"

# Database files
find . -name "*.db" -o -name "*.sqlite" -o -name "*.sqlite3"
# Open with: sqlite3 found_database.db ".dump"

# Configuration files with credentials
find . -name "*.conf" -o -name "*.cfg" -o -name "*.ini" -o -name "*.json" | \
  xargs grep -il "pass\|key\|secret\|token\|api"
```

### Key and Certificate Extraction

```bash
# SSL/TLS certificates and private keys
find . -name "*.pem" -o -name "*.key" -o -name "*.crt" -o -name "*.cert" \
       -o -name "*.p12" -o -name "*.pfx"

# SSH keys
find . -name "id_rsa" -o -name "id_dsa" -o -name "id_ecdsa" \
       -o -name "authorized_keys" -o -name "known_hosts"

# Look for keys in binary files
strings firmware.bin | grep -i "BEGIN.*KEY\|BEGIN.*CERTIFICATE"

# Encryption keys (hex patterns)
strings firmware.bin | grep -E "[0-9a-fA-F]{32,}"

# API keys and tokens
grep -rn "api[_-]key\|apikey\|api_secret\|Bearer\|token" . 2>/dev/null
grep -rn "aws_access\|aws_secret\|AKIA" . 2>/dev/null  # AWS keys

# WiFi credentials
grep -rn "wpa\|psk\|ssid\|wifi\|wireless" etc/ 2>/dev/null
cat etc/config/wireless 2>/dev/null
```

### Binary Analysis

```bash
# Find all executable files
find . -executable -type f

# Check architectures
file bin/* sbin/* usr/bin/* usr/sbin/* 2>/dev/null
# "ELF 32-bit LSB executable, MIPS, MIPS32 version 1"
# "ELF 32-bit LSB executable, ARM, EABI5 version 1"

# Check for dangerous functions in binaries
for binary in $(find . -executable -type f); do
  echo "=== $binary ==="
  strings "$binary" | grep -E "system\(|exec\(|popen\(|strcpy\(|sprintf\(|gets\("
done

# Find interesting strings in all binaries
strings -a bin/* sbin/* usr/bin/* 2>/dev/null | \
  grep -i "password\|secret\|key\|backdoor\|debug\|telnet\|ssh"

# Check for debug symbols (makes RE much easier)
file bin/* | grep "not stripped"
readelf -s bin/interesting_binary | head -50

# Identify BusyBox version and applets
./bin/busybox 2>/dev/null | head -5
# BusyBox v1.27.2 (2019-10-15) multi-call binary

# Check linked libraries
readelf -d bin/httpd | grep NEEDED
# Shows dependencies like libcrypto, libssl, libpthread
```

---

## 2.3 Automated Analysis Tools

### EMBA - Embedded Firmware Analyzer

```bash
# EMBA provides comprehensive automated analysis

# Install
git clone https://github.com/e-m-b-a/emba.git
cd emba
sudo ./installer.sh -d  # Docker installation

# Run full analysis
sudo ./emba -f /path/to/firmware.bin -l ~/emba_logs/

# EMBA checks for:
# - Known CVEs in binaries (cross-referenced with NVD)
# - Hardcoded credentials and keys
# - Dangerous function usage (strcpy, sprintf, system)
# - Crypto material (certificates, keys)
# - Configuration issues
# - License compliance
# - Kernel version vulnerabilities
# - Web server misconfigurations
# - Default credentials in web interfaces

# View results
firefox ~/emba_logs/html-report/index.html
```

### Firmwalker

```bash
# Quick filesystem analysis script
git clone https://github.com/craigz28/firmwalker.git
cd firmwalker

# Run on extracted filesystem
./firmwalker.sh /path/to/extracted/squashfs-root/

# Searches for:
# etc/shadow, etc/passwd
# SSL certs and keys
# Configuration files
# Database files
# Shell scripts
# URLs and IPs
# Firmware update mechanisms
```

### Firmware Analysis Comparison Toolkit (FACT)

```bash
# FACT provides a web-based firmware analysis platform
git clone https://github.com/fkie-cad/FACT_core.git
cd FACT_core
sudo python3 install.py

# Start the service
sudo python3 start_fact.py

# Access web interface at http://localhost:5000
# Upload firmware for analysis
# Provides:
# - File extraction
# - Binary analysis
# - CVE lookup
# - Crypto detection
# - YARA rule matching
# - Comparison between firmware versions
```

---

## 2.4 Component Version Analysis

### Identifying Vulnerable Components

```bash
# Extract software versions from the firmware

# BusyBox version
strings squashfs-root/bin/busybox | grep "BusyBox v"

# OpenSSL version
strings squashfs-root/usr/lib/libssl* | grep "OpenSSL"
strings squashfs-root/usr/lib/libcrypto* | grep "OpenSSL"

# Web server version
strings squashfs-root/usr/sbin/httpd | grep -i "server\|version"
strings squashfs-root/usr/sbin/lighttpd | grep "lighttpd"

# Dropbear SSH version
strings squashfs-root/usr/sbin/dropbear | grep "dropbear"

# Linux kernel version
strings squashfs-root/lib/modules/*/build/include/generated/utsrelease.h 2>/dev/null
# Or from kernel image:
strings kernel.bin | grep "Linux version"

# Create a software bill of materials (SBOM)
echo "=== FIRMWARE SBOM ===" > sbom.txt
echo "Kernel: $(strings kernel* | grep 'Linux version' | head -1)" >> sbom.txt
echo "BusyBox: $(strings bin/busybox | grep 'BusyBox v' | head -1)" >> sbom.txt
echo "OpenSSL: $(strings usr/lib/libssl* | grep 'OpenSSL' | head -1)" >> sbom.txt
# ... continue for all identified components

# Search for CVEs
searchsploit busybox 1.27
searchsploit openssl 1.0.2
searchsploit lighttpd 1.4.45
searchsploit dropbear 2017
```

### Cross-Compilation Check

```bash
# Identify target architecture for later exploitation
file squashfs-root/bin/busybox
# ELF 32-bit LSB executable, MIPS, MIPS32 rel2 version 1, dynamically linked

# This tells you:
# Architecture: MIPS32 (for Ghidra/IDA analysis)
# Endianness: LSB (little-endian)
# Linking: dynamically linked (check shared libraries)
# You'll need MIPS cross-compilation tools for exploit dev

readelf -h squashfs-root/bin/busybox
# Detailed ELF header with entry point, flags, etc.
```

---

## 2.5 Startup Script Analysis

```bash
# IoT devices run initialization scripts at boot
# These reveal services, credentials, and attack surface

# Check init system
ls etc/init.d/
ls etc/rc.d/

# Read startup scripts
cat etc/init.d/rcS           # Main startup script
cat etc/init.d/boot          # Boot configuration
cat etc/init.d/network       # Network setup
cat etc/init.d/httpd         # Web server config
cat etc/init.d/telnetd       # Telnet (if present!)
cat etc/init.d/dropbear      # SSH server

# Look for:
# - Services started at boot (attack surface)
# - Environment variables with credentials
# - Network configuration (static IP, DNS)
# - Firewall rules (iptables)
# - Cron jobs
# - Auto-start backdoors

# Check cron jobs
cat etc/crontabs/root 2>/dev/null
cat var/spool/cron/* 2>/dev/null

# Inittab (serial console configuration)
cat etc/inittab
# Look for:
# ttyS0::respawn:/bin/sh  ← UART shell enabled!
# ::sysinit:/etc/init.d/rcS
```

---

## Exercises

### Exercise 2.1: Firmware Extraction
1. Download a firmware image (e.g., TP-Link Archer C7)
2. Run binwalk to identify all embedded components
3. Extract the filesystem
4. Identify the filesystem type (SquashFS, JFFS2, etc.)

### Exercise 2.2: Credential Hunting
1. Using the extracted filesystem from Exercise 2.1
2. Extract and crack /etc/shadow hashes
3. Search for hardcoded credentials in all config files
4. Find any API keys or tokens
5. Document all credentials found

### Exercise 2.3: Vulnerability Assessment
1. Create an SBOM from the extracted firmware
2. Identify versions of all major components
3. Search for known CVEs for each component
4. Create a vulnerability matrix with CVSS scores
5. Determine which vulnerabilities are remotely exploitable

### Exercise 2.4: EMBA Analysis
1. Install EMBA (Docker method recommended)
2. Run a full scan against a firmware image
3. Review the HTML report
4. Compare EMBA findings with your manual analysis
5. Document any findings EMBA caught that you missed

---

## Key Takeaways
- Binwalk is your primary tool for firmware extraction and analysis
- Entropy analysis quickly reveals if firmware is encrypted
- Manual credential hunting finds secrets automated tools miss
- EMBA provides comprehensive automated analysis with CVE cross-reference
- Software version identification enables targeted CVE exploitation
- Startup scripts reveal the complete attack surface

## Next Lesson
[Dynamic Analysis & Emulation](dynamic-analysis-emulation.md) -- Running firmware in emulated environments.

---

## References
- Binwalk: https://github.com/ReFirmLabs/binwalk
- EMBA: https://github.com/e-m-b-a/emba
- Firmwalker: https://github.com/craigz28/firmwalker
- FACT: https://github.com/fkie-cad/FACT_core

# Beginner Labs - IoT Pentesting

## Overview

These labs introduce fundamental IoT security concepts through guided, hands-on exercises. Each lab includes step-by-step instructions, expected output, and learning checkpoints. No prior IoT hacking experience required.

**Difficulty:** Beginner | **Time:** 1-3 hours per lab

---

## Lab 1: Setting Up Your IoT Pentesting Lab

### Objective
Build a safe, isolated environment for IoT security testing.

### Requirements
- Computer with 8GB+ RAM
- VirtualBox or VMware
- Kali Linux ISO
- Internet connection for downloads

### Steps

```
Step 1: Install Kali Linux VM
  - Download Kali from kali.org (VM image recommended)
  - Import into VirtualBox/VMware
  - Allocate: 4GB RAM, 2 CPUs, 40GB disk
  - Set network to NAT + Host-Only adapter

Step 2: Install IoT-specific tools
  sudo apt update && sudo apt upgrade -y
  sudo apt install -y binwalk firmware-mod-kit \
    qemu-user-static gdb-multiarch \
    mosquitto-clients minicom picocom \
    flashrom openocd
  pip3 install pymodbus bleak pwntools

Step 3: Create isolated IoT network
  - In VirtualBox: Create Host-Only Network (192.168.56.0/24)
  - This network has no internet access (safe for malware)
  - Connect analysis VMs to this network

Step 4: Set up a practice target
  # Install DVID (Damn Vulnerable IoT Device) simulator
  git clone https://github.com/Vulcainreo/DVID.git
  cd DVID
  # Follow setup instructions in README

Step 5: Verify your setup
  - Confirm Kali can reach the isolated network
  - Test nmap scan on isolated network
  - Verify binwalk, QEMU, and Ghidra work
```

### Checkpoint
- [ ] Kali VM running with IoT tools installed
- [ ] Isolated network configured
- [ ] Practice target accessible
- [ ] Can run nmap scans on isolated network

---

## Lab 2: Your First Firmware Analysis

### Objective
Extract and analyze a real firmware image to find embedded secrets.

### Requirements
- Kali Linux VM from Lab 1
- Sample firmware (download a GPL router firmware like OpenWrt or DD-WRT)

### Steps

```
Step 1: Download sample firmware
  # OpenWrt firmware for analysis practice
  wget https://downloads.openwrt.org/releases/23.05.0/targets/x86/64/openwrt-23.05.0-x86-64-generic-ext4-combined.img.gz
  gunzip openwrt-*.img.gz

Step 2: Identify the file
  file openwrt-*.img
  # Expected: DOS/MBR boot sector or similar

  binwalk openwrt-*.img
  # Look at the output: partition table, filesystems, etc.

Step 3: Extract the filesystem
  binwalk -Me openwrt-*.img
  # -M = recursive (matryoshka)
  # -e = extract

  ls -la _openwrt-*extracted/
  # Find the squashfs-root or rootfs directory

Step 4: Explore the filesystem
  cd _openwrt-*extracted/squashfs-root/

  # Look at passwd file
  cat etc/passwd
  # Note: root account, shell, any other users?

  # Check shadow file
  cat etc/shadow
  # Is the root password set? What hash format?

  # Find configuration files
  find etc/ -name "*.conf" -o -name "*.cfg" | head -20

  # Look for SSH keys
  find . -name "*.pem" -o -name "id_rsa" -o -name "authorized_keys"

Step 5: Search for hardcoded credentials
  grep -r "password" etc/ 2>/dev/null
  grep -r "secret" etc/ 2>/dev/null
  grep -r "api_key" etc/ 2>/dev/null

Step 6: Identify network services
  cat etc/config/uhttpd    # Web server config
  cat etc/config/dropbear  # SSH server config
  cat etc/config/firewall  # Firewall rules

Step 7: Check for known vulnerabilities
  # List all binaries
  find . -type f -executable | head -20

  # Check versions of key software
  strings usr/sbin/uhttpd | grep -i version
  strings usr/sbin/dropbear | grep -i version
```

### Checkpoint
- [ ] Successfully extracted firmware filesystem
- [ ] Found /etc/passwd and /etc/shadow
- [ ] Identified at least 3 configuration files
- [ ] Listed network services and their configs
- [ ] Searched for hardcoded credentials

### Questions to Answer
1. What user accounts exist on the device?
2. Is the root password hash crackable?
3. What network services start by default?
4. What web server does the device use?
5. Are there any hardcoded credentials or keys?

---

## Lab 3: MQTT Exploration

### Objective
Set up an MQTT broker, publish/subscribe messages, and discover common misconfigurations.

### Requirements
- Kali Linux VM
- mosquitto (broker) and mosquitto-clients

### Steps

```
Step 1: Install and start MQTT broker
  sudo apt install -y mosquitto mosquitto-clients
  sudo systemctl start mosquitto
  sudo systemctl status mosquitto
  # Broker should be running on port 1883

Step 2: Basic pub/sub
  # Terminal 1 - Subscribe to all topics
  mosquitto_sub -h localhost -t '#' -v

  # Terminal 2 - Publish messages
  mosquitto_pub -h localhost -t 'home/temperature' -m '72.5'
  mosquitto_pub -h localhost -t 'home/door/front' -m 'OPEN'
  mosquitto_pub -h localhost -t 'home/camera/1/status' -m 'recording'

  # Observe messages appearing in Terminal 1

Step 3: Subscribe to system topics
  mosquitto_sub -h localhost -t '$SYS/#' -v
  # These reveal broker information:
  # - Version, uptime, connected clients
  # - Message statistics
  # - Subscription counts

Step 4: Test anonymous access
  # By default, mosquitto allows anonymous access
  # From a different machine (or use different port):
  mosquitto_sub -h YOUR_IP -t '#' -v
  # If this works = security issue!

Step 5: Simulate IoT device traffic
  # Simulate a smart thermostat
  while true; do
    TEMP=$((68 + RANDOM % 10))
    mosquitto_pub -h localhost -t 'thermostat/living/temp' -m "$TEMP"
    mosquitto_pub -h localhost -t 'thermostat/living/humidity' -m "$((40 + RANDOM % 20))"
    sleep 5
  done &

  # Monitor the traffic
  mosquitto_sub -h localhost -t 'thermostat/#' -v

Step 6: Attempt topic injection
  # Can we publish to control topics?
  mosquitto_pub -h localhost -t 'thermostat/living/setpoint' -m '95'
  mosquitto_pub -h localhost -t 'door/front/command' -m 'UNLOCK'
  # If no ACL = anyone can control devices!

Step 7: Secure the broker
  # Edit /etc/mosquitto/mosquitto.conf
  # Add:
  #   allow_anonymous false
  #   password_file /etc/mosquitto/passwd
  # Create password file:
  sudo mosquitto_passwd -c /etc/mosquitto/passwd admin
  sudo systemctl restart mosquitto
  # Now test - anonymous should be rejected
```

### Checkpoint
- [ ] MQTT broker running and accessible
- [ ] Successfully published and subscribed to topics
- [ ] Read $SYS topics to gather broker information
- [ ] Demonstrated anonymous access risk
- [ ] Secured the broker with authentication

---

## Lab 4: Network Scanning for IoT Devices

### Objective
Discover and fingerprint IoT devices on a network using various scanning techniques.

### Requirements
- Kali Linux VM
- Target network (home network or lab)
- nmap, masscan

### Steps

```
Step 1: Host discovery
  # ARP scan (fastest for local network)
  sudo arp-scan -l

  # Nmap ping sweep
  nmap -sn 192.168.1.0/24

  # Note all discovered hosts and their MAC addresses
  # MAC OUI can identify manufacturer:
  # - Espressif = ESP8266/ESP32
  # - Tuya = Smart home devices
  # - Amazon = Echo/Ring
  # - Google = Nest/Home

Step 2: Port scan IoT devices
  # Quick scan of common IoT ports
  nmap -sV -p 23,80,443,554,1883,5353,8080,8443 TARGET_IP

  # Full port scan (slower but thorough)
  nmap -sV -p- --open TARGET_IP

Step 3: Service identification
  # Identify what each service is
  nmap -sV -sC -p OPEN_PORTS TARGET_IP

  # Check for specific IoT protocols
  nmap -p 1883 --script mqtt-subscribe TARGET_IP
  nmap -p 554 --script rtsp-url-brute TARGET_IP
  nmap -p 80 --script http-title TARGET_IP

Step 4: OS fingerprinting
  sudo nmap -O TARGET_IP
  # Look for: Linux 2.6/3.x (common in IoT)
  # BusyBox indicators
  # Embedded OS signatures

Step 5: Document findings
  # Create a device inventory
  # For each device record:
  # - IP address and MAC
  # - Open ports and services
  # - Manufacturer (from MAC OUI)
  # - Device type (camera, router, etc.)
  # - Potential vulnerabilities
```

### Checkpoint
- [ ] Discovered all devices on target network
- [ ] Identified open ports on each IoT device
- [ ] Fingerprinted services and OS versions
- [ ] Created device inventory document
- [ ] Identified at least one potential vulnerability

---

## Lab 5: Web Interface Testing on IoT Device

### Objective
Assess the web administration interface of an IoT device for common vulnerabilities.

### Requirements
- IoT device with web interface (router, camera, or smart plug)
- Burp Suite Community Edition
- Web browser

### Steps

```
Step 1: Access the web interface
  # Browse to http://DEVICE_IP
  # Note:
  # - Login page present? Or open access?
  # - HTTPS available or HTTP only?
  # - Any version information disclosed?

Step 2: Test default credentials
  # Try common defaults:
  admin / admin
  admin / password
  admin / 1234
  admin / (blank)
  root / root
  user / user

Step 3: Set up Burp Suite proxy
  # Configure browser to use localhost:8080 as proxy
  # Navigate the web interface
  # In Burp, examine:
  # - All HTTP requests/responses
  # - Cookies and session tokens
  # - Hidden form fields
  # - API endpoints called by JavaScript

Step 4: Test for common vulnerabilities
  # Directory traversal
  curl http://DEVICE_IP/../../../etc/passwd
  curl http://DEVICE_IP/..%2f..%2f..%2fetc/passwd

  # Check for hidden pages
  ffuf -u http://DEVICE_IP/FUZZ -w /usr/share/seclists/Discovery/Web-Content/common.txt

  # Test input fields for injection
  # In any form field, try:
  # ; ls
  # | cat /etc/passwd
  # $(whoami)

Step 5: Examine JavaScript files
  # Download and review JS files
  curl http://DEVICE_IP/js/main.js
  # Look for:
  # - Hardcoded API keys
  # - Hidden API endpoints
  # - Debug functions
  # - Authentication bypass logic

Step 6: Check session management
  # Login, then examine:
  # - Is the session cookie secure?
  # - HttpOnly flag set?
  # - Session timeout configured?
  # - Can you reuse a session from another browser?
```

### Checkpoint
- [ ] Accessed device web interface
- [ ] Tested default credentials
- [ ] Intercepted traffic with Burp Suite
- [ ] Tested for at least 3 vulnerability types
- [ ] Documented all findings

---

## Lab 6: UART Console Access

### Objective
Connect to an IoT device's UART debug port and gain shell access.

### Requirements
- IoT device with exposed UART (router, IP camera)
- USB-to-Serial adapter (FTDI/CP2102)
- Jumper wires
- Multimeter

### Steps

```
Step 1: Open the device (carefully)
  - Remove screws, pry open case
  - Identify the PCB
  - Look for:
    * Row of 4 pins (TX, RX, GND, VCC)
    * Labeled pads (sometimes silkscreen)
    * Unpopulated header holes

Step 2: Identify UART pins with multimeter
  # With device POWERED OFF:
  # GND: Continuity to ground plane or metal shield
  # VCC: 3.3V or 5V when powered on

  # With device POWERED ON:
  # TX: Fluctuating voltage during boot (data output)
  # RX: Steady high voltage (waiting for input)

Step 3: Connect USB-to-Serial adapter
  # Connections:
  # Device TX  -> Adapter RX
  # Device RX  -> Adapter TX
  # Device GND -> Adapter GND
  # Do NOT connect VCC (power device separately)

  # IMPORTANT: Verify voltage levels match!
  # 3.3V device + 5V adapter = damage!

Step 4: Connect with terminal emulator
  # Find the serial port
  ls /dev/ttyUSB* /dev/ttyACM*

  # Common baud rates to try: 115200, 9600, 57600, 38400
  # Start with 115200 (most common for IoT)
  minicom -D /dev/ttyUSB0 -b 115200
  # OR
  screen /dev/ttyUSB0 115200
  # OR
  picocom /dev/ttyUSB0 -b 115200

Step 5: Capture boot log
  # Power cycle the device
  # Watch for boot messages:
  # - Bootloader (U-Boot, CFE, RedBoot)
  # - Kernel version and architecture
  # - Service startup
  # - Login prompt

Step 6: Interact with the console
  # If login prompt appears, try:
  # root / (blank)
  # admin / admin
  # root / root

  # If shell access granted:
  id          # Check user level
  uname -a    # System info
  cat /etc/passwd
  cat /proc/cpuinfo
  ifconfig    # Network info
  ps          # Running processes
  mount       # Mounted filesystems
```

### Checkpoint
- [ ] Identified UART pins on PCB
- [ ] Successfully connected serial adapter
- [ ] Captured device boot log
- [ ] Determined baud rate
- [ ] Gained shell access (or documented login prompt)

---

## Summary and Next Steps

After completing these beginner labs, you should be comfortable with:
- Setting up an IoT testing environment
- Basic firmware extraction and analysis
- MQTT protocol interaction
- Network scanning for IoT devices
- Web interface testing
- UART hardware interface access

**Next:** Move to [Intermediate Labs](intermediate-labs.md) for deeper exploitation techniques.

---

*Next: [Intermediate Labs](intermediate-labs.md)*

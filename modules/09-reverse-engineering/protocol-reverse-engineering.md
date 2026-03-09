# Protocol Reverse Engineering for IoT

## Learning Objectives
- Reverse engineer unknown proprietary IoT communication protocols
- Capture, decode, and document binary and text-based protocols
- Use differential analysis to identify protocol fields and structures
- Build protocol dissectors for Wireshark and custom tools
- Fuzz proprietary protocols to discover vulnerabilities

## 1. Protocol RE Methodology

### 1.1 Systematic Approach
```
Protocol Reverse Engineering Workflow:
┌─────────────────────────────────────────────────┐
│ 1. CAPTURE: Collect protocol traffic samples    │
│    - Network captures (Wireshark, tcpdump)      │
│    - Serial/UART captures (logic analyzer)      │
│    - BLE/RF captures (Ubertooth, HackRF)        │
├─────────────────────────────────────────────────┤
│ 2. IDENTIFY: Determine protocol characteristics │
│    - Transport (TCP/UDP/Serial/RF)              │
│    - Text vs binary format                      │
│    - Encryption/encoding present?               │
│    - Request-response or pub-sub pattern?       │
├─────────────────────────────────────────────────┤
│ 3. STRUCTURE: Map message format                │
│    - Header fields (magic bytes, version, type) │
│    - Length fields and delimiters               │
│    - Payload encoding                           │
│    - Checksums/CRC                              │
├─────────────────────────────────────────────────┤
│ 4. SEMANTICS: Understand field meanings         │
│    - Differential analysis (change one input)   │
│    - Correlation with device behavior           │
│    - Cross-reference with firmware strings      │
├─────────────────────────────────────────────────┤
│ 5. VALIDATE: Build tools and test               │
│    - Custom dissector (Wireshark/Scapy)         │
│    - Protocol fuzzer                            │
│    - Replay/injection tools                     │
└─────────────────────────────────────────────────┘
```

### 1.2 Capture Strategy
```bash
# Network protocol capture
sudo tcpdump -i eth0 -w iot_capture.pcap host 192.168.1.100

# Capture with multiple actions for differential analysis
# Action 1: Turn device ON
sudo tcpdump -i eth0 -w action_on.pcap -c 50 host 192.168.1.100
# Action 2: Turn device OFF
sudo tcpdump -i eth0 -w action_off.pcap -c 50 host 192.168.1.100
# Action 3: Change setting
sudo tcpdump -i eth0 -w action_config.pcap -c 50 host 192.168.1.100

# Serial protocol capture
# Using logic analyzer (Saleae, sigrok)
sigrok-cli --driver=fx2lafw --config samplerate=1000000 --samples 1000000 -o serial_capture.sr

# Decode serial with sigrok
sigrok-cli -i serial_capture.sr -P uart:baudrate=115200:rx=D0

# BLE protocol capture
sudo btmon > ble_capture.log &
# Trigger device actions while capturing
```

## 2. Binary Protocol Analysis

### 2.1 Identifying Protocol Structure
```python
#!/usr/bin/env python3
"""Analyze binary IoT protocol messages"""

import struct
from collections import Counter

class ProtocolAnalyzer:
    def __init__(self):
        self.messages = []

    def load_messages(self, pcap_file):
        """Extract application-layer payloads from pcap"""
        from scapy.all import rdpcap, TCP, UDP, Raw
        packets = rdpcap(pcap_file)
        for pkt in packets:
            if Raw in pkt:
                self.messages.append(bytes(pkt[Raw]))
        print(f"[*] Loaded {len(self.messages)} messages")

    def find_magic_bytes(self):
        """Identify common header bytes (magic number)"""
        if not self.messages:
            return None

        # Check first N bytes across all messages
        for length in [1, 2, 4]:
            headers = [msg[:length] for msg in self.messages if len(msg) >= length]
            common = Counter(headers).most_common(5)
            print(f"\n[*] Most common {length}-byte headers:")
            for header, count in common:
                pct = count / len(headers) * 100
                print(f"  {header.hex()} ({pct:.0f}% of messages)")

    def find_length_field(self):
        """Search for length field by correlating field values with message size"""
        print("\n[*] Searching for length field...")
        for msg in self.messages[:10]:
            actual_len = len(msg)
            # Try each 2-byte and 4-byte offset as potential length field
            for offset in range(0, min(20, len(msg) - 2)):
                # Big endian 16-bit
                val_be16 = struct.unpack('>H', msg[offset:offset+2])[0]
                # Little endian 16-bit
                val_le16 = struct.unpack('<H', msg[offset:offset+2])[0]

                for val, endian in [(val_be16, 'BE16'), (val_le16, 'LE16')]:
                    # Length might be: total, payload only, payload+header
                    for adjustment in [0, -offset-2, -offset-4]:
                        if val + adjustment == actual_len or val == actual_len:
                            print(f"  Offset {offset} ({endian}): value={val}, "
                                  f"msg_len={actual_len} (adj={adjustment})")

    def find_message_types(self):
        """Identify message type field using entropy analysis"""
        print("\n[*] Analyzing byte positions for message type field...")
        max_check = min(20, min(len(m) for m in self.messages))

        for pos in range(max_check):
            values = [msg[pos] for msg in self.messages]
            unique = len(set(values))
            total = len(values)
            # Message type field: moderate number of unique values
            if 2 <= unique <= 20:
                print(f"  Byte {pos}: {unique} unique values: {sorted(set(values))[:10]}")

    def differential_analysis(self, messages_a, messages_b, label_a="A", label_b="B"):
        """Compare two sets of messages to find differing fields"""
        print(f"\n[*] Differential analysis: {label_a} vs {label_b}")
        min_len = min(
            min(len(m) for m in messages_a),
            min(len(m) for m in messages_b)
        )

        for pos in range(min_len):
            vals_a = set(m[pos] for m in messages_a)
            vals_b = set(m[pos] for m in messages_b)
            if vals_a != vals_b:
                print(f"  Byte {pos}: {label_a}={vals_a} vs {label_b}={vals_b}")

analyzer = ProtocolAnalyzer()
analyzer.load_messages("iot_capture.pcap")
analyzer.find_magic_bytes()
analyzer.find_length_field()
analyzer.find_message_types()
```

### 2.2 Common Binary Protocol Patterns
```
Typical IoT Binary Protocol Structure:

┌─────────┬────────┬──────┬────────┬─────────┬──────────┐
│ Magic   │ Length │ Type │ SeqNum │ Payload  │ Checksum │
│ (2-4B)  │ (2B)  │ (1B) │ (2B)   │ (var)    │ (2-4B)   │
└─────────┴────────┴──────┴────────┴─────────┴──────────┘

Common Magic Bytes in IoT:
- 0x55AA: Tuya smart devices
- 0xA55A: Various Chinese IoT
- 0xFE: Modbus RTU
- 0x7E: HDLC-based protocols
- 0x1234: Custom protocols
- 0xDEAD: Debug/test protocols

Common Checksum Algorithms:
- XOR of all bytes (simplest)
- CRC-8, CRC-16, CRC-32
- Sum of bytes modulo 256
- Custom polynomial CRC

Length Field Conventions:
- Total message length
- Payload length only
- Length including length field
- Length excluding header
```

### 2.3 Checksum Identification
```python
#!/usr/bin/env python3
"""Identify checksum algorithm used in IoT protocol"""

import struct

class ChecksumIdentifier:
    def __init__(self):
        self.results = []

    def test_all(self, message, expected_checksum):
        """Test common checksum algorithms"""
        data = message  # Bytes to checksum (usually excluding the checksum field)

        tests = {
            "XOR all bytes": self._xor_checksum(data),
            "Sum mod 256": sum(data) % 256,
            "Sum mod 65536": sum(data) % 65536,
            "Two's complement sum": (-sum(data)) & 0xFF,
            "CRC-8": self._crc8(data),
            "CRC-16/CCITT": self._crc16_ccitt(data),
            "CRC-16/Modbus": self._crc16_modbus(data),
            "CRC-32": self._crc32(data) & 0xFFFFFFFF,
        }

        print(f"[*] Expected checksum: {expected_checksum:#x}")
        for name, value in tests.items():
            match = "MATCH!" if value == expected_checksum else ""
            if match:
                print(f"  [+] {name}: {value:#x} {match}")
            else:
                print(f"  [ ] {name}: {value:#x}")

    def _xor_checksum(self, data):
        result = 0
        for b in data:
            result ^= b
        return result

    def _crc8(self, data, poly=0x07):
        crc = 0
        for byte in data:
            crc ^= byte
            for _ in range(8):
                if crc & 0x80:
                    crc = (crc << 1) ^ poly
                else:
                    crc <<= 1
                crc &= 0xFF
        return crc

    def _crc16_ccitt(self, data):
        crc = 0xFFFF
        for byte in data:
            crc ^= byte << 8
            for _ in range(8):
                if crc & 0x8000:
                    crc = (crc << 1) ^ 0x1021
                else:
                    crc <<= 1
                crc &= 0xFFFF
        return crc

    def _crc16_modbus(self, data):
        crc = 0xFFFF
        for byte in data:
            crc ^= byte
            for _ in range(8):
                if crc & 0x0001:
                    crc = (crc >> 1) ^ 0xA001
                else:
                    crc >>= 1
        return crc

    def _crc32(self, data):
        import binascii
        return binascii.crc32(data)

# Example usage
identifier = ChecksumIdentifier()
# Message: header + payload (excluding last 2 bytes which are the checksum)
message = bytes.fromhex("55aa0008000100000a")
expected = 0x0d  # Last byte(s) of captured message
identifier.test_all(message, expected)
```

## 3. Protocol Fuzzing

### 3.1 Mutation-Based Fuzzing
```python
#!/usr/bin/env python3
"""Fuzz proprietary IoT protocol"""

import socket
import random
import struct
import time
import copy

class IoTProtocolFuzzer:
    def __init__(self, target_ip, target_port, protocol='tcp'):
        self.target = (target_ip, target_port)
        self.protocol = protocol
        self.crashes = []
        self.iteration = 0

    def send_payload(self, payload):
        """Send payload and check for crash"""
        try:
            if self.protocol == 'tcp':
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(3)
                sock.connect(self.target)
                sock.send(payload)
                response = sock.recv(4096)
                sock.close()
                return response
            else:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.settimeout(3)
                sock.sendto(payload, self.target)
                response, _ = sock.recvfrom(4096)
                sock.close()
                return response
        except socket.timeout:
            return None  # Timeout might indicate crash
        except ConnectionRefusedError:
            print(f"[!] Connection refused at iteration {self.iteration} - possible crash!")
            self.crashes.append({"iteration": self.iteration, "payload": payload.hex()})
            return None
        except Exception as e:
            return None

    def mutate(self, data):
        """Apply random mutations to protocol message"""
        data = bytearray(data)
        mutations = random.randint(1, 5)

        for _ in range(mutations):
            mutation_type = random.choice([
                'bit_flip', 'byte_replace', 'insert', 'delete',
                'duplicate', 'truncate', 'overflow'
            ])

            if mutation_type == 'bit_flip' and len(data) > 0:
                pos = random.randint(0, len(data) - 1)
                bit = random.randint(0, 7)
                data[pos] ^= (1 << bit)

            elif mutation_type == 'byte_replace' and len(data) > 0:
                pos = random.randint(0, len(data) - 1)
                data[pos] = random.choice([0x00, 0xFF, 0x41, 0x7F, 0x80])

            elif mutation_type == 'insert':
                pos = random.randint(0, len(data))
                insert_data = bytes([random.randint(0, 255)] * random.randint(1, 100))
                data[pos:pos] = insert_data

            elif mutation_type == 'delete' and len(data) > 1:
                pos = random.randint(0, len(data) - 1)
                length = random.randint(1, min(10, len(data) - pos))
                del data[pos:pos+length]

            elif mutation_type == 'overflow':
                pos = random.randint(0, len(data))
                data[pos:pos] = b'A' * random.choice([256, 1024, 4096, 65536])

            elif mutation_type == 'truncate' and len(data) > 4:
                data = data[:random.randint(1, len(data) - 1)]

        return bytes(data)

    def fuzz(self, seed_messages, iterations=10000):
        """Run fuzzing campaign"""
        print(f"[*] Fuzzing {self.target[0]}:{self.target[1]}")
        print(f"[*] Seed messages: {len(seed_messages)}")
        print(f"[*] Iterations: {iterations}")

        for self.iteration in range(iterations):
            seed = random.choice(seed_messages)
            mutated = self.mutate(seed)
            response = self.send_payload(mutated)

            if self.iteration % 100 == 0:
                print(f"[*] Iteration {self.iteration}/{iterations}, crashes: {len(self.crashes)}")

            time.sleep(0.01)  # Rate limiting

        print(f"\n[*] Fuzzing complete. Crashes found: {len(self.crashes)}")
        return self.crashes

# Fuzz with captured seed messages
seeds = [
    bytes.fromhex("55aa00080001000000000a"),  # ON command
    bytes.fromhex("55aa00080001000001000b"),  # OFF command
    bytes.fromhex("55aa00080002000000000b"),  # Status query
]

fuzzer = IoTProtocolFuzzer("192.168.1.100", 6668)
crashes = fuzzer.fuzz(seeds, iterations=5000)
```

## 4. Building Protocol Dissectors

### 4.1 Wireshark Lua Dissector
```lua
-- Wireshark dissector for custom IoT protocol
-- Save as iot_proto.lua in Wireshark plugins directory

local iot_proto = Proto("iot_custom", "Custom IoT Protocol")

-- Define fields
local f_magic = ProtoField.uint16("iot.magic", "Magic", base.HEX)
local f_length = ProtoField.uint16("iot.length", "Length", base.DEC)
local f_type = ProtoField.uint8("iot.type", "Message Type", base.HEX, {
    [0x01] = "Command",
    [0x02] = "Response",
    [0x03] = "Status",
    [0x04] = "Heartbeat",
    [0x05] = "OTA Update",
    [0x06] = "Config",
})
local f_sequence = ProtoField.uint16("iot.seq", "Sequence", base.DEC)
local f_payload = ProtoField.bytes("iot.payload", "Payload")
local f_checksum = ProtoField.uint16("iot.checksum", "Checksum", base.HEX)

iot_proto.fields = { f_magic, f_length, f_type, f_sequence, f_payload, f_checksum }

function iot_proto.dissector(buffer, pinfo, tree)
    if buffer:len() < 9 then return end

    -- Check magic bytes
    local magic = buffer(0, 2):uint()
    if magic ~= 0x55AA then return end

    pinfo.cols.protocol = "IoT-Custom"

    local subtree = tree:add(iot_proto, buffer(), "Custom IoT Protocol")
    subtree:add(f_magic, buffer(0, 2))

    local length = buffer(2, 2):uint()
    subtree:add(f_length, buffer(2, 2))
    subtree:add(f_type, buffer(4, 1))
    subtree:add(f_sequence, buffer(5, 2))

    local payload_len = length - 5  -- Adjust based on header size
    if payload_len > 0 and buffer:len() >= 7 + payload_len then
        subtree:add(f_payload, buffer(7, payload_len))
    end

    -- Checksum (last 2 bytes)
    if buffer:len() >= 7 + payload_len + 2 then
        subtree:add(f_checksum, buffer(7 + payload_len, 2))
    end

    -- Set info column
    local msg_type = buffer(4, 1):uint()
    local types = {[1]="CMD", [2]="RSP", [3]="STA", [4]="HB", [5]="OTA", [6]="CFG"}
    pinfo.cols.info = string.format("IoT %s seq=%d len=%d",
        types[msg_type] or "UNK", buffer(5, 2):uint(), length)
end

-- Register for TCP port
local tcp_table = DissectorTable.get("tcp.port")
tcp_table:add(6668, iot_proto)
```

### 4.2 Scapy Protocol Layer
```python
#!/usr/bin/env python3
"""Custom Scapy layer for IoT protocol"""

from scapy.all import *
import struct

class IoTProtocol(Packet):
    name = "Custom IoT Protocol"
    fields_desc = [
        ShortField("magic", 0x55AA),
        ShortField("length", None),
        ByteEnumField("msg_type", 1, {
            1: "Command", 2: "Response", 3: "Status",
            4: "Heartbeat", 5: "OTA", 6: "Config"
        }),
        ShortField("sequence", 0),
        StrLenField("payload", b"", length_from=lambda p: p.length - 5 if p.length else 0),
        ShortField("checksum", None),
    ]

    def post_build(self, pkt, pay):
        # Auto-calculate length
        if self.length is None:
            length = len(pkt) - 4  # Exclude magic and length fields
            pkt = pkt[:2] + struct.pack(">H", length) + pkt[4:]

        # Auto-calculate checksum
        if self.checksum is None:
            chk = sum(pkt[:-2]) & 0xFFFF
            pkt = pkt[:-2] + struct.pack(">H", chk)

        return pkt + pay

# Build and send custom IoT messages
pkt = IoTProtocol(msg_type=1, sequence=1, payload=b'\x01\x00\x01')
pkt.show()

# Send command
send(IP(dst="192.168.1.100")/TCP(dport=6668)/pkt)

# Sniff and decode
sniff(filter="tcp port 6668", prn=lambda p: IoTProtocol(bytes(p[TCP].payload)).show()
      if TCP in p and p[TCP].payload else None, count=10)
```

## 5. Hands-On Lab: Protocol RE Challenge

### Exercise Checklist
1. Capture traffic from an unknown IoT device during various actions
2. Identify magic bytes, length field, and message types
3. Map out at least 5 different message types and their purposes
4. Identify the checksum algorithm used
5. Perform differential analysis to understand payload fields
6. Build a Wireshark Lua dissector for the protocol
7. Create a Scapy layer for crafting custom messages
8. Fuzz the protocol and document any crashes
9. Document the complete protocol specification
10. Create proof-of-concept replay/injection attacks

## Summary
- Systematic approach: capture, identify, structure, understand, validate
- Binary protocols require identifying magic bytes, lengths, types, checksums
- Differential analysis reveals field meanings by changing one variable at a time
- Cross-referencing firmware strings accelerates understanding
- Wireshark dissectors and Scapy layers enable ongoing analysis
- Protocol fuzzing discovers implementation bugs and crashes
- Documentation of findings creates reusable protocol specifications

---
*Next Module: [Exploitation Development](../10-exploitation/exploit-development.md)*

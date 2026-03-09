# ARM Architecture Reverse Engineering for IoT

## Learning Objectives
- Understand ARM/ARM64/Thumb instruction sets used in IoT devices
- Set up cross-compilation and debugging environments for ARM
- Reverse engineer ARM binaries using Ghidra, IDA, and radare2
- Identify common vulnerability patterns in ARM IoT firmware
- Debug running ARM processes on embedded devices

## 1. ARM Architecture Fundamentals

### 1.1 ARM in IoT
```
ARM Variants in IoT Devices:
┌─────────────────────────────────────────────────────┐
│ Architecture  │ Bits │ Common In                     │
├─────────────────────────────────────────────────────┤
│ ARMv6 (ARM11) │ 32   │ Raspberry Pi 1, older IoT    │
│ ARMv7-A (A9)  │ 32   │ Routers, IP cameras, NAS     │
│ ARMv7-M (M3/4)│ 32   │ Microcontrollers, sensors    │
│ ARMv8-A       │ 64   │ Modern routers, gateways     │
│ Cortex-M0/M0+ │ 32   │ Low-power IoT sensors        │
│ Cortex-M33    │ 32   │ Secure IoT (TrustZone-M)     │
│ Cortex-A53/55 │ 64   │ Smart hubs, edge devices     │
└─────────────────────────────────────────────────────┘

ARM Features Relevant to Security:
- Thumb mode: 16-bit compressed instructions (mixed with 32-bit)
- TrustZone: Hardware security separation (Normal/Secure world)
- No NX bit on older ARM (ARMv5/v6): stack is executable
- Branch prediction: side-channel attack surface
- ASLR support varies by OS and kernel version
```

### 1.2 ARM Register Set
```
ARM32 Registers:
┌──────┬───────────────────────────────────┐
│ Reg  │ Purpose                           │
├──────┼───────────────────────────────────┤
│ R0   │ Argument 1 / Return value         │
│ R1   │ Argument 2                        │
│ R2   │ Argument 3                        │
│ R3   │ Argument 4                        │
│ R4-R10│ Callee-saved (preserved)         │
│ R11  │ Frame Pointer (FP)               │
│ R12  │ Intra-procedure scratch (IP)      │
│ R13  │ Stack Pointer (SP)               │
│ R14  │ Link Register (LR) - return addr │
│ R15  │ Program Counter (PC)             │
│ CPSR │ Current Program Status Register   │
└──────┴───────────────────────────────────┘

ARM64 (AArch64) Registers:
┌──────┬───────────────────────────────────┐
│ X0-X7│ Arguments / Return values         │
│ X8   │ Indirect result (syscall number)  │
│ X9-X15│ Temporary (caller-saved)         │
│ X16-X17│ Intra-procedure call scratch    │
│ X18  │ Platform register                 │
│ X19-X28│ Callee-saved                    │
│ X29  │ Frame Pointer (FP)               │
│ X30  │ Link Register (LR)               │
│ SP   │ Stack Pointer                     │
│ PC   │ Program Counter                   │
└──────┴───────────────────────────────────┘

Key Calling Convention (AAPCS):
- R0-R3 (ARM32) or X0-X7 (ARM64): function arguments
- R0/X0: return value
- LR (R14/X30): holds return address (NOT on stack by default)
- This is critical: buffer overflows target LR differently than x86
```

### 1.3 Essential ARM Instructions
```asm
; === ARM32 Common Instructions ===

; Data Movement
MOV R0, #0x41         ; R0 = 0x41
LDR R0, [R1]          ; R0 = *(R1)  (load from memory)
STR R0, [R1]          ; *(R1) = R0  (store to memory)
LDR R0, [SP, #0x10]   ; Load from stack offset

; Arithmetic
ADD R0, R1, R2        ; R0 = R1 + R2
SUB R0, R1, #4        ; R0 = R1 - 4
MUL R0, R1, R2        ; R0 = R1 * R2

; Compare and Branch
CMP R0, #0            ; Compare R0 with 0
BEQ label             ; Branch if equal (Z flag set)
BNE label             ; Branch if not equal
BGT label             ; Branch if greater than
BL function           ; Branch with Link (function call, saves return to LR)
BX LR                 ; Return (branch to LR)
BLX R3                ; Call function pointer in R3

; Stack Operations
PUSH {R4-R7, LR}      ; Save registers and return address
POP {R4-R7, PC}        ; Restore registers, return (pop LR into PC)
SUB SP, SP, #0x20      ; Allocate 32 bytes on stack

; === Thumb Mode (16-bit) ===
; Thumb instructions are 16-bit, more compact
; Switch: BX with LSB=1 enters Thumb, LSB=0 enters ARM
MOVS R0, #0           ; Move with status update
ADDS R0, R1, R2       ; Add with status update
B.N label             ; Short branch (Thumb narrow)

; === ARM64 (AArch64) ===
STP X29, X30, [SP, #-16]!  ; Save FP and LR (function prologue)
LDP X29, X30, [SP], #16    ; Restore FP and LR (function epilogue)
RET                         ; Return (branch to X30/LR)
BL function                 ; Call function
CBZ X0, label               ; Compare and Branch if Zero
CBNZ X0, label              ; Compare and Branch if Not Zero
```

## 2. Setting Up ARM RE Environment

### 2.1 Cross-Compilation Toolchain
```bash
# Install ARM cross-compilers
sudo apt install -y \
  gcc-arm-linux-gnueabihf \
  gcc-aarch64-linux-gnu \
  gcc-arm-none-eabi \
  gdb-multiarch \
  qemu-user-static \
  qemu-system-arm

# Compile test binary for ARM32
cat > test.c << 'EOF'
#include <stdio.h>
#include <string.h>

void vulnerable(char *input) {
    char buffer[64];
    strcpy(buffer, input);  // Buffer overflow!
    printf("Input: %s\n", buffer);
}

int main(int argc, char *argv[]) {
    if (argc > 1) vulnerable(argv[1]);
    return 0;
}
EOF

# Compile for ARM32 (no protections for learning)
arm-linux-gnueabihf-gcc -o test_arm32 test.c \
  -fno-stack-protector -z execstack -no-pie -static

# Compile for ARM64
aarch64-linux-gnu-gcc -o test_arm64 test.c \
  -fno-stack-protector -z execstack -no-pie -static

# Run with QEMU
qemu-arm-static ./test_arm32 "hello"
qemu-aarch64-static ./test_arm64 "hello"
```

### 2.2 Ghidra Setup for ARM
```bash
# Install Ghidra
wget https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_11.0_build/ghidra_11.0_PUBLIC_20231222.zip
unzip ghidra_11.0_PUBLIC_20231222.zip
cd ghidra_11.0_PUBLIC
./ghidraRun

# Ghidra ARM Analysis Tips:
# 1. Auto-detect: Ghidra identifies ARM/Thumb automatically
# 2. For mixed ARM/Thumb binaries: check "ARM/Thumb" in processor options
# 3. For bare-metal firmware: set base address from linker script
# 4. Enable "Aggressive Instruction Finder" for stripped binaries
# 5. Use "Function ID" plugin for library identification

# Import firmware binary:
# File > Import > Select binary
# Language: ARM:LE:32:v7 (for most IoT devices)
# Or: AARCH64:LE:64:v8A (for 64-bit)
# For Cortex-M: ARM:LE:32:Cortex (includes Thumb-2)
```

### 2.3 Radare2 ARM Analysis
```bash
# Analyze ARM binary with radare2
r2 -a arm -b 32 firmware.bin

# Common commands for ARM RE
> aaa          # Auto-analyze
> afl          # List functions
> s main       # Seek to main
> pdf          # Print disassembly of function
> VV           # Visual graph mode

# Find interesting functions
> afl~strcmp    # Find strcmp calls
> afl~crypt    # Find crypto functions
> afl~system   # Find system() calls
> afl~strcpy   # Find dangerous functions

# Cross-references
> axt sym.vulnerable   # Find who calls vulnerable()
> axf sym.main         # Find what main() calls

# String analysis
> iz             # List strings in data section
> izz            # List all strings
> iz~password    # Find password-related strings
> iz~key         # Find key-related strings

# ARM-specific analysis
> e asm.arch=arm
> e asm.bits=32
> e asm.cpu=cortex  # For Cortex-M analysis

# Emulation with ESIL
> aei            # Initialize ESIL VM
> aeim           # Initialize ESIL memory
> aeip           # Set instruction pointer
> aes            # Step one instruction
> aer            # Show registers
```

## 3. Reversing Common IoT Binary Patterns

### 3.1 Authentication Bypass in Firmware
```c
// Common pattern found in IoT device web servers
// Ghidra decompiled output (simplified)

// Pattern 1: Hardcoded credentials
int check_login(char *username, char *password) {
    if (strcmp(username, "admin") == 0) {
        if (strcmp(password, "sup3rs3cret") == 0) {
            return 1;  // Login successful
        }
    }
    // Also check for backdoor account
    if (strcmp(username, "support") == 0) {
        if (strcmp(password, "Aq1sw2de3") == 0) {
            return 1;  // Hidden backdoor
        }
    }
    return 0;
}

// What to look for in disassembly:
// 1. strcmp/strncmp with constant string arguments
// 2. Multiple comparison branches leading to same "success" path
// 3. Strings loaded before comparison instructions
```

```bash
# Finding hardcoded credentials in ARM binaries

# Method 1: String search
strings firmware_binary | grep -iE "admin|password|secret|backdoor|support"

# Method 2: Cross-reference strcmp calls in Ghidra
# Search > For Strings > Filter "admin", "password"
# Then check XREFs to see where they're used

# Method 3: radare2 automated search
r2 -qc 'aaa; axt @ str.admin' firmware_binary
r2 -qc 'aaa; /r strcmp' firmware_binary
```

### 3.2 Encryption Key Extraction
```python
#!/usr/bin/env python3
"""Extract encryption keys from ARM IoT binaries"""

import re
import struct

class ARMKeyExtractor:
    def __init__(self, binary_path):
        with open(binary_path, 'rb') as f:
            self.data = f.read()

    def find_aes_keys(self):
        """Search for potential AES keys (high entropy 16/24/32 byte sequences)"""
        import math
        potential_keys = []

        for i in range(len(self.data) - 32):
            for key_len in [16, 24, 32]:
                candidate = self.data[i:i+key_len]
                entropy = self._entropy(candidate)

                # AES keys have high entropy (> 3.5 bits/byte)
                if entropy > 3.5:
                    # Check if it's referenced by code (near LDR instruction)
                    if self._is_data_reference(i):
                        potential_keys.append({
                            "offset": hex(i),
                            "length": key_len,
                            "entropy": entropy,
                            "hex": candidate.hex(),
                        })

        return potential_keys[:20]  # Top 20 candidates

    def find_rsa_keys(self):
        """Search for RSA key markers"""
        markers = [
            b'-----BEGIN RSA PRIVATE KEY-----',
            b'-----BEGIN PRIVATE KEY-----',
            b'-----BEGIN EC PRIVATE KEY-----',
            b'-----BEGIN CERTIFICATE-----',
        ]
        found = []
        for marker in markers:
            idx = self.data.find(marker)
            while idx != -1:
                # Find the end marker
                end = self.data.find(b'-----END', idx + len(marker))
                if end != -1:
                    end = self.data.find(b'-----', end + 8)
                    key_data = self.data[idx:end+5]
                    found.append({
                        "offset": hex(idx),
                        "type": marker.decode(),
                        "size": len(key_data),
                    })
                    print(f"[+] Found key at {hex(idx)}: {marker.decode()}")
                idx = self.data.find(marker, idx + 1)
        return found

    def find_hardcoded_strings(self):
        """Find interesting hardcoded strings"""
        patterns = [
            rb'[a-zA-Z0-9+/]{40,}={0,2}',  # Base64
            rb'[0-9a-fA-F]{32,}',            # Hex strings
            rb'https?://[^\x00]+',            # URLs
            rb'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}',  # Emails
        ]
        results = {}
        for pattern in patterns:
            matches = re.findall(pattern, self.data)
            if matches:
                results[pattern.pattern if hasattr(pattern, 'pattern') else str(pattern)] = [
                    m.decode(errors='ignore') for m in matches[:10]
                ]
        return results

    def _entropy(self, data):
        import math
        if not data:
            return 0
        freq = [0] * 256
        for byte in data:
            freq[byte] += 1
        entropy = 0
        for f in freq:
            if f > 0:
                p = f / len(data)
                entropy -= p * math.log2(p)
        return entropy

    def _is_data_reference(self, offset):
        # Simplified check: look for ARM LDR patterns nearby
        addr_bytes = struct.pack('<I', offset)
        return addr_bytes in self.data

extractor = ARMKeyExtractor("firmware.bin")
print("[*] Searching for AES keys...")
keys = extractor.find_aes_keys()
for k in keys:
    print(f"  {k['offset']}: {k['hex'][:32]}... (entropy: {k['entropy']:.2f})")

print("\n[*] Searching for RSA/certificate keys...")
extractor.find_rsa_keys()
```

## 4. Remote Debugging ARM IoT Devices

### 4.1 GDB Remote Debugging
```bash
# On the IoT device (if gdbserver available)
gdbserver :1234 /usr/bin/vulnerable_app

# On analysis machine
gdb-multiarch
> set architecture arm
> set endian little
> target remote 192.168.1.100:1234
> info registers
> disassemble main
> break *0x00010450
> continue

# If gdbserver not available, use QEMU usermode
qemu-arm-static -g 1234 ./firmware_binary
# Then connect with gdb-multiarch

# Useful GDB commands for ARM
> info registers          # Show all registers
> x/10i $pc              # Disassemble 10 instructions at PC
> x/20wx $sp             # Examine 20 words on stack
> p/x $lr                # Print Link Register (return address)
> set $pc = 0x10450      # Set program counter
> set $r0 = 0x41414141   # Set register value

# Breakpoint on function
> break strcmp            # Break on strcmp (find credentials)
> commands
>   x/s $r0              # Print first argument
>   x/s $r1              # Print second argument
>   continue
> end
```

### 4.2 Dynamic Analysis with Unicorn Engine
```python
#!/usr/bin/env python3
"""Emulate ARM IoT binary functions with Unicorn Engine"""

from unicorn import *
from unicorn.arm_const import *
import struct

class ARMEmulator:
    def __init__(self):
        self.mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        self.BASE = 0x10000
        self.STACK = 0x80000
        self.STACK_SIZE = 0x10000

    def setup(self, code):
        """Initialize emulator with code"""
        # Map memory regions
        self.mu.mem_map(self.BASE, 0x10000)       # Code
        self.mu.mem_map(self.STACK, self.STACK_SIZE) # Stack
        self.mu.mem_map(0x20000, 0x10000)          # Data/heap

        # Write code
        self.mu.mem_write(self.BASE, code)

        # Set stack pointer
        self.mu.reg_write(UC_ARM_REG_SP, self.STACK + self.STACK_SIZE - 0x100)

    def emulate_function(self, func_offset, args=None, max_instructions=1000):
        """Emulate a specific function"""
        if args:
            regs = [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3]
            for i, arg in enumerate(args[:4]):
                if isinstance(arg, bytes):
                    # Write string to memory and pass pointer
                    str_addr = 0x20000 + i * 0x100
                    self.mu.mem_write(str_addr, arg + b'\x00')
                    self.mu.reg_write(regs[i], str_addr)
                else:
                    self.mu.reg_write(regs[i], arg)

        # Set return address to catch function return
        return_addr = 0x1FFFE
        self.mu.mem_map(0x1F000, 0x1000)
        self.mu.reg_write(UC_ARM_REG_LR, return_addr | 1)  # +1 for Thumb

        # Add hook for interesting functions
        self.mu.hook_add(UC_HOOK_CODE, self._trace_hook)

        try:
            start = self.BASE + func_offset
            self.mu.emu_start(start | 1, return_addr, count=max_instructions)
        except UcError as e:
            print(f"[!] Emulation error: {e}")

        # Get return value
        ret = self.mu.reg_read(UC_ARM_REG_R0)
        print(f"[*] Function returned: {ret} (0x{ret:x})")
        return ret

    def _trace_hook(self, uc, address, size, user_data):
        # Print instruction trace
        code = uc.mem_read(address, size)
        r0 = uc.reg_read(UC_ARM_REG_R0)
        print(f"  0x{address:08x}: [{code.hex()}] R0=0x{r0:08x}")

# Example: Emulate a password check function
emulator = ARMEmulator()
# Load extracted function code
with open("auth_function.bin", "rb") as f:
    code = f.read()
emulator.setup(code)
result = emulator.emulate_function(0, args=[b"admin", b"test_password"])
```

## 5. Hands-On Lab: ARM Binary Analysis

### Lab Setup
```bash
# Download ARM IoT CTF binaries
git clone https://github.com/praetorian-inc/DVRF.git
# Contains vulnerable ARM/MIPS binaries for practice

# ARM exploitation practice
git clone https://github.com/azeria-labs/ARM-challenges.git

# IoT firmware samples (for legal analysis)
# Download from device vendor support pages
# OR extract from your own IoT devices
```

### Exercise Checklist
1. Set up ARM cross-compilation environment
2. Compile and disassemble a simple ARM program
3. Load an IoT firmware binary into Ghidra
4. Identify the main function and authentication routines
5. Extract hardcoded credentials from the binary
6. Find encryption keys and certificate data
7. Set up GDB remote debugging with QEMU
8. Trace a specific function call to understand authentication logic
9. Use Unicorn to emulate a decryption function
10. Document all findings with offsets and evidence

## Summary
- ARM dominates IoT with multiple architecture variants (v6, v7, v8, Cortex-M)
- Understanding ARM calling conventions is essential (LR-based returns vs x86 stack)
- Ghidra, radare2, and IDA are primary tools for ARM static analysis
- Hardcoded credentials and keys are common in IoT ARM binaries
- QEMU enables debugging without physical hardware
- Unicorn Engine allows targeted function emulation
- Mixed ARM/Thumb code requires careful mode tracking

---
*Next: [MIPS Reversing](mips-reversing.md)*

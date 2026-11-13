#!/usr/bin/env python3
"""
Generate Startup.nsh for AMIDEEFIx64.efi SMBIOS spoofing.
Writes permanent SMBIOS changes to Lenovo firmware NVRAM.
Requires: u1-tool unlock first, then EFI shell boot.
"""

import random
import string
import uuid
import sys
import os

def rand_hex(n):
    return ''.join(random.choices('0123456789ABCDEF', k=n))

def rand_alphanum(n):
    return ''.join(random.choices(string.ascii_uppercase + string.digits, k=n))

def rand_serial(prefix="", length=10):
    return prefix + rand_alphanum(length - len(prefix))

def rand_uuid():
    return str(uuid.uuid4()).upper()

def rand_mac():
    first_nibble = random.choice(['2', '6', 'A', 'E'])
    rest = rand_hex(11)
    return first_nibble + rest

def generate():
    sys_serial = rand_serial("PF", 8)
    sys_uuid = rand_uuid()
    sys_sku = rand_serial("LENOVO_MT_", 6)

    board_serial = rand_serial("L1", 10)

    chassis_serial = rand_serial("PB", 8)
    chassis_asset = rand_serial("AT", 8)

    mem_serials = [rand_hex(8) for _ in range(2)]
    mem_parts = [f"CMSX{random.randint(8,64)}GX4M{random.randint(1,2)}A{random.randint(2400,5600)}" for _ in range(2)]

    proc_serial = rand_serial("CPU", 8)

    nsh = []
    nsh.append("@echo -off")
    nsh.append("echo ========================================")
    nsh.append("echo   HWID Firmware Spoofer (AMIDEEFIx64)")
    nsh.append("echo   Permanent SMBIOS NVRAM Write")
    nsh.append("echo ========================================")
    nsh.append("echo.")
    nsh.append("")

    nsh.append("echo == Type 1: System Information ==")
    nsh.append(f'AMIDEEFIx64.efi /SS "{sys_serial}"')
    nsh.append(f'AMIDEEFIx64.efi /SU "{sys_uuid}"')
    nsh.append(f'AMIDEEFIx64.efi /SK "{sys_sku}"')
    nsh.append("echo [DONE] System serial, UUID, SKU")
    nsh.append("echo.")
    nsh.append("")

    nsh.append("echo == Type 2: Baseboard Information ==")
    nsh.append(f'AMIDEEFIx64.efi /BS "{board_serial}"')
    nsh.append("echo [DONE] Baseboard serial")
    nsh.append("echo.")
    nsh.append("")

    nsh.append("echo == Type 3: Chassis/Enclosure ==")
    nsh.append(f'AMIDEEFIx64.efi /CS "{chassis_serial}"')
    nsh.append(f'AMIDEEFIx64.efi /CA "{chassis_asset}"')
    nsh.append("echo [DONE] Chassis serial, asset tag")
    nsh.append("echo.")
    nsh.append("")

    nsh.append("echo == Type 4: Processor ==")
    nsh.append(f'AMIDEEFIx64.efi /PSN "{proc_serial}"')
    nsh.append("echo [DONE] Processor serial")
    nsh.append("echo.")
    nsh.append("")

    for i, (ser, part) in enumerate(zip(mem_serials, mem_parts)):
        nsh.append(f"echo == Type 17: Memory DIMM {i} ==")
        nsh.append(f'AMIDEEFIx64.efi /MSSN "{ser}" /DIMM {i}')
        nsh.append(f'AMIDEEFIx64.efi /MSPN "{part}" /DIMM {i}')
        nsh.append(f"echo [DONE] DIMM {i} serial, part number")
        nsh.append("echo.")
        nsh.append("")

    nsh.append("echo ========================================")
    nsh.append("echo   ALL SMBIOS FIELDS WRITTEN TO NVRAM")
    nsh.append("echo ========================================")
    nsh.append(f"echo   System Serial  : {sys_serial}")
    nsh.append(f"echo   System UUID    : {sys_uuid}")
    nsh.append(f"echo   Board Serial   : {board_serial}")
    nsh.append(f"echo   Chassis Serial : {chassis_serial}")
    nsh.append("echo ========================================")
    nsh.append("echo   Changes are PERMANENT (firmware level)")
    nsh.append("echo   Reboot to apply. Secure Boot stays ON.")
    nsh.append("echo ========================================")
    nsh.append("echo.")
    nsh.append("echo Press any key to reboot...")
    nsh.append("pause")
    nsh.append("reset")

    return "\r\n".join(nsh) + "\r\n"

def main():
    out_dir = os.path.dirname(os.path.abspath(__file__))
    out_path = os.path.join(out_dir, "Startup.nsh")

    if len(sys.argv) > 1:
        out_path = sys.argv[1]

    content = generate()
    with open(out_path, "w", newline="") as f:
        f.write(content)

    print(f"Generated: {out_path}")
    print()
    print("--- Preview ---")
    print(content)

if __name__ == "__main__":
    main()

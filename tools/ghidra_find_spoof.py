# Ghidra Script: Find HWID Spoof Functions
# Usage: Open unpacked binary in Ghidra -> Script Manager -> Run this script
# @category Analysis
# @author HWID-Spoofer

from ghidra.program.model.symbol import SymbolType
from ghidra.program.util import DefinedDataIterator
from ghidra.app.decompiler import DecompInterface
import re

program = currentProgram
listing = program.getListing()
memory = program.getMemory()
refMgr = program.getReferenceManager()
symTbl = program.getSymbolTable()
fm = program.getFunctionManager()

print("=" * 60)
print("  HWID SPOOF FUNCTION FINDER")
print("=" * 60)

# === 1. Find references to key API imports ===

SPOOF_APIS = [
    # Kernel/NT
    "NtQuerySystemInformation", "ZwQuerySystemInformation",
    "NtSetSystemInformation", "ZwSetSystemInformation",
    "NtQueryInformationProcess", "NtOpenProcess",
    # Device I/O (driver communication)
    "DeviceIoControl", "NtDeviceIoControlFile",
    "CreateFileA", "CreateFileW",
    # Registry
    "RegOpenKeyExA", "RegOpenKeyExW",
    "RegSetValueExA", "RegSetValueExW",
    "RegQueryValueExA", "RegQueryValueExW",
    "NtOpenKey", "NtSetValueKey", "NtQueryValueKey",
    # Driver loading
    "NtLoadDriver", "NtUnloadDriver",
    "CreateServiceA", "CreateServiceW",
    "StartServiceA", "StartServiceW",
    # Memory (driver mapping)
    "NtMapViewOfSection", "NtUnmapViewOfSection",
    "VirtualAllocEx", "WriteProcessMemory",
    "NtWriteVirtualMemory", "NtReadVirtualMemory",
    # WMI
    "CoCreateInstance", "IWbemLocator",
    # Network adapter
    "GetAdaptersInfo", "GetAdaptersAddresses",
    "SetupDiGetDeviceRegistryPropertyW",
    "SetupDiEnumDeviceInfo",
    # Disk
    "SetVolumeLabelA", "SetVolumeLabelW",
]

print("\n[1] API IMPORT REFERENCES")
print("-" * 40)

found_apis = {}
for sym in symTbl.getExternalSymbols():
    name = sym.getName()
    if name in SPOOF_APIS:
        refs = refMgr.getReferencesTo(sym.getAddress())
        callers = []
        for ref in refs:
            caller_addr = ref.getFromAddress()
            func = fm.getFunctionContaining(caller_addr)
            if func:
                callers.append((func.getName(), func.getEntryPoint(), caller_addr))
        if callers:
            found_apis[name] = callers
            print("\n  {} ({} callers):".format(name, len(callers)))
            for fname, fentry, callsite in callers[:5]:
                print("    -> {} @ {} (call at {})".format(fname, fentry, callsite))

# === 2. Search for spoof-related strings ===

SPOOF_STRINGS = [
    "SMBIOS", "SMBiosData", "mssmbios",
    "HWID", "hwid", "spoof", "Spoof",
    "SerialNumber", "serialnumber",
    "MacAddress", "NetworkAddress", "MAC",
    "MachineGuid", "MachineGUID",
    "HwProfileGuid",
    "ProductId", "DigitalProductId",
    "ComputerName", "HostName",
    "BaseBoardManufacturer", "SystemManufacturer",
    "SystemProductName", "BaseBoardProduct",
    "\\\\.\\PhysicalDrive",
    "\\\\.\\C:",
    "SCSI\\Disk",
    "Disk&Ven_",
    "4d36e972",  # NIC class GUID
    "DEVICEMAP\\Scsi",
    "CurrentControlSet\\Services",
    "CurrentControlSet\\Control",
    "Microsoft\\Cryptography",
    "Windows NT\\CurrentVersion",
    "IOCTL_STORAGE",
    "IOCTL_DISK",
    "StorageDeviceProperty",
    "SMART_RCV_DRIVE_DATA",
    "DFP_RECEIVE_DRIVE_DATA",
    # Driver names (BYOVD targets)
    "capcom", "gdrv", "dbutil", "iqvw64e",
    "asio", "ene.sys", "winio",
    "RTCore", "cpuz", "elby",
    # Kernel objects
    "\\Device\\", "\\DosDevices\\",
    "\\Registry\\Machine",
    "ntoskrnl", "ntkrnlpa",
]

print("\n\n[2] SPOOF-RELATED STRINGS")
print("-" * 40)

found_strings = {}
for data in DefinedDataIterator.definedStrings(program):
    val = data.getDefaultValueRepresentation()
    if val is None:
        continue
    val_clean = val.strip('"').strip("u'").strip("'")
    for pattern in SPOOF_STRINGS:
        if pattern.lower() in val_clean.lower():
            addr = data.getAddress()
            refs = refMgr.getReferencesTo(addr)
            ref_funcs = []
            for ref in refs:
                func = fm.getFunctionContaining(ref.getFromAddress())
                if func:
                    ref_funcs.append((func.getName(), func.getEntryPoint()))
            key = val_clean[:80]
            if key not in found_strings:
                found_strings[key] = (addr, ref_funcs, pattern)
                short = val_clean[:60] + ("..." if len(val_clean) > 60 else "")
                print("\n  [{}] \"{}\" @ {}".format(pattern, short, addr))
                for fname, fentry in ref_funcs[:3]:
                    print("    -> used by {} @ {}".format(fname, fentry))

# === 3. Search for IOCTL codes (common for disk/driver spoofing) ===

IOCTL_CODES = {
    0x2D1400: "IOCTL_STORAGE_QUERY_PROPERTY",
    0x2D0C10: "IOCTL_STORAGE_GET_MEDIA_SERIAL_NUMBER",
    0x4D008: "IOCTL_SCSI_MINIPORT",
    0x70000: "IOCTL_DISK_GET_DRIVE_GEOMETRY",
    0x700A0: "IOCTL_DISK_GET_DRIVE_LAYOUT_EX",
    0x7405C: "IOCTL_DISK_GET_LENGTH_INFO",
    0x74080: "IOCTL_DISK_GET_DRIVE_GEOMETRY_EX",
    0x4D014: "IOCTL_SCSI_PASS_THROUGH_DIRECT",
    0x7C088: "SMART_RCV_DRIVE_DATA",
    0x7C004: "SMART_GET_VERSION",
    0x2D4800: "IOCTL_NDIS_QUERY_GLOBAL_STATS",
    0x170002: "IOCTL_MOUNTMGR_QUERY_POINTS",
    0x560000: "IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS",
    0x90018: "FSCTL_LOCK_VOLUME",
}

print("\n\n[3] IOCTL CODES")
print("-" * 40)

for func in fm.getFunctions(True):
    instructions = listing.getInstructions(func.getBody(), True)
    for inst in instructions:
        mnemonic = inst.getMnemonicString()
        if mnemonic in ["MOV", "LEA", "PUSH", "CMP"]:
            for i in range(inst.getNumOperands()):
                try:
                    val = inst.getScalar(i)
                    if val is not None:
                        ival = val.getUnsignedValue()
                        if ival in IOCTL_CODES:
                            print("  {} ({:#x}) in {} @ {}".format(
                                IOCTL_CODES[ival], ival,
                                func.getName(), inst.getAddress()))
                except:
                    pass

# === 4. Find functions that look like spoof routines ===

print("\n\n[4] POTENTIAL SPOOF FUNCTIONS (by heuristic)")
print("-" * 40)

decomp = DecompInterface()
decomp.openProgram(program)

spoof_candidates = set()

# Collect functions that reference both read and write APIs
for api_name, callers in found_apis.items():
    for fname, fentry, callsite in callers:
        spoof_candidates.add((fname, fentry))

# Also add functions that reference spoof strings
for key, (addr, ref_funcs, pattern) in found_strings.items():
    for fname, fentry in ref_funcs:
        spoof_candidates.add((fname, fentry))

print("\n  Candidate functions ({} total):".format(len(spoof_candidates)))
scored = []
for fname, fentry in spoof_candidates:
    score = 0
    func = fm.getFunctionAt(fentry)
    if func is None:
        continue
    # Count how many spoof APIs this function references
    for api_name, callers in found_apis.items():
        for cn, ce, cs in callers:
            if ce == fentry:
                score += 2
    # Count how many spoof strings this function references
    for key, (addr, ref_funcs, pattern) in found_strings.items():
        for rn, re2 in ref_funcs:
            if re2 == fentry:
                score += 1
    if score > 0:
        scored.append((score, fname, fentry))

scored.sort(key=lambda x: -x[0])
for score, fname, fentry in scored[:20]:
    print("    [score={}] {} @ {}".format(score, fname, fentry))

# === 5. Decompile top candidates ===

print("\n\n[5] DECOMPILED TOP FUNCTIONS")
print("-" * 40)

for score, fname, fentry in scored[:5]:
    func = fm.getFunctionAt(fentry)
    if func is None:
        continue
    result = decomp.decompileFunction(func, 30, monitor)
    if result and result.decompileCompleted():
        code = result.getDecompiledFunction().getC()
        # Truncate to first 60 lines
        lines = code.split("\n")[:60]
        print("\n// === {} (score={}) @ {} ===".format(fname, score, fentry))
        for line in lines:
            print(line)
        if len(code.split("\n")) > 60:
            print("  // ... truncated ...")

decomp.dispose()

print("\n" + "=" * 60)
print("  ANALYSIS COMPLETE")
print("  Check functions with highest scores first.")
print("  Look for DeviceIoControl + IOCTL codes = kernel spoof")
print("  Look for Registry writes + SMBIOS strings = registry spoof")
print("=" * 60)

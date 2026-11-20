# Loader.exe - Static Analysis Report & Unpacking Guide

## Binary Info
- Size: 9,883,136 bytes (9.4 MB)  
- Type: PE32+ x86-64 native C++ (MSVC)
- Requires: Administrator privileges
- Packer: Custom (virtualized/mutated)

## PE Sections
| Section | VSize    | RawSize  | Flags | Purpose |
|---------|----------|----------|-------|---------|
| .text   | 0x1E6000 | 0        | R-X   | Code (empty on disk, filled at runtime) |
| .rdata  | 0x350000 | 0        | R--   | Read-only data (empty on disk) |
| .data   | 0x137000 | 0        | RW-   | Data (empty on disk) |
| .pdata  | 0x00D000 | 0        | R--   | Exception data (empty on disk) |
| .\;'    | 0x5DB000 | 0        | R-X   | Unpacker code (obfuscated, in .3xi on disk) |
| ._+>    | 0x002000 | 0x1E00   | RW-   | IAT (Import Address Table) |
| .3xi    | 0x96B000 | 0x96AA00 | R-X   | **Encrypted payload (9.4MB, entropy 7.96)** |
| .rsrc   | 0x001000 | 0x200    | R--   | Manifest (requireAdministrator) |

## Protection
- **Encryption**: AES-level (Shannon entropy 7.96/8.0)
- **Code virtualization**: Entry point uses junk opcodes, overlapping jumps
- **Anti-static**: All code sections rawsize=0, populated at runtime
- **NOT simple XOR** - confirmed by known-plaintext attack failure

## Capabilities Detected
- **GUI**: D3D11 + D3DX11 + ImGui (overlay/menu UI)
- **Network**: WinHTTP + urlmon (license check / download components)
- **Crypto**: BCrypt + CRYPT32 + WinVerifyTrust (license/integrity)
- **System**: NtQuerySystemInformation, PSAPI, IPHLPAPI
- **Hardware**: SETUPAPI (SetupDiOpenDevRegKey = device registry)
- **Admin**: Manifest requires elevation

## DLLs (37 total)
ntdll, KERNEL32, USER32, ADVAPI32, SETUPAPI, SHELL32, PSAPI, IPHLPAPI,
d3d11, d3dx11_43, D3DCOMPILER_43, dwmapi, IMM32, urlmon, WINHTTP,
WS2_32, WLDAP32, bcrypt, CRYPT32, WINTRUST, VERSION, WINMM, MPR,
SHLWAPI, MSVCP140, VCRUNTIME140, VCRUNTIME140_1, + CRT libs

## Key APIs
- `NtQuerySystemInformation` - system/hardware info query
- `SetupDiOpenDevRegKey` - device registry access (HWID read/write)
- `URLDownloadToFileA` - download files from URL
- `WinHttpReceiveResponse` - HTTP communication (license server?)
- `WinVerifyTrust` - binary signature verification
- `BCryptOpenAlgorithmProvider` - cryptographic operations
- `D3D11CreateDeviceAndSwapChain` - DirectX overlay (GUI)
- `QueryFullProcessImageNameW` - process detection (anti-cheat check?)
- `GetIpForwardTable` - network routing info

---

# UNPACKING GUIDE (Windows x64dbg)

## Step 1: Install Tools
- x64dbg: https://x64dbg.com
- Scylla (built into x64dbg)
- Ghidra: https://ghidra-sre.org

## Step 2: Load in x64dbg
1. Open x64dbg (x96dbg.exe -> x64)
2. File -> Open -> Loader.exe
3. It will break at ntdll entry - press F9 to continue to OEP

## Step 3: Find Original Entry Point (OEP)
Method A - Memory Breakpoint:
1. Go to Memory Map tab (Alt+M)
2. Find .text section (size 0x1E6000)
3. Right-click .text -> Set memory breakpoint (Access)
4. Press F9 (Run)
5. It will break when unpacker writes to .text
6. Keep pressing F9 until it breaks on EXECUTION in .text
7. That's the OEP (Original Entry Point)

Method B - API Breakpoint:
1. Set breakpoint on VirtualProtect (bp VirtualProtect)
2. Run - it will hit many times during unpack
3. After the last VirtualProtect call, .text will have code
4. Set memory breakpoint on .text execution
5. F9 -> breaks at OEP

## Step 4: Dump Process
1. At OEP, note the address (e.g., 0x140001000)
2. Plugins -> Scylla
3. In Scylla:
   - OEP should auto-fill (or enter it manually)
   - Click "IAT Autosearch"
   - Click "Get Imports"  
   - Verify imports look correct (no invalid entries)
   - Click "Dump" -> save as Loader_dump.exe
   - Click "Fix Dump" -> select Loader_dump.exe
   - This creates Loader_dump_SCY.exe

## Step 5: Analyze in Ghidra
1. Open Ghidra -> New Project -> Import Loader_dump_SCY.exe
2. Auto-analyze (accept defaults)
3. Run ghidra_find_spoof.py from Script Manager
4. Check top-scored functions for spoof logic

## Step 6: Alternative - Process Monitor
Instead of full RE, use Procmon to see what it does:
1. Run Process Monitor (Sysinternals)
2. Filter: Process Name = Loader.exe
3. Run Loader.exe
4. Check: Registry writes, File access, Network connections
5. This shows WHAT it spoofs without needing source code

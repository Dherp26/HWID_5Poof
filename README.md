# HWID Spoofer — EFI Pre-Boot + Kernel Post-Boot

A two-stage hardware ID spoofer that randomizes system identifiers before and after Windows boots.

## Architecture

### Stage 1: EFI Pre-Boot (`EFI-Spoofer/`)

A UEFI application that runs **before Windows loads**, modifying hardware identifiers in memory.

**What it spoofs:**

| Target | Method | Persistence |
|--------|--------|-------------|
| SMBIOS Type 0 (BIOS) | String replacement in memory tables | Until reboot |
| SMBIOS Type 1 (System) | Serial, UUID (v4 random), SKU | Until reboot |
| SMBIOS Type 2 (Baseboard) | Serial, product, manufacturer | Until reboot |
| SMBIOS Type 3 (Enclosure) | Serial, asset tag | Until reboot |
| SMBIOS Type 4 (Processor) | ProcessorID (8 bytes), serial | Until reboot |
| SMBIOS Type 17 (Memory) | Serial, part number, asset tag per DIMM | Until reboot |
| NIC MAC Address | EFI_SIMPLE_NETWORK_PROTOCOL StationAddress | Best-effort* |
| Disk Identity | EFI_DISK_INFO_PROTOCOL Identify buffer | Best-effort* |
| EFI Variables | SetVariable for MachineId, HardwareConfig | Until reboot |
| TPM Identity | TCG2 protocol hooks (manufacturer, EK, PCR values) | Until reboot |

\* Best-effort: Windows may re-read directly from hardware using its own drivers, overriding EFI-level changes.

**How it works:**
1. Boots from USB via UEFI Shell
2. Initializes xorshift64 RNG seeded from EFI timer
3. Locates SMBIOS entry point (memory scan, EFI config table, HOB list)
4. Patches all SMBIOS table strings and fields with random data
5. Enumerates NICs, sets random locally-administered MAC addresses
6. Enumerates disks, randomizes ATA/NVMe identity buffers
7. Overwrites known EFI variables with random values
8. Hooks TCG2 protocol to intercept TPM capability/command responses
9. Returns to UEFI Shell — type `exit` to boot Windows

### Stage 2: Kernel Driver (`Kernel/`)

A Windows kernel-mode driver (KMDF) that hooks IRP dispatch functions to intercept hardware identity queries **after** Windows boots.

**What it spoofs:**

| Target | Method |
|--------|--------|
| Disk Serials | IRP hook on disk.sys, partmgr, storport (SMART_RCV_DRIVE_DATA, STORAGE_QUERY_PROPERTY) |
| NIC MAC | IRP hook on NDIS miniport drivers |
| GPU Serial | IRP hook on nvlddmkm (NVIDIA) |
| Volume Serials | IRP hook on mountmgr, mountdev |
| SMBIOS (WMI) | Patches WmipSMBiosTablePhysicalAddress, ExpBootEnvironmentInformation |

## Building

### EFI Spoofer (Linux or Docker)

```bash
cd EFI-Spoofer

# Native Linux:
sudo apt install gcc cmake make gnu-efi binutils libc6-dev
mkdir build && cd build && cmake .. && make -j$(nproc)

# Docker (cross-compile from macOS/Windows):
docker build -t hwid-efi .
docker create --name tmp hwid-efi
docker cp tmp:/build/out/hwid.efi ./build/hwid.efi
docker rm tmp
```

Output: `hwid.efi` (PE32+ EFI Application x86-64)

### Kernel Driver (Windows with WDK)

Requires Visual Studio 2022 + Windows Driver Kit (WDK).

```
msbuild Kernel\Kernel.vcxproj /p:Configuration=Release /p:Platform=x64
```

Output: `Kernel.sys`

### CI/CD

GitHub Actions builds both components automatically on push to `main`. Artifacts are downloadable from the Actions tab.

## USB Setup

1. Format a USB drive as **FAT32** (GPT or MBR)
2. Create folder structure:
   ```
   USB_ROOT/
   ├── EFI/
   │   └── Boot/
   │       └── bootx64.efi    ← UEFI Shell
   └── hwid.efi               ← EFI Spoofer
   ```
3. Get `bootx64.efi` from the [EDK2 UEFI Shell release](https://github.com/tianocore/edk2/releases) (rename `Shell.efi` to `bootx64.efi`)

## Usage

### Pre-Boot (EFI)

1. Insert USB drive
2. Enter BIOS/UEFI settings (usually F2/F12/DEL at boot)
3. **Disable Secure Boot** (required for unsigned EFI apps)
4. Set USB as first boot device (or use boot menu)
5. System boots into UEFI Shell
6. Run the spoofer:
   ```
   fs0:\hwid.efi
   ```
   (if `fs0:` doesn't work, try `fs1:`, `fs2:`, etc.)
7. Wait for all phases to complete
8. Type `exit` to boot Windows normally

### Post-Boot (Kernel Driver)

> **Warning**: Loading unsigned kernel drivers requires test signing mode or a valid code signing certificate. Anti-cheat software (Vanguard, EAC, BattlEye) actively detects unsigned driver loading and IRP hooks.

1. Enable test signing: `bcdedit /set testsigning on` (reboot required)
2. Load driver via service manager or a manual loader
3. Driver hooks are active until unloaded or system reboot

## Limitations

- **Disk serials**: EFI-level spoofing is best-effort. Windows re-reads from hardware controllers using its own ATA/NVMe drivers. The kernel driver provides more reliable disk serial spoofing via IRP hooks.
- **NIC MAC**: Similar to disk — OS network drivers reinitialize NICs. Kernel driver hooks NDIS for persistent MAC spoofing.
- **GPU**: Cannot be spoofed at EFI level. Requires kernel driver hook on the GPU driver (nvlddmkm for NVIDIA).
- **TPM EK (Endorsement Key)**: The actual hardware key is burned into the TPM chip. EFI hooks can only modify what software reads back — if a program sends raw TPM commands bypassing the hooked protocol, it sees the real key.
- **Secure Boot**: Must be disabled to run the EFI spoofer (it is unsigned).

## Post-Boot Alternatives

If the kernel driver approach is too risky (e.g., anti-cheat detection), consider these alternatives for post-boot spoofing:

1. **Registry-based spoofing**: Modify `HKLM\SYSTEM\CurrentControlSet\Enum` entries and `HKLM\HARDWARE\DESCRIPTION` keys. Less thorough but no driver needed.
2. **WMI provider replacement**: Replace WMI provider DLLs to return spoofed data. Works for software that reads hardware info via WMI (Win32_BaseBoard, Win32_DiskDrive, etc.).
3. **Hypervisor-based**: Run Windows inside a thin hypervisor that intercepts hardware queries. More complex but harder to detect than IRP hooks.
4. **DSE bypass + manual mapping**: Bypass Driver Signature Enforcement and manually map the driver into kernel memory without a service entry. Reduces some detection surface.

## Project Structure

```
├── EFI-Spoofer/
│   ├── CMakeLists.txt          Build configuration
│   ├── Dockerfile              Docker cross-compile environment
│   ├── scripts/
│   │   ├── build.sh            One-command build
│   │   └── make_usb.sh         USB drive setup automation
│   └── src/
│       ├── main.c              Entry point (5 phases)
│       ├── general.h           Common includes
│       ├── utils.c/h           xorshift64 RNG, random generators
│       ├── finder.c/h          SMBIOS entry point discovery
│       ├── smbios.c/h          SMBIOS table navigation
│       ├── hob.c/h             HOB list traversal
│       ├── patch.c/h           SMBIOS table patching
│       ├── nic.c/h             NIC MAC spoofing
│       ├── disk.c/h            Disk identity spoofing
│       ├── efivar.c/h          EFI variable randomization
│       └── tpm.c/h             TPM identity spoofing
├── Kernel/
│   ├── Kernel.vcxproj          VS project for KMDF driver
│   ├── Kernel.inf              Driver INF file
│   ├── stdafx.h                Precompiled header + definitions
│   ├── main.c                  Driver entry + all hook logic
│   └── util.c/h                Pattern scanning, buffer ops
└── .github/
    └── workflows/
        └── build.yml           CI pipeline (EFI + Kernel + Package)
```

## License

For educational and authorized security research purposes only.

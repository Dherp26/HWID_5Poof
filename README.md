# HWID Spoofer — EFI Pre-Boot + Post-Boot Registry

A two-stage hardware ID spoofer for bypassing HWID bans. Works with **Secure Boot ON** and **TPM ON**.

## How It Works

### Stage 1: EFI Pre-Boot (`EFI-Spoofer/`)

A UEFI application that runs **before Windows loads**, modifying hardware identifiers in memory. Uses **PreLoader** (Microsoft-signed) to run with Secure Boot enabled.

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

\* Best-effort: Windows may re-read directly from hardware using its own drivers.

After spoofing, hwid.efi **automatically chainloads Windows Boot Manager** — no manual typing needed.

### Stage 2: PostBoot.exe (`PostBoot/`)

A standalone Windows console app (no driver needed) that spoofs registry-based identifiers. Run **once** as Administrator before installing your game.

**What it spoofs:**

| Target | Registry Key |
|--------|-------------|
| NIC MAC Address | NetworkAddress per adapter |
| MachineGuid | HKLM\SOFTWARE\Microsoft\Cryptography |
| HwProfileGuid | HKLM\SYSTEM\...\Hardware Profiles\0001 |
| ProductId | HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion |
| InstallDate | HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion |
| BuildGUID | HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion |
| SQMClient MachineId | HKLM\SOFTWARE\Microsoft\SQMClient |
| TPM AIKHash | HKLM\SYSTEM\...\Services\TPM\WMI |
| TPM OwnerAuth | HKLM\SOFTWARE\Microsoft\Tpm |
| TPM Spec | HKLM\SOFTWARE\Microsoft\Tpm |

### Stage 3: Kernel Driver (`Kernel/`) — Optional, Advanced

A Windows KMDF driver that hooks IRP dispatch for disk/NIC/GPU/volume spoofing. **Not recommended** — requires test signing mode which anti-cheat detects.

## Quick Start

### First Time Setup

1. **Format USB** as FAT32
2. **Download** the latest `hwid-spoofer-full` artifact from [GitHub Actions](../../actions)
3. **Copy** the `USB_Ready/` contents to USB root
4. **First boot from USB** — PreLoader will show "Failed to start loader":
   - Press **OK** → HashTool opens
   - Select **Enroll hash** → select **loader.efi** → confirm
   - Select **Exit** → reboot
   - This is **one-time only** — hash is saved in firmware
5. **Boot from USB again** (F12 → select USB):
   - hwid.efi runs automatically → spoofs all identifiers → boots Windows
6. **In Windows**, run **PostBoot.exe** as Administrator (right-click → Run as admin)
7. **Restart**, then install your game with a new account

### Every Time After

1. Boot from USB (F12 → select USB)
2. hwid.efi runs → spoofs → boots Windows automatically
3. Play your game

PostBoot.exe only needs to run **once** — registry changes are permanent. EFI spoof needs to run **every boot** — changes are in-memory only.

### Normal Gaming (Non-banned games)

Boot normally without USB — no EFI spoof needed for games that don't require it.

## USB Structure

```
USB_ROOT/
├── EFI/
│   └── Boot/
│       ├── bootx64.efi      ← PreLoader (Microsoft-signed)
│       ├── loader.efi        ← hwid.efi (signed, chainloads Windows)
│       └── HashTool.efi      ← Hash enrollment tool (first boot only)
├── hwid.efi                  ← Standalone copy (for manual use)
├── PostBoot.exe              ← Registry spoofer (run once in Windows)
└── check.bat                 ← Verification script (before/after comparison)
```

## BIOS Requirements

- **Secure Boot**: ON (Standard Mode with factory keys)
- **TPM**: ON (TPM 2.0)
- **Boot Mode**: UEFI (not Legacy/CSM)

The PreLoader is signed by Microsoft's UEFI CA, so it runs with Secure Boot in Standard Mode. On first USB boot, you enroll hwid.efi's hash via HashTool — this is stored in firmware permanently.

## Building

### EFI Spoofer (Linux or Docker)

```bash
cd EFI-Spoofer
mkdir build && cd build

# Native Linux:
sudo apt install gcc cmake make gnu-efi sbsigntool openssl binutils
cmake .. && make -j$(nproc)

# Docker (cross-compile from macOS/Windows):
docker run --rm --platform linux/amd64 \
  -v "$(pwd)/..:/src" -w /src/build \
  ubuntu:22.04 bash -c '
    apt-get update && apt-get install -y cmake gcc make gnu-efi sbsigntool openssl binutils
    cmake .. && make -j$(nproc)
  '
```

Output: `hwid.efi`

### Signing (for Secure Boot)

```bash
# Generate key pair (one-time)
openssl req -new -x509 -newkey rsa:2048 -keyout MOK.key -out MOK.crt \
  -nodes -days 3650 -subj "/CN=HWID Spoofer Signing Key/"
openssl x509 -in MOK.crt -out MOK.der -outform DER

# Sign EFI binary
sbsign --key MOK.key --cert MOK.crt --output hwid-signed.efi hwid.efi
```

### PostBoot.exe (Windows with MSVC)

```
cl.exe /Fe:PostBoot.exe /O2 /W3 PostBoot\spoof.c advapi32.lib user32.lib
```

### Kernel Driver (Windows with WDK)

Requires Visual Studio 2022 + Windows Driver Kit (WDK).

```
msbuild Kernel\Kernel.vcxproj /p:Configuration=Release /p:Platform=x64 /p:SignMode=Off
```

### CI/CD

GitHub Actions builds all components on push to `main`:
- EFI spoofer (Docker cross-compile)
- PostBoot.exe (MSVC on Windows)
- Kernel driver (WDK on Windows)
- Full package with USB_Ready folder

## Verification

Run `check.bat` in Windows **before and after** spoofing to compare values:

```
PostBoot\check.bat
```

Checks: SMBIOS (BIOS, System, Baseboard, Enclosure, CPU, Memory), NIC MAC, Disk serials, GPU, MachineGuid, HwProfileGuid, ProductId, InstallDate, BuildGUID, SQMClient, TPM registry.

## Limitations

- **Disk serials**: EFI-level is best-effort. Windows may re-read from hardware controllers. Kernel driver provides reliable IRP-hook-based disk serial spoofing.
- **NIC MAC**: OS network drivers reinitialize NICs. PostBoot.exe handles registry-level MAC spoofing.
- **GPU**: Cannot be spoofed at EFI level. Requires kernel driver hook on GPU driver.
- **TPM hardware key**: The actual endorsement key is burned into TPM chip. PostBoot.exe spoofs registry-level TPM identifiers.
- **EFI spoof is per-boot**: Must boot from USB every time — changes are in-memory only and lost on reboot.

## Project Structure

```
├── EFI-Spoofer/
│   ├── CMakeLists.txt          Build configuration
│   ├── Dockerfile              Docker cross-compile environment
│   ├── scripts/
│   │   ├── build.sh            One-command build
│   │   ├── make_usb.sh         USB drive setup automation
│   │   └── sign_efi.sh         EFI signing for Secure Boot
│   └── src/
│       ├── main.c              Entry point + Windows chainloader
│       ├── general.h           Common includes
│       ├── utils.c/h           xorshift64 RNG, random generators
│       ├── finder.c/h          SMBIOS entry point discovery
│       ├── smbios.c/h          SMBIOS table navigation
│       ├── hob.c/h             HOB list traversal
│       ├── patch.c/h           SMBIOS table patching
│       ├── nic.c/h             NIC MAC spoofing
│       ├── disk.c/h            Disk identity spoofing
│       ├── efivar.c/h          EFI variable randomization
│       └── tpm.c/h             TPM identity spoofing (disabled)
├── PostBoot/
│   ├── spoof.c                 Registry-based spoofer (standalone exe)
│   └── check.bat               HWID verification script
├── Kernel/
│   ├── Kernel.vcxproj          VS project for KMDF driver
│   ├── Kernel.inf              Driver INF file
│   ├── main.c                  Driver entry + all hook logic
│   └── util.c/h                Pattern scanning, buffer ops
└── .github/
    └── workflows/
        └── build.yml           CI pipeline (EFI + PostBoot + Kernel)
```

## License

For educational and authorized security research purposes only.

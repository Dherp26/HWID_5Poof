#!/bin/bash
# Copy HWID Spoofer (EFI + Kernel Driver) to USB
# Usage: ./copy-to-usb.sh /Volumes/YOUR_USB_NAME

USB="$1"
if [ -z "$USB" ] || [ ! -d "$USB" ]; then
    echo "Usage: ./copy-to-usb.sh /Volumes/YOUR_USB_NAME"
    echo ""
    echo "Available volumes:"
    ls /Volumes/
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
BUILD_DIR="$REPO_DIR/Kernel-Driver"
DL_DIR="$HOME/Downloads/hwid-kernel-driver"

echo "=== HWID Spoofer — Full Package USB Setup ==="
echo ""

mkdir -p "$USB/EFI/BOOT"
mkdir -p "$USB/tools"

# ====== EFI Files ======
echo "--- EFI Boot Chain ---"

if [ -f "$SCRIPT_DIR/PreLoader.efi" ]; then
    cp "$SCRIPT_DIR/PreLoader.efi" "$USB/EFI/BOOT/BOOTX64.EFI"
    echo "[DONE] BOOTX64.EFI (PreLoader)"
fi

# Loader (boot app that loads hwid_rt.efi then chains Windows)
for src in "$SCRIPT_DIR/loader.efi" "$SCRIPT_DIR/hwid.efi"; do
    if [ -f "$src" ]; then
        cp "$src" "$USB/EFI/BOOT/loader.efi"
        echo "[DONE] loader.efi"
        break
    fi
done

# Runtime driver (EFI subsystem 12 — stays resident)
for src in "$SCRIPT_DIR/hwid_rt.efi" "$SCRIPT_DIR/hwid_rt_signed.efi"; do
    if [ -f "$src" ]; then
        cp "$src" "$USB/EFI/BOOT/hwid_rt.efi"
        echo "[DONE] hwid_rt.efi (EFI runtime driver)"
        break
    fi
done

if [ -f "$SCRIPT_DIR/HashTool.efi" ]; then
    cp "$SCRIPT_DIR/HashTool.efi" "$USB/EFI/BOOT/HashTool.efi"
    echo "[DONE] HashTool.efi"
fi

# ====== Kernel Driver (.sys) ======
echo ""
echo "--- Kernel Driver (Phase 8) ---"

SYS_FOUND=0
for src in "$DL_DIR/hwid_spoofer.sys" "$BUILD_DIR/build/hwid_spoofer.sys" "$BUILD_DIR/release/hwid_spoofer.sys"; do
    if [ -f "$src" ]; then
        cp "$src" "$USB/EFI/BOOT/hwid_spoofer.sys"
        echo "[DONE] hwid_spoofer.sys (kernel driver v3 — $(stat -f%z "$src") bytes)"
        SYS_FOUND=1
        break
    fi
done

if [ $SYS_FOUND -eq 0 ]; then
    echo "[SKIP] hwid_spoofer.sys not found"
    echo "       Download from GitHub Actions artifacts or build with build.cmd"
fi

# ====== Windows Tools (BYOVD boot driver loading from Windows) ======
echo ""
echo "--- Windows Tools (v5 Boot Driver) ---"

for tool in mapper.exe launcher.exe; do
    for src in "$DL_DIR/$tool" "$BUILD_DIR/build/$tool" "$BUILD_DIR/release/$tool"; do
        if [ -f "$src" ]; then
            cp "$src" "$USB/tools/$tool"
            echo "[DONE] tools/$tool"
            break
        fi
    done
done

# BYOVD drivers (rtkiow10x64.sys from captured, or iqvw64e.sys)
CAPTURED_DIR="$HOME/Downloads/captured"
for vuln in rtkiow10x64.sys iqvw64e.sys sawaf64e.sys; do
    for src in "$BUILD_DIR/build/$vuln" "$CAPTURED_DIR/$vuln" "$DL_DIR/$vuln"; do
        if [ -f "$src" ]; then
            cp "$src" "$USB/tools/$vuln"
            echo "[DONE] tools/$vuln (BYOVD driver — $(stat -f%z "$src") bytes)"
            break
        fi
    done
done

# BYOVD driver from repo drivers/ folder
if [ -f "$BUILD_DIR/drivers/rtkiow10x64.sys" ]; then
    cp "$BUILD_DIR/drivers/rtkiow10x64.sys" "$USB/tools/rtkiow10x64.sys"
    echo "[DONE] tools/rtkiow10x64.sys (from repo drivers/)"
fi

for bat in CHECK-HWID.bat INSTALL.bat UNINSTALL.bat RESET.bat LOAD.bat LAUNCH.bat; do
    for src in "$DL_DIR/$bat" "$BUILD_DIR/$bat" "$SCRIPT_DIR/$bat"; do
        if [ -f "$src" ]; then
            cp "$src" "$USB/tools/$bat"
            echo "[DONE] tools/$bat"
            break
        fi
    done
done

# Capture tools
echo ""
echo "--- Capture Tools ---"
TOOLS_DIR="$REPO_DIR/tools"
for script in capture-urls.bat capture-urls.ps1 _tcp_monitor.bat; do
    if [ -f "$TOOLS_DIR/$script" ]; then
        cp "$TOOLS_DIR/$script" "$USB/tools/$script"
        echo "[DONE] tools/$script"
    fi
done

# ====== Summary ======
echo ""
echo "=== USB Contents ==="
echo ""
echo "EFI/BOOT/:"
ls -lh "$USB/EFI/BOOT/" 2>/dev/null
echo ""
echo "tools/:"
ls -lh "$USB/tools/" 2>/dev/null
echo ""
echo "=== USB STRUCTURE ==="
echo "  EFI/BOOT/BOOTX64.EFI   — PreLoader (Microsoft-signed)"
echo "  EFI/BOOT/loader.efi    — Boot app (loads hwid_rt.efi)"
echo "  EFI/BOOT/hwid_rt.efi   — EFI runtime driver (Phase 1-9)"
echo "  EFI/BOOT/hwid_spoofer.sys — Kernel driver (Phase 8 auto-load)"
echo "  EFI/BOOT/HashTool.efi  — Hash enrollment tool"
echo "  tools/launcher.exe     — Windows BYOVD launcher (alternative)"
echo "  tools/mapper.exe       — Manual BYOVD mapper"
echo ""
echo "=== BOOT FLOW ==="
echo "  BIOS → PreLoader → loader.efi → hwid_rt.efi (EFI spoof)"
echo "                                    ↳ loads hwid_spoofer.sys"
echo "                                    ↳ hooks ExitBootServices"
echo "                    → bootmgfw.efi → Windows"
echo "                                    ↳ kernel driver injected"
echo "                                    ↳ TPM PCR7 + SMBIOS + disk hooked"
echo ""
echo "=== READY ==="

#!/bin/bash
set -e

if [ -z "$1" ]; then
    echo "Usage: $0 <usb-mount-point> [efi-shell-path]"
    echo "Example: $0 /mnt/usb ./Shell.efi"
    exit 1
fi

USB_MOUNT="$1"
SHELL_EFI="${2:-}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BUILD_DIR="$(dirname "$SCRIPT_DIR")/build"

if [ ! -f "$BUILD_DIR/hwid.efi" ]; then
    echo "[-] hwid.efi not found. Run build.sh first."
    exit 1
fi

echo "[*] Setting up USB at $USB_MOUNT..."

mkdir -p "$USB_MOUNT/EFI/Boot"
cp "$BUILD_DIR/hwid.efi" "$USB_MOUNT/"

if [ -n "$SHELL_EFI" ] && [ -f "$SHELL_EFI" ]; then
    cp "$SHELL_EFI" "$USB_MOUNT/EFI/Boot/bootx64.efi"
    echo "[+] Copied UEFI Shell as bootx64.efi"
else
    echo "[!] No UEFI Shell provided. Download from tianocore/edk2 releases"
    echo "    and place Shell.efi as EFI/Boot/bootx64.efi on the USB"
fi

echo "[+] USB structure:"
find "$USB_MOUNT" -type f | sort
echo "[+] Done. Boot from USB, then run: hwid.efi"

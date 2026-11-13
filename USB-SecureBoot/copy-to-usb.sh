#!/bin/bash
# Copy SecureBoot spoofer files to USB drive on macOS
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

echo "=== Copying to $USB ==="
mkdir -p "$USB/EFI/BOOT"

cp "$SCRIPT_DIR/EFI/BOOT/BOOTX64.EFI" "$USB/EFI/BOOT/BOOTX64.EFI"
echo "[DONE] BOOTX64.EFI (shim)"

cp "$SCRIPT_DIR/EFI/BOOT/grubx64.efi" "$USB/EFI/BOOT/grubx64.efi"
echo "[DONE] grubx64.efi (HWID spoofer)"

cp "$SCRIPT_DIR/EFI/BOOT/mmx64.efi" "$USB/EFI/BOOT/mmx64.efi"
echo "[DONE] mmx64.efi (MokManager)"

cp "$SCRIPT_DIR/MOK.der" "$USB/MOK.der"
echo "[DONE] MOK.der (certificate)"

echo ""
echo "=== Verification ==="
ls -lh "$USB/EFI/BOOT/"
ls -lh "$USB/MOK.der"
echo ""
echo "=== Ready! ==="

#!/bin/bash
# Copy HWID Spoofer to USB (PreLoader + HashTool)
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

# Check required files
for f in PreLoader.efi HashTool.efi hwid.efi; do
    if [ ! -f "$SCRIPT_DIR/$f" ]; then
        echo "[ERROR] $f not found in $SCRIPT_DIR"
        echo "        Download it first."
        exit 1
    fi
done

echo "=== Copying to $USB ==="
mkdir -p "$USB/EFI/BOOT"

cp "$SCRIPT_DIR/PreLoader.efi" "$USB/EFI/BOOT/BOOTX64.EFI"
echo "[DONE] BOOTX64.EFI (PreLoader)"

cp "$SCRIPT_DIR/hwid.efi" "$USB/EFI/BOOT/loader.efi"
echo "[DONE] loader.efi (HWID Spoofer v8.0)"

cp "$SCRIPT_DIR/HashTool.efi" "$USB/EFI/BOOT/HashTool.efi"
echo "[DONE] HashTool.efi"

echo ""
echo "=== USB Contents ==="
ls -lh "$USB/EFI/BOOT/"
echo ""
echo "=== Ready! ==="
echo "First boot: enroll hash via HashTool"
echo "After that: boot from USB -> spoof -> play"
echo "Unplug USB + restart = normal Windows (no trace)"

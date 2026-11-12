#!/bin/bash
# Signs hwid.efi so it runs with Secure Boot enabled
# Run on Linux/WSL/macOS with sbsigntools + openssl

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BUILD_DIR="$SCRIPT_DIR/../build"
KEYS_DIR="$BUILD_DIR/keys"
EFI_IN="$BUILD_DIR/hwid.efi"
EFI_OUT="$BUILD_DIR/hwid-signed.efi"

if [ ! -f "$EFI_IN" ]; then
    echo "[ERROR] hwid.efi not found at $EFI_IN"
    echo "        Build first: cd build && cmake .. && make"
    exit 1
fi

command -v sbsign >/dev/null 2>&1 || {
    echo "[INFO] Installing sbsigntools..."
    if command -v apt-get >/dev/null 2>&1; then
        sudo apt-get install -y sbsigntool
    elif command -v brew >/dev/null 2>&1; then
        brew install sbsigntool
    else
        echo "[ERROR] Install sbsigntool manually"
        exit 1
    fi
}

mkdir -p "$KEYS_DIR"

if [ ! -f "$KEYS_DIR/MOK.key" ]; then
    echo "[INFO] Generating signing key..."
    openssl req -new -x509 -newkey rsa:2048 \
        -keyout "$KEYS_DIR/MOK.key" \
        -out "$KEYS_DIR/MOK.crt" \
        -nodes -days 3650 \
        -subj "/CN=EFI Spoofer Signing Key/"

    openssl x509 -in "$KEYS_DIR/MOK.crt" -out "$KEYS_DIR/MOK.der" -outform DER
    echo "[DONE] Key generated"
else
    echo "[INFO] Using existing key"
fi

echo "[INFO] Signing hwid.efi..."
sbsign --key "$KEYS_DIR/MOK.key" --cert "$KEYS_DIR/MOK.crt" \
    --output "$EFI_OUT" "$EFI_IN"

echo ""
echo "  ========================================"
echo "       SIGNING COMPLETE"
echo "  ----------------------------------------"
echo "  Signed EFI : $EFI_OUT"
echo "  Certificate: $KEYS_DIR/MOK.der"
echo "  ========================================"
echo ""
echo "  NEXT STEPS:"
echo "  1. Copy hwid-signed.efi to USB (rename to hwid.efi)"
echo "  2. Copy MOK.der to USB"
echo "  3. In BIOS (Lenovo):"
echo "     Security -> Secure Boot -> ON"
echo "     Key Management -> db -> Enroll from file"
echo "     Select MOK.der from USB"
echo "     Save & Exit"
echo "  4. Now hwid.efi runs WITH Secure Boot ON"
echo ""

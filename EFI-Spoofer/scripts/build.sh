#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"

echo "[*] Building EFI HWID Spoofer..."

mkdir -p "$PROJECT_ROOT/build"
cd "$PROJECT_ROOT/build"
cmake -DCMAKE_EXPORT_COMPILE_COMMANDS=1 ..
make -j$(nproc)

if [ -f "hwid.efi" ]; then
    echo "[+] Build successful: $(pwd)/hwid.efi"
    echo "[*] Size: $(stat -c%s hwid.efi 2>/dev/null || stat -f%z hwid.efi) bytes"
else
    echo "[-] Build failed!"
    exit 1
fi

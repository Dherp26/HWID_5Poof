@echo -off
echo ========================================
echo   HWID Firmware Spoofer (AMIDEEFIx64)
echo   Permanent SMBIOS NVRAM Write
echo ========================================
echo.

echo == Type 1: System Information ==
AMIDEEFIx64.efi /SS "PF9SROZQ"
AMIDEEFIx64.efi /SU "81134876-8B25-4386-BF53-BE5BA40F8267"
AMIDEEFIx64.efi /SK "LENOVO_MT_"
echo [DONE] System serial, UUID, SKU
echo.

echo == Type 2: Baseboard Information ==
AMIDEEFIx64.efi /BS "L1YE0WFNM4"
echo [DONE] Baseboard serial
echo.

echo == Type 3: Chassis/Enclosure ==
AMIDEEFIx64.efi /CS "PB2PBK96"
AMIDEEFIx64.efi /CA "ATYV5TGO"
echo [DONE] Chassis serial, asset tag
echo.

echo == Type 4: Processor ==
AMIDEEFIx64.efi /PSN "CPUX0UNW"
echo [DONE] Processor serial
echo.

echo == Type 17: Memory DIMM 0 ==
AMIDEEFIx64.efi /MSSN "290D9B22" /DIMM 0
AMIDEEFIx64.efi /MSPN "CMSX21GX4M1A3690" /DIMM 0
echo [DONE] DIMM 0 serial, part number
echo.

echo == Type 17: Memory DIMM 1 ==
AMIDEEFIx64.efi /MSSN "63F4002E" /DIMM 1
AMIDEEFIx64.efi /MSPN "CMSX50GX4M2A5041" /DIMM 1
echo [DONE] DIMM 1 serial, part number
echo.

echo ========================================
echo   ALL SMBIOS FIELDS WRITTEN TO NVRAM
echo ========================================
echo   System Serial  : PF9SROZQ
echo   System UUID    : 81134876-8B25-4386-BF53-BE5BA40F8267
echo   Board Serial   : L1YE0WFNM4
echo   Chassis Serial : PB2PBK96
echo ========================================
echo   Changes are PERMANENT (firmware level)
echo   Reboot to apply. Secure Boot stays ON.
echo ========================================
echo.
echo Press any key to reboot...
pause
reset

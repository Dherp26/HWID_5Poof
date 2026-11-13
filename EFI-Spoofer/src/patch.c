#include "general.h"
#include "patch.h"
#include "smbios.h"
#include "utils.h"

static void WriteSerial(SMBIOS_STRUCTURE_POINTER table, SMBIOS_STRING *field,
                        const char *serial)
{
    if (field && *field)
        EditString(table, field, serial);
}

static void PatchType0(SMBIOS_STRUCTURE_TABLE *entry, RNG_STATE *rng)
{
    SMBIOS_STRUCTURE_POINTER tbl = FindTableByType(entry, SMBIOS_TYPE_BIOS_INFORMATION, 0);
    Print(L"[WORK] Type0 (BIOS Information)...\n");

    if (!tbl.Type0)
    {
        Print(L"[SKIP] Type0 not found\n");
        return;
    }

    Print(L"[KEEP] Vendor, BiosVersion, ReleaseDate unchanged\n");
}

static void PatchType1(SMBIOS_STRUCTURE_TABLE *entry, RNG_STATE *rng)
{
    SMBIOS_STRUCTURE_POINTER tbl = FindTableByType(entry, SMBIOS_TYPE_SYSTEM_INFORMATION, 0);
    Print(L"[WORK] Type1 (System Information)...\n");

    if (!tbl.Type1)
    {
        Print(L"[SKIP] Type1 not found\n");
        return;
    }

    // Lenovo system serial format: "PF" + 2 alphanum + 4 digits (8 chars)
    // or similar 8-10 char patterns
    char serial[16];
    static const char prefixes[][3] = {"PF", "MP", "PC", "MJ", "PG", "R9"};
    int px = RngNext(rng) % 6;
    char mid[3];
    RandomAlphaNum(rng, mid, 2);
    char tail[5];
    RandomDigits(rng, tail, 4);
    int n = 0;
    serial[n++] = prefixes[px][0];
    serial[n++] = prefixes[px][1];
    serial[n++] = mid[0];
    serial[n++] = mid[1];
    serial[n++] = tail[0];
    serial[n++] = tail[1];
    serial[n++] = tail[2];
    serial[n++] = tail[3];
    serial[n] = '\0';
    WriteSerial(tbl, &tbl.Type1->SerialNumber, serial);

    // UUID: generate valid v4 UUID
    RandomBytes(rng, (UINT8 *)&tbl.Type1->Uuid, sizeof(EFI_GUID));
    UINT8 *uuid = (UINT8 *)&tbl.Type1->Uuid;
    uuid[6] = (uuid[6] & 0x0F) | 0x40;
    uuid[8] = (uuid[8] & 0x3F) | 0x80;

    Print(L"[DONE] Type1: Serial=%a, UUID=spoofed\n", serial);
    Print(L"[KEEP] Manufacturer, ProductName, Version unchanged\n");
}

static void PatchType2(SMBIOS_STRUCTURE_TABLE *entry, RNG_STATE *rng)
{
    SMBIOS_STRUCTURE_POINTER tbl = FindTableByType(entry, SMBIOS_TYPE_BASEBOARD_INFORMATION, 0);
    Print(L"[WORK] Type2 (Baseboard Information)...\n");

    if (!tbl.Type2)
    {
        Print(L"[SKIP] Type2 not found\n");
        return;
    }

    // Lenovo baseboard serial format: "L1HF" + 6-8 alphanumeric
    char serial[16];
    static const char bprefixes[][5] = {"L1HF", "L1KF", "L2HF", "NB3A", "W1KS"};
    int bx = RngNext(rng) % 5;
    char btail[9];
    RandomAlphaNum(rng, btail, 8);
    int n = 0;
    for (int j = 0; bprefixes[bx][j]; j++)
        serial[n++] = bprefixes[bx][j];
    for (int j = 0; j < 6; j++)
        serial[n++] = btail[j];
    serial[n] = '\0';

    WriteSerial(tbl, &tbl.Type2->SerialNumber, serial);

    Print(L"[DONE] Type2: Serial=%a\n", serial);
    Print(L"[KEEP] Manufacturer, ProductName unchanged\n");
}

static void PatchType3(SMBIOS_STRUCTURE_TABLE *entry, RNG_STATE *rng)
{
    SMBIOS_STRUCTURE_POINTER tbl = FindTableByType(entry, SMBIOS_TYPE_SYSTEM_ENCLOSURE, 0);
    Print(L"[WORK] Type3 (System Enclosure)...\n");

    if (!tbl.Type3)
    {
        Print(L"[SKIP] Type3 not found\n");
        return;
    }

    // Chassis serial: same format as system serial
    char serial[16];
    static const char cpfx[][3] = {"PF", "MP", "PC", "MJ", "PG"};
    int cx = RngNext(rng) % 5;
    char cm[3], ct[5];
    RandomAlphaNum(rng, cm, 2);
    RandomDigits(rng, ct, 4);
    int n = 0;
    serial[n++] = cpfx[cx][0];
    serial[n++] = cpfx[cx][1];
    serial[n++] = cm[0];
    serial[n++] = cm[1];
    serial[n++] = ct[0];
    serial[n++] = ct[1];
    serial[n++] = ct[2];
    serial[n++] = ct[3];
    serial[n] = '\0';
    WriteSerial(tbl, &tbl.Type3->SerialNumber, serial);

    // Asset tag: keep or set to common value
    Print(L"[DONE] Type3: Serial=%a\n", serial);
    Print(L"[KEEP] Manufacturer, AssetTag unchanged\n");
}

static void PatchType4(SMBIOS_STRUCTURE_TABLE *entry, RNG_STATE *rng)
{
    UINTN count = 0;
    for (UINTN i = 0; i < 16; i++)
    {
        SMBIOS_STRUCTURE_POINTER tbl = FindTableByType(entry, SMBIOS_TYPE_PROCESSOR_INFORMATION, i);
        if (!tbl.Raw)
            break;

        if (i == 0)
            Print(L"[WORK] Type4 (Processor Information)...\n");

        UINT8 *raw = tbl.Raw;
        UINTN hdrLen = tbl.Hdr->Length;

        // Randomize ProcessorId low bits (keep family/model, change stepping + serial portion)
        if (hdrLen >= 0x10)
        {
            UINT8 *procId = raw + 0x08;
            // Keep EAX (CPUID signature) bytes [0-3], randomize ECX/EDX feature bits [4-7]
            // Only change the serial-like portion, not the CPU family identifier
            procId[4] = (UINT8)(RngNext(rng) & 0xFF);
            procId[5] = (UINT8)(RngNext(rng) & 0xFF);
            procId[6] = (procId[6] & 0xF0) | (UINT8)(RngNext(rng) & 0x0F);
        }

        // Serial number field - often "To Be Filled By O.E.M." or empty on laptops
        // Leave it unchanged

        count++;
    }

    if (count > 0)
        Print(L"[DONE] Type4: %d processor(s), ID partially randomized\n", count);
    else
        Print(L"[SKIP] Type4 not found\n");
}

static void PatchType17(SMBIOS_STRUCTURE_TABLE *entry, RNG_STATE *rng)
{
    UINTN count = 0;
    for (UINTN i = 0; i < 64; i++)
    {
        SMBIOS_STRUCTURE_POINTER tbl = FindTableByType(entry, SMBIOS_TYPE_MEMORY_DEVICE, i);
        if (!tbl.Raw)
            break;

        if (i == 0)
            Print(L"[WORK] Type17 (Memory Device)...\n");

        UINT8 *raw = tbl.Raw;
        UINTN hdrLen = tbl.Hdr->Length;

        // Memory serial: 8 hex chars (realistic format)
        if (hdrLen >= 0x1C)
        {
            SMBIOS_STRING *serialField = (SMBIOS_STRING *)(raw + 0x18);
            if (*serialField)
            {
                char memSerial[16];
                RandomUpperHex(rng, memSerial, 8);
                EditString(tbl, serialField, memSerial);
            }
        }

        // Part number: keep unchanged (Samsung, SK Hynix, etc. part numbers are not unique identifiers)

        count++;
    }

    if (count > 0)
        Print(L"[DONE] Type17: %d DIMM serial(s) spoofed (part numbers kept)\n", count);
    else
        Print(L"[SKIP] Type17 not found\n");
}

void PatchAll(SMBIOS_STRUCTURE_TABLE *entry, RNG_STATE *rng)
{
    Print(L"\n");

    PatchType0(entry, rng);
    PatchType1(entry, rng);
    PatchType2(entry, rng);
    PatchType3(entry, rng);
    PatchType4(entry, rng);
    PatchType17(entry, rng);

    Print(L"\n[INFO] Smart spoof: only serials/UUID changed, brand/model preserved\n");
}

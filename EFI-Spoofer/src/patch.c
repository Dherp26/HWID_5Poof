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

/* Generate a Lenovo-style system serial: 2 uppercase letters + 6 alphanumeric
   e.g. "PF3A1B2C", "MP1D4E5F" */
static void GenSystemSerial(RNG_STATE *rng, char *buf, int len)
{
    static const char prefixes[][3] = {
        "PF", "MP", "PC", "MJ", "LR", "PG", "R9", "S4"
    };
    int pidx = RandomRange(rng, 0, 7);

    if (len < 8) {
        RandomAlphaNum(rng, buf, len);
        return;
    }

    buf[0] = prefixes[pidx][0];
    buf[1] = prefixes[pidx][1];

    for (int i = 2; i < len && i < 10; i++) {
        int v = RandomRange(rng, 0, 35);
        buf[i] = (v < 10) ? ('0' + v) : ('A' + v - 10);
    }
    if (len <= 10)
        buf[len] = '\0';
}

/* Generate a baseboard serial: "L1HF" + 3 digits + 2 uppercase
   e.g. "L1HF42YAM" */
static void GenBoardSerial(RNG_STATE *rng, char *buf, int len)
{
    static const char prefixes[][5] = {
        "L1HF", "W1KS", "N2PJ", "J3RC", "K1MN", "M2LG"
    };
    int pidx = RandomRange(rng, 0, 5);

    if (len < 8) {
        RandomAlphaNum(rng, buf, len);
        return;
    }

    int plen = 4;
    for (int i = 0; i < plen && i < len; i++)
        buf[i] = prefixes[pidx][i];

    for (int i = plen; i < len && i < plen + 3; i++)
        buf[i] = '0' + RandomRange(rng, 0, 9);

    for (int i = plen + 3; i < len; i++)
        buf[i] = 'A' + RandomRange(rng, 0, 25);

    if (len < 256) buf[len] = '\0';
}

/* Generate a BIOS version string like "J2CN42WW" (Lenovo style) */
static void GenBiosVersion(RNG_STATE *rng, char *buf, int len)
{
    if (len < 8) {
        RandomAlphaNum(rng, buf, len);
        return;
    }

    buf[0] = 'A' + RandomRange(rng, 0, 25);
    buf[1] = '0' + RandomRange(rng, 0, 9);
    buf[2] = 'A' + RandomRange(rng, 0, 25);
    buf[3] = 'A' + RandomRange(rng, 0, 25);
    buf[4] = '0' + RandomRange(rng, 1, 9);
    buf[5] = '0' + RandomRange(rng, 0, 9);
    buf[6] = 'W';
    buf[7] = 'W';
    for (int i = 8; i < len; i++)
        buf[i] = ' ';
    if (len < 256) buf[len] = '\0';
}

static UINTN FieldLen(SMBIOS_STRUCTURE_POINTER tbl, SMBIOS_STRING *field)
{
    if (!field || !*field) return 0;
    UINT8 idx = 1;
    char *astr = (char *)(tbl.Raw + tbl.Hdr->Length);
    while (idx != *field) {
        if (*astr) idx++;
        while (*astr) astr++;
        astr++;
        if (*astr == 0) return 0;
    }
    UINTN len = 0;
    while (astr[len]) len++;
    return len;
}

static void PatchType0(UINT64 tableAddr, RNG_STATE *rng)
{
    SMBIOS_STRUCTURE_POINTER tbl = FindTableByTypeAddr(tableAddr, SMBIOS_TYPE_BIOS_INFORMATION, 0);
    Print(L"[WORK] Type0 (BIOS Information)...\n");

    if (!tbl.Type0) {
        Print(L"[SKIP] Type0 not found\n");
        return;
    }

    UINTN verLen = FieldLen(tbl, &tbl.Type0->BiosVersion);
    if (verLen > 0) {
        char biosVer[32];
        GenBiosVersion(rng, biosVer, (int)(verLen < 31 ? verLen : 31));
        WriteSerial(tbl, &tbl.Type0->BiosVersion, biosVer);
        Print(L"[DONE] Type0: BiosVersion → realistic format\n");
    }
}

static void PatchType1(UINT64 tableAddr, RNG_STATE *rng)
{
    SMBIOS_STRUCTURE_POINTER tbl = FindTableByTypeAddr(tableAddr, SMBIOS_TYPE_SYSTEM_INFORMATION, 0);
    Print(L"[WORK] Type1 (System Information)...\n");

    if (!tbl.Type1) {
        Print(L"[SKIP] Type1 not found\n");
        return;
    }

    /* Serial number — realistic Lenovo format */
    UINTN serialLen = FieldLen(tbl, &tbl.Type1->SerialNumber);
    if (serialLen > 0) {
        char serial[32];
        GenSystemSerial(rng, serial, (int)(serialLen < 31 ? serialLen : 31));
        WriteSerial(tbl, &tbl.Type1->SerialNumber, serial);
    }

    /* UUID — random v4 (this is fine, every system has unique UUID) */
    RandomBytes(rng, (UINT8 *)&tbl.Type1->Uuid, sizeof(EFI_GUID));
    UINT8 *uuid = (UINT8 *)&tbl.Type1->Uuid;
    uuid[6] = (uuid[6] & 0x0F) | 0x40;
    uuid[8] = (uuid[8] & 0x3F) | 0x80;

    /* Manufacturer & ProductName — KEEP ORIGINAL (never randomize) */
    Print(L"[DONE] Type1: Serial + UUID randomized, Manufacturer/Product KEPT\n");
}

static void PatchType2(UINT64 tableAddr, RNG_STATE *rng)
{
    SMBIOS_STRUCTURE_POINTER tbl = FindTableByTypeAddr(tableAddr, SMBIOS_TYPE_BASEBOARD_INFORMATION, 0);
    Print(L"[WORK] Type2 (Baseboard Information)...\n");

    if (!tbl.Type2) {
        Print(L"[SKIP] Type2 not found\n");
        return;
    }

    /* Serial number — realistic baseboard format */
    UINTN serialLen = FieldLen(tbl, &tbl.Type2->SerialNumber);
    if (serialLen > 0) {
        char serial[32];
        GenBoardSerial(rng, serial, (int)(serialLen < 31 ? serialLen : 31));
        WriteSerial(tbl, &tbl.Type2->SerialNumber, serial);
    }

    /* Manufacturer & ProductName — KEEP ORIGINAL */
    Print(L"[DONE] Type2: Serial randomized, Manufacturer/Product kept\n");
}

static void PatchType3(UINT64 tableAddr, RNG_STATE *rng)
{
    SMBIOS_STRUCTURE_POINTER tbl = FindTableByTypeAddr(tableAddr, SMBIOS_TYPE_SYSTEM_ENCLOSURE, 0);
    Print(L"[WORK] Type3 (System Enclosure)...\n");

    if (!tbl.Type3) {
        Print(L"[SKIP] Type3 not found\n");
        return;
    }

    /* Serial — same format as system serial (Lenovo reuses it) */
    UINTN serialLen = FieldLen(tbl, &tbl.Type3->SerialNumber);
    if (serialLen > 0) {
        char serial[32];
        GenSystemSerial(rng, serial, (int)(serialLen < 31 ? serialLen : 31));
        WriteSerial(tbl, &tbl.Type3->SerialNumber, serial);
    }

    /* Manufacturer — KEEP ORIGINAL */
    Print(L"[DONE] Type3: Serial randomized, Manufacturer kept\n");
}

static void PatchType4(UINT64 tableAddr, RNG_STATE *rng)
{
    UINTN count = 0;
    for (UINTN i = 0; i < 16; i++) {
        SMBIOS_STRUCTURE_POINTER tbl = FindTableByTypeAddr(tableAddr, SMBIOS_TYPE_PROCESSOR_INFORMATION, i);
        if (!tbl.Raw) break;

        if (i == 0)
            Print(L"[WORK] Type4 (Processor Information)...\n");

        UINT8 *raw = tbl.Raw;
        UINTN hdrLen = tbl.Hdr->Length;

        if (hdrLen >= 0x10) {
            UINT8 *procId = raw + 0x08;
            /* Keep CPUID signature [0-3], randomize feature serial bits [4-6] */
            procId[4] = (UINT8)(RngNext(rng) & 0xFF);
            procId[5] = (UINT8)(RngNext(rng) & 0xFF);
            procId[6] = (procId[6] & 0xF0) | (UINT8)(RngNext(rng) & 0x0F);
        }

        count++;
    }

    if (count > 0)
        Print(L"[DONE] Type4: %d processor(s), ID partially randomized\n", count);
    else
        Print(L"[SKIP] Type4 not found\n");
}

static void PatchType17(UINT64 tableAddr, RNG_STATE *rng)
{
    UINTN count = 0;
    for (UINTN i = 0; i < 64; i++) {
        SMBIOS_STRUCTURE_POINTER tbl = FindTableByTypeAddr(tableAddr, SMBIOS_TYPE_MEMORY_DEVICE, i);
        if (!tbl.Raw) break;

        if (i == 0)
            Print(L"[WORK] Type17 (Memory Device)...\n");

        UINT8 *raw = tbl.Raw;
        UINTN hdrLen = tbl.Hdr->Length;

        /* Memory serial: 8 uppercase hex chars (already realistic) */
        if (hdrLen >= 0x1C) {
            SMBIOS_STRING *serialField = (SMBIOS_STRING *)(raw + 0x18);
            if (*serialField) {
                char memSerial[16];
                RandomUpperHex(rng, memSerial, 8);
                EditString(tbl, serialField, memSerial);
            }
        }

        count++;
    }

    if (count > 0)
        Print(L"[DONE] Type17: %d DIMM serial(s) spoofed, part numbers kept\n", count);
    else
        Print(L"[SKIP] Type17 not found\n");
}

void PatchAllAddr(UINT64 tableAddr, RNG_STATE *rng)
{
    PatchType0(tableAddr, rng);
    PatchType1(tableAddr, rng);
    PatchType2(tableAddr, rng);
    PatchType3(tableAddr, rng);
    PatchType4(tableAddr, rng);
    PatchType17(tableAddr, rng);
}

void PatchAll(SMBIOS_STRUCTURE_TABLE *entry, RNG_STATE *rng)
{
    Print(L"\n");
    PatchAllAddr((UINT64)entry->TableAddress, rng);
    Print(L"\n[INFO] Realistic spoof: serials + UUID randomized, vendor/model preserved\n");
}

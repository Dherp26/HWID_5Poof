#include "general.h"
#include "patch.h"
#include "smbios.h"
#include "utils.h"

static void SpoofString(RNG_STATE *rng, SMBIOS_STRUCTURE_POINTER table, SMBIOS_STRING *field)
{
    char buf[258];
    RandomAlphaNum(rng, buf, 257);

    if (field)
        EditString(table, field, buf);
}

static void PatchType0(SMBIOS_STRUCTURE_TABLE *entry, RNG_STATE *rng)
{
    SMBIOS_STRUCTURE_POINTER tbl = FindTableByType(entry, SMBIOS_TYPE_BIOS_INFORMATION, 0);
    Print(L"[WORK] Patching Type0 (BIOS Information)...\n");

    if (!tbl.Type0)
    {
        Print(L"[SKIP] Type0 not found\n");
        return;
    }

    SpoofString(rng, tbl, &tbl.Type0->Vendor);
    SpoofString(rng, tbl, &tbl.Type0->BiosVersion);
    SpoofString(rng, tbl, &tbl.Type0->BiosReleaseDate);

    Print(L"[DONE] Type0 patched (Vendor, BiosVersion, ReleaseDate)\n");
}

static void PatchType1(SMBIOS_STRUCTURE_TABLE *entry, RNG_STATE *rng)
{
    SMBIOS_STRUCTURE_POINTER tbl = FindTableByType(entry, SMBIOS_TYPE_SYSTEM_INFORMATION, 0);
    Print(L"[WORK] Patching Type1 (System Information)...\n");

    if (!tbl.Type1)
    {
        Print(L"[SKIP] Type1 not found\n");
        return;
    }

    SpoofString(rng, tbl, &tbl.Type1->Manufacturer);
    SpoofString(rng, tbl, &tbl.Type1->ProductName);
    SpoofString(rng, tbl, &tbl.Type1->Version);
    SpoofString(rng, tbl, &tbl.Type1->SerialNumber);

    RandomBytes(rng, (UINT8 *)&tbl.Type1->Uuid, sizeof(EFI_GUID));

    UINT8 *uuid = (UINT8 *)&tbl.Type1->Uuid;
    uuid[6] = (uuid[6] & 0x0F) | 0x40;
    uuid[8] = (uuid[8] & 0x3F) | 0x80;

    Print(L"[DONE] Type1 patched (Manufacturer, Product, Version, Serial, UUID)\n");
}

static void PatchType2(SMBIOS_STRUCTURE_TABLE *entry, RNG_STATE *rng)
{
    SMBIOS_STRUCTURE_POINTER tbl = FindTableByType(entry, SMBIOS_TYPE_BASEBOARD_INFORMATION, 0);
    Print(L"[WORK] Patching Type2 (Baseboard Information)...\n");

    if (!tbl.Type2)
    {
        Print(L"[SKIP] Type2 not found\n");
        return;
    }

    SpoofString(rng, tbl, &tbl.Type2->Manufacturer);
    SpoofString(rng, tbl, &tbl.Type2->ProductName);
    SpoofString(rng, tbl, &tbl.Type2->Version);
    SpoofString(rng, tbl, &tbl.Type2->SerialNumber);

    Print(L"[DONE] Type2 patched (Manufacturer, Product, Version, Serial)\n");
}

static void PatchType3(SMBIOS_STRUCTURE_TABLE *entry, RNG_STATE *rng)
{
    SMBIOS_STRUCTURE_POINTER tbl = FindTableByType(entry, SMBIOS_TYPE_SYSTEM_ENCLOSURE, 0);
    Print(L"[WORK] Patching Type3 (System Enclosure)...\n");

    if (!tbl.Type3)
    {
        Print(L"[SKIP] Type3 not found\n");
        return;
    }

    SpoofString(rng, tbl, &tbl.Type3->Manufacturer);
    SpoofString(rng, tbl, &tbl.Type3->Version);
    SpoofString(rng, tbl, &tbl.Type3->SerialNumber);
    SpoofString(rng, tbl, &tbl.Type3->AssetTag);

    Print(L"[DONE] Type3 patched (Manufacturer, Version, Serial, AssetTag)\n");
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
            Print(L"[WORK] Patching Type4 (Processor Information)...\n");

        UINT8 *raw = tbl.Raw;
        UINTN hdrLen = tbl.Hdr->Length;

        if (hdrLen >= 0x21)
        {
            SMBIOS_STRING *serial = (SMBIOS_STRING *)(raw + 0x20);
            if (*serial)
                SpoofString(rng, tbl, serial);
        }
        if (hdrLen >= 0x22)
        {
            SMBIOS_STRING *asset = (SMBIOS_STRING *)(raw + 0x21);
            if (*asset)
                SpoofString(rng, tbl, asset);
        }
        if (hdrLen >= 0x23)
        {
            SMBIOS_STRING *part = (SMBIOS_STRING *)(raw + 0x22);
            if (*part)
                SpoofString(rng, tbl, part);
        }

        if (hdrLen >= 0x10)
        {
            UINT64 newId = ((UINT64)RngNext(rng) << 32) | RngNext(rng);
            CopyMem(raw + 0x08, &newId, sizeof(UINT64));
        }

        count++;
    }

    if (count > 0)
        Print(L"[DONE] Type4 patched %d processor(s)\n", count);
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
            Print(L"[WORK] Patching Type17 (Memory Device)...\n");

        UINT8 *raw = tbl.Raw;
        UINTN hdrLen = tbl.Hdr->Length;

        if (hdrLen >= 0x1C)
        {
            SMBIOS_STRING *serialField = (SMBIOS_STRING *)(raw + 0x18);
            if (*serialField)
                SpoofString(rng, tbl, serialField);
        }

        if (hdrLen >= 0x1E)
        {
            SMBIOS_STRING *partField = (SMBIOS_STRING *)(raw + 0x1A);
            if (*partField)
                SpoofString(rng, tbl, partField);
        }

        count++;
    }

    if (count > 0)
        Print(L"[DONE] Type17 patched %d memory device(s)\n", count);
    else
        Print(L"[SKIP] Type17 not found\n");
}

void PatchAll(SMBIOS_STRUCTURE_TABLE *entry, RNG_STATE *rng)
{
    Print(L"\n=== EFI HWID Spoofer (Improved) ===\n\n");

    PatchType0(entry, rng);
    PatchType1(entry, rng);
    PatchType2(entry, rng);
    PatchType3(entry, rng);
    PatchType4(entry, rng);
    PatchType17(entry, rng);

    Print(L"\n=== All SMBIOS tables patched ===\n");
}

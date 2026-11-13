#include "general.h"
#include "finder.h"
#include "patch.h"
#include "utils.h"
#include "nic.h"
#include "disk.h"
#include "efivar.h"
#include "tpm.h"
#include "pe.h"

/* ============================================================
 * DSE Bypass — ExitBootServices hook to patch g_CiOptions
 * ============================================================ */

static EFI_EXIT_BOOT_SERVICES OrigExitBootServices;
static BOOLEAN gDsePatched = FALSE;

static int CmpAscii(const char *a, const char *b, UINTN n)
{
    for (UINTN i = 0; i < n; i++) {
        if (a[i] != b[i]) return (int)a[i] - (int)b[i];
        if (a[i] == 0) return 0;
    }
    return 0;
}

static UINTN LenAscii(const char *s)
{
    UINTN n = 0;
    while (s[n]) n++;
    return n;
}

static BOOLEAN IsPE64(UINT8 *base, UINTN regionSize)
{
    if (regionSize < 4096) return FALSE;
    if (base[0] != 'M' || base[1] != 'Z') return FALSE;
    PE_DOS_HDR *dos = (PE_DOS_HDR *)base;
    if (dos->e_lfanew == 0 || dos->e_lfanew > regionSize - sizeof(PE_NT_HDRS64))
        return FALSE;
    PE_NT_HDRS64 *nt = (PE_NT_HDRS64 *)(base + dos->e_lfanew);
    if (nt->Signature != PE_NT_MAGIC) return FALSE;
    if (nt->OptionalHeader.Magic != PE_OPT64_MAGIC) return FALSE;
    return TRUE;
}

static PE_NT_HDRS64 *GetNtHdrs(UINT8 *base)
{
    PE_DOS_HDR *dos = (PE_DOS_HDR *)base;
    return (PE_NT_HDRS64 *)(base + dos->e_lfanew);
}

static BOOLEAN HasExport(UINT8 *base, UINTN imgSize, const char *name)
{
    PE_NT_HDRS64 *nt = GetNtHdrs(base);
    if (nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXPORT)
        return FALSE;

    PE_DATA_DIR *expDir = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (expDir->VirtualAddress == 0 || expDir->Size == 0)
        return FALSE;
    if (expDir->VirtualAddress + expDir->Size > imgSize)
        return FALSE;

    PE_EXPORT_DIR *exp = (PE_EXPORT_DIR *)(base + expDir->VirtualAddress);
    if (exp->AddressOfNames == 0 || exp->NumberOfNames == 0)
        return FALSE;
    if (exp->AddressOfNames > imgSize)
        return FALSE;

    UINT32 *names = (UINT32 *)(base + exp->AddressOfNames);
    UINTN nameLen = LenAscii(name);

    for (UINT32 i = 0; i < exp->NumberOfNames && i < 4096; i++) {
        if (names[i] == 0 || names[i] >= imgSize)
            continue;
        char *expName = (char *)(base + names[i]);
        if (CmpAscii(expName, name, nameLen + 1) == 0)
            return TRUE;
    }
    return FALSE;
}

static UINT32 GetExportRva(UINT8 *base, UINTN imgSize, const char *name)
{
    PE_NT_HDRS64 *nt = GetNtHdrs(base);
    PE_DATA_DIR *expDir = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    PE_EXPORT_DIR *exp = (PE_EXPORT_DIR *)(base + expDir->VirtualAddress);

    UINT32 *names = (UINT32 *)(base + exp->AddressOfNames);
    UINT16 *ordinals = (UINT16 *)(base + exp->AddressOfNameOrdinals);
    UINT32 *funcs = (UINT32 *)(base + exp->AddressOfFunctions);
    UINTN nameLen = LenAscii(name);

    for (UINT32 i = 0; i < exp->NumberOfNames && i < 4096; i++) {
        if (names[i] == 0 || names[i] >= imgSize)
            continue;
        char *expName = (char *)(base + names[i]);
        if (CmpAscii(expName, name, nameLen + 1) == 0) {
            UINT16 ord = ordinals[i];
            if (ord < exp->NumberOfFunctions)
                return funcs[ord];
        }
    }
    return 0;
}

static BOOLEAN PatchCiOptions(UINT8 *ciBase, UINTN ciSize)
{
    UINT32 ciInitRva = GetExportRva(ciBase, ciSize, "CiInitialize");
    if (ciInitRva == 0 || ciInitRva >= ciSize)
        return FALSE;

    UINT8 *ciInit = ciBase + ciInitRva;

    UINTN scanLengths[] = { 512, 2048 };
    for (int pass = 0; pass < 2; pass++) {
        UINTN scanLen = scanLengths[pass];
        if (ciInitRva + scanLen > ciSize)
            scanLen = ciSize - ciInitRva;

        for (UINTN i = 0; i + 6 <= scanLen; i++) {
            if (ciInit[i] == 0x89 && (ciInit[i+1] == 0x0D || ciInit[i+1] == 0x05)) {
                INT32 disp = *(INT32 *)(ciInit + i + 2);
                UINT8 *target = ciInit + i + 6 + disp;

                if (target >= ciBase && target + 4 <= ciBase + ciSize) {
                    UINT32 *pCiOptions = (UINT32 *)target;
                    *pCiOptions = 0;
                    return TRUE;
                }
            }
        }
    }
    return FALSE;
}

static void ScanAndPatchDse(void)
{
    UINTN mapSize = 0, mapKey, descSize;
    UINT32 descVer;
    EFI_MEMORY_DESCRIPTOR *memMap = NULL;

    EFI_STATUS st = BS->GetMemoryMap(&mapSize, NULL, &mapKey, &descSize, &descVer);
    if (st != EFI_BUFFER_TOO_SMALL)
        return;

    mapSize += 8 * descSize;
    st = BS->AllocatePool(EfiLoaderData, mapSize, (VOID **)&memMap);
    if (EFI_ERROR(st) || !memMap)
        return;

    st = BS->GetMemoryMap(&mapSize, memMap, &mapKey, &descSize, &descVer);
    if (EFI_ERROR(st))
        return;

    UINTN numEntries = mapSize / descSize;
    for (UINTN i = 0; i < numEntries; i++) {
        EFI_MEMORY_DESCRIPTOR *desc = (EFI_MEMORY_DESCRIPTOR *)((UINT8 *)memMap + i * descSize);

        if (desc->Type != EfiLoaderData && desc->Type != EfiLoaderCode &&
            desc->Type != EfiBootServicesData && desc->Type != EfiBootServicesCode)
            continue;

        UINT8 *base = (UINT8 *)(UINTN)desc->PhysicalStart;
        UINTN regionSize = desc->NumberOfPages * 4096;

        if (!IsPE64(base, regionSize))
            continue;

        PE_NT_HDRS64 *nt = GetNtHdrs(base);
        UINTN imgSize = nt->OptionalHeader.SizeOfImage;
        if (imgSize > regionSize)
            imgSize = regionSize;

        if (!HasExport(base, imgSize, "CiInitialize"))
            continue;

        if (PatchCiOptions(base, imgSize)) {
            gDsePatched = TRUE;
            return;
        }
    }
}

static EFI_STATUS EFIAPI HookedExitBootServices(
    EFI_HANDLE ImageHandle,
    UINTN MapKey)
{
    BS->ExitBootServices = OrigExitBootServices;

    if (!gDsePatched)
        ScanAndPatchDse();

    return OrigExitBootServices(ImageHandle, MapKey);
}

/* ============================================================
 * SMBIOS checksum + System Table CRC
 * ============================================================ */

static void FixSmbiosChecksum(SMBIOS_STRUCTURE_TABLE *entry)
{
    if (!entry)
        return;

    UINT8 *ptr = (UINT8 *)entry;
    UINTN length = entry->EntryPointLength;

    entry->EntryPointStructureChecksum = 0;

    UINT8 sum = 0;
    for (UINTN i = 0; i < length; i++)
        sum += ptr[i];

    entry->EntryPointStructureChecksum = (UINT8)(0 - sum);

    if (entry->IntermediateChecksum)
    {
        UINT8 *dmi = ptr + 0x10;
        entry->IntermediateChecksum = 0;
        UINT8 dmiSum = 0;
        for (UINTN i = 0; i < 0x0F; i++)
            dmiSum += dmi[i];
        entry->IntermediateChecksum = (UINT8)(0 - dmiSum);
    }

    Print(L"[DONE] SMBIOS entry point checksum fixed\n");
}

static void RecalcSystemTableCrc(EFI_SYSTEM_TABLE *SystemTable)
{
    SystemTable->Hdr.CRC32 = 0;

    UINT32 crc = 0;
    BS->CalculateCrc32((VOID *)SystemTable, SystemTable->Hdr.HeaderSize, &crc);
    SystemTable->Hdr.CRC32 = crc;
}

/* ============================================================
 * Entry point
 * ============================================================ */

EFI_STATUS efi_main(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable)
{
    InitializeLib(ImageHandle, SystemTable);

    ST->ConOut->ClearScreen(ST->ConOut);
    ST->ConOut->SetAttribute(ST->ConOut, EFI_WHITE | EFI_BACKGROUND_BLACK);

    Print(L"\n");
    Print(L"  ========================================\n");
    Print(L"       EFI HWID Spoofer v7.0\n");
    Print(L"       PreLoader + DSE Bypass Edition\n");
    Print(L"  ========================================\n");
    Print(L"\n");

    RNG_STATE rng;
    RngInit(&rng);
    Print(L"[INFO] RNG initialized (seed: 0x%lx)\n\n", rng.state);

    Print(L"====== Phase 1: SMBIOS Tables ======\n");
    SMBIOS_STRUCTURE_TABLE *smbiosEntry = FindEntry();
    if (smbiosEntry)
    {
        Print(L"[INFO] SMBIOS %d.%d at 0x%08x (%d structures)\n",
              smbiosEntry->MajorVersion,
              smbiosEntry->MinorVersion,
              smbiosEntry->TableAddress,
              smbiosEntry->NumberOfSmbiosStructures);
        PatchAll(smbiosEntry, &rng);
        FixSmbiosChecksum(smbiosEntry);
    }
    else
    {
        Print(L"[FAIL] SMBIOS table not found\n");
    }

    Print(L"\n====== Phase 2: NIC MAC Addresses ======\n");
    SpoofNicMac(&rng);

    Print(L"\n====== Phase 3: Disk Identity ======\n");
    SpoofDiskIdentity(&rng);

    Print(L"\n====== Phase 4: EFI Variables ======\n");
    SpoofEfiVariables(&rng);

    Print(L"\n====== Phase 5: TPM Identity ======\n");
    Print(L"[SKIP] TPM spoofing disabled (breaks Windows boot)\n");
    Print(L"[INFO] Clear TPM from BIOS before spoofing\n");

    Print(L"\n====== Phase 6: DSE Bypass Hook ======\n");
    OrigExitBootServices = BS->ExitBootServices;
    BS->ExitBootServices = HookedExitBootServices;
    Print(L"[DONE] ExitBootServices hooked\n");
    Print(L"[INFO] g_CiOptions will be patched during Windows boot\n");

    Print(L"\n====== Phase 7: Integrity Fix ======\n");
    RecalcSystemTableCrc(SystemTable);
    Print(L"[DONE] EFI System Table CRC32 recalculated\n");

    Print(L"\n");
    Print(L"  ========================================\n");
    Print(L"          SPOOF + DSE BYPASS READY\n");
    Print(L"  ========================================\n");
    Print(L"  SMBIOS  : %s\n", smbiosEntry ? L"OK" : L"FAIL");
    Print(L"  NIC     : Attempted\n");
    Print(L"  Disk    : Hooked\n");
    Print(L"  EFI Var : Spoofed\n");
    Print(L"  TPM     : Skip (clear from BIOS)\n");
    Print(L"  DSE     : Hooked (patch on boot)\n");
    Print(L"  SecBoot : ON (PreLoader+HashTool)\n");
    Print(L"  CRC32   : Fixed\n");
    Print(L"  ========================================\n");
    Print(L"\n");

    Print(L">> Press any key to boot Windows...\n");
    Print(L">> After Windows: run loader.exe Kernel.sys\n");
    {
        UINTN idx = 0;
        EFI_INPUT_KEY key;
        BS->WaitForEvent(1, &ST->ConIn->WaitForKey, &idx);
        ST->ConIn->ReadKeyStroke(ST->ConIn, &key);
    }

    CHAR16 *bootPaths[] = {
        L"\\EFI\\Microsoft\\Boot\\bootmgfw.efi",
        L"\\EFI\\Boot\\Microsoft\\Boot\\bootmgfw.efi",
        NULL
    };

    EFI_HANDLE *handles = NULL;
    UINTN handleCount = 0;
    EFI_GUID sfspGuid = EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID;

    BS->LocateHandleBuffer(ByProtocol, &sfspGuid, NULL, &handleCount, &handles);

    for (UINTN i = 0; i < handleCount; i++)
    {
        EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *fs = NULL;
        BS->HandleProtocol(handles[i], &sfspGuid, (VOID **)&fs);
        if (!fs) continue;

        EFI_FILE_HANDLE root = NULL;
        fs->OpenVolume(fs, &root);
        if (!root) continue;

        for (int p = 0; bootPaths[p]; p++)
        {
            EFI_FILE_HANDLE file = NULL;
            if (!EFI_ERROR(root->Open(root, &file, bootPaths[p], EFI_FILE_MODE_READ, 0)))
            {
                file->Close(file);
                root->Close(root);

                EFI_DEVICE_PATH *devPath = FileDevicePath(handles[i], bootPaths[p]);
                if (devPath)
                {
                    EFI_HANDLE imgHandle = NULL;
                    EFI_STATUS st = BS->LoadImage(TRUE, ImageHandle, devPath, NULL, 0, &imgHandle);
                    if (!EFI_ERROR(st))
                    {
                        Print(L"[BOOT] Starting Windows (DSE will be patched)...\n");
                        if (handles) BS->FreePool(handles);
                        BS->FreePool(devPath);
                        return BS->StartImage(imgHandle, NULL, NULL);
                    }
                    Print(L"[FAIL] LoadImage: %r\n", st);
                    BS->FreePool(devPath);
                }
                goto done;
            }
        }
        root->Close(root);
    }

done:
    if (handles) BS->FreePool(handles);
    Print(L"[FAIL] Windows Boot Manager not found\n");
    Print(L"[INFO] Type 'exit' to return to firmware\n");
    return EFI_NOT_FOUND;
}

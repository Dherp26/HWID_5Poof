#include "general.h"
#include "finder.h"
#include "patch.h"
#include "utils.h"
#include "nic.h"
#include "disk.h"
#include "efivar.h"
#include "tpm.h"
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
    Print(L"       EFI HWID Spoofer v7.1\n");
    Print(L"       PreLoader + HashTool Edition\n");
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

    Print(L"\n====== Phase 6: Integrity Fix ======\n");
    RecalcSystemTableCrc(SystemTable);

    Print(L"\n");
    Print(L"  ========================================\n");
    Print(L"          SPOOF COMPLETE\n");
    Print(L"  ========================================\n");
    Print(L"  SMBIOS  : %s\n", smbiosEntry ? L"OK" : L"FAIL");
    Print(L"  NIC     : Attempted\n");
    Print(L"  Disk    : Hooked\n");
    Print(L"  EFI Var : Spoofed\n");
    Print(L"  TPM     : Skip (clear from BIOS)\n");
    Print(L"  SecBoot : ON (PreLoader+HashTool)\n");
    Print(L"  CRC32   : Fixed\n");
    Print(L"  ========================================\n");
    Print(L"\n");

    Print(L">> Press any key to boot Windows...\n");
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
                        Print(L"[BOOT] Starting Windows...\n");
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

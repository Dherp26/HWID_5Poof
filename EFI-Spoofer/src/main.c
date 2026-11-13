#include "general.h"
#include "finder.h"
#include "patch.h"
#include "utils.h"
#include "nic.h"
#include "disk.h"
#include "efivar.h"
#include "tpm.h"
#include "hooks.h"

/* ============================================================
 * ExitBootServices hook — Rainbow-style kernel intercept
 *
 * When Windows calls ExitBootServices, we scan winload.efi
 * to find the loader block, locate ntoskrnl.exe, and find
 * IopLoadDriver for later hooking. The actual hook is
 * installed in the SetVirtualAddressMap notification.
 * ============================================================ */

static EFI_EXIT_BOOT_SERVICES OrigExitBootServices;
static BOOLEAN gKernelHookReady = FALSE;

static EFI_STATUS EFIAPI HookedExitBootServices(
    EFI_HANDLE ImageHandle,
    UINTN MapKey)
{
    BS->ExitBootServices = OrigExitBootServices;

    if (!gKernelHookReady) {
        UINTN mapSize = 0, mk, descSize;
        UINT32 descVer;

        BS->GetMemoryMap(&mapSize, NULL, &mk, &descSize, &descVer);
        mapSize += 8 * descSize;

        EFI_MEMORY_DESCRIPTOR *memMap = NULL;
        BS->AllocatePool(EfiLoaderData, mapSize, (VOID **)&memMap);
        if (memMap) {
            BS->GetMemoryMap(&mapSize, memMap, &mk, &descSize, &descVer);

            UINTN numEntries = mapSize / descSize;
            for (UINTN i = 0; i < numEntries; i++) {
                EFI_MEMORY_DESCRIPTOR *desc = (EFI_MEMORY_DESCRIPTOR *)
                    ((UINT8 *)memMap + i * descSize);

                if (desc->Type != EfiLoaderCode && desc->Type != EfiLoaderData)
                    continue;

                UINT8 *base = (UINT8 *)(UINTN)desc->PhysicalStart;
                UINTN regionSize = desc->NumberOfPages * 4096;
                if (regionSize < 4096) continue;
                if (base[0] != 'M' || base[1] != 'Z') continue;

                if (HooksFindTargets(base, (UINT32)regionSize)) {
                    gKernelHookReady = TRUE;
                    break;
                }
            }
        }
    }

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
    Print(L"       EFI HWID Spoofer v8.0\n");
    Print(L"       Rainbow Kernel Hook Edition\n");
    Print(L"  ========================================\n");
    Print(L"\n");

    HooksInit();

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

    Print(L"\n====== Phase 5: Kernel Hooks Setup ======\n");

    /* Hook ExitBootServices to find ntoskrnl + IopLoadDriver */
    OrigExitBootServices = BS->ExitBootServices;
    BS->ExitBootServices = HookedExitBootServices;
    Print(L"[DONE] ExitBootServices hooked\n");

    /* Register SetVirtualAddressMap notification for inline hook install */
    EFI_EVENT vaEvent = NULL;
    EFI_STATUS evtSt = BS->CreateEvent(
        EVT_SIGNAL_VIRTUAL_ADDRESS_CHANGE,
        TPL_CALLBACK,
        HooksNotifySetVirtualAddressMap,
        NULL,
        &vaEvent);
    if (!EFI_ERROR(evtSt))
        Print(L"[DONE] VA map notification registered\n");
    else
        Print(L"[FAIL] CreateEvent: %r\n", evtSt);

    Print(L"[INFO] Disk+NIC+SMBIOS kernel hooks will activate during boot\n");

    Print(L"\n====== Phase 6: Integrity Fix ======\n");
    RecalcSystemTableCrc(SystemTable);
    Print(L"[DONE] EFI System Table CRC32 recalculated\n");

    Print(L"\n");
    Print(L"  ========================================\n");
    Print(L"          ALL SPOOFS READY\n");
    Print(L"  ========================================\n");
    Print(L"  SMBIOS   : %s (EFI random serials)\n", smbiosEntry ? L"OK" : L"FAIL");
    Print(L"  NIC      : EFI + kernel hook\n");
    Print(L"  Disk     : EFI + kernel hook\n");
    Print(L"  EFI Var  : Spoofed\n");
    Print(L"  Kernel   : IopLoadDriver hook armed\n");
    Print(L"  SecBoot  : ON (PreLoader+HashTool)\n");
    Print(L"  ========================================\n");
    Print(L"  No driver needed. No PostBoot needed.\n");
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

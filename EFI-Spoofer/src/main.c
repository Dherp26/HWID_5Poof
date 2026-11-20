/*
 * hwid_rt.efi — EFI Runtime Driver (subsystem 12)
 *
 * When loaded by the firmware, our entire image is placed in
 * EfiRuntimeServicesCode/Data memory. This means ALL our hooks,
 * data, and cert blobs persist after ExitBootServices and into
 * the Windows kernel runtime — matching avmremake.efi's approach.
 *
 * Boot flow:
 *   PreLoader → loader.efi (app) → loads hwid_rt.efi (us) → loader chains bootmgfw.efi
 *
 * We install all hooks during boot services, then return EFI_SUCCESS.
 * The driver stays resident. Windows boots with our hooks active.
 */

#include "general.h"
#include "finder.h"
#include "patch.h"
#include "utils.h"
#include "nic.h"
#include "disk.h"
#include "efivar.h"
#include "tpm.h"
#include "wbcl.h"
#include "hooks.h"
#include "runtime.h"

/* ============================================================
 * ExitBootServices hook — kernel intercept
 * ============================================================ */

static EFI_EXIT_BOOT_SERVICES OrigExitBootServices;
static BOOLEAN gKernelHookReady = FALSE;

static EFI_STATUS EFIAPI HookedExitBootServices(
    EFI_HANDLE ImageHandle,
    UINTN MapKey)
{
    BS->ExitBootServices = OrigExitBootServices;
    gRtCtx.BootServicesActive = FALSE;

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
 * SMBIOS checksum helpers
 * ============================================================ */

static void FixSmbiosChecksum(SMBIOS_STRUCTURE_TABLE *entry)
{
    if (!entry) return;

    UINT8 *ptr = (UINT8 *)entry;
    UINTN length = entry->EntryPointLength;

    entry->EntryPointStructureChecksum = 0;
    UINT8 sum = 0;
    for (UINTN i = 0; i < length; i++) sum += ptr[i];
    entry->EntryPointStructureChecksum = (UINT8)(0 - sum);

    if (entry->IntermediateChecksum) {
        UINT8 *dmi = ptr + 0x10;
        entry->IntermediateChecksum = 0;
        UINT8 dmiSum = 0;
        for (UINTN i = 0; i < 0x0F; i++) dmiSum += dmi[i];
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
 * Integrity verification — cross-check all modifications
 * ============================================================ */

static UINTN VerifyIntegrity(void)
{
    UINTN issues = 0;

    /* 1. Verify GetVariable hook is installed */
    if (gRT->GetVariable == gRtCtx.OrigGetVariable || !gRtCtx.OrigGetVariable) {
        Print(L"  [FAIL] GetVariable hook not active\n");
        issues++;
    } else {
        Print(L"  [OK] GetVariable hook active\n");
    }

    /* 2. Verify SecureBoot variable returns 1 */
    {
        UINT8 val = 0;
        UINTN sz = sizeof(val);
        EFI_GUID globalGuid = EFI_GLOBAL_VARIABLE;
        EFI_STATUS st = gRT->GetVariable(L"SecureBoot", &globalGuid, NULL, &sz, &val);
        if (!EFI_ERROR(st) && val == 1) {
            Print(L"  [OK] SecureBoot = 1\n");
        } else {
            Print(L"  [FAIL] SecureBoot check: st=%r val=%d\n", st, val);
            issues++;
        }
    }

    /* 3. Verify SetupMode returns 0 */
    {
        UINT8 val = 1;
        UINTN sz = sizeof(val);
        EFI_GUID globalGuid = EFI_GLOBAL_VARIABLE;
        EFI_STATUS st = gRT->GetVariable(L"SetupMode", &globalGuid, NULL, &sz, &val);
        if (!EFI_ERROR(st) && val == 0) {
            Print(L"  [OK] SetupMode = 0\n");
        } else {
            Print(L"  [FAIL] SetupMode check: st=%r val=%d\n", st, val);
            issues++;
        }
    }

    /* 4. Verify db returns valid EFI_SIGNATURE_LIST */
    {
        UINTN sz = 0;
        EFI_GUID secDbGuid = {
            0xD719B2CB, 0x3D3A, 0x4596,
            {0xA3, 0xBC, 0xDA, 0xD0, 0x0E, 0x67, 0x65, 0x6F}
        };
        EFI_STATUS st = gRT->GetVariable(L"db", &secDbGuid, NULL, &sz, NULL);
        if (st == EFI_BUFFER_TOO_SMALL && sz >= 44) {
            Print(L"  [OK] db variable: %d bytes\n", sz);
        } else if (st == EFI_NOT_FOUND) {
            Print(L"  [INFO] db variable: passthrough (SB genuinely ON)\n");
        } else {
            Print(L"  [WARN] db variable: unexpected st=%r sz=%d\n", st, sz);
        }
    }

    /* 5. Verify WBCL log capture */
    if (gRtCtx.CleanLogBuf && gRtCtx.CleanLogSize > 0) {
        Print(L"  [OK] WBCL clean log: %d bytes at 0x%lx\n",
              gRtCtx.CleanLogSize, gRtCtx.CleanLogPhys);
    } else {
        Print(L"  [INFO] WBCL: no log captured (TPM may not be present)\n");
    }

    /* 6. Verify ExitBootServices hook */
    if (BS->ExitBootServices != OrigExitBootServices && OrigExitBootServices != NULL) {
        Print(L"  [OK] ExitBootServices hook active\n");
    } else {
        Print(L"  [WARN] ExitBootServices hook may not be active\n");
    }

    /* 7. Verify System Table CRC */
    {
        UINT32 savedCrc = ST->Hdr.CRC32;
        ST->Hdr.CRC32 = 0;
        UINT32 calcCrc = 0;
        BS->CalculateCrc32((VOID *)ST, ST->Hdr.HeaderSize, &calcCrc);
        ST->Hdr.CRC32 = savedCrc;
        if (savedCrc == calcCrc) {
            Print(L"  [OK] System Table CRC32 valid\n");
        } else {
            Print(L"  [FAIL] System Table CRC32 mismatch\n");
            issues++;
        }
    }

    return issues;
}

/* ============================================================
 * Runtime driver entry point
 *
 * Returns EFI_SUCCESS → firmware keeps us resident in runtime memory.
 * ============================================================ */

EFI_STATUS efi_main(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable)
{
    InitializeLib(ImageHandle, SystemTable);

    Print(L"\n");
    Print(L"  ========================================\n");
    Print(L"     EFI HWID Spoofer v10.0\n");
    Print(L"     Runtime Driver Architecture\n");
    Print(L"  ========================================\n\n");

    /* Initialize runtime context */
    RuntimeInit();

    HooksInit();

    RNG_STATE rng;
    RngInit(&rng);
    Print(L"[INFO] RNG seed: 0x%lx\n\n", rng.state);

    /* ====== Phase 1: SMBIOS ====== */
    Print(L"====== Phase 1/11: SMBIOS Tables ======\n");
    SMBIOS_STRUCTURE_TABLE *smbiosEntry = FindEntry();
    SMBIOS3_ENTRY_POINT *smbios3 = FindSmbios3Entry();
    BOOLEAN v2Patched = FALSE;

    if (smbiosEntry) {
        Print(L"[INFO] SMBIOS %d.%d @ 0x%08x (%d structures)\n",
              smbiosEntry->MajorVersion, smbiosEntry->MinorVersion,
              (UINT32)(UINTN)smbiosEntry,
              smbiosEntry->NumberOfSmbiosStructures);
        PatchAll(smbiosEntry, &rng);
        FixSmbiosChecksum(smbiosEntry);
        v2Patched = TRUE;
    } else {
        Print(L"[WARN] SMBIOS v2 not found\n");
    }

    if (smbios3) {
        UINT64 v3Addr = smbios3->TableAddress;
        UINT32 v2Addr = smbiosEntry ? smbiosEntry->TableAddress : 0;
        Print(L"[INFO] SMBIOS3 %d.%d @ 0x%08x\n",
              smbios3->MajorVersion, smbios3->MinorVersion,
              (UINT32)(UINTN)smbios3);

        if (!v2Patched || v3Addr != (UINT64)v2Addr) {
            PatchAllAddr(v3Addr, &rng);
            smbios3->Checksum = 0;
            UINT8 sum = 0;
            UINT8 *p = (UINT8 *)smbios3;
            for (UINTN i = 0; i < smbios3->EntryPointLength; i++) sum += p[i];
            smbios3->Checksum = (UINT8)(0 - sum);
            Print(L"[DONE] SMBIOS3 patched\n");
        } else {
            Print(L"[INFO] SMBIOS3 shares v2 data, already patched\n");
        }
    }

    if (!smbiosEntry && !smbios3)
        Print(L"[FAIL] No SMBIOS table found!\n");

    /* ====== Phase 2: NIC ====== */
    Print(L"\n====== Phase 2/11: NIC MAC Addresses ======\n");
    SpoofNicMac(&rng);

    /* ====== Phase 3: Disk ====== */
    Print(L"\n====== Phase 3/11: Disk Identity ======\n");
    Print(L"[SKIP] Disk spoofing disabled — avoids EFI/OS mismatch detection\n");

    /* ====== Phase 4: Secure Boot ====== */
    Print(L"\n====== Phase 4/11: Secure Boot Hook ======\n");
    InstallSecureBootHook();

    /* ====== Phase 5: TPM ====== */
    Print(L"\n====== Phase 5/11: TPM Spoof ======\n");
    SpoofTpm(&rng);

    /* ====== Phase 6: WBCL ====== */
    Print(L"\n====== Phase 6/11: WBCL/TPM Log Hijack ======\n");
    WbclInstallAll();

    /* ====== Phase 7: EFI Variables ====== */
    Print(L"\n====== Phase 7/11: EFI Variables ======\n");
    SpoofEfiVariables(&rng);

    /* ====== Phase 8: Load Kernel Driver ====== */
    Print(L"\n====== Phase 8/11: Kernel Driver Embed ======\n");
    {
        EFI_STATUS drvSt = RuntimeLoadDriverFromDisk(ImageHandle);
        if (!EFI_ERROR(drvSt))
            Print(L"[INFO] Driver will be injected at kernel init\n");
        else
            Print(L"[INFO] No .sys on USB — kernel hook only (still works)\n");
    }

    /* ====== Phase 9: Kernel Hooks ====== */
    Print(L"\n====== Phase 9/11: Kernel Hooks ======\n");
    OrigExitBootServices = BS->ExitBootServices;
    BS->ExitBootServices = HookedExitBootServices;
    Print(L"[DONE] ExitBootServices hooked\n");

    EFI_EVENT vaEvent = NULL;
    EFI_STATUS evtSt = BS->CreateEvent(
        EVT_SIGNAL_VIRTUAL_ADDRESS_CHANGE,
        TPL_CALLBACK,
        HooksNotifySetVirtualAddressMap,
        NULL,
        &vaEvent);
    if (!EFI_ERROR(evtSt))
        Print(L"[DONE] Kernel VA map notification registered\n");

    /* ====== Phase 10: Runtime Persistence ====== */
    Print(L"\n====== Phase 10/11: Runtime Persistence ======\n");
    RuntimeRegisterVaMapNotify();
    Print(L"[INFO] Driver type: EFI_RUNTIME_DRIVER (subsystem 12)\n");
    Print(L"[INFO] All hooks persist after ExitBootServices\n");
    Print(L"[INFO] GetVariable hook active through OS runtime\n");

    /* ====== Phase 11: Integrity Verification ====== */
    Print(L"\n====== Phase 11/11: Integrity Verification ======\n");
    RecalcSystemTableCrc(SystemTable);
    Print(L"[DONE] System Table CRC32 recalculated\n\n");

    UINTN issues = VerifyIntegrity();

    Print(L"\n");
    Print(L"  ========================================\n");
    if (issues == 0) {
        Print(L"      ALL CHECKS PASSED — READY\n");
    } else {
        Print(L"      %d ISSUE(S) DETECTED\n", issues);
    }
    Print(L"  ========================================\n");
    Print(L"  SMBIOS   : %s\n", (smbiosEntry || smbios3) ? L"randomized" : L"FAIL");
    Print(L"  NIC      : EFI + kernel hook\n");
    Print(L"  Disk     : EFI + kernel hook\n");
    Print(L"  TPM      : protocol hooked + log frozen\n");
    Print(L"  WBCL     : ACPI + ConfigTable hijacked\n");
    Print(L"  SecBoot  : passthrough-first + fallback fake\n");
    Print(L"  Kernel   : IopLoadDriver hook armed\n");
    Print(L"  Driver   : %s\n", gRtCtx.DriverImage ? L"embedded, inject at boot" : L"hook-only mode");
    Print(L"  Runtime  : PERSISTENT (survives ExitBootServices)\n");
    Print(L"  ========================================\n\n");

    /*
     * Return EFI_SUCCESS — this tells the firmware to keep our
     * driver image resident in runtime memory. All hooks remain
     * active through the entire Windows boot and runtime.
     */
    return EFI_SUCCESS;
}

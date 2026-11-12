#include "general.h"
#include "finder.h"
#include "patch.h"
#include "utils.h"
#include "nic.h"
#include "disk.h"
#include "efivar.h"
#include "tpm.h"

EFI_STATUS efi_main(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable)
{
    InitializeLib(ImageHandle, SystemTable);

    Print(L"\n");
    Print(L"  ╔══════════════════════════════════════╗\n");
    Print(L"  ║     EFI HWID Spoofer v4.0            ║\n");
    Print(L"  ║     Pre-boot Full HWID + TPM Spoof    ║\n");
    Print(L"  ╚══════════════════════════════════════╝\n");
    Print(L"\n");

    RNG_STATE rng;
    RngInit(&rng);
    Print(L"[INFO] RNG initialized (seed: 0x%lx)\n\n", rng.state);

    Print(L"══════ Phase 1: SMBIOS Tables ══════\n");
    SMBIOS_STRUCTURE_TABLE *smbiosEntry = FindEntry();
    if (smbiosEntry)
    {
        Print(L"[INFO] SMBIOS %d.%d at 0x%08x (%d structures)\n",
              smbiosEntry->MajorVersion,
              smbiosEntry->MinorVersion,
              smbiosEntry->TableAddress,
              smbiosEntry->NumberOfSmbiosStructures);
        PatchAll(smbiosEntry, &rng);
    }
    else
    {
        Print(L"[FAIL] SMBIOS table not found\n");
    }

    Print(L"\n══════ Phase 2: NIC MAC Addresses ══════\n");
    SpoofNicMac(&rng);

    Print(L"\n══════ Phase 3: Disk Identity ══════\n");
    SpoofDiskIdentity(&rng);

    Print(L"\n══════ Phase 4: EFI Variables ══════\n");
    SpoofEfiVariables(&rng);

    // TPM hooks disabled — they interfere with Windows Measured Boot
    // causing black screen after boot selection
    Print(L"\n══════ Phase 5: TPM Identity ══════\n");
    Print(L"[SKIP] TPM spoofing disabled (breaks Windows boot)\n");

    Print(L"\n");
    Print(L"  ╔══════════════════════════════════════╗\n");
    Print(L"  ║          SPOOF COMPLETE               ║\n");
    Print(L"  ╠══════════════════════════════════════╣\n");
    Print(L"  ║  SMBIOS : %s                      ║\n",
          smbiosEntry ? L"OK  " : L"FAIL");
    Print(L"  ║  NIC    : Attempted                   ║\n");
    Print(L"  ║  Disk   : Best-effort (use KDriver)   ║\n");
    Print(L"  ║  EFI Var: Attempted                   ║\n");
    Print(L"  ║  TPM    : Skipped (use PostBoot.exe)    ║\n");
    Print(L"  ╠══════════════════════════════════════╣\n");
    Print(L"  ║  Type 'exit' to boot Windows          ║\n");
    Print(L"  ╚══════════════════════════════════════╝\n");
    Print(L"\n");

    return EFI_SUCCESS;
}

#include "general.h"
#include "efivar.h"
#include "utils.h"

static EFI_GUID GlobalVarGuid = EFI_GLOBAL_VARIABLE;

static EFI_GUID MsGuid = {
    0x77FA9ABD, 0x0359, 0x4D32,
    {0xBD, 0x60, 0x28, 0xF4, 0xE7, 0x8F, 0x78, 0x4B}
};

static void SpoofVariable(RNG_STATE *rng, EFI_GUID *guid, CHAR16 *name)
{
    UINTN size = 0;
    UINT32 attrs = 0;

    EFI_STATUS status = gRT->GetVariable(name, guid, &attrs, &size, NULL);
    if (status != EFI_BUFFER_TOO_SMALL || size == 0)
        return;

    UINT8 *buf = NULL;
    status = BS->AllocatePool(EfiBootServicesData, size, (VOID **)&buf);
    if (EFI_ERROR(status) || !buf)
        return;

    status = gRT->GetVariable(name, guid, &attrs, &size, buf);
    if (EFI_ERROR(status))
    {
        BS->FreePool(buf);
        return;
    }

    RandomBytes(rng, buf, (int)size);

    status = gRT->SetVariable(name, guid, attrs, size, buf);
    if (!EFI_ERROR(status))
        Print(L"  [DONE] %s (%d bytes)\n", name, size);
    else
        Print(L"  [FAIL] %s: %r\n", name, status);

    BS->FreePool(buf);
}

void SpoofEfiVariables(RNG_STATE *rng)
{
    Print(L"[WORK] Spoofing EFI variables...\n");

    SpoofVariable(rng, &MsGuid, L"MachineId");
    SpoofVariable(rng, &MsGuid, L"HardwareConfig");
    SpoofVariable(rng, &GlobalVarGuid, L"BootOrder");

    Print(L"[INFO] EFI variable spoofing pass complete\n");
}

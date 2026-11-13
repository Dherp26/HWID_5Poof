#include "general.h"
#include "efivar.h"
#include "utils.h"

static EFI_GUID MsGuid = {
    0x77FA9ABD, 0x0359, 0x4D32,
    {0xBD, 0x60, 0x28, 0xF4, 0xE7, 0x8F, 0x78, 0x4B}
};

static EFI_GUID SmbiosNvGuid = {
    0x4B3082A3, 0x80C6, 0x4D7E,
    {0x9C, 0xD0, 0x58, 0x3D, 0xDB, 0x77, 0x24, 0x01}
};

static EFI_GUID AmtGuid = {
    0xC41AD903, 0x0B08, 0x4B2D,
    {0xA4, 0xCB, 0x8D, 0x64, 0x9F, 0x7B, 0x42, 0x5E}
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

static void SpoofVariableGuid(RNG_STATE *rng, EFI_GUID *guid, CHAR16 *name)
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

    if (size >= 16)
    {
        RandomBytes(rng, buf, 16);
        buf[6] = (buf[6] & 0x0F) | 0x40;
        buf[8] = (buf[8] & 0x3F) | 0x80;
    }
    else
    {
        RandomBytes(rng, buf, (int)size);
    }

    status = gRT->SetVariable(name, guid, attrs, size, buf);
    if (!EFI_ERROR(status))
        Print(L"  [DONE] %s (GUID, %d bytes)\n", name, size);
    else
        Print(L"  [FAIL] %s: %r\n", name, status);

    BS->FreePool(buf);
}

void SpoofEfiVariables(RNG_STATE *rng)
{
    Print(L"[WORK] Spoofing EFI variables...\n");

    SpoofVariable(rng, &MsGuid, L"MachineId");
    SpoofVariable(rng, &MsGuid, L"HardwareConfig");

    SpoofVariableGuid(rng, &SmbiosNvGuid, L"SystemUuid");
    SpoofVariable(rng, &SmbiosNvGuid, L"SystemSerialNumber");
    SpoofVariable(rng, &SmbiosNvGuid, L"BaseboardSerialNumber");
    SpoofVariable(rng, &SmbiosNvGuid, L"ChassisSerialNumber");

    SpoofVariable(rng, &AmtGuid, L"AmtInfo");
    SpoofVariable(rng, &AmtGuid, L"MeBiosExtensionSetup");

    Print(L"[INFO] EFI variable spoofing pass complete\n");
}

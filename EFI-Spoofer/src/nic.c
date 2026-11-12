#include "general.h"
#include "nic.h"
#include "utils.h"

static EFI_GUID SnpGuid = {
    0xA19832B9, 0xAC25, 0x11D3,
    {0x9A, 0x2D, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D}
};

void SpoofNicMac(RNG_STATE *rng)
{
    UINTN handleCount = 0;
    EFI_HANDLE *handles = NULL;

    EFI_STATUS status = BS->LocateHandleBuffer(
        ByProtocol, &SnpGuid, NULL, &handleCount, &handles);

    if (EFI_ERROR(status) || handleCount == 0)
    {
        Print(L"[SKIP] No NIC found via SimpleNetwork protocol\n");
        return;
    }

    Print(L"[WORK] Spoofing MAC on %d NIC(s)...\n", handleCount);

    UINTN spoofed = 0;
    for (UINTN i = 0; i < handleCount; i++)
    {
        EFI_SIMPLE_NETWORK *snp = NULL;
        status = BS->HandleProtocol(handles[i], &SnpGuid, (VOID **)&snp);
        if (EFI_ERROR(status) || !snp)
            continue;

        if (snp->Mode->State == EfiSimpleNetworkStopped)
            snp->Start(snp);

        if (snp->Mode->State == EfiSimpleNetworkStarted)
            snp->Initialize(snp, 0, 0);

        if (snp->Mode->State != EfiSimpleNetworkInitialized)
        {
            Print(L"  [FAIL] NIC %d: could not initialize (state=%d)\n",
                  i, snp->Mode->State);
            continue;
        }

        EFI_MAC_ADDRESS oldMac;
        CopyMem(&oldMac, &snp->Mode->CurrentAddress, snp->Mode->HwAddressSize);

        EFI_MAC_ADDRESS newMac;
        SetMem(&newMac, sizeof(newMac), 0);
        RandomBytes(rng, (UINT8 *)&newMac, snp->Mode->HwAddressSize);
        newMac.Addr[0] &= 0xFE;
        newMac.Addr[0] |= 0x02;

        status = snp->StationAddress(snp, FALSE, &newMac);
        if (!EFI_ERROR(status))
        {
            Print(L"  [DONE] NIC %d: %02x:%02x:%02x:%02x:%02x:%02x -> "
                  L"%02x:%02x:%02x:%02x:%02x:%02x\n", i,
                  oldMac.Addr[0], oldMac.Addr[1], oldMac.Addr[2],
                  oldMac.Addr[3], oldMac.Addr[4], oldMac.Addr[5],
                  newMac.Addr[0], newMac.Addr[1], newMac.Addr[2],
                  newMac.Addr[3], newMac.Addr[4], newMac.Addr[5]);
            spoofed++;
        }
        else
        {
            Print(L"  [FAIL] NIC %d: StationAddress returned %r\n", i, status);
        }

        snp->Shutdown(snp);
        snp->Stop(snp);
    }

    BS->FreePool(handles);
    Print(L"[INFO] MAC spoofed on %d/%d NIC(s)\n", spoofed, handleCount);
}

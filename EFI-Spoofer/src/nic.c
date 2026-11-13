#include "general.h"
#include "nic.h"
#include "utils.h"

static EFI_GUID SnpGuid = {
    0xA19832B9, 0xAC25, 0x11D3,
    {0x9A, 0x2D, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D}
};

// Real OUI prefixes from common NIC vendors found in laptops
static const UINT8 REAL_OUIS[][3] = {
    {0x3C, 0x58, 0xC2},  // Intel
    {0xA4, 0xC3, 0xF0},  // Intel
    {0x48, 0x51, 0xB7},  // Intel
    {0x80, 0x61, 0x5F},  // Intel
    {0xB4, 0x6B, 0xFC},  // Intel
    {0xDC, 0x41, 0xA9},  // Intel
    {0x9C, 0xB6, 0xD0},  // Rivet Networks (Killer)
    {0x74, 0x56, 0x3C},  // Realtek
    {0x00, 0xE0, 0x4C},  // Realtek
    {0xD8, 0xBB, 0xC1},  // Realtek
    {0x04, 0x7B, 0xCB},  // Intel
    {0xF8, 0xE4, 0x3B},  // Intel
};

#define NUM_OUIS (sizeof(REAL_OUIS) / sizeof(REAL_OUIS[0]))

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

    Print(L"[WORK] Spoofing MAC on %d NIC(s) (realistic OUI)...\n", handleCount);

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

        // Pick a real OUI prefix
        UINTN ouiIdx = RngNext(rng) % NUM_OUIS;
        newMac.Addr[0] = REAL_OUIS[ouiIdx][0];
        newMac.Addr[1] = REAL_OUIS[ouiIdx][1];
        newMac.Addr[2] = REAL_OUIS[ouiIdx][2];

        // Random device-specific bytes
        newMac.Addr[3] = (UINT8)(RngNext(rng) & 0xFF);
        newMac.Addr[4] = (UINT8)(RngNext(rng) & 0xFF);
        newMac.Addr[5] = (UINT8)(RngNext(rng) & 0xFF);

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
    Print(L"[INFO] MAC spoofed on %d/%d NIC(s) with real vendor OUI\n",
          spoofed, handleCount);
}

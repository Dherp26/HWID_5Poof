#include "general.h"
#include "disk.h"
#include "utils.h"

static EFI_GUID DiskInfoProtocolGuid = {
    0xD432A67F, 0x14DC, 0x484B,
    {0xB3, 0xBB, 0x3F, 0x02, 0x91, 0x84, 0x93, 0x27}
};

static EFI_GUID DiskInfoAhciGuid = {
    0x9e498932, 0x4abc, 0x45af,
    {0xa3, 0x4d, 0x02, 0x47, 0x78, 0x7b, 0xe7, 0xc6}
};

static EFI_GUID DiskInfoIdeGuid = {
    0x5e948fe3, 0x26d3, 0x42b5,
    {0xaf, 0x17, 0x61, 0x02, 0x35, 0x8e, 0x30, 0xf7}
};

static EFI_GUID DiskInfoNvmeGuid = {
    0x3ab14680, 0x5d3f, 0x4a4d,
    {0xbc, 0xdc, 0xcc, 0x38, 0x00, 0x18, 0xc7, 0xf7}
};

typedef struct _EFI_DISK_INFO_PROTO EFI_DISK_INFO_PROTO;

typedef EFI_STATUS (EFIAPI *EFI_DISK_INFO_INQUIRY)(
    EFI_DISK_INFO_PROTO *This,
    VOID *InquiryData,
    UINT32 *InquiryDataSize
);

typedef EFI_STATUS (EFIAPI *EFI_DISK_INFO_IDENTIFY)(
    EFI_DISK_INFO_PROTO *This,
    VOID *IdentifyData,
    UINT32 *IdentifyDataSize
);

typedef EFI_STATUS (EFIAPI *EFI_DISK_INFO_SENSE_DATA)(
    EFI_DISK_INFO_PROTO *This,
    VOID *SenseData,
    UINT32 *SenseDataSize,
    UINT8 *SenseDataNumber
);

typedef EFI_STATUS (EFIAPI *EFI_DISK_INFO_WHICH_IDE)(
    EFI_DISK_INFO_PROTO *This,
    UINT32 *IdeChannel,
    UINT32 *IdeDevice
);

struct _EFI_DISK_INFO_PROTO {
    EFI_GUID                   Interface;
    EFI_DISK_INFO_INQUIRY      Inquiry;
    EFI_DISK_INFO_IDENTIFY     Identify;
    EFI_DISK_INFO_SENSE_DATA   SenseData;
    EFI_DISK_INFO_WHICH_IDE    WhichIde;
};

#pragma pack(1)
typedef struct {
    UINT16 config;
    UINT16 cylinders;
    UINT16 reserved1;
    UINT16 heads;
    UINT16 bytesPerTrack;
    UINT16 bytesPerSector;
    UINT16 sectorsPerTrack;
    UINT16 vendorUnique[3];
    CHAR8  serialNumber[20];
    UINT16 bufferType;
    UINT16 bufferSize;
    UINT16 eccSize;
    CHAR8  firmwareRev[8];
    CHAR8  modelNumber[40];
} ATA_IDENTIFY_PARTIAL;
#pragma pack()

static void RandomizeAtaString(RNG_STATE *rng, CHAR8 *str, UINTN len)
{
    char buf[64];
    UINTN genLen = (len < 63) ? len : 63;
    RandomAlphaNum(rng, buf, (int)genLen);

    for (UINTN i = 0; i < len; i += 2)
    {
        if (i + 1 < len)
        {
            str[i] = buf[i + 1];
            str[i + 1] = buf[i];
        }
    }
}

void SpoofDiskIdentity(RNG_STATE *rng)
{
    UINTN handleCount = 0;
    EFI_HANDLE *handles = NULL;

    EFI_STATUS status = BS->LocateHandleBuffer(
        ByProtocol, &DiskInfoProtocolGuid, NULL, &handleCount, &handles);

    if (EFI_ERROR(status) || handleCount == 0)
    {
        Print(L"[SKIP] No disks found via DiskInfo protocol\n");
        return;
    }

    Print(L"[WORK] Spoofing disk identity on %d device(s)...\n", handleCount);

    UINTN spoofed = 0;
    for (UINTN i = 0; i < handleCount; i++)
    {
        EFI_DISK_INFO_PROTO *diskInfo = NULL;
        status = BS->HandleProtocol(handles[i], &DiskInfoProtocolGuid,
                                    (VOID **)&diskInfo);
        if (EFI_ERROR(status) || !diskInfo)
            continue;

        int isAta = CompareGuid(&diskInfo->Interface, &DiskInfoAhciGuid)
                 || CompareGuid(&diskInfo->Interface, &DiskInfoIdeGuid);
        int isNvme = CompareGuid(&diskInfo->Interface, &DiskInfoNvmeGuid);

        if (isAta)
        {
            UINT8 identifyBuf[512];
            UINT32 identifySize = sizeof(identifyBuf);
            SetMem(identifyBuf, identifySize, 0);

            status = diskInfo->Identify(diskInfo, identifyBuf, &identifySize);
            if (!EFI_ERROR(status)
                && identifySize >= sizeof(ATA_IDENTIFY_PARTIAL))
            {
                ATA_IDENTIFY_PARTIAL *id = (ATA_IDENTIFY_PARTIAL *)identifyBuf;
                RandomizeAtaString(rng, id->serialNumber, 20);
                RandomizeAtaString(rng, id->firmwareRev, 8);
                RandomizeAtaString(rng, id->modelNumber, 40);

                Print(L"  [INFO] Disk %d (ATA): identity buffer spoofed\n", i);
                spoofed++;
            }
            else
            {
                Print(L"  [FAIL] Disk %d (ATA): Identify returned %r\n",
                      i, status);
            }
        }
        else if (isNvme)
        {
            UINT8 identifyBuf[4096];
            UINT32 identifySize = sizeof(identifyBuf);
            SetMem(identifyBuf, identifySize, 0);

            status = diskInfo->Identify(diskInfo, identifyBuf, &identifySize);
            if (!EFI_ERROR(status) && identifySize >= 384)
            {
                RandomAlphaNum(rng, (char *)(identifyBuf + 4), 20);
                RandomAlphaNum(rng, (char *)(identifyBuf + 24), 40);
                RandomAlphaNum(rng, (char *)(identifyBuf + 64), 8);

                Print(L"  [INFO] Disk %d (NVMe): identity buffer spoofed\n", i);
                spoofed++;
            }
            else
            {
                Print(L"  [FAIL] Disk %d (NVMe): Identify returned %r\n",
                      i, status);
            }
        }
        else
        {
            Print(L"  [SKIP] Disk %d: unknown interface type\n", i);
        }
    }

    BS->FreePool(handles);
    Print(L"[INFO] Disk identity spoofed on %d/%d device(s)\n",
          spoofed, handleCount);
    Print(L"[WARN] OS may re-read from hardware. Kernel driver still needed for disks.\n");
}

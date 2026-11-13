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

#define MAX_HOOKED_DISKS 16

typedef struct {
    EFI_DISK_INFO_PROTO     *proto;
    EFI_DISK_INFO_IDENTIFY   origIdentify;
    UINT8                    spoofedData[4096];
    UINT32                   spoofedSize;
    int                      isAta;
} HOOKED_DISK;

static HOOKED_DISK g_HookedDisks[MAX_HOOKED_DISKS];
static UINTN g_HookedCount = 0;

static HOOKED_DISK *FindHookedDisk(EFI_DISK_INFO_PROTO *proto)
{
    for (UINTN i = 0; i < g_HookedCount; i++)
    {
        if (g_HookedDisks[i].proto == proto)
            return &g_HookedDisks[i];
    }
    return NULL;
}

static EFI_STATUS EFIAPI HookedIdentify(
    EFI_DISK_INFO_PROTO *This,
    VOID *IdentifyData,
    UINT32 *IdentifyDataSize)
{
    HOOKED_DISK *hd = FindHookedDisk(This);
    if (hd && hd->spoofedSize > 0 && IdentifyData && IdentifyDataSize)
    {
        if (*IdentifyDataSize < hd->spoofedSize)
        {
            *IdentifyDataSize = hd->spoofedSize;
            return EFI_BUFFER_TOO_SMALL;
        }
        CopyMem(IdentifyData, hd->spoofedData, hd->spoofedSize);
        *IdentifyDataSize = hd->spoofedSize;
        return EFI_SUCCESS;
    }

    if (hd)
        return hd->origIdentify(This, IdentifyData, IdentifyDataSize);

    return EFI_UNSUPPORTED;
}

// ATA strings are byte-swapped in pairs
static void WriteAtaString(CHAR8 *field, const char *src, UINTN fieldLen)
{
    UINTN srcLen = 0;
    while (src[srcLen]) srcLen++;

    for (UINTN i = 0; i < fieldLen; i += 2)
    {
        char c0 = (i < srcLen) ? src[i] : ' ';
        char c1 = (i + 1 < srcLen) ? src[i + 1] : ' ';
        if (i + 1 < fieldLen)
        {
            field[i] = c1;      // ATA byte-swap
            field[i + 1] = c0;
        }
    }
}

static void GenRealisticAtaSerial(RNG_STATE *rng, char *buf)
{
    // Samsung NVMe/SSD serial format: "S" + 3 alphanum + "N" + 7 digits (like S6B2NS0T123456)
    // WD: "WD-WMC" + 7 alphanum
    // Seagate: 8 alphanum
    int style = RngNext(rng) % 3;
    if (style == 0)
    {
        buf[0] = 'S';
        RandomAlphaNum(rng, buf + 1, 3);
        buf[4] = 'N';
        RandomDigits(rng, buf + 5, 7);
        buf[12] = '\0';
    }
    else if (style == 1)
    {
        buf[0] = 'W'; buf[1] = 'D'; buf[2] = '-';
        buf[3] = 'W'; buf[4] = 'M'; buf[5] = 'C';
        RandomAlphaNum(rng, buf + 6, 7);
        buf[13] = '\0';
    }
    else
    {
        RandomAlphaNum(rng, buf, 8);
        buf[8] = '\0';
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
                char serial[20];
                GenRealisticAtaSerial(rng, serial);
                WriteAtaString(id->serialNumber, serial, 20);
                // Keep firmwareRev and modelNumber — not unique identifiers

                if (g_HookedCount < MAX_HOOKED_DISKS)
                {
                    HOOKED_DISK *hd = &g_HookedDisks[g_HookedCount];
                    hd->proto = diskInfo;
                    hd->origIdentify = diskInfo->Identify;
                    CopyMem(hd->spoofedData, identifyBuf, identifySize);
                    hd->spoofedSize = identifySize;
                    hd->isAta = 1;
                    diskInfo->Identify = HookedIdentify;
                    g_HookedCount++;

                    Print(L"  [DONE] Disk %d (ATA): spoofed + hooked\n", i);
                }
                else
                {
                    Print(L"  [INFO] Disk %d (ATA): spoofed (no hook slot)\n", i);
                }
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
                // NVMe Identify Controller: only spoof serial (offset 4, 20 bytes)
                // Keep model (offset 24) and firmware (offset 64)
                char nvmeSerial[24];
                GenRealisticAtaSerial(rng, nvmeSerial);
                UINTN slen = 0;
                while (nvmeSerial[slen]) slen++;
                CopyMem(identifyBuf + 4, nvmeSerial, slen);
                for (UINTN pad = slen; pad < 20; pad++)
                    identifyBuf[4 + pad] = ' ';

                if (g_HookedCount < MAX_HOOKED_DISKS)
                {
                    HOOKED_DISK *hd = &g_HookedDisks[g_HookedCount];
                    hd->proto = diskInfo;
                    hd->origIdentify = diskInfo->Identify;
                    CopyMem(hd->spoofedData, identifyBuf, identifySize);
                    hd->spoofedSize = identifySize;
                    hd->isAta = 0;
                    diskInfo->Identify = HookedIdentify;
                    g_HookedCount++;

                    Print(L"  [DONE] Disk %d (NVMe): spoofed + hooked\n", i);
                }
                else
                {
                    Print(L"  [INFO] Disk %d (NVMe): spoofed (no hook slot)\n", i);
                }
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
    Print(L"[INFO] Disk identity spoofed+hooked on %d/%d device(s)\n",
          spoofed, handleCount);
}

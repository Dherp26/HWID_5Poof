#include "general.h"
#include "tpm.h"
#include "utils.h"

static EFI_GUID Tcg2Guid = {
    0x607f766c, 0x7455, 0x42be,
    {0x93, 0x0b, 0xe4, 0xd7, 0x6d, 0xb2, 0x72, 0x0f}
};

typedef struct {
    UINT8 Major;
    UINT8 Minor;
} TCG2_VERSION;

typedef struct {
    UINT8 Size;
    TCG2_VERSION StructureVersion;
    TCG2_VERSION ProtocolVersion;
    UINT32 HashAlgorithmBitmap;
    UINT32 SupportedEventLogs;
    BOOLEAN TPMPresentFlag;
    UINT16 MaxCommandSize;
    UINT16 MaxResponseSize;
    UINT32 ManufacturerID;
    UINT32 NumberOfPCRBanks;
    UINT32 ActivePcrBanks;
} TCG2_BOOT_SERVICE_CAPABILITY;

typedef struct _TCG2_PROTOCOL TCG2_PROTOCOL;

typedef EFI_STATUS (EFIAPI *TCG2_GET_CAPABILITY)(
    TCG2_PROTOCOL *This,
    TCG2_BOOT_SERVICE_CAPABILITY *ProtocolCapability
);

typedef EFI_STATUS (EFIAPI *TCG2_GET_EVENT_LOG)(
    TCG2_PROTOCOL *This,
    UINT32 EventLogFormat,
    EFI_PHYSICAL_ADDRESS *EventLogLocation,
    EFI_PHYSICAL_ADDRESS *EventLogLastEntry,
    BOOLEAN *EventLogTruncated
);

typedef EFI_STATUS (EFIAPI *TCG2_HASH_LOG_EXTEND_EVENT)(
    TCG2_PROTOCOL *This,
    UINT64 Flags,
    EFI_PHYSICAL_ADDRESS DataToHash,
    UINT64 DataToHashLen,
    VOID *EfiTcgEvent
);

typedef EFI_STATUS (EFIAPI *TCG2_SUBMIT_COMMAND)(
    TCG2_PROTOCOL *This,
    UINT32 InputParameterBlockSize,
    UINT8 *InputParameterBlock,
    UINT32 OutputParameterBlockSize,
    UINT8 *OutputParameterBlock
);

typedef EFI_STATUS (EFIAPI *TCG2_GET_ACTIVE_PCR_BANKS)(
    TCG2_PROTOCOL *This,
    UINT32 *ActivePcrBanks
);

typedef EFI_STATUS (EFIAPI *TCG2_SET_ACTIVE_PCR_BANKS)(
    TCG2_PROTOCOL *This,
    UINT32 ActivePcrBanks
);

typedef EFI_STATUS (EFIAPI *TCG2_GET_RESULT)(
    TCG2_PROTOCOL *This,
    UINT32 *OperationPresent,
    UINT32 *Response
);

struct _TCG2_PROTOCOL {
    TCG2_GET_CAPABILITY GetCapability;
    TCG2_GET_EVENT_LOG GetEventLog;
    TCG2_HASH_LOG_EXTEND_EVENT HashLogExtendEvent;
    TCG2_SUBMIT_COMMAND SubmitCommand;
    TCG2_GET_ACTIVE_PCR_BANKS GetActivePcrBanks;
    TCG2_SET_ACTIVE_PCR_BANKS SetActivePcrBanks;
    TCG2_GET_RESULT GetResultOfSetActivePcrBanks;
};

#define TPM2_CC_READ_PUBLIC     0x00000173
#define TPM2_CC_GET_CAPABILITY  0x0000017A
#define TPM2_CC_PCR_READ        0x0000017E

#define TPM_CAP_TPM_PROPERTIES  0x00000006
#define TPM_PT_MANUFACTURER     0x00000105
#define TPM_PT_VENDOR_STRING_1  0x00000106
#define TPM_PT_VENDOR_STRING_4  0x00000109
#define TPM_PT_FIRMWARE_V1      0x0000010B
#define TPM_PT_FIRMWARE_V2      0x0000010C

static inline UINT32 Swap32(UINT32 v) {
    return ((v >> 24) & 0xFF) |
           ((v >> 8)  & 0xFF00) |
           ((v << 8)  & 0xFF0000) |
           ((v << 24) & 0xFF000000);
}

static TCG2_GET_CAPABILITY OrigGetCapability = NULL;
static TCG2_SUBMIT_COMMAND OrigSubmitCommand = NULL;
static RNG_STATE *TpmRng = NULL;
static UINT32 FakeManufacturerID = 0;

static UINT32 KnownManufacturers[] = {
    0x49465800, // IFX  - Infineon
    0x53544D20, // STM  - STMicroelectronics
    0x41544D4C, // ATML - Atmel
    0x4E544300, // NTC  - Nuvoton
    0x524F4343, // ROCC - Futurex
};

static EFI_STATUS EFIAPI HookedGetCapability(
    TCG2_PROTOCOL *This,
    TCG2_BOOT_SERVICE_CAPABILITY *Cap)
{
    EFI_STATUS status = OrigGetCapability(This, Cap);
    if (!EFI_ERROR(status) && Cap)
        Cap->ManufacturerID = FakeManufacturerID;
    return status;
}

static EFI_STATUS EFIAPI HookedSubmitCommand(
    TCG2_PROTOCOL *This,
    UINT32 InSize,  UINT8 *InBuf,
    UINT32 OutSize, UINT8 *OutBuf)
{
    EFI_STATUS status = OrigSubmitCommand(This, InSize, InBuf, OutSize, OutBuf);
    if (EFI_ERROR(status) || !InBuf || InSize < 10 || !OutBuf || OutSize < 10)
        return status;

    UINT32 respCode = Swap32(*(UINT32 *)(OutBuf + 6));
    if (respCode != 0)
        return status;

    UINT32 cmdCode  = Swap32(*(UINT32 *)(InBuf + 6));
    UINT32 respSize = Swap32(*(UINT32 *)(OutBuf + 2));

    if (cmdCode == TPM2_CC_GET_CAPABILITY && respSize > 19) {
        UINT8  *data    = OutBuf + 10;
        UINT32  dataLen = respSize - 10;
        UINT32  cap     = Swap32(*(UINT32 *)(data + 1));
        UINT32  count   = Swap32(*(UINT32 *)(data + 5));

        if (cap == TPM_CAP_TPM_PROPERTIES && dataLen >= 9) {
            UINT8 *props = data + 9;
            UINT32 remain = dataLen - 9;

            for (UINT32 i = 0; i < count && (i * 8 + 8) <= remain; i++) {
                UINT32  prop   = Swap32(*(UINT32 *)(props + i * 8));
                UINT32 *valPtr = (UINT32 *)(props + i * 8 + 4);

                if (prop == TPM_PT_MANUFACTURER)
                    *valPtr = Swap32(FakeManufacturerID);
                else if (prop >= TPM_PT_VENDOR_STRING_1 && prop <= TPM_PT_VENDOR_STRING_4)
                    *valPtr = Swap32(RngNext(TpmRng));
                else if (prop == TPM_PT_FIRMWARE_V1 || prop == TPM_PT_FIRMWARE_V2)
                    *valPtr = Swap32(RngNext(TpmRng) & 0x00FFFFFF);
            }
        }
    }
    else if (cmdCode == TPM2_CC_READ_PUBLIC && respSize > 14) {
        UINT8  *data    = OutBuf + 10;
        UINT32  dataLen = respSize - 10;

        if (dataLen >= 2) {
            UINT16 pubSize = (UINT16)(data[0] << 8 | data[1]);
            if (pubSize > 10 && (UINT32)(pubSize + 2) <= dataLen) {
                UINT8 *pub = data + 2;
                UINT16 authPolSz = (UINT16)(pub[8] << 8 | pub[9]);
                UINT32 keyStart = 10 + authPolSz + 6;
                if (keyStart < pubSize)
                    RandomBytes(TpmRng, pub + keyStart, pubSize - keyStart);
            }
        }
    }
    else if (cmdCode == TPM2_CC_PCR_READ && respSize > 14) {
        UINT8  *data    = OutBuf + 10;
        UINT32  dataLen = respSize - 10;

        if (dataLen >= 8) {
            UINT32 selCount = Swap32(*(UINT32 *)(data + 4));
            UINT32 off = 8;

            for (UINT32 s = 0; s < selCount && off + 3 <= dataLen; s++) {
                UINT8 selSz = data[off + 2];
                off += 3 + selSz;
            }

            if (off + 4 <= dataLen) {
                UINT32 dgCount = Swap32(*(UINT32 *)(data + off));
                off += 4;
                for (UINT32 d = 0; d < dgCount && off + 2 <= dataLen; d++) {
                    UINT16 dgSz = (UINT16)(data[off] << 8 | data[off + 1]);
                    off += 2;
                    if (off + dgSz <= dataLen)
                        RandomBytes(TpmRng, data + off, dgSz);
                    off += dgSz;
                }
            }
        }
    }

    return status;
}

void SpoofTpm(RNG_STATE *rng)
{
    TpmRng = rng;

    UINT32 idx = (UINT32)(RngNext(rng) % ARRAY_SIZE(KnownManufacturers));
    FakeManufacturerID = KnownManufacturers[idx];

    TCG2_PROTOCOL *tcg2 = NULL;
    EFI_STATUS status = BS->LocateProtocol(&Tcg2Guid, NULL, (VOID **)&tcg2);

    if (EFI_ERROR(status) || !tcg2) {
        Print(L"[SKIP] TPM2 not available (no TCG2 protocol)\n");
        return;
    }

    TCG2_BOOT_SERVICE_CAPABILITY cap;
    cap.Size = sizeof(cap);
    status = tcg2->GetCapability(tcg2, &cap);
    if (EFI_ERROR(status)) {
        Print(L"[FAIL] TPM2 GetCapability: %r\n", status);
        return;
    }

    UINT32 origMfg = cap.ManufacturerID;
    Print(L"[INFO] TPM2 manufacturer: 0x%08x\n", origMfg);

    OrigGetCapability = tcg2->GetCapability;
    tcg2->GetCapability = HookedGetCapability;

    OrigSubmitCommand = tcg2->SubmitCommand;
    tcg2->SubmitCommand = HookedSubmitCommand;

    Print(L"[DONE] TPM2: 0x%08x -> 0x%08x\n", origMfg, FakeManufacturerID);
    Print(L"[DONE] Hooked: GetCapability, SubmitCommand (ReadPublic/PCR_Read)\n");
}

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

/* TCG event log format constants */
#define EV_EFI_BOOT_SERVICES_APPLICATION 0x80000003
#define EV_SEPARATOR                     0x00000004
#define TCG2_EVENT_LOG_FORMAT_TCG_2      0x00000002
#define TCG2_EVENT_LOG_FORMAT_TCG_1_2    0x00000001

#define TPM_ALG_SHA1   0x0004
#define TPM_ALG_SHA256 0x000B

/* TCG1 (SHA-1) event log entry */
#pragma pack(push, 1)
typedef struct {
    UINT32 PCRIndex;
    UINT32 EventType;
    UINT8  Digest[20]; /* SHA-1 */
    UINT32 EventSize;
    /* UINT8 Event[EventSize] follows */
} TCG_PCR_EVENT;

/* TCG2 event header */
typedef struct {
    UINT32 PCRIndex;
    UINT32 EventType;
    UINT32 DigestCount;
    /* TPMT_HA Digests[DigestCount] follows, then UINT32 EventSize, then event data */
} TCG_PCR_EVENT2_HDR;
#pragma pack(pop)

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
static TCG2_GET_EVENT_LOG OrigGetEventLog = NULL;
static TCG2_HASH_LOG_EXTEND_EVENT OrigHashLogExtendEvent = NULL;
static RNG_STATE *TpmRng = NULL;
static UINT32 FakeManufacturerID = 0;

/* Snapshot of the event log taken BEFORE hwid.efi was loaded */
static EFI_PHYSICAL_ADDRESS CleanLogLocation = 0;
static EFI_PHYSICAL_ADDRESS CleanLogLastEntry = 0;
static BOOLEAN CleanLogCaptured = FALSE;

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

/*
 * Event log hook: return the snapshot taken before hwid.efi appeared
 * in the log. This hides PreLoader + hwid.efi from Vanguard's
 * measured boot verification.
 */
static EFI_STATUS EFIAPI HookedGetEventLog(
    TCG2_PROTOCOL *This,
    UINT32 EventLogFormat,
    EFI_PHYSICAL_ADDRESS *EventLogLocation,
    EFI_PHYSICAL_ADDRESS *EventLogLastEntry,
    BOOLEAN *EventLogTruncated)
{
    if (CleanLogCaptured) {
        if (EventLogLocation)
            *EventLogLocation = CleanLogLocation;
        if (EventLogLastEntry)
            *EventLogLastEntry = CleanLogLastEntry;
        if (EventLogTruncated)
            *EventLogTruncated = FALSE;
        return EFI_SUCCESS;
    }
    return OrigGetEventLog(This, EventLogFormat,
                           EventLogLocation, EventLogLastEntry, EventLogTruncated);
}

/*
 * Block new event log entries from being recorded after our snapshot.
 * This prevents hwid.efi's chainload of bootmgfw.efi from adding
 * entries that would show an abnormal boot path.
 */
static EFI_STATUS EFIAPI HookedHashLogExtendEvent(
    TCG2_PROTOCOL *This,
    UINT64 Flags,
    EFI_PHYSICAL_ADDRESS DataToHash,
    UINT64 DataToHashLen,
    VOID *EfiTcgEvent)
{
    /* Silently succeed without actually extending */
    (void)This; (void)Flags; (void)DataToHash;
    (void)DataToHashLen; (void)EfiTcgEvent;
    return EFI_SUCCESS;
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
    /* PCR_Read: don't randomize — keep real PCR values so Secure Boot
       attestation looks normal to Vanguard */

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

    /*
     * Capture event log snapshot BEFORE we install hooks.
     * At this point, only firmware + PreLoader are in the log.
     * We'll serve this snapshot to callers, hiding hwid.efi and
     * any images we chainload from the measured boot log.
     */
    OrigGetEventLog = tcg2->GetEventLog;
    status = OrigGetEventLog(tcg2, TCG2_EVENT_LOG_FORMAT_TCG_2,
                             &CleanLogLocation, &CleanLogLastEntry, NULL);
    if (!EFI_ERROR(status) && CleanLogLocation != 0) {
        CleanLogCaptured = TRUE;
        Print(L"[DONE] Event log snapshot captured (clean state)\n");
    } else {
        status = OrigGetEventLog(tcg2, TCG2_EVENT_LOG_FORMAT_TCG_1_2,
                                 &CleanLogLocation, &CleanLogLastEntry, NULL);
        if (!EFI_ERROR(status) && CleanLogLocation != 0) {
            CleanLogCaptured = TRUE;
            Print(L"[DONE] Event log snapshot captured (TCG 1.2 format)\n");
        } else {
            Print(L"[WARN] Could not capture event log snapshot\n");
        }
    }

    /* Install all hooks */
    OrigGetCapability = tcg2->GetCapability;
    tcg2->GetCapability = HookedGetCapability;

    OrigSubmitCommand = tcg2->SubmitCommand;
    tcg2->SubmitCommand = HookedSubmitCommand;

    tcg2->GetEventLog = HookedGetEventLog;

    OrigHashLogExtendEvent = tcg2->HashLogExtendEvent;
    tcg2->HashLogExtendEvent = HookedHashLogExtendEvent;

    Print(L"[DONE] TPM2: mfg 0x%08x -> 0x%08x\n", origMfg, FakeManufacturerID);
    Print(L"[DONE] Hooked: GetCapability, SubmitCommand, GetEventLog, HashLogExtendEvent\n");
}

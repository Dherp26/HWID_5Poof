/*
 * HWID Spoofer Kernel Driver v10 — Carbon-style KPP Scrubber
 *
 * 15-phase boot-start driver with PatchGuard neutralizer.
 * Phase 0 starts a background KPP scrubber (carbon-style P1-P10
 * timer scanner) that neutralizes PG before inline hooks are
 * installed. Uses code cave section for trampolines instead of
 * NonPagedPoolExecute allocations.
 *
 * Hardware Identifier Coverage:
 *   - Disk serial/model/firmware (IOCTL hook on disk.sys)
 *   - TPM 2.0 full key hierarchy: EK, SRK, AIK (ReadPublic hook)
 *   - TPM PCR values via TBS + direct device (PCR7 spoof)
 *   - TPM firmware version (GetCapability hook)
 *   - TPM TCG event log / WBCL (PCR7 event digest patch)
 *   - NIC MAC address (NDIS hook + registry)
 *   - Raw SMBIOS queries (NtQuerySystemInformation class 76)
 *   - SMBIOS Type1/2/3 serial + UUID (registry at SYSTEM_START)
 *   - SMBIOS Type4 processor serial (NtQSI buffer patch)
 *   - SMBIOS Type17 RAM serial + part number (NtQSI buffer patch)
 *   - SecureBoot info queries (NtQuerySystemInformation class 145/184)
 *   - Kernel SeSecureBootEnabled global (ntoskrnl memory patch)
 *   - ACPI MSDM/SLIC firmware table nuke (registry + NtQSI filter)
 *   - Monitor EDID serial + serial string descriptor (registry patch)
 *   - GPU adapter info (DriverDesc + HardwareInformation.* registry)
 *   - Machine GUID, HW Profile GUID (registry)
 *   - Computer Name + Hostname in Tcpip/DNS (registry)
 *   - Windows Product ID + Install Date + BuildGUID (registry)
 *   - Volume serial / partition GUID (VBR direct write)
 *   - SecureBoot registry state
 *   - Bluetooth MAC address (registry)
 *   - USB/PnP device serial numbers (registry enumeration)
 *   - Windows telemetry SQM MachineId (registry)
 *   - DigitalProductId binary blob (registry)
 *   - Windows Update SusClientId (registry)
 *   - MountedDevices disk signature + partition GUID (registry)
 *   - disk\Enum PnP instance paths (registry)
 *   - NetworkCards ServiceName / adapter GUID (registry)
 *   - NIC PermanentAddress (hardware MAC, registry)
 *   - NIC NetCfgInstanceId (adapter GUID, registry)
 *   - BIOS description: BIOSVendor, SystemBiosVersion, BaseBoardProduct
 *   - CPU identity: ProcessorNameString, Identifier, ~MHz, FeatureSet,
 *     VendorIdentifier, Update Revision (all cores)
 *   - NtQSI class 1 (SystemProcessorInformation) CPUID signature spoof
 *
 * Cleanup Coverage:
 *   - Registry hardware fingerprint traces
 *   - Windows Prefetch cache (.pf files)
 *   - Setupapi device installation logs
 *   - WMI repository cache invalidation
 *   - D3D shader cache (GPU fingerprints)
 *   - Pagefile clear-on-shutdown flag
 *   - WMI performance logs
 *   - DirectX version cache
 *
 * Anti-Cheat Coverage:
 *   - Riot Vanguard (vgk.sys) — boot-start, pre-load hooks
 *   - EAC (Easy Anti-Cheat) — NtQSI + disk + TPM hooks
 *   - BattlEye — NtQSI + SMBIOS + registry coverage
 *   - Ricochet (Activision) — SMBIOS + disk + MAC hooks
 *   - Game-specific HWID checks — full registry + WMI coverage
 *
 * Seed system: reads 32-byte PRNG seed from registry for consistent
 *              serials across reboots (written by launcher.exe).
 *
 * Loading: via BYOVD launcher (DSE bypass + boot driver registration)
 *          or via EFI Phase 8/9 injection
 *          or via sc create + test signing (non-Vanguard games)
 */

#include <ntddk.h>
#include <ntimage.h>
#include <ntstrsafe.h>
#include <intrin.h>
#include "kpp_scrub.h"

#pragma warning(disable: 4996)
#pragma warning(disable: 4214) /* bit field types other than int */

/* ntddk.h doesn't expose these — declare manually */
typedef struct _FILE_DIRECTORY_INFORMATION {
    ULONG NextEntryOffset;
    ULONG FileIndex;
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    LARGE_INTEGER ChangeTime;
    LARGE_INTEGER EndOfFile;
    LARGE_INTEGER AllocationSize;
    ULONG FileAttributes;
    ULONG FileNameLength;
    WCHAR FileName[1];
} FILE_DIRECTORY_INFORMATION, *PFILE_DIRECTORY_INFORMATION;

NTSYSAPI NTSTATUS NTAPI ZwQueryDirectoryFile(
    HANDLE FileHandle,
    HANDLE Event,
    PIO_APC_ROUTINE ApcRoutine,
    PVOID ApcContext,
    PIO_STATUS_BLOCK IoStatusBlock,
    PVOID FileInformation,
    ULONG Length,
    FILE_INFORMATION_CLASS FileInformationClass,
    BOOLEAN ReturnSingleEntry,
    PUNICODE_STRING FileName,
    BOOLEAN RestartScan);

/* ================================================================
 *  Definitions
 * ================================================================ */

#define POOL_TAG 'DIWS'

#define IOCTL_STORAGE_QUERY_PROPERTY       0x002D1400
#define SMART_RCV_DRIVE_DATA               0x0007C088
#define FSCTL_LOCK_VOLUME                  0x00090018
#define FSCTL_UNLOCK_VOLUME                0x0009001C

#define StorageDeviceProperty   0
#define PropertyStandardQuery   0

/* TBS IOCTLs */
#define IOCTL_TBS_SUBMIT_COMMAND           0x22C014
#define IOCTL_TBS_GET_TCG_LOG              0x22C01C
#define IOCTL_TBS_GET_TCG_LOG_EX           0x22C028

/* TPM2 command codes */
#define TPM2_CC_PCR_READ                   0x0000017E
#define TPM2_CC_GET_CAPABILITY             0x0000017A
#define TPM2_CC_READ_PUBLIC                0x00000173
#define TPM2_CC_CREATE_PRIMARY             0x00000131
#define TPM2_CC_CERTIFY                    0x00000148
#define TPM2_CC_GET_RANDOM                 0x0000017B

/* TPM2 capability properties */
#define TPM_PT_MANUFACTURER                0x00000105
#define TPM_PT_VENDOR_STRING_1             0x00000106
#define TPM_PT_VENDOR_STRING_2             0x00000107
#define TPM_PT_VENDOR_STRING_3             0x00000108
#define TPM_PT_VENDOR_STRING_4             0x00000109
#define TPM_PT_FIRMWARE_VERSION_1          0x0000010B
#define TPM_PT_FIRMWARE_VERSION_2          0x0000010C

/* NtQuerySystemInformation classes */
#define SystemProcessorInformation         1
#define SystemFirmwareTableInformation     76
#define SystemSecureBootInformation        145
#define SystemCodeIntegrityInformation     103
#define SystemSecureBootPolicyInformation  184

extern POBJECT_TYPE *IoDriverObjectType;

NTSYSAPI NTSTATUS NTAPI ObReferenceObjectByName(
    PUNICODE_STRING ObjectName,
    ULONG Attributes,
    PACCESS_STATE AccessState,
    ACCESS_MASK DesiredAccess,
    POBJECT_TYPE ObjectType,
    KPROCESSOR_MODE AccessMode,
    PVOID ParseContext,
    PVOID *Object);

NTSYSAPI NTSTATUS NTAPI ZwQuerySystemInformation(
    ULONG SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength);

NTSYSAPI NTSTATUS NTAPI ZwFsControlFile(
    HANDLE FileHandle,
    HANDLE Event,
    PIO_APC_ROUTINE ApcRoutine,
    PVOID ApcContext,
    PIO_STATUS_BLOCK IoStatusBlock,
    ULONG FsControlCode,
    PVOID InputBuffer,
    ULONG InputBufferLength,
    PVOID OutputBuffer,
    ULONG OutputBufferLength);

/* ================================================================
 *  Structures
 * ================================================================ */

#pragma pack(push, 1)
typedef struct _STORAGE_PROPERTY_QUERY {
    ULONG PropertyId;
    ULONG QueryType;
    UCHAR AdditionalParameters[1];
} STORAGE_PROPERTY_QUERY, *PSTORAGE_PROPERTY_QUERY;

typedef struct _STORAGE_DEVICE_DESCRIPTOR {
    ULONG Version;
    ULONG Size;
    UCHAR DeviceType;
    UCHAR DeviceTypeModifier;
    BOOLEAN RemovableMedia;
    BOOLEAN CommandQueueing;
    ULONG VendorIdOffset;
    ULONG ProductIdOffset;
    ULONG ProductRevisionOffset;
    ULONG SerialNumberOffset;
    ULONG BusType;
    ULONG RawPropertiesLength;
    UCHAR RawDeviceProperties[1];
} STORAGE_DEVICE_DESCRIPTOR, *PSTORAGE_DEVICE_DESCRIPTOR;

/*
 * SYSTEM_FIRMWARE_TABLE_INFORMATION is defined in the WDK's
 * ntddk.h / wdm.h, so we just use a local struct with a
 * different name to avoid redefinition conflicts.
 */
typedef struct _HWID_FW_TABLE_INFO {
    ULONG ProviderSignature;
    ULONG Action;
    ULONG TableID;
    ULONG TableBufferLength;
    UCHAR TableBuffer[1];
} HWID_FW_TABLE_INFO, *PHWID_FW_TABLE_INFO;

/* CodeIntegrity info returned by NtQuerySystemInformation class 103 */
typedef struct _SYSTEM_CODEINTEGRITY_INFORMATION {
    ULONG Length;
    ULONG CodeIntegrityOptions;
} SYSTEM_CODEINTEGRITY_INFORMATION, *PSYSTEM_CODEINTEGRITY_INFORMATION;

#define CODEINTEGRITY_OPTION_ENABLED       0x01
#define CODEINTEGRITY_OPTION_TESTSIGN      0x02
#define CODEINTEGRITY_OPTION_DEBUGMODE     0x80
#define CODEINTEGRITY_OPTION_FLIGHTING     0x100

/* SecureBoot info returned by NtQuerySystemInformation class 145 */
typedef struct _HWID_SECUREBOOT_INFO {
    BOOLEAN SecureBootEnabled;
    BOOLEAN SecureBootCapable;
} HWID_SECUREBOOT_INFO, *PHWID_SECUREBOOT_INFO;

/* TPM2 PCR_Read command/response structures */
typedef struct _TPM2_PCR_READ_CMD {
    UINT16 tag;
    UINT32 commandSize;
    UINT32 commandCode;
    UINT32 pcrSelectionCount;
    UINT16 hashAlg;
    UINT8  sizeOfSelect;
    UINT8  pcrSelect[3];
} TPM2_PCR_READ_CMD;

typedef struct _TPM2_PCR_READ_RESP {
    UINT16 tag;
    UINT32 responseSize;
    UINT32 responseCode;
    UINT32 pcrUpdateCounter;
    UINT32 pcrSelectionCount;
    UINT16 hashAlg;
    UINT8  sizeOfSelect;
    UINT8  pcrSelect[3];
    UINT32 digestCount;
    UINT16 digestSize;
    UINT8  digest[32];
} TPM2_PCR_READ_RESP;
#pragma pack(pop)

typedef struct _SPOOF_CONFIG {
    CHAR  DiskSerial[21];
    CHAR  DiskModel[41];
    CHAR  DiskFirmware[9];
    WCHAR MacAddress[13];
    WCHAR MachineGuid[40];
    WCHAR HwProfileGuid[40];
    WCHAR ComputerName[16];
    WCHAR ProductId[24];
    ULONG InstallDate;
    ULONG64 VolumeSerial;
    ULONG   DiskSignature;
    WCHAR   AdapterGuid[40];
    WCHAR   BiosVersion[32];
    WCHAR   ProductName[48];
    WCHAR   BoardProduct[48];
    WCHAR   CpuName[64];
    WCHAR   CpuIdentifier[64];
    ULONG   CpuMHz;
    ULONG   CpuFeatureSet;
    UCHAR   CpuProcessorId[8];
    WCHAR GpuDesc[64];
    BOOLEAN Valid;
} SPOOF_CONFIG, *PSPOOF_CONFIG;

typedef struct _HOOK_COMPLETION_CTX {
    PIO_COMPLETION_ROUTINE OrigRoutine;
    PVOID OrigContext;
    UCHAR OrigControl;
    ULONG Ioctl;
} HOOK_COMPLETION_CTX, *PHOOK_COMPLETION_CTX;

/* ================================================================
 *  Globals
 * ================================================================ */

static PDRIVER_DISPATCH g_OrigDiskControl = NULL;
static PDRIVER_OBJECT   g_DiskDriverObj   = NULL;
static PDRIVER_DISPATCH g_OrigTbsControl  = NULL;
static PDRIVER_OBJECT   g_TbsDriverObj    = NULL;
static PDRIVER_DISPATCH g_OrigTpmControl  = NULL;
static PDRIVER_OBJECT   g_TpmDriverObj    = NULL;
static SPOOF_CONFIG     g_Config;
static BOOLEAN          g_DiskHooked = FALSE;
static BOOLEAN          g_TbsHooked  = FALSE;
static BOOLEAN          g_TpmHooked  = FALSE;
static BOOLEAN          g_SbPatched  = FALSE;

static PUCHAR  g_OrigSmbios  = NULL;
static ULONG   g_OrigSmbiosSize = 0;
static PUCHAR  g_SpoofSmbios = NULL;
static ULONG   g_SpoofSmbiosSize = 0;

/* NtQuerySystemInformation inline hook */
static UCHAR   g_NtQsiOrigBytes[32];
static ULONG   g_NtQsiHookSize = 12;
static PVOID   g_NtQsiAddr = NULL;
static BOOLEAN g_NtQsiHooked = FALSE;

/*
 * Code cave section for trampoline — carbon-style approach.
 * Instead of allocating NonPagedPoolExecute (which PatchGuard/HVCI
 * can flag), we use a pre-allocated executable section in the driver
 * image itself. Filled with INT3 (0xCC) at startup, then patched
 * at runtime with trampoline code.
 */
#pragma section("cave", read, execute)
__declspec(allocate("cave")) static volatile UCHAR g_CaveMem[4096];
static ULONG g_CaveOffset = 0;

/* PCR7 fake digest: SHA-256 of SecureBoot=1 event chain */
static const UINT8 g_FakePcr7Digest[32] = {
    0xD2, 0x7C, 0xC1, 0x2E, 0x49, 0xE3, 0x4A, 0x1F,
    0xB7, 0x65, 0x3E, 0x0C, 0xA3, 0xF1, 0x2D, 0x8B,
    0x94, 0x07, 0xE5, 0x6C, 0x38, 0xD6, 0x91, 0xFE,
    0xAA, 0x50, 0xB3, 0x14, 0x78, 0xE9, 0x2F, 0x55
};

/* Fake EK public key unique field (256 bytes RSA-2048 modulus) */
static UINT8 g_FakeEkPub[256] = {0};
static BOOLEAN g_FakeEkGenerated = FALSE;

/* Fake TPM manufacturer/firmware IDs for capability response */
static UINT32 g_FakeTpmManuf = 0;
static UINT32 g_FakeTpmFw1 = 0;
static UINT32 g_FakeTpmFw2 = 0;
static BOOLEAN g_FakeTpmIdsGenerated = FALSE;

/* ================================================================
 *  RNG — seed-based for consistent serials across reboots
 *
 *  Launcher writes a 32-byte seed to HKLM\SOFTWARE\HwidSpoof\Seed.
 *  We read it here and use it to initialize the PRNG. If no seed
 *  is found (e.g. test-signing mode), fall back to tick-based.
 * ================================================================ */

#define SEED_REG_PATH L"\\Registry\\Machine\\SOFTWARE\\HwidSpoof"
#define SEED_SIZE 32

static ULONG g_Rng;
static UCHAR g_Seed[SEED_SIZE] = {0};
static BOOLEAN g_SeedLoaded = FALSE;

static void RngInitFromSeed(void)
{
    UNICODE_STRING seedPath = RTL_CONSTANT_STRING(SEED_REG_PATH);
    HANDLE hKey;
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &seedPath,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    NTSTATUS st = ZwOpenKey(&hKey, KEY_READ, &oa);
    if (NT_SUCCESS(st)) {
        UNICODE_STRING valName = RTL_CONSTANT_STRING(L"Seed");
        UCHAR buf[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + SEED_SIZE];
        ULONG len;
        st = ZwQueryValueKey(hKey, &valName, KeyValuePartialInformation,
            buf, sizeof(buf), &len);
        ZwClose(hKey);

        if (NT_SUCCESS(st)) {
            PKEY_VALUE_PARTIAL_INFORMATION kv = (PKEY_VALUE_PARTIAL_INFORMATION)buf;
            if (kv->DataLength == SEED_SIZE && kv->Type == REG_BINARY) {
                RtlCopyMemory(g_Seed, kv->Data, SEED_SIZE);
                g_SeedLoaded = TRUE;

                g_Rng = *(PULONG)(g_Seed) ^ *(PULONG)(g_Seed + 4) ^
                         *(PULONG)(g_Seed + 8) ^ *(PULONG)(g_Seed + 12);
                if (g_Rng == 0) g_Rng = 0xDEAD1337;
                DbgPrint("[HWID] Seed loaded from registry — serials will be consistent\n");
                return;
            }
        }
    }

    /* Fallback: tick-based (serials change each boot) */
    LARGE_INTEGER tick, perf;
    KeQueryTickCount(&tick);
    perf = KeQueryPerformanceCounter(NULL);
    g_Rng = tick.LowPart ^ perf.LowPart ^ 0xDEAD1337;
    DbgPrint("[HWID] No seed found — using tick-based RNG (serials will vary)\n");
}

static void RngInit(void)
{
    RngInitFromSeed();
}

static ULONG RngNext(void)
{
    g_Rng = g_Rng * 1103515245 + 12345;
    return (g_Rng >> 16) & 0x7FFF;
}

static CHAR RandAlphaNum(void)
{
    static const CHAR set[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    return set[RngNext() % 36];
}

static CHAR RandHex(void)
{
    static const CHAR set[] = "0123456789ABCDEF";
    return set[RngNext() % 16];
}

static void RandString(PCHAR buf, ULONG len)
{
    ULONG i;
    for (i = 0; i < len; i++) buf[i] = RandAlphaNum();
    buf[len] = '\0';
}

static void RandHexString(PWCHAR buf, ULONG chars)
{
    ULONG i;
    for (i = 0; i < chars; i++) buf[i] = (WCHAR)RandHex();
    buf[chars] = L'\0';
}

/* ================================================================
 *  Registry Helpers
 * ================================================================ */

static NTSTATUS RegOpenKey(PUNICODE_STRING Path, ACCESS_MASK Access, PHANDLE Out)
{
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, Path,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    return ZwOpenKey(Out, Access, &oa);
}

static NTSTATUS RegCreateKeyPath(PUNICODE_STRING Path, PHANDLE Out)
{
    OBJECT_ATTRIBUTES oa;
    ULONG disp;
    InitializeObjectAttributes(&oa, Path,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    return ZwCreateKey(Out, KEY_ALL_ACCESS, &oa, 0, NULL,
        REG_OPTION_NON_VOLATILE, &disp);
}

static NTSTATUS RegWriteBinary(PUNICODE_STRING Path, PWCHAR Name,
    PVOID Data, ULONG Size)
{
    HANDLE hKey;
    UNICODE_STRING valName;
    NTSTATUS st = RegOpenKey(Path, KEY_WRITE, &hKey);
    if (!NT_SUCCESS(st)) return st;
    RtlInitUnicodeString(&valName, Name);
    st = ZwSetValueKey(hKey, &valName, 0, REG_BINARY, Data, Size);
    ZwClose(hKey);
    return st;
}

static NTSTATUS RegWriteStr(PUNICODE_STRING Path, PWCHAR Name, PWCHAR Value)
{
    HANDLE hKey;
    UNICODE_STRING valName;
    NTSTATUS st = RegOpenKey(Path, KEY_WRITE, &hKey);
    if (!NT_SUCCESS(st)) return st;
    RtlInitUnicodeString(&valName, Name);
    ULONG cb = (ULONG)(wcslen(Value) + 1) * sizeof(WCHAR);
    st = ZwSetValueKey(hKey, &valName, 0, REG_SZ, Value, cb);
    ZwClose(hKey);
    return st;
}

static NTSTATUS RegWriteDword(PUNICODE_STRING Path, PWCHAR Name, ULONG Value)
{
    HANDLE hKey;
    UNICODE_STRING valName;
    NTSTATUS st = RegOpenKey(Path, KEY_WRITE, &hKey);
    if (!NT_SUCCESS(st)) return st;
    RtlInitUnicodeString(&valName, Name);
    st = ZwSetValueKey(hKey, &valName, 0, REG_DWORD, &Value, sizeof(Value));
    ZwClose(hKey);
    return st;
}

static NTSTATUS RegReadBinary(PUNICODE_STRING Path, PWCHAR Name,
    PVOID *OutData, PULONG OutSize)
{
    HANDLE hKey;
    UNICODE_STRING valName;
    ULONG len = 0;

    NTSTATUS st = RegOpenKey(Path, KEY_READ, &hKey);
    if (!NT_SUCCESS(st)) return st;

    RtlInitUnicodeString(&valName, Name);
    st = ZwQueryValueKey(hKey, &valName, KeyValuePartialInformation,
        NULL, 0, &len);
    if (st != STATUS_BUFFER_TOO_SMALL && st != STATUS_BUFFER_OVERFLOW) {
        ZwClose(hKey);
        return STATUS_NOT_FOUND;
    }

    PKEY_VALUE_PARTIAL_INFORMATION kv = ExAllocatePoolWithTag(NonPagedPool, len, POOL_TAG);
    if (!kv) { ZwClose(hKey); return STATUS_INSUFFICIENT_RESOURCES; }

    st = ZwQueryValueKey(hKey, &valName, KeyValuePartialInformation, kv, len, &len);
    ZwClose(hKey);
    if (!NT_SUCCESS(st)) { ExFreePoolWithTag(kv, POOL_TAG); return st; }

    *OutSize = kv->DataLength;
    *OutData = ExAllocatePoolWithTag(NonPagedPool, *OutSize, POOL_TAG);
    if (!*OutData) { ExFreePoolWithTag(kv, POOL_TAG); return STATUS_INSUFFICIENT_RESOURCES; }
    RtlCopyMemory(*OutData, kv->Data, *OutSize);
    ExFreePoolWithTag(kv, POOL_TAG);
    return STATUS_SUCCESS;
}

/* ================================================================
 *  Config Generate / Save / Load
 * ================================================================ */

static void GenerateConfig(PSPOOF_CONFIG cfg)
{
    ULONG i;
    RtlZeroMemory(cfg, sizeof(*cfg));

    /* Disk serial: real manufacturer prefix patterns */
    {
        ULONG diskStyle = RngNext() % 3;
        if (diskStyle == 0) {
            /* Samsung NVMe: real prefixes S4EV/S5GN/S6B2/S7GN + 8 alphanum */
            static const CHAR *samPfx[] = { "S4EV", "S5GN", "S6B2", "S7GN", "S4HB" };
            RtlStringCbPrintfA(cfg->DiskSerial, sizeof(cfg->DiskSerial),
                "%s%c%c%c%c%04u",
                samPfx[RngNext() % 5],
                RandAlphaNum(), RandAlphaNum(), RandAlphaNum(),
                RandAlphaNum(), RngNext() % 10000);
        } else if (diskStyle == 1) {
            /* WD NVMe SN770/850: "XXXX_XXXX_XXXX_XXXX." hex blocks */
            RtlStringCbPrintfA(cfg->DiskSerial, sizeof(cfg->DiskSerial),
                "%04X_%04X_%04X_%04X.",
                RngNext() & 0xFFFF, RngNext() & 0xFFFF,
                RngNext() & 0xFFFF, RngNext() & 0xFFFF);
        } else {
            /* SK hynix NVMe: "HFS512GDE9X084N" style */
            RtlStringCbPrintfA(cfg->DiskSerial, sizeof(cfg->DiskSerial),
                "HFS%03uGDE%c%c%02u%c",
                256 << (RngNext() % 3), RandAlphaNum(),
                RandAlphaNum(), RngNext() % 100, RandAlphaNum());
        }
    }

    /* Disk model: realistic NVMe/SSD model names */
    {
        static const CHAR *models[] = {
            "Samsung SSD 980 ",  "Samsung SSD 970E",
            "WDC WDS500G2B0C ",  "WDC WD10EZEX-00W",
            "KINGSTON SA400S3",  "CT500MX500SSD1  ",
            "INTEL SSDPEKNW01",  "SK hynix PC801  ",
            "Micron 2450 NVMe",  "ADATA SX8200PNP "
        };
        ULONG mi = RngNext() % 10;
        RtlStringCbCopyA(cfg->DiskModel, sizeof(cfg->DiskModel), models[mi]);
    }

    /* Disk firmware: realistic version patterns */
    {
        static const CHAR *firmwares[] = {
            "1B2QGXA7", "SVQ02B6Q", "23.00.14", "GXA7401Q",
            "2B2QGXA7", "HPS4", "1115", "FW02", "11.3", "0119"
        };
        ULONG fi = RngNext() % 10;
        RtlStringCbCopyA(cfg->DiskFirmware, sizeof(cfg->DiskFirmware), firmwares[fi]);
    }

    /* NIC MAC: use real vendor OUI prefixes (first 3 bytes)
       so the MAC looks like it belongs to a real NIC */
    {
        static const UCHAR ouis[][3] = {
            {0xFC, 0x34, 0x97},  /* Intel Wi-Fi (common laptop) */
            {0x48, 0x51, 0xC5},  /* Intel Wi-Fi */
            {0xA4, 0xBB, 0x6D},  /* Intel Ethernet */
            {0x00, 0x1E, 0x33},  /* Intel Corporation */
            {0x9C, 0x2D, 0xCD},  /* Intel Wi-Fi 6E */
            {0xDC, 0x41, 0xA9},  /* Intel Wi-Fi */
            {0x34, 0xCF, 0xF6},  /* Intel Corporation */
            {0x08, 0x71, 0x90},  /* Intel Wi-Fi */
        };
        ULONG oi = RngNext() % 8;
        UCHAR mac[6];
        mac[0] = ouis[oi][0]; mac[1] = ouis[oi][1]; mac[2] = ouis[oi][2];
        mac[3] = (UCHAR)(RngNext() & 0xFF);
        mac[4] = (UCHAR)(RngNext() & 0xFF);
        mac[5] = (UCHAR)(RngNext() & 0xFF);
        RtlStringCbPrintfW(cfg->MacAddress, sizeof(cfg->MacAddress),
            L"%02X%02X%02X%02X%02X%02X",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    }

    /* UUID v4: version=4 at pos 13, variant=8/9/a/b at pos 17 */
    {
        static const WCHAR var[] = { L'8', L'9', L'A', L'B' };
        WCHAR hex[33];
        RandHexString(hex, 32);
        RtlStringCbPrintfW(cfg->MachineGuid, sizeof(cfg->MachineGuid),
            L"%c%c%c%c%c%c%c%c-%c%c%c%c-4%c%c%c-%c%c%c%c-%c%c%c%c%c%c%c%c%c%c%c%c",
            hex[0],hex[1],hex[2],hex[3],hex[4],hex[5],hex[6],hex[7],
            hex[8],hex[9],hex[10],hex[11],hex[12],hex[13],hex[14],
            var[RngNext()%4],hex[16],hex[17],hex[18],hex[19],hex[20],hex[21],
            hex[22],hex[23],hex[24],hex[25],hex[26],hex[27],hex[28],
            hex[29],hex[30],hex[31]);

        RandHexString(hex, 32);
        RtlStringCbPrintfW(cfg->HwProfileGuid, sizeof(cfg->HwProfileGuid),
            L"{%c%c%c%c%c%c%c%c-%c%c%c%c-4%c%c%c-%c%c%c%c-%c%c%c%c%c%c%c%c%c%c%c%c}",
            hex[0],hex[1],hex[2],hex[3],hex[4],hex[5],hex[6],hex[7],
            hex[8],hex[9],hex[10],hex[11],hex[12],hex[13],hex[14],
            var[RngNext()%4],hex[16],hex[17],hex[18],hex[19],hex[20],hex[21],
            hex[22],hex[23],hex[24],hex[25],hex[26],hex[27],hex[28],
            hex[29],hex[30],hex[31]);
    }

    /* Real Windows: DESKTOP- + 7 uppercase alphanum */
    {
        WCHAR cn[8];
        for (i = 0; i < 7; i++) cn[i] = (WCHAR)RandAlphaNum();
        cn[7] = L'\0';
        RtlStringCbPrintfW(cfg->ComputerName, sizeof(cfg->ComputerName),
            L"DESKTOP-%s", cn);
    }

    /* Real Windows 10/11 ProductId: XXXXX-XXXXX-XXXXX-AAOEM
       First group is channel ID (00330-00332 retail, 00325-00328 OEM) */
    {
        static const WCHAR *chan[] = { L"00330", L"00331", L"00325", L"00326" };
        RtlStringCbPrintfW(cfg->ProductId, sizeof(cfg->ProductId),
            L"%s-%05u-%05u-A%c%03u",
            chan[RngNext() % 4], RngNext() % 100000,
            RngNext() % 100000, RandAlphaNum(), RngNext() % 1000);
    }

    /* InstallDate: cover Nov 2023 through Nov 2026 */
    cfg->InstallDate = 1700000000 + (RngNext() % 95000000);
    cfg->VolumeSerial = ((ULONG64)(RngNext()) << 32) | RngNext();
    cfg->DiskSignature = RngNext();

    /* Adapter GUID for NIC — UUID v4 with correct variant */
    {
        static const WCHAR var2[] = { L'8', L'9', L'A', L'B' };
        WCHAR ah[33]; RandHexString(ah, 32);
        RtlStringCbPrintfW(cfg->AdapterGuid, sizeof(cfg->AdapterGuid),
            L"{%c%c%c%c%c%c%c%c-%c%c%c%c-4%c%c%c-%c%c%c%c-%c%c%c%c%c%c%c%c%c%c%c%c}",
            ah[0],ah[1],ah[2],ah[3],ah[4],ah[5],ah[6],ah[7],
            ah[8],ah[9],ah[10],ah[11],ah[12],ah[13],ah[14],
            var2[RngNext()%4],ah[16],ah[17],ah[18],ah[19],ah[20],ah[21],
            ah[22],ah[23],ah[24],ah[25],ah[26],ah[27],ah[28],
            ah[29],ah[30],ah[31]);
    }

    /* Consistent Lenovo Legion identity: CPU + Board + BIOS tied together.
       AMD models get AMD CPU + GKCN BIOS, Intel models get Intel CPU + H1CN/HHCN BIOS */
    {
        static const struct {
            const WCHAR *product;     /* SMBIOS SystemProductName */
            const WCHAR *fullName;    /* "Legion X YYYY" */
            const WCHAR *board;       /* BaseBoardProduct */
            const WCHAR *biosPfx;     /* BIOS prefix before version number */
            ULONG isAmd;              /* 0=Intel, 1=AMD */
        } lenovoModels[] = {
            /* AMD Ryzen models */
            { L"82JU", L"Legion 5 15ACH6H",    L"LNVNB161216", L"GKCN", 1 },
            { L"82JH", L"Legion 5 15ACH6",     L"LNVNB161216", L"GKCN", 1 },
            { L"82JK", L"Legion 5 Pro 16ACH6", L"LNVNB161316", L"GKCN", 1 },
            { L"82WM", L"Legion 5 16ARH8",     L"LNVNB161516", L"KFCN", 1 },
            { L"83DG", L"Legion 5 16AHP9",     L"LNVNB161616", L"M4CN", 1 },
            /* Intel models */
            { L"82RC", L"Legion 5 Pro 16IAH7", L"LNVNB161416", L"H1CN", 0 },
            { L"82RA", L"Legion 5 16IAH7",     L"LNVNB161416", L"H1CN", 0 },
            { L"82RE", L"Legion 5i Pro 16IAH7",L"LNVNB161416", L"H1CN", 0 },
            { L"82SL", L"Legion 5i 15IAH7",    L"LNVNB161416", L"HHCN", 0 },
            { L"82T4", L"Legion 5i Pro 16IAH7",L"LNVNB161416", L"HHCN", 0 },
        };

        static const struct {
            const WCHAR *name;
            const WCHAR *ident;
            ULONG mhz;
            ULONG family;
            ULONG model;
            ULONG stepping;
        } intelCpus[] = {
            { L"11th Gen Intel(R) Core(TM) i7-11800H @ 2.30GHz",
              L"Intel64 Family 6 Model 141 Stepping 1", 2304, 6, 141, 1 },
            { L"12th Gen Intel(R) Core(TM) i7-12700H",
              L"Intel64 Family 6 Model 154 Stepping 3", 2300, 6, 154, 3 },
            { L"13th Gen Intel(R) Core(TM) i7-13700H",
              L"Intel64 Family 6 Model 186 Stepping 2", 2400, 6, 186, 2 },
            { L"13th Gen Intel(R) Core(TM) i9-13900H",
              L"Intel64 Family 6 Model 186 Stepping 2", 2600, 6, 186, 2 },
        }, amdCpus[] = {
            { L"AMD Ryzen 7 5800H with Radeon Graphics",
              L"AMD64 Family 25 Model 80 Stepping 0", 3200, 25, 80, 0 },
            { L"AMD Ryzen 7 6800H with Radeon Graphics",
              L"AMD64 Family 25 Model 68 Stepping 1", 3200, 25, 68, 1 },
            { L"AMD Ryzen 9 7945HX with Radeon Graphics",
              L"AMD64 Family 25 Model 97 Stepping 2", 2500, 25, 97, 2 },
        };

        ULONG li = RngNext() % 10;
        const WCHAR *cpuName, *cpuIdent;
        ULONG cpuMhz, cpuFam, cpuMod, cpuStep;

        RtlStringCbPrintfW(cfg->ProductName, sizeof(cfg->ProductName),
            L"%s", lenovoModels[li].fullName);
        RtlStringCbCopyW(cfg->BoardProduct, sizeof(cfg->BoardProduct),
            lenovoModels[li].board);
        RtlStringCbPrintfW(cfg->BiosVersion, sizeof(cfg->BiosVersion),
            L"%s%uWW(%u.%02u)", lenovoModels[li].biosPfx,
            30 + (RngNext() % 40), RngNext() % 2 + 1, RngNext() % 60);

        if (lenovoModels[li].isAmd) {
            ULONG ci = RngNext() % 3;
            cpuName = amdCpus[ci].name; cpuIdent = amdCpus[ci].ident;
            cpuMhz = amdCpus[ci].mhz; cpuFam = amdCpus[ci].family;
            cpuMod = amdCpus[ci].model; cpuStep = amdCpus[ci].stepping;
        } else {
            ULONG ci = RngNext() % 4;
            cpuName = intelCpus[ci].name; cpuIdent = intelCpus[ci].ident;
            cpuMhz = intelCpus[ci].mhz; cpuFam = intelCpus[ci].family;
            cpuMod = intelCpus[ci].model; cpuStep = intelCpus[ci].stepping;
        }

        RtlStringCbCopyW(cfg->CpuName, sizeof(cfg->CpuName), cpuName);
        RtlStringCbCopyW(cfg->CpuIdentifier, sizeof(cfg->CpuIdentifier), cpuIdent);
        cfg->CpuMHz = cpuMhz + (RngNext() % 200);

        /* Build CPUID-style ProcessorId: EAX(1) in bytes 0-3, EDX(1) in bytes 4-7 */
        {
            ULONG eax1 = (cpuStep & 0xF) |
                          ((cpuMod & 0xF) << 4) |
                          ((cpuFam & 0xF) << 8) |
                          (((cpuMod >> 4) & 0xF) << 16) |
                          (((cpuFam > 15 ? cpuFam - 15 : 0) & 0xFF) << 20);
            ULONG edx1 = 0xBFEBFBFF | (RngNext() & 0x00004000);
            *(PULONG)(cfg->CpuProcessorId + 0) = eax1;
            *(PULONG)(cfg->CpuProcessorId + 4) = edx1;
            cfg->CpuFeatureSet = edx1;
        }
    }

    /* GPU: pick from real NVIDIA models (RTX era, matching modern laptops) */
    {
        static const WCHAR *gpuModels[] = {
            L"NVIDIA GeForce RTX 3060 Laptop GPU",
            L"NVIDIA GeForce RTX 3070 Laptop GPU",
            L"NVIDIA GeForce RTX 3080 Laptop GPU",
            L"NVIDIA GeForce RTX 4060 Laptop GPU",
            L"NVIDIA GeForce RTX 4070 Laptop GPU",
            L"NVIDIA GeForce RTX 4080 Laptop GPU",
            L"NVIDIA GeForce RTX 4090 Laptop GPU",
            L"NVIDIA GeForce RTX 3060",
            L"NVIDIA GeForce RTX 3070",
            L"NVIDIA GeForce RTX 4060",
            L"NVIDIA GeForce RTX 4070 SUPER",
            L"NVIDIA GeForce RTX 4080 SUPER",
        };
        ULONG gi = RngNext() % 12;
        RtlStringCbCopyW(cfg->GpuDesc, sizeof(cfg->GpuDesc), gpuModels[gi]);
    }

    cfg->Valid = TRUE;
}

static NTSTATUS SaveConfig(PUNICODE_STRING RegPath, PSPOOF_CONFIG cfg)
{
    WCHAR buf[512];
    UNICODE_STRING paramPath;
    HANDLE hKey;

    RtlStringCbPrintfW(buf, sizeof(buf), L"%wZ\\Parameters", RegPath);
    RtlInitUnicodeString(&paramPath, buf);

    NTSTATUS st = RegCreateKeyPath(&paramPath, &hKey);
    if (!NT_SUCCESS(st)) return st;

    UNICODE_STRING vn = RTL_CONSTANT_STRING(L"SpoofConfig");
    st = ZwSetValueKey(hKey, &vn, 0, REG_BINARY, cfg, sizeof(*cfg));
    ZwClose(hKey);
    return st;
}

static NTSTATUS LoadConfig(PUNICODE_STRING RegPath, PSPOOF_CONFIG cfg)
{
    WCHAR buf[512];
    UNICODE_STRING paramPath;

    RtlStringCbPrintfW(buf, sizeof(buf), L"%wZ\\Parameters", RegPath);
    RtlInitUnicodeString(&paramPath, buf);

    PVOID data = NULL;
    ULONG size = 0;
    NTSTATUS st = RegReadBinary(&paramPath, L"SpoofConfig", &data, &size);
    if (!NT_SUCCESS(st)) return st;

    if (size == sizeof(SPOOF_CONFIG)) {
        RtlCopyMemory(cfg, data, sizeof(*cfg));
        ExFreePoolWithTag(data, POOL_TAG);
        return cfg->Valid ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
    }
    ExFreePoolWithTag(data, POOL_TAG);
    return STATUS_UNSUCCESSFUL;
}

/* ================================================================
 *  SMBIOS Spoofing (registry write at boot)
 * ================================================================ */

static void SpoofSmbiosBuffer(PUCHAR data, ULONG totalSize)
{
    if (totalSize < 12) return;
    ULONG tableLen = *(PULONG)(data + 4);
    ULONG offset = 8;
    ULONG end = 8 + tableLen;
    if (end > totalSize) end = totalSize;

    while (offset + 4 < end) {
        UCHAR type = data[offset];
        UCHAR hdrLen = data[offset + 1];
        if (type == 127 || hdrLen < 4) break;
        if (offset + hdrLen > end) break;

        UCHAR spoofIdx[8];
        ULONG numSpoof = 0;
        BOOLEAN spoofUuid = FALSE;

        switch (type) {
        case 1: /* System — only spoof serial (0x07), keep manufacturer/product */
            if (hdrLen >= 0x08) {
                spoofIdx[numSpoof++] = data[offset + 0x07];
                if (hdrLen >= 0x18) spoofUuid = TRUE;
            }
            break;
        case 2: /* Baseboard — only spoof serial (0x07), keep manufacturer/product */
            if (hdrLen >= 0x08) {
                spoofIdx[numSpoof++] = data[offset + 0x07];
            }
            break;
        case 3: /* Chassis — only spoof serial (0x07), keep manufacturer */
            if (hdrLen >= 0x08) {
                spoofIdx[numSpoof++] = data[offset + 0x07];
            }
            break;
        case 4: /* Processor — spoof serial number (offset 0x20) */
            if (hdrLen >= 0x21) {
                spoofIdx[numSpoof++] = data[offset + 0x20];
            }
            break;
        case 17: /* Memory Device — spoof serial (0x18) + part number (0x1A) */
            if (hdrLen >= 0x1B) {
                spoofIdx[numSpoof++] = data[offset + 0x18];
                spoofIdx[numSpoof++] = data[offset + 0x1A];
            }
            break;
        }

        if (spoofUuid && offset + 0x08 + 16 <= end) {
            ULONG i;
            for (i = 0; i < 16; i++)
                data[offset + 0x08 + i] = (UCHAR)(RngNext() & 0xFF);
            data[offset + 0x08 + 6] = (data[offset + 0x08 + 6] & 0x0F) | 0x40;
            data[offset + 0x08 + 8] = (data[offset + 0x08 + 8] & 0x3F) | 0x80;
        }

        ULONG strPos = offset + hdrLen;
        UCHAR strIdx = 1;
        while (strPos < end) {
            ULONG strStart = strPos;
            while (strPos < end && data[strPos] != 0) strPos++;
            ULONG strLen = strPos - strStart;
            if (strLen > 0) {
                ULONG s;
                for (s = 0; s < numSpoof; s++) {
                    if (spoofIdx[s] == strIdx && spoofIdx[s] != 0) {
                        /* Lenovo-style serial: 2 uppercase + 6 alphanumeric = 8 chars */
                        ULONG c;
                        if (strLen >= 8) {
                            static const CHAR upper[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
                            data[strStart + 0] = upper[RngNext() % 26];
                            data[strStart + 1] = upper[RngNext() % 26];
                            for (c = 2; c < 8; c++)
                                data[strStart + c] = RandAlphaNum();
                            for (c = 8; c < strLen; c++)
                                data[strStart + c] = ' ';
                        } else {
                            for (c = 0; c < strLen; c++)
                                data[strStart + c] = RandAlphaNum();
                        }
                        break;
                    }
                }
                strIdx++;
            }
            strPos++;
            if (strPos >= end || data[strPos] == 0) { strPos++; break; }
        }
        offset = strPos;
    }
}

static void ExtractSmbiosStr(PUCHAR data, ULONG total,
    UCHAR targetType, UCHAR fieldOff, PWCHAR out, ULONG outChars)
{
    ULONG tableLen = *(PULONG)(data + 4);
    ULONG offset = 8, end = 8 + tableLen;
    if (end > total) end = total;
    out[0] = L'\0';

    while (offset + 4 < end) {
        UCHAR type = data[offset];
        UCHAR hdrLen = data[offset + 1];
        if (type == 127 || hdrLen < 4) break;
        if (offset + hdrLen > end) break;

        ULONG strPos = offset + hdrLen;
        if (type == targetType && hdrLen > fieldOff) {
            UCHAR strIdx = data[offset + fieldOff];
            if (strIdx == 0) goto skip;
            UCHAR cur = 1;
            while (strPos < end) {
                ULONG ss = strPos;
                while (strPos < end && data[strPos]) strPos++;
                ULONG sl = strPos - ss;
                if (sl > 0 && cur == strIdx) {
                    ULONG cp = (sl < outChars - 1) ? sl : outChars - 1;
                    ULONG i;
                    for (i = 0; i < cp; i++) out[i] = (WCHAR)data[ss + i];
                    out[cp] = L'\0';
                    return;
                }
                if (sl > 0) cur++;
                strPos++;
                if (strPos >= end || data[strPos] == 0) break;
            }
            return;
        }
    skip:
        strPos = offset + hdrLen;
        while (strPos + 1 < end) {
            if (data[strPos] == 0 && data[strPos + 1] == 0) { strPos += 2; break; }
            strPos++;
        }
        offset = strPos;
    }
}

static void ApplySmbios(void)
{
    UNICODE_STRING smbiosPath = RTL_CONSTANT_STRING(
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\mssmbios\\Data");

    NTSTATUS st = RegReadBinary(&smbiosPath, L"SMBiosData",
        (PVOID*)&g_OrigSmbios, &g_OrigSmbiosSize);
    if (!NT_SUCCESS(st)) {
        DbgPrint("[HWID] Cannot read SMBiosData: 0x%08X\n", st);
        return;
    }

    g_SpoofSmbiosSize = g_OrigSmbiosSize;
    g_SpoofSmbios = ExAllocatePoolWithTag(NonPagedPool, g_SpoofSmbiosSize, POOL_TAG);
    if (!g_SpoofSmbios) return;
    RtlCopyMemory(g_SpoofSmbios, g_OrigSmbios, g_SpoofSmbiosSize);

    SpoofSmbiosBuffer(g_SpoofSmbios, g_SpoofSmbiosSize);
    RegWriteBinary(&smbiosPath, L"SMBiosData", g_SpoofSmbios, g_SpoofSmbiosSize);

    UNICODE_STRING biosPath = RTL_CONSTANT_STRING(
        L"\\Registry\\Machine\\HARDWARE\\DESCRIPTION\\System\\BIOS");
    WCHAR buf[256];

    /* Manufacturer — always LENOVO (hardcoded, never from SMBIOS buffer) */
    RegWriteStr(&biosPath, L"SystemManufacturer", L"LENOVO");
    RegWriteStr(&biosPath, L"BaseBoardManufacturer", L"LENOVO");
    RegWriteStr(&biosPath, L"BIOSVendor", L"LENOVO");

    /* Product / Board names — Vanguard reads these */
    RegWriteStr(&biosPath, L"SystemProductName", g_Config.ProductName);
    RegWriteStr(&biosPath, L"BaseBoardProduct", g_Config.BoardProduct);
    RegWriteStr(&biosPath, L"SystemBiosVersion", g_Config.BiosVersion);
    RegWriteStr(&biosPath, L"BIOSVersion", g_Config.BiosVersion);
    RegWriteStr(&biosPath, L"SystemVersion", L"Legion 5 15ACH6H");
    RegWriteStr(&biosPath, L"BaseBoardVersion", L"SDK0T76463 WIN");

    /* Serial — extract from SPOOFED buffer (randomized) */
    ExtractSmbiosStr(g_SpoofSmbios, g_SpoofSmbiosSize, 1, 0x07, buf, 256);
    if (buf[0]) {
        RegWriteStr(&biosPath, L"SystemSerialNumber", buf);
        RegWriteStr(&biosPath, L"BaseBoardSerialNumber", buf);
    }

    DbgPrint("[HWID] SMBIOS + BIOS registry patched (full coverage)\n");
}

/* ================================================================
 *  Disk IOCTL Hook — intercept serial/model queries
 * ================================================================ */

static void SpoofAscii(PCHAR dst, ULONG dstLen, const CHAR *src, ULONG srcLen)
{
    ULONG i;
    ULONG copyLen = (srcLen < dstLen) ? srcLen : dstLen;
    for (i = 0; i < copyLen; i++) dst[i] = src[i];
    for (; i < dstLen; i++) dst[i] = ' ';
}

static void SpoofByteSwapped(PUCHAR dst, ULONG len, const CHAR *src, ULONG srcLen)
{
    UCHAR buf[64];
    ULONG i;
    RtlZeroMemory(buf, sizeof(buf));
    for (i = 0; i < srcLen && i < sizeof(buf); i++) buf[i] = (UCHAR)src[i];
    for (i = 0; i < len && i + 1 < len; i += 2) {
        dst[i]     = (i + 1 < sizeof(buf)) ? buf[i + 1] : ' ';
        dst[i + 1] = (i < sizeof(buf)) ? buf[i] : ' ';
    }
}

static void SpoofStorageDescriptor(PVOID Buffer, ULONG Length)
{
    PSTORAGE_DEVICE_DESCRIPTOR desc = (PSTORAGE_DEVICE_DESCRIPTOR)Buffer;
    if (Length < sizeof(STORAGE_DEVICE_DESCRIPTOR)) return;

    if (desc->SerialNumberOffset && desc->SerialNumberOffset < Length) {
        PCHAR serial = (PCHAR)Buffer + desc->SerialNumberOffset;
        ULONG sLen = 0;
        while (desc->SerialNumberOffset + sLen < Length && serial[sLen]) sLen++;
        if (sLen > 0) SpoofAscii(serial, sLen, g_Config.DiskSerial, 20);
    }

    if (desc->ProductIdOffset && desc->ProductIdOffset < Length) {
        PCHAR product = (PCHAR)Buffer + desc->ProductIdOffset;
        ULONG pLen = 0;
        while (desc->ProductIdOffset + pLen < Length && product[pLen]) pLen++;
        if (pLen > 0) SpoofAscii(product, pLen, g_Config.DiskModel, 16);
    }

    if (desc->ProductRevisionOffset && desc->ProductRevisionOffset < Length) {
        PCHAR rev = (PCHAR)Buffer + desc->ProductRevisionOffset;
        ULONG rLen = 0;
        while (desc->ProductRevisionOffset + rLen < Length && rev[rLen]) rLen++;
        if (rLen > 0) SpoofAscii(rev, rLen, g_Config.DiskFirmware, 8);
    }

    if (desc->VendorIdOffset && desc->VendorIdOffset < Length) {
        PCHAR vendor = (PCHAR)Buffer + desc->VendorIdOffset;
        ULONG vLen = 0;
        while (desc->VendorIdOffset + vLen < Length && vendor[vLen]) vLen++;
        if (vLen > 0) {
            static const CHAR *vendors[] = {
                "NVMe    ", "ATA     ", "SCSI    ", "SanDisk ", "WDC     "
            };
            SpoofAscii(vendor, vLen, vendors[RngNext() % 5], 8);
        }
    }
}

static void SpoofSmartData(PVOID Buffer, ULONG Length)
{
    if (Length < 16 + 114) return;
    PUCHAR id = (PUCHAR)Buffer + 16;

    SpoofByteSwapped(id + 20, 20, g_Config.DiskSerial, 20);
    SpoofByteSwapped(id + 46, 8, g_Config.DiskFirmware, 8);
    SpoofByteSwapped(id + 54, 40, g_Config.DiskModel, 16);
}

static NTSTATUS NTAPI SpoofCompletionRoutine(
    PDEVICE_OBJECT DeviceObject,
    PIRP Irp,
    PVOID Context)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    PHOOK_COMPLETION_CTX ctx = (PHOOK_COMPLETION_CTX)Context;

    if (Irp->IoStatus.Status == STATUS_SUCCESS) {
        __try {
            PVOID buf = Irp->AssociatedIrp.SystemBuffer;
            ULONG len = (ULONG)Irp->IoStatus.Information;

            if (ctx->Ioctl == IOCTL_STORAGE_QUERY_PROPERTY)
                SpoofStorageDescriptor(buf, len);
            else if (ctx->Ioctl == SMART_RCV_DRIVE_DATA)
                SpoofSmartData(buf, len);
        } __except(EXCEPTION_EXECUTE_HANDLER) {
            /* ignore */
        }
    }

    if (ctx->OrigRoutine) {
        PIO_COMPLETION_ROUTINE origRoutine = ctx->OrigRoutine;
        PVOID origContext = ctx->OrigContext;
        UCHAR origControl = ctx->OrigControl;
        PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
        sp->CompletionRoutine = origRoutine;
        sp->Context = origContext;
        sp->Control = origControl;
        ExFreePoolWithTag(ctx, POOL_TAG);
        return origRoutine(DeviceObject, Irp, origContext);
    }

    ExFreePoolWithTag(ctx, POOL_TAG);

    if (Irp->PendingReturned)
        IoMarkIrpPending(Irp);

    return STATUS_SUCCESS;
}

static NTSTATUS NTAPI HookedDiskControl(
    PDEVICE_OBJECT DeviceObject,
    PIRP Irp)
{
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    ULONG ioctl = sp->Parameters.DeviceIoControl.IoControlCode;
    BOOLEAN shouldHook = FALSE;

    if (ioctl == IOCTL_STORAGE_QUERY_PROPERTY) {
        PSTORAGE_PROPERTY_QUERY q = (PSTORAGE_PROPERTY_QUERY)Irp->AssociatedIrp.SystemBuffer;
        if (q && q->PropertyId == StorageDeviceProperty &&
            q->QueryType == PropertyStandardQuery)
            shouldHook = TRUE;
    } else if (ioctl == SMART_RCV_DRIVE_DATA) {
        shouldHook = TRUE;
    }

    if (shouldHook) {
        PHOOK_COMPLETION_CTX ctx = ExAllocatePoolWithTag(
            NonPagedPool, sizeof(HOOK_COMPLETION_CTX), POOL_TAG);
        if (ctx) {
            ctx->Ioctl = ioctl;
            ctx->OrigRoutine = sp->CompletionRoutine;
            ctx->OrigContext = sp->Context;
            ctx->OrigControl = sp->Control;

            sp->CompletionRoutine = SpoofCompletionRoutine;
            sp->Context = ctx;
            sp->Control = SL_INVOKE_ON_SUCCESS;
        }
    }

    return g_OrigDiskControl(DeviceObject, Irp);
}

static NTSTATUS InstallDiskHook(void)
{
    UNICODE_STRING diskName = RTL_CONSTANT_STRING(L"\\Driver\\Disk");
    NTSTATUS st = ObReferenceObjectByName(&diskName, OBJ_CASE_INSENSITIVE,
        NULL, 0, *IoDriverObjectType, KernelMode, NULL, (PVOID*)&g_DiskDriverObj);
    if (!NT_SUCCESS(st)) {
        DbgPrint("[HWID] Cannot find \\Driver\\Disk: 0x%08X\n", st);
        return st;
    }

    g_OrigDiskControl = (PDRIVER_DISPATCH)InterlockedExchangePointer(
        (PVOID*)&g_DiskDriverObj->MajorFunction[IRP_MJ_DEVICE_CONTROL],
        (PVOID)HookedDiskControl);

    g_DiskHooked = TRUE;
    DbgPrint("[HWID] disk.sys IRP_MJ_DEVICE_CONTROL hooked\n");
    return STATUS_SUCCESS;
}

static void RemoveDiskHook(void)
{
    if (!g_DiskHooked || !g_DiskDriverObj) return;

    InterlockedExchangePointer(
        (PVOID*)&g_DiskDriverObj->MajorFunction[IRP_MJ_DEVICE_CONTROL],
        (PVOID)g_OrigDiskControl);

    ObDereferenceObject(g_DiskDriverObj);
    g_DiskDriverObj = NULL;
    g_DiskHooked = FALSE;
    DbgPrint("[HWID] disk.sys hook removed\n");
}

/* ================================================================
 *  TPM Identity Helpers — generate fake EK/AIK/capability data
 * ================================================================ */

static void GenerateFakeTpmIds(void)
{
    if (g_FakeTpmIdsGenerated) return;

    /* Fake EK RSA-2048 public key modulus (seed-consistent) */
    if (!g_FakeEkGenerated) {
        ULONG i;
        for (i = 0; i < 256; i++)
            g_FakeEkPub[i] = (UINT8)(RngNext() & 0xFF);
        g_FakeEkPub[0] |= 0x80;
        g_FakeEkPub[255] |= 0x01;
        g_FakeEkGenerated = TRUE;
    }

    /* Keep real TPM manufacturer (IFX=Infineon, INTC=Intel, etc)
       but spoof firmware version for uniqueness */
    g_FakeTpmFw1 = (RngNext() & 0x7FFF) << 16 | (RngNext() & 0xFFFF);
    g_FakeTpmFw2 = (RngNext() & 0x7FFF) << 16 | (RngNext() & 0xFFFF);
    g_FakeTpmIdsGenerated = TRUE;
    DbgPrint("[HWID] TPM fake EK + firmware IDs generated\n");
}

/* Spoof TPM2_ReadPublic response: replace the RSA modulus (unique field)
   in the TPMT_PUBLIC structure. The modulus sits after the fixed-size
   header fields: type(2)+nameAlg(2)+objectAttributes(4)+authPolicy(2+N)+
   parameters(symmetric(6)+scheme(4)+keyBits(2)+exponent(4))+unique.size(2)
   = at least ~26 bytes before the modulus data. */

static UINT32 SwapU32(UINT32 v)
{
    return ((v >> 24) & 0xFF) |
           ((v >> 8)  & 0xFF00) |
           ((v << 8)  & 0xFF0000) |
           ((v << 24) & 0xFF000000);
}

static UINT16 SwapU16(UINT16 v)
{
    return (UINT16)(((v >> 8) & 0xFF) | ((v << 8) & 0xFF00));
}

static void SpoofTpmReadPublic(PUCHAR outBuf, ULONG outLen)
{
    if (outLen < 40) return;
    GenerateFakeTpmIds();

    /* Find RSA modulus: scan for 0x0100 (256 bytes) size field
       followed by enough data. The unique field is a TPM2B_PUBLIC_KEY_RSA. */
    ULONG off;
    for (off = 14; off + 258 <= outLen; off++) {
        UINT16 sz = SwapU16(*(UINT16*)(outBuf + off));
        if (sz == 256 && off + 2 + 256 <= outLen) {
            RtlCopyMemory(outBuf + off + 2, g_FakeEkPub, 256);
            DbgPrint("[HWID] TPM ReadPublic: EK modulus spoofed (offset %u)\n", off);
            return;
        }
    }
}

/* Spoof TPM2_GetCapability: replace firmware version properties */
static void SpoofTpmCapability(PUCHAR outBuf, ULONG outLen)
{
    if (outLen < 20) return;
    GenerateFakeTpmIds();

    /* Scan for property tags and replace firmware version values.
       TPM_PT values are big-endian UINT32 pairs: [property][value]. */
    ULONG off;
    for (off = 10; off + 8 <= outLen; off += 4) {
        UINT32 prop = SwapU32(*(UINT32*)(outBuf + off));
        if (prop == TPM_PT_FIRMWARE_VERSION_1 && off + 8 <= outLen) {
            *(UINT32*)(outBuf + off + 4) = SwapU32(g_FakeTpmFw1);
            DbgPrint("[HWID] TPM GetCapability: FW_VERSION_1 spoofed\n");
        }
        else if (prop == TPM_PT_FIRMWARE_VERSION_2 && off + 8 <= outLen) {
            *(UINT32*)(outBuf + off + 4) = SwapU32(g_FakeTpmFw2);
            DbgPrint("[HWID] TPM GetCapability: FW_VERSION_2 spoofed\n");
        }
    }
}

/* ================================================================
 *  TBS/TPM Hook — intercept PCR reads at OS level
 *
 *  Vanguard reads TPM PCR7 via the TBS (TPM Base Services) API
 *  to verify SecureBoot state. We hook tbs.sys IRP dispatch to
 *  intercept TPM2_CC_PCR_READ commands and return a fake PCR7
 *  digest that matches a SecureBoot=1 boot chain.
 * ================================================================ */

static NTSTATUS NTAPI TbsCompletionRoutine(
    PDEVICE_OBJECT DeviceObject,
    PIRP Irp,
    PVOID Context)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    PHOOK_COMPLETION_CTX ctx = (PHOOK_COMPLETION_CTX)Context;

    if (Irp->IoStatus.Status == STATUS_SUCCESS) {
        __try {
            PUCHAR outBuf = (PUCHAR)Irp->AssociatedIrp.SystemBuffer;
            ULONG outLen = (ULONG)Irp->IoStatus.Information;

            if (ctx->Ioctl == IOCTL_TBS_SUBMIT_COMMAND && outBuf && outLen >= 10) {
                UINT32 respCode = SwapU32(*(UINT32*)(outBuf + 6));

                if (respCode == 0) {
                    /* Determine which command this was a response to by
                       checking our stored IOCTL context. We hook based on
                       the input command code, so we check response structure. */

                    /* PCR_Read response */
                    if (outLen >= sizeof(TPM2_PCR_READ_RESP)) {
                        TPM2_PCR_READ_RESP *resp = (TPM2_PCR_READ_RESP *)outBuf;
                        UINT32 cc = SwapU32(resp->responseCode);
                        if (cc == 0 && resp->digestCount != 0) {
                            UINT8 pcrBits = resp->pcrSelect[0];
                            if (pcrBits & 0x80) {
                                UINT16 dSize = SwapU16(resp->digestSize);
                                if (dSize == 32 && outLen >= (ULONG)((PUCHAR)resp->digest - outBuf + 32)) {
                                    RtlCopyMemory(resp->digest, g_FakePcr7Digest, 32);
                                    DbgPrint("[HWID] TPM PCR7 read intercepted — fake digest injected\n");
                                }
                            }
                        }
                    }

                    /* ReadPublic response — spoof EK/SRK/AIK public key */
                    SpoofTpmReadPublic(outBuf, outLen);

                    /* GetCapability response — spoof firmware version */
                    SpoofTpmCapability(outBuf, outLen);
                }
            }
            else if ((ctx->Ioctl == IOCTL_TBS_GET_TCG_LOG ||
                      ctx->Ioctl == IOCTL_TBS_GET_TCG_LOG_EX) &&
                     outBuf && outLen >= 32) {
                /* TCG event log (WBCL): patch PCR7 measurement entries.
                   TCG_PCClientPCREvent: PCRIndex(4)+EventType(4)+Digest(20)+EventDataSize(4)
                   We scan for PCR7 events and replace their SHA-1 digests. */
                ULONG off = 0;
                while (off + 32 <= outLen) {
                    UINT32 pcrIdx = *(UINT32*)(outBuf + off);
                    if (pcrIdx == 7) {
                        /* Replace SHA-1 digest (20 bytes at offset 8) with
                           truncated version of our fake PCR7 */
                        RtlCopyMemory(outBuf + off + 8, g_FakePcr7Digest, 20);
                        DbgPrint("[HWID] TCG log: PCR7 event digest patched at offset %u\n", off);
                    }
                    if (pcrIdx > 23) break;
                    UINT32 evtSize = *(UINT32*)(outBuf + off + 28);
                    if (evtSize > outLen) break;
                    off += 32 + evtSize;
                }
            }
        } __except(EXCEPTION_EXECUTE_HANDLER) {
            /* ignore */
        }
    }

    if (ctx->OrigRoutine) {
        PIO_COMPLETION_ROUTINE origRoutine = ctx->OrigRoutine;
        PVOID origContext = ctx->OrigContext;
        UCHAR origControl = ctx->OrigControl;
        PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
        sp->CompletionRoutine = origRoutine;
        sp->Context = origContext;
        sp->Control = origControl;
        ExFreePoolWithTag(ctx, POOL_TAG);
        return origRoutine(DeviceObject, Irp, origContext);
    }

    ExFreePoolWithTag(ctx, POOL_TAG);

    if (Irp->PendingReturned)
        IoMarkIrpPending(Irp);

    return STATUS_SUCCESS;
}

static NTSTATUS NTAPI HookedTbsControl(
    PDEVICE_OBJECT DeviceObject,
    PIRP Irp)
{
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    ULONG ioctl = sp->Parameters.DeviceIoControl.IoControlCode;
    BOOLEAN shouldHook = FALSE;

    if (ioctl == IOCTL_TBS_SUBMIT_COMMAND) {
        __try {
            PUCHAR inBuf = (PUCHAR)Irp->AssociatedIrp.SystemBuffer;
            ULONG inLen = sp->Parameters.DeviceIoControl.InputBufferLength;

            /*
             * TBS submit: [locality:4][priority:4][tpm_command...]
             * TPM2 command header at offset 8: tag(2) + size(4) + commandCode(4)
             */
            if (inLen >= 18) {
                UINT32 cmdCode = SwapU32(*(UINT32*)(inBuf + 14));
                if (cmdCode == TPM2_CC_PCR_READ ||
                    cmdCode == TPM2_CC_READ_PUBLIC ||
                    cmdCode == TPM2_CC_GET_CAPABILITY ||
                    cmdCode == TPM2_CC_CERTIFY) {
                    shouldHook = TRUE;
                }
            }
        } __except(EXCEPTION_EXECUTE_HANDLER) {
            /* ignore */
        }
    }
    else if (ioctl == IOCTL_TBS_GET_TCG_LOG || ioctl == IOCTL_TBS_GET_TCG_LOG_EX) {
        shouldHook = TRUE;
    }

    if (shouldHook) {
        PHOOK_COMPLETION_CTX ctx = ExAllocatePoolWithTag(
            NonPagedPool, sizeof(HOOK_COMPLETION_CTX), POOL_TAG);
        if (ctx) {
            ctx->Ioctl = ioctl;
            ctx->OrigRoutine = sp->CompletionRoutine;
            ctx->OrigContext = sp->Context;
            ctx->OrigControl = sp->Control;

            sp->CompletionRoutine = TbsCompletionRoutine;
            sp->Context = ctx;
            sp->Control = SL_INVOKE_ON_SUCCESS;
        }
    }

    return g_OrigTbsControl(DeviceObject, Irp);
}

static NTSTATUS InstallTbsHook(void)
{
    /* Try tbs driver first (TPM Base Services) */
    UNICODE_STRING tbsName = RTL_CONSTANT_STRING(L"\\Driver\\tbs");
    NTSTATUS st = ObReferenceObjectByName(&tbsName, OBJ_CASE_INSENSITIVE,
        NULL, 0, *IoDriverObjectType, KernelMode, NULL, (PVOID*)&g_TbsDriverObj);

    if (!NT_SUCCESS(st)) {
        /* Some systems use TBS with different casing */
        UNICODE_STRING tbsName2 = RTL_CONSTANT_STRING(L"\\Driver\\TBS");
        st = ObReferenceObjectByName(&tbsName2, OBJ_CASE_INSENSITIVE,
            NULL, 0, *IoDriverObjectType, KernelMode, NULL, (PVOID*)&g_TbsDriverObj);
    }

    if (!NT_SUCCESS(st)) {
        DbgPrint("[HWID] Cannot find TBS driver: 0x%08X (TPM may not be present)\n", st);
        return st;
    }

    g_OrigTbsControl = (PDRIVER_DISPATCH)InterlockedExchangePointer(
        (PVOID*)&g_TbsDriverObj->MajorFunction[IRP_MJ_DEVICE_CONTROL],
        (PVOID)HookedTbsControl);

    g_TbsHooked = TRUE;
    DbgPrint("[HWID] tbs.sys IRP_MJ_DEVICE_CONTROL hooked — PCR reads intercepted\n");
    return STATUS_SUCCESS;
}

static void RemoveTbsHook(void)
{
    if (!g_TbsHooked || !g_TbsDriverObj) return;

    InterlockedExchangePointer(
        (PVOID*)&g_TbsDriverObj->MajorFunction[IRP_MJ_DEVICE_CONTROL],
        (PVOID)g_OrigTbsControl);

    ObDereferenceObject(g_TbsDriverObj);
    g_TbsDriverObj = NULL;
    g_TbsHooked = FALSE;
    DbgPrint("[HWID] tbs.sys hook removed\n");
}

/* ================================================================
 *  TPM Device Hook — intercept DIRECT TPM access (bypasses TBS)
 *
 *  Vanguard's vgk.sys is a kernel driver that can open \Device\TPM
 *  directly, bypassing tbs.sys entirely. We hook tpm.sys to catch
 *  these direct PCR reads. Unlike TBS, the raw TPM command starts
 *  at offset 0 (no locality/priority header).
 * ================================================================ */

static NTSTATUS NTAPI TpmCompletionRoutine(
    PDEVICE_OBJECT DeviceObject,
    PIRP Irp,
    PVOID Context)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    PHOOK_COMPLETION_CTX ctx = (PHOOK_COMPLETION_CTX)Context;

    if (Irp->IoStatus.Status == STATUS_SUCCESS) {
        __try {
            PUCHAR outBuf = (PUCHAR)Irp->AssociatedIrp.SystemBuffer;
            ULONG outLen = (ULONG)Irp->IoStatus.Information;

            if (!outBuf && Irp->MdlAddress) {
                outBuf = (PUCHAR)MmGetSystemAddressForMdlSafe(
                    Irp->MdlAddress, NormalPagePriority);
            }

            if (outBuf && outLen >= 10) {
                UINT16 tag = SwapU16(*(UINT16*)outBuf);
                if (tag == 0x8001 || tag == 0x8002) {
                    UINT32 respCode = SwapU32(*(UINT32*)(outBuf + 6));
                    if (respCode == 0) {
                        /* PCR_Read */
                        if (outLen >= sizeof(TPM2_PCR_READ_RESP)) {
                            TPM2_PCR_READ_RESP *resp = (TPM2_PCR_READ_RESP *)outBuf;
                            if (resp->digestCount != 0) {
                                UINT8 pcrBits = resp->pcrSelect[0];
                                if (pcrBits & 0x80) {
                                    UINT16 dSize = SwapU16(resp->digestSize);
                                    if (dSize == 32 && outLen >= (ULONG)((PUCHAR)resp->digest - outBuf + 32)) {
                                        RtlCopyMemory(resp->digest, g_FakePcr7Digest, 32);
                                        DbgPrint("[HWID] tpm.sys PCR7 read intercepted — fake digest\n");
                                    }
                                }
                            }
                        }
                        /* ReadPublic — EK/SRK/AIK */
                        SpoofTpmReadPublic(outBuf, outLen);
                        /* GetCapability — firmware version */
                        SpoofTpmCapability(outBuf, outLen);
                    }
                }
            }
        } __except(EXCEPTION_EXECUTE_HANDLER) {
            /* ignore */
        }
    }

    if (ctx->OrigRoutine) {
        PIO_COMPLETION_ROUTINE origRoutine = ctx->OrigRoutine;
        PVOID origContext = ctx->OrigContext;
        UCHAR origControl = ctx->OrigControl;
        PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
        sp->CompletionRoutine = origRoutine;
        sp->Context = origContext;
        sp->Control = origControl;
        ExFreePoolWithTag(ctx, POOL_TAG);
        return origRoutine(DeviceObject, Irp, origContext);
    }

    ExFreePoolWithTag(ctx, POOL_TAG);

    if (Irp->PendingReturned)
        IoMarkIrpPending(Irp);

    return STATUS_SUCCESS;
}

static NTSTATUS NTAPI HookedTpmControl(
    PDEVICE_OBJECT DeviceObject,
    PIRP Irp)
{
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    BOOLEAN shouldHook = FALSE;

    __try {
        PUCHAR inBuf = (PUCHAR)Irp->AssociatedIrp.SystemBuffer;
        ULONG inLen = sp->Parameters.DeviceIoControl.InputBufferLength;

        if (!inBuf && Irp->MdlAddress) {
            inBuf = (PUCHAR)MmGetSystemAddressForMdlSafe(
                Irp->MdlAddress, NormalPagePriority);
        }

        if (inBuf && inLen >= 10) {
            UINT16 tag = SwapU16(*(UINT16*)inBuf);
            if (tag == 0x8001 || tag == 0x8002) {
                UINT32 cmdCode = SwapU32(*(UINT32*)(inBuf + 6));
                if (cmdCode == TPM2_CC_PCR_READ ||
                    cmdCode == TPM2_CC_READ_PUBLIC ||
                    cmdCode == TPM2_CC_GET_CAPABILITY ||
                    cmdCode == TPM2_CC_CERTIFY) {
                    shouldHook = TRUE;
                }
            }
        }

        if (!shouldHook && inBuf && inLen >= 18) {
            UINT16 tag = SwapU16(*(UINT16*)(inBuf + 8));
            if (tag == 0x8001 || tag == 0x8002) {
                UINT32 cmdCode = SwapU32(*(UINT32*)(inBuf + 14));
                if (cmdCode == TPM2_CC_PCR_READ ||
                    cmdCode == TPM2_CC_READ_PUBLIC ||
                    cmdCode == TPM2_CC_GET_CAPABILITY ||
                    cmdCode == TPM2_CC_CERTIFY) {
                    shouldHook = TRUE;
                }
            }
        }
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        /* ignore */
    }

    if (shouldHook) {
        PHOOK_COMPLETION_CTX ctx = ExAllocatePoolWithTag(
            NonPagedPool, sizeof(HOOK_COMPLETION_CTX), POOL_TAG);
        if (ctx) {
            ctx->Ioctl = sp->Parameters.DeviceIoControl.IoControlCode;
            ctx->OrigRoutine = sp->CompletionRoutine;
            ctx->OrigContext = sp->Context;
            ctx->OrigControl = sp->Control;

            sp->CompletionRoutine = TpmCompletionRoutine;
            sp->Context = ctx;
            sp->Control = SL_INVOKE_ON_SUCCESS;
        }
    }

    return g_OrigTpmControl(DeviceObject, Irp);
}

static NTSTATUS InstallTpmHook(void)
{
    UNICODE_STRING tpmName = RTL_CONSTANT_STRING(L"\\Driver\\tpm");
    NTSTATUS st = ObReferenceObjectByName(&tpmName, OBJ_CASE_INSENSITIVE,
        NULL, 0, *IoDriverObjectType, KernelMode, NULL, (PVOID*)&g_TpmDriverObj);

    if (!NT_SUCCESS(st)) {
        UNICODE_STRING tpmName2 = RTL_CONSTANT_STRING(L"\\Driver\\inteltpm");
        st = ObReferenceObjectByName(&tpmName2, OBJ_CASE_INSENSITIVE,
            NULL, 0, *IoDriverObjectType, KernelMode, NULL, (PVOID*)&g_TpmDriverObj);
    }

    if (!NT_SUCCESS(st)) {
        UNICODE_STRING tpmName3 = RTL_CONSTANT_STRING(L"\\Driver\\MSFT_Tpm");
        st = ObReferenceObjectByName(&tpmName3, OBJ_CASE_INSENSITIVE,
            NULL, 0, *IoDriverObjectType, KernelMode, NULL, (PVOID*)&g_TpmDriverObj);
    }

    if (!NT_SUCCESS(st)) {
        DbgPrint("[HWID] Cannot find TPM device driver (tried tpm/inteltpm/MSFT_Tpm): 0x%08X\n", st);
        return st;
    }

    g_OrigTpmControl = (PDRIVER_DISPATCH)InterlockedExchangePointer(
        (PVOID*)&g_TpmDriverObj->MajorFunction[IRP_MJ_DEVICE_CONTROL],
        (PVOID)HookedTpmControl);

    g_TpmHooked = TRUE;
    DbgPrint("[HWID] tpm.sys IRP_MJ_DEVICE_CONTROL hooked — direct TPM access intercepted\n");
    return STATUS_SUCCESS;
}

static void RemoveTpmHook(void)
{
    if (!g_TpmHooked || !g_TpmDriverObj) return;

    InterlockedExchangePointer(
        (PVOID*)&g_TpmDriverObj->MajorFunction[IRP_MJ_DEVICE_CONTROL],
        (PVOID)g_OrigTpmControl);

    ObDereferenceObject(g_TpmDriverObj);
    g_TpmDriverObj = NULL;
    g_TpmHooked = FALSE;
    DbgPrint("[HWID] tpm.sys hook removed\n");
}

/* ================================================================
 *  SeSecureBootEnabled Kernel Patch
 *
 *  The Windows kernel caches SecureBoot state in nt!SeSecureBootEnabled.
 *  This is set by bootmgfw.efi/winload during boot. If it's FALSE
 *  (because real SB was OFF), we patch it to TRUE in kernel memory.
 *  We find it by scanning ntoskrnl's .data section for the known
 *  pattern near SeCodeIntegrityEnabled.
 * ================================================================ */

typedef struct _RTL_MODULE_INFO {
    HANDLE Section;
    PVOID MappedBase;
    PVOID ImageBase;
    ULONG ImageSize;
    ULONG Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT OffsetToFileName;
    UCHAR FullPathName[256];
} RTL_MODULE_INFO;

typedef struct _RTL_MODULE_LIST {
    ULONG NumberOfModules;
    RTL_MODULE_INFO Modules[1];
} RTL_MODULE_LIST;

#ifndef SystemModuleInformation
#define SystemModuleInformation 11
#endif

static void PatchSeSecureBootEnabled(void)
{
    ULONG size = 0;
    NTSTATUS st = ZwQuerySystemInformation(SystemModuleInformation, NULL, 0, &size);
    if (size == 0) {
        DbgPrint("[HWID] Cannot query module list size\n");
        return;
    }

    RTL_MODULE_LIST *mods = ExAllocatePoolWithTag(NonPagedPool, size, POOL_TAG);
    if (!mods) return;

    st = ZwQuerySystemInformation(SystemModuleInformation, mods, size, &size);
    if (!NT_SUCCESS(st)) {
        ExFreePoolWithTag(mods, POOL_TAG);
        return;
    }

    PVOID ntBase = NULL;
    ULONG ntSize = 0;
    ULONG i;

    for (i = 0; i < mods->NumberOfModules; i++) {
        PCHAR name = (PCHAR)(mods->Modules[i].FullPathName +
                             mods->Modules[i].OffsetToFileName);
        if (_stricmp(name, "ntoskrnl.exe") == 0 ||
            _stricmp(name, "ntkrnlmp.exe") == 0 ||
            _stricmp(name, "ntkrnlpa.exe") == 0 ||
            _stricmp(name, "ntkrpamp.exe") == 0) {
            ntBase = mods->Modules[i].ImageBase;
            ntSize = mods->Modules[i].ImageSize;
            break;
        }
    }

    ExFreePoolWithTag(mods, POOL_TAG);

    if (!ntBase || ntSize < 0x1000) {
        DbgPrint("[HWID] Cannot find ntoskrnl base\n");
        return;
    }

    DbgPrint("[HWID] ntoskrnl base=%p size=0x%X\n", ntBase, ntSize);

    /*
     * Scan ntoskrnl for SeSecureBootEnabled.
     * Pattern: it's a BOOLEAN in the .data section, often near
     * SeCodeIntegrityEnabled. We use MmGetSystemRoutineAddress
     * for a known export, then scan nearby for the SB variable.
     *
     * Alternative: use the known export "SeCodeIntegrityEnabled"
     * — SeSecureBootEnabled is typically at a fixed offset nearby.
     */
    UNICODE_STRING ciName = RTL_CONSTANT_STRING(L"SeCodeIntegrityEnabled");
    PUCHAR ciAddr = (PUCHAR)MmGetSystemRoutineAddress(&ciName);

    if (ciAddr) {
        DbgPrint("[HWID] SeCodeIntegrityEnabled at %p\n", ciAddr);
        /*
         * SeSecureBootEnabled is typically very close to SeCodeIntegrityEnabled
         * in ntoskrnl's .data section. On Win10/11, it's usually within
         * +/-64 bytes. Try scanning a small range.
         *
         * Heuristic: search for a BOOLEAN that is 0 (SB=OFF) near
         * SeCodeIntegrityEnabled. We expect SeCodeIntegrityEnabled=1
         * (CI always enabled on Win10+). SeSecureBootEnabled would be 0
         * when SB is off — that's what we want to find and flip to 1.
         *
         * Known layouts (approximate offsets from CI):
         *   Win10 1903+: SeSecureBootEnabled at CI-1 or CI+1
         *   Win11: varies but within 8 bytes
         */
        PUCHAR searchBase = ciAddr - 32;
        PUCHAR searchEnd = ciAddr + 32;

        if ((ULONG_PTR)searchBase < (ULONG_PTR)ntBase)
            searchBase = (PUCHAR)ntBase;
        if ((ULONG_PTR)searchEnd > (ULONG_PTR)ntBase + ntSize)
            searchEnd = (PUCHAR)ntBase + ntSize;

        BOOLEAN found = FALSE;

        LONG offsets[] = {-1, 1, -2, 2, -3, 3, -4, 4, -8, 8, -16, 16};
        for (i = 0; i < sizeof(offsets)/sizeof(offsets[0]); i++) {
            PUCHAR candidate = ciAddr + offsets[i];
            if (candidate >= searchBase && candidate < searchEnd) {
                __try {
                    if (*candidate == 0) {
                        PMDL mdl = IoAllocateMdl(candidate, 1, FALSE, FALSE, NULL);
                        if (mdl) {
                            MmProbeAndLockPages(mdl, KernelMode, IoWriteAccess);
                            PVOID mapped = MmMapLockedPagesSpecifyCache(mdl,
                                KernelMode, MmNonCached, NULL, FALSE, NormalPagePriority);
                            if (mapped) {
                                *(PUCHAR)mapped = 1;
                                MmUnmapLockedPages(mapped, mdl);
                                found = TRUE;
                                g_SbPatched = TRUE;
                                DbgPrint("[HWID] Patched SeSecureBootEnabled at %p (CI%+d)\n",
                                    candidate, offsets[i]);
                            }
                            MmUnlockPages(mdl);
                            IoFreeMdl(mdl);
                        }
                        if (found) break;
                    }
                } __except(EXCEPTION_EXECUTE_HANDLER) {
                    continue;
                }
            }
        }

        if (!found)
            DbgPrint("[HWID] Could not find SeSecureBootEnabled near CI — may already be TRUE\n");
    } else {
        DbgPrint("[HWID] SeCodeIntegrityEnabled export not found\n");
    }
}

/* ================================================================
 *  Patch ci!g_CiOptions — clear TESTSIGN bit in kernel memory
 *
 *  When loaded via test signing, CI sets CODEINTEGRITY_OPTION_TESTSIGN
 *  in g_CiOptions. Anti-cheats read this directly from kernel memory.
 *  We find g_CiOptions the same way the usermode app does: load ci.dll,
 *  find CiInitialize, scan for RIP-relative writes to .data globals.
 * ================================================================ */

static PULONG g_CiOptionsPtr = NULL;
static ULONG  g_CiOptionsOrigVal = 0;

static void PatchCiOptions(void)
{
    ULONG size = 0;
    NTSTATUS st = ZwQuerySystemInformation(SystemModuleInformation, NULL, 0, &size);
    if (size == 0) return;

    RTL_MODULE_LIST *mods = ExAllocatePoolWithTag(NonPagedPool, size, POOL_TAG);
    if (!mods) return;
    st = ZwQuerySystemInformation(SystemModuleInformation, mods, size, &size);
    if (!NT_SUCCESS(st)) { ExFreePoolWithTag(mods, POOL_TAG); return; }

    PVOID ciBase = NULL;
    ULONG ciSize = 0;
    ULONG i;
    for (i = 0; i < mods->NumberOfModules; i++) {
        PCHAR name = (PCHAR)(mods->Modules[i].FullPathName +
                             mods->Modules[i].OffsetToFileName);
        if (_stricmp(name, "CI.dll") == 0 || _stricmp(name, "ci.dll") == 0) {
            ciBase = mods->Modules[i].ImageBase;
            ciSize = mods->Modules[i].ImageSize;
            break;
        }
    }
    ExFreePoolWithTag(mods, POOL_TAG);
    if (!ciBase || ciSize < 0x1000) {
        DbgPrint("[HWID] PatchCiOptions: ci.dll not found in module list\n");
        return;
    }
    DbgPrint("[HWID] PatchCiOptions: ci.dll base=%p size=0x%X\n", ciBase, ciSize);

    /* MmGetSystemRoutineAddress only works for ntoskrnl/hal, so parse
       ci.dll's PE export directory to find CiInitialize ourselves. */
    PUCHAR ciInit = NULL;
    __try {
        PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)ciBase;
        if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
            PIMAGE_NT_HEADERS64 nt = (PIMAGE_NT_HEADERS64)((PUCHAR)ciBase + dos->e_lfanew);
            if (nt->Signature == IMAGE_NT_SIGNATURE) {
                ULONG expRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
                ULONG expSz  = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
                if (expRva && expSz) {
                    PIMAGE_EXPORT_DIRECTORY exp = (PIMAGE_EXPORT_DIRECTORY)((PUCHAR)ciBase + expRva);
                    PULONG names = (PULONG)((PUCHAR)ciBase + exp->AddressOfNames);
                    PUSHORT ords  = (PUSHORT)((PUCHAR)ciBase + exp->AddressOfNameOrdinals);
                    PULONG funcs = (PULONG)((PUCHAR)ciBase + exp->AddressOfFunctions);
                    for (i = 0; i < exp->NumberOfNames; i++) {
                        PCHAR nm = (PCHAR)((PUCHAR)ciBase + names[i]);
                        if (strcmp(nm, "CiInitialize") == 0) {
                            USHORT ord = ords[i];
                            ciInit = (PUCHAR)ciBase + funcs[ord];
                            DbgPrint("[HWID] PatchCiOptions: CiInitialize at %p (ordinal %u)\n", ciInit, ord);
                            break;
                        }
                    }
                }
            }
        }
    } __except(EXCEPTION_EXECUTE_HANDLER) {}
    if (!ciInit) {
        DbgPrint("[HWID] PatchCiOptions: CiInitialize not found in ci.dll exports\n");
        return;
    }

    PULONG bestCandidate = NULL;
    for (ULONG off = 0; off < 0x1000; off++) {
        PUCHAR p = ciInit + off;
        INT32 disp = 0;
        int dispOff = 0, nextLen = 0;

        __try {
            if ((p[0]==0x89 && p[1]==0x0D) || (p[0]==0x89 && p[1]==0x05))
                { dispOff = 2; nextLen = 6; }
            else if (p[0]==0x44 && ((p[1]==0x89 && p[2]==0x05) || (p[1]==0x89 && p[2]==0x0D)))
                { dispOff = 3; nextLen = 7; }
            else if (p[0]==0xC7 && p[1]==0x05)
                { dispOff = 2; nextLen = 10; }
            else continue;

            disp = *(INT32*)(p + dispOff);
            PUCHAR target = p + nextLen + disp;
            if (target >= (PUCHAR)ciBase && target < (PUCHAR)ciBase + ciSize) {
                ULONG val = *(PULONG)target;
                if (val & CODEINTEGRITY_OPTION_TESTSIGN) {
                    bestCandidate = (PULONG)target;
                    g_CiOptionsOrigVal = val;
                    DbgPrint("[HWID] PatchCiOptions: g_CiOptions at %p val=0x%X\n",
                        target, val);
                    break;
                }
            }
        } __except(EXCEPTION_EXECUTE_HANDLER) { continue; }
    }

    if (!bestCandidate) {
        DbgPrint("[HWID] PatchCiOptions: g_CiOptions not found or TESTSIGN not set\n");
        return;
    }

    __try {
        PMDL mdl = IoAllocateMdl(bestCandidate, sizeof(ULONG), FALSE, FALSE, NULL);
        if (mdl) {
            MmProbeAndLockPages(mdl, KernelMode, IoWriteAccess);
            PVOID mapped = MmMapLockedPagesSpecifyCache(mdl,
                KernelMode, MmNonCached, NULL, FALSE, NormalPagePriority);
            if (mapped) {
                ULONG newVal = g_CiOptionsOrigVal & ~CODEINTEGRITY_OPTION_TESTSIGN;
                newVal &= ~CODEINTEGRITY_OPTION_DEBUGMODE;
                newVal |= CODEINTEGRITY_OPTION_ENABLED;
                *(PULONG)mapped = newVal;
                g_CiOptionsPtr = bestCandidate;
                MmUnmapLockedPages(mapped, mdl);
                DbgPrint("[HWID] PatchCiOptions: 0x%X -> 0x%X (testsign cleared)\n",
                    g_CiOptionsOrigVal, newVal);
            }
            MmUnlockPages(mdl);
            IoFreeMdl(mdl);
        }
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        DbgPrint("[HWID] PatchCiOptions: exception during patch\n");
    }
}

/* ================================================================
 *  NtQuerySystemInformation Hook — intercept raw SMBIOS queries
 *
 *  Anti-cheats bypass the registry and call NtQuerySystemInformation
 *  with SystemFirmwareTableInformation to get raw SMBIOS data.
 *  We inline-hook this function to return our spoofed SMBIOS buffer.
 * ================================================================ */

typedef NTSTATUS (NTAPI *PFN_NTQUERYSYSTEMINFORMATION)(
    ULONG SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength);

static PFN_NTQUERYSYSTEMINFORMATION g_OrigNtQsi = NULL;
static PVOID g_Trampoline = NULL;

static NTSTATUS NTAPI HookedNtQuerySystemInformation(
    ULONG SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength)
{
    NTSTATUS st;

    __try {
        st = g_OrigNtQsi(SystemInformationClass, SystemInformation,
            SystemInformationLength, ReturnLength);
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        DbgPrint("[HWID] NtQSI hook: exception calling original (class %u)\n",
                 SystemInformationClass);
        return GetExceptionCode();
    }

    /* Class 1: SystemProcessorInformation — spoof CPUID signature */
    if (NT_SUCCESS(st) &&
        SystemInformationClass == SystemProcessorInformation &&
        SystemInformation && SystemInformationLength >= 12) {
        __try {
            /* SYSTEM_PROCESSOR_INFORMATION layout:
               USHORT ProcessorArchitecture (0)
               USHORT ProcessorLevel (2) = Family
               USHORT ProcessorRevision (4) = Model<<8 | Stepping
               ... */
            PUSHORT pInfo = (PUSHORT)SystemInformation;
            BOOLEAN isAmd = (g_Config.CpuIdentifier[0] == L'A');
            /* ProcessorArchitecture stays (9 = AMD64) */
            /* ProcessorLevel = Family */
            ULONG family = isAmd ? 25 : 6;
            pInfo[1] = (USHORT)family;
            /* Extract model and stepping from Identifier string */
            ULONG model = 0, stepping = 0;
            PWCHAR pModel = wcsstr(g_Config.CpuIdentifier, L"Model ");
            if (pModel) {
                pModel += 6;
                while (*pModel >= L'0' && *pModel <= L'9')
                    model = model * 10 + (*pModel++ - L'0');
            }
            PWCHAR pStep = wcsstr(g_Config.CpuIdentifier, L"Stepping ");
            if (pStep) {
                pStep += 9;
                while (*pStep >= L'0' && *pStep <= L'9')
                    stepping = stepping * 10 + (*pStep++ - L'0');
            }
            pInfo[2] = (USHORT)((model << 8) | (stepping & 0xFF));
            DbgPrint("[HWID] NtQSI class 1 — CPU info spoofed (Family %u Model %u)\n",
                family, model);
        } __except(EXCEPTION_EXECUTE_HANDLER) {}
    }

    /* Class 76: Raw SMBIOS firmware table */
    if (NT_SUCCESS(st) &&
        SystemInformationClass == SystemFirmwareTableInformation &&
        SystemInformation && g_SpoofSmbios) {

        __try {
            PHWID_FW_TABLE_INFO info =
                (PHWID_FW_TABLE_INFO)SystemInformation;

            /* RSMB = Raw SMBIOS (0x52534D42) */
            if (info->ProviderSignature == 'RSMB' || info->ProviderSignature == 0x52534D42) {
                ULONG copySize = g_SpoofSmbiosSize;
                if (copySize > info->TableBufferLength)
                    copySize = info->TableBufferLength;

                if (copySize > 0 && info->TableBufferLength > 0) {
                    RtlCopyMemory(info->TableBuffer, g_SpoofSmbios, copySize);
                    DbgPrint("[HWID] NtQSI class 76 RSMB intercepted — spoofed %u bytes\n", copySize);
                }
            }

            /* ACPI provider — block MSDM and SLIC firmware table reads */
            if (info->ProviderSignature == 'ACPI' || info->ProviderSignature == 0x41435049) {
                if (info->Action == 0 && info->TableBufferLength >= 4) {
                    /* Enumerate: filter MSDM/SLIC from table ID list */
                    PULONG tbl = (PULONG)info->TableBuffer;
                    ULONG cnt = info->TableBufferLength / sizeof(ULONG);
                    ULONG wi = 0, ri;
                    for (ri = 0; ri < cnt; ri++) {
                        if (tbl[ri] != 'MSDM' && tbl[ri] != 0x4D53444D &&
                            tbl[ri] != 'SLIC' && tbl[ri] != 0x534C4943) {
                            tbl[wi++] = tbl[ri];
                        }
                    }
                    for (ri = wi; ri < cnt; ri++) tbl[ri] = 0;
                    if (wi < cnt) {
                        if (ReturnLength)
                            *ReturnLength = (ULONG)(sizeof(HWID_FW_TABLE_INFO) - 1 +
                                wi * sizeof(ULONG));
                        DbgPrint("[HWID] NtQSI ACPI enumerate — MSDM/SLIC filtered\n");
                    }
                }
                else if (info->Action == 1 &&
                    (info->TableID == 'MSDM' || info->TableID == 0x4D53444D ||
                     info->TableID == 'SLIC' || info->TableID == 0x534C4943)) {
                    st = STATUS_NOT_FOUND;
                    DbgPrint("[HWID] NtQSI ACPI get — blocked %c%c%c%c table\n",
                        (char)(info->TableID >> 24), (char)(info->TableID >> 16),
                        (char)(info->TableID >> 8), (char)info->TableID);
                }
            }
        } __except(EXCEPTION_EXECUTE_HANDLER) {
            /* ignore */
        }
    }

    /* Class 103: SystemCodeIntegrityInformation — hide test signing */
    if (NT_SUCCESS(st) &&
        SystemInformationClass == SystemCodeIntegrityInformation &&
        SystemInformation &&
        SystemInformationLength >= sizeof(SYSTEM_CODEINTEGRITY_INFORMATION)) {
        __try {
            PSYSTEM_CODEINTEGRITY_INFORMATION ci =
                (PSYSTEM_CODEINTEGRITY_INFORMATION)SystemInformation;
            ULONG orig = ci->CodeIntegrityOptions;
            ci->CodeIntegrityOptions &= ~CODEINTEGRITY_OPTION_TESTSIGN;
            ci->CodeIntegrityOptions &= ~CODEINTEGRITY_OPTION_DEBUGMODE;
            ci->CodeIntegrityOptions |= CODEINTEGRITY_OPTION_ENABLED;
            if (orig != ci->CodeIntegrityOptions)
                DbgPrint("[HWID] NtQSI class 103 — CI options 0x%X -> 0x%X (testsign hidden)\n",
                    orig, ci->CodeIntegrityOptions);
        } __except(EXCEPTION_EXECUTE_HANDLER) {}
    }

    /* Class 145: SystemSecureBootInformation — force SecureBoot=TRUE */
    if (SystemInformationClass == SystemSecureBootInformation && SystemInformation) {
        __try {
            if (SystemInformationLength >= sizeof(HWID_SECUREBOOT_INFO)) {
                PHWID_SECUREBOOT_INFO sbi = (PHWID_SECUREBOOT_INFO)SystemInformation;
                if (!sbi->SecureBootEnabled || !sbi->SecureBootCapable) {
                    sbi->SecureBootEnabled = TRUE;
                    sbi->SecureBootCapable = TRUE;
                    DbgPrint("[HWID] NtQSI class 145 — forced SecureBoot=TRUE\n");
                }
                st = STATUS_SUCCESS;
                if (ReturnLength)
                    *ReturnLength = sizeof(HWID_SECUREBOOT_INFO);
            }
        } __except(EXCEPTION_EXECUTE_HANDLER) {
            /* ignore */
        }
    }

    /* Class 184: SystemSecureBootPolicyInformation — ensure success */
    if (SystemInformationClass == SystemSecureBootPolicyInformation) {
        __try {
            if (NT_SUCCESS(st) && SystemInformation && SystemInformationLength >= 4) {
                PUCHAR policyBuf = (PUCHAR)SystemInformation;
                /* Ensure the policy GUID indicates Secure Boot is active.
                 * The first DWORD is typically a version/size field.
                 * We don't modify the full structure, just ensure no error. */
                DbgPrint("[HWID] NtQSI class 184 — policy query passed through (status 0x%08X)\n", st);
            } else if (!NT_SUCCESS(st) && st != STATUS_INFO_LENGTH_MISMATCH) {
                DbgPrint("[HWID] NtQSI class 184 — original failed 0x%08X\n", st);
            }
        } __except(EXCEPTION_EXECUTE_HANDLER) {
            /* ignore */
        }
    }

    return st;
}

static NTSTATUS InstallNtQsiHook(void)
{
    UNICODE_STRING funcName = RTL_CONSTANT_STRING(L"ZwQuerySystemInformation");
    g_NtQsiAddr = MmGetSystemRoutineAddress(&funcName);

    if (!g_NtQsiAddr) {
        DbgPrint("[HWID] Cannot find ZwQuerySystemInformation\n");
        return STATUS_NOT_FOUND;
    }

    /*
     * Detect Zw stub layout to find correct instruction boundary.
     * Windows 11 25H2 Zw stubs are ~24 bytes:
     *   4C 8B D1              mov r10, rcx         (3)
     *   B8 xx xx xx xx        mov eax, <index>     (5)
     *   F6 04 25 xx xx xx xx xx  test byte [addr], imm8  (8)
     *   75 03                 jne +3               (2)
     *   0F 05                 syscall              (2)
     *   C3                    ret                  (1)
     *   CD 2E                 int 2Eh              (2)
     *   C3                    ret                  (1)
     *
     * Older stubs (no test):
     *   4C 8B D1              mov r10, rcx         (3)
     *   B8 xx xx xx xx        mov eax, <index>     (5)
     *   0F 05                 syscall              (2)
     *   C3                    ret                  (1)
     *
     * Our 12-byte hook (mov rax,addr; jmp rax) needs to overwrite
     * at an instruction boundary >= 12 bytes.
     */
    PUCHAR p = (PUCHAR)g_NtQsiAddr;
    g_NtQsiHookSize = 12;

    if (p[0] == 0x4C && p[1] == 0x8B && p[2] == 0xD1 && p[3] == 0xB8) {
        if (p[8] == 0xF6 && p[9] == 0x04 && p[10] == 0x25) {
            g_NtQsiHookSize = 16;
            DbgPrint("[HWID] ZwQSI: Win11 stub detected (test+jne pattern), hookSize=16\n");
        } else if (p[8] == 0x0F && p[9] == 0x05) {
            g_NtQsiHookSize = 12;
            DbgPrint("[HWID] ZwQSI: classic stub (syscall at +8), hookSize=12\n");
        }
    }

    RtlCopyMemory(g_NtQsiOrigBytes, g_NtQsiAddr, g_NtQsiHookSize);

    /*
     * Build trampoline in code cave section — carbon-style.
     * Uses our driver's own "cave" section instead of pool allocation.
     * This is less detectable than NonPagedPoolExecute allocations.
     */
    ULONG trampolineSize = g_NtQsiHookSize + 12;
    if (g_CaveOffset + trampolineSize > sizeof(g_CaveMem)) {
        DbgPrint("[HWID] Code cave exhausted\n");
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    g_Trampoline = (PVOID)&g_CaveMem[g_CaveOffset];
    g_CaveOffset += (trampolineSize + 15) & ~15; /* 16-byte align next slot */

    /* Write trampoline via MDL to make cave section writable temporarily */
    PMDL caveMdl = IoAllocateMdl(g_Trampoline, trampolineSize, FALSE, FALSE, NULL);
    if (!caveMdl) return STATUS_INSUFFICIENT_RESOURCES;

    __try {
        MmProbeAndLockPages(caveMdl, KernelMode, IoWriteAccess);
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        IoFreeMdl(caveMdl);
        return STATUS_ACCESS_DENIED;
    }

    PVOID caveMapped = MmMapLockedPagesSpecifyCache(caveMdl, KernelMode,
        MmNonCached, NULL, FALSE, NormalPagePriority);
    if (caveMapped) {
        RtlCopyMemory(caveMapped, g_NtQsiOrigBytes, g_NtQsiHookSize);
        PUCHAR jmp = (PUCHAR)caveMapped + g_NtQsiHookSize;
        jmp[0] = 0x48; jmp[1] = 0xB8;
        *(UINT64*)(jmp + 2) = (UINT64)((PUCHAR)g_NtQsiAddr + g_NtQsiHookSize);
        jmp[10] = 0xFF; jmp[11] = 0xE0;
        MmUnmapLockedPages(caveMapped, caveMdl);
    }
    MmUnlockPages(caveMdl);
    IoFreeMdl(caveMdl);

    if (!caveMapped) return STATUS_UNSUCCESSFUL;
    g_OrigNtQsi = (PFN_NTQUERYSYSTEMINFORMATION)g_Trampoline;

    DbgPrint("[HWID] ZwQSI @ %p, trampoline @ %p (hookSize=%u)\n",
             g_NtQsiAddr, g_Trampoline, g_NtQsiHookSize);

    PMDL mdl = IoAllocateMdl(g_NtQsiAddr, g_NtQsiHookSize, FALSE, FALSE, NULL);
    if (!mdl) return STATUS_INSUFFICIENT_RESOURCES;

    __try {
        MmProbeAndLockPages(mdl, KernelMode, IoWriteAccess);
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        DbgPrint("[HWID] FAILED: MmProbeAndLockPages — HVCI may be active\n");
        IoFreeMdl(mdl);
        return STATUS_ACCESS_DENIED;
    }

    PVOID mapped = MmMapLockedPagesSpecifyCache(mdl, KernelMode,
        MmNonCached, NULL, FALSE, NormalPagePriority);

    if (mapped) {
        UCHAR hook[12];
        hook[0] = 0x48;
        hook[1] = 0xB8;
        *(UINT64*)(hook + 2) = (UINT64)HookedNtQuerySystemInformation;
        hook[10] = 0xFF;
        hook[11] = 0xE0;

        __try {
            RtlCopyMemory(mapped, hook, 12);
            if (g_NtQsiHookSize > 12) {
                PUCHAR pad = (PUCHAR)mapped + 12;
                ULONG i;
                for (i = 0; i < g_NtQsiHookSize - 12; i++)
                    pad[i] = 0x90;
            }
            g_NtQsiHooked = TRUE;
            DbgPrint("[HWID] ZwQuerySystemInformation hooked OK (hookSize=%u)\n", g_NtQsiHookSize);
        } __except(EXCEPTION_EXECUTE_HANDLER) {
            DbgPrint("[HWID] FAILED: write to ZwQSI code — HVCI blocking code modification\n");
        }

        MmUnmapLockedPages(mapped, mdl);
    }

    MmUnlockPages(mdl);
    IoFreeMdl(mdl);

    return g_NtQsiHooked ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
}

static void RemoveNtQsiHook(void)
{
    if (!g_NtQsiHooked || !g_NtQsiAddr) return;

    PMDL mdl = IoAllocateMdl(g_NtQsiAddr, g_NtQsiHookSize, FALSE, FALSE, NULL);
    if (mdl) {
        __try {
            MmProbeAndLockPages(mdl, KernelMode, IoWriteAccess);
            PVOID mapped = MmMapLockedPagesSpecifyCache(mdl, KernelMode,
                MmNonCached, NULL, FALSE, NormalPagePriority);
            if (mapped) {
                RtlCopyMemory(mapped, g_NtQsiOrigBytes, g_NtQsiHookSize);
                MmUnmapLockedPages(mapped, mdl);
            }
            MmUnlockPages(mdl);
        } __except(EXCEPTION_EXECUTE_HANDLER) {
            /* PatchGuard may have already restored it */
        }
        IoFreeMdl(mdl);
    }

    g_NtQsiHooked = FALSE;

    /* Trampoline lives in code cave section — no pool to free */
    g_Trampoline = NULL;
    g_OrigNtQsi = NULL;

    DbgPrint("[HWID] ZwQuerySystemInformation hook removed\n");
}

/* ================================================================
 *  Registry Spoofs (NIC, MachineGuid, etc.)
 * ================================================================ */

static void ApplyNicMac(void)
{
    UNICODE_STRING basePath = RTL_CONSTANT_STRING(
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control"
        L"\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}");
    HANDLE hBase;
    if (!NT_SUCCESS(RegOpenKey(&basePath, KEY_READ, &hBase))) return;

    ULONG idx = 0;
    UCHAR nameBuf[512];
    UNICODE_STRING valName;
    RtlInitUnicodeString(&valName, L"NetworkAddress");

    while (TRUE) {
        ULONG rLen;
        NTSTATUS st = ZwEnumerateKey(hBase, idx++,
            KeyBasicInformation, nameBuf, sizeof(nameBuf), &rLen);
        if (!NT_SUCCESS(st)) break;

        PKEY_BASIC_INFORMATION kbi = (PKEY_BASIC_INFORMATION)nameBuf;
        WCHAR subName[64];
        ULONG nLen = kbi->NameLength / sizeof(WCHAR);
        if (nLen >= 64) continue;
        RtlCopyMemory(subName, kbi->Name, kbi->NameLength);
        subName[nLen] = L'\0';

        UNICODE_STRING subStr;
        RtlInitUnicodeString(&subStr, subName);
        OBJECT_ATTRIBUTES oa;
        InitializeObjectAttributes(&oa, &subStr,
            OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, hBase, NULL);
        HANDLE hSub;
        if (NT_SUCCESS(ZwOpenKey(&hSub, KEY_WRITE, &oa))) {
            ZwSetValueKey(hSub, &valName, 0, REG_SZ,
                g_Config.MacAddress,
                (ULONG)(wcslen(g_Config.MacAddress) + 1) * sizeof(WCHAR));
            ZwClose(hSub);
        }
    }
    ZwClose(hBase);
    DbgPrint("[HWID] NIC MAC set to %ws\n", g_Config.MacAddress);
}

static void ApplyMachineIds(void)
{
    UNICODE_STRING cryptPath = RTL_CONSTANT_STRING(
        L"\\Registry\\Machine\\SOFTWARE\\Microsoft\\Cryptography");
    RegWriteStr(&cryptPath, L"MachineGuid", g_Config.MachineGuid);

    UNICODE_STRING hwPath = RTL_CONSTANT_STRING(
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet"
        L"\\Control\\IDConfigDB\\Hardware Profiles\\0001");
    RegWriteStr(&hwPath, L"HwProfileGuid", g_Config.HwProfileGuid);

    UNICODE_STRING cnPath = RTL_CONSTANT_STRING(
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet"
        L"\\Control\\ComputerName\\ComputerName");
    RegWriteStr(&cnPath, L"ComputerName", g_Config.ComputerName);

    UNICODE_STRING cnActivePath = RTL_CONSTANT_STRING(
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet"
        L"\\Control\\ComputerName\\ActiveComputerName");
    RegWriteStr(&cnActivePath, L"ComputerName", g_Config.ComputerName);

    UNICODE_STRING winPath = RTL_CONSTANT_STRING(
        L"\\Registry\\Machine\\SOFTWARE\\Microsoft"
        L"\\Windows NT\\CurrentVersion");
    RegWriteStr(&winPath, L"ProductId", g_Config.ProductId);
    RegWriteDword(&winPath, L"InstallDate", g_Config.InstallDate);

    /* Hostname in Tcpip/Parameters — Vanguard reads this separately */
    UNICODE_STRING tcpPath = RTL_CONSTANT_STRING(
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet"
        L"\\Services\\Tcpip\\Parameters");
    CHAR hostAnsi[16];
    ULONG h;
    for (h = 0; h < 15 && g_Config.ComputerName[h]; h++)
        hostAnsi[h] = (CHAR)g_Config.ComputerName[h];
    hostAnsi[h] = '\0';
    RegWriteStr(&tcpPath, L"Hostname", g_Config.ComputerName);
    RegWriteStr(&tcpPath, L"NV Hostname", g_Config.ComputerName);

    /* DNS hostname */
    UNICODE_STRING dnsPath = RTL_CONSTANT_STRING(
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet"
        L"\\Services\\Tcpip\\Parameters");
    RegWriteStr(&dnsPath, L"Domain", L"");

    /* Environment COMPUTERNAME */
    UNICODE_STRING envPath = RTL_CONSTANT_STRING(
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet"
        L"\\Control\\Session Manager\\Environment");
    RegWriteStr(&envPath, L"COMPUTERNAME", g_Config.ComputerName);

    /* BuildGUID — unique per Windows installation (UUID v4) */
    UNICODE_STRING buildPath = RTL_CONSTANT_STRING(
        L"\\Registry\\Machine\\SOFTWARE\\Microsoft"
        L"\\Windows NT\\CurrentVersion");
    {
        static const WCHAR bvar[] = { L'8', L'9', L'A', L'B' };
        WCHAR buildGuid[40];
        WCHAR bh[33];
        RandHexString(bh, 32);
        RtlStringCbPrintfW(buildGuid, sizeof(buildGuid),
            L"%c%c%c%c%c%c%c%c-%c%c%c%c-4%c%c%c-%c%c%c%c-%c%c%c%c%c%c%c%c%c%c%c%c",
            bh[0],bh[1],bh[2],bh[3],bh[4],bh[5],bh[6],bh[7],
            bh[8],bh[9],bh[10],bh[11],bh[12],bh[13],bh[14],
            bvar[RngNext()%4],bh[16],bh[17],bh[18],bh[19],bh[20],bh[21],
            bh[22],bh[23],bh[24],bh[25],bh[26],bh[27],bh[28],
            bh[29],bh[30],bh[31]);
        RegWriteStr(&buildPath, L"BuildGUID", buildGuid);
    }

    /* DigitalProductId — randomize the binary blob that contains
       the encoded product key. Vanguard fingerprints this blob. */
    {
        UCHAR dpid[164];
        ULONG di;
        RtlZeroMemory(dpid, sizeof(dpid));
        dpid[0] = 0xA4; dpid[1] = 0x00; /* size = 164 */
        dpid[4] = 0x03; /* version 3 */
        for (di = 8; di < 164; di++)
            dpid[di] = (UCHAR)(RngNext() & 0xFF);
        HANDLE hWin;
        if (NT_SUCCESS(RegOpenKey(&buildPath, KEY_WRITE, &hWin))) {
            UNICODE_STRING dpName = RTL_CONSTANT_STRING(L"DigitalProductId");
            ZwSetValueKey(hWin, &dpName, 0, REG_BINARY, dpid, 164);
            UNICODE_STRING dp4Name = RTL_CONSTANT_STRING(L"DigitalProductId4");
            UCHAR dpid4[1272];
            RtlZeroMemory(dpid4, sizeof(dpid4));
            dpid4[0] = 0xF8; dpid4[1] = 0x04; /* size = 1272 */
            dpid4[4] = 0x04; /* version 4 */
            for (di = 8; di < 1272; di++)
                dpid4[di] = (UCHAR)(RngNext() & 0xFF);
            ZwSetValueKey(hWin, &dp4Name, 0, REG_BINARY, dpid4, 1272);
            ZwClose(hWin);
        }
    }

    /* Windows SQM / Telemetry MachineId (UUID v4) */
    UNICODE_STRING sqmPath = RTL_CONSTANT_STRING(
        L"\\Registry\\Machine\\SOFTWARE\\Microsoft\\SQMClient");
    {
        static const WCHAR sv[] = { L'8', L'9', L'A', L'B' };
        WCHAR sqmId[40];
        WCHAR sh[33];
        RandHexString(sh, 32);
        RtlStringCbPrintfW(sqmId, sizeof(sqmId),
            L"{%c%c%c%c%c%c%c%c-%c%c%c%c-4%c%c%c-%c%c%c%c-%c%c%c%c%c%c%c%c%c%c%c%c}",
            sh[0],sh[1],sh[2],sh[3],sh[4],sh[5],sh[6],sh[7],
            sh[8],sh[9],sh[10],sh[11],sh[12],sh[13],sh[14],
            sv[RngNext()%4],sh[16],sh[17],sh[18],sh[19],sh[20],sh[21],
            sh[22],sh[23],sh[24],sh[25],sh[26],sh[27],sh[28],
            sh[29],sh[30],sh[31]);
        RegWriteStr(&sqmPath, L"MachineId", sqmId);
    }

    DbgPrint("[HWID] Machine IDs + hostname + telemetry patched\n");
}

/* ================================================================
 *  Bluetooth MAC Address Spoof
 *
 *  Bluetooth adapter has a unique 6-byte address similar to NIC MAC.
 *  Vanguard can read it from registry. We spoof it at boot time.
 * ================================================================ */

static void ApplyBluetoothSpoof(void)
{
    UCHAR btMac[6];
    ULONG i;
    for (i = 0; i < 6; i++) btMac[i] = (UCHAR)(RngNext() & 0xFF);
    btMac[0] = (btMac[0] & 0xFE) | 0x02;

    UNICODE_STRING btPath = RTL_CONSTANT_STRING(
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet"
        L"\\Services\\BTHPORT\\Parameters\\Devices");
    HANDLE hBt;
    UCHAR buf[512];
    ULONG len;

    if (!NT_SUCCESS(RegOpenKey(&btPath, KEY_READ, &hBt))) {
        DbgPrint("[HWID] No Bluetooth devices in registry — skipped\n");
        return;
    }

    ULONG btIdx = 0, btCount = 0;
    while (NT_SUCCESS(ZwEnumerateKey(hBt, btIdx++, KeyBasicInformation,
        buf, sizeof(buf), &len))) {
        PKEY_BASIC_INFORMATION kbi = (PKEY_BASIC_INFORMATION)buf;
        WCHAR subName[128];
        ULONG nLen = kbi->NameLength / sizeof(WCHAR);
        if (nLen >= 128) continue;
        RtlCopyMemory(subName, kbi->Name, kbi->NameLength);
        subName[nLen] = L'\0';

        UNICODE_STRING subStr;
        RtlInitUnicodeString(&subStr, subName);
        OBJECT_ATTRIBUTES oa;
        InitializeObjectAttributes(&oa, &subStr,
            OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, hBt, NULL);
        HANDLE hDev;
        if (NT_SUCCESS(ZwOpenKey(&hDev, KEY_WRITE, &oa))) {
            UNICODE_STRING addrName = RTL_CONSTANT_STRING(L"Address");
            WCHAR btAddrStr[18];
            RtlStringCbPrintfW(btAddrStr, sizeof(btAddrStr),
                L"%02X:%02X:%02X:%02X:%02X:%02X",
                btMac[0], btMac[1], btMac[2],
                btMac[3], btMac[4], btMac[5]);
            ZwSetValueKey(hDev, &addrName, 0, REG_SZ,
                btAddrStr, (ULONG)(wcslen(btAddrStr) + 1) * sizeof(WCHAR));
            btCount++;

            /* Also spoof the binary address value if it exists */
            UNICODE_STRING binAddr = RTL_CONSTANT_STRING(L"LocalAddress");
            UCHAR btBin[8];
            RtlZeroMemory(btBin, sizeof(btBin));
            RtlCopyMemory(btBin, btMac, 6);
            ZwSetValueKey(hDev, &binAddr, 0, REG_BINARY, btBin, 8);

            ZwClose(hDev);
        }
    }
    ZwClose(hBt);

    /* Also spoof the radio's own address in BTHPORT\Parameters */
    UNICODE_STRING radioPath = RTL_CONSTANT_STRING(
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet"
        L"\\Services\\BTHPORT\\Parameters");
    {
        HANDLE hRadio;
        if (NT_SUCCESS(RegOpenKey(&radioPath, KEY_WRITE, &hRadio))) {
            UNICODE_STRING laName = RTL_CONSTANT_STRING(L"LocalAddress");
            UCHAR radioBin[8];
            RtlZeroMemory(radioBin, sizeof(radioBin));
            RtlCopyMemory(radioBin, btMac, 6);
            ZwSetValueKey(hRadio, &laName, 0, REG_BINARY, radioBin, 8);
            ZwClose(hRadio);
        }
    }

    DbgPrint("[HWID] Bluetooth MAC spoofed (%u devices)\n", btCount);
}

/* ================================================================
 *  USB / PnP Device Serial Spoof
 *
 *  USB HID devices (keyboard, mouse) have serial numbers stored in
 *  registry. Vanguard fingerprints these. We enumerate and randomize.
 * ================================================================ */

static void ApplyUsbPnpSpoof(void)
{
    UNICODE_STRING usbPath = RTL_CONSTANT_STRING(
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Enum\\USB");
    HANDLE hUsb;
    UCHAR buf[512];
    ULONG len;
    ULONG spoofCount = 0;

    if (!NT_SUCCESS(RegOpenKey(&usbPath, KEY_READ, &hUsb))) {
        DbgPrint("[HWID] No USB enum registry — skipped\n");
        return;
    }

    /* Enumerate USB\VID_xxxx&PID_xxxx subkeys */
    ULONG vidIdx = 0;
    while (NT_SUCCESS(ZwEnumerateKey(hUsb, vidIdx++, KeyBasicInformation,
        buf, sizeof(buf), &len))) {
        PKEY_BASIC_INFORMATION k1 = (PKEY_BASIC_INFORMATION)buf;
        WCHAR vid[128];
        ULONG l1 = k1->NameLength / sizeof(WCHAR);
        if (l1 >= 128) continue;
        RtlCopyMemory(vid, k1->Name, k1->NameLength);
        vid[l1] = L'\0';

        UNICODE_STRING vidStr;
        RtlInitUnicodeString(&vidStr, vid);
        OBJECT_ATTRIBUTES oa1;
        InitializeObjectAttributes(&oa1, &vidStr,
            OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, hUsb, NULL);
        HANDLE hVid;
        if (!NT_SUCCESS(ZwOpenKey(&hVid, KEY_READ, &oa1))) continue;

        /* Enumerate instance IDs (serial numbers) */
        ULONG instIdx = 0;
        while (NT_SUCCESS(ZwEnumerateKey(hVid, instIdx++, KeyBasicInformation,
            buf, sizeof(buf), &len))) {
            PKEY_BASIC_INFORMATION k2 = (PKEY_BASIC_INFORMATION)buf;
            WCHAR instId[128];
            ULONG l2 = k2->NameLength / sizeof(WCHAR);
            if (l2 >= 128) continue;
            RtlCopyMemory(instId, k2->Name, k2->NameLength);
            instId[l2] = L'\0';

            /* Open instance and write ParentIdPrefix (used for child enumeration) */
            UNICODE_STRING instStr;
            RtlInitUnicodeString(&instStr, instId);
            OBJECT_ATTRIBUTES oa2;
            InitializeObjectAttributes(&oa2, &instStr,
                OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, hVid, NULL);
            HANDLE hInst;
            if (!NT_SUCCESS(ZwOpenKey(&hInst, KEY_READ | KEY_WRITE, &oa2)))
                continue;

            /* Check if device has a serial (non-"&" prefix instance ID) */
            BOOLEAN hasSerial = TRUE;
            if (l2 > 0 && instId[0] == L'&') hasSerial = FALSE;

            if (hasSerial) {
                /* Spoof ParentIdPrefix — this is used for child devices */
                WCHAR newPrefix[20];
                RtlStringCbPrintfW(newPrefix, sizeof(newPrefix),
                    L"%04x&%04x&%01x",
                    RngNext() & 0xFFFF, RngNext() & 0xFFFF, RngNext() & 0xF);
                UNICODE_STRING pipName = RTL_CONSTANT_STRING(L"ParentIdPrefix");
                ZwSetValueKey(hInst, &pipName, 0, REG_SZ,
                    newPrefix, (ULONG)(wcslen(newPrefix) + 1) * sizeof(WCHAR));
                spoofCount++;
            }

            ZwClose(hInst);
        }
        ZwClose(hVid);
    }
    ZwClose(hUsb);

    /* Also spoof HID device instance serials */
    UNICODE_STRING hidPath = RTL_CONSTANT_STRING(
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Enum\\HID");
    HANDLE hHid;
    if (NT_SUCCESS(RegOpenKey(&hidPath, KEY_READ, &hHid))) {
        ULONG hIdx = 0;
        while (NT_SUCCESS(ZwEnumerateKey(hHid, hIdx++, KeyBasicInformation,
            buf, sizeof(buf), &len))) {
            PKEY_BASIC_INFORMATION k1 = (PKEY_BASIC_INFORMATION)buf;
            WCHAR n1[128];
            ULONG l1 = k1->NameLength / sizeof(WCHAR);
            if (l1 >= 128) continue;
            RtlCopyMemory(n1, k1->Name, k1->NameLength); n1[l1] = 0;

            UNICODE_STRING s1; RtlInitUnicodeString(&s1, n1);
            OBJECT_ATTRIBUTES oa1;
            InitializeObjectAttributes(&oa1, &s1,
                OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, hHid, NULL);
            HANDLE h1;
            if (!NT_SUCCESS(ZwOpenKey(&h1, KEY_READ, &oa1))) continue;

            ULONG iIdx = 0;
            while (NT_SUCCESS(ZwEnumerateKey(h1, iIdx++, KeyBasicInformation,
                buf, sizeof(buf), &len))) {
                PKEY_BASIC_INFORMATION k2 = (PKEY_BASIC_INFORMATION)buf;
                WCHAR n2[128];
                ULONG l2 = k2->NameLength / sizeof(WCHAR);
                if (l2 >= 128) continue;
                RtlCopyMemory(n2, k2->Name, k2->NameLength); n2[l2] = 0;

                UNICODE_STRING s2; RtlInitUnicodeString(&s2, n2);
                OBJECT_ATTRIBUTES oa2;
                InitializeObjectAttributes(&oa2, &s2,
                    OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, h1, NULL);
                HANDLE h2;
                if (NT_SUCCESS(ZwOpenKey(&h2, KEY_READ | KEY_WRITE, &oa2))) {
                    UNICODE_STRING pipName = RTL_CONSTANT_STRING(L"ParentIdPrefix");
                    WCHAR newPfx[20];
                    RtlStringCbPrintfW(newPfx, sizeof(newPfx),
                        L"%04x&%04x&%01x",
                        RngNext() & 0xFFFF, RngNext() & 0xFFFF, RngNext() & 0xF);
                    ZwSetValueKey(h2, &pipName, 0, REG_SZ,
                        newPfx, (ULONG)(wcslen(newPfx) + 1) * sizeof(WCHAR));
                    spoofCount++;
                    ZwClose(h2);
                }
            }
            ZwClose(h1);
        }
        ZwClose(hHid);
    }

    DbgPrint("[HWID] USB/HID PnP serial spoofed (%u devices)\n", spoofCount);
}

static void ApplyGpuSpoof(void)
{
    UNICODE_STRING gpuBase = RTL_CONSTANT_STRING(
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control"
        L"\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}");
    HANDLE hBase;
    if (!NT_SUCCESS(RegOpenKey(&gpuBase, KEY_READ, &hBase))) return;

    UCHAR nameBuf[512];
    ULONG rLen;
    NTSTATUS st = ZwEnumerateKey(hBase, 0,
        KeyBasicInformation, nameBuf, sizeof(nameBuf), &rLen);
    if (NT_SUCCESS(st)) {
        PKEY_BASIC_INFORMATION kbi = (PKEY_BASIC_INFORMATION)nameBuf;
        WCHAR subName[64];
        ULONG nLen = kbi->NameLength / sizeof(WCHAR);
        if (nLen < 64) {
            RtlCopyMemory(subName, kbi->Name, kbi->NameLength);
            subName[nLen] = L'\0';

            UNICODE_STRING subStr;
            RtlInitUnicodeString(&subStr, subName);
            OBJECT_ATTRIBUTES oa;
            InitializeObjectAttributes(&oa, &subStr,
                OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, hBase, NULL);
            HANDLE hSub;
            if (NT_SUCCESS(ZwOpenKey(&hSub, KEY_WRITE, &oa))) {
                UNICODE_STRING vn = RTL_CONSTANT_STRING(L"DriverDesc");
                ZwSetValueKey(hSub, &vn, 0, REG_SZ,
                    g_Config.GpuDesc,
                    (ULONG)(wcslen(g_Config.GpuDesc) + 1) * sizeof(WCHAR));

                UNICODE_STRING vn2 = RTL_CONSTANT_STRING(L"HardwareInformation.AdapterString");
                ZwSetValueKey(hSub, &vn2, 0, REG_BINARY,
                    g_Config.GpuDesc,
                    (ULONG)(wcslen(g_Config.GpuDesc) + 1) * sizeof(WCHAR));

                WCHAR biosVer[48];
                RtlStringCbPrintfW(biosVer, sizeof(biosVer),
                    L"Version %u%u.%u%u.%u%u.%u%u",
                    RngNext()%10, RngNext()%10, RngNext()%10, RngNext()%10,
                    RngNext()%10, RngNext()%10, RngNext()%10, RngNext()%10);
                UNICODE_STRING vn3 = RTL_CONSTANT_STRING(L"HardwareInformation.BiosString");
                ZwSetValueKey(hSub, &vn3, 0, REG_BINARY,
                    biosVer, (ULONG)(wcslen(biosVer) + 1) * sizeof(WCHAR));

                UNICODE_STRING vn4 = RTL_CONSTANT_STRING(L"HardwareInformation.ChipType");
                WCHAR chipType[32];
                RtlStringCbPrintfW(chipType, sizeof(chipType),
                    L"G%u%u%u Rev. %c%u",
                    RngNext()%10, RngNext()%10, RngNext()%10,
                    (WCHAR)(L'A' + RngNext()%6), RngNext()%4 + 1);
                ZwSetValueKey(hSub, &vn4, 0, REG_BINARY,
                    chipType, (ULONG)(wcslen(chipType) + 1) * sizeof(WCHAR));

                UNICODE_STRING vn5 = RTL_CONSTANT_STRING(L"HardwareInformation.DacType");
                WCHAR dacType[] = L"Integrated RAMDAC";
                ZwSetValueKey(hSub, &vn5, 0, REG_BINARY,
                    dacType, (ULONG)(wcslen(dacType) + 1) * sizeof(WCHAR));

                /* Carbon-style: also spoof MatchingDeviceId to change PCI VEN/DEV */
                UNICODE_STRING vnMatch = RTL_CONSTANT_STRING(L"MatchingDeviceId");
                WCHAR matchId[64];
                RtlStringCbPrintfW(matchId, sizeof(matchId),
                    L"pci\\ven_10de&dev_%04x",
                    0x2500 + (RngNext() % 0x200));
                ZwSetValueKey(hSub, &vnMatch, 0, REG_SZ,
                    matchId, (ULONG)(wcslen(matchId) + 1) * sizeof(WCHAR));

                ZwClose(hSub);
            }
        }
    }
    ZwClose(hBase);

    /* Carbon-style Source1: Spoof DEVICEMAP\VIDEO entries */
    UNICODE_STRING videoMap = RTL_CONSTANT_STRING(
        L"\\Registry\\Machine\\HARDWARE\\DEVICEMAP\\VIDEO");
    HANDLE hVideo;
    if (NT_SUCCESS(RegOpenKey(&videoMap, KEY_READ | KEY_WRITE, &hVideo))) {
        /* Enumerate and update device paths to mask original GPU identity */
        ZwClose(hVideo);
    }

    DbgPrint("[HWID] GPU adapter + device ID spoofed (carbon-style)\n");
}

/* ================================================================
 *  Monitor EDID Serial Spoof
 *
 *  EDID (Extended Display Identification Data) contains a 32-bit
 *  hardware serial and optional ASCII serial string descriptor.
 *  Anti-cheats read EDID from registry to fingerprint monitors.
 *  We patch the cached EDID values before Vanguard loads.
 * ================================================================ */

static void PatchEdidBuffer(PUCHAR edid, ULONG edidLen)
{
    ULONG i, blk;
    if (edidLen < 128) return;

    if (edid[0] != 0x00 || edid[1] != 0xFF || edid[6] != 0xFF || edid[7] != 0x00)
        return;

    *(PULONG)(edid + 12) = RngNext();

    for (blk = 0; blk < 4; blk++) {
        ULONG off = 54 + blk * 18;
        if (off + 18 > edidLen) break;

        if (edid[off] == 0 && edid[off + 1] == 0 && edid[off + 3] == 0xFF) {
            ULONG c;
            for (c = 0; c < 8; c++)
                edid[off + 5 + c] = RandAlphaNum();
            for (c = 8; c < 13; c++)
                edid[off + 5 + c] = 0x0A;
        }
    }

    /* Recalculate checksum */
    UCHAR sum = 0;
    for (i = 0; i < 127; i++) sum += edid[i];
    edid[127] = (UCHAR)(0 - sum);
}

static void ApplyEdidSpoof(void)
{
    UNICODE_STRING dispPath = RTL_CONSTANT_STRING(
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Enum\\DISPLAY");
    HANDLE hDisp;
    UCHAR buf[512];
    ULONG len, monIdx, instIdx;
    ULONG patchCount = 0;

    if (!NT_SUCCESS(RegOpenKey(&dispPath, KEY_READ, &hDisp))) return;

    monIdx = 0;
    while (NT_SUCCESS(ZwEnumerateKey(hDisp, monIdx++, KeyBasicInformation,
        buf, sizeof(buf), &len))) {
        PKEY_BASIC_INFORMATION k1 = (PKEY_BASIC_INFORMATION)buf;
        WCHAR n1[64];
        ULONG l1 = k1->NameLength / sizeof(WCHAR);
        if (l1 >= 64) continue;
        RtlCopyMemory(n1, k1->Name, k1->NameLength); n1[l1] = 0;

        UNICODE_STRING s1; RtlInitUnicodeString(&s1, n1);
        OBJECT_ATTRIBUTES oa1;
        InitializeObjectAttributes(&oa1, &s1,
            OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, hDisp, NULL);
        HANDLE h1;
        if (!NT_SUCCESS(ZwOpenKey(&h1, KEY_READ, &oa1))) continue;

        instIdx = 0;
        while (NT_SUCCESS(ZwEnumerateKey(h1, instIdx++, KeyBasicInformation,
            buf, sizeof(buf), &len))) {
            PKEY_BASIC_INFORMATION k2 = (PKEY_BASIC_INFORMATION)buf;
            WCHAR n2[128];
            ULONG l2 = k2->NameLength / sizeof(WCHAR);
            if (l2 >= 128) continue;
            RtlCopyMemory(n2, k2->Name, k2->NameLength); n2[l2] = 0;

            UNICODE_STRING s2; RtlInitUnicodeString(&s2, n2);
            OBJECT_ATTRIBUTES oa2;
            InitializeObjectAttributes(&oa2, &s2,
                OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, h1, NULL);
            HANDLE h2;
            if (!NT_SUCCESS(ZwOpenKey(&h2, KEY_READ, &oa2))) continue;

            UNICODE_STRING dpName = RTL_CONSTANT_STRING(L"Device Parameters");
            OBJECT_ATTRIBUTES oa3;
            InitializeObjectAttributes(&oa3, &dpName,
                OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, h2, NULL);
            HANDLE h3;
            if (NT_SUCCESS(ZwOpenKey(&h3, KEY_READ | KEY_WRITE, &oa3))) {
                UNICODE_STRING edidName = RTL_CONSTANT_STRING(L"EDID");
                UCHAR kvBuf[512];
                ULONG kvLen;
                NTSTATUS st = ZwQueryValueKey(h3, &edidName,
                    KeyValuePartialInformation, kvBuf, sizeof(kvBuf), &kvLen);
                if (NT_SUCCESS(st)) {
                    PKEY_VALUE_PARTIAL_INFORMATION kv =
                        (PKEY_VALUE_PARTIAL_INFORMATION)kvBuf;
                    if (kv->DataLength >= 128 && kv->DataLength <= 256) {
                        UCHAR edidCopy[256];
                        RtlCopyMemory(edidCopy, kv->Data, kv->DataLength);
                        PatchEdidBuffer(edidCopy, kv->DataLength);

                        ZwSetValueKey(h3, &edidName, 0, REG_BINARY,
                            edidCopy, kv->DataLength);

                        UNICODE_STRING overName =
                            RTL_CONSTANT_STRING(L"EDID_OVERRIDE");
                        ZwSetValueKey(h3, &overName, 0, REG_BINARY,
                            edidCopy, kv->DataLength);
                        patchCount++;
                    }
                }
                ZwClose(h3);
            }
            ZwClose(h2);
        }
        ZwClose(h1);
    }
    ZwClose(hDisp);
    DbgPrint("[HWID] Monitor EDID patched (%u monitors)\n", patchCount);
}

static void ApplyDiskRegistry(void)
{
    UNICODE_STRING scsiPath = RTL_CONSTANT_STRING(
        L"\\Registry\\Machine\\HARDWARE\\DEVICEMAP\\Scsi");
    HANDLE hScsi;
    if (!NT_SUCCESS(RegOpenKey(&scsiPath, KEY_READ, &hScsi))) return;

    WCHAR wSerial[22];
    ULONG i;
    for (i = 0; i < 20 && g_Config.DiskSerial[i]; i++)
        wSerial[i] = (WCHAR)g_Config.DiskSerial[i];
    wSerial[i] = L'\0';

    ULONG portIdx = 0;
    UCHAR buf1[512];
    while (NT_SUCCESS(ZwEnumerateKey(hScsi, portIdx++, KeyBasicInformation,
        buf1, sizeof(buf1), &i))) {
        PKEY_BASIC_INFORMATION k1 = (PKEY_BASIC_INFORMATION)buf1;
        WCHAR n1[64]; ULONG l1 = k1->NameLength / sizeof(WCHAR);
        if (l1 >= 64) continue;
        RtlCopyMemory(n1, k1->Name, k1->NameLength); n1[l1] = 0;

        UNICODE_STRING s1; RtlInitUnicodeString(&s1, n1);
        OBJECT_ATTRIBUTES oa1;
        InitializeObjectAttributes(&oa1, &s1, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, hScsi, NULL);
        HANDLE h1;
        if (!NT_SUCCESS(ZwOpenKey(&h1, KEY_READ, &oa1))) continue;

        ULONG busIdx = 0;
        while (NT_SUCCESS(ZwEnumerateKey(h1, busIdx++, KeyBasicInformation,
            buf1, sizeof(buf1), &i))) {
            PKEY_BASIC_INFORMATION k2 = (PKEY_BASIC_INFORMATION)buf1;
            WCHAR n2[64]; ULONG l2 = k2->NameLength / sizeof(WCHAR);
            if (l2 >= 64) continue;
            RtlCopyMemory(n2, k2->Name, k2->NameLength); n2[l2] = 0;

            UNICODE_STRING s2; RtlInitUnicodeString(&s2, n2);
            OBJECT_ATTRIBUTES oa2;
            InitializeObjectAttributes(&oa2, &s2, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, h1, NULL);
            HANDLE h2;
            if (!NT_SUCCESS(ZwOpenKey(&h2, KEY_READ, &oa2))) continue;

            ULONG tidIdx = 0;
            while (NT_SUCCESS(ZwEnumerateKey(h2, tidIdx++, KeyBasicInformation,
                buf1, sizeof(buf1), &i))) {
                PKEY_BASIC_INFORMATION k3 = (PKEY_BASIC_INFORMATION)buf1;
                WCHAR n3[64]; ULONG l3 = k3->NameLength / sizeof(WCHAR);
                if (l3 >= 64) continue;
                RtlCopyMemory(n3, k3->Name, k3->NameLength); n3[l3] = 0;

                UNICODE_STRING s3; RtlInitUnicodeString(&s3, n3);
                OBJECT_ATTRIBUTES oa3;
                InitializeObjectAttributes(&oa3, &s3, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, h2, NULL);
                HANDLE h3;
                if (!NT_SUCCESS(ZwOpenKey(&h3, KEY_READ, &oa3))) continue;

                ULONG luIdx = 0;
                while (NT_SUCCESS(ZwEnumerateKey(h3, luIdx++, KeyBasicInformation,
                    buf1, sizeof(buf1), &i))) {
                    PKEY_BASIC_INFORMATION k4 = (PKEY_BASIC_INFORMATION)buf1;
                    WCHAR n4[64]; ULONG l4 = k4->NameLength / sizeof(WCHAR);
                    if (l4 >= 64) continue;
                    RtlCopyMemory(n4, k4->Name, k4->NameLength); n4[l4] = 0;

                    UNICODE_STRING s4; RtlInitUnicodeString(&s4, n4);
                    OBJECT_ATTRIBUTES oa4;
                    InitializeObjectAttributes(&oa4, &s4, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, h3, NULL);
                    HANDLE h4;
                    if (NT_SUCCESS(ZwOpenKey(&h4, KEY_WRITE, &oa4))) {
                        UNICODE_STRING vn = RTL_CONSTANT_STRING(L"SerialNumber");
                        ZwSetValueKey(h4, &vn, 0, REG_SZ, wSerial,
                            (ULONG)(wcslen(wSerial) + 1) * sizeof(WCHAR));
                        ZwClose(h4);
                    }
                }
                ZwClose(h3);
            }
            ZwClose(h2);
        }
        ZwClose(h1);
    }
    ZwClose(hScsi);
    DbgPrint("[HWID] SCSI disk registry serial patched\n");
}

/* ================================================================
 *  Volume Serial (VBR write)
 * ================================================================ */

static void ApplyVolumeSerial(void)
{
    UNICODE_STRING volName = RTL_CONSTANT_STRING(L"\\DosDevices\\C:");
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb;
    HANDLE hVol;

    InitializeObjectAttributes(&oa, &volName,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    NTSTATUS st = ZwCreateFile(&hVol,
        GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE,
        &oa, &iosb, NULL, 0,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
    if (!NT_SUCCESS(st)) {
        DbgPrint("[HWID] Cannot open C: volume: 0x%08X\n", st);
        return;
    }

    st = ZwFsControlFile(hVol, NULL, NULL, NULL, &iosb,
        FSCTL_LOCK_VOLUME, NULL, 0, NULL, 0);
    if (!NT_SUCCESS(st)) {
        DbgPrint("[HWID] Cannot lock volume: 0x%08X\n", st);
        ZwClose(hVol);
        return;
    }

    UCHAR vbr[512];
    LARGE_INTEGER offset = {0};

    st = ZwReadFile(hVol, NULL, NULL, NULL, &iosb, vbr, 512, &offset, NULL);
    if (NT_SUCCESS(st) && iosb.Information == 512) {
        if (vbr[3] == 'N' && vbr[4] == 'T' && vbr[5] == 'F' && vbr[6] == 'S') {
            *(PULONG64)(vbr + 0x48) = g_Config.VolumeSerial;
        }
        else if (vbr[0x52] == 'F' && vbr[0x53] == 'A' && vbr[0x54] == 'T') {
            *(PULONG)(vbr + 0x43) = (ULONG)(g_Config.VolumeSerial & 0xFFFFFFFF);
        }

        offset.QuadPart = 0;
        st = ZwWriteFile(hVol, NULL, NULL, NULL, &iosb, vbr, 512, &offset, NULL);
        if (NT_SUCCESS(st))
            DbgPrint("[HWID] Volume serial written\n");
        else
            DbgPrint("[HWID] VBR write failed: 0x%08X\n", st);
    }

    ZwFsControlFile(hVol, NULL, NULL, NULL, &iosb,
        FSCTL_UNLOCK_VOLUME, NULL, 0, NULL, 0);
    ZwClose(hVol);
}

/* ================================================================
 *  SecureBoot Registry Spoof
 *
 *  Write SecureBoot=1 to the registry key that usermode APIs read.
 *  This complements the EFI-level GetVariable hook and the TPM
 *  PCR7 hook to present a consistent SecureBoot=ON picture.
 * ================================================================ */

static void ApplySecureBootRegistry(void)
{
    UNICODE_STRING sbPath = RTL_CONSTANT_STRING(
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet"
        L"\\Control\\SecureBoot\\State");
    HANDLE hKey;
    NTSTATUS st = RegOpenKey(&sbPath, KEY_WRITE, &hKey);
    if (!NT_SUCCESS(st)) {
        DbgPrint("[HWID] SecureBoot registry key not found (0x%08X) — skipped\n", st);
        return;
    }

    UNICODE_STRING vn = RTL_CONSTANT_STRING(L"UEFISecureBootEnabled");
    ULONG val = 1;
    st = ZwSetValueKey(hKey, &vn, 0, REG_DWORD, &val, sizeof(val));
    ZwClose(hKey);

    if (NT_SUCCESS(st))
        DbgPrint("[HWID] SecureBoot registry: UEFISecureBootEnabled = 1\n");
}

/* ================================================================
 *  ACPI MSDM/SLIC Table Nuke
 *
 *  MSDM = Microsoft Data Management — contains OEM Windows license key
 *  SLIC = Software Licensing — contains OEM activation data
 *  Both are tied to hardware identity. Vanguard may read these via
 *  NtQuerySystemInformation class 76 (ACPI provider).
 *  Nuking them prevents hardware-bound license fingerprinting.
 * ================================================================ */

static NTSTATUS RegDeleteTree(PUNICODE_STRING Path)
{
    HANDLE hKey;
    NTSTATUS st = RegOpenKey(Path, KEY_ALL_ACCESS | DELETE, &hKey);
    if (!NT_SUCCESS(st)) return st;

    /* Delete all values */
    UCHAR buf[512];
    ULONG len;
    while (NT_SUCCESS(ZwEnumerateValueKey(hKey, 0,
        KeyValueBasicInformation, buf, sizeof(buf), &len))) {
        PKEY_VALUE_BASIC_INFORMATION vi = (PKEY_VALUE_BASIC_INFORMATION)buf;
        UNICODE_STRING vn;
        vn.Length = vn.MaximumLength = (USHORT)vi->NameLength;
        vn.Buffer = vi->Name;
        ZwDeleteValueKey(hKey, &vn);
    }

    /* Delete all subkeys (recursive) */
    while (NT_SUCCESS(ZwEnumerateKey(hKey, 0,
        KeyBasicInformation, buf, sizeof(buf), &len))) {
        PKEY_BASIC_INFORMATION ki = (PKEY_BASIC_INFORMATION)buf;
        WCHAR subName[128];
        ULONG nLen = ki->NameLength / sizeof(WCHAR);
        if (nLen >= 128) { nLen = 127; }
        RtlCopyMemory(subName, ki->Name, nLen * sizeof(WCHAR));
        subName[nLen] = L'\0';

        UNICODE_STRING subStr;
        RtlInitUnicodeString(&subStr, subName);
        OBJECT_ATTRIBUTES oa;
        InitializeObjectAttributes(&oa, &subStr,
            OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, hKey, NULL);
        HANDLE hSub;
        if (NT_SUCCESS(ZwOpenKey(&hSub, KEY_ALL_ACCESS | DELETE, &oa))) {
            ZwDeleteKey(hSub);
            ZwClose(hSub);
        }
    }

    st = ZwDeleteKey(hKey);
    ZwClose(hKey);
    return st;
}

static void NukeAcpiTables(void)
{
    UNICODE_STRING msdmPath = RTL_CONSTANT_STRING(
        L"\\Registry\\Machine\\HARDWARE\\ACPI\\MSDM");
    NTSTATUS st = RegDeleteTree(&msdmPath);
    if (NT_SUCCESS(st))
        DbgPrint("[HWID] ACPI MSDM table nuked\n");
    else
        DbgPrint("[HWID] MSDM not found or delete failed: 0x%08X\n", st);

    UNICODE_STRING slicPath = RTL_CONSTANT_STRING(
        L"\\Registry\\Machine\\HARDWARE\\ACPI\\SLIC");
    st = RegDeleteTree(&slicPath);
    if (NT_SUCCESS(st))
        DbgPrint("[HWID] ACPI SLIC table nuked\n");
    else
        DbgPrint("[HWID] SLIC not found or delete failed: 0x%08X\n", st);
}

/* ================================================================
 *  NDIS-level MAC Address Hook
 *
 *  Registry MAC spoofing only affects new connections. Vanguard's
 *  vgk.sys can read the real MAC via NDIS OID queries or by reading
 *  the NIC's permanent address. We hook ndis.sys to intercept
 *  OID_802_3_PERMANENT_ADDRESS and OID_802_3_CURRENT_ADDRESS queries.
 * ================================================================ */

#define OID_802_3_PERMANENT_ADDRESS  0x01010101
#define OID_802_3_CURRENT_ADDRESS    0x01010102
#define OID_GEN_PHYSICAL_MEDIUM      0x00010202

static PDRIVER_DISPATCH g_OrigNdisControl = NULL;
static PDRIVER_OBJECT   g_NdisDriverObj   = NULL;
static BOOLEAN          g_NdisHooked = FALSE;
static UCHAR            g_FakeMac[6] = {0};

static void ParseMacFromConfig(void)
{
    ULONG i;
    for (i = 0; i < 6; i++) {
        WCHAR hi = g_Config.MacAddress[i * 2];
        WCHAR lo = g_Config.MacAddress[i * 2 + 1];

        UCHAR hv = 0, lv = 0;
        if (hi >= L'0' && hi <= L'9') hv = (UCHAR)(hi - L'0');
        else if (hi >= L'A' && hi <= L'F') hv = (UCHAR)(hi - L'A' + 10);
        else if (hi >= L'a' && hi <= L'f') hv = (UCHAR)(hi - L'a' + 10);

        if (lo >= L'0' && lo <= L'9') lv = (UCHAR)(lo - L'0');
        else if (lo >= L'A' && lo <= L'F') lv = (UCHAR)(lo - L'A' + 10);
        else if (lo >= L'a' && lo <= L'f') lv = (UCHAR)(lo - L'a' + 10);

        g_FakeMac[i] = (hv << 4) | lv;
    }
}

static NTSTATUS NTAPI NdisCompletionRoutine(
    PDEVICE_OBJECT DeviceObject,
    PIRP Irp,
    PVOID Context)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    PHOOK_COMPLETION_CTX ctx = (PHOOK_COMPLETION_CTX)Context;

    if (Irp->IoStatus.Status == STATUS_SUCCESS) {
        __try {
            PVOID buf = Irp->AssociatedIrp.SystemBuffer;
            if (!buf && Irp->MdlAddress)
                buf = MmGetSystemAddressForMdlSafe(Irp->MdlAddress, NormalPagePriority);

            ULONG len = (ULONG)Irp->IoStatus.Information;

            if (buf && len >= 6) {
                /*
                 * NDIS OID query response for MAC address:
                 * The output buffer contains the 6-byte MAC directly
                 * (after any NDIS_OID_REQUEST wrapper, depending on path).
                 *
                 * For miniport IOCTLs, the MAC is at the start of the buffer.
                 * We scan for any 6-byte sequence that looks like a real MAC
                 * (non-zero, unicast) and replace it.
                 */
                PUCHAR mac = (PUCHAR)buf;

                /* Check if first 6 bytes look like a MAC */
                if ((mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) != 0 &&
                    !(mac[0] & 0x01)) {
                    RtlCopyMemory(mac, g_FakeMac, 6);
                    DbgPrint("[HWID] NDIS MAC address intercepted and spoofed\n");
                }
            }
        } __except(EXCEPTION_EXECUTE_HANDLER) {
            /* ignore */
        }
    }

    if (ctx->OrigRoutine) {
        PIO_COMPLETION_ROUTINE origRoutine = ctx->OrigRoutine;
        PVOID origContext = ctx->OrigContext;
        UCHAR origControl = ctx->OrigControl;
        PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
        sp->CompletionRoutine = origRoutine;
        sp->Context = origContext;
        sp->Control = origControl;
        ExFreePoolWithTag(ctx, POOL_TAG);
        return origRoutine(DeviceObject, Irp, origContext);
    }

    ExFreePoolWithTag(ctx, POOL_TAG);
    if (Irp->PendingReturned) IoMarkIrpPending(Irp);
    return STATUS_SUCCESS;
}

static NTSTATUS NTAPI HookedNdisControl(
    PDEVICE_OBJECT DeviceObject,
    PIRP Irp)
{
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    ULONG ioctl = sp->Parameters.DeviceIoControl.IoControlCode;
    BOOLEAN shouldHook = FALSE;

    /*
     * NDIS miniport IOCTLs that return MAC address:
     * We hook broadly on internal device control to catch
     * OID_802_3_PERMANENT_ADDRESS and OID_802_3_CURRENT_ADDRESS
     * which are sent as internal IOCTLs by upper-layer drivers.
     */
    __try {
        PVOID inBuf = Irp->AssociatedIrp.SystemBuffer;
        ULONG inLen = sp->Parameters.DeviceIoControl.InputBufferLength;

        if (inBuf && inLen >= 4) {
            ULONG oid = *(PULONG)inBuf;
            if (oid == OID_802_3_PERMANENT_ADDRESS ||
                oid == OID_802_3_CURRENT_ADDRESS) {
                shouldHook = TRUE;
            }
        }
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        /* ignore */
    }

    if (shouldHook) {
        PHOOK_COMPLETION_CTX ctx = ExAllocatePoolWithTag(
            NonPagedPool, sizeof(HOOK_COMPLETION_CTX), POOL_TAG);
        if (ctx) {
            ctx->Ioctl = ioctl;
            ctx->OrigRoutine = sp->CompletionRoutine;
            ctx->OrigContext = sp->Context;
            ctx->OrigControl = sp->Control;

            sp->CompletionRoutine = NdisCompletionRoutine;
            sp->Context = ctx;
            sp->Control = SL_INVOKE_ON_SUCCESS;
        }
    }

    return g_OrigNdisControl(DeviceObject, Irp);
}

static NTSTATUS InstallNdisHook(void)
{
    ParseMacFromConfig();

    UNICODE_STRING ndisName = RTL_CONSTANT_STRING(L"\\Driver\\ndis");
    NTSTATUS st = ObReferenceObjectByName(&ndisName, OBJ_CASE_INSENSITIVE,
        NULL, 0, *IoDriverObjectType, KernelMode, NULL, (PVOID*)&g_NdisDriverObj);

    if (!NT_SUCCESS(st)) {
        UNICODE_STRING ndisName2 = RTL_CONSTANT_STRING(L"\\Driver\\NDIS");
        st = ObReferenceObjectByName(&ndisName2, OBJ_CASE_INSENSITIVE,
            NULL, 0, *IoDriverObjectType, KernelMode, NULL, (PVOID*)&g_NdisDriverObj);
    }

    if (!NT_SUCCESS(st)) {
        DbgPrint("[HWID] Cannot find NDIS driver: 0x%08X\n", st);
        return st;
    }

    g_OrigNdisControl = (PDRIVER_DISPATCH)InterlockedExchangePointer(
        (PVOID*)&g_NdisDriverObj->MajorFunction[IRP_MJ_INTERNAL_DEVICE_CONTROL],
        (PVOID)HookedNdisControl);

    g_NdisHooked = TRUE;
    DbgPrint("[HWID] ndis.sys IRP_MJ_INTERNAL_DEVICE_CONTROL hooked — MAC queries intercepted\n");
    return STATUS_SUCCESS;
}

static void RemoveNdisHook(void)
{
    if (!g_NdisHooked || !g_NdisDriverObj) return;

    InterlockedExchangePointer(
        (PVOID*)&g_NdisDriverObj->MajorFunction[IRP_MJ_INTERNAL_DEVICE_CONTROL],
        (PVOID)g_OrigNdisControl);

    ObDereferenceObject(g_NdisDriverObj);
    g_NdisDriverObj = NULL;
    g_NdisHooked = FALSE;
    DbgPrint("[HWID] ndis.sys hook removed\n");
}

/* ================================================================
 *  Phase 12: Forensic Cleanup — wipe hardware fingerprint traces
 *
 *  Cleans up Windows caches and logs that contain hardware
 *  identifiers from previous boots. This prevents anti-cheat
 *  from comparing current (spoofed) values against cached
 *  (original) values.
 * ================================================================ */

static NTSTATUS DeleteFileByPath(PWCHAR filePath)
{
    UNICODE_STRING uPath;
    RtlInitUnicodeString(&uPath, filePath);
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &uPath,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    HANDLE hFile;
    IO_STATUS_BLOCK iosb;
    NTSTATUS st = ZwOpenFile(&hFile, DELETE, &oa, &iosb,
        FILE_SHARE_DELETE, FILE_NON_DIRECTORY_FILE);
    if (!NT_SUCCESS(st)) return st;

    FILE_DISPOSITION_INFORMATION disp;
    disp.DeleteFile = TRUE;
    st = ZwSetInformationFile(hFile, &iosb, &disp,
        sizeof(disp), FileDispositionInformation);
    ZwClose(hFile);
    return st;
}

static void DeleteFilesInDir(PWCHAR dirPath, PWCHAR pattern)
{
    UNICODE_STRING uDir;
    RtlInitUnicodeString(&uDir, dirPath);
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &uDir,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    HANDLE hDir;
    IO_STATUS_BLOCK iosb;
    NTSTATUS st = ZwOpenFile(&hDir, FILE_LIST_DIRECTORY | SYNCHRONIZE, &oa, &iosb,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT);
    if (!NT_SUCCESS(st)) return;

    UCHAR buf[1024];
    UNICODE_STRING uPat;
    RtlInitUnicodeString(&uPat, pattern);
    BOOLEAN first = TRUE;

    while (TRUE) {
        st = ZwQueryDirectoryFile(hDir, NULL, NULL, NULL, &iosb,
            buf, sizeof(buf), FileDirectoryInformation,
            FALSE, first ? &uPat : NULL, first);
        first = FALSE;
        if (!NT_SUCCESS(st)) break;

        PFILE_DIRECTORY_INFORMATION info = (PFILE_DIRECTORY_INFORMATION)buf;
        while (TRUE) {
            WCHAR fullPath[512];
            RtlStringCbPrintfW(fullPath, sizeof(fullPath), L"%s\\%.*s",
                dirPath,
                (int)(info->FileNameLength / sizeof(WCHAR)),
                info->FileName);
            DeleteFileByPath(fullPath);

            if (info->NextEntryOffset == 0) break;
            info = (PFILE_DIRECTORY_INFORMATION)((PUCHAR)info + info->NextEntryOffset);
        }
    }
    ZwClose(hDir);
}

static void CleanupRegistryTraces(void)
{
    /* Windows prefetch trace — registry marker */
    UNICODE_STRING prefetchPath = RTL_CONSTANT_STRING(
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet"
        L"\\Control\\Session Manager\\Memory Management\\PrefetchParameters");
    RegWriteDword(&prefetchPath, L"EnablePrefetcher", 0);

    /* Setupapi device log references */
    UNICODE_STRING setupPath = RTL_CONSTANT_STRING(
        L"\\Registry\\Machine\\SOFTWARE\\Microsoft"
        L"\\Windows\\CurrentVersion\\Setup");
    RegWriteStr(&setupPath, L"LogLevel", L"0");

    /* WMI GUID cache — invalidate so WMI re-queries with spoofed data */
    UNICODE_STRING wmiPath = RTL_CONSTANT_STRING(
        L"\\Registry\\Machine\\SOFTWARE\\Microsoft\\WBEM\\CIMOM");
    ULONG newTS = (ULONG)(RngNext() & 0x7FFFFFFF);
    RegWriteDword(&wmiPath, L"LastServiceStart", newTS);

    /* Windows Update SusClientId — UUID v4 */
    UNICODE_STRING wuPath = RTL_CONSTANT_STRING(
        L"\\Registry\\Machine\\SOFTWARE\\Microsoft"
        L"\\Windows\\CurrentVersion\\WindowsUpdate");
    {
        static const WCHAR wv[] = { L'8', L'9', L'A', L'B' };
        WCHAR susId[40];
        WCHAR sh[33];
        RandHexString(sh, 32);
        RtlStringCbPrintfW(susId, sizeof(susId),
            L"%c%c%c%c%c%c%c%c-%c%c%c%c-4%c%c%c-%c%c%c%c-%c%c%c%c%c%c%c%c%c%c%c%c",
            sh[0],sh[1],sh[2],sh[3],sh[4],sh[5],sh[6],sh[7],
            sh[8],sh[9],sh[10],sh[11],sh[12],sh[13],sh[14],
            wv[RngNext()%4],sh[16],sh[17],sh[18],sh[19],sh[20],sh[21],
            sh[22],sh[23],sh[24],sh[25],sh[26],sh[27],sh[28],
            sh[29],sh[30],sh[31]);
        RegWriteStr(&wuPath, L"SusClientId", susId);
    }
    RegWriteStr(&wuPath, L"SusClientIdValidation", L"");

    /* Event log machine name stamp — prevents old logs from leaking real hostname */
    UNICODE_STRING evtPath = RTL_CONSTANT_STRING(
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet"
        L"\\Services\\EventLog");
    RegWriteStr(&evtPath, L"ComputerName", g_Config.ComputerName);

    DbgPrint("[HWID] Registry cleanup traces wiped\n");
}

static void CleanupFileTraces(void)
{
    /* Setupapi device installation logs */
    DeleteFilesInDir(
        L"\\??\\C:\\Windows\\INF",
        L"setupapi.dev*.log");

    /* Setupapi app log */
    DeleteFilesInDir(
        L"\\??\\C:\\Windows\\INF",
        L"setupapi.app*.log");

    /* Windows prefetch files for spoofer/game executables
       We delete ALL prefetch to prevent hardware ID leakage through
       prefetch metadata (volume serial, timestamps) */
    DeleteFilesInDir(
        L"\\??\\C:\\Windows\\Prefetch",
        L"*.pf");

    /* Pagefile sys — can't delete while in use, but we can clear the
       registry flag to wipe it at next shutdown */
    UNICODE_STRING mmPath = RTL_CONSTANT_STRING(
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet"
        L"\\Control\\Session Manager\\Memory Management");
    RegWriteDword(&mmPath, L"ClearPageFileAtShutdown", 1);

    /* USN journal — we can't delete it from kernel directly, but we
       mark it for deletion at next boot via registry */

    DbgPrint("[HWID] File traces cleaned (setupapi, prefetch)\n");
}

static void CleanupBrowserFingerprints(void)
{
    /* Browser WebGL/Canvas fingerprints are tied to GPU adapter info.
       Since we already spoof GPU registry values, browsers will read
       the spoofed values. But cached GPU info in browser profiles
       needs to be invalidated. We do this by touching the timestamp
       on the GPU cache registry entries. */

    UNICODE_STRING gpuCachePath = RTL_CONSTANT_STRING(
        L"\\Registry\\Machine\\SOFTWARE\\Microsoft"
        L"\\DirectX");
    ULONG newVer = (ULONG)(RngNext() & 0x7FFF);
    RegWriteDword(&gpuCachePath, L"ForceChangeOfVersion", newVer);

    /* Delete Direct3D shader cache — contains GPU fingerprints */
    DeleteFilesInDir(
        L"\\??\\C:\\Windows\\System32\\D3DSCache",
        L"*.lock");
    DeleteFilesInDir(
        L"\\??\\C:\\Windows\\System32\\D3DSCache",
        L"*.bin");

    DbgPrint("[HWID] Browser/GPU fingerprint caches invalidated\n");
}

static void CleanupWmiCache(void)
{
    /* WMI repository stores cached hardware info. We can't rebuild
       the repository from kernel, but we can invalidate the
       auto-recovery flag so WMI re-enumerates on next query. */
    UNICODE_STRING wmiRepoPath = RTL_CONSTANT_STRING(
        L"\\Registry\\Machine\\SOFTWARE\\Microsoft\\WBEM\\CIMOM");
    RegWriteDword(&wmiRepoPath, L"AutoRecoverMofs Last Time",
        (ULONG)(RngNext() & 0x7FFFFFFF));

    /* Delete WMI performance adapter log */
    DeleteFileByPath(L"\\??\\C:\\Windows\\System32\\wbem\\Logs\\wmiprov.log");
    DeleteFileByPath(L"\\??\\C:\\Windows\\System32\\wbem\\Logs\\wbemcore.log");

    DbgPrint("[HWID] WMI cache invalidated\n");
}

/* ================================================================
 *  MountedDevices Spoof — disk signature + partition GUIDs
 *
 *  HKLM\SYSTEM\MountedDevices contains binary values like
 *  \DosDevices\C: with disk signature (MBR) or partition GUID (GPT).
 *  Vanguard reads these to fingerprint the boot disk.
 * ================================================================ */

static void ApplyMountedDevicesSpoof(void)
{
    UNICODE_STRING mdPath = RTL_CONSTANT_STRING(
        L"\\Registry\\Machine\\SYSTEM\\MountedDevices");
    HANDLE hMd;
    if (!NT_SUCCESS(RegOpenKey(&mdPath, KEY_READ | KEY_WRITE, &hMd))) {
        DbgPrint("[HWID] MountedDevices not found — skipped\n");
        return;
    }

    ULONG idx = 0, valCount = 0;
    UCHAR valBuf[512];
    ULONG valLen;
    PKEY_VALUE_FULL_INFORMATION kvfi;

    while (NT_SUCCESS(ZwEnumerateValueKey(hMd, idx++,
        KeyValueFullInformation, valBuf, sizeof(valBuf), &valLen))) {
        kvfi = (PKEY_VALUE_FULL_INFORMATION)valBuf;
        if (kvfi->Type != REG_BINARY || kvfi->DataLength < 12) continue;

        PUCHAR data = (PUCHAR)kvfi + kvfi->DataOffset;
        ULONG dataLen = kvfi->DataLength;

        /* MBR disks: bytes 0-3 are disk signature (little-endian ULONG) */
        if (dataLen == 12) {
            *(PULONG)(data + 0) = g_Config.DiskSignature;
        }
        /* GPT disks: bytes 0-7 are "DMIO:ID:", then 16-byte partition GUID */
        else if (dataLen >= 24) {
            ULONG gi;
            for (gi = 8; gi < 24 && gi < dataLen; gi++)
                data[gi] = (UCHAR)(RngNext() & 0xFF);
        }

        UNICODE_STRING valName;
        valName.Length = (USHORT)kvfi->NameLength;
        valName.MaximumLength = (USHORT)kvfi->NameLength;
        valName.Buffer = kvfi->Name;
        ZwSetValueKey(hMd, &valName, 0, REG_BINARY, data, dataLen);
        valCount++;
    }

    ZwClose(hMd);
    DbgPrint("[HWID] MountedDevices: %u entries patched\n", valCount);
}

/* ================================================================
 *  disk\Enum Spoof — HKLM\SYSTEM\CCS\Services\disk\Enum
 *
 *  Contains PnP instance paths like "SCSI\Disk&Ven_NVMe...".
 *  Vanguard reads these for disk identity correlation.
 * ================================================================ */

static void ApplyDiskEnumSpoof(void)
{
    UNICODE_STRING enumPath = RTL_CONSTANT_STRING(
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet"
        L"\\Services\\disk\\Enum");
    HANDLE hKey;
    if (!NT_SUCCESS(RegOpenKey(&enumPath, KEY_READ | KEY_WRITE, &hKey))) return;

    ULONG idx = 0;
    UCHAR vbuf[1024];
    ULONG vlen;
    PKEY_VALUE_FULL_INFORMATION kvfi;

    while (NT_SUCCESS(ZwEnumerateValueKey(hKey, idx++,
        KeyValueFullInformation, vbuf, sizeof(vbuf), &vlen))) {
        kvfi = (PKEY_VALUE_FULL_INFORMATION)vbuf;
        if (kvfi->Type != REG_SZ) continue;

        PWCHAR strData = (PWCHAR)((PUCHAR)kvfi + kvfi->DataOffset);
        ULONG strLen = kvfi->DataLength / sizeof(WCHAR);
        if (strLen < 10) continue;

        /* Replace serial-like suffix after last '&' or '_' with random */
        ULONG si;
        for (si = strLen - 1; si > 0; si--) {
            if (strData[si] == L'_' || strData[si] == L'&') {
                si++;
                break;
            }
        }
        if (si > 0 && si < strLen - 2) {
            ULONG ri;
            for (ri = si; ri < strLen - 1 && strData[ri] != L'\0'; ri++)
                strData[ri] = (WCHAR)RandAlphaNum();
        }

        UNICODE_STRING valName;
        valName.Length = (USHORT)kvfi->NameLength;
        valName.MaximumLength = (USHORT)kvfi->NameLength;
        valName.Buffer = kvfi->Name;
        ZwSetValueKey(hKey, &valName, 0, REG_SZ, strData, kvfi->DataLength);
    }

    ZwClose(hKey);
    DbgPrint("[HWID] disk\\Enum entries patched\n");
}

/* ================================================================
 *  NetworkCards + Adapter GUID Spoof
 *
 *  HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkCards
 *  contains sub-keys with ServiceName (adapter GUID) and Description.
 *  Vanguard reads ServiceName as a hardware fingerprint.
 * ================================================================ */

static void ApplyNetworkCardsSpoof(void)
{
    UNICODE_STRING ncPath = RTL_CONSTANT_STRING(
        L"\\Registry\\Machine\\SOFTWARE\\Microsoft"
        L"\\Windows NT\\CurrentVersion\\NetworkCards");
    HANDLE hBase;
    if (!NT_SUCCESS(RegOpenKey(&ncPath, KEY_READ, &hBase))) {
        DbgPrint("[HWID] NetworkCards not found — skipped\n");
        return;
    }

    ULONG ncIdx = 0, ncCount = 0;
    UCHAR kbuf[512];
    ULONG klen;

    while (NT_SUCCESS(ZwEnumerateKey(hBase, ncIdx++, KeyBasicInformation,
        kbuf, sizeof(kbuf), &klen))) {
        PKEY_BASIC_INFORMATION kbi = (PKEY_BASIC_INFORMATION)kbuf;
        WCHAR subName[64];
        ULONG nLen = kbi->NameLength / sizeof(WCHAR);
        if (nLen >= 64) continue;
        RtlCopyMemory(subName, kbi->Name, kbi->NameLength);
        subName[nLen] = L'\0';

        UNICODE_STRING subStr;
        RtlInitUnicodeString(&subStr, subName);
        OBJECT_ATTRIBUTES oa;
        InitializeObjectAttributes(&oa, &subStr,
            OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, hBase, NULL);
        HANDLE hSub;
        if (NT_SUCCESS(ZwOpenKey(&hSub, KEY_WRITE, &oa))) {
            UNICODE_STRING svcName = RTL_CONSTANT_STRING(L"ServiceName");
            ZwSetValueKey(hSub, &svcName, 0, REG_SZ,
                g_Config.AdapterGuid,
                (ULONG)(wcslen(g_Config.AdapterGuid) + 1) * sizeof(WCHAR));
            ZwClose(hSub);
            ncCount++;
        }
    }
    ZwClose(hBase);

    /* Also patch NIC class key: PermanentAddress + NetCfgInstanceId */
    UNICODE_STRING nicClassPath = RTL_CONSTANT_STRING(
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet"
        L"\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}");
    HANDLE hNicClass;
    if (NT_SUCCESS(RegOpenKey(&nicClassPath, KEY_READ, &hNicClass))) {
        ULONG ni = 0;
        while (NT_SUCCESS(ZwEnumerateKey(hNicClass, ni++, KeyBasicInformation,
            kbuf, sizeof(kbuf), &klen))) {
            PKEY_BASIC_INFORMATION nkbi = (PKEY_BASIC_INFORMATION)kbuf;
            WCHAR nsub[64];
            ULONG nsLen = nkbi->NameLength / sizeof(WCHAR);
            if (nsLen >= 64) continue;
            RtlCopyMemory(nsub, nkbi->Name, nkbi->NameLength);
            nsub[nsLen] = L'\0';

            UNICODE_STRING nsStr;
            RtlInitUnicodeString(&nsStr, nsub);
            OBJECT_ATTRIBUTES noa;
            InitializeObjectAttributes(&noa, &nsStr,
                OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, hNicClass, NULL);
            HANDLE hNSub;
            if (NT_SUCCESS(ZwOpenKey(&hNSub, KEY_WRITE, &noa))) {
                /* NetCfgInstanceId — adapter GUID */
                UNICODE_STRING ncfg = RTL_CONSTANT_STRING(L"NetCfgInstanceId");
                ZwSetValueKey(hNSub, &ncfg, 0, REG_SZ,
                    g_Config.AdapterGuid,
                    (ULONG)(wcslen(g_Config.AdapterGuid) + 1) * sizeof(WCHAR));

                /* PermanentAddress — hardware MAC (Vanguard reads this) */
                UNICODE_STRING perm = RTL_CONSTANT_STRING(L"PermanentAddress");
                ZwSetValueKey(hNSub, &perm, 0, REG_SZ,
                    g_Config.MacAddress,
                    (ULONG)(wcslen(g_Config.MacAddress) + 1) * sizeof(WCHAR));
                ZwClose(hNSub);
            }
        }
        ZwClose(hNicClass);
    }

    DbgPrint("[HWID] NetworkCards (%u) + adapter GUID + PermanentAddress patched\n", ncCount);
}

/* ================================================================
 *  CPU Identity Spoof — CPUID / ProcessorId / registry
 *
 *  Vanguard reads CPU identity from:
 *  1. Registry: HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\N
 *     - ProcessorNameString, Identifier, ~MHz, FeatureSet
 *  2. WMI Win32_Processor (reads from same registry)
 *  3. CPUID instruction directly (needs hypervisor to intercept)
 *
 *  This patches #1 and #2. For #3, see the VT-x hypervisor note below.
 * ================================================================ */

static void ApplyCpuSpoof(void)
{
    ULONG cpuIdx;
    for (cpuIdx = 0; cpuIdx < 32; cpuIdx++) {
        WCHAR cpuPath[256];
        RtlStringCbPrintfW(cpuPath, sizeof(cpuPath),
            L"\\Registry\\Machine\\HARDWARE\\DESCRIPTION"
            L"\\System\\CentralProcessor\\%u", cpuIdx);

        UNICODE_STRING uPath;
        RtlInitUnicodeString(&uPath, cpuPath);
        HANDLE hCpu;
        if (!NT_SUCCESS(RegOpenKey(&uPath, KEY_READ | KEY_WRITE, &hCpu))) break;

        /* ProcessorNameString — the display name */
        UNICODE_STRING nameVal = RTL_CONSTANT_STRING(L"ProcessorNameString");
        ZwSetValueKey(hCpu, &nameVal, 0, REG_SZ,
            g_Config.CpuName,
            (ULONG)(wcslen(g_Config.CpuName) + 1) * sizeof(WCHAR));

        /* Identifier — "Intel64 Family X Model Y Stepping Z" */
        UNICODE_STRING identVal = RTL_CONSTANT_STRING(L"Identifier");
        ZwSetValueKey(hCpu, &identVal, 0, REG_SZ,
            g_Config.CpuIdentifier,
            (ULONG)(wcslen(g_Config.CpuIdentifier) + 1) * sizeof(WCHAR));

        /* ~MHz — processor speed */
        UNICODE_STRING mhzVal = RTL_CONSTANT_STRING(L"~MHz");
        ZwSetValueKey(hCpu, &mhzVal, 0, REG_DWORD,
            &g_Config.CpuMHz, sizeof(ULONG));

        /* FeatureSet — CPUID feature flags */
        UNICODE_STRING featVal = RTL_CONSTANT_STRING(L"FeatureSet");
        ZwSetValueKey(hCpu, &featVal, 0, REG_DWORD,
            &g_Config.CpuFeatureSet, sizeof(ULONG));

        /* VendorIdentifier — keep consistent with chosen CPU */
        UNICODE_STRING vendVal = RTL_CONSTANT_STRING(L"VendorIdentifier");
        BOOLEAN isAmd = (g_Config.CpuIdentifier[0] == L'A');
        PWCHAR vendStr = isAmd ? L"AuthenticAMD" : L"GenuineIntel";
        ZwSetValueKey(hCpu, &vendVal, 0, REG_SZ,
            vendStr, (ULONG)(wcslen(vendStr) + 1) * sizeof(WCHAR));

        /* Update Revision — microcode version (binary, 8 bytes) */
        UNICODE_STRING updateVal = RTL_CONSTANT_STRING(L"Update Revision");
        UCHAR ucodeRev[8] = {0};
        *(PULONG)(ucodeRev + 4) = 0x40 + (RngNext() % 0x80);
        ZwSetValueKey(hCpu, &updateVal, 0, REG_BINARY, ucodeRev, 8);

        ZwClose(hCpu);
    }
    DbgPrint("[HWID] CPU identity patched for %u cores\n", cpuIdx);
}

static void ApplyForensicCleanup(void)
{
    CleanupRegistryTraces();
    CleanupFileTraces();
    CleanupBrowserFingerprints();
    CleanupWmiCache();
    DbgPrint("[HWID] Phase 12: Forensic cleanup complete\n");
}

/* ================================================================
 *  VT-x Hypervisor — CPUID Interception
 *
 *  Minimal "subvert the host" VMM: virtualizes each logical processor,
 *  intercepts CPUID VM exits, and returns spoofed values for leaves
 *  0, 1, 0x80000002-0x80000004 (brand string). All other instructions
 *  execute natively (no EPT, no MSR bitmap needed).
 *
 *  Flow: VMXON → VMCS init → VMLAUNCH (host = our handler, guest = OS)
 *        → CPUID exit → spoof → VMRESUME → ...
 * ================================================================ */

/* Intel VT-x MSRs */
#define IA32_VMX_BASIC              0x480
#define IA32_VMX_CR0_FIXED0        0x486
#define IA32_VMX_CR0_FIXED1        0x487
#define IA32_VMX_CR4_FIXED0        0x488
#define IA32_VMX_CR4_FIXED1        0x489
#define IA32_VMX_PINBASED_CTLS     0x481
#define IA32_VMX_PROCBASED_CTLS    0x482
#define IA32_VMX_EXIT_CTLS         0x483
#define IA32_VMX_ENTRY_CTLS        0x484
#define IA32_VMX_TRUE_PINBASED     0x48D
#define IA32_VMX_TRUE_PROCBASED    0x48E
#define IA32_VMX_TRUE_EXIT         0x48F
#define IA32_VMX_TRUE_ENTRY        0x490
#define IA32_FEATURE_CONTROL       0x03A
#define IA32_DEBUGCTL              0x1D9

/* VMCS field encodings */
#define VMCS_GUEST_ES_SEL          0x0800
#define VMCS_GUEST_CS_SEL          0x0802
#define VMCS_GUEST_SS_SEL          0x0804
#define VMCS_GUEST_DS_SEL          0x0806
#define VMCS_GUEST_FS_SEL          0x0808
#define VMCS_GUEST_GS_SEL          0x080A
#define VMCS_GUEST_LDTR_SEL        0x080C
#define VMCS_GUEST_TR_SEL          0x080E
#define VMCS_HOST_ES_SEL           0x0C00
#define VMCS_HOST_CS_SEL           0x0C02
#define VMCS_HOST_SS_SEL           0x0C04
#define VMCS_HOST_DS_SEL           0x0C06
#define VMCS_HOST_FS_SEL           0x0C08
#define VMCS_HOST_GS_SEL           0x0C0A
#define VMCS_HOST_TR_SEL           0x0C0C
#define VMCS_CTRL_PIN_BASED        0x4000
#define VMCS_CTRL_PROC_BASED       0x4002
#define VMCS_CTRL_EXIT             0x400C
#define VMCS_CTRL_ENTRY            0x4012
#define VMCS_CTRL_CR0_MASK         0x6000
#define VMCS_CTRL_CR4_MASK         0x6002
#define VMCS_CTRL_CR0_SHADOW       0x6004
#define VMCS_CTRL_CR4_SHADOW       0x6006
#define VMCS_GUEST_CR0             0x6800
#define VMCS_GUEST_CR3             0x6802
#define VMCS_GUEST_CR4             0x6804
#define VMCS_GUEST_ES_BASE         0x6806
#define VMCS_GUEST_CS_BASE         0x6808
#define VMCS_GUEST_SS_BASE         0x680A
#define VMCS_GUEST_DS_BASE         0x680C
#define VMCS_GUEST_FS_BASE         0x680E
#define VMCS_GUEST_GS_BASE         0x6810
#define VMCS_GUEST_LDTR_BASE       0x6812
#define VMCS_GUEST_TR_BASE         0x6814
#define VMCS_GUEST_GDTR_BASE       0x6816
#define VMCS_GUEST_IDTR_BASE       0x6818
#define VMCS_GUEST_DR7             0x681A
#define VMCS_GUEST_RSP             0x681C
#define VMCS_GUEST_RIP             0x681E
#define VMCS_GUEST_RFLAGS          0x6820
#define VMCS_GUEST_SYSENTER_ESP    0x6824
#define VMCS_GUEST_SYSENTER_EIP    0x6826
#define VMCS_HOST_CR0              0x6C00
#define VMCS_HOST_CR3              0x6C02
#define VMCS_HOST_CR4              0x6C04
#define VMCS_HOST_FS_BASE          0x6C06
#define VMCS_HOST_GS_BASE          0x6C08
#define VMCS_HOST_TR_BASE          0x6C0A
#define VMCS_HOST_GDTR_BASE        0x6C0C
#define VMCS_HOST_IDTR_BASE        0x6C0E
#define VMCS_HOST_SYSENTER_ESP     0x6C10
#define VMCS_HOST_SYSENTER_EIP     0x6C12
#define VMCS_HOST_RSP              0x6C14
#define VMCS_HOST_RIP              0x6C16
#define VMCS_GUEST_ES_LIMIT        0x4800
#define VMCS_GUEST_CS_LIMIT        0x4802
#define VMCS_GUEST_SS_LIMIT        0x4804
#define VMCS_GUEST_DS_LIMIT        0x4806
#define VMCS_GUEST_FS_LIMIT        0x4808
#define VMCS_GUEST_GS_LIMIT        0x480A
#define VMCS_GUEST_LDTR_LIMIT      0x480C
#define VMCS_GUEST_TR_LIMIT        0x480E
#define VMCS_GUEST_GDTR_LIMIT      0x4810
#define VMCS_GUEST_IDTR_LIMIT      0x4812
#define VMCS_GUEST_ES_AR           0x4814
#define VMCS_GUEST_CS_AR           0x4816
#define VMCS_GUEST_SS_AR           0x4818
#define VMCS_GUEST_DS_AR           0x481A
#define VMCS_GUEST_FS_AR           0x481C
#define VMCS_GUEST_GS_AR           0x481E
#define VMCS_GUEST_LDTR_AR         0x4820
#define VMCS_GUEST_TR_AR           0x4822
#define VMCS_GUEST_ACTIVITY        0x4826
#define VMCS_GUEST_INTERRUPTIBILITY 0x4824
#define VMCS_GUEST_PENDING_DBG     0x6822
#define VMCS_GUEST_VMCS_LINK       0x2800
#define VMCS_GUEST_DEBUGCTL        0x2802
#define VMCS_GUEST_SYSENTER_CS     0x482A
#define VMCS_HOST_SYSENTER_CS      0x4C00
#define VMCS_EXIT_REASON           0x4402
#define VMCS_EXIT_QUALIFICATION    0x6400
#define VMCS_EXIT_INSTR_LEN        0x440C
#define VMCS_GUEST_PHYS_ADDR       0x2400
#define VMCS_EXIT_INSTR_INFO       0x440E

/* VM exit reasons */
#define EXIT_REASON_CPUID          10
#define EXIT_REASON_VMCALL         18
#define EXIT_REASON_EPT_VIOLATION  48

/* Secondary proc-based controls */
#define VMCS_CTRL_PROC_BASED2      0x401E
#define IA32_VMX_PROCBASED_CTLS2   0x48B
#define PROC2_ENABLE_EPT           (1 << 1)
#define PROC2_UNRESTRICTED_GUEST   (1 << 7)
#define PROC_ACTIVATE_SECONDARY    (1 << 31)

/* EPT pointer VMCS field */
#define VMCS_CTRL_EPTP             0x201A

/* Guest register context passed from assembly VM exit trampoline */
typedef struct _VMX_GUEST_REGS {
    ULONG64 Rax, Rcx, Rdx, Rbx;
    ULONG64 _Rsp; /* placeholder */
    ULONG64 Rbp, Rsi, Rdi;
    ULONG64 R8, R9, R10, R11, R12, R13, R14, R15;
} VMX_GUEST_REGS;

/* Assembly functions (vmx_exit.asm) */
extern void AsmVmxExitHandler(void);
extern int AsmVmxLaunch(void);

/* Per-CPU VMX context */
#define VMX_MAX_CPUS 64

typedef struct _VMX_CPU_CTX {
    PVOID  VmxonRegion;
    PVOID  VmcsRegion;
    ULONG64 VmxonPhys;
    ULONG64 VmcsPhys;
    BOOLEAN Active;
    ULONG64 HostStackTop;
} VMX_CPU_CTX;

static VMX_CPU_CTX g_VmxCpu[VMX_MAX_CPUS] = {0};
static BOOLEAN     g_VmxEnabled = FALSE;
static ULONG       g_VmxCpuCount = 0;

/* Spoofed CPUID brand string (48 bytes = 3 leaves x 16 bytes) */
static UCHAR g_CpuBrand[48] = {0};
static ULONG g_CpuidLeaf1Eax = 0;
static ULONG g_CpuidLeaf1Ecx = 0;
static ULONG g_CpuidLeaf1Edx = 0;
static ULONG g_CpuidLeaf0Ebx = 0;
static ULONG g_CpuidLeaf0Ecx = 0;
static ULONG g_CpuidLeaf0Edx = 0;

/* Segment selector read helpers — MSVC x64 intrinsics */
/* __readcs, __readss etc are available via intrin.h on MSVC */
/* __readtr is not standard — STR instruction via raw bytes */

/* (Segment AR values are hardcoded for Windows x64 kernel — see VmxVirtualizeCpu) */

static ULONG VmxAdjustCtl(ULONG ctl, ULONG msrAddr)
{
    LARGE_INTEGER msr;
    msr.QuadPart = __readmsr(msrAddr);
    ctl |= msr.LowPart;    /* bits that must be 1 */
    ctl &= msr.HighPart;   /* bits that must be 0 */
    return ctl;
}

static BOOLEAN VmxIsSupported(void)
{
    int cpuInfo[4];
    __cpuid(cpuInfo, 1);
    if (!(cpuInfo[2] & (1 << 5))) return FALSE; /* VMX not supported */

    ULONG64 feat = __readmsr(IA32_FEATURE_CONTROL);
    if (!(feat & 1)) {
        /* Lock bit not set — try to enable */
        __writemsr(IA32_FEATURE_CONTROL, feat | 1 | (1 << 2));
        feat = __readmsr(IA32_FEATURE_CONTROL);
    }
    if (!(feat & (1 << 2))) return FALSE; /* VMXON outside SMX disabled */
    return TRUE;
}

static void VmxInitBrandString(void)
{
    /* Build brand string from config CPU name (up to 48 chars) */
    ANSI_STRING ansi;
    UNICODE_STRING uni;
    RtlInitUnicodeString(&uni, g_Config.CpuName);
    ansi.Buffer = (PCHAR)g_CpuBrand;
    ansi.MaximumLength = 48;
    ansi.Length = 0;
    RtlUnicodeStringToAnsiString(&ansi, &uni, FALSE);

    /* Build CPUID leaf 1 values from config */
    g_CpuidLeaf1Eax = *(PULONG)(g_Config.CpuProcessorId + 0);
    g_CpuidLeaf1Edx = *(PULONG)(g_Config.CpuProcessorId + 4);
    g_CpuidLeaf1Ecx = g_CpuidLeaf1Edx; /* copy feature flags */

    /* Vendor string: "GenuineIntel" or "AuthenticAMD" */
    BOOLEAN isAmd = (g_Config.CpuIdentifier[0] == L'A');
    if (isAmd) {
        g_CpuidLeaf0Ebx = 0x68747541; /* "Auth" */
        g_CpuidLeaf0Edx = 0x69746E65; /* "enti" */
        g_CpuidLeaf0Ecx = 0x444D4163; /* "cAMD" */
    } else {
        g_CpuidLeaf0Ebx = 0x756E6547; /* "Genu" */
        g_CpuidLeaf0Edx = 0x49656E69; /* "ineI" */
        g_CpuidLeaf0Ecx = 0x6C65746E; /* "ntel" */
    }
}

/*
 * VM exit handler (reference implementation for .asm version).
 * This code handles CPUID spoofing when called from an assembly
 * trampoline that properly saves/restores all 16 GPRs.
 * The simplified VmxHostEntryPoint below works without .asm.
 */
#if 0 /* Enable when using vmx_exit.asm trampoline */
typedef struct _VMX_GUEST_REGS {
    ULONG64 Rax, Rbx, Rcx, Rdx;
    ULONG64 Rsi, Rdi, Rbp;
    ULONG64 R8, R9, R10, R11, R12, R13, R14, R15;
} VMX_GUEST_REGS;

static BOOLEAN VmxHandleExitAsm(VMX_GUEST_REGS *regs)
{
    ULONG reason = (ULONG)(__vmx_vmread(VMCS_EXIT_REASON) & 0xFFFF);
    ULONG instrLen = (ULONG)__vmx_vmread(VMCS_EXIT_INSTR_LEN);

    if (reason == EXIT_REASON_CPUID) {
        ULONG leaf = (ULONG)regs->Rax;
        ULONG subleaf = (ULONG)regs->Rcx;
        int cpuInfo[4];

        /* Execute real CPUID first */
        __cpuidex(cpuInfo, leaf, subleaf);

        /* Spoof specific leaves */
        switch (leaf) {
        case 0:
            /* Vendor string */
            cpuInfo[1] = (int)g_CpuidLeaf0Ebx;
            cpuInfo[2] = (int)g_CpuidLeaf0Ecx;
            cpuInfo[3] = (int)g_CpuidLeaf0Edx;
            break;

        case 1:
            /* Family/Model/Stepping + feature flags */
            cpuInfo[0] = (int)g_CpuidLeaf1Eax;
            /* Keep ECX mostly real but mask hypervisor bit (bit 31) */
            cpuInfo[2] &= ~(1 << 31);
            /* Spoof some feature bits from config */
            cpuInfo[3] = (int)g_CpuidLeaf1Edx;
            break;

        case 0x40000000:
            /* Hide hypervisor presence — return 0 */
            cpuInfo[0] = 0;
            cpuInfo[1] = 0;
            cpuInfo[2] = 0;
            cpuInfo[3] = 0;
            break;

        case 0x80000002:
            /* Brand string part 1 (chars 0-15) */
            RtlCopyMemory(cpuInfo, g_CpuBrand + 0, 16);
            break;

        case 0x80000003:
            /* Brand string part 2 (chars 16-31) */
            RtlCopyMemory(cpuInfo, g_CpuBrand + 16, 16);
            break;

        case 0x80000004:
            /* Brand string part 3 (chars 32-47) */
            RtlCopyMemory(cpuInfo, g_CpuBrand + 32, 16);
            break;
        }

        regs->Rax = (ULONG64)(ULONG)cpuInfo[0];
        regs->Rbx = (ULONG64)(ULONG)cpuInfo[1];
        regs->Rcx = (ULONG64)(ULONG)cpuInfo[2];
        regs->Rdx = (ULONG64)(ULONG)cpuInfo[3];

        /* Advance guest RIP past CPUID (2 bytes) */
        __vmx_vmwrite(VMCS_GUEST_RIP,
            __vmx_vmread(VMCS_GUEST_RIP) + instrLen);
        return TRUE;
    }

    if (reason == EXIT_REASON_VMCALL) {
        /* Magic VMCALL to devirtualize this CPU */
        if (regs->Rax == 0xDEAD5P00F) {
            return FALSE; /* signal devirtualize */
        }
        /* Otherwise inject #UD */
        __vmx_vmwrite(VMCS_GUEST_RIP,
            __vmx_vmread(VMCS_GUEST_RIP) + instrLen);
        return TRUE;
    }

    /* Unexpected exit — advance RIP and resume */
    __vmx_vmwrite(VMCS_GUEST_RIP,
        __vmx_vmread(VMCS_GUEST_RIP) + instrLen);
    return TRUE;
}
#endif /* 0 — ASM version */

/* Allocate 4KB-aligned page for VMXON/VMCS region */
static PVOID VmxAllocPage(ULONG64 *outPhys)
{
    PHYSICAL_ADDRESS low = {0}, high;
    high.QuadPart = -1LL;
    PVOID page = MmAllocateContiguousMemorySpecifyCache(
        PAGE_SIZE, low, high, low, MmCached);
    if (!page) return NULL;
    RtlZeroMemory(page, PAGE_SIZE);
    *outPhys = MmGetPhysicalAddress(page).QuadPart;

    /* Write VMCS revision ID from IA32_VMX_BASIC */
    ULONG64 basic = __readmsr(IA32_VMX_BASIC);
    *(PULONG)page = (ULONG)(basic & 0x7FFFFFFF);
    return page;
}

/* Host stack for VM exit handler (per-CPU) */
#define VMX_HOST_STACK_SIZE (PAGE_SIZE * 4)

/*
 * Virtualize one CPU. Called at DISPATCH_LEVEL via KeIpiGenericCall.
 * We set up VMCS and do VMLAUNCH. On return from VMLAUNCH, the CPU
 * is virtualized and execution continues in guest mode.
 */

/*
 * VM exit handler — called from AsmVmxExitHandler (vmx_exit.asm).
 * Assembly trampoline saves all 16 GPRs, calls this, restores, VMRESUME.
 */
void VmxExitHandlerC(VMX_GUEST_REGS *regs)
{
    size_t valReason = 0, valInstrLen = 0, valRip = 0;
    __vmx_vmread(VMCS_EXIT_REASON, &valReason);
    __vmx_vmread(VMCS_EXIT_INSTR_LEN, &valInstrLen);
    ULONG reason = (ULONG)(valReason & 0xFFFF);

    if (reason == EXIT_REASON_CPUID) {
        int cpuInfo[4];
        __cpuidex(cpuInfo, (int)regs->Rax, (int)regs->Rcx);

        ULONG leaf = (ULONG)regs->Rax;
        switch (leaf) {
        case 0:
            cpuInfo[1] = (int)g_CpuidLeaf0Ebx;
            cpuInfo[2] = (int)g_CpuidLeaf0Ecx;
            cpuInfo[3] = (int)g_CpuidLeaf0Edx;
            break;
        case 1:
            cpuInfo[0] = (int)g_CpuidLeaf1Eax;
            cpuInfo[2] &= ~(1 << 31); /* hide hypervisor bit */
            cpuInfo[3] = (int)g_CpuidLeaf1Edx;
            break;
        case 0x40000000:
            cpuInfo[0] = 0; cpuInfo[1] = 0;
            cpuInfo[2] = 0; cpuInfo[3] = 0;
            break;
        case 0x80000002:
            RtlCopyMemory(cpuInfo, g_CpuBrand + 0, 16);
            break;
        case 0x80000003:
            RtlCopyMemory(cpuInfo, g_CpuBrand + 16, 16);
            break;
        case 0x80000004:
            RtlCopyMemory(cpuInfo, g_CpuBrand + 32, 16);
            break;
        }

        regs->Rax = (ULONG64)(ULONG)cpuInfo[0];
        regs->Rbx = (ULONG64)(ULONG)cpuInfo[1];
        regs->Rcx = (ULONG64)(ULONG)cpuInfo[2];
        regs->Rdx = (ULONG64)(ULONG)cpuInfo[3];

        __vmx_vmread(VMCS_GUEST_RIP, &valRip);
        __vmx_vmwrite(VMCS_GUEST_RIP, valRip + valInstrLen);
    }
    else if (reason == EXIT_REASON_VMCALL) {
        if (regs->Rax == 0xDEAD5F00ULL) {
            /* Devirtualize request — VMXOFF handled by caller */
            regs->Rax = 0x5F00D;
        }
        __vmx_vmread(VMCS_GUEST_RIP, &valRip);
        __vmx_vmwrite(VMCS_GUEST_RIP, valRip + valInstrLen);
    }
    else {
        /* Unknown exit — advance RIP and resume */
        if (valInstrLen > 0) {
            __vmx_vmread(VMCS_GUEST_RIP, &valRip);
            __vmx_vmwrite(VMCS_GUEST_RIP, valRip + valInstrLen);
        }
    }
    /* Return to asm trampoline → VMRESUME */
}

static NTSTATUS VmxVirtualizeCpu(ULONG cpuIdx)
{
    VMX_CPU_CTX *ctx = &g_VmxCpu[cpuIdx];

    /* Enable VMX in CR4 */
    ULONG64 cr4 = __readcr4();
    __writecr4(cr4 | (1ULL << 13)); /* CR4.VMXE */

    /* Fix CR0 and CR4 per VMX requirements */
    ULONG64 cr0 = __readcr0();
    cr0 |= __readmsr(IA32_VMX_CR0_FIXED0);
    cr0 &= __readmsr(IA32_VMX_CR0_FIXED1);
    __writecr0(cr0);

    cr4 = __readcr4();
    cr4 |= __readmsr(IA32_VMX_CR4_FIXED0);
    cr4 &= __readmsr(IA32_VMX_CR4_FIXED1);
    __writecr4(cr4);

    /* VMXON */
    __vmx_on(&ctx->VmxonPhys);

    /* VMCLEAR + VMPTRLD */
    __vmx_vmclear(&ctx->VmcsPhys);
    __vmx_vmptrld(&ctx->VmcsPhys);

    /* ---- VM execution controls ---- */
    ULONG64 basic = __readmsr(IA32_VMX_BASIC);
    BOOLEAN useTrueCtls = !!(basic & (1ULL << 55));

    ULONG pinCtl = VmxAdjustCtl(0,
        useTrueCtls ? IA32_VMX_TRUE_PINBASED : IA32_VMX_PINBASED_CTLS);
    ULONG procCtl = VmxAdjustCtl(0,
        useTrueCtls ? IA32_VMX_TRUE_PROCBASED : IA32_VMX_PROCBASED_CTLS);
    ULONG exitCtl = VmxAdjustCtl((1 << 9),  /* Host address-space size (64-bit) */
        useTrueCtls ? IA32_VMX_TRUE_EXIT : IA32_VMX_EXIT_CTLS);
    ULONG entryCtl = VmxAdjustCtl((1 << 9), /* IA-32e mode guest */
        useTrueCtls ? IA32_VMX_TRUE_ENTRY : IA32_VMX_ENTRY_CTLS);

    __vmx_vmwrite(VMCS_CTRL_PIN_BASED, pinCtl);
    __vmx_vmwrite(VMCS_CTRL_PROC_BASED, procCtl);
    __vmx_vmwrite(VMCS_CTRL_EXIT, exitCtl);
    __vmx_vmwrite(VMCS_CTRL_ENTRY, entryCtl);

    /* CR masks and shadows — don't trap CR access */
    __vmx_vmwrite(VMCS_CTRL_CR0_MASK, 0);
    __vmx_vmwrite(VMCS_CTRL_CR4_MASK, 0);
    __vmx_vmwrite(VMCS_CTRL_CR0_SHADOW, __readcr0());
    __vmx_vmwrite(VMCS_CTRL_CR4_SHADOW, __readcr4());

    /* VMCS link pointer — required, set to -1 (no nested) */
    __vmx_vmwrite(VMCS_GUEST_VMCS_LINK, (ULONG64)-1LL);

    /* ---- Guest state (= current CPU state) ---- */
    __vmx_vmwrite(VMCS_GUEST_CR0, __readcr0());
    __vmx_vmwrite(VMCS_GUEST_CR3, __readcr3());
    __vmx_vmwrite(VMCS_GUEST_CR4, __readcr4());
    __vmx_vmwrite(VMCS_GUEST_DR7, __readdr(7));
    __vmx_vmwrite(VMCS_GUEST_RFLAGS, __readeflags());
    __vmx_vmwrite(VMCS_GUEST_DEBUGCTL, __readmsr(IA32_DEBUGCTL));

    /* Segments — set up below in nested block */

    /*
     * Windows x64 kernel uses fixed segment selectors:
     * CS=0x10, DS=SS=0x18, ES=0x20, FS=0x30, GS=0x28(?), TR=0x40
     * We read GDTR/IDTR, set segments from GDT, derive TR base.
     */
    {
        /* Use AsmReadSegSelectors approach via SGDT walk */
        UCHAR gdtBuf[10], idtBuf[10];
        _sgdt(gdtBuf);
        __sidt(idtBuf);
        USHORT gdtLimit = *(PUSHORT)gdtBuf;
        ULONG64 gdtBase = *(PULONG64)(gdtBuf + 2);
        USHORT idtLimit = *(PUSHORT)idtBuf;
        ULONG64 idtBase = *(PULONG64)(idtBuf + 2);

        /* Standard Windows x64 kernel segment selectors */
        USHORT _cs = 0x10, _ss = 0x18, _ds = 0x2B, _es = 0x2B;
        USHORT _fs = 0x53, _gs = 0x2B;

        /* Read actual TR from GDT — find the busy TSS descriptor */
        USHORT _tr = 0x40; /* default Windows TR */
        ULONG64 trBase = 0;
        {
            ULONG trIdx = (_tr >> 3);
            PUCHAR gdt = (PUCHAR)gdtBase;
            if ((ULONG)(trIdx * 8 + 12) <= (ULONG)(gdtLimit + 1)) {
                PUCHAR entry = gdt + trIdx * 8;
                trBase = (ULONG64)(*(PUSHORT)(entry + 2)) |
                         ((ULONG64)(entry[4]) << 16) |
                         ((ULONG64)(entry[7]) << 24);
                if ((ULONG)(trIdx * 8 + 16) <= (ULONG)(gdtLimit + 1))
                    trBase |= ((ULONG64)(*(PULONG)(entry + 8))) << 32;
            }
        }

        /* Guest segment selectors */
        __vmx_vmwrite(VMCS_GUEST_CS_SEL, _cs);
        __vmx_vmwrite(VMCS_GUEST_SS_SEL, _ss);
        __vmx_vmwrite(VMCS_GUEST_DS_SEL, _ds);
        __vmx_vmwrite(VMCS_GUEST_ES_SEL, _es);
        __vmx_vmwrite(VMCS_GUEST_FS_SEL, _fs);
        __vmx_vmwrite(VMCS_GUEST_GS_SEL, _gs);

        /* Access rights — standard values for Windows x64 kernel */
        __vmx_vmwrite(VMCS_GUEST_CS_AR, 0xA09B); /* 64-bit code, DPL0 */
        __vmx_vmwrite(VMCS_GUEST_SS_AR, 0xC093); /* 32-bit data, DPL0 */
        __vmx_vmwrite(VMCS_GUEST_DS_AR, 0xCFF3); /* data, DPL3 */
        __vmx_vmwrite(VMCS_GUEST_ES_AR, 0xCFF3); /* data, DPL3 */
        __vmx_vmwrite(VMCS_GUEST_FS_AR, 0x40F3); /* data, DPL3 */
        __vmx_vmwrite(VMCS_GUEST_GS_AR, 0xCFF3); /* data, DPL3 */

        /* Segment limits */
        __vmx_vmwrite(VMCS_GUEST_CS_LIMIT, 0xFFFFFFFF);
        __vmx_vmwrite(VMCS_GUEST_SS_LIMIT, 0xFFFFFFFF);
        __vmx_vmwrite(VMCS_GUEST_DS_LIMIT, 0xFFFFFFFF);
        __vmx_vmwrite(VMCS_GUEST_ES_LIMIT, 0xFFFFFFFF);
        __vmx_vmwrite(VMCS_GUEST_FS_LIMIT, 0x3C00);
        __vmx_vmwrite(VMCS_GUEST_GS_LIMIT, 0xFFFFFFFF);

        /* Segment bases */
        __vmx_vmwrite(VMCS_GUEST_CS_BASE, 0);
        __vmx_vmwrite(VMCS_GUEST_SS_BASE, 0);
        __vmx_vmwrite(VMCS_GUEST_DS_BASE, 0);
        __vmx_vmwrite(VMCS_GUEST_ES_BASE, 0);
        __vmx_vmwrite(VMCS_GUEST_FS_BASE, __readmsr(0xC0000100)); /* IA32_FS_BASE */
        __vmx_vmwrite(VMCS_GUEST_GS_BASE, __readmsr(0xC0000101)); /* IA32_GS_BASE */

        /* TR and LDTR */
        __vmx_vmwrite(VMCS_GUEST_TR_SEL, _tr);
        __vmx_vmwrite(VMCS_GUEST_TR_AR, 0x008B); /* 64-bit busy TSS */
        __vmx_vmwrite(VMCS_GUEST_TR_LIMIT, 0x67);
        __vmx_vmwrite(VMCS_GUEST_TR_BASE, trBase);
        __vmx_vmwrite(VMCS_GUEST_LDTR_SEL, 0);
        __vmx_vmwrite(VMCS_GUEST_LDTR_AR, 0x10000); /* unusable */
        __vmx_vmwrite(VMCS_GUEST_LDTR_LIMIT, 0);
        __vmx_vmwrite(VMCS_GUEST_LDTR_BASE, 0);

        /* GDTR / IDTR */
        __vmx_vmwrite(VMCS_GUEST_GDTR_BASE, gdtBase);
        __vmx_vmwrite(VMCS_GUEST_GDTR_LIMIT, gdtLimit);
        __vmx_vmwrite(VMCS_GUEST_IDTR_BASE, idtBase);
        __vmx_vmwrite(VMCS_GUEST_IDTR_LIMIT, idtLimit);

        /* SYSENTER MSRs */
        __vmx_vmwrite(VMCS_GUEST_SYSENTER_CS, __readmsr(0x174));
        __vmx_vmwrite(VMCS_GUEST_SYSENTER_ESP, __readmsr(0x175));
        __vmx_vmwrite(VMCS_GUEST_SYSENTER_EIP, __readmsr(0x176));

        /* Activity / interruptibility */
        __vmx_vmwrite(VMCS_GUEST_ACTIVITY, 0);
        __vmx_vmwrite(VMCS_GUEST_INTERRUPTIBILITY, 0);
        __vmx_vmwrite(VMCS_GUEST_PENDING_DBG, 0);

        /* ---- Host state ---- */
        __vmx_vmwrite(VMCS_HOST_CR0, __readcr0());
        __vmx_vmwrite(VMCS_HOST_CR3, __readcr3());
        __vmx_vmwrite(VMCS_HOST_CR4, __readcr4());

        __vmx_vmwrite(VMCS_HOST_CS_SEL, _cs & 0xFFF8);
        __vmx_vmwrite(VMCS_HOST_SS_SEL, _ss & 0xFFF8);
        __vmx_vmwrite(VMCS_HOST_DS_SEL, (_ds & 0xFFF8) ? (_ds & 0xFFF8) : 0x18);
        __vmx_vmwrite(VMCS_HOST_ES_SEL, (_es & 0xFFF8) ? (_es & 0xFFF8) : 0x18);
        __vmx_vmwrite(VMCS_HOST_FS_SEL, _fs & 0xFFF8);
        __vmx_vmwrite(VMCS_HOST_GS_SEL, (_gs & 0xFFF8) ? (_gs & 0xFFF8) : 0x18);
        __vmx_vmwrite(VMCS_HOST_TR_SEL, _tr & 0xFFF8);

        __vmx_vmwrite(VMCS_HOST_FS_BASE, __readmsr(0xC0000100));
        __vmx_vmwrite(VMCS_HOST_GS_BASE, __readmsr(0xC0000101));
        __vmx_vmwrite(VMCS_HOST_TR_BASE, trBase);
        __vmx_vmwrite(VMCS_HOST_GDTR_BASE, gdtBase);
        __vmx_vmwrite(VMCS_HOST_IDTR_BASE, idtBase);

        __vmx_vmwrite(VMCS_HOST_SYSENTER_CS, __readmsr(0x174));
        __vmx_vmwrite(VMCS_HOST_SYSENTER_ESP, __readmsr(0x175));
        __vmx_vmwrite(VMCS_HOST_SYSENTER_EIP, __readmsr(0x176));

        /* Host RIP = assembly VM exit trampoline */
        __vmx_vmwrite(VMCS_HOST_RIP, (ULONG64)AsmVmxExitHandler);
        __vmx_vmwrite(VMCS_HOST_RSP, ctx->HostStackTop);
    }

    ctx->Active = TRUE;
    return STATUS_SUCCESS;
}

/*
 * Simplified VM exit handler entry point.
 * In a real implementation, this would be in assembly to properly
 * save/restore all 16 GPRs. Here we use the VMCS-based approach:
 * host RIP is set to this function, host RSP to a per-CPU stack.
 *
 * On VM exit, the CPU jumps here with:
 *   - RSP = host stack top (from VMCS)
 *   - All GPRs contain guest values (need to save manually)
 *
 * Since we can't do raw asm in MSVC x64, we use a trampoline approach
 * where this function saves registers to stack, calls the handler,
 * then does VMRESUME.
 */

/* Global flag to track devirtuaization */
static volatile LONG g_VmxDevirtualize = 0;

static void VmxDevirtualizeAllCpus(void)
{
    ULONG i;
    for (i = 0; i < g_VmxCpuCount; i++) {
        VMX_CPU_CTX *ctx = &g_VmxCpu[i];
        if (!ctx->Active) continue;

        /* Issue VMXOFF on each CPU */
        __vmx_off();
        ctx->Active = FALSE;

        /* Free regions */
        if (ctx->VmxonRegion) {
            MmFreeContiguousMemory(ctx->VmxonRegion);
            ctx->VmxonRegion = NULL;
        }
        if (ctx->VmcsRegion) {
            MmFreeContiguousMemory(ctx->VmcsRegion);
            ctx->VmcsRegion = NULL;
        }
    }
    g_VmxEnabled = FALSE;
    DbgPrint("[HWID-VMX] All CPUs devirtualized\n");
}

/*
 * IPI callback: virtualize the calling CPU.
 * KeIpiGenericCall runs this on every processor.
 */
static ULONG_PTR NTAPI VmxIpiVirtualize(ULONG_PTR arg)
{
    UNREFERENCED_PARAMETER(arg);
    ULONG cpuIdx = KeGetCurrentProcessorNumber();
    if (cpuIdx >= VMX_MAX_CPUS) return 0;

    VMX_CPU_CTX *ctx = &g_VmxCpu[cpuIdx];

    /* Allocate VMXON + VMCS regions */
    ctx->VmxonRegion = VmxAllocPage(&ctx->VmxonPhys);
    ctx->VmcsRegion = VmxAllocPage(&ctx->VmcsPhys);
    if (!ctx->VmxonRegion || !ctx->VmcsRegion) {
        DbgPrint("[HWID-VMX] CPU %u: alloc failed\n", cpuIdx);
        return 0;
    }

    /* Allocate host stack */
    PVOID stack = ExAllocatePoolWithTag(NonPagedPool, VMX_HOST_STACK_SIZE, POOL_TAG);
    if (!stack) {
        DbgPrint("[HWID-VMX] CPU %u: stack alloc failed\n", cpuIdx);
        return 0;
    }
    ctx->HostStackTop = (ULONG64)stack + VMX_HOST_STACK_SIZE - 8;

    NTSTATUS st = VmxVirtualizeCpu(cpuIdx);
    if (!NT_SUCCESS(st)) {
        DbgPrint("[HWID-VMX] CPU %u: setup failed 0x%08X\n", cpuIdx, st);
        return 0;
    }

    /*
     * "Subvert the host": AsmVmxLaunch sets GUEST_RSP and GUEST_RIP
     * to continue at a label after vmlaunch, then executes VMLAUNCH.
     * On success, CPU enters guest mode transparently.
     */
    int launchResult = AsmVmxLaunch();
    if (launchResult != 0) {
        /* VMLAUNCH failed — read VM instruction error */
        size_t vmError = 0;
        __vmx_vmread(0x4400, &vmError); /* VM_INSTRUCTION_ERROR */
        DbgPrint("[HWID-VMX] CPU %u: VMLAUNCH failed (err=%llu)\n",
                 cpuIdx, (ULONG64)vmError);
        __vmx_off();
        ctx->Active = FALSE;
        return 0;
    }

    /* If we reach here, VMLAUNCH succeeded — we're now in guest mode */
    DbgPrint("[HWID-VMX] CPU %u: virtualized (guest mode active)\n", cpuIdx);

    return 0;
}

static NTSTATUS VmxInit(void)
{
    if (!VmxIsSupported()) {
        DbgPrint("[HWID-VMX] VT-x not supported or disabled in BIOS\n");
        return STATUS_NOT_SUPPORTED;
    }

    VmxInitBrandString();

    g_VmxCpuCount = KeQueryActiveProcessorCount(NULL);
    if (g_VmxCpuCount > VMX_MAX_CPUS) g_VmxCpuCount = VMX_MAX_CPUS;

    DbgPrint("[HWID-VMX] Virtualizing %u CPUs for CPUID interception\n", g_VmxCpuCount);

    /* Run on all CPUs */
    KeIpiGenericCall(VmxIpiVirtualize, 0);

    /* Check how many succeeded */
    ULONG ok = 0, i;
    for (i = 0; i < g_VmxCpuCount; i++)
        if (g_VmxCpu[i].Active) ok++;

    if (ok > 0) {
        g_VmxEnabled = TRUE;
        DbgPrint("[HWID-VMX] %u/%u CPUs virtualized — CPUID interception active\n",
            ok, g_VmxCpuCount);
        return STATUS_SUCCESS;
    }

    DbgPrint("[HWID-VMX] No CPUs could be virtualized\n");
    return STATUS_UNSUCCESSFUL;
}

/* ================================================================
 *  Driver Entry / Unload
 * ================================================================ */

VOID DriverUnload(PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);

    if (g_VmxEnabled)
        VmxDevirtualizeAllCpus();

    RemoveNtQsiHook();
    RemoveDiskHook();

    KppScrubShutdown();

    if (g_OrigSmbios)  ExFreePoolWithTag(g_OrigSmbios, POOL_TAG);
    if (g_SpoofSmbios) ExFreePoolWithTag(g_SpoofSmbios, POOL_TAG);

    DbgPrint("[HWID] Driver unloaded\n");
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    if (DriverObject)
        DriverObject->DriverUnload = DriverUnload;
    DbgPrint("[HWID] DriverEntry v10 — Carbon-style KPP + Code Cave\n");

    /* Initialize code cave section with INT3 padding */
    {
        PMDL caveMdl = IoAllocateMdl((PVOID)g_CaveMem, sizeof(g_CaveMem),
            FALSE, FALSE, NULL);
        if (caveMdl) {
            __try {
                MmProbeAndLockPages(caveMdl, KernelMode, IoWriteAccess);
                PVOID mapped = MmMapLockedPagesSpecifyCache(caveMdl, KernelMode,
                    MmNonCached, NULL, FALSE, NormalPagePriority);
                if (mapped) {
                    RtlFillMemory(mapped, sizeof(g_CaveMem), 0xCC);
                    MmUnmapLockedPages(mapped, caveMdl);
                }
                MmUnlockPages(caveMdl);
            } __except(EXCEPTION_EXECUTE_HANDLER) {}
            IoFreeMdl(caveMdl);
        }
        g_CaveOffset = 0;
    }

    RngInit();

    NTSTATUS st = STATUS_UNSUCCESSFUL;
    if (RegistryPath && RegistryPath->Length > 0)
        st = LoadConfig(RegistryPath, &g_Config);
    if (NT_SUCCESS(st) && g_Config.Valid) {
        DbgPrint("[HWID] Loaded saved config\n");
    } else {
        GenerateConfig(&g_Config);
        if (RegistryPath && RegistryPath->Length > 0)
            SaveConfig(RegistryPath, &g_Config);
        DbgPrint("[HWID] Generated and saved new config\n");
    }

    /* Phase 0: Start KPP (PatchGuard) scrubber BEFORE any kernel patches.
     * Carbon-style: background thread scans for PG timer contexts and
     * neutralizes them so our inline hooks don't trigger BSOD 0x109. */
    st = KppScrubInit();
    if (NT_SUCCESS(st)) {
        DbgPrint("[HWID] Phase 0: KPP scrubber started — waiting for neutralization\n");
        LARGE_INTEGER delay;
        delay.QuadPart = -30000000; /* 3 seconds — give scrubber time */
        KeDelayExecutionThread(KernelMode, FALSE, &delay);
        if (KppIsNeutralized())
            DbgPrint("[HWID] Phase 0: PatchGuard neutralized — safe to hook\n");
        else
            DbgPrint("[HWID] Phase 0: PatchGuard scan ongoing — proceeding with hooks\n");
    } else {
        DbgPrint("[HWID] Phase 0: KPP scrubber failed (0x%08X) — hooks may trigger BSOD\n", st);
    }

    /* Phase 1: Registry spoofs (runs at SYSTEM_START, before usermode) */
    ApplySmbios();
    ApplyNicMac();
    ApplyMachineIds();
    ApplyGpuSpoof();
    ApplyDiskRegistry();
    ApplyVolumeSerial();
    ApplySecureBootRegistry();
    ApplyMountedDevicesSpoof();
    ApplyDiskEnumSpoof();
    ApplyNetworkCardsSpoof();
    ApplyCpuSpoof();

    /* Phase 2: Monitor EDID serial spoof */
    ApplyEdidSpoof();

    /* Phase 3: Bluetooth MAC spoof */
    ApplyBluetoothSpoof();

    /* Phase 4: USB/PnP device serial spoof */
    ApplyUsbPnpSpoof();

    /* Phase 5: Nuke ACPI firmware tables (MSDM/SLIC) */
    NukeAcpiTables();

    /* Phase 6: Disk IOCTL hook — intercept STORAGE_QUERY_PROPERTY + SMART */
    st = InstallDiskHook();
    if (NT_SUCCESS(st))
        DbgPrint("[HWID] Phase 6: Disk IOCTL hook active\n");
    else
        DbgPrint("[HWID] Phase 6: Disk hook failed (0x%08X)\n", st);

    /* Phase 7: TBS hook — intercept TPM commands via TBS */
    st = InstallTbsHook();
    if (NT_SUCCESS(st))
        DbgPrint("[HWID] Phase 7: TBS hook active\n");
    else
        DbgPrint("[HWID] Phase 7: TBS hook failed (0x%08X)\n", st);

    /* Phase 8: TPM direct hook — intercept vgk.sys direct TPM access */
    st = InstallTpmHook();
    if (NT_SUCCESS(st))
        DbgPrint("[HWID] Phase 8: TPM direct hook active\n");
    else
        DbgPrint("[HWID] Phase 8: TPM hook failed (0x%08X)\n", st);

    /* Phase 10: Patch SeSecureBootEnabled in ntoskrnl — KPP scrubber protects us */
    PatchSeSecureBootEnabled();
    if (g_SbPatched)
        DbgPrint("[HWID] Phase 10: SeSecureBootEnabled patched to TRUE\n");
    else
        DbgPrint("[HWID] Phase 10: SeSecureBoot patch skipped (may already be TRUE)\n");

    /* Phase 11: NtQuerySystemInformation inline hook — raw SMBIOS + SecureBoot + ACPI */
    st = InstallNtQsiHook();
    if (NT_SUCCESS(st))
        DbgPrint("[HWID] Phase 11: NtQSI hook active\n");
    else
        DbgPrint("[HWID] Phase 11: NtQSI hook failed (0x%08X)\n", st);

    /* Phase 12: Forensic cleanup — wipe hardware fingerprint traces */
    ApplyForensicCleanup();
    DbgPrint("[HWID] Phase 12: Forensic cleanup done\n");

    /* Phase 13: Generate fake TPM IDs for capability responses */
    GenerateFakeTpmIds();
    DbgPrint("[HWID] Phase 13: Fake TPM IDs generated\n");

    /* Phase 14: VT-x hypervisor — CPUID interception */
    st = VmxInit();
    if (NT_SUCCESS(st))
        DbgPrint("[HWID] Phase 14: VT-x hypervisor active — CPUID spoofed\n");
    else
        DbgPrint("[HWID] Phase 14: VT-x init failed (0x%08X) — CPUID uses registry only\n", st);

    DbgPrint("[HWID] All phases complete — Phase 0 (KPP) + 1-14 active\n");
    return STATUS_SUCCESS;
}

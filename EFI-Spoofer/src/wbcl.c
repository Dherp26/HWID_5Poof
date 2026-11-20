#include "general.h"
#include "wbcl.h"
#include "runtime.h"

/* ================================================================
 *  ACPI structures
 * ================================================================ */

#pragma pack(push, 1)
typedef struct {
    CHAR8   Signature[8]; /* "RSD PTR " */
    UINT8   Checksum;
    CHAR8   OemId[6];
    UINT8   Revision;
    UINT32  RsdtAddress;
    UINT32  Length;
    UINT64  XsdtAddress;
    UINT8   ExtendedChecksum;
    UINT8   Reserved[3];
} RSDP_20;

typedef struct {
    CHAR8   Signature[4];
    UINT32  Length;
    UINT8   Revision;
    UINT8   Checksum;
    CHAR8   OemId[6];
    CHAR8   OemTableId[8];
    UINT32  OemRevision;
    UINT32  CreatorId;
    UINT32  CreatorRevision;
} ACPI_HDR;

/*
 * TPM2 ACPI table (TCG PC Client Platform spec).
 * Layout after the standard ACPI header (36 bytes):
 *   +0x00 (0x24): PlatformClass  (UINT16)
 *   +0x02 (0x26): Reserved       (UINT16)
 *   +0x04 (0x28): ControlArea    (UINT64)
 *   +0x0C (0x30): StartMethod    (UINT32)
 * Then Start-Method-specific parameters (0 or 12 bytes),
 * followed by:
 *   LAML (UINT32) — Log Area Minimum Length
 *   LASA (UINT64) — Log Area Start Address
 */
typedef struct {
    ACPI_HDR Hdr;
    UINT16  PlatformClass;
    UINT16  Reserved;
    UINT64  ControlArea;
    UINT32  StartMethod;
    /* variable-length params follow, then LAML + LASA */
} TPM2_TABLE;
#pragma pack(pop)

/* Start methods that have 12 bytes of platform-specific params */
static BOOLEAN HasCrbParams(UINT32 method)
{
    return (method >= 6 && method <= 8) || method == 12;
}

/* ================================================================
 *  GUIDs
 * ================================================================ */

static EFI_GUID Acpi20Guid = {
    0x8868E871, 0xE4F1, 0x11D3,
    {0xBC, 0x22, 0x00, 0x80, 0xC7, 0x3C, 0x88, 0x81}
};

/* TCG EFI Specification ID Event — used in Configuration Table */
static EFI_GUID Tcg2EventLogGuid = {
    0xB7799CB0, 0xECA2, 0x4943,
    {0x96, 0x67, 0x1F, 0xAE, 0x07, 0xB7, 0x47, 0xFA}
};

/* TCG2 Final Events Table GUID */
static EFI_GUID Tcg2FinalEventsGuid = {
    0x1E2ED096, 0x30E2, 0x4254,
    {0xBD, 0x89, 0x86, 0x3B, 0xBE, 0xF8, 0x0A, 0x39}
};

/* TCG2 Protocol GUID (same as in tpm.c) */
static EFI_GUID Tcg2ProtoGuid = {
    0x607f766c, 0x7455, 0x42be,
    {0x93, 0x0b, 0xe4, 0xd7, 0x6d, 0xb2, 0x72, 0x0f}
};

/* ================================================================
 *  Captured clean log
 * ================================================================ */

static VOID   *g_CleanLogBuf  = NULL;
static UINTN   g_CleanLogSize = 0;
static EFI_PHYSICAL_ADDRESS g_CleanLogPhys = 0;

/* ================================================================
 *  WbclCaptureFirmwareLog
 *
 *  Calls TCG2->GetEventLog to get the firmware event log location,
 *  then copies it into our own EfiRuntimeServicesData buffer.
 *  This buffer persists after ExitBootServices.
 * ================================================================ */

typedef struct _TCG2_PROTO TCG2_PROTO;
typedef EFI_STATUS (EFIAPI *TCG2_GET_EVENT_LOG_FN)(
    TCG2_PROTO *, UINT32,
    EFI_PHYSICAL_ADDRESS *, EFI_PHYSICAL_ADDRESS *, BOOLEAN *);

struct _TCG2_PROTO {
    VOID *GetCapability;
    TCG2_GET_EVENT_LOG_FN GetEventLog;
    /* rest omitted */
};

#define TCG2_FMT_2   0x00000002
#define TCG2_FMT_1_2 0x00000001

EFI_STATUS WbclCaptureFirmwareLog(void)
{
    TCG2_PROTO *tcg2 = NULL;
    EFI_STATUS st = BS->LocateProtocol(&Tcg2ProtoGuid, NULL, (VOID **)&tcg2);
    if (EFI_ERROR(st) || !tcg2) {
        Print(L"[WBCL] No TCG2 protocol\n");
        return EFI_NOT_FOUND;
    }

    EFI_PHYSICAL_ADDRESS logStart = 0, logLast = 0;
    BOOLEAN truncated = FALSE;

    /* Try TCG2 format first */
    st = tcg2->GetEventLog(tcg2, TCG2_FMT_2, &logStart, &logLast, &truncated);
    if (EFI_ERROR(st) || logStart == 0) {
        st = tcg2->GetEventLog(tcg2, TCG2_FMT_1_2, &logStart, &logLast, &truncated);
        if (EFI_ERROR(st) || logStart == 0) {
            Print(L"[WBCL] Cannot get event log: %r\n", st);
            return st;
        }
    }

    /*
     * Calculate log size: from logStart to logLast + last event size.
     * We don't parse the last event; instead capture a generous range.
     * Most firmware logs are under 16KB.
     */
    UINTN estimatedSize;
    if (logLast > logStart)
        estimatedSize = (UINTN)(logLast - logStart) + 512; /* 512 for last event */
    else
        estimatedSize = 0x4000; /* 16KB fallback */

    if (estimatedSize > 0x8000)
        estimatedSize = 0x8000; /* cap at 32KB */

    /* Allocate as EfiRuntimeServicesData so it persists after ExitBootServices */
    UINTN pages = (estimatedSize + 4095) / 4096;
    EFI_PHYSICAL_ADDRESS allocated = 0;
    st = BS->AllocatePages(AllocateAnyPages, EfiRuntimeServicesData, pages, &allocated);
    if (EFI_ERROR(st)) {
        Print(L"[WBCL] AllocatePages failed: %r\n", st);
        return st;
    }

    /* Zero and copy */
    UINT8 *dst = (UINT8 *)(UINTN)allocated;
    for (UINTN i = 0; i < pages * 4096; i++) dst[i] = 0;

    UINT8 *src = (UINT8 *)(UINTN)logStart;
    for (UINTN i = 0; i < estimatedSize; i++) dst[i] = src[i];

    g_CleanLogBuf  = dst;
    g_CleanLogSize = estimatedSize;
    g_CleanLogPhys = allocated;

    /* Store in runtime context for VA map conversion */
    gRtCtx.CleanLogBuf  = dst;
    gRtCtx.CleanLogSize = estimatedSize;
    gRtCtx.CleanLogPhys = allocated;

    Print(L"[WBCL] Captured clean log: 0x%lx -> 0x%lx (%d bytes)\n",
          logStart, allocated, estimatedSize);
    return EFI_SUCCESS;
}

/* ================================================================
 *  WbclHijackAcpiTpm2
 *
 *  Find RSDP → XSDT → TPM2 table, then overwrite LAML/LASA
 *  to point at our captured clean log buffer.
 * ================================================================ */

static UINT8 AcpiChecksum(UINT8 *buf, UINTN len)
{
    UINT8 sum = 0;
    for (UINTN i = 0; i < len; i++) sum += buf[i];
    return sum;
}

EFI_STATUS WbclHijackAcpiTpm2(void)
{
    if (!g_CleanLogBuf || g_CleanLogSize == 0) {
        Print(L"[WBCL] No captured log — skip ACPI hijack\n");
        return EFI_NOT_READY;
    }

    /* Find RSDP in EFI Configuration Table */
    RSDP_20 *rsdp = NULL;
    for (UINTN i = 0; i < ST->NumberOfTableEntries; i++) {
        EFI_GUID *g = &ST->ConfigurationTable[i].VendorGuid;
        UINT8 *a = (UINT8 *)g, *b = (UINT8 *)&Acpi20Guid;
        BOOLEAN match = TRUE;
        for (int j = 0; j < 16; j++) if (a[j] != b[j]) { match = FALSE; break; }
        if (match) {
            rsdp = (RSDP_20 *)ST->ConfigurationTable[i].VendorTable;
            break;
        }
    }

    if (!rsdp) {
        Print(L"[WBCL] ACPI 2.0 RSDP not found\n");
        return EFI_NOT_FOUND;
    }

    if (rsdp->Revision < 2 || rsdp->XsdtAddress == 0) {
        Print(L"[WBCL] RSDP revision < 2 or no XSDT\n");
        return EFI_UNSUPPORTED;
    }

    Print(L"[WBCL] RSDP @ 0x%lx, XSDT @ 0x%lx\n",
          (UINT64)(UINTN)rsdp, rsdp->XsdtAddress);

    ACPI_HDR *xsdt = (ACPI_HDR *)(UINTN)rsdp->XsdtAddress;
    if (xsdt->Signature[0] != 'X' || xsdt->Signature[1] != 'S' ||
        xsdt->Signature[2] != 'D' || xsdt->Signature[3] != 'T') {
        Print(L"[WBCL] Invalid XSDT signature\n");
        return EFI_NOT_FOUND;
    }

    /* Walk XSDT entries to find TPM2 table */
    UINTN entryCount = (xsdt->Length - sizeof(ACPI_HDR)) / 8;
    UINT64 *entries = (UINT64 *)((UINT8 *)xsdt + sizeof(ACPI_HDR));
    TPM2_TABLE *tpm2 = NULL;

    for (UINTN i = 0; i < entryCount; i++) {
        ACPI_HDR *tbl = (ACPI_HDR *)(UINTN)entries[i];
        if (!tbl) continue;
        if (tbl->Signature[0] == 'T' && tbl->Signature[1] == 'P' &&
            tbl->Signature[2] == 'M' && tbl->Signature[3] == '2') {
            tpm2 = (TPM2_TABLE *)tbl;
            break;
        }
    }

    if (!tpm2) {
        Print(L"[WBCL] TPM2 ACPI table not found in XSDT\n");
        return EFI_NOT_FOUND;
    }

    Print(L"[WBCL] TPM2 table @ 0x%lx, len=%d, startMethod=%d\n",
          (UINT64)(UINTN)tpm2, tpm2->Hdr.Length, tpm2->StartMethod);

    /* Calculate LAML/LASA offsets */
    UINT32 paramLen = HasCrbParams(tpm2->StartMethod) ? 12 : 0;
    UINT32 lamlOff = 0x34 + paramLen;      /* offset within table */
    UINT32 lasaOff = lamlOff + 4;

    if (tpm2->Hdr.Length < lasaOff + 8) {
        Print(L"[WBCL] TPM2 table too short for log fields (len=%d, need=%d)\n",
              tpm2->Hdr.Length, lasaOff + 8);
        return EFI_UNSUPPORTED;
    }

    UINT8 *tbl = (UINT8 *)tpm2;
    UINT32 *pLAML = (UINT32 *)(tbl + lamlOff);
    UINT64 *pLASA = (UINT64 *)(tbl + lasaOff);

    Print(L"[WBCL] Original LAML=%d, LASA=0x%lx\n", *pLAML, *pLASA);

    /* Replace with our clean log */
    *pLAML = (UINT32)g_CleanLogSize;
    *pLASA = g_CleanLogPhys;

    /* Fix checksum */
    tpm2->Hdr.Checksum = 0;
    UINT8 sum = AcpiChecksum(tbl, tpm2->Hdr.Length);
    tpm2->Hdr.Checksum = (UINT8)(0 - sum);

    /* Verify */
    UINT8 verify = AcpiChecksum(tbl, tpm2->Hdr.Length);
    Print(L"[WBCL] New LAML=%d, LASA=0x%lx (chksum verify=%d)\n",
          *pLAML, *pLASA, verify);

    if (verify != 0)
        Print(L"[WBCL] WARNING: checksum verify failed\n");

    Print(L"[DONE] TPM2 ACPI table log region hijacked\n");
    return EFI_SUCCESS;
}

/* ================================================================
 *  WbclHijackConfigTable
 *
 *  Scan EFI Configuration Table for TCG2 event log entries
 *  and replace their pointers with our clean log copy.
 * ================================================================ */

static BOOLEAN GuidMatch(EFI_GUID *a, EFI_GUID *b)
{
    UINT8 *pa = (UINT8 *)a, *pb = (UINT8 *)b;
    for (int i = 0; i < 16; i++) if (pa[i] != pb[i]) return FALSE;
    return TRUE;
}

EFI_STATUS WbclHijackConfigTable(void)
{
    if (!g_CleanLogBuf || g_CleanLogSize == 0) {
        Print(L"[WBCL] No captured log — skip config table hijack\n");
        return EFI_NOT_READY;
    }

    UINTN eventLogHits = 0;
    UINTN finalEvHits = 0;

    for (UINTN i = 0; i < ST->NumberOfTableEntries; i++) {
        EFI_GUID *g = &ST->ConfigurationTable[i].VendorGuid;

        if (GuidMatch(g, &Tcg2EventLogGuid)) {
            Print(L"[WBCL] Config table [%d]: TCG2 EventLog -> replacing\n", i);
            ST->ConfigurationTable[i].VendorTable = g_CleanLogBuf;
            eventLogHits++;
        }
        else if (GuidMatch(g, &Tcg2FinalEventsGuid)) {
            /*
             * The Final Events Table tracks events added after GetEventLog.
             * We zero it out so Windows doesn't see post-spoofer events.
             * The table header is: UINT64 Version, UINT64 NumberOfEvents.
             * Setting NumberOfEvents = 0 effectively empties it.
             */
            UINT64 *table = (UINT64 *)ST->ConfigurationTable[i].VendorTable;
            if (table) {
                table[1] = 0; /* NumberOfEvents = 0 */
                Print(L"[WBCL] Config table [%d]: TCG2 FinalEvents -> zeroed count\n", i);
            }
            finalEvHits++;
        }
    }

    Print(L"[WBCL] Config table: %d EventLog hits, %d FinalEvents hits\n",
          eventLogHits, finalEvHits);

    return EFI_SUCCESS;
}

/* ================================================================
 *  WbclInstallAll — orchestrate all WBCL hijacks
 * ================================================================ */

/* ================================================================
 *  WbclBuildSyntheticLog (V39 canonical — avmremake style)
 *
 *  When firmware log capture fails (SB OFF = no meaningful log),
 *  build a synthetic WBCL that looks like a clean Secure Boot ON
 *  boot. This is what Vanguard reads via Windows kernel.
 * ================================================================ */

#pragma pack(push, 1)
typedef struct {
    UINT32 PCRIndex;
    UINT32 EventType;
    UINT8  Digest[20];
    UINT32 EventSize;
} TCG_PCR_EVENT_HDR;

typedef struct {
    UINT16 AlgorithmId;
    UINT8  Digest[32];  /* SHA-256 */
} TPMT_HA_SHA256;

typedef struct {
    UINT32 PCRIndex;
    UINT32 EventType;
    UINT32 DigestCount;
    TPMT_HA_SHA256 Sha256;
    UINT32 EventSize;
} TCG2_EVENT_HDR;
#pragma pack(pop)

#define EV_NO_ACTION            0x00000003
#define EV_SEPARATOR            0x00000004
#define EV_EFI_VAR_DRIVER_CFG   0x80000003
#define EV_EFI_ACTION           0x80000007
#define EV_EFI_VAR_AUTHORITY    0x800000E0

#define TPM_ALG_SHA256_ID       0x000B

static UINTN EmitSpecIdEvent(UINT8 *buf)
{
    /* TCG_EfiSpecIDEvent — the very first event in every log */
    TCG_PCR_EVENT_HDR *hdr = (TCG_PCR_EVENT_HDR *)buf;
    hdr->PCRIndex = 0;
    hdr->EventType = EV_NO_ACTION;
    for (int i = 0; i < 20; i++) hdr->Digest[i] = 0;

    UINT8 *ev = buf + sizeof(TCG_PCR_EVENT_HDR);
    /* "Spec ID Event03\0" */
    char sig[] = "Spec ID Event03";
    UINTN sigLen = 16;
    for (UINTN i = 0; i < sigLen; i++) ev[i] = sig[i];
    ev[sigLen] = 0;
    UINTN off = sigLen + 1;

    /* platformClass=0, specVersionMinor=0, specVersionMajor=2, specErrata=0 */
    *(UINT32 *)(ev + off) = 0; off += 4;  /* platformClass */
    ev[off++] = 0;   /* specVersionMinor */
    ev[off++] = 2;   /* specVersionMajor */
    ev[off++] = 0;   /* specErrata */
    ev[off++] = 2;   /* uintnSize */

    /* numberOfAlgorithms=1 (SHA-256 only) */
    *(UINT32 *)(ev + off) = 1; off += 4;
    *(UINT16 *)(ev + off) = TPM_ALG_SHA256_ID; off += 2;
    *(UINT16 *)(ev + off) = 32; off += 2; /* digestSize */

    /* vendorInfoSize=0 */
    ev[off++] = 0;

    hdr->EventSize = (UINT32)off;
    return sizeof(TCG_PCR_EVENT_HDR) + off;
}

static UINTN EmitTcg2Event(UINT8 *buf, UINT32 pcr, UINT32 evType,
                           UINT8 *digest, UINT8 *evData, UINT32 evSize)
{
    TCG2_EVENT_HDR *hdr = (TCG2_EVENT_HDR *)buf;
    hdr->PCRIndex = pcr;
    hdr->EventType = evType;
    hdr->DigestCount = 1;
    hdr->Sha256.AlgorithmId = TPM_ALG_SHA256_ID;
    if (digest)
        for (int i = 0; i < 32; i++) hdr->Sha256.Digest[i] = digest[i];
    else
        for (int i = 0; i < 32; i++) hdr->Sha256.Digest[i] = 0;
    hdr->EventSize = evSize;

    if (evData && evSize > 0) {
        UINT8 *dst = buf + sizeof(TCG2_EVENT_HDR);
        for (UINT32 i = 0; i < evSize; i++) dst[i] = evData[i];
    }

    return sizeof(TCG2_EVENT_HDR) + evSize;
}

/* Fake digest that looks like a real SHA-256 measurement */
static void FakeDigest(UINT8 *out, UINT8 seed)
{
    for (int i = 0; i < 32; i++)
        out[i] = (UINT8)((seed * 37 + i * 13 + 0xA5) & 0xFF);
}

static EFI_STATUS WbclBuildSyntheticLog(void)
{
    UINTN bufSize = 0x8000; /* 32KB */
    UINTN pages = (bufSize + 4095) / 4096;
    EFI_PHYSICAL_ADDRESS allocated = 0;

    EFI_STATUS st = BS->AllocatePages(AllocateAnyPages, EfiRuntimeServicesData,
                                       pages, &allocated);
    if (EFI_ERROR(st)) return st;

    UINT8 *buf = (UINT8 *)(UINTN)allocated;
    for (UINTN i = 0; i < bufSize; i++) buf[i] = 0;

    UINTN off = 0;
    UINT8 digest[32];

    /* 1. Spec ID Event (always first) */
    off += EmitSpecIdEvent(buf + off);

    /* 2. PCR[0]: S-CRTM (platform firmware measurement) */
    FakeDigest(digest, 0x01);
    off += EmitTcg2Event(buf + off, 0, 0x00000008, digest, NULL, 0);

    /* 3. PCR[0]: POST Code */
    FakeDigest(digest, 0x02);
    off += EmitTcg2Event(buf + off, 0, 0x00000001, digest, NULL, 0);

    /* 4. PCR[7]: SecureBoot variable — this is what Vanguard checks!
       EV_EFI_VARIABLE_DRIVER_CONFIG with SecureBoot=1 */
    {
        /* Variable event data: GUID + unicodeNameLength + variableDataLength + name + data */
        UINT8 varEvent[128];
        UINTN voff = 0;

        /* EFI_GLOBAL_VARIABLE GUID */
        UINT8 globalGuid[] = { 0x61, 0xDF, 0xE4, 0x8B, 0xCA, 0x93, 0xD2, 0x11,
                               0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C };
        for (int i = 0; i < 16; i++) varEvent[voff++] = globalGuid[i];

        /* unicodeNameLength (in chars) = 10 ("SecureBoot") */
        *(UINT64 *)(varEvent + voff) = 10; voff += 8;
        /* variableDataLength = 1 */
        *(UINT64 *)(varEvent + voff) = 1; voff += 8;
        /* UnicodeName "SecureBoot" */
        UINT16 sbName[] = { 'S','e','c','u','r','e','B','o','o','t' };
        for (int i = 0; i < 10; i++) {
            *(UINT16 *)(varEvent + voff) = sbName[i]; voff += 2;
        }
        /* VariableData = 1 (SecureBoot enabled!) */
        varEvent[voff++] = 1;

        FakeDigest(digest, 0x07);
        off += EmitTcg2Event(buf + off, 7, EV_EFI_VAR_DRIVER_CFG,
                            digest, varEvent, (UINT32)voff);
    }

    /* 5. PCR[7]: PK variable */
    FakeDigest(digest, 0x17);
    off += EmitTcg2Event(buf + off, 7, EV_EFI_VAR_DRIVER_CFG, digest, NULL, 0);

    /* 6. PCR[7]: KEK variable */
    FakeDigest(digest, 0x27);
    off += EmitTcg2Event(buf + off, 7, EV_EFI_VAR_DRIVER_CFG, digest, NULL, 0);

    /* 7. PCR[7]: db variable */
    FakeDigest(digest, 0x37);
    off += EmitTcg2Event(buf + off, 7, EV_EFI_VAR_DRIVER_CFG, digest, NULL, 0);

    /* 8. PCR[7]: dbx variable */
    FakeDigest(digest, 0x47);
    off += EmitTcg2Event(buf + off, 7, EV_EFI_VAR_DRIVER_CFG, digest, NULL, 0);

    /* 9. PCR[7]: Separator */
    UINT32 sepData = 0;
    FakeDigest(digest, 0x57);
    off += EmitTcg2Event(buf + off, 7, EV_SEPARATOR, digest,
                        (UINT8 *)&sepData, 4);

    /* 10. PCR[4]: EFI Boot Services Application (bootmgfw.efi) */
    FakeDigest(digest, 0x04);
    off += EmitTcg2Event(buf + off, 4, 0x80000003, digest, NULL, 0);

    /* 11. PCR[0-6]: Separators */
    for (UINT32 pcr = 0; pcr <= 6; pcr++) {
        FakeDigest(digest, (UINT8)(0x60 + pcr));
        off += EmitTcg2Event(buf + off, pcr, EV_SEPARATOR, digest,
                            (UINT8 *)&sepData, 4);
    }

    /* 12. PCR[7]: EFI_VARIABLE_AUTHORITY — SB verification of bootmgfw */
    FakeDigest(digest, 0x77);
    off += EmitTcg2Event(buf + off, 7, EV_EFI_VAR_AUTHORITY, digest, NULL, 0);

    /* 13. PCR[14]: EFI Action — boot attempt */
    {
        char action[] = "Calling EFI Application from Boot Option";
        UINT32 actLen = 41;
        FakeDigest(digest, 0x14);
        off += EmitTcg2Event(buf + off, 14, EV_EFI_ACTION, digest,
                            (UINT8 *)action, actLen);
    }

    g_CleanLogBuf  = buf;
    g_CleanLogSize = off;
    g_CleanLogPhys = allocated;

    gRtCtx.CleanLogBuf  = buf;
    gRtCtx.CleanLogSize = off;
    gRtCtx.CleanLogPhys = allocated;

    Print(L"[WBCL] Built synthetic V39 log: %d bytes (SB ON boot)\n", off);
    return EFI_SUCCESS;
}

void WbclInstallAll(void)
{
    Print(L"[WORK] Installing WBCL/TPM log hijacks...\n");

    /* Try to capture real firmware log first */
    EFI_STATUS st = WbclCaptureFirmwareLog();

    if (EFI_ERROR(st)) {
        /* No firmware log — build synthetic one (SB OFF scenario) */
        Print(L"[INFO] No firmware log — building synthetic V39 WBCL\n");
        st = WbclBuildSyntheticLog();
        if (EFI_ERROR(st)) {
            Print(L"[WARN] Synthetic WBCL build failed: %r\n", st);
            return;
        }
    }

    st = WbclHijackAcpiTpm2();
    if (EFI_ERROR(st))
        Print(L"[WARN] ACPI TPM2 hijack failed: %r\n", st);

    st = WbclHijackConfigTable();
    if (EFI_ERROR(st))
        Print(L"[WARN] Config table hijack failed: %r\n", st);

    Print(L"[DONE] WBCL hijack complete — all log sources point to clean/synthetic log\n");
}

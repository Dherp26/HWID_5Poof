#include "hooks.h"
#include "pe.h"

/* ============================================================
 * Rainbow-style kernel hooks (ported from SamuelTulach/rainbow)
 *
 * Hooks IopLoadDriver in ntoskrnl.exe from EFI level.
 * When Windows loads drivers, we intercept and swap dispatch
 * functions for disk/NIC to hide hardware serials.
 * No separate driver needed, no DSE bypass needed.
 * ============================================================ */

typedef NTSTATUS64 (*IopLoadDriver_t)(void *DriverEntry, void *RegistryPath);
typedef NTSTATUS64 (*ObRefByName_t)(NT_UNICODE_STRING *Name, UINT32 Type,
    void *AccessState, UINT32 DesiredAccess, void *ObjectType,
    UINT8 AccessMode, void *ParseContext, void **Object);

static void *gNtoskrnlBase = NULL;
static UINT32 gNtoskrnlSize = 0;
static void *gIopLoadDriverAddr = NULL;
static IopLoadDriver_t gOrigIopLoadDriver = NULL;

static BOOLEAN gDiskDone = FALSE;
static BOOLEAN gNicDone = FALSE;
static BOOLEAN gSmbiosDone = TRUE; /* EFI-level already patched SMBIOS with random serials */

#define HOOK_SIZE 14
static UINT8 gOrigBytes[HOOK_SIZE];
static UINT8 gHookBytes[HOOK_SIZE];

/* ---- Pattern scanning ---- */

static BOOLEAN MatchPattern(UINT8 *data, UINT8 *pattern, UINT8 *mask, UINTN len)
{
    for (UINTN i = 0; i < len; i++) {
        if (mask[i] == 'x' && data[i] != pattern[i])
            return FALSE;
    }
    return TRUE;
}

static UINT8 *FindPattern(UINT8 *base, UINTN size, UINT8 *pattern, UINT8 *mask, UINTN patLen)
{
    if (size < patLen) return NULL;
    for (UINTN i = 0; i <= size - patLen; i++) {
        if (MatchPattern(base + i, pattern, mask, patLen))
            return base + i;
    }
    return NULL;
}

static UINT8 *FindPatternInPE(UINT8 *base, UINT8 *pattern, UINT8 *mask, UINTN patLen)
{
    if (base[0] != 'M' || base[1] != 'Z') return NULL;
    PE_DOS_HDR *dos = (PE_DOS_HDR *)base;
    PE_NT_HDRS64 *nt = (PE_NT_HDRS64 *)(base + dos->e_lfanew);
    UINT32 imgSize = nt->OptionalHeader.SizeOfImage;
    return FindPattern(base, imgSize, pattern, mask, patLen);
}

static void *GetPEExport(UINT8 *base, const char *name)
{
    PE_DOS_HDR *dos = (PE_DOS_HDR *)base;
    PE_NT_HDRS64 *nt = (PE_NT_HDRS64 *)(base + dos->e_lfanew);
    PE_DATA_DIR *expDir = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (expDir->VirtualAddress == 0) return NULL;

    PE_EXPORT_DIR *exp = (PE_EXPORT_DIR *)(base + expDir->VirtualAddress);
    UINT32 *names = (UINT32 *)(base + exp->AddressOfNames);
    UINT16 *ordinals = (UINT16 *)(base + exp->AddressOfNameOrdinals);
    UINT32 *funcs = (UINT32 *)(base + exp->AddressOfFunctions);

    for (UINT32 i = 0; i < exp->NumberOfNames; i++) {
        char *expName = (char *)(base + names[i]);
        const char *a = expName, *b = name;
        while (*a && *a == *b) { a++; b++; }
        if (*a == 0 && *b == 0) {
            UINT16 ord = ordinals[i];
            if (ord < exp->NumberOfFunctions)
                return base + funcs[ord];
        }
    }
    return NULL;
}

/* ---- Find modules from LOADER_PARAMETER_BLOCK ---- */

static KLDR_DATA_TABLE_ENTRY *FindModuleByName(NT_LIST_ENTRY *head, const UINT16 *name)
{
    NT_LIST_ENTRY *entry = head->Flink;
    while (entry != head) {
        KLDR_DATA_TABLE_ENTRY *mod = (KLDR_DATA_TABLE_ENTRY *)entry;
        if (mod->BaseDllName.Buffer && mod->BaseDllName.Length > 0) {
            UINT16 *a = mod->BaseDllName.Buffer;
            const UINT16 *b = name;
            BOOLEAN match = TRUE;
            while (*b) {
                UINT16 ca = *a, cb = *b;
                if (ca >= 'A' && ca <= 'Z') ca += 32;
                if (cb >= 'A' && cb <= 'Z') cb += 32;
                if (ca != cb) { match = FALSE; break; }
                a++; b++;
            }
            if (match && *a == 0)
                return mod;
        }
        entry = entry->Flink;
    }
    return NULL;
}

/* ---- Inline hook install/remove ---- */

static void InstallHook(void *target, void *hook)
{
    UINT8 *dst = (UINT8 *)target;
    for (int i = 0; i < HOOK_SIZE; i++)
        gOrigBytes[i] = dst[i];

    /* ff 25 00 00 00 00 [8-byte absolute address] = jmp [rip+0] */
    gHookBytes[0] = 0xFF;
    gHookBytes[1] = 0x25;
    gHookBytes[2] = 0x00;
    gHookBytes[3] = 0x00;
    gHookBytes[4] = 0x00;
    gHookBytes[5] = 0x00;
    *(UINT64 *)(gHookBytes + 6) = (UINT64)hook;

    for (int i = 0; i < HOOK_SIZE; i++)
        dst[i] = gHookBytes[i];
}

static void RemoveHook(void *target)
{
    UINT8 *dst = (UINT8 *)target;
    for (int i = 0; i < HOOK_SIZE; i++)
        dst[i] = gOrigBytes[i];
}

static void ReinstallHook(void *target)
{
    UINT8 *dst = (UINT8 *)target;
    for (int i = 0; i < HOOK_SIZE; i++)
        dst[i] = gHookBytes[i];
}

/* ---- Dispatch swap helpers ---- */

static NTSTATUS64 EFIAPI DummyDeviceControl(PDEVICE_OBJECT dev, PIRP irp)
{
    (void)dev; (void)irp;
    return 0xC0000002; /* STATUS_NOT_IMPLEMENTED */
}

static void ChangeDiskDispatch(NT_LIST_ENTRY *loadOrder)
{
    KLDR_DATA_TABLE_ENTRY *classpnp = FindModuleByName(loadOrder,
        (const UINT16 *)L"CLASSPNP.SYS");
    if (!classpnp || !classpnp->DllBase) return;

    /* Find ClassMpdevInternalDeviceControl in CLASSPNP.SYS */
    UINT8 classPat[] = { 0x48, 0x83, 0xEC, 0x28, 0x48, 0x83, 0xC9, 0xFF,
                         0x48, 0x89, 0x4C, 0x24, 0x48 };
    UINT8 classMask[] = "xxxxxxxxxxxxx";
    UINT8 *classFunc = FindPatternInPE(classpnp->DllBase, classPat, classMask, sizeof(classPat));
    if (!classFunc) return;

    /* Find \Driver\Disk driver object via ObReferenceObjectByName */
    ObRefByName_t ObRefByName = (ObRefByName_t)GetPEExport(gNtoskrnlBase, "ObReferenceObjectByName");
    if (!ObRefByName) return;

    void *IoDriverObjectType = GetPEExport(gNtoskrnlBase, "IoDriverObjectType");
    if (!IoDriverObjectType) return;
    void *driverObjType = *(void **)IoDriverObjectType;

    NT_UNICODE_STRING diskName;
    UINT16 diskStr[] = { '\\', 'D', 'r', 'i', 'v', 'e', 'r', '\\', 'D', 'i', 's', 'k', 0 };
    diskName.Buffer = diskStr;
    diskName.Length = 24;
    diskName.MaximumLength = 26;

    DRIVER_OBJECT *diskDriver = NULL;
    NTSTATUS64 status = ObRefByName(&diskName, 0, NULL, 0, driverObjType, 0, NULL, (void **)&diskDriver);
    if (status != 0 || !diskDriver) return;

    diskDriver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = (PDRIVER_DISPATCH)classFunc;
    gDiskDone = TRUE;
}

static void ChangeNetworkDispatch(NT_LIST_ENTRY *loadOrder)
{
    KLDR_DATA_TABLE_ENTRY *ndis = FindModuleByName(loadOrder,
        (const UINT16 *)L"ndis.sys");
    if (!ndis || !ndis->DllBase) return;

    /* Find ndisDummyIrpHandler */
    UINT8 dummyPat[] = { 0x48, 0x83, 0xEC, 0x28, 0x48, 0x8B, 0x81, 0xB8, 0x00, 0x00, 0x00 };
    UINT8 dummyMask[] = "xxxxxxxxxxx";
    UINT8 *dummyFunc = FindPatternInPE(ndis->DllBase, dummyPat, dummyMask, sizeof(dummyPat));
    if (!dummyFunc) return;

    /* Find ndisMiniDriverList */
    UINT8 listPat[] = { 0x48, 0x8B, 0x0D, 0x00, 0x00, 0x00, 0x00, 0xBB, 0x90, 0x01, 0x00, 0x00 };
    UINT8 listMask[] = "xxx????xxxxx";
    UINT8 *listRef = FindPatternInPE(ndis->DllBase, listPat, listMask, sizeof(listPat));
    if (!listRef) return;

    /* Resolve RIP-relative address */
    INT32 disp = *(INT32 *)(listRef + 3);
    NT_LIST_ENTRY *driverList = (NT_LIST_ENTRY *)(listRef + 7 + disp);

    NT_LIST_ENTRY *entry = driverList->Flink;
    while (entry != driverList) {
        NDIS_M_DRIVER_BLOCK *block = (NDIS_M_DRIVER_BLOCK *)entry;
        if (block->DriverObject) {
            block->DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = (PDRIVER_DISPATCH)dummyFunc;
        }
        entry = entry->Flink;
    }
    gNicDone = TRUE;
}

static void ZeroSmbiosData(void)
{
    /* Find WmipSMBiosTablePhysicalAddress in ntoskrnl */
    UINT8 smbiosPat[] = { 0x48, 0x8B, 0x0D, 0x00, 0x00, 0x00, 0x00,
                          0x48, 0x85, 0xC9, 0x74, 0x00, 0x8B, 0x15 };
    UINT8 smbiosMask[] = "xxx????xxxx?xx";
    UINT8 *smbiosRef = FindPatternInPE(gNtoskrnlBase, smbiosPat, smbiosMask, sizeof(smbiosPat));
    if (!smbiosRef) return;

    INT32 disp = *(INT32 *)(smbiosRef + 3);
    UINT64 *pSmbiosPhys = (UINT64 *)(smbiosRef + 7 + disp);
    *pSmbiosPhys = 0;
    gSmbiosDone = TRUE;
}

/* ---- Hooked IopLoadDriver ---- */

static NTSTATUS64 EFIAPI HookedIopLoadDriver(void *DriverEntry, void *RegistryPath)
{
    RemoveHook(gIopLoadDriverAddr);

    NTSTATUS64 status = gOrigIopLoadDriver(DriverEntry, RegistryPath);

    if (!gDiskDone || !gNicDone || !gSmbiosDone) {
        /* Build a minimal load order reference from ntoskrnl's PsLoadedModuleList */
        NT_LIST_ENTRY *PsLoadedModuleList = (NT_LIST_ENTRY *)GetPEExport(
            gNtoskrnlBase, "PsLoadedModuleList");

        if (PsLoadedModuleList) {
            if (!gDiskDone)
                ChangeDiskDispatch(PsLoadedModuleList);
            if (!gNicDone)
                ChangeNetworkDispatch(PsLoadedModuleList);
            if (!gSmbiosDone)
                ZeroSmbiosData();
        }
    }

    if (gDiskDone && gNicDone && gSmbiosDone)
        return status;

    ReinstallHook(gIopLoadDriverAddr);
    return status;
}

/* ---- Public API ---- */

void HooksInit(void)
{
    gNtoskrnlBase = NULL;
    gNtoskrnlSize = 0;
    gIopLoadDriverAddr = NULL;
    gDiskDone = FALSE;
    gNicDone = FALSE;
    gSmbiosDone = FALSE;
}

BOOLEAN HooksFindTargets(UINT8 *winloadBase, UINT32 winloadSize)
{
    /*
     * Find OslExecuteTransition in winload.efi to locate OslLoaderBlock.
     * Pattern: jz +7; ud2 (0x74 0x07 0x0F 0x0B)
     * The loader block pointer is referenced nearby.
     */
    UINT8 oetPat[] = { 0x74, 0x07, 0x0F, 0x0B };
    UINT8 oetMask[] = "xxxx";
    UINT8 *oetRef = FindPattern(winloadBase, winloadSize, oetPat, oetMask, sizeof(oetPat));
    if (!oetRef) return FALSE;

    /*
     * Scan backwards from OslExecuteTransition for the lea instruction
     * that loads OslLoaderBlock (48 8B 0D xx xx xx xx = mov rcx,[rip+disp32])
     */
    LOADER_PARAMETER_BLOCK *loaderBlock = NULL;
    for (int off = 4; off < 256; off++) {
        UINT8 *p = oetRef - off;
        if (p[0] == 0x48 && p[1] == 0x8B && (p[2] == 0x0D || p[2] == 0x05 || p[2] == 0x15)) {
            INT32 disp = *(INT32 *)(p + 3);
            void **ptr = (void **)(p + 7 + disp);
            loaderBlock = (LOADER_PARAMETER_BLOCK *)*ptr;
            break;
        }
    }
    if (!loaderBlock) return FALSE;

    /* Find ntoskrnl.exe in load order list */
    NT_LIST_ENTRY *head = &loaderBlock->LoadOrderListHead;
    NT_LIST_ENTRY *entry = head->Flink;
    KLDR_DATA_TABLE_ENTRY *ntos = NULL;

    while (entry != head) {
        KLDR_DATA_TABLE_ENTRY *mod = (KLDR_DATA_TABLE_ENTRY *)entry;
        if (mod->DllBase && mod->BaseDllName.Buffer) {
            UINT16 *name = mod->BaseDllName.Buffer;
            if ((name[0] == 'n' || name[0] == 'N') &&
                (name[1] == 't' || name[1] == 'T') &&
                (name[2] == 'o' || name[2] == 'O') &&
                (name[3] == 's' || name[3] == 'S') &&
                (name[4] == 'k' || name[4] == 'K')) {
                ntos = mod;
                break;
            }
        }
        entry = entry->Flink;
    }
    if (!ntos) return FALSE;

    gNtoskrnlBase = ntos->DllBase;
    gNtoskrnlSize = ntos->SizeOfImage;

    /* Find IopLoadDriver in ntoskrnl */
    UINT8 iopPat[] = { 0x48, 0x89, 0x44, 0x24, 0x00, 0x48, 0x8B, 0x45,
                       0xC0, 0x48, 0x89, 0x44, 0x24, 0x00, 0x4C, 0x8B,
                       0x4D, 0x00, 0x4C, 0x8B, 0x45, 0xB0, 0x49, 0x8B, 0xD6 };
    UINT8 iopMask[] = "xxxx?xxxxx xxx?xxx?xxxxxxx";
    UINT8 *iopRef = FindPatternInPE(gNtoskrnlBase, iopPat, iopMask, sizeof(iopPat));
    if (!iopRef) return FALSE;

    /* Walk backwards to function start (look for common prologue) */
    for (int off = 0; off < 512; off++) {
        UINT8 *p = iopRef - off;
        /* sub rsp, XX or push rbp patterns */
        if ((p[0] == 0x48 && p[1] == 0x81 && p[2] == 0xEC) ||
            (p[0] == 0x48 && p[1] == 0x83 && p[2] == 0xEC) ||
            (p[0] == 0x40 && p[1] == 0x55)) {
            gIopLoadDriverAddr = p;
            break;
        }
    }
    if (!gIopLoadDriverAddr) return FALSE;

    gOrigIopLoadDriver = (IopLoadDriver_t)gIopLoadDriverAddr;
    return TRUE;
}

void EFIAPI HooksNotifySetVirtualAddressMap(EFI_EVENT Event, VOID *Context)
{
    (void)Event;
    (void)Context;

    RT->ConvertPointer(0, (VOID **)&gNtoskrnlBase);
    RT->ConvertPointer(0, (VOID **)&gIopLoadDriverAddr);
    RT->ConvertPointer(0, (VOID **)&gOrigIopLoadDriver);

    InstallHook(gIopLoadDriverAddr, (void *)HookedIopLoadDriver);
}

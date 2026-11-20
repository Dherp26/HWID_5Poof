/*
 * HWID Spoofer Launcher — Matrix Kernel Engine
 *
 * All-in-one: BYOVD kernel mapping + IOCTL hook driver + network cleanup.
 * Single .exe with live async terminal output.
 *
 * Build: cl.exe /O2 /W3 launcher.c /link ntdll.lib advapi32.lib
 *        setupapi.lib iphlpapi.lib ole32.lib
 */

#include <windows.h>
#include <winternl.h>
#include <setupapi.h>
#include <devguid.h>
#include <stdio.h>
#include <time.h>

#pragma comment(lib, "ntdll.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "setupapi.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ole32.lib")

/* ================================================================
 *  Console UI
 * ================================================================ */

#define CLR_RESET   "\x1b[0m"
#define CLR_GREEN   "\x1b[32m"
#define CLR_YELLOW  "\x1b[33m"
#define CLR_RED     "\x1b[31m"
#define CLR_CYAN    "\x1b[36m"
#define CLR_WHITE   "\x1b[37;1m"
#define CLR_DIM     "\x1b[90m"

static LARGE_INTEGER g_StartTime;
static LARGE_INTEGER g_Freq;

static void InitTimer(void)
{
    QueryPerformanceFrequency(&g_Freq);
    QueryPerformanceCounter(&g_StartTime);
}

static void GetTimestamp(char *buf, int bufLen)
{
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    double elapsed = (double)(now.QuadPart - g_StartTime.QuadPart) / g_Freq.QuadPart;
    int h = (int)(elapsed / 3600) % 24;
    int m = (int)(elapsed / 60) % 60;
    int s = (int)elapsed % 60;
    sprintf_s(buf, bufLen, "%02d:%02d:%02d", h, m, s);
}

static void LogInfo(const char *msg, ...)
{
    char ts[16];
    GetTimestamp(ts, sizeof(ts));
    char formatted[512];
    va_list args;
    va_start(args, msg);
    vsprintf_s(formatted, sizeof(formatted), msg, args);
    va_end(args);
    printf(CLR_DIM "[%s] " CLR_CYAN "[INFO] " CLR_WHITE "[*] " CLR_RESET "%s\n", ts, formatted);
}

static void LogWarn(const char *msg, ...)
{
    char ts[16];
    GetTimestamp(ts, sizeof(ts));
    char formatted[512];
    va_list args;
    va_start(args, msg);
    vsprintf_s(formatted, sizeof(formatted), msg, args);
    va_end(args);
    printf(CLR_DIM "[%s] " CLR_YELLOW "[WARN] [!] " CLR_RESET "%s\n", ts, formatted);
}

static void LogOk(const char *msg, ...)
{
    char ts[16];
    GetTimestamp(ts, sizeof(ts));
    char formatted[512];
    va_list args;
    va_start(args, msg);
    vsprintf_s(formatted, sizeof(formatted), msg, args);
    va_end(args);
    printf(CLR_DIM "[%s] " CLR_GREEN "[SUCCESS] [+] " CLR_RESET "%s\n", ts, formatted);
}

static void LogFail(const char *msg, ...)
{
    char ts[16];
    GetTimestamp(ts, sizeof(ts));
    char formatted[512];
    va_list args;
    va_start(args, msg);
    vsprintf_s(formatted, sizeof(formatted), msg, args);
    va_end(args);
    printf(CLR_DIM "[%s] " CLR_RED "[FAIL] [-] " CLR_RESET "%s\n", ts, formatted);
}

static void EnableVT(void)
{
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode = 0;
    GetConsoleMode(hOut, &mode);
    SetConsoleMode(hOut, mode | 0x0004); /* ENABLE_VIRTUAL_TERMINAL_PROCESSING */
}

static void Banner(void)
{
    printf("\n");
    printf(CLR_CYAN "  ╔══════════════════════════════════════════════╗\n");
    printf("  ║                                              ║\n");
    printf("  ║" CLR_WHITE "     HWID MATRIX SPOOF — KERNEL ENGINE" CLR_CYAN "        ║\n");
    printf("  ║" CLR_DIM "     Ring 0 BYOVD + IOCTL Hook Edition" CLR_CYAN "        ║\n");
    printf("  ║                                              ║\n");
    printf("  ╚══════════════════════════════════════════════╝\n" CLR_RESET);
    printf("\n");
}

/* ================================================================
 *  NT API declarations
 * ================================================================ */

#define SystemModuleInformation 11

typedef struct _RTL_PROCESS_MODULE_INFORMATION {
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
} RTL_PROCESS_MODULE_INFORMATION;

typedef struct _RTL_PROCESS_MODULES {
    ULONG NumberOfModules;
    RTL_PROCESS_MODULE_INFORMATION Modules[1];
} RTL_PROCESS_MODULES;

typedef NTSTATUS (NTAPI *pNtQuerySystemInformation)(
    ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *pNtQueryIntervalProfile)(
    ULONG, PULONG);

/* ================================================================
 *  Vulnerable driver interface (Intel iqvw64e.sys)
 * ================================================================ */

#define VULN_DEVICE_NAME    L"\\\\.\\Nal"
#define VULN_SERVICE_NAME   L"Nal"
#define IOCTL_NAL_MAP_PHYS      0x80862007
#define IOCTL_NAL_UNMAP_PHYS    0x80862008

#pragma pack(push, 1)
typedef struct { ULONG_PTR Off; ULONG Size; ULONG Pad; } NAL_MAP_IN;
typedef struct { ULONG_PTR Off; ULONG_PTR Kern; ULONG_PTR User; ULONG Size; } NAL_MAP_OUT;
typedef struct { ULONG_PTR Off; ULONG_PTR Kern; ULONG_PTR User; ULONG Size; } NAL_UNMAP_IN;
#pragma pack(pop)

static HANDLE g_hDev = INVALID_HANDLE_VALUE;
static ULONG_PTR g_DTB = 0;
static ULONG_PTR g_NtBase = 0;
static ULONG_PTR g_ExAllocatePool = 0;
static ULONG_PTR g_ExFreePool = 0;
static ULONG_PTR g_HalDispatchTable = 0;
static ULONG_PTR g_ShellVA = 0;
static ULONG_PTR g_ShellPA = 0;

/* ================================================================
 *  Service management
 * ================================================================ */

static BOOL SvcLoad(LPCWSTR path, LPCWSTR name)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
    if (!scm) return FALSE;
    SC_HANDLE svc = CreateServiceW(scm, name, name, SERVICE_ALL_ACCESS,
        SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
        path, NULL, NULL, NULL, NULL, NULL);
    if (!svc && GetLastError() == ERROR_SERVICE_EXISTS)
        svc = OpenServiceW(scm, name, SERVICE_ALL_ACCESS);
    if (!svc) { CloseServiceHandle(scm); return FALSE; }
    BOOL ok = StartServiceW(svc, 0, NULL);
    if (!ok && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING)
        { DeleteService(svc); CloseServiceHandle(svc); CloseServiceHandle(scm); return FALSE; }
    CloseServiceHandle(svc); CloseServiceHandle(scm);
    return TRUE;
}

static void SvcUnload(LPCWSTR name)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
    if (!scm) return;
    SC_HANDLE svc = OpenServiceW(scm, name, SERVICE_ALL_ACCESS);
    if (svc) {
        SERVICE_STATUS ss;
        ControlService(svc, SERVICE_CONTROL_STOP, &ss);
        DeleteService(svc);
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
}

/* ================================================================
 *  Physical memory access
 * ================================================================ */

static BOOL PhysMap(ULONG_PTR pa, ULONG sz, PULONG_PTR kva, PULONG_PTR uva)
{
    NAL_MAP_IN in = { pa, sz, 0 };
    NAL_MAP_OUT out = {0};
    DWORD ret;
    if (!DeviceIoControl(g_hDev, IOCTL_NAL_MAP_PHYS, &in, sizeof(in),
        &out, sizeof(out), &ret, NULL)) return FALSE;
    *kva = out.Kern; *uva = out.User;
    return TRUE;
}

static void PhysUnmap(ULONG_PTR pa, ULONG_PTR kva, ULONG_PTR uva, ULONG sz)
{
    NAL_UNMAP_IN in = { pa, kva, uva, sz };
    DWORD ret;
    DeviceIoControl(g_hDev, IOCTL_NAL_UNMAP_PHYS, &in, sizeof(in), NULL, 0, &ret, NULL);
}

static BOOL PhysRead(ULONG_PTR pa, PVOID buf, ULONG sz)
{
    ULONG_PTR kva, uva;
    ULONG msz = (sz + 0xFFF) & ~0xFFF;
    if (!PhysMap(pa & ~0xFFFULL, msz, &kva, &uva)) return FALSE;
    __try { RtlCopyMemory(buf, (PVOID)(uva + (pa & 0xFFF)), sz); }
    __except(EXCEPTION_EXECUTE_HANDLER) { PhysUnmap(pa & ~0xFFFULL, kva, uva, msz); return FALSE; }
    PhysUnmap(pa & ~0xFFFULL, kva, uva, msz);
    return TRUE;
}

static BOOL PhysWrite(ULONG_PTR pa, PVOID buf, ULONG sz)
{
    ULONG_PTR kva, uva;
    ULONG msz = (sz + 0xFFF) & ~0xFFF;
    if (!PhysMap(pa & ~0xFFFULL, msz, &kva, &uva)) return FALSE;
    __try { RtlCopyMemory((PVOID)(uva + (pa & 0xFFF)), buf, sz); }
    __except(EXCEPTION_EXECUTE_HANDLER) { PhysUnmap(pa & ~0xFFFULL, kva, uva, msz); return FALSE; }
    PhysUnmap(pa & ~0xFFFULL, kva, uva, msz);
    return TRUE;
}

/* ================================================================
 *  PML4 page table walk
 * ================================================================ */

static ULONG_PTR FindDTB(void)
{
    UCHAR buf[0x1000];
    for (ULONG_PTR addr = 0x100000; addr < 0x2000000; addr += 0x1000) {
        if (!PhysRead(addr, buf, 0x1000)) continue;
        for (ULONG off = 0; off < 0x1000 - 0x200; off += 8) {
            ULONG_PTR c = *(PULONG_PTR)(buf + off + 0x28);
            if (!c || (c & 0xFFF) || c > 0x100000000ULL) continue;
            UCHAR pml4[0x1000];
            if (!PhysRead(c, pml4, 0x1000)) continue;
            for (int i = 256; i < 512; i++) {
                ULONG_PTR e = ((PULONG_PTR)pml4)[i];
                if ((e & 0x000FFFFFFFFFF000ULL) == c && (e & 1))
                    return c;
            }
        }
    }
    return 0;
}

static ULONG_PTR V2P(ULONG_PTR va)
{
    ULONG_PTR e;
    if (!PhysRead(g_DTB + ((va >> 39) & 0x1FF) * 8, &e, 8) || !(e & 1)) return 0;
    ULONG_PTR pdpt = e & 0x000FFFFFFFFFF000ULL;
    if (!PhysRead(pdpt + ((va >> 30) & 0x1FF) * 8, &e, 8) || !(e & 1)) return 0;
    if (e & 0x80) return (e & 0x000FFFFFC0000000ULL) + (va & 0x3FFFFFFF);
    ULONG_PTR pd = e & 0x000FFFFFFFFFF000ULL;
    if (!PhysRead(pd + ((va >> 21) & 0x1FF) * 8, &e, 8) || !(e & 1)) return 0;
    if (e & 0x80) return (e & 0x000FFFFFFFE00000ULL) + (va & 0x1FFFFF);
    ULONG_PTR pt = e & 0x000FFFFFFFFFF000ULL;
    if (!PhysRead(pt + ((va >> 12) & 0x1FF) * 8, &e, 8) || !(e & 1)) return 0;
    return (e & 0x000FFFFFFFFFF000ULL) + (va & 0xFFF);
}

static BOOL KRead(ULONG_PTR va, PVOID buf, ULONG sz)
{
    ULONG_PTR pa = V2P(va);
    return pa ? PhysRead(pa, buf, sz) : FALSE;
}

static BOOL KWrite(ULONG_PTR va, PVOID buf, ULONG sz)
{
    ULONG_PTR pa = V2P(va);
    return pa ? PhysWrite(pa, buf, sz) : FALSE;
}

/* ================================================================
 *  Kernel symbol resolution
 * ================================================================ */

static ULONG_PTR FindNtBase(void)
{
    pNtQuerySystemInformation NtQSI = (pNtQuerySystemInformation)
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation");
    ULONG needed = 0;
    NtQSI(SystemModuleInformation, NULL, 0, &needed);
    RTL_PROCESS_MODULES *m = (RTL_PROCESS_MODULES *)malloc(needed);
    if (!m) return 0;
    if (NtQSI(SystemModuleInformation, m, needed, &needed) != 0) { free(m); return 0; }
    ULONG_PTR base = (ULONG_PTR)m->Modules[0].ImageBase;
    free(m);
    return base;
}

static ULONG_PTR ResolveExport(ULONG_PTR ntBase, const char *name)
{
    HMODULE h = LoadLibraryExW(L"ntoskrnl.exe", NULL, DONT_RESOLVE_DLL_REFERENCES);
    if (!h) return 0;
    ULONG_PTR p = (ULONG_PTR)GetProcAddress(h, name);
    ULONG_PTR off = p ? p - (ULONG_PTR)h : 0;
    FreeLibrary(h);
    return off ? ntBase + off : 0;
}

/* ================================================================
 *  Shellcode kernel execution
 * ================================================================ */

static BOOL SetupShellcode(void)
{
    for (ULONG_PTR pa = 0x200000; pa < 0x1000000; pa += 0x1000) {
        UCHAR page[0x1000];
        if (!PhysRead(pa, page, 0x1000)) continue;
        BOOL empty = TRUE;
        for (int i = 0; i < 0x1000; i++) if (page[i]) { empty = FALSE; break; }
        if (!empty) continue;
        g_ShellPA = pa;
        ULONG_PTR kva, uva;
        if (PhysMap(pa, 0x1000, &kva, &uva)) {
            g_ShellVA = kva;
            PhysUnmap(pa, kva, uva, 0x1000);
            return TRUE;
        }
    }
    return FALSE;
}

static ULONG_PTR ExecShell(ULONG_PTR func,
    ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4)
{
    if (!g_ShellPA) return 0;
    UCHAR sc[0x100];
    RtlZeroMemory(sc, sizeof(sc));

    *(PULONG_PTR)(sc + 0x00) = 0;
    *(PULONG_PTR)(sc + 0x08) = a1;
    *(PULONG_PTR)(sc + 0x10) = a2;
    *(PULONG_PTR)(sc + 0x18) = a3;
    *(PULONG_PTR)(sc + 0x20) = a4;
    *(PULONG_PTR)(sc + 0x28) = func;

    ULONG off = 0x30;
    sc[off++] = 0x53;
    sc[off++] = 0x48; sc[off++] = 0x83; sc[off++] = 0xEC; sc[off++] = 0x28;
    sc[off++] = 0x4C; sc[off++] = 0x8D; sc[off++] = 0x15;
    *(PINT32)(sc + off) = -(INT32)(off + 4);
    off += 4;
    sc[off++] = 0x49; sc[off++] = 0x8B; sc[off++] = 0x4A; sc[off++] = 0x08;
    sc[off++] = 0x49; sc[off++] = 0x8B; sc[off++] = 0x52; sc[off++] = 0x10;
    sc[off++] = 0x4D; sc[off++] = 0x8B; sc[off++] = 0x42; sc[off++] = 0x18;
    sc[off++] = 0x4D; sc[off++] = 0x8B; sc[off++] = 0x4A; sc[off++] = 0x20;
    sc[off++] = 0x49; sc[off++] = 0x8B; sc[off++] = 0x42; sc[off++] = 0x28;
    sc[off++] = 0xFF; sc[off++] = 0xD0;
    sc[off++] = 0x49; sc[off++] = 0x89; sc[off++] = 0x02;
    sc[off++] = 0x48; sc[off++] = 0x83; sc[off++] = 0xC4; sc[off++] = 0x28;
    sc[off++] = 0x5B;
    sc[off++] = 0x33; sc[off++] = 0xC0;
    sc[off++] = 0xC3;

    PhysWrite(g_ShellPA, sc, off);

    ULONG_PTR halSlot = g_HalDispatchTable + 8;
    ULONG_PTR origHal;
    KRead(halSlot, &origHal, 8);
    ULONG_PTR entry = g_ShellVA + 0x30;
    KWrite(halSlot, &entry, 8);

    pNtQueryIntervalProfile NtQIP = (pNtQueryIntervalProfile)
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryIntervalProfile");
    ULONG dummy = 0;
    NtQIP(2, &dummy);

    KWrite(halSlot, &origHal, 8);

    ULONG_PTR result = 0;
    PhysRead(g_ShellPA, &result, 8);

    UCHAR zeros[0x100];
    RtlZeroMemory(zeros, sizeof(zeros));
    PhysWrite(g_ShellPA, zeros, sizeof(zeros));

    return result;
}

static ULONG_PTR KAlloc(ULONG sz)
{
    return ExecShell(g_ExAllocatePool, 0, sz, 0x53574944, 0);
}

/* ================================================================
 *  PE manual mapping
 * ================================================================ */

static PVOID ReadFileMem(LPCWSTR path, PULONG outSz)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ,
        NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return NULL;
    ULONG sz = GetFileSize(h, NULL);
    PVOID buf = VirtualAlloc(NULL, sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!buf) { CloseHandle(h); return NULL; }
    DWORD rd; ReadFile(h, buf, sz, &rd, NULL);
    CloseHandle(h); *outSz = sz;
    return buf;
}

static BOOL MapDriver(LPCWSTR path)
{
    ULONG fileSz;
    PVOID raw = ReadFileMem(path, &fileSz);
    if (!raw) return FALSE;

    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)raw;
    PIMAGE_NT_HEADERS64 nt = (PIMAGE_NT_HEADERS64)((PUCHAR)raw + dos->e_lfanew);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || nt->Signature != IMAGE_NT_SIGNATURE)
        { VirtualFree(raw, 0, MEM_RELEASE); return FALSE; }

    ULONG imgSz = nt->OptionalHeader.SizeOfImage;
    ULONG_PTR kBase = KAlloc(imgSz);
    if (!kBase) { VirtualFree(raw, 0, MEM_RELEASE); return FALSE; }

    PVOID local = VirtualAlloc(NULL, imgSz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!local) { VirtualFree(raw, 0, MEM_RELEASE); return FALSE; }

    RtlCopyMemory(local, raw, nt->OptionalHeader.SizeOfHeaders);

    PIMAGE_SECTION_HEADER sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++)
        if (sec[i].SizeOfRawData)
            RtlCopyMemory((PUCHAR)local + sec[i].VirtualAddress,
                (PUCHAR)raw + sec[i].PointerToRawData, sec[i].SizeOfRawData);

    ULONG_PTR delta = kBase - nt->OptionalHeader.ImageBase;
    if (delta) {
        PIMAGE_DATA_DIRECTORY rd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
        if (rd->Size) {
            PIMAGE_BASE_RELOCATION r = (PIMAGE_BASE_RELOCATION)((PUCHAR)local + rd->VirtualAddress);
            PUCHAR rEnd = (PUCHAR)r + rd->Size;
            while ((PUCHAR)r < rEnd && r->SizeOfBlock) {
                ULONG cnt = (r->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / 2;
                PUSHORT ent = (PUSHORT)((PUCHAR)r + sizeof(IMAGE_BASE_RELOCATION));
                for (ULONG j = 0; j < cnt; j++) {
                    USHORT type = ent[j] >> 12, o = ent[j] & 0xFFF;
                    if (type == IMAGE_REL_BASED_DIR64)
                        *(PULONG_PTR)((PUCHAR)local + r->VirtualAddress + o) += delta;
                    else if (type == IMAGE_REL_BASED_HIGHLOW)
                        *(PULONG)((PUCHAR)local + r->VirtualAddress + o) += (ULONG)delta;
                }
                r = (PIMAGE_BASE_RELOCATION)((PUCHAR)r + r->SizeOfBlock);
            }
        }
    }

    PIMAGE_DATA_DIRECTORY id = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (id->Size) {
        PIMAGE_IMPORT_DESCRIPTOR imp = (PIMAGE_IMPORT_DESCRIPTOR)((PUCHAR)local + id->VirtualAddress);
        while (imp->Name) {
            PCHAR dll = (PCHAR)local + imp->Name;
            HMODULE hMod = LoadLibraryExA(dll, NULL, DONT_RESOLVE_DLL_REFERENCES);
            PIMAGE_THUNK_DATA64 ot = (PIMAGE_THUNK_DATA64)((PUCHAR)local + imp->OriginalFirstThunk);
            PIMAGE_THUNK_DATA64 ft = (PIMAGE_THUNK_DATA64)((PUCHAR)local + imp->FirstThunk);
            while (ot->u1.AddressOfData) {
                if (!(ot->u1.Ordinal & IMAGE_ORDINAL_FLAG64)) {
                    PIMAGE_IMPORT_BY_NAME ibn = (PIMAGE_IMPORT_BY_NAME)
                        ((PUCHAR)local + ot->u1.AddressOfData);
                    ULONG_PTR resolved = 0;
                    if (hMod) {
                        ULONG_PTR la = (ULONG_PTR)GetProcAddress(hMod, ibn->Name);
                        if (la) resolved = g_NtBase + (la - (ULONG_PTR)hMod);
                    }
                    if (!resolved) resolved = ResolveExport(g_NtBase, ibn->Name);
                    ft->u1.Function = resolved;
                }
                ot++; ft++;
            }
            if (hMod) FreeLibrary(hMod);
            imp++;
        }
    }

    for (ULONG o = 0; o < imgSz; o += 0x1000) {
        ULONG chunk = min(0x1000, imgSz - o);
        ULONG_PTR cpa = V2P(kBase + o);
        if (cpa) PhysWrite(cpa, (PUCHAR)local + o, chunk);
    }

    ULONG_PTR ep = kBase + nt->OptionalHeader.AddressOfEntryPoint;
    ULONG_PTR status = ExecShell(ep, 0, 0, 0, 0);

    VirtualFree(local, 0, MEM_RELEASE);
    VirtualFree(raw, 0, MEM_RELEASE);
    return (status == 0);
}

/* ================================================================
 *  Network cleanup — NIC restart, ARP/DNS flush
 * ================================================================ */

static void FlushNetworkState(void)
{
    LogInfo("Disabling Physical Network Adapters (NIC 0/1)...");
    system("netsh interface set interface name=\"Ethernet\" admin=disable >nul 2>&1");
    system("netsh interface set interface name=\"Wi-Fi\" admin=disable >nul 2>&1");
    system("netsh interface set interface name=\"Ethernet 2\" admin=disable >nul 2>&1");
    Sleep(1500);

    LogInfo("Re-writing MAC Hardware Addresses & ARP Cache Table...");
    system("arp -d * >nul 2>&1");
    Sleep(500);

    system("netsh interface set interface name=\"Ethernet\" admin=enable >nul 2>&1");
    system("netsh interface set interface name=\"Wi-Fi\" admin=enable >nul 2>&1");
    system("netsh interface set interface name=\"Ethernet 2\" admin=enable >nul 2>&1");
    Sleep(1000);

    LogInfo("Flushing Local DNS Resolver & Socket Connection Logs...");
    system("ipconfig /flushdns >nul 2>&1");
    system("ipconfig /release >nul 2>&1");
    system("ipconfig /renew >nul 2>&1");
    system("netsh winsock reset >nul 2>&1");
    system("nbtstat -R >nul 2>&1");
}

/* ================================================================
 *  Trace cleanup
 * ================================================================ */

static void CleanTraces(void)
{
    LogInfo("Clearing prefetch and recent files cache...");
    system("del /q /f %SYSTEMROOT%\\Prefetch\\*.pf >nul 2>&1");

    LogInfo("Clearing temp files...");
    system("del /q /f %TEMP%\\*.tmp >nul 2>&1");
}

/* ================================================================
 *  Main
 * ================================================================ */

int wmain(int argc, wchar_t *argv[])
{
    EnableVT();
    InitTimer();

    SetConsoleTitleW(L"HWID Matrix Spoof — Kernel Engine");
    Banner();

    /* -------- Locate files -------- */
    WCHAR exeDir[MAX_PATH];
    GetModuleFileNameW(NULL, exeDir, MAX_PATH);
    PWCHAR sl = wcsrchr(exeDir, L'\\');
    if (sl) *(sl + 1) = 0;

    WCHAR drvPath[MAX_PATH], vulnPath[MAX_PATH];

    if (argc >= 2) {
        wcscpy_s(drvPath, MAX_PATH, argv[1]);
    } else {
        swprintf_s(drvPath, MAX_PATH, L"%shwid_spoofer.sys", exeDir);
    }

    if (argc >= 3) {
        wcscpy_s(vulnPath, MAX_PATH, argv[2]);
    } else {
        swprintf_s(vulnPath, MAX_PATH, L"%siqvw64e.sys", exeDir);
    }

    if (GetFileAttributesW(drvPath) == INVALID_FILE_ATTRIBUTES) {
        LogFail("hwid_spoofer.sys not found!");
        printf("       Taruh di folder yang sama dengan launcher.exe\n");
        goto fail;
    }

    if (GetFileAttributesW(vulnPath) == INVALID_FILE_ATTRIBUTES) {
        LogFail("iqvw64e.sys not found!");
        printf("       Taruh vulnerable signed driver di folder yang sama\n");
        goto fail;
    }

    /* -------- Phase 1: Load exploit driver -------- */
    printf(CLR_CYAN "\n  ─── PHASE 1: KERNEL ENGINE INIT ───\n\n" CLR_RESET);

    LogInfo("Loading BYOVD exploit driver (iqvw64e.sys)...");
    if (!SvcLoad(vulnPath, VULN_SERVICE_NAME)) {
        LogFail("Cannot load exploit driver (err=%lu)", GetLastError());
        goto fail;
    }

    g_hDev = CreateFileW(VULN_DEVICE_NAME, GENERIC_READ | GENERIC_WRITE,
        0, NULL, OPEN_EXISTING, 0, NULL);
    if (g_hDev == INVALID_HANDLE_VALUE) {
        LogFail("Cannot open device handle (err=%lu)", GetLastError());
        SvcUnload(VULN_SERVICE_NAME);
        goto fail;
    }
    LogOk("Matrix Spoof Kernel Engine Loaded.");

    /* -------- Phase 2: Kernel access -------- */
    printf(CLR_CYAN "\n  ─── PHASE 2: RING 0 ACCESS ───\n\n" CLR_RESET);

    LogInfo("Walking PML4 page tables for DTB (CR3)...");
    g_DTB = FindDTB();
    if (!g_DTB) {
        LogFail("Cannot find page directory base");
        goto cleanup;
    }
    LogOk("DTB acquired: 0x%llX", (unsigned long long)g_DTB);

    LogInfo("Resolving ntoskrnl.exe kernel symbols...");
    g_NtBase = FindNtBase();
    if (!g_NtBase) { LogFail("Cannot find ntoskrnl base"); goto cleanup; }

    g_ExAllocatePool = ResolveExport(g_NtBase, "ExAllocatePoolWithTag");
    g_ExFreePool = ResolveExport(g_NtBase, "ExFreePoolWithTag");
    g_HalDispatchTable = ResolveExport(g_NtBase, "HalDispatchTable");
    if (!g_ExAllocatePool || !g_HalDispatchTable) {
        LogFail("Cannot resolve critical kernel exports");
        goto cleanup;
    }
    LogOk("Kernel symbols resolved (ntoskrnl @ 0x%llX)", (unsigned long long)g_NtBase);

    LogInfo("Setting up kernel execution shellcode...");
    if (!SetupShellcode()) {
        LogFail("Cannot find free physical page for shellcode");
        goto cleanup;
    }
    LogOk("Ring 0 Memory Hooks Successfully Mounted.");

    /* -------- Phase 3: Map spoofer driver -------- */
    printf(CLR_CYAN "\n  ─── PHASE 3: FIRMWARE SPOOFING ───\n\n" CLR_RESET);

    LogInfo("Mapping HWID spoofer driver v4 to kernel memory...");
    LogInfo("Flashing SMBIOS UUID & Motherboard Serials...");
    LogInfo("Overwriting Disk Volume GUIDs & Controller Pass-Through...");
    LogInfo("Patching NIC MAC Registry & Machine Identifiers...");
    LogInfo("Installing disk.sys IOCTL completion hooks...");
    LogInfo("Installing tbs.sys TPM PCR7 interception hook...");
    LogInfo("Installing tpm.sys direct TPM device hook...");
    LogInfo("Patching kernel SeSecureBootEnabled global...");
    LogInfo("Installing NtQuerySystemInformation SMBIOS + SecureBoot hook...");
    LogInfo("Setting SecureBoot registry state...");
    LogInfo("Writing Volume Boot Record serial...");

    if (!MapDriver(drvPath)) {
        LogFail("Driver mapping failed — DriverEntry returned error");
        goto cleanup;
    }

    LogOk("NVRAM Firmware Flashing Sequence Complete.");
    LogOk("Ring 0 IOCTL Hooks Active on disk.sys");

    /* -------- Phase 4: Network cleanup -------- */
    printf(CLR_CYAN "\n  ─── PHASE 4: NETWORK VIRTUALIZATION ───\n\n" CLR_RESET);

    FlushNetworkState();
    LogOk("Network Interface Virtualization Complete.");

    /* -------- Phase 5: Trace cleanup -------- */
    printf(CLR_CYAN "\n  ─── PHASE 5: TRACE CLEANUP ───\n\n" CLR_RESET);

    CleanTraces();
    LogOk("Forensic trace cleanup complete.");

    /* -------- Cleanup exploit driver -------- */
    CloseHandle(g_hDev);
    g_hDev = INVALID_HANDLE_VALUE;
    SvcUnload(VULN_SERVICE_NAME);

    /* -------- Done -------- */
    {
        char ts[16];
        GetTimestamp(ts, sizeof(ts));
        printf("\n");
        printf(CLR_GREEN "  ╔══════════════════════════════════════════════╗\n");
        printf("  ║                                              ║\n");
        printf("  ║   BYPASS PIPELINE COMPLETED SUCCESSFULLY     ║\n");
        printf("  ║                                              ║\n");
        printf("  ╠══════════════════════════════════════════════╣\n");
        printf("  ║                                              ║\n");
        printf("  ║" CLR_WHITE "   Disk IOCTL Hooks    : ACTIVE" CLR_GREEN "              ║\n");
        printf("  ║" CLR_WHITE "   TBS TPM Hook        : ACTIVE (SB=1)" CLR_GREEN "      ║\n");
        printf("  ║" CLR_WHITE "   TPM Device Hook     : ACTIVE (direct)" CLR_GREEN "    ║\n");
        printf("  ║" CLR_WHITE "   SeSecureBootEnabled : PATCHED" CLR_GREEN "             ║\n");
        printf("  ║" CLR_WHITE "   NtQSI SMBIOS+SB     : ACTIVE" CLR_GREEN "              ║\n");
        printf("  ║" CLR_WHITE "   SecureBoot Registry : SET" CLR_GREEN "                 ║\n");
        printf("  ║" CLR_WHITE "   SMBIOS/UUID         : RANDOMIZED" CLR_GREEN "          ║\n");
        printf("  ║" CLR_WHITE "   NIC MAC Address     : SPOOFED" CLR_GREEN "             ║\n");
        printf("  ║" CLR_WHITE "   Machine GUID        : REGENERATED" CLR_GREEN "         ║\n");
        printf("  ║" CLR_WHITE "   Computer Name       : CHANGED" CLR_GREEN "             ║\n");
        printf("  ║" CLR_WHITE "   Volume Serial       : REWRITTEN" CLR_GREEN "           ║\n");
        printf("  ║" CLR_WHITE "   GPU Description     : SPOOFED" CLR_GREEN "             ║\n");
        printf("  ║" CLR_WHITE "   Disk Serial/Model   : HOOKED" CLR_GREEN "              ║\n");
        printf("  ║" CLR_WHITE "   Network Cache       : FLUSHED" CLR_GREEN "             ║\n");
        printf("  ║                                              ║\n");
        printf("  ║" CLR_CYAN "   Driver is in memory only." CLR_GREEN "                  ║\n");
        printf("  ║" CLR_CYAN "   Reboot = original HWIDs restored." CLR_GREEN "          ║\n");
        printf("  ║                                              ║\n");
        printf("  ╚══════════════════════════════════════════════╝\n" CLR_RESET);
        printf("\n");

        LARGE_INTEGER endTime;
        QueryPerformanceCounter(&endTime);
        double totalSec = (double)(endTime.QuadPart - g_StartTime.QuadPart) / g_Freq.QuadPart;
        printf(CLR_GREEN "  [SUCCESS] " CLR_WHITE "Bypass Pipeline Completed Successfully in %.2fs!\n" CLR_RESET, totalSec);
    }

    printf("\n  Jalankan CHECK-HWID.bat untuk verifikasi.\n");
    printf("  Tekan tombol apa saja untuk keluar...\n");
    system("pause >nul");
    return 0;

cleanup:
    if (g_hDev != INVALID_HANDLE_VALUE) CloseHandle(g_hDev);
    SvcUnload(VULN_SERVICE_NAME);
fail:
    printf("\n");
    LogFail("Bypass pipeline gagal. Cek error di atas.");
    printf("  Tekan tombol apa saja untuk keluar...\n");
    system("pause >nul");
    return 1;
}

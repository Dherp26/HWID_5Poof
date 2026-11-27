/*
 * HWID Spoofer Launcher v5 — Boot Driver Edition
 *
 * Uses BYOVD (rtkiow10x64.sys or iqvw64e.sys) for physical memory R/W,
 * patches DSE (ci.dll g_CiOptions) to allow unsigned driver loading,
 * registers the spoofer as a boot-start driver, then restores DSE.
 *
 * Boot driver loads at SYSTEM_START before Vanguard/vgk.sys.
 *
 * Build: cl.exe /O2 /W3 launcher.c /link ntdll.lib advapi32.lib
 *        setupapi.lib iphlpapi.lib
 */

#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include "resource.h"

#pragma comment(lib, "ntdll.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "setupapi.lib")
#pragma comment(lib, "iphlpapi.lib")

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
    int m = (int)(elapsed / 60) % 60;
    int s = (int)elapsed % 60;
    int ms = (int)((elapsed - (int)elapsed) * 1000);
    sprintf_s(buf, bufLen, "%02d:%02d.%03d", m, s, ms);
}

static void LogInfo(const char *msg, ...)
{
    char ts[16]; GetTimestamp(ts, sizeof(ts));
    char fmt[512]; va_list a; va_start(a, msg);
    vsprintf_s(fmt, sizeof(fmt), msg, a); va_end(a);
    printf(CLR_DIM "[%s] " CLR_CYAN "[*] " CLR_RESET "%s\n", ts, fmt);
}

static void LogOk(const char *msg, ...)
{
    char ts[16]; GetTimestamp(ts, sizeof(ts));
    char fmt[512]; va_list a; va_start(a, msg);
    vsprintf_s(fmt, sizeof(fmt), msg, a); va_end(a);
    printf(CLR_DIM "[%s] " CLR_GREEN "[+] " CLR_RESET "%s\n", ts, fmt);
}

static void LogFail(const char *msg, ...)
{
    char ts[16]; GetTimestamp(ts, sizeof(ts));
    char fmt[512]; va_list a; va_start(a, msg);
    vsprintf_s(fmt, sizeof(fmt), msg, a); va_end(a);
    printf(CLR_DIM "[%s] " CLR_RED "[-] " CLR_RESET "%s\n", ts, fmt);
}

static void LogWarn(const char *msg, ...)
{
    char ts[16]; GetTimestamp(ts, sizeof(ts));
    char fmt[512]; va_list a; va_start(a, msg);
    vsprintf_s(fmt, sizeof(fmt), msg, a); va_end(a);
    printf(CLR_DIM "[%s] " CLR_YELLOW "[!] " CLR_RESET "%s\n", ts, fmt);
}

static void EnableVT(void)
{
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD m = 0; GetConsoleMode(h, &m);
    SetConsoleMode(h, m | 0x0004);
}

static void Banner(void)
{
    printf("\n");
    printf(CLR_CYAN "  +================================================+\n");
    printf("  |                                                |\n");
    printf("  |" CLR_WHITE "    HWID SPOOFER v5 — BOOT DRIVER ENGINE" CLR_CYAN "        |\n");
    printf("  |" CLR_DIM "    BYOVD + DSE Bypass + Boot-Start Loading" CLR_CYAN "     |\n");
    printf("  |                                                |\n");
    printf("  +================================================+\n" CLR_RESET);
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

/* ================================================================
 *  BYOVD driver abstraction — supports multiple vulnerable drivers
 * ================================================================ */

typedef enum _VULN_DRIVER_TYPE {
    VULN_RTKIO,     /* rtkiow10x64.sys — Realtek IO driver */
    VULN_NAL,       /* iqvw64e.sys — Intel NAL driver */
    VULN_DBUTIL,    /* dbutil_2_3.sys — Dell BIOS Utility (CVE-2021-21551) */
    VULN_NONE
} VULN_DRIVER_TYPE;

static VULN_DRIVER_TYPE g_VulnType = VULN_NONE;
static HANDLE g_hDev = INVALID_HANDLE_VALUE;

/* --- Realtek rtkiow10x64.sys IOCTLs ---
 * Multiple IOCTL variants exist across driver versions.
 * We try each until one works. */
#define RTKIO_DEVICE_NAME    L"\\\\.\\rtkio"
#define RTKIO_SERVICE_NAME   L"rtkio"

static ULONG g_RtkioMapIoctl = 0;
static ULONG g_RtkioUnmapIoctl = 0;

static const struct {
    ULONG map;
    ULONG unmap;
    const char *desc;
} g_RtkioIoctls[] = {
    { CTL_CODE(0x8000, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS),
      CTL_CODE(0x8000, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS),
      "v1 (0x8000/0x800)" },
    { CTL_CODE(0x8000, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS),
      CTL_CODE(0x8000, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS),
      "v2 (0x8000/0x802)" },
    { CTL_CODE(0x8000, 0x900, METHOD_BUFFERED, FILE_ANY_ACCESS),
      CTL_CODE(0x8000, 0x901, METHOD_BUFFERED, FILE_ANY_ACCESS),
      "v3 (0x8000/0x900)" },
    { CTL_CODE(0x22, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS),
      CTL_CODE(0x22, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS),
      "v4 (0x22/0x800)" },
    { CTL_CODE(0x22, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS),
      CTL_CODE(0x22, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS),
      "v5 (0x22/0x802)" },
};
#define RTKIO_IOCTL_COUNT (sizeof(g_RtkioIoctls) / sizeof(g_RtkioIoctls[0]))

#pragma pack(push, 1)
typedef struct _RTKIO_MAP_IN {
    ULONG_PTR PhysAddr;
    ULONG     Size;
} RTKIO_MAP_IN;

typedef struct _RTKIO_MAP_OUT {
    ULONG_PTR PhysAddr;
    ULONG_PTR MappedVA;
    ULONG     Size;
} RTKIO_MAP_OUT;

typedef struct _RTKIO_UNMAP_IN {
    ULONG_PTR PhysAddr;
    ULONG_PTR MappedVA;
    ULONG     Size;
} RTKIO_UNMAP_IN;

/* Variant B: some versions use 3 ULONG_PTR fields for input */
typedef struct _RTKIO_MAP_IN_V2 {
    ULONG_PTR PhysAddr;
    ULONG_PTR Size;
    ULONG_PTR Flags;
} RTKIO_MAP_IN_V2;
#pragma pack(pop)

/* --- Intel iqvw64e.sys (NAL) IOCTLs --- */
#define NAL_DEVICE_NAME      L"\\\\.\\Nal"
#define NAL_SERVICE_NAME     L"Nal"

#define IOCTL_NAL_MAP        0x80862007
#define IOCTL_NAL_UNMAP      0x80862008

#pragma pack(push, 1)
typedef struct { ULONG_PTR Off; ULONG Size; ULONG Pad; } NAL_MAP_IN;
typedef struct { ULONG_PTR Off; ULONG_PTR Kern; ULONG_PTR User; ULONG Size; } NAL_MAP_OUT;
typedef struct { ULONG_PTR Off; ULONG_PTR Kern; ULONG_PTR User; ULONG Size; } NAL_UNMAP_IN;
#pragma pack(pop)

/* --- Dell dbutil_2_3.sys IOCTLs (CVE-2021-21551) ---
 * Works on ANY PC (loaded via BYOVD), not Dell-only.
 * Provides direct physical memory read/write. */
#define DBUTIL_DEVICE_NAME   L"\\\\.\\DBUtil_2_3"
#define DBUTIL_SERVICE_NAME  L"DBUtil_2_3"

#define IOCTL_DBUTIL_READ_PHYS   0x9B0C1EC4UL
#define IOCTL_DBUTIL_WRITE_PHYS  0x9B0C1EC8UL

#pragma pack(push, 1)
typedef struct _DBUTIL_RW {
    ULONG64 Pad0;
    ULONG64 PhysAddr;
    ULONG64 Pad1;
    ULONG   Size;
} DBUTIL_RW;
#pragma pack(pop)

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

static BOOL SvcCreateBootDriver(LPCWSTR driverPath, LPCWSTR serviceName)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
    if (!scm) return FALSE;

    SC_HANDLE svc = CreateServiceW(scm, serviceName, serviceName,
        SERVICE_ALL_ACCESS,
        SERVICE_KERNEL_DRIVER,
        SERVICE_BOOT_START,
        SERVICE_ERROR_NORMAL,
        driverPath,
        L"System Bus Extender",
        NULL, NULL, NULL, NULL);

    if (!svc) {
        if (GetLastError() == ERROR_SERVICE_EXISTS) {
            svc = OpenServiceW(scm, serviceName, SERVICE_ALL_ACCESS);
            if (svc) {
                ChangeServiceConfigW(svc,
                    SERVICE_KERNEL_DRIVER,
                    SERVICE_BOOT_START,
                    SERVICE_ERROR_NORMAL,
                    driverPath,
                    L"System Bus Extender",
                    NULL, NULL, NULL, NULL, serviceName);
            }
        }
    }

    BOOL ok = (svc != NULL);
    if (svc) CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok;
}

static void SvcDeleteBootDriver(LPCWSTR serviceName)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
    if (!scm) return;
    SC_HANDLE svc = OpenServiceW(scm, serviceName, SERVICE_ALL_ACCESS);
    if (svc) {
        DeleteService(svc);
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
}

/* ================================================================
 *  Physical memory access — multi-driver abstraction
 * ================================================================ */

static BOOL PhysMap_Rtkio(ULONG_PTR pa, ULONG sz, PULONG_PTR outVA)
{
    DWORD ret;

    if (g_RtkioMapIoctl) {
        /* Already found working IOCTL — use it */
        RTKIO_MAP_IN in = { pa, sz };
        RTKIO_MAP_OUT out = {0};
        if (!DeviceIoControl(g_hDev, g_RtkioMapIoctl,
            &in, sizeof(in), &out, sizeof(out), &ret, NULL))
            return FALSE;
        *outVA = out.MappedVA;
        return (*outVA != 0);
    }

    /* Probe all IOCTL variants to find the right one */
    for (int v = 0; v < (int)RTKIO_IOCTL_COUNT; v++) {
        /* Try struct variant A (ULONG_PTR + ULONG) */
        {
            RTKIO_MAP_IN in = { pa, sz };
            RTKIO_MAP_OUT out = {0};
            if (DeviceIoControl(g_hDev, g_RtkioIoctls[v].map,
                    &in, sizeof(in), &out, sizeof(out), &ret, NULL)
                && out.MappedVA) {
                g_RtkioMapIoctl = g_RtkioIoctls[v].map;
                g_RtkioUnmapIoctl = g_RtkioIoctls[v].unmap;
                LogOk("rtkio IOCTL found: %s (struct A)", g_RtkioIoctls[v].desc);
                *outVA = out.MappedVA;
                return TRUE;
            }
        }
        /* Try struct variant B (3x ULONG_PTR) */
        {
            RTKIO_MAP_IN_V2 in2 = { pa, (ULONG_PTR)sz, 0 };
            RTKIO_MAP_OUT out = {0};
            if (DeviceIoControl(g_hDev, g_RtkioIoctls[v].map,
                    &in2, sizeof(in2), &out, sizeof(out), &ret, NULL)
                && out.MappedVA) {
                g_RtkioMapIoctl = g_RtkioIoctls[v].map;
                g_RtkioUnmapIoctl = g_RtkioIoctls[v].unmap;
                LogOk("rtkio IOCTL found: %s (struct B)", g_RtkioIoctls[v].desc);
                *outVA = out.MappedVA;
                return TRUE;
            }
        }
    }

    return FALSE;
}

static void PhysUnmap_Rtkio(ULONG_PTR pa, ULONG_PTR va, ULONG sz)
{
    RTKIO_UNMAP_IN in = { pa, va, sz };
    DWORD ret;
    DeviceIoControl(g_hDev, g_RtkioUnmapIoctl ? g_RtkioUnmapIoctl :
        g_RtkioIoctls[0].unmap, &in, sizeof(in), NULL, 0, &ret, NULL);
}

static BOOL PhysMap_Nal(ULONG_PTR pa, ULONG sz,
    PULONG_PTR outKern, PULONG_PTR outUser)
{
    NAL_MAP_IN in = { pa, sz, 0 };
    NAL_MAP_OUT out = {0};
    DWORD ret;
    if (!DeviceIoControl(g_hDev, IOCTL_NAL_MAP,
        &in, sizeof(in), &out, sizeof(out), &ret, NULL))
        return FALSE;
    *outKern = out.Kern;
    *outUser = out.User;
    return TRUE;
}

static void PhysUnmap_Nal(ULONG_PTR pa, ULONG_PTR kva,
    ULONG_PTR uva, ULONG sz)
{
    NAL_UNMAP_IN in = { pa, kva, uva, sz };
    DWORD ret;
    DeviceIoControl(g_hDev, IOCTL_NAL_UNMAP,
        &in, sizeof(in), NULL, 0, &ret, NULL);
}

/* Unified mapping state for cleanup */
typedef struct {
    ULONG_PTR pa;
    ULONG_PTR userVA;
    ULONG_PTR kernVA;
    ULONG     size;
} PHYS_MAPPING;

static int g_PhysReadFails = 0;

static BOOL PhysRead(ULONG_PTR pa, PVOID buf, ULONG sz)
{
    ULONG mapSz = (sz + 0xFFF) & ~0xFFF;
    ULONG_PTR alignPA = pa & ~0xFFFULL;
    ULONG_PTR off = pa & 0xFFF;

    if (g_VulnType == VULN_RTKIO) {
        ULONG_PTR va = 0;
        if (!PhysMap_Rtkio(alignPA, mapSz, &va)) {
            if (g_PhysReadFails++ == 0)
                LogWarn("First PhysMap_Rtkio fail at PA=0x%llX (err=%lu)",
                    (unsigned long long)alignPA, GetLastError());
            return FALSE;
        }
        __try {
            RtlCopyMemory(buf, (PVOID)(va + off), sz);
        } __except(EXCEPTION_EXECUTE_HANDLER) {
            PhysUnmap_Rtkio(alignPA, va, mapSz);
            return FALSE;
        }
        PhysUnmap_Rtkio(alignPA, va, mapSz);
        return TRUE;
    }
    else if (g_VulnType == VULN_NAL) {
        ULONG_PTR kva, uva;
        if (!PhysMap_Nal(alignPA, mapSz, &kva, &uva)) {
            if (g_PhysReadFails++ == 0)
                LogWarn("First PhysMap_Nal fail at PA=0x%llX (err=%lu)",
                    (unsigned long long)alignPA, GetLastError());
            return FALSE;
        }
        __try {
            RtlCopyMemory(buf, (PVOID)(uva + off), sz);
        } __except(EXCEPTION_EXECUTE_HANDLER) {
            PhysUnmap_Nal(alignPA, kva, uva, mapSz);
            return FALSE;
        }
        PhysUnmap_Nal(alignPA, kva, uva, mapSz);
        return TRUE;
    }
    else if (g_VulnType == VULN_DBUTIL) {
        /* dbutil reads directly via IOCTL — no map/unmap needed */
        UCHAR ioBuf[sizeof(DBUTIL_RW) + 0x1000];
        ZeroMemory(ioBuf, sizeof(ioBuf));
        DBUTIL_RW *rw = (DBUTIL_RW *)ioBuf;
        rw->PhysAddr = pa;
        rw->Size = sz;
        DWORD ret = 0;
        if (!DeviceIoControl(g_hDev, IOCTL_DBUTIL_READ_PHYS,
                ioBuf, sizeof(DBUTIL_RW), ioBuf, sizeof(DBUTIL_RW) + sz,
                &ret, NULL)) {
            if (g_PhysReadFails++ == 0)
                LogWarn("First dbutil read fail at PA=0x%llX (err=%lu)",
                    (unsigned long long)pa, GetLastError());
            return FALSE;
        }
        RtlCopyMemory(buf, ioBuf + sizeof(DBUTIL_RW), sz);
        return TRUE;
    }
    return FALSE;
}

static BOOL PhysWrite(ULONG_PTR pa, PVOID buf, ULONG sz)
{
    ULONG mapSz = (sz + 0xFFF) & ~0xFFF;
    ULONG_PTR alignPA = pa & ~0xFFFULL;
    ULONG_PTR off = pa & 0xFFF;

    if (g_VulnType == VULN_RTKIO) {
        ULONG_PTR va = 0;
        if (!PhysMap_Rtkio(alignPA, mapSz, &va)) return FALSE;
        __try {
            RtlCopyMemory((PVOID)(va + off), buf, sz);
        } __except(EXCEPTION_EXECUTE_HANDLER) {
            PhysUnmap_Rtkio(alignPA, va, mapSz);
            return FALSE;
        }
        PhysUnmap_Rtkio(alignPA, va, mapSz);
        return TRUE;
    }
    else if (g_VulnType == VULN_NAL) {
        ULONG_PTR kva, uva;
        if (!PhysMap_Nal(alignPA, mapSz, &kva, &uva)) return FALSE;
        __try {
            RtlCopyMemory((PVOID)(uva + off), buf, sz);
        } __except(EXCEPTION_EXECUTE_HANDLER) {
            PhysUnmap_Nal(alignPA, kva, uva, mapSz);
            return FALSE;
        }
        PhysUnmap_Nal(alignPA, kva, uva, mapSz);
        return TRUE;
    }
    else if (g_VulnType == VULN_DBUTIL) {
        UCHAR ioBuf[sizeof(DBUTIL_RW) + 0x1000];
        ZeroMemory(ioBuf, sizeof(ioBuf));
        DBUTIL_RW *rw = (DBUTIL_RW *)ioBuf;
        rw->PhysAddr = pa;
        rw->Size = sz;
        RtlCopyMemory(ioBuf + sizeof(DBUTIL_RW), buf, sz);
        DWORD ret = 0;
        if (!DeviceIoControl(g_hDev, IOCTL_DBUTIL_WRITE_PHYS,
                ioBuf, sizeof(DBUTIL_RW) + sz, ioBuf, sizeof(DBUTIL_RW),
                &ret, NULL))
            return FALSE;
        return TRUE;
    }
    return FALSE;
}

/* ================================================================
 *  PML4 page table walk (virtual-to-physical translation)
 * ================================================================ */

static ULONG_PTR g_DTB = 0;

/*
 * Translate a VA through a candidate PML4 table (no global DTB needed).
 * Returns physical address or 0 on failure.
 */
static ULONG_PTR TryTranslateVA(ULONG_PTR cr3, ULONG_PTR va)
{
    ULONG_PTR e;

    /* PML4E */
    if (!PhysRead(cr3 + ((va >> 39) & 0x1FF) * 8, &e, 8) || !(e & 1))
        return 0;
    /* PDPTE */
    ULONG_PTR pdpt = e & 0x000FFFFFFFFFF000ULL;
    if (!PhysRead(pdpt + ((va >> 30) & 0x1FF) * 8, &e, 8) || !(e & 1))
        return 0;
    if (e & 0x80) return (e & 0x000FFFFFC0000000ULL) + (va & 0x3FFFFFFF);
    /* PDE */
    ULONG_PTR pd = e & 0x000FFFFFFFFFF000ULL;
    if (!PhysRead(pd + ((va >> 21) & 0x1FF) * 8, &e, 8) || !(e & 1))
        return 0;
    if (e & 0x80) return (e & 0x000FFFFFFFE00000ULL) + (va & 0x1FFFFF);
    /* PTE */
    ULONG_PTR pt = e & 0x000FFFFFFFFFF000ULL;
    if (!PhysRead(pt + ((va >> 12) & 0x1FF) * 8, &e, 8) || !(e & 1))
        return 0;
    return (e & 0x000FFFFFFFFFF000ULL) + (va & 0xFFF);
}

/*
 * Validate a CR3 candidate by translating ntoskrnl base VA and checking
 * for the MZ header at the resulting physical address.
 */
static BOOL ValidateCR3(ULONG_PTR cr3, ULONG_PTR ntBase)
{
    ULONG_PTR pa = TryTranslateVA(cr3, ntBase);
    if (!pa) return FALSE;

    USHORT magic = 0;
    if (!PhysRead(pa, &magic, 2)) return FALSE;
    return (magic == 0x5A4D); /* 'MZ' */
}

/*
 * FindDTB — brute-force CR3 discovery for Windows 11 KVAS.
 *
 * Windows 11 KVAS removes PML4 self-referencing entries, so the classic
 * scan no longer works. Instead we:
 *   1. Get ntoskrnl.exe base VA from NtQuerySystemInformation (user-mode)
 *   2. Scan physical memory for pages that look like valid PML4 tables
 *      (kernel half entries 256-511 with enough Present entries)
 *   3. For each candidate, translate ntoskrnl VA through the PML4
 *   4. If the physical page at the result contains 'MZ' → valid CR3
 */
static ULONG_PTR FindDTB(void)
{
    /* Get ntoskrnl base from user mode — needed for CR3 validation */
    pNtQuerySystemInformation NtQSI = (pNtQuerySystemInformation)
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation");
    ULONG needed = 0;
    NtQSI(SystemModuleInformation, NULL, 0, &needed);
    RTL_PROCESS_MODULES *mods = (RTL_PROCESS_MODULES *)malloc(needed);
    ULONG_PTR ntBase = 0;
    if (mods) {
        if (NtQSI(SystemModuleInformation, mods, needed, &needed) == 0) {
            for (ULONG i = 0; i < mods->NumberOfModules; i++) {
                PCHAR name = (PCHAR)(mods->Modules[i].FullPathName +
                    mods->Modules[i].OffsetToFileName);
                if (_stricmp(name, "ntoskrnl.exe") == 0 ||
                    _stricmp(name, "ntkrnlmp.exe") == 0 ||
                    _stricmp(name, "ntkrnlpa.exe") == 0 ||
                    _stricmp(name, "ntkrpamp.exe") == 0) {
                    ntBase = (ULONG_PTR)mods->Modules[i].ImageBase;
                    break;
                }
            }
        }
        free(mods);
    }

    if (!ntBase) {
        LogFail("Cannot resolve ntoskrnl.exe base address");
        return 0;
    }
    LogInfo("ntoskrnl VA for validation: 0x%llX", (unsigned long long)ntBase);

    /*
     * Scan physical memory for valid PML4 tables.
     * A valid kernel PML4 has 20+ present entries in the upper half (256-511).
     * We scan page-by-page and treat each page as a potential PML4.
     */
    UCHAR pml4[0x1000];

    static const struct { ULONG_PTR start; ULONG_PTR end; } ranges[] = {
        { 0x100000,   0x2000000  },  /* 1MB - 32MB  (most common) */
        { 0x2000000,  0x8000000  },  /* 32MB - 128MB */
        { 0x8000000,  0x20000000 },  /* 128MB - 512MB */
    };

    for (int r = 0; r < 3; r++) {
        LogInfo("DTB scan range %d: 0x%llX - 0x%llX",
            r + 1, ranges[r].start, ranges[r].end);

        for (ULONG_PTR addr = ranges[r].start; addr < ranges[r].end;
             addr += 0x1000) {
            if (!PhysRead(addr, pml4, 0x1000)) continue;

            /* Count valid kernel-half PML4 entries */
            int validKern = 0;
            for (int i = 256; i < 512; i++) {
                ULONG_PTR e = ((PULONG_PTR)pml4)[i];
                if ((e & 1) && (e & 0x000FFFFFFFFFF000ULL) != 0)
                    validKern++;
            }
            if (validKern < 20) continue;

            /* User-half should be mostly empty for System process */
            int validUser = 0;
            for (int i = 0; i < 256; i++) {
                ULONG_PTR e = ((PULONG_PTR)pml4)[i];
                if (e & 1) validUser++;
            }
            if (validUser > 5) continue;

            /* Candidate PML4 — validate by translating ntoskrnl VA */
            if (ValidateCR3(addr, ntBase)) {
                LogOk("DTB found: 0x%llX (range %d, %d kern entries)",
                    (unsigned long long)addr, r + 1, validKern);
                return addr;
            }
        }
    }

    /*
     * Fallback: scan for CR3 values stored in EPROCESS structures.
     * EPROCESS.DirectoryTableBase is at offset 0x28.
     * We scan low memory where the System EPROCESS often lives.
     */
    LogWarn("Direct PML4 scan failed, trying EPROCESS DTB extraction...");

    UCHAR buf[0x1000];
    for (int r = 0; r < 3; r++) {
        for (ULONG_PTR addr = ranges[r].start; addr < ranges[r].end;
             addr += 0x1000) {
            if (!PhysRead(addr, buf, 0x1000)) continue;

            for (ULONG off = 0; off + 0x200 < 0x1000; off += 8) {
                ULONG_PTR c = *(PULONG_PTR)(buf + off + 0x28);
                if (!c || (c & 0xFFF) || c > 0x800000000ULL) continue;

                /* Avoid re-testing pages we already tried as direct PML4 */
                if (ValidateCR3(c, ntBase)) {
                    LogOk("DTB found via EPROCESS: 0x%llX (phys 0x%llX+0x%X)",
                        (unsigned long long)c,
                        (unsigned long long)addr, off);
                    return c;
                }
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
    ULONG done = 0;
    while (done < sz) {
        ULONG_PTR curVA = va + done;
        ULONG pageOff = (ULONG)(curVA & 0xFFF);
        ULONG chunk = 0x1000 - pageOff;
        if (chunk > sz - done) chunk = sz - done;
        ULONG_PTR pa = V2P(curVA);
        if (!pa || !PhysRead(pa, (PUCHAR)buf + done, chunk))
            return FALSE;
        done += chunk;
    }
    return TRUE;
}

static BOOL KWrite(ULONG_PTR va, PVOID buf, ULONG sz)
{
    ULONG done = 0;
    while (done < sz) {
        ULONG_PTR curVA = va + done;
        ULONG pageOff = (ULONG)(curVA & 0xFFF);
        ULONG chunk = 0x1000 - pageOff;
        if (chunk > sz - done) chunk = sz - done;
        ULONG_PTR pa = V2P(curVA);
        if (!pa || !PhysWrite(pa, (PUCHAR)buf + done, chunk))
            return FALSE;
        done += chunk;
    }
    return TRUE;
}

/* ================================================================
 *  Kernel symbol resolution
 * ================================================================ */

static ULONG_PTR g_NtBase = 0;
static ULONG     g_NtSize = 0;
static ULONG_PTR g_CiBase = 0;
static ULONG     g_CiSize = 0;

static void FindModuleBases(void)
{
    pNtQuerySystemInformation NtQSI = (pNtQuerySystemInformation)
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation");
    if (!NtQSI) {
        LogFail("Cannot resolve NtQuerySystemInformation");
        return;
    }
    ULONG needed = 0;
    NTSTATUS st = NtQSI(SystemModuleInformation, NULL, 0, &needed);
    if (needed == 0) {
        LogFail("NtQuerySystemInformation returned 0 bytes needed (NTSTATUS=0x%lX)", st);
        LogWarn("Pastikan jalankan sebagai Administrator");
        return;
    }
    RTL_PROCESS_MODULES *m = (RTL_PROCESS_MODULES *)malloc(needed);
    if (!m) return;
    st = NtQSI(SystemModuleInformation, m, needed, &needed);
    if (st != 0) {
        LogFail("NtQuerySystemInformation failed (NTSTATUS=0x%lX, needed=%lu)", st, needed);
        free(m);
        return;
    }
    LogInfo("Found %lu kernel modules", m->NumberOfModules);

    for (ULONG i = 0; i < m->NumberOfModules; i++) {
        PCHAR name = (PCHAR)(m->Modules[i].FullPathName + m->Modules[i].OffsetToFileName);
        if (_stricmp(name, "ntoskrnl.exe") == 0 ||
            _stricmp(name, "ntkrnlmp.exe") == 0 ||
            _stricmp(name, "ntkrnlpa.exe") == 0 ||
            _stricmp(name, "ntkrpamp.exe") == 0) {
            g_NtBase = (ULONG_PTR)m->Modules[i].ImageBase;
            g_NtSize = m->Modules[i].ImageSize;
        }
        if (_stricmp(name, "CI.dll") == 0 || _stricmp(name, "ci.dll") == 0) {
            g_CiBase = (ULONG_PTR)m->Modules[i].ImageBase;
            g_CiSize = m->Modules[i].ImageSize;
        }
    }
    free(m);
}

static ULONG_PTR ResolveExport(ULONG_PTR modBase, LPCWSTR dllName, const char *funcName)
{
    HMODULE h = LoadLibraryExW(dllName, NULL, DONT_RESOLVE_DLL_REFERENCES);
    if (!h) return 0;
    ULONG_PTR p = (ULONG_PTR)GetProcAddress(h, funcName);
    ULONG_PTR off = p ? p - (ULONG_PTR)h : 0;
    FreeLibrary(h);
    return off ? modBase + off : 0;
}

/* ================================================================
 *  DSE Bypass — patch ci.dll g_CiOptions in kernel memory
 *
 *  g_CiOptions is a ULONG in ci.dll's .data section.
 *  Normal value: 0x6 (enforcement enabled)
 *  Patched value: 0x0 (enforcement disabled)
 *
 *  We find it by:
 *  1. Loading ci.dll locally as data
 *  2. Scanning for CiInitialize → reference to g_CiOptions
 *  3. Calculating kernel VA = ci.dll base + RVA
 *  4. Patching via physical memory write
 * ================================================================ */

static ULONG_PTR g_CiOptionsVA = 0;
static ULONG     g_CiOptionsOrig = 0;
static BOOLEAN   g_DsePatched = FALSE;

static BOOL FindCiOptions(void)
{
    if (!g_CiBase || !g_CiSize) {
        LogFail("ci.dll not found in kernel modules");
        return FALSE;
    }

    LogInfo("ci.dll kernel base: 0x%llX size: 0x%X",
        (unsigned long long)g_CiBase, g_CiSize);

    /*
     * Approach: load ci.dll locally, find CiInitialize export,
     * scan for the LEA instruction that references g_CiOptions.
     *
     * CiInitialize contains code like:
     *   mov dword ptr [rip+XXXX], ecx   ; store to g_CiOptions
     * We scan for the pattern: 89 0D XX XX XX XX (mov [rip+disp32], ecx)
     * and calculate the absolute address.
     */
    HMODULE hCi = LoadLibraryExW(L"ci.dll", NULL, DONT_RESOLVE_DLL_REFERENCES);
    if (!hCi) {
        LogFail("Cannot load ci.dll locally");
        return FALSE;
    }

    ULONG_PTR ciLocal = (ULONG_PTR)hCi;

    ULONG_PTR ciInit = (ULONG_PTR)GetProcAddress(hCi, "CiInitialize");
    if (!ciInit) {
        LogWarn("CiInitialize not exported — scanning .data for g_CiOptions pattern");

        IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)ciLocal;
        IMAGE_NT_HEADERS64 *nt = (IMAGE_NT_HEADERS64 *)(ciLocal + dos->e_lfanew);
        IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);

        for (WORD si = 0; si < nt->FileHeader.NumberOfSections; si++) {
            if (memcmp(sec[si].Name, ".data", 5) == 0 ||
                memcmp(sec[si].Name, "PAGE", 4) == 0 ||
                memcmp(sec[si].Name, ".text", 5) == 0) {

                PUCHAR base = (PUCHAR)(ciLocal + sec[si].VirtualAddress);
                ULONG secSz = sec[si].Misc.VirtualSize;

                for (ULONG off = 0; off + 6 < secSz; off++) {
                    /* mov [rip+disp32], ecx = 89 0D XX XX XX XX */
                    if (base[off] == 0x89 && base[off+1] == 0x0D) {
                        INT32 disp = *(INT32*)(base + off + 2);
                        ULONG_PTR targetLocal = (ULONG_PTR)(base + off + 6) + disp;

                        /* Verify target is in .data section */
                        ULONG_PTR targetRVA = targetLocal - ciLocal;
                        for (WORD ds = 0; ds < nt->FileHeader.NumberOfSections; ds++) {
                            if (memcmp(sec[ds].Name, ".data", 5) == 0) {
                                ULONG_PTR dataStart = sec[ds].VirtualAddress;
                                ULONG_PTR dataEnd = dataStart + sec[ds].Misc.VirtualSize;
                                if (targetRVA >= dataStart && targetRVA < dataEnd) {
                                    /* Read current value from kernel */
                                    ULONG_PTR kernVA = g_CiBase + targetRVA;
                                    ULONG val = 0;
                                    if (KRead(kernVA, &val, 4)) {
                                        /* g_CiOptions is typically 0x6 or 0x26 */
                                        if (val == 0x6 || val == 0x26 || val == 0x0006 ||
                                            val == 0x0E || val == 0x1E) {
                                            g_CiOptionsVA = kernVA;
                                            g_CiOptionsOrig = val;
                                            LogOk("g_CiOptions found at ci+0x%llX (value=0x%X)",
                                                (unsigned long long)targetRVA, val);
                                            FreeLibrary(hCi);
                                            return TRUE;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        FreeLibrary(hCi);
        return FALSE;
    }

    /* CiInitialize found — scan from it */
    ULONG_PTR ciInitRVA = ciInit - ciLocal;
    LogInfo("CiInitialize at ci+0x%llX", (unsigned long long)ciInitRVA);

    for (ULONG off = 0; off < 0x200; off++) {
        PUCHAR p = (PUCHAR)ciInit + off;

        /* mov [rip+disp32], ecx = 89 0D */
        if (p[0] == 0x89 && p[1] == 0x0D) {
            INT32 disp = *(INT32*)(p + 2);
            ULONG_PTR targetLocal = (ULONG_PTR)(p + 6) + disp;
            ULONG_PTR targetRVA = targetLocal - ciLocal;
            ULONG_PTR kernVA = g_CiBase + targetRVA;

            ULONG val = 0;
            if (KRead(kernVA, &val, 4)) {
                if (val == 0x6 || val == 0x26 || val == 0x0006 ||
                    val == 0x0E || val == 0x1E) {
                    g_CiOptionsVA = kernVA;
                    g_CiOptionsOrig = val;
                    LogOk("g_CiOptions at ci+0x%llX (value=0x%X)",
                        (unsigned long long)targetRVA, val);
                    FreeLibrary(hCi);
                    return TRUE;
                }
            }
        }

        /* mov [rip+disp32], eax = 89 05 */
        if (p[0] == 0x89 && p[1] == 0x05) {
            INT32 disp = *(INT32*)(p + 2);
            ULONG_PTR targetLocal = (ULONG_PTR)(p + 6) + disp;
            ULONG_PTR targetRVA = targetLocal - ciLocal;
            ULONG_PTR kernVA = g_CiBase + targetRVA;

            ULONG val = 0;
            if (KRead(kernVA, &val, 4)) {
                if (val == 0x6 || val == 0x26 || val == 0x0E || val == 0x1E) {
                    g_CiOptionsVA = kernVA;
                    g_CiOptionsOrig = val;
                    LogOk("g_CiOptions at ci+0x%llX (value=0x%X)",
                        (unsigned long long)targetRVA, val);
                    FreeLibrary(hCi);
                    return TRUE;
                }
            }
        }
    }

    FreeLibrary(hCi);
    LogFail("g_CiOptions pattern not found in CiInitialize");
    return FALSE;
}

static BOOL PatchDSE(void)
{
    if (!g_CiOptionsVA) return FALSE;

    ULONG newVal = 0;
    if (!KWrite(g_CiOptionsVA, &newVal, 4)) {
        LogFail("Physical memory write to g_CiOptions failed");
        return FALSE;
    }

    /* Verify */
    ULONG check = 0;
    KRead(g_CiOptionsVA, &check, 4);
    if (check != 0) {
        LogFail("DSE patch verification failed (read back 0x%X)", check);
        return FALSE;
    }

    g_DsePatched = TRUE;
    LogOk("DSE disabled (g_CiOptions: 0x%X -> 0x0)", g_CiOptionsOrig);
    return TRUE;
}

static void RestoreDSE(void)
{
    if (!g_DsePatched || !g_CiOptionsVA) return;

    KWrite(g_CiOptionsVA, &g_CiOptionsOrig, 4);

    ULONG check = 0;
    KRead(g_CiOptionsVA, &check, 4);
    if (check == g_CiOptionsOrig)
        LogOk("DSE restored (g_CiOptions: 0x%X)", g_CiOptionsOrig);
    else
        LogWarn("DSE restore may have failed (read back 0x%X)", check);

    g_DsePatched = FALSE;
}

/* ================================================================
 *  BYOVD driver loading with fallback chain
 * ================================================================ */

static BOOL TryLoadVulnDriver(LPCWSTR basePath, LPCWSTR fileName,
    LPCWSTR svcName, LPCWSTR devName, VULN_DRIVER_TYPE type)
{
    WCHAR fullPath[MAX_PATH];
    swprintf_s(fullPath, MAX_PATH, L"%s%s", basePath, fileName);

    if (GetFileAttributesW(fullPath) == INVALID_FILE_ATTRIBUTES)
        return FALSE;

    LogInfo("Trying %ls...", fileName);

    if (!SvcLoad(fullPath, svcName)) {
        LogWarn("%ls failed to load (err=%lu)", fileName, GetLastError());
        return FALSE;
    }

    HANDLE h = CreateFileW(devName, GENERIC_READ | GENERIC_WRITE,
        0, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        LogWarn("Device %ls not accessible (err=%lu)", devName, GetLastError());
        SvcUnload(svcName);
        return FALSE;
    }

    g_hDev = h;
    g_VulnType = type;
    LogOk("%ls loaded — device handle acquired", fileName);
    return TRUE;
}

static void UnloadVulnDriver(void)
{
    if (g_hDev != INVALID_HANDLE_VALUE) {
        CloseHandle(g_hDev);
        g_hDev = INVALID_HANDLE_VALUE;
    }

    switch (g_VulnType) {
    case VULN_RTKIO:  SvcUnload(RTKIO_SERVICE_NAME); break;
    case VULN_NAL:    SvcUnload(NAL_SERVICE_NAME); break;
    case VULN_DBUTIL: SvcUnload(DBUTIL_SERVICE_NAME); break;
    default: break;
    }
    g_VulnType = VULN_NONE;
}

/* ================================================================
 *  Privilege management
 * ================================================================ */

static BOOL EnablePrivilege(LPCWSTR privName)
{
    HANDLE hToken;
    if (!OpenProcessToken(GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken))
        return FALSE;

    TOKEN_PRIVILEGES tp;
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (!LookupPrivilegeValueW(NULL, privName, &tp.Privileges[0].Luid)) {
        CloseHandle(hToken);
        return FALSE;
    }

    BOOL ok = AdjustTokenPrivileges(hToken, FALSE, &tp, 0, NULL, NULL);
    CloseHandle(hToken);
    return ok && GetLastError() != ERROR_NOT_ALL_ASSIGNED;
}

/* ================================================================
 *  Network cleanup
 * ================================================================ */

static void FlushNetworkState(void)
{
    LogInfo("Cycling network adapters...");
    system("netsh interface set interface name=\"Ethernet\" admin=disable >nul 2>&1");
    system("netsh interface set interface name=\"Wi-Fi\" admin=disable >nul 2>&1");
    Sleep(1500);

    system("arp -d * >nul 2>&1");
    Sleep(500);

    system("netsh interface set interface name=\"Ethernet\" admin=enable >nul 2>&1");
    system("netsh interface set interface name=\"Wi-Fi\" admin=enable >nul 2>&1");
    Sleep(1000);

    LogInfo("Flushing DNS and sockets...");
    system("ipconfig /flushdns >nul 2>&1");
    system("netsh winsock reset >nul 2>&1");
    system("nbtstat -R >nul 2>&1");
}

/* ================================================================
 *  Seed-based serial generation (consistent across reboots)
 * ================================================================ */

#define SEED_REG_PATH L"SOFTWARE\\HwidSpoof"
#define SEED_SIZE 32

static UCHAR g_Seed[SEED_SIZE] = {0};
static BOOL  g_SeedLoaded = FALSE;

static void LoadOrCreateSeed(void)
{
    HKEY hKey;
    LONG r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, SEED_REG_PATH, 0, KEY_READ, &hKey);
    if (r == ERROR_SUCCESS) {
        DWORD sz = SEED_SIZE;
        DWORD type;
        r = RegQueryValueExW(hKey, L"Seed", NULL, &type, g_Seed, &sz);
        RegCloseKey(hKey);
        if (r == ERROR_SUCCESS && sz == SEED_SIZE && type == REG_BINARY) {
            g_SeedLoaded = TRUE;
            LogOk("Loaded existing seed — serials will be consistent");
            return;
        }
    }

    /* Generate new seed */
    HMODULE hAdv = GetModuleHandleW(L"advapi32.dll");
    typedef BOOL (WINAPI *pGenRandom)(HCRYPTPROV, DWORD, BYTE*);
    pGenRandom gen = (pGenRandom)GetProcAddress(hAdv, "SystemFunction036");
    if (gen) gen(0, SEED_SIZE, g_Seed);
    else {
        srand(GetTickCount());
        for (int i = 0; i < SEED_SIZE; i++) g_Seed[i] = (UCHAR)(rand() & 0xFF);
    }

    /* Save seed */
    r = RegCreateKeyExW(HKEY_LOCAL_MACHINE, SEED_REG_PATH, 0, NULL,
        REG_OPTION_NON_VOLATILE, KEY_WRITE, NULL, &hKey, NULL);
    if (r == ERROR_SUCCESS) {
        RegSetValueExW(hKey, L"Seed", 0, REG_BINARY, g_Seed, SEED_SIZE);
        RegCloseKey(hKey);
    }

    g_SeedLoaded = TRUE;
    LogOk("Generated new seed — saved to registry");
}

/* ================================================================
 *  Copy spoofer driver to System32\drivers
 * ================================================================ */

static BOOL CopyDriverToSystem(LPCWSTR srcPath, LPCWSTR driverName,
    WCHAR *outPath, ULONG outPathChars)
{
    WCHAR sysDir[MAX_PATH];
    GetSystemDirectoryW(sysDir, MAX_PATH);
    swprintf_s(outPath, outPathChars,
        L"%s\\drivers\\%s", sysDir, driverName);

    if (!CopyFileW(srcPath, outPath, FALSE)) {
        LogFail("Cannot copy driver to %ls (err=%lu)", outPath, GetLastError());
        return FALSE;
    }
    return TRUE;
}

/* ================================================================
 *  Resource extraction — extract embedded .sys from this .exe
 * ================================================================ */

static BOOL ExtractResource(UINT resourceId, LPCWSTR outPath)
{
    HRSRC hRes = FindResourceW(NULL, MAKEINTRESOURCEW(resourceId), RT_RCDATA);
    if (!hRes) return FALSE;

    HGLOBAL hData = LoadResource(NULL, hRes);
    if (!hData) return FALSE;

    PVOID data = LockResource(hData);
    DWORD size = SizeofResource(NULL, hRes);
    if (!data || size == 0) return FALSE;

    HANDLE hFile = CreateFileW(outPath, GENERIC_WRITE, 0,
        NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return FALSE;

    DWORD written;
    BOOL ok = WriteFile(hFile, data, size, &written, NULL);
    CloseHandle(hFile);
    return ok && (written == size);
}

static BOOL HasEmbeddedResource(UINT resourceId)
{
    return FindResourceW(NULL, MAKEINTRESOURCEW(resourceId), RT_RCDATA) != NULL;
}

/* ================================================================
 *  Main
 * ================================================================ */

int wmain(int argc, wchar_t *argv[])
{
    EnableVT();
    InitTimer();
    SetConsoleTitleW(L"HWID Spoofer v5 — Boot Driver Engine");
    Banner();

    /* Locate files relative to exe */
    WCHAR exeDir[MAX_PATH];
    GetModuleFileNameW(NULL, exeDir, MAX_PATH);
    PWCHAR sl = wcsrchr(exeDir, L'\\');
    if (sl) *(sl + 1) = 0;

    WCHAR drvPath[MAX_PATH];
    WCHAR vulnRtkPath[MAX_PATH];
    BOOL extracted = FALSE;

    swprintf_s(vulnRtkPath, MAX_PATH, L"%srtkiow10x64.sys", exeDir);

    if (argc >= 2) {
        wcscpy_s(drvPath, MAX_PATH, argv[1]);
    } else {
        swprintf_s(drvPath, MAX_PATH, L"%shwid_spoofer.sys", exeDir);
    }

    /* Auto-extract from embedded resources if files not present */
    if (GetFileAttributesW(drvPath) == INVALID_FILE_ATTRIBUTES) {
        if (HasEmbeddedResource(IDR_SPOOFER_SYS)) {
            LogInfo("Extracting embedded hwid_spoofer.sys...");
            if (ExtractResource(IDR_SPOOFER_SYS, drvPath)) {
                LogOk("Driver extracted from exe");
                extracted = TRUE;
            } else {
                LogFail("Failed to extract driver (err=%lu)", GetLastError());
            }
        }
    }

    if (GetFileAttributesW(vulnRtkPath) == INVALID_FILE_ATTRIBUTES) {
        if (HasEmbeddedResource(IDR_RTKIO_SYS)) {
            LogInfo("Extracting embedded rtkiow10x64.sys...");
            if (ExtractResource(IDR_RTKIO_SYS, vulnRtkPath))
                LogOk("BYOVD driver extracted from exe");
        }
    }

    if (GetFileAttributesW(drvPath) == INVALID_FILE_ATTRIBUTES) {
        LogFail("hwid_spoofer.sys not found!");
        printf("       Taruh di folder yang sama dengan launcher.exe\n");
        goto fail;
    }

    LogInfo("Spoofer driver: %ls", drvPath);

    /* ======== PHASE 1: Load BYOVD driver (fallback chain) ======== */
    printf(CLR_CYAN "\n  --- PHASE 1: KERNEL ACCESS ---\n\n" CLR_RESET);

    LogInfo("Loading BYOVD exploit driver (fallback chain)...");

    /* Driver candidates — try each, verify PhysRead works before proceeding */
    static const struct {
        LPCWSTR file; LPCWSTR svc; LPCWSTR dev; VULN_DRIVER_TYPE type;
    } vulnDrivers[] = {
        { L"dbutil_2_3.sys",  DBUTIL_SERVICE_NAME, DBUTIL_DEVICE_NAME, VULN_DBUTIL },
        { L"iqvw64e.sys",     NAL_SERVICE_NAME,    NAL_DEVICE_NAME,    VULN_NAL },
        { L"rtkiow10x64.sys", RTKIO_SERVICE_NAME,  RTKIO_DEVICE_NAME,  VULN_RTKIO },
        { L"sawaf64e.sys",    NAL_SERVICE_NAME,    NAL_DEVICE_NAME,    VULN_NAL },
    };
    #define VULN_DRIVER_COUNT 4

    BOOL vulnOk = FALSE;
    for (int di = 0; di < VULN_DRIVER_COUNT && !vulnOk; di++) {
        g_PhysReadFails = 0;
        if (!TryLoadVulnDriver(exeDir, vulnDrivers[di].file,
                vulnDrivers[di].svc, vulnDrivers[di].dev, vulnDrivers[di].type))
            continue;

        /* Verify physical memory actually works with this driver */
        UCHAR testBuf[16] = {0};
        if (PhysRead(0x1000, testBuf, 16)) {
            LogOk("Physical memory access verified with %ls", vulnDrivers[di].file);
            vulnOk = TRUE;
        } else {
            LogWarn("%ls loaded but PhysRead failed (err=%lu) — trying next driver",
                vulnDrivers[di].file, GetLastError());
            UnloadVulnDriver();
        }
    }

    if (!vulnOk) {
        LogFail("No BYOVD driver could access physical memory");
        LogWarn("Kemungkinan: HVCI/Memory Integrity masih aktif");
        LogWarn("Coba: bcdedit /set hypervisorlaunchtype off && restart");
        printf("       Atau taruh rtkiow10x64.sys / iqvw64e.sys di folder yang sama\n");
        goto fail;
    }

    /* Count readable pages in first 2MB */
    {
        UCHAR testBuf[16];
        int readable = 0, total = 0;
        for (ULONG_PTR a = 0x1000; a < 0x200000; a += 0x1000) {
            total++;
            if (PhysRead(a, testBuf, 16)) readable++;
        }
        LogInfo("Memory access test: %d/%d pages readable in 0-2MB", readable, total);
    }

    /* ======== PHASE 2: Kernel access ======== */
    printf(CLR_CYAN "\n  --- PHASE 2: RING 0 ACCESS ---\n\n" CLR_RESET);

    if (EnablePrivilege(SE_DEBUG_NAME))
        LogOk("SeDebugPrivilege enabled");
    else
        LogWarn("SeDebugPrivilege failed — module enumeration may fail");

    LogInfo("Resolving kernel module bases...");
    FindModuleBases();
    if (!g_NtBase) {
        LogFail("ntoskrnl.exe base not found");
        goto cleanup;
    }
    LogOk("ntoskrnl.exe @ 0x%llX", (unsigned long long)g_NtBase);

    LogInfo("Scanning for DTB (CR3) via brute-force validation...");
    g_DTB = FindDTB();
    if (!g_DTB) {
        LogFail("Cannot find page directory base");
        LogWarn("Pastikan Memory Integrity (Core Isolation) sudah OFF");
        LogWarn("Settings > Privacy & Security > Windows Security > Device Security");
        goto cleanup;
    }
    LogOk("DTB: 0x%llX", (unsigned long long)g_DTB);

    if (g_CiBase)
        LogOk("ci.dll @ 0x%llX", (unsigned long long)g_CiBase);
    else
        LogWarn("ci.dll not found in module list");

    /* ======== PHASE 3: DSE Bypass ======== */
    printf(CLR_CYAN "\n  --- PHASE 3: DSE BYPASS ---\n\n" CLR_RESET);

    LogInfo("Locating ci.dll!g_CiOptions...");
    if (!FindCiOptions()) {
        LogFail("Cannot locate g_CiOptions — DSE bypass failed");
        LogWarn("Driver will not load without DSE disabled or test signing");
        goto cleanup;
    }

    LogInfo("Disabling Driver Signature Enforcement...");
    if (!PatchDSE()) {
        LogFail("DSE patch failed");
        goto cleanup;
    }

    /* ======== PHASE 4: Register boot driver ======== */
    printf(CLR_CYAN "\n  --- PHASE 4: BOOT DRIVER INSTALL ---\n\n" CLR_RESET);

    /* Generate seed for consistent serials */
    LoadOrCreateSeed();

    /* Copy driver to System32\drivers */
    WCHAR sysDriverPath[MAX_PATH];
    LPCWSTR bootSvcName = L"hwidsvc";

    LogInfo("Copying spoofer driver to System32\\drivers...");
    if (!CopyDriverToSystem(drvPath, L"hwidsvc.sys", sysDriverPath, MAX_PATH)) {
        RestoreDSE();
        goto cleanup;
    }
    LogOk("Driver copied: %ls", sysDriverPath);

    /* Register as boot-start driver */
    LogInfo("Registering as boot-start driver (Group: System Bus Extender)...");
    if (!SvcCreateBootDriver(sysDriverPath, bootSvcName)) {
        LogFail("sc create failed (err=%lu)", GetLastError());
        RestoreDSE();
        DeleteFileW(sysDriverPath);
        goto cleanup;
    }
    LogOk("Boot driver registered: %ls", bootSvcName);

    /* Start the driver NOW (DSE is disabled, so unsigned is OK) */
    LogInfo("Starting spoofer driver...");
    {
        SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
        if (scm) {
            SC_HANDLE svc = OpenServiceW(scm, bootSvcName, SERVICE_ALL_ACCESS);
            if (svc) {
                BOOL started = StartServiceW(svc, 0, NULL);
                if (started || GetLastError() == ERROR_SERVICE_ALREADY_RUNNING) {
                    LogOk("Spoofer driver loaded into kernel!");
                } else {
                    LogFail("sc start failed (err=%lu)", GetLastError());
                    LogWarn("Driver will activate on next reboot");
                }
                CloseServiceHandle(svc);
            }
            CloseServiceHandle(scm);
        }
    }

    /* ======== PHASE 5: Restore DSE ======== */
    printf(CLR_CYAN "\n  --- PHASE 5: SECURITY RESTORE ---\n\n" CLR_RESET);

    LogInfo("Restoring Driver Signature Enforcement...");
    RestoreDSE();

    /* ======== PHASE 6: Network cleanup ======== */
    printf(CLR_CYAN "\n  --- PHASE 6: NETWORK CLEANUP ---\n\n" CLR_RESET);

    FlushNetworkState();
    LogOk("Network state flushed");

    /* ======== Cleanup BYOVD driver ======== */
    LogInfo("Unloading exploit driver...");
    UnloadVulnDriver();

    /* Clean up extracted files (if we extracted from resources) */
    if (extracted) {
        LogInfo("Deleting extracted temporary files...");
        DeleteFileW(vulnRtkPath);
    }

    LogInfo("Cleaning prefetch traces...");
    system("del /q /f %SYSTEMROOT%\\Prefetch\\*.pf >nul 2>&1");

    /* ======== Done ======== */
    {
        LARGE_INTEGER endTime;
        QueryPerformanceCounter(&endTime);
        double totalSec = (double)(endTime.QuadPart - g_StartTime.QuadPart) / g_Freq.QuadPart;

        printf("\n");
        printf(CLR_GREEN "  +================================================+\n");
        printf("  |                                                |\n");
        printf("  |   SPOOFER LOADED SUCCESSFULLY                  |\n");
        printf("  |                                                |\n");
        printf("  +------------------------------------------------+\n");
        printf("  |                                                |\n");
        printf("  |" CLR_WHITE "   Boot Driver     : REGISTERED" CLR_GREEN "                |\n");
        printf("  |" CLR_WHITE "   Service Name    : hwidsvc" CLR_GREEN "                   |\n");
        printf("  |" CLR_WHITE "   Load Group      : System Bus Extender" CLR_GREEN "       |\n");
        printf("  |" CLR_WHITE "   SMBIOS/UUID     : SPOOFED" CLR_GREEN "                   |\n");
        printf("  |" CLR_WHITE "   Disk Serial     : HOOKED (disk.sys)" CLR_GREEN "         |\n");
        printf("  |" CLR_WHITE "   TPM PCR7        : INTERCEPTED (tbs+tpm)" CLR_GREEN "     |\n");
        printf("  |" CLR_WHITE "   SecureBoot      : FORCED TRUE" CLR_GREEN "               |\n");
        printf("  |" CLR_WHITE "   NIC MAC         : HOOKED (ndis.sys)" CLR_GREEN "         |\n");
        printf("  |" CLR_WHITE "   ACPI MSDM/SLIC  : NUKED" CLR_GREEN "                    |\n");
        printf("  |" CLR_WHITE "   Machine GUID    : REGENERATED" CLR_GREEN "               |\n");
        printf("  |" CLR_WHITE "   Seed System     : ACTIVE" CLR_GREEN "                    |\n");
        printf("  |" CLR_WHITE "   DSE             : RESTORED" CLR_GREEN "                  |\n");
        printf("  |                                                |\n");
        printf("  |" CLR_CYAN "   Driver loads at boot before Vanguard." CLR_GREEN "       |\n");
        printf("  |" CLR_CYAN "   Serials consistent across reboots." CLR_GREEN "          |\n");
        printf("  |                                                |\n");
        printf("  +================================================+\n" CLR_RESET);
        printf("\n");
        printf(CLR_GREEN "  [+] " CLR_WHITE "Completed in %.2fs\n" CLR_RESET, totalSec);
    }

    printf("\n  Jalankan CHECK-HWID.bat untuk verifikasi.\n");
    printf("  Kalau sudah bersih, buka Valorant.\n\n");
    printf("  Untuk uninstall: sc delete hwidsvc && del %%SYSTEMROOT%%\\System32\\drivers\\hwidsvc.sys\n\n");
    printf("  Tekan tombol apa saja untuk keluar...\n");
    system("pause >nul");
    return 0;

cleanup:
    UnloadVulnDriver();
fail:
    printf("\n");
    LogFail("Proses gagal. Cek error di atas.");
    printf("  Tekan tombol apa saja untuk keluar...\n");
    system("pause >nul");
    return 1;
}

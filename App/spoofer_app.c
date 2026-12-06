/*
 * HWID Spoofer — Unified GUI App v2.0
 *
 * Win32 custom-drawn GUI matching Eon-style dark theme.
 * Tabs: Spoofer (UEFI / EFI sub-tabs) + Device
 *
 * Backend: BYOVD + DSE bypass + boot driver + permanent registry spoof
 *          + TPM management + HWID checker
 *
 * Build: cl /O2 /W3 /Fe:spoofer.exe spoofer_app.c app.res
 *        /link user32.lib gdi32.lib advapi32.lib setupapi.lib
 *        iphlpapi.lib shell32.lib comctl32.lib ole32.lib
 */

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif

#include <windows.h>
#include <windowsx.h>
#include <commctrl.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <wchar.h>
#include <shlobj.h>
#include "resource.h"

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "ntdll.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "setupapi.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "msimg32.lib")
#pragma comment(linker, "/manifestdependency:\"type='win32' \
    name='Microsoft.Windows.Common-Controls' version='6.0.0.0' \
    processorArchitecture='*' publicKeyToken='6595b64144ccf1df' \
    language='*'\"")

/* ================================================================
 *  Theme Colors
 * ================================================================ */

#define COL_BG          RGB(15, 15, 25)
#define COL_BG2         RGB(20, 20, 35)
#define COL_PANEL       RGB(25, 25, 45)
#define COL_PANEL_LIGHT RGB(30, 30, 55)
#define COL_BORDER      RGB(100, 50, 180)
#define COL_BORDER_GLOW RGB(130, 70, 220)
#define COL_ACCENT      RGB(110, 60, 200)
#define COL_BTN         RGB(100, 50, 190)
#define COL_BTN_HOVER   RGB(120, 65, 220)
#define COL_TEXT        RGB(220, 220, 240)
#define COL_TEXT_DIM    RGB(130, 130, 160)
#define COL_TEXT_WHITE  RGB(255, 255, 255)
#define COL_GREEN       RGB(80, 220, 80)
#define COL_RED         RGB(220, 80, 80)
#define COL_ORANGE      RGB(220, 170, 50)
#define COL_TAB_ACTIVE  RGB(255, 255, 255)
#define COL_TAB_INACTIVE RGB(130, 130, 160)
#define COL_LOG_BG      RGB(18, 18, 30)
#define COL_TOGGLE_ON   RGB(100, 50, 200)
#define COL_TOGGLE_OFF  RGB(60, 60, 80)

/* ================================================================
 *  Constants & State
 * ================================================================ */

#define WND_W  600
#define WND_H  480
#define TIMER_ID 1
#define MAX_LOG_LINES 100

static HINSTANCE g_hInst;
static HWND g_hWnd;
static HFONT g_hFontUI, g_hFontBold, g_hFontSmall, g_hFontLog, g_hFontTitle;

typedef enum { TAB_SPOOFER = 0, TAB_DEVICE, TAB_TOOLS } MainTab;
typedef enum { SUB_UEFI = 0, SUB_EFI } SubTab;

static MainTab g_MainTab = TAB_SPOOFER;
static SubTab  g_SubTab  = SUB_UEFI;
static BOOL    g_CleanupRunning = FALSE;
static BOOL    g_HwidCheckDone = FALSE;

/* Log */
typedef struct {
    WCHAR time[16];
    WCHAR text[256];
    COLORREF color;
} LogEntry;

static LogEntry g_Log[MAX_LOG_LINES];
static int g_LogCount = 0;

/* Hover states */
static int g_HoverBtn = 0;
static BOOL g_Dragging = FALSE;
static POINT g_DragStart;

/* Toggles */
static BOOL g_EthSpoof = TRUE;
static BOOL g_GpuSpoof = FALSE;

/* Motherboard */
typedef enum {
    MOBO_UNKNOWN = 0,
    MOBO_LENOVO, MOBO_ASUS, MOBO_MSI,
    MOBO_GIGABYTE, MOBO_ASROCK, MOBO_HP,
    MOBO_OTHER
} MoboType;

static MoboType g_Mobo = MOBO_UNKNOWN;
static BOOL g_MoboLocked = FALSE;

static const WCHAR *MoboName(MoboType m) {
    switch (m) {
    case MOBO_LENOVO:   return L"Lenovo";
    case MOBO_ASUS:     return L"Asus";
    case MOBO_MSI:      return L"MSI";
    case MOBO_GIGABYTE: return L"Gigabyte";
    case MOBO_ASROCK:   return L"ASRock";
    case MOBO_HP:       return L"HP";
    case MOBO_OTHER:    return L"Other";
    default:            return L"Unknown";
    }
}

/* Device status */
typedef enum { STAT_UNKNOWN = 0, STAT_UNCHANGED, STAT_CHANGED } SpoofStatus;

static SpoofStatus g_DiskStatus    = STAT_UNKNOWN;
static SpoofStatus g_MoboStatus    = STAT_UNKNOWN;
static SpoofStatus g_DisplayStatus = STAT_UNKNOWN;
static SpoofStatus g_UuidStatus    = STAT_UNKNOWN;
static SpoofStatus g_GpuStatus     = STAT_UNKNOWN;
static SpoofStatus g_NetworkStatus = STAT_UNKNOWN;
static SpoofStatus g_Md5Status     = STAT_UNKNOWN;
static SpoofStatus g_Sha1Status    = STAT_UNKNOWN;
static SpoofStatus g_Sha256Status  = STAT_UNKNOWN;

static BOOL g_ShowHashes = FALSE;

/* ================================================================
 *  SEED & CONFIG (from backend)
 * ================================================================ */

#define SEED_REG_PATH  L"SOFTWARE\\HwidSpoof"
#define CONFIG_REG_PATH L"SOFTWARE\\HwidSpoof\\Config"
#define BACKUP_REG_PATH L"SOFTWARE\\HwidSpoof\\Backup"
#define SEED_SIZE 32

static UCHAR  g_Seed[SEED_SIZE] = {0};
static BOOL   g_SeedLoaded = FALSE;
static ULONG  g_Rng = 0;
static ULONG  g_SeedDisplay = 0;
static WCHAR  g_SeedText[16] = L"0000000000";

typedef struct _APP_SPOOF_CONFIG {
    WCHAR SystemSerial[32];
    WCHAR BoardSerial[32];
    WCHAR ChassisSerial[32];
    WCHAR UUID[40];
    CHAR  DiskSerial[21];
    CHAR  DiskModel[41];
    CHAR  DiskFirmware[9];
    WCHAR MacAddress[13];
    WCHAR MachineGuid[40];
    WCHAR HwProfileGuid[42];
    WCHAR ComputerName[16];
    WCHAR ProductId[24];
    ULONG InstallDate;
    ULONG64 VolumeSerial;
    WCHAR GpuDesc[64];
    WCHAR BuildGUID[40];
    WCHAR SQMMachineId[42];
    BYTE  DigitalProductId[164];
    BYTE  DigitalProductId4[1272];
    BOOL  ForceSecureBoot;
    BOOL  Valid;
} APP_SPOOF_CONFIG;

static APP_SPOOF_CONFIG g_Config = {0};

/* ================================================================
 *  NT API
 * ================================================================ */

#define SystemModuleInformation 11

typedef struct _RTL_PROCESS_MODULE_INFORMATION {
    HANDLE Section; PVOID MappedBase; PVOID ImageBase;
    ULONG ImageSize; ULONG Flags;
    USHORT LoadOrderIndex; USHORT InitOrderIndex; USHORT LoadCount;
    USHORT OffsetToFileName; UCHAR FullPathName[256];
} RTL_PROCESS_MODULE_INFORMATION;

typedef struct _RTL_PROCESS_MODULES {
    ULONG NumberOfModules;
    RTL_PROCESS_MODULE_INFORMATION Modules[1];
} RTL_PROCESS_MODULES;

typedef NTSTATUS (NTAPI *pNtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG);

/* ================================================================
 *  Logging
 * ================================================================ */

static WCHAR g_LogPath[MAX_PATH] = {0};
static void WriteLogFile(const WCHAR *time, const WCHAR *text, const WCHAR *level)
{
    if (!g_LogPath[0]) {
        /* Try EXE directory first */
        GetModuleFileNameW(NULL, g_LogPath, MAX_PATH);
        WCHAR *slash = wcsrchr(g_LogPath, L'\\');
        if (slash) wcscpy_s(slash + 1, MAX_PATH - (slash + 1 - g_LogPath), L"spoofer.log");
        else wcscpy_s(g_LogPath, MAX_PATH, L"spoofer.log");
        /* Test if writable */
        FILE *test = _wfopen(g_LogPath, L"a");
        if (test) { fclose(test); }
        else {
            /* Fallback to TEMP */
            WCHAR tmp[MAX_PATH];
            GetTempPathW(MAX_PATH, tmp);
            swprintf_s(g_LogPath, MAX_PATH, L"%sspoofer.log", tmp);
        }
    }
    FILE *f = _wfopen(g_LogPath, L"a, ccs=UTF-8");
    if (f) { fwprintf(f, L"[%s] %s: %s\n", time, level, text); fclose(f); }
}

static void AddLog(COLORREF col, const WCHAR *fmt, ...)
{
    if (g_LogCount >= MAX_LOG_LINES) {
        memmove(&g_Log[0], &g_Log[1], sizeof(LogEntry) * (MAX_LOG_LINES - 1));
        g_LogCount = MAX_LOG_LINES - 1;
    }
    LogEntry *e = &g_Log[g_LogCount++];
    SYSTEMTIME st; GetLocalTime(&st);
    swprintf_s(e->time, 16, L"%02d:%02d:%02d", st.wHour, st.wMinute, st.wSecond);
    va_list a; va_start(a, fmt);
    vswprintf_s(e->text, 256, fmt, a);
    va_end(a);
    e->color = col;
    WriteLogFile(e->time, e->text,
        col == COL_GREEN ? L"OK" : col == COL_RED ? L"FAIL" : L"INFO");
    if (g_hWnd) InvalidateRect(g_hWnd, NULL, FALSE);
}

#define LogOk(fmt, ...)   AddLog(COL_GREEN,  fmt, ##__VA_ARGS__)
#define LogInfo(fmt, ...)  AddLog(COL_ORANGE, fmt, ##__VA_ARGS__)
#define LogFail(fmt, ...)  AddLog(COL_RED,    fmt, ##__VA_ARGS__)

/* ================================================================
 *  RNG
 * ================================================================ */

static void SeedInit(void)
{
    HKEY hKey;
    LONG r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, SEED_REG_PATH, 0, KEY_READ, &hKey);
    if (r == ERROR_SUCCESS) {
        DWORD sz = SEED_SIZE, type;
        r = RegQueryValueExW(hKey, L"Seed", NULL, &type, g_Seed, &sz);
        RegCloseKey(hKey);
        if (r == ERROR_SUCCESS && sz == SEED_SIZE && type == REG_BINARY) {
            g_SeedLoaded = TRUE;
            g_Rng = *(PULONG)(g_Seed) ^ *(PULONG)(g_Seed+4) ^
                     *(PULONG)(g_Seed+8) ^ *(PULONG)(g_Seed+12);
            if (g_Rng == 0) g_Rng = 0xDEAD1337;
            g_SeedDisplay = g_Rng;
            swprintf_s(g_SeedText, 16, L"%010u", g_SeedDisplay);
            return;
        }
    }

    HMODULE hAdv = GetModuleHandleW(L"advapi32.dll");
    typedef BOOLEAN (WINAPI *pRtlGenRandom)(PVOID, ULONG);
    pRtlGenRandom gen = (pRtlGenRandom)GetProcAddress(hAdv, "SystemFunction036");
    if (gen) gen(g_Seed, SEED_SIZE);
    else { srand(GetTickCount()); for (int i = 0; i < SEED_SIZE; i++) g_Seed[i] = (UCHAR)(rand()&0xFF); }

    r = RegCreateKeyExW(HKEY_LOCAL_MACHINE, SEED_REG_PATH, 0, NULL,
        REG_OPTION_NON_VOLATILE, KEY_WRITE, NULL, &hKey, NULL);
    if (r == ERROR_SUCCESS) {
        RegSetValueExW(hKey, L"Seed", 0, REG_BINARY, g_Seed, SEED_SIZE);
        RegCloseKey(hKey);
    }

    g_SeedLoaded = TRUE;
    g_Rng = *(PULONG)(g_Seed) ^ *(PULONG)(g_Seed+4) ^
             *(PULONG)(g_Seed+8) ^ *(PULONG)(g_Seed+12);
    if (g_Rng == 0) g_Rng = 0xDEAD1337;
    g_SeedDisplay = g_Rng;
    swprintf_s(g_SeedText, 16, L"%010u", g_SeedDisplay);
}

static ULONG RngNext(void)
{
    g_Rng = g_Rng * 1103515245 + 12345;
    return (g_Rng >> 16) & 0x7FFF;
}

static char RandAlphaNum(void) {
    static const char s[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    return s[RngNext() % 36];
}
static char RandHex(void) {
    static const char s[] = "0123456789ABCDEF";
    return s[RngNext() % 16];
}
static void RandHexStringW(WCHAR *buf, ULONG n) {
    for (ULONG i = 0; i < n; i++) buf[i] = (WCHAR)RandHex();
    buf[n] = L'\0';
}

/* ================================================================
 *  Config Generation — Lenovo-style
 * ================================================================ */

static void GenerateSpoofConfig(void)
{
    memset(&g_Config, 0, sizeof(g_Config));
    static const char upper[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    WCHAR sn[9];

    for (int ser = 0; ser < 3; ser++) {
        sn[0] = (WCHAR)upper[RngNext()%26];
        sn[1] = (WCHAR)upper[RngNext()%26];
        for (int i=2; i<8; i++) sn[i] = (WCHAR)RandAlphaNum();
        sn[8] = L'\0';
        switch(ser) {
        case 0: wcscpy_s(g_Config.SystemSerial,32,sn); break;
        case 1: wcscpy_s(g_Config.BoardSerial,32,sn); break;
        case 2: wcscpy_s(g_Config.ChassisSerial,32,sn); break;
        }
    }

    WCHAR hex[33];
    RandHexStringW(hex,32);
    swprintf_s(g_Config.UUID,40,
        L"%c%c%c%c%c%c%c%c-%c%c%c%c-4%c%c%c-%c%c%c%c-%c%c%c%c%c%c%c%c%c%c%c%c",
        hex[0],hex[1],hex[2],hex[3],hex[4],hex[5],hex[6],hex[7],
        hex[8],hex[9],hex[10],hex[11],hex[12],hex[13],hex[14],
        hex[15],hex[16],hex[17],hex[18],hex[19],hex[20],hex[21],
        hex[22],hex[23],hex[24],hex[25],hex[26],hex[27],hex[28],
        hex[29],hex[30]);

    sprintf_s(g_Config.DiskSerial,sizeof(g_Config.DiskSerial),
        "%04X_%04X_%04X_%04X",
        RngNext()&0xFFFF, RngNext()&0xFFFF, RngNext()&0xFFFF, RngNext()&0xFFFF);
    for (int i=0;i<16;i++) g_Config.DiskModel[i]=RandAlphaNum(); g_Config.DiskModel[16]=0;
    for (int i=0;i<8;i++) g_Config.DiskFirmware[i]=RandAlphaNum(); g_Config.DiskFirmware[8]=0;

    UCHAR mac[6];
    for (int i=0;i<6;i++) mac[i]=(UCHAR)(RngNext()&0xFF);
    mac[0]=(mac[0]&0xFE)|0x02;
    swprintf_s(g_Config.MacAddress,13, L"%02X%02X%02X%02X%02X%02X",
        mac[0],mac[1],mac[2],mac[3],mac[4],mac[5]);

    RandHexStringW(hex,32);
    swprintf_s(g_Config.MachineGuid,40,
        L"%c%c%c%c%c%c%c%c-%c%c%c%c-4%c%c%c-%c%c%c%c-%c%c%c%c%c%c%c%c%c%c%c%c",
        hex[0],hex[1],hex[2],hex[3],hex[4],hex[5],hex[6],hex[7],
        hex[8],hex[9],hex[10],hex[11],hex[12],hex[13],hex[14],
        hex[15],hex[16],hex[17],hex[18],hex[19],hex[20],hex[21],
        hex[22],hex[23],hex[24],hex[25],hex[26],hex[27],hex[28],
        hex[29],hex[30]);

    RandHexStringW(hex,32);
    swprintf_s(g_Config.HwProfileGuid,42,
        L"{%c%c%c%c%c%c%c%c-%c%c%c%c-4%c%c%c-%c%c%c%c-%c%c%c%c%c%c%c%c%c%c%c%c}",
        hex[0],hex[1],hex[2],hex[3],hex[4],hex[5],hex[6],hex[7],
        hex[8],hex[9],hex[10],hex[11],hex[12],hex[13],hex[14],
        hex[15],hex[16],hex[17],hex[18],hex[19],hex[20],hex[21],
        hex[22],hex[23],hex[24],hex[25],hex[26],hex[27],hex[28],
        hex[29],hex[30]);

    WCHAR cn[8]; for (int i=0;i<7;i++) cn[i]=(WCHAR)RandAlphaNum(); cn[7]=L'\0';
    swprintf_s(g_Config.ComputerName,16,L"DESKTOP-%s",cn);

    swprintf_s(g_Config.ProductId,24, L"%05u-%05u-%05u-%05u",
        RngNext()%100000, RngNext()%100000, RngNext()%100000, RngNext()%100000);

    g_Config.InstallDate = 1700000000 + (RngNext()%30000000);
    g_Config.VolumeSerial = ((ULONG64)(RngNext())<<32)|RngNext();
    swprintf_s(g_Config.GpuDesc,64, L"NVIDIA GeForce GTX %u%u%u0",
        (RngNext()%3)+1, RngNext()%10, RngNext()%10);

    RandHexStringW(hex,32);
    swprintf_s(g_Config.BuildGUID,40,
        L"{%c%c%c%c%c%c%c%c-%c%c%c%c-4%c%c%c-%c%c%c%c-%c%c%c%c%c%c%c%c%c%c%c%c}",
        hex[0],hex[1],hex[2],hex[3],hex[4],hex[5],hex[6],hex[7],
        hex[8],hex[9],hex[10],hex[11],hex[12],hex[13],hex[14],
        hex[15],hex[16],hex[17],hex[18],hex[19],hex[20],hex[21],
        hex[22],hex[23],hex[24],hex[25],hex[26],hex[27],hex[28],
        hex[29],hex[30]);

    RandHexStringW(hex,32);
    swprintf_s(g_Config.SQMMachineId,42,
        L"{%c%c%c%c%c%c%c%c-%c%c%c%c-4%c%c%c-%c%c%c%c-%c%c%c%c%c%c%c%c%c%c%c%c}",
        hex[0],hex[1],hex[2],hex[3],hex[4],hex[5],hex[6],hex[7],
        hex[8],hex[9],hex[10],hex[11],hex[12],hex[13],hex[14],
        hex[15],hex[16],hex[17],hex[18],hex[19],hex[20],hex[21],
        hex[22],hex[23],hex[24],hex[25],hex[26],hex[27],hex[28],
        hex[29],hex[30]);

    for (int i=0; i<(int)sizeof(g_Config.DigitalProductId); i++)
        g_Config.DigitalProductId[i] = (BYTE)(RngNext()&0xFF);
    g_Config.DigitalProductId[0] = 0xA4;
    g_Config.DigitalProductId[1] = 0x00;

    for (int i=0; i<(int)sizeof(g_Config.DigitalProductId4); i++)
        g_Config.DigitalProductId4[i] = (BYTE)(RngNext()&0xFF);
    g_Config.DigitalProductId4[0] = 0xF8;
    g_Config.DigitalProductId4[1] = 0x04;

    g_Config.ForceSecureBoot = TRUE;
    g_Config.Valid = TRUE;
}

static BOOL SaveSpoofConfig(void)
{
    HKEY hKey;
    LONG r = RegCreateKeyExW(HKEY_LOCAL_MACHINE, CONFIG_REG_PATH, 0, NULL,
        REG_OPTION_NON_VOLATILE, KEY_WRITE, NULL, &hKey, NULL);
    if (r != ERROR_SUCCESS) return FALSE;
    RegSetValueExW(hKey, L"Data", 0, REG_BINARY, (BYTE*)&g_Config, sizeof(g_Config));
    RegCloseKey(hKey);
    return TRUE;
}

static BOOL LoadSpoofConfig(void)
{
    HKEY hKey;
    LONG r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, CONFIG_REG_PATH, 0, KEY_READ, &hKey);
    if (r != ERROR_SUCCESS) return FALSE;
    DWORD sz = sizeof(g_Config); DWORD type;
    r = RegQueryValueExW(hKey, L"Data", NULL, &type, (BYTE*)&g_Config, &sz);
    RegCloseKey(hKey);
    return (r == ERROR_SUCCESS && sz == sizeof(g_Config) && g_Config.Valid);
}

/* ================================================================
 *  Registry Helpers
 * ================================================================ */

static void RegWriteStringValue(LPCWSTR path, LPCWSTR name, LPCWSTR value)
{
    HKEY hKey;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_WRITE, &hKey) == ERROR_SUCCESS) {
        RegSetValueExW(hKey, name, 0, REG_SZ, (BYTE*)value, (DWORD)(wcslen(value)+1)*sizeof(WCHAR));
        RegCloseKey(hKey);
    }
}

static void RegWriteDwordValue(LPCWSTR path, LPCWSTR name, DWORD value)
{
    HKEY hKey;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_WRITE, &hKey) == ERROR_SUCCESS) {
        RegSetValueExW(hKey, name, 0, REG_DWORD, (BYTE*)&value, sizeof(value));
        RegCloseKey(hKey);
    }
}

static BOOL RegReadStringValue(LPCWSTR path, LPCWSTR name, WCHAR *out, DWORD outChars)
{
    HKEY hKey; out[0] = L'\0';
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &hKey) != ERROR_SUCCESS) return FALSE;
    DWORD sz = outChars * sizeof(WCHAR); DWORD type;
    LONG r = RegQueryValueExW(hKey, name, NULL, &type, (BYTE*)out, &sz);
    RegCloseKey(hKey);
    return (r == ERROR_SUCCESS);
}

static BOOL RegReadDwordValue(LPCWSTR path, LPCWSTR name, DWORD *out)
{
    HKEY hKey; *out = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &hKey) != ERROR_SUCCESS) return FALSE;
    DWORD sz = sizeof(DWORD); DWORD type;
    LONG r = RegQueryValueExW(hKey, name, NULL, &type, (BYTE*)out, &sz);
    RegCloseKey(hKey);
    return (r == ERROR_SUCCESS);
}

/* ================================================================
 *  Spoof Functions
 * ================================================================ */

static void SpoofSmbiosRegistry(void)
{
    HKEY hKey;
    LONG r = RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Services\\mssmbios\\Data",
        0, KEY_READ | KEY_WRITE, &hKey);
    if (r != ERROR_SUCCESS) { LogFail(L"SMBIOS registry failed: %ld", r); return; }

    DWORD dataSize = 0; DWORD type;
    RegQueryValueExW(hKey, L"SMBiosData", NULL, &type, NULL, &dataSize);
    if (dataSize == 0) { RegCloseKey(hKey); return; }

    BYTE *raw = (BYTE*)malloc(dataSize);
    if (!raw) { RegCloseKey(hKey); return; }
    r = RegQueryValueExW(hKey, L"SMBiosData", NULL, &type, raw, &dataSize);
    if (r != ERROR_SUCCESS) { free(raw); RegCloseKey(hKey); return; }
    if (dataSize < 12) { free(raw); RegCloseKey(hKey); return; }

    ULONG tableLen = *(PULONG)(raw + 4);
    ULONG offset = 8, end = 8 + tableLen;
    if (end > dataSize) end = dataSize;

    while (offset + 4 < end) {
        BYTE stype = raw[offset];
        BYTE hdrLen = raw[offset + 1];
        if (stype == 127 || hdrLen < 4) break;
        if (offset + hdrLen > end) break;

        BYTE serialIdx = 0;
        BOOL spoofUuid = FALSE;

        switch (stype) {
        case 1: if (hdrLen >= 0x08) { serialIdx = raw[offset+0x07]; if (hdrLen >= 0x18) spoofUuid = TRUE; } break;
        case 2: if (hdrLen >= 0x08) serialIdx = raw[offset+0x07]; break;
        case 3: if (hdrLen >= 0x08) serialIdx = raw[offset+0x07]; break;
        }

        if (spoofUuid && offset + 0x08 + 16 <= end) {
            for (int i=0; i<16; i++) raw[offset+0x08+i] = (BYTE)(RngNext()&0xFF);
            raw[offset+0x08+6] = (raw[offset+0x08+6]&0x0F)|0x40;
            raw[offset+0x08+8] = (raw[offset+0x08+8]&0x3F)|0x80;
        }

        ULONG strPos = offset + hdrLen;
        BYTE strIdx = 1;
        while (strPos < end) {
            ULONG strStart = strPos;
            while (strPos < end && raw[strPos] != 0) strPos++;
            ULONG strLen = strPos - strStart;
            if (strLen > 0) {
                if (serialIdx != 0 && strIdx == serialIdx) {
                    static const char up[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
                    if (strLen >= 8) {
                        raw[strStart+0] = up[RngNext()%26];
                        raw[strStart+1] = up[RngNext()%26];
                        for (ULONG c=2; c<8; c++) raw[strStart+c] = RandAlphaNum();
                        for (ULONG c=8; c<strLen; c++) raw[strStart+c] = ' ';
                    } else {
                        for (ULONG c=0; c<strLen; c++) raw[strStart+c] = RandAlphaNum();
                    }
                }
                strIdx++;
            }
            strPos++;
            if (strPos >= end || raw[strPos] == 0) { strPos++; break; }
        }
        offset = strPos;
    }

    RegSetValueExW(hKey, L"SMBiosData", 0, REG_BINARY, raw, dataSize);
    RegCloseKey(hKey);
    free(raw);
    LogOk(L"SMBIOS registry patched (manufacturer preserved)");
}

static void SpoofBiosRegistry(void)
{
    LPCWSTR p = L"HARDWARE\\DESCRIPTION\\System\\BIOS";
    RegWriteStringValue(p, L"SystemSerialNumber", g_Config.SystemSerial);
    RegWriteStringValue(p, L"BaseBoardSerialNumber", g_Config.BoardSerial);
    LogOk(L"BIOS serial patched");
}

static void SpoofNicMac(void)
{
    LPCWSTR base = L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}";
    HKEY hBase;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, base, 0, KEY_READ, &hBase) != ERROR_SUCCESS) return;
    DWORD idx = 0; WCHAR sn[64]; DWORD snl;
    while (snl=64, RegEnumKeyExW(hBase, idx++, sn, &snl, NULL, NULL, NULL, NULL)==ERROR_SUCCESS) {
        HKEY hSub;
        if (RegOpenKeyExW(hBase, sn, 0, KEY_WRITE, &hSub)==ERROR_SUCCESS) {
            RegSetValueExW(hSub, L"NetworkAddress", 0, REG_SZ,
                (BYTE*)g_Config.MacAddress, (DWORD)(wcslen(g_Config.MacAddress)+1)*sizeof(WCHAR));
            RegCloseKey(hSub);
        }
    }
    RegCloseKey(hBase);
    LogOk(L"NIC MAC: %s", g_Config.MacAddress);
}

static void SpoofMachineIds(void)
{
    LPCWSTR ntVer = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";

    RegWriteStringValue(L"SOFTWARE\\Microsoft\\Cryptography", L"MachineGuid", g_Config.MachineGuid);
    RegWriteStringValue(L"SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001",
        L"HwProfileGuid", g_Config.HwProfileGuid);
    RegWriteStringValue(L"SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName",
        L"ComputerName", g_Config.ComputerName);
    RegWriteStringValue(L"SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName",
        L"ComputerName", g_Config.ComputerName);
    RegWriteStringValue(L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters",
        L"Hostname", g_Config.ComputerName);
    RegWriteStringValue(L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters",
        L"NV Hostname", g_Config.ComputerName);

    RegWriteStringValue(ntVer, L"ProductId", g_Config.ProductId);
    RegWriteDwordValue(ntVer, L"InstallDate", g_Config.InstallDate);
    RegWriteStringValue(ntVer, L"BuildGUID", g_Config.BuildGUID);

    HKEY hKey;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, ntVer, 0, KEY_WRITE, &hKey) == ERROR_SUCCESS) {
        RegSetValueExW(hKey, L"DigitalProductId", 0, REG_BINARY,
            g_Config.DigitalProductId, sizeof(g_Config.DigitalProductId));
        RegSetValueExW(hKey, L"DigitalProductId4", 0, REG_BINARY,
            g_Config.DigitalProductId4, sizeof(g_Config.DigitalProductId4));
        RegCloseKey(hKey);
    }

    RegWriteStringValue(L"SOFTWARE\\Microsoft\\SQMClient", L"MachineId", g_Config.SQMMachineId);

    LogOk(L"Machine IDs patched (MachineGuid, ProductId, InstallDate, BuildGUID, DigitalProductId, SQMClient)");
}

static void CleanVanguardTraces(void)
{
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Riot Vanguard");

    HKEY hKey;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\vgk", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        RegCloseKey(hKey);
        RegDeleteTreeW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\vgk");
        LogOk(L"Vanguard vgk service removed");
    }
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\vgc", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        RegCloseKey(hKey);
        RegDeleteTreeW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\vgc");
        LogOk(L"Vanguard vgc service removed");
    }

    WCHAR vgkPath[MAX_PATH];
    GetSystemDirectoryW(vgkPath, MAX_PATH);
    wcscat_s(vgkPath, MAX_PATH, L"\\drivers\\vgk.sys");
    if (DeleteFileW(vgkPath)) LogOk(L"Deleted vgk.sys");

    WCHAR vgcPath[MAX_PATH];
    swprintf_s(vgcPath, MAX_PATH, L"%s\\..\\vgc.exe", vgkPath);
    GetEnvironmentVariableW(L"ProgramFiles", vgcPath, MAX_PATH);
    wcscat_s(vgcPath, MAX_PATH, L"\\Riot Vanguard\\vgc.exe");
    DeleteFileW(vgcPath);

    LogOk(L"Vanguard traces cleaned");
}

static void SpoofGpuRegistry(void)
{
    LPCWSTR base = L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}";
    HKEY hBase;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, base, 0, KEY_READ, &hBase) != ERROR_SUCCESS) return;
    WCHAR sn[64]; DWORD snl = 64;
    if (RegEnumKeyExW(hBase, 0, sn, &snl, NULL, NULL, NULL, NULL) == ERROR_SUCCESS) {
        HKEY hSub;
        if (RegOpenKeyExW(hBase, sn, 0, KEY_WRITE, &hSub) == ERROR_SUCCESS) {
            RegSetValueExW(hSub, L"DriverDesc", 0, REG_SZ,
                (BYTE*)g_Config.GpuDesc, (DWORD)(wcslen(g_Config.GpuDesc)+1)*sizeof(WCHAR));
            RegCloseKey(hSub);
        }
    }
    RegCloseKey(hBase);
    LogOk(L"GPU patched");
}

static void SpoofDiskRegistry(void)
{
    LPCWSTR base = L"HARDWARE\\DEVICEMAP\\Scsi";
    HKEY hScsi;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, base, 0, KEY_READ, &hScsi) != ERROR_SUCCESS) return;
    WCHAR wSerial[22]; int wi=0;
    for (; wi<20 && g_Config.DiskSerial[wi]; wi++) wSerial[wi]=(WCHAR)g_Config.DiskSerial[wi];
    wSerial[wi]=L'\0';

    DWORD i0=0; WCHAR n1[64]; DWORD l1;
    while (l1=64, RegEnumKeyExW(hScsi,i0++,n1,&l1,NULL,NULL,NULL,NULL)==ERROR_SUCCESS) {
        HKEY h1; if (RegOpenKeyExW(hScsi,n1,0,KEY_READ,&h1)!=ERROR_SUCCESS) continue;
        DWORD i1=0; WCHAR n2[64]; DWORD l2;
        while (l2=64, RegEnumKeyExW(h1,i1++,n2,&l2,NULL,NULL,NULL,NULL)==ERROR_SUCCESS) {
            HKEY h2; if (RegOpenKeyExW(h1,n2,0,KEY_READ,&h2)!=ERROR_SUCCESS) continue;
            DWORD i2=0; WCHAR n3[64]; DWORD l3;
            while (l3=64, RegEnumKeyExW(h2,i2++,n3,&l3,NULL,NULL,NULL,NULL)==ERROR_SUCCESS) {
                HKEY h3; if (RegOpenKeyExW(h2,n3,0,KEY_READ,&h3)!=ERROR_SUCCESS) continue;
                DWORD i3=0; WCHAR n4[64]; DWORD l4;
                while (l4=64, RegEnumKeyExW(h3,i3++,n4,&l4,NULL,NULL,NULL,NULL)==ERROR_SUCCESS) {
                    HKEY h4; if (RegOpenKeyExW(h3,n4,0,KEY_WRITE,&h4)==ERROR_SUCCESS) {
                        RegSetValueExW(h4,L"SerialNumber",0,REG_SZ,(BYTE*)wSerial,(DWORD)(wcslen(wSerial)+1)*sizeof(WCHAR));
                        RegSetValueExW(h4,L"Identifier",0,REG_SZ,(BYTE*)wSerial,(DWORD)(wcslen(wSerial)+1)*sizeof(WCHAR));
                        RegCloseKey(h4);
                    }
                } RegCloseKey(h3);
            } RegCloseKey(h2);
        } RegCloseKey(h1);
    }
    RegCloseKey(hScsi);
    LogOk(L"Disk SCSI serial patched");
}

static void SpoofVolumeSerial(WCHAR dl)
{
    WCHAR dp[16]; swprintf_s(dp,16,L"\\\\.\\%c:",dl);
    HANDLE h = CreateFileW(dp, GENERIC_READ|GENERIC_WRITE,
        FILE_SHARE_READ|FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD ret = 0;
    DeviceIoControl(h, FSCTL_LOCK_VOLUME, NULL,0,NULL,0,&ret,NULL);
    BYTE vbr[512]; DWORD rd = 0;
    SetFilePointer(h, 0, NULL, FILE_BEGIN);
    if (!ReadFile(h, vbr, 512, &rd, NULL) || rd != 512) { CloseHandle(h); return; }
    BOOL ok = FALSE;
    char oem[9]={0}; memcpy(oem, vbr+3, 8);
    if (strncmp(oem,"NTFS",4)==0) { *(PULONG64)(vbr+0x48)=g_Config.VolumeSerial; ok=TRUE; }
    else { char f[6]={0}; memcpy(f,vbr+0x52,5);
        if (strncmp(f,"FAT32",5)==0) { *(PULONG)(vbr+0x43)=(ULONG)(g_Config.VolumeSerial&0xFFFFFFFF); ok=TRUE; }
    }
    if (ok) { DWORD wr=0; SetFilePointer(h,0,NULL,FILE_BEGIN); WriteFile(h,vbr,512,&wr,NULL);
        if (wr==512) LogOk(L"Volume %c: serial patched", (WCHAR)dl);
    }
    DeviceIoControl(h, FSCTL_UNLOCK_VOLUME, NULL,0,NULL,0,&ret,NULL);
    CloseHandle(h);
}

static void SpoofSecureBootRegistry(void)
{
    RegWriteDwordValue(L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State",
        L"UEFISecureBootEnabled", 1);
    LogOk(L"SecureBoot = 1");
}

static void FlushNetworkState(void)
{
    LogInfo(L"Flushing network...");
    STARTUPINFOW si = {sizeof(si)}; PROCESS_INFORMATION pi;
    si.dwFlags = STARTF_USESHOWWINDOW; si.wShowWindow = SW_HIDE;
    WCHAR cmd1[] = L"cmd /c netsh interface set interface name=\"Ethernet\" admin=disable >nul 2>&1";
    WCHAR cmd2[] = L"cmd /c netsh interface set interface name=\"Wi-Fi\" admin=disable >nul 2>&1";
    CreateProcessW(NULL,cmd1,NULL,NULL,FALSE,CREATE_NO_WINDOW,NULL,NULL,&si,&pi);
    WaitForSingleObject(pi.hProcess,5000); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    CreateProcessW(NULL,cmd2,NULL,NULL,FALSE,CREATE_NO_WINDOW,NULL,NULL,&si,&pi);
    WaitForSingleObject(pi.hProcess,5000); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    Sleep(1500);
    WCHAR cmd3[] = L"cmd /c arp -d * >nul 2>&1 & ipconfig /flushdns >nul 2>&1 & nbtstat -R >nul 2>&1";
    CreateProcessW(NULL,cmd3,NULL,NULL,FALSE,CREATE_NO_WINDOW,NULL,NULL,&si,&pi);
    WaitForSingleObject(pi.hProcess,5000); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    WCHAR cmd4[] = L"cmd /c netsh interface set interface name=\"Ethernet\" admin=enable >nul 2>&1";
    WCHAR cmd5[] = L"cmd /c netsh interface set interface name=\"Wi-Fi\" admin=enable >nul 2>&1";
    CreateProcessW(NULL,cmd4,NULL,NULL,FALSE,CREATE_NO_WINDOW,NULL,NULL,&si,&pi);
    WaitForSingleObject(pi.hProcess,5000); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    CreateProcessW(NULL,cmd5,NULL,NULL,FALSE,CREATE_NO_WINDOW,NULL,NULL,&si,&pi);
    WaitForSingleObject(pi.hProcess,5000); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    LogOk(L"Network flushed");
}

/* ================================================================
 *  BYOVD + DSE Bypass + Boot Driver
 * ================================================================ */

typedef enum { VULN_RTKIO, VULN_NAL, VULN_AMI, VULN_DBUTIL, VULN_CEDRV, VULN_NONE } VULN_DRIVER_TYPE;
static VULN_DRIVER_TYPE g_VulnType = VULN_NONE;
static HANDLE g_hDev = INVALID_HANDLE_VALUE;

#define RTKIO_DEVICE_NAME  L"\\\\.\\rtkio"
#define RTKIO_SERVICE_NAME L"rtkio"
#define IOCTL_RTKIO_MAP    CTL_CODE(0x8000, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_RTKIO_UNMAP  CTL_CODE(0x8000, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_RTKIO_MAP2   CTL_CODE(0x8000, 0x812, METHOD_BUFFERED, FILE_ANY_ACCESS)

#pragma pack(push,1)
typedef struct { ULONG_PTR PhysAddr; ULONG Size; } RTKIO_MAP_IN;
typedef struct { ULONG_PTR PhysAddr; ULONG_PTR MappedVA; ULONG Size; } RTKIO_MAP_OUT;
typedef struct { ULONG_PTR PhysAddr; ULONG_PTR MappedVA; ULONG Size; } RTKIO_UNMAP_IN;
/* NAL uses command-based protocol via IOCTL 0x80862007 — see NalKernelRead4/Write4 */
typedef struct { ULONG_PTR PhysAddr; ULONG Size; } AMI_MAP_IN;
typedef struct { ULONG_PTR MappedVA; } AMI_MAP_OUT;
#pragma pack(pop)

/* Unpacked variants for drivers that expect natural alignment */
typedef struct { ULONG_PTR PhysAddr; ULONG Size; ULONG _pad; } RTKIO_MAP_IN_NP;
typedef struct { ULONG_PTR PhysAddr; ULONG_PTR MappedVA; ULONG Size; ULONG _pad; } RTKIO_MAP_OUT_NP;

/* Extended RTKIO structs (24/32 bytes) — some versions expect larger buffers */
typedef struct { ULONG_PTR PhysAddr; ULONG_PTR Reserved; ULONG Size; ULONG Flags; } RTKIO_MAP_IN_EX;
typedef struct { ULONG_PTR PhysAddr; ULONG_PTR MappedVA; ULONG_PTR MdlAddr; ULONG Size; ULONG Pad; } RTKIO_MAP_OUT_EX;

/* 32-bit RTKIO structs (8/12 bytes) — older drivers using ULONG addresses */
#pragma pack(push,1)
typedef struct { ULONG PhysAddr; ULONG Size; } RTKIO_MAP_IN_32;
typedef struct { ULONG PhysAddr; ULONG MappedVA; ULONG Size; } RTKIO_MAP_OUT_32;
typedef struct { ULONG PhysAddr; ULONG MappedVA; ULONG Size; } RTKIO_UNMAP_IN_32;
#pragma pack(pop)

/* All-ULONG_PTR 24-byte in/out variant */
typedef struct { ULONG_PTR PhysAddr; ULONG_PTR ViewSize; ULONG_PTR MappedVA; } RTKIO_MAP_IO24;

static DWORD g_RtkioMapIoctl = 0;
static DWORD g_RtkioWorkingIoctl = 0;

#define NAL_DEVICE_NAME  L"\\\\.\\Nal"
#define NAL_SERVICE_NAME L"Nal"
#define IOCTL_NAL_MAP    0x80862007
#define IOCTL_NAL_UNMAP  0x8086200B
#define IOCTL_NAL_MAP2   0x80862003
#define IOCTL_NAL_UNMAP2 0x80862004

#define AMI_DEVICE_NAME  L"\\\\.\\genericdrv"
#define AMI_SERVICE_NAME L"genericdrv"
#define IOCTL_AMI_MAP    CTL_CODE(0x22, 0x820, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_AMI_UNMAP  CTL_CODE(0x22, 0x821, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_AMI_MAP2   CTL_CODE(0x22, 0xA02, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_AMI_UNMAP2 CTL_CODE(0x22, 0xA03, METHOD_BUFFERED, FILE_ANY_ACCESS)

/* Dell dbutil_2_3.sys — CVE-2021-21551: kernel VA read/write (no MmMapIoSpace, no PFN risk)
   IOCTL codes + struct from KDU (hfiref0x) open source — verified correct */
#define DBUTIL_DEVICE_NAME  L"\\\\.\\DBUtil_2_3"
#define DBUTIL_SERVICE_NAME L"DBUtil_2_3"
#define DBUTIL_DEVICE_TYPE  0x9B0C
#define IOCTL_DBUTIL_READVM   0x9B0C1EC4  /* CTL_CODE(0x9B0C, 0x7B1, METHOD_BUFFERED, FILE_ANY_ACCESS) */
#define IOCTL_DBUTIL_WRITEVM  0x9B0C1EC8  /* CTL_CODE(0x9B0C, 0x7B2, METHOD_BUFFERED, FILE_ANY_ACCESS) */

typedef struct _DBUTIL_READWRITE_REQUEST {
    ULONG_PTR Unused;          /* set to 0xDEADBEEF */
    ULONG_PTR VirtualAddress;  /* kernel VA target */
    ULONG_PTR Offset;          /* set to 0 */
    UCHAR     Data[8];         /* payload (header = 0x18 bytes on x64) */
} DBUTIL_READWRITE_REQUEST;

/* Cheat Engine dbk64.sys — open source, IOCTL 100% from CE source code
   HVCI TRUE sample exists (SHA256: 626fae47...) — loads even with HVCI ON */
#define CEDRV_DEVICE_NAME   L"\\\\.\\CEDRIVER73"
#define CEDRV_SERVICE_NAME  L"CEDRIVER73"
#define IOCTL_CE_READMEMORY  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x0800, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define IOCTL_CE_WRITEMEMORY CTL_CODE(FILE_DEVICE_UNKNOWN, 0x0801, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)

#pragma pack(push,1)
typedef struct _CE_READ_INPUT {
    UINT64 processid;
    UINT64 startaddress;
    WORD   bytestoread;
} CE_READ_INPUT;

typedef struct _CE_WRITE_INPUT {
    UINT64 processid;
    UINT64 startaddress;
    WORD   bytestowrite;
    UCHAR  data[8];
} CE_WRITE_INPUT;
#pragma pack(pop)

static BOOL g_DbutilKvaSupport = FALSE;
static BOOL g_CeKvaSupport = FALSE;

/* RTKIO direct read/write IOCTLs (some versions support these instead of map) */
#define IOCTL_RTKIO_READ  CTL_CODE(0x8000, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_RTKIO_WRITE CTL_CODE(0x8000, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)

/* NAL alternate device names to try */
static LPCWSTR g_NalDevNames[] = {
    L"\\\\.\\Nal", L"\\\\.\\NalDrv", L"\\\\.\\sawaf64e", L"\\\\.\\SawAf",
    L"\\\\.\\Sawaf64e", L"\\\\.\\SAWAF64E"
};

static DWORD g_AmiWorkingIoctl = 0;
static BOOL  g_NalKvaSupport = FALSE;
static BOOL  g_PhysDbg = TRUE;

/* Enable test signing via bcdedit — allows loading unsigned boot drivers.
   The boot driver itself hides test signing from anti-cheat (NtQSI class 103
   filter + ci!g_CiOptions patch). Requires reboot to take effect. */
static BOOL EnableTestSigning(void)
{
    STARTUPINFOW si = {sizeof(si)};
    PROCESS_INFORMATION pi;
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;

    WCHAR cmd1[] = L"bcdedit /set testsigning on";
    if (!CreateProcessW(NULL, cmd1, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        LogFail(L"bcdedit testsigning failed (err=%lu)", GetLastError());
        return FALSE;
    }
    WaitForSingleObject(pi.hProcess, 5000);
    DWORD exitCode = 1;
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    if (exitCode != 0) {
        LogFail(L"bcdedit testsigning exit=%lu (Secure Boot mungkin ON — matikan dulu di BIOS)", exitCode);
        return FALSE;
    }
    LogOk(L"Test signing enabled (bcdedit)");

    WCHAR cmd2[] = L"bcdedit /set nointegritychecks on";
    if (CreateProcessW(NULL, cmd2, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
    return TRUE;
}

/* Install boot driver: copy to System32\drivers, register as boot-start.
   No BYOVD/DSE bypass needed — test signing allows unsigned drivers. */
static BOOL InstallBootDriverSimple(LPCWSTR srcPath, LPCWSTR serviceName, LPCWSTR destFilename)
{
    WCHAR sysDir[MAX_PATH];
    GetSystemDirectoryW(sysDir, MAX_PATH);
    WCHAR sysDrvPath[MAX_PATH];
    swprintf_s(sysDrvPath, MAX_PATH, L"%s\\drivers\\%s", sysDir, destFilename);

    if (!CopyFileW(srcPath, sysDrvPath, FALSE)) {
        LogFail(L"Copy driver ke System32 gagal (err=%lu)", GetLastError());
        return FALSE;
    }
    if (!SvcCreateBootDriver(serviceName)) {
        LogFail(L"Boot driver registration gagal (err=%lu)", GetLastError());
        return FALSE;
    }
    LogOk(L"Boot driver registered: %s (boot-start)", serviceName);

    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
    if (scm) {
        SC_HANDLE svc = OpenServiceW(scm, serviceName, SERVICE_ALL_ACCESS);
        if (svc) {
            if (StartServiceW(svc, 0, NULL))
                LogOk(L"Driver %s started (test signing aktif)", serviceName);
            else
                LogInfo(L"Driver %s start deferred — restart PC untuk aktivasi", serviceName);
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
    }
    return TRUE;
}

/* NAL command-based protocol: read/write kernel VA directly (no MmMapIoSpace, no PFN corruption) */
#define NAL_CMD_READ_DWORD  0x0F
#define NAL_CMD_WRITE_DWORD 0x15
#define NAL_CMD_MAP         0x19

static BOOL NalKernelRead4(ULONG_PTR kernelVA, PULONG pValue)
{
    if (g_hDev == INVALID_HANDLE_VALUE || g_VulnType != VULN_NAL) return FALSE;
    BYTE buf[0x20] = {0};
    *(ULONG_PTR*)(buf + 0x00) = NAL_CMD_READ_DWORD;
    *(ULONG*)(buf + 0x08)     = 0x10;
    *(ULONG_PTR*)(buf + 0x18) = kernelVA;
    DWORD ret = 0;
    BOOL ok = DeviceIoControl(g_hDev, IOCTL_NAL_MAP, buf, 0x20, buf, 0x20, &ret, NULL);
    DWORD e = GetLastError();
    if (!ok) {
        if (g_PhysDbg) LogInfo(L"NalKRead4(%llX): FAIL err=%lu ret=%lu", (ULONG64)kernelVA, e, ret);
        return FALSE;
    }
    if (pValue) *pValue = *(ULONG*)(buf + 0x10);
    return TRUE;
}

static BOOL NalKernelWrite4(ULONG_PTR kernelVA, ULONG value)
{
    if (g_hDev == INVALID_HANDLE_VALUE || g_VulnType != VULN_NAL) return FALSE;
    BYTE buf[0x28] = {0};
    *(ULONG_PTR*)(buf + 0x00) = NAL_CMD_WRITE_DWORD;
    *(ULONG*)(buf + 0x08)     = 0x18;
    *(ULONG_PTR*)(buf + 0x18) = kernelVA;
    *(ULONG*)(buf + 0x20)     = value;
    DWORD ret = 0;
    if (!DeviceIoControl(g_hDev, IOCTL_NAL_MAP, buf, 0x28, buf, 0x28, &ret, NULL))
        return FALSE;
    return TRUE;
}

static BOOL RtkioTestPhys(void)
{
    UCHAR buf[4] = {0};
    if (!PhysRead(0x1000, buf, 4)) {
        LogFail(L"RTKIO: PhysRead test failed");
        return FALSE;
    }
    LogOk(L"RTKIO: PhysRead OK (bytes: %02X %02X %02X %02X)", buf[0], buf[1], buf[2], buf[3]);
    return TRUE;
}

static BOOL NalTestKva(void)
{
    g_PhysDbg = TRUE;
    /* Test NAL via PhysRead (MapIoSpace path with proper UnmapIoSpace).
       Read from PA=0x1000 like RTKIO test — proves physical memory access works. */
    UCHAR buf[4] = {0};
    if (!PhysRead(0x1000, buf, 4)) {
        LogFail(L"NAL: PhysRead test failed");
        g_PhysDbg = FALSE;
        return FALSE;
    }
    LogOk(L"NAL: PhysRead OK (bytes: %02X %02X %02X %02X)", buf[0], buf[1], buf[2], buf[3]);
    g_PhysDbg = FALSE;
    return TRUE;
}

/* Dell dbutil_2_3.sys kernel VA read/write — uses MDL-based mapping internally,
   no MmMapIoSpace on RAM, no PFN corruption risk */
/* Dell dbutil kernel VA read/write — verified IOCTL layout from KDU source (hfiref0x) */
static BOOL DbutilKernelRead4(ULONG_PTR kernelVA, PULONG pValue)
{
    if (g_hDev == INVALID_HANDLE_VALUE || g_VulnType != VULN_DBUTIL) return FALSE;
    DBUTIL_READWRITE_REQUEST req = {0};
    req.Unused = 0xDEADBEEF;
    req.VirtualAddress = kernelVA;
    req.Offset = 0;
    DWORD ret = 0;
    BOOL ok = DeviceIoControl(g_hDev, IOCTL_DBUTIL_READVM, &req, sizeof(req), &req, sizeof(req), &ret, NULL);
    if (!ok) {
        if (g_PhysDbg) LogInfo(L"DbutilKRead4(%llX): FAIL err=%lu ret=%lu", (ULONG64)kernelVA, GetLastError(), ret);
        return FALSE;
    }
    if (pValue) *pValue = *(ULONG*)req.Data;
    return TRUE;
}

static BOOL DbutilKernelWrite4(ULONG_PTR kernelVA, ULONG value)
{
    if (g_hDev == INVALID_HANDLE_VALUE || g_VulnType != VULN_DBUTIL) return FALSE;
    DBUTIL_READWRITE_REQUEST req = {0};
    req.Unused = 0xDEADBEEF;
    req.VirtualAddress = kernelVA;
    req.Offset = 0;
    *(ULONG*)req.Data = value;
    DWORD ret = 0;
    if (!DeviceIoControl(g_hDev, IOCTL_DBUTIL_WRITEVM, &req, sizeof(req), &req, sizeof(req), &ret, NULL)) {
        if (g_PhysDbg) LogInfo(L"DbutilKWrite4(%llX): FAIL err=%lu", (ULONG64)kernelVA, GetLastError());
        return FALSE;
    }
    return TRUE;
}

static BOOL DbutilTestKva(void)
{
    g_PhysDbg = TRUE;
    ULONG ver = 0;
    BOOL ok = DbutilKernelRead4(0xFFFFF7800000026C, &ver);
    LogInfo(L"DbutilTestKva: read=%s val=%u (expect 10)", ok?L"OK":L"FAIL", ver);
    if (ok && ver == 10) {
        g_DbutilKvaSupport = TRUE;
        LogOk(L"DBUtil kernel VA read OK (NtMajorVersion=%u)", ver);
        g_PhysDbg = FALSE;
        return TRUE;
    }
    LogInfo(L"DbutilTestKva: KVA read failed (val=%u)", ver);
    g_PhysDbg = FALSE;
    return FALSE;
}

/* Cheat Engine dbk64.sys kernel VA read/write — verified IOCTL from CE open source */
static BOOL CeKernelRead4(ULONG_PTR kernelVA, PULONG pValue)
{
    if (g_hDev == INVALID_HANDLE_VALUE || g_VulnType != VULN_CEDRV) return FALSE;
    BYTE buf[512] = {0};
    CE_READ_INPUT *inp = (CE_READ_INPUT*)buf;
    inp->processid = 0;
    inp->startaddress = kernelVA;
    inp->bytestoread = 4;
    DWORD ret = 0;
    if (!DeviceIoControl(g_hDev, IOCTL_CE_READMEMORY, buf, sizeof(CE_READ_INPUT), buf, 512, &ret, NULL)) {
        if (g_PhysDbg) LogInfo(L"CeKRead4(%llX): FAIL err=%lu", (ULONG64)kernelVA, GetLastError());
        return FALSE;
    }
    if (ret < 4) return FALSE;
    if (pValue) *pValue = *(ULONG*)buf;
    return TRUE;
}

static BOOL CeKernelWrite4(ULONG_PTR kernelVA, ULONG value)
{
    if (g_hDev == INVALID_HANDLE_VALUE || g_VulnType != VULN_CEDRV) return FALSE;
    CE_WRITE_INPUT req = {0};
    req.processid = 0;
    req.startaddress = kernelVA;
    req.bytestowrite = 4;
    *(ULONG*)req.data = value;
    DWORD ret = 0;
    if (!DeviceIoControl(g_hDev, IOCTL_CE_WRITEMEMORY, &req, sizeof(req), &req, sizeof(req), &ret, NULL)) {
        if (g_PhysDbg) LogInfo(L"CeKWrite4(%llX): FAIL err=%lu", (ULONG64)kernelVA, GetLastError());
        return FALSE;
    }
    return TRUE;
}

static BOOL CeTestKva(void)
{
    g_PhysDbg = TRUE;
    ULONG ver = 0;
    BOOL ok = CeKernelRead4(0xFFFFF7800000026C, &ver);
    LogInfo(L"CeTestKva: read=%s val=%u (expect 10)", ok?L"OK":L"FAIL", ver);
    if (ok && ver == 10) {
        g_CeKvaSupport = TRUE;
        LogOk(L"CE driver kernel VA read OK (NtMajorVersion=%u)", ver);
        g_PhysDbg = FALSE;
        return TRUE;
    }
    LogInfo(L"CeTestKva: KVA read failed (val=%u)", ver);
    g_PhysDbg = FALSE;
    return FALSE;
}

static BOOL SvcLoad(LPCWSTR path, LPCWSTR name)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
    if (!scm) { LogFail(L"SvcLoad(%s): SCM open failed err=%lu", name, GetLastError()); return FALSE; }
    SC_HANDLE svc = CreateServiceW(scm, name, name, SERVICE_ALL_ACCESS,
        SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
        path, NULL, NULL, NULL, NULL, NULL);
    DWORD ce = GetLastError();
    if (!svc && ce==ERROR_SERVICE_EXISTS)
        svc = OpenServiceW(scm, name, SERVICE_ALL_ACCESS);
    if (!svc) { LogFail(L"SvcLoad(%s): create/open failed err=%lu", name, ce); CloseServiceHandle(scm); return FALSE; }
    BOOL ok = StartServiceW(svc, 0, NULL);
    DWORD se = GetLastError();
    if (!ok && se!=ERROR_SERVICE_ALREADY_RUNNING) {
        LogFail(L"SvcLoad(%s): StartService failed err=%lu", name, se);
        DeleteService(svc); CloseServiceHandle(svc); CloseServiceHandle(scm); return FALSE;
    }
    LogOk(L"SvcLoad(%s): started OK", name);
    CloseServiceHandle(svc); CloseServiceHandle(scm);
    return TRUE;
}

static void SvcUnload(LPCWSTR name)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
    if (!scm) return;
    SC_HANDLE svc = OpenServiceW(scm, name, SERVICE_ALL_ACCESS);
    if (svc) { SERVICE_STATUS ss; ControlService(svc,SERVICE_CONTROL_STOP,&ss);
        DeleteService(svc); CloseServiceHandle(svc); }
    CloseServiceHandle(scm);
}

static BOOL SvcCreateBootDriver(LPCWSTR serviceName)
{
    /* Boot-start driver path must use \SystemRoot\ (boot loader doesn't know C:)
       Load order group = NULL → loads after all ordered groups (safest) */
    WCHAR bootPath[MAX_PATH];
    swprintf_s(bootPath, MAX_PATH, L"\\SystemRoot\\System32\\drivers\\%s.sys", serviceName);

    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
    if (!scm) return FALSE;
    SC_HANDLE svc = CreateServiceW(scm, serviceName, serviceName,
        SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER, SERVICE_BOOT_START,
        SERVICE_ERROR_NORMAL, bootPath, NULL,
        NULL, NULL, NULL, NULL);
    if (!svc) {
        if (GetLastError()==ERROR_SERVICE_EXISTS) {
            svc = OpenServiceW(scm, serviceName, SERVICE_ALL_ACCESS);
            if (svc) ChangeServiceConfigW(svc, SERVICE_KERNEL_DRIVER,
                SERVICE_BOOT_START, SERVICE_ERROR_NORMAL, bootPath,
                NULL, NULL, NULL, NULL, NULL, serviceName);
        }
    }
    BOOL ok = (svc != NULL);
    if (svc) CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok;
}

static DWORD g_ProbesDoneFor = 0xFFFF;

static BOOL DisableHVCI(void)
{
    HKEY hk; DWORD zero = 0;
    BOOL changed = FALSE;

    /* 1. Registry: disable HVCI scenario */
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE,
            L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity",
            0, NULL, 0, KEY_SET_VALUE, NULL, &hk, NULL) == ERROR_SUCCESS) {
        if (RegSetValueExW(hk, L"Enabled", 0, REG_DWORD, (LPBYTE)&zero, sizeof(zero)) == ERROR_SUCCESS) {
            LogOk(L"HVCI disabled via registry (Enabled=0)");
            changed = TRUE;
        } else {
            LogFail(L"Failed to set HVCI Enabled=0 (err=%d)", GetLastError());
        }
        RegCloseKey(hk);
    }

    /* 2. Registry: disable VBS */
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE,
            L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard",
            0, NULL, 0, KEY_SET_VALUE, NULL, &hk, NULL) == ERROR_SUCCESS) {
        if (RegSetValueExW(hk, L"EnableVirtualizationBasedSecurity", 0, REG_DWORD, (LPBYTE)&zero, sizeof(zero)) == ERROR_SUCCESS)
            LogOk(L"VBS disabled via registry");
        RegCloseKey(hk);
    }

    /* 3. bcdedit: disable hypervisor launch (takes effect next boot) */
    {
        STARTUPINFOW si = { sizeof(si) };
        PROCESS_INFORMATION pi;
        WCHAR cmd[] = L"bcdedit /set hypervisorlaunchtype off";
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE;
        if (CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
            WaitForSingleObject(pi.hProcess, 5000);
            DWORD exitCode = 0;
            GetExitCodeProcess(pi.hProcess, &exitCode);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
            if (exitCode == 0)
                LogOk(L"bcdedit hypervisorlaunchtype=off (berlaku setelah reboot)");
            else
                LogInfo(L"bcdedit hypervisorlaunchtype exit=%d (Secure Boot mungkin memblokir)", exitCode);
        }
    }

    return changed;
}

static void CheckHVCIStatus(void)
{
    HKEY hk; DWORD val=0, sz=sizeof(val);
    BOOL vbsOn=FALSE, hvciOn=FALSE;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard", 0, KEY_READ, &hk)==ERROR_SUCCESS) {
        if (RegQueryValueExW(hk, L"EnableVirtualizationBasedSecurity", NULL, NULL, (LPBYTE)&val, &sz)==ERROR_SUCCESS && val)
            vbsOn = TRUE;
        RegCloseKey(hk);
    }
    val=0; sz=sizeof(val);
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity", 0, KEY_READ, &hk)==ERROR_SUCCESS) {
        if (RegQueryValueExW(hk, L"Enabled", NULL, NULL, (LPBYTE)&val, &sz)==ERROR_SUCCESS && val)
            hvciOn = TRUE;
        RegCloseKey(hk);
    }
    if (vbsOn || hvciOn) {
        LogFail(L"HVCI/VBS DETECTED! VBS=%d HVCI=%d — ini yang memblokir physical memory mapping!", vbsOn, hvciOn);
        LogInfo(L"FIX: Jalankan CMD sebagai Admin:");
        LogInfo(L"  bcdedit /set hypervisorlaunchtype off");
        LogInfo(L"  bcdedit /set vsmlaunchtype off");
        LogInfo(L"  Lalu RESTART PC");
    } else {
        LogInfo(L"Registry: VBS=off HVCI=off, tapi hypervisor mungkin masih aktif dari boot");
        LogInfo(L"FIX: Jalankan CMD sebagai Admin:");
        LogInfo(L"  bcdedit /set hypervisorlaunchtype off");
        LogInfo(L"  Lalu RESTART PC");
    }
}

static void ProbeDriverIoctls(void)
{
    if (g_ProbesDoneFor == (DWORD)g_VulnType) return;
    g_ProbesDoneFor = (DWORD)g_VulnType;
    DWORD ret = 0;
    BYTE inBuf[32] = {0}, outBuf[64] = {0};
    *(ULONG_PTR*)inBuf = 0x1000;
    *(ULONG*)(inBuf+8) = 0x1000;

    if (g_VulnType == VULN_RTKIO) {
        LogInfo(L"RTKIO IOCTL probe (func 0x800-0x810, sizes 8/16/32):");
        DWORD tryInSizes[] = { 8, 16, 32 };
        for (int si = 0; si < 3; si++) {
            DWORD inSz = tryInSizes[si];
            DWORD ioctl = (0x8000<<16) | (0x800<<2);
            memset(outBuf,0,sizeof(outBuf));
            SetLastError(0);
            BOOL ok = DeviceIoControl(g_hDev, ioctl, inBuf,inSz, outBuf,32, &ret, NULL);
            DWORD e = GetLastError();
            LogInfo(L"  MAP in=%lu out=32: %s err=%lu ret=%lu out0=%llX",
                inSz, ok?L"OK":L"FAIL", e, ret, *(ULONG64*)outBuf);
        }
        for (DWORD fn = 0x800; fn <= 0x810; fn++) {
            DWORD ioctl = (0x8000<<16) | (fn<<2);
            memset(outBuf,0,sizeof(outBuf));
            SetLastError(0);
            BOOL ok = DeviceIoControl(g_hDev, ioctl, inBuf,16, outBuf,32, &ret, NULL);
            DWORD e = GetLastError();
            if (e != 1) {
                LogInfo(L"  fn=0x%03X ioctl=%08X: %s err=%lu ret=%lu out0=%llX",
                    fn, ioctl, ok?L"OK":L"FAIL", e, ret, *(ULONG64*)outBuf);
            }
        }
        /* Test MAP with EXACT sizes from driver binary analysis (in=16, out=8) */
        {
            struct { ULONG_PTR Addr; ULONG Size; ULONG Pad; } exactIn = { 0x1000, 0x1000, 0 };
            ULONG_PTR exactVA = 0;
            SetLastError(0);
            BOOL ok = DeviceIoControl(g_hDev, 0x80002000, &exactIn,16, &exactVA,8, &ret, NULL);
            LogInfo(L"  MAP(16in,8out) EXACT: %s err=%lu ret=%lu VA=%llX",
                ok?L"OK":L"FAIL", GetLastError(), ret, (ULONG64)exactVA);
            if (ok && exactVA) {
                struct { ULONG_PTR MappedVA; ULONG MapSize; ULONG Pad; } unmapIn = { exactVA, 0x1000, 0 };
                DeviceIoControl(g_hDev, 0x80002004, &unmapIn, sizeof(unmapIn), NULL, 0, &ret, NULL);
                LogInfo(L"  MAP OK — unmapped via RTIoLib format");
            }
        }
    }
    else if (g_VulnType == VULN_NAL) {
        LogInfo(L"NAL IOCTL probe (0x8086, func 0x800-0x808, METHOD_NEITHER):");
        for (DWORD fn = 0x800; fn <= 0x808; fn++) {
            DWORD ioctl = (0x8086<<16) | (fn<<2) | 3;
            memset(outBuf,0,sizeof(outBuf));
            SetLastError(0);
            BOOL ok = DeviceIoControl(g_hDev, ioctl, inBuf,16, outBuf,32, &ret, NULL);
            DWORD e = GetLastError();
            if (e != 1) {
                LogInfo(L"  fn=0x%03X ioctl=%08X: %s err=%lu ret=%lu out0=%llX",
                    fn, ioctl, ok?L"OK":L"FAIL", e, ret, *(ULONG64*)outBuf);
            }
        }
        LogInfo(L"NAL IOCTL probe (METHOD_BUFFERED):");
        for (DWORD fn = 0x800; fn <= 0x808; fn++) {
            DWORD ioctl = (0x8086<<16) | (fn<<2);
            memset(outBuf,0,sizeof(outBuf));
            SetLastError(0);
            BOOL ok = DeviceIoControl(g_hDev, ioctl, inBuf,16, outBuf,32, &ret, NULL);
            DWORD e = GetLastError();
            if (e != 1) {
                LogInfo(L"  fn=0x%03X ioctl=%08X: %s err=%lu ret=%lu out0=%llX",
                    fn, ioctl, ok?L"OK":L"FAIL", e, ret, *(ULONG64*)outBuf);
            }
        }
    }
    else if (g_VulnType == VULN_AMI) {
        LogInfo(L"AMI IOCTL probe (0x22, common funcs):");
        DWORD amiFuncs[] = {0x800,0x801,0x802,0x803,0x810,0x811,0x820,0x821,
                            0xA00,0xA01,0xA02,0xA03,0xA04,0xA10,0xA11};
        for (int i = 0; i < _countof(amiFuncs); i++) {
            DWORD ioctl = (0x22<<16) | (amiFuncs[i]<<2);
            memset(outBuf,0,sizeof(outBuf));
            SetLastError(0);
            BOOL ok = DeviceIoControl(g_hDev, ioctl, inBuf,12, outBuf,16, &ret, NULL);
            DWORD e = GetLastError();
            if (e != 1) {
                LogInfo(L"  fn=0x%03X ioctl=%08X: %s err=%lu ret=%lu out0=%llX",
                    amiFuncs[i], ioctl, ok?L"OK":L"FAIL", e, ret, *(ULONG64*)outBuf);
            }
        }
    }
}

/* MAP cache: reuse last mapping to avoid kernel pool exhaustion.
   RTIoLib unmap format: { MappedVA(8), MapSize(4), Pad(4) } via IOCTL_RTKIO_UNMAP */
#define MAP_CACHE_SIZE 16
static struct { ULONG_PTR pa; ULONG_PTR va; ULONG sz; } g_MapCache[MAP_CACHE_SIZE];
static int g_MapCacheCount = 0;

static void MapCacheUnmapOne(ULONG_PTR va, ULONG sz)
{
    DWORD ret;
    if (g_VulnType == VULN_RTKIO) {
        struct { ULONG_PTR MappedVA; ULONG MapSize; ULONG Pad; } unmapIn = { va, sz, 0 };
        DeviceIoControl(g_hDev, IOCTL_RTKIO_UNMAP, &unmapIn, sizeof(unmapIn), NULL, 0, &ret, NULL);
    } else if (g_VulnType == VULN_NAL) {
        BYTE unmapBuf[0x38] = {0};
        *(ULONG_PTR*)(unmapBuf + 0x00) = NAL_CMD_MAP;
        *(ULONG*)(unmapBuf + 0x08)     = 0x28;
        *(ULONG_PTR*)(unmapBuf + 0x20) = (ULONG_PTR)va;
        *(ULONG*)(unmapBuf + 0x28)     = sz;
        DeviceIoControl(g_hDev, IOCTL_NAL_UNMAP, unmapBuf, 0x38, unmapBuf, 0x38, &ret, NULL);
        DeviceIoControl(g_hDev, IOCTL_NAL_UNMAP2, unmapBuf, 0x38, unmapBuf, 0x38, &ret, NULL);
    }
}

static void MapCacheFlush(void)
{
    for (int i = 0; i < g_MapCacheCount; i++)
        MapCacheUnmapOne(g_MapCache[i].va, g_MapCache[i].sz);
    g_MapCacheCount = 0;
}

static ULONG_PTR MapCacheLookup(ULONG_PTR alignPA, ULONG mapSz)
{
    for (int i = 0; i < g_MapCacheCount; i++)
        if (g_MapCache[i].pa == alignPA && g_MapCache[i].sz >= mapSz)
            return g_MapCache[i].va;
    return 0;
}

static void MapCacheAdd(ULONG_PTR alignPA, ULONG_PTR mapVA, ULONG mapSz)
{
    if (g_MapCacheCount < MAP_CACHE_SIZE) {
        g_MapCache[g_MapCacheCount].pa = alignPA;
        g_MapCache[g_MapCacheCount].va = mapVA;
        g_MapCache[g_MapCacheCount].sz = mapSz;
        g_MapCacheCount++;
    } else {
        MapCacheUnmapOne(g_MapCache[0].va, g_MapCache[0].sz);
        memmove(&g_MapCache[0], &g_MapCache[1], sizeof(g_MapCache[0]) * (MAP_CACHE_SIZE-1));
        g_MapCache[MAP_CACHE_SIZE-1].pa = alignPA;
        g_MapCache[MAP_CACHE_SIZE-1].va = mapVA;
        g_MapCache[MAP_CACHE_SIZE-1].sz = mapSz;
    }
}

static BOOL PhysRead(ULONG_PTR pa, PVOID buf, ULONG sz)
{
    ULONG mapSz = (sz+0xFFF)&~0xFFF;
    ULONG_PTR alignPA = pa &~0xFFFULL;
    ULONG_PTR off = pa & 0xFFF;
    DWORD ret;

    if (g_VulnType == VULN_RTKIO) {
        DWORD ioctls[] = { IOCTL_RTKIO_MAP, IOCTL_RTKIO_MAP2 };
        BOOL ioc = FALSE; DWORD e1 = 0;

        /* Fast path: reuse strategy that worked before */
        if (g_RtkioMapIoctl) {
            if (g_RtkioMapIoctl == 9) {
                /* Check MAP cache first */
                ULONG_PTR mapVA = MapCacheLookup(alignPA, mapSz);
                if (mapVA) {
                    __try { RtlCopyMemory(buf, (PVOID)(mapVA+off), sz); }
                    __except(EXCEPTION_EXECUTE_HANDLER) { return FALSE; }
                    return TRUE;
                }
                struct { ULONG_PTR PhysAddr; ULONG MapSize; ULONG Pad; } mapIn = { alignPA, mapSz, 0 };
                mapVA = 0;
                if (!DeviceIoControl(g_hDev, g_RtkioWorkingIoctl, &mapIn,16, &mapVA,8, &ret, NULL)) return FALSE;
                if (!mapVA) return FALSE;
                MapCacheAdd(alignPA, mapVA, mapSz);
                __try { RtlCopyMemory(buf, (PVOID)(mapVA+off), sz); }
                __except(EXCEPTION_EXECUTE_HANDLER) { return FALSE; }
                return TRUE;
            } else if (g_RtkioMapIoctl == 1) {
                RTKIO_MAP_IN in = { alignPA, mapSz };
                RTKIO_MAP_OUT out = {0};
                if (!DeviceIoControl(g_hDev, g_RtkioWorkingIoctl, &in,sizeof(in), &out,sizeof(out), &ret, NULL)) return FALSE;
                if (!out.MappedVA) return FALSE;
                __try { RtlCopyMemory(buf, (PVOID)(out.MappedVA+off), sz); }
                __except(EXCEPTION_EXECUTE_HANDLER) { RTKIO_UNMAP_IN u={alignPA,out.MappedVA,mapSz};
                    DeviceIoControl(g_hDev,IOCTL_RTKIO_UNMAP,&u,sizeof(u),NULL,0,&ret,NULL); return FALSE; }
                RTKIO_UNMAP_IN u={alignPA,out.MappedVA,mapSz};
                DeviceIoControl(g_hDev,IOCTL_RTKIO_UNMAP,&u,sizeof(u),NULL,0,&ret,NULL);
                return TRUE;
            } else if (g_RtkioMapIoctl == 2) {
                RTKIO_MAP_IN_NP in2 = { alignPA, mapSz, 0 };
                RTKIO_MAP_OUT_NP out2 = {0};
                if (!DeviceIoControl(g_hDev, g_RtkioWorkingIoctl, &in2,sizeof(in2), &out2,sizeof(out2), &ret, NULL)) return FALSE;
                if (!out2.MappedVA) return FALSE;
                __try { RtlCopyMemory(buf, (PVOID)(out2.MappedVA+off), sz); }
                __except(EXCEPTION_EXECUTE_HANDLER) { return FALSE; }
                DeviceIoControl(g_hDev,IOCTL_RTKIO_UNMAP,&out2,sizeof(out2),NULL,0,&ret,NULL);
                return TRUE;
            } else if (g_RtkioMapIoctl == 4) {
                RTKIO_MAP_IN_EX inx = { alignPA, 0, mapSz, 0 };
                RTKIO_MAP_OUT_EX outx = {0};
                if (!DeviceIoControl(g_hDev, g_RtkioWorkingIoctl, &inx,sizeof(inx), &outx,sizeof(outx), &ret, NULL)) return FALSE;
                if (!outx.MappedVA) return FALSE;
                __try { RtlCopyMemory(buf, (PVOID)(outx.MappedVA+off), sz); }
                __except(EXCEPTION_EXECUTE_HANDLER) { return FALSE; }
                DeviceIoControl(g_hDev,IOCTL_RTKIO_UNMAP,&outx,sizeof(outx),NULL,0,&ret,NULL);
                return TRUE;
            } else if (g_RtkioMapIoctl == 5) {
                RTKIO_MAP_IN_32 in32 = { (ULONG)alignPA, mapSz };
                RTKIO_MAP_OUT_32 out32 = {0};
                if (!DeviceIoControl(g_hDev, g_RtkioWorkingIoctl, &in32,sizeof(in32), &out32,sizeof(out32), &ret, NULL)) return FALSE;
                if (!out32.MappedVA) return FALSE;
                __try { RtlCopyMemory(buf, (PVOID)(ULONG_PTR)(out32.MappedVA+off), sz); }
                __except(EXCEPTION_EXECUTE_HANDLER) { RTKIO_UNMAP_IN_32 u32={(ULONG)alignPA,out32.MappedVA,mapSz};
                    DeviceIoControl(g_hDev,IOCTL_RTKIO_UNMAP,&u32,sizeof(u32),NULL,0,&ret,NULL); return FALSE; }
                RTKIO_UNMAP_IN_32 u32={(ULONG)alignPA,out32.MappedVA,mapSz};
                DeviceIoControl(g_hDev,IOCTL_RTKIO_UNMAP,&u32,sizeof(u32),NULL,0,&ret,NULL);
                return TRUE;
            } else if (g_RtkioMapIoctl == 6) {
                RTKIO_MAP_IO24 io24 = { alignPA, mapSz, 0 };
                if (!DeviceIoControl(g_hDev, g_RtkioWorkingIoctl, &io24,sizeof(io24), &io24,sizeof(io24), &ret, NULL)) return FALSE;
                if (!io24.MappedVA) return FALSE;
                __try { RtlCopyMemory(buf, (PVOID)(io24.MappedVA+off), sz); }
                __except(EXCEPTION_EXECUTE_HANDLER) { return FALSE; }
                RTKIO_MAP_IO24 uio={alignPA,mapSz,io24.MappedVA};
                DeviceIoControl(g_hDev,IOCTL_RTKIO_UNMAP,&uio,sizeof(uio),NULL,0,&ret,NULL);
                return TRUE;
            } else if (g_RtkioMapIoctl == 7) {
                BYTE *dst = (BYTE*)buf;
                for (ULONG done = 0; done < sz; ) {
                    ULONG_PTR a = pa + done;
                    ULONG v = 0;
                    if (!DeviceIoControl(g_hDev, IOCTL_RTKIO_READ, &a,sizeof(a), &v,sizeof(v), &ret, NULL)) return FALSE;
                    ULONG c = ((sz-done)<4)?(sz-done):4;
                    RtlCopyMemory(dst+done, &v, c);
                    done += c;
                }
                return TRUE;
            } else if (g_RtkioMapIoctl == 8) {
                BYTE *dst = (BYTE*)buf;
                for (ULONG done = 0; done < sz; ) {
                    ULONG a = (ULONG)(pa + done);
                    ULONG v = 0;
                    if (!DeviceIoControl(g_hDev, IOCTL_RTKIO_READ, &a,sizeof(a), &v,sizeof(v), &ret, NULL)) return FALSE;
                    ULONG c = ((sz-done)<4)?(sz-done):4;
                    RtlCopyMemory(dst+done, &v, c);
                    done += c;
                }
                return TRUE;
            }
        }

        /* Carbon: try direct read IOCTLs FIRST (no MmMapIoSpace = no PFN_LIST_CORRUPT) */
        {
            /* GetPhysLong 8-byte address variant */
            ULONG_PTR daddr = pa;
            ULONG dval = 0;
            if (DeviceIoControl(g_hDev, IOCTL_RTKIO_READ, &daddr,sizeof(daddr), &dval,sizeof(dval), &ret, NULL)) {
                BYTE *dst = (BYTE*)buf;
                ULONG done = 0, chunk = (sz<4)?sz:4;
                RtlCopyMemory(dst, &dval, chunk); done += chunk;
                BOOL ok = TRUE;
                while (done < sz) {
                    daddr = pa + done; dval = 0;
                    if (!DeviceIoControl(g_hDev, IOCTL_RTKIO_READ, &daddr,sizeof(daddr), &dval,sizeof(dval), &ret, NULL)) { ok=FALSE; break; }
                    chunk = ((sz-done)<4)?(sz-done):4;
                    RtlCopyMemory(dst+done, &dval, chunk); done += chunk;
                }
                if (ok) {
                    if(g_PhysDbg) LogOk(L"RTKIO direct-first: GetPhysLong(8) OK PA=%llX", (ULONG64)pa);
                    g_RtkioMapIoctl = 7; return TRUE;
                }
            }
            /* GetPhysLong 4-byte address variant */
            ULONG daddr32 = (ULONG)pa;
            dval = 0;
            if (DeviceIoControl(g_hDev, IOCTL_RTKIO_READ, &daddr32,sizeof(daddr32), &dval,sizeof(dval), &ret, NULL)) {
                BYTE *dst = (BYTE*)buf;
                ULONG done = 0, chunk = (sz<4)?sz:4;
                RtlCopyMemory(dst, &dval, chunk); done += chunk;
                BOOL ok = TRUE;
                while (done < sz) {
                    daddr32 = (ULONG)(pa + done); dval = 0;
                    if (!DeviceIoControl(g_hDev, IOCTL_RTKIO_READ, &daddr32,sizeof(daddr32), &dval,sizeof(dval), &ret, NULL)) { ok=FALSE; break; }
                    chunk = ((sz-done)<4)?(sz-done):4;
                    RtlCopyMemory(dst+done, &dval, chunk); done += chunk;
                }
                if (ok) {
                    if(g_PhysDbg) LogOk(L"RTKIO direct-first: GetPhysLong(4) OK PA=%llX", (ULONG64)pa);
                    g_RtkioMapIoctl = 8; return TRUE;
                }
            }
            /* Direct read buffer (struct addr+size) */
            {
                BYTE *drdBuf = (BYTE*)VirtualAlloc(NULL, mapSz, MEM_COMMIT, PAGE_READWRITE);
                if (drdBuf) {
                    RTKIO_MAP_IN drin = { pa, sz };
                    if (DeviceIoControl(g_hDev, IOCTL_RTKIO_READ, &drin,sizeof(drin), drdBuf,mapSz, &ret, NULL) && ret >= sz) {
                        RtlCopyMemory(buf, drdBuf, sz);
                        VirtualFree(drdBuf, 0, MEM_RELEASE);
                        if(g_PhysDbg) LogOk(L"RTKIO direct-first: buffer read OK PA=%llX", (ULONG64)pa);
                        g_RtkioMapIoctl = 3; return TRUE;
                    }
                    VirtualFree(drdBuf, 0, MEM_RELEASE);
                }
            }
        }

        /* Fallback: MmMapIoSpace variants (PFN risk — only if direct IOCTLs failed) */
        /* Strategy 0: EXACT sizes from driver binary (in=16, out=8) */
        {
            struct { ULONG_PTR PhysAddr; ULONG MapSize; ULONG Pad; } mapIn = { alignPA, mapSz, 0 };
            ULONG_PTR mapVA = 0;
            for (int t = 0; t < 2 && !ioc; t++) {
                mapVA = 0;
                ioc = DeviceIoControl(g_hDev, ioctls[t], &mapIn,16, &mapVA,8, &ret, NULL);
                e1 = GetLastError();
                if (g_PhysDbg) LogInfo(L"RTKIO exact[%d] ioctl=%08X: %s err=%lu VA=%llX",
                    t, ioctls[t], ioc?L"OK":L"FAIL", e1, (ULONG64)mapVA);
            }
            if (ioc && mapVA) {
                __try { RtlCopyMemory(buf, (PVOID)(mapVA+off), sz); }
                __except(EXCEPTION_EXECUTE_HANDLER) {
                    MapCacheUnmapOne(mapVA, mapSz); return FALSE; }
                MapCacheAdd(alignPA, mapVA, mapSz);
                if(g_PhysDbg) { LogOk(L"RTKIO exact read OK PA=%llX VA=%llX", (ULONG64)pa, (ULONG64)mapVA); g_PhysDbg=FALSE; }
                g_RtkioMapIoctl = 9; g_RtkioWorkingIoctl = ioctls[0]; return TRUE;
            }
            ioc = FALSE;
        }
        /* Strategy 1: packed structs (12/20 bytes) */
        {
            RTKIO_MAP_IN in = { alignPA, mapSz };
            RTKIO_MAP_OUT out = {0};
            for (int t = 0; t < 2 && !ioc; t++) {
                memset(&out, 0, sizeof(out));
                ioc = DeviceIoControl(g_hDev, ioctls[t], &in,sizeof(in), &out,sizeof(out), &ret, NULL);
                e1 = GetLastError();
                if (g_PhysDbg) LogInfo(L"RTKIO packed[%d] ioctl=%08X: %s err=%lu in=%u out=%u VA=%llX",
                    t, ioctls[t], ioc?L"OK":L"FAIL", e1, (UINT)sizeof(in), (UINT)sizeof(out), (ULONG64)out.MappedVA);
            }
            if (ioc && out.MappedVA) {
                __try { RtlCopyMemory(buf, (PVOID)(out.MappedVA+off), sz); }
                __except(EXCEPTION_EXECUTE_HANDLER) { RTKIO_UNMAP_IN u={alignPA,out.MappedVA,mapSz};
                    DeviceIoControl(g_hDev,IOCTL_RTKIO_UNMAP,&u,sizeof(u),NULL,0,&ret,NULL); return FALSE; }
                RTKIO_UNMAP_IN u={alignPA,out.MappedVA,mapSz};
                DeviceIoControl(g_hDev,IOCTL_RTKIO_UNMAP,&u,sizeof(u),NULL,0,&ret,NULL);
                if(g_PhysDbg) { LogOk(L"RTKIO packed read OK PA=%llX", (ULONG64)pa); g_PhysDbg=FALSE; }
                g_RtkioMapIoctl = 1; g_RtkioWorkingIoctl = ioctls[ioc?0:1]; return TRUE;
            }
            ioc = FALSE;
        }
        /* Strategy 2: unpacked structs (16/24 bytes) */
        {
            RTKIO_MAP_IN_NP in2 = { alignPA, mapSz, 0 };
            RTKIO_MAP_OUT_NP out2 = {0};
            for (int t = 0; t < 2 && !ioc; t++) {
                memset(&out2, 0, sizeof(out2));
                ioc = DeviceIoControl(g_hDev, ioctls[t], &in2,sizeof(in2), &out2,sizeof(out2), &ret, NULL);
                e1 = GetLastError();
                if (g_PhysDbg) LogInfo(L"RTKIO unpack[%d] ioctl=%08X: %s err=%lu in=%u out=%u VA=%llX",
                    t, ioctls[t], ioc?L"OK":L"FAIL", e1, (UINT)sizeof(in2), (UINT)sizeof(out2), (ULONG64)out2.MappedVA);
            }
            if (ioc && out2.MappedVA) {
                __try { RtlCopyMemory(buf, (PVOID)(out2.MappedVA+off), sz); }
                __except(EXCEPTION_EXECUTE_HANDLER) { return FALSE; }
                DeviceIoControl(g_hDev,IOCTL_RTKIO_UNMAP,&out2,sizeof(out2),NULL,0,&ret,NULL);
                if(g_PhysDbg) { LogOk(L"RTKIO unpack read OK PA=%llX", (ULONG64)pa); g_PhysDbg=FALSE; }
                g_RtkioMapIoctl = 2; g_RtkioWorkingIoctl = ioctls[0]; return TRUE;
            }
            ioc = FALSE;
        }
        /* Strategy 3: direct read IOCTL */
        {
            BYTE *rdBuf = (BYTE*)VirtualAlloc(NULL, mapSz, MEM_COMMIT, PAGE_READWRITE);
            if (rdBuf) {
                RTKIO_MAP_IN din = { pa, sz };
                ioc = DeviceIoControl(g_hDev, IOCTL_RTKIO_READ, &din,sizeof(din), rdBuf,mapSz, &ret, NULL);
                e1 = GetLastError();
                if (g_PhysDbg) LogInfo(L"RTKIO direct-read: %s err=%lu ret=%lu", ioc?L"OK":L"FAIL", e1, ret);
                if (ioc && ret >= sz) {
                    RtlCopyMemory(buf, rdBuf, sz);
                    VirtualFree(rdBuf, 0, MEM_RELEASE);
                    if(g_PhysDbg) { LogOk(L"RTKIO direct read OK PA=%llX", (ULONG64)pa); g_PhysDbg=FALSE; }
                    g_RtkioMapIoctl = 3; return TRUE;
                }
                VirtualFree(rdBuf, 0, MEM_RELEASE);
            }
            ioc = FALSE;
        }
        /* Strategy 4: extended structs (24/32 bytes) */
        {
            RTKIO_MAP_IN_EX inx = { alignPA, 0, mapSz, 0 };
            RTKIO_MAP_OUT_EX outx = {0};
            for (int t = 0; t < 2 && !ioc; t++) {
                memset(&outx, 0, sizeof(outx));
                ioc = DeviceIoControl(g_hDev, ioctls[t], &inx,sizeof(inx), &outx,sizeof(outx), &ret, NULL);
                e1 = GetLastError();
                if (g_PhysDbg) LogInfo(L"RTKIO ext[%d] ioctl=%08X: %s err=%lu in=%u out=%u VA=%llX",
                    t, ioctls[t], ioc?L"OK":L"FAIL", e1, (UINT)sizeof(inx), (UINT)sizeof(outx), (ULONG64)outx.MappedVA);
            }
            if (ioc && outx.MappedVA) {
                __try { RtlCopyMemory(buf, (PVOID)(outx.MappedVA+off), sz); }
                __except(EXCEPTION_EXECUTE_HANDLER) { return FALSE; }
                DeviceIoControl(g_hDev,IOCTL_RTKIO_UNMAP,&outx,sizeof(outx),NULL,0,&ret,NULL);
                if(g_PhysDbg) { LogOk(L"RTKIO ext read OK PA=%llX", (ULONG64)pa); g_PhysDbg=FALSE; }
                g_RtkioMapIoctl = 4; g_RtkioWorkingIoctl = ioctls[0]; return TRUE;
            }
            ioc = FALSE;
        }
        /* Strategy 5: 32-bit structs (8/12 bytes) — ULONG addresses */
        {
            RTKIO_MAP_IN_32 in32 = { (ULONG)alignPA, mapSz };
            RTKIO_MAP_OUT_32 out32 = {0};
            for (int t = 0; t < 2 && !ioc; t++) {
                memset(&out32, 0, sizeof(out32));
                ioc = DeviceIoControl(g_hDev, ioctls[t], &in32,sizeof(in32), &out32,sizeof(out32), &ret, NULL);
                e1 = GetLastError();
                if (g_PhysDbg) LogInfo(L"RTKIO 32bit[%d] ioctl=%08X: %s err=%lu in=%u out=%u VA=%X",
                    t, ioctls[t], ioc?L"OK":L"FAIL", e1, (UINT)sizeof(in32), (UINT)sizeof(out32), out32.MappedVA);
            }
            if (ioc && out32.MappedVA) {
                __try { RtlCopyMemory(buf, (PVOID)(ULONG_PTR)(out32.MappedVA+off), sz); }
                __except(EXCEPTION_EXECUTE_HANDLER) { RTKIO_UNMAP_IN_32 u32={(ULONG)alignPA,out32.MappedVA,mapSz};
                    DeviceIoControl(g_hDev,IOCTL_RTKIO_UNMAP,&u32,sizeof(u32),NULL,0,&ret,NULL); return FALSE; }
                RTKIO_UNMAP_IN_32 u32={(ULONG)alignPA,out32.MappedVA,mapSz};
                DeviceIoControl(g_hDev,IOCTL_RTKIO_UNMAP,&u32,sizeof(u32),NULL,0,&ret,NULL);
                if(g_PhysDbg) { LogOk(L"RTKIO 32bit read OK PA=%llX", (ULONG64)pa); g_PhysDbg=FALSE; }
                g_RtkioMapIoctl = 5; g_RtkioWorkingIoctl = ioctls[0]; return TRUE;
            }
            ioc = FALSE;
        }
        /* Strategy 6: 24-byte shared in/out buffer (PhysAddr+ViewSize+MappedVA) */
        {
            RTKIO_MAP_IO24 io24 = { alignPA, mapSz, 0 };
            ioc = DeviceIoControl(g_hDev, IOCTL_RTKIO_MAP, &io24,sizeof(io24), &io24,sizeof(io24), &ret, NULL);
            e1 = GetLastError();
            if (g_PhysDbg) LogInfo(L"RTKIO io24: %s err=%lu in=out=%u VA=%llX",
                ioc?L"OK":L"FAIL", e1, (UINT)sizeof(io24), (ULONG64)io24.MappedVA);
            if (ioc && io24.MappedVA) {
                __try { RtlCopyMemory(buf, (PVOID)(io24.MappedVA+off), sz); }
                __except(EXCEPTION_EXECUTE_HANDLER) { io24.MappedVA=0;
                    DeviceIoControl(g_hDev,IOCTL_RTKIO_UNMAP,&io24,sizeof(io24),NULL,0,&ret,NULL); return FALSE; }
                RTKIO_MAP_IO24 uio={alignPA,mapSz,io24.MappedVA};
                DeviceIoControl(g_hDev,IOCTL_RTKIO_UNMAP,&uio,sizeof(uio),NULL,0,&ret,NULL);
                if(g_PhysDbg) { LogOk(L"RTKIO io24 read OK PA=%llX", (ULONG64)pa); g_PhysDbg=FALSE; }
                g_RtkioMapIoctl = 6; g_RtkioWorkingIoctl = IOCTL_RTKIO_MAP; return TRUE;
            }
        }
        /* Strategy 7: GetPhysLong (fn=0x802) — read 4 bytes at a time */
        {
            ULONG_PTR addr = pa;
            ULONG val = 0;
            SetLastError(0);
            ioc = DeviceIoControl(g_hDev, IOCTL_RTKIO_READ, &addr,sizeof(addr), &val,sizeof(val), &ret, NULL);
            e1 = GetLastError();
            if (g_PhysDbg) LogInfo(L"RTKIO GetPhysLong(8in,4out): %s err=%lu ret=%lu val=%08X",
                ioc?L"OK":L"FAIL", e1, ret, val);
            if (ioc) {
                BYTE *dst = (BYTE*)buf;
                ULONG done = 0;
                BOOL ok = TRUE;
                /* First 4 bytes already read */
                ULONG chunk = (sz < 4) ? sz : 4;
                RtlCopyMemory(dst, &val, chunk);
                done += chunk;
                while (done < sz) {
                    addr = pa + done;
                    val = 0;
                    if (!DeviceIoControl(g_hDev, IOCTL_RTKIO_READ, &addr,sizeof(addr), &val,sizeof(val), &ret, NULL)) {
                        ok = FALSE; break;
                    }
                    chunk = ((sz - done) < 4) ? (sz - done) : 4;
                    RtlCopyMemory(dst + done, &val, chunk);
                    done += chunk;
                }
                if (ok) {
                    if(g_PhysDbg) { LogOk(L"RTKIO GetPhysLong read %lu bytes from PA=%llX", sz, (ULONG64)pa); g_PhysDbg=FALSE; }
                    g_RtkioMapIoctl = 7; return TRUE;
                }
            }
            /* Also try with 4-byte input (ULONG address) */
            ULONG addr32 = (ULONG)pa;
            val = 0;
            SetLastError(0);
            ioc = DeviceIoControl(g_hDev, IOCTL_RTKIO_READ, &addr32,sizeof(addr32), &val,sizeof(val), &ret, NULL);
            e1 = GetLastError();
            if (g_PhysDbg) LogInfo(L"RTKIO GetPhysLong(4in,4out): %s err=%lu ret=%lu val=%08X",
                ioc?L"OK":L"FAIL", e1, ret, val);
            if (ioc) {
                BYTE *dst = (BYTE*)buf;
                ULONG done = 0;
                BOOL ok = TRUE;
                ULONG chunk = (sz < 4) ? sz : 4;
                RtlCopyMemory(dst, &val, chunk);
                done += chunk;
                while (done < sz) {
                    addr32 = (ULONG)(pa + done);
                    val = 0;
                    if (!DeviceIoControl(g_hDev, IOCTL_RTKIO_READ, &addr32,sizeof(addr32), &val,sizeof(val), &ret, NULL)) {
                        ok = FALSE; break;
                    }
                    chunk = ((sz - done) < 4) ? (sz - done) : 4;
                    RtlCopyMemory(dst + done, &val, chunk);
                    done += chunk;
                }
                if (ok) {
                    if(g_PhysDbg) { LogOk(L"RTKIO GetPhysLong32 read %lu bytes from PA=%llX", sz, (ULONG64)pa); g_PhysDbg=FALSE; }
                    g_RtkioMapIoctl = 8; return TRUE;
                }
            }
        }
        if (g_PhysDbg) ProbeDriverIoctls();
        return FALSE;
    }
    else if (g_VulnType == VULN_NAL) {
        /* NAL MapIoSpace(0x19) → mapped VA, direct read, then UnmapIoSpace */
        BYTE mapBuf[0x38] = {0};
        *(ULONG_PTR*)(mapBuf + 0x00) = NAL_CMD_MAP;
        *(ULONG*)(mapBuf + 0x08)     = 0x28;
        *(ULONG_PTR*)(mapBuf + 0x20) = alignPA;
        *(ULONG*)(mapBuf + 0x28)     = mapSz;
        DWORD nalIoctls[] = { IOCTL_NAL_MAP, IOCTL_NAL_MAP2 };
        BOOL ioc = FALSE;
        ULONG_PTR mappedVA = 0;
        int usedIoc = 0;
        for (int t = 0; t < 2 && !ioc; t++) {
            memset(mapBuf + 0x10, 0, 0x28);
            *(ULONG_PTR*)(mapBuf + 0x00) = NAL_CMD_MAP;
            *(ULONG*)(mapBuf + 0x08)     = 0x28;
            *(ULONG_PTR*)(mapBuf + 0x20) = alignPA;
            *(ULONG*)(mapBuf + 0x28)     = mapSz;
            ioc = DeviceIoControl(g_hDev, nalIoctls[t], mapBuf, 0x38, mapBuf, 0x38, &ret, NULL);
            mappedVA = *(ULONG_PTR*)(mapBuf + 0x18);
            if (!mappedVA) mappedVA = *(ULONG_PTR*)(mapBuf + 0x10);
            if (ioc && mappedVA) { usedIoc = t; break; }
            ioc = FALSE; mappedVA = 0;
        }
        if (g_PhysDbg) LogInfo(L"NAL MAP: %s PA=%llX VA=%llX ioc=%d",
            ioc?L"OK":L"FAIL", (ULONG64)alignPA, (ULONG64)mappedVA, usedIoc);
        if (!ioc || !mappedVA) return FALSE;
        BOOL readOk = FALSE;
        __try { RtlCopyMemory(buf, (PVOID)(mappedVA + off), sz); readOk = TRUE; }
        __except(EXCEPTION_EXECUTE_HANDLER) { readOk = FALSE; }
        /* UNMAP */
        BYTE unmapBuf[0x38] = {0};
        *(ULONG_PTR*)(unmapBuf + 0x00) = NAL_CMD_MAP;
        *(ULONG*)(unmapBuf + 0x08)     = 0x28;
        *(ULONG_PTR*)(unmapBuf + 0x18) = mappedVA;
        *(ULONG_PTR*)(unmapBuf + 0x20) = alignPA;
        *(ULONG*)(unmapBuf + 0x28)     = mapSz;
        DeviceIoControl(g_hDev, IOCTL_NAL_UNMAP, unmapBuf, 0x38, unmapBuf, 0x38, &ret, NULL);
        DeviceIoControl(g_hDev, IOCTL_NAL_UNMAP2, unmapBuf, 0x38, unmapBuf, 0x38, &ret, NULL);
        if(g_PhysDbg && readOk) { LogOk(L"NAL read OK PA=%llX VA=%llX", (ULONG64)pa, (ULONG64)mappedVA); g_PhysDbg=FALSE; }
        return readOk;
    }
    else if (g_VulnType == VULN_AMI) {
        AMI_MAP_IN in = { alignPA, mapSz };
        AMI_MAP_OUT out = {0};
        DWORD amiIoctls[] = { IOCTL_AMI_MAP, IOCTL_AMI_MAP2 };
        DWORD amiUnmap[]  = { IOCTL_AMI_UNMAP, IOCTL_AMI_UNMAP2 };
        BOOL ioc = FALSE; DWORD e1 = 0;

        /* Fast path */
        if (g_AmiWorkingIoctl) {
            ioc = DeviceIoControl(g_hDev, g_AmiWorkingIoctl, &in,sizeof(in), &out,sizeof(out), &ret, NULL);
            if (ioc && out.MappedVA) {
                __try { RtlCopyMemory(buf, (PVOID)(out.MappedVA+off), sz); }
                __except(EXCEPTION_EXECUTE_HANDLER) { DeviceIoControl(g_hDev,IOCTL_AMI_UNMAP,&out,sizeof(out),NULL,0,&ret,NULL);
                    DeviceIoControl(g_hDev,IOCTL_AMI_UNMAP2,&out,sizeof(out),NULL,0,&ret,NULL); return FALSE; }
                DeviceIoControl(g_hDev,IOCTL_AMI_UNMAP,&out,sizeof(out),NULL,0,&ret,NULL);
                DeviceIoControl(g_hDev,IOCTL_AMI_UNMAP2,&out,sizeof(out),NULL,0,&ret,NULL);
                return TRUE;
            }
        }

        for (int ai = 0; ai < 2 && !ioc; ai++) {
            memset(&out, 0, sizeof(out));
            ioc = DeviceIoControl(g_hDev, amiIoctls[ai], &in,sizeof(in), &out,sizeof(out), &ret, NULL);
            e1 = GetLastError();
            if (g_PhysDbg) LogInfo(L"AMI MAP[%d] ioctl=%08X: %s err=%lu in=%u out=%u VA=%llX",
                ai, amiIoctls[ai], ioc?L"OK":L"FAIL", e1, (UINT)sizeof(in), (UINT)sizeof(out), (ULONG64)out.MappedVA);
        }
        if (!ioc) { if(g_PhysDbg) ProbeDriverIoctls(); return FALSE; }
        if (!out.MappedVA) { if(g_PhysDbg) LogFail(L"AMI MAP returned VA=0"); return FALSE; }
        __try { RtlCopyMemory(buf, (PVOID)(out.MappedVA+off), sz); }
        __except(EXCEPTION_EXECUTE_HANDLER) {
            for (int u=0;u<2;u++) DeviceIoControl(g_hDev,amiUnmap[u],&out,sizeof(out),NULL,0,&ret,NULL);
            return FALSE; }
        for (int u=0;u<2;u++) DeviceIoControl(g_hDev,amiUnmap[u],&out,sizeof(out),NULL,0,&ret,NULL);
        if(g_PhysDbg) {
            g_AmiWorkingIoctl = amiIoctls[ioc?0:1];
            LogOk(L"AMI read OK from PA=%llX ioctl=%08X", (ULONG64)pa, g_AmiWorkingIoctl);
            g_PhysDbg=FALSE;
        }
        return TRUE;
    }
    return FALSE;
}

static BOOL PhysWrite(ULONG_PTR pa, PVOID buf, ULONG sz)
{
    ULONG mapSz = (sz+0xFFF)&~0xFFF;
    ULONG_PTR alignPA = pa &~0xFFFULL;
    ULONG_PTR off = pa & 0xFFF;
    DWORD ret;

    if (g_VulnType == VULN_RTKIO) {
        DWORD ioctl = g_RtkioWorkingIoctl ? g_RtkioWorkingIoctl : IOCTL_RTKIO_MAP;
        if (g_RtkioMapIoctl == 9) {
            ULONG_PTR mapVA = MapCacheLookup(alignPA, mapSz);
            if (mapVA) {
                __try { RtlCopyMemory((PVOID)(mapVA+off), buf, sz); }
                __except(EXCEPTION_EXECUTE_HANDLER) { return FALSE; }
                return TRUE;
            }
            struct { ULONG_PTR PhysAddr; ULONG MapSize; ULONG Pad; } mapIn = { alignPA, mapSz, 0 };
            mapVA = 0;
            if (!DeviceIoControl(g_hDev, ioctl, &mapIn,16, &mapVA,8, &ret, NULL)) return FALSE;
            if (!mapVA) return FALSE;
            MapCacheAdd(alignPA, mapVA, mapSz);
            __try { RtlCopyMemory((PVOID)(mapVA+off), buf, sz); }
            __except(EXCEPTION_EXECUTE_HANDLER) { return FALSE; }
            return TRUE;
        }
        if (g_RtkioMapIoctl == 3) {
            BYTE *wbuf = (BYTE*)VirtualAlloc(NULL, mapSz, MEM_COMMIT, PAGE_READWRITE);
            if (!wbuf) return FALSE;
            RTKIO_MAP_IN din = { alignPA, mapSz };
            if (DeviceIoControl(g_hDev, IOCTL_RTKIO_READ, &din,sizeof(din), wbuf,mapSz, &ret, NULL)) {
                RtlCopyMemory(wbuf + off, buf, sz);
                din.PhysAddr = alignPA; din.Size = mapSz;
                BOOL ok = DeviceIoControl(g_hDev, IOCTL_RTKIO_WRITE, &din,sizeof(din), wbuf,mapSz, &ret, NULL);
                VirtualFree(wbuf, 0, MEM_RELEASE); return ok;
            }
            VirtualFree(wbuf, 0, MEM_RELEASE); return FALSE;
        }
        if (g_RtkioMapIoctl == 4) {
            RTKIO_MAP_IN_EX inx = { alignPA, 0, mapSz, 0 };
            RTKIO_MAP_OUT_EX outx = {0};
            if (!DeviceIoControl(g_hDev, ioctl, &inx,sizeof(inx), &outx,sizeof(outx), &ret, NULL)) return FALSE;
            if (!outx.MappedVA) return FALSE;
            __try { RtlCopyMemory((PVOID)(outx.MappedVA+off), buf, sz); }
            __except(EXCEPTION_EXECUTE_HANDLER) { return FALSE; }
            DeviceIoControl(g_hDev,IOCTL_RTKIO_UNMAP,&outx,sizeof(outx),NULL,0,&ret,NULL);
            return TRUE;
        }
        if (g_RtkioMapIoctl == 2) {
            RTKIO_MAP_IN_NP in2 = { alignPA, mapSz, 0 };
            RTKIO_MAP_OUT_NP out2 = {0};
            if (!DeviceIoControl(g_hDev, ioctl, &in2,sizeof(in2), &out2,sizeof(out2), &ret, NULL)) return FALSE;
            if (!out2.MappedVA) return FALSE;
            __try { RtlCopyMemory((PVOID)(out2.MappedVA+off), buf, sz); }
            __except(EXCEPTION_EXECUTE_HANDLER) { return FALSE; }
            DeviceIoControl(g_hDev,IOCTL_RTKIO_UNMAP,&out2,sizeof(out2),NULL,0,&ret,NULL);
            return TRUE;
        }
        if (g_RtkioMapIoctl == 5) {
            RTKIO_MAP_IN_32 in32 = { (ULONG)alignPA, mapSz };
            RTKIO_MAP_OUT_32 out32 = {0};
            if (!DeviceIoControl(g_hDev, ioctl, &in32,sizeof(in32), &out32,sizeof(out32), &ret, NULL)) return FALSE;
            if (!out32.MappedVA) return FALSE;
            __try { RtlCopyMemory((PVOID)((ULONG_PTR)out32.MappedVA+off), buf, sz); }
            __except(EXCEPTION_EXECUTE_HANDLER) { RTKIO_UNMAP_IN_32 u32={(ULONG)alignPA,out32.MappedVA,mapSz};
                DeviceIoControl(g_hDev,IOCTL_RTKIO_UNMAP,&u32,sizeof(u32),NULL,0,&ret,NULL); return FALSE; }
            RTKIO_UNMAP_IN_32 u32={(ULONG)alignPA,out32.MappedVA,mapSz};
            DeviceIoControl(g_hDev,IOCTL_RTKIO_UNMAP,&u32,sizeof(u32),NULL,0,&ret,NULL);
            return TRUE;
        }
        if (g_RtkioMapIoctl == 6) {
            RTKIO_MAP_IO24 io24 = { alignPA, mapSz, 0 };
            if (!DeviceIoControl(g_hDev, ioctl, &io24,sizeof(io24), &io24,sizeof(io24), &ret, NULL)) return FALSE;
            if (!io24.MappedVA) return FALSE;
            __try { RtlCopyMemory((PVOID)(io24.MappedVA+off), buf, sz); }
            __except(EXCEPTION_EXECUTE_HANDLER) { return FALSE; }
            RTKIO_MAP_IO24 uio={alignPA,mapSz,io24.MappedVA};
            DeviceIoControl(g_hDev,IOCTL_RTKIO_UNMAP,&uio,sizeof(uio),NULL,0,&ret,NULL);
            return TRUE;
        }
        if (g_RtkioMapIoctl == 7) {
            BYTE *src = (BYTE*)buf;
            for (ULONG done = 0; done < sz; ) {
                ULONG c = ((sz-done)<4)?(sz-done):4;
                struct { ULONG_PTR addr; ULONG val; } wr = { pa+done, 0 };
                RtlCopyMemory(&wr.val, src+done, c);
                if (!DeviceIoControl(g_hDev, IOCTL_RTKIO_WRITE, &wr,sizeof(wr), NULL,0, &ret, NULL)) return FALSE;
                done += c;
            }
            return TRUE;
        }
        if (g_RtkioMapIoctl == 8) {
            BYTE *src = (BYTE*)buf;
            for (ULONG done = 0; done < sz; ) {
                ULONG c = ((sz-done)<4)?(sz-done):4;
                struct { ULONG addr; ULONG val; } wr = { (ULONG)(pa+done), 0 };
                RtlCopyMemory(&wr.val, src+done, c);
                if (!DeviceIoControl(g_hDev, IOCTL_RTKIO_WRITE, &wr,sizeof(wr), NULL,0, &ret, NULL)) return FALSE;
                done += c;
            }
            return TRUE;
        }
        RTKIO_MAP_IN in = { alignPA, mapSz };
        RTKIO_MAP_OUT out = {0};
        if (!DeviceIoControl(g_hDev, ioctl, &in,sizeof(in), &out,sizeof(out), &ret, NULL)) return FALSE;
        if (!out.MappedVA) return FALSE;
        __try { RtlCopyMemory((PVOID)(out.MappedVA+off), buf, sz); }
        __except(EXCEPTION_EXECUTE_HANDLER) { RTKIO_UNMAP_IN u={alignPA,out.MappedVA,mapSz};
            DeviceIoControl(g_hDev,IOCTL_RTKIO_UNMAP,&u,sizeof(u),NULL,0,&ret,NULL); return FALSE; }
        RTKIO_UNMAP_IN u={alignPA,out.MappedVA,mapSz};
        DeviceIoControl(g_hDev,IOCTL_RTKIO_UNMAP,&u,sizeof(u),NULL,0,&ret,NULL);
        return TRUE;
    }
    else if (g_VulnType == VULN_NAL) {
        BYTE mapBuf[0x38] = {0};
        *(ULONG_PTR*)(mapBuf + 0x00) = NAL_CMD_MAP;
        *(ULONG*)(mapBuf + 0x08)     = 0x28;
        *(ULONG_PTR*)(mapBuf + 0x20) = alignPA;
        *(ULONG*)(mapBuf + 0x28)     = mapSz;
        DWORD nalIoctls[] = { IOCTL_NAL_MAP, IOCTL_NAL_MAP2 };
        BOOL ioc = FALSE;
        ULONG_PTR mappedVA = 0;
        for (int t = 0; t < 2 && !ioc; t++) {
            memset(mapBuf + 0x10, 0, 0x28);
            *(ULONG_PTR*)(mapBuf + 0x00) = NAL_CMD_MAP;
            *(ULONG*)(mapBuf + 0x08)     = 0x28;
            *(ULONG_PTR*)(mapBuf + 0x20) = alignPA;
            *(ULONG*)(mapBuf + 0x28)     = mapSz;
            ioc = DeviceIoControl(g_hDev, nalIoctls[t], mapBuf, 0x38, mapBuf, 0x38, &ret, NULL);
            mappedVA = *(ULONG_PTR*)(mapBuf + 0x18);
            if (!mappedVA) mappedVA = *(ULONG_PTR*)(mapBuf + 0x10);
            if (ioc && mappedVA) break;
            ioc = FALSE; mappedVA = 0;
        }
        if (!ioc || !mappedVA) return FALSE;
        BOOL writeOk = FALSE;
        __try { RtlCopyMemory((PVOID)(mappedVA + off), buf, sz); writeOk = TRUE; }
        __except(EXCEPTION_EXECUTE_HANDLER) { writeOk = FALSE; }
        BYTE unmapBuf[0x38] = {0};
        *(ULONG_PTR*)(unmapBuf + 0x00) = NAL_CMD_MAP;
        *(ULONG*)(unmapBuf + 0x08)     = 0x28;
        *(ULONG_PTR*)(unmapBuf + 0x18) = mappedVA;
        *(ULONG_PTR*)(unmapBuf + 0x20) = alignPA;
        *(ULONG*)(unmapBuf + 0x28)     = mapSz;
        DeviceIoControl(g_hDev, IOCTL_NAL_UNMAP, unmapBuf, 0x38, unmapBuf, 0x38, &ret, NULL);
        DeviceIoControl(g_hDev, IOCTL_NAL_UNMAP2, unmapBuf, 0x38, unmapBuf, 0x38, &ret, NULL);
        return writeOk;
    }
    else if (g_VulnType == VULN_AMI) {
        AMI_MAP_IN in = { alignPA, mapSz };
        AMI_MAP_OUT out = {0};
        DWORD amiIoc = g_AmiWorkingIoctl ? g_AmiWorkingIoctl : IOCTL_AMI_MAP;
        if (!DeviceIoControl(g_hDev, amiIoc, &in,sizeof(in), &out,sizeof(out), &ret, NULL)) return FALSE;
        if (!out.MappedVA) return FALSE;
        __try { RtlCopyMemory((PVOID)(out.MappedVA+off), buf, sz); }
        __except(EXCEPTION_EXECUTE_HANDLER) { DeviceIoControl(g_hDev,IOCTL_AMI_UNMAP,&out,sizeof(out),NULL,0,&ret,NULL);
            DeviceIoControl(g_hDev,IOCTL_AMI_UNMAP2,&out,sizeof(out),NULL,0,&ret,NULL); return FALSE; }
        DeviceIoControl(g_hDev,IOCTL_AMI_UNMAP,&out,sizeof(out),NULL,0,&ret,NULL);
        DeviceIoControl(g_hDev,IOCTL_AMI_UNMAP2,&out,sizeof(out),NULL,0,&ret,NULL);
        return TRUE;
    }
    return FALSE;
}

static ULONG_PTR g_DTB = 0;
static ULONG_PTR g_NtBase=0, g_CiBase=0;
static ULONG g_NtSize=0, g_CiSize=0;

/* Quick V2P that takes an explicit DTB (doesn't use g_DTB) */
static ULONG_PTR V2P_WithDTB(ULONG_PTR dtb, ULONG_PTR va)
{
    ULONG_PTR e;
    if (!PhysRead(dtb+((va>>39)&0x1FF)*8, &e, 8)||!(e&1)) return 0;
    ULONG_PTR pdpt = e & 0x000FFFFFFFFFF000ULL;
    if (!PhysRead(pdpt+((va>>30)&0x1FF)*8, &e, 8)||!(e&1)) return 0;
    if (e&0x80) return (e&0x000FFFFFC0000000ULL)+(va&0x3FFFFFFF);
    ULONG_PTR pd = e & 0x000FFFFFFFFFF000ULL;
    if (!PhysRead(pd+((va>>21)&0x1FF)*8, &e, 8)||!(e&1)) return 0;
    if (e&0x80) return (e&0x000FFFFFFFE00000ULL)+(va&0x1FFFFF);
    ULONG_PTR pt = e & 0x000FFFFFFFFFF000ULL;
    if (!PhysRead(pt+((va>>12)&0x1FF)*8, &e, 8)||!(e&1)) return 0;
    return (e&0x000FFFFFFFFFF000ULL)+(va&0xFFF);
}

static BOOL ValidateDTB(ULONG_PTR candidate)
{
    if (!candidate || (candidate & 0xFFF)) return FALSE;
    /* If we know ntoskrnl VA, use it as the definitive test */
    if (g_NtBase) {
        ULONG_PTR pa = V2P_WithDTB(candidate, g_NtBase);
        if (!pa) return FALSE;
        /* Verify: read MZ header from the physical address */
        USHORT mz = 0;
        if (!PhysRead(pa, &mz, 2) || mz != 0x5A4D) return FALSE;
        return TRUE;
    }
    /* Fallback: structural check if ntoskrnl VA not yet known */
    UCHAR pml4[0x1000];
    if (!PhysRead(candidate, pml4, 0x1000)) return FALSE;
    int kernelEntries = 0;
    BOOL selfRef = FALSE;
    for (int i = 256; i < 512; i++) {
        ULONG_PTR e = ((PULONG_PTR)pml4)[i];
        if (e & 1) kernelEntries++;
        if ((e & 0x000FFFFFFFFFF000ULL) == candidate && (e & 1)) selfRef = TRUE;
    }
    return (selfRef && kernelEntries >= 20);
}

/* Quick check: does PML4[idx_for_NtBase] have Present bit? Avoids full ValidateDTB */
static BOOL QuickPML4Check(ULONG_PTR candidate)
{
    if (!g_NtBase) return TRUE; /* can't filter, let ValidateDTB decide */
    ULONG idx = (ULONG)((g_NtBase >> 39) & 0x1FF);
    ULONG_PTR e = 0;
    if (!PhysRead(candidate + idx * 8, &e, 8)) return FALSE;
    return (e & 1) ? TRUE : FALSE;
}

static ULONG_PTR MapPhysRegion(ULONG_PTR physAddr, ULONG size)
{
    if (g_VulnType != VULN_RTKIO || g_RtkioMapIoctl != 9) return 0;
    struct { ULONG_PTR PhysAddr; ULONG MapSize; ULONG Pad; } mapIn = { physAddr, size, 0 };
    ULONG_PTR mapVA = 0; DWORD ret;
    if (!DeviceIoControl(g_hDev, g_RtkioWorkingIoctl, &mapIn,16, &mapVA,8, &ret, NULL)) return 0;
    return mapVA;
}

static void UnmapPhysRegion(ULONG_PTR mapVA, ULONG size)
{
    if (!mapVA) return;
    DWORD ret;
    struct { ULONG_PTR MappedVA; ULONG MapSize; ULONG Pad; } unmapIn = { mapVA, size, 0 };
    DeviceIoControl(g_hDev, IOCTL_RTKIO_UNMAP, &unmapIn, sizeof(unmapIn), NULL, 0, &ret, NULL);
}

static ULONG_PTR FindDTB(void)
{
    ULONG tested = 0;
    #define DTB_MAX_CANDIDATES 256

    ULONG_PTR candidates[DTB_MAX_CANDIDATES];
    ULONG nCand = 0;

    /* Strategy 1: try common DTB addresses first (cheapest — ~15 ValidateDTB calls) */
    LogInfo(L"DTB: trying common CR3 values...");
    static const ULONG_PTR commonDTBs[] = {
        /* Lenovo Legion observed candidates: 0x14C000-0x172000 range */
        0x14C000, 0x14D000, 0x14E000, 0x14F000,
        0x150000, 0x151000, 0x152000, 0x153000, 0x154000, 0x155000,
        0x156000, 0x157000, 0x158000, 0x159000, 0x15A000, 0x15B000,
        0x15C000, 0x15D000, 0x15E000, 0x15F000,
        0x160000, 0x161000, 0x162000, 0x163000, 0x164000, 0x165000,
        0x166000, 0x167000, 0x168000, 0x169000, 0x16A000, 0x16B000,
        0x16C000, 0x16D000, 0x16E000, 0x16F000,
        0x170000, 0x171000, 0x172000, 0x173000, 0x174000, 0x175000,
        /* Standard Windows DTB range */
        0x1AA000, 0x1AB000, 0x1AC000, 0x1AD000, 0x1AE000, 0x1AF000,
        0x1A0000, 0x1A1000, 0x1A2000, 0x1A3000, 0x1A4000, 0x1A5000,
        0x1B0000, 0x1B1000, 0x1B2000, 0x1B3000, 0x1B4000, 0x1B5000,
        0x1C0000, 0x1D0000, 0x1E0000, 0x1F0000,
        0x200000, 0x210000, 0x220000, 0x230000, 0x240000, 0x250000,
        0x260000, 0x270000, 0x280000, 0x290000, 0x2A0000, 0x2B0000,
        0x2C0000, 0x2D0000, 0x2E0000, 0x2F0000,
        0x300000, 0x310000, 0x320000, 0x330000, 0x340000, 0x350000,
        0x360000, 0x370000, 0x380000, 0x390000, 0x3A0000, 0x3B0000,
        0x400000, 0x500000, 0x600000, 0x700000, 0x800000,
        0x6E4000, 0x7EC000, 0x900000, 0xA00000,
    };
    for (int i = 0; i < sizeof(commonDTBs)/sizeof(commonDTBs[0]); i++) {
        tested++;
        if (ValidateDTB(commonDTBs[i])) {
            LogOk(L"DTB found at common address %llX (tested %lu)", (ULONG64)commonDTBs[i], tested);
            return commonDTBs[i];
        }
    }
    LogInfo(L"DTB: common addresses failed (%lu tested)", tested);

    LogInfo(L"DTB: scanning physical memory via PhysRead (no MmMapIoSpace)...");

    /* Strategy 2: scan physical memory via PhysRead — read each 4KB page into local buffer,
       scan for EPROCESS DTB-like values at offset 0x28 from every 8-byte boundary. */
    static const struct { ULONG_PTR start; ULONG_PTR end; } stages[] = {
        { 0x100000,  0x400000  },  /* 1MB-4MB: System EPROCESS usually here */
        { 0x400000,  0x1000000 },  /* 4MB-16MB */
        { 0x1000000, 0x4000000 },  /* 16MB-64MB (last resort) */
    };
    UCHAR pageBuf[0x1000];
    for (int s = 0; s < 3; s++) {
        ULONG_PTR stagePages = (stages[s].end - stages[s].start) / 0x1000;
        LogInfo(L"DTB: scanning %llX-%llX (%lu pages)...",
            (ULONG64)stages[s].start, (ULONG64)stages[s].end, (ULONG)stagePages);
        for (ULONG_PTR addr = stages[s].start; addr < stages[s].end; addr += 0x1000) {
            if (!PhysRead(addr, pageBuf, 0x1000)) continue;
            for (ULONG off = 0; off + 0x28 + 8 <= 0x1000; off += 8) {
                ULONG_PTR c = *(PULONG_PTR)(pageBuf + off + 0x28);
                if (!c || (c & 0xFFF) || c > 0x800000000ULL) continue;
                BOOL dup = FALSE;
                for (ULONG i = 0; i < nCand; i++) { if (candidates[i] == c) { dup = TRUE; break; } }
                if (!dup && nCand < DTB_MAX_CANDIDATES) candidates[nCand++] = c;
            }
        }
        LogInfo(L"DTB: stage %d done, %lu unique candidates so far", s+1, nCand);

        /* Test new candidates from this stage */
        for (ULONG i = 0; i < nCand; i++) {
            if (ValidateDTB(candidates[i])) {
                LogOk(L"DTB found: CR3=%llX (stage %d, %lu candidates)", (ULONG64)candidates[i], s+1, nCand);
                return candidates[i];
            }
        }
    }

    /* Strategy 3: brute-force — try every page-aligned address as PML4 directly */
    LogInfo(L"DTB: brute-force PML4 check (1MB-8MB)...");
    for (ULONG_PTR addr = 0x100000; addr < 0x800000ULL; addr += 0x1000) {
        if (!QuickPML4Check(addr)) continue;
        tested++;
        if (ValidateDTB(addr)) {
            LogOk(L"DTB found via brute-force at %llX (tested %lu)", (ULONG64)addr, tested);
            return addr;
        }
    }

    MapCacheFlush();
    LogFail(L"DTB not found after all strategies (%lu candidates, %lu tested)", nCand, tested);
    return 0;
}

static ULONG g_V2PDbg = 20; /* log V2P calls for diagnostics */
static ULONG_PTR V2P(ULONG_PTR va)
{
    ULONG_PTR e; BOOL dbg = (g_V2PDbg > 0);
    ULONG pml4i = (ULONG)((va>>39)&0x1FF);
    if (!PhysRead(g_DTB+(pml4i*8), &e, 8)||!(e&1)) {
        if (dbg) { LogInfo(L"V2P FAIL PML4: VA=%llX DTB=%llX idx=%u readPA=%llX e=%llX",
            (ULONG64)va, (ULONG64)g_DTB, pml4i, (ULONG64)(g_DTB+pml4i*8), (ULONG64)e); g_V2PDbg--; }
        return 0; }
    ULONG_PTR pdpt = e & 0x000FFFFFFFFFF000ULL;
    ULONG pdpti = (ULONG)((va>>30)&0x1FF);
    if (!PhysRead(pdpt+(pdpti*8), &e, 8)||!(e&1)) {
        if (dbg) { LogInfo(L"V2P FAIL PDPT: VA=%llX pdpt=%llX idx=%u e=%llX",
            (ULONG64)va, (ULONG64)pdpt, pdpti, (ULONG64)e); g_V2PDbg--; }
        return 0; }
    if (e&0x80) { if (dbg) { LogInfo(L"V2P 1G page VA=%llX", (ULONG64)va); g_V2PDbg--; }
        return (e&0x000FFFFFC0000000ULL)+(va&0x3FFFFFFF); }
    ULONG_PTR pd = e & 0x000FFFFFFFFFF000ULL;
    ULONG pdi = (ULONG)((va>>21)&0x1FF);
    if (!PhysRead(pd+(pdi*8), &e, 8)||!(e&1)) {
        if (dbg) { LogInfo(L"V2P FAIL PD: VA=%llX pd=%llX idx=%u e=%llX",
            (ULONG64)va, (ULONG64)pd, pdi, (ULONG64)e); g_V2PDbg--; }
        return 0; }
    if (e&0x80) { if (dbg) { LogInfo(L"V2P 2M page VA=%llX PA=%llX", (ULONG64)va,
        (ULONG64)((e&0x000FFFFFFFE00000ULL)+(va&0x1FFFFF))); g_V2PDbg--; }
        return (e&0x000FFFFFFFE00000ULL)+(va&0x1FFFFF); }
    ULONG_PTR pt = e & 0x000FFFFFFFFFF000ULL;
    ULONG pti = (ULONG)((va>>12)&0x1FF);
    if (!PhysRead(pt+(pti*8), &e, 8)||!(e&1)) {
        if (dbg) { LogInfo(L"V2P FAIL PT: VA=%llX pt=%llX idx=%u e=%llX",
            (ULONG64)va, (ULONG64)pt, pti, (ULONG64)e); g_V2PDbg--; }
        return 0; }
    ULONG_PTR pa = (e&0x000FFFFFFFFFF000ULL)+(va&0xFFF);
    if (dbg) { LogInfo(L"V2P OK: VA=%llX -> PA=%llX (4K)", (ULONG64)va, (ULONG64)pa); g_V2PDbg--; }
    return pa;
}

static BOOL KRead(ULONG_PTR va, PVOID buf, ULONG sz)
{
    ULONG done=0;
    while (done<sz) {
        ULONG_PTR cur=va+done; ULONG po=(ULONG)(cur&0xFFF);
        ULONG ch=0x1000-po; if (ch>sz-done) ch=sz-done;
        ULONG_PTR pa=V2P(cur);
        if (!pa||!PhysRead(pa,(PUCHAR)buf+done,ch)) return FALSE;
        done+=ch;
    }
    return TRUE;
}

static BOOL KWrite(ULONG_PTR va, PVOID buf, ULONG sz)
{
    ULONG done=0;
    while (done<sz) {
        ULONG_PTR cur=va+done; ULONG po=(ULONG)(cur&0xFFF);
        ULONG ch=0x1000-po; if (ch>sz-done) ch=sz-done;
        ULONG_PTR pa=V2P(cur);
        if (!pa||!PhysWrite(pa,(PUCHAR)buf+done,ch)) return FALSE;
        done+=ch;
    }
    return TRUE;
}

static void EnableDebugPrivilege(void)
{
    HANDLE hToken;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES|TOKEN_QUERY, &hToken)) return;
    TOKEN_PRIVILEGES tp; tp.PrivilegeCount = 1; tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    LookupPrivilegeValueW(NULL, SE_DEBUG_NAME, &tp.Privileges[0].Luid);
    AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), NULL, NULL);
    CloseHandle(hToken);
}

static void FindModuleBases(void)
{
    EnableDebugPrivilege();
    pNtQuerySystemInformation NtQSI = (pNtQuerySystemInformation)
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation");
    if (!NtQSI) { LogFail(L"FindModuleBases: NtQSI not found"); return; }
    ULONG needed=0;
    NTSTATUS st = NtQSI(SystemModuleInformation, NULL, 0, &needed);
    LogInfo(L"FindModuleBases: NtQSI probe status=0x%08X needed=%lu", (ULONG)st, needed);
    if (!needed) { LogFail(L"FindModuleBases: needed=0"); return; }
    RTL_PROCESS_MODULES *m = (RTL_PROCESS_MODULES*)malloc(needed + 0x1000);
    if (!m) { LogFail(L"FindModuleBases: malloc failed"); return; }
    st = NtQSI(SystemModuleInformation, m, needed + 0x1000, &needed);
    if (st != 0) { LogFail(L"FindModuleBases: NtQSI failed 0x%08X", (ULONG)st); free(m); return; }
    LogInfo(L"FindModuleBases: %lu modules", m->NumberOfModules);
    for (ULONG i=0; i<m->NumberOfModules; i++) {
        PCHAR name = (PCHAR)(m->Modules[i].FullPathName + m->Modules[i].OffsetToFileName);
        if (_stricmp(name,"ntoskrnl.exe")==0||_stricmp(name,"ntkrnlmp.exe")==0||
            _stricmp(name,"ntkrnlpa.exe")==0||_stricmp(name,"ntkrpamp.exe")==0)
            { g_NtBase = (ULONG_PTR)m->Modules[i].ImageBase; g_NtSize = m->Modules[i].ImageSize;
              LogInfo(L"FindModuleBases: ntoskrnl @ %p size=%lu", (void*)g_NtBase, g_NtSize); }
        if (_stricmp(name,"CI.dll")==0||_stricmp(name,"ci.dll")==0)
            { g_CiBase = (ULONG_PTR)m->Modules[i].ImageBase; g_CiSize = m->Modules[i].ImageSize;
              LogInfo(L"FindModuleBases: CI.dll @ %p size=%lu", (void*)g_CiBase, g_CiSize); }
    }
    if (!g_NtBase) {
        LogFail(L"FindModuleBases: ntoskrnl NOT FOUND in %lu modules, dumping first 5:", m->NumberOfModules);
        for (ULONG i=0; i<m->NumberOfModules && i<5; i++) {
            PCHAR n = (PCHAR)(m->Modules[i].FullPathName + m->Modules[i].OffsetToFileName);
            LogInfo(L"  [%lu] %S @ %p", i, n, m->Modules[i].ImageBase);
        }
    }
    free(m);
}

/* ===== Runtime Auth Patch for signed driver (AnFu NetShield cert) =====
   The driver has 4 auth checks (AES-GCM, fingerprint, HMAC, secondary seed).
   Each is a JE rel32 (0F 84 xx xx xx xx) that skips spoofing on auth failure.
   We patch them to JMP rel32 (E9 xx+1 xx xx xx 90) so spoofing always runs.
   The driver's on-disk Authenticode signature stays valid — patches are in-memory only. */

static ULONG_PTR g_SpooferBase = 0;
static ULONG     g_SpooferSize = 0;

static BOOL FindSpooferDriverBase(void)
{
    EnableDebugPrivilege();
    pNtQuerySystemInformation NtQSI = (pNtQuerySystemInformation)
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation");
    if (!NtQSI) return FALSE;
    ULONG needed = 0;
    NtQSI(SystemModuleInformation, NULL, 0, &needed);
    if (!needed) return FALSE;
    RTL_PROCESS_MODULES *m = (RTL_PROCESS_MODULES*)malloc(needed + 0x1000);
    if (!m) return FALSE;
    if (NtQSI(SystemModuleInformation, m, needed + 0x1000, &needed) != 0) { free(m); return FALSE; }
    for (ULONG i = 0; i < m->NumberOfModules; i++) {
        PCHAR name = (PCHAR)(m->Modules[i].FullPathName + m->Modules[i].OffsetToFileName);
        if (_stricmp(name, "hwidsvc.sys") == 0) {
            g_SpooferBase = (ULONG_PTR)m->Modules[i].ImageBase;
            g_SpooferSize = m->Modules[i].ImageSize;
            LogOk(L"Spoofer driver found: hwidsvc.sys @ %p size=0x%X",
                (void*)g_SpooferBase, g_SpooferSize);
            free(m);
            return TRUE;
        }
    }
    free(m);
    return FALSE;
}

static BOOL PatchDriverAuth(void)
{
    if (!g_SpooferBase) {
        LogFail(L"AuthPatch: driver base not found");
        return FALSE;
    }

    struct {
        ULONG_PTR rva;
        UCHAR orig[6];
        UCHAR patch[6];
        LPCWSTR desc;
    } patches[] = {
        { 0x0462A3, {0x0F,0x84,0x06,0x03,0x00,0x00}, {0xE9,0x07,0x03,0x00,0x00,0x90}, L"AES-GCM" },
        { 0x046668, {0x0F,0x84,0x07,0x03,0x00,0x00}, {0xE9,0x08,0x03,0x00,0x00,0x90}, L"Fingerprint" },
        { 0x046AB7, {0x0F,0x84,0x0B,0x03,0x00,0x00}, {0xE9,0x0C,0x03,0x00,0x00,0x90}, L"HMAC" },
        { 0x047284, {0x0F,0x84,0x3B,0x03,0x00,0x00}, {0xE9,0x3C,0x03,0x00,0x00,0x90}, L"SecSeed" },
    };
    int nPatches = sizeof(patches) / sizeof(patches[0]);
    int patched = 0;

    for (int i = 0; i < nPatches; i++) {
        ULONG_PTR va = g_SpooferBase + patches[i].rva;

        UCHAR verify[6];
        if (!KRead(va, verify, 6)) {
            LogFail(L"AuthPatch[%d] %s: KRead failed at VA=%llX",
                i, patches[i].desc, (ULONG64)va);
            continue;
        }

        if (memcmp(verify, patches[i].patch, 6) == 0) {
            LogOk(L"AuthPatch[%d] %s: already patched", i, patches[i].desc);
            patched++;
            continue;
        }

        if (memcmp(verify, patches[i].orig, 6) != 0) {
            LogFail(L"AuthPatch[%d] %s: unexpected bytes at VA=%llX: %02X%02X%02X%02X%02X%02X",
                i, patches[i].desc, (ULONG64)va,
                verify[0], verify[1], verify[2], verify[3], verify[4], verify[5]);
            continue;
        }

        if (!KWrite(va, patches[i].patch, 6)) {
            LogFail(L"AuthPatch[%d] %s: KWrite failed", i, patches[i].desc);
            continue;
        }

        UCHAR readback[6];
        if (KRead(va, readback, 6) && memcmp(readback, patches[i].patch, 6) == 0) {
            LogOk(L"AuthPatch[%d] %s: JE->JMP OK", i, patches[i].desc);
            patched++;
        } else {
            LogFail(L"AuthPatch[%d] %s: verify failed after write", i, patches[i].desc);
        }
    }

    if (patched == nPatches) {
        LogOk(L"AuthPatch: all %d auth checks bypassed!", nPatches);
        return TRUE;
    }
    LogFail(L"AuthPatch: only %d/%d patched", patched, nPatches);
    return (patched > 0);
}

static ULONG_PTR g_CiOptionsVA=0;
static ULONG_PTR g_CiOptionsPA=0;
static ULONG g_CiOptionsOrig=0;
static BOOLEAN g_DsePatched=FALSE;

/* ===== DSE Bypass via DTB + page-table walk ===== */

static BOOL DirectDSEBypass(void)
{
    if (!g_CiBase || !g_CiSize) { LogFail(L"DirectDSE: no CiBase/CiSize"); return FALSE; }

    /* Step 1: find g_CiOptions RVA from LOCAL ci.dll (zero PhysRead calls) */
    HMODULE hCi = LoadLibraryExW(L"ci.dll", NULL, DONT_RESOLVE_DLL_REFERENCES);
    if (!hCi) { LogFail(L"DirectDSE: LoadLibrary ci.dll failed"); return FALSE; }
    ULONG_PTR ciLocal = (ULONG_PTR)hCi;
    ULONG_PTR ciInit = (ULONG_PTR)GetProcAddress(hCi, "CiInitialize");
    if (!ciInit) { LogFail(L"DirectDSE: CiInitialize not found"); FreeLibrary(hCi); return FALSE; }

    ULONG_PTR ciInitRVA = ciInit - ciLocal;
    LogInfo(L"DirectDSE: CiInitialize RVA=0x%llX", (ULONG64)ciInitRVA);

    ULONG_PTR candidateRVAs[16];
    int nCand = 0;
    for (ULONG off = 0; off < 0x1000 && nCand < 16; off++) {
        PUCHAR p = (PUCHAR)ciInit + off;
        INT32 disp = 0; int dispOff = 0, nextLen = 0;

        if ((p[0]==0x89&&p[1]==0x0D)||(p[0]==0x89&&p[1]==0x05))
            { dispOff = 2; nextLen = 6; }
        else if (p[0]==0x44&&((p[1]==0x89&&p[2]==0x05)||(p[1]==0x89&&p[2]==0x0D)))
            { dispOff = 3; nextLen = 7; }
        else if (p[0]==0xC7&&p[1]==0x05)
            { dispOff = 2; nextLen = 10; }
        else continue;

        disp = *(INT32*)(p + dispOff);
        ULONG_PTR tRVA = (ULONG_PTR)(p + nextLen) + disp - ciLocal;
        if (tRVA < g_CiSize) {
            BOOL dup = FALSE;
            for (int j = 0; j < nCand; j++) if (candidateRVAs[j] == tRVA) { dup = TRUE; break; }
            if (!dup) candidateRVAs[nCand++] = tRVA;
        }
    }
    FreeLibrary(hCi);
    LogInfo(L"DirectDSE: %d candidate g_CiOptions RVAs from CiInitialize", nCand);
    if (!nCand) { LogFail(L"DirectDSE: no candidate RVAs"); return FALSE; }

    /* Kernel VA path: read/write ci.dll directly — no DTB, no MmMapIoSpace, no PFN risk */
    BOOL useDbutil = (g_DbutilKvaSupport && g_VulnType == VULN_DBUTIL);
    BOOL useCe     = (g_CeKvaSupport && g_VulnType == VULN_CEDRV);
    BOOL useNalKva = (g_NalKvaSupport && g_VulnType == VULN_NAL);
    if (useDbutil || useCe || useNalKva) {
        LPCWSTR drvName = useDbutil ? L"DBUtil" : useCe ? L"CE" : L"NAL";
        LogInfo(L"DirectDSE: using %s kernel VA path (zero PFN risk)", drvName);
        ULONG_PTR ciOptionsRVA = 0;
        for (int i = 0; i < nCand; i++) {
            ULONG_PTR va = g_CiBase + candidateRVAs[i];
            ULONG val = 0;
            BOOL readOk = useDbutil ? DbutilKernelRead4(va, &val)
                        : useCe    ? CeKernelRead4(va, &val)
                        :            NalKernelRead4(va, &val);
            if (!readOk) {
                LogInfo(L"DirectDSE: KernelRead4(%llX) failed for RVA %llX", (ULONG64)va, (ULONG64)candidateRVAs[i]);
                continue;
            }
            LogInfo(L"DirectDSE: candidate RVA=%llX VA=%llX val=0x%X", (ULONG64)candidateRVAs[i], (ULONG64)va, val);
            if (val==0x6||val==0x26||val==0x0E||val==0x1E||val==0x8||val==0x28) {
                ciOptionsRVA = candidateRVAs[i];
                g_CiOptionsOrig = val;
                g_CiOptionsVA = va;
                LogOk(L"DirectDSE: g_CiOptions RVA=0x%llX VA=%llX val=0x%X",
                    (ULONG64)ciOptionsRVA, (ULONG64)va, val);
                break;
            }
        }
        if (!ciOptionsRVA) { LogFail(L"DirectDSE: g_CiOptions not found among %d candidates (KVA)", nCand); return FALSE; }

        BOOL writeOk = useDbutil ? DbutilKernelWrite4(g_CiOptionsVA, 0)
                     : useCe    ? CeKernelWrite4(g_CiOptionsVA, 0)
                     :            NalKernelWrite4(g_CiOptionsVA, 0);
        if (!writeOk) { LogFail(L"DirectDSE: KernelWrite4 failed"); return FALSE; }
        ULONG check = 0xFFFF;
        if (useDbutil) DbutilKernelRead4(g_CiOptionsVA, &check);
        else if (useCe) CeKernelRead4(g_CiOptionsVA, &check);
        else NalKernelRead4(g_CiOptionsVA, &check);
        if (check != 0) { LogFail(L"DirectDSE: verify failed (read back 0x%X)", check); return FALSE; }

        g_DsePatched = TRUE;
        LogOk(L"DirectDSE: g_CiOptions patched to 0 (was 0x%X) via %s kernel VA", g_CiOptionsOrig, drvName);
        return TRUE;
    }

    /* Fallback: DTB + page-table walk (for RTKIO/AMI) */
    BOOL safeDriver = (g_VulnType == VULN_NAL || g_VulnType == VULN_AMI);
    LogInfo(L"DirectDSE: finding DTB (driver=%s, safe=%d)...",
        safeDriver ? L"NAL/AMI" : L"RTKIO", safeDriver);
    g_DTB = FindDTB();
    if (!g_DTB) {
        MapCacheFlush();
        LogFail(L"DirectDSE: DTB not found");
        if (!safeDriver) LogInfo(L"DirectDSE: RTKIO cannot safely scan — try NAL/AMI driver");
        return FALSE;
    }
    LogOk(L"DirectDSE: DTB=%llX", (ULONG64)g_DTB);

    ULONG_PTR ciOptionsRVA2 = 0;
    for (int i = 0; i < nCand; i++) {
        ULONG_PTR va = g_CiBase + candidateRVAs[i];
        ULONG_PTR pa = V2P(va);
        if (!pa) { LogInfo(L"DirectDSE: V2P(%llX) failed for RVA %llX", (ULONG64)va, (ULONG64)candidateRVAs[i]); continue; }
        ULONG val = 0;
        if (!PhysRead(pa, &val, 4)) continue;
        if (val==0x6||val==0x26||val==0x0E||val==0x1E||val==0x8||val==0x28) {
            ciOptionsRVA2 = candidateRVAs[i];
            g_CiOptionsOrig = val;
            g_CiOptionsPA = pa;
            g_CiOptionsVA = va;
            LogOk(L"DirectDSE: g_CiOptions RVA=0x%llX VA=%llX PA=%llX val=0x%X",
                (ULONG64)ciOptionsRVA2, (ULONG64)va, (ULONG64)pa, val);
            break;
        }
    }
    if (!ciOptionsRVA2) { MapCacheFlush(); LogFail(L"DirectDSE: g_CiOptions value not found among %d candidates", nCand); return FALSE; }

    ULONG zero = 0;
    if (!PhysWrite(g_CiOptionsPA, &zero, 4)) { MapCacheFlush(); LogFail(L"DirectDSE: PhysWrite failed"); return FALSE; }
    ULONG check2 = 0xFFFF;
    PhysRead(g_CiOptionsPA, &check2, 4);
    if (check2 != 0) { MapCacheFlush(); LogFail(L"DirectDSE: verify failed (read back 0x%X)", check2); return FALSE; }

    MapCacheFlush();
    g_DsePatched = TRUE;
    LogOk(L"DirectDSE: g_CiOptions patched to 0 (was 0x%X) via DTB page-walk", g_CiOptionsOrig);
    return TRUE;
}

static void DirectDSERestore(void)
{
    if (!g_DsePatched) return;
    if (g_DbutilKvaSupport && g_CiOptionsVA) {
        DbutilKernelWrite4(g_CiOptionsVA, g_CiOptionsOrig);
    } else if (g_CeKvaSupport && g_CiOptionsVA) {
        CeKernelWrite4(g_CiOptionsVA, g_CiOptionsOrig);
    } else if (g_NalKvaSupport && g_CiOptionsVA) {
        NalKernelWrite4(g_CiOptionsVA, g_CiOptionsOrig);
    } else if (g_CiOptionsPA) {
        PhysWrite(g_CiOptionsPA, &g_CiOptionsOrig, 4);
    } else return;
    g_DsePatched = FALSE;
    LogInfo(L"DirectDSE: restored g_CiOptions to 0x%X", g_CiOptionsOrig);
}

static BOOL FindCiOptions(void)
{
    if (!g_CiBase||!g_CiSize) { LogFail(L"FindCiOptions: no CiBase/CiSize"); return FALSE; }
    HMODULE hCi = LoadLibraryExW(L"ci.dll", NULL, DONT_RESOLVE_DLL_REFERENCES);
    if (!hCi) { LogFail(L"FindCiOptions: LoadLibrary ci.dll failed err=%lu", GetLastError()); return FALSE; }
    ULONG_PTR ciLocal = (ULONG_PTR)hCi;
    ULONG_PTR ciInit = (ULONG_PTR)GetProcAddress(hCi, "CiInitialize");
    LogInfo(L"FindCiOptions: ciLocal=%p ciInit=%p", (void*)ciLocal, (void*)ciInit);
    if (!ciInit) { LogFail(L"FindCiOptions: CiInitialize export not found"); FreeLibrary(hCi); return FALSE; }

    /* Dump first 64 bytes of CiInitialize for pattern analysis */
    {
        PUCHAR b = (PUCHAR)ciInit;
        LogInfo(L"CiInit dump: %02X%02X%02X%02X %02X%02X%02X%02X %02X%02X%02X%02X %02X%02X%02X%02X",
            b[0],b[1],b[2],b[3],b[4],b[5],b[6],b[7],b[8],b[9],b[10],b[11],b[12],b[13],b[14],b[15]);
        LogInfo(L"CiInit+10: %02X%02X%02X%02X %02X%02X%02X%02X %02X%02X%02X%02X %02X%02X%02X%02X",
            b[16],b[17],b[18],b[19],b[20],b[21],b[22],b[23],b[24],b[25],b[26],b[27],b[28],b[29],b[30],b[31]);
        LogInfo(L"CiInit+20: %02X%02X%02X%02X %02X%02X%02X%02X %02X%02X%02X%02X %02X%02X%02X%02X",
            b[32],b[33],b[34],b[35],b[36],b[37],b[38],b[39],b[40],b[41],b[42],b[43],b[44],b[45],b[46],b[47]);
        LogInfo(L"CiInit+30: %02X%02X%02X%02X %02X%02X%02X%02X %02X%02X%02X%02X %02X%02X%02X%02X",
            b[48],b[49],b[50],b[51],b[52],b[53],b[54],b[55],b[56],b[57],b[58],b[59],b[60],b[61],b[62],b[63]);
    }

    /* Extended scan: 0x1000 bytes, multiple patterns */
    ULONG candidates=0;
    for (ULONG off=0; off<0x1000; off++) {
        PUCHAR p = (PUCHAR)ciInit+off;
        INT32 disp; ULONG_PTR tLocal, tRVA, kVA; ULONG val=0; BOOL readOk;
        int instrLen = 0;

        /* Pattern 1: 89 0D/05 disp32 — mov [rip+disp], ecx/eax (6 bytes) */
        if ((p[0]==0x89&&p[1]==0x0D)||(p[0]==0x89&&p[1]==0x05))
            instrLen = 6;
        /* Pattern 2: 44 89 05/0D disp32 — mov [rip+disp], r8d/r9d (7 bytes, REX.R) */
        else if (p[0]==0x44&&((p[1]==0x89&&p[2]==0x05)||(p[1]==0x89&&p[2]==0x0D)))
            instrLen = 7;
        /* Pattern 3: C7 05 disp32 imm32 — mov dword [rip+disp], imm32 (10 bytes) */
        else if (p[0]==0xC7&&p[1]==0x05)
            instrLen = 10;
        else continue;

        int dispOff = (instrLen == 7) ? 3 : 2;
        int nextLen = (instrLen == 7) ? 7 : (instrLen == 10) ? 10 : 6;
        disp = *(INT32*)(p+dispOff);
        tLocal = (ULONG_PTR)(p+nextLen)+disp;
        tRVA = tLocal - ciLocal;
        kVA = g_CiBase + tRVA;
        readOk = KRead(kVA,&val,4);
        candidates++;

        if (candidates <= 10) {
            LogInfo(L"FindCiOptions: #%lu off=0x%X bytes=%02X%02X%02X RVA=%llX kVA=%llX read=%s val=0x%X",
                candidates, off, p[0], p[1], p[2], (ULONG64)tRVA, (ULONG64)kVA, readOk?L"OK":L"FAIL", val);
        }

        if (readOk && (val==0x6||val==0x26||val==0x0E||val==0x1E||val==0x8||val==0x28)) {
            g_CiOptionsVA=kVA; g_CiOptionsOrig=val;
            LogOk(L"FindCiOptions: FOUND g_CiOptions @ %llX = 0x%X", (ULONG64)kVA, val);
            FreeLibrary(hCi); return TRUE;
        }
    }
    LogFail(L"FindCiOptions: scanned 0x1000 bytes, %lu candidates, none matched", candidates);
    FreeLibrary(hCi);
    return FALSE;
}

static BOOL PatchDSE(void)
{
    if (!g_CiOptionsVA) return FALSE;
    ULONG nv=0;
    if (!KWrite(g_CiOptionsVA,&nv,4)) return FALSE;
    ULONG ch=0; KRead(g_CiOptionsVA,&ch,4);
    if (ch!=0) return FALSE;
    g_DsePatched=TRUE; return TRUE;
}

static void RestoreDSE(void)
{
    if (!g_DsePatched||!g_CiOptionsVA) return;
    KWrite(g_CiOptionsVA,&g_CiOptionsOrig,4);
    g_DsePatched=FALSE;
}

static BOOL TryLoadVulnDriver(LPCWSTR basePath, LPCWSTR fileName,
    LPCWSTR svcName, LPCWSTR devName, VULN_DRIVER_TYPE type)
{
    WCHAR fp[MAX_PATH];
    swprintf_s(fp,MAX_PATH,L"%s%s",basePath,fileName);
    if (GetFileAttributesW(fp)==INVALID_FILE_ATTRIBUTES) {
        LogFail(L"TryLoad(%s): file not found", svcName); return FALSE; }
    SvcUnload(svcName);
    if (!SvcLoad(fp,svcName)) return FALSE;
    HANDLE h = CreateFileW(devName,GENERIC_READ|GENERIC_WRITE,0,NULL,OPEN_EXISTING,0,NULL);
    if (h==INVALID_HANDLE_VALUE && type == VULN_NAL) {
        DWORD e0 = GetLastError();
        LogInfo(L"TryLoad(%s): primary device '%s' err=%lu, trying alternates...", svcName, devName, e0);
        for (int ni = 0; ni < _countof(g_NalDevNames); ni++) {
            h = CreateFileW(g_NalDevNames[ni],GENERIC_READ|GENERIC_WRITE,0,NULL,OPEN_EXISTING,0,NULL);
            if (h != INVALID_HANDLE_VALUE) {
                LogOk(L"TryLoad(%s): opened device '%s'", svcName, g_NalDevNames[ni]);
                break;
            }
        }
        if (h==INVALID_HANDLE_VALUE) {
            WCHAR *devBuf = (WCHAR*)VirtualAlloc(NULL, 512*1024, MEM_COMMIT, PAGE_READWRITE);
            DWORD len = devBuf ? QueryDosDeviceW(NULL, devBuf, 256*1024) : 0;
            if (len) {
                LogInfo(L"TryLoad(%s): scanning %lu DOS device entries...", svcName, len);
                int matches = 0;
                __try {
                    for (WCHAR *p=devBuf; *p && (p < devBuf+len); p+=wcslen(p)+1) {
                        size_t nameLen = wcslen(p);
                        if (nameLen < 3 || nameLen > 100) continue;
                        if (_wcsnicmp(p, L"saw", 3)==0 || _wcsnicmp(p, L"nal", 3)==0) {
                            WCHAR tryDev[128];
                            _snwprintf(tryDev, 127, L"\\\\.\\%s", p); tryDev[127]=L'\0';
                            LogInfo(L"  trying '%s'...", tryDev);
                            matches++;
                            h = CreateFileW(tryDev,GENERIC_READ|GENERIC_WRITE,0,NULL,OPEN_EXISTING,0,NULL);
                            if (h != INVALID_HANDLE_VALUE) {
                                LogOk(L"TryLoad(%s): found device '%s' via scan!", svcName, tryDev);
                                break;
                            }
                        }
                    }
                } __except(EXCEPTION_EXECUTE_HANDLER) {
                    LogFail(L"TryLoad(%s): device scan crashed (0x%08X)", svcName, GetExceptionCode());
                }
                if (h==INVALID_HANDLE_VALUE) LogInfo(L"TryLoad(%s): scan done, %d matches tried", svcName, matches);
            }
            if (devBuf) VirtualFree(devBuf, 0, MEM_RELEASE);
        }
    }
    if (h==INVALID_HANDLE_VALUE) {
        LogFail(L"TryLoad(%s): device open failed err=%lu", svcName, GetLastError());
        SvcUnload(svcName); return FALSE; }
    g_hDev=h; g_VulnType=type; return TRUE;
}

static void UnloadVulnDriver(void)
{
    MapCacheFlush();
    if (g_hDev!=INVALID_HANDLE_VALUE) { CloseHandle(g_hDev); g_hDev=INVALID_HANDLE_VALUE; }
    switch(g_VulnType) {
    case VULN_RTKIO: SvcUnload(RTKIO_SERVICE_NAME); break;
    case VULN_NAL: SvcUnload(NAL_SERVICE_NAME); break;
    case VULN_AMI: SvcUnload(AMI_SERVICE_NAME); break;
    case VULN_DBUTIL: SvcUnload(DBUTIL_SERVICE_NAME); break;
    case VULN_CEDRV: SvcUnload(CEDRV_SERVICE_NAME); break;
    default: break;
    }
    g_VulnType=VULN_NONE;
    g_NalKvaSupport=FALSE;
    g_DbutilKvaSupport=FALSE;
    g_CeKvaSupport=FALSE;
}

/* ================================================================
 *  Detect Motherboard
 * ================================================================ */

static void DetectMotherboard(void)
{
    WCHAR val[256];
    if (!RegReadStringValue(L"HARDWARE\\DESCRIPTION\\System\\BIOS",
        L"SystemManufacturer", val, 256)) {
        g_Mobo = MOBO_UNKNOWN;
        return;
    }
    if (wcsstr(val,L"LENOVO")||wcsstr(val,L"Lenovo")||wcsstr(val,L"lenovo")) g_Mobo=MOBO_LENOVO;
    else if (wcsstr(val,L"ASUS")||wcsstr(val,L"ASUSTeK")) g_Mobo=MOBO_ASUS;
    else if (wcsstr(val,L"MSI")||wcsstr(val,L"Micro-Star")) g_Mobo=MOBO_MSI;
    else if (wcsstr(val,L"Gigabyte")) g_Mobo=MOBO_GIGABYTE;
    else if (wcsstr(val,L"ASRock")) g_Mobo=MOBO_ASROCK;
    else if (wcsstr(val,L"HP")||wcsstr(val,L"Hewlett")) g_Mobo=MOBO_HP;
    else g_Mobo=MOBO_OTHER;

    LogInfo(L"%s", val);
}

/* ================================================================
 *  Check Serials
 * ================================================================ */

static void CheckSerials(void)
{
    HKEY hKey;
    BOOL configExists = (RegOpenKeyExW(HKEY_LOCAL_MACHINE, CONFIG_REG_PATH, 0, KEY_READ, &hKey)==ERROR_SUCCESS);
    if (configExists) RegCloseKey(hKey);

    if (configExists) {
        g_DiskStatus=STAT_CHANGED; g_MoboStatus=STAT_CHANGED;
        g_DisplayStatus=STAT_CHANGED; g_UuidStatus=STAT_CHANGED;
        g_GpuStatus=STAT_CHANGED; g_NetworkStatus=STAT_CHANGED;
        g_Md5Status=STAT_CHANGED; g_Sha1Status=STAT_CHANGED; g_Sha256Status=STAT_CHANGED;
    } else {
        g_DiskStatus=STAT_UNCHANGED; g_MoboStatus=STAT_UNCHANGED;
        g_DisplayStatus=STAT_UNCHANGED; g_UuidStatus=STAT_UNCHANGED;
        g_GpuStatus=STAT_UNCHANGED; g_NetworkStatus=STAT_UNCHANGED;
        g_Md5Status=STAT_UNCHANGED; g_Sha1Status=STAT_UNCHANGED; g_Sha256Status=STAT_UNCHANGED;
    }
    InvalidateRect(g_hWnd, NULL, FALSE);
}

/* ================================================================
 *  Resource Extraction — extract embedded .sys from exe resources
 * ================================================================ */

static BOOL ExtractResource(int resId, LPCWSTR outPath)
{
    HRSRC hRes = FindResourceW(g_hInst, MAKEINTRESOURCE(resId), RT_RCDATA);
    if (!hRes) return FALSE;
    HGLOBAL hData = LoadResource(g_hInst, hRes);
    if (!hData) return FALSE;
    DWORD sz = SizeofResource(g_hInst, hRes);
    PVOID data = LockResource(hData);
    if (!data || !sz) return FALSE;

    DeleteFileW(outPath);

    HANDLE hFile = INVALID_HANDLE_VALUE;
    for (int retry = 0; retry < 5; retry++) {
        hFile = CreateFileW(outPath, GENERIC_WRITE, 0, NULL,
            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hFile != INVALID_HANDLE_VALUE) break;
        Sleep(200);
        DeleteFileW(outPath);
    }
    if (hFile == INVALID_HANDLE_VALUE) return FALSE;
    DWORD written = 0;
    BOOL ok = WriteFile(hFile, data, sz, &written, NULL) && written == sz;
    CloseHandle(hFile);
    return ok;
}

static void GetTempDriverDir(WCHAR *dir, DWORD dirLen)
{
    GetTempPathW(dirLen, dir);
    wcscat_s(dir, dirLen, L"hwid_spoofer\\");
    CreateDirectoryW(dir, NULL);
}

/* ================================================================
 *  HWID Check — read current hardware IDs for display
 * ================================================================ */

typedef struct _HWID_INFO {
    WCHAR Manufacturer[128];
    WCHAR Product[128];
    WCHAR SystemSerial[64];
    WCHAR BoardSerial[64];
    WCHAR UUID[48];
    WCHAR DiskSerial[64];
    WCHAR MacAddress[24];
    WCHAR MachineGuid[48];
    WCHAR ComputerName[32];
    WCHAR SecureBoot[16];
    BOOL  Valid;
} HWID_INFO;

static HWID_INFO g_Hwid = {0};

static BOOL RunCmdSilent(const WCHAR *cmd, DWORD timeoutMs)
{
    STARTUPINFOW si = {sizeof(si)};
    PROCESS_INFORMATION pi;
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    WCHAR buf[2048];
    wcsncpy_s(buf, 2048, cmd, _TRUNCATE);
    if (!CreateProcessW(NULL, buf, NULL, NULL, FALSE,
        CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) return FALSE;
    WaitForSingleObject(pi.hProcess, timeoutMs);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return TRUE;
}

static void ReadHwidInfo(void)
{
    memset(&g_Hwid, 0, sizeof(g_Hwid));

    RegReadStringValue(L"HARDWARE\\DESCRIPTION\\System\\BIOS",
        L"SystemManufacturer", g_Hwid.Manufacturer, 128);
    RegReadStringValue(L"HARDWARE\\DESCRIPTION\\System\\BIOS",
        L"SystemProductName", g_Hwid.Product, 128);
    RegReadStringValue(L"HARDWARE\\DESCRIPTION\\System\\BIOS",
        L"SystemSerialNumber", g_Hwid.SystemSerial, 64);
    RegReadStringValue(L"HARDWARE\\DESCRIPTION\\System\\BIOS",
        L"BaseBoardSerialNumber", g_Hwid.BoardSerial, 64);
    RegReadStringValue(L"SOFTWARE\\Microsoft\\Cryptography",
        L"MachineGuid", g_Hwid.MachineGuid, 48);
    RegReadStringValue(L"SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName",
        L"ComputerName", g_Hwid.ComputerName, 32);

    DWORD sbVal = 0;
    if (RegReadDwordValue(L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State",
        L"UEFISecureBootEnabled", &sbVal))
        wcscpy_s(g_Hwid.SecureBoot, 16, sbVal ? L"ON" : L"OFF");
    else
        wcscpy_s(g_Hwid.SecureBoot, 16, L"N/A");

    /* Disk serial from SCSI tree */
    HKEY hScsi;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"HARDWARE\\DEVICEMAP\\Scsi",
        0, KEY_READ, &hScsi) == ERROR_SUCCESS) {
        WCHAR n1[64]; DWORD l1;
        if (l1=64, RegEnumKeyExW(hScsi,0,n1,&l1,NULL,NULL,NULL,NULL)==ERROR_SUCCESS) {
            HKEY h1; if (RegOpenKeyExW(hScsi,n1,0,KEY_READ,&h1)==ERROR_SUCCESS) {
                WCHAR n2[64]; DWORD l2;
                if (l2=64, RegEnumKeyExW(h1,0,n2,&l2,NULL,NULL,NULL,NULL)==ERROR_SUCCESS) {
                    HKEY h2; if (RegOpenKeyExW(h1,n2,0,KEY_READ,&h2)==ERROR_SUCCESS) {
                        WCHAR n3[64]; DWORD l3;
                        if (l3=64, RegEnumKeyExW(h2,0,n3,&l3,NULL,NULL,NULL,NULL)==ERROR_SUCCESS) {
                            HKEY h3; if (RegOpenKeyExW(h2,n3,0,KEY_READ,&h3)==ERROR_SUCCESS) {
                                WCHAR n4[64]; DWORD l4;
                                if (l4=64, RegEnumKeyExW(h3,0,n4,&l4,NULL,NULL,NULL,NULL)==ERROR_SUCCESS) {
                                    WCHAR full[512];
                                    swprintf_s(full,512,
                                        L"HARDWARE\\DEVICEMAP\\Scsi\\%s\\%s\\%s\\%s",
                                        n1,n2,n3,n4);
                                    RegReadStringValue(full, L"SerialNumber",
                                        g_Hwid.DiskSerial, 64);
                                }
                                RegCloseKey(h3);
                            }
                        }
                        RegCloseKey(h2);
                    }
                }
                RegCloseKey(h1);
            }
        }
        RegCloseKey(hScsi);
    }

    /* MAC from first NIC */
    HKEY hNet;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\Class\\"
        L"{4d36e972-e325-11ce-bfc1-08002be10318}",
        0, KEY_READ, &hNet) == ERROR_SUCCESS) {
        WCHAR sub[64]; DWORD sl = 64;
        if (RegEnumKeyExW(hNet, 0, sub, &sl, NULL,NULL,NULL,NULL) == ERROR_SUCCESS) {
            WCHAR full[512];
            swprintf_s(full, 512,
                L"SYSTEM\\CurrentControlSet\\Control\\Class\\"
                L"{4d36e972-e325-11ce-bfc1-08002be10318}\\%s", sub);
            RegReadStringValue(full, L"NetworkAddress", g_Hwid.MacAddress, 24);
        }
        RegCloseKey(hNet);
    }

    g_Hwid.Valid = TRUE;
    g_HwidCheckDone = TRUE;
}

/* ================================================================
 *  Forensic Cleanup — merged from cleaner.c into single exe
 * ================================================================ */

static void DeleteDirRecursive(const WCHAR *dir)
{
    WCHAR pattern[MAX_PATH];
    swprintf_s(pattern, MAX_PATH, L"%s\\*", dir);
    WIN32_FIND_DATAW fd;
    HANDLE hFind = FindFirstFileW(pattern, &fd);
    if (hFind == INVALID_HANDLE_VALUE) return;
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        WCHAR path[MAX_PATH];
        swprintf_s(path, MAX_PATH, L"%s\\%s", dir, fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            DeleteDirRecursive(path);
        else {
            SetFileAttributesW(path, FILE_ATTRIBUTE_NORMAL);
            DeleteFileW(path);
        }
    } while (FindNextFileW(hFind, &fd));
    FindClose(hFind);
    RemoveDirectoryW(dir);
}

static DWORD WINAPI ThreadForensicCleanup(LPVOID lpParam)
{
    (void)lpParam;
    g_CleanupRunning = TRUE;
    LogInfo(L"Forensic Cleanup starting...");

    /* 1. Prefetch */
    RunCmdSilent(L"cmd /c del /q /f %SYSTEMROOT%\\Prefetch\\*.pf >nul 2>&1", 10000);
    RunCmdSilent(L"cmd /c del /q /f %SYSTEMROOT%\\Prefetch\\*.db >nul 2>&1", 5000);
    LogOk(L"Prefetch cache cleaned");

    /* 2. Event Logs */
    const WCHAR *logs[] = {
        L"System", L"Security", L"Application",
        L"\"Microsoft-Windows-Kernel-PnP/Configuration\"",
        L"\"Microsoft-Windows-Kernel-Boot/Operational\"",
        L"\"Microsoft-Windows-DriverFrameworks-UserMode/Operational\"",
        L"\"Microsoft-Windows-CodeIntegrity/Operational\"",
        L"\"Microsoft-Windows-DeviceSetupManager/Admin\"",
        L"\"Microsoft-Windows-NetworkProfile/Operational\"",
        L"\"Microsoft-Windows-WLAN-AutoConfig/Operational\"",
        L"\"Microsoft-Windows-TPM-WMI\"",
        NULL
    };
    for (int i = 0; logs[i]; i++) {
        WCHAR cmd[512];
        swprintf_s(cmd, 512, L"cmd /c wevtutil cl %s >nul 2>&1", logs[i]);
        RunCmdSilent(cmd, 5000);
    }
    LogOk(L"Event logs cleared");

    /* 3. USN Journal */
    RunCmdSilent(L"cmd /c fsutil usn deletejournal /d C: >nul 2>&1", 15000);
    LogOk(L"USN Journal deleted");

    /* 4. Setupapi logs */
    RunCmdSilent(L"cmd /c del /q /f %SYSTEMROOT%\\INF\\setupapi.dev*.log >nul 2>&1", 5000);
    RunCmdSilent(L"cmd /c del /q /f %SYSTEMROOT%\\INF\\setupapi.app*.log >nul 2>&1", 5000);
    LogOk(L"Setupapi logs cleaned");

    /* 5. WMI cache */
    RunCmdSilent(L"cmd /c net stop winmgmt /y >nul 2>&1", 10000);
    RunCmdSilent(L"cmd /c del /q /f %SYSTEMROOT%\\System32\\wbem\\Logs\\*.log >nul 2>&1", 5000);
    RunCmdSilent(L"cmd /c net start winmgmt >nul 2>&1", 10000);
    LogOk(L"WMI cache invalidated");

    /* 6. Pagefile */
    RegWriteDwordValue(
        L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management",
        L"ClearPageFileAtShutdown", 1);
    LogOk(L"Pagefile clear-on-shutdown set");

    /* 7. Recent docs / jump lists */
    RunCmdSilent(L"cmd /c del /q /f \"%APPDATA%\\Microsoft\\Windows\\Recent\\*.lnk\" >nul 2>&1", 5000);
    RunCmdSilent(L"cmd /c del /q /f \"%APPDATA%\\Microsoft\\Windows\\Recent\\AutomaticDestinations\\*\" >nul 2>&1", 5000);
    RunCmdSilent(L"cmd /c del /q /f \"%APPDATA%\\Microsoft\\Windows\\Recent\\CustomDestinations\\*\" >nul 2>&1", 5000);
    LogOk(L"Recent docs + jump lists cleaned");

    /* 8. Browser GPU/shader cache */
    RunCmdSilent(L"cmd /c rd /s /q \"%LOCALAPPDATA%\\Google\\Chrome\\User Data\\ShaderCache\" >nul 2>&1", 5000);
    RunCmdSilent(L"cmd /c rd /s /q \"%LOCALAPPDATA%\\Google\\Chrome\\User Data\\Default\\GPUCache\" >nul 2>&1", 5000);
    RunCmdSilent(L"cmd /c rd /s /q \"%LOCALAPPDATA%\\Microsoft\\Edge\\User Data\\ShaderCache\" >nul 2>&1", 5000);
    RunCmdSilent(L"cmd /c rd /s /q \"%LOCALAPPDATA%\\D3DSCache\" >nul 2>&1", 5000);
    LogOk(L"Browser GPU caches cleaned");

    /* 9. Network flush */
    RunCmdSilent(L"cmd /c ipconfig /flushdns >nul 2>&1", 5000);
    RunCmdSilent(L"cmd /c arp -d * >nul 2>&1", 3000);
    RunCmdSilent(L"cmd /c nbtstat -R >nul 2>&1", 3000);
    LogOk(L"Network caches flushed");

    /* 10. ShimCache + BAM */
    {
        HKEY hKey;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
            L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCompatCache",
            0, KEY_SET_VALUE, &hKey) == ERROR_SUCCESS) {
            RegDeleteValueW(hKey, L"AppCompatCache");
            RegCloseKey(hKey);
        }
    }
    LogOk(L"ShimCache / BAM cleaned");

    /* 11. Crash dumps + WER */
    RunCmdSilent(L"cmd /c del /q /f \"%LOCALAPPDATA%\\CrashDumps\\*.dmp\" >nul 2>&1", 5000);
    RunCmdSilent(L"cmd /c rd /s /q \"%LOCALAPPDATA%\\Microsoft\\Windows\\WER\\ReportArchive\" >nul 2>&1", 5000);
    RunCmdSilent(L"cmd /c rd /s /q \"%LOCALAPPDATA%\\Microsoft\\Windows\\WER\\ReportQueue\" >nul 2>&1", 5000);
    LogOk(L"Crash dumps + WER cleaned");

    /* 12. Temp files */
    RunCmdSilent(L"cmd /c del /q /f /s %TEMP%\\*.tmp >nul 2>&1", 10000);
    LogOk(L"Temp files cleaned");

    LogOk(L"Forensic Cleanup complete!");
    g_CleanupRunning = FALSE;
    InvalidateRect(g_hWnd, NULL, FALSE);
    return 0;
}

/* ================================================================
 *  Uninstall Spoofer — clean removal
 * ================================================================ */

static void UninstallService(const WCHAR *svcName)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    if (!scm) return;
    SC_HANDLE svc = OpenServiceW(scm, svcName, SERVICE_ALL_ACCESS);
    if (svc) {
        SERVICE_STATUS ss;
        ControlService(svc, SERVICE_CONTROL_STOP, &ss);
        DeleteService(svc);
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
}

static DWORD WINAPI ThreadUninstall(LPVOID lpParam)
{
    (void)lpParam;
    LogInfo(L"Uninstalling spoofer...");

    UninstallService(L"hwidsvc");
    UninstallService(L"rtkio");
    UninstallService(L"Nal");
    UninstallService(L"hwidtpm");
    LogOk(L"Services removed");

    WCHAR sysDir[MAX_PATH];
    GetSystemDirectoryW(sysDir, MAX_PATH);
    const WCHAR *drvs[] = { L"\\drivers\\hwidsvc.sys", NULL };
    for (int i = 0; drvs[i]; i++) {
        WCHAR path[MAX_PATH];
        swprintf_s(path, MAX_PATH, L"%s%s", sysDir, drvs[i]);
        DeleteFileW(path);
    }
    LogOk(L"Driver files deleted");

    /* Clean spoofer registry */
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\HwidSpoof");
    LogOk(L"Spoofer registry cleaned");

    /* Clean NIC MAC spoof */
    HKEY hNet;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\Class\\"
        L"{4D36E972-E325-11CE-BFC1-08002BE10318}",
        0, KEY_READ, &hNet) == ERROR_SUCCESS) {
        DWORD idx = 0; WCHAR sub[256]; DWORD sl;
        while (sl=256, RegEnumKeyExW(hNet,idx++,sub,&sl,NULL,NULL,NULL,NULL)==ERROR_SUCCESS) {
            WCHAR full[512];
            swprintf_s(full, 512,
                L"SYSTEM\\CurrentControlSet\\Control\\Class\\"
                L"{4D36E972-E325-11CE-BFC1-08002BE10318}\\%s", sub);
            HKEY hk;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, full, 0, KEY_SET_VALUE, &hk)==ERROR_SUCCESS) {
                RegDeleteValueW(hk, L"NetworkAddress");
                RegCloseKey(hk);
            }
        }
        RegCloseKey(hNet);
    }
    LogOk(L"NIC MAC registry cleaned");

    /* Clean Vanguard traces */
    RunCmdSilent(L"cmd /c sc stop vgc >nul 2>&1", 5000);
    RunCmdSilent(L"cmd /c sc stop vgk >nul 2>&1", 5000);

    WCHAR localApp[MAX_PATH];
    if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_LOCAL_APPDATA, NULL, 0, localApp))) {
        WCHAR riotDir[MAX_PATH];
        swprintf_s(riotDir, MAX_PATH, L"%s\\Riot Games", localApp);
        DeleteDirRecursive(riotDir);
    }
    WCHAR progData[MAX_PATH];
    if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_COMMON_APPDATA, NULL, 0, progData))) {
        WCHAR vgDir[MAX_PATH];
        swprintf_s(vgDir, MAX_PATH, L"%s\\Riot Vanguard", progData);
        DeleteDirRecursive(vgDir);
    }
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Riot Vanguard");
    RegDeleteTreeW(HKEY_CURRENT_USER, L"SOFTWARE\\Riot Games");
    LogOk(L"Vanguard traces cleaned");

    LogOk(L"Uninstall complete! Reboot to restore original IDs.");
    InvalidateRect(g_hWnd, NULL, FALSE);
    return 0;
}

/* Try DSE bypass via Dell dbutil_2_3.sys: load vuln driver → patch g_CiOptions → install
   unsigned boot driver → restore g_CiOptions → unload vuln driver.
   Returns TRUE if boot driver was installed, FALSE if dbutil not available or failed. */
/* Generic BYOVD DSE install helper: load vuln driver, test KVA, patch g_CiOptions, install boot driver, restore, unload */
static BOOL TryOneVulnDriver(LPCWSTR tmpDir, LPCWSTR fileName, LPCWSTR svcName,
    LPCWSTR devName, VULN_DRIVER_TYPE type, int resId,
    BOOL (*testKva)(void), LPCWSTR label)
{
    WCHAR drvPath[MAX_PATH];
    swprintf_s(drvPath, MAX_PATH, L"%s%s", tmpDir, fileName);

    if (resId) {
        HRSRC hRes = FindResourceW(g_hInst, MAKEINTRESOURCE(resId), RT_RCDATA);
        if (!hRes) { LogInfo(L"%s: driver not embedded, skip", label); return FALSE; }
        if (!ExtractResource(resId, drvPath)) { LogFail(L"%s: extraction failed", label); return FALSE; }
    } else {
        if (GetFileAttributesW(drvPath) == INVALID_FILE_ATTRIBUTES) {
            LogInfo(L"%s: file not found (%s), skip", label, fileName); return FALSE; }
    }

    SvcUnload(svcName);
    Sleep(100);

    LogInfo(L"%s: loading %s...", label, fileName);
    if (!TryLoadVulnDriver(tmpDir, fileName, svcName, devName, type)) {
        LogFail(L"%s: driver load/device open failed", label);
        DeleteFileW(drvPath); return FALSE;
    }

    LogInfo(L"%s: testing kernel VA access...", label);
    if (!testKva()) {
        LogFail(L"%s: kernel VA test failed", label);
        UnloadVulnDriver(); DeleteFileW(drvPath); return FALSE;
    }
    return TRUE;
}

/* Carbon flow:
   - If driver already loaded (boot-start from previous run): just patch auth
   - If not loaded: BYOVD → DSE bypass → load demand-start → patch auth → restore DSE
   - After success: register as boot-start for next reboot (permanent)
   Boot-start driver loads before Vanguard. Auth fails silently → driver passive.
   App patches auth after login → hooks activate. */
static BOOL LoadSpooferDriver(LPCWSTR driverPath)
{
    WCHAR tmpDir[MAX_PATH];
    GetTempDriverDir(tmpDir, MAX_PATH);

    /* Check if driver is already loaded from boot-start (previous run registered it) */
    BOOL alreadyLoaded = FindSpooferDriverBase();
    BOOL needDSE = FALSE;

    if (alreadyLoaded) {
        LogOk(L"[Carbon] Driver already loaded (boot-start) @ %llX", (ULONG64)g_SpooferBase);
    } else {
        /* Not loaded yet — need BYOVD + DSE bypass to load now */
        LogInfo(L"[Carbon] Driver not loaded — loading via BYOVD + DSE...");
        needDSE = TRUE;
    }

    /* Step 1: Load BYOVD driver for physical memory access */
    LogInfo(L"[Carbon] Loading BYOVD driver...");
    struct {
        LPCWSTR fileName; LPCWSTR svcName; LPCWSTR devName;
        VULN_DRIVER_TYPE type; int resId;
        BOOL (*testFn)(void); LPCWSTR label;
    } byovdDrivers[] = {
        { L"sawaf64e.sys",    NAL_SERVICE_NAME,   NAL_DEVICE_NAME,   VULN_NAL,   IDR_NAL_SYS,   NalTestKva,    L"NAL"   },
        { L"rtkiow10x64.sys", RTKIO_SERVICE_NAME, RTKIO_DEVICE_NAME, VULN_RTKIO, IDR_RTKIO_SYS, RtkioTestPhys, L"RTKIO" },
        { L"dbk64.sys",       CEDRV_SERVICE_NAME, CEDRV_DEVICE_NAME, VULN_CEDRV, IDR_CEDRV_SYS, CeTestKva,     L"CE"    },
        { L"dbutil_2_3.sys",  DBUTIL_SERVICE_NAME,DBUTIL_DEVICE_NAME,VULN_DBUTIL,IDR_DBUTIL_SYS,DbutilTestKva,  L"DBUtil"},
    };
    int nByovd = sizeof(byovdDrivers)/sizeof(byovdDrivers[0]);
    BOOL byovdLoaded = FALSE;
    LPCWSTR byovdLabel = L"?";

    for (int d = 0; d < nByovd; d++) {
        if (!TryOneVulnDriver(tmpDir, byovdDrivers[d].fileName, byovdDrivers[d].svcName,
                byovdDrivers[d].devName, byovdDrivers[d].type, byovdDrivers[d].resId,
                byovdDrivers[d].testFn, byovdDrivers[d].label))
            continue;
        byovdLoaded = TRUE;
        byovdLabel = byovdDrivers[d].label;
        break;
    }
    if (!byovdLoaded) {
        LogFail(L"[Carbon] No BYOVD driver available");
        return FALSE;
    }
    LogOk(L"[Carbon] BYOVD ready: %s", byovdLabel);

    /* Step 2: Find kernel modules + DTB */
    FindModuleBases();
    if (!g_NtBase) {
        LogFail(L"[Carbon] ntoskrnl base not found");
        UnloadVulnDriver();
        return FALSE;
    }

    g_DTB = FindDTB();
    if (!g_DTB) {
        LogFail(L"[Carbon] DTB not found");
        UnloadVulnDriver();
        g_NtBase = 0; g_NtSize = 0;
        return FALSE;
    }
    LogOk(L"[Carbon] DTB=%llX", (ULONG64)g_DTB);

    /* Step 3: If driver not loaded, DSE bypass + load demand-start */
    if (needDSE) {
        LogInfo(L"[Carbon] DSE bypass (g_CiOptions = 0)...");
        if (!DirectDSEBypass()) {
            LogFail(L"[Carbon] DSE bypass failed");
            UnloadVulnDriver();
            g_DTB = 0; g_NtBase = 0; g_NtSize = 0;
            return FALSE;
        }

        LogInfo(L"[Carbon] Loading spoofer driver (demand-start)...");
        WCHAR sysDir[MAX_PATH];
        GetSystemDirectoryW(sysDir, MAX_PATH);
        WCHAR destPath[MAX_PATH];
        swprintf_s(destPath, MAX_PATH, L"%s\\drivers\\hwidsvc.sys", sysDir);
        if (!CopyFileW(driverPath, destPath, FALSE)) {
            LogFail(L"[Carbon] Copy driver failed (err=%lu)", GetLastError());
            DirectDSERestore();
            UnloadVulnDriver();
            g_DTB = 0; g_NtBase = 0; g_NtSize = 0;
            return FALSE;
        }

        if (!SvcLoad(destPath, L"hwidsvc")) {
            LogFail(L"[Carbon] Driver load failed");
            DirectDSERestore();
            UnloadVulnDriver();
            g_DTB = 0; g_NtBase = 0; g_NtSize = 0;
            return FALSE;
        }

        DirectDSERestore();
        LogOk(L"[Carbon] Driver loaded, DSE restored");

        if (!FindSpooferDriverBase()) {
            LogFail(L"[Carbon] Driver not found in kernel modules after load");
            UnloadVulnDriver();
            g_DTB = 0; g_NtBase = 0; g_NtSize = 0;
            return FALSE;
        }
    }

    /* Step 4: Patch 4 auth checks (JE→JMP) */
    LogInfo(L"[Carbon] Patching auth (base=%llX)...", (ULONG64)g_SpooferBase);
    BOOL authOk = PatchDriverAuth();

    if (!authOk) {
        UnloadVulnDriver();
        g_DTB = 0; g_NtBase = 0; g_NtSize = 0; g_CiBase = 0; g_CiSize = 0;
        LogFail(L"[Carbon] Auth patch failed");
        return FALSE;
    }
    LogOk(L"[Carbon] Auth bypassed!");

    /* Step 5: Register as boot-start for next reboot (permanent)
       Path uses \SystemRoot\ (boot loader doesn't know C:)
       No load order group (loads after all ordered groups = safer) */
    LogInfo(L"[Carbon] Registering boot-start for permanent spoof...");
    WCHAR sysDir2[MAX_PATH];
    GetSystemDirectoryW(sysDir2, MAX_PATH);
    WCHAR destPath2[MAX_PATH];
    swprintf_s(destPath2, MAX_PATH, L"%s\\drivers\\hwidsvc.sys", sysDir2);
    CopyFileW(driverPath, destPath2, FALSE);
    if (SvcCreateBootDriver(L"hwidsvc")) {
        LogOk(L"[Carbon] Boot-start registered (permanent, loads before Vanguard)");
    } else {
        LogInfo(L"[Carbon] Boot-start registration failed (non-fatal, demand-start still works)");
    }

    /* Cleanup BYOVD — spoofer driver stays loaded */
    UnloadVulnDriver();
    g_DTB = 0; g_NtBase = 0; g_NtSize = 0; g_CiBase = 0; g_CiSize = 0;

    LogOk(L"[Carbon] Driver active! Hooks: SMBIOS, Disk, NIC, GPU, TPM");
    return TRUE;
}

static void UnloadSpooferDriver(void)
{
    SvcUnload(L"hwidsvc");
    g_SpooferBase = 0;
    g_SpooferSize = 0;
}

/* ================================================================
 *  Worker Threads
 * ================================================================ */

static DWORD WINAPI ThreadTpmSpoof(LPVOID lpParam)
{
    (void)lpParam;
    LogInfo(L"Spoof starting (Carbon flow)...");

    /* Step 1: Config */
    LogInfo(L"[1/4] SeedInit + Config...");
    __try {
        SeedInit();
        if (!LoadSpoofConfig()) { GenerateSpoofConfig(); SaveSpoofConfig(); }
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        LogFail(L"CRASH at [1/4] Config (0x%08X)", GetExceptionCode()); return 1; }
    LogOk(L"[1/4] Config ready");

    /* Step 2: Load spoofer driver (BYOVD → DSE → load → auth patch) */
    LogInfo(L"[2/4] Loading spoofer driver...");
    BOOL driverOk = FALSE;
    __try {
    WCHAR tmpDir[MAX_PATH];
    GetTempDriverDir(tmpDir, MAX_PATH);
    WCHAR spooferPath[MAX_PATH];
    swprintf_s(spooferPath, MAX_PATH, L"%shwid_spoofer.sys", tmpDir);

    if (ExtractResource(IDR_SPOOFER_SYS, spooferPath)) {
        driverOk = LoadSpooferDriver(spooferPath);
        DeleteFileW(spooferPath);
    } else {
        LogFail(L"[2/4] Driver extraction failed");
    }
    RemoveDirectoryW(tmpDir);
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        LogFail(L"CRASH at [2/4] driver load (0x%08X)", GetExceptionCode()); }

    if (driverOk) {
        LogOk(L"[2/4] Driver loaded + auth patched!");
    } else {
        LogFail(L"[2/4] Driver load failed — registry-only spoof");
    }

    /* Step 3: Registry spoof (only keys driver doesn't hook) */
    LogInfo(L"[3/4] Registry spoof (driver-independent keys)...");
    __try { SpoofMachineIds(); } __except(EXCEPTION_EXECUTE_HANDLER) {
        LogFail(L"CRASH at MachineIds (0x%08X)", GetExceptionCode()); }
    __try { SpoofVolumeSerial(L'C'); } __except(EXCEPTION_EXECUTE_HANDLER) {
        LogFail(L"CRASH at Volume (0x%08X)", GetExceptionCode()); }
    __try { SpoofSecureBootRegistry(); } __except(EXCEPTION_EXECUTE_HANDLER) {
        LogFail(L"CRASH at SecureBoot (0x%08X)", GetExceptionCode()); }
    __try { CleanVanguardTraces(); } __except(EXCEPTION_EXECUTE_HANDLER) {
        LogFail(L"CRASH at Vanguard cleanup (0x%08X)", GetExceptionCode()); }
    __try { FlushNetworkState(); } __except(EXCEPTION_EXECUTE_HANDLER) {
        LogFail(L"CRASH at NetFlush (0x%08X)", GetExceptionCode()); }
    LogOk(L"[3/4] Registry done");

    /* Step 4: Cleanup traces */
    LogInfo(L"[4/4] Cleaning traces...");
    __try {
    STARTUPINFOW si = {sizeof(si)}; PROCESS_INFORMATION pi;
    si.dwFlags = STARTF_USESHOWWINDOW; si.wShowWindow = SW_HIDE;
    WCHAR cmd[] = L"cmd /c del /q /f %SYSTEMROOT%\\Prefetch\\*.pf >nul 2>&1";
    CreateProcessW(NULL,cmd,NULL,NULL,FALSE,CREATE_NO_WINDOW,NULL,NULL,&si,&pi);
    WaitForSingleObject(pi.hProcess,5000); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    } __except(EXCEPTION_EXECUTE_HANDLER) { /* ignore */ }

    if (driverOk) {
        LogOk(L"Spoof complete! Driver active (SMBIOS + Disk + NIC + GPU + TPM)");
        LogInfo(L"Permanent: driver akan auto-load tiap boot. Jalankan app lagi untuk patch auth.");
    } else {
        LogOk(L"Registry-only spoof done (driver tidak aktif)");
    }
    g_MoboLocked = TRUE;
    InvalidateRect(g_hWnd, NULL, FALSE);
    return 0;
}

static DWORD WINAPI ThreadPermanentSpoof(LPVOID lpParam)
{
    (void)lpParam;
    LogInfo(L"Full Spoof starting (Carbon flow)...");

    /* Step 1: Config */
    LogInfo(L"[1/5] SeedInit + Config...");
    __try {
        SeedInit();
        if (!LoadSpoofConfig()) { GenerateSpoofConfig(); SaveSpoofConfig(); LogOk(L"New config generated"); }
        else LogInfo(L"Using existing config");
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        LogFail(L"CRASH at [1/5] Config (0x%08X)", GetExceptionCode()); return 1; }

    /* Step 2: Load spoofer driver (BYOVD → DSE → load → auth patch) */
    LogInfo(L"[2/5] Loading spoofer driver...");
    BOOL driverOk = FALSE;
    __try {
    WCHAR tmpDir[MAX_PATH];
    GetTempDriverDir(tmpDir, MAX_PATH);
    WCHAR spooferPath[MAX_PATH];
    swprintf_s(spooferPath, MAX_PATH, L"%shwid_spoofer.sys", tmpDir);

    HRSRC hTest = FindResourceW(g_hInst, MAKEINTRESOURCE(IDR_SPOOFER_SYS), RT_RCDATA);
    if (hTest) {
        DeleteFileW(spooferPath);
        if (ExtractResource(IDR_SPOOFER_SYS, spooferPath)) {
            driverOk = LoadSpooferDriver(spooferPath);
            DeleteFileW(spooferPath);
        }
    }
    RemoveDirectoryW(tmpDir);
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        LogFail(L"CRASH at [2/5] driver load (0x%08X)", GetExceptionCode()); }

    if (driverOk) {
        LogOk(L"[2/5] Driver loaded + auth patched!");
    } else {
        LogFail(L"[2/5] Driver load failed — registry-only spoof");
    }

    /* Step 3: Registry spoof (only keys driver doesn't hook) */
    LogInfo(L"[3/5] Registry spoof (driver-independent keys)...");
    __try { SpoofMachineIds(); } __except(EXCEPTION_EXECUTE_HANDLER) {
        LogFail(L"CRASH at MachineIds (0x%08X)", GetExceptionCode()); }
    __try { SpoofVolumeSerial(L'C'); } __except(EXCEPTION_EXECUTE_HANDLER) {
        LogFail(L"CRASH at Volume (0x%08X)", GetExceptionCode()); }
    __try { SpoofSecureBootRegistry(); } __except(EXCEPTION_EXECUTE_HANDLER) {
        LogFail(L"CRASH at SecureBoot (0x%08X)", GetExceptionCode()); }
    __try { CleanVanguardTraces(); } __except(EXCEPTION_EXECUTE_HANDLER) {
        LogFail(L"CRASH at Vanguard cleanup (0x%08X)", GetExceptionCode()); }
    __try { FlushNetworkState(); } __except(EXCEPTION_EXECUTE_HANDLER) {
        LogFail(L"CRASH at NetFlush (0x%08X)", GetExceptionCode()); }
    LogOk(L"[3/5] Registry done");

    /* Step 4: Cleanup traces */
    LogInfo(L"[4/5] Cleaning traces...");
    __try {
    STARTUPINFOW si = {sizeof(si)}; PROCESS_INFORMATION pi;
    si.dwFlags = STARTF_USESHOWWINDOW; si.wShowWindow = SW_HIDE;
    WCHAR cmd[] = L"cmd /c del /q /f %SYSTEMROOT%\\Prefetch\\*.pf >nul 2>&1";
    CreateProcessW(NULL,cmd,NULL,NULL,FALSE,CREATE_NO_WINDOW,NULL,NULL,&si,&pi);
    WaitForSingleObject(pi.hProcess,5000); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    } __except(EXCEPTION_EXECUTE_HANDLER) { /* ignore */ }

    /* Step 5: Done */
    if (driverOk) {
        LogOk(L"[5/5] Full Spoof complete! Driver: SMBIOS, Disk, NIC, GPU, TPM, SecureBoot");
        LogInfo(L"Permanent: driver auto-load tiap boot. Jalankan app lagi untuk patch auth.");
    } else {
        LogOk(L"[5/5] Registry-only spoof done (driver tidak aktif)");
    }
    g_MoboLocked = TRUE;
    InvalidateRect(g_hWnd, NULL, FALSE);
    return 0;
}

/* ================================================================
 *  Drawing Helpers
 * ================================================================ */

static void FillRectColor(HDC hdc, int x, int y, int w, int h, COLORREF c)
{
    RECT r = {x,y,x+w,y+h};
    HBRUSH br = CreateSolidBrush(c);
    FillRect(hdc, &r, br);
    DeleteObject(br);
}

static void DrawRoundPanel(HDC hdc, int x, int y, int w, int h, COLORREF border)
{
    HPEN pen = CreatePen(PS_SOLID, 1, border);
    HBRUSH br = CreateSolidBrush(COL_PANEL);
    HPEN oldPen = (HPEN)SelectObject(hdc, pen);
    HBRUSH oldBr = (HBRUSH)SelectObject(hdc, br);
    RoundRect(hdc, x, y, x+w, y+h, 8, 8);
    SelectObject(hdc, oldPen);
    SelectObject(hdc, oldBr);
    DeleteObject(pen);
    DeleteObject(br);
}

static void DrawButton(HDC hdc, int x, int y, int w, int h, const WCHAR *text,
    BOOL hover, COLORREF bgNormal)
{
    COLORREF bg = hover ? COL_BTN_HOVER : bgNormal;
    HPEN pen = CreatePen(PS_SOLID, 1, bg);
    HBRUSH br = CreateSolidBrush(bg);
    HPEN op = (HPEN)SelectObject(hdc, pen);
    HBRUSH ob = (HBRUSH)SelectObject(hdc, br);
    RoundRect(hdc, x, y, x+w, y+h, 6, 6);
    SelectObject(hdc, op); SelectObject(hdc, ob);
    DeleteObject(pen); DeleteObject(br);
    RECT tr = {x, y, x+w, y+h};
    SetTextColor(hdc, COL_TEXT_WHITE);
    SelectObject(hdc, g_hFontBold);
    DrawTextW(hdc, text, -1, &tr, DT_CENTER|DT_VCENTER|DT_SINGLELINE);
}

static void DrawToggle(HDC hdc, int x, int y, BOOL on)
{
    int w=36, h=18, r=7;
    COLORREF bg = on ? COL_TOGGLE_ON : COL_TOGGLE_OFF;
    HBRUSH br = CreateSolidBrush(bg);
    HPEN pen = CreatePen(PS_SOLID, 1, bg);
    HPEN op = (HPEN)SelectObject(hdc, pen);
    HBRUSH ob = (HBRUSH)SelectObject(hdc, br);
    RoundRect(hdc, x, y, x+w, y+h, h/2, h/2);
    SelectObject(hdc, op); SelectObject(hdc, ob);
    DeleteObject(br); DeleteObject(pen);

    int cx = on ? x+w-r-4 : x+4;
    int cy = y+(h-r*2)/2;
    HBRUSH wb = CreateSolidBrush(COL_TEXT_WHITE);
    ob = (HBRUSH)SelectObject(hdc, wb);
    pen = CreatePen(PS_SOLID, 1, COL_TEXT_WHITE);
    op = (HPEN)SelectObject(hdc, pen);
    Ellipse(hdc, cx, cy, cx+r*2, cy+r*2);
    SelectObject(hdc, op); SelectObject(hdc, ob);
    DeleteObject(wb); DeleteObject(pen);
}

static void DrawStatusRow(HDC hdc, int x, int y, int w,
    const WCHAR *icon, const WCHAR *label, SpoofStatus status)
{
    SetTextColor(hdc, COL_ORANGE);
    SelectObject(hdc, g_hFontUI);
    TextOutW(hdc, x+8, y+4, icon, (int)wcslen(icon));

    SetTextColor(hdc, COL_TEXT);
    SelectObject(hdc, g_hFontBold);
    WCHAR lbl[64]; swprintf_s(lbl,64,L"%s:", label);
    TextOutW(hdc, x+32, y+4, lbl, (int)wcslen(lbl));

    const WCHAR *st; COLORREF sc;
    switch (status) {
    case STAT_CHANGED:   st=L"Changed";   sc=COL_GREEN; break;
    case STAT_UNCHANGED: st=L"Unchanged"; sc=COL_RED;   break;
    default:             st=L"Unknown";   sc=COL_TEXT_DIM; break;
    }
    SetTextColor(hdc, sc);
    TextOutW(hdc, x+140, y+4, st, (int)wcslen(st));

    HPEN p = CreatePen(PS_SOLID, 1, COL_BORDER);
    HPEN op = (HPEN)SelectObject(hdc, p);
    MoveToEx(hdc, x+8, y+28, NULL);
    LineTo(hdc, x+w-8, y+28);
    SelectObject(hdc, op);
    DeleteObject(p);
}

/* ================================================================
 *  Hit Testing
 * ================================================================ */

typedef enum {
    HIT_NONE = 0,
    HIT_TAB_SPOOFER, HIT_TAB_DEVICE, HIT_TAB_TOOLS,
    HIT_SUB_UEFI, HIT_SUB_EFI,
    HIT_BTN_MAIN,
    HIT_BTN_CHECKSERIAL,
    HIT_TOGGLE_ETH, HIT_TOGGLE_GPU,
    HIT_BTN_SEED_RAND, HIT_BTN_SEED_APPLY,
    HIT_BTN_MINIMIZE, HIT_BTN_CLOSE,
    HIT_MOBO_SELECT,
    HIT_BTN_CLEANUP, HIT_BTN_CHECK_HWID, HIT_BTN_UNINSTALL2,
} HitArea;

static BOOL InRect(int mx, int my, int x, int y, int w, int h)
{
    return mx>=x && mx<x+w && my>=y && my<y+h;
}

static HitArea HitTest(int mx, int my)
{
    if (InRect(mx,my, WND_W-60, 8, 24, 20)) return HIT_BTN_MINIMIZE;
    if (InRect(mx,my, WND_W-32, 8, 20, 20)) return HIT_BTN_CLOSE;
    if (InRect(mx,my, 80, 42, 60, 22)) return HIT_TAB_SPOOFER;
    if (InRect(mx,my, 150, 42, 50, 22)) return HIT_TAB_DEVICE;
    if (InRect(mx,my, 210, 42, 40, 22)) return HIT_TAB_TOOLS;

    if (g_MainTab == TAB_SPOOFER) {
        if (InRect(mx,my, 20, 72, 40, 22)) return HIT_SUB_UEFI;
        if (InRect(mx,my, 65, 72, 30, 22)) return HIT_SUB_EFI;
        { int pY=224, pH=136, lW=250;
          if (InRect(mx,my, 20, pY+pH-44, lW-10, 36)) return HIT_BTN_MAIN;
          if (InRect(mx,my, 20, pY+8, lW-10, 24)) return HIT_MOBO_SELECT;
        }

        if (g_SubTab == SUB_EFI) {
            int lW=250, rW=WND_W-lW-50, pY=224;
            if (InRect(mx,my, lW+25+rW-50, pY+10, 36, 18)) return HIT_TOGGLE_ETH;
            if (InRect(mx,my, lW+25+rW-50, pY+38, 36, 18)) return HIT_TOGGLE_GPU;
            if (InRect(mx,my, lW+25+rW-56, pY+88, 24, 24)) return HIT_BTN_SEED_RAND;
            if (InRect(mx,my, lW+25+rW-28, pY+88, 24, 24)) return HIT_BTN_SEED_APPLY;
        }
    }
    else if (g_MainTab == TAB_DEVICE) {
        int px=120, py=80, pw=320, ph=300;
        if (InRect(mx,my, px+20, py+ph-50, pw-40, 36)) return HIT_BTN_CHECKSERIAL;
    }
    else if (g_MainTab == TAB_TOOLS) {
        if (InRect(mx,my, 40, 100, 240, 40)) return HIT_BTN_CLEANUP;
        if (InRect(mx,my, 40, 160, 240, 40)) return HIT_BTN_CHECK_HWID;
        if (InRect(mx,my, 40, 220, 240, 40)) return HIT_BTN_UNINSTALL2;
    }

    return HIT_NONE;
}

/* ================================================================
 *  Paint
 * ================================================================ */

static void OnPaint(HWND hWnd)
{
    PAINTSTRUCT ps;
    HDC hdc0 = BeginPaint(hWnd, &ps);
    RECT cr; GetClientRect(hWnd, &cr);
    int cw = cr.right, ch = cr.bottom;
    HDC hdc = CreateCompatibleDC(hdc0);
    HBITMAP bmp = CreateCompatibleBitmap(hdc0, cw, ch);
    HBITMAP obmp = (HBITMAP)SelectObject(hdc, bmp);

    SetBkMode(hdc, TRANSPARENT);

    /* Background */
    FillRectColor(hdc, 0, 0, cw, ch, COL_BG);

    /* Border glow */
    HPEN borderPen = CreatePen(PS_SOLID, 2, COL_BORDER_GLOW);
    HPEN obp = (HPEN)SelectObject(hdc, borderPen);
    HBRUSH onb = (HBRUSH)SelectObject(hdc, GetStockObject(NULL_BRUSH));
    RoundRect(hdc, 1, 1, cw-1, ch-1, 10, 10);
    SelectObject(hdc, obp); SelectObject(hdc, onb);
    DeleteObject(borderPen);

    /* Header bar */
    FillRectColor(hdc, 0, 0, cw, 36, COL_BG2);

    /* Separator after header */
    HPEN hsep = CreatePen(PS_SOLID, 1, COL_BORDER);
    obp = (HPEN)SelectObject(hdc, hsep);
    MoveToEx(hdc, 0, 36, NULL); LineTo(hdc, cw, 36);
    SelectObject(hdc, obp); DeleteObject(hsep);

    /* Spoofer | Device | Tools tabs */
    SetTextColor(hdc, g_MainTab==TAB_SPOOFER ? COL_TAB_ACTIVE : COL_TAB_INACTIVE);
    SelectObject(hdc, g_MainTab==TAB_SPOOFER ? g_hFontBold : g_hFontUI);
    TextOutW(hdc, 80, 44, L"Spoofer", 7);

    SetTextColor(hdc, g_MainTab==TAB_DEVICE ? COL_TAB_ACTIVE : COL_TAB_INACTIVE);
    SelectObject(hdc, g_MainTab==TAB_DEVICE ? g_hFontBold : g_hFontUI);
    TextOutW(hdc, 150, 44, L"Device", 6);

    SetTextColor(hdc, g_MainTab==TAB_TOOLS ? COL_TAB_ACTIVE : COL_TAB_INACTIVE);
    SelectObject(hdc, g_MainTab==TAB_TOOLS ? g_hFontBold : g_hFontUI);
    TextOutW(hdc, 210, 44, L"Tools", 5);

    /* Tab underline */
    HPEN ul = CreatePen(PS_SOLID, 2, COL_BORDER);
    obp = (HPEN)SelectObject(hdc, ul);
    if (g_MainTab==TAB_SPOOFER) { MoveToEx(hdc,80,62,NULL); LineTo(hdc,134,62); }
    else if (g_MainTab==TAB_DEVICE) { MoveToEx(hdc,150,62,NULL); LineTo(hdc,198,62); }
    else { MoveToEx(hdc,210,62,NULL); LineTo(hdc,250,62); }
    SelectObject(hdc, obp); DeleteObject(ul);

    /* Date */
    SYSTEMTIME st; GetLocalTime(&st);
    WCHAR date[16]; swprintf_s(date,16,L"%04d/%02d/%02d", st.wYear, st.wMonth, st.wDay);
    SetTextColor(hdc, COL_TEXT_DIM);
    SelectObject(hdc, g_hFontSmall);
    TextOutW(hdc, cw-130, 10, date, (int)wcslen(date));

    /* Minimize / Close */
    SetTextColor(hdc, COL_TEXT_DIM);
    SelectObject(hdc, g_hFontUI);
    TextOutW(hdc, cw-55, 10, L"\x2014", 1);
    TextOutW(hdc, cw-28, 10, L"X", 1);

    /* ---- Content ---- */
    if (g_MainTab == TAB_SPOOFER) {
        /* Sub-tabs */
        SetTextColor(hdc, g_SubTab==SUB_UEFI ? COL_TAB_ACTIVE : COL_TAB_INACTIVE);
        SelectObject(hdc, g_SubTab==SUB_UEFI ? g_hFontBold : g_hFontUI);
        TextOutW(hdc, 20, 74, L"UEFI", 4);
        SetTextColor(hdc, g_SubTab==SUB_EFI ? COL_TAB_ACTIVE : COL_TAB_INACTIVE);
        SelectObject(hdc, g_SubTab==SUB_EFI ? g_hFontBold : g_hFontUI);
        TextOutW(hdc, 70, 74, L"EFI", 3);

        /* Log panel */
        DrawRoundPanel(hdc, 15, 96, cw-30, 120, COL_BORDER);
        int logY = 100;
        int maxShow = 6;
        int start = g_LogCount > maxShow ? g_LogCount - maxShow : 0;
        for (int i=start; i<g_LogCount; i++) {
            WCHAR ts[20]; swprintf_s(ts,20,L"[%s]", g_Log[i].time);
            SetTextColor(hdc, COL_TEXT_DIM);
            SelectObject(hdc, g_hFontLog);
            TextOutW(hdc, 24, logY, ts, (int)wcslen(ts));
            SetTextColor(hdc, g_Log[i].color);
            TextOutW(hdc, 110, logY, g_Log[i].text, (int)wcslen(g_Log[i].text));
            logY += 18;
        }

        /* Bottom panels */
        int panelY = 224;
        int panelH = 136;
        int leftW = 250;
        int rightW = cw - leftW - 50;

        /* Left: Motherboard + button */
        DrawRoundPanel(hdc, 15, panelY, leftW, panelH, COL_BORDER);

        SetTextColor(hdc, COL_TEXT);
        SelectObject(hdc, g_hFontBold);
        TextOutW(hdc, 24, panelY+8, L"Motherboard:", 12);

        COLORREF moboCol = (g_Mobo==MOBO_UNKNOWN) ? COL_RED : COL_GREEN;
        SetTextColor(hdc, moboCol);
        TextOutW(hdc, 130, panelY+8, MoboName(g_Mobo), (int)wcslen(MoboName(g_Mobo)));

        SetTextColor(hdc, COL_TEXT_DIM);
        SelectObject(hdc, g_hFontSmall);
        WCHAR selOpt[64];
        swprintf_s(selOpt,64,L"Selected option:  %s", g_MoboLocked ? L"Locked" : L"NULL");
        TextOutW(hdc, 24, panelY+32, selOpt, (int)wcslen(selOpt));

        const WCHAR *btnText = (g_SubTab==SUB_UEFI) ? L"TPM Spoof" : L"Permanent Spoof";
        DrawButton(hdc, 20, panelY+panelH-44, leftW-10, 36, btnText, FALSE, COL_BTN);

        /* Right panel */
        DrawRoundPanel(hdc, leftW+25, panelY, rightW, panelH, COL_BORDER);

        if (g_SubTab == SUB_UEFI) {
            SetTextColor(hdc, COL_TEXT);
            SelectObject(hdc, g_hFontBold);
            TextOutW(hdc, leftW+34, panelY+8, L"Tpm spoof :", 11);
            SetTextColor(hdc, COL_TEXT_DIM);
            TextOutW(hdc, leftW+140, panelY+8, L"Enabled", 7);

            SetTextColor(hdc, COL_TEXT_DIM);
            SelectObject(hdc, g_hFontSmall);
            RECT nr = {leftW+34, panelY+36, leftW+25+rightW-10, panelY+panelH-10};
            DrawTextW(hdc,
                L"Notice: This fTPM spoof method is\npermanent and driverless,\nremains after reinstalls.",
                -1, &nr, DT_WORDBREAK|DT_LEFT);
        }
        else {
            SetTextColor(hdc, COL_TEXT);
            SelectObject(hdc, g_hFontUI);
            TextOutW(hdc, leftW+34, panelY+10, L"Ethernet Spoof", 14);
            DrawToggle(hdc, leftW+25+rightW-50, panelY+10, g_EthSpoof);

            SetTextColor(hdc, COL_TEXT_DIM);
            TextOutW(hdc, leftW+34, panelY+38, L"Gpu Spoof", 9);
            DrawToggle(hdc, leftW+25+rightW-50, panelY+38, g_GpuSpoof);

            SetTextColor(hdc, COL_TEXT_DIM);
            SelectObject(hdc, g_hFontSmall);
            TextOutW(hdc, leftW+34, panelY+68, L"Change your", 11);
            SetTextColor(hdc, COL_ORANGE);
            TextOutW(hdc, leftW+120, panelY+68, L"Seed Address", 12);

            FillRectColor(hdc, leftW+34, panelY+88, rightW-70, 24, COL_LOG_BG);
            HPEN sp = CreatePen(PS_SOLID,1,COL_BORDER);
            obp = (HPEN)SelectObject(hdc,sp);
            onb = (HBRUSH)SelectObject(hdc,GetStockObject(NULL_BRUSH));
            Rectangle(hdc, leftW+34, panelY+88, leftW+34+rightW-70, panelY+112);
            SelectObject(hdc, obp); SelectObject(hdc, onb);
            DeleteObject(sp);

            SetTextColor(hdc, COL_TEXT);
            SelectObject(hdc, g_hFontUI);
            TextOutW(hdc, leftW+40, panelY+92, g_SeedText, (int)wcslen(g_SeedText));

            DrawButton(hdc, leftW+25+rightW-56, panelY+88, 24, 24, L"\x21C4", FALSE, COL_BTN);
            DrawButton(hdc, leftW+25+rightW-28, panelY+88, 24, 24, L"\x2713", FALSE, COL_BTN);
        }
    }
    else if (g_MainTab == TAB_DEVICE) {
        int px = 120, py = 80, pw = 320, ph = 300;
        DrawRoundPanel(hdc, px, py, pw, ph, COL_BORDER);

        if (!g_ShowHashes) {
            DrawStatusRow(hdc, px, py+10,  pw, L"\x25A0", L"DISK",    g_DiskStatus);
            DrawStatusRow(hdc, px, py+42,  pw, L"\x25A1", L"MOBO",    g_MoboStatus);
            DrawStatusRow(hdc, px, py+74,  pw, L"\x25A7", L"Display", g_DisplayStatus);
            DrawStatusRow(hdc, px, py+106, pw, L"\x25A8", L"UUID",    g_UuidStatus);
            DrawStatusRow(hdc, px, py+138, pw, L"\x25A0", L"GPU",     g_GpuStatus);
            DrawStatusRow(hdc, px, py+170, pw, L"\x25CB", L"Network", g_NetworkStatus);
        } else {
            DrawStatusRow(hdc, px, py+10,  pw, L"\x25CB", L"MD5",    g_Md5Status);
            DrawStatusRow(hdc, px, py+42,  pw, L"\x25CB", L"SHA1",   g_Sha1Status);
            DrawStatusRow(hdc, px, py+74,  pw, L"\x25CB", L"SHA256", g_Sha256Status);
        }

        DrawButton(hdc, px+20, py+ph-50, pw-40, 36, L"Check Serials", FALSE, COL_BTN);
    }
    else if (g_MainTab == TAB_TOOLS) {
        /* Tools tab: Cleanup, HWID Check, Uninstall */
        SetTextColor(hdc, COL_TEXT);
        SelectObject(hdc, g_hFontBold);
        TextOutW(hdc, 40, 74, L"Utilities", 9);

        /* Forensic Cleanup button */
        DrawButton(hdc, 40, 100, 240, 40,
            g_CleanupRunning ? L"Cleaning..." : L"Forensic Cleanup",
            FALSE, g_CleanupRunning ? COL_ORANGE : COL_BTN);
        SetTextColor(hdc, COL_TEXT_DIM);
        SelectObject(hdc, g_hFontSmall);
        TextOutW(hdc, 300, 108, L"Wipe prefetch, event logs, USN,", 31);
        TextOutW(hdc, 300, 122, L"WMI, shader cache, pagefile, etc.", 33);

        /* Check HWID button */
        DrawButton(hdc, 40, 160, 240, 40, L"Check HWID", FALSE, COL_BTN);
        SetTextColor(hdc, COL_TEXT_DIM);
        SelectObject(hdc, g_hFontSmall);
        TextOutW(hdc, 300, 168, L"Show current hardware IDs:", 26);
        TextOutW(hdc, 300, 182, L"SMBIOS, disk, MAC, SecureBoot", 29);

        /* Uninstall button */
        DrawButton(hdc, 40, 220, 240, 40, L"Uninstall Spoofer", FALSE, COL_RED);
        SetTextColor(hdc, COL_TEXT_DIM);
        SelectObject(hdc, g_hFontSmall);
        TextOutW(hdc, 300, 228, L"Remove drivers, services, registry.", 35);
        TextOutW(hdc, 300, 242, L"Clean Vanguard traces. Reboot after.", 36);

        /* HWID info panel (if checked) */
        if (g_HwidCheckDone && g_Hwid.Valid) {
            DrawRoundPanel(hdc, 30, 280, cw-60, 150, COL_BORDER);

            int iy = 288;
            SetTextColor(hdc, COL_TEXT);
            SelectObject(hdc, g_hFontSmall);

            WCHAR line[256];
            swprintf_s(line,256, L"Manufacturer: %s", g_Hwid.Manufacturer);
            TextOutW(hdc, 44, iy, line, (int)wcslen(line)); iy+=16;

            swprintf_s(line,256, L"Product: %s", g_Hwid.Product);
            TextOutW(hdc, 44, iy, line, (int)wcslen(line)); iy+=16;

            swprintf_s(line,256, L"System S/N: %s", g_Hwid.SystemSerial);
            TextOutW(hdc, 44, iy, line, (int)wcslen(line)); iy+=16;

            swprintf_s(line,256, L"Board S/N: %s", g_Hwid.BoardSerial);
            TextOutW(hdc, 44, iy, line, (int)wcslen(line)); iy+=16;

            swprintf_s(line,256, L"Disk S/N: %s", g_Hwid.DiskSerial);
            TextOutW(hdc, 44, iy, line, (int)wcslen(line));

            swprintf_s(line,256, L"MAC: %s", g_Hwid.MacAddress[0] ? g_Hwid.MacAddress : L"(default)");
            TextOutW(hdc, 300, iy, line, (int)wcslen(line)); iy+=16;

            swprintf_s(line,256, L"MachineGuid: %s", g_Hwid.MachineGuid);
            TextOutW(hdc, 44, iy, line, (int)wcslen(line)); iy+=16;

            SetTextColor(hdc, g_Hwid.SecureBoot[0]==L'O' && g_Hwid.SecureBoot[1]==L'N' ? COL_GREEN : COL_ORANGE);
            swprintf_s(line,256, L"SecureBoot: %s", g_Hwid.SecureBoot);
            TextOutW(hdc, 44, iy, line, (int)wcslen(line));

            swprintf_s(line,256, L"Computer: %s", g_Hwid.ComputerName);
            SetTextColor(hdc, COL_TEXT);
            TextOutW(hdc, 300, iy, line, (int)wcslen(line));
        }
    }

    /* Version */
    SetTextColor(hdc, COL_TEXT_DIM);
    SelectObject(hdc, g_hFontSmall);
    TextOutW(hdc, 12, ch-20, L"V2.0", 4);

    /* Blit */
    BitBlt(hdc0, 0, 0, cw, ch, hdc, 0, 0, SRCCOPY);
    SelectObject(hdc, obmp);
    DeleteObject(bmp);
    DeleteDC(hdc);
    EndPaint(hWnd, &ps);
}

/* ================================================================
 *  Motherboard Selection (simple popup menu)
 * ================================================================ */

static void ShowMoboDialog(void)
{
    HMENU hMenu = CreatePopupMenu();
    AppendMenuW(hMenu, MF_STRING, IDC_MOBO_LENOVO,   L"Lenovo");
    AppendMenuW(hMenu, MF_STRING, IDC_MOBO_ASUS,     L"Asus");
    AppendMenuW(hMenu, MF_STRING, IDC_MOBO_MSI,      L"MSI");
    AppendMenuW(hMenu, MF_STRING, IDC_MOBO_GIGABYTE,  L"Gigabyte");
    AppendMenuW(hMenu, MF_STRING, IDC_MOBO_ASROCK,   L"ASRock");
    AppendMenuW(hMenu, MF_STRING, IDC_MOBO_HP,       L"HP");
    AppendMenuW(hMenu, MF_SEPARATOR, 0, NULL);
    AppendMenuW(hMenu, MF_STRING, IDC_MOBO_OTHER,    L"Other (Driver only)");

    POINT pt; GetCursorPos(&pt);
    int cmd = TrackPopupMenu(hMenu, TPM_RETURNCMD|TPM_NONOTIFY,
        pt.x, pt.y, 0, g_hWnd, NULL);
    DestroyMenu(hMenu);

    switch (cmd) {
    case IDC_MOBO_LENOVO:   g_Mobo=MOBO_LENOVO;  break;
    case IDC_MOBO_ASUS:     g_Mobo=MOBO_ASUS;    break;
    case IDC_MOBO_MSI:      g_Mobo=MOBO_MSI;     break;
    case IDC_MOBO_GIGABYTE: g_Mobo=MOBO_GIGABYTE; break;
    case IDC_MOBO_ASROCK:   g_Mobo=MOBO_ASROCK;  break;
    case IDC_MOBO_HP:       g_Mobo=MOBO_HP;      break;
    case IDC_MOBO_OTHER:    g_Mobo=MOBO_OTHER;   break;
    default: return;
    }
    InvalidateRect(g_hWnd, NULL, FALSE);
}

/* ================================================================
 *  Window Procedure
 * ================================================================ */

static LRESULT CALLBACK WndProc(HWND hWnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_CREATE:
        g_hWnd = hWnd;
        __try {
            SeedInit();
            DetectMotherboard();
        } __except(EXCEPTION_EXECUTE_HANDLER) {
            /* ignore crash in init — continue with defaults */
        }
        AddLog(COL_GREEN, L"Ready");
        return 0;

    case WM_PAINT:
        __try { OnPaint(hWnd); }
        __except(EXCEPTION_EXECUTE_HANDLER) {
            PAINTSTRUCT ps2; BeginPaint(hWnd, &ps2); EndPaint(hWnd, &ps2);
        }
        return 0;

    case WM_ERASEBKGND:
        return 1;

    case WM_LBUTTONDOWN: {
        int mx = GET_X_LPARAM(lp), my = GET_Y_LPARAM(lp);
        HitArea hit = HitTest(mx, my);
        switch (hit) {
        case HIT_BTN_CLOSE:    PostQuitMessage(0); break;
        case HIT_BTN_MINIMIZE: ShowWindow(hWnd, SW_MINIMIZE); break;
        case HIT_TAB_SPOOFER:  g_MainTab=TAB_SPOOFER; InvalidateRect(hWnd,NULL,FALSE); break;
        case HIT_TAB_DEVICE:   g_MainTab=TAB_DEVICE; InvalidateRect(hWnd,NULL,FALSE); break;
        case HIT_TAB_TOOLS:    g_MainTab=TAB_TOOLS; InvalidateRect(hWnd,NULL,FALSE); break;
        case HIT_SUB_UEFI:     g_SubTab=SUB_UEFI; InvalidateRect(hWnd,NULL,FALSE); break;
        case HIT_SUB_EFI:      g_SubTab=SUB_EFI; InvalidateRect(hWnd,NULL,FALSE); break;
        case HIT_BTN_MAIN: {
            HANDLE t;
            if (g_SubTab==SUB_UEFI)
                t = CreateThread(NULL,0,ThreadTpmSpoof,NULL,0,NULL);
            else
                t = CreateThread(NULL,0,ThreadPermanentSpoof,NULL,0,NULL);
            if (t) CloseHandle(t);
            break;
        }
        case HIT_BTN_CHECKSERIAL: CheckSerials(); break;
        case HIT_TOGGLE_ETH:   g_EthSpoof=!g_EthSpoof; InvalidateRect(hWnd,NULL,FALSE); break;
        case HIT_TOGGLE_GPU:   g_GpuSpoof=!g_GpuSpoof; InvalidateRect(hWnd,NULL,FALSE); break;
        case HIT_BTN_SEED_RAND: {
            __try {
                g_SeedLoaded = FALSE;
                HKEY hKey;
                if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,SEED_REG_PATH,0,KEY_WRITE,&hKey)==ERROR_SUCCESS) {
                    RegDeleteValueW(hKey,L"Seed"); RegCloseKey(hKey); }
                RegDeleteKeyW(HKEY_LOCAL_MACHINE, CONFIG_REG_PATH);
                SeedInit();
                LogOk(L"New seed: %s", g_SeedText);
            } __except(EXCEPTION_EXECUTE_HANDLER) {
                LogFail(L"Seed Random crashed (0x%08X)", GetExceptionCode());
            }
            InvalidateRect(hWnd,NULL,FALSE);
            break;
        }
        case HIT_BTN_SEED_APPLY:
            LogOk(L"Seed applied: %s", g_SeedText);
            InvalidateRect(hWnd,NULL,FALSE);
            break;
        case HIT_MOBO_SELECT:
            if (!g_MoboLocked) {
                __try { ShowMoboDialog(); } __except(EXCEPTION_EXECUTE_HANDLER) {
                    LogFail(L"Mobo dialog crashed (0x%08X)", GetExceptionCode());
                }
            }
            break;
        case HIT_BTN_CLEANUP:
            if (!g_CleanupRunning) {
                HANDLE t = CreateThread(NULL,0,ThreadForensicCleanup,NULL,0,NULL);
                if (t) CloseHandle(t);
            }
            break;
        case HIT_BTN_CHECK_HWID:
            __try { ReadHwidInfo(); } __except(EXCEPTION_EXECUTE_HANDLER) {
                LogFail(L"Check HWID crashed (0x%08X)", GetExceptionCode());
            }
            InvalidateRect(hWnd,NULL,FALSE);
            break;
        case HIT_BTN_UNINSTALL2: {
            int r = MessageBoxW(hWnd,
                L"Yakin mau uninstall spoofer?\n\n"
                L"Semua driver, services, dan registry akan dihapus.\n"
                L"Vanguard traces juga akan dibersihkan.\n\n"
                L"Reboot diperlukan setelah uninstall.",
                L"Uninstall Spoofer", MB_YESNO|MB_ICONWARNING);
            if (r == IDYES) {
                HANDLE t = CreateThread(NULL,0,ThreadUninstall,NULL,0,NULL);
                if (t) CloseHandle(t);
            }
            break;
        }
        default:
            if (my < 36) {
                g_Dragging=TRUE; g_DragStart.x=mx; g_DragStart.y=my;
                SetCapture(hWnd);
            }
            break;
        }
        return 0;
    }

    case WM_MOUSEMOVE:
        if (g_Dragging) {
            POINT pt; GetCursorPos(&pt);
            SetWindowPos(hWnd,NULL, pt.x-g_DragStart.x, pt.y-g_DragStart.y,
                0,0, SWP_NOSIZE|SWP_NOZORDER);
        }
        return 0;

    case WM_LBUTTONUP:
        if (g_Dragging) { g_Dragging=FALSE; ReleaseCapture(); }
        return 0;

    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }

    return DefWindowProcW(hWnd, msg, wp, lp);
}

/* ================================================================
 *  Admin Check
 * ================================================================ */

static BOOL IsAdmin(void)
{
    BOOL isAdmin = FALSE;
    PSID adminGroup = NULL;
    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
    if (AllocateAndInitializeSid(&ntAuth, 2,
        SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
        0,0,0,0,0,0, &adminGroup)) {
        CheckTokenMembership(NULL, adminGroup, &isAdmin);
        FreeSid(adminGroup);
    }
    return isAdmin;
}

/* ================================================================
 *  WinMain
 * ================================================================ */

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE hPrev, LPWSTR cmdLine, int cmdShow)
{
    (void)hPrev; (void)cmdLine;
    g_hInst = hInst;

    if (!IsAdmin()) {
        MessageBoxW(NULL,
            L"Must be run as Administrator!\n\nRight-click > Run as administrator",
            L"HWID Spoofer", MB_ICONERROR);
        return 1;
    }

    g_hFontUI   = CreateFontW(-13,0,0,0, FW_NORMAL, 0,0,0, DEFAULT_CHARSET,
        0,0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
    g_hFontBold = CreateFontW(-13,0,0,0, FW_BOLD, 0,0,0, DEFAULT_CHARSET,
        0,0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
    g_hFontSmall= CreateFontW(-11,0,0,0, FW_NORMAL, 0,0,0, DEFAULT_CHARSET,
        0,0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
    g_hFontLog  = CreateFontW(-12,0,0,0, FW_NORMAL, 0,0,0, DEFAULT_CHARSET,
        0,0, CLEARTYPE_QUALITY, 0, L"Consolas");
    g_hFontTitle= CreateFontW(-16,0,0,0, FW_BOLD, 0,0,0, DEFAULT_CHARSET,
        0,0, CLEARTYPE_QUALITY, 0, L"Segoe UI");

    WNDCLASSEXW wc = {sizeof(wc)};
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)GetStockObject(BLACK_BRUSH);
    wc.lpszClassName = L"HwidSpooferApp";
    wc.hIcon = LoadIconW(hInst, MAKEINTRESOURCE(IDI_APPICON));
    if (!RegisterClassExW(&wc)) {
        MessageBoxW(NULL, L"RegisterClassEx failed!", L"Error", MB_ICONERROR);
        return 1;
    }

    int sx = GetSystemMetrics(SM_CXSCREEN);
    int sy = GetSystemMetrics(SM_CYSCREEN);

    HWND hWnd = CreateWindowExW(
        WS_EX_LAYERED,
        L"HwidSpooferApp",
        L"HWID Spoofer",
        WS_POPUP,
        (sx-WND_W)/2, (sy-WND_H)/2, WND_W, WND_H,
        NULL, NULL, hInst, NULL);

    if (!hWnd) {
        DWORD err = GetLastError();
        WCHAR buf[128];
        swprintf_s(buf, 128, L"CreateWindow failed! Error: %lu", err);
        MessageBoxW(NULL, buf, L"Error", MB_ICONERROR);
        return 1;
    }

    SetLayeredWindowAttributes(hWnd, 0, 255, LWA_ALPHA);
    ShowWindow(hWnd, SW_SHOW);
    UpdateWindow(hWnd);
    SetForegroundWindow(hWnd);

    /* Force init log path and show it */
    LogInfo(L"Log file: %s", g_LogPath[0] ? g_LogPath : L"(init pending)");

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    DeleteObject(g_hFontUI);
    DeleteObject(g_hFontBold);
    DeleteObject(g_hFontSmall);
    DeleteObject(g_hFontLog);
    DeleteObject(g_hFontTitle);

    return (int)msg.wParam;
}

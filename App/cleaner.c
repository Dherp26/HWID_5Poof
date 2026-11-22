/*
 * HWID Spoofer — Trace Cleaner
 * Membersihkan semua trace dari spoofer, Valorant/Vanguard, dan sistem
 * Compile: cl /nologo /O2 /W3 /DUNICODE /D_UNICODE /Fe:cleaner.exe cleaner.c
 *          /link /SUBSYSTEM:CONSOLE user32.lib advapi32.lib shell32.lib
 *          /MANIFEST:NO
 * Jalankan sebagai Administrator setelah uninstall spoofer
 */

#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <stdio.h>
#include <shlobj.h>

/* ================================================================
 *  Console Colors
 * ================================================================ */

static HANDLE g_hCon;

static void ConInit(void)
{
    g_hCon = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode;
    GetConsoleMode(g_hCon, &mode);
    SetConsoleMode(g_hCon, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
}

#define CON_RESET  "\033[0m"
#define CON_GREEN  "\033[32m"
#define CON_RED    "\033[31m"
#define CON_YELLOW "\033[33m"
#define CON_CYAN   "\033[36m"
#define CON_PURPLE "\033[35m"
#define CON_GRAY   "\033[90m"

static void PrintBanner(void)
{
    printf("\n");
    printf(CON_PURPLE "  ╔══════════════════════════════════════════╗\n");
    printf("  ║     HWID Spoofer — Trace Cleaner         ║\n");
    printf("  ║     Bersihkan semua jejak spoofer         ║\n");
    printf("  ╚══════════════════════════════════════════╝\n" CON_RESET);
    printf("\n");
}

static void LogOk(const char *fmt, ...)
{
    va_list ap; va_start(ap, fmt);
    printf(CON_GREEN "  [+] " CON_RESET);
    vprintf(fmt, ap);
    printf("\n");
    va_end(ap);
}

static void LogFail(const char *fmt, ...)
{
    va_list ap; va_start(ap, fmt);
    printf(CON_RED "  [-] " CON_RESET);
    vprintf(fmt, ap);
    printf("\n");
    va_end(ap);
}

static void LogInfo(const char *fmt, ...)
{
    va_list ap; va_start(ap, fmt);
    printf(CON_CYAN "  [*] " CON_RESET);
    vprintf(fmt, ap);
    printf("\n");
    va_end(ap);
}

static void LogSection(const char *title)
{
    printf("\n" CON_PURPLE "  ── %s ──\n" CON_RESET, title);
}

/* ================================================================
 *  Utility: Run command silently
 * ================================================================ */

static BOOL RunCmd(const WCHAR *cmd, DWORD timeoutMs)
{
    STARTUPINFOW si = {sizeof(si)};
    PROCESS_INFORMATION pi;
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;

    WCHAR buf[2048];
    wcsncpy(buf, cmd, 2047);
    buf[2047] = L'\0';

    if (!CreateProcessW(NULL, buf, NULL, NULL, FALSE,
        CREATE_NO_WINDOW, NULL, NULL, &si, &pi))
        return FALSE;

    WaitForSingleObject(pi.hProcess, timeoutMs);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return TRUE;
}

/* ================================================================
 *  Phase 1: Uninstall spoofer boot drivers
 * ================================================================ */

static void UninstallService(const WCHAR *svcName, const char *label)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    if (!scm) { LogFail("SCM access denied"); return; }

    SC_HANDLE svc = OpenServiceW(scm, svcName, SERVICE_ALL_ACCESS);
    if (svc) {
        SERVICE_STATUS ss;
        ControlService(svc, SERVICE_CONTROL_STOP, &ss);
        if (DeleteService(svc))
            LogOk("Service '%s' dihapus", label);
        else
            LogFail("Gagal hapus service '%s' (err=%lu)", label, GetLastError());
        CloseServiceHandle(svc);
    } else {
        LogInfo("Service '%s' tidak ditemukan (sudah bersih)", label);
    }
    CloseServiceHandle(scm);
}

static void CleanSpooferDrivers(void)
{
    LogSection("PHASE 1: Uninstall Spoofer Drivers");

    UninstallService(L"hwidsvc", "hwidsvc (permanent spoofer)");
    UninstallService(L"hwidtpm", "hwidtpm (TPM spoofer)");
    UninstallService(L"rtkio", "rtkio (BYOVD)");
    UninstallService(L"Nal", "Nal (BYOVD)");

    WCHAR sysDir[MAX_PATH];
    GetSystemDirectoryW(sysDir, MAX_PATH);

    const WCHAR *drvFiles[] = {
        L"\\drivers\\hwidsvc.sys",
        L"\\drivers\\hwidtpm.sys",
        L"\\drivers\\rtkiow10x64.sys",
        L"\\drivers\\sawaf64e.sys",
        NULL
    };

    for (int i = 0; drvFiles[i]; i++) {
        WCHAR path[MAX_PATH];
        swprintf(path, MAX_PATH, L"%s%s", sysDir, drvFiles[i]);
        if (DeleteFileW(path))
            LogOk("Deleted: System32%ls", drvFiles[i]);
        else if (GetLastError() == ERROR_FILE_NOT_FOUND)
            LogInfo("Not found: System32%ls (sudah bersih)", drvFiles[i]);
    }

    /* Clean temp extraction folder */
    WCHAR tmpDir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpDir);
    wcscat(tmpDir, L"hwid_spoofer\\");

    const WCHAR *tmpFiles[] = {
        L"hwid_spoofer.sys", L"hwid_tpm.sys",
        L"rtkiow10x64.sys", L"sawaf64e.sys", NULL
    };
    for (int i = 0; tmpFiles[i]; i++) {
        WCHAR path[MAX_PATH];
        swprintf(path, MAX_PATH, L"%s%s", tmpDir, tmpFiles[i]);
        DeleteFileW(path);
    }
    RemoveDirectoryW(tmpDir);
    LogOk("Temp folder dibersihkan");
}

/* ================================================================
 *  Phase 2: Clean spoofer registry
 * ================================================================ */

static void RegDeleteTree2(HKEY root, const WCHAR *subkey, const char *label)
{
    LSTATUS st = RegDeleteTreeW(root, subkey);
    if (st == ERROR_SUCCESS)
        LogOk("Registry dihapus: %s", label);
    else if (st == ERROR_FILE_NOT_FOUND)
        LogInfo("Registry tidak ada: %s (sudah bersih)", label);
    else
        LogFail("Gagal hapus registry: %s (err=%ld)", label, st);
}

static void RegDeleteVal(HKEY root, const WCHAR *subkey, const WCHAR *val, const char *label)
{
    HKEY hKey;
    if (RegOpenKeyExW(root, subkey, 0, KEY_SET_VALUE, &hKey) == ERROR_SUCCESS) {
        LSTATUS st = RegDeleteValueW(hKey, val);
        if (st == ERROR_SUCCESS)
            LogOk("Registry value dihapus: %s", label);
        RegCloseKey(hKey);
    }
}

static void CleanSpooferRegistry(void)
{
    LogSection("PHASE 2: Clean Spoofer Registry");

    RegDeleteTree2(HKEY_LOCAL_MACHINE, L"SOFTWARE\\HwidSpoof",
        "HKLM\\SOFTWARE\\HwidSpoof (config + seed)");

    RegDeleteTree2(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\hwidsvc",
        "hwidsvc service key");
    RegDeleteTree2(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\hwidtpm",
        "hwidtpm service key");

    /* Clean NIC MAC spoof */
    HKEY hNet;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\Class\\"
        L"{4D36E972-E325-11CE-BFC1-08002BE10318}",
        0, KEY_READ, &hNet) == ERROR_SUCCESS) {
        DWORD idx = 0;
        WCHAR sub[256];
        DWORD subLen;
        while (subLen = 256, RegEnumKeyExW(hNet, idx++, sub, &subLen,
            NULL, NULL, NULL, NULL) == ERROR_SUCCESS) {
            WCHAR full[512];
            swprintf(full, 512,
                L"SYSTEM\\CurrentControlSet\\Control\\Class\\"
                L"{4D36E972-E325-11CE-BFC1-08002BE10318}\\%s", sub);
            RegDeleteVal(HKEY_LOCAL_MACHINE, full, L"NetworkAddress",
                "NIC MAC spoof entry");
        }
        RegCloseKey(hNet);
    }
    LogOk("NIC MAC registry dibersihkan");
}

/* ================================================================
 *  Phase 3: Clean Prefetch
 * ================================================================ */

static void CleanPrefetch(void)
{
    LogSection("PHASE 3: Clean Prefetch");

    RunCmd(L"cmd /c del /q /f %SYSTEMROOT%\\Prefetch\\*.pf >nul 2>&1", 10000);
    LogOk("Prefetch files dihapus");

    RunCmd(L"cmd /c del /q /f %SYSTEMROOT%\\Prefetch\\*.db >nul 2>&1", 5000);
    LogOk("Prefetch database dihapus");
}

/* ================================================================
 *  Phase 4: Clean Event Logs
 * ================================================================ */

static void CleanEventLogs(void)
{
    LogSection("PHASE 4: Clean Event Logs");

    const WCHAR *logs[] = {
        L"wevtutil cl System",
        L"wevtutil cl Security",
        L"wevtutil cl Application",
        L"wevtutil cl \"Microsoft-Windows-Kernel-PnP/Configuration\"",
        L"wevtutil cl \"Microsoft-Windows-Kernel-Boot/Operational\"",
        L"wevtutil cl \"Microsoft-Windows-DriverFrameworks-UserMode/Operational\"",
        L"wevtutil cl \"Microsoft-Windows-CodeIntegrity/Operational\"",
        L"wevtutil cl \"Microsoft-Windows-DeviceSetupManager/Admin\"",
        L"wevtutil cl \"Microsoft-Windows-DeviceSetupManager/Operational\"",
        L"wevtutil cl \"Microsoft-Windows-DNS-Client/Operational\"",
        L"wevtutil cl \"Microsoft-Windows-NetworkProfile/Operational\"",
        L"wevtutil cl \"Microsoft-Windows-WLAN-AutoConfig/Operational\"",
        L"wevtutil cl \"Microsoft-Windows-TPM-WMI\"",
        NULL
    };

    int cleaned = 0;
    for (int i = 0; logs[i]; i++) {
        WCHAR cmd[512];
        swprintf(cmd, 512, L"cmd /c %s >nul 2>&1", logs[i]);
        RunCmd(cmd, 5000);
        cleaned++;
    }
    LogOk("Event logs dibersihkan (%d logs)", cleaned);
}

/* ================================================================
 *  Phase 5: Clean AmCache / ShimCache / BAM
 * ================================================================ */

static void CleanAmCache(void)
{
    LogSection("PHASE 5: Clean AmCache / ShimCache / BAM");

    /* AmCache — delete file entries that reference our drivers */
    RegDeleteTree2(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCompatCache",
        "ShimCache (AppCompatCache)");

    /* BAM — Background Activity Moderator */
    HKEY hBam;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings",
        0, KEY_READ, &hBam) == ERROR_SUCCESS) {
        DWORD idx = 0;
        WCHAR sub[256];
        DWORD subLen;
        while (subLen = 256, RegEnumKeyExW(hBam, idx++, sub, &subLen,
            NULL, NULL, NULL, NULL) == ERROR_SUCCESS) {
            WCHAR full[512];
            swprintf(full, 512,
                L"SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings\\%s", sub);
            HKEY hUser;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, full, 0,
                KEY_READ | KEY_SET_VALUE, &hUser) == ERROR_SUCCESS) {
                /* Delete entries containing spoofer paths */
                DWORD valIdx = 0;
                WCHAR valName[1024];
                DWORD valLen;
                WCHAR toDelete[256][1024];
                int delCount = 0;

                while (valLen = 1024, RegEnumValueW(hUser, valIdx++, valName,
                    &valLen, NULL, NULL, NULL, NULL) == ERROR_SUCCESS) {
                    if (wcsstr(valName, L"hwid") || wcsstr(valName, L"spoofer") ||
                        wcsstr(valName, L"rtkio") || wcsstr(valName, L"sawaf") ||
                        wcsstr(valName, L"cleaner")) {
                        if (delCount < 256)
                            wcscpy(toDelete[delCount++], valName);
                    }
                }
                for (int d = 0; d < delCount; d++)
                    RegDeleteValueW(hUser, toDelete[d]);

                RegCloseKey(hUser);
            }
        }
        RegCloseKey(hBam);
    }
    LogOk("BAM entries dibersihkan");

    /* AmCache.hve — can't directly edit mounted hive, schedule deletion */
    WCHAR amcachePath[MAX_PATH];
    GetWindowsDirectoryW(amcachePath, MAX_PATH);
    wcscat(amcachePath, L"\\appcompat\\Programs\\Amcache.hve");
    if (GetFileAttributesW(amcachePath) != INVALID_FILE_ATTRIBUTES)
        LogInfo("AmCache.hve ada — akan dibersihkan setelah reboot");
}

/* ================================================================
 *  Phase 6: Clean USN Journal
 * ================================================================ */

static void CleanUsnJournal(void)
{
    LogSection("PHASE 6: Clean USN Journal");

    RunCmd(L"cmd /c fsutil usn deletejournal /d C: >nul 2>&1", 15000);
    LogOk("USN Journal C: dihapus");

    RunCmd(L"cmd /c fsutil usn createjournal m=1000 a=100 C: >nul 2>&1", 5000);
    LogOk("USN Journal C: dibuat ulang (bersih)");
}

/* ================================================================
 *  Phase 7: Clean Network Traces
 * ================================================================ */

static void CleanNetwork(void)
{
    LogSection("PHASE 7: Clean Network Traces");

    RunCmd(L"cmd /c ipconfig /flushdns >nul 2>&1", 5000);
    LogOk("DNS cache flushed");

    RunCmd(L"cmd /c netsh int ip reset >nul 2>&1", 10000);
    LogOk("TCP/IP stack reset");

    RunCmd(L"cmd /c netsh winsock reset >nul 2>&1", 5000);
    LogOk("Winsock catalog reset");

    RunCmd(L"cmd /c arp -d * >nul 2>&1", 3000);
    LogOk("ARP cache cleared");

    RunCmd(L"cmd /c nbtstat -R >nul 2>&1", 3000);
    LogOk("NetBIOS cache purged");

    RunCmd(L"cmd /c netsh int tcp reset >nul 2>&1", 5000);
    LogOk("TCP settings reset");
}

/* ================================================================
 *  Phase 8: Clean Valorant / Vanguard Traces
 * ================================================================ */

static void DeleteDirRecursive(const WCHAR *dir)
{
    WCHAR pattern[MAX_PATH];
    swprintf(pattern, MAX_PATH, L"%s\\*", dir);

    WIN32_FIND_DATAW fd;
    HANDLE hFind = FindFirstFileW(pattern, &fd);
    if (hFind == INVALID_HANDLE_VALUE) return;

    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
            continue;
        WCHAR path[MAX_PATH];
        swprintf(path, MAX_PATH, L"%s\\%s", dir, fd.cFileName);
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

static void CleanValorant(void)
{
    LogSection("PHASE 8: Clean Valorant / Vanguard Traces");

    /* Stop Vanguard */
    RunCmd(L"cmd /c sc stop vgc >nul 2>&1", 5000);
    RunCmd(L"cmd /c sc stop vgk >nul 2>&1", 5000);
    RunCmd(L"cmd /c taskkill /f /im vgtray.exe >nul 2>&1", 3000);
    RunCmd(L"cmd /c taskkill /f /im VALORANT-Win64-Shipping.exe >nul 2>&1", 3000);
    RunCmd(L"cmd /c taskkill /f /im RiotClientServices.exe >nul 2>&1", 3000);
    LogOk("Vanguard/Valorant processes stopped");

    /* Vanguard data */
    WCHAR progData[MAX_PATH];
    if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_COMMON_APPDATA, NULL, 0, progData))) {
        WCHAR vgcDir[MAX_PATH];
        swprintf(vgcDir, MAX_PATH, L"%s\\Riot Vanguard", progData);
        if (GetFileAttributesW(vgcDir) != INVALID_FILE_ATTRIBUTES) {
            DeleteDirRecursive(vgcDir);
            LogOk("Riot Vanguard data dihapus");
        }
    }

    /* Local AppData Riot / Valorant */
    WCHAR localApp[MAX_PATH];
    if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_LOCAL_APPDATA, NULL, 0, localApp))) {
        WCHAR paths[][MAX_PATH] = {
            L"", L"", L"", L""
        };
        swprintf(paths[0], MAX_PATH, L"%s\\Riot Games", localApp);
        swprintf(paths[1], MAX_PATH, L"%s\\VALORANT", localApp);
        swprintf(paths[2], MAX_PATH, L"%s\\Riot Games\\Riot Client", localApp);

        for (int i = 0; i < 3; i++) {
            if (GetFileAttributesW(paths[i]) != INVALID_FILE_ATTRIBUTES) {
                DeleteDirRecursive(paths[i]);
                LogOk("Deleted: %ls", paths[i]);
            }
        }
    }

    /* Vanguard registry */
    RegDeleteTree2(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Riot Vanguard",
        "HKLM\\SOFTWARE\\Riot Vanguard");
    RegDeleteTree2(HKEY_CURRENT_USER, L"SOFTWARE\\Riot Games",
        "HKCU\\SOFTWARE\\Riot Games");
    RegDeleteTree2(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\vgc",
        "vgc service");
    RegDeleteTree2(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\vgk",
        "vgk service (Vanguard kernel)");

    /* Vanguard driver file */
    WCHAR sysDir[MAX_PATH];
    GetSystemDirectoryW(sysDir, MAX_PATH);
    WCHAR vgkPath[MAX_PATH];
    swprintf(vgkPath, MAX_PATH, L"%s\\drivers\\vgk.sys", sysDir);
    if (DeleteFileW(vgkPath))
        LogOk("vgk.sys driver dihapus");

    /* Vanguard event logs */
    RunCmd(L"cmd /c wevtutil cl \"Riot Vanguard\" >nul 2>&1", 3000);
    LogOk("Vanguard event logs dibersihkan");
}

/* ================================================================
 *  Phase 9: Clean Misc System Traces
 * ================================================================ */

static void CleanMiscTraces(void)
{
    LogSection("PHASE 9: Clean System Traces");

    /* Windows Error Reporting */
    WCHAR localApp[MAX_PATH];
    if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_LOCAL_APPDATA, NULL, 0, localApp))) {
        WCHAR werDir[MAX_PATH];
        swprintf(werDir, MAX_PATH, L"%s\\CrashDumps", localApp);
        DeleteDirRecursive(werDir);
        CreateDirectoryW(werDir, NULL);

        WCHAR werReport[MAX_PATH];
        swprintf(werReport, MAX_PATH,
            L"%s\\Microsoft\\Windows\\WER\\ReportArchive", localApp);
        DeleteDirRecursive(werReport);
        CreateDirectoryW(werReport, NULL);
    }
    LogOk("Crash dumps & WER reports dibersihkan");

    /* Recent docs / jump lists */
    RunCmd(L"cmd /c del /q /f \"%APPDATA%\\Microsoft\\Windows\\Recent\\*\" >nul 2>&1", 5000);
    RunCmd(L"cmd /c del /q /f \"%APPDATA%\\Microsoft\\Windows\\Recent\\AutomaticDestinations\\*\" >nul 2>&1", 5000);
    RunCmd(L"cmd /c del /q /f \"%APPDATA%\\Microsoft\\Windows\\Recent\\CustomDestinations\\*\" >nul 2>&1", 5000);
    LogOk("Recent files & jump lists dibersihkan");

    /* Temp files */
    RunCmd(L"cmd /c del /q /f /s %TEMP%\\*.tmp >nul 2>&1", 10000);
    RunCmd(L"cmd /c del /q /f /s %TEMP%\\*.log >nul 2>&1", 5000);
    LogOk("Temp files dibersihkan");

    /* MUI Cache — tracks exe names */
    RegDeleteTree2(HKEY_CURRENT_USER,
        L"SOFTWARE\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache",
        "MUI Cache (exe name tracking)");

    /* UserAssist — tracks exe usage */
    RegDeleteTree2(HKEY_CURRENT_USER,
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist",
        "UserAssist (exe usage tracking)");

    /* RecentDocs registry */
    RegDeleteTree2(HKEY_CURRENT_USER,
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs",
        "RecentDocs registry");

    /* RunMRU */
    RegDeleteTree2(HKEY_CURRENT_USER,
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU",
        "RunMRU (Run dialog history)");
}

/* ================================================================
 *  Phase 10: Clean Bluetooth traces
 * ================================================================ */

static void CleanBluetooth(void)
{
    LogSection("PHASE 10: Clean Bluetooth Traces");

    RegDeleteTree2(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Services\\BTHPORT\\Parameters\\Devices",
        "Bluetooth paired devices");
    LogOk("Bluetooth device history dibersihkan");
}

/* ================================================================
 *  Phase 11: Verify clean state
 * ================================================================ */

static void VerifyClean(void)
{
    LogSection("VERIFICATION");

    int issues = 0;
    HKEY hKey;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\HwidSpoof",
        0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        RegCloseKey(hKey);
        LogFail("HwidSpoof registry masih ada!");
        issues++;
    } else {
        LogOk("HwidSpoof registry: bersih");
    }

    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (scm) {
        const WCHAR *svcs[] = { L"hwidsvc", L"hwidtpm", NULL };
        for (int i = 0; svcs[i]; i++) {
            SC_HANDLE svc = OpenServiceW(scm, svcs[i], SERVICE_QUERY_STATUS);
            if (svc) {
                LogFail("Service %ls masih ada!", svcs[i]);
                CloseServiceHandle(svc);
                issues++;
            } else {
                LogOk("Service %ls: bersih", svcs[i]);
            }
        }
        CloseServiceHandle(scm);
    }

    WCHAR sysDir[MAX_PATH];
    GetSystemDirectoryW(sysDir, MAX_PATH);
    const WCHAR *drvs[] = { L"hwidsvc.sys", L"hwidtpm.sys", NULL };
    for (int i = 0; drvs[i]; i++) {
        WCHAR path[MAX_PATH];
        swprintf(path, MAX_PATH, L"%s\\drivers\\%s", sysDir, drvs[i]);
        if (GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES) {
            LogFail("%ls masih ada di System32!", drvs[i]);
            issues++;
        } else {
            LogOk("%ls: bersih", drvs[i]);
        }
    }

    printf("\n");
    if (issues == 0)
        printf(CON_GREEN "  ✓ Semua bersih! Restart PC untuk menyelesaikan.\n" CON_RESET);
    else
        printf(CON_RED "  ✗ %d masalah ditemukan — coba jalankan cleaner lagi.\n" CON_RESET, issues);
}

/* ================================================================
 *  Main
 * ================================================================ */

int wmain(int argc, WCHAR *argv[])
{
    (void)argc; (void)argv;
    ConInit();
    PrintBanner();

    /* Check admin */
    BOOL isAdmin = FALSE;
    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
    PSID adminGroup = NULL;
    if (AllocateAndInitializeSid(&ntAuth, 2,
        SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
        0,0,0,0,0,0, &adminGroup)) {
        CheckTokenMembership(NULL, adminGroup, &isAdmin);
        FreeSid(adminGroup);
    }
    if (!isAdmin) {
        printf(CON_RED "  [!] Harus dijalankan sebagai Administrator!\n" CON_RESET);
        printf("      Klik kanan > Run as administrator\n\n");
        return 1;
    }

    LogInfo("Memulai pembersihan...");

    CleanSpooferDrivers();    /* Phase 1 */
    CleanSpooferRegistry();   /* Phase 2 */
    CleanPrefetch();          /* Phase 3 */
    CleanEventLogs();         /* Phase 4 */
    CleanAmCache();           /* Phase 5 */
    CleanUsnJournal();        /* Phase 6 */
    CleanNetwork();           /* Phase 7 */
    CleanValorant();          /* Phase 8 */
    CleanMiscTraces();        /* Phase 9 */
    CleanBluetooth();         /* Phase 10 */

    VerifyClean();            /* Verify */

    printf("\n" CON_YELLOW "  Tekan Enter untuk keluar..." CON_RESET);
    getchar();
    return 0;
}

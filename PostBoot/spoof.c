#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

static BOOL IsElevated(void) {
    BOOL ret = FALSE;
    HANDLE token = NULL;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        TOKEN_ELEVATION te;
        DWORD sz = sizeof(te);
        if (GetTokenInformation(token, TokenElevation, &te, sizeof(te), &sz))
            ret = te.TokenIsElevated != 0;
        CloseHandle(token);
    }
    return ret;
}

static void RandomHex(char *buf, int len) {
    const char hex[] = "0123456789ABCDEF";
    for (int i = 0; i < len; i++)
        buf[i] = hex[rand() % 16];
    buf[len] = '\0';
}

static void RandomMAC(char *buf) {
    const char first[] = {'2', '6', 'A', 'E'};
    const char hex[] = "0123456789ABCDEF";
    buf[0] = first[rand() % 4];
    for (int i = 1; i < 12; i++)
        buf[i] = hex[rand() % 16];
    buf[12] = '\0';
}

static void FormatGUID(char *out, size_t sz) {
    char h[33];
    RandomHex(h, 32);
    _snprintf(out, sz, "{%c%c%c%c%c%c%c%c-%c%c%c%c-%c%c%c%c-%c%c%c%c-%c%c%c%c%c%c%c%c%c%c%c%c}",
        h[0],h[1],h[2],h[3],h[4],h[5],h[6],h[7],
        h[8],h[9],h[10],h[11], h[12],h[13],h[14],h[15],
        h[16],h[17],h[18],h[19],
        h[20],h[21],h[22],h[23],h[24],h[25],h[26],h[27],h[28],h[29],h[30],h[31]);
}

static int SpoofMAC(void) {
    const char *classKey = "SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}";
    HKEY hClass;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, classKey, 0, KEY_READ, &hClass) != ERROR_SUCCESS) {
        printf("[FAIL] Cannot open network class registry\n");
        return 0;
    }

    int spoofed = 0;
    char subKey[256];
    DWORD subKeyLen;

    for (DWORD i = 0; ; i++) {
        subKeyLen = sizeof(subKey);
        if (RegEnumKeyExA(hClass, i, subKey, &subKeyLen, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
            break;

        if (subKey[0] < '0' || subKey[0] > '9')
            continue;

        char fullPath[512];
        _snprintf(fullPath, sizeof(fullPath), "%s\\%s", classKey, subKey);

        HKEY hAdapter;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, fullPath, 0, KEY_READ | KEY_WRITE, &hAdapter) != ERROR_SUCCESS)
            continue;

        char desc[256] = {0};
        DWORD descLen = sizeof(desc), type;
        if (RegQueryValueExA(hAdapter, "DriverDesc", NULL, &type, (LPBYTE)desc, &descLen) != ERROR_SUCCESS) {
            RegCloseKey(hAdapter);
            continue;
        }

        if (strstr(desc, "Virtual") || strstr(desc, "Loopback") ||
            strstr(desc, "WAN") || strstr(desc, "Tunnel") ||
            strstr(desc, "Filter") || strstr(desc, "Debug") ||
            strstr(desc, "Miniport")) {
            RegCloseKey(hAdapter);
            continue;
        }

        char mac[13];
        RandomMAC(mac);

        if (RegSetValueExA(hAdapter, "NetworkAddress", 0, REG_SZ, (LPBYTE)mac, (DWORD)strlen(mac) + 1) == ERROR_SUCCESS) {
            printf("[DONE] %-40s -> %c%c:%c%c:%c%c:%c%c:%c%c:%c%c\n", desc,
                mac[0],mac[1], mac[2],mac[3], mac[4],mac[5],
                mac[6],mac[7], mac[8],mac[9], mac[10],mac[11]);
            spoofed++;
        } else {
            printf("[FAIL] %-40s -> access denied\n", desc);
        }

        RegCloseKey(hAdapter);
    }

    RegCloseKey(hClass);
    return spoofed;
}

static void SpoofMachineGuid(void) {
    HKEY hKey;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Cryptography", 0, KEY_WRITE, &hKey) == ERROR_SUCCESS) {
        char guid[39];
        FormatGUID(guid, sizeof(guid));
        guid[0] = guid[37] = '\0';
        char *inner = guid + 1;
        if (RegSetValueExA(hKey, "MachineGuid", 0, REG_SZ, (LPBYTE)inner, (DWORD)strlen(inner) + 1) == ERROR_SUCCESS)
            printf("[DONE] MachineGuid       -> %s\n", inner);
        RegCloseKey(hKey);
    } else {
        printf("[FAIL] MachineGuid       -> access denied\n");
    }
}

static void SpoofHwProfile(void) {
    HKEY hKey;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
            "SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001",
            0, KEY_WRITE, &hKey) == ERROR_SUCCESS) {
        char guid[39];
        FormatGUID(guid, sizeof(guid));
        if (RegSetValueExA(hKey, "HwProfileGuid", 0, REG_SZ, (LPBYTE)guid, (DWORD)strlen(guid) + 1) == ERROR_SUCCESS)
            printf("[DONE] HwProfileGuid     -> %s\n", guid);
        RegCloseKey(hKey);
    }
}

static void SpoofProductId(void) {
    HKEY hKey;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_WRITE, &hKey) == ERROR_SUCCESS) {
        char pid[25];
        _snprintf(pid, sizeof(pid), "%05d-%03d-%07d-%05d",
            rand() % 100000, rand() % 1000, rand() % 10000000, rand() % 100000);
        if (RegSetValueExA(hKey, "ProductId", 0, REG_SZ, (LPBYTE)pid, (DWORD)strlen(pid) + 1) == ERROR_SUCCESS)
            printf("[DONE] ProductId         -> %s\n", pid);
        RegCloseKey(hKey);
    }
}

static void SpoofInstallDate(void) {
    HKEY hKey;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_WRITE, &hKey) == ERROR_SUCCESS) {
        DWORD date = (DWORD)time(NULL) - (rand() % (365 * 24 * 3600));
        if (RegSetValueExA(hKey, "InstallDate", 0, REG_DWORD, (LPBYTE)&date, sizeof(date)) == ERROR_SUCCESS)
            printf("[DONE] InstallDate       -> %u\n", date);
        RegCloseKey(hKey);
    }
}

static void SpoofEditionId(void) {
    HKEY hKey;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ | KEY_WRITE, &hKey) == ERROR_SUCCESS) {
        char buildGuid[39];
        FormatGUID(buildGuid, sizeof(buildGuid));
        if (RegSetValueExA(hKey, "BuildGUID", 0, REG_SZ, (LPBYTE)buildGuid, (DWORD)strlen(buildGuid) + 1) == ERROR_SUCCESS)
            printf("[DONE] BuildGUID         -> %s\n", buildGuid);
        RegCloseKey(hKey);
    }
}

static void SpoofSQMClient(void) {
    HKEY hKey;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\SQMClient", 0, KEY_WRITE, &hKey) == ERROR_SUCCESS) {
        char guid[39];
        FormatGUID(guid, sizeof(guid));
        if (RegSetValueExA(hKey, "MachineId", 0, REG_SZ, (LPBYTE)guid, (DWORD)strlen(guid) + 1) == ERROR_SUCCESS)
            printf("[DONE] SQMClient ID      -> %s\n", guid);
        RegCloseKey(hKey);
    }
}

static void SpoofTPMRegistry(void) {
    HKEY hKey;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
            "SYSTEM\\CurrentControlSet\\Services\\TPM\\WMI",
            0, KEY_WRITE, &hKey) == ERROR_SUCCESS) {
        char ekId[39];
        FormatGUID(ekId, sizeof(ekId));
        if (RegSetValueExA(hKey, "WindowsAIKHash", 0, REG_SZ, (LPBYTE)ekId, (DWORD)strlen(ekId) + 1) == ERROR_SUCCESS)
            printf("[DONE] TPM AIKHash       -> %s\n", ekId);
        RegCloseKey(hKey);
    }

    HKEY hTpm;
    if (RegCreateKeyExA(HKEY_LOCAL_MACHINE,
            "SOFTWARE\\Microsoft\\Tpm",
            0, NULL, 0, KEY_WRITE, NULL, &hTpm, NULL) == ERROR_SUCCESS) {
        char ownerId[39];
        FormatGUID(ownerId, sizeof(ownerId));
        if (RegSetValueExA(hTpm, "OwnerAuthFull", 0, REG_SZ, (LPBYTE)ownerId, (DWORD)strlen(ownerId) + 1) == ERROR_SUCCESS)
            printf("[DONE] TPM OwnerAuth     -> %s\n", ownerId);

        DWORD val = rand() % 0xFFFF;
        if (RegSetValueExA(hTpm, "Spec", 0, REG_DWORD, (LPBYTE)&val, sizeof(val)) == ERROR_SUCCESS)
            printf("[DONE] TPM Spec          -> %u\n", val);
        RegCloseKey(hTpm);
    }
    printf("[INFO] TPM registry spoofed (software-level)\n");
}

static void RestartAdapters(void) {
    printf("[INFO] Restarting network adapters...\n");
    system("powershell -NoProfile -Command \"Get-NetAdapter | Restart-NetAdapter -Confirm:$false\" 2>nul");
    printf("[DONE] Adapters restarted\n");
}

int main(void) {
    SetConsoleTitleA("HWID Post-Boot Spoofer v1.0");

    printf("\n");
    printf("  ========================================\n");
    printf("       HWID Post-Boot Spoofer v1.0       \n");
    printf("       No driver needed - Registry only   \n");
    printf("  ========================================\n\n");

    if (!IsElevated()) {
        printf("[ERROR] Must run as Administrator!\n");
        printf("        Right-click -> Run as administrator\n\n");
        system("pause");
        return 1;
    }

    srand((unsigned int)(time(NULL) ^ GetTickCount()));

    printf("== Phase 1: NIC MAC Addresses ==\n");
    int macs = SpoofMAC();
    printf("[INFO] Spoofed %d adapter(s)\n\n", macs);

    printf("== Phase 2: Machine Identifiers ==\n");
    SpoofMachineGuid();
    SpoofHwProfile();
    SpoofProductId();
    SpoofInstallDate();
    SpoofEditionId();
    SpoofSQMClient();
    printf("\n");

    printf("== Phase 3: TPM (Registry) ==\n");
    SpoofTPMRegistry();
    printf("\n");

    printf("== Phase 4: Apply Changes ==\n");
    if (macs > 0)
        RestartAdapters();
    printf("\n");

    printf("  ========================================\n");
    printf("       SPOOF COMPLETE                     \n");
    printf("  ----------------------------------------\n");
    printf("       MAC Addresses : %d adapter(s)      \n", macs);
    printf("       MachineGuid   : Randomized         \n");
    printf("       HwProfileGuid : Randomized         \n");
    printf("       ProductId     : Randomized         \n");
    printf("       InstallDate   : Randomized         \n");
    printf("       BuildGUID     : Randomized         \n");
    printf("       SQMClient ID  : Randomized         \n");
    printf("       TPM Registry  : Randomized         \n");
    printf("  ========================================\n");
    printf("       Restart PC to fully apply changes  \n");
    printf("  ========================================\n\n");

    system("pause");
    return 0;
}

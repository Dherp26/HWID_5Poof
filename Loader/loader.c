#include <windows.h>
#include <stdio.h>

#define SERVICE_NAME L"HwidSpoofer"

static void UnloadExisting(SC_HANDLE scm)
{
    SC_HANDLE svc = OpenServiceW(scm, SERVICE_NAME, SERVICE_ALL_ACCESS);
    if (svc) {
        SERVICE_STATUS ss;
        ControlService(svc, SERVICE_CONTROL_STOP, &ss);
        DeleteService(svc);
        CloseServiceHandle(svc);
        Sleep(500);
    }
}

int wmain(int argc, wchar_t *argv[])
{
    printf("=== HWID Spoofer Driver Loader ===\n\n");

    if (argc < 2) {
        printf("Usage: loader.exe <path\\to\\Kernel.sys>\n");
        printf("  Run as Administrator after DSE bypass boot.\n");
        return 1;
    }

    wchar_t fullPath[MAX_PATH];
    if (!GetFullPathNameW(argv[1], MAX_PATH, fullPath, NULL)) {
        printf("[!] Invalid path: %ls\n", argv[1]);
        return 1;
    }

    DWORD attrs = GetFileAttributesW(fullPath);
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        printf("[!] File not found: %ls\n", fullPath);
        return 1;
    }

    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    if (!scm) {
        printf("[!] OpenSCManager failed (error %lu). Run as Administrator.\n", GetLastError());
        return 1;
    }

    UnloadExisting(scm);

    SC_HANDLE svc = CreateServiceW(scm, SERVICE_NAME, SERVICE_NAME,
        SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START,
        SERVICE_ERROR_NORMAL, fullPath, NULL, NULL, NULL, NULL, NULL);
    if (!svc) {
        DWORD err = GetLastError();
        if (err == ERROR_SERVICE_EXISTS) {
            svc = OpenServiceW(scm, SERVICE_NAME, SERVICE_ALL_ACCESS);
        }
        if (!svc) {
            printf("[!] CreateService failed (error %lu)\n", err);
            CloseServiceHandle(scm);
            return 1;
        }
    }
    printf("[+] Service created\n");

    if (!StartServiceW(svc, 0, NULL)) {
        DWORD err = GetLastError();
        printf("[!] StartService failed (error %lu)\n", err);
        if (err == 577 || err == 1275)
            printf("    -> Driver Signature Enforcement is ON.\n"
                   "    -> Boot with DSE bypass EFI first!\n");
        DeleteService(svc);
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        return 1;
    }

    printf("[+] Driver loaded! All HWID spoofs are now active.\n");
    printf("[+] Disk, NIC, SMBIOS, GPU serials spoofed.\n\n");
    printf("Press Enter to unload driver and exit...\n");
    getchar();

    SERVICE_STATUS ss;
    ControlService(svc, SERVICE_CONTROL_STOP, &ss);
    DeleteService(svc);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    printf("[+] Driver unloaded.\n");
    return 0;
}

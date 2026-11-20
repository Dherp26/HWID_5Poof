#include "general.h"
#include "runtime.h"

RT_CONTEXT gRtCtx;

void RuntimeInit(void)
{
    gRtCtx.OrigGetVariable = NULL;
    gRtCtx.OrigSetVariable = NULL;
    gRtCtx.RT = gRT;
    gRtCtx.CleanLogBuf = NULL;
    gRtCtx.CleanLogSize = 0;
    gRtCtx.CleanLogPhys = 0;
    gRtCtx.DriverImage = NULL;
    gRtCtx.DriverImageSize = 0;
    gRtCtx.BootServicesActive = TRUE;
    gRtCtx.VaMapDone = FALSE;
    gRtCtx.DriverInjected = FALSE;
}

void EFIAPI RuntimeVaMapNotify(EFI_EVENT Event, VOID *Context)
{
    (void)Event;
    (void)Context;

    /*
     * Convert all runtime pointers from physical to virtual.
     * After this call, all physical addresses become invalid.
     */

    if (gRtCtx.OrigGetVariable)
        gRtCtx.RT->ConvertPointer(0, &gRtCtx.OrigGetVariable);

    if (gRtCtx.OrigSetVariable)
        gRtCtx.RT->ConvertPointer(0, &gRtCtx.OrigSetVariable);

    if (gRtCtx.CleanLogBuf)
        gRtCtx.RT->ConvertPointer(0, &gRtCtx.CleanLogBuf);

    if (gRtCtx.DriverImage)
        gRtCtx.RT->ConvertPointer(0, &gRtCtx.DriverImage);

    /* Convert our RT pointer itself last */
    gRtCtx.RT->ConvertPointer(0, (VOID **)&gRtCtx.RT);

    gRtCtx.BootServicesActive = FALSE;
    gRtCtx.VaMapDone = TRUE;
}

/* ================================================================
 *  Load kernel driver .sys from USB into runtime memory
 * ================================================================ */

EFI_STATUS RuntimeLoadDriverFromDisk(EFI_HANDLE ImageHandle)
{
    (void)ImageHandle;

    CHAR16 *driverPaths[] = {
        L"\\EFI\\BOOT\\hwid_spoofer.sys",
        L"\\EFI\\Boot\\hwid_spoofer.sys",
        L"\\hwid_spoofer.sys",
        NULL
    };

    EFI_GUID sfspGuid = EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID;
    EFI_HANDLE *handles = NULL;
    UINTN handleCount = 0;

    BS->LocateHandleBuffer(ByProtocol, &sfspGuid, NULL, &handleCount, &handles);

    for (UINTN i = 0; i < handleCount; i++) {
        EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *fs = NULL;
        BS->HandleProtocol(handles[i], &sfspGuid, (VOID **)&fs);
        if (!fs) continue;

        EFI_FILE_HANDLE root = NULL;
        fs->OpenVolume(fs, &root);
        if (!root) continue;

        for (int p = 0; driverPaths[p]; p++) {
            EFI_FILE_HANDLE file = NULL;
            EFI_STATUS st = root->Open(root, &file, driverPaths[p], EFI_FILE_MODE_READ, 0);
            if (EFI_ERROR(st) || !file) continue;

            /* Get file size */
            EFI_FILE_INFO *info = NULL;
            UINTN infoSize = 0;
            EFI_GUID fiGuid = EFI_FILE_INFO_ID;

            file->GetInfo(file, &fiGuid, &infoSize, NULL);
            if (infoSize == 0) { file->Close(file); continue; }

            BS->AllocatePool(EfiBootServicesData, infoSize, (VOID **)&info);
            if (!info) { file->Close(file); continue; }

            st = file->GetInfo(file, &fiGuid, &infoSize, info);
            if (EFI_ERROR(st)) {
                BS->FreePool(info);
                file->Close(file);
                continue;
            }

            UINTN fileSize = (UINTN)info->FileSize;
            BS->FreePool(info);

            if (fileSize < 512 || fileSize > 2 * 1024 * 1024) {
                Print(L"[WARN] Driver file size %d invalid\n", fileSize);
                file->Close(file);
                continue;
            }

            /* Allocate runtime memory for driver image */
            UINTN pages = (fileSize + 4095) / 4096;
            EFI_PHYSICAL_ADDRESS allocated = 0;
            st = BS->AllocatePages(AllocateAnyPages, EfiRuntimeServicesData, pages, &allocated);
            if (EFI_ERROR(st)) {
                Print(L"[FAIL] AllocatePages for driver: %r\n", st);
                file->Close(file);
                continue;
            }

            UINT8 *buf = (UINT8 *)(UINTN)allocated;
            UINTN readSize = fileSize;
            st = file->Read(file, &readSize, buf);
            file->Close(file);
            root->Close(root);

            if (EFI_ERROR(st) || readSize != fileSize) {
                Print(L"[FAIL] Read driver: %r (got %d/%d)\n", st, readSize, fileSize);
                BS->FreePages(allocated, pages);
                if (handles) BS->FreePool(handles);
                return EFI_DEVICE_ERROR;
            }

            /* Verify PE signature */
            if (buf[0] != 'M' || buf[1] != 'Z') {
                Print(L"[FAIL] Driver file not a valid PE\n");
                BS->FreePages(allocated, pages);
                if (handles) BS->FreePool(handles);
                return EFI_INVALID_PARAMETER;
            }

            gRtCtx.DriverImage = buf;
            gRtCtx.DriverImageSize = fileSize;

            Print(L"[DONE] Loaded hwid_spoofer.sys: %d bytes at 0x%lx\n",
                  fileSize, allocated);
            if (handles) BS->FreePool(handles);
            return EFI_SUCCESS;
        }
        root->Close(root);
    }

    if (handles) BS->FreePool(handles);
    Print(L"[INFO] hwid_spoofer.sys not found on any volume (optional)\n");
    return EFI_NOT_FOUND;
}

void RuntimeRegisterVaMapNotify(void)
{
    EFI_EVENT event = NULL;
    EFI_STATUS st = BS->CreateEvent(
        EVT_SIGNAL_VIRTUAL_ADDRESS_CHANGE,
        TPL_CALLBACK,
        RuntimeVaMapNotify,
        NULL,
        &event);

    if (!EFI_ERROR(st))
        Print(L"[DONE] Runtime VA map notification registered\n");
    else
        Print(L"[WARN] VA map notify failed: %r\n", st);
}

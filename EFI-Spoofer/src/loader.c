/*
 * loader.efi — Boot application that loads the runtime driver
 * and chain-loads the Windows Boot Manager.
 *
 * Boot flow: PreLoader → loader.efi → loads hwid_rt.efi → chains bootmgfw.efi
 *
 * This is a minimal EFI application. The runtime driver (hwid_rt.efi)
 * does all the actual spoofing work. We just load it and proceed to Windows.
 */
#include <efi.h>
#include <efilib.h>

static EFI_STATUS LoadRuntimeDriver(EFI_HANDLE ImageHandle)
{
    EFI_LOADED_IMAGE *loadedImage = NULL;
    EFI_GUID lipGuid = LOADED_IMAGE_PROTOCOL;

    EFI_STATUS st = BS->HandleProtocol(ImageHandle, &lipGuid, (VOID **)&loadedImage);
    if (EFI_ERROR(st) || !loadedImage)
        return st;

    /* Build path to hwid_rt.efi next to us */
    CHAR16 *driverPaths[] = {
        L"\\EFI\\BOOT\\hwid_rt.efi",
        L"\\EFI\\Boot\\hwid_rt.efi",
        L"\\hwid_rt.efi",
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
            st = root->Open(root, &file, driverPaths[p], EFI_FILE_MODE_READ, 0);
            if (!EFI_ERROR(st) && file) {
                file->Close(file);
                root->Close(root);

                EFI_DEVICE_PATH *devPath = FileDevicePath(handles[i], driverPaths[p]);
                if (!devPath) goto next_handle;

                EFI_HANDLE drvHandle = NULL;
                st = BS->LoadImage(FALSE, ImageHandle, devPath, NULL, 0, &drvHandle);
                BS->FreePool(devPath);

                if (EFI_ERROR(st)) {
                    Print(L"[FAIL] LoadImage hwid_rt.efi: %r\n", st);
                    if (handles) BS->FreePool(handles);
                    return st;
                }

                st = BS->StartImage(drvHandle, NULL, NULL);
                if (EFI_ERROR(st) && st != EFI_ALREADY_STARTED) {
                    Print(L"[FAIL] StartImage hwid_rt.efi: %r\n", st);
                    if (handles) BS->FreePool(handles);
                    return st;
                }

                Print(L"[DONE] Runtime driver loaded and active\n");
                if (handles) BS->FreePool(handles);
                return EFI_SUCCESS;
            }
        }
        root->Close(root);
next_handle:;
    }

    if (handles) BS->FreePool(handles);
    Print(L"[FAIL] hwid_rt.efi not found on any volume\n");
    return EFI_NOT_FOUND;
}

static EFI_STATUS ChainLoadWindows(EFI_HANDLE ImageHandle)
{
    CHAR16 *bootPaths[] = {
        L"\\EFI\\Microsoft\\Boot\\bootmgfw_original.efi",
        L"\\EFI\\Microsoft\\Boot\\bootmgfw.efi",
        L"\\EFI\\Boot\\Microsoft\\Boot\\bootmgfw.efi",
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

        for (int p = 0; bootPaths[p]; p++) {
            EFI_FILE_HANDLE file = NULL;
            if (!EFI_ERROR(root->Open(root, &file, bootPaths[p], EFI_FILE_MODE_READ, 0))) {
                /* Read bootmgfw.efi into memory buffer to bypass
                   PreLoader's security protocol handler */
                EFI_FILE_INFO *info = NULL;
                UINTN infoSize = 0;
                EFI_GUID fiGuid = EFI_FILE_INFO_ID;

                file->GetInfo(file, &fiGuid, &infoSize, NULL);
                BS->AllocatePool(EfiLoaderData, infoSize, (VOID **)&info);
                file->GetInfo(file, &fiGuid, &infoSize, info);

                UINTN fileSize = (UINTN)info->FileSize;
                BS->FreePool(info);

                VOID *fileBuf = NULL;
                BS->AllocatePool(EfiLoaderData, fileSize, &fileBuf);
                file->Read(file, &fileSize, fileBuf);
                file->Close(file);
                root->Close(root);

                Print(L"[INFO] bootmgfw.efi: %d bytes loaded to memory\n", fileSize);

                EFI_DEVICE_PATH *devPath = FileDevicePath(handles[i], bootPaths[p]);
                EFI_HANDLE imgHandle = NULL;

                /* Pass SourceBuffer so LoadImage uses our in-memory copy
                   DevicePath is still provided for context */
                EFI_STATUS st = BS->LoadImage(FALSE, ImageHandle, devPath,
                                              fileBuf, fileSize, &imgHandle);

                if (devPath) BS->FreePool(devPath);
                BS->FreePool(fileBuf);

                if (!EFI_ERROR(st)) {
                    Print(L"[BOOT] Starting Windows...\n");
                    if (handles) BS->FreePool(handles);
                    return BS->StartImage(imgHandle, NULL, NULL);
                }
                Print(L"[FAIL] LoadImage bootmgfw: %r\n", st);
                goto done;
            }
        }
        root->Close(root);
    }

done:
    if (handles) BS->FreePool(handles);
    return EFI_NOT_FOUND;
}

EFI_STATUS efi_main(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable)
{
    InitializeLib(ImageHandle, SystemTable);

    ST->ConOut->ClearScreen(ST->ConOut);
    ST->ConOut->SetAttribute(ST->ConOut, EFI_WHITE | EFI_BACKGROUND_BLACK);

    Print(L"\n");
    Print(L"  ========================================\n");
    Print(L"     HWID Spoofer Loader v10.0\n");
    Print(L"     Runtime Driver Architecture\n");
    Print(L"  ========================================\n\n");

    Print(L"[WORK] Loading runtime driver...\n");
    EFI_STATUS st = LoadRuntimeDriver(ImageHandle);
    if (EFI_ERROR(st)) {
        Print(L"\n[FAIL] Could not load runtime driver: %r\n", st);
        Print(L"[INFO] Make sure hwid_rt.efi is in EFI\\BOOT\\ on the USB\n\n");
        Print(L">> Press any key to continue to Windows (unprotected)...\n");
        UINTN idx = 0;
        EFI_INPUT_KEY key;
        BS->WaitForEvent(1, &ST->ConIn->WaitForKey, &idx);
        ST->ConIn->ReadKeyStroke(ST->ConIn, &key);
    }

    Print(L"\n>> Press any key to boot Windows...\n");
    {
        UINTN idx = 0;
        EFI_INPUT_KEY key;
        BS->WaitForEvent(1, &ST->ConIn->WaitForKey, &idx);
        ST->ConIn->ReadKeyStroke(ST->ConIn, &key);
    }

    st = ChainLoadWindows(ImageHandle);
    if (EFI_ERROR(st)) {
        Print(L"[FAIL] Windows Boot Manager not found\n");
        Print(L"[INFO] Type 'exit' to return to firmware\n");
    }
    return st;
}

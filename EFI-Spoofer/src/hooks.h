#ifndef HOOKS_H
#define HOOKS_H

#include "general.h"
#include "ntdef.h"

void HooksInit(void);

BOOLEAN HooksFindTargets(UINT8 *winloadBase, UINT32 winloadSize);

void HooksInstallIopLoadDriverHook(void);

void EFIAPI HooksNotifySetVirtualAddressMap(EFI_EVENT Event, VOID *Context);

#endif

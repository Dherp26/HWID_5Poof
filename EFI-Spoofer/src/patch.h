#ifndef PATCH_H
#define PATCH_H

#include "general.h"
#include "utils.h"

void PatchAll(SMBIOS_STRUCTURE_TABLE *entry, RNG_STATE *rng);
void PatchAllAddr(UINT64 tableAddr, RNG_STATE *rng);

#endif

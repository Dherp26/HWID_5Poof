#ifndef FINDER_H
#define FINDER_H

#include "smbios.h"

int CheckEntry(SMBIOS_STRUCTURE_TABLE *entry);
void *FindBySignature(void);
void *FindByHob(void);
void *FindByConfig(void);
SMBIOS_STRUCTURE_TABLE *FindEntry(void);
SMBIOS3_ENTRY_POINT *FindSmbios3Entry(void);

#endif

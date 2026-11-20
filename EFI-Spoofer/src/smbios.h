#ifndef SMBIOS_H
#define SMBIOS_H

#include "general.h"

#define SMBIOS_TYPE_BIOS_INFORMATION                     0
#define SMBIOS_TYPE_SYSTEM_INFORMATION                   1
#define SMBIOS_TYPE_BASEBOARD_INFORMATION                2
#define SMBIOS_TYPE_SYSTEM_ENCLOSURE                     3
#define SMBIOS_TYPE_PROCESSOR_INFORMATION                4
#define SMBIOS_TYPE_CACHE_INFORMATION                    7
#define SMBIOS_TYPE_SYSTEM_SLOTS                         9
#define SMBIOS_TYPE_OEM_STRINGS                          11
#define SMBIOS_TYPE_PHYSICAL_MEMORY_ARRAY                16
#define SMBIOS_TYPE_MEMORY_DEVICE                        17
#define SMBIOS_TYPE_MEMORY_ARRAY_MAPPED_ADDRESS          19
#define SMBIOS_TYPE_SYSTEM_BOOT_INFORMATION              32
#define SMBIOS_TYPE_END_OF_TABLE                         0x7F

#pragma pack(1)
typedef struct {
    UINT8  AnchorString[5];
    UINT8  Checksum;
    UINT8  EntryPointLength;
    UINT8  MajorVersion;
    UINT8  MinorVersion;
    UINT8  DocRev;
    UINT8  EntryPointRevision;
    UINT8  Reserved;
    UINT32 MaxStructureSize;
    UINT64 TableAddress;
} SMBIOS3_ENTRY_POINT;
#pragma pack()

UINT16 TableLength(SMBIOS_STRUCTURE_POINTER table);
SMBIOS_STRUCTURE_POINTER FindTableByType(SMBIOS_STRUCTURE_TABLE *entry, UINT8 type, UINTN index);
SMBIOS_STRUCTURE_POINTER FindTableByTypeAddr(UINT64 tableAddr, UINT8 type, UINTN index);
UINTN StrSpaceLen(const char *text, UINTN maxLen);
void EditString(SMBIOS_STRUCTURE_POINTER table, SMBIOS_STRING *field, const char *buf);

#endif

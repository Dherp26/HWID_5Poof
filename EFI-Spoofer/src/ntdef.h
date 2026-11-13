#ifndef NTDEF_H
#define NTDEF_H

#include <efi.h>

#pragma pack(push, 8)

typedef struct _NT_LIST_ENTRY {
    struct _NT_LIST_ENTRY *Flink;
    struct _NT_LIST_ENTRY *Blink;
} NT_LIST_ENTRY;

typedef struct _NT_UNICODE_STRING {
    UINT16 Length;
    UINT16 MaximumLength;
    UINT16 *Buffer;
} NT_UNICODE_STRING;

typedef UINT64 NTSTATUS64;
typedef void *PDEVICE_OBJECT;
typedef void *PIRP;

typedef NTSTATUS64 (*PDRIVER_DISPATCH)(PDEVICE_OBJECT DeviceObject, PIRP Irp);

#define IRP_MJ_MAXIMUM_FUNCTION 0x1B
#define IRP_MJ_DEVICE_CONTROL   0x0E

typedef struct _DRIVER_OBJECT {
    UINT16           Type;
    UINT16           Size;
    PDEVICE_OBJECT   DeviceObject;
    UINT32           Flags;
    void            *DriverStart;
    UINT32           DriverSize;
    void            *DriverSection;
    void            *DriverExtension;
    NT_UNICODE_STRING DriverName;
    NT_UNICODE_STRING HardwareDatabase_UNUSED;
    void            *FastIoDispatch;
    void            *DriverInit;
    void            *DriverStartIo;
    void            *DriverUnload;
    PDRIVER_DISPATCH MajorFunction[IRP_MJ_MAXIMUM_FUNCTION + 1];
} DRIVER_OBJECT;

typedef struct _KLDR_DATA_TABLE_ENTRY {
    NT_LIST_ENTRY      InLoadOrderLinks;
    void              *ExceptionTable;
    UINT32             ExceptionTableSize;
    void              *GpValue;
    void              *NonPagedDebugInfo;
    void              *DllBase;
    void              *EntryPoint;
    UINT32             SizeOfImage;
    NT_UNICODE_STRING  FullDllName;
    NT_UNICODE_STRING  BaseDllName;
    UINT32             Flags;
    UINT16             LoadCount;
    UINT16             __Unused;
    void              *SectionPointer;
    UINT32             CheckSum;
    UINT32             TimeDateStamp;
} KLDR_DATA_TABLE_ENTRY;

typedef struct _LOADER_PARAMETER_BLOCK {
    UINT32         OsMajorVersion;
    UINT32         OsMinorVersion;
    UINT32         Size;
    UINT32         OsLoaderSecurityVersion;
    NT_LIST_ENTRY  LoadOrderListHead;
    NT_LIST_ENTRY  MemoryDescriptorListHead;
    NT_LIST_ENTRY  BootDriverListHead;
} LOADER_PARAMETER_BLOCK;

typedef struct _NDIS_M_DRIVER_BLOCK {
    NT_LIST_ENTRY  NextDriver;
    void          *MiniportQueue;
    UINT8          _pad[0x18];
    DRIVER_OBJECT *DriverObject;
} NDIS_M_DRIVER_BLOCK;

#pragma pack(pop)

#endif

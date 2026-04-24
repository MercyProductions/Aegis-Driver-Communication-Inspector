#pragma once

#if defined(_NTDDK_) || defined(_WDMDDK_) || defined(_NTIFS_)
#include <ntdef.h>
#include <devioctl.h>
#else
#include <Windows.h>
#include <winioctl.h>
#endif

#define AEGISCI_DEVICE_NAME L"\\\\.\\AegisCommInspector"
#define AEGISCI_DOS_DEVICE_NAME L"\\DosDevices\\AegisCommInspector"
#define AEGISCI_NT_DEVICE_NAME L"\\Device\\AegisCommInspector"

#define FILE_DEVICE_AEGISCI 0x8006

#define IOCTL_AEGISCI_ADD_WATCH \
    CTL_CODE(FILE_DEVICE_AEGISCI, 0x901, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_AEGISCI_CLEAR_WATCHES \
    CTL_CODE(FILE_DEVICE_AEGISCI, 0x902, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_AEGISCI_POP_EVENTS \
    CTL_CODE(FILE_DEVICE_AEGISCI, 0x903, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_AEGISCI_QUERY_STATS \
    CTL_CODE(FILE_DEVICE_AEGISCI, 0x904, METHOD_BUFFERED, FILE_ANY_ACCESS)

enum {
    AEGISCI_MAX_DRIVER_NAME_CHARS = 128,
    AEGISCI_MAX_SERVICE_NAME_CHARS = 128,
    AEGISCI_MAX_DEVICE_PATH_CHARS = 260,
    AEGISCI_MAX_DETAIL_CHARS = 260,
    AEGISCI_MAX_PROCESS_NAME_CHARS = 260,
    AEGISCI_MAX_PREVIEW_BYTES = 64,
    AEGISCI_MAX_EVENT_BATCH = 64,
    AEGISCI_MAX_WATCHES = 32,
};

typedef enum _AEGISCI_EVENT_TYPE {
    AegisCiEventNone = 0,
    AegisCiEventWatchAttached = 1,
    AegisCiEventWatchDetached = 2,
    AegisCiEventDriverImageLoad = 3,
    AegisCiEventProcessCreate = 4,
    AegisCiEventProcessExit = 5,
    AegisCiEventThreadCreate = 6,
    AegisCiEventRegistryServiceChange = 7,
    AegisCiEventIrpCreate = 8,
    AegisCiEventIrpClose = 9,
    AegisCiEventIrpDeviceControl = 10,
    AegisCiEventIrpRead = 11,
    AegisCiEventIrpWrite = 12,
    AegisCiEventProcessHandleAccess = 13,
    AegisCiEventSystemSnapshot = 14,
} AEGISCI_EVENT_TYPE;

typedef enum _AEGISCI_PREVIEW_KIND {
    AegisCiPreviewNone = 0,
    AegisCiPreviewInput = 1,
    AegisCiPreviewOutput = 2,
    AegisCiPreviewRead = 3,
    AegisCiPreviewWrite = 4,
} AEGISCI_PREVIEW_KIND;

typedef struct _AEGISCI_WATCH_REQUEST {
    WCHAR DriverName[AEGISCI_MAX_DRIVER_NAME_CHARS];
    WCHAR ServiceName[AEGISCI_MAX_SERVICE_NAME_CHARS];
    WCHAR DevicePath[AEGISCI_MAX_DEVICE_PATH_CHARS];
    ULONG Flags;
} AEGISCI_WATCH_REQUEST;

typedef struct _AEGISCI_KERNEL_EVENT {
    ULONGLONG Sequence;
    LARGE_INTEGER Timestamp;
    ULONG Type;
    ULONG ProcessId;
    ULONG ThreadId;
    ULONG Status;
    ULONG MajorFunction;
    ULONG IoControlCode;
    ULONG InputLength;
    ULONG OutputLength;
    ULONG DesiredAccess;
    ULONG Flags;
    ULONGLONG CorrelationId;
    ULONGLONG ProcessObject;
    WCHAR DriverName[AEGISCI_MAX_DRIVER_NAME_CHARS];
    WCHAR ServiceName[AEGISCI_MAX_SERVICE_NAME_CHARS];
    WCHAR DevicePath[AEGISCI_MAX_DEVICE_PATH_CHARS];
    WCHAR Detail[AEGISCI_MAX_DETAIL_CHARS];
    WCHAR ProcessName[AEGISCI_MAX_PROCESS_NAME_CHARS];
    ULONG PreviewKind;
    ULONG PreviewLength;
    UCHAR Preview[AEGISCI_MAX_PREVIEW_BYTES];
} AEGISCI_KERNEL_EVENT;

typedef struct _AEGISCI_EVENT_BATCH {
    ULONG EventCount;
    AEGISCI_KERNEL_EVENT Events[AEGISCI_MAX_EVENT_BATCH];
} AEGISCI_EVENT_BATCH;

typedef struct _AEGISCI_DRIVER_STATS {
    ULONG WatchCount;
    ULONG QueueDepth;
    ULONGLONG EventsDropped;
    ULONGLONG TotalEventsQueued;
} AEGISCI_DRIVER_STATS;

#include <ntifs.h>
#include <ntstrsafe.h>

#include "..\Shared\AegisCommShared.h"

#define AEGISCI_TAG 'ICGA'
#define AEGISCI_EVENT_CAPACITY 512
#define AEGISCI_MAX_COMMUNICATORS 128

extern UCHAR* PsGetProcessImageFileName(PEPROCESS Process);

typedef enum _AEGISCI_DEVICE_KIND {
    AegisCiDeviceKindControl = 1,
    AegisCiDeviceKindFilter = 2,
} AEGISCI_DEVICE_KIND;

typedef struct _AEGISCI_CONTROL_EXTENSION {
    ULONG DeviceKind;
} AEGISCI_CONTROL_EXTENSION;

typedef struct _AEGISCI_FILTER_EXTENSION {
    ULONG DeviceKind;
    PDEVICE_OBJECT Self;
    PDEVICE_OBJECT LowerDevice;
    LIST_ENTRY Link;
    BOOLEAN Attached;
    WCHAR DevicePathBuffer[AEGISCI_MAX_DEVICE_PATH_CHARS];
    WCHAR DriverNameBuffer[AEGISCI_MAX_DRIVER_NAME_CHARS];
    WCHAR ServiceNameBuffer[AEGISCI_MAX_SERVICE_NAME_CHARS];
} AEGISCI_FILTER_EXTENSION;

typedef struct _AEGISCI_IRP_CONTEXT {
    ULONG EventType;
    ULONG IoControlCode;
    ULONG InputLength;
    ULONG OutputLength;
    ULONG DesiredAccess;
    ULONG PreviewKind;
    ULONG PreviewLength;
    UCHAR Preview[AEGISCI_MAX_PREVIEW_BYTES];
    ULONGLONG CorrelationId;
    ULONG ProcessId;
    ULONG ThreadId;
    AEGISCI_FILTER_EXTENSION* Filter;
} AEGISCI_IRP_CONTEXT;

typedef struct _AEGISCI_STATE {
    KSPIN_LOCK EventLock;
    ULONG EventHead;
    ULONG EventTail;
    ULONGLONG Sequence;
    ULONGLONG CorrelationSequence;
    ULONGLONG EventsDropped;
    ULONGLONG TotalEventsQueued;
    FAST_MUTEX WatchLock;
    LIST_ENTRY WatchList;
    ULONG WatchCount;
    FAST_MUTEX CommunicatorLock;
    HANDLE CommunicatorPids[AEGISCI_MAX_COMMUNICATORS];
    ULONG CommunicatorCount;
    BOOLEAN ImageNotifyRegistered;
    BOOLEAN ProcessNotifyRegistered;
    BOOLEAN ThreadNotifyRegistered;
    BOOLEAN RegistryNotifyRegistered;
    BOOLEAN ObNotifyRegistered;
    LARGE_INTEGER RegistryCookie;
    PVOID ObRegistrationHandle;
    AEGISCI_KERNEL_EVENT Events[AEGISCI_EVENT_CAPACITY];
} AEGISCI_STATE;

static AEGISCI_STATE g_AegisCiState;
static UNICODE_STRING g_ControlDeviceName;
static UNICODE_STRING g_ControlDosName;
static PDEVICE_OBJECT g_ControlDevice;

static VOID AegisCiCompleteRequest(PIRP Irp, NTSTATUS Status, ULONG_PTR Information) {
    Irp->IoStatus.Status = Status;
    Irp->IoStatus.Information = Information;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
}

static VOID AegisCiCopyWideString(PWCHAR Destination, SIZE_T DestinationChars, PCWSTR Source) {
    if (Destination == NULL || DestinationChars == 0) {
        return;
    }

    Destination[0] = L'\0';
    if (Source == NULL) {
        return;
    }

    RtlStringCchCopyW(Destination, DestinationChars, Source);
}

static VOID AegisCiCopyUnicodeStringToBuffer(
    PWCHAR Destination,
    SIZE_T DestinationChars,
    PCUNICODE_STRING Source) {
    if (Destination == NULL || DestinationChars == 0) {
        return;
    }

    Destination[0] = L'\0';
    if (Source == NULL || Source->Buffer == NULL || Source->Length == 0) {
        return;
    }

    const SIZE_T copy_chars = min(
        DestinationChars - 1,
        (SIZE_T)(Source->Length / sizeof(WCHAR)));
    RtlCopyMemory(Destination, Source->Buffer, copy_chars * sizeof(WCHAR));
    Destination[copy_chars] = L'\0';
}

static VOID AegisCiFillProcessName(ULONG ProcessId, PWCHAR Destination, SIZE_T DestinationChars) {
    Destination[0] = L'\0';
    if (ProcessId == 0) {
        return;
    }

    PEPROCESS process = NULL;
    if (!NT_SUCCESS(PsLookupProcessByProcessId(ULongToHandle(ProcessId), &process))) {
        return;
    }

    const CHAR* image_name = (const CHAR*)PsGetProcessImageFileName(process);
    ANSI_STRING ansi_name;
    UNICODE_STRING unicode_name;
    RtlInitAnsiString(&ansi_name, image_name);
    unicode_name.Buffer = Destination;
    unicode_name.Length = 0;
    unicode_name.MaximumLength = (USHORT)(DestinationChars * sizeof(WCHAR));
    RtlAnsiStringToUnicodeString(&unicode_name, &ansi_name, FALSE);
    ObDereferenceObject(process);
}

static ULONG AegisCiGetRequestorProcessIdFromIrp(PIRP Irp) {
    PEPROCESS requestor_process;

    if (Irp == NULL) {
        return HandleToULong(PsGetCurrentProcessId());
    }

    requestor_process = IoGetRequestorProcess(Irp);
    if (requestor_process != NULL) {
        return HandleToULong(PsGetProcessId(requestor_process));
    }

    return HandleToULong(PsGetCurrentProcessId());
}

static VOID AegisCiRememberCommunicator(HANDLE ProcessId) {
    ULONG index;

    if (ProcessId == NULL) {
        return;
    }

    ExAcquireFastMutex(&g_AegisCiState.CommunicatorLock);
    for (index = 0; index < g_AegisCiState.CommunicatorCount; ++index) {
        if (g_AegisCiState.CommunicatorPids[index] == ProcessId) {
            ExReleaseFastMutex(&g_AegisCiState.CommunicatorLock);
            return;
        }
    }

    if (g_AegisCiState.CommunicatorCount < AEGISCI_MAX_COMMUNICATORS) {
        g_AegisCiState.CommunicatorPids[g_AegisCiState.CommunicatorCount++] = ProcessId;
    }
    else {
        for (index = 1; index < g_AegisCiState.CommunicatorCount; ++index) {
            g_AegisCiState.CommunicatorPids[index - 1] = g_AegisCiState.CommunicatorPids[index];
        }
        g_AegisCiState.CommunicatorPids[g_AegisCiState.CommunicatorCount - 1] = ProcessId;
    }
    ExReleaseFastMutex(&g_AegisCiState.CommunicatorLock);
}

static BOOLEAN AegisCiIsCommunicator(HANDLE ProcessId) {
    ULONG index;
    BOOLEAN found = FALSE;

    if (ProcessId == NULL) {
        return FALSE;
    }

    ExAcquireFastMutex(&g_AegisCiState.CommunicatorLock);
    for (index = 0; index < g_AegisCiState.CommunicatorCount; ++index) {
        if (g_AegisCiState.CommunicatorPids[index] == ProcessId) {
            found = TRUE;
            break;
        }
    }
    ExReleaseFastMutex(&g_AegisCiState.CommunicatorLock);
    return found;
}

static VOID AegisCiCapturePreview(PUCHAR Destination, PULONG CapturedLength, PVOID Buffer, SIZE_T Length) {
    ULONG preview_length = 0;
    if (Destination == NULL || CapturedLength == NULL) {
        return;
    }

    *CapturedLength = 0;
    if (Buffer == NULL || Length == 0) {
        return;
    }

    preview_length = (ULONG)min((SIZE_T)AEGISCI_MAX_PREVIEW_BYTES, Length);
    __try {
        RtlCopyMemory(Destination, Buffer, preview_length);
        *CapturedLength = preview_length;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        *CapturedLength = 0;
    }
}

static VOID AegisCiQueueEvent(
    ULONG EventType,
    ULONG ProcessId,
    ULONG ThreadId,
    PCWSTR DriverName,
    PCWSTR ServiceName,
    PCWSTR DevicePath,
    PCWSTR Detail,
    ULONG Status,
    ULONG MajorFunction,
    ULONG IoControlCode,
    ULONG InputLength,
    ULONG OutputLength,
    ULONG DesiredAccess,
    ULONG PreviewKind,
    const UCHAR* Preview,
    ULONG PreviewLength,
    ULONGLONG CorrelationId) {
    KIRQL old_irql;
    AEGISCI_KERNEL_EVENT* event;
    ULONG next;

    KeAcquireSpinLock(&g_AegisCiState.EventLock, &old_irql);

    next = (g_AegisCiState.EventHead + 1) % AEGISCI_EVENT_CAPACITY;
    if (next == g_AegisCiState.EventTail) {
        g_AegisCiState.EventTail = (g_AegisCiState.EventTail + 1) % AEGISCI_EVENT_CAPACITY;
        g_AegisCiState.EventsDropped++;
    }

    event = &g_AegisCiState.Events[g_AegisCiState.EventHead];
    RtlZeroMemory(event, sizeof(*event));

    event->Sequence = ++g_AegisCiState.Sequence;
    KeQuerySystemTimePrecise(&event->Timestamp);
    event->Type = EventType;
    event->ProcessId = ProcessId;
    event->ThreadId = ThreadId;
    event->Status = Status;
    event->MajorFunction = MajorFunction;
    event->IoControlCode = IoControlCode;
    event->InputLength = InputLength;
    event->OutputLength = OutputLength;
    event->DesiredAccess = DesiredAccess;
    event->CorrelationId = CorrelationId;
    event->PreviewKind = PreviewKind;
    event->PreviewLength = min(PreviewLength, (ULONG)AEGISCI_MAX_PREVIEW_BYTES);
    if (event->PreviewLength > 0 && Preview != NULL) {
        RtlCopyMemory(event->Preview, Preview, event->PreviewLength);
    }

    AegisCiCopyWideString(event->DriverName, ARRAYSIZE(event->DriverName), DriverName);
    AegisCiCopyWideString(event->ServiceName, ARRAYSIZE(event->ServiceName), ServiceName);
    AegisCiCopyWideString(event->DevicePath, ARRAYSIZE(event->DevicePath), DevicePath);
    AegisCiCopyWideString(event->Detail, ARRAYSIZE(event->Detail), Detail);
    AegisCiFillProcessName(ProcessId, event->ProcessName, ARRAYSIZE(event->ProcessName));

    g_AegisCiState.EventHead = next;
    g_AegisCiState.TotalEventsQueued++;
    KeReleaseSpinLock(&g_AegisCiState.EventLock, old_irql);
}

static NTSTATUS AegisCiDetachOneFilter(AEGISCI_FILTER_EXTENSION* Extension) {
    if (Extension == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    if (Extension->Attached && Extension->LowerDevice != NULL) {
        IoDetachDevice(Extension->LowerDevice);
        Extension->Attached = FALSE;
        Extension->LowerDevice = NULL;
    }

    if (Extension->Self != NULL) {
        IoDeleteDevice(Extension->Self);
    }

    return STATUS_SUCCESS;
}

static VOID AegisCiDetachAllFilters(VOID) {
    PLIST_ENTRY entry;

    ExAcquireFastMutex(&g_AegisCiState.WatchLock);
    while (!IsListEmpty(&g_AegisCiState.WatchList)) {
        entry = RemoveHeadList(&g_AegisCiState.WatchList);
        g_AegisCiState.WatchCount--;
        ExReleaseFastMutex(&g_AegisCiState.WatchLock);
        AegisCiDetachOneFilter(CONTAINING_RECORD(entry, AEGISCI_FILTER_EXTENSION, Link));
        ExAcquireFastMutex(&g_AegisCiState.WatchLock);
    }
    ExReleaseFastMutex(&g_AegisCiState.WatchLock);
}

static BOOLEAN AegisCiBuildPreviewFromIrp(
    PIRP Irp,
    PIO_STACK_LOCATION Stack,
    ULONG EventType,
    PUCHAR Preview,
    PULONG PreviewLength,
    PULONG PreviewKind) {
    PVOID buffer = NULL;
    SIZE_T length = 0;

    *PreviewLength = 0;
    *PreviewKind = AegisCiPreviewNone;

    switch (EventType) {
    case AegisCiEventIrpDeviceControl:
        if (Stack->Parameters.DeviceIoControl.InputBufferLength > 0 &&
            Irp->AssociatedIrp.SystemBuffer != NULL) {
            buffer = Irp->AssociatedIrp.SystemBuffer;
            length = Stack->Parameters.DeviceIoControl.InputBufferLength;
            *PreviewKind = AegisCiPreviewInput;
        }
        break;
    case AegisCiEventIrpWrite:
        if (Irp->AssociatedIrp.SystemBuffer != NULL) {
            buffer = Irp->AssociatedIrp.SystemBuffer;
            length = Stack->Parameters.Write.Length;
            *PreviewKind = AegisCiPreviewWrite;
        }
        else if (Irp->MdlAddress != NULL) {
            buffer = MmGetSystemAddressForMdlSafe(Irp->MdlAddress, NormalPagePriority | MdlMappingNoExecute);
            length = Stack->Parameters.Write.Length;
            *PreviewKind = AegisCiPreviewWrite;
        }
        break;
    default:
        break;
    }

    if (buffer == NULL || length == 0) {
        return FALSE;
    }

    AegisCiCapturePreview(Preview, PreviewLength, buffer, length);
    return *PreviewLength > 0;
}

static VOID AegisCiCaptureReadPreview(
    PIRP Irp,
    PIO_STACK_LOCATION Stack,
    PUCHAR Preview,
    PULONG PreviewLength,
    PULONG PreviewKind) {
    PVOID buffer = NULL;
    SIZE_T length = 0;

    *PreviewLength = 0;
    *PreviewKind = AegisCiPreviewNone;

    if (!NT_SUCCESS(Irp->IoStatus.Status)) {
        return;
    }

    if (Irp->AssociatedIrp.SystemBuffer != NULL) {
        buffer = Irp->AssociatedIrp.SystemBuffer;
        length = (SIZE_T)Irp->IoStatus.Information;
    }
    else if (Irp->MdlAddress != NULL) {
        buffer = MmGetSystemAddressForMdlSafe(Irp->MdlAddress, NormalPagePriority | MdlMappingNoExecute);
        length = (SIZE_T)Irp->IoStatus.Information;
    }

    if (buffer == NULL || length == 0) {
        return;
    }

    *PreviewKind = (Stack->MajorFunction == IRP_MJ_READ) ? AegisCiPreviewRead : AegisCiPreviewOutput;
    AegisCiCapturePreview(Preview, PreviewLength, buffer, length);
}

static NTSTATUS AegisCiCompletionRoutine(
    PDEVICE_OBJECT DeviceObject,
    PIRP Irp,
    PVOID Context) {
    AEGISCI_IRP_CONTEXT* irp_context = (AEGISCI_IRP_CONTEXT*)Context;
    PIO_STACK_LOCATION stack;
    ULONG preview_length = irp_context->PreviewLength;
    ULONG preview_kind = irp_context->PreviewKind;
    UCHAR preview[AEGISCI_MAX_PREVIEW_BYTES];

    UNREFERENCED_PARAMETER(DeviceObject);

    RtlZeroMemory(preview, sizeof(preview));
    if (preview_length > 0) {
        RtlCopyMemory(preview, irp_context->Preview, preview_length);
    }

    if (irp_context->EventType == AegisCiEventIrpRead ||
        (irp_context->EventType == AegisCiEventIrpDeviceControl && preview_length == 0)) {
        stack = IoGetCurrentIrpStackLocation(Irp);
        AegisCiCaptureReadPreview(Irp, stack, preview, &preview_length, &preview_kind);
    }

    AegisCiQueueEvent(
        irp_context->EventType,
        irp_context->ProcessId,
        irp_context->ThreadId,
        irp_context->Filter->DriverNameBuffer,
        irp_context->Filter->ServiceNameBuffer,
        irp_context->Filter->DevicePathBuffer,
        L"IRP observed by monitor filter",
        (ULONG)Irp->IoStatus.Status,
        IoGetCurrentIrpStackLocation(Irp)->MajorFunction,
        irp_context->IoControlCode,
        irp_context->InputLength,
        irp_context->EventType == AegisCiEventIrpRead ? (ULONG)Irp->IoStatus.Information : irp_context->OutputLength,
        irp_context->DesiredAccess,
        preview_kind,
        preview,
        preview_length,
        irp_context->CorrelationId);

    ExFreePoolWithTag(irp_context, AEGISCI_TAG);
    return STATUS_CONTINUE_COMPLETION;
}

static ULONG AegisCiEventTypeFromMajor(UCHAR MajorFunction) {
    switch (MajorFunction) {
    case IRP_MJ_CREATE: return AegisCiEventIrpCreate;
    case IRP_MJ_CLOSE: return AegisCiEventIrpClose;
    case IRP_MJ_DEVICE_CONTROL: return AegisCiEventIrpDeviceControl;
    case IRP_MJ_READ: return AegisCiEventIrpRead;
    case IRP_MJ_WRITE: return AegisCiEventIrpWrite;
    default: return AegisCiEventNone;
    }
}

// Passive filter dispatch path: forwards the original IRP unchanged and only records metadata.
static NTSTATUS AegisCiDispatchFilter(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    AEGISCI_FILTER_EXTENSION* extension = (AEGISCI_FILTER_EXTENSION*)DeviceObject->DeviceExtension;
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    ULONG event_type = AegisCiEventTypeFromMajor(stack->MajorFunction);
    AEGISCI_IRP_CONTEXT* context = NULL;
    ULONG process_id = AegisCiGetRequestorProcessIdFromIrp(Irp);
    ULONG thread_id = HandleToULong(PsGetCurrentThreadId());

    if (process_id != 0) {
        AegisCiRememberCommunicator(ULongToHandle(process_id));
    }

    IoCopyCurrentIrpStackLocationToNext(Irp);

    if (event_type == AegisCiEventIrpClose) {
        AegisCiQueueEvent(
            event_type,
            process_id,
            thread_id,
            extension->DriverNameBuffer,
            extension->ServiceNameBuffer,
            extension->DevicePathBuffer,
            L"IRP_MJ_CLOSE observed",
            STATUS_SUCCESS,
            stack->MajorFunction,
            0,
            0,
            0,
            0,
            AegisCiPreviewNone,
            NULL,
            0,
            0);
        return IoCallDriver(extension->LowerDevice, Irp);
    }

    if (event_type != AegisCiEventNone) {
        context = (AEGISCI_IRP_CONTEXT*)ExAllocatePool2(
            POOL_FLAG_NON_PAGED,
            sizeof(AEGISCI_IRP_CONTEXT),
            AEGISCI_TAG);
    }

    if (context != NULL) {
        RtlZeroMemory(context, sizeof(*context));
        context->EventType = event_type;
        context->IoControlCode = stack->Parameters.DeviceIoControl.IoControlCode;
        context->InputLength = stack->Parameters.DeviceIoControl.InputBufferLength;
        context->OutputLength = stack->Parameters.DeviceIoControl.OutputBufferLength;
        context->DesiredAccess = stack->MajorFunction == IRP_MJ_CREATE &&
            stack->Parameters.Create.SecurityContext != NULL
            ? stack->Parameters.Create.SecurityContext->DesiredAccess
            : 0;
        context->CorrelationId = ++g_AegisCiState.CorrelationSequence;
        context->ProcessId = process_id;
        context->ThreadId = thread_id;
        context->Filter = extension;

        if (stack->MajorFunction == IRP_MJ_WRITE) {
            context->InputLength = stack->Parameters.Write.Length;
        }
        else if (stack->MajorFunction == IRP_MJ_READ) {
            context->OutputLength = stack->Parameters.Read.Length;
        }

        AegisCiBuildPreviewFromIrp(
            Irp,
            stack,
            event_type,
            context->Preview,
            &context->PreviewLength,
            &context->PreviewKind);

        IoSetCompletionRoutine(
            Irp,
            AegisCiCompletionRoutine,
            context,
            TRUE,
            TRUE,
            TRUE);
    }
    else if (event_type == AegisCiEventIrpCreate) {
        AegisCiQueueEvent(
            event_type,
            process_id,
            thread_id,
            extension->DriverNameBuffer,
            extension->ServiceNameBuffer,
            extension->DevicePathBuffer,
            L"IRP_MJ_CREATE observed without completion context",
            STATUS_SUCCESS,
            stack->MajorFunction,
            0,
            0,
            0,
            stack->Parameters.Create.SecurityContext != NULL
                ? stack->Parameters.Create.SecurityContext->DesiredAccess
                : 0,
            AegisCiPreviewNone,
            NULL,
            0,
            0);
    }

    return IoCallDriver(extension->LowerDevice, Irp);
}

static AEGISCI_FILTER_EXTENSION* AegisCiFindWatchByPath(PCWSTR DevicePath) {
    PLIST_ENTRY entry;
    AEGISCI_FILTER_EXTENSION* extension = NULL;

    ExAcquireFastMutex(&g_AegisCiState.WatchLock);
    for (entry = g_AegisCiState.WatchList.Flink;
        entry != &g_AegisCiState.WatchList;
        entry = entry->Flink) {
        extension = CONTAINING_RECORD(entry, AEGISCI_FILTER_EXTENSION, Link);
        if (_wcsicmp(extension->DevicePathBuffer, DevicePath) == 0) {
            ExReleaseFastMutex(&g_AegisCiState.WatchLock);
            return extension;
        }
    }
    ExReleaseFastMutex(&g_AegisCiState.WatchLock);
    return NULL;
}

static NTSTATUS AegisCiAttachWatch(const AEGISCI_WATCH_REQUEST* Request) {
    UNICODE_STRING device_path;
    PFILE_OBJECT file_object = NULL;
    PDEVICE_OBJECT target_device = NULL;
    PDEVICE_OBJECT filter_device = NULL;
    AEGISCI_FILTER_EXTENSION* extension = NULL;
    NTSTATUS status;

    if (Request == NULL || Request->DevicePath[0] == L'\0') {
        return STATUS_INVALID_PARAMETER;
    }

    if (AegisCiFindWatchByPath(Request->DevicePath) != NULL) {
        return STATUS_OBJECT_NAME_COLLISION;
    }

    RtlInitUnicodeString(&device_path, Request->DevicePath);
    status = IoGetDeviceObjectPointer(
        &device_path,
        FILE_READ_ATTRIBUTES,
        &file_object,
        &target_device);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = IoCreateDevice(
        g_ControlDevice->DriverObject,
        sizeof(AEGISCI_FILTER_EXTENSION),
        NULL,
        target_device->DeviceType,
        target_device->Characteristics,
        FALSE,
        &filter_device);
    if (!NT_SUCCESS(status)) {
        ObDereferenceObject(file_object);
        return status;
    }

    extension = (AEGISCI_FILTER_EXTENSION*)filter_device->DeviceExtension;
    RtlZeroMemory(extension, sizeof(*extension));
    extension->DeviceKind = AegisCiDeviceKindFilter;
    extension->Self = filter_device;
    AegisCiCopyWideString(extension->DevicePathBuffer, ARRAYSIZE(extension->DevicePathBuffer), Request->DevicePath);
    AegisCiCopyWideString(extension->DriverNameBuffer, ARRAYSIZE(extension->DriverNameBuffer), Request->DriverName);
    AegisCiCopyWideString(extension->ServiceNameBuffer, ARRAYSIZE(extension->ServiceNameBuffer), Request->ServiceName);

    status = IoAttachDeviceToDeviceStackSafe(filter_device, target_device, &extension->LowerDevice);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(filter_device);
        ObDereferenceObject(file_object);
        return status;
    }

    extension->Attached = TRUE;
    filter_device->Flags |= DO_POWER_PAGABLE;
    filter_device->Flags &= ~DO_DEVICE_INITIALIZING;

    ExAcquireFastMutex(&g_AegisCiState.WatchLock);
    InsertTailList(&g_AegisCiState.WatchList, &extension->Link);
    g_AegisCiState.WatchCount++;
    ExReleaseFastMutex(&g_AegisCiState.WatchLock);

    AegisCiQueueEvent(
        AegisCiEventWatchAttached,
        0,
        0,
        extension->DriverNameBuffer,
        extension->ServiceNameBuffer,
        extension->DevicePathBuffer,
        L"Transparent monitor attached to target device stack",
        STATUS_SUCCESS,
        IRP_MJ_CREATE,
        0,
        0,
        0,
        0,
        AegisCiPreviewNone,
        NULL,
        0,
        0);

    ObDereferenceObject(file_object);
    return STATUS_SUCCESS;
}

static NTSTATUS AegisCiHandleControlDevice(PIRP Irp) {
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    PVOID buffer = Irp->AssociatedIrp.SystemBuffer;
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG_PTR information = 0;

    switch (stack->Parameters.DeviceIoControl.IoControlCode) {
    case IOCTL_AEGISCI_ADD_WATCH:
        if (stack->Parameters.DeviceIoControl.InputBufferLength < sizeof(AEGISCI_WATCH_REQUEST)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        status = AegisCiAttachWatch((const AEGISCI_WATCH_REQUEST*)buffer);
        break;

    case IOCTL_AEGISCI_CLEAR_WATCHES:
        AegisCiDetachAllFilters();
        status = STATUS_SUCCESS;
        break;

    case IOCTL_AEGISCI_POP_EVENTS:
        if (stack->Parameters.DeviceIoControl.OutputBufferLength < sizeof(AEGISCI_EVENT_BATCH)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        else {
            KIRQL old_irql;
            AEGISCI_EVENT_BATCH* batch = (AEGISCI_EVENT_BATCH*)buffer;
            RtlZeroMemory(batch, sizeof(*batch));

            KeAcquireSpinLock(&g_AegisCiState.EventLock, &old_irql);
            while (g_AegisCiState.EventTail != g_AegisCiState.EventHead &&
                batch->EventCount < AEGISCI_MAX_EVENT_BATCH) {
                batch->Events[batch->EventCount] = g_AegisCiState.Events[g_AegisCiState.EventTail];
                batch->EventCount++;
                g_AegisCiState.EventTail = (g_AegisCiState.EventTail + 1) % AEGISCI_EVENT_CAPACITY;
            }
            KeReleaseSpinLock(&g_AegisCiState.EventLock, old_irql);

            status = STATUS_SUCCESS;
            information = sizeof(AEGISCI_EVENT_BATCH);
        }
        break;

    case IOCTL_AEGISCI_QUERY_STATS:
        if (stack->Parameters.DeviceIoControl.OutputBufferLength < sizeof(AEGISCI_DRIVER_STATS)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        else {
            KIRQL old_irql;
            AEGISCI_DRIVER_STATS* stats = (AEGISCI_DRIVER_STATS*)buffer;
            RtlZeroMemory(stats, sizeof(*stats));
            stats->WatchCount = g_AegisCiState.WatchCount;
            KeAcquireSpinLock(&g_AegisCiState.EventLock, &old_irql);
            if (g_AegisCiState.EventHead >= g_AegisCiState.EventTail) {
                stats->QueueDepth = g_AegisCiState.EventHead - g_AegisCiState.EventTail;
            }
            else {
                stats->QueueDepth = AEGISCI_EVENT_CAPACITY - g_AegisCiState.EventTail + g_AegisCiState.EventHead;
            }
            stats->EventsDropped = g_AegisCiState.EventsDropped;
            stats->TotalEventsQueued = g_AegisCiState.TotalEventsQueued;
            KeReleaseSpinLock(&g_AegisCiState.EventLock, old_irql);
            status = STATUS_SUCCESS;
            information = sizeof(AEGISCI_DRIVER_STATS);
        }
        break;

    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    AegisCiCompleteRequest(Irp, status, information);
    return status;
}

static NTSTATUS AegisCiCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    UNREFERENCED_PARAMETER(DeviceObject);
    AegisCiCompleteRequest(Irp, STATUS_SUCCESS, 0);
    return STATUS_SUCCESS;
}

static NTSTATUS AegisCiDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    AEGISCI_CONTROL_EXTENSION* control = (AEGISCI_CONTROL_EXTENSION*)DeviceObject->DeviceExtension;
    if (control->DeviceKind == AegisCiDeviceKindControl) {
        return AegisCiHandleControlDevice(Irp);
    }
    return AegisCiDispatchFilter(DeviceObject, Irp);
}

static NTSTATUS AegisCiPassThrough(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    AEGISCI_CONTROL_EXTENSION* control = (AEGISCI_CONTROL_EXTENSION*)DeviceObject->DeviceExtension;
    if (control->DeviceKind == AegisCiDeviceKindFilter) {
        return AegisCiDispatchFilter(DeviceObject, Irp);
    }

    AegisCiCompleteRequest(Irp, STATUS_SUCCESS, 0);
    return STATUS_SUCCESS;
}

static VOID AegisCiImageLoadNotify(
    PUNICODE_STRING FullImageName,
    HANDLE ProcessId,
    PIMAGE_INFO ImageInfo) {
    if (ImageInfo == NULL || !ImageInfo->SystemModeImage) {
        return;
    }

    AegisCiQueueEvent(
        AegisCiEventDriverImageLoad,
        HandleToULong(ProcessId),
        0,
        L"",
        L"",
        L"",
        FullImageName != NULL && FullImageName->Buffer != NULL
            ? FullImageName->Buffer
            : L"Kernel image load observed",
        STATUS_SUCCESS,
        0,
        0,
        0,
        (ULONG)ImageInfo->ImageSize,
        0,
        AegisCiPreviewNone,
        NULL,
        0,
        0);
}

static VOID AegisCiThreadNotify(HANDLE ProcessId, HANDLE ThreadId, BOOLEAN Create) {
    if (!Create || !AegisCiIsCommunicator(ProcessId)) {
        return;
    }

    AegisCiQueueEvent(
        AegisCiEventThreadCreate,
        HandleToULong(ProcessId),
        HandleToULong(ThreadId),
        L"",
        L"",
        L"",
        L"Thread created inside a process that has communicated with a watched device",
        STATUS_SUCCESS,
        0,
        0,
        0,
        0,
        0,
        AegisCiPreviewNone,
        NULL,
        0,
        0);
}

static VOID AegisCiProcessNotifyEx(PEPROCESS Process, HANDLE ProcessId, PPS_CREATE_NOTIFY_INFO CreateInfo) {
    UNREFERENCED_PARAMETER(Process);

    if (CreateInfo != NULL) {
        AegisCiQueueEvent(
            AegisCiEventProcessCreate,
            HandleToULong(ProcessId),
            0,
            L"",
            L"",
            L"",
            CreateInfo->ImageFileName != NULL && CreateInfo->ImageFileName->Buffer != NULL
                ? CreateInfo->ImageFileName->Buffer
                : L"Process create observed",
            STATUS_SUCCESS,
            0,
            0,
            0,
            0,
            0,
            AegisCiPreviewNone,
            NULL,
            0,
            0);
    }
    else if (AegisCiIsCommunicator(ProcessId)) {
        AegisCiQueueEvent(
            AegisCiEventProcessExit,
            HandleToULong(ProcessId),
            0,
            L"",
            L"",
            L"",
            L"Tracked communicator process exited",
            STATUS_SUCCESS,
            0,
            0,
            0,
            0,
            0,
            AegisCiPreviewNone,
            NULL,
            0,
            0);
    }
}

static OB_PREOP_CALLBACK_STATUS AegisCiPreOperationCallback(
    PVOID RegistrationContext,
    POB_PRE_OPERATION_INFORMATION OperationInformation) {
    HANDLE target_process_id = NULL;
    HANDLE current_process_id = PsGetCurrentProcessId();
    ULONG desired_access = 0;
    WCHAR detail[AEGISCI_MAX_DETAIL_CHARS];

    UNREFERENCED_PARAMETER(RegistrationContext);

    // Object callbacks provide handle-create/duplicate visibility for processes that are
    // already interacting with watched devices, without blocking or modifying access.
    if (OperationInformation->ObjectType == *PsProcessType) {
        target_process_id = PsGetProcessId((PEPROCESS)OperationInformation->Object);
    }
    else if (OperationInformation->ObjectType == *PsThreadType) {
        target_process_id = PsGetThreadProcessId((PETHREAD)OperationInformation->Object);
    }

    if (!AegisCiIsCommunicator(target_process_id)) {
        return OB_PREOP_SUCCESS;
    }

    if (OperationInformation->Operation == OB_OPERATION_HANDLE_CREATE) {
        desired_access = OperationInformation->Parameters->CreateHandleInformation.DesiredAccess;
        RtlStringCchPrintfW(
            detail,
            ARRAYSIZE(detail),
            L"Handle create targeting communicator process %lu",
            HandleToULong(target_process_id));
    }
    else {
        desired_access = OperationInformation->Parameters->DuplicateHandleInformation.DesiredAccess;
        RtlStringCchPrintfW(
            detail,
            ARRAYSIZE(detail),
            L"Handle duplicate targeting communicator process %lu",
            HandleToULong(target_process_id));
    }

    AegisCiQueueEvent(
        AegisCiEventProcessHandleAccess,
        HandleToULong(current_process_id),
        HandleToULong(PsGetCurrentThreadId()),
        L"",
        L"",
        L"",
        detail,
        STATUS_SUCCESS,
        0,
        0,
        0,
        0,
        desired_access,
        AegisCiPreviewNone,
        NULL,
        0,
        0);

    return OB_PREOP_SUCCESS;
}

static NTSTATUS AegisCiRegistryCallback(
    PVOID CallbackContext,
    PVOID Argument1,
    PVOID Argument2) {
    REG_NOTIFY_CLASS notify_class = (REG_NOTIFY_CLASS)(ULONG_PTR)Argument1;
    PVOID key_object = NULL;
    PCUNICODE_STRING complete_name = NULL;
    PUNICODE_STRING object_name = NULL;
    WCHAR detail[AEGISCI_MAX_DETAIL_CHARS];
    BOOLEAN should_log = FALSE;

    UNREFERENCED_PARAMETER(CallbackContext);

    // Registry observation is limited to service-related paths so driver persistence changes
    // can be correlated with subsequent device and IRP activity.
    switch (notify_class) {
    case RegNtPostCreateKeyEx:
    case RegNtPostOpenKeyEx:
        key_object = ((PREG_POST_OPERATION_INFORMATION)Argument2)->Object;
        break;
    case RegNtPreSetValueKey:
        key_object = ((PREG_SET_VALUE_KEY_INFORMATION)Argument2)->Object;
        break;
    case RegNtPreDeleteKey:
        key_object = ((PREG_DELETE_KEY_INFORMATION)Argument2)->Object;
        break;
    case RegNtPreCreateKeyEx:
        complete_name = ((PREG_CREATE_KEY_INFORMATION)Argument2)->CompleteName;
        break;
    default:
        break;
    }

    if (complete_name != NULL && complete_name->Buffer != NULL) {
        should_log = wcsstr(complete_name->Buffer, L"\\Services\\") != NULL;
        if (should_log) {
            AegisCiQueueEvent(
                AegisCiEventRegistryServiceChange,
                HandleToULong(PsGetCurrentProcessId()),
                HandleToULong(PsGetCurrentThreadId()),
                L"",
                L"",
                L"",
                complete_name->Buffer,
                STATUS_SUCCESS,
                0,
                0,
                0,
                0,
                0,
                AegisCiPreviewNone,
                NULL,
                0,
                0);
        }
        return STATUS_SUCCESS;
    }

    if (key_object != NULL &&
        NT_SUCCESS(CmCallbackGetKeyObjectIDEx(
            &g_AegisCiState.RegistryCookie,
            key_object,
            NULL,
            &object_name,
            0))) {
        should_log = object_name != NULL &&
            object_name->Buffer != NULL &&
            wcsstr(object_name->Buffer, L"\\Services\\") != NULL;
        if (should_log) {
            RtlStringCchPrintfW(
                detail,
                ARRAYSIZE(detail),
                L"Registry service operation class %u on %wZ",
                (ULONG)notify_class,
                object_name);
            AegisCiQueueEvent(
                AegisCiEventRegistryServiceChange,
                HandleToULong(PsGetCurrentProcessId()),
                HandleToULong(PsGetCurrentThreadId()),
                L"",
                L"",
                L"",
                detail,
                STATUS_SUCCESS,
                0,
                0,
                0,
                0,
                0,
                AegisCiPreviewNone,
                NULL,
                0,
                0);
        }
        CmCallbackReleaseKeyObjectIDEx(object_name);
    }

    return STATUS_SUCCESS;
}

static VOID AegisCiUnload(PDRIVER_OBJECT DriverObject) {
    if (g_AegisCiState.ObNotifyRegistered && g_AegisCiState.ObRegistrationHandle != NULL) {
        ObUnRegisterCallbacks(g_AegisCiState.ObRegistrationHandle);
    }
    if (g_AegisCiState.RegistryNotifyRegistered) {
        CmUnRegisterCallback(g_AegisCiState.RegistryCookie);
    }
    if (g_AegisCiState.ProcessNotifyRegistered) {
        PsSetCreateProcessNotifyRoutineEx(AegisCiProcessNotifyEx, TRUE);
    }
    if (g_AegisCiState.ThreadNotifyRegistered) {
        PsRemoveCreateThreadNotifyRoutine(AegisCiThreadNotify);
    }
    if (g_AegisCiState.ImageNotifyRegistered) {
        PsRemoveLoadImageNotifyRoutine(AegisCiImageLoadNotify);
    }

    AegisCiDetachAllFilters();

    IoDeleteSymbolicLink(&g_ControlDosName);
    if (DriverObject->DeviceObject != NULL) {
        IoDeleteDevice(DriverObject->DeviceObject);
    }
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
    NTSTATUS status;
    ULONG index;
    PDEVICE_OBJECT device_object = NULL;
    AEGISCI_CONTROL_EXTENSION* control_extension;
    OB_CALLBACK_REGISTRATION ob_registration;
    OB_OPERATION_REGISTRATION operations[2];
    UNICODE_STRING altitude;

    UNREFERENCED_PARAMETER(RegistryPath);

    RtlZeroMemory(&g_AegisCiState, sizeof(g_AegisCiState));
    KeInitializeSpinLock(&g_AegisCiState.EventLock);
    ExInitializeFastMutex(&g_AegisCiState.WatchLock);
    ExInitializeFastMutex(&g_AegisCiState.CommunicatorLock);
    InitializeListHead(&g_AegisCiState.WatchList);

    RtlInitUnicodeString(&g_ControlDeviceName, AEGISCI_NT_DEVICE_NAME);
    RtlInitUnicodeString(&g_ControlDosName, AEGISCI_DOS_DEVICE_NAME);

    status = IoCreateDevice(
        DriverObject,
        sizeof(AEGISCI_CONTROL_EXTENSION),
        &g_ControlDeviceName,
        FILE_DEVICE_UNKNOWN,
        0,
        FALSE,
        &device_object);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    g_ControlDevice = device_object;
    control_extension = (AEGISCI_CONTROL_EXTENSION*)device_object->DeviceExtension;
    RtlZeroMemory(control_extension, sizeof(*control_extension));
    control_extension->DeviceKind = AegisCiDeviceKindControl;

    status = IoCreateSymbolicLink(&g_ControlDosName, &g_ControlDeviceName);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(device_object);
        return status;
    }

    for (index = 0; index <= IRP_MJ_MAXIMUM_FUNCTION; ++index) {
        DriverObject->MajorFunction[index] = AegisCiPassThrough;
    }

    DriverObject->MajorFunction[IRP_MJ_CREATE] = AegisCiCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = AegisCiCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = AegisCiDeviceControl;
    DriverObject->MajorFunction[IRP_MJ_READ] = AegisCiPassThrough;
    DriverObject->MajorFunction[IRP_MJ_WRITE] = AegisCiPassThrough;
    DriverObject->DriverUnload = AegisCiUnload;
    device_object->Flags |= DO_BUFFERED_IO;
    device_object->Flags &= ~DO_DEVICE_INITIALIZING;

    // Register passive kernel callbacks that feed the timeline with image, process, thread,
    // registry, and handle-access context. None of these callbacks alter target behavior.
    status = PsSetLoadImageNotifyRoutine(AegisCiImageLoadNotify);
    if (NT_SUCCESS(status)) {
        g_AegisCiState.ImageNotifyRegistered = TRUE;
    }

    status = PsSetCreateThreadNotifyRoutine(AegisCiThreadNotify);
    if (NT_SUCCESS(status)) {
        g_AegisCiState.ThreadNotifyRegistered = TRUE;
    }

    status = PsSetCreateProcessNotifyRoutineEx(AegisCiProcessNotifyEx, FALSE);
    if (NT_SUCCESS(status)) {
        g_AegisCiState.ProcessNotifyRegistered = TRUE;
    }

    RtlInitUnicodeString(&altitude, L"385209");
    status = CmRegisterCallbackEx(
        AegisCiRegistryCallback,
        &altitude,
        DriverObject,
        NULL,
        &g_AegisCiState.RegistryCookie,
        NULL);
    if (NT_SUCCESS(status)) {
        g_AegisCiState.RegistryNotifyRegistered = TRUE;
    }

    RtlZeroMemory(&operations, sizeof(operations));
    operations[0].ObjectType = PsProcessType;
    operations[0].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    operations[0].PreOperation = AegisCiPreOperationCallback;
    operations[1].ObjectType = PsThreadType;
    operations[1].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    operations[1].PreOperation = AegisCiPreOperationCallback;

    RtlInitUnicodeString(&altitude, L"385210");
    RtlZeroMemory(&ob_registration, sizeof(ob_registration));
    ob_registration.Version = OB_FLT_REGISTRATION_VERSION;
    ob_registration.OperationRegistrationCount = ARRAYSIZE(operations);
    ob_registration.Altitude = altitude;
    ob_registration.OperationRegistration = operations;

    status = ObRegisterCallbacks(&ob_registration, &g_AegisCiState.ObRegistrationHandle);
    if (NT_SUCCESS(status)) {
        g_AegisCiState.ObNotifyRegistered = TRUE;
    }

    return STATUS_SUCCESS;
}

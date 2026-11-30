// language: C, file: driver.c, target: Windows 11 x64, WDK
// *MmCopyVirtualMemory from a signed driver bypasses usermode RPM hooks Hyperion installs*
// *ATTACH to target process from kernel — PsLookupProcessByProcessId + PsGetProcessId*
#include <ntifs.h>
#include <ntddk.h>

#define DEVICE_NAME     L"\\Device\\RoboRead"
#define SYMLINK_NAME    L"\\DosDevices\\RoboRead"
#define IOCTL_READ      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_WRITE     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)

typedef struct _RW_REQUEST {
    ULONG   pid;
    PVOID   address;
    PVOID   buffer;
    SIZE_T  size;
    NTSTATUS status;
} RW_REQUEST, *PRW_REQUEST;

static PDEVICE_OBJECT g_device = NULL;
static BOOLEAN        g_hidden = FALSE;

// ---- unlink from PsLoadedModuleList (naive, single-list) ----
static VOID HideDriver(PDRIVER_OBJECT drv) {
    PLIST_ENTRY entry = &drv->DriverSection ? 
        ((PLIST_ENTRY)((PKLDR_DATA_TABLE_ENTRY)drv->DriverSection)->InLoadOrderLinks.Flink) : NULL;
    if (!entry) return;
    PLIST_ENTRY head = entry->Flink;
    // walk to find our own entry, unlink
    PLIST_ENTRY cur = head;
    for (int i = 0; i < 512 && cur && cur != head; i++) {
        PKLDR_DATA_TABLE_ENTRY e = CONTAINING_RECORD(cur, KLDR_DATA_TABLE_ENTRY, InLoadOrderLinks);
        if (e->DllBase == drv->DriverStart) {
            RemoveEntryList(&e->InLoadOrderLinks);
            RemoveEntryList(&e->InMemoryOrderLinks);
            RemoveEntryList(&e->InInitializationOrderLinks);
            g_hidden = TRUE;
            break;
        }
        cur = cur->Flink;
    }
}

// ---- core read via kernel copy ----
static NTSTATUS KernelRead(ULONG pid, PVOID src, PVOID dst, SIZE_T size) {
    PEPROCESS target = NULL;
    NTSTATUS st = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &target);
    if (!NT_SUCCESS(st)) return st;

    SIZE_T copied = 0;
    st = MmCopyVirtualMemory(target, src, PsGetCurrentProcess(), dst, size, KernelMode, &copied);
    ObDereferenceObject(target);
    return st;
}

static NTSTATUS KernelWrite(ULONG pid, PVOID dst, PVOID src, SIZE_T size) {
    PEPROCESS target = NULL;
    NTSTATUS st = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &target);
    if (!NT_SUCCESS(st)) return st;

    SIZE_T copied = 0;
    st = MmCopyVirtualMemory(PsGetCurrentProcess(), src, target, dst, size, KernelMode, &copied);
    ObDereferenceObject(target);
    return st;
}

// ---- IOCTL dispatch ----
static NTSTATUS DispatchCreate(PDEVICE_OBJECT, PIRP irp) {
    irp->IoStatus.Status = STATUS_SUCCESS;
    irp->IoStatus.Information = 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS DispatchClose(PDEVICE_OBJECT, PIRP irp) {
    irp->IoStatus.Status = STATUS_SUCCESS;
    irp->IoStatus.Information = 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS DispatchIoctl(PDEVICE_OBJECT, PIRP irp) {
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(irp);
    PVOID buf = irp->AssociatedIrp.SystemBuffer;
    ULONG in_len = stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG out_len = stack->Parameters.DeviceIoControl.OutputBufferLength;
    ULONG code = stack->Parameters.DeviceIoControl.IoControlCode;

    NTSTATUS st = STATUS_INVALID_PARAMETER;
    ULONG bytes = 0;

    if (in_len < sizeof(RW_REQUEST)) {
        st = STATUS_BUFFER_TOO_SMALL;
        goto done;
    }

    PRW_REQUEST req = (PRW_REQUEST)buf;

    if (req->size > 0x10000) { // sanity cap
        st = STATUS_INVALID_PARAMETER;
        goto done;
    }

    // request layout: buffer is at buf + sizeof(RW_REQUEST)
    PVOID local_buf = (PVOID)((PUCHAR)buf + sizeof(RW_REQUEST));
    if ((PUCHAR)local_buf + req->size > (PUCHAR)buf + in_len) {
        st = STATUS_INVALID_PARAMETER;
        goto done;
    }

    if (code == IOCTL_READ) {
        st = KernelRead(req->pid, req->address, local_buf, req->size);
        req->status = st;
        bytes = sizeof(RW_REQUEST) + req->size;
    } else if (code == IOCTL_WRITE) {
        st = KernelWrite(req->pid, req->address, local_buf, req->size);
        req->status = st;
        bytes = sizeof(RW_REQUEST);
    }

done:
    irp->IoStatus.Status = st;
    irp->IoStatus.Information = bytes;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return st;
}

// ---- driver entry ----
NTSTATUS DriverEntry(PDRIVER_OBJECT drv, PUNICODE_STRING) {
    UNICODE_STRING dev_name, sym_name;
    RtlInitUnicodeString(&dev_name, DEVICE_NAME);
    RtlInitUnicodeString(&sym_name, SYMLINK_NAME);

    NTSTATUS st = IoCreateDevice(drv, 0, &dev_name, FILE_DEVICE_UNKNOWN, 0, FALSE, &g_device);
    if (!NT_SUCCESS(st)) return st;

    st = IoCreateSymbolicLink(&sym_name, &dev_name);
    if (!NT_SUCCESS(st)) { IoDeleteDevice(g_device); return st; }

    drv->MajorFunction[IRP_MJ_CREATE]         = DispatchCreate;
    drv->MajorFunction[IRP_MJ_CLOSE]          = DispatchClose;
    drv->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DispatchIoctl;

    HideDriver(drv); // hide from module list; note: PatchGuard may complain unless offset chain is patched too
    DbgPrint("[RoboRead] loaded, hidden=%d\n", g_hidden);
    return STATUS_SUCCESS;
}
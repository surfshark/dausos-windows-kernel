/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 Netflow UAB (Surfshark)
 *
 * The control device: configure, status and activate IOCTLs, dispatched to
 * the tunnel each request names by NET_LUID. Every handler runs at
 * PASSIVE_LEVEL in the client's thread, holds the tunnel's ControlRefs
 * rundown, and takes UpdateLock for anything that touches configuration;
 * the data path keeps running on the old configuration until the new one
 * is published. */

#include "control.h"
#include "socket.h"
#include "dausos_version.h"
#include <wdmsec.h>

/* METHOD_BUFFERED system buffer, at least as long as the request's struct,
 * used for input and output both. */
typedef NTSTATUS DS_IOCTL_HANDLER(_Inout_ DS_TUNNEL *Tunnel, _Inout_ VOID *Buffer);

static NDIS_HANDLE ControlDeviceHandle;

/* Kept from MiniportSetOptions for the refcounted device create. */
static NDIS_HANDLE ControlMiniportDriverHandle;

/* Adapters that need the control device; it exists only while the count is
 * non-zero, so NDIS can unload the idle driver. ControlDeviceLock covers the
 * count together with the create or destroy it triggers. */
static LONG ControlRefCount;
static EX_PUSH_LOCK ControlDeviceLock;

/* Every live tunnel, linked through DS_TUNNEL.Link; shared for lookups,
 * exclusive for attach and detach. */
static LIST_ENTRY Tunnels;
static EX_PUSH_LOCK TunnelsLock;

_Use_decl_annotations_
VOID
ControlAttachTunnel(DS_TUNNEL *Tunnel)
{
    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&TunnelsLock);
    InsertTailList(&Tunnels, &Tunnel->Link);
    ExReleasePushLockExclusive(&TunnelsLock);
    KeLeaveCriticalRegion();
}

/* Once off the list TunnelByLuid() cannot hand the tunnel out; the rundown
 * wait then guarantees no handler still holds the pointer. Blocks. */
_Use_decl_annotations_
VOID
ControlDetachTunnel(DS_TUNNEL *Tunnel)
{
    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&TunnelsLock);
    RemoveEntryList(&Tunnel->Link);
    ExReleasePushLockExclusive(&TunnelsLock);
    KeLeaveCriticalRegion();

    ExWaitForRundownProtectionRelease(&Tunnel->ControlRefs);
}

/* Pins a live tunnel by LUID; the caller releases ControlRefs. The rundown is
 * taken under the list lock, so a detach cannot start waiting between the
 * lookup and the pin. */
_IRQL_requires_max_(APC_LEVEL)
_Must_inspect_result_
static DS_TUNNEL *
TunnelByLuid(_In_ ULONG64 LuidValue)
{
    DS_TUNNEL *Found = NULL;

    KeEnterCriticalRegion();
    ExAcquirePushLockShared(&TunnelsLock);
    for (LIST_ENTRY *Entry = Tunnels.Flink; Entry != &Tunnels; Entry = Entry->Flink)
    {
        DS_TUNNEL *Tunnel = CONTAINING_RECORD(Entry, DS_TUNNEL, Link);

        if (Tunnel->Luid.Value != LuidValue || !ExAcquireRundownProtection(&Tunnel->ControlRefs))
            continue;
        Found = Tunnel;
        break;
    }
    ExReleasePushLockShared(&TunnelsLock);
    KeLeaveCriticalRegion();

    return Found;
}

/* Copies server and keepalive interval from the request where named. The
 * port in Server is ignored; sockets set their own. */
_IRQL_requires_max_(APC_LEVEL)
static NTSTATUS
ConfigApplyParameters(_Inout_ DS_CONFIG *New, _In_ CONST DAUSOS_TUNNEL_CONFIG *Request)
{
    if (Request->Apply & DAUSOS_APPLY_SERVER)
    {
        if (Request->Server.si_family != AF_INET && Request->Server.si_family != AF_INET6)
            return STATUS_INVALID_ADDRESS;
        New->Server = Request->Server;
    }

    if (Request->Apply & DAUSOS_APPLY_KEEPALIVE)
        New->KeepaliveSeconds = Request->KeepaliveSeconds;

    New->LoopGuardAddr = New->Server.si_family == AF_INET ? New->Server.Ipv4.sin_addr.S_un.S_addr : 0;

    return STATUS_SUCCESS;
}

/* A fresh session from the request's keys, or the old session by reference.
 * Building the session is the only step that can fail. UpdateLock held. */
_IRQL_requires_max_(PASSIVE_LEVEL)
static NTSTATUS
ConfigApplyKeys(_Inout_ DS_CONFIG *New, _In_opt_ CONST DS_CONFIG *Old, _In_ CONST DAUSOS_TUNNEL_CONFIG *Request)
{
    if (Request->Apply & DAUSOS_APPLY_KEY)
        return DsSessionCreate(Request->TxKey, Request->RxKey, &New->Session);

    if (Old)
        New->Session = DsSessionReference(Old->Session);

    return STATUS_SUCCESS;
}

/* Ports from the request (at most DAUSOS_PORT_SLOTS, none zero, order kept:
 * the index is what the flow hash and the server use) or the old list. */
_IRQL_requires_max_(PASSIVE_LEVEL)
static NTSTATUS
ConfigSelectPorts(_Inout_ DS_CONFIG *New, _In_opt_ CONST DS_CONFIG *Old, _In_ CONST DAUSOS_TUNNEL_CONFIG *Request, _Out_ ULONG *Count)
{
    *Count = 0;

    if (Request->Apply & DAUSOS_APPLY_PORTS)
    {
        if (Request->PortCount > DAUSOS_PORT_SLOTS)
            return STATUS_INVALID_PARAMETER;
        for (ULONG i = 0; i < Request->PortCount; ++i)
            if (!Request->Ports[i])
                return STATUS_INVALID_PARAMETER;
        RtlCopyMemory(New->Ports, Request->Ports, Request->PortCount * sizeof(USHORT));
        *Count = Request->PortCount;

        return STATUS_SUCCESS;
    }

    if (Old)
    {
        RtlCopyMemory(New->Ports, Old->Ports, sizeof(New->Ports));
        *Count = Old->SocketCount;
    }

    return STATUS_SUCCESS;
}

/* One socket per port with the server address and that port as destination,
 * on ephemeral local ports so a rebuild never conflicts with the old set.
 * The first build captures the calling process as the WSK owner, so the
 * firewall attributes the tunnel's UDP traffic to the client. On a failure
 * part-way SocketCount is the number opened, for ConfigDiscard(). Blocks. */
_IRQL_requires_max_(PASSIVE_LEVEL)
static NTSTATUS
ConfigBuildSockets(_Inout_ DS_TUNNEL *Tunnel, _Inout_ DS_CONFIG *New, _In_opt_ CONST DS_CONFIG *Old, _In_ CONST DAUSOS_TUNNEL_CONFIG *Request)
{
    ULONG Count;
    NTSTATUS Status = ConfigSelectPorts(New, Old, Request, &Count);
    if (!NT_SUCCESS(Status))
        return Status;
    if (!Count)
        return STATUS_SUCCESS;

    if (New->Server.si_family == 0)
        return STATUS_INVALID_ADDRESS;

    if (!Tunnel->ClientProcess)
    {
        Tunnel->ClientProcess = IoGetCurrentProcess();
        ObReferenceObject(Tunnel->ClientProcess);
    }

    for (ULONG i = 0; i < Count; ++i)
    {
        SOCKADDR_INET Server = New->Server;

        if (Server.si_family == AF_INET)
            Server.Ipv4.sin_port = RtlUshortByteSwap(New->Ports[i]);
        else
            Server.Ipv6.sin6_port = RtlUshortByteSwap(New->Ports[i]);

        Status = SocketCreate(Tunnel, &Server, i, &New->Sockets[i]);
        if (!NT_SUCCESS(Status))
        {
            New->SocketCount = i;

            return Status;
        }
    }
    New->SocketCount = Count;

    return STATUS_SUCCESS;
}

/* For a configure that touched neither server nor ports: the data path keeps
 * its sockets. Old is still published and is not written to; ConfigInstall()
 * clears its count once its readers have drained. Must be the last step before
 * ConfigInstall(), since nothing after it may fail. */
_IRQL_requires_max_(PASSIVE_LEVEL)
static VOID
ConfigMoveSockets(_Inout_ DS_CONFIG *New, _In_ CONST DS_CONFIG *Old)
{
    RtlCopyMemory(New->Sockets, Old->Sockets, sizeof(New->Sockets));
    RtlCopyMemory(New->Ports, Old->Ports, sizeof(New->Ports));
    New->SocketCount = Old->SocketCount;
    New->SocketsInherited = TRUE;
}

/* Builds the new configuration from the old one plus the request and installs
 * it. Nothing is published until every fallible step succeeded. Sockets are
 * rebuilt when server or ports change or there is no set to inherit; a rebuild
 * or a new interval ends with a keepalive on every socket. UpdateLock held;
 * blocks. */
_IRQL_requires_max_(PASSIVE_LEVEL)
_Requires_lock_held_(Tunnel->UpdateLock)
static NTSTATUS
ConfigApply(_Inout_ DS_TUNNEL *Tunnel, _In_ CONST DAUSOS_TUNNEL_CONFIG *Request)
{
    DS_CONFIG *Old = Tunnel->Config;
    DS_CONFIG *New;

    NTSTATUS Status = ConfigCreate(Tunnel, &New);
    if (!NT_SUCCESS(Status))
        return Status;

    if (Old)
    {
        New->Server = Old->Server;
        New->KeepaliveSeconds = Old->KeepaliveSeconds;
    }

    Status = ConfigApplyParameters(New, Request);
    if (NT_SUCCESS(Status))
        Status = ConfigApplyKeys(New, Old, Request);

    CONST BOOLEAN Rebuild =
        (BOOLEAN)((Request->Apply & (DAUSOS_APPLY_PORTS | DAUSOS_APPLY_SERVER)) || !Old || !Old->SocketCount);
    if (NT_SUCCESS(Status) && Rebuild)
        Status = ConfigBuildSockets(Tunnel, New, Old, Request);

    if (!NT_SUCCESS(Status))
    {
        ConfigDiscard(New);

        return Status;
    }

    if (!Rebuild)
        ConfigMoveSockets(New, Old);
    ConfigInstall(Tunnel, New);

    if (Rebuild || (Request->Apply & DAUSOS_APPLY_KEEPALIVE))
        KeepaliveKick(&Tunnel->Keepalive);

    return STATUS_SUCCESS;
}

/* The request is copied to the stack and the system buffer wiped at once: the
 * I/O manager frees that buffer without scrubbing and it holds both keys.
 * An Apply bit the driver does not define fails the request, so a client
 * cannot believe a newer flag took effect. */
_IRQL_requires_max_(PASSIVE_LEVEL)
static NTSTATUS
IoctlConfigure(_Inout_ DS_TUNNEL *Tunnel, _Inout_ VOID *Buffer)
{
    DAUSOS_TUNNEL_CONFIG Request;

    RtlCopyMemory(&Request, Buffer, sizeof(Request));
    RtlSecureZeroMemory(Buffer, sizeof(Request));

    NTSTATUS Status = STATUS_INVALID_PARAMETER;

    if (!(Request.Apply & ~(ULONG)DAUSOS_APPLY_KNOWN))
    {
        KeEnterCriticalRegion();
        ExAcquirePushLockExclusive(&Tunnel->UpdateLock);
        Status = ConfigApply(Tunnel, &Request);
        ExReleasePushLockExclusive(&Tunnel->UpdateLock);
        KeLeaveCriticalRegion();
    }

    RtlSecureZeroMemory(&Request, sizeof(Request));

    if (NT_SUCCESS(Status))
        TunnelSetLinkState(Tunnel);

    return Status;
}

/* Reads the configuration under the shared side of UpdateLock, which keeps
 * the pointer alive without a reference. Everything but the key is reported. */
_IRQL_requires_max_(APC_LEVEL)
static NTSTATUS
IoctlStatus(_Inout_ DS_TUNNEL *Tunnel, _Inout_ VOID *Buffer)
{
    DAUSOS_TUNNEL_STATUS *Status = Buffer;

    RtlZeroMemory(Status, sizeof(*Status));
    Status->Tunnel = Tunnel->Luid.Value;

    KeEnterCriticalRegion();
    ExAcquirePushLockShared(&Tunnel->UpdateLock);
    CONST DS_CONFIG *Config = Tunnel->Config;

    Status->Active = Tunnel->Active;
    if (Config)
    {
        Status->HasKey = Config->Session != NULL;
        Status->PortCount = Config->SocketCount;
        RtlCopyMemory(Status->Ports, Config->Ports, sizeof(Status->Ports));
        Status->Server = Config->Server;
    }
    ExReleasePushLockShared(&Tunnel->UpdateLock);
    KeLeaveCriticalRegion();

    CONST DS_COUNTERS *C = &Tunnel->Counters;
    DAUSOS_TUNNEL_COUNTERS *Out = &Status->Counters;

    Out->SentBytes = (ULONG64)ReadNoFence64(&C->SentBytes);
    Out->ReceivedBytes = (ULONG64)ReadNoFence64(&C->ReceivedBytes);

    return STATUS_SUCCESS;
}

/* Active is the switch both halves of the data path test per packet; written
 * under UpdateLock. Deactivating drops the whole configuration, so a stopped
 * tunnel holds no key and no sockets; the next activation needs a configure. */
_IRQL_requires_max_(PASSIVE_LEVEL)
static NTSTATUS
IoctlActivate(_Inout_ DS_TUNNEL *Tunnel, _Inout_ VOID *Buffer)
{
    CONST DAUSOS_TUNNEL_ACTIVATION *Request = Buffer;
    CONST BOOLEAN Up = (BOOLEAN)(Request->Active != 0);

    if (Request->Reserved)
        return STATUS_INVALID_PARAMETER;

    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&Tunnel->UpdateLock);
    Tunnel->Active = Up;
    if (Up)
        KeepaliveKick(&Tunnel->Keepalive);
    else
        ConfigInstall(Tunnel, NULL);
    ExReleasePushLockExclusive(&Tunnel->UpdateLock);
    KeLeaveCriticalRegion();

    if (Up)
        LogWrite(Tunnel, DAUSOS_LOG_INFO, "tunnel up, driver %s", DAUSOS_VERSION_TEXT);
    else
        LogWrite(Tunnel, DAUSOS_LOG_INFO, "tunnel down");
    TunnelSetLinkState(Tunnel);

    return STATUS_SUCCESS;
}

/* Checks the fixed input and output sizes before the buffer is read, pins the
 * tunnel named by the leading LUID, runs the handler, releases the pin. A
 * rejected configure buffer is wiped since it may hold keys. Output counts
 * only on STATUS_SUCCESS. */
_IRQL_requires_max_(PASSIVE_LEVEL)
static NTSTATUS
ControlDispatchIoctl(_In_ ULONG Code, _In_ ULONG InLen, _In_ ULONG OutLen, _Inout_ VOID *Buffer, _Out_ ULONG_PTR *Written)
{
    DS_IOCTL_HANDLER *Handler;
    ULONG InSize, OutSize = 0;

    *Written = 0;

    switch (Code)
    {
    case DAUSOS_IOCTL_CONFIGURE:
        InSize = sizeof(DAUSOS_TUNNEL_CONFIG);
        Handler = IoctlConfigure;
        break;
    case DAUSOS_IOCTL_STATUS:
        InSize = OutSize = sizeof(DAUSOS_TUNNEL_STATUS);
        Handler = IoctlStatus;
        break;
    case DAUSOS_IOCTL_ACTIVATE:
        InSize = sizeof(DAUSOS_TUNNEL_ACTIVATION);
        Handler = IoctlActivate;
        break;
    default:
        return STATUS_INVALID_DEVICE_REQUEST;
    }

    if (InLen < InSize || OutLen < OutSize)
    {
        if (Code == DAUSOS_IOCTL_CONFIGURE)
            RtlSecureZeroMemory(Buffer, InLen);

        return STATUS_BUFFER_TOO_SMALL;
    }

    DS_TUNNEL *Tunnel = TunnelByLuid(*(CONST ULONG64 *)Buffer);
    if (!Tunnel)
    {
        if (Code == DAUSOS_IOCTL_CONFIGURE)
            RtlSecureZeroMemory(Buffer, sizeof(DAUSOS_TUNNEL_CONFIG));

        return STATUS_DEVICE_DOES_NOT_EXIST;
    }

    CONST NTSTATUS Status = Handler(Tunnel, Buffer);
    ExReleaseRundownProtection(&Tunnel->ControlRefs);

    if (Status == STATUS_SUCCESS)
        *Written = OutSize;

    return Status;
}

_Dispatch_type_(IRP_MJ_DEVICE_CONTROL)
static DRIVER_DISPATCH ControlDeviceControl;

/* All three IOCTLs are METHOD_BUFFERED and complete synchronously here. */
_Use_decl_annotations_
static NTSTATUS
ControlDeviceControl(DEVICE_OBJECT *DeviceObject, IRP *Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);

    CONST IO_STACK_LOCATION *Stack = IoGetCurrentIrpStackLocation(Irp);
    ULONG_PTR Written;

    CONST NTSTATUS Status = ControlDispatchIoctl(
        Stack->Parameters.DeviceIoControl.IoControlCode,
        Stack->Parameters.DeviceIoControl.InputBufferLength,
        Stack->Parameters.DeviceIoControl.OutputBufferLength,
        Irp->AssociatedIrp.SystemBuffer,
        &Written);

    Irp->IoStatus.Status = Status;
    Irp->IoStatus.Information = Written;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);

    return Status;
}

_Dispatch_type_(IRP_MJ_CREATE)
_Dispatch_type_(IRP_MJ_CLOSE)
_Dispatch_type_(IRP_MJ_CLEANUP)
static DRIVER_DISPATCH ControlCreateClose;

/* No per-handle state; the object manager already checked the SDDL. */
_Use_decl_annotations_
static NTSTATUS
ControlCreateClose(DEVICE_OBJECT *DeviceObject, IRP *Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);

    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);

    return STATUS_SUCCESS;
}

/* DriverEntry, before the miniport driver is registered. The device itself is
 * created on the first adapter. */
_Use_decl_annotations_
VOID
ControlInit(VOID)
{
    InitializeListHead(&Tunnels);
    ExInitializePushLock(&TunnelsLock);
    ExInitializePushLock(&ControlDeviceLock);
}

_Use_decl_annotations_
VOID
ControlSetDriverHandle(NDIS_HANDLE MiniportDriverHandle)
{
    ControlMiniportDriverHandle = MiniportDriverHandle;
}

/* Creates \Device\DausosControl with the SYSTEM-and-Administrators SDDL,
 * extended to relative opens by FILE_DEVICE_SECURE_OPEN. The names and the
 * dispatch table are static because NDIS keeps pointers to them. */
static NTSTATUS
ControlDeviceCreate(VOID)
{
    if (!ControlMiniportDriverHandle)
        return STATUS_DEVICE_NOT_READY;

    static NDIS_STRING DeviceName = RTL_CONSTANT_STRING(L"\\Device\\" DAUSOS_CONTROL_DEVICE_NAME);
    static NDIS_STRING SymbolicName = RTL_CONSTANT_STRING(L"\\DosDevices\\" DAUSOS_CONTROL_DEVICE_NAME);
    static DRIVER_DISPATCH *MajorFunctions[IRP_MJ_MAXIMUM_FUNCTION + 1];
    NDIS_DEVICE_OBJECT_ATTRIBUTES Attributes = { 0 };
    DEVICE_OBJECT *DeviceObject;

    MajorFunctions[IRP_MJ_CREATE] = ControlCreateClose;
    MajorFunctions[IRP_MJ_CLOSE] = ControlCreateClose;
    MajorFunctions[IRP_MJ_CLEANUP] = ControlCreateClose;
    MajorFunctions[IRP_MJ_DEVICE_CONTROL] = ControlDeviceControl;

    Attributes.Header.Type = NDIS_OBJECT_TYPE_DEVICE_OBJECT_ATTRIBUTES;
    Attributes.Header.Revision = NDIS_DEVICE_OBJECT_ATTRIBUTES_REVISION_1;
    Attributes.Header.Size = NDIS_SIZEOF_DEVICE_OBJECT_ATTRIBUTES_REVISION_1;
    Attributes.DeviceName = &DeviceName;
    Attributes.SymbolicName = &SymbolicName;
    Attributes.MajorFunctions = MajorFunctions;
    Attributes.ExtensionSize = 0;
    Attributes.DefaultSDDLString = &SDDL_DEVOBJ_SYS_ALL_ADM_ALL;
    Attributes.DeviceClassGuid = NULL; /* reserved for NDIS */

    CONST NDIS_STATUS Status =
        NdisRegisterDeviceEx(ControlMiniportDriverHandle, &Attributes, &DeviceObject, &ControlDeviceHandle);
    if (Status != NDIS_STATUS_SUCCESS)
    {
        ControlDeviceHandle = NULL;

        return (NTSTATUS)Status;
    }

    DeviceObject->Characteristics |= FILE_DEVICE_SECURE_OPEN;

    return STATUS_SUCCESS;
}

/* On failure the count is unchanged and the adapter must not start. */
_Use_decl_annotations_
NTSTATUS
ControlDeviceAddRef(VOID)
{
    NTSTATUS Status = STATUS_SUCCESS;

    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&ControlDeviceLock);

    if (ControlRefCount == 0)
        Status = ControlDeviceCreate();

    if (NT_SUCCESS(Status))
        ControlRefCount++;

    ExReleasePushLockExclusive(&ControlDeviceLock);
    KeLeaveCriticalRegion();

    return Status;
}

_Use_decl_annotations_
VOID
ControlDeviceRelease(VOID)
{
    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&ControlDeviceLock);

    if (--ControlRefCount == 0)
        ControlDeregister();

    ExReleasePushLockExclusive(&ControlDeviceLock);
    KeLeaveCriticalRegion();
}

/* Idempotent; also the DriverUnload backstop. Nothing is pending: every
 * request completes synchronously. */
_Use_decl_annotations_
VOID
ControlDeregister(VOID)
{
    if (!ControlDeviceHandle)
        return;

    NdisDeregisterDeviceEx(ControlDeviceHandle);
    ControlDeviceHandle = NULL;
}

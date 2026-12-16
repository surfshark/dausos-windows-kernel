/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 Netflow UAB (Surfshark)
 *
 * WSK datagram sockets: sealed frames leave through WskSendMessages() in
 * batches, datagrams arrive in SocketReceiveFromEvent() in the stack's DPC
 * and are opened, replay-checked, validated as IPv4 and indicated up. */

#include "socket.h"
#include "crypto.h"
#include "logging.h"
#include "memory.h"

/* One batched send in flight: the frames and the buffer list must outlive
 * the call until SendComplete() frees them and releases the socket's rundown. */
typedef struct _DS_SEND_CONTEXT
{
    IRP *Irp;
    DS_SOCKET *Socket;
    NET_BUFFER_LIST *Frames;
    WSK_BUF_LIST Bufs[ANYSIZE_ARRAY];
} DS_SEND_CONTEXT;

/* A WSK call made synchronous: the IRP completes into Done and is waited on. */
typedef struct _DS_WSK_CALL
{
    KEVENT Done;
    IRP *Irp;
} DS_WSK_CALL;

/* One WSK registration for the driver; WskLock serialises the lazy start. */
static EX_PUSH_LOCK WskLock;
static BOOLEAN WskReady;
static WSK_REGISTRATION WskClient;
static WSK_PROVIDER_NPI WskProvider;

static CONST WSK_CLIENT_DISPATCH WskClientDispatch = {
    .Version = MAKE_WSK_VERSION(1, 0),
    .Reserved = 0,
    .WskClientEvent = NULL,
};

_IRQL_requires_max_(DISPATCH_LEVEL)
static NTSTATUS WSKAPI
SocketReceiveFromEvent(
    _In_opt_ VOID *SocketContext,
    _In_ ULONG Flags,
    _In_opt_ WSK_DATAGRAM_INDICATION *DataIndication);

static CONST WSK_CLIENT_DATAGRAM_DISPATCH WskDatagramDispatch = { .WskReceiveFromEvent = SocketReceiveFromEvent };

static IO_COMPLETION_ROUTINE WskCallComplete;
static IO_COMPLETION_ROUTINE SendComplete;

/* STATUS_MORE_PROCESSING_REQUIRED keeps the driver-allocated IRP from being
 * completed further; the waiter reads and frees it. */
_Use_decl_annotations_
static NTSTATUS
WskCallComplete(DEVICE_OBJECT *DeviceObject, IRP *Irp, VOID *Context)
{
    _Analysis_assume_(Context != NULL);
    UNREFERENCED_PARAMETER(DeviceObject);
    UNREFERENCED_PARAMETER(Irp);

    KeSetEvent((KEVENT *)Context, IO_NO_INCREMENT, FALSE);

    return STATUS_MORE_PROCESSING_REQUIRED;
}

_IRQL_requires_max_(APC_LEVEL)
_Must_inspect_result_
static NTSTATUS
WskCallBegin(_Out_ DS_WSK_CALL *Call)
{
    KeInitializeEvent(&Call->Done, NotificationEvent, FALSE);
    Call->Irp = IoAllocateIrp(1, FALSE);
    if (!Call->Irp)
        return STATUS_INSUFFICIENT_RESOURCES;

    IoSetCompletionRoutine(Call->Irp, WskCallComplete, &Call->Done, TRUE, TRUE, TRUE);

    return STATUS_SUCCESS;
}

/* WSK always completes the IRP, inline or later, so the wait is unconditional. */
_IRQL_requires_max_(APC_LEVEL)
static NTSTATUS
WskCallEnd(_Inout_ DS_WSK_CALL *Call, _Out_opt_ ULONG_PTR *Information)
{
    KeWaitForSingleObject(&Call->Done, Executive, KernelMode, FALSE, NULL);

    CONST NTSTATUS Status = Call->Irp->IoStatus.Status;
    if (Information)
        *Information = Call->Irp->IoStatus.Information;

    IoFreeIrp(Call->Irp);
    Call->Irp = NULL;

    return Status;
}

/* A zero-initialised push lock is valid, so WskLock needs no init. */
_Use_decl_annotations_
NTSTATUS
WskStart(VOID)
{
    NTSTATUS Status = STATUS_SUCCESS;

    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&WskLock);

    if (!WskReady)
    {
        WSK_CLIENT_NPI Npi;

        Npi.ClientContext = NULL;
        Npi.Dispatch = &WskClientDispatch;

        Status = WskRegister(&Npi, &WskClient);
        if (NT_SUCCESS(Status))
        {
            Status = WskCaptureProviderNPI(&WskClient, WSK_INFINITE_WAIT, &WskProvider);
            if (NT_SUCCESS(Status))
                WskReady = TRUE;
            else
                WskDeregister(&WskClient);
        }
    }

    ExReleasePushLockExclusive(&WskLock);
    KeLeaveCriticalRegion();

    return Status;
}

/* Unlocked: at DriverUnload every adapter is halted and no configure runs. */
_Use_decl_annotations_
VOID
WskStop(VOID)
{
    if (!WskReady)
        return;

    WskReady = FALSE;
    WskReleaseProviderNPI(&WskClient);
    WskDeregister(&WskClient);
}

static inline CONST WSK_PROVIDER_DATAGRAM_DISPATCH *
SocketDispatch(_In_ CONST DS_SOCKET *Socket)
{
    return (CONST WSK_PROVIDER_DATAGRAM_DISPATCH *)Socket->Sock->Dispatch;
}

/* The owning process is passed so the socket is attributed to the client for
 * firewall purposes. */
_IRQL_requires_max_(PASSIVE_LEVEL)
_Must_inspect_result_
static NTSTATUS
SocketOpen(_Inout_ DS_SOCKET *Socket)
{
    DS_WSK_CALL Call;
    NTSTATUS Status = WskCallBegin(&Call);
    if (!NT_SUCCESS(Status))
        return Status;

    WskProvider.Dispatch->WskSocket(
        WskProvider.Client,
        Socket->Server.si_family,
        SOCK_DGRAM,
        IPPROTO_UDP,
        WSK_FLAG_DATAGRAM_SOCKET,
        Socket,
        &WskDatagramDispatch,
        Socket->Tunnel->ClientProcess,
        NULL,
        NULL,
        Call.Irp);

    ULONG_PTR Information;
    Status = WskCallEnd(&Call, &Information);
    if (NT_SUCCESS(Status))
        Socket->Sock = (WSK_SOCKET *)Information;

    return Status;
}

_IRQL_requires_max_(PASSIVE_LEVEL)
static NTSTATUS
SocketControl(
    _In_ DS_SOCKET *Socket,
    _In_ ULONG Level,
    _In_ ULONG Option,
    _In_reads_bytes_(Size) VOID *Input,
    _In_ ULONG Size)
{
    DS_WSK_CALL Call;
    CONST NTSTATUS Status = WskCallBegin(&Call);
    if (!NT_SUCCESS(Status))
        return Status;

    SocketDispatch(Socket)->WskControlSocket(
        Socket->Sock, WskSetOption, Option, Level, Size, Input, 0, NULL, NULL, Call.Irp);

    return WskCallEnd(&Call, NULL);
}

/* Best effort: a socket that refuses a tuning option still carries traffic. */
_IRQL_requires_max_(PASSIVE_LEVEL)
static VOID
SocketSetOption(_In_ DS_SOCKET *Socket, _In_ ULONG Level, _In_ ULONG Option, _In_ ULONG Value)
{
    (VOID)SocketControl(Socket, Level, Option, &Value, sizeof(Value));
}

_IRQL_requires_max_(PASSIVE_LEVEL)
_Must_inspect_result_
static NTSTATUS
SocketEnableReceive(_In_ DS_SOCKET *Socket)
{
    WSK_EVENT_CALLBACK_CONTROL Control;

    Control.NpiId = (NPIID *)&NPI_WSK_INTERFACE_ID;
    Control.EventMask = WSK_EVENT_RECEIVE_FROM;

    return SocketControl(Socket, SOL_SOCKET, SO_WSK_EVENT_CALLBACK, &Control, sizeof(Control));
}

/* Wildcard address and port 0: the stack routes the source at send time and
 * picks an ephemeral port per socket. Not connected. */
_IRQL_requires_max_(PASSIVE_LEVEL)
_Must_inspect_result_
static NTSTATUS
SocketBind(_In_ DS_SOCKET *Socket)
{
    SOCKADDR_INET Local = { 0 };
    Local.si_family = Socket->Server.si_family;

    DS_WSK_CALL Call;
    CONST NTSTATUS Status = WskCallBegin(&Call);
    if (!NT_SUCCESS(Status))
        return Status;

    SocketDispatch(Socket)->WskBind(Socket->Sock, (SOCKADDR *)&Local, 0, Call.Irp);

    return WskCallEnd(&Call, NULL);
}

/* Options before bind, receive event last. The close IRP is allocated
 * before anything is opened, so a close can never fail and leave the WSK
 * socket pointing at freed memory. */
_Use_decl_annotations_
NTSTATUS
SocketCreate(DS_TUNNEL *Tunnel, CONST SOCKADDR_INET *Server, ULONG Index, DS_SOCKET **Socket)
{
    *Socket = NULL;

    NTSTATUS Status = WskStart();
    if (!NT_SUCCESS(Status))
        return Status;

    DS_SOCKET *New = DsAllocZero(sizeof(*New));
    if (!New)
        return STATUS_INSUFFICIENT_RESOURCES;

    New->CloseIrp = IoAllocateIrp(1, FALSE);
    if (!New->CloseIrp)
    {
        DsFree(New);

        return STATUS_INSUFFICIENT_RESOURCES;
    }

    ExInitializeRundownProtection(&New->IoRefs);
    New->Tunnel = Tunnel;
    New->Index = Index;
    New->Server = *Server;

    Status = SocketOpen(New);
    if (NT_SUCCESS(Status))
    {
        SocketSetOption(New, SOL_SOCKET, SO_SNDBUF, DS_SOCKET_BUFFER_BYTES);
        SocketSetOption(New, SOL_SOCKET, SO_RCVBUF, DS_SOCKET_BUFFER_BYTES);
        if (Server->si_family == AF_INET6)
            SocketSetOption(New, IPPROTO_IPV6, IPV6_V6ONLY, 1);

        Status = SocketBind(New);
    }

    if (NT_SUCCESS(Status))
        Status = SocketEnableReceive(New);

    if (!NT_SUCCESS(Status))
    {
        SocketClose(New);

        return Status;
    }

    *Socket = New;

    return STATUS_SUCCESS;
}

/* After the rundown wait no send is outstanding and no receive callback can
 * start; WSK guarantees no callback after WskCloseSocket() completes. */
_Use_decl_annotations_
VOID
SocketClose(DS_SOCKET *Socket)
{
    if (!Socket)
        return;

    ExWaitForRundownProtectionRelease(&Socket->IoRefs);

    if (Socket->Sock)
    {
        KEVENT Done;

        KeInitializeEvent(&Done, NotificationEvent, FALSE);
        IoSetCompletionRoutine(Socket->CloseIrp, WskCallComplete, &Done, TRUE, TRUE, TRUE);
        SocketDispatch(Socket)->WskCloseSocket(Socket->Sock, Socket->CloseIrp);
        KeWaitForSingleObject(&Done, Executive, KernelMode, FALSE, NULL);
    }

    IoFreeIrp(Socket->CloseIrp);
    DsFree(Socket);
}

/* One WSK_BUF_LIST entry per frame; WSK follows the Next pointers. NULL on
 * allocation failure, with nothing taken. */
_IRQL_requires_max_(DISPATCH_LEVEL)
_Must_inspect_result_
static DS_SEND_CONTEXT *
SendContextAlloc(_In_ DS_SOCKET *Socket, _In_ NET_BUFFER_LIST *First, _In_ ULONG Count)
{
    if (!Count)
        return NULL;

    DS_SEND_CONTEXT *Ctx = DsAlloc(FIELD_OFFSET(DS_SEND_CONTEXT, Bufs) + (SIZE_T)Count * sizeof(WSK_BUF_LIST));
    if (!Ctx)
        return NULL;

    Ctx->Irp = IoAllocateIrp(1, FALSE);
    if (!Ctx->Irp)
    {
        DsFree(Ctx);

        return NULL;
    }

    Ctx->Socket = Socket;
    Ctx->Frames = First;

    ULONG Used = 0;

    for (NET_BUFFER_LIST *Frame = First; Frame && Used < Count; Frame = NET_BUFFER_LIST_NEXT_NBL(Frame))
    {
        NET_BUFFER *Data = NET_BUFFER_LIST_FIRST_NB(Frame);
        WSK_BUF_LIST *Entry = &Ctx->Bufs[Used];

        Entry->Next = NULL;
        Entry->Buffer.Mdl = NET_BUFFER_CURRENT_MDL(Data);
        Entry->Buffer.Offset = NET_BUFFER_CURRENT_MDL_OFFSET(Data);
        Entry->Buffer.Length = NET_BUFFER_DATA_LENGTH(Data);

        if (Used)
            Ctx->Bufs[Used - 1].Next = Entry;
        ++Used;
    }

    return Ctx;
}

/* The rundown is released last: SocketClose() may be waiting on it to free
 * the socket, so nothing touches Socket after that. The completion status
 * is not inspected; a datagram lost here is one lost on the wire. */
_Use_decl_annotations_
static NTSTATUS
SendComplete(DEVICE_OBJECT *DeviceObject, IRP *Irp, VOID *Context)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    _Analysis_assume_(Context != NULL);

    DS_SEND_CONTEXT *Ctx = Context;
    DS_SOCKET *Socket = Ctx->Socket;

    DsFrameFreeChain(Ctx->Frames);
    IoFreeIrp(Irp);
    DsFree(Ctx);
    ExReleaseRundownProtection(&Socket->IoRefs);

    return STATUS_MORE_PROCESSING_REQUIRED;
}

/* The completion may run before WskSendMessages() returns and release the
 * rundown, after which Socket must not be touched. */
_Use_decl_annotations_
NTSTATUS
SocketSendPackets(DS_SOCKET *Socket, NET_BUFFER_LIST *First, ULONG Count, ULONG64 Bytes)
{
    DS_COUNTERS *Counters = &Socket->Tunnel->Counters;

    if (!ExAcquireRundownProtection(&Socket->IoRefs))
    {
        DsFrameFreeChain(First);

        return STATUS_DEVICE_NOT_READY;
    }

    DS_SEND_CONTEXT *Ctx = SendContextAlloc(Socket, First, Count);
    if (!Ctx)
    {
        ExReleaseRundownProtection(&Socket->IoRefs);
        DsFrameFreeChain(First);

        return STATUS_INSUFFICIENT_RESOURCES;
    }

    IoSetCompletionRoutine(Ctx->Irp, SendComplete, Ctx, TRUE, TRUE, TRUE);

    CONST NTSTATUS Status = SocketDispatch(Socket)->WskSendMessages(
        Socket->Sock, Ctx->Bufs, 0, (SOCKADDR *)&Socket->Server, 0, NULL, Ctx->Irp);

    if (NT_SUCCESS(Status))
        InterlockedAdd64(&Counters->SentBytes, (LONG64)Bytes);

    return Status;
}

/* Address and port must both match: the server replies from the port the
 * frame arrived on (spec 5.6). */
_IRQL_requires_max_(DISPATCH_LEVEL)
static BOOLEAN
ServerMatches(_In_ CONST SOCKADDR_INET *Server, _In_opt_ CONST SOCKADDR *Remote)
{
    if (!Remote || Remote->sa_family != Server->si_family)
        return FALSE;

    if (Server->si_family == AF_INET)
    {
        CONST SOCKADDR_IN *R = (CONST SOCKADDR_IN *)Remote;

        return (BOOLEAN)(R->sin_port == Server->Ipv4.sin_port &&
                         R->sin_addr.S_un.S_addr == Server->Ipv4.sin_addr.S_un.S_addr);
    }

    CONST SOCKADDR_IN6 *R = (CONST SOCKADDR_IN6 *)Remote;

    return (BOOLEAN)(R->sin6_port == Server->Ipv6.sin6_port &&
                     RtlEqualMemory(&R->sin6_addr, &Server->Ipv6.sin6_addr, sizeof(IN6_ADDR)));
}

/* A contiguous view of one datagram: in place for a single MDL, otherwise
 * copied into Scratch, a pool frame taken on first use (not a stack buffer:
 * this runs in the receive DPC) and freed by the caller. */
_IRQL_requires_max_(DISPATCH_LEVEL)
_Must_inspect_result_
static CONST UCHAR *
DatagramView(_In_ CONST WSK_BUF *Buf, _In_ NDIS_HANDLE Pool, _Inout_ NET_BUFFER_LIST **Scratch)
{
    if (Buf->Length == 0 || Buf->Length > DS_FRAME_CAPACITY)
        return NULL;

    MDL *Mdl = Buf->Mdl;
    if (!Mdl->Next && Buf->Offset + Buf->Length <= MmGetMdlByteCount(Mdl))
    {
        CONST UCHAR *Base = MmGetSystemAddressForMdlSafe(Mdl, NormalPagePriority | MdlMappingNoExecute);

        return Base ? Base + Buf->Offset : NULL;
    }

    if (!*Scratch)
        *Scratch = DsFrameAlloc(Pool, DS_FRAME_CAPACITY);
    if (!*Scratch)
        return NULL;

    UCHAR *Flat = DsFrameData(*Scratch);

    return DsMdlCopyOut(Flat, Mdl, Buf->Offset, (ULONG)Buf->Length) ? Flat : NULL;
}

/* The socket's own duplicate of the receive key, or the shared one if the
 * duplicate could not be made. */
_IRQL_requires_max_(DISPATCH_LEVEL)
static CONST DS_CRYPTO_KEY *
OpenKey(_In_ CONST DS_SESSION *Session, _In_ ULONG Index)
{
    if (Index < DAUSOS_PORT_SLOTS && Session->Open[Index].Handle)
        return &Session->Open[Index];

    return &Session->Receive;
}

/* The IPv4 total length to indicate, checked against what was received,
 * or 0 if the plaintext is not a plausible IPv4 packet (spec 5.2). */
_IRQL_requires_max_(DISPATCH_LEVEL)
static ULONG
InnerLength(_In_reads_bytes_(PlainLen) CONST UCHAR *Plain, _In_ ULONG PlainLen)
{
    if (PlainLen < sizeof(DS_IPV4HDR) || (Plain[0] >> 4) != 4)
        return 0;

    CONST DS_IPV4HDR *Hdr = (CONST DS_IPV4HDR *)Plain;
    CONST ULONG Ihl = (ULONG)(Hdr->VersionIhl & 0x0f) << 2;
    CONST ULONG TotalLength = RtlUshortByteSwap(Hdr->TotalLength);

    if (Ihl < sizeof(DS_IPV4HDR) || TotalLength < Ihl || TotalLength > PlainLen)
        return 0;

    return TotalLength;
}

/* Checksums are reported as verified: the AEAD tag covers every byte. */
_IRQL_requires_max_(DISPATCH_LEVEL)
static VOID
PrepareIndication(_Inout_ NET_BUFFER_LIST *Frame, _In_ NDIS_HANDLE MiniportAdapterHandle)
{
    Frame->SourceHandle = MiniportAdapterHandle;
    NET_BUFFER_LIST_STATUS(Frame) = NDIS_STATUS_SUCCESS;
    NET_BUFFER_LIST_INFO(Frame, NetBufferListProtocolId) = (VOID *)(ULONG_PTR)NDIS_PROTOCOL_ID_TCP_IP;
    NET_BUFFER_LIST_INFO(Frame, NetBufferListFrameType) = (VOID *)(ULONG_PTR)RtlUshortByteSwap(NDIS_ETH_TYPE_IPV4);
    NdisSetNblFlag(Frame, NDIS_NBL_FLAGS_IS_IPV4);

    NDIS_TCP_IP_CHECKSUM_NET_BUFFER_LIST_INFO Checksum = { 0 };
    Checksum.Receive.IpChecksumSucceeded = 1;
    Checksum.Receive.TcpChecksumSucceeded = 1;
    Checksum.Receive.UdpChecksumSucceeded = 1;
    NET_BUFFER_LIST_INFO(Frame, TcpIpChecksumNetBufferListInfo) = Checksum.Value;
}

/* One datagram to one frame ready to indicate, or NULL. Sender check,
 * size check and counter 0 come before any crypto (spec 5.4, 5.7); the
 * replay window is consulted only after the tag verified (spec 5.5). */
_IRQL_requires_max_(DISPATCH_LEVEL)
_Must_inspect_result_
static NET_BUFFER_LIST *
ReceiveOne(
    _In_ DS_SOCKET *Socket,
    _In_ CONST DS_CONFIG *Config,
    _In_ CONST WSK_DATAGRAM_INDICATION *Indication,
    _Inout_ NET_BUFFER_LIST **Scratch)
{
    DS_TUNNEL *Tunnel = Socket->Tunnel;

    if (!ServerMatches(&Socket->Server, Indication->RemoteAddress))
        return NULL;

    CONST UCHAR *Wire = DatagramView(&Indication->Buffer, Tunnel->FramePool, Scratch);
    if (!Wire)
        return NULL;

    CONST ULONG WireLen = (ULONG)Indication->Buffer.Length;
    if (WireLen <= DAUSOS_FRAME_OVERHEAD || WireLen - DAUSOS_FRAME_OVERHEAD > DAUSOS_MTU_LIMIT)
        return NULL;

    if (DsNonceCounter(Wire) == 0)
        return NULL;

    CONST ULONG PlainLen = WireLen - DAUSOS_FRAME_OVERHEAD;
    NET_BUFFER_LIST *Frame = DsFrameAlloc(Tunnel->FramePool, PlainLen);
    if (!Frame)
        return NULL;

    UCHAR *Plain = DsFrameData(Frame);
    DS_SESSION *Session = Config->Session;

    if (!CryptoOpen(
            OpenKey(Session, Socket->Index),
            Wire,
            DsAadServerToClient,
            Wire + DAUSOS_NONCE_BYTES,
            WireLen - DAUSOS_NONCE_BYTES,
            Plain))
    {
        DsFrameFree(Frame);
        LogWriteRatelimited(Tunnel, DAUSOS_LOG_WARNING, "packet failed authentication");

        return NULL;
    }

    if (!DsReplayValidate(&Session->Replay, DsNonceCounter(Wire)))
    {
        DsFrameFree(Frame);
        LogWriteRatelimited(Tunnel, DAUSOS_LOG_WARNING, "replayed packet dropped");

        return NULL;
    }

    CONST ULONG TotalLength = InnerLength(Plain, PlainLen);
    if (!TotalLength)
    {
        DsFrameFree(Frame);
        LogWriteRatelimited(Tunnel, DAUSOS_LOG_WARNING, "malformed inner packet dropped");

        return NULL;
    }

    CONST DS_IPV4HDR *Inner = (CONST DS_IPV4HDR *)Plain;

    /* Re-entry guard: an inner UDP packet from the server's own address would
     * land on this socket and be opened again from inside this callback. */
    if (Socket->Server.si_family == AF_INET && Inner->Protocol == DS_IPPROTO_UDP &&
        RtlEqualMemory(Inner->Source, &Socket->Server.Ipv4.sin_addr, sizeof(Inner->Source)))
    {
        DsFrameFree(Frame);
        LogWriteRatelimited(Tunnel, DAUSOS_LOG_WARNING, "inner packet from tunnel endpoint dropped");

        return NULL;
    }

    DsFrameSetRange(Frame, 0, TotalLength);
    PrepareIndication(Frame, Tunnel->NdisHandle);

    return Frame;
}

/* Indicates the surviving frames of one callback as a batch. DataPathRefs
 * gates the callback against MiniportPause and is taken once more per
 * indicated frame; MiniportReturnNetBufferLists releases those. */
_IRQL_requires_max_(DISPATCH_LEVEL)
static VOID
ReceiveDatagrams(_In_ DS_SOCKET *Socket, _In_ CONST DS_CONFIG *Config, _In_ CONST WSK_DATAGRAM_INDICATION *Indication)
{
    DS_TUNNEL *Tunnel = Socket->Tunnel;
    NET_BUFFER_LIST *Scratch = NULL;
    NET_BUFFER_LIST *First = NULL;
    NET_BUFFER_LIST **Tail = &First;
    ULONG Frames = 0;
    ULONG64 Bytes = 0;

    if (!ExAcquireRundownProtection(&Tunnel->DataPathRefs))
        return;

    for (; Indication; Indication = Indication->Next)
    {
        NET_BUFFER_LIST *Frame = ReceiveOne(Socket, Config, Indication, &Scratch);
        if (!Frame)
            continue;

        *Tail = Frame;
        Tail = &NET_BUFFER_LIST_NEXT_NBL(Frame);
        ++Frames;
        Bytes += Indication->Buffer.Length;
    }

    if (Scratch)
        DsFrameFree(Scratch);

    if (Frames && !ExAcquireRundownProtectionEx(&Tunnel->DataPathRefs, Frames))
    {
        DsFrameFreeChain(First);
        Frames = 0;
    }

    if (Frames)
    {
        InterlockedAdd64(&Tunnel->Counters.ReceivedBytes, (LONG64)Bytes);

        NdisMIndicateReceiveNetBufferLists(
            Tunnel->NdisHandle,
            First,
            NDIS_DEFAULT_PORT_NUMBER,
            Frames,
            KeGetCurrentIrql() == DISPATCH_LEVEL ? NDIS_RECEIVE_FLAGS_DISPATCH_LEVEL : 0);
    }

    ExReleaseRundownProtection(&Tunnel->DataPathRefs);
}

/* Runs in the stack's receive DPC; must not block. The current
 * configuration is used, not the one that created the socket, so a rekey
 * applies to the next datagram. Always STATUS_SUCCESS: nothing retains a
 * pointer into the indication. */
_Use_decl_annotations_
static NTSTATUS WSKAPI
SocketReceiveFromEvent(VOID *SocketContext, ULONG Flags, WSK_DATAGRAM_INDICATION *DataIndication)
{
    UNREFERENCED_PARAMETER(Flags);

    DS_SOCKET *Socket = SocketContext;
    if (!Socket || !DataIndication)
        return STATUS_SUCCESS;

    if (!ExAcquireRundownProtection(&Socket->IoRefs))
        return STATUS_SUCCESS;

    DS_TUNNEL *Tunnel = Socket->Tunnel;
    DS_CONFIG *Config = ConfigReference(Tunnel);

    if (Config && Config->Session && Tunnel->Active)
        ReceiveDatagrams(Socket, Config, DataIndication);

    ConfigDereference(Config);
    ExReleaseRundownProtection(&Socket->IoRefs);

    return STATUS_SUCCESS;
}

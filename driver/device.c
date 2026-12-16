/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 Netflow UAB (Surfshark)
 *
 * The tunnel adapter: an NDIS 6.30 miniport over the raw IP medium. The
 * transmit path seals IPv4 packets into frames of the driver's own and hands
 * them to the sockets, one batch per socket per call; the receive path is in
 * socket.c. The lifetime callbacks bracket everything the other files do.
 */

#include "device.h"
#include "control.h"
#include "crypto.h"
#include "socket.h"
#include "dausos_version.h"

/* The link speed is nominal, high enough that nothing in the stack throttles
 * on it. */
#define DS_VENDOR_NAME "Dausos Tunnel"
#define DS_VENDOR_ID 0x00D0A505
#define DS_LINK_SPEED (10ULL * 1000 * 1000 * 1000)
#define DS_BUFFER_SPACE DS_SOCKET_BUFFER_BYTES

#define DS_MAC_OPTIONS                                                                                             \
    (NDIS_MAC_OPTION_NO_LOOPBACK | NDIS_MAC_OPTION_TRANSFERS_NOT_PEND | NDIS_MAC_OPTION_COPY_LOOKAHEAD_DATA)

/* Accepted and ignored; see OidApply(). */
#define DS_PACKET_FILTERS                                                                                          \
    (NDIS_PACKET_TYPE_DIRECTED | NDIS_PACKET_TYPE_BROADCAST | NDIS_PACKET_TYPE_ALL_MULTICAST |                     \
     NDIS_PACKET_TYPE_ALL_LOCAL)

#define DS_SUPPORTED_STATISTICS                                                                                    \
    (NDIS_STATISTICS_FLAGS_VALID_BYTES_RCV | NDIS_STATISTICS_FLAGS_VALID_BYTES_XMIT |                              \
     NDIS_STATISTICS_FLAGS_VALID_DIRECTED_BYTES_RCV | NDIS_STATISTICS_FLAGS_VALID_DIRECTED_BYTES_XMIT)

#define DS_AUTO_NEGOTIATION_FLAGS                                                                                  \
    (NDIS_LINK_STATE_XMIT_LINK_SPEED_AUTO_NEGOTIATED | NDIS_LINK_STATE_RCV_LINK_SPEED_AUTO_NEGOTIATED |            \
     NDIS_LINK_STATE_DUPLEX_AUTO_NEGOTIATED | NDIS_LINK_STATE_PAUSE_FUNCTIONS_AUTO_NEGOTIATED)

/* How a query of an OID is answered. */
typedef enum _DS_OID_ANSWER
{
    DsAnswerNone = 0,
    DsAnswerNothing,
    DsAnswerFrameSize,
    DsAnswerBufferSpace,
    DsAnswerVendorId,
    DsAnswerVendorName,
    DsAnswerDriverVersion,
    DsAnswerStatistics,
    DsAnswerModeration,
} DS_OID_ANSWER;

/* What a set of an OID does. */
typedef enum _DS_OID_ACTION
{
    DsActionNone = 0,
    DsActionAccept,
    DsActionAcceptUlong,
    DsActionPower,
    DsActionReject,
} DS_OID_ACTION;

typedef struct _DS_OID_RULE
{
    NDIS_OID Oid;
    DS_OID_ANSWER Answer;
    DS_OID_ACTION Action;
} DS_OID_RULE;

/* The OIDs the driver answers, and how. DsOidList, declared at registration,
 * is generated from this table so the two cannot disagree. */
static CONST DS_OID_RULE DsOidRules[] = {
    { OID_GEN_MAXIMUM_TOTAL_SIZE, DsAnswerFrameSize, DsActionNone },
    { OID_GEN_CURRENT_LOOKAHEAD, DsAnswerFrameSize, DsActionAcceptUlong },
    { OID_GEN_RECEIVE_BLOCK_SIZE, DsAnswerFrameSize, DsActionNone },
    { OID_GEN_TRANSMIT_BLOCK_SIZE, DsAnswerFrameSize, DsActionNone },
    { OID_GEN_RECEIVE_BUFFER_SPACE, DsAnswerBufferSpace, DsActionNone },
    { OID_GEN_TRANSMIT_BUFFER_SPACE, DsAnswerBufferSpace, DsActionNone },

    { OID_GEN_VENDOR_DESCRIPTION, DsAnswerVendorName, DsActionNone },
    { OID_GEN_VENDOR_DRIVER_VERSION, DsAnswerDriverVersion, DsActionNone },
    { OID_GEN_VENDOR_ID, DsAnswerVendorId, DsActionNone },

    { OID_GEN_STATISTICS, DsAnswerStatistics, DsActionNone },

    { OID_GEN_CURRENT_PACKET_FILTER, DsAnswerNone, DsActionAcceptUlong },
    { OID_GEN_LINK_PARAMETERS, DsAnswerNone, DsActionAccept },
    { OID_GEN_INTERRUPT_MODERATION, DsAnswerModeration, DsActionReject },

    { OID_PNP_QUERY_POWER, DsAnswerNothing, DsActionNone },
    { OID_PNP_SET_POWER, DsAnswerNone, DsActionPower },
};

static NDIS_OID DsOidList[ARRAYSIZE(DsOidRules)];

/* Storage for one query answer; OidCompose() fills it, OidAnswer() copies it out. */
typedef union _DS_OID_VALUE
{
    ULONG Ulong;
    NDIS_STATISTICS_INFO Statistics;
    NDIS_INTERRUPT_MODERATION_PARAMETERS Moderation;
    CHAR Text[sizeof(DS_VENDOR_NAME)];
} DS_OID_VALUE;

/* Sealed frames bound for one socket within one send call, chained through the
 * frames' own Next pointers; each non-empty shard leaves as one WskSendMessages. */
typedef struct _DS_SHARD
{
    NET_BUFFER_LIST *Head;
    NET_BUFFER_LIST *Tail;
    ULONG Count;
    ULONG64 Bytes;
} DS_SHARD;

static MINIPORT_SET_OPTIONS MiniportSetOptions;
static MINIPORT_INITIALIZE MiniportInitializeEx;
static MINIPORT_HALT MiniportHaltEx;
static MINIPORT_PAUSE MiniportPause;
static MINIPORT_RESTART MiniportRestart;
static MINIPORT_OID_REQUEST MiniportOidRequest;
static MINIPORT_SEND_NET_BUFFER_LISTS MiniportSendNetBufferLists;
static MINIPORT_RETURN_NET_BUFFER_LISTS MiniportReturnNetBufferLists;
static MINIPORT_CANCEL_SEND MiniportCancelSend;
static MINIPORT_DEVICE_PNP_EVENT_NOTIFY MiniportDevicePnPEventNotify;
static MINIPORT_SHUTDOWN MiniportShutdownEx;
static MINIPORT_CANCEL_OID_REQUEST MiniportCancelOidRequest;
static MINIPORT_DIRECT_OID_REQUEST MiniportDirectOidRequest;
static MINIPORT_CANCEL_DIRECT_OID_REQUEST MiniportCancelDirectOidRequest;

/* Push locks need the holder protected from kernel APCs. Up to APC_LEVEL. */
_IRQL_requires_max_(APC_LEVEL)
_Acquires_lock_(Tunnel->UpdateLock)
static VOID
UpdateLockAcquire(_Inout_ DS_TUNNEL *Tunnel)
{
    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&Tunnel->UpdateLock);
}

_IRQL_requires_max_(APC_LEVEL)
_Releases_lock_(Tunnel->UpdateLock)
static VOID
UpdateLockRelease(_Inout_ DS_TUNNEL *Tunnel)
{
    ExReleasePushLockExclusive(&Tunnel->UpdateLock);
    KeLeaveCriticalRegion();
}

/* The shared spin lock makes the pointer read and the increment atomic against
 * ConfigInstall()'s swap. */
_Use_decl_annotations_
DS_CONFIG *
ConfigReference(DS_TUNNEL *Tunnel)
{
    CONST KIRQL Irql = ExAcquireSpinLockShared(&Tunnel->ConfigLock);
    DS_CONFIG *Config = Tunnel->Config;

    if (Config)
        InterlockedIncrement(&Config->RefCount);
    ExReleaseSpinLockShared(&Tunnel->ConfigLock, Irql);

    return Config;
}

/* The last reference is always the tunnel's, so the zero crossing wakes exactly
 * the installer waiting on Drained. Nothing is freed at this IRQL. */
_Use_decl_annotations_
VOID
ConfigDereference(DS_CONFIG *Config)
{
    if (Config && InterlockedDecrement(&Config->RefCount) == 0)
        KeSetEvent(&Config->Drained, IO_NO_INCREMENT, FALSE);
}

_Use_decl_annotations_
NTSTATUS
ConfigCreate(DS_TUNNEL *Tunnel, DS_CONFIG **Config)
{
    *Config = NULL;

    DS_CONFIG *New = DsAllocZero(sizeof(*New));
    if (!New)
        return STATUS_INSUFFICIENT_RESOURCES;

    New->RefCount = 1;
    New->Tunnel = Tunnel;
    KeInitializeEvent(&New->Drained, NotificationEvent, FALSE);

    *Config = New;

    return STATUS_SUCCESS;
}

/* Closes the sockets, which waits for their in-flight sends and receives, then
 * releases the session; a replaced session is destroyed and its keys wiped here.
 * SocketCount says how many sockets this configuration still owns. */
_Use_decl_annotations_
VOID
ConfigDiscard(DS_CONFIG *Config)
{
    for (ULONG i = 0; i < Config->SocketCount; ++i)
        SocketClose(Config->Sockets[i]);

    DsSessionDereference(Config->Session);
    DsFree(Config);
}

/* After the swap the old configuration holds the tunnel's reference plus one per
 * reader that got in first; dropping the tunnel's and waiting on Drained is what
 * makes the teardown safe. Readers hold their reference across one send or one
 * receive callback, so the wait is short. */
_Use_decl_annotations_
VOID
ConfigInstall(DS_TUNNEL *Tunnel, DS_CONFIG *Config)
{
    CONST KIRQL Irql = ExAcquireSpinLockExclusive(&Tunnel->ConfigLock);
    DS_CONFIG *Old = Tunnel->Config;

    Tunnel->Config = Config;
    ExReleaseSpinLockExclusive(&Tunnel->ConfigLock, Irql);

    if (!Old)
        return;

    ConfigDereference(Old);
    KeWaitForSingleObject(&Old->Drained, Executive, KernelMode, FALSE, NULL);

    if (Config && Config->SocketsInherited)
        Old->SocketCount = 0;

    ConfigDiscard(Old);
}

/* Disconnected makes the stack stop routing through the adapter instead of handing
 * over packets that would fail with NDIS_STATUS_MEDIA_DISCONNECTED. The
 * indication is unconditional; NDIS tolerates a repeated state. */
_Use_decl_annotations_
VOID
TunnelSetLinkState(DS_TUNNEL *Tunnel)
{
    DS_CONFIG *Config = ConfigReference(Tunnel);
    CONST BOOLEAN Connected = Tunnel->Active && Config && Config->Session && Config->SocketCount;

    ConfigDereference(Config);

    NDIS_LINK_STATE State = { 0 };

    State.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
    State.Header.Revision = NDIS_LINK_STATE_REVISION_1;
    State.Header.Size = NDIS_SIZEOF_LINK_STATE_REVISION_1;
    State.MediaConnectState = Connected ? MediaConnectStateConnected : MediaConnectStateDisconnected;
    State.MediaDuplexState = MediaDuplexStateFull;
    State.XmitLinkSpeed = DS_LINK_SPEED;
    State.RcvLinkSpeed = DS_LINK_SPEED;
    State.PauseFunctions = NdisPauseFunctionsUnsupported;
    State.AutoNegotiationFlags = DS_AUTO_NEGOTIATION_FLAGS;

    NDIS_STATUS_INDICATION Indication = { 0 };

    Indication.Header.Type = NDIS_OBJECT_TYPE_STATUS_INDICATION;
    Indication.Header.Revision = NDIS_STATUS_INDICATION_REVISION_1;
    Indication.Header.Size = NDIS_SIZEOF_STATUS_INDICATION_REVISION_1;
    Indication.SourceHandle = Tunnel->NdisHandle;
    Indication.StatusCode = NDIS_STATUS_LINK_STATE;
    Indication.StatusBuffer = &State;
    Indication.StatusBufferSize = sizeof(State);

    NdisMIndicateStatusEx(Tunnel->NdisHandle, &Indication);
}

/* Fails a whole chain at once: paused, or no usable configuration. */
_IRQL_requires_max_(DISPATCH_LEVEL)
static VOID
SendCompleteChain(
    _In_ DS_TUNNEL *Tunnel,
    _In_ NET_BUFFER_LIST *NetBufferLists,
    _In_ NDIS_STATUS Status,
    _In_ ULONG CompleteFlags)
{
    for (NET_BUFFER_LIST *Nbl = NetBufferLists; Nbl; Nbl = NET_BUFFER_LIST_NEXT_NBL(Nbl))
        NET_BUFFER_LIST_STATUS(Nbl) = Status;

    NdisMSendNetBufferListsComplete(Tunnel->NdisHandle, NetBufferLists, CompleteFlags);
}

/* Seals one packet into a fresh frame and queues it on its shard. The packet is
 * viewed in place when its MDL is contiguous, else copied once into the scratch
 * frame; the stack's memory is never written. Only IPv4 goes through, and a
 * packet addressed to the server is dropped: once the host route is gone the
 * stack would route the driver's own datagrams back here forever. */
_IRQL_requires_max_(DISPATCH_LEVEL)
static NDIS_STATUS
SendNetBuffer(
    _In_ DS_TUNNEL *Tunnel,
    _In_ CONST DS_CONFIG *Config,
    _In_ NET_BUFFER *Nb,
    _Inout_ NET_BUFFER_LIST **Scratch,
    _Inout_updates_(DAUSOS_PORT_SLOTS) DS_SHARD *Shards)
{
    CONST ULONG Length = NET_BUFFER_DATA_LENGTH(Nb);

    if (Length < sizeof(DS_IPV4HDR) || Length > DAUSOS_MTU_LIMIT)
        return NDIS_STATUS_INVALID_LENGTH;

    CONST UCHAR *Packet = NdisGetDataBuffer(Nb, Length, NULL, 1, 0);
    if (!Packet)
    {
        /* Not contiguous: assemble it in the scratch frame. */
        if (!*Scratch)
            *Scratch = DsFrameAlloc(Tunnel->FramePool, DAUSOS_MTU_LIMIT);
        if (!*Scratch)
            return NDIS_STATUS_RESOURCES;

        Packet = NdisGetDataBuffer(Nb, Length, DsFrameData(*Scratch), 1, 0);
        if (!Packet)
            return NDIS_STATUS_RESOURCES;
    }

    if ((Packet[0] >> 4) != 4)
        return NDIS_STATUS_NOT_SUPPORTED;

    if (*(CONST ULONG UNALIGNED *)((CONST DS_IPV4HDR *)Packet)->Destination == Config->LoopGuardAddr)
        return NDIS_STATUS_INVALID_ADDRESS;

    NET_BUFFER_LIST *Frame = DsFrameAlloc(Tunnel->FramePool, DAUSOS_FRAME_OVERHEAD + Length);
    if (!Frame)
        return NDIS_STATUS_RESOURCES;

    UCHAR *Wire = DsFrameData(Frame);

    DsSessionNextNonce(Config->Session, Wire);

    if (!CryptoSeal(&Config->Session->Seal, Wire, DsAadClientToServer, Packet, Length, Wire + DAUSOS_NONCE_BYTES))
    {
        DsFrameFree(Frame);
        return NDIS_STATUS_FAILURE;
    }

    DS_SHARD *Shard = &Shards[DsFlowShard(Packet, Length, Config->SocketCount)];

    if (Shard->Tail)
        NET_BUFFER_LIST_NEXT_NBL(Shard->Tail) = Frame;
    else
        Shard->Head = Frame;
    Shard->Tail = Frame;
    Shard->Count++;
    Shard->Bytes += DAUSOS_FRAME_OVERHEAD + Length;

    return NDIS_STATUS_SUCCESS;
}

/* Packets are independent; the first failure becomes the list's status. */
_IRQL_requires_max_(DISPATCH_LEVEL)
static NDIS_STATUS
SendNetBufferList(
    _In_ DS_TUNNEL *Tunnel,
    _In_ CONST DS_CONFIG *Config,
    _In_ NET_BUFFER_LIST *Nbl,
    _Inout_ NET_BUFFER_LIST **Scratch,
    _Inout_updates_(DAUSOS_PORT_SLOTS) DS_SHARD *Shards)
{
    NDIS_STATUS Status = NDIS_STATUS_SUCCESS;

    NET_BUFFER *Packet = NET_BUFFER_LIST_FIRST_NB(Nbl);

    for (; Packet; Packet = NET_BUFFER_NEXT_NB(Packet))
    {
        CONST NDIS_STATUS NbStatus = SendNetBuffer(Tunnel, Config, Packet, Scratch, Shards);

        if (NbStatus != NDIS_STATUS_SUCCESS && Status == NDIS_STATUS_SUCCESS)
            Status = NbStatus;
    }

    return Status;
}

/* Up to DISPATCH_LEVEL, any thread, possibly on several CPUs for one adapter.
 * Fails NDIS_STATUS_PAUSED once the rundown is active, MEDIA_DISCONNECTED
 * without a usable configuration. Lists are completed synchronously as
 * soon as their packets are sealed, as TRANSFERS_NOT_PEND promised; the
 * frames leave in one batch per socket. The configuration reference and the
 * rundown are held until every socket has taken its own rundown. */
_Use_decl_annotations_
static VOID
MiniportSendNetBufferLists(
    NDIS_HANDLE MiniportAdapterContext,
    NET_BUFFER_LIST *NetBufferLists,
    NDIS_PORT_NUMBER PortNumber,
    ULONG SendFlags)
{
    UNREFERENCED_PARAMETER(PortNumber);

    DS_TUNNEL *Tunnel = MiniportAdapterContext;
    CONST ULONG CompleteFlags =
        (SendFlags & NDIS_SEND_FLAGS_DISPATCH_LEVEL) ? NDIS_SEND_COMPLETE_FLAGS_DISPATCH_LEVEL : 0;

    if (!ExAcquireRundownProtection(&Tunnel->DataPathRefs))
    {
        SendCompleteChain(Tunnel, NetBufferLists, NDIS_STATUS_PAUSED, CompleteFlags);

        return;
    }

    DS_CONFIG *Config = ConfigReference(Tunnel);

    if (!Config || !Config->Session || !Config->SocketCount || !Tunnel->Active)
    {
        SendCompleteChain(Tunnel, NetBufferLists, NDIS_STATUS_MEDIA_DISCONNECTED, CompleteFlags);
        ConfigDereference(Config);
        ExReleaseRundownProtection(&Tunnel->DataPathRefs);

        return;
    }

    NET_BUFFER_LIST *Scratch = NULL;
    DS_SHARD Shards[DAUSOS_PORT_SLOTS] = { 0 };

    while (NetBufferLists)
    {
        NET_BUFFER_LIST *Nbl = NetBufferLists;

        NetBufferLists = NET_BUFFER_LIST_NEXT_NBL(Nbl);
        NET_BUFFER_LIST_NEXT_NBL(Nbl) = NULL;

        NET_BUFFER_LIST_STATUS(Nbl) = SendNetBufferList(Tunnel, Config, Nbl, &Scratch, Shards);
        NdisMSendNetBufferListsComplete(Tunnel->NdisHandle, Nbl, CompleteFlags);
    }

    for (ULONG i = 0; i < Config->SocketCount; ++i)
        if (Shards[i].Head)
            SocketSendPackets(Config->Sockets[i], Shards[i].Head, Shards[i].Count, Shards[i].Bytes);

    if (Scratch)
    {
        RtlSecureZeroMemory(DsFrameData(Scratch), DAUSOS_MTU_LIMIT);
        DsFrameFree(Scratch);
    }

    ConfigDereference(Config);
    ExReleaseRundownProtection(&Tunnel->DataPathRefs);
}

/* The frames are the pool's own. Each was indicated holding one DataPathRefs
 * reference, released here for the whole chain so MiniportPause can wait
 * for the stack. Counted before freeing: a freed frame may be relinked on
 * another CPU at once. */
_Use_decl_annotations_
static VOID
MiniportReturnNetBufferLists(NDIS_HANDLE MiniportAdapterContext, NET_BUFFER_LIST *NetBufferLists, ULONG ReturnFlags)
{
    UNREFERENCED_PARAMETER(ReturnFlags);

    DS_TUNNEL *Tunnel = MiniportAdapterContext;
    ULONG Count = 0;

    for (NET_BUFFER_LIST *Nbl = NetBufferLists; Nbl; Nbl = NET_BUFFER_LIST_NEXT_NBL(Nbl))
        ++Count;

    DsFrameFreeChain(NetBufferLists);
    ExReleaseRundownProtectionEx(&Tunnel->DataPathRefs, Count);
}

/* No send ever pends, so there is nothing to cancel. */
_Use_decl_annotations_
static VOID
MiniportCancelSend(NDIS_HANDLE MiniportAdapterContext, VOID *CancelId)
{
    UNREFERENCED_PARAMETER(MiniportAdapterContext);
    UNREFERENCED_PARAMETER(CancelId);
}

/* MiniportOidRequest never pends. */
_Use_decl_annotations_
static VOID
MiniportCancelOidRequest(NDIS_HANDLE MiniportAdapterContext, VOID *RequestId)
{
    UNREFERENCED_PARAMETER(MiniportAdapterContext);
    UNREFERENCED_PARAMETER(RequestId);
}

_Use_decl_annotations_
static VOID
MiniportCancelDirectOidRequest(NDIS_HANDLE MiniportAdapterContext, VOID *RequestId)
{
    UNREFERENCED_PARAMETER(MiniportAdapterContext);
    UNREFERENCED_PARAMETER(RequestId);
}

/* Nothing to do without hardware; required by NDIS. */
_Use_decl_annotations_
static VOID
MiniportDevicePnPEventNotify(NDIS_HANDLE MiniportAdapterContext, NET_DEVICE_PNP_EVENT *NetDevicePnPEvent)
{
    UNREFERENCED_PARAMETER(MiniportAdapterContext);
    UNREFERENCED_PARAMETER(NetDevicePnPEvent);
}

_Use_decl_annotations_
static VOID
MiniportShutdownEx(NDIS_HANDLE MiniportAdapterContext, NDIS_SHUTDOWN_ACTION ShutdownAction)
{
    UNREFERENCED_PARAMETER(MiniportAdapterContext);
    UNREFERENCED_PARAMETER(ShutdownAction);
}

_Use_decl_annotations_
static NDIS_STATUS
MiniportDirectOidRequest(NDIS_HANDLE MiniportAdapterContext, NDIS_OID_REQUEST *OidRequest)
{
    UNREFERENCED_PARAMETER(MiniportAdapterContext);
    UNREFERENCED_PARAMETER(OidRequest);

    return NDIS_STATUS_NOT_SUPPORTED;
}

/* PASSIVE_LEVEL. Running DataPathRefs down waits for every transmit, every receive
 * callback and every frame the stack still holds, which is what NDIS asks of a
 * pausing miniport. UpdateLock keeps a configure from swapping under the wait.
 * The keepalive is stopped first, outside the lock, because KeepaliveStop()
 * blocks. NDIS also pauses before sleep and before halt. */
_Use_decl_annotations_
static NDIS_STATUS
MiniportPause(NDIS_HANDLE MiniportAdapterContext, NDIS_MINIPORT_PAUSE_PARAMETERS *PauseParameters)
{
    UNREFERENCED_PARAMETER(PauseParameters);

    DS_TUNNEL *Tunnel = MiniportAdapterContext;

    KeepaliveStop(&Tunnel->Keepalive);

    UpdateLockAcquire(Tunnel);
    ExWaitForRundownProtectionRelease(&Tunnel->DataPathRefs);
    UpdateLockRelease(Tunnel);

    return NDIS_STATUS_SUCCESS;
}

/* PASSIVE_LEVEL. Re-arms the rundown; the keepalive starts last, once its send
 * can get through. NDIS restarts on resume from sleep, so this sends a keepalive
 * on every socket then. */
_Use_decl_annotations_
static NDIS_STATUS
MiniportRestart(NDIS_HANDLE MiniportAdapterContext, NDIS_MINIPORT_RESTART_PARAMETERS *RestartParameters)
{
    UNREFERENCED_PARAMETER(RestartParameters);

    DS_TUNNEL *Tunnel = MiniportAdapterContext;

    UpdateLockAcquire(Tunnel);
    ExReInitializeRundownProtection(&Tunnel->DataPathRefs);
    UpdateLockRelease(Tunnel);

    KeepaliveStart(&Tunnel->Keepalive);

    return NDIS_STATUS_SUCCESS;
}

/* Octets only, as wire payload; everything is unicast, so directed equals total.
 * No-fence reads are fine on the 64-bit hosts the driver builds for. */
_IRQL_requires_max_(DISPATCH_LEVEL)
static VOID
FillStatistics(_In_ CONST DS_TUNNEL *Tunnel, _Out_ NDIS_STATISTICS_INFO *Stats)
{
    CONST DS_COUNTERS *C = &Tunnel->Counters;

    RtlZeroMemory(Stats, sizeof(*Stats));
    Stats->Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
    Stats->Header.Revision = NDIS_STATISTICS_INFO_REVISION_1;
    Stats->Header.Size = NDIS_SIZEOF_STATISTICS_INFO_REVISION_1;
    Stats->SupportedStatistics = DS_SUPPORTED_STATISTICS;

    Stats->ifHCOutUcastOctets = (ULONG64)ReadNoFence64(&C->SentBytes);
    Stats->ifHCOutOctets = Stats->ifHCOutUcastOctets;
    Stats->ifHCInUcastOctets = (ULONG64)ReadNoFence64(&C->ReceivedBytes);
    Stats->ifHCInOctets = Stats->ifHCInUcastOctets;
}

_IRQL_requires_max_(DISPATCH_LEVEL)
_Must_inspect_result_
static CONST DS_OID_RULE *
OidRuleFind(_In_ NDIS_OID Oid)
{
    for (ULONG i = 0; i < ARRAYSIZE(DsOidRules); ++i)
    {
        if (DsOidRules[i].Oid == Oid)
            return &DsOidRules[i];
    }

    return NULL;
}

/* Every size-like OID answers DAUSOS_MTU_LIMIT: no link header, and indicated
 * frames are always complete. Returns the number of bytes of the answer. */
_IRQL_requires_max_(DISPATCH_LEVEL)
static ULONG
OidCompose(_In_ CONST DS_TUNNEL *Tunnel, _In_ DS_OID_ANSWER Answer, _Inout_ DS_OID_VALUE *Value)
{
    switch (Answer)
    {
    case DsAnswerFrameSize:
        Value->Ulong = DAUSOS_MTU_LIMIT;
        return sizeof(Value->Ulong);

    case DsAnswerBufferSpace:
        Value->Ulong = DS_BUFFER_SPACE;
        return sizeof(Value->Ulong);

    case DsAnswerVendorId:
        Value->Ulong = DS_VENDOR_ID;
        return sizeof(Value->Ulong);

    case DsAnswerDriverVersion:
        Value->Ulong = (DAUSOS_VERSION_MAJOR << 16) | DAUSOS_VERSION_MINOR;
        return sizeof(Value->Ulong);

    case DsAnswerVendorName:
        RtlCopyMemory(Value->Text, DS_VENDOR_NAME, sizeof(DS_VENDOR_NAME));
        return sizeof(DS_VENDOR_NAME);

    case DsAnswerStatistics:
        FillStatistics(Tunnel, &Value->Statistics);
        return sizeof(Value->Statistics);

    case DsAnswerModeration:
        Value->Moderation.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
        Value->Moderation.Header.Revision = NDIS_INTERRUPT_MODERATION_PARAMETERS_REVISION_1;
        Value->Moderation.Header.Size = NDIS_SIZEOF_INTERRUPT_MODERATION_PARAMETERS_REVISION_1;
        Value->Moderation.InterruptModeration = NdisInterruptModerationNotSupported;
        return sizeof(Value->Moderation);

    default:
        return 0;
    }
}

/* Composes first, then one buffer check; BUFFER_TOO_SHORT sets BytesNeeded. */
_IRQL_requires_max_(DISPATCH_LEVEL)
static NDIS_STATUS
OidAnswer(_In_ CONST DS_TUNNEL *Tunnel, _In_opt_ CONST DS_OID_RULE *Rule, _Inout_ NDIS_OID_REQUEST *Request)
{
    CONST ULONG Avail = Request->DATA.QUERY_INFORMATION.InformationBufferLength;

    Request->DATA.QUERY_INFORMATION.BytesNeeded = 0;
    Request->DATA.QUERY_INFORMATION.BytesWritten = 0;

    if (!Rule || Rule->Answer == DsAnswerNone)
        return NDIS_STATUS_NOT_SUPPORTED;

    DS_OID_VALUE Value;

    RtlZeroMemory(&Value, sizeof(Value));

    CONST ULONG Length = OidCompose(Tunnel, Rule->Answer, &Value);

    if (Avail < Length)
    {
        Request->DATA.QUERY_INFORMATION.BytesNeeded = Length;

        return NDIS_STATUS_BUFFER_TOO_SHORT;
    }

    if (Length)
        RtlCopyMemory(Request->DATA.QUERY_INFORMATION.InformationBuffer, &Value, Length);
    Request->DATA.QUERY_INFORMATION.BytesWritten = Length;

    return NDIS_STATUS_SUCCESS;
}

/* Nothing here changes behaviour. Packet filter and lookahead are accepted because
 * NDIS sets them on every adapter and a refusal would fail the binding; interrupt
 * moderation answers INVALID_DATA as documented; a power state other than D0 is
 * logged so user space can correlate a stall with a sleep. */
_IRQL_requires_max_(DISPATCH_LEVEL)
static NDIS_STATUS
OidApply(_In_ DS_TUNNEL *Tunnel, _In_opt_ CONST DS_OID_RULE *Rule, _Inout_ NDIS_OID_REQUEST *Request)
{
    CONST ULONG Avail = Request->DATA.SET_INFORMATION.InformationBufferLength;
    ULONG Need = 0;

    Request->DATA.SET_INFORMATION.BytesNeeded = 0;
    Request->DATA.SET_INFORMATION.BytesRead = 0;

    if (!Rule || Rule->Action == DsActionNone)
        return NDIS_STATUS_NOT_SUPPORTED;

    if (Rule->Action == DsActionReject)
        return NDIS_STATUS_INVALID_DATA;

    if (Rule->Action == DsActionAcceptUlong)
        Need = sizeof(ULONG);
    else if (Rule->Action == DsActionPower)
        Need = sizeof(NDIS_DEVICE_POWER_STATE);

    if (Avail < Need)
    {
        Request->DATA.SET_INFORMATION.BytesNeeded = Need;

        return NDIS_STATUS_INVALID_LENGTH;
    }

    if (Rule->Action == DsActionPower)
    {
        CONST NDIS_DEVICE_POWER_STATE *State = Request->DATA.SET_INFORMATION.InformationBuffer;

        if (*State != NdisDeviceStateD0)
            LogWrite(Tunnel, DAUSOS_LOG_INFO, "entering low power state");
    }

    Request->DATA.SET_INFORMATION.BytesRead = Need ? Need : Avail;

    return NDIS_STATUS_SUCCESS;
}

/* Query and statistics share a handler because OID_GEN_STATISTICS arrives as
 * either. Everything completes synchronously. */
_Use_decl_annotations_
static NDIS_STATUS
MiniportOidRequest(NDIS_HANDLE MiniportAdapterContext, NDIS_OID_REQUEST *OidRequest)
{
    DS_TUNNEL *Tunnel = MiniportAdapterContext;
    CONST NDIS_REQUEST_TYPE Type = OidRequest->RequestType;

    if (Type == NdisRequestSetInformation)
        return OidApply(Tunnel, OidRuleFind(OidRequest->DATA.SET_INFORMATION.Oid), OidRequest);

    if (Type == NdisRequestQueryInformation || Type == NdisRequestQueryStatistics)
        return OidAnswer(Tunnel, OidRuleFind(OidRequest->DATA.QUERY_INFORMATION.Oid), OidRequest);

    return NDIS_STATUS_NOT_SUPPORTED;
}

/* NO_HALT_ON_SUSPEND: sockets and keys survive sleep. SURPRISE_REMOVE_OK and
 * no hang check: there is no hardware. PASSIVE_LEVEL. */
_IRQL_requires_max_(PASSIVE_LEVEL)
static NDIS_STATUS
SetRegistrationAttributes(_In_ DS_TUNNEL *Tunnel)
{
    NDIS_MINIPORT_ADAPTER_REGISTRATION_ATTRIBUTES Attr = { 0 };

    Attr.Header.Type = NDIS_OBJECT_TYPE_MINIPORT_ADAPTER_REGISTRATION_ATTRIBUTES;
    Attr.Header.Revision = NDIS_MINIPORT_ADAPTER_REGISTRATION_ATTRIBUTES_REVISION_2;
    Attr.Header.Size = NDIS_SIZEOF_MINIPORT_ADAPTER_REGISTRATION_ATTRIBUTES_REVISION_2;
    Attr.MiniportAdapterContext = Tunnel;
    Attr.AttributeFlags = NDIS_MINIPORT_ATTRIBUTES_NO_HALT_ON_SUSPEND | NDIS_MINIPORT_ATTRIBUTES_SURPRISE_REMOVE_OK;
    Attr.CheckForHangTimeInSeconds = 0;
    Attr.InterfaceType = NdisInterfaceInternal;

    return NdisMSetMiniportAttributes(Tunnel->NdisHandle, (NDIS_MINIPORT_ADAPTER_ATTRIBUTES *)&Attr);
}

/* NdisMediumIP: raw IPv4 with no link header, like a TUN device. MTU and
 * lookahead at the ceiling; user space sets the per-session MTU on the
 * interface. Starts disconnected until TunnelSetLinkState() says otherwise.
 * PASSIVE_LEVEL. */
_IRQL_requires_max_(PASSIVE_LEVEL)
static NDIS_STATUS
SetGeneralAttributes(_In_ DS_TUNNEL *Tunnel)
{
    NDIS_PM_CAPABILITIES Pm = { 0 };

    Pm.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
    Pm.Header.Revision = NDIS_PM_CAPABILITIES_REVISION_2;
    Pm.Header.Size = NDIS_SIZEOF_NDIS_PM_CAPABILITIES_REVISION_2;
    Pm.MinMagicPacketWakeUp = NdisDeviceStateUnspecified;
    Pm.MinPatternWakeUp = NdisDeviceStateUnspecified;
    Pm.MinLinkChangeWakeUp = NdisDeviceStateUnspecified;

    NDIS_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES Attr = { 0 };

    Attr.Header.Type = NDIS_OBJECT_TYPE_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES;
    Attr.Header.Revision = NDIS_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES_REVISION_2;
    Attr.Header.Size = NDIS_SIZEOF_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES_REVISION_2;
    Attr.MediaType = NdisMediumIP;
    Attr.PhysicalMediumType = NdisPhysicalMediumUnspecified;
    Attr.IfType = IF_TYPE_PROP_VIRTUAL;
    Attr.IfConnectorPresent = FALSE;
    Attr.AccessType = NET_IF_ACCESS_BROADCAST;
    Attr.DirectionType = NET_IF_DIRECTION_SENDRECEIVE;
    Attr.ConnectionType = NET_IF_CONNECTION_DEDICATED;

    Attr.MtuSize = DAUSOS_MTU_LIMIT;
    Attr.LookaheadSize = DAUSOS_MTU_LIMIT;

    Attr.MediaConnectState = MediaConnectStateDisconnected;
    Attr.MediaDuplexState = MediaDuplexStateFull;
    Attr.XmitLinkSpeed = Attr.MaxXmitLinkSpeed = DS_LINK_SPEED;
    Attr.RcvLinkSpeed = Attr.MaxRcvLinkSpeed = DS_LINK_SPEED;
    Attr.AutoNegotiationFlags = DS_AUTO_NEGOTIATION_FLAGS;
    Attr.SupportedPauseFunctions = NdisPauseFunctionsUnsupported;

    Attr.MacOptions = DS_MAC_OPTIONS;
    Attr.SupportedPacketFilters = DS_PACKET_FILTERS;
    Attr.SupportedStatistics = DS_SUPPORTED_STATISTICS;
    Attr.SupportedOidList = DsOidList;
    Attr.SupportedOidListLength = sizeof(DsOidList);
    Attr.PowerManagementCapabilitiesEx = &Pm;

    return NdisMSetMiniportAttributes(Tunnel->NdisHandle, (NDIS_MINIPORT_ADAPTER_ATTRIBUTES *)&Attr);
}

/* For a tunnel nothing can reach: a failed initialisation, or halt after NULL was
 * installed. No frame is outstanding: sends were waited for by SocketClose(),
 * indicated frames by the pause before every halt. */
_IRQL_requires_max_(PASSIVE_LEVEL)
static VOID
TunnelDestroy(_In_ __drv_freesMem(Mem) DS_TUNNEL *Tunnel)
{
    if (Tunnel->Config)
        ConfigDiscard(Tunnel->Config);

    DsFramePoolDestroy(Tunnel->FramePool);
    DsFree(Tunnel);
}

/* PASSIVE_LEVEL. The tunnel is attached to the control registry only once it is
 * complete, so an IOCTL never finds a half-built one. On failure everything is
 * unwound here and NDIS does not call MiniportHaltEx. */
_Use_decl_annotations_
static NDIS_STATUS
MiniportInitializeEx(
    NDIS_HANDLE NdisMiniportHandle,
    NDIS_HANDLE MiniportDriverContext,
    NDIS_MINIPORT_INIT_PARAMETERS *MiniportInitParameters)
{
    UNREFERENCED_PARAMETER(MiniportDriverContext);

    DS_TUNNEL *Tunnel = DsAllocZero(sizeof(*Tunnel));
    if (!Tunnel)
        return NDIS_STATUS_RESOURCES;

    Tunnel->NdisHandle = NdisMiniportHandle;
    Tunnel->Luid = MiniportInitParameters->NetLuid;
    ExInitializePushLock(&Tunnel->UpdateLock);
    ExInitializeRundownProtection(&Tunnel->ControlRefs);

    KeepaliveInit(&Tunnel->Keepalive, Tunnel);

    /* NDIS starts every adapter paused: run the rundown down so transmits
     * fail until MiniportRestart re-arms it. */
    ExInitializeRundownProtection(&Tunnel->DataPathRefs);
    ExWaitForRundownProtectionRelease(&Tunnel->DataPathRefs);
    ExRundownCompleted(&Tunnel->DataPathRefs);

    NTSTATUS Status = DsFramePoolCreate(NdisMiniportHandle, &Tunnel->FramePool);

    if (NT_SUCCESS(Status))
        Status = ConfigCreate(Tunnel, &Tunnel->Config);

    NDIS_STATUS NdisStatus = NDIS_STATUS_FAILURE;

    if (Status == STATUS_INSUFFICIENT_RESOURCES)
        NdisStatus = NDIS_STATUS_RESOURCES;
    else if (NT_SUCCESS(Status))
        NdisStatus = SetRegistrationAttributes(Tunnel);

    if (NdisStatus == NDIS_STATUS_SUCCESS)
        NdisStatus = SetGeneralAttributes(Tunnel);

    if (NdisStatus != NDIS_STATUS_SUCCESS)
    {
        TunnelDestroy(Tunnel);

        return NdisStatus;
    }

    if (!NT_SUCCESS(ControlDeviceAddRef()))
    {
        TunnelDestroy(Tunnel);

        return NDIS_STATUS_RESOURCES;
    }

    ControlAttachTunnel(Tunnel);
    LogWrite(Tunnel, DAUSOS_LOG_INFO, "tunnel created");

    return NDIS_STATUS_SUCCESS;
}

/* PASSIVE_LEVEL; NDIS has paused the adapter, so nothing is in flight. Detach from
 * the registry and wait for control requests, then install NULL, which waits
 * for the last reader, closes the sockets and releases the keys. */
_Use_decl_annotations_
static VOID
MiniportHaltEx(NDIS_HANDLE MiniportAdapterContext, NDIS_HALT_ACTION HaltAction)
{
    UNREFERENCED_PARAMETER(HaltAction);

    DS_TUNNEL *Tunnel = MiniportAdapterContext;

    ControlDetachTunnel(Tunnel);
    KeepaliveStop(&Tunnel->Keepalive);

    UpdateLockAcquire(Tunnel);
    Tunnel->Active = FALSE;
    ConfigInstall(Tunnel, NULL);
    if (Tunnel->ClientProcess)
    {
        ObDereferenceObject(Tunnel->ClientProcess);
        Tunnel->ClientProcess = NULL;
    }
    UpdateLockRelease(Tunnel);

    TunnelDestroy(Tunnel);

    ControlDeviceRelease();
}

/* Called from inside NdisMRegisterMiniportDriver(), before any adapter exists;
 * hands the driver handle to the control plane that early so the first adapter
 * can create the control device. */
_Use_decl_annotations_
static NDIS_STATUS
MiniportSetOptions(NDIS_HANDLE NdisDriverHandle, NDIS_HANDLE DriverContext)
{
    UNREFERENCED_PARAMETER(DriverContext);

    ControlSetDriverHandle(NdisDriverHandle);

    return NDIS_STATUS_SUCCESS;
}

/* NDIS 6.30 is the contract. Every required handler is installed, several of
 * them empty, since NDIS rejects a NULL one. DriverUnload goes here rather
 * than on the driver object so NDIS runs it after the last halt. PASSIVE_LEVEL. */
_Use_decl_annotations_
NTSTATUS
MiniportDriverRegister(DRIVER_OBJECT *DriverObject, UNICODE_STRING *RegistryPath, NDIS_HANDLE *MiniportDriverHandle)
{
    NDIS_MINIPORT_DRIVER_CHARACTERISTICS Ch = { 0 };

    *MiniportDriverHandle = NULL;

    for (ULONG i = 0; i < ARRAYSIZE(DsOidRules); ++i)
        DsOidList[i] = DsOidRules[i].Oid;

    Ch.Header.Type = NDIS_OBJECT_TYPE_MINIPORT_DRIVER_CHARACTERISTICS;
    Ch.Header.Revision = NDIS_MINIPORT_DRIVER_CHARACTERISTICS_REVISION_2;
    Ch.Header.Size = NDIS_SIZEOF_MINIPORT_DRIVER_CHARACTERISTICS_REVISION_2;
    Ch.MajorNdisVersion = 6;
    Ch.MinorNdisVersion = 30;
    Ch.MajorDriverVersion = DAUSOS_VERSION_MAJOR;
    Ch.MinorDriverVersion = DAUSOS_VERSION_MINOR;
    Ch.SetOptionsHandler = MiniportSetOptions;
    Ch.InitializeHandlerEx = MiniportInitializeEx;
    Ch.HaltHandlerEx = MiniportHaltEx;
    Ch.UnloadHandler = DriverUnload;
    Ch.PauseHandler = MiniportPause;
    Ch.RestartHandler = MiniportRestart;
    Ch.OidRequestHandler = MiniportOidRequest;
    Ch.SendNetBufferListsHandler = MiniportSendNetBufferLists;
    Ch.ReturnNetBufferListsHandler = MiniportReturnNetBufferLists;
    Ch.CancelSendHandler = MiniportCancelSend;
    Ch.DevicePnPEventNotifyHandler = MiniportDevicePnPEventNotify;
    Ch.ShutdownHandlerEx = MiniportShutdownEx;
    Ch.CancelOidRequestHandler = MiniportCancelOidRequest;
    Ch.DirectOidRequestHandler = MiniportDirectOidRequest;
    Ch.CancelDirectOidRequestHandler = MiniportCancelDirectOidRequest;

    CONST NDIS_STATUS Status =
        NdisMRegisterMiniportDriver(DriverObject, RegistryPath, NULL, &Ch, MiniportDriverHandle);

    return Status == NDIS_STATUS_SUCCESS ? STATUS_SUCCESS : (NTSTATUS)Status;
}

_Use_decl_annotations_
VOID
MiniportDriverDeregister(NDIS_HANDLE MiniportDriverHandle)
{
    if (MiniportDriverHandle)
        NdisMDeregisterMiniportDriver(MiniportDriverHandle);
}

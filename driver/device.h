/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 Netflow UAB (Surfshark)
 *
 * Private state of one tunnel adapter and the interfaces between the source
 * files. The control plane (IOCTLs, PnP) runs at PASSIVE_LEVEL under
 * DS_TUNNEL.UpdateLock and is the only writer of configuration. The data
 * path runs at up to DISPATCH_LEVEL, never blocks and never takes
 * UpdateLock: it reads an immutable DS_CONFIG behind a reference count, and
 * the control plane swaps the pointer and waits for readers to drain before
 * tearing the old one down. DataPathRefs lets MiniportPause wait for
 * transmits, receives and indicated frames; ControlRefs lets MiniportHaltEx
 * wait for control requests.
 */

#pragma once

#include "keepalive.h"
#include "logging.h"
#include "memory.h"
#include "session.h"
#include <ntifs.h>
#include <wdm.h>
#include <ndis.h>

typedef struct _DS_SOCKET DS_SOCKET;

/* The fixed IPv4 header. The medium is NdisMediumIP, so every packet starts
 * with it; packed so it can be laid over packet memory. */
#pragma pack(push, 1)
typedef struct _DS_IPV4HDR
{
    UCHAR VersionIhl;
    UCHAR TypeOfService;
    USHORT TotalLength;
    USHORT Identification;
    USHORT FragmentOffset;
    UCHAR TimeToLive;
    UCHAR Protocol;
    USHORT HeaderChecksum;
    UCHAR Source[4];
    UCHAR Destination[4];
} DS_IPV4HDR;
#pragma pack(pop)

#define DS_IPPROTO_TCP 6
#define DS_IPPROTO_UDP 17

/* Immutable snapshot of everything the data path needs. Built by control.c,
 * published with ConfigInstall(), never modified while in use; a configure
 * builds a new one and retires the old one once its readers have drained. */
typedef struct _DS_CONFIG
{
    LONG volatile RefCount; /* the tunnel's pointer plus one per reader */
    KEVENT Drained;         /* set by the last dereference */
    DS_TUNNEL *Tunnel;

    DS_SESSION *Session; /* NULL until keys are installed */

    ULONG SocketCount;
    DS_SOCKET *Sockets[DAUSOS_PORT_SLOTS]; /* indexed by the flow hash */
    USHORT Ports[DAUSOS_PORT_SLOTS];       /* host order, same order as Sockets */
    SOCKADDR_INET Server;
    ULONG LoopGuardAddr;      /* Server's IPv4 address, network order; 0 for IPv6 */
    ULONG KeepaliveSeconds;   /* 0 for no timer */
    BOOLEAN SocketsInherited; /* taken over from the replaced configuration */
} DS_CONFIG;

/* Wire bytes that made it through, interlocked adds from the data path, plain
 * loads from OID queries and STATUS. */
typedef struct _DS_COUNTERS
{
    LONG64 SentBytes;
    LONG64 ReceivedBytes;
} DS_COUNTERS;

/* One adapter: the miniport context, allocated by MiniportInitializeEx and
 * freed by MiniportHaltEx. */
struct _DS_TUNNEL
{
    LIST_ENTRY Link;            /* control.c's list of live tunnels */
    EX_RUNDOWN_REF ControlRefs; /* held by every control request; halt waits */

    NDIS_HANDLE NdisHandle;
    NDIS_HANDLE FramePool;
    NET_LUID Luid;          /* what user space names the tunnel by */
    PEPROCESS ClientProcess; /* WSK socket owner, so the firewall sees the client */

    /* Held by every transmit, every receive callback and every indicated
     * frame the stack has not returned; pause waits on it. */
    EX_RUNDOWN_REF DataPathRefs;

    /* Serialises configure, activate, halt, pause and restart. */
    EX_PUSH_LOCK UpdateLock;

    /* Guards only the Config pointer swap. */
    EX_SPIN_LOCK ConfigLock;
    DS_CONFIG *Config;

    BOOLEAN Active;

    DS_COUNTERS Counters;

    ULONG64 LogRatelimitAt;

    DS_KEEPALIVE Keepalive;
};

/* Up to DISPATCH_LEVEL. NULL once halt has retired the last configuration.
 * Pair with ConfigDereference() on every path. */
_IRQL_requires_max_(DISPATCH_LEVEL)
_Must_inspect_result_
_Post_maybenull_
DS_CONFIG *
ConfigReference(_In_ DS_TUNNEL *Tunnel);

_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
ConfigDereference(_In_opt_ DS_CONFIG *Config);

/* An empty configuration with one reference, the one the tunnel will own. */
_IRQL_requires_max_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
ConfigCreate(_In_ DS_TUNNEL *Tunnel, _Outptr_result_nullonfailure_ DS_CONFIG **Config);

/* Closes the sockets it still owns and drops its key references. Only for a
 * configuration with no readers; blocks in SocketClose(). */
_IRQL_requires_max_(PASSIVE_LEVEL)
VOID
ConfigDiscard(_In_ __drv_freesMem(Mem) DS_CONFIG *Config);

/* Swaps the pointer, then blocks until every reader of the old configuration
 * has dropped it before tearing it down; inherited sockets are left open.
 * NULL leaves the tunnel without one. UpdateLock held. */
_IRQL_requires_max_(PASSIVE_LEVEL)
_Requires_lock_held_(Tunnel->UpdateLock)
VOID
ConfigInstall(_In_ DS_TUNNEL *Tunnel, _In_opt_ __drv_aliasesMem DS_CONFIG *Config);

/* Socket index for a packet: murmur3 fmix32 over source XOR destination
 * address and, for TCP and UDP with the ports present, source XOR
 * destination port, modulo Shards. Symmetric, so both directions of a flow
 * use one port; part of the protocol, every implementation computes it the
 * same. The caller has checked for a full IPv4 header. */
_IRQL_requires_max_(DISPATCH_LEVEL)
static inline ULONG
DsFlowShard(_In_reads_bytes_(Length) CONST UCHAR *Packet, _In_ ULONG Length, _In_ ULONG Shards)
{
    if (Shards <= 1)
        return 0;

    CONST DS_IPV4HDR *Ip = (CONST DS_IPV4HDR *)Packet;

    ULONG H = (((ULONG)Ip->Source[0] << 24) | ((ULONG)Ip->Source[1] << 16) | ((ULONG)Ip->Source[2] << 8) |
               (ULONG)Ip->Source[3]) ^
              (((ULONG)Ip->Destination[0] << 24) | ((ULONG)Ip->Destination[1] << 16) |
               ((ULONG)Ip->Destination[2] << 8) | (ULONG)Ip->Destination[3]);

    if (Ip->Protocol == DS_IPPROTO_TCP || Ip->Protocol == DS_IPPROTO_UDP)
    {
        CONST ULONG Ihl = (ULONG)(Ip->VersionIhl & 0x0f) << 2;

        if (Ihl + 4 <= Length)
            H ^= (((ULONG)Packet[Ihl] << 8) | (ULONG)Packet[Ihl + 1]) ^
                 (((ULONG)Packet[Ihl + 2] << 8) | (ULONG)Packet[Ihl + 3]);
    }

    H ^= H >> 16;
    H *= 0x85ebca6b;
    H ^= H >> 13;
    H *= 0xc2b2ae35;
    H ^= H >> 16;

    return H % Shards;
}

/* Connected when activated with a key and at least one socket, disconnected
 * otherwise; called after every configure and activate. Up to APC_LEVEL. */
_IRQL_requires_max_(APC_LEVEL)
VOID
TunnelSetLinkState(_Inout_ DS_TUNNEL *Tunnel);

/* Defined in main.c; installed as the miniport unload handler. */
MINIPORT_UNLOAD DriverUnload;

/* After this returns NDIS may initialise adapters, so everything they need
 * must already be up. PASSIVE_LEVEL. */
_IRQL_requires_max_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
MiniportDriverRegister(
    _In_ DRIVER_OBJECT *DriverObject,
    _In_ UNICODE_STRING *RegistryPath,
    _Out_ NDIS_HANDLE *MiniportDriverHandle);

_IRQL_requires_max_(PASSIVE_LEVEL)
VOID
MiniportDriverDeregister(_In_opt_ NDIS_HANDLE MiniportDriverHandle);

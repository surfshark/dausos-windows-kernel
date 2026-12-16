/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 Netflow UAB (Surfshark)
 *
 * WSK datagram sockets, one per server port, and the receive half of the
 * data path. A socket belongs to a configuration; the tunnel outlives every
 * socket. */

#pragma once

#include "device.h"
#include <wsk.h>

/* SO_RCVBUF and SO_SNDBUF; the stack's defaults drop under a burst. */
#define DS_SOCKET_BUFFER_BYTES (7u << 20)

/* One UDP socket bound to one server port. IoRefs is held by every send
 * until WSK completes it and by the receive callback for its duration;
 * SocketClose() waits on it before closing Sock. CloseIrp is allocated at
 * create time so a close can never fail for want of an IRP. Server is the
 * destination of every send and the only accepted sender. Index is the
 * position in DS_CONFIG.Sockets and the server's port list. */
struct _DS_SOCKET
{
    WSK_SOCKET *Sock;
    IRP *CloseIrp;
    DS_TUNNEL *Tunnel;
    EX_RUNDOWN_REF IoRefs;
    SOCKADDR_INET Server;
    ULONG Index;
};

/* Opens, configures and binds one socket; it may receive the moment this
 * returns. PASSIVE_LEVEL, blocks; nothing is left open on failure. */
_IRQL_requires_max_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
SocketCreate(
    _In_ DS_TUNNEL *Tunnel,
    _In_ CONST SOCKADDR_INET *Server,
    _In_ ULONG Index,
    _Outptr_result_nullonfailure_ DS_SOCKET **Socket);

/* Waits out the socket's users, closes and frees it; accepts NULL or a
 * half-built socket. Blocks. */
_IRQL_requires_max_(APC_LEVEL)
VOID
SocketClose(_Frees_ptr_opt_ DS_SOCKET *Socket);

/* Sends a chain of sealed frames as one batch; the frames are consumed
 * whether or not the send succeeds. Up to DISPATCH_LEVEL. */
_IRQL_requires_max_(DISPATCH_LEVEL)
NTSTATUS
SocketSendPackets(
    _In_ DS_SOCKET *Socket,
    _In_ __drv_aliasesMem NET_BUFFER_LIST *First,
    _In_ ULONG Count,
    _In_ ULONG64 Bytes);

/* Registers with WSK on first use, not in DriverEntry: capturing the
 * provider waits for the WSK subsystem, which at boot may come up after
 * this driver. Idempotent. PASSIVE_LEVEL. */
_IRQL_requires_max_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
WskStart(VOID);

/* Releases the registration. DriverUnload, after every socket is closed. */
_IRQL_requires_max_(PASSIVE_LEVEL)
VOID
WskStop(VOID);

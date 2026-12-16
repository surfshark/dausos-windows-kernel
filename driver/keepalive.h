/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 Netflow UAB (Surfshark)
 *
 * The keepalive: an empty sealed frame on every socket, on a timer and on
 * demand. The server authenticates it and records the sender as that port's
 * return address, which opens the NAT mapping without any stack traffic. */

#pragma once

#include "logging.h"

typedef struct _DS_KEEPALIVE
{
    DS_TUNNEL *Tunnel;
    KTIMER Timer;
    KDPC Dpc;
    /* Guards Running together with the timer set or DPC insert that depends on it. */
    KSPIN_LOCK Lock;
    /* FALSE between KeepaliveStop() and KeepaliveStart(). */
    BOOLEAN Running;
    /* DPC instances waiting to send; keeps two from sending at once. */
    LONG volatile Requests;
} DS_KEEPALIVE;

_IRQL_requires_max_(PASSIVE_LEVEL)
VOID
KeepaliveInit(_Out_ DS_KEEPALIVE *Keepalive, _In_ DS_TUNNEL *Tunnel);

/* MiniportRestart: lets keepalives run and sends the first one. */
_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
KeepaliveStart(_Inout_ DS_KEEPALIVE *Keepalive);

/* MiniportPause and MiniportHaltEx: on return the timer is idle and the DPC
 * neither queued nor running. Blocks; no locks held. */
_IRQL_requires_max_(PASSIVE_LEVEL)
VOID
KeepaliveStop(_Inout_ DS_KEEPALIVE *Keepalive);

/* Sends a keepalive on every socket from the DPC and restarts the timer.
 * Does nothing while stopped. */
_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
KeepaliveKick(_Inout_ DS_KEEPALIVE *Keepalive);

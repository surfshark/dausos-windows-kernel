/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 Netflow UAB (Surfshark)
 *
 * The control device and the registry of live tunnels it dispatches to.
 * There is one device for the whole driver; every request names its adapter
 * by NET_LUID, and the rundown on each tunnel keeps it alive for the
 * request's duration. */

#pragma once

#include "device.h"

/* DriverEntry, before the miniport driver is registered. */
_IRQL_requires_max_(PASSIVE_LEVEL)
VOID
ControlInit(VOID);

/* MiniportSetOptions and DriverEntry; the handle the device is created against. */
_IRQL_requires_max_(PASSIVE_LEVEL)
VOID
ControlSetDriverHandle(_In_ NDIS_HANDLE MiniportDriverHandle);

/* MiniportInitializeEx: counts one adapter in, creating \Device\DausosControl
 * on the first (SYSTEM and Administrators only). On failure the adapter must
 * not start. */
_IRQL_requires_max_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
ControlDeviceAddRef(VOID);

/* MiniportHaltEx: counts one adapter out, destroying the device on the last. */
_IRQL_requires_max_(PASSIVE_LEVEL)
VOID
ControlDeviceRelease(VOID);

/* Idempotent; DriverUnload backstop. */
_IRQL_requires_max_(PASSIVE_LEVEL)
VOID
ControlDeregister(VOID);

/* The last step of MiniportInitializeEx, so no request sees a half-built tunnel. */
_IRQL_requires_max_(PASSIVE_LEVEL)
VOID
ControlAttachTunnel(_Inout_ DS_TUNNEL *Tunnel);

/* The first step of MiniportHaltEx: removes the tunnel and waits for every
 * request that found it. Blocks. */
_IRQL_requires_max_(PASSIVE_LEVEL)
VOID
ControlDetachTunnel(_Inout_ DS_TUNNEL *Tunnel);

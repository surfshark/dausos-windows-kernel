/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 Netflow UAB (Surfshark)
 *
 * Driver logging over ETW TraceLogging: one event per line, carrying the
 * tunnel's NET_LUID, a level and the text. Nothing is buffered or blocks;
 * with no consumer listening, ETW drops the line. */

#pragma once

#include "../include/dausos_protocol.h"

typedef struct _DS_TUNNEL DS_TUNNEL;

/* Registers the ETW provider from DriverEntry. Logging is inert if it fails. */
_IRQL_requires_max_(PASSIVE_LEVEL)
NTSTATUS
LogProviderRegister(VOID);

_IRQL_requires_max_(PASSIVE_LEVEL)
VOID
LogProviderUnregister(VOID);

/* Emits one event. For state changes, not per-packet paths. A NULL tunnel
 * does nothing. */
_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
LogWrite(_Inout_opt_ DS_TUNNEL *Tunnel, _In_ DAUSOS_LOG_LEVEL Level, _In_z_ _Printf_format_string_ CONST CHAR *Format, ...);

/* LogWrite() at most once a second per tunnel, for per-packet error paths. */
_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
LogWriteRatelimited(
    _Inout_opt_ DS_TUNNEL *Tunnel,
    _In_ DAUSOS_LOG_LEVEL Level,
    _In_z_ _Printf_format_string_ CONST CHAR *Format,
    ...);

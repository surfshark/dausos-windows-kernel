/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 Netflow UAB (Surfshark)
 *
 * Driver logging over ETW TraceLogging. */

#include "logging.h"
#include "device.h"
#include <ntstrsafe.h>
#include <wmistr.h>
#include <evntrace.h>
#include <TraceLoggingProvider.h>

/* One second in the 100 ns units of KeQueryInterruptTime(). */
#define DS_LOG_RATELIMIT_INTERVAL (1 * 10000000ull) /* one second in 100ns units */

#define DS_LOG_TEXT_MAX 188

/* The provider GUID the user-space consumer enables. */
TRACELOGGING_DEFINE_PROVIDER(
    DausosTraceProvider,
    "Surfshark-Dausos",
    (0xc9b4e2a1, 0x7f3d, 0x4a8e, 0xb6, 0xc5, 0x0d, 0x1e, 0x2f, 0x3a, 0x4b, 0x5c));

/* TraceLoggingLevel() takes only a compile-time constant, so each level has
 * its own write site. */
#define DS_LOG_EMIT(EtwLevel) \
    TraceLoggingWrite( \
        DausosTraceProvider, \
        "Log", \
        TraceLoggingLevel(EtwLevel), \
        TraceLoggingUInt64(Luid, "Luid"), \
        TraceLoggingString(Text, "Message"))

_Use_decl_annotations_
NTSTATUS
LogProviderRegister(VOID)
{
    return TraceLoggingRegister(DausosTraceProvider);
}

_Use_decl_annotations_
VOID
LogProviderUnregister(VOID)
{
    TraceLoggingUnregister(DausosTraceProvider);
}

/* Formats on the stack, which is non-paged as ETW requires at DISPATCH_LEVEL. */
_IRQL_requires_max_(DISPATCH_LEVEL)
static VOID
LogEmitV(ULONG64 Luid, DAUSOS_LOG_LEVEL Level, CONST CHAR *Format, va_list Args)
{
    CHAR Text[DS_LOG_TEXT_MAX];

    if (!NT_SUCCESS(RtlStringCchVPrintfA(Text, ARRAYSIZE(Text), Format, Args)))
        Text[ARRAYSIZE(Text) - 1] = '\0';

    switch (Level)
    {
    case DAUSOS_LOG_ERROR:
        DS_LOG_EMIT(TRACE_LEVEL_ERROR);
        break;
    case DAUSOS_LOG_WARNING:
        DS_LOG_EMIT(TRACE_LEVEL_WARNING);
        break;
    default:
        DS_LOG_EMIT(TRACE_LEVEL_INFORMATION);
        break;
    }
}

_Use_decl_annotations_
VOID
LogWrite(DS_TUNNEL *Tunnel, DAUSOS_LOG_LEVEL Level, CONST CHAR *Format, ...)
{
    if (!Tunnel)
        return;

    va_list Args;

    va_start(Args, Format);
    LogEmitV(Tunnel->Luid.Value, Level, Format, Args);
    va_end(Args);
}

_Use_decl_annotations_
VOID
LogWriteRatelimited(DS_TUNNEL *Tunnel, DAUSOS_LOG_LEVEL Level, CONST CHAR *Format, ...)
{
    if (!Tunnel)
        return;

    CONST ULONG64 Now = KeQueryInterruptTime();
    CONST ULONG64 Last = (ULONG64)ReadULong64NoFence(&Tunnel->LogRatelimitAt);

    if (Now - Last < DS_LOG_RATELIMIT_INTERVAL)
        return;
    WriteULong64NoFence(&Tunnel->LogRatelimitAt, Now);

    va_list Args;

    va_start(Args, Format);
    LogEmitV(Tunnel->Luid.Value, Level, Format, Args);
    va_end(Args);
}

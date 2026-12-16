/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 Netflow UAB (Surfshark)
 *
 * The keepalive timer and its DPC. Everything is sent from the DPC, which
 * the timer and KeepaliveKick() queue; the DPC sets the timer again, so every
 * keepalive restarts the interval. */

#include "keepalive.h"
#include "device.h"
#include "crypto.h"
#include "socket.h"

/* A relative KTIMER due time counts 100 ns units. */
#define DS_TICKS_PER_SECOND (10LL * 1000 * 1000)

/* How late the timer may fire so the system can batch it, in milliseconds. */
#define DS_KEEPALIVE_TOLERANCE_MS 500

static KDEFERRED_ROUTINE KeepaliveDpcRoutine;

/* Seals an empty frame per socket and sends it, under the same gates as
 * MiniportSendNetBufferLists(). Each socket needs its own nonce: the server
 * keeps one replay window per session. Keepalives are not counted as sent
 * bytes. Up to DISPATCH_LEVEL. */
_IRQL_requires_max_(DISPATCH_LEVEL)
static VOID
KeepaliveSend(_In_ DS_TUNNEL *Tunnel)
{
    if (!ExAcquireRundownProtection(&Tunnel->DataPathRefs))
        return;

    DS_CONFIG *Config = ConfigReference(Tunnel);

    if (Config && Config->Session && Config->SocketCount && Tunnel->Active)
    {
        for (ULONG i = 0; i < Config->SocketCount; ++i)
        {
            NET_BUFFER_LIST *Frame = DsFrameAlloc(Tunnel->FramePool, DAUSOS_FRAME_OVERHEAD);
            if (!Frame)
                break;

            UCHAR *Wire = DsFrameData(Frame);

            DsSessionNextNonce(Config->Session, Wire);

            /* No plaintext: the source is never read, it only has to be a valid pointer. */
            if (!CryptoSeal(&Config->Session->Seal, Wire, DsAadClientToServer, Wire, 0, Wire + DAUSOS_NONCE_BYTES))
            {
                DsFrameFree(Frame);
                break;
            }

            SocketSendPackets(Config->Sockets[i], Frame, 1, 0);
        }
    }

    ConfigDereference(Config);
    ExReleaseRundownProtection(&Tunnel->DataPathRefs);
}

/* Sets the timer one interval ahead, or cancels it when no interval is
 * configured. Does nothing while stopped. */
_IRQL_requires_max_(DISPATCH_LEVEL)
static VOID
KeepaliveArm(_Inout_ DS_KEEPALIVE *Keepalive)
{
    DS_CONFIG *Config = ConfigReference(Keepalive->Tunnel);
    CONST ULONG Seconds = Config ? Config->KeepaliveSeconds : 0;

    ConfigDereference(Config);

    KIRQL Irql;

    KeAcquireSpinLock(&Keepalive->Lock, &Irql);
    if (Keepalive->Running)
    {
        if (Seconds)
        {
            LARGE_INTEGER Due;

            Due.QuadPart = -((LONG64)Seconds * DS_TICKS_PER_SECOND);
            KeSetCoalescableTimer(&Keepalive->Timer, Due, 0, DS_KEEPALIVE_TOLERANCE_MS, &Keepalive->Dpc);
        }
        else
        {
            KeCancelTimer(&Keepalive->Timer);
        }
    }
    KeReleaseSpinLock(&Keepalive->Lock, Irql);
}

/* A DPC can be queued again while it runs and then run on another CPU;
 * Requests makes the instance that is already sending serve the new request
 * instead. */
_Use_decl_annotations_
static VOID
KeepaliveDpcRoutine(KDPC *Dpc, VOID *DeferredContext, VOID *SystemArgument1, VOID *SystemArgument2)
{
    UNREFERENCED_PARAMETER(Dpc);
    UNREFERENCED_PARAMETER(SystemArgument1);
    UNREFERENCED_PARAMETER(SystemArgument2);
    _Analysis_assume_(DeferredContext != NULL);

    DS_KEEPALIVE *Keepalive = DeferredContext;

    if (InterlockedIncrement(&Keepalive->Requests) != 1)
        return;

    do
    {
        KeepaliveSend(Keepalive->Tunnel);
    } while (InterlockedDecrement(&Keepalive->Requests) != 0);

    KeepaliveArm(Keepalive);
}

_Use_decl_annotations_
VOID
KeepaliveInit(DS_KEEPALIVE *Keepalive, DS_TUNNEL *Tunnel)
{
    Keepalive->Tunnel = Tunnel;
    Keepalive->Running = FALSE;
    Keepalive->Requests = 0;
    KeInitializeTimer(&Keepalive->Timer);
    KeInitializeDpc(&Keepalive->Dpc, KeepaliveDpcRoutine, Keepalive);
    KeInitializeSpinLock(&Keepalive->Lock);
}

/* The insert is under Lock so KeepaliveStop() knows no DPC can be queued
 * once it has cleared Running. */
_Use_decl_annotations_
VOID
KeepaliveKick(DS_KEEPALIVE *Keepalive)
{
    KIRQL Irql;

    KeAcquireSpinLock(&Keepalive->Lock, &Irql);
    if (Keepalive->Running)
        KeInsertQueueDpc(&Keepalive->Dpc, NULL, NULL);
    KeReleaseSpinLock(&Keepalive->Lock, Irql);
}

/* The kick makes a resume from sleep announce every socket to the server at
 * once instead of waiting out the interval. */
_Use_decl_annotations_
VOID
KeepaliveStart(DS_KEEPALIVE *Keepalive)
{
    KIRQL Irql;

    KeAcquireSpinLock(&Keepalive->Lock, &Irql);
    Keepalive->Running = TRUE;
    KeReleaseSpinLock(&Keepalive->Lock, Irql);

    KeepaliveKick(Keepalive);
}

/* The cancel undoes a timer set just before Running was cleared; the flush
 * waits for a DPC that is queued or running. */
_Use_decl_annotations_
VOID
KeepaliveStop(DS_KEEPALIVE *Keepalive)
{
    KIRQL Irql;

    KeAcquireSpinLock(&Keepalive->Lock, &Irql);
    Keepalive->Running = FALSE;
    KeReleaseSpinLock(&Keepalive->Lock, Irql);

    KeCancelTimer(&Keepalive->Timer);
    KeFlushQueuedDpcs();
}

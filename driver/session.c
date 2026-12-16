/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 Netflow UAB (Surfshark)
 *
 * Session lifetime, nonces and anti-replay. The nonce layout and the window
 * are protocol (spec 5.4, 5.5) and must match the other implementations. */

#include "session.h"
#include "memory.h"
#include <bcrypt.h>

/* The per-socket duplicates are best effort: a missing one falls back to
 * Receive. Caller holds UpdateLock. */
_Use_decl_annotations_
NTSTATUS
DsSessionCreate(CONST UCHAR *TxKey, CONST UCHAR *RxKey, DS_SESSION **Session)
{
    *Session = NULL;

    DS_SESSION *New = DsAllocZero(sizeof(*New));
    if (!New)
        return STATUS_INSUFFICIENT_RESOURCES;

    New->RefCount = 1;
    KeInitializeSpinLock(&New->Replay.Lock);

    NTSTATUS Status = CryptoKeyCreate(TxKey, &New->Seal);

    if (NT_SUCCESS(Status))
        Status = CryptoKeyCreate(RxKey, &New->Receive);

    if (NT_SUCCESS(Status))
    {
        for (ULONG i = 0; i < DAUSOS_PORT_SLOTS; ++i)
            (VOID) CryptoKeyDuplicate(&New->Receive, &New->Open[i]);
    }

    if (!NT_SUCCESS(Status))
    {
        for (ULONG i = 0; i < DAUSOS_PORT_SLOTS; ++i)
            CryptoKeyDestroy(&New->Open[i]);
        CryptoKeyDestroy(&New->Receive);
        CryptoKeyDestroy(&New->Seal);
        DsFreeSecret(New, sizeof(*New));

        return Status;
    }

    *Session = New;

    return STATUS_SUCCESS;
}

_Use_decl_annotations_
DS_SESSION *
DsSessionReference(DS_SESSION *Session)
{
    if (Session)
        InterlockedIncrement(&Session->RefCount);

    return Session;
}

/* The last reference drops after the configuration's readers have drained,
 * so no seal or open is in progress on the handles destroyed here. */
_Use_decl_annotations_
VOID
DsSessionDereference(DS_SESSION *Session)
{
    if (Session && InterlockedDecrement(&Session->RefCount) == 0)
    {
        for (ULONG i = 0; i < DAUSOS_PORT_SLOTS; ++i)
            CryptoKeyDestroy(&Session->Open[i]);
        CryptoKeyDestroy(&Session->Receive);
        CryptoKeyDestroy(&Session->Seal);
        DsFreeSecret(Session, sizeof(*Session));
    }
}

static CONST UCHAR DsClientNoncePrefix[DS_NONCE_PREFIX_LEN] = { DS_CLIENT_NONCE_PREFIX };

/* A counter is consumed even if the frame is later dropped. No exhaustion
 * check: the counter is 64-bit and every rekey starts a new one. */
_Use_decl_annotations_
VOID
DsSessionNextNonce(DS_SESSION *Session, UCHAR *Nonce)
{
    CONST ULONG64 Counter = (ULONG64)InterlockedIncrement64(&Session->TxCounter);

    RtlCopyMemory(Nonce, DsClientNoncePrefix, DS_NONCE_PREFIX_LEN);
    for (ULONG i = 0; i < DAUSOS_COUNTER_BYTES; ++i)
        Nonce[DS_NONCE_PREFIX_LEN + i] = (UCHAR)(Counter >> (i * 8));
}

/* Moves the window Distance places; a whole window or more clears it. Lock held. */
_IRQL_requires_(DISPATCH_LEVEL)
static VOID
ReplayShift(_Inout_ DS_REPLAY_FILTER *Filter, _In_ ULONG64 Distance)
{
    if (Distance >= DS_REPLAY_WINDOW_SIZE)
    {
        RtlZeroMemory(Filter->Bitmap, sizeof(Filter->Bitmap));

        return;
    }

    CONST LONG Words = (LONG)(Distance / 64);
    CONST ULONG Bits = (ULONG)(Distance % 64);

    for (LONG i = DS_REPLAY_WORDS - 1; i >= 0; --i)
    {
        ULONG64 Value = 0;
        CONST LONG j = i - Words;

        if (j >= 0)
        {
            Value = Filter->Bitmap[j] << Bits;
            if (Bits != 0 && j > 0)
                Value |= Filter->Bitmap[j - 1] >> (64 - Bits);
        }

        Filter->Bitmap[i] = Value;
    }
}

_Use_decl_annotations_
BOOLEAN
DsReplayValidate(DS_REPLAY_FILTER *Filter, ULONG64 Counter)
{
    if (Counter == 0)
        return FALSE;

    BOOLEAN Accept;
    KIRQL Irql;
    KeAcquireSpinLock(&Filter->Lock, &Irql);

    if (Counter > Filter->Top)
    {
        ReplayShift(Filter, Counter - Filter->Top);
        Filter->Top = Counter;
        Filter->Bitmap[0] |= 1;
        Accept = TRUE;
    }
    else
    {
        CONST ULONG64 Behind = Filter->Top - Counter;

        if (Behind >= DS_REPLAY_WINDOW_SIZE)
        {
            Accept = FALSE;
        }
        else
        {
            ULONG64 *Word = &Filter->Bitmap[Behind / 64];
            CONST ULONG64 Bit = 1ull << (Behind % 64);

            Accept = (*Word & Bit) == 0;
            *Word |= Bit;
        }
    }

    KeReleaseSpinLock(&Filter->Lock, Irql);

    return Accept;
}

#ifdef DBG
static VOID
ReplayFresh(_Out_ DS_REPLAY_FILTER *Filter)
{
    RtlZeroMemory(Filter, sizeof(*Filter));
    KeInitializeSpinLock(&Filter->Lock);
}

/* Feeds Counters to a fresh window and checks each verdict against Want. */
static BOOLEAN
ReplaySteps(_In_reads_(Count) CONST ULONG64 *Counters, _In_reads_(Count) CONST BOOLEAN *Want, _In_ ULONG Count)
{
    DS_REPLAY_FILTER Filter;
    BOOLEAN Ok = TRUE;

    ReplayFresh(&Filter);
    for (ULONG i = 0; i < Count; ++i)
        Ok &= DsReplayValidate(&Filter, Counters[i]) == Want[i];

    return Ok;
}

#define REPLAY_CASE(Ok, ...)                                                         \
    do                                                                               \
    {                                                                                \
        CONST struct                                                                 \
        {                                                                            \
            ULONG64 Counter;                                                         \
            BOOLEAN Want;                                                            \
        } Steps_[] = { __VA_ARGS__ };                                                \
        ULONG64 C_[ARRAYSIZE(Steps_)];                                               \
        BOOLEAN W_[ARRAYSIZE(Steps_)];                                               \
        for (ULONG k_ = 0; k_ < ARRAYSIZE(Steps_); ++k_)                             \
        {                                                                            \
            C_[k_] = Steps_[k_].Counter;                                             \
            W_[k_] = Steps_[k_].Want;                                                \
        }                                                                            \
        (Ok) &= ReplaySteps(C_, W_, ARRAYSIZE(Steps_));                              \
    } while (0)

/* Counter zero, replays, out-of-order arrival, the window edge, word and
 * window shifts, and jumps beyond the window. */
_Use_decl_annotations_
BOOLEAN
DsReplaySelftest(VOID)
{
    CONST ULONG64 W = DS_REPLAY_WINDOW_SIZE;
    BOOLEAN Ok = TRUE;

    REPLAY_CASE(Ok, { 0, FALSE }, { 1, TRUE }, { 0, FALSE });
    REPLAY_CASE(Ok, { 1, TRUE }, { 2, TRUE }, { 3, TRUE });
    REPLAY_CASE(Ok, { 1, TRUE }, { 1, FALSE });
    REPLAY_CASE(Ok, { 10, TRUE }, { 5, TRUE }, { 5, FALSE }, { 10, FALSE });
    REPLAY_CASE(Ok, { W + 1, TRUE }, { 2, TRUE }, { 1, FALSE });
    REPLAY_CASE(Ok, { 70, TRUE }, { 6, TRUE }, { 70 + 64, TRUE }, { 6, FALSE }, { 70, FALSE });
    REPLAY_CASE(
        Ok, { 100, TRUE }, { 40, TRUE }, { 100 + 130, TRUE }, { 40, FALSE }, { 100, FALSE }, { 41, TRUE });
    REPLAY_CASE(
        Ok, { 5, TRUE }, { 1ull << 20, TRUE }, { (1ull << 20) - 1, TRUE }, { 5, FALSE }, { 1ull << 20, FALSE });

    CONST ULONG64 Distances[] = { 1, 2, 63, 64, 65, 127, 128, 129, W - 64, W - 1, W, W + 1 };

    for (ULONG k = 0; k < ARRAYSIZE(Distances); ++k)
    {
        CONST ULONG64 D = Distances[k];
        CONST ULONG64 Top = W;
        DS_REPLAY_FILTER Filter;

        ReplayFresh(&Filter);
        for (ULONG64 c = 1; c <= Top; ++c)
            Ok &= DsReplayValidate(&Filter, c);

        Ok &= DsReplayValidate(&Filter, Top + D);

        for (ULONG64 c = 1; c <= Top + D; ++c)
        {
            CONST BOOLEAN InWindow = Top + D - c < W;
            CONST BOOLEAN Seen = c <= Top || c == Top + D;

            Ok &= DsReplayValidate(&Filter, c) == (InWindow && !Seen);
        }
    }

    return Ok;
}

#undef REPLAY_CASE
#endif

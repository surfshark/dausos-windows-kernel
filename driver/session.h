/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 Netflow UAB (Surfshark)
 *
 * Session keys, the send nonce counter and the receive replay window. User
 * space derives the keys and installs a new session to rekey. Wire format:
 * nonce | AES-256-GCM ciphertext of the inner IPv4 packet | tag (spec 5.2). */

#pragma once

#include "crypto.h"

/* RFC 2401 sliding bitmap of 1024 counters, the window spec 5.5 fixes. */
#define DS_REPLAY_WORDS 16
#define DS_REPLAY_WINDOW_SIZE ((ULONG64)DS_REPLAY_WORDS * 64)

#define DS_NONCE_PREFIX_LEN (DAUSOS_NONCE_BYTES - DAUSOS_COUNTER_BYTES)

/* First nonce byte of the client; the server's is 0x80 (spec 5.4). */
#define DS_CLIENT_NONCE_PREFIX 0x00

/* Bit i of Bitmap stands for counter Top - i. Lock serialises the receive
 * callbacks of all sockets; the window is only consulted after the tag
 * verified, so a forged frame cannot move it. */
typedef struct _DS_REPLAY_FILTER
{
    KSPIN_LOCK Lock;
    ULONG64 Top;
    ULONG64 Bitmap[DS_REPLAY_WORDS];
} DS_REPLAY_FILTER;

/* One reference per configuration that carries the session; the last
 * dereference destroys the handles and wipes the memory. A nonce is unique
 * only while a seal key is never installed twice, which user space ensures.
 * Only TxCounter and Replay change after creation. */
typedef struct _DS_SESSION
{
    LONG volatile RefCount;

    DS_CRYPTO_KEY Seal;
    DS_CRYPTO_KEY Receive;

    /* Per-socket duplicates of Receive; Receive is the fallback when one is NULL. */
    DS_CRYPTO_KEY Open[DAUSOS_PORT_SLOTS];

    LONG64 volatile TxCounter;

    DS_REPLAY_FILTER Replay;
} DS_SESSION;

/* Builds a session with one reference from the two keys. PASSIVE_LEVEL. */
_IRQL_requires_max_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
DsSessionCreate(
    _In_reads_bytes_(DAUSOS_KEY_BYTES) CONST UCHAR *TxKey,
    _In_reads_bytes_(DAUSOS_KEY_BYTES) CONST UCHAR *RxKey,
    _Outptr_result_nullonfailure_ DS_SESSION **Session);

/* Takes a reference and returns Session; NULL passes through. Up to DISPATCH_LEVEL. */
_IRQL_requires_max_(DISPATCH_LEVEL)
DS_SESSION *
DsSessionReference(_In_opt_ DS_SESSION *Session);

/* Drops a reference; the last one destroys the CNG handles, so PASSIVE_LEVEL. */
_IRQL_requires_max_(PASSIVE_LEVEL)
VOID
DsSessionDereference(_In_opt_ DS_SESSION *Session);

/* Fills the nonce for the next outbound frame; lock-free, up to DISPATCH_LEVEL. */
_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
DsSessionNextNonce(_Inout_ DS_SESSION *Session, _Out_writes_bytes_(DAUSOS_NONCE_BYTES) UCHAR *Nonce);

/* The little-endian counter at the end of a received nonce. */
_IRQL_requires_max_(DISPATCH_LEVEL)
static inline ULONG64
DsNonceCounter(_In_reads_bytes_(DAUSOS_NONCE_BYTES) CONST UCHAR *Nonce)
{
    ULONG64 Counter = 0;
    CONST UCHAR *P = Nonce + DS_NONCE_PREFIX_LEN;

    for (ULONG i = 0; i < DAUSOS_COUNTER_BYTES; ++i)
        Counter |= (ULONG64)P[i] << (i * 8);

    return Counter;
}

/* TRUE once per counter; FALSE for a replay, a counter behind the window or
 * counter 0. Takes Filter->Lock; up to DISPATCH_LEVEL. */
_IRQL_requires_max_(DISPATCH_LEVEL)
_Must_inspect_result_
BOOLEAN
DsReplayValidate(_Inout_ DS_REPLAY_FILTER *Filter, _In_ ULONG64 Counter);

#ifdef DBG
/* Debug builds run this from DriverEntry; a failure refuses to load. */
_IRQL_requires_max_(PASSIVE_LEVEL)
BOOLEAN
DsReplaySelftest(VOID);
#endif

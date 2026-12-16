/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 Netflow UAB (Surfshark)
 *
 * AES-256-GCM through the kernel's CNG provider, opened with
 * BCRYPT_PROV_DISPATCH so sealing and opening work at DISPATCH_LEVEL. The
 * only cipher this driver speaks. */

#pragma once

#include "../include/dausos_protocol.h"
#include <bcrypt.h>

/* AAD per direction; the client seals with ClientToServer and opens with
 * ServerToClient, so a captured packet cannot be reflected. */
#define DS_AAD_LEN 16
extern CONST UCHAR DsAadClientToServer[DS_AAD_LEN];
extern CONST UCHAR DsAadServerToClient[DS_AAD_LEN];

/* An expanded AES-256 key. Object is non-paged pool holding the key
 * schedule; it is wiped on destroy. Handle is NULL when not set up. */
typedef struct _DS_CRYPTO_KEY
{
    BCRYPT_KEY_HANDLE Handle;
    UCHAR *Object;
} DS_CRYPTO_KEY;

/* Opens the provider. Once, from DriverEntry, at PASSIVE_LEVEL. */
_IRQL_requires_max_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
CryptoLoad(VOID);

/* Closes the provider if open. PASSIVE_LEVEL, after every key is destroyed. */
_IRQL_requires_max_(PASSIVE_LEVEL)
VOID
CryptoUnload(VOID);

/* Expands a 32-byte secret into a key. PASSIVE_LEVEL; Key is empty on failure. */
_IRQL_requires_max_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
CryptoKeyCreate(_In_reads_bytes_(DAUSOS_KEY_BYTES) CONST UCHAR *Secret, _Out_ DS_CRYPTO_KEY *Key);

/* Destroys a key and wipes its object; accepts an empty key. PASSIVE_LEVEL. */
_IRQL_requires_max_(PASSIVE_LEVEL)
VOID
CryptoKeyDestroy(_Inout_ DS_CRYPTO_KEY *Key);

/* A second handle for the same secret, with its own object: concurrent
 * BCryptDecrypt calls on one handle serialise, so each receive socket gets a
 * duplicate. PASSIVE_LEVEL; Key is empty on failure. */
_IRQL_requires_max_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
CryptoKeyDuplicate(_In_ CONST DS_CRYPTO_KEY *Source, _Out_ DS_CRYPTO_KEY *Key);

/* Seals one packet: Dst receives SrcLen bytes of ciphertext then the tag.
 * The nonce is not written; the caller has placed it ahead of Dst.
 * Up to DISPATCH_LEVEL; buffers non-paged; Src and Dst must not overlap. */
_IRQL_requires_max_(DISPATCH_LEVEL)
_Must_inspect_result_
BOOLEAN
CryptoSeal(
    _In_ CONST DS_CRYPTO_KEY *Key,
    _In_reads_bytes_(DAUSOS_NONCE_BYTES) CONST UCHAR *Nonce,
    _In_reads_bytes_(DS_AAD_LEN) CONST UCHAR *Aad,
    _In_reads_bytes_(SrcLen) CONST UCHAR *Src,
    _In_ ULONG SrcLen,
    _Out_writes_bytes_(SrcLen + DAUSOS_TAG_BYTES) UCHAR *Dst);

/* Opens one packet (ciphertext then tag) into Dst. FALSE on authentication
 * failure, in which case Dst is undefined and must be discarded.
 * Up to DISPATCH_LEVEL; buffers non-paged; Ct and Dst must not overlap. */
_IRQL_requires_max_(DISPATCH_LEVEL)
_Must_inspect_result_
BOOLEAN
CryptoOpen(
    _In_ CONST DS_CRYPTO_KEY *Key,
    _In_reads_bytes_(DAUSOS_NONCE_BYTES) CONST UCHAR *Nonce,
    _In_reads_bytes_(DS_AAD_LEN) CONST UCHAR *Aad,
    _In_reads_bytes_(CtLen) CONST UCHAR *Ct,
    _In_ ULONG CtLen,
    _Out_writes_bytes_(CtLen) UCHAR *Dst);

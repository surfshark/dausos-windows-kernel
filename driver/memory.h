/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 Netflow UAB (Surfshark)
 *
 * Pool allocation and the fixed-size frame pool. A frame is one
 * NET_BUFFER_LIST with one NET_BUFFER over one contiguous buffer that holds a
 * full-MTU packet plus nonce and tag, so one pool serves both directions and
 * the data path treats a frame as a flat buffer. */

#pragma once

#include "../include/dausos_protocol.h"
#include <ndis.h>

#define DS_POOL_TAG 'suaD' /* "Daus" in poolmon */

/* A full-MTU inner packet plus nonce and tag. */
#define DS_FRAME_CAPACITY (DAUSOS_MTU_LIMIT + DAUSOS_FRAME_OVERHEAD)

/* Uninitialised non-paged NX pool. Up to DISPATCH_LEVEL. */
_IRQL_requires_max_(DISPATCH_LEVEL)
_Must_inspect_result_
_Post_maybenull_
_Post_writable_byte_size_(Size)
__drv_allocatesMem(Mem) VOID *
DsAlloc(_In_ SIZE_T Size);

/* Zeroed non-paged NX pool. Up to DISPATCH_LEVEL. */
_IRQL_requires_max_(DISPATCH_LEVEL)
_Must_inspect_result_
_Post_maybenull_
_Post_writable_byte_size_(Size)
__drv_allocatesMem(Mem) VOID *
DsAllocZero(_In_ SIZE_T Size);

/* Tolerates NULL. */
_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
DsFree(_Pre_maybenull_ __drv_freesMem(Mem) VOID *Ptr);

/* Zeroes with RtlSecureZeroMemory, then frees. For anything that held key
 * material. */
_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
DsFreeSecret(_Pre_maybenull_ __drv_freesMem(Mem) VOID *Ptr, _In_ SIZE_T Size);

_IRQL_requires_max_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
DsFramePoolCreate(_In_ NDIS_HANDLE MiniportAdapterHandle, _Out_ NDIS_HANDLE *Pool);

/* Every frame must have been freed first. */
_IRQL_requires_max_(PASSIVE_LEVEL)
VOID
DsFramePoolDestroy(_In_opt_ NDIS_HANDLE Pool);

/* A frame ranged to Length bytes at offset zero, with Next NULL; NULL if
 * Length exceeds DS_FRAME_CAPACITY or the pool is exhausted. */
_IRQL_requires_max_(DISPATCH_LEVEL)
_Must_inspect_result_
_Post_maybenull_
NET_BUFFER_LIST *
DsFrameAlloc(_In_ NDIS_HANDLE Pool, _In_ ULONG Length);

_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
DsFrameFree(_In_ NET_BUFFER_LIST *Frame);

/* Frees a chain linked by Next; NULL is fine. */
_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
DsFrameFreeChain(_In_opt_ NET_BUFFER_LIST *First);

/* The first data byte as currently ranged. Never NULL: pool buffers are
 * non-paged and already mapped. */
_IRQL_requires_max_(DISPATCH_LEVEL)
_Post_notnull_
UCHAR *
DsFrameData(_In_ NET_BUFFER_LIST *Frame);

_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
DsFrameSetRange(_Inout_ NET_BUFFER_LIST *Frame, _In_ ULONG Offset, _In_ ULONG Length);

/* Copies Length bytes from Offset into an MDL chain. FALSE, with Dst partly
 * written, if the chain is too short or an MDL cannot be mapped. */
_IRQL_requires_max_(DISPATCH_LEVEL)
_Must_inspect_result_
BOOLEAN
DsMdlCopyOut(_Out_writes_bytes_all_(Length) VOID *Dst, _In_ MDL *Mdl, _In_ SIZE_T Offset, _In_ ULONG Length);

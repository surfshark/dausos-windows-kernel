/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 Netflow UAB (Surfshark)
 *
 * Pool wrappers and the frame pool. */

#include "memory.h"

/* Non-paged because every allocation may be touched at DISPATCH_LEVEL; NX
 * because nothing allocated here is code. */
_Use_decl_annotations_
VOID *
DsAlloc(SIZE_T Size)
{
    return ExAllocatePoolUninitialized(NonPagedPoolNx, Size, DS_POOL_TAG);
}

_Use_decl_annotations_
VOID *
DsAllocZero(SIZE_T Size)
{
    return ExAllocatePoolZero(NonPagedPoolNx, Size, DS_POOL_TAG);
}

_Use_decl_annotations_
VOID
DsFree(VOID *Ptr)
{
    if (Ptr)
        ExFreePoolWithTag(Ptr, DS_POOL_TAG);
}

/* Pool memory is recycled to other drivers without clearing; key material is
 * erased first. */
_Use_decl_annotations_
VOID
DsFreeSecret(VOID *Ptr, SIZE_T Size)
{
    if (!Ptr)
        return;

    RtlSecureZeroMemory(Ptr, Size);
    ExFreePoolWithTag(Ptr, DS_POOL_TAG);
}

/* fAllocateNetBuffer with a DataSize makes NDIS back every NET_BUFFER_LIST
 * with one NET_BUFFER over one MDL of DS_FRAME_CAPACITY bytes, which is what
 * lets a frame be treated as a flat buffer. */
_Use_decl_annotations_
NTSTATUS
DsFramePoolCreate(NDIS_HANDLE MiniportAdapterHandle, NDIS_HANDLE *Pool)
{
    NET_BUFFER_LIST_POOL_PARAMETERS Params = { 0 };

    Params.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
    Params.Header.Revision = NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1;
    Params.Header.Size = NDIS_SIZEOF_NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1;
    Params.ProtocolId = NDIS_PROTOCOL_ID_DEFAULT;
    Params.fAllocateNetBuffer = TRUE;
    Params.ContextSize = 0;
    Params.PoolTag = DS_POOL_TAG;
    Params.DataSize = DS_FRAME_CAPACITY;

    *Pool = NdisAllocateNetBufferListPool(MiniportAdapterHandle, &Params);

    return *Pool ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
}

/* NDIS bugchecks if a frame from the pool is still outstanding. */
_Use_decl_annotations_
VOID
DsFramePoolDestroy(NDIS_HANDLE Pool)
{
    if (Pool)
        NdisFreeNetBufferListPool(Pool);
}

/* The length check keeps the flat-buffer assumption safe for every caller.
 * Next is cleared because a recycled NET_BUFFER_LIST may still carry the
 * link of its last chain. */
_Use_decl_annotations_
NET_BUFFER_LIST *
DsFrameAlloc(NDIS_HANDLE Pool, ULONG Length)
{
    if (Length > DS_FRAME_CAPACITY)
        return NULL;

    NET_BUFFER_LIST *Frame = NdisAllocateNetBufferList(Pool, 0, 0);
    if (!Frame)
        return NULL;

    NET_BUFFER_LIST_NEXT_NBL(Frame) = NULL;
    DsFrameSetRange(Frame, 0, Length);

    return Frame;
}

/* NDIS does not reset a recycled NET_BUFFER's offset and length, so the full
 * range is restored before the frame goes back. */
_Use_decl_annotations_
VOID
DsFrameFree(NET_BUFFER_LIST *Frame)
{
    DsFrameSetRange(Frame, 0, DS_FRAME_CAPACITY);
    NdisFreeNetBufferList(Frame);
}

/* Next is read before the free; a freed frame may be relinked on another CPU at once. */
_Use_decl_annotations_
VOID
DsFrameFreeChain(NET_BUFFER_LIST *First)
{
    while (First)
    {
        NET_BUFFER_LIST *Next = NET_BUFFER_LIST_NEXT_NBL(First);

        DsFrameFree(First);
        First = Next;
    }
}

/* Pool buffers are mapped when the pool is created, so the lookup cannot fail. */
_Use_decl_annotations_
UCHAR *
DsFrameData(NET_BUFFER_LIST *Frame)
{
    NET_BUFFER *Nb = NET_BUFFER_LIST_FIRST_NB(Frame);
    UCHAR *Base = MmGetSystemAddressForMdlSafe(NET_BUFFER_CURRENT_MDL(Nb), NormalPagePriority | MdlMappingNoExecute);

    return Base + NET_BUFFER_CURRENT_MDL_OFFSET(Nb);
}

/* A frame has exactly one MDL, so all four fields NDIS and WSK read are set
 * together. */
_Use_decl_annotations_
VOID
DsFrameSetRange(NET_BUFFER_LIST *Frame, ULONG Offset, ULONG Length)
{
    NET_BUFFER *Nb = NET_BUFFER_LIST_FIRST_NB(Frame);

    NET_BUFFER_CURRENT_MDL(Nb) = NET_BUFFER_FIRST_MDL(Nb);
    NET_BUFFER_CURRENT_MDL_OFFSET(Nb) = Offset;
    NET_BUFFER_DATA_OFFSET(Nb) = Offset;
    NET_BUFFER_DATA_LENGTH(Nb) = Length;
}

/* For datagrams WSK delivers in more than one MDL. Mapping an MDL the stack
 * hands over can fail, unlike the pool's. */
_Use_decl_annotations_
BOOLEAN
DsMdlCopyOut(VOID *Dst, MDL *Mdl, SIZE_T Offset, ULONG Length)
{
    UCHAR *Out = Dst;

    for (; Mdl && Length; Mdl = Mdl->Next)
    {
        CONST ULONG MdlLen = MmGetMdlByteCount(Mdl);

        if (Offset >= MdlLen)
        {
            Offset -= MdlLen;
            continue;
        }

        CONST UCHAR *Src = MmGetSystemAddressForMdlSafe(Mdl, NormalPagePriority | MdlMappingNoExecute);
        if (!Src)
            return FALSE;

        CONST ULONG Avail = MdlLen - (ULONG)Offset;
        CONST ULONG Chunk = Length < Avail ? Length : Avail;

        RtlCopyMemory(Out, Src + Offset, Chunk);
        Out += Chunk;
        Length -= Chunk;
        Offset = 0;
    }

    return Length == 0;
}

/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 Netflow UAB (Surfshark)
 *
 * BCryptEncrypt and BCryptDecrypt in GCM mode, writing into the caller's
 * buffers. */

#include "crypto.h"
#include "memory.h"

/* The provider handle and the key object size it reports. */
static BCRYPT_ALG_HANDLE CryptoAesGcm;
static ULONG CryptoKeyObjectLen;

CONST UCHAR DsAadClientToServer[DS_AAD_LEN] = { 'c', 'l', 'i', 'e', 'n', 't', '-', 't',
                                                'o', '-', 's', 'e', 'r', 'v', 'e', 'r' };
CONST UCHAR DsAadServerToClient[DS_AAD_LEN] = { 's', 'e', 'r', 'v', 'e', 'r', '-', 't',
                                                'o', '-', 'c', 'l', 'i', 'e', 'n', 't' };

static_assert(DAUSOS_KEY_BYTES == 32, "AES-256-GCM needs a 256-bit key");
static_assert(DAUSOS_NONCE_BYTES == 12, "AES-GCM needs a 96-bit nonce");
static_assert(DAUSOS_TAG_BYTES == 16, "AES-GCM tag is one block");

#ifdef ALLOC_PRAGMA
#pragma alloc_text(INIT, CryptoLoad)
#endif
_Use_decl_annotations_
NTSTATUS
CryptoLoad(VOID)
{
    NTSTATUS Status =
        BCryptOpenAlgorithmProvider(&CryptoAesGcm, BCRYPT_AES_ALGORITHM, NULL, BCRYPT_PROV_DISPATCH);

    if (!NT_SUCCESS(Status))
        return Status;

    Status = BCryptSetProperty(
        CryptoAesGcm, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM, sizeof(BCRYPT_CHAIN_MODE_GCM), 0);

    if (NT_SUCCESS(Status))
    {
        ULONG Written;

        Status = BCryptGetProperty(
            CryptoAesGcm,
            BCRYPT_OBJECT_LENGTH,
            (PUCHAR)&CryptoKeyObjectLen,
            sizeof(CryptoKeyObjectLen),
            &Written,
            0);
    }

    if (!NT_SUCCESS(Status))
        CryptoUnload();

    return Status;
}

_Use_decl_annotations_
VOID
CryptoUnload(VOID)
{
    if (CryptoAesGcm)
    {
        BCryptCloseAlgorithmProvider(CryptoAesGcm, 0);
        CryptoAesGcm = NULL;
    }
}

/* The key object is allocated here, not by CNG, so it is non-paged and can
 * be wiped before it is freed. */
_Use_decl_annotations_
NTSTATUS
CryptoKeyCreate(CONST UCHAR *Secret, DS_CRYPTO_KEY *Key)
{
    Key->Handle = NULL;
    Key->Object = DsAllocZero(CryptoKeyObjectLen);

    if (!Key->Object)
        return STATUS_INSUFFICIENT_RESOURCES;

    CONST NTSTATUS Status = BCryptGenerateSymmetricKey(
        CryptoAesGcm, &Key->Handle, Key->Object, CryptoKeyObjectLen, (PUCHAR)Secret, DAUSOS_KEY_BYTES, 0);

    if (!NT_SUCCESS(Status))
    {
        DsFreeSecret(Key->Object, CryptoKeyObjectLen);
        Key->Object = NULL;
    }

    return Status;
}

_Use_decl_annotations_
VOID
CryptoKeyDestroy(DS_CRYPTO_KEY *Key)
{
    if (Key->Handle)
        BCryptDestroyKey(Key->Handle);

    DsFreeSecret(Key->Object, CryptoKeyObjectLen);

    Key->Handle = NULL;
    Key->Object = NULL;
}

_Use_decl_annotations_
NTSTATUS
CryptoKeyDuplicate(CONST DS_CRYPTO_KEY *Source, DS_CRYPTO_KEY *Key)
{
    Key->Handle = NULL;
    Key->Object = DsAllocZero(CryptoKeyObjectLen);
    if (!Key->Object)
        return STATUS_INSUFFICIENT_RESOURCES;

    CONST NTSTATUS Status =
        BCryptDuplicateKey(Source->Handle, &Key->Handle, Key->Object, CryptoKeyObjectLen, 0);

    if (!NT_SUCCESS(Status))
    {
        if (Key->Handle)
            BCryptDestroyKey(Key->Handle);
        DsFreeSecret(Key->Object, CryptoKeyObjectLen);
        Key->Object = NULL;
        Key->Handle = NULL;
    }

    return Status;
}

/* A failure here means the key handle was torn down (a rekey race); the
 * caller must drop the packet and never transmit the untouched buffer. */
_Use_decl_annotations_
BOOLEAN
CryptoSeal(
    CONST DS_CRYPTO_KEY *Key,
    CONST UCHAR *Nonce,
    CONST UCHAR *Aad,
    CONST UCHAR *Src,
    ULONG SrcLen,
    UCHAR *Dst)
{
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO Info;
    ULONG Written;

    BCRYPT_INIT_AUTH_MODE_INFO(Info);
    Info.pbNonce = (PUCHAR)Nonce;
    Info.cbNonce = DAUSOS_NONCE_BYTES;
    Info.pbAuthData = (PUCHAR)Aad;
    Info.cbAuthData = DS_AAD_LEN;
    Info.pbTag = Dst + SrcLen;
    Info.cbTag = DAUSOS_TAG_BYTES;

    return NT_SUCCESS(
        BCryptEncrypt(Key->Handle, (PUCHAR)Src, SrcLen, &Info, NULL, 0, Dst, SrcLen, &Written, 0));
}

/* CNG verifies the tag before releasing any plaintext. */
_Use_decl_annotations_
BOOLEAN
CryptoOpen(
    CONST DS_CRYPTO_KEY *Key,
    CONST UCHAR *Nonce,
    CONST UCHAR *Aad,
    CONST UCHAR *Ct,
    ULONG CtLen,
    UCHAR *Dst)
{
    if (CtLen < DAUSOS_TAG_BYTES)
        return FALSE;

    CONST ULONG PlainLen = CtLen - DAUSOS_TAG_BYTES;

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO Info;
    ULONG Written;

    BCRYPT_INIT_AUTH_MODE_INFO(Info);
    Info.pbNonce = (PUCHAR)Nonce;
    Info.cbNonce = DAUSOS_NONCE_BYTES;
    Info.pbAuthData = (PUCHAR)Aad;
    Info.cbAuthData = DS_AAD_LEN;
    Info.pbTag = (PUCHAR)Ct + PlainLen;
    Info.cbTag = DAUSOS_TAG_BYTES;

    return NT_SUCCESS(
        BCryptDecrypt(Key->Handle, (PUCHAR)Ct, PlainLen, &Info, NULL, 0, Dst, PlainLen, &Written, 0));
}

/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 Netflow UAB (Surfshark)
 *
 * Driver lifetime. The only global state is the miniport registration, the
 * control device, the CNG algorithm handle and the WSK registration; all
 * per-tunnel state hangs off the adapters NDIS creates and halts. The
 * miniport is registered last, because from then on NDIS may initialise an
 * adapter, which needs everything else in place. WSK registers lazily on the
 * first socket (socket.c).
 */

#include "device.h"
#include "control.h"
#include "crypto.h"
#include "socket.h"

DRIVER_INITIALIZE DriverEntry;

static NDIS_HANDLE MiniportDriverHandle;

#ifdef ALLOC_PRAGMA
#pragma alloc_text(INIT, DriverEntry)
#endif
/* PASSIVE_LEVEL. A failed step tears down what succeeded; DriverUnload() is
 * then never called. */
_Use_decl_annotations_
NTSTATUS
DriverEntry(DRIVER_OBJECT *DriverObject, UNICODE_STRING *RegistryPath)
{
    /* Every NonPagedPool allocation, NDIS pools included, lands in the
     * no-execute variant. */
    ExInitializeDriverRuntime(DrvRtPoolNxOptIn);

#ifdef DBG
    if (!DsReplaySelftest())
        return STATUS_INTERNAL_ERROR;
#endif

    LogProviderRegister();
    ControlInit();

    NTSTATUS Status = CryptoLoad();
    if (!NT_SUCCESS(Status))
    {
        LogProviderUnregister();

        return Status;
    }

    Status = MiniportDriverRegister(DriverObject, RegistryPath, &MiniportDriverHandle);
    if (!NT_SUCCESS(Status))
    {
        CryptoUnload();
        LogProviderUnregister();

        return Status;
    }

    ControlSetDriverHandle(MiniportDriverHandle);

    return STATUS_SUCCESS;
}

/* The miniport's UnloadHandler, so NDIS calls it only after every adapter has
 * been halted: no tunnel, socket or frame exists. PASSIVE_LEVEL. */
_Use_decl_annotations_
VOID
DriverUnload(DRIVER_OBJECT *DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);

    ControlDeregister();
    MiniportDriverDeregister(MiniportDriverHandle);
    WskStop();
    CryptoUnload();
    LogProviderUnregister();
}

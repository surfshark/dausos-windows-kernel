/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 Netflow UAB (Surfshark)
 *
 * Wire contract between dausos.sys and the user-space client; included by
 * both. The driver owns the data path only: user space does the handshake
 * and hands down two AES-256-GCM keys, the server address and the port list
 * over one control device, naming the tunnel by its NET_LUID. Sequence:
 * create the software device (hardware ID "Dausos"); CONFIGURE with
 * KEY | SERVER | PORTS; set address, MTU and routes; ACTIVATE. A rekey is
 * CONFIGURE with KEY; a network change is CONFIGURE with SERVER and/or
 * PORTS; ACTIVATE off drops the whole configuration. STATUS reads the
 * running configuration and counters; log lines are ETW events.
 */

#pragma once

#ifndef _KERNEL_MODE
#include <winsock2.h>
#include <windows.h>
#include <ws2ipdef.h>
#include <devioctl.h>
#else
#include <ntifs.h>
#include <wdm.h>
#include <ndis.h>
#endif

/* Frame: nonce | AES-256-GCM ciphertext of the inner IPv4 packet | tag. */
#define DAUSOS_KEY_BYTES 32
#define DAUSOS_NONCE_BYTES 12
#define DAUSOS_TAG_BYTES 16
#define DAUSOS_FRAME_OVERHEAD (DAUSOS_NONCE_BYTES + DAUSOS_TAG_BYTES)

/* Trailing bytes of the nonce: a little-endian frame counter. The prefix is
 * 0x00 then zeros from the client, 0x80 then zeros from the server; neither
 * side checks the other's prefix. */
#define DAUSOS_COUNTER_BYTES 8

#define DAUSOS_PORT_SLOTS 16

/* Largest inner packet sealed or opened, and the adapter's advertised MTU;
 * user space sets the smaller per-session MTU on the interface. */
#define DAUSOS_MTU_LIMIT 1500

#define DAUSOS_CONTROL_DEVICE_NAME L"DausosControl"
#define DAUSOS_CONTROL_DEVICE_PATH L"\\\\.\\" DAUSOS_CONTROL_DEVICE_NAME

/* Which fields of DAUSOS_TUNNEL_CONFIG to apply; the rest carry over. SERVER
 * or PORTS rebuilds the sockets, KEY alone does not. An undefined bit fails
 * the request. */
typedef enum
{
    DAUSOS_APPLY_KEY = 1 << 0,
    DAUSOS_APPLY_SERVER = 1 << 1,
    DAUSOS_APPLY_PORTS = 1 << 2,
    DAUSOS_APPLY_KEEPALIVE = 1 << 3
} DAUSOS_APPLY;

#define DAUSOS_APPLY_KNOWN \
    (DAUSOS_APPLY_KEY | DAUSOS_APPLY_SERVER | DAUSOS_APPLY_PORTS | DAUSOS_APPLY_KEEPALIVE)

/* Input of DAUSOS_IOCTL_CONFIGURE. Validated as a whole before anything is
 * applied; the keys are wiped from the request buffer on arrival.
 * KeepaliveSeconds is the interval of the keepalive timer, zero for none; a
 * keepalive is an empty frame the server authenticates and takes the return
 * address from. */
typedef struct _DAUSOS_TUNNEL_CONFIG
{
    ULONG64 Tunnel; /* NET_LUID.Value */
    ULONG Apply;    /* DAUSOS_APPLY bitmask */
    ULONG PortCount;
    USHORT Ports[DAUSOS_PORT_SLOTS]; /* order fixes the flow-to-port mapping */
    SOCKADDR_INET Server;            /* port field ignored */
    UCHAR TxKey[DAUSOS_KEY_BYTES]; /* seals client-to-server */
    UCHAR RxKey[DAUSOS_KEY_BYTES]; /* opens server-to-client */
    ULONG KeepaliveSeconds;        /* 0 for no timer */
} DAUSOS_TUNNEL_CONFIG;

/* Wire payload bytes (nonce, ciphertext, tag), monotonic since the tunnel
 * was created; the same numbers back OID_GEN_STATISTICS. */
typedef struct _DAUSOS_TUNNEL_COUNTERS
{
    ULONG64 SentBytes;
    ULONG64 ReceivedBytes;
} DAUSOS_TUNNEL_COUNTERS;

/* Output of DAUSOS_IOCTL_STATUS: the running configuration without the key,
 * plus the counters. Ports beyond PortCount are stale. */
typedef struct _DAUSOS_TUNNEL_STATUS
{
    ULONG64 Tunnel;
    ULONG Active;
    ULONG HasKey;
    ULONG PortCount;
    USHORT Ports[DAUSOS_PORT_SLOTS];
    SOCKADDR_INET Server;
    DAUSOS_TUNNEL_COUNTERS Counters;
} DAUSOS_TUNNEL_STATUS;

/* Input of DAUSOS_IOCTL_ACTIVATE. Non-zero starts forwarding and reports the
 * adapter connected; zero stops it and drops the configuration, keys and
 * sockets included. */
typedef struct _DAUSOS_TUNNEL_ACTIVATION
{
    ULONG64 Tunnel;
    ULONG Active;
    ULONG Reserved; /* must be zero */
} DAUSOS_TUNNEL_ACTIVATION;

typedef enum
{
    DAUSOS_LOG_INFO = 0,
    DAUSOS_LOG_WARNING = 1,
    DAUSOS_LOG_ERROR = 2
} DAUSOS_LOG_LEVEL;

/* All requests are METHOD_BUFFERED; the buffer must hold the named struct,
 * whose first ULONG64 is the target NET_LUID. Read and write access, which
 * with the device's SDDL restricts callers to SYSTEM and Administrators. */
#define DAUSOS_DEVICE_TYPE 0xDA05u
#define DAUSOS_IOCTL(Function) \
    CTL_CODE(DAUSOS_DEVICE_TYPE, 0x900 + (Function), METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)

#define DAUSOS_IOCTL_CONFIGURE DAUSOS_IOCTL(1) /* in: DAUSOS_TUNNEL_CONFIG */
#define DAUSOS_IOCTL_STATUS DAUSOS_IOCTL(2)    /* in/out: DAUSOS_TUNNEL_STATUS */
#define DAUSOS_IOCTL_ACTIVATE DAUSOS_IOCTL(3)  /* in: DAUSOS_TUNNEL_ACTIVATION */

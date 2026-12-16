# dausos-windows-kernel

<img src="https://raw.githubusercontent.com/surfshark/dausos/main/.github/logo.svg" alt="Dausos logo" width="160">

The Dausos kernel driver for Windows, `dausos.sys`, and the two headers that
define its contract. The driver is the data path only: a user-space client,
which is a separate project, installs it, performs the handshake with the
server and drives the driver through the control device. What that client
has to do is described under [What user space must do](#what-user-space-must-do).

```
include/
  dausos_protocol.h   structs and request codes shared with user space
  dausos_version.h    version macros
driver/
  main.c              DriverEntry / unload
  device.c            NDIS miniport, transmit path, OIDs
  socket.c            WSK UDP sockets, receive path
  control.c           control device, the three requests
  keepalive.c         keepalive timer and datagram
  session.c           sessions, nonces, anti-replay
  crypto.c            AES-256-GCM over CNG
  memory.c            pool and frame allocation
  logging.c           ETW (TraceLogging) provider
  dausos.rc           version resource
  dausos.inf          PnP binding and service registration
  *.h                 one header per source file above
dausos.sln, build.ps1, Directory.Build*.props, Directory.Build.targets
```

## What the driver is

An NDIS 6.30 virtual network adapter that is also the VPN encryptor and UDP
sender. Windows' TCP/IP stack hands it IPv4 packets; it seals each one with
AES-256-GCM and sends the batch over UDP to the server without leaving the
kernel. Inbound UDP datagrams are opened, checked against a replay
window and handed back to the stack as IPv4 packets.

It holds no long-lived protocol state beyond the current keys, the send
counter and the replay window. There is no handshake and no worker thread in
the kernel; the only timer is the keepalive's.

## The Dausos protocol, as the driver sees it

### Key establishment (not in the driver)

The driver takes no part in the handshake and never sees a handshake
message. User space authenticates the server, agrees the session keys with
it and learns the server's address and its list of UDP ports. All of that is
pushed into the driver over the control device.

### Wire format

Every tunnelled packet becomes one UDP datagram:

```
+----------------+-----------------------------------+------------+
| nonce, 12 B    | AES-256-GCM ciphertext of the     | tag, 16 B  |
|                | inner IPv4 packet                 |            |
+----------------+-----------------------------------+------------+
```

28 bytes of overhead. The inner packet is the raw IPv4 packet as the stack
produced it; no inner framing.

- **Nonce.** A fixed 4-byte prefix, then an 8-byte little-endian counter
  starting at 1 and incremented per frame. The prefix is `0x00` followed by
  zeros on frames the client sends and `0x80` followed by zeros on frames
  the server sends, so the two sides never share a nonce even under one
  key. Neither side checks the other's prefix on receive.
- **Associated data.** The constant `"client-to-server"` on frames the
  client sends, `"server-to-client"` on frames it receives. A captured frame
  cannot be reflected back at either side.
- **Keys.** Two 256-bit keys, `TxKey` to seal what the driver sends and
  `RxKey` to open what it receives. User space derives one key per
  direction.

### Anti-replay

The receiver extracts the counter from the nonce and checks it against a
sliding bitmap per session (RFC 2401 appendix C, widened): the highest
counter accepted and one bit for each of the 1024 counters ending at it. A
counter already seen or older than the window is dropped as a replay; a
zero counter is dropped before the tag is checked. The window is consulted
only after the tag has verified, so a forged frame cannot move it. The
window state belongs to the session and goes away with it.

### Multiple ports

The server hands out up to 16 UDP ports. The driver opens one socket per
port and picks the port for an outbound packet by hashing its source address
XOR destination address and, for TCP and UDP, XOR its two ports (murmur3
`fmix32`). One flow therefore always leaves through one port, which keeps it
in order, while different flows spread across ports and across receive
callbacks on the server. The hash is the same in both directions, and the
server computes it too, so it answers a flow on the port the flow was sent
on.

Inbound frames are accepted only from the configured server address and the
port the socket was created for.

### Keepalive

A keepalive is a frame with an empty payload. The server authenticates it,
takes its source as the return address of that port and delivers nothing,
so a keepalive on every socket opens the NAT mapping of every port without
any traffic from the stack.

The driver sends one on every socket:

- every interval set with the keepalive flag of a configure, counted from
  the last keepalive sent for any reason; there is no timer until an
  interval is set,
- when a configure has rebuilt the sockets, so the server learns the new
  source ports, or has set the interval,
- when the tunnel is activated,
- when the adapter restarts, which is what a resume from sleep looks like
  to the driver.

The timer does not run while the adapter is paused, which includes the time
the system sleeps. Setting the interval to 0 cancels the timer; the configure
that applies it still sends one keepalive. Keepalives are not counted in the
sent-bytes counter.

Keepalives go from the driver to the server only. An inbound datagram with no
payload is dropped before authentication, so the server cannot keep a mapping
alive from its side.

### Rekey

New keys replace the old ones at once, in both directions: outbound frames
are sealed with the new `TxKey` immediately, and inbound frames the server
sealed under the old `RxKey` no longer open. The driver keeps no previous
key, so frames in flight across the switch are dropped. Sockets are not
touched.

### Network change

Re-supplying the server address or the port list rebuilds the sockets,
which also picks fresh source ports. The server then sees the tunnel arrive
from new source addresses, so user space has to tell it about the change
through its own channel.

## The control protocol

The driver registers one control device, `\\.\DausosControl`, open to
SYSTEM and Administrators only. It exists while at least one Dausos adapter
exists. Every request is a `DeviceIoControl` with a
fixed-size struct from `include/dausos_protocol.h` whose first field is the
target adapter's `NET_LUID`. Three requests exist:

| request   | struct                     | effect                                                                    |
|-----------|----------------------------|---------------------------------------------------------------------------|
| configure | `DAUSOS_TUNNEL_CONFIG`     | apply keys / server / ports / keepalive interval per the `Apply` bitmask  |
| status    | `DAUSOS_TUNNEL_STATUS`     | running config without the keys, plus counters                            |
| activate  | `DAUSOS_TUNNEL_ACTIVATION` | start or stop forwarding; stopping drops the configuration, keys included |

A configure is validated as a whole before anything is applied, and anything
it does not name is carried over from the running configuration. An `Apply`
bit the header does not define, or a non-zero `Reserved` field in an
activate, fails the request with `STATUS_INVALID_PARAMETER`.

Adapters themselves are created by user space as software devices (hardware ID `Dausos`); PnP binds this driver to them.

## What user space must do

Apart from keepalives, the driver does nothing on its own initiative. A
client is expected to:

1. **Create the adapter.** Create a software device with hardware ID
   `Dausos`; PnP binds the driver and the tunnel exists from then on,
   addressed by its `NET_LUID`.
2. **Do the handshake.** Authenticate the server and derive the two session
   keys, outside the driver.
3. **Configure.** Send keys, server address and ports in one configure
   request. The driver builds one socket per port; nothing flows yet.
4. **Set up the interface.** Assign the tunnel address, set the interface
   MTU and install routes, including a host route to the server through the
   physical interface (see Limits).
5. **Activate.** The adapter reports connected and starts forwarding.
6. **Rekey before the keys age.** Agree new keys with the server and
   configure them. The driver never rekeys by itself
   and has no notion of key lifetime.
7. **Follow network changes.** When the local network changes, configure
   the server and/or ports again so the sockets are rebuilt.
8. **Watch the tunnel.** Poll the status request for counters and consume
   the ETW events if logs are wanted.
9. **Tear down.** Deactivate, which also drops the keys, the sockets and
   the rest of the configuration, then remove the device.

## Logging

Log lines are not pulled over the control device. The driver emits them as
ETW events through a TraceLogging provider, each carrying the tunnel's
`NET_LUID`, a severity and the text:

```
provider  Surfshark-Dausos
GUID      {c9b4e2a1-7f3d-4a8e-b6c5-0d1e2f3a4b5c}
```

A user-space consumer runs a real-time ETW session on the provider and
forwards the events to its own log. Nothing is buffered in the driver; with
nobody listening the events are discarded. Per-packet error paths are
limited to one line a second per tunnel.

## Crypto provider

AES-256-GCM comes from the kernel's CNG provider in `ksecdd.sys`, opened
with `BCRYPT_PROV_DISPATCH` so sealing and opening may run at
`DISPATCH_LEVEL`. Nothing is vendored; `crypto.c` is a thin wrapper over
`BCryptEncrypt` / `BCryptDecrypt`.

## Building

Visual Studio with the Windows Driver Kit. x64 and ARM64 are supported;
the ARM64 build needs the WDK's ARM64 kernel-mode toolset installed. The
WDK toolset compiles kernel drivers with `/Qspectre` by default, so the
Spectre-mitigated libraries for
each target architecture must be installed too (an individual component in
the Visual Studio installer); without them the build stops with MSB8040.

```
.\build.ps1                          Release, x64
.\build.ps1 Debug                    runs the anti-replay self-test at DriverEntry
.\build.ps1 -Platform ARM64          Release, ARM64
.\build.ps1 Debug -Platform ARM64
.\build.ps1 -Production              unsigned rebuild, packed into dausos.cab
```

Output lands in `build\<Platform>\<Configuration>\`. Each platform builds
into its own tree, so both can be produced from one checkout. The INF binds
on `NTamd64` and `NTarm64` (Windows 10 1809 and later); ship it beside the
`dausos.sys` of the matching architecture. Test-signing is required to load
a test-signed build: `bcdedit /set testsigning on`. `-Production` turns the
build's own signing off and packs the INF, driver and catalogue into a
cabinet for submission.

## Limits

- **IPv4 inside the tunnel only.** Inner IPv6 is dropped on egress and on
  ingress. The outer transport may be v4 or v6.
- **Routing is the caller's job.** Install a host route to the server via
  the physical interface before activating the tunnel. The driver only
  guards against the loop that appears when that route disappears: a packet
  addressed to the server itself is dropped instead of sealed. That guard works
  for an IPv4 server only. On ingress, an inner UDP packet whose source is
  the server's IPv4 address is dropped as nested encapsulation.

## Specification

Implements
the [Dausos Protocol Specification v1.0](https://github.com/surfshark/dausos/blob/v1.1.0/SPECIFICATION.md).

## License

Dausos is licensed under the Apache License 2.0 (see LICENSE). That licence includes a patent licence for this code (section 3).
Implementing the protocol without this code is a different matter: see
[PATENTS.md](https://github.com/surfshark/dausos/blob/main/PATENTS.md) in the dausos repository.

## Trademarks

"Dausos" and the Dausos logo are trademarks of Surfshark Holding B.V. See [TRADEMARKS.md](https://github.com/surfshark/dausos/blob/main/TRADEMARKS.md).
If you build on this code, please say so: "based on Dausos by Surfshark".

## Security

Please report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Every commit is signed off under the DCO (`git commit -s`).

## Governance

Dausos is maintained by Netflow UAB (Surfshark), part of the Surfshark group.
See [GOVERNANCE.md](https://github.com/surfshark/dausos/blob/main/GOVERNANCE.md).

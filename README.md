<h1>
  <img src="wgx-logo.png" alt="WG^x logo" width="128" height="128" style="vertical-align: middle;">
</h1>
wgx is a high-performance WireGuard client in userspace. It supports both a
local SOCKS5 proxy mode and a TUN-device mode that is compatible with the
standard `wireguard-go`/`wg` userspace workflow.

`wgx` has also been ported to Windows, macOS and Android. Prebuilt app releases are
available from the project Releases page.

It is inspired by [wireproxy](https://github.com/windtf/wireproxy), but takes a different implementation path: `wgx` is written in C, built on [libuv](https://libuv.org/), and implements WireGuard and a TCP forwarding path in userspace with performance as the first priority.

The two supported modes are:

```text
SOCKS5 mode:
browser / curl / app -> SOCKS5 -> wgx -> WireGuard UDP tunnel -> Internet

TUN mode:
browser / curl / app -> Linux routing -> TUN -> wgx -> WireGuard UDP tunnel -> Internet
```

No TUN device is required for SOCKS5 mode, and the process does not need root
privileges for normal proxy usage. TUN mode is available when you want a
drop-in userspace WireGuard interface with the familiar `wg` UAPI control path.

## Use Restriction

This project must not be used for commercial purposes or for any illegal activities.

## Features

- WireGuard client implemented in userspace.
- Local SOCKS5 proxy for TCP traffic.
- TUN-device mode for system routing through a WireGuard interface.
- Fully compatible with the standard `wireguard-go`/`wg` UAPI workflow in TUN mode.
- Written in C with libuv event loops.
- c-ares based asynchronous DNS resolver with optional cache.
- IPv4 and IPv6 WireGuard tunnel source address support.
- Reads standard WireGuard `.conf` files.
- Can auto-detect the local tunnel address from `[Interface] Address`.
- Optimized userspace TCP path for large pages and large resources:
  - delayed ACK
  - SACK blocks
  - receive-window backpressure
  - ring buffers for pending and send queues

## Requirements

Linux is the primary target.

Dependencies:

- libuv
- libsodium
- c-ares
- pthread
- Optional: liburing >= 2.0 for batched Linux TUN writes.

On Debian / Ubuntu:

```bash
sudo apt install build-essential libuv1-dev libsodium-dev libc-ares-dev
```

Install `pkg-config` and `liburing-dev` to enable TUN write batching. Both build
systems detect liburing automatically. Disable it with `make WITH_IO_URING=0`
or CMake's `-DWGX_IO_URING=OFF`.

In TUN mode, decrypted packets are queued and written to the interface in
batches: a batch is submitted when `TUN_WRITE_BATCH_MAX` (64) packets have
accumulated, or at the end of an event loop iteration, whichever comes first.

Without io_uring a TUN device needs one `write(2)` per packet, because
`tun_get_user()` consumes the whole write buffer as a single packet; several
packets cannot be glued into one `writev(2)` call. With io_uring a batch of up
to 64 packets is submitted as one linked `IORING_OP_WRITE` chain, so a burst
costs one `io_uring_enter(2)` instead of one syscall per packet:

```
write() backend : 5000 packets -> 5000 write(2) calls
io_uring backend: 5000 packets ->   79 io_uring_enter(2) calls
```

The batch numbers above come from a two-peer tunnel carrying a burst of 3000
ICMP echoes: 2907 packets arrived in 92 batches, i.e. 92 syscalls instead of
2907.

Packets keep their decryption order: the chain is linked, and packets the
kernel did not write (a full device queue returns `EAGAIN`, never a blocking
wait) are retried in order with `write(2)`. Received buffers are used directly,
without an extra copy, and are returned to their pool by the completion
callback. `RWF_NOWAIT` is not used: TUN rejects it with `EOPNOTSUPP`.

`WGX_TUN_WRITER=write` forces the plain `write()` backend, which is handy for
A/B measurements. `LOG_LEVEL=verbose` reports the backend at startup and the
packet/batch/syscall totals at shutdown.

Shutdown flushes what is still queued, cancels packets that never reached the
kernel, and drains the requests the kernel already owns before their buffers
are released. If that drain times out, the error is reported and the process
exits without freeing buffers that the kernel may still reference.

Run the TUN writer unit tests (no root, no `/dev/net/tun` needed):

```bash
make test          # or: cmake -B build && cmake --build build && ctest --test-dir build
```

## Build

```bash
make
```

The binary is created as:

```bash
./wgx
```

## SOCKS5 Mode

Start a SOCKS5 proxy from a WireGuard config:

```bash
./wgx --socks5 127.0.0.1:8899 --config wg0.conf
```

SOCKS5 username/password authentication is also supported:

```bash
./wgx --socks5 user:pass@127.0.0.1:8899 --config wg0.conf
```

If `USER:PASS@` is present, clients must authenticate with the same username and password. If it is omitted, the proxy runs in no-auth mode.

If your config contains an `Address` entry, `wgx` will use it automatically:

```ini
[Interface]
PrivateKey = ...
Address = 10.67.179.113/32, fc00:bbbb:bbbb:bb01::4:b370/128
DNS = 1.1.1.1

[Peer]
PublicKey = ...
# Optional:
PresharedKey = <base64-preshared-key>
Endpoint = wg.example.com:51820
AllowedIPs = 0.0.0.0/0, ::/0
```

You can still override the address from the command line:

```bash
./wgx \
  --socks5 127.0.0.1:8899 \
  --wg-addr 192.168.111.6 \
  --wg-addr6 fd08:5399:1111::6 \
  --config wg0.conf
```

Command-line addresses have priority over `[Interface] Address`.

## Use With curl

Use remote DNS resolution through SOCKS5:

```bash
curl --socks5-hostname 127.0.0.1:8899 https://www.kernel.org/
```

With SOCKS5 username/password authentication:

```bash
curl --socks5-hostname user:pass@127.0.0.1:8899 https://www.kernel.org/
```

## Use With Chrome

```bash
google-chrome --proxy-server="socks5://127.0.0.1:8899"
```

With username/password authentication, Chrome will prompt for credentials when the proxy requires them:

```bash
google-chrome --proxy-server="socks5://127.0.0.1:8899"
```

## Configuration

`wgx` accepts standard WireGuard-style config files:

```ini
[Interface]
PrivateKey = <private-key>
Address = <ipv4-cidr>, <ipv6-cidr>
DNS = <dns-server-ip>[, <dns-server-ip>]
ListenPort = 51820

[Peer]
PublicKey = <peer-public-key>
PresharedKey = <optional-psk>
Endpoint = <host>:<port>
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
```

In SOCKS5 mode, `Address` is used as the local source address inside the WireGuard tunnel. If no IPv4 address is present in the config, pass `--wg-addr` explicitly.

In SOCKS5 mode, `DNS` is used by the local SOCKS5 resolver for domain names sent by clients, for example `DNS = 192.168.111.1` or `DNS = 192.168.111.1, fd00::1`. Only DNS server IP addresses are used; search domains are ignored. `SOCKS5_DNS_SERVER` can still be set to override the config value.

## Logging

```bash
LOG_LEVEL=debug ./wgx --socks5 127.0.0.1:8899 --config wg0.conf
```

Supported values:

- `silent`
- `error`
- `verbose`
- `debug`

## TUN Mode

`wgx` also supports TUN-device mode. This mode is designed to work like a
userspace WireGuard implementation such as `wireguard-go`: `wgx` creates and
drives the TUN interface, exposes a WireGuard UAPI socket under
`/var/run/wireguard/<interface>.sock`, and can be configured with the standard
`wg` command.

```bash
sudo ./wgx -f wg0
```

In another terminal, apply a stripped WireGuard config and configure the
interface address/routes:

```bash
wg-quick strip wg0.conf > /tmp/wg0.stripped.conf
sudo wg setconf wg0 /tmp/wg0.stripped.conf
sudo ip addr add 192.168.111.6/32 dev wg0
sudo ip route add 1.1.1.1/32 dev wg0
curl --interface wg0 https://1.1.1.1/cdn-cgi/trace
```

TUN mode requires root privileges and external interface/route setup, matching
the behavior expected by users of `wireguard-go` and the standard WireGuard
tools.

## Project Goals

`wgx` is designed for users who want either a WireGuard-backed SOCKS5 proxy or
a userspace TUN interface with low overhead and good behavior under browser and
curl workloads.

The implementation favors:

- performance first
- predictable event-driven I/O
- fewer blocking operations
- efficient handling of concurrent connections
- robust behavior on large web pages and large assets

## Credits

This project is inspired by [wireproxy](https://github.com/windtf/wireproxy).

WireGuard is a registered trademark of Jason A. Donenfeld. This project is an independent userspace implementation and is not affiliated with the official WireGuard project.

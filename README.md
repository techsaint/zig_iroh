# zig_iroh

A [Zig](https://ziglang.org) port of [iroh](https://github.com/n0-computer/iroh). Dial another peer by
its public key and you get a direct, authenticated, encrypted QUIC connection. When the network
makes a direct connection impossible, the connection goes over a relay.

zig_iroh is **wire-compatible** with iroh. It speaks the same protocols on the same sockets, and its
gates include real-peer interop against upstream iroh. Today it is a **feature subset**. It implements
the core connection, discovery, relay, and transfer surfaces. There are quite a few gaps but it's working!

- **Ports iroh at:** `255a939b1a` (`v1.0.0-2-g255a939b1a`)

- **Toolchain:** Zig `0.16.0`

- **Status:** `1.0.0-zig-alpha2` / package `0.2.0-alpha.2` — subset alpha

## Dependencies (picoquic-picotls)

Vendored, patched, and shipped under `deps/`:

- **picoquic** — pinned `91405da4d966966f74e03ddd89a6bb8be599aa73` (MIT)
- **picotls** — pinned `a096f85363edfd9d4f019412232fb6293af504f7` (MIT); bundles **cifra** (CC0-1.0) and **micro-ecc** (BSD-2-Clause); picotls-fusion carries Apache-2.0 + MIT notices

Not vendored: the host's **OpenSSL `libcrypto`** — development headers are required to build every product **except** `noq-zigtls`. The hash-pinned `tls.zig` Zig package is fetched by the package manager on a cold cache. Full attribution: `NOTICE`.

## Requirements

- **Zig 0.16.0** — pinned exactly.
- A **C toolchain**, for the vendored engines under `deps/`.
- **OpenSSL development headers** (e.g. `libssl-dev`) — required by every product **except** `noq-zigtls`, which links no libcrypto.
- **Linux** is the tested platform.

## Build

```sh
zig build test      # library + unit tests
zig build           # default product
zig build relay     # relay server binary
```

Select the QUIC engine + TLS backend at compile time:

```sh
zig build -Dproduct=picoquic-picotls    # C QUIC engine + C TLS
zig build -Dproduct=noq-zigtls          # Zig QUIC engine + Zig TLS, no libcrypto
```

## Benchmark

Historical in-process loopback goodput against a separate-process Rust iroh pair on the same host. These runs predate the release candidate.

- `picoquic-picotls` measured 0.501x Rust iroh on 2026-08-30 with `whole-payload-stream-echo`, historical, full evidence not committed at cited paths.
- `noq-picotls` measured 2.018x Rust iroh on 2026-08-07 with `whole-payload-stream-echo`, historical, full evidence not committed at cited paths.
- `noq-zigtls` measured 2.004x Rust iroh on 2026-08-07 with `whole-payload-stream-echo`, historical, full evidence not committed at cited paths.

See [performance](./docs/PERFORMANCE.md) for the separate-process runs and their limits.

## Known gaps

This is an alpha and a feature subset, not full iroh parity. Gaps that affect users today:

- NAT traversal is not negotiated yet, on any product. A connection to a real iroh peer behind NATs stays on the relay. On the `noq` products, multipath code is behind options that default to off. `picoquic-picotls` agrees on multipath with a peer but opens no further paths itself.
- Windows does not build. The relay and the C library fail for `x86_64-windows-gnu` on `noq-zigtls`. Linux is the tested platform.
- On the `noq` products every call that waits on a connection looks at the socket once per millisecond. A server with 100 quiet connections and a waiting handler on each used about 2.4 processors on our test machine, with both ends in one process. Quiet connections that nobody waits on cost almost nothing.
- On `noq-zigtls` the 219th connection between the same two endpoints timed out in our test, although the limit was set higher. We do not know the cause yet.
- On the `noq` products, `finish` can report `ConnectionLost` when the peer has read everything and closes the connection in the same moment. The data has arrived. In Rust iroh `finish` succeeds there.
- The Zig relay does not serve `/ping` or `/generate_204`. An iroh client that probes those routes against a Zig relay does not get the answers the pinned relay sends.
- A program can set little about the transport yet. Rust iroh lets it change the number of open streams, windows, idle time, keep-alive and more. Here these are fixed: 100 streams of each kind, 128 connections per endpoint, 30 seconds of idle time.
- On `picoquic-picotls`, data a peer sends on a stream your program does not read stays in memory without a limit. Use a `noq` product if you accept peers you do not trust.
- On `picoquic-picotls`, `EndOfStream` means only that the peer finished and every byte was read. Check for errors on reads that stop early.
- The Zig QAD server is not yet proven against a verifying Rust client. The Zig QAD client does handshake with a real Rust server.

## Feature completeness

zig_iroh implements **217 of 234** required rows of iroh's user-facing feature surface (**93%**) — a working subset that names the gaps it does not yet cover. Full per-subsystem detail is in [`docs/COMPLETION_MATRIX.md`](./docs/COMPLETION_MATRIX.md).

## Security

Peers authenticate by public key. A connection by node ID completes only when the peer proves that key. A `noq-zigtls` client that dials by node ID refuses a server that sends no certificate, and nothing the unproven peer sent is kept.

Every Zig TLS client checks the full certificate chain, order, signatures, dates, CA and key use, path length, name limits, and the host name. The chain must end at a trusted anchor you configured. The C API checks relay certificates against the system roots by default.

A `noq` server drops 1-RTT packets until its own handshake completes, so it does not process stream data from a client before that client is authenticated. Long header packets are routed by destination connection ID, and congestion marks are counted only on authenticated packets.

Datagram queues charge 64 bytes per datagram on top of its payload, so a flood of empty datagrams cannot grow them without limit. Gossip nodes limit the memory held for incoming streams, and the gossip control socket is refused on any address but loopback unless your program allows it and sets a token.

Version 0.5.0-alpha has several faults that 0.6.0-alpha fixes. The worst needs no login: on `noq-zigtls` any peer could stop a program with one malformed certificate message, a few UDP packets with source port 0 could stop a `noq` server, and one HTTP request could end the DNS server and the pkarr server. See the [security note](./docs/SECURITY.md) for who is affected, in which builds, and what is not known.

This is still an alpha. Update to 0.6.0-alpha, and do not expose 0.5.0-alpha to peers or networks you do not trust.

## Products

Use `-Dproduct` to select the QUIC engine and TLS backend:

| `-Dproduct` | QUIC engine | TLS backend |
|---|---|---|
| `picoquic-picotls` | picoquic, vendored C | picotls, vendored C |
| `noq-picotls` | noq, Zig | picotls, vendored C |
| `noq-zigtls` | noq, Zig | zigtls, Zig |

### Experimental product limitations

These features are not built in the listed products.

#### `noq-picotls`

- Client sends of 0-RTT early data. Row `noq-c18`.
- Server handling of 0-RTT early data, including discarding it on rejection. Row `noq-c19`.
- Session resumption using TLS session tickets. Row `noq-c20`.
- Early connection acceptance for 0.5-RTT sends. Row `noq-k4`.

#### `picoquic-picotls`

- Unreliable QUIC datagrams through the endpoint. Row `core-unreliable-quic-datagrams`.

## License

Dual-licensed under [MIT](./LICENSE-MIT) and [Apache 2.0](./LICENSE-APACHE), matching iroh. Vendored C
dependencies retain their own licenses — see [`NOTICE`](./NOTICE).

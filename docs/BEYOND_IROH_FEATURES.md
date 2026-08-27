# Beyond iroh features

`zig_iroh` maintains a small set of additive capabilities beyond Rust iroh. Each one is floor-safe: an iroh peer that does not implement it can still interoperate normally.

| id | class | capability | why compatibility holds |
|---|---|---|---|
| `tls-1rtt-psk-resumption` | negotiated capability | zigtls supports 1-RTT PSK session resumption. | Resumption uses TLS tickets; without a usable ticket, the connection performs a full handshake. |
| `transport-swap-seam` | product portfolio | Three compile-time transport products combine picoquic or noq with picotls or zigtls. | Product selection is internal to the build; each product speaks the standard QUIC/TLS protocols on the wire. |
| `release-artifact-portfolio` | product portfolio | Releases provide both a pure-Zig product and a Zig+C product. | A build artifact choice is not visible to a peer on the wire. |
| `secretkey-owner-zeroize` | hygiene hardening | Long-lived, connection-owned secret material is scrubbed during teardown and fallible initialization unwind. | Memory scrubbing is not wire-observable. |
| `rpk-client-pin-fail-closed` | hygiene hardening | Raw-public-key client verification requires a decodable iroh SNI pin and uses a constant-time pin comparison. | This is client-side acceptance tightening; an iroh peer presenting a valid SNI continues to interoperate. |

New additive capabilities are recorded here when they land. A capability that would prevent normal interoperability with a real iroh peer is not a superset; it is a compatibility defect.

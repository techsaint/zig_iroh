# Changelog

All notable public-distribution changes to `zig_iroh` are documented here.

`zig_iroh` is an alpha-stage Zig port of iroh. It targets wire compatibility with upstream iroh for the implemented surfaces, but it is still a feature subset and is not yet a complete replacement for the Rust implementation. APIs, build options, and product behavior may change between alpha releases.

Versions in this file are public source-distribution versions.

Supported product builds:

- `picoquic-picotls` — C QUIC + C TLS
- `noq-picotls` — native Zig QUIC + C TLS
- `noq-zigtls` — native Zig QUIC + native Zig TLS, with no libcrypto dependency

## [0.5.0-alpha] — 2026-08-21

### Added
- **iroh-docs — a new document-synchronization subsystem** (initial pass): a signed-record data model and keys (`Author`, `NamespaceSecret`, `Entry`, `Record`, `SignedEntry` — dual Ed25519 signatures over the canonical entry encoding, with redacting key formatters); an in-memory replica store with iroh-docs latest-wins conflict resolution; range-based set reconciliation (the "ranger"); and the `/iroh-sync/1` postcard sync-wire framing. The signed-record bytes and the `/iroh-sync/1` frames are verified byte-identical against the vendored upstream `iroh-docs` reference in both directions. See Alpha notes for what is proven versus deferred.
- Blobs remote-store control plane (opt-in): a length-prefixed request/response RPC over a QUIC bi-stream (ALPN `iroh-blobs-store-rpc/1`) letting a peer drive add / get / list / tag and partial-blob operations against a remote store, generic over the in-memory and filesystem backends. This is a Zig-to-Zig control framing and is not registered on default nodes (see Alpha notes).
- Live QUIC Address Discovery (`/iroh-qad/0`) client interoperability, proven against a real rustls/iroh server: the Zig client completes the handshake and reads a wire-correct observed-address report.
- Kotlin, Swift, and Python FFI bindings validated by independent toolchain rebuilds against the C-ABI (create endpoint → node id → close).

### Changed
- Advanced the pinned `picoquic` and `picotls` C dependencies to absorb upstream security fixes (crash-after-reset, pool use-after-free, and buffer over-read repairs; TLS 1.3 / RFC 8446 conformance). The wire is byte-unchanged. Applies to `picoquic-picotls`.
- Relay-URL parsing and canonicalization now match upstream iroh across the full Unicode host space (UTS46 / IDNA, Unicode 17), including host validation and canonical host form.
- Relay, discovery, and transport locks now park (`std.Io.Mutex`) instead of spin-waiting, reducing CPU under lock contention.
- pkarr / DNS TXT-record attributes now emit in upstream iroh's attribute order (`relay`, then `addr`, then `user-data`) independent of input order, so equal-timestamp signed records tie-break identically to iroh.
- Mainline-DHT lookups and puts fan out α=3 concurrent queries per round (opt-in).
- DNS-server rate-limiting keys on the `X-Forwarded-For` first hop (proxy-aware), zone-store eviction keys on local store time, and bencode parsing rejects non-canonical integers (BEP-3 strict).

### Fixed
- Native `noq` idle CPU: the connection drain now parks instead of busy-polling when idle, so idle CPU no longer scales with connection count and light load no longer exhausts memory. See Alpha notes for the residual.
- `picoquic` port-mapping renewal now re-advertises the external address on renew.
- BBR3 congestion-control estimator overshoot (it over-estimated the bottleneck bandwidth) is fixed; it now converges to link rate. BBR3 is opt-in; default congestion control is Cubic.
- Gossip frame-size boundary now matches iroh's asymmetric length rule (`read_lp` inclusive-max accept / `write_frame` exclusive-max reject), fixing a false interop reject when peers use different, un-negotiated maximum message sizes.
- Blobs wire encoding streams large responses (bao output and observe-request decode) instead of buffering whole frames, and large range-spec requests no longer overflow a fixed request buffer.
- `picoquic` `SendStream` now reports live reset/stop state and echoes a peer's application error code back in `RESET_STREAM` (previously a stub / hardcoded `0`); wire-visible and floor-compatible.
- Assorted correctness fixes in gossip (uninitialized-cache read, membership-eviction control flow) and the mainline DHT (krpc error-path memory leak).

### Security
- Memory-safety hardening in the native `noq` transport: connection close is now idempotent (a repeated close on a copied handle no longer double-frees); stream handles carry generation cookies that close a use-after-reuse / getter TOCTOU (stale operations return `NotConnected`); and a remotely-triggerable anti-replay panic is fixed (a packet exactly 128 packet-numbers behind no longer panics a safe build).
- Bounded the native `noq` inbound datagram receive queue (drop-oldest) to close an unbounded-memory-growth exposure; a single datagram larger than the window fails the connection per RFC 9221.
- Ticket / endpoint-address decoding hardened against peer-supplied input: a length varint could integer-overflow the ticket decoder (panic under ReleaseSafe / out-of-bounds read under ReleaseFast), and an endpoint-address decode could double-free on the allocation-failure path — both fixed.
- Memory-safety fixes in blobs (double-free repairs in range-spec, collection, and hash-sequence ownership; a request-buffer overflow) and in mainline-DHT / krpc bencode decoding (double-free of shared parse-tree arrays via a borrow ownership model).
- Relay-URL dial validation now funnels every production dial through one canonicalizing validator, removing a dial over-accept; punycode decoding is now linear-time, closing an adversarial-label quadratic-time denial-of-service.
- Constant-time comparison of the native `noq` stateless-reset token (previously a timing side-channel on the secret token).
- Discovery / DNS hardening across three independent security reviews: DNS-spoofing defenses, HyParView membership cardinality bounds, and resource caps over the shared discovery / gossip / relay surface; the DNS serve path verifies once against a trusted store and fails closed on NODATA.
- Raw-public-key peer identity is now published only after CertificateVerify in the `picoquic` transport.

### Alpha notes
- `zig_iroh` remains alpha and a feature subset — many iroh-compatible surfaces, not full parity.
- iroh-docs is new and partial. Signed records and keys are implemented and proven byte-identical against the vendored upstream `iroh-docs` reference in both directions. The replica store is in-memory only (no filesystem / redb persistence yet). Range reconciliation and the `/iroh-sync/1` frames are proven byte-identical to iroh-docs, and convergence is proven over upstream-produced frames — but a live networked sync against a running iroh peer (endpoint / router ALPN registration and the `Doc` / `DocsApi` types) is not yet wired. iroh-docs interop is proven at the byte / differential level, not yet as a live handshake.
- The blobs remote-store RPC is a Zig-to-Zig control plane and is not wire-compatible with iroh's own (irpc) store RPC; it is opt-in and not registered on default nodes, and the blob data wire (`/iroh-bytes/4`) is unchanged.
- QAD interop is proven for the client path (on `noq-zigtls`) against a real rustls/iroh server; the Zig QAD server path is not yet proven against a verifying rustls client.
- BBR3 congestion control is opt-in; its estimator fix is validated behaviorally against a deterministic bottleneck oracle, not a live socket. Default interop congestion control is Cubic.
- The native `noq` idle-CPU fix brings idle CPU from roughly 100% down to a few percent at higher connection counts (not to 0–1% at every connection count) — a documented residual, not a regression.
- Gossip mixed-maximum-message-size framing and several parity items are locked on unit and differential tests; a live real-peer run for those is still outstanding.
- The release surface is partial: prebuilt server binaries (`relay`, `iroh-dns-server`) ship for `linux-x86_64-gnu` only; the multi-platform archive matrix and container images are not yet built.
- Native datagram additions remain `noq`-only; `picoquic-picotls` native datagram plumbing is unchanged.

## [0.4.0-alpha] — 2026-08-10

### Added
- DNS discovery across UDP, TCP, DNS-over-TLS, and DNS-over-HTTPS.
- DNS / pkarr publication controls: publish enablement, configurable TTLs, relay-record filtering, and republish lifecycle handling.
- Cross-implementation DNS visibility coverage for Rust iroh clients publishing through the Zig DNS server path.
- Substantially expanded blobs support: durable filesystem-backed content storage; content-addressed publication; read-time hash verification; durable named tags and reopen; backend-generic blobs facade APIs; downloader orchestration; tag-aware garbage collection; seekable complete-blob readers; partial BAO lifecycle and durable partial resume; blob ticket and Observe wire fixes; real interoperability coverage against `iroh-blobs`.
- Opt-in 0-RTT early data for the native `noq` transport (connection options, router accept hooks, protocol-handler accept hooks), with anti-replay protection. 0-RTT is default-off.
- Native `noq` datagram support for `noq-picotls` and `noq-zigtls`, with bounded outbound datagram queues.
- Byte-identical wire coverage for additional native `noq` packet types (protected Handshake and 0-RTT packets).
- ACME TLS-ALPN-01 certificate provisioning for relay deployments with multiple hostnames, with fail-closed certificate selection for unprovisioned hostnames.
- Explicit X.509 trust-store support and production certificate-validation coverage for the native TLS path.
- Network-reporting improvements: STUN/UDP server-reflexive address evidence and bounded NAT-classification heuristics.
- Relay runtime-map behavior so online relay selection can probe past an unavailable relay candidate.

### Changed
- Shipped products now use concrete product-specific transport builds instead of a runtime-swappable transport engine; the previous catch-all default transport product was retired — select one of the three explicit products.
- `picoquic-picotls` uses an event-driven receive loop, reducing busy polling.
- Native `noq` relay-path datagram sizing follows the QUIC engine's negotiated packet capacity instead of a smaller independent cap.
- Native `noq` PTO deadline tracking keeps maintained per-space state instead of rescanning sent packets.
- x86_64 builds requesting AES/AVX complete the CPU feature set for hardware-accelerated AES-GCM.
- BBR3 and Cubic congestion-control arithmetic use widened intermediates and saturating clamps to avoid overflow while preserving wire behavior.
- Endpoint ticket encoding handles valid larger endpoint-address tickets.
- pkarr timestamps use wall-clock microseconds with same-process monotonicity.

### Fixed
- Native `noq` throughput regression from large per-send zeroing after the receive ceiling was raised.
- `picoquic-picotls` cross-host throughput regression from holding the receive-pump mutex across a blocking wait.
- Native `noq` responder stalls where server-side data-space PTO was not armed after handshake establishment.
- Idle-timeout issue where local keep-alive / PTO probes could re-arm idle state against a silent peer.
- Gossip API self-deadlock (serialized mutable gossip state without re-entering the public lock).
- DNS server handler lifetime so detached TCP / DoH handlers cannot outlive shared resolver storage.
- Discovery server idle-client behavior so one idle client cannot starve later clients.
- zigtls pending-handshake cleanup on error paths; ALPN readout timing; a native TLS client handshake-key discard that could strand the Finished flight.
- Relay candidate selection so runtime relay maps are authoritative over a pinned home relay URL.

### Security
- Hardened `SecretKey`: key material scrubbed on deinit and fallible-init unwind; optimizer-safe zeroization; debug/structural formatting no longer exposes raw key bytes.
- Strict rejection of malformed textual signatures and malformed STUN length fields (previously panic-prone).
- TLS handshake record handling fails closed on oversized malformed records instead of aborting the relay process.
- ACME validation is CA-pinned (not skip-verify); challenge-certificate serving is limited to the expected TLS-ALPN-01 path; incompatible static-cert-plus-ACME config fails hard.
- Pre-handshake admission hardening in the native `noq` transport to reduce pre-state-allocation denial-of-service surface.
- Mutation-backed negative coverage for 0-RTT anti-replay and certificate-validation defenses.
- Observable counters for relay/endpoint backpressure drops (queue-full and allocation-failure drops are no longer silent).

### Alpha notes
- `zig_iroh` remains alpha and feature-subset — many iroh-compatible surfaces, not yet full parity.
- 0-RTT is opt-in and proven for Zig-to-Zig native `noq`; Rust-peer 0-RTT resumption interop is not yet claimed.
- ACME issuance was validated against an ACME test environment; production CA issuance and live renewal are not yet claimed.
- Native datagram additions are for the `noq` products; `picoquic-picotls` native datagram plumbing is unchanged.
- Treat published benchmark ratios separately from this changelog.

## [0.3.0-alpha] — 2026-07-31

### Added
- First public source distribution of `zig_iroh`, with three product builds (`picoquic-picotls`, `noq-picotls`, `noq-zigtls`).
- Alpha feature subset: identity, QUIC + TLS / raw-public-key transport, relay fallback, pkarr / DoH discovery, mainline-DHT discovery, blobs, and gossip, with real iroh interoperability coverage for the implemented surfaces.

### Alpha notes
- A hardened feature subset, not full iroh parity. Beta is reserved for broader feature completeness.

# Changelog

All notable public-distribution changes to `zig_iroh` are documented here.

`zig_iroh` is an alpha-stage Zig port of iroh. It targets wire compatibility with upstream iroh for the implemented surfaces, but it is still a feature subset and is not yet a complete replacement for the Rust implementation. APIs, build options, and product behavior may change between alpha releases.

Versions in this file are public source-distribution versions.

Supported product builds:

- `picoquic-picotls` — C QUIC + C TLS
- `noq-picotls` — native Zig QUIC + C TLS
- `noq-zigtls` — native Zig QUIC + native Zig TLS, with no libcrypto dependency

## [0.6.0-alpha] — 2026-12-30

### Security

- Update now if you run `noq-zigtls` where peers you do not control can reach it. In 0.5.0-alpha any peer, not yet identified, could stop your program with one malformed certificate message. Servers and clients were both affected. Builds with safety checks (Debug and ReleaseSafe) stopped. Builds without them read past the end of the message, and their behavior is undefined. Applies to `noq-zigtls`.
- UDP packets with source port 0 can no longer stop a server. Linux delivers them but refuses every answer, and 0.5.0-alpha took that for a failure of its own: a Debug build ended, also the DNS server, and a `Router` in a ReleaseSafe build took no new connections any more, without a message. Such packets are now dropped on arrival. An error while a connection is taken no longer ends the router's loop.
- On `picoquic-picotls` one node could keep other peers from connecting over a relay, without a login. The endpoint guessed which connection a relayed packet belonged to. It now ties a relayed connection to the node that opened it, and then to the key that the peer has proven. An answer that cannot be sent costs that packet and nothing else. Applies to `picoquic-picotls`.
- With port mapping switched on (it is off by default), an answer with an address text of more than 255 bytes, from the router or a device that answers in its place, could stop a program in builds with safety checks. Such a text is now refused, here and everywhere else an address is read from outside.
- On 32-bit machines one packet with a very large length field could stop a `noq` endpoint in builds with safety checks, before any handshake. Applies to `noq-picotls` and `noq-zigtls`.
- A `noq-zigtls` server now looks at no more than 8 offered session tickets per connection, in one pass. Before, a small message with many offers cost it much computing time.
- A `noq-zigtls` server that speaks one protocol now refuses a client that asks for another one or for none.
- A certificate without host names is no longer accepted by its old common name field. A wildcard needs two labels after it.
- Update now if you run the DNS server or the pkarr server from 0.5.0-alpha, or if you query relays or routers you do not trust. In 0.5.0-alpha, one HTTP request with an `Expect` header, or a chunked body with a very large chunk size, ended the DNS server and the pkarr server in builds with safety checks (Debug and ReleaseSafe). No login was needed. The same chunk size in an answer from a relay or a router ended a client that asks for a pkarr record, and ended UPnP discovery. Builds without safety checks did not end in our tests, but the faulty code still ran there and the behavior is undefined. We know of no case of data loss or code execution from this fault. Until you update, do not expose the DNS or pkarr HTTP ports to untrusted networks.
- Update if your program runs more than one `picoquic-picotls` endpoint. The endpoints shared a random number generator of the C library without a lock. Used from two threads at once it could step past the end of its array: a build with safety checks stopped, a build without them could write 8 bytes behind the array. No peer needs to do anything for this. One lock now covers it, and the crypto providers are no longer taken away while another endpoint uses them. Applies to `picoquic-picotls`.
- A `noq-zigtls` client that dials by node ID now refuses a server that sends no certificate. Before, such a server needed no key, and the connection reported the dialed node ID as the peer. A refused dial sends a close with a TLS error, and nothing the unproven peer sent is kept. Applies to `noq-zigtls`.
- Every Zig TLS client now checks the full certificate chain: order, signatures, dates, CA and key use, path length, name limits, and the host name. The chain must end at a trusted anchor you configured. The C API checks relay certificates against the system roots by default. Before, the C API switched the relay check off for every relay.
- A server that cannot use a resumption ticket you offered now declines it and runs a full handshake. Before, `noq-zigtls` aborted the handshake. Applies to `noq-zigtls`.
- A `noq` server now drops 1-RTT packets until its own handshake completes. Before, it processed stream data from a client before the client Finished message, so before the client was authenticated. Applies to `noq-picotls` and `noq-zigtls`.
- A `noq` endpoint now routes every long header packet by destination connection ID, and checks version negotiation and retry packets come from the peer they claim to be from. Before, a second connection on the same socket could be sent to the first connection, and a spoofed version negotiation packet could end a dial. Applies to `noq-picotls` and `noq-zigtls`.
- A `noq` endpoint counts congestion marks only on authenticated packets, counted per packet number space. Before, it counted marks before decryption, in one shared counter. A spoofed marked packet could make you report congestion that never happened. Applies to `noq-picotls` and `noq-zigtls`.
- The Zig TLS engine fixes memory faults a peer could trigger: a payload freed twice, a dangling output buffer after an allocation failure, and handshake data buffered without limit before authentication. Reassembly is capped by default at 65,540 bytes. Applies to `noq-zigtls`.
- A `noq` endpoint now counts only its own probe packets when it looks for the largest packet a path can carry. Before, another padded packet sent at that moment could be taken for the probe, and its acknowledgement raised the packet size to one that nobody had tried. Data then stalled until the endpoint noticed. Applies to `noq-picotls` and `noq-zigtls`.
- `noq` datagram queues now charge 64 bytes per datagram on top of its payload. Before, a flood of empty datagrams grew both queues without limit. Applies to `noq-picotls` and `noq-zigtls`.
- Connection IDs on `noq` now survive packet loss. A lost new-ID or retirement frame is sent again with the same number, ID and token, and a retired ID is replaced, so five are in use at any time. Before, five IDs lasted a whole connection and a lost frame was never resent. Applies to `noq-picotls` and `noq-zigtls`.
- Gossip nodes now limit the memory held for incoming streams, and charge each entry for what it costs. One peer at the limit loses its own oldest rejected stream, never a smaller peer's. The gossip control socket is refused on any address but loopback, unless your program allows it and sets a token.

### Added

- Documents (iroh-docs) now sync live over QUIC, and sync with a real Rust iroh-docs peer. You get a document API to create, open, set, and get entries, a query builder, tickets, and a file-backed store. Entries a document refers to are protected from blob garbage collection. Before, only the signed records, an in-memory store, and the sync wire format existed, with no live sync.
- The C API now covers connecting and accepting, reading and writing streams, gossip, and a blob store. Before, it only created an endpoint, read its node ID, and closed it.
- The C API adds `iroh_connection_remote_node_id`, which writes the peer node ID of a connection. `iroh_recv_stream_read` now returns what has arrived. Before, it waited for a full buffer.
- An endpoint now finds its relay again after it loses the connection. It tries again at once, then with pauses that grow to 16 seconds, for as long as it lives, and takes the next relay of the list when one does not answer. Direct connections go on meanwhile. `watchHomeRelayStatus` tells your program about it, and `networkChange` asks for a check. Before, such an endpoint stayed without a relay until your program called `online()` again. Applies to all three products.
- `SendStream.stopped()` waits until the peer has acknowledged a whole stream, or tells you that the peer stopped it and with which code. `pendingFailure()` says why a read or a write failed. In C: `iroh_send_stream_stopped`.
- You can put a time limit on the waits of a stream and on accepting one: `setTimeout` and `setAcceptTimeout` in Zig, `iroh_send_stream_set_timeout_ms`, `iroh_recv_stream_set_timeout_ms` and `iroh_connection_set_accept_timeout_ms` in C. When the limit runs out, C returns the new `IROH_ERR_TIMEOUT`. The stream stays usable.
- `iroh_send_stream_write` in the C API writes what fits and returns how many bytes it took.
- An endpoint can now be closed, shared between threads and freed safely, in Zig and in C. `close()` ends every waiting call at once. A closed endpoint refuses new connections. Before, it finished the handshake anyway.

### Changed

- An endpoint now accepts every authenticated peer by default. Before, it refused peers it did not know. A pinned peer still wins. Set `accept_unknown_peer` to false (Zig) or `refuse_unknown_peers` (C) to keep the old behavior. See the upgrade notes.
- `Connection.close` now takes an error code and a reason, and sends them to the peer. Before, it always sent code 0 and an empty reason. Use `closeDefault` for the old behavior. This breaks existing code. See the upgrade notes.
- A read, a write, `finish` and accepting a stream now wait for as long as it takes, unless you set a limit. Before, the `noq` products gave up after 60 seconds, so a stream that was quiet for a minute ended with an error. On `picoquic-picotls`, accepting a stream gave up after 15 seconds. See the upgrade notes.
- Stream reads and writes now use buffers you own. `SendStream.writer` and `RecvStream.reader` take a buffer, and `flush` and `finish` take the writer. This breaks code that calls the old forms.
- The client now offers all its configured protocols (ALPNs) in one hello. The server picks its preferred one. Before, the client offered one, so a server could not apply its own preference.
- A relay now sends a named rate-limited status when it throttles a client. Before, the same reply had no name and looked like an unknown status.
- The `noq` flow control windows now match iroh: 1,250,000 bytes per stream, up from 256 KiB, and 20,000,000 bytes per connection, up from 1 MiB. Applies to `noq-picotls` and `noq-zigtls`.
- Blob transfers no longer load a whole blob into memory. The receiver verifies and writes one chunk at a time, and a failed transfer publishes nothing.
- On `noq`, a peer can now have 100 streams of each kind open at once on one connection, as with Rust iroh. Before, it was 16. Every connection has its own stream handles, so one busy peer can no longer use up what the others need. What a connection keeps for sending is limited to 10 MB, and a program that writes more waits. Applies to `noq-picotls` and `noq-zigtls`.
- The `picoquic-picotls` connection cap is now an option. Running out returns a named error. `picoquic-picotls` no longer builds for 32-bit targets. It stops at compile time with a named message.
- `noq` does less work per packet when few streams are open. Sending 64 MiB on one stream takes 31% fewer CPU instructions on `noq-zigtls` and 25% fewer on `noq-picotls` (loopback, ReleaseFast, median).
- Gossip dials now run outside the gossip lock, at most 8 at once. Messages for a peer being dialed wait in a bounded queue. Before, sending to a peer that did not answer blocked the whole gossip node for up to 10 seconds.
- `iroh_endpoint_create` in the C API now accepts any peer that proves its key. Before, it refused peers it did not know.

### Fixed

- `picoquic-picotls` now works with several peers at once. Before, packets of equal size that left at the same moment were sent as one batch to the first peer. A program that served three clients dialing together worked in 2 of 20 runs, now in 20 of 20. A dial that reached the wrong peer was refused, so no wrong peer was accepted. Applies to `picoquic-picotls`.
- A connection between two `picoquic-picotls` endpoints now ends when one of them disappears. Before, no idle limit was announced and the connection stayed open for good. Applies to `picoquic-picotls`.
- The package builds from a checkout whose files are writable by the group (umask 002). Before, the check of the C sources refused it.
- `connect` now returns the connection when the server closes right after accepting, for example to say it is busy. You can read the close code and reason. Before, the dial failed.
- Data that arrived before a peer closed is no longer thrown away, on all three products. Streams can still be accepted and read to their end. A stream cut off by the peer closing now ends with an error, not a clean end. On `picoquic-picotls` this now holds for a read timeout, our own close and a peer reset too, not only for a peer close. A message cut off in the middle of a document sync is now reported as truncated instead of counting as a successful exchange.
- A dial that the server refuses on `picoquic-picotls` now ends at once with a lost-connection error. Before, it waited 15 seconds for a timeout. Nobody answering is still a timeout. Applies to `picoquic-picotls`.
- `Router.shutdown` now ends handlers that wait on a connection. Before, one waiting handler could hold it up. Call it once: it frees the router.
- `connectByIdWithOpts` now passes your fallback protocols and the wish to send early data on to the dial. Before, it dropped both without a word.
- `Endpoint.online()` no longer hangs forever on a machine with few CPUs. It returns `error.ConcurrencyUnavailable` if it cannot start its background workers. Call it again to finish only the work that is missing. Before, a second call reported success and nothing was published.
- A relay or DNS server that runs for a long time no longer grows memory with every connection. Before, both used an arena that never freed.
- The DNS server with port 0 now takes its UDP and TCP sockets as a pair. Before, a taken TCP port failed the start and left a UDP socket open with nobody reading it.
- UPnP requests to a router now have time limits: 1 second for discovery, 3 seconds for all mapping requests together, and 1 second to delete a mapping. Before, a router that said nothing held `online()` and `close()` without limit. If the answer to a new mapping is lost, the program asks the router who owns the port and deletes the entry only if it is ours.
- Two connections from the same node over a relay now both work on `picoquic-picotls`. Before, the second one never completed. Applies to `picoquic-picotls`.
- When memory runs out during a handshake on `noq-zigtls`, the connection fails with `OutOfMemory`. Before, one block could be freed twice at one moment of a dial, and others leaked. Applies to `noq-zigtls`.
- Dialing the same peer again works on `noq-zigtls`. Before, after a peer sent a session ticket, every later dial to that peer with another protocol failed, and every dial after the ticket expired failed. A ticket that does not fit now falls back to a full handshake. Applies to `noq-zigtls`.
- Downloads on `noq` no longer stall when the receiver fills its advertised window. Before, the larger window was flushed only after about 5 seconds. Bulk writes on `noq` now fill their packets. Applies to `noq-picotls` and `noq-zigtls`.
- A `picoquic-picotls` client now accepts the peer's last allowed stream. Before, it refused stream number N of N. Applies to `picoquic-picotls`.
- `remoteAddress()` on `picoquic-picotls` no longer crashes a program when the connection has no path yet. It returns no address. Applies to `picoquic-picotls`.
- Two connections between the same two nodes can now be open over a relay at the same time on `noq-picotls` and `noq-zigtls`, and a second connection after a closed one works there.
- A relay that stops reading no longer stalls the endpoint. Relay datagrams go into a queue of up to 512 datagrams or 1 MiB, and a thread of its own writes them. A full queue drops the new datagram, and QUIC sends the data again. Before, one such relay stopped every connection, direct ones too, and blocked `close()`. Applies to all three products.
- A gossip neighbor that stops reading no longer stops the gossip node. Each neighbor has its own queue, 4 MiB per connection and 64 MiB per node by default, and is dropped after 30 seconds without progress. Before, one such neighbor made every gossip call wait up to 60 seconds per message on `noq`, or made memory grow without limit on `picoquic-picotls`.
- One gossip thread per node now reads all connections. Before, every accepted connection kept a thread of its own. When a peer leaves, the last messages it sent are now read before the peer is dropped, and ending a stream no longer waits for the peer's acknowledgement.
- The document file store now writes a new file and renames it, so a crash cannot leave a half-written store. Inserts are written in batches of up to 64 entries. `sync()` writes at once.
- A blob read through the C API no longer sends two requests where the server answers one, hangs for 30 seconds, and fails. It sends one.
- A `picoquic-picotls` endpoint now reads datagrams up to the shared 8,192 byte limit. Before, a datagram over 2,048 bytes failed the whole receive batch. A bad datagram is now counted and dropped on its own. Applies to `picoquic-picotls`.
- Sequential streams on `noq` reuse their slots safely. A real Rust peer can run 128 streams in a row over one connection in each direction with at most 4 slots in use at once. Applies to `noq-picotls` and `noq-zigtls`.
- Streams that open and close no longer pile up state on `picoquic-picotls`. Before, 1,000 open-and-close cycles left about 3,000 state objects behind until shutdown. Applies to `picoquic-picotls`.

### Alpha notes

- This is still an alpha and a feature subset, not full iroh parity.
- On `picoquic-picotls`, a stream cut off by a read timeout, our own close or a peer reset ended like a clean end until this release. That is fixed here, but `EndOfStream` still means only that the peer finished and every byte was read, so check for errors on reads that stop early.
- NAT traversal is not negotiated yet, on any product. A connection to a real iroh peer behind NATs stays on the relay. On the `noq` products, multipath code is behind options that default to off. `picoquic-picotls` agrees on multipath with a peer but opens no further paths itself.
- Windows does not build. The relay and the C library fail for `x86_64-windows-gnu` on `noq-zigtls`. The DNS server built in the same check. Linux is the tested platform.
- On `picoquic-picotls`, data a peer sends on a stream your program does not read stays in memory without a limit. Use a `noq` product if you accept peers you do not trust.
- On the `noq` products every call that waits on a connection looks at the socket once per millisecond. A server with 100 quiet connections and a waiting handler on each used about 2.4 processors on our test machine, with both ends in one process. Quiet connections that nobody waits on cost almost nothing. The next release changes this.
- On `noq-zigtls` the 219th connection between the same two endpoints timed out in our test, although the limit was set higher. We do not know the cause yet.
- On the `noq` products, `finish` can report `ConnectionLost` when the peer has read everything and closes the connection in the same moment. The data has arrived. In Rust iroh `finish` succeeds there.
- The Zig relay does not serve `/ping` or `/generate_204`. An iroh client that probes those routes against a Zig relay does not get the answers the pinned relay sends.
- A program can set little about the transport yet. Rust iroh lets it change the number of open streams, windows, idle time, keep-alive and more. Here these are fixed: 100 streams of each kind, 128 connections per endpoint, 30 seconds of idle time.
- The Zig QAD server is not yet proven against a verifying Rust client. The Zig QAD client does handshake with a real Rust server.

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

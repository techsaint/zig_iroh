/*
 * iroh_ffi.h — C-ABI surface of the Zig iroh port for language bindings.
 *
 * The original create/node_id/close ABI below is stable. The projection
 * extension is additive and exists to drive real iroh behavioral tests through
 * the product's Endpoint facade. It is not a replacement for the public
 * language-binding API.
 */
#ifndef IROH_FFI_H
#define IROH_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define IROH_OK 0
#define IROH_ERR_INVALID (-1)
#define IROH_ERR_BUFFER_TOO_SMALL (-2)
#define IROH_ERR_INIT (-3)
#define IROH_ERR_NOMEM (-4)
#define IROH_ERR_IO (-5)
#define IROH_ERR_PARSE (-6)
/**
 * A wait limit set by `iroh_send_stream_set_timeout_ms`,
 * `iroh_recv_stream_set_timeout_ms` or
 * `iroh_connection_set_accept_timeout_ms` ran out. The stream/connection is
 * NOT broken: nothing is lost and a later call continues where this one
 * stopped. Without a limit set (the default) a waiting call never returns
 * this status.
 */
#define IROH_ERR_TIMEOUT (-7)

/** Opaque owned endpoint handle. */
typedef struct iroh_endpoint iroh_endpoint_t;
/** Opaque owned connection handle. */
typedef struct iroh_connection iroh_connection_t;
/** Opaque owned send-stream handle. */
typedef struct iroh_send_stream iroh_send_stream_t;
/** Opaque owned recv-stream handle. */
typedef struct iroh_recv_stream iroh_recv_stream_t;

/**
 * Handle lifetime (applies to every handle type: endpoint, connection, send
 * stream, receive stream, blob store, gossip node, gossip topic):
 * - A handle's memory lives until its owner has closed or reaped it, every
 *   call already running on it has returned, and its children are gone.
 * - After you close or reap a handle, start no new call on it. Calls that
 *   were already running when the close/reap happened stay safe and may run
 *   to their normal end.
 * - Closing or reaping the same handle twice concurrently from two threads
 *   is a caller error. Close or reap each handle once; a second close or
 *   reap is a caller error (the memory it would touch may already be gone).
 * - One call at a time reads a receive stream, and one at a time writes or
 *   finishes a send stream. Two reads of one stream in two threads would take
 *   the same bytes. (Closing or reaping while a call runs is allowed, see above.)
 */

/** Library/product version (static storage; never free). */
const char *iroh_ffi_version(void);
/** Per-thread description of the most recent failure (static storage; never free). */
const char *iroh_ffi_last_error(void);

/**
 * Stable endpoint constructor: generated keypair, loopback bind, relay disabled.
 * Peer policy (FR3 R10): any peer that proves its key is accepted, like
 * upstream; use `iroh_connection_remote_node_id` to decide whom to serve.
 * On success, writes an owned handle to out_endpoint.
 */
int iroh_endpoint_create(iroh_endpoint_t **out_endpoint);
/** Write the endpoint public node id as a z32 string (requires 53 bytes). */
int iroh_endpoint_node_id(iroh_endpoint_t *endpoint, char *out_buf, size_t out_cap);
/** Write the peer's public node id as a z32 string (requires 53 bytes). */
int iroh_connection_remote_node_id(iroh_connection_t *connection, char *out_buf, size_t out_cap);
/**
 * Final endpoint reaper. NULL-safe. After this call the endpoint handle is
 * unusable. Live connections are closed immediately so a blocked stream/blob
 * read ends with an error promptly (it does not wait for a stream wait limit);
 * if child connection or stream handles remain, native destruction
 * is deferred until their final reaper releases the parent, and that
 * teardown waits for any in-flight endpoint-pinned operation to finish.
 */
void iroh_endpoint_close(iroh_endpoint_t *endpoint);

/* ── Behavioral-test projection extension (additive) ───────────────────── */

/**
 * Endpoint options are copied during construction. `bind_ip_port` is nullable
 * and defaults to 127.0.0.1:0. `alpns` must contain 1..8 non-empty C strings,
 * each no more than 64 bytes. `relay_url`, when non-NULL, configures a custom
 * real relay client; it is copied during construction and is suitable for a
 * local `iroh::test_utils` relay server.
 *
 * PEER POLICY (FR3 R10): endpoints created with this v1 constructor ACCEPT
 * any peer that proves its key, matching iroh_endpoint_create and upstream.
 * Callers that want refusal opt in explicitly with the versioned v2
 * constructor below (`refuse_unknown_peers = 1`); a pinned `expected_peer`
 * (Zig API) always wins. Refusal, when requested, is enforced on BOTH
 * engines: picoquic at the RPK certificate verifier; noq by refusing the
 * first-flight Initial before connection creation.
 * The struct layout is unchanged from the shipped header.
 */
typedef struct iroh_endpoint_options {
    const char *bind_ip_port;
    const char *const *alpns;
    size_t alpns_len;
    const char *relay_url;
} iroh_endpoint_options_t;

/** Create an endpoint using caller-owned, copied options (v1; accepts any authenticated peer). */
int iroh_endpoint_create_with_opts(
    const iroh_endpoint_options_t *options,
    iroh_endpoint_t **out_endpoint);

/**
 * Versioned endpoint options (v2). `struct_size` MUST equal
 * sizeof(iroh_endpoint_options_v2_t); the constructor rejects any other value
 * so an old iroh_endpoint_options_t (v1) is never reinterpreted as v2.
 * `refuse_unknown_peers`: 0 = accept any peer that proves its key (the
 * default, like upstream), 1 = refuse inbound peers whose key is not pinned
 * (enforced on both engines); any other value is rejected. A zeroed struct
 * therefore gives the accepting default.
 */
typedef struct iroh_endpoint_options_v2 {
    size_t struct_size;
    const char *bind_ip_port;
    const char *const *alpns;
    size_t alpns_len;
    const char *relay_url;
    int refuse_unknown_peers;
} iroh_endpoint_options_v2_t;

/** Create an endpoint using caller-owned, copied versioned options. */
int iroh_endpoint_create_with_options_v2(
    const iroh_endpoint_options_v2_t *options,
    iroh_endpoint_t **out_endpoint);

/**
 * LOCAL-DEV (additive): create a custom-relay endpoint that verifies the relay
 * TLS chain against the explicit PEM trust anchor at `ca_pem_path` (copied
 * during construction) instead of the system roots. It still verifies: a relay
 * certificate that does not chain to the supplied anchor is rejected. There is
 * no insecure/skip-verify flag here or on `iroh_endpoint_create_with_opts`,
 * which keeps system roots. Default and release libraries have no skip surface
 * at all. The single exception is a library built with the Zig build option
 * `-Dtest_utils=true` (default off; test-only FFI surface, mirroring upstream
 * iroh's `test-utils` feature): it exports
 * `iroh_endpoint_set_insecure_skip_relay_cert_verify` (declared below under
 * `IROH_FFI_TEST_UTILS`) for the Rust behavioral projection's endpoints that
 * dial upstream `iroh::test_utils::run_relay_server()`'s self-signed relay.
 */
int iroh_endpoint_create_custom_relay_with_ca(
    const char *relay_url,
    const char *ca_pem_path,
    iroh_endpoint_t **out_endpoint);

/** Attach the configured relay and finish any configured publication.
 * A direct-only endpoint does not require a relay. Serialize calls; do not
 * race this function with another online call or endpoint shutdown.
 * IROH_ERR_IO can mean a failed dial, or a connected relay with unfinished
 * publication (including ConcurrencyUnavailable starting the republisher).
 * Read iroh_ffi_last_error() on the calling thread for the error text; the
 * C API does not expose a separate connection or publication status here.
 * Retry this call to finish missing work without reconnecting a live relay.
 * Once fully online, calling again succeeds without network traffic.
 * Recovery: after the home relay connection is lost the endpoint keeps
 * retrying in the background (a 10 ms pause base doubling up to a 16 s base,
 * plus a random part in [0, half the base], so the pause is at most 24 s;
 * unlimited attempts) until it reconnects or is closed; a later call joins the running
 * attempt and returns after one pass, with the last dial error when it failed.
 * While disconnected, sends over the relay are dropped without an error so
 * QUIC retransmits until its own idle limit, and direct connections are
 * unaffected. */
int iroh_endpoint_online(iroh_endpoint_t *endpoint);

#ifdef IROH_FFI_TEST_UTILS
/**
 * TEST-UTILS ONLY: present only in a library built with the Zig build option
 * `-Dtest_utils=true` (default off; the Rust behavioral projection builds its
 * own FFI library with it on). Mirrors upstream iroh's `test-utils`-gated
 * `CaTlsConfig::insecure_skip_verify()` for ONE endpoint: `enabled` nonzero
 * switches this endpoint's relay (and other endpoint-owned) TLS client to skip
 * certificate verification, for upstream `iroh::test_utils::run_relay_server()`'s
 * self-signed test relay; `enabled` zero restores the default system-roots
 * policy when the skip policy is active. Must be called before the first relay
 * TLS handshake (`iroh_endpoint_online`); it is not synchronized against a
 * concurrent `iroh_endpoint_online` on another thread. Returns IROH_OK, or
 * IROH_ERR_INVALID for a null endpoint / closed endpoint / `enabled` other
 * than 0 or 1.
 * Default and release libraries export no such symbol.
 */
int iroh_endpoint_set_insecure_skip_relay_cert_verify(
    iroh_endpoint_t *endpoint,
    int enabled);
#endif /* IROH_FFI_TEST_UTILS */
/**
 * Logically close an endpoint to further C-ABI operations but retain the
 * native actor while caller-owned connection and stream handles exist. Live
 * connections are closed immediately, so a blocked stream/blob read ends with
 * an error promptly rather than waiting for a stream wait limit. Reap
 * later with iroh_endpoint_close; its final child reaper is lifecycle-safe.
 */
int iroh_endpoint_shutdown(iroh_endpoint_t *endpoint);

/** Write the current local address as `ip:port` (bracketed IPv6). */
int iroh_endpoint_local_addr(
    iroh_endpoint_t *endpoint,
    char *out_buf,
    size_t out_cap);

/** Add or remove one externally advertised direct address. `out_changed` is 1
 * when the address-set changed and 0 for an idempotent duplicate/absence. */
int iroh_endpoint_add_external_addr(
    iroh_endpoint_t *endpoint,
    const char *ip_port,
    int *out_changed);
int iroh_endpoint_remove_external_addr(
    iroh_endpoint_t *endpoint,
    const char *ip_port,
    int *out_changed);

/** Add or remove one runtime relay URL. `out_changed` has the same semantics. */
int iroh_endpoint_add_relay(
    iroh_endpoint_t *endpoint,
    const char *relay_url,
    int *out_changed);
int iroh_endpoint_remove_relay(
    iroh_endpoint_t *endpoint,
    const char *relay_url,
    int *out_changed);
/** Return the number of runtime relay URLs currently configured. */
int iroh_endpoint_relay_count(iroh_endpoint_t *endpoint, size_t *out_count);

/**
 * Connect directly to `peer_z32` at `ip_port` with ordered ALPN candidates.
 * The first is the primary ALPN; later candidates are passed to the product's
 * connect-with-options fallback. This enters the product endpoint and blocks
 * only while its native worker thread waits; it never makes a picoquic actor
 * wait on a Rust/Tokio thread.
 */
int iroh_endpoint_connect(
    iroh_endpoint_t *endpoint,
    const char *peer_z32,
    const char *ip_port,
    const char *const *alpns,
    size_t alpns_len,
    iroh_connection_t **out_connection);

/** Same direct path with the product's opt-in 0-RTT connection attempt enabled.
 * A full handshake remains a valid fallback when no cached ticket is available. */
int iroh_endpoint_connect_0rtt(
    iroh_endpoint_t *endpoint,
    const char *peer_z32,
    const char *ip_port,
    const char *const *alpns,
    size_t alpns_len,
    iroh_connection_t **out_connection);

/**
 * Connect to a peer advertised only through `relay_url`. The local endpoint
 * must have been constructed with the same reachable custom relay and brought
 * online first. Ordered ALPN semantics match iroh_endpoint_connect.
 */
int iroh_endpoint_connect_relay(
    iroh_endpoint_t *endpoint,
    const char *peer_z32,
    const char *relay_url,
    const char *const *alpns,
    size_t alpns_len,
    iroh_connection_t **out_connection);

/**
 * Non-blocking accept poll. On IROH_OK, `*out_connection` is either NULL
 * (nothing ready) or an owned connection handle. The caller owns a non-NULL
 * connection and reaps it with iroh_connection_reap.
 */
int iroh_endpoint_poll_accept(
    iroh_endpoint_t *endpoint,
    iroh_connection_t **out_connection);

/** Pre-handshake admission callback: 0 accept, 1 retry, 2 reject, 3 ignore.
 * `remote_addr_validated` is nonzero only after the product has validated the
 * peer address/token. The endpoint uses callback and context until
 * iroh_endpoint_set_incoming_filter has replaced them and returned, or until
 * iroh_endpoint_shutdown or iroh_endpoint_close has returned; after that the
 * callback is not running and is not called again. When the callback itself
 * makes the shutdown or close call, keep both until it has returned. */
typedef int (*iroh_endpoint_incoming_filter_callback_t)(
    void *context,
    int remote_addr_validated);
int iroh_endpoint_set_incoming_filter(
    iroh_endpoint_t *endpoint,
    iroh_endpoint_incoming_filter_callback_t callback,
    void *context);

/** C callback for the production-shaped asynchronous accept loop. */
typedef int (*iroh_endpoint_connection_callback_t)(
    void *context,
    iroh_connection_t *connection);

/**
 * Start one endpoint-owned poll/dispatch thread. The callback is synchronous
 * from Zig's view; a Rust callback may use Handle::spawn plus a blocking
 * channel receive. Call iroh_endpoint_stop_serve before you free the callback
 * context: iroh_endpoint_close ends the thread only when the endpoint's last
 * connection, stream or other handle is reaped. Each received connection is
 * owned by the callback and must be reaped by it.
 */
int iroh_endpoint_serve(
    iroh_endpoint_t *endpoint,
    iroh_endpoint_connection_callback_t callback,
    void *context);
/** Stop and join the reverse-callback dispatch thread before freeing callback context. */
int iroh_endpoint_stop_serve(iroh_endpoint_t *endpoint);

/**
 * Set the wait limit for this connection's stream accepts
 * (`iroh_connection_accept_bi` and `iroh_connection_accept_uni`), in
 * milliseconds. `timeout_ms == 0` clears the limit. A negative value is
 * refused with IROH_ERR_INVALID.
 *
 * With no limit set (the default) an accept waits until a stream arrives, the
 * connection is lost or closed, or the endpoint closes. When the limit runs
 * out the accept returns IROH_ERR_TIMEOUT: nothing is lost and a later accept
 * continues.
 *
 * Returns IROH_OK, or IROH_ERR_INVALID for a null handle or a negative
 * timeout_ms. A reaped handle must not be passed (see the handle lifetime
 * rules above).
 */
int iroh_connection_set_accept_timeout_ms(
    iroh_connection_t *connection,
    int64_t timeout_ms);

/**
 * Open or accept a bidirectional stream, yielding two owned stream handles.
 * Opening returns at once unless the stream limit is reached. Accepting waits
 * until the peer opens a stream, the connection is lost or closed, the
 * endpoint closes, or the limit set by
 * `iroh_connection_set_accept_timeout_ms` runs out.
 *
 * Returns IROH_OK, IROH_ERR_INVALID for a null handle/out-pointer,
 * IROH_ERR_TIMEOUT when the accept wait limit ran out (the connection stays
 * usable and a later accept continues), or IROH_ERR_IO when the connection is
 * lost/closed or the endpoint closes.
 */
int iroh_connection_open_bi(
    iroh_connection_t *connection,
    iroh_send_stream_t **out_send,
    iroh_recv_stream_t **out_recv);
int iroh_connection_accept_bi(
    iroh_connection_t *connection,
    iroh_send_stream_t **out_send,
    iroh_recv_stream_t **out_recv);

/**
 * Open or accept one unidirectional stream. Same wait and status rules as
 * `iroh_connection_accept_bi` (the accept waits until a stream arrives, the
 * connection is lost or closed, the endpoint closes, or the accept wait limit
 * runs out with IROH_ERR_TIMEOUT).
 */
int iroh_connection_open_uni(
    iroh_connection_t *connection,
    iroh_send_stream_t **out_send);
int iroh_connection_accept_uni(
    iroh_connection_t *connection,
    iroh_recv_stream_t **out_recv);

/** Copy the negotiated ALPN as a NUL-terminated byte string. */
int iroh_connection_alpn(
    iroh_connection_t *connection,
    unsigned char *out_buf,
    size_t out_cap,
    size_t *out_len);
/** Write the live remote socket address as `ip:port` (bracketed IPv6). */
int iroh_connection_remote_addr(
    iroh_connection_t *connection,
    char *out_buf,
    size_t out_cap);

/** Snapshot the product-selected path: 0 none, 1 relay, 2 direct IPv4,
 * 3 direct IPv6. The value is an observed route, not a scheduler heuristic. */
int iroh_connection_selected_path(
    iroh_connection_t *connection,
    int *out_kind);

/**
 * Request connection close with application code and reason. The arguments are
 * forwarded to the public Zig Connection close path, so a remote peer observes
 * the supplied application close rather than a shim-synthesized result.
 */
int iroh_connection_close(
    iroh_connection_t *connection,
    uint64_t code,
    const unsigned char *reason,
    size_t reason_len);

/**
 * Non-blocking close-state read. `out_reason` may be NULL only when
 * out_reason_cap is zero. When closed, returns the actual remote application
 * error code observed by picoquic and its currently available reason bytes.
 */
int iroh_connection_poll_closed(
    iroh_connection_t *connection,
    int *out_closed,
    uint64_t *out_code,
    unsigned char *out_reason,
    size_t out_reason_cap,
    size_t *out_reason_len);

/** Reap a connection box; close explicitly before reaping if desired. */
void iroh_connection_reap(iroh_connection_t *connection);

/**
 * Set the wait limit for this send stream, in milliseconds: a write that
 * waits for stream buffer room, `iroh_send_stream_finish`, and
 * `iroh_send_stream_stopped` (after the end was queued it waits for the
 * peer's acknowledgement, and this limit bounds that wait too). `timeout_ms ==
 * 0` clears the limit. A negative value is refused with IROH_ERR_INVALID.
 *
 * With no limit set (the default) a waiting write, finish or stopped waits
 * until it can progress, the peer resets/stops the stream, the connection is
 * lost or closed, or the endpoint closes. When the limit runs out the call
 * returns IROH_ERR_TIMEOUT: the stream is not broken and a later write
 * continues where this one stopped.
 *
 * Returns IROH_OK, or IROH_ERR_INVALID for a null handle or a negative
 * timeout_ms. Setting the limit on a finished/stale stream is a no-op. A
 * reaped handle must not be passed (see the handle lifetime rules above).
 */
int iroh_send_stream_set_timeout_ms(
    iroh_send_stream_t *send,
    int64_t timeout_ms);

/**
 * Write at least one byte of `buf`, waiting while the stream buffer has no
 * room. Returns as soon as it has taken bytes; it does not wait for all of
 * `len`.
 *
 * On IROH_OK `*out_written` is the number of bytes taken (at least 1, at most
 * `len`). Those bytes belong to the stream for good: do not send them again.
 * They may still be in the library's own buffer; a later write,
 * `iroh_send_stream_write_all` or `iroh_send_stream_finish` drains them, and
 * the stream sends them in order.
 *
 * IROH_ERR_TIMEOUT is returned only when no byte was taken (`*out_written`
 * is 0): the wait limit set by `iroh_send_stream_set_timeout_ms` ran out
 * while the stream buffer had no room. The stream is not broken; call again
 * with the same buffer. Any other failure is IROH_ERR_IO (last error names
 * it), with `*out_written` 0: the peer stopped the stream, it was reset or
 * the connection was lost, or the send side was already finished. A known
 * failure is reported before any byte is taken.
 *
 * `len == 0` returns IROH_OK with `*out_written = 0` at once. Returns
 * IROH_ERR_INVALID for a null handle, a null `buf` (even when `len` is 0) or
 * a null `out_written`. A reaped handle must not be passed (see the handle
 * lifetime rules above).
 */
int iroh_send_stream_write(
    iroh_send_stream_t *send,
    const unsigned char *buf,
    size_t len,
    size_t *out_written);

/**
 * Write every byte, then drain it through the selected engine.
 *
 * Waits while the stream buffer has no room, until it has room, the peer
 * resets/stops the stream, the connection is lost or closed, the endpoint
 * closes, or the limit set by `iroh_send_stream_set_timeout_ms` runs out.
 *
 * After IROH_ERR_TIMEOUT an unknown part of `buf` may already have been taken
 * by the stream: this call cannot tell how far it came. Do not go on writing
 * the rest: repeating the buffer can send those bytes twice and a shorter
 * buffer can leave bytes unsent. When you need the count, use
 * `iroh_send_stream_write`, which reports how many bytes it took.
 *
 * Returns IROH_OK, IROH_ERR_TIMEOUT when that limit ran out (the stream stays
 * usable), IROH_ERR_INVALID for a null handle or a null `buf`, or IROH_ERR_IO
 * for any other failure (last error names it).
 */
int iroh_send_stream_write_all(
    iroh_send_stream_t *send,
    const unsigned char *buf,
    size_t len);
/**
 * Finish the send side (STREAM FIN). Waits until the FIN is queued, the peer
 * resets/stops the stream, the connection is lost or closed, the endpoint
 * closes, or the limit set by `iroh_send_stream_set_timeout_ms` runs out.
 * Returns IROH_OK, IROH_ERR_TIMEOUT when that limit ran out, or IROH_ERR_IO
 * for any other failure.
 */
int iroh_send_stream_finish(iroh_send_stream_t *send);
/**
 * Wait until the peer has acknowledged every byte and the end of this send
 * stream, or the peer stopped it, or the connection was lost or closed, or
 * the stream was reset by ourselves.
 *
 * On IROH_OK writes `*out_stopped_by_peer = 0` when the peer acknowledged
 * every byte and the FIN (the peer has everything), or
 * `*out_stopped_by_peer = 1` and `*out_code` = the peer's STOP_SENDING
 * application error code when the peer stopped the stream (also when that
 * happened before this call). Waits while the stream is still open; with no
 * limit set (the default) it waits until one of those outcomes happens, the
 * connection is lost or closed, or the endpoint closes. May be called before
 * or after `iroh_send_stream_finish`, more than once, and from another thread
 * than the writer's. Reaping a finished stream does not end a waiting call:
 * it ends with the acknowledgement, the peer's stop, its own limit, or the
 * connection.
 *
 * Returns IROH_ERR_INVALID for a null handle or a null out pointer,
 * IROH_ERR_TIMEOUT when the limit set by `iroh_send_stream_set_timeout_ms`
 * ran out (the stream stays usable and the call may be repeated), or
 * IROH_ERR_IO for any other failure (connection lost or closed, or the
 * stream reset by ourselves; last error names it). A stream we reset
 * ourselves is IROH_ERR_IO naming StreamReset here; Rust iroh reports
 * "not stopped" for that case, this call says more. The out parameters are
 * written only on IROH_OK.
 */
int iroh_send_stream_stopped(
    iroh_send_stream_t *send,
    int *out_stopped_by_peer,
    uint64_t *out_code);
/**
 * Reap a send stream. NULL-safe. A stream that was not finished is reset
 * (RESET_STREAM) at the reap itself: the peer sees an error, not an end, and
 * a call waiting on this stream in another thread (`iroh_send_stream_stopped`,
 * a write, or a finish) ends at once, also on a connection that stays open
 * and silent.
 *
 * A stream that was already finished is NOT reset by the reap: as in Rust
 * iroh, a `stopped()` call that is still waiting outlives the dropped stream
 * handle and ends with the acknowledgement, the peer's stop, its own limit,
 * or the connection.
 */
void iroh_send_stream_reap(iroh_send_stream_t *send);

/**
 * Read up to cap bytes from a receive half. Returns as soon as any bytes
 * have arrived; it does not wait for `buf` to fill.
 *
 * With `cap > 0` the call waits until at least one byte has arrived, the
 * peer's FIN was read to the end, the wait limit set by
 * `iroh_recv_stream_set_timeout_ms` runs out, or the stream fails. When bytes
 * are available it returns at once with what has arrived, up to `cap` of them:
 * IROH_OK and `*out_len` set to their number. A read may return fewer than
 * `cap` bytes while the stream is still open. An end or an error that follows
 * bytes is the answer of the first call after all those bytes were returned.
 * With no limit set (the default) a read waits until bytes arrive, the end,
 * the connection is lost or closed, or the endpoint closes.
 *
 * Ends with IROH_OK:
 *  - `*out_len > 0`: that many bytes were copied into `buf` and are the
 *    caller's. They are not lost if the stream fails or resets later.
 *  - `*out_len == 0`: the peer's FIN was read to the end. This is the only
 *    meaning of a 0-byte success: a call with `cap > 0` returns 0 bytes only
 *    at the end, and every later call returns 0 bytes again.
 *  - `cap == 0` with a non-NULL `buf` and `out_len` and a valid box returns
 *    IROH_OK with `*out_len = 0` at once, even while the stream is live (a
 *    zero-capacity read observes nothing). A NULL `buf` is refused with
 *    IROH_ERR_INVALID even when `cap` is 0.
 *
 * Fails with IROH_ERR_TIMEOUT (last error `Timeout`): the wait limit set by
 * `iroh_recv_stream_set_timeout_ms` ran out. The stream is NOT broken: nothing
 * is lost and the next call continues where this one stopped.
 *
 * Fails with IROH_ERR_IO (last error `ReadFailed`): the connection was closed
 * or lost, the peer reset the stream, the endpoint was shut down, or the
 * handle is stale because its slot was reused. `*out_len`
 * is written only on success, and on an error nothing is copied into `buf`
 * that the caller is not told about. A peer reset can discard bytes that had
 * not been read yet; bytes an earlier call already returned are not lost.
 *
 * To read an exact number of bytes, loop (buf is an unsigned char *):
 *
 *     size_t got = 0, n = 0;
 *     int rc = IROH_OK;
 *     while (got < want) {
 *         rc = iroh_recv_stream_read(recv, buf + got, want - got, &n);
 *         if (rc != IROH_OK || n == 0) break;
 *         got += n;
 *     }
 *     // rc != IROH_OK: the read failed. Else got < want: the stream ended early.
 */
int iroh_recv_stream_read(
    iroh_recv_stream_t *recv,
    unsigned char *buf,
    size_t cap,
    size_t *out_len);
/**
 * Set the wait limit for this receive stream's reads, in milliseconds.
 * `timeout_ms == 0` clears the limit. A negative value is refused with
 * IROH_ERR_INVALID.
 *
 * With no limit set (the default) a read waits until bytes arrive, the peer's
 * FIN is read to the end, the connection is lost or closed, or the endpoint
 * closes. When the limit runs out `iroh_recv_stream_read` returns
 * IROH_ERR_TIMEOUT: the stream is not broken and the next read continues where
 * this one stopped.
 *
 * Returns IROH_OK, or IROH_ERR_INVALID for a null handle or a negative
 * timeout_ms. Setting the limit on a stale stream is a no-op. A reaped handle
 * must not be passed (see the handle lifetime rules above).
 */
int iroh_recv_stream_set_timeout_ms(
    iroh_recv_stream_t *recv,
    int64_t timeout_ms);
/**
 * Reap a receive stream. NULL-safe. When neither the end nor a reset was
 * returned by a read yet, the peer is told to stop sending (STOP_SENDING) at
 * the reap itself: a read waiting on this stream in another thread ends at
 * once, also on a connection that stays open and silent.
 */
void iroh_recv_stream_reap(iroh_recv_stream_t *recv);

/* ── Blobs behavioral-test projection extension (additive) ───────────────── */

/** Opaque projection-owned in-memory blob store. */
typedef struct iroh_blob_store iroh_blob_store_t;

/** Create/reap a real Zig MemStore used by the behavioral projection. */
int iroh_blob_store_create(iroh_blob_store_t **out_store);
void iroh_blob_store_reap(iroh_blob_store_t *store);

/** Add bytes and return their real BLAKE3 content hash (32 bytes). */
int iroh_blob_store_add_bytes(
    iroh_blob_store_t *store,
    const unsigned char *data,
    size_t data_len,
    unsigned char out_hash[32]);

/** Copy local bytes for `hash`; `*out_len` is set even when out_buf is short. */
int iroh_blob_store_get_bytes(
    iroh_blob_store_t *store,
    const unsigned char hash[32],
    unsigned char *out_buf,
    size_t out_cap,
    size_t *out_len);

/** Minimal public tag lifecycle over the same store. */
int iroh_blob_store_tag_set(
    iroh_blob_store_t *store,
    const char *name,
    const unsigned char hash[32]);
int iroh_blob_store_tag_present(
    iroh_blob_store_t *store,
    const char *name,
    int *out_present);
int iroh_blob_store_tag_delete(
    iroh_blob_store_t *store,
    const char *name,
    int *out_deleted);

/**
 * Serve one store blob through the actual `/iroh-bytes/4` Get protocol on an
 * accepted real endpoint connection. It performs BAO framing and hash checking
 * in the Zig product; it does not copy data through the Rust shim. Holds an
 * endpoint lifetime pin for the whole call (endpoint teardown waits for it;
 * close ends the blocked stream I/O with an error).
 */
int iroh_blob_store_serve_blob(
    iroh_blob_store_t *store,
    iroh_connection_t *connection,
    const unsigned char hash[32]);

/**
 * Get and verify a complete blob through the real connection. One Get request
 * per call. On success `*out_len` is the verified length. On
 * IROH_ERR_BUFFER_TOO_SMALL it is the size the peer declared, which nothing has
 * verified yet: treat it as a hint and cap it before allocating. After any other
 * error do not use it, and do not use the buffer contents.
 *
 * Holds an endpoint lifetime pin for the whole call: a concurrent endpoint close
 * ends the blocked read with an error and endpoint teardown waits for this call
 * to return instead of freeing engine storage underneath it. The connection
 * handle must stay valid (not reaped) until this call returns.
 */
int iroh_blob_store_get_blob(
    iroh_connection_t *connection,
    const unsigned char hash[32],
    unsigned char *out_buf,
    size_t out_cap,
    size_t *out_len);

/**
 * Get and verify a selected RangeSpec. `widths` is the iroh alternating
 * deselected/selected chunk-width encoding; a zero-width list selects nothing.
 * Same endpoint pin / close semantics as iroh_blob_store_get_blob.
 * `*out_len` has the same meaning as for iroh_blob_store_get_blob.
 */
int iroh_blob_store_get_blob_ranges(
    iroh_connection_t *connection,
    const unsigned char hash[32],
    const uint64_t *widths,
    size_t widths_len,
    unsigned char *out_buf,
    size_t out_cap,
    size_t *out_len);

/* ── Gossip behavioral-test projection extension (additive) ─────────────── */

/** Opaque real QUIC-backed GossipApi and owned per-topic handles. */
typedef struct iroh_gossip iroh_gossip_t;
typedef struct iroh_gossip_topic iroh_gossip_topic_t;

/** Create a gossip node with an independent key and loopback product endpoint. */
int iroh_gossip_create(iroh_gossip_t **out_gossip);
/** Create a real gossip node using a caller-chosen nonempty ALPN (max 64 bytes). */
int iroh_gossip_create_with_alpn(const char *alpn, iroh_gossip_t **out_gossip);
/** Write the node ID as z32 (requires 53 bytes). */
int iroh_gossip_node_id(iroh_gossip_t *gossip, char *out_buf, size_t out_cap);
/** Write the real bound gossip endpoint address as `ip:port`. */
int iroh_gossip_local_addr(iroh_gossip_t *gossip, char *out_buf, size_t out_cap);
/** Register a direct bootstrap peer address owned by the native GossipApi. */
int iroh_gossip_register_peer(
    iroh_gossip_t *gossip,
    const char *peer_z32,
    const char *ip_port);
/** Subscribe to a 32-byte topic; bootstrap peer is nullable for the first mesh node. */
int iroh_gossip_subscribe(
    iroh_gossip_t *gossip,
    const unsigned char *topic_bytes,
    size_t topic_len,
    const char *bootstrap_peer_z32,
    iroh_gossip_topic_t **out_topic);
/** Advance one cooperative gossip actor turn. Alternate all real nodes while waiting for events. */
int iroh_gossip_pump(iroh_gossip_t *gossip);
/** Join one registered bootstrap peer after topic subscription. */
int iroh_gossip_topic_join_peer(iroh_gossip_topic_t *topic, const char *peer_z32);
/** Broadcast raw content through the real gossip transport; nonzero selects direct-neighbor scope. */
int iroh_gossip_topic_broadcast(
    iroh_gossip_topic_t *topic,
    const unsigned char *content,
    size_t content_len,
    int neighbors_only);
/**
 * Pop one event: kind = 0 none, 1 NeighborUp, 2 NeighborDown, 3 Received,
 * 4 Lagged. Peer is z32; content is raw bytes and `out_content_len` receives
 * its size. The provided buffers are caller-owned.
 */
int iroh_gossip_topic_next(
    iroh_gossip_topic_t *topic,
    int *out_kind,
    char *out_peer_z32,
    size_t out_peer_cap,
    unsigned char *out_content,
    size_t out_content_cap,
    size_t *out_content_len);
/** Snapshot direct-neighbor count for the subscribed topic. */
int iroh_gossip_topic_neighbor_count(iroh_gossip_topic_t *topic, size_t *out_count);
/** Drop only the publishing half; receive remains valid while the topic is retained. */
int iroh_gossip_topic_drop_sender(iroh_gossip_topic_t *topic);
/** Close/reap a topic handle. Safe before the parent gossip node reaper. */
void iroh_gossip_topic_reap(iroh_gossip_topic_t *topic);
/** Final gossip-node reaper; native teardown is deferred while topic handles remain. */
void iroh_gossip_close(iroh_gossip_t *gossip);

#ifdef __cplusplus
}
#endif

#endif /* IROH_FFI_H */

#ifndef IROH_CONNECTION_RPK_H
#define IROH_CONNECTION_RPK_H

#include <stddef.h>
#include "picoquic.h"

int iroh_picoquic_configure_raw_public_key(
    picoquic_quic_t* quic,
    const uint8_t* local_private_seed,
    const uint8_t* local_public_key,
    const uint8_t* expected_peer_public_key,
    int require_client_authentication);

void iroh_picoquic_clear_raw_public_key(picoquic_quic_t* quic);

int iroh_picoquic_last_verified_peer_public_key(picoquic_cnx_t* cnx, uint8_t* out_public_key);

/** Register the expected peer RPK for one connection. */
int iroh_picoquic_set_cnx_expected_peer(picoquic_cnx_t* cnx, const uint8_t* expected_peer_public_key);

/** L6 T1-3 endpoint peer policy (server role): pin inbound client keys to
 *  expected_peer_public_key (NULL = unpinned) and allow/refuse unpinned inbound
 *  peers. Returns 0 on success. */
int iroh_picoquic_set_server_peer_policy(picoquic_quic_t* quic, const uint8_t* expected_peer_public_key, int accept_unknown_peer);

/** Forget all verifier state owned by one connection before deleting it. */
void iroh_picoquic_forget_cnx_peer(picoquic_cnx_t* cnx);

/** Returns 1 once every byte queued on this send stream — including the FIN — has been
 *  transmitted (put on the wire), independent of the stream's receive/response half and
 *  WITHOUT waiting for the peer's acknowledgement; 0 while data is still queued to send.
 *  Used by the Zig send path to drive a large (multi-window) stream send fully out
 *  instead of returning after the first idle pump round. A stream that picoquic has
 *  already retired (find returns NULL) counts as flushed. */
int iroh_picoquic_stream_send_flushed(picoquic_cnx_t* cnx, uint64_t stream_id);

/** Returns 1 only once the peer has ACKNOWLEDGED every byte and the FIN of
 *  this send stream (the stream's sack list covers [0, sent_offset], the FIN
 *  octet being at `sent_offset`), or when picoquic has already retired the
 *  stream. A retired stream head alone proves nothing — picoquic also removes
 *  the head after a RESET — so the caller must have checked first that this
 *  send was not reset (no self reset recorded) and that its FIN was queued
 *  before it treats a missing head as acknowledged. 0 while the FIN is unsent,
 *  unacknowledged or the stream was reset, and 0 when cnx is NULL. Used by
 *  `SendStream.stopped()`: picoquic gives no callback for send-side FIN
 *  acknowledgement, so the loop checks this stream's own sack list instead of
 *  walking the connection. */
int iroh_picoquic_stream_send_acked(picoquic_cnx_t* cnx, uint64_t stream_id);

/** 1 when every byte queued on the stream has been packetized (the stream's
 *  send_queue is empty), independent of FIN and of peer acknowledgement — the
 *  open-stream drain condition for wire-pacing a streaming sender (flush()
 *  alone only hands bytes to picoquic's queue). A stream that picoquic has
 *  already retired (find returns NULL) counts as drained. */
int iroh_picoquic_stream_send_drained(picoquic_cnx_t* cnx, uint64_t stream_id);

/** Bytes still sitting in the stream's send_queue (remaining segment lengths,
 *  excluding bytes already packetized from a partially consumed head node), 0
 *  for a retired stream. The low-water pacing variant waits on this dropping
 *  below a threshold instead of on full drain, so the packet builder never
 *  starves between chunks. */
size_t iroh_picoquic_stream_send_queued(picoquic_cnx_t* cnx, uint64_t stream_id);

/** Application error from a peer STOP_SENDING (`stream->remote_stop_error`).
 *  0 if the stream head is gone. The `picoquic_callback_stop_sending` event
 *  is the presence signal — this getter only returns the code (0 is a legal
 *  QUIC application error). Picoquic has a public getter for RESET_STREAM
 *  (`picoquic_get_remote_stream_error` → `remote_error`) but not for
 *  STOP_SENDING; this is the first-party counterpart. */
uint64_t iroh_picoquic_stream_remote_stop_error(picoquic_cnx_t* cnx, uint64_t stream_id);

/** Bytes picoquic has already sent on this send stream (`sent_offset`).
 *  Returns 1 and writes `*out_offset` when the stream head exists, 0 when the
 *  stream is gone (or cnx is NULL). Used by the gossip slow-reader hand-off:
 *  waiting bytes = bytes handed over minus sent. */
int iroh_picoquic_stream_send_sent_offset(picoquic_cnx_t* cnx, uint64_t stream_id, uint64_t* out_offset);

/** Diagnostic count used to prove per-connection verifier state is reclaimed. */
size_t iroh_picoquic_cnx_peer_count(picoquic_quic_t* quic);

/** Test-only RPK verify trace (default off). When enabled, every
 *  verify_raw_pubkey / sign check prints one line with thread, endpoint (quic),
 *  cnx, tls, role, expected pin, key seen, addresses/ports and connection IDs.
 *  Enabled only by tests; release products never call it. */
void iroh_picoquic_set_rpk_trace(int enabled);

/**
 * Copy the peer-provided CONNECTION_CLOSE application reason. Returns the full
 * reason length; copies up to `out_cap` bytes when `out` is non-NULL.
 */
size_t iroh_picoquic_remote_error_reason(picoquic_cnx_t* cnx, uint8_t* out, size_t out_cap);

/** Decode iroh SNI (`base32dnssec(node_id).iroh.invalid`) → 32-byte NodeId.
 *  Load-bearing decoder used by the client pin verify path. Returns 0 on success.
 *  Exported so Zig tests can prove the production encoder↔decoder pair (Zig
 *  `tls_name.serverName` + this C decoder) without a parallel Zig-only decoder. */
int iroh_decode_iroh_sni(const char* server_name, uint8_t out[32]);

/** Returns 1 only when the default picoquic path and peer tuple are installed. */
int iroh_picoquic_has_default_path(picoquic_cnx_t* cnx);

/** Test-only hooks for proving the raw-public-key verifier destructor's scrub.
 *  The opaque fixture is deliberately dirty on creation. Invoke scrub, assert
 *  zeroed, then free; callers must not inspect it after free. The production
 *  destructor uses the same scrub helper. */
void* iroh_picoquic_test_new_dirty_raw_pubkey_verifier(void);
void iroh_picoquic_test_scrub_raw_pubkey_verifier(void* verifier);
int iroh_picoquic_test_raw_pubkey_verifier_is_zeroed(const void* verifier);
void iroh_picoquic_test_free_raw_pubkey_verifier(void* verifier);

/** Test-only: remove every native path to exercise no-path public getters. */
void iroh_picoquic_test_remove_all_paths(picoquic_cnx_t* cnx);

/** Test-only: copy the stateless reset token picoquic registered for `cnx`
 *  (the peer's token for the default path). Returns 0 on success, -1 when the
 *  connection has no default path/tuple. Used by the pico-relay reset proof. */
int iroh_picoquic_test_cnx_reset_secret(picoquic_cnx_t* cnx, uint8_t out[PICOQUIC_RESET_SECRET_SIZE]);

/** Pre-handshake admission filter: 0=accept, 1=retry, 2=reject, 3=ignore. */
typedef int (*iroh_picoquic_incoming_filter_fn)(void* ctx, int validated);

/**
 * Ingress wrapper around `picoquic_incoming_packet`.
 *
 * When `filter` is NULL this is a pure pass-through. Otherwise a new Initial
 * (no existing cnx) is AEAD-screened, the retry token is verified without
 * consuming it (`check_reuse=0`, PN skipped), and `filter` is invoked with
 * the validated flag. Honor:
 *   accept → incoming_packet unchanged
 *   retry  → native Retry before create_cnx; already-validated retry accepts
 *   reject → stateless Initial CONNECTION_CLOSE (RFC CONNECTION_REFUSED 0x02)
 *   ignore → silent drop
 * Always returns 0 on filter actions so the Zig ingest path does not treat
 * them as ConnectionLost. Existing connections skip the filter.
 *
 * `first_cnx` (pico-relay): when non-NULL, `*first_cnx` is set to the
 * connection that took the packet (from `picoquic_incoming_packet_ex`), or
 * NULL when no connection took it (garbage, a stateless Retry/Busy answer,
 * an ignored or extra Initial that picoquic dropped). Relay ingest ties
 * the packet's sender node ID to exactly that connection; stateless
 * answers keep `*first_cnx == NULL` and ride the caller's last relay
 * source. May be NULL (the native contract is unchanged).
 */
int iroh_picoquic_incoming_packet_filtered(
    picoquic_quic_t* quic,
    uint8_t* bytes,
    size_t packet_length,
    struct sockaddr* addr_from,
    struct sockaddr* addr_to,
    int if_index_to,
    unsigned char received_ecn,
    uint64_t current_time,
    iroh_picoquic_incoming_filter_fn filter,
    void* filter_ctx,
    picoquic_cnx_t** first_cnx);

#endif

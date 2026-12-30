#include "rpk.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <picotls.h>
#include <picotls/openssl.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <unistd.h>
#include <sys/syscall.h>
#include "picoquic_internal.h"
#include "tls_api.h"

typedef struct {
    picoquic_cnx_t* cnx;
    int has_expected;
    uint8_t expected[32];
    /* peer[] is STAGED (candidate) when the peer's Certificate is parsed and
     * PUBLISHED (has_verified=1) only after the CertificateVerify signature
     * proves possession of that key — parity with
     * tls-picotls/rpk_picotls.c verify_raw_pubkey_and_publish. Readers
     * (get_cnx_peer) refuse anything not published. */
    int has_verified;
    uint8_t peer[32];
} iroh_rpk_cnx_peer_t;

typedef struct {
    ptls_verify_certificate_t super;
    iroh_rpk_cnx_peer_t* cnx_peers;
    size_t cnx_peer_count;
    size_t cnx_peer_capacity;
    /* L6 T1-3 endpoint peer policy (server role): a default expected client
     * key pin, and whether an unpinned client key is accepted at all. */
    int has_default_expected;
    uint8_t default_expected[32];
    int accept_unknown_peer;
} iroh_raw_pubkey_verifier_t;

/* Kept private to rpk.c except through the deliberately opaque test fixture. */
typedef struct {
    iroh_raw_pubkey_verifier_t verifier;
    iroh_rpk_cnx_peer_t peers[2];
} iroh_rpk_scrub_test_fixture_t;

/* Test-only exported so the Zig product test can exercise the exact shared
 * cleanup operation before free. The production destructor calls this same
 * helper; no caller may use the test fixture after its free hook. */
void iroh_picoquic_test_scrub_raw_pubkey_verifier(void* verifier)
{
    iroh_raw_pubkey_verifier_t* self = (iroh_raw_pubkey_verifier_t*)verifier;
    /* Peer/expected slots hold NodeId public keys (not private material), but
     * still scrub before free so a heap-dump window after endpoint teardown
     * cannot recover recently-verified peer identities from the table. */
    if (self->cnx_peers != NULL && self->cnx_peer_capacity > 0) {
        OPENSSL_cleanse(self->cnx_peers, self->cnx_peer_capacity * sizeof(*self->cnx_peers));
    }
    OPENSSL_cleanse(self, sizeof(*self));
}

void* iroh_picoquic_test_new_dirty_raw_pubkey_verifier(void)
{
    iroh_rpk_scrub_test_fixture_t* fixture = malloc(sizeof(*fixture));
    if (fixture == NULL) {
        return NULL;
    }
    /* Both the verifier and its independently-addressed peer table start
     * nonzero. Set the live table metadata after filling all bytes. */
    memset(fixture, 0xa5, sizeof(*fixture));
    fixture->verifier.cnx_peers = fixture->peers;
    fixture->verifier.cnx_peer_count = 2;
    fixture->verifier.cnx_peer_capacity = 2;
    return &fixture->verifier;
}

static int is_all_zero(const void* bytes, size_t len)
{
    const uint8_t* cursor = (const uint8_t*)bytes;
    for (size_t i = 0; i < len; i++) {
        if (cursor[i] != 0) {
            return 0;
        }
    }
    return 1;
}

int iroh_picoquic_test_cnx_reset_secret(picoquic_cnx_t* cnx, uint8_t out[PICOQUIC_RESET_SECRET_SIZE])
{
    if (cnx == NULL || out == NULL || cnx->path[0] == NULL ||
        cnx->path[0]->first_tuple == NULL ||
        cnx->path[0]->first_tuple->p_remote_cnxid == NULL) {
        return -1;
    }
    memcpy(out, cnx->path[0]->first_tuple->p_remote_cnxid->reset_secret,
        PICOQUIC_RESET_SECRET_SIZE);
    return 0;
}

int iroh_picoquic_test_raw_pubkey_verifier_is_zeroed(const void* verifier)
{
    const iroh_raw_pubkey_verifier_t* self = (const iroh_raw_pubkey_verifier_t*)verifier;
    const iroh_rpk_scrub_test_fixture_t* fixture =
        (const iroh_rpk_scrub_test_fixture_t*)((const uint8_t*)self - offsetof(iroh_rpk_scrub_test_fixture_t, verifier));
    return is_all_zero(&fixture->verifier, sizeof(fixture->verifier)) &&
        is_all_zero(fixture->peers, sizeof(fixture->peers));
}

void iroh_picoquic_test_free_raw_pubkey_verifier(void* verifier)
{
    iroh_raw_pubkey_verifier_t* self = (iroh_raw_pubkey_verifier_t*)verifier;
    iroh_rpk_scrub_test_fixture_t* fixture =
        (iroh_rpk_scrub_test_fixture_t*)((uint8_t*)self - offsetof(iroh_rpk_scrub_test_fixture_t, verifier));
    free(fixture);
}

int iroh_picoquic_has_default_path(picoquic_cnx_t* cnx)
{
    return cnx != NULL && cnx->nb_paths > 0 && cnx->path != NULL &&
        cnx->path[0] != NULL && cnx->path[0]->first_tuple != NULL;
}

/* Test-only state setup for the Zig remote-address regression. C's public
 * connection constructor always creates path 0, while the regression needs the
 * real no-path state that can occur before an observation. */
void iroh_picoquic_test_remove_all_paths(picoquic_cnx_t* cnx)
{
    while (cnx->nb_paths > 0) {
        picoquic_delete_path(cnx, cnx->nb_paths - 1);
    }
}

static void free_raw_pubkey_verifier(ptls_verify_certificate_t* verifier)
{
    iroh_raw_pubkey_verifier_t* self = (iroh_raw_pubkey_verifier_t*)verifier;
    iroh_rpk_cnx_peer_t* peers = self->cnx_peers;
    iroh_picoquic_test_scrub_raw_pubkey_verifier(self);
    free(peers);
    free(verifier);
}

static const uint16_t ed25519_signature_schemes[] = { PTLS_SIGNATURE_ED25519, UINT16_MAX };

static iroh_rpk_cnx_peer_t* find_cnx_peer(iroh_raw_pubkey_verifier_t* self, picoquic_cnx_t* cnx)
{
    for (size_t i = 0; i < self->cnx_peer_count; i++) {
        if (self->cnx_peers[i].cnx == cnx) {
            return &self->cnx_peers[i];
        }
    }
    return NULL;
}

/* Stage the RPK presented in the peer's Certificate as a CANDIDATE only
 * (has_verified stays 0): the peer has not yet proved possession of the key.
 * Publication happens in publish_cnx_peer once CertificateVerify succeeds. */
static int stage_cnx_peer_candidate(iroh_raw_pubkey_verifier_t* self, picoquic_cnx_t* cnx, const uint8_t* peer)
{
    iroh_rpk_cnx_peer_t* entry = find_cnx_peer(self, cnx);
    if (entry != NULL) {
        memcpy(entry->peer, peer, 32);
        entry->has_verified = 0;
        return 0;
    }

    if (self->cnx_peer_count == self->cnx_peer_capacity) {
        size_t new_capacity = (self->cnx_peer_capacity == 0) ? 4 : self->cnx_peer_capacity * 2;
        iroh_rpk_cnx_peer_t* grown =
            realloc(self->cnx_peers, new_capacity * sizeof(*self->cnx_peers));
        if (grown == NULL) {
            return -1;
        }
        self->cnx_peers = grown;
        self->cnx_peer_capacity = new_capacity;
    }

    entry = &self->cnx_peers[self->cnx_peer_count++];
    memset(entry, 0, sizeof(*entry));
    entry->cnx = cnx;
    memcpy(entry->peer, peer, 32);
    entry->has_verified = 0;
    return 0;
}

/* Publish the staged candidate: called only from the CertificateVerify
 * signature check after the Ed25519 proof succeeds. Fail closed if the
 * candidate vanished (it is staged unconditionally when the Certificate is
 * parsed) rather than publishing nothing into a successful handshake. */
static int publish_cnx_peer(iroh_raw_pubkey_verifier_t* self, picoquic_cnx_t* cnx)
{
    iroh_rpk_cnx_peer_t* entry = find_cnx_peer(self, cnx);
    if (entry == NULL) {
        return -1;
    }
    entry->has_verified = 1;
    return 0;
}

/* Drop an unproven candidate (signature mismatch or teardown before
 * CertificateVerify). The entry itself is kept if it carries a dial pin
 * (has_expected); forget_cnx_peer reclaims it when the cnx goes away. */
static void discard_cnx_peer_candidate(iroh_raw_pubkey_verifier_t* self, picoquic_cnx_t* cnx)
{
    iroh_rpk_cnx_peer_t* entry = find_cnx_peer(self, cnx);
    if (entry == NULL) {
        return;
    }
    OPENSSL_cleanse(entry->peer, sizeof(entry->peer));
    entry->has_verified = 0;
}

static int set_cnx_expected(iroh_raw_pubkey_verifier_t* self, picoquic_cnx_t* cnx, const uint8_t* expected)
{
    iroh_rpk_cnx_peer_t* entry = find_cnx_peer(self, cnx);
    if (entry == NULL) {
        if (self->cnx_peer_count == self->cnx_peer_capacity) {
            size_t new_capacity = (self->cnx_peer_capacity == 0) ? 4 : self->cnx_peer_capacity * 2;
            iroh_rpk_cnx_peer_t* grown =
                realloc(self->cnx_peers, new_capacity * sizeof(*self->cnx_peers));
            if (grown == NULL) {
                return -1;
            }
            self->cnx_peers = grown;
            self->cnx_peer_capacity = new_capacity;
        }
        entry = &self->cnx_peers[self->cnx_peer_count++];
        memset(entry, 0, sizeof(*entry));
        entry->cnx = cnx;
    }
    if (expected != NULL) {
        memcpy(entry->expected, expected, 32);
        entry->has_expected = 1;
    } else {
        entry->has_expected = 0;
    }
    return 0;
}

static int get_cnx_peer(iroh_raw_pubkey_verifier_t* self, picoquic_cnx_t* cnx, uint8_t* out)
{
    iroh_rpk_cnx_peer_t* entry = find_cnx_peer(self, cnx);
    if (entry == NULL || !entry->has_verified) {
        return -1;
    }
    memcpy(out, entry->peer, 32);
    return 0;
}

static void forget_cnx_peer(iroh_raw_pubkey_verifier_t* self, picoquic_cnx_t* cnx)
{
    for (size_t i = 0; i < self->cnx_peer_count; i++) {
        if (self->cnx_peers[i].cnx != cnx) {
            continue;
        }

        size_t last = self->cnx_peer_count - 1;
        memset(&self->cnx_peers[i], 0, sizeof(self->cnx_peers[i]));
        if (i != last) {
            self->cnx_peers[i] = self->cnx_peers[last];
            memset(&self->cnx_peers[last], 0, sizeof(self->cnx_peers[last]));
        }
        self->cnx_peer_count = last;
        return;
    }
}

/* Carried as the picotls verify_sign context between the Certificate
 * callback and the CertificateVerify check, so the signature result can
 * publish (or discard) the staged candidate identity for this cnx. */
typedef struct {
    iroh_raw_pubkey_verifier_t* verifier;
    picoquic_cnx_t* cnx;
    EVP_PKEY* pubkey;
} iroh_rpk_sign_check_t;

static void rpk_trace_sign(const char* event, const iroh_rpk_sign_check_t* check);

static int verify_ed25519_sign(void* verify_ctx, uint16_t algo, ptls_iovec_t data, ptls_iovec_t sign)
{
    iroh_rpk_sign_check_t* check = (iroh_rpk_sign_check_t*)verify_ctx;
    if (data.base == NULL && data.len == 0 && sign.base == NULL && sign.len == 0) {
        /* picotls teardown probe: the handshake ended before CertificateVerify,
         * so nothing was ever proved — discard the candidate without publishing
         * (parity with tls-picotls/rpk_picotls.c, which clears has_candidate on
         * the null-data call). */
        rpk_trace_sign("teardown-discard", check);
        discard_cnx_peer_candidate(check->verifier, check->cnx);
        EVP_PKEY_free(check->pubkey);
        free(check);
        return 0;
    }
    if (algo != PTLS_SIGNATURE_ED25519) {
        rpk_trace_sign("algo-discard", check);
        discard_cnx_peer_candidate(check->verifier, check->cnx);
        EVP_PKEY_free(check->pubkey);
        free(check);
        return PTLS_ALERT_HANDSHAKE_FAILURE;
    }

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (ctx == NULL) {
        rpk_trace_sign("ctx-fail-discard", check);
        discard_cnx_peer_candidate(check->verifier, check->cnx);
        EVP_PKEY_free(check->pubkey);
        free(check);
        return PTLS_ALERT_INTERNAL_ERROR;
    }
    int ok = EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, check->pubkey) == 1 &&
        EVP_DigestVerify(ctx, sign.base, sign.len, data.base, data.len) == 1;
    EVP_MD_CTX_free(ctx);

    /* Publish the peer identity only on a valid proof of possession; on any
     * failure discard the candidate so an unproven key is never readable. */
    int ret;
    if (ok) {
        rpk_trace_sign("publish", check);
        ret = publish_cnx_peer(check->verifier, check->cnx) == 0 ? 0 : PTLS_ALERT_INTERNAL_ERROR;
    } else {
        rpk_trace_sign("sig-discard", check);
        discard_cnx_peer_candidate(check->verifier, check->cnx);
        ret = PTLS_ALERT_DECRYPT_ERROR;
    }
    EVP_PKEY_free(check->pubkey);
    free(check);
    return ret;
}

/* BASE32_DNSSEC alphabet (data-encoding / iroh tls/name.rs). */
static const char IROH_BASE32_DNSSEC[] = "0123456789abcdefghijklmnopqrstuv";
static const char IROH_SNI_SUFFIX[] = ".iroh.invalid";
enum { IROH_SNI_LABEL_LEN = 52, IROH_SNI_TOTAL_LEN = 52 + 13 }; /* label + ".iroh.invalid" */

/** Decode iroh SNI (`base32dnssec(node_id).iroh.invalid`) → 32-byte NodeId.
 *  Mirrors iroh/iroh/src/tls/name.rs::decode. Returns 0 on success.
 *  Non-static (iroh_decode_iroh_sni) so Zig tests can exercise the production
 *  decoder against the Zig SNI encoder without a parallel test-only decoder. */
int iroh_decode_iroh_sni(const char* server_name, uint8_t out[32])
{
    if (server_name == NULL) {
        return -1;
    }
    size_t name_len = strlen(server_name);
    if (name_len != (size_t)IROH_SNI_TOTAL_LEN) {
        return -1;
    }
    if (memcmp(server_name + IROH_SNI_LABEL_LEN, IROH_SNI_SUFFIX, sizeof(IROH_SNI_SUFFIX)) != 0) {
        return -1;
    }

    int values[IROH_SNI_LABEL_LEN];
    for (size_t i = 0; i < IROH_SNI_LABEL_LEN; i++) {
        const char* p = strchr(IROH_BASE32_DNSSEC, server_name[i]);
        if (p == NULL) {
            return -1;
        }
        values[i] = (int)(p - IROH_BASE32_DNSSEC);
    }

    /* 52 × 5 bits = 260 bits → 32 bytes + 4 pad bits that must be zero. */
    uint32_t acc = 0;
    int nbits = 0;
    size_t oi = 0;
    for (size_t i = 0; i < IROH_SNI_LABEL_LEN; i++) {
        acc = (acc << 5) | (uint32_t)values[i];
        nbits += 5;
        if (nbits >= 8) {
            nbits -= 8;
            if (oi >= 32) {
                return -1;
            }
            out[oi++] = (uint8_t)((acc >> nbits) & 0xff);
        }
    }
    if (oi != 32 || nbits != 4 || (acc & ((1u << nbits) - 1u)) != 0) {
        return -1;
    }
    return 0;
}

/* Test-only RPK verify trace (default off; enabled by the pico-own-key probe
 * through iroh_picoquic_set_rpk_trace). One line per verify/sign event with
 * thread, endpoint (quic), cnx, tls, role, expected pin, key seen,
 * addresses/ports and connection IDs, so a failing round can be read step by
 * step. Inert unless a test turns it on. */
static int rpk_trace_enabled = 0;

void iroh_picoquic_set_rpk_trace(int enabled)
{
    rpk_trace_enabled = enabled;
}

static unsigned long rpk_trace_tid(void)
{
#ifdef SYS_gettid
    return (unsigned long)syscall(SYS_gettid);
#else
    return (unsigned long)pthread_self();
#endif
}

static void rpk_trace_hex(const uint8_t* bytes, size_t len, char* out, size_t out_cap)
{
    static const char digits[] = "0123456789abcdef";
    size_t o = 0;

    if (out_cap == 0) {
        return;
    }
    for (size_t i = 0; i < len && o + 2 < out_cap; i++) {
        out[o++] = digits[(bytes[i] >> 4) & 15];
        out[o++] = digits[bytes[i] & 15];
    }
    out[o] = 0;
}

static void rpk_trace_addr(const struct sockaddr_storage* ss, char* out, size_t out_cap)
{
    char ip[INET6_ADDRSTRLEN];
    const void* src;
    unsigned port;

    if (ss == NULL || (ss->ss_family != AF_INET && ss->ss_family != AF_INET6)) {
        snprintf(out, out_cap, "-");
        return;
    }
    if (ss->ss_family == AF_INET) {
        src = (const void*)&((const struct sockaddr_in*)ss)->sin_addr;
        port = (unsigned)ntohs(((const struct sockaddr_in*)ss)->sin_port);
    }
    else {
        src = (const void*)&((const struct sockaddr_in6*)ss)->sin6_addr;
        port = (unsigned)ntohs(((const struct sockaddr_in6*)ss)->sin6_port);
    }
    if (inet_ntop(ss->ss_family, src, ip, sizeof(ip)) == NULL) {
        snprintf(out, out_cap, "-");
        return;
    }
    snprintf(out, out_cap, "%s:%u", ip, port);
}

static void rpk_trace_cid(const picoquic_connection_id_t* cid, char* out, size_t out_cap)
{
    if (cid == NULL || cid->id_len == 0) {
        snprintf(out, out_cap, "-");
        return;
    }
    rpk_trace_hex(cid->id, cid->id_len, out, out_cap);
}

static void rpk_trace_verify(
    const char* event,
    picoquic_cnx_t* cnx,
    ptls_t* tls,
    int is_client,
    const iroh_raw_pubkey_verifier_t* self,
    const iroh_rpk_cnx_peer_t* entry,
    const uint8_t* raw,
    const uint8_t* cert_base,
    size_t cert_len)
{
    char local[80];
    char peer[80];
    char icid[48];
    char lcid[48];
    char rcid[48];
    char expected[80];
    char seen[72];

    if (!rpk_trace_enabled) {
        return;
    }
    snprintf(local, sizeof(local), "-");
    snprintf(peer, sizeof(peer), "-");
    snprintf(icid, sizeof(icid), "-");
    snprintf(lcid, sizeof(lcid), "-");
    snprintf(rcid, sizeof(rcid), "-");
    if (cnx != NULL) {
        rpk_trace_cid(&cnx->initial_cnxid, icid, sizeof(icid));
        if (cnx->nb_paths > 0 && cnx->path != NULL && cnx->path[0] != NULL &&
            cnx->path[0]->first_tuple != NULL) {
            picoquic_tuple_t* t = cnx->path[0]->first_tuple;
            rpk_trace_addr(&t->local_addr, local, sizeof(local));
            rpk_trace_addr(&t->peer_addr, peer, sizeof(peer));
            if (t->p_local_cnxid != NULL) {
                rpk_trace_cid(&t->p_local_cnxid->cnx_id, lcid, sizeof(lcid));
            }
            if (t->p_remote_cnxid != NULL) {
                rpk_trace_cid(&t->p_remote_cnxid->cnx_id, rcid, sizeof(rcid));
            }
        }
    }
    if (entry != NULL && entry->has_expected) {
        rpk_trace_hex(entry->expected, 32, expected, sizeof(expected));
    }
    else if (!is_client && self != NULL && self->has_default_expected) {
        snprintf(expected, sizeof(expected), "default:");
        rpk_trace_hex(self->default_expected, 32, expected + 8, sizeof(expected) - 8);
    }
    else {
        snprintf(expected, sizeof(expected), "none");
    }
    if (raw != NULL) {
        rpk_trace_hex(raw, 32, seen, sizeof(seen));
    }
    else {
        snprintf(seen, sizeof(seen), "none");
    }
    fprintf(stderr,
        "RPK TRACE tid=%lu quic=%p cnx=%p tls=%p role=%s event=%s expected=%s seen=%s count=%zu entry=%p certs=%p cert_len=%zu local=%s peer=%s icid=%s lcid=%s rcid=%s\n",
        rpk_trace_tid(), (void*)(cnx != NULL ? cnx->quic : NULL), (void*)cnx, (void*)tls,
        is_client ? "client" : "server", event, expected, seen,
        self != NULL ? self->cnx_peer_count : (size_t)0, (void*)entry,
        (const void*)cert_base, cert_len, local, peer, icid, lcid, rcid);
}

static void rpk_trace_sign(const char* event, const iroh_rpk_sign_check_t* check)
{
    uint8_t raw[32];
    size_t raw_len = sizeof(raw);
    char seen[72];

    if (!rpk_trace_enabled || check == NULL) {
        return;
    }
    if (check->pubkey != NULL &&
        EVP_PKEY_get_raw_public_key(check->pubkey, raw, &raw_len) == 1 &&
        raw_len == sizeof(raw)) {
        rpk_trace_hex(raw, 32, seen, sizeof(seen));
    }
    else {
        snprintf(seen, sizeof(seen), "none");
    }
    fprintf(stderr, "RPK TRACE tid=%lu cnx=%p event=%s key=%s\n",
        rpk_trace_tid(), (void*)check->cnx, event, seen);
}

static int verify_raw_pubkey(
    ptls_verify_certificate_t* base,
    ptls_t* tls,
    const char* server_name,
    int (**verifier)(void*, uint16_t, ptls_iovec_t, ptls_iovec_t),
    void** verify_data,
    ptls_iovec_t* certs,
    size_t num_certs)
{
    iroh_raw_pubkey_verifier_t* self = (iroh_raw_pubkey_verifier_t*)base;
    picoquic_cnx_t* cnx = NULL;
    if (tls != NULL) {
        void** data_ptr = ptls_get_data_ptr(tls);
        if (data_ptr != NULL && *data_ptr != NULL) {
            cnx = (picoquic_cnx_t*)*data_ptr;
        }
    }
    /* picoquic always sets *ptls_get_data_ptr(tls) = cnx at TLS context
     * creation (deps/picoquic/picoquic/tls_api.c) before handshake verify.
     * Fail closed if that invariant is broken so a missing cnx cannot skip
     * a client pin. */
    if (cnx == NULL) {
        return PTLS_ALERT_BAD_CERTIFICATE;
    }
    if (num_certs != 1) {
        return PTLS_ALERT_BAD_CERTIFICATE;
    }

    const uint8_t* der = certs[0].base;
    EVP_PKEY* pubkey = d2i_PUBKEY(NULL, &der, (long)certs[0].len);
    if (pubkey == NULL) {
        return PTLS_ALERT_BAD_CERTIFICATE;
    }

    uint8_t raw[32];
    size_t raw_len = sizeof(raw);
    if (EVP_PKEY_get_raw_public_key(pubkey, raw, &raw_len) != 1 || raw_len != sizeof(raw)) {
        EVP_PKEY_free(pubkey);
        return PTLS_ALERT_BAD_CERTIFICATE;
    }

    const int is_client = picoquic_is_client(cnx) != 0;

    /* Per-cnx expected peer: concurrent dials must not share one endpoint-global key.
     * CRYPTO_memcmp: constant-time so a timing oracle cannot recover pin bytes
     * from early-exit on the first mismatched octet. */
    iroh_rpk_cnx_peer_t* entry = find_cnx_peer(self, cnx);
    rpk_trace_verify("verify", cnx, tls, is_client, self, entry, raw, certs[0].base, certs[0].len);
    if (entry != NULL && entry->has_expected &&
        CRYPTO_memcmp(raw, entry->expected, sizeof(raw)) != 0) {
        rpk_trace_verify("pin-mismatch", cnx, tls, is_client, self, entry, raw, certs[0].base, certs[0].len);
        EVP_PKEY_free(pubkey);
        return PTLS_ALERT_BAD_CERTIFICATE;
    }

    /* Client→server pin. Origin/main omits the synthetic SNI from the
     * ClientHello (`enable_sni = false`); the name stays a LOCAL input.
     * When SNI is present, decode it and require a match (legacy + tests).
     * When SNI is absent, require the explicit per-cnx expected peer so a
     * forgotten set_cnx_expected_peer cannot degrade to unauthenticated TOFU.
     * Server→client TOFU is intentionally unpinned (iroh verify_client_cert). */
    if (is_client) {
        if (server_name != NULL && server_name[0] != '\0') {
            uint8_t sni_expected[32];
            if (iroh_decode_iroh_sni(server_name, sni_expected) != 0) {
                rpk_trace_verify("sni-decode-fail", cnx, tls, is_client, self, entry, raw, certs[0].base, certs[0].len);
                EVP_PKEY_free(pubkey);
                return PTLS_ALERT_BAD_CERTIFICATE;
            }
            if (CRYPTO_memcmp(raw, sni_expected, sizeof(raw)) != 0) {
                rpk_trace_verify("sni-mismatch", cnx, tls, is_client, self, entry, raw, certs[0].base, certs[0].len);
                EVP_PKEY_free(pubkey);
                return PTLS_ALERT_BAD_CERTIFICATE;
            }
        } else if (entry == NULL || !entry->has_expected) {
            rpk_trace_verify("client-no-pin", cnx, tls, is_client, self, entry, raw, certs[0].base, certs[0].len);
            EVP_PKEY_free(pubkey);
            return PTLS_ALERT_BAD_CERTIFICATE;
        }
    } else {
        /* Server role (L6 T1-3; FR3 R10): enforce the endpoint peer policy.
         * A per-cnx expected key (checked above) pins first; otherwise the
         * endpoint's default expected pin applies; otherwise an unknown
         * client key is accepted unless refusal was requested
         * (accept_unknown_peer == 0 is the explicit opt-in; the default
         * accepts any authenticated peer, like upstream). */
        if (entry == NULL || !entry->has_expected) {
            if (self->has_default_expected) {
                if (CRYPTO_memcmp(raw, self->default_expected, sizeof(raw)) != 0) {
                    rpk_trace_verify("server-default-mismatch", cnx, tls, is_client, self, entry, raw, certs[0].base, certs[0].len);
                    EVP_PKEY_free(pubkey);
                    return PTLS_ALERT_BAD_CERTIFICATE;
                }
            } else if (!self->accept_unknown_peer) {
                rpk_trace_verify("server-unknown-refused", cnx, tls, is_client, self, entry, raw, certs[0].base, certs[0].len);
                EVP_PKEY_free(pubkey);
                return PTLS_ALERT_BAD_CERTIFICATE;
            }
        }
    }

    rpk_trace_verify("verify-ok", cnx, tls, is_client, self, entry, raw, certs[0].base, certs[0].len);
    iroh_rpk_sign_check_t* check = malloc(sizeof(*check));
    if (check == NULL) {
        EVP_PKEY_free(pubkey);
        return PTLS_ALERT_INTERNAL_ERROR;
    }
    /* Stage the presented key as a candidate only; it becomes the published
     * peer identity in verify_ed25519_sign once CertificateVerify proves
     * possession of it. */
    if (stage_cnx_peer_candidate(self, cnx, raw) != 0) {
        free(check);
        EVP_PKEY_free(pubkey);
        return PTLS_ALERT_INTERNAL_ERROR;
    }
    check->verifier = self;
    check->cnx = cnx;
    check->pubkey = pubkey;
    *verify_data = check;
    *verifier = verify_ed25519_sign;
    return 0;
}

static iroh_raw_pubkey_verifier_t* create_raw_pubkey_verifier(void)
{
    iroh_raw_pubkey_verifier_t* verifier = malloc(sizeof(*verifier));
    if (verifier == NULL) {
        return NULL;
    }
    memset(verifier, 0, sizeof(*verifier));
    verifier->super.cb = verify_raw_pubkey;
    verifier->super.algos = ed25519_signature_schemes;
    /* Low-level default (fixtures / direct users): TOFU for server role. The
     * picoquic Endpoint overrides this through
     * iroh_picoquic_set_server_peer_policy from its validated Options. */
    verifier->accept_unknown_peer = 1;
    return verifier;
}

static void free_certificates(ptls_iovec_t* certs, size_t count)
{
    if (certs == NULL) {
        return;
    }
    for (size_t i = 0; i < count; i++) {
        free(certs[i].base);
    }
    free(certs);
}

static void clear_raw_public_key_context(ptls_context_t* ctx)
{
    if (ctx == NULL) {
        return;
    }
    free_certificates(ctx->certificates.list, ctx->certificates.count);
    ctx->certificates.list = NULL;
    ctx->certificates.count = 0;

    if (ctx->sign_certificate != NULL) {
        ptls_openssl_dispose_sign_certificate((ptls_openssl_sign_certificate_t*)ctx->sign_certificate);
        free(ctx->sign_certificate);
        ctx->sign_certificate = NULL;
    }
    ctx->use_raw_public_keys = 0;
}

void iroh_picoquic_clear_raw_public_key(picoquic_quic_t* quic)
{
    if (quic == NULL || quic->tls_master_ctx == NULL) {
        return;
    }
    clear_raw_public_key_context((ptls_context_t*)quic->tls_master_ctx);
    picoquic_set_verify_certificate_callback(quic, NULL, NULL);
}

static EVP_PKEY* load_private_key(const uint8_t* seed)
{
    return EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed, 32);
}

static EVP_PKEY* load_public_key(const uint8_t* bytes)
{
    return EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, bytes, 32);
}

static int public_key_to_der(EVP_PKEY* key, ptls_iovec_t* out)
{
    int len = i2d_PUBKEY(key, NULL);
    if (len <= 0) {
        return -1;
    }

    uint8_t* bytes = malloc((size_t)len);
    if (bytes == NULL) {
        return -1;
    }

    uint8_t* cursor = bytes;
    int actual = i2d_PUBKEY(key, &cursor);
    if (actual != len || cursor != bytes + len) {
        free(bytes);
        return -1;
    }

    *out = ptls_iovec_init(bytes, (size_t)len);
    return 0;
}

int iroh_picoquic_configure_raw_public_key(
    picoquic_quic_t* quic,
    const uint8_t* local_private_seed,
    const uint8_t* local_public_key,
    const uint8_t* expected_peer_public_key,
    int require_client_authentication)
{
    if (quic == NULL || quic->tls_master_ctx == NULL || local_private_seed == NULL || local_public_key == NULL) {
        return -1;
    }

    ptls_context_t* ctx = (ptls_context_t*)quic->tls_master_ctx;
    EVP_PKEY* private_key = load_private_key(local_private_seed);
    EVP_PKEY* public_key = load_public_key(local_public_key);
    ptls_openssl_sign_certificate_t* signer = NULL;
    iroh_raw_pubkey_verifier_t* verifier = NULL;
    ptls_iovec_t* certs = NULL;
    int signer_initialized = 0;
    int ret = 0;

    if (private_key == NULL || public_key == NULL) {
        ret = -1;
        goto Exit;
    }

    signer = malloc(sizeof(*signer));
    /* expected_peer_public_key is ignored here: per-cnx expectations are
     * registered via iroh_picoquic_set_cnx_expected_peer after create_cnx. */
    (void)expected_peer_public_key;
    verifier = create_raw_pubkey_verifier();
    certs = calloc(1, sizeof(*certs));
    if (signer == NULL || verifier == NULL || certs == NULL) {
        ret = -1;
        goto Exit;
    }

    if (ptls_openssl_init_sign_certificate(signer, private_key) != 0) {
        ret = -1;
        goto Exit;
    }
    signer_initialized = 1;
    if (public_key_to_der(public_key, certs) != 0) {
        ret = -1;
        goto Exit;
    }

    EVP_PKEY_free(private_key);
    private_key = NULL;
    EVP_PKEY_free(public_key);
    public_key = NULL;
    iroh_picoquic_clear_raw_public_key(quic);
    ctx->certificates.list = certs;
    ctx->certificates.count = 1;
    certs = NULL;
    ctx->sign_certificate = &signer->super;
    signer = NULL;
    picoquic_set_verify_certificate_callback(quic, &verifier->super, free_raw_pubkey_verifier);
    verifier = NULL;
    ctx->use_raw_public_keys = 1;
    picoquic_set_client_authentication(quic, require_client_authentication != 0);
    picoquic_enforce_client_only(quic, 0);

Exit:
    if (private_key != NULL) {
        EVP_PKEY_free(private_key);
    }
    if (public_key != NULL) {
        EVP_PKEY_free(public_key);
    }
    if (ret != 0) {
        if (signer != NULL) {
            if (signer_initialized) {
                ptls_openssl_dispose_sign_certificate(signer);
            }
            free(signer);
        }
        if (verifier != NULL) {
            free(verifier->cnx_peers);
            free(verifier);
        }
        if (certs != NULL) {
            free_certificates(certs, certs[0].base == NULL ? 0 : 1);
        }
    }
    return ret;
}

int iroh_picoquic_last_verified_peer_public_key(picoquic_cnx_t* cnx, uint8_t* out_public_key)
{
    if (cnx == NULL || cnx->quic == NULL || cnx->quic->tls_master_ctx == NULL || out_public_key == NULL) {
        return -1;
    }
    ptls_context_t* ctx = (ptls_context_t*)cnx->quic->tls_master_ctx;
    iroh_raw_pubkey_verifier_t* verifier = (iroh_raw_pubkey_verifier_t*)ctx->verify_certificate;
    if (verifier == NULL) {
        return -1;
    }
    return get_cnx_peer(verifier, cnx, out_public_key);
}

int iroh_picoquic_set_server_peer_policy(picoquic_quic_t* quic, const uint8_t* expected_peer_public_key, int accept_unknown_peer)
{
    if (quic == NULL || quic->tls_master_ctx == NULL) {
        return -1;
    }
    ptls_context_t* ctx = (ptls_context_t*)quic->tls_master_ctx;
    iroh_raw_pubkey_verifier_t* verifier = (iroh_raw_pubkey_verifier_t*)ctx->verify_certificate;
    if (verifier == NULL) {
        return -1;
    }
    verifier->accept_unknown_peer = accept_unknown_peer != 0;
    if (expected_peer_public_key != NULL) {
        memcpy(verifier->default_expected, expected_peer_public_key, 32);
        verifier->has_default_expected = 1;
    } else {
        memset(verifier->default_expected, 0, sizeof(verifier->default_expected));
        verifier->has_default_expected = 0;
    }
    return 0;
}

int iroh_picoquic_set_cnx_expected_peer(picoquic_cnx_t* cnx, const uint8_t* expected_peer_public_key)
{
    if (cnx == NULL || cnx->quic == NULL || cnx->quic->tls_master_ctx == NULL) {
        return -1;
    }
    ptls_context_t* ctx = (ptls_context_t*)cnx->quic->tls_master_ctx;
    iroh_raw_pubkey_verifier_t* verifier = (iroh_raw_pubkey_verifier_t*)ctx->verify_certificate;
    if (verifier == NULL) {
        return -1;
    }
    return set_cnx_expected(verifier, cnx, expected_peer_public_key);
}

void iroh_picoquic_forget_cnx_peer(picoquic_cnx_t* cnx)
{
    if (cnx == NULL || cnx->quic == NULL || cnx->quic->tls_master_ctx == NULL) {
        return;
    }
    ptls_context_t* ctx = (ptls_context_t*)cnx->quic->tls_master_ctx;
    iroh_raw_pubkey_verifier_t* verifier = (iroh_raw_pubkey_verifier_t*)ctx->verify_certificate;
    if (verifier != NULL) {
        forget_cnx_peer(verifier, cnx);
    }
}

size_t iroh_picoquic_cnx_peer_count(picoquic_quic_t* quic)
{
    if (quic == NULL || quic->tls_master_ctx == NULL) {
        return 0;
    }
    ptls_context_t* ctx = (ptls_context_t*)quic->tls_master_ctx;
    iroh_raw_pubkey_verifier_t* verifier = (iroh_raw_pubkey_verifier_t*)ctx->verify_certificate;
    return verifier == NULL ? 0 : verifier->cnx_peer_count;
}

size_t iroh_picoquic_remote_error_reason(picoquic_cnx_t* cnx, uint8_t* out, size_t out_cap)
{
    if (cnx == NULL || cnx->remote_error_reason == NULL) {
        return 0;
    }
    size_t reason_len = strlen(cnx->remote_error_reason);
    if (out != NULL && out_cap != 0) {
        size_t copy_len = reason_len < out_cap ? reason_len : out_cap;
        memcpy(out, cnx->remote_error_reason, copy_len);
    }
    return reason_len;
}

int iroh_picoquic_stream_send_flushed(picoquic_cnx_t* cnx, uint64_t stream_id)
{
    if (cnx == NULL) {
        return 1;
    }
    picoquic_stream_head_t* stream = picoquic_find_stream(cnx, stream_id);
    if (stream == NULL) {
        /* No stream head means picoquic already retired the stream: everything we
         * queued was transmitted (and acknowledged), then the stream was deleted. */
        return 1;
    }
    /* picoquic sends the FIN only in the frame carrying the final offset, i.e. after
     * every preceding data byte has been put on the wire, so `fin_sent` is exactly
     * "all queued stream data + FIN transmitted". This preserves the send path's
     * return-after-flush contract (it does NOT wait for the peer to acknowledge) while
     * still driving a congestion-window-paced large send all the way out instead of
     * stopping after the first window. Reports the SEND direction only, so a
     * request/response stream (Get) reports flushed as soon as its request is on the
     * wire, without blocking on the peer's response half. */
    return stream->fin_sent ? 1 : 0;
}

int iroh_picoquic_stream_send_acked(picoquic_cnx_t* cnx, uint64_t stream_id)
{
    if (cnx == NULL) {
        return 0;
    }
    picoquic_stream_head_t* stream = picoquic_find_stream(cnx, stream_id);
    if (stream == NULL) {
        /* A missing stream head alone proves nothing: picoquic deletes a stream
         * after a RESET as well as after an acknowledged FIN
         * (picoquic_delete_stream_if_closed -> picoquic_is_stream_closed: the
         * send side is closed by (fin_requested && fin_sent) OR
         * (reset_requested && reset_sent && reliable prefix acked), the
         * receive side by fin_received+signalled OR
         * reset_received+signalled). The caller must have checked first that
         * THIS handle's send was not reset locally (no self reset recorded for
         * it) and that its FIN was actually queued; with those checked, a
         * missing head means picoquic retired the stream after the FIN was
         * acknowledged. */
        return 1;
    }
    if (stream->reset_sent || !stream->fin_sent) {
        return 0;
    }
    /* The stream's sack list records acknowledged octets, the FIN counted as
     * the final octet at `sent_offset` (frames.c: offset + data_length -
     * (fin ? 0 : 1)). Covering [0, sent_offset] means every byte AND the FIN
     * were acknowledged. This is the same check picoquic_is_stream_acked
     * makes, without requiring the stream to be fully closed first. */
    return (picoquic_check_sack_list(&stream->sack_list, 0, stream->sent_offset) != 0) ? 1 : 0;
}

int iroh_picoquic_stream_send_drained(picoquic_cnx_t* cnx, uint64_t stream_id)
{
    if (cnx == NULL) {
        return 1;
    }
    picoquic_stream_head_t* stream = picoquic_find_stream(cnx, stream_id);
    if (stream == NULL) {
        /* Retired stream: nothing left queued. */
        return 1;
    }
    /* send_queue holds data segments until the packet builder pulls them; empty
     * means every queued byte has been packetized (cwnd-bounded in flight). FIN
     * handling is unchanged — see iroh_picoquic_stream_send_flushed. */
    return stream->send_queue == NULL ? 1 : 0;
}

size_t iroh_picoquic_stream_send_queued(picoquic_cnx_t* cnx, uint64_t stream_id)
{
    if (cnx == NULL) {
        return 0;
    }
    picoquic_stream_head_t* stream = picoquic_find_stream(cnx, stream_id);
    if (stream == NULL) {
        return 0;
    }
    size_t queued = 0;
    for (picoquic_stream_queue_node_t* node = stream->send_queue; node != NULL; node = node->next_stream_data) {
        if (node->length > node->offset) {
            queued += node->length - node->offset;
        }
    }
    return queued;
}

int iroh_picoquic_stream_send_sent_offset(picoquic_cnx_t* cnx, uint64_t stream_id, uint64_t* out_offset)
{
    if (cnx == NULL) {
        return 0;
    }
    picoquic_stream_head_t* stream = picoquic_find_stream(cnx, stream_id);
    if (stream == NULL) {
        return 0;
    }
    if (out_offset != NULL) {
        *out_offset = stream->sent_offset;
    }
    return 1;
}

uint64_t iroh_picoquic_stream_remote_stop_error(picoquic_cnx_t* cnx, uint64_t stream_id)
{
    uint64_t remote_stop_error = 0;
    picoquic_stream_head_t* stream;
    if (cnx == NULL) {
        return 0;
    }
    PICOQUIC_THREAD_CHECK(cnx->quic);
    if ((stream = picoquic_find_stream(cnx, stream_id)) != NULL) {
        remote_stop_error = stream->remote_stop_error;
    }
    return remote_stop_error;
}

/* packet.c defines these but neither picoquic.h nor picoquic_internal.h
 * declares them. Keep the frozen mirror untouched; bind here. */
int picoquic_queue_retry_packet(
    picoquic_quic_t* quic,
    const struct sockaddr* addr_from,
    const struct sockaddr* addr_to,
    int if_index_to,
    picoquic_packet_header* ph,
    uint64_t current_time);
int picoquic_queue_busy_packet(
    picoquic_quic_t* quic,
    const struct sockaddr* addr_from,
    const struct sockaddr* addr_to,
    int if_index_to,
    picoquic_packet_header* ph);

static int iroh_incoming_packet_ex(
    picoquic_quic_t* quic,
    uint8_t* bytes,
    size_t packet_length,
    struct sockaddr* addr_from,
    struct sockaddr* addr_to,
    int if_index_to,
    unsigned char received_ecn,
    uint64_t current_time,
    picoquic_cnx_t** first_cnx)
{
    picoquic_cnx_t* local_first = NULL;
    if (first_cnx == NULL) {
        first_cnx = &local_first;
    }
    *first_cnx = NULL;
    return picoquic_incoming_packet_ex(quic, bytes, packet_length, addr_from, addr_to,
        if_index_to, received_ecn, first_cnx, current_time);
}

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
    picoquic_cnx_t** first_cnx)
{
    picoquic_packet_header ph;
    picoquic_cnx_t* cnx = NULL;
    void* aead_ctx = NULL;
    void* pn_dec_ctx = NULL;
    uint8_t decrypted[PICOQUIC_MAX_PACKET_SIZE];
    int ret;
    int is_new_token = 0;
    int has_good_token = 0;
    int has_bad_token = 0;
    picoquic_connection_id_t original_cnxid = { 0 };
    int aead_ok = 0;
    int validated;
    int decision;

    /* Every door (retry/reject/ignore/default) writes NULL: a caller that
     * reused an out pointer must never see a stale connection. */
    if (first_cnx != NULL) {
        *first_cnx = NULL;
    }

    if (filter == NULL || quic == NULL || bytes == NULL || packet_length == 0) {
        return iroh_incoming_packet_ex(quic, bytes, packet_length, addr_from, addr_to,
            if_index_to, received_ecn, current_time, first_cnx);
    }

    ret = picoquic_parse_packet_header(quic, bytes, packet_length, addr_from, &ph, &cnx, 1);
    if (ret != 0 || cnx != NULL || ph.ptype != picoquic_packet_initial) {
        return iroh_incoming_packet_ex(quic, bytes, packet_length, addr_from, addr_to,
            if_index_to, received_ecn, current_time, first_cnx);
    }

    /* Match native screen_initial_packet gates: too-short / short CID / reserved
     * bit / unknown version stay on the native path (no filter, no Retry/Busy). */
    if (packet_length < PICOQUIC_ENFORCED_INITIAL_MTU ||
        packet_length > PICOQUIC_MAX_PACKET_SIZE ||
        ph.dest_cnx_id.id_len < PICOQUIC_ENFORCED_INITIAL_CID_LENGTH ||
        ph.has_reserved_bit_set ||
        ph.version_index < 0) {
        return iroh_incoming_packet_ex(quic, bytes, packet_length, addr_from, addr_to,
            if_index_to, received_ecn, current_time, first_cnx);
    }

    /* AEAD-screen without create_cnx so Retry/Reject cannot amplify garbage. */
    if (picoquic_get_initial_aead_context(quic, ph.version_index, &ph.dest_cnx_id,
        0 /* is_client=0 */, 0 /* is_enc=0 */, &aead_ctx, &pn_dec_ctx) == 0) {
        ret = picoquic_remove_header_protection_inner(bytes, ph.offset + ph.payload_length,
            decrypted, &ph, pn_dec_ctx, 0, 0);
        if (ret == 0) {
            size_t decrypted_length = picoquic_aead_decrypt_generic(decrypted + ph.offset,
                bytes + ph.offset, ph.payload_length, ph.pn64, decrypted, ph.offset, aead_ctx);
            if (decrypted_length < ph.payload_length) {
                ph.payload_length = (uint16_t)decrypted_length;
                aead_ok = 1;
            }
        }
    }
    if (aead_ctx != NULL) {
        picoquic_aead_free(aead_ctx);
    }
    if (pn_dec_ctx != NULL) {
        picoquic_cipher_free(pn_dec_ctx);
    }
    if (!aead_ok) {
        return iroh_incoming_packet_ex(quic, bytes, packet_length, addr_from, addr_to,
            if_index_to, received_ecn, current_time, first_cnx);
    }

    if (ph.token_length > 0) {
        /* check_reuse=0 and PN=UINT32_MAX: do not consume the token or require a
         * PN match. Accept still goes through incoming_packet, which verifies
         * again with check_reuse=1 and the real PN. */
        if (picoquic_verify_retry_token(quic, addr_from, current_time,
            &is_new_token, &original_cnxid, &ph.dest_cnx_id, (uint32_t)0xFFFFFFFFu,
            ph.token_bytes, ph.token_length, 0) == 0) {
            has_good_token = 1;
        } else {
            has_bad_token = 1;
        }
    }

    if (has_bad_token && !is_new_token) {
        /* Fatal bad retry token: native INVALID_TOKEN. */
        return iroh_incoming_packet_ex(quic, bytes, packet_length, addr_from, addr_to,
            if_index_to, received_ecn, current_time, first_cnx);
    }

    validated = has_good_token ? 1 : 0;
    decision = filter(filter_ctx, validated);
    switch (decision) {
    case 0: /* accept */
        break;
    case 1: /* retry */
        if (!validated) {
            (void)picoquic_queue_retry_packet(quic, addr_from, addr_to, if_index_to, &ph, current_time);
            return 0;
        }
        /* Already-validated retry is accept (noq IncomingFilter + iroh). */
        break;
    case 2: /* reject */
        /* picoquic names 0x02 SERVER_BUSY; RFC 9000 is CONNECTION_REFUSED. */
        (void)picoquic_queue_busy_packet(quic, addr_from, addr_to, if_index_to, &ph);
        return 0;
    case 3: /* ignore */
        return 0;
    default:
        (void)picoquic_queue_busy_packet(quic, addr_from, addr_to, if_index_to, &ph);
        return 0;
    }

    return iroh_incoming_packet_ex(quic, bytes, packet_length, addr_from, addr_to,
        if_index_to, received_ecn, current_time, first_cnx);
}

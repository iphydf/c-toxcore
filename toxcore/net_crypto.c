/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013 Tox project.
 */

/**
 * Functions for the core network crypto.
 * This implements NoiseIK:
 *
 * <- s
 * ...
 * -> e, es, s, ss
 * <- e, ee, se
 *
 * NOTE: This code has to be perfect. We don't mess around with encryption.
 */
#include "net_crypto.h"

#include <pthread.h>
#include <string.h>

#include "DHT.h" // Node_format
#include "LAN_discovery.h"
#include "TCP_client.h"
#include "TCP_connection.h"
#include "attributes.h"
#include "ccompat.h"
#include "crypto_core.h"
#include "list.h"
#include "logger.h"
#include "mem.h"
#include "mono_time.h"
#include "net_profile.h"
#include "network.h"
#include "util.h"
typedef struct Packet_Data {
    uint64_t sent_time;
    bool     was_requested;  // whether the peer asked for it again. We don't know which copy arrives.
    uint16_t length;
    uint8_t data[MAX_CRYPTO_DATA_SIZE];
} Packet_Data;

typedef struct Packets_Array {
    Packet_Data *_Nullable buffer[CRYPTO_PACKET_BUFFER_SIZE];
    uint32_t  buffer_start;
    uint32_t  buffer_end; /* packet numbers in array: `{buffer_start, buffer_end)` */
} Packets_Array;

typedef enum Crypto_Conn_State {
    /* the connection slot is free. This value is 0 so it is valid after
     * `crypto_memzero(...)` of the parent struct
     */
    CRYPTO_CONN_FREE = 0,
    CRYPTO_CONN_NO_CONNECTION,       /* the connection is allocated, but not yet used */
    CRYPTO_CONN_COOKIE_REQUESTING,   /* we are sending cookie request packets */
    CRYPTO_CONN_HANDSHAKE_SENT,      /* we are sending handshake packets */
    /* we are sending handshake packets.
     * we have received one from the other, but no data */
    CRYPTO_CONN_NOT_CONFIRMED,
    CRYPTO_CONN_ESTABLISHED,         /* the connection is established */
} Crypto_Conn_State;

typedef struct Crypto_Connection {
    // TODO(goldroom): can be removed when legacy handshake is dropped (Noise derives this from the handshake)
    uint8_t peer_id_public_key[CRYPTO_PUBLIC_KEY_SIZE]; /* The peer's long-term (identity) public key. */

    uint8_t recv_nonce[CRYPTO_NONCE_SIZE]; /* Nonce of received packets. */
    uint8_t send_nonce[CRYPTO_NONCE_SIZE]; /* Nonce of sent packets. */

    // TODO(goldroom): only used by legacy handshake; can be removed when legacy is dropped
    uint8_t ephemeral_public_key[CRYPTO_PUBLIC_KEY_SIZE]; /* Our public ephemeral X25519 key for this session. */
    uint8_t ephemeral_secret_key[CRYPTO_SECRET_KEY_SIZE]; /* Our private ephemeral X25519 key for this session. */

    // TODO(goldroom): only used by legacy handshake; can be removed when legacy is dropped
    uint8_t peer_ephemeral_public_key[CRYPTO_PUBLIC_KEY_SIZE]; /* The public ephemeral X25519 key of the peer. */

    /* The precomputed shared key from encrypt_precompute. Used for cookie
     * requests and responses, and for legacy transport packets. */
    uint8_t shared_key[CRYPTO_SHARED_KEY_SIZE];

    Crypto_Conn_State status; /* See Crypto_Conn_State documentation */
    uint64_t cookie_request_number; /* number used in the cookie request packets for this connection */
    uint8_t peer_dht_public_key[CRYPTO_PUBLIC_KEY_SIZE]; /* The DHT public X25519 key of the peer. */

    bool noise_handshake_enabled; /* False after falling back to the legacy handshake. */
    bool peer_supports_noise; /* True once a valid Noise handshake packet arrived from this peer. */
    bool legacy_ephemeral_keys_set;
    bool peer_cookie_set;
    uint8_t peer_cookie[COOKIE_LENGTH]; /* Saved peer cookie for NOISE_BOTH legacy fallback. */
    Noise_Handshake *_Nullable noise_handshake; /* Freed after Split(). */
    uint8_t send_key[CRYPTO_SHARED_KEY_SIZE]; /* Noise transport key for sent packets. */
    uint8_t recv_key[CRYPTO_SHARED_KEY_SIZE]; /* Noise transport key for received packets. */

    uint8_t *_Nullable temp_packet; /* Where the cookie request/handshake packet is stored while it is being sent. */
    uint16_t temp_packet_length;
    uint64_t temp_packet_sent_time; /* The time at which the last temp_packet was sent in ms. */
    uint32_t temp_packet_num_sent;

    IP_Port ip_portv4; /* The ip and port to contact this guy directly.*/
    IP_Port ip_portv6;
    uint64_t direct_lastrecv_timev4; /* The Time at which we last received a direct packet in ms. */
    uint64_t direct_lastrecv_timev6;

    uint64_t last_received_time; /* Time the last new lossless packet was received. */
    uint64_t recv_progress_time; /* Time recv_array.buffer_start last advanced or a gap began. */

    uint64_t last_tcp_sent; /* Time the last TCP packet was sent. */

    Packets_Array send_array;
    Packets_Array recv_array;

    connection_status_cb *_Nullable connection_status_callback;
    void *_Nullable connection_status_callback_object;
    int connection_status_callback_id;

    connection_data_cb *_Nullable connection_data_callback;
    void *_Nullable connection_data_callback_object;
    int connection_data_callback_id;

    connection_lossy_data_cb *_Nullable connection_lossy_data_callback;
    void *_Nullable connection_lossy_data_callback_object;
    int connection_lossy_data_callback_id;

    uint64_t last_request_packet_sent;
    uint64_t direct_send_attempt_time;

    uint32_t packet_counter;
    double packet_recv_rate;
    uint64_t packet_counter_set;

    double packet_send_rate;
    uint32_t packets_left;
    uint64_t last_packets_left_set;
    double last_packets_left_rem;

    double packet_send_rate_requested;
    uint32_t packets_left_requested;
    uint64_t last_packets_left_requested_set;
    double last_packets_left_requested_rem;

    uint32_t packets_confirmed;  // lossless packets that the peer has received
    uint32_t packets_unconfirmed;  // lossless packets that are still on their way
    uint32_t packets_queued_retransmit;  // requested packets currently waiting to be retransmitted
    uint32_t last_packets_confirmed[CONGESTION_QUEUE_ARRAY_SIZE];
    uint64_t last_packets_confirmed_time[CONGESTION_QUEUE_ARRAY_SIZE];
    uint32_t last_packets_confirmed_index;
    bool send_rate_unknown;  // true until we find out how fast we can send
    uint64_t last_congestion_event;
    uint64_t rtt_time;  // the shortest round trip time in the min-RTT window
    uint64_t rtt_time_curr;  // the shortest round trip time in the current window bucket
    uint64_t rtt_time_prev;  // the shortest round trip time in the previous window bucket
    uint64_t rtt_window_start;  // start time of the current min-RTT bucket, in ms
    uint64_t rtt_probe_end;  // end time of a brief queue-drain probe before expiring rtt_time_prev, in ms
    uint64_t average_rtt_time;  // 0 if we don't know it yet
    bool was_direct;  // whether we sent packets directly to the peer

    /* TCP_connection connection_number */
    int connection_number_tcp;

    bool maximum_speed_reached;

    dht_pk_cb *_Nullable dht_pk_callback;
    void *_Nullable dht_pk_callback_object;
    int32_t dht_pk_callback_number;
} Crypto_Connection;

static const Crypto_Connection empty_crypto_connection = {{0}};

struct Net_Crypto {
    const Logger *_Nonnull log;
    const Memory *_Nonnull mem;
    const Random *_Nonnull rng;
    Mono_Time *_Nonnull mono_time;
    const Network *_Nonnull ns;
    Ev *_Nonnull ev;
    Networking_Core *_Nonnull net;

    Net_Crypto_DHT dht;

    TCP_Connections *_Nonnull tcp_c;

    Crypto_Connection *_Nullable crypto_connections;

    uint32_t crypto_connections_count; /* Length of connections array. */

    /* Our public and secret keys. */
    uint8_t self_id_public_key[CRYPTO_PUBLIC_KEY_SIZE];
    uint8_t self_id_secret_key[CRYPTO_SECRET_KEY_SIZE];

    /* The secret key used for cookies */
    uint8_t cookie_symmetric_key[CRYPTO_SYMMETRIC_KEY_SIZE];

    new_connection_cb *_Nullable new_connection_callback;
    void *_Nullable new_connection_callback_object;

    /* The current optimal sleep time */
    uint32_t current_sleep_time;

    uint64_t last_lossy_sent;  // the last time we sent sound or video, in ms

    BS_List ip_port_list;

    /* Rate limiter for cookie requests */
    uint64_t cookie_request_last_time;
    uint32_t cookie_request_tokens;

    Crypto_Handshake_Mode handshake_mode;
};

/** @brief Zeroes and frees `*nh`, if any, and sets it to null. */
static void noise_handshake_free(const Memory *_Nonnull mem, Noise_Handshake *_Nullable *_Nonnull nh)
{
    if (*nh == nullptr) {
        return;
    }

    crypto_memzero(*nh, sizeof(Noise_Handshake));
    mem_delete(mem, *nh);
    *nh = nullptr;
}

/** @brief Noise Split(): derives the transport keys and frees the handshake.
 *
 * Standard Split() keys are for the handshake cipher (ChaChaPoly, 12-byte
 * nonce). We use them with XChaCha20-Poly1305 (24-byte nonce) instead, to keep
 * the packet format, which only sends 2 bytes of the nonce.
 *
 * @return false if the handshake is missing or not complete, true on success.
 */
static bool noise_split_and_cleanup(const Memory *_Nonnull mem, Crypto_Connection *_Nonnull conn)
{
    if (conn->noise_handshake == nullptr) {
        return false;
    }

    if (!noise_split(conn->noise_handshake, conn->send_key, conn->recv_key)) {
        return false;
    }

    memset(conn->send_nonce, 0, CRYPTO_NONCE_SIZE);
    memset(conn->recv_nonce, 0, CRYPTO_NONCE_SIZE);

    crypto_memzero(conn->peer_cookie, COOKIE_LENGTH);
    conn->peer_cookie_set = false;
    noise_handshake_free(mem, &conn->noise_handshake);
    return true;
}

/** @brief Compares our key with the peer's when both of us sent an initiator packet.
 *
 * The higher key stays the initiator, so both sides pick the same roles.
 *
 * @return > 0 if we stay the initiator, < 0 if we become the responder, 0 if the
 *   peer has our own key.
 */
static int noise_simultaneous_open(const Net_Crypto *_Nonnull c, const Noise_Handshake *_Nonnull noise_handshake)
{
    return memcmp(c->self_id_public_key, noise_handshake->remote_static, CRYPTO_PUBLIC_KEY_SIZE);
}

const uint8_t *nc_get_self_public_key(const Net_Crypto *c)
{
    return c->self_id_public_key;
}

const uint8_t *nc_get_self_secret_key(const Net_Crypto *c)
{
    return c->self_id_secret_key;
}

TCP_Connections *nc_get_tcp_c(const Net_Crypto *c)
{
    return c->tcp_c;
}

static bool crypt_connection_id_is_valid(const Net_Crypto *_Nonnull c, int crypt_connection_id)
{
    if (crypt_connection_id < 0 || (uint32_t)crypt_connection_id >= c->crypto_connections_count) {
        return false;
    }

    if (c->crypto_connections == nullptr) {
        return false;
    }

    const Crypto_Conn_State status = c->crypto_connections[crypt_connection_id].status;

    return status != CRYPTO_CONN_NO_CONNECTION && status != CRYPTO_CONN_FREE;
}

/** cookie timeout in seconds */
#define COOKIE_TIMEOUT 15

/** Maximum number of tokens in the bucket for cookie request rate limiting. */
#define COOKIE_REQUEST_MAX_TOKENS 10
/** Interval in milliseconds to generate one token for cookie request rate limiting. */
#define COOKIE_REQUEST_TOKEN_INTERVAL 100

/** @brief Create a cookie request packet and put it in packet.
 *
 * dht_public_key is the dht public key of the other
 *
 * packet must be of size COOKIE_REQUEST_LENGTH or bigger.
 *
 * @retval -1 on failure.
 * @retval COOKIE_REQUEST_LENGTH on success.
 */
static int create_cookie_request(const Net_Crypto *_Nonnull c, uint8_t *_Nonnull packet, const uint8_t *_Nonnull dht_public_key, uint64_t number, uint8_t shared_key[_Nonnull CRYPTO_SHARED_KEY_SIZE])
{
    // TODO(goldroom): consider Noise-specific cookie mechanism (e.g. WireGuard-style MAC cookies for DoS protection)
    uint8_t plain[COOKIE_REQUEST_PLAIN_LENGTH];

    memcpy(plain, c->self_id_public_key, CRYPTO_PUBLIC_KEY_SIZE);
    // TODO(goldroom): padding for backwards-compatibility with older protocol versions; can this be removed?
    memzero(plain + CRYPTO_PUBLIC_KEY_SIZE, CRYPTO_PUBLIC_KEY_SIZE);
    memcpy(plain + (CRYPTO_PUBLIC_KEY_SIZE * 2), &number, sizeof(uint64_t));
    const uint8_t *tmp_shared_key = c->dht.funcs->get_shared_key_sent(c->dht.obj, dht_public_key);
    if (tmp_shared_key == nullptr) {
        LOGGER_ERROR(c->log, "Failed to get shared key for cookie request");
        return -1;
    }
    memcpy(shared_key, tmp_shared_key, CRYPTO_SHARED_KEY_SIZE);
    uint8_t nonce[CRYPTO_NONCE_SIZE];
    random_nonce(c->rng, nonce);
    packet[0] = NET_PACKET_COOKIE_REQUEST;
    memcpy(packet + 1, c->dht.funcs->get_self_public_key(c->dht.obj), CRYPTO_PUBLIC_KEY_SIZE);
    memcpy(packet + 1 + CRYPTO_PUBLIC_KEY_SIZE, nonce, CRYPTO_NONCE_SIZE);
    const int len = encrypt_data_symmetric(c->mem, shared_key, nonce, plain, sizeof(plain),
                                           packet + 1 + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE);

    if (len != COOKIE_REQUEST_PLAIN_LENGTH + CRYPTO_MAC_SIZE) {
        return -1;
    }

    return 1 + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE + len;
}

/** @brief Create cookie of length COOKIE_LENGTH from bytes of length COOKIE_DATA_LENGTH using encryption_key
 *
 * @retval -1 on failure.
 * @retval 0 on success.
 */
static int create_cookie(const Memory *_Nonnull mem, const Random *_Nonnull rng, const Mono_Time *_Nonnull mono_time, uint8_t cookie[_Nonnull COOKIE_LENGTH], const uint8_t *_Nonnull bytes,
                         const uint8_t encryption_key[_Nonnull CRYPTO_SHARED_KEY_SIZE])
{
    uint8_t contents[COOKIE_CONTENTS_LENGTH];
    const uint64_t temp_time = mono_time_get(mono_time);
    memcpy(contents, &temp_time, sizeof(temp_time));
    memcpy(contents + sizeof(temp_time), bytes, COOKIE_DATA_LENGTH);
    random_nonce(rng, cookie);
    const int len = encrypt_data_symmetric(mem, encryption_key, cookie, contents, sizeof(contents), cookie + CRYPTO_NONCE_SIZE);

    if (len != COOKIE_LENGTH - CRYPTO_NONCE_SIZE) {
        return -1;
    }

    return 0;
}

/** @brief Open cookie of length COOKIE_LENGTH to bytes of length COOKIE_DATA_LENGTH using encryption_key
 *
 * @retval -1 on failure.
 * @retval 0 on success.
 */
static int open_cookie(const Memory *_Nonnull mem, const Mono_Time *_Nonnull mono_time, uint8_t *_Nonnull bytes, const uint8_t cookie[_Nonnull COOKIE_LENGTH],
                       const uint8_t encryption_key[_Nonnull CRYPTO_SHARED_KEY_SIZE])
{
    uint8_t contents[COOKIE_CONTENTS_LENGTH];
    const int len = decrypt_data_symmetric(mem, encryption_key, cookie, cookie + CRYPTO_NONCE_SIZE,
                                           COOKIE_LENGTH - CRYPTO_NONCE_SIZE, contents);

    if (len != sizeof(contents)) {
        return -1;
    }

    uint64_t cookie_time;
    memcpy(&cookie_time, contents, sizeof(cookie_time));
    const uint64_t temp_time = mono_time_get(mono_time);

    if (cookie_time + COOKIE_TIMEOUT < temp_time || temp_time < cookie_time) {
        return -1;
    }

    memcpy(bytes, contents + sizeof(cookie_time), COOKIE_DATA_LENGTH);
    return 0;
}

/** @brief Create a cookie response packet and put it in packet.
 * @param request_plain must be COOKIE_REQUEST_PLAIN_LENGTH bytes.
 * @param packet must be of size COOKIE_RESPONSE_LENGTH or bigger.
 *
 * @retval -1 on failure.
 * @retval COOKIE_RESPONSE_LENGTH on success.
 */
static int create_cookie_response(const Net_Crypto *_Nonnull c, uint8_t packet[_Nonnull COOKIE_RESPONSE_LENGTH], const uint8_t *_Nonnull request_plain,
                                  const uint8_t shared_key[_Nonnull CRYPTO_SHARED_KEY_SIZE], const uint8_t *_Nonnull dht_public_key)
{
    uint8_t cookie_plain[COOKIE_DATA_LENGTH];
    memcpy(cookie_plain, request_plain, CRYPTO_PUBLIC_KEY_SIZE);
    memcpy(cookie_plain + CRYPTO_PUBLIC_KEY_SIZE, dht_public_key, CRYPTO_PUBLIC_KEY_SIZE);
    uint8_t plain[COOKIE_LENGTH + sizeof(uint64_t)];

    if (create_cookie(c->mem, c->rng, c->mono_time, plain, cookie_plain, c->cookie_symmetric_key) != 0) {
        return -1;
    }

    memcpy(plain + COOKIE_LENGTH, request_plain + COOKIE_DATA_LENGTH, sizeof(uint64_t));
    packet[0] = NET_PACKET_COOKIE_RESPONSE;
    random_nonce(c->rng, packet + 1);
    const int len = encrypt_data_symmetric(c->mem, shared_key, packet + 1, plain, sizeof(plain), packet + 1 + CRYPTO_NONCE_SIZE);

    if (len != COOKIE_RESPONSE_LENGTH - (1 + CRYPTO_NONCE_SIZE)) {
        return -1;
    }

    return COOKIE_RESPONSE_LENGTH;
}

/** @brief Handle the cookie request packet of length length.
 * Put what was in the request in request_plain (must be of size COOKIE_REQUEST_PLAIN_LENGTH)
 * Put the key used to decrypt the request into shared_key (of size CRYPTO_SHARED_KEY_SIZE) for use in the response.
 *
 * @retval -1 on failure.
 * @retval 0 on success.
 */
static int handle_cookie_request(const Net_Crypto *_Nonnull c, uint8_t *_Nonnull request_plain, uint8_t shared_key[_Nonnull CRYPTO_SHARED_KEY_SIZE], uint8_t *_Nonnull dht_public_key,
                                 const uint8_t *_Nonnull packet, uint16_t length)
{
    if (length != COOKIE_REQUEST_LENGTH) {
        return -1;
    }

    memcpy(dht_public_key, packet + 1, CRYPTO_PUBLIC_KEY_SIZE);
    const uint8_t *tmp_shared_key = c->dht.funcs->get_shared_key_sent(c->dht.obj, dht_public_key);
    if (tmp_shared_key == nullptr) {
        LOGGER_ERROR(c->log, "Failed to get shared key for cookie response");
        return -1;
    }
    memcpy(shared_key, tmp_shared_key, CRYPTO_SHARED_KEY_SIZE);
    const int len = decrypt_data_symmetric(c->mem, shared_key, packet + 1 + CRYPTO_PUBLIC_KEY_SIZE,
                                           packet + 1 + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE, COOKIE_REQUEST_PLAIN_LENGTH + CRYPTO_MAC_SIZE,
                                           request_plain);


    if (len != COOKIE_REQUEST_PLAIN_LENGTH) {
        return -1;
    }

    // Drop our own cookie request, sent back to us.
    if (pk_equal(request_plain, c->self_id_public_key)) {
        return -1;
    }

    return 0;
}

/** Handle the cookie request packet (for raw UDP) */
static int udp_handle_cookie_request(void *_Nonnull object, const IP_Port *_Nonnull source, const uint8_t *_Nonnull packet, uint16_t length,
                                     void *_Nullable userdata)
{
    Net_Crypto *c = (Net_Crypto *)object;

    if (length != COOKIE_REQUEST_LENGTH) {
        return 1;
    }

    const uint64_t current_time = mono_time_get_ms(c->mono_time);

    // Add 1 token every 100ms
    const uint64_t new_tokens = (current_time - c->cookie_request_last_time) / COOKIE_REQUEST_TOKEN_INTERVAL;

    if (new_tokens > 0) {
        c->cookie_request_tokens += new_tokens;
        if (c->cookie_request_tokens > COOKIE_REQUEST_MAX_TOKENS) {
            c->cookie_request_tokens = COOKIE_REQUEST_MAX_TOKENS;
            // Full bucket, reset time anchor to now so we stop accumulating until consumed
            c->cookie_request_last_time = current_time;
        } else {
            // Advance time anchor by the exact time consumed to generate these tokens
            // to preserve the remainder (precision)
            c->cookie_request_last_time += new_tokens * COOKIE_REQUEST_TOKEN_INTERVAL;
        }
    }

    if (c->cookie_request_tokens == 0) {
        return 0;
    }

    --c->cookie_request_tokens;

    uint8_t request_plain[COOKIE_REQUEST_PLAIN_LENGTH];
    uint8_t shared_key[CRYPTO_SHARED_KEY_SIZE];
    uint8_t dht_public_key[CRYPTO_PUBLIC_KEY_SIZE];

    if (handle_cookie_request(c, request_plain, shared_key, dht_public_key, packet, length) != 0) {
        return 1;
    }

    uint8_t data[COOKIE_RESPONSE_LENGTH];

    if (create_cookie_response(c, data, request_plain, shared_key, dht_public_key) != sizeof(data)) {
        return 1;
    }

    if (sendpacket(c->net, source, data, sizeof(data)) != (int)sizeof(data)) {
        return 1;
    }

    return 0;
}

/** Handle the cookie request packet (for TCP) */
static int tcp_handle_cookie_request(const Net_Crypto *_Nonnull c, int connections_number, const uint8_t *_Nonnull packet, uint16_t length)
{
    uint8_t request_plain[COOKIE_REQUEST_PLAIN_LENGTH];
    uint8_t shared_key[CRYPTO_SHARED_KEY_SIZE];
    uint8_t dht_public_key[CRYPTO_PUBLIC_KEY_SIZE];

    if (handle_cookie_request(c, request_plain, shared_key, dht_public_key, packet, length) != 0) {
        return -1;
    }

    uint8_t data[COOKIE_RESPONSE_LENGTH];

    if (create_cookie_response(c, data, request_plain, shared_key, dht_public_key) != sizeof(data)) {
        return -1;
    }

    const int ret = send_packet_tcp_connection(c->tcp_c, connections_number, data, sizeof(data));
    return ret;
}

/** Handle the cookie request packet (for TCP oob packets) */
static int tcp_oob_handle_cookie_request(const Net_Crypto *_Nonnull c, TCP_Connections_Number tcp_connections_number,
        const uint8_t dht_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE], const uint8_t *_Nonnull packet, uint16_t length)
{
    uint8_t request_plain[COOKIE_REQUEST_PLAIN_LENGTH];
    uint8_t shared_key[CRYPTO_SHARED_KEY_SIZE];
    uint8_t dht_public_key_temp[CRYPTO_PUBLIC_KEY_SIZE];

    if (handle_cookie_request(c, request_plain, shared_key, dht_public_key_temp, packet, length) != 0) {
        return -1;
    }

    if (!pk_equal(dht_public_key, dht_public_key_temp)) {
        return -1;
    }

    uint8_t data[COOKIE_RESPONSE_LENGTH];

    if (create_cookie_response(c, data, request_plain, shared_key, dht_public_key) != sizeof(data)) {
        return -1;
    }

    const int ret = tcp_send_oob_packet(c->tcp_c, tcp_connections_number, dht_public_key, data, sizeof(data));
    return ret;
}

/** @brief Handle a cookie response packet of length encrypted with shared_key.
 * put the cookie in the response in cookie
 *
 * @param cookie must be of length COOKIE_LENGTH.
 *
 * @retval -1 on failure.
 * @retval COOKIE_LENGTH on success.
 */
static int handle_cookie_response(const Memory *_Nonnull mem, uint8_t *_Nonnull cookie, uint64_t *_Nonnull number, const uint8_t *_Nonnull packet, uint16_t length,
                                  const uint8_t shared_key[_Nonnull CRYPTO_SHARED_KEY_SIZE])
{
    if (length != COOKIE_RESPONSE_LENGTH) {
        return -1;
    }

    uint8_t plain[COOKIE_LENGTH + sizeof(uint64_t)];
    const int len = decrypt_data_symmetric(mem, shared_key, packet + 1, packet + 1 + CRYPTO_NONCE_SIZE,
                                           length - (1 + CRYPTO_NONCE_SIZE), plain);

    if (len != sizeof(plain)) {
        return -1;
    }

    memcpy(cookie, plain, COOKIE_LENGTH);
    memcpy(number, plain + COOKIE_LENGTH, sizeof(uint64_t));
    return COOKIE_LENGTH;
}


#define HANDSHAKE_PACKET_LENGTH (1 + COOKIE_LENGTH + CRYPTO_NONCE_SIZE + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_SHA512_SIZE + COOKIE_LENGTH + CRYPTO_MAC_SIZE)

/*
 * Noise IK handshake packet layouts (Noise_IK_25519_ChaChaPoly_BLAKE2b).
 *
 * Initiator -> Responder (-> e, es, s, ss):          322 bytes
 *   [uint8_t 0x1c]                                      1
 *   [uint8_t version]                                   1  (plaintext)
 *   [responder cookie]                                112  (plaintext)
 *   [ephemeral public key]                             32  (plaintext)
 *   [encrypted static public key + MAC]                48  (32 + 16)
 *   [encrypted payload + MAC]                         128  (112 + 16)
 *       payload = [initiator cookie 112]
 *
 * The version and the responder cookie are the Noise prologue. The cookie is in
 * plaintext so the responder can check it before doing any X25519.
 *
 * Every MixKey makes a new key and each key encrypts once, so the AEAD nonce is
 * always 0.
 *
 * Responder -> Initiator (<- e, ee, se):              162 bytes
 *   [uint8_t 0x1c]                                      1
 *   [uint8_t version]                                   1  (plaintext)
 *   [ephemeral public key]                             32  (plaintext)
 *   [encrypted payload + MAC]                         128  (112 + 16)
 *       payload = [initiator cookie 112]
 */
#define NOISE_HANDSHAKE_PROLOGUE_LENGTH (1 + COOKIE_LENGTH)
#define NOISE_HANDSHAKE_PACKET_LENGTH_INITIATOR (1 + NOISE_HANDSHAKE_PROLOGUE_LENGTH + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_MAC_SIZE + COOKIE_LENGTH + CRYPTO_MAC_SIZE)
#define NOISE_HANDSHAKE_PACKET_LENGTH_RESPONDER (1 + 1 + CRYPTO_PUBLIC_KEY_SIZE + COOKIE_LENGTH + CRYPTO_MAC_SIZE)
#define NOISE_HANDSHAKE_PAYLOAD_PLAIN_LENGTH_INITIATOR (COOKIE_LENGTH)
#define NOISE_HANDSHAKE_PAYLOAD_PLAIN_LENGTH_RESPONDER (COOKIE_LENGTH)

/** @brief Current Noise protocol version.
 *
 * Bump this when making incompatible changes to the handshake (e.g. different
 * cipher, different payload format). The version byte is sent in plaintext at
 * position `[1]` of every Noise handshake packet, allowing the receiver to
 * detect mismatches before initializing the Noise state. It is also part of the
 * Noise prologue, so any tampering causes AEAD failure.
 */
#define NOISE_PROTOCOL_VERSION 0x01

/** @brief Create the first Noise handshake packet, as the initiator (-> e, es, s, ss).
 *
 * cf. Noise section 5.3 -> WriteMessage(payload, message_buffer)
 *
 * @param peer_cookie the cookie from the peer's cookie response.
 * @param peer_dht_public_key DHT public key of the peer.
 *
 * @retval -1 on failure.
 * @retval NOISE_HANDSHAKE_PACKET_LENGTH_INITIATOR on success.
 */
static int create_noise_initiator_handshake(const Net_Crypto *_Nonnull c, uint8_t packet[_Nonnull NOISE_HANDSHAKE_PACKET_LENGTH_INITIATOR],
        const uint8_t peer_cookie[_Nonnull COOKIE_LENGTH], const uint8_t peer_dht_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
        Noise_Handshake *_Nonnull noise_handshake)
{
    LOGGER_DEBUG(c->log, "Noise: initiator");

    if (!noise_handshake->initiator || noise_handshake->state != NOISE_HANDSHAKE_STATE_INITIATOR_READY) {
        return -1;
    }

    packet[0] = NET_PACKET_CRYPTO_NOISE_HS;
    packet[1] = NOISE_PROTOCOL_VERSION;
    memcpy(packet + 2, peer_cookie, COOKIE_LENGTH);

    /* The prologue holds the cookie, which we only have now, so start the
     * handshake over. noise_handshake_init zeroes remote_static first. */
    uint8_t remote_static[CRYPTO_PUBLIC_KEY_SIZE];
    memcpy(remote_static, noise_handshake->remote_static, CRYPTO_PUBLIC_KEY_SIZE);

    if (noise_handshake_init(noise_handshake, c->self_id_public_key, remote_static, true,
                             packet + 1, NOISE_HANDSHAKE_PROLOGUE_LENGTH) != 0) {
        return -1;
    }

    /* Our own cookie, for the responder to echo back. */
    uint8_t handshake_payload_plain[NOISE_HANDSHAKE_PAYLOAD_PLAIN_LENGTH_INITIATOR];
    uint8_t cookie_plain[COOKIE_DATA_LENGTH];
    memcpy(cookie_plain, noise_handshake->remote_static, CRYPTO_PUBLIC_KEY_SIZE);
    memcpy(cookie_plain + CRYPTO_PUBLIC_KEY_SIZE, peer_dht_public_key, CRYPTO_PUBLIC_KEY_SIZE);

    if (create_cookie(c->mem, c->rng, c->mono_time, handshake_payload_plain,
                      cookie_plain, c->cookie_symmetric_key) != 0) {
        return -1;
    }

    uint8_t ephemeral_secret[CRYPTO_SECRET_KEY_SIZE];
    random_bytes(c->rng, ephemeral_secret, sizeof(ephemeral_secret));

    const int res = noise_ik_write_initiator(
                        noise_handshake, c->self_id_public_key, c->self_id_secret_key, ephemeral_secret,
                        handshake_payload_plain, sizeof(handshake_payload_plain),
                        packet + 1 + NOISE_HANDSHAKE_PROLOGUE_LENGTH);

    crypto_memzero(ephemeral_secret, sizeof(ephemeral_secret));
    crypto_memzero(handshake_payload_plain, sizeof(handshake_payload_plain));

    if (res != 0) {
        return -1;
    }

    return NOISE_HANDSHAKE_PACKET_LENGTH_INITIATOR;
}

/** @brief Create the reply to a Noise handshake packet, as the responder (<- e, ee, se).
 *
 * cf. Noise section 5.3 -> WriteMessage(payload, message_buffer)
 *
 * @param peer_cookie the cookie from the initiator's packet.
 *
 * @retval -1 on failure.
 * @retval NOISE_HANDSHAKE_PACKET_LENGTH_RESPONDER on success.
 */
static int create_noise_responder_handshake(const Net_Crypto *_Nonnull c, uint8_t packet[_Nonnull NOISE_HANDSHAKE_PACKET_LENGTH_RESPONDER],
        const uint8_t peer_cookie[_Nonnull COOKIE_LENGTH], Noise_Handshake *_Nonnull noise_handshake)
{
    LOGGER_DEBUG(c->log, "Noise: responder");

    uint8_t ephemeral_secret[CRYPTO_SECRET_KEY_SIZE];
    random_bytes(c->rng, ephemeral_secret, sizeof(ephemeral_secret));

    const int res = noise_ik_write_responder(
                        noise_handshake, ephemeral_secret, peer_cookie, COOKIE_LENGTH, packet + 2);

    crypto_memzero(ephemeral_secret, sizeof(ephemeral_secret));

    if (res != 0) {
        return -1;
    }

    packet[0] = NET_PACKET_CRYPTO_NOISE_HS;
    packet[1] = NOISE_PROTOCOL_VERSION;

    return NOISE_HANDSHAKE_PACKET_LENGTH_RESPONDER;
}

/** @brief Create a legacy handshake packet.
 *
 * @param peer_cookie the cookie from the peer.
 * @param send_nonce our base nonce.
 * @param ephemeral_public_key our ephemeral public key.
 * @param peer_id_public_key static public key of the peer.
 * @param peer_dht_public_key DHT public key of the peer.
 *
 * @retval -1 on failure.
 * @retval HANDSHAKE_PACKET_LENGTH on success.
 */
static int create_legacy_handshake(const Net_Crypto *_Nonnull c, uint8_t packet[_Nonnull HANDSHAKE_PACKET_LENGTH], const uint8_t peer_cookie[_Nonnull COOKIE_LENGTH],
                                   const uint8_t send_nonce[_Nonnull CRYPTO_NONCE_SIZE], const uint8_t ephemeral_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                   const uint8_t peer_id_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE], const uint8_t peer_dht_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    uint8_t plain[CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_SHA512_SIZE + COOKIE_LENGTH];
    memcpy(plain, send_nonce, CRYPTO_NONCE_SIZE);
    memcpy(plain + CRYPTO_NONCE_SIZE, ephemeral_public_key, CRYPTO_PUBLIC_KEY_SIZE);
    crypto_sha512(plain + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE, peer_cookie, COOKIE_LENGTH);
    uint8_t cookie_plain[COOKIE_DATA_LENGTH];
    memcpy(cookie_plain, peer_id_public_key, CRYPTO_PUBLIC_KEY_SIZE);
    memcpy(cookie_plain + CRYPTO_PUBLIC_KEY_SIZE, peer_dht_public_key, CRYPTO_PUBLIC_KEY_SIZE);

    if (create_cookie(c->mem, c->rng, c->mono_time, plain + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_SHA512_SIZE,
                      cookie_plain, c->cookie_symmetric_key) != 0) {
        return -1;
    }

    random_nonce(c->rng, packet + 1 + COOKIE_LENGTH);
    const int len = encrypt_data(c->mem, peer_id_public_key, c->self_id_secret_key, packet + 1 + COOKIE_LENGTH, plain, sizeof(plain),
                                 packet + 1 + COOKIE_LENGTH + CRYPTO_NONCE_SIZE);

    if (len != HANDSHAKE_PACKET_LENGTH - (1 + COOKIE_LENGTH + CRYPTO_NONCE_SIZE)) {
        return -1;
    }

    packet[0] = NET_PACKET_CRYPTO_HS;
    memcpy(packet + 1, peer_cookie, COOKIE_LENGTH);

    return HANDSHAKE_PACKET_LENGTH;
}

/** @brief Handle an initiator's Noise handshake packet, as the responder (-> e, es, s, ss).
 *
 * cf. Noise section 5.3 -> ReadMessage(payload, message_buffer)
 *
 * @param[out] peer_dht_public_key peer's DHT key.
 * @param[out] peer_cookie the initiator's cookie, to send back in the reply.
 * @param noise_handshake starts over. Its `remote_static` is the peer's identity key on success.
 *
 * @retval false on failure.
 * @retval true on success.
 */
static bool handle_noise_initiator_handshake(const Net_Crypto *_Nonnull c, uint8_t peer_dht_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
        uint8_t peer_cookie[_Nonnull COOKIE_LENGTH], const uint8_t *_Nonnull packet, uint16_t packet_length,
        Noise_Handshake *_Nonnull noise_handshake)
{
    if (packet_length != NOISE_HANDSHAKE_PACKET_LENGTH_INITIATOR || packet[0] != NET_PACKET_CRYPTO_NOISE_HS) {
        LOGGER_DEBUG(c->log, "Noise responder: unexpected packet type/length (%u, expected %u)",
                     packet_length, (unsigned int)NOISE_HANDSHAKE_PACKET_LENGTH_INITIATOR);
        return false;
    }

    /* Check our cookie first, as it's cheap and everything after it isn't. */
    uint8_t cookie_plain[COOKIE_DATA_LENGTH];

    if (open_cookie(c->mem, c->mono_time, cookie_plain, packet + 2, c->cookie_symmetric_key) != 0) {
        return false;
    }

    if (noise_handshake_init(noise_handshake, c->self_id_public_key, nullptr, false,
                             packet + 1, NOISE_HANDSHAKE_PROLOGUE_LENGTH) != 0) {
        return false;
    }

    uint8_t handshake_payload_plain[NOISE_HANDSHAKE_PAYLOAD_PLAIN_LENGTH_INITIATOR];
    const size_t msg_len = NOISE_HANDSHAKE_PACKET_LENGTH_INITIATOR - (1 + NOISE_HANDSHAKE_PROLOGUE_LENGTH);

    if (noise_ik_read_initiator(noise_handshake, c->self_id_secret_key,
                                packet + 1 + NOISE_HANDSHAKE_PROLOGUE_LENGTH, msg_len,
                                handshake_payload_plain, sizeof(handshake_payload_plain)) != 0) {
        LOGGER_DEBUG(c->log, "responder: failed to process Noise initiator message");
        crypto_memzero(handshake_payload_plain, sizeof(handshake_payload_plain));
        return false;
    }

    /* The peer's static key must be the one our cookie was made for. */
    if (!pk_equal(cookie_plain, noise_handshake->remote_static)) {
        crypto_memzero(handshake_payload_plain, sizeof(handshake_payload_plain));
        noise_handshake->state = NOISE_HANDSHAKE_STATE_NONE;
        return false;
    }

    /* The initiator's cookie, for us to echo back. */
    memcpy(peer_cookie, handshake_payload_plain, COOKIE_LENGTH);

    /* The cookie also has the peer's DHT key. */
    memcpy(peer_dht_public_key, cookie_plain + CRYPTO_PUBLIC_KEY_SIZE, CRYPTO_PUBLIC_KEY_SIZE);

    crypto_memzero(handshake_payload_plain, sizeof(handshake_payload_plain));

    return true;
}

/** @brief Handle a responder's Noise handshake packet, as the initiator (<- e, ee, se).
 *
 * cf. Noise section 5.3 -> ReadMessage(payload, message_buffer)
 *
 * @param[out] peer_dht_public_key peer's DHT key.
 *
 * @retval false on failure.
 * @retval true on success.
 */
static bool handle_noise_responder_handshake(const Net_Crypto *_Nonnull c, uint8_t peer_dht_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
        const uint8_t *_Nonnull packet, uint16_t packet_length, Noise_Handshake *_Nonnull noise_handshake)
{
    if (packet_length != NOISE_HANDSHAKE_PACKET_LENGTH_RESPONDER || packet[0] != NET_PACKET_CRYPTO_NOISE_HS) {
        LOGGER_DEBUG(c->log, "Noise initiator: unexpected packet type/length (%u, expected %u)",
                     packet_length, (unsigned int)NOISE_HANDSHAKE_PACKET_LENGTH_RESPONDER);
        return false;
    }

    if (!noise_handshake->initiator || noise_handshake->state != NOISE_HANDSHAKE_STATE_INITIATOR_SENT) {
        LOGGER_DEBUG(c->log, "Noise initiator: responder packet rejected in state %u", noise_handshake->state);
        return false;
    }

    uint8_t handshake_payload_plain[NOISE_HANDSHAKE_PAYLOAD_PLAIN_LENGTH_RESPONDER];

    if (noise_ik_read_responder(noise_handshake, c->self_id_secret_key,
                                packet + 2, packet_length - 2,
                                handshake_payload_plain, sizeof(handshake_payload_plain)) != 0) {
        LOGGER_DEBUG(c->log, "initiator: failed to process Noise responder message");
        crypto_memzero(handshake_payload_plain, sizeof(handshake_payload_plain));
        return false;
    }

    /* Our cookie, echoed back by the responder. */
    uint8_t cookie_plain[COOKIE_DATA_LENGTH];

    if (open_cookie(c->mem, c->mono_time, cookie_plain, handshake_payload_plain, c->cookie_symmetric_key) != 0) {
        crypto_memzero(handshake_payload_plain, sizeof(handshake_payload_plain));
        noise_handshake->state = NOISE_HANDSHAKE_STATE_NONE;
        return false;
    }

    /* The responder must be the peer our cookie was made for. */
    if (!pk_equal(cookie_plain, noise_handshake->remote_static)) {
        crypto_memzero(handshake_payload_plain, sizeof(handshake_payload_plain));
        noise_handshake->state = NOISE_HANDSHAKE_STATE_NONE;
        return false;
    }

    /* The cookie also has the peer's DHT key. */
    memcpy(peer_dht_public_key, cookie_plain + CRYPTO_PUBLIC_KEY_SIZE, CRYPTO_PUBLIC_KEY_SIZE);

    crypto_memzero(handshake_payload_plain, sizeof(handshake_payload_plain));

    return true;
}

/** @brief Handle a legacy handshake packet.
 *
 * @param[out] recv_nonce peer's base nonce.
 * @param[out] peer_ephemeral_public_key peer's ephemeral key.
 * @param[out] peer_id_public_key peer's static identity key.
 * @param[out] peer_dht_public_key peer's DHT key.
 * @param[out] peer_cookie cookie from the peer.
 * @param expected_peer_id_pk expected peer identity key, or null to skip check.
 *
 * @retval false on failure.
 * @retval true on success.
 */
static bool handle_legacy_handshake(const Net_Crypto *_Nonnull c, uint8_t recv_nonce[_Nonnull CRYPTO_NONCE_SIZE], uint8_t peer_ephemeral_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                    uint8_t peer_id_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE], uint8_t peer_dht_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                    uint8_t peer_cookie[_Nonnull COOKIE_LENGTH], const uint8_t *_Nonnull packet, uint16_t packet_length,
                                    const uint8_t expected_peer_id_pk[_Nullable CRYPTO_PUBLIC_KEY_SIZE])
{
    if (packet_length != HANDSHAKE_PACKET_LENGTH || packet[0] != NET_PACKET_CRYPTO_HS) {
        return false;
    }

    uint8_t cookie_plain[COOKIE_DATA_LENGTH];

    if (open_cookie(c->mem, c->mono_time, cookie_plain, packet + 1, c->cookie_symmetric_key) != 0) {
        return false;
    }

    if (expected_peer_id_pk != nullptr && !pk_equal(cookie_plain, expected_peer_id_pk)) {
        return false;
    }

    uint8_t cookie_hash[CRYPTO_SHA512_SIZE];
    crypto_sha512(cookie_hash, packet + 1, COOKIE_LENGTH);

    uint8_t plain[CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_SHA512_SIZE + COOKIE_LENGTH];
    const int len = decrypt_data(c->mem, cookie_plain, c->self_id_secret_key, packet + 1 + COOKIE_LENGTH,
                                 packet + 1 + COOKIE_LENGTH + CRYPTO_NONCE_SIZE,
                                 HANDSHAKE_PACKET_LENGTH - (1 + COOKIE_LENGTH + CRYPTO_NONCE_SIZE), plain);

    if (len != sizeof(plain)) {
        return false;
    }

    if (!crypto_sha512_eq(cookie_hash, plain + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE)) {
        return false;
    }

    memcpy(recv_nonce, plain, CRYPTO_NONCE_SIZE);
    memcpy(peer_ephemeral_public_key, plain + CRYPTO_NONCE_SIZE, CRYPTO_PUBLIC_KEY_SIZE);
    memcpy(peer_cookie, plain + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_SHA512_SIZE, COOKIE_LENGTH);
    memcpy(peer_id_public_key, cookie_plain, CRYPTO_PUBLIC_KEY_SIZE);
    memcpy(peer_dht_public_key, cookie_plain + CRYPTO_PUBLIC_KEY_SIZE, CRYPTO_PUBLIC_KEY_SIZE);

    return true;
}

static Crypto_Connection *_Nullable get_crypto_connection(const Net_Crypto *_Nonnull c, int crypt_connection_id)
{
    if (!crypt_connection_id_is_valid(c, crypt_connection_id)) {
        return nullptr;
    }

    return &c->crypto_connections[crypt_connection_id];
}

/** How long each minimum-RTT bucket lasts, in ms. The minimum is kept across
 * the current and previous bucket (10-20 s) so old lows expire if the route grows longer.
 */
#define MIN_RTT_WINDOW_MS 10000

/** Minimum duration of a brief queue-drain probe before expiring an old minimum RTT, in ms. */
#define RTT_PROBE_DURATION_MS 400

/** Maximum duration of a queue-drain probe, in ms. */
#define RTT_PROBE_MAX_DURATION_MS 1000

/** RTT margin (in ms) within which we consider the current window to have matched the old minimum. */
#define RTT_PROBE_MARGIN_MS 20

/** @brief Forget how long packets take, because they now go another way. */
static void reset_rtt(Crypto_Connection *_Nonnull conn)
{
    conn->rtt_time = DEFAULT_PING_CONNECTION;
    conn->rtt_time_curr = DEFAULT_PING_CONNECTION;
    conn->rtt_time_prev = DEFAULT_PING_CONNECTION;
    conn->rtt_window_start = 0;
    conn->rtt_probe_end = 0;
    conn->average_rtt_time = 0;
}

/** @brief Update the windowed minimum RTT and smoothed average RTT. */
static void update_rtt(Crypto_Connection *_Nonnull conn, uint64_t rtt_sample, uint64_t now)
{
    if (conn->rtt_window_start == 0) {
        conn->rtt_window_start = now;
        conn->rtt_time_curr = rtt_sample;
        conn->rtt_time_prev = rtt_sample;
    } else if (now >= conn->rtt_window_start + MIN_RTT_WINDOW_MS
               && (conn->rtt_probe_end == 0 || now >= conn->rtt_probe_end)) {
        if (rtt_sample < conn->rtt_time_curr) {
            conn->rtt_time_curr = rtt_sample;
        }

        if (now >= conn->rtt_window_start + 2 * MIN_RTT_WINDOW_MS) {
            conn->rtt_time_prev = rtt_sample;
        } else {
            conn->rtt_time_prev = conn->rtt_time_curr;
        }

        conn->rtt_time_curr = rtt_sample;
        conn->rtt_window_start = now;
        conn->rtt_probe_end = 0;
    } else if (rtt_sample < conn->rtt_time_curr) {
        conn->rtt_time_curr = rtt_sample;

        if (conn->rtt_probe_end != 0 && conn->rtt_time_curr <= conn->rtt_time_prev + RTT_PROBE_MARGIN_MS) {
            conn->rtt_probe_end = 0;
        }
    }

    conn->rtt_time = min_u64(conn->rtt_time_prev, conn->rtt_time_curr);
    conn->average_rtt_time = conn->average_rtt_time == 0 ? rtt_sample : (conn->average_rtt_time * 7 + rtt_sample) / 8;
}

/** @brief Associate an ip_port to a connection.
 *
 * @retval -1 on failure.
 * @retval 0 on success.
 */
static int add_ip_port_connection(Net_Crypto *_Nonnull c, int crypt_connection_id, const IP_Port *_Nonnull ip_port)
{
    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    if (ip_port->ip.type == IP_TYPE_V4) {
        if (!ipport_equal(ip_port, &conn->ip_portv4)
                && (!ip_is_lan(&conn->ip_portv4.ip) || ip_is_lan(&ip_port->ip))) {
            if (!bs_list_add(&c->ip_port_list, ip_port, sizeof(IP_Port), crypt_connection_id)) {
                return -1;
            }

            bs_list_remove(&c->ip_port_list, &conn->ip_portv4, crypt_connection_id);
            conn->ip_portv4 = *ip_port;
            reset_rtt(conn);
            return 0;
        }
    } else if (ip_port->ip.type == IP_TYPE_V6) {
        if (!ipport_equal(ip_port, &conn->ip_portv6)) {
            if (!bs_list_add(&c->ip_port_list, ip_port, sizeof(IP_Port), crypt_connection_id)) {
                return -1;
            }

            bs_list_remove(&c->ip_port_list, &conn->ip_portv6, crypt_connection_id);
            conn->ip_portv6 = *ip_port;
            reset_rtt(conn);
            return 0;
        }
    }

    return -1;
}

IP_Port crypto_connection_ip_port(const Net_Crypto *c, int crypt_connection_id)
{
    const IP_Port empty = {{IP_TYPE_UNSPEC}};

    const Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return empty;
    }

    const uint64_t current_time = mono_time_get(c->mono_time);
    bool v6 = false;
    bool v4 = false;

    if ((UDP_DIRECT_TIMEOUT + conn->direct_lastrecv_timev4) > current_time) {
        v4 = true;
    }

    if ((UDP_DIRECT_TIMEOUT + conn->direct_lastrecv_timev6) > current_time) {
        v6 = true;
    }

    /* Prefer IP_Ports which haven't timed out to those which have.
     * To break ties, prefer ipv4 lan, then ipv6, then non-lan ipv4.
     */
    if (v4 && ip_is_lan(&conn->ip_portv4.ip)) {
        return conn->ip_portv4;
    }

    if (v6 && conn->ip_portv6.ip.type == IP_TYPE_V6) {
        return conn->ip_portv6;
    }

    if (v4 && conn->ip_portv4.ip.type == IP_TYPE_V4) {
        return conn->ip_portv4;
    }

    if (ip_is_lan(&conn->ip_portv4.ip)) {
        return conn->ip_portv4;
    }

    if (conn->ip_portv6.ip.type == IP_TYPE_V6) {
        return conn->ip_portv6;
    }

    if (conn->ip_portv4.ip.type == IP_TYPE_V4) {
        return conn->ip_portv4;
    }

    return empty;
}

/** @brief Sends a packet to the peer using the fastest route.
 *
 * @retval -1 on failure.
 * @retval 0 on success.
 */
static int send_packet_to(const Net_Crypto *_Nonnull c, int crypt_connection_id, const uint8_t *_Nonnull data, uint16_t length)
{
// TODO(irungentoo): TCP, etc...
    if (length == 0) {
        return -1;
    }

    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    bool direct_send_attempt = false;

    const IP_Port ip_port = crypto_connection_ip_port(c, crypt_connection_id);

    // TODO(irungentoo): on bad networks, direct connections might not last indefinitely.
    if (ip_port.ip.type != IP_TYPE_UNSPEC) {
        bool direct_connected = false;

        // FIXME(sudden6): handle return value
        crypto_connection_status(c, crypt_connection_id, &direct_connected, nullptr);

        if (direct_connected) {
            if (sendpacket(c->net, &ip_port, data, length) == (int)length) {
                return 0;
            }

            LOGGER_WARNING(c->log, "sending packet of length %d failed", length);
            return -1;
        }

        // TODO(irungentoo): a better way of sending packets directly to confirm the others ip.
        const uint64_t current_time = mono_time_get(c->mono_time);

        if ((((UDP_DIRECT_TIMEOUT / 2) + conn->direct_send_attempt_time) < current_time && length < 96)
                || data[0] == NET_PACKET_COOKIE_REQUEST || data[0] == NET_PACKET_CRYPTO_HS || data[0] == NET_PACKET_CRYPTO_NOISE_HS) {
            if (sendpacket(c->net, &ip_port, data, length) == (int)length) {
                direct_send_attempt = true;
                conn->direct_send_attempt_time = mono_time_get(c->mono_time);
            }
        }
    }

    const int ret = send_packet_tcp_connection(c->tcp_c, conn->connection_number_tcp, data, length);

    if (ret == 0) {
        conn->last_tcp_sent = current_time_monotonic(c->mono_time);
    }

    if (direct_send_attempt) {
        return 0;
    }

    return ret;
}

/*** START: Array Related functions */

/** @brief Return number of packets in array
 * Note that holes are counted too.
 */
static uint32_t num_packets_array(const Packets_Array *_Nonnull array)
{
    return array->buffer_end - array->buffer_start;
}

/** @brief Add data with packet number to array.
 *
 * @retval -1 on failure.
 * @retval 0 on success.
 */
static int add_data_to_buffer(const Memory *_Nonnull mem, Packets_Array *_Nonnull array, uint32_t number, const Packet_Data *_Nonnull data)
{
    if (number - array->buffer_start >= CRYPTO_PACKET_BUFFER_SIZE) {
        return -1;
    }

    const uint32_t num = number % CRYPTO_PACKET_BUFFER_SIZE;

    if (array->buffer[num] != nullptr) {
        return -1;
    }

    Packet_Data *new_d = (Packet_Data *)mem_alloc(mem, sizeof(Packet_Data));

    if (new_d == nullptr) {
        return -1;
    }

    *new_d = *data;
    array->buffer[num] = new_d;

    if (number - array->buffer_start >= num_packets_array(array)) {
        array->buffer_end = number + 1;
    }

    return 0;
}

/** @brief Get pointer of data with packet number.
 *
 * @retval -1 on failure.
 * @retval 0 if data at number is empty.
 * @retval 1 if data pointer was put in data.
 */
static int get_data_pointer(const Packets_Array *_Nonnull array, Packet_Data *_Nonnull *_Nonnull data, uint32_t number)
{
    const uint32_t num_spots = num_packets_array(array);

    if (array->buffer_end - number > num_spots || number - array->buffer_start >= num_spots) {
        return -1;
    }

    const uint32_t num = number % CRYPTO_PACKET_BUFFER_SIZE;

    if (array->buffer[num] == nullptr) {
        return 0;
    }

    *data = array->buffer[num];
    return 1;
}

/** @brief Add data to end of array.
 *
 * @retval -1 on failure.
 * @return packet number on success.
 */
static int64_t add_data_end_of_buffer(const Logger *_Nonnull logger, const Memory *_Nonnull mem, Packets_Array *_Nonnull array, const Packet_Data *_Nonnull data)
{
    const uint32_t num_spots = num_packets_array(array);

    if (num_spots >= CRYPTO_PACKET_BUFFER_SIZE) {
        LOGGER_WARNING(logger, "crypto packet buffer size exceeded; rejecting packet of length %d", data->length);
        return -1;
    }

    Packet_Data *new_d = (Packet_Data *)mem_alloc(mem, sizeof(Packet_Data));

    if (new_d == nullptr) {
        LOGGER_ERROR(logger, "packet data allocation failed");
        return -1;
    }

    *new_d = *data;
    const uint32_t id = array->buffer_end;
    array->buffer[id % CRYPTO_PACKET_BUFFER_SIZE] = new_d;
    ++array->buffer_end;
    return id;
}

/** @brief Read data from beginning of array.
 *
 * @retval -1 on failure.
 * @return packet number on success.
 */
static int64_t read_data_beg_buffer(const Memory *_Nonnull mem, Packets_Array *_Nonnull array, Packet_Data *_Nonnull data)
{
    if (array->buffer_end == array->buffer_start) {
        return -1;
    }

    const uint32_t num = array->buffer_start % CRYPTO_PACKET_BUFFER_SIZE;

    if (array->buffer[num] == nullptr) {
        return -1;
    }

    *data = *array->buffer[num];
    const uint32_t id = array->buffer_start;
    ++array->buffer_start;
    mem_delete(mem, array->buffer[num]);
    array->buffer[num] = nullptr;
    return id;
}

/** @brief Delete all packets in array before number (but not number)
 *
 * @retval -1 on failure.
 * @retval 0 on success
 */
static int clear_buffer_until(const Memory *_Nonnull mem, Packets_Array *_Nonnull array, uint32_t number,
                              uint64_t *_Nonnull latest_send_time, uint32_t *_Nonnull num_deleted,
                              uint32_t *_Nonnull num_retransmit_deleted)
{
    const uint32_t num_spots = num_packets_array(array);

    if (array->buffer_end - number >= num_spots || number - array->buffer_start > num_spots) {
        return -1;
    }

    uint64_t l_sent_time = 0;
    uint32_t i;

    for (i = array->buffer_start; i != number; ++i) {
        const uint32_t num = i % CRYPTO_PACKET_BUFFER_SIZE;

        if (array->buffer[num] != nullptr) {
            if (array->buffer[num]->was_requested) {
                if (array->buffer[num]->sent_time == 0) {
                    ++*num_retransmit_deleted;
                }
            } else {
                l_sent_time = max_u64(l_sent_time, array->buffer[num]->sent_time);
            }

            mem_delete(mem, array->buffer[num]);
            array->buffer[num] = nullptr;
            ++*num_deleted;
        }
    }

    *latest_send_time = max_u64(*latest_send_time, l_sent_time);
    array->buffer_start = i;
    return 0;
}

static int clear_buffer(const Memory *_Nonnull mem, Packets_Array *_Nonnull array)
{
    uint32_t i;

    for (i = array->buffer_start; i != array->buffer_end; ++i) {
        const uint32_t num = i % CRYPTO_PACKET_BUFFER_SIZE;

        if (array->buffer[num] != nullptr) {
            mem_delete(mem, array->buffer[num]);
            array->buffer[num] = nullptr;
        }
    }

    array->buffer_start = i;
    return 0;
}

/** @brief Set array buffer end to number.
 *
 * @retval -1 on failure.
 * @retval 0 on success.
 */
static int set_buffer_end(Packets_Array *_Nonnull array, uint32_t number)
{
    if (number - array->buffer_start > CRYPTO_PACKET_BUFFER_SIZE) {
        return -1;
    }

    if (number - array->buffer_end > CRYPTO_PACKET_BUFFER_SIZE) {
        return -1;
    }

    array->buffer_end = number;
    return 0;
}

/**
 * @brief Create a packet request packet from recv_array and send_buffer_end into
 *   data of length.
 *
 * @retval -1 on failure.
 * @return length of packet on success.
 */
static int generate_request_packet(uint8_t *_Nonnull data, uint16_t length, const Packets_Array *_Nonnull recv_array)
{
    if (length == 0) {
        return -1;
    }

    data[0] = PACKET_ID_REQUEST;

    uint16_t cur_len = 1;

    if (recv_array->buffer_start == recv_array->buffer_end) {
        return cur_len;
    }

    if (length <= cur_len) {
        return cur_len;
    }

    uint32_t n = 1;

    for (uint32_t i = recv_array->buffer_start; i != recv_array->buffer_end; ++i) {
        const uint32_t num = i % CRYPTO_PACKET_BUFFER_SIZE;

        if (recv_array->buffer[num] == nullptr) {
            data[cur_len] = n;
            n = 0;
            ++cur_len;

            if (length <= cur_len) {
                return cur_len;
            }
        } else if (n == 255) {
            data[cur_len] = 0;
            n = 0;
            ++cur_len;

            if (length <= cur_len) {
                return cur_len;
            }
        }

        ++n;
    }

    return cur_len;
}

/** @brief Handle a request data packet.
 * Remove all the packets the other received from the array.
 *
 * @retval -1 on failure.
 * @return number of requested packets on success.
 */
static int handle_request_packet(const Memory *_Nonnull mem, const Mono_Time *_Nonnull mono_time, Packets_Array *_Nonnull send_array, const uint8_t *_Nonnull data, uint16_t length,
                                 uint64_t *_Nonnull latest_send_time, uint64_t rtt_time, uint32_t *_Nonnull num_deleted,
                                 uint32_t *_Nonnull num_retransmit_added, uint32_t *_Nonnull num_retransmit_deleted)
{
    if (length == 0) {
        return -1;
    }

    if (data[0] != PACKET_ID_REQUEST) {
        return -1;
    }

    if (length == 1) {
        return 0;
    }

    ++data;
    --length;

    uint32_t n = 1;
    uint32_t requested = 0;

    const uint64_t temp_time = current_time_monotonic(mono_time);
    uint64_t l_sent_time = 0;

    for (uint32_t i = send_array->buffer_start; i != send_array->buffer_end; ++i) {
        if (length == 0) {
            break;
        }

        const uint32_t num = i % CRYPTO_PACKET_BUFFER_SIZE;

        if (n == data[0]) {
            if (send_array->buffer[num] != nullptr) {
                const uint64_t sent_time = send_array->buffer[num]->sent_time;

                if ((sent_time + rtt_time) < temp_time) {
                    if (!send_array->buffer[num]->was_requested || sent_time != 0) {
                        ++*num_retransmit_added;
                    }

                    send_array->buffer[num]->sent_time = 0;
                    send_array->buffer[num]->was_requested = true;
                }
            }

            ++data;
            --length;
            n = 1;
            ++requested;
        } else {
            if (send_array->buffer[num] != nullptr) {
                if (send_array->buffer[num]->was_requested) {
                    if (send_array->buffer[num]->sent_time == 0) {
                        ++*num_retransmit_deleted;
                    }
                } else {
                    l_sent_time = max_u64(l_sent_time, send_array->buffer[num]->sent_time);
                }

                mem_delete(mem, send_array->buffer[num]);
                send_array->buffer[num] = nullptr;
                ++*num_deleted;
            }

            if (n == 255) {
                n = 1;

                if (data[0] != 0) {
                    return -1;
                }

                ++data;
                --length;
            } else {
                ++n;
            }
        }
    }

    *latest_send_time = max_u64(*latest_send_time, l_sent_time);

    return requested;
}

/** END: Array Related functions */

#define MAX_DATA_DATA_PACKET_SIZE (MAX_CRYPTO_PACKET_SIZE - (1 + sizeof(uint16_t) + CRYPTO_MAC_SIZE))

/** @brief Creates and sends a data packet to the peer using the fastest route.
 *
 * @retval -1 on failure.
 * @retval 0 on success.
 */
static int send_data_packet(const Net_Crypto *_Nonnull c, int crypt_connection_id, const uint8_t *_Nonnull data, uint16_t length)
{
    const uint16_t max_length = MAX_CRYPTO_PACKET_SIZE - (1 + sizeof(uint16_t) + CRYPTO_MAC_SIZE);

    if (length == 0 || length > max_length) {
        LOGGER_ERROR(c->log, "zero-length or too large data packet: %d (max: %d)", length, max_length);
        return -1;
    }

    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        LOGGER_ERROR(c->log, "connection id %d not found", crypt_connection_id);
        return -1;
    }

    const uint16_t packet_size = 1 + sizeof(uint16_t) + length + CRYPTO_MAC_SIZE;
    VLA(uint8_t, packet, packet_size);
    packet[0] = NET_PACKET_CRYPTO_DATA;
    memcpy(packet + 1, conn->send_nonce + (CRYPTO_NONCE_SIZE - sizeof(uint16_t)), sizeof(uint16_t));

    // TODO(goldroom): consider passing packet[0..2] (type + nonce_hi) as AD.
    // Currently safe to omit: the full 24-byte nonce (which subsumes the 2-byte
    // on-wire prefix) is already an AEAD input, so flipping the prefix only
    // causes decryption failure, not forgery. Adding AD later requires a
    // NOISE_PROTOCOL_VERSION bump (changes the AEAD tag).
    int len = 0;
    if (conn->noise_handshake_enabled) {
        len = encrypt_data_symmetric_xaead(conn->send_key, conn->send_nonce, data, length, packet + 1 + sizeof(uint16_t), nullptr, 0);
    } else { /* legacy */
        len = encrypt_data_symmetric(c->mem, conn->shared_key, conn->send_nonce, data, length, packet + 1 + sizeof(uint16_t));
    }

    if (len + 1 + sizeof(uint16_t) != packet_size) {
        LOGGER_ERROR(c->log, "encryption failed: %d", len);
        return -1;
    }

    increment_nonce(conn->send_nonce);

    return send_packet_to(c, crypt_connection_id, packet, packet_size);
}

/** @brief Creates and sends a data packet with buffer_start and num to the peer using the fastest route.
 *
 * @retval -1 on failure.
 * @retval 0 on success.
 */
static int send_data_packet_helper(const Net_Crypto *_Nonnull c, int crypt_connection_id, uint32_t buffer_start, uint32_t num, const uint8_t *_Nonnull data, uint16_t length)
{
    if (length == 0 || length > MAX_CRYPTO_DATA_SIZE) {
        LOGGER_ERROR(c->log, "zero-length or too large data packet: %d (max: %d)", length, MAX_CRYPTO_PACKET_SIZE);
        return -1;
    }

    num = net_htonl(num);
    buffer_start = net_htonl(buffer_start);
    const uint16_t padding_length = (MAX_CRYPTO_DATA_SIZE - length) % CRYPTO_MAX_PADDING;
    const uint16_t packet_size = sizeof(uint32_t) + sizeof(uint32_t) + padding_length + length;
    VLA(uint8_t, packet, packet_size);
    memcpy(packet, &buffer_start, sizeof(uint32_t));
    memcpy(packet + sizeof(uint32_t), &num, sizeof(uint32_t));
    memzero(packet + (sizeof(uint32_t) * 2), padding_length);
    memcpy(packet + (sizeof(uint32_t) * 2) + padding_length, data, length);

    return send_data_packet(c, crypt_connection_id, packet, packet_size);
}

static int reset_max_speed_reached(const Net_Crypto *_Nonnull c, int crypt_connection_id)
{
    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    /* If last packet send failed, try to send packet again.
     * If sending it fails we won't be able to send the new packet. */
    if (conn->maximum_speed_reached) {
        Packet_Data *dt = nullptr;
        const uint32_t packet_num = conn->send_array.buffer_end - 1;
        const int ret = get_data_pointer(&conn->send_array, &dt, packet_num);

        if (ret == 1 && dt->sent_time == 0) {
            if (send_data_packet_helper(c, crypt_connection_id, conn->recv_array.buffer_start, packet_num,
                                        dt->data, dt->length) != 0) {
                return -1;
            }

            const uint64_t sent_time = current_time_monotonic(c->mono_time);

            if (dt->was_requested && sent_time != 0) {
                --conn->packets_queued_retransmit;
            }

            dt->sent_time = sent_time;
        }

        conn->maximum_speed_reached = false;
    }

    return 0;
}

/**
 * @retval -1 if data could not be put in packet queue.
 * @return positive packet number if data was put into the queue.
 */
static int64_t send_lossless_packet(const Net_Crypto *_Nonnull c, int crypt_connection_id, const uint8_t *_Nonnull data, uint16_t length, bool congestion_control)
{
    if (length == 0 || length > MAX_CRYPTO_DATA_SIZE) {
        LOGGER_ERROR(c->log, "rejecting too large (or empty) packet of size %d on crypt connection %d", length,
                     crypt_connection_id);
        return -1;
    }

    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    /* If last packet send failed, try to send packet again.
     * If sending it fails we won't be able to send the new packet. */
    reset_max_speed_reached(c, crypt_connection_id);

    if (conn->maximum_speed_reached && congestion_control) {
        LOGGER_INFO(c->log, "congestion control: maximum speed reached on crypt connection %d", crypt_connection_id);
        return -1;
    }

    Packet_Data dt;
    dt.sent_time = 0;
    dt.was_requested = false;
    dt.length = length;
    memcpy(dt.data, data, length);
    const int64_t packet_num = add_data_end_of_buffer(c->log, c->mem, &conn->send_array, &dt);

    if (packet_num == -1) {
        return -1;
    }

    ++conn->packets_unconfirmed;

    if (!congestion_control && conn->maximum_speed_reached) {
        return packet_num;
    }

    if (send_data_packet_helper(c, crypt_connection_id, conn->recv_array.buffer_start, packet_num, data, length) == 0) {
        Packet_Data *dt1 = nullptr;

        if (get_data_pointer(&conn->send_array, &dt1, packet_num) == 1) {
            dt1->sent_time = current_time_monotonic(c->mono_time);
        }
    } else {
        conn->maximum_speed_reached = true;
        LOGGER_DEBUG(c->log, "send_data_packet failed (packet_num = %ld)", (long)packet_num);
    }

    return packet_num;
}

/**
 * @brief Get the lowest 2 bytes from the nonce and convert
 *   them to host byte format before returning them.
 */
static uint16_t get_nonce_uint16(const uint8_t *_Nonnull nonce)
{
    uint16_t num;
    memcpy(&num, nonce + (CRYPTO_NONCE_SIZE - sizeof(uint16_t)), sizeof(uint16_t));
    return net_ntohs(num);
}

#define DATA_NUM_THRESHOLD 21845

/** @brief Handle a data packet.
 * Decrypt packet of length and put it into data.
 * data must be at least MAX_DATA_DATA_PACKET_SIZE big.
 *
 * @retval -1 on failure.
 * @return length of data on success.
 */
static int handle_data_packet(const Net_Crypto *_Nonnull c, int crypt_connection_id, uint8_t *_Nonnull data, const uint8_t *_Nonnull packet, uint16_t length)
{
    const uint16_t crypto_packet_overhead = 1 + sizeof(uint16_t) + CRYPTO_MAC_SIZE;

    if (length <= crypto_packet_overhead || length > MAX_CRYPTO_PACKET_SIZE) {
        return -1;
    }

    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    uint8_t nonce[CRYPTO_NONCE_SIZE];
    memcpy(nonce, conn->recv_nonce, CRYPTO_NONCE_SIZE);
    const uint16_t num_cur_nonce = get_nonce_uint16(nonce);
    uint16_t num;
    net_unpack_u16(packet + 1, &num);
    const uint16_t diff = (uint16_t)(num - num_cur_nonce);
    increment_nonce_number(nonce, diff);

    // TODO(goldroom): consider passing packet[0..2] (type + nonce_hi) as AD.
    // See matching comment in send_data_packet() for rationale.
    int len = 0;
    if (conn->noise_handshake_enabled) {
        len = decrypt_data_symmetric_xaead(conn->recv_key, nonce, packet + 1 + sizeof(uint16_t), length - (1 + sizeof(uint16_t)), data,
                                           nullptr, 0);
    } else { /* legacy */
        len = decrypt_data_symmetric(c->mem, conn->shared_key, nonce, packet + 1 + sizeof(uint16_t),
                                     length - (1 + sizeof(uint16_t)), data);
    }

    if (len < 0 || (unsigned int)len != length - crypto_packet_overhead) {
        return -1;
    }

    if (diff > DATA_NUM_THRESHOLD * 2) {
        increment_nonce_number(conn->recv_nonce, DATA_NUM_THRESHOLD);
    }

    return len;
}

/** @brief Send a request packet.
 *
 * @retval -1 on failure.
 * @retval 0 on success.
 */
static int send_request_packet(const Net_Crypto *_Nonnull c, int crypt_connection_id)
{
    const Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    uint8_t data[MAX_CRYPTO_DATA_SIZE];
    const int len = generate_request_packet(data, sizeof(data), &conn->recv_array);

    if (len == -1) {
        return -1;
    }

    return send_data_packet_helper(c, crypt_connection_id, conn->recv_array.buffer_start, conn->send_array.buffer_end, data,
                                   len);
}

/** @brief Send up to max num previously requested data packets.
 *
 * Stores the number of packets sent in `num_sent`.
 *
 * @retval true on success.
 */
static bool send_requested_packets(const Net_Crypto *_Nonnull c, int crypt_connection_id, uint32_t max_num,
                                   uint32_t *_Nonnull num_sent)
{
    if (max_num == 0) {
        return false;
    }

    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return false;
    }

    const uint64_t temp_time = current_time_monotonic(c->mono_time);
    const uint32_t array_size = num_packets_array(&conn->send_array);
    uint32_t sent = 0;

    for (uint32_t i = 0; i < array_size; ++i) {
        Packet_Data *dt;
        const uint32_t packet_num = i + conn->send_array.buffer_start;
        const int ret = get_data_pointer(&conn->send_array, &dt, packet_num);

        if (ret == -1) {
            return false;
        }

        if (ret == 0) {
            continue;
        }

        if (dt->sent_time != 0) {
            continue;
        }

        if (send_data_packet_helper(c, crypt_connection_id, conn->recv_array.buffer_start, packet_num, dt->data,
                                    dt->length) == 0) {
            if (dt->was_requested && temp_time != 0) {
                --conn->packets_queued_retransmit;
            }

            dt->sent_time = temp_time;
            ++sent;
        }

        if (sent >= max_num) {
            break;
        }
    }

    *num_sent = sent;
    return true;
}

/** @brief Add a new temp packet to send repeatedly.
 *
 * @retval -1 on failure.
 * @retval 0 on success.
 */
static int new_temp_packet(const Net_Crypto *_Nonnull c, int crypt_connection_id, const uint8_t *_Nonnull packet, uint16_t length)
{
    if (length == 0 || length > MAX_CRYPTO_PACKET_SIZE) {
        return -1;
    }

    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    uint8_t *temp_packet = (uint8_t *)mem_balloc(c->mem, length);

    if (temp_packet == nullptr) {
        return -1;
    }

    if (conn->temp_packet != nullptr) {
        mem_delete(c->mem, conn->temp_packet);
    }

    memcpy(temp_packet, packet, length);
    conn->temp_packet = temp_packet;
    conn->temp_packet_length = length;
    conn->temp_packet_sent_time = 0;
    conn->temp_packet_num_sent = 0;
    return 0;
}

/** @brief Clear the temp packet.
 *
 * @retval -1 on failure.
 * @retval 0 on success.
 */
static int clear_temp_packet(const Net_Crypto *_Nonnull c, int crypt_connection_id)
{
    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    if (conn->temp_packet != nullptr) {
        mem_delete(c->mem, conn->temp_packet);
    }

    conn->temp_packet = nullptr;
    conn->temp_packet_length = 0;
    conn->temp_packet_sent_time = 0;
    conn->temp_packet_num_sent = 0;
    return 0;
}

/** @brief Send the temp packet.
 *
 * @retval -1 on failure.
 * @retval 0 on success.
 */
static int send_temp_packet(const Net_Crypto *_Nonnull c, int crypt_connection_id)
{
    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    if (conn->temp_packet == nullptr) {
        return -1;
    }

    if (send_packet_to(c, crypt_connection_id, conn->temp_packet, conn->temp_packet_length) != 0) {
        return -1;
    }

    conn->temp_packet_sent_time = current_time_monotonic(c->mono_time);
    ++conn->temp_packet_num_sent;
    return 0;
}

/** @brief Build a Noise handshake packet on a scratch copy and queue it as temp_packet.
 *
 * Only commits `*noise_handshake` after own-cookie validation, packet construction,
 * and `new_temp_packet()` all succeed. Caller must call `send_temp_packet()`.
 *
 * @retval -1 on failure (neither `*noise_handshake` nor `conn->temp_packet` is modified).
 * @retval 0 on success.
 */
static int prepare_noise_handshake(const Net_Crypto *_Nonnull c, int crypt_connection_id,
                                   const uint8_t cookie[_Nonnull COOKIE_LENGTH],
                                   const uint8_t dht_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                   Noise_Handshake *_Nonnull noise_handshake)
{
    if (get_crypto_connection(c, crypt_connection_id) == nullptr) {
        return -1;
    }

    // Peers never send us our own cookies.
    uint8_t cookie_plain[COOKIE_DATA_LENGTH];

    if (open_cookie(c->mem, c->mono_time, cookie_plain, cookie, c->cookie_symmetric_key) == 0) {
        return -1;
    }

    Noise_Handshake scratch = *noise_handshake;
    LOGGER_DEBUG(c->log, "noise_handshake->initiator: %d", scratch.initiator);

    if (scratch.initiator) {
        uint8_t handshake_packet[NOISE_HANDSHAKE_PACKET_LENGTH_INITIATOR];

        if (create_noise_initiator_handshake(c, handshake_packet, cookie, dht_public_key, &scratch) != sizeof(handshake_packet)
                || new_temp_packet(c, crypt_connection_id, handshake_packet, sizeof(handshake_packet)) != 0) {
            crypto_memzero(&scratch, sizeof(scratch));
            return -1;
        }
    } else { /* responder */
        uint8_t handshake_packet[NOISE_HANDSHAKE_PACKET_LENGTH_RESPONDER];

        if (create_noise_responder_handshake(c, handshake_packet, cookie, &scratch) != sizeof(handshake_packet)
                || new_temp_packet(c, crypt_connection_id, handshake_packet, sizeof(handshake_packet)) != 0) {
            crypto_memzero(&scratch, sizeof(scratch));
            return -1;
        }
    }

    *noise_handshake = scratch;
    crypto_memzero(&scratch, sizeof(scratch));
    return 0;
}

/** @brief Create a handshake packet and set it as a temp packet.
 * @param cookie must be COOKIE_LENGTH.
 *
 * @retval -1 on failure.
 * @retval 0 on success.
 */
static int create_send_handshake(const Net_Crypto *_Nonnull c, int crypt_connection_id, const uint8_t cookie[_Nonnull COOKIE_LENGTH],
                                 const uint8_t dht_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    const Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    if (conn->noise_handshake_enabled && conn->noise_handshake != nullptr) {
        if (prepare_noise_handshake(c, crypt_connection_id, cookie, dht_public_key, conn->noise_handshake) != 0) {
            return -1;
        }
    } else if (c->handshake_mode != CRYPTO_HANDSHAKE_MODE_NOISE_ONLY) { /* legacy handshake */
        // Peers never send us our own cookies.
        uint8_t cookie_plain[COOKIE_DATA_LENGTH];

        if (open_cookie(c->mem, c->mono_time, cookie_plain, cookie, c->cookie_symmetric_key) == 0) {
            return -1;
        }

        uint8_t handshake_packet[HANDSHAKE_PACKET_LENGTH];

        if (create_legacy_handshake(c, handshake_packet, cookie, conn->send_nonce, conn->ephemeral_public_key,
                                    conn->peer_id_public_key, dht_public_key) != sizeof(handshake_packet)) {
            return -1;
        }

        if (new_temp_packet(c, crypt_connection_id, handshake_packet, sizeof(handshake_packet)) != 0) {
            return -1;
        }
    } else {
        return -1;
    }

    send_temp_packet(c, crypt_connection_id);
    return 0;
}

/** @brief Send a legacy handshake probe alongside Noise after unanswered Noise tries.
 *
 * Keeps `conn->noise_handshake` and `conn->temp_packet` alive so a delayed or
 * retransmitted Noise reply can still complete a Noise session, while a legacy-only
 * peer can reply with a legacy handshake and trigger the normal legacy transition.
 */
static void send_legacy_handshake_fallback(Net_Crypto *_Nonnull c, int crypt_connection_id)
{
    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr || !conn->peer_cookie_set) {
        return;
    }

    LOGGER_DEBUG(c->log, "Noise initiator received no reply after %u tries; probing legacy handshake",
                 conn->temp_packet_num_sent);

    if (!conn->legacy_ephemeral_keys_set) {
        crypto_new_keypair(c->rng, conn->ephemeral_public_key, conn->ephemeral_secret_key);
        random_nonce(c->rng, conn->send_nonce);
        conn->legacy_ephemeral_keys_set = true;
    }

    uint8_t handshake_packet[HANDSHAKE_PACKET_LENGTH];

    if (create_legacy_handshake(c, handshake_packet, conn->peer_cookie, conn->send_nonce,
                                conn->ephemeral_public_key, conn->peer_id_public_key,
                                conn->peer_dht_public_key) != sizeof(handshake_packet)) {
        return;
    }

    send_packet_to(c, crypt_connection_id, handshake_packet, sizeof(handshake_packet));
}

/** @brief Send a kill packet.
 *
 * @retval -1 on failure.
 * @retval 0 on success.
 */
static int send_kill_packet(const Net_Crypto *_Nonnull c, int crypt_connection_id)
{
    const Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    const uint8_t kill_packet[1] = {PACKET_ID_KILL};

    return send_data_packet_helper(c, crypt_connection_id, conn->recv_array.buffer_start, conn->send_array.buffer_end,
                                   kill_packet, sizeof(kill_packet));
}

static void connection_kill(Net_Crypto *_Nonnull c, int crypt_connection_id, void *_Nullable userdata)
{
    const Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return;
    }

    if (conn->connection_status_callback != nullptr) {
        conn->connection_status_callback(conn->connection_status_callback_object, conn->connection_status_callback_id,
                                         false, userdata);
    }

    crypto_kill(c, crypt_connection_id);
}

/** @brief Count packets that the peer received. */
static void confirm_packets(Crypto_Connection *_Nonnull conn, uint32_t num_packets, uint32_t num_retransmit_packets)
{
    conn->packets_confirmed += num_packets;
    conn->packets_unconfirmed -= num_packets;
    conn->packets_queued_retransmit -= num_retransmit_packets;
}

/** @brief Handle a received data packet.
 *
 * @retval -1 on failure.
 * @retval 0 on success.
 */
static int handle_data_packet_core(Net_Crypto *_Nonnull c, int crypt_connection_id, const uint8_t *_Nonnull packet, uint16_t length,
                                   bool udp, void *_Nullable userdata)
{
    if (length > MAX_CRYPTO_PACKET_SIZE || length <= CRYPTO_DATA_PACKET_MIN_SIZE) {
        return -1;
    }

    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    uint8_t data[MAX_DATA_DATA_PACKET_SIZE];
    const int len = handle_data_packet(c, crypt_connection_id, data, packet, length);

    if (len <= (int)(sizeof(uint32_t) * 2)) {
        char log_id_public[TOX_BYTES_TO_STRING_BUF_SIZE];
        bytes_to_string(conn->peer_id_public_key, CRYPTO_PUBLIC_KEY_SIZE, log_id_public, sizeof(log_id_public));
        LOGGER_DEBUG(c->log, "decryption failure: crypt_connection_id: %d, conn->status: %u, peer_id_public_key: %s", crypt_connection_id, conn->status, log_id_public);
        return -1;
    }

    uint32_t buffer_start;
    uint32_t num;
    memcpy(&buffer_start, data, sizeof(uint32_t));
    memcpy(&num, data + sizeof(uint32_t), sizeof(uint32_t));
    buffer_start = net_ntohl(buffer_start);
    num = net_ntohl(num);

    uint64_t rtt_calc_time = 0;

    if (buffer_start != conn->send_array.buffer_start) {
        uint32_t num_confirmed = 0;
        uint32_t num_retransmit_confirmed = 0;

        if (clear_buffer_until(c->mem, &conn->send_array, buffer_start, &rtt_calc_time, &num_confirmed,
                               &num_retransmit_confirmed) != 0) {
            return -1;
        }

        confirm_packets(conn, num_confirmed, num_retransmit_confirmed);
    }

    const uint8_t *real_data = data + (sizeof(uint32_t) * 2);
    uint16_t real_length = len - (sizeof(uint32_t) * 2);

    while (real_data[0] == 0) { /* Remove Padding */
        ++real_data;
        --real_length;

        if (real_length == 0) {
            return -1;
        }
    }

    if (real_data[0] == PACKET_ID_KILL) {
        LOGGER_DEBUG(c->log, "kill packet received, crypt_connection_id: %d, conn->status: %u", crypt_connection_id, conn->status);
        connection_kill(c, crypt_connection_id, userdata);
        return 0;
    }

    if (conn->status == CRYPTO_CONN_NOT_CONFIRMED) {
        clear_temp_packet(c, crypt_connection_id);
        conn->status = CRYPTO_CONN_ESTABLISHED;
        const uint64_t now = mono_time_get(c->mono_time);
        conn->last_received_time = now;
        conn->recv_progress_time = now;

        /* We only need the ephemeral key until the connection is up. */
        crypto_memzero(conn->ephemeral_secret_key, CRYPTO_SECRET_KEY_SIZE);

        if (conn->connection_status_callback != nullptr) {
            conn->connection_status_callback(conn->connection_status_callback_object, conn->connection_status_callback_id,
                                             true, userdata);
        }
    }

    if (real_data[0] == PACKET_ID_REQUEST) {
        uint64_t rtt_time;

        if (udp) {
            // Packets may wait in a router. Then they need longer than the shortest round trip time.
            rtt_time = max_u64(conn->rtt_time, conn->average_rtt_time);
        } else {
            rtt_time = DEFAULT_TCP_PING_CONNECTION;
        }

        uint32_t num_confirmed = 0;
        uint32_t num_retransmit_added = 0;
        uint32_t num_retransmit_confirmed = 0;
        const int requested = handle_request_packet(c->mem, c->mono_time, &conn->send_array, real_data, real_length, &rtt_calc_time, rtt_time,
                              &num_confirmed, &num_retransmit_added, &num_retransmit_confirmed);
        conn->packets_queued_retransmit += num_retransmit_added;
        confirm_packets(conn, num_confirmed, num_retransmit_confirmed);

        if (requested == -1) {
            return -1;
        }

        const bool was_empty = num_packets_array(&conn->recv_array) == 0;
        set_buffer_end(&conn->recv_array, num);

        if (was_empty && num_packets_array(&conn->recv_array) > 0) {
            conn->recv_progress_time = mono_time_get(c->mono_time);
        }
    } else if (real_data[0] >= PACKET_ID_RANGE_LOSSLESS_START && real_data[0] <= PACKET_ID_RANGE_LOSSLESS_END) {
        Packet_Data dt = {0};
        dt.length = real_length;
        memcpy(dt.data, real_data, real_length);

        const bool was_empty = num_packets_array(&conn->recv_array) == 0;

        if (add_data_to_buffer(c->mem, &conn->recv_array, num, &dt) != 0) {
            return -1;
        }

        // We get each number only once. For other packets, anyone on the way could send us an old one.
        const uint64_t now = mono_time_get(c->mono_time);
        conn->last_received_time = now;
        bool progressed = false;

        while (true) {
            const int ret = read_data_beg_buffer(c->mem, &conn->recv_array, &dt);

            if (ret == -1) {
                break;
            }

            progressed = true;
            conn->recv_progress_time = now;

            if (conn->connection_data_callback != nullptr) {
                conn->connection_data_callback(conn->connection_data_callback_object, conn->connection_data_callback_id, dt.data,
                                               dt.length, userdata);
            }

            /* conn might get killed in callback. */
            conn = get_crypto_connection(c, crypt_connection_id);

            if (conn == nullptr) {
                return -1;
            }
        }

        if (!progressed && was_empty && num_packets_array(&conn->recv_array) > 0) {
            conn->recv_progress_time = now;
        }

        /* Packet counter. */
        ++conn->packet_counter;
    } else if (real_data[0] >= PACKET_ID_RANGE_LOSSY_START && real_data[0] <= PACKET_ID_RANGE_LOSSY_END) {
        const bool was_empty = num_packets_array(&conn->recv_array) == 0;
        set_buffer_end(&conn->recv_array, num);

        if (was_empty && num_packets_array(&conn->recv_array) > 0) {
            conn->recv_progress_time = mono_time_get(c->mono_time);
        }

        if (conn->connection_lossy_data_callback != nullptr) {
            conn->connection_lossy_data_callback(conn->connection_lossy_data_callback_object,
                                                 conn->connection_lossy_data_callback_id, real_data, real_length, userdata);
        }
    } else {
        return -1;
    }

    if (rtt_calc_time != 0) {
        const uint64_t now = current_time_monotonic(c->mono_time);
        update_rtt(conn, now - rtt_calc_time, now);
    }

    return 0;
}

/**
 * @brief Handle a cookie response packet and send the appropriate handshake.
 *
 * @return -1 in case of failure
 * @return 0 if cookie response handled successfully
 */
static int handle_packet_cookie_response(const Net_Crypto *_Nonnull c, int crypt_connection_id, const uint8_t *_Nonnull packet, uint16_t length)
{
    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    if (conn->status != CRYPTO_CONN_COOKIE_REQUESTING) {
        return -1;
    }

    uint8_t cookie[COOKIE_LENGTH];
    uint64_t number;

    if (handle_cookie_response(c->mem, cookie, &number, packet, length, conn->shared_key) != sizeof(cookie)) {
        return -1;
    }

    if (number != conn->cookie_request_number) {
        return -1;
    }

    if (conn->noise_handshake != nullptr) {
        if (conn->noise_handshake->initiator) {
            LOGGER_DEBUG(c->log, "initiator: sending the Noise handshake");
            if (create_send_handshake(c, crypt_connection_id, cookie, conn->peer_dht_public_key) != 0) {
                return -1;
            }
            if (c->handshake_mode == CRYPTO_HANDSHAKE_MODE_NOISE_BOTH) {
                memcpy(conn->peer_cookie, cookie, COOKIE_LENGTH);
                conn->peer_cookie_set = true;
            }
        } else {
            return -1;
        }
    } else if (c->handshake_mode != CRYPTO_HANDSHAKE_MODE_NOISE_ONLY) {
        if (create_send_handshake(c, crypt_connection_id, cookie, conn->peer_dht_public_key) != 0) {
            return -1;
        }
    } else {
        return -1;
    }

    conn->status = CRYPTO_CONN_HANDSHAKE_SENT;
    return 0;
}

/** @brief Process an incoming Noise initiator packet as a responder.
 *
 * Re-initialises the handshake state (to handle retransmissions cleanly),
 * generates a fresh ephemeral keypair, validates the initiator's message,
 * and sends our responder handshake.
 *
 * @return -1 on failure.
 * @return 0 on success, or if the peer has a new DHT key.
 * @return 1 if the packet was ignored (simultaneous open, staying as initiator).
 */
static int noise_respond_to_initiator(Net_Crypto *_Nonnull c, int crypt_connection_id,
                                      Crypto_Connection *_Nonnull conn,
                                      const uint8_t *_Nonnull packet, uint16_t length,
                                      uint8_t dht_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                      uint8_t cookie[_Nonnull COOKIE_LENGTH])
{
    Noise_Handshake *noise_handshake = conn->noise_handshake;

    if (noise_handshake == nullptr) {
        return -1;
    }

    /* Validate on a scratch handshake and commit only on success, so a garbage
     * initiator-length packet doesn't destroy the existing state. Zeroed, so
     * we're the responder. */
    Noise_Handshake scratch = {{0}};

    if (!handle_noise_initiator_handshake(c, dht_public_key, cookie, packet, length, &scratch)) {
        crypto_memzero(&scratch, sizeof(scratch));
        return -1;
    }

    /* The packet came in on this connection, so it must be from this peer. */
    if (!pk_equal(scratch.remote_static, conn->peer_id_public_key)) {
        crypto_memzero(&scratch, sizeof(scratch));
        return -1;
    }

    /* The peer restarted with a new DHT key. The caller will kill this connection. */
    if (!pk_equal(dht_public_key, conn->peer_dht_public_key)) {
        crypto_memzero(&scratch, sizeof(scratch));
        return 0;
    }

    if (noise_handshake->initiator) {
        const int cmp = noise_simultaneous_open(c, noise_handshake);
        if (cmp == 0) {
            LOGGER_WARNING(c->log, "simultaneous open: peer has our public key, rejecting");
            crypto_memzero(&scratch, sizeof(scratch));
            return -1;
        }
        conn->peer_supports_noise = true;
        if (cmp > 0) {
            LOGGER_DEBUG(c->log, "simultaneous open: staying the initiator");
            crypto_memzero(&scratch, sizeof(scratch));
            return 1;
        }
        LOGGER_DEBUG(c->log, "simultaneous open: becoming the responder");
    } else {
        conn->peer_supports_noise = true;
    }

    /* Build and queue the responder packet on scratch before committing, so a
     * reflected own-cookie or allocation failure leaves conn->noise_handshake intact. */
    if (prepare_noise_handshake(c, crypt_connection_id, cookie, dht_public_key, &scratch) != 0) {
        crypto_memzero(&scratch, sizeof(scratch));
        return -1;
    }

    *noise_handshake = scratch;
    crypto_memzero(&scratch, sizeof(scratch));
    send_temp_packet(c, crypt_connection_id);
    return 0;
}

/** @brief Handle a Noise handshake packet for an existing connection.
 *
 * Handles three sub-cases:
 * - NOISE_BOTH fallback: a legacy packet arrives while Noise is active.
 * - Initiator receiving a responder reply.
 * - Initiator or responder receiving an initiator packet (simultaneous open).
 *
 * @return -1 on failure.
 * @return 0 on success (dht_public_key and cookie are populated).
 * @return 1 if the packet was ignored (simultaneous open, staying as initiator).
 */
static int handle_noise_hs(Net_Crypto *_Nonnull c, int crypt_connection_id,
                           Crypto_Connection *_Nonnull conn,
                           const uint8_t *_Nonnull packet, uint16_t length,
                           uint8_t dht_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                           uint8_t cookie[_Nonnull COOKIE_LENGTH])
{
    if (conn->noise_handshake == nullptr || length == 0) {
        return -1;
    }

    /* A legacy packet while Noise is active. Ignore it once we already know the peer
     * supports Noise, and otherwise only drop the Noise state once the packet turns out
     * to be valid and matches the peer's DHT key. */
    if (packet[0] == NET_PACKET_CRYPTO_HS
            && c->handshake_mode == CRYPTO_HANDSHAKE_MODE_NOISE_BOTH
            && !conn->peer_supports_noise) {
        uint8_t peer_id_public_key[CRYPTO_PUBLIC_KEY_SIZE];
        uint8_t recv_nonce[CRYPTO_NONCE_SIZE];
        uint8_t peer_ephemeral_pk[CRYPTO_PUBLIC_KEY_SIZE];
        if (!handle_legacy_handshake(c, recv_nonce, peer_ephemeral_pk,
                                     peer_id_public_key, dht_public_key, cookie,
                                     packet, length, conn->peer_id_public_key)) {
            return -1;
        }
        if (!pk_equal(dht_public_key, conn->peer_dht_public_key)) {
            return 0;
        }
        uint8_t cookie_plain[COOKIE_DATA_LENGTH];
        if (open_cookie(c->mem, c->mono_time, cookie_plain, cookie, c->cookie_symmetric_key) == 0) {
            return -1;
        }
        memcpy(conn->recv_nonce, recv_nonce, CRYPTO_NONCE_SIZE);
        memcpy(conn->peer_ephemeral_public_key, peer_ephemeral_pk, CRYPTO_PUBLIC_KEY_SIZE);
        noise_handshake_free(c->mem, &conn->noise_handshake);
        conn->noise_handshake_enabled = false;
        crypto_memzero(conn->peer_cookie, COOKIE_LENGTH);
        conn->peer_cookie_set = false;
        if (!conn->legacy_ephemeral_keys_set) {
            crypto_new_keypair(c->rng, conn->ephemeral_public_key, conn->ephemeral_secret_key);
            random_nonce(c->rng, conn->send_nonce);
            conn->legacy_ephemeral_keys_set = true;
        }
        return 0;
    }

    if (packet[0] != NET_PACKET_CRYPTO_NOISE_HS) {
        return -1;
    }

    if (length < 2 || packet[1] != NOISE_PROTOCOL_VERSION) {
        LOGGER_DEBUG(c->log, "Noise: version mismatch (got 0x%02x, expected 0x%02x)",
                     (unsigned int)(length >= 2 ? packet[1] : 0), (unsigned int)NOISE_PROTOCOL_VERSION);
        return -1;
    }

    if (length == NOISE_HANDSHAKE_PACKET_LENGTH_INITIATOR) {
        return noise_respond_to_initiator(c, crypt_connection_id, conn, packet, length, dht_public_key, cookie);
    }

    if (length != NOISE_HANDSHAKE_PACKET_LENGTH_RESPONDER) {
        return -1;
    }

    if (conn->status != CRYPTO_CONN_HANDSHAKE_SENT
            || !conn->noise_handshake->initiator
            || conn->noise_handshake->state != NOISE_HANDSHAKE_STATE_INITIATOR_SENT) {
        /* Drop it. Killing the connection here broke real-world connections. */
        LOGGER_DEBUG(c->log, "Noise: dropping unexpected responder packet (status=%u, initiator=%d, state=%u)",
                     conn->status, conn->noise_handshake->initiator, conn->noise_handshake->state);
        return -1;
    }

    LOGGER_DEBUG(c->log, "initiator: got the responder's reply");
    /* Work on a copy, so a garbage reply doesn't break the real one. */
    Noise_Handshake scratch = *conn->noise_handshake;

    if (!handle_noise_responder_handshake(c, dht_public_key, packet, length, &scratch)) {
        crypto_memzero(&scratch, sizeof(scratch));
        return -1;
    }

    /* Do not advance handshake state if the peer's DHT key changed; caller handles callback. */
    if (!pk_equal(dht_public_key, conn->peer_dht_public_key)) {
        crypto_memzero(&scratch, sizeof(scratch));
        return 0;
    }

    conn->peer_supports_noise = true;
    *conn->noise_handshake = scratch;
    crypto_memzero(&scratch, sizeof(scratch));
    return 0;
}

/**
 * @brief Handle a received handshake packet (Noise or legacy) for an existing connection.
 *
 * @return -1 in case of failure
 * @return 0 if successful
 */
static int handle_packet_crypto_hs(Net_Crypto *_Nonnull c, int crypt_connection_id, const uint8_t *_Nonnull packet, uint16_t length,
                                   void *_Nullable userdata)
{
    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);
    if (conn == nullptr) {
        return -1;
    }

    if (conn->noise_handshake != nullptr) {
        if (conn->status != CRYPTO_CONN_COOKIE_REQUESTING
                && conn->status != CRYPTO_CONN_HANDSHAKE_SENT) {
            return -1;
        }
    } else {
        if (conn->status != CRYPTO_CONN_COOKIE_REQUESTING
                && conn->status != CRYPTO_CONN_HANDSHAKE_SENT
                && conn->status != CRYPTO_CONN_NOT_CONFIRMED) {
            return -1;
        }
    }

    /* We should only reply once. Otherwise, both sides would reply to each other forever. */
    const bool should_reply = conn->status == CRYPTO_CONN_COOKIE_REQUESTING || conn->noise_handshake_enabled;

    uint8_t dht_public_key[CRYPTO_PUBLIC_KEY_SIZE];
    uint8_t cookie[COOKIE_LENGTH];

    if (conn->noise_handshake_enabled) {
        /* If we ignore a packet without reading it, it doesn't show that the peer is there. */
        if (handle_noise_hs(c, crypt_connection_id, conn, packet, length, dht_public_key, cookie) != 0) {
            return -1;
        }
    } else { /* legacy handshake */
        if (length == 0 || packet[0] != NET_PACKET_CRYPTO_HS) {
            return -1;
        }

        uint8_t peer_id_public_key[CRYPTO_PUBLIC_KEY_SIZE];
        uint8_t recv_nonce[CRYPTO_NONCE_SIZE];
        uint8_t peer_ephemeral_pk[CRYPTO_PUBLIC_KEY_SIZE];
        if (!handle_legacy_handshake(c, recv_nonce, peer_ephemeral_pk, peer_id_public_key, dht_public_key, cookie,
                                     packet, length, conn->peer_id_public_key)) {
            return -1;
        }
        if (pk_equal(dht_public_key, conn->peer_dht_public_key)) {
            memcpy(conn->recv_nonce, recv_nonce, CRYPTO_NONCE_SIZE);
            memcpy(conn->peer_ephemeral_public_key, peer_ephemeral_pk, CRYPTO_PUBLIC_KEY_SIZE);
        }
    }

    if (pk_equal(dht_public_key, conn->peer_dht_public_key)) {
        if (conn->noise_handshake_enabled && conn->noise_handshake != nullptr) {
            if (!noise_split_and_cleanup(c->mem, conn)) {
                return -1;
            }
            conn->status = CRYPTO_CONN_NOT_CONFIRMED;
        } else { /* legacy handshake */
            if (encrypt_precompute(conn->peer_ephemeral_public_key, conn->ephemeral_secret_key, conn->shared_key) != 0) {
                return -1;
            }

            if (should_reply && create_send_handshake(c, crypt_connection_id, cookie, dht_public_key) != 0) {
                return -1;
            }
            conn->status = CRYPTO_CONN_NOT_CONFIRMED;
        }
    } else {
        if (conn->dht_pk_callback != nullptr) {
            conn->dht_pk_callback(conn->dht_pk_callback_object, conn->dht_pk_callback_number, dht_public_key, userdata);
        }
    }

    return 0;
}

static int handle_packet_crypto_data(Net_Crypto *_Nonnull c, int crypt_connection_id, const uint8_t *_Nonnull packet, uint16_t length,
                                     bool udp, void *_Nullable userdata)
{
    const Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);
    if (conn == nullptr) {
        return -1;
    }

    if (conn->status != CRYPTO_CONN_NOT_CONFIRMED && conn->status != CRYPTO_CONN_ESTABLISHED) {
        return -1;
    }

    return handle_data_packet_core(c, crypt_connection_id, packet, length, udp, userdata);
}

/** @brief Handle a packet that was received for the connection.
 *
 * @retval -1 on failure.
 * @retval 0 on success.
 */
static int handle_packet_connection(Net_Crypto *_Nonnull c, int crypt_connection_id, const uint8_t *_Nonnull packet, uint16_t length,
                                    bool udp, void *_Nullable userdata)
{
    if (length == 0 || length > MAX_CRYPTO_PACKET_SIZE) {
        return -1;
    }

    switch (packet[0]) {
        case NET_PACKET_COOKIE_RESPONSE:
            return handle_packet_cookie_response(c, crypt_connection_id, packet, length);

        case NET_PACKET_CRYPTO_HS:
        case NET_PACKET_CRYPTO_NOISE_HS:
            return handle_packet_crypto_hs(c, crypt_connection_id, packet, length, userdata);

        case NET_PACKET_CRYPTO_DATA:
            return handle_packet_crypto_data(c, crypt_connection_id, packet, length, udp, userdata);

        default:
            return -1;
    }
}

/** @brief Set the size of the friend list to numfriends.
 *
 * @retval -1 if mem_vrealloc fails.
 * @retval 0 if it succeeds.
 */
static int realloc_cryptoconnection(Net_Crypto *_Nonnull c, uint32_t num)
{
    if (num == 0) {
        mem_delete(c->mem, c->crypto_connections);
        c->crypto_connections = nullptr;
        return 0;
    }

    Crypto_Connection *newcrypto_connections = (Crypto_Connection *)mem_vrealloc(
            c->mem, c->crypto_connections, num, sizeof(Crypto_Connection));

    if (newcrypto_connections == nullptr) {
        return -1;
    }

    c->crypto_connections = newcrypto_connections;

    return 0;
}

/** @brief Create a new empty crypto connection.
 *
 * @retval -1 on failure.
 * @return connection id on success.
 */
static int create_crypto_connection(Net_Crypto *_Nonnull c)
{
    Noise_Handshake *noise_handshake = nullptr;

    if (c->handshake_mode != CRYPTO_HANDSHAKE_MODE_LEGACY_ONLY) {
        Noise_Handshake *new_noise_handshake = (Noise_Handshake *)mem_alloc(c->mem, sizeof(Noise_Handshake));

        if (new_noise_handshake == nullptr) {
            LOGGER_ERROR(c->log, "failed to alloc noise_handshake");
            return -1;
        }

        noise_handshake = new_noise_handshake;
    }

    int id = -1;

    for (uint32_t i = 0; i < c->crypto_connections_count; ++i) {
        if (c->crypto_connections[i].status == CRYPTO_CONN_FREE) {
            id = i;
            break;
        }
    }

    if (id == -1) {
        if (c->crypto_connections_count >= INT32_MAX
                || realloc_cryptoconnection(c, c->crypto_connections_count + 1) != 0) {
            mem_delete(c->mem, noise_handshake);
            return -1;
        }

        id = c->crypto_connections_count;
        ++c->crypto_connections_count;
        c->crypto_connections[id] = empty_crypto_connection;
    }

    c->crypto_connections[id].noise_handshake = noise_handshake;

    // Memsetting float/double to 0 is non-portable, so we explicitly set them to 0
    c->crypto_connections[id].packet_recv_rate = 0.0;
    c->crypto_connections[id].packet_send_rate = 0.0;
    c->crypto_connections[id].last_packets_left_rem = 0.0;
    c->crypto_connections[id].packet_send_rate_requested = 0.0;
    c->crypto_connections[id].last_packets_left_requested_rem = 0.0;

    // TODO(Green-Sky): This enum is likely unneeded and the same as FREE.
    c->crypto_connections[id].status = CRYPTO_CONN_NO_CONNECTION;

    return id;
}

/** @brief Wipe a crypto connection.
 *
 * @retval -1 on failure.
 * @retval 0 on success.
 */
static int wipe_crypto_connection(Net_Crypto *_Nonnull c, int crypt_connection_id)
{
    if (crypt_connection_id < 0 || (uint32_t)crypt_connection_id >= c->crypto_connections_count) {
        return -1;
    }

    if (c->crypto_connections == nullptr) {
        return -1;
    }

    const Crypto_Conn_State status = c->crypto_connections[crypt_connection_id].status;

    if (status == CRYPTO_CONN_FREE) {
        return -1;
    }

    uint32_t i;

    /* May still be allocated if connection was killed before CRYPTO_CONN_ESTABLISHED. */
    noise_handshake_free(c->mem, &c->crypto_connections[crypt_connection_id].noise_handshake);

    crypto_memzero(&c->crypto_connections[crypt_connection_id], sizeof(Crypto_Connection));

    /* check if we can resize the connections array */
    for (i = c->crypto_connections_count; i != 0; --i) {
        if (c->crypto_connections[i - 1].status != CRYPTO_CONN_FREE) {
            break;
        }
    }

    if (c->crypto_connections_count != i) {
        c->crypto_connections_count = i;
        realloc_cryptoconnection(c, c->crypto_connections_count);
    }

    return 0;
}

/** @brief Get crypto connection id from public key of peer.
 *
 * @retval -1 if there are no connections like we are looking for.
 * @return id if it found it.
 */
static int getcryptconnection_id(const Net_Crypto *_Nonnull c, const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    for (uint32_t i = 0; i < c->crypto_connections_count; ++i) {
        if (!crypt_connection_id_is_valid(c, i)) {
            continue;
        }

        if (pk_equal(public_key, c->crypto_connections[i].peer_id_public_key)) {
            return i;
        }
    }

    return -1;
}

/** @brief Add a source to the crypto connection.
 * This is to be used only when we have received a packet from that source.
 *
 * @retval -1 on failure.
 * @retval 0 if source was a direct UDP connection.
 * @return positive number on success.
 */
static int crypto_connection_add_source(Net_Crypto *_Nonnull c, int crypt_connection_id, const Destination *_Nonnull source)
{
    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    if (source->type == DESTINATION_TYPE_UDP) {
        const IP_Port *ip_port = &source->value.udp;

        if (ip_port->ip.type != IP_TYPE_V4 && ip_port->ip.type != IP_TYPE_V6) {
            return -1;
        }

        if (add_ip_port_connection(c, crypt_connection_id, ip_port) != 0) {
            return -1;
        }

        if (ip_port->ip.type == IP_TYPE_V4) {
            conn->direct_lastrecv_timev4 = mono_time_get(c->mono_time);
        } else {
            conn->direct_lastrecv_timev6 = mono_time_get(c->mono_time);
        }

        return 0;
    }

    if (source->type == DESTINATION_TYPE_TCP_SERVER) {
        if (add_tcp_number_relay_connection(c->tcp_c, conn->connection_number_tcp, source->value.tcp_server) == 0) {
            return 1;
        }
    }

    return -1;
}

/** @brief Set function to be called when someone requests a new connection to us.
 *
 * The set function should return -1 on failure and 0 on success.
 *
 * n_c is only valid for the duration of the function call. A null callback
 * removes the one set.
 */
void new_connection_handler(Net_Crypto *c, new_connection_cb *new_connection_callback, void *object)
{
    c->new_connection_callback = new_connection_callback;
    c->new_connection_callback_object = object;
}

/** @brief Handle a handshake packet by someone who wants to initiate a new connection with us.
 * This calls the callback set by `new_connection_handler()` if the handshake is ok.
 *
 * @retval -1 on failure.
 * @retval 0 on success.
 */
static int handle_new_connection_handshake(Net_Crypto *_Nonnull c, const Destination *_Nonnull source, const uint8_t *_Nonnull packet, uint16_t length,
        void *_Nullable userdata)
{
    uint8_t *cookie = (uint8_t *)mem_balloc(c->mem, COOKIE_LENGTH);
    if (cookie == nullptr) {
        return -1;
    }

    New_Connection n_c = {{DESTINATION_TYPE_UDP}};
    n_c.peer_cookie = cookie;
    n_c.source = *source;
    n_c.peer_cookie_length = COOKIE_LENGTH;

    if (packet[0] == NET_PACKET_CRYPTO_NOISE_HS) {
        if (c->handshake_mode == CRYPTO_HANDSHAKE_MODE_LEGACY_ONLY) {
            mem_delete(c->mem, n_c.peer_cookie);
            return -1;
        }

        if (length < 2 || packet[1] != NOISE_PROTOCOL_VERSION) {
            LOGGER_DEBUG(c->log, "Noise: version mismatch (got 0x%02x, expected 0x%02x)",
                         (unsigned int)(length >= 2 ? packet[1] : 0), (unsigned int)NOISE_PROTOCOL_VERSION);
            mem_delete(c->mem, n_c.peer_cookie);
            return -1;
        }

        Noise_Handshake *noise_hs = (Noise_Handshake *)mem_alloc(c->mem, sizeof(Noise_Handshake));

        if (noise_hs == nullptr) {
            mem_delete(c->mem, n_c.peer_cookie);
            return -1;
        }

        n_c.noise_handshake = noise_hs;

        if (!handle_noise_initiator_handshake(c, n_c.peer_dht_public_key, n_c.peer_cookie, packet, length, noise_hs)) {
            noise_handshake_free(c->mem, &n_c.noise_handshake);
            mem_delete(c->mem, n_c.peer_cookie);
            return -1;
        }

        /* friend_connection looks up the friend by this key. */
        memcpy(n_c.peer_id_public_key, noise_hs->remote_static, CRYPTO_PUBLIC_KEY_SIZE);
    } else if (packet[0] == NET_PACKET_CRYPTO_HS && c->handshake_mode != CRYPTO_HANDSHAKE_MODE_NOISE_ONLY) { /* legacy handshake */
        n_c.noise_handshake = nullptr;
        if (!handle_legacy_handshake(c, n_c.recv_nonce, n_c.peer_ephemeral_public_key, n_c.peer_id_public_key, n_c.peer_dht_public_key,
                                     n_c.peer_cookie, packet, length, nullptr)) {
            mem_delete(c->mem, n_c.peer_cookie);
            return -1;
        }
    } else {
        mem_delete(c->mem, n_c.peer_cookie);
        return -1;
    }

    const int crypt_connection_id = getcryptconnection_id(c, n_c.peer_id_public_key);

    if (crypt_connection_id != -1) {
        Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

        if (conn == nullptr) {
            noise_handshake_free(c->mem, &n_c.noise_handshake);
            mem_delete(c->mem, n_c.peer_cookie);
            return -1;
        }

        if (!pk_equal(n_c.peer_dht_public_key, conn->peer_dht_public_key)) {
            connection_kill(c, crypt_connection_id, userdata);
        } else if (n_c.noise_handshake != nullptr) {
            if (conn->noise_handshake == nullptr || (conn->status != CRYPTO_CONN_COOKIE_REQUESTING && conn->status != CRYPTO_CONN_HANDSHAKE_SENT)) {
                noise_handshake_free(c->mem, &n_c.noise_handshake);
                mem_delete(c->mem, n_c.peer_cookie);
                return -1;
            }
            if (conn->noise_handshake->initiator) {
                const int cmp = noise_simultaneous_open(c, conn->noise_handshake);

                if (cmp == 0) {
                    noise_handshake_free(c->mem, &n_c.noise_handshake);
                    mem_delete(c->mem, n_c.peer_cookie);
                    return -1;
                }

                conn->peer_supports_noise = true;

                if (cmp > 0) {
                    /* The packet is authentic, so its source is the peer's new address. */
                    crypto_connection_add_source(c, crypt_connection_id, source);
                    noise_handshake_free(c->mem, &n_c.noise_handshake);
                    mem_delete(c->mem, n_c.peer_cookie);
                    return 0;
                }
            } else {
                conn->peer_supports_noise = true;
            }

            /* Prepare on n_c.noise_handshake before overwriting conn->noise_handshake. */
            if (prepare_noise_handshake(c, crypt_connection_id, n_c.peer_cookie, n_c.peer_dht_public_key,
                                        n_c.noise_handshake) != 0) {
                noise_handshake_free(c->mem, &n_c.noise_handshake);
                mem_delete(c->mem, n_c.peer_cookie);
                return -1;
            }

            *conn->noise_handshake = *n_c.noise_handshake;
            crypto_connection_add_source(c, crypt_connection_id, source);
            send_temp_packet(c, crypt_connection_id);

            if (!noise_split_and_cleanup(c->mem, conn)) {
                noise_handshake_free(c->mem, &n_c.noise_handshake);
                mem_delete(c->mem, n_c.peer_cookie);
                return -1;
            }

            conn->status = CRYPTO_CONN_NOT_CONFIRMED;
            noise_handshake_free(c->mem, &n_c.noise_handshake);
            mem_delete(c->mem, n_c.peer_cookie);
            return 0;
        } else { /* legacy handshake */
            if (conn->peer_supports_noise
                    || (conn->status != CRYPTO_CONN_COOKIE_REQUESTING && conn->status != CRYPTO_CONN_HANDSHAKE_SENT)) {
                mem_delete(c->mem, n_c.peer_cookie);
                return -1;
            }

            uint8_t cookie_plain[COOKIE_DATA_LENGTH];
            if (open_cookie(c->mem, c->mono_time, cookie_plain, n_c.peer_cookie, c->cookie_symmetric_key) == 0) {
                mem_delete(c->mem, n_c.peer_cookie);
                return -1;
            }

            conn->noise_handshake_enabled = false;
            crypto_memzero(conn->peer_cookie, COOKIE_LENGTH);
            conn->peer_cookie_set = false;
            noise_handshake_free(c->mem, &conn->noise_handshake);

            /* Handshake packets can come in quick succession, so only make keys once. */
            if (!conn->legacy_ephemeral_keys_set) {
                crypto_new_keypair(c->rng, conn->ephemeral_public_key, conn->ephemeral_secret_key);
                random_nonce(c->rng, conn->send_nonce);
                conn->legacy_ephemeral_keys_set = true;
                LOGGER_DEBUG(c->log, "switch to legacy handshake");
            }

            memcpy(conn->recv_nonce, n_c.recv_nonce, CRYPTO_NONCE_SIZE);
            memcpy(conn->peer_ephemeral_public_key, n_c.peer_ephemeral_public_key, CRYPTO_PUBLIC_KEY_SIZE);
            if (encrypt_precompute(conn->peer_ephemeral_public_key, conn->ephemeral_secret_key, conn->shared_key) != 0) {
                mem_delete(c->mem, n_c.peer_cookie);
                return -1;
            }

            crypto_connection_add_source(c, crypt_connection_id, source);

            if (create_send_handshake(c, crypt_connection_id, n_c.peer_cookie, n_c.peer_dht_public_key) != 0) {
                mem_delete(c->mem, n_c.peer_cookie);
                return -1;
            }

            conn->status = CRYPTO_CONN_NOT_CONFIRMED;
            mem_delete(c->mem, n_c.peer_cookie);
            return 0;
        }
    }

    if (c->new_connection_callback == nullptr) {
        LOGGER_DEBUG(c->log, "no handler for new connections");
        noise_handshake_free(c->mem, &n_c.noise_handshake);
        mem_delete(c->mem, n_c.peer_cookie);
        return -1;
    }

    const int ret = c->new_connection_callback(c->new_connection_callback_object, &n_c);
    noise_handshake_free(c->mem, &n_c.noise_handshake);
    mem_delete(c->mem, n_c.peer_cookie);
    return ret;
}

/** @brief Accept a crypto connection.
 *
 * return -1 on failure.
 * return connection id on success.
 */
int accept_crypto_connection(Net_Crypto *c, const New_Connection *n_c)
{
    if (getcryptconnection_id(c, n_c->peer_id_public_key) != -1) {
        return -1;
    }

    const int crypt_connection_id = create_crypto_connection(c);

    if (crypt_connection_id == -1) {
        LOGGER_ERROR(c->log, "Could not create new crypto connection");
        return -1;
    }

    Crypto_Connection *conn = &c->crypto_connections[crypt_connection_id];

    if (n_c->peer_cookie_length != COOKIE_LENGTH) {
        wipe_crypto_connection(c, crypt_connection_id);
        return -1;
    }

    const int connection_number_tcp = new_tcp_connection_to(c->tcp_c, n_c->peer_dht_public_key, crypt_connection_id);

    if (connection_number_tcp == -1) {
        wipe_crypto_connection(c, crypt_connection_id);
        return -1;
    }

    conn->connection_number_tcp = connection_number_tcp;

    if (n_c->noise_handshake != nullptr) {
        if (!n_c->noise_handshake->initiator && conn->noise_handshake != nullptr) {
            conn->noise_handshake_enabled = true;
            conn->peer_supports_noise = true;
            *conn->noise_handshake = *n_c->noise_handshake;
            memcpy(conn->peer_id_public_key, n_c->peer_id_public_key, CRYPTO_PUBLIC_KEY_SIZE);

            /* Must set status before create_send_handshake, which calls
             * get_crypto_connection and rejects NO_CONNECTION slots. */
            conn->status = CRYPTO_CONN_NOT_CONFIRMED;

            if (create_send_handshake(c, crypt_connection_id, n_c->peer_cookie, n_c->peer_dht_public_key) != 0
                    || !noise_split_and_cleanup(c->mem, conn)) {
                kill_tcp_connection_to(c->tcp_c, conn->connection_number_tcp);
                wipe_crypto_connection(c, crypt_connection_id);
                return -1;
            }
        } else {
            kill_tcp_connection_to(c->tcp_c, conn->connection_number_tcp);
            wipe_crypto_connection(c, crypt_connection_id);
            return -1;
        }

    } else if (c->handshake_mode != CRYPTO_HANDSHAKE_MODE_NOISE_ONLY) { /* legacy handshake */
        /* Legacy doesn't use it, and keeping it would block the peer's next legacy handshake. */
        noise_handshake_free(c->mem, &conn->noise_handshake);

        memcpy(conn->peer_id_public_key, n_c->peer_id_public_key, CRYPTO_PUBLIC_KEY_SIZE);
        memcpy(conn->recv_nonce, n_c->recv_nonce, CRYPTO_NONCE_SIZE);
        memcpy(conn->peer_ephemeral_public_key, n_c->peer_ephemeral_public_key, CRYPTO_PUBLIC_KEY_SIZE);
        random_nonce(c->rng, conn->send_nonce);
        crypto_new_keypair(c->rng, conn->ephemeral_public_key, conn->ephemeral_secret_key);
        if (encrypt_precompute(conn->peer_ephemeral_public_key, conn->ephemeral_secret_key, conn->shared_key) != 0) {
            kill_tcp_connection_to(c->tcp_c, conn->connection_number_tcp);
            wipe_crypto_connection(c, crypt_connection_id);
            return -1;
        }
        conn->status = CRYPTO_CONN_NOT_CONFIRMED;

        if (create_send_handshake(c, crypt_connection_id, n_c->peer_cookie, n_c->peer_dht_public_key) != 0) {
            kill_tcp_connection_to(c->tcp_c, conn->connection_number_tcp);
            wipe_crypto_connection(c, crypt_connection_id);
            return -1;
        }
    } else {
        kill_tcp_connection_to(c->tcp_c, conn->connection_number_tcp);
        wipe_crypto_connection(c, crypt_connection_id);
        return -1;
    }

    memcpy(conn->peer_dht_public_key, n_c->peer_dht_public_key, CRYPTO_PUBLIC_KEY_SIZE);
    conn->packet_send_rate = CRYPTO_PACKET_MIN_RATE;
    conn->packet_send_rate_requested = CRYPTO_PACKET_MIN_RATE;
    conn->packets_left = CRYPTO_MIN_QUEUE_LENGTH;
    reset_rtt(conn);
    crypto_connection_add_source(c, crypt_connection_id, &n_c->source);

    return crypt_connection_id;
}

/** @brief Create a crypto connection.
 * If one to that real public key already exists, return it.
 *
 * return -1 on failure.
 * return connection id on success.
 */
int new_crypto_connection(Net_Crypto *c, const uint8_t real_public_key[CRYPTO_PUBLIC_KEY_SIZE], const uint8_t dht_public_key[CRYPTO_PUBLIC_KEY_SIZE])
{
    int crypt_connection_id = getcryptconnection_id(c, real_public_key);

    if (crypt_connection_id != -1) {
        return crypt_connection_id;
    }

    crypt_connection_id = create_crypto_connection(c);

    if (crypt_connection_id == -1) {
        return -1;
    }

    Crypto_Connection *conn = &c->crypto_connections[crypt_connection_id];

    const int connection_number_tcp = new_tcp_connection_to(c->tcp_c, dht_public_key, crypt_connection_id);

    if (connection_number_tcp == -1) {
        wipe_crypto_connection(c, crypt_connection_id);
        return -1;
    }

    conn->connection_number_tcp = connection_number_tcp;
    memcpy(conn->peer_id_public_key, real_public_key, CRYPTO_PUBLIC_KEY_SIZE);
    /* Noise nonces count from 0. Legacy uses a random one, set below. */
    memset(conn->send_nonce, 0, CRYPTO_NONCE_SIZE);
    memset(conn->recv_nonce, 0, CRYPTO_NONCE_SIZE);

    conn->status = CRYPTO_CONN_COOKIE_REQUESTING;
    conn->packet_send_rate = CRYPTO_PACKET_MIN_RATE;
    conn->packet_send_rate_requested = CRYPTO_PACKET_MIN_RATE;
    conn->packets_left = CRYPTO_MIN_QUEUE_LENGTH;
    reset_rtt(conn);
    memcpy(conn->peer_dht_public_key, dht_public_key, CRYPTO_PUBLIC_KEY_SIZE);

    if (conn->noise_handshake == nullptr) {
        conn->noise_handshake_enabled = false;
        crypto_new_keypair(c->rng, conn->ephemeral_public_key, conn->ephemeral_secret_key);
        random_nonce(c->rng, conn->send_nonce);
        conn->legacy_ephemeral_keys_set = true;
    } else {
        conn->noise_handshake_enabled = true;

        /* Only the role and the peer's key for now. The handshake starts over with
         * the cookie in its prologue when the cookie response arrives. */
        if (noise_handshake_init(conn->noise_handshake, c->self_id_public_key, real_public_key, true, nullptr, 0) != 0) {
            kill_tcp_connection_to(c->tcp_c, conn->connection_number_tcp);
            wipe_crypto_connection(c, crypt_connection_id);
            return -1;
        }
    }

    conn->cookie_request_number = random_u64(c->rng);
    uint8_t cookie_request[COOKIE_REQUEST_LENGTH];

    if (create_cookie_request(c, cookie_request, conn->peer_dht_public_key, conn->cookie_request_number,
                              conn->shared_key) != sizeof(cookie_request)
            || new_temp_packet(c, crypt_connection_id, cookie_request, sizeof(cookie_request)) != 0) {
        kill_tcp_connection_to(c->tcp_c, conn->connection_number_tcp);
        wipe_crypto_connection(c, crypt_connection_id);
        return -1;
    }

    return crypt_connection_id;
}

/** @brief Set the direct ip of the crypto connection.
 *
 * Connected is 0 if we are not sure we are connected to that person, 1 if we are sure.
 *
 * return -1 on failure.
 * return 0 on success.
 */
int set_direct_ip_port(Net_Crypto *c, int crypt_connection_id, const IP_Port *ip_port, bool connected)
{
    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    if (add_ip_port_connection(c, crypt_connection_id, ip_port) != 0) {
        return -1;
    }

    const uint64_t direct_lastrecv_time = connected ? mono_time_get(c->mono_time) : 0;

    if (ip_port->ip.type == IP_TYPE_V4) {
        conn->direct_lastrecv_timev4 = direct_lastrecv_time;
    } else {
        conn->direct_lastrecv_timev6 = direct_lastrecv_time;
    }

    return 0;
}

static int tcp_data_callback(void *_Nonnull object, int crypt_connection_id, const uint8_t *_Nonnull packet, uint16_t length,
                             void *_Nullable userdata)
{
    Net_Crypto *c = (Net_Crypto *)object;
    if (length == 0 || length > MAX_CRYPTO_PACKET_SIZE) {
        return -1;
    }

    const Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    if (packet[0] == NET_PACKET_COOKIE_REQUEST) {
        return tcp_handle_cookie_request(c, conn->connection_number_tcp, packet, length);
    }

    const int ret = handle_packet_connection(c, crypt_connection_id, packet, length, false, userdata);

    if (ret != 0) {
        return -1;
    }

    // TODO(irungentoo): detect and kill bad TCP connections.
    return 0;
}

/** @brief Handle a Noise responder's reply arriving over an unassociated TCP relay.
 *
 * Unlike a legacy handshake, a Noise responder reply carries no plaintext
 * cookie and can only be decrypted using an initiating connection's handshake
 * state. Match it against initiating Noise connections for @p public_key.
 *
 * @retval 0 if a connection accepted the reply.
 * @retval -1 otherwise.
 */
static int handle_noise_reply_from_tcp_oob(Net_Crypto *_Nonnull c,
        const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
        TCP_Connections_Number tcp_connections_number,
        const uint8_t *_Nonnull packet, uint16_t length, void *_Nullable userdata)
{
    const Destination source = tcp_connections_number_to_destination(tcp_connections_number);

    for (uint32_t i = 0; i < c->crypto_connections_count; ++i) {
        const Crypto_Connection *conn = get_crypto_connection(c, i);

        if (conn == nullptr || conn->status != CRYPTO_CONN_HANDSHAKE_SENT
                || conn->noise_handshake == nullptr || !conn->noise_handshake->initiator
                || conn->noise_handshake->state != NOISE_HANDSHAKE_STATE_INITIATOR_SENT) {
            continue;
        }

        if (pk_equal(conn->peer_dht_public_key, public_key)
                && handle_packet_connection(c, i, packet, length, false, userdata) == 0) {
            crypto_connection_add_source(c, i, &source);
            return 0;
        }
    }

    return -1;
}

static int tcp_oob_callback(void *_Nonnull object, const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE], TCP_Connections_Number tcp_connections_number,
                            const uint8_t *_Nonnull packet, uint16_t length, void *_Nullable userdata)
{
    Net_Crypto *c = (Net_Crypto *)object;

    if (length == 0 || length > MAX_CRYPTO_PACKET_SIZE) {
        return -1;
    }

    if (packet[0] == NET_PACKET_COOKIE_REQUEST) {
        return tcp_oob_handle_cookie_request(c, tcp_connections_number, public_key, packet, length);
    }

    if (packet[0] == NET_PACKET_CRYPTO_NOISE_HS && length == NOISE_HANDSHAKE_PACKET_LENGTH_RESPONDER) {
        return handle_noise_reply_from_tcp_oob(c, public_key, tcp_connections_number, packet, length, userdata);
    }

    if (packet[0] == NET_PACKET_CRYPTO_HS || packet[0] == NET_PACKET_CRYPTO_NOISE_HS) {
        const Destination source = tcp_connections_number_to_destination(tcp_connections_number);

        if (handle_new_connection_handshake(c, &source, packet, length, userdata) != 0) {
            return -1;
        }

        return 0;
    }

    return -1;
}

/** @brief Add a tcp relay, associating it to a crypt_connection_id.
 *
 * return 0 if it was added.
 * return -1 if it wasn't.
 */
int add_tcp_relay_peer(Net_Crypto *c, int crypt_connection_id, const IP_Port *ip_port, const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE])
{
    const Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    return add_tcp_relay_connection(c->tcp_c, conn->connection_number_tcp, ip_port, public_key);
}

/** @brief Add a tcp relay to the array.
 *
 * return 0 if it was added.
 * return -1 if it wasn't.
 */
int add_tcp_relay(Net_Crypto *c, const IP_Port *ip_port, const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE])
{
    return add_tcp_relay_global(c->tcp_c, ip_port, public_key);
}

/** @brief Put a random TCP connection number for use in send_tcp_onion_request in `number`.
 *
 * TODO(irungentoo): This number is just the index of an array that the elements can
 * change without warning.
 *
 * return true on success.
 * return false on failure.
 */
bool get_random_tcp_con_number(const Net_Crypto *c, TCP_Connections_Number *number)
{
    return get_random_tcp_onion_conn_number(c->tcp_c, number);
}

/** @brief Put IP_Port of a random onion TCP connection in ip_port.
 *
 * return true on success.
 * return false on failure.
 */
bool get_random_tcp_conn_ip_port(const Net_Crypto *c, IP_Port *ip_port)
{
    return tcp_get_random_conn_ip_port(c->tcp_c, ip_port);
}

/** @brief Send an onion packet via the TCP relay corresponding to tcp_connections_number.
 *
 * return 0 on success.
 * return -1 on failure.
 */
int send_tcp_onion_request(Net_Crypto *c, TCP_Connections_Number tcp_connections_number, const uint8_t *data, uint16_t length)
{
    return tcp_send_onion_request(c->tcp_c, tcp_connections_number, data, length);
}

/**
 * Send a forward request to the TCP relay with IP_Port tcp_forwarder,
 * requesting to forward data via a chain of dht nodes starting with dht_node.
 * A chain_length of 0 means that dht_node is the final destination of data.
 *
 * return 0 on success.
 * return -1 on failure.
 */
int send_tcp_forward_request(const Logger *logger, Net_Crypto *c, const IP_Port *tcp_forwarder, const IP_Port *dht_node,
                             const uint8_t *chain_keys, uint16_t chain_length,
                             const uint8_t *data, uint16_t data_length)
{
    return tcp_send_forward_request(logger, c->tcp_c, tcp_forwarder, dht_node,
                                    chain_keys, chain_length, data, data_length);
}

/** @brief Copy a maximum of num random TCP relays we are connected to to tcp_relays.
 *
 * NOTE that the copied relays have `TRANSPORT_TCP` as their transport.
 *
 * return number of relays copied to tcp_relays on success.
 * return 0 on failure.
 */
unsigned int copy_connected_tcp_relays(const Net_Crypto *c, Node_format *tcp_relays, uint16_t num)
{
    if (num == 0) {
        return 0;
    }

    return tcp_copy_connected_relays(c->tcp_c, tcp_relays, num);
}

uint32_t copy_connected_tcp_relays_index(const Net_Crypto *c, Node_format *tcp_relays, uint16_t num, uint32_t idx)
{
    if (num == 0) {
        return 0;
    }

    return tcp_copy_connected_relays_index(c->tcp_c, tcp_relays, num, idx);
}

static void do_tcp(Net_Crypto *_Nonnull c, void *_Nullable userdata)
{
    do_tcp_connections(c->log, c->tcp_c, userdata);

    for (uint32_t i = 0; i < c->crypto_connections_count; ++i) {
        const Crypto_Connection *conn = get_crypto_connection(c, i);

        if (conn == nullptr) {
            continue;
        }

        if (conn->status != CRYPTO_CONN_ESTABLISHED) {
            continue;
        }

        bool direct_connected = false;

        if (!crypto_connection_status(c, i, &direct_connected, nullptr)) {
            continue;
        }

        set_tcp_connection_to_status(c->tcp_c, conn->connection_number_tcp, !direct_connected);
    }
}

/** @brief Set function to be called when connection with crypt_connection_id goes connects/disconnects.
 *
 * The set function should return -1 on failure and 0 on success.
 * Note that if this function is set, the connection will clear itself on disconnect.
 * Object and id will be passed to this function untouched.
 * status is 1 if the connection is going online, 0 if it is going offline.
 *
 * return -1 on failure.
 * return 0 on success.
 */
int connection_status_handler(const Net_Crypto *c, int crypt_connection_id,
                              connection_status_cb *connection_status_callback, void *object, int id)
{
    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    conn->connection_status_callback = connection_status_callback;
    conn->connection_status_callback_object = object;
    conn->connection_status_callback_id = id;
    return 0;
}

/** @brief Set function to be called when connection with crypt_connection_id receives a lossless data packet of length.
 *
 * The set function should return -1 on failure and 0 on success.
 * Object and id will be passed to this function untouched.
 *
 * return -1 on failure.
 * return 0 on success.
 */
int connection_data_handler(const Net_Crypto *c, int crypt_connection_id,
                            connection_data_cb *connection_data_callback, void *object, int id)
{
    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    conn->connection_data_callback = connection_data_callback;
    conn->connection_data_callback_object = object;
    conn->connection_data_callback_id = id;
    return 0;
}

/** @brief Set function to be called when connection with crypt_connection_id receives a lossy data packet of length.
 *
 * The set function should return -1 on failure and 0 on success.
 * Object and id will be passed to this function untouched.
 *
 * return -1 on failure.
 * return 0 on success.
 */
int connection_lossy_data_handler(const Net_Crypto *c, int crypt_connection_id,
                                  connection_lossy_data_cb *connection_lossy_data_callback,
                                  void *object, int id)
{
    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    conn->connection_lossy_data_callback = connection_lossy_data_callback;
    conn->connection_lossy_data_callback_object = object;
    conn->connection_lossy_data_callback_id = id;
    return 0;
}

/** @brief Set the function for this friend that will be callbacked with object and number if
 * the friend sends us a different dht public key than we have associated to him.
 *
 * If this function is called, the connection should be recreated with the new public key.
 *
 * object and number will be passed as argument to this function.
 *
 * return -1 on failure.
 * return 0 on success.
 */
int nc_dht_pk_callback(const Net_Crypto *c, int crypt_connection_id, dht_pk_cb *function, void *object, int32_t number)
{
    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    conn->dht_pk_callback = function;
    conn->dht_pk_callback_object = object;
    conn->dht_pk_callback_number = number;
    return 0;
}

/** @brief Get the crypto connection id from the ip_port.
 *
 * return -1 on failure.
 * return connection id on success.
 */
static int crypto_id_ip_port(const Net_Crypto *_Nonnull c, const IP_Port *_Nonnull ip_port)
{
    return bs_list_find(&c->ip_port_list, ip_port);
}

#define CRYPTO_MIN_PACKET_SIZE (1 + sizeof(uint16_t) + CRYPTO_MAC_SIZE)

/** @brief Handle a Noise responder's reply from a port we don't know yet.
 *
 * A NAT can give the responder a new port before it replies. Unlike a legacy
 * handshake, the reply has nothing we can read without the handshake keys, so
 * it's tried on our Noise handshakes with the same IP. Anyone who can send
 * from that IP could already make us try it from the port we know.
 *
 * @retval 0 if one of them took it, and the port is now the peer's.
 * @retval -1 otherwise.
 */
static int handle_noise_reply_from_new_port(Net_Crypto *_Nonnull c, const IP_Port *_Nonnull source,
        const uint8_t *_Nonnull packet, uint16_t length, void *_Nullable userdata)
{
    for (uint32_t i = 0; i < c->crypto_connections_count; ++i) {
        const Crypto_Connection *conn = get_crypto_connection(c, i);

        if (conn == nullptr || conn->status != CRYPTO_CONN_HANDSHAKE_SENT
                || conn->noise_handshake == nullptr || !conn->noise_handshake->initiator
                || conn->noise_handshake->state != NOISE_HANDSHAKE_STATE_INITIATOR_SENT) {
            continue;
        }

        const IP_Port *known = source->ip.type == IP_TYPE_V4 ? &conn->ip_portv4 : &conn->ip_portv6;

        if (ip_equal(&known->ip, &source->ip)
                && handle_packet_connection(c, i, packet, length, true, userdata) == 0) {
            const Destination dest = destination_udp(source);
            return crypto_connection_add_source(c, i, &dest);
        }
    }

    return -1;
}

/** @brief Handle raw UDP packets coming directly from the socket.
 *
 * Handles:
 * Cookie response packets.
 * Crypto handshake packets.
 * Crypto data packets.
 *
 */
static int udp_handle_packet(void *_Nonnull object, const IP_Port *_Nonnull source, const uint8_t *_Nonnull packet, uint16_t length,
                             void *_Nullable userdata)
{
    Net_Crypto *c = (Net_Crypto *)object;
    if (length <= CRYPTO_MIN_PACKET_SIZE || length > MAX_CRYPTO_PACKET_SIZE) {
        return 1;
    }

    const int crypt_connection_id = crypto_id_ip_port(c, source);

    if (crypt_connection_id == -1) {
        if (packet[0] == NET_PACKET_CRYPTO_NOISE_HS && length == NOISE_HANDSHAKE_PACKET_LENGTH_RESPONDER) {
            return handle_noise_reply_from_new_port(c, source, packet, length, userdata) == 0 ? 0 : 1;
        }

        if (packet[0] != NET_PACKET_CRYPTO_HS && packet[0] != NET_PACKET_CRYPTO_NOISE_HS) {
            return 1;
        }

        const Destination dest = destination_udp(source);

        if (handle_new_connection_handshake(c, &dest, packet, length, userdata) != 0) {
            return 1;
        }

        return 0;
    }

    if (handle_packet_connection(c, crypt_connection_id, packet, length, true, userdata) != 0) {
        return 1;
    }

    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    if (source->ip.type == IP_TYPE_V4) {
        conn->direct_lastrecv_timev4 = mono_time_get(c->mono_time);
    } else {
        conn->direct_lastrecv_timev6 = mono_time_get(c->mono_time);
    }

    return 0;
}

/** @brief The dT for the average packet receiving rate calculations.
 * Also used as the
 */
#define PACKET_COUNTER_AVERAGE_INTERVAL 50

/** @brief Ratio of recv queue size / recv packet rate (in seconds) times
 * the number of ms between request packets to send at that ratio
 */
#define REQUEST_PACKETS_COMPARE_CONSTANT (0.125 * 100.0)

/** @brief Timeout for increasing speed after congestion event (in ms). */
#define CONGESTION_EVENT_TIMEOUT 1000

/**
 * How many seconds our packets may wait in routers. If they wait for longer, we
 * send more slowly.
 */
#define MAX_SEND_QUEUE_TIME 0.4

/**
 * The same during calls. Sound and video can't wait behind a file, no matter
 * which friend gets it.
 */
#define MAX_SEND_QUEUE_TIME_CALL 0.1

/** Send at least this many packets before we slow down during calls. */
#define MIN_QUEUE_LENGTH_CALL 8

/** How long we think that we're still in a call without sending anything (in ms). */
#define CALL_TIMEOUT 1000

static double max_double(double a, double b)
{
    return a > b ? a : b;
}

static double min_double(double a, double b)
{
    return a < b ? a : b;
}

/** @brief Return how many packets per second the peer receives.
 *
 * We can't use the number of packets we sent. When many of them get lost, we'd
 * send even more.
 */
static double update_packets_confirmed_rate(Crypto_Connection *_Nonnull conn, uint64_t temp_time)
{
    const uint32_t next = conn->last_packets_confirmed_index;
    double rate = 0.0;

    // Start with the oldest number and use the newest one that is old enough. If the client rarely
    // calls us, that's the last one.
    for (uint32_t i = 0; i < CONGESTION_QUEUE_ARRAY_SIZE; ++i) {
        const uint32_t index = (next + i) % CONGESTION_QUEUE_ARRAY_SIZE;
        const uint64_t last_time = conn->last_packets_confirmed_time[index];

        if (last_time != 0 && last_time + CONGESTION_QUEUE_ARRAY_SIZE * PACKET_COUNTER_AVERAGE_INTERVAL <= temp_time) {
            const uint32_t num_packets = conn->packets_confirmed - conn->last_packets_confirmed[index];
            rate = 1000.0 * (double)num_packets / (double)(temp_time - last_time);
        }
    }

    conn->last_packets_confirmed[next] = conn->packets_confirmed;
    conn->last_packets_confirmed_time[next] = temp_time;
    conn->last_packets_confirmed_index = (next + 1) % CONGESTION_QUEUE_ARRAY_SIZE;

    return rate;
}

/** @brief Calculate how many packets per second we should send.
 *
 * We always try a bit more than the peer receives. This way we find out if the
 * network can take more.
 */
static void update_packet_send_rate(Crypto_Connection *_Nonnull conn, double packets_confirmed_rate, bool in_call, uint64_t temp_time)
{
    const double min_speed = max_double(packets_confirmed_rate, CRYPTO_PACKET_MIN_RATE);

    // Before letting an older minimum RTT expire, briefly drain the router queue so a standing
    // queue doesn't get mistaken for a longer path.
    if (conn->rtt_probe_end == 0
            && conn->rtt_window_start != 0
            && temp_time + RTT_PROBE_DURATION_MS >= conn->rtt_window_start + MIN_RTT_WINDOW_MS
            && conn->rtt_time_curr > conn->rtt_time_prev + RTT_PROBE_MARGIN_MS) {
        const uint64_t probe_ms = min_u64(max_u64(RTT_PROBE_DURATION_MS, conn->average_rtt_time), RTT_PROBE_MAX_DURATION_MS);
        conn->rtt_probe_end = temp_time + probe_ms;
    }

    if (conn->rtt_probe_end != 0 && temp_time < conn->rtt_probe_end) {
        conn->packet_send_rate = CRYPTO_PACKET_MIN_RATE;
        conn->packet_send_rate_requested = max_double(min_speed * 1.2, conn->packet_send_rate);
        return;
    }

    // Packets waiting to be retransmitted are not currently in flight in a router.
    const uint32_t packets_in_flight = conn->packets_unconfirmed > conn->packets_queued_retransmit
                                       ? conn->packets_unconfirmed - conn->packets_queued_retransmit
                                       : 0;
    const double queue_time = (double)packets_in_flight / min_speed;
    const double rtt = (double)conn->rtt_time / 1000.0;
    const double max_extra_queue = in_call ? MAX_SEND_QUEUE_TIME_CALL : MAX_SEND_QUEUE_TIME;
    const double max_queue_time = rtt + max_extra_queue;
    const double measured_queue_time = conn->average_rtt_time > conn->rtt_time
                                       ? (double)(conn->average_rtt_time - conn->rtt_time) / 1000.0
                                       : 0.0;

    // During calls, the delay budget (100 ms) is smaller than ACK batching and loss-recovery
    // jitter, so use measured RTT inflation to detect router queuing rather than unconfirmed
    // count alone, while keeping the larger unconfirmed-packet cap for shallow-buffer drops.
    const bool inflight_too_big = packets_in_flight > CRYPTO_MIN_QUEUE_LENGTH
                                  && queue_time > rtt + MAX_SEND_QUEUE_TIME;
    const bool delay_too_big = conn->average_rtt_time > 0
                               && packets_in_flight > (in_call ? MIN_QUEUE_LENGTH_CALL : CRYPTO_MIN_QUEUE_LENGTH)
                               && measured_queue_time > max_extra_queue;
    const bool queue_too_big = inflight_too_big || delay_too_big;
    const bool congestion = conn->last_congestion_event != 0
                            && conn->last_congestion_event + CONGESTION_EVENT_TIMEOUT >= temp_time;

    if (queue_too_big || congestion) {
        conn->send_rate_unknown = false;
    } else if (packets_confirmed_rate <= CRYPTO_PACKET_MIN_RATE) {
        // We didn't have much to send lately.
        conn->send_rate_unknown = true;
    }

    double queue_scale = 1.0;

    if (inflight_too_big) {
        queue_scale = min_double(queue_scale, (rtt + MAX_SEND_QUEUE_TIME) / queue_time);
    }

    if (delay_too_big) {
        queue_scale = min_double(queue_scale, max_queue_time / ((double)conn->average_rtt_time / 1000.0));
    }

    if (queue_too_big && congestion) {
        conn->packet_send_rate = min_speed * min_double(queue_scale, 0.7);
    } else if (queue_too_big) {
        conn->packet_send_rate = min_speed * queue_scale;
    } else if (congestion) {
        // Leave some room for others on the same line.
        conn->packet_send_rate = min_speed * 0.7;
    } else if (conn->send_rate_unknown) {
        conn->packet_send_rate = min_speed * 1.5;
    } else {
        conn->packet_send_rate = min_speed * 1.2;
    }

    conn->packet_send_rate = max_double(conn->packet_send_rate, CRYPTO_PACKET_MIN_RATE);
    conn->packet_send_rate_requested = max_double(min_speed * 1.2, conn->packet_send_rate);
}

static void send_crypto_packets(Net_Crypto *_Nonnull c)
{
    const uint64_t temp_time = current_time_monotonic(c->mono_time);
    double total_send_rate = 0;
    uint32_t peak_request_packet_interval = UINT32_MAX;

    for (uint32_t i = 0; i < c->crypto_connections_count; ++i) {
        Crypto_Connection *conn = get_crypto_connection(c, i);

        if (conn == nullptr) {
            continue;
        }

        if ((CRYPTO_SEND_PACKET_INTERVAL + conn->temp_packet_sent_time) < temp_time) {
            const bool probe_legacy = c->handshake_mode == CRYPTO_HANDSHAKE_MODE_NOISE_BOTH
                                      && !conn->peer_supports_noise
                                      && conn->status == CRYPTO_CONN_HANDSHAKE_SENT
                                      && conn->noise_handshake_enabled
                                      && conn->noise_handshake != nullptr
                                      && conn->noise_handshake->initiator
                                      && conn->peer_cookie_set
                                      && conn->temp_packet_num_sent >= MAX_NUM_SENDPACKET_TRIES / 2;
            send_temp_packet(c, i);

            if (probe_legacy) {
                send_legacy_handshake_fallback(c, i);
            }
        }

        if ((conn->status == CRYPTO_CONN_NOT_CONFIRMED || conn->status == CRYPTO_CONN_ESTABLISHED)
                && (CRYPTO_SEND_PACKET_INTERVAL + conn->last_request_packet_sent) < temp_time) {
            if (send_request_packet(c, i) == 0) {
                conn->last_request_packet_sent = temp_time;
            }
        }

        if (conn->status == CRYPTO_CONN_ESTABLISHED) {
            if (conn->packet_recv_rate > CRYPTO_PACKET_MIN_RATE) {
                double request_packet_interval = REQUEST_PACKETS_COMPARE_CONSTANT / ((num_packets_array(
                                                     &conn->recv_array) + 1.0) / (conn->packet_recv_rate + 1.0));

                const double request_packet_interval2 = ((CRYPTO_PACKET_MIN_RATE / conn->packet_recv_rate) *
                                                        (double)CRYPTO_SEND_PACKET_INTERVAL) + (double)PACKET_COUNTER_AVERAGE_INTERVAL;

                if (request_packet_interval2 < request_packet_interval) {
                    request_packet_interval = request_packet_interval2;
                }

                if (request_packet_interval < PACKET_COUNTER_AVERAGE_INTERVAL) {
                    request_packet_interval = PACKET_COUNTER_AVERAGE_INTERVAL;
                }

                if (request_packet_interval > CRYPTO_SEND_PACKET_INTERVAL) {
                    request_packet_interval = CRYPTO_SEND_PACKET_INTERVAL;
                }

                if (temp_time - conn->last_request_packet_sent > (uint64_t)request_packet_interval) {
                    if (send_request_packet(c, i) == 0) {
                        conn->last_request_packet_sent = temp_time;
                    }
                }

                if (request_packet_interval < peak_request_packet_interval) {
                    peak_request_packet_interval = request_packet_interval;
                }
            }

            if ((PACKET_COUNTER_AVERAGE_INTERVAL + conn->packet_counter_set) < temp_time) {
                const double dt = (double)(temp_time - conn->packet_counter_set);

                conn->packet_recv_rate = (double)conn->packet_counter / (dt / 1000.0);
                conn->packet_counter = 0;
                conn->packet_counter_set = temp_time;

                const double packets_confirmed_rate = update_packets_confirmed_rate(conn, temp_time);

                bool direct_connected = false;
                /* return value can be ignored since the `if` above ensures the connection is established */
                crypto_connection_status(c, i, &direct_connected, nullptr);

                if (direct_connected != conn->was_direct) {
                    conn->was_direct = direct_connected;
                    reset_rtt(conn);
                }

                /* When switching from TCP to UDP, don't change the packet send rate for CONGESTION_EVENT_TIMEOUT ms. */
                if (!(direct_connected && conn->last_tcp_sent + CONGESTION_EVENT_TIMEOUT > temp_time)) {
                    const bool in_call = c->last_lossy_sent != 0 && c->last_lossy_sent + CALL_TIMEOUT > temp_time;
                    update_packet_send_rate(conn, packets_confirmed_rate, in_call, temp_time);
                }
            }

            if (conn->last_packets_left_set == 0 || conn->last_packets_left_requested_set == 0) {
                conn->last_packets_left_requested_set = temp_time;
                conn->last_packets_left_set = temp_time;
                conn->packets_left_requested = CRYPTO_MIN_QUEUE_LENGTH;
                conn->packets_left = CRYPTO_MIN_QUEUE_LENGTH;
            } else {
                if (((uint64_t)((1000.0 / conn->packet_send_rate) + 0.5) + conn->last_packets_left_set) <= temp_time) {
                    double n_packets = conn->packet_send_rate * (((double)(temp_time - conn->last_packets_left_set)) / 1000.0);
                    n_packets += conn->last_packets_left_rem;

                    const uint32_t num_packets = n_packets;
                    const double rem = n_packets - (double)num_packets;

                    if (conn->packets_left > num_packets * 4 + CRYPTO_MIN_QUEUE_LENGTH) {
                        conn->packets_left = num_packets * 4 + CRYPTO_MIN_QUEUE_LENGTH;
                    } else {
                        conn->packets_left += num_packets;
                    }

                    conn->last_packets_left_set = temp_time;
                    conn->last_packets_left_rem = rem;
                }

                if (((uint64_t)((1000.0 / conn->packet_send_rate_requested) + 0.5) + conn->last_packets_left_requested_set) <=
                        temp_time) {
                    double n_packets = conn->packet_send_rate_requested * (((double)(temp_time - conn->last_packets_left_requested_set)) /
                                       1000.0);
                    n_packets += conn->last_packets_left_requested_rem;

                    const uint32_t num_packets = n_packets;
                    const double rem = n_packets - (double)num_packets;
                    conn->packets_left_requested = num_packets;

                    conn->last_packets_left_requested_set = temp_time;
                    conn->last_packets_left_requested_rem = rem;
                }

                if (conn->packets_left > conn->packets_left_requested) {
                    conn->packets_left_requested = conn->packets_left;
                }
            }

            uint32_t resent;

            if (send_requested_packets(c, i, conn->packets_left_requested, &resent) && resent > 0) {
                conn->packets_left_requested -= resent;

                if (resent < conn->packets_left) {
                    conn->packets_left -= resent;
                } else {
                    conn->last_congestion_event = temp_time;
                    conn->packets_left = 0;
                }
            }

            if (conn->packet_send_rate > CRYPTO_PACKET_MIN_RATE * 1.5) {
                total_send_rate += conn->packet_send_rate;
            }
        }
    }

    c->current_sleep_time = UINT32_MAX;
    uint32_t sleep_time = peak_request_packet_interval;

    if (c->current_sleep_time > sleep_time) {
        c->current_sleep_time = sleep_time;
    }

    if (total_send_rate > CRYPTO_PACKET_MIN_RATE) {
        sleep_time = 1000.0 / total_send_rate;

        if (c->current_sleep_time > sleep_time) {
            c->current_sleep_time = sleep_time + 1;
        }
    }

    sleep_time = CRYPTO_SEND_PACKET_INTERVAL;

    if (c->current_sleep_time > sleep_time) {
        c->current_sleep_time = sleep_time;
    }
}

/**
 * @retval 1 if max speed was reached for this connection (no more data can be physically through the pipe).
 * @retval 0 if it wasn't reached.
 */
bool max_speed_reached(const Net_Crypto *c, int crypt_connection_id)
{
    return reset_max_speed_reached(c, crypt_connection_id) != 0;
}

/**
 * @return the number of packet slots left in the sendbuffer.
 * @retval 0 if failure.
 */
uint32_t crypto_num_free_sendqueue_slots(const Net_Crypto *c, int crypt_connection_id)
{
    const Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return 0;
    }

    const uint32_t max_packets = CRYPTO_PACKET_BUFFER_SIZE - num_packets_array(&conn->send_array);

    if (conn->packets_left < max_packets) {
        return conn->packets_left;
    }

    return max_packets;
}

/** @brief Sends a lossless cryptopacket.
 *
 * return -1 if data could not be put in packet queue.
 * return positive packet number if data was put into the queue.
 *
 * The first byte of data must be in the PACKET_ID_RANGE_LOSSLESS.
 *
 * congestion_control: should congestion control apply to this packet?
 */
int64_t write_cryptpacket(const Net_Crypto *c, int crypt_connection_id, const uint8_t *data, uint16_t length,
                          bool congestion_control)
{
    if (length == 0) {
        // We need at least a packet id.
        LOGGER_ERROR(c->log, "rejecting empty packet for crypto connection %d", crypt_connection_id);
        return -1;
    }

    if (data[0] < PACKET_ID_RANGE_LOSSLESS_START || data[0] > PACKET_ID_RANGE_LOSSLESS_END) {
        LOGGER_ERROR(c->log, "rejecting lossless packet with out-of-range id %d", data[0]);
        return -1;
    }

    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        LOGGER_WARNING(c->log, "invalid crypt connection id %d", crypt_connection_id);
        return -1;
    }

    if (conn->status != CRYPTO_CONN_ESTABLISHED) {
        LOGGER_WARNING(c->log, "attempted to send packet to non-established connection %d", crypt_connection_id);
        return -1;
    }

    if (congestion_control && conn->packets_left == 0) {
        LOGGER_ERROR(c->log, "congestion control: rejecting packet of length %d on crypt connection %d", length,
                     crypt_connection_id);
        return -1;
    }

    const int64_t ret = send_lossless_packet(c, crypt_connection_id, data, length, congestion_control);

    if (ret == -1) {
        return -1;
    }

    if (congestion_control) {
        --conn->packets_left;
        --conn->packets_left_requested;
    }

    return ret;
}

/** @brief Check if packet_number was received by the other side.
 *
 * packet_number must be a valid packet number of a packet sent on this connection.
 *
 * return -1 on failure.
 * return 0 on success.
 *
 * Note: The condition `buffer_end - buffer_start < packet_number - buffer_start` is
 * a trick which handles situations `buffer_end >= buffer_start` and
 * `buffer_end < buffer_start` (when buffer_end overflowed) both correctly.
 *
 * It CANNOT be simplified to `packet_number < buffer_start`, as it will fail
 * when `buffer_end < buffer_start`.
 */
int cryptpacket_received(const Net_Crypto *c, int crypt_connection_id, uint32_t packet_number)
{
    const Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    const uint32_t num = num_packets_array(&conn->send_array);
    const uint32_t num1 = packet_number - conn->send_array.buffer_start;

    if (num >= num1) {
        return -1;
    }

    return 0;
}

/** @brief Sends a lossy cryptopacket.
 *
 * return -1 on failure.
 * return 0 on success.
 *
 * The first byte of data must be in the PACKET_ID_RANGE_LOSSY.
 */
int send_lossy_cryptpacket(Net_Crypto *c, int crypt_connection_id, const uint8_t *data, uint16_t length)
{
    if (length == 0 || length > MAX_CRYPTO_DATA_SIZE) {
        return -1;
    }

    if (data[0] < PACKET_ID_RANGE_LOSSY_START || data[0] > PACKET_ID_RANGE_LOSSY_END) {
        return -1;
    }

    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr || conn->status != CRYPTO_CONN_ESTABLISHED) {
        return -1;
    }

    const uint32_t buffer_start = conn->recv_array.buffer_start;
    const uint32_t buffer_end = conn->send_array.buffer_end;
    const int ret = send_data_packet_helper(c, crypt_connection_id, buffer_start, buffer_end, data, length);
    c->last_lossy_sent = current_time_monotonic(c->mono_time);

    return ret;
}

/** @brief Kill a crypto connection.
 *
 * return -1 on failure.
 * return 0 on success.
 */
int crypto_kill(Net_Crypto *c, int crypt_connection_id)
{
    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    int ret = -1;

    if (conn != nullptr) {
        if (conn->status == CRYPTO_CONN_ESTABLISHED) {
            send_kill_packet(c, crypt_connection_id);
        }

        kill_tcp_connection_to(c->tcp_c, conn->connection_number_tcp);

        bs_list_remove(&c->ip_port_list, &conn->ip_portv4, crypt_connection_id);
        bs_list_remove(&c->ip_port_list, &conn->ip_portv6, crypt_connection_id);
        clear_temp_packet(c, crypt_connection_id);
        clear_buffer(c->mem, &conn->send_array);
        clear_buffer(c->mem, &conn->recv_array);
        ret = wipe_crypto_connection(c, crypt_connection_id);
    }

    return ret;
}

uint64_t crypto_last_received_time(const Net_Crypto *c, int crypt_connection_id)
{
    const Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    return conn == nullptr ? 0 : conn->last_received_time;
}

uint64_t crypto_last_progress_time(const Net_Crypto *c, int crypt_connection_id)
{
    const Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return 0;
    }

    return num_packets_array(&conn->recv_array) == 0 ? conn->last_received_time : conn->recv_progress_time;
}

bool crypto_connection_status(const Net_Crypto *c, int crypt_connection_id, bool *direct_connected,
                              uint32_t *online_tcp_relays)
{
    const Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return false;
    }

    if (direct_connected != nullptr) {
        *direct_connected = false;

        const uint64_t current_time = mono_time_get(c->mono_time);

        if ((UDP_DIRECT_TIMEOUT + conn->direct_lastrecv_timev4) > current_time ||
                (UDP_DIRECT_TIMEOUT + conn->direct_lastrecv_timev6) > current_time) {
            *direct_connected = true;
        }
    }

    if (online_tcp_relays != nullptr) {
        *online_tcp_relays = tcp_connection_to_online_tcp_relays(c->tcp_c, conn->connection_number_tcp);
    }

    return true;
}

void new_keys(Net_Crypto *c)
{
    crypto_new_keypair(c->rng, c->self_id_public_key, c->self_id_secret_key);
}

/** @brief Save the public and private keys to the keys array.
 * Length must be CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_SECRET_KEY_SIZE.
 *
 * TODO(irungentoo): Save only secret key.
 */
void save_keys(const Net_Crypto *c, uint8_t *keys)
{
    memcpy(keys, c->self_id_public_key, CRYPTO_PUBLIC_KEY_SIZE);
    memcpy(keys + CRYPTO_PUBLIC_KEY_SIZE, c->self_id_secret_key, CRYPTO_SECRET_KEY_SIZE);
}

/** @brief Load the secret key.
 * Length must be CRYPTO_SECRET_KEY_SIZE.
 */
void load_secret_key(Net_Crypto *c, const uint8_t *sk)
{
    memcpy(c->self_id_secret_key, sk, CRYPTO_SECRET_KEY_SIZE);
    crypto_derive_public_key(c->self_id_public_key, c->self_id_secret_key);
}

/** @brief Create new instance of Net_Crypto.
 * Sets all the global connection variables to their default values.
 */
Net_Crypto *new_net_crypto(const Logger *log, const Memory *mem, const Random *rng, const Network *ns,
                           Mono_Time *mono_time, Ev *ev, Networking_Core *net, const Net_Crypto_DHT *dht, const TCP_Proxy_Info *proxy_info, Net_Profile *tcp_np, Crypto_Handshake_Mode handshake_mode)
{
    if (dht == nullptr || dht->obj == nullptr || dht->funcs == nullptr || dht->funcs->get_shared_key_sent == nullptr || dht->funcs->get_self_public_key == nullptr
            || dht->funcs->get_self_secret_key == nullptr) {
        return nullptr;
    }

    Net_Crypto *temp = (Net_Crypto *)mem_alloc(mem, sizeof(Net_Crypto));

    if (temp == nullptr) {
        return nullptr;
    }

    temp->log = log;
    temp->mem = mem;
    temp->rng = rng;
    temp->mono_time = mono_time;
    temp->ns = ns;
    temp->ev = ev;
    temp->net = net;

    temp->dht = *dht;

    TCP_Connections *const tcp_c = new_tcp_connections(log, mem, rng, ns, mono_time, ev, dht->funcs->get_self_secret_key(dht->obj), proxy_info, tcp_np);

    if (tcp_c == nullptr) {
        mem_delete(mem, temp);
        return nullptr;
    }

    temp->tcp_c = tcp_c;

    set_packet_tcp_connection_callback(temp->tcp_c, &tcp_data_callback, temp);
    set_oob_packet_tcp_connection_callback(temp->tcp_c, &tcp_oob_callback, temp);

    temp->handshake_mode = handshake_mode;

    new_keys(temp);
    new_symmetric_key(rng, temp->cookie_symmetric_key);

    temp->current_sleep_time = CRYPTO_SEND_PACKET_INTERVAL;

    networking_registerhandler(net, NET_PACKET_COOKIE_REQUEST, &udp_handle_cookie_request, temp);
    networking_registerhandler(net, NET_PACKET_COOKIE_RESPONSE, &udp_handle_packet, temp);
    networking_registerhandler(net, NET_PACKET_CRYPTO_HS, &udp_handle_packet, temp);
    networking_registerhandler(net, NET_PACKET_CRYPTO_NOISE_HS, &udp_handle_packet, temp);
    networking_registerhandler(net, NET_PACKET_CRYPTO_DATA, &udp_handle_packet, temp);

    bs_list_init(&temp->ip_port_list, mem, sizeof(IP_Port), 8, ipport_cmp_handler);

    temp->cookie_request_tokens = COOKIE_REQUEST_MAX_TOKENS;
    temp->cookie_request_last_time = mono_time_get_ms(mono_time);

    return temp;
}

static void kill_timedout(Net_Crypto *_Nonnull c, void *_Nullable userdata)
{
    for (uint32_t i = 0; i < c->crypto_connections_count; ++i) {
        const Crypto_Connection *conn = get_crypto_connection(c, i);
        if (conn == nullptr) {
            continue;
        }

        if (conn->status == CRYPTO_CONN_COOKIE_REQUESTING || conn->status == CRYPTO_CONN_HANDSHAKE_SENT
                || conn->status == CRYPTO_CONN_NOT_CONFIRMED) {
            if (conn->temp_packet_num_sent < MAX_NUM_SENDPACKET_TRIES) {
                continue;
            }

            connection_kill(c, i, userdata);
        }

#if 0

        if (conn->status == CRYPTO_CONN_ESTABLISHED) {
            // TODO(irungentoo): add a timeout here?
            /* do_timeout_here(); */
        }

#endif /* 0 */
    }
}

/** return the optimal interval in ms for running do_net_crypto. */
uint32_t crypto_run_interval(const Net_Crypto *c)
{
    return c->current_sleep_time;
}

/** Main loop. */
void do_net_crypto(Net_Crypto *c, void *userdata)
{
    // TODO(goldroom): rotate cookie_symmetric_key periodically (~2 minutes, cf. WireGuard)
    kill_timedout(c, userdata);
    do_tcp(c, userdata);
    send_crypto_packets(c);
}

void kill_net_crypto(Net_Crypto *c)
{
    if (c == nullptr) {
        return;
    }

    const Memory *mem = c->mem;

    for (uint32_t i = 0; i < c->crypto_connections_count; ++i) {
        crypto_kill(c, i);
    }

    kill_tcp_connections(c->tcp_c);
    bs_list_free(&c->ip_port_list);
    networking_registerhandler(c->net, NET_PACKET_COOKIE_REQUEST, nullptr, nullptr);
    networking_registerhandler(c->net, NET_PACKET_COOKIE_RESPONSE, nullptr, nullptr);
    networking_registerhandler(c->net, NET_PACKET_CRYPTO_HS, nullptr, nullptr);
    networking_registerhandler(c->net, NET_PACKET_CRYPTO_NOISE_HS, nullptr, nullptr);
    networking_registerhandler(c->net, NET_PACKET_CRYPTO_DATA, nullptr, nullptr);
    crypto_memzero(c, sizeof(Net_Crypto));
    mem_delete(mem, c);
}

void nc_testonly_get_secrets(const Net_Crypto *c, int conn_id, uint8_t shared_key[CRYPTO_SHARED_KEY_SIZE], uint8_t sent_nonce[CRYPTO_NONCE_SIZE], uint8_t recv_nonce[CRYPTO_NONCE_SIZE])
{
    const Crypto_Connection *conn = get_crypto_connection(c, conn_id);
    if (conn != nullptr) {
        memcpy(shared_key, conn->shared_key, CRYPTO_SHARED_KEY_SIZE);
        memcpy(sent_nonce, conn->send_nonce, CRYPTO_NONCE_SIZE);
        memcpy(recv_nonce, conn->recv_nonce, CRYPTO_NONCE_SIZE);
    }
}

bool nc_testonly_get_noise_enabled(const Net_Crypto *c, int conn_id)
{
    const Crypto_Connection *conn = get_crypto_connection(c, conn_id);
    if (conn == nullptr) {
        return false;
    }
    return conn->noise_handshake_enabled;
}

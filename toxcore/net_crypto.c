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

#include <stdlib.h>
#include <string.h>

#include "DHT.h"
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

#define IP_PORT_KEY_SIZE (1U + SIZE_IP6 + sizeof(uint16_t))

static void ip_port_to_key(const IP_Port *_Nonnull ipp, uint8_t key[_Nonnull IP_PORT_KEY_SIZE])
{
    memset(key, 0, IP_PORT_KEY_SIZE);
    key[0] = (uint8_t)ipp->ip.type;
    if (ipp->ip.type == IP_TYPE_V4) {
        const IP4 v4 = ipp->ip.value.v4;
        ip4_to_bytes(v4, key + 1);
    } else if (ipp->ip.type == IP_TYPE_V6) {
        const IP6 v6 = ipp->ip.value.v6;
        memcpy(key + 1, v6.uint8, sizeof(v6.uint8));
    }
    memcpy(key + 1 + SIZE_IP6, &ipp->port, sizeof(ipp->port));
}

static int ip_port_key_cmp(const uint8_t *_Nonnull TOX_COUNTED_BY(size) a,
                           const uint8_t *_Nonnull TOX_COUNTED_BY(size) b, size_t size)
{
    return memcmp(a, b, size);
}

typedef struct Packet_Data {
    uint64_t sent_time;
    bool     was_requested;
    uint16_t length;
    uint8_t data[MAX_CRYPTO_DATA_SIZE];
} Packet_Data;

typedef struct Packet_Slot {
    Packet_Data *TOX_OWNED _Nullable data;
} Packet_Slot;

typedef struct Packets_Array {
    Packet_Slot *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(cap) slots;
    uint32_t cap;
    uint32_t buffer_start;
    uint32_t buffer_end; /* packet numbers in array: [buffer_start, buffer_end) */
} Packets_Array;

typedef enum Crypto_Conn_State {
    CRYPTO_CONN_FREE = 0,
    CRYPTO_CONN_NO_CONNECTION,
    CRYPTO_CONN_COOKIE_REQUESTING,
    CRYPTO_CONN_HANDSHAKE_SENT,
    CRYPTO_CONN_NOT_CONFIRMED,
    CRYPTO_CONN_ESTABLISHED,
} Crypto_Conn_State;

/** Plain non-owning data of a Crypto_Connection (safe to copy or crypto_memzero). */
typedef struct Crypto_Conn_Data {
    uint8_t peer_id_public_key[CRYPTO_PUBLIC_KEY_SIZE];

    uint8_t recv_nonce[CRYPTO_NONCE_SIZE];
    uint8_t send_nonce[CRYPTO_NONCE_SIZE];

    uint8_t ephemeral_public_key[CRYPTO_PUBLIC_KEY_SIZE];
    uint8_t ephemeral_secret_key[CRYPTO_SECRET_KEY_SIZE];

    uint8_t peer_ephemeral_public_key[CRYPTO_PUBLIC_KEY_SIZE];

    uint8_t shared_key[CRYPTO_SHARED_KEY_SIZE];

    Crypto_Conn_State status;
    uint64_t cookie_request_number;
    uint8_t peer_dht_public_key[CRYPTO_PUBLIC_KEY_SIZE];

    bool noise_handshake_enabled;
    bool legacy_ephemeral_keys_set;
    uint8_t send_key[CRYPTO_SHARED_KEY_SIZE];
    uint8_t recv_key[CRYPTO_SHARED_KEY_SIZE];

    uint64_t temp_packet_sent_time;
    uint32_t temp_packet_num_sent;

    IP_Port ip_portv4;
    IP_Port ip_portv6;
    uint64_t direct_lastrecv_timev4;
    uint64_t direct_lastrecv_timev6;

    uint64_t last_received_time;
    uint64_t last_tcp_sent;

    bool has_callback;
    int callback_id;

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

    uint32_t packets_confirmed;
    uint32_t packets_unconfirmed;
    uint32_t last_packets_confirmed[CONGESTION_QUEUE_ARRAY_SIZE];
    uint64_t last_packets_confirmed_time[CONGESTION_QUEUE_ARRAY_SIZE];
    uint32_t last_packets_confirmed_index;
    bool send_rate_unknown;
    uint64_t last_congestion_event;
    uint64_t rtt_time;
    uint64_t average_rtt_time;
    bool was_direct;

    int connection_number_tcp;
    bool maximum_speed_reached;
} Crypto_Conn_Data;

typedef struct Crypto_Connection {
    Crypto_Conn_Data d;

    Noise_Handshake *TOX_OWNED _Nullable noise_handshake;
    uint8_t *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(temp_packet_length) temp_packet;
    uint16_t temp_packet_length;

    Packets_Array send_array;
    Packets_Array recv_array;
} Crypto_Connection;

struct Net_Crypto {
    const Memory *TOX_STATIC _Nonnull mem;
    const Random *TOX_STATIC _Nonnull rng;
    const Network *TOX_STATIC _Nonnull ns;

    TCP_Connections *TOX_OWNED _Nullable tcp_c;

    Crypto_Connection *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(crypto_connections_count) crypto_connections;
    uint32_t crypto_connections_count;

    uint8_t self_id_public_key[CRYPTO_PUBLIC_KEY_SIZE];
    uint8_t self_id_secret_key[CRYPTO_SECRET_KEY_SIZE];
    uint8_t cookie_symmetric_key[CRYPTO_SYMMETRIC_KEY_SIZE];

    uint32_t current_sleep_time;
    uint64_t last_lossy_sent;

    BS_List ip_port_list;

    uint64_t cookie_request_last_time;
    uint32_t cookie_request_tokens;

    Crypto_Handshake_Mode handshake_mode;

    Net_Crypto_Event *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(events_cap) events;
    uint32_t events_cap;
    uint32_t events_head;
    uint32_t events_count;
};

static bool nc_push_event(Net_Crypto *_Nonnull c, const Net_Crypto_Event *_Nonnull ev)
{
    if (c->events_count == c->events_cap) {
        const uint32_t new_cap = c->events_cap == 0 ? 16U : c->events_cap * 2U;
        if (new_cap < c->events_cap) {
            return false;
        }
        Net_Crypto_Event *new_buf = (Net_Crypto_Event *)calloc(new_cap, sizeof(Net_Crypto_Event));
        if (new_buf == nullptr) {
            return false;
        }
        if (c->events != nullptr && c->events_cap > 0) {
            for (uint32_t i = 0; i < c->events_count; ++i) {
                new_buf[i] = c->events[(c->events_head + i) % c->events_cap];
            }
        }
        Net_Crypto_Event *old = TOX_TAKE(c->events);
        TOX_SET(c->events, c->events_cap, new_buf, new_cap);
        free(old);
        c->events_head = 0;
    }

    if (c->events == nullptr || c->events_cap == 0) {
        return false;
    }

    const uint32_t tail = (c->events_head + c->events_count) % c->events_cap;
    c->events[tail] = *ev;
    ++c->events_count;
    return true;
}

bool net_crypto_poll_event(Net_Crypto *c, Net_Crypto_Event *out_event)
{
    if (c->events_count == 0 || c->events == nullptr || c->events_cap == 0) {
        out_event->type = NET_CRYPTO_EVENT_NONE;
        return false;
    }

    const uint32_t idx = c->events_head % c->events_cap;
    *out_event = c->events[idx];
    c->events_head = (idx + 1U) % c->events_cap;
    --c->events_count;
    return true;
}

static void noise_handshake_wipe(Noise_Handshake *_Nonnull nh)
{
    crypto_memzero(nh->ephemeral_private, sizeof(nh->ephemeral_private));
    crypto_memzero(nh->ephemeral_public, sizeof(nh->ephemeral_public));
    crypto_memzero(nh->remote_static, sizeof(nh->remote_static));
    crypto_memzero(nh->remote_ephemeral, sizeof(nh->remote_ephemeral));
    crypto_memzero(nh->hash, sizeof(nh->hash));
    crypto_memzero(nh->chaining_key, sizeof(nh->chaining_key));
    nh->initiator = false;
}

static void crypto_conn_data_wipe(Crypto_Conn_Data *_Nonnull d)
{
    crypto_memzero(d->ephemeral_secret_key, sizeof(d->ephemeral_secret_key));
    crypto_memzero(d->shared_key, sizeof(d->shared_key));
    crypto_memzero(d->send_key, sizeof(d->send_key));
    crypto_memzero(d->recv_key, sizeof(d->recv_key));
    const Crypto_Conn_Data zero = {0};
    *d = zero;
}

static void noise_handshake_free(Noise_Handshake *TOX_OWNED _Nullable nh)
{
    if (nh == nullptr) {
        return;
    }

    noise_handshake_wipe(nh);
    free(nh);
}

static void noise_split_and_cleanup(Crypto_Connection *_Nonnull conn)
{
    if (conn->noise_handshake == nullptr) {
        return;
    }

    if (conn->noise_handshake->initiator) {
        noise_hkdf(conn->d.send_key, CRYPTO_SYMMETRIC_KEY_SIZE, conn->d.recv_key, CRYPTO_SYMMETRIC_KEY_SIZE,
                   nullptr, 0, conn->noise_handshake->chaining_key);
    } else {
        noise_hkdf(conn->d.recv_key, CRYPTO_SYMMETRIC_KEY_SIZE, conn->d.send_key, CRYPTO_SYMMETRIC_KEY_SIZE,
                   nullptr, 0, conn->noise_handshake->chaining_key);
    }

    memset(conn->d.send_nonce, 0, CRYPTO_NONCE_SIZE);
    memset(conn->d.recv_nonce, 0, CRYPTO_NONCE_SIZE);

    noise_handshake_free(TOX_TAKE(conn->noise_handshake));
}

static int noise_simultaneous_open(const Net_Crypto *_Nonnull c, const Noise_Handshake *_Nonnull noise_handshake)
{
    return memcmp(c->self_id_public_key, noise_handshake->remote_static, CRYPTO_PUBLIC_KEY_SIZE);
}

const uint8_t *TOX_COUNTED_BY(CRYPTO_PUBLIC_KEY_SIZE) nc_get_self_public_key(const Net_Crypto *c)
{
    return c->self_id_public_key;
}

const uint8_t *TOX_COUNTED_BY(CRYPTO_SECRET_KEY_SIZE) nc_get_self_secret_key(const Net_Crypto *c)
{
    return c->self_id_secret_key;
}

TCP_Connections *nc_get_tcp_c(Net_Crypto *c)
{
    return c->tcp_c;
}

const TCP_Connections *nc_get_tcp_c_const(const Net_Crypto *c)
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

    const Crypto_Conn_State status = c->crypto_connections[crypt_connection_id].d.status;
    return status != CRYPTO_CONN_NO_CONNECTION && status != CRYPTO_CONN_FREE;
}

static Crypto_Connection *_Nullable get_crypto_connection(Net_Crypto *_Nonnull c, int crypt_connection_id)
{
    if (!crypt_connection_id_is_valid(c, crypt_connection_id) || c->crypto_connections == nullptr) {
        return nullptr;
    }

    return &c->crypto_connections[crypt_connection_id];
}

static const Crypto_Connection *_Nullable get_crypto_connection_const(const Net_Crypto *_Nonnull c, int crypt_connection_id)
{
    if (!crypt_connection_id_is_valid(c, crypt_connection_id) || c->crypto_connections == nullptr) {
        return nullptr;
    }

    return &c->crypto_connections[crypt_connection_id];
}

#define COOKIE_TIMEOUT 15U
#define COOKIE_REQUEST_MAX_TOKENS 10U
#define COOKIE_REQUEST_TOKEN_INTERVAL 100U

static int create_cookie_request(const Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
                                 const Mono_Time *_Nonnull mono_time, DHT *_Nonnull dht,
                                 uint8_t packet[_Nonnull COOKIE_REQUEST_LENGTH],
                                 const uint8_t dht_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                 uint64_t number,
                                 uint8_t shared_key[_Nonnull CRYPTO_SHARED_KEY_SIZE])
{
    uint8_t plain[COOKIE_REQUEST_PLAIN_LENGTH] = {0};

    memcpy(plain, c->self_id_public_key, CRYPTO_PUBLIC_KEY_SIZE);
    memzero(plain + CRYPTO_PUBLIC_KEY_SIZE, CRYPTO_PUBLIC_KEY_SIZE);
    memcpy(plain + (CRYPTO_PUBLIC_KEY_SIZE * 2), &number, sizeof(uint64_t));
    const uint8_t *tmp_shared_key = dht_get_shared_key_sent(dht, log, mono_time, dht_public_key);
    if (tmp_shared_key == nullptr) {
        LOGGER_ERROR(log, "Failed to get shared key for cookie request");
        return -1;
    }
    memcpy(shared_key, tmp_shared_key, CRYPTO_SHARED_KEY_SIZE);
    uint8_t nonce[CRYPTO_NONCE_SIZE] = {0};
    random_nonce(c->rng, nonce);
    packet[0] = NET_PACKET_COOKIE_REQUEST;
    memcpy(packet + 1, dht_get_self_public_key(dht), CRYPTO_PUBLIC_KEY_SIZE);
    memcpy(packet + 1 + CRYPTO_PUBLIC_KEY_SIZE, nonce, CRYPTO_NONCE_SIZE);
    const int len = encrypt_data_symmetric(c->mem, shared_key, nonce, plain, sizeof(plain),
                                           packet + 1 + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE);

    if (len != (int)(COOKIE_REQUEST_PLAIN_LENGTH + CRYPTO_MAC_SIZE)) {
        return -1;
    }

    return (int)(1U + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE + (uint32_t)len);
}

static int create_cookie(const Memory *_Nonnull mem, const Random *_Nonnull rng, const Mono_Time *_Nonnull mono_time,
                         uint8_t cookie[_Nonnull COOKIE_LENGTH],
                         const uint8_t bytes[_Nonnull COOKIE_DATA_LENGTH],
                         const uint8_t encryption_key[_Nonnull CRYPTO_SHARED_KEY_SIZE])
{
    uint8_t contents[COOKIE_CONTENTS_LENGTH] = {0};
    const uint64_t temp_time = mono_time_get(mono_time);
    memcpy(contents, &temp_time, sizeof(temp_time));
    memcpy(contents + sizeof(temp_time), bytes, COOKIE_DATA_LENGTH);
    random_nonce(rng, cookie);
    const int len = encrypt_data_symmetric(mem, encryption_key, cookie, contents, sizeof(contents),
                                           cookie + CRYPTO_NONCE_SIZE);

    if (len != (int)(COOKIE_LENGTH - CRYPTO_NONCE_SIZE)) {
        return -1;
    }

    return 0;
}

static int open_cookie(const Memory *_Nonnull mem, const Mono_Time *_Nonnull mono_time,
                       uint8_t bytes[_Nonnull COOKIE_DATA_LENGTH],
                       const uint8_t cookie[_Nonnull COOKIE_LENGTH],
                       const uint8_t encryption_key[_Nonnull CRYPTO_SHARED_KEY_SIZE])
{
    uint8_t contents[COOKIE_CONTENTS_LENGTH] = {0};
    const int len = decrypt_data_symmetric(mem, encryption_key, cookie, cookie + CRYPTO_NONCE_SIZE,
                                           COOKIE_LENGTH - CRYPTO_NONCE_SIZE, contents);

    if (len != (int)sizeof(contents)) {
        return -1;
    }

    uint64_t cookie_time = 0;
    memcpy(&cookie_time, contents, sizeof(cookie_time));
    const uint64_t temp_time = mono_time_get(mono_time);

    if (cookie_time + COOKIE_TIMEOUT < temp_time || temp_time < cookie_time) {
        return -1;
    }

    memcpy(bytes, contents + sizeof(cookie_time), COOKIE_DATA_LENGTH);
    return 0;
}

static int create_cookie_response(const Net_Crypto *_Nonnull c, const Mono_Time *_Nonnull mono_time,
                                  uint8_t packet[_Nonnull COOKIE_RESPONSE_LENGTH],
                                  const uint8_t request_plain[_Nonnull COOKIE_REQUEST_PLAIN_LENGTH],
                                  const uint8_t shared_key[_Nonnull CRYPTO_SHARED_KEY_SIZE],
                                  const uint8_t dht_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    uint8_t cookie_plain[COOKIE_DATA_LENGTH] = {0};
    memcpy(cookie_plain, request_plain, CRYPTO_PUBLIC_KEY_SIZE);
    memcpy(cookie_plain + CRYPTO_PUBLIC_KEY_SIZE, dht_public_key, CRYPTO_PUBLIC_KEY_SIZE);
    uint8_t plain[COOKIE_LENGTH + sizeof(uint64_t)] = {0};

    if (create_cookie(c->mem, c->rng, mono_time, plain, cookie_plain, c->cookie_symmetric_key) != 0) {
        return -1;
    }

    memcpy(plain + COOKIE_LENGTH, request_plain + COOKIE_DATA_LENGTH, sizeof(uint64_t));
    packet[0] = NET_PACKET_COOKIE_RESPONSE;
    random_nonce(c->rng, packet + 1);
    const int len = encrypt_data_symmetric(c->mem, shared_key, packet + 1, plain, sizeof(plain),
                                           packet + 1 + CRYPTO_NONCE_SIZE);

    if (len != (int)(COOKIE_RESPONSE_LENGTH - (1U + CRYPTO_NONCE_SIZE))) {
        return -1;
    }

    return (int)COOKIE_RESPONSE_LENGTH;
}

static int handle_cookie_request(const Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
                                 const Mono_Time *_Nonnull mono_time, DHT *_Nonnull dht,
                                 uint8_t request_plain[_Nonnull COOKIE_REQUEST_PLAIN_LENGTH],
                                 uint8_t shared_key[_Nonnull CRYPTO_SHARED_KEY_SIZE],
                                 uint8_t dht_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                 const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length)
{
    if (length != COOKIE_REQUEST_LENGTH) {
        return -1;
    }

    memcpy(dht_public_key, packet + 1, CRYPTO_PUBLIC_KEY_SIZE);
    const uint8_t *tmp_shared_key = dht_get_shared_key_sent(dht, log, mono_time, dht_public_key);
    if (tmp_shared_key == nullptr) {
        LOGGER_ERROR(log, "Failed to get shared key for cookie response");
        return -1;
    }
    memcpy(shared_key, tmp_shared_key, CRYPTO_SHARED_KEY_SIZE);
    const int len = decrypt_data_symmetric(c->mem, shared_key, packet + 1 + CRYPTO_PUBLIC_KEY_SIZE,
                                           packet + 1 + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE,
                                           COOKIE_REQUEST_PLAIN_LENGTH + CRYPTO_MAC_SIZE,
                                           request_plain);

    if (len != (int)COOKIE_REQUEST_PLAIN_LENGTH) {
        return -1;
    }

    if (pk_equal(request_plain, c->self_id_public_key)) {
        return -1;
    }

    return 0;
}

int net_crypto_handle_cookie_request(Net_Crypto *c, const Logger *log, const Mono_Time *mono_time,
                                     DHT *dht, Networking_Core *net, const IP_Port *source,
                                     const uint8_t *TOX_COUNTED_BY(length) packet, uint16_t length)
{
    const uint64_t current_time = mono_time_get_ms(mono_time);
    const uint64_t new_tokens = (current_time - c->cookie_request_last_time) / COOKIE_REQUEST_TOKEN_INTERVAL;

    if (new_tokens > 0) {
        if (new_tokens >= COOKIE_REQUEST_MAX_TOKENS || c->cookie_request_tokens + new_tokens > COOKIE_REQUEST_MAX_TOKENS) {
            c->cookie_request_tokens = COOKIE_REQUEST_MAX_TOKENS;
            c->cookie_request_last_time = current_time;
        } else {
            c->cookie_request_tokens += (uint32_t)new_tokens;
            c->cookie_request_last_time += new_tokens * COOKIE_REQUEST_TOKEN_INTERVAL;
        }
    }

    if (c->cookie_request_tokens == 0) {
        return 0;
    }

    --c->cookie_request_tokens;

    uint8_t request_plain[COOKIE_REQUEST_PLAIN_LENGTH] = {0};
    uint8_t shared_key[CRYPTO_SHARED_KEY_SIZE] = {0};
    uint8_t dht_public_key[CRYPTO_PUBLIC_KEY_SIZE] = {0};

    if (handle_cookie_request(c, log, mono_time, dht, request_plain, shared_key, dht_public_key, packet, length) != 0) {
        return 1;
    }

    uint8_t data[COOKIE_RESPONSE_LENGTH] = {0};

    if (create_cookie_response(c, mono_time, data, request_plain, shared_key, dht_public_key) != (int)sizeof(data)) {
        return 1;
    }

    if (sendpacket(net, log, source, data, sizeof(data)) != (int)sizeof(data)) {
        return 1;
    }

    return 0;
}

static int tcp_handle_cookie_request(Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
                                     const Mono_Time *_Nonnull mono_time, DHT *_Nonnull dht,
                                     int connections_number,
                                     const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length)
{
    if (c->tcp_c == nullptr) {
        return -1;
    }

    uint8_t request_plain[COOKIE_REQUEST_PLAIN_LENGTH] = {0};
    uint8_t shared_key[CRYPTO_SHARED_KEY_SIZE] = {0};
    uint8_t dht_public_key[CRYPTO_PUBLIC_KEY_SIZE] = {0};

    if (handle_cookie_request(c, log, mono_time, dht, request_plain, shared_key, dht_public_key, packet, length) != 0) {
        return -1;
    }

    uint8_t data[COOKIE_RESPONSE_LENGTH] = {0};

    if (create_cookie_response(c, mono_time, data, request_plain, shared_key, dht_public_key) != (int)sizeof(data)) {
        return -1;
    }

    return send_packet_tcp_connection(c->tcp_c, log, connections_number, data, sizeof(data));
}

static int tcp_oob_handle_cookie_request(Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
        const Mono_Time *_Nonnull mono_time, DHT *_Nonnull dht,
        TCP_Connections_Number tcp_connections_number,
        const uint8_t dht_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
        const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length)
{
    if (c->tcp_c == nullptr) {
        return -1;
    }

    uint8_t request_plain[COOKIE_REQUEST_PLAIN_LENGTH] = {0};
    uint8_t shared_key[CRYPTO_SHARED_KEY_SIZE] = {0};
    uint8_t dht_public_key_temp[CRYPTO_PUBLIC_KEY_SIZE] = {0};

    if (handle_cookie_request(c, log, mono_time, dht, request_plain, shared_key, dht_public_key_temp, packet, length) != 0) {
        return -1;
    }

    if (!pk_equal(dht_public_key, dht_public_key_temp)) {
        return -1;
    }

    uint8_t data[COOKIE_RESPONSE_LENGTH] = {0};

    if (create_cookie_response(c, mono_time, data, request_plain, shared_key, dht_public_key) != (int)sizeof(data)) {
        return -1;
    }

    return tcp_send_oob_packet(c->tcp_c, log, tcp_connections_number, dht_public_key, data, sizeof(data));
}

static int handle_cookie_response(const Memory *_Nonnull mem,
                                  uint8_t cookie[_Nonnull COOKIE_LENGTH],
                                  uint64_t *_Nonnull number,
                                  const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length,
                                  const uint8_t shared_key[_Nonnull CRYPTO_SHARED_KEY_SIZE])
{
    if (length != COOKIE_RESPONSE_LENGTH) {
        return -1;
    }

    uint8_t plain[COOKIE_LENGTH + sizeof(uint64_t)] = {0};
    const int len = decrypt_data_symmetric(mem, shared_key, packet + 1, packet + 1 + CRYPTO_NONCE_SIZE,
                                           length - (1U + CRYPTO_NONCE_SIZE), plain);

    if (len != (int)sizeof(plain)) {
        return -1;
    }

    memcpy(cookie, plain, COOKIE_LENGTH);
    memcpy(number, plain + COOKIE_LENGTH, sizeof(uint64_t));
    return (int)COOKIE_LENGTH;
}

#define HANDSHAKE_PACKET_LENGTH (1U + COOKIE_LENGTH + CRYPTO_NONCE_SIZE + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_SHA512_SIZE + COOKIE_LENGTH + CRYPTO_MAC_SIZE)

#define NOISE_HANDSHAKE_PROLOGUE_LENGTH (1U + COOKIE_LENGTH)
#define NOISE_HANDSHAKE_PACKET_LENGTH_INITIATOR (1U + NOISE_HANDSHAKE_PROLOGUE_LENGTH + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_MAC_SIZE + COOKIE_LENGTH + CRYPTO_MAC_SIZE)
#define NOISE_HANDSHAKE_PACKET_LENGTH_RESPONDER (1U + 1U + CRYPTO_PUBLIC_KEY_SIZE + COOKIE_LENGTH + CRYPTO_MAC_SIZE)
#define NOISE_HANDSHAKE_PAYLOAD_PLAIN_LENGTH_INITIATOR (COOKIE_LENGTH)
#define NOISE_HANDSHAKE_PAYLOAD_PLAIN_LENGTH_RESPONDER (COOKIE_LENGTH)
#define NOISE_PROTOCOL_VERSION 0x01U

static int create_noise_initiator_handshake(const Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
        const Mono_Time *_Nonnull mono_time,
        uint8_t packet[_Nonnull NOISE_HANDSHAKE_PACKET_LENGTH_INITIATOR],
        const uint8_t peer_cookie[_Nonnull COOKIE_LENGTH],
        const uint8_t peer_dht_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
        Noise_Handshake *_Nonnull noise_handshake)
{
    LOGGER_DEBUG(log, "Noise: initiator");

    packet[0] = NET_PACKET_CRYPTO_NOISE_HS;
    packet[1] = NOISE_PROTOCOL_VERSION;
    memcpy(packet + 2, peer_cookie, COOKIE_LENGTH);

    uint8_t remote_static[CRYPTO_PUBLIC_KEY_SIZE] = {0};
    memcpy(remote_static, noise_handshake->remote_static, CRYPTO_PUBLIC_KEY_SIZE);

    if (noise_handshake_init(noise_handshake, c->self_id_public_key, remote_static, true,
                             packet + 1, NOISE_HANDSHAKE_PROLOGUE_LENGTH) != 0) {
        return -1;
    }

    crypto_new_keypair(c->rng, noise_handshake->ephemeral_public, noise_handshake->ephemeral_private);

    uint8_t *const hs = packet + 1 + NOISE_HANDSHAKE_PROLOGUE_LENGTH;

    memcpy(hs, noise_handshake->ephemeral_public, CRYPTO_PUBLIC_KEY_SIZE);
    noise_mix_hash(noise_handshake->hash, noise_handshake->ephemeral_public, CRYPTO_PUBLIC_KEY_SIZE);

    uint8_t noise_handshake_temp_key[CRYPTO_SHARED_KEY_SIZE] = {0};

    if (noise_mix_key(noise_handshake->chaining_key, noise_handshake_temp_key,
                      noise_handshake->ephemeral_private, noise_handshake->remote_static) != 0) {
        return -1;
    }

    if (noise_encrypt_and_hash(hs + CRYPTO_PUBLIC_KEY_SIZE, c->self_id_public_key, CRYPTO_PUBLIC_KEY_SIZE,
                               noise_handshake_temp_key, noise_handshake->hash) != 0) {
        crypto_memzero(noise_handshake_temp_key, CRYPTO_SHARED_KEY_SIZE);
        return -1;
    }

    if (noise_mix_key(noise_handshake->chaining_key, noise_handshake_temp_key,
                      c->self_id_secret_key, noise_handshake->remote_static) != 0) {
        crypto_memzero(noise_handshake_temp_key, CRYPTO_SHARED_KEY_SIZE);
        return -1;
    }

    uint8_t handshake_payload_plain[NOISE_HANDSHAKE_PAYLOAD_PLAIN_LENGTH_INITIATOR] = {0};
    uint8_t cookie_plain[COOKIE_DATA_LENGTH] = {0};
    memcpy(cookie_plain, noise_handshake->remote_static, CRYPTO_PUBLIC_KEY_SIZE);
    memcpy(cookie_plain + CRYPTO_PUBLIC_KEY_SIZE, peer_dht_public_key, CRYPTO_PUBLIC_KEY_SIZE);

    if (create_cookie(c->mem, c->rng, mono_time, handshake_payload_plain,
                      cookie_plain, c->cookie_symmetric_key) != 0) {
        crypto_memzero(noise_handshake_temp_key, CRYPTO_SHARED_KEY_SIZE);
        return -1;
    }

    if (noise_encrypt_and_hash(hs + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_MAC_SIZE,
                               handshake_payload_plain, sizeof(handshake_payload_plain),
                               noise_handshake_temp_key, noise_handshake->hash) != 0) {
        crypto_memzero(noise_handshake_temp_key, CRYPTO_SHARED_KEY_SIZE);
        crypto_memzero(handshake_payload_plain, NOISE_HANDSHAKE_PAYLOAD_PLAIN_LENGTH_INITIATOR);
        return -1;
    }

    crypto_memzero(noise_handshake_temp_key, CRYPTO_SHARED_KEY_SIZE);
    crypto_memzero(handshake_payload_plain, NOISE_HANDSHAKE_PAYLOAD_PLAIN_LENGTH_INITIATOR);

    return (int)NOISE_HANDSHAKE_PACKET_LENGTH_INITIATOR;
}

static int create_noise_responder_handshake(const Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
        uint8_t packet[_Nonnull NOISE_HANDSHAKE_PACKET_LENGTH_RESPONDER],
        const uint8_t peer_cookie[_Nonnull COOKIE_LENGTH],
        Noise_Handshake *_Nonnull noise_handshake)
{
    (void)c;
    LOGGER_DEBUG(log, "Noise: responder");

    uint8_t *const hs = packet + 2;

    memcpy(hs, noise_handshake->ephemeral_public, CRYPTO_PUBLIC_KEY_SIZE);
    noise_mix_hash(noise_handshake->hash, noise_handshake->ephemeral_public, CRYPTO_PUBLIC_KEY_SIZE);

    uint8_t noise_handshake_temp_key[CRYPTO_SHARED_KEY_SIZE] = {0};

    if (noise_mix_key(noise_handshake->chaining_key, noise_handshake_temp_key,
                      noise_handshake->ephemeral_private, noise_handshake->remote_ephemeral) != 0) {
        return -1;
    }

    if (noise_mix_key(noise_handshake->chaining_key, noise_handshake_temp_key,
                      noise_handshake->ephemeral_private, noise_handshake->remote_static) != 0) {
        crypto_memzero(noise_handshake_temp_key, CRYPTO_SHARED_KEY_SIZE);
        return -1;
    }

    uint8_t handshake_payload_plain[NOISE_HANDSHAKE_PAYLOAD_PLAIN_LENGTH_RESPONDER] = {0};
    memcpy(handshake_payload_plain, peer_cookie, COOKIE_LENGTH);

    if (noise_encrypt_and_hash(hs + CRYPTO_PUBLIC_KEY_SIZE,
                               handshake_payload_plain, sizeof(handshake_payload_plain),
                               noise_handshake_temp_key, noise_handshake->hash) != 0) {
        crypto_memzero(noise_handshake_temp_key, CRYPTO_SHARED_KEY_SIZE);
        crypto_memzero(handshake_payload_plain, NOISE_HANDSHAKE_PAYLOAD_PLAIN_LENGTH_RESPONDER);
        return -1;
    }

    packet[0] = NET_PACKET_CRYPTO_NOISE_HS;
    packet[1] = NOISE_PROTOCOL_VERSION;

    crypto_memzero(noise_handshake_temp_key, CRYPTO_SHARED_KEY_SIZE);
    crypto_memzero(handshake_payload_plain, NOISE_HANDSHAKE_PAYLOAD_PLAIN_LENGTH_RESPONDER);

    return (int)NOISE_HANDSHAKE_PACKET_LENGTH_RESPONDER;
}

static int create_legacy_handshake(const Net_Crypto *_Nonnull c, const Mono_Time *_Nonnull mono_time,
                                   uint8_t packet[_Nonnull HANDSHAKE_PACKET_LENGTH],
                                   const uint8_t peer_cookie[_Nonnull COOKIE_LENGTH],
                                   const uint8_t send_nonce[_Nonnull CRYPTO_NONCE_SIZE],
                                   const uint8_t ephemeral_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                   const uint8_t peer_id_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                   const uint8_t peer_dht_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    uint8_t plain[CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_SHA512_SIZE + COOKIE_LENGTH] = {0};
    memcpy(plain, send_nonce, CRYPTO_NONCE_SIZE);
    memcpy(plain + CRYPTO_NONCE_SIZE, ephemeral_public_key, CRYPTO_PUBLIC_KEY_SIZE);
    crypto_sha512(plain + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE, peer_cookie, COOKIE_LENGTH);
    uint8_t cookie_plain[COOKIE_DATA_LENGTH] = {0};
    memcpy(cookie_plain, peer_id_public_key, CRYPTO_PUBLIC_KEY_SIZE);
    memcpy(cookie_plain + CRYPTO_PUBLIC_KEY_SIZE, peer_dht_public_key, CRYPTO_PUBLIC_KEY_SIZE);

    if (create_cookie(c->mem, c->rng, mono_time, plain + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_SHA512_SIZE,
                      cookie_plain, c->cookie_symmetric_key) != 0) {
        return -1;
    }

    random_nonce(c->rng, packet + 1 + COOKIE_LENGTH);
    const int len = encrypt_data(c->mem, peer_id_public_key, c->self_id_secret_key, packet + 1 + COOKIE_LENGTH,
                                 plain, sizeof(plain), packet + 1 + COOKIE_LENGTH + CRYPTO_NONCE_SIZE);

    if (len != (int)(HANDSHAKE_PACKET_LENGTH - (1U + COOKIE_LENGTH + CRYPTO_NONCE_SIZE))) {
        return -1;
    }

    packet[0] = NET_PACKET_CRYPTO_HS;
    memcpy(packet + 1, peer_cookie, COOKIE_LENGTH);

    return (int)HANDSHAKE_PACKET_LENGTH;
}

static bool handle_noise_initiator_handshake(const Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
        const Mono_Time *_Nonnull mono_time,
        uint8_t peer_dht_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
        uint8_t peer_cookie[_Nonnull COOKIE_LENGTH],
        const uint8_t *_Nonnull TOX_COUNTED_BY(packet_length) packet, uint16_t packet_length,
        Noise_Handshake *_Nonnull noise_handshake)
{
    if (packet_length != NOISE_HANDSHAKE_PACKET_LENGTH_INITIATOR) {
        LOGGER_DEBUG(log, "Noise responder: unexpected packet length %u (expected %u)",
                     packet_length, (unsigned int)NOISE_HANDSHAKE_PACKET_LENGTH_INITIATOR);
        return false;
    }

    uint8_t cookie_plain[COOKIE_DATA_LENGTH] = {0};

    if (open_cookie(c->mem, mono_time, cookie_plain, packet + 2, c->cookie_symmetric_key) != 0) {
        return false;
    }

    if (noise_handshake_init(noise_handshake, c->self_id_public_key, nullptr, false,
                             packet + 1, NOISE_HANDSHAKE_PROLOGUE_LENGTH) != 0) {
        return false;
    }

    const uint8_t *const hs = packet + 1 + NOISE_HANDSHAKE_PROLOGUE_LENGTH;

    memcpy(noise_handshake->remote_ephemeral, hs, CRYPTO_PUBLIC_KEY_SIZE);
    noise_mix_hash(noise_handshake->hash, noise_handshake->remote_ephemeral, CRYPTO_PUBLIC_KEY_SIZE);

    uint8_t noise_handshake_temp_key[CRYPTO_SHARED_KEY_SIZE] = {0};

    if (noise_mix_key(noise_handshake->chaining_key, noise_handshake_temp_key,
                      c->self_id_secret_key, noise_handshake->remote_ephemeral) != 0) {
        LOGGER_DEBUG(log, "responder: Noise MixKey(es) failed");
        return false;
    }

    if (noise_decrypt_and_hash(noise_handshake->remote_static, hs + CRYPTO_PUBLIC_KEY_SIZE,
                               CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_MAC_SIZE,
                               noise_handshake_temp_key, noise_handshake->hash) != (int)CRYPTO_PUBLIC_KEY_SIZE) {
        LOGGER_DEBUG(log, "responder: failed to decrypt the initiator's static key");
        crypto_memzero(noise_handshake_temp_key, CRYPTO_SHARED_KEY_SIZE);
        return false;
    }

    if (noise_mix_key(noise_handshake->chaining_key, noise_handshake_temp_key,
                      c->self_id_secret_key, noise_handshake->remote_static) != 0) {
        LOGGER_DEBUG(log, "responder: Noise MixKey(ss) failed");
        crypto_memzero(noise_handshake_temp_key, CRYPTO_SHARED_KEY_SIZE);
        return false;
    }

    uint8_t handshake_payload_plain[NOISE_HANDSHAKE_PAYLOAD_PLAIN_LENGTH_INITIATOR] = {0};

    if (noise_decrypt_and_hash(handshake_payload_plain, hs + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_MAC_SIZE,
                               sizeof(handshake_payload_plain) + CRYPTO_MAC_SIZE,
                               noise_handshake_temp_key, noise_handshake->hash) != (int)sizeof(handshake_payload_plain)) {
        LOGGER_DEBUG(log, "responder: failed to decrypt the handshake payload");
        crypto_memzero(noise_handshake_temp_key, CRYPTO_SHARED_KEY_SIZE);
        return false;
    }

    crypto_memzero(noise_handshake_temp_key, CRYPTO_SHARED_KEY_SIZE);

    if (!pk_equal(cookie_plain, noise_handshake->remote_static)) {
        crypto_memzero(handshake_payload_plain, NOISE_HANDSHAKE_PAYLOAD_PLAIN_LENGTH_INITIATOR);
        return false;
    }

    memcpy(peer_cookie, handshake_payload_plain, COOKIE_LENGTH);
    memcpy(peer_dht_public_key, cookie_plain + CRYPTO_PUBLIC_KEY_SIZE, CRYPTO_PUBLIC_KEY_SIZE);
    crypto_memzero(handshake_payload_plain, NOISE_HANDSHAKE_PAYLOAD_PLAIN_LENGTH_INITIATOR);

    crypto_new_keypair(c->rng, noise_handshake->ephemeral_public, noise_handshake->ephemeral_private);

    return true;
}

static bool handle_noise_responder_handshake(const Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
        const Mono_Time *_Nonnull mono_time,
        uint8_t peer_dht_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
        const uint8_t *_Nonnull TOX_COUNTED_BY(packet_length) packet, uint16_t packet_length,
        Noise_Handshake *_Nonnull noise_handshake)
{
    if (packet_length != NOISE_HANDSHAKE_PACKET_LENGTH_RESPONDER) {
        LOGGER_DEBUG(log, "Noise initiator: unexpected packet length %u (expected %u)",
                     packet_length, (unsigned int)NOISE_HANDSHAKE_PACKET_LENGTH_RESPONDER);
        return false;
    }

    const uint8_t *const hs = packet + 2;

    memcpy(noise_handshake->remote_ephemeral, hs, CRYPTO_PUBLIC_KEY_SIZE);
    noise_mix_hash(noise_handshake->hash, noise_handshake->remote_ephemeral, CRYPTO_PUBLIC_KEY_SIZE);

    uint8_t noise_handshake_temp_key[CRYPTO_SHARED_KEY_SIZE] = {0};

    if (noise_mix_key(noise_handshake->chaining_key, noise_handshake_temp_key,
                      noise_handshake->ephemeral_private, noise_handshake->remote_ephemeral) != 0) {
        LOGGER_DEBUG(log, "initiator: Noise MixKey(ee) failed");
        return false;
    }

    if (noise_mix_key(noise_handshake->chaining_key, noise_handshake_temp_key,
                      c->self_id_secret_key, noise_handshake->remote_ephemeral) != 0) {
        LOGGER_DEBUG(log, "initiator: Noise MixKey(se) failed");
        crypto_memzero(noise_handshake_temp_key, CRYPTO_SHARED_KEY_SIZE);
        return false;
    }

    uint8_t handshake_payload_plain[NOISE_HANDSHAKE_PAYLOAD_PLAIN_LENGTH_RESPONDER] = {0};

    if (noise_decrypt_and_hash(handshake_payload_plain, hs + CRYPTO_PUBLIC_KEY_SIZE,
                               sizeof(handshake_payload_plain) + CRYPTO_MAC_SIZE,
                               noise_handshake_temp_key, noise_handshake->hash) != (int)sizeof(handshake_payload_plain)) {
        LOGGER_DEBUG(log, "initiator: failed to decrypt the handshake payload");
        crypto_memzero(noise_handshake_temp_key, CRYPTO_SHARED_KEY_SIZE);
        return false;
    }

    crypto_memzero(noise_handshake_temp_key, CRYPTO_SHARED_KEY_SIZE);

    uint8_t cookie_plain[COOKIE_DATA_LENGTH] = {0};

    if (open_cookie(c->mem, mono_time, cookie_plain, handshake_payload_plain, c->cookie_symmetric_key) != 0) {
        crypto_memzero(handshake_payload_plain, NOISE_HANDSHAKE_PAYLOAD_PLAIN_LENGTH_RESPONDER);
        return false;
    }

    if (!pk_equal(cookie_plain, noise_handshake->remote_static)) {
        crypto_memzero(handshake_payload_plain, NOISE_HANDSHAKE_PAYLOAD_PLAIN_LENGTH_RESPONDER);
        return false;
    }

    memcpy(peer_dht_public_key, cookie_plain + CRYPTO_PUBLIC_KEY_SIZE, CRYPTO_PUBLIC_KEY_SIZE);
    crypto_memzero(handshake_payload_plain, NOISE_HANDSHAKE_PAYLOAD_PLAIN_LENGTH_RESPONDER);

    return true;
}

static bool handle_legacy_handshake(const Net_Crypto *_Nonnull c, const Mono_Time *_Nonnull mono_time,
                                    uint8_t recv_nonce[_Nonnull CRYPTO_NONCE_SIZE],
                                    uint8_t peer_ephemeral_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                    uint8_t peer_id_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                    uint8_t peer_dht_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                    uint8_t peer_cookie[_Nonnull COOKIE_LENGTH],
                                    const uint8_t *_Nonnull TOX_COUNTED_BY(packet_length) packet, uint16_t packet_length,
                                    const uint8_t expected_peer_id_pk[_Nullable CRYPTO_PUBLIC_KEY_SIZE])
{
    if (packet_length != HANDSHAKE_PACKET_LENGTH) {
        return false;
    }

    uint8_t cookie_plain[COOKIE_DATA_LENGTH] = {0};

    if (open_cookie(c->mem, mono_time, cookie_plain, packet + 1, c->cookie_symmetric_key) != 0) {
        return false;
    }

    if (expected_peer_id_pk != nullptr && !pk_equal(cookie_plain, expected_peer_id_pk)) {
        return false;
    }

    uint8_t cookie_hash[CRYPTO_SHA512_SIZE] = {0};
    crypto_sha512(cookie_hash, packet + 1, COOKIE_LENGTH);

    uint8_t plain[CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_SHA512_SIZE + COOKIE_LENGTH] = {0};
    const int len = decrypt_data(c->mem, cookie_plain, c->self_id_secret_key, packet + 1 + COOKIE_LENGTH,
                                 packet + 1 + COOKIE_LENGTH + CRYPTO_NONCE_SIZE,
                                 HANDSHAKE_PACKET_LENGTH - (1U + COOKIE_LENGTH + CRYPTO_NONCE_SIZE), plain);

    if (len != (int)sizeof(plain)) {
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

static void reset_rtt(Crypto_Connection *_Nonnull conn)
{
    conn->d.rtt_time = DEFAULT_PING_CONNECTION;
    conn->d.average_rtt_time = 0;
}

static int add_ip_port_connection(Net_Crypto *_Nonnull c, int crypt_connection_id, const IP_Port *_Nonnull ip_port)
{
    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    uint8_t new_key[IP_PORT_KEY_SIZE] = {0};
    uint8_t old_key[IP_PORT_KEY_SIZE] = {0};

    if (ip_port->ip.type == IP_TYPE_V4) {
        const IP_Port old_v4 = conn->d.ip_portv4;
        if (!ipport_equal(ip_port, &old_v4)
                && (!ip_is_lan(&old_v4.ip) || ip_is_lan(&ip_port->ip))) {
            ip_port_to_key(ip_port, new_key);
            if (!bs_list_add(&c->ip_port_list, new_key, IP_PORT_KEY_SIZE, crypt_connection_id)) {
                return -1;
            }

            ip_port_to_key(&old_v4, old_key);
            bs_list_remove(&c->ip_port_list, old_key, IP_PORT_KEY_SIZE, crypt_connection_id);
            Crypto_Connection *conn2 = get_crypto_connection(c, crypt_connection_id);
            if (conn2 != nullptr) {
                conn2->d.ip_portv4 = *ip_port;
                reset_rtt(conn2);
            }
            return 0;
        }
    } else if (ip_port->ip.type == IP_TYPE_V6) {
        const IP_Port old_v6 = conn->d.ip_portv6;
        if (!ipport_equal(ip_port, &old_v6)) {
            ip_port_to_key(ip_port, new_key);
            if (!bs_list_add(&c->ip_port_list, new_key, IP_PORT_KEY_SIZE, crypt_connection_id)) {
                return -1;
            }

            ip_port_to_key(&old_v6, old_key);
            bs_list_remove(&c->ip_port_list, old_key, IP_PORT_KEY_SIZE, crypt_connection_id);
            Crypto_Connection *conn2 = get_crypto_connection(c, crypt_connection_id);
            if (conn2 != nullptr) {
                conn2->d.ip_portv6 = *ip_port;
                reset_rtt(conn2);
            }
            return 0;
        }
    }

    return -1;
}

IP_Port crypto_connection_ip_port(const Net_Crypto *c, const Mono_Time *mono_time, int crypt_connection_id)
{
    const IP_Port empty = {0};

    const Crypto_Connection *conn = get_crypto_connection_const(c, crypt_connection_id);

    if (conn == nullptr) {
        return empty;
    }

    const uint64_t current_time = mono_time_get(mono_time);
    bool v6 = false;
    bool v4 = false;

    if ((UDP_DIRECT_TIMEOUT + conn->d.direct_lastrecv_timev4) > current_time) {
        v4 = true;
    }

    if ((UDP_DIRECT_TIMEOUT + conn->d.direct_lastrecv_timev6) > current_time) {
        v6 = true;
    }

    if (v4 && ip_is_lan(&conn->d.ip_portv4.ip)) {
        return conn->d.ip_portv4;
    }

    if (v6 && conn->d.ip_portv6.ip.type == IP_TYPE_V6) {
        return conn->d.ip_portv6;
    }

    if (v4 && conn->d.ip_portv4.ip.type == IP_TYPE_V4) {
        return conn->d.ip_portv4;
    }

    if (ip_is_lan(&conn->d.ip_portv4.ip)) {
        return conn->d.ip_portv4;
    }

    if (conn->d.ip_portv6.ip.type == IP_TYPE_V6) {
        return conn->d.ip_portv6;
    }

    if (conn->d.ip_portv4.ip.type == IP_TYPE_V4) {
        return conn->d.ip_portv4;
    }

    return empty;
}

static int send_packet_to(Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
                          const Mono_Time *_Nonnull mono_time, Networking_Core *_Nonnull net,
                          int crypt_connection_id,
                          const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length == 0) {
        return -1;
    }

    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    const int tcp_num = conn->d.connection_number_tcp;
    const uint64_t direct_attempt_time = conn->d.direct_send_attempt_time;
    bool direct_send_attempt = false;

    const IP_Port ip_port = crypto_connection_ip_port(c, mono_time, crypt_connection_id);

    if (ip_port.ip.type != IP_TYPE_UNSPEC) {
        bool direct_connected = false;
        crypto_connection_status(c, mono_time, crypt_connection_id, &direct_connected, nullptr);

        if (direct_connected) {
            if (sendpacket(net, log, &ip_port, data, length) == (int)length) {
                return 0;
            }

            LOGGER_WARNING(log, "sending packet of length %d failed", length);
            return -1;
        }

        const uint64_t current_time = mono_time_get(mono_time);

        if ((((UDP_DIRECT_TIMEOUT / 2U) + direct_attempt_time) < current_time && length < 96)
                || data[0] == NET_PACKET_COOKIE_REQUEST || data[0] == NET_PACKET_CRYPTO_HS || data[0] == NET_PACKET_CRYPTO_NOISE_HS) {
            if (sendpacket(net, log, &ip_port, data, length) == (int)length) {
                direct_send_attempt = true;
                Crypto_Connection *conn2 = get_crypto_connection(c, crypt_connection_id);
                if (conn2 != nullptr) {
                    conn2->d.direct_send_attempt_time = mono_time_get(mono_time);
                }
            }
        }
    }

    int ret = -1;
    if (c->tcp_c != nullptr) {
        ret = send_packet_tcp_connection(c->tcp_c, log, tcp_num, data, length);
    }

    if (ret == 0) {
        Crypto_Connection *conn3 = get_crypto_connection(c, crypt_connection_id);
        if (conn3 != nullptr) {
            conn3->d.last_tcp_sent = current_time_monotonic(mono_time);
        }
    }

    if (direct_send_attempt) {
        return 0;
    }

    return ret;
}

/*** START: Array Related functions */

static uint32_t num_packets_array(const Packets_Array *_Nonnull array)
{
    return array->buffer_end - array->buffer_start;
}

static bool packets_array_ensure(Packets_Array *_Nonnull array)
{
    if (array->slots != nullptr && array->cap == CRYPTO_PACKET_BUFFER_SIZE) {
        return true;
    }

    if (array->slots != nullptr) {
        return false;
    }

    Packet_Slot *slots = (Packet_Slot *)calloc(CRYPTO_PACKET_BUFFER_SIZE, sizeof(Packet_Slot));
    if (slots == nullptr) {
        return false;
    }

    TOX_SET(array->slots, array->cap, slots, CRYPTO_PACKET_BUFFER_SIZE);
    return true;
}

static int add_data_to_buffer(Packets_Array *_Nonnull array, uint32_t number, const Packet_Data *_Nonnull data)
{
    if (number - array->buffer_start >= CRYPTO_PACKET_BUFFER_SIZE) {
        return -1;
    }

    if (!packets_array_ensure(array) || array->slots == nullptr || array->cap < CRYPTO_PACKET_BUFFER_SIZE) {
        return -1;
    }

    const uint32_t num = number % CRYPTO_PACKET_BUFFER_SIZE;

    if (array->slots[num].data != nullptr) {
        return -1;
    }

    Packet_Data *new_d = (Packet_Data *)calloc(1, sizeof(Packet_Data));

    if (new_d == nullptr) {
        return -1;
    }

    *new_d = *data;
    array->slots[num].data = new_d;

    if (number - array->buffer_start >= num_packets_array(array)) {
        array->buffer_end = number + 1U;
    }

    return 0;
}

static Packet_Data *_Nullable get_data_pointer(Packets_Array *_Nonnull array, uint32_t number, int *_Nonnull out_status)
{
    const uint32_t num_spots = num_packets_array(array);

    if (array->buffer_end - number > num_spots || number - array->buffer_start >= num_spots) {
        *out_status = -1;
        return nullptr;
    }

    if (array->slots == nullptr || array->cap < CRYPTO_PACKET_BUFFER_SIZE) {
        *out_status = 0;
        return nullptr;
    }

    const uint32_t num = number % CRYPTO_PACKET_BUFFER_SIZE;

    if (array->slots[num].data == nullptr) {
        *out_status = 0;
        return nullptr;
    }

    *out_status = 1;
    return array->slots[num].data;
}

static int64_t add_data_end_of_buffer(const Logger *_Nonnull logger, Packets_Array *_Nonnull array,
                                      const Packet_Data *_Nonnull data)
{
    const uint32_t num_spots = num_packets_array(array);

    if (num_spots >= CRYPTO_PACKET_BUFFER_SIZE) {
        LOGGER_WARNING(logger, "crypto packet buffer size exceeded; rejecting packet of length %d", data->length);
        return -1;
    }

    if (!packets_array_ensure(array) || array->slots == nullptr || array->cap < CRYPTO_PACKET_BUFFER_SIZE) {
        return -1;
    }

    const uint32_t id = array->buffer_end;
    const uint32_t slot = id % CRYPTO_PACKET_BUFFER_SIZE;

    Packet_Data *new_d = (Packet_Data *)calloc(1, sizeof(Packet_Data));

    if (new_d == nullptr) {
        LOGGER_ERROR(logger, "packet data allocation failed");
        return -1;
    }

    *new_d = *data;
    free(TOX_TAKE(array->slots[slot].data));
    array->slots[slot].data = new_d;
    ++array->buffer_end;
    return (int64_t)id;
}

static int64_t read_data_beg_buffer(Packets_Array *_Nonnull array, Packet_Data *_Nonnull data)
{
    if (array->buffer_end == array->buffer_start) {
        return -1;
    }

    if (array->slots == nullptr || array->cap < CRYPTO_PACKET_BUFFER_SIZE) {
        return -1;
    }

    const uint32_t num = array->buffer_start % CRYPTO_PACKET_BUFFER_SIZE;
    Packet_Data *d = TOX_TAKE(array->slots[num].data);

    if (d == nullptr) {
        return -1;
    }

    *data = *d;
    free(d);
    const uint32_t id = array->buffer_start;
    ++array->buffer_start;
    return (int64_t)id;
}

static int clear_buffer_until(Packets_Array *_Nonnull array, uint32_t number, uint32_t *_Nonnull num_deleted)
{
    const uint32_t num_spots = num_packets_array(array);

    if (array->buffer_end - number >= num_spots || number - array->buffer_start > num_spots) {
        return -1;
    }

    uint32_t i = array->buffer_start;

    if (array->slots != nullptr && array->cap >= CRYPTO_PACKET_BUFFER_SIZE) {
        for (; i != number; ++i) {
            const uint32_t num = i % CRYPTO_PACKET_BUFFER_SIZE;
            Packet_Data *d = TOX_TAKE(array->slots[num].data);
            if (d != nullptr) {
                free(d);
                ++*num_deleted;
            }
        }
    } else {
        i = number;
    }

    array->buffer_start = i;
    return 0;
}

static void clear_buffer_free(Packets_Array *TOX_EMPTIES _Nonnull array)
{
    const uint32_t cap = array->cap;
    Packet_Slot *slots = TOX_TAKE(array->slots);
    TOX_SET(array->slots, array->cap, nullptr, 0);
    if (slots != nullptr) {
        for (uint32_t i = 0; i < cap; ++i) {
            free(TOX_TAKE(slots[i].data));
        }
        free(TOX_TAKE(slots->data));
        free(slots);
    }
    array->buffer_start = 0;
    array->buffer_end = 0;
}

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

static int generate_request_packet(uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length,
                                   const Packets_Array *_Nonnull recv_array)
{
    if (length == 0) {
        return -1;
    }

    data[0] = PACKET_ID_REQUEST;

    uint16_t cur_len = 1;

    if (recv_array->buffer_start == recv_array->buffer_end) {
        return (int)cur_len;
    }

    if (length <= cur_len) {
        return (int)cur_len;
    }

    uint32_t n = 1;

    for (uint32_t i = recv_array->buffer_start; i != recv_array->buffer_end; ++i) {
        const uint32_t num = i % CRYPTO_PACKET_BUFFER_SIZE;
        const bool is_null = (recv_array->slots == nullptr || recv_array->cap < CRYPTO_PACKET_BUFFER_SIZE ||
                              recv_array->slots[num].data == nullptr);

        if (is_null) {
            data[cur_len] = (uint8_t)n;
            n = 0;
            ++cur_len;

            if (length <= cur_len) {
                return (int)cur_len;
            }
        } else if (n == 255) {
            data[cur_len] = 0;
            n = 0;
            ++cur_len;

            if (length <= cur_len) {
                return (int)cur_len;
            }
        }

        ++n;
    }

    return (int)cur_len;
}

static int handle_request_packet(const Mono_Time *_Nonnull mono_time, Packets_Array *_Nonnull send_array,
                                 const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length,
                                 uint64_t *_Nonnull latest_send_time, uint64_t rtt_time,
                                 uint32_t *_Nonnull num_deleted)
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

    uint16_t pos = 1;
    uint32_t n = 1;
    uint32_t requested = 0;

    const uint64_t temp_time = current_time_monotonic(mono_time);
    uint64_t l_sent_time = 0;

    for (uint32_t i = send_array->buffer_start; i != send_array->buffer_end; ++i) {
        if (pos >= length) {
            break;
        }

        const uint32_t num = i % CRYPTO_PACKET_BUFFER_SIZE;
        const bool has_slots = (send_array->slots != nullptr && send_array->cap >= CRYPTO_PACKET_BUFFER_SIZE);

        if (n == data[pos]) {
            if (has_slots && send_array->slots[num].data != nullptr) {
                const uint64_t sent_time = send_array->slots[num].data->sent_time;

                if ((sent_time + rtt_time) < temp_time) {
                    send_array->slots[num].data->sent_time = 0;
                    send_array->slots[num].data->was_requested = true;
                }
            }

            ++pos;
            n = 1;
            ++requested;
        } else {
            if (has_slots) {
                Packet_Data *d = TOX_TAKE(send_array->slots[num].data);
                if (d != nullptr) {
                    if (!d->was_requested) {
                        l_sent_time = max_u64(l_sent_time, d->sent_time);
                    }
                    free(d);
                    ++*num_deleted;
                }
            }

            if (n == 255) {
                n = 1;

                if (data[pos] != 0) {
                    return -1;
                }

                ++pos;
            } else {
                ++n;
            }
        }
    }

    *latest_send_time = max_u64(*latest_send_time, l_sent_time);

    return (int)requested;
}

/** END: Array Related functions */

#define MAX_DATA_DATA_PACKET_SIZE (MAX_CRYPTO_PACKET_SIZE - (1U + sizeof(uint16_t) + CRYPTO_MAC_SIZE))

static int send_data_packet(Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
                            const Mono_Time *_Nonnull mono_time, Networking_Core *_Nonnull net,
                            int crypt_connection_id,
                            const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    const uint16_t max_length = MAX_DATA_DATA_PACKET_SIZE;

    if (length == 0 || length > max_length) {
        LOGGER_ERROR(log, "zero-length or too large data packet: %d (max: %d)", length, max_length);
        return -1;
    }

    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        LOGGER_ERROR(log, "connection id %d not found", crypt_connection_id);
        return -1;
    }

    const uint16_t packet_size = (uint16_t)(1U + sizeof(uint16_t) + length + CRYPTO_MAC_SIZE);
    uint8_t packet[MAX_CRYPTO_PACKET_SIZE] = {0};
    packet[0] = NET_PACKET_CRYPTO_DATA;
    memcpy(packet + 1, conn->d.send_nonce + (CRYPTO_NONCE_SIZE - sizeof(uint16_t)), sizeof(uint16_t));

    int len = 0;
    if (conn->d.noise_handshake_enabled) {
        len = encrypt_data_symmetric_xaead(conn->d.send_key, conn->d.send_nonce, data, length,
                                           packet + 1 + sizeof(uint16_t), nullptr, 0);
    } else {
        len = encrypt_data_symmetric(c->mem, conn->d.shared_key, conn->d.send_nonce, data, length,
                                     packet + 1 + sizeof(uint16_t));
    }

    if (len < 0 || (uint32_t)len + 1U + sizeof(uint16_t) != packet_size) {
        LOGGER_ERROR(log, "encryption failed: %d", len);
        return -1;
    }

    increment_nonce(conn->d.send_nonce);

    return send_packet_to(c, log, mono_time, net, crypt_connection_id, packet, packet_size);
}

static int send_data_packet_helper(Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
                                   const Mono_Time *_Nonnull mono_time, Networking_Core *_Nonnull net,
                                   int crypt_connection_id, uint32_t buffer_start, uint32_t num,
                                   const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length == 0 || length > MAX_CRYPTO_DATA_SIZE) {
        LOGGER_ERROR(log, "zero-length or too large data packet: %d (max: %d)", length, (int)MAX_CRYPTO_PACKET_SIZE);
        return -1;
    }

    num = net_htonl(num);
    buffer_start = net_htonl(buffer_start);
    const uint16_t padding_length = (uint16_t)((MAX_CRYPTO_DATA_SIZE - length) % CRYPTO_MAX_PADDING);
    const uint16_t packet_size = (uint16_t)(sizeof(uint32_t) + sizeof(uint32_t) + padding_length + length);
    uint8_t packet[MAX_DATA_DATA_PACKET_SIZE] = {0};
    memcpy(packet, &buffer_start, sizeof(uint32_t));
    memcpy(packet + sizeof(uint32_t), &num, sizeof(uint32_t));
    memzero(packet + (sizeof(uint32_t) * 2), padding_length);
    memcpy(packet + (sizeof(uint32_t) * 2) + padding_length, data, length);

    return send_data_packet(c, log, mono_time, net, crypt_connection_id, packet, packet_size);
}

static int reset_max_speed_reached(Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
                                   const Mono_Time *_Nonnull mono_time, Networking_Core *_Nonnull net,
                                   int crypt_connection_id)
{
    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    if (conn->d.maximum_speed_reached) {
        const uint32_t packet_num = conn->send_array.buffer_end - 1U;
        const uint32_t recv_start = conn->recv_array.buffer_start;
        int ret = 0;
        Packet_Data *dt = get_data_pointer(&conn->send_array, packet_num, &ret);

        if (ret == 1 && dt != nullptr && dt->sent_time == 0) {
            uint8_t copy[MAX_CRYPTO_DATA_SIZE] = {0};
            const uint16_t copy_len = dt->length;
            if (copy_len == 0 || copy_len > MAX_CRYPTO_DATA_SIZE) {
                return -1;
            }
            memcpy(copy, dt->data, copy_len);

            if (send_data_packet_helper(c, log, mono_time, net, crypt_connection_id, recv_start, packet_num,
                                        copy, copy_len) != 0) {
                return -1;
            }

            Crypto_Connection *conn2 = get_crypto_connection(c, crypt_connection_id);
            if (conn2 != nullptr) {
                int ret2 = 0;
                Packet_Data *dt2 = get_data_pointer(&conn2->send_array, packet_num, &ret2);
                if (ret2 == 1 && dt2 != nullptr) {
                    dt2->sent_time = current_time_monotonic(mono_time);
                }
                conn2->d.maximum_speed_reached = false;
            }
        } else {
            conn->d.maximum_speed_reached = false;
        }
    }

    return 0;
}

static int64_t send_lossless_packet(Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
                                    const Mono_Time *_Nonnull mono_time, Networking_Core *_Nonnull net,
                                    int crypt_connection_id,
                                    const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length,
                                    bool congestion_control)
{
    if (length == 0 || length > MAX_CRYPTO_DATA_SIZE) {
        LOGGER_ERROR(log, "rejecting too large (or empty) packet of size %d on crypt connection %d", length,
                     crypt_connection_id);
        return -1;
    }

    if (get_crypto_connection(c, crypt_connection_id) == nullptr) {
        return -1;
    }

    reset_max_speed_reached(c, log, mono_time, net, crypt_connection_id);

    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);
    if (conn == nullptr) {
        return -1;
    }

    if (conn->d.maximum_speed_reached && congestion_control) {
        LOGGER_INFO(log, "congestion control: maximum speed reached on crypt connection %d", crypt_connection_id);
        return -1;
    }

    Packet_Data dt = {0};
    dt.sent_time = 0;
    dt.was_requested = false;
    dt.length = length;
    memcpy(dt.data, data, length);
    const int64_t packet_num = add_data_end_of_buffer(log, &conn->send_array, &dt);

    if (packet_num == -1) {
        return -1;
    }

    ++conn->d.packets_unconfirmed;

    if (!congestion_control && conn->d.maximum_speed_reached) {
        return packet_num;
    }

    const uint32_t recv_start = conn->recv_array.buffer_start;

    if (send_data_packet_helper(c, log, mono_time, net, crypt_connection_id, recv_start, (uint32_t)packet_num, data, length) == 0) {
        Crypto_Connection *conn2 = get_crypto_connection(c, crypt_connection_id);
        if (conn2 != nullptr) {
            int ret = 0;
            Packet_Data *dt1 = get_data_pointer(&conn2->send_array, (uint32_t)packet_num, &ret);
            if (ret == 1 && dt1 != nullptr) {
                dt1->sent_time = current_time_monotonic(mono_time);
            }
        }
    } else {
        Crypto_Connection *conn2 = get_crypto_connection(c, crypt_connection_id);
        if (conn2 != nullptr) {
            conn2->d.maximum_speed_reached = true;
        }
        LOGGER_DEBUG(log, "send_data_packet failed (packet_num = %ld)", (long)packet_num);
    }

    return packet_num;
}

static uint16_t get_nonce_uint16(const uint8_t nonce[_Nonnull CRYPTO_NONCE_SIZE])
{
    uint16_t num = 0;
    memcpy(&num, nonce + (CRYPTO_NONCE_SIZE - sizeof(uint16_t)), sizeof(uint16_t));
    return net_ntohs(num);
}

#define DATA_NUM_THRESHOLD 21845U

static int handle_data_packet(Net_Crypto *_Nonnull c, int crypt_connection_id,
                              uint8_t data[_Nonnull MAX_DATA_DATA_PACKET_SIZE],
                              const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length)
{
    const uint16_t crypto_packet_overhead = 1U + sizeof(uint16_t) + CRYPTO_MAC_SIZE;

    if (length <= crypto_packet_overhead || length > MAX_CRYPTO_PACKET_SIZE) {
        return -1;
    }

    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    uint8_t nonce[CRYPTO_NONCE_SIZE] = {0};
    memcpy(nonce, conn->d.recv_nonce, CRYPTO_NONCE_SIZE);
    const uint16_t num_cur_nonce = get_nonce_uint16(nonce);
    uint16_t num = 0;
    net_unpack_u16(packet + 1, &num);
    const uint16_t diff = (uint16_t)(num - num_cur_nonce);
    increment_nonce_number(nonce, diff);

    int len = 0;
    if (conn->d.noise_handshake_enabled) {
        len = decrypt_data_symmetric_xaead(conn->d.recv_key, nonce, packet + 1 + sizeof(uint16_t),
                                           length - (1U + sizeof(uint16_t)), data, nullptr, 0);
    } else {
        len = decrypt_data_symmetric(c->mem, conn->d.shared_key, nonce, packet + 1 + sizeof(uint16_t),
                                     length - (1U + sizeof(uint16_t)), data);
    }

    if (len < 0 || (uint32_t)len != (uint32_t)(length - crypto_packet_overhead)) {
        return -1;
    }

    if (diff > DATA_NUM_THRESHOLD * 2U) {
        increment_nonce_number(conn->d.recv_nonce, DATA_NUM_THRESHOLD);
    }

    return len;
}

static int send_request_packet(Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
                               const Mono_Time *_Nonnull mono_time, Networking_Core *_Nonnull net,
                               int crypt_connection_id)
{
    const Crypto_Connection *conn = get_crypto_connection_const(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    const uint32_t recv_start = conn->recv_array.buffer_start;
    const uint32_t send_end = conn->send_array.buffer_end;
    uint8_t data[MAX_CRYPTO_DATA_SIZE] = {0};
    const int len = generate_request_packet(data, sizeof(data), &conn->recv_array);

    if (len <= 0 || (uint32_t)len > sizeof(data)) {
        return -1;
    }

    return send_data_packet_helper(c, log, mono_time, net, crypt_connection_id, recv_start, send_end,
                                   data, (uint16_t)len);
}

static bool send_requested_packets(Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
                                   const Mono_Time *_Nonnull mono_time, Networking_Core *_Nonnull net,
                                   int crypt_connection_id, uint32_t max_num, uint32_t *_Nonnull num_sent)
{
    if (max_num == 0) {
        return false;
    }

    const Crypto_Connection *conn0 = get_crypto_connection_const(c, crypt_connection_id);

    if (conn0 == nullptr) {
        return false;
    }

    const uint64_t temp_time = current_time_monotonic(mono_time);
    const uint32_t array_size = num_packets_array(&conn0->send_array);
    const uint32_t base_start = conn0->send_array.buffer_start;
    uint32_t sent = 0;

    for (uint32_t i = 0; i < array_size; ++i) {
        Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);
        if (conn == nullptr) {
            return false;
        }

        const uint32_t packet_num = i + base_start;
        const uint32_t recv_start = conn->recv_array.buffer_start;
        int ret = 0;
        Packet_Data *dt = get_data_pointer(&conn->send_array, packet_num, &ret);

        if (ret == -1) {
            return false;
        }

        if (ret == 0 || dt == nullptr || dt->sent_time != 0) {
            continue;
        }

        uint8_t copy[MAX_CRYPTO_DATA_SIZE] = {0};
        const uint16_t copy_len = dt->length;
        if (copy_len == 0 || copy_len > MAX_CRYPTO_DATA_SIZE) {
            continue;
        }
        memcpy(copy, dt->data, copy_len);

        if (send_data_packet_helper(c, log, mono_time, net, crypt_connection_id, recv_start, packet_num,
                                    copy, copy_len) == 0) {
            Crypto_Connection *conn2 = get_crypto_connection(c, crypt_connection_id);
            if (conn2 != nullptr) {
                int ret2 = 0;
                Packet_Data *dt2 = get_data_pointer(&conn2->send_array, packet_num, &ret2);
                if (ret2 == 1 && dt2 != nullptr) {
                    dt2->sent_time = temp_time;
                }
            }
            ++sent;
        }

        if (sent >= max_num) {
            break;
        }
    }

    *num_sent = sent;
    return true;
}

static int new_temp_packet(Net_Crypto *_Nonnull c, int crypt_connection_id,
                           const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length)
{
    if (length == 0 || length > MAX_CRYPTO_PACKET_SIZE) {
        return -1;
    }

    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    uint8_t *temp_packet = (uint8_t *)calloc(length, 1);

    if (temp_packet == nullptr) {
        return -1;
    }

    memcpy(temp_packet, packet, length);
    uint8_t *old = TOX_TAKE(conn->temp_packet);
    TOX_SET(conn->temp_packet, conn->temp_packet_length, temp_packet, length);
    free(old);
    conn->d.temp_packet_sent_time = 0;
    conn->d.temp_packet_num_sent = 0;
    return 0;
}

static int clear_temp_packet(Net_Crypto *_Nonnull c, int crypt_connection_id)
{
    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    uint8_t *old = TOX_TAKE(conn->temp_packet);
    TOX_SET(conn->temp_packet, conn->temp_packet_length, nullptr, 0);
    free(old);
    conn->d.temp_packet_sent_time = 0;
    conn->d.temp_packet_num_sent = 0;
    return 0;
}

static int send_temp_packet(Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
                            const Mono_Time *_Nonnull mono_time, Networking_Core *_Nonnull net,
                            int crypt_connection_id)
{
    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr || conn->temp_packet == nullptr || conn->temp_packet_length == 0
            || conn->temp_packet_length > MAX_CRYPTO_PACKET_SIZE) {
        return -1;
    }

    uint8_t copy[MAX_CRYPTO_PACKET_SIZE] = {0};
    const uint16_t copy_len = conn->temp_packet_length;
    memcpy(copy, conn->temp_packet, copy_len);

    if (send_packet_to(c, log, mono_time, net, crypt_connection_id, copy, copy_len) != 0) {
        return -1;
    }

    Crypto_Connection *conn2 = get_crypto_connection(c, crypt_connection_id);
    if (conn2 != nullptr) {
        conn2->d.temp_packet_sent_time = current_time_monotonic(mono_time);
        ++conn2->d.temp_packet_num_sent;
    }
    return 0;
}

static int create_send_handshake(Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
                                 const Mono_Time *_Nonnull mono_time, Networking_Core *_Nonnull net,
                                 int crypt_connection_id,
                                 const uint8_t cookie[_Nonnull COOKIE_LENGTH],
                                 const uint8_t dht_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    uint8_t cookie_plain[COOKIE_DATA_LENGTH] = {0};

    if (open_cookie(c->mem, mono_time, cookie_plain, cookie, c->cookie_symmetric_key) == 0) {
        return -1;
    }

    if (conn->d.noise_handshake_enabled && conn->noise_handshake != nullptr) {
        LOGGER_DEBUG(log, "conn->noise_handshake->initiator: %d", conn->noise_handshake->initiator);
        Noise_Handshake nh_copy = *conn->noise_handshake;
        if (nh_copy.initiator) {
            uint8_t handshake_packet[NOISE_HANDSHAKE_PACKET_LENGTH_INITIATOR] = {0};

            if (create_noise_initiator_handshake(c, log, mono_time, handshake_packet, cookie, dht_public_key, &nh_copy) != (int)sizeof(handshake_packet)) {
                noise_handshake_wipe(&nh_copy);
                return -1;
            }

            *conn->noise_handshake = nh_copy;
            noise_handshake_wipe(&nh_copy);

            if (new_temp_packet(c, crypt_connection_id, handshake_packet, sizeof(handshake_packet)) != 0) {
                return -1;
            }
        } else {
            uint8_t handshake_packet[NOISE_HANDSHAKE_PACKET_LENGTH_RESPONDER] = {0};

            if (create_noise_responder_handshake(c, log, handshake_packet, cookie, &nh_copy) != (int)sizeof(handshake_packet)) {
                noise_handshake_wipe(&nh_copy);
                return -1;
            }

            *conn->noise_handshake = nh_copy;
            noise_handshake_wipe(&nh_copy);

            if (new_temp_packet(c, crypt_connection_id, handshake_packet, sizeof(handshake_packet)) != 0) {
                return -1;
            }
        }
    } else if (c->handshake_mode != CRYPTO_HANDSHAKE_MODE_NOISE_ONLY) {
        uint8_t handshake_packet[HANDSHAKE_PACKET_LENGTH] = {0};

        if (create_legacy_handshake(c, mono_time, handshake_packet, cookie, conn->d.send_nonce,
                                    conn->d.ephemeral_public_key, conn->d.peer_id_public_key,
                                    dht_public_key) != (int)sizeof(handshake_packet)) {
            return -1;
        }

        if (new_temp_packet(c, crypt_connection_id, handshake_packet, sizeof(handshake_packet)) != 0) {
            return -1;
        }
    } else {
        return -1;
    }

    send_temp_packet(c, log, mono_time, net, crypt_connection_id);
    return 0;
}

static int send_kill_packet(Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
                            const Mono_Time *_Nonnull mono_time, Networking_Core *_Nonnull net,
                            int crypt_connection_id)
{
    const Crypto_Connection *conn = get_crypto_connection_const(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    const uint32_t recv_start = conn->recv_array.buffer_start;
    const uint32_t send_end = conn->send_array.buffer_end;
    const uint8_t kill_packet[1] = {PACKET_ID_KILL};

    return send_data_packet_helper(c, log, mono_time, net, crypt_connection_id, recv_start, send_end,
                                   kill_packet, sizeof(kill_packet));
}

static void connection_kill(Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
                            const Mono_Time *_Nonnull mono_time, Networking_Core *_Nonnull net,
                            int crypt_connection_id)
{
    const Crypto_Connection *conn = get_crypto_connection_const(c, crypt_connection_id);

    if (conn == nullptr) {
        return;
    }

    if (conn->d.has_callback) {
        Net_Crypto_Event ev = {0};
        ev.type = NET_CRYPTO_EVENT_STATUS;
        ev.id = conn->d.callback_id;
        ev.status = false;
        nc_push_event(c, &ev);
    }

    crypto_kill(c, log, mono_time, net, crypt_connection_id);
}

static void confirm_packets(Crypto_Connection *_Nonnull conn, uint32_t num_packets)
{
    conn->d.packets_confirmed += num_packets;
    conn->d.packets_unconfirmed -= num_packets;
}

static int handle_data_packet_core(Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
                                   const Mono_Time *_Nonnull mono_time, Networking_Core *_Nonnull net,
                                   int crypt_connection_id,
                                   const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length,
                                   bool udp)
{
    if (length > MAX_CRYPTO_PACKET_SIZE || length <= CRYPTO_DATA_PACKET_MIN_SIZE) {
        return -1;
    }

    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    uint8_t data[MAX_DATA_DATA_PACKET_SIZE] = {0};
    const int len = handle_data_packet(c, crypt_connection_id, data, packet, length);

    conn = get_crypto_connection(c, crypt_connection_id);
    if (conn == nullptr) {
        return -1;
    }

    if (len <= (int)(sizeof(uint32_t) * 2U) || (uint32_t)len > sizeof(data)) {
        char log_id_public[TOX_BYTES_TO_STRING_BUF_SIZE] = {0};
        bytes_to_string(conn->d.peer_id_public_key, CRYPTO_PUBLIC_KEY_SIZE, log_id_public, sizeof(log_id_public));
        LOGGER_DEBUG(log, "decryption failure: crypt_connection_id: %d, conn->status: %u, peer_id_public_key: %s",
                     crypt_connection_id, (unsigned int)conn->d.status, log_id_public);
        return -1;
    }

    uint32_t buffer_start = 0;
    uint32_t num = 0;
    memcpy(&buffer_start, data, sizeof(uint32_t));
    memcpy(&num, data + sizeof(uint32_t), sizeof(uint32_t));
    buffer_start = net_ntohl(buffer_start);
    num = net_ntohl(num);

    uint64_t rtt_calc_time = 0;

    if (buffer_start != conn->send_array.buffer_start) {
        int pt_ret = 0;
        Packet_Data *packet_time = get_data_pointer(&conn->send_array, conn->send_array.buffer_start, &pt_ret);

        if (pt_ret == 1 && packet_time != nullptr) {
            rtt_calc_time = packet_time->was_requested ? 0 : packet_time->sent_time;
        }

        uint32_t num_confirmed = 0;

        if (clear_buffer_until(&conn->send_array, buffer_start, &num_confirmed) != 0) {
            return -1;
        }

        confirm_packets(conn, num_confirmed);
    }

    uint16_t offset = (uint16_t)(sizeof(uint32_t) * 2U);
    uint16_t real_length = (uint16_t)((uint32_t)len - offset);

    while (data[offset] == 0) {
        ++offset;
        --real_length;

        if (real_length == 0 || offset >= sizeof(data)) {
            return -1;
        }
    }

    const uint8_t pkt_type = data[offset];

    if (pkt_type == PACKET_ID_KILL) {
        LOGGER_DEBUG(log, "kill packet received, crypt_connection_id: %d, conn->status: %u",
                     crypt_connection_id, (unsigned int)conn->d.status);
        connection_kill(c, log, mono_time, net, crypt_connection_id);
        return 0;
    }

    if (conn->d.status == CRYPTO_CONN_NOT_CONFIRMED) {
        const bool has_cb = conn->d.has_callback;
        const int cb_id = conn->d.callback_id;
        clear_temp_packet(c, crypt_connection_id);
        conn = get_crypto_connection(c, crypt_connection_id);
        if (conn == nullptr) {
            return -1;
        }
        conn->d.status = CRYPTO_CONN_ESTABLISHED;
        conn->d.last_received_time = mono_time_get(mono_time);
        crypto_memzero(conn->d.ephemeral_secret_key, CRYPTO_SECRET_KEY_SIZE);

        if (has_cb) {
            Net_Crypto_Event ev = {0};
            ev.type = NET_CRYPTO_EVENT_STATUS;
            ev.id = cb_id;
            ev.status = true;
            nc_push_event(c, &ev);
        }
    }

    conn = get_crypto_connection(c, crypt_connection_id);
    if (conn == nullptr) {
        return -1;
    }

    if (pkt_type == PACKET_ID_REQUEST) {
        uint64_t rtt_time = 0;

        if (udp) {
            rtt_time = max_u64(conn->d.rtt_time, conn->d.average_rtt_time);
        } else {
            rtt_time = DEFAULT_TCP_PING_CONNECTION;
        }

        uint32_t num_confirmed = 0;
        const int requested = handle_request_packet(mono_time, &conn->send_array, data + offset, real_length,
                              &rtt_calc_time, rtt_time, &num_confirmed);
        confirm_packets(conn, num_confirmed);

        if (requested == -1) {
            return -1;
        }

        set_buffer_end(&conn->recv_array, num);
    } else if (pkt_type >= PACKET_ID_RANGE_LOSSLESS_START && pkt_type <= PACKET_ID_RANGE_LOSSLESS_END) {
        if (real_length > MAX_CRYPTO_DATA_SIZE) {
            return -1;
        }

        Packet_Data dt = {0};
        dt.length = real_length;
        memcpy(dt.data, data + offset, real_length);

        if (add_data_to_buffer(&conn->recv_array, num, &dt) != 0) {
            return -1;
        }

        conn->d.last_received_time = mono_time_get(mono_time);

        while (true) {
            conn = get_crypto_connection(c, crypt_connection_id);
            if (conn == nullptr) {
                return -1;
            }

            const int64_t ret = read_data_beg_buffer(&conn->recv_array, &dt);

            if (ret == -1) {
                break;
            }

            if (conn->d.has_callback && dt.length <= MAX_PACKET_SIZE) {
                Net_Crypto_Event ev = {0};
                ev.type = NET_CRYPTO_EVENT_DATA;
                ev.id = conn->d.callback_id;
                ev.length = dt.length;
                memcpy(ev.data, dt.data, dt.length);
                nc_push_event(c, &ev);
            }
        }

        conn = get_crypto_connection(c, crypt_connection_id);
        if (conn == nullptr) {
            return -1;
        }

        ++conn->d.packet_counter;
    } else if (pkt_type >= PACKET_ID_RANGE_LOSSY_START && pkt_type <= PACKET_ID_RANGE_LOSSY_END) {
        set_buffer_end(&conn->recv_array, num);

        if (conn->d.has_callback && real_length <= MAX_PACKET_SIZE) {
            Net_Crypto_Event ev = {0};
            ev.type = NET_CRYPTO_EVENT_LOSSY_DATA;
            ev.id = conn->d.callback_id;
            ev.length = real_length;
            memcpy(ev.data, data + offset, real_length);
            nc_push_event(c, &ev);
        }
    } else {
        return -1;
    }

    conn = get_crypto_connection(c, crypt_connection_id);
    if (conn == nullptr) {
        return -1;
    }

    if (rtt_calc_time != 0) {
        const uint64_t rtt_time = current_time_monotonic(mono_time) - rtt_calc_time;

        if (rtt_time < conn->d.rtt_time) {
            conn->d.rtt_time = rtt_time;
        }

        conn->d.average_rtt_time = conn->d.average_rtt_time == 0 ? rtt_time : (conn->d.average_rtt_time * 7U + rtt_time) / 8U;
    }

    return 0;
}

static int handle_packet_cookie_response(Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
        const Mono_Time *_Nonnull mono_time, Networking_Core *_Nonnull net,
        int crypt_connection_id,
        const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length)
{
    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    if (conn->d.status != CRYPTO_CONN_COOKIE_REQUESTING) {
        return -1;
    }

    uint8_t cookie[COOKIE_LENGTH] = {0};
    uint64_t number = 0;

    if (handle_cookie_response(c->mem, cookie, &number, packet, length, conn->d.shared_key) != (int)sizeof(cookie)) {
        return -1;
    }

    if (number != conn->d.cookie_request_number) {
        return -1;
    }

    uint8_t peer_dht_pk[CRYPTO_PUBLIC_KEY_SIZE] = {0};
    memcpy(peer_dht_pk, conn->d.peer_dht_public_key, CRYPTO_PUBLIC_KEY_SIZE);

    if (conn->noise_handshake != nullptr) {
        if (conn->noise_handshake->initiator) {
            LOGGER_DEBUG(log, "initiator: sending the Noise handshake");
            if (create_send_handshake(c, log, mono_time, net, crypt_connection_id, cookie, peer_dht_pk) != 0) {
                return -1;
            }
        } else {
            return -1;
        }
    } else if (c->handshake_mode != CRYPTO_HANDSHAKE_MODE_NOISE_ONLY) {
        if (create_send_handshake(c, log, mono_time, net, crypt_connection_id, cookie, peer_dht_pk) != 0) {
            return -1;
        }
    } else {
        return -1;
    }

    conn = get_crypto_connection(c, crypt_connection_id);
    if (conn != nullptr) {
        conn->d.status = CRYPTO_CONN_HANDSHAKE_SENT;
    }
    return 0;
}

static int noise_respond_to_initiator(Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
                                      const Mono_Time *_Nonnull mono_time, Networking_Core *_Nonnull net,
                                      int crypt_connection_id,
                                      const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length,
                                      uint8_t dht_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                      uint8_t cookie[_Nonnull COOKIE_LENGTH])
{
    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr || conn->noise_handshake == nullptr) {
        return -1;
    }

    Noise_Handshake scratch = {0};

    if (!handle_noise_initiator_handshake(c, log, mono_time, dht_public_key, cookie, packet, length, &scratch)) {
        noise_handshake_wipe(&scratch);
        return -1;
    }

    if (!pk_equal(scratch.remote_static, conn->d.peer_id_public_key)) {
        noise_handshake_wipe(&scratch);
        return -1;
    }

    if (!pk_equal(dht_public_key, conn->d.peer_dht_public_key)) {
        noise_handshake_wipe(&scratch);
        return 0;
    }

    if (conn->noise_handshake->initiator) {
        const int cmp = noise_simultaneous_open(c, conn->noise_handshake);
        if (cmp == 0) {
            LOGGER_WARNING(log, "simultaneous open: peer has our public key, rejecting");
            noise_handshake_wipe(&scratch);
            return -1;
        }
        if (cmp > 0) {
            LOGGER_DEBUG(log, "simultaneous open: staying the initiator");
            noise_handshake_wipe(&scratch);
            return 1;
        }
        LOGGER_DEBUG(log, "simultaneous open: becoming the responder");
    }

    *conn->noise_handshake = scratch;
    noise_handshake_wipe(&scratch);

    if (create_send_handshake(c, log, mono_time, net, crypt_connection_id, cookie, dht_public_key) != 0) {
        return -1;
    }

    conn = get_crypto_connection(c, crypt_connection_id);
    if (conn != nullptr) {
        conn->d.status = CRYPTO_CONN_HANDSHAKE_SENT;
    }
    return 0;
}

static int handle_noise_hs(Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
                           const Mono_Time *_Nonnull mono_time, Networking_Core *_Nonnull net,
                           int crypt_connection_id,
                           const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length,
                           uint8_t dht_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                           uint8_t cookie[_Nonnull COOKIE_LENGTH])
{
    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);
    if (conn == nullptr || conn->noise_handshake == nullptr) {
        return -1;
    }

    if (packet[0] == NET_PACKET_CRYPTO_HS
            && c->handshake_mode == CRYPTO_HANDSHAKE_MODE_NOISE_BOTH) {
        uint8_t peer_id_public_key[CRYPTO_PUBLIC_KEY_SIZE] = {0};
        if (!handle_legacy_handshake(c, mono_time, conn->d.recv_nonce, conn->d.peer_ephemeral_public_key,
                                     peer_id_public_key, dht_public_key, cookie,
                                     packet, length, conn->d.peer_id_public_key)) {
            return -1;
        }
        noise_handshake_free(TOX_TAKE(conn->noise_handshake));
        conn->d.noise_handshake_enabled = false;
        crypto_new_keypair(c->rng, conn->d.ephemeral_public_key, conn->d.ephemeral_secret_key);
        random_nonce(c->rng, conn->d.send_nonce);
        conn->d.legacy_ephemeral_keys_set = true;
        return 0;
    }

    if (length < 2 || packet[1] != NOISE_PROTOCOL_VERSION) {
        LOGGER_DEBUG(log, "Noise: version mismatch (got 0x%02x, expected 0x%02x)",
                     (unsigned int)(length >= 2 ? packet[1] : 0), (unsigned int)NOISE_PROTOCOL_VERSION);
        return -1;
    }

    if (length == NOISE_HANDSHAKE_PACKET_LENGTH_INITIATOR) {
        return noise_respond_to_initiator(c, log, mono_time, net, crypt_connection_id, packet, length, dht_public_key, cookie);
    }

    if (length != NOISE_HANDSHAKE_PACKET_LENGTH_RESPONDER) {
        return -1;
    }

    if (!conn->noise_handshake->initiator) {
        LOGGER_DEBUG(log, "responder: dropping a responder packet");
        return -1;
    }

    LOGGER_DEBUG(log, "initiator: got the responder's reply");
    Noise_Handshake scratch = *conn->noise_handshake;

    if (!handle_noise_responder_handshake(c, log, mono_time, dht_public_key, packet, length, &scratch)) {
        noise_handshake_wipe(&scratch);
        return -1;
    }

    *conn->noise_handshake = scratch;
    noise_handshake_wipe(&scratch);
    return 0;
}

static int handle_packet_crypto_hs(Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
                                   const Mono_Time *_Nonnull mono_time, Networking_Core *_Nonnull net,
                                   int crypt_connection_id,
                                   const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length)
{
    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);
    if (conn == nullptr) {
        return -1;
    }

    if (conn->noise_handshake != nullptr) {
        if (conn->d.status != CRYPTO_CONN_COOKIE_REQUESTING
                && conn->d.status != CRYPTO_CONN_HANDSHAKE_SENT) {
            return -1;
        }
    } else {
        if (conn->d.status != CRYPTO_CONN_COOKIE_REQUESTING
                && conn->d.status != CRYPTO_CONN_HANDSHAKE_SENT
                && conn->d.status != CRYPTO_CONN_NOT_CONFIRMED) {
            return -1;
        }
    }

    const bool should_reply = (conn->d.status == CRYPTO_CONN_COOKIE_REQUESTING || conn->d.noise_handshake_enabled);

    uint8_t dht_public_key[CRYPTO_PUBLIC_KEY_SIZE] = {0};
    uint8_t cookie[COOKIE_LENGTH] = {0};

    if (conn->d.noise_handshake_enabled) {
        if (handle_noise_hs(c, log, mono_time, net, crypt_connection_id, packet, length, dht_public_key, cookie) != 0) {
            return -1;
        }
    } else {
        uint8_t peer_id_public_key[CRYPTO_PUBLIC_KEY_SIZE] = {0};
        if (!handle_legacy_handshake(c, mono_time, conn->d.recv_nonce, conn->d.peer_ephemeral_public_key,
                                     peer_id_public_key, dht_public_key, cookie,
                                     packet, length, conn->d.peer_id_public_key)) {
            return -1;
        }
    }

    conn = get_crypto_connection(c, crypt_connection_id);
    if (conn == nullptr) {
        return -1;
    }

    if (pk_equal(dht_public_key, conn->d.peer_dht_public_key)) {
        if (conn->d.noise_handshake_enabled && conn->noise_handshake != nullptr) {
            conn->d.status = CRYPTO_CONN_NOT_CONFIRMED;
            noise_split_and_cleanup(conn);
        } else {
            if (encrypt_precompute(conn->d.peer_ephemeral_public_key, conn->d.ephemeral_secret_key, conn->d.shared_key) != 0) {
                return -1;
            }

            if (should_reply && create_send_handshake(c, log, mono_time, net, crypt_connection_id, cookie, dht_public_key) != 0) {
                return -1;
            }

            conn = get_crypto_connection(c, crypt_connection_id);
            if (conn != nullptr) {
                conn->d.status = CRYPTO_CONN_NOT_CONFIRMED;
            }
        }
    } else {
        if (conn->d.has_callback) {
            Net_Crypto_Event ev = {0};
            ev.type = NET_CRYPTO_EVENT_DHT_PK;
            ev.id = conn->d.callback_id;
            memcpy(ev.dht_public_key, dht_public_key, CRYPTO_PUBLIC_KEY_SIZE);
            nc_push_event(c, &ev);
        }
    }

    return 0;
}

static int handle_packet_crypto_data(Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
                                     const Mono_Time *_Nonnull mono_time, Networking_Core *_Nonnull net,
                                     int crypt_connection_id,
                                     const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length,
                                     bool udp)
{
    const Crypto_Connection *conn = get_crypto_connection_const(c, crypt_connection_id);
    if (conn == nullptr) {
        return -1;
    }

    if (conn->d.status != CRYPTO_CONN_NOT_CONFIRMED && conn->d.status != CRYPTO_CONN_ESTABLISHED) {
        return -1;
    }

    return handle_data_packet_core(c, log, mono_time, net, crypt_connection_id, packet, length, udp);
}

static int handle_packet_connection(Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
                                    const Mono_Time *_Nonnull mono_time, Networking_Core *_Nonnull net,
                                    int crypt_connection_id,
                                    const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length,
                                    bool udp)
{
    if (length == 0 || length > MAX_CRYPTO_PACKET_SIZE) {
        return -1;
    }

    switch (packet[0]) {
        case NET_PACKET_COOKIE_RESPONSE:
            return handle_packet_cookie_response(c, log, mono_time, net, crypt_connection_id, packet, length);

        case NET_PACKET_CRYPTO_HS:
        case NET_PACKET_CRYPTO_NOISE_HS:
            return handle_packet_crypto_hs(c, log, mono_time, net, crypt_connection_id, packet, length);

        case NET_PACKET_CRYPTO_DATA:
            return handle_packet_crypto_data(c, log, mono_time, net, crypt_connection_id, packet, length, udp);

        default:
            return -1;
    }
}

static void cleanup_crypto_connection_owned(Crypto_Connection *TOX_EMPTIES _Nonnull conn)
{
    noise_handshake_free(TOX_TAKE(conn->noise_handshake));
    uint8_t *old_tp = TOX_TAKE(conn->temp_packet);
    TOX_SET(conn->temp_packet, conn->temp_packet_length, nullptr, 0);
    free(old_tp);
    clear_buffer_free(&conn->send_array);
    clear_buffer_free(&conn->recv_array);
    crypto_conn_data_wipe(&conn->d);
}

static void move_crypto_connection(Crypto_Connection *_Nonnull dst, Crypto_Connection *TOX_EMPTIES _Nonnull src)
{
    dst->d = src->d;
    noise_handshake_free(TOX_TAKE(dst->noise_handshake));
    dst->noise_handshake = TOX_TAKE(src->noise_handshake);

    uint8_t *tp = TOX_TAKE(src->temp_packet);
    const uint16_t tpl = src->temp_packet_length;
    TOX_SET(src->temp_packet, src->temp_packet_length, nullptr, 0);
    uint8_t *old_tp = TOX_TAKE(dst->temp_packet);
    TOX_SET(dst->temp_packet, dst->temp_packet_length, tp, tpl);
    free(old_tp);

    clear_buffer_free(&dst->send_array);
    Packet_Slot *ss = TOX_TAKE(src->send_array.slots);
    const uint32_t sc = src->send_array.cap;
    const uint32_t sstart = src->send_array.buffer_start;
    const uint32_t send = src->send_array.buffer_end;
    TOX_SET(src->send_array.slots, src->send_array.cap, nullptr, 0);
    TOX_SET(dst->send_array.slots, dst->send_array.cap, ss, sc);
    dst->send_array.buffer_start = sstart;
    dst->send_array.buffer_end = send;

    clear_buffer_free(&dst->recv_array);
    Packet_Slot *rs = TOX_TAKE(src->recv_array.slots);
    const uint32_t rc = src->recv_array.cap;
    const uint32_t rstart = src->recv_array.buffer_start;
    const uint32_t rend = src->recv_array.buffer_end;
    TOX_SET(src->recv_array.slots, src->recv_array.cap, nullptr, 0);
    TOX_SET(dst->recv_array.slots, dst->recv_array.cap, rs, rc);
    dst->recv_array.buffer_start = rstart;
    dst->recv_array.buffer_end = rend;

    crypto_conn_data_wipe(&src->d);
}

static int realloc_cryptoconnection(Net_Crypto *_Nonnull c, uint32_t num)
{
    const uint32_t old_count = c->crypto_connections_count;

    if (num == 0) {
        Crypto_Connection *old = TOX_TAKE(c->crypto_connections);
        TOX_SET(c->crypto_connections, c->crypto_connections_count, nullptr, 0);
        if (old != nullptr) {
            for (uint32_t i = 0; i < old_count; ++i) {
                cleanup_crypto_connection_owned(&old[i]);
            }
            cleanup_crypto_connection_owned(old);
            free(old);
        }
        return 0;
    }

    Crypto_Connection *new_arr = (Crypto_Connection *)calloc(num, sizeof(Crypto_Connection));

    if (new_arr == nullptr) {
        return -1;
    }

    Crypto_Connection *old = TOX_TAKE(c->crypto_connections);
    TOX_SET(c->crypto_connections, c->crypto_connections_count, new_arr, num);

    if (old != nullptr) {
        const uint32_t move_count = min_u32(old_count, num);
        for (uint32_t i = 0; i < move_count; ++i) {
            move_crypto_connection(&c->crypto_connections[i], &old[i]);
        }
        for (uint32_t i = move_count; i < old_count; ++i) {
            cleanup_crypto_connection_owned(&old[i]);
        }
        cleanup_crypto_connection_owned(old);
        free(old);
    }

    return 0;
}

static int create_crypto_connection(Net_Crypto *_Nonnull c, const Logger *_Nonnull log)
{
    Noise_Handshake *TOX_OWNED _Nullable noise_handshake = nullptr;

    if (c->handshake_mode != CRYPTO_HANDSHAKE_MODE_LEGACY_ONLY) {
        noise_handshake = (Noise_Handshake *)calloc(1, sizeof(Noise_Handshake));

        if (noise_handshake == nullptr) {
            LOGGER_ERROR(log, "failed to alloc noise_handshake");
            return -1;
        }
    }

    int id = -1;

    if (c->crypto_connections != nullptr) {
        for (uint32_t i = 0; i < c->crypto_connections_count; ++i) {
            if (c->crypto_connections[i].d.status == CRYPTO_CONN_FREE) {
                id = (int)i;
                break;
            }
        }
    }

    if (id == -1) {
        const uint32_t cur_count = c->crypto_connections_count;
        if (cur_count >= (uint32_t)INT32_MAX || realloc_cryptoconnection(c, cur_count + 1U) != 0) {
            noise_handshake_free(noise_handshake);
            return -1;
        }

        id = (int)cur_count;
    }

    if (c->crypto_connections == nullptr || id < 0 || (uint32_t)id >= c->crypto_connections_count) {
        noise_handshake_free(noise_handshake);
        return -1;
    }

    Crypto_Connection *conn = &c->crypto_connections[id];
    cleanup_crypto_connection_owned(conn);
    conn->noise_handshake = noise_handshake;
    conn->d.packet_recv_rate = 0.0;
    conn->d.packet_send_rate = 0.0;
    conn->d.last_packets_left_rem = 0.0;
    conn->d.packet_send_rate_requested = 0.0;
    conn->d.last_packets_left_requested_rem = 0.0;
    conn->d.status = CRYPTO_CONN_NO_CONNECTION;

    return id;
}

static int wipe_crypto_connection(Net_Crypto *_Nonnull c, int crypt_connection_id)
{
    if (crypt_connection_id < 0 || (uint32_t)crypt_connection_id >= c->crypto_connections_count) {
        return -1;
    }

    if (c->crypto_connections == nullptr) {
        return -1;
    }

    if (c->crypto_connections[crypt_connection_id].d.status == CRYPTO_CONN_FREE) {
        return -1;
    }

    cleanup_crypto_connection_owned(&c->crypto_connections[crypt_connection_id]);

    uint32_t i = c->crypto_connections_count;
    for (; i != 0; --i) {
        if (c->crypto_connections[i - 1].d.status != CRYPTO_CONN_FREE) {
            break;
        }
    }

    if (c->crypto_connections_count != i) {
        realloc_cryptoconnection(c, i);
    }

    return 0;
}

static int getcryptconnection_id(const Net_Crypto *_Nonnull c,
                                 const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    if (c->crypto_connections == nullptr) {
        return -1;
    }

    for (uint32_t i = 0; i < c->crypto_connections_count; ++i) {
        if (!crypt_connection_id_is_valid(c, (int)i)) {
            continue;
        }

        if (pk_equal(public_key, c->crypto_connections[i].d.peer_id_public_key)) {
            return (int)i;
        }
    }

    return -1;
}

static int crypto_connection_add_source(Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
                                        const Mono_Time *_Nonnull mono_time,
                                        int crypt_connection_id, const Destination *_Nonnull source)
{
    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    if (source->type == DESTINATION_TYPE_UDP) {
        const IP_Port ip_port = source->value.udp;

        if (ip_port.ip.type != IP_TYPE_V4 && ip_port.ip.type != IP_TYPE_V6) {
            return -1;
        }

        if (add_ip_port_connection(c, crypt_connection_id, &ip_port) != 0) {
            return -1;
        }

        Crypto_Connection *conn2 = get_crypto_connection(c, crypt_connection_id);
        if (conn2 != nullptr) {
            if (ip_port.ip.type == IP_TYPE_V4) {
                conn2->d.direct_lastrecv_timev4 = mono_time_get(mono_time);
            } else {
                conn2->d.direct_lastrecv_timev6 = mono_time_get(mono_time);
            }
        }

        return 0;
    }

    if (source->type == DESTINATION_TYPE_TCP_SERVER && c->tcp_c != nullptr) {
        const TCP_Connections_Number tcp_srv = source->value.tcp_server;
        const int tcp_num = conn->d.connection_number_tcp;
        if (add_tcp_number_relay_connection(c->tcp_c, log, mono_time, tcp_num, tcp_srv) == 0) {
            return 1;
        }
    }

    return -1;
}

static int handle_new_connection_handshake(Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
        const Mono_Time *_Nonnull mono_time, Networking_Core *_Nonnull net,
        const Destination *_Nonnull source,
        const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length)
{
    New_Connection n_c = {0};
    n_c.source = *source;
    n_c.peer_cookie_length = COOKIE_LENGTH;

    if (packet[0] == NET_PACKET_CRYPTO_NOISE_HS) {
        if (c->handshake_mode == CRYPTO_HANDSHAKE_MODE_LEGACY_ONLY) {
            return -1;
        }

        if (length < 2 || packet[1] != NOISE_PROTOCOL_VERSION) {
            LOGGER_DEBUG(log, "Noise: version mismatch (got 0x%02x, expected 0x%02x)",
                         (unsigned int)(length >= 2 ? packet[1] : 0), (unsigned int)NOISE_PROTOCOL_VERSION);
            return -1;
        }

        if (!handle_noise_initiator_handshake(c, log, mono_time, n_c.peer_dht_public_key, n_c.peer_cookie,
                                              packet, length, &n_c.noise_handshake)) {
            noise_handshake_wipe(&n_c.noise_handshake);
            return -1;
        }

        n_c.has_noise_handshake = true;
        memcpy(n_c.peer_id_public_key, n_c.noise_handshake.remote_static, CRYPTO_PUBLIC_KEY_SIZE);
    } else if (c->handshake_mode != CRYPTO_HANDSHAKE_MODE_NOISE_ONLY) {
        n_c.has_noise_handshake = false;
        if (!handle_legacy_handshake(c, mono_time, n_c.recv_nonce, n_c.peer_ephemeral_public_key,
                                     n_c.peer_id_public_key, n_c.peer_dht_public_key,
                                     n_c.peer_cookie, packet, length, nullptr)) {
            return -1;
        }
    } else {
        return -1;
    }

    const int crypt_connection_id = getcryptconnection_id(c, n_c.peer_id_public_key);

    if (crypt_connection_id != -1) {
        Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

        if (conn == nullptr) {
            noise_handshake_wipe(&n_c.noise_handshake);
            return -1;
        }

        if (!pk_equal(n_c.peer_dht_public_key, conn->d.peer_dht_public_key)) {
            connection_kill(c, log, mono_time, net, crypt_connection_id);
        } else if (n_c.has_noise_handshake) {
            if (conn->noise_handshake == nullptr
                    || (conn->d.status != CRYPTO_CONN_COOKIE_REQUESTING && conn->d.status != CRYPTO_CONN_HANDSHAKE_SENT)) {
                noise_handshake_wipe(&n_c.noise_handshake);
                return -1;
            }
            if (conn->noise_handshake->initiator) {
                const int cmp = noise_simultaneous_open(c, conn->noise_handshake);

                if (cmp > 0) {
                    crypto_connection_add_source(c, log, mono_time, crypt_connection_id, source);
                }

                if (cmp >= 0) {
                    noise_handshake_wipe(&n_c.noise_handshake);
                    return cmp == 0 ? -1 : 0;
                }
            }

            conn = get_crypto_connection(c, crypt_connection_id);
            if (conn == nullptr || conn->noise_handshake == nullptr) {
                noise_handshake_wipe(&n_c.noise_handshake);
                return -1;
            }
            *conn->noise_handshake = n_c.noise_handshake;
            noise_handshake_wipe(&n_c.noise_handshake);

            crypto_connection_add_source(c, log, mono_time, crypt_connection_id, source);

            if (create_send_handshake(c, log, mono_time, net, crypt_connection_id, n_c.peer_cookie, n_c.peer_dht_public_key) != 0) {
                return -1;
            }

            conn = get_crypto_connection(c, crypt_connection_id);
            if (conn != nullptr) {
                conn->d.status = CRYPTO_CONN_NOT_CONFIRMED;
                noise_split_and_cleanup(conn);
            }

            return 0;
        } else {
            if (conn->d.status != CRYPTO_CONN_COOKIE_REQUESTING && conn->d.status != CRYPTO_CONN_HANDSHAKE_SENT) {
                return -1;
            }

            conn->d.noise_handshake_enabled = false;
            noise_handshake_free(TOX_TAKE(conn->noise_handshake));

            if (!conn->d.legacy_ephemeral_keys_set) {
                crypto_new_keypair(c->rng, conn->d.ephemeral_public_key, conn->d.ephemeral_secret_key);
                random_nonce(c->rng, conn->d.send_nonce);
                conn->d.legacy_ephemeral_keys_set = true;
                LOGGER_DEBUG(log, "switch to legacy handshake");
            }

            memcpy(conn->d.recv_nonce, n_c.recv_nonce, CRYPTO_NONCE_SIZE);
            memcpy(conn->d.peer_ephemeral_public_key, n_c.peer_ephemeral_public_key, CRYPTO_PUBLIC_KEY_SIZE);
            if (encrypt_precompute(conn->d.peer_ephemeral_public_key, conn->d.ephemeral_secret_key, conn->d.shared_key) != 0) {
                return -1;
            }

            crypto_connection_add_source(c, log, mono_time, crypt_connection_id, source);

            if (create_send_handshake(c, log, mono_time, net, crypt_connection_id, n_c.peer_cookie, n_c.peer_dht_public_key) != 0) {
                return -1;
            }

            conn = get_crypto_connection(c, crypt_connection_id);
            if (conn != nullptr) {
                conn->d.status = CRYPTO_CONN_NOT_CONFIRMED;
            }
            return 0;
        }
    }

    Net_Crypto_Event ev = {0};
    ev.type = NET_CRYPTO_EVENT_NEW_CONNECTION;
    ev.new_conn = n_c;
    noise_handshake_wipe(&n_c.noise_handshake);
    return nc_push_event(c, &ev) ? 0 : -1;
}

int accept_crypto_connection(Net_Crypto *c, const Logger *log, const Mono_Time *mono_time,
                             Networking_Core *net, const New_Connection *n_c)
{
    if (c->tcp_c == nullptr) {
        return -1;
    }

    if (getcryptconnection_id(c, n_c->peer_id_public_key) != -1) {
        return -1;
    }

    const int crypt_connection_id = create_crypto_connection(c, log);

    if (crypt_connection_id == -1) {
        LOGGER_ERROR(log, "Could not create new crypto connection");
        return -1;
    }

    if (n_c->peer_cookie_length != COOKIE_LENGTH) {
        wipe_crypto_connection(c, crypt_connection_id);
        return -1;
    }

    const int connection_number_tcp = new_tcp_connection_to(c->tcp_c, n_c->peer_dht_public_key, crypt_connection_id);

    if (connection_number_tcp == -1) {
        wipe_crypto_connection(c, crypt_connection_id);
        return -1;
    }

    if (c->crypto_connections == nullptr || (uint32_t)crypt_connection_id >= c->crypto_connections_count) {
        kill_tcp_connection_to(c->tcp_c, log, connection_number_tcp);
        wipe_crypto_connection(c, crypt_connection_id);
        return -1;
    }

    Crypto_Connection *conn = &c->crypto_connections[crypt_connection_id];
    conn->d.connection_number_tcp = connection_number_tcp;

    if (n_c->has_noise_handshake) {
        if (!n_c->noise_handshake.initiator && conn->noise_handshake != nullptr) {
            conn->d.noise_handshake_enabled = true;
            *conn->noise_handshake = n_c->noise_handshake;
            memcpy(conn->d.peer_id_public_key, n_c->peer_id_public_key, CRYPTO_PUBLIC_KEY_SIZE);
            conn->d.status = CRYPTO_CONN_NOT_CONFIRMED;

            if (create_send_handshake(c, log, mono_time, net, crypt_connection_id, n_c->peer_cookie, n_c->peer_dht_public_key) != 0) {
                kill_tcp_connection_to(c->tcp_c, log, connection_number_tcp);
                wipe_crypto_connection(c, crypt_connection_id);
                return -1;
            }

            conn = get_crypto_connection(c, crypt_connection_id);
            if (conn != nullptr) {
                noise_split_and_cleanup(conn);
            }
        } else {
            kill_tcp_connection_to(c->tcp_c, log, connection_number_tcp);
            wipe_crypto_connection(c, crypt_connection_id);
            return -1;
        }
    } else if (c->handshake_mode != CRYPTO_HANDSHAKE_MODE_NOISE_ONLY) {
        noise_handshake_free(TOX_TAKE(conn->noise_handshake));

        memcpy(conn->d.peer_id_public_key, n_c->peer_id_public_key, CRYPTO_PUBLIC_KEY_SIZE);
        memcpy(conn->d.recv_nonce, n_c->recv_nonce, CRYPTO_NONCE_SIZE);
        memcpy(conn->d.peer_ephemeral_public_key, n_c->peer_ephemeral_public_key, CRYPTO_PUBLIC_KEY_SIZE);
        random_nonce(c->rng, conn->d.send_nonce);
        crypto_new_keypair(c->rng, conn->d.ephemeral_public_key, conn->d.ephemeral_secret_key);
        if (encrypt_precompute(conn->d.peer_ephemeral_public_key, conn->d.ephemeral_secret_key, conn->d.shared_key) != 0) {
            kill_tcp_connection_to(c->tcp_c, log, connection_number_tcp);
            wipe_crypto_connection(c, crypt_connection_id);
            return -1;
        }
        conn->d.status = CRYPTO_CONN_NOT_CONFIRMED;

        if (create_send_handshake(c, log, mono_time, net, crypt_connection_id, n_c->peer_cookie, n_c->peer_dht_public_key) != 0) {
            kill_tcp_connection_to(c->tcp_c, log, connection_number_tcp);
            wipe_crypto_connection(c, crypt_connection_id);
            return -1;
        }
    } else {
        kill_tcp_connection_to(c->tcp_c, log, connection_number_tcp);
        wipe_crypto_connection(c, crypt_connection_id);
        return -1;
    }

    conn = get_crypto_connection(c, crypt_connection_id);
    if (conn == nullptr) {
        return -1;
    }

    memcpy(conn->d.peer_dht_public_key, n_c->peer_dht_public_key, CRYPTO_PUBLIC_KEY_SIZE);
    conn->d.packet_send_rate = CRYPTO_PACKET_MIN_RATE;
    conn->d.packet_send_rate_requested = CRYPTO_PACKET_MIN_RATE;
    conn->d.packets_left = CRYPTO_MIN_QUEUE_LENGTH;
    reset_rtt(conn);
    crypto_connection_add_source(c, log, mono_time, crypt_connection_id, &n_c->source);

    return crypt_connection_id;
}

int new_crypto_connection(Net_Crypto *c, const Logger *log, const Mono_Time *mono_time, DHT *dht,
                          const uint8_t real_public_key[CRYPTO_PUBLIC_KEY_SIZE],
                          const uint8_t dht_public_key[CRYPTO_PUBLIC_KEY_SIZE])
{
    if (c->tcp_c == nullptr) {
        return -1;
    }

    int crypt_connection_id = getcryptconnection_id(c, real_public_key);

    if (crypt_connection_id != -1) {
        return crypt_connection_id;
    }

    crypt_connection_id = create_crypto_connection(c, log);

    if (crypt_connection_id == -1) {
        return -1;
    }

    const int connection_number_tcp = new_tcp_connection_to(c->tcp_c, dht_public_key, crypt_connection_id);

    if (connection_number_tcp == -1) {
        wipe_crypto_connection(c, crypt_connection_id);
        return -1;
    }

    if (c->crypto_connections == nullptr || (uint32_t)crypt_connection_id >= c->crypto_connections_count) {
        kill_tcp_connection_to(c->tcp_c, log, connection_number_tcp);
        wipe_crypto_connection(c, crypt_connection_id);
        return -1;
    }

    Crypto_Connection *conn = &c->crypto_connections[crypt_connection_id];
    conn->d.connection_number_tcp = connection_number_tcp;
    memcpy(conn->d.peer_id_public_key, real_public_key, CRYPTO_PUBLIC_KEY_SIZE);
    memset(conn->d.send_nonce, 0, CRYPTO_NONCE_SIZE);
    memset(conn->d.recv_nonce, 0, CRYPTO_NONCE_SIZE);

    conn->d.status = CRYPTO_CONN_COOKIE_REQUESTING;
    conn->d.packet_send_rate = CRYPTO_PACKET_MIN_RATE;
    conn->d.packet_send_rate_requested = CRYPTO_PACKET_MIN_RATE;
    conn->d.packets_left = CRYPTO_MIN_QUEUE_LENGTH;
    reset_rtt(conn);
    memcpy(conn->d.peer_dht_public_key, dht_public_key, CRYPTO_PUBLIC_KEY_SIZE);

    if (conn->noise_handshake == nullptr) {
        conn->d.noise_handshake_enabled = false;
        crypto_new_keypair(c->rng, conn->d.ephemeral_public_key, conn->d.ephemeral_secret_key);
        random_nonce(c->rng, conn->d.send_nonce);
        conn->d.legacy_ephemeral_keys_set = true;
    } else {
        conn->d.noise_handshake_enabled = true;

        if (noise_handshake_init(conn->noise_handshake, c->self_id_public_key, real_public_key, true, nullptr, 0) != 0) {
            kill_tcp_connection_to(c->tcp_c, log, connection_number_tcp);
            wipe_crypto_connection(c, crypt_connection_id);
            return -1;
        }
    }

    const uint64_t req_num = random_u64(c->rng);
    conn->d.cookie_request_number = req_num;
    uint8_t shared_key[CRYPTO_SHARED_KEY_SIZE] = {0};
    uint8_t cookie_request[COOKIE_REQUEST_LENGTH] = {0};

    if (create_cookie_request(c, log, mono_time, dht, cookie_request, dht_public_key, req_num, shared_key) != (int)sizeof(cookie_request)) {
        kill_tcp_connection_to(c->tcp_c, log, connection_number_tcp);
        wipe_crypto_connection(c, crypt_connection_id);
        return -1;
    }

    conn = get_crypto_connection(c, crypt_connection_id);
    if (conn == nullptr) {
        return -1;
    }
    memcpy(conn->d.shared_key, shared_key, CRYPTO_SHARED_KEY_SIZE);
    crypto_memzero(shared_key, sizeof(shared_key));

    if (new_temp_packet(c, crypt_connection_id, cookie_request, sizeof(cookie_request)) != 0) {
        kill_tcp_connection_to(c->tcp_c, log, connection_number_tcp);
        wipe_crypto_connection(c, crypt_connection_id);
        return -1;
    }

    return crypt_connection_id;
}

int set_direct_ip_port(Net_Crypto *c, const Mono_Time *mono_time, int crypt_connection_id,
                       const IP_Port *ip_port, bool connected)
{
    if (get_crypto_connection(c, crypt_connection_id) == nullptr) {
        return -1;
    }

    if (add_ip_port_connection(c, crypt_connection_id, ip_port) != 0) {
        return -1;
    }

    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);
    if (conn == nullptr) {
        return -1;
    }

    const uint64_t direct_lastrecv_time = connected ? mono_time_get(mono_time) : 0;

    if (ip_port->ip.type == IP_TYPE_V4) {
        conn->d.direct_lastrecv_timev4 = direct_lastrecv_time;
    } else {
        conn->d.direct_lastrecv_timev6 = direct_lastrecv_time;
    }

    return 0;
}

static int tcp_data_handler(Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
                            const Mono_Time *_Nonnull mono_time, DHT *_Nonnull dht,
                            Networking_Core *_Nonnull net, int crypt_connection_id,
                            const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length)
{
    if (length == 0 || length > MAX_CRYPTO_PACKET_SIZE) {
        return -1;
    }

    const Crypto_Connection *conn = get_crypto_connection_const(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    if (packet[0] == NET_PACKET_COOKIE_REQUEST) {
        return tcp_handle_cookie_request(c, log, mono_time, dht, conn->d.connection_number_tcp, packet, length);
    }

    if (handle_packet_connection(c, log, mono_time, net, crypt_connection_id, packet, length, false) != 0) {
        return -1;
    }

    return 0;
}

static int tcp_oob_handler(Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
                           const Mono_Time *_Nonnull mono_time, DHT *_Nonnull dht,
                           Networking_Core *_Nonnull net,
                           const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                           TCP_Connections_Number tcp_connections_number,
                           const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length)
{
    if (length == 0 || length > MAX_CRYPTO_PACKET_SIZE) {
        return -1;
    }

    if (packet[0] == NET_PACKET_COOKIE_REQUEST) {
        return tcp_oob_handle_cookie_request(c, log, mono_time, dht, tcp_connections_number, public_key, packet, length);
    }

    if (packet[0] == NET_PACKET_CRYPTO_HS || packet[0] == NET_PACKET_CRYPTO_NOISE_HS) {
        const Destination source = tcp_connections_number_to_destination(tcp_connections_number);

        if (handle_new_connection_handshake(c, log, mono_time, net, &source, packet, length) != 0) {
            return -1;
        }

        return 0;
    }

    return -1;
}

int add_tcp_relay_peer(Net_Crypto *c, const Logger *log, const Mono_Time *mono_time, Ev *ev,
                       int crypt_connection_id, const IP_Port *ip_port,
                       const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE])
{
    if (c->tcp_c == nullptr) {
        return -1;
    }

    const Crypto_Connection *conn = get_crypto_connection_const(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    return add_tcp_relay_connection(c->tcp_c, log, mono_time, ev, conn->d.connection_number_tcp, ip_port, public_key);
}

int add_tcp_relay(Net_Crypto *c, const Logger *log, const Mono_Time *mono_time, Ev *ev,
                  const IP_Port *ip_port, const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE])
{
    if (c->tcp_c == nullptr) {
        return -1;
    }

    return add_tcp_relay_global(c->tcp_c, log, mono_time, ev, ip_port, public_key);
}

bool get_random_tcp_con_number(const Net_Crypto *c, TCP_Connections_Number *number)
{
    if (c->tcp_c == nullptr) {
        return false;
    }

    return get_random_tcp_onion_conn_number(c->tcp_c, number);
}

bool get_random_tcp_conn_ip_port(const Net_Crypto *c, const Logger *log, IP_Port *ip_port)
{
    if (c->tcp_c == nullptr) {
        return false;
    }

    return tcp_get_random_conn_ip_port(c->tcp_c, log, ip_port);
}

int send_tcp_onion_request(Net_Crypto *c, const Logger *log, TCP_Connections_Number tcp_connections_number,
                           const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (c->tcp_c == nullptr) {
        return -1;
    }

    return tcp_send_onion_request(c->tcp_c, log, tcp_connections_number, data, length);
}

int send_tcp_forward_request(const Logger *logger, Net_Crypto *c, const IP_Port *tcp_forwarder,
                             const IP_Port *dht_node,
                             const uint8_t *TOX_COUNTED_BY(chain_length * CRYPTO_PUBLIC_KEY_SIZE) chain_keys,
                             uint16_t chain_length,
                             const uint8_t *TOX_COUNTED_BY(data_length) data, uint16_t data_length)
{
    if (c->tcp_c == nullptr) {
        return -1;
    }

    return tcp_send_forward_request(logger, c->tcp_c, tcp_forwarder, dht_node,
                                    chain_keys, chain_length, data, data_length);
}

unsigned int copy_connected_tcp_relays(const Net_Crypto *c, const Logger *log,
                                       Node_format *TOX_COUNTED_BY(num) tcp_relays, uint16_t num)
{
    if (num == 0 || c->tcp_c == nullptr) {
        return 0;
    }

    return tcp_copy_connected_relays(c->tcp_c, log, tcp_relays, num);
}

uint32_t copy_connected_tcp_relays_index(const Net_Crypto *c, const Logger *log,
        Node_format *TOX_COUNTED_BY(num) tcp_relays, uint16_t num, uint32_t idx)
{
    if (num == 0 || c->tcp_c == nullptr) {
        return 0;
    }

    return tcp_copy_connected_relays_index(c->tcp_c, log, tcp_relays, num, idx);
}

static void do_tcp(Net_Crypto *_Nonnull c, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
                   Ev *_Nonnull ev, DHT *_Nonnull dht, Networking_Core *_Nonnull net)
{
    if (c->tcp_c == nullptr) {
        return;
    }

    do_tcp_connections(log, mono_time, ev, c->tcp_c);

    TCP_Connections_Event tcp_ev = {0};
    while (c->tcp_c != nullptr && tcp_connections_poll_event(log, c->tcp_c, &tcp_ev)) {
        switch (tcp_ev.type) {
            case TCP_CONN_EVENT_DATA: {
                if (tcp_ev.length <= MAX_PACKET_SIZE) {
                    tcp_data_handler(c, log, mono_time, dht, net, tcp_ev.crypt_connection_id, tcp_ev.data, tcp_ev.length);
                }
                break;
            }

            case TCP_CONN_EVENT_OOB: {
                if (tcp_ev.length <= MAX_PACKET_SIZE) {
                    tcp_oob_handler(c, log, mono_time, dht, net, tcp_ev.public_key, tcp_ev.tcp_connections_number,
                                    tcp_ev.data, tcp_ev.length);
                }
                break;
            }

            case TCP_CONN_EVENT_ONION: {
                if (tcp_ev.length <= MAX_PACKET_SIZE) {
                    Net_Crypto_Event ev_out = {0};
                    ev_out.type = NET_CRYPTO_EVENT_TCP_ONION;
                    ev_out.length = tcp_ev.length;
                    memcpy(ev_out.data, tcp_ev.data, tcp_ev.length);
                    nc_push_event(c, &ev_out);
                }
                break;
            }

            case TCP_CONN_EVENT_FORWARDING: {
                if (tcp_ev.length <= MAX_PACKET_SIZE) {
                    Net_Crypto_Event ev_out = {0};
                    ev_out.type = NET_CRYPTO_EVENT_TCP_FORWARDING;
                    ev_out.length = tcp_ev.length;
                    memcpy(ev_out.data, tcp_ev.data, tcp_ev.length);
                    nc_push_event(c, &ev_out);
                }
                break;
            }

            case TCP_CONN_EVENT_NONE:
                break;
        }
    }

    for (uint32_t i = 0; i < c->crypto_connections_count; ++i) {
        const Crypto_Connection *conn = get_crypto_connection_const(c, (int)i);

        if (conn == nullptr) {
            continue;
        }

        if (conn->d.status != CRYPTO_CONN_ESTABLISHED) {
            continue;
        }

        const int tcp_num = conn->d.connection_number_tcp;
        bool direct_connected = false;

        if (!crypto_connection_status(c, mono_time, (int)i, &direct_connected, nullptr)) {
            continue;
        }

        if (c->tcp_c != nullptr) {
            set_tcp_connection_to_status(c->tcp_c, tcp_num, !direct_connected);
        }
    }
}

int nc_set_connection_callback_id(Net_Crypto *c, int crypt_connection_id, int id)
{
    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    conn->d.has_callback = true;
    conn->d.callback_id = id;
    return 0;
}

static int crypto_id_ip_port(const Net_Crypto *_Nonnull c, const IP_Port *_Nonnull ip_port)
{
    uint8_t key[IP_PORT_KEY_SIZE] = {0};
    ip_port_to_key(ip_port, key);
    return bs_list_find(&c->ip_port_list, key, IP_PORT_KEY_SIZE);
}

#define CRYPTO_MIN_PACKET_SIZE (1U + sizeof(uint16_t) + CRYPTO_MAC_SIZE)

static int handle_noise_reply_from_new_port(Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
        const Mono_Time *_Nonnull mono_time, Networking_Core *_Nonnull net,
        const IP_Port *_Nonnull source,
        const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length)
{
    for (uint32_t i = 0; i < c->crypto_connections_count; ++i) {
        const Crypto_Connection *conn = get_crypto_connection_const(c, (int)i);

        if (conn == nullptr || conn->noise_handshake == nullptr || !conn->noise_handshake->initiator) {
            continue;
        }

        const IP_Port known = (source->ip.type == IP_TYPE_V4) ? conn->d.ip_portv4 : conn->d.ip_portv6;

        if (ip_equal(&known.ip, &source->ip)
                && handle_packet_connection(c, log, mono_time, net, (int)i, packet, length, true) == 0) {
            const Destination dest = destination_udp(source);
            return crypto_connection_add_source(c, log, mono_time, (int)i, &dest);
        }
    }

    return -1;
}

int net_crypto_handle_udp_packet(Net_Crypto *c, const Logger *log, const Mono_Time *mono_time,
                                 Networking_Core *net, const IP_Port *source,
                                 const uint8_t *TOX_COUNTED_BY(length) packet, uint16_t length)
{
    if (length <= CRYPTO_MIN_PACKET_SIZE || length > MAX_CRYPTO_PACKET_SIZE) {
        return 1;
    }

    const int crypt_connection_id = crypto_id_ip_port(c, source);

    if (crypt_connection_id == -1) {
        if (packet[0] == NET_PACKET_CRYPTO_NOISE_HS && length == NOISE_HANDSHAKE_PACKET_LENGTH_RESPONDER) {
            return handle_noise_reply_from_new_port(c, log, mono_time, net, source, packet, length) == 0 ? 0 : 1;
        }

        if (packet[0] != NET_PACKET_CRYPTO_HS && packet[0] != NET_PACKET_CRYPTO_NOISE_HS) {
            return 1;
        }

        const Destination dest = destination_udp(source);

        if (handle_new_connection_handshake(c, log, mono_time, net, &dest, packet, length) != 0) {
            return 1;
        }

        return 0;
    }

    if (handle_packet_connection(c, log, mono_time, net, crypt_connection_id, packet, length, true) != 0) {
        return 1;
    }

    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    if (source->ip.type == IP_TYPE_V4) {
        conn->d.direct_lastrecv_timev4 = mono_time_get(mono_time);
    } else {
        conn->d.direct_lastrecv_timev6 = mono_time_get(mono_time);
    }

    return 0;
}

#define PACKET_COUNTER_AVERAGE_INTERVAL 50U
#define REQUEST_PACKETS_COMPARE_CONSTANT (0.125 * 100.0)
#define CONGESTION_EVENT_TIMEOUT 1000U
#define MAX_SEND_QUEUE_TIME 0.4
#define MAX_SEND_QUEUE_TIME_CALL 0.1
#define MIN_QUEUE_LENGTH_CALL 8U
#define CALL_TIMEOUT 1000U

static double max_double(double a, double b)
{
    return a > b ? a : b;
}

static double update_packets_confirmed_rate(Crypto_Connection *_Nonnull conn, uint64_t temp_time)
{
    const uint32_t next = conn->d.last_packets_confirmed_index;
    double rate = 0.0;

    for (uint32_t i = 0; i < CONGESTION_QUEUE_ARRAY_SIZE; ++i) {
        const uint32_t index = (next + i) % CONGESTION_QUEUE_ARRAY_SIZE;
        const uint64_t last_time = conn->d.last_packets_confirmed_time[index];

        if (last_time != 0 && last_time + CONGESTION_QUEUE_ARRAY_SIZE * PACKET_COUNTER_AVERAGE_INTERVAL <= temp_time) {
            const uint32_t num_packets = conn->d.packets_confirmed - conn->d.last_packets_confirmed[index];
            rate = 1000.0 * (double)num_packets / (double)(temp_time - last_time);
        }
    }

    conn->d.last_packets_confirmed[next] = conn->d.packets_confirmed;
    conn->d.last_packets_confirmed_time[next] = temp_time;
    conn->d.last_packets_confirmed_index = (next + 1U) % CONGESTION_QUEUE_ARRAY_SIZE;

    return rate;
}

static void update_packet_send_rate(Crypto_Connection *_Nonnull conn, double packets_confirmed_rate,
                                    bool in_call, uint64_t temp_time)
{
    const double min_speed = max_double(packets_confirmed_rate, CRYPTO_PACKET_MIN_RATE);

    const double queue_time = (double)conn->d.packets_unconfirmed / min_speed;
    const double rtt = (double)conn->d.rtt_time / 1000.0;
    const double max_queue_time = rtt + (in_call ? MAX_SEND_QUEUE_TIME_CALL : MAX_SEND_QUEUE_TIME);
    const uint32_t min_queue_length = in_call ? MIN_QUEUE_LENGTH_CALL : CRYPTO_MIN_QUEUE_LENGTH;
    const bool queue_too_big = conn->d.packets_unconfirmed > min_queue_length && queue_time > max_queue_time;
    const bool congestion = conn->d.last_congestion_event + CONGESTION_EVENT_TIMEOUT >= temp_time;

    if (queue_too_big || congestion) {
        conn->d.send_rate_unknown = false;
    } else if (packets_confirmed_rate <= CRYPTO_PACKET_MIN_RATE) {
        conn->d.send_rate_unknown = true;
    }

    if (queue_too_big) {
        conn->d.packet_send_rate = min_speed * (max_queue_time / queue_time);
    } else if (congestion) {
        conn->d.packet_send_rate = min_speed * 0.7;
    } else if (conn->d.send_rate_unknown) {
        conn->d.packet_send_rate = min_speed * 1.5;
    } else {
        conn->d.packet_send_rate = min_speed * 1.2;
    }

    conn->d.packet_send_rate = max_double(conn->d.packet_send_rate, CRYPTO_PACKET_MIN_RATE);
    conn->d.packet_send_rate_requested = max_double(min_speed * 1.2, conn->d.packet_send_rate);
}

static void send_crypto_packets(Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
                                const Mono_Time *_Nonnull mono_time, Networking_Core *_Nonnull net)
{
    const uint64_t temp_time = current_time_monotonic(mono_time);
    double total_send_rate = 0;
    uint32_t peak_request_packet_interval = UINT32_MAX;

    for (uint32_t i = 0; i < c->crypto_connections_count; ++i) {
        Crypto_Connection *conn = get_crypto_connection(c, (int)i);

        if (conn == nullptr) {
            continue;
        }

        if ((CRYPTO_SEND_PACKET_INTERVAL + conn->d.temp_packet_sent_time) < temp_time) {
            send_temp_packet(c, log, mono_time, net, (int)i);
        }

        conn = get_crypto_connection(c, (int)i);
        if (conn == nullptr) {
            continue;
        }

        if ((conn->d.status == CRYPTO_CONN_NOT_CONFIRMED || conn->d.status == CRYPTO_CONN_ESTABLISHED)
                && (CRYPTO_SEND_PACKET_INTERVAL + conn->d.last_request_packet_sent) < temp_time) {
            if (send_request_packet(c, log, mono_time, net, (int)i) == 0) {
                conn = get_crypto_connection(c, (int)i);
                if (conn != nullptr) {
                    conn->d.last_request_packet_sent = temp_time;
                }
            }
        }

        conn = get_crypto_connection(c, (int)i);
        if (conn == nullptr) {
            continue;
        }

        if (conn->d.status == CRYPTO_CONN_ESTABLISHED) {
            if (conn->d.packet_recv_rate > CRYPTO_PACKET_MIN_RATE) {
                double request_packet_interval = REQUEST_PACKETS_COMPARE_CONSTANT / ((num_packets_array(
                                                     &conn->recv_array) + 1.0) / (conn->d.packet_recv_rate + 1.0));

                const double request_packet_interval2 = ((CRYPTO_PACKET_MIN_RATE / conn->d.packet_recv_rate) *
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

                if (temp_time - conn->d.last_request_packet_sent > (uint64_t)request_packet_interval) {
                    if (send_request_packet(c, log, mono_time, net, (int)i) == 0) {
                        conn = get_crypto_connection(c, (int)i);
                        if (conn != nullptr) {
                            conn->d.last_request_packet_sent = temp_time;
                        }
                    }
                }

                if ((uint32_t)request_packet_interval < peak_request_packet_interval) {
                    peak_request_packet_interval = (uint32_t)request_packet_interval;
                }
            }

            conn = get_crypto_connection(c, (int)i);
            if (conn == nullptr) {
                continue;
            }

            if ((PACKET_COUNTER_AVERAGE_INTERVAL + conn->d.packet_counter_set) < temp_time) {
                const double dt = (double)(temp_time - conn->d.packet_counter_set);

                conn->d.packet_recv_rate = (double)conn->d.packet_counter / (dt / 1000.0);
                conn->d.packet_counter = 0;
                conn->d.packet_counter_set = temp_time;

                const double packets_confirmed_rate = update_packets_confirmed_rate(conn, temp_time);

                bool direct_connected = false;
                crypto_connection_status(c, mono_time, (int)i, &direct_connected, nullptr);

                conn = get_crypto_connection(c, (int)i);
                if (conn == nullptr) {
                    continue;
                }

                if (direct_connected != conn->d.was_direct) {
                    conn->d.was_direct = direct_connected;
                    reset_rtt(conn);
                }

                if (!(direct_connected && conn->d.last_tcp_sent + CONGESTION_EVENT_TIMEOUT > temp_time)) {
                    const bool in_call = c->last_lossy_sent != 0 && c->last_lossy_sent + CALL_TIMEOUT > temp_time;
                    update_packet_send_rate(conn, packets_confirmed_rate, in_call, temp_time);
                }
            }

            if (conn->d.last_packets_left_set == 0 || conn->d.last_packets_left_requested_set == 0) {
                conn->d.last_packets_left_requested_set = temp_time;
                conn->d.last_packets_left_set = temp_time;
                conn->d.packets_left_requested = CRYPTO_MIN_QUEUE_LENGTH;
                conn->d.packets_left = CRYPTO_MIN_QUEUE_LENGTH;
            } else {
                if (((uint64_t)((1000.0 / conn->d.packet_send_rate) + 0.5) + conn->d.last_packets_left_set) <= temp_time) {
                    double n_packets = conn->d.packet_send_rate * (((double)(temp_time - conn->d.last_packets_left_set)) / 1000.0);
                    n_packets += conn->d.last_packets_left_rem;

                    const uint32_t num_packets = (uint32_t)n_packets;
                    const double rem = n_packets - (double)num_packets;

                    if (conn->d.packets_left > num_packets * 4U + CRYPTO_MIN_QUEUE_LENGTH) {
                        conn->d.packets_left = num_packets * 4U + CRYPTO_MIN_QUEUE_LENGTH;
                    } else {
                        conn->d.packets_left += num_packets;
                    }

                    conn->d.last_packets_left_set = temp_time;
                    conn->d.last_packets_left_rem = rem;
                }

                if (((uint64_t)((1000.0 / conn->d.packet_send_rate_requested) + 0.5) + conn->d.last_packets_left_requested_set) <=
                        temp_time) {
                    double n_packets = conn->d.packet_send_rate_requested * (((double)(temp_time - conn->d.last_packets_left_requested_set)) /
                                       1000.0);
                    n_packets += conn->d.last_packets_left_requested_rem;

                    const uint32_t num_packets = (uint32_t)n_packets;
                    const double rem = n_packets - (double)num_packets;
                    conn->d.packets_left_requested = num_packets;

                    conn->d.last_packets_left_requested_set = temp_time;
                    conn->d.last_packets_left_requested_rem = rem;
                }

                if (conn->d.packets_left > conn->d.packets_left_requested) {
                    conn->d.packets_left_requested = conn->d.packets_left;
                }
            }

            const uint32_t max_req = conn->d.packets_left_requested;
            uint32_t resent = 0;

            if (send_requested_packets(c, log, mono_time, net, (int)i, max_req, &resent) && resent > 0) {
                conn = get_crypto_connection(c, (int)i);
                if (conn != nullptr) {
                    conn->d.packets_left_requested -= resent;

                    if (resent < conn->d.packets_left) {
                        conn->d.packets_left -= resent;
                    } else {
                        conn->d.last_congestion_event = temp_time;
                        conn->d.packets_left = 0;
                    }
                }
            }

            conn = get_crypto_connection(c, (int)i);
            if (conn != nullptr && conn->d.packet_send_rate > CRYPTO_PACKET_MIN_RATE * 1.5) {
                total_send_rate += conn->d.packet_send_rate;
            }
        }
    }

    c->current_sleep_time = UINT32_MAX;
    uint32_t sleep_time = peak_request_packet_interval;

    if (c->current_sleep_time > sleep_time) {
        c->current_sleep_time = sleep_time;
    }

    if (total_send_rate > CRYPTO_PACKET_MIN_RATE) {
        sleep_time = (uint32_t)(1000.0 / total_send_rate);

        if (c->current_sleep_time > sleep_time) {
            c->current_sleep_time = sleep_time + 1U;
        }
    }

    sleep_time = CRYPTO_SEND_PACKET_INTERVAL;

    if (c->current_sleep_time > sleep_time) {
        c->current_sleep_time = sleep_time;
    }
}

bool max_speed_reached(Net_Crypto *c, const Logger *log, const Mono_Time *mono_time,
                       Networking_Core *net, int crypt_connection_id)
{
    return reset_max_speed_reached(c, log, mono_time, net, crypt_connection_id) != 0;
}

uint32_t crypto_num_free_sendqueue_slots(const Net_Crypto *c, int crypt_connection_id)
{
    const Crypto_Connection *conn = get_crypto_connection_const(c, crypt_connection_id);

    if (conn == nullptr) {
        return 0;
    }

    const uint32_t max_packets = CRYPTO_PACKET_BUFFER_SIZE - num_packets_array(&conn->send_array);

    if (conn->d.packets_left < max_packets) {
        return conn->d.packets_left;
    }

    return max_packets;
}

int64_t write_cryptpacket(Net_Crypto *c, const Logger *log, const Mono_Time *mono_time,
                          Networking_Core *net, int crypt_connection_id,
                          const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length,
                          bool congestion_control)
{
    if (length == 0) {
        LOGGER_ERROR(log, "rejecting empty packet for crypto connection %d", crypt_connection_id);
        return -1;
    }

    if (data[0] < PACKET_ID_RANGE_LOSSLESS_START || data[0] > PACKET_ID_RANGE_LOSSLESS_END) {
        LOGGER_ERROR(log, "rejecting lossless packet with out-of-range id %d", data[0]);
        return -1;
    }

    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        LOGGER_WARNING(log, "invalid crypt connection id %d", crypt_connection_id);
        return -1;
    }

    if (conn->d.status != CRYPTO_CONN_ESTABLISHED) {
        LOGGER_WARNING(log, "attempted to send packet to non-established connection %d", crypt_connection_id);
        return -1;
    }

    if (congestion_control && conn->d.packets_left == 0) {
        LOGGER_ERROR(log, "congestion control: rejecting packet of length %d on crypt connection %d", length,
                     crypt_connection_id);
        return -1;
    }

    const int64_t ret = send_lossless_packet(c, log, mono_time, net, crypt_connection_id, data, length, congestion_control);

    if (ret == -1) {
        return -1;
    }

    conn = get_crypto_connection(c, crypt_connection_id);
    if (conn != nullptr && congestion_control) {
        --conn->d.packets_left;
        --conn->d.packets_left_requested;
    }

    return ret;
}

int cryptpacket_received(const Net_Crypto *c, int crypt_connection_id, uint32_t packet_number)
{
    const Crypto_Connection *conn = get_crypto_connection_const(c, crypt_connection_id);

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

int send_lossy_cryptpacket(Net_Crypto *c, const Logger *log, const Mono_Time *mono_time,
                           Networking_Core *net, int crypt_connection_id,
                           const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length == 0 || length > MAX_CRYPTO_DATA_SIZE) {
        return -1;
    }

    if (data[0] < PACKET_ID_RANGE_LOSSY_START || data[0] > PACKET_ID_RANGE_LOSSY_END) {
        return -1;
    }

    const Crypto_Connection *conn = get_crypto_connection_const(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    const uint32_t buffer_start = conn->recv_array.buffer_start;
    const uint32_t buffer_end = conn->send_array.buffer_end;
    const int ret = send_data_packet_helper(c, log, mono_time, net, crypt_connection_id, buffer_start, buffer_end, data, length);
    c->last_lossy_sent = current_time_monotonic(mono_time);
    return ret;
}

int crypto_kill(Net_Crypto *c, const Logger *log, const Mono_Time *mono_time,
                Networking_Core *net, int crypt_connection_id)
{
    Crypto_Connection *conn = get_crypto_connection(c, crypt_connection_id);

    if (conn == nullptr) {
        return -1;
    }

    const int tcp_num = conn->d.connection_number_tcp;
    const IP_Port v4 = conn->d.ip_portv4;
    const IP_Port v6 = conn->d.ip_portv6;

    if (conn->d.status == CRYPTO_CONN_ESTABLISHED) {
        send_kill_packet(c, log, mono_time, net, crypt_connection_id);
    }

    if (c->tcp_c != nullptr) {
        kill_tcp_connection_to(c->tcp_c, log, tcp_num);
    }

    uint8_t key4[IP_PORT_KEY_SIZE] = {0};
    uint8_t key6[IP_PORT_KEY_SIZE] = {0};
    ip_port_to_key(&v4, key4);
    ip_port_to_key(&v6, key6);
    bs_list_remove(&c->ip_port_list, key4, IP_PORT_KEY_SIZE, crypt_connection_id);
    bs_list_remove(&c->ip_port_list, key6, IP_PORT_KEY_SIZE, crypt_connection_id);

    return wipe_crypto_connection(c, crypt_connection_id);
}

uint64_t crypto_last_received_time(const Net_Crypto *c, int crypt_connection_id)
{
    const Crypto_Connection *conn = get_crypto_connection_const(c, crypt_connection_id);
    return conn == nullptr ? 0 : conn->d.last_received_time;
}

bool crypto_connection_status(const Net_Crypto *c, const Mono_Time *mono_time, int crypt_connection_id,
                              bool *direct_connected, uint32_t *online_tcp_relays)
{
    const Crypto_Connection *conn = get_crypto_connection_const(c, crypt_connection_id);

    if (conn == nullptr) {
        return false;
    }

    if (direct_connected != nullptr) {
        *direct_connected = false;

        const uint64_t current_time = mono_time_get(mono_time);

        if ((UDP_DIRECT_TIMEOUT + conn->d.direct_lastrecv_timev4) > current_time ||
                (UDP_DIRECT_TIMEOUT + conn->d.direct_lastrecv_timev6) > current_time) {
            *direct_connected = true;
        }
    }

    if (online_tcp_relays != nullptr) {
        *online_tcp_relays = c->tcp_c != nullptr
                             ? tcp_connection_to_online_tcp_relays(c->tcp_c, conn->d.connection_number_tcp)
                             : 0;
    }

    return true;
}

void new_keys(Net_Crypto *c)
{
    crypto_new_keypair(c->rng, c->self_id_public_key, c->self_id_secret_key);
}

void save_keys(const Net_Crypto *c, uint8_t keys[CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_SECRET_KEY_SIZE])
{
    memcpy(keys, c->self_id_public_key, CRYPTO_PUBLIC_KEY_SIZE);
    memcpy(keys + CRYPTO_PUBLIC_KEY_SIZE, c->self_id_secret_key, CRYPTO_SECRET_KEY_SIZE);
}

void load_secret_key(Net_Crypto *c, const uint8_t sk[CRYPTO_SECRET_KEY_SIZE])
{
    memcpy(c->self_id_secret_key, sk, CRYPTO_SECRET_KEY_SIZE);
    crypto_derive_public_key(c->self_id_public_key, c->self_id_secret_key);
}

Net_Crypto *TOX_OWNED _Nullable new_net_crypto(
    const Logger *log, const Memory *TOX_STATIC mem, const Random *TOX_STATIC rng,
    const Network *TOX_STATIC ns, const Mono_Time *mono_time, const DHT *dht,
    const TCP_Proxy_Info *proxy_info, Crypto_Handshake_Mode handshake_mode)
{
    Net_Crypto *temp = (Net_Crypto *)calloc(1, sizeof(Net_Crypto));

    if (temp == nullptr) {
        return nullptr;
    }

    temp->tcp_c = new_tcp_connections(log, mem, rng, ns, dht_get_self_secret_key(dht), proxy_info);

    if (temp->tcp_c == nullptr) {
        kill_net_crypto(temp, nullptr, log);
        return nullptr;
    }

    temp->mem = mem;
    temp->rng = rng;
    temp->ns = ns;
    temp->handshake_mode = handshake_mode;

    new_keys(temp);
    new_symmetric_key(rng, temp->cookie_symmetric_key);
    temp->current_sleep_time = CRYPTO_SEND_PACKET_INTERVAL;

    bs_list_init(&temp->ip_port_list, mem, IP_PORT_KEY_SIZE, 8, ip_port_key_cmp);

    temp->cookie_request_tokens = COOKIE_REQUEST_MAX_TOKENS;
    temp->cookie_request_last_time = mono_time_get_ms(mono_time);

    return temp;
}

static void kill_timedout(Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
                          const Mono_Time *_Nonnull mono_time, Networking_Core *_Nonnull net)
{
    for (uint32_t i = 0; i < c->crypto_connections_count; ++i) {
        const Crypto_Connection *conn = get_crypto_connection_const(c, (int)i);
        if (conn == nullptr) {
            continue;
        }

        if (conn->d.status == CRYPTO_CONN_COOKIE_REQUESTING || conn->d.status == CRYPTO_CONN_HANDSHAKE_SENT
                || conn->d.status == CRYPTO_CONN_NOT_CONFIRMED) {
            if (conn->d.temp_packet_num_sent < MAX_NUM_SENDPACKET_TRIES) {
                continue;
            }

            connection_kill(c, log, mono_time, net, (int)i);
        }
    }
}

uint32_t crypto_run_interval(const Net_Crypto *c)
{
    return c->current_sleep_time;
}

void do_net_crypto(Net_Crypto *c, const Logger *log, const Mono_Time *mono_time, Ev *ev,
                   DHT *dht, Networking_Core *net)
{
    kill_timedout(c, log, mono_time, net);
    do_tcp(c, log, mono_time, ev, dht, net);
    send_crypto_packets(c, log, mono_time, net);
}

void kill_net_crypto(Net_Crypto *TOX_OWNED _Nullable c, Ev *ev, const Logger *log)
{
    if (c == nullptr) {
        return;
    }

    crypto_memzero(c->self_id_secret_key, sizeof(c->self_id_secret_key));
    crypto_memzero(c->cookie_symmetric_key, sizeof(c->cookie_symmetric_key));

    const uint32_t count = c->crypto_connections_count;
    Crypto_Connection *conns = TOX_TAKE(c->crypto_connections);
    TOX_SET(c->crypto_connections, c->crypto_connections_count, nullptr, 0);
    if (conns != nullptr) {
        for (uint32_t i = 0; i < count; ++i) {
            cleanup_crypto_connection_owned(&conns[i]);
        }
        cleanup_crypto_connection_owned(conns);
        free(conns);
    }

    kill_tcp_connections(TOX_TAKE(c->tcp_c), ev, log);
    bs_list_free(&c->ip_port_list);

    Net_Crypto_Event *evs = TOX_TAKE(c->events);
    TOX_SET(c->events, c->events_cap, nullptr, 0);
    free(evs);

    free(c);
}

void nc_testonly_get_secrets(const Net_Crypto *c, int conn_id,
                             uint8_t shared_key[CRYPTO_SHARED_KEY_SIZE],
                             uint8_t sent_nonce[CRYPTO_NONCE_SIZE],
                             uint8_t recv_nonce[CRYPTO_NONCE_SIZE])
{
    const Crypto_Connection *conn = get_crypto_connection_const(c, conn_id);
    if (conn != nullptr) {
        memcpy(shared_key, conn->d.shared_key, CRYPTO_SHARED_KEY_SIZE);
        memcpy(sent_nonce, conn->d.send_nonce, CRYPTO_NONCE_SIZE);
        memcpy(recv_nonce, conn->d.recv_nonce, CRYPTO_NONCE_SIZE);
    }
}

bool nc_testonly_get_noise_enabled(const Net_Crypto *c, int conn_id)
{
    const Crypto_Connection *conn = get_crypto_connection_const(c, conn_id);
    if (conn == nullptr) {
        return false;
    }
    return conn->d.noise_handshake_enabled;
}

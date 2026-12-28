/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2014 Tox project.
 */

/**
 * Implementation of the TCP relay server part of Tox.
 */
#include "TCP_server.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include "TCP_common.h"
#include "attributes.h"
#include "ccompat.h"
#include "crypto_core.h"
#include "forwarding.h"
#include "list.h"
#include "logger.h"
#include "mem.h"
#include "mono_time.h"
#include "net_profile.h"
#include "network.h"
#include "onion.h"
#include "os_memory.h"

#define TCP_SOCKET_LISTENING 0U
#define TCP_SOCKET_INCOMING 1U
#define TCP_SOCKET_UNCONFIRMED 2U
#define TCP_SOCKET_CONFIRMED 3U

#define TCP_SOCKET_KEY_INDEX_BITS 24U
#define TCP_SOCKET_KEY_INDEX_MASK ((1U << TCP_SOCKET_KEY_INDEX_BITS) - 1U)

static uint32_t tcp_socket_key(uint8_t type, uint32_t index)
{
    assert(index <= TCP_SOCKET_KEY_INDEX_MASK);
    return ((uint32_t)type << TCP_SOCKET_KEY_INDEX_BITS) | index;
}

static int pk_list_cmp(const uint8_t *_Nonnull TOX_COUNTED_BY(size) a,
                       const uint8_t *_Nonnull TOX_COUNTED_BY(size) b, size_t size)
{
    return memcmp(a, b, size);
}

typedef struct TCP_Secure_Conn {
    uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE];
    uint32_t index;
    uint8_t status; /* 0 if not used, 1 if other is offline, 2 if other is online. */
    uint8_t other_id;
} TCP_Secure_Conn;

typedef struct TCP_Secure_Connection {
    TCP_Connection con;

    uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE];
    uint8_t recv_nonce[CRYPTO_NONCE_SIZE];
    uint16_t next_packet_length;
    TCP_Secure_Conn connections[NUM_CLIENT_CONNECTIONS];
    uint8_t status;

    uint64_t identifier;

    uint64_t last_pinged;
    uint64_t ping_id;

    Ev_Watch_Id watch;
} TCP_Secure_Connection;

typedef struct TCP_Listening_Socket {
    Socket sock;
    Ev_Watch_Id watch;
} TCP_Listening_Socket;

struct TCP_Server {
    const Memory *TOX_STATIC _Nonnull mem;
    const Random *TOX_STATIC _Nonnull rng;
    const Network *TOX_STATIC _Nonnull ns;

    uint64_t last_run_pinged;
    TCP_Listening_Socket *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(listening_cap) listening;
    uint32_t listening_cap;
    uint32_t num_listening_socks;

    uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE];
    uint8_t secret_key[CRYPTO_SECRET_KEY_SIZE];

    TCP_Secure_Connection *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(incoming_cap) incoming_connection_queue;
    uint32_t incoming_cap;
    uint16_t incoming_connection_queue_index;

    TCP_Secure_Connection *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(unconfirmed_cap) unconfirmed_connection_queue;
    uint32_t unconfirmed_cap;
    uint16_t unconfirmed_connection_queue_index;

    TCP_Secure_Connection *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(accepted_connections_count) accepted_connections;
    uint32_t accepted_connections_count;
    uint32_t num_accepted_connections;

    uint64_t counter;

    BS_List accepted_key_list;

    Net_Profile *TOX_OWNED _Nullable net_profile;
};

static_assert(MAX_ACCEPTED_CONNECTIONS + 2U * MAX_INCOMING_CONNECTIONS < EV_MAX_WATCHES,
              "the event loop must be able to watch all of a relay's connections");

const uint8_t *TOX_COUNTED_BY(CRYPTO_PUBLIC_KEY_SIZE) tcp_server_public_key(const TCP_Server *tcp_server)
{
    return tcp_server->public_key;
}

size_t tcp_server_listen_count(const TCP_Server *tcp_server)
{
    return tcp_server->num_listening_socks;
}

static void put_net_profile(TCP_Server *_Nonnull tcp_server, Net_Profile *TOX_OWNED _Nullable np)
{
    netprof_kill(os_memory(), TOX_TAKE(tcp_server->net_profile));
    tcp_server->net_profile = np;
}

static void wipe_secure_connection(TCP_Secure_Connection *_Nonnull con)
{
    if (con->status != TCP_STATUS_NO_STATUS) {
        tcp_connection_cleanup(&con->con);
        crypto_memzero(con->con.shared_key, sizeof(con->con.shared_key));
        crypto_memzero(con->con.sent_nonce, sizeof(con->con.sent_nonce));
        crypto_memzero(con->recv_nonce, sizeof(con->recv_nonce));
        memset(con->public_key, 0, sizeof(con->public_key));
        memset(con->connections, 0, sizeof(con->connections));
        con->con.last_packet_length = 0;
        con->con.last_packet_sent = 0;
        con->next_packet_length = 0;
        con->status = TCP_STATUS_NO_STATUS;
        con->identifier = 0;
        con->last_pinged = 0;
        con->ping_id = 0;
        con->watch = EV_WATCH_INVALID;
    }
}

static void move_secure_connection(TCP_Secure_Connection *_Nonnull dst, TCP_Secure_Connection *_Nonnull src)
{
    tcp_connection_cleanup(&dst->con);

    dst->con.mem = src->con.mem;
    dst->con.rng = src->con.rng;
    dst->con.ns = src->con.ns;
    dst->con.sock = src->con.sock;
    dst->con.ip_port = src->con.ip_port;
    memcpy(dst->con.sent_nonce, src->con.sent_nonce, sizeof(dst->con.sent_nonce));
    memcpy(dst->con.shared_key, src->con.shared_key, sizeof(dst->con.shared_key));
    memcpy(dst->con.last_packet, src->con.last_packet, sizeof(dst->con.last_packet));
    dst->con.last_packet_length = src->con.last_packet_length;
    dst->con.last_packet_sent = src->con.last_packet_sent;

    const uint32_t pq_cap = src->con.priority_queue_cap;
    TCP_Priority_Item *pq = TOX_TAKE(src->con.priority_queue);
    TOX_SET(src->con.priority_queue, src->con.priority_queue_cap, nullptr, 0);
    TOX_SET(dst->con.priority_queue, dst->con.priority_queue_cap, pq, pq_cap);
    dst->con.priority_queue_head = src->con.priority_queue_head;
    dst->con.priority_queue_length = src->con.priority_queue_length;
    src->con.priority_queue_head = 0;
    src->con.priority_queue_length = 0;

    const uint16_t rp_wanted = src->con.recv_partial_wanted;
    uint8_t *rp = TOX_TAKE(src->con.recv_partial);
    TOX_SET(src->con.recv_partial, src->con.recv_partial_wanted, nullptr, 0);
    TOX_SET(dst->con.recv_partial, dst->con.recv_partial_wanted, rp, rp_wanted);
    dst->con.recv_partial_length = src->con.recv_partial_length;
    src->con.recv_partial_length = 0;

    memcpy(dst->public_key, src->public_key, sizeof(dst->public_key));
    memcpy(dst->recv_nonce, src->recv_nonce, sizeof(dst->recv_nonce));
    dst->next_packet_length = src->next_packet_length;
    memcpy(dst->connections, src->connections, sizeof(dst->connections));
    dst->status = src->status;
    dst->identifier = src->identifier;
    dst->last_pinged = src->last_pinged;
    dst->ping_id = src->ping_id;
    dst->watch = src->watch;

    crypto_memzero(src->con.shared_key, sizeof(src->con.shared_key));
    crypto_memzero(src->con.sent_nonce, sizeof(src->con.sent_nonce));
    crypto_memzero(src->recv_nonce, sizeof(src->recv_nonce));
    memset(src->public_key, 0, sizeof(src->public_key));
    memset(src->connections, 0, sizeof(src->connections));
    src->con.last_packet_length = 0;
    src->con.last_packet_sent = 0;
    src->next_packet_length = 0;
    src->status = TCP_STATUS_NO_STATUS;
    src->identifier = 0;
    src->last_pinged = 0;
    src->ping_id = 0;
    src->watch = EV_WATCH_INVALID;
}

static void kill_tcp_secure_connection_elem(Ev *_Nullable ev, const Logger *_Nullable logger, TCP_Secure_Connection *_Nonnull con)
{
    if (con->status == TCP_STATUS_NO_STATUS) {
        return;
    }

    if (ev != nullptr && con->watch != EV_WATCH_INVALID) {
        ev_del(ev, logger, con->watch);
    }
    kill_sock(con->con.ns, con->con.sock);
    wipe_secure_connection(con);
}

static void free_secure_conn_array(TCP_Secure_Connection *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(count) arr,
                                   uint32_t count, Ev *_Nullable ev, const Logger *_Nullable logger)
{
    if (arr == nullptr) {
        return;
    }

    for (uint32_t i = 0; i < count; ++i) {
        TCP_Secure_Connection *c = &arr[i];
        kill_tcp_secure_connection_elem(ev, logger, c);
        tcp_connection_cleanup(&c->con);
    }
    tcp_connection_cleanup(&arr->con);
    free(arr);
}

static int alloc_new_connections(TCP_Server *_Nonnull tcp_server, uint32_t num)
{
    const uint32_t old_size = tcp_server->accepted_connections_count;
    const uint32_t new_size = old_size + num;

    if (new_size < old_size) {
        return -1;
    }

    TCP_Secure_Connection *new_connections = (TCP_Secure_Connection *)calloc(new_size, sizeof(TCP_Secure_Connection));
    if (new_connections == nullptr) {
        return -1;
    }

    TCP_Secure_Connection *old = TOX_TAKE(tcp_server->accepted_connections);
    if (old != nullptr) {
        for (uint32_t i = 0; i < old_size; ++i) {
            move_secure_connection(&new_connections[i], &old[i]);
        }
        tcp_connection_cleanup(&old->con);
        free(old);
    }

    TOX_SET(tcp_server->accepted_connections, tcp_server->accepted_connections_count, new_connections, new_size);
    return 0;
}

static void free_accepted_connections(TCP_Server *_Nonnull tcp_server, Ev *_Nullable ev, const Logger *_Nullable logger)
{
    bs_list_free(&tcp_server->accepted_key_list);

    const uint32_t count = tcp_server->accepted_connections_count;
    TCP_Secure_Connection *arr = TOX_TAKE(tcp_server->accepted_connections);
    TOX_SET(tcp_server->accepted_connections, tcp_server->accepted_connections_count, nullptr, 0);
    free_secure_conn_array(arr, count, ev, logger);
}

static int get_tcp_connection_index(const TCP_Server *_Nonnull tcp_server,
                                    const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    return bs_list_find(&tcp_server->accepted_key_list, public_key, CRYPTO_PUBLIC_KEY_SIZE);
}

static int kill_accepted(TCP_Server *_Nonnull tcp_server, const Logger *_Nonnull logger, Ev *_Nullable ev, int index);

static int add_accepted(TCP_Server *_Nonnull tcp_server, const Logger *_Nonnull logger,
                        const Mono_Time *_Nonnull mono_time, Ev *_Nonnull ev,
                        TCP_Secure_Connection *_Nonnull con)
{
    uint8_t pk[CRYPTO_PUBLIC_KEY_SIZE] = {0};
    memcpy(pk, con->public_key, CRYPTO_PUBLIC_KEY_SIZE);

    int index = get_tcp_connection_index(tcp_server, pk);

    if (index != -1) {
        kill_accepted(tcp_server, logger, ev, index);
        index = -1;
    }

    if (tcp_server->num_accepted_connections >= MAX_ACCEPTED_CONNECTIONS) {
        LOGGER_DEBUG(logger, "Not accepting connection: too many clients");
        return -1;
    }

    if (tcp_server->accepted_connections_count == tcp_server->num_accepted_connections) {
        if (alloc_new_connections(tcp_server, 4) == -1) {
            return -1;
        }

        index = (int)tcp_server->num_accepted_connections;
    } else if (tcp_server->accepted_connections != nullptr) {
        for (uint32_t i = tcp_server->accepted_connections_count; i != 0; --i) {
            if (tcp_server->accepted_connections[i - 1].status == TCP_STATUS_NO_STATUS) {
                index = (int)(i - 1);
                break;
            }
        }
    }

    if (index < 0 || tcp_server->accepted_connections == nullptr || (uint32_t)index >= tcp_server->accepted_connections_count) {
        LOGGER_ERROR(logger, "FAIL index is -1");
        return -1;
    }

    if (!bs_list_add(&tcp_server->accepted_key_list, pk, CRYPTO_PUBLIC_KEY_SIZE, index)) {
        return -1;
    }

    TCP_Secure_Connection *slot = &tcp_server->accepted_connections[index];
    move_secure_connection(slot, con);

    slot->status = TCP_STATUS_CONFIRMED;
    ++tcp_server->num_accepted_connections;
    ++tcp_server->counter;
    slot->identifier = tcp_server->counter;
    slot->last_pinged = mono_time_get(mono_time);
    slot->ping_id = 0;

    return index;
}

static int rm_connection_index(TCP_Server *_Nonnull tcp_server, const Logger *_Nonnull logger, uint32_t owner_idx, uint8_t con_number);

static int kill_accepted(TCP_Server *tcp_server, const Logger *logger, Ev *ev, int index)
{
    if (tcp_server->accepted_connections == nullptr || index < 0 || (uint32_t)index >= tcp_server->accepted_connections_count) {
        return -1;
    }

    if (tcp_server->accepted_connections[index].status == TCP_STATUS_NO_STATUS) {
        return -1;
    }

    for (uint32_t i = 0; i < NUM_CLIENT_CONNECTIONS; ++i) {
        rm_connection_index(tcp_server, logger, (uint32_t)index, (uint8_t)i);
    }

    uint8_t pk[CRYPTO_PUBLIC_KEY_SIZE] = {0};
    memcpy(pk, tcp_server->accepted_connections[index].public_key, CRYPTO_PUBLIC_KEY_SIZE);

    if (!bs_list_remove(&tcp_server->accepted_key_list, pk, CRYPTO_PUBLIC_KEY_SIZE, index)) {
        return -1;
    }

    kill_tcp_secure_connection_elem(ev, logger, &tcp_server->accepted_connections[index]);
    --tcp_server->num_accepted_connections;

    if (tcp_server->num_accepted_connections == 0) {
        free_accepted_connections(tcp_server, ev, logger);
    }

    return 0;
}

static int handle_tcp_handshake(const Logger *_Nonnull logger, TCP_Secure_Connection *_Nonnull con,
                                const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length,
                                const uint8_t self_secret_key[_Nonnull CRYPTO_SECRET_KEY_SIZE])
{
    if (length != TCP_CLIENT_HANDSHAKE_SIZE) {
        LOGGER_ERROR(logger, "invalid handshake length: %d != %d", length, TCP_CLIENT_HANDSHAKE_SIZE);
        return -1;
    }

    if (con->status != TCP_STATUS_CONNECTED) {
        LOGGER_ERROR(logger, "TCP connection %u not connected", (unsigned int)con->identifier);
        return -1;
    }

    uint8_t shared_key[CRYPTO_SHARED_KEY_SIZE] = {0};
    if (encrypt_precompute(data, self_secret_key, shared_key) != 0) {
        LOGGER_ERROR(logger, "invalid TCP handshake, shared key pre-computation failed");
        return -1;
    }
    uint8_t plain[TCP_HANDSHAKE_PLAIN_SIZE] = {0};
    int len = decrypt_data_symmetric(con->con.mem, shared_key, data + CRYPTO_PUBLIC_KEY_SIZE,
                                     data + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE,
                                     TCP_HANDSHAKE_PLAIN_SIZE + CRYPTO_MAC_SIZE, plain);

    if (len != TCP_HANDSHAKE_PLAIN_SIZE) {
        LOGGER_ERROR(logger, "invalid TCP handshake decrypted length: %d != %d", len, TCP_HANDSHAKE_PLAIN_SIZE);
        crypto_memzero(shared_key, sizeof(shared_key));
        return -1;
    }

    memcpy(con->public_key, data, CRYPTO_PUBLIC_KEY_SIZE);
    uint8_t temp_secret_key[CRYPTO_SECRET_KEY_SIZE] = {0};
    uint8_t resp_plain[TCP_HANDSHAKE_PLAIN_SIZE] = {0};
    crypto_new_keypair(con->con.rng, resp_plain, temp_secret_key);
    random_nonce(con->con.rng, con->con.sent_nonce);
    memcpy(resp_plain + CRYPTO_PUBLIC_KEY_SIZE, con->con.sent_nonce, CRYPTO_NONCE_SIZE);
    memcpy(con->recv_nonce, plain + CRYPTO_PUBLIC_KEY_SIZE, CRYPTO_NONCE_SIZE);

    uint8_t response[TCP_SERVER_HANDSHAKE_SIZE] = {0};
    random_nonce(con->con.rng, response);

    len = encrypt_data_symmetric(con->con.mem, shared_key, response, resp_plain, TCP_HANDSHAKE_PLAIN_SIZE,
                                 response + CRYPTO_NONCE_SIZE);

    crypto_memzero(shared_key, sizeof(shared_key));

    if (len != TCP_HANDSHAKE_PLAIN_SIZE + CRYPTO_MAC_SIZE) {
        crypto_memzero(temp_secret_key, sizeof(temp_secret_key));
        return -1;
    }

    if (encrypt_precompute(plain, temp_secret_key, con->con.shared_key) != 0) {
        LOGGER_ERROR(logger, "invalid TCP handshake, session shared key precomputation failed");
        crypto_memzero(temp_secret_key, sizeof(temp_secret_key));
        return -1;
    }

    crypto_memzero(temp_secret_key, sizeof(temp_secret_key));

    const IP_Port ipp = {0};

    if (TCP_SERVER_HANDSHAKE_SIZE != net_send(con->con.ns, logger, con->con.sock, response, TCP_SERVER_HANDSHAKE_SIZE, &ipp)) {
        return -1;
    }

    con->status = TCP_STATUS_UNCONFIRMED;
    return 1;
}

static int read_connection_handshake(const Logger *_Nonnull logger, TCP_Secure_Connection *_Nonnull con,
                                     const uint8_t self_secret_key[_Nonnull CRYPTO_SECRET_KEY_SIZE])
{
    uint8_t data[TCP_CLIENT_HANDSHAKE_SIZE] = {0};
    const int len = read_tcp_packet(logger, &con->con, data, TCP_CLIENT_HANDSHAKE_SIZE);

    if (len < 0) {
        LOGGER_TRACE(logger, "connection handshake is not ready yet");
        return 0;
    }

    return handle_tcp_handshake(logger, con, data, (uint16_t)len, self_secret_key);
}

static int server_write_packet(TCP_Server *_Nonnull tcp_server, const Logger *_Nonnull logger,
                               uint32_t con_id, const uint8_t *_Nonnull TOX_COUNTED_BY(length) data,
                               uint16_t length, bool priority)
{
    Net_Profile *np = TOX_TAKE(tcp_server->net_profile);
    if (tcp_server->accepted_connections == nullptr || con_id >= tcp_server->accepted_connections_count) {
        put_net_profile(tcp_server, np);
        return -1;
    }
    const int ret = write_packet_tcp_secure_connection(logger, &tcp_server->accepted_connections[con_id].con,
                    np, data, length, priority);
    put_net_profile(tcp_server, np);
    return ret;
}

static int send_routing_response(TCP_Server *_Nonnull tcp_server, const Logger *_Nonnull logger,
                                 uint32_t con_id, uint8_t rpid,
                                 const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    uint8_t data[2 + CRYPTO_PUBLIC_KEY_SIZE] = {0};
    data[0] = TCP_PACKET_ROUTING_RESPONSE;
    data[1] = rpid;
    memcpy(data + 2, public_key, CRYPTO_PUBLIC_KEY_SIZE);

    return server_write_packet(tcp_server, logger, con_id, data, sizeof(data), true);
}

static int send_connect_notification(TCP_Server *_Nonnull tcp_server, const Logger *_Nonnull logger,
                                     uint32_t con_id, uint8_t id)
{
    uint8_t data[2] = {TCP_PACKET_CONNECTION_NOTIFICATION, (uint8_t)(id + NUM_RESERVED_PORTS)};
    return server_write_packet(tcp_server, logger, con_id, data, sizeof(data), true);
}

static int send_disconnect_notification(TCP_Server *_Nonnull tcp_server, const Logger *_Nonnull logger,
                                        uint32_t con_id, uint8_t id)
{
    uint8_t data[2] = {TCP_PACKET_DISCONNECT_NOTIFICATION, (uint8_t)(id + NUM_RESERVED_PORTS)};
    return server_write_packet(tcp_server, logger, con_id, data, sizeof(data), true);
}

static int handle_tcp_routing_req(TCP_Server *_Nonnull tcp_server, const Logger *_Nonnull logger,
                                  uint32_t con_id, const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    if (tcp_server->accepted_connections == nullptr || con_id >= tcp_server->accepted_connections_count) {
        return -1;
    }

    uint32_t index = UINT32_MAX;
    uint8_t con_pk[CRYPTO_PUBLIC_KEY_SIZE] = {0};
    memcpy(con_pk, tcp_server->accepted_connections[con_id].public_key, CRYPTO_PUBLIC_KEY_SIZE);

    if (pk_equal(con_pk, public_key)) {
        if (send_routing_response(tcp_server, logger, con_id, 0, public_key) == -1) {
            return -1;
        }
        return 0;
    }

    for (uint32_t i = 0; i < NUM_CLIENT_CONNECTIONS; ++i) {
        if (tcp_server->accepted_connections[con_id].connections[i].status != 0) {
            if (pk_equal(public_key, tcp_server->accepted_connections[con_id].connections[i].public_key)) {
                if (send_routing_response(tcp_server, logger, con_id, (uint8_t)(i + NUM_RESERVED_PORTS), public_key) == -1) {
                    return -1;
                }
                return 0;
            }
        } else if (index == UINT32_MAX) {
            index = i;
        }
    }

    if (index == UINT32_MAX) {
        if (send_routing_response(tcp_server, logger, con_id, 0, public_key) == -1) {
            return -1;
        }
        return 0;
    }

    const int ret = send_routing_response(tcp_server, logger, con_id, (uint8_t)(index + NUM_RESERVED_PORTS), public_key);

    if (ret == 0) {
        return 0;
    }

    if (ret == -1) {
        return -1;
    }

    if (tcp_server->accepted_connections == nullptr || con_id >= tcp_server->accepted_connections_count) {
        return -1;
    }

    tcp_server->accepted_connections[con_id].connections[index].status = 1;
    memcpy(tcp_server->accepted_connections[con_id].connections[index].public_key, public_key, CRYPTO_PUBLIC_KEY_SIZE);
    const int other_index = get_tcp_connection_index(tcp_server, public_key);

    if (other_index >= 0 && (uint32_t)other_index < tcp_server->accepted_connections_count) {
        uint32_t other_id = UINT32_MAX;

        for (uint32_t i = 0; i < NUM_CLIENT_CONNECTIONS; ++i) {
            if (tcp_server->accepted_connections[other_index].connections[i].status == 1
                    && pk_equal(tcp_server->accepted_connections[other_index].connections[i].public_key, con_pk)) {
                other_id = i;
                break;
            }
        }

        if (other_id != UINT32_MAX) {
            tcp_server->accepted_connections[con_id].connections[index].status = 2;
            tcp_server->accepted_connections[con_id].connections[index].index = (uint32_t)other_index;
            tcp_server->accepted_connections[con_id].connections[index].other_id = (uint8_t)other_id;
            tcp_server->accepted_connections[other_index].connections[other_id].status = 2;
            tcp_server->accepted_connections[other_index].connections[other_id].index = con_id;
            tcp_server->accepted_connections[other_index].connections[other_id].other_id = (uint8_t)index;
            send_connect_notification(tcp_server, logger, con_id, (uint8_t)index);
            send_connect_notification(tcp_server, logger, (uint32_t)other_index, (uint8_t)other_id);
        }
    }

    return 0;
}

static int handle_tcp_oob_send(TCP_Server *_Nonnull tcp_server, const Logger *_Nonnull logger,
                               uint32_t con_id,
                               const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                               const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length == 0 || length > TCP_MAX_OOB_DATA_LENGTH) {
        return -1;
    }

    if (tcp_server->accepted_connections == nullptr || con_id >= tcp_server->accepted_connections_count) {
        return -1;
    }

    uint8_t sender_pk[CRYPTO_PUBLIC_KEY_SIZE] = {0};
    memcpy(sender_pk, tcp_server->accepted_connections[con_id].public_key, CRYPTO_PUBLIC_KEY_SIZE);

    const int other_index = get_tcp_connection_index(tcp_server, public_key);

    if (other_index >= 0 && (uint32_t)other_index < tcp_server->accepted_connections_count) {
        const uint16_t resp_packet_size = (uint16_t)(1U + CRYPTO_PUBLIC_KEY_SIZE + length);
        uint8_t resp_packet[1 + CRYPTO_PUBLIC_KEY_SIZE + TCP_MAX_OOB_DATA_LENGTH] = {0};
        resp_packet[0] = TCP_PACKET_OOB_RECV;
        memcpy(resp_packet + 1, sender_pk, CRYPTO_PUBLIC_KEY_SIZE);
        memcpy(resp_packet + 1 + CRYPTO_PUBLIC_KEY_SIZE, data, length);
        server_write_packet(tcp_server, logger, (uint32_t)other_index, resp_packet, resp_packet_size, false);
    }

    return 0;
}

static int rm_connection_index(TCP_Server *tcp_server, const Logger *logger, uint32_t owner_idx, uint8_t con_number)
{
    if (con_number >= NUM_CLIENT_CONNECTIONS || tcp_server->accepted_connections == nullptr
            || owner_idx >= tcp_server->accepted_connections_count) {
        return -1;
    }

    if (tcp_server->accepted_connections[owner_idx].connections[con_number].status != 0) {
        const uint8_t status = tcp_server->accepted_connections[owner_idx].connections[con_number].status;
        const uint32_t index = tcp_server->accepted_connections[owner_idx].connections[con_number].index;
        const uint8_t other_id = tcp_server->accepted_connections[owner_idx].connections[con_number].other_id;

        tcp_server->accepted_connections[owner_idx].connections[con_number].index = 0;
        tcp_server->accepted_connections[owner_idx].connections[con_number].other_id = 0;
        tcp_server->accepted_connections[owner_idx].connections[con_number].status = 0;

        if (status == 2) {
            if (index >= tcp_server->accepted_connections_count) {
                return -1;
            }

            tcp_server->accepted_connections[index].connections[other_id].other_id = 0;
            tcp_server->accepted_connections[index].connections[other_id].index = 0;
            tcp_server->accepted_connections[index].connections[other_id].status = 1;
            send_disconnect_notification(tcp_server, logger, index, other_id);
        }

        return 0;
    }

    return -1;
}

static Destination con_id_to_destination(uint32_t con_id, uint64_t identifier)
{
    const TCP_Client_Id id = {con_id, identifier};
    const Destination dest = {DESTINATION_TYPE_TCP_CLIENT, {.tcp_client = id}};
    return dest;
}

static bool destination_to_con_id(const TCP_Server *_Nonnull tcp_server, const Destination *_Nonnull dest, uint32_t *_Nonnull con_id)
{
    if (dest->type != DESTINATION_TYPE_TCP_CLIENT || tcp_server->accepted_connections == nullptr) {
        return false;
    }

    const TCP_Client_Id cid = dest->value.tcp_client;
    *con_id = cid.con_id;

    return *con_id < tcp_server->accepted_connections_count &&
           tcp_server->accepted_connections[*con_id].identifier == cid.identifier;
}

int tcp_server_handle_onion_recv_1(TCP_Server *tcp_server, const Logger *logger, const Destination *dest,
                                   const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (1U + length + CRYPTO_MAC_SIZE > MAX_PACKET_SIZE) {
        return 1;
    }

    uint32_t index = 0;

    if (!destination_to_con_id(tcp_server, dest, &index)) {
        return 1;
    }

    const uint16_t packet_size = (uint16_t)(1U + length);
    uint8_t packet[MAX_PACKET_SIZE] = {0};
    packet[0] = TCP_PACKET_ONION_RESPONSE;
    if (length > 0) {
        memcpy(packet + 1, data, length);
    }

    if (server_write_packet(tcp_server, logger, index, packet, packet_size, false) != 1) {
        return 1;
    }

    return 0;
}

bool tcp_server_handle_forward_reply(TCP_Server *tcp_server, const Logger *logger,
                                     const uint8_t *TOX_COUNTED_BY(sendback_data_len) sendback_data,
                                     uint16_t sendback_data_len,
                                     const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (1U + length + CRYPTO_MAC_SIZE > MAX_PACKET_SIZE) {
        return false;
    }

    if (sendback_data_len != 1 + sizeof(uint32_t) + sizeof(uint64_t)) {
        return false;
    }

    if (sendback_data[0] != SENDBACK_TCP) {
        return false;
    }

    uint32_t con_id = 0;
    uint64_t identifier = 0;
    net_unpack_u32(sendback_data + 1, &con_id);
    net_unpack_u64(sendback_data + 1 + sizeof(uint32_t), &identifier);

    if (tcp_server->accepted_connections == nullptr || con_id >= tcp_server->accepted_connections_count) {
        return false;
    }

    if (tcp_server->accepted_connections[con_id].identifier != identifier) {
        return false;
    }

    const uint16_t packet_size = (uint16_t)(1U + length);
    uint8_t packet[MAX_PACKET_SIZE] = {0};
    packet[0] = TCP_PACKET_FORWARDING;
    if (length > 0) {
        memcpy(packet + 1, data, length);
    }

    return server_write_packet(tcp_server, logger, con_id, packet, packet_size, false) == 1;
}

static int handle_tcp_packet(TCP_Server *_Nonnull tcp_server, const Logger *_Nonnull logger,
                             const Mono_Time *_Nonnull mono_time, Networking_Core *_Nullable net,
                             const Onion *_Nullable onion, const Forwarding *_Nullable forwarding,
                             uint32_t con_id, const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length == 0 || tcp_server->accepted_connections == nullptr || con_id >= tcp_server->accepted_connections_count) {
        return -1;
    }

    Tcp_Packet type = TCP_PACKET_ROUTING_REQUEST;
    const char *TOX_STATIC type_name = tcp_packet_from_int(data[0], &type)
                                       ? tcp_packet_type_to_string(type) : "<invalid Tcp_Packet>";

    LOGGER_TRACE(logger, "Received TCP packet for connection %u of type %s (%u) and length %u.", con_id,
                 type_name, data[0], length);

    netprof_record_packet(tcp_server->net_profile, data[0], length, PACKET_DIRECTION_RECV);

    switch (data[0]) {
        case TCP_PACKET_ROUTING_REQUEST: {
            if (length != 1 + CRYPTO_PUBLIC_KEY_SIZE) {
                return -1;
            }

            LOGGER_TRACE(logger, "handling routing request for %u", con_id);
            return handle_tcp_routing_req(tcp_server, logger, con_id, data + 1);
        }

        case TCP_PACKET_CONNECTION_NOTIFICATION: {
            if (length != 2) {
                return -1;
            }

            LOGGER_TRACE(logger, "handling connection notification for %u", con_id);
            break;
        }

        case TCP_PACKET_DISCONNECT_NOTIFICATION: {
            if (length != 2 || data[1] < NUM_RESERVED_PORTS) {
                return -1;
            }

            LOGGER_TRACE(logger, "handling disconnect notification for %u", con_id);
            return rm_connection_index(tcp_server, logger, con_id, (uint8_t)(data[1] - NUM_RESERVED_PORTS));
        }

        case TCP_PACKET_PING: {
            if (length != 1 + sizeof(uint64_t)) {
                return -1;
            }

            LOGGER_TRACE(logger, "handling ping for %u", con_id);

            uint8_t response[1 + sizeof(uint64_t)] = {0};
            response[0] = TCP_PACKET_PONG;
            memcpy(response + 1, data + 1, sizeof(uint64_t));
            server_write_packet(tcp_server, logger, con_id, response, sizeof(response), true);
            return 0;
        }

        case TCP_PACKET_PONG: {
            if (length != 1 + sizeof(uint64_t)) {
                return -1;
            }

            LOGGER_TRACE(logger, "handling pong for %u", con_id);

            uint64_t ping_id = 0;
            memcpy(&ping_id, data + 1, sizeof(uint64_t));

            if (ping_id != 0) {
                if (ping_id == tcp_server->accepted_connections[con_id].ping_id) {
                    tcp_server->accepted_connections[con_id].ping_id = 0;
                }
                return 0;
            }

            return -1;
        }

        case TCP_PACKET_OOB_SEND: {
            if (length <= 1 + CRYPTO_PUBLIC_KEY_SIZE) {
                return -1;
            }

            LOGGER_TRACE(logger, "handling oob send for %u", con_id);
            return handle_tcp_oob_send(tcp_server, logger, con_id, data + 1,
                                       data + 1 + CRYPTO_PUBLIC_KEY_SIZE,
                                       (uint16_t)(length - (1 + CRYPTO_PUBLIC_KEY_SIZE)));
        }

        case TCP_PACKET_ONION_REQUEST: {
            LOGGER_TRACE(logger, "handling onion request for %u", con_id);

            if (onion != nullptr && net != nullptr) {
                if (length <= 1 + CRYPTO_NONCE_SIZE + ONION_SEND_BASE * 2) {
                    return -1;
                }

                const Destination source = con_id_to_destination(con_id, tcp_server->accepted_connections[con_id].identifier);
                onion_send_1(onion, logger, net, data + 1 + CRYPTO_NONCE_SIZE,
                             (uint16_t)(length - (1 + CRYPTO_NONCE_SIZE)), &source, data + 1);
            }

            return 0;
        }

        case TCP_PACKET_ONION_RESPONSE: {
            LOGGER_TRACE(logger, "handling onion response for %u", con_id);
            return -1;
        }

        case TCP_PACKET_FORWARD_REQUEST: {
            if (forwarding == nullptr || net == nullptr) {
                return -1;
            }

            const uint16_t sendback_data_len = 1 + sizeof(uint32_t) + sizeof(uint64_t);
            uint8_t sendback_data[1 + sizeof(uint32_t) + sizeof(uint64_t)] = {0};
            sendback_data[0] = SENDBACK_TCP;
            net_pack_u32(sendback_data + 1, con_id);
            net_pack_u64(sendback_data + 1 + sizeof(uint32_t), tcp_server->accepted_connections[con_id].identifier);

            IP_Port dest = {0};
            const int ipport_length = unpack_ip_port(&dest, data + 1, (uint16_t)(length - 1));

            if (ipport_length < 0) {
                return -1;
            }

            const uint16_t forward_data_off = (uint16_t)(1 + ipport_length);
            const uint16_t forward_data_len = (uint16_t)(length - forward_data_off);

            if (forward_data_len > MAX_FORWARD_DATA_SIZE) {
                return -1;
            }

            send_forwarding(forwarding, logger, mono_time, net, &dest, sendback_data, sendback_data_len,
                            data + forward_data_off, forward_data_len);
            return 0;
        }

        case TCP_PACKET_FORWARDING: {
            return -1;
        }

        default: {
            if (data[0] < NUM_RESERVED_PORTS) {
                return -1;
            }

            const uint8_t c_id = (uint8_t)(data[0] - NUM_RESERVED_PORTS);
            LOGGER_TRACE(logger, "handling packet id %u for %u", c_id, con_id);

            if (c_id >= NUM_CLIENT_CONNECTIONS) {
                return -1;
            }

            const TCP_Secure_Conn peer = tcp_server->accepted_connections[con_id].connections[c_id];

            if (peer.status == 0) {
                return -1;
            }

            if (peer.status != 2) {
                return 0;
            }

            if (peer.index >= tcp_server->accepted_connections_count || length > MAX_PACKET_SIZE) {
                return -1;
            }

            const uint8_t other_c_id = (uint8_t)(peer.other_id + NUM_RESERVED_PORTS);
            uint8_t new_data[MAX_PACKET_SIZE] = {0};
            memcpy(new_data, data, length);
            new_data[0] = other_c_id;
            const int ret = server_write_packet(tcp_server, logger, peer.index, new_data, length, false);

            return ret == -1 ? -1 : 0;
        }
    }

    return 0;
}

static int confirm_tcp_connection(TCP_Server *_Nonnull tcp_server, const Logger *_Nonnull logger,
                                  const Mono_Time *_Nonnull mono_time, Ev *_Nonnull ev,
                                  Networking_Core *_Nullable net, const Onion *_Nullable onion,
                                  const Forwarding *_Nullable forwarding,
                                  uint32_t unconfirmed_idx,
                                  const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (tcp_server->unconfirmed_connection_queue == nullptr || unconfirmed_idx >= tcp_server->unconfirmed_cap) {
        return -1;
    }

    TCP_Secure_Connection moved = {.con = {.mem = tcp_server->mem, .rng = tcp_server->rng, .ns = tcp_server->ns}};
    move_secure_connection(&moved, &tcp_server->unconfirmed_connection_queue[unconfirmed_idx]);

    const int index = add_accepted(tcp_server, logger, mono_time, ev, &moved);

    if (index == -1) {
        LOGGER_DEBUG(logger, "dropping connection %u: not accepted", (unsigned int)moved.identifier);
        kill_tcp_secure_connection_elem(ev, logger, &moved);
        tcp_connection_cleanup(&moved.con);
        return -1;
    }

    tcp_connection_cleanup(&moved.con);

    if (tcp_server->accepted_connections != nullptr && (uint32_t)index < tcp_server->accepted_connections_count) {
        ev_mod(ev, logger, tcp_server->accepted_connections[index].watch, EV_READ,
               tcp_socket_key(TCP_SOCKET_CONFIRMED, (uint32_t)index));
    }

    if (handle_tcp_packet(tcp_server, logger, mono_time, net, onion, forwarding, (uint32_t)index, data, length) == -1) {
        LOGGER_DEBUG(logger, "dropping connection %d: data packet (len=%d) not handled", index, length);
        kill_accepted(tcp_server, logger, ev, index);
        return -1;
    }

    return index;
}

static int accept_connection(TCP_Server *_Nonnull tcp_server, const Logger *_Nonnull logger, Ev *_Nonnull ev, Socket sock)
{
    if (!sock_valid(sock) || tcp_server->incoming_connection_queue == nullptr || tcp_server->incoming_cap == 0) {
        if (sock_valid(sock)) {
            kill_sock(tcp_server->ns, sock);
        }
        return -1;
    }

    if (!set_socket_nonblock(tcp_server->ns, sock)) {
        kill_sock(tcp_server->ns, sock);
        return -1;
    }

    if (!set_socket_nosigpipe(tcp_server->ns, sock)) {
        kill_sock(tcp_server->ns, sock);
        return -1;
    }

    const uint32_t index = tcp_server->incoming_connection_queue_index % tcp_server->incoming_cap;
    TCP_Secure_Connection *conn = &tcp_server->incoming_connection_queue[index];

    if (conn->status != TCP_STATUS_NO_STATUS) {
        LOGGER_DEBUG(logger, "connection %u dropped before accepting", index);
        kill_tcp_secure_connection_elem(ev, logger, conn);
    }

    conn->watch = ev_add(ev, logger, sock, EV_READ, EV_TAG_TCP_SERVER, 0,
                         tcp_socket_key(TCP_SOCKET_INCOMING, index));

    if (conn->watch == EV_WATCH_INVALID) {
        LOGGER_ERROR(logger, "failed to watch incoming connection %u", index);
        kill_sock(tcp_server->ns, sock);
        return -1;
    }

    conn->status = TCP_STATUS_CONNECTED;
    conn->con.ns = tcp_server->ns;
    conn->con.mem = tcp_server->mem;
    conn->con.rng = tcp_server->rng;
    conn->con.sock = sock;
    conn->next_packet_length = 0;

    ++tcp_server->incoming_connection_queue_index;
    return (int)index;
}

static Socket new_listening_tcp_socket(const Logger *_Nonnull logger, const Network *_Nonnull ns, IP_Type type, uint16_t port)
{
    const Socket sock = net_socket(ns, type, TOX_SOCK_STREAM, TOX_PROTO_TCP);

    if (!sock_valid(sock)) {
        LOGGER_ERROR(logger, "TCP socket creation failed (IP type = %u)", (unsigned int)type);
        return net_invalid_socket();
    }

    bool ok = set_socket_nonblock(ns, sock);

    if (ok && type == IP_TYPE_V6) {
        ok = set_socket_dualstack(ns, sock);
    }

    if (ok) {
        ok = set_socket_reuseaddr(ns, sock);
    }

    ok = ok && bind_to_port(ns, sock, type, port) && (net_listen(ns, sock, (int)TCP_MAX_BACKLOG) == 0);

    if (!ok) {
        char error_str[NET_STRERROR_SIZE] = {0};
        net_strerror(net_error(), error_str);
        LOGGER_WARNING(logger, "could not bind to TCP port %d (IP type = %u): %s",
                       port, (unsigned int)type, error_str);
        kill_sock(ns, sock);
        return net_invalid_socket();
    }

    LOGGER_DEBUG(logger, "successfully bound to TCP port %d", port);
    return sock;
}

TCP_Server *TOX_OWNED _Nullable new_tcp_server(
    const Logger *logger, const Memory *TOX_STATIC mem,
    const Random *TOX_STATIC rng, const Network *TOX_STATIC ns,
    Ev *ev, bool ipv6_enabled, uint16_t num_sockets,
    const uint16_t *TOX_COUNTED_BY(num_sockets) ports,
    const uint8_t secret_key[CRYPTO_SECRET_KEY_SIZE])
{
    if (num_sockets == 0) {
        LOGGER_ERROR(logger, "no sockets");
        return nullptr;
    }

    TCP_Server *temp = (TCP_Server *)calloc(1, sizeof(TCP_Server));
    if (temp == nullptr) {
        LOGGER_ERROR(logger, "TCP server allocation failed");
        return nullptr;
    }

    Net_Profile *np = netprof_new(logger, mem);
    TCP_Listening_Socket *listening = (TCP_Listening_Socket *)calloc(num_sockets, sizeof(TCP_Listening_Socket));
    TCP_Secure_Connection *incoming = (TCP_Secure_Connection *)calloc(MAX_INCOMING_CONNECTIONS, sizeof(TCP_Secure_Connection));
    TCP_Secure_Connection *unconfirmed = (TCP_Secure_Connection *)calloc(MAX_INCOMING_CONNECTIONS, sizeof(TCP_Secure_Connection));

    if (np == nullptr || listening == nullptr
            || incoming == nullptr || unconfirmed == nullptr) {
        LOGGER_ERROR(logger, "TCP server sub-allocation failed");
        netprof_kill(mem, np);
        free(listening);
        free_secure_conn_array(incoming, MAX_INCOMING_CONNECTIONS, nullptr, nullptr);
        free_secure_conn_array(unconfirmed, MAX_INCOMING_CONNECTIONS, nullptr, nullptr);
        free(temp);
        return nullptr;
    }

    temp->net_profile = np;
    temp->mem = mem;
    temp->ns = ns;
    temp->rng = rng;
    TOX_SET(temp->listening, temp->listening_cap, listening, num_sockets);
    TOX_SET(temp->incoming_connection_queue, temp->incoming_cap, incoming, MAX_INCOMING_CONNECTIONS);
    TOX_SET(temp->unconfirmed_connection_queue, temp->unconfirmed_cap, unconfirmed, MAX_INCOMING_CONNECTIONS);

    const IP_Type type = ipv6_enabled ? IP_TYPE_V6 : IP_TYPE_V4;

    for (uint32_t i = 0; i < num_sockets; ++i) {
        const Socket sock = new_listening_tcp_socket(logger, ns, type, ports[i]);

        if (!sock_valid(sock)) {
            continue;
        }

        if (temp->num_listening_socks < temp->listening_cap) {
            temp->listening[temp->num_listening_socks].sock = sock;
            temp->listening[temp->num_listening_socks].watch = EV_WATCH_INVALID;
            ++temp->num_listening_socks;
        } else {
            kill_sock(ns, sock);
        }
    }

    if (temp->num_listening_socks == 0) {
        kill_tcp_server(temp, ev, logger);
        return nullptr;
    }

    memcpy(temp->secret_key, secret_key, CRYPTO_SECRET_KEY_SIZE);
    crypto_derive_public_key(temp->public_key, temp->secret_key);

    bs_list_init(&temp->accepted_key_list, mem, CRYPTO_PUBLIC_KEY_SIZE, 8, pk_list_cmp);

    for (uint32_t i = 0; i < temp->num_listening_socks; ++i) {
        temp->listening[i].watch = ev_add(ev, logger, temp->listening[i].sock, EV_READ, EV_TAG_TCP_SERVER, 0,
                                          tcp_socket_key(TCP_SOCKET_LISTENING, i));

        if (temp->listening[i].watch == EV_WATCH_INVALID) {
            LOGGER_ERROR(logger, "failed to watch a listening TCP socket");
            kill_tcp_server(temp, ev, logger);
            return nullptr;
        }
    }

    return temp;
}

static int do_incoming(TCP_Server *_Nonnull tcp_server, const Logger *_Nonnull logger, Ev *_Nonnull ev, uint32_t i)
{
    if (tcp_server->incoming_connection_queue == nullptr || i >= tcp_server->incoming_cap
            || tcp_server->unconfirmed_connection_queue == nullptr || tcp_server->unconfirmed_cap == 0) {
        return -1;
    }

    TCP_Secure_Connection *const conn = &tcp_server->incoming_connection_queue[i];

    if (conn->status != TCP_STATUS_CONNECTED) {
        return -1;
    }

    LOGGER_TRACE(logger, "handling incoming TCP connection %u", i);

    uint8_t secret_key[CRYPTO_SECRET_KEY_SIZE] = {0};
    memcpy(secret_key, tcp_server->secret_key, CRYPTO_SECRET_KEY_SIZE);
    const int ret = read_connection_handshake(logger, conn, secret_key);
    crypto_memzero(secret_key, sizeof(secret_key));

    if (ret == -1) {
        LOGGER_TRACE(logger, "incoming connection %u dropped due to failed handshake", i);
        kill_tcp_secure_connection_elem(ev, logger, conn);
        return -1;
    }

    if (ret != 1) {
        return -1;
    }

    const uint32_t index_new = tcp_server->unconfirmed_connection_queue_index % tcp_server->unconfirmed_cap;
    TCP_Secure_Connection *conn_new = &tcp_server->unconfirmed_connection_queue[index_new];

    if (conn_new->status != TCP_STATUS_NO_STATUS) {
        LOGGER_ERROR(logger, "incoming connection %u would overwrite existing", i);
        kill_tcp_secure_connection_elem(ev, logger, conn_new);
    }

    move_secure_connection(conn_new, conn);
    ++tcp_server->unconfirmed_connection_queue_index;

    ev_mod(ev, logger, conn_new->watch, EV_READ, tcp_socket_key(TCP_SOCKET_UNCONFIRMED, index_new));

    return (int)index_new;
}

static int do_unconfirmed(TCP_Server *_Nonnull tcp_server, const Logger *_Nonnull logger,
                          const Mono_Time *_Nonnull mono_time, Ev *_Nonnull ev,
                          Networking_Core *_Nullable net, const Onion *_Nullable onion,
                          const Forwarding *_Nullable forwarding, uint32_t i)
{
    if (tcp_server->unconfirmed_connection_queue == nullptr || i >= tcp_server->unconfirmed_cap) {
        return -1;
    }

    TCP_Secure_Connection *const conn = &tcp_server->unconfirmed_connection_queue[i];

    if (conn->status != TCP_STATUS_UNCONFIRMED) {
        return -1;
    }

    LOGGER_TRACE(logger, "handling unconfirmed TCP connection %u", i);

    uint8_t packet[MAX_PACKET_SIZE] = {0};
    const int len = read_packet_tcp_secure_connection(logger, &conn->con, &conn->next_packet_length,
                    conn->recv_nonce, packet, sizeof(packet));

    if (len == 0) {
        return -1;
    }

    if (len < 0) {
        kill_tcp_secure_connection_elem(ev, logger, conn);
        return -1;
    }

    return confirm_tcp_connection(tcp_server, logger, mono_time, ev, net, onion, forwarding, i, packet, (uint16_t)len);
}

static bool tcp_process_secure_packet(TCP_Server *_Nonnull tcp_server, const Logger *_Nonnull logger,
                                      const Mono_Time *_Nonnull mono_time, Ev *_Nonnull ev,
                                      Networking_Core *_Nullable net, const Onion *_Nullable onion,
                                      const Forwarding *_Nullable forwarding, uint32_t i)
{
    if (tcp_server->accepted_connections == nullptr || i >= tcp_server->accepted_connections_count) {
        return false;
    }

    TCP_Secure_Connection *const conn = &tcp_server->accepted_connections[i];

    uint8_t packet[MAX_PACKET_SIZE] = {0};
    const int len = read_packet_tcp_secure_connection(logger, &conn->con, &conn->next_packet_length,
                    conn->recv_nonce, packet, sizeof(packet));
    LOGGER_TRACE(logger, "processing packet for %u: %d", i, len);

    if (len == 0) {
        return false;
    }

    if (len < 0) {
        kill_accepted(tcp_server, logger, ev, (int)i);
        return false;
    }

    if (handle_tcp_packet(tcp_server, logger, mono_time, net, onion, forwarding, i, packet, (uint16_t)len) == -1) {
        LOGGER_TRACE(logger, "dropping connection %u: data packet (len=%d) not handled", i, len);
        kill_accepted(tcp_server, logger, ev, (int)i);
        return false;
    }

    return true;
}

static void do_confirmed_recv(TCP_Server *_Nonnull tcp_server, const Logger *_Nonnull logger,
                              const Mono_Time *_Nonnull mono_time, Ev *_Nonnull ev,
                              Networking_Core *_Nullable net, const Onion *_Nullable onion,
                              const Forwarding *_Nullable forwarding, uint32_t i)
{
    while (tcp_process_secure_packet(tcp_server, logger, mono_time, ev, net, onion, forwarding, i)) {
        /* Keep reading until an error occurs or there is no more data to read. */
    }
}

static void do_tcp_confirmed(TCP_Server *_Nonnull tcp_server, const Logger *_Nonnull logger,
                             const Mono_Time *_Nonnull mono_time, Ev *_Nonnull ev)
{
    if (tcp_server->last_run_pinged == mono_time_get(mono_time)) {
        return;
    }

    tcp_server->last_run_pinged = mono_time_get(mono_time);

    for (uint32_t i = 0; i < tcp_server->accepted_connections_count; ++i) {
        if (tcp_server->accepted_connections == nullptr) {
            break;
        }

        if (tcp_server->accepted_connections[i].status != TCP_STATUS_CONFIRMED) {
            continue;
        }

        if (mono_time_is_timeout(mono_time, tcp_server->accepted_connections[i].last_pinged, TCP_PING_FREQUENCY)) {
            uint8_t ping[1 + sizeof(uint64_t)] = {0};
            ping[0] = TCP_PACKET_PING;
            uint64_t ping_id = random_u64(tcp_server->rng);

            if (ping_id == 0) {
                ++ping_id;
            }

            memcpy(ping + 1, &ping_id, sizeof(uint64_t));
            const int ret = server_write_packet(tcp_server, logger, i, ping, sizeof(ping), true);

            if (tcp_server->accepted_connections == nullptr || i >= tcp_server->accepted_connections_count) {
                break;
            }

            if (ret == 1) {
                tcp_server->accepted_connections[i].last_pinged = mono_time_get(mono_time);
                tcp_server->accepted_connections[i].ping_id = ping_id;
            } else if (mono_time_is_timeout(mono_time, tcp_server->accepted_connections[i].last_pinged,
                                            TCP_PING_FREQUENCY + TCP_PING_TIMEOUT)) {
                kill_accepted(tcp_server, logger, ev, (int)i);
                continue;
            }
        }

        if (tcp_server->accepted_connections == nullptr || i >= tcp_server->accepted_connections_count) {
            break;
        }

        if (tcp_server->accepted_connections[i].ping_id != 0
                && mono_time_is_timeout(mono_time, tcp_server->accepted_connections[i].last_pinged, TCP_PING_TIMEOUT)) {
            kill_accepted(tcp_server, logger, ev, (int)i);
            continue;
        }

        send_pending_data(logger, &tcp_server->accepted_connections[i].con);
    }
}

static void read_tcp_connection(TCP_Server *_Nonnull tcp_server, const Logger *_Nonnull logger,
                                const Mono_Time *_Nonnull mono_time, Ev *_Nonnull ev,
                                Networking_Core *_Nullable net, const Onion *_Nullable onion,
                                const Forwarding *_Nullable forwarding, uint8_t type, uint32_t index)
{
    uint8_t state = type;
    uint32_t i = index;

    if (state == TCP_SOCKET_INCOMING) {
        const int index_new = do_incoming(tcp_server, logger, ev, i);

        if (index_new == -1) {
            return;
        }

        LOGGER_TRACE(logger, "incoming connection %u was accepted as %d", i, index_new);
        state = TCP_SOCKET_UNCONFIRMED;
        i = (uint32_t)index_new;
    }

    if (state == TCP_SOCKET_UNCONFIRMED) {
        const int index_new = do_unconfirmed(tcp_server, logger, mono_time, ev, net, onion, forwarding, i);

        if (index_new == -1) {
            return;
        }

        LOGGER_TRACE(logger, "unconfirmed connection %u was confirmed as %d", i, index_new);
        state = TCP_SOCKET_CONFIRMED;
        i = (uint32_t)index_new;
    }

    assert(state == TCP_SOCKET_CONFIRMED);
    do_confirmed_recv(tcp_server, logger, mono_time, ev, net, onion, forwarding, i);
}

void tcp_server_handle_event(TCP_Server *tcp_server, const Logger *logger,
                             const Mono_Time *mono_time, Ev *ev,
                             Networking_Core *net, const Onion *onion,
                             const Forwarding *forwarding, uint32_t key, Ev_Events events)
{
    const uint8_t type = (uint8_t)(key >> TCP_SOCKET_KEY_INDEX_BITS);
    const uint32_t index = key & TCP_SOCKET_KEY_INDEX_MASK;

    if ((events & EV_ERROR) != 0) {
        switch (type) {
            case TCP_SOCKET_LISTENING: {
                LOGGER_ERROR(logger, "listening socket %u failed", index);
                break;
            }

            case TCP_SOCKET_INCOMING: {
                LOGGER_TRACE(logger, "incoming connection %u dropped", index);
                if (tcp_server->incoming_connection_queue != nullptr && index < tcp_server->incoming_cap) {
                    kill_tcp_secure_connection_elem(ev, logger, &tcp_server->incoming_connection_queue[index]);
                }
                break;
            }

            case TCP_SOCKET_UNCONFIRMED: {
                LOGGER_TRACE(logger, "unconfirmed connection %u dropped", index);
                if (tcp_server->unconfirmed_connection_queue != nullptr && index < tcp_server->unconfirmed_cap) {
                    kill_tcp_secure_connection_elem(ev, logger, &tcp_server->unconfirmed_connection_queue[index]);
                }
                break;
            }

            case TCP_SOCKET_CONFIRMED: {
                LOGGER_TRACE(logger, "confirmed connection %u dropped", index);
                kill_accepted(tcp_server, logger, ev, (int)index);
                break;
            }
        }

        return;
    }

    if ((events & EV_READ) == 0) {
        return;
    }

    if (type != TCP_SOCKET_LISTENING) {
        read_tcp_connection(tcp_server, logger, mono_time, ev, net, onion, forwarding, type, index);
        return;
    }

    if (tcp_server->listening == nullptr || index >= tcp_server->num_listening_socks || index >= tcp_server->listening_cap) {
        return;
    }

    for (uint32_t i = 0; i < MAX_INCOMING_CONNECTIONS; ++i) {
        const Socket sock = net_accept(tcp_server->ns, tcp_server->listening[index].sock);

        if (!sock_valid(sock)) {
            break;
        }

        const int index_new = accept_connection(tcp_server, logger, ev, sock);

        if (index_new != -1) {
            read_tcp_connection(tcp_server, logger, mono_time, ev, net, onion, forwarding,
                                TCP_SOCKET_INCOMING, (uint32_t)index_new);
        }
    }
}

void do_tcp_server(TCP_Server *tcp_server, const Logger *logger, const Mono_Time *mono_time, Ev *ev)
{
    do_tcp_confirmed(tcp_server, logger, mono_time, ev);
}

void kill_tcp_server(TCP_Server *TOX_OWNED _Nullable tcp_server, Ev *ev, const Logger *logger)
{
    if (tcp_server == nullptr) {
        return;
    }

    crypto_memzero(tcp_server->secret_key, sizeof(tcp_server->secret_key));

    const uint32_t n_listen = tcp_server->num_listening_socks;
    const uint32_t l_cap = tcp_server->listening_cap;
    TCP_Listening_Socket *listening = TOX_TAKE(tcp_server->listening);
    TOX_SET(tcp_server->listening, tcp_server->listening_cap, nullptr, 0);
    tcp_server->num_listening_socks = 0;

    if (listening != nullptr) {
        for (uint32_t i = 0; i < n_listen && i < l_cap; ++i) {
            if (ev != nullptr && listening[i].watch != EV_WATCH_INVALID) {
                ev_del(ev, logger, listening[i].watch);
            }
            kill_sock(tcp_server->ns, listening[i].sock);
        }
        free(listening);
    }

    const uint32_t in_cap = tcp_server->incoming_cap;
    TCP_Secure_Connection *in_q = TOX_TAKE(tcp_server->incoming_connection_queue);
    TOX_SET(tcp_server->incoming_connection_queue, tcp_server->incoming_cap, nullptr, 0);
    free_secure_conn_array(in_q, in_cap, ev, logger);

    const uint32_t unc_cap = tcp_server->unconfirmed_cap;
    TCP_Secure_Connection *unc_q = TOX_TAKE(tcp_server->unconfirmed_connection_queue);
    TOX_SET(tcp_server->unconfirmed_connection_queue, tcp_server->unconfirmed_cap, nullptr, 0);
    free_secure_conn_array(unc_q, unc_cap, ev, logger);

    bs_list_free(&tcp_server->accepted_key_list);
    const uint32_t acc_count = tcp_server->accepted_connections_count;
    TCP_Secure_Connection *acc_q = TOX_TAKE(tcp_server->accepted_connections);
    TOX_SET(tcp_server->accepted_connections, tcp_server->accepted_connections_count, nullptr, 0);
    free_secure_conn_array(acc_q, acc_count, ev, logger);

    netprof_kill(os_memory(), TOX_TAKE(tcp_server->net_profile));
    free(tcp_server);
}

const Net_Profile *tcp_server_get_net_profile(const TCP_Server *tcp_server)
{
    if (tcp_server == nullptr) {
        return nullptr;
    }

    return tcp_server->net_profile;
}

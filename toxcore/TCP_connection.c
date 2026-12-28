/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2015 Tox project.
 */

/**
 * Handles TCP relay connections between two Tox clients.
 */
#include "TCP_connection.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include "DHT.h"
#include "LAN_discovery.h"
#include "TCP_client.h"
#include "attributes.h"
#include "ccompat.h"
#include "crypto_core.h"
#include "forwarding.h"
#include "logger.h"
#include "mem.h"
#include "mono_time.h"
#include "net_profile.h"
#include "network.h"
#include "os_memory.h"
#include "util.h"

struct TCP_Connections {
    const Memory *TOX_STATIC _Nonnull mem;
    const Random *TOX_STATIC _Nonnull rng;
    const Network *TOX_STATIC _Nonnull ns;

    uint8_t self_public_key[CRYPTO_PUBLIC_KEY_SIZE];
    uint8_t self_secret_key[CRYPTO_SECRET_KEY_SIZE];

    TCP_Connection_to *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(connections_count) connections;
    uint32_t connections_count;

    TCP_con *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(tcp_connections_count) tcp_connections;
    uint32_t tcp_connections_count;

    TCP_Proxy_Info proxy_info;

    bool onion_status;
    uint16_t onion_num_conns;

    Net_Profile *TOX_OWNED _Nullable net_profile;
};

static const TCP_Connection_to empty_tcp_connection_to = {0};

static TCP_Connections_Number tcp_connections_number_from_int(uint32_t value)
{
    const TCP_Connections_Number number = {(force TCP_Connections_Number_Value)value};
    return number;
}

static int tcp_connections_number_to_int(TCP_Connections_Number number)
{
    const uint32_t value = (force uint32_t)number.value;
    return value <= INT32_MAX ? (int)value : -1;
}

const uint8_t *TOX_COUNTED_BY(CRYPTO_PUBLIC_KEY_SIZE) tcp_connections_public_key(const TCP_Connections *tcp_c)
{
    return tcp_c->self_public_key;
}

uint32_t tcp_connections_count(const TCP_Connections *tcp_c)
{
    return tcp_c->tcp_connections_count;
}

const Net_Profile *tcp_connections_get_net_profile(const TCP_Connections *tcp_c)
{
    if (tcp_c == nullptr) {
        return nullptr;
    }
    return tcp_c->net_profile;
}

static int resize_tcp_connection_to(TCP_Connections *_Nonnull tcp_c, uint32_t new_count)
{
    if (new_count == 0) {
        TCP_Connection_to *old = TOX_TAKE(tcp_c->connections);
        TOX_SET(tcp_c->connections, tcp_c->connections_count, nullptr, 0);
        free(old);
        return 0;
    }

    TCP_Connection_to *new_arr = (TCP_Connection_to *)calloc(new_count, sizeof(TCP_Connection_to));
    if (new_arr == nullptr) {
        return -1;
    }

    const uint32_t old_count = tcp_c->connections_count;
    const uint32_t copy_count = old_count < new_count ? old_count : new_count;
    TCP_Connection_to *old = TOX_TAKE(tcp_c->connections);

    if (old != nullptr) {
        for (uint32_t i = 0; i < copy_count; ++i) {
            new_arr[i] = old[i];
        }
        free(old);
    }

    TOX_SET(tcp_c->connections, tcp_c->connections_count, new_arr, new_count);
    return 0;
}

static void move_tcp_con_fields(TCP_con *_Nonnull dst, TCP_con *_Nonnull src)
{
    TCP_Client_Connection *old_dst = TOX_TAKE(dst->connection);
    TCP_Client_Connection *moved = TOX_TAKE(src->connection);
    kill_tcp_connection(old_dst, nullptr, nullptr);

    dst->status = src->status;
    dst->connection = moved;
    dst->connected_time = src->connected_time;
    dst->online_time = src->online_time;
    dst->lost_time = src->lost_time;
    dst->last_try_time = src->last_try_time;
    dst->try_interval = src->try_interval;
    dst->num_quick_losses = src->num_quick_losses;
    dst->lock_count = src->lock_count;
    dst->sleep_count = src->sleep_count;
    dst->onion = src->onion;
    dst->ip_port = src->ip_port;
    memcpy(dst->relay_pk, src->relay_pk, CRYPTO_PUBLIC_KEY_SIZE);
    dst->unsleep = src->unsleep;
    src->status = TCP_CONN_NONE;
}

static int resize_tcp_con(TCP_Connections *_Nonnull tcp_c, Ev *_Nullable ev, const Logger *_Nullable logger, uint32_t new_count)
{
    const uint32_t old_count = tcp_c->tcp_connections_count;

    if (new_count == 0) {
        TCP_con *old = TOX_TAKE(tcp_c->tcp_connections);
        TOX_SET(tcp_c->tcp_connections, tcp_c->tcp_connections_count, nullptr, 0);
        if (old != nullptr) {
            for (uint32_t i = 0; i < old_count; ++i) {
                TCP_con *c = &old[i];
                kill_tcp_connection(TOX_TAKE(c->connection), ev, logger);
            }
            kill_tcp_connection(TOX_TAKE(old->connection), ev, logger);
            free(old);
        }
        return 0;
    }

    TCP_con *new_arr = (TCP_con *)calloc(new_count, sizeof(TCP_con));
    if (new_arr == nullptr) {
        return -1;
    }

    const uint32_t copy_count = old_count < new_count ? old_count : new_count;
    TCP_con *old = TOX_TAKE(tcp_c->tcp_connections);

    if (old != nullptr) {
        for (uint32_t i = 0; i < copy_count; ++i) {
            move_tcp_con_fields(&new_arr[i], &old[i]);
        }
        for (uint32_t i = copy_count; i < old_count; ++i) {
            TCP_con *c = &old[i];
            kill_tcp_connection(TOX_TAKE(c->connection), ev, logger);
        }
        kill_tcp_connection(TOX_TAKE(old->connection), ev, logger);
        free(old);
    }

    TOX_SET(tcp_c->tcp_connections, tcp_c->tcp_connections_count, new_arr, new_count);
    return 0;
}

static bool connections_number_is_valid(const TCP_Connections *_Nonnull tcp_c, int connections_number)
{
    if (connections_number < 0 || (unsigned int)connections_number >= tcp_c->connections_count) {
        return false;
    }

    if (tcp_c->connections == nullptr) {
        return false;
    }

    return tcp_c->connections[connections_number].status != TCP_CONN_NONE;
}

static bool tcp_connections_number_is_valid(const TCP_Connections *_Nonnull tcp_c, int tcp_connections_number)
{
    if (tcp_connections_number < 0 || (uint32_t)tcp_connections_number >= tcp_c->tcp_connections_count) {
        return false;
    }

    if (tcp_c->tcp_connections == nullptr) {
        return false;
    }

    return tcp_c->tcp_connections[tcp_connections_number].status != TCP_CONN_NONE;
}

static int create_connection(TCP_Connections *_Nonnull tcp_c)
{
    if (tcp_c->connections != nullptr) {
        for (uint32_t i = 0; i < tcp_c->connections_count; ++i) {
            if (tcp_c->connections[i].status == TCP_CONN_NONE) {
                return (int)i;
            }
        }
    }

    if (tcp_c->connections_count >= INT32_MAX) {
        return -1;
    }

    const uint32_t id = tcp_c->connections_count;
    if (resize_tcp_connection_to(tcp_c, id + 1) != 0 || tcp_c->connections == nullptr) {
        return -1;
    }

    tcp_c->connections[id] = empty_tcp_connection_to;
    return (int)id;
}

static int create_tcp_connection(TCP_Connections *_Nonnull tcp_c, Ev *_Nullable ev, const Logger *_Nullable logger)
{
    if (tcp_c->tcp_connections != nullptr) {
        for (uint32_t i = 0; i < tcp_c->tcp_connections_count; ++i) {
            if (tcp_c->tcp_connections[i].status == TCP_CONN_NONE) {
                return (int)i;
            }
        }
    }

    if (tcp_c->tcp_connections_count >= INT32_MAX) {
        return -1;
    }

    const uint32_t id = tcp_c->tcp_connections_count;
    if (resize_tcp_con(tcp_c, ev, logger, id + 1) != 0 || tcp_c->tcp_connections == nullptr) {
        return -1;
    }

    return (int)id;
}

static int wipe_connection(TCP_Connections *_Nonnull tcp_c, int connections_number)
{
    if (!connections_number_is_valid(tcp_c, connections_number) || tcp_c->connections == nullptr) {
        return -1;
    }

    tcp_c->connections[connections_number] = empty_tcp_connection_to;

    uint32_t i;
    for (i = tcp_c->connections_count; i != 0; --i) {
        if (tcp_c->connections[i - 1].status != TCP_CONN_NONE) {
            break;
        }
    }

    if (tcp_c->connections_count != i) {
        if (resize_tcp_connection_to(tcp_c, i) != 0) {
            return -1;
        }
    }

    return 0;
}

static int wipe_tcp_connection(TCP_Connections *_Nonnull tcp_c, Ev *_Nullable ev, const Logger *_Nullable logger, int tcp_connections_number)
{
    if (!tcp_connections_number_is_valid(tcp_c, tcp_connections_number) || tcp_c->tcp_connections == nullptr) {
        return -1;
    }

    TCP_con *slot = &tcp_c->tcp_connections[tcp_connections_number];
    kill_tcp_connection(TOX_TAKE(slot->connection), ev, logger);
    slot->status = TCP_CONN_NONE;
    slot->connected_time = 0;
    slot->online_time = 0;
    slot->lost_time = 0;
    slot->last_try_time = 0;
    slot->try_interval = 0;
    slot->num_quick_losses = 0;
    slot->lock_count = 0;
    slot->sleep_count = 0;
    slot->onion = false;
    ipport_reset(&slot->ip_port);
    memset(slot->relay_pk, 0, sizeof(slot->relay_pk));
    slot->unsleep = false;

    uint32_t i;
    for (i = tcp_c->tcp_connections_count; i != 0; --i) {
        if (tcp_c->tcp_connections[i - 1].status != TCP_CONN_NONE) {
            break;
        }
    }

    if (tcp_c->tcp_connections_count != i) {
        if (resize_tcp_con(tcp_c, ev, logger, i) != 0) {
            return -1;
        }
    }

    return 0;
}

static TCP_Connection_to *_Nullable get_connection(TCP_Connections *_Nonnull tcp_c, int connections_number)
{
    if (!connections_number_is_valid(tcp_c, connections_number) || tcp_c->connections == nullptr) {
        return nullptr;
    }

    return &tcp_c->connections[connections_number];
}

static const TCP_Connection_to *_Nullable get_connection_const(const TCP_Connections *_Nonnull tcp_c, int connections_number)
{
    if (!connections_number_is_valid(tcp_c, connections_number) || tcp_c->connections == nullptr) {
        return nullptr;
    }

    return &tcp_c->connections[connections_number];
}

static void put_net_profile(TCP_Connections *_Nonnull tcp_c, Net_Profile *TOX_OWNED _Nullable np)
{
    netprof_kill(os_memory(), TOX_TAKE(tcp_c->net_profile));
    tcp_c->net_profile = np;
}

static TCP_con *_Nullable get_tcp_con_slot(TCP_con *_Nullable TOX_COUNTED_BY_OR_NULL(count) arr,
        uint32_t count, int idx)
{
    if (arr == nullptr || idx < 0 || (uint32_t)idx >= count) {
        return nullptr;
    }
    return arr[idx].status != TCP_CONN_NONE ? &arr[idx] : nullptr;
}

static TCP_con *_Nullable get_tcp_connection(TCP_Connections *_Nonnull tcp_c, int tcp_connections_number)
{
    if (!tcp_connections_number_is_valid(tcp_c, tcp_connections_number) || tcp_c->tcp_connections == nullptr) {
        return nullptr;
    }

    return &tcp_c->tcp_connections[tcp_connections_number];
}

static const TCP_con *_Nullable get_tcp_connection_const(const TCP_Connections *_Nonnull tcp_c, int tcp_connections_number)
{
    if (!tcp_connections_number_is_valid(tcp_c, tcp_connections_number) || tcp_c->tcp_connections == nullptr) {
        return nullptr;
    }

    return &tcp_c->tcp_connections[tcp_connections_number];
}

uint32_t tcp_connected_relays_count(const TCP_Connections *tcp_c)
{
    uint32_t count = 0;
    const uint32_t size = tcp_connections_count(tcp_c);

    for (uint32_t i = 0; i < size; ++i) {
        const TCP_con *tcp_con = get_tcp_connection_const(tcp_c, (int)i);

        if (tcp_con != nullptr && tcp_con->status == TCP_CONN_CONNECTED) {
            ++count;
        }
    }

    return count;
}

int send_packet_tcp_connection(TCP_Connections *tcp_c, const Logger *logger, int connections_number,
                               const uint8_t *TOX_COUNTED_BY(length) packet, uint16_t length)
{
    const TCP_Connection_to *con_to_ptr = get_connection_const(tcp_c, connections_number);

    if (con_to_ptr == nullptr) {
        return -1;
    }

    const TCP_Connection_to con_to = *con_to_ptr;
    int ret = -1;
    bool limit_reached = false;

    for (uint32_t i = 0; i < MAX_FRIEND_TCP_CONNECTIONS; ++i) {
        int tcp_con_num = con_to.connections[i].tcp_connection;
        const uint8_t status = con_to.connections[i].status;
        const uint8_t connection_id = con_to.connections[i].connection_id;

        if (tcp_con_num > 0 && status == TCP_CONNECTIONS_STATUS_ONLINE) {
            tcp_con_num -= 1;
            Net_Profile *np = TOX_TAKE(tcp_c->net_profile);
            TCP_con *tcp_con = get_tcp_con_slot(tcp_c->tcp_connections, tcp_c->tcp_connections_count, tcp_con_num);

            if (tcp_con == nullptr) {
                put_net_profile(tcp_c, np);
                continue;
            }

            if (tcp_con->connection == nullptr) {
                LOGGER_ERROR(logger, "TCP connection is null for connection number %d", tcp_con_num);
                put_net_profile(tcp_c, np);
                continue;
            }
            ret = send_data(logger, tcp_con->connection, np, connection_id, packet, length);
            put_net_profile(tcp_c, np);

            if (ret == 0) {
                limit_reached = true;
            }

            if (ret == 1) {
                break;
            }
        }
    }

    if (ret == 1) {
        return 0;
    }

    if (limit_reached) {
        return -1;
    }

    bool sent_any = false;

    for (uint32_t i = 0; i < MAX_FRIEND_TCP_CONNECTIONS; ++i) {
        int tcp_con_num = con_to.connections[i].tcp_connection;
        const uint8_t status = con_to.connections[i].status;

        if (tcp_con_num > 0 && status == TCP_CONNECTIONS_STATUS_REGISTERED) {
            tcp_con_num -= 1;
            Net_Profile *np = TOX_TAKE(tcp_c->net_profile);
            TCP_con *tcp_con = get_tcp_con_slot(tcp_c->tcp_connections, tcp_c->tcp_connections_count, tcp_con_num);

            if (tcp_con == nullptr) {
                put_net_profile(tcp_c, np);
                continue;
            }

            if (tcp_con->connection == nullptr) {
                LOGGER_ERROR(logger, "TCP connection is null for connection number %d", tcp_con_num);
                put_net_profile(tcp_c, np);
                continue;
            }
            const int oob_ret = send_oob_packet(logger, tcp_con->connection, np, con_to.public_key, packet, length);
            put_net_profile(tcp_c, np);
            if (oob_ret == 1) {
                sent_any = true;
            }
        }
    }

    return sent_any ? 0 : -1;
}

bool get_random_tcp_onion_conn_number(const TCP_Connections *tcp_c, TCP_Connections_Number *number)
{
    if (tcp_c->tcp_connections == nullptr || tcp_c->tcp_connections_count == 0) {
        return false;
    }

    const uint32_t r = random_u32(tcp_c->rng);

    for (uint32_t i = 0; i < tcp_c->tcp_connections_count; ++i) {
        const uint32_t index = (i + r) % tcp_c->tcp_connections_count;

        if (tcp_c->tcp_connections[index].onion && tcp_c->tcp_connections[index].status == TCP_CONN_CONNECTED) {
            *number = tcp_connections_number_from_int(index);
            return true;
        }
    }

    return false;
}

const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(CRYPTO_PUBLIC_KEY_SIZE) tcp_connections_relay_public_key(const TCP_Connections *tcp_c, TCP_Connections_Number number)
{
    const TCP_con *tcp_con = get_tcp_connection_const(tcp_c, tcp_connections_number_to_int(number));

    if (tcp_con == nullptr || tcp_con->connection == nullptr) {
        return nullptr;
    }

    return tcp_con_public_key(tcp_con->connection);
}

static int get_conn_number_by_ip_port(const TCP_Connections *_Nonnull tcp_c, const Logger *_Nonnull logger,
                                      const IP_Port *_Nonnull ip_port)
{
    if (tcp_c->tcp_connections == nullptr) {
        return -1;
    }

    for (uint32_t i = 0; i < tcp_c->tcp_connections_count; ++i) {
        if (tcp_c->tcp_connections[i].connection == nullptr) {
            LOGGER_ERROR(logger, "TCP connection is null for connection index %u", i);
            continue;
        }
        const IP_Port conn_ip_port = tcp_con_ip_port(tcp_c->tcp_connections[i].connection);

        if (ipport_equal(ip_port, &conn_ip_port) &&
                tcp_c->tcp_connections[i].status == TCP_CONN_CONNECTED) {
            return (int)i;
        }
    }

    return -1;
}

bool tcp_get_random_conn_ip_port(const TCP_Connections *tcp_c, const Logger *logger, IP_Port *ip_port)
{
    TCP_Connections_Number number = {0};

    if (!get_random_tcp_onion_conn_number(tcp_c, &number)) {
        return false;
    }

    const int index = tcp_connections_number_to_int(number);
    const TCP_con *tcp_con = get_tcp_connection_const(tcp_c, index);

    if (tcp_con == nullptr || tcp_con->connection == nullptr) {
        LOGGER_ERROR(logger, "TCP connection is null for connection index %d", index);
        return false;
    }
    *ip_port = tcp_con_ip_port(tcp_con->connection);
    return true;
}

int tcp_send_onion_request(TCP_Connections *tcp_c, const Logger *logger,
                           TCP_Connections_Number tcp_connections_number,
                           const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length)
{
    const int index = tcp_connections_number_to_int(tcp_connections_number);
    Net_Profile *np = TOX_TAKE(tcp_c->net_profile);
    TCP_con *tcp_con = get_tcp_con_slot(tcp_c->tcp_connections, tcp_c->tcp_connections_count, index);

    if (tcp_con == nullptr) {
        put_net_profile(tcp_c, np);
        return -1;
    }

    if (tcp_con->status == TCP_CONN_CONNECTED) {
        if (tcp_con->connection == nullptr) {
            LOGGER_ERROR(logger, "TCP connection is null for connection number %d", index);
            put_net_profile(tcp_c, np);
            return -1;
        }
        const int ret = send_onion_request(logger, tcp_con->connection, np, data, length);
        put_net_profile(tcp_c, np);

        if (ret == 1) {
            return 0;
        }
        return -1;
    }

    put_net_profile(tcp_c, np);
    return -1;
}

int tcp_send_forward_request(const Logger *logger, TCP_Connections *tcp_c, const IP_Port *tcp_forwarder,
                             const IP_Port *dht_node,
                             const uint8_t *TOX_COUNTED_BY(chain_length * CRYPTO_PUBLIC_KEY_SIZE) chain_keys,
                             uint16_t chain_length,
                             const uint8_t *TOX_COUNTED_BY(data_length) data, uint16_t data_length)
{
    const int index = get_conn_number_by_ip_port(tcp_c, logger, tcp_forwarder);
    Net_Profile *np = TOX_TAKE(tcp_c->net_profile);
    TCP_con *tcp_con = get_tcp_con_slot(tcp_c->tcp_connections, tcp_c->tcp_connections_count, index);

    if (tcp_con == nullptr) {
        put_net_profile(tcp_c, np);
        return -1;
    }

    if (tcp_con->connection == nullptr) {
        LOGGER_ERROR(logger, "TCP connection is null for connection index %d", index);
        put_net_profile(tcp_c, np);
        return -1;
    }

    if (chain_length == 0) {
        const int ret = send_forward_request_tcp(logger, tcp_con->connection, np, dht_node, data, data_length);
        put_net_profile(tcp_c, np);
        return ret == 1 ? 0 : -1;
    }

    if (chain_length > MAX_FORWARD_CHAIN_LENGTH || data_length > MAX_FORWARD_DATA_SIZE) {
        put_net_profile(tcp_c, np);
        return -1;
    }

    const uint16_t len = forward_chain_packet_size(chain_length, data_length);
    uint8_t packet[MAX_FORWARD_CHAIN_LENGTH * (1 + CRYPTO_PUBLIC_KEY_SIZE) + MAX_FORWARD_DATA_SIZE] = {0};

    if (len > sizeof(packet)) {
        put_net_profile(tcp_c, np);
        return -1;
    }

    if (!create_forward_chain_packet(chain_keys, chain_length, data, data_length, packet, len)) {
        put_net_profile(tcp_c, np);
        return -1;
    }

    const int ret = send_forward_request_tcp(logger, tcp_con->connection, np, dht_node, packet, len);
    put_net_profile(tcp_c, np);
    return ret == 1 ? 0 : -1;
}

int tcp_send_oob_packet(TCP_Connections *tcp_c, const Logger *logger,
                        TCP_Connections_Number tcp_connections_number,
                        const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE],
                        const uint8_t *TOX_COUNTED_BY(length) packet, uint16_t length)
{
    Net_Profile *np = TOX_TAKE(tcp_c->net_profile);
    TCP_con *tcp_con = get_tcp_con_slot(tcp_c->tcp_connections, tcp_c->tcp_connections_count, tcp_connections_number_to_int(tcp_connections_number));

    if (tcp_con == nullptr || tcp_con->status != TCP_CONN_CONNECTED) {
        put_net_profile(tcp_c, np);
        return -1;
    }

    if (tcp_con->connection == nullptr) {
        LOGGER_ERROR(logger, "TCP connection is null for tcp_con");
        put_net_profile(tcp_c, np);
        return -1;
    }
    const int ret = send_oob_packet(logger, tcp_con->connection, np, public_key, packet, length);
    put_net_profile(tcp_c, np);

    return ret == 1 ? 0 : -1;
}

static int find_tcp_connection_relay(const TCP_Connections *_Nonnull tcp_c, const Logger *_Nonnull logger,
                                     const uint8_t relay_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);

int tcp_send_oob_packet_using_relay(TCP_Connections *tcp_c, const Logger *logger,
                                    const uint8_t relay_pk[CRYPTO_PUBLIC_KEY_SIZE],
                                    const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE],
                                    const uint8_t *TOX_COUNTED_BY(length) packet, uint16_t length)
{
    const int tcp_con_number = find_tcp_connection_relay(tcp_c, logger, relay_pk);

    if (tcp_con_number < 0) {
        return -1;
    }

    return tcp_send_oob_packet(tcp_c, logger, tcp_connections_number_from_int((uint32_t)tcp_con_number),
                               public_key, packet, length);
}

Destination tcp_connections_number_to_destination(TCP_Connections_Number tcp_connections_number)
{
    Destination dest = {DESTINATION_TYPE_TCP_SERVER, {.tcp_server = tcp_connections_number}};
    return dest;
}

static int find_tcp_connection_to(const TCP_Connections *_Nonnull tcp_c,
                                  const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    for (uint32_t i = 0; i < tcp_c->connections_count; ++i) {
        const TCP_Connection_to *con_to = get_connection_const(tcp_c, (int)i);

        if (con_to != nullptr && pk_equal(con_to->public_key, public_key)) {
            return (int)i;
        }
    }

    return -1;
}

static int find_tcp_connection_relay(const TCP_Connections *tcp_c, const Logger *logger,
                                     const uint8_t relay_pk[CRYPTO_PUBLIC_KEY_SIZE])
{
    for (uint32_t i = 0; i < tcp_c->tcp_connections_count; ++i) {
        const TCP_con *tcp_con = get_tcp_connection_const(tcp_c, (int)i);

        if (tcp_con != nullptr) {
            if (tcp_con->status == TCP_CONN_SLEEPING) {
                if (pk_equal(tcp_con->relay_pk, relay_pk)) {
                    return (int)i;
                }
            } else {
                if (tcp_con->connection == nullptr) {
                    LOGGER_ERROR(logger, "TCP connection is null for tcp_con");
                    return -1;
                }
                if (pk_equal(tcp_con_public_key(tcp_con->connection), relay_pk)) {
                    return (int)i;
                }
            }
        }
    }

    return -1;
}

bool tcp_relay_is_valid(const TCP_Connections *tcp_c, const Logger *logger,
                        const uint8_t relay_pk[CRYPTO_PUBLIC_KEY_SIZE])
{
    return find_tcp_connection_relay(tcp_c, logger, relay_pk) != -1;
}

int new_tcp_connection_to(TCP_Connections *tcp_c, const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE], int id)
{
    if (find_tcp_connection_to(tcp_c, public_key) != -1) {
        return -1;
    }

    const int connections_number = create_connection(tcp_c);

    if (connections_number == -1 || tcp_c->connections == nullptr) {
        return -1;
    }

    TCP_Connection_to *con_to = &tcp_c->connections[connections_number];
    con_to->status = TCP_CONN_VALID;
    memcpy(con_to->public_key, public_key, CRYPTO_PUBLIC_KEY_SIZE);
    con_to->id = id;

    return connections_number;
}

int kill_tcp_connection_to(TCP_Connections *tcp_c, const Logger *logger, int connections_number)
{
    const TCP_Connection_to *con_to_ptr = get_connection_const(tcp_c, connections_number);

    if (con_to_ptr == nullptr) {
        return -1;
    }

    const TCP_Connection_to con_to = *con_to_ptr;

    for (uint32_t i = 0; i < MAX_FRIEND_TCP_CONNECTIONS; ++i) {
        if (con_to.connections[i].tcp_connection > 0) {
            const int tcp_connections_number = con_to.connections[i].tcp_connection - 1;
            Net_Profile *np = TOX_TAKE(tcp_c->net_profile);
            TCP_con *tcp_con = get_tcp_con_slot(tcp_c->tcp_connections, tcp_c->tcp_connections_count, tcp_connections_number);

            if (tcp_con == nullptr) {
                put_net_profile(tcp_c, np);
                continue;
            }

            if (tcp_con->status == TCP_CONN_CONNECTED && con_to.connections[i].status != TCP_CONNECTIONS_STATUS_NONE) {
                if (tcp_con->connection == nullptr) {
                    LOGGER_ERROR(logger, "TCP connection is null for tcp_con");
                    put_net_profile(tcp_c, np);
                    continue;
                }
                send_disconnect_request(logger, tcp_con->connection, np,
                                        con_to.connections[i].connection_id);
            }

            if (con_to.connections[i].status == TCP_CONNECTIONS_STATUS_ONLINE) {
                --tcp_con->lock_count;

                if (con_to.status == TCP_CONN_SLEEPING) {
                    --tcp_con->sleep_count;
                }
            }
            put_net_profile(tcp_c, np);
        }
    }

    return wipe_connection(tcp_c, connections_number);
}

int set_tcp_connection_to_status(TCP_Connections *tcp_c, int connections_number, bool status)
{
    const TCP_Connection_to *con_to_ptr = get_connection_const(tcp_c, connections_number);

    if (con_to_ptr == nullptr) {
        return -1;
    }

    const TCP_Connection_to con_to = *con_to_ptr;

    if (status) {
        if (con_to.status != TCP_CONN_SLEEPING) {
            return -1;
        }

        for (uint32_t i = 0; i < MAX_FRIEND_TCP_CONNECTIONS; ++i) {
            if (con_to.connections[i].tcp_connection > 0) {
                const int tcp_connections_number = con_to.connections[i].tcp_connection - 1;
                TCP_con *tcp_con = get_tcp_connection(tcp_c, tcp_connections_number);

                if (tcp_con == nullptr) {
                    continue;
                }

                if (tcp_con->status == TCP_CONN_SLEEPING) {
                    tcp_con->unsleep = true;
                }

                if (con_to.connections[i].status == TCP_CONNECTIONS_STATUS_ONLINE) {
                    --tcp_con->sleep_count;
                }
            }
        }

        TCP_Connection_to *mut = get_connection(tcp_c, connections_number);
        if (mut != nullptr) {
            mut->status = TCP_CONN_VALID;
        }
        return 0;
    }

    if (con_to.status != TCP_CONN_VALID) {
        return -1;
    }

    for (uint32_t i = 0; i < MAX_FRIEND_TCP_CONNECTIONS; ++i) {
        if (con_to.connections[i].tcp_connection > 0) {
            const int tcp_connections_number = con_to.connections[i].tcp_connection - 1;
            TCP_con *tcp_con = get_tcp_connection(tcp_c, tcp_connections_number);

            if (tcp_con == nullptr) {
                continue;
            }

            if (con_to.connections[i].status == TCP_CONNECTIONS_STATUS_ONLINE) {
                ++tcp_con->sleep_count;
            }
        }
    }

    TCP_Connection_to *mut = get_connection(tcp_c, connections_number);
    if (mut != nullptr) {
        mut->status = TCP_CONN_SLEEPING;
    }
    return 0;
}

static bool tcp_connection_in_conn(const TCP_Connection_to *_Nonnull con_to, int tcp_connections_number)
{
    for (uint32_t i = 0; i < MAX_FRIEND_TCP_CONNECTIONS; ++i) {
        if (con_to->connections[i].tcp_connection == (tcp_connections_number + 1)) {
            return true;
        }
    }

    return false;
}

static int add_tcp_connection_to_conn(TCP_Connection_to *_Nonnull con_to, int tcp_connections_number)
{
    if (tcp_connection_in_conn(con_to, tcp_connections_number)) {
        return -1;
    }

    for (uint32_t i = 0; i < MAX_FRIEND_TCP_CONNECTIONS; ++i) {
        if (con_to->connections[i].tcp_connection == 0) {
            con_to->connections[i].tcp_connection = tcp_connections_number + 1;
            con_to->connections[i].status = TCP_CONNECTIONS_STATUS_NONE;
            con_to->connections[i].connection_id = 0;
            return (int)i;
        }
    }

    return -1;
}

static int rm_tcp_connection_from_conn(TCP_Connection_to *_Nonnull con_to, int tcp_connections_number)
{
    for (uint32_t i = 0; i < MAX_FRIEND_TCP_CONNECTIONS; ++i) {
        if (con_to->connections[i].tcp_connection == (tcp_connections_number + 1)) {
            con_to->connections[i].tcp_connection = 0;
            con_to->connections[i].status = TCP_CONNECTIONS_STATUS_NONE;
            con_to->connections[i].connection_id = 0;
            return (int)i;
        }
    }

    return -1;
}

static bool tcp_connection_to_is_full(const TCP_Connection_to *_Nonnull con_to)
{
    for (uint32_t i = 0; i < MAX_FRIEND_TCP_CONNECTIONS; ++i) {
        if (con_to->connections[i].tcp_connection == 0) {
            return false;
        }
    }

    return true;
}

static uint32_t online_tcp_connection_from_conn(const TCP_Connection_to *_Nonnull con_to)
{
    uint32_t count = 0;

    for (uint32_t i = 0; i < MAX_FRIEND_TCP_CONNECTIONS; ++i) {
        if (con_to->connections[i].tcp_connection > 0) {
            if (con_to->connections[i].status == TCP_CONNECTIONS_STATUS_ONLINE) {
                ++count;
            }
        }
    }

    return count;
}

static int set_tcp_connection_status(TCP_Connection_to *_Nonnull con_to, int tcp_connections_number,
                                     uint8_t status, uint8_t connection_id)
{
    for (uint32_t i = 0; i < MAX_FRIEND_TCP_CONNECTIONS; ++i) {
        if (con_to->connections[i].tcp_connection == (tcp_connections_number + 1)) {
            if (con_to->connections[i].status == status) {
                return -1;
            }

            con_to->connections[i].status = status;
            con_to->connections[i].connection_id = connection_id;
            return (int)i;
        }
    }

    return -1;
}

static int kill_tcp_relay_connection(TCP_Connections *_Nonnull tcp_c, Ev *_Nullable ev, const Logger *_Nullable logger,
                                     int tcp_connections_number)
{
    const TCP_con *tcp_con_check = get_tcp_connection_const(tcp_c, tcp_connections_number);

    if (tcp_con_check == nullptr) {
        return -1;
    }

    const bool was_onion = tcp_con_check->onion;

    for (uint32_t i = 0; i < tcp_c->connections_count; ++i) {
        TCP_Connection_to *con_to = get_connection(tcp_c, (int)i);

        if (con_to != nullptr) {
            rm_tcp_connection_from_conn(con_to, tcp_connections_number);
        }
    }

    if (was_onion) {
        --tcp_c->onion_num_conns;
    }

    return wipe_tcp_connection(tcp_c, ev, logger, tcp_connections_number);
}

static int reconnect_tcp_relay_connection(TCP_Connections *_Nonnull tcp_c, const Logger *_Nonnull logger,
        const Mono_Time *_Nonnull mono_time, Ev *_Nonnull ev, int tcp_connections_number)
{
    TCP_con *tcp_con = get_tcp_connection(tcp_c, tcp_connections_number);

    if (tcp_con == nullptr || tcp_con->status == TCP_CONN_SLEEPING) {
        return -1;
    }

    if (tcp_con->connection == nullptr) {
        LOGGER_ERROR(logger, "TCP connection is null for tcp_con");
        return -1;
    }
    const IP_Port ip_port = tcp_con_ip_port(tcp_con->connection);
    uint8_t relay_pk[CRYPTO_PUBLIC_KEY_SIZE] = {0};
    memcpy(relay_pk, tcp_con_public_key(tcp_con->connection), CRYPTO_PUBLIC_KEY_SIZE);

    kill_tcp_connection(TOX_TAKE(tcp_con->connection), ev, logger);
    tcp_con->connection = new_tcp_connection(
                              logger, tcp_c->mem, mono_time, tcp_c->rng, tcp_c->ns, ev,
                              &ip_port, relay_pk, tcp_c->self_public_key, tcp_c->self_secret_key,
                              &tcp_c->proxy_info, tcp_connections_number);

    if (tcp_con->connection == nullptr) {
        kill_tcp_relay_connection(tcp_c, ev, logger, tcp_connections_number);
        return -1;
    }

    for (uint32_t i = 0; i < tcp_c->connections_count; ++i) {
        TCP_Connection_to *con_to = get_connection(tcp_c, (int)i);

        if (con_to != nullptr) {
            set_tcp_connection_status(con_to, tcp_connections_number, TCP_CONNECTIONS_STATUS_NONE, 0);
        }
    }

    tcp_con = get_tcp_connection(tcp_c, tcp_connections_number);
    if (tcp_con == nullptr) {
        return -1;
    }

    if (tcp_con->onion) {
        --tcp_c->onion_num_conns;
        tcp_con->onion = false;
    }

    tcp_con->lock_count = 0;
    tcp_con->sleep_count = 0;
    tcp_con->connected_time = 0;
    tcp_con->status = TCP_CONN_VALID;
    tcp_con->unsleep = false;

    return 0;
}

static int sleep_tcp_relay_connection(TCP_Connections *_Nonnull tcp_c, const Logger *_Nonnull logger,
                                      Ev *_Nonnull ev, int tcp_connections_number)
{
    TCP_con *tcp_con = get_tcp_connection(tcp_c, tcp_connections_number);

    if (tcp_con == nullptr || tcp_con->status != TCP_CONN_CONNECTED || tcp_con->lock_count != tcp_con->sleep_count) {
        return -1;
    }

    if (tcp_con->connection == nullptr) {
        LOGGER_ERROR(logger, "TCP connection is null for tcp_con");
        return -1;
    }
    tcp_con->ip_port = tcp_con_ip_port(tcp_con->connection);
    memcpy(tcp_con->relay_pk, tcp_con_public_key(tcp_con->connection), CRYPTO_PUBLIC_KEY_SIZE);

    kill_tcp_connection(TOX_TAKE(tcp_con->connection), ev, logger);

    for (uint32_t i = 0; i < tcp_c->connections_count; ++i) {
        TCP_Connection_to *con_to = get_connection(tcp_c, (int)i);

        if (con_to != nullptr) {
            set_tcp_connection_status(con_to, tcp_connections_number, TCP_CONNECTIONS_STATUS_NONE, 0);
        }
    }

    tcp_con = get_tcp_connection(tcp_c, tcp_connections_number);
    if (tcp_con == nullptr) {
        return -1;
    }

    if (tcp_con->onion) {
        --tcp_c->onion_num_conns;
        tcp_con->onion = false;
    }

    tcp_con->lock_count = 0;
    tcp_con->sleep_count = 0;
    tcp_con->connected_time = 0;
    tcp_con->status = TCP_CONN_SLEEPING;
    tcp_con->unsleep = false;

    return 0;
}

static int unsleep_tcp_relay_connection(TCP_Connections *_Nonnull tcp_c, const Logger *_Nonnull logger,
                                        const Mono_Time *_Nonnull mono_time, Ev *_Nonnull ev,
                                        int tcp_connections_number)
{
    TCP_con *tcp_con = get_tcp_connection(tcp_c, tcp_connections_number);

    if (tcp_con == nullptr || tcp_con->status != TCP_CONN_SLEEPING) {
        return -1;
    }

    kill_tcp_connection(TOX_TAKE(tcp_con->connection), ev, logger);
    tcp_con->connection = new_tcp_connection(
                              logger, tcp_c->mem, mono_time, tcp_c->rng, tcp_c->ns, ev, &tcp_con->ip_port,
                              tcp_con->relay_pk, tcp_c->self_public_key, tcp_c->self_secret_key,
                              &tcp_c->proxy_info, tcp_connections_number);

    if (tcp_con->connection == nullptr) {
        kill_tcp_relay_connection(tcp_c, ev, logger, tcp_connections_number);
        return -1;
    }

    tcp_con->lock_count = 0;
    tcp_con->sleep_count = 0;
    tcp_con->connected_time = 0;
    tcp_con->status = TCP_CONN_VALID;
    tcp_con->unsleep = false;

    return 0;
}

static int send_tcp_relay_routing_request(TCP_Connections *_Nonnull tcp_c, const Logger *_Nonnull logger,
        int tcp_connections_number, const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    Net_Profile *np = TOX_TAKE(tcp_c->net_profile);
    TCP_con *tcp_con = get_tcp_con_slot(tcp_c->tcp_connections, tcp_c->tcp_connections_count, tcp_connections_number);

    if (tcp_con == nullptr || tcp_con->status == TCP_CONN_SLEEPING) {
        put_net_profile(tcp_c, np);
        return -1;
    }

    if (tcp_con->connection == nullptr) {
        LOGGER_ERROR(logger, "TCP connection is null for tcp_con");
        put_net_profile(tcp_c, np);
        return -1;
    }

    const int ret = send_routing_request(logger, tcp_con->connection, np, public_key);
    put_net_profile(tcp_c, np);

    return ret == 1 ? 0 : -1;
}

static void handle_routing_response(TCP_Connections *_Nonnull tcp_c, const Logger *_Nonnull logger,
                                    int tcp_connections_number, uint8_t connection_id,
                                    const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    const int connections_number = find_tcp_connection_to(tcp_c, public_key);

    if (connections_number == -1) {
        Net_Profile *np = TOX_TAKE(tcp_c->net_profile);
        TCP_con *tcp_con = get_tcp_con_slot(tcp_c->tcp_connections, tcp_c->tcp_connections_count, tcp_connections_number);
        if (tcp_con != nullptr && tcp_con->connection != nullptr) {
            send_disconnect_request(logger, tcp_con->connection, np, connection_id);
        }
        put_net_profile(tcp_c, np);
        return;
    }

    TCP_Connection_to *con_to = get_connection(tcp_c, connections_number);

    if (con_to == nullptr) {
        return;
    }

    if (set_tcp_connection_status(con_to, tcp_connections_number, TCP_CONNECTIONS_STATUS_REGISTERED, connection_id) == -1) {
        return;
    }

    TCP_con *tcp_con = get_tcp_connection(tcp_c, tcp_connections_number);
    if (tcp_con != nullptr && tcp_con->connection != nullptr) {
        set_tcp_connection_number(tcp_con->connection, connection_id, connections_number);
    }
}

static void handle_routing_status(TCP_Connections *_Nonnull tcp_c, int tcp_connections_number,
                                  int number, uint8_t connection_id, uint8_t status)
{
    if (!tcp_connections_number_is_valid(tcp_c, tcp_connections_number)) {
        return;
    }

    TCP_Connection_to *con_to = get_connection(tcp_c, number);
    if (con_to == nullptr) {
        return;
    }

    const uint8_t con_to_status = con_to->status;

    if (status == 1) {
        if (set_tcp_connection_status(con_to, tcp_connections_number, TCP_CONNECTIONS_STATUS_REGISTERED, connection_id) == -1) {
            return;
        }

        TCP_con *tcp_con = get_tcp_connection(tcp_c, tcp_connections_number);
        if (tcp_con == nullptr) {
            return;
        }
        --tcp_con->lock_count;

        if (con_to_status == TCP_CONN_SLEEPING) {
            --tcp_con->sleep_count;
        }
    } else if (status == 2) {
        if (set_tcp_connection_status(con_to, tcp_connections_number, TCP_CONNECTIONS_STATUS_ONLINE, connection_id) == -1) {
            return;
        }

        TCP_con *tcp_con = get_tcp_connection(tcp_c, tcp_connections_number);
        if (tcp_con == nullptr) {
            return;
        }
        ++tcp_con->lock_count;

        if (con_to_status == TCP_CONN_SLEEPING) {
            ++tcp_con->sleep_count;
        }
    }
}

static int tcp_relay_on_online(TCP_Connections *_Nonnull tcp_c, const Logger *_Nonnull logger,
                               const Mono_Time *_Nonnull mono_time, int tcp_connections_number)
{
    if (!tcp_connections_number_is_valid(tcp_c, tcp_connections_number)) {
        return -1;
    }

    bool sent_any = false;

    for (uint32_t i = 0; i < tcp_c->connections_count; ++i) {
        const TCP_Connection_to *con_to = get_connection_const(tcp_c, (int)i);

        if (con_to != nullptr && tcp_connection_in_conn(con_to, tcp_connections_number)) {
            uint8_t pk[CRYPTO_PUBLIC_KEY_SIZE] = {0};
            memcpy(pk, con_to->public_key, CRYPTO_PUBLIC_KEY_SIZE);
            if (send_tcp_relay_routing_request(tcp_c, logger, tcp_connections_number, pk) == 0) {
                sent_any = true;
            }
        }
    }

    TCP_con *tcp_con = get_tcp_connection(tcp_c, tcp_connections_number);
    if (tcp_con == nullptr) {
        return -1;
    }

    tcp_con->status = TCP_CONN_CONNECTED;
    tcp_con->online_time = mono_time_get(mono_time);
    tcp_con->connected_time = sent_any ? mono_time_get(mono_time) : 0;

    if (tcp_c->onion_status && tcp_c->onion_num_conns < NUM_ONION_TCP_CONNECTIONS) {
        tcp_con->onion = true;
        ++tcp_c->onion_num_conns;
    }

    return 0;
}

static int add_tcp_relay_instance(TCP_Connections *_Nonnull tcp_c, const Logger *_Nonnull logger,
                                  const Mono_Time *_Nonnull mono_time, Ev *_Nonnull ev,
                                  const IP_Port *_Nonnull ip_port,
                                  const uint8_t relay_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    const IP_Port ipp_copy = *ip_port;

    if (ipp_copy.ip.type != IP_TYPE_V4 && ipp_copy.ip.type != IP_TYPE_V6) {
        return -1;
    }

    const int tcp_connections_number = create_tcp_connection(tcp_c, ev, logger);

    if (tcp_connections_number == -1 || tcp_c->tcp_connections == nullptr) {
        return -1;
    }

    TCP_con *tcp_con = &tcp_c->tcp_connections[tcp_connections_number];
    kill_tcp_connection(TOX_TAKE(tcp_con->connection), ev, logger);
    tcp_con->connection = new_tcp_connection(
                              logger, tcp_c->mem, mono_time, tcp_c->rng, tcp_c->ns, ev, &ipp_copy,
                              relay_pk, tcp_c->self_public_key, tcp_c->self_secret_key,
                              &tcp_c->proxy_info, tcp_connections_number);

    if (tcp_con->connection == nullptr) {
        return -1;
    }

    tcp_con->status = TCP_CONN_VALID;
    return tcp_connections_number;
}

int add_tcp_relay_global(TCP_Connections *tcp_c, const Logger *logger, const Mono_Time *mono_time, Ev *ev,
                         const IP_Port *ip_port, const uint8_t relay_pk[CRYPTO_PUBLIC_KEY_SIZE])
{
    const int tcp_connections_number = find_tcp_connection_relay(tcp_c, logger, relay_pk);

    if (tcp_connections_number != -1) {
        const TCP_con *tcp_con = get_tcp_connection_const(tcp_c, tcp_connections_number);

        if (tcp_con == nullptr || tcp_con->status != TCP_CONN_VALID || tcp_con->lost_time == 0 || tcp_con->connection == nullptr) {
            return -1;
        }

        const IP_Port old_ip_port = tcp_con_ip_port(tcp_con->connection);

        if (ipport_equal(&old_ip_port, ip_port)) {
            return -1;
        }

        kill_tcp_relay_connection(tcp_c, ev, logger, tcp_connections_number);
    }

    if (add_tcp_relay_instance(tcp_c, logger, mono_time, ev, ip_port, relay_pk) == -1) {
        return -1;
    }

    return 0;
}

int add_tcp_number_relay_connection(TCP_Connections *tcp_c, const Logger *logger, const Mono_Time *mono_time,
                                    int connections_number, TCP_Connections_Number tcp_connections_number)
{
    const int index = tcp_connections_number_to_int(tcp_connections_number);
    if (!tcp_connections_number_is_valid(tcp_c, index)) {
        return -1;
    }

    TCP_Connection_to *con_to = get_connection(tcp_c, connections_number);
    if (con_to == nullptr) {
        return -1;
    }

    const uint8_t con_to_status = con_to->status;
    uint8_t pk[CRYPTO_PUBLIC_KEY_SIZE] = {0};
    memcpy(pk, con_to->public_key, CRYPTO_PUBLIC_KEY_SIZE);

    if (add_tcp_connection_to_conn(con_to, index) == -1) {
        return -1;
    }

    TCP_con *tcp_con = get_tcp_connection(tcp_c, index);
    if (tcp_con == nullptr) {
        return -1;
    }

    if (con_to_status != TCP_CONN_SLEEPING && tcp_con->status == TCP_CONN_SLEEPING) {
        tcp_con->unsleep = true;
    }

    if (tcp_con->status == TCP_CONN_CONNECTED) {
        if (send_tcp_relay_routing_request(tcp_c, logger, index, pk) == 0) {
            tcp_con = get_tcp_connection(tcp_c, index);
            if (tcp_con != nullptr) {
                tcp_con->connected_time = mono_time_get(mono_time);
            }
        }
    }

    return 0;
}

int add_tcp_relay_connection(TCP_Connections *tcp_c, const Logger *logger, const Mono_Time *mono_time, Ev *ev,
                             int connections_number, const IP_Port *ip_port,
                             const uint8_t relay_pk[CRYPTO_PUBLIC_KEY_SIZE])
{
    TCP_Connection_to *con_to = get_connection(tcp_c, connections_number);

    if (con_to == nullptr) {
        return -1;
    }

    int tcp_connections_number = find_tcp_connection_relay(tcp_c, logger, relay_pk);

    if (tcp_connections_number != -1) {
        return add_tcp_number_relay_connection(tcp_c, logger, mono_time, connections_number,
                                               tcp_connections_number_from_int((uint32_t)tcp_connections_number));
    }

    if (tcp_connection_to_is_full(con_to)
            || online_tcp_connection_from_conn(con_to) >= RECOMMENDED_FRIEND_TCP_CONNECTIONS) {
        return -1;
    }

    if (ip_is_lan(&ip_port->ip) && !ip_is_private(&ip_port->ip)) {
        return -1;
    }

    tcp_connections_number = add_tcp_relay_instance(tcp_c, logger, mono_time, ev, ip_port, relay_pk);

    const TCP_con *tcp_con = get_tcp_connection_const(tcp_c, tcp_connections_number);

    if (tcp_con == nullptr) {
        return -1;
    }

    /* Re-lookup con_to in case array resized. */
    con_to = get_connection(tcp_c, connections_number);
    if (con_to == nullptr || add_tcp_connection_to_conn(con_to, tcp_connections_number) == -1) {
        return -1;
    }

    return 0;
}

uint32_t tcp_connection_to_online_tcp_relays(const TCP_Connections *tcp_c, int connections_number)
{
    const TCP_Connection_to *con_to = get_connection_const(tcp_c, connections_number);

    if (con_to == nullptr) {
        return 0;
    }

    return online_tcp_connection_from_conn(con_to);
}

static bool copy_tcp_relay_conn(const TCP_Connections *_Nonnull tcp_c, const Logger *_Nonnull logger,
                                Node_format *_Nonnull tcp_relay, uint16_t idx)
{
    const TCP_con *tcp_con = get_tcp_connection_const(tcp_c, idx);

    if (tcp_con == nullptr || tcp_con->status != TCP_CONN_CONNECTED) {
        return false;
    }

    if (tcp_con->connection == nullptr) {
        LOGGER_ERROR(logger, "TCP connection is null for tcp_con");
        return false;
    }
    memcpy(tcp_relay->public_key, tcp_con_public_key(tcp_con->connection), CRYPTO_PUBLIC_KEY_SIZE);
    tcp_relay->ip_port = tcp_con_ip_port(tcp_con->connection);
    tcp_relay->transport = TRANSPORT_TCP;

    return true;
}

uint32_t tcp_copy_connected_relays(const TCP_Connections *tcp_c, const Logger *logger,
                                   Node_format *TOX_COUNTED_BY(max_num) tcp_relays, uint16_t max_num)
{
    if (tcp_c->tcp_connections_count == 0) {
        return 0;
    }

    const uint32_t r = random_u32(tcp_c->rng);
    uint32_t copied = 0;

    for (uint32_t i = 0; (i < tcp_c->tcp_connections_count) && (copied < max_num); ++i) {
        const uint16_t idx = (uint16_t)((i + r) % tcp_c->tcp_connections_count);

        if (copy_tcp_relay_conn(tcp_c, logger, &tcp_relays[copied], idx)) {
            ++copied;
        }
    }

    return copied;
}

uint32_t tcp_copy_connected_relays_index(const TCP_Connections *tcp_c, const Logger *logger,
        Node_format *TOX_COUNTED_BY(max_num) tcp_relays, uint16_t max_num, uint32_t idx)
{
    if (tcp_c->tcp_connections_count == 0) {
        return 0;
    }

    uint32_t copied = 0;
    const uint16_t num_to_copy = (uint16_t)min_u32(max_num, tcp_c->tcp_connections_count);
    const uint16_t start = (uint16_t)(idx % tcp_c->tcp_connections_count);

    for (uint16_t i = 0; i < num_to_copy && copied < max_num; ++i) {
        if (copy_tcp_relay_conn(tcp_c, logger, &tcp_relays[copied],
                                (uint16_t)((start + i) % tcp_c->tcp_connections_count))) {
            ++copied;
        }
    }

    return copied;
}

bool tcp_keep_relay(TCP_Connections *tcp_c, const Logger *logger, const uint8_t relay_pk[CRYPTO_PUBLIC_KEY_SIZE])
{
    TCP_con *tcp_con = get_tcp_connection(tcp_c, find_tcp_connection_relay(tcp_c, logger, relay_pk));

    if (tcp_con == nullptr) {
        return false;
    }

    if (tcp_con->status == TCP_CONN_SLEEPING) {
        tcp_con->unsleep = true;
    }

    if (tcp_con->status != TCP_CONN_CONNECTED) {
        return false;
    }

    if (!tcp_con->onion) {
        tcp_con->onion = true;
        ++tcp_c->onion_num_conns;
    }

    return true;
}

uint32_t tcp_copy_known_relays(const TCP_Connections *tcp_c, const Logger *logger,
                               Node_format *TOX_COUNTED_BY(max_num) tcp_relays, uint16_t max_num)
{
    if (tcp_c->tcp_connections == nullptr) {
        return 0;
    }

    uint32_t copied = 0;

    for (uint32_t i = 0; i < tcp_c->tcp_connections_count && copied < max_num; ++i) {
        const TCP_con *tcp_con = &tcp_c->tcp_connections[i];
        Node_format *tcp_relay = &tcp_relays[copied];

        if (tcp_con->status == TCP_CONN_SLEEPING) {
            memcpy(tcp_relay->public_key, tcp_con->relay_pk, CRYPTO_PUBLIC_KEY_SIZE);
            tcp_relay->ip_port = tcp_con->ip_port;
            tcp_relay->transport = TRANSPORT_TCP;
            ++copied;
        } else if (copy_tcp_relay_conn(tcp_c, logger, tcp_relay, (uint16_t)i)) {
            ++copied;
        }
    }

    return copied;
}

int set_tcp_onion_status(TCP_Connections *tcp_c, bool status)
{
    if (tcp_c->onion_status == status) {
        return -1;
    }

    if (status) {
        for (uint32_t i = 0; i < tcp_c->tcp_connections_count; ++i) {
            TCP_con *tcp_con = get_tcp_connection(tcp_c, (int)i);

            if (tcp_con != nullptr && tcp_con->status == TCP_CONN_CONNECTED && !tcp_con->onion) {
                ++tcp_c->onion_num_conns;
                tcp_con->onion = true;
            }

            if (tcp_c->onion_num_conns >= NUM_ONION_TCP_CONNECTIONS) {
                break;
            }
        }

        if (tcp_c->onion_num_conns < NUM_ONION_TCP_CONNECTIONS) {
            for (uint32_t i = 0; i < tcp_c->tcp_connections_count; ++i) {
                TCP_con *tcp_con = get_tcp_connection(tcp_c, (int)i);

                if (tcp_con != nullptr && tcp_con->status == TCP_CONN_SLEEPING) {
                    tcp_con->unsleep = true;
                }
            }
        }

        tcp_c->onion_status = true;
    } else {
        for (uint32_t i = 0; i < tcp_c->tcp_connections_count; ++i) {
            TCP_con *tcp_con = get_tcp_connection(tcp_c, (int)i);

            if (tcp_con != nullptr && tcp_con->onion) {
                --tcp_c->onion_num_conns;
                tcp_con->onion = false;
            }
        }

        tcp_c->onion_status = false;
    }

    return 0;
}

void tcp_connections_handle_ev_error(TCP_Connections *tcp_c, Ev *ev, const Logger *logger, uint32_t owner_id)
{
    if (tcp_c->tcp_connections == nullptr || owner_id >= tcp_c->tcp_connections_count) {
        return;
    }

    TCP_con *tcp_con = &tcp_c->tcp_connections[owner_id];
    if (tcp_con->connection != nullptr) {
        tcp_client_handle_ev_error(tcp_con->connection, ev, logger);
    }
}

TCP_Connections *TOX_OWNED _Nullable new_tcp_connections(
    const Logger *logger, const Memory *TOX_STATIC mem,
    const Random *TOX_STATIC rng, const Network *TOX_STATIC ns,
    const uint8_t secret_key[CRYPTO_SECRET_KEY_SIZE], const TCP_Proxy_Info *proxy_info)
{
    assert(logger != nullptr);
    assert(mem != nullptr);
    assert(rng != nullptr);
    assert(ns != nullptr);

    TCP_Connections *temp = (TCP_Connections *)calloc(1, sizeof(TCP_Connections));

    if (temp == nullptr) {
        return nullptr;
    }

    Net_Profile *np = netprof_new(logger, mem);
    if (np == nullptr) {
        free(temp);
        return nullptr;
    }

    temp->net_profile = np;
    temp->mem = mem;
    temp->rng = rng;
    temp->ns = ns;

    memcpy(temp->self_secret_key, secret_key, CRYPTO_SECRET_KEY_SIZE);
    crypto_derive_public_key(temp->self_public_key, temp->self_secret_key);
    temp->proxy_info = *proxy_info;

    return temp;
}

static void handle_disconnected_relay(TCP_Connections *_Nonnull tcp_c, const Logger *_Nonnull logger,
                                      const Mono_Time *_Nonnull mono_time, Ev *_Nonnull ev,
                                      int tcp_connections_number)
{
    TCP_con *tcp_con = get_tcp_connection(tcp_c, tcp_connections_number);
    if (tcp_con == nullptr) {
        return;
    }

    if (tcp_con->status == TCP_CONN_CONNECTED) {
        const bool worked = mono_time_is_timeout(mono_time, tcp_con->online_time, TCP_CONNECTION_TIMEOUT);
        tcp_con->num_quick_losses = worked ? 0 : tcp_con->num_quick_losses + 1;
        tcp_con->lost_time = mono_time_get(mono_time);
    }

    if (tcp_con->lost_time == 0 || mono_time_is_timeout(mono_time, tcp_con->lost_time, TCP_RECONNECT_TIMEOUT)
            || tcp_con->num_quick_losses > MAX_QUICK_LOSSES) {
        kill_tcp_relay_connection(tcp_c, ev, logger, tcp_connections_number);
        return;
    }

    const bool no_answer = mono_time_is_timeout(mono_time, tcp_con->last_try_time, TCP_CONNECTION_TIMEOUT);

    if (mono_time_is_timeout(mono_time, tcp_con->last_try_time, no_answer ? tcp_con->try_interval : 1)) {
        tcp_con->last_try_time = mono_time_get(mono_time);
        tcp_con->try_interval = TCP_CONNECTION_TIMEOUT + random_range_u32(tcp_c->rng, TCP_CONNECTION_TIMEOUT);
        reconnect_tcp_relay_connection(tcp_c, logger, mono_time, ev, tcp_connections_number);
    }
}

static void do_tcp_conns(const Logger *_Nonnull logger, const Mono_Time *_Nonnull mono_time,
                         Ev *_Nonnull ev, TCP_Connections *_Nonnull tcp_c)
{
    for (uint32_t i = 0; i < tcp_c->tcp_connections_count; ++i) {
        Net_Profile *np = TOX_TAKE(tcp_c->net_profile);
        TCP_con *tcp_con = get_tcp_con_slot(tcp_c->tcp_connections, tcp_c->tcp_connections_count, (int)i);
        if (tcp_con == nullptr) {
            put_net_profile(tcp_c, np);
            continue;
        }

        if (tcp_con->status != TCP_CONN_SLEEPING) {
            if (tcp_con->connection == nullptr) {
                LOGGER_ERROR(logger, "TCP connection is null for tcp_con");
                put_net_profile(tcp_c, np);
                continue;
            }
            do_tcp_connection(logger, mono_time, tcp_con->connection, np);
            const TCP_Client_Status client_status = tcp_con_status(tcp_con->connection);
            const uint8_t con_status = tcp_con->status;
            put_net_profile(tcp_c, np);

            if (client_status == TCP_CLIENT_DISCONNECTED) {
                handle_disconnected_relay(tcp_c, logger, mono_time, ev, (int)i);
                continue;
            }

            if (con_status == TCP_CONN_VALID && client_status == TCP_CLIENT_CONFIRMED) {
                tcp_relay_on_online(tcp_c, logger, mono_time, (int)i);
            }

            tcp_con = get_tcp_connection(tcp_c, (int)i);
            if (tcp_con != nullptr && tcp_con->status == TCP_CONN_CONNECTED
                    && !tcp_con->onion && tcp_con->lock_count > 0
                    && tcp_con->lock_count == tcp_con->sleep_count
                    && mono_time_is_timeout(mono_time, tcp_con->connected_time, TCP_CONNECTION_ANNOUNCE_TIMEOUT)) {
                sleep_tcp_relay_connection(tcp_c, logger, ev, (int)i);
            }
        } else {
            put_net_profile(tcp_c, np);
        }

        tcp_con = get_tcp_connection(tcp_c, (int)i);
        if (tcp_con != nullptr && tcp_con->status == TCP_CONN_SLEEPING && tcp_con->unsleep) {
            unsleep_tcp_relay_connection(tcp_c, logger, mono_time, ev, (int)i);
        }
    }
}

static void kill_nonused_tcp(TCP_Connections *_Nonnull tcp_c, const Logger *_Nonnull logger,
                             const Mono_Time *_Nonnull mono_time, Ev *_Nonnull ev)
{
    if (tcp_c->tcp_connections_count <= RECOMMENDED_FRIEND_TCP_CONNECTIONS) {
        return;
    }

    const uint32_t num_online = tcp_connected_relays_count(tcp_c);

    if (num_online <= RECOMMENDED_FRIEND_TCP_CONNECTIONS) {
        return;
    }

    const uint32_t max_kill_count = num_online - RECOMMENDED_FRIEND_TCP_CONNECTIONS;
    uint32_t kill_count = 0;

    for (uint32_t i = 0; i < tcp_c->tcp_connections_count && kill_count < max_kill_count; ++i) {
        const TCP_con *tcp_con = get_tcp_connection_const(tcp_c, (int)i);

        if (tcp_con == nullptr || tcp_con->status != TCP_CONN_CONNECTED) {
            continue;
        }

        if (tcp_con->onion || tcp_con->lock_count > 0) {
            continue;
        }

        if (mono_time_is_timeout(mono_time, tcp_con->connected_time, TCP_CONNECTION_ANNOUNCE_TIMEOUT)) {
            kill_tcp_relay_connection(tcp_c, ev, logger, (int)i);
            ++kill_count;
        }
    }
}

void do_tcp_connections(const Logger *logger, const Mono_Time *mono_time, Ev *ev, TCP_Connections *tcp_c)
{
    do_tcp_conns(logger, mono_time, ev, tcp_c);
    kill_nonused_tcp(tcp_c, logger, mono_time, ev);
}

bool tcp_connections_poll_event(const Logger *logger, TCP_Connections *tcp_c, TCP_Connections_Event *out_event)
{
    memset(out_event, 0, sizeof(*out_event));

    for (uint32_t i = 0; i < tcp_c->tcp_connections_count; ++i) {
        for (;;) {
            Net_Profile *np = TOX_TAKE(tcp_c->net_profile);
            TCP_con *tcp_con = get_tcp_con_slot(tcp_c->tcp_connections, tcp_c->tcp_connections_count, (int)i);

            if (tcp_con == nullptr || tcp_con->status != TCP_CONN_CONNECTED || tcp_con->connection == nullptr) {
                put_net_profile(tcp_c, np);
                break;
            }

            TCP_Client_Event ev = {0};
            const bool got = tcp_client_poll_event(logger, tcp_con->connection, np, &ev);
            put_net_profile(tcp_c, np);

            if (!got) {
                break;
            }

            switch (ev.type) {
                case TCP_CLIENT_EVENT_ROUTING_RESPONSE: {
                    handle_routing_response(tcp_c, logger, (int)i, ev.connection_id, ev.public_key);
                    break;
                }

                case TCP_CLIENT_EVENT_STATUS: {
                    handle_routing_status(tcp_c, (int)i, ev.number, ev.connection_id, ev.status);
                    break;
                }

                case TCP_CLIENT_EVENT_DATA: {
                    if (ev.length == 0) {
                        break;
                    }
                    const TCP_Connection_to *con_to = get_connection_const(tcp_c, ev.number);
                    if (con_to == nullptr) {
                        break;
                    }
                    out_event->type = TCP_CONN_EVENT_DATA;
                    out_event->crypt_connection_id = con_to->id;
                    out_event->length = ev.length;
                    memcpy(out_event->data, ev.data, ev.length);
                    return true;
                }

                case TCP_CLIENT_EVENT_OOB_DATA: {
                    if (ev.length == 0) {
                        break;
                    }
                    const int connections_number = find_tcp_connection_to(tcp_c, ev.public_key);
                    const TCP_Connection_to *con_to = get_connection_const(tcp_c, connections_number);
                    if (con_to != nullptr && tcp_connection_in_conn(con_to, (int)i)) {
                        out_event->type = TCP_CONN_EVENT_DATA;
                        out_event->crypt_connection_id = con_to->id;
                        out_event->length = ev.length;
                        memcpy(out_event->data, ev.data, ev.length);
                        return true;
                    }
                    out_event->type = TCP_CONN_EVENT_OOB;
                    out_event->tcp_connections_number = tcp_connections_number_from_int(i);
                    memcpy(out_event->public_key, ev.public_key, CRYPTO_PUBLIC_KEY_SIZE);
                    out_event->length = ev.length;
                    memcpy(out_event->data, ev.data, ev.length);
                    return true;
                }

                case TCP_CLIENT_EVENT_ONION_RESPONSE: {
                    out_event->type = TCP_CONN_EVENT_ONION;
                    out_event->length = ev.length;
                    memcpy(out_event->data, ev.data, ev.length);
                    return true;
                }

                case TCP_CLIENT_EVENT_FORWARDING: {
                    out_event->type = TCP_CONN_EVENT_FORWARDING;
                    out_event->length = ev.length;
                    memcpy(out_event->data, ev.data, ev.length);
                    return true;
                }

                case TCP_CLIENT_EVENT_NONE:
                    break;
            }
        }
    }

    return false;
}

void kill_tcp_connections(TCP_Connections *TOX_OWNED _Nullable tcp_c, Ev *ev, const Logger *logger)
{
    if (tcp_c == nullptr) {
        return;
    }

    crypto_memzero(tcp_c->self_secret_key, sizeof(tcp_c->self_secret_key));

    const uint32_t count = tcp_c->tcp_connections_count;
    TCP_con *conns = TOX_TAKE(tcp_c->tcp_connections);
    TOX_SET(tcp_c->tcp_connections, tcp_c->tcp_connections_count, nullptr, 0);
    if (conns != nullptr) {
        for (uint32_t i = 0; i < count; ++i) {
            TCP_con *c = &conns[i];
            kill_tcp_connection(TOX_TAKE(c->connection), ev, logger);
        }
        kill_tcp_connection(TOX_TAKE(conns->connection), ev, logger);
        free(conns);
    }

    TCP_Connection_to *con_tos = TOX_TAKE(tcp_c->connections);
    TOX_SET(tcp_c->connections, tcp_c->connections_count, nullptr, 0);
    free(con_tos);

    netprof_kill(os_memory(), TOX_TAKE(tcp_c->net_profile));
    free(tcp_c);
}

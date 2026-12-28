/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013 Tox project.
 */

/**
 * Implementation of the client part of docs/Prevent_Tracking.txt
 */
#include "onion_client.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include "DHT.h"
#include "LAN_discovery.h"
#include "TCP_connection.h"
#include "attributes.h"
#include "ccompat.h"
#include "crypto_core.h"
#include "group_announce.h"
#include "group_onion_announce.h"
#include "list.h"
#include "logger.h"
#include "mem.h"
#include "mono_time.h"
#include "net_crypto.h"
#include "network.h"
#include "onion.h"
#include "onion_announce.h"
#include "ping_array.h"
#include "sort.h"
#include "timed_auth.h"
#include "util.h"

#define ANNOUNCE_ARRAY_SIZE 1024U
#define ANNOUNCE_TIMEOUT 10U
#define ANNOUNCE_FRIEND_REQUEST_INTERVAL 4U

static int pk_bs_cmp(const uint8_t *_Nonnull TOX_COUNTED_BY(size) a,
                     const uint8_t *_Nonnull TOX_COUNTED_BY(size) b, size_t size)
{
    return memcmp(a, b, size);
}

typedef struct Onion_Node {
    uint8_t     public_key[CRYPTO_PUBLIC_KEY_SIZE];
    IP_Port     ip_port;
    uint8_t     ping_id[ONION_PING_ID_SIZE];
    uint8_t     data_public_key[CRYPTO_PUBLIC_KEY_SIZE];
    uint8_t     is_stored;

    uint64_t    added_time;
    uint64_t    timestamp;
    uint64_t    last_pinged;
    uint8_t     pings_since_last_response;
    uint32_t    path_used;
} Onion_Node;

typedef struct Onion_Client_Paths {
    Onion_Path paths[NUMBER_ONION_PATHS];
    uint64_t last_path_success[NUMBER_ONION_PATHS];
    uint64_t last_path_used[NUMBER_ONION_PATHS];
    uint64_t path_creation_time[NUMBER_ONION_PATHS];
    unsigned int last_path_used_times[NUMBER_ONION_PATHS];
} Onion_Client_Paths;

typedef struct Last_Pinged {
    uint8_t     public_key[CRYPTO_PUBLIC_KEY_SIZE];
    uint64_t    timestamp;
} Last_Pinged;

struct Onion_Friend {
    bool is_valid;
    bool is_online;

    bool know_dht_public_key;
    uint8_t dht_public_key[CRYPTO_PUBLIC_KEY_SIZE];
    uint8_t real_public_key[CRYPTO_PUBLIC_KEY_SIZE];

    Onion_Node clients_list[MAX_ONION_CLIENTS];
    uint8_t temp_public_key[CRYPTO_PUBLIC_KEY_SIZE];
    uint8_t temp_secret_key[CRYPTO_SECRET_KEY_SIZE];

    uint64_t last_dht_pk_onion_sent;
    uint32_t dht_pk_onion_interval;
    uint64_t last_dht_pk_dht_sent;

    uint64_t last_noreplay;

    uint64_t last_populated;
    uint64_t time_last_pinged;

    uint32_t run_count;
    uint32_t pings;

    Last_Pinged last_pinged[MAX_STORED_PINGED_NODES];
    uint8_t last_pinged_index;

    bool has_tcp_relay_handler;
    int32_t tcp_relay_node_callback_number;

    bool has_dht_pk_handler;
    int32_t dht_pk_callback_number;

    uint8_t  gc_data[GCA_PUBLIC_ANNOUNCE_MAX_SIZE];
    uint8_t  gc_public_key[ENC_PUBLIC_KEY_SIZE];
    uint16_t gc_data_length;
    bool     gc_data_is_new;
    bool     is_groupchat;
};

static const Onion_Friend empty_onion_friend = {0};

static void onion_friend_wipe(Onion_Friend *_Nonnull f)
{
    crypto_memzero(f->temp_secret_key, sizeof(f->temp_secret_key));
    *f = empty_onion_friend;
}

struct Onion_Client {
    const Random *TOX_STATIC _Nonnull rng;
    const Memory *TOX_STATIC _Nonnull mem;

    Onion_Friend *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(friends_capacity) friends;
    uint32_t friends_capacity;
    uint32_t num_friends;

    uint32_t friends_left;
    uint64_t next_request_time;

    BS_List friends_lookup;

    Onion_Node clients_announce_list[MAX_ONION_CLIENTS_ANNOUNCE];
    uint64_t last_announce;

    Onion_Client_Paths onion_paths_self;
    Onion_Client_Paths onion_paths_friends;

    uint8_t secret_symmetric_key[CRYPTO_SYMMETRIC_KEY_SIZE];
    uint64_t last_run;
    uint64_t first_run;
    uint64_t last_time_connected;

    uint8_t temp_public_key[CRYPTO_PUBLIC_KEY_SIZE];
    uint8_t temp_secret_key[CRYPTO_SECRET_KEY_SIZE];

    Last_Pinged last_pinged[MAX_STORED_PINGED_NODES];

    Node_format path_nodes[MAX_PATH_NODES];
    uint16_t path_nodes_index;

    Node_format path_nodes_bs[MAX_PATH_NODES];
    uint16_t path_nodes_index_bs;

    Ping_Array *TOX_OWNED _Nullable announce_ping_array;
    uint8_t last_pinged_index;

    uint64_t last_packet_recv;
    uint64_t last_time_alone;
    uint64_t last_populated;

    unsigned int onion_connected;
    bool udp_connected;
    bool only_lan;

    Onion_Client_Event *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(events_cap) events;
    uint32_t events_cap;
    uint32_t events_head;
    uint32_t events_count;
};

static bool onion_push_event(Onion_Client *_Nonnull onion_c, const Onion_Client_Event *_Nonnull ev)
{
    if (onion_c->events_count == onion_c->events_cap) {
        const uint32_t new_cap = onion_c->events_cap == 0 ? 16U : onion_c->events_cap * 2U;
        if (new_cap < onion_c->events_cap) {
            return false;
        }
        Onion_Client_Event *new_buf = (Onion_Client_Event *)calloc(new_cap, sizeof(Onion_Client_Event));
        if (new_buf == nullptr) {
            return false;
        }
        if (onion_c->events != nullptr && onion_c->events_cap > 0) {
            for (uint32_t i = 0; i < onion_c->events_count; ++i) {
                new_buf[i] = onion_c->events[(onion_c->events_head + i) % onion_c->events_cap];
            }
        }
        Onion_Client_Event *old = TOX_TAKE(onion_c->events);
        TOX_SET(onion_c->events, onion_c->events_cap, new_buf, new_cap);
        free(old);
        onion_c->events_head = 0;
    }

    if (onion_c->events == nullptr || onion_c->events_cap == 0) {
        return false;
    }

    const uint32_t tail = (onion_c->events_head + onion_c->events_count) % onion_c->events_cap;
    onion_c->events[tail] = *ev;
    ++onion_c->events_count;
    return true;
}

bool onion_client_poll_event(Onion_Client *onion_c, Onion_Client_Event *out_event)
{
    if (onion_c->events_count == 0 || onion_c->events == nullptr || onion_c->events_cap == 0) {
        out_event->type = ONION_EVENT_NONE;
        return false;
    }

    const uint32_t idx = onion_c->events_head % onion_c->events_cap;
    *out_event = onion_c->events[idx];
    onion_c->events_head = (idx + 1U) % onion_c->events_cap;
    --onion_c->events_count;
    return true;
}

uint32_t onion_get_friend_count(const Onion_Client *const onion_c)
{
    return onion_c->num_friends;
}

Onion_Friend *onion_get_friend(Onion_Client *const onion_c, uint32_t friend_num)
{
    if (onion_c->friends == nullptr || friend_num >= onion_c->num_friends || friend_num >= onion_c->friends_capacity) {
        return nullptr;
    }

    return &onion_c->friends[friend_num];
}

const uint8_t *TOX_COUNTED_BY(ENC_PUBLIC_KEY_SIZE) onion_friend_get_gc_public_key(const Onion_Friend *const onion_friend)
{
    return onion_friend->gc_public_key;
}

const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(ENC_PUBLIC_KEY_SIZE) onion_friend_get_gc_public_key_num(
    const Onion_Client *const onion_c, uint32_t num)
{
    if (onion_c->friends == nullptr || num >= onion_c->num_friends || num >= onion_c->friends_capacity) {
        return nullptr;
    }

    return onion_c->friends[num].gc_public_key;
}

void onion_friend_set_gc_public_key(Onion_Friend *const onion_friend,
                                    const uint8_t public_key[ENC_PUBLIC_KEY_SIZE])
{
    memcpy(onion_friend->gc_public_key, public_key, ENC_PUBLIC_KEY_SIZE);
}

void onion_friend_set_gc_data(Onion_Friend *const onion_friend,
                              const uint8_t *TOX_COUNTED_BY_OR_NULL(gc_data_length) gc_data,
                              uint16_t gc_data_length)
{
    if (gc_data_length > 0 && gc_data != nullptr && gc_data_length <= GCA_PUBLIC_ANNOUNCE_MAX_SIZE) {
        memcpy(onion_friend->gc_data, gc_data, gc_data_length);
        onion_friend->gc_data_length = gc_data_length;
    } else {
        onion_friend->gc_data_length = 0;
    }

    onion_friend->gc_data_is_new = onion_friend->gc_data_length > 0;
    onion_friend->is_groupchat = true;
}

bool onion_friend_is_groupchat(const Onion_Friend *const onion_friend)
{
    return onion_friend->is_groupchat;
}

static const uint8_t *_Nonnull TOX_COUNTED_BY(CRYPTO_PUBLIC_KEY_SIZE) onion_friend_search_key(
    const Onion_Friend *_Nonnull onion_friend)
{
    if (onion_friend->is_groupchat) {
        return onion_friend->gc_public_key;
    }

    return onion_friend->real_public_key;
}

bool onion_add_bs_path_node(Onion_Client *onion_c, const IP_Port *ip_port,
                            const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE])
{
    if (ip_port->ip.type != IP_TYPE_V4 && ip_port->ip.type != IP_TYPE_V6) {
        return false;
    }

    for (uint32_t i = 0; i < MAX_PATH_NODES; ++i) {
        if (pk_equal(public_key, onion_c->path_nodes_bs[i].public_key)) {
            return true;
        }
    }

    const uint32_t slot = onion_c->path_nodes_index_bs % MAX_PATH_NODES;
    onion_c->path_nodes_bs[slot].ip_port = *ip_port;
    onion_c->path_nodes_bs[slot].transport = TRANSPORT_UDP;
    memcpy(onion_c->path_nodes_bs[slot].public_key, public_key, CRYPTO_PUBLIC_KEY_SIZE);

    const uint16_t last = onion_c->path_nodes_index_bs;
    ++onion_c->path_nodes_index_bs;

    if (onion_c->path_nodes_index_bs < last) {
        onion_c->path_nodes_index_bs = (uint16_t)(MAX_PATH_NODES + 1U);
    }

    return true;
}

static bool onion_only_lan(const Logger *_Nonnull log, const DHT *_Nonnull dht, const Net_Crypto *_Nonnull c)
{
    if (dht_non_lan_connected(dht)) {
        return false;
    }

    const TCP_Connections *tcp_c = nc_get_tcp_c_const(c);
    if (tcp_c == nullptr) {
        return true;
    }

    Node_format relays[NUM_ONION_TCP_CONNECTIONS] = {0};
    const uint32_t num_relays = tcp_copy_connected_relays(tcp_c, log, relays, NUM_ONION_TCP_CONNECTIONS);

    for (uint32_t i = 0; i < num_relays && i < NUM_ONION_TCP_CONNECTIONS; ++i) {
        if (!ip_is_lan(&relays[i].ip_port.ip)) {
            return false;
        }
    }

    return true;
}

static bool onion_uses_udp(const Onion_Client *_Nonnull onion_c, const DHT *_Nonnull dht)
{
    return dht_isconnected(dht) && (onion_c->only_lan || dht_non_lan_connected(dht));
}

static void remove_lan_path_nodes(Onion_Client *_Nonnull onion_c)
{
    const uint16_t num_nodes = min_u16(onion_c->path_nodes_index, MAX_PATH_NODES);
    uint16_t num_kept = 0;

    for (uint16_t i = 0; i < num_nodes; ++i) {
        if (!ip_is_lan(&onion_c->path_nodes[i].ip_port.ip)) {
            onion_c->path_nodes[num_kept] = onion_c->path_nodes[i];
            ++num_kept;
        }
    }

    for (uint16_t i = num_kept; i < num_nodes; ++i) {
        onion_c->path_nodes[i] = empty_node_format;
    }

    onion_c->path_nodes_index = num_kept;
}

static int onion_add_path_node(Onion_Client *_Nonnull onion_c, const IP_Port *_Nonnull ip_port,
                               const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    if (ip_port->ip.type != IP_TYPE_V4 && ip_port->ip.type != IP_TYPE_V6) {
        return -1;
    }

    if (ip_is_lan(&ip_port->ip) && !onion_c->only_lan) {
        return -1;
    }

    const uint16_t num_nodes = min_u16(onion_c->path_nodes_index, MAX_PATH_NODES);

    for (uint16_t i = 0; i < num_nodes; ++i) {
        if (pk_equal(public_key, onion_c->path_nodes[i].public_key)) {
            return -1;
        }
    }

    for (uint16_t i = 0; i < num_nodes; ++i) {
        if (ipport_equal(ip_port, &onion_c->path_nodes[i].ip_port)) {
            memcpy(onion_c->path_nodes[i].public_key, public_key, CRYPTO_PUBLIC_KEY_SIZE);
            return 0;
        }
    }

    const uint32_t slot = onion_c->path_nodes_index % MAX_PATH_NODES;
    onion_c->path_nodes[slot].ip_port = *ip_port;
    onion_c->path_nodes[slot].transport = TRANSPORT_UDP;
    memcpy(onion_c->path_nodes[slot].public_key, public_key, CRYPTO_PUBLIC_KEY_SIZE);

    const uint16_t last = onion_c->path_nodes_index;
    ++onion_c->path_nodes_index;

    if (onion_c->path_nodes_index < last) {
        onion_c->path_nodes_index = (uint16_t)(MAX_PATH_NODES + 1U);
    }

    return 0;
}

uint16_t onion_backup_nodes(const Onion_Client *onion_c,
                            Node_format *TOX_COUNTED_BY(max_num) nodes, uint16_t max_num)
{
    if (max_num == 0) {
        return 0;
    }

    const uint16_t num_nodes = min_u16(onion_c->path_nodes_index, MAX_PATH_NODES);
    uint16_t i = 0;

    while (i < max_num && i < num_nodes) {
        nodes[i] = onion_c->path_nodes[(onion_c->path_nodes_index - (1U + i)) % num_nodes];
        ++i;
    }

    for (uint16_t j = 0; i < max_num && j < MAX_PATH_NODES && j < onion_c->path_nodes_index_bs; ++j) {
        bool already_saved = false;

        for (uint16_t k = 0; k < i; ++k) {
            if (pk_equal(nodes[k].public_key, onion_c->path_nodes_bs[j].public_key)) {
                already_saved = true;
                break;
            }
        }

        if (!already_saved) {
            nodes[i] = onion_c->path_nodes_bs[j];
            ++i;
        }
    }

    return i;
}

static uint16_t online_bootstrap_nodes(const Onion_Client *_Nonnull onion_c, const Logger *_Nonnull log,
                                       const Net_Crypto *_Nonnull c, TCP_Connections_Number first_relay,
                                       Node_format nodes[_Nonnull ONION_PATH_LENGTH])
{
    const TCP_Connections *tcp_c = nc_get_tcp_c_const(c);
    if (tcp_c == nullptr) {
        return 0;
    }

    const uint8_t *first_public_key = tcp_connections_relay_public_key(tcp_c, first_relay);
    const uint16_t num_nodes_bs = min_u16(onion_c->path_nodes_index_bs, MAX_PATH_NODES);

    Node_format relays[ONION_PATH_LENGTH] = {0};
    const uint32_t num_relays = tcp_copy_connected_relays(tcp_c, log, relays, ONION_PATH_LENGTH);
    uint16_t num_nodes = 0;

    for (uint32_t i = 0; i < num_relays && i < ONION_PATH_LENGTH && num_nodes < ONION_PATH_LENGTH; ++i) {
        if (first_public_key == nullptr || pk_equal(relays[i].public_key, first_public_key)) {
            continue;
        }

        for (uint16_t j = 0; j < num_nodes_bs; ++j) {
            if (pk_equal(relays[i].public_key, onion_c->path_nodes_bs[j].public_key)) {
                nodes[num_nodes] = onion_c->path_nodes_bs[j];
                ++num_nodes;
                break;
            }
        }
    }

    return num_nodes;
}

static bool onion_gets_no_answers(const Onion_Client *_Nonnull onion_c, const Mono_Time *_Nonnull mono_time)
{
    return mono_time_is_timeout(mono_time, onion_c->last_time_alone, ONION_OFFLINE_TIMEOUT)
           && mono_time_is_timeout(mono_time, onion_c->last_packet_recv, ONION_OFFLINE_TIMEOUT);
}

static void choose_nodes(const Onion_Client *_Nonnull onion_c, const Mono_Time *_Nonnull mono_time,
                         const Node_format list[_Nonnull MAX_PATH_NODES], uint16_t list_size,
                         const uint8_t relay_public_key[_Nullable CRYPTO_PUBLIC_KEY_SIZE],
                         Node_format *_Nonnull TOX_COUNTED_BY(num) nodes, uint16_t num)
{
    if (list_size == 0 || list_size > MAX_PATH_NODES) {
        return;
    }

    Node_format unused[MAX_PATH_NODES] = {0};
    uint16_t num_unused = 0;

    for (uint16_t i = 0; i < list_size; ++i) {
        if (relay_public_key == nullptr || !pk_equal(list[i].public_key, relay_public_key)) {
            unused[num_unused] = list[i];
            ++num_unused;
        }
    }

    if (num_unused < 2U * num || onion_gets_no_answers(onion_c, mono_time)) {
        for (uint16_t i = 0; i < num; ++i) {
            nodes[i] = list[random_range_u32(onion_c->rng, list_size)];
        }

        return;
    }

    for (uint16_t i = 0; i < num; ++i) {
        const uint32_t j = i + random_range_u32(onion_c->rng, (uint32_t)(num_unused - i));
        nodes[i] = unused[j];
        unused[j] = unused[i];
    }
}

static bool onion_paths_work(const Onion_Client *_Nonnull onion_c, const Mono_Time *_Nonnull mono_time)
{
    return onion_c->path_nodes_index != 0
           && !mono_time_is_timeout(mono_time, onion_c->last_packet_recv, ONION_OFFLINE_TIMEOUT);
}

static const Node_format *_Nonnull TOX_COUNTED_BY(MAX_PATH_NODES) choose_path_nodes(
    const Onion_Client *_Nonnull onion_c, const Mono_Time *_Nonnull mono_time,
    uint16_t min_known, uint16_t *_Nonnull num_nodes, bool *_Nullable out_is_bs)
{
    const uint16_t num_known = min_u16(onion_c->path_nodes_index, MAX_PATH_NODES);
    const uint16_t num_bs = min_u16(onion_c->path_nodes_index_bs, MAX_PATH_NODES);
    const bool prefer_bs = onion_paths_work(onion_c, mono_time)
                           ? num_known < min_known
                           : random_range_u32(onion_c->rng, 2) == 0;

    if (num_known == 0 || (prefer_bs && num_bs != 0)) {
        *num_nodes = num_bs;
        if (out_is_bs != nullptr) {
            *out_is_bs = true;
        }
        return onion_c->path_nodes_bs;
    }

    *num_nodes = num_known;
    if (out_is_bs != nullptr) {
        *out_is_bs = false;
    }
    return onion_c->path_nodes;
}

static uint16_t random_nodes_path_onion(const Onion_Client *_Nonnull onion_c, const Logger *_Nonnull log,
                                        const Mono_Time *_Nonnull mono_time, const DHT *_Nonnull dht,
                                        const Net_Crypto *_Nonnull c,
                                        Node_format *_Nonnull TOX_COUNTED_BY(max_num) nodes,
                                        Destination *_Nonnull first_hop, uint16_t max_num)
{
    if (max_num == 0) {
        return 0;
    }

    const uint16_t num_nodes = min_u16(onion_c->path_nodes_index, MAX_PATH_NODES);

    if (onion_uses_udp(onion_c, dht)) {
        if (num_nodes == 0) {
            return 0;
        }

        choose_nodes(onion_c, mono_time, onion_c->path_nodes, num_nodes, nullptr, nodes, max_num);
        *first_hop = destination_udp(&nodes[0].ip_port);
    } else {
        TCP_Connections_Number random_tcp = {0};

        if (!get_random_tcp_con_number(c, &random_tcp)) {
            return 0;
        }

        *first_hop = tcp_connections_number_to_destination(random_tcp);
        nodes[0] = empty_node_format;
        nodes[0].transport = TRANSPORT_TCP;
        const TCP_Connections *tcp_c = nc_get_tcp_c_const(c);
        const uint8_t *relay_public_key = tcp_c != nullptr ? tcp_connections_relay_public_key(tcp_c, random_tcp) : nullptr;

        if (relay_public_key != nullptr) {
            memcpy(nodes[0].public_key, relay_public_key, CRYPTO_PUBLIC_KEY_SIZE);
        }

        uint16_t num_path_nodes = 0;
        bool is_bs = false;
        const Node_format *path_nodes = choose_path_nodes(onion_c, mono_time, 2, &num_path_nodes, &is_bs);

        if (num_path_nodes == 0) {
            return 0;
        }

        Node_format online[ONION_PATH_LENGTH] = {0};
        const uint16_t num_online = is_bs ? online_bootstrap_nodes(onion_c, log, c, random_tcp, online) : 0;

        if (num_online > 0) {
            for (uint16_t i = 1; i < max_num; ++i) {
                nodes[i] = online[i % num_online];
            }
        } else if (max_num > 1) {
            choose_nodes(onion_c, mono_time, path_nodes, num_path_nodes, relay_public_key, &nodes[1], (uint16_t)(max_num - 1U));
        }
    }

    return max_num;
}

static int is_path_used(const Mono_Time *_Nonnull mono_time, const Onion_Client_Paths *_Nonnull onion_paths,
                        const Node_format nodes[_Nonnull ONION_PATH_LENGTH])
{
    for (uint32_t i = 0; i < NUMBER_ONION_PATHS; ++i) {
        if (mono_time_is_timeout(mono_time, onion_paths->last_path_success[i], ONION_PATH_TIMEOUT)) {
            continue;
        }

        if (mono_time_is_timeout(mono_time, onion_paths->path_creation_time[i], ONION_PATH_MAX_LIFETIME)) {
            continue;
        }

        const Destination first_hop = onion_paths->paths[i].dest1;

        if (first_hop.type == DESTINATION_TYPE_UDP) {
            const IP_Port udp_ipp = first_hop.value.udp;
            if (ipport_equal(&udp_ipp, &nodes[ONION_PATH_LENGTH - 1].ip_port)) {
                return (int)i;
            }
        }
    }

    return -1;
}

static bool path_timed_out(const Mono_Time *_Nonnull mono_time, const Onion_Client_Paths *_Nonnull onion_paths,
                           uint32_t pathnum)
{
    pathnum = pathnum % NUMBER_ONION_PATHS;

    const bool is_new = onion_paths->last_path_success[pathnum] == onion_paths->path_creation_time[pathnum];
    const uint64_t timeout = is_new ? ONION_PATH_FIRST_TIMEOUT : ONION_PATH_TIMEOUT;

    return (onion_paths->last_path_used_times[pathnum] >= ONION_PATH_MAX_NO_RESPONSE_USES
            && mono_time_is_timeout(mono_time, onion_paths->last_path_used[pathnum], timeout))
           || mono_time_is_timeout(mono_time, onion_paths->path_creation_time[pathnum], ONION_PATH_MAX_LIFETIME);
}

static bool onion_node_timed_out(const Onion_Node *_Nonnull node, const Mono_Time *_Nonnull mono_time)
{
    return node->timestamp == 0
           || (node->pings_since_last_response >= ONION_NODE_MAX_PINGS
               && mono_time_is_timeout(mono_time, node->last_pinged, ONION_NODE_TIMEOUT));
}

static int renew_path(const Onion_Client *_Nonnull onion_c, const Logger *_Nonnull log,
                      const Mono_Time *_Nonnull mono_time, const DHT *_Nonnull dht,
                      const Net_Crypto *_Nonnull c, Onion_Client_Paths *_Nonnull onion_paths,
                      uint32_t pathnum)
{
    pathnum = pathnum % NUMBER_ONION_PATHS;

    if (!path_timed_out(mono_time, onion_paths, pathnum)) {
        return (int)pathnum;
    }

    Node_format nodes[ONION_PATH_LENGTH] = {0};
    Destination first_hop = {0};

    if (random_nodes_path_onion(onion_c, log, mono_time, dht, c, nodes, &first_hop, ONION_PATH_LENGTH) != ONION_PATH_LENGTH) {
        return -1;
    }

    const int n = is_path_used(mono_time, onion_paths, nodes);

    if (n >= 0 && (uint32_t)n < NUMBER_ONION_PATHS) {
        return n;
    }

    if (create_onion_path(onion_c->rng, dht, &onion_paths->paths[pathnum], nodes) == -1) {
        return -1;
    }

    onion_paths->paths[pathnum].dest1 = first_hop;
    onion_paths->path_creation_time[pathnum] = mono_time_get(mono_time);
    onion_paths->last_path_success[pathnum] = onion_paths->path_creation_time[pathnum];
    onion_paths->last_path_used_times[pathnum] = ONION_PATH_MAX_NO_RESPONSE_USES / 2U;

    uint32_t path_num = random_u32(onion_c->rng);
    path_num /= NUMBER_ONION_PATHS;
    path_num *= NUMBER_ONION_PATHS;
    path_num += pathnum;

    onion_paths->paths[pathnum].path_num = path_num;
    return (int)pathnum;
}

static int random_path(Onion_Client *_Nonnull onion_c, const Logger *_Nonnull log,
                       const Mono_Time *_Nonnull mono_time, const DHT *_Nonnull dht,
                       const Net_Crypto *_Nonnull c, bool use_self_paths, uint32_t pathnum,
                       const uint8_t dest_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                       Onion_Path *_Nonnull path)
{
    if (pathnum == UINT32_MAX) {
        pathnum = random_range_u32(onion_c->rng, NUMBER_ONION_PATHS);
    } else {
        pathnum = pathnum % NUMBER_ONION_PATHS;
    }

    const bool knows_enough = onion_uses_udp(onion_c, dht)
                              ? onion_c->path_nodes_index >= 2U * ONION_PATH_LENGTH
                              : (uint32_t)onion_c->path_nodes_index + onion_c->path_nodes_index_bs > 2U * (ONION_PATH_LENGTH - 1U);
    const bool avoid_dest = knows_enough && !onion_gets_no_answers(onion_c, mono_time);

    Onion_Client_Paths paths_copy = use_self_paths ? onion_c->onion_paths_self : onion_c->onion_paths_friends;
    int n = renew_path(onion_c, log, mono_time, dht, c, &paths_copy, pathnum);

    for (uint32_t i = 1; i < NUMBER_ONION_PATHS; ++i) {
        if (!avoid_dest || n < 0 || (uint32_t)n >= NUMBER_ONION_PATHS
                || !pk_equal(paths_copy.paths[n].node_public_key1, dest_public_key)) {
            break;
        }

        n = renew_path(onion_c, log, mono_time, dht, c, &paths_copy, (pathnum + i) % NUMBER_ONION_PATHS);
    }

    if (n < 0 || (uint32_t)n >= NUMBER_ONION_PATHS) {
        if (use_self_paths) {
            onion_c->onion_paths_self = paths_copy;
        } else {
            onion_c->onion_paths_friends = paths_copy;
        }
        return -1;
    }

    pathnum = (uint32_t)n;

    if (avoid_dest && pk_equal(paths_copy.paths[pathnum].node_public_key1, dest_public_key)) {
        if (use_self_paths) {
            onion_c->onion_paths_self = paths_copy;
        } else {
            onion_c->onion_paths_friends = paths_copy;
        }
        return -1;
    }

    if (paths_copy.last_path_used_times[pathnum] < ONION_PATH_MAX_NO_RESPONSE_USES) {
        paths_copy.last_path_used[pathnum] = mono_time_get(mono_time);
    }

    ++paths_copy.last_path_used_times[pathnum];
    *path = paths_copy.paths[pathnum];

    if (use_self_paths) {
        onion_c->onion_paths_self = paths_copy;
    } else {
        onion_c->onion_paths_friends = paths_copy;
    }
    return 0;
}

static uint32_t set_path_timeouts(Onion_Client *_Nonnull onion_c, const Mono_Time *_Nonnull mono_time,
                                  const DHT *_Nonnull dht, uint32_t num, uint32_t path_num)
{
    if (num > onion_c->num_friends) {
        return UINT32_MAX;
    }

    const uint32_t slot = path_num % NUMBER_ONION_PATHS;
    const bool use_self = (num == 0);
    Onion_Path matched_path = {0};
    bool matched = false;

    if (use_self) {
        if (onion_c->onion_paths_self.paths[slot].path_num == path_num) {
            onion_c->onion_paths_self.last_path_success[slot] = mono_time_get(mono_time);
            onion_c->onion_paths_self.last_path_used_times[slot] = 0;
            matched_path = onion_c->onion_paths_self.paths[slot];
            matched = true;
        }
    } else {
        if (onion_c->onion_paths_friends.paths[slot].path_num == path_num) {
            onion_c->onion_paths_friends.last_path_success[slot] = mono_time_get(mono_time);
            onion_c->onion_paths_friends.last_path_used_times[slot] = 0;
            matched_path = onion_c->onion_paths_friends.paths[slot];
            matched = true;
        }
    }

    if (matched) {
        if (!onion_paths_work(onion_c, mono_time) && !onion_uses_udp(onion_c, dht)) {
            onion_c->path_nodes_index = 0;
        }

        Node_format nodes[ONION_PATH_LENGTH] = {0};

        if (onion_path_to_nodes(nodes, ONION_PATH_LENGTH, &matched_path) == 0) {
            for (uint32_t i = 0; i < ONION_PATH_LENGTH; ++i) {
                onion_add_path_node(onion_c, &nodes[i].ip_port, nodes[i].public_key);
            }
        }

        return path_num;
    }

    return UINT32_MAX;
}

static int send_onion_packet_tcp_udp(const Onion_Client *_Nonnull onion_c, const Logger *_Nonnull log,
                                     Net_Crypto *_Nonnull c, Networking_Core *_Nonnull net,
                                     const Onion_Path *_Nonnull path, const IP_Port *_Nonnull dest,
                                     const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (path->dest1.type == DESTINATION_TYPE_UDP) {
        const IP_Port udp_dest = path->dest1.value.udp;
        uint8_t packet[ONION_MAX_PACKET_SIZE] = {0};
        const int len = create_onion_packet(onion_c->mem, onion_c->rng, packet, sizeof(packet), path, dest, data, length);

        if (len <= 0 || (uint32_t)len > sizeof(packet)) {
            return -1;
        }

        if (sendpacket(net, log, &udp_dest, packet, (uint16_t)len) != len) {
            return -1;
        }

        return 0;
    }

    if (path->dest1.type == DESTINATION_TYPE_TCP_SERVER) {
        const TCP_Connections_Number tcp_srv = path->dest1.value.tcp_server;
        uint8_t packet[ONION_MAX_PACKET_SIZE] = {0};
        const int len = create_onion_packet_tcp(onion_c->mem, onion_c->rng, packet, sizeof(packet), path, dest, data, length);

        if (len <= 0 || (uint32_t)len > sizeof(packet)) {
            return -1;
        }

        return send_tcp_onion_request(c, log, tcp_srv, packet, (uint16_t)len);
    }

    return -1;
}

static int new_sendback(Onion_Client *_Nonnull onion_c, const Logger *_Nonnull log,
                        const Mono_Time *_Nonnull mono_time, uint32_t num,
                        const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                        const IP_Port *_Nonnull ip_port, uint32_t path_num,
                        uint64_t *_Nonnull sendback)
{
    if (onion_c->announce_ping_array == nullptr) {
        return -1;
    }

    uint8_t data[sizeof(uint32_t) + CRYPTO_PUBLIC_KEY_SIZE + SIZE_IPPORT + sizeof(uint32_t)] = {0};
    memcpy(data, &num, sizeof(uint32_t));
    memcpy(&data[sizeof(uint32_t)], public_key, CRYPTO_PUBLIC_KEY_SIZE);
    const int packed_len = pack_ip_port(log, &data[sizeof(uint32_t) + CRYPTO_PUBLIC_KEY_SIZE], SIZE_IPPORT, ip_port);
    if (packed_len < 0 || (uint32_t)packed_len > SIZE_IPPORT) {
        LOGGER_ERROR(log, "failed to pack IP/port");
        return -1;
    }
    memzero(&data[sizeof(uint32_t) + CRYPTO_PUBLIC_KEY_SIZE + (uint32_t)packed_len], SIZE_IPPORT - (uint32_t)packed_len);
    memcpy(&data[sizeof(uint32_t) + CRYPTO_PUBLIC_KEY_SIZE + SIZE_IPPORT], &path_num, sizeof(uint32_t));
    *sendback = ping_array_add(onion_c->announce_ping_array, mono_time, onion_c->rng, data, sizeof(data));

    if (*sendback == 0) {
        LOGGER_TRACE(log, "generating sendback in announce ping array failed");
        return -1;
    }

    return 0;
}

static uint32_t check_sendback(Onion_Client *_Nonnull onion_c, const Mono_Time *_Nonnull mono_time,
                               const uint8_t sendback[_Nonnull ONION_ANNOUNCE_SENDBACK_DATA_LENGTH],
                               uint8_t ret_pubkey[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                               IP_Port *_Nonnull ret_ip_port, uint32_t *_Nonnull path_num)
{
    if (onion_c->announce_ping_array == nullptr) {
        return UINT32_MAX;
    }

    uint64_t sback = 0;
    memcpy(&sback, sendback, sizeof(uint64_t));
    uint8_t data[sizeof(uint32_t) + CRYPTO_PUBLIC_KEY_SIZE + SIZE_IPPORT + sizeof(uint32_t)] = {0};

    if (ping_array_check(onion_c->announce_ping_array, mono_time, data, sizeof(data), sback) != (int)sizeof(data)) {
        return UINT32_MAX;
    }

    memcpy(ret_pubkey, data + sizeof(uint32_t), CRYPTO_PUBLIC_KEY_SIZE);
    unpack_ip_port(ret_ip_port, data + sizeof(uint32_t) + CRYPTO_PUBLIC_KEY_SIZE, SIZE_IPPORT);
    memcpy(path_num, data + sizeof(uint32_t) + CRYPTO_PUBLIC_KEY_SIZE + SIZE_IPPORT, sizeof(uint32_t));

    uint32_t num = 0;
    memcpy(&num, data, sizeof(uint32_t));
    return num;
}

static int client_send_announce_request(Onion_Client *_Nonnull onion_c, const Logger *_Nonnull log,
                                        const Mono_Time *_Nonnull mono_time, const DHT *_Nonnull dht,
                                        Net_Crypto *_Nonnull c, Networking_Core *_Nonnull net,
                                        uint32_t num, const IP_Port *_Nonnull dest,
                                        const uint8_t dest_pubkey[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                        const uint8_t ping_id[_Nullable ONION_PING_ID_SIZE],
                                        uint32_t pathnum)
{
    if (num > onion_c->num_friends) {
        LOGGER_TRACE(log, "not sending announce to out of bounds friend %u (num friends: %u)", num, onion_c->num_friends);
        return -1;
    }

    uint64_t sendback = 0;
    Onion_Path path = {0};

    if (random_path(onion_c, log, mono_time, dht, c, num == 0, pathnum, dest_pubkey, &path) == -1) {
        LOGGER_TRACE(log, "cannot find path for announce");
        return -1;
    }

    if (new_sendback(onion_c, log, mono_time, num, dest_pubkey, dest, path.path_num, &sendback) == -1) {
        return -1;
    }

    uint8_t zero_ping_id[ONION_PING_ID_SIZE] = {0};
    uint8_t ping_copy[ONION_PING_ID_SIZE] = {0};
    if (ping_id != nullptr) {
        memcpy(ping_copy, ping_id, ONION_PING_ID_SIZE);
    }

    uint8_t request[ONION_ANNOUNCE_REQUEST_MAX_SIZE] = {0};
    int len = -1;

    if (num == 0) {
        len = create_announce_request(
                  onion_c->mem, onion_c->rng, request, sizeof(request), dest_pubkey, nc_get_self_public_key(c),
                  nc_get_self_secret_key(c), ping_copy, nc_get_self_public_key(c),
                  onion_c->temp_public_key, sendback);
    } else {
        if (onion_c->friends == nullptr || (num - 1U) >= onion_c->friends_capacity) {
            return -1;
        }
        Onion_Friend *onion_friend = &onion_c->friends[num - 1U];

        if (onion_friend->gc_data_length == 0) {
            len = create_announce_request(
                      onion_c->mem, onion_c->rng, request, sizeof(request), dest_pubkey, onion_friend->temp_public_key,
                      onion_friend->temp_secret_key, ping_copy, onion_friend_search_key(onion_friend),
                      zero_ping_id, sendback);
        } else if (onion_friend->gc_data_length <= GCA_PUBLIC_ANNOUNCE_MAX_SIZE) {
            onion_friend->is_groupchat = true;
            len = create_gca_announce_request(
                      onion_c->mem, onion_c->rng, request, sizeof(request), dest_pubkey, onion_friend->temp_public_key,
                      onion_friend->temp_secret_key, ping_copy, onion_friend_search_key(onion_friend),
                      zero_ping_id, sendback, onion_friend->gc_data,
                      onion_friend->gc_data_length);
        }
    }

    if (len <= 0 || (uint32_t)len > sizeof(request)) {
        LOGGER_TRACE(log, "failed to create announce request");
        return -1;
    }

    if (num != 0) {
        onion_c->next_request_time += ANNOUNCE_FRIEND_REQUEST_INTERVAL;
    }

    char ip_str[IP_NTOA_LEN] = {0};
    net_ip_ntoa(&dest->ip, ip_str, nullptr);
    const uint16_t port = net_ntohs(dest->port);
    LOGGER_TRACE(log, "sending onion packet to %s:%u (%02x, %d bytes)",
                 ip_str, (unsigned int)port, (unsigned int)request[0], len);
    return send_onion_packet_tcp_udp(onion_c, log, c, net, &path, dest, request, (uint16_t)len);
}

typedef struct TOX_VIEW Onion_Node_Cmp {
    const Mono_Time *_Nonnull mono_time;
    const uint8_t *_Nonnull TOX_COUNTED_BY(CRYPTO_PUBLIC_KEY_SIZE) comp_public_key;
} Onion_Node_Cmp;

static bool onion_node_less(const Onion_Node_Cmp *_Nonnull cmp,
                            const Onion_Node *_Nonnull entry1,
                            const Onion_Node *_Nonnull entry2)
{
    const bool t1 = onion_node_timed_out(entry1, cmp->mono_time);
    const bool t2 = onion_node_timed_out(entry2, cmp->mono_time);

    if (t1 && t2) {
        return false;
    }

    if (t1) {
        return true;
    }

    if (t2) {
        return false;
    }

    return id_closest(cmp->comp_public_key, entry1->public_key, entry2->public_key) == 2;
}

TOX_DEFINE_MERGE_SORT(onion_node, Onion_Node, Onion_Node_Cmp, onion_node_less)

static void sort_onion_node_list(const Mono_Time *_Nonnull mono_time,
                                 Onion_Node *_Nonnull TOX_COUNTED_BY(length) list, uint32_t length,
                                 const uint8_t comp_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    const Onion_Node_Cmp cmp = {
        mono_time,
        comp_public_key,
    };

    onion_node_merge_sort(list, length, &cmp);
}

static Onion_Node onion_get_node(const Onion_Client *_Nonnull onion_c, uint32_t num, uint32_t idx)
{
    const Onion_Node empty = {0};
    if (num == 0) {
        return idx < MAX_ONION_CLIENTS_ANNOUNCE ? onion_c->clients_announce_list[idx] : empty;
    }
    if (onion_c->friends == nullptr || (num - 1U) >= onion_c->friends_capacity || idx >= MAX_ONION_CLIENTS) {
        return empty;
    }
    return onion_c->friends[num - 1U].clients_list[idx];
}

static int client_add_to_list(Onion_Client *_Nonnull onion_c, const Logger *_Nonnull log,
                              const Mono_Time *_Nonnull mono_time, const DHT *_Nonnull dht,
                              Net_Crypto *_Nonnull c, Networking_Core *_Nonnull net,
                              uint32_t num, const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                              const IP_Port *_Nonnull ip_port, uint8_t is_stored,
                              const uint8_t pingid_or_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE], uint32_t path_used)
{
    if (num > onion_c->num_friends) {
        return -1;
    }

    uint8_t reference_id[CRYPTO_PUBLIC_KEY_SIZE] = {0};
    uint32_t list_length = 0;

    if (num == 0) {
        memcpy(reference_id, nc_get_self_public_key(c), CRYPTO_PUBLIC_KEY_SIZE);
        list_length = MAX_ONION_CLIENTS_ANNOUNCE;

        if (is_stored == 1 && !pk_equal(pingid_or_key, onion_c->temp_public_key)) {
            is_stored = 0;
        }
        sort_onion_node_list(mono_time, onion_c->clients_announce_list, list_length, reference_id);
    } else {
        if (is_stored >= 2 || onion_c->friends == nullptr || (num - 1U) >= onion_c->friends_capacity) {
            return -1;
        }
        memcpy(reference_id, onion_friend_search_key(&onion_c->friends[num - 1U]), CRYPTO_PUBLIC_KEY_SIZE);
        list_length = MAX_ONION_CLIENTS;
        sort_onion_node_list(mono_time, onion_c->friends[num - 1U].clients_list, list_length, reference_id);
    }

    const Onion_Node first = onion_get_node(onion_c, num, 0);
    int index = -1;
    bool stored = false;

    if (onion_node_timed_out(&first, mono_time)
            || id_closest(reference_id, first.public_key, public_key) == 2) {
        index = 0;
    }

    for (uint32_t i = 0; i < list_length; ++i) {
        const Onion_Node cur = onion_get_node(onion_c, num, i);
        if (pk_equal(cur.public_key, public_key)) {
            index = (int)i;
            stored = true;
            break;
        }
    }

    if (index < 0 || (uint32_t)index >= list_length) {
        return 0;
    }

    const uint32_t idx = (uint32_t)index;
    Onion_Node entry = onion_get_node(onion_c, num, idx);

    memcpy(entry.public_key, public_key, CRYPTO_PUBLIC_KEY_SIZE);
    entry.ip_port = *ip_port;

    if (!onion_uses_udp(onion_c, dht)) {
        onion_add_path_node(onion_c, ip_port, public_key);
    }

    if (is_stored == 1) {
        memcpy(entry.data_public_key, pingid_or_key, CRYPTO_PUBLIC_KEY_SIZE);
    } else {
        memcpy(entry.ping_id, pingid_or_key, ONION_PING_ID_SIZE);
    }

    entry.is_stored = is_stored;
    entry.timestamp = mono_time_get(mono_time);
    entry.pings_since_last_response = 0;

    if (!stored) {
        entry.last_pinged = 0;
        entry.added_time = mono_time_get(mono_time);
    }

    entry.path_used = path_used;

    if (num == 0) {
        onion_c->clients_announce_list[idx] = entry;
    } else if (onion_c->friends != nullptr && (num - 1U) < onion_c->friends_capacity) {
        onion_c->friends[num - 1U].clients_list[idx] = entry;
    }

    if (num == 0 && !stored && is_stored == 0
            && client_send_announce_request(onion_c, log, mono_time, dht, c, net, 0,
                                            &entry.ip_port, entry.public_key,
                                            entry.ping_id, path_used) == 0) {
        onion_c->clients_announce_list[idx].last_pinged = mono_time_get(mono_time);
        ++onion_c->clients_announce_list[idx].pings_since_last_response;
        onion_c->last_announce = mono_time_get(mono_time);
    }

    return 0;
}

static bool good_to_ping(const Mono_Time *_Nonnull mono_time,
                         Last_Pinged last_pinged[_Nonnull MAX_STORED_PINGED_NODES],
                         uint8_t *_Nonnull last_pinged_index,
                         const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    for (uint32_t i = 0; i < MAX_STORED_PINGED_NODES; ++i) {
        if (!mono_time_is_timeout(mono_time, last_pinged[i].timestamp, MIN_NODE_PING_TIME)) {
            if (pk_equal(last_pinged[i].public_key, public_key)) {
                return false;
            }
        }
    }

    const uint32_t slot = *last_pinged_index % MAX_STORED_PINGED_NODES;
    memcpy(last_pinged[slot].public_key, public_key, CRYPTO_PUBLIC_KEY_SIZE);
    last_pinged[slot].timestamp = mono_time_get(mono_time);
    ++*last_pinged_index;
    return true;
}

static int client_ping_nodes(Onion_Client *_Nonnull onion_c, const Logger *_Nonnull log,
                             const Mono_Time *_Nonnull mono_time, const DHT *_Nonnull dht,
                             Net_Crypto *_Nonnull c, Networking_Core *_Nonnull net,
                             uint32_t num,
                             const Node_format *_Nonnull TOX_COUNTED_BY(num_nodes) nodes, uint16_t num_nodes,
                             const IP_Port *_Nonnull source)
{
    if (num > onion_c->num_friends) {
        return -1;
    }

    if (num_nodes == 0) {
        return 0;
    }

    uint8_t reference_id[CRYPTO_PUBLIC_KEY_SIZE] = {0};
    uint32_t list_length = 0;

    if (num == 0) {
        memcpy(reference_id, nc_get_self_public_key(c), CRYPTO_PUBLIC_KEY_SIZE);
        list_length = MAX_ONION_CLIENTS_ANNOUNCE;
    } else {
        if (onion_c->friends == nullptr || (num - 1U) >= onion_c->friends_capacity) {
            return -1;
        }
        memcpy(reference_id, onion_friend_search_key(&onion_c->friends[num - 1U]), CRYPTO_PUBLIC_KEY_SIZE);
        list_length = MAX_ONION_CLIENTS;
    }

    const bool lan_ips_accepted = ip_is_lan(&source->ip);

    for (uint32_t i = 0; i < num_nodes; ++i) {
        if (!lan_ips_accepted && ip_is_lan(&nodes[i].ip_port.ip)) {
            continue;
        }

        const Onion_Node n0 = onion_get_node(onion_c, num, 0);
        const Onion_Node n1 = onion_get_node(onion_c, num, 1);

        if (onion_node_timed_out(&n0, mono_time)
                || id_closest(reference_id, n0.public_key, nodes[i].public_key) == 2
                || onion_node_timed_out(&n1, mono_time)
                || id_closest(reference_id, n1.public_key, nodes[i].public_key) == 2) {
            uint32_t j = 0;
            for (; j < list_length; ++j) {
                const Onion_Node cur = onion_get_node(onion_c, num, j);
                if (pk_equal(cur.public_key, nodes[i].public_key)) {
                    break;
                }
            }

            if (!net_socket_family_compatible(net, log, &nodes[i].ip_port, false)) {
                continue;
            }

            bool ok_to_ping = false;
            if (j == list_length) {
                if (num == 0) {
                    ok_to_ping = good_to_ping(mono_time, onion_c->last_pinged, &onion_c->last_pinged_index, nodes[i].public_key);
                } else if (onion_c->friends != nullptr && (num - 1U) < onion_c->friends_capacity) {
                    Onion_Friend *f = &onion_c->friends[num - 1U];
                    ok_to_ping = good_to_ping(mono_time, f->last_pinged, &f->last_pinged_index, nodes[i].public_key);
                }
            }

            if (ok_to_ping) {
                client_send_announce_request(onion_c, log, mono_time, dht, c, net, num,
                                             &nodes[i].ip_port, nodes[i].public_key, nullptr, UINT32_MAX);
            }
        }
    }

    return 0;
}

int onion_client_handle_announce_response(
    Onion_Client *onion_c, const Logger *log, const Mono_Time *mono_time,
    const DHT *dht, Net_Crypto *c, Networking_Core *net,
    const IP_Port *source, const uint8_t *TOX_COUNTED_BY(length) packet, uint16_t length)
{
    if (length < ONION_ANNOUNCE_RESPONSE_MIN_SIZE || length > GCA_ANNOUNCE_RESPONSE_MAX_SIZE) {
        LOGGER_TRACE(log, "invalid announce response length: %u (min: %u, max: %u)",
                     length, (unsigned int)ONION_ANNOUNCE_RESPONSE_MIN_SIZE, (unsigned int)GCA_ANNOUNCE_RESPONSE_MAX_SIZE);
        return 1;
    }

    uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE] = {0};
    IP_Port ip_port = {0};
    uint32_t path_num = 0;
    const uint32_t num = check_sendback(onion_c, mono_time, packet + 1, public_key, &ip_port, &path_num);

    if (num > onion_c->num_friends) {
        return 1;
    }

    uint8_t plain[1U + ONION_PING_ID_SIZE + GCA_ANNOUNCE_RESPONSE_MAX_SIZE - ONION_ANNOUNCE_RESPONSE_MIN_SIZE] = {0};
    const uint32_t plain_size = 1U + ONION_PING_ID_SIZE + (uint32_t)(length - ONION_ANNOUNCE_RESPONSE_MIN_SIZE);
    int len = -1;
    const uint16_t nonce_start = 1U + ONION_ANNOUNCE_SENDBACK_DATA_LENGTH;
    const uint16_t ciphertext_start = nonce_start + CRYPTO_NONCE_SIZE;
    const uint16_t ciphertext_size = (uint16_t)(length - ciphertext_start);

    if (num == 0) {
        len = decrypt_data(onion_c->mem, public_key, nc_get_self_secret_key(c),
                           &packet[nonce_start], &packet[ciphertext_start], ciphertext_size, plain);
    } else {
        if (onion_c->friends == nullptr || (num - 1U) >= onion_c->friends_capacity || !onion_c->friends[num - 1U].is_valid) {
            LOGGER_TRACE(log, "friend number %lu is invalid", (unsigned long)(num - 1U));
            return 1;
        }

        len = decrypt_data(onion_c->mem, public_key, onion_c->friends[num - 1U].temp_secret_key,
                           &packet[nonce_start], &packet[ciphertext_start], ciphertext_size, plain);
    }

    if (len < 0) {
        return 1;
    }

    if ((uint32_t)len != plain_size) {
        LOGGER_WARNING(log, "decrypted size (%lu) is not the expected plain text size (%lu)",
                       (unsigned long)len, (unsigned long)plain_size);
        return 1;
    }

    const uint32_t path_used = set_path_timeouts(onion_c, mono_time, dht, num, path_num);

    if (client_add_to_list(onion_c, log, mono_time, dht, c, net, num, public_key, &ip_port, plain[0], plain + 1, path_used) == -1) {
        LOGGER_WARNING(log, "failed to add client to list");
        return 1;
    }

    uint16_t len_nodes = 0;

    if (plain_size <= 1U + ONION_PING_ID_SIZE) {
        return 1;
    }

    const uint8_t nodes_count = plain[1 + ONION_PING_ID_SIZE];

    if (nodes_count > 0) {
        if (nodes_count > MAX_SENT_NODES) {
            return 1;
        }

        Node_format nodes[MAX_SENT_NODES] = {0};
        const int num_nodes = unpack_nodes(nodes, nodes_count, &len_nodes, plain + 2 + ONION_PING_ID_SIZE,
                                           (uint16_t)(plain_size - 2U - ONION_PING_ID_SIZE), false);

        if (num_nodes < 0) {
            LOGGER_WARNING(log, "no nodes to unpack in onion response");
            return 1;
        }

        if (client_ping_nodes(onion_c, log, mono_time, dht, c, net, num, nodes, (uint16_t)num_nodes, source) == -1) {
            LOGGER_WARNING(log, "pinging %d nodes failed", num_nodes);
            return 1;
        }
    }

    if ((uint32_t)len_nodes + 1U < (uint32_t)(length - ONION_ANNOUNCE_RESPONSE_MIN_SIZE)) {
        const uint16_t offset = (uint16_t)(2U + ONION_PING_ID_SIZE + len_nodes);

        if (plain_size < offset) {
            return 1;
        }

        const uint32_t gca_len = plain_size - offset;
        Onion_Client_Event ev = {0};
        if (gca_len <= sizeof(ev.data)) {
            ev.type = ONION_EVENT_GROUP_ANNOUNCE;
            ev.sendback_num = num;
            ev.length = (uint16_t)gca_len;
            memcpy(ev.data, plain + offset, gca_len);
            onion_push_event(onion_c, &ev);
        }
    }

    onion_c->last_packet_recv = mono_time_get(mono_time);
    LOGGER_TRACE(log, "onion has received a packet at %llu", (unsigned long long)onion_c->last_packet_recv);

    return 0;
}

int onion_client_handle_announce_response_old(
    Onion_Client *onion_c, const Logger *log, const Mono_Time *mono_time,
    const DHT *dht, Net_Crypto *c, Networking_Core *net,
    const IP_Port *source, const uint8_t *TOX_COUNTED_BY(length) packet, uint16_t length)
{
    if (length < ONION_ANNOUNCE_RESPONSE_MIN_SIZE || length > ONION_ANNOUNCE_RESPONSE_MAX_SIZE) {
        LOGGER_TRACE(log, "invalid announce response length: %u (min: %u, max: %u)",
                     length, (unsigned int)ONION_ANNOUNCE_RESPONSE_MIN_SIZE, (unsigned int)ONION_ANNOUNCE_RESPONSE_MAX_SIZE);
        return 1;
    }

    const uint16_t len_nodes = (uint16_t)(length - ONION_ANNOUNCE_RESPONSE_MIN_SIZE);

    uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE] = {0};
    IP_Port ip_port = {0};
    uint32_t path_num = 0;
    const uint32_t num = check_sendback(onion_c, mono_time, packet + 1, public_key, &ip_port, &path_num);

    if (num > onion_c->num_friends) {
        return 1;
    }

    const uint16_t plain_size = (uint16_t)(1U + ONION_PING_ID_SIZE + len_nodes);
    uint8_t plain[1U + ONION_PING_ID_SIZE + ONION_ANNOUNCE_RESPONSE_MAX_SIZE - ONION_ANNOUNCE_RESPONSE_MIN_SIZE] = {0};
    int len = -1;
    const uint16_t nonce_start = 1U + ONION_ANNOUNCE_SENDBACK_DATA_LENGTH;
    const uint16_t ciphertext_start = nonce_start + CRYPTO_NONCE_SIZE;
    const uint16_t ciphertext_size = (uint16_t)(length - ciphertext_start);

    if (num == 0) {
        len = decrypt_data(onion_c->mem, public_key, nc_get_self_secret_key(c),
                           &packet[nonce_start], &packet[ciphertext_start], ciphertext_size, plain);
    } else {
        if (onion_c->friends == nullptr || (num - 1U) >= onion_c->friends_capacity || !onion_c->friends[num - 1U].is_valid) {
            LOGGER_TRACE(log, "friend number %lu is invalid", (unsigned long)(num - 1U));
            return 1;
        }

        len = decrypt_data(onion_c->mem, public_key, onion_c->friends[num - 1U].temp_secret_key,
                           &packet[nonce_start], &packet[ciphertext_start], ciphertext_size, plain);
    }

    if (len < 0) {
        return 1;
    }

    if ((uint32_t)len != plain_size) {
        LOGGER_WARNING(log, "decrypted size (%lu) is not the expected plain text size (%u)",
                       (unsigned long)len, (unsigned int)plain_size);
        return 1;
    }

    const uint32_t path_used = set_path_timeouts(onion_c, mono_time, dht, num, path_num);

    if (client_add_to_list(onion_c, log, mono_time, dht, c, net, num, public_key, &ip_port, plain[0], plain + 1, path_used) == -1) {
        LOGGER_WARNING(log, "failed to add client to list");
        return 1;
    }

    if (len_nodes != 0) {
        Node_format nodes[MAX_SENT_NODES] = {0};
        const int num_nodes = unpack_nodes(nodes, MAX_SENT_NODES, nullptr, plain + 1 + ONION_PING_ID_SIZE, len_nodes, false);

        if (num_nodes <= 0) {
            LOGGER_WARNING(log, "no nodes to unpack in onion response");
            return 1;
        }

        if (client_ping_nodes(onion_c, log, mono_time, dht, c, net, num, nodes, (uint16_t)num_nodes, source) == -1) {
            LOGGER_WARNING(log, "pinging %d nodes failed", num_nodes);
            return 1;
        }
    }

    onion_c->last_packet_recv = mono_time_get(mono_time);
    LOGGER_TRACE(log, "onion has received a packet at %llu", (unsigned long long)onion_c->last_packet_recv);

    return 0;
}

#define DATA_IN_RESPONSE_MIN_SIZE ONION_DATA_IN_RESPONSE_MIN_SIZE
#define DHTPK_DATA_MIN_LENGTH (1U + sizeof(uint64_t) + CRYPTO_PUBLIC_KEY_SIZE)
#define DHTPK_DATA_MAX_LENGTH (DHTPK_DATA_MIN_LENGTH + sizeof(Node_format) * MAX_SENT_NODES)

static int handle_dhtpk_announce(Onion_Client *_Nonnull onion_c, const Logger *_Nonnull log,
                                 const Mono_Time *_Nonnull mono_time, DHT *_Nonnull dht,
                                 Networking_Core *_Nonnull net,
                                 const uint8_t source_pubkey[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                 const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length < DHTPK_DATA_MIN_LENGTH || length > DHTPK_DATA_MAX_LENGTH) {
        return 1;
    }

    const int friend_num = onion_friend_num(onion_c, source_pubkey);

    if (friend_num < 0 || onion_c->friends == nullptr || (uint32_t)friend_num >= onion_c->friends_capacity) {
        return 1;
    }

    uint64_t no_replay = 0;
    net_unpack_u64(data + 1, &no_replay);

    if (no_replay <= onion_c->friends[friend_num].last_noreplay) {
        return 1;
    }

    onion_c->friends[friend_num].last_noreplay = no_replay;

    if (onion_c->friends[friend_num].has_dht_pk_handler) {
        Onion_Client_Event ev = {0};
        ev.type = ONION_EVENT_DHT_PK;
        ev.number = onion_c->friends[friend_num].dht_pk_callback_number;
        memcpy(ev.public_key, data + 1 + sizeof(uint64_t), CRYPTO_PUBLIC_KEY_SIZE);
        onion_push_event(onion_c, &ev);
    }

    onion_set_friend_dht_pubkey(onion_c, friend_num, data + 1 + sizeof(uint64_t));

    const uint16_t len_nodes = (uint16_t)(length - DHTPK_DATA_MIN_LENGTH);

    if (len_nodes != 0) {
        Node_format nodes[MAX_SENT_NODES] = {0};
        const int num_nodes = unpack_nodes(nodes, MAX_SENT_NODES, nullptr,
                                           data + 1 + sizeof(uint64_t) + CRYPTO_PUBLIC_KEY_SIZE,
                                           len_nodes, true);

        if (num_nodes <= 0) {
            return 1;
        }

        uint8_t friend_dht_pk[CRYPTO_PUBLIC_KEY_SIZE] = {0};
        memcpy(friend_dht_pk, onion_c->friends[friend_num].dht_public_key, CRYPTO_PUBLIC_KEY_SIZE);
        const bool has_tcp = onion_c->friends[friend_num].has_tcp_relay_handler;
        const int32_t tcp_number = onion_c->friends[friend_num].tcp_relay_node_callback_number;

        for (int i = 0; i < num_nodes && i < (int)MAX_SENT_NODES; ++i) {
            switch (nodes[i].transport) {
                case TRANSPORT_UDP: {
                    dht_send_nodes_request(dht, log, mono_time, net, &nodes[i].ip_port, nodes[i].public_key, friend_dht_pk);
                    break;
                }

                case TRANSPORT_TCP: {
                    if (has_tcp) {
                        Onion_Client_Event ev = {0};
                        ev.type = ONION_EVENT_TCP_RELAY;
                        ev.number = tcp_number;
                        ev.ip_port = nodes[i].ip_port;
                        memcpy(ev.public_key, nodes[i].public_key, CRYPTO_PUBLIC_KEY_SIZE);
                        onion_push_event(onion_c, &ev);
                    }
                    break;
                }
            }
        }
    }

    return 0;
}

int onion_client_handle_data_response(
    Onion_Client *onion_c, const Logger *log, const Mono_Time *mono_time,
    DHT *dht, const Net_Crypto *c, Networking_Core *net,
    const IP_Port *source, const uint8_t *TOX_COUNTED_BY(length) packet, uint16_t length)
{
    (void)source;

    if (length <= (ONION_DATA_RESPONSE_MIN_SIZE + DATA_IN_RESPONSE_MIN_SIZE)) {
        return 1;
    }

    if (length > MAX_DATA_REQUEST_SIZE) {
        return 1;
    }

    const uint16_t temp_plain_size = (uint16_t)(length - ONION_DATA_RESPONSE_MIN_SIZE);
    uint8_t temp_plain[MAX_DATA_REQUEST_SIZE] = {0};
    int len = decrypt_data(onion_c->mem, packet + 1 + CRYPTO_NONCE_SIZE, onion_c->temp_secret_key, packet + 1,
                           packet + 1 + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE,
                           length - (1U + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE), temp_plain);

    if (len < 0 || (uint32_t)len != temp_plain_size) {
        return 1;
    }

    const uint16_t plain_size = (uint16_t)(temp_plain_size - DATA_IN_RESPONSE_MIN_SIZE);
    uint8_t plain[ONION_CLIENT_MAX_DATA_SIZE] = {0};
    if (plain_size > sizeof(plain)) {
        return 1;
    }

    len = decrypt_data(onion_c->mem, temp_plain, nc_get_self_secret_key(c),
                       packet + 1, temp_plain + CRYPTO_PUBLIC_KEY_SIZE,
                       temp_plain_size - CRYPTO_PUBLIC_KEY_SIZE, plain);

    if (len < 0 || (uint32_t)len != plain_size || plain_size == 0) {
        return 1;
    }

    if (plain[0] == ONION_DATA_DHTPK) {
        return handle_dhtpk_announce(onion_c, log, mono_time, dht, net, temp_plain, plain, plain_size);
    }

    Onion_Client_Event ev = {0};
    ev.type = ONION_EVENT_DATA;
    memcpy(ev.public_key, temp_plain, CRYPTO_PUBLIC_KEY_SIZE);
    ev.length = plain_size;
    memcpy(ev.data, plain, plain_size);
    return onion_push_event(onion_c, &ev) ? 0 : 1;
}

int onion_client_handle_tcp_onion(
    Onion_Client *onion_c, const Logger *log, const Mono_Time *mono_time,
    DHT *dht, Net_Crypto *c, Networking_Core *net,
    const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length == 0) {
        return 1;
    }

    const IP_Port ip_port = {0};

    if (data[0] == NET_PACKET_ANNOUNCE_RESPONSE) {
        return onion_client_handle_announce_response(onion_c, log, mono_time, dht, c, net, &ip_port, data, length);
    }

    if (data[0] == NET_PACKET_ANNOUNCE_RESPONSE_OLD) {
        return onion_client_handle_announce_response_old(onion_c, log, mono_time, dht, c, net, &ip_port, data, length);
    }

    if (data[0] == NET_PACKET_ONION_DATA_RESPONSE) {
        return onion_client_handle_data_response(onion_c, log, mono_time, dht, c, net, &ip_port, data, length);
    }

    return 1;
}

int send_onion_data(Onion_Client *onion_c, const Logger *log, const Mono_Time *mono_time,
                    const DHT *dht, Net_Crypto *c, Networking_Core *net,
                    int friend_num, const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (friend_num < 0 || onion_c->friends == nullptr
            || (uint32_t)friend_num >= onion_c->num_friends
            || (uint32_t)friend_num >= onion_c->friends_capacity) {
        return -1;
    }

    if ((uint32_t)length + DATA_IN_RESPONSE_MIN_SIZE > MAX_DATA_REQUEST_SIZE || length == 0) {
        return -1;
    }

    if (onion_c->friends[friend_num].is_groupchat) {
        return -1;
    }

    uint32_t good_nodes[MAX_ONION_CLIENTS] = {0};
    uint32_t num_good = 0;
    uint32_t num_nodes = 0;

    for (uint32_t i = 0; i < MAX_ONION_CLIENTS; ++i) {
        if (onion_node_timed_out(&onion_c->friends[friend_num].clients_list[i], mono_time)) {
            continue;
        }

        ++num_nodes;

        if (onion_c->friends[friend_num].clients_list[i].is_stored != 0) {
            good_nodes[num_good] = i;
            ++num_good;
        }
    }

    if (num_nodes == 0 || num_good < (num_nodes - 1U) / 4U + 1U) {
        return -1;
    }

    uint8_t nonce[CRYPTO_NONCE_SIZE] = {0};
    random_nonce(onion_c->rng, nonce);

    const uint16_t packet_size = (uint16_t)(DATA_IN_RESPONSE_MIN_SIZE + length);
    uint8_t packet[MAX_DATA_REQUEST_SIZE] = {0};
    memcpy(packet, nc_get_self_public_key(c), CRYPTO_PUBLIC_KEY_SIZE);
    int len = encrypt_data(onion_c->mem, onion_c->friends[friend_num].real_public_key,
                           nc_get_self_secret_key(c), nonce, data,
                           length, packet + CRYPTO_PUBLIC_KEY_SIZE);

    if (len < 0 || (uint32_t)len + CRYPTO_PUBLIC_KEY_SIZE != packet_size) {
        return -1;
    }

    uint8_t friend_real_pk[CRYPTO_PUBLIC_KEY_SIZE] = {0};
    memcpy(friend_real_pk, onion_c->friends[friend_num].real_public_key, CRYPTO_PUBLIC_KEY_SIZE);

    unsigned int good = 0;

    for (uint32_t i = 0; i < num_good; ++i) {
        const Onion_Node node = onion_c->friends[friend_num].clients_list[good_nodes[i]];
        Onion_Path path = {0};

        if (random_path(onion_c, log, mono_time, dht, c, false, UINT32_MAX, node.public_key, &path) == -1) {
            continue;
        }

        uint8_t o_packet[ONION_MAX_PACKET_SIZE] = {0};
        len = create_data_request(
                  onion_c->mem, onion_c->rng, o_packet, sizeof(o_packet), friend_real_pk,
                  node.data_public_key, nonce, packet, packet_size);

        if (len <= 0 || (uint32_t)len > sizeof(o_packet)) {
            continue;
        }

        if (send_onion_packet_tcp_udp(onion_c, log, c, net, &path, &node.ip_port, o_packet, (uint16_t)len) == 0) {
            ++good;
        }
    }

    return (int)good;
}

static int send_dht_dhtpk(const Onion_Client *_Nonnull onion_c, const Logger *_Nonnull log,
                          const Mono_Time *_Nonnull mono_time, const DHT *_Nonnull dht,
                          const Net_Crypto *_Nonnull c, Networking_Core *_Nonnull net,
                          int friend_num, const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (friend_num < 0 || onion_c->friends == nullptr
            || (uint32_t)friend_num >= onion_c->num_friends
            || (uint32_t)friend_num >= onion_c->friends_capacity) {
        return -1;
    }

    if (!onion_c->friends[friend_num].know_dht_public_key) {
        return -1;
    }

    if ((uint32_t)DATA_IN_RESPONSE_MIN_SIZE + CRYPTO_NONCE_SIZE + length > MAX_CRYPTO_REQUEST_SIZE) {
        return -1;
    }

    uint8_t nonce[CRYPTO_NONCE_SIZE] = {0};
    random_nonce(onion_c->rng, nonce);

    const uint16_t temp_size = (uint16_t)(DATA_IN_RESPONSE_MIN_SIZE + CRYPTO_NONCE_SIZE + length);
    uint8_t temp[MAX_CRYPTO_REQUEST_SIZE] = {0};
    memcpy(temp, nc_get_self_public_key(c), CRYPTO_PUBLIC_KEY_SIZE);
    memcpy(temp + CRYPTO_PUBLIC_KEY_SIZE, nonce, CRYPTO_NONCE_SIZE);
    int len = encrypt_data(onion_c->mem, onion_c->friends[friend_num].real_public_key,
                           nc_get_self_secret_key(c), nonce, data,
                           length, temp + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE);

    if (len < 0 || (uint32_t)len + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE != temp_size) {
        return -1;
    }

    uint8_t packet_data[MAX_CRYPTO_REQUEST_SIZE] = {0};
    len = create_request(
              onion_c->mem, onion_c->rng, dht_get_self_public_key(dht), dht_get_self_secret_key(dht),
              packet_data, onion_c->friends[friend_num].dht_public_key, temp, temp_size, CRYPTO_PACKET_DHTPK);

    if (len <= 0 || (uint32_t)len > sizeof(packet_data)) {
        return -1;
    }

    const Net_Packet packet = {packet_data, (uint16_t)len};
    return (int)route_to_friend(dht, log, mono_time, net, onion_c->friends[friend_num].dht_public_key, &packet);
}

int onion_client_handle_dht_dhtpk(
    Onion_Client *onion_c, const Logger *log, const Mono_Time *mono_time,
    DHT *dht, const Net_Crypto *c, Networking_Core *net,
    const IP_Port *source, const uint8_t source_pubkey[CRYPTO_PUBLIC_KEY_SIZE],
    const uint8_t *TOX_COUNTED_BY(length) packet, uint16_t length)
{
    (void)source;

    if (length < DHTPK_DATA_MIN_LENGTH + DATA_IN_RESPONSE_MIN_SIZE + CRYPTO_NONCE_SIZE) {
        return 1;
    }

    if (length > DHTPK_DATA_MAX_LENGTH + DATA_IN_RESPONSE_MIN_SIZE + CRYPTO_NONCE_SIZE) {
        return 1;
    }

    uint8_t plain[DHTPK_DATA_MAX_LENGTH] = {0};
    const int len = decrypt_data(onion_c->mem, packet, nc_get_self_secret_key(c),
                                 packet + CRYPTO_PUBLIC_KEY_SIZE,
                                 packet + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE,
                                 length - (CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE), plain);

    if (len < 0 || (uint32_t)len != (uint32_t)(length - (DATA_IN_RESPONSE_MIN_SIZE + CRYPTO_NONCE_SIZE))) {
        return 1;
    }

    if (!pk_equal(source_pubkey, plain + 1 + sizeof(uint64_t))) {
        return 1;
    }

    return handle_dhtpk_announce(onion_c, log, mono_time, dht, net, packet, plain, (uint16_t)len);
}

static int send_dhtpk_announce(Onion_Client *_Nonnull onion_c, const Logger *_Nonnull log,
                               const Mono_Time *_Nonnull mono_time, const DHT *_Nonnull dht,
                               Net_Crypto *_Nonnull c, Networking_Core *_Nonnull net,
                               uint32_t friend_num, uint8_t onion_dht_both)
{
    if (friend_num >= onion_c->num_friends) {
        return -1;
    }

    uint8_t data[DHTPK_DATA_MAX_LENGTH] = {0};
    data[0] = ONION_DATA_DHTPK;
    const uint64_t no_replay = mono_time_get(mono_time);
    net_pack_u64(data + 1, no_replay);
    memcpy(data + 1 + sizeof(uint64_t), dht_get_self_public_key(dht), CRYPTO_PUBLIC_KEY_SIZE);

    Node_format nodes[MAX_SENT_NODES] = {0};
    const uint16_t num_relays = (uint16_t)copy_connected_tcp_relays(c, log, nodes, MAX_SENT_NODES / 2U);
    uint16_t num_nodes = 0;
    if (num_relays < MAX_SENT_NODES) {
        num_nodes = closelist_nodes(dht, &nodes[num_relays], (uint16_t)(MAX_SENT_NODES - num_relays));
    }
    num_nodes += num_relays;
    int nodes_len = 0;

    if (num_nodes != 0 && num_nodes <= MAX_SENT_NODES) {
        nodes_len = pack_nodes(log, data + DHTPK_DATA_MIN_LENGTH,
                               (uint16_t)(DHTPK_DATA_MAX_LENGTH - DHTPK_DATA_MIN_LENGTH),
                               nodes, num_nodes);

        if (nodes_len <= 0 || (uint32_t)nodes_len > DHTPK_DATA_MAX_LENGTH - DHTPK_DATA_MIN_LENGTH) {
            return -1;
        }
    }

    int num1 = -1;
    int num2 = -1;

    if (onion_dht_both != 1) {
        num1 = send_onion_data(onion_c, log, mono_time, dht, c, net, (int)friend_num,
                               data, (uint16_t)(DHTPK_DATA_MIN_LENGTH + (uint32_t)nodes_len));
    }

    if (onion_dht_both != 0) {
        num2 = send_dht_dhtpk(onion_c, log, mono_time, dht, c, net, (int)friend_num,
                              data, (uint16_t)(DHTPK_DATA_MIN_LENGTH + (uint32_t)nodes_len));
    }

    if (num1 == -1) {
        return num2;
    }

    if (num2 == -1) {
        return num1;
    }

    return num1 + num2;
}

int onion_friend_num(const Onion_Client *onion_c, const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE])
{
    return bs_list_find(&onion_c->friends_lookup, public_key, CRYPTO_PUBLIC_KEY_SIZE);
}

static int realloc_onion_friends(Onion_Client *_Nonnull onion_c, uint32_t num)
{
    if (num <= onion_c->friends_capacity) {
        return 0;
    }

    uint32_t new_capacity = onion_c->friends_capacity == 0 ? num : onion_c->friends_capacity * 2U;
    if (new_capacity < num) {
        new_capacity = num;
    }

    Onion_Friend *new_friends = (Onion_Friend *)calloc(new_capacity, sizeof(Onion_Friend));

    if (new_friends == nullptr) {
        return -1;
    }

    if (onion_c->friends != nullptr) {
        const uint32_t copy_n = min_u32(onion_c->num_friends, onion_c->friends_capacity);
        for (uint32_t i = 0; i < copy_n; ++i) {
            new_friends[i] = onion_c->friends[i];
            onion_friend_wipe(&onion_c->friends[i]);
        }
    }

    Onion_Friend *old = TOX_TAKE(onion_c->friends);
    TOX_SET(onion_c->friends, onion_c->friends_capacity, new_friends, new_capacity);
    free(old);
    return 0;
}

int onion_addfriend(Onion_Client *onion_c, const Logger *log, const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE])
{
    const int num = onion_friend_num(onion_c, public_key);

    if (num != -1) {
        return num;
    }

    uint32_t index = UINT32_MAX;

    if (onion_c->friends != nullptr) {
        const uint32_t limit = min_u32(onion_c->num_friends, onion_c->friends_capacity);
        for (uint32_t i = 0; i < limit; ++i) {
            if (!onion_c->friends[i].is_valid) {
                index = i;
                break;
            }
        }
    }

    if (index == UINT32_MAX) {
        if (onion_c->num_friends >= (uint32_t)INT32_MAX) {
            return -1;
        }

        if (realloc_onion_friends(onion_c, onion_c->num_friends + 1U) == -1) {
            return -1;
        }

        index = onion_c->num_friends;
        if (onion_c->friends == nullptr || index >= onion_c->friends_capacity) {
            return -1;
        }
        onion_c->friends[index] = empty_onion_friend;
    }

    if (!bs_list_add(&onion_c->friends_lookup, public_key, CRYPTO_PUBLIC_KEY_SIZE, (int)index)) {
        LOGGER_ERROR(log, "Failed to add friend to lookup list (index: %u)", index);
        return -1;
    }

    if (index == onion_c->num_friends) {
        ++onion_c->num_friends;
    }

    if (onion_c->friends == nullptr || index >= onion_c->friends_capacity) {
        return -1;
    }

    onion_c->friends[index].is_valid = true;
    memcpy(onion_c->friends[index].real_public_key, public_key, CRYPTO_PUBLIC_KEY_SIZE);
    crypto_new_keypair(onion_c->rng, onion_c->friends[index].temp_public_key,
                       onion_c->friends[index].temp_secret_key);

    return (int)index;
}

int onion_delfriend(Onion_Client *onion_c, const Logger *log, int friend_num)
{
    if (friend_num < 0 || onion_c->friends == nullptr
            || (uint32_t)friend_num >= onion_c->num_friends
            || (uint32_t)friend_num >= onion_c->friends_capacity) {
        return -1;
    }

    if (!bs_list_remove(&onion_c->friends_lookup, onion_c->friends[friend_num].real_public_key,
                        CRYPTO_PUBLIC_KEY_SIZE, friend_num)) {
        LOGGER_ERROR(log, "Failed to remove friend from lookup list (index: %d)", friend_num);
    }

    onion_friend_wipe(&onion_c->friends[friend_num]);
    uint32_t i = min_u32(onion_c->num_friends, onion_c->friends_capacity);

    for (; i != 0; --i) {
        if (onion_c->friends[i - 1U].is_valid) {
            break;
        }
    }

    onion_c->num_friends = i;
    return friend_num;
}

int onion_set_tcp_relay_number(Onion_Client *onion_c, int friend_num, int32_t number)
{
    if (friend_num < 0 || onion_c->friends == nullptr
            || (uint32_t)friend_num >= onion_c->num_friends
            || (uint32_t)friend_num >= onion_c->friends_capacity) {
        return -1;
    }

    onion_c->friends[friend_num].has_tcp_relay_handler = true;
    onion_c->friends[friend_num].tcp_relay_node_callback_number = number;
    return 0;
}

int onion_set_dht_pk_number(Onion_Client *onion_c, int friend_num, int32_t number)
{
    if (friend_num < 0 || onion_c->friends == nullptr
            || (uint32_t)friend_num >= onion_c->num_friends
            || (uint32_t)friend_num >= onion_c->friends_capacity) {
        return -1;
    }

    onion_c->friends[friend_num].has_dht_pk_handler = true;
    onion_c->friends[friend_num].dht_pk_callback_number = number;
    return 0;
}

int onion_set_friend_dht_pubkey(Onion_Client *onion_c, int friend_num,
                                const uint8_t dht_key[CRYPTO_PUBLIC_KEY_SIZE])
{
    if (friend_num < 0 || onion_c->friends == nullptr
            || (uint32_t)friend_num >= onion_c->num_friends
            || (uint32_t)friend_num >= onion_c->friends_capacity) {
        return -1;
    }

    if (!onion_c->friends[friend_num].is_valid) {
        return -1;
    }

    if (onion_c->friends[friend_num].know_dht_public_key) {
        if (pk_equal(dht_key, onion_c->friends[friend_num].dht_public_key)) {
            return -1;
        }
    }

    onion_c->friends[friend_num].know_dht_public_key = true;
    memcpy(onion_c->friends[friend_num].dht_public_key, dht_key, CRYPTO_PUBLIC_KEY_SIZE);

    return 0;
}

unsigned int onion_getfriend_dht_pubkey(const Onion_Client *onion_c, int friend_num,
                                        uint8_t dht_key[CRYPTO_PUBLIC_KEY_SIZE])
{
    if (friend_num < 0 || onion_c->friends == nullptr
            || (uint32_t)friend_num >= onion_c->num_friends
            || (uint32_t)friend_num >= onion_c->friends_capacity) {
        return 0;
    }

    if (!onion_c->friends[friend_num].is_valid || !onion_c->friends[friend_num].know_dht_public_key) {
        return 0;
    }

    memcpy(dht_key, onion_c->friends[friend_num].dht_public_key, CRYPTO_PUBLIC_KEY_SIZE);
    return 1;
}

int onion_getfriendip(const Onion_Client *onion_c, const DHT *dht, int friend_num, IP_Port *ip_port)
{
    uint8_t dht_public_key[CRYPTO_PUBLIC_KEY_SIZE] = {0};

    if (onion_getfriend_dht_pubkey(onion_c, friend_num, dht_public_key) == 0) {
        return -1;
    }

    return dht_getfriendip(dht, dht_public_key, ip_port);
}

int onion_set_friend_online(Onion_Client *onion_c, int friend_num, bool is_online)
{
    if (friend_num < 0 || onion_c->friends == nullptr
            || (uint32_t)friend_num >= onion_c->num_friends
            || (uint32_t)friend_num >= onion_c->friends_capacity) {
        return -1;
    }

    onion_c->friends[friend_num].is_online = is_online;

    if (!is_online) {
        onion_c->friends[friend_num].last_noreplay = 0;
        onion_c->friends[friend_num].run_count = 0;
        onion_c->friends[friend_num].dht_pk_onion_interval = 0;
    }

    return 0;
}

static uint16_t remove_duplicate_nodes(Node_format *_Nonnull TOX_COUNTED_BY(num_nodes) nodes, uint16_t num_nodes)
{
    uint16_t num_different = 0;

    for (uint16_t i = 0; i < num_nodes; ++i) {
        bool is_duplicate = false;

        for (uint16_t j = 0; j < num_different; ++j) {
            is_duplicate = is_duplicate || pk_equal(nodes[i].public_key, nodes[j].public_key);
        }

        if (!is_duplicate) {
            nodes[num_different] = nodes[i];
            ++num_different;
        }
    }

    return num_different;
}

static void populate_path_nodes(Onion_Client *_Nonnull onion_c, const DHT *_Nonnull dht)
{
    Node_format nodes[DHT_FAKE_FRIEND_NUMBER * MAX_FRIEND_CLIENTS + DHT_NUM_FAR_NODES] = {0};
    uint16_t num_nodes = randfriends_nodes(dht, nodes, DHT_FAKE_FRIEND_NUMBER * MAX_FRIEND_CLIENTS);
    if (num_nodes <= DHT_FAKE_FRIEND_NUMBER * MAX_FRIEND_CLIENTS) {
        num_nodes += dht_far_nodes(dht, &nodes[num_nodes]);
    }
    num_nodes = remove_duplicate_nodes(nodes, num_nodes);

    if (num_nodes >= 2U * ONION_PATH_LENGTH) {
        for (uint16_t i = 0; i < MAX_PATH_NODES; ++i) {
            onion_c->path_nodes[i] = empty_node_format;
        }

        onion_c->path_nodes_index = 0;
    }

    for (uint16_t i = 0; i < num_nodes; ++i) {
        onion_add_path_node(onion_c, &nodes[i].ip_port, nodes[i].public_key);
    }
}

#define ANNOUNCE_FRIEND_NEW_INTERVAL 3U
#define ANNOUNCE_FRIEND_RUN_COUNT_BEGINNING 5U
#define ANNOUNCE_POPULATE_TIMEOUT (60U * 10U)
#define ANNOUNCE_FRIEND_MAX_INTERVAL (60U * 60U)
#define MAX_RUN_COUNT_EXPONENT 12U

static void do_friend_dht_pk(Onion_Client *_Nonnull onion_c, const Logger *_Nonnull log,
                             const Mono_Time *_Nonnull mono_time, const DHT *_Nonnull dht,
                             Net_Crypto *_Nonnull c, Networking_Core *_Nonnull net,
                             uint32_t friendnum)
{
    if (onion_c->friends == nullptr || friendnum >= onion_c->num_friends || friendnum >= onion_c->friends_capacity) {
        return;
    }

    if (!onion_c->friends[friendnum].is_valid || onion_c->friends[friendnum].is_online) {
        return;
    }

    const uint64_t tm = mono_time_get(mono_time);

    if (mono_time_is_timeout(mono_time, onion_c->friends[friendnum].last_dht_pk_onion_sent,
                             onion_c->friends[friendnum].dht_pk_onion_interval)
            && send_dhtpk_announce(onion_c, log, mono_time, dht, c, net, friendnum, 0) >= 1) {
        onion_c->friends[friendnum].last_dht_pk_onion_sent = tm;
        onion_c->friends[friendnum].dht_pk_onion_interval = min_u32(
                max_u32(ONION_DHTPK_MIN_SEND_INTERVAL, onion_c->friends[friendnum].dht_pk_onion_interval * 2U),
                ONION_DHTPK_SEND_INTERVAL);
    }

    if (mono_time_is_timeout(mono_time, onion_c->friends[friendnum].last_dht_pk_dht_sent, DHT_DHTPK_SEND_INTERVAL)
            && send_dhtpk_announce(onion_c, log, mono_time, dht, c, net, friendnum, 1) >= 1) {
        onion_c->friends[friendnum].last_dht_pk_dht_sent = tm;
    }
}

static void do_friend(Onion_Client *_Nonnull onion_c, const Logger *_Nonnull log,
                      const Mono_Time *_Nonnull mono_time, const DHT *_Nonnull dht,
                      Net_Crypto *_Nonnull c, Networking_Core *_Nonnull net,
                      uint32_t friendnum)
{
    if (onion_c->friends == nullptr || friendnum >= onion_c->num_friends || friendnum >= onion_c->friends_capacity) {
        return;
    }

    if (!onion_c->friends[friendnum].is_valid || onion_c->friends[friendnum].is_online) {
        return;
    }

    uint32_t interval = ANNOUNCE_FRIEND_NEW_INTERVAL;
    const uint64_t tm = mono_time_get(mono_time);
    const bool friend_is_new = onion_c->friends[friendnum].run_count <= ANNOUNCE_FRIEND_RUN_COUNT_BEGINNING;

    if (!friend_is_new) {
        const uint32_t shift = min_u32(MAX_RUN_COUNT_EXPONENT, onion_c->friends[friendnum].run_count - 2U);
        const uint32_t cnt = UINT32_C(1) << shift;
        interval = min_u32(cnt, ANNOUNCE_FRIEND_MAX_INTERVAL);
    }

    uint16_t count = 0;
    const bool announce_now = onion_c->friends[friendnum].gc_data_is_new;
    onion_c->friends[friendnum].gc_data_is_new = false;

    for (uint32_t i = 0; i < MAX_ONION_CLIENTS; ++i) {
        if (onion_node_timed_out(&onion_c->friends[friendnum].clients_list[i], mono_time)) {
            continue;
        }

        ++count;

        if (onion_c->friends[friendnum].clients_list[i].last_pinged == 0) {
            onion_c->friends[friendnum].clients_list[i].last_pinged = tm;
            continue;
        }

        if (onion_c->friends[friendnum].clients_list[i].pings_since_last_response >= ONION_NODE_MAX_PINGS) {
            continue;
        }

        if (!announce_now
                && !mono_time_is_timeout(mono_time, onion_c->friends[friendnum].time_last_pinged,
                                         interval / (MAX_ONION_CLIENTS / 2U))) {
            continue;
        }

        if (!announce_now
                && !mono_time_is_timeout(mono_time, onion_c->friends[friendnum].clients_list[i].last_pinged, interval)) {
            continue;
        }

        const Onion_Node node_copy = onion_c->friends[friendnum].clients_list[i];

        if (client_send_announce_request(onion_c, log, mono_time, dht, c, net, friendnum + 1U,
                                         &node_copy.ip_port, node_copy.public_key, nullptr, UINT32_MAX) == 0) {
            onion_c->friends[friendnum].clients_list[i].last_pinged = tm;
            onion_c->friends[friendnum].time_last_pinged = tm;
            ++onion_c->friends[friendnum].clients_list[i].pings_since_last_response;
            ++onion_c->friends[friendnum].pings;

            if (onion_c->friends[friendnum].pings % (MAX_ONION_CLIENTS / 2U) == 0) {
                ++onion_c->friends[friendnum].run_count;
            }
        }
    }

    if (count == MAX_ONION_CLIENTS) {
        if (!friend_is_new) {
            onion_c->friends[friendnum].last_populated = tm;
        }

        return;
    }

    if (count <= MAX_ONION_CLIENTS / 2U
            || mono_time_is_timeout(mono_time, onion_c->friends[friendnum].last_populated, ANNOUNCE_POPULATE_TIMEOUT)) {
        const uint16_t num_nodes = min_u16(onion_c->path_nodes_index, MAX_PATH_NODES);
        const uint16_t n = min_u16(num_nodes, MAX_PATH_NODES / 4U);

        if (n == 0) {
            return;
        }

        onion_c->friends[friendnum].last_populated = tm;

        for (uint16_t i = 0; i < n; ++i) {
            const uint32_t num = random_range_u32(onion_c->rng, num_nodes);
            const Node_format target = onion_c->path_nodes[num];
            client_send_announce_request(onion_c, log, mono_time, dht, c, net, friendnum + 1U,
                                         &target.ip_port, target.public_key, nullptr, UINT32_MAX);
        }
    }
}

#define ANNOUNCE_INTERVAL_NOT_ANNOUNCED 3U
#define ANNOUNCE_INTERVAL_ANNOUNCED ONION_NODE_PING_INTERVAL
#define TIME_TO_STABLE (ONION_NODE_PING_INTERVAL * 6U)
#define ANNOUNCE_INTERVAL_STABLE (ONION_NODE_PING_INTERVAL * 8U)

static bool key_list_contains(const uint8_t keys[_Nonnull MAX_ONION_CLIENTS_ANNOUNCE / 2U][CRYPTO_PUBLIC_KEY_SIZE],
                              uint32_t keys_size,
                              const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    for (uint32_t i = 0; i < keys_size && i < MAX_ONION_CLIENTS_ANNOUNCE / 2U; ++i) {
        if (pk_equal(keys[i], public_key)) {
            return true;
        }
    }

    return false;
}

static bool path_exists(const Mono_Time *_Nonnull mono_time, const Onion_Client_Paths *_Nonnull onion_paths,
                        uint32_t path_num)
{
    if (path_timed_out(mono_time, onion_paths, path_num)) {
        return false;
    }

    return onion_paths->paths[path_num % NUMBER_ONION_PATHS].path_num == path_num;
}

static bool path_is_stable(const Mono_Time *_Nonnull mono_time, const Onion_Client_Paths *_Nonnull paths,
                           uint32_t pathnum, const Onion_Node *_Nonnull node)
{
    pathnum = pathnum % NUMBER_ONION_PATHS;
    return mono_time_is_timeout(mono_time, node->added_time, TIME_TO_STABLE)
           && !(node->pings_since_last_response > 0
                && mono_time_is_timeout(mono_time, node->last_pinged, ONION_NODE_TIMEOUT))
           && mono_time_is_timeout(mono_time, paths->path_creation_time[pathnum], TIME_TO_STABLE)
           && !(paths->last_path_used_times[pathnum] > 0
                && mono_time_is_timeout(mono_time, paths->last_path_used[pathnum], ONION_PATH_TIMEOUT));
}

static void do_announce(Onion_Client *_Nonnull onion_c, const Logger *_Nonnull log,
                        const Mono_Time *_Nonnull mono_time, const DHT *_Nonnull dht,
                        Net_Crypto *_Nonnull c, Networking_Core *_Nonnull net)
{
    unsigned int count = 0;

    for (uint32_t i = 0; i < MAX_ONION_CLIENTS_ANNOUNCE; ++i) {
        if (onion_node_timed_out(&onion_c->clients_announce_list[i], mono_time)) {
            continue;
        }

        ++count;

        if (onion_c->clients_announce_list[i].last_pinged == 0) {
            onion_c->clients_announce_list[i].last_pinged = 1;
            continue;
        }

        if (onion_c->clients_announce_list[i].pings_since_last_response >= ONION_NODE_MAX_PINGS) {
            continue;
        }

        unsigned int interval = ANNOUNCE_INTERVAL_NOT_ANNOUNCED;

        if (onion_c->clients_announce_list[i].is_stored != 0
                && path_exists(mono_time, &onion_c->onion_paths_self, onion_c->clients_announce_list[i].path_used)) {
            interval = ANNOUNCE_INTERVAL_ANNOUNCED;

            const uint32_t pathnum = onion_c->clients_announce_list[i].path_used % NUMBER_ONION_PATHS;

            if (path_is_stable(mono_time, &onion_c->onion_paths_self, pathnum, &onion_c->clients_announce_list[i])) {
                interval = ANNOUNCE_INTERVAL_STABLE;
            }
        }

        if (mono_time_is_timeout(mono_time, onion_c->clients_announce_list[i].last_pinged, interval)
                || mono_time_is_timeout(mono_time, onion_c->last_announce, ONION_NODE_PING_INTERVAL)) {
            uint32_t path_to_use = onion_c->clients_announce_list[i].path_used;

            if (onion_c->clients_announce_list[i].pings_since_last_response == ONION_NODE_MAX_PINGS - 1U
                    && mono_time_is_timeout(mono_time, onion_c->clients_announce_list[i].added_time, TIME_TO_STABLE)) {
                path_to_use = UINT32_MAX;
            }

            const Onion_Node node_copy = onion_c->clients_announce_list[i];

            if (client_send_announce_request(onion_c, log, mono_time, dht, c, net, 0,
                                             &node_copy.ip_port, node_copy.public_key,
                                             node_copy.ping_id, path_to_use) == 0) {
                onion_c->clients_announce_list[i].last_pinged = mono_time_get(mono_time);
                ++onion_c->clients_announce_list[i].pings_since_last_response;
                onion_c->last_announce = mono_time_get(mono_time);
            }
        }
    }

    if (count == MAX_ONION_CLIENTS_ANNOUNCE) {
        onion_c->last_populated = mono_time_get(mono_time);
        return;
    }

    if (count <= MAX_ONION_CLIENTS_ANNOUNCE / 2U
            || mono_time_is_timeout(mono_time, onion_c->last_populated, ANNOUNCE_POPULATE_TIMEOUT)) {
        onion_c->last_populated = mono_time_get(mono_time);

        uint16_t num_nodes = 0;
        bool is_bs = false;
        (void)choose_path_nodes(onion_c, mono_time, 1, &num_nodes, &is_bs);

        if (num_nodes == 0) {
            return;
        }

        uint8_t targets[MAX_ONION_CLIENTS_ANNOUNCE / 2U][CRYPTO_PUBLIC_KEY_SIZE] = {0};
        uint32_t targets_count = 0;

        for (uint32_t i = 0; i < MAX_ONION_CLIENTS_ANNOUNCE / 2U; ++i) {
            const uint32_t num = random_range_u32(onion_c->rng, num_nodes);
            const Node_format target = is_bs ? onion_c->path_nodes_bs[num] : onion_c->path_nodes[num];

            if (!key_list_contains(targets, targets_count, target.public_key)) {
                client_send_announce_request(onion_c, log, mono_time, dht, c, net, 0,
                                             &target.ip_port, target.public_key, nullptr, UINT32_MAX);

                memcpy(targets[targets_count], target.public_key, CRYPTO_PUBLIC_KEY_SIZE);
                ++targets_count;
            } else {
                char ip_str[IP_NTOA_LEN] = {0};
                net_ip_ntoa(&target.ip_port.ip, ip_str, nullptr);
                const uint16_t port = net_ntohs(target.ip_port.port);
                LOGGER_TRACE(log, "not sending repeated announce request to %s:%u", ip_str, (unsigned int)port);
            }
        }
    }
}

static bool onion_isconnected(Onion_Client *_Nonnull onion_c, const Logger *_Nonnull log,
                              const Mono_Time *_Nonnull mono_time)
{
    unsigned int live = 0;
    unsigned int announced = 0;

    if (mono_time_is_timeout(mono_time, onion_c->last_packet_recv, ONION_OFFLINE_TIMEOUT)) {
        LOGGER_TRACE(log, "onion is NOT connected: last packet received at %llu (timeout=%u)",
                     (unsigned long long)onion_c->last_packet_recv, (unsigned int)ONION_OFFLINE_TIMEOUT);
        onion_c->last_populated = 0;
        return false;
    }

    if (onion_c->path_nodes_index == 0) {
        LOGGER_TRACE(log, "onion is NOT connected: no path nodes available");
        onion_c->last_populated = 0;
        return false;
    }

    for (uint32_t i = 0; i < MAX_ONION_CLIENTS_ANNOUNCE; ++i) {
        if (!onion_node_timed_out(&onion_c->clients_announce_list[i], mono_time)) {
            ++live;

            if (onion_c->clients_announce_list[i].is_stored != 0) {
                ++announced;
            }
        }
    }

    unsigned int pnodes = onion_c->path_nodes_index;

    if (pnodes > MAX_ONION_CLIENTS_ANNOUNCE) {
        pnodes = MAX_ONION_CLIENTS_ANNOUNCE;
    }

    if (live != 0 && announced != 0) {
        if ((live / 2U) <= announced && (pnodes / 2U) <= live) {
            LOGGER_TRACE(log, "onion is connected: %u live nodes, %u announced, %d path nodes",
                         live, announced, (int)pnodes);
            return true;
        }
    }

    onion_c->last_populated = 0;

    LOGGER_TRACE(log, "onion is NOT connected: %u live nodes, %u announced, %d path nodes",
                 live, announced, (int)pnodes);
    return false;
}

static void reset_friend_run_counts(Onion_Client *_Nonnull onion_c)
{
    if (onion_c->friends == nullptr) {
        return;
    }

    const uint32_t limit = min_u32(onion_c->num_friends, onion_c->friends_capacity);
    for (uint32_t i = 0; i < limit; ++i) {
        if (onion_c->friends[i].is_valid) {
            onion_c->friends[i].run_count = 0;
        }
    }
}

#define ONION_CONNECTION_SECONDS 3U
#define ONION_CONNECTED_TIMEOUT 10U

Onion_Connection_Status onion_connection_status(const Onion_Client *onion_c)
{
    if (onion_c->onion_connected >= ONION_CONNECTION_SECONDS) {
        if (onion_c->udp_connected) {
            return ONION_CONNECTION_STATUS_UDP;
        }

        return ONION_CONNECTION_STATUS_TCP;
    }

    return ONION_CONNECTION_STATUS_NONE;
}

static void do_friend_searches(Onion_Client *_Nonnull onion_c, const Logger *_Nonnull log,
                               const Mono_Time *_Nonnull mono_time, const DHT *_Nonnull dht,
                               Net_Crypto *_Nonnull c, Networking_Core *_Nonnull net)
{
    const uint64_t now = mono_time_get_ms(mono_time);

    onion_c->friends_left = min_u32(onion_c->friends_left, onion_c->num_friends);

    while (onion_c->friends_left > 0 && onion_c->next_request_time <= now) {
        do_friend(onion_c, log, mono_time, dht, c, net, onion_c->num_friends - onion_c->friends_left);
        --onion_c->friends_left;
    }

    onion_c->next_request_time = max_u64(onion_c->next_request_time, now);
}

void do_onion_client(Onion_Client *onion_c, const Logger *log, const Mono_Time *mono_time,
                     const DHT *dht, Net_Crypto *c, Networking_Core *net)
{
    if (onion_c->last_run == mono_time_get(mono_time)) {
        do_friend_searches(onion_c, log, mono_time, dht, c, net);
        return;
    }

    const bool only_lan = onion_only_lan(log, dht, c);

    if (onion_c->only_lan && !only_lan) {
        remove_lan_path_nodes(onion_c);
    }

    onion_c->only_lan = only_lan;

    if (mono_time_is_timeout(mono_time, onion_c->first_run, ONION_CONNECTION_SECONDS)) {
        populate_path_nodes(onion_c, dht);
        do_announce(onion_c, log, mono_time, dht, c, net);
    }

    if (onion_isconnected(onion_c, log, mono_time)) {
        if (mono_time_is_timeout(mono_time, onion_c->last_time_connected, ONION_CONNECTED_TIMEOUT)) {
            reset_friend_run_counts(onion_c);
        }

        onion_c->last_time_connected = mono_time_get(mono_time);

        if (onion_c->onion_connected < ONION_CONNECTION_SECONDS * 2U) {
            ++onion_c->onion_connected;
        }
    } else {
        if (onion_c->onion_connected != 0) {
            --onion_c->onion_connected;
        }
    }

    onion_c->udp_connected = onion_uses_udp(onion_c, dht);

    if (mono_time_is_timeout(mono_time, onion_c->first_run, ONION_CONNECTION_SECONDS * 2U)) {
        TCP_Connections *tcp_c = nc_get_tcp_c(c);
        if (tcp_c != nullptr) {
            set_tcp_onion_status(tcp_c, !dht_non_lan_connected(dht));
        }
    }

    if (onion_paths_work(onion_c, mono_time)) {
        for (uint32_t i = 0; i < onion_c->num_friends; ++i) {
            do_friend_dht_pk(onion_c, log, mono_time, dht, c, net, i);
        }

        if (onion_c->friends_left == 0) {
            onion_c->friends_left = onion_c->num_friends;
        }
    }

    do_friend_searches(onion_c, log, mono_time, dht, c, net);

    if (onion_c->last_run == 0) {
        onion_c->first_run = mono_time_get(mono_time);
    }

    const TCP_Connections *tcp_c_const = nc_get_tcp_c_const(c);
    const uint32_t connected_relays = tcp_c_const != nullptr ? tcp_connected_relays_count(tcp_c_const) : 0;
    if (!dht_isconnected(dht) && connected_relays == 0) {
        onion_c->last_time_alone = mono_time_get(mono_time);
    }

    onion_c->last_run = mono_time_get(mono_time);
}

Onion_Client *TOX_OWNED _Nullable new_onion_client(
    const Memory *TOX_STATIC mem, const Random *TOX_STATIC rng)
{
    Onion_Client *onion_c = (Onion_Client *)calloc(1, sizeof(Onion_Client));

    if (onion_c == nullptr) {
        return nullptr;
    }

    onion_c->announce_ping_array = ping_array_new(mem, ANNOUNCE_ARRAY_SIZE, ANNOUNCE_TIMEOUT);

    if (onion_c->announce_ping_array == nullptr) {
        kill_onion_client(onion_c);
        return nullptr;
    }

    onion_c->rng = rng;
    onion_c->mem = mem;
    bs_list_init(&onion_c->friends_lookup, mem, CRYPTO_PUBLIC_KEY_SIZE, 0, pk_bs_cmp);

    new_symmetric_key(rng, onion_c->secret_symmetric_key);
    crypto_new_keypair(rng, onion_c->temp_public_key, onion_c->temp_secret_key);

    return onion_c;
}

void kill_onion_client(Onion_Client *TOX_OWNED _Nullable onion_c)
{
    if (onion_c == nullptr) {
        return;
    }

    crypto_memzero(onion_c->secret_symmetric_key, sizeof(onion_c->secret_symmetric_key));
    crypto_memzero(onion_c->temp_secret_key, sizeof(onion_c->temp_secret_key));

    const uint32_t cap = onion_c->friends_capacity;
    Onion_Friend *friends = TOX_TAKE(onion_c->friends);
    TOX_SET(onion_c->friends, onion_c->friends_capacity, nullptr, 0);
    if (friends != nullptr) {
        for (uint32_t i = 0; i < cap; ++i) {
            onion_friend_wipe(&friends[i]);
        }
        free(friends);
    }

    ping_array_kill(TOX_TAKE(onion_c->announce_ping_array));
    bs_list_free(&onion_c->friends_lookup);

    Onion_Client_Event *evs = TOX_TAKE(onion_c->events);
    TOX_SET(onion_c->events, onion_c->events_cap, nullptr, 0);
    free(evs);

    free(onion_c);
}

uint64_t onion_testonly_get_last_packet_recv(const Onion_Client *onion_c)
{
    return onion_c->last_packet_recv;
}

void onion_testonly_get_temp_public_key(const Onion_Client *onion_c,
                                        uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE])
{
    memcpy(public_key, onion_c->temp_public_key, CRYPTO_PUBLIC_KEY_SIZE);
}

void onion_testonly_get_secret_symmetric_key(const Onion_Client *onion_c,
        uint8_t secret_key[CRYPTO_SYMMETRIC_KEY_SIZE])
{
    memcpy(secret_key, onion_c->secret_symmetric_key, CRYPTO_SYMMETRIC_KEY_SIZE);
}

/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2014 Tox project.
 */

/**
 * Connection to friends.
 */
#include "friend_connection.h"

#include <stdlib.h>
#include <string.h>

#include "DHT.h"
#include "LAN_discovery.h"
#include "TCP_connection.h"
#include "attributes.h"
#include "ccompat.h"
#include "crypto_core.h"
#include "logger.h"
#include "mem.h"
#include "mono_time.h"
#include "net_crypto.h"
#include "network.h"
#include "onion.h"
#include "onion_announce.h"
#include "onion_client.h"
#include "util.h"

#define PORTS_PER_DISCOVERY 10U

typedef struct Friend_Conn_Callback_Slot {
    bool active;
    int callback_id;
} Friend_Conn_Callback_Slot;

struct Friend_Conn {
    uint8_t status;

    uint8_t real_public_key[CRYPTO_PUBLIC_KEY_SIZE];
    uint8_t dht_temp_pk[CRYPTO_PUBLIC_KEY_SIZE];
    uint32_t dht_lock_token;
    IP_Port dht_ip_port;
    uint64_t dht_pk_lastrecv;
    uint64_t dht_ip_port_lastrecv;

    int onion_friendnum;
    int crypt_connection_id;

    uint64_t ping_lastsent;
    uint64_t share_relays_lastsent;

    Friend_Conn_Callback_Slot callbacks[MAX_FRIEND_CONNECTION_CALLBACKS];

    uint16_t lock_count;

    Friend_TCP_Relays tcp_relays;
    uint32_t tcp_relay_share_index;

    bool hosting_tcp_relay;
};

static const Friend_Conn empty_friend_conn = {0};

struct Friend_Connections {
    Broadcast_Info *TOX_OWNED _Nullable broadcast;

    Friend_Conn *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(conns_cap) conns;
    uint32_t num_conns;
    uint32_t conns_cap;

    uint64_t last_run;
    uint64_t last_lan_discovery;
    uint16_t next_lan_port;
    bool local_discovery_enabled;

    Friend_Conn_Event *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(events_cap) events;
    uint32_t events_cap;
    uint32_t events_head;
    uint32_t events_count;
};

static bool fc_push_event(Friend_Connections *_Nonnull fr_c, const Friend_Conn_Event *_Nonnull ev)
{
    if (fr_c->events_count == fr_c->events_cap) {
        const uint32_t new_cap = fr_c->events_cap == 0 ? 16U : fr_c->events_cap * 2U;
        if (new_cap < fr_c->events_cap) {
            return false;
        }
        Friend_Conn_Event *new_buf = (Friend_Conn_Event *)calloc(new_cap, sizeof(Friend_Conn_Event));
        if (new_buf == nullptr) {
            return false;
        }
        if (fr_c->events != nullptr && fr_c->events_cap > 0) {
            for (uint32_t i = 0; i < fr_c->events_count; ++i) {
                new_buf[i] = fr_c->events[(fr_c->events_head + i) % fr_c->events_cap];
            }
        }
        Friend_Conn_Event *old = TOX_TAKE(fr_c->events);
        TOX_SET(fr_c->events, fr_c->events_cap, new_buf, new_cap);
        free(old);
        fr_c->events_head = 0;
    }

    if (fr_c->events == nullptr || fr_c->events_cap == 0) {
        return false;
    }

    const uint32_t tail = (fr_c->events_head + fr_c->events_count) % fr_c->events_cap;
    fr_c->events[tail] = *ev;
    ++fr_c->events_count;
    return true;
}

bool friend_connections_poll_event(Friend_Connections *fr_c, Friend_Conn_Event *out_event)
{
    if (fr_c->events_count == 0 || fr_c->events == nullptr || fr_c->events_cap == 0) {
        out_event->type = FRIEND_CONN_EVENT_NONE;
        return false;
    }

    const uint32_t idx = fr_c->events_head % fr_c->events_cap;
    *out_event = fr_c->events[idx];
    fr_c->events_head = (idx + 1U) % fr_c->events_cap;
    --fr_c->events_count;
    return true;
}

int friend_conn_get_onion_friendnum(const Friend_Conn *fc)
{
    return fc->onion_friendnum;
}

const IP_Port *friend_conn_get_dht_ip_port(const Friend_Conn *fc)
{
    return &fc->dht_ip_port;
}

static bool friendconn_id_valid(const Friend_Connections *_Nonnull fr_c, int friendcon_id)
{
    return friendcon_id >= 0 && (uint32_t)friendcon_id < fr_c->num_conns &&
           (uint32_t)friendcon_id < fr_c->conns_cap &&
           fr_c->conns != nullptr &&
           fr_c->conns[friendcon_id].status != FRIENDCONN_STATUS_NONE;
}

static Friend_Conn *_Nullable get_conn_mut(Friend_Connections *_Nonnull fr_c, int friendcon_id)
{
    if (!friendconn_id_valid(fr_c, friendcon_id) || fr_c->conns == nullptr) {
        return nullptr;
    }

    return &fr_c->conns[friendcon_id];
}

const Friend_Conn *get_conn_const(const Friend_Connections *fr_c, int friendcon_id)
{
    if (!friendconn_id_valid(fr_c, friendcon_id) || fr_c->conns == nullptr) {
        return nullptr;
    }

    return &fr_c->conns[friendcon_id];
}

static bool realloc_friendconns(Friend_Connections *_Nonnull fr_c, uint32_t num)
{
    if (num == 0) {
        Friend_Conn *old = TOX_TAKE(fr_c->conns);
        TOX_SET(fr_c->conns, fr_c->conns_cap, nullptr, 0);
        fr_c->num_conns = 0;
        free(old);
        return true;
    }

    Friend_Conn *new_conns = (Friend_Conn *)calloc(num, sizeof(Friend_Conn));

    if (new_conns == nullptr) {
        return false;
    }

    if (fr_c->conns != nullptr) {
        const uint32_t copy_n = min_u32(min_u32(fr_c->num_conns, fr_c->conns_cap), num);
        for (uint32_t i = 0; i < copy_n; ++i) {
            new_conns[i] = fr_c->conns[i];
        }
    }

    Friend_Conn *old = TOX_TAKE(fr_c->conns);
    TOX_SET(fr_c->conns, fr_c->conns_cap, new_conns, num);
    free(old);
    return true;
}

static int create_friend_conn(Friend_Connections *_Nonnull fr_c)
{
    if (fr_c->conns != nullptr) {
        const uint32_t limit = min_u32(fr_c->num_conns, fr_c->conns_cap);
        for (uint32_t i = 0; i < limit; ++i) {
            if (fr_c->conns[i].status == FRIENDCONN_STATUS_NONE) {
                return (int)i;
            }
        }
    }

    if (fr_c->num_conns >= (uint32_t)INT32_MAX) {
        return -1;
    }

    if (!realloc_friendconns(fr_c, fr_c->num_conns + 1U)) {
        return -1;
    }

    if (fr_c->conns == nullptr || fr_c->num_conns >= fr_c->conns_cap) {
        return -1;
    }

    const int id = (int)fr_c->num_conns;
    ++fr_c->num_conns;
    fr_c->conns[id] = empty_friend_conn;

    return id;
}

static int wipe_friend_conn(Friend_Connections *_Nonnull fr_c, int friendcon_id)
{
    if (!friendconn_id_valid(fr_c, friendcon_id) || fr_c->conns == nullptr) {
        return -1;
    }

    fr_c->conns[friendcon_id] = empty_friend_conn;

    uint32_t i = min_u32(fr_c->num_conns, fr_c->conns_cap);

    for (; i != 0; --i) {
        if (fr_c->conns[i - 1U].status != FRIENDCONN_STATUS_NONE) {
            break;
        }
    }

    if (fr_c->num_conns != i) {
        fr_c->num_conns = i;
        realloc_friendconns(fr_c, fr_c->num_conns);
    }

    return 0;
}

int getfriend_conn_id_pk(const Friend_Connections *fr_c, const uint8_t real_pk[CRYPTO_PUBLIC_KEY_SIZE])
{
    for (uint32_t i = 0; i < fr_c->num_conns; ++i) {
        const Friend_Conn *friend_con = get_conn_const(fr_c, (int)i);

        if (friend_con != nullptr) {
            if (pk_equal(friend_con->real_public_key, real_pk)) {
                return (int)i;
            }
        }
    }

    return -1;
}

void friend_tcp_relays_add(Friend_TCP_Relays *relays, const IP_Port *ip_port,
                           const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE])
{
    for (uint32_t i = 0; i < FRIEND_MAX_STORED_TCP_RELAYS; ++i) {
        if (relays->relays[i].ip_port.ip.type != IP_TYPE_UNSPEC
                && pk_equal(relays->relays[i].public_key, public_key)) {
            relays->relays[i] = empty_node_format;
        }
    }

    const uint32_t idx = relays->next % FRIEND_MAX_STORED_TCP_RELAYS;
    relays->relays[idx].ip_port = *ip_port;
    relays->relays[idx].transport = TRANSPORT_TCP;
    memcpy(relays->relays[idx].public_key, public_key, CRYPTO_PUBLIC_KEY_SIZE);
    relays->next = (uint16_t)((idx + 1U) % FRIEND_MAX_STORED_TCP_RELAYS);
}

const Node_format *friend_tcp_relays_get(const Friend_TCP_Relays *relays, uint32_t age)
{
    if (age >= FRIEND_MAX_STORED_TCP_RELAYS) {
        return nullptr;
    }

    const uint32_t idx = (relays->next + FRIEND_MAX_STORED_TCP_RELAYS - 1U - age) % FRIEND_MAX_STORED_TCP_RELAYS;
    const Node_format *relay = &relays->relays[idx];

    if (relay->ip_port.ip.type == IP_TYPE_UNSPEC) {
        return nullptr;
    }

    return relay;
}

int friend_connections_handle_tcp_relay(Friend_Connections *fr_c, const Logger *log,
                                        const Mono_Time *mono_time, Ev *ev,
                                        Net_Crypto *net_crypto, int32_t number,
                                        const IP_Port *ip_port,
                                        const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE])
{
    IP_Port ipp_copy = *ip_port;
    Friend_Conn *const friend_con = get_conn_mut(fr_c, number);

    if (friend_con == nullptr) {
        return -1;
    }

    if (ip_is_local(&ipp_copy.ip) && pk_equal(friend_con->dht_temp_pk, public_key)) {
        if (friend_con->dht_ip_port.ip.type != IP_TYPE_UNSPEC) {
            ipp_copy.ip = friend_con->dht_ip_port.ip;
        } else {
            friend_con->hosting_tcp_relay = false;
        }
    }

    friend_tcp_relays_add(&friend_con->tcp_relays, &ipp_copy, public_key);

    return add_tcp_relay_peer(net_crypto, log, mono_time, ev, friend_con->crypt_connection_id, &ipp_copy, public_key);
}

static void connect_to_saved_tcp_relays(Friend_Connections *_Nonnull fr_c, const Logger *_Nonnull log,
                                        const Mono_Time *_Nonnull mono_time, Ev *_Nonnull ev,
                                        Net_Crypto *_Nonnull net_crypto, int friendcon_id, unsigned int number)
{
    const Friend_Conn *const friend_con = get_conn_const(fr_c, friendcon_id);

    if (friend_con == nullptr) {
        return;
    }

    for (uint32_t i = 0; (i < FRIEND_MAX_STORED_TCP_RELAYS) && (number != 0); ++i) {
        const Node_format *relay = friend_tcp_relays_get(&friend_con->tcp_relays, i);

        if (relay != nullptr) {
            if (add_tcp_relay_peer(net_crypto, log, mono_time, ev, friend_con->crypt_connection_id,
                                   &relay->ip_port, relay->public_key) == 0) {
                --number;
            }
        }
    }
}

static unsigned int send_relays(Friend_Connections *_Nonnull fr_c, const Logger *_Nonnull log,
                                const Mono_Time *_Nonnull mono_time, Ev *_Nonnull ev,
                                Net_Crypto *_Nonnull net_crypto, Networking_Core *_Nonnull net,
                                int friendcon_id)
{
    Friend_Conn *friend_con = get_conn_mut(fr_c, friendcon_id);

    if (friend_con == nullptr) {
        return 0;
    }

    Node_format nodes[MAX_SHARED_RELAYS] = {0};
    uint8_t data[1024] = {0};

    const uint32_t share_idx = friend_con->tcp_relay_share_index;
    const int crypt_id = friend_con->crypt_connection_id;
    friend_con->tcp_relay_share_index += MAX_SHARED_RELAYS;

    const uint32_t n = copy_connected_tcp_relays_index(net_crypto, log, nodes, MAX_SHARED_RELAYS, share_idx);

    for (uint32_t i = 0; i < n && i < MAX_SHARED_RELAYS; ++i) {
        friend_connections_handle_tcp_relay(fr_c, log, mono_time, ev, net_crypto, friendcon_id,
                                            &nodes[i].ip_port, nodes[i].public_key);
    }

    int length = pack_nodes(log, data + 1, (uint16_t)(sizeof(data) - 1U), nodes, (uint16_t)n);

    if (length <= 0 || (uint32_t)length >= sizeof(data)) {
        return 0;
    }

    data[0] = PACKET_ID_SHARE_RELAYS;
    ++length;

    if (write_cryptpacket(net_crypto, log, mono_time, net, crypt_id, data, (uint16_t)length, false) != -1) {
        friend_con = get_conn_mut(fr_c, friendcon_id);
        if (friend_con != nullptr) {
            friend_con->share_relays_lastsent = mono_time_get(mono_time);
        }
        return 1;
    }

    return 0;
}

void friend_connections_handle_dht_ip(Friend_Connections *fr_c, const Logger *log,
                                      const Mono_Time *mono_time, Ev *ev,
                                      Net_Crypto *net_crypto, int32_t number,
                                      const IP_Port *ip_port)
{
    Friend_Conn *const friend_con = get_conn_mut(fr_c, number);

    if (friend_con == nullptr) {
        return;
    }

    set_direct_ip_port(net_crypto, mono_time, friend_con->crypt_connection_id, ip_port, true);
    friend_con->dht_ip_port = *ip_port;
    friend_con->dht_ip_port_lastrecv = mono_time_get(mono_time);

    if (friend_con->hosting_tcp_relay) {
        uint8_t pk_copy[CRYPTO_PUBLIC_KEY_SIZE] = {0};
        memcpy(pk_copy, friend_con->dht_temp_pk, CRYPTO_PUBLIC_KEY_SIZE);
        friend_con->hosting_tcp_relay = false;
        friend_connections_handle_tcp_relay(fr_c, log, mono_time, ev, net_crypto, number, ip_port, pk_copy);
    }
}

static void change_dht_pk(Friend_Connections *_Nonnull fr_c, const Logger *_Nonnull log,
                          const Mono_Time *_Nonnull mono_time, DHT *_Nonnull dht,
                          int friendcon_id, const uint8_t dht_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    Friend_Conn *const friend_con = get_conn_mut(fr_c, friendcon_id);

    if (friend_con == nullptr) {
        return;
    }

    friend_con->dht_pk_lastrecv = mono_time_get(mono_time);

    if (friend_con->dht_lock_token > 0) {
        if (dht_delfriend(dht, friend_con->dht_temp_pk, friend_con->dht_lock_token) != 0) {
            LOGGER_ERROR(log, "a. Could not delete dht peer. Please report this.");
            return;
        }
        friend_con->dht_lock_token = 0;
    }

    dht_addfriend(dht, dht_public_key, true, friendcon_id, &friend_con->dht_lock_token);
    memcpy(friend_con->dht_temp_pk, dht_public_key, CRYPTO_PUBLIC_KEY_SIZE);
}

static int handle_status(Friend_Connections *_Nonnull fr_c, const Mono_Time *_Nonnull mono_time,
                         const Net_Crypto *_Nonnull net_crypto, Onion_Client *_Nonnull onion_c,
                         int id, bool status)
{
    Friend_Conn *friend_con = get_conn_mut(fr_c, id);

    if (friend_con == nullptr) {
        return -1;
    }

    bool status_changed = false;

    if (status) {
        status_changed = true;
        friend_con->status = FRIENDCONN_STATUS_CONNECTED;
        friend_con->share_relays_lastsent = 0;
        onion_set_friend_online(onion_c, friend_con->onion_friendnum, status);

        const IP_Port ip_port = crypto_connection_ip_port(net_crypto, mono_time, friend_con->crypt_connection_id);

        if (ipport_isset(&ip_port)) {
            friend_con->dht_ip_port = ip_port;
            friend_con->dht_ip_port_lastrecv = mono_time_get(mono_time);
        }
    } else {
        if (friend_con->status != FRIENDCONN_STATUS_CONNECTING) {
            status_changed = true;
            friend_con->dht_pk_lastrecv = mono_time_get(mono_time);
            onion_set_friend_online(onion_c, friend_con->onion_friendnum, status);
        }

        friend_con->status = FRIENDCONN_STATUS_CONNECTING;
        friend_con->crypt_connection_id = -1;
        friend_con->hosting_tcp_relay = false;
    }

    if (status_changed) {
        Friend_Conn_Callback_Slot cbs[MAX_FRIEND_CONNECTION_CALLBACKS] = {0};
        for (uint32_t i = 0; i < MAX_FRIEND_CONNECTION_CALLBACKS; ++i) {
            cbs[i] = friend_con->callbacks[i];
        }

        Friend_Conn_Event gev = {0};
        gev.type = FRIEND_CONN_EVENT_GLOBAL_STATUS;
        gev.id = id;
        gev.status = status;
        fc_push_event(fr_c, &gev);

        for (uint32_t i = 0; i < MAX_FRIEND_CONNECTION_CALLBACKS; ++i) {
            if (cbs[i].active) {
                Friend_Conn_Event ev = {0};
                ev.type = FRIEND_CONN_EVENT_STATUS;
                ev.cb_index = i;
                ev.id = cbs[i].callback_id;
                ev.status = status;
                fc_push_event(fr_c, &ev);
            }
        }
    }

    return 0;
}

void set_dht_temp_pk(Friend_Connections *fr_c, const Logger *log, const Mono_Time *mono_time,
                     DHT *dht, Net_Crypto *net_crypto, Onion_Client *onion_c,
                     Networking_Core *net, int friendcon_id,
                     const uint8_t dht_temp_pk[CRYPTO_PUBLIC_KEY_SIZE])
{
    Friend_Conn *friend_con = get_conn_mut(fr_c, friendcon_id);

    if (friend_con == nullptr) {
        return;
    }

    if (pk_equal(friend_con->dht_temp_pk, dht_temp_pk)) {
        return;
    }

    change_dht_pk(fr_c, log, mono_time, dht, friendcon_id, dht_temp_pk);

    friend_con = get_conn_mut(fr_c, friendcon_id);
    if (friend_con == nullptr) {
        return;
    }

    if (friend_con->crypt_connection_id != -1) {
        crypto_kill(net_crypto, log, mono_time, net, friend_con->crypt_connection_id);
        friend_con->crypt_connection_id = -1;
        handle_status(fr_c, mono_time, net_crypto, onion_c, friendcon_id, false);

        friend_con = get_conn_mut(fr_c, friendcon_id);
        if (friend_con == nullptr) {
            return;
        }
    }

    onion_set_friend_dht_pubkey(onion_c, friend_con->onion_friendnum, dht_temp_pk);
}

static int handle_packet(Friend_Connections *_Nonnull fr_c, const Logger *_Nonnull log,
                         const Mono_Time *_Nonnull mono_time, Ev *_Nonnull ev,
                         Net_Crypto *_Nonnull net_crypto, int id,
                         const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length == 0 || length > MAX_CRYPTO_DATA_SIZE) {
        return -1;
    }

    const Friend_Conn *friend_con = get_conn_const(fr_c, id);

    if (friend_con == nullptr) {
        return -1;
    }

    if (data[0] == PACKET_ID_FRIEND_REQUESTS) {
        Friend_Conn_Event out = {0};
        out.type = FRIEND_CONN_EVENT_FRIEND_REQUEST;
        memcpy(out.source_pubkey, friend_con->real_public_key, CRYPTO_PUBLIC_KEY_SIZE);
        out.length = length;
        memcpy(out.data, data, length);
        fc_push_event(fr_c, &out);
        return 0;
    }

    if (data[0] == PACKET_ID_ALIVE) {
        return 0;
    }

    if (data[0] == PACKET_ID_SHARE_RELAYS) {
        Node_format nodes[MAX_SHARED_RELAYS] = {0};
        const int n = unpack_nodes(nodes, MAX_SHARED_RELAYS, nullptr, data + 1, (uint16_t)(length - 1U), true);

        if (n < 0) {
            return -1;
        }

        for (int j = 0; j < n && j < (int)MAX_SHARED_RELAYS; ++j) {
            friend_connections_handle_tcp_relay(fr_c, log, mono_time, ev, net_crypto, id,
                                                &nodes[j].ip_port, nodes[j].public_key);
        }

        return 0;
    }

    Friend_Conn_Callback_Slot cbs[MAX_FRIEND_CONNECTION_CALLBACKS] = {0};
    for (uint32_t i = 0; i < MAX_FRIEND_CONNECTION_CALLBACKS; ++i) {
        cbs[i] = friend_con->callbacks[i];
    }

    for (uint32_t i = 0; i < MAX_FRIEND_CONNECTION_CALLBACKS; ++i) {
        if (cbs[i].active) {
            Friend_Conn_Event out = {0};
            out.type = FRIEND_CONN_EVENT_DATA;
            out.cb_index = i;
            out.id = cbs[i].callback_id;
            out.length = length;
            memcpy(out.data, data, length);
            fc_push_event(fr_c, &out);
        }
    }

    return 0;
}

static int handle_lossy_packet(Friend_Connections *_Nonnull fr_c, int id,
                               const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length == 0 || length > MAX_CRYPTO_DATA_SIZE) {
        return -1;
    }

    const Friend_Conn *friend_con = get_conn_const(fr_c, id);

    if (friend_con == nullptr) {
        return -1;
    }

    Friend_Conn_Callback_Slot cbs[MAX_FRIEND_CONNECTION_CALLBACKS] = {0};
    for (uint32_t i = 0; i < MAX_FRIEND_CONNECTION_CALLBACKS; ++i) {
        cbs[i] = friend_con->callbacks[i];
    }

    for (uint32_t i = 0; i < MAX_FRIEND_CONNECTION_CALLBACKS; ++i) {
        if (cbs[i].active) {
            Friend_Conn_Event out = {0};
            out.type = FRIEND_CONN_EVENT_LOSSY_DATA;
            out.cb_index = i;
            out.id = cbs[i].callback_id;
            out.length = length;
            memcpy(out.data, data, length);
            fc_push_event(fr_c, &out);
        }
    }

    return 0;
}

static int handle_new_connections(Friend_Connections *_Nonnull fr_c, const Logger *_Nonnull log,
                                  const Mono_Time *_Nonnull mono_time, DHT *_Nonnull dht,
                                  Net_Crypto *_Nonnull net_crypto, Networking_Core *_Nonnull net,
                                  const New_Connection *_Nonnull n_c)
{
    const int friendcon_id = getfriend_conn_id_pk(fr_c, n_c->peer_id_public_key);
    Friend_Conn *friend_con = get_conn_mut(fr_c, friendcon_id);

    if (friend_con == nullptr || friend_con->crypt_connection_id != -1) {
        return -1;
    }

    const int id = accept_crypto_connection(net_crypto, log, mono_time, net, n_c);

    if (id == -1) {
        return -1;
    }

    nc_set_connection_callback_id(net_crypto, id, friendcon_id);
    friend_con->crypt_connection_id = id;

    bool set_from_udp = false;
    if (n_c->source.type == DESTINATION_TYPE_UDP) {
        const IP_Port udp_src = n_c->source.value.udp;
        if (udp_src.ip.type == IP_TYPE_V4 || udp_src.ip.type == IP_TYPE_V6) {
            friend_con->dht_ip_port = udp_src;
            friend_con->dht_ip_port_lastrecv = mono_time_get(mono_time);
            set_from_udp = true;
        }
    }

    if (!set_from_udp) {
        set_direct_ip_port(net_crypto, mono_time, friend_con->crypt_connection_id, &friend_con->dht_ip_port, false);
    }

    if (!pk_equal(friend_con->dht_temp_pk, n_c->peer_dht_public_key)) {
        change_dht_pk(fr_c, log, mono_time, dht, friendcon_id, n_c->peer_dht_public_key);
    }

    return 0;
}

void friend_connections_handle_nc_event(Friend_Connections *fr_c, const Logger *log,
                                        const Mono_Time *mono_time, Ev *ev,
                                        DHT *dht, Net_Crypto *net_crypto,
                                        Onion_Client *onion_c, Networking_Core *net,
                                        const Net_Crypto_Event *nc_ev)
{
    switch (nc_ev->type) {
        case NET_CRYPTO_EVENT_NEW_CONNECTION: {
            handle_new_connections(fr_c, log, mono_time, dht, net_crypto, net, &nc_ev->new_conn);
            break;
        }

        case NET_CRYPTO_EVENT_STATUS: {
            handle_status(fr_c, mono_time, net_crypto, onion_c, nc_ev->id, nc_ev->status);
            break;
        }

        case NET_CRYPTO_EVENT_DATA: {
            if (nc_ev->length <= MAX_PACKET_SIZE) {
                handle_packet(fr_c, log, mono_time, ev, net_crypto, nc_ev->id, nc_ev->data, nc_ev->length);
            }
            break;
        }

        case NET_CRYPTO_EVENT_LOSSY_DATA: {
            if (nc_ev->length <= MAX_PACKET_SIZE) {
                handle_lossy_packet(fr_c, nc_ev->id, nc_ev->data, nc_ev->length);
            }
            break;
        }

        case NET_CRYPTO_EVENT_DHT_PK: {
            set_dht_temp_pk(fr_c, log, mono_time, dht, net_crypto, onion_c, net, nc_ev->id, nc_ev->dht_public_key);
            break;
        }

        case NET_CRYPTO_EVENT_NONE:
        case NET_CRYPTO_EVENT_TCP_ONION:
        case NET_CRYPTO_EVENT_TCP_FORWARDING:
            break;
    }
}

static int friend_new_connection(Friend_Connections *_Nonnull fr_c, const Logger *_Nonnull log,
                                 const Mono_Time *_Nonnull mono_time, DHT *_Nonnull dht,
                                 Net_Crypto *_Nonnull net_crypto, int friendcon_id)
{
    Friend_Conn *const friend_con = get_conn_mut(fr_c, friendcon_id);

    if (friend_con == nullptr || friend_con->crypt_connection_id != -1 || friend_con->dht_lock_token == 0) {
        return -1;
    }

    const int id = new_crypto_connection(net_crypto, log, mono_time, dht,
                                         friend_con->real_public_key, friend_con->dht_temp_pk);

    if (id == -1) {
        return -1;
    }

    friend_con->crypt_connection_id = id;
    nc_set_connection_callback_id(net_crypto, id, friendcon_id);

    return 0;
}

static int send_ping(Friend_Connections *_Nonnull fr_c, const Logger *_Nonnull log,
                     const Mono_Time *_Nonnull mono_time, Net_Crypto *_Nonnull net_crypto,
                     Networking_Core *_Nonnull net, int friendcon_id)
{
    Friend_Conn *const friend_con = get_conn_mut(fr_c, friendcon_id);

    if (friend_con == nullptr) {
        return -1;
    }

    const uint8_t ping[1] = {PACKET_ID_ALIVE};
    const int64_t ret = write_cryptpacket(net_crypto, log, mono_time, net,
                                          friend_con->crypt_connection_id, ping, sizeof(ping), false);

    if (ret != -1) {
        friend_con->ping_lastsent = mono_time_get(mono_time);
        return 0;
    }

    return -1;
}

int friend_connection_lock(Friend_Connections *fr_c, int friendcon_id)
{
    Friend_Conn *const friend_con = get_conn_mut(fr_c, friendcon_id);

    if (friend_con == nullptr) {
        return -1;
    }

    ++friend_con->lock_count;
    return 0;
}

unsigned int friend_con_connected(const Friend_Connections *fr_c, int friendcon_id)
{
    const Friend_Conn *const friend_con = get_conn_const(fr_c, friendcon_id);

    if (friend_con == nullptr) {
        return 0;
    }

    return friend_con->status;
}

int get_friendcon_public_keys(uint8_t *TOX_COUNTED_BY_OR_NULL(CRYPTO_PUBLIC_KEY_SIZE) real_pk,
                              uint8_t *TOX_COUNTED_BY_OR_NULL(CRYPTO_PUBLIC_KEY_SIZE) dht_temp_pk,
                              const Friend_Connections *fr_c, int friendcon_id)
{
    const Friend_Conn *const friend_con = get_conn_const(fr_c, friendcon_id);

    if (friend_con == nullptr) {
        return -1;
    }

    if (real_pk != nullptr) {
        memcpy(real_pk, friend_con->real_public_key, CRYPTO_PUBLIC_KEY_SIZE);
    }

    if (dht_temp_pk != nullptr) {
        memcpy(dht_temp_pk, friend_con->dht_temp_pk, CRYPTO_PUBLIC_KEY_SIZE);
    }

    return 0;
}

int friend_connection_set_callback_id(Friend_Connections *fr_c, int friendcon_id,
                                      unsigned int index, bool active, int number)
{
    Friend_Conn *const friend_con = get_conn_mut(fr_c, friendcon_id);

    if (friend_con == nullptr || index >= MAX_FRIEND_CONNECTION_CALLBACKS) {
        return -1;
    }

    friend_con->callbacks[index].active = active;
    friend_con->callbacks[index].callback_id = number;
    return 0;
}

int friend_connection_crypt_connection_id(const Friend_Connections *fr_c, int friendcon_id)
{
    const Friend_Conn *const friend_con = get_conn_const(fr_c, friendcon_id);

    if (friend_con == nullptr) {
        return -1;
    }

    return friend_con->crypt_connection_id;
}

int new_friend_connection(Friend_Connections *fr_c, const Logger *log, Onion_Client *onion_c,
                          const uint8_t real_public_key[CRYPTO_PUBLIC_KEY_SIZE])
{
    int friendcon_id = getfriend_conn_id_pk(fr_c, real_public_key);

    if (friendcon_id != -1 && fr_c->conns != nullptr && (uint32_t)friendcon_id < fr_c->conns_cap) {
        ++fr_c->conns[friendcon_id].lock_count;
        return friendcon_id;
    }

    friendcon_id = create_friend_conn(fr_c);

    if (friendcon_id == -1 || fr_c->conns == nullptr || (uint32_t)friendcon_id >= fr_c->conns_cap) {
        return -1;
    }

    const int32_t onion_friendnum = onion_addfriend(onion_c, log, real_public_key);

    if (onion_friendnum == -1) {
        return -1;
    }

    Friend_Conn *const friend_con = &fr_c->conns[friendcon_id];
    friend_con->crypt_connection_id = -1;
    friend_con->status = FRIENDCONN_STATUS_CONNECTING;
    memcpy(friend_con->real_public_key, real_public_key, CRYPTO_PUBLIC_KEY_SIZE);
    friend_con->onion_friendnum = onion_friendnum;

    onion_set_tcp_relay_number(onion_c, onion_friendnum, friendcon_id);
    onion_set_dht_pk_number(onion_c, onion_friendnum, friendcon_id);

    return friendcon_id;
}

static int remove_friend_conn(Friend_Connections *_Nonnull fr_c, const Logger *_Nullable log,
                              const Mono_Time *_Nullable mono_time, DHT *_Nullable dht,
                              Net_Crypto *_Nullable net_crypto, Onion_Client *_Nullable onion_c,
                              Networking_Core *_Nullable net, int friendcon_id)
{
    Friend_Conn *const friend_con = get_conn_mut(fr_c, friendcon_id);

    if (friend_con == nullptr) {
        return -1;
    }

    if (onion_c != nullptr && log != nullptr) {
        onion_delfriend(onion_c, log, friend_con->onion_friendnum);
    }

    if (net_crypto != nullptr && log != nullptr && mono_time != nullptr && net != nullptr) {
        crypto_kill(net_crypto, log, mono_time, net, friend_con->crypt_connection_id);
    }

    if (dht != nullptr && friend_con->dht_lock_token > 0) {
        dht_delfriend(dht, friend_con->dht_temp_pk, friend_con->dht_lock_token);
        friend_con->dht_lock_token = 0;
    }

    return wipe_friend_conn(fr_c, friendcon_id);
}

int kill_friend_connection(Friend_Connections *fr_c, const Logger *log, const Mono_Time *mono_time,
                           DHT *dht, Net_Crypto *net_crypto, Onion_Client *onion_c,
                           Networking_Core *net, int friendcon_id)
{
    Friend_Conn *const friend_con = get_conn_mut(fr_c, friendcon_id);

    if (friend_con == nullptr) {
        return -1;
    }

    if (friend_con->lock_count > 0) {
        --friend_con->lock_count;
        return 0;
    }

    return remove_friend_conn(fr_c, log, mono_time, dht, net_crypto, onion_c, net, friendcon_id);
}

int send_friend_request_packet(Friend_Connections *fr_c, const Logger *log, const Mono_Time *mono_time,
                               const DHT *dht, Net_Crypto *net_crypto, Onion_Client *onion_c,
                               Networking_Core *net, int friendcon_id, uint32_t nospam_num,
                               const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (1U + sizeof(nospam_num) + length > ONION_CLIENT_MAX_DATA_SIZE || length == 0) {
        return -1;
    }

    const Friend_Conn *const friend_con = get_conn_const(fr_c, friendcon_id);

    if (friend_con == nullptr) {
        return -1;
    }

    const uint16_t packet_size = (uint16_t)(1U + sizeof(nospam_num) + length);
    uint8_t packet[ONION_CLIENT_MAX_DATA_SIZE] = {0};
    memcpy(packet + 1, &nospam_num, sizeof(nospam_num));
    memcpy(packet + 1 + sizeof(nospam_num), data, length);

    if (friend_con->status == FRIENDCONN_STATUS_CONNECTED) {
        packet[0] = PACKET_ID_FRIEND_REQUESTS;
        return write_cryptpacket(net_crypto, log, mono_time, net, friend_con->crypt_connection_id,
                                 packet, packet_size, false) != -1 ? 1 : 0;
    }

    packet[0] = CRYPTO_PACKET_FRIEND_REQ;
    const int num = send_onion_data(onion_c, log, mono_time, dht, net_crypto, net,
                                    friend_con->onion_friendnum, packet, packet_size);

    if (num <= 0) {
        return -1;
    }

    return num;
}

Friend_Connections *TOX_OWNED _Nullable new_friend_connections(
    const Logger *logger, const Memory *mem, const Network *ns, bool local_discovery_enabled)
{
    Friend_Connections *const temp = (Friend_Connections *)calloc(1, sizeof(Friend_Connections));

    if (temp == nullptr) {
        return nullptr;
    }

    if (local_discovery_enabled) {
        temp->broadcast = lan_discovery_init(mem, ns);

        if (temp->broadcast == nullptr) {
            LOGGER_ERROR(logger, "could not initialise LAN discovery");
            local_discovery_enabled = false;
        }
    }

    temp->local_discovery_enabled = local_discovery_enabled;
    temp->next_lan_port = TOX_PORTRANGE_FROM + 1U;

    return temp;
}

static void lan_discovery(Friend_Connections *_Nonnull fr_c, const Logger *_Nonnull log,
                          const Mono_Time *_Nonnull mono_time, const DHT *_Nonnull dht,
                          Networking_Core *_Nonnull net)
{
    if (fr_c->last_lan_discovery + LAN_DISCOVERY_INTERVAL < mono_time_get(mono_time)) {
        if (fr_c->broadcast == nullptr) {
            return;
        }
        const uint16_t first = fr_c->next_lan_port;
        const uint16_t last = (uint16_t)min_u32(first + PORTS_PER_DISCOVERY, TOX_PORTRANGE_TO);

        lan_discovery_send(net, log, fr_c->broadcast, dht_get_self_public_key(dht), net_htons(TOX_PORT_DEFAULT));

        for (uint16_t port = first; port < last; ++port) {
            lan_discovery_send(net, log, fr_c->broadcast, dht_get_self_public_key(dht), net_htons(port));
        }

        fr_c->next_lan_port = last != TOX_PORTRANGE_TO ? last : (uint16_t)(TOX_PORTRANGE_FROM + 1U);
        fr_c->last_lan_discovery = mono_time_get(mono_time);
    }
}

void do_friend_connections(Friend_Connections *fr_c, const Logger *log, const Mono_Time *mono_time,
                           Ev *ev, DHT *dht, Net_Crypto *net_crypto,
                           Onion_Client *onion_c, Networking_Core *net)
{
    const uint64_t temp_time = mono_time_get(mono_time);
    const bool was_asleep = fr_c->last_run != 0
                            && fr_c->last_run + FRIEND_CONNECTION_TIMEOUT - FRIEND_PING_INTERVAL < temp_time;
    fr_c->last_run = temp_time;

    for (uint32_t i = 0; i < fr_c->num_conns; ++i) {
        Friend_Conn *friend_con = get_conn_mut(fr_c, (int)i);

        if (friend_con == nullptr) {
            continue;
        }

        if (friend_con->status == FRIENDCONN_STATUS_CONNECTING) {
            if (friend_con->dht_pk_lastrecv + FRIEND_DHT_TIMEOUT < temp_time) {
                if (friend_con->dht_lock_token > 0) {
                    dht_delfriend(dht, friend_con->dht_temp_pk, friend_con->dht_lock_token);
                    friend_con->dht_lock_token = 0;
                    memzero(friend_con->dht_temp_pk, CRYPTO_PUBLIC_KEY_SIZE);
                }
            }

            if (friend_con->dht_ip_port_lastrecv + FRIEND_DHT_TIMEOUT < temp_time) {
                friend_con->dht_ip_port.ip.type = IP_TYPE_UNSPEC;
            }

            if (friend_con->dht_lock_token > 0) {
                if (friend_new_connection(fr_c, log, mono_time, dht, net_crypto, (int)i) == 0) {
                    friend_con = get_conn_mut(fr_c, (int)i);
                    if (friend_con != nullptr) {
                        set_direct_ip_port(net_crypto, mono_time, friend_con->crypt_connection_id,
                                           &friend_con->dht_ip_port, false);
                        connect_to_saved_tcp_relays(fr_c, log, mono_time, ev, net_crypto,
                                                    (int)i, MAX_FRIEND_TCP_CONNECTIONS / 2U);
                    }
                }
            }
        } else if (friend_con->status == FRIENDCONN_STATUS_CONNECTED) {
            if (friend_con->ping_lastsent + FRIEND_PING_INTERVAL < temp_time) {
                send_ping(fr_c, log, mono_time, net_crypto, net, (int)i);
            }

            friend_con = get_conn_mut(fr_c, (int)i);
            if (friend_con == nullptr) {
                continue;
            }

            if (friend_con->share_relays_lastsent + SHARE_RELAYS_INTERVAL < temp_time) {
                send_relays(fr_c, log, mono_time, ev, net_crypto, net, (int)i);
            }

            friend_con = get_conn_mut(fr_c, (int)i);
            if (friend_con == nullptr) {
                continue;
            }

            if (was_asleep || crypto_last_received_time(net_crypto, friend_con->crypt_connection_id) + FRIEND_CONNECTION_TIMEOUT < temp_time) {
                crypto_kill(net_crypto, log, mono_time, net, friend_con->crypt_connection_id);
                friend_con->crypt_connection_id = -1;
                handle_status(fr_c, mono_time, net_crypto, onion_c, (int)i, false);
            }
        }
    }

    if (fr_c->local_discovery_enabled) {
        lan_discovery(fr_c, log, mono_time, dht, net);
    }
}

void kill_friend_connections(Friend_Connections *TOX_OWNED _Nullable fr_c, const Logger *log,
                             const Mono_Time *mono_time, DHT *dht, Net_Crypto *net_crypto,
                             Onion_Client *onion_c, Networking_Core *net)
{
    if (fr_c == nullptr) {
        return;
    }

    for (uint32_t i = 0; i < fr_c->num_conns; ++i) {
        remove_friend_conn(fr_c, log, mono_time, dht, net_crypto, onion_c, net, (int)i);
    }

    Friend_Conn *conns = TOX_TAKE(fr_c->conns);
    TOX_SET(fr_c->conns, fr_c->conns_cap, nullptr, 0);
    fr_c->num_conns = 0;
    free(conns);

    Friend_Conn_Event *evs = TOX_TAKE(fr_c->events);
    TOX_SET(fr_c->events, fr_c->events_cap, nullptr, 0);
    free(evs);

    lan_discovery_kill(TOX_TAKE(fr_c->broadcast));
    free(fr_c);
}

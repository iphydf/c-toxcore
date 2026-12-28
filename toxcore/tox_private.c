/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013 Tox project.
 */

/**
 * The Tox private API (for tests).
 */
#include "tox_private.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include "DHT.h"
#include "Messenger.h"
#include "TCP_connection.h"
#include "TCP_server.h"
#include "ccompat.h"
#include "crypto_core.h"
#include "group_chats.h"
#include "group_common.h"
#include "logger.h"
#include "mem.h"
#include "net.h"
#include "net_crypto.h"
#include "net_profile.h"
#include "network.h"
#include "os_memory.h"
#include "os_network.h"
#include "os_random.h"
#include "os_secure_memory.h"
#include "tox.h"
#include "tox_options.h"
#include "tox_struct.h"  // IWYU pragma: keep

#define SET_ERROR_PARAMETER(param, x) \
    do {                              \
        if (param != nullptr) {       \
            *param = x;               \
        }                             \
    } while (0)

void tox_default_system(Tox_System *out)
{
    out->mono_time_callback = nullptr;
    out->rng = os_random();
    out->ns = os_network();
    out->mem = os_memory();
    out->secure_mem = os_secure_memory();
    out->ev_funcs = nullptr;
}

void tox_lock(const Tox *tox)
{
    if (tox->mutex != nullptr) {
        pthread_mutex_lock(&tox->mutex->lock);
    }
}

void tox_unlock(const Tox *tox)
{
    if (tox->mutex != nullptr) {
        pthread_mutex_unlock(&tox->mutex->lock);
    }
}

void tox_callback_friend_lossy_packet_per_pktid(Tox *tox, tox_friend_lossy_packet_cb *callback, uint8_t pktid)
{
    assert(tox != nullptr);

    if (pktid >= PACKET_ID_RANGE_LOSSY_START && pktid <= PACKET_ID_RANGE_LOSSY_END) {
        tox->friend_lossy_packet_callback_per_pktid[pktid] = callback;
    }
}

void tox_callback_friend_lossless_packet_per_pktid(Tox *tox, tox_friend_lossless_packet_cb *callback, uint8_t pktid)
{
    assert(tox != nullptr);

    if ((pktid >= PACKET_ID_RANGE_LOSSLESS_CUSTOM_START && pktid <= PACKET_ID_RANGE_LOSSLESS_CUSTOM_END)
            || pktid == PACKET_ID_MSI) {
        tox->friend_lossless_packet_callback_per_pktid[pktid] = callback;
    }
}

void tox_callback_friend_connection_status_av(Tox *tox, tox_friend_connection_status_cb *callback)
{
    assert(tox != nullptr);
    tox->friend_connection_status_callback_av = callback;
}

void tox_set_av_id(Tox *tox, int32_t av_id)
{
    assert(tox != nullptr);
    tox_lock(tox);
    tox->av_id = av_id;
    tox_unlock(tox);
}

int32_t tox_get_av_id(const Tox *tox)
{
    assert(tox != nullptr);
    tox_lock(tox);
    const int32_t av_id = tox->av_id;
    tox_unlock(tox);
    return av_id;
}

void tox_callback_dht_nodes_response(Tox *tox, tox_dht_nodes_response_cb *callback)
{
    assert(tox != nullptr);
    tox->dht_nodes_response_callback = callback;
}

bool tox_dht_send_nodes_request(Tox *tox, const uint8_t public_key[_Nullable TOX_DHT_NODE_PUBLIC_KEY_SIZE], const char *ip, Tox_Port port,
                                const uint8_t target_public_key[_Nullable TOX_DHT_NODE_PUBLIC_KEY_SIZE], Tox_Err_Dht_Send_Nodes_Request *error)
{
    assert(tox != nullptr);

    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr
            || tox->m->dht == nullptr || tox->m->net == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_DHT_SEND_NODES_REQUEST_FAIL);
        tox_unlock(tox);
        return false;
    }

    if (tox->m->options.udp_disabled) {
        SET_ERROR_PARAMETER(error, TOX_ERR_DHT_SEND_NODES_REQUEST_UDP_DISABLED);
        tox_unlock(tox);
        return false;
    }

    if (public_key == nullptr || ip == nullptr || target_public_key == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_DHT_SEND_NODES_REQUEST_NULL);
        tox_unlock(tox);
        return false;
    }

    if (port == 0) {
        SET_ERROR_PARAMETER(error, TOX_ERR_DHT_SEND_NODES_REQUEST_BAD_PORT);
        tox_unlock(tox);
        return false;
    }

    IP_Port root[NET_MAX_ADDRINFO_RESULTS] = {0};

    const int32_t count = net_getipport(tox->ns, tox->mem, ip, root, NET_MAX_ADDRINFO_RESULTS,
                                        TOX_SOCK_DGRAM, tox->m->options.dns_enabled);

    if (count < 1) {
        SET_ERROR_PARAMETER(error, TOX_ERR_DHT_SEND_NODES_REQUEST_BAD_IP);
        tox_unlock(tox);
        return false;
    }

    bool success = false;
    DHT *dht = TOX_TAKE(tox->m->dht);
    Networking_Core *net = TOX_TAKE(tox->m->net);

    if (dht != nullptr && net != nullptr) {
        for (int32_t i = 0; i < count && (uint32_t)i < NET_MAX_ADDRINFO_RESULTS; ++i) {
            root[i].port = net_htons(port);

            if (dht_send_nodes_request(dht, tox->log, tox->mono_time, net,
                                       &root[i], public_key, target_public_key)) {
                success = true;
            }
        }
    }

    tox->m->net = net;
    tox->m->dht = dht;
    tox_unlock(tox);

    if (!success) {
        SET_ERROR_PARAMETER(error, TOX_ERR_DHT_SEND_NODES_REQUEST_FAIL);
        return false;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_DHT_SEND_NODES_REQUEST_OK);

    return true;
}

uint16_t tox_dht_get_num_closelist(const Tox *tox)
{
    tox_lock(tox);
    const uint16_t num_total = (tox->m != nullptr && tox->m->dht != nullptr)
                               ? dht_get_num_closelist(tox->m->dht) : 0;
    tox_unlock(tox);

    return num_total;
}

uint16_t tox_dht_get_num_closelist_announce_capable(const Tox *tox)
{
    tox_lock(tox);
    const uint16_t num_cap = (tox->m != nullptr && tox->m->dht != nullptr)
                             ? dht_get_num_closelist_announce_capable(tox->m->dht) : 0;
    tox_unlock(tox);

    return num_cap;
}

size_t tox_group_peer_get_ip_address_size(const Tox *tox, uint32_t group_number, uint32_t peer_number,
        Tox_Err_Group_Peer_Query *error)
{
    assert(tox != nullptr);

    tox_lock(tox);
    const GC_Chat *chat = (tox->m != nullptr && tox->m->group_handler != nullptr)
                          ? gc_get_group_const(tox->m->group_handler, gc_group_number(group_number))
                          : nullptr;

    if (chat == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_PEER_QUERY_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return SIZE_MAX;
    }

    const int ret = gc_get_peer_ip_address_size(chat, gc_peer_id_from_int(peer_number));
    tox_unlock(tox);

    if (ret == -1) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_PEER_QUERY_PEER_NOT_FOUND);
        return SIZE_MAX;
    } else {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_PEER_QUERY_OK);
        return ret;
    }
}

bool tox_group_peer_get_ip_address(const Tox *tox, uint32_t group_number, uint32_t peer_number,
                                   uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(ip_addr_size) ip_addr,
                                   size_t ip_addr_size, Tox_Err_Group_Peer_Query *error)
{
    assert(tox != nullptr);

    tox_lock(tox);
    const GC_Chat *chat = (tox->m != nullptr && tox->m->group_handler != nullptr)
                          ? gc_get_group_const(tox->m->group_handler, gc_group_number(group_number))
                          : nullptr;

    if (chat == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_PEER_QUERY_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    const uint32_t ip_addr_room = ip_addr_size > UINT32_MAX ? UINT32_MAX : (uint32_t)ip_addr_size;
    const int ret = gc_get_peer_ip_address(chat, gc_peer_id_from_int(peer_number), ip_addr, ip_addr_room);
    tox_unlock(tox);

    if (ret == -1) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_PEER_QUERY_PEER_NOT_FOUND);
        return false;
    }

    if (ret == -2) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_PEER_QUERY_TOO_SMALL);
        return false;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_PEER_QUERY_OK);
    return true;
}

uint64_t tox_netprof_get_packet_id_count(const Tox *tox, Tox_Netprof_Packet_Type type, uint8_t id,
        Tox_Netprof_Direction direction)
{
    assert(tox != nullptr);

    tox_lock(tox);

    if (tox->m == nullptr) {
        tox_unlock(tox);
        return 0;
    }

    const Net_Profile *tcp_c_profile = tox->m->net_crypto != nullptr
                                       ? tcp_connections_get_net_profile(nc_get_tcp_c_const(tox->m->net_crypto))
                                       : nullptr;
    const Net_Profile *tcp_s_profile = tcp_server_get_net_profile(tox->m->tcp_server);

    const Packet_Direction dir = (Packet_Direction) direction;

    uint64_t count = 0;

    switch (type) {
        case TOX_NETPROF_PACKET_TYPE_TCP_CLIENT: {
            count = netprof_get_packet_count_id(tcp_c_profile, id, dir);
            break;
        }

        case TOX_NETPROF_PACKET_TYPE_TCP_SERVER: {
            count = netprof_get_packet_count_id(tcp_s_profile, id, dir);
            break;
        }

        case TOX_NETPROF_PACKET_TYPE_TCP: {
            const uint64_t tcp_c_count = netprof_get_packet_count_id(tcp_c_profile, id, dir);
            const uint64_t tcp_s_count = netprof_get_packet_count_id(tcp_s_profile, id, dir);
            count = tcp_c_count + tcp_s_count;
            break;
        }

        case TOX_NETPROF_PACKET_TYPE_UDP: {
            const Net_Profile *udp_profile = tox->m->net != nullptr ? net_get_net_profile(tox->m->net) : nullptr;
            count = netprof_get_packet_count_id(udp_profile, id, dir);
            break;
        }

        default: {
            LOGGER_ERROR(tox->log, "invalid packet type: %u", type);
            break;
        }
    }

    tox_unlock(tox);

    return count;
}

uint64_t tox_netprof_get_packet_total_count(const Tox *tox, Tox_Netprof_Packet_Type type,
        Tox_Netprof_Direction direction)
{
    assert(tox != nullptr);

    tox_lock(tox);

    if (tox->m == nullptr) {
        tox_unlock(tox);
        return 0;
    }

    const Net_Profile *tcp_c_profile = tox->m->net_crypto != nullptr
                                       ? tcp_connections_get_net_profile(nc_get_tcp_c_const(tox->m->net_crypto))
                                       : nullptr;
    const Net_Profile *tcp_s_profile = tcp_server_get_net_profile(tox->m->tcp_server);

    const Packet_Direction dir = (Packet_Direction) direction;

    uint64_t count = 0;

    switch (type) {
        case TOX_NETPROF_PACKET_TYPE_TCP_CLIENT: {
            count = netprof_get_packet_count_total(tcp_c_profile, dir);
            break;
        }

        case TOX_NETPROF_PACKET_TYPE_TCP_SERVER: {
            count = netprof_get_packet_count_total(tcp_s_profile, dir);
            break;
        }

        case TOX_NETPROF_PACKET_TYPE_TCP: {
            const uint64_t tcp_c_count = netprof_get_packet_count_total(tcp_c_profile, dir);
            const uint64_t tcp_s_count = netprof_get_packet_count_total(tcp_s_profile, dir);
            count = tcp_c_count + tcp_s_count;
            break;
        }

        case TOX_NETPROF_PACKET_TYPE_UDP: {
            const Net_Profile *udp_profile = tox->m->net != nullptr ? net_get_net_profile(tox->m->net) : nullptr;
            count = netprof_get_packet_count_total(udp_profile, dir);
            break;
        }

        default: {
            LOGGER_ERROR(tox->log, "invalid packet type: %u", type);
            break;
        }
    }

    tox_unlock(tox);

    return count;
}

uint64_t tox_netprof_get_packet_id_bytes(const Tox *tox, Tox_Netprof_Packet_Type type, uint8_t id,
        Tox_Netprof_Direction direction)
{
    assert(tox != nullptr);

    tox_lock(tox);

    if (tox->m == nullptr) {
        tox_unlock(tox);
        return 0;
    }

    const Net_Profile *tcp_c_profile = tox->m->net_crypto != nullptr
                                       ? tcp_connections_get_net_profile(nc_get_tcp_c_const(tox->m->net_crypto))
                                       : nullptr;
    const Net_Profile *tcp_s_profile = tcp_server_get_net_profile(tox->m->tcp_server);

    const Packet_Direction dir = (Packet_Direction) direction;

    uint64_t bytes = 0;

    switch (type) {
        case TOX_NETPROF_PACKET_TYPE_TCP_CLIENT: {
            bytes = netprof_get_bytes_id(tcp_c_profile, id, dir);
            break;
        }

        case TOX_NETPROF_PACKET_TYPE_TCP_SERVER: {
            bytes = netprof_get_bytes_id(tcp_s_profile, id, dir);
            break;
        }

        case TOX_NETPROF_PACKET_TYPE_TCP: {
            const uint64_t tcp_c_bytes = netprof_get_bytes_id(tcp_c_profile, id, dir);
            const uint64_t tcp_s_bytes = netprof_get_bytes_id(tcp_s_profile, id, dir);
            bytes = tcp_c_bytes + tcp_s_bytes;
            break;
        }

        case TOX_NETPROF_PACKET_TYPE_UDP: {
            const Net_Profile *udp_profile = tox->m->net != nullptr ? net_get_net_profile(tox->m->net) : nullptr;
            bytes = netprof_get_bytes_id(udp_profile, id, dir);
            break;
        }

        default: {
            LOGGER_ERROR(tox->log, "invalid packet type: %u", type);
            break;
        }
    }

    tox_unlock(tox);

    return bytes;
}

uint64_t tox_netprof_get_packet_total_bytes(const Tox *tox, Tox_Netprof_Packet_Type type,
        Tox_Netprof_Direction direction)
{
    assert(tox != nullptr);

    tox_lock(tox);

    if (tox->m == nullptr) {
        tox_unlock(tox);
        return 0;
    }

    const Net_Profile *tcp_c_profile = tox->m->net_crypto != nullptr
                                       ? tcp_connections_get_net_profile(nc_get_tcp_c_const(tox->m->net_crypto))
                                       : nullptr;
    const Net_Profile *tcp_s_profile = tcp_server_get_net_profile(tox->m->tcp_server);

    const Packet_Direction dir = (Packet_Direction) direction;

    uint64_t bytes = 0;

    switch (type) {
        case TOX_NETPROF_PACKET_TYPE_TCP_CLIENT: {
            bytes = netprof_get_bytes_total(tcp_c_profile, dir);
            break;
        }

        case TOX_NETPROF_PACKET_TYPE_TCP_SERVER: {
            bytes = netprof_get_bytes_total(tcp_s_profile, dir);
            break;
        }

        case TOX_NETPROF_PACKET_TYPE_TCP: {
            const uint64_t tcp_c_bytes = netprof_get_bytes_total(tcp_c_profile, dir);
            const uint64_t tcp_s_bytes = netprof_get_bytes_total(tcp_s_profile, dir);
            bytes = tcp_c_bytes + tcp_s_bytes;
            break;
        }

        case TOX_NETPROF_PACKET_TYPE_UDP: {
            const Net_Profile *udp_profile = tox->m->net != nullptr ? net_get_net_profile(tox->m->net) : nullptr;
            bytes = netprof_get_bytes_total(udp_profile, dir);
            break;
        }

        default: {
            LOGGER_ERROR(tox->log, "invalid packet type: %u", type);
            break;
        }
    }

    tox_unlock(tox);

    return bytes;
}

static_assert(TOX_GROUP_SECRET_KEY_SIZE == EXT_KEY_SEED_SIZE,
              "TOX_GROUP_SECRET_KEY_SIZE is assumed to be equal to EXT_KEY_SEED_SIZE");

bool tox_group_self_get_secret_key(const Tox *tox, uint32_t group_number, uint8_t secret_key[TOX_GROUP_SECRET_KEY_SIZE],
                                   Tox_Err_Group_Self_Query *error)
{
    assert(tox != nullptr);

    tox_lock(tox);
    const GC_Chat *chat = (tox->m != nullptr && tox->m->group_handler != nullptr)
                          ? gc_get_group_const(tox->m->group_handler, gc_group_number(group_number))
                          : nullptr;

    if (chat == nullptr) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SELF_QUERY_GROUP_NOT_FOUND);
        return false;
    }

    gc_get_self_secret_key(chat, secret_key);
    tox_unlock(tox);

    SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SELF_QUERY_OK);
    return true;
}

bool tox_group_get_chat_secret_key(const Tox *tox, uint32_t group_number, uint8_t secret_key[TOX_GROUP_SECRET_KEY_SIZE],
                                   Tox_Err_Group_Get_Chat_Secret_Key *error)
{
    assert(tox != nullptr);

    tox_lock(tox);
    const GC_Chat *chat = (tox->m != nullptr && tox->m->group_handler != nullptr)
                          ? gc_get_group_const(tox->m->group_handler, gc_group_number(group_number))
                          : nullptr;

    if (chat == nullptr) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_GET_CHAT_SECRET_KEY_GROUP_NOT_FOUND);
        return false;
    }

    const bool founder = gc_get_chat_secret_key(chat, secret_key);
    tox_unlock(tox);

    if (!founder) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_GET_CHAT_SECRET_KEY_NOT_FOUNDER);
        return false;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_GET_CHAT_SECRET_KEY_OK);
    return true;
}

struct Tox_Group_State {
    GC_State *TOX_OWNED _Nullable gc_state;
};

/** @brief Takes ownership of `gc_state`, and frees it on failure. */
static Tox_Group_State *TOX_OWNED _Nullable tox_group_state_new(GC_State *TOX_OWNED _Nonnull gc_state)
{
    Tox_Group_State *state = (Tox_Group_State *)calloc(1, sizeof(Tox_Group_State));

    if (state == nullptr) {
        gc_state_free(gc_state);
        return nullptr;
    }

    state->gc_state = gc_state;
    return state;
}

Tox_Group_State *TOX_OWNED _Nullable tox_group_get_state(const Tox *tox, uint32_t group_number, Tox_Err_Group_Get_State *error)
{
    assert(tox != nullptr);

    tox_lock(tox);
    const GC_Chat *chat = (tox->m != nullptr && tox->m->group_handler != nullptr)
                          ? gc_get_group_const(tox->m->group_handler, gc_group_number(group_number))
                          : nullptr;

    if (chat == nullptr) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_GET_STATE_GROUP_NOT_FOUND);
        return nullptr;
    }

    const bool has_settings = chat->shared_state.version > 0;
    GC_State *TOX_OWNED _Nullable gc_state = nullptr;
    if (has_settings && tox->log != nullptr) {
        gc_state = gc_get_state(chat, tox->log);
    }
    tox_unlock(tox);

    if (gc_state == nullptr) {
        SET_ERROR_PARAMETER(error, has_settings ? TOX_ERR_GROUP_GET_STATE_MALLOC : TOX_ERR_GROUP_GET_STATE_NO_STATE);
        return nullptr;
    }

    Tox_Group_State *state = tox_group_state_new(gc_state);

    if (state == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_GET_STATE_MALLOC);
        return nullptr;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_GET_STATE_OK);
    return state;
}

Tox_Group_State *TOX_OWNED _Nullable tox_group_state_load(const Tox_System *sys,
        const uint8_t *_Nonnull TOX_COUNTED_BY(bytes_size) bytes, uint32_t bytes_size,
        Tox_Err_Group_State_Load *error)
{
    const Memory *const mem = sys->mem;

    if (mem == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_STATE_LOAD_NULL);
        return nullptr;
    }

    bool bad_state = false;
    GC_State *gc_state = gc_state_load(mem, bytes, bytes_size, &bad_state);

    if (gc_state == nullptr) {
        SET_ERROR_PARAMETER(error, bad_state ? TOX_ERR_GROUP_STATE_LOAD_BAD_STATE : TOX_ERR_GROUP_STATE_LOAD_MALLOC);
        return nullptr;
    }

    Tox_Group_State *state = tox_group_state_new(gc_state);

    if (state == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_STATE_LOAD_MALLOC);
        return nullptr;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_STATE_LOAD_OK);
    return state;
}

void tox_group_state_free(Tox_Group_State *TOX_OWNED _Nullable state)
{
    if (state == nullptr) {
        return;
    }

    gc_state_free(TOX_TAKE(state->gc_state));
    free(state);
}

uint32_t tox_group_state_bytes_size(const Tox_Group_State *state)
{
    if (state->gc_state == nullptr) {
        return 0;
    }
    return gc_state_bytes_size(state->gc_state);
}

static bool group_state_copy(uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(dst_size) dst, size_t dst_size,
                             const uint8_t *_Nonnull TOX_COUNTED_BY(src_cap) src, size_t src_cap, size_t src_size,
                             Tox_Err_Group_State_Get *_Nullable error)
{
    if (src_size > src_cap) {
        src_size = src_cap;
    }

    if (src_size == 0) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_STATE_GET_OK);
        return true;
    }

    if (dst == nullptr || dst_size < src_size) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_STATE_GET_TOO_SMALL);
        return false;
    }

    memcpy(dst, src, src_size);
    SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_STATE_GET_OK);
    return true;
}

bool tox_group_state_get_bytes(const Tox_Group_State *state,
                               uint8_t *_Nonnull TOX_COUNTED_BY(bytes_size) bytes, uint32_t bytes_size,
                               Tox_Err_Group_State_Get *error)
{
    if (state->gc_state == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_STATE_GET_TOO_SMALL);
        return false;
    }
    const bool packed = gc_state_get_bytes(state->gc_state, bytes, bytes_size);
    SET_ERROR_PARAMETER(error, packed ? TOX_ERR_GROUP_STATE_GET_OK : TOX_ERR_GROUP_STATE_GET_TOO_SMALL);
    return packed;
}

void tox_group_state_get_chat_id(const Tox_Group_State *state, uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE])
{
    if (state->gc_state == nullptr) {
        memset(chat_id, 0, TOX_GROUP_CHAT_ID_SIZE);
        return;
    }
    memcpy(chat_id, gc_state_get_chat_id(state->gc_state), TOX_GROUP_CHAT_ID_SIZE);
}

size_t tox_group_state_get_name_size(const Tox_Group_State *state)
{
    if (state->gc_state == nullptr) {
        return 0;
    }
    return gc_state_get_group_name_size(state->gc_state);
}

bool tox_group_state_get_name(const Tox_Group_State *state,
                              uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(name_size) name, size_t name_size,
                              Tox_Err_Group_State_Get *error)
{
    if (state->gc_state == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_STATE_GET_OK);
        return true;
    }
    return group_state_copy(name, name_size, gc_state_get_group_name(state->gc_state), MAX_GC_GROUP_NAME_SIZE,
                            gc_state_get_group_name_size(state->gc_state), error);
}

Tox_Group_Privacy_State tox_group_state_get_privacy_state(const Tox_Group_State *state)
{
    if (state->gc_state == nullptr) {
        return TOX_GROUP_PRIVACY_STATE_PRIVATE;
    }
    const uint8_t privacy_state = gc_state_get_privacy_state(state->gc_state);
    return (Tox_Group_Privacy_State)privacy_state;
}

size_t tox_group_state_get_password_size(const Tox_Group_State *state)
{
    if (state->gc_state == nullptr) {
        return 0;
    }
    return gc_state_get_password_size(state->gc_state);
}

bool tox_group_state_get_password(const Tox_Group_State *state,
                                  uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(password_size) password, size_t password_size,
                                  Tox_Err_Group_State_Get *error)
{
    if (state->gc_state == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_STATE_GET_OK);
        return true;
    }
    return group_state_copy(password, password_size, gc_state_get_password(state->gc_state), MAX_GC_PASSWORD_SIZE,
                            gc_state_get_password_size(state->gc_state), error);
}

uint16_t tox_group_state_get_peer_limit(const Tox_Group_State *state)
{
    if (state->gc_state == nullptr) {
        return 0;
    }
    return gc_state_get_max_peers(state->gc_state);
}

size_t tox_group_state_get_topic_size(const Tox_Group_State *state)
{
    if (state->gc_state == nullptr) {
        return 0;
    }
    return gc_state_get_topic_size(state->gc_state);
}

bool tox_group_state_get_topic(const Tox_Group_State *state,
                               uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(topic_size) topic, size_t topic_size,
                               Tox_Err_Group_State_Get *error)
{
    if (state->gc_state == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_STATE_GET_OK);
        return true;
    }
    return group_state_copy(topic, topic_size, gc_state_get_topic(state->gc_state), MAX_GC_TOPIC_SIZE,
                            gc_state_get_topic_size(state->gc_state), error);
}

Tox_Group_Topic_Lock tox_group_state_get_topic_lock(const Tox_Group_State *state)
{
    if (state->gc_state == nullptr) {
        return TOX_GROUP_TOPIC_LOCK_ENABLED;
    }
    const uint8_t topic_lock = gc_state_get_topic_lock_state(state->gc_state);
    return (Tox_Group_Topic_Lock)topic_lock;
}

Tox_Group_Voice_State tox_group_state_get_voice_state(const Tox_Group_State *state)
{
    if (state->gc_state == nullptr) {
        return TOX_GROUP_VOICE_STATE_ALL;
    }
    const uint8_t voice_state = gc_state_get_voice_state(state->gc_state);
    return (Tox_Group_Voice_State)voice_state;
}

uint32_t tox_group_join_as(Tox *tox, const uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE], Tox_Group_Privacy_State privacy_state,
                           const uint8_t self_secret_key[TOX_GROUP_SECRET_KEY_SIZE],
                           const uint8_t chat_secret_key[_Nullable TOX_GROUP_SECRET_KEY_SIZE],
                           const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(name_length) name, size_t name_length,
                           const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(password_length) password, size_t password_length,
                           const Tox_Group_State *state, Tox_Err_Group_Join_As *error)
{
    assert(tox != nullptr);

    if (password_length > TOX_GROUP_MAX_PASSWORD_SIZE) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_JOIN_AS_PASSWORD);
        return UINT32_MAX;
    }

    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr || tox->ev == nullptr) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_JOIN_AS_INIT);
        return UINT32_MAX;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    GC_Session *c = TOX_TAKE(tox->m->group_handler);

    if (c == nullptr) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_JOIN_AS_INIT);
        return UINT32_MAX;
    }

    const int ret = gc_group_join_as(c, tox->m, &env, tox->ev, chat_id, (Group_Privacy_State)privacy_state,
                                     self_secret_key, chat_secret_key, name, name_length, password,
                                     (uint16_t)password_length, state != nullptr ? state->gc_state : nullptr);
    m_put_group_handler(tox->m, &env, tox->ev, c);
    tox_unlock(tox);

    if (ret >= 0) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_JOIN_AS_OK);
        return (uint32_t)ret;
    }

    switch (ret) {
        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_JOIN_AS_INIT);
            return UINT32_MAX;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_JOIN_AS_DUPLICATE);
            return UINT32_MAX;
        }

        case -3: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_JOIN_AS_TOO_LONG);
            return UINT32_MAX;
        }

        case -4: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_JOIN_AS_EMPTY);
            return UINT32_MAX;
        }

        case -5: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_JOIN_AS_BAD_STATE);
            return UINT32_MAX;
        }

        case -6: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_JOIN_AS_BAD_CHAT_SECRET_KEY);
            return UINT32_MAX;
        }

        case -7: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_JOIN_AS_CORE);
            return UINT32_MAX;
        }

        case -8: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_JOIN_AS_PASSWORD);
            return UINT32_MAX;
        }
    }

    /* can't happen */
    LOGGER_FATAL(tox->log, "impossible return value: %d", ret);

    return UINT32_MAX;
}

//!TOKSTYLE-

#ifndef __SAFE_C__
/* The 0.2 API, until the clients have moved: see the start of tox.h. */
bool tox_group_peer_get_ip_address(const Tox *_Nonnull tox, Tox_Group_Number group_number, Tox_Group_Peer_Number peer_number, uint8_t *_Nullable ip_addr,
                                   Tox_Err_Group_Peer_Query *_Nullable error)
{
    Tox_Err_Group_Peer_Query size_error;
    return tox_group_peer_get_ip_address(tox, group_number, peer_number, ip_addr, tox_group_peer_get_ip_address_size(tox, group_number, peer_number, &size_error), error);
}
#endif

//!TOKSTYLE+

/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013 Tox project.
 */

/**
 * An implementation of the DHT as seen in docs/updates/DHT.md
 */
#include "DHT.h"

#include <assert.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

#include "LAN_discovery.h"
#include "attributes.h"
#include "bin_pack.h"
#include "ccompat.h"
#include "crypto_core.h"
#include "logger.h"
#include "mem.h"
#include "mono_time.h"
#include "network.h"
#include "ping.h"
#include "ping_array.h"
#include "shared_key_cache.h"
#include "sort.h"
#include "state.h"
#include "util.h"

#define KILL_NODE_TIMEOUT (BAD_NODE_TIMEOUT + PING_INTERVAL)
#define NODES_REQUEST_INTERVAL 20U
#define MAX_PUNCHING_PORTS 48U
#define PUNCH_INTERVAL 3U
#define MAX_PUNCH_INTERVAL 120U
#define PUNCH_RESET_TIME (2U * MAX_PUNCH_INTERVAL)
#define MAX_NORMAL_PUNCHING_TRIES 5U

#define NAT_PING_REQUEST    0
#define NAT_PING_RESPONSE   1

#define MAX_BOOTSTRAP_TIMES 5U

#define MAX_KEYS_PER_SLOT 4
#define KEYS_TIMEOUT 600

typedef struct Last_Addresses {
    IP ipv4;
    IP ipv6;
} Last_Addresses;

typedef struct NAT {
    bool        hole_punching;
    uint32_t    punching_index;
    uint32_t    tries;
    uint32_t    punching_index2;
    Last_Addresses last_addresses;

    uint64_t    punching_timestamp;
    uint64_t    recv_nat_ping_timestamp;
    uint64_t    nat_ping_id;
    uint64_t    nat_ping_timestamp;
} NAT;

typedef struct DHT_Friend_Callback {
    bool has_callback;
    int32_t number;
} DHT_Friend_Callback;

struct DHT_Friend {
    uint8_t     public_key[CRYPTO_PUBLIC_KEY_SIZE];
    Client_data client_list[MAX_FRIEND_CLIENTS];

    uint64_t    last_nodes_request;
    uint32_t    bootstrap_times;

    NAT         nat;

    uint32_t lock_flags;
    DHT_Friend_Callback callbacks[DHT_FRIEND_MAX_LOCKS];

    Node_format to_bootstrap[MAX_SENT_NODES];
    unsigned int num_to_bootstrap;
};

static const DHT_Friend empty_dht_friend = {0};
const Node_format empty_node_format = {0};

static_assert(sizeof(empty_dht_friend.lock_flags) * 8 == DHT_FRIEND_MAX_LOCKS,
              "Bitfield size and number of locks don't match");

struct DHT {
    const Network *TOX_STATIC _Nonnull ns;
    const Memory *TOX_STATIC _Nonnull mem;
    const Random *TOX_STATIC _Nonnull rng;

    bool hole_punching_enabled;
    bool lan_discovery_enabled;
    Last_Addresses last_self_addresses;

    Client_data    close_clientlist[LCLIENT_LIST];
    uint64_t       close_last_nodes_request;
    uint32_t       close_bootstrap_times;

    uint8_t self_public_key[CRYPTO_PUBLIC_KEY_SIZE];
    uint8_t self_secret_key[CRYPTO_SECRET_KEY_SIZE];

    DHT_Friend *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(num_friends) friends;
    uint16_t       num_friends;

    Node_format *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(num_loaded_nodes) loaded_nodes;
    uint32_t       num_loaded_nodes;
    unsigned int   loaded_nodes_index;

    Shared_Key_Cache *TOX_OWNED _Nullable shared_keys_recv;
    Shared_Key_Cache *TOX_OWNED _Nullable shared_keys_sent;

    Ping *TOX_OWNED _Nullable ping;
    Ping_Array *TOX_OWNED _Nullable dht_ping_array;
    uint64_t       cur_time;

    Node_format to_bootstrap[MAX_CLOSE_TO_BOOTSTRAP_NODES];
    unsigned int num_to_bootstrap;
};

static void put_ping(DHT *_Nonnull dht, Ping *TOX_OWNED _Nullable p)
{
    ping_kill(dht->mem, TOX_TAKE(dht->ping));
    dht->ping = p;
}

const uint8_t *TOX_COUNTED_BY(CRYPTO_PUBLIC_KEY_SIZE) dht_friend_public_key(const DHT_Friend *dht_friend)
{
    return dht_friend->public_key;
}

const Client_data *dht_friend_client(const DHT_Friend *dht_friend, size_t index)
{
    assert(index < MAX_FRIEND_CLIENTS);
    return &dht_friend->client_list[index];
}

const uint8_t *TOX_COUNTED_BY(CRYPTO_PUBLIC_KEY_SIZE) dht_get_self_public_key(const DHT *dht)
{
    return dht->self_public_key;
}

const uint8_t *TOX_COUNTED_BY(CRYPTO_SECRET_KEY_SIZE) dht_get_self_secret_key(const DHT *dht)
{
    return dht->self_secret_key;
}

void dht_set_self_public_key(DHT *dht, const uint8_t key[CRYPTO_PUBLIC_KEY_SIZE])
{
    memcpy(dht->self_public_key, key, CRYPTO_PUBLIC_KEY_SIZE);
}

void dht_set_self_secret_key(DHT *dht, const uint8_t key[CRYPTO_SECRET_KEY_SIZE])
{
    memcpy(dht->self_secret_key, key, CRYPTO_SECRET_KEY_SIZE);
}

const Client_data *TOX_COUNTED_BY(LCLIENT_LIST) dht_get_close_clientlist(const DHT *dht)
{
    return dht->close_clientlist;
}

const Client_data *dht_get_close_client(const DHT *dht, uint32_t client_num)
{
    assert(client_num < LCLIENT_LIST);
    return &dht->close_clientlist[client_num];
}

uint16_t dht_get_num_friends(const DHT *dht)
{
    return dht->num_friends;
}

DHT_Friend *_Nullable dht_get_friend(DHT *dht, uint32_t friend_num)
{
    if (dht->friends == nullptr || friend_num >= dht->num_friends) {
        return nullptr;
    }
    return &dht->friends[friend_num];
}

static bool assoc_timeout(uint64_t cur_time, const IPPTsPng *_Nonnull assoc)
{
    return (assoc->timestamp + BAD_NODE_TIMEOUT) <= cur_time;
}

static IP_Port ip_port_normalize(const IP_Port *_Nonnull ip_port)
{
    IP_Port res = *ip_port;

    if (res.ip.type == IP_TYPE_V6) {
        const IP6 v6 = res.ip.value.v6;
        if (ipv6_ipv4_in_v6(&v6)) {
            const IP4 v4 = {ip6_get_u32(&v6, 3)};
            res.ip.type = IP_TYPE_V4;
            res.ip.value.v4 = v4;
        }
    }

    return res;
}

int id_closest(const uint8_t pk[CRYPTO_PUBLIC_KEY_SIZE], const uint8_t pk1[CRYPTO_PUBLIC_KEY_SIZE],
               const uint8_t pk2[CRYPTO_PUBLIC_KEY_SIZE])
{
    for (size_t i = 0; i < CRYPTO_PUBLIC_KEY_SIZE; ++i) {
        const uint8_t distance1 = pk[i] ^ pk1[i];
        const uint8_t distance2 = pk[i] ^ pk2[i];

        if (distance1 < distance2) {
            return 1;
        }

        if (distance1 > distance2) {
            return 2;
        }
    }

    return 0;
}

unsigned int bit_by_bit_cmp(const uint8_t pk1[CRYPTO_PUBLIC_KEY_SIZE], const uint8_t pk2[CRYPTO_PUBLIC_KEY_SIZE])
{
    unsigned int i = 0;
    unsigned int j = 0;

    for (i = 0; i < CRYPTO_PUBLIC_KEY_SIZE; ++i) {
        if (pk1[i] == pk2[i]) {
            continue;
        }

        for (j = 0; j < 8; ++j) {
            const uint8_t mask = (uint8_t)(1U << (7U - j));

            if ((pk1[i] & mask) != (pk2[i] & mask)) {
                break;
            }
        }

        break;
    }

    return i * 8U + j;
}

const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(CRYPTO_SHARED_KEY_SIZE) dht_get_shared_key_recv(
    DHT *dht, const Logger *log, const Mono_Time *mono_time,
    const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE])
{
    if (dht->shared_keys_recv == nullptr) {
        return nullptr;
    }
    return shared_key_cache_lookup(dht->shared_keys_recv, log, mono_time, public_key);
}

const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(CRYPTO_SHARED_KEY_SIZE) dht_get_shared_key_sent(
    DHT *dht, const Logger *log, const Mono_Time *mono_time,
    const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE])
{
    if (dht->shared_keys_sent == nullptr) {
        return nullptr;
    }
    return shared_key_cache_lookup(dht->shared_keys_sent, log, mono_time, public_key);
}

#define CRYPTO_SIZE (1U + CRYPTO_PUBLIC_KEY_SIZE * 2U + CRYPTO_NONCE_SIZE)

int create_request(const Memory *mem, const Random *rng,
                   const uint8_t send_public_key[CRYPTO_PUBLIC_KEY_SIZE],
                   const uint8_t send_secret_key[CRYPTO_SECRET_KEY_SIZE],
                   uint8_t packet[MAX_CRYPTO_REQUEST_SIZE],
                   const uint8_t recv_public_key[CRYPTO_PUBLIC_KEY_SIZE],
                   const uint8_t *TOX_COUNTED_BY(data_length) data, uint32_t data_length,
                   uint8_t request_id)
{
    if (MAX_CRYPTO_REQUEST_SIZE < data_length + CRYPTO_SIZE + 1U + CRYPTO_MAC_SIZE) {
        return -1;
    }

    uint8_t *const nonce = packet + 1 + CRYPTO_PUBLIC_KEY_SIZE * 2;
    random_nonce(rng, nonce);
    uint8_t temp[MAX_CRYPTO_REQUEST_SIZE] = {0};
    temp[0] = request_id;
    if (data_length > 0) {
        memcpy(temp + 1, data, data_length);
    }
    const int len = encrypt_data(mem, recv_public_key, send_secret_key, nonce, temp, data_length + 1,
                                 packet + CRYPTO_SIZE);

    if (len == -1) {
        crypto_memzero(temp, MAX_CRYPTO_REQUEST_SIZE);
        return -1;
    }

    packet[0] = NET_PACKET_CRYPTO;
    memcpy(packet + 1, recv_public_key, CRYPTO_PUBLIC_KEY_SIZE);
    memcpy(packet + 1 + CRYPTO_PUBLIC_KEY_SIZE, send_public_key, CRYPTO_PUBLIC_KEY_SIZE);

    crypto_memzero(temp, MAX_CRYPTO_REQUEST_SIZE);
    return len + (int)CRYPTO_SIZE;
}

int handle_request(const Memory *mem,
                   const uint8_t self_public_key[CRYPTO_PUBLIC_KEY_SIZE],
                   const uint8_t self_secret_key[CRYPTO_SECRET_KEY_SIZE],
                   uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE],
                   uint8_t data[MAX_CRYPTO_REQUEST_SIZE],
                   uint8_t *request_id,
                   const uint8_t *TOX_COUNTED_BY(packet_length) packet, uint16_t packet_length)
{
    if (packet_length <= CRYPTO_SIZE + CRYPTO_MAC_SIZE || packet_length > MAX_CRYPTO_REQUEST_SIZE) {
        return -1;
    }

    if (!pk_equal(packet + 1, self_public_key)) {
        return -1;
    }

    memcpy(public_key, packet + 1 + CRYPTO_PUBLIC_KEY_SIZE, CRYPTO_PUBLIC_KEY_SIZE);
    const uint8_t *const nonce = packet + 1 + CRYPTO_PUBLIC_KEY_SIZE * 2;
    uint8_t temp[MAX_CRYPTO_REQUEST_SIZE] = {0};
    int32_t len1 = decrypt_data(mem, public_key, self_secret_key, nonce,
                                packet + CRYPTO_SIZE, packet_length - CRYPTO_SIZE, temp);

    if (len1 <= 0 || (uint32_t)len1 > MAX_CRYPTO_REQUEST_SIZE) {
        crypto_memzero(temp, MAX_CRYPTO_REQUEST_SIZE);
        return -1;
    }

    request_id[0] = temp[0];
    --len1;
    if (len1 > 0) {
        memcpy(data, temp + 1, (size_t)len1);
    }
    crypto_memzero(temp, MAX_CRYPTO_REQUEST_SIZE);
    return len1;
}

int packed_node_size(IP_Type type)
{
    if (type == IP_TYPE_V4) {
        return PACKED_NODE_SIZE_IP4;
    }

    if (type == IP_TYPE_V6) {
        return PACKED_NODE_SIZE_IP6;
    }

    return -1;
}

int dht_create_packet(const Memory *mem, const Random *rng,
                      const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE],
                      const uint8_t shared_key[CRYPTO_SHARED_KEY_SIZE], const uint8_t type,
                      const uint8_t *TOX_COUNTED_BY(plain_length) plain, size_t plain_length,
                      uint8_t *TOX_COUNTED_BY(length) packet, size_t length)
{
    if (plain_length > INT_MAX - (1 + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE + CRYPTO_MAC_SIZE)) {
        return -1;
    }

    const size_t enc_cap = plain_length + CRYPTO_MAC_SIZE;
    uint8_t *encrypted = (uint8_t *)calloc(enc_cap > 0 ? enc_cap : 1, 1);

    if (encrypted == nullptr) {
        return -1;
    }

    uint8_t nonce[CRYPTO_NONCE_SIZE] = {0};
    random_nonce(rng, nonce);

    const int encrypted_length = encrypt_data_symmetric(mem, shared_key, nonce, plain, plain_length, encrypted);

    if (encrypted_length < 0) {
        free(encrypted);
        return -1;
    }

    if (length < 1 + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE + (size_t)encrypted_length) {
        free(encrypted);
        return -1;
    }

    packet[0] = type;
    memcpy(packet + 1, public_key, CRYPTO_PUBLIC_KEY_SIZE);
    memcpy(packet + 1 + CRYPTO_PUBLIC_KEY_SIZE, nonce, CRYPTO_NONCE_SIZE);
    memcpy(packet + 1 + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE, encrypted, (size_t)encrypted_length);

    free(encrypted);
    return 1 + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE + encrypted_length;
}

static bool pack_nodes_into(Bin_Pack *_Nonnull bp, const Logger *_Nonnull logger,
                            const Node_format *_Nonnull TOX_COUNTED_BY(number) nodes, uint16_t number)
{
    for (uint16_t i = 0; i < number; ++i) {
        if (!bin_pack_node_address(bp, logger, nodes[i].transport, &nodes[i].ip_port)
                || !bin_pack_bin_b(bp, nodes[i].public_key, CRYPTO_PUBLIC_KEY_SIZE)) {
            return false;
        }
    }
    return true;
}

int pack_nodes(const Logger *logger, uint8_t *TOX_COUNTED_BY(length) data, uint16_t length,
               const Node_format *TOX_COUNTED_BY(number) nodes, uint16_t number)
{
    Bin_Pack sz = bin_pack_new_buf(nullptr, 0);
    if (!pack_nodes_into(&sz, logger, nodes, number)) {
        return -1;
    }
    const uint32_t size = bin_pack_pos(&sz);

    if (size > length) {
        LOGGER_ERROR(logger, "not enough space for packed nodes: %u but need %u", length, size);
        return -1;
    }

    Bin_Pack bp = bin_pack_new_buf(data, length);
    if (!pack_nodes_into(&bp, logger, nodes, number)) {
        return -1;
    }

    assert(size < INT_MAX);
    return (int)size;
}

int unpack_nodes(Node_format *_Nullable TOX_COUNTED_BY_OR_NULL(max_num_nodes) nodes, uint16_t max_num_nodes,
                 uint16_t *processed_data_len,
                 const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length, bool tcp_enabled)
{
    if (nodes == nullptr && max_num_nodes > 0) {
        return -1;
    }

    uint32_t num = 0;
    uint32_t len_processed = 0;

    while (nodes != nullptr && num < max_num_nodes && len_processed < length) {
        const int ipp_size = unpack_node_address(&nodes[num].transport, &nodes[num].ip_port,
                             data + len_processed, (uint16_t)(length - len_processed), tcp_enabled);

        if (ipp_size < 0) {
            break;
        }

        len_processed += (uint32_t)ipp_size;

        if (len_processed + CRYPTO_PUBLIC_KEY_SIZE > length) {
            return -1;
        }

        memcpy(nodes[num].public_key, data + len_processed, CRYPTO_PUBLIC_KEY_SIZE);
        len_processed += CRYPTO_PUBLIC_KEY_SIZE;
        ++num;
    }

    if (num == 0 && max_num_nodes > 0 && length > 0) {
        return -1;
    }

    if (processed_data_len != nullptr) {
        *processed_data_len = (uint16_t)len_processed;
    }

    return (int)num;
}

static uint32_t index_of_client_pk(const Client_data *_Nullable TOX_COUNTED_BY_OR_NULL(array_count) array,
                                   uint32_t array_count, const uint8_t pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    if (array == nullptr) {
        return UINT32_MAX;
    }
    for (uint32_t i = 0; i < array_count; ++i) {
        if (pk_equal(array[i].public_key, pk)) {
            return i;
        }
    }

    return UINT32_MAX;
}

static uint32_t index_of_friend_pk(const DHT_Friend *_Nullable TOX_COUNTED_BY_OR_NULL(array_count) array,
                                   uint32_t array_count, const uint8_t pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    if (array == nullptr) {
        return UINT32_MAX;
    }
    for (uint32_t i = 0; i < array_count; ++i) {
        if (pk_equal(array[i].public_key, pk)) {
            return i;
        }
    }

    return UINT32_MAX;
}

static uint32_t index_of_node_pk(const Node_format *_Nullable TOX_COUNTED_BY_OR_NULL(array_count) array,
                                 uint32_t array_count, const uint8_t pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    if (array == nullptr) {
        return UINT32_MAX;
    }
    for (uint32_t i = 0; i < array_count; ++i) {
        if (pk_equal(array[i].public_key, pk)) {
            return i;
        }
    }

    return UINT32_MAX;
}

static uint32_t index_of_client_ip_port(const Client_data *_Nullable TOX_COUNTED_BY_OR_NULL(array_count) array,
                                        uint32_t array_count, const IP_Port *_Nonnull ip_port)
{
    if (array == nullptr) {
        return UINT32_MAX;
    }
    for (uint32_t i = 0; i < array_count; ++i) {
        if ((ip_port->ip.type == IP_TYPE_V4 && ipport_equal(&array[i].assoc4.ip_port, ip_port)) ||
                (ip_port->ip.type == IP_TYPE_V6 && ipport_equal(&array[i].assoc6.ip_port, ip_port))) {
            return i;
        }
    }

    return UINT32_MAX;
}

static void update_client(const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time, int index,
                          Client_data *_Nonnull client, const IP_Port *_Nonnull ip_port)
{
    IPPTsPng *assoc = nullptr;
    int ip_version = 0;

    if (ip_port->ip.type == IP_TYPE_V4) {
        assoc = &client->assoc4;
        ip_version = 4;
    } else if (ip_port->ip.type == IP_TYPE_V6) {
        assoc = &client->assoc6;
        ip_version = 6;
    } else {
        return;
    }

    if (!ipport_equal(&assoc->ip_port, ip_port)) {
        char ip_str_from[IP_NTOA_LEN] = {0};
        char ip_str_to[IP_NTOA_LEN] = {0};
        net_ip_ntoa(&assoc->ip_port.ip, ip_str_from, nullptr);
        net_ip_ntoa(&ip_port->ip, ip_str_to, nullptr);
        const uint16_t from_port = net_ntohs(assoc->ip_port.port);
        const uint16_t to_port = net_ntohs(ip_port->port);
        LOGGER_TRACE(log, "coipil[%d]: switching ipv%d from %s:%u to %s:%u",
                     index, ip_version, ip_str_from, from_port, ip_str_to, to_port);
    }

    if (!ip_is_lan(&assoc->ip_port.ip) && ip_is_lan(&ip_port->ip)) {
        return;
    }

    assoc->ip_port = *ip_port;
    assoc->timestamp = mono_time_get(mono_time);
}

static bool client_or_ip_port_in_list(const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
                                      Client_data *_Nonnull TOX_COUNTED_BY(length) list, uint16_t length,
                                      const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                      const IP_Port *_Nonnull ip_port)
{
    const uint64_t temp_time = mono_time_get(mono_time);
    uint32_t index = index_of_client_pk(list, length, public_key);

    if (index != UINT32_MAX) {
        update_client(log, mono_time, (int)index, &list[index], ip_port);
        return true;
    }

    index = index_of_client_ip_port(list, length, ip_port);

    if (index == UINT32_MAX) {
        return false;
    }

    IPPTsPng *assoc = nullptr;
    int ip_version = 0;

    if (ip_port->ip.type == IP_TYPE_V4) {
        assoc = &list[index].assoc4;
        ip_version = 4;
    } else {
        assoc = &list[index].assoc6;
        ip_version = 6;
    }

    assoc->timestamp = temp_time;
    memcpy(list[index].public_key, public_key, CRYPTO_PUBLIC_KEY_SIZE);

    LOGGER_DEBUG(log, "coipil[%u]: switching public_key (ipv%d)", index, ip_version);

    const IPPTsPng empty_ipptspng = {0};
    if (ip_version == 4) {
        list[index].assoc6 = empty_ipptspng;
    } else {
        list[index].assoc4 = empty_ipptspng;
    }

    return true;
}

bool add_to_list(Node_format *TOX_COUNTED_BY(length) nodes_list, uint32_t length,
                 const uint8_t pk[CRYPTO_PUBLIC_KEY_SIZE],
                 const IP_Port *ip_port, const uint8_t cmp_pk[CRYPTO_PUBLIC_KEY_SIZE])
{
    uint8_t pk_cur[CRYPTO_PUBLIC_KEY_SIZE] = {0};
    memcpy(pk_cur, pk, CRYPTO_PUBLIC_KEY_SIZE);
    IP_Port ip_port_cur = *ip_port;

    bool inserted = false;

    for (uint32_t i = 0; i < length; ++i) {
        Node_format *node = &nodes_list[i];

        if (id_closest(cmp_pk, node->public_key, pk_cur) == 2) {
            uint8_t pk_bak[CRYPTO_PUBLIC_KEY_SIZE] = {0};
            memcpy(pk_bak, node->public_key, CRYPTO_PUBLIC_KEY_SIZE);
            const IP_Port ip_port_bak = node->ip_port;

            memcpy(node->public_key, pk_cur, CRYPTO_PUBLIC_KEY_SIZE);
            node->ip_port = ip_port_cur;
            node->transport = TRANSPORT_UDP;

            memcpy(pk_cur, pk_bak, CRYPTO_PUBLIC_KEY_SIZE);
            ip_port_cur = ip_port_bak;
            inserted = true;
        }
    }

    return inserted;
}

static void get_close_nodes_inner(uint64_t cur_time, const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                  Node_format nodes_list[_Nonnull MAX_SENT_NODES], uint32_t *_Nonnull num_nodes_ptr,
                                  IP_Type sa_family,
                                  const Client_data *_Nonnull TOX_COUNTED_BY(client_list_length) client_list,
                                  uint32_t client_list_length, bool is_lan, bool want_announce)
{
    if (sa_family != IP_TYPE_V4 && sa_family != IP_TYPE_V6 && sa_family != IP_TYPE_UNSPEC) {
        return;
    }

    uint32_t num_nodes = *num_nodes_ptr;

    for (uint32_t i = 0; i < client_list_length; ++i) {
        const Client_data *const client = &client_list[i];
        const IPPTsPng *ipptp = nullptr;

        if (sa_family == IP_TYPE_V4) {
            ipptp = &client->assoc4;
        } else if (sa_family == IP_TYPE_V6) {
            ipptp = &client->assoc6;
        } else if (client->assoc4.timestamp >= client->assoc6.timestamp) {
            ipptp = &client->assoc4;
        } else {
            ipptp = &client->assoc6;
        }

        if (assoc_timeout(cur_time, ipptp)) {
            continue;
        }

        if (ip_is_lan(&ipptp->ip_port.ip) && !is_lan) {
            continue;
        }

#ifdef CHECK_ANNOUNCE_NODE
        if (want_announce && !client->announce_node) {
            continue;
        }
#endif

        if (index_of_node_pk(nodes_list, num_nodes, client->public_key) != UINT32_MAX) {
            continue;
        }

        if (num_nodes < MAX_SENT_NODES) {
            memcpy(nodes_list[num_nodes].public_key, client->public_key, CRYPTO_PUBLIC_KEY_SIZE);
            nodes_list[num_nodes].ip_port = ipptp->ip_port;
            nodes_list[num_nodes].transport = TRANSPORT_UDP;
            ++num_nodes;
        } else {
            add_to_list(nodes_list, MAX_SENT_NODES, client->public_key, &ipptp->ip_port, public_key);
        }
    }

    *num_nodes_ptr = num_nodes;
}

static int get_somewhat_close_nodes(uint64_t cur_time, const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                    Node_format nodes_list[_Nonnull MAX_SENT_NODES], IP_Type sa_family,
                                    const Client_data *_Nonnull TOX_COUNTED_BY(LCLIENT_LIST) close_clientlist,
                                    const DHT_Friend *_Nullable TOX_COUNTED_BY_OR_NULL(num_friends) friends,
                                    uint16_t num_friends, bool is_lan, bool want_announce)
{
    for (uint16_t i = 0; i < MAX_SENT_NODES; ++i) {
        nodes_list[i] = empty_node_format;
    }

    uint32_t num_nodes = 0;
    get_close_nodes_inner(
        cur_time, public_key,
        nodes_list, &num_nodes,
        sa_family, close_clientlist, LCLIENT_LIST,
        is_lan, want_announce);

    if (friends != nullptr) {
        for (uint16_t i = 0; i < num_friends; ++i) {
            const DHT_Friend *dht_friend = &friends[i];

            get_close_nodes_inner(
                cur_time, public_key,
                nodes_list, &num_nodes,
                sa_family, dht_friend->client_list, MAX_FRIEND_CLIENTS,
                is_lan, want_announce);
        }
    }

    return (int)num_nodes;
}

int get_close_nodes(const DHT *dht, const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE],
                    Node_format nodes_list[MAX_SENT_NODES], IP_Type sa_family,
                    bool is_lan, bool want_announce)
{
    return get_somewhat_close_nodes(
               dht->cur_time, public_key, nodes_list,
               sa_family, dht->close_clientlist,
               dht->friends, dht->num_friends,
               is_lan, want_announce);
}

#ifdef CHECK_ANNOUNCE_NODE
static void set_announce_node_in_list(Client_data *_Nonnull TOX_COUNTED_BY(list_len) list, uint32_t list_len,
                                      const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    const uint32_t index = index_of_client_pk(list, list_len, public_key);

    if (index != UINT32_MAX) {
        list[index].announce_node = true;
    }
}

void set_announce_node(DHT *dht, const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE])
{
    unsigned int index = bit_by_bit_cmp(public_key, dht->self_public_key);

    if (index >= LCLIENT_LENGTH) {
        index = LCLIENT_LENGTH - 1;
    }

    set_announce_node_in_list(dht->close_clientlist + index * LCLIENT_NODES, LCLIENT_NODES, public_key);

    if (dht->friends != nullptr) {
        for (uint16_t i = 0; i < dht->num_friends; ++i) {
            set_announce_node_in_list(dht->friends[i].client_list, MAX_FRIEND_CLIENTS, public_key);
        }
    }
}

static bool send_announce_ping(DHT *_Nonnull dht, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
                               Networking_Core *_Nonnull net,
                               const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                               const IP_Port *_Nonnull ip_port)
{
    if (dht->dht_ping_array == nullptr) {
        return false;
    }

    uint8_t plain[CRYPTO_PUBLIC_KEY_SIZE + sizeof(uint64_t)] = {0};
    uint8_t unused_secret_key[CRYPTO_SECRET_KEY_SIZE] = {0};
    crypto_new_keypair(dht->rng, plain, unused_secret_key);
    crypto_memzero(unused_secret_key, sizeof(unused_secret_key));

    const uint64_t ping_id = ping_array_add(dht->dht_ping_array, mono_time, dht->rng,
                                            public_key, CRYPTO_PUBLIC_KEY_SIZE);
    memcpy(plain + CRYPTO_PUBLIC_KEY_SIZE, &ping_id, sizeof(ping_id));

    const uint8_t *shared_key = dht_get_shared_key_sent(dht, log, mono_time, public_key);

    if (shared_key == nullptr) {
        return false;
    }

    uint8_t request[1 + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE + sizeof(plain) + CRYPTO_MAC_SIZE] = {0};

    if (dht_create_packet(dht->mem, dht->rng, dht->self_public_key, shared_key, NET_PACKET_DATA_SEARCH_REQUEST,
                          plain, sizeof(plain), request, sizeof(request)) != (int)sizeof(request)) {
        return false;
    }

    return sendpacket(net, log, ip_port, request, sizeof(request)) == (int)sizeof(request);
}

int dht_handle_data_search_response(DHT *dht, const Logger *log, const Mono_Time *mono_time,
                                    const IP_Port *source,
                                    const uint8_t *TOX_COUNTED_BY(length) packet, uint16_t length)
{
    (void)source;
    if (dht->dht_ping_array == nullptr || length > MAX_UDP_PACKET_SIZE) {
        return 1;
    }

    const int32_t plain_len = (int32_t)length - (int32_t)(1 + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE + CRYPTO_MAC_SIZE);

    if (plain_len < (int32_t)(CRYPTO_PUBLIC_KEY_SIZE + sizeof(uint64_t))) {
        return 1;
    }

    uint8_t plain[MAX_UDP_PACKET_SIZE] = {0};
    const uint8_t *public_key = packet + 1;
    const uint8_t *shared_key = dht_get_shared_key_recv(dht, log, mono_time, public_key);

    if (shared_key == nullptr) {
        return 1;
    }

    if (decrypt_data_symmetric(dht->mem, shared_key,
                               packet + 1 + CRYPTO_PUBLIC_KEY_SIZE,
                               packet + 1 + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE,
                               (uint32_t)plain_len + CRYPTO_MAC_SIZE,
                               plain) != plain_len) {
        return 1;
    }

    uint64_t ping_id = 0;
    memcpy(&ping_id, plain + (plain_len - (int32_t)sizeof(uint64_t)), sizeof(ping_id));

    uint8_t ping_data[CRYPTO_PUBLIC_KEY_SIZE] = {0};

    if (ping_array_check(dht->dht_ping_array, mono_time, ping_data, sizeof(ping_data), ping_id) != (int32_t)sizeof(ping_data)) {
        return 1;
    }

    if (!pk_equal(ping_data, public_key)) {
        return 1;
    }

    set_announce_node(dht, public_key);
    return 0;
}
#endif

static bool store_node_ok(const Client_data *_Nonnull client, uint64_t cur_time,
                          const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                          const uint8_t comp_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    return (assoc_timeout(cur_time, &client->assoc4)
            && assoc_timeout(cur_time, &client->assoc6))
           || id_closest(comp_public_key, client->public_key, public_key) == 2;
}

typedef struct Client_data_Cmp {
    uint64_t cur_time;
    uint8_t comp_public_key[CRYPTO_PUBLIC_KEY_SIZE];
} Client_data_Cmp;

static bool client_data_less(const Client_data_Cmp *_Nonnull cmp,
                             const Client_data *_Nonnull entry1,
                             const Client_data *_Nonnull entry2)
{
    const bool t1 = assoc_timeout(cmp->cur_time, &entry1->assoc4) && assoc_timeout(cmp->cur_time, &entry1->assoc6);
    const bool t2 = assoc_timeout(cmp->cur_time, &entry2->assoc4) && assoc_timeout(cmp->cur_time, &entry2->assoc6);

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

TOX_DEFINE_MERGE_SORT(client_data, Client_data, Client_data_Cmp, client_data_less)

static void sort_client_list(Client_data *_Nonnull TOX_COUNTED_BY(length) list, uint64_t cur_time,
                             uint32_t length, const uint8_t comp_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    Client_data_Cmp cmp = {cur_time, {0}};
    memcpy(cmp.comp_public_key, comp_public_key, CRYPTO_PUBLIC_KEY_SIZE);
    client_data_merge_sort(list, length, &cmp);
}

static void update_client_with_reset(const Mono_Time *_Nonnull mono_time, Client_data *_Nonnull client,
                                     const IP_Port *_Nonnull ip_port)
{
    IPPTsPng *ipptp_write = nullptr;
    IPPTsPng *ipptp_clear = nullptr;

    if (ip_port->ip.type == IP_TYPE_V4) {
        ipptp_write = &client->assoc4;
        ipptp_clear = &client->assoc6;
    } else {
        ipptp_write = &client->assoc6;
        ipptp_clear = &client->assoc4;
    }

    ipptp_write->ip_port = *ip_port;
    ipptp_write->timestamp = mono_time_get(mono_time);

    ip_reset(&ipptp_write->ret_ip_port.ip);
    ipptp_write->ret_ip_port.port = 0;
    ipptp_write->ret_timestamp = 0;
    ipptp_write->ret_ip_self = false;

    const IPPTsPng empty_ipptp = {0};
    *ipptp_clear = empty_ipptp;
}

static bool replace_all(uint64_t cur_time, const Mono_Time *_Nonnull mono_time,
                        Client_data *_Nonnull TOX_COUNTED_BY(length) list, uint16_t length,
                        const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE], const IP_Port *_Nonnull ip_port,
                        const uint8_t comp_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    if (length < 2 || (ip_port->ip.type != IP_TYPE_V4 && ip_port->ip.type != IP_TYPE_V6)) {
        return false;
    }

    if (!store_node_ok(&list[1], cur_time, public_key, comp_public_key) &&
            !store_node_ok(&list[0], cur_time, public_key, comp_public_key)) {
        return false;
    }

    sort_client_list(list, cur_time, length, comp_public_key);

    Client_data *const client = &list[0];
    pk_copy(client->public_key, public_key);
    update_client_with_reset(mono_time, client, ip_port);
    return true;
}

static bool add_to_close_check(const DHT *_Nonnull dht, const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    unsigned int index = bit_by_bit_cmp(public_key, dht->self_public_key);

    if (index >= LCLIENT_LENGTH) {
        index = LCLIENT_LENGTH - 1;
    }

    for (uint32_t i = 0; i < LCLIENT_NODES; ++i) {
        const Client_data *const client = &dht->close_clientlist[(index * LCLIENT_NODES) + i];

        if (!assoc_timeout(dht->cur_time, &client->assoc4) ||
                !assoc_timeout(dht->cur_time, &client->assoc6)) {
            continue;
        }

        return true;
    }

    return false;
}

static bool add_to_close(DHT *_Nonnull dht, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
                         Networking_Core *_Nonnull net,
                         const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE], const IP_Port *_Nonnull ip_port)
{
    unsigned int index = bit_by_bit_cmp(public_key, dht->self_public_key);

    if (index >= LCLIENT_LENGTH) {
        index = LCLIENT_LENGTH - 1;
    }

    for (uint32_t i = 0; i < LCLIENT_NODES; ++i) {
        Client_data *const client = &dht->close_clientlist[(index * LCLIENT_NODES) + i];

        if (!assoc_timeout(dht->cur_time, &client->assoc4) ||
                !assoc_timeout(dht->cur_time, &client->assoc6)) {
            continue;
        }

        pk_copy(client->public_key, public_key);
        update_client_with_reset(mono_time, client, ip_port);
#ifdef CHECK_ANNOUNCE_NODE
        client->announce_node = false;
        send_announce_ping(dht, log, mono_time, net, public_key, ip_port);
#endif
        return true;
    }

    return false;
}

bool node_addable_to_close_list(const DHT *dht, const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE],
                                const IP_Port *ip_port)
{
    (void)ip_port;
    return add_to_close_check(dht, public_key);
}

static bool is_pk_in_client_list(const Client_data *_Nonnull TOX_COUNTED_BY(client_list_length) list,
                                 unsigned int client_list_length, uint64_t cur_time,
                                 const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                 const IP_Port *_Nonnull ip_port)
{
    const uint32_t index = index_of_client_pk(list, client_list_length, public_key);

    if (index == UINT32_MAX) {
        return false;
    }

    const IPPTsPng *assoc = ip_port->ip.type == IP_TYPE_V4 ? &list[index].assoc4 : &list[index].assoc6;
    return !assoc_timeout(cur_time, assoc);
}

static bool is_pk_in_close_list(const DHT *_Nonnull dht, const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                const IP_Port *_Nonnull ip_port)
{
    unsigned int index = bit_by_bit_cmp(public_key, dht->self_public_key);

    if (index >= LCLIENT_LENGTH) {
        index = LCLIENT_LENGTH - 1;
    }

    return is_pk_in_client_list(dht->close_clientlist + index * LCLIENT_NODES, LCLIENT_NODES, dht->cur_time,
                                public_key, ip_port);
}

static bool ping_node_from_nodes_response_ok(DHT *_Nonnull dht, const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
        const IP_Port *_Nonnull ip_port)
{
    bool ret = false;

    if (add_to_close_check(dht, public_key)) {
        ret = true;
    }

    {
        unsigned int num = dht->num_to_bootstrap;
        const uint32_t index = index_of_node_pk(dht->to_bootstrap, num, public_key);
        const bool in_close_list = is_pk_in_close_list(dht, public_key, ip_port);

        if (ret && index == UINT32_MAX && !in_close_list) {
            if (num < MAX_CLOSE_TO_BOOTSTRAP_NODES) {
                memcpy(dht->to_bootstrap[num].public_key, public_key, CRYPTO_PUBLIC_KEY_SIZE);
                dht->to_bootstrap[num].ip_port = *ip_port;
                dht->to_bootstrap[num].transport = TRANSPORT_UDP;
                dht->num_to_bootstrap = num + 1;
            } else {
                add_to_list(dht->to_bootstrap, MAX_CLOSE_TO_BOOTSTRAP_NODES, public_key, ip_port, dht->self_public_key);
            }
        }
    }

    if (dht->friends != nullptr) {
        for (uint16_t i = 0; i < dht->num_friends; ++i) {
            DHT_Friend *dht_friend = &dht->friends[i];

            bool store_ok = false;

            if (store_node_ok(&dht_friend->client_list[1], dht->cur_time, public_key, dht_friend->public_key)) {
                store_ok = true;
            }

            if (store_node_ok(&dht_friend->client_list[0], dht->cur_time, public_key, dht_friend->public_key)) {
                store_ok = true;
            }

            const unsigned int friend_num = dht_friend->num_to_bootstrap;
            const uint32_t index = index_of_node_pk(dht_friend->to_bootstrap, friend_num, public_key);
            const bool pk_in_list = is_pk_in_client_list(dht_friend->client_list, MAX_FRIEND_CLIENTS, dht->cur_time,
                                    public_key, ip_port);

            if (store_ok && index == UINT32_MAX && !pk_in_list) {
                if (friend_num < MAX_SENT_NODES) {
                    Node_format *const format = &dht_friend->to_bootstrap[friend_num];
                    memcpy(format->public_key, public_key, CRYPTO_PUBLIC_KEY_SIZE);
                    format->ip_port = *ip_port;
                    dht_friend->num_to_bootstrap = friend_num + 1;
                } else {
                    add_to_list(dht_friend->to_bootstrap, MAX_SENT_NODES, public_key, ip_port, dht_friend->public_key);
                }

                ret = true;
            }
        }
    }

    return ret;
}

uint32_t addto_lists(DHT *dht, const Logger *log, const Mono_Time *mono_time, Networking_Core *net,
                     const IP_Port *ip_port, const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE],
                     DHT_Found_Ip_List *out_found)
{
    const IP_Port ipp_copy = ip_port_normalize(ip_port);
    uint32_t used = 0;

    const bool in_close_list = client_or_ip_port_in_list(log, mono_time, dht->close_clientlist, LCLIENT_LIST,
                               public_key, &ipp_copy);

    if (in_close_list || !add_to_close(dht, log, mono_time, net, public_key, &ipp_copy)) {
        ++used;
    }

    uint32_t friend_found_idx = UINT32_MAX;

    if (dht->friends != nullptr) {
        for (uint16_t i = 0; i < dht->num_friends; ++i) {
            const bool in_list = client_or_ip_port_in_list(log, mono_time, dht->friends[i].client_list,
                                 MAX_FRIEND_CLIENTS, public_key, &ipp_copy);

            if (in_list
                    || replace_all(dht->cur_time, mono_time, dht->friends[i].client_list, MAX_FRIEND_CLIENTS,
                                   public_key, &ipp_copy, dht->friends[i].public_key)) {
                if (pk_equal(public_key, dht->friends[i].public_key)) {
                    friend_found_idx = i;
                }

                ++used;
            }
        }
    }

    if (friend_found_idx == UINT32_MAX || out_found == nullptr || dht->friends == nullptr) {
        return used;
    }

    const DHT_Friend *friend_foundip = &dht->friends[friend_found_idx];

    for (uint32_t i = 0; i < DHT_FRIEND_MAX_LOCKS; ++i) {
        const bool has_lock = (friend_foundip->lock_flags & (UINT32_C(1) << i)) > 0;
        if (has_lock && friend_foundip->callbacks[i].has_callback && out_found->count < DHT_FRIEND_MAX_LOCKS) {
            out_found->entries[out_found->count].number = friend_foundip->callbacks[i].number;
            out_found->entries[out_found->count].ip_port = ipp_copy;
            ++out_found->count;
        }
    }

    return used;
}

static bool update_client_data(const Mono_Time *_Nonnull mono_time,
                               Client_data *_Nonnull TOX_COUNTED_BY(size) array, size_t size,
                               const IP_Port *_Nonnull ip_port,
                               const uint8_t pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE], bool node_is_self)
{
    const uint64_t temp_time = mono_time_get(mono_time);
    const uint32_t index = index_of_client_pk(array, (uint32_t)size, pk);

    if (index == UINT32_MAX) {
        return false;
    }

    Client_data *const data = &array[index];
    IPPTsPng *assoc = nullptr;

    if (ip_port->ip.type == IP_TYPE_V4) {
        assoc = &data->assoc4;
    } else if (ip_port->ip.type == IP_TYPE_V6) {
        assoc = &data->assoc6;
    } else {
        return true;
    }

    assoc->ret_ip_port = *ip_port;
    assoc->ret_timestamp = temp_time;
    assoc->ret_ip_self = node_is_self;

    return true;
}

static void returnedip_ports(DHT *_Nonnull dht, const Mono_Time *_Nonnull mono_time,
                             const IP_Port *_Nonnull ip_port,
                             const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                             const uint8_t nodepublic_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    const IP_Port ipp_copy = ip_port_normalize(ip_port);

    if (pk_equal(public_key, dht->self_public_key)) {
        update_client_data(mono_time, dht->close_clientlist, LCLIENT_LIST, &ipp_copy, nodepublic_key, true);
        return;
    }

    if (dht->friends != nullptr) {
        for (uint16_t i = 0; i < dht->num_friends; ++i) {
            if (pk_equal(public_key, dht->friends[i].public_key)) {
                if (update_client_data(mono_time, dht->friends[i].client_list, MAX_FRIEND_CLIENTS,
                                       &ipp_copy, nodepublic_key, false)) {
                    return;
                }
            }
        }
    }
}

bool dht_send_nodes_request(DHT *dht, const Logger *log, const Mono_Time *mono_time,
                            Networking_Core *net, const IP_Port *ip_port,
                            const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE],
                            const uint8_t client_id[CRYPTO_PUBLIC_KEY_SIZE])
{
    if (dht->dht_ping_array == nullptr || pk_equal(public_key, dht->self_public_key)) {
        return false;
    }

    uint8_t plain_message[PACKED_NODE_SIZE_IP6] = {0};

    Node_format receiver = empty_node_format;
    memcpy(receiver.public_key, public_key, CRYPTO_PUBLIC_KEY_SIZE);
    receiver.ip_port = *ip_port;

    if (!net_socket_family_compatible(net, log, ip_port, false)) {
        return false;
    }

    const int plain_length = pack_nodes(log, plain_message, sizeof(plain_message), &receiver, 1);

    if (plain_length <= 0) {
        return false;
    }

    const uint64_t ping_id = ping_array_add(dht->dht_ping_array, mono_time, dht->rng, plain_message, (size_t)plain_length);

    if (ping_id == 0) {
        LOGGER_ERROR(log, "adding ping id failed");
        return false;
    }

    uint8_t plain[CRYPTO_PUBLIC_KEY_SIZE + sizeof(ping_id)] = {0};
    uint8_t data[1 + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE + sizeof(plain) + CRYPTO_MAC_SIZE] = {0};

    memcpy(plain, client_id, CRYPTO_PUBLIC_KEY_SIZE);
    memcpy(plain + CRYPTO_PUBLIC_KEY_SIZE, &ping_id, sizeof(ping_id));

    const uint8_t *shared_key = dht_get_shared_key_sent(dht, log, mono_time, public_key);

    if (shared_key == nullptr) {
        return false;
    }

    const int len = dht_create_packet(dht->mem, dht->rng, dht->self_public_key, shared_key,
                                      NET_PACKET_NODES_REQUEST, plain, sizeof(plain), data, sizeof(data));

    if (len != (int)sizeof(data)) {
        LOGGER_ERROR(log, "nodes request packet encryption failed");
        return false;
    }

    return sendpacket(net, log, ip_port, data, (uint16_t)len) > 0;
}

static int send_nodes_response(const DHT *_Nonnull dht, const Logger *_Nonnull log, Networking_Core *_Nonnull net,
                               const IP_Port *_Nonnull ip_port,
                               const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                               const uint8_t client_id[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                               const uint8_t *_Nonnull TOX_COUNTED_BY(length) sendback_data, uint16_t length,
                               const uint8_t shared_encryption_key[_Nonnull CRYPTO_SHARED_KEY_SIZE])
{
    if (pk_equal(public_key, dht->self_public_key) || length != sizeof(uint64_t)) {
        return -1;
    }

    Node_format nodes_list[MAX_SENT_NODES] = {0};
    const int num_nodes = get_close_nodes(dht, client_id, nodes_list, IP_TYPE_UNSPEC, ip_is_lan(&ip_port->ip), false);

    uint8_t plain[1 + PACKED_NODE_SIZE_IP6 * MAX_SENT_NODES + sizeof(uint64_t)] = {0};
    int nodes_length = 0;

    if (num_nodes > 0) {
        nodes_length = pack_nodes(log, plain + 1, (uint16_t)(PACKED_NODE_SIZE_IP6 * MAX_SENT_NODES),
                                  nodes_list, (uint16_t)num_nodes);
        if (nodes_length <= 0) {
            return -1;
        }
    }

    plain[0] = (uint8_t)num_nodes;
    memcpy(plain + 1 + nodes_length, sendback_data, length);

    const uint16_t crypto_size = (uint16_t)(1 + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE + CRYPTO_MAC_SIZE);
    const uint16_t data_size = (uint16_t)(1 + nodes_length + length + crypto_size);
    uint8_t data[1 + PACKED_NODE_SIZE_IP6 * MAX_SENT_NODES + sizeof(uint64_t)
                 + 1 + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE + CRYPTO_MAC_SIZE] = {0};

    const int len = dht_create_packet(dht->mem, dht->rng, dht->self_public_key, shared_encryption_key,
                                      NET_PACKET_NODES_RESPONSE, plain, (size_t)(1 + nodes_length + length),
                                      data, data_size);

    if (len < 0 || (uint32_t)len != data_size) {
        return -1;
    }

    return sendpacket(net, log, ip_port, data, (uint16_t)len);
}

#define CRYPTO_NODE_SIZE (CRYPTO_PUBLIC_KEY_SIZE + sizeof(uint64_t))

int dht_handle_ping_request(DHT *dht, const Logger *log, const Mono_Time *mono_time,
                            Networking_Core *net, const IP_Port *source,
                            const uint8_t *TOX_COUNTED_BY(length) packet, uint16_t length)
{
    Ping *p = TOX_TAKE(dht->ping);
    if (p == nullptr) {
        return 1;
    }
    const int ret = ping_handle_request(p, log, mono_time, dht, net, source, packet, length);
    put_ping(dht, p);
    return ret;
}

int dht_handle_ping_response(DHT *dht, const Logger *log, const Mono_Time *mono_time,
                             Networking_Core *net, const IP_Port *source,
                             const uint8_t *TOX_COUNTED_BY(length) packet, uint16_t length,
                             DHT_Found_Ip_List *out_found)
{
    Ping *p = TOX_TAKE(dht->ping);
    if (p == nullptr) {
        return 1;
    }
    const int ret = ping_handle_response(p, log, mono_time, dht, net, source, packet, length, out_found);
    put_ping(dht, p);
    return ret;
}

int dht_handle_nodes_request(DHT *dht, const Logger *log, const Mono_Time *mono_time,
                             Networking_Core *net, const IP_Port *source,
                             const uint8_t *TOX_COUNTED_BY(length) packet, uint16_t length)
{
    if (length != (CRYPTO_SIZE + CRYPTO_MAC_SIZE + sizeof(uint64_t))) {
        return 1;
    }

    if (pk_equal(packet + 1, dht->self_public_key)) {
        return 1;
    }

    uint8_t plain[CRYPTO_NODE_SIZE] = {0};
    const uint8_t *shared_key = dht_get_shared_key_recv(dht, log, mono_time, packet + 1);

    if (shared_key == nullptr) {
        return 1;
    }

    const int len = decrypt_data_symmetric(
                        dht->mem, shared_key,
                        packet + 1 + CRYPTO_PUBLIC_KEY_SIZE,
                        packet + 1 + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE,
                        CRYPTO_NODE_SIZE + CRYPTO_MAC_SIZE,
                        plain);

    if (len != CRYPTO_NODE_SIZE) {
        return 1;
    }

    send_nodes_response(dht, log, net, source, packet + 1, plain, plain + CRYPTO_PUBLIC_KEY_SIZE, sizeof(uint64_t), shared_key);

    Ping *p = TOX_TAKE(dht->ping);
    if (p != nullptr) {
        ping_add(p, log, mono_time, dht, net, packet + 1, source);
        put_ping(dht, p);
    }

    return 0;
}

static bool sent_nodes_request_to_node(DHT *_Nonnull dht, const Mono_Time *_Nonnull mono_time,
                                       const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                       const IP_Port *_Nonnull node_ip_port, uint64_t ping_id)
{
    if (dht->dht_ping_array == nullptr) {
        return false;
    }

    uint8_t data[PACKED_NODE_SIZE_IP6] = {0};
    const int32_t length = ping_array_check(dht->dht_ping_array, mono_time, data, sizeof(data), ping_id);

    if (length <= 0) {
        return false;
    }

    Node_format test = empty_node_format;

    if (unpack_nodes(&test, 1, nullptr, data, (uint16_t)length, false) != 1) {
        return false;
    }

    return ipport_equal(&test.ip_port, node_ip_port) && pk_equal(test.public_key, public_key);
}

static bool handle_nodes_response_core(DHT *_Nonnull dht, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
                                       Networking_Core *_Nonnull net, const IP_Port *_Nonnull source,
                                       const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length,
                                       Node_format plain_nodes[_Nonnull MAX_SENT_NODES], uint32_t *_Nonnull num_nodes_out,
                                       DHT_Found_Ip_List *_Nullable out_found)
{
    const uint32_t cid_size = 1 + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE + 1 + sizeof(uint64_t) + CRYPTO_MAC_SIZE;

    if (length < cid_size) {
        return false;
    }

    const uint32_t data_size = length - cid_size;

    if (data_size == 0 || data_size > PACKED_NODE_SIZE_IP6 * MAX_SENT_NODES) {
        return false;
    }

    const uint32_t plain_size = 1 + data_size + sizeof(uint64_t);
    uint8_t plain[1 + PACKED_NODE_SIZE_IP6 * MAX_SENT_NODES + sizeof(uint64_t)] = {0};
    const uint8_t *shared_key = dht_get_shared_key_sent(dht, log, mono_time, packet + 1);

    if (shared_key == nullptr) {
        return false;
    }

    const int len = decrypt_data_symmetric(
                        dht->mem, shared_key,
                        packet + 1 + CRYPTO_PUBLIC_KEY_SIZE,
                        packet + 1 + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE,
                        1 + data_size + sizeof(uint64_t) + CRYPTO_MAC_SIZE,
                        plain);

    if (len < 0 || (uint32_t)len != plain_size) {
        return false;
    }

    if (plain[0] > MAX_SENT_NODES) {
        return false;
    }

    uint64_t ping_id = 0;
    memcpy(&ping_id, plain + 1 + data_size, sizeof(ping_id));

    if (!sent_nodes_request_to_node(dht, mono_time, packet + 1, source, ping_id)) {
        return false;
    }

    uint16_t length_nodes = 0;
    const int num_nodes = unpack_nodes(plain_nodes, plain[0], &length_nodes, plain + 1, (uint16_t)data_size, false);

    if (length_nodes != data_size || num_nodes != plain[0] || num_nodes < 0) {
        return false;
    }

    addto_lists(dht, log, mono_time, net, source, packet + 1, out_found);
    *num_nodes_out = (uint32_t)num_nodes;
    return true;
}

int dht_handle_nodes_response(DHT *dht, const Logger *log, const Mono_Time *mono_time,
                              Networking_Core *net, const IP_Port *source,
                              const uint8_t *TOX_COUNTED_BY(length) packet, uint16_t length,
                              Node_format *_Nullable TOX_COUNTED_BY_OR_NULL(MAX_SENT_NODES) out_nodes, uint32_t *out_num_nodes,
                              DHT_Found_Ip_List *out_found)
{
    if (out_num_nodes != nullptr) {
        *out_num_nodes = 0;
    }

    Node_format plain_nodes[MAX_SENT_NODES] = {0};
    uint32_t num_nodes = 0;

    if (!handle_nodes_response_core(dht, log, mono_time, net, source, packet, length, plain_nodes, &num_nodes, out_found)) {
        return 1;
    }

    uint32_t out_n = 0;
    for (uint32_t i = 0; i < num_nodes && i < MAX_SENT_NODES; ++i) {
        if (ipport_isset(&plain_nodes[i].ip_port)) {
            ping_node_from_nodes_response_ok(dht, plain_nodes[i].public_key, &plain_nodes[i].ip_port);
            returnedip_ports(dht, mono_time, &plain_nodes[i].ip_port, plain_nodes[i].public_key, packet + 1);

            if (out_nodes != nullptr && out_n < MAX_SENT_NODES) {
                out_nodes[out_n] = plain_nodes[i];
                ++out_n;
            }
        }
    }

    if (out_num_nodes != nullptr) {
        *out_num_nodes = out_n;
    }

    return 0;
}

static uint32_t dht_friend_lock(DHT_Friend *_Nonnull dht_friend, bool has_ip_callback, int32_t number)
{
    uint8_t lock_num = 0;
    uint32_t lock_token = 0;
    for (lock_num = 0; lock_num < DHT_FRIEND_MAX_LOCKS; ++lock_num) {
        lock_token = UINT32_C(1) << lock_num;
        if ((dht_friend->lock_flags & lock_token) == 0) {
            break;
        }
    }

    if (lock_token == 0 || lock_num == DHT_FRIEND_MAX_LOCKS) {
        return 0;
    }

    dht_friend->lock_flags |= lock_token;
    dht_friend->callbacks[lock_num].has_callback = has_ip_callback;
    dht_friend->callbacks[lock_num].number = number;

    return lock_token;
}

static void dht_friend_unlock(DHT_Friend *_Nonnull dht_friend, uint32_t lock_token)
{
    if ((lock_token & dht_friend->lock_flags) == 0) {
        return;
    }

    uint8_t lock_num = 0;
    for (lock_num = 0; lock_num < DHT_FRIEND_MAX_LOCKS; ++lock_num) {
        if (((UINT32_C(1) << lock_num) & lock_token) > 0) {
            break;
        }
    }

    if (lock_num == DHT_FRIEND_MAX_LOCKS) {
        return;
    }

    dht_friend->lock_flags &= ~lock_token;
    dht_friend->callbacks[lock_num].has_callback = false;
    dht_friend->callbacks[lock_num].number = 0;
}

static bool resize_dht_friends(DHT *_Nonnull dht, uint16_t new_count)
{
    if (new_count == 0) {
        DHT_Friend *old = TOX_TAKE(dht->friends);
        TOX_SET(dht->friends, dht->num_friends, nullptr, 0);
        free(old);
        return true;
    }

    DHT_Friend *new_arr = (DHT_Friend *)calloc(new_count, sizeof(DHT_Friend));
    if (new_arr == nullptr) {
        return false;
    }

    const uint16_t old_count = dht->num_friends;
    const uint16_t copy_count = old_count < new_count ? old_count : new_count;
    DHT_Friend *old = TOX_TAKE(dht->friends);
    if (old != nullptr) {
        for (uint16_t i = 0; i < copy_count; ++i) {
            new_arr[i] = old[i];
        }
        free(old);
    }

    TOX_SET(dht->friends, dht->num_friends, new_arr, new_count);
    return true;
}

int dht_addfriend(DHT *dht, const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE],
                  bool has_ip_callback, int32_t number, uint32_t *lock_token)
{
    const uint32_t friend_num = index_of_friend_pk(dht->friends, dht->num_friends, public_key);

    if (friend_num != UINT32_MAX && dht->friends != nullptr) {
        DHT_Friend *const dht_friend = &dht->friends[friend_num];
        const uint32_t tmp_lock_token = dht_friend_lock(dht_friend, has_ip_callback, number);

        if (tmp_lock_token == 0) {
            return -1;
        }

        *lock_token = tmp_lock_token;
        return 0;
    }

    if (dht->num_friends == UINT16_MAX) {
        return -1;
    }

    const uint16_t new_idx = dht->num_friends;
    if (!resize_dht_friends(dht, (uint16_t)(new_idx + 1U)) || dht->friends == nullptr) {
        return -1;
    }

    dht->friends[new_idx] = empty_dht_friend;
    memcpy(dht->friends[new_idx].public_key, public_key, CRYPTO_PUBLIC_KEY_SIZE);
    dht->friends[new_idx].nat.nat_ping_id = random_u64(dht->rng);

    const uint32_t token = dht_friend_lock(&dht->friends[new_idx], has_ip_callback, number);
    if (token == 0) {
        return -1;
    }

    *lock_token = token;
    Node_format boot[MAX_SENT_NODES] = {0};
    const int n_boot = get_close_nodes(dht, public_key, boot, IP_TYPE_UNSPEC, true, false);
    if (n_boot > 0 && (uint32_t)n_boot <= MAX_SENT_NODES) {
        for (int i = 0; i < n_boot; ++i) {
            dht->friends[new_idx].to_bootstrap[i] = boot[i];
        }
        dht->friends[new_idx].num_to_bootstrap = (unsigned int)n_boot;
    }

    return 0;
}

int dht_delfriend(DHT *dht, const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE], uint32_t lock_token)
{
    const uint32_t friend_num = index_of_friend_pk(dht->friends, dht->num_friends, public_key);

    if (friend_num == UINT32_MAX || dht->friends == nullptr) {
        return -1;
    }

    DHT_Friend *const dht_friend = &dht->friends[friend_num];
    dht_friend_unlock(dht_friend, lock_token);
    if (dht_friend->lock_flags > 0) {
        return 0;
    }

    const uint16_t new_count = (uint16_t)(dht->num_friends - 1U);

    if (new_count != friend_num) {
        dht->friends[friend_num] = dht->friends[new_count];
    }

    resize_dht_friends(dht, new_count);
    return 0;
}

int dht_getfriendip(const DHT *dht, const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE], IP_Port *ip_port)
{
    ip_reset(&ip_port->ip);
    ip_port->port = 0;

    const uint32_t friend_index = index_of_friend_pk(dht->friends, dht->num_friends, public_key);

    if (friend_index == UINT32_MAX || dht->friends == nullptr) {
        return -1;
    }

    const DHT_Friend *const frnd = &dht->friends[friend_index];
    const uint32_t client_index = index_of_client_pk(frnd->client_list, MAX_FRIEND_CLIENTS, public_key);

    if (client_index == UINT32_MAX) {
        return 0;
    }

    const Client_data *const client = &frnd->client_list[client_index];
    if (!assoc_timeout(dht->cur_time, &client->assoc6)) {
        *ip_port = client->assoc6.ip_port;
        return 1;
    }
    if (!assoc_timeout(dht->cur_time, &client->assoc4)) {
        *ip_port = client->assoc4.ip_port;
        return 1;
    }

    return -1;
}

static uint8_t do_ping_and_sendnode_requests(DHT *_Nonnull dht, const Logger *_Nonnull log,
        const Mono_Time *_Nonnull mono_time, Networking_Core *_Nonnull net,
        uint64_t *_Nonnull lastgetnode, const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
        Client_data *_Nonnull TOX_COUNTED_BY(list_count) list, uint32_t list_count,
        uint32_t *_Nonnull bootstrap_times, bool sortable)
{
    uint8_t not_kill = 0;
    const uint64_t temp_time = mono_time_get(mono_time);

    uint32_t num_nodes = 0;
    uint32_t good_indices[LCLIENT_LIST * 2U] = {0};
    unsigned int sort = 0;
    bool sort_ok = false;

    for (uint32_t i = 0; i < list_count; ++i) {
        for (uint32_t j = 0; j < 2U; ++j) {
            IPPTsPng *const assoc = j == 0 ? &list[i].assoc6 : &list[i].assoc4;

            if (!mono_time_is_timeout(mono_time, assoc->timestamp, KILL_NODE_TIMEOUT)) {
                sort = 0;
                ++not_kill;

                if (mono_time_is_timeout(mono_time, assoc->last_pinged, PING_INTERVAL)) {
                    const IP_Port target = assoc->ip_port;
                    uint8_t target_key[CRYPTO_PUBLIC_KEY_SIZE] = {0};
                    memcpy(target_key, list[i].public_key, CRYPTO_PUBLIC_KEY_SIZE);
                    dht_send_nodes_request(dht, log, mono_time, net, &target, target_key, public_key);
                    assoc->last_pinged = temp_time;
                }

                if (!assoc_timeout(dht->cur_time, assoc) && num_nodes < LCLIENT_LIST * 2U) {
                    good_indices[num_nodes] = (i << 1U) | j;
                    ++num_nodes;
                }
            } else {
                ++sort;

                if (sort > 1 && sort < (((j + 1U) * 2U) - 1U)) {
                    sort_ok = true;
                }
            }
        }
    }

    if (sortable && sort_ok) {
        sort_client_list(list, dht->cur_time, list_count, public_key);
    }

    if (num_nodes > 0 && (mono_time_is_timeout(mono_time, *lastgetnode, NODES_REQUEST_INTERVAL)
                          || *bootstrap_times < MAX_BOOTSTRAP_TIMES)) {
        uint32_t rand_node = random_range_u32(dht->rng, num_nodes);

        if ((num_nodes - 1U) != rand_node) {
            rand_node += random_range_u32(dht->rng, num_nodes - (rand_node + 1U));
        }

        const uint32_t enc = good_indices[rand_node];
        const uint32_t ci = enc >> 1U;
        const uint32_t cj = enc & 1U;
        if (ci < list_count) {
            const IP_Port target = cj == 0 ? list[ci].assoc6.ip_port : list[ci].assoc4.ip_port;
            uint8_t target_key[CRYPTO_PUBLIC_KEY_SIZE] = {0};
            memcpy(target_key, list[ci].public_key, CRYPTO_PUBLIC_KEY_SIZE);
            dht_send_nodes_request(dht, log, mono_time, net, &target, target_key, public_key);
        }

        *lastgetnode = temp_time;
        ++*bootstrap_times;
    }

    return not_kill;
}

static void do_dht_friends(DHT *_Nonnull dht, const Logger *_Nonnull log,
                           const Mono_Time *_Nonnull mono_time, Networking_Core *_Nonnull net)
{
    for (uint16_t i = 0; i < dht->num_friends; ++i) {
        if (dht->friends == nullptr) {
            break;
        }
        uint8_t friend_pk[CRYPTO_PUBLIC_KEY_SIZE] = {0};
        memcpy(friend_pk, dht->friends[i].public_key, CRYPTO_PUBLIC_KEY_SIZE);

        const unsigned int n_boot = dht->friends[i].num_to_bootstrap;
        Node_format boot[MAX_SENT_NODES] = {0};
        for (unsigned int j = 0; j < n_boot && j < MAX_SENT_NODES; ++j) {
            boot[j] = dht->friends[i].to_bootstrap[j];
        }
        dht->friends[i].num_to_bootstrap = 0;

        for (unsigned int j = 0; j < n_boot && j < MAX_SENT_NODES; ++j) {
            dht_send_nodes_request(dht, log, mono_time, net, &boot[j].ip_port, boot[j].public_key, friend_pk);
        }

        if (dht->friends == nullptr || i >= dht->num_friends) {
            break;
        }

        Client_data clist[MAX_FRIEND_CLIENTS] = {0};
        memcpy(clist, dht->friends[i].client_list, sizeof(clist));
        uint64_t last_req = dht->friends[i].last_nodes_request;
        uint32_t boot_times = dht->friends[i].bootstrap_times;

        do_ping_and_sendnode_requests(dht, log, mono_time, net, &last_req, friend_pk,
                                      clist, MAX_FRIEND_CLIENTS, &boot_times, true);

        if (dht->friends != nullptr && i < dht->num_friends) {
            memcpy(dht->friends[i].client_list, clist, sizeof(clist));
            dht->friends[i].last_nodes_request = last_req;
            dht->friends[i].bootstrap_times = boot_times;
        }
    }
}

static void do_close(DHT *_Nonnull dht, const Logger *_Nonnull log,
                     const Mono_Time *_Nonnull mono_time, Networking_Core *_Nonnull net)
{
    uint8_t self_pk[CRYPTO_PUBLIC_KEY_SIZE] = {0};
    memcpy(self_pk, dht->self_public_key, CRYPTO_PUBLIC_KEY_SIZE);

    const unsigned int n_boot = dht->num_to_bootstrap;
    Node_format boot[MAX_CLOSE_TO_BOOTSTRAP_NODES] = {0};
    for (unsigned int i = 0; i < n_boot && i < MAX_CLOSE_TO_BOOTSTRAP_NODES; ++i) {
        boot[i] = dht->to_bootstrap[i];
    }
    dht->num_to_bootstrap = 0;

    for (unsigned int i = 0; i < n_boot && i < MAX_CLOSE_TO_BOOTSTRAP_NODES; ++i) {
        dht_send_nodes_request(dht, log, mono_time, net, &boot[i].ip_port, boot[i].public_key, self_pk);
    }

    uint64_t last_req = dht->close_last_nodes_request;
    uint32_t boot_times = dht->close_bootstrap_times;
    Client_data *clist = (Client_data *)calloc(LCLIENT_LIST, sizeof(Client_data));
    if (clist == nullptr) {
        return;
    }
    memcpy(clist, dht->close_clientlist, sizeof(dht->close_clientlist));

    const uint8_t not_killed = do_ping_and_sendnode_requests(
                                   dht, log, mono_time, net, &last_req, self_pk,
                                   clist, LCLIENT_LIST, &boot_times, false);

    memcpy(dht->close_clientlist, clist, sizeof(dht->close_clientlist));
    free(clist);
    dht->close_last_nodes_request = last_req;
    dht->close_bootstrap_times = boot_times;

    if (not_killed != 0) {
        return;
    }

    const uint64_t badonly = mono_time_get(mono_time) - BAD_NODE_TIMEOUT;

    for (size_t i = 0; i < LCLIENT_LIST; ++i) {
        Client_data *const client = &dht->close_clientlist[i];

        if (client->assoc4.timestamp != 0) {
            client->assoc4.timestamp = badonly;
        }
        if (client->assoc6.timestamp != 0) {
            client->assoc6.timestamp = badonly;
        }
    }
}

bool dht_bootstrap(DHT *dht, const Logger *log, const Mono_Time *mono_time,
                   Networking_Core *net, const IP_Port *ip_port,
                   const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE])
{
    if (pk_equal(public_key, dht->self_public_key)) {
        return true;
    }

    uint8_t self_pk[CRYPTO_PUBLIC_KEY_SIZE] = {0};
    memcpy(self_pk, dht->self_public_key, CRYPTO_PUBLIC_KEY_SIZE);
    return dht_send_nodes_request(dht, log, mono_time, net, ip_port, public_key, self_pk);
}

bool dht_bootstrap_from_address(DHT *dht, const Logger *log, const Mono_Time *mono_time,
                                Networking_Core *net, const char *address,
                                bool ipv6enabled, bool dns_enabled,
                                uint16_t port, const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE])
{
    IP_Port ip_port_v64 = {0};
    IP *ip_extra = nullptr;
    IP_Port ip_port_v4 = {0};
    ip_init(&ip_port_v64.ip, ipv6enabled);

    if (ipv6enabled) {
        ip_port_v64.ip.type = IP_TYPE_UNSPEC;
        ip_reset(&ip_port_v4.ip);
        ip_extra = &ip_port_v4.ip;
    }

    if (addr_resolve_or_parse_ip(dht->ns, dht->mem, address, &ip_port_v64.ip, ip_extra, dns_enabled)) {
        ip_port_v64.port = port;
        dht_bootstrap(dht, log, mono_time, net, &ip_port_v64, public_key);

        if ((ip_extra != nullptr) && ip_isset(ip_extra)) {
            ip_port_v4.port = port;
            dht_bootstrap(dht, log, mono_time, net, &ip_port_v4, public_key);
        }

        return true;
    }

    return false;
}

int route_packet(const DHT *dht, Networking_Core *net, const Logger *log,
                 const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE],
                 const uint8_t *TOX_COUNTED_BY(length) packet, uint16_t length)
{
    for (uint32_t i = 0; i < LCLIENT_LIST; ++i) {
        if (pk_equal(public_key, dht->close_clientlist[i].public_key)) {
            const Client_data *const client = &dht->close_clientlist[i];

            if (ip_isset(&client->assoc6.ip_port.ip)) {
                return sendpacket(net, log, &client->assoc6.ip_port, packet, length);
            }
            if (ip_isset(&client->assoc4.ip_port.ip)) {
                return sendpacket(net, log, &client->assoc4.ip_port, packet, length);
            }

            break;
        }
    }

    return -1;
}

static int friend_iplist(const DHT *_Nonnull dht, const Mono_Time *_Nonnull mono_time,
                         IP_Port ip_portlist[_Nonnull MAX_FRIEND_CLIENTS], uint16_t friend_num)
{
    if (dht->friends == nullptr || friend_num >= dht->num_friends) {
        return -1;
    }

    const DHT_Friend *const dht_friend = &dht->friends[friend_num];
    IP_Port ipv4s[MAX_FRIEND_CLIENTS] = {0};
    int num_ipv4s = 0;
    IP_Port ipv6s[MAX_FRIEND_CLIENTS] = {0};
    int num_ipv6s = 0;

    for (size_t i = 0; i < MAX_FRIEND_CLIENTS; ++i) {
        const Client_data *const client = &dht_friend->client_list[i];

        if (ip_isset(&client->assoc4.ret_ip_port.ip)
                && !mono_time_is_timeout(mono_time, client->assoc4.ret_timestamp, BAD_NODE_TIMEOUT)) {
            ipv4s[num_ipv4s] = client->assoc4.ret_ip_port;
            ++num_ipv4s;
        }

        if (ip_isset(&client->assoc6.ret_ip_port.ip)
                && !mono_time_is_timeout(mono_time, client->assoc6.ret_timestamp, BAD_NODE_TIMEOUT)) {
            ipv6s[num_ipv6s] = client->assoc6.ret_ip_port;
            ++num_ipv6s;
        }

        if (pk_equal(client->public_key, dht_friend->public_key)) {
            if (!assoc_timeout(dht->cur_time, &client->assoc6)
                    || !assoc_timeout(dht->cur_time, &client->assoc4)) {
                return 0;
            }
        }
    }

    if (num_ipv6s >= num_ipv4s) {
        for (int i = 0; i < num_ipv6s; ++i) {
            ip_portlist[i] = ipv6s[i];
        }
        return num_ipv6s;
    }

    for (int i = 0; i < num_ipv4s; ++i) {
        ip_portlist[i] = ipv4s[i];
    }
    return num_ipv4s;
}

static bool assoc_returned(const Mono_Time *_Nonnull mono_time, const IPPTsPng *_Nonnull assoc)
{
    return ip_isset(&assoc->ret_ip_port.ip)
           && !mono_time_is_timeout(mono_time, assoc->ret_timestamp, BAD_NODE_TIMEOUT);
}

static bool send_packet_to_assoc(const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
                                 Networking_Core *_Nonnull net, const IPPTsPng *_Nonnull assoc,
                                 const Net_Packet *_Nonnull packet)
{
    if (!assoc_returned(mono_time, assoc)) {
        return false;
    }

    const int retval = sendpacket(net, log, &assoc->ip_port, packet->data, packet->length);
    return retval >= 0 && (uint32_t)retval == packet->length;
}

uint32_t route_to_friend(const DHT *dht, const Logger *log, const Mono_Time *mono_time,
                         Networking_Core *net, const uint8_t friend_id[CRYPTO_PUBLIC_KEY_SIZE],
                         const Net_Packet *packet)
{
    const uint32_t num = index_of_friend_pk(dht->friends, dht->num_friends, friend_id);

    if (num == UINT32_MAX || dht->friends == nullptr) {
        return 0;
    }

    IP_Port ip_list[MAX_FRIEND_CLIENTS] = {0};
    const int ip_num = friend_iplist(dht, mono_time, ip_list, (uint16_t)num);

    if (ip_num < (int)(MAX_FRIEND_CLIENTS / 4U)) {
        return 0;
    }

    const DHT_Friend *const dht_friend = &dht->friends[num];
    uint32_t sent = 0;

    for (uint32_t i = 0; i < MAX_FRIEND_CLIENTS; ++i) {
        const Client_data *const client = &dht_friend->client_list[i];

        if (send_packet_to_assoc(log, mono_time, net, &client->assoc4, packet)
                || send_packet_to_assoc(log, mono_time, net, &client->assoc6, packet)) {
            ++sent;
        }
    }

    return sent;
}

static uint32_t routeone_to_friend(const DHT *_Nonnull dht, const Logger *_Nonnull log,
                                   const Mono_Time *_Nonnull mono_time, Networking_Core *_Nonnull net,
                                   const uint8_t friend_id[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                   const Net_Packet *_Nonnull packet)
{
    const uint32_t num = index_of_friend_pk(dht->friends, dht->num_friends, friend_id);

    if (num == UINT32_MAX || dht->friends == nullptr) {
        return 0;
    }

    const DHT_Friend *const dht_friend = &dht->friends[num];
    IP_Port ip_list[MAX_FRIEND_CLIENTS * 2U] = {0};
    uint32_t n = 0;

    for (uint32_t i = 0; i < MAX_FRIEND_CLIENTS; ++i) {
        const Client_data *const client = &dht_friend->client_list[i];

        if (assoc_returned(mono_time, &client->assoc4)) {
            ip_list[n] = client->assoc4.ip_port;
            ++n;
        }

        if (assoc_returned(mono_time, &client->assoc6)) {
            ip_list[n] = client->assoc6.ip_port;
            ++n;
        }
    }

    if (n == 0) {
        return 0;
    }

    const uint32_t rand_idx = random_range_u32(dht->rng, n);
    const int retval = sendpacket(net, log, &ip_list[rand_idx], packet->data, packet->length);

    return (retval >= 0 && (unsigned int)retval == packet->length) ? 1 : 0;
}

static bool send_nat_ping(const DHT *_Nonnull dht, const Logger *_Nonnull log,
                          const Mono_Time *_Nonnull mono_time, Networking_Core *_Nonnull net,
                          const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE], uint64_t ping_id, uint8_t type)
{
    uint8_t data[sizeof(uint64_t) + 1] = {0};
    uint8_t packet_data[MAX_CRYPTO_REQUEST_SIZE] = {0};

    data[0] = type;
    memcpy(data + 1, &ping_id, sizeof(uint64_t));
    const int len = create_request(
                        dht->mem, dht->rng, dht->self_public_key, dht->self_secret_key, packet_data, public_key,
                        data, sizeof(uint64_t) + 1, CRYPTO_PACKET_NAT_PING);

    if (len < 0) {
        return false;
    }

    assert(len <= UINT16_MAX);
    uint32_t num = 0;
    const Net_Packet packet = {packet_data, (uint16_t)len};

    if (type == 0) {
        num = route_to_friend(dht, log, mono_time, net, public_key, &packet);
    } else if (type == 1) {
        num = routeone_to_friend(dht, log, mono_time, net, public_key, &packet);
    }

    return num != 0;
}

static int handle_nat_ping(DHT *_Nonnull dht, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
                           Networking_Core *_Nonnull net,
                           const uint8_t source_pubkey[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                           const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length)
{
    if (length != sizeof(uint64_t) + 1 || dht->friends == nullptr) {
        return 1;
    }

    uint64_t ping_id = 0;
    memcpy(&ping_id, packet + 1, sizeof(uint64_t));

    const uint32_t friendnumber = index_of_friend_pk(dht->friends, dht->num_friends, source_pubkey);

    if (friendnumber == UINT32_MAX) {
        return 1;
    }

    DHT_Friend *const dht_friend = &dht->friends[friendnumber];

    if (packet[0] == NAT_PING_REQUEST) {
        send_nat_ping(dht, log, mono_time, net, source_pubkey, ping_id, NAT_PING_RESPONSE);
        dht_friend->nat.recv_nat_ping_timestamp = mono_time_get(mono_time);
        return 0;
    }

    if (packet[0] == NAT_PING_RESPONSE) {
        if (dht_friend->nat.nat_ping_id == ping_id) {
            dht_friend->nat.nat_ping_id = random_u64(dht->rng);
            dht_friend->nat.hole_punching = true;
            return 0;
        }
    }

    return 1;
}

static IP nat_commonip(const IP_Port *_Nonnull TOX_COUNTED_BY(len) ip_portlist, uint16_t len, uint16_t min_num)
{
    IP zero = {0};

    if (len > MAX_FRIEND_CLIENTS) {
        return zero;
    }

    uint16_t numbers[MAX_FRIEND_CLIENTS] = {0};

    for (uint32_t i = 0; i < len; ++i) {
        for (uint32_t j = 0; j < len; ++j) {
            if (ip_equal(&ip_portlist[i].ip, &ip_portlist[j].ip)) {
                ++numbers[i];
            }
        }

        if (numbers[i] >= min_num) {
            return ip_portlist[i].ip;
        }
    }

    return zero;
}

static uint16_t nat_getports(uint16_t *_Nonnull TOX_COUNTED_BY(len) portlist,
                             const IP_Port *_Nonnull TOX_COUNTED_BY(len) ip_portlist,
                             uint16_t len, const IP *_Nonnull ip)
{
    uint16_t num = 0;

    for (uint32_t i = 0; i < len; ++i) {
        if (ip_equal(&ip_portlist[i].ip, ip)) {
            portlist[num] = net_ntohs(ip_portlist[i].port);
            ++num;
        }
    }

    return num;
}

static void punch_holes(DHT *_Nonnull dht, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
                        Networking_Core *_Nonnull net, const IP *_Nonnull ip,
                        const uint16_t *_Nonnull TOX_COUNTED_BY(numports) port_list, uint16_t numports,
                        uint16_t friend_num)
{
    if (!dht->hole_punching_enabled || dht->friends == nullptr || friend_num >= dht->num_friends) {
        return;
    }

    if (numports > MAX_FRIEND_CLIENTS || numports == 0) {
        return;
    }

    uint8_t friend_pk[CRYPTO_PUBLIC_KEY_SIZE] = {0};
    memcpy(friend_pk, dht->friends[friend_num].public_key, CRYPTO_PUBLIC_KEY_SIZE);

    const uint16_t first_port = port_list[0];
    uint16_t port_candidate = 0;

    for (port_candidate = 0; port_candidate < numports; ++port_candidate) {
        if (first_port != port_list[port_candidate]) {
            break;
        }
    }

    Ping *p = TOX_TAKE(dht->ping);
    if (p == nullptr) {
        return;
    }

    if (port_candidate == numports) {
        IP_Port pinging = {0};
        ip_copy(&pinging.ip, ip);
        pinging.port = net_htons(first_port);
        ping_send_request(p, log, mono_time, dht, net, &pinging, friend_pk);
    } else {
        uint16_t i = 0;
        const uint32_t base_idx = dht->friends[friend_num].nat.punching_index;
        for (i = 0; i < MAX_PUNCHING_PORTS; ++i) {
            const uint32_t it = i + base_idx;
            const int8_t sign = (it % 2U != 0) ? -1 : 1;
            const uint32_t delta = (uint32_t)(sign * (int32_t)(it / (2U * numports)));
            const uint32_t index = (it / 2U) % numports;
            const uint16_t port = (uint16_t)(port_list[index] + delta);
            IP_Port pinging = {0};
            ip_copy(&pinging.ip, ip);
            pinging.port = net_htons(port);
            ping_send_request(p, log, mono_time, dht, net, &pinging, friend_pk);
        }

        if (dht->friends != nullptr && friend_num < dht->num_friends) {
            dht->friends[friend_num].nat.punching_index += i;
        }
    }

    if (dht->friends != nullptr && friend_num < dht->num_friends && dht->friends[friend_num].nat.tries > MAX_NORMAL_PUNCHING_TRIES) {
        IP_Port pinging = {0};
        ip_copy(&pinging.ip, ip);

        uint16_t i = 0;
        const uint32_t base_idx2 = dht->friends[friend_num].nat.punching_index2;
        for (i = 0; i < MAX_PUNCHING_PORTS; ++i) {
            const uint32_t it = i + base_idx2;
            const uint16_t port = 1024;
            pinging.port = net_htons((uint16_t)(port + it));
            ping_send_request(p, log, mono_time, dht, net, &pinging, friend_pk);
        }

        if (dht->friends != nullptr && friend_num < dht->num_friends) {
            dht->friends[friend_num].nat.punching_index2 += i - (MAX_PUNCHING_PORTS / 2U);
        }
    }

    if (dht->friends != nullptr && friend_num < dht->num_friends) {
        ++dht->friends[friend_num].nat.tries;
    }

    put_ping(dht, p);
}

static uint32_t punch_interval(const NAT *_Nonnull nat)
{
    uint32_t interval = PUNCH_INTERVAL;

    for (uint32_t i = MAX_NORMAL_PUNCHING_TRIES; i < nat->tries && interval < MAX_PUNCH_INTERVAL; ++i) {
        interval *= 2U;
    }

    return min_u32(interval, MAX_PUNCH_INTERVAL);
}

static void reset_punching(NAT *_Nonnull nat)
{
    nat->tries = 0;
    nat->punching_index = 0;
    nat->punching_index2 = 0;
}

static bool update_last_addresses(Last_Addresses *_Nonnull last, const IP *_Nonnull ip)
{
    IP *const last_ip = ip->type == IP_TYPE_V6 ? &last->ipv6 : &last->ipv4;

    if (!ip_isset(ip) || ip_equal(ip, last_ip)) {
        return false;
    }

    *last_ip = *ip;
    return true;
}

static void do_nat(DHT *_Nonnull dht, const Logger *_Nonnull log,
                   const Mono_Time *_Nonnull mono_time, Networking_Core *_Nonnull net)
{
    const uint64_t temp_time = mono_time_get(mono_time);
    IP_Port self = {0};

    if (ipport_self_copy(dht, &self) == 1 && update_last_addresses(&dht->last_self_addresses, &self.ip)) {
        if (dht->friends != nullptr) {
            for (uint16_t i = 0; i < dht->num_friends; ++i) {
                reset_punching(&dht->friends[i].nat);
            }
        }
    }

    for (uint16_t i = 0; i < dht->num_friends; ++i) {
        if (dht->friends == nullptr) {
            break;
        }
        IP_Port ip_list[MAX_FRIEND_CLIENTS] = {0};
        const int num = friend_iplist(dht, mono_time, ip_list, i);

        if (num == 0) {
            reset_punching(&dht->friends[i].nat);
        }

        if (num < (int)(MAX_FRIEND_CLIENTS / 2U)) {
            continue;
        }

        const IP ip = nat_commonip(ip_list, (uint16_t)num, (uint16_t)(MAX_FRIEND_CLIENTS / 2U));

        if (update_last_addresses(&dht->friends[i].nat.last_addresses, &ip)) {
            reset_punching(&dht->friends[i].nat);
        }

        const bool friend_is_punching = dht->friends[i].nat.recv_nat_ping_timestamp + PUNCH_INTERVAL * 2U >= temp_time;
        const uint32_t interval = punch_interval(&dht->friends[i].nat);
        const uint32_t join_interval = max_u32(PUNCH_INTERVAL, interval / 2U);

        if (dht->friends[i].nat.nat_ping_timestamp + (friend_is_punching ? join_interval : interval) < temp_time) {
            uint8_t pk[CRYPTO_PUBLIC_KEY_SIZE] = {0};
            memcpy(pk, dht->friends[i].public_key, CRYPTO_PUBLIC_KEY_SIZE);
            const uint64_t npid = dht->friends[i].nat.nat_ping_id;
            send_nat_ping(dht, log, mono_time, net, pk, npid, NAT_PING_REQUEST);
            dht->friends[i].nat.nat_ping_timestamp = temp_time;
        }

        if (dht->friends[i].nat.hole_punching && friend_is_punching && ip_isset(&ip)
                && dht->friends[i].nat.punching_timestamp + join_interval < temp_time) {
            if (dht->friends[i].nat.punching_timestamp + PUNCH_RESET_TIME < temp_time) {
                reset_punching(&dht->friends[i].nat);
            }

            uint16_t port_list[MAX_FRIEND_CLIENTS] = {0};
            const uint16_t numports = nat_getports(port_list, ip_list, (uint16_t)num, &ip);
            punch_holes(dht, log, mono_time, net, &ip, port_list, numports, i);

            if (dht->friends != nullptr && i < dht->num_friends) {
                dht->friends[i].nat.punching_timestamp = temp_time;
                dht->friends[i].nat.hole_punching = false;
            }
        }
    }
}

static uint16_t list_nodes(const Random *_Nonnull rng,
                           const Client_data *_Nonnull TOX_COUNTED_BY(length) list, size_t length,
                           uint64_t cur_time,
                           Node_format *_Nonnull TOX_COUNTED_BY(max_num) nodes, uint16_t max_num)
{
    if (max_num == 0) {
        return 0;
    }

    uint16_t count = 0;

    for (size_t i = length; i != 0; --i) {
        const IPPTsPng *assoc = nullptr;

        if (!assoc_timeout(cur_time, &list[i - 1].assoc4)) {
            assoc = &list[i - 1].assoc4;
        }

        if (!assoc_timeout(cur_time, &list[i - 1].assoc6)) {
            if (assoc == nullptr || (random_u08(rng) % 2) != 0) {
                assoc = &list[i - 1].assoc6;
            }
        }

        if (assoc != nullptr) {
            memcpy(nodes[count].public_key, list[i - 1].public_key, CRYPTO_PUBLIC_KEY_SIZE);
            nodes[count].ip_port = assoc->ip_port;
            nodes[count].transport = TRANSPORT_UDP;
            ++count;

            if (count >= max_num) {
                return count;
            }
        }
    }

    return count;
}

uint16_t randfriends_nodes(const DHT *dht, Node_format *TOX_COUNTED_BY(max_num) nodes, uint16_t max_num)
{
    if (max_num == 0 || dht->friends == nullptr || dht->num_friends < DHT_FAKE_FRIEND_NUMBER) {
        return 0;
    }

    uint16_t count = 0;
    const uint32_t r = random_u32(dht->rng);

    for (uint32_t i = 0; i < DHT_FAKE_FRIEND_NUMBER; ++i) {
        count += list_nodes(dht->rng, dht->friends[(i + r) % DHT_FAKE_FRIEND_NUMBER].client_list,
                            MAX_FRIEND_CLIENTS, dht->cur_time,
                            nodes + count, (uint16_t)(max_num - count));

        if (count >= max_num) {
            break;
        }
    }

    return count;
}

uint16_t closelist_nodes(const DHT *dht, Node_format *TOX_COUNTED_BY(max_num) nodes, uint16_t max_num)
{
    return list_nodes(dht->rng, dht->close_clientlist, LCLIENT_LIST, dht->cur_time, nodes, max_num);
}

uint16_t dht_far_nodes(const DHT *dht, Node_format nodes[DHT_NUM_FAR_NODES])
{
    return list_nodes(dht->rng, dht->close_clientlist, DHT_NUM_FAR_NODES, dht->cur_time, nodes, DHT_NUM_FAR_NODES);
}

int dht_handle_crypto_packet(DHT *dht, const Logger *log, const Mono_Time *mono_time,
                             Networking_Core *net, const IP_Port *source,
                             const uint8_t *TOX_COUNTED_BY(length) packet, uint16_t length,
                             DHT_Crypto_Packet *out_crypto)
{
    memset(out_crypto, 0, sizeof(*out_crypto));

    if (length == 0 || packet[0] != NET_PACKET_CRYPTO) {
        return 1;
    }

    if (length <= CRYPTO_PUBLIC_KEY_SIZE * 2U + CRYPTO_NONCE_SIZE + 1U + CRYPTO_MAC_SIZE ||
            length > MAX_CRYPTO_REQUEST_SIZE + CRYPTO_MAC_SIZE) {
        return 1;
    }

    if (pk_equal(packet + 1, dht->self_public_key)) {
        uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE] = {0};
        uint8_t data[MAX_CRYPTO_REQUEST_SIZE] = {0};
        uint8_t number = 0;
        const int len = handle_request(dht->mem, dht->self_public_key, dht->self_secret_key, public_key,
                                       data, &number, packet, length);

        if (len <= 0) {
            return 1;
        }

        if (number == CRYPTO_PACKET_NAT_PING) {
            return handle_nat_ping(dht, log, mono_time, net, public_key, data, (uint16_t)len);
        }

        out_crypto->has_packet = true;
        out_crypto->request_id = number;
        out_crypto->source = *source;
        memcpy(out_crypto->source_pubkey, public_key, CRYPTO_PUBLIC_KEY_SIZE);
        out_crypto->length = (uint16_t)len;
        memcpy(out_crypto->data, data, (size_t)len);
        return 0;
    }

    const int retval = route_packet(dht, net, log, packet + 1, packet, length);
    return (retval >= 0 && (unsigned int)retval == length) ? 0 : 1;
}

int dht_handle_lan_discovery(DHT *dht, const Logger *log, const Mono_Time *mono_time,
                             Networking_Core *net, const IP_Port *source,
                             const uint8_t *TOX_COUNTED_BY(length) packet, uint16_t length)
{
    if (!dht->lan_discovery_enabled || !ip_is_lan(&source->ip) || length != CRYPTO_PUBLIC_KEY_SIZE + 1) {
        return 1;
    }

    dht_bootstrap(dht, log, mono_time, net, source, packet + 1);
    return 0;
}

DHT *TOX_OWNED _Nullable new_dht(
    const Logger *log, const Memory *TOX_STATIC mem, const Memory *secure_mem,
    const Random *TOX_STATIC rng, const Network *TOX_STATIC ns,
    const Mono_Time *mono_time, bool hole_punching_enabled, bool lan_discovery_enabled)
{
    DHT *const dht = (DHT *)calloc(1, sizeof(DHT));

    if (dht == nullptr) {
        LOGGER_ERROR(log, "failed to allocate DHT struct (%lu bytes)", (unsigned long)sizeof(DHT));
        return nullptr;
    }

    dht->ns = ns;
    dht->cur_time = mono_time_get(mono_time);
    dht->rng = rng;
    uint8_t self_pk[CRYPTO_PUBLIC_KEY_SIZE] = {0};
    uint8_t self_sk[CRYPTO_SECRET_KEY_SIZE] = {0};
    crypto_new_keypair(rng, self_pk, self_sk);

    dht->ping = ping_new(mem, rng);
    dht->shared_keys_recv = shared_key_cache_new(log, mono_time, mem, secure_mem, self_sk, KEYS_TIMEOUT, MAX_KEYS_PER_SLOT);
    dht->shared_keys_sent = shared_key_cache_new(log, mono_time, mem, secure_mem, self_sk, KEYS_TIMEOUT, MAX_KEYS_PER_SLOT);
    dht->dht_ping_array = ping_array_new(mem, DHT_PING_ARRAY_SIZE, PING_TIMEOUT);

    memcpy(dht->self_public_key, self_pk, CRYPTO_PUBLIC_KEY_SIZE);
    memcpy(dht->self_secret_key, self_sk, CRYPTO_SECRET_KEY_SIZE);
    crypto_memzero(self_sk, sizeof(self_sk));

    dht->mem = mem;
    dht->hole_punching_enabled = hole_punching_enabled;
    dht->lan_discovery_enabled = lan_discovery_enabled;

    if (dht->ping == nullptr || dht->shared_keys_recv == nullptr ||
            dht->shared_keys_sent == nullptr || dht->dht_ping_array == nullptr) {
        LOGGER_ERROR(log, "failed to initialise DHT components");
        kill_dht(dht);
        return nullptr;
    }

    for (uint32_t i = 0; i < DHT_FAKE_FRIEND_NUMBER; ++i) {
        uint8_t random_public_key_bytes[CRYPTO_PUBLIC_KEY_SIZE] = {0};
        uint8_t random_secret_key_bytes[CRYPTO_SECRET_KEY_SIZE] = {0};

        crypto_new_keypair(rng, random_public_key_bytes, random_secret_key_bytes);
        crypto_memzero(random_secret_key_bytes, sizeof(random_secret_key_bytes));

        uint32_t token = 0;
        if (dht_addfriend(dht, random_public_key_bytes, false, 0, &token) != 0) {
            LOGGER_ERROR(log, "failed to add initial random seed DHT friends");
            kill_dht(dht);
            return nullptr;
        }
    }

    if (dht->num_friends != DHT_FAKE_FRIEND_NUMBER) {
        LOGGER_ERROR(log, "the RNG provided seems to be broken: it generated the same keypair twice");
        kill_dht(dht);
        return nullptr;
    }

    return dht;
}

void do_dht(DHT *dht, const Logger *log, const Mono_Time *mono_time, Networking_Core *net)
{
    const uint64_t cur_time = mono_time_get(mono_time);

    if (dht->cur_time == cur_time) {
        return;
    }

    dht->cur_time = cur_time;

    if (dht->num_loaded_nodes > 0) {
        dht_connect_after_load(dht, log, mono_time, net);
    }

    do_close(dht, log, mono_time, net);
    do_dht_friends(dht, log, mono_time, net);
    do_nat(dht, log, mono_time, net);

    Ping *p = TOX_TAKE(dht->ping);
    if (p != nullptr) {
        ping_iterate(p, log, mono_time, dht, net);
        put_ping(dht, p);
    }
}

void kill_dht(DHT *TOX_OWNED _Nullable dht)
{
    if (dht == nullptr) {
        return;
    }

    crypto_memzero(dht->self_secret_key, sizeof(dht->self_secret_key));

    shared_key_cache_free(TOX_TAKE(dht->shared_keys_recv));
    shared_key_cache_free(TOX_TAKE(dht->shared_keys_sent));
    ping_array_kill(TOX_TAKE(dht->dht_ping_array));
    ping_kill(dht->mem, TOX_TAKE(dht->ping));

    DHT_Friend *friends = TOX_TAKE(dht->friends);
    TOX_SET(dht->friends, dht->num_friends, nullptr, 0);
    free(friends);

    Node_format *loaded = TOX_TAKE(dht->loaded_nodes);
    TOX_SET(dht->loaded_nodes, dht->num_loaded_nodes, nullptr, 0);
    free(loaded);

    free(dht);
}

#define DHT_STATE_COOKIE_GLOBAL 0x159000dU
#define DHT_STATE_COOKIE_TYPE      0x11ceU
#define DHT_STATE_TYPE_NODES       4U

#define MAX_SAVED_DHT_NODES (((DHT_FAKE_FRIEND_NUMBER * MAX_FRIEND_CLIENTS) + LCLIENT_LIST) * 2U)

static bool node_in_client_list(const Client_data *_Nonnull TOX_COUNTED_BY(length) list, uint32_t length,
                                const Node_format *_Nonnull node)
{
    for (uint32_t i = 0; i < length; ++i) {
        if (!pk_equal(list[i].public_key, node->public_key)) {
            continue;
        }

        if (list[i].assoc4.timestamp != 0 && ipport_equal(&list[i].assoc4.ip_port, &node->ip_port)) {
            return true;
        }

        if (list[i].assoc6.timestamp != 0 && ipport_equal(&list[i].assoc6.ip_port, &node->ip_port)) {
            return true;
        }
    }
    return false;
}

static bool node_in_list(const Node_format *_Nonnull TOX_COUNTED_BY(length) list, uint32_t length,
                         const Node_format *_Nonnull node)
{
    for (uint32_t i = 0; i < length; ++i) {
        if (pk_equal(list[i].public_key, node->public_key) &&
                ipport_equal(&list[i].ip_port, &node->ip_port)) {
            return true;
        }
    }
    return false;
}

static bool node_in_dht_lists(const DHT *_Nonnull dht, uint32_t num_friends, const Node_format *_Nonnull node)
{
    if (node_in_client_list(dht->close_clientlist, LCLIENT_LIST, node)) {
        return true;
    }

    if (dht->friends != nullptr) {
        for (uint32_t i = 0; i < num_friends && i < dht->num_friends; ++i) {
            if (node_in_client_list(dht->friends[i].client_list, MAX_FRIEND_CLIENTS, node)) {
                return true;
            }
        }
    }

    return false;
}

static void record_saved_node(const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                              const IP_Port *_Nonnull ipport,
                              Node_format *_Nullable TOX_COUNTED_BY_OR_NULL(max_nodes) out_nodes,
                              uint32_t max_nodes, uint32_t *_Nonnull out_count,
                              uint32_t *_Nullable out_packed_size)
{
    if (out_packed_size != nullptr) {
        const int sz = packed_node_size(ipport->ip.type);
        if (sz > 0) {
            *out_packed_size += (uint32_t)sz;
        }
    }

    if (out_nodes != nullptr && *out_count < max_nodes) {
        memcpy(out_nodes[*out_count].public_key, public_key, CRYPTO_PUBLIC_KEY_SIZE);
        out_nodes[*out_count].ip_port = *ipport;
        out_nodes[*out_count].transport = TRANSPORT_UDP;
    }
    ++(*out_count);
}

static uint32_t dht_gather_saved_nodes(const DHT *_Nonnull dht,
                                       Node_format *_Nullable TOX_COUNTED_BY_OR_NULL(max_nodes) out_nodes,
                                       uint32_t max_nodes, uint32_t *_Nullable out_packed_size)
{
    uint32_t entries = 0;

    for (uint32_t i = 0; i < LCLIENT_LIST; ++i) {
        if (dht->close_clientlist[i].assoc4.timestamp != 0) {
            record_saved_node(dht->close_clientlist[i].public_key, &dht->close_clientlist[i].assoc4.ip_port,
                              out_nodes, max_nodes, &entries, out_packed_size);
        }
        if (dht->close_clientlist[i].assoc6.timestamp != 0) {
            record_saved_node(dht->close_clientlist[i].public_key, &dht->close_clientlist[i].assoc6.ip_port,
                              out_nodes, max_nodes, &entries, out_packed_size);
        }
    }

    if (dht->friends != nullptr) {
        for (uint32_t i = 0; i < DHT_FAKE_FRIEND_NUMBER && i < dht->num_friends; ++i) {
            const DHT_Friend *const fr = &dht->friends[i];

            for (uint32_t j = 0; j < MAX_FRIEND_CLIENTS; ++j) {
                const Client_data *const client = &fr->client_list[j];
                if (client->assoc4.timestamp != 0) {
                    Node_format node = empty_node_format;
                    memcpy(node.public_key, client->public_key, CRYPTO_PUBLIC_KEY_SIZE);
                    node.ip_port = client->assoc4.ip_port;
                    if (!node_in_dht_lists(dht, i, &node)) {
                        record_saved_node(client->public_key, &client->assoc4.ip_port,
                                          out_nodes, max_nodes, &entries, out_packed_size);
                    }
                }
                if (client->assoc6.timestamp != 0) {
                    Node_format node = empty_node_format;
                    memcpy(node.public_key, client->public_key, CRYPTO_PUBLIC_KEY_SIZE);
                    node.ip_port = client->assoc6.ip_port;
                    if (!node_in_dht_lists(dht, i, &node)) {
                        record_saved_node(client->public_key, &client->assoc6.ip_port,
                                          out_nodes, max_nodes, &entries, out_packed_size);
                    }
                }
            }
        }
    }

    const uint32_t num_saved_friends = min_u32(DHT_FAKE_FRIEND_NUMBER, dht->num_friends);

    if (dht->loaded_nodes != nullptr) {
        for (uint32_t i = 0; i < dht->num_loaded_nodes && entries < MAX_SAVED_DHT_NODES; ++i) {
            if (node_in_dht_lists(dht, num_saved_friends, &dht->loaded_nodes[i])) {
                continue;
            }
            if (node_in_list(dht->loaded_nodes, i, &dht->loaded_nodes[i])) {
                continue;
            }
            record_saved_node(dht->loaded_nodes[i].public_key, &dht->loaded_nodes[i].ip_port,
                              out_nodes, max_nodes, &entries, out_packed_size);
        }
    }

    return entries;
}

uint32_t dht_size(const DHT *dht)
{
    uint32_t nodes_packed_size = 0;
    dht_gather_saved_nodes(dht, nullptr, 0, &nodes_packed_size);
    return (uint32_t)(sizeof(uint32_t) + STATE_SECTION_HEADER_SIZE + nodes_packed_size);
}

bool dht_save(const DHT *dht, const Logger *log, uint8_t *TOX_COUNTED_BY(length) data, uint32_t length)
{
    const uint32_t headers_size = (uint32_t)(sizeof(uint32_t) + STATE_SECTION_HEADER_SIZE);

    if (length < headers_size) {
        return false;
    }

    host_to_lendian_bytes32(data, DHT_STATE_COOKIE_GLOBAL);
    state_write_section_header(data + sizeof(uint32_t), DHT_STATE_COOKIE_TYPE, 0, 0);

    Node_format *clients = (Node_format *)calloc(MAX_SAVED_DHT_NODES, sizeof(Node_format));

    if (clients == nullptr) {
        LOGGER_ERROR(log, "could not allocate %u nodes", (unsigned int)MAX_SAVED_DHT_NODES);
        return false;
    }

    const uint32_t num_clients = min_u32(dht_gather_saved_nodes(dht, clients, MAX_SAVED_DHT_NODES, nullptr),
                                         MAX_SAVED_DHT_NODES);

    const uint32_t rem = length - headers_size;
    const uint16_t pack_cap = rem > UINT16_MAX ? UINT16_MAX : (uint16_t)rem;
    const int packed_nodes_length = pack_nodes(log, data + headers_size, pack_cap, clients, (uint16_t)num_clients);

    free(clients);

    if (packed_nodes_length < 0) {
        return false;
    }

    state_write_section_header(data + sizeof(uint32_t), DHT_STATE_COOKIE_TYPE, (uint32_t)packed_nodes_length, DHT_STATE_TYPE_NODES);
    return true;
}

#define SAVE_BOOTSTAP_FREQUENCY 8U

int dht_connect_after_load(DHT *dht, const Logger *log, const Mono_Time *mono_time, Networking_Core *net)
{
    if (dht->loaded_nodes == nullptr || dht->num_loaded_nodes == 0) {
        return -1;
    }

    if (dht_non_lan_connected(dht)) {
        Node_format *old = TOX_TAKE(dht->loaded_nodes);
        TOX_SET(dht->loaded_nodes, dht->num_loaded_nodes, nullptr, 0);
        free(old);
        return 0;
    }

    for (uint32_t i = 0; i < dht->num_loaded_nodes && i < SAVE_BOOTSTAP_FREQUENCY; ++i) {
        const unsigned int index = dht->loaded_nodes_index % dht->num_loaded_nodes;
        const Node_format node = dht->loaded_nodes[index];
        dht_bootstrap(dht, log, mono_time, net, &node.ip_port, node.public_key);
        ++dht->loaded_nodes_index;
    }

    return 0;
}

int dht_load(DHT *dht, const Logger *log, const uint8_t *TOX_COUNTED_BY(length) data, uint32_t length)
{
    const uint32_t cookie_len = sizeof(uint32_t);

    if (length <= cookie_len) {
        return -1;
    }

    uint32_t data32 = 0;
    lendian_bytes_to_host32(&data32, data);

    if (data32 != DHT_STATE_COOKIE_GLOBAL) {
        return -1;
    }

    const uint8_t *const body = data + cookie_len;
    const uint32_t body_len = length - cookie_len;
    uint32_t pos = 0;
    State_Section_Span sec = {0};
    bool failed = false;

    while (state_reader_next(log, body, body_len, DHT_STATE_COOKIE_TYPE, &pos, &sec, &failed)) {
        if (sec.offset > body_len || sec.length > body_len - sec.offset) {
            return -1;
        }

        switch (sec.type) {
            case DHT_STATE_TYPE_NODES: {
                if (sec.length == 0 || sec.length > UINT16_MAX) {
                    break;
                }

                Node_format *nodes = (Node_format *)calloc(MAX_SAVED_DHT_NODES, sizeof(Node_format));
                if (nodes == nullptr) {
                    LOGGER_ERROR(log, "could not allocate %u nodes", (unsigned int)MAX_SAVED_DHT_NODES);
                    break;
                }

                const int num = unpack_nodes(nodes, MAX_SAVED_DHT_NODES, nullptr,
                                             body + sec.offset, (uint16_t)sec.length, false);

                if (num <= 0) {
                    free(nodes);
                } else {
                    Node_format *old = TOX_TAKE(dht->loaded_nodes);
                    TOX_SET(dht->loaded_nodes, dht->num_loaded_nodes, nodes, (uint32_t)num);
                    free(old);
                }

                break;
            }

            default: {
                LOGGER_ERROR(log, "Load state (DHT): contains unrecognized part (len %u, type %u)",
                             sec.length, sec.type);
                break;
            }
        }
    }

    return failed ? -1 : 0;
}

bool dht_isconnected(const DHT *dht)
{
    for (uint32_t i = 0; i < LCLIENT_LIST; ++i) {
        const Client_data *const client = &dht->close_clientlist[i];

        if (!assoc_timeout(dht->cur_time, &client->assoc4) ||
                !assoc_timeout(dht->cur_time, &client->assoc6)) {
            return true;
        }
    }

    return false;
}

bool dht_non_lan_connected(const DHT *dht)
{
    for (uint32_t i = 0; i < LCLIENT_LIST; ++i) {
        const Client_data *const client = &dht->close_clientlist[i];

        if (!assoc_timeout(dht->cur_time, &client->assoc4)
                && !ip_is_lan(&client->assoc4.ip_port.ip)) {
            return true;
        }

        if (!assoc_timeout(dht->cur_time, &client->assoc6)
                && !ip_is_lan(&client->assoc6.ip_port.ip)) {
            return true;
        }
    }

    return false;
}

uint16_t dht_get_num_closelist(const DHT *dht)
{
    uint16_t num_valid_close_clients = 0;
    for (uint32_t i = 0; i < LCLIENT_LIST; ++i) {
        const Client_data *const client = dht_get_close_client(dht, i);

        if (!(assoc_timeout(dht->cur_time, &client->assoc4) && assoc_timeout(dht->cur_time, &client->assoc6))) {
            ++num_valid_close_clients;
        }
    }

    return num_valid_close_clients;
}

uint16_t dht_get_num_closelist_announce_capable(const DHT *dht)
{
    uint16_t num_valid_close_clients_with_cap = 0;
    for (uint32_t i = 0; i < LCLIENT_LIST; ++i) {
        const Client_data *const client = dht_get_close_client(dht, i);

        if (!(assoc_timeout(dht->cur_time, &client->assoc4) && assoc_timeout(dht->cur_time, &client->assoc6))
                && client->announce_node) {
            ++num_valid_close_clients_with_cap;
        }
    }

    return num_valid_close_clients_with_cap;
}

unsigned int ipport_self_copy(const DHT *dht, IP_Port *dest)
{
    ipport_reset(dest);

    bool is_lan = false;

    for (uint32_t i = 0; i < LCLIENT_LIST; ++i) {
        const Client_data *client = dht_get_close_client(dht, i);
        const IP_Port *ip_port4 = &client->assoc4.ret_ip_port;

        if (client->assoc4.ret_ip_self && ipport_isset(ip_port4)) {
            ipport_copy(dest, ip_port4);
            is_lan = ip_is_lan(&dest->ip);

            if (!is_lan) {
                break;
            }
        }

        const IP_Port *ip_port6 = &client->assoc6.ret_ip_port;

        if (client->assoc6.ret_ip_self && ipport_isset(ip_port6)) {
            ipport_copy(dest, ip_port6);
            is_lan = ip_is_lan(&dest->ip);

            if (!is_lan) {
                break;
            }
        }
    }

    if (!ipport_isset(dest)) {
        return 0;
    }

    return is_lan ? 2 : 1;
}

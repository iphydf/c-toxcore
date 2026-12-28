/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013 Tox project.
 */

/**
 * Implementation of the announce part of docs/Prevent_Tracking.txt
 */
#include "onion_announce.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include "DHT.h"
#include "LAN_discovery.h"
#include "attributes.h"
#include "ccompat.h"
#include "crypto_core.h"
#include "logger.h"
#include "mem.h"
#include "mono_time.h"
#include "network.h"
#include "onion.h"
#include "shared_key_cache.h"
#include "sort.h"
#include "timed_auth.h"
#include "util.h"

#define PING_ID_TIMEOUT ONION_ANNOUNCE_TIMEOUT

#define ANNOUNCE_REQUEST_MIN_SIZE_RECV (ONION_ANNOUNCE_REQUEST_MIN_SIZE + ONION_RETURN_3)
#define ANNOUNCE_REQUEST_MAX_SIZE_RECV (ONION_ANNOUNCE_REQUEST_MAX_SIZE + ONION_RETURN_3)

/* TODO(Jfreegman): DEPRECATE */
#define ANNOUNCE_REQUEST_SIZE_RECV (ONION_ANNOUNCE_REQUEST_SIZE + ONION_RETURN_3)

#define DATA_REQUEST_MIN_SIZE ONION_DATA_REQUEST_MIN_SIZE
#define DATA_REQUEST_MIN_SIZE_RECV (DATA_REQUEST_MIN_SIZE + ONION_RETURN_3)

#define ONION_MINIMAL_SIZE (ONION_PING_ID_SIZE + CRYPTO_PUBLIC_KEY_SIZE * 2U + ONION_ANNOUNCE_SENDBACK_DATA_LENGTH)

/* Settings for the shared key cache */
#define MAX_KEYS_PER_SLOT 4U
#define KEYS_TIMEOUT 600U

static_assert(ONION_PING_ID_SIZE == CRYPTO_PUBLIC_KEY_SIZE,
              "announce response packets assume that ONION_PING_ID_SIZE is equal to CRYPTO_PUBLIC_KEY_SIZE");

typedef struct Onion_Announce_Entry {
    uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE];
    IP_Port ret_ip_port;
    uint8_t ret[ONION_RETURN_3];
    uint8_t data_public_key[CRYPTO_PUBLIC_KEY_SIZE];
    uint64_t announce_time;
} Onion_Announce_Entry;

struct Onion_Announce {
    const Random *TOX_STATIC _Nonnull rng;
    const Memory *TOX_STATIC _Nonnull mem;
    Onion_Announce_Entry entries[ONION_ANNOUNCE_MAX_ENTRIES];
    uint8_t hmac_key[CRYPTO_HMAC_KEY_SIZE];

    Shared_Key_Cache *TOX_OWNED _Nullable shared_keys_recv;
};

uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(CRYPTO_PUBLIC_KEY_SIZE) onion_announce_entry_public_key(
    Onion_Announce *onion_a, uint32_t entry)
{
    if (entry >= ONION_ANNOUNCE_MAX_ENTRIES) {
        return nullptr;
    }

    return onion_a->entries[entry].public_key;
}

void onion_announce_entry_set_time(Onion_Announce *onion_a, uint32_t entry, uint64_t announce_time)
{
    if (entry >= ONION_ANNOUNCE_MAX_ENTRIES) {
        return;
    }

    onion_a->entries[entry].announce_time = announce_time;
}

int create_announce_request(const Memory *mem, const Random *rng,
                            uint8_t *TOX_COUNTED_BY(max_packet_length) packet, uint16_t max_packet_length,
                            const uint8_t dest_client_id[CRYPTO_PUBLIC_KEY_SIZE],
                            const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE],
                            const uint8_t secret_key[CRYPTO_SECRET_KEY_SIZE],
                            const uint8_t ping_id[ONION_PING_ID_SIZE],
                            const uint8_t client_id[CRYPTO_PUBLIC_KEY_SIZE],
                            const uint8_t data_public_key[CRYPTO_PUBLIC_KEY_SIZE],
                            uint64_t sendback_data)
{
    if (max_packet_length < ONION_ANNOUNCE_REQUEST_MIN_SIZE) {
        return -1;
    }

    uint8_t plain[ONION_PING_ID_SIZE + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_PUBLIC_KEY_SIZE +
                  ONION_ANNOUNCE_SENDBACK_DATA_LENGTH] = {0};
    memcpy(plain, ping_id, ONION_PING_ID_SIZE);
    memcpy(plain + ONION_PING_ID_SIZE, client_id, CRYPTO_PUBLIC_KEY_SIZE);
    memcpy(plain + ONION_PING_ID_SIZE + CRYPTO_PUBLIC_KEY_SIZE, data_public_key, CRYPTO_PUBLIC_KEY_SIZE);
    memcpy(plain + ONION_PING_ID_SIZE + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_PUBLIC_KEY_SIZE, &sendback_data,
           sizeof(sendback_data));

    packet[0] = NET_PACKET_ANNOUNCE_REQUEST_OLD;
    random_nonce(rng, packet + 1);

    const uint32_t ct_offset = 1U + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE;
    const int len = encrypt_data(mem, dest_client_id, secret_key, packet + 1, plain, sizeof(plain),
                                 packet + ct_offset);

    if (len < 0 || (uint32_t)len + ct_offset != ONION_ANNOUNCE_REQUEST_MIN_SIZE) {
        return -1;
    }

    memcpy(packet + 1 + CRYPTO_NONCE_SIZE, public_key, CRYPTO_PUBLIC_KEY_SIZE);

    return (int)ONION_ANNOUNCE_REQUEST_MIN_SIZE;
}

int create_data_request(const Memory *mem, const Random *rng,
                        uint8_t *TOX_COUNTED_BY(max_packet_length) packet, uint16_t max_packet_length,
                        const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE],
                        const uint8_t encrypt_public_key[CRYPTO_PUBLIC_KEY_SIZE],
                        const uint8_t nonce[CRYPTO_NONCE_SIZE],
                        const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length)
{
    if ((uint32_t)DATA_REQUEST_MIN_SIZE + length > max_packet_length) {
        return -1;
    }

    if ((uint32_t)DATA_REQUEST_MIN_SIZE + length > ONION_MAX_DATA_SIZE) {
        return -1;
    }

    packet[0] = NET_PACKET_ONION_DATA_REQUEST;
    memcpy(packet + 1, public_key, CRYPTO_PUBLIC_KEY_SIZE);
    memcpy(packet + 1 + CRYPTO_PUBLIC_KEY_SIZE, nonce, CRYPTO_NONCE_SIZE);

    uint8_t random_public_key[CRYPTO_PUBLIC_KEY_SIZE] = {0};
    uint8_t random_secret_key[CRYPTO_SECRET_KEY_SIZE] = {0};
    crypto_new_keypair(rng, random_public_key, random_secret_key);

    memcpy(packet + 1 + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE, random_public_key, CRYPTO_PUBLIC_KEY_SIZE);

    const uint32_t ct_offset = 1U + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE;
    const int len = encrypt_data(mem, encrypt_public_key, random_secret_key, packet + 1 + CRYPTO_PUBLIC_KEY_SIZE,
                                 data, length, packet + ct_offset);
    crypto_memzero(random_secret_key, sizeof(random_secret_key));

    if (len < 0 || ct_offset + (uint32_t)len != (uint32_t)DATA_REQUEST_MIN_SIZE + length) {
        return -1;
    }

    return (int)(DATA_REQUEST_MIN_SIZE + length);
}

int send_announce_request(
    const Logger *log, const Memory *mem, Networking_Core *net, const Random *rng,
    const Onion_Path *path, const Node_format *dest,
    const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE], const uint8_t secret_key[CRYPTO_SECRET_KEY_SIZE],
    const uint8_t ping_id[ONION_PING_ID_SIZE], const uint8_t client_id[CRYPTO_PUBLIC_KEY_SIZE],
    const uint8_t data_public_key[CRYPTO_PUBLIC_KEY_SIZE], uint64_t sendback_data)
{
    uint8_t request[ONION_ANNOUNCE_REQUEST_MIN_SIZE] = {0};
    int len = create_announce_request(mem, rng, request, sizeof(request), dest->public_key, public_key, secret_key, ping_id,
                                      client_id, data_public_key, sendback_data);

    if (len != (int)sizeof(request)) {
        return -1;
    }

    uint8_t packet[ONION_MAX_PACKET_SIZE] = {0};
    len = create_onion_packet(mem, rng, packet, sizeof(packet), path, &dest->ip_port, request, sizeof(request));

    if (len <= 0 || (uint32_t)len > sizeof(packet)) {
        return -1;
    }

    if (path->dest1.type != DESTINATION_TYPE_UDP) {
        return -1;
    }

    const IP_Port udp_dest = path->dest1.value.udp;

    if (sendpacket(net, log, &udp_dest, packet, (uint16_t)len) != len) {
        return -1;
    }

    return 0;
}

int send_data_request(
    const Logger *log, const Memory *mem, Networking_Core *net, const Random *rng,
    const Onion_Path *path, const IP_Port *dest,
    const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE], const uint8_t encrypt_public_key[CRYPTO_PUBLIC_KEY_SIZE],
    const uint8_t nonce[CRYPTO_NONCE_SIZE],
    const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length)
{
    uint8_t request[ONION_MAX_DATA_SIZE] = {0};
    int len = create_data_request(mem, rng, request, sizeof(request), public_key, encrypt_public_key, nonce, data, length);

    if (len <= 0 || (uint32_t)len > sizeof(request)) {
        return -1;
    }

    uint8_t packet[ONION_MAX_PACKET_SIZE] = {0};
    len = create_onion_packet(mem, rng, packet, sizeof(packet), path, dest, request, (uint16_t)len);

    if (len <= 0 || (uint32_t)len > sizeof(packet)) {
        return -1;
    }

    if (path->dest1.type != DESTINATION_TYPE_UDP) {
        return -1;
    }

    const IP_Port udp_dest = path->dest1.value.udp;

    if (sendpacket(net, log, &udp_dest, packet, (uint16_t)len) != len) {
        return -1;
    }

    return 0;
}

static int in_entries(const Onion_Announce *_Nonnull onion_a, const Mono_Time *_Nonnull mono_time,
                      const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    for (uint32_t i = 0; i < ONION_ANNOUNCE_MAX_ENTRIES; ++i) {
        if (!mono_time_is_timeout(mono_time, onion_a->entries[i].announce_time, ONION_ANNOUNCE_TIMEOUT)
                && pk_equal(onion_a->entries[i].public_key, public_key)) {
            return (int)i;
        }
    }

    return -1;
}

typedef struct TOX_VIEW Onion_Announce_Entry_Cmp {
    const Mono_Time *_Nonnull mono_time;
    const uint8_t *_Nonnull TOX_COUNTED_BY(CRYPTO_PUBLIC_KEY_SIZE) comp_public_key;
} Onion_Announce_Entry_Cmp;

static bool onion_announce_entry_less(const Onion_Announce_Entry_Cmp *_Nonnull cmp,
                                      const Onion_Announce_Entry *_Nonnull entry1,
                                      const Onion_Announce_Entry *_Nonnull entry2)
{
    const bool t1 = mono_time_is_timeout(cmp->mono_time, entry1->announce_time, ONION_ANNOUNCE_TIMEOUT);
    const bool t2 = mono_time_is_timeout(cmp->mono_time, entry2->announce_time, ONION_ANNOUNCE_TIMEOUT);

    if (t1 && t2) {
        return false;
    }

    if (t1) {
        return true;
    }

    if (t2) {
        return false;
    }

    const int closest = id_closest(cmp->comp_public_key, entry1->public_key, entry2->public_key);
    return closest == 2;
}

TOX_DEFINE_MERGE_SORT(onion_announce_entry, Onion_Announce_Entry, Onion_Announce_Entry_Cmp, onion_announce_entry_less)

static void sort_onion_announce_list(const Mono_Time *_Nonnull mono_time,
                                     Onion_Announce_Entry *_Nonnull TOX_COUNTED_BY(length) list, uint32_t length,
                                     const uint8_t comp_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    const Onion_Announce_Entry_Cmp cmp = {
        mono_time,
        comp_public_key,
    };

    onion_announce_entry_merge_sort(list, length, &cmp);
}

static int add_to_entries(Onion_Announce *_Nonnull onion_a, const Mono_Time *_Nonnull mono_time,
                          const DHT *_Nonnull dht, const IP_Port *_Nonnull ret_ip_port,
                          const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                          const uint8_t data_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                          const uint8_t ret[_Nonnull ONION_RETURN_3])
{
    int pos = in_entries(onion_a, mono_time, public_key);

    if (pos == -1) {
        for (uint32_t i = 0; i < ONION_ANNOUNCE_MAX_ENTRIES; ++i) {
            if (mono_time_is_timeout(mono_time, onion_a->entries[i].announce_time, ONION_ANNOUNCE_TIMEOUT)) {
                pos = (int)i;
            }
        }
    }

    if (pos == -1) {
        if (id_closest(dht_get_self_public_key(dht), public_key, onion_a->entries[0].public_key) == 1) {
            pos = 0;
        }
    }

    if (pos < 0 || (uint32_t)pos >= ONION_ANNOUNCE_MAX_ENTRIES) {
        return -1;
    }

    const uint32_t idx = (uint32_t)pos;
    memcpy(onion_a->entries[idx].public_key, public_key, CRYPTO_PUBLIC_KEY_SIZE);
    onion_a->entries[idx].ret_ip_port = *ret_ip_port;
    memcpy(onion_a->entries[idx].ret, ret, ONION_RETURN_3);
    memcpy(onion_a->entries[idx].data_public_key, data_public_key, CRYPTO_PUBLIC_KEY_SIZE);
    onion_a->entries[idx].announce_time = mono_time_get(mono_time);

    sort_onion_announce_list(mono_time, onion_a->entries, ONION_ANNOUNCE_MAX_ENTRIES,
                             dht_get_self_public_key(dht));
    return in_entries(onion_a, mono_time, public_key);
}

static void make_announce_payload_helper(const Onion_Announce *_Nonnull onion_a,
        const uint8_t ping_id[_Nonnull ONION_PING_ID_SIZE],
        uint8_t response[_Nonnull 1 + ONION_PING_ID_SIZE], int index,
        const uint8_t packet_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
        const uint8_t data_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    if (index < 0 || (uint32_t)index >= ONION_ANNOUNCE_MAX_ENTRIES) {
        response[0] = 0;
        memcpy(response + 1, ping_id, ONION_PING_ID_SIZE);
        return;
    }

    const uint32_t idx = (uint32_t)index;

    if (pk_equal(onion_a->entries[idx].public_key, packet_public_key)) {
        if (!pk_equal(onion_a->entries[idx].data_public_key, data_public_key)) {
            response[0] = 0;
            memcpy(response + 1, ping_id, ONION_PING_ID_SIZE);
        } else {
            response[0] = 2;
            memcpy(response + 1, ping_id, ONION_PING_ID_SIZE);
        }
    } else {
        response[0] = 1;
        memcpy(response + 1, onion_a->entries[idx].data_public_key, CRYPTO_PUBLIC_KEY_SIZE);
    }
}

int onion_announce_finish_response(
    const Onion_Announce *onion_a, const Logger *log, Networking_Core *net,
    const IP_Port *source, const Onion_Announce_Pending *pending,
    const uint8_t *TOX_COUNTED_BY_OR_NULL(extra_len) extra_data, uint16_t extra_len)
{
    if (pending->response_prefix_len > ONION_ANNOUNCE_RESPONSE_PREFIX_MAX) {
        return 1;
    }

    const uint32_t total_plain = (uint32_t)pending->response_prefix_len + extra_len;
    const uint32_t header_size = 1U + ONION_ANNOUNCE_SENDBACK_DATA_LENGTH + CRYPTO_NONCE_SIZE;

    if (total_plain + CRYPTO_MAC_SIZE + header_size > ONION_RESPONSE_MAX_DATA_SIZE) {
        return 1;
    }

    uint8_t response[ONION_RESPONSE_MAX_DATA_SIZE] = {0};
    memcpy(response, pending->response_prefix, pending->response_prefix_len);

    if (extra_len > 0) {
        if (extra_data == nullptr) {
            return 1;
        }
        memcpy(response + pending->response_prefix_len, extra_data, extra_len);
    }

    uint8_t nonce[CRYPTO_NONCE_SIZE] = {0};
    random_nonce(onion_a->rng, nonce);

    uint8_t data[ONION_RESPONSE_MAX_DATA_SIZE] = {0};
    const int len = encrypt_data_symmetric(onion_a->mem, pending->shared_key, nonce, response, total_plain,
                                           data + header_size);

    if (len < 0 || (uint32_t)len != total_plain + CRYPTO_MAC_SIZE) {
        LOGGER_ERROR(log, "Failed to encrypt announce response");
        return 1;
    }

    data[0] = pending->response_packet_id;
    memcpy(data + 1, pending->sendback, ONION_ANNOUNCE_SENDBACK_DATA_LENGTH);
    memcpy(data + 1 + ONION_ANNOUNCE_SENDBACK_DATA_LENGTH, nonce, CRYPTO_NONCE_SIZE);

    if (send_onion_response(log, net, source, data, (uint16_t)(header_size + (uint32_t)len),
                            pending->ret) == -1) {
        return 1;
    }

    return 0;
}

static int handle_announce_request_common(
    Onion_Announce *_Nonnull onion_a, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
    const DHT *_Nonnull dht, Networking_Core *_Nonnull net, const IP_Port *_Nonnull source,
    const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length,
    uint8_t response_packet_id, uint16_t plain_size, bool want_node_count,
    Onion_Announce_Pending *_Nullable out_pending)
{
    if (onion_a->shared_keys_recv == nullptr) {
        return 1;
    }

    if (plain_size < ONION_MINIMAL_SIZE || plain_size > ONION_MINIMAL_SIZE + ONION_MAX_EXTRA_DATA_SIZE) {
        return 1;
    }

    const uint32_t ct_offset = 1U + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE;
    if (length < ANNOUNCE_REQUEST_MIN_SIZE_RECV || (uint32_t)plain_size + CRYPTO_MAC_SIZE + ct_offset > length) {
        return 1;
    }

    const uint8_t *packet_public_key = packet + 1 + CRYPTO_NONCE_SIZE;
    const uint8_t *shared_key_ptr = shared_key_cache_lookup(onion_a->shared_keys_recv, log, mono_time, packet_public_key);

    if (shared_key_ptr == nullptr) {
        return 1;
    }

    uint8_t shared_key[CRYPTO_SHARED_KEY_SIZE] = {0};
    memcpy(shared_key, shared_key_ptr, CRYPTO_SHARED_KEY_SIZE);

    uint8_t plain[ONION_MINIMAL_SIZE + ONION_MAX_EXTRA_DATA_SIZE] = {0};
    const int decrypted_len = decrypt_data_symmetric(
                                  onion_a->mem, shared_key, packet + 1,
                                  packet + ct_offset, (uint32_t)plain_size + CRYPTO_MAC_SIZE,
                                  plain);

    if (decrypted_len < 0 || (uint32_t)decrypted_len != plain_size) {
        crypto_memzero(shared_key, sizeof(shared_key));
        return 1;
    }

    const uint16_t ping_id_data_len = CRYPTO_PUBLIC_KEY_SIZE + SIZE_IPPORT;
    uint8_t ping_id_data[CRYPTO_PUBLIC_KEY_SIZE + SIZE_IPPORT] = {0};
    memcpy(ping_id_data, packet_public_key, CRYPTO_PUBLIC_KEY_SIZE);
    const int packed_len = pack_ip_port(log, &ping_id_data[CRYPTO_PUBLIC_KEY_SIZE], SIZE_IPPORT, source);
    if (packed_len < 0 || (uint32_t)packed_len > SIZE_IPPORT) {
        LOGGER_ERROR(log, "failed to pack IP/Port");
        crypto_memzero(shared_key, sizeof(shared_key));
        return 1;
    }
    memzero(&ping_id_data[CRYPTO_PUBLIC_KEY_SIZE + packed_len], SIZE_IPPORT - (uint32_t)packed_len);
    const uint8_t *data_public_key = plain + ONION_PING_ID_SIZE + CRYPTO_PUBLIC_KEY_SIZE;

    int index = -1;

    if (check_timed_auth(mono_time, PING_ID_TIMEOUT, onion_a->hmac_key,
                         ping_id_data, ping_id_data_len, plain)) {
        index = add_to_entries(onion_a, mono_time, dht, source, packet_public_key, data_public_key,
                               packet + (length - ONION_RETURN_3));
    } else {
        index = in_entries(onion_a, mono_time, plain + ONION_PING_ID_SIZE);
    }

    Node_format nodes_list[MAX_SENT_NODES] = {0};
    const int num_nodes_signed =
        get_close_nodes(dht, plain + ONION_PING_ID_SIZE, nodes_list, IP_TYPE_UNSPEC, ip_is_lan(&source->ip), false);

    if (num_nodes_signed < 0 || num_nodes_signed > (int)MAX_SENT_NODES) {
        crypto_memzero(shared_key, sizeof(shared_key));
        return 1;
    }

    const uint32_t num_nodes = (uint32_t)num_nodes_signed;
    const uint16_t nodes_offset = (uint16_t)(1U + ONION_PING_ID_SIZE + (want_node_count ? 1U : 0U));

    Onion_Announce_Pending pending = {0};
    pending.active = false;
    memcpy(pending.shared_key, shared_key, CRYPTO_SHARED_KEY_SIZE);
    crypto_memzero(shared_key, sizeof(shared_key));
    memcpy(pending.sendback, plain + ONION_PING_ID_SIZE + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_PUBLIC_KEY_SIZE,
           ONION_ANNOUNCE_SENDBACK_DATA_LENGTH);
    memcpy(pending.ret, packet + (length - ONION_RETURN_3), ONION_RETURN_3);
    pending.response_packet_id = response_packet_id;
    pending.num_nodes = (uint8_t)num_nodes;

    uint8_t ping_id[TIMED_AUTH_SIZE] = {0};
    generate_timed_auth(mono_time, PING_ID_TIMEOUT, onion_a->hmac_key,
                        ping_id_data, ping_id_data_len, ping_id);

    make_announce_payload_helper(onion_a, ping_id, pending.response_prefix, index, packet_public_key, data_public_key);

    int nodes_length = 0;

    if (num_nodes != 0) {
        nodes_length = pack_nodes(log, &pending.response_prefix[nodes_offset],
                                  (uint16_t)(num_nodes * PACKED_NODE_SIZE_IP6), nodes_list,
                                  (uint16_t)num_nodes);

        if (nodes_length <= 0 || (uint32_t)nodes_length > num_nodes * PACKED_NODE_SIZE_IP6) {
            LOGGER_WARNING(log, "Failed to pack nodes");
            crypto_memzero(pending.shared_key, sizeof(pending.shared_key));
            return 1;
        }
    }

    if (want_node_count) {
        pending.response_prefix[1 + ONION_PING_ID_SIZE] = (uint8_t)num_nodes;
    }

    pending.response_prefix_len = (uint16_t)(nodes_offset + (uint16_t)nodes_length);

    if (out_pending != nullptr) {
        const uint16_t extra_in_len = (uint16_t)(length - ANNOUNCE_REQUEST_MIN_SIZE_RECV);
        if (extra_in_len > ONION_MAX_EXTRA_DATA_SIZE || (uint32_t)ONION_MINIMAL_SIZE + extra_in_len > plain_size) {
            crypto_memzero(pending.shared_key, sizeof(pending.shared_key));
            return 1;
        }
        pending.extra_in_len = extra_in_len;
        if (extra_in_len > 0) {
            memcpy(pending.extra_in, plain + ONION_MINIMAL_SIZE, extra_in_len);
        }
        pending.active = true;
        *out_pending = pending;
        crypto_memzero(pending.shared_key, sizeof(pending.shared_key));
        return 0;
    }

    const int ret = onion_announce_finish_response(onion_a, log, net, source, &pending, nullptr, 0);
    crypto_memzero(pending.shared_key, sizeof(pending.shared_key));
    return ret;
}

int onion_announce_handle_announce_request(
    Onion_Announce *onion_a, const Logger *log, const Mono_Time *mono_time,
    const DHT *dht, Networking_Core *net, const IP_Port *source,
    const uint8_t *TOX_COUNTED_BY(length) packet, uint16_t length,
    Onion_Announce_Pending *out_pending)
{
    if (out_pending != nullptr) {
        out_pending->active = false;
    }

    if (length != ANNOUNCE_REQUEST_MIN_SIZE_RECV) {
        if (length > ANNOUNCE_REQUEST_MAX_SIZE_RECV || length <= ANNOUNCE_REQUEST_MIN_SIZE_RECV) {
            return 1;
        }

        if (out_pending == nullptr) {
            return 1;
        }

        return handle_announce_request_common(
                   onion_a, log, mono_time, dht, net, source, packet, length,
                   NET_PACKET_ANNOUNCE_RESPONSE,
                   (uint16_t)(ONION_MINIMAL_SIZE + (length - ANNOUNCE_REQUEST_MIN_SIZE_RECV)),
                   true, out_pending);
    }

    return handle_announce_request_common(
               onion_a, log, mono_time, dht, net, source, packet, length,
               NET_PACKET_ANNOUNCE_RESPONSE,
               (uint16_t)ONION_MINIMAL_SIZE,
               true, nullptr);
}

int onion_announce_handle_announce_request_old(
    Onion_Announce *onion_a, const Logger *log, const Mono_Time *mono_time,
    const DHT *dht, Networking_Core *net, const IP_Port *source,
    const uint8_t *TOX_COUNTED_BY(length) packet, uint16_t length)
{
    if (length != ANNOUNCE_REQUEST_SIZE_RECV) {
        return 1;
    }

    return handle_announce_request_common(
               onion_a, log, mono_time, dht, net, source, packet, length,
               NET_PACKET_ANNOUNCE_RESPONSE_OLD,
               (uint16_t)ONION_MINIMAL_SIZE,
               false, nullptr);
}

int onion_announce_handle_data_request(
    const Onion_Announce *onion_a, const Logger *log, const Mono_Time *mono_time,
    Networking_Core *net, const IP_Port *source,
    const uint8_t *TOX_COUNTED_BY(length) packet, uint16_t length)
{
    (void)source;

    if (length <= DATA_REQUEST_MIN_SIZE_RECV) {
        return 1;
    }

    if (length > ONION_MAX_PACKET_SIZE) {
        return 1;
    }

    const int index = in_entries(onion_a, mono_time, packet + 1);

    if (index < 0 || (uint32_t)index >= ONION_ANNOUNCE_MAX_ENTRIES) {
        return 1;
    }

    const uint32_t idx = (uint32_t)index;
    const uint16_t data_size = (uint16_t)(length - (CRYPTO_PUBLIC_KEY_SIZE + ONION_RETURN_3));
    uint8_t data[ONION_MAX_PACKET_SIZE] = {0};
    data[0] = NET_PACKET_ONION_DATA_RESPONSE;
    memcpy(data + 1, packet + 1 + CRYPTO_PUBLIC_KEY_SIZE,
           (uint32_t)(length - (1U + CRYPTO_PUBLIC_KEY_SIZE + ONION_RETURN_3)));

    if (send_onion_response(log, net, &onion_a->entries[idx].ret_ip_port, data, data_size,
                            onion_a->entries[idx].ret) == -1) {
        return 1;
    }

    return 0;
}

Onion_Announce *TOX_OWNED _Nullable new_onion_announce(
    const Logger *log, const Memory *TOX_STATIC mem, const Memory *secure_mem,
    const Random *TOX_STATIC rng, const Mono_Time *mono_time, const DHT *dht)
{
    Onion_Announce *onion_a = (Onion_Announce *)calloc(1, sizeof(Onion_Announce));

    if (onion_a == nullptr) {
        return nullptr;
    }

    onion_a->shared_keys_recv = shared_key_cache_new(
                                    log, mono_time, mem, secure_mem, dht_get_self_secret_key(dht),
                                    KEYS_TIMEOUT, MAX_KEYS_PER_SLOT);
    if (onion_a->shared_keys_recv == nullptr) {
        kill_onion_announce(onion_a);
        return nullptr;
    }

    onion_a->rng = rng;
    onion_a->mem = mem;
    new_hmac_key(rng, onion_a->hmac_key);

    return onion_a;
}

void kill_onion_announce(Onion_Announce *TOX_OWNED _Nullable onion_a)
{
    if (onion_a == nullptr) {
        return;
    }

    crypto_memzero(onion_a->hmac_key, CRYPTO_HMAC_KEY_SIZE);
    shared_key_cache_free(TOX_TAKE(onion_a->shared_keys_recv));
    free(onion_a);
}

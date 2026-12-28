/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2020-2026 The TokTok team.
 */

/**
 * "Server side" of the DHT announcements protocol.
 */

#include "announce.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include "DHT.h"
#include "LAN_discovery.h"
#include "attributes.h"
#include "ccompat.h"
#include "crypto_core.h"
#include "forwarding.h"
#include "logger.h"
#include "mem.h"
#include "mono_time.h"
#include "network.h"
#include "shared_key_cache.h"
#include "timed_auth.h"
#include "util.h"

/* Settings for the shared key cache */
#define MAX_KEYS_PER_SLOT 4U
#define KEYS_TIMEOUT 600U

#define ANNOUNCE_TOTAL_ENTRIES (ANNOUNCE_BUCKETS * ANNOUNCE_BUCKET_SIZE)

uint8_t announce_response_of_request_type(uint8_t request_type)
{
    switch (request_type) {
        case NET_PACKET_DATA_SEARCH_REQUEST:
            return NET_PACKET_DATA_SEARCH_RESPONSE;

        case NET_PACKET_DATA_RETRIEVE_REQUEST:
            return NET_PACKET_DATA_RETRIEVE_RESPONSE;

        case NET_PACKET_STORE_ANNOUNCE_REQUEST:
            return NET_PACKET_STORE_ANNOUNCE_RESPONSE;

        default:
            return NET_PACKET_MAX;
    }
}

typedef struct Announce_Entry {
    uint64_t store_until;
    uint8_t data_public_key[CRYPTO_PUBLIC_KEY_SIZE];
    uint8_t *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(length) data;
    uint32_t length;
} Announce_Entry;

struct Announcements {
    const Memory *TOX_STATIC _Nonnull mem;
    const Random *TOX_STATIC _Nonnull rng;
    uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE];

    Shared_Key_Cache *TOX_OWNED _Nullable shared_keys;
    uint8_t hmac_key[CRYPTO_HMAC_KEY_SIZE];

    int32_t synch_offset;
    uint64_t start_time;

    Announce_Entry *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(entries_cap) entries;
    uint32_t entries_cap;
};

void announce_set_synch_offset(Announcements *announce, int32_t synch_offset)
{
    announce->synch_offset = synch_offset;
}

static bool entry_is_empty(const Mono_Time *_Nonnull mono_time, const Announce_Entry *_Nonnull entry)
{
    return mono_time_get(mono_time) >= entry->store_until;
}

static void delete_entry(Announce_Entry *_Nonnull entry)
{
    entry->store_until = 0;
}

/** Return bits (at most 8) from pk starting at index as uint8_t */
static uint8_t truncate_pk_at_index(const uint8_t pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE], uint16_t index, uint16_t bits)
{
    assert(bits < 8);
    const uint8_t i = (uint8_t)(index / 8U);
    const uint8_t j = (uint8_t)(index % 8U);
    return (uint8_t)(((uint8_t)((i < CRYPTO_PUBLIC_KEY_SIZE ? pk[i] : 0U) << j) >> (8U - bits)) |
                     ((i + 1U < CRYPTO_PUBLIC_KEY_SIZE ? pk[i + 1U] : 0U) >> (16U - bits - j)));
}

uint16_t announce_get_bucketnum(const uint8_t base[CRYPTO_PUBLIC_KEY_SIZE],
                                const uint8_t pk[CRYPTO_PUBLIC_KEY_SIZE])
{
    const uint16_t index = (uint16_t)bit_by_bit_cmp(base, pk);

    return (uint16_t)(truncate_pk_at_index(base, (uint16_t)(index + 1U), ANNOUNCE_BUCKET_PREFIX_LENGTH) ^
                      truncate_pk_at_index(pk, (uint16_t)(index + 1U), ANNOUNCE_BUCKET_PREFIX_LENGTH));
}

static uint32_t bucket_base_index(const Announcements *_Nonnull announce,
                                  const uint8_t pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    return (uint32_t)(announce_get_bucketnum(announce->public_key, pk) % ANNOUNCE_BUCKETS) * ANNOUNCE_BUCKET_SIZE;
}

static int get_stored_index(const Announcements *_Nonnull announce, const Mono_Time *_Nonnull mono_time,
                            const uint8_t data_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    if (announce->entries == nullptr || announce->entries_cap < ANNOUNCE_TOTAL_ENTRIES) {
        return -1;
    }

    const uint32_t base = bucket_base_index(announce, data_public_key);

    for (uint32_t i = 0; i < ANNOUNCE_BUCKET_SIZE; ++i) {
        const uint32_t idx = base + i;
        if (pk_equal(announce->entries[idx].data_public_key, data_public_key)) {
            if (entry_is_empty(mono_time, &announce->entries[idx])) {
                break;
            }

            return (int)idx;
        }
    }

    return -1;
}

bool announce_get_stored_data(const Announcements *announce, const Mono_Time *mono_time,
                              const uint8_t data_public_key[CRYPTO_PUBLIC_KEY_SIZE],
                              uint8_t *TOX_COUNTED_BY_OR_NULL(MAX_ANNOUNCEMENT_SIZE) out_data,
                              uint16_t *out_length)
{
    const int idx = get_stored_index(announce, mono_time, data_public_key);

    if (idx < 0 || announce->entries == nullptr || (uint32_t)idx >= announce->entries_cap) {
        return false;
    }

    const Announce_Entry *const entry = &announce->entries[idx];

    if (entry->data == nullptr || entry->length > MAX_ANNOUNCEMENT_SIZE) {
        return false;
    }

    if (out_data != nullptr && entry->length > 0) {
        memcpy(out_data, entry->data, entry->length);
    }

    if (out_length != nullptr) {
        *out_length = (uint16_t)entry->length;
    }

    return true;
}

static int find_entry_slot_index(const Announcements *_Nonnull announce, const Mono_Time *_Nonnull mono_time,
                                 const uint8_t data_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    if (announce->entries == nullptr || announce->entries_cap < ANNOUNCE_TOTAL_ENTRIES) {
        return -1;
    }

    const uint32_t base = bucket_base_index(announce, data_public_key);
    int slot = -1;
    uint16_t min_index = (uint16_t)bit_by_bit_cmp(announce->public_key, data_public_key);

    for (uint32_t i = 0; i < ANNOUNCE_BUCKET_SIZE; ++i) {
        const uint32_t idx = base + i;
        if (pk_equal(announce->entries[idx].data_public_key, data_public_key)) {
            return (int)idx;
        }

        if (entry_is_empty(mono_time, &announce->entries[idx])) {
            slot = (int)idx;
            min_index = 0;
            continue;
        }

        const uint16_t index = (uint16_t)bit_by_bit_cmp(announce->public_key, announce->entries[idx].data_public_key);

        if (index < min_index) {
            slot = (int)idx;
            min_index = index;
        }
    }

    return slot;
}

static bool would_accept_store_request(const Announcements *_Nonnull announce, const Mono_Time *_Nonnull mono_time,
                                       const uint8_t data_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    return find_entry_slot_index(announce, mono_time, data_public_key) >= 0;
}

bool announce_store_data(Announcements *announce, const Mono_Time *mono_time,
                         const uint8_t data_public_key[CRYPTO_PUBLIC_KEY_SIZE],
                         const uint8_t *TOX_COUNTED_BY_OR_NULL(length) data,
                         uint32_t length, uint32_t timeout)
{
    if (length > MAX_ANNOUNCEMENT_SIZE) {
        return false;
    }

    const int slot = find_entry_slot_index(announce, mono_time, data_public_key);

    if (slot < 0 || announce->entries == nullptr || (uint32_t)slot >= announce->entries_cap) {
        return false;
    }

    Announce_Entry *entry = &announce->entries[slot];

    if (length > 0) {
        if (data == nullptr) {
            return false;
        }

        uint8_t *entry_data = (uint8_t *)calloc(length, 1);

        if (entry_data == nullptr) {
            uint8_t *old = TOX_TAKE(entry->data);
            TOX_SET(entry->data, entry->length, nullptr, 0);
            free(old);
            delete_entry(entry);
            return false;
        }

        memcpy(entry_data, data, length);
        uint8_t *old = TOX_TAKE(entry->data);
        TOX_SET(entry->data, entry->length, entry_data, length);
        free(old);
    } else {
        uint8_t *old = TOX_TAKE(entry->data);
        TOX_SET(entry->data, entry->length, nullptr, 0);
        free(old);
    }

    memcpy(entry->data_public_key, data_public_key, CRYPTO_PUBLIC_KEY_SIZE);
    entry->store_until = mono_time_get(mono_time) + timeout;

    return true;
}

static uint32_t calculate_timeout(const Announcements *_Nonnull announce, const Mono_Time *_Nonnull mono_time,
                                  uint32_t requested_timeout)
{
    const uint64_t uptime = mono_time_get(mono_time) - announce->start_time;
    const uint32_t max_announcement_timeout = max_u32(
            (uint32_t)min_u64(
                MAX_MAX_ANNOUNCEMENT_TIMEOUT,
                uptime / MAX_ANNOUNCEMENT_TIMEOUT_UPTIME_RATIO),
            MIN_MAX_ANNOUNCEMENT_TIMEOUT);

    return min_u32(max_announcement_timeout, requested_timeout);
}

#define DATA_SEARCH_TO_AUTH_MAX_SIZE (CRYPTO_PUBLIC_KEY_SIZE * 2U + MAX_PACKED_IPPORT_SIZE + MAX_SENDBACK_SIZE)

static int create_data_search_to_auth(const Logger *_Nonnull logger,
                                      const uint8_t data_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                      const uint8_t requester_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                      const IP_Port *_Nonnull source,
                                      const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(sendback_length) sendback,
                                      uint16_t sendback_length,
                                      uint8_t *_Nonnull TOX_COUNTED_BY(max_length) dest, uint16_t max_length)
{
    if (max_length < DATA_SEARCH_TO_AUTH_MAX_SIZE
            || sendback_length > MAX_SENDBACK_SIZE) {
        return -1;
    }

    memcpy(dest, data_public_key, CRYPTO_PUBLIC_KEY_SIZE);
    memcpy(dest + CRYPTO_PUBLIC_KEY_SIZE, requester_key, CRYPTO_PUBLIC_KEY_SIZE);

    const int ipport_length = pack_ip_port(logger, dest + CRYPTO_PUBLIC_KEY_SIZE * 2, MAX_PACKED_IPPORT_SIZE, source);

    if (ipport_length < 0 || (uint32_t)ipport_length > MAX_PACKED_IPPORT_SIZE) {
        return -1;
    }

    if (sendback_length > 0) {
        if (sendback == nullptr) {
            return -1;
        }
        memcpy(dest + CRYPTO_PUBLIC_KEY_SIZE * 2 + (uint32_t)ipport_length, sendback, sendback_length);
    }

    return (int)(CRYPTO_PUBLIC_KEY_SIZE * 2U + (uint32_t)ipport_length + sendback_length);
}

#define DATA_SEARCH_TIMEOUT 60U

static int create_reply_plain_data_search_request(
    const Announcements *_Nonnull announce, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
    const DHT *_Nonnull dht, const IP_Port *_Nonnull source,
    const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length,
    uint8_t *_Nonnull TOX_COUNTED_BY(reply_max_length) reply, uint16_t reply_max_length,
    const uint8_t *_Nonnull TOX_COUNTED_BY(to_auth_length) to_auth, uint16_t to_auth_length)
{
    if (length != CRYPTO_PUBLIC_KEY_SIZE &&
            length != CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_SHA256_SIZE) {
        return -1;
    }

    const uint8_t *const data_public_key = data;
    const bool has_prev_hash = (length == CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_SHA256_SIZE);

    const uint32_t min_reply_space = CRYPTO_PUBLIC_KEY_SIZE + 1U + CRYPTO_SHA256_SIZE + TIMED_AUTH_SIZE + 1U + 1U;
    if (reply_max_length < min_reply_space) {
        return -1;
    }

    uint16_t pos = 0;

    memcpy(reply + pos, data_public_key, CRYPTO_PUBLIC_KEY_SIZE);
    pos += CRYPTO_PUBLIC_KEY_SIZE;

    const int stored_idx = get_stored_index(announce, mono_time, data_public_key);

    if (stored_idx < 0 || announce->entries == nullptr || (uint32_t)stored_idx >= announce->entries_cap) {
        reply[pos] = 0;
        ++pos;
    } else {
        const Announce_Entry *const stored = &announce->entries[stored_idx];
        reply[pos] = 1;
        ++pos;
        if (stored->data == nullptr) {
            LOGGER_ERROR(log, "Stored data is null for public key.");
            return -1;
        }
        crypto_sha256(reply + pos, stored->data, stored->length);
        pos += CRYPTO_SHA256_SIZE;
    }

    generate_timed_auth(mono_time, DATA_SEARCH_TIMEOUT, announce->hmac_key,
                        to_auth, to_auth_length, reply + pos);
    pos += TIMED_AUTH_SIZE;

    reply[pos] = would_accept_store_request(announce, mono_time, data_public_key) ? 1 : 0;
    ++pos;

    Node_format nodes_list[MAX_SENT_NODES] = {0};
    const int num_nodes = get_close_nodes(dht, data_public_key, nodes_list,
                                          IP_TYPE_UNSPEC, ip_is_lan(&source->ip), true);

    if (num_nodes < 0 || num_nodes > (int)MAX_SENT_NODES) {
        return -1;
    }

    reply[pos] = (uint8_t)num_nodes;
    ++pos;

    const uint16_t nodes_max_length = (uint16_t)(reply_max_length - pos);
    const int nodes_length = pack_nodes(log, reply + pos, nodes_max_length, nodes_list, (uint16_t)num_nodes);

    if (nodes_length < 0 || (uint32_t)nodes_length > nodes_max_length) {
        return -1;
    }

    pos += (uint16_t)nodes_length;

    if (has_prev_hash) {
        uint8_t hash[CRYPTO_SHA256_SIZE] = {0};
        crypto_sha256(hash, reply, pos);

        if (crypto_sha256_eq(hash, data + CRYPTO_PUBLIC_KEY_SIZE)) {
            return CRYPTO_PUBLIC_KEY_SIZE;
        }
    }

    return (int)pos;
}

static int create_reply_plain_data_retrieve_request(
    const Announcements *_Nonnull announce, const Mono_Time *_Nonnull mono_time,
    const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length,
    uint8_t *_Nonnull TOX_COUNTED_BY(reply_max_length) reply, uint16_t reply_max_length,
    const uint8_t *_Nonnull TOX_COUNTED_BY(to_auth_length) to_auth, uint16_t to_auth_length)
{
    if (length != CRYPTO_PUBLIC_KEY_SIZE + 1U + TIMED_AUTH_SIZE) {
        return -1;
    }

    if (data[CRYPTO_PUBLIC_KEY_SIZE] != 0) {
        return -1;
    }

    const uint8_t *const data_public_key = data;
    const uint8_t *const auth = data + CRYPTO_PUBLIC_KEY_SIZE + 1;

    if (!check_timed_auth(mono_time, DATA_SEARCH_TIMEOUT, announce->hmac_key,
                          to_auth, to_auth_length, auth)) {
        return -1;
    }

    const int idx = get_stored_index(announce, mono_time, data_public_key);

    if (idx < 0 || announce->entries == nullptr || (uint32_t)idx >= announce->entries_cap) {
        return -1;
    }

    const Announce_Entry *const entry = &announce->entries[idx];
    if (entry->length > MAX_ANNOUNCEMENT_SIZE) {
        return -1;
    }

    const uint16_t reply_len = (uint16_t)(CRYPTO_PUBLIC_KEY_SIZE + 1U + entry->length);

    if (reply_max_length < reply_len) {
        return -1;
    }

    memcpy(reply, data_public_key, CRYPTO_PUBLIC_KEY_SIZE);
    reply[CRYPTO_PUBLIC_KEY_SIZE] = 1;
    if (entry->length > 0) {
        if (entry->data == nullptr) {
            return -1;
        }
        memcpy(reply + CRYPTO_PUBLIC_KEY_SIZE + 1, entry->data, entry->length);
    }

    return (int)reply_len;
}

static int create_reply_plain_store_announce_request(
    Announcements *_Nonnull announce, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
    const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length,
    uint8_t *_Nonnull TOX_COUNTED_BY(reply_max_length) reply, uint16_t reply_max_length,
    const uint8_t *_Nonnull TOX_COUNTED_BY(to_auth_length) to_auth, uint16_t to_auth_length)
{
    if (announce->shared_keys == nullptr) {
        return -1;
    }

    const uint32_t header_mac = CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE + CRYPTO_MAC_SIZE;
    const uint32_t plain_header = TIMED_AUTH_SIZE + (uint32_t)sizeof(uint32_t) + 1U;

    if (length < header_mac + plain_header || length > MAX_UDP_PACKET_SIZE) {
        return -1;
    }

    const uint16_t plain_len = (uint16_t)(length - header_mac);
    const uint16_t announcement_len = (uint16_t)(plain_len - plain_header);
    const uint8_t *const data_public_key = data;

    uint8_t plain[MAX_UDP_PACKET_SIZE] = {0};

    const uint8_t *shared_key = shared_key_cache_lookup(announce->shared_keys, log, mono_time, data_public_key);

    if (shared_key == nullptr) {
        return -1;
    }

    if (decrypt_data_symmetric(announce->mem, shared_key,
                               data + CRYPTO_PUBLIC_KEY_SIZE,
                               data + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE,
                               (uint32_t)plain_len + CRYPTO_MAC_SIZE,
                               plain) != (int)plain_len) {
        return -1;
    }

    const uint8_t *const auth = plain;
    uint32_t requested_timeout = 0;
    net_unpack_u32(plain + TIMED_AUTH_SIZE, &requested_timeout);
    const uint32_t timeout = calculate_timeout(announce, mono_time, requested_timeout);
    const uint8_t announcement_type = plain[TIMED_AUTH_SIZE + sizeof(uint32_t)];
    const uint8_t *announcement = plain + TIMED_AUTH_SIZE + sizeof(uint32_t) + 1;

    if (!check_timed_auth(mono_time, DATA_SEARCH_TIMEOUT, announce->hmac_key,
                          to_auth, to_auth_length, auth)) {
        return -1;
    }

    if (announcement_type > 1) {
        return -1;
    }

    if (announcement_type == 1) {
        if (announcement_len != CRYPTO_SHA256_SIZE) {
            return -1;
        }

        const int stored_idx = get_stored_index(announce, mono_time, data_public_key);

        if (stored_idx < 0 || announce->entries == nullptr || (uint32_t)stored_idx >= announce->entries_cap) {
            return -1;
        }

        Announce_Entry *stored = &announce->entries[stored_idx];
        uint8_t stored_hash[CRYPTO_SHA256_SIZE] = {0};
        if (stored->data == nullptr) {
            LOGGER_ERROR(log, "Stored data is null for public key.");
            return -1;
        }
        crypto_sha256(stored_hash, stored->data, stored->length);

        if (!crypto_sha256_eq(announcement, stored_hash)) {
            delete_entry(stored);
            return -1;
        }

        stored->store_until = mono_time_get(mono_time) + timeout;
    } else {
        if (!announce_store_data(announce, mono_time, data_public_key, announcement, announcement_len, timeout)) {
            return -1;
        }
    }

    const uint16_t reply_len = CRYPTO_PUBLIC_KEY_SIZE + sizeof(uint32_t) + sizeof(uint64_t);

    if (reply_max_length < reply_len) {
        return -1;
    }

    memcpy(reply, data_public_key, CRYPTO_PUBLIC_KEY_SIZE);
    net_pack_u32(reply + CRYPTO_PUBLIC_KEY_SIZE, timeout);
    net_pack_u64(reply + CRYPTO_PUBLIC_KEY_SIZE + sizeof(uint32_t),
                 mono_time_get(mono_time) + (uint64_t)announce->synch_offset);
    return (int)reply_len;
}

static int create_reply_plain(Announcements *_Nonnull announce, const Logger *_Nonnull log,
                              const Mono_Time *_Nonnull mono_time, const DHT *_Nonnull dht,
                              const uint8_t requester_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                              const IP_Port *_Nonnull source, uint8_t type,
                              const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(sendback_length) sendback,
                              uint16_t sendback_length,
                              const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length,
                              uint8_t *_Nonnull TOX_COUNTED_BY(reply_max_length) reply, uint16_t reply_max_length)
{
    if (length < CRYPTO_PUBLIC_KEY_SIZE) {
        return -1;
    }

    const uint8_t *const data_public_key = data;

    uint8_t to_auth[DATA_SEARCH_TO_AUTH_MAX_SIZE] = {0};
    const int to_auth_length = create_data_search_to_auth(log, data_public_key, requester_key, source,
                               sendback, sendback_length, to_auth, DATA_SEARCH_TO_AUTH_MAX_SIZE);

    if (to_auth_length < 0 || (uint32_t)to_auth_length > DATA_SEARCH_TO_AUTH_MAX_SIZE) {
        return -1;
    }

    switch (type) {
        case NET_PACKET_DATA_SEARCH_REQUEST:
            return create_reply_plain_data_search_request(announce, log, mono_time, dht, source, data, length,
                    reply, reply_max_length, to_auth, (uint16_t)to_auth_length);

        case NET_PACKET_DATA_RETRIEVE_REQUEST:
            return create_reply_plain_data_retrieve_request(announce, mono_time, data, length,
                    reply, reply_max_length, to_auth, (uint16_t)to_auth_length);

        case NET_PACKET_STORE_ANNOUNCE_REQUEST:
            return create_reply_plain_store_announce_request(announce, log, mono_time, data, length,
                    reply, reply_max_length, to_auth, (uint16_t)to_auth_length);

        default:
            return -1;
    }
}

static int create_reply(Announcements *_Nonnull announce, const Logger *_Nonnull log,
                        const Mono_Time *_Nonnull mono_time, DHT *_Nonnull dht,
                        const IP_Port *_Nonnull source,
                        const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(sendback_length) sendback,
                        uint16_t sendback_length,
                        const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length,
                        uint8_t *_Nonnull TOX_COUNTED_BY(reply_max_length) reply, uint16_t reply_max_length)
{
    const uint32_t overhead = 1U + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE + CRYPTO_MAC_SIZE;
    if (length < overhead + sizeof(uint64_t) || length > MAX_UDP_PACKET_SIZE) {
        return -1;
    }

    const uint16_t plain_len = (uint16_t)(length - overhead);
    const uint8_t response_type = announce_response_of_request_type(data[0]);

    if (response_type == NET_PACKET_MAX) {
        return -1;
    }

    uint8_t plain[MAX_UDP_PACKET_SIZE] = {0};
    const uint8_t *shared_key_ptr = dht_get_shared_key_recv(dht, log, mono_time, data + 1);

    if (shared_key_ptr == nullptr) {
        return -1;
    }

    uint8_t shared_key[CRYPTO_SHARED_KEY_SIZE] = {0};
    memcpy(shared_key, shared_key_ptr, CRYPTO_SHARED_KEY_SIZE);

    if (decrypt_data_symmetric(announce->mem, shared_key,
                               data + 1 + CRYPTO_PUBLIC_KEY_SIZE,
                               data + 1 + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE,
                               (uint32_t)plain_len + CRYPTO_MAC_SIZE,
                               plain) != (int)plain_len) {
        crypto_memzero(shared_key, sizeof(shared_key));
        return -1;
    }

    if (reply_max_length < overhead + sizeof(uint64_t) || reply_max_length > MAX_UDP_PACKET_SIZE) {
        crypto_memzero(shared_key, sizeof(shared_key));
        return -1;
    }

    const uint16_t plain_reply_max_len = (uint16_t)(reply_max_length - overhead);
    uint8_t plain_reply[MAX_UDP_PACKET_SIZE] = {0};

    const int plain_reply_noping_len = create_reply_plain(
                                           announce, log, mono_time, dht,
                                           data + 1, source, data[0],
                                           sendback, sendback_length,
                                           plain, (uint16_t)(plain_len - sizeof(uint64_t)),
                                           plain_reply, (uint16_t)(plain_reply_max_len - sizeof(uint64_t)));

    if (plain_reply_noping_len < 0 || (uint32_t)plain_reply_noping_len + sizeof(uint64_t) > sizeof(plain_reply)) {
        crypto_memzero(shared_key, sizeof(shared_key));
        return -1;
    }

    memcpy(plain_reply + plain_reply_noping_len,
           plain + (plain_len - sizeof(uint64_t)), sizeof(uint64_t));

    const uint16_t plain_reply_len = (uint16_t)((uint32_t)plain_reply_noping_len + sizeof(uint64_t));

    const int ret = dht_create_packet(announce->mem, announce->rng, announce->public_key, shared_key,
                                      response_type, plain_reply, plain_reply_len, reply, reply_max_length);
    crypto_memzero(shared_key, sizeof(shared_key));
    return ret;
}

void announce_handle_forwarded_request(
    Announcements *announce, const Logger *log, const Mono_Time *mono_time,
    DHT *dht, Networking_Core *net, const IP_Port *forwarder,
    const uint8_t *TOX_COUNTED_BY(sendback_length) sendback, uint16_t sendback_length,
    const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length)
{
    uint8_t reply[MAX_FORWARD_DATA_SIZE] = {0};

    const int len = create_reply(announce, log, mono_time, dht, forwarder,
                                 sendback, sendback_length,
                                 data, length, reply, sizeof(reply));

    if (len <= 0 || (uint32_t)len > sizeof(reply)) {
        return;
    }

    forward_reply(net, log, forwarder, sendback, sendback_length, reply, (uint16_t)len);
}

int announce_handle_dht_request(
    Announcements *announce, const Logger *log, const Mono_Time *mono_time,
    DHT *dht, Networking_Core *net, const IP_Port *source,
    const uint8_t *TOX_COUNTED_BY(length) packet, uint16_t length)
{
    uint8_t reply[MAX_FORWARD_DATA_SIZE] = {0};

    const int len = create_reply(announce, log, mono_time, dht, source, nullptr, 0, packet, length, reply, sizeof(reply));

    if (len <= 0 || (uint32_t)len > sizeof(reply)) {
        return -1;
    }

    return sendpacket(net, log, source, reply, (uint16_t)len) == len ? 0 : -1;
}

Announcements *TOX_OWNED _Nullable new_announcements(
    const Logger *log, const Memory *TOX_STATIC mem, const Memory *secure_mem,
    const Random *TOX_STATIC rng, const Mono_Time *mono_time, const DHT *dht)
{
    Announcements *announce = (Announcements *)calloc(1, sizeof(Announcements));

    if (announce == nullptr) {
        return nullptr;
    }

    announce->shared_keys = shared_key_cache_new(
                                log, mono_time, mem, secure_mem, dht_get_self_secret_key(dht),
                                KEYS_TIMEOUT, MAX_KEYS_PER_SLOT);
    Announce_Entry *entries = (Announce_Entry *)calloc(ANNOUNCE_TOTAL_ENTRIES, sizeof(Announce_Entry));
    if (entries != nullptr) {
        TOX_SET(announce->entries, announce->entries_cap, entries, ANNOUNCE_TOTAL_ENTRIES);
    }

    if (announce->shared_keys == nullptr || announce->entries == nullptr) {
        kill_announcements(announce);
        return nullptr;
    }

    announce->mem = mem;
    announce->rng = rng;
    memcpy(announce->public_key, dht_get_self_public_key(dht), CRYPTO_PUBLIC_KEY_SIZE);
    new_hmac_key(rng, announce->hmac_key);
    announce->start_time = mono_time_get(mono_time);

    return announce;
}

void kill_announcements(Announcements *TOX_OWNED _Nullable announce)
{
    if (announce == nullptr) {
        return;
    }

    crypto_memzero(announce->hmac_key, CRYPTO_HMAC_KEY_SIZE);
    shared_key_cache_free(TOX_TAKE(announce->shared_keys));

    const uint32_t cap = announce->entries_cap;
    Announce_Entry *entries = TOX_TAKE(announce->entries);
    TOX_SET(announce->entries, announce->entries_cap, nullptr, 0);
    if (entries != nullptr) {
        for (uint32_t i = 0; i < cap; ++i) {
            Announce_Entry *e = &entries[i];
            uint8_t *old = TOX_TAKE(e->data);
            TOX_SET(e->data, e->length, nullptr, 0);
            free(old);
        }
        uint8_t *old0 = TOX_TAKE(entries->data);
        TOX_SET(entries->data, entries->length, nullptr, 0);
        free(old0);
        free(entries);
    }

    free(announce);
}

/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2020 The TokTok team.
 * Copyright © 2015 Tox project.
 */

#include "group_announce.h"

#include <stdlib.h>
#include <string.h>

#include "DHT.h"
#include "attributes.h"
#include "ccompat.h"
#include "crypto_core.h"
#include "logger.h"
#include "mem.h"
#include "mono_time.h"
#include "network.h"

static void remove_announces_at(GC_Announces_List *_Nonnull list, uint32_t idx)
{
    if (list->items == nullptr || idx >= list->count || list->count > list->capacity) {
        return;
    }

    const uint32_t last = list->count - 1U;
    if (idx != last) {
        list->items[idx] = list->items[last];
    }

    const GC_Announces zero = {0};
    list->items[last] = zero;
    --list->count;
}

static int find_announces_by_chat_id(const GC_Announces_List *_Nonnull list,
                                     const uint8_t chat_id[_Nonnull CHAT_ID_SIZE])
{
    if (list->items == nullptr) {
        return -1;
    }

    const uint32_t limit = list->count <= list->capacity ? list->count : list->capacity;
    for (uint32_t i = 0; i < limit; ++i) {
        if (memcmp(list->items[i].chat_id, chat_id, CHAT_ID_SIZE) == 0) {
            return (int)i;
        }
    }

    return -1;
}

int gca_get_announces(const GC_Announces_List *gc_announces_list,
                      GC_Announce *TOX_COUNTED_BY(max_nodes) gc_announces, uint8_t max_nodes,
                      const uint8_t chat_id[CHAT_ID_SIZE],
                      const uint8_t except_public_key[ENC_PUBLIC_KEY_SIZE])
{
    if (max_nodes == 0) {
        return -1;
    }

    const int found = find_announces_by_chat_id(gc_announces_list, chat_id);

    if (found < 0 || gc_announces_list->items == nullptr || (uint32_t)found >= gc_announces_list->capacity) {
        return 0;
    }

    const GC_Announces *announces = &gc_announces_list->items[found];
    uint16_t added_count = 0;

    for (size_t i = 0; i < announces->index && i < GCA_MAX_SAVED_ANNOUNCES_PER_GC && added_count < max_nodes; ++i) {
        const size_t index = (announces->index - 1U - i) % GCA_MAX_SAVED_ANNOUNCES_PER_GC;

        if (memcmp(except_public_key, announces->peer_announces[index].base_announce.peer_public_key,
                   ENC_PUBLIC_KEY_SIZE) == 0) {
            continue;
        }

        bool already_added = false;

        for (size_t j = 0; j < added_count; ++j) {
            if (memcmp(gc_announces[j].peer_public_key, announces->peer_announces[index].base_announce.peer_public_key,
                       ENC_PUBLIC_KEY_SIZE) == 0) {
                already_added = true;
                break;
            }
        }

        if (!already_added) {
            gc_announces[added_count] = announces->peer_announces[index].base_announce;
            ++added_count;
        }
    }

    return (int)added_count;
}

uint16_t gca_pack_announces_list_size(uint16_t count)
{
    return (uint16_t)(count * GCA_ANNOUNCE_MAX_SIZE);
}

int gca_pack_announce(const Logger *log, uint8_t *TOX_COUNTED_BY(length) data, uint16_t length,
                      const GC_Announce *announce)
{
    if (length < GCA_ANNOUNCE_MAX_SIZE) {
        LOGGER_ERROR(log, "Invalid announce length: %u", length);
        return -1;
    }

    if (announce->tcp_relays_count > GCA_MAX_ANNOUNCED_TCP_RELAYS) {
        return -1;
    }

    uint16_t offset = 0;
    memcpy(data + offset, announce->peer_public_key, ENC_PUBLIC_KEY_SIZE);
    offset += ENC_PUBLIC_KEY_SIZE;

    data[offset] = announce->ip_port_is_set ? 1 : 0;
    ++offset;

    data[offset] = announce->tcp_relays_count;
    ++offset;

    if (!announce->ip_port_is_set && announce->tcp_relays_count == 0) {
        LOGGER_ERROR(log, "Failed to pack announce: no valid ip_port or tcp relay");
        return -1;
    }

    if (announce->ip_port_is_set) {
        const int ip_port_length = pack_ip_port(log, data + offset, (uint16_t)(length - offset), &announce->ip_port);

        if (ip_port_length < 0 || (uint32_t)ip_port_length > (uint32_t)(length - offset)) {
            LOGGER_ERROR(log, "Failed to pack ip_port");
            return -1;
        }

        offset += (uint16_t)ip_port_length;
    }

    const int nodes_length = pack_nodes(log, data + offset, (uint16_t)(length - offset),
                                        announce->tcp_relays, announce->tcp_relays_count);

    if (nodes_length < 0 || (uint32_t)nodes_length > (uint32_t)(length - offset)) {
        LOGGER_ERROR(log, "Failed to pack TCP nodes");
        return -1;
    }

    return nodes_length + (int)offset;
}

static int gca_unpack_announce(const Logger *_Nonnull log,
                               const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length,
                               GC_Announce *_Nonnull announce)
{
    if (length < ENC_PUBLIC_KEY_SIZE + 2U) {
        LOGGER_ERROR(log, "Invalid announce length: %u", length);
        return -1;
    }

    uint16_t offset = 0;
    memcpy(announce->peer_public_key, data + offset, ENC_PUBLIC_KEY_SIZE);
    offset += ENC_PUBLIC_KEY_SIZE;

    net_unpack_bool(&data[offset], &announce->ip_port_is_set);
    ++offset;

    const uint8_t tcp_relays_count = data[offset];
    ++offset;

    if (tcp_relays_count > GCA_MAX_ANNOUNCED_TCP_RELAYS) {
        return -1;
    }

    announce->tcp_relays_count = tcp_relays_count;

    if (announce->ip_port_is_set) {
        if (length <= offset) {
            return -1;
        }

        const int ip_port_length = unpack_ip_port(&announce->ip_port, data + offset, (uint16_t)(length - offset));

        if (ip_port_length < 0 || (uint32_t)ip_port_length > (uint32_t)(length - offset)) {
            LOGGER_ERROR(log, "Failed to unpack ip_port");
            return -1;
        }

        offset += (uint16_t)ip_port_length;
    }

    uint16_t nodes_length = 0;
    const int nodes_count = unpack_nodes(announce->tcp_relays, announce->tcp_relays_count, &nodes_length,
                                         data + offset, (uint16_t)(length - offset), true);

    if (nodes_count != (int)announce->tcp_relays_count) {
        LOGGER_ERROR(log, "Failed to unpack TCP nodes");
        return -1;
    }

    return (int)offset + (int)nodes_length;
}

int gca_pack_public_announce(const Logger *log, uint8_t *TOX_COUNTED_BY(length) data, uint16_t length,
                             const GC_Public_Announce *public_announce)
{
    if (length < CHAT_ID_SIZE) {
        return -1;
    }

    memcpy(data, public_announce->chat_public_key, CHAT_ID_SIZE);

    const int packed_size = gca_pack_announce(log, data + CHAT_ID_SIZE, (uint16_t)(length - CHAT_ID_SIZE),
                            &public_announce->base_announce);

    if (packed_size < 0) {
        LOGGER_ERROR(log, "Failed to pack public group announce");
        return -1;
    }

    return packed_size + (int)CHAT_ID_SIZE;
}

int gca_unpack_public_announce(const Logger *log, const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length,
                               GC_Public_Announce *public_announce)
{
    if (length < CHAT_ID_SIZE || length < ENC_PUBLIC_KEY_SIZE) {
        LOGGER_ERROR(log, "invalid public announce length: %u", length);
        return -1;
    }

    memcpy(public_announce->chat_public_key, data, CHAT_ID_SIZE);

    const int base_announce_size = gca_unpack_announce(log, data + ENC_PUBLIC_KEY_SIZE,
                                   (uint16_t)(length - ENC_PUBLIC_KEY_SIZE),
                                   &public_announce->base_announce);

    if (base_announce_size == -1) {
        LOGGER_ERROR(log, "Failed to unpack group announce");
        return -1;
    }

    return base_announce_size + (int)CHAT_ID_SIZE;
}

int gca_pack_announces_list(const Logger *log, uint8_t *TOX_COUNTED_BY(length) data, uint16_t length,
                            const GC_Announce *TOX_COUNTED_BY(announces_count) announces,
                            uint8_t announces_count, size_t *processed)
{
    uint16_t offset = 0;

    for (uint8_t i = 0; i < announces_count; ++i) {
        if (offset > length) {
            return -1;
        }
        const int packed_length = gca_pack_announce(log, data + offset, (uint16_t)(length - offset), &announces[i]);

        if (packed_length < 0 || (uint32_t)packed_length > (uint32_t)(length - offset)) {
            LOGGER_ERROR(log, "Failed to pack group announce");
            return -1;
        }

        offset += (uint16_t)packed_length;
    }

    if (processed != nullptr) {
        *processed = offset;
    }

    return (int)announces_count;
}

int gca_unpack_announces_list(const Logger *log, const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length,
                              GC_Announce *TOX_COUNTED_BY(max_count) announces, uint8_t max_count)
{
    uint16_t offset = 0;
    int announces_count = 0;

    for (uint8_t i = 0; i < max_count && length > offset; ++i) {
        const int unpacked_length = gca_unpack_announce(log, data + offset, (uint16_t)(length - offset), &announces[i]);

        if (unpacked_length < 0 || (uint32_t)unpacked_length > (uint32_t)(length - offset)) {
            LOGGER_WARNING(log, "Failed to unpack group announce: %u %u", (unsigned int)length, (unsigned int)offset);
            return -1;
        }

        offset += (uint16_t)unpacked_length;
        ++announces_count;
    }

    return announces_count;
}

static int gca_new_announces(GC_Announces_List *_Nonnull list, const GC_Public_Announce *_Nonnull public_announce)
{
    if (list->count >= list->capacity) {
        const uint32_t new_cap = list->capacity == 0 ? 8U : list->capacity * 2U;
        if (new_cap < list->capacity) {
            return -1;
        }
        GC_Announces *new_items = (GC_Announces *)calloc(new_cap, sizeof(GC_Announces));
        if (new_items == nullptr) {
            return -1;
        }
        if (list->items != nullptr) {
            const uint32_t copy_n = list->count <= list->capacity ? list->count : list->capacity;
            for (uint32_t i = 0; i < copy_n; ++i) {
                new_items[i] = list->items[i];
            }
        }
        GC_Announces *old = TOX_TAKE(list->items);
        TOX_SET(list->items, list->capacity, new_items, new_cap);
        free(old);
    }

    if (list->items == nullptr || list->count >= list->capacity) {
        return -1;
    }

    const uint32_t idx = list->count;
    const GC_Announces zero = {0};
    list->items[idx] = zero;
    memcpy(list->items[idx].chat_id, public_announce->chat_public_key, CHAT_ID_SIZE);
    ++list->count;
    return (int)idx;
}

static GC_Peer_Announce *_Nullable add_announce(GC_Announces_List *_Nonnull gc_announces_list,
        const Mono_Time *_Nonnull mono_time,
        const GC_Public_Announce *_Nonnull public_announce, bool limited)
{
    int idx = find_announces_by_chat_id(gc_announces_list, public_announce->chat_public_key);

    if (idx < 0) {
        if (limited && gc_announces_list->count >= GCA_MAX_SAVED_GROUPS) {
            return nullptr;
        }

        idx = gca_new_announces(gc_announces_list, public_announce);

        if (idx < 0) {
            return nullptr;
        }
    }

    if (gc_announces_list->items == nullptr || (uint32_t)idx >= gc_announces_list->capacity) {
        return nullptr;
    }

    GC_Announces *announces = &gc_announces_list->items[idx];
    const uint64_t cur_time = mono_time_get(mono_time);

    announces->last_announce_received_timestamp = cur_time;

    const uint64_t slot = announces->index % GCA_MAX_SAVED_ANNOUNCES_PER_GC;
    GC_Peer_Announce *gc_peer_announce = &announces->peer_announces[slot];
    gc_peer_announce->base_announce = public_announce->base_announce;
    gc_peer_announce->timestamp = cur_time;

    ++announces->index;

    return gc_peer_announce;
}

GC_Peer_Announce *gca_add_announce(GC_Announces_List *gc_announces_list,
                                   const Memory *mem, const Mono_Time *mono_time,
                                   const GC_Public_Announce *public_announce)
{
    (void)mem;
    return add_announce(gc_announces_list, mono_time, public_announce, true);
}

GC_Peer_Announce *gca_add_self_announce(GC_Announces_List *gc_announces_list,
                                        const Memory *mem, const Mono_Time *mono_time,
                                        const GC_Public_Announce *public_announce)
{
    (void)mem;
    return add_announce(gc_announces_list, mono_time, public_announce, false);
}

bool gca_is_valid_announce(const GC_Announce *announce)
{
    if (announce == nullptr) {
        return false;
    }

    return announce->tcp_relays_count > 0 || announce->ip_port_is_set;
}

GC_Announces_List *TOX_OWNED _Nullable new_gca_list(const Memory *mem)
{
    (void)mem;
    return (GC_Announces_List *)calloc(1, sizeof(GC_Announces_List));
}

void kill_gca(GC_Announces_List *TOX_OWNED _Nullable announces_list)
{
    if (announces_list == nullptr) {
        return;
    }

    GC_Announces *old = TOX_TAKE(announces_list->items);
    TOX_SET(announces_list->items, announces_list->capacity, nullptr, 0);
    free(old);
    free(announces_list);
}

#define GCA_DO_GCA_TIMEOUT 1U

void do_gca(const Mono_Time *mono_time, GC_Announces_List *gc_announces_list)
{
    if (!mono_time_is_timeout(mono_time, gc_announces_list->last_timeout_check, GCA_DO_GCA_TIMEOUT)) {
        return;
    }

    gc_announces_list->last_timeout_check = mono_time_get(mono_time);

    if (gc_announces_list->items == nullptr) {
        return;
    }

    uint32_t i = 0;
    while (i < gc_announces_list->count && i < gc_announces_list->capacity) {
        if (mono_time_is_timeout(mono_time, gc_announces_list->items[i].last_announce_received_timestamp,
                                 GCA_ANNOUNCE_SAVE_TIMEOUT)) {
            remove_announces_at(gc_announces_list, i);
        } else {
            ++i;
        }
    }
}

void cleanup_gca(GC_Announces_List *gc_announces_list, const uint8_t chat_id[CHAT_ID_SIZE])
{
    const int idx = find_announces_by_chat_id(gc_announces_list, chat_id);
    if (idx >= 0) {
        remove_announces_at(gc_announces_list, (uint32_t)idx);
    }
}

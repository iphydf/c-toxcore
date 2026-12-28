/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2015 Tox project.
 */

/**
 * An implementation of massive text only group chats.
 */

#include "group_connection.h"

#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "DHT.h"
#include "TCP_connection.h"
#include "attributes.h"
#include "ccompat.h"
#include "crypto_core.h"
#include "group_chats.h"
#include "group_common.h"
#include "logger.h"
#include "mem.h"
#include "mono_time.h"
#include "network.h"
#include "util.h"

/** Seconds since last direct UDP packet was received before the connection is considered dead */
#define GCC_UDP_DIRECT_TIMEOUT (GC_PING_TIMEOUT + 4)

/** Seconds since last direct UDP packet was sent before we can try again. Cheap NAT hole punch */
#define GCC_UDP_DIRECT_RETRY 1

/** Returns true if array entry does not contain an active packet. */
static bool array_entry_is_empty(const GC_Message_Array_Entry *_Nonnull array_entry)
{
    assert(array_entry != nullptr);
    return array_entry->time_added == 0;
}

/** @brief Clears an array entry. */
static void clear_array_entry(GC_Message_Array_Entry *TOX_EMPTIES _Nonnull array_entry)
{
    uint8_t *old = TOX_TAKE(array_entry->data);
    TOX_SET(array_entry->data, array_entry->data_length, nullptr, 0);
    free(old);

    array_entry->packet_type = 0;
    array_entry->message_id = 0;
    array_entry->time_added = 0;
    array_entry->last_send_try = 0;
}

static void clear_array(GC_Message_Array_Entry *_Nullable TOX_COUNTED_BY_OR_NULL(cap) array, uint16_t cap)
{
    if (array == nullptr) {
        return;
    }

    for (uint16_t i = 0; i < cap; ++i) {
        clear_array_entry(&array[i]);
    }
}

/** @brief Allocates send_array, unless we already have it. */
static bool ensure_send_array(GC_Connection *_Nonnull gconn)
{
    if (gconn->send_array != nullptr && gconn->send_array_cap == GCC_BUFFER_SIZE) {
        return true;
    }

    if (gconn->send_array != nullptr) {
        clear_array(gconn->send_array, gconn->send_array_cap);
        GC_Message_Array_Entry *old = TOX_TAKE(gconn->send_array);
        TOX_SET(gconn->send_array, gconn->send_array_cap, nullptr, 0);
        clear_array_entry(old);
        free(old);
    }

    GC_Message_Array_Entry *new_array = (GC_Message_Array_Entry *)calloc(GCC_BUFFER_SIZE, sizeof(GC_Message_Array_Entry));

    if (new_array == nullptr) {
        return false;
    }

    TOX_SET(gconn->send_array, gconn->send_array_cap, new_array, GCC_BUFFER_SIZE);
    return true;
}

/** @brief Allocates recv_array, unless we already have it. */
static bool ensure_recv_array(GC_Connection *_Nonnull gconn)
{
    if (gconn->recv_array != nullptr && gconn->recv_array_cap == GCC_BUFFER_SIZE) {
        return true;
    }

    if (gconn->recv_array != nullptr) {
        clear_array(gconn->recv_array, gconn->recv_array_cap);
        GC_Message_Array_Entry *old = TOX_TAKE(gconn->recv_array);
        TOX_SET(gconn->recv_array, gconn->recv_array_cap, nullptr, 0);
        clear_array_entry(old);
        free(old);
    }

    GC_Message_Array_Entry *new_array = (GC_Message_Array_Entry *)calloc(GCC_BUFFER_SIZE, sizeof(GC_Message_Array_Entry));

    if (new_array == nullptr) {
        return false;
    }

    TOX_SET(gconn->recv_array, gconn->recv_array_cap, new_array, GCC_BUFFER_SIZE);
    return true;
}

/**
 * Clears every send array message from queue starting at the index designated by
 * `start_id` and ending at `end_id`, and sets the send_message_id for `gconn`
 * to `start_id`.
 */
static void clear_send_queue_id_range(GC_Connection *_Nonnull gconn, uint64_t start_id, uint64_t end_id)
{
    if (gconn->send_array == nullptr || gconn->send_array_cap < GCC_BUFFER_SIZE) {
        return;
    }

    const uint16_t start_idx = gcc_get_array_index(start_id);
    const uint16_t end_idx = gcc_get_array_index(end_id);

    for (uint16_t i = start_idx; i != end_idx; i = (uint16_t)((i + 1U) % GCC_BUFFER_SIZE)) {
        GC_Message_Array_Entry *entry = &gconn->send_array[i];
        clear_array_entry(entry);
    }

    gconn->send_message_id = start_id;
}

uint16_t gcc_get_array_index(uint64_t message_id)
{
    return (uint16_t)(message_id % GCC_BUFFER_SIZE);
}

void gcc_set_send_message_id(GC_Connection *gconn, uint64_t id)
{
    clear_array(gconn->send_array, gconn->send_array_cap);

    gconn->send_message_id = id;
    gconn->send_array_start = (uint16_t)(id % GCC_BUFFER_SIZE);
}

void gcc_set_recv_message_id(GC_Connection *gconn, uint64_t id)
{
    // The ids start again. Forget the old messages that came too early.
    clear_array(gconn->recv_array, gconn->recv_array_cap);

    gconn->received_message_id = id;
    gconn->last_chunk_id = 0;
}

/** @brief Puts packet data in array_entry.
 *
 * Requires an empty array entry to be passed, and must not modify the passed
 * array entry on error.
 *
 * Return true on success.
 */
static bool create_array_entry(const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
                               GC_Message_Array_Entry *_Nonnull array_entry,
                               const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data, uint16_t length,
                               uint8_t packet_type, uint64_t message_id)
{
    if (!array_entry_is_empty(array_entry)) {
        LOGGER_WARNING(log, "Failed to create array entry; entry is not empty.");
        return false;
    }

    if (length == 0) {
        uint8_t *old = TOX_TAKE(array_entry->data);
        TOX_SET(array_entry->data, array_entry->data_length, nullptr, 0);
        free(old);
    } else {
        if (data == nullptr) {  // should never happen
            LOGGER_FATAL(log, "Got null data with non-zero length (length: %u, type %u)",
                         length, packet_type);
            return false;
        }

        uint8_t *entry_data = (uint8_t *)calloc(length, 1);

        if (entry_data == nullptr) {
            return false;
        }

        memcpy(entry_data, data, length);
        uint8_t *old = TOX_TAKE(array_entry->data);
        TOX_SET(array_entry->data, array_entry->data_length, entry_data, length);
        free(old);
    }

    const uint64_t tm = mono_time_get(mono_time);

    array_entry->packet_type = packet_type;
    array_entry->message_id = message_id;
    array_entry->time_added = tm;
    array_entry->last_send_try = tm;

    return true;
}

/** @brief Adds data of length to gconn's send_array.
 *
 * Returns true and increments gconn's send_message_id on success.
 */
static bool add_to_send_array(const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
                              GC_Connection *_Nonnull gconn,
                              const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data, uint16_t length,
                              uint8_t packet_type)
{
    /* check if send_array is full */
    if ((gconn->send_message_id % GCC_BUFFER_SIZE) == (gconn->send_array_start + GCC_BUFFER_SIZE - 1U) % GCC_BUFFER_SIZE) {
        LOGGER_DEBUG(log, "Send array overflow");
        return false;
    }

    if (!ensure_send_array(gconn)) {
        LOGGER_ERROR(log, "Failed to allocate memory for send array");
        return false;
    }

    if (gconn->send_array == nullptr || gconn->send_array_cap < GCC_BUFFER_SIZE) {
        return false;
    }

    const uint16_t idx = gcc_get_array_index(gconn->send_message_id);
    GC_Message_Array_Entry *array_entry = &gconn->send_array[idx];

    if (!create_array_entry(log, mono_time, array_entry, data, length, packet_type, gconn->send_message_id)) {
        return false;
    }

    ++gconn->send_message_id;

    return true;
}

int gcc_send_lossless_packet(GC_Chat *chat, Messenger *m, const Messenger_Env *env,
                             int peer_number, const uint8_t *TOX_COUNTED_BY_OR_NULL(length) data,
                             uint16_t length, uint8_t packet_type)
{
    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return -1;
    }

    const uint64_t message_id = gconn->send_message_id;

    if (!add_to_send_array(env->log, env->mono_time, gconn, data, length, packet_type)) {
        LOGGER_WARNING(env->log, "Failed to add payload to send array: (type: 0x%02x, length: %d)", packet_type, length);
        return -1;
    }

    // If the packet fails to wrap/encrypt, we remove it from the send array, since trying to-resend
    // the same bad packet probably won't help much. Otherwise we don't care if it doesn't successfully
    // send through the wire as it will keep retrying until the connection times out.
    if (gcc_encrypt_and_send_lossless_packet(chat, m, env, peer_number, data, length, message_id, packet_type) == -1) {
        gconn = get_gc_connection(chat, peer_number);
        if (gconn != nullptr) {
            clear_send_queue_id_range(gconn, message_id, gconn->send_message_id);
        }
        LOGGER_ERROR(env->log, "Failed to encrypt payload: (type: 0x%02x, length: %d)", packet_type, length);
        return -2;
    }

    return 0;
}

bool gcc_send_lossless_packet_fragments(GC_Chat *chat, Messenger *m, const Messenger_Env *env,
                                        int peer_number, const uint8_t *TOX_COUNTED_BY(length) data,
                                        uint16_t length, uint8_t packet_type)
{
    if (length <= MAX_GC_PACKET_CHUNK_SIZE) {
        LOGGER_FATAL(env->log, "invalid length");
        return false;
    }

    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return false;
    }

    const uint64_t start_id = gconn->send_message_id;

    // First packet segment is comprised of packet type + first chunk of payload
    uint8_t chunk[MAX_GC_PACKET_CHUNK_SIZE];
    chunk[0] = packet_type;
    memcpy(chunk + 1, data, MAX_GC_PACKET_CHUNK_SIZE - 1);

    if (!add_to_send_array(env->log, env->mono_time, gconn, chunk, MAX_GC_PACKET_CHUNK_SIZE, GP_FRAGMENT)) {
        return false;
    }

    uint16_t processed = MAX_GC_PACKET_CHUNK_SIZE - 1;

    // The rest of the segments are added in chunks
    while (length > processed) {
        const uint16_t chunk_len = min_u16(MAX_GC_PACKET_CHUNK_SIZE, (uint16_t)(length - processed));

        memcpy(chunk, data + processed, chunk_len);
        processed = (uint16_t)(processed + chunk_len);

        if (!add_to_send_array(env->log, env->mono_time, gconn, chunk, chunk_len, GP_FRAGMENT)) {
            clear_send_queue_id_range(gconn, start_id, gconn->send_message_id);
            return false;
        }
    }

    // empty packet signals the end of the sequence
    if (!add_to_send_array(env->log, env->mono_time, gconn, nullptr, 0, GP_FRAGMENT)) {
        clear_send_queue_id_range(gconn, start_id, gconn->send_message_id);
        return false;
    }

    if (gconn->send_array == nullptr || gconn->send_array_cap < GCC_BUFFER_SIZE) {
        return false;
    }

    const uint16_t start_idx = gcc_get_array_index(start_id);
    const uint16_t end_idx = gcc_get_array_index(gconn->send_message_id);

    for (uint16_t i = start_idx; i != end_idx; i = (uint16_t)((i + 1U) % GCC_BUFFER_SIZE)) {
        gconn = get_gc_connection(chat, peer_number);
        if (gconn == nullptr || gconn->send_array == nullptr || gconn->send_array_cap < GCC_BUFFER_SIZE) {
            return false;
        }

        const GC_Message_Array_Entry *entry = &gconn->send_array[i];

        if (array_entry_is_empty(entry)) {
            LOGGER_FATAL(env->log, "array entry for packet chunk is empty");
            return false;
        }

        const uint16_t entry_len = entry->data_length;
        const uint64_t entry_msg_id = entry->message_id;

        if (entry_len == 0) {
            gcc_encrypt_and_send_lossless_packet(chat, m, env, peer_number, nullptr, 0,
                                                 entry_msg_id, GP_FRAGMENT);
        } else {
            if (entry->data == nullptr || entry_len > MAX_GC_PACKET_CHUNK_SIZE) {
                LOGGER_FATAL(env->log, "invalid fragment entry data");
                return false;
            }
            memcpy(chunk, entry->data, entry_len);
            gcc_encrypt_and_send_lossless_packet(chat, m, env, peer_number, chunk, entry_len,
                                                 entry_msg_id, GP_FRAGMENT);
        }
    }

    return true;
}

bool gcc_handle_ack(const Logger *log, GC_Connection *gconn, uint64_t message_id)
{
    if (gconn->send_array == nullptr || gconn->send_array_cap < GCC_BUFFER_SIZE) {
        return true;
    }

    uint16_t idx = gcc_get_array_index(message_id);
    GC_Message_Array_Entry *array_entry = &gconn->send_array[idx];

    if (array_entry_is_empty(array_entry)) {
        return true;
    }

    if (array_entry->message_id != message_id) {  // wrap-around indicates a connection problem
        LOGGER_DEBUG(log, "Wrap-around on message %llu", (unsigned long long)message_id);
        return false;
    }

    clear_array_entry(array_entry);

    /* Put send_array_start in proper position */
    if (idx == gconn->send_array_start) {
        const uint16_t end = (uint16_t)(gconn->send_message_id % GCC_BUFFER_SIZE);

        while (array_entry_is_empty(&gconn->send_array[idx]) && gconn->send_array_start != end) {
            gconn->send_array_start = (uint16_t)((gconn->send_array_start + 1U) % GCC_BUFFER_SIZE);
            idx = (uint16_t)((idx + 1U) % GCC_BUFFER_SIZE);
        }
    }

    return true;
}

bool gcc_all_acked(const GC_Connection *gconn)
{
    return gconn->send_array_start == gcc_get_array_index(gconn->send_message_id);
}

bool gcc_ip_port_is_set(const GC_Connection *gconn)
{
    return ipport_isset(&gconn->addr.ip_port);
}

void gcc_set_ip_port(GC_Connection *gconn, const IP_Port *ipp)
{
    if (ipp != nullptr && ipport_isset(ipp) && !ipport_equal(&gconn->addr.ip_port, ipp)) {
        gconn->addr.ip_port = *ipp;
        gconn->addr_confirmed = false;
    }
}

bool gcc_copy_tcp_relay(const Random *rng, Node_format *tcp_node, const GC_Connection *gconn)
{
    if (gconn->tcp_relays_count == 0 || gconn->tcp_relays_count > MAX_FRIEND_TCP_CONNECTIONS) {
        return false;
    }

    const uint32_t rand_idx = random_range_u32(rng, gconn->tcp_relays_count);

    if (rand_idx >= MAX_FRIEND_TCP_CONNECTIONS || !ipport_isset(&gconn->connected_tcp_relays[rand_idx].ip_port)) {
        return false;
    }

    *tcp_node = gconn->connected_tcp_relays[rand_idx];

    return true;
}

int gcc_save_tcp_relay(const Random *rng, GC_Connection *gconn, const Node_format *tcp_node)
{
    if (!ipport_isset(&tcp_node->ip_port)) {
        return -1;
    }

    const uint16_t count = min_u16(gconn->tcp_relays_count, MAX_FRIEND_TCP_CONNECTIONS);

    for (uint16_t i = 0; i < count; ++i) {
        if (pk_equal(gconn->connected_tcp_relays[i].public_key, tcp_node->public_key)) {
            return -2;
        }
    }

    uint32_t idx = count;

    if (count >= MAX_FRIEND_TCP_CONNECTIONS) {
        idx = random_range_u32(rng, count);
        if (idx >= MAX_FRIEND_TCP_CONNECTIONS) {
            idx = 0;
        }
    } else {
        gconn->tcp_relays_count = (uint16_t)(count + 1U);
    }

    gconn->connected_tcp_relays[idx] = *tcp_node;

    return 0;
}

/** @brief Stores `data` of length `length` in the receive array for `gconn`.
 *
 * Return true on success.
 */
static bool store_in_recv_array(const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
                                GC_Connection *_Nonnull gconn,
                                const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data,
                                uint16_t length, uint8_t packet_type, uint64_t message_id)
{
    if (!ensure_recv_array(gconn)) {
        LOGGER_ERROR(log, "Failed to allocate memory for receive array");
        return false;
    }

    if (gconn->recv_array == nullptr || gconn->recv_array_cap < GCC_BUFFER_SIZE) {
        return false;
    }

    const uint16_t idx = gcc_get_array_index(message_id);
    GC_Message_Array_Entry *ary_entry = &gconn->recv_array[idx];

    return create_array_entry(log, mono_time, ary_entry, data, length, packet_type, message_id);
}

/**
 * Reassembles a fragmented packet sequence ending with the data in the receive
 * array at slot `message_id - 1` and starting with the last found slot containing
 * a GP_FRAGMENT packet when searching backwards in the array.
 *
 * Returns an owned buffer of length `*out_len` on success, or nullptr on failure.
 */
static uint8_t *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(*out_len) reassemble_packet(
    const Logger *_Nonnull log, GC_Connection *_Nonnull gconn, uint64_t message_id, uint16_t *_Nonnull out_len)
{
    *out_len = 0;

    if (gconn->recv_array == nullptr || gconn->recv_array_cap < GCC_BUFFER_SIZE) {
        return nullptr;
    }

    uint16_t end_idx = gcc_get_array_index(message_id - 1);
    uint16_t start_idx = end_idx;
    uint16_t packet_length = 0;

    GC_Message_Array_Entry *entry = &gconn->recv_array[end_idx];

    // search backwards in recv array until we find an empty slot or a non-fragment packet type
    while (!array_entry_is_empty(entry) && entry->packet_type == GP_FRAGMENT) {
        if (entry->data_length > MAX_GC_PACKET_INCOMING_CHUNK_SIZE) {
            LOGGER_ERROR(log, "Chunk of size %u exceeded max chunk size", entry->data_length);
            return nullptr;
        }

        if ((uint32_t)packet_length + entry->data_length > MAX_GC_PACKET_SIZE) {
            LOGGER_ERROR(log, "Payload of size %u exceeded max packet size",
                         (unsigned int)packet_length + entry->data_length);  // should never happen
            return nullptr;
        }

        packet_length = (uint16_t)(packet_length + entry->data_length);

        start_idx = start_idx > 0 ? (uint16_t)(start_idx - 1U) : (uint16_t)(GCC_BUFFER_SIZE - 1U);
        entry = &gconn->recv_array[start_idx];

        if (start_idx == end_idx) {
            LOGGER_ERROR(log, "Packet reassemble wrap-around");
            return nullptr;
        }
    }

    if (packet_length == 0) {
        return nullptr;
    }

    uint8_t *tmp_payload = (uint8_t *)calloc(packet_length, 1);

    if (tmp_payload == nullptr) {
        LOGGER_ERROR(log, "Failed to allocate %u bytes for payload buffer", packet_length);
        return nullptr;
    }

    start_idx = (uint16_t)((start_idx + 1U) % GCC_BUFFER_SIZE);
    end_idx = (uint16_t)((end_idx + 1U) % GCC_BUFFER_SIZE);

    uint16_t processed = 0;

    for (uint16_t i = start_idx; i != end_idx; i = (uint16_t)((i + 1U) % GCC_BUFFER_SIZE)) {
        entry = &gconn->recv_array[i];

        if ((uint32_t)processed + entry->data_length > packet_length) {
            LOGGER_ERROR(log, "Chunks changed while they were put together");
            free(tmp_payload);
            return nullptr;
        }

        if (entry->data_length > 0 && entry->data != nullptr) {
            memcpy(tmp_payload + processed, entry->data, entry->data_length);
            processed = (uint16_t)(processed + entry->data_length);
        }

        clear_array_entry(entry);
    }

    if (processed != packet_length) {
        free(tmp_payload);
        return nullptr;
    }

    *out_len = packet_length;
    return tmp_payload;
}

int gcc_handle_packet_fragment(Messenger *m, const Messenger_Env *env,
                               Ev *ev, Tox_Events_State *events,
                               GC_Chat *chat, int peer_number,
                               const uint8_t *TOX_COUNTED_BY_OR_NULL(length) chunk, uint16_t length,
                               uint8_t packet_type, uint64_t message_id)
{
    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return -1;
    }

    if (length > 0) {
        if (!store_in_recv_array(env->log, env->mono_time, gconn, chunk, length, packet_type, message_id)) {
            return -1;
        }

        ++gconn->received_message_id;
        gconn->last_chunk_id = message_id;

        return 1;
    }

    uint16_t processed_len = 0;
    uint8_t *payload = reassemble_packet(env->log, gconn, message_id, &processed_len);

    if (payload == nullptr || processed_len == 0) {
        free(payload);
        return -1;
    }

    /* We can't handle a rejected packet again without its fragments. */
    ++gconn->received_message_id;
    gconn->last_chunk_id = 0;

    const uint8_t inner_type = payload[0];
    const uint16_t inner_len = (uint16_t)(processed_len - 1U);
    const bool handled = handle_gc_lossless_helper(
                             m, env, ev, events, chat, peer_number,
                             inner_len > 0 ? payload + 1 : nullptr, inner_len, inner_type);

    free(payload);

    return handled ? 0 : -1;
}

int gcc_handle_received_message(const Logger *log, const Mono_Time *mono_time, GC_Connection *gconn,
                                const uint8_t *TOX_COUNTED_BY_OR_NULL(length) data, uint16_t length,
                                uint8_t packet_type, uint64_t message_id)
{
    /* Appears to be a duplicate packet so we discard it */
    if (message_id < gconn->received_message_id + 1) {
        return 0;
    }

    if (packet_type == GP_FRAGMENT) { // we handle packet fragments as a special case
        return 3;
    }

    /* we're missing an older message from this peer so we store it in recv_array */
    if (message_id > gconn->received_message_id + 1) {
        if (!store_in_recv_array(log, mono_time, gconn, data, length, packet_type, message_id)) {
            return -1;
        }

        return 1;
    }

    /* A copy may wait in the array from when this message came out of order. */
    if (gconn->recv_array != nullptr && gconn->recv_array_cap >= GCC_BUFFER_SIZE) {
        GC_Message_Array_Entry *const copy = &gconn->recv_array[gcc_get_array_index(message_id)];

        if (!array_entry_is_empty(copy) && copy->message_id == message_id) {
            clear_array_entry(copy);
        }
    }

    ++gconn->received_message_id;

    return 2;
}

void gcc_check_recv_array(Messenger *m, const Messenger_Env *env,
                          Ev *ev, Tox_Events_State *events,
                          GC_Chat *chat, int peer_number)
{
    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return;
    }

    if (gconn->last_chunk_id != 0) {  // dont check array if we have an unfinished fragment sequence
        return;
    }

    if (gconn->recv_array == nullptr || gconn->recv_array_cap < GCC_BUFFER_SIZE) {
        return;
    }

    const uint64_t message_id = gconn->received_message_id + 1;
    GC_Message_Array_Entry *const array_entry = &gconn->recv_array[gcc_get_array_index(message_id)];

    if (array_entry_is_empty(array_entry)) {
        return;
    }

    /* A message from a lap before, already handled. */
    if (array_entry->message_id != message_id) {
        clear_array_entry(array_entry);
        return;
    }

    uint8_t sender_pk[ENC_PUBLIC_KEY_SIZE];
    memcpy(sender_pk, get_enc_key(&gconn->addr.public_key), ENC_PUBLIC_KEY_SIZE);

    const uint16_t entry_len = array_entry->data_length;
    const uint8_t entry_type = array_entry->packet_type;
    uint8_t *entry_data = TOX_TAKE(array_entry->data);
    TOX_SET(array_entry->data, array_entry->data_length, nullptr, 0);
    array_entry->packet_type = 0;
    array_entry->message_id = 0;
    array_entry->time_added = 0;
    array_entry->last_send_try = 0;

    const bool ret = handle_gc_lossless_helper(m, env, ev, events, chat, peer_number, entry_data, entry_len, entry_type);
    free(entry_data);

    /* peer number can change from peer add operations in packet handlers */
    peer_number = get_peer_number_of_enc_pk(chat, sender_pk, false);

    if (get_gc_connection(chat, peer_number) == nullptr) {
        return;
    }

    if (!ret) {
        gc_send_message_ack(chat, m, env, peer_number, message_id, GR_ACK_REQ);
        return;
    }

    gc_send_message_ack(chat, m, env, peer_number, message_id, GR_ACK_RECV);

    GC_Connection *const sender_gconn = get_gc_connection(chat, peer_number);
    if (sender_gconn != nullptr) {
        ++sender_gconn->received_message_id;
    }
}

void gcc_resend_packets(GC_Chat *chat, Messenger *m, const Messenger_Env *env, int peer_number)
{
    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr || gconn->send_array == nullptr || gconn->send_array_cap < GCC_BUFFER_SIZE) {
        return;
    }

    const uint64_t tm = mono_time_get(env->mono_time);
    const uint16_t start = gconn->send_array_start;
    const uint16_t end = (uint16_t)(gconn->send_message_id % GCC_BUFFER_SIZE);

    if (start >= GCC_BUFFER_SIZE) {
        return;
    }

    const GC_Message_Array_Entry *first_entry = &gconn->send_array[start];

    if (array_entry_is_empty(first_entry)) {
        return;
    }

    if (mono_time_is_timeout(env->mono_time, first_entry->time_added, GC_CONFIRMED_PEER_TIMEOUT)) {
        gcc_mark_for_deletion(chat, peer_number, env->log, GC_EXIT_TYPE_TIMEOUT, nullptr, 0);
        LOGGER_DEBUG(env->log, "Send array stuck; timing out peer");
        return;
    }

    for (uint16_t i = start; i != end; i = (uint16_t)((i + 1U) % GCC_BUFFER_SIZE)) {
        gconn = get_gc_connection(chat, peer_number);
        if (gconn == nullptr || gconn->send_array == nullptr || gconn->send_array_cap < GCC_BUFFER_SIZE) {
            return;
        }

        GC_Message_Array_Entry *const array_entry_loop = &gconn->send_array[i];

        if (array_entry_is_empty(array_entry_loop)) {
            continue;
        }

        if (tm == array_entry_loop->last_send_try) {
            continue;
        }

        const uint64_t delta = array_entry_loop->last_send_try - array_entry_loop->time_added;
        array_entry_loop->last_send_try = tm;

        /* if this occurrs less than once per second this won't be reliable */
        if (delta > 1 && is_power_of_2(delta)) {
            const uint16_t dlen = array_entry_loop->data_length;
            const uint64_t mid = array_entry_loop->message_id;
            const uint8_t ptype = array_entry_loop->packet_type;

            if (dlen == 0) {
                gcc_encrypt_and_send_lossless_packet(chat, m, env, peer_number, nullptr, 0, mid, ptype);
            } else if (array_entry_loop->data != nullptr) {
                uint8_t *copy = (uint8_t *)calloc(dlen, 1);
                if (copy != nullptr) {
                    memcpy(copy, array_entry_loop->data, dlen);
                    gcc_encrypt_and_send_lossless_packet(chat, m, env, peer_number, copy, dlen, mid, ptype);
                    free(copy);
                }
            }
        }
    }
}

bool gcc_send_packet(GC_Chat *chat, Messenger *m, const Messenger_Env *env,
                     int peer_number, const uint8_t *TOX_COUNTED_BY(length) packet, uint16_t length)
{
    if (length == 0 || m->net == nullptr) {
        return false;
    }

    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return false;
    }

    bool direct_send_attempt = false;

    if (gcc_direct_conn_is_possible(m->net, gconn)) {
        if (gcc_conn_is_direct(env->mono_time, gconn)) {
            return sendpacket(m->net, env->log, &gconn->addr.ip_port, packet, length) == (int)length;
        }

        if (gcc_conn_should_try_direct(env->mono_time, gconn)) {
            gconn->last_sent_direct_try_time = mono_time_get(env->mono_time);

            if (sendpacket(m->net, env->log, &gconn->addr.ip_port, packet, length) == (int)length) {
                direct_send_attempt = true;
            }
        }
    }

    if (chat->tcp_conn == nullptr) {
        return direct_send_attempt;
    }

    const int tcp_num = gconn->tcp_connection_num;
    const int ret = send_packet_tcp_connection(chat->tcp_conn, env->log, tcp_num, packet, length);
    return ret == 0 || direct_send_attempt;
}

int gcc_encrypt_and_send_lossless_packet(GC_Chat *chat, Messenger *m, const Messenger_Env *env,
        int peer_number, const uint8_t *TOX_COUNTED_BY_OR_NULL(length) data,
        uint16_t length, uint64_t message_id, uint8_t packet_type)
{
    const GC_Connection *gconn = get_gc_connection_const(chat, peer_number);

    if (gconn == nullptr || gconn->session_keys == nullptr) {
        return -1;
    }

    const uint16_t packet_size = gc_get_wrapped_packet_size(length, NET_PACKET_GC_LOSSLESS);
    uint8_t *packet = (uint8_t *)calloc(packet_size, 1);

    if (packet == nullptr) {
        LOGGER_ERROR(env->log, "Failed to allocate memory for packet buffer");
        return -1;
    }

    const int enc_len = group_packet_wrap(
                            env->log, m->mem, m->rng, chat->self_public_key.enc, gconn->session_keys->shared_key, packet,
                            packet_size, data, length, message_id, packet_type, NET_PACKET_GC_LOSSLESS);

    if (enc_len < 0 || (uint16_t)enc_len > packet_size) {
        LOGGER_ERROR(env->log, "Failed to wrap packet (type: 0x%02x, error: %d)", packet_type, enc_len);
        free(packet);
        return -1;
    }

    if (!gcc_send_packet(chat, m, env, peer_number, packet, (uint16_t)enc_len)) {
        LOGGER_DEBUG(env->log, "Failed to send packet (type: 0x%02x, enc_len: %d)", packet_type, enc_len);
        free(packet);
        return -2;
    }

    free(packet);

    return 0;
}

bool gcc_make_session_shared_key(GC_Connection *gconn, const uint8_t sender_pk[CRYPTO_PUBLIC_KEY_SIZE])
{
    if (gconn->session_keys == nullptr) {
        return false;
    }

    gconn->has_old_shared_key = false;
    gconn->has_new_shared_key = false;

    if (encrypt_precompute(sender_pk, gconn->session_keys->secret_key, gconn->session_keys->shared_key) != 0) {
        return false;
    }

    memcpy(gconn->peer_session_public_key, sender_pk, ENC_PUBLIC_KEY_SIZE);
    gconn->has_shared_key = true;
    return true;
}

bool gcc_make_next_session(GC_Connection *gconn, const uint8_t sender_pk[CRYPTO_PUBLIC_KEY_SIZE],
                           uint8_t handshake_type, const IP_Port *ipp)
{
    if (gconn->session_keys == nullptr) {
        return false;
    }

    gconn->has_next_session = false;

    if (encrypt_precompute(sender_pk, gconn->session_keys->secret_key, gconn->session_keys->next_shared_key) != 0) {
        return false;
    }

    memcpy(gconn->next_session_public_key, sender_pk, ENC_PUBLIC_KEY_SIZE);
    gconn->next_handshake_type = handshake_type;

    if (ipp != nullptr) {
        gconn->next_ip_port = *ipp;
    } else {
        ipport_reset(&gconn->next_ip_port);
    }

    gconn->has_next_session = true;
    return true;
}

void gcc_start_next_session(GC_Connection *gconn)
{
    if (gconn->session_keys == nullptr) {
        return;
    }

    memcpy(gconn->session_keys->shared_key, gconn->session_keys->next_shared_key,
           sizeof(gconn->session_keys->shared_key));
    crypto_memzero(gconn->session_keys->next_shared_key, sizeof(gconn->session_keys->next_shared_key));
    memcpy(gconn->peer_session_public_key, gconn->next_session_public_key, ENC_PUBLIC_KEY_SIZE);
    gconn->has_old_shared_key = false;
    gconn->has_new_shared_key = false;
    gconn->has_next_session = false;

    const IP_Port next_ipp = gconn->next_ip_port;
    gcc_set_ip_port(gconn, &next_ipp);
    gcc_set_recv_message_id(gconn, 1);  // handshake request is always first packet
    gcc_set_send_message_id(gconn, 3);  // handshake response is always second packet

    gconn->handshaked = false;
    gconn->is_pending_handshake_response = true;
    gconn->pending_handshake_type = gconn->next_handshake_type;
}

bool gcc_conn_is_direct(const Mono_Time *mono_time, const GC_Connection *gconn)
{
    return GCC_UDP_DIRECT_TIMEOUT + gconn->last_received_direct_time > mono_time_get(mono_time);
}

bool gcc_set_direct_source(const Mono_Time *mono_time, GC_Connection *gconn, const IP_Port *source, bool is_new)
{
    if (!ipport_equal(&gconn->addr.ip_port, source)) {
        if (gcc_conn_is_direct(mono_time, gconn)) {
            // Keep the address that works.
            return false;
        }

        gcc_set_ip_port(gconn, source);
    }

    const bool was_confirmed = gconn->addr_confirmed;
    gconn->addr_confirmed = was_confirmed || is_new;

    if (gconn->addr_confirmed) {
        gconn->last_received_direct_time = mono_time_get(mono_time);
    }

    return gconn->addr_confirmed && !was_confirmed;
}

bool gcc_conn_should_try_direct(const Mono_Time *mono_time, const GC_Connection *gconn)
{
    return mono_time_is_timeout(mono_time, gconn->last_sent_direct_try_time, GCC_UDP_DIRECT_RETRY);
}

bool gcc_direct_conn_is_possible(const Networking_Core *net, const GC_Connection *gconn)
{
    return gconn->addr.ip_port.ip.type != IP_TYPE_UNSPEC && net_ip_type(net) != IP_TYPE_UNSPEC;
}

void gcc_mark_for_deletion(GC_Chat *chat, int peer_number, const Logger *log,
                           Group_Exit_Type type,
                           const uint8_t *TOX_COUNTED_BY_OR_NULL(length) part_message, uint16_t length)
{
    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return;
    }

    if (gconn->pending_delete) {
        return;
    }

    gconn->pending_delete = true;
    gconn->exit_info.exit_type = type;

    if (length > 0 && length <= MAX_GC_PART_MESSAGE_SIZE && part_message != nullptr) {
        memcpy(gconn->exit_info.part_message, part_message, length);
        gconn->exit_info.length = length;
    }

    const int tcp_num = gconn->tcp_connection_num;

    if (chat->tcp_conn != nullptr) {
        kill_tcp_connection_to(chat->tcp_conn, log, tcp_num);
    }
}

static void reset_gconn_non_owning_fields(GC_Connection *_Nonnull gconn)
{
    gconn->send_message_id = 0;
    gconn->send_array_start = 0;
    gconn->received_message_id = 0;
    gconn->last_chunk_id = 0;
    gconn->addr = (GC_PeerAddress) {
        0
    };
    gconn->public_key_hash = 0;
    crypto_memzero(gconn->session_public_key, sizeof(gconn->session_public_key));
    crypto_memzero(gconn->peer_session_public_key, sizeof(gconn->peer_session_public_key));
    gconn->has_shared_key = false;
    gconn->tcp_connection_num = 0;
    gconn->friend_number = 0;
    gconn->last_sent_tcp_relays_time = 0;
    gconn->last_received_direct_time = 0;
    gconn->addr_confirmed = false;
    gconn->last_sent_direct_try_time = 0;
    gconn->last_sent_ip_time = 0;
    memset(gconn->connected_tcp_relays, 0, sizeof(gconn->connected_tcp_relays));
    gconn->tcp_relays_count = 0;
    gconn->last_received_packet_time = 0;
    gconn->last_requested_packet_time = 0;
    gconn->last_sent_ping_time = 0;
    gconn->last_sync_response = 0;
    gconn->requested_roles_checksum = 0;
    gconn->roles_checksum_requested = false;
    gconn->synced_roles_checksum = 0;
    gconn->roles_checksum_synced = false;
    gconn->sync_requested = false;
    gconn->needs_peer_exchange = false;
    gconn->sync_responses = 0;
    gconn->settings_version = 0;
    memset(gconn->oob_relay_pk, 0, sizeof(gconn->oob_relay_pk));
    gconn->self_is_closer = false;
    gconn->confirmed = false;
    gconn->handshaked = false;
    gconn->handshake_attempts = 0;
    gconn->last_handshake_request = 0;
    gconn->last_handshake_response = 0;
    gconn->pending_handshake_type = 0;
    gconn->is_pending_handshake_response = false;
    gconn->is_oob_handshake = false;
    gconn->needs_password = false;
    gconn->has_next_session = false;
    crypto_memzero(gconn->next_session_public_key, sizeof(gconn->next_session_public_key));
    gconn->next_handshake_type = 0;
    gconn->next_ip_port = (IP_Port) {
        0
    };
    gconn->last_key_rotation = 0;
    gconn->pending_key_rotation_request = false;
    gconn->has_old_shared_key = false;
    gconn->has_new_shared_key = false;
    gconn->pending_delete = false;
    gconn->delete_this_iteration = false;
    gconn->exit_info = (GC_Exit_Info) {
        0
    };
}

void gcc_peer_cleanup(GC_Connection *TOX_EMPTIES gconn)
{
    reset_gconn_non_owning_fields(gconn);
    clear_array(gconn->send_array, gconn->send_array_cap);
    clear_array(gconn->recv_array, gconn->recv_array_cap);

    GC_Message_Array_Entry *send_arr = TOX_TAKE(gconn->send_array);
    TOX_SET(gconn->send_array, gconn->send_array_cap, nullptr, 0);
    GC_Message_Array_Entry *recv_arr = TOX_TAKE(gconn->recv_array);
    TOX_SET(gconn->recv_array, gconn->recv_array_cap, nullptr, 0);
    GC_Session_Keys *keys = TOX_TAKE(gconn->session_keys);

    if (send_arr != nullptr) {
        clear_array_entry(send_arr);
        free(send_arr);
    }

    if (recv_arr != nullptr) {
        clear_array_entry(recv_arr);
        free(recv_arr);
    }

    if (keys != nullptr) {
        crypto_memzero(keys->secret_key, sizeof(keys->secret_key));
        crypto_memzero(keys->shared_key, sizeof(keys->shared_key));
        crypto_memzero(keys->other_shared_key, sizeof(keys->other_shared_key));
        crypto_memzero(keys->next_shared_key, sizeof(keys->next_shared_key));
        free(keys);
    }
}

void gcc_move_connection(GC_Connection *dst, GC_Connection *TOX_EMPTIES src)
{
    gcc_peer_cleanup(dst);

    dst->send_message_id = src->send_message_id;
    dst->send_array_start = src->send_array_start;
    dst->received_message_id = src->received_message_id;
    dst->last_chunk_id = src->last_chunk_id;
    dst->addr = src->addr;
    dst->public_key_hash = src->public_key_hash;

    memcpy(dst->session_public_key, src->session_public_key, sizeof(dst->session_public_key));
    memcpy(dst->peer_session_public_key, src->peer_session_public_key, sizeof(dst->peer_session_public_key));
    dst->has_shared_key = src->has_shared_key;

    dst->tcp_connection_num = src->tcp_connection_num;
    dst->friend_number = src->friend_number;
    dst->last_sent_tcp_relays_time = src->last_sent_tcp_relays_time;
    dst->last_received_direct_time = src->last_received_direct_time;
    dst->addr_confirmed = src->addr_confirmed;
    dst->last_sent_direct_try_time = src->last_sent_direct_try_time;
    dst->last_sent_ip_time = src->last_sent_ip_time;

    memcpy(dst->connected_tcp_relays, src->connected_tcp_relays, sizeof(dst->connected_tcp_relays));
    dst->tcp_relays_count = src->tcp_relays_count;

    dst->last_received_packet_time = src->last_received_packet_time;
    dst->last_requested_packet_time = src->last_requested_packet_time;
    dst->last_sent_ping_time = src->last_sent_ping_time;
    dst->last_sync_response = src->last_sync_response;
    dst->requested_roles_checksum = src->requested_roles_checksum;
    dst->roles_checksum_requested = src->roles_checksum_requested;
    dst->synced_roles_checksum = src->synced_roles_checksum;
    dst->roles_checksum_synced = src->roles_checksum_synced;
    dst->sync_requested = src->sync_requested;
    dst->needs_peer_exchange = src->needs_peer_exchange;
    dst->sync_responses = src->sync_responses;
    dst->settings_version = src->settings_version;
    memcpy(dst->oob_relay_pk, src->oob_relay_pk, sizeof(dst->oob_relay_pk));
    dst->self_is_closer = src->self_is_closer;

    dst->confirmed = src->confirmed;
    dst->handshaked = src->handshaked;
    dst->handshake_attempts = src->handshake_attempts;
    dst->last_handshake_request = src->last_handshake_request;
    dst->last_handshake_response = src->last_handshake_response;
    dst->pending_handshake_type = src->pending_handshake_type;
    dst->is_pending_handshake_response = src->is_pending_handshake_response;
    dst->is_oob_handshake = src->is_oob_handshake;
    dst->needs_password = src->needs_password;

    dst->has_next_session = src->has_next_session;
    memcpy(dst->next_session_public_key, src->next_session_public_key, sizeof(dst->next_session_public_key));
    dst->next_handshake_type = src->next_handshake_type;
    dst->next_ip_port = src->next_ip_port;

    dst->last_key_rotation = src->last_key_rotation;
    dst->pending_key_rotation_request = src->pending_key_rotation_request;
    dst->has_old_shared_key = src->has_old_shared_key;
    dst->has_new_shared_key = src->has_new_shared_key;

    dst->pending_delete = src->pending_delete;
    dst->delete_this_iteration = src->delete_this_iteration;
    dst->exit_info = src->exit_info;

    reset_gconn_non_owning_fields(src);

    const uint16_t send_cap = src->send_array_cap;
    GC_Message_Array_Entry *send_arr = TOX_TAKE(src->send_array);
    TOX_SET(src->send_array, src->send_array_cap, nullptr, 0);
    TOX_SET(dst->send_array, dst->send_array_cap, send_arr, send_cap);

    const uint16_t recv_cap = src->recv_array_cap;
    GC_Message_Array_Entry *recv_arr = TOX_TAKE(src->recv_array);
    TOX_SET(src->recv_array, src->recv_array_cap, nullptr, 0);
    TOX_SET(dst->recv_array, dst->recv_array_cap, recv_arr, recv_cap);

    dst->session_keys = TOX_TAKE(src->session_keys);
}

void gcc_cleanup(GC_Chat *chat)
{
    if (chat->peers == nullptr) {
        return;
    }

    const uint32_t limit = chat->num_peers < chat->peers_cap ? chat->num_peers : chat->peers_cap;

    for (uint32_t i = 0; i < limit; ++i) {
        gcc_peer_cleanup(&chat->peers[i].gconn);
    }
}

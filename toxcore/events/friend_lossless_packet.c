/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2023-2026 The TokTok team.
 */

#include "events_alloc.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include "../attributes.h"
#include "../bin_pack.h"
#include "../bin_unpack.h"
#include "../ccompat.h"
#include "../mem.h"
#include "../os_memory.h"
#include "../tox.h"
#include "../tox_event.h"
#include "../tox_event_struct.h"
#include "../tox_events.h"
#include "../tox_struct.h"

/*****************************************************
 *
 * :: struct and accessors
 *
 *****************************************************/

struct Tox_Event_Friend_Lossless_Packet {
    uint32_t friend_number;
    uint8_t friend_public_key[TOX_PUBLIC_KEY_SIZE];
    uint8_t *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(data_length) data;
    uint32_t data_length;
};

static void tox_event_friend_lossless_packet_set_friend_number(Tox_Event_Friend_Lossless_Packet *_Nonnull friend_lossless_packet, uint32_t friend_number)
{
    assert(friend_lossless_packet != nullptr);
    friend_lossless_packet->friend_number = friend_number;
}
uint32_t tox_event_friend_lossless_packet_get_friend_number(const Tox_Event_Friend_Lossless_Packet *friend_lossless_packet)
{
    assert(friend_lossless_packet != nullptr);
    return friend_lossless_packet->friend_number;
}

static bool unpack_field_data(Tox_Event_Friend_Lossless_Packet *_Nonnull event, Bin_Unpack *_Nonnull bu)
{
    Bin_Unpack_Bytes tmp = {nullptr, 0};
    if (!bin_unpack_bin(bu, &tmp)) {
        free(TOX_TAKE(tmp.data));
        return false;
    }
    uint8_t *old = TOX_TAKE(event->data);
    uint8_t *new_data = TOX_TAKE(tmp.data);
    TOX_SET(event->data, event->data_length, new_data, tmp.length);
    free(old);
    return true;
}

static bool tox_event_friend_lossless_packet_set_friend_public_key(Tox_Event_Friend_Lossless_Packet *_Nonnull friend_lossless_packet, const uint8_t friend_public_key[_Nonnull TOX_PUBLIC_KEY_SIZE])
{
    assert(friend_lossless_packet != nullptr);
    memcpy(friend_lossless_packet->friend_public_key, friend_public_key, TOX_PUBLIC_KEY_SIZE);
    return true;
}
const uint8_t *tox_event_friend_lossless_packet_get_friend_public_key(const Tox_Event_Friend_Lossless_Packet *friend_lossless_packet)
{
    assert(friend_lossless_packet != nullptr);
    return friend_lossless_packet->friend_public_key;
}

static bool tox_event_friend_lossless_packet_set_data(Tox_Event_Friend_Lossless_Packet *_Nonnull friend_lossless_packet,
        const Memory *_Nonnull mem, const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(data_length) data, uint32_t data_length)
{
    assert(friend_lossless_packet != nullptr);
    uint8_t *old_data = TOX_TAKE(friend_lossless_packet->data);
    TOX_SET(friend_lossless_packet->data, friend_lossless_packet->data_length, nullptr, 0);
    free(old_data);

    if (data == nullptr) {
        assert(data_length == 0);
        return true;
    }

    if (data_length == 0) {
        TOX_SET(friend_lossless_packet->data, friend_lossless_packet->data_length, nullptr, 0);
        return true;
    }

    uint8_t *data_copy = (uint8_t *)mem_balloc(mem, data_length);

    if (data_copy == nullptr) {
        return false;
    }

    memcpy(data_copy, data, data_length);
    TOX_SET(friend_lossless_packet->data, friend_lossless_packet->data_length, data_copy, data_length);
    return true;
}
uint32_t tox_event_friend_lossless_packet_get_data_length(const Tox_Event_Friend_Lossless_Packet *friend_lossless_packet)
{
    assert(friend_lossless_packet != nullptr);
    return friend_lossless_packet->data_length;
}
const uint8_t *tox_event_friend_lossless_packet_get_data(const Tox_Event_Friend_Lossless_Packet *friend_lossless_packet)
{
    assert(friend_lossless_packet != nullptr);
    return friend_lossless_packet->data;
}

static void tox_event_friend_lossless_packet_construct(Tox_Event_Friend_Lossless_Packet *_Nonnull friend_lossless_packet)
{
    (void)friend_lossless_packet;
}
static void tox_event_friend_lossless_packet_destruct(Tox_Event_Friend_Lossless_Packet *TOX_EMPTIES _Nonnull friend_lossless_packet, const Memory *_Nonnull mem)
{
    uint8_t *old_data = TOX_TAKE(friend_lossless_packet->data);
    TOX_SET(friend_lossless_packet->data, friend_lossless_packet->data_length, nullptr, 0);
    free(old_data);
}

bool tox_event_friend_lossless_packet_pack(
    const Tox_Event_Friend_Lossless_Packet *event, Bin_Pack *bp)
{
    return bin_pack_array(bp, 3)
           && bin_pack_u32(bp, event->friend_number)
           && bin_pack_bin(bp, event->friend_public_key, TOX_PUBLIC_KEY_SIZE)
           && bin_pack_bin(bp, event->data, event->data_length);
}

static bool tox_event_friend_lossless_packet_unpack_into(Tox_Event_Friend_Lossless_Packet *_Nonnull event, Bin_Unpack *_Nonnull bu)
{
    assert(event != nullptr);
    if (!bin_unpack_array_fixed(bu, 3, nullptr)) {
        return false;
    }

    return bin_unpack_u32(bu, &event->friend_number)
           && bin_unpack_bin_fixed(bu, event->friend_public_key, TOX_PUBLIC_KEY_SIZE)
           && unpack_field_data(event, bu);
}

/*****************************************************
 *
 * :: new/free/add/get/size/unpack
 *
 *****************************************************/

const Tox_Event_Friend_Lossless_Packet *tox_event_get_friend_lossless_packet(const Tox_Event *event)
{
    return event->type == TOX_EVENT_TYPE_FRIEND_LOSSLESS_PACKET ? event->data.friend_lossless_packet : nullptr;
}

Tox_Event_Friend_Lossless_Packet *TOX_OWNED _Nullable tox_event_friend_lossless_packet_new(const Memory *mem)
{
    Tox_Event_Friend_Lossless_Packet *const friend_lossless_packet =
        (Tox_Event_Friend_Lossless_Packet *)calloc(1, sizeof(Tox_Event_Friend_Lossless_Packet));

    if (friend_lossless_packet == nullptr) {
        return nullptr;
    }

    tox_event_friend_lossless_packet_construct(friend_lossless_packet);
    return friend_lossless_packet;
}

void tox_event_friend_lossless_packet_free(Tox_Event_Friend_Lossless_Packet *TOX_OWNED _Nullable friend_lossless_packet, const Memory *mem)
{
    (void)mem;
    if (friend_lossless_packet != nullptr) {
        tox_event_friend_lossless_packet_destruct(friend_lossless_packet, mem);
        free(friend_lossless_packet);
    }
}

static void tox_events_add_friend_lossless_packet(Tox_Events_State *_Nonnull state, Tox_Event_Friend_Lossless_Packet *TOX_OWNED _Nonnull friend_lossless_packet)
{
    const Memory *mem = os_memory();
    if (state->events == nullptr) {
        tox_event_friend_lossless_packet_free(friend_lossless_packet, mem);
        return;
    }

    Tox_Event event = {0};
    event.type = TOX_EVENT_TYPE_FRIEND_LOSSLESS_PACKET;
    event.data.friend_lossless_packet = friend_lossless_packet;

    if (!tox_events_add(state->events, &event)) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
    }
}

Tox_Event_Friend_Lossless_Packet *TOX_OWNED _Nullable tox_event_friend_lossless_packet_unpack(Bin_Unpack *bu, const Memory *mem)
{
    Tox_Event_Friend_Lossless_Packet *TOX_SINGLE const unpacked = tox_event_friend_lossless_packet_new(mem);

    if (unpacked == nullptr) {
        return nullptr;
    }

    if (!tox_event_friend_lossless_packet_unpack_into(unpacked, bu)) {
        tox_event_friend_lossless_packet_free(unpacked, mem);
        return nullptr;
    }

    return unpacked;
}

/*****************************************************
 *
 * :: event handler
 *
 *****************************************************/

void tox_events_handle_friend_lossless_packet(
    uint32_t friend_number,
    const uint8_t friend_public_key[_Nonnull TOX_PUBLIC_KEY_SIZE],
    const uint8_t *TOX_COUNTED_BY_OR_NULL(length) data, size_t length,
    Tox_Events_State *state)
{
    Tox_Event_Friend_Lossless_Packet *TOX_SINGLE friend_lossless_packet = tox_event_friend_lossless_packet_new(os_memory());

    if (friend_lossless_packet == nullptr) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return;
    }

    tox_event_friend_lossless_packet_set_friend_number(friend_lossless_packet, friend_number);
    tox_event_friend_lossless_packet_set_friend_public_key(friend_lossless_packet, friend_public_key);
    if (!tox_event_friend_lossless_packet_set_data(friend_lossless_packet, os_memory(), data, length)) {
        tox_event_friend_lossless_packet_free(friend_lossless_packet, os_memory());
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return;
    }

    tox_events_add_friend_lossless_packet(tox_events_alloc(state), friend_lossless_packet);
}

void tox_events_handle_friend_lossless_packet_dispatch(Tox *tox, const Tox_Event_Friend_Lossless_Packet *event, void *user_data)
{
    if (event->data == nullptr || event->data_length == 0) {
        return;
    }

    tox_friend_lossless_packet_cb *const callback = tox->friend_lossless_packet_callback_per_pktid[event->data[0]];

    if (callback == nullptr) {
        return;
    }

    tox_unlock(tox);
    callback(tox, event->friend_number, event->data, event->data_length, user_data);
    tox_lock(tox);
}

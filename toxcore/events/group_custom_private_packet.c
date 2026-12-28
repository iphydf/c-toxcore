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

struct Tox_Event_Group_Custom_Private_Packet {
    uint32_t group_number;
    uint8_t group_chat_id[TOX_GROUP_CHAT_ID_SIZE];
    uint32_t peer_id;
    uint8_t peer_public_key[TOX_PUBLIC_KEY_SIZE];
    uint8_t *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(data_length) data;
    uint32_t data_length;
};

static void tox_event_group_custom_private_packet_set_group_number(Tox_Event_Group_Custom_Private_Packet *_Nonnull group_custom_private_packet, uint32_t group_number)
{
    assert(group_custom_private_packet != nullptr);
    group_custom_private_packet->group_number = group_number;
}
uint32_t tox_event_group_custom_private_packet_get_group_number(const Tox_Event_Group_Custom_Private_Packet *group_custom_private_packet)
{
    assert(group_custom_private_packet != nullptr);
    return group_custom_private_packet->group_number;
}

static bool unpack_field_data(Tox_Event_Group_Custom_Private_Packet *_Nonnull event, Bin_Unpack *_Nonnull bu)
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

static bool tox_event_group_custom_private_packet_set_group_chat_id(Tox_Event_Group_Custom_Private_Packet *_Nonnull group_custom_private_packet, const uint8_t group_chat_id[_Nonnull TOX_GROUP_CHAT_ID_SIZE])
{
    assert(group_custom_private_packet != nullptr);
    memcpy(group_custom_private_packet->group_chat_id, group_chat_id, TOX_GROUP_CHAT_ID_SIZE);
    return true;
}
const uint8_t *tox_event_group_custom_private_packet_get_group_chat_id(const Tox_Event_Group_Custom_Private_Packet *group_custom_private_packet)
{
    assert(group_custom_private_packet != nullptr);
    return group_custom_private_packet->group_chat_id;
}

static void tox_event_group_custom_private_packet_set_peer_id(Tox_Event_Group_Custom_Private_Packet *_Nonnull group_custom_private_packet, uint32_t peer_id)
{
    assert(group_custom_private_packet != nullptr);
    group_custom_private_packet->peer_id = peer_id;
}
uint32_t tox_event_group_custom_private_packet_get_peer_id(const Tox_Event_Group_Custom_Private_Packet *group_custom_private_packet)
{
    assert(group_custom_private_packet != nullptr);
    return group_custom_private_packet->peer_id;
}

static bool tox_event_group_custom_private_packet_set_peer_public_key(Tox_Event_Group_Custom_Private_Packet *_Nonnull group_custom_private_packet, const uint8_t peer_public_key[_Nonnull TOX_PUBLIC_KEY_SIZE])
{
    assert(group_custom_private_packet != nullptr);
    memcpy(group_custom_private_packet->peer_public_key, peer_public_key, TOX_PUBLIC_KEY_SIZE);
    return true;
}
const uint8_t *tox_event_group_custom_private_packet_get_peer_public_key(const Tox_Event_Group_Custom_Private_Packet *group_custom_private_packet)
{
    assert(group_custom_private_packet != nullptr);
    return group_custom_private_packet->peer_public_key;
}

static bool tox_event_group_custom_private_packet_set_data(Tox_Event_Group_Custom_Private_Packet *_Nonnull group_custom_private_packet,
        const Memory *_Nonnull mem, const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(data_length) data, uint32_t data_length)
{
    assert(group_custom_private_packet != nullptr);
    uint8_t *old_data = TOX_TAKE(group_custom_private_packet->data);
    TOX_SET(group_custom_private_packet->data, group_custom_private_packet->data_length, nullptr, 0);
    free(old_data);

    if (data == nullptr) {
        assert(data_length == 0);
        return true;
    }

    if (data_length == 0) {
        TOX_SET(group_custom_private_packet->data, group_custom_private_packet->data_length, nullptr, 0);
        return true;
    }

    uint8_t *data_copy = (uint8_t *)mem_balloc(mem, data_length);

    if (data_copy == nullptr) {
        return false;
    }

    memcpy(data_copy, data, data_length);
    TOX_SET(group_custom_private_packet->data, group_custom_private_packet->data_length, data_copy, data_length);
    return true;
}
uint32_t tox_event_group_custom_private_packet_get_data_length(const Tox_Event_Group_Custom_Private_Packet *group_custom_private_packet)
{
    assert(group_custom_private_packet != nullptr);
    return group_custom_private_packet->data_length;
}
const uint8_t *tox_event_group_custom_private_packet_get_data(const Tox_Event_Group_Custom_Private_Packet *group_custom_private_packet)
{
    assert(group_custom_private_packet != nullptr);
    return group_custom_private_packet->data;
}

static void tox_event_group_custom_private_packet_construct(Tox_Event_Group_Custom_Private_Packet *_Nonnull group_custom_private_packet)
{
    (void)group_custom_private_packet;
}
static void tox_event_group_custom_private_packet_destruct(Tox_Event_Group_Custom_Private_Packet *TOX_EMPTIES _Nonnull group_custom_private_packet, const Memory *_Nonnull mem)
{
    uint8_t *old_data = TOX_TAKE(group_custom_private_packet->data);
    TOX_SET(group_custom_private_packet->data, group_custom_private_packet->data_length, nullptr, 0);
    free(old_data);
}

bool tox_event_group_custom_private_packet_pack(
    const Tox_Event_Group_Custom_Private_Packet *event, Bin_Pack *bp)
{
    return bin_pack_array(bp, 5)
           && bin_pack_u32(bp, event->group_number)
           && bin_pack_bin(bp, event->group_chat_id, TOX_GROUP_CHAT_ID_SIZE)
           && bin_pack_u32(bp, event->peer_id)
           && bin_pack_bin(bp, event->peer_public_key, TOX_PUBLIC_KEY_SIZE)
           && bin_pack_bin(bp, event->data, event->data_length);
}

static bool tox_event_group_custom_private_packet_unpack_into(Tox_Event_Group_Custom_Private_Packet *_Nonnull event, Bin_Unpack *_Nonnull bu)
{
    assert(event != nullptr);
    if (!bin_unpack_array_fixed(bu, 5, nullptr)) {
        return false;
    }

    return bin_unpack_u32(bu, &event->group_number)
           && bin_unpack_bin_fixed(bu, event->group_chat_id, TOX_GROUP_CHAT_ID_SIZE)
           && bin_unpack_u32(bu, &event->peer_id)
           && bin_unpack_bin_fixed(bu, event->peer_public_key, TOX_PUBLIC_KEY_SIZE)
           && unpack_field_data(event, bu);
}

/*****************************************************
 *
 * :: new/free/add/get/size/unpack
 *
 *****************************************************/

const Tox_Event_Group_Custom_Private_Packet *tox_event_get_group_custom_private_packet(const Tox_Event *event)
{
    return event->type == TOX_EVENT_TYPE_GROUP_CUSTOM_PRIVATE_PACKET ? event->data.group_custom_private_packet : nullptr;
}

Tox_Event_Group_Custom_Private_Packet *TOX_OWNED _Nullable tox_event_group_custom_private_packet_new(const Memory *mem)
{
    Tox_Event_Group_Custom_Private_Packet *const group_custom_private_packet =
        (Tox_Event_Group_Custom_Private_Packet *)calloc(1, sizeof(Tox_Event_Group_Custom_Private_Packet));

    if (group_custom_private_packet == nullptr) {
        return nullptr;
    }

    tox_event_group_custom_private_packet_construct(group_custom_private_packet);
    return group_custom_private_packet;
}

void tox_event_group_custom_private_packet_free(Tox_Event_Group_Custom_Private_Packet *TOX_OWNED _Nullable group_custom_private_packet, const Memory *mem)
{
    (void)mem;
    if (group_custom_private_packet != nullptr) {
        tox_event_group_custom_private_packet_destruct(group_custom_private_packet, mem);
        free(group_custom_private_packet);
    }
}

static void tox_events_add_group_custom_private_packet(Tox_Events_State *_Nonnull state, Tox_Event_Group_Custom_Private_Packet *TOX_OWNED _Nonnull group_custom_private_packet)
{
    const Memory *mem = os_memory();
    if (state->events == nullptr) {
        tox_event_group_custom_private_packet_free(group_custom_private_packet, mem);
        return;
    }

    Tox_Event event = {0};
    event.type = TOX_EVENT_TYPE_GROUP_CUSTOM_PRIVATE_PACKET;
    event.data.group_custom_private_packet = group_custom_private_packet;

    if (!tox_events_add(state->events, &event)) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
    }
}

Tox_Event_Group_Custom_Private_Packet *TOX_OWNED _Nullable tox_event_group_custom_private_packet_unpack(Bin_Unpack *bu, const Memory *mem)
{
    Tox_Event_Group_Custom_Private_Packet *TOX_SINGLE const unpacked = tox_event_group_custom_private_packet_new(mem);

    if (unpacked == nullptr) {
        return nullptr;
    }

    if (!tox_event_group_custom_private_packet_unpack_into(unpacked, bu)) {
        tox_event_group_custom_private_packet_free(unpacked, mem);
        return nullptr;
    }

    return unpacked;
}

/*****************************************************
 *
 * :: event handler
 *
 *****************************************************/

void tox_events_handle_group_custom_private_packet(
    uint32_t group_number,
    const uint8_t group_chat_id[_Nonnull TOX_GROUP_CHAT_ID_SIZE],
    uint32_t peer_id,
    const uint8_t peer_public_key[_Nonnull TOX_PUBLIC_KEY_SIZE],
    const uint8_t *TOX_COUNTED_BY_OR_NULL(data_length) data, size_t data_length,
    Tox_Events_State *state)
{
    Tox_Event_Group_Custom_Private_Packet *TOX_SINGLE group_custom_private_packet = tox_event_group_custom_private_packet_new(os_memory());

    if (group_custom_private_packet == nullptr) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return;
    }

    tox_event_group_custom_private_packet_set_group_number(group_custom_private_packet, group_number);
    tox_event_group_custom_private_packet_set_group_chat_id(group_custom_private_packet, group_chat_id);
    tox_event_group_custom_private_packet_set_peer_id(group_custom_private_packet, peer_id);
    tox_event_group_custom_private_packet_set_peer_public_key(group_custom_private_packet, peer_public_key);
    if (!tox_event_group_custom_private_packet_set_data(group_custom_private_packet, os_memory(), data, data_length)) {
        tox_event_group_custom_private_packet_free(group_custom_private_packet, os_memory());
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return;
    }

    tox_events_add_group_custom_private_packet(tox_events_alloc(state), group_custom_private_packet);
}

void tox_events_handle_group_custom_private_packet_dispatch(Tox *tox, const Tox_Event_Group_Custom_Private_Packet *event, void *user_data)
{
    tox_group_custom_private_packet_cb *const callback = tox->group_custom_private_packet_callback;

    if (callback == nullptr) {
        return;
    }

    tox_unlock(tox);
    callback(tox, event->group_number, event->peer_id, event->data, event->data_length, user_data);
    tox_lock(tox);
}

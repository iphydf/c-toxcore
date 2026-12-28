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

struct Tox_Event_Group_Peer_Name {
    uint32_t group_number;
    uint8_t group_chat_id[TOX_GROUP_CHAT_ID_SIZE];
    uint32_t peer_id;
    uint8_t peer_public_key[TOX_PUBLIC_KEY_SIZE];
    uint8_t *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(name_length) name;
    uint32_t name_length;
};

static void tox_event_group_peer_name_set_group_number(Tox_Event_Group_Peer_Name *_Nonnull group_peer_name, uint32_t group_number)
{
    assert(group_peer_name != nullptr);
    group_peer_name->group_number = group_number;
}
uint32_t tox_event_group_peer_name_get_group_number(const Tox_Event_Group_Peer_Name *group_peer_name)
{
    assert(group_peer_name != nullptr);
    return group_peer_name->group_number;
}

static bool unpack_field_name(Tox_Event_Group_Peer_Name *_Nonnull event, Bin_Unpack *_Nonnull bu)
{
    Bin_Unpack_Bytes tmp = {nullptr, 0};
    if (!bin_unpack_bin(bu, &tmp)) {
        free(TOX_TAKE(tmp.data));
        return false;
    }
    uint8_t *old = TOX_TAKE(event->name);
    uint8_t *new_data = TOX_TAKE(tmp.data);
    TOX_SET(event->name, event->name_length, new_data, tmp.length);
    free(old);
    return true;
}

static bool tox_event_group_peer_name_set_group_chat_id(Tox_Event_Group_Peer_Name *_Nonnull group_peer_name, const uint8_t group_chat_id[_Nonnull TOX_GROUP_CHAT_ID_SIZE])
{
    assert(group_peer_name != nullptr);
    memcpy(group_peer_name->group_chat_id, group_chat_id, TOX_GROUP_CHAT_ID_SIZE);
    return true;
}
const uint8_t *tox_event_group_peer_name_get_group_chat_id(const Tox_Event_Group_Peer_Name *group_peer_name)
{
    assert(group_peer_name != nullptr);
    return group_peer_name->group_chat_id;
}

static void tox_event_group_peer_name_set_peer_id(Tox_Event_Group_Peer_Name *_Nonnull group_peer_name, uint32_t peer_id)
{
    assert(group_peer_name != nullptr);
    group_peer_name->peer_id = peer_id;
}
uint32_t tox_event_group_peer_name_get_peer_id(const Tox_Event_Group_Peer_Name *group_peer_name)
{
    assert(group_peer_name != nullptr);
    return group_peer_name->peer_id;
}

static bool tox_event_group_peer_name_set_peer_public_key(Tox_Event_Group_Peer_Name *_Nonnull group_peer_name, const uint8_t peer_public_key[_Nonnull TOX_PUBLIC_KEY_SIZE])
{
    assert(group_peer_name != nullptr);
    memcpy(group_peer_name->peer_public_key, peer_public_key, TOX_PUBLIC_KEY_SIZE);
    return true;
}
const uint8_t *tox_event_group_peer_name_get_peer_public_key(const Tox_Event_Group_Peer_Name *group_peer_name)
{
    assert(group_peer_name != nullptr);
    return group_peer_name->peer_public_key;
}

static bool tox_event_group_peer_name_set_name(Tox_Event_Group_Peer_Name *_Nonnull group_peer_name,
        const Memory *_Nonnull mem, const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(name_length) name, uint32_t name_length)
{
    assert(group_peer_name != nullptr);
    uint8_t *old_name = TOX_TAKE(group_peer_name->name);
    TOX_SET(group_peer_name->name, group_peer_name->name_length, nullptr, 0);
    free(old_name);

    if (name == nullptr) {
        assert(name_length == 0);
        return true;
    }

    if (name_length == 0) {
        TOX_SET(group_peer_name->name, group_peer_name->name_length, nullptr, 0);
        return true;
    }

    uint8_t *name_copy = (uint8_t *)mem_balloc(mem, name_length);

    if (name_copy == nullptr) {
        return false;
    }

    memcpy(name_copy, name, name_length);
    TOX_SET(group_peer_name->name, group_peer_name->name_length, name_copy, name_length);
    return true;
}
uint32_t tox_event_group_peer_name_get_name_length(const Tox_Event_Group_Peer_Name *group_peer_name)
{
    assert(group_peer_name != nullptr);
    return group_peer_name->name_length;
}
const uint8_t *tox_event_group_peer_name_get_name(const Tox_Event_Group_Peer_Name *group_peer_name)
{
    assert(group_peer_name != nullptr);
    return group_peer_name->name;
}

static void tox_event_group_peer_name_construct(Tox_Event_Group_Peer_Name *_Nonnull group_peer_name)
{
    (void)group_peer_name;
}
static void tox_event_group_peer_name_destruct(Tox_Event_Group_Peer_Name *TOX_EMPTIES _Nonnull group_peer_name, const Memory *_Nonnull mem)
{
    uint8_t *old_name = TOX_TAKE(group_peer_name->name);
    TOX_SET(group_peer_name->name, group_peer_name->name_length, nullptr, 0);
    free(old_name);
}

bool tox_event_group_peer_name_pack(
    const Tox_Event_Group_Peer_Name *event, Bin_Pack *bp)
{
    return bin_pack_array(bp, 5)
           && bin_pack_u32(bp, event->group_number)
           && bin_pack_bin(bp, event->group_chat_id, TOX_GROUP_CHAT_ID_SIZE)
           && bin_pack_u32(bp, event->peer_id)
           && bin_pack_bin(bp, event->peer_public_key, TOX_PUBLIC_KEY_SIZE)
           && bin_pack_bin(bp, event->name, event->name_length);
}

static bool tox_event_group_peer_name_unpack_into(Tox_Event_Group_Peer_Name *_Nonnull event, Bin_Unpack *_Nonnull bu)
{
    assert(event != nullptr);
    if (!bin_unpack_array_fixed(bu, 5, nullptr)) {
        return false;
    }

    return bin_unpack_u32(bu, &event->group_number)
           && bin_unpack_bin_fixed(bu, event->group_chat_id, TOX_GROUP_CHAT_ID_SIZE)
           && bin_unpack_u32(bu, &event->peer_id)
           && bin_unpack_bin_fixed(bu, event->peer_public_key, TOX_PUBLIC_KEY_SIZE)
           && unpack_field_name(event, bu);
}

/*****************************************************
 *
 * :: new/free/add/get/size/unpack
 *
 *****************************************************/

const Tox_Event_Group_Peer_Name *tox_event_get_group_peer_name(const Tox_Event *event)
{
    return event->type == TOX_EVENT_TYPE_GROUP_PEER_NAME ? event->data.group_peer_name : nullptr;
}

Tox_Event_Group_Peer_Name *TOX_OWNED _Nullable tox_event_group_peer_name_new(const Memory *mem)
{
    Tox_Event_Group_Peer_Name *const group_peer_name =
        (Tox_Event_Group_Peer_Name *)calloc(1, sizeof(Tox_Event_Group_Peer_Name));

    if (group_peer_name == nullptr) {
        return nullptr;
    }

    tox_event_group_peer_name_construct(group_peer_name);
    return group_peer_name;
}

void tox_event_group_peer_name_free(Tox_Event_Group_Peer_Name *TOX_OWNED _Nullable group_peer_name, const Memory *mem)
{
    (void)mem;
    if (group_peer_name != nullptr) {
        tox_event_group_peer_name_destruct(group_peer_name, mem);
        free(group_peer_name);
    }
}

static void tox_events_add_group_peer_name(Tox_Events_State *_Nonnull state, Tox_Event_Group_Peer_Name *TOX_OWNED _Nonnull group_peer_name)
{
    const Memory *mem = os_memory();
    if (state->events == nullptr) {
        tox_event_group_peer_name_free(group_peer_name, mem);
        return;
    }

    Tox_Event event = {0};
    event.type = TOX_EVENT_TYPE_GROUP_PEER_NAME;
    event.data.group_peer_name = group_peer_name;

    if (!tox_events_add(state->events, &event)) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
    }
}

Tox_Event_Group_Peer_Name *TOX_OWNED _Nullable tox_event_group_peer_name_unpack(Bin_Unpack *bu, const Memory *mem)
{
    Tox_Event_Group_Peer_Name *TOX_SINGLE const unpacked = tox_event_group_peer_name_new(mem);

    if (unpacked == nullptr) {
        return nullptr;
    }

    if (!tox_event_group_peer_name_unpack_into(unpacked, bu)) {
        tox_event_group_peer_name_free(unpacked, mem);
        return nullptr;
    }

    return unpacked;
}

/*****************************************************
 *
 * :: event handler
 *
 *****************************************************/

void tox_events_handle_group_peer_name(
    uint32_t group_number,
    const uint8_t group_chat_id[_Nonnull TOX_GROUP_CHAT_ID_SIZE],
    uint32_t peer_id,
    const uint8_t peer_public_key[_Nonnull TOX_PUBLIC_KEY_SIZE],
    const uint8_t *TOX_COUNTED_BY_OR_NULL(name_length) name, size_t name_length,
    Tox_Events_State *state)
{
    Tox_Event_Group_Peer_Name *TOX_SINGLE group_peer_name = tox_event_group_peer_name_new(os_memory());

    if (group_peer_name == nullptr) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return;
    }

    tox_event_group_peer_name_set_group_number(group_peer_name, group_number);
    tox_event_group_peer_name_set_group_chat_id(group_peer_name, group_chat_id);
    tox_event_group_peer_name_set_peer_id(group_peer_name, peer_id);
    tox_event_group_peer_name_set_peer_public_key(group_peer_name, peer_public_key);
    if (!tox_event_group_peer_name_set_name(group_peer_name, os_memory(), name, name_length)) {
        tox_event_group_peer_name_free(group_peer_name, os_memory());
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return;
    }

    tox_events_add_group_peer_name(tox_events_alloc(state), group_peer_name);
}

void tox_events_handle_group_peer_name_dispatch(Tox *tox, const Tox_Event_Group_Peer_Name *event, void *user_data)
{
    tox_group_peer_name_cb *const callback = tox->group_peer_name_callback;

    if (callback == nullptr) {
        return;
    }

    tox_unlock(tox);
    callback(tox, event->group_number, event->peer_id, event->name, event->name_length, user_data);
    tox_lock(tox);
}

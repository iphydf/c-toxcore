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
#include "../tox_pack.h"
#include "../tox_struct.h"
#include "../tox_unpack.h"

/*****************************************************
 *
 * :: struct and accessors
 *
 *****************************************************/

struct Tox_Event_Group_Peer_Exit {
    uint32_t group_number;
    uint8_t group_chat_id[TOX_GROUP_CHAT_ID_SIZE];
    uint32_t peer_id;
    uint8_t peer_public_key[TOX_PUBLIC_KEY_SIZE];
    Tox_Group_Exit_Type exit_type;
    uint8_t *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(name_length) name;
    uint32_t name_length;
    uint8_t *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(part_message_length) part_message;
    uint32_t part_message_length;
};

static void tox_event_group_peer_exit_set_group_number(Tox_Event_Group_Peer_Exit *_Nonnull group_peer_exit, uint32_t group_number)
{
    assert(group_peer_exit != nullptr);
    group_peer_exit->group_number = group_number;
}
uint32_t tox_event_group_peer_exit_get_group_number(const Tox_Event_Group_Peer_Exit *group_peer_exit)
{
    assert(group_peer_exit != nullptr);
    return group_peer_exit->group_number;
}

static bool unpack_field_name(Tox_Event_Group_Peer_Exit *_Nonnull event, Bin_Unpack *_Nonnull bu)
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

static bool unpack_field_part_message(Tox_Event_Group_Peer_Exit *_Nonnull event, Bin_Unpack *_Nonnull bu)
{
    Bin_Unpack_Bytes tmp = {nullptr, 0};
    if (!bin_unpack_bin(bu, &tmp)) {
        free(TOX_TAKE(tmp.data));
        return false;
    }
    uint8_t *old = TOX_TAKE(event->part_message);
    uint8_t *new_data = TOX_TAKE(tmp.data);
    TOX_SET(event->part_message, event->part_message_length, new_data, tmp.length);
    free(old);
    return true;
}

static bool tox_event_group_peer_exit_set_group_chat_id(Tox_Event_Group_Peer_Exit *_Nonnull group_peer_exit, const uint8_t group_chat_id[_Nonnull TOX_GROUP_CHAT_ID_SIZE])
{
    assert(group_peer_exit != nullptr);
    memcpy(group_peer_exit->group_chat_id, group_chat_id, TOX_GROUP_CHAT_ID_SIZE);
    return true;
}
const uint8_t *tox_event_group_peer_exit_get_group_chat_id(const Tox_Event_Group_Peer_Exit *group_peer_exit)
{
    assert(group_peer_exit != nullptr);
    return group_peer_exit->group_chat_id;
}

static void tox_event_group_peer_exit_set_peer_id(Tox_Event_Group_Peer_Exit *_Nonnull group_peer_exit, uint32_t peer_id)
{
    assert(group_peer_exit != nullptr);
    group_peer_exit->peer_id = peer_id;
}
uint32_t tox_event_group_peer_exit_get_peer_id(const Tox_Event_Group_Peer_Exit *group_peer_exit)
{
    assert(group_peer_exit != nullptr);
    return group_peer_exit->peer_id;
}

static bool tox_event_group_peer_exit_set_peer_public_key(Tox_Event_Group_Peer_Exit *_Nonnull group_peer_exit, const uint8_t peer_public_key[_Nonnull TOX_PUBLIC_KEY_SIZE])
{
    assert(group_peer_exit != nullptr);
    memcpy(group_peer_exit->peer_public_key, peer_public_key, TOX_PUBLIC_KEY_SIZE);
    return true;
}
const uint8_t *tox_event_group_peer_exit_get_peer_public_key(const Tox_Event_Group_Peer_Exit *group_peer_exit)
{
    assert(group_peer_exit != nullptr);
    return group_peer_exit->peer_public_key;
}

static void tox_event_group_peer_exit_set_exit_type(Tox_Event_Group_Peer_Exit *_Nonnull group_peer_exit, Tox_Group_Exit_Type exit_type)
{
    assert(group_peer_exit != nullptr);
    group_peer_exit->exit_type = exit_type;
}
Tox_Group_Exit_Type tox_event_group_peer_exit_get_exit_type(const Tox_Event_Group_Peer_Exit *group_peer_exit)
{
    assert(group_peer_exit != nullptr);
    return group_peer_exit->exit_type;
}

static bool tox_event_group_peer_exit_set_name(Tox_Event_Group_Peer_Exit *_Nonnull group_peer_exit,
        const Memory *_Nonnull mem, const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(name_length) name, uint32_t name_length)
{
    assert(group_peer_exit != nullptr);
    uint8_t *old_name = TOX_TAKE(group_peer_exit->name);
    TOX_SET(group_peer_exit->name, group_peer_exit->name_length, nullptr, 0);
    free(old_name);

    if (name == nullptr) {
        assert(name_length == 0);
        return true;
    }

    if (name_length == 0) {
        TOX_SET(group_peer_exit->name, group_peer_exit->name_length, nullptr, 0);
        return true;
    }

    uint8_t *name_copy = (uint8_t *)mem_balloc(mem, name_length);

    if (name_copy == nullptr) {
        return false;
    }

    memcpy(name_copy, name, name_length);
    TOX_SET(group_peer_exit->name, group_peer_exit->name_length, name_copy, name_length);
    return true;
}
uint32_t tox_event_group_peer_exit_get_name_length(const Tox_Event_Group_Peer_Exit *group_peer_exit)
{
    assert(group_peer_exit != nullptr);
    return group_peer_exit->name_length;
}
const uint8_t *tox_event_group_peer_exit_get_name(const Tox_Event_Group_Peer_Exit *group_peer_exit)
{
    assert(group_peer_exit != nullptr);
    return group_peer_exit->name;
}

static bool tox_event_group_peer_exit_set_part_message(Tox_Event_Group_Peer_Exit *_Nonnull group_peer_exit,
        const Memory *_Nonnull mem, const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(part_message_length) part_message, uint32_t part_message_length)
{
    assert(group_peer_exit != nullptr);
    uint8_t *old_part_message = TOX_TAKE(group_peer_exit->part_message);
    TOX_SET(group_peer_exit->part_message, group_peer_exit->part_message_length, nullptr, 0);
    free(old_part_message);

    if (part_message == nullptr) {
        assert(part_message_length == 0);
        return true;
    }

    if (part_message_length == 0) {
        TOX_SET(group_peer_exit->part_message, group_peer_exit->part_message_length, nullptr, 0);
        return true;
    }

    uint8_t *part_message_copy = (uint8_t *)mem_balloc(mem, part_message_length);

    if (part_message_copy == nullptr) {
        return false;
    }

    memcpy(part_message_copy, part_message, part_message_length);
    TOX_SET(group_peer_exit->part_message, group_peer_exit->part_message_length, part_message_copy, part_message_length);
    return true;
}
uint32_t tox_event_group_peer_exit_get_part_message_length(const Tox_Event_Group_Peer_Exit *group_peer_exit)
{
    assert(group_peer_exit != nullptr);
    return group_peer_exit->part_message_length;
}
const uint8_t *tox_event_group_peer_exit_get_part_message(const Tox_Event_Group_Peer_Exit *group_peer_exit)
{
    assert(group_peer_exit != nullptr);
    return group_peer_exit->part_message;
}

static void tox_event_group_peer_exit_construct(Tox_Event_Group_Peer_Exit *_Nonnull group_peer_exit)
{
    (void)group_peer_exit;
}
static void tox_event_group_peer_exit_destruct(Tox_Event_Group_Peer_Exit *TOX_EMPTIES _Nonnull group_peer_exit, const Memory *_Nonnull mem)
{
    uint8_t *old_name = TOX_TAKE(group_peer_exit->name);
    TOX_SET(group_peer_exit->name, group_peer_exit->name_length, nullptr, 0);
    free(old_name);
    uint8_t *old_part_message = TOX_TAKE(group_peer_exit->part_message);
    TOX_SET(group_peer_exit->part_message, group_peer_exit->part_message_length, nullptr, 0);
    free(old_part_message);
}

bool tox_event_group_peer_exit_pack(
    const Tox_Event_Group_Peer_Exit *event, Bin_Pack *bp)
{
    return bin_pack_array(bp, 7)
           && bin_pack_u32(bp, event->group_number)
           && bin_pack_bin(bp, event->group_chat_id, TOX_GROUP_CHAT_ID_SIZE)
           && bin_pack_u32(bp, event->peer_id)
           && bin_pack_bin(bp, event->peer_public_key, TOX_PUBLIC_KEY_SIZE)
           && tox_group_exit_type_pack(event->exit_type, bp)
           && bin_pack_bin(bp, event->name, event->name_length)
           && bin_pack_bin(bp, event->part_message, event->part_message_length);
}

static bool tox_event_group_peer_exit_unpack_into(Tox_Event_Group_Peer_Exit *_Nonnull event, Bin_Unpack *_Nonnull bu)
{
    assert(event != nullptr);
    if (!bin_unpack_array_fixed(bu, 7, nullptr)) {
        return false;
    }

    return bin_unpack_u32(bu, &event->group_number)
           && bin_unpack_bin_fixed(bu, event->group_chat_id, TOX_GROUP_CHAT_ID_SIZE)
           && bin_unpack_u32(bu, &event->peer_id)
           && bin_unpack_bin_fixed(bu, event->peer_public_key, TOX_PUBLIC_KEY_SIZE)
           && tox_group_exit_type_unpack(&event->exit_type, bu)
           && unpack_field_name(event, bu)
           && unpack_field_part_message(event, bu);
}

/*****************************************************
 *
 * :: new/free/add/get/size/unpack
 *
 *****************************************************/

const Tox_Event_Group_Peer_Exit *tox_event_get_group_peer_exit(const Tox_Event *event)
{
    return event->type == TOX_EVENT_TYPE_GROUP_PEER_EXIT ? event->data.group_peer_exit : nullptr;
}

Tox_Event_Group_Peer_Exit *TOX_OWNED _Nullable tox_event_group_peer_exit_new(const Memory *mem)
{
    Tox_Event_Group_Peer_Exit *const group_peer_exit =
        (Tox_Event_Group_Peer_Exit *)calloc(1, sizeof(Tox_Event_Group_Peer_Exit));

    if (group_peer_exit == nullptr) {
        return nullptr;
    }

    tox_event_group_peer_exit_construct(group_peer_exit);
    return group_peer_exit;
}

void tox_event_group_peer_exit_free(Tox_Event_Group_Peer_Exit *TOX_OWNED _Nullable group_peer_exit, const Memory *mem)
{
    (void)mem;
    if (group_peer_exit != nullptr) {
        tox_event_group_peer_exit_destruct(group_peer_exit, mem);
        free(group_peer_exit);
    }
}

static void tox_events_add_group_peer_exit(Tox_Events_State *_Nonnull state, Tox_Event_Group_Peer_Exit *TOX_OWNED _Nonnull group_peer_exit)
{
    const Memory *mem = os_memory();
    if (state->events == nullptr) {
        tox_event_group_peer_exit_free(group_peer_exit, mem);
        return;
    }

    Tox_Event event = {0};
    event.type = TOX_EVENT_TYPE_GROUP_PEER_EXIT;
    event.data.group_peer_exit = group_peer_exit;

    if (!tox_events_add(state->events, &event)) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
    }
}

Tox_Event_Group_Peer_Exit *TOX_OWNED _Nullable tox_event_group_peer_exit_unpack(Bin_Unpack *bu, const Memory *mem)
{
    Tox_Event_Group_Peer_Exit *TOX_SINGLE const unpacked = tox_event_group_peer_exit_new(mem);

    if (unpacked == nullptr) {
        return nullptr;
    }

    if (!tox_event_group_peer_exit_unpack_into(unpacked, bu)) {
        tox_event_group_peer_exit_free(unpacked, mem);
        return nullptr;
    }

    return unpacked;
}

/*****************************************************
 *
 * :: event handler
 *
 *****************************************************/

void tox_events_handle_group_peer_exit(
    uint32_t group_number,
    const uint8_t group_chat_id[_Nonnull TOX_GROUP_CHAT_ID_SIZE],
    uint32_t peer_id,
    const uint8_t peer_public_key[_Nonnull TOX_PUBLIC_KEY_SIZE],
    Tox_Group_Exit_Type exit_type,
    const uint8_t *TOX_COUNTED_BY_OR_NULL(name_length) name, size_t name_length,
    const uint8_t *TOX_COUNTED_BY_OR_NULL(part_message_length) part_message, size_t part_message_length,
    Tox_Events_State *state)
{
    Tox_Event_Group_Peer_Exit *TOX_SINGLE group_peer_exit = tox_event_group_peer_exit_new(os_memory());

    if (group_peer_exit == nullptr) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return;
    }

    tox_event_group_peer_exit_set_group_number(group_peer_exit, group_number);
    tox_event_group_peer_exit_set_group_chat_id(group_peer_exit, group_chat_id);
    tox_event_group_peer_exit_set_peer_id(group_peer_exit, peer_id);
    tox_event_group_peer_exit_set_peer_public_key(group_peer_exit, peer_public_key);
    tox_event_group_peer_exit_set_exit_type(group_peer_exit, exit_type);
    if (!tox_event_group_peer_exit_set_name(group_peer_exit, os_memory(), name, name_length)) {
        tox_event_group_peer_exit_free(group_peer_exit, os_memory());
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return;
    }
    if (!tox_event_group_peer_exit_set_part_message(group_peer_exit, os_memory(), part_message, part_message_length)) {
        tox_event_group_peer_exit_free(group_peer_exit, os_memory());
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return;
    }

    tox_events_add_group_peer_exit(tox_events_alloc(state), group_peer_exit);
}

void tox_events_handle_group_peer_exit_dispatch(Tox *tox, const Tox_Event_Group_Peer_Exit *event, void *user_data)
{
    tox_group_peer_exit_cb *const callback = tox->group_peer_exit_callback;

    if (callback == nullptr) {
        return;
    }

    tox_unlock(tox);
    callback(tox, event->group_number, event->peer_id, event->exit_type, event->name, event->name_length, event->part_message, event->part_message_length, user_data);
    tox_lock(tox);
}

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

struct Tox_Event_Group_Invite {
    uint32_t friend_number;
    uint8_t friend_public_key[TOX_PUBLIC_KEY_SIZE];
    uint8_t *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(invite_data_length) invite_data;
    uint32_t invite_data_length;
    uint8_t *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(group_name_length) group_name;
    uint32_t group_name_length;
};

static void tox_event_group_invite_set_friend_number(Tox_Event_Group_Invite *_Nonnull group_invite, uint32_t friend_number)
{
    assert(group_invite != nullptr);
    group_invite->friend_number = friend_number;
}
uint32_t tox_event_group_invite_get_friend_number(const Tox_Event_Group_Invite *group_invite)
{
    assert(group_invite != nullptr);
    return group_invite->friend_number;
}

static bool unpack_field_invite_data(Tox_Event_Group_Invite *_Nonnull event, Bin_Unpack *_Nonnull bu)
{
    Bin_Unpack_Bytes tmp = {nullptr, 0};
    if (!bin_unpack_bin(bu, &tmp)) {
        free(TOX_TAKE(tmp.data));
        return false;
    }
    uint8_t *old = TOX_TAKE(event->invite_data);
    uint8_t *new_data = TOX_TAKE(tmp.data);
    TOX_SET(event->invite_data, event->invite_data_length, new_data, tmp.length);
    free(old);
    return true;
}

static bool unpack_field_group_name(Tox_Event_Group_Invite *_Nonnull event, Bin_Unpack *_Nonnull bu)
{
    Bin_Unpack_Bytes tmp = {nullptr, 0};
    if (!bin_unpack_bin(bu, &tmp)) {
        free(TOX_TAKE(tmp.data));
        return false;
    }
    uint8_t *old = TOX_TAKE(event->group_name);
    uint8_t *new_data = TOX_TAKE(tmp.data);
    TOX_SET(event->group_name, event->group_name_length, new_data, tmp.length);
    free(old);
    return true;
}

static bool tox_event_group_invite_set_friend_public_key(Tox_Event_Group_Invite *_Nonnull group_invite, const uint8_t friend_public_key[_Nonnull TOX_PUBLIC_KEY_SIZE])
{
    assert(group_invite != nullptr);
    memcpy(group_invite->friend_public_key, friend_public_key, TOX_PUBLIC_KEY_SIZE);
    return true;
}
const uint8_t *tox_event_group_invite_get_friend_public_key(const Tox_Event_Group_Invite *group_invite)
{
    assert(group_invite != nullptr);
    return group_invite->friend_public_key;
}

static bool tox_event_group_invite_set_invite_data(Tox_Event_Group_Invite *_Nonnull group_invite,
        const Memory *_Nonnull mem, const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(invite_data_length) invite_data, uint32_t invite_data_length)
{
    assert(group_invite != nullptr);
    uint8_t *old_invite_data = TOX_TAKE(group_invite->invite_data);
    TOX_SET(group_invite->invite_data, group_invite->invite_data_length, nullptr, 0);
    free(old_invite_data);

    if (invite_data == nullptr) {
        assert(invite_data_length == 0);
        return true;
    }

    if (invite_data_length == 0) {
        TOX_SET(group_invite->invite_data, group_invite->invite_data_length, nullptr, 0);
        return true;
    }

    uint8_t *invite_data_copy = (uint8_t *)mem_balloc(mem, invite_data_length);

    if (invite_data_copy == nullptr) {
        return false;
    }

    memcpy(invite_data_copy, invite_data, invite_data_length);
    TOX_SET(group_invite->invite_data, group_invite->invite_data_length, invite_data_copy, invite_data_length);
    return true;
}
uint32_t tox_event_group_invite_get_invite_data_length(const Tox_Event_Group_Invite *group_invite)
{
    assert(group_invite != nullptr);
    return group_invite->invite_data_length;
}
const uint8_t *tox_event_group_invite_get_invite_data(const Tox_Event_Group_Invite *group_invite)
{
    assert(group_invite != nullptr);
    return group_invite->invite_data;
}

static bool tox_event_group_invite_set_group_name(Tox_Event_Group_Invite *_Nonnull group_invite,
        const Memory *_Nonnull mem, const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(group_name_length) group_name, uint32_t group_name_length)
{
    assert(group_invite != nullptr);
    uint8_t *old_group_name = TOX_TAKE(group_invite->group_name);
    TOX_SET(group_invite->group_name, group_invite->group_name_length, nullptr, 0);
    free(old_group_name);

    if (group_name == nullptr) {
        assert(group_name_length == 0);
        return true;
    }

    if (group_name_length == 0) {
        TOX_SET(group_invite->group_name, group_invite->group_name_length, nullptr, 0);
        return true;
    }

    uint8_t *group_name_copy = (uint8_t *)mem_balloc(mem, group_name_length);

    if (group_name_copy == nullptr) {
        return false;
    }

    memcpy(group_name_copy, group_name, group_name_length);
    TOX_SET(group_invite->group_name, group_invite->group_name_length, group_name_copy, group_name_length);
    return true;
}
uint32_t tox_event_group_invite_get_group_name_length(const Tox_Event_Group_Invite *group_invite)
{
    assert(group_invite != nullptr);
    return group_invite->group_name_length;
}
const uint8_t *tox_event_group_invite_get_group_name(const Tox_Event_Group_Invite *group_invite)
{
    assert(group_invite != nullptr);
    return group_invite->group_name;
}

static void tox_event_group_invite_construct(Tox_Event_Group_Invite *_Nonnull group_invite)
{
    (void)group_invite;
}
static void tox_event_group_invite_destruct(Tox_Event_Group_Invite *TOX_EMPTIES _Nonnull group_invite, const Memory *_Nonnull mem)
{
    uint8_t *old_invite_data = TOX_TAKE(group_invite->invite_data);
    TOX_SET(group_invite->invite_data, group_invite->invite_data_length, nullptr, 0);
    free(old_invite_data);
    uint8_t *old_group_name = TOX_TAKE(group_invite->group_name);
    TOX_SET(group_invite->group_name, group_invite->group_name_length, nullptr, 0);
    free(old_group_name);
}

bool tox_event_group_invite_pack(
    const Tox_Event_Group_Invite *event, Bin_Pack *bp)
{
    return bin_pack_array(bp, 4)
           && bin_pack_u32(bp, event->friend_number)
           && bin_pack_bin(bp, event->friend_public_key, TOX_PUBLIC_KEY_SIZE)
           && bin_pack_bin(bp, event->invite_data, event->invite_data_length)
           && bin_pack_bin(bp, event->group_name, event->group_name_length);
}

static bool tox_event_group_invite_unpack_into(Tox_Event_Group_Invite *_Nonnull event, Bin_Unpack *_Nonnull bu)
{
    assert(event != nullptr);
    if (!bin_unpack_array_fixed(bu, 4, nullptr)) {
        return false;
    }

    return bin_unpack_u32(bu, &event->friend_number)
           && bin_unpack_bin_fixed(bu, event->friend_public_key, TOX_PUBLIC_KEY_SIZE)
           && unpack_field_invite_data(event, bu)
           && unpack_field_group_name(event, bu);
}

/*****************************************************
 *
 * :: new/free/add/get/size/unpack
 *
 *****************************************************/

const Tox_Event_Group_Invite *tox_event_get_group_invite(const Tox_Event *event)
{
    return event->type == TOX_EVENT_TYPE_GROUP_INVITE ? event->data.group_invite : nullptr;
}

Tox_Event_Group_Invite *TOX_OWNED _Nullable tox_event_group_invite_new(const Memory *mem)
{
    Tox_Event_Group_Invite *const group_invite =
        (Tox_Event_Group_Invite *)calloc(1, sizeof(Tox_Event_Group_Invite));

    if (group_invite == nullptr) {
        return nullptr;
    }

    tox_event_group_invite_construct(group_invite);
    return group_invite;
}

void tox_event_group_invite_free(Tox_Event_Group_Invite *TOX_OWNED _Nullable group_invite, const Memory *mem)
{
    (void)mem;
    if (group_invite != nullptr) {
        tox_event_group_invite_destruct(group_invite, mem);
        free(group_invite);
    }
}

static void tox_events_add_group_invite(Tox_Events_State *_Nonnull state, Tox_Event_Group_Invite *TOX_OWNED _Nonnull group_invite)
{
    const Memory *mem = os_memory();
    if (state->events == nullptr) {
        tox_event_group_invite_free(group_invite, mem);
        return;
    }

    Tox_Event event = {0};
    event.type = TOX_EVENT_TYPE_GROUP_INVITE;
    event.data.group_invite = group_invite;

    if (!tox_events_add(state->events, &event)) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
    }
}

Tox_Event_Group_Invite *TOX_OWNED _Nullable tox_event_group_invite_unpack(Bin_Unpack *bu, const Memory *mem)
{
    Tox_Event_Group_Invite *TOX_SINGLE const unpacked = tox_event_group_invite_new(mem);

    if (unpacked == nullptr) {
        return nullptr;
    }

    if (!tox_event_group_invite_unpack_into(unpacked, bu)) {
        tox_event_group_invite_free(unpacked, mem);
        return nullptr;
    }

    return unpacked;
}

/*****************************************************
 *
 * :: event handler
 *
 *****************************************************/

void tox_events_handle_group_invite(
    uint32_t friend_number,
    const uint8_t friend_public_key[_Nonnull TOX_PUBLIC_KEY_SIZE],
    const uint8_t *TOX_COUNTED_BY_OR_NULL(invite_data_length) invite_data, size_t invite_data_length,
    const uint8_t *TOX_COUNTED_BY_OR_NULL(group_name_length) group_name, size_t group_name_length,
    Tox_Events_State *state)
{
    Tox_Event_Group_Invite *TOX_SINGLE group_invite = tox_event_group_invite_new(os_memory());

    if (group_invite == nullptr) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return;
    }

    tox_event_group_invite_set_friend_number(group_invite, friend_number);
    tox_event_group_invite_set_friend_public_key(group_invite, friend_public_key);
    if (!tox_event_group_invite_set_invite_data(group_invite, os_memory(), invite_data, invite_data_length)) {
        tox_event_group_invite_free(group_invite, os_memory());
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return;
    }
    if (!tox_event_group_invite_set_group_name(group_invite, os_memory(), group_name, group_name_length)) {
        tox_event_group_invite_free(group_invite, os_memory());
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return;
    }

    tox_events_add_group_invite(tox_events_alloc(state), group_invite);
}

void tox_events_handle_group_invite_dispatch(Tox *tox, const Tox_Event_Group_Invite *event, void *user_data)
{
    tox_group_invite_cb *const callback = tox->group_invite_callback;

    if (callback == nullptr) {
        return;
    }

    tox_unlock(tox);
    callback(tox, event->friend_number, event->invite_data, event->invite_data_length, event->group_name, event->group_name_length, user_data);
    tox_lock(tox);
}

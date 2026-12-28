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

struct Tox_Event_Group_Password {
    uint32_t group_number;
    uint8_t group_chat_id[TOX_GROUP_CHAT_ID_SIZE];
    uint8_t *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(password_length) password;
    uint32_t password_length;
};

static void tox_event_group_password_set_group_number(Tox_Event_Group_Password *_Nonnull group_password, uint32_t group_number)
{
    assert(group_password != nullptr);
    group_password->group_number = group_number;
}
uint32_t tox_event_group_password_get_group_number(const Tox_Event_Group_Password *group_password)
{
    assert(group_password != nullptr);
    return group_password->group_number;
}

static bool unpack_field_password(Tox_Event_Group_Password *_Nonnull event, Bin_Unpack *_Nonnull bu)
{
    Bin_Unpack_Bytes tmp = {nullptr, 0};
    if (!bin_unpack_bin(bu, &tmp)) {
        free(TOX_TAKE(tmp.data));
        return false;
    }
    uint8_t *old = TOX_TAKE(event->password);
    uint8_t *new_data = TOX_TAKE(tmp.data);
    TOX_SET(event->password, event->password_length, new_data, tmp.length);
    free(old);
    return true;
}

static bool tox_event_group_password_set_group_chat_id(Tox_Event_Group_Password *_Nonnull group_password, const uint8_t group_chat_id[_Nonnull TOX_GROUP_CHAT_ID_SIZE])
{
    assert(group_password != nullptr);
    memcpy(group_password->group_chat_id, group_chat_id, TOX_GROUP_CHAT_ID_SIZE);
    return true;
}
const uint8_t *tox_event_group_password_get_group_chat_id(const Tox_Event_Group_Password *group_password)
{
    assert(group_password != nullptr);
    return group_password->group_chat_id;
}

static bool tox_event_group_password_set_password(Tox_Event_Group_Password *_Nonnull group_password,
        const Memory *_Nonnull mem, const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(password_length) password, uint32_t password_length)
{
    assert(group_password != nullptr);
    uint8_t *old_password = TOX_TAKE(group_password->password);
    TOX_SET(group_password->password, group_password->password_length, nullptr, 0);
    free(old_password);

    if (password == nullptr) {
        assert(password_length == 0);
        return true;
    }

    if (password_length == 0) {
        TOX_SET(group_password->password, group_password->password_length, nullptr, 0);
        return true;
    }

    uint8_t *password_copy = (uint8_t *)mem_balloc(mem, password_length);

    if (password_copy == nullptr) {
        return false;
    }

    memcpy(password_copy, password, password_length);
    TOX_SET(group_password->password, group_password->password_length, password_copy, password_length);
    return true;
}
uint32_t tox_event_group_password_get_password_length(const Tox_Event_Group_Password *group_password)
{
    assert(group_password != nullptr);
    return group_password->password_length;
}
const uint8_t *tox_event_group_password_get_password(const Tox_Event_Group_Password *group_password)
{
    assert(group_password != nullptr);
    return group_password->password;
}

static void tox_event_group_password_construct(Tox_Event_Group_Password *_Nonnull group_password)
{
    (void)group_password;
}
static void tox_event_group_password_destruct(Tox_Event_Group_Password *TOX_EMPTIES _Nonnull group_password, const Memory *_Nonnull mem)
{
    uint8_t *old_password = TOX_TAKE(group_password->password);
    TOX_SET(group_password->password, group_password->password_length, nullptr, 0);
    free(old_password);
}

bool tox_event_group_password_pack(
    const Tox_Event_Group_Password *event, Bin_Pack *bp)
{
    return bin_pack_array(bp, 3)
           && bin_pack_u32(bp, event->group_number)
           && bin_pack_bin(bp, event->group_chat_id, TOX_GROUP_CHAT_ID_SIZE)
           && bin_pack_bin(bp, event->password, event->password_length);
}

static bool tox_event_group_password_unpack_into(Tox_Event_Group_Password *_Nonnull event, Bin_Unpack *_Nonnull bu)
{
    assert(event != nullptr);
    if (!bin_unpack_array_fixed(bu, 3, nullptr)) {
        return false;
    }

    return bin_unpack_u32(bu, &event->group_number)
           && bin_unpack_bin_fixed(bu, event->group_chat_id, TOX_GROUP_CHAT_ID_SIZE)
           && unpack_field_password(event, bu);
}

/*****************************************************
 *
 * :: new/free/add/get/size/unpack
 *
 *****************************************************/

const Tox_Event_Group_Password *tox_event_get_group_password(const Tox_Event *event)
{
    return event->type == TOX_EVENT_TYPE_GROUP_PASSWORD ? event->data.group_password : nullptr;
}

Tox_Event_Group_Password *TOX_OWNED _Nullable tox_event_group_password_new(const Memory *mem)
{
    Tox_Event_Group_Password *const group_password =
        (Tox_Event_Group_Password *)calloc(1, sizeof(Tox_Event_Group_Password));

    if (group_password == nullptr) {
        return nullptr;
    }

    tox_event_group_password_construct(group_password);
    return group_password;
}

void tox_event_group_password_free(Tox_Event_Group_Password *TOX_OWNED _Nullable group_password, const Memory *mem)
{
    (void)mem;
    if (group_password != nullptr) {
        tox_event_group_password_destruct(group_password, mem);
        free(group_password);
    }
}

static void tox_events_add_group_password(Tox_Events_State *_Nonnull state, Tox_Event_Group_Password *TOX_OWNED _Nonnull group_password)
{
    const Memory *mem = os_memory();
    if (state->events == nullptr) {
        tox_event_group_password_free(group_password, mem);
        return;
    }

    Tox_Event event = {0};
    event.type = TOX_EVENT_TYPE_GROUP_PASSWORD;
    event.data.group_password = group_password;

    if (!tox_events_add(state->events, &event)) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
    }
}

Tox_Event_Group_Password *TOX_OWNED _Nullable tox_event_group_password_unpack(Bin_Unpack *bu, const Memory *mem)
{
    Tox_Event_Group_Password *TOX_SINGLE const unpacked = tox_event_group_password_new(mem);

    if (unpacked == nullptr) {
        return nullptr;
    }

    if (!tox_event_group_password_unpack_into(unpacked, bu)) {
        tox_event_group_password_free(unpacked, mem);
        return nullptr;
    }

    return unpacked;
}

/*****************************************************
 *
 * :: event handler
 *
 *****************************************************/

void tox_events_handle_group_password(
    uint32_t group_number,
    const uint8_t group_chat_id[_Nonnull TOX_GROUP_CHAT_ID_SIZE],
    const uint8_t *TOX_COUNTED_BY_OR_NULL(password_length) password, size_t password_length,
    Tox_Events_State *state)
{
    Tox_Event_Group_Password *TOX_SINGLE group_password = tox_event_group_password_new(os_memory());

    if (group_password == nullptr) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return;
    }

    tox_event_group_password_set_group_number(group_password, group_number);
    tox_event_group_password_set_group_chat_id(group_password, group_chat_id);
    if (!tox_event_group_password_set_password(group_password, os_memory(), password, password_length)) {
        tox_event_group_password_free(group_password, os_memory());
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return;
    }

    tox_events_add_group_password(tox_events_alloc(state), group_password);
}

void tox_events_handle_group_password_dispatch(Tox *tox, const Tox_Event_Group_Password *event, void *user_data)
{
    tox_group_password_cb *const callback = tox->group_password_callback;

    if (callback == nullptr) {
        return;
    }

    tox_unlock(tox);
    callback(tox, event->group_number, event->password, event->password_length, user_data);
    tox_lock(tox);
}

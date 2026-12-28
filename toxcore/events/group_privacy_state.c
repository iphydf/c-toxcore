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

struct Tox_Event_Group_Privacy_State {
    uint32_t group_number;
    uint8_t group_chat_id[TOX_GROUP_CHAT_ID_SIZE];
    Tox_Group_Privacy_State privacy_state;
};

static void tox_event_group_privacy_state_set_group_number(Tox_Event_Group_Privacy_State *_Nonnull group_privacy_state, uint32_t group_number)
{
    assert(group_privacy_state != nullptr);
    group_privacy_state->group_number = group_number;
}
uint32_t tox_event_group_privacy_state_get_group_number(const Tox_Event_Group_Privacy_State *group_privacy_state)
{
    assert(group_privacy_state != nullptr);
    return group_privacy_state->group_number;
}

static bool tox_event_group_privacy_state_set_group_chat_id(Tox_Event_Group_Privacy_State *_Nonnull group_privacy_state, const uint8_t group_chat_id[_Nonnull TOX_GROUP_CHAT_ID_SIZE])
{
    assert(group_privacy_state != nullptr);
    memcpy(group_privacy_state->group_chat_id, group_chat_id, TOX_GROUP_CHAT_ID_SIZE);
    return true;
}
const uint8_t *tox_event_group_privacy_state_get_group_chat_id(const Tox_Event_Group_Privacy_State *group_privacy_state)
{
    assert(group_privacy_state != nullptr);
    return group_privacy_state->group_chat_id;
}

static void tox_event_group_privacy_state_set_privacy_state(Tox_Event_Group_Privacy_State *_Nonnull group_privacy_state, Tox_Group_Privacy_State privacy_state)
{
    assert(group_privacy_state != nullptr);
    group_privacy_state->privacy_state = privacy_state;
}
Tox_Group_Privacy_State tox_event_group_privacy_state_get_privacy_state(const Tox_Event_Group_Privacy_State *group_privacy_state)
{
    assert(group_privacy_state != nullptr);
    return group_privacy_state->privacy_state;
}

static void tox_event_group_privacy_state_construct(Tox_Event_Group_Privacy_State *_Nonnull group_privacy_state)
{
    (void)group_privacy_state;
}
static void tox_event_group_privacy_state_destruct(Tox_Event_Group_Privacy_State *TOX_EMPTIES _Nonnull group_privacy_state, const Memory *_Nonnull mem)
{
    return;
}

bool tox_event_group_privacy_state_pack(
    const Tox_Event_Group_Privacy_State *event, Bin_Pack *bp)
{
    return bin_pack_array(bp, 3)
           && bin_pack_u32(bp, event->group_number)
           && bin_pack_bin(bp, event->group_chat_id, TOX_GROUP_CHAT_ID_SIZE)
           && tox_group_privacy_state_pack(event->privacy_state, bp);
}

static bool tox_event_group_privacy_state_unpack_into(Tox_Event_Group_Privacy_State *_Nonnull event, Bin_Unpack *_Nonnull bu)
{
    assert(event != nullptr);
    if (!bin_unpack_array_fixed(bu, 3, nullptr)) {
        return false;
    }

    return bin_unpack_u32(bu, &event->group_number)
           && bin_unpack_bin_fixed(bu, event->group_chat_id, TOX_GROUP_CHAT_ID_SIZE)
           && tox_group_privacy_state_unpack(&event->privacy_state, bu);
}

/*****************************************************
 *
 * :: new/free/add/get/size/unpack
 *
 *****************************************************/

const Tox_Event_Group_Privacy_State *tox_event_get_group_privacy_state(const Tox_Event *event)
{
    return event->type == TOX_EVENT_TYPE_GROUP_PRIVACY_STATE ? event->data.group_privacy_state : nullptr;
}

Tox_Event_Group_Privacy_State *TOX_OWNED _Nullable tox_event_group_privacy_state_new(const Memory *mem)
{
    Tox_Event_Group_Privacy_State *const group_privacy_state =
        (Tox_Event_Group_Privacy_State *)calloc(1, sizeof(Tox_Event_Group_Privacy_State));

    if (group_privacy_state == nullptr) {
        return nullptr;
    }

    tox_event_group_privacy_state_construct(group_privacy_state);
    return group_privacy_state;
}

void tox_event_group_privacy_state_free(Tox_Event_Group_Privacy_State *TOX_OWNED _Nullable group_privacy_state, const Memory *mem)
{
    (void)mem;
    if (group_privacy_state != nullptr) {
        tox_event_group_privacy_state_destruct(group_privacy_state, mem);
        free(group_privacy_state);
    }
}

static void tox_events_add_group_privacy_state(Tox_Events_State *_Nonnull state, Tox_Event_Group_Privacy_State *TOX_OWNED _Nonnull group_privacy_state)
{
    const Memory *mem = os_memory();
    if (state->events == nullptr) {
        tox_event_group_privacy_state_free(group_privacy_state, mem);
        return;
    }

    Tox_Event event = {0};
    event.type = TOX_EVENT_TYPE_GROUP_PRIVACY_STATE;
    event.data.group_privacy_state = group_privacy_state;

    if (!tox_events_add(state->events, &event)) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
    }
}

Tox_Event_Group_Privacy_State *TOX_OWNED _Nullable tox_event_group_privacy_state_unpack(Bin_Unpack *bu, const Memory *mem)
{
    Tox_Event_Group_Privacy_State *TOX_SINGLE const unpacked = tox_event_group_privacy_state_new(mem);

    if (unpacked == nullptr) {
        return nullptr;
    }

    if (!tox_event_group_privacy_state_unpack_into(unpacked, bu)) {
        tox_event_group_privacy_state_free(unpacked, mem);
        return nullptr;
    }

    return unpacked;
}

/*****************************************************
 *
 * :: event handler
 *
 *****************************************************/

void tox_events_handle_group_privacy_state(
    uint32_t group_number,
    const uint8_t group_chat_id[_Nonnull TOX_GROUP_CHAT_ID_SIZE],
    Tox_Group_Privacy_State privacy_state,
    Tox_Events_State *state)
{
    Tox_Event_Group_Privacy_State *TOX_SINGLE group_privacy_state = tox_event_group_privacy_state_new(os_memory());

    if (group_privacy_state == nullptr) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return;
    }

    tox_event_group_privacy_state_set_group_number(group_privacy_state, group_number);
    tox_event_group_privacy_state_set_group_chat_id(group_privacy_state, group_chat_id);
    tox_event_group_privacy_state_set_privacy_state(group_privacy_state, privacy_state);

    tox_events_add_group_privacy_state(tox_events_alloc(state), group_privacy_state);
}

void tox_events_handle_group_privacy_state_dispatch(Tox *tox, const Tox_Event_Group_Privacy_State *event, void *user_data)
{
    tox_group_privacy_state_cb *const callback = tox->group_privacy_state_callback;

    if (callback == nullptr) {
        return;
    }

    tox_unlock(tox);
    callback(tox, event->group_number, event->privacy_state, user_data);
    tox_lock(tox);
}

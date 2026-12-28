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

struct Tox_Event_Group_Join_Fail {
    uint32_t group_number;
    uint8_t group_chat_id[TOX_GROUP_CHAT_ID_SIZE];
    Tox_Group_Join_Fail fail_type;
};

static void tox_event_group_join_fail_set_group_number(Tox_Event_Group_Join_Fail *_Nonnull group_join_fail, uint32_t group_number)
{
    assert(group_join_fail != nullptr);
    group_join_fail->group_number = group_number;
}
uint32_t tox_event_group_join_fail_get_group_number(const Tox_Event_Group_Join_Fail *group_join_fail)
{
    assert(group_join_fail != nullptr);
    return group_join_fail->group_number;
}

static bool tox_event_group_join_fail_set_group_chat_id(Tox_Event_Group_Join_Fail *_Nonnull group_join_fail, const uint8_t group_chat_id[_Nonnull TOX_GROUP_CHAT_ID_SIZE])
{
    assert(group_join_fail != nullptr);
    memcpy(group_join_fail->group_chat_id, group_chat_id, TOX_GROUP_CHAT_ID_SIZE);
    return true;
}
const uint8_t *tox_event_group_join_fail_get_group_chat_id(const Tox_Event_Group_Join_Fail *group_join_fail)
{
    assert(group_join_fail != nullptr);
    return group_join_fail->group_chat_id;
}

static void tox_event_group_join_fail_set_fail_type(Tox_Event_Group_Join_Fail *_Nonnull group_join_fail, Tox_Group_Join_Fail fail_type)
{
    assert(group_join_fail != nullptr);
    group_join_fail->fail_type = fail_type;
}
Tox_Group_Join_Fail tox_event_group_join_fail_get_fail_type(const Tox_Event_Group_Join_Fail *group_join_fail)
{
    assert(group_join_fail != nullptr);
    return group_join_fail->fail_type;
}

static void tox_event_group_join_fail_construct(Tox_Event_Group_Join_Fail *_Nonnull group_join_fail)
{
    (void)group_join_fail;
}
static void tox_event_group_join_fail_destruct(Tox_Event_Group_Join_Fail *TOX_EMPTIES _Nonnull group_join_fail, const Memory *_Nonnull mem)
{
    return;
}

bool tox_event_group_join_fail_pack(
    const Tox_Event_Group_Join_Fail *event, Bin_Pack *bp)
{
    return bin_pack_array(bp, 3)
           && bin_pack_u32(bp, event->group_number)
           && bin_pack_bin(bp, event->group_chat_id, TOX_GROUP_CHAT_ID_SIZE)
           && tox_group_join_fail_pack(event->fail_type, bp);
}

static bool tox_event_group_join_fail_unpack_into(Tox_Event_Group_Join_Fail *_Nonnull event, Bin_Unpack *_Nonnull bu)
{
    assert(event != nullptr);
    if (!bin_unpack_array_fixed(bu, 3, nullptr)) {
        return false;
    }

    return bin_unpack_u32(bu, &event->group_number)
           && bin_unpack_bin_fixed(bu, event->group_chat_id, TOX_GROUP_CHAT_ID_SIZE)
           && tox_group_join_fail_unpack(&event->fail_type, bu);
}

/*****************************************************
 *
 * :: new/free/add/get/size/unpack
 *
 *****************************************************/

const Tox_Event_Group_Join_Fail *tox_event_get_group_join_fail(const Tox_Event *event)
{
    return event->type == TOX_EVENT_TYPE_GROUP_JOIN_FAIL ? event->data.group_join_fail : nullptr;
}

Tox_Event_Group_Join_Fail *TOX_OWNED _Nullable tox_event_group_join_fail_new(const Memory *mem)
{
    Tox_Event_Group_Join_Fail *const group_join_fail =
        (Tox_Event_Group_Join_Fail *)calloc(1, sizeof(Tox_Event_Group_Join_Fail));

    if (group_join_fail == nullptr) {
        return nullptr;
    }

    tox_event_group_join_fail_construct(group_join_fail);
    return group_join_fail;
}

void tox_event_group_join_fail_free(Tox_Event_Group_Join_Fail *TOX_OWNED _Nullable group_join_fail, const Memory *mem)
{
    (void)mem;
    if (group_join_fail != nullptr) {
        tox_event_group_join_fail_destruct(group_join_fail, mem);
        free(group_join_fail);
    }
}

static void tox_events_add_group_join_fail(Tox_Events_State *_Nonnull state, Tox_Event_Group_Join_Fail *TOX_OWNED _Nonnull group_join_fail)
{
    const Memory *mem = os_memory();
    if (state->events == nullptr) {
        tox_event_group_join_fail_free(group_join_fail, mem);
        return;
    }

    Tox_Event event = {0};
    event.type = TOX_EVENT_TYPE_GROUP_JOIN_FAIL;
    event.data.group_join_fail = group_join_fail;

    if (!tox_events_add(state->events, &event)) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
    }
}

Tox_Event_Group_Join_Fail *TOX_OWNED _Nullable tox_event_group_join_fail_unpack(Bin_Unpack *bu, const Memory *mem)
{
    Tox_Event_Group_Join_Fail *TOX_SINGLE const unpacked = tox_event_group_join_fail_new(mem);

    if (unpacked == nullptr) {
        return nullptr;
    }

    if (!tox_event_group_join_fail_unpack_into(unpacked, bu)) {
        tox_event_group_join_fail_free(unpacked, mem);
        return nullptr;
    }

    return unpacked;
}

/*****************************************************
 *
 * :: event handler
 *
 *****************************************************/

void tox_events_handle_group_join_fail(
    uint32_t group_number,
    const uint8_t group_chat_id[_Nonnull TOX_GROUP_CHAT_ID_SIZE],
    Tox_Group_Join_Fail fail_type,
    Tox_Events_State *state)
{
    Tox_Event_Group_Join_Fail *TOX_SINGLE group_join_fail = tox_event_group_join_fail_new(os_memory());

    if (group_join_fail == nullptr) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return;
    }

    tox_event_group_join_fail_set_group_number(group_join_fail, group_number);
    tox_event_group_join_fail_set_group_chat_id(group_join_fail, group_chat_id);
    tox_event_group_join_fail_set_fail_type(group_join_fail, fail_type);

    tox_events_add_group_join_fail(tox_events_alloc(state), group_join_fail);
}

void tox_events_handle_group_join_fail_dispatch(Tox *tox, const Tox_Event_Group_Join_Fail *event, void *user_data)
{
    tox_group_join_fail_cb *const callback = tox->group_join_fail_callback;

    if (callback == nullptr) {
        return;
    }

    tox_unlock(tox);
    callback(tox, event->group_number, event->fail_type, user_data);
    tox_lock(tox);
}

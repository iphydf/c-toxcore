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

struct Tox_Event_Group_Topic_Lock {
    uint32_t group_number;
    uint8_t group_chat_id[TOX_GROUP_CHAT_ID_SIZE];
    Tox_Group_Topic_Lock topic_lock;
};

static void tox_event_group_topic_lock_set_group_number(Tox_Event_Group_Topic_Lock *_Nonnull group_topic_lock, uint32_t group_number)
{
    assert(group_topic_lock != nullptr);
    group_topic_lock->group_number = group_number;
}
uint32_t tox_event_group_topic_lock_get_group_number(const Tox_Event_Group_Topic_Lock *group_topic_lock)
{
    assert(group_topic_lock != nullptr);
    return group_topic_lock->group_number;
}

static bool tox_event_group_topic_lock_set_group_chat_id(Tox_Event_Group_Topic_Lock *_Nonnull group_topic_lock, const uint8_t group_chat_id[_Nonnull TOX_GROUP_CHAT_ID_SIZE])
{
    assert(group_topic_lock != nullptr);
    memcpy(group_topic_lock->group_chat_id, group_chat_id, TOX_GROUP_CHAT_ID_SIZE);
    return true;
}
const uint8_t *tox_event_group_topic_lock_get_group_chat_id(const Tox_Event_Group_Topic_Lock *group_topic_lock)
{
    assert(group_topic_lock != nullptr);
    return group_topic_lock->group_chat_id;
}

static void tox_event_group_topic_lock_set_topic_lock(Tox_Event_Group_Topic_Lock *_Nonnull group_topic_lock, Tox_Group_Topic_Lock topic_lock)
{
    assert(group_topic_lock != nullptr);
    group_topic_lock->topic_lock = topic_lock;
}
Tox_Group_Topic_Lock tox_event_group_topic_lock_get_topic_lock(const Tox_Event_Group_Topic_Lock *group_topic_lock)
{
    assert(group_topic_lock != nullptr);
    return group_topic_lock->topic_lock;
}

static void tox_event_group_topic_lock_construct(Tox_Event_Group_Topic_Lock *_Nonnull group_topic_lock)
{
    (void)group_topic_lock;
}
static void tox_event_group_topic_lock_destruct(Tox_Event_Group_Topic_Lock *TOX_EMPTIES _Nonnull group_topic_lock, const Memory *_Nonnull mem)
{
    return;
}

bool tox_event_group_topic_lock_pack(
    const Tox_Event_Group_Topic_Lock *event, Bin_Pack *bp)
{
    return bin_pack_array(bp, 3)
           && bin_pack_u32(bp, event->group_number)
           && bin_pack_bin(bp, event->group_chat_id, TOX_GROUP_CHAT_ID_SIZE)
           && tox_group_topic_lock_pack(event->topic_lock, bp);
}

static bool tox_event_group_topic_lock_unpack_into(Tox_Event_Group_Topic_Lock *_Nonnull event, Bin_Unpack *_Nonnull bu)
{
    assert(event != nullptr);
    if (!bin_unpack_array_fixed(bu, 3, nullptr)) {
        return false;
    }

    return bin_unpack_u32(bu, &event->group_number)
           && bin_unpack_bin_fixed(bu, event->group_chat_id, TOX_GROUP_CHAT_ID_SIZE)
           && tox_group_topic_lock_unpack(&event->topic_lock, bu);
}

/*****************************************************
 *
 * :: new/free/add/get/size/unpack
 *
 *****************************************************/

const Tox_Event_Group_Topic_Lock *tox_event_get_group_topic_lock(const Tox_Event *event)
{
    return event->type == TOX_EVENT_TYPE_GROUP_TOPIC_LOCK ? event->data.group_topic_lock : nullptr;
}

Tox_Event_Group_Topic_Lock *TOX_OWNED _Nullable tox_event_group_topic_lock_new(const Memory *mem)
{
    Tox_Event_Group_Topic_Lock *const group_topic_lock =
        (Tox_Event_Group_Topic_Lock *)calloc(1, sizeof(Tox_Event_Group_Topic_Lock));

    if (group_topic_lock == nullptr) {
        return nullptr;
    }

    tox_event_group_topic_lock_construct(group_topic_lock);
    return group_topic_lock;
}

void tox_event_group_topic_lock_free(Tox_Event_Group_Topic_Lock *TOX_OWNED _Nullable group_topic_lock, const Memory *mem)
{
    (void)mem;
    if (group_topic_lock != nullptr) {
        tox_event_group_topic_lock_destruct(group_topic_lock, mem);
        free(group_topic_lock);
    }
}

static void tox_events_add_group_topic_lock(Tox_Events_State *_Nonnull state, Tox_Event_Group_Topic_Lock *TOX_OWNED _Nonnull group_topic_lock)
{
    const Memory *mem = os_memory();
    if (state->events == nullptr) {
        tox_event_group_topic_lock_free(group_topic_lock, mem);
        return;
    }

    Tox_Event event = {0};
    event.type = TOX_EVENT_TYPE_GROUP_TOPIC_LOCK;
    event.data.group_topic_lock = group_topic_lock;

    if (!tox_events_add(state->events, &event)) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
    }
}

Tox_Event_Group_Topic_Lock *TOX_OWNED _Nullable tox_event_group_topic_lock_unpack(Bin_Unpack *bu, const Memory *mem)
{
    Tox_Event_Group_Topic_Lock *TOX_SINGLE const unpacked = tox_event_group_topic_lock_new(mem);

    if (unpacked == nullptr) {
        return nullptr;
    }

    if (!tox_event_group_topic_lock_unpack_into(unpacked, bu)) {
        tox_event_group_topic_lock_free(unpacked, mem);
        return nullptr;
    }

    return unpacked;
}

/*****************************************************
 *
 * :: event handler
 *
 *****************************************************/

void tox_events_handle_group_topic_lock(
    uint32_t group_number,
    const uint8_t group_chat_id[_Nonnull TOX_GROUP_CHAT_ID_SIZE],
    Tox_Group_Topic_Lock topic_lock,
    Tox_Events_State *state)
{
    Tox_Event_Group_Topic_Lock *TOX_SINGLE group_topic_lock = tox_event_group_topic_lock_new(os_memory());

    if (group_topic_lock == nullptr) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return;
    }

    tox_event_group_topic_lock_set_group_number(group_topic_lock, group_number);
    tox_event_group_topic_lock_set_group_chat_id(group_topic_lock, group_chat_id);
    tox_event_group_topic_lock_set_topic_lock(group_topic_lock, topic_lock);

    tox_events_add_group_topic_lock(tox_events_alloc(state), group_topic_lock);
}

void tox_events_handle_group_topic_lock_dispatch(Tox *tox, const Tox_Event_Group_Topic_Lock *event, void *user_data)
{
    tox_group_topic_lock_cb *const callback = tox->group_topic_lock_callback;

    if (callback == nullptr) {
        return;
    }

    tox_unlock(tox);
    callback(tox, event->group_number, event->topic_lock, user_data);
    tox_lock(tox);
}

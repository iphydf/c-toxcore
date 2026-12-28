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

struct Tox_Event_Group_Peer_Join {
    uint32_t group_number;
    uint8_t group_chat_id[TOX_GROUP_CHAT_ID_SIZE];
    uint32_t peer_id;
    uint8_t peer_public_key[TOX_PUBLIC_KEY_SIZE];
};

static void tox_event_group_peer_join_set_group_number(Tox_Event_Group_Peer_Join *_Nonnull group_peer_join, uint32_t group_number)
{
    assert(group_peer_join != nullptr);
    group_peer_join->group_number = group_number;
}
uint32_t tox_event_group_peer_join_get_group_number(const Tox_Event_Group_Peer_Join *group_peer_join)
{
    assert(group_peer_join != nullptr);
    return group_peer_join->group_number;
}

static bool tox_event_group_peer_join_set_group_chat_id(Tox_Event_Group_Peer_Join *_Nonnull group_peer_join, const uint8_t group_chat_id[_Nonnull TOX_GROUP_CHAT_ID_SIZE])
{
    assert(group_peer_join != nullptr);
    memcpy(group_peer_join->group_chat_id, group_chat_id, TOX_GROUP_CHAT_ID_SIZE);
    return true;
}
const uint8_t *tox_event_group_peer_join_get_group_chat_id(const Tox_Event_Group_Peer_Join *group_peer_join)
{
    assert(group_peer_join != nullptr);
    return group_peer_join->group_chat_id;
}

static void tox_event_group_peer_join_set_peer_id(Tox_Event_Group_Peer_Join *_Nonnull group_peer_join, uint32_t peer_id)
{
    assert(group_peer_join != nullptr);
    group_peer_join->peer_id = peer_id;
}
uint32_t tox_event_group_peer_join_get_peer_id(const Tox_Event_Group_Peer_Join *group_peer_join)
{
    assert(group_peer_join != nullptr);
    return group_peer_join->peer_id;
}

static bool tox_event_group_peer_join_set_peer_public_key(Tox_Event_Group_Peer_Join *_Nonnull group_peer_join, const uint8_t peer_public_key[_Nonnull TOX_PUBLIC_KEY_SIZE])
{
    assert(group_peer_join != nullptr);
    memcpy(group_peer_join->peer_public_key, peer_public_key, TOX_PUBLIC_KEY_SIZE);
    return true;
}
const uint8_t *tox_event_group_peer_join_get_peer_public_key(const Tox_Event_Group_Peer_Join *group_peer_join)
{
    assert(group_peer_join != nullptr);
    return group_peer_join->peer_public_key;
}

static void tox_event_group_peer_join_construct(Tox_Event_Group_Peer_Join *_Nonnull group_peer_join)
{
    (void)group_peer_join;
}
static void tox_event_group_peer_join_destruct(Tox_Event_Group_Peer_Join *TOX_EMPTIES _Nonnull group_peer_join, const Memory *_Nonnull mem)
{
    return;
}

bool tox_event_group_peer_join_pack(
    const Tox_Event_Group_Peer_Join *event, Bin_Pack *bp)
{
    return bin_pack_array(bp, 4)
           && bin_pack_u32(bp, event->group_number)
           && bin_pack_bin(bp, event->group_chat_id, TOX_GROUP_CHAT_ID_SIZE)
           && bin_pack_u32(bp, event->peer_id)
           && bin_pack_bin(bp, event->peer_public_key, TOX_PUBLIC_KEY_SIZE);
}

static bool tox_event_group_peer_join_unpack_into(Tox_Event_Group_Peer_Join *_Nonnull event, Bin_Unpack *_Nonnull bu)
{
    assert(event != nullptr);
    if (!bin_unpack_array_fixed(bu, 4, nullptr)) {
        return false;
    }

    return bin_unpack_u32(bu, &event->group_number)
           && bin_unpack_bin_fixed(bu, event->group_chat_id, TOX_GROUP_CHAT_ID_SIZE)
           && bin_unpack_u32(bu, &event->peer_id)
           && bin_unpack_bin_fixed(bu, event->peer_public_key, TOX_PUBLIC_KEY_SIZE);
}

/*****************************************************
 *
 * :: new/free/add/get/size/unpack
 *
 *****************************************************/

const Tox_Event_Group_Peer_Join *tox_event_get_group_peer_join(const Tox_Event *event)
{
    return event->type == TOX_EVENT_TYPE_GROUP_PEER_JOIN ? event->data.group_peer_join : nullptr;
}

Tox_Event_Group_Peer_Join *TOX_OWNED _Nullable tox_event_group_peer_join_new(const Memory *mem)
{
    Tox_Event_Group_Peer_Join *const group_peer_join =
        (Tox_Event_Group_Peer_Join *)calloc(1, sizeof(Tox_Event_Group_Peer_Join));

    if (group_peer_join == nullptr) {
        return nullptr;
    }

    tox_event_group_peer_join_construct(group_peer_join);
    return group_peer_join;
}

void tox_event_group_peer_join_free(Tox_Event_Group_Peer_Join *TOX_OWNED _Nullable group_peer_join, const Memory *mem)
{
    (void)mem;
    if (group_peer_join != nullptr) {
        tox_event_group_peer_join_destruct(group_peer_join, mem);
        free(group_peer_join);
    }
}

static void tox_events_add_group_peer_join(Tox_Events_State *_Nonnull state, Tox_Event_Group_Peer_Join *TOX_OWNED _Nonnull group_peer_join)
{
    const Memory *mem = os_memory();
    if (state->events == nullptr) {
        tox_event_group_peer_join_free(group_peer_join, mem);
        return;
    }

    Tox_Event event = {0};
    event.type = TOX_EVENT_TYPE_GROUP_PEER_JOIN;
    event.data.group_peer_join = group_peer_join;

    if (!tox_events_add(state->events, &event)) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
    }
}

Tox_Event_Group_Peer_Join *TOX_OWNED _Nullable tox_event_group_peer_join_unpack(Bin_Unpack *bu, const Memory *mem)
{
    Tox_Event_Group_Peer_Join *TOX_SINGLE const unpacked = tox_event_group_peer_join_new(mem);

    if (unpacked == nullptr) {
        return nullptr;
    }

    if (!tox_event_group_peer_join_unpack_into(unpacked, bu)) {
        tox_event_group_peer_join_free(unpacked, mem);
        return nullptr;
    }

    return unpacked;
}

/*****************************************************
 *
 * :: event handler
 *
 *****************************************************/

void tox_events_handle_group_peer_join(
    uint32_t group_number,
    const uint8_t group_chat_id[_Nonnull TOX_GROUP_CHAT_ID_SIZE],
    uint32_t peer_id,
    const uint8_t peer_public_key[_Nonnull TOX_PUBLIC_KEY_SIZE],
    Tox_Events_State *state)
{
    Tox_Event_Group_Peer_Join *TOX_SINGLE group_peer_join = tox_event_group_peer_join_new(os_memory());

    if (group_peer_join == nullptr) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return;
    }

    tox_event_group_peer_join_set_group_number(group_peer_join, group_number);
    tox_event_group_peer_join_set_group_chat_id(group_peer_join, group_chat_id);
    tox_event_group_peer_join_set_peer_id(group_peer_join, peer_id);
    tox_event_group_peer_join_set_peer_public_key(group_peer_join, peer_public_key);

    tox_events_add_group_peer_join(tox_events_alloc(state), group_peer_join);
}

void tox_events_handle_group_peer_join_dispatch(Tox *tox, const Tox_Event_Group_Peer_Join *event, void *user_data)
{
    tox_group_peer_join_cb *const callback = tox->group_peer_join_callback;

    if (callback == nullptr) {
        return;
    }

    tox_unlock(tox);
    callback(tox, event->group_number, event->peer_id, user_data);
    tox_lock(tox);
}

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

struct Tox_Event_Group_Peer_Status {
    uint32_t group_number;
    uint8_t group_chat_id[TOX_GROUP_CHAT_ID_SIZE];
    uint32_t peer_id;
    uint8_t peer_public_key[TOX_PUBLIC_KEY_SIZE];
    Tox_User_Status status;
};

static void tox_event_group_peer_status_set_group_number(Tox_Event_Group_Peer_Status *_Nonnull group_peer_status, uint32_t group_number)
{
    assert(group_peer_status != nullptr);
    group_peer_status->group_number = group_number;
}
uint32_t tox_event_group_peer_status_get_group_number(const Tox_Event_Group_Peer_Status *group_peer_status)
{
    assert(group_peer_status != nullptr);
    return group_peer_status->group_number;
}

static bool tox_event_group_peer_status_set_group_chat_id(Tox_Event_Group_Peer_Status *_Nonnull group_peer_status, const uint8_t group_chat_id[_Nonnull TOX_GROUP_CHAT_ID_SIZE])
{
    assert(group_peer_status != nullptr);
    memcpy(group_peer_status->group_chat_id, group_chat_id, TOX_GROUP_CHAT_ID_SIZE);
    return true;
}
const uint8_t *tox_event_group_peer_status_get_group_chat_id(const Tox_Event_Group_Peer_Status *group_peer_status)
{
    assert(group_peer_status != nullptr);
    return group_peer_status->group_chat_id;
}

static void tox_event_group_peer_status_set_peer_id(Tox_Event_Group_Peer_Status *_Nonnull group_peer_status, uint32_t peer_id)
{
    assert(group_peer_status != nullptr);
    group_peer_status->peer_id = peer_id;
}
uint32_t tox_event_group_peer_status_get_peer_id(const Tox_Event_Group_Peer_Status *group_peer_status)
{
    assert(group_peer_status != nullptr);
    return group_peer_status->peer_id;
}

static bool tox_event_group_peer_status_set_peer_public_key(Tox_Event_Group_Peer_Status *_Nonnull group_peer_status, const uint8_t peer_public_key[_Nonnull TOX_PUBLIC_KEY_SIZE])
{
    assert(group_peer_status != nullptr);
    memcpy(group_peer_status->peer_public_key, peer_public_key, TOX_PUBLIC_KEY_SIZE);
    return true;
}
const uint8_t *tox_event_group_peer_status_get_peer_public_key(const Tox_Event_Group_Peer_Status *group_peer_status)
{
    assert(group_peer_status != nullptr);
    return group_peer_status->peer_public_key;
}

static void tox_event_group_peer_status_set_status(Tox_Event_Group_Peer_Status *_Nonnull group_peer_status, Tox_User_Status status)
{
    assert(group_peer_status != nullptr);
    group_peer_status->status = status;
}
Tox_User_Status tox_event_group_peer_status_get_status(const Tox_Event_Group_Peer_Status *group_peer_status)
{
    assert(group_peer_status != nullptr);
    return group_peer_status->status;
}

static void tox_event_group_peer_status_construct(Tox_Event_Group_Peer_Status *_Nonnull group_peer_status)
{
    (void)group_peer_status;
}
static void tox_event_group_peer_status_destruct(Tox_Event_Group_Peer_Status *TOX_EMPTIES _Nonnull group_peer_status, const Memory *_Nonnull mem)
{
    return;
}

bool tox_event_group_peer_status_pack(
    const Tox_Event_Group_Peer_Status *event, Bin_Pack *bp)
{
    return bin_pack_array(bp, 5)
           && bin_pack_u32(bp, event->group_number)
           && bin_pack_bin(bp, event->group_chat_id, TOX_GROUP_CHAT_ID_SIZE)
           && bin_pack_u32(bp, event->peer_id)
           && bin_pack_bin(bp, event->peer_public_key, TOX_PUBLIC_KEY_SIZE)
           && tox_user_status_pack(event->status, bp);
}

static bool tox_event_group_peer_status_unpack_into(Tox_Event_Group_Peer_Status *_Nonnull event, Bin_Unpack *_Nonnull bu)
{
    assert(event != nullptr);
    if (!bin_unpack_array_fixed(bu, 5, nullptr)) {
        return false;
    }

    return bin_unpack_u32(bu, &event->group_number)
           && bin_unpack_bin_fixed(bu, event->group_chat_id, TOX_GROUP_CHAT_ID_SIZE)
           && bin_unpack_u32(bu, &event->peer_id)
           && bin_unpack_bin_fixed(bu, event->peer_public_key, TOX_PUBLIC_KEY_SIZE)
           && tox_user_status_unpack(&event->status, bu);
}

/*****************************************************
 *
 * :: new/free/add/get/size/unpack
 *
 *****************************************************/

const Tox_Event_Group_Peer_Status *tox_event_get_group_peer_status(const Tox_Event *event)
{
    return event->type == TOX_EVENT_TYPE_GROUP_PEER_STATUS ? event->data.group_peer_status : nullptr;
}

Tox_Event_Group_Peer_Status *TOX_OWNED _Nullable tox_event_group_peer_status_new(const Memory *mem)
{
    Tox_Event_Group_Peer_Status *const group_peer_status =
        (Tox_Event_Group_Peer_Status *)calloc(1, sizeof(Tox_Event_Group_Peer_Status));

    if (group_peer_status == nullptr) {
        return nullptr;
    }

    tox_event_group_peer_status_construct(group_peer_status);
    return group_peer_status;
}

void tox_event_group_peer_status_free(Tox_Event_Group_Peer_Status *TOX_OWNED _Nullable group_peer_status, const Memory *mem)
{
    (void)mem;
    if (group_peer_status != nullptr) {
        tox_event_group_peer_status_destruct(group_peer_status, mem);
        free(group_peer_status);
    }
}

static void tox_events_add_group_peer_status(Tox_Events_State *_Nonnull state, Tox_Event_Group_Peer_Status *TOX_OWNED _Nonnull group_peer_status)
{
    const Memory *mem = os_memory();
    if (state->events == nullptr) {
        tox_event_group_peer_status_free(group_peer_status, mem);
        return;
    }

    Tox_Event event = {0};
    event.type = TOX_EVENT_TYPE_GROUP_PEER_STATUS;
    event.data.group_peer_status = group_peer_status;

    if (!tox_events_add(state->events, &event)) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
    }
}

Tox_Event_Group_Peer_Status *TOX_OWNED _Nullable tox_event_group_peer_status_unpack(Bin_Unpack *bu, const Memory *mem)
{
    Tox_Event_Group_Peer_Status *TOX_SINGLE const unpacked = tox_event_group_peer_status_new(mem);

    if (unpacked == nullptr) {
        return nullptr;
    }

    if (!tox_event_group_peer_status_unpack_into(unpacked, bu)) {
        tox_event_group_peer_status_free(unpacked, mem);
        return nullptr;
    }

    return unpacked;
}

/*****************************************************
 *
 * :: event handler
 *
 *****************************************************/

void tox_events_handle_group_peer_status(
    uint32_t group_number,
    const uint8_t group_chat_id[_Nonnull TOX_GROUP_CHAT_ID_SIZE],
    uint32_t peer_id,
    const uint8_t peer_public_key[_Nonnull TOX_PUBLIC_KEY_SIZE],
    Tox_User_Status status,
    Tox_Events_State *state)
{
    Tox_Event_Group_Peer_Status *TOX_SINGLE group_peer_status = tox_event_group_peer_status_new(os_memory());

    if (group_peer_status == nullptr) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return;
    }

    tox_event_group_peer_status_set_group_number(group_peer_status, group_number);
    tox_event_group_peer_status_set_group_chat_id(group_peer_status, group_chat_id);
    tox_event_group_peer_status_set_peer_id(group_peer_status, peer_id);
    tox_event_group_peer_status_set_peer_public_key(group_peer_status, peer_public_key);
    tox_event_group_peer_status_set_status(group_peer_status, status);

    tox_events_add_group_peer_status(tox_events_alloc(state), group_peer_status);
}

void tox_events_handle_group_peer_status_dispatch(Tox *tox, const Tox_Event_Group_Peer_Status *event, void *user_data)
{
    tox_group_peer_status_cb *const callback = tox->group_peer_status_callback;

    if (callback == nullptr) {
        return;
    }

    tox_unlock(tox);
    callback(tox, event->group_number, event->peer_id, event->status, user_data);
    tox_lock(tox);
}

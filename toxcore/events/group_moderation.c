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

struct Tox_Event_Group_Moderation {
    uint32_t group_number;
    uint8_t group_chat_id[TOX_GROUP_CHAT_ID_SIZE];
    uint32_t source_peer_id;
    uint8_t source_peer_public_key[TOX_PUBLIC_KEY_SIZE];
    uint32_t target_peer_id;
    uint8_t target_peer_public_key[TOX_PUBLIC_KEY_SIZE];
    Tox_Group_Mod_Event mod_type;
};

static void tox_event_group_moderation_set_group_number(Tox_Event_Group_Moderation *_Nonnull group_moderation, uint32_t group_number)
{
    assert(group_moderation != nullptr);
    group_moderation->group_number = group_number;
}
uint32_t tox_event_group_moderation_get_group_number(const Tox_Event_Group_Moderation *group_moderation)
{
    assert(group_moderation != nullptr);
    return group_moderation->group_number;
}

static bool tox_event_group_moderation_set_group_chat_id(Tox_Event_Group_Moderation *_Nonnull group_moderation, const uint8_t group_chat_id[_Nonnull TOX_GROUP_CHAT_ID_SIZE])
{
    assert(group_moderation != nullptr);
    memcpy(group_moderation->group_chat_id, group_chat_id, TOX_GROUP_CHAT_ID_SIZE);
    return true;
}
const uint8_t *tox_event_group_moderation_get_group_chat_id(const Tox_Event_Group_Moderation *group_moderation)
{
    assert(group_moderation != nullptr);
    return group_moderation->group_chat_id;
}

static void tox_event_group_moderation_set_source_peer_id(Tox_Event_Group_Moderation *_Nonnull group_moderation, uint32_t source_peer_id)
{
    assert(group_moderation != nullptr);
    group_moderation->source_peer_id = source_peer_id;
}
uint32_t tox_event_group_moderation_get_source_peer_id(const Tox_Event_Group_Moderation *group_moderation)
{
    assert(group_moderation != nullptr);
    return group_moderation->source_peer_id;
}

static bool tox_event_group_moderation_set_source_peer_public_key(Tox_Event_Group_Moderation *_Nonnull group_moderation, const uint8_t source_peer_public_key[_Nonnull TOX_PUBLIC_KEY_SIZE])
{
    assert(group_moderation != nullptr);
    memcpy(group_moderation->source_peer_public_key, source_peer_public_key, TOX_PUBLIC_KEY_SIZE);
    return true;
}
const uint8_t *tox_event_group_moderation_get_source_peer_public_key(const Tox_Event_Group_Moderation *group_moderation)
{
    assert(group_moderation != nullptr);
    return group_moderation->source_peer_public_key;
}

static void tox_event_group_moderation_set_target_peer_id(Tox_Event_Group_Moderation *_Nonnull group_moderation, uint32_t target_peer_id)
{
    assert(group_moderation != nullptr);
    group_moderation->target_peer_id = target_peer_id;
}
uint32_t tox_event_group_moderation_get_target_peer_id(const Tox_Event_Group_Moderation *group_moderation)
{
    assert(group_moderation != nullptr);
    return group_moderation->target_peer_id;
}

static bool tox_event_group_moderation_set_target_peer_public_key(Tox_Event_Group_Moderation *_Nonnull group_moderation, const uint8_t target_peer_public_key[_Nonnull TOX_PUBLIC_KEY_SIZE])
{
    assert(group_moderation != nullptr);
    memcpy(group_moderation->target_peer_public_key, target_peer_public_key, TOX_PUBLIC_KEY_SIZE);
    return true;
}
const uint8_t *tox_event_group_moderation_get_target_peer_public_key(const Tox_Event_Group_Moderation *group_moderation)
{
    assert(group_moderation != nullptr);
    return group_moderation->target_peer_public_key;
}

static void tox_event_group_moderation_set_mod_type(Tox_Event_Group_Moderation *_Nonnull group_moderation, Tox_Group_Mod_Event mod_type)
{
    assert(group_moderation != nullptr);
    group_moderation->mod_type = mod_type;
}
Tox_Group_Mod_Event tox_event_group_moderation_get_mod_type(const Tox_Event_Group_Moderation *group_moderation)
{
    assert(group_moderation != nullptr);
    return group_moderation->mod_type;
}

static void tox_event_group_moderation_construct(Tox_Event_Group_Moderation *_Nonnull group_moderation)
{
    (void)group_moderation;
}
static void tox_event_group_moderation_destruct(Tox_Event_Group_Moderation *TOX_EMPTIES _Nonnull group_moderation, const Memory *_Nonnull mem)
{
    return;
}

bool tox_event_group_moderation_pack(
    const Tox_Event_Group_Moderation *event, Bin_Pack *bp)
{
    return bin_pack_array(bp, 7)
           && bin_pack_u32(bp, event->group_number)
           && bin_pack_bin(bp, event->group_chat_id, TOX_GROUP_CHAT_ID_SIZE)
           && bin_pack_u32(bp, event->source_peer_id)
           && bin_pack_bin(bp, event->source_peer_public_key, TOX_PUBLIC_KEY_SIZE)
           && bin_pack_u32(bp, event->target_peer_id)
           && bin_pack_bin(bp, event->target_peer_public_key, TOX_PUBLIC_KEY_SIZE)
           && tox_group_mod_event_pack(event->mod_type, bp);
}

static bool tox_event_group_moderation_unpack_into(Tox_Event_Group_Moderation *_Nonnull event, Bin_Unpack *_Nonnull bu)
{
    assert(event != nullptr);
    if (!bin_unpack_array_fixed(bu, 7, nullptr)) {
        return false;
    }

    return bin_unpack_u32(bu, &event->group_number)
           && bin_unpack_bin_fixed(bu, event->group_chat_id, TOX_GROUP_CHAT_ID_SIZE)
           && bin_unpack_u32(bu, &event->source_peer_id)
           && bin_unpack_bin_fixed(bu, event->source_peer_public_key, TOX_PUBLIC_KEY_SIZE)
           && bin_unpack_u32(bu, &event->target_peer_id)
           && bin_unpack_bin_fixed(bu, event->target_peer_public_key, TOX_PUBLIC_KEY_SIZE)
           && tox_group_mod_event_unpack(&event->mod_type, bu);
}

/*****************************************************
 *
 * :: new/free/add/get/size/unpack
 *
 *****************************************************/

const Tox_Event_Group_Moderation *tox_event_get_group_moderation(const Tox_Event *event)
{
    return event->type == TOX_EVENT_TYPE_GROUP_MODERATION ? event->data.group_moderation : nullptr;
}

Tox_Event_Group_Moderation *TOX_OWNED _Nullable tox_event_group_moderation_new(const Memory *mem)
{
    Tox_Event_Group_Moderation *const group_moderation =
        (Tox_Event_Group_Moderation *)calloc(1, sizeof(Tox_Event_Group_Moderation));

    if (group_moderation == nullptr) {
        return nullptr;
    }

    tox_event_group_moderation_construct(group_moderation);
    return group_moderation;
}

void tox_event_group_moderation_free(Tox_Event_Group_Moderation *TOX_OWNED _Nullable group_moderation, const Memory *mem)
{
    (void)mem;
    if (group_moderation != nullptr) {
        tox_event_group_moderation_destruct(group_moderation, mem);
        free(group_moderation);
    }
}

static void tox_events_add_group_moderation(Tox_Events_State *_Nonnull state, Tox_Event_Group_Moderation *TOX_OWNED _Nonnull group_moderation)
{
    const Memory *mem = os_memory();
    if (state->events == nullptr) {
        tox_event_group_moderation_free(group_moderation, mem);
        return;
    }

    Tox_Event event = {0};
    event.type = TOX_EVENT_TYPE_GROUP_MODERATION;
    event.data.group_moderation = group_moderation;

    if (!tox_events_add(state->events, &event)) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
    }
}

Tox_Event_Group_Moderation *TOX_OWNED _Nullable tox_event_group_moderation_unpack(Bin_Unpack *bu, const Memory *mem)
{
    Tox_Event_Group_Moderation *TOX_SINGLE const unpacked = tox_event_group_moderation_new(mem);

    if (unpacked == nullptr) {
        return nullptr;
    }

    if (!tox_event_group_moderation_unpack_into(unpacked, bu)) {
        tox_event_group_moderation_free(unpacked, mem);
        return nullptr;
    }

    return unpacked;
}

/*****************************************************
 *
 * :: event handler
 *
 *****************************************************/

void tox_events_handle_group_moderation(
    uint32_t group_number,
    const uint8_t group_chat_id[_Nonnull TOX_GROUP_CHAT_ID_SIZE],
    uint32_t source_peer_id,
    const uint8_t source_peer_public_key[_Nonnull TOX_PUBLIC_KEY_SIZE],
    uint32_t target_peer_id,
    const uint8_t target_peer_public_key[_Nonnull TOX_PUBLIC_KEY_SIZE],
    Tox_Group_Mod_Event mod_type,
    Tox_Events_State *state)
{
    Tox_Event_Group_Moderation *TOX_SINGLE group_moderation = tox_event_group_moderation_new(os_memory());

    if (group_moderation == nullptr) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return;
    }

    tox_event_group_moderation_set_group_number(group_moderation, group_number);
    tox_event_group_moderation_set_group_chat_id(group_moderation, group_chat_id);
    tox_event_group_moderation_set_source_peer_id(group_moderation, source_peer_id);
    tox_event_group_moderation_set_source_peer_public_key(group_moderation, source_peer_public_key);
    tox_event_group_moderation_set_target_peer_id(group_moderation, target_peer_id);
    tox_event_group_moderation_set_target_peer_public_key(group_moderation, target_peer_public_key);
    tox_event_group_moderation_set_mod_type(group_moderation, mod_type);

    tox_events_add_group_moderation(tox_events_alloc(state), group_moderation);
}

void tox_events_handle_group_moderation_dispatch(Tox *tox, const Tox_Event_Group_Moderation *event, void *user_data)
{
    tox_group_moderation_cb *const callback = tox->group_moderation_callback;

    if (callback == nullptr) {
        return;
    }

    tox_unlock(tox);
    callback(tox, event->group_number, event->source_peer_id, event->target_peer_id, event->mod_type, user_data);
    tox_lock(tox);
}

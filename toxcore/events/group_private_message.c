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

struct Tox_Event_Group_Private_Message {
    uint32_t group_number;
    uint8_t group_chat_id[TOX_GROUP_CHAT_ID_SIZE];
    uint32_t peer_id;
    uint8_t peer_public_key[TOX_PUBLIC_KEY_SIZE];
    Tox_Message_Type message_type;
    uint8_t *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(message_length) message;
    uint32_t message_length;
    uint32_t message_id;
};

static void tox_event_group_private_message_set_group_number(Tox_Event_Group_Private_Message *_Nonnull group_private_message, uint32_t group_number)
{
    assert(group_private_message != nullptr);
    group_private_message->group_number = group_number;
}
uint32_t tox_event_group_private_message_get_group_number(const Tox_Event_Group_Private_Message *group_private_message)
{
    assert(group_private_message != nullptr);
    return group_private_message->group_number;
}

static bool unpack_field_message(Tox_Event_Group_Private_Message *_Nonnull event, Bin_Unpack *_Nonnull bu)
{
    Bin_Unpack_Bytes tmp = {nullptr, 0};
    if (!bin_unpack_bin(bu, &tmp)) {
        free(TOX_TAKE(tmp.data));
        return false;
    }
    uint8_t *old = TOX_TAKE(event->message);
    uint8_t *new_data = TOX_TAKE(tmp.data);
    TOX_SET(event->message, event->message_length, new_data, tmp.length);
    free(old);
    return true;
}

static bool tox_event_group_private_message_set_group_chat_id(Tox_Event_Group_Private_Message *_Nonnull group_private_message, const uint8_t group_chat_id[_Nonnull TOX_GROUP_CHAT_ID_SIZE])
{
    assert(group_private_message != nullptr);
    memcpy(group_private_message->group_chat_id, group_chat_id, TOX_GROUP_CHAT_ID_SIZE);
    return true;
}
const uint8_t *tox_event_group_private_message_get_group_chat_id(const Tox_Event_Group_Private_Message *group_private_message)
{
    assert(group_private_message != nullptr);
    return group_private_message->group_chat_id;
}

static void tox_event_group_private_message_set_peer_id(Tox_Event_Group_Private_Message *_Nonnull group_private_message, uint32_t peer_id)
{
    assert(group_private_message != nullptr);
    group_private_message->peer_id = peer_id;
}
uint32_t tox_event_group_private_message_get_peer_id(const Tox_Event_Group_Private_Message *group_private_message)
{
    assert(group_private_message != nullptr);
    return group_private_message->peer_id;
}

static bool tox_event_group_private_message_set_peer_public_key(Tox_Event_Group_Private_Message *_Nonnull group_private_message, const uint8_t peer_public_key[_Nonnull TOX_PUBLIC_KEY_SIZE])
{
    assert(group_private_message != nullptr);
    memcpy(group_private_message->peer_public_key, peer_public_key, TOX_PUBLIC_KEY_SIZE);
    return true;
}
const uint8_t *tox_event_group_private_message_get_peer_public_key(const Tox_Event_Group_Private_Message *group_private_message)
{
    assert(group_private_message != nullptr);
    return group_private_message->peer_public_key;
}

static void tox_event_group_private_message_set_message_type(Tox_Event_Group_Private_Message *_Nonnull group_private_message, Tox_Message_Type message_type)
{
    assert(group_private_message != nullptr);
    group_private_message->message_type = message_type;
}
Tox_Message_Type tox_event_group_private_message_get_message_type(const Tox_Event_Group_Private_Message *group_private_message)
{
    assert(group_private_message != nullptr);
    return group_private_message->message_type;
}

static bool tox_event_group_private_message_set_message(Tox_Event_Group_Private_Message *_Nonnull group_private_message,
        const Memory *_Nonnull mem, const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(message_length) message, uint32_t message_length)
{
    assert(group_private_message != nullptr);
    uint8_t *old_message = TOX_TAKE(group_private_message->message);
    TOX_SET(group_private_message->message, group_private_message->message_length, nullptr, 0);
    free(old_message);

    if (message == nullptr) {
        assert(message_length == 0);
        return true;
    }

    if (message_length == 0) {
        TOX_SET(group_private_message->message, group_private_message->message_length, nullptr, 0);
        return true;
    }

    uint8_t *message_copy = (uint8_t *)mem_balloc(mem, message_length);

    if (message_copy == nullptr) {
        return false;
    }

    memcpy(message_copy, message, message_length);
    TOX_SET(group_private_message->message, group_private_message->message_length, message_copy, message_length);
    return true;
}
uint32_t tox_event_group_private_message_get_message_length(const Tox_Event_Group_Private_Message *group_private_message)
{
    assert(group_private_message != nullptr);
    return group_private_message->message_length;
}
const uint8_t *tox_event_group_private_message_get_message(const Tox_Event_Group_Private_Message *group_private_message)
{
    assert(group_private_message != nullptr);
    return group_private_message->message;
}

static void tox_event_group_private_message_set_message_id(Tox_Event_Group_Private_Message *_Nonnull group_private_message, uint32_t message_id)
{
    assert(group_private_message != nullptr);
    group_private_message->message_id = message_id;
}
uint32_t tox_event_group_private_message_get_message_id(const Tox_Event_Group_Private_Message *group_private_message)
{
    assert(group_private_message != nullptr);
    return group_private_message->message_id;
}

static void tox_event_group_private_message_construct(Tox_Event_Group_Private_Message *_Nonnull group_private_message)
{
    (void)group_private_message;
}
static void tox_event_group_private_message_destruct(Tox_Event_Group_Private_Message *TOX_EMPTIES _Nonnull group_private_message, const Memory *_Nonnull mem)
{
    uint8_t *old_message = TOX_TAKE(group_private_message->message);
    TOX_SET(group_private_message->message, group_private_message->message_length, nullptr, 0);
    free(old_message);
}

bool tox_event_group_private_message_pack(
    const Tox_Event_Group_Private_Message *event, Bin_Pack *bp)
{
    return bin_pack_array(bp, 7)
           && bin_pack_u32(bp, event->group_number)
           && bin_pack_bin(bp, event->group_chat_id, TOX_GROUP_CHAT_ID_SIZE)
           && bin_pack_u32(bp, event->peer_id)
           && bin_pack_bin(bp, event->peer_public_key, TOX_PUBLIC_KEY_SIZE)
           && tox_message_type_pack(event->message_type, bp)
           && bin_pack_bin(bp, event->message, event->message_length)
           && bin_pack_u32(bp, event->message_id);
}

static bool tox_event_group_private_message_unpack_into(Tox_Event_Group_Private_Message *_Nonnull event, Bin_Unpack *_Nonnull bu)
{
    assert(event != nullptr);
    if (!bin_unpack_array_fixed(bu, 7, nullptr)) {
        return false;
    }

    return bin_unpack_u32(bu, &event->group_number)
           && bin_unpack_bin_fixed(bu, event->group_chat_id, TOX_GROUP_CHAT_ID_SIZE)
           && bin_unpack_u32(bu, &event->peer_id)
           && bin_unpack_bin_fixed(bu, event->peer_public_key, TOX_PUBLIC_KEY_SIZE)
           && tox_message_type_unpack(&event->message_type, bu)
           && unpack_field_message(event, bu)
           && bin_unpack_u32(bu, &event->message_id);
}

/*****************************************************
 *
 * :: new/free/add/get/size/unpack
 *
 *****************************************************/

const Tox_Event_Group_Private_Message *tox_event_get_group_private_message(const Tox_Event *event)
{
    return event->type == TOX_EVENT_TYPE_GROUP_PRIVATE_MESSAGE ? event->data.group_private_message : nullptr;
}

Tox_Event_Group_Private_Message *TOX_OWNED _Nullable tox_event_group_private_message_new(const Memory *mem)
{
    Tox_Event_Group_Private_Message *const group_private_message =
        (Tox_Event_Group_Private_Message *)calloc(1, sizeof(Tox_Event_Group_Private_Message));

    if (group_private_message == nullptr) {
        return nullptr;
    }

    tox_event_group_private_message_construct(group_private_message);
    return group_private_message;
}

void tox_event_group_private_message_free(Tox_Event_Group_Private_Message *TOX_OWNED _Nullable group_private_message, const Memory *mem)
{
    (void)mem;
    if (group_private_message != nullptr) {
        tox_event_group_private_message_destruct(group_private_message, mem);
        free(group_private_message);
    }
}

static void tox_events_add_group_private_message(Tox_Events_State *_Nonnull state, Tox_Event_Group_Private_Message *TOX_OWNED _Nonnull group_private_message)
{
    const Memory *mem = os_memory();
    if (state->events == nullptr) {
        tox_event_group_private_message_free(group_private_message, mem);
        return;
    }

    Tox_Event event = {0};
    event.type = TOX_EVENT_TYPE_GROUP_PRIVATE_MESSAGE;
    event.data.group_private_message = group_private_message;

    if (!tox_events_add(state->events, &event)) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
    }
}

Tox_Event_Group_Private_Message *TOX_OWNED _Nullable tox_event_group_private_message_unpack(Bin_Unpack *bu, const Memory *mem)
{
    Tox_Event_Group_Private_Message *TOX_SINGLE const unpacked = tox_event_group_private_message_new(mem);

    if (unpacked == nullptr) {
        return nullptr;
    }

    if (!tox_event_group_private_message_unpack_into(unpacked, bu)) {
        tox_event_group_private_message_free(unpacked, mem);
        return nullptr;
    }

    return unpacked;
}

/*****************************************************
 *
 * :: event handler
 *
 *****************************************************/

void tox_events_handle_group_private_message(
    uint32_t group_number,
    const uint8_t group_chat_id[_Nonnull TOX_GROUP_CHAT_ID_SIZE],
    uint32_t peer_id,
    const uint8_t peer_public_key[_Nonnull TOX_PUBLIC_KEY_SIZE],
    Tox_Message_Type message_type,
    const uint8_t *TOX_COUNTED_BY_OR_NULL(message_length) message, size_t message_length,
    uint32_t message_id,
    Tox_Events_State *state)
{
    Tox_Event_Group_Private_Message *TOX_SINGLE group_private_message = tox_event_group_private_message_new(os_memory());

    if (group_private_message == nullptr) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return;
    }

    tox_event_group_private_message_set_group_number(group_private_message, group_number);
    tox_event_group_private_message_set_group_chat_id(group_private_message, group_chat_id);
    tox_event_group_private_message_set_peer_id(group_private_message, peer_id);
    tox_event_group_private_message_set_peer_public_key(group_private_message, peer_public_key);
    tox_event_group_private_message_set_message_type(group_private_message, message_type);
    if (!tox_event_group_private_message_set_message(group_private_message, os_memory(), message, message_length)) {
        tox_event_group_private_message_free(group_private_message, os_memory());
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return;
    }
    tox_event_group_private_message_set_message_id(group_private_message, message_id);

    tox_events_add_group_private_message(tox_events_alloc(state), group_private_message);
}

void tox_events_handle_group_private_message_dispatch(Tox *tox, const Tox_Event_Group_Private_Message *event, void *user_data)
{
    tox_group_private_message_cb *const callback = tox->group_private_message_callback;

    if (callback == nullptr) {
        return;
    }

    tox_unlock(tox);
    callback(tox, event->group_number, event->peer_id, event->message_type, event->message, event->message_length, event->message_id, user_data);
    tox_lock(tox);
}

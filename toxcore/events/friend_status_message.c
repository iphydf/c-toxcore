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

struct Tox_Event_Friend_Status_Message {
    uint32_t friend_number;
    uint8_t friend_public_key[TOX_PUBLIC_KEY_SIZE];
    uint8_t *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(message_length) message;
    uint32_t message_length;
};

static void tox_event_friend_status_message_set_friend_number(Tox_Event_Friend_Status_Message *_Nonnull friend_status_message, uint32_t friend_number)
{
    assert(friend_status_message != nullptr);
    friend_status_message->friend_number = friend_number;
}
uint32_t tox_event_friend_status_message_get_friend_number(const Tox_Event_Friend_Status_Message *friend_status_message)
{
    assert(friend_status_message != nullptr);
    return friend_status_message->friend_number;
}

static bool unpack_field_message(Tox_Event_Friend_Status_Message *_Nonnull event, Bin_Unpack *_Nonnull bu)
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

static bool tox_event_friend_status_message_set_friend_public_key(Tox_Event_Friend_Status_Message *_Nonnull friend_status_message, const uint8_t friend_public_key[_Nonnull TOX_PUBLIC_KEY_SIZE])
{
    assert(friend_status_message != nullptr);
    memcpy(friend_status_message->friend_public_key, friend_public_key, TOX_PUBLIC_KEY_SIZE);
    return true;
}
const uint8_t *tox_event_friend_status_message_get_friend_public_key(const Tox_Event_Friend_Status_Message *friend_status_message)
{
    assert(friend_status_message != nullptr);
    return friend_status_message->friend_public_key;
}

static bool tox_event_friend_status_message_set_message(Tox_Event_Friend_Status_Message *_Nonnull friend_status_message,
        const Memory *_Nonnull mem, const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(message_length) message, uint32_t message_length)
{
    assert(friend_status_message != nullptr);
    uint8_t *old_message = TOX_TAKE(friend_status_message->message);
    TOX_SET(friend_status_message->message, friend_status_message->message_length, nullptr, 0);
    free(old_message);

    if (message == nullptr) {
        assert(message_length == 0);
        return true;
    }

    if (message_length == 0) {
        TOX_SET(friend_status_message->message, friend_status_message->message_length, nullptr, 0);
        return true;
    }

    uint8_t *message_copy = (uint8_t *)mem_balloc(mem, message_length);

    if (message_copy == nullptr) {
        return false;
    }

    memcpy(message_copy, message, message_length);
    TOX_SET(friend_status_message->message, friend_status_message->message_length, message_copy, message_length);
    return true;
}
uint32_t tox_event_friend_status_message_get_message_length(const Tox_Event_Friend_Status_Message *friend_status_message)
{
    assert(friend_status_message != nullptr);
    return friend_status_message->message_length;
}
const uint8_t *tox_event_friend_status_message_get_message(const Tox_Event_Friend_Status_Message *friend_status_message)
{
    assert(friend_status_message != nullptr);
    return friend_status_message->message;
}

static void tox_event_friend_status_message_construct(Tox_Event_Friend_Status_Message *_Nonnull friend_status_message)
{
    (void)friend_status_message;
}
static void tox_event_friend_status_message_destruct(Tox_Event_Friend_Status_Message *TOX_EMPTIES _Nonnull friend_status_message, const Memory *_Nonnull mem)
{
    uint8_t *old_message = TOX_TAKE(friend_status_message->message);
    TOX_SET(friend_status_message->message, friend_status_message->message_length, nullptr, 0);
    free(old_message);
}

bool tox_event_friend_status_message_pack(
    const Tox_Event_Friend_Status_Message *event, Bin_Pack *bp)
{
    return bin_pack_array(bp, 3)
           && bin_pack_u32(bp, event->friend_number)
           && bin_pack_bin(bp, event->friend_public_key, TOX_PUBLIC_KEY_SIZE)
           && bin_pack_bin(bp, event->message, event->message_length);
}

static bool tox_event_friend_status_message_unpack_into(Tox_Event_Friend_Status_Message *_Nonnull event, Bin_Unpack *_Nonnull bu)
{
    assert(event != nullptr);
    if (!bin_unpack_array_fixed(bu, 3, nullptr)) {
        return false;
    }

    return bin_unpack_u32(bu, &event->friend_number)
           && bin_unpack_bin_fixed(bu, event->friend_public_key, TOX_PUBLIC_KEY_SIZE)
           && unpack_field_message(event, bu);
}

/*****************************************************
 *
 * :: new/free/add/get/size/unpack
 *
 *****************************************************/

const Tox_Event_Friend_Status_Message *tox_event_get_friend_status_message(const Tox_Event *event)
{
    return event->type == TOX_EVENT_TYPE_FRIEND_STATUS_MESSAGE ? event->data.friend_status_message : nullptr;
}

Tox_Event_Friend_Status_Message *TOX_OWNED _Nullable tox_event_friend_status_message_new(const Memory *mem)
{
    Tox_Event_Friend_Status_Message *const friend_status_message =
        (Tox_Event_Friend_Status_Message *)calloc(1, sizeof(Tox_Event_Friend_Status_Message));

    if (friend_status_message == nullptr) {
        return nullptr;
    }

    tox_event_friend_status_message_construct(friend_status_message);
    return friend_status_message;
}

void tox_event_friend_status_message_free(Tox_Event_Friend_Status_Message *TOX_OWNED _Nullable friend_status_message, const Memory *mem)
{
    (void)mem;
    if (friend_status_message != nullptr) {
        tox_event_friend_status_message_destruct(friend_status_message, mem);
        free(friend_status_message);
    }
}

static void tox_events_add_friend_status_message(Tox_Events_State *_Nonnull state, Tox_Event_Friend_Status_Message *TOX_OWNED _Nonnull friend_status_message)
{
    const Memory *mem = os_memory();
    if (state->events == nullptr) {
        tox_event_friend_status_message_free(friend_status_message, mem);
        return;
    }

    Tox_Event event = {0};
    event.type = TOX_EVENT_TYPE_FRIEND_STATUS_MESSAGE;
    event.data.friend_status_message = friend_status_message;

    if (!tox_events_add(state->events, &event)) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
    }
}

Tox_Event_Friend_Status_Message *TOX_OWNED _Nullable tox_event_friend_status_message_unpack(Bin_Unpack *bu, const Memory *mem)
{
    Tox_Event_Friend_Status_Message *TOX_SINGLE const unpacked = tox_event_friend_status_message_new(mem);

    if (unpacked == nullptr) {
        return nullptr;
    }

    if (!tox_event_friend_status_message_unpack_into(unpacked, bu)) {
        tox_event_friend_status_message_free(unpacked, mem);
        return nullptr;
    }

    return unpacked;
}

/*****************************************************
 *
 * :: event handler
 *
 *****************************************************/

void tox_events_handle_friend_status_message(
    uint32_t friend_number,
    const uint8_t friend_public_key[_Nonnull TOX_PUBLIC_KEY_SIZE],
    const uint8_t *TOX_COUNTED_BY_OR_NULL(length) message, size_t length,
    Tox_Events_State *state)
{
    Tox_Event_Friend_Status_Message *TOX_SINGLE friend_status_message = tox_event_friend_status_message_new(os_memory());

    if (friend_status_message == nullptr) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return;
    }

    tox_event_friend_status_message_set_friend_number(friend_status_message, friend_number);
    tox_event_friend_status_message_set_friend_public_key(friend_status_message, friend_public_key);
    if (!tox_event_friend_status_message_set_message(friend_status_message, os_memory(), message, length)) {
        tox_event_friend_status_message_free(friend_status_message, os_memory());
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return;
    }

    tox_events_add_friend_status_message(tox_events_alloc(state), friend_status_message);
}

void tox_events_handle_friend_status_message_dispatch(Tox *tox, const Tox_Event_Friend_Status_Message *event, void *user_data)
{
    tox_friend_status_message_cb *const callback = tox->friend_status_message_callback;

    if (callback == nullptr) {
        return;
    }

    tox_unlock(tox);
    callback(tox, event->friend_number, event->message, event->message_length, user_data);
    tox_lock(tox);
}

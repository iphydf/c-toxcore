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

struct Tox_Event_Conference_Message {
    uint32_t conference_number;
    uint8_t conference_id[TOX_CONFERENCE_ID_SIZE];
    uint32_t peer_number;
    uint8_t peer_public_key[TOX_PUBLIC_KEY_SIZE];
    Tox_Message_Type type;
    uint8_t *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(message_length) message;
    uint32_t message_length;
};

static void tox_event_conference_message_set_conference_number(Tox_Event_Conference_Message *_Nonnull conference_message, uint32_t conference_number)
{
    assert(conference_message != nullptr);
    conference_message->conference_number = conference_number;
}
uint32_t tox_event_conference_message_get_conference_number(const Tox_Event_Conference_Message *conference_message)
{
    assert(conference_message != nullptr);
    return conference_message->conference_number;
}

static bool unpack_field_message(Tox_Event_Conference_Message *_Nonnull event, Bin_Unpack *_Nonnull bu)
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

static bool tox_event_conference_message_set_conference_id(Tox_Event_Conference_Message *_Nonnull conference_message, const uint8_t conference_id[_Nonnull TOX_CONFERENCE_ID_SIZE])
{
    assert(conference_message != nullptr);
    memcpy(conference_message->conference_id, conference_id, TOX_CONFERENCE_ID_SIZE);
    return true;
}
const uint8_t *tox_event_conference_message_get_conference_id(const Tox_Event_Conference_Message *conference_message)
{
    assert(conference_message != nullptr);
    return conference_message->conference_id;
}

static void tox_event_conference_message_set_peer_number(Tox_Event_Conference_Message *_Nonnull conference_message, uint32_t peer_number)
{
    assert(conference_message != nullptr);
    conference_message->peer_number = peer_number;
}
uint32_t tox_event_conference_message_get_peer_number(const Tox_Event_Conference_Message *conference_message)
{
    assert(conference_message != nullptr);
    return conference_message->peer_number;
}

static bool tox_event_conference_message_set_peer_public_key(Tox_Event_Conference_Message *_Nonnull conference_message, const uint8_t peer_public_key[_Nonnull TOX_PUBLIC_KEY_SIZE])
{
    assert(conference_message != nullptr);
    memcpy(conference_message->peer_public_key, peer_public_key, TOX_PUBLIC_KEY_SIZE);
    return true;
}
const uint8_t *tox_event_conference_message_get_peer_public_key(const Tox_Event_Conference_Message *conference_message)
{
    assert(conference_message != nullptr);
    return conference_message->peer_public_key;
}

static void tox_event_conference_message_set_type(Tox_Event_Conference_Message *_Nonnull conference_message, Tox_Message_Type type)
{
    assert(conference_message != nullptr);
    conference_message->type = type;
}
Tox_Message_Type tox_event_conference_message_get_type(const Tox_Event_Conference_Message *conference_message)
{
    assert(conference_message != nullptr);
    return conference_message->type;
}

static bool tox_event_conference_message_set_message(Tox_Event_Conference_Message *_Nonnull conference_message,
        const Memory *_Nonnull mem, const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(message_length) message, uint32_t message_length)
{
    assert(conference_message != nullptr);
    uint8_t *old_message = TOX_TAKE(conference_message->message);
    TOX_SET(conference_message->message, conference_message->message_length, nullptr, 0);
    free(old_message);

    if (message == nullptr) {
        assert(message_length == 0);
        return true;
    }

    if (message_length == 0) {
        TOX_SET(conference_message->message, conference_message->message_length, nullptr, 0);
        return true;
    }

    uint8_t *message_copy = (uint8_t *)mem_balloc(mem, message_length);

    if (message_copy == nullptr) {
        return false;
    }

    memcpy(message_copy, message, message_length);
    TOX_SET(conference_message->message, conference_message->message_length, message_copy, message_length);
    return true;
}
uint32_t tox_event_conference_message_get_message_length(const Tox_Event_Conference_Message *conference_message)
{
    assert(conference_message != nullptr);
    return conference_message->message_length;
}
const uint8_t *tox_event_conference_message_get_message(const Tox_Event_Conference_Message *conference_message)
{
    assert(conference_message != nullptr);
    return conference_message->message;
}

static void tox_event_conference_message_construct(Tox_Event_Conference_Message *_Nonnull conference_message)
{
    (void)conference_message;
}
static void tox_event_conference_message_destruct(Tox_Event_Conference_Message *TOX_EMPTIES _Nonnull conference_message, const Memory *_Nonnull mem)
{
    uint8_t *old_message = TOX_TAKE(conference_message->message);
    TOX_SET(conference_message->message, conference_message->message_length, nullptr, 0);
    free(old_message);
}

bool tox_event_conference_message_pack(
    const Tox_Event_Conference_Message *event, Bin_Pack *bp)
{
    return bin_pack_array(bp, 6)
           && bin_pack_u32(bp, event->conference_number)
           && bin_pack_bin(bp, event->conference_id, TOX_CONFERENCE_ID_SIZE)
           && bin_pack_u32(bp, event->peer_number)
           && bin_pack_bin(bp, event->peer_public_key, TOX_PUBLIC_KEY_SIZE)
           && tox_message_type_pack(event->type, bp)
           && bin_pack_bin(bp, event->message, event->message_length);
}

static bool tox_event_conference_message_unpack_into(Tox_Event_Conference_Message *_Nonnull event, Bin_Unpack *_Nonnull bu)
{
    assert(event != nullptr);
    if (!bin_unpack_array_fixed(bu, 6, nullptr)) {
        return false;
    }

    return bin_unpack_u32(bu, &event->conference_number)
           && bin_unpack_bin_fixed(bu, event->conference_id, TOX_CONFERENCE_ID_SIZE)
           && bin_unpack_u32(bu, &event->peer_number)
           && bin_unpack_bin_fixed(bu, event->peer_public_key, TOX_PUBLIC_KEY_SIZE)
           && tox_message_type_unpack(&event->type, bu)
           && unpack_field_message(event, bu);
}

/*****************************************************
 *
 * :: new/free/add/get/size/unpack
 *
 *****************************************************/

const Tox_Event_Conference_Message *tox_event_get_conference_message(const Tox_Event *event)
{
    return event->type == TOX_EVENT_TYPE_CONFERENCE_MESSAGE ? event->data.conference_message : nullptr;
}

Tox_Event_Conference_Message *TOX_OWNED _Nullable tox_event_conference_message_new(const Memory *mem)
{
    Tox_Event_Conference_Message *const conference_message =
        (Tox_Event_Conference_Message *)calloc(1, sizeof(Tox_Event_Conference_Message));

    if (conference_message == nullptr) {
        return nullptr;
    }

    tox_event_conference_message_construct(conference_message);
    return conference_message;
}

void tox_event_conference_message_free(Tox_Event_Conference_Message *TOX_OWNED _Nullable conference_message, const Memory *mem)
{
    (void)mem;
    if (conference_message != nullptr) {
        tox_event_conference_message_destruct(conference_message, mem);
        free(conference_message);
    }
}

static void tox_events_add_conference_message(Tox_Events_State *_Nonnull state, Tox_Event_Conference_Message *TOX_OWNED _Nonnull conference_message)
{
    const Memory *mem = os_memory();
    if (state->events == nullptr) {
        tox_event_conference_message_free(conference_message, mem);
        return;
    }

    Tox_Event event = {0};
    event.type = TOX_EVENT_TYPE_CONFERENCE_MESSAGE;
    event.data.conference_message = conference_message;

    if (!tox_events_add(state->events, &event)) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
    }
}

Tox_Event_Conference_Message *TOX_OWNED _Nullable tox_event_conference_message_unpack(Bin_Unpack *bu, const Memory *mem)
{
    Tox_Event_Conference_Message *TOX_SINGLE const unpacked = tox_event_conference_message_new(mem);

    if (unpacked == nullptr) {
        return nullptr;
    }

    if (!tox_event_conference_message_unpack_into(unpacked, bu)) {
        tox_event_conference_message_free(unpacked, mem);
        return nullptr;
    }

    return unpacked;
}

/*****************************************************
 *
 * :: event handler
 *
 *****************************************************/

void tox_events_handle_conference_message(
    uint32_t conference_number,
    const uint8_t conference_id[_Nonnull TOX_CONFERENCE_ID_SIZE],
    uint32_t peer_number,
    const uint8_t peer_public_key[_Nonnull TOX_PUBLIC_KEY_SIZE],
    Tox_Message_Type type,
    const uint8_t *TOX_COUNTED_BY_OR_NULL(length) message, size_t length,
    Tox_Events_State *state)
{
    Tox_Event_Conference_Message *TOX_SINGLE conference_message = tox_event_conference_message_new(os_memory());

    if (conference_message == nullptr) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return;
    }

    tox_event_conference_message_set_conference_number(conference_message, conference_number);
    tox_event_conference_message_set_conference_id(conference_message, conference_id);
    tox_event_conference_message_set_peer_number(conference_message, peer_number);
    tox_event_conference_message_set_peer_public_key(conference_message, peer_public_key);
    tox_event_conference_message_set_type(conference_message, type);
    if (!tox_event_conference_message_set_message(conference_message, os_memory(), message, length)) {
        tox_event_conference_message_free(conference_message, os_memory());
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return;
    }

    tox_events_add_conference_message(tox_events_alloc(state), conference_message);
}

void tox_events_handle_conference_message_dispatch(Tox *tox, const Tox_Event_Conference_Message *event, void *user_data)
{
    tox_conference_message_cb *const callback = tox->conference_message_callback;

    if (callback == nullptr) {
        return;
    }

    tox_unlock(tox);
    callback(tox, event->conference_number, event->peer_number, event->type, event->message, event->message_length, user_data);
    tox_lock(tox);
}

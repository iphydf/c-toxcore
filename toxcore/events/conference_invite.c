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

struct Tox_Event_Conference_Invite {
    uint32_t friend_number;
    uint8_t friend_public_key[TOX_PUBLIC_KEY_SIZE];
    Tox_Conference_Type type;
    uint8_t *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(cookie_length) cookie;
    uint32_t cookie_length;
};

static void tox_event_conference_invite_set_friend_number(Tox_Event_Conference_Invite *_Nonnull conference_invite, uint32_t friend_number)
{
    assert(conference_invite != nullptr);
    conference_invite->friend_number = friend_number;
}
uint32_t tox_event_conference_invite_get_friend_number(const Tox_Event_Conference_Invite *conference_invite)
{
    assert(conference_invite != nullptr);
    return conference_invite->friend_number;
}

static bool unpack_field_cookie(Tox_Event_Conference_Invite *_Nonnull event, Bin_Unpack *_Nonnull bu)
{
    Bin_Unpack_Bytes tmp = {nullptr, 0};
    if (!bin_unpack_bin(bu, &tmp)) {
        free(TOX_TAKE(tmp.data));
        return false;
    }
    uint8_t *old = TOX_TAKE(event->cookie);
    uint8_t *new_data = TOX_TAKE(tmp.data);
    TOX_SET(event->cookie, event->cookie_length, new_data, tmp.length);
    free(old);
    return true;
}

static bool tox_event_conference_invite_set_friend_public_key(Tox_Event_Conference_Invite *_Nonnull conference_invite, const uint8_t friend_public_key[_Nonnull TOX_PUBLIC_KEY_SIZE])
{
    assert(conference_invite != nullptr);
    memcpy(conference_invite->friend_public_key, friend_public_key, TOX_PUBLIC_KEY_SIZE);
    return true;
}
const uint8_t *tox_event_conference_invite_get_friend_public_key(const Tox_Event_Conference_Invite *conference_invite)
{
    assert(conference_invite != nullptr);
    return conference_invite->friend_public_key;
}

static void tox_event_conference_invite_set_type(Tox_Event_Conference_Invite *_Nonnull conference_invite, Tox_Conference_Type type)
{
    assert(conference_invite != nullptr);
    conference_invite->type = type;
}
Tox_Conference_Type tox_event_conference_invite_get_type(const Tox_Event_Conference_Invite *conference_invite)
{
    assert(conference_invite != nullptr);
    return conference_invite->type;
}

static bool tox_event_conference_invite_set_cookie(Tox_Event_Conference_Invite *_Nonnull conference_invite,
        const Memory *_Nonnull mem, const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(cookie_length) cookie, uint32_t cookie_length)
{
    assert(conference_invite != nullptr);
    uint8_t *old_cookie = TOX_TAKE(conference_invite->cookie);
    TOX_SET(conference_invite->cookie, conference_invite->cookie_length, nullptr, 0);
    free(old_cookie);

    if (cookie == nullptr) {
        assert(cookie_length == 0);
        return true;
    }

    if (cookie_length == 0) {
        TOX_SET(conference_invite->cookie, conference_invite->cookie_length, nullptr, 0);
        return true;
    }

    uint8_t *cookie_copy = (uint8_t *)mem_balloc(mem, cookie_length);

    if (cookie_copy == nullptr) {
        return false;
    }

    memcpy(cookie_copy, cookie, cookie_length);
    TOX_SET(conference_invite->cookie, conference_invite->cookie_length, cookie_copy, cookie_length);
    return true;
}
uint32_t tox_event_conference_invite_get_cookie_length(const Tox_Event_Conference_Invite *conference_invite)
{
    assert(conference_invite != nullptr);
    return conference_invite->cookie_length;
}
const uint8_t *tox_event_conference_invite_get_cookie(const Tox_Event_Conference_Invite *conference_invite)
{
    assert(conference_invite != nullptr);
    return conference_invite->cookie;
}

static void tox_event_conference_invite_construct(Tox_Event_Conference_Invite *_Nonnull conference_invite)
{
    (void)conference_invite;
}
static void tox_event_conference_invite_destruct(Tox_Event_Conference_Invite *TOX_EMPTIES _Nonnull conference_invite, const Memory *_Nonnull mem)
{
    uint8_t *old_cookie = TOX_TAKE(conference_invite->cookie);
    TOX_SET(conference_invite->cookie, conference_invite->cookie_length, nullptr, 0);
    free(old_cookie);
}

bool tox_event_conference_invite_pack(
    const Tox_Event_Conference_Invite *event, Bin_Pack *bp)
{
    return bin_pack_array(bp, 4)
           && bin_pack_u32(bp, event->friend_number)
           && bin_pack_bin(bp, event->friend_public_key, TOX_PUBLIC_KEY_SIZE)
           && tox_conference_type_pack(event->type, bp)
           && bin_pack_bin(bp, event->cookie, event->cookie_length);
}

static bool tox_event_conference_invite_unpack_into(Tox_Event_Conference_Invite *_Nonnull event, Bin_Unpack *_Nonnull bu)
{
    assert(event != nullptr);
    if (!bin_unpack_array_fixed(bu, 4, nullptr)) {
        return false;
    }

    return bin_unpack_u32(bu, &event->friend_number)
           && bin_unpack_bin_fixed(bu, event->friend_public_key, TOX_PUBLIC_KEY_SIZE)
           && tox_conference_type_unpack(&event->type, bu)
           && unpack_field_cookie(event, bu);
}

/*****************************************************
 *
 * :: new/free/add/get/size/unpack
 *
 *****************************************************/

const Tox_Event_Conference_Invite *tox_event_get_conference_invite(const Tox_Event *event)
{
    return event->type == TOX_EVENT_TYPE_CONFERENCE_INVITE ? event->data.conference_invite : nullptr;
}

Tox_Event_Conference_Invite *TOX_OWNED _Nullable tox_event_conference_invite_new(const Memory *mem)
{
    Tox_Event_Conference_Invite *const conference_invite =
        (Tox_Event_Conference_Invite *)calloc(1, sizeof(Tox_Event_Conference_Invite));

    if (conference_invite == nullptr) {
        return nullptr;
    }

    tox_event_conference_invite_construct(conference_invite);
    return conference_invite;
}

void tox_event_conference_invite_free(Tox_Event_Conference_Invite *TOX_OWNED _Nullable conference_invite, const Memory *mem)
{
    (void)mem;
    if (conference_invite != nullptr) {
        tox_event_conference_invite_destruct(conference_invite, mem);
        free(conference_invite);
    }
}

static void tox_events_add_conference_invite(Tox_Events_State *_Nonnull state, Tox_Event_Conference_Invite *TOX_OWNED _Nonnull conference_invite)
{
    const Memory *mem = os_memory();
    if (state->events == nullptr) {
        tox_event_conference_invite_free(conference_invite, mem);
        return;
    }

    Tox_Event event = {0};
    event.type = TOX_EVENT_TYPE_CONFERENCE_INVITE;
    event.data.conference_invite = conference_invite;

    if (!tox_events_add(state->events, &event)) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
    }
}

Tox_Event_Conference_Invite *TOX_OWNED _Nullable tox_event_conference_invite_unpack(Bin_Unpack *bu, const Memory *mem)
{
    Tox_Event_Conference_Invite *TOX_SINGLE const unpacked = tox_event_conference_invite_new(mem);

    if (unpacked == nullptr) {
        return nullptr;
    }

    if (!tox_event_conference_invite_unpack_into(unpacked, bu)) {
        tox_event_conference_invite_free(unpacked, mem);
        return nullptr;
    }

    return unpacked;
}

/*****************************************************
 *
 * :: event handler
 *
 *****************************************************/

void tox_events_handle_conference_invite(
    uint32_t friend_number,
    const uint8_t friend_public_key[_Nonnull TOX_PUBLIC_KEY_SIZE],
    Tox_Conference_Type type,
    const uint8_t *TOX_COUNTED_BY_OR_NULL(length) cookie, size_t length,
    Tox_Events_State *state)
{
    Tox_Event_Conference_Invite *TOX_SINGLE conference_invite = tox_event_conference_invite_new(os_memory());

    if (conference_invite == nullptr) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return;
    }

    tox_event_conference_invite_set_friend_number(conference_invite, friend_number);
    tox_event_conference_invite_set_friend_public_key(conference_invite, friend_public_key);
    tox_event_conference_invite_set_type(conference_invite, type);
    if (!tox_event_conference_invite_set_cookie(conference_invite, os_memory(), cookie, length)) {
        tox_event_conference_invite_free(conference_invite, os_memory());
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return;
    }

    tox_events_add_conference_invite(tox_events_alloc(state), conference_invite);
}

void tox_events_handle_conference_invite_dispatch(Tox *tox, const Tox_Event_Conference_Invite *event, void *user_data)
{
    tox_conference_invite_cb *const callback = tox->conference_invite_callback;

    if (callback == nullptr) {
        return;
    }

    tox_unlock(tox);
    callback(tox, event->friend_number, event->type, event->cookie, event->cookie_length, user_data);
    tox_lock(tox);
}

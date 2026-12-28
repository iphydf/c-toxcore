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

struct Tox_Event_Friend_Read_Receipt {
    uint32_t friend_number;
    uint8_t friend_public_key[TOX_PUBLIC_KEY_SIZE];
    uint32_t message_id;
};

static void tox_event_friend_read_receipt_set_friend_number(Tox_Event_Friend_Read_Receipt *_Nonnull friend_read_receipt, uint32_t friend_number)
{
    assert(friend_read_receipt != nullptr);
    friend_read_receipt->friend_number = friend_number;
}
uint32_t tox_event_friend_read_receipt_get_friend_number(const Tox_Event_Friend_Read_Receipt *friend_read_receipt)
{
    assert(friend_read_receipt != nullptr);
    return friend_read_receipt->friend_number;
}

static bool tox_event_friend_read_receipt_set_friend_public_key(Tox_Event_Friend_Read_Receipt *_Nonnull friend_read_receipt, const uint8_t friend_public_key[_Nonnull TOX_PUBLIC_KEY_SIZE])
{
    assert(friend_read_receipt != nullptr);
    memcpy(friend_read_receipt->friend_public_key, friend_public_key, TOX_PUBLIC_KEY_SIZE);
    return true;
}
const uint8_t *tox_event_friend_read_receipt_get_friend_public_key(const Tox_Event_Friend_Read_Receipt *friend_read_receipt)
{
    assert(friend_read_receipt != nullptr);
    return friend_read_receipt->friend_public_key;
}

static void tox_event_friend_read_receipt_set_message_id(Tox_Event_Friend_Read_Receipt *_Nonnull friend_read_receipt, uint32_t message_id)
{
    assert(friend_read_receipt != nullptr);
    friend_read_receipt->message_id = message_id;
}
uint32_t tox_event_friend_read_receipt_get_message_id(const Tox_Event_Friend_Read_Receipt *friend_read_receipt)
{
    assert(friend_read_receipt != nullptr);
    return friend_read_receipt->message_id;
}

static void tox_event_friend_read_receipt_construct(Tox_Event_Friend_Read_Receipt *_Nonnull friend_read_receipt)
{
    (void)friend_read_receipt;
}
static void tox_event_friend_read_receipt_destruct(Tox_Event_Friend_Read_Receipt *TOX_EMPTIES _Nonnull friend_read_receipt, const Memory *_Nonnull mem)
{
    return;
}

bool tox_event_friend_read_receipt_pack(
    const Tox_Event_Friend_Read_Receipt *event, Bin_Pack *bp)
{
    return bin_pack_array(bp, 3)
           && bin_pack_u32(bp, event->friend_number)
           && bin_pack_bin(bp, event->friend_public_key, TOX_PUBLIC_KEY_SIZE)
           && bin_pack_u32(bp, event->message_id);
}

static bool tox_event_friend_read_receipt_unpack_into(Tox_Event_Friend_Read_Receipt *_Nonnull event, Bin_Unpack *_Nonnull bu)
{
    assert(event != nullptr);
    if (!bin_unpack_array_fixed(bu, 3, nullptr)) {
        return false;
    }

    return bin_unpack_u32(bu, &event->friend_number)
           && bin_unpack_bin_fixed(bu, event->friend_public_key, TOX_PUBLIC_KEY_SIZE)
           && bin_unpack_u32(bu, &event->message_id);
}

/*****************************************************
 *
 * :: new/free/add/get/size/unpack
 *
 *****************************************************/

const Tox_Event_Friend_Read_Receipt *tox_event_get_friend_read_receipt(const Tox_Event *event)
{
    return event->type == TOX_EVENT_TYPE_FRIEND_READ_RECEIPT ? event->data.friend_read_receipt : nullptr;
}

Tox_Event_Friend_Read_Receipt *TOX_OWNED _Nullable tox_event_friend_read_receipt_new(const Memory *mem)
{
    Tox_Event_Friend_Read_Receipt *const friend_read_receipt =
        (Tox_Event_Friend_Read_Receipt *)calloc(1, sizeof(Tox_Event_Friend_Read_Receipt));

    if (friend_read_receipt == nullptr) {
        return nullptr;
    }

    tox_event_friend_read_receipt_construct(friend_read_receipt);
    return friend_read_receipt;
}

void tox_event_friend_read_receipt_free(Tox_Event_Friend_Read_Receipt *TOX_OWNED _Nullable friend_read_receipt, const Memory *mem)
{
    (void)mem;
    if (friend_read_receipt != nullptr) {
        tox_event_friend_read_receipt_destruct(friend_read_receipt, mem);
        free(friend_read_receipt);
    }
}

static void tox_events_add_friend_read_receipt(Tox_Events_State *_Nonnull state, Tox_Event_Friend_Read_Receipt *TOX_OWNED _Nonnull friend_read_receipt)
{
    const Memory *mem = os_memory();
    if (state->events == nullptr) {
        tox_event_friend_read_receipt_free(friend_read_receipt, mem);
        return;
    }

    Tox_Event event = {0};
    event.type = TOX_EVENT_TYPE_FRIEND_READ_RECEIPT;
    event.data.friend_read_receipt = friend_read_receipt;

    if (!tox_events_add(state->events, &event)) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
    }
}

Tox_Event_Friend_Read_Receipt *TOX_OWNED _Nullable tox_event_friend_read_receipt_unpack(Bin_Unpack *bu, const Memory *mem)
{
    Tox_Event_Friend_Read_Receipt *TOX_SINGLE const unpacked = tox_event_friend_read_receipt_new(mem);

    if (unpacked == nullptr) {
        return nullptr;
    }

    if (!tox_event_friend_read_receipt_unpack_into(unpacked, bu)) {
        tox_event_friend_read_receipt_free(unpacked, mem);
        return nullptr;
    }

    return unpacked;
}

/*****************************************************
 *
 * :: event handler
 *
 *****************************************************/

void tox_events_handle_friend_read_receipt(
    uint32_t friend_number,
    const uint8_t friend_public_key[_Nonnull TOX_PUBLIC_KEY_SIZE],
    uint32_t message_id,
    Tox_Events_State *state)
{
    Tox_Event_Friend_Read_Receipt *TOX_SINGLE friend_read_receipt = tox_event_friend_read_receipt_new(os_memory());

    if (friend_read_receipt == nullptr) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return;
    }

    tox_event_friend_read_receipt_set_friend_number(friend_read_receipt, friend_number);
    tox_event_friend_read_receipt_set_friend_public_key(friend_read_receipt, friend_public_key);
    tox_event_friend_read_receipt_set_message_id(friend_read_receipt, message_id);

    tox_events_add_friend_read_receipt(tox_events_alloc(state), friend_read_receipt);
}

void tox_events_handle_friend_read_receipt_dispatch(Tox *tox, const Tox_Event_Friend_Read_Receipt *event, void *user_data)
{
    tox_friend_read_receipt_cb *const callback = tox->friend_read_receipt_callback;

    if (callback == nullptr) {
        return;
    }

    tox_unlock(tox);
    callback(tox, event->friend_number, event->message_id, user_data);
    tox_lock(tox);
}

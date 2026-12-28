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

struct Tox_Event_File_Recv_Control {
    uint32_t friend_number;
    uint8_t friend_public_key[TOX_PUBLIC_KEY_SIZE];
    uint32_t file_number;
    uint64_t file_serial;
    Tox_File_Control control;
};

static void tox_event_file_recv_control_set_friend_number(Tox_Event_File_Recv_Control *_Nonnull file_recv_control, uint32_t friend_number)
{
    assert(file_recv_control != nullptr);
    file_recv_control->friend_number = friend_number;
}
uint32_t tox_event_file_recv_control_get_friend_number(const Tox_Event_File_Recv_Control *file_recv_control)
{
    assert(file_recv_control != nullptr);
    return file_recv_control->friend_number;
}

static bool tox_event_file_recv_control_set_friend_public_key(Tox_Event_File_Recv_Control *_Nonnull file_recv_control, const uint8_t friend_public_key[_Nonnull TOX_PUBLIC_KEY_SIZE])
{
    assert(file_recv_control != nullptr);
    memcpy(file_recv_control->friend_public_key, friend_public_key, TOX_PUBLIC_KEY_SIZE);
    return true;
}
const uint8_t *tox_event_file_recv_control_get_friend_public_key(const Tox_Event_File_Recv_Control *file_recv_control)
{
    assert(file_recv_control != nullptr);
    return file_recv_control->friend_public_key;
}

static void tox_event_file_recv_control_set_file_number(Tox_Event_File_Recv_Control *_Nonnull file_recv_control, uint32_t file_number)
{
    assert(file_recv_control != nullptr);
    file_recv_control->file_number = file_number;
}
uint32_t tox_event_file_recv_control_get_file_number(const Tox_Event_File_Recv_Control *file_recv_control)
{
    assert(file_recv_control != nullptr);
    return file_recv_control->file_number;
}

static void tox_event_file_recv_control_set_file_serial(Tox_Event_File_Recv_Control *_Nonnull file_recv_control, uint64_t file_serial)
{
    assert(file_recv_control != nullptr);
    file_recv_control->file_serial = file_serial;
}
uint64_t tox_event_file_recv_control_get_file_serial(const Tox_Event_File_Recv_Control *file_recv_control)
{
    assert(file_recv_control != nullptr);
    return file_recv_control->file_serial;
}

static void tox_event_file_recv_control_set_control(Tox_Event_File_Recv_Control *_Nonnull file_recv_control, Tox_File_Control control)
{
    assert(file_recv_control != nullptr);
    file_recv_control->control = control;
}
Tox_File_Control tox_event_file_recv_control_get_control(const Tox_Event_File_Recv_Control *file_recv_control)
{
    assert(file_recv_control != nullptr);
    return file_recv_control->control;
}

static void tox_event_file_recv_control_construct(Tox_Event_File_Recv_Control *_Nonnull file_recv_control)
{
    (void)file_recv_control;
}
static void tox_event_file_recv_control_destruct(Tox_Event_File_Recv_Control *TOX_EMPTIES _Nonnull file_recv_control, const Memory *_Nonnull mem)
{
    return;
}

bool tox_event_file_recv_control_pack(
    const Tox_Event_File_Recv_Control *event, Bin_Pack *bp)
{
    return bin_pack_array(bp, 5)
           && bin_pack_u32(bp, event->friend_number)
           && bin_pack_bin(bp, event->friend_public_key, TOX_PUBLIC_KEY_SIZE)
           && bin_pack_u32(bp, event->file_number)
           && bin_pack_u64(bp, event->file_serial)
           && tox_file_control_pack(event->control, bp);
}

static bool tox_event_file_recv_control_unpack_into(Tox_Event_File_Recv_Control *_Nonnull event, Bin_Unpack *_Nonnull bu)
{
    assert(event != nullptr);
    if (!bin_unpack_array_fixed(bu, 5, nullptr)) {
        return false;
    }

    return bin_unpack_u32(bu, &event->friend_number)
           && bin_unpack_bin_fixed(bu, event->friend_public_key, TOX_PUBLIC_KEY_SIZE)
           && bin_unpack_u32(bu, &event->file_number)
           && bin_unpack_u64(bu, &event->file_serial)
           && tox_file_control_unpack(&event->control, bu);
}

/*****************************************************
 *
 * :: new/free/add/get/size/unpack
 *
 *****************************************************/

const Tox_Event_File_Recv_Control *tox_event_get_file_recv_control(const Tox_Event *event)
{
    return event->type == TOX_EVENT_TYPE_FILE_RECV_CONTROL ? event->data.file_recv_control : nullptr;
}

Tox_Event_File_Recv_Control *TOX_OWNED _Nullable tox_event_file_recv_control_new(const Memory *mem)
{
    Tox_Event_File_Recv_Control *const file_recv_control =
        (Tox_Event_File_Recv_Control *)calloc(1, sizeof(Tox_Event_File_Recv_Control));

    if (file_recv_control == nullptr) {
        return nullptr;
    }

    tox_event_file_recv_control_construct(file_recv_control);
    return file_recv_control;
}

void tox_event_file_recv_control_free(Tox_Event_File_Recv_Control *TOX_OWNED _Nullable file_recv_control, const Memory *mem)
{
    (void)mem;
    if (file_recv_control != nullptr) {
        tox_event_file_recv_control_destruct(file_recv_control, mem);
        free(file_recv_control);
    }
}

static void tox_events_add_file_recv_control(Tox_Events_State *_Nonnull state, Tox_Event_File_Recv_Control *TOX_OWNED _Nonnull file_recv_control)
{
    const Memory *mem = os_memory();
    if (state->events == nullptr) {
        tox_event_file_recv_control_free(file_recv_control, mem);
        return;
    }

    Tox_Event event = {0};
    event.type = TOX_EVENT_TYPE_FILE_RECV_CONTROL;
    event.data.file_recv_control = file_recv_control;

    if (!tox_events_add(state->events, &event)) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
    }
}

Tox_Event_File_Recv_Control *TOX_OWNED _Nullable tox_event_file_recv_control_unpack(Bin_Unpack *bu, const Memory *mem)
{
    Tox_Event_File_Recv_Control *TOX_SINGLE const unpacked = tox_event_file_recv_control_new(mem);

    if (unpacked == nullptr) {
        return nullptr;
    }

    if (!tox_event_file_recv_control_unpack_into(unpacked, bu)) {
        tox_event_file_recv_control_free(unpacked, mem);
        return nullptr;
    }

    return unpacked;
}

/*****************************************************
 *
 * :: event handler
 *
 *****************************************************/

void tox_events_handle_file_recv_control(
    uint32_t friend_number,
    const uint8_t friend_public_key[_Nonnull TOX_PUBLIC_KEY_SIZE],
    uint32_t file_number,
    uint64_t file_serial,
    Tox_File_Control control,
    Tox_Events_State *state)
{
    Tox_Event_File_Recv_Control *TOX_SINGLE file_recv_control = tox_event_file_recv_control_new(os_memory());

    if (file_recv_control == nullptr) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return;
    }

    tox_event_file_recv_control_set_friend_number(file_recv_control, friend_number);
    tox_event_file_recv_control_set_friend_public_key(file_recv_control, friend_public_key);
    tox_event_file_recv_control_set_file_number(file_recv_control, file_number);
    tox_event_file_recv_control_set_file_serial(file_recv_control, file_serial);
    tox_event_file_recv_control_set_control(file_recv_control, control);

    tox_events_add_file_recv_control(tox_events_alloc(state), file_recv_control);
}

void tox_events_handle_file_recv_control_dispatch(Tox *tox, const Tox_Event_File_Recv_Control *event, void *user_data)
{
    tox_file_recv_control_cb *const callback = tox->file_recv_control_callback;

    if (callback == nullptr) {
        return;
    }

    tox_unlock(tox);
    callback(tox, event->friend_number, event->file_number, event->control, user_data);
    tox_lock(tox);
}

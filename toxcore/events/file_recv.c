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

struct Tox_Event_File_Recv {
    uint32_t friend_number;
    uint8_t friend_public_key[TOX_PUBLIC_KEY_SIZE];
    uint32_t file_number;
    uint64_t file_serial;
    uint32_t kind;
    uint64_t file_size;
    uint8_t *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(filename_length) filename;
    uint32_t filename_length;
};

static void tox_event_file_recv_set_friend_number(Tox_Event_File_Recv *_Nonnull file_recv, uint32_t friend_number)
{
    assert(file_recv != nullptr);
    file_recv->friend_number = friend_number;
}
uint32_t tox_event_file_recv_get_friend_number(const Tox_Event_File_Recv *file_recv)
{
    assert(file_recv != nullptr);
    return file_recv->friend_number;
}

static bool unpack_field_filename(Tox_Event_File_Recv *_Nonnull event, Bin_Unpack *_Nonnull bu)
{
    Bin_Unpack_Bytes tmp = {nullptr, 0};
    if (!bin_unpack_bin(bu, &tmp)) {
        free(TOX_TAKE(tmp.data));
        return false;
    }
    uint8_t *old = TOX_TAKE(event->filename);
    uint8_t *new_data = TOX_TAKE(tmp.data);
    TOX_SET(event->filename, event->filename_length, new_data, tmp.length);
    free(old);
    return true;
}

static bool tox_event_file_recv_set_friend_public_key(Tox_Event_File_Recv *_Nonnull file_recv, const uint8_t friend_public_key[_Nonnull TOX_PUBLIC_KEY_SIZE])
{
    assert(file_recv != nullptr);
    memcpy(file_recv->friend_public_key, friend_public_key, TOX_PUBLIC_KEY_SIZE);
    return true;
}
const uint8_t *tox_event_file_recv_get_friend_public_key(const Tox_Event_File_Recv *file_recv)
{
    assert(file_recv != nullptr);
    return file_recv->friend_public_key;
}

static void tox_event_file_recv_set_file_number(Tox_Event_File_Recv *_Nonnull file_recv, uint32_t file_number)
{
    assert(file_recv != nullptr);
    file_recv->file_number = file_number;
}
uint32_t tox_event_file_recv_get_file_number(const Tox_Event_File_Recv *file_recv)
{
    assert(file_recv != nullptr);
    return file_recv->file_number;
}

static void tox_event_file_recv_set_file_serial(Tox_Event_File_Recv *_Nonnull file_recv, uint64_t file_serial)
{
    assert(file_recv != nullptr);
    file_recv->file_serial = file_serial;
}
uint64_t tox_event_file_recv_get_file_serial(const Tox_Event_File_Recv *file_recv)
{
    assert(file_recv != nullptr);
    return file_recv->file_serial;
}

static void tox_event_file_recv_set_kind(Tox_Event_File_Recv *_Nonnull file_recv, uint32_t kind)
{
    assert(file_recv != nullptr);
    file_recv->kind = kind;
}
uint32_t tox_event_file_recv_get_kind(const Tox_Event_File_Recv *file_recv)
{
    assert(file_recv != nullptr);
    return file_recv->kind;
}

static void tox_event_file_recv_set_file_size(Tox_Event_File_Recv *_Nonnull file_recv, uint64_t file_size)
{
    assert(file_recv != nullptr);
    file_recv->file_size = file_size;
}
uint64_t tox_event_file_recv_get_file_size(const Tox_Event_File_Recv *file_recv)
{
    assert(file_recv != nullptr);
    return file_recv->file_size;
}

static bool tox_event_file_recv_set_filename(Tox_Event_File_Recv *_Nonnull file_recv,
        const Memory *_Nonnull mem, const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(filename_length) filename, uint32_t filename_length)
{
    assert(file_recv != nullptr);
    uint8_t *old_filename = TOX_TAKE(file_recv->filename);
    TOX_SET(file_recv->filename, file_recv->filename_length, nullptr, 0);
    free(old_filename);

    if (filename == nullptr) {
        assert(filename_length == 0);
        return true;
    }

    if (filename_length == 0) {
        TOX_SET(file_recv->filename, file_recv->filename_length, nullptr, 0);
        return true;
    }

    uint8_t *filename_copy = (uint8_t *)mem_balloc(mem, filename_length);

    if (filename_copy == nullptr) {
        return false;
    }

    memcpy(filename_copy, filename, filename_length);
    TOX_SET(file_recv->filename, file_recv->filename_length, filename_copy, filename_length);
    return true;
}
uint32_t tox_event_file_recv_get_filename_length(const Tox_Event_File_Recv *file_recv)
{
    assert(file_recv != nullptr);
    return file_recv->filename_length;
}
const uint8_t *tox_event_file_recv_get_filename(const Tox_Event_File_Recv *file_recv)
{
    assert(file_recv != nullptr);
    return file_recv->filename;
}

static void tox_event_file_recv_construct(Tox_Event_File_Recv *_Nonnull file_recv)
{
    (void)file_recv;
}
static void tox_event_file_recv_destruct(Tox_Event_File_Recv *TOX_EMPTIES _Nonnull file_recv, const Memory *_Nonnull mem)
{
    uint8_t *old_filename = TOX_TAKE(file_recv->filename);
    TOX_SET(file_recv->filename, file_recv->filename_length, nullptr, 0);
    free(old_filename);
}

bool tox_event_file_recv_pack(
    const Tox_Event_File_Recv *event, Bin_Pack *bp)
{
    return bin_pack_array(bp, 7)
           && bin_pack_u32(bp, event->friend_number)
           && bin_pack_bin(bp, event->friend_public_key, TOX_PUBLIC_KEY_SIZE)
           && bin_pack_u32(bp, event->file_number)
           && bin_pack_u64(bp, event->file_serial)
           && bin_pack_u32(bp, event->kind)
           && bin_pack_u64(bp, event->file_size)
           && bin_pack_bin(bp, event->filename, event->filename_length);
}

static bool tox_event_file_recv_unpack_into(Tox_Event_File_Recv *_Nonnull event, Bin_Unpack *_Nonnull bu)
{
    assert(event != nullptr);
    if (!bin_unpack_array_fixed(bu, 7, nullptr)) {
        return false;
    }

    return bin_unpack_u32(bu, &event->friend_number)
           && bin_unpack_bin_fixed(bu, event->friend_public_key, TOX_PUBLIC_KEY_SIZE)
           && bin_unpack_u32(bu, &event->file_number)
           && bin_unpack_u64(bu, &event->file_serial)
           && bin_unpack_u32(bu, &event->kind)
           && bin_unpack_u64(bu, &event->file_size)
           && unpack_field_filename(event, bu);
}

/*****************************************************
 *
 * :: new/free/add/get/size/unpack
 *
 *****************************************************/

const Tox_Event_File_Recv *tox_event_get_file_recv(const Tox_Event *event)
{
    return event->type == TOX_EVENT_TYPE_FILE_RECV ? event->data.file_recv : nullptr;
}

Tox_Event_File_Recv *TOX_OWNED _Nullable tox_event_file_recv_new(const Memory *mem)
{
    Tox_Event_File_Recv *const file_recv =
        (Tox_Event_File_Recv *)calloc(1, sizeof(Tox_Event_File_Recv));

    if (file_recv == nullptr) {
        return nullptr;
    }

    tox_event_file_recv_construct(file_recv);
    return file_recv;
}

void tox_event_file_recv_free(Tox_Event_File_Recv *TOX_OWNED _Nullable file_recv, const Memory *mem)
{
    (void)mem;
    if (file_recv != nullptr) {
        tox_event_file_recv_destruct(file_recv, mem);
        free(file_recv);
    }
}

static void tox_events_add_file_recv(Tox_Events_State *_Nonnull state, Tox_Event_File_Recv *TOX_OWNED _Nonnull file_recv)
{
    const Memory *mem = os_memory();
    if (state->events == nullptr) {
        tox_event_file_recv_free(file_recv, mem);
        return;
    }

    Tox_Event event = {0};
    event.type = TOX_EVENT_TYPE_FILE_RECV;
    event.data.file_recv = file_recv;

    if (!tox_events_add(state->events, &event)) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
    }
}

Tox_Event_File_Recv *TOX_OWNED _Nullable tox_event_file_recv_unpack(Bin_Unpack *bu, const Memory *mem)
{
    Tox_Event_File_Recv *TOX_SINGLE const unpacked = tox_event_file_recv_new(mem);

    if (unpacked == nullptr) {
        return nullptr;
    }

    if (!tox_event_file_recv_unpack_into(unpacked, bu)) {
        tox_event_file_recv_free(unpacked, mem);
        return nullptr;
    }

    return unpacked;
}

/*****************************************************
 *
 * :: event handler
 *
 *****************************************************/

void tox_events_handle_file_recv(
    uint32_t friend_number,
    const uint8_t friend_public_key[_Nonnull TOX_PUBLIC_KEY_SIZE],
    uint32_t file_number,
    uint64_t file_serial,
    uint32_t kind,
    uint64_t file_size,
    const uint8_t *TOX_COUNTED_BY_OR_NULL(filename_length) filename, size_t filename_length,
    Tox_Events_State *state)
{
    Tox_Event_File_Recv *TOX_SINGLE file_recv = tox_event_file_recv_new(os_memory());

    if (file_recv == nullptr) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return;
    }

    tox_event_file_recv_set_friend_number(file_recv, friend_number);
    tox_event_file_recv_set_friend_public_key(file_recv, friend_public_key);
    tox_event_file_recv_set_file_number(file_recv, file_number);
    tox_event_file_recv_set_file_serial(file_recv, file_serial);
    tox_event_file_recv_set_kind(file_recv, kind);
    tox_event_file_recv_set_file_size(file_recv, file_size);
    if (!tox_event_file_recv_set_filename(file_recv, os_memory(), filename, filename_length)) {
        tox_event_file_recv_free(file_recv, os_memory());
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return;
    }

    tox_events_add_file_recv(tox_events_alloc(state), file_recv);
}

void tox_events_handle_file_recv_dispatch(Tox *tox, const Tox_Event_File_Recv *event, void *user_data)
{
    tox_file_recv_cb *const callback = tox->file_recv_callback;

    if (callback == nullptr) {
        return;
    }

    tox_unlock(tox);
    callback(tox, event->friend_number, event->file_number, event->kind, event->file_size, event->filename, event->filename_length, user_data);
    tox_lock(tox);
}

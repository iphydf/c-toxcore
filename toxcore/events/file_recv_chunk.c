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

struct Tox_Event_File_Recv_Chunk {
    uint32_t friend_number;
    uint8_t friend_public_key[TOX_PUBLIC_KEY_SIZE];
    uint32_t file_number;
    uint64_t file_serial;
    uint64_t position;
    uint8_t *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(data_length) data;
    uint32_t data_length;
};

static void tox_event_file_recv_chunk_set_friend_number(Tox_Event_File_Recv_Chunk *_Nonnull file_recv_chunk, uint32_t friend_number)
{
    assert(file_recv_chunk != nullptr);
    file_recv_chunk->friend_number = friend_number;
}
uint32_t tox_event_file_recv_chunk_get_friend_number(const Tox_Event_File_Recv_Chunk *file_recv_chunk)
{
    assert(file_recv_chunk != nullptr);
    return file_recv_chunk->friend_number;
}

static bool unpack_field_data(Tox_Event_File_Recv_Chunk *_Nonnull event, Bin_Unpack *_Nonnull bu)
{
    Bin_Unpack_Bytes tmp = {nullptr, 0};
    if (!bin_unpack_bin(bu, &tmp)) {
        free(TOX_TAKE(tmp.data));
        return false;
    }
    uint8_t *old = TOX_TAKE(event->data);
    uint8_t *new_data = TOX_TAKE(tmp.data);
    TOX_SET(event->data, event->data_length, new_data, tmp.length);
    free(old);
    return true;
}

static bool tox_event_file_recv_chunk_set_friend_public_key(Tox_Event_File_Recv_Chunk *_Nonnull file_recv_chunk, const uint8_t friend_public_key[_Nonnull TOX_PUBLIC_KEY_SIZE])
{
    assert(file_recv_chunk != nullptr);
    memcpy(file_recv_chunk->friend_public_key, friend_public_key, TOX_PUBLIC_KEY_SIZE);
    return true;
}
const uint8_t *tox_event_file_recv_chunk_get_friend_public_key(const Tox_Event_File_Recv_Chunk *file_recv_chunk)
{
    assert(file_recv_chunk != nullptr);
    return file_recv_chunk->friend_public_key;
}

static void tox_event_file_recv_chunk_set_file_number(Tox_Event_File_Recv_Chunk *_Nonnull file_recv_chunk, uint32_t file_number)
{
    assert(file_recv_chunk != nullptr);
    file_recv_chunk->file_number = file_number;
}
uint32_t tox_event_file_recv_chunk_get_file_number(const Tox_Event_File_Recv_Chunk *file_recv_chunk)
{
    assert(file_recv_chunk != nullptr);
    return file_recv_chunk->file_number;
}

static void tox_event_file_recv_chunk_set_file_serial(Tox_Event_File_Recv_Chunk *_Nonnull file_recv_chunk, uint64_t file_serial)
{
    assert(file_recv_chunk != nullptr);
    file_recv_chunk->file_serial = file_serial;
}
uint64_t tox_event_file_recv_chunk_get_file_serial(const Tox_Event_File_Recv_Chunk *file_recv_chunk)
{
    assert(file_recv_chunk != nullptr);
    return file_recv_chunk->file_serial;
}

static void tox_event_file_recv_chunk_set_position(Tox_Event_File_Recv_Chunk *_Nonnull file_recv_chunk, uint64_t position)
{
    assert(file_recv_chunk != nullptr);
    file_recv_chunk->position = position;
}
uint64_t tox_event_file_recv_chunk_get_position(const Tox_Event_File_Recv_Chunk *file_recv_chunk)
{
    assert(file_recv_chunk != nullptr);
    return file_recv_chunk->position;
}

static bool tox_event_file_recv_chunk_set_data(Tox_Event_File_Recv_Chunk *_Nonnull file_recv_chunk,
        const Memory *_Nonnull mem, const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(data_length) data, uint32_t data_length)
{
    assert(file_recv_chunk != nullptr);
    uint8_t *old_data = TOX_TAKE(file_recv_chunk->data);
    TOX_SET(file_recv_chunk->data, file_recv_chunk->data_length, nullptr, 0);
    free(old_data);

    if (data == nullptr) {
        assert(data_length == 0);
        return true;
    }

    if (data_length == 0) {
        TOX_SET(file_recv_chunk->data, file_recv_chunk->data_length, nullptr, 0);
        return true;
    }

    uint8_t *data_copy = (uint8_t *)mem_balloc(mem, data_length);

    if (data_copy == nullptr) {
        return false;
    }

    memcpy(data_copy, data, data_length);
    TOX_SET(file_recv_chunk->data, file_recv_chunk->data_length, data_copy, data_length);
    return true;
}
uint32_t tox_event_file_recv_chunk_get_data_length(const Tox_Event_File_Recv_Chunk *file_recv_chunk)
{
    assert(file_recv_chunk != nullptr);
    return file_recv_chunk->data_length;
}
const uint8_t *tox_event_file_recv_chunk_get_data(const Tox_Event_File_Recv_Chunk *file_recv_chunk)
{
    assert(file_recv_chunk != nullptr);
    return file_recv_chunk->data;
}

static void tox_event_file_recv_chunk_construct(Tox_Event_File_Recv_Chunk *_Nonnull file_recv_chunk)
{
    (void)file_recv_chunk;
}
static void tox_event_file_recv_chunk_destruct(Tox_Event_File_Recv_Chunk *TOX_EMPTIES _Nonnull file_recv_chunk, const Memory *_Nonnull mem)
{
    uint8_t *old_data = TOX_TAKE(file_recv_chunk->data);
    TOX_SET(file_recv_chunk->data, file_recv_chunk->data_length, nullptr, 0);
    free(old_data);
}

bool tox_event_file_recv_chunk_pack(
    const Tox_Event_File_Recv_Chunk *event, Bin_Pack *bp)
{
    return bin_pack_array(bp, 6)
           && bin_pack_u32(bp, event->friend_number)
           && bin_pack_bin(bp, event->friend_public_key, TOX_PUBLIC_KEY_SIZE)
           && bin_pack_u32(bp, event->file_number)
           && bin_pack_u64(bp, event->file_serial)
           && bin_pack_u64(bp, event->position)
           && bin_pack_bin(bp, event->data, event->data_length);
}

static bool tox_event_file_recv_chunk_unpack_into(Tox_Event_File_Recv_Chunk *_Nonnull event, Bin_Unpack *_Nonnull bu)
{
    assert(event != nullptr);
    if (!bin_unpack_array_fixed(bu, 6, nullptr)) {
        return false;
    }

    return bin_unpack_u32(bu, &event->friend_number)
           && bin_unpack_bin_fixed(bu, event->friend_public_key, TOX_PUBLIC_KEY_SIZE)
           && bin_unpack_u32(bu, &event->file_number)
           && bin_unpack_u64(bu, &event->file_serial)
           && bin_unpack_u64(bu, &event->position)
           && unpack_field_data(event, bu);
}

/*****************************************************
 *
 * :: new/free/add/get/size/unpack
 *
 *****************************************************/

const Tox_Event_File_Recv_Chunk *tox_event_get_file_recv_chunk(const Tox_Event *event)
{
    return event->type == TOX_EVENT_TYPE_FILE_RECV_CHUNK ? event->data.file_recv_chunk : nullptr;
}

Tox_Event_File_Recv_Chunk *TOX_OWNED _Nullable tox_event_file_recv_chunk_new(const Memory *mem)
{
    Tox_Event_File_Recv_Chunk *const file_recv_chunk =
        (Tox_Event_File_Recv_Chunk *)calloc(1, sizeof(Tox_Event_File_Recv_Chunk));

    if (file_recv_chunk == nullptr) {
        return nullptr;
    }

    tox_event_file_recv_chunk_construct(file_recv_chunk);
    return file_recv_chunk;
}

void tox_event_file_recv_chunk_free(Tox_Event_File_Recv_Chunk *TOX_OWNED _Nullable file_recv_chunk, const Memory *mem)
{
    (void)mem;
    if (file_recv_chunk != nullptr) {
        tox_event_file_recv_chunk_destruct(file_recv_chunk, mem);
        free(file_recv_chunk);
    }
}

static void tox_events_add_file_recv_chunk(Tox_Events_State *_Nonnull state, Tox_Event_File_Recv_Chunk *TOX_OWNED _Nonnull file_recv_chunk)
{
    const Memory *mem = os_memory();
    if (state->events == nullptr) {
        tox_event_file_recv_chunk_free(file_recv_chunk, mem);
        return;
    }

    Tox_Event event = {0};
    event.type = TOX_EVENT_TYPE_FILE_RECV_CHUNK;
    event.data.file_recv_chunk = file_recv_chunk;

    if (!tox_events_add(state->events, &event)) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
    }
}

Tox_Event_File_Recv_Chunk *TOX_OWNED _Nullable tox_event_file_recv_chunk_unpack(Bin_Unpack *bu, const Memory *mem)
{
    Tox_Event_File_Recv_Chunk *TOX_SINGLE const unpacked = tox_event_file_recv_chunk_new(mem);

    if (unpacked == nullptr) {
        return nullptr;
    }

    if (!tox_event_file_recv_chunk_unpack_into(unpacked, bu)) {
        tox_event_file_recv_chunk_free(unpacked, mem);
        return nullptr;
    }

    return unpacked;
}

/*****************************************************
 *
 * :: event handler
 *
 *****************************************************/

void tox_events_handle_file_recv_chunk(
    uint32_t friend_number,
    const uint8_t friend_public_key[_Nonnull TOX_PUBLIC_KEY_SIZE],
    uint32_t file_number,
    uint64_t file_serial,
    uint64_t position,
    const uint8_t *TOX_COUNTED_BY_OR_NULL(length) data, size_t length,
    Tox_Events_State *state)
{
    Tox_Event_File_Recv_Chunk *TOX_SINGLE file_recv_chunk = tox_event_file_recv_chunk_new(os_memory());

    if (file_recv_chunk == nullptr) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return;
    }

    tox_event_file_recv_chunk_set_friend_number(file_recv_chunk, friend_number);
    tox_event_file_recv_chunk_set_friend_public_key(file_recv_chunk, friend_public_key);
    tox_event_file_recv_chunk_set_file_number(file_recv_chunk, file_number);
    tox_event_file_recv_chunk_set_file_serial(file_recv_chunk, file_serial);
    tox_event_file_recv_chunk_set_position(file_recv_chunk, position);
    if (!tox_event_file_recv_chunk_set_data(file_recv_chunk, os_memory(), data, length)) {
        tox_event_file_recv_chunk_free(file_recv_chunk, os_memory());
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return;
    }

    tox_events_add_file_recv_chunk(tox_events_alloc(state), file_recv_chunk);
}

void tox_events_handle_file_recv_chunk_dispatch(Tox *tox, const Tox_Event_File_Recv_Chunk *event, void *user_data)
{
    tox_file_recv_chunk_cb *const callback = tox->file_recv_chunk_callback;

    if (callback == nullptr) {
        return;
    }

    tox_unlock(tox);
    callback(tox, event->friend_number, event->file_number, event->position, event->data, event->data_length, user_data);
    tox_lock(tox);
}

/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2014 Tox project.
 */

/**
 * Implementation of an efficient array to store that we pinged something.
 */
#include "ping_array.h"

#include <stdlib.h>
#include <string.h>

#include "attributes.h"
#include "ccompat.h"
#include "crypto_core.h"
#include "mem.h"
#include "mono_time.h"

typedef struct Ping_Array_Entry {
    uint8_t *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(length) data;
    uint32_t length;
    uint64_t ping_time;
    uint64_t ping_id;
} Ping_Array_Entry;

struct Ping_Array {
    Ping_Array_Entry *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(entries_count) entries;

    uint32_t last_deleted; /* number representing the next entry to be deleted. */
    uint32_t last_added;   /* number representing the last entry to be added. */
    uint32_t entries_count;   /* The length of entries */
    uint32_t timeout;      /* The timeout after which entries are cleared. */
};

Ping_Array *TOX_OWNED _Nullable ping_array_new(const Memory *mem, uint32_t size, uint32_t timeout)
{
    (void)mem;
    if (size == 0 || timeout == 0) {
        return nullptr;
    }

    if ((size & (size - 1)) != 0) {
        return nullptr;
    }

    Ping_Array *const empty_array = (Ping_Array *)calloc(1, sizeof(Ping_Array));

    if (empty_array == nullptr) {
        return nullptr;
    }

    Ping_Array_Entry *const entries = (Ping_Array_Entry *)calloc(size, sizeof(Ping_Array_Entry));

    if (entries == nullptr) {
        free(empty_array);
        return nullptr;
    }
    TOX_SET(empty_array->entries, empty_array->entries_count, entries, size);

    empty_array->last_deleted = 0;
    empty_array->last_added = 0;
    empty_array->timeout = timeout;
    return empty_array;
}

static void clear_entry(Ping_Array *_Nonnull array, uint32_t index)
{
    if (array->entries == nullptr || index >= array->entries_count) {
        return;
    }
    Ping_Array_Entry *e = &array->entries[index];
    uint8_t *old = TOX_TAKE(e->data);
    TOX_SET(e->data, e->length, nullptr, 0);
    e->ping_time = 0;
    e->ping_id = 0;
    free(old);
}

void ping_array_kill(Ping_Array *TOX_OWNED _Nullable array)
{
    if (array == nullptr) {
        return;
    }

    while (array->last_deleted != array->last_added) {
        const uint32_t index = array->last_deleted % array->entries_count;
        clear_entry(array, index);
        ++array->last_deleted;
    }

    Ping_Array_Entry *entries = TOX_TAKE(array->entries);
    if (entries != nullptr) {
        const uint32_t count = array->entries_count;
        for (uint32_t i = 0; i < count; ++i) {
            Ping_Array_Entry *e = &entries[i];
            uint8_t *old = TOX_TAKE(e->data);
            TOX_SET(e->data, e->length, nullptr, 0);
            free(old);
        }
        uint8_t *first = TOX_TAKE(entries->data);
        free(first);
        free(entries);
    }
    free(array);
}

static void ping_array_clear_timedout(Ping_Array *_Nonnull array, const Mono_Time *_Nonnull mono_time)
{
    if (array->entries == nullptr || array->entries_count == 0) {
        return;
    }
    while (array->last_deleted != array->last_added) {
        const uint32_t index = array->last_deleted % array->entries_count;

        if (!mono_time_is_timeout(mono_time, array->entries[index].ping_time, array->timeout)) {
            break;
        }

        clear_entry(array, index);
        ++array->last_deleted;
    }
}

uint64_t ping_array_add(Ping_Array *array, const Mono_Time *mono_time, const Random *rng,
                        const uint8_t *TOX_COUNTED_BY(length) data, uint32_t length)
{
    if (array->entries == nullptr || array->entries_count == 0) {
        return 0;
    }
    ping_array_clear_timedout(array, mono_time);
    const uint32_t index = array->last_added % array->entries_count;

    if (array->entries[index].data != nullptr) {
        array->last_deleted = array->last_added - array->entries_count;
        clear_entry(array, index);
    }

    uint8_t *entry_data = (uint8_t *)calloc(length > 0 ? length : 1, 1);

    if (entry_data == nullptr) {
        return 0;
    }

    if (length > 0) {
        memcpy(entry_data, data, length);
    }

    Ping_Array_Entry *e = &array->entries[index];
    uint8_t *old = TOX_TAKE(e->data);
    TOX_SET(e->data, e->length, entry_data, length);
    e->ping_time = mono_time_get(mono_time);
    ++array->last_added;
    uint64_t ping_id = random_u64(rng);
    ping_id /= array->entries_count;
    ping_id *= array->entries_count;
    ping_id += index;

    if (ping_id == 0) {
        ping_id += array->entries_count;
    }

    e->ping_id = ping_id;
    free(old);
    return ping_id;
}

int32_t ping_array_check(Ping_Array *array, const Mono_Time *mono_time, uint8_t *TOX_COUNTED_BY(length) data,
                         size_t length, uint64_t ping_id)
{
    if (ping_id == 0 || array->entries == nullptr || array->entries_count == 0) {
        return -1;
    }

    const uint32_t index = ping_id % array->entries_count;

    if (array->entries[index].ping_id != ping_id) {
        return -1;
    }

    if (mono_time_is_timeout(mono_time, array->entries[index].ping_time, array->timeout)) {
        return -1;
    }

    if (array->entries[index].length > length) {
        return -1;
    }

    if (array->entries[index].data == nullptr) {
        return -1;
    }

    const uint32_t len = array->entries[index].length;
    memcpy(data, array->entries[index].data, len);
    clear_entry(array, index);
    return (int32_t)len;
}

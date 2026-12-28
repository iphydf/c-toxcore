/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2022-2026 The TokTok team.
 */

#include "events_alloc.h"

#include <assert.h>
#include <stdlib.h>

#include "../ccompat.h"
#include "../mem.h"
#include "../os_memory.h"
#include "../tox_event.h"
#include "../tox_event_struct.h"
#include "../tox_events.h"

Tox_Events_State *tox_events_alloc(Tox_Events_State *state)
{
    assert(state != nullptr);

    if (state->events != nullptr) {
        return state;
    }

    Tox_Events *events = (Tox_Events *)calloc(1, sizeof(Tox_Events));

    if (events == nullptr) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return state;
    }

    state->events = events;
    return state;
}

void tox_events_free(Tox_Events *TOX_OWNED _Nullable events)
{
    if (events == nullptr) {
        return;
    }

    const Memory *mem = os_memory();
    const uint32_t cap = events->events_capacity;
    Tox_Event *arr = TOX_TAKE(events->events);
    TOX_SET(events->events, events->events_capacity, nullptr, 0);
    events->events_count = 0;

    if (arr != nullptr) {
        for (uint32_t i = 0; i < cap; ++i) {
            tox_event_destruct(&arr[i], mem);
        }
        tox_event_destruct(arr, mem);
        free(arr);
    }

    free(events);
}

bool tox_events_add(Tox_Events *events, Tox_Event *TOX_EMPTIES event)
{
    const Memory *mem = os_memory();
    if (events->events_count == UINT32_MAX) {
        tox_event_destruct(event, mem);
        return false;
    }

    if (events->events_count == events->events_capacity) {
        const uint64_t new_events_capacity_64 = (uint64_t)events->events_capacity * 2U + 1U;

        if (new_events_capacity_64 > UINT32_MAX) {
            tox_event_destruct(event, mem);
            return false;
        }

        const uint32_t new_events_capacity = (uint32_t)new_events_capacity_64;
        Tox_Event *new_events = (Tox_Event *)calloc(new_events_capacity, sizeof(Tox_Event));

        if (new_events == nullptr) {
            tox_event_destruct(event, mem);
            return false;
        }

        const uint32_t old_cap = events->events_capacity;
        const uint32_t old_count = events->events_count;
        Tox_Event *old_events = TOX_TAKE(events->events);
        if (old_events != nullptr) {
            for (uint32_t i = 0; i < old_count && i < old_cap; ++i) {
                tox_event_move(&new_events[i], &old_events[i]);
            }
            for (uint32_t i = 0; i < old_cap; ++i) {
                tox_event_destruct(&old_events[i], mem);
            }
            tox_event_destruct(old_events, mem);
            free(old_events);
        }

        TOX_SET(events->events, events->events_capacity, new_events, new_events_capacity);
    }

    if (events->events == nullptr || events->events_count >= events->events_capacity) {
        tox_event_destruct(event, mem);
        return false;
    }

    tox_event_move(&events->events[events->events_count], event);
    ++events->events_count;

    return true;
}

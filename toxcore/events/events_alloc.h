/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2022-2026 The TokTok team.
 */

#ifndef C_TOXCORE_TOXCORE_EVENTS_EVENTS_ALLOC_H
#define C_TOXCORE_TOXCORE_EVENTS_EVENTS_ALLOC_H

#include <stdbool.h>
#include <stdint.h>

#include "../attributes.h"
#include "../tox.h"
#include "../tox_events.h"
#include "../tox_private.h"

#ifdef __cplusplus
extern "C" {
#endif

struct Memory;

struct Tox_Events {
    Tox_Event *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(events_capacity) events;
    uint32_t events_count;
    uint32_t events_capacity;
};

typedef struct Tox_Events_State {
    Tox_Err_Events_Iterate error;
    Tox_Events *TOX_OWNED _Nullable events;
} Tox_Events_State;

Tox_Events_State *_Nonnull tox_events_alloc(Tox_Events_State *_Nonnull state);

/** Moves ownership of `*event` into `events`. On failure, `*event` is left intact for the caller to destruct. */
bool tox_events_add(Tox_Events *_Nonnull events, Tox_Event *TOX_EMPTIES _Nonnull event);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_EVENTS_EVENTS_ALLOC_H */

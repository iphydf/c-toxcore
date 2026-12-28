/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2026 The TokTok team.
 */

#include "ev.h"

#include <stdlib.h>

#include "ccompat.h"
#include "logger.h"
#include "os_event.h"

#define EV_MAX_READY 64U

typedef struct Ev_Watch_Slot {
    bool in_use;
    Socket sock;
    Ev_Events events;
    Ev_Tag tag;
    uint32_t owner_id;
    uint32_t key;
} Ev_Watch_Slot;

struct Ev {
    Ev_OS_Backend *TOX_OWNED _Nullable backend;
    const Ev_Funcs *TOX_STATIC _Nullable custom_funcs;
    Ev_Watch_Slot *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(slots_cap) slots;
    uint32_t slots_cap;
    uint32_t watches_count;
};

static bool ev_grow_slots(Ev *_Nonnull ev)
{
    if (ev->slots_cap >= EV_MAX_WATCHES) {
        return false;
    }
    uint32_t new_cap = ev->slots_cap == 0 ? 16U : ev->slots_cap * 2U;
    if (new_cap > EV_MAX_WATCHES) {
        new_cap = EV_MAX_WATCHES;
    }
    Ev_Watch_Slot *new_slots = (Ev_Watch_Slot *)calloc(new_cap, sizeof(Ev_Watch_Slot));
    if (new_slots == nullptr) {
        return false;
    }
    if (ev->slots != nullptr) {
        for (uint32_t i = 0; i < ev->slots_cap; ++i) {
            new_slots[i] = ev->slots[i];
        }
    }
    Ev_Watch_Slot *old_slots = TOX_TAKE(ev->slots);
    TOX_SET(ev->slots, ev->slots_cap, new_slots, new_cap);
    free(old_slots);
    return true;
}

Ev *TOX_OWNED _Nullable ev_new_os(const Memory *mem, const Logger *log)
{
    (void)mem;
    Ev_OS_Backend *backend = os_ev_backend_new(log);
    if (backend == nullptr) {
        return nullptr;
    }

    Ev *ev = (Ev *)calloc(1, sizeof(Ev));
    if (ev == nullptr) {
        os_ev_backend_kill(backend);
        return nullptr;
    }

    ev->backend = backend;
    return ev;
}

Ev *TOX_OWNED _Nullable ev_new_custom(const Ev_Funcs *TOX_STATIC funcs)
{
    Ev *ev = (Ev *)calloc(1, sizeof(Ev));
    if (ev == nullptr) {
        return nullptr;
    }

    ev->custom_funcs = funcs;
    return ev;
}

Ev_Watch_Id ev_add(Ev *ev, const Logger *log, Socket sock, Ev_Events events,
                   Ev_Tag tag, uint32_t owner_id, uint32_t key)
{
    if ((ev->backend == nullptr && ev->custom_funcs == nullptr) || ev->watches_count >= EV_MAX_WATCHES) {
        return EV_WATCH_INVALID;
    }

    uint32_t free_idx = ev->slots_cap;
    if (ev->slots != nullptr) {
        for (uint32_t i = 0; i < ev->slots_cap; ++i) {
            if (!ev->slots[i].in_use) {
                free_idx = i;
                break;
            }
        }
    }

    if (free_idx == ev->slots_cap) {
        if (!ev_grow_slots(ev)) {
            return EV_WATCH_INVALID;
        }
    }

    if (ev->slots == nullptr || free_idx >= ev->slots_cap) {
        return EV_WATCH_INVALID;
    }

    const Ev_Watch_Id watch_id = free_idx + 1U;
    const bool added = ev->custom_funcs != nullptr
                       ? ev->custom_funcs->add(watch_id, sock, events)
                       : (ev->backend != nullptr && os_ev_backend_add(ev->backend, log, watch_id, sock, events));
    if (!added) {
        return EV_WATCH_INVALID;
    }

    Ev_Watch_Slot *slot = &ev->slots[free_idx];
    slot->in_use = true;
    slot->sock = sock;
    slot->events = events;
    slot->tag = tag;
    slot->owner_id = owner_id;
    slot->key = key;
    ++ev->watches_count;
    return watch_id;
}

bool ev_mod(Ev *ev, const Logger *log, Ev_Watch_Id watch_id, Ev_Events events, uint32_t key)
{
    if ((ev->backend == nullptr && ev->custom_funcs == nullptr) || ev->slots == nullptr || watch_id == EV_WATCH_INVALID) {
        return false;
    }
    const uint32_t idx = watch_id - 1U;
    if (idx >= ev->slots_cap || !ev->slots[idx].in_use) {
        return false;
    }

    ev->slots[idx].key = key;
    if (events == ev->slots[idx].events) {
        return true;
    }

    const bool ok = ev->custom_funcs != nullptr
                    ? ev->custom_funcs->mod(watch_id, ev->slots[idx].sock, events)
                    : (ev->backend != nullptr && os_ev_backend_mod(ev->backend, log, watch_id, ev->slots[idx].sock, events));
    if (!ok) {
        return false;
    }

    ev->slots[idx].events = events;
    return true;
}

void ev_del(Ev *ev, const Logger *log, Ev_Watch_Id watch_id)
{
    if ((ev->backend == nullptr && ev->custom_funcs == nullptr) || ev->slots == nullptr || watch_id == EV_WATCH_INVALID) {
        return;
    }
    const uint32_t idx = watch_id - 1U;
    if (idx >= ev->slots_cap || !ev->slots[idx].in_use) {
        return;
    }

    if (ev->custom_funcs != nullptr) {
        ev->custom_funcs->del(watch_id, ev->slots[idx].sock);
    } else if (ev->backend != nullptr) {
        os_ev_backend_del(ev->backend, log, watch_id, ev->slots[idx].sock);
    }
    ev->slots[idx].in_use = false;
    --ev->watches_count;
}

int32_t ev_poll(Ev *ev, const Logger *log,
                Ev_Ready *TOX_COUNTED_BY(max_ready) ready_out, uint32_t max_ready,
                int32_t timeout_ms)
{
    if ((ev->backend == nullptr && ev->custom_funcs == nullptr) || max_ready == 0) {
        return 0;
    }

    Ev_Watch_Id ids[EV_MAX_READY] = {0};
    Ev_Events events[EV_MAX_READY] = {0};
    const uint32_t ask = max_ready < EV_MAX_READY ? max_ready : EV_MAX_READY;

    const int32_t count = ev->custom_funcs != nullptr
                          ? ev->custom_funcs->wait(ids, events, ask, timeout_ms)
                          : (ev->backend != nullptr ? os_ev_backend_wait(ev->backend, log, ids, events, ask, timeout_ms) : 0);
    if (count <= 0) {
        return count;
    }

    int32_t out_n = 0;
    for (int32_t i = 0; i < count; ++i) {
        const Ev_Watch_Id wid = ids[i];
        if (wid == EV_WATCH_INVALID || ev->slots == nullptr) {
            continue;
        }
        const uint32_t idx = wid - 1U;
        if (idx >= ev->slots_cap || !ev->slots[idx].in_use) {
            continue;
        }
        const Ev_Watch_Slot *slot = &ev->slots[idx];
        ready_out[out_n].watch_id = wid;
        ready_out[out_n].tag = slot->tag;
        ready_out[out_n].owner_id = slot->owner_id;
        ready_out[out_n].key = slot->key;
        ready_out[out_n].events = events[i] & (slot->events | EV_ERROR);
        ++out_n;
    }

    return out_n;
}

void ev_kill(Ev *TOX_OWNED _Nullable ev)
{
    if (ev == nullptr) {
        return;
    }

    if (ev->watches_count != 0) {
        logger_abort();
    }

    Ev_Watch_Slot *slots = TOX_TAKE(ev->slots);
    TOX_SET(ev->slots, ev->slots_cap, nullptr, 0);
    free(slots);

    Ev_OS_Backend *backend = TOX_TAKE(ev->backend);
    os_ev_backend_kill(backend);
    free(ev);
}

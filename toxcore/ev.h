/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2026 The TokTok team.
 */

#ifndef C_TOXCORE_TOXCORE_EV_H
#define C_TOXCORE_TOXCORE_EV_H

#include <stdbool.h>
#include <stdint.h>

#include "attributes.h"
#include "logger.h"
#include "mem.h"
#include "net.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct Ev Ev;

/** @brief Handle to a watched socket (0 is invalid). */
typedef uint32_t Ev_Watch_Id;
#define EV_WATCH_INVALID 0U

typedef uint8_t Ev_Events;

#define EV_READ  (1U << 0)
#define EV_WRITE (1U << 1)
#define EV_ERROR (1U << 2)

#define EV_MAX_WATCHES 65536U

typedef enum Ev_Tag {
    EV_TAG_NONE = 0,
    EV_TAG_UDP = 1,
    EV_TAG_TCP_CLIENT = 2,
    EV_TAG_TCP_SERVER = 3,
} Ev_Tag;

typedef struct Ev_Ready {
    Ev_Watch_Id watch_id;
    Ev_Tag tag;
    uint32_t owner_id;
    uint32_t key;
    Ev_Events events;
} Ev_Ready;

typedef struct Ev_OS_Backend Ev_OS_Backend;

typedef bool ev_custom_add_cb(Ev_Watch_Id watch_id, Socket sock, Ev_Events events);
typedef bool ev_custom_mod_cb(Ev_Watch_Id watch_id, Socket sock, Ev_Events events);
typedef void ev_custom_del_cb(Ev_Watch_Id watch_id, Socket sock);
typedef int32_t ev_custom_wait_cb(Ev_Watch_Id *_Nonnull TOX_COUNTED_BY(max_ready) ready_ids,
                                  Ev_Events *_Nonnull TOX_COUNTED_BY(max_ready) ready_events,
                                  uint32_t max_ready, int32_t timeout_ms);

typedef struct Ev_Funcs {
    ev_custom_add_cb *_Nonnull add;
    ev_custom_mod_cb *_Nonnull mod;
    ev_custom_del_cb *_Nonnull del;
    ev_custom_wait_cb *_Nonnull wait;
} Ev_Funcs;

Ev *TOX_OWNED _Nullable ev_new_os(const Memory *_Nonnull mem, const Logger *_Nullable log);
Ev *TOX_OWNED _Nullable ev_new_custom(const Ev_Funcs *TOX_STATIC _Nonnull funcs);

Ev_Watch_Id ev_add(Ev *_Nonnull ev, const Logger *_Nullable log, Socket sock, Ev_Events events,
                   Ev_Tag tag, uint32_t owner_id, uint32_t key);

bool ev_mod(Ev *_Nonnull ev, const Logger *_Nullable log, Ev_Watch_Id watch_id, Ev_Events events, uint32_t key);

void ev_del(Ev *_Nonnull ev, const Logger *_Nullable log, Ev_Watch_Id watch_id);

/**
 * @brief Waits for sockets to become ready and writes up to `max_ready` events into `ready_out`.
 */
int32_t ev_poll(Ev *_Nonnull ev, const Logger *_Nullable log,
                Ev_Ready *_Nonnull TOX_COUNTED_BY(max_ready) ready_out, uint32_t max_ready,
                int32_t timeout_ms);

void ev_kill(Ev *TOX_OWNED _Nullable ev);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_EV_H */

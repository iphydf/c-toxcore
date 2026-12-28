/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2026 The TokTok team.
 */

#ifndef C_TOXCORE_TOXCORE_OS_EVENT_H
#define C_TOXCORE_TOXCORE_OS_EVENT_H

#include "ev.h"
#include "logger.h"
#include "mem.h"

#ifdef __cplusplus
extern "C" {
#endif

Ev_OS_Backend *TOX_OWNED _Nullable os_ev_backend_new(const Logger *_Nullable log);
void os_ev_backend_kill(Ev_OS_Backend *TOX_OWNED _Nullable backend);
bool os_ev_backend_add(Ev_OS_Backend *_Nonnull backend, const Logger *_Nullable log, Ev_Watch_Id watch_id, Socket sock, Ev_Events events);
bool os_ev_backend_mod(Ev_OS_Backend *_Nonnull backend, const Logger *_Nullable log, Ev_Watch_Id watch_id, Socket sock, Ev_Events events);
void os_ev_backend_del(Ev_OS_Backend *_Nonnull backend, const Logger *_Nullable log, Ev_Watch_Id watch_id, Socket sock);
int32_t os_ev_backend_wait(Ev_OS_Backend *_Nonnull backend, const Logger *_Nullable log,
                           Ev_Watch_Id *_Nonnull TOX_COUNTED_BY(max_ready) ready_ids,
                           Ev_Events *_Nonnull TOX_COUNTED_BY(max_ready) ready_events,
                           uint32_t max_ready, int32_t timeout_ms);

Ev *TOX_OWNED _Nullable os_event_new(const Memory *_Nonnull mem, const Logger *_Nullable log);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_OS_EVENT_H */

/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2026 The TokTok team.
 */

#include "os_event.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef EV_USE_EPOLL
#include <sys/epoll.h>
#else
#include <poll.h>
#endif /* EV_USE_EPOLL */

#include "ccompat.h"
#include "logger.h"

struct Ev_OS_Backend {
#ifdef EV_USE_EPOLL
    int epoll_fd;
#else
    Ev_Watch_Id *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(cap) watch_ids;
    struct pollfd *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(cap) pfds;
    uint32_t count;
    uint32_t cap;
    uint32_t next_index;
#endif /* EV_USE_EPOLL */
};

#ifdef EV_USE_EPOLL

#define OS_EV_MAX_EVENTS 64U

static uint32_t events_to_epoll(Ev_Events events)
{
    uint32_t e = 0;
    if ((events & EV_READ) != 0) {
        e |= EPOLLIN | EPOLLRDHUP;
    }
    if ((events & EV_WRITE) != 0) {
        e |= EPOLLOUT;
    }
    return e;
}

static Ev_Events epoll_to_events(uint32_t e)
{
    Ev_Events events = 0;
    if ((e & EPOLLIN) != 0) {
        events |= EV_READ;
    }
    if ((e & EPOLLOUT) != 0) {
        events |= EV_WRITE;
    }
    if ((e & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) != 0) {
        events |= EV_ERROR;
    }
    return events;
}

static bool os_ev_ctl(Ev_OS_Backend *_Nonnull backend, const Logger *_Nullable log, int op, Ev_Watch_Id watch_id, Socket sock, Ev_Events events)
{
    struct epoll_event ep_ev = {0};
    ep_ev.events = events_to_epoll(events);
    ep_ev.data.u32 = watch_id;

    if (epoll_ctl(backend->epoll_fd, op, net_socket_to_native(sock), &ep_ev) == -1) {
        char error_buf[NET_STRERROR_SIZE] = {0};
        net_strerror(errno, error_buf);
        const int sock_fd = net_socket_to_native(sock);
        LOGGER_ERROR(log, "epoll_ctl(%d) failed for socket %d: %s", op, sock_fd, error_buf);
        return false;
    }

    return true;
}

bool os_ev_backend_add(Ev_OS_Backend *backend, const Logger *log, Ev_Watch_Id watch_id, Socket sock, Ev_Events events)
{
    return os_ev_ctl(backend, log, EPOLL_CTL_ADD, watch_id, sock, events);
}

bool os_ev_backend_mod(Ev_OS_Backend *backend, const Logger *log, Ev_Watch_Id watch_id, Socket sock, Ev_Events events)
{
    return os_ev_ctl(backend, log, EPOLL_CTL_MOD, watch_id, sock, events);
}

void os_ev_backend_del(Ev_OS_Backend *backend, const Logger *log, Ev_Watch_Id watch_id, Socket sock)
{
    os_ev_ctl(backend, log, EPOLL_CTL_DEL, watch_id, sock, 0);
}

int32_t os_ev_backend_wait(Ev_OS_Backend *backend, const Logger *log,
                           Ev_Watch_Id *TOX_COUNTED_BY(max_ready) ready_ids,
                           Ev_Events *TOX_COUNTED_BY(max_ready) ready_events,
                           uint32_t max_ready, int32_t timeout_ms)
{
    struct epoll_event events[OS_EV_MAX_EVENTS] = {0};
    const uint32_t cap = max_ready < OS_EV_MAX_EVENTS ? max_ready : OS_EV_MAX_EVENTS;
    const int n = epoll_wait(backend->epoll_fd, events, (int)cap, (int)timeout_ms);

    if (n < 0) {
        if (errno == EINTR) {
            return 0;
        }
        char error_buf[NET_STRERROR_SIZE] = {0};
        net_strerror(errno, error_buf);
        LOGGER_ERROR(log, "epoll_wait failed: %s", error_buf);
        return -1;
    }

    int32_t count = 0;
    for (int i = 0; i < n; ++i) {
        const Ev_Watch_Id wid = events[i].data.u32;
        if (wid == EV_WATCH_INVALID) {
            continue;
        }
        ready_ids[count] = wid;
        ready_events[count] = epoll_to_events(events[i].events);
        ++count;
    }
    return count;
}

Ev_OS_Backend *TOX_OWNED _Nullable os_ev_backend_new(const Logger *log)
{
    Ev_OS_Backend *backend = (Ev_OS_Backend *)calloc(1, sizeof(Ev_OS_Backend));
    if (backend == nullptr) {
        return nullptr;
    }

    backend->epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    if (backend->epoll_fd == -1) {
        char error_buf[NET_STRERROR_SIZE] = {0};
        net_strerror(errno, error_buf);
        LOGGER_ERROR(log, "epoll_create1 failed: %s", error_buf);
        free(backend);
        return nullptr;
    }

    return backend;
}

void os_ev_backend_kill(Ev_OS_Backend *TOX_OWNED _Nullable backend)
{
    if (backend == nullptr) {
        return;
    }
    close(backend->epoll_fd);
    free(backend);
}

#endif /* EV_USE_EPOLL */

Ev *TOX_OWNED _Nullable os_event_new(const Memory *mem, const Logger *log)
{
    return ev_new_os(mem, log);
}

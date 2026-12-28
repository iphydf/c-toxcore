/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2026 The TokTok team.
 */

#include "tox_machine.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#endif /* _WIN32 */

#include "attributes.h"
#include "ccompat.h"
#include "ev.h"
#include "logger.h"
#include "mem.h"
#include "net.h"
#include "network.h"
#include "rng.h"
#include "tox_private.h"

#define MACHINE_MAX_INSTANCES 64U
#define MACHINE_MAX_SOCKETS 32U
#define MACHINE_SOCK_BUF_SIZE 65536U
#define MACHINE_RNG_POOL_SIZE 4096U
#define MACHINE_MAX_OUT_EVENTS 128U

typedef enum Machine_Out_Event_Type {
    MACHINE_OUT_NONE = 0,
    MACHINE_OUT_SEND,
    MACHINE_OUT_OPEN,
    MACHINE_OUT_WRITE,
    MACHINE_OUT_CLOSE,
} Machine_Out_Event_Type;

typedef struct Machine_Out_Event {
    Machine_Out_Event_Type type;
    uint32_t stream;
    Tox_Machine_Ip ip;
    uint16_t port;
    uint32_t data_len;
    uint8_t data[MAX_UDP_PACKET_SIZE];
} Machine_Out_Event;

typedef struct Machine_Socket {
    bool used;
    int id;
    int type;
    Ev_Watch_Id watch;
    bool listening;
    bool pending;
    bool open;
    uint32_t in_size;
    uint8_t in[MACHINE_SOCK_BUF_SIZE];
} Machine_Socket;

typedef struct Packet_Header {
    IP_Port from;
    uint32_t size;
} Packet_Header;

typedef struct Machine_Slot {
    bool active;
    uint64_t now_ms;
    int last_id;
    int last_ready;
    uint32_t sockets_count;
    Machine_Socket sockets[MACHINE_MAX_SOCKETS];
    uint32_t rng_pos;
    uint32_t rng_len;
    uint8_t rng_pool[MACHINE_RNG_POOL_SIZE];
    uint32_t out_count;
    Machine_Out_Event out_events[MACHINE_MAX_OUT_EVENTS];
} Machine_Slot;

static _Thread_local Machine_Slot g_machines[MACHINE_MAX_INSTANCES];
static _Thread_local uint32_t g_active_slot = MACHINE_MAX_INSTANCES;

struct Tox_Machine {
    uint32_t slot;
    tox_machine_random_cb *_Nonnull random_callback;
    tox_machine_send_cb *_Nonnull send_callback;
    tox_machine_open_cb *_Nonnull open_callback;
    tox_machine_write_cb *_Nonnull write_callback;
    tox_machine_close_cb *_Nonnull close_callback;
    Tox *TOX_OWNED _Nullable tox;
};

static bool active_slot_valid(void)
{
    return g_active_slot < MACHINE_MAX_INSTANCES && g_machines[g_active_slot].active;
}

static void push_out_event(uint32_t slot, const Machine_Out_Event *_Nonnull ev)
{
    if (slot < MACHINE_MAX_INSTANCES && g_machines[slot].out_count < MACHINE_MAX_OUT_EVENTS) {
        const uint32_t idx = g_machines[slot].out_count;
        g_machines[slot].out_events[idx] = *ev;
        ++g_machines[slot].out_count;
    }
}

static void flush_out_events(const Tox_Machine *_Nonnull machine, void *_Nullable user_data)
{
    const uint32_t slot = machine->slot;
    if (slot >= MACHINE_MAX_INSTANCES) {
        return;
    }
    const uint32_t count = g_machines[slot].out_count;
    g_machines[slot].out_count = 0;

    for (uint32_t i = 0; i < count && i < MACHINE_MAX_OUT_EVENTS; ++i) {
        const Machine_Out_Event ev = g_machines[slot].out_events[i];
        switch (ev.type) {
            case MACHINE_OUT_SEND:
                machine->send_callback(ev.ip, ev.port, ev.data, ev.data_len, user_data);
                break;
            case MACHINE_OUT_OPEN:
                machine->open_callback(ev.stream, ev.ip, ev.port, user_data);
                break;
            case MACHINE_OUT_WRITE:
                machine->write_callback(ev.stream, ev.data, ev.data_len, user_data);
                break;
            case MACHINE_OUT_CLOSE:
                machine->close_callback(ev.stream, user_data);
                break;
            case MACHINE_OUT_NONE:
                break;
        }
    }
}

static void refill_rng_pool(Tox_Machine *_Nonnull machine, void *_Nullable user_data)
{
    const uint32_t slot = machine->slot;
    if (slot >= MACHINE_MAX_INSTANCES) {
        return;
    }
    if (g_machines[slot].rng_len - g_machines[slot].rng_pos < MACHINE_RNG_POOL_SIZE / 2U) {
        uint8_t tmp[MACHINE_RNG_POOL_SIZE] = {0};
        machine->random_callback(tmp, MACHINE_RNG_POOL_SIZE, user_data);
        for (uint32_t i = 0; i < MACHINE_RNG_POOL_SIZE; ++i) {
            g_machines[slot].rng_pool[i] = tmp[i];
        }
        g_machines[slot].rng_pos = 0;
        g_machines[slot].rng_len = MACHINE_RNG_POOL_SIZE;
    }
}

static uint32_t add_socket(uint32_t slot, int type)
{
    if (slot >= MACHINE_MAX_INSTANCES || g_machines[slot].sockets_count >= MACHINE_MAX_SOCKETS
            || g_machines[slot].last_id == INT32_MAX) {
        return MACHINE_MAX_SOCKETS;
    }

    for (uint32_t i = 0; i < MACHINE_MAX_SOCKETS; ++i) {
        if (!g_machines[slot].sockets[i].used) {
            const Machine_Socket empty = {0};
            g_machines[slot].sockets[i] = empty;
            ++g_machines[slot].last_id;
            g_machines[slot].sockets[i].used = true;
            g_machines[slot].sockets[i].id = g_machines[slot].last_id;
            g_machines[slot].sockets[i].type = type;
            g_machines[slot].sockets[i].watch = EV_WATCH_INVALID;
            ++g_machines[slot].sockets_count;
            return i;
        }
    }
    return MACHINE_MAX_SOCKETS;
}

static uint32_t find_socket(uint32_t slot, Socket sock)
{
    if (slot >= MACHINE_MAX_INSTANCES) {
        return MACHINE_MAX_SOCKETS;
    }
    const int id = net_socket_to_native(sock);
    for (uint32_t i = 0; i < MACHINE_MAX_SOCKETS; ++i) {
        if (g_machines[slot].sockets[i].used && g_machines[slot].sockets[i].id == id) {
            return i;
        }
    }
    return MACHINE_MAX_SOCKETS;
}

static uint32_t find_stream(uint32_t slot, uint32_t stream)
{
    if (slot >= MACHINE_MAX_INSTANCES || stream > INT32_MAX) {
        return MACHINE_MAX_SOCKETS;
    }

    const uint32_t idx = find_socket(slot, net_socket_from_native((int)stream));
    return (idx < MACHINE_MAX_SOCKETS && g_machines[slot].sockets[idx].open) ? idx : MACHINE_MAX_SOCKETS;
}

static uint32_t find_pending(uint32_t slot)
{
    if (slot >= MACHINE_MAX_INSTANCES) {
        return MACHINE_MAX_SOCKETS;
    }
    for (uint32_t i = 0; i < MACHINE_MAX_SOCKETS; ++i) {
        if (g_machines[slot].sockets[i].used && g_machines[slot].sockets[i].pending) {
            return i;
        }
    }
    return MACHINE_MAX_SOCKETS;
}

static bool put_bytes(uint32_t slot, uint32_t idx, const uint8_t *_Nonnull TOX_COUNTED_BY(size) data, uint32_t size)
{
    if (size == 0) {
        return true;
    }
    if (slot >= MACHINE_MAX_INSTANCES || idx >= MACHINE_MAX_SOCKETS) {
        return false;
    }

    const uint32_t cur = g_machines[slot].sockets[idx].in_size;
    if (cur > MACHINE_SOCK_BUF_SIZE || size > MACHINE_SOCK_BUF_SIZE - cur) {
        return false;
    }

    for (uint32_t i = 0; i < size; ++i) {
        g_machines[slot].sockets[idx].in[cur + i] = data[i];
    }
    g_machines[slot].sockets[idx].in_size = cur + size;
    return true;
}

static void drop_bytes(uint32_t slot, uint32_t idx, uint32_t size)
{
    if (slot >= MACHINE_MAX_INSTANCES || idx >= MACHINE_MAX_SOCKETS) {
        return;
    }
    const uint32_t cur = g_machines[slot].sockets[idx].in_size;
    if (size >= cur) {
        g_machines[slot].sockets[idx].in_size = 0;
        return;
    }

    const uint32_t rem = cur - size;
    for (uint32_t i = 0; i < rem; ++i) {
        g_machines[slot].sockets[idx].in[i] = g_machines[slot].sockets[idx].in[size + i];
    }
    g_machines[slot].sockets[idx].in_size = rem;
}

static uint32_t take_bytes(uint32_t slot, uint32_t idx, uint8_t *_Nonnull TOX_COUNTED_BY(size) data, size_t size)
{
    if (slot >= MACHINE_MAX_INSTANCES || idx >= MACHINE_MAX_SOCKETS) {
        return 0;
    }
    const uint32_t cur = g_machines[slot].sockets[idx].in_size;
    const uint32_t taken = size < cur ? (uint32_t)size : cur;

    if (taken == 0) {
        return 0;
    }

    for (uint32_t i = 0; i < taken; ++i) {
        data[i] = g_machines[slot].sockets[idx].in[i];
    }
    drop_bytes(slot, idx, taken);
    return taken;
}

static int would_block(void)
{
#ifdef _WIN32
    WSASetLastError(WSAEWOULDBLOCK);
#else
    errno = EWOULDBLOCK;
#endif /* _WIN32 */
    return -1;
}

static int bad_socket(void)
{
#ifdef _WIN32
    WSASetLastError(WSAENOTSOCK);
#else
    errno = EBADF;
#endif /* _WIN32 */
    return -1;
}

static void get_mapped_ip(const IP *_Nonnull ip, Tox_Machine_Ip _Nonnull mapped)
{
    if (ip->type == IP_TYPE_V6) {
        const IP6 v6 = ip->value.v6;
        memcpy(mapped, v6.uint8, SIZE_IP6);
        return;
    }

    memset(mapped, 0, TOX_MACHINE_IP_SIZE);

    if (ip->type == IP_TYPE_V4) {
        const IP4 v4 = ip->value.v4;
        uint8_t v4_bytes[SIZE_IP4] = {0};
        ip4_to_bytes(v4, v4_bytes);
        memset(mapped + 10, 0xff, 2);
        memcpy(mapped + 12, v4_bytes, SIZE_IP4);
    }
}

static int machine_close(Socket sock)
{
    if (!active_slot_valid()) {
        return bad_socket();
    }
    const uint32_t slot = g_active_slot;
    const uint32_t idx = find_socket(slot, sock);
    if (idx >= MACHINE_MAX_SOCKETS) {
        return bad_socket();
    }

    if (g_machines[slot].sockets[idx].open) {
        Machine_Out_Event ev = {0};
        ev.type = MACHINE_OUT_CLOSE;
        ev.stream = (uint32_t)g_machines[slot].sockets[idx].id;
        push_out_event(slot, &ev);
    }

    g_machines[slot].sockets[idx].used = false;
    g_machines[slot].sockets[idx].open = false;
    g_machines[slot].sockets[idx].in_size = 0;
    g_machines[slot].sockets[idx].watch = EV_WATCH_INVALID;
    --g_machines[slot].sockets_count;
    return 0;
}

static Socket machine_accept(Socket sock)
{
    (void)sock;
    if (!active_slot_valid()) {
        return net_socket_from_native(would_block());
    }
    const uint32_t slot = g_active_slot;
    const uint32_t idx = find_pending(slot);
    if (idx >= MACHINE_MAX_SOCKETS) {
        return net_socket_from_native(would_block());
    }

    g_machines[slot].sockets[idx].pending = false;
    return net_socket_from_native(g_machines[slot].sockets[idx].id);
}

static int machine_bind(Socket sock, const IP_Port *_Nonnull addr)
{
    (void)sock;
    (void)addr;
    return 0;
}

static int machine_listen(Socket sock, int backlog)
{
    (void)backlog;
    if (!active_slot_valid()) {
        return bad_socket();
    }
    const uint32_t slot = g_active_slot;
    const uint32_t idx = find_socket(slot, sock);
    if (idx >= MACHINE_MAX_SOCKETS) {
        return bad_socket();
    }

    g_machines[slot].sockets[idx].listening = true;
    return 0;
}

static int machine_connect(Socket sock, const IP_Port *_Nonnull addr)
{
    if (!active_slot_valid()) {
        return bad_socket();
    }
    const uint32_t slot = g_active_slot;
    const uint32_t idx = find_socket(slot, sock);
    if (idx >= MACHINE_MAX_SOCKETS) {
        return bad_socket();
    }

    Machine_Out_Event ev = {0};
    ev.type = MACHINE_OUT_OPEN;
    ev.stream = (uint32_t)g_machines[slot].sockets[idx].id;
    get_mapped_ip(&addr->ip, ev.ip);
    ev.port = net_ntohs(addr->port);
    g_machines[slot].sockets[idx].open = true;
    push_out_event(slot, &ev);
    return 0;
}

static int machine_recvbuf(Socket sock)
{
    if (!active_slot_valid()) {
        return -1;
    }
    const uint32_t slot = g_active_slot;
    const uint32_t idx = find_socket(slot, sock);
    if (idx >= MACHINE_MAX_SOCKETS) {
        return -1;
    }
    if (g_machines[slot].sockets[idx].in_size == 0 && !g_machines[slot].sockets[idx].open) {
        return -1;
    }

    return (int)g_machines[slot].sockets[idx].in_size;
}

static int machine_recv(Socket sock, uint8_t *_Nonnull TOX_COUNTED_BY(len) buf, size_t len)
{
    if (!active_slot_valid()) {
        return bad_socket();
    }
    const uint32_t slot = g_active_slot;
    const uint32_t idx = find_socket(slot, sock);
    if (idx >= MACHINE_MAX_SOCKETS) {
        return bad_socket();
    }

    if (g_machines[slot].sockets[idx].in_size == 0) {
        return g_machines[slot].sockets[idx].open ? would_block() : 0;
    }

    return (int)take_bytes(slot, idx, buf, len);
}

static int machine_recvfrom(Socket sock, uint8_t *_Nonnull TOX_COUNTED_BY(len) buf, size_t len, IP_Port *_Nonnull addr)
{
    if (!active_slot_valid()) {
        return bad_socket();
    }
    const uint32_t slot = g_active_slot;
    const uint32_t idx = find_socket(slot, sock);
    if (idx >= MACHINE_MAX_SOCKETS) {
        return bad_socket();
    }

    uint8_t hdr_bytes[sizeof(Packet_Header)] = {0};
    if (take_bytes(slot, idx, hdr_bytes, sizeof(hdr_bytes)) != sizeof(hdr_bytes)) {
        return would_block();
    }

    Packet_Header header = {0};
    memcpy(&header, hdr_bytes, sizeof(header));

    const uint32_t size = take_bytes(slot, idx, buf, len < header.size ? len : header.size);
    if (header.size > size) {
        drop_bytes(slot, idx, header.size - size);
    }
    *addr = header.from;
    return (int)size;
}

static int machine_send(Socket sock, const uint8_t *_Nonnull TOX_COUNTED_BY(len) buf, size_t len)
{
    if (!active_slot_valid()) {
        return -1;
    }
    const uint32_t slot = g_active_slot;
    const uint32_t idx = find_socket(slot, sock);
    if (idx >= MACHINE_MAX_SOCKETS || !g_machines[slot].sockets[idx].open) {
        return -1;
    }

    const uint32_t copy_len = len > MAX_UDP_PACKET_SIZE ? MAX_UDP_PACKET_SIZE : (uint32_t)len;
    Machine_Out_Event ev = {0};
    ev.type = MACHINE_OUT_WRITE;
    ev.stream = (uint32_t)g_machines[slot].sockets[idx].id;
    ev.data_len = copy_len;
    if (copy_len > 0) {
        memcpy(ev.data, buf, copy_len);
    }
    push_out_event(slot, &ev);
    return (int)copy_len;
}

static int machine_sendto(Socket sock, const uint8_t *_Nonnull TOX_COUNTED_BY(len) buf, size_t len, const IP_Port *_Nonnull addr)
{
    (void)sock;
    if (!active_slot_valid()) {
        return -1;
    }
    const uint32_t slot = g_active_slot;
    const uint32_t copy_len = len > MAX_UDP_PACKET_SIZE ? MAX_UDP_PACKET_SIZE : (uint32_t)len;
    Machine_Out_Event ev = {0};
    ev.type = MACHINE_OUT_SEND;
    get_mapped_ip(&addr->ip, ev.ip);
    ev.port = net_ntohs(addr->port);
    ev.data_len = copy_len;
    if (copy_len > 0) {
        memcpy(ev.data, buf, copy_len);
    }
    push_out_event(slot, &ev);
    return (int)copy_len;
}

static Socket machine_socket(int domain, int type, int proto)
{
    (void)domain;
    (void)proto;
    if (!active_slot_valid()) {
        return net_invalid_socket();
    }
    const uint32_t slot = g_active_slot;
    const uint32_t idx = add_socket(slot, type);
    return idx >= MACHINE_MAX_SOCKETS ? net_invalid_socket() : net_socket_from_native(g_machines[slot].sockets[idx].id);
}

static int machine_socket_nonblock(Socket sock, bool nonblock)
{
    (void)sock;
    (void)nonblock;
    return 0;
}

static int machine_getsockopt(Socket sock, int level, int optname, void *_Nonnull TOX_SIZED_BY(optlen) optval, size_t optlen)
{
    (void)sock;
    (void)level;
    (void)optname;
    memset(optval, 0, optlen);
    return 0;
}

static int machine_setsockopt(Socket sock, int level, int optname, const void *_Nonnull TOX_SIZED_BY(optlen) optval, size_t optlen)
{
    (void)sock;
    (void)level;
    (void)optname;
    (void)optval;
    (void)optlen;
    return 0;
}

static int machine_getaddrinfo(const char *_Nonnull address, int family, int protocol,
                               IP_Port *_Nonnull TOX_COUNTED_BY(max_addrs) addrs, uint32_t max_addrs)
{
    (void)address;
    (void)family;
    (void)protocol;
    (void)addrs;
    (void)max_addrs;
    return 0;
}

static int machine_broadcast_addresses(const Memory *_Nonnull mem, IP ips[_Nonnull TOX_COUNTED_BY(ips_count)], uint32_t ips_count)
{
    (void)mem;
    (void)ips;
    (void)ips_count;
    return 0;
}

static const Network_Funcs machine_network_funcs = {
    machine_close,
    machine_accept,
    machine_bind,
    machine_listen,
    machine_connect,
    machine_recvbuf,
    machine_recv,
    machine_recvfrom,
    machine_send,
    machine_sendto,
    machine_socket,
    machine_socket_nonblock,
    machine_getsockopt,
    machine_setsockopt,
    machine_getaddrinfo,
    machine_broadcast_addresses,
};

static const Network machine_network_obj = {&machine_network_funcs};

static bool machine_ev_add(Ev_Watch_Id watch_id, Socket sock, Ev_Events events)
{
    (void)events;
    if (!active_slot_valid()) {
        return false;
    }
    const uint32_t slot = g_active_slot;
    const uint32_t idx = find_socket(slot, sock);
    if (idx >= MACHINE_MAX_SOCKETS) {
        return false;
    }

    g_machines[slot].sockets[idx].watch = watch_id;
    return true;
}

static bool machine_ev_mod(Ev_Watch_Id watch_id, Socket sock, Ev_Events events)
{
    (void)watch_id;
    (void)sock;
    (void)events;
    return true;
}

static void machine_ev_del(Ev_Watch_Id watch_id, Socket sock)
{
    (void)watch_id;
    if (!active_slot_valid()) {
        return;
    }
    const uint32_t slot = g_active_slot;
    const uint32_t idx = find_socket(slot, sock);
    if (idx < MACHINE_MAX_SOCKETS) {
        g_machines[slot].sockets[idx].watch = EV_WATCH_INVALID;
    }
}

static int32_t machine_ev_wait(Ev_Watch_Id *_Nonnull TOX_COUNTED_BY(max_ready) ready_ids,
                               Ev_Events *_Nonnull TOX_COUNTED_BY(max_ready) ready_events,
                               uint32_t max_ready, int32_t timeout_ms)
{
    (void)timeout_ms;
    if (!active_slot_valid() || max_ready == 0) {
        return 0;
    }
    const uint32_t slot = g_active_slot;
    const bool have_pending = find_pending(slot) < MACHINE_MAX_SOCKETS;
    uint32_t count = 0;

    for (uint32_t i = 0; i < MACHINE_MAX_SOCKETS; ++i) {
        if (!g_machines[slot].sockets[i].used) {
            continue;
        }

        const bool closed = g_machines[slot].sockets[i].type == TOX_SOCK_STREAM
                            && !g_machines[slot].sockets[i].listening
                            && !g_machines[slot].sockets[i].open;
        const bool readable = g_machines[slot].sockets[i].in_size > 0
                              || (g_machines[slot].sockets[i].listening && have_pending);

        if (g_machines[slot].sockets[i].watch == EV_WATCH_INVALID
                || (g_machines[slot].last_ready != 0 && g_machines[slot].sockets[i].id >= g_machines[slot].last_ready)
                || !(readable || closed)) {
            continue;
        }

        ready_ids[count] = g_machines[slot].sockets[i].watch;
        ready_events[count] = (Ev_Events)(readable ? EV_READ : EV_ERROR);
        ++count;

        if (count == max_ready) {
            g_machines[slot].last_ready = g_machines[slot].sockets[i].id;
            return (int32_t)count;
        }
    }

    g_machines[slot].last_ready = 0;
    return (int32_t)count;
}

static const Ev_Funcs machine_ev_funcs = {
    machine_ev_add,
    machine_ev_mod,
    machine_ev_del,
    machine_ev_wait,
};

static void machine_random_bytes(uint8_t *_Nonnull TOX_COUNTED_BY(length) bytes, uint32_t length)
{
    if (!active_slot_valid()) {
        memset(bytes, 0, length);
        return;
    }
    const uint32_t slot = g_active_slot;

    for (uint32_t i = 0; i < length; ++i) {
        if (g_machines[slot].rng_pos < g_machines[slot].rng_len) {
            bytes[i] = g_machines[slot].rng_pool[g_machines[slot].rng_pos];
            ++g_machines[slot].rng_pos;
        } else {
            bytes[i] = 0;
        }
    }
}

static uint32_t machine_random_uniform(uint32_t upper_bound)
{
    uint8_t bytes[sizeof(uint32_t)] = {0};
    machine_random_bytes(bytes, sizeof(bytes));
    uint32_t value = 0;
    memcpy(&value, bytes, sizeof(value));
    return upper_bound == 0 ? 0 : value % upper_bound;
}

static const Random_Funcs machine_random_funcs = {
    machine_random_bytes,
    machine_random_uniform,
};

static const Random machine_random_obj = {&machine_random_funcs};

static uint64_t machine_now(void)
{
    return active_slot_valid() ? g_machines[g_active_slot].now_ms : 0;
}

uint32_t tox_machine_ip_size(void)
{
    return TOX_MACHINE_IP_SIZE;
}

static uint32_t alloc_machine_slot(void)
{
    for (uint32_t i = 0; i < MACHINE_MAX_INSTANCES; ++i) {
        if (!g_machines[i].active) {
            const Machine_Slot empty = {0};
            g_machines[i] = empty;
            g_machines[i].active = true;
            return i;
        }
    }
    return MACHINE_MAX_INSTANCES;
}

Tox_Machine *TOX_OWNED _Nullable tox_machine_new(
    const Tox_Options *options, uint64_t now_ms,
    tox_machine_random_cb *random_callback, tox_machine_send_cb *send_callback,
    tox_machine_open_cb *open_callback, tox_machine_write_cb *write_callback,
    tox_machine_close_cb *close_callback, void *user_data, Tox_Err_New *error)
{
    if (random_callback == nullptr || send_callback == nullptr || open_callback == nullptr
            || write_callback == nullptr || close_callback == nullptr) {
        if (error != nullptr) {
            *error = TOX_ERR_NEW_NULL;
        }
        return nullptr;
    }

    Tox_System sys = {0};
    tox_default_system(&sys);

    if (sys.mem == nullptr) {
        if (error != nullptr) {
            *error = TOX_ERR_NEW_MALLOC;
        }
        return nullptr;
    }

    const uint32_t slot = alloc_machine_slot();
    if (slot == MACHINE_MAX_INSTANCES) {
        if (error != nullptr) {
            *error = TOX_ERR_NEW_MALLOC;
        }
        return nullptr;
    }

    g_machines[slot].now_ms = now_ms;
    uint8_t init_rng[MACHINE_RNG_POOL_SIZE] = {0};
    random_callback(init_rng, MACHINE_RNG_POOL_SIZE, user_data);
    for (uint32_t i = 0; i < MACHINE_RNG_POOL_SIZE; ++i) {
        g_machines[slot].rng_pool[i] = init_rng[i];
    }
    g_machines[slot].rng_pos = 0;
    g_machines[slot].rng_len = MACHINE_RNG_POOL_SIZE;

    sys.mono_time_callback = machine_now;
    sys.rng = &machine_random_obj;
    sys.ns = &machine_network_obj;
    sys.ev_funcs = &machine_ev_funcs;

    const Tox_Options_Testing testing = {&sys};
    const uint32_t prev_slot = g_active_slot;
    g_active_slot = slot;
    Tox *tox = tox_new_testing(options, error, &testing, nullptr);
    g_active_slot = prev_slot;

    if (tox == nullptr) {
        g_machines[slot].active = false;
        return nullptr;
    }

    Tox_Machine *machine = (Tox_Machine *)calloc(1, sizeof(Tox_Machine));
    if (machine == nullptr) {
        g_active_slot = slot;
        tox_kill(tox);
        g_active_slot = prev_slot;
        g_machines[slot].active = false;
        if (error != nullptr) {
            *error = TOX_ERR_NEW_MALLOC;
        }
        return nullptr;
    }

    machine->slot = slot;
    machine->random_callback = random_callback;
    machine->send_callback = send_callback;
    machine->open_callback = open_callback;
    machine->write_callback = write_callback;
    machine->close_callback = close_callback;
    machine->tox = tox;

    flush_out_events(machine, user_data);
    return machine;
}

void tox_machine_kill(Tox_Machine *TOX_OWNED _Nullable machine, void *user_data)
{
    if (machine == nullptr) {
        return;
    }

    const uint32_t slot = machine->slot;
    const uint32_t prev_slot = g_active_slot;
    g_active_slot = slot;
    tox_kill(TOX_TAKE(machine->tox));
    if (slot < MACHINE_MAX_INSTANCES) {
        for (uint32_t i = 0; i < MACHINE_MAX_SOCKETS; ++i) {
            if (g_machines[slot].sockets[i].used) {
                machine_close(net_socket_from_native(g_machines[slot].sockets[i].id));
            }
        }
    }
    g_active_slot = prev_slot;

    flush_out_events(machine, user_data);
    if (slot < MACHINE_MAX_INSTANCES) {
        g_machines[slot].active = false;
    }
    free(machine);
}

Tox *_Nullable tox_machine_get_tox(const Tox_Machine *machine)
{
    return machine->tox;
}

void tox_machine_set_time(Tox_Machine *machine, uint64_t now_ms)
{
    if (machine->slot < MACHINE_MAX_INSTANCES) {
        g_machines[machine->slot].now_ms = now_ms;
    }
}

void tox_machine_iterate(Tox_Machine *machine, void *user_data)
{
    if (machine->tox == nullptr) {
        return;
    }
    refill_rng_pool(machine, user_data);
    const uint32_t prev_slot = g_active_slot;
    g_active_slot = machine->slot;
    tox_iterate(machine->tox, user_data);
    g_active_slot = prev_slot;
    flush_out_events(machine, user_data);
}

bool tox_machine_receive(Tox_Machine *machine, const Tox_Machine_Ip ip, uint16_t port,
                         const uint8_t *TOX_COUNTED_BY(packet_length) packet, uint32_t packet_length)
{
    const uint32_t slot = machine->slot;
    if (slot >= MACHINE_MAX_INSTANCES || packet_length > MAX_UDP_PACKET_SIZE) {
        return false;
    }

    uint32_t idx = MACHINE_MAX_SOCKETS;
    for (uint32_t i = 0; i < MACHINE_MAX_SOCKETS; ++i) {
        if (g_machines[slot].sockets[i].used && g_machines[slot].sockets[i].type == TOX_SOCK_DGRAM) {
            idx = i;
            break;
        }
    }

    if (idx >= MACHINE_MAX_SOCKETS) {
        return false;
    }

    Packet_Header header = {0};
    IP6 v6 = {{0}};
    memcpy(v6.uint8, ip, SIZE_IP6);
    header.from.ip.type = IP_TYPE_V6;
    header.from.ip.value.v6 = v6;
    header.from.port = net_htons(port);
    header.size = packet_length;

    uint8_t data[sizeof(header) + MAX_UDP_PACKET_SIZE] = {0};
    memcpy(data, &header, sizeof(header));
    if (packet_length > 0) {
        memcpy(data + sizeof(header), packet, packet_length);
    }
    return put_bytes(slot, idx, data, (uint32_t)(sizeof(header) + packet_length));
}

uint32_t tox_machine_accept(Tox_Machine *machine)
{
    const uint32_t slot = machine->slot;
    if (slot >= MACHINE_MAX_INSTANCES) {
        return 0;
    }

    const uint32_t idx = add_socket(slot, TOX_SOCK_STREAM);
    if (idx >= MACHINE_MAX_SOCKETS) {
        return 0;
    }

    g_machines[slot].sockets[idx].pending = true;
    g_machines[slot].sockets[idx].open = true;
    return (uint32_t)g_machines[slot].sockets[idx].id;
}

bool tox_machine_read(Tox_Machine *machine, uint32_t stream,
                      const uint8_t *TOX_COUNTED_BY(bytes_length) bytes, uint32_t bytes_length)
{
    const uint32_t slot = machine->slot;
    if (slot >= MACHINE_MAX_INSTANCES) {
        return false;
    }

    const uint32_t idx = find_stream(slot, stream);
    return idx < MACHINE_MAX_SOCKETS && put_bytes(slot, idx, bytes, bytes_length);
}

void tox_machine_closed(Tox_Machine *machine, uint32_t stream)
{
    const uint32_t slot = machine->slot;
    if (slot >= MACHINE_MAX_INSTANCES) {
        return;
    }

    const uint32_t idx = find_stream(slot, stream);
    if (idx < MACHINE_MAX_SOCKETS) {
        g_machines[slot].sockets[idx].open = false;
    }
}

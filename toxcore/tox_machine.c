/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2026 The TokTok team.
 */

#include "tox_machine.h"

#include <errno.h>
#include <limits.h>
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

/** Limit for the bytes that Tox has not read yet. Tox asks for the same buffer size on real sockets. */
#define MACHINE_BUFFER_SIZE (1024 * 1024 * 2)
#define MACHINE_BUFFER_MIN_CAP 256

typedef struct Machine_Socket {
    struct Machine_Socket *_Nullable next;
    int id;
    int domain;
    int type;
    Ev_Watch *_Nullable watch;
    bool listening;
    /** Waits for the TCP server to accept it. */
    bool pending;
    /** Whether this is a TCP stream that neither side has closed. */
    bool open;
    /** The bytes that arrived. UDP packets each start with a Packet_Header. */
    uint8_t *_Nullable in;
    uint32_t in_offset;
    uint32_t in_size;
    uint32_t in_cap;
} Machine_Socket;

typedef struct Packet_Header {
    IP_Port from;
    uint32_t size;
} Packet_Header;

struct Tox_Machine {
    tox_machine_random_cb *_Nonnull random_callback;
    tox_machine_send_cb *_Nonnull send_callback;
    tox_machine_open_cb *_Nonnull open_callback;
    tox_machine_write_cb *_Nonnull write_callback;
    tox_machine_close_cb *_Nonnull close_callback;
    void *_Nullable user_data;
    const Memory *_Nonnull mem;
    Random rng;
    Network ns;
    Ev_Backend ev_backend;
    uint64_t now_ms;
    /** Newest first. */
    Machine_Socket *_Nullable sockets;
    uint32_t sockets_count;
    int last_id;
    /** The last socket `machine_ev_wait` reported, or 0 if there were no more. */
    int last_ready;
    Tox *_Nonnull tox;
};

static Machine_Socket *_Nullable add_socket(Tox_Machine *_Nonnull machine, int domain, int type)
{
    if (machine->sockets_count >= EV_MAX_WATCHES || machine->last_id == INT_MAX) {
        return nullptr;
    }

    Machine_Socket *s = (Machine_Socket *)mem_alloc(machine->mem, sizeof(Machine_Socket));

    if (s == nullptr) {
        return nullptr;
    }

    ++machine->last_id;
    s->id = machine->last_id;
    s->domain = domain;
    s->type = type;
    s->next = machine->sockets;
    machine->sockets = s;
    ++machine->sockets_count;
    return s;
}

static void free_socket(Tox_Machine *_Nonnull machine, Machine_Socket *_Nonnull s)
{
    if (machine->sockets == s) {
        machine->sockets = s->next;
        --machine->sockets_count;
    } else {
        Machine_Socket *previous = machine->sockets;

        while (previous != nullptr && previous->next != s) {
            previous = previous->next;
        }

        if (previous == nullptr) {
            return;
        }

        previous->next = s->next;
        --machine->sockets_count;
    }

    mem_delete(machine->mem, s->in);
    s->in = nullptr;
    s->in_cap = 0;
    s->in_size = 0;
    s->in_offset = 0;
    mem_delete(machine->mem, s);
}

static Machine_Socket *_Nullable find_socket(const Tox_Machine *_Nonnull machine, Socket sock)
{
    Machine_Socket *s = machine->sockets;

    while (s != nullptr && s->id != net_socket_to_native(sock)) {
        s = s->next;
    }

    return s;
}

static Machine_Socket *_Nullable find_stream(const Tox_Machine *_Nonnull machine, uint32_t stream)
{
    if (stream > (uint32_t)INT_MAX) {
        return nullptr;
    }

    Machine_Socket *s = find_socket(machine, net_socket_from_native((int)stream));
    return s != nullptr && s->open ? s : nullptr;
}

static Machine_Socket *_Nullable find_listening(const Tox_Machine *_Nonnull machine)
{
    Machine_Socket *s = machine->sockets;

    while (s != nullptr && !s->listening) {
        s = s->next;
    }

    return s;
}

static Machine_Socket *_Nullable find_pending(const Tox_Machine *_Nonnull machine)
{
    Machine_Socket *s = machine->sockets;

    while (s != nullptr && !s->pending) {
        s = s->next;
    }

    return s;
}

static bool put(const Tox_Machine *_Nonnull machine, Machine_Socket *_Nonnull s, const uint8_t *_Nonnull data, uint32_t size)
{
    if (size == 0) {
        return true;
    }

    if (s->in_size > MACHINE_BUFFER_SIZE || size > MACHINE_BUFFER_SIZE - s->in_size) {
        return false;
    }

    const uint32_t new_size = s->in_size + size;

    if (new_size > s->in_cap - s->in_offset) {
        const bool half_full = s->in_offset < s->in_cap / 2 && s->in_cap < MACHINE_BUFFER_SIZE;

        if (s->in_offset > 0 && s->in_size > 0) {
            memmove(s->in, s->in + s->in_offset, s->in_size);
        }

        s->in_offset = 0;

        if (new_size > s->in_cap || half_full) {
            uint32_t new_cap = s->in_cap == 0 ? MACHINE_BUFFER_MIN_CAP : s->in_cap;

            if (new_cap < MACHINE_BUFFER_SIZE && new_cap <= s->in_cap) {
                new_cap = new_cap >= MACHINE_BUFFER_SIZE / 2 ? MACHINE_BUFFER_SIZE : new_cap * 2;
            }

            while (new_cap < new_size) {
                if (new_cap >= MACHINE_BUFFER_SIZE / 2) {
                    new_cap = MACHINE_BUFFER_SIZE;
                    break;
                }

                new_cap *= 2;
            }

            uint8_t *in = (uint8_t *)mem_brealloc(machine->mem, s->in, new_cap);

            if (in != nullptr) {
                s->in = in;
                s->in_cap = new_cap;
            } else if (new_size > s->in_cap) {
                return false;
            }
        }
    }

    memcpy(s->in + s->in_offset + s->in_size, data, size);
    s->in_size = new_size;
    return true;
}

/** Drop up to `size` bytes from the start of the buffer. */
static void drop(const Tox_Machine *_Nonnull machine, Machine_Socket *_Nonnull s, uint32_t size)
{
    if (size == 0) {
        return;
    }

    if (size >= s->in_size) {
        s->in_size = 0;
        s->in_offset = 0;

        if (s->in != nullptr) {
            mem_delete(machine->mem, s->in);
            s->in = nullptr;
            s->in_cap = 0;
        }

        return;
    }

    s->in_offset += size;
    s->in_size -= size;

    if (s->in_offset >= s->in_cap / 2) {
        memmove(s->in, s->in + s->in_offset, s->in_size);
        s->in_offset = 0;

        if (s->in_cap > MACHINE_BUFFER_MIN_CAP && s->in_size <= s->in_cap / 4) {
            uint32_t new_cap = s->in_cap;

            while (new_cap / 2 >= MACHINE_BUFFER_MIN_CAP && new_cap / 2 >= s->in_size * 2) {
                new_cap /= 2;
            }

            if (new_cap < s->in_cap && new_cap >= s->in_size) {
                uint8_t *in = (uint8_t *)mem_brealloc(machine->mem, s->in, new_cap);

                if (in != nullptr) {
                    s->in = in;
                    s->in_cap = new_cap;
                }
            }
        }
    }
}

/**
 * Take up to `size` bytes from the start of the buffer.
 *
 * @return the number of bytes.
 */
static uint32_t take(const Tox_Machine *_Nonnull machine, Machine_Socket *_Nonnull s, void *_Nonnull data, size_t size)
{
    const uint32_t taken = size < s->in_size ? (uint32_t)size : s->in_size;

    if (taken == 0) {
        return 0;
    }

    memcpy(data, s->in + s->in_offset, taken);
    drop(machine, s, taken);
    return taken;
}

/** Fail like a non-blocking socket that has nothing to read. */
static int would_block(void)
{
#ifdef _WIN32
    WSASetLastError(WSAEWOULDBLOCK);
#else
    errno = EWOULDBLOCK;
#endif /* _WIN32 */
    return -1;
}

/** Fail like a socket function that is given a closed socket. */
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
        memcpy(mapped, ip->value.v6.uint8, SIZE_IP6);
        return;
    }

    memset(mapped, 0, TOX_MACHINE_IP_SIZE);

    if (ip->type == IP_TYPE_V4) {
        memset(mapped + 10, 0xff, 2);
        memcpy(mapped + 12, ip->value.v4.uint8, SIZE_IP4);
    }
}

static int machine_close(void *_Nonnull obj, Socket sock)
{
    Tox_Machine *machine = (Tox_Machine *)obj;
    Machine_Socket *s = find_socket(machine, sock);

    if (s == nullptr) {
        return bad_socket();
    }

    const bool was_open = s->open;
    const uint32_t id = (uint32_t)s->id;

    free_socket(machine, s);

    if (was_open) {
        machine->close_callback(id, machine->user_data);
    }

    return 0;
}

static Socket machine_accept(void *_Nonnull obj, Socket sock)
{
    Tox_Machine *machine = (Tox_Machine *)obj;
    const Machine_Socket *listener = find_socket(machine, sock);

    if (listener == nullptr || !listener->listening) {
        return net_socket_from_native(bad_socket());
    }

    Machine_Socket *s = find_pending(machine);

    if (s == nullptr) {
        return net_socket_from_native(would_block());
    }

    s->pending = false;
    return net_socket_from_native(s->id);
}

static int machine_bind(void *_Nonnull obj, Socket sock, const IP_Port *_Nonnull addr)
{
    const Tox_Machine *machine = (const Tox_Machine *)obj;

    if (find_socket(machine, sock) == nullptr) {
        return bad_socket();
    }

    return 0;
}

static int machine_listen(void *_Nonnull obj, Socket sock, int backlog)
{
    Tox_Machine *machine = (Tox_Machine *)obj;
    Machine_Socket *s = find_socket(machine, sock);

    if (s == nullptr) {
        return bad_socket();
    }

    s->listening = true;
    return 0;
}

static int machine_connect(void *_Nonnull obj, Socket sock, const IP_Port *_Nonnull addr)
{
    Tox_Machine *machine = (Tox_Machine *)obj;
    Machine_Socket *s = find_socket(machine, sock);

    if (s == nullptr) {
        return bad_socket();
    }

    Tox_Machine_Ip ip;
    get_mapped_ip(&addr->ip, ip);
    s->open = true;
    machine->open_callback((uint32_t)s->id, ip, net_ntohs(addr->port), machine->user_data);
    return 0;
}

static int machine_recvbuf(void *_Nonnull obj, Socket sock)
{
    const Tox_Machine *machine = (const Tox_Machine *)obj;
    const Machine_Socket *s = find_socket(machine, sock);

    if (s == nullptr || (s->in_size == 0 && !s->open)) {
        return -1;
    }

    return (int)s->in_size;
}

static int machine_recv(void *_Nonnull obj, Socket sock, uint8_t *_Nonnull buf, size_t len)
{
    Tox_Machine *machine = (Tox_Machine *)obj;
    Machine_Socket *s = find_socket(machine, sock);

    if (s == nullptr) {
        return bad_socket();
    }

    if (s->in_size == 0) {
        return s->open ? would_block() : 0;
    }

    return (int)take(machine, s, buf, len);
}

static int machine_recvfrom(void *_Nonnull obj, Socket sock, uint8_t *_Nonnull buf, size_t len, IP_Port *_Nonnull addr)
{
    Tox_Machine *machine = (Tox_Machine *)obj;
    Machine_Socket *s = find_socket(machine, sock);

    if (s == nullptr) {
        return bad_socket();
    }

    if (s->in_size < sizeof(Packet_Header)) {
        return would_block();
    }

    Packet_Header header;
    take(machine, s, &header, sizeof(header));

    // Drop the end of a packet that's too long for the buffer, like a UDP socket.
    const uint32_t n = len < header.size ? (uint32_t)len : header.size;
    const uint32_t size = take(machine, s, buf, n);
    drop(machine, s, header.size - size);
    *addr = header.from;
    return (int)size;
}

static int machine_send(void *_Nonnull obj, Socket sock, const uint8_t *_Nonnull buf, size_t len)
{
    Tox_Machine *machine = (Tox_Machine *)obj;
    const Machine_Socket *s = find_socket(machine, sock);

    if (s == nullptr) {
        return bad_socket();
    }

    if (!s->open) {
        return -1;
    }

    machine->write_callback((uint32_t)s->id, buf, (uint32_t)len, machine->user_data);
    return (int)len;
}

static int machine_sendto(void *_Nonnull obj, Socket sock, const uint8_t *_Nonnull buf, size_t len, const IP_Port *_Nonnull addr)
{
    Tox_Machine *machine = (Tox_Machine *)obj;

    if (find_socket(machine, sock) == nullptr) {
        return bad_socket();
    }

    Tox_Machine_Ip ip;
    get_mapped_ip(&addr->ip, ip);
    machine->send_callback(ip, net_ntohs(addr->port), buf, (uint32_t)len, machine->user_data);
    return (int)len;
}

static Socket machine_socket(void *_Nonnull obj, int domain, int type, int proto)
{
    Tox_Machine *machine = (Tox_Machine *)obj;
    const Machine_Socket *s = add_socket(machine, domain, type);
    return s == nullptr ? net_invalid_socket() : net_socket_from_native(s->id);
}

static int machine_socket_nonblock(void *_Nonnull obj, Socket sock, bool nonblock)
{
    const Tox_Machine *machine = (const Tox_Machine *)obj;

    if (find_socket(machine, sock) == nullptr) {
        return bad_socket();
    }

    return 0;
}

static int machine_getsockopt(void *_Nonnull obj, Socket sock, int level, int optname, void *_Nonnull optval, size_t *_Nonnull optlen)
{
    const Tox_Machine *machine = (const Tox_Machine *)obj;

    if (find_socket(machine, sock) == nullptr) {
        return bad_socket();
    }

    memset(optval, 0, *optlen);
    return 0;
}

static int machine_setsockopt(void *_Nonnull obj, Socket sock, int level, int optname, const void *_Nonnull optval, size_t optlen)
{
    const Tox_Machine *machine = (const Tox_Machine *)obj;

    if (find_socket(machine, sock) == nullptr) {
        return bad_socket();
    }

    return 0;
}

static int machine_getaddrinfo(void *_Nonnull obj, const Memory *_Nonnull mem, const char *_Nonnull address, int family, int protocol,
                               IP_Port *_Nullable *_Nonnull addrs)
{
    return 0;
}

static int machine_freeaddrinfo(void *_Nonnull obj, const Memory *_Nonnull mem, IP_Port *_Nullable addrs)
{
    return 0;
}

static int machine_broadcast_addresses(void *_Nonnull obj, const Memory *_Nonnull mem, IP ips[_Nonnull], uint32_t ips_count)
{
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
    machine_freeaddrinfo,
    machine_broadcast_addresses,
};

static bool machine_ev_add(void *_Nonnull self, Ev_Watch *_Nonnull watch, Socket sock, Ev_Events events)
{
    Tox_Machine *machine = (Tox_Machine *)self;
    Machine_Socket *s = find_socket(machine, sock);

    if (s == nullptr) {
        return false;
    }

    s->watch = watch;
    return true;
}

static bool machine_ev_mod(void *_Nonnull self, Ev_Watch *_Nonnull watch, Socket sock, Ev_Events events)
{
    const Tox_Machine *machine = (const Tox_Machine *)self;
    return find_socket(machine, sock) != nullptr;
}

static void machine_ev_del(void *_Nonnull self, Ev_Watch *_Nonnull watch, Socket sock)
{
    Tox_Machine *machine = (Tox_Machine *)self;
    Machine_Socket *s = find_socket(machine, sock);

    if (s != nullptr) {
        s->watch = nullptr;
    }
}

/** Only reports EV_READ and EV_ERROR; machine_send never buffers writes. */
static int32_t machine_ev_wait(void *_Nonnull self, Ev_Watch *_Nonnull ready[_Nonnull], Ev_Events ready_events[_Nonnull],
                               uint32_t max_ready, int32_t timeout_ms)
{
    Tox_Machine *machine = (Tox_Machine *)self;
    const bool have_pending = find_pending(machine) != nullptr;
    uint32_t count = 0;

    for (const Machine_Socket *s = machine->sockets; s != nullptr; s = s->next) {
        const bool closed = s->type == TOX_SOCK_STREAM && !s->listening && !s->open;
        const bool readable = s->in_size > 0 || (s->listening && have_pending);

        if (s->watch == nullptr || (machine->last_ready != 0 && s->id >= machine->last_ready) || !(readable || closed)) {
            continue;
        }

        ready[count] = s->watch;
        ready_events[count] = (Ev_Events)(readable ? EV_READ : EV_ERROR);
        ++count;

        if (count == max_ready) {
            machine->last_ready = s->id;
            return (int32_t)count;
        }
    }

    machine->last_ready = 0;
    return (int32_t)count;
}

static void machine_ev_kill(void *_Nonnull self)
{
    return;
}

static const Ev_Funcs machine_ev_funcs = {
    machine_ev_add,
    machine_ev_mod,
    machine_ev_del,
    machine_ev_wait,
    machine_ev_kill,
};

static void machine_random_bytes(void *_Nonnull self, uint8_t *_Nonnull bytes, uint32_t length)
{
    const Tox_Machine *machine = (const Tox_Machine *)self;
    machine->random_callback(bytes, length, machine->user_data);
}

static uint32_t machine_random_uniform(void *_Nonnull self, uint32_t upper_bound)
{
    if (upper_bound < 2) {
        return 0;
    }

    const uint32_t min = (UINT32_MAX - upper_bound + 1U) % upper_bound;
    uint32_t value = 0;

    for (unsigned int attempt = 0; attempt < 64; ++attempt) {
        uint8_t bytes[sizeof(uint32_t)];
        machine_random_bytes(self, bytes, sizeof(bytes));
        net_unpack_u32(bytes, &value);

        if (value >= min) {
            return value % upper_bound;
        }
    }

    return value % upper_bound;
}

static const Random_Funcs machine_random_funcs = {
    machine_random_bytes,
    machine_random_uniform,
};

static uint64_t machine_now(void *_Nonnull user_data)
{
    const Tox_Machine *machine = (const Tox_Machine *)user_data;
    return machine->now_ms;
}

uint32_t tox_machine_ip_size(void)
{
    return TOX_MACHINE_IP_SIZE;
}

static void free_machine(Tox_Machine *_Nonnull machine)
{
    // The TCP server may not have accepted all streams.
    while (machine->sockets != nullptr) {
        machine_close(machine, net_socket_from_native(machine->sockets->id));
    }

    mem_delete(machine->mem, machine);
}

Tox_Machine *tox_machine_new(const Tox_Options *options, uint64_t now_ms,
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

    Tox_System sys = tox_default_system();

    if (sys.mem == nullptr) {
        if (error != nullptr) {
            *error = TOX_ERR_NEW_MALLOC;
        }

        return nullptr;
    }

    Tox_Machine *machine = (Tox_Machine *)mem_alloc(sys.mem, sizeof(Tox_Machine));

    if (machine == nullptr) {
        if (error != nullptr) {
            *error = TOX_ERR_NEW_MALLOC;
        }

        return nullptr;
    }

    machine->random_callback = random_callback;
    machine->send_callback = send_callback;
    machine->open_callback = open_callback;
    machine->write_callback = write_callback;
    machine->close_callback = close_callback;
    machine->user_data = user_data;
    machine->mem = sys.mem;
    machine->rng.funcs = &machine_random_funcs;
    machine->rng.self = machine;
    machine->ns.funcs = &machine_network_funcs;
    machine->ns.obj = machine;
    machine->ev_backend.funcs = &machine_ev_funcs;
    machine->ev_backend.self = machine;
    machine->now_ms = now_ms;

    sys.mono_time_callback = machine_now;
    sys.mono_time_user_data = machine;
    sys.rng = &machine->rng;
    sys.ns = &machine->ns;
    sys.ev_backend = &machine->ev_backend;

    const Tox_Options_Testing testing = {&sys};
    Tox *tox = tox_new_testing(options, error, &testing, nullptr);

    if (tox == nullptr) {
        free_machine(machine);
        return nullptr;
    }

    machine->tox = tox;
    return machine;
}

void tox_machine_kill(Tox_Machine *machine)
{
    if (machine == nullptr) {
        return;
    }

    tox_kill(machine->tox);
    free_machine(machine);
}

Tox *tox_machine_get_tox(const Tox_Machine *machine)
{
    return machine->tox;
}

void tox_machine_set_time(Tox_Machine *machine, uint64_t now_ms)
{
    if (now_ms > machine->now_ms) {
        machine->now_ms = now_ms;
    }
}

bool tox_machine_receive(Tox_Machine *machine, const Tox_Machine_Ip ip, uint16_t port,
                         const uint8_t packet[], uint32_t packet_length)
{
    Machine_Socket *s = machine->sockets;

    while (s != nullptr && s->type != TOX_SOCK_DGRAM) {
        s = s->next;
    }

    if (s == nullptr || packet_length > MAX_UDP_PACKET_SIZE) {
        return false;
    }

    // Tox turns mapped addresses back into IPv4 on dual-stack sockets.
    Packet_Header header = {{{IP_TYPE_UNSPEC}}};
    header.from.ip.type = IP_TYPE_V6;
    memcpy(header.from.ip.value.v6.uint8, ip, SIZE_IP6);

    if (s->domain == TOX_AF_INET) {
        if (!ipv6_ipv4_in_v6(&header.from.ip.value.v6)) {
            return false;
        }

        const uint32_t ip4 = header.from.ip.value.v6.uint32[3];
        header.from.ip.type = IP_TYPE_V4;
        header.from.ip.value.v4.uint32 = ip4;
    }

    header.from.port = net_htons(port);
    header.size = packet_length;

    uint8_t data[sizeof(header) + MAX_UDP_PACKET_SIZE];
    memcpy(data, &header, sizeof(header));

    if (packet_length > 0) {
        memcpy(data + sizeof(header), packet, packet_length);
    }

    return put(machine, s, data, sizeof(header) + packet_length);
}

uint32_t tox_machine_accept(Tox_Machine *machine)
{
    const Machine_Socket *listener = find_listening(machine);

    if (listener == nullptr) {
        return 0;
    }

    Machine_Socket *s = add_socket(machine, listener->domain, TOX_SOCK_STREAM);

    if (s == nullptr) {
        return 0;
    }

    s->pending = true;
    s->open = true;
    return (uint32_t)s->id;
}

bool tox_machine_read(Tox_Machine *machine, uint32_t stream, const uint8_t bytes[], uint32_t bytes_length)
{
    Machine_Socket *s = find_stream(machine, stream);
    return s != nullptr && put(machine, s, bytes, bytes_length);
}

void tox_machine_closed(Tox_Machine *machine, uint32_t stream)
{
    Machine_Socket *s = find_stream(machine, stream);

    if (s == nullptr) {
        return;
    }

    s->open = false;

    if (s->pending) {
        free_socket(machine, s);
    }
}

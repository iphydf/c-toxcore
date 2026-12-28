/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013 Tox project.
 */

#include "network.h"

#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "attributes.h"
#include "bin_pack.h"
#include "ccompat.h"
#include "logger.h"
#include "mem.h"
#include "net.h"
#include "net_log.h"
#include "net_profile.h"
#include "os_memory.h"
#include "os_network.h"
#include "util.h"

static_assert(sizeof(IP4) == SIZE_IP4, "IP4 size must be 4");
static_assert(sizeof(IP6) == SIZE_IP6, "IP6 size must be 16");

IP4 get_ip4_broadcast(void)
{
    return net_get_ip4_broadcast();
}

IP6 get_ip6_broadcast(void)
{
    return net_get_ip6_broadcast();
}

IP4 get_ip4_loopback(void)
{
    return net_get_ip4_loopback();
}

IP6 get_ip6_loopback(void)
{
    return net_get_ip6_loopback();
}

bool sock_valid(Socket sock)
{
    const Socket invalid_socket = net_invalid_socket();
    return sock.value != invalid_socket.value;
}

int net_send(const Network *ns, const Logger *log,
             Socket sock, const uint8_t *TOX_COUNTED_BY(len) buf, size_t len, const IP_Port *ip_port)
{
    const int res = ns_send(ns, sock, buf, len);
    const uint16_t log_len = len > UINT16_MAX ? UINT16_MAX : (uint16_t)len;
    net_log_data(log, "T=>", buf, log_len, ip_port, res);
    return res;
}

int net_recv(const Network *ns, const Logger *log,
             Socket sock, uint8_t *TOX_COUNTED_BY(len) buf, size_t len, const IP_Port *ip_port)
{
    const int res = ns_recv(ns, sock, buf, len);

    if (res > 0 && (size_t)res <= len) {
        const uint16_t log_len = (size_t)res > UINT16_MAX ? UINT16_MAX : (uint16_t)res;
        net_log_data(log, "=>T", buf, log_len, ip_port, res);
    }

    return res;
}

int net_listen(const Network *ns, Socket sock, int backlog)
{
    return ns_listen(ns, sock, backlog);
}

Socket net_accept(const Network *ns, Socket sock)
{
    return ns_accept(ns, sock);
}

void kill_sock(const Network *ns, Socket sock)
{
    ns_close(ns, sock);
}

bool set_socket_nonblock(const Network *ns, Socket sock)
{
    return net_set_socket_nonblock(ns, sock);
}

bool set_socket_nosigpipe(const Network *ns, Socket sock)
{
    return net_set_socket_nosigpipe(ns, sock);
}

bool set_socket_reuseaddr(const Network *ns, Socket sock)
{
    return net_set_socket_reuseaddr(ns, sock);
}

bool set_socket_dualstack(const Network *ns, Socket sock)
{
    return net_set_socket_dualstack(ns, sock);
}

struct Networking_Core {
    const Network *TOX_STATIC _Nonnull ns;
    Ev_Watch_Id watch;
    IP ip;
    uint16_t port;
    Socket sock;
    Net_Profile *TOX_OWNED _Nullable udp_net_profile;
};

Destination destination_udp(const IP_Port *ip_port)
{
    Destination dest = {DESTINATION_TYPE_UDP, {.udp = *ip_port}};
    return dest;
}

IP_Type net_ip_type(const Networking_Core *net)
{
    return net->ip.type;
}

uint16_t net_port(const Networking_Core *net)
{
    return net->port;
}

static int ip_type_to_af(IP_Type type)
{
    switch (type) {
        case IP_TYPE_UNSPEC:
            return TOX_AF_UNSPEC;
        case IP_TYPE_V4:
            return TOX_AF_INET;
        case IP_TYPE_V6:
            return TOX_AF_INET6;
    }

    return TOX_AF_UNSPEC;
}

bool net_socket_family_compatible(const Networking_Core *net, const Logger *log, const IP_Port *ip_port, bool log_warning)
{
    if (net->ip.type != IP_TYPE_V4 || ip_port->ip.type == IP_TYPE_V4) {
        return true;
    }
    char ip_str[IP_NTOA_LEN] = {0};
    net_ip_ntoa(&ip_port->ip, ip_str, nullptr);
    if (log_warning) {
        LOGGER_WARNING(log, "attempted to send message with IP type %u (probably IPv6) on IPv4 socket (%s)",
                       (unsigned int)ip_port->ip.type, ip_str);
    } else {
        LOGGER_TRACE(log, "attempted to send message with IP type %u (probably IPv6) on IPv4 socket (%s)",
                     (unsigned int)ip_port->ip.type, ip_str);
    }
    return false;
}

int net_send_packet(Networking_Core *net, const Logger *log, const IP_Port *ip_port, Net_Packet packet)
{
    IP_Port ipp_copy = *ip_port;

    if (ipp_copy.ip.type == IP_TYPE_UNSPEC) {
        LOGGER_WARNING(log, "Failed to send packet because the target address family is unspecified (length %u).",
                       packet.length);
        return -1;
    }

    if (net->ip.type == IP_TYPE_UNSPEC) {
        const uint8_t packet_id = packet.length > 0 ? packet.data[0] : 0;
        char ip_str[IP_NTOA_LEN] = {0};
        net_ip_ntoa(&ip_port->ip, ip_str, nullptr);
        LOGGER_WARNING(log, "Failed to send packet of type 0x%02x and length %u to %s:%u: UDP is disabled.",
                       packet_id, packet.length, ip_str, net_ntohs(ip_port->port));
        return -1;
    }

    if (!net_socket_family_compatible(net, log, ip_port, true)) {
        return -1;
    }

    if (ipp_copy.ip.type == IP_TYPE_V4 && net->ip.type == IP_TYPE_V6) {
        const uint32_t v4_u32 = ipp_copy.ip.value.v4.uint32;
        IP6 ip6 = {{0}};
        ip6_set_u32(&ip6, 0, 0);
        ip6_set_u32(&ip6, 1, 0);
        ip6_set_u32(&ip6, 2, net_htonl(0xFFFFU));
        ip6_set_u32(&ip6, 3, v4_u32);

        ipp_copy.ip.type = IP_TYPE_V6;
        ipp_copy.ip.value.v6 = ip6;
    }

    const long res = ns_sendto(net->ns, net->sock, packet.data, packet.length, &ipp_copy);
    net_log_data(log, "O=>", packet.data, packet.length, ip_port, res);

    assert(res <= INT_MAX);

    if (res > 0 && res == packet.length && packet.length > 0) {
        netprof_record_packet(net->udp_net_profile, packet.data[0], packet.length, PACKET_DIRECTION_SEND);
    }

    return (int)res;
}

int sendpacket(Networking_Core *net, const Logger *log, const IP_Port *ip_port,
               const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length)
{
    const Net_Packet packet = {data, length};
    return net_send_packet(net, log, ip_port, packet);
}

static Socket open_udp_socket(const Network *_Nonnull ns, const Logger *_Nonnull log, IP_Type type)
{
    const Socket sock = net_socket(ns, type, TOX_SOCK_DGRAM, TOX_PROTO_UDP);

    if (!sock_valid(sock)) {
        const int neterror = net_error();
        char error_str[NET_STRERROR_SIZE] = {0};
        net_strerror(neterror, error_str);
        LOGGER_ERROR(log, "failed to get a socket?! %d, %s", neterror, error_str);
        return sock;
    }

    if (!net_set_socket_buffer_size(ns, sock, 1024 * 1024 * 2)) {
        LOGGER_WARNING(log, "failed to set socket buffer size");
    }

    if (!net_set_socket_broadcast(ns, sock)) {
        LOGGER_ERROR(log, "failed to set socket broadcast");
    }

    if (!net_set_socket_fragmentation(ns, sock)) {
        LOGGER_WARNING(log, "failed to allow fragmentation");
    }

    if (!set_socket_nosigpipe(ns, sock)) {
        kill_sock(ns, sock);
        return net_invalid_socket();
    }

    if (!set_socket_nonblock(ns, sock)) {
        kill_sock(ns, sock);
        return net_invalid_socket();
    }

    if (type == IP_TYPE_V6) {
        const bool is_dualstack = set_socket_dualstack(ns, sock);

        if (is_dualstack) {
            LOGGER_TRACE(log, "Dual-stack socket: enabled");
        } else {
            LOGGER_ERROR(log, "Dual-stack socket failed to enable, won't be able to receive from/send to IPv4 addresses");
        }

        if (!net_join_multicast(ns, sock, type)) {
            const int neterror = net_error();
            char error_str[NET_STRERROR_SIZE] = {0};
            net_strerror(neterror, error_str);
            LOGGER_INFO(log, "Failed to activate local multicast membership in FF02::1. (%d, %s)", neterror, error_str);
        } else {
            const int neterror = net_error();
            char error_str[NET_STRERROR_SIZE] = {0};
            net_strerror(neterror, error_str);
            LOGGER_TRACE(log, "Local multicast group joined successfully. (%d, %s)", neterror, error_str);
        }
    }

    return sock;
}

static void replace_socket(Networking_Core *_Nonnull net, const Logger *_Nonnull log, Ev *_Nonnull ev)
{
    const Socket sock = open_udp_socket(net->ns, log, net->ip.type);

    if (!sock_valid(sock)) {
        return;
    }

    const Ev_Watch_Id watch = ev_add(ev, log, sock, EV_READ, EV_TAG_UDP, 0, 0);

    if (watch == EV_WATCH_INVALID) {
        LOGGER_ERROR(log, "failed to watch the UDP socket");
        kill_sock(net->ns, sock);
        return;
    }

    ev_del(ev, log, net->watch);
    kill_sock(net->ns, net->sock);
    net->watch = watch;
    net->sock = sock;

    IP_Port addr = {0};
    addr.ip = net->ip;
    addr.port = net->port;

    if (ns_bind(net->ns, sock, &addr) != 0) {
        LOGGER_WARNING(log, "port %u isn't free any more", net_ntohs(net->port));
    }

    LOGGER_INFO(log, "the system took our UDP socket away, so we opened a new one");
}

int networking_recv_packet(Networking_Core *net, const Logger *log, Ev *ev,
                           IP_Port *source, uint8_t *TOX_COUNTED_BY(max_len) buf, uint16_t max_len)
{
    ipport_reset(source);

    if (net->ip.type == IP_TYPE_UNSPEC) {
        return -1;
    }

    const int fail_or_len = ns_recvfrom(net->ns, net->sock, buf, max_len, source);

    if (fail_or_len < 0) {
        const int error = net_error();

        if (net_is_socket_lost(error)) {
            replace_socket(net, log, ev);
        } else if (!net_should_ignore_recv_error(error)) {
            char error_str[NET_STRERROR_SIZE] = {0};
            net_strerror(error, error_str);
            LOGGER_ERROR(log, "unexpected error reading from socket: %d, %s", error, error_str);
        }

        return -1;
    }

    if (source->ip.type == IP_TYPE_V6) {
        const IP6 v6 = source->ip.value.v6;
        if (ipv6_ipv4_in_v6(&v6)) {
            const uint32_t ip4 = ip6_get_u32(&v6, 3);
            const IP4 v4 = {ip4};
            source->ip.type = IP_TYPE_V4;
            source->ip.value.v4 = v4;
        }
    }

    net_log_data(log, "=>O", buf, max_len, source, fail_or_len);

    if (fail_or_len >= 1 && (uint32_t)fail_or_len <= max_len) {
        netprof_record_packet(net->udp_net_profile, buf[0], (size_t)fail_or_len, PACKET_DIRECTION_RECV);
    }

    return fail_or_len;
}

Networking_Core *TOX_OWNED _Nullable new_networking_ex(
    const Logger *log, const Memory *mem, const Network *TOX_STATIC ns, Ev *ev, const IP *ip,
    uint16_t port_from, uint16_t port_to, unsigned int *error)
{
    if (port_from == 0 && port_to == 0) {
        port_from = TOX_PORTRANGE_FROM;
        port_to = TOX_PORTRANGE_TO;
    } else if (port_from == 0 && port_to != 0) {
        port_from = port_to;
    } else if (port_from != 0 && port_to == 0) {
        port_to = port_from;
    } else if (port_from > port_to) {
        const uint16_t temp_port = port_from;
        port_from = port_to;
        port_to = temp_port;
    }

    if (error != nullptr) {
        *error = 2;
    }

    char ip_str[IP_NTOA_LEN] = {0};
    net_ip_ntoa(ip, ip_str, nullptr);
    LOGGER_DEBUG(log, "Creating networking core for address %s.", ip_str);

    if (ip->type != IP_TYPE_V4 && ip->type != IP_TYPE_V6) {
        LOGGER_ERROR(log, "invalid IP type: %u", (unsigned int)ip->type);
        return nullptr;
    }

    Networking_Core *temp = (Networking_Core *)calloc(1, sizeof(Networking_Core));
    if (temp == nullptr) {
        return nullptr;
    }

    Net_Profile *np = netprof_new(log, mem);
    if (np == nullptr) {
        free(temp);
        return nullptr;
    }

    temp->udp_net_profile = np;
    temp->ns = ns;
    temp->ip = *ip;
    temp->port = 0;
    temp->watch = EV_WATCH_INVALID;

    temp->sock = open_udp_socket(ns, log, ip->type);
    if (!sock_valid(temp->sock)) {
        netprof_kill(mem, TOX_TAKE(temp->udp_net_profile));
        free(temp);

        if (error != nullptr) {
            *error = 1;
        }

        return nullptr;
    }

    IP_Port addr = {0};
    ip_copy(&addr.ip, ip);
    uint16_t port_to_try = port_from;
    addr.port = net_htons(port_to_try);

    for (uint32_t tries = port_from; tries <= port_to; ++tries) {
        const int res = ns_bind(ns, temp->sock, &addr);

        if (res == 0) {
            temp->port = addr.port;

            net_ip_ntoa(ip, ip_str, nullptr);
            LOGGER_DEBUG(log, "Bound successfully to %s:%u", ip_str,
                         net_ntohs(temp->port));

            if (tries > 0) {
                net_clear_error();
            }

            temp->watch = ev_add(ev, log, temp->sock, EV_READ, EV_TAG_UDP, 0, 0);

            if (temp->watch == EV_WATCH_INVALID) {
                LOGGER_ERROR(log, "failed to watch the UDP socket");
                kill_networking(temp, log, ev);
                return nullptr;
            }

            if (error != nullptr) {
                *error = 0;
            }

            return temp;
        }

        ++port_to_try;

        if (port_to_try > port_to) {
            port_to_try = port_from;
        }

        addr.port = net_htons(port_to_try);
    }

    const int neterror = net_error();
    char error_str[NET_STRERROR_SIZE] = {0};
    net_strerror(neterror, error_str);
    net_ip_ntoa(ip, ip_str, nullptr);
    LOGGER_ERROR(log, "failed to bind socket: %d, %s IP: %s port_from: %u port_to: %u",
                 neterror, error_str, ip_str, port_from, port_to);
    kill_networking(temp, log, ev);

    if (error != nullptr) {
        *error = 1;
    }

    return nullptr;
}

Networking_Core *TOX_OWNED _Nullable new_networking_no_udp(const Logger *log, const Memory *mem, const Network *TOX_STATIC ns)
{
    (void)mem;
    LOGGER_DEBUG(log, "Creating networking core with UDP disabled.");
    Networking_Core *net = (Networking_Core *)calloc(1, sizeof(Networking_Core));

    if (net == nullptr) {
        return nullptr;
    }

    net->ns = ns;
    net->ip.type = IP_TYPE_UNSPEC;
    net->port = 0;
    net->sock = net_invalid_socket();
    net->watch = EV_WATCH_INVALID;
    net->udp_net_profile = nullptr;

    return net;
}

void kill_networking(Networking_Core *TOX_OWNED _Nullable net, const Logger *log, Ev *ev)
{
    if (net == nullptr) {
        return;
    }

    if (net->ip.type != IP_TYPE_UNSPEC) {
        if (ev != nullptr && net->watch != EV_WATCH_INVALID) {
            ev_del(ev, log, net->watch);
        }
        kill_sock(net->ns, net->sock);
    }

    netprof_kill(os_memory(), TOX_TAKE(net->udp_net_profile));
    free(net);
}

bool ip_equal(const IP *a, const IP *b)
{
    if (a == nullptr || b == nullptr) {
        return false;
    }

    if (a->type == IP_TYPE_V4 && b->type == IP_TYPE_V4) {
        return a->value.v4.uint32 == b->value.v4.uint32;
    }

    if (a->type == IP_TYPE_V6 && b->type == IP_TYPE_V6) {
        const IP6 av6 = a->value.v6;
        const IP6 bv6 = b->value.v6;
        return ip6_get_u64(&av6, 0) == ip6_get_u64(&bv6, 0) &&
               ip6_get_u64(&av6, 1) == ip6_get_u64(&bv6, 1);
    }

    if (a->type == IP_TYPE_V4 && b->type == IP_TYPE_V6) {
        const uint32_t av4 = a->value.v4.uint32;
        const IP6 bv6 = b->value.v6;
        if (ipv6_ipv4_in_v6(&bv6)) {
            return av4 == ip6_get_u32(&bv6, 3);
        }
    } else if (a->type == IP_TYPE_V6 && b->type == IP_TYPE_V4) {
        const IP6 av6 = a->value.v6;
        const uint32_t bv4 = b->value.v4.uint32;
        if (ipv6_ipv4_in_v6(&av6)) {
            return ip6_get_u32(&av6, 3) == bv4;
        }
    }

    return false;
}

bool ipport_equal(const IP_Port *a, const IP_Port *b)
{
    if (a == nullptr || b == nullptr) {
        return false;
    }

    if (a->port == 0 || (a->port != b->port)) {
        return false;
    }

    return ip_equal(&a->ip, &b->ip);
}

static int ip4_cmp(const IP4 *_Nonnull a, const IP4 *_Nonnull b)
{
    return cmp_uint(a->uint32, b->uint32);
}

static int ip6_cmp(const IP6 *_Nonnull a, const IP6 *_Nonnull b)
{
    const int res = cmp_uint(ip6_get_u64(a, 0), ip6_get_u64(b, 0));
    if (res != 0) {
        return res;
    }
    return cmp_uint(ip6_get_u64(a, 1), ip6_get_u64(b, 1));
}

static int ip_cmp(const IP *_Nonnull a, const IP *_Nonnull b)
{
    const int res = cmp_uint(a->type, b->type);
    if (res != 0) {
        return res;
    }
    if (a->type == IP_TYPE_V4 && b->type == IP_TYPE_V4) {
        return ip4_cmp(&a->value.v4, &b->value.v4);
    }
    if (a->type == IP_TYPE_V6 && b->type == IP_TYPE_V6) {
        return ip6_cmp(&a->value.v6, &b->value.v6);
    }
    return 0;
}

int ipport_cmp_handler(const uint8_t *TOX_COUNTED_BY(size) a, const uint8_t *TOX_COUNTED_BY(size) b, size_t size)
{
    if (size != sizeof(IP_Port)) {
        logger_abort();
    }

    IP_Port ipp_a = {0};
    IP_Port ipp_b = {0};
    memcpy(&ipp_a, a, sizeof(IP_Port));
    memcpy(&ipp_b, b, sizeof(IP_Port));

    const int ip_res = ip_cmp(&ipp_a.ip, &ipp_b.ip);
    if (ip_res != 0) {
        return ip_res;
    }

    return cmp_uint(ipp_a.port, ipp_b.port);
}

void ip_reset(IP *ip)
{
    if (ip == nullptr) {
        return;
    }

    IP empty = {0};
    *ip = empty;
}

void ipport_reset(IP_Port *ipport)
{
    if (ipport == nullptr) {
        return;
    }

    IP_Port empty = {0};
    *ipport = empty;
}

void ip_init(IP *ip, bool ipv6enabled)
{
    if (ip == nullptr) {
        return;
    }

    if (ipv6enabled) {
        IP v6 = {IP_TYPE_V6, {.v6 = {{0}}}};
        *ip = v6;
    } else {
        IP v4 = {IP_TYPE_V4, {.v4 = {0}}};
        *ip = v4;
    }
}

bool ip_isset(const IP *ip)
{
    if (ip == nullptr) {
        return false;
    }

    return ip->type != IP_TYPE_UNSPEC;
}

bool ipport_isset(const IP_Port *ipport)
{
    if (ipport == nullptr) {
        return false;
    }

    if (ipport->port == 0) {
        return false;
    }

    return ip_isset(&ipport->ip);
}

void ip_copy(IP *target, const IP *source)
{
    if (source == nullptr || target == nullptr) {
        return;
    }

    *target = *source;
}

void ipport_copy(IP_Port *target, const IP_Port *source)
{
    if (source == nullptr || target == nullptr) {
        return;
    }

    *target = *source;
}

static bool bin_pack_ip(Bin_Pack *_Nonnull bp, const IP *_Nonnull ip)
{
    if (ip->type == IP_TYPE_V4) {
        uint8_t bytes[SIZE_IP4] = {0};
        ip4_to_bytes(ip->value.v4, bytes);
        return bin_pack_bin_b(bp, bytes, SIZE_IP4);
    }

    if (ip->type == IP_TYPE_V6) {
        return bin_pack_bin_b(bp, ip->value.v6.uint8, SIZE_IP6);
    }

    return false;
}

bool bin_pack_node_address(Bin_Pack *bp, const Logger *logger, Transport transport, const IP_Port *ip_port)
{
    const bool tcp = transport == TRANSPORT_TCP;
    uint8_t family = 0;

    if (ip_port->ip.type == IP_TYPE_V4) {
        family = tcp ? TOX_TCP_INET : TOX_AF_INET;
    } else if (ip_port->ip.type == IP_TYPE_V6) {
        family = tcp ? TOX_TCP_INET6 : TOX_AF_INET6;
    } else {
        char ip_str[IP_NTOA_LEN] = {0};
        net_ip_ntoa(&ip_port->ip, ip_str, nullptr);
        LOGGER_DEBUG(logger, "cannot pack invalid IP: %s", ip_str);
        return false;
    }

    return bin_pack_u08_b(bp, family)
           && bin_pack_ip(bp, &ip_port->ip)
           && bin_pack_u16_b(bp, net_ntohs(ip_port->port));
}

bool bin_pack_ip_port(Bin_Pack *bp, const Logger *logger, const IP_Port *ip_port)
{
    return bin_pack_node_address(bp, logger, TRANSPORT_UDP, ip_port);
}

int pack_ip_port(const Logger *logger, uint8_t *TOX_COUNTED_BY(length) data, uint16_t length, const IP_Port *ip_port)
{
    Bin_Pack sz = bin_pack_new_buf(nullptr, 0);
    if (!bin_pack_ip_port(&sz, logger, ip_port)) {
        return -1;
    }
    const uint32_t size = bin_pack_pos(&sz);

    if (size > length) {
        LOGGER_ERROR(logger, "not enough space for packed IP: %u but need %u", length, size);
        return -1;
    }

    Bin_Pack bp = bin_pack_new_buf(data, length);
    if (!bin_pack_ip_port(&bp, logger, ip_port)) {
        return -1;
    }

    assert(size < INT_MAX);
    return (int)size;
}

int unpack_node_address(Transport *transport, IP_Port *ip_port, const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length, bool tcp_enabled)
{
    if (length == 0) {
        return -1;
    }

    IP_Type type = IP_TYPE_UNSPEC;
    Transport node_transport = TRANSPORT_UDP;

    if (data[0] == TOX_AF_INET) {
        type = IP_TYPE_V4;
        node_transport = TRANSPORT_UDP;
    } else if (data[0] == TOX_TCP_INET) {
        if (!tcp_enabled) {
            return -1;
        }
        type = IP_TYPE_V4;
        node_transport = TRANSPORT_TCP;
    } else if (data[0] == TOX_AF_INET6) {
        type = IP_TYPE_V6;
        node_transport = TRANSPORT_UDP;
    } else if (data[0] == TOX_TCP_INET6) {
        if (!tcp_enabled) {
            return -1;
        }
        type = IP_TYPE_V6;
        node_transport = TRANSPORT_TCP;
    } else {
        return -1;
    }

    ipport_reset(ip_port);

    if (type == IP_TYPE_V4) {
        const uint32_t size = 1U + SIZE_IP4 + sizeof(uint16_t);
        if (size > length) {
            return -1;
        }

        const IP4 v4 = ip4_from_bytes(data + 1);
        ip_port->ip.type = IP_TYPE_V4;
        ip_port->ip.value.v4 = v4;
        memcpy(&ip_port->port, data + 1 + SIZE_IP4, sizeof(uint16_t));
        *transport = node_transport;
        return (int)size;
    } else {
        const uint32_t size = 1U + SIZE_IP6 + sizeof(uint16_t);
        if (size > length) {
            return -1;
        }

        IP6 v6 = {{0}};
        memcpy(v6.uint8, data + 1, SIZE_IP6);
        ip_port->ip.type = IP_TYPE_V6;
        ip_port->ip.value.v6 = v6;
        memcpy(&ip_port->port, data + 1 + SIZE_IP6, sizeof(uint16_t));
        *transport = node_transport;
        return (int)size;
    }
}

int unpack_ip_port(IP_Port *ip_port, const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length)
{
    Transport transport = TRANSPORT_UDP;
    return unpack_node_address(&transport, ip_port, data, length, false);
}

static uint16_t bounded_cstr_len(const char *_Nonnull TOX_COUNTED_BY(cap) buf, size_t cap)
{
    size_t i = 0;
    while (i < cap && buf[i] != '\0') {
        ++i;
    }
    return (uint16_t)i;
}

uint16_t net_ip_ntoa(const IP *ip, char buf[IP_NTOA_LEN], bool *ip_is_valid)
{
    if (ip_is_valid != nullptr) {
        *ip_is_valid = false;
    }

    if (ip == nullptr) {
        snprintf(buf, IP_NTOA_LEN, "(IP invalid: NULL)");
        buf[IP_NTOA_LEN - 1] = '\0';
        return bounded_cstr_len(buf, IP_NTOA_LEN);
    }

    if (!ip_parse_addr(ip, buf, IP_NTOA_LEN)) {
        snprintf(buf, IP_NTOA_LEN, "(IP invalid, type %u)", (unsigned int)ip->type);
        buf[IP_NTOA_LEN - 1] = '\0';
        return bounded_cstr_len(buf, IP_NTOA_LEN);
    }

    buf[IP_NTOA_LEN - 1] = '\0';
    if (ip_is_valid != nullptr) {
        *ip_is_valid = true;
    }
    return bounded_cstr_len(buf, IP_NTOA_LEN);
}

bool ip_parse_addr(const IP *ip, char *TOX_COUNTED_BY_OR_NULL(length) address, size_t length)
{
    if (address == nullptr || ip == nullptr) {
        return false;
    }

    if (ip->type == IP_TYPE_V4) {
        return net_inet_ntop4(&ip->value.v4, address, length) != nullptr;
    }

    if (ip->type == IP_TYPE_V6) {
        return net_inet_ntop6(&ip->value.v6, address, length) != nullptr;
    }

    return false;
}

bool addr_parse_ip(const char *address, IP *to)
{
    if (address == nullptr || to == nullptr) {
        return false;
    }

    IP4 ip4 = {0};

    if (net_inet_pton4(address, &ip4) == 1) {
        to->type = IP_TYPE_V4;
        to->value.v4 = ip4;
        return true;
    }

    IP6 ip6 = {{0}};

    if (net_inet_pton6(address, &ip6) == 1) {
        to->type = IP_TYPE_V6;
        to->value.v6 = ip6;
        return true;
    }

    return false;
}

#define TOX_ADDR_RESOLVE_INET  1
#define TOX_ADDR_RESOLVE_INET6 2

static bool addr_resolve(const Network *_Nonnull ns, const Memory *_Nonnull mem, const char *_Nonnull address, IP *_Nonnull to, IP *_Nullable extra)
{
    (void)mem;
#ifdef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
    if ((true)) {
        return false;
    }
#endif /* FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION */

    const IP_Type type = to->type;

    IP_Port addrs[NET_MAX_ADDRINFO_RESULTS] = {0};
    const int rc = ns_getaddrinfo(ns, address, ip_type_to_af(type), 0, addrs, NET_MAX_ADDRINFO_RESULTS);

    if (rc <= 0) {
        return false;
    }

    IP ip4 = {0};
    ip_init(&ip4, false);
    IP ip6 = {0};
    ip_init(&ip6, true);

    int result = 0;
    bool done = false;

    const uint32_t count = (uint32_t)rc < NET_MAX_ADDRINFO_RESULTS ? (uint32_t)rc : NET_MAX_ADDRINFO_RESULTS;
    for (uint32_t i = 0; i < count && !done; ++i) {
        if (addrs[i].ip.type == IP_TYPE_V4) {
            if (type == IP_TYPE_V4) {
                ip_copy(to, &addrs[i].ip);
                result = TOX_ADDR_RESOLVE_INET;
                done = true;
            } else if ((result & TOX_ADDR_RESOLVE_INET) == 0) {
                ip_copy(&ip4, &addrs[i].ip);
                result |= TOX_ADDR_RESOLVE_INET;
            }
        } else if (addrs[i].ip.type == IP_TYPE_V6) {
            if (type == IP_TYPE_V6) {
                ip_copy(to, &addrs[i].ip);
                result = TOX_ADDR_RESOLVE_INET6;
                done = true;
            } else if ((result & TOX_ADDR_RESOLVE_INET6) == 0) {
                ip_copy(&ip6, &addrs[i].ip);
                result |= TOX_ADDR_RESOLVE_INET6;
            }
        }
    }

    if (type == IP_TYPE_UNSPEC) {
        if ((result & TOX_ADDR_RESOLVE_INET6) != 0) {
            ip_copy(to, &ip6);

            if ((result & TOX_ADDR_RESOLVE_INET) != 0 && extra != nullptr) {
                ip_copy(extra, &ip4);
            }
        } else if ((result & TOX_ADDR_RESOLVE_INET) != 0) {
            ip_copy(to, &ip4);
        } else {
            result = 0;
        }
    }

    return result != 0;
}

bool addr_resolve_or_parse_ip(const Network *ns, const Memory *mem, const char *address, IP *to, IP *extra, bool dns_enabled)
{
    if (dns_enabled && addr_resolve(ns, mem, address, to, extra)) {
        return true;
    }

    return addr_parse_ip(address, to);
}

const char *TOX_STATIC net_err_connect_to_string(Net_Err_Connect err)
{
    switch (err) {
        case NET_ERR_CONNECT_OK:
            return "NET_ERR_CONNECT_OK";
        case NET_ERR_CONNECT_INVALID_FAMILY:
            return "NET_ERR_CONNECT_INVALID_FAMILY";
        case NET_ERR_CONNECT_FAILED:
            return "NET_ERR_CONNECT_FAILED";
    }

    return "<invalid Net_Err_Connect>";
}

bool net_connect(const Network *ns, const Memory *mem, const Logger *log, Socket sock, const IP_Port *ip_port, Net_Err_Connect *err)
{
    (void)mem;
    char ip_str[IP_NTOA_LEN] = {0};
    net_ip_ntoa(&ip_port->ip, ip_str, nullptr);
    const int sock_fd = net_socket_to_native(sock);
    const uint16_t port = net_ntohs(ip_port->port);

    if (!(ip_port->ip.type == IP_TYPE_V4 || ip_port->ip.type == IP_TYPE_V6)) {
        LOGGER_ERROR(log, "cannot connect to %s:%d which is neither IPv4 nor IPv6",
                     ip_str, port);
        *err = NET_ERR_CONNECT_INVALID_FAMILY;
        return false;
    }

    LOGGER_DEBUG(log, "connecting socket %d to %s:%d",
                 sock_fd, ip_str, port);
    net_clear_error();

    if (ns_connect(ns, sock, ip_port) == -1) {
        const int error = net_error();

        if (!net_should_ignore_connect_error(error)) {
            char error_str[NET_STRERROR_SIZE] = {0};
            net_strerror(error, error_str);
            LOGGER_WARNING(log, "failed to connect to %s:%d: %d (%s)",
                           ip_str, port, error, error_str);
            *err = NET_ERR_CONNECT_FAILED;
            return false;
        }
    }

    *err = NET_ERR_CONNECT_OK;
    return true;
}

int32_t net_getipport(const Network *ns, const Memory *mem, const char *node,
                      IP_Port *TOX_COUNTED_BY(max_addrs) res, uint32_t max_addrs, int tox_type, bool dns_enabled)
{
    (void)mem;
    assert(node != nullptr);

    if (max_addrs == 0) {
        return -1;
    }

    IP_Port parsed = {0};

    if (addr_parse_ip(node, &parsed.ip)) {
        res[0] = parsed;
        return 1;
    }

    if (!dns_enabled) {
        return -1;
    }

#ifdef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
    if ((true)) {
        IP4 v4 = {net_htonl(0x7F000003U)};
        res[0].ip.type = IP_TYPE_V4;
        res[0].ip.value.v4 = v4;
        res[0].port = 0;
        return 1;
    }
#endif /* FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION */

    const int type = tox_type == -1 ? 0 : tox_type;
    const int rc = ns_getaddrinfo(ns, node, TOX_AF_UNSPEC, type, res, max_addrs);

    if (rc <= 0) {
        return -1;
    }

    return rc;
}

bool bind_to_port(const Network *ns, Socket sock, IP_Type type, uint16_t port)
{
    IP_Port addr = {0};
    ip_init(&addr.ip, type == IP_TYPE_V6);
    addr.port = net_htons(port);
    return ns_bind(ns, sock, &addr) == 0;
}

Socket net_socket(const Network *ns, IP_Type domain, int type, int protocol)
{
    return ns_socket(ns, ip_type_to_af(domain), type, protocol);
}

uint16_t net_socket_data_recv_buffer(const Network *ns, Socket sock)
{
    const int count = ns_recvbuf(ns, sock);
    return (uint16_t)max_s32(0, min_s32(count, UINT16_MAX));
}

bool ipv6_ipv4_in_v6(const IP6 *a)
{
    return ip6_get_u64(a, 0) == 0 && ip6_get_u32(a, 2) == net_htonl(0xffffU);
}

const Net_Profile *net_get_net_profile(const Networking_Core *net)
{
    if (net == nullptr) {
        return nullptr;
    }

    return net->udp_net_profile;
}

/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013 Tox project.
 */

#include "net.h"

int net_socket_to_native(Socket sock)
{
    return (force int)sock.value;
}

Socket net_socket_from_native(int sock)
{
    const Socket res = {(force Socket_Value)sock};
    return res;
}

int ns_close(const Network *ns, Socket sock)
{
    return ns->funcs->close(sock);
}

Socket ns_accept(const Network *ns, Socket sock)
{
    return ns->funcs->accept(sock);
}

int ns_bind(const Network *ns, Socket sock, const IP_Port *addr)
{
    return ns->funcs->bind(sock, addr);
}

int ns_listen(const Network *ns, Socket sock, int backlog)
{
    return ns->funcs->listen(sock, backlog);
}

int ns_connect(const Network *ns, Socket sock, const IP_Port *addr)
{
    return ns->funcs->connect(sock, addr);
}

int ns_recvbuf(const Network *ns, Socket sock)
{
    return ns->funcs->recvbuf(sock);
}

int ns_recv(const Network *ns, Socket sock, uint8_t *TOX_COUNTED_BY(len) buf, size_t len)
{
    return ns->funcs->recv(sock, buf, len);
}

int ns_recvfrom(const Network *ns, Socket sock, uint8_t *TOX_COUNTED_BY(len) buf, size_t len, IP_Port *addr)
{
    return ns->funcs->recvfrom(sock, buf, len, addr);
}

int ns_send(const Network *ns, Socket sock, const uint8_t *TOX_COUNTED_BY(len) buf, size_t len)
{
    return ns->funcs->send(sock, buf, len);
}

int ns_sendto(const Network *ns, Socket sock, const uint8_t *TOX_COUNTED_BY(len) buf, size_t len, const IP_Port *addr)
{
    return ns->funcs->sendto(sock, buf, len, addr);
}

Socket ns_socket(const Network *ns, int domain, int type, int proto)
{
    return ns->funcs->socket(domain, type, proto);
}

int ns_socket_nonblock(const Network *ns, Socket sock, bool nonblock)
{
    return ns->funcs->socket_nonblock(sock, nonblock);
}

int ns_getsockopt(const Network *ns, Socket sock, int level, int optname, void *TOX_SIZED_BY(optlen) optval, size_t optlen)
{
    return ns->funcs->getsockopt(sock, level, optname, optval, optlen);
}

int ns_setsockopt(const Network *ns, Socket sock, int level, int optname, const void *TOX_SIZED_BY(optlen) optval, size_t optlen)
{
    return ns->funcs->setsockopt(sock, level, optname, optval, optlen);
}

int ns_getaddrinfo(const Network *ns, const char *address, int family, int protocol, IP_Port *TOX_COUNTED_BY(max_addrs) addrs, uint32_t max_addrs)
{
    return ns->funcs->getaddrinfo(address, family, protocol, addrs, max_addrs);
}

int ns_broadcast_addresses(const Network *ns, const Memory *mem, IP ips[TOX_COUNTED_BY(ips_count)], uint32_t ips_count)
{
    return ns->funcs->broadcast_addresses(mem, ips, ips_count);
}

size_t net_pack_bool(uint8_t bytes[sizeof(bool)], bool v)
{
    bytes[0] = v ? 1 : 0;
    return 1;
}

size_t net_pack_u16(uint8_t bytes[sizeof(uint16_t)], uint16_t v)
{
    bytes[0] = (v >> 8) & 0xff;
    bytes[1] = v & 0xff;
    return sizeof(v);
}

size_t net_pack_u32(uint8_t bytes[sizeof(uint32_t)], uint32_t v)
{
    uint8_t *p = bytes;
    p += net_pack_u16(p, (v >> 16) & 0xffff);
    p += net_pack_u16(p, v & 0xffff);
    return p - bytes;
}

size_t net_pack_u64(uint8_t bytes[sizeof(uint64_t)], uint64_t v)
{
    uint8_t *p = bytes;
    p += net_pack_u32(p, (v >> 32) & 0xffffffff);
    p += net_pack_u32(p, v & 0xffffffff);
    return p - bytes;
}

size_t net_unpack_bool(const uint8_t bytes[sizeof(bool)], bool *v)
{
    *v = bytes[0] != 0;
    return 1;
}

size_t net_unpack_u16(const uint8_t bytes[sizeof(uint16_t)], uint16_t *v)
{
    const uint8_t hi = bytes[0];
    const uint8_t lo = bytes[1];
    *v = ((uint16_t)hi << 8) | lo;
    return sizeof(*v);
}

size_t net_unpack_u32(const uint8_t bytes[sizeof(uint32_t)], uint32_t *v)
{
    const uint8_t *p = bytes;
    uint16_t hi;
    uint16_t lo;
    p += net_unpack_u16(p, &hi);
    p += net_unpack_u16(p, &lo);
    *v = ((uint32_t)hi << 16) | lo;
    return p - bytes;
}

size_t net_unpack_u64(const uint8_t bytes[sizeof(uint64_t)], uint64_t *v)
{
    const uint8_t *p = bytes;
    uint32_t hi;
    uint32_t lo;
    p += net_unpack_u32(p, &hi);
    p += net_unpack_u32(p, &lo);
    *v = ((uint64_t)hi << 32) | lo;
    return p - bytes;
}

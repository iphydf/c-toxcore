/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013 Tox project.
 */

#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif /* __APPLE__ */

#ifdef __sun
#define __EXTENSIONS__ 1
#endif /* __sun */

#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif /* _XOPEN_SOURCE */

#include "os_network.h"

#if !defined(OS_WIN32) && (defined(_WIN32) || defined(__WIN32__) || defined(WIN32))
#define OS_WIN32
#endif

#if !defined(OS_WIN32)
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/if.h>
#endif

#if defined(__FreeBSD__) || defined(__DragonFly__)
#include <net/if.h>
#endif
#endif /* !OS_WIN32 */

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "attributes.h"
#include "ccompat.h"
#include "mem.h"
#include "net.h"

#if !defined(MSG_NOSIGNAL)
#define MSG_NOSIGNAL 0
#endif

static int make_proto(int proto)
{
    switch (proto) {
        case TOX_PROTO_TCP:
            return IPPROTO_TCP;
        case TOX_PROTO_UDP:
            return IPPROTO_UDP;
        default:
            return proto;
    }
}

static int make_socktype(int type)
{
    switch (type) {
        case TOX_SOCK_STREAM:
            return SOCK_STREAM;
        case TOX_SOCK_DGRAM:
            return SOCK_DGRAM;
        default:
            return type;
    }
}

static int make_family(int family_value)
{
    switch (family_value) {
        case TOX_AF_INET:
            return AF_INET;
        case TOX_AF_INET6:
            return AF_INET6;
        case TOX_AF_UNSPEC:
            return AF_UNSPEC;
        default:
            return family_value;
    }
}

static void get_ip4(IP4 *_Nonnull result, const struct in_addr *_Nonnull addr)
{
    static_assert(sizeof(result->uint32) == sizeof(addr->s_addr),
                  "Tox and operating system don't agree on size of IPv4 addresses");
    result->uint32 = addr->s_addr;
}

static void get_ip6(IP6 *_Nonnull result, const struct in6_addr *_Nonnull addr)
{
    static_assert(sizeof(result->uint8) == sizeof(addr->s6_addr),
                  "Tox and operating system don't agree on size of IPv6 addresses");
    memcpy(result->uint8, addr->s6_addr, sizeof(result->uint8));
}

static void fill_addr4(const IP4 *_Nonnull ip, struct in_addr *_Nonnull addr)
{
    addr->s_addr = ip->uint32;
}

static void fill_addr6(const IP6 *_Nonnull ip, struct in6_addr *_Nonnull addr)
{
    memcpy(addr->s6_addr, ip->uint8, sizeof(ip->uint8));
}

#ifndef OS_WIN32
#define INVALID_SOCKET (-1)
#endif

typedef struct Network_Addr {
    struct sockaddr_storage addr;
    size_t size;
} Network_Addr;

static void ip_port_to_network_addr(const IP_Port *_Nonnull ip_port, Network_Addr *_Nonnull addr)
{
    addr->size = 0;
    if (ip_port->ip.type == IP_TYPE_V4) {
        const IP4 v4 = ip_port->ip.value.v4;
        struct sockaddr_in addr4 = {0};
        addr4.sin_family = AF_INET;
        fill_addr4(&v4, &addr4.sin_addr);
        addr4.sin_port = ip_port->port;
        memcpy(&addr->addr, &addr4, sizeof(addr4));
        addr->size = sizeof(addr4);
    } else if (ip_port->ip.type == IP_TYPE_V6) {
        const IP6 v6 = ip_port->ip.value.v6;
        struct sockaddr_in6 addr6 = {0};
        addr6.sin6_family = AF_INET6;
        fill_addr6(&v6, &addr6.sin6_addr);
        addr6.sin6_port = ip_port->port;
        addr6.sin6_flowinfo = 0;
        addr6.sin6_scope_id = 0;
        memcpy(&addr->addr, &addr6, sizeof(addr6));
        addr->size = sizeof(addr6);
    }
}

static bool network_addr_to_ip_port(const Network_Addr *_Nonnull addr, IP_Port *_Nonnull ip_port)
{
    if (addr->addr.ss_family == AF_INET) {
        struct sockaddr_in addr_in = {0};
        memcpy(&addr_in, &addr->addr, sizeof(addr_in));
        IP4 v4 = {0};
        get_ip4(&v4, &addr_in.sin_addr);
        ip_port->ip.type = IP_TYPE_V4;
        ip_port->ip.value.v4 = v4;
        ip_port->port = addr_in.sin_port;
        return true;
    } else if (addr->addr.ss_family == AF_INET6) {
        struct sockaddr_in6 addr_in6 = {0};
        memcpy(&addr_in6, &addr->addr, sizeof(addr_in6));
        IP6 v6 = {{0}};
        get_ip6(&v6, &addr_in6.sin6_addr);
        ip_port->ip.type = IP_TYPE_V6;
        ip_port->ip.value.v6 = v6;
        ip_port->port = addr_in6.sin6_port;
        return true;
    }
    return false;
}

static bool should_ignore_recv_error(int err)
{
    return err == EWOULDBLOCK;
}

static bool should_ignore_connect_error(int err)
{
    return err == EWOULDBLOCK || err == EINPROGRESS;
}

static bool is_socket_lost(int err)
{
    return err == ENOTCONN;
}

const char *net_inet_ntop4(const IP4 *addr, char *TOX_COUNTED_BY(bufsize) buf, size_t bufsize)
{
    struct in_addr a = {0};
    fill_addr4(addr, &a);
    return inet_ntop(AF_INET, &a, buf, (socklen_t)bufsize);
}

const char *net_inet_ntop6(const IP6 *addr, char *TOX_COUNTED_BY(bufsize) buf, size_t bufsize)
{
    struct in6_addr a = {{{0}}};
    fill_addr6(addr, &a);
    return inet_ntop(AF_INET6, &a, buf, (socklen_t)bufsize);
}

int net_inet_pton4(const char *addr_string, IP4 *addrbuf)
{
    struct in_addr a = {0};
    const int ret = inet_pton(AF_INET, addr_string, &a);
    if (ret == 1) {
        get_ip4(addrbuf, &a);
    }
    return ret;
}

int net_inet_pton6(const char *addr_string, IP6 *addrbuf)
{
    struct in6_addr a = {{{0}}};
    const int ret = inet_pton(AF_INET6, addr_string, &a);
    if (ret == 1) {
        get_ip6(addrbuf, &a);
    }
    return ret;
}

bool net_should_ignore_recv_error(int err)
{
    return should_ignore_recv_error(err);
}

bool net_should_ignore_connect_error(int err)
{
    return should_ignore_connect_error(err);
}

bool net_is_socket_lost(int err)
{
    return is_socket_lost(err);
}

static int sys_close(Socket sock)
{
    return close(net_socket_to_native(sock));
}

static Socket sys_accept(Socket sock)
{
    return net_socket_from_native(accept(net_socket_to_native(sock), nullptr, nullptr));
}

static int sys_bind(Socket sock, const IP_Port *_Nonnull addr)
{
    Network_Addr naddr = {{0}, 0};
    ip_port_to_network_addr(addr, &naddr);
    if (naddr.size == 0) {
        return -1;
    }
    return bind(net_socket_to_native(sock), (const struct sockaddr *)&naddr.addr, (socklen_t)naddr.size);
}

static int sys_listen(Socket sock, int backlog)
{
    return listen(net_socket_to_native(sock), backlog);
}

static int sys_connect(Socket sock, const IP_Port *_Nonnull addr)
{
    Network_Addr naddr = {{0}, 0};
    ip_port_to_network_addr(addr, &naddr);
    if (naddr.size == 0) {
        return -1;
    }
    return connect(net_socket_to_native(sock), (const struct sockaddr *)&naddr.addr, (socklen_t)naddr.size);
}

static int sys_recvbuf(Socket sock)
{
    int count = 0;
    ioctl(net_socket_to_native(sock), FIONREAD, &count);

    if (count == 0) {
        uint8_t byte = 0;
        const ssize_t res = recv(net_socket_to_native(sock), &byte, sizeof(byte), MSG_PEEK);

        if (res == 0 || (res < 0 && !should_ignore_connect_error(net_error()))) {
            return -1;
        }
    }

    return count;
}

static int sys_recv(Socket sock, uint8_t *_Nonnull TOX_COUNTED_BY(len) buf, size_t len)
{
    return (int)recv(net_socket_to_native(sock), buf, len, MSG_NOSIGNAL);
}

static int sys_send(Socket sock, const uint8_t *_Nonnull TOX_COUNTED_BY(len) buf, size_t len)
{
    return (int)send(net_socket_to_native(sock), buf, len, MSG_NOSIGNAL);
}

static int sys_sendto(Socket sock, const uint8_t *_Nonnull TOX_COUNTED_BY(len) buf, size_t len, const IP_Port *_Nonnull addr)
{
    Network_Addr naddr = {{0}, 0};
    ip_port_to_network_addr(addr, &naddr);
    if (naddr.size == 0) {
        return -1;
    }
    return (int)sendto(net_socket_to_native(sock), buf, len, 0, (const struct sockaddr *)&naddr.addr, (socklen_t)naddr.size);
}

static int sys_recvfrom(Socket sock, uint8_t *_Nonnull TOX_COUNTED_BY(len) buf, size_t len, IP_Port *_Nonnull addr)
{
    Network_Addr naddr = {{0}, 0};
    socklen_t addrlen = sizeof(naddr.addr);
    const ssize_t ret = recvfrom(net_socket_to_native(sock), buf, len, 0, (struct sockaddr *)&naddr.addr, &addrlen);
    naddr.size = addrlen;
    if (ret >= 0) {
        if (!network_addr_to_ip_port(&naddr, addr)) {
            return -1;
        }
    }
    return (int)ret;
}

static Socket sys_socket(int domain, int type, int proto)
{
    const int platform_domain = make_family(domain);
    const int platform_type = make_socktype(type);
    const int platform_prot = make_proto(proto);
    return net_socket_from_native(socket(platform_domain, platform_type, platform_prot));
}

static int sys_socket_nonblock(Socket sock, bool nonblock)
{
    const int fd = net_socket_to_native(sock);
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags == -1) {
        return -1;
    }
    if (nonblock) {
        flags |= O_NONBLOCK;
    } else {
        flags &= ~O_NONBLOCK;
    }
    return fcntl(fd, F_SETFL, flags);
}

static int sys_getsockopt(Socket sock, int level, int optname, void *_Nonnull TOX_SIZED_BY(optlen) optval, size_t optlen)
{
    socklen_t len = (socklen_t)optlen;
    return getsockopt(net_socket_to_native(sock), level, optname, optval, &len);
}

static int sys_setsockopt(Socket sock, int level, int optname, const void *_Nonnull TOX_SIZED_BY(optlen) optval, size_t optlen)
{
    return setsockopt(net_socket_to_native(sock), level, optname, optval, (socklen_t)optlen);
}

static int sys_getaddrinfo(const char *_Nonnull address, int family, int sock_type,
                           IP_Port *_Nonnull TOX_COUNTED_BY(max_addrs) addrs, uint32_t max_addrs)
{
    struct addrinfo hints = {0};
    hints.ai_family = make_family(family);
    hints.ai_socktype = make_socktype(sock_type);

    struct addrinfo *TOX_SINGLE _Nullable infos = nullptr;
    const int rc = getaddrinfo(address, nullptr, &hints, &infos);
    if (rc != 0) {
        return 0;
    }

    uint32_t i = 0;
    for (struct addrinfo *walker = infos; walker != nullptr && i < max_addrs; walker = walker->ai_next) {
        if ((walker->ai_family == hints.ai_family || hints.ai_family == AF_UNSPEC)
                && walker->ai_addr != nullptr && walker->ai_addrlen <= sizeof(struct sockaddr_storage)) {
            Network_Addr naddr = {{0}, 0};
            naddr.size = walker->ai_addrlen;
            memcpy(&naddr.addr, walker->ai_addr, walker->ai_addrlen);

            if (network_addr_to_ip_port(&naddr, &addrs[i])) {
                ++i;
            }
        }
    }

    freeaddrinfo(infos);
    return (int)i;
}

#if !defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION) && (defined(__linux__) || defined(__FreeBSD__) || defined(__DragonFly__))

#define MAX_INTERFACES 16

static int sys_broadcast_addresses(const Memory *_Nonnull mem, IP ips[_Nonnull TOX_COUNTED_BY(ips_count)], uint32_t ips_count)
{
    (void)mem;
    const int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) {
        return -1;
    }

    struct ifreq i_faces[MAX_INTERFACES] = {0};
    struct ifconf ifc = {0};
    ifc.ifc_req = i_faces;
    ifc.ifc_len = (int)sizeof(i_faces);

    if (ioctl(sock, SIOCGIFCONF, &ifc) < 0) {
        close(sock);
        return -1;
    }

    const int n = ifc.ifc_len / (int)sizeof(struct ifreq);
    uint32_t count = 0;

    for (int i = 0; i < n && i < MAX_INTERFACES && count < ips_count; ++i) {
        if (ioctl(sock, SIOCGIFBRDADDR, &i_faces[i]) < 0) {
            continue;
        }

        if (i_faces[i].ifr_broadaddr.sa_family != AF_INET) {
            continue;
        }

        struct sockaddr_in broadaddr4 = {0};
        memcpy(&broadaddr4, &i_faces[i].ifr_broadaddr, sizeof(broadaddr4));

        IP4 ip4 = {0};
        get_ip4(&ip4, &broadaddr4.sin_addr);

        if (ip4.uint32 == 0) {
            if (ioctl(sock, SIOCGIFADDR, &i_faces[i]) < 0) {
                continue;
            }

            struct sockaddr_in addr4 = {0};
            memcpy(&addr4, &i_faces[i].ifr_addr, sizeof(addr4));

            IP4 ip4_staging = {0};
            get_ip4(&ip4_staging, &addr4.sin_addr);

            if (ip4_get_u8(ip4_staging, 0) == 127) {
                ip4 = ip4_staging;
            } else {
                continue;
            }
        }

        IP *dst = &ips[count];
        dst->type = IP_TYPE_V4;
        dst->value.v4 = ip4;
        ++count;
    }

    close(sock);
    return (int)count;
}

#else

static int sys_broadcast_addresses(const Memory *_Nonnull mem, IP ips[_Nonnull TOX_COUNTED_BY(ips_count)], uint32_t ips_count)
{
    (void)mem;
    (void)ips;
    (void)ips_count;
    return 0;
}

#endif

static const Network_Funcs os_network_funcs = {
    sys_close,
    sys_accept,
    sys_bind,
    sys_listen,
    sys_connect,
    sys_recvbuf,
    sys_recv,
    sys_recvfrom,
    sys_send,
    sys_sendto,
    sys_socket,
    sys_socket_nonblock,
    sys_getsockopt,
    sys_setsockopt,
    sys_getaddrinfo,
    sys_broadcast_addresses,
};
const Network os_network_obj = {&os_network_funcs};

const Network *TOX_STATIC os_network(void)
{
#ifdef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
    if ((true)) {
        return nullptr;
    }
#endif
    return &os_network_obj;
}

Socket net_invalid_socket(void)
{
    return net_socket_from_native(INVALID_SOCKET);
}

uint32_t net_htonl(uint32_t hostlong)
{
    return htonl(hostlong);
}

uint16_t net_htons(uint16_t hostshort)
{
    return htons(hostshort);
}

uint32_t net_ntohl(uint32_t hostlong)
{
    return ntohl(hostlong);
}

uint16_t net_ntohs(uint16_t hostshort)
{
    return ntohs(hostshort);
}

#if !defined(INADDR_LOOPBACK)
#define INADDR_LOOPBACK 0x7f000001
#endif

IP4 net_get_ip4_broadcast(void)
{
    const IP4 ip4_broadcast = {INADDR_BROADCAST};
    return ip4_broadcast;
}

IP6 net_get_ip6_broadcast(void)
{
    const IP6 ip6_broadcast = {
        {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
    };
    return ip6_broadcast;
}

IP4 net_get_ip4_loopback(void)
{
    IP4 loopback = {htonl(INADDR_LOOPBACK)};
    return loopback;
}

IP6 net_get_ip6_loopback(void)
{
    IP6 loopback = {{0}};
    loopback.uint8[15] = 1;
    return loopback;
}

#ifndef IPV6_ADD_MEMBERSHIP
#ifdef IPV6_JOIN_GROUP
#define IPV6_ADD_MEMBERSHIP IPV6_JOIN_GROUP
#endif
#endif

bool net_join_multicast(const Network *ns, Socket sock, IP_Type type)
{
#ifndef ESP_PLATFORM
    if (type == IP_TYPE_V6) {
        struct ipv6_mreq mreq = {0};
        mreq.ipv6mr_multiaddr.s6_addr[0] = 0xFF;
        mreq.ipv6mr_multiaddr.s6_addr[1] = 0x02;
        mreq.ipv6mr_multiaddr.s6_addr[15] = 0x01;
        mreq.ipv6mr_interface = 0;

        return ns_setsockopt(ns, sock, IPPROTO_IPV6, IPV6_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) == 0;
    }
#endif
    return false;
}

bool net_set_socket_nonblock(const Network *ns, Socket sock)
{
    return ns_socket_nonblock(ns, sock, true) == 0;
}

bool net_set_socket_nosigpipe(const Network *ns, Socket sock)
{
#if defined(__APPLE__)
    int set = 1;
    return ns_setsockopt(ns, sock, SOL_SOCKET, SO_NOSIGPIPE, &set, sizeof(int)) == 0;
#else
    (void)ns;
    (void)sock;
    return true;
#endif
}

bool net_set_socket_reuseaddr(const Network *ns, Socket sock)
{
    int set = 1;
    return ns_setsockopt(ns, sock, SOL_SOCKET, SO_REUSEADDR, &set, sizeof(set)) == 0;
}

bool net_set_socket_dualstack(const Network *ns, Socket sock)
{
    int ipv6only = 0;
    const int res = ns_getsockopt(ns, sock, IPPROTO_IPV6, IPV6_V6ONLY, &ipv6only, sizeof(ipv6only));

    if ((res == 0) && (ipv6only == 0)) {
        return true;
    }

    ipv6only = 0;
    return ns_setsockopt(ns, sock, IPPROTO_IPV6, IPV6_V6ONLY, &ipv6only, sizeof(ipv6only)) == 0;
}

bool net_set_socket_buffer_size(const Network *ns, Socket sock, int size)
{
    bool ok = true;

    if (ns_setsockopt(ns, sock, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size)) != 0) {
        ok = false;
    }

    if (ns_setsockopt(ns, sock, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)) != 0) {
        ok = false;
    }

    return ok;
}

bool net_set_socket_broadcast(const Network *ns, Socket sock)
{
    int broadcast = 1;
    return ns_setsockopt(ns, sock, SOL_SOCKET, SO_BROADCAST, &broadcast, sizeof(broadcast)) == 0;
}

bool net_set_socket_fragmentation(const Network *ns, Socket sock)
{
#if defined(IP_MTU_DISCOVER) && !defined(OS_WIN32)
    const int mtu_discover = IP_PMTUDISC_DONT;
    return ns_setsockopt(ns, sock, IPPROTO_IP, IP_MTU_DISCOVER, &mtu_discover, sizeof(mtu_discover)) == 0;
#else
    (void)ns;
    (void)sock;
    return true;
#endif
}

int net_error(void)
{
    return errno;
}

void net_clear_error(void)
{
    errno = 0;
}

uint16_t net_strerror(int error, char buf[NET_STRERROR_SIZE])
{
    errno = 0;
    const int fmt_error = strerror_r(error, buf, NET_STRERROR_SIZE);
    if (fmt_error != 0) {
        snprintf(buf, NET_STRERROR_SIZE, "error %d (strerror_r failed with error %d, errno %d)",
                 error, fmt_error, errno);
    }
    buf[NET_STRERROR_SIZE - 1] = '\0';
    uint16_t len = 0;
    while (len < NET_STRERROR_SIZE - 1 && buf[len] != '\0') {
        ++len;
    }
    return len;
}

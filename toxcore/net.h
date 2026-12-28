/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013 Tox project.
 */

#ifndef C_TOXCORE_TOXCORE_NET_H
#define C_TOXCORE_TOXCORE_NET_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "attributes.h"
#include "mem.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef bitwise int Socket_Value;
typedef struct Socket {
    Socket_Value value;
} Socket;

#define SIZE_IP4 4
#define SIZE_IP6 16
#define SIZE_IP (1 + SIZE_IP6)
#define SIZE_PORT 2
#define SIZE_IPPORT (SIZE_IP + SIZE_PORT)

typedef struct IP4 {
    uint32_t uint32;
} IP4;

typedef struct IP6 {
    uint8_t uint8[16];
} IP6;

static inline uint8_t ip4_get_u8(IP4 ip, size_t idx)
{
    uint8_t bytes[4] = {0};
    memcpy(bytes, &ip.uint32, sizeof(bytes));
    return idx < 4 ? bytes[idx] : 0;
}

static inline void ip4_set_u8(IP4 *_Nonnull ip, size_t idx, uint8_t val)
{
    if (idx >= 4) {
        return;
    }
    uint8_t bytes[4] = {0};
    memcpy(bytes, &ip->uint32, sizeof(bytes));
    bytes[idx] = val;
    memcpy(&ip->uint32, bytes, sizeof(bytes));
}

static inline IP4 ip4_from_u8(uint8_t a, uint8_t b, uint8_t c, uint8_t d)
{
    uint8_t bytes[4] = {a, b, c, d};
    IP4 ip = {0};
    memcpy(&ip.uint32, bytes, sizeof(bytes));
    return ip;
}

static inline void ip4_to_bytes(IP4 ip, uint8_t out[_Nonnull 4])
{
    memcpy(out, &ip.uint32, 4);
}

static inline IP4 ip4_from_bytes(const uint8_t in[_Nonnull 4])
{
    IP4 ip = {0};
    memcpy(&ip.uint32, in, 4);
    return ip;
}

static inline uint16_t ip4_get_u16(IP4 ip, size_t idx)
{
    uint16_t words[2] = {0};
    memcpy(words, &ip.uint32, sizeof(words));
    return idx < 2 ? words[idx] : 0;
}

static inline uint16_t ip6_get_u16(const IP6 *_Nonnull ip, size_t idx)
{
    if (idx >= 8) {
        return 0;
    }
    uint16_t val = 0;
    memcpy(&val, &ip->uint8[idx * 2], sizeof(val));
    return val;
}

static inline void ip6_set_u16(IP6 *_Nonnull ip, size_t idx, uint16_t val)
{
    if (idx >= 8) {
        return;
    }
    memcpy(&ip->uint8[idx * 2], &val, sizeof(val));
}

static inline uint32_t ip6_get_u32(const IP6 *_Nonnull ip, size_t idx)
{
    if (idx >= 4) {
        return 0;
    }
    uint32_t val = 0;
    memcpy(&val, &ip->uint8[idx * 4], sizeof(val));
    return val;
}

static inline void ip6_set_u32(IP6 *_Nonnull ip, size_t idx, uint32_t val)
{
    if (idx >= 4) {
        return;
    }
    memcpy(&ip->uint8[idx * 4], &val, sizeof(val));
}

static inline uint64_t ip6_get_u64(const IP6 *_Nonnull ip, size_t idx)
{
    if (idx >= 2) {
        return 0;
    }
    uint64_t val = 0;
    memcpy(&val, &ip->uint8[idx * 8], sizeof(val));
    return val;
}

static inline void ip6_set_u64(IP6 *_Nonnull ip, size_t idx, uint64_t val)
{
    if (idx >= 2) {
        return;
    }
    memcpy(&ip->uint8[idx * 8], &val, sizeof(val));
}

typedef enum IP_Type {
    IP_TYPE_UNSPEC,
    IP_TYPE_V4,
    IP_TYPE_V6,
} IP_Type;

typedef struct IP {
    IP_Type type;
    union TOX_TAGGED_BY(type) {
        IP4 v4 TOX_WHEN(IP_TYPE_V4);
        IP6 v6 TOX_WHEN(IP_TYPE_V6);
    } value;
} IP;

typedef struct IP_Port {
    IP ip;
    uint16_t port;
} IP_Port;

/** Redefinitions of variables for safe transfer over wire. */
#define TOX_AF_UNSPEC 0
#define TOX_AF_INET 2
#define TOX_AF_INET6 10
#define TOX_TCP_INET 130
#define TOX_TCP_INET6 138

#define TOX_SOCK_STREAM 1
#define TOX_SOCK_DGRAM 2

#define TOX_PROTO_TCP 1
#define TOX_PROTO_UDP 2

int net_socket_to_native(Socket sock);
Socket net_socket_from_native(int sock);
Socket net_invalid_socket(void);

typedef int net_close_cb(Socket sock);
typedef Socket net_accept_cb(Socket sock);
typedef int net_bind_cb(Socket sock, const IP_Port *_Nonnull addr);
typedef int net_listen_cb(Socket sock, int backlog);
typedef int net_connect_cb(Socket sock, const IP_Port *_Nonnull addr);
typedef int net_recvbuf_cb(Socket sock);
typedef int net_recv_cb(Socket sock, uint8_t *_Nonnull TOX_COUNTED_BY(len) buf, size_t len);
typedef int net_recvfrom_cb(Socket sock, uint8_t *_Nonnull TOX_COUNTED_BY(len) buf, size_t len, IP_Port *_Nonnull addr);
typedef int net_send_cb(Socket sock, const uint8_t *_Nonnull TOX_COUNTED_BY(len) buf, size_t len);
typedef int net_sendto_cb(Socket sock, const uint8_t *_Nonnull TOX_COUNTED_BY(len) buf, size_t len, const IP_Port *_Nonnull addr);
typedef Socket net_socket_cb(int domain, int type, int proto);
typedef int net_socket_nonblock_cb(Socket sock, bool nonblock);
typedef int net_getsockopt_cb(Socket sock, int level, int optname, void *_Nonnull TOX_SIZED_BY(optlen) optval, size_t optlen);
typedef int net_setsockopt_cb(Socket sock, int level, int optname, const void *_Nonnull TOX_SIZED_BY(optlen) optval, size_t optlen);
typedef int net_getaddrinfo_cb(const char *_Nonnull address, int family, int protocol, IP_Port *_Nonnull TOX_COUNTED_BY(max_addrs) addrs, uint32_t max_addrs);
typedef int net_broadcast_addresses_cb(const Memory *_Nonnull mem, IP ips[_Nonnull TOX_COUNTED_BY(ips_count)], uint32_t ips_count);

typedef struct Network_Funcs {
    net_close_cb *_Nonnull close;
    net_accept_cb *_Nonnull accept;
    net_bind_cb *_Nonnull bind;
    net_listen_cb *_Nonnull listen;
    net_connect_cb *_Nonnull connect;
    net_recvbuf_cb *_Nonnull recvbuf;
    net_recv_cb *_Nonnull recv;
    net_recvfrom_cb *_Nonnull recvfrom;
    net_send_cb *_Nonnull send;
    net_sendto_cb *_Nonnull sendto;
    net_socket_cb *_Nonnull socket;
    net_socket_nonblock_cb *_Nonnull socket_nonblock;
    net_getsockopt_cb *_Nonnull getsockopt;
    net_setsockopt_cb *_Nonnull setsockopt;
    net_getaddrinfo_cb *_Nonnull getaddrinfo;
    net_broadcast_addresses_cb *_Nonnull broadcast_addresses;
} Network_Funcs;

typedef struct Network {
    const Network_Funcs *TOX_STATIC _Nonnull funcs;
} Network;

int ns_close(const Network *_Nonnull ns, Socket sock);
Socket ns_accept(const Network *_Nonnull ns, Socket sock);
int ns_bind(const Network *_Nonnull ns, Socket sock, const IP_Port *_Nonnull addr);
int ns_listen(const Network *_Nonnull ns, Socket sock, int backlog);
int ns_connect(const Network *_Nonnull ns, Socket sock, const IP_Port *_Nonnull addr);
int ns_recvbuf(const Network *_Nonnull ns, Socket sock);
int ns_recv(const Network *_Nonnull ns, Socket sock, uint8_t *_Nonnull TOX_COUNTED_BY(len) buf, size_t len);
int ns_recvfrom(const Network *_Nonnull ns, Socket sock, uint8_t *_Nonnull TOX_COUNTED_BY(len) buf, size_t len, IP_Port *_Nonnull addr);
int ns_send(const Network *_Nonnull ns, Socket sock, const uint8_t *_Nonnull TOX_COUNTED_BY(len) buf, size_t len);
int ns_sendto(const Network *_Nonnull ns, Socket sock, const uint8_t *_Nonnull TOX_COUNTED_BY(len) buf, size_t len, const IP_Port *_Nonnull addr);
Socket ns_socket(const Network *_Nonnull ns, int domain, int type, int proto);
int ns_socket_nonblock(const Network *_Nonnull ns, Socket sock, bool nonblock);
int ns_getsockopt(const Network *_Nonnull ns, Socket sock, int level, int optname, void *_Nonnull TOX_SIZED_BY(optlen) optval, size_t optlen);
int ns_setsockopt(const Network *_Nonnull ns, Socket sock, int level, int optname, const void *_Nonnull TOX_SIZED_BY(optlen) optval, size_t optlen);
int ns_getaddrinfo(const Network *_Nonnull ns, const char *_Nonnull address, int family, int protocol, IP_Port *_Nonnull TOX_COUNTED_BY(max_addrs) addrs, uint32_t max_addrs);
int ns_broadcast_addresses(const Network *_Nonnull ns, const Memory *_Nonnull mem, IP ips[_Nonnull TOX_COUNTED_BY(ips_count)], uint32_t ips_count);

uint32_t net_htonl(uint32_t hostlong);
uint16_t net_htons(uint16_t hostshort);
uint32_t net_ntohl(uint32_t hostlong);
uint16_t net_ntohs(uint16_t hostshort);

const char *_Nullable net_inet_ntop4(const IP4 *_Nonnull addr, char *_Nonnull TOX_COUNTED_BY(bufsize) buf, size_t bufsize);
const char *_Nullable net_inet_ntop6(const IP6 *_Nonnull addr, char *_Nonnull TOX_COUNTED_BY(bufsize) buf, size_t bufsize);
int net_inet_pton4(const char *_Nonnull addr_string, IP4 *_Nonnull addrbuf);
int net_inet_pton6(const char *_Nonnull addr_string, IP6 *_Nonnull addrbuf);

bool net_should_ignore_recv_error(int err);
bool net_should_ignore_connect_error(int err);
bool net_is_socket_lost(int err);

size_t net_pack_bool(uint8_t bytes[_Nonnull sizeof(bool)], bool v);
size_t net_pack_u16(uint8_t bytes[_Nonnull sizeof(uint16_t)], uint16_t v);
size_t net_pack_u32(uint8_t bytes[_Nonnull sizeof(uint32_t)], uint32_t v);
size_t net_pack_u64(uint8_t bytes[_Nonnull sizeof(uint64_t)], uint64_t v);

size_t net_unpack_bool(const uint8_t bytes[_Nonnull sizeof(bool)], bool *_Nonnull v);
size_t net_unpack_u16(const uint8_t bytes[_Nonnull sizeof(uint16_t)], uint16_t *_Nonnull v);
size_t net_unpack_u32(const uint8_t bytes[_Nonnull sizeof(uint32_t)], uint32_t *_Nonnull v);
size_t net_unpack_u64(const uint8_t bytes[_Nonnull sizeof(uint64_t)], uint64_t *_Nonnull v);

int net_error(void);
void net_clear_error(void);

#define NET_STRERROR_SIZE 256

uint16_t net_strerror(int error, char buf[_Nonnull NET_STRERROR_SIZE]);

IP4 net_get_ip4_loopback(void);
IP4 net_get_ip4_broadcast(void);

IP6 net_get_ip6_loopback(void);
IP6 net_get_ip6_broadcast(void);

bool net_join_multicast(const Network *_Nonnull ns, Socket sock, IP_Type type);

bool net_set_socket_nonblock(const Network *_Nonnull ns, Socket sock);
bool net_set_socket_nosigpipe(const Network *_Nonnull ns, Socket sock);
bool net_set_socket_reuseaddr(const Network *_Nonnull ns, Socket sock);
bool net_set_socket_dualstack(const Network *_Nonnull ns, Socket sock);
bool net_set_socket_buffer_size(const Network *_Nonnull ns, Socket sock, int size);
bool net_set_socket_broadcast(const Network *_Nonnull ns, Socket sock);
bool net_set_socket_fragmentation(const Network *_Nonnull ns, Socket sock);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_NET_H */

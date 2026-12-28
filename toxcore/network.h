/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013 Tox project.
 */

#ifndef C_TOXCORE_TOXCORE_NETWORK_H
#define C_TOXCORE_TOXCORE_NETWORK_H

#include <stdbool.h>    // bool
#include <stddef.h>     // size_t
#include <stdint.h>     // uint*_t

#include "attributes.h"
#include "bin_pack.h"
#include "ev.h"
#include "logger.h"
#include "mem.h"
#include "net.h"
#include "net_profile.h"
#include "os_network.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MAX_UDP_PACKET_SIZE 2048U

typedef enum Net_Packet_Type {
    NET_PACKET_PING_REQUEST         = 0x00,
    NET_PACKET_PING_RESPONSE        = 0x01,
    NET_PACKET_NODES_REQUEST        = 0x02,
    NET_PACKET_NODES_RESPONSE       = 0x04,
    NET_PACKET_COOKIE_REQUEST       = 0x18,
    NET_PACKET_COOKIE_RESPONSE      = 0x19,
    NET_PACKET_CRYPTO_HS            = 0x1a,
    NET_PACKET_CRYPTO_DATA          = 0x1b,
    NET_PACKET_CRYPTO_NOISE_HS      = 0x1c,
    NET_PACKET_CRYPTO               = 0x20,
    NET_PACKET_LAN_DISCOVERY        = 0x21,

    NET_PACKET_GC_HANDSHAKE         = 0x5a,
    NET_PACKET_GC_LOSSLESS          = 0x5b,
    NET_PACKET_GC_LOSSY             = 0x5c,

    NET_PACKET_ONION_SEND_INITIAL   = 0x80,
    NET_PACKET_ONION_SEND_1         = 0x81,
    NET_PACKET_ONION_SEND_2         = 0x82,

    NET_PACKET_ANNOUNCE_REQUEST_OLD  = 0x83,
    NET_PACKET_ANNOUNCE_RESPONSE_OLD = 0x84,

    NET_PACKET_ONION_DATA_REQUEST   = 0x85,
    NET_PACKET_ONION_DATA_RESPONSE  = 0x86,
    NET_PACKET_ANNOUNCE_REQUEST     = 0x87,
    NET_PACKET_ANNOUNCE_RESPONSE    = 0x88,

    NET_PACKET_ONION_RECV_3         = 0x8c,
    NET_PACKET_ONION_RECV_2         = 0x8d,
    NET_PACKET_ONION_RECV_1         = 0x8e,

    NET_PACKET_FORWARD_REQUEST      = 0x90,
    NET_PACKET_FORWARDING           = 0x91,
    NET_PACKET_FORWARD_REPLY        = 0x92,

    NET_PACKET_DATA_SEARCH_REQUEST     = 0x93,
    NET_PACKET_DATA_SEARCH_RESPONSE    = 0x94,
    NET_PACKET_DATA_RETRIEVE_REQUEST   = 0x95,
    NET_PACKET_DATA_RETRIEVE_RESPONSE  = 0x96,
    NET_PACKET_STORE_ANNOUNCE_REQUEST  = 0x97,
    NET_PACKET_STORE_ANNOUNCE_RESPONSE = 0x98,

    BOOTSTRAP_INFO_PACKET_ID        = 0xf0,

    NET_PACKET_MAX                  = 0xff,
} Net_Packet_Type;

#define TOX_PORTRANGE_FROM 33445
#define TOX_PORTRANGE_TO   33545
#define TOX_PORT_DEFAULT   TOX_PORTRANGE_FROM

IP4 get_ip4_loopback(void);
IP4 get_ip4_broadcast(void);

IP6 get_ip6_loopback(void);
IP6 get_ip6_broadcast(void);

Socket net_socket(const Network *_Nonnull ns, IP_Type domain, int type, int protocol);

typedef enum Transport {
    TRANSPORT_UDP,
    TRANSPORT_TCP,
} Transport;

typedef bitwise uint32_t TCP_Connections_Number_Value;

typedef struct TCP_Connections_Number {
    TCP_Connections_Number_Value value;
} TCP_Connections_Number;

typedef struct TCP_Client_Id {
    uint32_t con_id;
    uint64_t identifier;
} TCP_Client_Id;

typedef enum Destination_Type {
    DESTINATION_TYPE_UDP,
    DESTINATION_TYPE_TCP_SERVER,
    DESTINATION_TYPE_TCP_CLIENT,
} Destination_Type;

typedef struct Destination {
    Destination_Type type;
    union TOX_TAGGED_BY(type) {
        IP_Port udp TOX_WHEN(DESTINATION_TYPE_UDP);
        TCP_Connections_Number tcp_server TOX_WHEN(DESTINATION_TYPE_TCP_SERVER);
        TCP_Client_Id tcp_client TOX_WHEN(DESTINATION_TYPE_TCP_CLIENT);
    } value;
} Destination;

Destination destination_udp(const IP_Port *_Nonnull ip_port);

bool sock_valid(Socket sock);

int net_send(const Network *_Nonnull ns, const Logger *_Nonnull log, Socket sock,
             const uint8_t *_Nonnull TOX_COUNTED_BY(len) buf, size_t len, const IP_Port *_Nonnull ip_port);
int net_recv(const Network *_Nonnull ns, const Logger *_Nonnull log, Socket sock,
             uint8_t *_Nonnull TOX_COUNTED_BY(len) buf, size_t len, const IP_Port *_Nonnull ip_port);
int net_listen(const Network *_Nonnull ns, Socket sock, int backlog);
Socket net_accept(const Network *_Nonnull ns, Socket sock);

uint16_t net_socket_data_recv_buffer(const Network *_Nonnull ns, Socket sock);

bool ipv6_ipv4_in_v6(const IP6 *_Nonnull a);

#define TOX_ENABLE_IPV6_DEFAULT true
#define TOX_INET6_ADDRSTRLEN 66
#define TOX_INET_ADDRSTRLEN 22
#define IP_NTOA_LEN 96

uint16_t net_ip_ntoa(const IP *_Nullable ip, char buf[_Nonnull IP_NTOA_LEN], bool *_Nullable ip_is_valid);
bool ip_parse_addr(const IP *_Nullable ip, char *_Nullable TOX_COUNTED_BY_OR_NULL(length) address, size_t length);
bool addr_parse_ip(const char *_Nullable address, IP *_Nullable to);

bool ip_equal(const IP *_Nullable a, const IP *_Nullable b);
bool ipport_equal(const IP_Port *_Nullable a, const IP_Port *_Nullable b);
int ipport_cmp_handler(const uint8_t *_Nonnull TOX_COUNTED_BY(size) a, const uint8_t *_Nonnull TOX_COUNTED_BY(size) b, size_t size);

void ip_reset(IP *_Nullable ip);
void ipport_reset(IP_Port *_Nullable ipport);
void ip_init(IP *_Nullable ip, bool ipv6enabled);
bool ip_isset(const IP *_Nullable ip);
bool ipport_isset(const IP_Port *_Nullable ipport);
void ip_copy(IP *_Nullable target, const IP *_Nullable source);
void ipport_copy(IP_Port *_Nullable target, const IP_Port *_Nullable source);

bool addr_resolve_or_parse_ip(const Network *_Nonnull ns, const Memory *_Nonnull mem, const char *_Nonnull address,
                              IP *_Nonnull to, IP *_Nullable extra, bool dns_enabled);

typedef struct Networking_Core Networking_Core;

IP_Type net_ip_type(const Networking_Core *_Nonnull net);
uint16_t net_port(const Networking_Core *_Nonnull net);

void kill_sock(const Network *_Nonnull ns, Socket sock);
bool set_socket_nonblock(const Network *_Nonnull ns, Socket sock);
bool set_socket_nosigpipe(const Network *_Nonnull ns, Socket sock);
bool set_socket_reuseaddr(const Network *_Nonnull ns, Socket sock);
bool set_socket_dualstack(const Network *_Nonnull ns, Socket sock);

typedef struct TOX_VIEW Net_Packet {
    const uint8_t *_Nonnull TOX_COUNTED_BY(length) data;
    uint16_t length;
} Net_Packet;

bool net_socket_family_compatible(const Networking_Core *_Nonnull net, const Logger *_Nonnull log,
                                  const IP_Port *_Nonnull ip_port, bool log_warning);

int net_send_packet(Networking_Core *_Nonnull net, const Logger *_Nonnull log,
                    const IP_Port *_Nonnull ip_port, Net_Packet packet);

int sendpacket(Networking_Core *_Nonnull net, const Logger *_Nonnull log,
               const IP_Port *_Nonnull ip_port, const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length);

/**
 * Receives the next UDP packet into `buf`, logging and recording it in net_profile.
 * Returns packet length (>= 1) on success, 0 for empty packet, or -1 if no packet available.
 */
int networking_recv_packet(Networking_Core *_Nonnull net, const Logger *_Nonnull log, Ev *_Nonnull ev,
                           IP_Port *_Nonnull source, uint8_t *_Nonnull TOX_COUNTED_BY(max_len) buf, uint16_t max_len);

typedef enum Net_Err_Connect {
    NET_ERR_CONNECT_OK,
    NET_ERR_CONNECT_INVALID_FAMILY,
    NET_ERR_CONNECT_FAILED,
} Net_Err_Connect;

const char *TOX_STATIC _Nonnull net_err_connect_to_string(Net_Err_Connect err);

bool net_connect(const Network *_Nonnull ns, const Memory *_Nonnull mem, const Logger *_Nonnull log,
                 Socket sock, const IP_Port *_Nonnull ip_port, Net_Err_Connect *_Nonnull err);

#define NET_MAX_ADDRINFO_RESULTS 64U

int32_t net_getipport(const Network *_Nonnull ns, const Memory *_Nonnull mem, const char *_Nonnull node,
                      IP_Port *_Nonnull TOX_COUNTED_BY(max_addrs) res, uint32_t max_addrs, int tox_type, bool dns_enabled);

bool bin_pack_ip_port(Bin_Pack *_Nonnull bp, const Logger *_Nonnull logger, const IP_Port *_Nonnull ip_port);
bool bin_pack_node_address(Bin_Pack *_Nonnull bp, const Logger *_Nonnull logger, Transport transport, const IP_Port *_Nonnull ip_port);

int pack_ip_port(const Logger *_Nonnull logger, uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length, const IP_Port *_Nonnull ip_port);
int unpack_ip_port(IP_Port *_Nonnull ip_port, const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length);
int unpack_node_address(Transport *_Nonnull transport, IP_Port *_Nonnull ip_port, const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length, bool tcp_enabled);

bool bind_to_port(const Network *_Nonnull ns, Socket sock, IP_Type type, uint16_t port);

Networking_Core *TOX_OWNED _Nullable new_networking_ex(
    const Logger *_Nonnull log, const Memory *_Nonnull mem, const Network *TOX_STATIC _Nonnull ns, Ev *_Nonnull ev,
    const IP *_Nonnull ip, uint16_t port_from, uint16_t port_to, unsigned int *_Nullable error);
Networking_Core *TOX_OWNED _Nullable new_networking_no_udp(
    const Logger *_Nonnull log, const Memory *_Nonnull mem, const Network *TOX_STATIC _Nonnull ns);

void kill_networking(Networking_Core *TOX_OWNED _Nullable net, const Logger *_Nullable log, Ev *_Nullable ev);
const Net_Profile *_Nullable net_get_net_profile(const Networking_Core *_Nullable net);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_NETWORK_H */

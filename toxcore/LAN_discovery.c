/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013 Tox project.
 */

#include "LAN_discovery.h"

#include <stdlib.h>

#include "attributes.h"
#include "ccompat.h"
#include "crypto_core.h"
#include "mem.h"
#include "network.h"

#define MAX_INTERFACES 16U

struct Broadcast_Info {
    uint32_t count;
    IP ips[MAX_INTERFACES];
};

static Broadcast_Info *TOX_OWNED _Nullable fetch_broadcast_info(const Memory *_Nonnull mem, const Network *_Nonnull ns)
{
    Broadcast_Info *broadcast = (Broadcast_Info *)calloc(1, sizeof(Broadcast_Info));

    if (broadcast == nullptr) {
        return nullptr;
    }

    const int count = ns_broadcast_addresses(ns, mem, broadcast->ips, MAX_INTERFACES);

    if (count < 0) {
        free(broadcast);
        return nullptr;
    }

    broadcast->count = (uint32_t)count < MAX_INTERFACES ? (uint32_t)count : MAX_INTERFACES;
    return broadcast;
}

static bool send_broadcasts(Networking_Core *_Nonnull net, const Logger *_Nonnull log,
                            const Broadcast_Info *_Nonnull broadcast, uint16_t port,
                            const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (broadcast->count == 0) {
        return false;
    }

    const uint32_t n = broadcast->count < MAX_INTERFACES ? broadcast->count : MAX_INTERFACES;
    for (uint32_t i = 0; i < n; ++i) {
        IP_Port ip_port = {0};
        ip_port.ip = broadcast->ips[i];
        ip_port.port = port;
        sendpacket(net, log, &ip_port, data, length);
    }

    return true;
}

static IP broadcast_ip(IP_Type socket_type, IP_Type broadcast_type)
{
    IP ip = {0};

    if (socket_type == IP_TYPE_V6) {
        if (broadcast_type == IP_TYPE_V6) {
            IP6 v6 = {{0}};
            v6.uint8[0] = 0xFF;
            v6.uint8[1] = 0x02;
            v6.uint8[15] = 0x01;
            ip.type = IP_TYPE_V6;
            ip.value.v6 = v6;
        } else if (broadcast_type == IP_TYPE_V4) {
            const IP6 bcast = get_ip6_broadcast();
            ip.type = IP_TYPE_V6;
            ip.value.v6 = bcast;
        }
    } else if (socket_type == IP_TYPE_V4 && broadcast_type == IP_TYPE_V4) {
        const IP4 bcast = get_ip4_broadcast();
        ip.type = IP_TYPE_V4;
        ip.value.v4 = bcast;
    }

    return ip;
}

static bool ip4_is_local(IP4 ip4)
{
    return ip4_get_u8(ip4, 0) == 127;
}

bool ip_is_local(const IP *ip)
{
    if (ip->type == IP_TYPE_V4) {
        return ip4_is_local(ip->value.v4);
    }

    if (ip->type != IP_TYPE_V6) {
        return false;
    }

    const IP6 v6 = ip->value.v6;

    if (ipv6_ipv4_in_v6(&v6)) {
        const IP4 ip4 = {ip6_get_u32(&v6, 3)};
        return ip4_is_local(ip4);
    }

    return ip6_get_u64(&v6, 0) == 0
           && ip6_get_u32(&v6, 2) == 0
           && ip6_get_u32(&v6, 3) == net_htonl(1);
}

static bool ip4_is_private(IP4 ip4)
{
    const uint8_t b0 = ip4_get_u8(ip4, 0);
    const uint8_t b1 = ip4_get_u8(ip4, 1);

    if (b0 == 10) {
        return true;
    }

    if (b0 == 172 && b1 >= 16 && b1 <= 31) {
        return true;
    }

    if (b0 == 192 && b1 == 168) {
        return true;
    }

    return (b0 == 100) && ((b1 & 0xC0U) == 0x40U);
}

bool ip_is_private(const IP *ip)
{
    if (ip->type == IP_TYPE_V4) {
        return ip4_is_private(ip->value.v4);
    }

    if (ip->type != IP_TYPE_V6) {
        return false;
    }

    const IP6 v6 = ip->value.v6;

    if (ipv6_ipv4_in_v6(&v6)) {
        const IP4 ip4 = {ip6_get_u32(&v6, 3)};
        return ip4_is_private(ip4);
    }

    return (v6.uint8[0] & 0xFEU) == 0xFCU;
}

static bool ip4_is_lan(IP4 ip4)
{
    const uint8_t b0 = ip4_get_u8(ip4, 0);
    const uint8_t b1 = ip4_get_u8(ip4, 1);

    if (b0 == 169 && b1 == 254) {
        return true;
    }

    return b0 == 0;
}

bool ip_is_lan(const IP *ip)
{
    if (ip_is_local(ip) || ip_is_private(ip)) {
        return true;
    }

    if (ip->type == IP_TYPE_V4) {
        return ip4_is_lan(ip->value.v4);
    }

    if (ip->type == IP_TYPE_V6) {
        const IP6 v6 = ip->value.v6;

        if (((v6.uint8[0] == 0xFF) && (v6.uint8[1] < 3) && (v6.uint8[15] == 1)) ||
                ((v6.uint8[0] == 0xFE) && ((v6.uint8[1] & 0xC0U) == 0x80U))) {
            return true;
        }

        if (ip6_get_u64(&v6, 0) == 0 && ip6_get_u64(&v6, 1) == 0) {
            return true;
        }

        if (ipv6_ipv4_in_v6(&v6)) {
            const IP4 ip4 = {ip6_get_u32(&v6, 3)};
            return ip4_is_lan(ip4);
        }
    }

    return false;
}

bool lan_discovery_send(Networking_Core *net, const Logger *log, const Broadcast_Info *broadcast,
                        const uint8_t dht_pk[CRYPTO_PUBLIC_KEY_SIZE], uint16_t port)
{
    if (broadcast == nullptr) {
        return false;
    }

    uint8_t data[CRYPTO_PUBLIC_KEY_SIZE + 1] = {0};
    data[0] = NET_PACKET_LAN_DISCOVERY;
    pk_copy(data + 1, dht_pk);

    send_broadcasts(net, log, broadcast, port, data, 1 + CRYPTO_PUBLIC_KEY_SIZE);

    bool res = false;
    IP_Port ip_port = {0};
    ip_port.port = port;

    if (net_ip_type(net) == IP_TYPE_V6) {
        ip_port.ip = broadcast_ip(IP_TYPE_V6, IP_TYPE_V6);

        if (ip_isset(&ip_port.ip) && sendpacket(net, log, &ip_port, data, 1 + CRYPTO_PUBLIC_KEY_SIZE) > 0) {
            res = true;
        }
    }

    ip_port.ip = broadcast_ip(net_ip_type(net), IP_TYPE_V4);

    if (ip_isset(&ip_port.ip) && sendpacket(net, log, &ip_port, data, 1 + CRYPTO_PUBLIC_KEY_SIZE) > 0) {
        res = true;
    }

    return res;
}

Broadcast_Info *TOX_OWNED _Nullable lan_discovery_init(const Memory *mem, const Network *ns)
{
    return fetch_broadcast_info(mem, ns);
}

void lan_discovery_kill(Broadcast_Info *TOX_OWNED _Nullable broadcast)
{
    free(broadcast);
}

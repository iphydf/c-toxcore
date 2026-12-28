/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013 Tox project.
 * Copyright © 2013 plutooo
 */

/**
 * Buffered pinging using cyclic arrays.
 */
#include "ping.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include "DHT.h"
#include "attributes.h"
#include "ccompat.h"
#include "crypto_core.h"
#include "logger.h"
#include "mem.h"
#include "mono_time.h"
#include "network.h"
#include "ping_array.h"
#include "util.h"

#define PING_NUM_MAX 512U

#define MAX_TO_PING 32U

#define TIME_TO_PING 2U

struct Ping {
    const Random *TOX_STATIC _Nonnull rng;
    const Memory *TOX_STATIC _Nonnull mem;

    Ping_Array *TOX_OWNED _Nullable ping_array;
    Node_format to_ping[MAX_TO_PING];
    uint64_t    last_to_ping;
};

#define PING_PLAIN_SIZE (1U + sizeof(uint64_t))
#define DHT_PING_SIZE (1U + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE + PING_PLAIN_SIZE + CRYPTO_MAC_SIZE)
#define PING_DATA_SIZE (CRYPTO_PUBLIC_KEY_SIZE + SIZE_IPPORT)

void ping_send_request(Ping *ping, const Logger *log, const Mono_Time *mono_time,
                       DHT *dht, Networking_Core *net,
                       const IP_Port *ipp, const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE])
{
    if (ping->ping_array == nullptr || pk_equal(public_key, dht_get_self_public_key(dht))) {
        return;
    }

    const uint8_t *shared_key = dht_get_shared_key_sent(dht, log, mono_time, public_key);

    if (shared_key == nullptr) {
        return;
    }

    uint8_t data[PING_DATA_SIZE] = {0};
    pk_copy(data, public_key);
    const int packed_len = pack_ip_port(log, &data[CRYPTO_PUBLIC_KEY_SIZE], PING_DATA_SIZE - CRYPTO_PUBLIC_KEY_SIZE, ipp);
    if (packed_len < 0) {
        LOGGER_ERROR(log, "failed to pack IP/Port");
        return;
    }
    assert(packed_len <= SIZE_IPPORT);
    memzero(&data[CRYPTO_PUBLIC_KEY_SIZE + packed_len], (size_t)(SIZE_IPPORT - packed_len));
    const uint64_t ping_id = ping_array_add(ping->ping_array, mono_time, ping->rng, data, sizeof(data));

    if (ping_id == 0) {
        return;
    }

    uint8_t ping_plain[PING_PLAIN_SIZE] = {0};
    ping_plain[0] = NET_PACKET_PING_REQUEST;
    memcpy(ping_plain + 1, &ping_id, sizeof(ping_id));

    uint8_t pk[DHT_PING_SIZE] = {0};
    pk[0] = NET_PACKET_PING_REQUEST;
    pk_copy(pk + 1, dht_get_self_public_key(dht));
    random_nonce(ping->rng, pk + 1 + CRYPTO_PUBLIC_KEY_SIZE);

    const int rc = encrypt_data_symmetric(ping->mem, shared_key,
                                          pk + 1 + CRYPTO_PUBLIC_KEY_SIZE,
                                          ping_plain, sizeof(ping_plain),
                                          pk + 1 + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE);

    if (rc != (int)(PING_PLAIN_SIZE + CRYPTO_MAC_SIZE)) {
        return;
    }

    sendpacket(net, log, ipp, pk, sizeof(pk));
}

static int ping_send_response(const Ping *_Nonnull ping, const Logger *_Nonnull log, const DHT *_Nonnull dht,
                              Networking_Core *_Nonnull net, const IP_Port *_Nonnull ipp,
                              const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE], uint64_t ping_id,
                              const uint8_t shared_encryption_key[_Nonnull CRYPTO_SHARED_KEY_SIZE])
{
    if (pk_equal(public_key, dht_get_self_public_key(dht))) {
        return 1;
    }

    uint8_t ping_plain[PING_PLAIN_SIZE] = {0};
    ping_plain[0] = NET_PACKET_PING_RESPONSE;
    memcpy(ping_plain + 1, &ping_id, sizeof(ping_id));

    uint8_t pk[DHT_PING_SIZE] = {0};
    pk[0] = NET_PACKET_PING_RESPONSE;
    pk_copy(pk + 1, dht_get_self_public_key(dht));
    random_nonce(ping->rng, pk + 1 + CRYPTO_PUBLIC_KEY_SIZE);

    const int rc = encrypt_data_symmetric(ping->mem, shared_encryption_key,
                                          pk + 1 + CRYPTO_PUBLIC_KEY_SIZE,
                                          ping_plain, sizeof(ping_plain),
                                          pk + 1 + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE);

    if (rc != (int)(PING_PLAIN_SIZE + CRYPTO_MAC_SIZE)) {
        return 1;
    }

    return sendpacket(net, log, ipp, pk, sizeof(pk));
}

int ping_handle_request(Ping *ping, const Logger *log, const Mono_Time *mono_time,
                        DHT *dht, Networking_Core *net,
                        const IP_Port *source,
                        const uint8_t *TOX_COUNTED_BY(length) packet, uint16_t length)
{
    if (length != DHT_PING_SIZE) {
        return 1;
    }

    if (pk_equal(packet + 1, dht_get_self_public_key(dht))) {
        return 1;
    }

    const uint8_t *shared_key = dht_get_shared_key_recv(dht, log, mono_time, packet + 1);

    if (shared_key == nullptr) {
        return 1;
    }

    uint8_t ping_plain[PING_PLAIN_SIZE] = {0};

    const int rc = decrypt_data_symmetric(ping->mem, shared_key,
                                          packet + 1 + CRYPTO_PUBLIC_KEY_SIZE,
                                          packet + 1 + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE,
                                          PING_PLAIN_SIZE + CRYPTO_MAC_SIZE,
                                          ping_plain);

    if (rc != (int)sizeof(ping_plain)) {
        return 1;
    }

    if (ping_plain[0] != NET_PACKET_PING_REQUEST) {
        return 1;
    }

    uint64_t ping_id = 0;
    memcpy(&ping_id, ping_plain + 1, sizeof(ping_id));
    ping_send_response(ping, log, dht, net, source, packet + 1, ping_id, shared_key);
    ping_add(ping, log, mono_time, dht, net, packet + 1, source);

    return 0;
}

int ping_handle_response(Ping *ping, const Logger *log, const Mono_Time *mono_time,
                         DHT *dht, Networking_Core *net,
                         const IP_Port *source,
                         const uint8_t *TOX_COUNTED_BY(length) packet, uint16_t length,
                         DHT_Found_Ip_List *out_found)
{
    if (ping->ping_array == nullptr || length != DHT_PING_SIZE) {
        return 1;
    }

    if (pk_equal(packet + 1, dht_get_self_public_key(dht))) {
        return 1;
    }

    const uint8_t *shared_key = dht_get_shared_key_sent(dht, log, mono_time, packet + 1);

    if (shared_key == nullptr) {
        return 1;
    }

    uint8_t ping_plain[PING_PLAIN_SIZE] = {0};
    const int rc = decrypt_data_symmetric(ping->mem, shared_key,
                                          packet + 1 + CRYPTO_PUBLIC_KEY_SIZE,
                                          packet + 1 + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE,
                                          PING_PLAIN_SIZE + CRYPTO_MAC_SIZE,
                                          ping_plain);

    if (rc != (int)sizeof(ping_plain)) {
        return 1;
    }

    if (ping_plain[0] != NET_PACKET_PING_RESPONSE) {
        return 1;
    }

    uint64_t ping_id = 0;
    memcpy(&ping_id, ping_plain + 1, sizeof(ping_id));
    uint8_t data[PING_DATA_SIZE] = {0};

    if (ping_array_check(ping->ping_array, mono_time, data, sizeof(data), ping_id) != (int32_t)sizeof(data)) {
        return 1;
    }

    if (!pk_equal(packet + 1, data)) {
        return 1;
    }

    IP_Port ipp = {0};

    if (unpack_ip_port(&ipp, &data[CRYPTO_PUBLIC_KEY_SIZE], PING_DATA_SIZE - CRYPTO_PUBLIC_KEY_SIZE) == -1) {
        return 1;
    }

    if (!ipport_equal(&ipp, source)) {
        return 1;
    }

    addto_lists(dht, log, mono_time, net, source, packet + 1, out_found);
    return 0;
}

static bool in_list(const Client_data *_Nonnull TOX_COUNTED_BY(length) list, uint16_t length,
                    const Mono_Time *_Nonnull mono_time,
                    const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE], const IP_Port *_Nonnull ip_port)
{
    for (unsigned int i = 0; i < length; ++i) {
        if (pk_equal(list[i].public_key, public_key)) {
            const IPPTsPng *ipptp = ip_port->ip.type == IP_TYPE_V4 ? &list[i].assoc4 : &list[i].assoc6;

            if (!mono_time_is_timeout(mono_time, ipptp->timestamp, BAD_NODE_TIMEOUT)
                    && ipport_equal(&ipptp->ip_port, ip_port)) {
                return true;
            }
        }
    }

    return false;
}

int32_t ping_add(Ping *ping, const Logger *log, const Mono_Time *mono_time,
                 DHT *dht, Networking_Core *net,
                 const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE], const IP_Port *ip_port)
{
    if (!ip_isset(&ip_port->ip)) {
        return -1;
    }

    IP_Port temp = {0};

    if (dht_getfriendip(dht, public_key, &temp) == 0) {
        ping_send_request(ping, log, mono_time, dht, net, ip_port, public_key);
        return -1;
    }

    if (!node_addable_to_close_list(dht, public_key, ip_port)) {
        return -1;
    }

    if (in_list(dht_get_close_clientlist(dht), LCLIENT_LIST, mono_time, public_key, ip_port)) {
        return -1;
    }

    for (unsigned int i = 0; i < MAX_TO_PING; ++i) {
        if (!ip_isset(&ping->to_ping[i].ip_port.ip)) {
            memcpy(ping->to_ping[i].public_key, public_key, CRYPTO_PUBLIC_KEY_SIZE);
            ipport_copy(&ping->to_ping[i].ip_port, ip_port);
            return 0;
        }

        if (pk_equal(ping->to_ping[i].public_key, public_key)) {
            return -1;
        }
    }

    if (add_to_list(ping->to_ping, MAX_TO_PING, public_key, ip_port, dht_get_self_public_key(dht))) {
        return 0;
    }

    return -1;
}

void ping_iterate(Ping *ping, const Logger *log, const Mono_Time *mono_time,
                  DHT *dht, Networking_Core *net)
{
    if (!mono_time_is_timeout(mono_time, ping->last_to_ping, TIME_TO_PING)) {
        return;
    }

    if (!ip_isset(&ping->to_ping[0].ip_port.ip)) {
        return;
    }

    unsigned int i = 0;

    for (i = 0; i < MAX_TO_PING; ++i) {
        if (!ip_isset(&ping->to_ping[i].ip_port.ip)) {
            break;
        }

        const Node_format node = ping->to_ping[i];
        if (!node_addable_to_close_list(dht, node.public_key, &node.ip_port)) {
            continue;
        }

        ping_send_request(ping, log, mono_time, dht, net, &node.ip_port, node.public_key);
        ip_reset(&ping->to_ping[i].ip_port.ip);
    }

    if (i != 0) {
        ping->last_to_ping = mono_time_get(mono_time);
    }
}

Ping *TOX_OWNED _Nullable ping_new(const Memory *TOX_STATIC mem, const Random *TOX_STATIC rng)
{
    Ping *ping = (Ping *)calloc(1, sizeof(Ping));

    if (ping == nullptr) {
        return nullptr;
    }

    Ping_Array *const ping_array = ping_array_new(mem, PING_NUM_MAX, PING_TIMEOUT);

    if (ping_array == nullptr) {
        free(ping);
        return nullptr;
    }

    ping->ping_array = ping_array;
    ping->rng = rng;
    ping->mem = mem;
    return ping;
}

void ping_kill(const Memory *mem, Ping *TOX_OWNED _Nullable ping)
{
    (void)mem;
    if (ping == nullptr) {
        return;
    }

    ping_array_kill(TOX_TAKE(ping->ping_array));
    free(ping);
}

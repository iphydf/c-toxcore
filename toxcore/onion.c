/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013 Tox project.
 */

/**
 * Implementation of the onion part of docs/Prevent_Tracking.txt
 */
#include "onion.h"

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
#include "net.h"
#include "network.h"
#include "shared_key_cache.h"
#include "util.h"

#define RETURN_1 ONION_RETURN_1
#define RETURN_2 ONION_RETURN_2
#define RETURN_3 ONION_RETURN_3

#define SEND_BASE ONION_SEND_BASE
#define SEND_3 ONION_SEND_3
#define SEND_2 ONION_SEND_2
#define SEND_1 ONION_SEND_1

#define KEY_REFRESH_INTERVAL (2 * 60 * 60)

#define MAX_KEYS_PER_SLOT 4
#define KEYS_TIMEOUT 600

struct Onion {
    const Random *TOX_STATIC _Nonnull rng;
    const Memory *TOX_STATIC _Nonnull mem;
    uint8_t secret_symmetric_key[CRYPTO_SYMMETRIC_KEY_SIZE];
    uint64_t timestamp;

    Shared_Key_Cache *TOX_OWNED _Nullable shared_keys_1;
    Shared_Key_Cache *TOX_OWNED _Nullable shared_keys_2;
    Shared_Key_Cache *TOX_OWNED _Nullable shared_keys_3;
};

static void change_symmetric_key(Onion *_Nonnull onion, const Mono_Time *_Nonnull mono_time)
{
    if (mono_time_is_timeout(mono_time, onion->timestamp, KEY_REFRESH_INTERVAL)) {
        new_symmetric_key(onion->rng, onion->secret_symmetric_key);
        onion->timestamp = mono_time_get(mono_time);
    }
}

#define TCP_CLIENT_FAMILY (TOX_AF_INET6 + 1)

static void ip_pack_to_bytes(uint8_t data[_Nonnull SIZE_IP], const IP *_Nonnull source)
{
    memzero(data + 1, SIZE_IP6);

    if (source->type == IP_TYPE_V4) {
        const IP4 v4 = source->value.v4;
        uint8_t v4_bytes[SIZE_IP4] = {0};
        ip4_to_bytes(v4, v4_bytes);
        data[0] = TOX_AF_INET;
        memcpy(data + 1, v4_bytes, SIZE_IP4);
    } else if (source->type == IP_TYPE_V6) {
        const IP6 v6 = source->value.v6;
        data[0] = TOX_AF_INET6;
        memcpy(data + 1, v6.uint8, SIZE_IP6);
    } else {
        data[0] = TOX_AF_UNSPEC;
    }
}

static int ip_unpack_from_bytes(IP *_Nonnull target, const uint8_t *_Nonnull TOX_COUNTED_BY(data_size) data, unsigned int data_size)
{
    if (data_size < SIZE_IP) {
        return -1;
    }

    if (data[0] == TOX_AF_INET) {
        const IP4 v4 = ip4_from_bytes(data + 1);
        target->type = IP_TYPE_V4;
        target->value.v4 = v4;
        return 0;
    }

    if (data[0] == TOX_AF_INET6) {
        IP6 v6 = {{0}};
        memcpy(v6.uint8, data + 1, SIZE_IP6);
        target->type = IP_TYPE_V6;
        target->value.v6 = v6;
        return 0;
    }

    return -1;
}

static void ipport_pack(uint8_t data[_Nonnull SIZE_IPPORT], const IP_Port *_Nonnull source)
{
    ip_pack_to_bytes(data, &source->ip);
    memcpy(data + SIZE_IP, &source->port, SIZE_PORT);
}

static int ipport_unpack(IP_Port *_Nonnull target, const uint8_t *_Nonnull TOX_COUNTED_BY(data_size) data, unsigned int data_size)
{
    if (data_size < SIZE_IPPORT) {
        return -1;
    }

    if (ip_unpack_from_bytes(&target->ip, data, data_size) == -1) {
        return -1;
    }

    memcpy(&target->port, data + SIZE_IP, SIZE_PORT);
    return 0;
}

static void destination_pack(uint8_t data[_Nonnull SIZE_IPPORT], const Destination *_Nonnull source)
{
    if (source->type == DESTINATION_TYPE_UDP) {
        const IP_Port udp = source->value.udp;
        ipport_pack(data, &udp);
        return;
    }

    memzero(data, SIZE_IPPORT);

    if (source->type == DESTINATION_TYPE_TCP_CLIENT) {
        const TCP_Client_Id cid = source->value.tcp_client;
        data[0] = TCP_CLIENT_FAMILY;
        memcpy(data + 1, &cid.con_id, sizeof(uint32_t));
        memcpy(data + 1 + sizeof(uint64_t), &cid.identifier, sizeof(uint64_t));
    }
}

static int destination_unpack(Destination *_Nonnull target, const uint8_t *_Nonnull TOX_COUNTED_BY(data_size) data, unsigned int data_size)
{
    if (data_size < SIZE_IPPORT) {
        return -1;
    }

    if (data[0] == TCP_CLIENT_FAMILY) {
        TCP_Client_Id cid = {0, 0};
        memcpy(&cid.con_id, data + 1, sizeof(uint32_t));
        memcpy(&cid.identifier, data + 1 + sizeof(uint64_t), sizeof(uint64_t));
        target->type = DESTINATION_TYPE_TCP_CLIENT;
        target->value.tcp_client = cid;
        return 0;
    }

    IP_Port udp = {0};
    if (ipport_unpack(&udp, data, data_size) == -1) {
        return -1;
    }
    target->type = DESTINATION_TYPE_UDP;
    target->value.udp = udp;
    return 0;
}

int create_onion_path(const Random *rng, const DHT *dht, Onion_Path *new_path, const Node_format nodes[ONION_PATH_LENGTH])
{
    Onion_Path temp_path = {0};

    if (encrypt_precompute(nodes[0].public_key, dht_get_self_secret_key(dht), temp_path.shared_key1) != 0 &&
            nodes[0].transport != TRANSPORT_TCP) {
        return -1;
    }
    memcpy(temp_path.public_key1, dht_get_self_public_key(dht), CRYPTO_PUBLIC_KEY_SIZE);

    uint8_t random_public_key[CRYPTO_PUBLIC_KEY_SIZE] = {0};
    uint8_t random_secret_key[CRYPTO_SECRET_KEY_SIZE] = {0};

    crypto_new_keypair(rng, random_public_key, random_secret_key);
    if (encrypt_precompute(nodes[1].public_key, random_secret_key, temp_path.shared_key2) != 0) {
        crypto_memzero(random_secret_key, sizeof(random_secret_key));
        return -1;
    }
    memcpy(temp_path.public_key2, random_public_key, CRYPTO_PUBLIC_KEY_SIZE);

    crypto_new_keypair(rng, random_public_key, random_secret_key);
    if (encrypt_precompute(nodes[2].public_key, random_secret_key, temp_path.shared_key3) != 0) {
        crypto_memzero(random_secret_key, sizeof(random_secret_key));
        return -1;
    }
    memcpy(temp_path.public_key3, random_public_key, CRYPTO_PUBLIC_KEY_SIZE);

    crypto_memzero(random_secret_key, sizeof(random_secret_key));

    temp_path.dest1 = destination_udp(&nodes[0].ip_port);
    temp_path.ip_port2 = nodes[1].ip_port;
    temp_path.ip_port3 = nodes[2].ip_port;

    memcpy(temp_path.node_public_key1, nodes[0].public_key, CRYPTO_PUBLIC_KEY_SIZE);
    memcpy(temp_path.node_public_key2, nodes[1].public_key, CRYPTO_PUBLIC_KEY_SIZE);
    memcpy(temp_path.node_public_key3, nodes[2].public_key, CRYPTO_PUBLIC_KEY_SIZE);

    temp_path.path_num = 0;

    *new_path = temp_path;
    return 0;
}

int onion_path_to_nodes(Node_format *TOX_COUNTED_BY(num_nodes) nodes, unsigned int num_nodes, const Onion_Path *path)
{
    if (num_nodes < ONION_PATH_LENGTH) {
        return -1;
    }

    if (path->dest1.type == DESTINATION_TYPE_UDP) {
        nodes[0].ip_port = path->dest1.value.udp;
    } else {
        ipport_reset(&nodes[0].ip_port);
    }

    nodes[1].ip_port = path->ip_port2;
    nodes[2].ip_port = path->ip_port3;
    nodes[0].transport = TRANSPORT_UDP;
    nodes[1].transport = TRANSPORT_UDP;
    nodes[2].transport = TRANSPORT_UDP;

    memcpy(nodes[0].public_key, path->node_public_key1, CRYPTO_PUBLIC_KEY_SIZE);
    memcpy(nodes[1].public_key, path->node_public_key2, CRYPTO_PUBLIC_KEY_SIZE);
    memcpy(nodes[2].public_key, path->node_public_key3, CRYPTO_PUBLIC_KEY_SIZE);
    return 0;
}

int create_onion_packet(const Memory *mem, const Random *rng,
                        uint8_t *TOX_COUNTED_BY(max_packet_length) packet, uint16_t max_packet_length,
                        const Onion_Path *path, const IP_Port *dest,
                        const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length == 0 || length > ONION_MAX_DATA_SIZE || 1U + length + SEND_1 > max_packet_length) {
        return -1;
    }

    const uint16_t step1_size = (uint16_t)(SIZE_IPPORT + length);
    uint8_t step1[ONION_MAX_PACKET_SIZE] = {0};

    ipport_pack(step1, dest);
    memcpy(step1 + SIZE_IPPORT, data, length);

    uint8_t nonce[CRYPTO_NONCE_SIZE] = {0};
    random_nonce(rng, nonce);

    const uint16_t step2_size = (uint16_t)(SIZE_IPPORT + SEND_BASE + length);
    uint8_t step2[ONION_MAX_PACKET_SIZE] = {0};
    ipport_pack(step2, &path->ip_port3);
    memcpy(step2 + SIZE_IPPORT, path->public_key3, CRYPTO_PUBLIC_KEY_SIZE);

    int len = encrypt_data_symmetric(mem, path->shared_key3, nonce, step1, step1_size,
                                     step2 + SIZE_IPPORT + CRYPTO_PUBLIC_KEY_SIZE);

    if (len != (int)(SIZE_IPPORT + length + CRYPTO_MAC_SIZE)) {
        return -1;
    }

    const uint16_t step3_size = (uint16_t)(SIZE_IPPORT + SEND_BASE * 2 + length);
    uint8_t step3[ONION_MAX_PACKET_SIZE] = {0};
    ipport_pack(step3, &path->ip_port2);
    memcpy(step3 + SIZE_IPPORT, path->public_key2, CRYPTO_PUBLIC_KEY_SIZE);
    len = encrypt_data_symmetric(mem, path->shared_key2, nonce, step2, step2_size,
                                 step3 + SIZE_IPPORT + CRYPTO_PUBLIC_KEY_SIZE);

    if (len != (int)(SIZE_IPPORT + SEND_BASE + length + CRYPTO_MAC_SIZE)) {
        return -1;
    }

    packet[0] = NET_PACKET_ONION_SEND_INITIAL;
    memcpy(packet + 1, nonce, CRYPTO_NONCE_SIZE);
    memcpy(packet + 1 + CRYPTO_NONCE_SIZE, path->public_key1, CRYPTO_PUBLIC_KEY_SIZE);

    len = encrypt_data_symmetric(mem, path->shared_key1, nonce, step3, step3_size,
                                 packet + 1 + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE);

    if (len != (int)(SIZE_IPPORT + SEND_BASE * 2 + length + CRYPTO_MAC_SIZE)) {
        return -1;
    }

    return 1 + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE + len;
}

int create_onion_packet_tcp(const Memory *mem, const Random *rng,
                            uint8_t *TOX_COUNTED_BY(max_packet_length) packet, uint16_t max_packet_length,
                            const Onion_Path *path, const IP_Port *dest,
                            const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length == 0 || length > ONION_MAX_DATA_SIZE
            || CRYPTO_NONCE_SIZE + SIZE_IPPORT + SEND_BASE * 2 + length > max_packet_length) {
        return -1;
    }

    const uint16_t step1_size = (uint16_t)(SIZE_IPPORT + length);
    uint8_t step1[ONION_MAX_PACKET_SIZE] = {0};

    ipport_pack(step1, dest);
    memcpy(step1 + SIZE_IPPORT, data, length);

    uint8_t nonce[CRYPTO_NONCE_SIZE] = {0};
    random_nonce(rng, nonce);

    const uint16_t step2_size = (uint16_t)(SIZE_IPPORT + SEND_BASE + length);
    uint8_t step2[ONION_MAX_PACKET_SIZE] = {0};
    ipport_pack(step2, &path->ip_port3);
    memcpy(step2 + SIZE_IPPORT, path->public_key3, CRYPTO_PUBLIC_KEY_SIZE);

    int len = encrypt_data_symmetric(mem, path->shared_key3, nonce, step1, step1_size,
                                     step2 + SIZE_IPPORT + CRYPTO_PUBLIC_KEY_SIZE);

    if (len != (int)(SIZE_IPPORT + length + CRYPTO_MAC_SIZE)) {
        return -1;
    }

    ipport_pack(packet + CRYPTO_NONCE_SIZE, &path->ip_port2);
    memcpy(packet + CRYPTO_NONCE_SIZE + SIZE_IPPORT, path->public_key2, CRYPTO_PUBLIC_KEY_SIZE);
    len = encrypt_data_symmetric(mem, path->shared_key2, nonce, step2, step2_size,
                                 packet + CRYPTO_NONCE_SIZE + SIZE_IPPORT + CRYPTO_PUBLIC_KEY_SIZE);

    if (len != (int)(SIZE_IPPORT + SEND_BASE + length + CRYPTO_MAC_SIZE)) {
        return -1;
    }

    memcpy(packet, nonce, CRYPTO_NONCE_SIZE);

    return CRYPTO_NONCE_SIZE + SIZE_IPPORT + CRYPTO_PUBLIC_KEY_SIZE + len;
}

int send_onion_response(const Logger *log, Networking_Core *net,
                        const IP_Port *dest, const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length,
                        const uint8_t ret[ONION_RETURN_3])
{
    if (length > ONION_RESPONSE_MAX_DATA_SIZE || length == 0) {
        return -1;
    }

    const uint16_t packet_size = (uint16_t)(1U + RETURN_3 + length);
    uint8_t packet[ONION_MAX_PACKET_SIZE] = {0};
    packet[0] = NET_PACKET_ONION_RECV_3;
    memcpy(packet + 1, ret, RETURN_3);
    memcpy(packet + 1 + RETURN_3, data, length);

    if (sendpacket(net, log, dest, packet, packet_size) != (int)packet_size) {
        return -1;
    }

    char ip_str[IP_NTOA_LEN] = {0};
    net_ip_ntoa(&dest->ip, ip_str, nullptr);
    const uint16_t port = net_ntohs(dest->port);
    LOGGER_TRACE(log, "forwarded onion RECV_3 to %s:%d (%02x in %02x, %d bytes)",
                 ip_str, port, data[0], packet[0], packet_size);
    return 0;
}

int onion_handle_send_initial(Onion *onion, const Logger *log, const Mono_Time *mono_time,
                              Networking_Core *net, const IP_Port *source,
                              const uint8_t *TOX_COUNTED_BY(length) packet, uint16_t length)
{
    if (length > ONION_MAX_PACKET_SIZE) {
        LOGGER_TRACE(log, "invalid initial onion packet length: %u (max: %u)",
                     length, (unsigned int)ONION_MAX_PACKET_SIZE);
        return 1;
    }

    if (length <= 1 + SEND_1) {
        LOGGER_TRACE(log, "initial onion packet cannot contain SEND_1 packet: %u <= %u",
                     length, (unsigned int)(1 + SEND_1));
        return 1;
    }

    change_symmetric_key(onion, mono_time);

    if (onion->shared_keys_1 == nullptr) {
        return 1;
    }

    const uint32_t nonce_start = 1;
    const uint32_t public_key_start = nonce_start + CRYPTO_NONCE_SIZE;
    const uint32_t ciphertext_start = public_key_start + CRYPTO_PUBLIC_KEY_SIZE;

    const uint32_t ciphertext_length = length - ciphertext_start;
    const uint32_t plaintext_length = ciphertext_length - CRYPTO_MAC_SIZE;

    uint8_t plain[ONION_MAX_PACKET_SIZE] = {0};
    const uint8_t *public_key = &packet[public_key_start];
    const uint8_t *shared_key = shared_key_cache_lookup(onion->shared_keys_1, log, mono_time, public_key);

    if (shared_key == nullptr) {
        LOGGER_TRACE(log, "shared onion key lookup failed for pk %02x%02x...",
                     public_key[0], public_key[1]);
        return 1;
    }

    const int len = decrypt_data_symmetric(
                        onion->mem, shared_key, &packet[nonce_start], &packet[ciphertext_start],
                        ciphertext_length, plain);

    if (len < 0 || (uint32_t)len != plaintext_length) {
        LOGGER_TRACE(log, "decrypt failed: %d != %u", len, plaintext_length);
        return 1;
    }

    const Destination dest = destination_udp(source);
    return onion_send_1(onion, log, net, plain, (uint16_t)len, &dest, packet + 1);
}

int onion_send_1(const Onion *onion, const Logger *log, Networking_Core *net,
                 const uint8_t *TOX_COUNTED_BY(len) plain, uint16_t len,
                 const Destination *source, const uint8_t nonce[CRYPTO_NONCE_SIZE])
{
    const uint16_t max_len = (uint16_t)(ONION_MAX_PACKET_SIZE + SIZE_IPPORT - (1 + CRYPTO_NONCE_SIZE + ONION_RETURN_1));
    if (len > max_len) {
        LOGGER_TRACE(log, "invalid SEND_1 length: %d > %d", len, max_len);
        return 1;
    }

    if (len <= SIZE_IPPORT + SEND_BASE * 2) {
        return 1;
    }

    IP_Port send_to = {0};

    if (ipport_unpack(&send_to, plain, len) == -1) {
        return 1;
    }

    if (!net_socket_family_compatible(net, log, &send_to, false)) {
        return 1;
    }

    uint8_t ip_port[SIZE_IPPORT] = {0};
    destination_pack(ip_port, source);

    uint8_t data[ONION_MAX_PACKET_SIZE] = {0};
    data[0] = NET_PACKET_ONION_SEND_1;
    memcpy(data + 1, nonce, CRYPTO_NONCE_SIZE);
    memcpy(data + 1 + CRYPTO_NONCE_SIZE, plain + SIZE_IPPORT, len - SIZE_IPPORT);
    uint16_t data_len = (uint16_t)(1 + CRYPTO_NONCE_SIZE + (len - SIZE_IPPORT));
    uint8_t *ret_part = data + data_len;
    random_nonce(onion->rng, ret_part);
    const int ret_len = encrypt_data_symmetric(onion->mem, onion->secret_symmetric_key, ret_part,
                        ip_port, SIZE_IPPORT, ret_part + CRYPTO_NONCE_SIZE);

    if (ret_len != SIZE_IPPORT + CRYPTO_MAC_SIZE) {
        return 1;
    }

    data_len += (uint16_t)(CRYPTO_NONCE_SIZE + ret_len);

    if (sendpacket(net, log, &send_to, data, data_len) != (int)data_len) {
        return 1;
    }

    char ip_str[IP_NTOA_LEN] = {0};
    net_ip_ntoa(&send_to.ip, ip_str, nullptr);
    const uint16_t port = net_ntohs(send_to.port);
    LOGGER_TRACE(log, "forwarded onion packet to %s:%d, level 1 (%02x in %02x, %d bytes)",
                 ip_str, port, plain[0], data[0], data_len);
    return 0;
}

int onion_handle_send_1(Onion *onion, const Logger *log, const Mono_Time *mono_time,
                        Networking_Core *net, const IP_Port *source,
                        const uint8_t *TOX_COUNTED_BY(length) packet, uint16_t length)
{
    if (length > ONION_MAX_PACKET_SIZE || length <= 1 + SEND_2) {
        return 1;
    }

    change_symmetric_key(onion, mono_time);

    if (onion->shared_keys_2 == nullptr) {
        return 1;
    }

    uint8_t plain[ONION_MAX_PACKET_SIZE] = {0};
    const uint8_t *public_key = packet + 1 + CRYPTO_NONCE_SIZE;
    const uint8_t *shared_key = shared_key_cache_lookup(onion->shared_keys_2, log, mono_time, public_key);

    if (shared_key == nullptr) {
        return 1;
    }

    int len = decrypt_data_symmetric(onion->mem, shared_key, packet + 1,
                                     packet + 1 + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE,
                                     length - (1 + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE + RETURN_1), plain);

    if (len != (int)(length - (1 + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE + RETURN_1 + CRYPTO_MAC_SIZE))) {
        return 1;
    }

    IP_Port send_to = {0};

    if (ipport_unpack(&send_to, plain, (unsigned int)len) == -1) {
        return 1;
    }

    if (!net_socket_family_compatible(net, log, &send_to, false)) {
        return 1;
    }

    uint8_t data[ONION_MAX_PACKET_SIZE] = {0};
    data[0] = NET_PACKET_ONION_SEND_2;
    memcpy(data + 1, packet + 1, CRYPTO_NONCE_SIZE);
    memcpy(data + 1 + CRYPTO_NONCE_SIZE, plain + SIZE_IPPORT, (size_t)len - SIZE_IPPORT);
    uint16_t data_len = (uint16_t)(1 + CRYPTO_NONCE_SIZE + (len - SIZE_IPPORT));
    uint8_t *ret_part = data + data_len;
    random_nonce(onion->rng, ret_part);
    uint8_t ret_data[RETURN_1 + SIZE_IPPORT] = {0};
    ipport_pack(ret_data, source);
    memcpy(ret_data + SIZE_IPPORT, packet + (length - RETURN_1), RETURN_1);
    len = encrypt_data_symmetric(onion->mem, onion->secret_symmetric_key, ret_part, ret_data, sizeof(ret_data),
                                 ret_part + CRYPTO_NONCE_SIZE);

    if (len != (int)(RETURN_2 - CRYPTO_NONCE_SIZE)) {
        return 1;
    }

    data_len += (uint16_t)(CRYPTO_NONCE_SIZE + len);

    if (sendpacket(net, log, &send_to, data, data_len) != (int)data_len) {
        return 1;
    }

    char ip_str[IP_NTOA_LEN] = {0};
    net_ip_ntoa(&send_to.ip, ip_str, nullptr);
    const uint16_t port = net_ntohs(send_to.port);
    LOGGER_TRACE(log, "forwarded onion packet to %s:%d, level 2 (%02x in %02x, %d bytes)",
                 ip_str, port, packet[0], data[0], data_len);
    return 0;
}

int onion_handle_send_2(Onion *onion, const Logger *log, const Mono_Time *mono_time,
                        Networking_Core *net, const IP_Port *source,
                        const uint8_t *TOX_COUNTED_BY(length) packet, uint16_t length)
{
    if (length > ONION_MAX_PACKET_SIZE || length <= 1 + SEND_3) {
        return 1;
    }

    change_symmetric_key(onion, mono_time);

    if (onion->shared_keys_3 == nullptr) {
        return 1;
    }

    uint8_t plain[ONION_MAX_PACKET_SIZE] = {0};
    const uint8_t *public_key = packet + 1 + CRYPTO_NONCE_SIZE;
    const uint8_t *shared_key = shared_key_cache_lookup(onion->shared_keys_3, log, mono_time, public_key);

    if (shared_key == nullptr) {
        return 1;
    }

    int len = decrypt_data_symmetric(onion->mem, shared_key, packet + 1,
                                     packet + 1 + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE,
                                     length - (1 + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE + RETURN_2), plain);

    if (len != (int)(length - (1 + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE + RETURN_2 + CRYPTO_MAC_SIZE))) {
        return 1;
    }

    if (len <= SIZE_IPPORT) {
        return 1;
    }

    const uint8_t packet_id = plain[SIZE_IPPORT];

    if (packet_id != NET_PACKET_ANNOUNCE_REQUEST && packet_id != NET_PACKET_ANNOUNCE_REQUEST_OLD &&
            packet_id != NET_PACKET_ONION_DATA_REQUEST) {
        return 1;
    }

    IP_Port send_to = {0};

    if (ipport_unpack(&send_to, plain, (unsigned int)len) == -1) {
        return 1;
    }

    if (!net_socket_family_compatible(net, log, &send_to, false)) {
        return 1;
    }

    uint8_t data[ONION_MAX_PACKET_SIZE] = {0};
    memcpy(data, plain + SIZE_IPPORT, (size_t)len - SIZE_IPPORT);
    uint16_t data_len = (uint16_t)(len - SIZE_IPPORT);
    uint8_t *ret_part = data + data_len;
    random_nonce(onion->rng, ret_part);
    uint8_t ret_data[RETURN_2 + SIZE_IPPORT] = {0};
    ipport_pack(ret_data, source);
    memcpy(ret_data + SIZE_IPPORT, packet + (length - RETURN_2), RETURN_2);
    len = encrypt_data_symmetric(onion->mem, onion->secret_symmetric_key, ret_part, ret_data, sizeof(ret_data),
                                 ret_part + CRYPTO_NONCE_SIZE);

    if (len != (int)(RETURN_3 - CRYPTO_NONCE_SIZE)) {
        return 1;
    }

    data_len += (uint16_t)RETURN_3;

    if (sendpacket(net, log, &send_to, data, data_len) != (int)data_len) {
        return 1;
    }

    char ip_str[IP_NTOA_LEN] = {0};
    net_ip_ntoa(&send_to.ip, ip_str, nullptr);
    const uint16_t port = net_ntohs(send_to.port);
    LOGGER_TRACE(log, "forwarded onion packet to %s:%d, level 3 (%02x in %02x, %d bytes)",
                 ip_str, port, packet[0], data[0], data_len);
    return 0;
}

int onion_handle_recv_3(const Onion *onion, const Logger *log, Networking_Core *net,
                        const IP_Port *source, const uint8_t *TOX_COUNTED_BY(length) packet, uint16_t length)
{
    (void)source;
    if (length > ONION_MAX_PACKET_SIZE || length <= 1 + RETURN_3) {
        return 1;
    }

    const uint8_t packet_id = packet[1 + RETURN_3];

    if (packet_id != NET_PACKET_ANNOUNCE_RESPONSE && packet_id != NET_PACKET_ANNOUNCE_RESPONSE_OLD &&
            packet_id != NET_PACKET_ONION_DATA_RESPONSE) {
        return 1;
    }

    uint8_t plain[SIZE_IPPORT + RETURN_2] = {0};
    const int len = decrypt_data_symmetric(onion->mem, onion->secret_symmetric_key,
                                           packet + 1, packet + 1 + CRYPTO_NONCE_SIZE,
                                           SIZE_IPPORT + RETURN_2 + CRYPTO_MAC_SIZE, plain);

    if (len < 0 || (uint32_t)len != sizeof(plain)) {
        return 1;
    }

    IP_Port send_to = {0};

    if (ipport_unpack(&send_to, plain, (unsigned int)len) == -1) {
        LOGGER_DEBUG(log, "failed to unpack IP/Port");
        return 1;
    }

    uint8_t data[ONION_MAX_PACKET_SIZE] = {0};
    data[0] = NET_PACKET_ONION_RECV_2;
    memcpy(data + 1, plain + SIZE_IPPORT, RETURN_2);
    memcpy(data + 1 + RETURN_2, packet + 1 + RETURN_3, length - (1 + RETURN_3));
    const uint16_t data_len = (uint16_t)(1 + RETURN_2 + (length - (1 + RETURN_3)));

    if (sendpacket(net, log, &send_to, data, data_len) != (int)data_len) {
        return 1;
    }

    char ip_str[IP_NTOA_LEN] = {0};
    net_ip_ntoa(&send_to.ip, ip_str, nullptr);
    const uint16_t port = net_ntohs(send_to.port);
    LOGGER_TRACE(log, "forwarded onion RECV_2 to %s:%d (%02x in %02x, %d bytes)",
                 ip_str, port, packet[0], data[0], data_len);
    return 0;
}

int onion_handle_recv_2(const Onion *onion, const Logger *log, Networking_Core *net,
                        const IP_Port *source, const uint8_t *TOX_COUNTED_BY(length) packet, uint16_t length)
{
    (void)source;
    if (length > ONION_MAX_PACKET_SIZE || length <= 1 + RETURN_2) {
        return 1;
    }

    const uint8_t packet_id = packet[1 + RETURN_2];

    if (packet_id != NET_PACKET_ANNOUNCE_RESPONSE && packet_id != NET_PACKET_ANNOUNCE_RESPONSE_OLD &&
            packet_id != NET_PACKET_ONION_DATA_RESPONSE) {
        return 1;
    }

    uint8_t plain[SIZE_IPPORT + RETURN_1] = {0};
    const int len = decrypt_data_symmetric(onion->mem, onion->secret_symmetric_key,
                                           packet + 1, packet + 1 + CRYPTO_NONCE_SIZE,
                                           SIZE_IPPORT + RETURN_1 + CRYPTO_MAC_SIZE, plain);

    if (len < 0 || (uint32_t)len != sizeof(plain)) {
        return 1;
    }

    IP_Port send_to = {0};

    if (ipport_unpack(&send_to, plain, (unsigned int)len) == -1) {
        return 1;
    }

    uint8_t data[ONION_MAX_PACKET_SIZE] = {0};
    data[0] = NET_PACKET_ONION_RECV_1;
    memcpy(data + 1, plain + SIZE_IPPORT, RETURN_1);
    memcpy(data + 1 + RETURN_1, packet + 1 + RETURN_2, length - (1 + RETURN_2));
    const uint16_t data_len = (uint16_t)(1 + RETURN_1 + (length - (1 + RETURN_2)));

    if (sendpacket(net, log, &send_to, data, data_len) != (int)data_len) {
        return 1;
    }

    char ip_str[IP_NTOA_LEN] = {0};
    net_ip_ntoa(&send_to.ip, ip_str, nullptr);
    const uint16_t port = net_ntohs(send_to.port);
    LOGGER_TRACE(log, "forwarded onion RECV_1 to %s:%d (%02x in %02x, %d bytes)",
                 ip_str, port, packet[0], data[0], data_len);
    return 0;
}

int onion_handle_recv_1(const Onion *onion, const Logger *log, Networking_Core *net,
                        const IP_Port *source, const uint8_t *TOX_COUNTED_BY(length) packet, uint16_t length,
                        Onion_Recv1_Tcp *out_tcp)
{
    (void)source;
    if (out_tcp != nullptr) {
        memset(out_tcp, 0, sizeof(*out_tcp));
    }

    if (length > ONION_MAX_PACKET_SIZE || length <= 1 + RETURN_1) {
        return 1;
    }

    const uint8_t packet_id = packet[1 + RETURN_1];

    if (packet_id != NET_PACKET_ANNOUNCE_RESPONSE && packet_id != NET_PACKET_ANNOUNCE_RESPONSE_OLD &&
            packet_id != NET_PACKET_ONION_DATA_RESPONSE) {
        return 1;
    }

    uint8_t plain[SIZE_IPPORT] = {0};
    const int len = decrypt_data_symmetric(onion->mem, onion->secret_symmetric_key,
                                           packet + 1, packet + 1 + CRYPTO_NONCE_SIZE,
                                           SIZE_IPPORT + CRYPTO_MAC_SIZE, plain);

    if (len < 0 || (uint32_t)len != SIZE_IPPORT) {
        return 1;
    }

    Destination send_to = {0};

    if (destination_unpack(&send_to, plain, (unsigned int)len) == -1) {
        LOGGER_DEBUG(log, "failed to unpack IP/Port");
        return 1;
    }

    const uint16_t data_len = (uint16_t)(length - (1 + RETURN_1));

    if (send_to.type != DESTINATION_TYPE_UDP) {
        if (out_tcp == nullptr) {
            return 1;
        }
        out_tcp->is_tcp = true;
        out_tcp->dest = send_to;
        out_tcp->data_len = data_len;
        memcpy(out_tcp->data, packet + (1 + RETURN_1), data_len);
        return 0;
    }

    const IP_Port udp_dest = send_to.value.udp;
    if (sendpacket(net, log, &udp_dest, packet + (1 + RETURN_1), data_len) != (int)data_len) {
        return 1;
    }

    return 0;
}

Onion *TOX_OWNED _Nullable new_onion(
    const Logger *log, const Memory *TOX_STATIC mem, const Memory *secure_mem,
    const Mono_Time *mono_time, const Random *TOX_STATIC rng, const DHT *dht)
{
    Onion *onion = (Onion *)calloc(1, sizeof(Onion));

    if (onion == nullptr) {
        return nullptr;
    }

    const uint8_t *secret_key = dht_get_self_secret_key(dht);
    onion->shared_keys_1 = shared_key_cache_new(log, mono_time, mem, secure_mem, secret_key, KEYS_TIMEOUT, MAX_KEYS_PER_SLOT);
    onion->shared_keys_2 = shared_key_cache_new(log, mono_time, mem, secure_mem, secret_key, KEYS_TIMEOUT, MAX_KEYS_PER_SLOT);
    onion->shared_keys_3 = shared_key_cache_new(log, mono_time, mem, secure_mem, secret_key, KEYS_TIMEOUT, MAX_KEYS_PER_SLOT);

    if (onion->shared_keys_1 == nullptr || onion->shared_keys_2 == nullptr || onion->shared_keys_3 == nullptr) {
        kill_onion(onion);
        return nullptr;
    }

    onion->rng = rng;
    onion->mem = mem;
    new_symmetric_key(rng, onion->secret_symmetric_key);
    onion->timestamp = mono_time_get(mono_time);

    return onion;
}

void kill_onion(Onion *TOX_OWNED _Nullable onion)
{
    if (onion == nullptr) {
        return;
    }

    crypto_memzero(onion->secret_symmetric_key, sizeof(onion->secret_symmetric_key));

    shared_key_cache_free(TOX_TAKE(onion->shared_keys_1));
    shared_key_cache_free(TOX_TAKE(onion->shared_keys_2));
    shared_key_cache_free(TOX_TAKE(onion->shared_keys_3));

    free(onion);
}

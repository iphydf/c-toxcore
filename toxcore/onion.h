/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013 Tox project.
 */

/**
 * Implementation of the onion part of docs/Prevent_Tracking.txt
 */
#ifndef C_TOXCORE_TOXCORE_ONION_H
#define C_TOXCORE_TOXCORE_ONION_H

#include <stdint.h>

#include "DHT.h"
#include "attributes.h"
#include "crypto_core.h"
#include "logger.h"
#include "mem.h"
#include "mono_time.h"
#include "net.h"
#include "network.h"
#include "rng.h"
#include "shared_key_cache.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct Onion Onion;

#define ONION_MAX_PACKET_SIZE 1400U

#define ONION_RETURN_1 (CRYPTO_NONCE_SIZE + SIZE_IPPORT + CRYPTO_MAC_SIZE)
#define ONION_RETURN_2 (CRYPTO_NONCE_SIZE + SIZE_IPPORT + CRYPTO_MAC_SIZE + ONION_RETURN_1)
#define ONION_RETURN_3 (CRYPTO_NONCE_SIZE + SIZE_IPPORT + CRYPTO_MAC_SIZE + ONION_RETURN_2)

#define ONION_SEND_BASE (CRYPTO_PUBLIC_KEY_SIZE + SIZE_IPPORT + CRYPTO_MAC_SIZE)
#define ONION_SEND_3 (CRYPTO_NONCE_SIZE + ONION_SEND_BASE + ONION_RETURN_2)
#define ONION_SEND_2 (CRYPTO_NONCE_SIZE + ONION_SEND_BASE * 2 + ONION_RETURN_1)
#define ONION_SEND_1 (CRYPTO_NONCE_SIZE + ONION_SEND_BASE * 3)

#define ONION_MAX_DATA_SIZE (ONION_MAX_PACKET_SIZE - (ONION_SEND_1 + 1))
#define ONION_RESPONSE_MAX_DATA_SIZE (ONION_MAX_PACKET_SIZE - (1 + ONION_RETURN_3))

#define ONION_PATH_LENGTH 3U

typedef struct Onion_Path {
    uint8_t shared_key1[CRYPTO_SHARED_KEY_SIZE];
    uint8_t shared_key2[CRYPTO_SHARED_KEY_SIZE];
    uint8_t shared_key3[CRYPTO_SHARED_KEY_SIZE];

    uint8_t public_key1[CRYPTO_PUBLIC_KEY_SIZE];
    uint8_t public_key2[CRYPTO_PUBLIC_KEY_SIZE];
    uint8_t public_key3[CRYPTO_PUBLIC_KEY_SIZE];

    Destination dest1;
    uint8_t node_public_key1[CRYPTO_PUBLIC_KEY_SIZE];

    IP_Port ip_port2;
    uint8_t node_public_key2[CRYPTO_PUBLIC_KEY_SIZE];

    IP_Port ip_port3;
    uint8_t node_public_key3[CRYPTO_PUBLIC_KEY_SIZE];

    uint32_t path_num;
} Onion_Path;

typedef struct Onion_Recv1_Tcp {
    bool is_tcp;
    Destination dest;
    uint16_t data_len;
    uint8_t data[ONION_MAX_PACKET_SIZE];
} Onion_Recv1_Tcp;

int create_onion_path(const Random *_Nonnull rng, const DHT *_Nonnull dht,
                      Onion_Path *_Nonnull new_path,
                      const Node_format nodes[_Nonnull ONION_PATH_LENGTH]);

int onion_path_to_nodes(Node_format *_Nonnull TOX_COUNTED_BY(num_nodes) nodes,
                        unsigned int num_nodes, const Onion_Path *_Nonnull path);

int create_onion_packet(const Memory *_Nonnull mem, const Random *_Nonnull rng,
                        uint8_t *_Nonnull TOX_COUNTED_BY(max_packet_length) packet, uint16_t max_packet_length,
                        const Onion_Path *_Nonnull path, const IP_Port *_Nonnull dest,
                        const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length);

int create_onion_packet_tcp(const Memory *_Nonnull mem, const Random *_Nonnull rng,
                            uint8_t *_Nonnull TOX_COUNTED_BY(max_packet_length) packet, uint16_t max_packet_length,
                            const Onion_Path *_Nonnull path, const IP_Port *_Nonnull dest,
                            const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length);

int send_onion_response(const Logger *_Nonnull log, Networking_Core *_Nonnull net,
                        const IP_Port *_Nonnull dest,
                        const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length,
                        const uint8_t ret[_Nonnull ONION_RETURN_3]);

int onion_send_1(const Onion *_Nonnull onion, const Logger *_Nonnull log, Networking_Core *_Nonnull net,
                 const uint8_t *_Nonnull TOX_COUNTED_BY(len) plain, uint16_t len,
                 const Destination *_Nonnull source, const uint8_t nonce[_Nonnull CRYPTO_NONCE_SIZE]);

int onion_handle_send_initial(Onion *_Nonnull onion, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
                              Networking_Core *_Nonnull net, const IP_Port *_Nonnull source,
                              const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length);

int onion_handle_send_1(Onion *_Nonnull onion, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
                        Networking_Core *_Nonnull net, const IP_Port *_Nonnull source,
                        const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length);

int onion_handle_send_2(Onion *_Nonnull onion, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
                        Networking_Core *_Nonnull net, const IP_Port *_Nonnull source,
                        const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length);

int onion_handle_recv_3(const Onion *_Nonnull onion, const Logger *_Nonnull log,
                        Networking_Core *_Nonnull net, const IP_Port *_Nonnull source,
                        const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length);

int onion_handle_recv_2(const Onion *_Nonnull onion, const Logger *_Nonnull log,
                        Networking_Core *_Nonnull net, const IP_Port *_Nonnull source,
                        const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length);

int onion_handle_recv_1(const Onion *_Nonnull onion, const Logger *_Nonnull log,
                        Networking_Core *_Nonnull net, const IP_Port *_Nonnull source,
                        const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length,
                        Onion_Recv1_Tcp *_Nullable out_tcp);

Onion *TOX_OWNED _Nullable new_onion(
    const Logger *_Nonnull log, const Memory *TOX_STATIC _Nonnull mem, const Memory *_Nonnull secure_mem,
    const Mono_Time *_Nonnull mono_time, const Random *TOX_STATIC _Nonnull rng, const DHT *_Nonnull dht);

void kill_onion(Onion *TOX_OWNED _Nullable onion);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_ONION_H */

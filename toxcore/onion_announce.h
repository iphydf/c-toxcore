/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013 Tox project.
 */

/**
 * Implementation of the announce part of docs/Prevent_Tracking.txt
 */
#ifndef C_TOXCORE_TOXCORE_ONION_ANNOUNCE_H
#define C_TOXCORE_TOXCORE_ONION_ANNOUNCE_H

#include <stdbool.h>
#include <stdint.h>

#include "DHT.h"
#include "attributes.h"
#include "crypto_core.h"
#include "logger.h"
#include "mem.h"
#include "mono_time.h"
#include "net.h"
#include "network.h"
#include "onion.h"
#include "rng.h"
#include "timed_auth.h"

#define ONION_ANNOUNCE_MAX_ENTRIES 160U
#define ONION_ANNOUNCE_TIMEOUT 300U
#define ONION_PING_ID_SIZE TIMED_AUTH_SIZE
#define ONION_MAX_EXTRA_DATA_SIZE 136U

#define ONION_ANNOUNCE_SENDBACK_DATA_LENGTH (sizeof(uint64_t))

#define MAX_SENT_GC_NODES 1U
#define ONION_ANNOUNCE_REQUEST_MIN_SIZE (1U + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE + ONION_PING_ID_SIZE + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_PUBLIC_KEY_SIZE + ONION_ANNOUNCE_SENDBACK_DATA_LENGTH + CRYPTO_MAC_SIZE)
#define ONION_ANNOUNCE_REQUEST_MAX_SIZE (ONION_ANNOUNCE_REQUEST_MIN_SIZE + ONION_MAX_EXTRA_DATA_SIZE)

#define ONION_ANNOUNCE_RESPONSE_MIN_SIZE (2U + ONION_ANNOUNCE_SENDBACK_DATA_LENGTH + CRYPTO_NONCE_SIZE + ONION_PING_ID_SIZE + CRYPTO_MAC_SIZE)
#define ONION_ANNOUNCE_RESPONSE_MAX_SIZE (ONION_ANNOUNCE_RESPONSE_MIN_SIZE + ONION_MAX_EXTRA_DATA_SIZE * MAX_SENT_NODES)

/* TODO: DEPRECATE */
#define ONION_ANNOUNCE_REQUEST_SIZE (1U + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE + ONION_PING_ID_SIZE + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_PUBLIC_KEY_SIZE + ONION_ANNOUNCE_SENDBACK_DATA_LENGTH + CRYPTO_MAC_SIZE)

#define ONION_DATA_RESPONSE_MIN_SIZE (1U + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_MAC_SIZE)

#define ONION_DATA_REQUEST_MIN_SIZE (1U + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_MAC_SIZE)
#define MAX_DATA_REQUEST_SIZE (ONION_MAX_DATA_SIZE - ONION_DATA_REQUEST_MIN_SIZE)

#define ONION_DATA_IN_RESPONSE_MIN_SIZE (CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_MAC_SIZE)
#define ONION_CLIENT_MAX_DATA_SIZE (MAX_DATA_REQUEST_SIZE - ONION_DATA_IN_RESPONSE_MIN_SIZE)

#define ONION_ANNOUNCE_RESPONSE_PREFIX_MAX (1U + ONION_PING_ID_SIZE + 1U + MAX_SENT_NODES * PACKED_NODE_SIZE_IP6)

#ifdef __cplusplus
extern "C" {
#endif

typedef struct Onion_Announce Onion_Announce;

/**
 * Pending GCA announce response awaiting extra-data packing by group_onion_announce.
 * Value-only struct (no pointers).
 */
typedef struct Onion_Announce_Pending {
    bool active;
    uint8_t shared_key[CRYPTO_SHARED_KEY_SIZE];
    uint8_t sendback[ONION_ANNOUNCE_SENDBACK_DATA_LENGTH];
    uint8_t ret[ONION_RETURN_3];
    uint8_t response_packet_id;
    uint8_t num_nodes;
    uint16_t response_prefix_len;
    uint8_t response_prefix[ONION_ANNOUNCE_RESPONSE_PREFIX_MAX];
    uint16_t extra_in_len;
    uint8_t extra_in[ONION_MAX_EXTRA_DATA_SIZE];
} Onion_Announce_Pending;

/** These two are not public; they are for tests only! */
uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(CRYPTO_PUBLIC_KEY_SIZE) onion_announce_entry_public_key(
    Onion_Announce *_Nonnull onion_a, uint32_t entry);
void onion_announce_entry_set_time(Onion_Announce *_Nonnull onion_a, uint32_t entry, uint64_t announce_time);

int create_announce_request(const Memory *_Nonnull mem, const Random *_Nonnull rng,
                            uint8_t *_Nonnull TOX_COUNTED_BY(max_packet_length) packet, uint16_t max_packet_length,
                            const uint8_t dest_client_id[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                            const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                            const uint8_t secret_key[_Nonnull CRYPTO_SECRET_KEY_SIZE],
                            const uint8_t ping_id[_Nonnull ONION_PING_ID_SIZE],
                            const uint8_t client_id[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                            const uint8_t data_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                            uint64_t sendback_data);

int create_data_request(const Memory *_Nonnull mem, const Random *_Nonnull rng,
                        uint8_t *_Nonnull TOX_COUNTED_BY(max_packet_length) packet, uint16_t max_packet_length,
                        const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                        const uint8_t encrypt_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                        const uint8_t nonce[_Nonnull CRYPTO_NONCE_SIZE],
                        const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length);

int send_announce_request(const Logger *_Nonnull log, const Memory *_Nonnull mem, Networking_Core *_Nonnull net,
                          const Random *_Nonnull rng, const Onion_Path *_Nonnull path,
                          const Node_format *_Nonnull dest,
                          const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                          const uint8_t secret_key[_Nonnull CRYPTO_SECRET_KEY_SIZE],
                          const uint8_t ping_id[_Nonnull ONION_PING_ID_SIZE],
                          const uint8_t client_id[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                          const uint8_t data_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                          uint64_t sendback_data);

int send_data_request(const Logger *_Nonnull log, const Memory *_Nonnull mem, Networking_Core *_Nonnull net,
                      const Random *_Nonnull rng, const Onion_Path *_Nonnull path,
                      const IP_Port *_Nonnull dest,
                      const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                      const uint8_t encrypt_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                      const uint8_t nonce[_Nonnull CRYPTO_NONCE_SIZE],
                      const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length);

/**
 * Handle NET_PACKET_ANNOUNCE_REQUEST.
 * If the request carries GCA extra data and `out_pending` is non-null, populates
 * `out_pending` (`out_pending->active = true`) and returns 0 so the caller can
 * pack group announces and call `onion_announce_finish_response`.
 * Otherwise sends the response directly and returns 0 on success, 1 on failure.
 */
int onion_announce_handle_announce_request(
    Onion_Announce *_Nonnull onion_a, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
    const DHT *_Nonnull dht, Networking_Core *_Nonnull net, const IP_Port *_Nonnull source,
    const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length,
    Onion_Announce_Pending *_Nullable out_pending);

int onion_announce_finish_response(
    const Onion_Announce *_Nonnull onion_a, const Logger *_Nonnull log, Networking_Core *_Nonnull net,
    const IP_Port *_Nonnull source, const Onion_Announce_Pending *_Nonnull pending,
    const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(extra_len) extra_data, uint16_t extra_len);

int onion_announce_handle_announce_request_old(
    Onion_Announce *_Nonnull onion_a, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
    const DHT *_Nonnull dht, Networking_Core *_Nonnull net, const IP_Port *_Nonnull source,
    const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length);

int onion_announce_handle_data_request(
    const Onion_Announce *_Nonnull onion_a, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
    Networking_Core *_Nonnull net, const IP_Port *_Nonnull source,
    const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length);

Onion_Announce *TOX_OWNED _Nullable new_onion_announce(
    const Logger *_Nonnull log, const Memory *TOX_STATIC _Nonnull mem, const Memory *_Nonnull secure_mem,
    const Random *TOX_STATIC _Nonnull rng, const Mono_Time *_Nonnull mono_time, const DHT *_Nonnull dht);

void kill_onion_announce(Onion_Announce *TOX_OWNED _Nullable onion_a);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_ONION_ANNOUNCE_H */

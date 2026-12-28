/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2020-2026 The TokTok team.
 */

#ifndef C_TOXCORE_TOXCORE_ANNOUNCE_H
#define C_TOXCORE_TOXCORE_ANNOUNCE_H

#include <stdbool.h>
#include <stdint.h>

#include "DHT.h"
#include "attributes.h"
#include "crypto_core.h"
#include "forwarding.h"
#include "logger.h"
#include "mem.h"
#include "mono_time.h"
#include "network.h"
#include "rng.h"

#define MAX_ANNOUNCEMENT_SIZE 512U

#ifdef __cplusplus
extern "C" {
#endif

uint8_t announce_response_of_request_type(uint8_t request_type);

typedef struct Announcements Announcements;

Announcements *TOX_OWNED _Nullable new_announcements(
    const Logger *_Nonnull log, const Memory *TOX_STATIC _Nonnull mem, const Memory *_Nonnull secure_mem,
    const Random *TOX_STATIC _Nonnull rng, const Mono_Time *_Nonnull mono_time, const DHT *_Nonnull dht);

/**
 * @brief If data is stored for `data_public_key`, copy it into `out_data` (if non-null)
 * and set `*out_length` (if non-null).
 *
 * @return true if data is stored, false otherwise.
 */
bool announce_get_stored_data(const Announcements *_Nonnull announce, const Mono_Time *_Nonnull mono_time,
                              const uint8_t data_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                              uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(MAX_ANNOUNCEMENT_SIZE) out_data,
                              uint16_t *_Nullable out_length);

void announce_set_synch_offset(Announcements *_Nonnull announce, int32_t synch_offset);

void announce_handle_forwarded_request(
    Announcements *_Nonnull announce, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
    DHT *_Nonnull dht, Networking_Core *_Nonnull net, const IP_Port *_Nonnull forwarder,
    const uint8_t *_Nonnull TOX_COUNTED_BY(sendback_length) sendback, uint16_t sendback_length,
    const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length);

int announce_handle_dht_request(
    Announcements *_Nonnull announce, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
    DHT *_Nonnull dht, Networking_Core *_Nonnull net, const IP_Port *_Nonnull source,
    const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length);

void kill_announcements(Announcements *TOX_OWNED _Nullable announce);

/* The declarations below are not public, they are exposed only for tests. */

/** @private */
uint16_t announce_get_bucketnum(const uint8_t base[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                const uint8_t pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);

/** @private */
bool announce_store_data(Announcements *_Nonnull announce, const Mono_Time *_Nonnull mono_time,
                         const uint8_t data_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                         const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data,
                         uint32_t length, uint32_t timeout);

/** @private */
#define MAX_MAX_ANNOUNCEMENT_TIMEOUT 900U
#define MIN_MAX_ANNOUNCEMENT_TIMEOUT 10U
#define MAX_ANNOUNCEMENT_TIMEOUT_UPTIME_RATIO 4U

/** @private */
#define ANNOUNCE_BUCKET_SIZE 8U
#define ANNOUNCE_BUCKET_PREFIX_LENGTH 5U
#define ANNOUNCE_BUCKETS 32U

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_ANNOUNCE_H */

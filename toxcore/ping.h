/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013 Tox project.
 * Copyright © 2013 plutooo
 */

/**
 * Buffered pinging using cyclic arrays.
 */
#ifndef C_TOXCORE_TOXCORE_PING_H
#define C_TOXCORE_TOXCORE_PING_H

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

#ifdef __cplusplus
extern "C" {
#endif

typedef struct Ping Ping;

Ping *TOX_OWNED _Nullable ping_new(const Memory *TOX_STATIC _Nonnull mem, const Random *TOX_STATIC _Nonnull rng);

void ping_kill(const Memory *_Nonnull mem, Ping *TOX_OWNED _Nullable ping);

int32_t ping_add(Ping *_Nonnull ping, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
                 DHT *_Nonnull dht, Networking_Core *_Nonnull net,
                 const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE], const IP_Port *_Nonnull ip_port);

void ping_iterate(Ping *_Nonnull ping, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
                  DHT *_Nonnull dht, Networking_Core *_Nonnull net);

void ping_send_request(Ping *_Nonnull ping, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
                       DHT *_Nonnull dht, Networking_Core *_Nonnull net,
                       const IP_Port *_Nonnull ipp, const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);

int ping_handle_request(Ping *_Nonnull ping, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
                        DHT *_Nonnull dht, Networking_Core *_Nonnull net,
                        const IP_Port *_Nonnull source,
                        const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length);

int ping_handle_response(Ping *_Nonnull ping, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
                         DHT *_Nonnull dht, Networking_Core *_Nonnull net,
                         const IP_Port *_Nonnull source,
                         const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length,
                         DHT_Found_Ip_List *_Nullable out_found);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_PING_H */

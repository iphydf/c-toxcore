/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2020 The TokTok team.
 * Copyright © 2015 Tox project.
 */

#ifndef C_TOXCORE_TOXCORE_GROUP_ONION_ANNOUNCE_H
#define C_TOXCORE_TOXCORE_GROUP_ONION_ANNOUNCE_H

#include <stdint.h>

#include "attributes.h"
#include "crypto_core.h"
#include "group_announce.h"
#include "logger.h"
#include "mem.h"
#include "mono_time.h"
#include "network.h"
#include "onion_announce.h"
#include "rng.h"

#ifdef __cplusplus
extern "C" {
#endif

#define GCA_ANNOUNCE_RESPONSE_MAX_SIZE \
    (ONION_ANNOUNCE_RESPONSE_MIN_SIZE \
     + 1U \
     + MAX_SENT_NODES * PACKED_NODE_SIZE_IP6 \
     + GCA_MAX_SENT_ANNOUNCES * GCA_ANNOUNCE_MAX_SIZE)

/**
 * Complete a pending GCA onion announce request by registering the peer's group
 * announce in `group_announce`, packing peer announces, and sending the response.
 */
int gca_onion_finish_announce(GC_Announces_List *_Nonnull group_announce,
                              const Onion_Announce *_Nonnull onion_a,
                              const Logger *_Nonnull log, const Memory *_Nonnull mem,
                              const Mono_Time *_Nonnull mono_time, Networking_Core *_Nonnull net,
                              const IP_Port *_Nonnull source,
                              const Onion_Announce_Pending *_Nonnull pending);

int create_gca_announce_request(const Memory *_Nonnull mem, const Random *_Nonnull rng,
                                uint8_t *_Nonnull TOX_COUNTED_BY(max_packet_length) packet, uint16_t max_packet_length,
                                const uint8_t dest_client_id[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                const uint8_t secret_key[_Nonnull CRYPTO_SECRET_KEY_SIZE],
                                const uint8_t ping_id[_Nonnull ONION_PING_ID_SIZE],
                                const uint8_t client_id[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                const uint8_t data_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                uint64_t sendback_data,
                                const uint8_t *_Nonnull TOX_COUNTED_BY(gc_data_length) gc_data, uint16_t gc_data_length);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_GROUP_ONION_ANNOUNCE_H */

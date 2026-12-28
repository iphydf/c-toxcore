/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013-2015 Tox project.
 */
#ifndef C_TOXCORE_TOXAV_BWCONTROLLER_H
#define C_TOXCORE_TOXAV_BWCONTROLLER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../toxcore/attributes.h"
#include "../toxcore/logger.h"
#include "../toxcore/mono_time.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BWC_PACKET_ID 196U

/** Size of a packet. It has the packet id and the numbers of lost and received bytes. */
#define BWC_PACKET_SIZE (1U + 2U * sizeof(uint32_t))

typedef struct BWController BWController;

BWController *TOX_OWNED _Nullable bwc_new(const Logger *_Nonnull log, uint32_t friendnumber,
        const Mono_Time *_Nonnull mono_time);

void bwc_kill(BWController *TOX_OWNED _Nullable bwc);

/**
 * Record lost bytes. Returns true and fills `out_packet` when an update packet
 * should be sent to the peer.
 */
bool bwc_add_lost(BWController *_Nullable bwc, const Logger *_Nonnull log,
                  const Mono_Time *_Nonnull mono_time, uint32_t bytes_lost,
                  uint8_t out_packet[_Nonnull BWC_PACKET_SIZE]);

/**
 * Record received bytes. Returns true and fills `out_packet` when an update
 * packet should be sent to the peer.
 */
bool bwc_add_recv(BWController *_Nullable bwc, const Logger *_Nonnull log,
                  const Mono_Time *_Nonnull mono_time, uint32_t recv_bytes,
                  uint8_t out_packet[_Nonnull BWC_PACKET_SIZE]);

/**
 * Process an incoming BWC packet. Returns true and sets `*out_loss` when a loss
 * report should be delivered to the caller.
 */
bool bwc_handle_packet(BWController *_Nullable bwc, const Logger *_Nonnull log,
                       const Mono_Time *_Nonnull mono_time,
                       const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, size_t length,
                       float *_Nonnull out_loss);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXAV_BWCONTROLLER_H */

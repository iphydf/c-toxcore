/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013-2015 Tox project.
 */
#include "bwcontroller.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include "../toxcore/ccompat.h"
#include "../toxcore/logger.h"
#include "../toxcore/mono_time.h"
#include "../toxcore/net.h"
#include "../toxcore/util.h"

#define BWC_SEND_INTERVAL_MS 950U     // 0.95s
#define BWC_AVG_LOSS_OVER_CYCLES_COUNT 30U

typedef struct BWCCycle {
    uint32_t last_recv_timestamp; /* Last recv update time stamp */
    uint32_t last_sent_timestamp; /* Last sent update time stamp */
    uint32_t last_refresh_timestamp; /* Last refresh time stamp */

    uint32_t lost;
    uint32_t recv;
} BWCCycle;

struct BWController {
    uint32_t friend_number;

    BWCCycle cycle;

    uint32_t packet_loss_counted_cycles;
    bool bwc_receive_active; /* if this is set to false then incoming bwc packets will not be processed */
};

struct BWCMessage {
    uint32_t lost;
    uint32_t recv;
};

static bool build_update(BWController *_Nonnull bwc, const Logger *_Nonnull log,
                         const Mono_Time *_Nonnull mono_time,
                         uint8_t out_packet[_Nonnull BWC_PACKET_SIZE])
{
    bool send_now = false;

    if (bwc->packet_loss_counted_cycles > BWC_AVG_LOSS_OVER_CYCLES_COUNT &&
            (uint32_t)current_time_monotonic(mono_time) - bwc->cycle.last_sent_timestamp > BWC_SEND_INTERVAL_MS) {
        bwc->packet_loss_counted_cycles = 0;

        if (bwc->cycle.lost != 0) {
            LOGGER_DEBUG(log, "BWC friend %u sent update rcv: %u lost: %u percent: %f %%",
                         bwc->friend_number, bwc->cycle.recv, bwc->cycle.lost,
                         ((double)bwc->cycle.lost / ((double)bwc->cycle.recv + (double)bwc->cycle.lost)) * 100.0);
            size_t offset = 0;

            out_packet[offset] = (uint8_t)BWC_PACKET_ID; // set packet ID
            ++offset;

            offset += net_pack_u32(&out_packet[offset], bwc->cycle.lost);
            offset += net_pack_u32(&out_packet[offset], bwc->cycle.recv);
            assert(offset == BWC_PACKET_SIZE);
            send_now = true;
        }

        bwc->cycle.last_sent_timestamp = (uint32_t)current_time_monotonic(mono_time);
        bwc->cycle.lost = 0;
        bwc->cycle.recv = 0;
    }

    return send_now;
}

BWController *TOX_OWNED bwc_new(const Logger *log, uint32_t friendnumber, const Mono_Time *mono_time)
{
    BWController *retu = (BWController *)calloc(1, sizeof(BWController));

    if (retu == nullptr) {
        return nullptr;
    }

    LOGGER_DEBUG(log, "Creating bandwidth controller for friend %u", friendnumber);

    retu->friend_number = friendnumber;
    const uint32_t now = (uint32_t)current_time_monotonic(mono_time);
    retu->cycle.last_sent_timestamp = now;
    retu->cycle.last_refresh_timestamp = now;
    retu->bwc_receive_active = true;
    retu->cycle.lost = 0;
    retu->cycle.recv = 0;
    retu->packet_loss_counted_cycles = 0;

    return retu;
}

void bwc_kill(BWController *TOX_OWNED bwc)
{
    free(bwc);
}

bool bwc_add_lost(BWController *bwc, const Logger *log, const Mono_Time *mono_time,
                  uint32_t bytes_lost, uint8_t out_packet[BWC_PACKET_SIZE])
{
    if (bwc == nullptr || bytes_lost == 0) {
        return false;
    }

    LOGGER_DEBUG(log, "BWC lost(1): %u", bytes_lost);
    bwc->cycle.lost += bytes_lost;
    return build_update(bwc, log, mono_time, out_packet);
}

bool bwc_add_recv(BWController *bwc, const Logger *log, const Mono_Time *mono_time,
                  uint32_t recv_bytes, uint8_t out_packet[BWC_PACKET_SIZE])
{
    if (bwc == nullptr || recv_bytes == 0) {
        return false;
    }

    ++bwc->packet_loss_counted_cycles;
    bwc->cycle.recv += recv_bytes;
    return build_update(bwc, log, mono_time, out_packet);
}

static bool on_update(BWController *_Nonnull bwc, const Logger *_Nonnull log,
                      const Mono_Time *_Nonnull mono_time,
                      const struct BWCMessage *_Nonnull msg, float *_Nonnull out_loss)
{
    LOGGER_DEBUG(log, "BWC friend %u got update from peer", bwc->friend_number);

    const uint32_t now = (uint32_t)current_time_monotonic(mono_time);

    /* Peers sent update too soon */
    if (now - bwc->cycle.last_recv_timestamp < BWC_SEND_INTERVAL_MS) {
        LOGGER_INFO(log, "BWC friend %u rejecting extra update", bwc->friend_number);
        return false;
    }

    bwc->cycle.last_recv_timestamp = now;

    const uint32_t lost = msg->lost;

    if (lost != 0) {
        const uint32_t recv = msg->recv;
        LOGGER_DEBUG(log, "recved: %u lost: %u percentage: %f %%", recv, lost,
                     ((double)lost / ((double)recv + (double)lost)) * 100.0);
        *out_loss = (float)((double)lost / ((double)recv + (double)lost));
        return true;
    }

    return false;
}

bool bwc_handle_packet(BWController *bwc, const Logger *log, const Mono_Time *mono_time,
                       const uint8_t *TOX_COUNTED_BY(length) data, size_t length,
                       float *out_loss)
{
    *out_loss = 0.0f;

    if (bwc == nullptr) {
        return false;
    }

    if (length != BWC_PACKET_SIZE) {
        LOGGER_ERROR(log, "Got BWCMessage of insufficient size.");
        return false;
    }

    if (!bwc->bwc_receive_active) {
        LOGGER_WARNING(log, "receiving not allowed!");
        return false;
    }

    struct BWCMessage msg = {0};
    // The packet id comes first.
    net_unpack_u32(&data[1], &msg.lost);
    net_unpack_u32(&data[1 + sizeof(uint32_t)], &msg.recv);

    return on_update(bwc, log, mono_time, &msg, out_loss);
}

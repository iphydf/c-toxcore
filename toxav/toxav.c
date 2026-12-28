/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013-2015 Tox project.
 */
#include "tox_av.h"
#include "tox_av_private.h"
#include "toxav_struct.h"

#include <assert.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

#include "audio.h"
#include "bwcontroller.h"
#include "msi.h"
#include "rtp.h"
#include "video.h"

#include "../toxcore/ccompat.h"
#include "../toxcore/logger.h"
#include "../toxcore/mem.h"
#include "../toxcore/mono_time.h"
#include "../toxcore/net.h"
#include "../toxcore/os_memory.h"
#include "../toxcore/util.h"

#define VIDEO_SEND_X_KEYFRAMES_FIRST 7U
#define IDLE_ITERATION_INTERVAL_MS 1000U
#define CALL_ITERATION_INTERVAL_MS 20U

static int32_t call_index_get(const Tox_Av *_Nonnull av, Tox_Av_Friend_Number friend_number);
static ToxAVCall *_Nullable call_get(Tox_Av *_Nonnull av, Tox_Av_Friend_Number friend_number);
static bool audio_bit_rate_invalid(uint32_t bit_rate);
static bool video_bit_rate_invalid(uint32_t bit_rate);
static bool invoke_call_state_callback(Tox_Av *_Nonnull av, Tox_Av_Friend_Number friend_number,
                                       uint32_t state, void *_Nullable user_data);
static int32_t call_new(Tox_Av *_Nonnull av, Tox_Av_Friend_Number friend_number,
                        void *_Nullable user_data, Tox_Err_Av_Call *_Nonnull error);
static void call_kill_transmission(ToxAVCall *_Nonnull call, const Logger *_Nullable log);
static void call_end_by_friend(Tox_Av *_Nonnull av, Tox_Av_Friend_Number friend_number);
static bool call_prepare_transmission(Tox_Av *_Nonnull av, uint32_t call_idx);

void tox_av_callback_send_lossy_packet(Tox_Av *av, tox_av_send_lossy_packet_cb *callback)
{
    pthread_mutex_lock(&av->send_mutex);
    av->send_lossy = callback;
    pthread_mutex_unlock(&av->send_mutex);
}

void tox_av_callback_send_lossless_packet(Tox_Av *av, tox_av_send_lossless_packet_cb *callback)
{
    pthread_mutex_lock(&av->send_mutex);
    av->send_lossless = callback;
    pthread_mutex_unlock(&av->send_mutex);
}

void tox_av_out_packet_cleanup(Tox_Av_Out_Packet *TOX_EMPTIES pkt)
{
    pkt->lossless = false;
    pkt->friend_number = 0;
    uint8_t *d = TOX_TAKE(pkt->data);
    TOX_SET(pkt->data, pkt->length, nullptr, 0);
    free(d);
}

static void tox_av_out_packet_move(Tox_Av_Out_Packet *_Nonnull dst, Tox_Av_Out_Packet *TOX_EMPTIES _Nonnull src)
{
    tox_av_out_packet_cleanup(dst);
    dst->lossless = src->lossless;
    dst->friend_number = src->friend_number;
    src->lossless = false;
    src->friend_number = 0;
    const uint16_t len = src->length;
    uint8_t *d = TOX_TAKE(src->data);
    TOX_SET(src->data, src->length, nullptr, 0);
    TOX_SET(dst->data, dst->length, d, len);
}

void tox_av_queued_event_cleanup(Tox_Av_Queued_Event *TOX_EMPTIES ev)
{
    ev->type = TOX_AV_EVENT_NONE;
    ev->friend_number = 0;
    ev->audio_enabled = false;
    ev->video_enabled = false;
    ev->state = 0;
    ev->bit_rate = 0;
    ev->sample_count = 0;
    ev->channels = 0;
    ev->sampling_rate = 0;
    vc_decoded_image_cleanup(&ev->video_img);
    int16_t *pcm = TOX_TAKE(ev->pcm);
    TOX_SET(ev->pcm, ev->pcm_len, nullptr, 0);
    free(pcm);
}

static void tox_av_queued_event_move(Tox_Av_Queued_Event *_Nonnull dst, Tox_Av_Queued_Event *TOX_EMPTIES _Nonnull src)
{
    tox_av_queued_event_cleanup(dst);
    dst->type = src->type;
    dst->friend_number = src->friend_number;
    dst->audio_enabled = src->audio_enabled;
    dst->video_enabled = src->video_enabled;
    dst->state = src->state;
    dst->bit_rate = src->bit_rate;
    dst->sample_count = src->sample_count;
    dst->channels = src->channels;
    dst->sampling_rate = src->sampling_rate;
    dst->video_img.width = src->video_img.width;
    dst->video_img.height = src->video_img.height;
    dst->video_img.ystride = src->video_img.ystride;
    dst->video_img.ustride = src->video_img.ustride;
    dst->video_img.vstride = src->video_img.vstride;

    src->type = TOX_AV_EVENT_NONE;
    src->friend_number = 0;
    src->audio_enabled = false;
    src->video_enabled = false;
    src->state = 0;
    src->bit_rate = 0;
    src->sample_count = 0;
    src->channels = 0;
    src->sampling_rate = 0;
    src->video_img.width = 0;
    src->video_img.height = 0;
    src->video_img.ystride = 0;
    src->video_img.ustride = 0;
    src->video_img.vstride = 0;

    const uint32_t plen = src->pcm_len;
    int16_t *pcm = TOX_TAKE(src->pcm);
    TOX_SET(src->pcm, src->pcm_len, nullptr, 0);
    TOX_SET(dst->pcm, dst->pcm_len, pcm, plen);

    const uint32_t ylen = src->video_img.y_size;
    uint8_t *y = TOX_TAKE(src->video_img.y);
    TOX_SET(src->video_img.y, src->video_img.y_size, nullptr, 0);
    TOX_SET(dst->video_img.y, dst->video_img.y_size, y, ylen);

    const uint32_t ulen = src->video_img.u_size;
    uint8_t *u = TOX_TAKE(src->video_img.u);
    TOX_SET(src->video_img.u, src->video_img.u_size, nullptr, 0);
    TOX_SET(dst->video_img.u, dst->video_img.u_size, u, ulen);

    const uint32_t vlen = src->video_img.v_size;
    uint8_t *v = TOX_TAKE(src->video_img.v);
    TOX_SET(src->video_img.v, src->video_img.v_size, nullptr, 0);
    TOX_SET(dst->video_img.v, dst->video_img.v_size, v, vlen);
}

static bool push_out_packet_locked(Tox_Av *_Nonnull av, bool lossless, Tox_Av_Friend_Number friend_number,
                                   const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length)
{
    if (length > UINT16_MAX) {
        return false;
    }

    if (av->out_pkts_count == av->out_pkts_cap) {
        const uint32_t new_cap = av->out_pkts_cap == 0 ? 8U : av->out_pkts_cap * 2U;
        if (new_cap <= av->out_pkts_cap) {
            return false;
        }
        Tox_Av_Out_Packet *new_arr = (Tox_Av_Out_Packet *)calloc(new_cap, sizeof(Tox_Av_Out_Packet));
        if (new_arr == nullptr) {
            return false;
        }
        if (av->out_pkts != nullptr) {
            const uint32_t n = av->out_pkts_count < av->out_pkts_cap ? av->out_pkts_count : av->out_pkts_cap;
            for (uint32_t i = 0; i < n; ++i) {
                tox_av_out_packet_move(&new_arr[i], &av->out_pkts[i]);
            }
            Tox_Av_Out_Packet *old = TOX_TAKE(av->out_pkts);
            TOX_SET(av->out_pkts, av->out_pkts_cap, new_arr, new_cap);
            tox_av_out_packet_cleanup(old);
            free(old);
        } else {
            TOX_SET(av->out_pkts, av->out_pkts_cap, new_arr, new_cap);
        }
    }

    if (av->out_pkts == nullptr || av->out_pkts_count >= av->out_pkts_cap) {
        return false;
    }

    uint8_t *TOX_OWNED _Nullable buf = nullptr;
    if (length > 0) {
        buf = (uint8_t *)calloc(length, 1);
        if (buf == nullptr) {
            return false;
        }
        memcpy(buf, data, length);
    }

    Tox_Av_Out_Packet *slot = &av->out_pkts[av->out_pkts_count];
    tox_av_out_packet_cleanup(slot);
    slot->lossless = lossless;
    slot->friend_number = friend_number;
    TOX_SET(slot->data, slot->length, buf, (uint16_t)length);
    ++av->out_pkts_count;
    return true;
}

static bool push_queued_event(Tox_Av *_Nonnull av, Tox_Av_Queued_Event *TOX_EMPTIES _Nonnull ev)
{
    pthread_mutex_lock(&av->send_mutex);

    if (av->out_events_count == av->out_events_cap) {
        const uint32_t new_cap = av->out_events_cap == 0 ? 8U : av->out_events_cap * 2U;
        if (new_cap <= av->out_events_cap) {
            pthread_mutex_unlock(&av->send_mutex);
            tox_av_queued_event_cleanup(ev);
            return false;
        }
        Tox_Av_Queued_Event *new_arr = (Tox_Av_Queued_Event *)calloc(new_cap, sizeof(Tox_Av_Queued_Event));
        if (new_arr == nullptr) {
            pthread_mutex_unlock(&av->send_mutex);
            tox_av_queued_event_cleanup(ev);
            return false;
        }
        if (av->out_events != nullptr) {
            const uint32_t n = av->out_events_count < av->out_events_cap ? av->out_events_count : av->out_events_cap;
            for (uint32_t i = 0; i < n; ++i) {
                tox_av_queued_event_move(&new_arr[i], &av->out_events[i]);
            }
            Tox_Av_Queued_Event *old = TOX_TAKE(av->out_events);
            TOX_SET(av->out_events, av->out_events_cap, new_arr, new_cap);
            tox_av_queued_event_cleanup(old);
            free(old);
        } else {
            TOX_SET(av->out_events, av->out_events_cap, new_arr, new_cap);
        }
    }

    if (av->out_events == nullptr || av->out_events_count >= av->out_events_cap) {
        pthread_mutex_unlock(&av->send_mutex);
        tox_av_queued_event_cleanup(ev);
        return false;
    }

    tox_av_queued_event_move(&av->out_events[av->out_events_count], ev);
    ++av->out_events_count;
    pthread_mutex_unlock(&av->send_mutex);
    return true;
}

bool tox_av_poll_out_packet(Tox_Av *av, Tox_Av_Out_Packet *out_pkt)
{
    tox_av_out_packet_cleanup(out_pkt);
    pthread_mutex_lock(&av->send_mutex);

    if (av->out_pkts == nullptr || av->out_pkts_count == 0 || av->out_pkts_cap == 0) {
        pthread_mutex_unlock(&av->send_mutex);
        return false;
    }

    tox_av_out_packet_move(out_pkt, &av->out_pkts[0]);
    const uint32_t n = av->out_pkts_count < av->out_pkts_cap ? av->out_pkts_count : av->out_pkts_cap;
    for (uint32_t i = 1; i < n; ++i) {
        Tox_Av_Out_Packet tmp = {0};
        tox_av_out_packet_move(&tmp, &av->out_pkts[i]);
        tox_av_out_packet_move(&av->out_pkts[i - 1U], &tmp);
    }
    --av->out_pkts_count;
    pthread_mutex_unlock(&av->send_mutex);
    return true;
}

bool tox_av_poll_event(Tox_Av *av, Tox_Av_Queued_Event *out_ev)
{
    tox_av_queued_event_cleanup(out_ev);
    pthread_mutex_lock(&av->send_mutex);

    if (av->out_events == nullptr || av->out_events_count == 0 || av->out_events_cap == 0) {
        pthread_mutex_unlock(&av->send_mutex);
        return false;
    }

    tox_av_queued_event_move(out_ev, &av->out_events[0]);
    const uint32_t n = av->out_events_count < av->out_events_cap ? av->out_events_count : av->out_events_cap;
    for (uint32_t i = 1; i < n; ++i) {
        Tox_Av_Queued_Event tmp = {0};
        tox_av_queued_event_move(&tmp, &av->out_events[i]);
        tox_av_queued_event_move(&av->out_events[i - 1U], &tmp);
    }
    --av->out_events_count;
    pthread_mutex_unlock(&av->send_mutex);
    return true;
}

static bool send_lossy_packet(Tox_Av *_Nonnull av, Tox_Av_Friend_Number friend_number,
                              const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length,
                              void *_Nullable user_data)
{
    pthread_mutex_lock(&av->send_mutex);
    if (av->queue_mode) {
        const bool ok = push_out_packet_locked(av, false, friend_number, data, length);
        pthread_mutex_unlock(&av->send_mutex);
        return ok;
    }
    tox_av_send_lossy_packet_cb *send_lossy = av->send_lossy;
    pthread_mutex_unlock(&av->send_mutex);

    if (send_lossy == nullptr) {
        return false;
    }

    return send_lossy(av, friend_number, data, length, user_data);
}

static bool send_lossless_packet(Tox_Av *_Nonnull av, Tox_Av_Friend_Number friend_number,
                                 const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length,
                                 void *_Nullable user_data)
{
    pthread_mutex_lock(&av->send_mutex);
    if (av->queue_mode) {
        const bool ok = push_out_packet_locked(av, true, friend_number, data, length);
        pthread_mutex_unlock(&av->send_mutex);
        return ok;
    }
    tox_av_send_lossless_packet_cb *send_lossless = av->send_lossless;
    pthread_mutex_unlock(&av->send_mutex);

    if (send_lossless == nullptr) {
        return false;
    }

    return send_lossless(av, friend_number, data, length, user_data);
}

static int send_msi_out_packet(Tox_Av *_Nonnull av, const MSI_Out_Packet *_Nonnull pkt, void *_Nullable user_data)
{
    if (pkt->length == 0 || pkt->length > MSI_MAXMSG_SIZE) {
        return -1;
    }

    uint8_t data_new[MSI_MAXMSG_SIZE + 1U];
    data_new[0] = (uint8_t)MSI_PACKET_ID;
    memcpy(&data_new[1], pkt->data, pkt->length);

    return send_lossless_packet(av, pkt->friend_number, data_new, (uint32_t)pkt->length + 1U, user_data) ? 0 : -1;
}

/** Check whether the friend is in the connected friends. Assumes mutex locked. */
static bool connected_contains(const Tox_Av *_Nonnull av, Tox_Av_Friend_Number friend_number)
{
    if (av->connected == nullptr) {
        return false;
    }

    const uint32_t count = av->connected_count < av->connected_cap ? av->connected_count : av->connected_cap;

    for (uint32_t i = 0; i < count; ++i) {
        if (av->connected[i] == friend_number) {
            return true;
        }
    }

    return false;
}

/** Add a friend that isn't connected yet. Returns false if we're out of memory. */
static bool connected_add(Tox_Av *_Nonnull av, Tox_Av_Friend_Number friend_number)
{
    if (av->connected_count == UINT32_MAX) {
        return false;
    }

    if (av->connected_count == av->connected_cap) {
        const uint32_t new_cap = av->connected_cap == 0 ? 4U : av->connected_cap * 2U;
        if (new_cap <= av->connected_cap) {
            return false;
        }

        Tox_Av_Friend_Number *connected = (Tox_Av_Friend_Number *)calloc(new_cap, sizeof(Tox_Av_Friend_Number));

        if (connected == nullptr) {
            return false;
        }

        if (av->connected != nullptr && av->connected_count > 0) {
            const uint32_t n = av->connected_count < av->connected_cap ? av->connected_count : av->connected_cap;
            memcpy(connected, av->connected, (size_t)n * sizeof(Tox_Av_Friend_Number));
        }

        Tox_Av_Friend_Number *old = TOX_TAKE(av->connected);
        TOX_SET(av->connected, av->connected_cap, connected, new_cap);
        free(old);
    }

    if (av->connected == nullptr || av->connected_count >= av->connected_cap) {
        return false;
    }

    av->connected[av->connected_count] = friend_number;
    ++av->connected_count;
    return true;
}

/** Remove a connected friend. Returns false if the friend isn't connected. */
static bool connected_remove(Tox_Av *_Nonnull av, Tox_Av_Friend_Number friend_number)
{
    if (av->connected == nullptr) {
        return false;
    }

    const uint32_t count = av->connected_count < av->connected_cap ? av->connected_count : av->connected_cap;

    for (uint32_t i = 0; i < count; ++i) {
        if (av->connected[i] == friend_number) {
            --av->connected_count;
            if (av->connected_count < av->connected_cap) {
                av->connected[i] = av->connected[av->connected_count];
            }
            return true;
        }
    }

    return false;
}

/** Assumes mutex locked. */
static bool friend_is_connected(const Tox_Av *_Nonnull av, Tox_Av_Friend_Number friend_number, void *_Nullable user_data)
{
    if (av->friend_connected != nullptr) {
        return av->friend_connected(friend_number, user_data);
    }

    return connected_contains(av, friend_number);
}

static void call_free(ToxAVCall *TOX_OWNED _Nullable call, const Logger *_Nullable log)
{
    if (call == nullptr) {
        return;
    }

    call_kill_transmission(call, log);

    pthread_mutex_lock(&call->toxav_call_mutex);
    pthread_mutex_unlock(&call->toxav_call_mutex);
    pthread_mutex_destroy(&call->toxav_call_mutex);

    rtp_kill(log, TOX_TAKE(call->audio_rtp));
    ac_kill(TOX_TAKE(call->audio), log);
    rtp_kill(log, TOX_TAKE(call->video_rtp));
    vc_kill(TOX_TAKE(call->video), log);
    bwc_kill(TOX_TAKE(call->bwc));
    free(call);
}

static void clear_call_slot(ToxAVCall_Slot *TOX_EMPTIES _Nonnull slot, const Logger *_Nullable log)
{
    call_free(TOX_TAKE(slot->call), log);
}

static int32_t call_index_get(const Tox_Av *av, Tox_Av_Friend_Number friend_number)
{
    if (av->calls == nullptr) {
        return -1;
    }

    const uint32_t count = av->calls_count < av->calls_cap ? av->calls_count : av->calls_cap;

    for (uint32_t i = 0; i < count; ++i) {
        if (av->calls[i].call != nullptr && av->calls[i].call->friend_number == friend_number) {
            return (int32_t)i;
        }
    }

    return -1;
}

static ToxAVCall *call_get(Tox_Av *av, Tox_Av_Friend_Number friend_number)
{
    const int32_t idx = call_index_get(av, friend_number);

    if (idx < 0 || av->calls == nullptr || (uint32_t)idx >= av->calls_cap) {
        return nullptr;
    }

    return av->calls[idx].call;
}

static void dispatch_bwc_loss(Tox_Av *_Nonnull av, Tox_Av_Friend_Number friend_number, float loss,
                              void *_Nullable user_data)
{
    pthread_mutex_lock(&av->mutex);
    if (av->log != nullptr) {
        LOGGER_DEBUG(av->log, "Reported loss of %f%%", (double)loss * 100.0);
    }

    if (loss < 0.1F) {
        pthread_mutex_unlock(&av->mutex);
        return;
    }

    const ToxAVCall *call = call_get(av, friend_number);

    if (call == nullptr) {
        pthread_mutex_unlock(&av->mutex);
        return;
    }

    const uint32_t vbr = call->video_bit_rate;
    const uint32_t abr = call->audio_bit_rate;
    tox_av_video_bit_rate_cb *vbcb = av->vbcb;
    tox_av_audio_bit_rate_cb *abcb = av->abcb;
    if (vbr != 0 && vbcb == nullptr && av->log != nullptr) {
        LOGGER_WARNING(av->log, "No callback to report loss on");
    } else if (vbr == 0 && abr != 0 && abcb == nullptr && av->log != nullptr) {
        LOGGER_WARNING(av->log, "No callback to report loss on");
    }
    pthread_mutex_unlock(&av->mutex);

    if (vbr != 0) {
        const uint32_t target = (uint32_t)((float)vbr - ((float)vbr * loss));
        if (av->queue_mode) {
            Tox_Av_Queued_Event ev = {0};
            ev.type = TOX_AV_EVENT_VIDEO_BIT_RATE;
            ev.friend_number = friend_number;
            ev.bit_rate = target;
            push_queued_event(av, &ev);
        } else if (vbcb != nullptr) {
            vbcb(av, friend_number, target, user_data);
        }
    } else if (abr != 0) {
        const uint32_t target = (uint32_t)((float)abr - ((float)abr * loss));
        if (av->queue_mode) {
            Tox_Av_Queued_Event ev = {0};
            ev.type = TOX_AV_EVENT_AUDIO_BIT_RATE;
            ev.friend_number = friend_number;
            ev.bit_rate = target;
            push_queued_event(av, &ev);
        } else if (abcb != nullptr) {
            abcb(av, friend_number, target, user_data);
        }
    }
}

static int dispatch_msi_event(Tox_Av *_Nonnull av, const MSI_Event *_Nonnull ev, void *_Nullable user_data)
{
    const MSICall *call = &ev->call;

    switch (ev->id) {
        case MSI_ON_INVITE: {
            pthread_mutex_lock(&av->mutex);
            Tox_Err_Av_Call error = TOX_ERR_AV_CALL_OK;
            const int32_t idx = call_new(av, call->friend_number, user_data, &error);

            if (idx < 0) {
                if (av->log != nullptr) {
                    LOGGER_WARNING(av->log, "Failed to initialize call: %s", tox_err_av_call_to_string(error));
                }
                pthread_mutex_unlock(&av->mutex);
                return -1;
            }

            tox_av_call_cb *ccb = av->ccb;
            const bool compat_mode = av->queue_mode;
            const bool has_compat_ccb = av->has_compat_call_cb;
            pthread_mutex_unlock(&av->mutex);

            if (compat_mode) {
                if (!has_compat_ccb) {
                    return -1;
                }
                Tox_Av_Queued_Event ev_out = {0};
                ev_out.type = TOX_AV_EVENT_CALL;
                ev_out.friend_number = call->friend_number;
                ev_out.audio_enabled = (call->peer_capabilities & MSI_CAP_S_AUDIO) != 0;
                ev_out.video_enabled = (call->peer_capabilities & MSI_CAP_S_VIDEO) != 0;
                push_queued_event(av, &ev_out);
                return 0;
            }

            if (ccb != nullptr) {
                ccb(av, call->friend_number, (call->peer_capabilities & MSI_CAP_S_AUDIO) != 0,
                    (call->peer_capabilities & MSI_CAP_S_VIDEO) != 0, user_data);
                return 0;
            }

            return -1;
        }

        case MSI_ON_START: {
            pthread_mutex_lock(&av->mutex);
            const int32_t idx = call_index_get(av, call->friend_number);

            if (idx < 0) {
                pthread_mutex_unlock(&av->mutex);
                return -1;
            }

            if (!call_prepare_transmission(av, (uint32_t)idx)) {
                call_end_by_friend(av, call->friend_number);
                pthread_mutex_unlock(&av->mutex);
                invoke_call_state_callback(av, call->friend_number, TOX_AV_FRIEND_CALL_STATE_ERROR, user_data);
                return -1;
            }

            const bool has_scb = av->scb != nullptr || (av->queue_mode && av->has_compat_call_state_cb);
            pthread_mutex_unlock(&av->mutex);

            if (!has_scb || !invoke_call_state_callback(av, call->friend_number, call->peer_capabilities, user_data)) {
                pthread_mutex_lock(&av->mutex);
                call_end_by_friend(av, call->friend_number);
                pthread_mutex_unlock(&av->mutex);
                invoke_call_state_callback(av, call->friend_number, TOX_AV_FRIEND_CALL_STATE_ERROR, user_data);
                return -1;
            }

            return 0;
        }

        case MSI_ON_END: {
            pthread_mutex_lock(&av->mutex);
            call_end_by_friend(av, call->friend_number);
            pthread_mutex_unlock(&av->mutex);
            invoke_call_state_callback(av, call->friend_number, TOX_AV_FRIEND_CALL_STATE_FINISHED, user_data);
            return 0;
        }

        case MSI_ON_ERROR:
        case MSI_ON_PEERTIMEOUT: {
            pthread_mutex_lock(&av->mutex);
            call_end_by_friend(av, call->friend_number);
            pthread_mutex_unlock(&av->mutex);
            invoke_call_state_callback(av, call->friend_number, TOX_AV_FRIEND_CALL_STATE_ERROR, user_data);
            return 0;
        }

        case MSI_ON_CAPABILITIES: {
            pthread_mutex_lock(&av->mutex);
            ToxAVCall *av_call = call_get(av, call->friend_number);

            if (av_call == nullptr) {
                pthread_mutex_unlock(&av->mutex);
                return -1;
            }

            if ((call->peer_capabilities & MSI_CAP_S_AUDIO) != 0) {
                rtp_allow_receiving_mark(av_call->audio_rtp);
            } else {
                rtp_stop_receiving_mark(av_call->audio_rtp);
            }

            if ((call->peer_capabilities & MSI_CAP_S_VIDEO) != 0) {
                rtp_allow_receiving_mark(av_call->video_rtp);
            } else {
                rtp_stop_receiving_mark(av_call->video_rtp);
            }

            pthread_mutex_unlock(&av->mutex);
            invoke_call_state_callback(av, call->friend_number, call->peer_capabilities, user_data);
            return 0;
        }
    }

    return -1;
}

static void dispatch_msi_result(Tox_Av *_Nonnull av, const MSI_Result *_Nonnull res, void *_Nullable user_data)
{
    for (uint8_t i = 0; i < res->packet_count && i < MSI_MAX_OUT_PACKETS; ++i) {
        send_msi_out_packet(av, &res->packets[i], user_data);
    }

    for (uint8_t i = 0; i < res->event_count && i < MSI_MAX_EVENTS; ++i) {
        if (dispatch_msi_event(av, &res->events[i], user_data) != 0) {
            if (av->msi != nullptr && av->log != nullptr) {
                MSI_Result err_res = {0};
                msi_handle_callback_error(av->msi, av->log, res->events[i].call.friend_number, MSI_E_HANDLE, &err_res);
                for (uint8_t p = 0; p < err_res.packet_count && p < MSI_MAX_OUT_PACKETS; ++p) {
                    send_msi_out_packet(av, &err_res.packets[p], user_data);
                }
                for (uint8_t e = 0; e < err_res.event_count && e < MSI_MAX_EVENTS; ++e) {
                    dispatch_msi_event(av, &err_res.events[e], user_data);
                }
            }
        }
    }
}

static void handle_msi_packet(Tox_Av *_Nonnull toxav, Tox_Av_Friend_Number friend_number,
                              const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, size_t length,
                              void *_Nullable user_data)
{
    if (toxav->log == nullptr || toxav->msi == nullptr) {
        return;
    }

    if (length < 2) {
        LOGGER_ERROR(toxav->log, "MSI packet is less than 2 bytes in size");
        return;
    }

    MSI_Result res = {0};
    msi_handle_packet(toxav->msi, toxav->log, friend_number, &data[1], length - 1U, &res);
    dispatch_msi_result(toxav, &res, user_data);
}

static void av_put_log(Tox_Av *_Nonnull av, Logger *TOX_OWNED _Nullable log)
{
    logger_kill(TOX_TAKE(av->log));
    av->log = log;
}

static void av_put_mono(Tox_Av *_Nonnull av, Mono_Time *TOX_OWNED _Nullable mono)
{
    mono_time_free(av->mem, TOX_TAKE(av->toxav_mono_time));
    av->toxav_mono_time = mono;
}

static void handle_rtp_packet(Tox_Av *_Nonnull toxav, Tox_Av_Friend_Number friend_number,
                              const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, size_t length,
                              void *_Nullable user_data)
{
    if (length == 0) {
        return;
    }

    const bool is_video = data[0] == RTP_TYPE_VIDEO;

    pthread_mutex_lock(&toxav->mutex);
    Logger *log = TOX_TAKE(toxav->log);
    Mono_Time *mono = TOX_TAKE(toxav->toxav_mono_time);

    if (log == nullptr || mono == nullptr) {
        av_put_log(toxav, log);
        av_put_mono(toxav, mono);
        pthread_mutex_unlock(&toxav->mutex);
        return;
    }

    ToxAVCall *call = call_get(toxav, friend_number);

    if (call == nullptr) {
        av_put_log(toxav, log);
        av_put_mono(toxav, mono);
        pthread_mutex_unlock(&toxav->mutex);
        return;
    }

    RTPSession *session = is_video ? call->video_rtp : call->audio_rtp;

    if (session == nullptr || !rtp_session_is_receiving_active(session)) {
        av_put_log(toxav, log);
        av_put_mono(toxav, mono);
        pthread_mutex_unlock(&toxav->mutex);
        return;
    }

    RTP_Receive_Result res = {0};
    rtp_receive_packet(session, log, data, length, &res);

    for (uint8_t i = 0; i < res.frame_count && i < RTP_MAX_DELIVERED_FRAMES; ++i) {
        RTPMessage *msg = TOX_TAKE(res.frames[i]);
        if (msg == nullptr) {
            continue;
        }
        if (is_video) {
            vc_queue_message(call->video, log, msg);
        } else {
            ac_queue_message(call->audio, log, msg);
        }
    }

    uint8_t bwc_pkt_recv[BWC_PACKET_SIZE];
    uint8_t bwc_pkt_lost[BWC_PACKET_SIZE];
    bool send_recv = false;
    bool send_lost = false;

    if (call->bwc != nullptr) {
        if (res.bwc_recv_bytes > 0) {
            send_recv = bwc_add_recv(call->bwc, log, mono,
                                     res.bwc_recv_bytes, bwc_pkt_recv);
        }
        if (res.bwc_lost_bytes > 0) {
            send_lost = bwc_add_lost(call->bwc, log, mono,
                                     res.bwc_lost_bytes, bwc_pkt_lost);
        }
    }

    rtp_receive_result_cleanup(&res);
    av_put_log(toxav, log);
    av_put_mono(toxav, mono);
    pthread_mutex_unlock(&toxav->mutex);

    if (send_recv) {
        send_lossy_packet(toxav, friend_number, bwc_pkt_recv, BWC_PACKET_SIZE, user_data);
    }

    if (send_lost) {
        send_lossy_packet(toxav, friend_number, bwc_pkt_lost, BWC_PACKET_SIZE, user_data);
    }
}

static void handle_bwc_packet(Tox_Av *_Nonnull toxav, Tox_Av_Friend_Number friend_number,
                              const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, size_t length,
                              void *_Nullable user_data)
{
    pthread_mutex_lock(&toxav->mutex);
    Logger *log = TOX_TAKE(toxav->log);
    Mono_Time *mono = TOX_TAKE(toxav->toxav_mono_time);

    if (log == nullptr || mono == nullptr) {
        av_put_log(toxav, log);
        av_put_mono(toxav, mono);
        pthread_mutex_unlock(&toxav->mutex);
        return;
    }

    ToxAVCall *call = call_get(toxav, friend_number);

    if (call == nullptr || call->bwc == nullptr) {
        av_put_log(toxav, log);
        av_put_mono(toxav, mono);
        pthread_mutex_unlock(&toxav->mutex);
        return;
    }

    float loss = 0.0f;
    const bool report = bwc_handle_packet(call->bwc, log, mono, data, length, &loss);
    av_put_log(toxav, log);
    av_put_mono(toxav, mono);
    pthread_mutex_unlock(&toxav->mutex);

    if (report) {
        dispatch_bwc_loss(toxav, friend_number, loss, user_data);
    }
}

static void init_decode_time_stats(DecodeTimeStats *_Nonnull d)
{
    assert(d != nullptr);
    d->count = 0;
    d->total = 0;
    d->average = 0;
    d->interval = IDLE_ITERATION_INTERVAL_MS;
}

static void tox_av_free(Tox_Av *TOX_OWNED _Nonnull av)
{
    const Memory *TOX_STATIC mem = av->mem;
    pthread_mutex_destroy(&av->send_mutex);
    pthread_mutex_destroy(&av->mutex);

    Logger *log = TOX_TAKE(av->log);
    MSISession *msi = TOX_TAKE(av->msi);
    Mono_Time *mono = TOX_TAKE(av->toxav_mono_time);

    Tox_Av_Friend_Number *connected = TOX_TAKE(av->connected);
    TOX_SET(av->connected, av->connected_cap, nullptr, 0);

    const uint32_t calls_cap = av->calls_cap;
    ToxAVCall_Slot *slots = TOX_TAKE(av->calls);
    TOX_SET(av->calls, av->calls_cap, nullptr, 0);

    const uint32_t pkts_cap = av->out_pkts_cap;
    Tox_Av_Out_Packet *pkts = TOX_TAKE(av->out_pkts);
    TOX_SET(av->out_pkts, av->out_pkts_cap, nullptr, 0);

    const uint32_t evs_cap = av->out_events_cap;
    Tox_Av_Queued_Event *evs = TOX_TAKE(av->out_events);
    TOX_SET(av->out_events, av->out_events_cap, nullptr, 0);

    free(av);
    free(connected);

    if (pkts != nullptr) {
        for (uint32_t i = 0; i < pkts_cap; ++i) {
            tox_av_out_packet_cleanup(&pkts[i]);
        }
        tox_av_out_packet_cleanup(pkts);
        free(pkts);
    }

    if (evs != nullptr) {
        for (uint32_t i = 0; i < evs_cap; ++i) {
            tox_av_queued_event_cleanup(&evs[i]);
        }
        tox_av_queued_event_cleanup(evs);
        free(evs);
    }

    if (slots != nullptr) {
        for (uint32_t i = 0; i < calls_cap; ++i) {
            clear_call_slot(&slots[i], log);
        }
        clear_call_slot(slots, log);
        free(slots);
    }

    msi_kill(log, msi);
    mono_time_free(mem, mono);
    logger_kill(log);
}

Tox_Av *TOX_OWNED tox_av_new(Tox_Err_Av_New *error)
{
    Tox_Av *av = tox_av_new_testing(os_memory(), nullptr, nullptr);

    if (error != nullptr) {
        *error = av != nullptr ? TOX_ERR_AV_NEW_OK : TOX_ERR_AV_NEW_MALLOC;
    }

    return av;
}

Tox_Av *TOX_OWNED tox_av_new_testing(const Memory *TOX_STATIC mem, mono_time_current_time_cb *current_time,
                                     Tox_Err_Av_New_Testing *error)
{
    Tox_Err_Av_New_Testing rc_val = TOX_ERR_AV_NEW_TESTING_MALLOC;

    if (mem == nullptr) {
        if (error != nullptr) {
            *error = TOX_ERR_AV_NEW_TESTING_NULL;
        }
        return nullptr;
    }

    Tox_Av *av = (Tox_Av *)calloc(1, sizeof(Tox_Av));

    if (av == nullptr) {
        if (error != nullptr) {
            *error = rc_val;
        }
        return nullptr;
    }

    Logger *log = logger_new(mem);
    Mono_Time *mono_time = mono_time_new(mem, current_time);

    if (log == nullptr || mono_time == nullptr) {
        logger_kill(log);
        mono_time_free(mem, mono_time);
        free(av);
        if (error != nullptr) {
            *error = rc_val;
        }
        return nullptr;
    }

    MSISession *msi = msi_new(log);

    if (msi == nullptr) {
        logger_kill(log);
        mono_time_free(mem, mono_time);
        free(av);
        if (error != nullptr) {
            *error = rc_val;
        }
        return nullptr;
    }

    av->mem = mem;
    av->log = log;
    av->toxav_mono_time = mono_time;
    av->msi = msi;

    if (create_recursive_mutex(&av->mutex) != 0) {
        Logger *old_log = TOX_TAKE(av->log);
        MSISession *old_msi = TOX_TAKE(av->msi);
        Mono_Time *old_mono = TOX_TAKE(av->toxav_mono_time);
        msi_kill(old_log, old_msi);
        mono_time_free(mem, old_mono);
        logger_kill(old_log);
        free(av);
        if (error != nullptr) {
            *error = rc_val;
        }
        return nullptr;
    }

    if (pthread_mutex_init(&av->send_mutex, nullptr) != 0) {
        pthread_mutex_destroy(&av->mutex);
        Logger *old_log = TOX_TAKE(av->log);
        MSISession *old_msi = TOX_TAKE(av->msi);
        Mono_Time *old_mono = TOX_TAKE(av->toxav_mono_time);
        msi_kill(old_log, old_msi);
        mono_time_free(mem, old_mono);
        logger_kill(old_log);
        free(av);
        if (error != nullptr) {
            *error = rc_val;
        }
        return nullptr;
    }

    init_decode_time_stats(&av->audio_stats);
    init_decode_time_stats(&av->video_stats);

    if (error != nullptr) {
        *error = TOX_ERR_AV_NEW_TESTING_OK;
    }
    return av;
}

void tox_av_kill(Tox_Av *TOX_OWNED av, void *user_data)
{
    if (av == nullptr) {
        return;
    }

    if (av->msi != nullptr && av->log != nullptr) {
        MSI_Out_Packet pkt = {0};
        while (msi_pop_next_call(av->log, av->msi, &pkt)) {
            send_msi_out_packet(av, &pkt, user_data);
        }
    }

    pthread_mutex_lock(&av->mutex);

    if (av->calls != nullptr) {
        while (av->calls_count > 0) {
            const uint32_t last = av->calls_count - 1U;
            if (last < av->calls_cap) {
                ToxAVCall *call = TOX_TAKE(av->calls[last].call);
                --av->calls_count;
                call_free(call, av->log);
            } else {
                --av->calls_count;
            }
        }
    }

    pthread_mutex_unlock(&av->mutex);
    tox_av_free(av);
}

bool tox_av_receive_packet(Tox_Av *av, Tox_Av_Friend_Number friend_number,
                           const uint8_t *TOX_COUNTED_BY(length) data, uint32_t length,
                           void *user_data, Tox_Err_Av_Receive_Packet *error)
{
    pthread_mutex_lock(&av->mutex);
    const bool connected = friend_is_connected(av, friend_number, user_data);
    pthread_mutex_unlock(&av->mutex);

    if (error != nullptr) {
        *error = connected ? TOX_ERR_AV_RECEIVE_PACKET_OK : TOX_ERR_AV_RECEIVE_PACKET_FRIEND_NOT_FOUND;
    }

    if (!connected) {
        return false;
    }

    if (length == 0) {
        return true;
    }

    const uint8_t packet_id = data[0];
    switch (packet_id) {
        case MSI_PACKET_ID: {
            handle_msi_packet(av, friend_number, data, length, user_data);
            break;
        }
        case RTP_TYPE_AUDIO:
        case RTP_TYPE_VIDEO: {
            handle_rtp_packet(av, friend_number, data, length, user_data);
            break;
        }
        case BWC_PACKET_ID: {
            handle_bwc_packet(av, friend_number, data, length, user_data);
            break;
        }
        default:
            break;
    }

    return true;
}

bool tox_av_friend_connection_status(Tox_Av *av, Tox_Av_Friend_Number friend_number, bool connected,
                                     void *user_data, Tox_Err_Av_Friend_Connection_Status *error)
{
    Tox_Err_Av_Friend_Connection_Status rc = TOX_ERR_AV_FRIEND_CONNECTION_STATUS_OK;

    pthread_mutex_lock(&av->mutex);

    if (connected) {
        if (!connected_contains(av, friend_number) && !connected_add(av, friend_number)) {
            rc = TOX_ERR_AV_FRIEND_CONNECTION_STATUS_MALLOC;
        }
    } else if (!connected_remove(av, friend_number)) {
        rc = TOX_ERR_AV_FRIEND_CONNECTION_STATUS_FRIEND_NOT_FOUND;
    }

    pthread_mutex_unlock(&av->mutex);

    if (!connected && av->msi != nullptr && av->log != nullptr) {
        MSI_Result res = {0};
        msi_call_timeout(av->msi, av->log, friend_number, &res);
        dispatch_msi_result(av, &res, user_data);
    }

    if (error != nullptr) {
        *error = rc;
    }

    return rc == TOX_ERR_AV_FRIEND_CONNECTION_STATUS_OK;
}

uint32_t tox_av_audio_iteration_interval(const Tox_Av *av)
{
    return av->calls_count > 0 ? av->audio_stats.interval : IDLE_ITERATION_INTERVAL_MS;
}

uint32_t tox_av_video_iteration_interval(const Tox_Av *av)
{
    return av->calls_count > 0 ? av->video_stats.interval : IDLE_ITERATION_INTERVAL_MS;
}

uint32_t tox_av_iteration_interval(const Tox_Av *av)
{
    return min_u32(tox_av_audio_iteration_interval(av),
                   tox_av_video_iteration_interval(av));
}

static void calc_interval(const Mono_Time *_Nonnull mono_time, DecodeTimeStats *_Nonnull stats,
                          uint32_t frame_time, uint64_t start_time)
{
    stats->interval = frame_time < stats->average ? 0 : frame_time - stats->average;
    stats->total += current_time_monotonic(mono_time) - start_time;

    ++stats->count;

    if (stats->count == 3) {
        stats->average = (uint32_t)min_u64(stats->total / 3 + 5, UINT32_MAX);
        stats->count = 0;
        stats->total = 0;
    }
}

static void iterate_common(Tox_Av *_Nonnull av, bool audio, void *_Nullable user_data)
{
    if (av->toxav_mono_time == nullptr || av->log == nullptr || av->msi == nullptr) {
        return;
    }

    pthread_mutex_lock(&av->mutex);

    if (av->calls == nullptr || av->calls_count == 0) {
        pthread_mutex_unlock(&av->mutex);
        return;
    }

    const uint64_t start = current_time_monotonic(av->toxav_mono_time);
    uint32_t frame_time = CALL_ITERATION_INTERVAL_MS;

    const uint32_t num_friends = av->calls_count < av->calls_cap ? av->calls_count : av->calls_cap;
    Tox_Av_Friend_Number *fids = (Tox_Av_Friend_Number *)calloc(num_friends, sizeof(Tox_Av_Friend_Number));

    if (fids == nullptr) {
        pthread_mutex_unlock(&av->mutex);
        return;
    }

    uint32_t fid_count = 0;
    for (uint32_t idx = 0; idx < num_friends; ++idx) {
        if (av->calls[idx].call != nullptr && av->calls[idx].call->active) {
            fids[fid_count] = av->calls[idx].call->friend_number;
            ++fid_count;
        }
    }

    int16_t *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(AUDIO_MAX_PCM_SAMPLES) pcm_buf = nullptr;
    if (audio && fid_count > 0) {
        pcm_buf = (int16_t *)calloc(AUDIO_MAX_PCM_SAMPLES, sizeof(int16_t));
    }

    pthread_mutex_unlock(&av->mutex);

    for (uint32_t k = 0; k < fid_count; ++k) {
        const Tox_Av_Friend_Number fid = fids[k];

        if (audio) {
            if (pcm_buf == nullptr) {
                break;
            }

            bool lost = false;
            bool playing = true;

            while (playing) {
                pthread_mutex_lock(&av->mutex);
                Logger *log = TOX_TAKE(av->log);
                Mono_Time *mono = TOX_TAKE(av->toxav_mono_time);
                ToxAVCall *call = call_get(av, fid);
                tox_av_audio_receive_frame_cb *acb = av->acb;

                if (call == nullptr || !call->active || call->audio == nullptr || log == nullptr || mono == nullptr) {
                    av_put_log(av, log);
                    av_put_mono(av, mono);
                    pthread_mutex_unlock(&av->mutex);
                    break;
                }

                AC_Decoded_Frame frame = {0};
                playing = ac_decode_step(call->audio, log, mono, &lost, pcm_buf, &frame);
                av_put_log(av, log);
                av_put_mono(av, mono);
                pthread_mutex_unlock(&av->mutex);

                if (frame.has_frame && frame.channels > 0 && frame.channels <= AUDIO_MAX_CHANNEL_COUNT &&
                        (size_t)frame.sample_count * frame.channels <= AUDIO_MAX_PCM_SAMPLES) {
                    if (av->queue_mode) {
                        const uint32_t total_pcm = frame.sample_count * frame.channels;
                        if (total_pcm > 0) {
                            int16_t *copy = (int16_t *)calloc(total_pcm, sizeof(int16_t));
                            if (copy != nullptr) {
                                memcpy(copy, pcm_buf, (size_t)total_pcm * sizeof(int16_t));
                                Tox_Av_Queued_Event ev_out = {0};
                                ev_out.type = TOX_AV_EVENT_AUDIO_FRAME;
                                ev_out.friend_number = fid;
                                ev_out.sample_count = frame.sample_count;
                                ev_out.channels = frame.channels;
                                ev_out.sampling_rate = frame.sampling_rate;
                                TOX_SET(ev_out.pcm, ev_out.pcm_len, copy, total_pcm);
                                push_queued_event(av, &ev_out);
                            }
                        }
                    } else if (acb != nullptr) {
                        acb(av, fid, pcm_buf, frame.sample_count, frame.channels, frame.sampling_rate, user_data);
                    }
                }
            }

            pthread_mutex_lock(&av->mutex);
            MSICall msi_call = {0};
            const bool has_msi = av->msi != nullptr && msi_get_call(av->msi, fid, &msi_call);
            ToxAVCall *call = call_get(av, fid);

            if (call != nullptr && call->active && call->audio != nullptr && has_msi) {
                if ((msi_call.self_capabilities & MSI_CAP_R_AUDIO) != 0 &&
                        (msi_call.peer_capabilities & MSI_CAP_S_AUDIO) != 0) {
                    frame_time = min_u32(ac_get_lp_frame_duration(call->audio), frame_time);
                }
            }

            pthread_mutex_unlock(&av->mutex);
        } else {
            pthread_mutex_lock(&av->mutex);
            Logger *log = TOX_TAKE(av->log);
            MSICall msi_call = {0};
            const bool has_msi = av->msi != nullptr && msi_get_call(av->msi, fid, &msi_call);
            ToxAVCall *call = call_get(av, fid);
            tox_av_video_receive_frame_cb *vcb = av->vcb;

            if (call == nullptr || !call->active || call->video == nullptr || log == nullptr) {
                av_put_log(av, log);
                pthread_mutex_unlock(&av->mutex);
                continue;
            }

            VC_Decoded_Image img = {0};
            const bool decoded = vc_decode_next(call->video, log, &img);

            if (has_msi) {
                if ((msi_call.self_capabilities & MSI_CAP_R_VIDEO) != 0 &&
                        (msi_call.peer_capabilities & MSI_CAP_S_VIDEO) != 0) {
                    vc_lock_queue(call->video);
                    frame_time = vc_has_frame(call->video) ? 0 : min_u32(vc_get_lcfd(call->video), frame_time);
                    vc_unlock_queue(call->video);
                }
            }

            av_put_log(av, log);
            pthread_mutex_unlock(&av->mutex);

            if (decoded && img.y != nullptr && img.u != nullptr && img.v != nullptr) {
                if (av->queue_mode) {
                    Tox_Av_Queued_Event ev_out = {0};
                    ev_out.type = TOX_AV_EVENT_VIDEO_FRAME;
                    ev_out.friend_number = fid;
                    ev_out.video_img.width = img.width;
                    ev_out.video_img.height = img.height;
                    ev_out.video_img.ystride = img.ystride;
                    ev_out.video_img.ustride = img.ustride;
                    ev_out.video_img.vstride = img.vstride;
                    const uint32_t ylen = img.y_size;
                    uint8_t *y_p = TOX_TAKE(img.y);
                    TOX_SET(img.y, img.y_size, nullptr, 0);
                    TOX_SET(ev_out.video_img.y, ev_out.video_img.y_size, y_p, ylen);
                    const uint32_t ulen = img.u_size;
                    uint8_t *u_p = TOX_TAKE(img.u);
                    TOX_SET(img.u, img.u_size, nullptr, 0);
                    TOX_SET(ev_out.video_img.u, ev_out.video_img.u_size, u_p, ulen);
                    const uint32_t vlen = img.v_size;
                    uint8_t *v_p = TOX_TAKE(img.v);
                    TOX_SET(img.v, img.v_size, nullptr, 0);
                    TOX_SET(ev_out.video_img.v, ev_out.video_img.v_size, v_p, vlen);
                    push_queued_event(av, &ev_out);
                } else if (vcb != nullptr) {
                    vcb(av, fid, img.width, img.height, img.y, img.u, img.v,
                        img.ystride, img.ustride, img.vstride, user_data);
                }
            }

            vc_decoded_image_cleanup(&img);
        }
    }

    free(pcm_buf);
    free(fids);

    pthread_mutex_lock(&av->mutex);
    Mono_Time *mono_done = TOX_TAKE(av->toxav_mono_time);
    if (mono_done != nullptr) {
        if (audio) {
            calc_interval(mono_done, &av->audio_stats, frame_time, start);
        } else {
            calc_interval(mono_done, &av->video_stats, frame_time, start);
        }
    }
    av_put_mono(av, mono_done);
    pthread_mutex_unlock(&av->mutex);
}

void tox_av_audio_iterate(Tox_Av *av, void *user_data)
{
    iterate_common(av, true, user_data);
}

void tox_av_video_iterate(Tox_Av *av, void *user_data)
{
    iterate_common(av, false, user_data);
}

void tox_av_iterate(Tox_Av *av, void *user_data)
{
    tox_av_audio_iterate(av, user_data);
    tox_av_video_iterate(av, user_data);
}

bool tox_av_call(Tox_Av *av, Tox_Av_Friend_Number friend_number, uint32_t audio_bit_rate, uint32_t video_bit_rate,
                 void *user_data, Tox_Err_Av_Call *error)
{
    Tox_Err_Av_Call rc = TOX_ERR_AV_CALL_OK;
    MSI_Out_Packet out_pkt = {0};
    bool need_send = false;

    pthread_mutex_lock(&av->mutex);

    if (av->log == nullptr || av->msi == nullptr) {
        rc = TOX_ERR_AV_CALL_SYNC;
    } else if ((audio_bit_rate != 0 && audio_bit_rate_invalid(audio_bit_rate))
               || (video_bit_rate != 0 && video_bit_rate_invalid(video_bit_rate))) {
        rc = TOX_ERR_AV_CALL_INVALID_BIT_RATE;
    } else {
        const int32_t idx = call_new(av, friend_number, user_data, &rc);

        if (idx >= 0 && av->calls != nullptr && (uint32_t)idx < av->calls_cap && av->calls[idx].call != nullptr) {
            ToxAVCall *call = av->calls[idx].call;
            call->audio_bit_rate = audio_bit_rate;
            call->video_bit_rate = video_bit_rate;

            call->previous_self_capabilities = MSI_CAP_R_AUDIO | MSI_CAP_R_VIDEO;
            call->previous_self_capabilities |= audio_bit_rate > 0 ? MSI_CAP_S_AUDIO : 0;
            call->previous_self_capabilities |= video_bit_rate > 0 ? MSI_CAP_S_VIDEO : 0;

            MSICall msi_call = {0};
            if (msi_invite(av->log, av->msi, friend_number, call->previous_self_capabilities, &msi_call, &out_pkt) != 0) {
                call_end_by_friend(av, friend_number);
                rc = TOX_ERR_AV_CALL_SYNC;
            } else {
                need_send = true;
            }
        }
    }

    pthread_mutex_unlock(&av->mutex);

    if (need_send) {
        if (send_msi_out_packet(av, &out_pkt, user_data) != 0) {
            pthread_mutex_lock(&av->mutex);
            if (av->log != nullptr && av->msi != nullptr) {
                msi_invite_rollback(av->log, av->msi, friend_number);
            }
            call_end_by_friend(av, friend_number);
            pthread_mutex_unlock(&av->mutex);
            rc = TOX_ERR_AV_CALL_SYNC;
        }
    }

    if (error != nullptr) {
        *error = rc;
    }

    return rc == TOX_ERR_AV_CALL_OK;
}

void tox_av_callback_call(Tox_Av *av, tox_av_call_cb *callback)
{
    pthread_mutex_lock(&av->mutex);
    av->ccb = callback;
    pthread_mutex_unlock(&av->mutex);
}

bool tox_av_answer(Tox_Av *av, Tox_Av_Friend_Number friend_number, uint32_t audio_bit_rate, uint32_t video_bit_rate,
                   void *user_data, Tox_Err_Av_Answer *error)
{
    Tox_Err_Av_Answer rc = TOX_ERR_AV_ANSWER_OK;
    MSI_Out_Packet out_pkt = {0};
    uint8_t self_caps = 0;
    bool need_send = false;

    pthread_mutex_lock(&av->mutex);

    if (av->log == nullptr || av->msi == nullptr) {
        rc = TOX_ERR_AV_ANSWER_SYNC;
    } else if ((audio_bit_rate != 0 && audio_bit_rate_invalid(audio_bit_rate))
               || (video_bit_rate != 0 && video_bit_rate_invalid(video_bit_rate))) {
        rc = TOX_ERR_AV_ANSWER_INVALID_BIT_RATE;
    } else {
        const int32_t idx = call_index_get(av, friend_number);

        if (idx < 0 || av->calls == nullptr || (uint32_t)idx >= av->calls_cap
                || av->calls[idx].call == nullptr || av->calls[idx].call->active) {
            rc = friend_is_connected(av, friend_number, user_data)
                 ? TOX_ERR_AV_ANSWER_FRIEND_NOT_CALLING
                 : TOX_ERR_AV_ANSWER_FRIEND_NOT_FOUND;
        } else if (!call_prepare_transmission(av, (uint32_t)idx)) {
            rc = TOX_ERR_AV_ANSWER_CODEC_INITIALIZATION;
        } else {
            ToxAVCall *call = av->calls[idx].call;
            call->audio_bit_rate = audio_bit_rate;
            call->video_bit_rate = video_bit_rate;

            self_caps = MSI_CAP_R_AUDIO | MSI_CAP_R_VIDEO;
            self_caps |= audio_bit_rate > 0 ? MSI_CAP_S_AUDIO : 0;
            self_caps |= video_bit_rate > 0 ? MSI_CAP_S_VIDEO : 0;
            call->previous_self_capabilities = self_caps;

            Logger *log = TOX_TAKE(av->log);
            const int prep_rc = (log != nullptr && av->msi != nullptr)
                                ? msi_answer_prepare(log, av->msi, friend_number, self_caps, &out_pkt)
                                : -1;
            if (prep_rc != 0) {
                call = call_get(av, friend_number);
                if (call != nullptr) {
                    call_kill_transmission(call, log);
                }
                rc = TOX_ERR_AV_ANSWER_SYNC;
            } else {
                need_send = true;
            }
            av_put_log(av, log);
        }
    }

    pthread_mutex_unlock(&av->mutex);

    if (need_send) {
        const bool sent = send_msi_out_packet(av, &out_pkt, user_data) == 0;
        pthread_mutex_lock(&av->mutex);
        Logger *log = TOX_TAKE(av->log);
        MSICall msi_call = {0};
        if (!sent || log == nullptr || av->msi == nullptr
                || msi_answer_commit(log, av->msi, friend_number, self_caps, &msi_call) != 0) {
            ToxAVCall *call = call_get(av, friend_number);
            if (call != nullptr) {
                call_kill_transmission(call, log);
            }
            rc = TOX_ERR_AV_ANSWER_SYNC;
        }
        av_put_log(av, log);
        pthread_mutex_unlock(&av->mutex);
    }

    if (error != nullptr) {
        *error = rc;
    }

    return rc == TOX_ERR_AV_ANSWER_OK;
}

void tox_av_callback_call_state(Tox_Av *av, tox_av_call_state_cb *callback)
{
    pthread_mutex_lock(&av->mutex);
    av->scb = callback;
    pthread_mutex_unlock(&av->mutex);
}

static bool change_msi_capabilities(Tox_Av *_Nonnull av, Tox_Av_Friend_Number friend_number,
                                    uint8_t new_caps, void *_Nullable user_data)
{
    if (av->log == nullptr || av->msi == nullptr) {
        return false;
    }

    MSI_Out_Packet out_pkt = {0};
    if (msi_change_capabilities_prepare(av->log, av->msi, friend_number, new_caps, &out_pkt) != 0) {
        return false;
    }

    pthread_mutex_unlock(&av->mutex);
    const bool sent = send_msi_out_packet(av, &out_pkt, user_data) == 0;
    pthread_mutex_lock(&av->mutex);

    if (!sent || av->log == nullptr || av->msi == nullptr) {
        return false;
    }

    return msi_change_capabilities_commit(av->log, av->msi, friend_number, new_caps) == 0;
}

bool tox_av_call_control(Tox_Av *av, Tox_Av_Friend_Number friend_number, Tox_Av_Call_Control control,
                         void *user_data, Tox_Err_Av_Call_Control *error)
{
    Tox_Err_Av_Call_Control rc = TOX_ERR_AV_CALL_CONTROL_OK;

    pthread_mutex_lock(&av->mutex);

    MSICall msi_call = {0};
    const bool has_msi = av->msi != nullptr && msi_get_call(av->msi, friend_number, &msi_call);
    ToxAVCall *call = call_get(av, friend_number);

    if (call == nullptr && !friend_is_connected(av, friend_number, user_data)) {
        rc = TOX_ERR_AV_CALL_CONTROL_FRIEND_NOT_FOUND;
    } else if (call == nullptr || !has_msi || (!call->active && control != TOX_AV_CALL_CONTROL_CANCEL)) {
        rc = TOX_ERR_AV_CALL_CONTROL_FRIEND_NOT_IN_CALL;
    } else {
        switch (control) {
            case TOX_AV_CALL_CONTROL_RESUME: {
                if (msi_call.self_capabilities != 0 || call->previous_self_capabilities == 0) {
                    rc = TOX_ERR_AV_CALL_CONTROL_INVALID_TRANSITION;
                    break;
                }
                const uint8_t target_caps = call->previous_self_capabilities;
                if (!change_msi_capabilities(av, friend_number, target_caps, user_data)) {
                    rc = TOX_ERR_AV_CALL_CONTROL_SYNC;
                    break;
                }
                call = call_get(av, friend_number);
                if (call != nullptr) {
                    rtp_allow_receiving_mark(call->audio_rtp);
                    rtp_allow_receiving_mark(call->video_rtp);
                }
                break;
            }

            case TOX_AV_CALL_CONTROL_PAUSE: {
                if (msi_call.self_capabilities == 0) {
                    rc = TOX_ERR_AV_CALL_CONTROL_INVALID_TRANSITION;
                    break;
                }
                call->previous_self_capabilities = msi_call.self_capabilities;
                if (!change_msi_capabilities(av, friend_number, 0, user_data)) {
                    rc = TOX_ERR_AV_CALL_CONTROL_SYNC;
                    break;
                }
                call = call_get(av, friend_number);
                if (call != nullptr) {
                    rtp_stop_receiving_mark(call->audio_rtp);
                    rtp_stop_receiving_mark(call->video_rtp);
                }
                break;
            }

            case TOX_AV_CALL_CONTROL_CANCEL: {
                MSI_Out_Packet out_pkt = {0};
                if (av->log == nullptr || av->msi == nullptr
                        || msi_hangup_prepare(av->log, av->msi, friend_number, &out_pkt) != 0) {
                    rc = TOX_ERR_AV_CALL_CONTROL_SYNC;
                    break;
                }
                pthread_mutex_unlock(&av->mutex);
                const bool sent = send_msi_out_packet(av, &out_pkt, user_data) == 0;
                pthread_mutex_lock(&av->mutex);
                if (!sent || av->log == nullptr || av->msi == nullptr
                        || msi_hangup_commit(av->log, av->msi, friend_number) != 0) {
                    rc = TOX_ERR_AV_CALL_CONTROL_SYNC;
                    break;
                }
                call_end_by_friend(av, friend_number);
                break;
            }

            case TOX_AV_CALL_CONTROL_MUTE_AUDIO: {
                if ((msi_call.self_capabilities & MSI_CAP_R_AUDIO) == 0) {
                    rc = TOX_ERR_AV_CALL_CONTROL_INVALID_TRANSITION;
                    break;
                }
                if (!change_msi_capabilities(av, friend_number, (uint8_t)(msi_call.self_capabilities ^ MSI_CAP_R_AUDIO), user_data)) {
                    rc = TOX_ERR_AV_CALL_CONTROL_SYNC;
                    break;
                }
                call = call_get(av, friend_number);
                if (call != nullptr) {
                    rtp_stop_receiving_mark(call->audio_rtp);
                }
                break;
            }

            case TOX_AV_CALL_CONTROL_UNMUTE_AUDIO: {
                if ((msi_call.self_capabilities & MSI_CAP_R_AUDIO) != 0) {
                    rc = TOX_ERR_AV_CALL_CONTROL_INVALID_TRANSITION;
                    break;
                }
                if (!change_msi_capabilities(av, friend_number, (uint8_t)(msi_call.self_capabilities | MSI_CAP_R_AUDIO), user_data)) {
                    rc = TOX_ERR_AV_CALL_CONTROL_SYNC;
                    break;
                }
                call = call_get(av, friend_number);
                if (call != nullptr) {
                    rtp_allow_receiving_mark(call->audio_rtp);
                }
                break;
            }

            case TOX_AV_CALL_CONTROL_HIDE_VIDEO: {
                if ((msi_call.self_capabilities & MSI_CAP_R_VIDEO) == 0) {
                    rc = TOX_ERR_AV_CALL_CONTROL_INVALID_TRANSITION;
                    break;
                }
                if (!change_msi_capabilities(av, friend_number, (uint8_t)(msi_call.self_capabilities ^ MSI_CAP_R_VIDEO), user_data)) {
                    rc = TOX_ERR_AV_CALL_CONTROL_SYNC;
                    break;
                }
                call = call_get(av, friend_number);
                if (call != nullptr) {
                    rtp_stop_receiving_mark(call->video_rtp);
                }
                break;
            }

            case TOX_AV_CALL_CONTROL_SHOW_VIDEO: {
                if ((msi_call.self_capabilities & MSI_CAP_R_VIDEO) != 0) {
                    rc = TOX_ERR_AV_CALL_CONTROL_INVALID_TRANSITION;
                    break;
                }
                if (!change_msi_capabilities(av, friend_number, (uint8_t)(msi_call.self_capabilities | MSI_CAP_R_VIDEO), user_data)) {
                    rc = TOX_ERR_AV_CALL_CONTROL_SYNC;
                    break;
                }
                call = call_get(av, friend_number);
                if (call != nullptr) {
                    rtp_allow_receiving_mark(call->video_rtp);
                }
                break;
            }
        }
    }

    pthread_mutex_unlock(&av->mutex);

    if (error != nullptr) {
        *error = rc;
    }

    return rc == TOX_ERR_AV_CALL_CONTROL_OK;
}

bool tox_av_audio_set_bit_rate(Tox_Av *av, Tox_Av_Friend_Number friend_number, uint32_t bit_rate,
                               void *user_data, Tox_Err_Av_Bit_Rate_Set *error)
{
    Tox_Err_Av_Bit_Rate_Set rc = TOX_ERR_AV_BIT_RATE_SET_OK;

    if (bit_rate > 0 && audio_bit_rate_invalid(bit_rate)) {
        rc = TOX_ERR_AV_BIT_RATE_SET_INVALID_BIT_RATE;
        if (error != nullptr) {
            *error = rc;
        }
        return false;
    }

    pthread_mutex_lock(&av->mutex);
    MSICall msi_call = {0};
    const bool has_msi = av->msi != nullptr && msi_get_call(av->msi, friend_number, &msi_call);
    ToxAVCall *call = call_get(av, friend_number);

    if (call == nullptr && !friend_is_connected(av, friend_number, user_data)) {
        rc = TOX_ERR_AV_BIT_RATE_SET_FRIEND_NOT_FOUND;
    } else if (call == nullptr || !has_msi || !call->active || msi_call.state != MSI_CALL_ACTIVE) {
        rc = TOX_ERR_AV_BIT_RATE_SET_FRIEND_NOT_IN_CALL;
    } else if (call->audio_bit_rate != bit_rate) {
        if (bit_rate == 0) {
            if (!change_msi_capabilities(av, friend_number, (uint8_t)(msi_call.self_capabilities ^ MSI_CAP_S_AUDIO), user_data)) {
                rc = TOX_ERR_AV_BIT_RATE_SET_SYNC;
            } else {
                call = call_get(av, friend_number);
                if (call != nullptr) {
                    call->audio_bit_rate = 0;
                }
            }
        } else {
            const bool was_zero = call->audio_bit_rate == 0;
            if (was_zero && !change_msi_capabilities(av, friend_number, (uint8_t)(msi_call.self_capabilities | MSI_CAP_S_AUDIO), user_data)) {
                rc = TOX_ERR_AV_BIT_RATE_SET_SYNC;
            } else {
                call = call_get(av, friend_number);
                if (call != nullptr) {
                    call->audio_bit_rate = bit_rate;
                }
            }
        }
    }

    pthread_mutex_unlock(&av->mutex);

    if (error != nullptr) {
        *error = rc;
    }

    return rc == TOX_ERR_AV_BIT_RATE_SET_OK;
}

bool tox_av_video_set_bit_rate(Tox_Av *av, Tox_Av_Friend_Number friend_number, uint32_t bit_rate,
                               void *user_data, Tox_Err_Av_Bit_Rate_Set *error)
{
    Tox_Err_Av_Bit_Rate_Set rc = TOX_ERR_AV_BIT_RATE_SET_OK;

    if (bit_rate > 0 && video_bit_rate_invalid(bit_rate)) {
        rc = TOX_ERR_AV_BIT_RATE_SET_INVALID_BIT_RATE;
        if (error != nullptr) {
            *error = rc;
        }
        return false;
    }

    pthread_mutex_lock(&av->mutex);
    MSICall msi_call = {0};
    const bool has_msi = av->msi != nullptr && msi_get_call(av->msi, friend_number, &msi_call);
    ToxAVCall *call = call_get(av, friend_number);

    if (call == nullptr && !friend_is_connected(av, friend_number, user_data)) {
        rc = TOX_ERR_AV_BIT_RATE_SET_FRIEND_NOT_FOUND;
    } else if (call == nullptr || !has_msi || !call->active || msi_call.state != MSI_CALL_ACTIVE) {
        rc = TOX_ERR_AV_BIT_RATE_SET_FRIEND_NOT_IN_CALL;
    } else if (call->video_bit_rate != bit_rate) {
        if (bit_rate == 0) {
            if (!change_msi_capabilities(av, friend_number, (uint8_t)(msi_call.self_capabilities ^ MSI_CAP_S_VIDEO), user_data)) {
                rc = TOX_ERR_AV_BIT_RATE_SET_SYNC;
            } else {
                call = call_get(av, friend_number);
                if (call != nullptr) {
                    call->video_bit_rate = 0;
                }
            }
        } else {
            const bool was_zero = call->video_bit_rate == 0;
            if (was_zero && !change_msi_capabilities(av, friend_number, (uint8_t)(msi_call.self_capabilities | MSI_CAP_S_VIDEO), user_data)) {
                rc = TOX_ERR_AV_BIT_RATE_SET_SYNC;
            } else {
                call = call_get(av, friend_number);
                if (call != nullptr) {
                    call->video_bit_rate = bit_rate;
                }
            }
        }
    }

    pthread_mutex_unlock(&av->mutex);

    if (error != nullptr) {
        *error = rc;
    }

    return rc == TOX_ERR_AV_BIT_RATE_SET_OK;
}

void tox_av_callback_audio_bit_rate(Tox_Av *av, tox_av_audio_bit_rate_cb *callback)
{
    pthread_mutex_lock(&av->mutex);
    av->abcb = callback;
    pthread_mutex_unlock(&av->mutex);
}

void tox_av_callback_video_bit_rate(Tox_Av *av, tox_av_video_bit_rate_cb *callback)
{
    pthread_mutex_lock(&av->mutex);
    av->vbcb = callback;
    pthread_mutex_unlock(&av->mutex);
}

static void flush_rtp_sender(Tox_Av *_Nonnull av, Tox_Av_Friend_Number friend_number,
                             RTP_Packet_Sender *_Nonnull sender,
                             const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(data_length) data,
                             uint32_t data_length, void *_Nullable user_data)
{
    uint8_t rdata[RTP_MAX_PACKET_SIZE];
    uint16_t rdata_len = 0;

    while (rtp_send_next_packet(sender, data, data_length, rdata, &rdata_len)) {
        send_lossy_packet(av, friend_number, rdata, rdata_len, user_data);
    }
}

bool tox_av_audio_send_frame(Tox_Av *av, Tox_Av_Friend_Number friend_number,
                             const int16_t *TOX_COUNTED_BY_OR_NULL((size_t)sample_count * channels) pcm,
                             uint32_t sample_count, uint8_t channels, uint32_t sampling_rate,
                             void *user_data, Tox_Err_Av_Send_Frame *error)
{
    Tox_Err_Av_Send_Frame rc = TOX_ERR_AV_SEND_FRAME_OK;

    if (pthread_mutex_trylock(&av->mutex) != 0) {
        rc = TOX_ERR_AV_SEND_FRAME_SYNC;
        if (error != nullptr) {
            *error = rc;
        }
        return false;
    }

    MSICall msi_call = {0};
    const bool has_msi = av->msi != nullptr && msi_get_call(av->msi, friend_number, &msi_call);
    ToxAVCall *call = call_get(av, friend_number);

    if (call == nullptr && !friend_is_connected(av, friend_number, user_data)) {
        pthread_mutex_unlock(&av->mutex);
        rc = TOX_ERR_AV_SEND_FRAME_FRIEND_NOT_FOUND;
    } else if (call == nullptr || !has_msi || !call->active || msi_call.state != MSI_CALL_ACTIVE) {
        pthread_mutex_unlock(&av->mutex);
        rc = TOX_ERR_AV_SEND_FRAME_FRIEND_NOT_IN_CALL;
    } else if (call->audio_bit_rate == 0 ||
               (msi_call.self_capabilities & MSI_CAP_S_AUDIO) == 0 ||
               (msi_call.peer_capabilities & MSI_CAP_R_AUDIO) == 0) {
        pthread_mutex_unlock(&av->mutex);
        rc = TOX_ERR_AV_SEND_FRAME_PAYLOAD_TYPE_DISABLED;
    } else if (call->audio == nullptr || call->audio_rtp == nullptr) {
        pthread_mutex_unlock(&av->mutex);
        rc = TOX_ERR_AV_SEND_FRAME_FRIEND_NOT_IN_CALL;
    } else if (pcm == nullptr) {
        pthread_mutex_unlock(&av->mutex);
        rc = TOX_ERR_AV_SEND_FRAME_NULL;
    } else if (channels == 0 || channels > 2 || sample_count > AUDIO_MAX_BUFFER_SIZE_PCM16) {
        pthread_mutex_unlock(&av->mutex);
        rc = TOX_ERR_AV_SEND_FRAME_INVALID;
    } else {
        Logger *log = TOX_TAKE(av->log);
        Mono_Time *mono = TOX_TAKE(av->toxav_mono_time);
        call = call_get(av, friend_number);

        if (call == nullptr || call->audio == nullptr || call->audio_rtp == nullptr || log == nullptr) {
            av_put_log(av, log);
            av_put_mono(av, mono);
            pthread_mutex_unlock(&av->mutex);
            rc = TOX_ERR_AV_SEND_FRAME_FRIEND_NOT_IN_CALL;
        } else if (ac_reconfigure_encoder(call->audio, log, call->audio_bit_rate * 1000U, sampling_rate, channels) != 0) {
            av_put_log(av, log);
            av_put_mono(av, mono);
            pthread_mutex_unlock(&av->mutex);
            rc = TOX_ERR_AV_SEND_FRAME_INVALID;
        } else {
            uint8_t dest[AUDIO_MAX_BUFFER_SIZE_PCM16 + sizeof(uint32_t)];
            const size_t payload_cap = sample_count;
            net_pack_u32(dest, sampling_rate);
            const int vrc = ac_encode(call->audio, log, pcm, sample_count, channels,
                                      &dest[sizeof(uint32_t)], payload_cap);

            if (vrc < 0) {
                av_put_log(av, log);
                av_put_mono(av, mono);
                pthread_mutex_unlock(&av->mutex);
                rc = TOX_ERR_AV_SEND_FRAME_INVALID;
            } else {
                const uint32_t total_len = (uint32_t)vrc + (uint32_t)sizeof(uint32_t);
                RTP_Packet_Sender sender = {0};
                const bool begun = rtp_send_begin(call->audio_rtp, mono, total_len, false, &sender);
                av_put_log(av, log);
                av_put_mono(av, mono);
                pthread_mutex_unlock(&av->mutex);

                if (!begun) {
                    rc = TOX_ERR_AV_SEND_FRAME_RTP_FAILED;
                } else {
                    flush_rtp_sender(av, friend_number, &sender, dest, total_len, user_data);
                }
            }
        }
    }

    if (error != nullptr) {
        *error = rc;
    }

    return rc == TOX_ERR_AV_SEND_FRAME_OK;
}

bool tox_av_video_send_frame(
    Tox_Av *av, Tox_Av_Friend_Number friend_number, uint16_t width, uint16_t height,
    const uint8_t *TOX_COUNTED_BY_OR_NULL((size_t)width * height) y,
    const uint8_t *TOX_COUNTED_BY_OR_NULL((size_t)(width / 2U) * (height / 2U)) u,
    const uint8_t *TOX_COUNTED_BY_OR_NULL((size_t)(width / 2U) * (height / 2U)) v,
    void *user_data, Tox_Err_Av_Send_Frame *error)
{
    Tox_Err_Av_Send_Frame rc = TOX_ERR_AV_SEND_FRAME_OK;
    int video_encode_flags = 0;

    if (pthread_mutex_trylock(&av->mutex) != 0) {
        rc = TOX_ERR_AV_SEND_FRAME_SYNC;
        if (error != nullptr) {
            *error = rc;
        }
        return false;
    }

    MSICall msi_call = {0};
    const bool has_msi = av->msi != nullptr && msi_get_call(av->msi, friend_number, &msi_call);
    ToxAVCall *call = call_get(av, friend_number);

    if (call == nullptr && !friend_is_connected(av, friend_number, user_data)) {
        pthread_mutex_unlock(&av->mutex);
        rc = TOX_ERR_AV_SEND_FRAME_FRIEND_NOT_FOUND;
    } else if (call == nullptr || !has_msi || !call->active || msi_call.state != MSI_CALL_ACTIVE) {
        pthread_mutex_unlock(&av->mutex);
        rc = TOX_ERR_AV_SEND_FRAME_FRIEND_NOT_IN_CALL;
    } else if (call->video_bit_rate == 0 ||
               (msi_call.self_capabilities & MSI_CAP_S_VIDEO) == 0 ||
               (msi_call.peer_capabilities & MSI_CAP_R_VIDEO) == 0) {
        pthread_mutex_unlock(&av->mutex);
        rc = TOX_ERR_AV_SEND_FRAME_PAYLOAD_TYPE_DISABLED;
    } else if (call->video == nullptr || call->video_rtp == nullptr) {
        pthread_mutex_unlock(&av->mutex);
        rc = TOX_ERR_AV_SEND_FRAME_FRIEND_NOT_IN_CALL;
    } else if (y == nullptr || u == nullptr || v == nullptr) {
        pthread_mutex_unlock(&av->mutex);
        rc = TOX_ERR_AV_SEND_FRAME_NULL;
    } else {
        Logger *log = TOX_TAKE(av->log);
        Mono_Time *mono = TOX_TAKE(av->toxav_mono_time);
        call = call_get(av, friend_number);

        if (call == nullptr || call->video == nullptr || call->video_rtp == nullptr || log == nullptr) {
            av_put_log(av, log);
            av_put_mono(av, mono);
            pthread_mutex_unlock(&av->mutex);
            rc = TOX_ERR_AV_SEND_FRAME_FRIEND_NOT_IN_CALL;
        } else if (vc_reconfigure_encoder(call->video, log, call->video_bit_rate, width, height, -1) != 0) {
            av_put_log(av, log);
            av_put_mono(av, mono);
            pthread_mutex_unlock(&av->mutex);
            rc = TOX_ERR_AV_SEND_FRAME_INVALID;
        } else {
            const uint32_t ssrc = rtp_session_get_ssrc(call->video_rtp);
            if (ssrc < VIDEO_SEND_X_KEYFRAMES_FIRST) {
                video_encode_flags = VC_EFLAG_FORCE_KF;
                LOGGER_DEBUG(log, "I_FRAME_FLAG:%u only-i-frame mode", ssrc);
                rtp_session_set_ssrc(call->video_rtp, ssrc + 1U);
            } else if (ssrc == VIDEO_SEND_X_KEYFRAMES_FIRST) {
                video_encode_flags = VC_EFLAG_NONE;
                LOGGER_DEBUG(log, "I_FRAME_FLAG:%u normal mode", ssrc);
                rtp_session_set_ssrc(call->video_rtp, ssrc + 1U);
            }

            if (vc_encode(call->video, log, width, height, y, u, v, video_encode_flags) != 0) {
                av_put_log(av, log);
                av_put_mono(av, mono);
                pthread_mutex_unlock(&av->mutex);
                rc = TOX_ERR_AV_SEND_FRAME_INVALID;
            } else {
                vc_increment_frame_counter(call->video);
                av_put_log(av, log);
                av_put_mono(av, mono);

                for (;;) {
                    call = call_get(av, friend_number);
                    if (call == nullptr || !call->active || call->video == nullptr || call->video_rtp == nullptr) {
                        pthread_mutex_unlock(&av->mutex);
                        break;
                    }

                    VC_Encoded_Packet pkt = {0};
                    if (vc_get_cx_data(call->video, &pkt) == 0) {
                        vc_encoded_packet_cleanup(&pkt);
                        pthread_mutex_unlock(&av->mutex);
                        break;
                    }

                    Mono_Time *mono_loop = TOX_TAKE(av->toxav_mono_time);
                    call = call_get(av, friend_number);
                    RTP_Packet_Sender sender = {0};
                    const bool begun = (call != nullptr && call->video_rtp != nullptr)
                                       && rtp_send_begin(call->video_rtp, mono_loop,
                                                         pkt.size, pkt.is_keyframe, &sender);
                    av_put_mono(av, mono_loop);
                    pthread_mutex_unlock(&av->mutex);

                    if (!begun) {
                        vc_encoded_packet_cleanup(&pkt);
                        rc = TOX_ERR_AV_SEND_FRAME_RTP_FAILED;
                        break;
                    }

                    flush_rtp_sender(av, friend_number, &sender, pkt.data, pkt.size, user_data);
                    vc_encoded_packet_cleanup(&pkt);

                    pthread_mutex_lock(&av->mutex);
                }
            }
        }
    }

    if (error != nullptr) {
        *error = rc;
    }

    return rc == TOX_ERR_AV_SEND_FRAME_OK;
}

void tox_av_callback_audio_receive_frame(Tox_Av *av, tox_av_audio_receive_frame_cb *callback)
{
    pthread_mutex_lock(&av->mutex);
    av->acb = callback;
    pthread_mutex_unlock(&av->mutex);
}

void tox_av_callback_video_receive_frame(Tox_Av *av, tox_av_video_receive_frame_cb *callback)
{
    pthread_mutex_lock(&av->mutex);
    av->vcb = callback;
    pthread_mutex_unlock(&av->mutex);
}

static bool audio_bit_rate_invalid(uint32_t bit_rate)
{
    return bit_rate < 6 || bit_rate > 510;
}

static bool video_bit_rate_invalid(uint32_t bit_rate)
{
    return bit_rate > 1000000;
}

static bool invoke_call_state_callback(Tox_Av *av, Tox_Av_Friend_Number friend_number,
                                       uint32_t state, void *user_data)
{
    pthread_mutex_lock(&av->mutex);
    tox_av_call_state_cb *scb = av->scb;
    const bool compat_mode = av->queue_mode;
    const bool has_compat_scb = av->has_compat_call_state_cb;
    pthread_mutex_unlock(&av->mutex);

    if (compat_mode) {
        if (!has_compat_scb) {
            return false;
        }
        Tox_Av_Queued_Event ev = {0};
        ev.type = TOX_AV_EVENT_CALL_STATE;
        ev.friend_number = friend_number;
        ev.state = state;
        push_queued_event(av, &ev);
        return true;
    }

    if (scb != nullptr) {
        scb(av, friend_number, state, user_data);
        return true;
    }

    return false;
}

static int32_t call_new(Tox_Av *av, Tox_Av_Friend_Number friend_number, void *user_data, Tox_Err_Av_Call *error)
{
    if (!friend_is_connected(av, friend_number, user_data)) {
        *error = TOX_ERR_AV_CALL_FRIEND_NOT_FOUND;
        return -1;
    }

    if (call_index_get(av, friend_number) >= 0) {
        *error = TOX_ERR_AV_CALL_FRIEND_ALREADY_IN_CALL;
        return -1;
    }

    if (av->calls_count == av->calls_cap) {
        const uint32_t new_cap = av->calls_cap == 0 ? 4U : av->calls_cap * 2U;
        if (new_cap <= av->calls_cap) {
            *error = TOX_ERR_AV_CALL_MALLOC;
            return -1;
        }

        ToxAVCall_Slot *new_slots = (ToxAVCall_Slot *)calloc(new_cap, sizeof(ToxAVCall_Slot));
        if (new_slots == nullptr) {
            *error = TOX_ERR_AV_CALL_MALLOC;
            return -1;
        }

        if (av->calls != nullptr) {
            const uint32_t n = av->calls_count < av->calls_cap ? av->calls_count : av->calls_cap;
            for (uint32_t i = 0; i < n; ++i) {
                new_slots[i].call = TOX_TAKE(av->calls[i].call);
            }
            ToxAVCall_Slot *old = TOX_TAKE(av->calls);
            TOX_SET(av->calls, av->calls_cap, new_slots, new_cap);
            clear_call_slot(old, av->log);
            free(old);
        } else {
            TOX_SET(av->calls, av->calls_cap, new_slots, new_cap);
        }
    }

    if (av->calls == nullptr || av->calls_count >= av->calls_cap) {
        *error = TOX_ERR_AV_CALL_MALLOC;
        return -1;
    }

    ToxAVCall *call = (ToxAVCall *)calloc(1, sizeof(ToxAVCall));

    if (call == nullptr) {
        *error = TOX_ERR_AV_CALL_MALLOC;
        return -1;
    }

    call->friend_number = friend_number;

    if (create_recursive_mutex(&call->toxav_call_mutex) != 0) {
        free(call);
        *error = TOX_ERR_AV_CALL_MALLOC;
        return -1;
    }

    const uint32_t idx = av->calls_count;
    call_free(TOX_TAKE(av->calls[idx].call), av->log);
    av->calls[idx].call = call;
    ++av->calls_count;
    *error = TOX_ERR_AV_CALL_OK;
    return (int32_t)idx;
}

static void call_end_by_friend(Tox_Av *av, Tox_Av_Friend_Number friend_number)
{
    const int32_t idx = call_index_get(av, friend_number);

    if (idx < 0 || av->calls == nullptr || (uint32_t)idx >= av->calls_cap) {
        return;
    }

    ToxAVCall *call = TOX_TAKE(av->calls[idx].call);
    const uint32_t last = av->calls_count - 1U;
    if ((uint32_t)idx != last && last < av->calls_cap) {
        av->calls[idx].call = TOX_TAKE(av->calls[last].call);
    }
    --av->calls_count;

    call_free(call, av->log);
}

static bool call_mutexes_new(ToxAVCall *_Nonnull call)
{
    if (create_recursive_mutex(&call->mutex_audio) != 0) {
        return false;
    }

    if (create_recursive_mutex(&call->mutex_video) != 0) {
        pthread_mutex_destroy(&call->mutex_audio);
        return false;
    }

    return true;
}

static bool call_prepare_transmission(Tox_Av *av, uint32_t call_idx)
{
    if (av->calls == nullptr || call_idx >= av->calls_cap || av->calls[call_idx].call == nullptr) {
        return false;
    }

    if (av->log == nullptr || av->toxav_mono_time == nullptr) {
        return false;
    }

    if (av->acb == nullptr && av->vcb == nullptr && !(av->queue_mode && (av->has_compat_audio_cb || av->has_compat_video_cb))) {
        return false;
    }

    Logger *log = TOX_TAKE(av->log);
    Mono_Time *mono = TOX_TAKE(av->toxav_mono_time);

    if (log == nullptr || mono == nullptr) {
        av_put_log(av, log);
        av_put_mono(av, mono);
        return false;
    }

    ToxAVCall *call = av->calls[call_idx].call;

    if (call->active) {
        LOGGER_WARNING(log, "Call already active!");
        av_put_log(av, log);
        av_put_mono(av, mono);
        return true;
    }

    if (!call_mutexes_new(call)) {
        av_put_log(av, log);
        av_put_mono(av, mono);
        return false;
    }

    BWController *bwc = bwc_new(log, call->friend_number, mono);
    ACSession *audio = ac_new(log, call->friend_number);
    VCSession *video = vc_new(log, mono, call->friend_number);
    RTPSession *TOX_OWNED _Nullable audio_rtp = nullptr;
    if (audio != nullptr) {
        audio_rtp = rtp_new(log, RTP_TYPE_AUDIO);
    }
    RTPSession *TOX_OWNED _Nullable video_rtp = nullptr;
    if (video != nullptr) {
        video_rtp = rtp_new(log, RTP_TYPE_VIDEO);
    }

    bwc_kill(TOX_TAKE(call->bwc));
    ac_kill(TOX_TAKE(call->audio), log);
    vc_kill(TOX_TAKE(call->video), log);
    rtp_kill(log, TOX_TAKE(call->audio_rtp));
    rtp_kill(log, TOX_TAKE(call->video_rtp));

    call->bwc = bwc;
    call->audio = audio;
    call->video = video;
    call->audio_rtp = audio_rtp;
    call->video_rtp = video_rtp;
    call->active = true;

    if (call->audio_rtp == nullptr || call->video_rtp == nullptr) {
        LOGGER_ERROR(log, "Failed to create the audio and video sessions");
        call_kill_transmission(call, log);
        av_put_log(av, log);
        av_put_mono(av, mono);
        return false;
    }

    av_put_log(av, log);
    av_put_mono(av, mono);
    return true;
}

static void call_kill_transmission(ToxAVCall *call, const Logger *_Nullable log)
{
    if (!call->active) {
        return;
    }

    call->active = false;

    pthread_mutex_lock(&call->toxav_call_mutex);
    pthread_mutex_unlock(&call->toxav_call_mutex);

    pthread_mutex_lock(&call->mutex_audio);
    rtp_kill(log, TOX_TAKE(call->audio_rtp));
    ac_kill(TOX_TAKE(call->audio), log);
    pthread_mutex_unlock(&call->mutex_audio);

    pthread_mutex_lock(&call->mutex_video);
    rtp_kill(log, TOX_TAKE(call->video_rtp));
    vc_kill(TOX_TAKE(call->video), log);
    pthread_mutex_unlock(&call->mutex_video);

    bwc_kill(TOX_TAKE(call->bwc));

    pthread_mutex_destroy(&call->mutex_audio);
    pthread_mutex_destroy(&call->mutex_video);
}

const char *tox_err_av_new_to_string(Tox_Err_Av_New value)
{
    switch (value) {
        case TOX_ERR_AV_NEW_OK:
            return "TOX_ERR_AV_NEW_OK";

        case TOX_ERR_AV_NEW_MALLOC:
            return "TOX_ERR_AV_NEW_MALLOC";
    }

    return "<invalid Tox_Err_Av_New>";
}

const char *tox_err_av_receive_packet_to_string(Tox_Err_Av_Receive_Packet value)
{
    switch (value) {
        case TOX_ERR_AV_RECEIVE_PACKET_OK:
            return "TOX_ERR_AV_RECEIVE_PACKET_OK";

        case TOX_ERR_AV_RECEIVE_PACKET_FRIEND_NOT_FOUND:
            return "TOX_ERR_AV_RECEIVE_PACKET_FRIEND_NOT_FOUND";
    }

    return "<invalid Tox_Err_Av_Receive_Packet>";
}

const char *tox_err_av_friend_connection_status_to_string(Tox_Err_Av_Friend_Connection_Status value)
{
    switch (value) {
        case TOX_ERR_AV_FRIEND_CONNECTION_STATUS_OK:
            return "TOX_ERR_AV_FRIEND_CONNECTION_STATUS_OK";

        case TOX_ERR_AV_FRIEND_CONNECTION_STATUS_MALLOC:
            return "TOX_ERR_AV_FRIEND_CONNECTION_STATUS_MALLOC";

        case TOX_ERR_AV_FRIEND_CONNECTION_STATUS_FRIEND_NOT_FOUND:
            return "TOX_ERR_AV_FRIEND_CONNECTION_STATUS_FRIEND_NOT_FOUND";
    }

    return "<invalid Tox_Err_Av_Friend_Connection_Status>";
}

const char *tox_err_av_call_to_string(Tox_Err_Av_Call value)
{
    switch (value) {
        case TOX_ERR_AV_CALL_OK:
            return "TOX_ERR_AV_CALL_OK";

        case TOX_ERR_AV_CALL_MALLOC:
            return "TOX_ERR_AV_CALL_MALLOC";

        case TOX_ERR_AV_CALL_SYNC:
            return "TOX_ERR_AV_CALL_SYNC";

        case TOX_ERR_AV_CALL_FRIEND_NOT_FOUND:
            return "TOX_ERR_AV_CALL_FRIEND_NOT_FOUND";

        case TOX_ERR_AV_CALL_FRIEND_ALREADY_IN_CALL:
            return "TOX_ERR_AV_CALL_FRIEND_ALREADY_IN_CALL";

        case TOX_ERR_AV_CALL_INVALID_BIT_RATE:
            return "TOX_ERR_AV_CALL_INVALID_BIT_RATE";
    }

    return "<invalid Tox_Err_Av_Call>";
}

const char *tox_err_av_answer_to_string(Tox_Err_Av_Answer value)
{
    switch (value) {
        case TOX_ERR_AV_ANSWER_OK:
            return "TOX_ERR_AV_ANSWER_OK";

        case TOX_ERR_AV_ANSWER_SYNC:
            return "TOX_ERR_AV_ANSWER_SYNC";

        case TOX_ERR_AV_ANSWER_CODEC_INITIALIZATION:
            return "TOX_ERR_AV_ANSWER_CODEC_INITIALIZATION";

        case TOX_ERR_AV_ANSWER_FRIEND_NOT_FOUND:
            return "TOX_ERR_AV_ANSWER_FRIEND_NOT_FOUND";

        case TOX_ERR_AV_ANSWER_FRIEND_NOT_CALLING:
            return "TOX_ERR_AV_ANSWER_FRIEND_NOT_CALLING";

        case TOX_ERR_AV_ANSWER_INVALID_BIT_RATE:
            return "TOX_ERR_AV_ANSWER_INVALID_BIT_RATE";
    }

    return "<invalid Tox_Err_Av_Answer>";
}

const char *tox_av_call_control_to_string(Tox_Av_Call_Control value)
{
    switch (value) {
        case TOX_AV_CALL_CONTROL_RESUME:
            return "TOX_AV_CALL_CONTROL_RESUME";

        case TOX_AV_CALL_CONTROL_PAUSE:
            return "TOX_AV_CALL_CONTROL_PAUSE";

        case TOX_AV_CALL_CONTROL_CANCEL:
            return "TOX_AV_CALL_CONTROL_CANCEL";

        case TOX_AV_CALL_CONTROL_MUTE_AUDIO:
            return "TOX_AV_CALL_CONTROL_MUTE_AUDIO";

        case TOX_AV_CALL_CONTROL_UNMUTE_AUDIO:
            return "TOX_AV_CALL_CONTROL_UNMUTE_AUDIO";

        case TOX_AV_CALL_CONTROL_HIDE_VIDEO:
            return "TOX_AV_CALL_CONTROL_HIDE_VIDEO";

        case TOX_AV_CALL_CONTROL_SHOW_VIDEO:
            return "TOX_AV_CALL_CONTROL_SHOW_VIDEO";
    }

    return "<invalid Tox_Av_Call_Control>";
}

const char *tox_err_av_call_control_to_string(Tox_Err_Av_Call_Control value)
{
    switch (value) {
        case TOX_ERR_AV_CALL_CONTROL_OK:
            return "TOX_ERR_AV_CALL_CONTROL_OK";

        case TOX_ERR_AV_CALL_CONTROL_SYNC:
            return "TOX_ERR_AV_CALL_CONTROL_SYNC";

        case TOX_ERR_AV_CALL_CONTROL_FRIEND_NOT_FOUND:
            return "TOX_ERR_AV_CALL_CONTROL_FRIEND_NOT_FOUND";

        case TOX_ERR_AV_CALL_CONTROL_FRIEND_NOT_IN_CALL:
            return "TOX_ERR_AV_CALL_CONTROL_FRIEND_NOT_IN_CALL";

        case TOX_ERR_AV_CALL_CONTROL_INVALID_TRANSITION:
            return "TOX_ERR_AV_CALL_CONTROL_INVALID_TRANSITION";
    }

    return "<invalid Tox_Err_Av_Call_Control>";
}

const char *tox_err_av_bit_rate_set_to_string(Tox_Err_Av_Bit_Rate_Set value)
{
    switch (value) {
        case TOX_ERR_AV_BIT_RATE_SET_OK:
            return "TOX_ERR_AV_BIT_RATE_SET_OK";

        case TOX_ERR_AV_BIT_RATE_SET_SYNC:
            return "TOX_ERR_AV_BIT_RATE_SET_SYNC";

        case TOX_ERR_AV_BIT_RATE_SET_INVALID_BIT_RATE:
            return "TOX_ERR_AV_BIT_RATE_SET_INVALID_BIT_RATE";

        case TOX_ERR_AV_BIT_RATE_SET_FRIEND_NOT_FOUND:
            return "TOX_ERR_AV_BIT_RATE_SET_FRIEND_NOT_FOUND";

        case TOX_ERR_AV_BIT_RATE_SET_FRIEND_NOT_IN_CALL:
            return "TOX_ERR_AV_BIT_RATE_SET_FRIEND_NOT_IN_CALL";
    }

    return "<invalid Tox_Err_Av_Bit_Rate_Set>";
}

const char *tox_err_av_send_frame_to_string(Tox_Err_Av_Send_Frame value)
{
    switch (value) {
        case TOX_ERR_AV_SEND_FRAME_OK:
            return "TOX_ERR_AV_SEND_FRAME_OK";

        case TOX_ERR_AV_SEND_FRAME_NULL:
            return "TOX_ERR_AV_SEND_FRAME_NULL";

        case TOX_ERR_AV_SEND_FRAME_FRIEND_NOT_FOUND:
            return "TOX_ERR_AV_SEND_FRAME_FRIEND_NOT_FOUND";

        case TOX_ERR_AV_SEND_FRAME_FRIEND_NOT_IN_CALL:
            return "TOX_ERR_AV_SEND_FRAME_FRIEND_NOT_IN_CALL";

        case TOX_ERR_AV_SEND_FRAME_SYNC:
            return "TOX_ERR_AV_SEND_FRAME_SYNC";

        case TOX_ERR_AV_SEND_FRAME_INVALID:
            return "TOX_ERR_AV_SEND_FRAME_INVALID";

        case TOX_ERR_AV_SEND_FRAME_PAYLOAD_TYPE_DISABLED:
            return "TOX_ERR_AV_SEND_FRAME_PAYLOAD_TYPE_DISABLED";

        case TOX_ERR_AV_SEND_FRAME_RTP_FAILED:
            return "TOX_ERR_AV_SEND_FRAME_RTP_FAILED";
    }

    return "<invalid Tox_Err_Av_Send_Frame>";
}

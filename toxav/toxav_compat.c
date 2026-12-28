/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013-2015 Tox project.
 */

/**
 * The toxav.h API: a Tox_Av paired with a Tox instance.
 */
#include "toxav.h"

#include <pthread.h>
#include <stdlib.h>

#include "tox_av.h"
#include "tox_av_private.h"
#include "toxav_struct.h"

#include "../toxcore/Messenger.h"
#include "../toxcore/ccompat.h"
#include "../toxcore/logger.h"
#include "../toxcore/mem.h"
#include "../toxcore/net_crypto.h"
#include "../toxcore/tox.h"
#include "../toxcore/tox_private.h"
#include "../toxcore/tox_struct.h"

#define SET_ERROR_PARAMETER(param, x) \
    do {                              \
        if (param != nullptr) {       \
            *param = x;               \
        }                             \
    } while (0)

static_assert(MSI_PACKET_ID == PACKET_ID_MSI, "ToxAV and toxcore disagree on the MSI packet ID");
static_assert(RTP_MAX_PACKET_SIZE == TOX_MAX_CUSTOM_PACKET_LENGTH, "ToxAV and toxcore disagree on the packet size");

static_assert((uint32_t)TOXAV_FRIEND_CALL_STATE_NONE == (uint32_t)TOX_AV_FRIEND_CALL_STATE_NONE, "call state");
static_assert((uint32_t)TOXAV_FRIEND_CALL_STATE_ERROR == (uint32_t)TOX_AV_FRIEND_CALL_STATE_ERROR, "call state");
static_assert((uint32_t)TOXAV_FRIEND_CALL_STATE_FINISHED == (uint32_t)TOX_AV_FRIEND_CALL_STATE_FINISHED, "call state");
static_assert((uint32_t)TOXAV_FRIEND_CALL_STATE_SENDING_A == (uint32_t)TOX_AV_FRIEND_CALL_STATE_SENDING_A, "call state");
static_assert((uint32_t)TOXAV_FRIEND_CALL_STATE_SENDING_V == (uint32_t)TOX_AV_FRIEND_CALL_STATE_SENDING_V, "call state");
static_assert((uint32_t)TOXAV_FRIEND_CALL_STATE_ACCEPTING_A == (uint32_t)TOX_AV_FRIEND_CALL_STATE_ACCEPTING_A, "call state");
static_assert((uint32_t)TOXAV_FRIEND_CALL_STATE_ACCEPTING_V == (uint32_t)TOX_AV_FRIEND_CALL_STATE_ACCEPTING_V, "call state");

struct ToxAV {
    Tox_Av *TOX_OWNED _Nullable av;

    pthread_mutex_t mutex;
    /** @guarded_by mutex */
    toxav_call_cb *_Nullable call_callback;
    /** @guarded_by mutex */
    toxav_call_state_cb *_Nullable call_state_callback;
    /** @guarded_by mutex */
    toxav_audio_bit_rate_cb *_Nullable audio_bit_rate_callback;
    /** @guarded_by mutex */
    toxav_video_bit_rate_cb *_Nullable video_bit_rate_callback;
    /** @guarded_by mutex */
    toxav_audio_receive_frame_cb *_Nullable audio_receive_frame_callback;
    /** @guarded_by mutex */
    toxav_video_receive_frame_cb *_Nullable video_receive_frame_callback;
};

static void flush_out_packets(Tox_Av *_Nonnull inner, Tox *_Nullable tox)
{
    Tox_Av_Out_Packet pkt = {0};

    while (tox_av_poll_out_packet(inner, &pkt)) {
        if (tox != nullptr && pkt.data != nullptr && pkt.length > 0) {
            if (pkt.lossless) {
                tox_friend_send_lossless_packet(tox, pkt.friend_number, pkt.data, pkt.length, nullptr);
            } else {
                tox_friend_send_lossy_packet(tox, pkt.friend_number, pkt.data, pkt.length, nullptr);
            }
        }
        tox_av_out_packet_cleanup(&pkt);
    }
    tox_av_out_packet_cleanup(&pkt);
}

static void flush_compat(ToxAV *_Nonnull av, Tox *_Nullable tox, void *_Nullable user_data)
{
    if (av->av == nullptr) {
        return;
    }

    flush_out_packets(av->av, tox);

    Tox_Av_Queued_Event ev = {0};

    while (av->av != nullptr && tox_av_poll_event(av->av, &ev)) {
        switch (ev.type) {
            case TOX_AV_EVENT_CALL: {
                pthread_mutex_lock(&av->mutex);
                toxav_call_cb *cb = av->call_callback;
                pthread_mutex_unlock(&av->mutex);
                if (cb != nullptr) {
                    cb(av, ev.friend_number, ev.audio_enabled, ev.video_enabled, user_data);
                }
                break;
            }

            case TOX_AV_EVENT_CALL_STATE: {
                pthread_mutex_lock(&av->mutex);
                toxav_call_state_cb *cb = av->call_state_callback;
                pthread_mutex_unlock(&av->mutex);
                if (cb != nullptr) {
                    cb(av, ev.friend_number, ev.state, user_data);
                }
                break;
            }

            case TOX_AV_EVENT_AUDIO_BIT_RATE: {
                pthread_mutex_lock(&av->mutex);
                toxav_audio_bit_rate_cb *cb = av->audio_bit_rate_callback;
                pthread_mutex_unlock(&av->mutex);
                if (cb != nullptr) {
                    cb(av, ev.friend_number, ev.bit_rate, user_data);
                }
                break;
            }

            case TOX_AV_EVENT_VIDEO_BIT_RATE: {
                pthread_mutex_lock(&av->mutex);
                toxav_video_bit_rate_cb *cb = av->video_bit_rate_callback;
                pthread_mutex_unlock(&av->mutex);
                if (cb != nullptr) {
                    cb(av, ev.friend_number, ev.bit_rate, user_data);
                }
                break;
            }

            case TOX_AV_EVENT_AUDIO_FRAME: {
                pthread_mutex_lock(&av->mutex);
                toxav_audio_receive_frame_cb *cb = av->audio_receive_frame_callback;
                pthread_mutex_unlock(&av->mutex);
                if (cb != nullptr && ev.pcm != nullptr &&
                        (size_t)ev.sample_count * ev.channels <= ev.pcm_len) {
                    cb(av, ev.friend_number, ev.pcm, ev.sample_count, ev.channels, ev.sampling_rate, user_data);
                }
                break;
            }

            case TOX_AV_EVENT_VIDEO_FRAME: {
                pthread_mutex_lock(&av->mutex);
                toxav_video_receive_frame_cb *cb = av->video_receive_frame_callback;
                pthread_mutex_unlock(&av->mutex);
                if (cb != nullptr && ev.video_img.y != nullptr && ev.video_img.u != nullptr && ev.video_img.v != nullptr) {
                    cb(av, ev.friend_number, ev.video_img.width, ev.video_img.height,
                       ev.video_img.y, ev.video_img.u, ev.video_img.v,
                       ev.video_img.ystride, ev.video_img.ustride, ev.video_img.vstride, user_data);
                }
                break;
            }

            case TOX_AV_EVENT_NONE:
                break;
        }

        tox_av_queued_event_cleanup(&ev);

        if (av->av != nullptr) {
            flush_out_packets(av->av, tox);
        }
    }
    tox_av_queued_event_cleanup(&ev);
}

static void sync_friend_connection(ToxAV *_Nonnull av, const Tox *_Nonnull tox, Tox_Friend_Number friend_number,
                                   void *_Nullable user_data)
{
    if (av->av == nullptr) {
        return;
    }

    const bool connected = tox_friend_get_connection_status(tox, friend_number, nullptr) != TOX_CONNECTION_NONE;
    tox_av_friend_connection_status(av->av, friend_number, connected, user_data, nullptr);
}

ToxAV *TOX_OWNED toxav_new(Tox *tox, Toxav_Err_New *error)
{
    if (tox == nullptr) {
        SET_ERROR_PARAMETER(error, TOXAV_ERR_NEW_NULL);
        return nullptr;
    }

    if (tox_get_av_id(tox) >= 0) {
        SET_ERROR_PARAMETER(error, TOXAV_ERR_NEW_MULTIPLE);
        return nullptr;
    }

    const Tox_System *sys = tox_get_system(tox);

    if (sys->mem == nullptr) {
        SET_ERROR_PARAMETER(error, TOXAV_ERR_NEW_MALLOC);
        return nullptr;
    }

    ToxAV *av = (ToxAV *)calloc(1, sizeof(ToxAV));

    if (av == nullptr) {
        SET_ERROR_PARAMETER(error, TOXAV_ERR_NEW_MALLOC);
        return nullptr;
    }

    Tox_Av *tox_av = tox_av_new_testing(sys->mem, sys->mono_time_callback, nullptr);

    if (tox_av == nullptr) {
        free(av);
        SET_ERROR_PARAMETER(error, TOXAV_ERR_NEW_MALLOC);
        return nullptr;
    }

    tox_av->queue_mode = true;
    av->av = tox_av;

    if (pthread_mutex_init(&av->mutex, nullptr) != 0) {
        tox_av_kill(TOX_TAKE(av->av), nullptr);
        free(av);
        SET_ERROR_PARAMETER(error, TOXAV_ERR_NEW_MALLOC);
        return nullptr;
    }

    tox_set_av_id(tox, 1);

    SET_ERROR_PARAMETER(error, TOXAV_ERR_NEW_OK);
    return av;
}

void toxav_kill(ToxAV *TOX_OWNED av, Tox *tox, void *user_data)
{
    if (av == nullptr) {
        return;
    }

    if (tox != nullptr) {
        tox_set_av_id(tox, -1);
    }

    Tox_Av *inner = TOX_TAKE(av->av);
    pthread_mutex_destroy(&av->mutex);
    free(av);

    if (inner != nullptr) {
        flush_out_packets(inner, tox);
        tox_av_kill(inner, user_data);
    }
}

uint32_t toxav_iteration_interval(const ToxAV *av)
{
    if (av->av == nullptr) {
        return 1000;
    }
    return tox_av_iteration_interval(av->av);
}

void toxav_iterate(ToxAV *av, Tox *tox, void *user_data)
{
    if (av->av == nullptr) {
        return;
    }
    tox_av_iterate(av->av, user_data);
    flush_compat(av, tox, user_data);
}

uint32_t toxav_audio_iteration_interval(const ToxAV *av)
{
    if (av->av == nullptr) {
        return 1000;
    }
    return tox_av_audio_iteration_interval(av->av);
}

void toxav_audio_iterate(ToxAV *av, Tox *tox, void *user_data)
{
    if (av->av == nullptr) {
        return;
    }
    tox_av_audio_iterate(av->av, user_data);
    flush_compat(av, tox, user_data);
}

uint32_t toxav_video_iteration_interval(const ToxAV *av)
{
    if (av->av == nullptr) {
        return 1000;
    }
    return tox_av_video_iteration_interval(av->av);
}

void toxav_video_iterate(ToxAV *av, Tox *tox, void *user_data)
{
    if (av->av == nullptr) {
        return;
    }
    tox_av_video_iterate(av->av, user_data);
    flush_compat(av, tox, user_data);
}

bool toxav_receive_packet(ToxAV *av, Tox *tox, Tox_Friend_Number friend_number,
                          const uint8_t *TOX_COUNTED_BY(length) data, uint32_t length,
                          void *user_data)
{
    if (av->av == nullptr) {
        return false;
    }
    sync_friend_connection(av, tox, friend_number, user_data);
    const bool ok = tox_av_receive_packet(av->av, friend_number, data, length, user_data, nullptr);
    flush_compat(av, tox, user_data);
    return ok;
}

void toxav_friend_connection_status(ToxAV *av, Tox *tox, Tox_Friend_Number friend_number,
                                    bool connected, void *user_data)
{
    if (av->av == nullptr) {
        return;
    }
    tox_av_friend_connection_status(av->av, friend_number, connected, user_data, nullptr);
    flush_compat(av, tox, user_data);
}

static Toxav_Err_Call legacy_err_call(Tox_Err_Av_Call error)
{
    switch (error) {
        case TOX_ERR_AV_CALL_OK:
            return TOXAV_ERR_CALL_OK;

        case TOX_ERR_AV_CALL_MALLOC:
            return TOXAV_ERR_CALL_MALLOC;

        case TOX_ERR_AV_CALL_SYNC:
            return TOXAV_ERR_CALL_SYNC;

        case TOX_ERR_AV_CALL_FRIEND_NOT_FOUND:
            return TOXAV_ERR_CALL_FRIEND_NOT_CONNECTED;

        case TOX_ERR_AV_CALL_FRIEND_ALREADY_IN_CALL:
            return TOXAV_ERR_CALL_FRIEND_ALREADY_IN_CALL;

        case TOX_ERR_AV_CALL_INVALID_BIT_RATE:
            return TOXAV_ERR_CALL_INVALID_BIT_RATE;
    }

    return TOXAV_ERR_CALL_MALLOC;
}

bool toxav_call(ToxAV *av, Tox *tox, Tox_Friend_Number friend_number, uint32_t audio_bit_rate, uint32_t video_bit_rate,
                void *user_data, Toxav_Err_Call *error)
{
    if (av->av == nullptr) {
        SET_ERROR_PARAMETER(error, TOXAV_ERR_CALL_MALLOC);
        return false;
    }

    sync_friend_connection(av, tox, friend_number, user_data);

    Tox_Err_Av_Call av_error = TOX_ERR_AV_CALL_OK;
    const bool ok = tox_av_call(av->av, friend_number, audio_bit_rate, video_bit_rate, user_data, &av_error);
    flush_compat(av, tox, user_data);

    if (av_error == TOX_ERR_AV_CALL_FRIEND_NOT_FOUND && !tox_friend_exists(tox, friend_number)) {
        SET_ERROR_PARAMETER(error, TOXAV_ERR_CALL_FRIEND_NOT_FOUND);
        return false;
    }

    SET_ERROR_PARAMETER(error, legacy_err_call(av_error));
    return ok;
}

void toxav_callback_call(ToxAV *av, toxav_call_cb *callback)
{
    pthread_mutex_lock(&av->mutex);
    av->call_callback = callback;
    if (av->av != nullptr) {
        pthread_mutex_lock(&av->av->mutex);
        av->av->has_compat_call_cb = callback != nullptr;
        pthread_mutex_unlock(&av->av->mutex);
    }
    pthread_mutex_unlock(&av->mutex);
}

static Toxav_Err_Answer legacy_err_answer(Tox_Err_Av_Answer error)
{
    switch (error) {
        case TOX_ERR_AV_ANSWER_OK:
            return TOXAV_ERR_ANSWER_OK;

        case TOX_ERR_AV_ANSWER_SYNC:
            return TOXAV_ERR_ANSWER_SYNC;

        case TOX_ERR_AV_ANSWER_CODEC_INITIALIZATION:
            return TOXAV_ERR_ANSWER_CODEC_INITIALIZATION;

        case TOX_ERR_AV_ANSWER_FRIEND_NOT_FOUND:
        case TOX_ERR_AV_ANSWER_FRIEND_NOT_CALLING:
            return TOXAV_ERR_ANSWER_FRIEND_NOT_CALLING;

        case TOX_ERR_AV_ANSWER_INVALID_BIT_RATE:
            return TOXAV_ERR_ANSWER_INVALID_BIT_RATE;
    }

    return TOXAV_ERR_ANSWER_SYNC;
}

bool toxav_answer(ToxAV *av, Tox *tox, Tox_Friend_Number friend_number, uint32_t audio_bit_rate, uint32_t video_bit_rate,
                  void *user_data, Toxav_Err_Answer *error)
{
    if (av->av == nullptr) {
        SET_ERROR_PARAMETER(error, TOXAV_ERR_ANSWER_SYNC);
        return false;
    }

    if (!tox_friend_exists(tox, friend_number)) {
        SET_ERROR_PARAMETER(error, TOXAV_ERR_ANSWER_FRIEND_NOT_FOUND);
        return false;
    }

    sync_friend_connection(av, tox, friend_number, user_data);

    Tox_Err_Av_Answer av_error = TOX_ERR_AV_ANSWER_OK;
    const bool ok = tox_av_answer(av->av, friend_number, audio_bit_rate, video_bit_rate, user_data, &av_error);
    flush_compat(av, tox, user_data);
    SET_ERROR_PARAMETER(error, legacy_err_answer(av_error));
    return ok;
}

void toxav_callback_call_state(ToxAV *av, toxav_call_state_cb *callback)
{
    pthread_mutex_lock(&av->mutex);
    av->call_state_callback = callback;
    if (av->av != nullptr) {
        pthread_mutex_lock(&av->av->mutex);
        av->av->has_compat_call_state_cb = callback != nullptr;
        pthread_mutex_unlock(&av->av->mutex);
    }
    pthread_mutex_unlock(&av->mutex);
}

static bool legacy_call_control(Toxav_Call_Control control, Tox_Av_Call_Control *_Nonnull out)
{
    switch (control) {
        case TOXAV_CALL_CONTROL_RESUME: {
            *out = TOX_AV_CALL_CONTROL_RESUME;
            return true;
        }

        case TOXAV_CALL_CONTROL_PAUSE: {
            *out = TOX_AV_CALL_CONTROL_PAUSE;
            return true;
        }

        case TOXAV_CALL_CONTROL_CANCEL: {
            *out = TOX_AV_CALL_CONTROL_CANCEL;
            return true;
        }

        case TOXAV_CALL_CONTROL_MUTE_AUDIO: {
            *out = TOX_AV_CALL_CONTROL_MUTE_AUDIO;
            return true;
        }

        case TOXAV_CALL_CONTROL_UNMUTE_AUDIO: {
            *out = TOX_AV_CALL_CONTROL_UNMUTE_AUDIO;
            return true;
        }

        case TOXAV_CALL_CONTROL_HIDE_VIDEO: {
            *out = TOX_AV_CALL_CONTROL_HIDE_VIDEO;
            return true;
        }

        case TOXAV_CALL_CONTROL_SHOW_VIDEO: {
            *out = TOX_AV_CALL_CONTROL_SHOW_VIDEO;
            return true;
        }
    }

    return false;
}

static Toxav_Err_Call_Control legacy_err_call_control(Tox_Err_Av_Call_Control error)
{
    switch (error) {
        case TOX_ERR_AV_CALL_CONTROL_OK:
            return TOXAV_ERR_CALL_CONTROL_OK;

        case TOX_ERR_AV_CALL_CONTROL_SYNC:
            return TOXAV_ERR_CALL_CONTROL_SYNC;

        case TOX_ERR_AV_CALL_CONTROL_FRIEND_NOT_FOUND:
        case TOX_ERR_AV_CALL_CONTROL_FRIEND_NOT_IN_CALL:
            return TOXAV_ERR_CALL_CONTROL_FRIEND_NOT_IN_CALL;

        case TOX_ERR_AV_CALL_CONTROL_INVALID_TRANSITION:
            return TOXAV_ERR_CALL_CONTROL_INVALID_TRANSITION;
    }

    return TOXAV_ERR_CALL_CONTROL_SYNC;
}

bool toxav_call_control(ToxAV *av, Tox *tox, Tox_Friend_Number friend_number, Toxav_Call_Control control,
                        void *user_data, Toxav_Err_Call_Control *error)
{
    if (av->av == nullptr) {
        SET_ERROR_PARAMETER(error, TOXAV_ERR_CALL_CONTROL_SYNC);
        return false;
    }

    if (!tox_friend_exists(tox, friend_number)) {
        SET_ERROR_PARAMETER(error, TOXAV_ERR_CALL_CONTROL_FRIEND_NOT_FOUND);
        return false;
    }

    Tox_Av_Call_Control av_control = TOX_AV_CALL_CONTROL_CANCEL;

    if (!legacy_call_control(control, &av_control)) {
        SET_ERROR_PARAMETER(error, TOXAV_ERR_CALL_CONTROL_INVALID_TRANSITION);
        return false;
    }

    Tox_Err_Av_Call_Control av_error = TOX_ERR_AV_CALL_CONTROL_OK;
    const bool ok = tox_av_call_control(av->av, friend_number, av_control, user_data, &av_error);
    flush_compat(av, tox, user_data);
    SET_ERROR_PARAMETER(error, legacy_err_call_control(av_error));
    return ok;
}

static Toxav_Err_Bit_Rate_Set legacy_err_bit_rate_set(Tox_Err_Av_Bit_Rate_Set error)
{
    switch (error) {
        case TOX_ERR_AV_BIT_RATE_SET_OK:
            return TOXAV_ERR_BIT_RATE_SET_OK;

        case TOX_ERR_AV_BIT_RATE_SET_SYNC:
            return TOXAV_ERR_BIT_RATE_SET_SYNC;

        case TOX_ERR_AV_BIT_RATE_SET_INVALID_BIT_RATE:
            return TOXAV_ERR_BIT_RATE_SET_INVALID_BIT_RATE;

        case TOX_ERR_AV_BIT_RATE_SET_FRIEND_NOT_FOUND:
        case TOX_ERR_AV_BIT_RATE_SET_FRIEND_NOT_IN_CALL:
            return TOXAV_ERR_BIT_RATE_SET_FRIEND_NOT_IN_CALL;
    }

    return TOXAV_ERR_BIT_RATE_SET_SYNC;
}

bool toxav_audio_set_bit_rate(ToxAV *av, Tox *tox, Tox_Friend_Number friend_number, uint32_t bit_rate,
                              void *user_data, Toxav_Err_Bit_Rate_Set *error)
{
    if (av->av == nullptr) {
        SET_ERROR_PARAMETER(error, TOXAV_ERR_BIT_RATE_SET_SYNC);
        return false;
    }

    if (!tox_friend_exists(tox, friend_number)) {
        SET_ERROR_PARAMETER(error, TOXAV_ERR_BIT_RATE_SET_FRIEND_NOT_FOUND);
        return false;
    }

    Tox_Err_Av_Bit_Rate_Set av_error = TOX_ERR_AV_BIT_RATE_SET_OK;
    const bool ok = tox_av_audio_set_bit_rate(av->av, friend_number, bit_rate, user_data, &av_error);
    flush_compat(av, tox, user_data);
    SET_ERROR_PARAMETER(error, legacy_err_bit_rate_set(av_error));
    return ok;
}

bool toxav_video_set_bit_rate(ToxAV *av, Tox *tox, Tox_Friend_Number friend_number, uint32_t bit_rate,
                              void *user_data, Toxav_Err_Bit_Rate_Set *error)
{
    if (av->av == nullptr) {
        SET_ERROR_PARAMETER(error, TOXAV_ERR_BIT_RATE_SET_SYNC);
        return false;
    }

    if (!tox_friend_exists(tox, friend_number)) {
        SET_ERROR_PARAMETER(error, TOXAV_ERR_BIT_RATE_SET_FRIEND_NOT_FOUND);
        return false;
    }

    Tox_Err_Av_Bit_Rate_Set av_error = TOX_ERR_AV_BIT_RATE_SET_OK;
    const bool ok = tox_av_video_set_bit_rate(av->av, friend_number, bit_rate, user_data, &av_error);
    flush_compat(av, tox, user_data);
    SET_ERROR_PARAMETER(error, legacy_err_bit_rate_set(av_error));
    return ok;
}

void toxav_callback_audio_bit_rate(ToxAV *av, toxav_audio_bit_rate_cb *callback)
{
    pthread_mutex_lock(&av->mutex);
    av->audio_bit_rate_callback = callback;
    pthread_mutex_unlock(&av->mutex);
}

void toxav_callback_video_bit_rate(ToxAV *av, toxav_video_bit_rate_cb *callback)
{
    pthread_mutex_lock(&av->mutex);
    av->video_bit_rate_callback = callback;
    pthread_mutex_unlock(&av->mutex);
}

static Toxav_Err_Send_Frame legacy_err_send_frame(Tox_Err_Av_Send_Frame error)
{
    switch (error) {
        case TOX_ERR_AV_SEND_FRAME_OK:
            return TOXAV_ERR_SEND_FRAME_OK;

        case TOX_ERR_AV_SEND_FRAME_NULL:
            return TOXAV_ERR_SEND_FRAME_NULL;

        case TOX_ERR_AV_SEND_FRAME_FRIEND_NOT_FOUND:
        case TOX_ERR_AV_SEND_FRAME_FRIEND_NOT_IN_CALL:
            return TOXAV_ERR_SEND_FRAME_FRIEND_NOT_IN_CALL;

        case TOX_ERR_AV_SEND_FRAME_SYNC:
            return TOXAV_ERR_SEND_FRAME_SYNC;

        case TOX_ERR_AV_SEND_FRAME_INVALID:
            return TOXAV_ERR_SEND_FRAME_INVALID;

        case TOX_ERR_AV_SEND_FRAME_PAYLOAD_TYPE_DISABLED:
            return TOXAV_ERR_SEND_FRAME_PAYLOAD_TYPE_DISABLED;

        case TOX_ERR_AV_SEND_FRAME_RTP_FAILED:
            return TOXAV_ERR_SEND_FRAME_RTP_FAILED;
    }

    return TOXAV_ERR_SEND_FRAME_SYNC;
}

bool toxav_audio_send_frame(ToxAV *av, Tox *tox, Tox_Friend_Number friend_number,
                            const int16_t *TOX_COUNTED_BY_OR_NULL(sample_count * channels) pcm,
                            size_t sample_count, uint8_t channels, uint32_t sampling_rate,
                            void *user_data, Toxav_Err_Send_Frame *error)
{
    if (av->av == nullptr) {
        SET_ERROR_PARAMETER(error, TOXAV_ERR_SEND_FRAME_SYNC);
        return false;
    }

    if (pcm == nullptr) {
        SET_ERROR_PARAMETER(error, TOXAV_ERR_SEND_FRAME_NULL);
        return false;
    }

    if (!tox_friend_exists(tox, friend_number)) {
        SET_ERROR_PARAMETER(error, TOXAV_ERR_SEND_FRAME_FRIEND_NOT_FOUND);
        return false;
    }

    if (sample_count > UINT32_MAX) {
        SET_ERROR_PARAMETER(error, TOXAV_ERR_SEND_FRAME_INVALID);
        return false;
    }

    Tox_Err_Av_Send_Frame av_error = TOX_ERR_AV_SEND_FRAME_OK;
    const bool ok = tox_av_audio_send_frame(av->av, friend_number, pcm, (uint32_t)sample_count,
                                            channels, sampling_rate, user_data, &av_error);
    flush_compat(av, tox, user_data);
    SET_ERROR_PARAMETER(error, legacy_err_send_frame(av_error));
    return ok;
}

bool toxav_video_send_frame(ToxAV *av, Tox *tox, Tox_Friend_Number friend_number, uint16_t width, uint16_t height,
                            const uint8_t *TOX_COUNTED_BY_OR_NULL((size_t)width * height) y,
                            const uint8_t *TOX_COUNTED_BY_OR_NULL((size_t)(width / 2U) * (height / 2U)) u,
                            const uint8_t *TOX_COUNTED_BY_OR_NULL((size_t)(width / 2U) * (height / 2U)) v,
                            void *user_data, Toxav_Err_Send_Frame *error)
{
    if (av->av == nullptr) {
        SET_ERROR_PARAMETER(error, TOXAV_ERR_SEND_FRAME_SYNC);
        return false;
    }

    if (y == nullptr || u == nullptr || v == nullptr) {
        SET_ERROR_PARAMETER(error, TOXAV_ERR_SEND_FRAME_NULL);
        return false;
    }

    if (!tox_friend_exists(tox, friend_number)) {
        SET_ERROR_PARAMETER(error, TOXAV_ERR_SEND_FRAME_FRIEND_NOT_FOUND);
        return false;
    }

    Tox_Err_Av_Send_Frame av_error = TOX_ERR_AV_SEND_FRAME_OK;
    const bool ok = tox_av_video_send_frame(av->av, friend_number, width, height, y, u, v, user_data, &av_error);
    flush_compat(av, tox, user_data);
    SET_ERROR_PARAMETER(error, legacy_err_send_frame(av_error));
    return ok;
}

void toxav_callback_audio_receive_frame(ToxAV *av, toxav_audio_receive_frame_cb *callback)
{
    pthread_mutex_lock(&av->mutex);
    av->audio_receive_frame_callback = callback;
    if (av->av != nullptr) {
        pthread_mutex_lock(&av->av->mutex);
        av->av->has_compat_audio_cb = callback != nullptr;
        pthread_mutex_unlock(&av->av->mutex);
    }
    pthread_mutex_unlock(&av->mutex);
}

void toxav_callback_video_receive_frame(ToxAV *av, toxav_video_receive_frame_cb *callback)
{
    pthread_mutex_lock(&av->mutex);
    av->video_receive_frame_callback = callback;
    if (av->av != nullptr) {
        pthread_mutex_lock(&av->av->mutex);
        av->av->has_compat_video_cb = callback != nullptr;
        pthread_mutex_unlock(&av->av->mutex);
    }
    pthread_mutex_unlock(&av->mutex);
}

const char *TOX_STATIC toxav_err_new_to_string(Toxav_Err_New value)
{
    switch (value) {
        case TOXAV_ERR_NEW_OK:
            return "TOXAV_ERR_NEW_OK";

        case TOXAV_ERR_NEW_NULL:
            return "TOXAV_ERR_NEW_NULL";

        case TOXAV_ERR_NEW_MALLOC:
            return "TOXAV_ERR_NEW_MALLOC";

        case TOXAV_ERR_NEW_MULTIPLE:
            return "TOXAV_ERR_NEW_MULTIPLE";
    }

    return "<invalid Toxav_Err_New>";
}

const char *TOX_STATIC toxav_err_call_to_string(Toxav_Err_Call value)
{
    switch (value) {
        case TOXAV_ERR_CALL_OK:
            return "TOXAV_ERR_CALL_OK";

        case TOXAV_ERR_CALL_MALLOC:
            return "TOXAV_ERR_CALL_MALLOC";

        case TOXAV_ERR_CALL_SYNC:
            return "TOXAV_ERR_CALL_SYNC";

        case TOXAV_ERR_CALL_FRIEND_NOT_FOUND:
            return "TOXAV_ERR_CALL_FRIEND_NOT_FOUND";

        case TOXAV_ERR_CALL_FRIEND_NOT_CONNECTED:
            return "TOXAV_ERR_CALL_FRIEND_NOT_CONNECTED";

        case TOXAV_ERR_CALL_FRIEND_ALREADY_IN_CALL:
            return "TOXAV_ERR_CALL_FRIEND_ALREADY_IN_CALL";

        case TOXAV_ERR_CALL_INVALID_BIT_RATE:
            return "TOXAV_ERR_CALL_INVALID_BIT_RATE";
    }

    return "<invalid Toxav_Err_Call>";
}

const char *TOX_STATIC toxav_err_answer_to_string(Toxav_Err_Answer value)
{
    switch (value) {
        case TOXAV_ERR_ANSWER_OK:
            return "TOXAV_ERR_ANSWER_OK";

        case TOXAV_ERR_ANSWER_SYNC:
            return "TOXAV_ERR_ANSWER_SYNC";

        case TOXAV_ERR_ANSWER_CODEC_INITIALIZATION:
            return "TOXAV_ERR_ANSWER_CODEC_INITIALIZATION";

        case TOXAV_ERR_ANSWER_FRIEND_NOT_FOUND:
            return "TOXAV_ERR_ANSWER_FRIEND_NOT_FOUND";

        case TOXAV_ERR_ANSWER_FRIEND_NOT_CALLING:
            return "TOXAV_ERR_ANSWER_FRIEND_NOT_CALLING";

        case TOXAV_ERR_ANSWER_INVALID_BIT_RATE:
            return "TOXAV_ERR_ANSWER_INVALID_BIT_RATE";
    }

    return "<invalid Toxav_Err_Answer>";
}

const char *TOX_STATIC toxav_call_control_to_string(Toxav_Call_Control value)
{
    switch (value) {
        case TOXAV_CALL_CONTROL_RESUME:
            return "TOXAV_CALL_CONTROL_RESUME";

        case TOXAV_CALL_CONTROL_PAUSE:
            return "TOXAV_CALL_CONTROL_PAUSE";

        case TOXAV_CALL_CONTROL_CANCEL:
            return "TOXAV_CALL_CONTROL_CANCEL";

        case TOXAV_CALL_CONTROL_MUTE_AUDIO:
            return "TOXAV_CALL_CONTROL_MUTE_AUDIO";

        case TOXAV_CALL_CONTROL_UNMUTE_AUDIO:
            return "TOXAV_CALL_CONTROL_UNMUTE_AUDIO";

        case TOXAV_CALL_CONTROL_HIDE_VIDEO:
            return "TOXAV_CALL_CONTROL_HIDE_VIDEO";

        case TOXAV_CALL_CONTROL_SHOW_VIDEO:
            return "TOXAV_CALL_CONTROL_SHOW_VIDEO";
    }

    return "<invalid Toxav_Call_Control>";
}

const char *TOX_STATIC toxav_err_call_control_to_string(Toxav_Err_Call_Control value)
{
    switch (value) {
        case TOXAV_ERR_CALL_CONTROL_OK:
            return "TOXAV_ERR_CALL_CONTROL_OK";

        case TOXAV_ERR_CALL_CONTROL_SYNC:
            return "TOXAV_ERR_CALL_CONTROL_SYNC";

        case TOXAV_ERR_CALL_CONTROL_FRIEND_NOT_FOUND:
            return "TOXAV_ERR_CALL_CONTROL_FRIEND_NOT_FOUND";

        case TOXAV_ERR_CALL_CONTROL_FRIEND_NOT_IN_CALL:
            return "TOXAV_ERR_CALL_CONTROL_FRIEND_NOT_IN_CALL";

        case TOXAV_ERR_CALL_CONTROL_INVALID_TRANSITION:
            return "TOXAV_ERR_CALL_CONTROL_INVALID_TRANSITION";
    }

    return "<invalid Toxav_Err_Call_Control>";
}

const char *TOX_STATIC toxav_err_bit_rate_set_to_string(Toxav_Err_Bit_Rate_Set value)
{
    switch (value) {
        case TOXAV_ERR_BIT_RATE_SET_OK:
            return "TOXAV_ERR_BIT_RATE_SET_OK";

        case TOXAV_ERR_BIT_RATE_SET_SYNC:
            return "TOXAV_ERR_BIT_RATE_SET_SYNC";

        case TOXAV_ERR_BIT_RATE_SET_INVALID_BIT_RATE:
            return "TOXAV_ERR_BIT_RATE_SET_INVALID_BIT_RATE";

        case TOXAV_ERR_BIT_RATE_SET_FRIEND_NOT_FOUND:
            return "TOXAV_ERR_BIT_RATE_SET_FRIEND_NOT_FOUND";

        case TOXAV_ERR_BIT_RATE_SET_FRIEND_NOT_IN_CALL:
            return "TOXAV_ERR_BIT_RATE_SET_FRIEND_NOT_IN_CALL";
    }

    return "<invalid Toxav_Err_Bit_Rate_Set>";
}

const char *TOX_STATIC toxav_err_send_frame_to_string(Toxav_Err_Send_Frame value)
{
    switch (value) {
        case TOXAV_ERR_SEND_FRAME_OK:
            return "TOXAV_ERR_SEND_FRAME_OK";

        case TOXAV_ERR_SEND_FRAME_NULL:
            return "TOXAV_ERR_SEND_FRAME_NULL";

        case TOXAV_ERR_SEND_FRAME_FRIEND_NOT_FOUND:
            return "TOXAV_ERR_SEND_FRAME_FRIEND_NOT_FOUND";

        case TOXAV_ERR_SEND_FRAME_FRIEND_NOT_IN_CALL:
            return "TOXAV_ERR_SEND_FRAME_FRIEND_NOT_IN_CALL";

        case TOXAV_ERR_SEND_FRAME_SYNC:
            return "TOXAV_ERR_SEND_FRAME_SYNC";

        case TOXAV_ERR_SEND_FRAME_INVALID:
            return "TOXAV_ERR_SEND_FRAME_INVALID";

        case TOXAV_ERR_SEND_FRAME_PAYLOAD_TYPE_DISABLED:
            return "TOXAV_ERR_SEND_FRAME_PAYLOAD_TYPE_DISABLED";

        case TOXAV_ERR_SEND_FRAME_RTP_FAILED:
            return "TOXAV_ERR_SEND_FRAME_RTP_FAILED";
    }

    return "<invalid Toxav_Err_Send_Frame>";
}

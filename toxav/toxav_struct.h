/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013-2015 Tox project.
 */
#ifndef C_TOXCORE_TOXAV_TOXAV_STRUCT_H
#define C_TOXCORE_TOXAV_TOXAV_STRUCT_H

#include <pthread.h>

#include "audio.h"
#include "bwcontroller.h"
#include "msi.h"
#include "rtp.h"
#include "tox_av.h"
#include "video.h"

#include "../toxcore/attributes.h"
#include "../toxcore/logger.h"
#include "../toxcore/mem.h"
#include "../toxcore/mono_time.h"

typedef struct ToxAVCall {
    pthread_mutex_t mutex_audio;
    /** @guarded_by mutex_audio */
    RTPSession *TOX_OWNED _Nullable audio_rtp;
    /** @guarded_by mutex_audio */
    ACSession *TOX_OWNED _Nullable audio;

    pthread_mutex_t mutex_video;
    /** @guarded_by mutex_video */
    RTPSession *TOX_OWNED _Nullable video_rtp;
    /** @guarded_by mutex_video */
    VCSession *TOX_OWNED _Nullable video;

    BWController *TOX_OWNED _Nullable bwc;

    bool active;
    Tox_Av_Friend_Number friend_number;

    uint32_t audio_bit_rate; /* Sending audio bit rate */
    uint32_t video_bit_rate; /* Sending video bit rate */

    /** Required for monitoring changes in states */
    uint8_t previous_self_capabilities;

    pthread_mutex_t toxav_call_mutex;
} ToxAVCall;

typedef struct ToxAVCall_Slot {
    ToxAVCall *TOX_OWNED _Nullable call;
} ToxAVCall_Slot;

/** Decode time statistics */
typedef struct DecodeTimeStats {
    uint32_t count;
    uint64_t total;
    uint32_t average;
    uint32_t interval;
} DecodeTimeStats;

/** Asks the Tox of a ToxAV made by toxav_new whether a friend is connected. */
typedef bool tox_av_friend_connected_cb(Tox_Av_Friend_Number friend_number, void *_Nullable user_data);

typedef struct Tox_Av_Out_Packet {
    bool lossless;
    Tox_Av_Friend_Number friend_number;
    uint16_t length;
    uint8_t *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(length) data;
} Tox_Av_Out_Packet;

typedef enum Tox_Av_Queued_Event_Type {
    TOX_AV_EVENT_NONE = 0,
    TOX_AV_EVENT_CALL,
    TOX_AV_EVENT_CALL_STATE,
    TOX_AV_EVENT_AUDIO_BIT_RATE,
    TOX_AV_EVENT_VIDEO_BIT_RATE,
    TOX_AV_EVENT_AUDIO_FRAME,
    TOX_AV_EVENT_VIDEO_FRAME,
} Tox_Av_Queued_Event_Type;

typedef struct Tox_Av_Queued_Event {
    Tox_Av_Queued_Event_Type type;
    Tox_Av_Friend_Number friend_number;
    bool audio_enabled;
    bool video_enabled;
    uint32_t state;
    uint32_t bit_rate;
    uint32_t sample_count;
    uint8_t channels;
    uint32_t sampling_rate;
    uint32_t pcm_len;
    int16_t *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(pcm_len) pcm;
    VC_Decoded_Image video_img;
} Tox_Av_Queued_Event;

void tox_av_out_packet_cleanup(Tox_Av_Out_Packet *TOX_EMPTIES _Nonnull pkt);
void tox_av_queued_event_cleanup(Tox_Av_Queued_Event *TOX_EMPTIES _Nonnull ev);
bool tox_av_poll_out_packet(Tox_Av *_Nonnull av, Tox_Av_Out_Packet *_Nonnull out_pkt);
bool tox_av_poll_event(Tox_Av *_Nonnull av, Tox_Av_Queued_Event *_Nonnull out_ev);

struct Tox_Av {
    const struct Memory *TOX_STATIC _Nonnull mem;
    Logger *TOX_OWNED _Nullable log;
    /** Only for a ToxAV made by toxav_new: replaces the pushed connection state. */
    tox_av_friend_connected_cb *_Nullable friend_connected;

    MSISession *TOX_OWNED _Nullable msi;

    pthread_mutex_t send_mutex;
    /** @guarded_by send_mutex */
    tox_av_send_lossy_packet_cb *_Nullable send_lossy;
    /** @guarded_by send_mutex */
    tox_av_send_lossless_packet_cb *_Nullable send_lossless;
    /** When true, outgoing packets and events are queued for typed polling (used by toxav_compat). */
    bool queue_mode;
    bool has_compat_audio_cb;
    bool has_compat_video_cb;
    bool has_compat_call_cb;
    bool has_compat_call_state_cb;
    Tox_Av_Out_Packet *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(out_pkts_cap) out_pkts;
    uint32_t out_pkts_count;
    uint32_t out_pkts_cap;
    Tox_Av_Queued_Event *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(out_events_cap) out_events;
    uint32_t out_events_count;
    uint32_t out_events_cap;

    /**
     * The numbers of the connected friends, in no particular order.
     *
     * @guarded_by mutex
     */
    Tox_Av_Friend_Number *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(connected_cap) connected;
    /** @guarded_by mutex */
    uint32_t connected_count;
    /** @guarded_by mutex */
    uint32_t connected_cap;

    /** @guarded_by mutex */
    ToxAVCall_Slot *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(calls_cap) calls;
    /** @guarded_by mutex */
    uint32_t calls_count;
    /** @guarded_by mutex */
    uint32_t calls_cap;

    pthread_mutex_t mutex;

    /* Callbacks */
    tox_av_call_cb *_Nullable ccb;
    tox_av_call_state_cb *_Nullable scb;
    tox_av_audio_receive_frame_cb *_Nullable acb;
    tox_av_video_receive_frame_cb *_Nullable vcb;
    tox_av_audio_bit_rate_cb *_Nullable abcb;
    tox_av_video_bit_rate_cb *_Nullable vbcb;

    /* keep track of decode times for audio and video */
    DecodeTimeStats audio_stats;
    DecodeTimeStats video_stats;

    Mono_Time *TOX_OWNED _Nullable toxav_mono_time;
};

#endif /* C_TOXCORE_TOXAV_TOXAV_STRUCT_H */

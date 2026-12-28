/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013-2015 Tox project.
 */
#ifndef C_TOXCORE_TOXAV_AUDIO_H
#define C_TOXCORE_TOXAV_AUDIO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../toxcore/attributes.h"
#include "../toxcore/logger.h"
#include "../toxcore/mono_time.h"

#ifdef __cplusplus
extern "C" {
#endif

#define AUDIO_JITTERBUFFER_COUNT 3U
#define AUDIO_MAX_SAMPLE_RATE 48000U
#define AUDIO_MAX_CHANNEL_COUNT 2U

#define AUDIO_START_SAMPLE_RATE 48000U
#define AUDIO_START_BITRATE 48000U
#define AUDIO_START_CHANNEL_COUNT 2U
#define AUDIO_OPUS_PACKET_LOSS_PERC 10
#define AUDIO_OPUS_COMPLEXITY 10

#define AUDIO_DECODER_START_SAMPLE_RATE 48000U
#define AUDIO_DECODER_START_CHANNEL_COUNT 1U

#define AUDIO_MAX_FRAME_DURATION_MS 120U

// ((sampling_rate_in_hz * frame_duration_in_ms) / 1000) * 2 // because PCM16 needs 2 bytes for 1 sample
// These are per frame and per channel.
#define AUDIO_MAX_BUFFER_SIZE_PCM16 ((AUDIO_MAX_SAMPLE_RATE * AUDIO_MAX_FRAME_DURATION_MS) / 1000U)
#define AUDIO_MAX_BUFFER_SIZE_BYTES (AUDIO_MAX_BUFFER_SIZE_PCM16 * 2U)
#define AUDIO_MAX_PCM_SAMPLES (AUDIO_MAX_BUFFER_SIZE_PCM16 * AUDIO_MAX_CHANNEL_COUNT)

typedef struct ACSession ACSession;

struct RTPMessage;

typedef struct AC_Decoded_Frame {
    uint32_t sample_count;
    uint8_t channels;
    uint32_t sampling_rate;
    bool has_frame;
} AC_Decoded_Frame;

ACSession *TOX_OWNED _Nullable ac_new(const Logger *_Nonnull log, uint32_t friend_number);
void ac_kill(ACSession *TOX_OWNED _Nullable ac, const Logger *_Nullable log);

/**
 * Pop and decode the next queued audio frame (if any) into `out_pcm`.
 * Call repeatedly while returning true; `out_frame->has_frame` is true when
 * `out_pcm` contains a decoded frame to deliver.
 */
bool ac_decode_step(ACSession *_Nonnull ac, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
                    bool *_Nonnull lost,
                    int16_t out_pcm[_Nonnull AUDIO_MAX_PCM_SAMPLES],
                    AC_Decoded_Frame *_Nonnull out_frame);

/** Always consumes `msg`. */
int ac_queue_message(ACSession *_Nullable ac, const Logger *_Nonnull log,
                     struct RTPMessage *TOX_OWNED _Nullable msg);

int ac_reconfigure_encoder(ACSession *_Nullable ac, const Logger *_Nonnull log,
                           uint32_t bit_rate, uint32_t sampling_rate, uint8_t channels);

uint32_t ac_get_lp_frame_duration(const ACSession *_Nonnull ac);

int ac_encode(ACSession *_Nonnull ac, const Logger *_Nonnull log,
              const int16_t *_Nonnull TOX_COUNTED_BY(sample_count * channels) pcm,
              size_t sample_count, uint8_t channels,
              uint8_t *_Nonnull TOX_COUNTED_BY(dest_max) dest, size_t dest_max);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXAV_AUDIO_H */

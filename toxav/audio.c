/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013-2015 Tox project.
 */
#include "audio.h"

#include <assert.h>
#include <opus.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#include "rtp.h"

#include "../toxcore/attributes.h"
#include "../toxcore/ccompat.h"
#include "../toxcore/logger.h"
#include "../toxcore/mono_time.h"
#include "../toxcore/net.h"
#include "../toxcore/util.h"

#define AUDIO_JITTERBUFFER_SIZE 16U

struct JitterBuffer {
    struct RTPMessage *TOX_OWNED _Nullable queue[AUDIO_JITTERBUFFER_SIZE];
    uint16_t bottom;
    uint16_t top;
};

struct ACSession {
    /* encoding */
    OpusEncoder *TOX_OWNED_BY(opus_encoder_destroy) _Nullable encoder;
    uint32_t le_sample_rate; /* Last encoder sample rate */
    uint8_t le_channel_count; /* Last encoder channel count */
    uint32_t le_bit_rate; /* Last encoder bit rate */

    /* decoding */
    OpusDecoder *TOX_OWNED_BY(opus_decoder_destroy) _Nullable decoder;
    uint8_t lp_channel_count; /* Last packet channel count */
    uint32_t lp_sampling_rate; /* Last packet sample rate */
    uint32_t lp_frame_duration; /* Last packet frame duration */
    uint32_t ld_sample_rate; /* Last decoder sample rate */
    uint8_t ld_channel_count; /* Last decoder channel count */
    uint64_t ldrts; /* Last decoder reconfiguration time stamp */
    struct JitterBuffer j_buf;

    pthread_mutex_t queue_mutex;

    uint32_t friend_number;
};

static void jbuf_clear(struct JitterBuffer *_Nonnull q);
static bool jbuf_write(const Logger *_Nonnull log, struct JitterBuffer *_Nonnull q,
                       struct RTPMessage *TOX_OWNED _Nonnull m);
static struct RTPMessage *TOX_OWNED _Nullable jbuf_read(struct JitterBuffer *_Nonnull q, int *_Nonnull success);
static OpusEncoder *TOX_OWNED_BY(opus_encoder_destroy) _Nullable create_audio_encoder(
    const Logger *_Nonnull log, uint32_t bit_rate, uint32_t sampling_rate, uint8_t channel_count);
static bool reconfigure_audio_encoder(ACSession *_Nonnull ac, const Logger *_Nonnull log,
                                      uint32_t bit_rate, uint32_t sampling_rate, uint8_t channels);
static bool reconfigure_audio_decoder(ACSession *_Nonnull ac, const Logger *_Nonnull log,
                                      const Mono_Time *_Nonnull mono_time,
                                      uint32_t sampling_rate, uint8_t channels);

ACSession *TOX_OWNED ac_new(const Logger *log, uint32_t friend_number)
{
    ACSession *ac = (ACSession *)calloc(1, sizeof(ACSession));

    if (ac == nullptr) {
        LOGGER_WARNING(log, "Allocation failed! Application might misbehave!");
        return nullptr;
    }

    int status = OPUS_OK;
    OpusDecoder *decoder = opus_decoder_create(AUDIO_DECODER_START_SAMPLE_RATE, AUDIO_DECODER_START_CHANNEL_COUNT, &status);

    if (status != OPUS_OK) {
        LOGGER_ERROR(log, "Error while starting audio decoder: %s", opus_strerror(status));
    }

    OpusEncoder *encoder = create_audio_encoder(log, AUDIO_START_BITRATE, AUDIO_START_SAMPLE_RATE, AUDIO_START_CHANNEL_COUNT);

    if (decoder == nullptr || encoder == nullptr || create_recursive_mutex(&ac->queue_mutex) != 0) {
        LOGGER_ERROR(log, "Failed to create the audio session");

        if (decoder != nullptr) {
            opus_decoder_destroy(decoder);
        }

        if (encoder != nullptr) {
            opus_encoder_destroy(encoder);
        }

        free(ac);
        return nullptr;
    }

    ac->decoder = decoder;
    ac->encoder = encoder;

    ac->le_bit_rate = AUDIO_START_BITRATE;
    ac->le_sample_rate = AUDIO_START_SAMPLE_RATE;
    ac->le_channel_count = AUDIO_START_CHANNEL_COUNT;

    ac->ld_channel_count = AUDIO_DECODER_START_CHANNEL_COUNT;
    ac->ld_sample_rate = AUDIO_DECODER_START_SAMPLE_RATE;
    ac->ldrts = 0;

    ac->lp_frame_duration = AUDIO_MAX_FRAME_DURATION_MS;
    ac->lp_sampling_rate = AUDIO_DECODER_START_SAMPLE_RATE;
    ac->lp_channel_count = AUDIO_DECODER_START_CHANNEL_COUNT;

    ac->friend_number = friend_number;

    return ac;
}

void ac_kill(ACSession *TOX_OWNED ac, const Logger *_Nullable log)
{
    if (ac == nullptr) {
        return;
    }

    OpusEncoder *enc = TOX_TAKE(ac->encoder);
    if (enc != nullptr) {
        opus_encoder_destroy(enc);
    }

    OpusDecoder *dec = TOX_TAKE(ac->decoder);
    if (dec != nullptr) {
        opus_decoder_destroy(dec);
    }

    jbuf_clear(&ac->j_buf);
    pthread_mutex_destroy(&ac->queue_mutex);

    if (log != nullptr) {
        LOGGER_DEBUG(log, "Terminated audio handler for friend %u", ac->friend_number);
    }
    free(ac);
}

#define AUDIO_HEADER_SIZE sizeof(uint32_t)

static bool prepare_audio_decoder(ACSession *_Nonnull ac, const Logger *_Nonnull log,
                                  const Mono_Time *_Nonnull mono_time, const struct RTPMessage *_Nonnull msg)
{
    uint32_t data_size = 0;
    const uint8_t *msg_data = rtp_message_data(msg, &data_size);
    const uint32_t msg_length = rtp_message_len(msg);

    if (msg_data == nullptr || msg_length <= AUDIO_HEADER_SIZE || msg_length > data_size) {
        LOGGER_WARNING(log, "Invalid packet length: %u", msg_length);
        return false;
    }

    uint32_t sampling_rate = 0;
    net_unpack_u32(msg_data, &sampling_rate);

    const int channels = opus_packet_get_nb_channels(&msg_data[AUDIO_HEADER_SIZE]);

    if (channels < 1 || (uint32_t)channels > AUDIO_MAX_CHANNEL_COUNT ||
            sampling_rate == 0 || sampling_rate > AUDIO_MAX_SAMPLE_RATE) {
        LOGGER_WARNING(log, "Invalid packet parameters: sr %u, cc %d", sampling_rate, channels);
        return false;
    }

    if (!reconfigure_audio_decoder(ac, log, mono_time, sampling_rate, (uint8_t)channels)) {
        LOGGER_WARNING(log, "Failed to reconfigure decoder!");
        return false;
    }

    ac->lp_sampling_rate = sampling_rate;
    ac->lp_channel_count = (uint8_t)channels;
    return true;
}

static void record_decoded_audio(ACSession *_Nonnull ac, const Logger *_Nonnull log, int rc,
                                 AC_Decoded_Frame *_Nonnull out_frame)
{
    if (rc < 0) {
        LOGGER_WARNING(log, "Decoding error: %s", opus_strerror(rc));
    } else if (ac->lp_sampling_rate != 0) {
        ac->lp_frame_duration = ((uint32_t)rc * 1000U) / ac->lp_sampling_rate;
        out_frame->sample_count = (uint32_t)rc;
        out_frame->channels = ac->lp_channel_count;
        out_frame->sampling_rate = ac->lp_sampling_rate;
        out_frame->has_frame = true;
    }
}

static void decode_packet(ACSession *_Nonnull ac, const Logger *_Nonnull log,
                          const struct RTPMessage *_Nonnull msg,
                          int16_t out_pcm[_Nonnull AUDIO_MAX_PCM_SAMPLES],
                          AC_Decoded_Frame *_Nonnull out_frame)
{
    if (ac->decoder == nullptr) {
        return;
    }

    uint32_t data_size = 0;
    const uint8_t *msg_data = rtp_message_data(msg, &data_size);
    const uint32_t msg_len = rtp_message_len(msg);

    if (msg_data == nullptr || msg_len <= AUDIO_HEADER_SIZE || msg_len > data_size) {
        return;
    }

    const int rc = opus_decode(ac->decoder, &msg_data[AUDIO_HEADER_SIZE],
                               (opus_int32)(msg_len - AUDIO_HEADER_SIZE), out_pcm,
                               (int)AUDIO_MAX_BUFFER_SIZE_PCM16, 0);
    record_decoded_audio(ac, log, rc, out_frame);
}

static void decode_lost_packet(ACSession *_Nonnull ac, const Logger *_Nonnull log,
                               const struct RTPMessage *_Nullable next,
                               int16_t out_pcm[_Nonnull AUDIO_MAX_PCM_SAMPLES],
                               AC_Decoded_Frame *_Nonnull out_frame)
{
    if (ac->decoder == nullptr) {
        return;
    }

    LOGGER_DEBUG(log, "OPUS correction");

    const uint32_t sampling_rate = ac->lp_sampling_rate;
    const uint32_t frame_duration = ac->lp_frame_duration;

    if (sampling_rate == 0 || sampling_rate > AUDIO_MAX_SAMPLE_RATE || frame_duration > AUDIO_MAX_FRAME_DURATION_MS) {
        LOGGER_WARNING(log, "Invalid PLC parameters: sr %u, dur %u", sampling_rate, frame_duration);
        return;
    }

    const int fs = (int)((sampling_rate * frame_duration) / 1000U);
    if (fs <= 0 || (uint32_t)fs > AUDIO_MAX_BUFFER_SIZE_PCM16) {
        return;
    }

    if (next != nullptr) {
        uint32_t data_size = 0;
        const uint8_t *msg_data = rtp_message_data(next, &data_size);
        const uint32_t msg_len = rtp_message_len(next);

        if (msg_data != nullptr && msg_len > AUDIO_HEADER_SIZE && msg_len <= data_size) {
            const int rc = opus_decode(ac->decoder, &msg_data[AUDIO_HEADER_SIZE],
                                       (opus_int32)(msg_len - AUDIO_HEADER_SIZE), out_pcm, fs, 1);
            record_decoded_audio(ac, log, rc, out_frame);
            return;
        }
    }

    const int rc = opus_decode(ac->decoder, nullptr, 0, out_pcm, fs, 1);
    record_decoded_audio(ac, log, rc, out_frame);
}

bool ac_decode_step(ACSession *ac, const Logger *log, const Mono_Time *mono_time,
                    bool *lost,
                    int16_t out_pcm[AUDIO_MAX_PCM_SAMPLES],
                    AC_Decoded_Frame *out_frame)
{
    *out_frame = (AC_Decoded_Frame) {
        0
    };

    int status = 0;

    pthread_mutex_lock(&ac->queue_mutex);
    struct RTPMessage *msg = jbuf_read(&ac->j_buf, &status);
    pthread_mutex_unlock(&ac->queue_mutex);

    if (msg == nullptr) {
        if (status != 2 && !*lost) {
            return false;
        }
    }

    const bool valid = msg != nullptr && prepare_audio_decoder(ac, log, mono_time, msg);

    if (*lost) {
        decode_lost_packet(ac, log, valid ? msg : nullptr, out_pcm, out_frame);
    }

    if (valid) {
        decode_packet(ac, log, msg, out_pcm, out_frame);
    }

    rtp_message_free(msg);
    *lost = status == 2;

    return true;
}

int ac_queue_message(ACSession *ac, const Logger *log, struct RTPMessage *TOX_OWNED msg)
{
    if (ac == nullptr || msg == nullptr) {
        rtp_message_free(msg);
        return -1;
    }

    if ((rtp_message_pt(msg) & 0x7fU) == (RTP_TYPE_AUDIO + 2U) % 128U) {
        LOGGER_WARNING(log, "Got dummy!");
        rtp_message_free(msg);
        return 0;
    }

    if ((rtp_message_pt(msg) & 0x7fU) != RTP_TYPE_AUDIO % 128U) {
        LOGGER_WARNING(log, "Invalid payload type!");
        rtp_message_free(msg);
        return -1;
    }

    pthread_mutex_lock(&ac->queue_mutex);
    const bool queued = jbuf_write(log, &ac->j_buf, msg);
    pthread_mutex_unlock(&ac->queue_mutex);

    if (!queued) {
        LOGGER_WARNING(log, "Could not queue the message!");
        return -1;
    }

    return 0;
}

int ac_reconfigure_encoder(ACSession *ac, const Logger *log,
                           uint32_t bit_rate, uint32_t sampling_rate, uint8_t channels)
{
    if (ac == nullptr || !reconfigure_audio_encoder(ac, log, bit_rate, sampling_rate, channels)) {
        return -1;
    }

    return 0;
}

uint32_t ac_get_lp_frame_duration(const ACSession *ac)
{
    return ac->lp_frame_duration;
}

int ac_encode(ACSession *ac, const Logger *log,
              const int16_t *TOX_COUNTED_BY(sample_count * channels) pcm,
              size_t sample_count, uint8_t channels,
              uint8_t *TOX_COUNTED_BY(dest_max) dest, size_t dest_max)
{
    if (ac->encoder == nullptr || channels == 0 || channels > AUDIO_MAX_CHANNEL_COUNT) {
        return -1;
    }

    const int vrc = opus_encode(ac->encoder, pcm, (int)sample_count, dest, (opus_int32)dest_max);

    if (vrc < 0) {
        LOGGER_WARNING(log, "Failed to encode frame %s", opus_strerror(vrc));
    }

    return vrc;
}

static void jbuf_clear(struct JitterBuffer *q)
{
    for (uint32_t i = 0; i < AUDIO_JITTERBUFFER_SIZE; ++i) {
        rtp_message_free(TOX_TAKE(q->queue[i]));
    }

    q->bottom = q->top;
}

static bool jbuf_write(const Logger *log, struct JitterBuffer *q, struct RTPMessage *TOX_OWNED m)
{
    const uint16_t sequnum = rtp_message_sequnum(m);
    const unsigned int num = sequnum % AUDIO_JITTERBUFFER_SIZE;
    const int16_t diff = (int16_t)(sequnum - q->bottom);

    if (diff < 0) {
        rtp_message_free(m);
        return false;
    }

    if ((uint32_t)diff > AUDIO_JITTERBUFFER_SIZE) {
        LOGGER_DEBUG(log, "Clearing filled jitter buffer");

        jbuf_clear(q);
        q->bottom = (uint16_t)(sequnum - AUDIO_JITTERBUFFER_COUNT);
        rtp_message_free(TOX_TAKE(q->queue[num]));
        q->queue[num] = m;
        q->top = (uint16_t)(sequnum + 1U);
        return true;
    }

    if (q->queue[num] != nullptr) {
        rtp_message_free(m);
        return false;
    }

    q->queue[num] = m;

    if ((uint16_t)(sequnum - q->bottom) >= (uint16_t)(q->top - q->bottom)) {
        q->top = (uint16_t)(sequnum + 1U);
    }

    return true;
}

static struct RTPMessage *TOX_OWNED jbuf_read(struct JitterBuffer *q, int *success)
{
    if (q->top == q->bottom) {
        *success = 0;
        return nullptr;
    }

    const unsigned int num = q->bottom % AUDIO_JITTERBUFFER_SIZE;

    if (q->queue[num] != nullptr) {
        struct RTPMessage *ret = TOX_TAKE(q->queue[num]);
        ++q->bottom;
        *success = 1;
        return ret;
    }

    if ((uint16_t)(q->top - q->bottom) > AUDIO_JITTERBUFFER_COUNT) {
        ++q->bottom;
        *success = 2;
        return nullptr;
    }

    *success = 0;
    return nullptr;
}

static OpusEncoder *TOX_OWNED_BY(opus_encoder_destroy) create_audio_encoder(
    const Logger *log, uint32_t bit_rate, uint32_t sampling_rate, uint8_t channel_count)
{
    int status = OPUS_OK;
    OpusEncoder *rc = opus_encoder_create((opus_int32)sampling_rate, channel_count, OPUS_APPLICATION_VOIP, &status);

    if (status != OPUS_OK || rc == nullptr) {
        LOGGER_ERROR(log, "Error while starting audio encoder: %s", opus_strerror(status));
        if (rc != nullptr) {
            opus_encoder_destroy(rc);
        }
        return nullptr;
    }

    status = opus_encoder_ctl(rc, OPUS_SET_BITRATE((opus_int32)bit_rate));

    if (status != OPUS_OK) {
        LOGGER_ERROR(log, "Error while setting encoder ctl: %s", opus_strerror(status));
        opus_encoder_destroy(rc);
        return nullptr;
    }

    status = opus_encoder_ctl(rc, OPUS_SET_VBR(0));

    if (status != OPUS_OK) {
        LOGGER_ERROR(log, "Error while setting encoder ctl: %s", opus_strerror(status));
        opus_encoder_destroy(rc);
        return nullptr;
    }

    status = opus_encoder_ctl(rc, OPUS_SET_INBAND_FEC(1));

    if (status != OPUS_OK) {
        LOGGER_ERROR(log, "Error while setting encoder ctl: %s", opus_strerror(status));
        opus_encoder_destroy(rc);
        return nullptr;
    }

    status = opus_encoder_ctl(rc, OPUS_SET_PACKET_LOSS_PERC(AUDIO_OPUS_PACKET_LOSS_PERC));

    if (status != OPUS_OK) {
        LOGGER_ERROR(log, "Error while setting encoder ctl: %s", opus_strerror(status));
        opus_encoder_destroy(rc);
        return nullptr;
    }

    status = opus_encoder_ctl(rc, OPUS_SET_COMPLEXITY(AUDIO_OPUS_COMPLEXITY));

    if (status != OPUS_OK) {
        LOGGER_ERROR(log, "Error while setting encoder ctl: %s", opus_strerror(status));
        opus_encoder_destroy(rc);
        return nullptr;
    }

    return rc;
}

static bool reconfigure_audio_encoder(ACSession *ac, const Logger *log,
                                      uint32_t bit_rate, uint32_t sampling_rate, uint8_t channels)
{
    if (ac->le_sample_rate != sampling_rate || ac->le_channel_count != channels) {
        OpusEncoder *new_encoder = create_audio_encoder(log, bit_rate, sampling_rate, channels);

        if (new_encoder == nullptr) {
            return false;
        }

        OpusEncoder *old = TOX_TAKE(ac->encoder);
        ac->encoder = new_encoder;
        if (old != nullptr) {
            opus_encoder_destroy(old);
        }
    } else if (ac->le_bit_rate == bit_rate) {
        return true; /* Nothing changed */
    }

    if (ac->encoder == nullptr) {
        return false;
    }

    const int status = opus_encoder_ctl(ac->encoder, OPUS_SET_BITRATE((opus_int32)bit_rate));

    if (status != OPUS_OK) {
        LOGGER_ERROR(log, "Error while setting encoder ctl: %s", opus_strerror(status));
        return false;
    }

    ac->le_bit_rate = bit_rate;
    ac->le_sample_rate = sampling_rate;
    ac->le_channel_count = channels;

    LOGGER_DEBUG(log, "Reconfigured audio encoder br: %u sr: %u cc:%u", bit_rate, sampling_rate, channels);
    return true;
}

static bool reconfigure_audio_decoder(ACSession *ac, const Logger *log,
                                      const Mono_Time *mono_time, uint32_t sampling_rate, uint8_t channels)
{
    if (sampling_rate != ac->ld_sample_rate || channels != ac->ld_channel_count) {
        if (current_time_monotonic(mono_time) - ac->ldrts < 500) {
            return false;
        }

        int status = OPUS_OK;
        OpusDecoder *new_dec = opus_decoder_create((opus_int32)sampling_rate, channels, &status);

        if (new_dec == nullptr) {
            LOGGER_ERROR(log, "Error while starting audio decoder(%u %u): %s", sampling_rate, channels, opus_strerror(status));
            return false;
        }

        ac->ld_sample_rate = sampling_rate;
        ac->ld_channel_count = channels;
        ac->ldrts = current_time_monotonic(mono_time);

        OpusDecoder *old = TOX_TAKE(ac->decoder);
        ac->decoder = new_dec;
        if (old != nullptr) {
            opus_decoder_destroy(old);
        }

        LOGGER_DEBUG(log, "Reconfigured audio decoder sr: %u cc: %u", sampling_rate, channels);
    }

    return true;
}

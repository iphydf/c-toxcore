/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2014 Tox project.
 */
#include "groupav.h"

#include <stdlib.h>
#include <string.h>

#include "group_jitter_buffer.h"

#include "../toxcore/Messenger.h"
#include "../toxcore/ccompat.h"
#include "../toxcore/logger.h"
#include "../toxcore/mono_time.h"
#include "../toxcore/net.h"
#include "../toxcore/util.h"

#define GROUP_JBUF_SIZE 6U

typedef struct Group_Peer_AV {
    Tox_Conference_Peer_Number peer_number;
    Group_JitterBuffer *TOX_OWNED _Nullable buffer;
    OpusDecoder *TOX_OWNED_BY(opus_decoder_destroy) _Nullable audio_decoder;
    int decoder_channels;
    unsigned int last_packet_samples;
} Group_Peer_AV;

struct Group_AV {
    OpusEncoder *TOX_OWNED_BY(opus_encoder_destroy) _Nullable audio_encoder;

    unsigned int audio_channels;
    unsigned int audio_sample_rate;
    unsigned int audio_bitrate;

    uint16_t audio_sequnum;

    audio_data_cb *_Nullable audio_data;

    Group_Peer_AV *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(peers_cap) peers;
    uint32_t peers_count;
    uint32_t peers_cap;
};

static void peer_av_cleanup(Group_Peer_AV *TOX_EMPTIES _Nonnull peer)
{
    peer->peer_number = 0;
    peer->decoder_channels = 0;
    peer->last_packet_samples = 0;

    Group_JitterBuffer *buf = TOX_TAKE(peer->buffer);
    OpusDecoder *dec = TOX_TAKE(peer->audio_decoder);

    group_jbuf_kill(buf);
    if (dec != nullptr) {
        opus_decoder_destroy(dec);
    }
}

static void peer_av_move(Group_Peer_AV *_Nonnull dst, Group_Peer_AV *TOX_EMPTIES _Nonnull src)
{
    peer_av_cleanup(dst);
    dst->peer_number = src->peer_number;
    dst->decoder_channels = src->decoder_channels;
    dst->last_packet_samples = src->last_packet_samples;

    src->peer_number = 0;
    src->decoder_channels = 0;
    src->last_packet_samples = 0;

    dst->buffer = TOX_TAKE(src->buffer);
    dst->audio_decoder = TOX_TAKE(src->audio_decoder);
}

Group_AV *TOX_OWNED group_av_new(audio_data_cb *audio_callback)
{
    Group_AV *group_av = (Group_AV *)calloc(1, sizeof(Group_AV));

    if (group_av == nullptr) {
        return nullptr;
    }

    group_av->audio_data = audio_callback;
    return group_av;
}

void group_av_kill(Group_AV *TOX_OWNED group_av)
{
    if (group_av == nullptr) {
        return;
    }

    OpusEncoder *enc = TOX_TAKE(group_av->audio_encoder);
    if (enc != nullptr) {
        opus_encoder_destroy(enc);
    }

    const uint32_t cap = group_av->peers_cap;
    Group_Peer_AV *peers = TOX_TAKE(group_av->peers);
    TOX_SET(group_av->peers, group_av->peers_cap, nullptr, 0);
    free(group_av);

    if (peers != nullptr) {
        for (uint32_t i = 0; i < cap; ++i) {
            peer_av_cleanup(&peers[i]);
        }
        peer_av_cleanup(peers);
        free(peers);
    }
}

static int32_t find_peer_index(const Group_AV *_Nonnull group_av, Tox_Conference_Peer_Number peer_number)
{
    if (group_av->peers == nullptr) {
        return -1;
    }

    const uint32_t count = group_av->peers_count < group_av->peers_cap ? group_av->peers_count : group_av->peers_cap;

    for (uint32_t i = 0; i < count; ++i) {
        if (group_av->peers[i].peer_number == peer_number && group_av->peers[i].buffer != nullptr) {
            return (int32_t)i;
        }
    }

    return -1;
}

int group_av_add_peer(Group_AV *group_av, Tox_Conference_Peer_Number peer_number)
{
    if (find_peer_index(group_av, peer_number) >= 0) {
        return 0;
    }

    if (group_av->peers_count == group_av->peers_cap) {
        const uint32_t new_cap = group_av->peers_cap == 0 ? 4U : group_av->peers_cap * 2U;
        if (new_cap <= group_av->peers_cap) {
            return -1;
        }

        Group_Peer_AV *new_peers = (Group_Peer_AV *)calloc(new_cap, sizeof(Group_Peer_AV));
        if (new_peers == nullptr) {
            return -1;
        }

        const uint32_t old_count = group_av->peers_count < group_av->peers_cap ? group_av->peers_count : group_av->peers_cap;
        if (group_av->peers != nullptr) {
            for (uint32_t i = 0; i < old_count; ++i) {
                peer_av_move(&new_peers[i], &group_av->peers[i]);
            }
            Group_Peer_AV *old = TOX_TAKE(group_av->peers);
            TOX_SET(group_av->peers, group_av->peers_cap, new_peers, new_cap);
            peer_av_cleanup(old);
            free(old);
        } else {
            TOX_SET(group_av->peers, group_av->peers_cap, new_peers, new_cap);
        }
    }

    if (group_av->peers == nullptr || group_av->peers_count >= group_av->peers_cap) {
        return -1;
    }

    Group_JitterBuffer *buffer = group_jbuf_new(GROUP_JBUF_SIZE);
    if (buffer == nullptr) {
        return -1;
    }

    const uint32_t idx = group_av->peers_count;
    peer_av_cleanup(&group_av->peers[idx]);
    group_av->peers[idx].peer_number = peer_number;
    group_av->peers[idx].buffer = buffer;
    ++group_av->peers_count;
    return 0;
}

void group_av_remove_peer(Group_AV *group_av, Tox_Conference_Peer_Number peer_number)
{
    const int32_t idx = find_peer_index(group_av, peer_number);
    if (idx < 0 || group_av->peers == nullptr || (uint32_t)idx >= group_av->peers_cap) {
        return;
    }

    const uint32_t last = group_av->peers_count - 1U;
    if ((uint32_t)idx != last && last < group_av->peers_cap) {
        Group_Peer_AV tmp = {0};
        peer_av_move(&tmp, &group_av->peers[last]);
        peer_av_move(&group_av->peers[idx], &tmp);
    } else {
        peer_av_cleanup(&group_av->peers[idx]);
    }
    --group_av->peers_count;
}

static int recreate_encoder(Group_AV *_Nonnull group_av, const Logger *_Nonnull log)
{
    OpusEncoder *old = TOX_TAKE(group_av->audio_encoder);
    if (old != nullptr) {
        opus_encoder_destroy(old);
    }

    int rc = OPUS_OK;
    OpusEncoder *enc = opus_encoder_create((opus_int32)group_av->audio_sample_rate, (int)group_av->audio_channels,
                                           OPUS_APPLICATION_AUDIO, &rc);

    if (rc != OPUS_OK || enc == nullptr) {
        LOGGER_ERROR(log, "Error while starting audio encoder: %s", opus_strerror(rc));
        if (enc != nullptr) {
            opus_encoder_destroy(enc);
        }
        return -1;
    }

    rc = opus_encoder_ctl(enc, OPUS_SET_BITRATE((opus_int32)group_av->audio_bitrate));

    if (rc != OPUS_OK) {
        LOGGER_ERROR(log, "Error while setting encoder ctl: %s", opus_strerror(rc));
        opus_encoder_destroy(enc);
        return -1;
    }

    rc = opus_encoder_ctl(enc, OPUS_SET_COMPLEXITY(10));

    if (rc != OPUS_OK) {
        LOGGER_ERROR(log, "Error while setting encoder ctl: %s", opus_strerror(rc));
        opus_encoder_destroy(enc);
        return -1;
    }

    group_av->audio_encoder = enc;
    return 0;
}

static int decode_audio_packet(Group_Peer_AV *_Nonnull peer_av, audio_data_cb *_Nullable audio_cb,
                               const Logger *_Nonnull log, Tox *_Nonnull tox,
                               Tox_Conference_Number conference_number,
                               Tox_Conference_Peer_Number peer_number, void *_Nullable userdata)
{
    if (peer_av->buffer == nullptr) {
        return -1;
    }

    int success = 0;
    Group_Audio_Packet *pk = group_jbuf_read(peer_av->buffer, &success);

    if (success == 0) {
        group_audio_packet_free(pk);
        return -1;
    }

    const uint32_t sample_rate = 48000U;

    if (pk != nullptr) {
        if (pk->data == nullptr || pk->length == 0) {
            group_audio_packet_free(pk);
            return -1;
        }

        const int channels = opus_packet_get_nb_channels(pk->data);

        if (channels != 1 && channels != 2) {
            group_audio_packet_free(pk);
            return -1;
        }

        if (channels != peer_av->decoder_channels || peer_av->audio_decoder == nullptr) {
            OpusDecoder *old_dec = TOX_TAKE(peer_av->audio_decoder);
            if (old_dec != nullptr) {
                opus_decoder_destroy(old_dec);
            }

            int rc = OPUS_OK;
            OpusDecoder *new_dec = opus_decoder_create((opus_int32)sample_rate, channels, &rc);

            if (rc != OPUS_OK || new_dec == nullptr) {
                LOGGER_ERROR(log, "Error while starting audio decoder: %s", opus_strerror(rc));
                if (new_dec != nullptr) {
                    opus_decoder_destroy(new_dec);
                }
                group_audio_packet_free(pk);
                return -1;
            }

            peer_av->audio_decoder = new_dec;
            peer_av->decoder_channels = channels;
        }

        const int num_samples = opus_decoder_get_nb_samples(peer_av->audio_decoder, pk->data, pk->length);

        if (num_samples <= 0) {
            group_audio_packet_free(pk);
            return -1;
        }

        const size_t total_samples = (size_t)num_samples * (size_t)peer_av->decoder_channels;
        int16_t *out_audio = (int16_t *)calloc(total_samples, sizeof(int16_t));

        if (out_audio == nullptr) {
            group_audio_packet_free(pk);
            return -1;
        }

        const int out_audio_samples = opus_decode(peer_av->audio_decoder, pk->data, pk->length, out_audio, num_samples, 0);
        group_audio_packet_free(pk);

        if (out_audio_samples <= 0 || out_audio_samples > num_samples) {
            free(out_audio);
            return -1;
        }

        peer_av->last_packet_samples = (unsigned int)out_audio_samples;

        if (audio_cb != nullptr) {
            audio_cb(tox, conference_number, peer_number, out_audio, (uint32_t)out_audio_samples,
                     (uint8_t)peer_av->decoder_channels, sample_rate, userdata);
        }

        free(out_audio);
        return 0;
    }

    if (peer_av->audio_decoder == nullptr || peer_av->last_packet_samples == 0 ||
            (peer_av->decoder_channels != 1 && peer_av->decoder_channels != 2)) {
        return -1;
    }

    const size_t total_samples = (size_t)peer_av->last_packet_samples * (size_t)peer_av->decoder_channels;
    int16_t *out_audio = (int16_t *)calloc(total_samples, sizeof(int16_t));

    if (out_audio == nullptr) {
        return -1;
    }

    const int out_audio_samples = opus_decode(peer_av->audio_decoder, nullptr, 0, out_audio,
                                  (int)peer_av->last_packet_samples, 1);

    if (out_audio_samples <= 0 || (unsigned int)out_audio_samples > peer_av->last_packet_samples) {
        free(out_audio);
        return -1;
    }

    if (audio_cb != nullptr) {
        audio_cb(tox, conference_number, peer_number, out_audio, (uint32_t)out_audio_samples,
                 (uint8_t)peer_av->decoder_channels, sample_rate, userdata);
    }

    free(out_audio);
    return 0;
}

int group_av_handle_audio_packet(Group_AV *group_av, const Logger *log, const Mono_Time *mono_time,
                                 Tox *tox, Tox_Conference_Number conference_number,
                                 Tox_Conference_Peer_Number peer_number,
                                 const uint8_t *TOX_COUNTED_BY(length) packet, uint16_t length,
                                 void *userdata)
{
    if (length <= sizeof(uint16_t)) {
        return -1;
    }

    int32_t idx = find_peer_index(group_av, peer_number);
    if (idx < 0) {
        if (group_av_add_peer(group_av, peer_number) != 0) {
            return -1;
        }
        idx = find_peer_index(group_av, peer_number);
    }

    if (idx < 0 || group_av->peers == nullptr || (uint32_t)idx >= group_av->peers_cap) {
        return -1;
    }

    Group_Peer_AV *peer_av = &group_av->peers[idx];
    if (peer_av->buffer == nullptr) {
        return -1;
    }

    uint16_t sequnum = 0;
    net_unpack_u16(packet, &sequnum);
    const uint16_t data_length = (uint16_t)(length - sizeof(uint16_t));

    if (group_jbuf_write(peer_av->buffer, mono_time, sequnum, &packet[sizeof(uint16_t)], data_length) == -1) {
        return -1;
    }

    audio_data_cb *audio_cb = group_av->audio_data;

    while (decode_audio_packet(peer_av, audio_cb, log, tox, conference_number, peer_number, userdata) == 0) {
        /* Continue. */
    }

    return 0;
}

int groupchat_enable_av(Group_Chats *g_c, Tox_Conference_Number conference_number,
                        audio_data_cb *audio_callback,
                        Group_AV *TOX_OWNED _Nullable *out_group_av)
{
    group_av_kill(TOX_TAKE(*out_group_av));

    if (group_get_type(g_c, conference_number) != GROUPCHAT_TYPE_AV
            || group_get_av_id(g_c, conference_number) >= 0) {
        return -1;
    }

    Group_AV *group_av = group_av_new(audio_callback);

    if (group_av == nullptr) {
        return -1;
    }

    const int numpeers = group_number_peers(g_c, conference_number, false);

    if (numpeers < 0) {
        group_av_kill(group_av);
        return -1;
    }

    if (group_set_av_id(g_c, conference_number, (int32_t)conference_number) == -1) {
        group_av_kill(group_av);
        return -1;
    }

    for (uint32_t i = 0; i < (uint32_t)numpeers; ++i) {
        group_av_add_peer(group_av, i);
    }

    *out_group_av = group_av;
    return 0;
}

int groupchat_disable_av(Group_Chats *g_c, Tox_Conference_Number conference_number,
                         Group_AV *TOX_OWNED group_av)
{
    if (group_get_type(g_c, conference_number) != GROUPCHAT_TYPE_AV || group_av == nullptr) {
        group_av_kill(group_av);
        return -1;
    }

    group_set_av_id(g_c, conference_number, -1);
    group_av_kill(group_av);
    return 0;
}

bool groupchat_av_enabled(const Group_Chats *g_c, Tox_Conference_Number conference_number)
{
    return group_get_av_id(g_c, conference_number) >= 0;
}

int add_av_groupchat(Group_Chats *g_c, Messenger *m, const Messenger_Env *env, Tox_Events_State *events,
                     const Random *rng, audio_data_cb *audio_callback,
                     Group_AV *TOX_OWNED _Nullable *out_group_av)
{
    group_av_kill(TOX_TAKE(*out_group_av));

    const int conference_number = add_groupchat(g_c, m, env, events, rng, GROUPCHAT_TYPE_AV);

    if (conference_number == -1) {
        return -1;
    }

    if (groupchat_enable_av(g_c, (Tox_Conference_Number)conference_number, audio_callback, out_group_av) == -1) {
        del_groupchat(g_c, m, env, events, (Tox_Conference_Number)conference_number, true);
        return -1;
    }

    return conference_number;
}

int join_av_groupchat(Group_Chats *g_c, Messenger *m, const Messenger_Env *env, Tox_Events_State *events,
                      Tox_Friend_Number friend_number,
                      const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length,
                      audio_data_cb *audio_callback,
                      Group_AV *TOX_OWNED _Nullable *out_group_av)
{
    group_av_kill(TOX_TAKE(*out_group_av));

    const int conference_number = join_groupchat(g_c, m, env, events, m_friend_number(friend_number), GROUPCHAT_TYPE_AV, data, length);

    if (conference_number < 0) {
        return -1;
    }

    if (groupchat_enable_av(g_c, (Tox_Conference_Number)conference_number, audio_callback, out_group_av) == -1) {
        del_groupchat(g_c, m, env, events, (Tox_Conference_Number)conference_number, true);
        return -1;
    }

    return conference_number;
}

static int send_audio_packet(Group_AV *_Nonnull group_av, const Group_Chats *_Nonnull g_c,
                             Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                             Tox_Events_State *_Nullable events,
                             Tox_Conference_Number conference_number,
                             const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length)
{
    if (length == 0 || length > MAX_CRYPTO_DATA_SIZE - 1U - sizeof(uint16_t)) {
        return -1;
    }

    const uint16_t plen = (uint16_t)(1U + sizeof(uint16_t) + length);

    uint8_t data[MAX_CRYPTO_DATA_SIZE];
    data[0] = (uint8_t)GROUP_AUDIO_PACKET_ID;
    net_pack_u16(&data[1], group_av->audio_sequnum);
    memcpy(&data[1U + sizeof(uint16_t)], packet, length);

    if (send_group_lossy_packet(g_c, m, env, events, conference_number, data, plen) == -1) {
        return -1;
    }

    ++group_av->audio_sequnum;
    return 0;
}

int group_send_audio(Group_AV *group_av, const Group_Chats *g_c, Messenger *m, const Messenger_Env *env,
                     Tox_Events_State *events, Tox_Conference_Number conference_number,
                     const int16_t *TOX_COUNTED_BY((size_t)samples * channels) pcm,
                     uint32_t samples, uint8_t channels, uint32_t sample_rate)
{
    if (channels != 1 && channels != 2) {
        return -1;
    }

    if (sample_rate != 8000U && sample_rate != 12000U && sample_rate != 16000U && sample_rate != 24000U
            && sample_rate != 48000U) {
        return -1;
    }

    if (group_av->audio_encoder == nullptr || group_av->audio_channels != channels
            || group_av->audio_sample_rate != sample_rate) {
        group_av->audio_channels = channels;
        group_av->audio_sample_rate = sample_rate;
        group_av->audio_bitrate = channels == 1 ? 32000U : 64000U;

        if (recreate_encoder(group_av, env->log) == -1) {
            return -1;
        }
    }

    if (group_av->audio_encoder == nullptr) {
        return -1;
    }

    uint8_t encoded[1024];
    const int32_t size = opus_encode(group_av->audio_encoder, pcm, (int)samples, encoded, sizeof(encoded));

    if (size <= 0 || size > (int32_t)sizeof(encoded)) {
        return -1;
    }

    return send_audio_packet(group_av, g_c, m, env, events, conference_number, encoded, (uint16_t)size);
}

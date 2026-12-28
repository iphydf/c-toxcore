/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2014 Tox project.
 */
#ifndef C_TOXCORE_TOXAV_GROUPAV_H
#define C_TOXCORE_TOXAV_GROUPAV_H

#include <opus.h>
#include <stdbool.h>
#include <stdint.h>

#include "../toxcore/Messenger.h"
#include "../toxcore/attributes.h"
#include "../toxcore/group.h"
#include "../toxcore/logger.h"
#include "../toxcore/mono_time.h"
#include "../toxcore/rng.h"
#include "../toxcore/tox.h"

#ifdef __cplusplus
extern "C" {
#endif

#define GROUP_AUDIO_PACKET_ID 192U

typedef void audio_data_cb(Tox *_Nonnull tox, Tox_Conference_Number conference_number,
                           Tox_Conference_Peer_Number peer_number,
                           const int16_t *_Nullable TOX_COUNTED_BY_OR_NULL((size_t)samples * channels) pcm,
                           uint32_t samples, uint8_t channels, uint32_t sample_rate,
                           void *_Nullable userdata);

typedef struct Group_AV Group_AV;

Group_AV *TOX_OWNED _Nullable group_av_new(audio_data_cb *_Nullable audio_callback);
void group_av_kill(Group_AV *TOX_OWNED _Nullable group_av);

int group_av_add_peer(Group_AV *_Nonnull group_av, Tox_Conference_Peer_Number peer_number);
void group_av_remove_peer(Group_AV *_Nonnull group_av, Tox_Conference_Peer_Number peer_number);

int group_av_handle_audio_packet(Group_AV *_Nonnull group_av, const Logger *_Nonnull log,
                                 const Mono_Time *_Nonnull mono_time, Tox *_Nonnull tox,
                                 Tox_Conference_Number conference_number,
                                 Tox_Conference_Peer_Number peer_number,
                                 const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length,
                                 void *_Nullable userdata);

int group_send_audio(Group_AV *_Nonnull group_av, const Group_Chats *_Nonnull g_c,
                     Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                     Tox_Events_State *_Nullable events,
                     Tox_Conference_Number conference_number,
                     const int16_t *_Nonnull TOX_COUNTED_BY((size_t)samples * channels) pcm,
                     uint32_t samples, uint8_t channels, uint32_t sample_rate);

int add_av_groupchat(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m,
                     const Messenger_Env *_Nonnull env, Tox_Events_State *_Nullable events,
                     const Random *_Nonnull rng,
                     audio_data_cb *_Nullable audio_callback,
                     Group_AV *TOX_OWNED _Nullable *_Nonnull out_group_av);

int join_av_groupchat(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m,
                      const Messenger_Env *_Nonnull env, Tox_Events_State *_Nullable events,
                      Tox_Friend_Number friend_number,
                      const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length,
                      audio_data_cb *_Nullable audio_callback,
                      Group_AV *TOX_OWNED _Nullable *_Nonnull out_group_av);

int groupchat_enable_av(Group_Chats *_Nonnull g_c, Tox_Conference_Number conference_number,
                        audio_data_cb *_Nullable audio_callback,
                        Group_AV *TOX_OWNED _Nullable *_Nonnull out_group_av);

int groupchat_disable_av(Group_Chats *_Nonnull g_c, Tox_Conference_Number conference_number,
                         Group_AV *TOX_OWNED _Nullable group_av);

bool groupchat_av_enabled(const Group_Chats *_Nonnull g_c, Tox_Conference_Number conference_number);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXAV_GROUPAV_H */

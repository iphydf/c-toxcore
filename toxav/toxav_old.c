/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013-2015 Tox project.
 */

/**
 * This file contains the group chats code for the backwards compatibility.
 */
#include "toxav.h"

#include "../toxcore/Messenger.h"
#include "../toxcore/attributes.h"
#include "../toxcore/ccompat.h"
#include "../toxcore/tox_struct.h"
#include "groupav.h"

int32_t toxav_add_av_groupchat(Tox *tox, toxav_group_audio_cb *audio_callback,
                               Group_AV *TOX_OWNED _Nullable *out_group_av)
{
    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr) {
        group_av_kill(TOX_TAKE(*out_group_av));
        return -1;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    Group_Chats *g_c = TOX_TAKE(tox->m->conferences_object);
    if (g_c == nullptr) {
        group_av_kill(TOX_TAKE(*out_group_av));
        return -1;
    }

    const int32_t ret = add_av_groupchat(g_c, tox->m, &env, &tox->events_state, tox->rng, audio_callback, out_group_av);
    m_put_conferences(tox->m, &env, g_c);
    return ret;
}

int32_t toxav_join_av_groupchat(Tox *tox, Tox_Friend_Number friend_number,
                                const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length,
                                toxav_group_audio_cb *audio_callback,
                                Group_AV *TOX_OWNED _Nullable *out_group_av)
{
    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr) {
        group_av_kill(TOX_TAKE(*out_group_av));
        return -1;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    Group_Chats *g_c = TOX_TAKE(tox->m->conferences_object);
    if (g_c == nullptr) {
        group_av_kill(TOX_TAKE(*out_group_av));
        return -1;
    }

    const int32_t ret = join_av_groupchat(g_c, tox->m, &env, &tox->events_state, friend_number, data, length,
                                          audio_callback, out_group_av);
    m_put_conferences(tox->m, &env, g_c);
    return ret;
}

int32_t toxav_group_send_audio(Tox *tox, Group_AV *group_av, Tox_Conference_Number conference_number,
                               const int16_t *TOX_COUNTED_BY((size_t)sample_count * channels) pcm,
                               uint32_t sample_count, Toxav_Channels channels, Toxav_Sampling_Rate sampling_rate)
{
    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr) {
        return -1;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    Group_Chats *g_c = TOX_TAKE(tox->m->conferences_object);
    if (g_c == nullptr) {
        return -1;
    }

    const int32_t ret = group_send_audio(group_av, g_c, tox->m, &env, &tox->events_state, conference_number, pcm,
                                         sample_count, channels, sampling_rate);
    m_put_conferences(tox->m, &env, g_c);
    return ret;
}

int32_t toxav_groupchat_enable_av(Tox *tox, Tox_Conference_Number conference_number,
                                  toxav_group_audio_cb *audio_callback,
                                  Group_AV *TOX_OWNED _Nullable *out_group_av)
{
    if (tox->m == nullptr || tox->m->conferences_object == nullptr) {
        group_av_kill(TOX_TAKE(*out_group_av));
        return -1;
    }

    return groupchat_enable_av(tox->m->conferences_object, conference_number, audio_callback, out_group_av);
}

int32_t toxav_groupchat_disable_av(Tox *tox, Tox_Conference_Number conference_number,
                                   Group_AV *TOX_OWNED group_av)
{
    if (tox->m == nullptr || tox->m->conferences_object == nullptr) {
        group_av_kill(group_av);
        return -1;
    }

    return groupchat_disable_av(tox->m->conferences_object, conference_number, group_av);
}

bool toxav_groupchat_av_enabled(Tox *tox, Tox_Conference_Number conference_number)
{
    if (tox->m == nullptr || tox->m->conferences_object == nullptr) {
        return false;
    }

    return groupchat_av_enabled(tox->m->conferences_object, conference_number);
}

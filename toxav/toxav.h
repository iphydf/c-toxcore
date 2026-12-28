/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013-2015 Tox project.
 */

/** @file
 * @brief Public audio/video API for Tox clients.
 */
#ifndef C_TOXCORE_TOXAV_TOXAV_H
#define C_TOXCORE_TOXAV_TOXAV_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../toxcore/tox_attributes.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifndef TOX_DEFINED
#define TOX_DEFINED
typedef struct Tox Tox;
#endif /* !TOX_DEFINED */

#ifndef TOX_CONFERENCE_NUMBER_DEFINED
#define TOX_CONFERENCE_NUMBER_DEFINED
typedef uint32_t Tox_Conference_Number;
#endif /* !TOX_CONFERENCE_NUMBER_DEFINED */

#ifndef TOX_FRIEND_NUMBER_DEFINED
#define TOX_FRIEND_NUMBER_DEFINED
typedef uint32_t Tox_Friend_Number;
#endif /* !TOX_FRIEND_NUMBER_DEFINED */

#ifndef TOX_CONFERENCE_PEER_NUMBER_DEFINED
#define TOX_CONFERENCE_PEER_NUMBER_DEFINED
typedef uint32_t Tox_Conference_Peer_Number;
#endif /* !TOX_CONFERENCE_PEER_NUMBER_DEFINED */

#ifndef TOXAV_DEFINED
#define TOXAV_DEFINED
typedef struct ToxAV ToxAV;
#endif /* TOXAV_DEFINED */

typedef uint32_t Toxav_Bit_Rate;
typedef uint32_t Toxav_Sampling_Rate;
typedef uint8_t Toxav_Channels;
typedef uint16_t Toxav_Width;
typedef uint16_t Toxav_Height;

typedef enum Toxav_Err_New {
    TOXAV_ERR_NEW_OK,
    TOXAV_ERR_NEW_NULL,
    TOXAV_ERR_NEW_MALLOC,
    TOXAV_ERR_NEW_MULTIPLE,
} Toxav_Err_New;

const char *TOX_STATIC _Nonnull toxav_err_new_to_string(Toxav_Err_New value);

ToxAV *TOX_OWNED _Nullable toxav_new(Tox *_Nullable tox, Toxav_Err_New *_Nullable error);

void toxav_kill(ToxAV *TOX_OWNED _Nullable av, Tox *_Nullable tox, void *_Nullable user_data);

uint32_t toxav_iteration_interval(const ToxAV *_Nonnull av);
void toxav_iterate(ToxAV *_Nonnull av, Tox *_Nonnull tox, void *_Nullable user_data);

uint32_t toxav_audio_iteration_interval(const ToxAV *_Nonnull av);
void toxav_audio_iterate(ToxAV *_Nonnull av, Tox *_Nonnull tox, void *_Nullable user_data);

uint32_t toxav_video_iteration_interval(const ToxAV *_Nonnull av);
void toxav_video_iterate(ToxAV *_Nonnull av, Tox *_Nonnull tox, void *_Nullable user_data);

bool toxav_receive_packet(ToxAV *_Nonnull av, Tox *_Nonnull tox, Tox_Friend_Number friend_number,
                          const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length,
                          void *_Nullable user_data);

void toxav_friend_connection_status(ToxAV *_Nonnull av, Tox *_Nonnull tox, Tox_Friend_Number friend_number,
                                    bool connected, void *_Nullable user_data);

typedef enum Toxav_Err_Call {
    TOXAV_ERR_CALL_OK,
    TOXAV_ERR_CALL_MALLOC,
    TOXAV_ERR_CALL_SYNC,
    TOXAV_ERR_CALL_FRIEND_NOT_FOUND,
    TOXAV_ERR_CALL_FRIEND_NOT_CONNECTED,
    TOXAV_ERR_CALL_FRIEND_ALREADY_IN_CALL,
    TOXAV_ERR_CALL_INVALID_BIT_RATE,
} Toxav_Err_Call;

const char *TOX_STATIC _Nonnull toxav_err_call_to_string(Toxav_Err_Call value);

bool toxav_call(ToxAV *_Nonnull av, Tox *_Nonnull tox, Tox_Friend_Number friend_number,
                Toxav_Bit_Rate audio_bit_rate, Toxav_Bit_Rate video_bit_rate,
                void *_Nullable user_data, Toxav_Err_Call *_Nullable error);

typedef void toxav_call_cb(ToxAV *_Nonnull av, Tox_Friend_Number friend_number,
                           bool audio_enabled, bool video_enabled, void *_Nullable user_data);

void toxav_callback_call(ToxAV *_Nonnull av, toxav_call_cb *_Nullable callback);

typedef enum Toxav_Err_Answer {
    TOXAV_ERR_ANSWER_OK,
    TOXAV_ERR_ANSWER_SYNC,
    TOXAV_ERR_ANSWER_CODEC_INITIALIZATION,
    TOXAV_ERR_ANSWER_FRIEND_NOT_FOUND,
    TOXAV_ERR_ANSWER_FRIEND_NOT_CALLING,
    TOXAV_ERR_ANSWER_INVALID_BIT_RATE,
} Toxav_Err_Answer;

const char *TOX_STATIC _Nonnull toxav_err_answer_to_string(Toxav_Err_Answer value);

bool toxav_answer(ToxAV *_Nonnull av, Tox *_Nonnull tox, Tox_Friend_Number friend_number,
                  Toxav_Bit_Rate audio_bit_rate, Toxav_Bit_Rate video_bit_rate,
                  void *_Nullable user_data, Toxav_Err_Answer *_Nullable error);

enum Toxav_Friend_Call_State {
    TOXAV_FRIEND_CALL_STATE_NONE = 0,
    TOXAV_FRIEND_CALL_STATE_ERROR = 1,
    TOXAV_FRIEND_CALL_STATE_FINISHED = 2,
    TOXAV_FRIEND_CALL_STATE_SENDING_A = 4,
    TOXAV_FRIEND_CALL_STATE_SENDING_V = 8,
    TOXAV_FRIEND_CALL_STATE_ACCEPTING_A = 16,
    TOXAV_FRIEND_CALL_STATE_ACCEPTING_V = 32,
};

typedef void toxav_call_state_cb(ToxAV *_Nonnull av, Tox_Friend_Number friend_number,
                                 uint32_t state, void *_Nullable user_data);

void toxav_callback_call_state(ToxAV *_Nonnull av, toxav_call_state_cb *_Nullable callback);

typedef enum Toxav_Call_Control {
    TOXAV_CALL_CONTROL_RESUME,
    TOXAV_CALL_CONTROL_PAUSE,
    TOXAV_CALL_CONTROL_CANCEL,
    TOXAV_CALL_CONTROL_MUTE_AUDIO,
    TOXAV_CALL_CONTROL_UNMUTE_AUDIO,
    TOXAV_CALL_CONTROL_HIDE_VIDEO,
    TOXAV_CALL_CONTROL_SHOW_VIDEO,
} Toxav_Call_Control;

const char *TOX_STATIC _Nonnull toxav_call_control_to_string(Toxav_Call_Control value);

typedef enum Toxav_Err_Call_Control {
    TOXAV_ERR_CALL_CONTROL_OK,
    TOXAV_ERR_CALL_CONTROL_SYNC,
    TOXAV_ERR_CALL_CONTROL_FRIEND_NOT_FOUND,
    TOXAV_ERR_CALL_CONTROL_FRIEND_NOT_IN_CALL,
    TOXAV_ERR_CALL_CONTROL_INVALID_TRANSITION,
} Toxav_Err_Call_Control;

const char *TOX_STATIC _Nonnull toxav_err_call_control_to_string(Toxav_Err_Call_Control value);

bool toxav_call_control(ToxAV *_Nonnull av, Tox *_Nonnull tox, Tox_Friend_Number friend_number,
                        Toxav_Call_Control control, void *_Nullable user_data,
                        Toxav_Err_Call_Control *_Nullable error);

typedef enum Toxav_Err_Bit_Rate_Set {
    TOXAV_ERR_BIT_RATE_SET_OK,
    TOXAV_ERR_BIT_RATE_SET_SYNC,
    TOXAV_ERR_BIT_RATE_SET_INVALID_BIT_RATE,
    TOXAV_ERR_BIT_RATE_SET_FRIEND_NOT_FOUND,
    TOXAV_ERR_BIT_RATE_SET_FRIEND_NOT_IN_CALL,
} Toxav_Err_Bit_Rate_Set;

const char *TOX_STATIC _Nonnull toxav_err_bit_rate_set_to_string(Toxav_Err_Bit_Rate_Set value);

typedef enum Toxav_Err_Send_Frame {
    TOXAV_ERR_SEND_FRAME_OK,
    TOXAV_ERR_SEND_FRAME_NULL,
    TOXAV_ERR_SEND_FRAME_FRIEND_NOT_FOUND,
    TOXAV_ERR_SEND_FRAME_FRIEND_NOT_IN_CALL,
    TOXAV_ERR_SEND_FRAME_SYNC,
    TOXAV_ERR_SEND_FRAME_INVALID,
    TOXAV_ERR_SEND_FRAME_PAYLOAD_TYPE_DISABLED,
    TOXAV_ERR_SEND_FRAME_RTP_FAILED,
} Toxav_Err_Send_Frame;

const char *TOX_STATIC _Nonnull toxav_err_send_frame_to_string(Toxav_Err_Send_Frame value);

bool toxav_audio_send_frame(ToxAV *_Nonnull av, Tox *_Nonnull tox, Tox_Friend_Number friend_number,
                            const int16_t *_Nullable TOX_COUNTED_BY_OR_NULL(sample_count * channels) pcm,
                            size_t sample_count, Toxav_Channels channels, Toxav_Sampling_Rate sampling_rate,
                            void *_Nullable user_data, Toxav_Err_Send_Frame *_Nullable error);

bool toxav_audio_set_bit_rate(ToxAV *_Nonnull av, Tox *_Nonnull tox, Tox_Friend_Number friend_number,
                              Toxav_Bit_Rate bit_rate, void *_Nullable user_data,
                              Toxav_Err_Bit_Rate_Set *_Nullable error);

typedef void toxav_audio_bit_rate_cb(ToxAV *_Nonnull av, Tox_Friend_Number friend_number,
                                     Toxav_Bit_Rate audio_bit_rate, void *_Nullable user_data);

void toxav_callback_audio_bit_rate(ToxAV *_Nonnull av, toxav_audio_bit_rate_cb *_Nullable callback);

bool toxav_video_send_frame(
    ToxAV *_Nonnull av, Tox *_Nonnull tox, Tox_Friend_Number friend_number,
    Toxav_Width width, Toxav_Height height,
    const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL((size_t)width * height) y,
    const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL((size_t)(width / 2U) * (height / 2U)) u,
    const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL((size_t)(width / 2U) * (height / 2U)) v,
    void *_Nullable user_data, Toxav_Err_Send_Frame *_Nullable error);

bool toxav_video_set_bit_rate(ToxAV *_Nonnull av, Tox *_Nonnull tox, Tox_Friend_Number friend_number,
                              Toxav_Bit_Rate bit_rate, void *_Nullable user_data,
                              Toxav_Err_Bit_Rate_Set *_Nullable error);

typedef void toxav_video_bit_rate_cb(ToxAV *_Nonnull av, Tox_Friend_Number friend_number,
                                     Toxav_Bit_Rate video_bit_rate, void *_Nullable user_data);

void toxav_callback_video_bit_rate(ToxAV *_Nonnull av, toxav_video_bit_rate_cb *_Nullable callback);

typedef void toxav_audio_receive_frame_cb(
    ToxAV *_Nonnull av, Tox_Friend_Number friend_number,
    const int16_t *_Nullable TOX_COUNTED_BY_OR_NULL(sample_count * channels) pcm,
    size_t sample_count, Toxav_Channels channels, Toxav_Sampling_Rate sampling_rate,
    void *_Nullable user_data);

void toxav_callback_audio_receive_frame(ToxAV *_Nonnull av, toxav_audio_receive_frame_cb *_Nullable callback);

typedef void toxav_video_receive_frame_cb(
    ToxAV *_Nonnull av, Tox_Friend_Number friend_number,
    Toxav_Width width, Toxav_Height height,
    const uint8_t *_Nullable y,
    const uint8_t *_Nullable u,
    const uint8_t *_Nullable v,
    int32_t ystride, int32_t ustride, int32_t vstride,
    void *_Nullable user_data);

void toxav_callback_video_receive_frame(ToxAV *_Nonnull av, toxav_video_receive_frame_cb *_Nullable callback);

typedef struct Group_AV Group_AV;

typedef void toxav_group_audio_cb(
    Tox *_Nonnull tox, Tox_Conference_Number conference_number, Tox_Conference_Peer_Number peer_number,
    const int16_t *_Nullable TOX_COUNTED_BY_OR_NULL((size_t)sample_count * channels) pcm,
    uint32_t sample_count, Toxav_Channels channels, Toxav_Sampling_Rate sampling_rate,
    void *_Nullable user_data);

int32_t toxav_add_av_groupchat(Tox *_Nonnull tox, toxav_group_audio_cb *_Nullable audio_callback,
                               Group_AV *TOX_OWNED _Nullable *_Nonnull out_group_av);

int32_t toxav_join_av_groupchat(
    Tox *_Nonnull tox, Tox_Friend_Number friend_number,
    const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length,
    toxav_group_audio_cb *_Nullable audio_callback,
    Group_AV *TOX_OWNED _Nullable *_Nonnull out_group_av);

int32_t toxav_group_send_audio(
    Tox *_Nonnull tox, Group_AV *_Nonnull group_av, Tox_Conference_Number conference_number,
    const int16_t *_Nonnull TOX_COUNTED_BY((size_t)sample_count * channels) pcm,
    uint32_t sample_count, Toxav_Channels channels, Toxav_Sampling_Rate sampling_rate);

int32_t toxav_groupchat_enable_av(
    Tox *_Nonnull tox, Tox_Conference_Number conference_number,
    toxav_group_audio_cb *_Nullable audio_callback,
    Group_AV *TOX_OWNED _Nullable *_Nonnull out_group_av);

int32_t toxav_groupchat_disable_av(Tox *_Nonnull tox, Tox_Conference_Number conference_number,
                                   Group_AV *TOX_OWNED _Nullable group_av);

bool toxav_groupchat_av_enabled(Tox *_Nonnull tox, Tox_Conference_Number conference_number);

#ifdef __cplusplus
} /* extern "C" */
#endif

//!TOKSTYLE-
#ifndef DOXYGEN_IGNORE

typedef ToxAV Toxav;
typedef Toxav_Err_Call TOXAV_ERR_CALL;
typedef Toxav_Err_New TOXAV_ERR_NEW;
typedef Toxav_Err_Answer TOXAV_ERR_ANSWER;
typedef Toxav_Err_Call_Control TOXAV_ERR_CALL_CONTROL;
typedef Toxav_Err_Bit_Rate_Set TOXAV_ERR_BIT_RATE_SET;
typedef Toxav_Err_Send_Frame TOXAV_ERR_SEND_FRAME;
typedef Toxav_Call_Control TOXAV_CALL_CONTROL;
typedef enum Toxav_Friend_Call_State TOXAV_FRIEND_CALL_STATE;

#endif
//!TOKSTYLE+

#endif /* C_TOXCORE_TOXAV_TOXAV_H */

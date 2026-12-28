/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013-2015 Tox project.
 */

/** @file
 * @brief Audio/video calls that aren't bound to a Tox instance.
 */
#ifndef C_TOXCORE_TOXAV_TOX_AV_H
#define C_TOXCORE_TOXAV_TOX_AV_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../toxcore/tox_attributes.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef uint32_t Tox_Av_Friend_Number;

typedef struct Tox_Av Tox_Av;

typedef enum Tox_Err_Av_New {
    TOX_ERR_AV_NEW_OK,
    TOX_ERR_AV_NEW_MALLOC,
} Tox_Err_Av_New;

const char *TOX_STATIC _Nonnull tox_err_av_new_to_string(Tox_Err_Av_New value);

Tox_Av *TOX_OWNED _Nullable tox_av_new(Tox_Err_Av_New *_Nullable error);

void tox_av_kill(Tox_Av *TOX_OWNED _Nullable av, void *_Nullable user_data);

typedef bool tox_av_send_lossy_packet_cb(
    Tox_Av *_Nonnull av, Tox_Av_Friend_Number friend_number,
    const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length,
    void *_Nullable user_data);

void tox_av_callback_send_lossy_packet(Tox_Av *_Nonnull av, tox_av_send_lossy_packet_cb *_Nullable callback);

typedef bool tox_av_send_lossless_packet_cb(
    Tox_Av *_Nonnull av, Tox_Av_Friend_Number friend_number,
    const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length,
    void *_Nullable user_data);

void tox_av_callback_send_lossless_packet(Tox_Av *_Nonnull av, tox_av_send_lossless_packet_cb *_Nullable callback);

typedef enum Tox_Err_Av_Receive_Packet {
    TOX_ERR_AV_RECEIVE_PACKET_OK,
    TOX_ERR_AV_RECEIVE_PACKET_FRIEND_NOT_FOUND,
} Tox_Err_Av_Receive_Packet;

const char *TOX_STATIC _Nonnull tox_err_av_receive_packet_to_string(Tox_Err_Av_Receive_Packet value);

bool tox_av_receive_packet(Tox_Av *_Nonnull av, Tox_Av_Friend_Number friend_number,
                           const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length,
                           void *_Nullable user_data, Tox_Err_Av_Receive_Packet *_Nullable error);

typedef enum Tox_Err_Av_Friend_Connection_Status {
    TOX_ERR_AV_FRIEND_CONNECTION_STATUS_OK,
    TOX_ERR_AV_FRIEND_CONNECTION_STATUS_MALLOC,
    TOX_ERR_AV_FRIEND_CONNECTION_STATUS_FRIEND_NOT_FOUND,
} Tox_Err_Av_Friend_Connection_Status;

const char *TOX_STATIC _Nonnull tox_err_av_friend_connection_status_to_string(Tox_Err_Av_Friend_Connection_Status value);

bool tox_av_friend_connection_status(Tox_Av *_Nonnull av, Tox_Av_Friend_Number friend_number, bool connected,
                                     void *_Nullable user_data,
                                     Tox_Err_Av_Friend_Connection_Status *_Nullable error);

uint32_t tox_av_iteration_interval(const Tox_Av *_Nonnull av);
void tox_av_iterate(Tox_Av *_Nonnull av, void *_Nullable user_data);

uint32_t tox_av_audio_iteration_interval(const Tox_Av *_Nonnull av);
void tox_av_audio_iterate(Tox_Av *_Nonnull av, void *_Nullable user_data);

uint32_t tox_av_video_iteration_interval(const Tox_Av *_Nonnull av);
void tox_av_video_iterate(Tox_Av *_Nonnull av, void *_Nullable user_data);

typedef enum Tox_Err_Av_Call {
    TOX_ERR_AV_CALL_OK,
    TOX_ERR_AV_CALL_MALLOC,
    TOX_ERR_AV_CALL_SYNC,
    TOX_ERR_AV_CALL_FRIEND_NOT_FOUND,
    TOX_ERR_AV_CALL_FRIEND_ALREADY_IN_CALL,
    TOX_ERR_AV_CALL_INVALID_BIT_RATE,
} Tox_Err_Av_Call;

const char *TOX_STATIC _Nonnull tox_err_av_call_to_string(Tox_Err_Av_Call value);

bool tox_av_call(Tox_Av *_Nonnull av, Tox_Av_Friend_Number friend_number, uint32_t audio_bit_rate, uint32_t video_bit_rate,
                 void *_Nullable user_data, Tox_Err_Av_Call *_Nullable error);

typedef void tox_av_call_cb(Tox_Av *_Nonnull av, Tox_Av_Friend_Number friend_number, bool audio_enabled, bool video_enabled,
                            void *_Nullable user_data);

void tox_av_callback_call(Tox_Av *_Nonnull av, tox_av_call_cb *_Nullable callback);

typedef enum Tox_Err_Av_Answer {
    TOX_ERR_AV_ANSWER_OK,
    TOX_ERR_AV_ANSWER_SYNC,
    TOX_ERR_AV_ANSWER_CODEC_INITIALIZATION,
    TOX_ERR_AV_ANSWER_FRIEND_NOT_FOUND,
    TOX_ERR_AV_ANSWER_FRIEND_NOT_CALLING,
    TOX_ERR_AV_ANSWER_INVALID_BIT_RATE,
} Tox_Err_Av_Answer;

const char *TOX_STATIC _Nonnull tox_err_av_answer_to_string(Tox_Err_Av_Answer value);

bool tox_av_answer(Tox_Av *_Nonnull av, Tox_Av_Friend_Number friend_number, uint32_t audio_bit_rate, uint32_t video_bit_rate,
                   void *_Nullable user_data, Tox_Err_Av_Answer *_Nullable error);

typedef enum Tox_Av_Friend_Call_State {
    TOX_AV_FRIEND_CALL_STATE_NONE = 0,
    TOX_AV_FRIEND_CALL_STATE_ERROR = 1,
    TOX_AV_FRIEND_CALL_STATE_FINISHED = 2,
    TOX_AV_FRIEND_CALL_STATE_SENDING_A = 4,
    TOX_AV_FRIEND_CALL_STATE_SENDING_V = 8,
    TOX_AV_FRIEND_CALL_STATE_ACCEPTING_A = 16,
    TOX_AV_FRIEND_CALL_STATE_ACCEPTING_V = 32,
} Tox_Av_Friend_Call_State;

typedef void tox_av_call_state_cb(Tox_Av *_Nonnull av, Tox_Av_Friend_Number friend_number, uint32_t state, void *_Nullable user_data);

void tox_av_callback_call_state(Tox_Av *_Nonnull av, tox_av_call_state_cb *_Nullable callback);

typedef enum Tox_Av_Call_Control {
    TOX_AV_CALL_CONTROL_RESUME,
    TOX_AV_CALL_CONTROL_PAUSE,
    TOX_AV_CALL_CONTROL_CANCEL,
    TOX_AV_CALL_CONTROL_MUTE_AUDIO,
    TOX_AV_CALL_CONTROL_UNMUTE_AUDIO,
    TOX_AV_CALL_CONTROL_HIDE_VIDEO,
    TOX_AV_CALL_CONTROL_SHOW_VIDEO,
} Tox_Av_Call_Control;

const char *TOX_STATIC _Nonnull tox_av_call_control_to_string(Tox_Av_Call_Control value);

typedef enum Tox_Err_Av_Call_Control {
    TOX_ERR_AV_CALL_CONTROL_OK,
    TOX_ERR_AV_CALL_CONTROL_SYNC,
    TOX_ERR_AV_CALL_CONTROL_FRIEND_NOT_FOUND,
    TOX_ERR_AV_CALL_CONTROL_FRIEND_NOT_IN_CALL,
    TOX_ERR_AV_CALL_CONTROL_INVALID_TRANSITION,
} Tox_Err_Av_Call_Control;

const char *TOX_STATIC _Nonnull tox_err_av_call_control_to_string(Tox_Err_Av_Call_Control value);

bool tox_av_call_control(Tox_Av *_Nonnull av, Tox_Av_Friend_Number friend_number, Tox_Av_Call_Control control,
                         void *_Nullable user_data, Tox_Err_Av_Call_Control *_Nullable error);

typedef enum Tox_Err_Av_Bit_Rate_Set {
    TOX_ERR_AV_BIT_RATE_SET_OK,
    TOX_ERR_AV_BIT_RATE_SET_SYNC,
    TOX_ERR_AV_BIT_RATE_SET_INVALID_BIT_RATE,
    TOX_ERR_AV_BIT_RATE_SET_FRIEND_NOT_FOUND,
    TOX_ERR_AV_BIT_RATE_SET_FRIEND_NOT_IN_CALL,
} Tox_Err_Av_Bit_Rate_Set;

const char *TOX_STATIC _Nonnull tox_err_av_bit_rate_set_to_string(Tox_Err_Av_Bit_Rate_Set value);

typedef enum Tox_Err_Av_Send_Frame {
    TOX_ERR_AV_SEND_FRAME_OK,
    TOX_ERR_AV_SEND_FRAME_NULL,
    TOX_ERR_AV_SEND_FRAME_FRIEND_NOT_FOUND,
    TOX_ERR_AV_SEND_FRAME_FRIEND_NOT_IN_CALL,
    TOX_ERR_AV_SEND_FRAME_SYNC,
    TOX_ERR_AV_SEND_FRAME_INVALID,
    TOX_ERR_AV_SEND_FRAME_PAYLOAD_TYPE_DISABLED,
    TOX_ERR_AV_SEND_FRAME_RTP_FAILED,
} Tox_Err_Av_Send_Frame;

const char *TOX_STATIC _Nonnull tox_err_av_send_frame_to_string(Tox_Err_Av_Send_Frame value);

bool tox_av_audio_send_frame(Tox_Av *_Nonnull av, Tox_Av_Friend_Number friend_number,
                             const int16_t *_Nullable TOX_COUNTED_BY_OR_NULL((size_t)sample_count * channels) pcm,
                             uint32_t sample_count, uint8_t channels, uint32_t sampling_rate,
                             void *_Nullable user_data, Tox_Err_Av_Send_Frame *_Nullable error);

bool tox_av_audio_set_bit_rate(Tox_Av *_Nonnull av, Tox_Av_Friend_Number friend_number, uint32_t bit_rate,
                               void *_Nullable user_data, Tox_Err_Av_Bit_Rate_Set *_Nullable error);

typedef void tox_av_audio_bit_rate_cb(Tox_Av *_Nonnull av, Tox_Av_Friend_Number friend_number, uint32_t audio_bit_rate,
                                      void *_Nullable user_data);

void tox_av_callback_audio_bit_rate(Tox_Av *_Nonnull av, tox_av_audio_bit_rate_cb *_Nullable callback);

bool tox_av_video_send_frame(
    Tox_Av *_Nonnull av, Tox_Av_Friend_Number friend_number, uint16_t width, uint16_t height,
    const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL((size_t)width * height) y,
    const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL((size_t)(width / 2U) * (height / 2U)) u,
    const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL((size_t)(width / 2U) * (height / 2U)) v,
    void *_Nullable user_data, Tox_Err_Av_Send_Frame *_Nullable error);

bool tox_av_video_set_bit_rate(Tox_Av *_Nonnull av, Tox_Av_Friend_Number friend_number, uint32_t bit_rate,
                               void *_Nullable user_data, Tox_Err_Av_Bit_Rate_Set *_Nullable error);

typedef void tox_av_video_bit_rate_cb(Tox_Av *_Nonnull av, Tox_Av_Friend_Number friend_number, uint32_t video_bit_rate,
                                      void *_Nullable user_data);

void tox_av_callback_video_bit_rate(Tox_Av *_Nonnull av, tox_av_video_bit_rate_cb *_Nullable callback);

typedef void tox_av_audio_receive_frame_cb(
    Tox_Av *_Nonnull av, Tox_Av_Friend_Number friend_number,
    const int16_t *_Nonnull TOX_COUNTED_BY((size_t)sample_count * channels) pcm, uint32_t sample_count,
    uint8_t channels, uint32_t sampling_rate, void *_Nullable user_data);

void tox_av_callback_audio_receive_frame(Tox_Av *_Nonnull av, tox_av_audio_receive_frame_cb *_Nullable callback);

typedef void tox_av_video_receive_frame_cb(
    Tox_Av *_Nonnull av, Tox_Av_Friend_Number friend_number,
    uint16_t width, uint16_t height,
    const uint8_t *_Nonnull y,
    const uint8_t *_Nonnull u,
    const uint8_t *_Nonnull v,
    int32_t ystride, int32_t ustride, int32_t vstride,
    void *_Nullable user_data);

void tox_av_callback_video_receive_frame(Tox_Av *_Nonnull av, tox_av_video_receive_frame_cb *_Nullable callback);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXAV_TOX_AV_H */

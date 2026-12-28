/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2022-2026 The TokTok team.
 */

#include "tox_dispatch.h"

#include <stdint.h>
#include <stdlib.h>

#include "attributes.h"
#include "ccompat.h"
#include "events/events_alloc.h" // IWYU pragma: keep
#include "tox_event_struct.h"
#include "tox_events.h"

struct Tox_Dispatch {
    tox_dispatch_conference_connected_cb *_Nullable conference_connected_callback;
    tox_dispatch_conference_invite_cb *_Nullable conference_invite_callback;
    tox_dispatch_conference_message_cb *_Nullable conference_message_callback;
    tox_dispatch_conference_peer_list_changed_cb *_Nullable conference_peer_list_changed_callback;
    tox_dispatch_conference_peer_name_cb *_Nullable conference_peer_name_callback;
    tox_dispatch_conference_title_cb *_Nullable conference_title_callback;
    tox_dispatch_file_chunk_request_cb *_Nullable file_chunk_request_callback;
    tox_dispatch_file_recv_cb *_Nullable file_recv_callback;
    tox_dispatch_file_recv_chunk_cb *_Nullable file_recv_chunk_callback;
    tox_dispatch_file_recv_control_cb *_Nullable file_recv_control_callback;
    tox_dispatch_friend_connection_status_cb *_Nullable friend_connection_status_callback;
    tox_dispatch_friend_lossless_packet_cb *_Nullable friend_lossless_packet_callback;
    tox_dispatch_friend_lossy_packet_cb *_Nullable friend_lossy_packet_callback;
    tox_dispatch_friend_message_cb *_Nullable friend_message_callback;
    tox_dispatch_friend_name_cb *_Nullable friend_name_callback;
    tox_dispatch_friend_read_receipt_cb *_Nullable friend_read_receipt_callback;
    tox_dispatch_friend_request_cb *_Nullable friend_request_callback;
    tox_dispatch_friend_status_cb *_Nullable friend_status_callback;
    tox_dispatch_friend_status_message_cb *_Nullable friend_status_message_callback;
    tox_dispatch_friend_typing_cb *_Nullable friend_typing_callback;
    tox_dispatch_self_connection_status_cb *_Nullable self_connection_status_callback;
    tox_dispatch_group_peer_name_cb *_Nullable group_peer_name_callback;
    tox_dispatch_group_peer_status_cb *_Nullable group_peer_status_callback;
    tox_dispatch_group_topic_cb *_Nullable group_topic_callback;
    tox_dispatch_group_privacy_state_cb *_Nullable group_privacy_state_callback;
    tox_dispatch_group_voice_state_cb *_Nullable group_voice_state_callback;
    tox_dispatch_group_topic_lock_cb *_Nullable group_topic_lock_callback;
    tox_dispatch_group_peer_limit_cb *_Nullable group_peer_limit_callback;
    tox_dispatch_group_password_cb *_Nullable group_password_callback;
    tox_dispatch_group_message_cb *_Nullable group_message_callback;
    tox_dispatch_group_private_message_cb *_Nullable group_private_message_callback;
    tox_dispatch_group_custom_packet_cb *_Nullable group_custom_packet_callback;
    tox_dispatch_group_custom_private_packet_cb *_Nullable group_custom_private_packet_callback;
    tox_dispatch_group_invite_cb *_Nullable group_invite_callback;
    tox_dispatch_group_peer_join_cb *_Nullable group_peer_join_callback;
    tox_dispatch_group_peer_exit_cb *_Nullable group_peer_exit_callback;
    tox_dispatch_group_self_join_cb *_Nullable group_self_join_callback;
    tox_dispatch_group_join_fail_cb *_Nullable group_join_fail_callback;
    tox_dispatch_group_moderation_cb *_Nullable group_moderation_callback;
    tox_dispatch_dht_nodes_response_cb *_Nullable dht_nodes_response_callback;
};

Tox_Dispatch *TOX_OWNED _Nullable tox_dispatch_new(Tox_Err_Dispatch_New *error)
{
    Tox_Dispatch *dispatch = (Tox_Dispatch *)calloc(1, sizeof(Tox_Dispatch));

    if (dispatch == nullptr) {
        if (error != nullptr) {
            *error = TOX_ERR_DISPATCH_NEW_MALLOC;
        }

        return nullptr;
    }

    if (error != nullptr) {
        *error = TOX_ERR_DISPATCH_NEW_OK;
    }

    return dispatch;
}

void tox_dispatch_free(Tox_Dispatch *TOX_OWNED _Nullable dispatch)
{
    free(dispatch);
}

void tox_dispatch_callback_conference_connected(
    Tox_Dispatch *dispatch, tox_dispatch_conference_connected_cb *callback)
{
    dispatch->conference_connected_callback = callback;
}
void tox_dispatch_callback_conference_invite(
    Tox_Dispatch *dispatch, tox_dispatch_conference_invite_cb *callback)
{
    dispatch->conference_invite_callback = callback;
}
void tox_dispatch_callback_conference_message(
    Tox_Dispatch *dispatch, tox_dispatch_conference_message_cb *callback)
{
    dispatch->conference_message_callback = callback;
}
void tox_dispatch_callback_conference_peer_list_changed(
    Tox_Dispatch *dispatch, tox_dispatch_conference_peer_list_changed_cb *callback)
{
    dispatch->conference_peer_list_changed_callback = callback;
}
void tox_dispatch_callback_conference_peer_name(
    Tox_Dispatch *dispatch, tox_dispatch_conference_peer_name_cb *callback)
{
    dispatch->conference_peer_name_callback = callback;
}
void tox_dispatch_callback_conference_title(
    Tox_Dispatch *dispatch, tox_dispatch_conference_title_cb *callback)
{
    dispatch->conference_title_callback = callback;
}
void tox_dispatch_callback_file_chunk_request(
    Tox_Dispatch *dispatch, tox_dispatch_file_chunk_request_cb *callback)
{
    dispatch->file_chunk_request_callback = callback;
}
void tox_dispatch_callback_file_recv(
    Tox_Dispatch *dispatch, tox_dispatch_file_recv_cb *callback)
{
    dispatch->file_recv_callback = callback;
}
void tox_dispatch_callback_file_recv_chunk(
    Tox_Dispatch *dispatch, tox_dispatch_file_recv_chunk_cb *callback)
{
    dispatch->file_recv_chunk_callback = callback;
}
void tox_dispatch_callback_file_recv_control(
    Tox_Dispatch *dispatch, tox_dispatch_file_recv_control_cb *callback)
{
    dispatch->file_recv_control_callback = callback;
}
void tox_dispatch_callback_friend_connection_status(
    Tox_Dispatch *dispatch, tox_dispatch_friend_connection_status_cb *callback)
{
    dispatch->friend_connection_status_callback = callback;
}
void tox_dispatch_callback_friend_lossless_packet(
    Tox_Dispatch *dispatch, tox_dispatch_friend_lossless_packet_cb *callback)
{
    dispatch->friend_lossless_packet_callback = callback;
}
void tox_dispatch_callback_friend_lossy_packet(
    Tox_Dispatch *dispatch, tox_dispatch_friend_lossy_packet_cb *callback)
{
    dispatch->friend_lossy_packet_callback = callback;
}
void tox_dispatch_callback_friend_message(
    Tox_Dispatch *dispatch, tox_dispatch_friend_message_cb *callback)
{
    dispatch->friend_message_callback = callback;
}
void tox_dispatch_callback_friend_name(
    Tox_Dispatch *dispatch, tox_dispatch_friend_name_cb *callback)
{
    dispatch->friend_name_callback = callback;
}
void tox_dispatch_callback_friend_read_receipt(
    Tox_Dispatch *dispatch, tox_dispatch_friend_read_receipt_cb *callback)
{
    dispatch->friend_read_receipt_callback = callback;
}
void tox_dispatch_callback_friend_request(
    Tox_Dispatch *dispatch, tox_dispatch_friend_request_cb *callback)
{
    dispatch->friend_request_callback = callback;
}
void tox_dispatch_callback_friend_status(
    Tox_Dispatch *dispatch, tox_dispatch_friend_status_cb *callback)
{
    dispatch->friend_status_callback = callback;
}
void tox_dispatch_callback_friend_status_message(
    Tox_Dispatch *dispatch, tox_dispatch_friend_status_message_cb *callback)
{
    dispatch->friend_status_message_callback = callback;
}
void tox_dispatch_callback_friend_typing(
    Tox_Dispatch *dispatch, tox_dispatch_friend_typing_cb *callback)
{
    dispatch->friend_typing_callback = callback;
}
void tox_dispatch_callback_self_connection_status(
    Tox_Dispatch *dispatch, tox_dispatch_self_connection_status_cb *callback)
{
    dispatch->self_connection_status_callback = callback;
}
void tox_dispatch_callback_group_peer_name(
    Tox_Dispatch *dispatch, tox_dispatch_group_peer_name_cb *callback)
{
    dispatch->group_peer_name_callback = callback;
}
void tox_dispatch_callback_group_peer_status(
    Tox_Dispatch *dispatch, tox_dispatch_group_peer_status_cb *callback)
{
    dispatch->group_peer_status_callback = callback;
}
void tox_dispatch_callback_group_topic(
    Tox_Dispatch *dispatch, tox_dispatch_group_topic_cb *callback)
{
    dispatch->group_topic_callback = callback;
}
void tox_dispatch_callback_group_privacy_state(
    Tox_Dispatch *dispatch, tox_dispatch_group_privacy_state_cb *callback)
{
    dispatch->group_privacy_state_callback = callback;
}
void tox_dispatch_callback_group_voice_state(
    Tox_Dispatch *dispatch, tox_dispatch_group_voice_state_cb *callback)
{
    dispatch->group_voice_state_callback = callback;
}
void tox_dispatch_callback_group_topic_lock(
    Tox_Dispatch *dispatch, tox_dispatch_group_topic_lock_cb *callback)
{
    dispatch->group_topic_lock_callback = callback;
}
void tox_dispatch_callback_group_peer_limit(
    Tox_Dispatch *dispatch, tox_dispatch_group_peer_limit_cb *callback)
{
    dispatch->group_peer_limit_callback = callback;
}
void tox_dispatch_callback_group_password(
    Tox_Dispatch *dispatch, tox_dispatch_group_password_cb *callback)
{
    dispatch->group_password_callback = callback;
}
void tox_dispatch_callback_group_message(
    Tox_Dispatch *dispatch, tox_dispatch_group_message_cb *callback)
{
    dispatch->group_message_callback = callback;
}
void tox_dispatch_callback_group_private_message(
    Tox_Dispatch *dispatch, tox_dispatch_group_private_message_cb *callback)
{
    dispatch->group_private_message_callback = callback;
}
void tox_dispatch_callback_group_custom_packet(
    Tox_Dispatch *dispatch, tox_dispatch_group_custom_packet_cb *callback)
{
    dispatch->group_custom_packet_callback = callback;
}
void tox_dispatch_callback_group_custom_private_packet(
    Tox_Dispatch *dispatch, tox_dispatch_group_custom_private_packet_cb *callback)
{
    dispatch->group_custom_private_packet_callback = callback;
}
void tox_dispatch_callback_group_invite(
    Tox_Dispatch *dispatch, tox_dispatch_group_invite_cb *callback)
{
    dispatch->group_invite_callback = callback;
}
void tox_dispatch_callback_group_peer_join(
    Tox_Dispatch *dispatch, tox_dispatch_group_peer_join_cb *callback)
{
    dispatch->group_peer_join_callback = callback;
}
void tox_dispatch_callback_group_peer_exit(
    Tox_Dispatch *dispatch, tox_dispatch_group_peer_exit_cb *callback)
{
    dispatch->group_peer_exit_callback = callback;
}
void tox_dispatch_callback_group_self_join(
    Tox_Dispatch *dispatch, tox_dispatch_group_self_join_cb *callback)
{
    dispatch->group_self_join_callback = callback;
}
void tox_dispatch_callback_group_join_fail(
    Tox_Dispatch *dispatch, tox_dispatch_group_join_fail_cb *callback)
{
    dispatch->group_join_fail_callback = callback;
}
void tox_dispatch_callback_group_moderation(
    Tox_Dispatch *dispatch, tox_dispatch_group_moderation_cb *callback)
{
    dispatch->group_moderation_callback = callback;
}
void tox_dispatch_callback_dht_nodes_response(
    Tox_Dispatch *dispatch, tox_dispatch_dht_nodes_response_cb *callback)
{
    dispatch->dht_nodes_response_callback = callback;
}

static void tox_dispatch_invoke_event(const Tox_Dispatch *_Nonnull dispatch, const Tox_Event *_Nonnull event, void *_Nullable user_data)
{
    switch (event->type) {
        case TOX_EVENT_TYPE_CONFERENCE_CONNECTED: {
            if (dispatch->conference_connected_callback != nullptr && event->data.conference_connected != nullptr) {
                    dispatch->conference_connected_callback(event->data.conference_connected, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_CONFERENCE_INVITE: {
            if (dispatch->conference_invite_callback != nullptr && event->data.conference_invite != nullptr) {
                    dispatch->conference_invite_callback(event->data.conference_invite, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_CONFERENCE_MESSAGE: {
            if (dispatch->conference_message_callback != nullptr && event->data.conference_message != nullptr) {
                    dispatch->conference_message_callback(event->data.conference_message, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_CONFERENCE_PEER_LIST_CHANGED: {
            if (dispatch->conference_peer_list_changed_callback != nullptr && event->data.conference_peer_list_changed != nullptr) {
                    dispatch->conference_peer_list_changed_callback(event->data.conference_peer_list_changed, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_CONFERENCE_PEER_NAME: {
            if (dispatch->conference_peer_name_callback != nullptr && event->data.conference_peer_name != nullptr) {
                    dispatch->conference_peer_name_callback(event->data.conference_peer_name, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_CONFERENCE_TITLE: {
            if (dispatch->conference_title_callback != nullptr && event->data.conference_title != nullptr) {
                    dispatch->conference_title_callback(event->data.conference_title, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_FILE_CHUNK_REQUEST: {
            if (dispatch->file_chunk_request_callback != nullptr && event->data.file_chunk_request != nullptr) {
                    dispatch->file_chunk_request_callback(event->data.file_chunk_request, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_FILE_RECV_CHUNK: {
            if (dispatch->file_recv_chunk_callback != nullptr && event->data.file_recv_chunk != nullptr) {
                    dispatch->file_recv_chunk_callback(event->data.file_recv_chunk, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_FILE_RECV_CONTROL: {
            if (dispatch->file_recv_control_callback != nullptr && event->data.file_recv_control != nullptr) {
                    dispatch->file_recv_control_callback(event->data.file_recv_control, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_FILE_RECV: {
            if (dispatch->file_recv_callback != nullptr && event->data.file_recv != nullptr) {
                    dispatch->file_recv_callback(event->data.file_recv, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_FRIEND_CONNECTION_STATUS: {
            if (dispatch->friend_connection_status_callback != nullptr && event->data.friend_connection_status != nullptr) {
                    dispatch->friend_connection_status_callback(event->data.friend_connection_status, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_FRIEND_LOSSLESS_PACKET: {
            if (dispatch->friend_lossless_packet_callback != nullptr && event->data.friend_lossless_packet != nullptr) {
                    dispatch->friend_lossless_packet_callback(event->data.friend_lossless_packet, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_FRIEND_LOSSY_PACKET: {
            if (dispatch->friend_lossy_packet_callback != nullptr && event->data.friend_lossy_packet != nullptr) {
                    dispatch->friend_lossy_packet_callback(event->data.friend_lossy_packet, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_FRIEND_MESSAGE: {
            if (dispatch->friend_message_callback != nullptr && event->data.friend_message != nullptr) {
                    dispatch->friend_message_callback(event->data.friend_message, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_FRIEND_NAME: {
            if (dispatch->friend_name_callback != nullptr && event->data.friend_name != nullptr) {
                    dispatch->friend_name_callback(event->data.friend_name, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_FRIEND_READ_RECEIPT: {
            if (dispatch->friend_read_receipt_callback != nullptr && event->data.friend_read_receipt != nullptr) {
                    dispatch->friend_read_receipt_callback(event->data.friend_read_receipt, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_FRIEND_REQUEST: {
            if (dispatch->friend_request_callback != nullptr && event->data.friend_request != nullptr) {
                    dispatch->friend_request_callback(event->data.friend_request, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_FRIEND_STATUS: {
            if (dispatch->friend_status_callback != nullptr && event->data.friend_status != nullptr) {
                    dispatch->friend_status_callback(event->data.friend_status, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_FRIEND_STATUS_MESSAGE: {
            if (dispatch->friend_status_message_callback != nullptr && event->data.friend_status_message != nullptr) {
                    dispatch->friend_status_message_callback(event->data.friend_status_message, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_FRIEND_TYPING: {
            if (dispatch->friend_typing_callback != nullptr && event->data.friend_typing != nullptr) {
                    dispatch->friend_typing_callback(event->data.friend_typing, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_SELF_CONNECTION_STATUS: {
            if (dispatch->self_connection_status_callback != nullptr && event->data.self_connection_status != nullptr) {
                    dispatch->self_connection_status_callback(event->data.self_connection_status, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_GROUP_PEER_NAME: {
            if (dispatch->group_peer_name_callback != nullptr && event->data.group_peer_name != nullptr) {
                    dispatch->group_peer_name_callback(event->data.group_peer_name, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_GROUP_PEER_STATUS: {
            if (dispatch->group_peer_status_callback != nullptr && event->data.group_peer_status != nullptr) {
                    dispatch->group_peer_status_callback(event->data.group_peer_status, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_GROUP_TOPIC: {
            if (dispatch->group_topic_callback != nullptr && event->data.group_topic != nullptr) {
                    dispatch->group_topic_callback(event->data.group_topic, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_GROUP_PRIVACY_STATE: {
            if (dispatch->group_privacy_state_callback != nullptr && event->data.group_privacy_state != nullptr) {
                    dispatch->group_privacy_state_callback(event->data.group_privacy_state, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_GROUP_VOICE_STATE: {
            if (dispatch->group_voice_state_callback != nullptr && event->data.group_voice_state != nullptr) {
                    dispatch->group_voice_state_callback(event->data.group_voice_state, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_GROUP_TOPIC_LOCK: {
            if (dispatch->group_topic_lock_callback != nullptr && event->data.group_topic_lock != nullptr) {
                    dispatch->group_topic_lock_callback(event->data.group_topic_lock, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_GROUP_PEER_LIMIT: {
            if (dispatch->group_peer_limit_callback != nullptr && event->data.group_peer_limit != nullptr) {
                    dispatch->group_peer_limit_callback(event->data.group_peer_limit, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_GROUP_PASSWORD: {
            if (dispatch->group_password_callback != nullptr && event->data.group_password != nullptr) {
                    dispatch->group_password_callback(event->data.group_password, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_GROUP_MESSAGE: {
            if (dispatch->group_message_callback != nullptr && event->data.group_message != nullptr) {
                    dispatch->group_message_callback(event->data.group_message, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_GROUP_PRIVATE_MESSAGE: {
            if (dispatch->group_private_message_callback != nullptr && event->data.group_private_message != nullptr) {
                    dispatch->group_private_message_callback(event->data.group_private_message, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_GROUP_CUSTOM_PACKET: {
            if (dispatch->group_custom_packet_callback != nullptr && event->data.group_custom_packet != nullptr) {
                    dispatch->group_custom_packet_callback(event->data.group_custom_packet, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_GROUP_CUSTOM_PRIVATE_PACKET: {
            if (dispatch->group_custom_private_packet_callback != nullptr && event->data.group_custom_private_packet != nullptr) {
                    dispatch->group_custom_private_packet_callback(event->data.group_custom_private_packet, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_GROUP_INVITE: {
            if (dispatch->group_invite_callback != nullptr && event->data.group_invite != nullptr) {
                    dispatch->group_invite_callback(event->data.group_invite, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_GROUP_PEER_JOIN: {
            if (dispatch->group_peer_join_callback != nullptr && event->data.group_peer_join != nullptr) {
                    dispatch->group_peer_join_callback(event->data.group_peer_join, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_GROUP_PEER_EXIT: {
            if (dispatch->group_peer_exit_callback != nullptr && event->data.group_peer_exit != nullptr) {
                    dispatch->group_peer_exit_callback(event->data.group_peer_exit, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_GROUP_SELF_JOIN: {
            if (dispatch->group_self_join_callback != nullptr && event->data.group_self_join != nullptr) {
                    dispatch->group_self_join_callback(event->data.group_self_join, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_GROUP_JOIN_FAIL: {
            if (dispatch->group_join_fail_callback != nullptr && event->data.group_join_fail != nullptr) {
                    dispatch->group_join_fail_callback(event->data.group_join_fail, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_GROUP_MODERATION: {
            if (dispatch->group_moderation_callback != nullptr && event->data.group_moderation != nullptr) {
                    dispatch->group_moderation_callback(event->data.group_moderation, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_DHT_NODES_RESPONSE: {
            if (dispatch->dht_nodes_response_callback != nullptr && event->data.dht_nodes_response != nullptr) {
                    dispatch->dht_nodes_response_callback(event->data.dht_nodes_response, user_data);
                }

            break;
        }

        case TOX_EVENT_TYPE_INVALID: {
            break;
        }
    }
}

void tox_dispatch_invoke(const Tox_Dispatch *dispatch, const Tox_Events *events,
                         void *user_data)
{
    if (events->events == nullptr) {
        return;
    }
    const uint32_t size = tox_events_get_size(events);
    for (uint32_t i = 0; i < size; ++i) {
        const Tox_Event *event = &events->events[i];
        tox_dispatch_invoke_event(dispatch, event, user_data);
    }
}

const char *tox_err_dispatch_new_to_string(Tox_Err_Dispatch_New value)
{
    switch (value) {
        case TOX_ERR_DISPATCH_NEW_OK:
            return "TOX_ERR_DISPATCH_NEW_OK";

        case TOX_ERR_DISPATCH_NEW_MALLOC:
            return "TOX_ERR_DISPATCH_NEW_MALLOC";
    }

    return "<invalid Tox_Err_Dispatch_New>";
}

//!TOKSTYLE-

/* The 0.2 API, until the clients have moved: see the start of tox.h. */
void tox_events_callback_conference_connected(Tox_Dispatch *_Nonnull dispatch, tox_events_conference_connected_cb *_Nullable callback)
{
    tox_dispatch_callback_conference_connected(dispatch, callback);
}

void tox_events_callback_conference_invite(Tox_Dispatch *_Nonnull dispatch, tox_events_conference_invite_cb *_Nullable callback)
{
    tox_dispatch_callback_conference_invite(dispatch, callback);
}

void tox_events_callback_conference_message(Tox_Dispatch *_Nonnull dispatch, tox_events_conference_message_cb *_Nullable callback)
{
    tox_dispatch_callback_conference_message(dispatch, callback);
}

void tox_events_callback_conference_peer_list_changed(Tox_Dispatch *_Nonnull dispatch, tox_events_conference_peer_list_changed_cb *_Nullable callback)
{
    tox_dispatch_callback_conference_peer_list_changed(dispatch, callback);
}

void tox_events_callback_conference_peer_name(Tox_Dispatch *_Nonnull dispatch, tox_events_conference_peer_name_cb *_Nullable callback)
{
    tox_dispatch_callback_conference_peer_name(dispatch, callback);
}

void tox_events_callback_conference_title(Tox_Dispatch *_Nonnull dispatch, tox_events_conference_title_cb *_Nullable callback)
{
    tox_dispatch_callback_conference_title(dispatch, callback);
}

void tox_events_callback_file_chunk_request(Tox_Dispatch *_Nonnull dispatch, tox_events_file_chunk_request_cb *_Nullable callback)
{
    tox_dispatch_callback_file_chunk_request(dispatch, callback);
}

void tox_events_callback_file_recv(Tox_Dispatch *_Nonnull dispatch, tox_events_file_recv_cb *_Nullable callback)
{
    tox_dispatch_callback_file_recv(dispatch, callback);
}

void tox_events_callback_file_recv_chunk(Tox_Dispatch *_Nonnull dispatch, tox_events_file_recv_chunk_cb *_Nullable callback)
{
    tox_dispatch_callback_file_recv_chunk(dispatch, callback);
}

void tox_events_callback_file_recv_control(Tox_Dispatch *_Nonnull dispatch, tox_events_file_recv_control_cb *_Nullable callback)
{
    tox_dispatch_callback_file_recv_control(dispatch, callback);
}

void tox_events_callback_friend_connection_status(Tox_Dispatch *_Nonnull dispatch, tox_events_friend_connection_status_cb *_Nullable callback)
{
    tox_dispatch_callback_friend_connection_status(dispatch, callback);
}

void tox_events_callback_friend_lossless_packet(Tox_Dispatch *_Nonnull dispatch, tox_events_friend_lossless_packet_cb *_Nullable callback)
{
    tox_dispatch_callback_friend_lossless_packet(dispatch, callback);
}

void tox_events_callback_friend_lossy_packet(Tox_Dispatch *_Nonnull dispatch, tox_events_friend_lossy_packet_cb *_Nullable callback)
{
    tox_dispatch_callback_friend_lossy_packet(dispatch, callback);
}

void tox_events_callback_friend_message(Tox_Dispatch *_Nonnull dispatch, tox_events_friend_message_cb *_Nullable callback)
{
    tox_dispatch_callback_friend_message(dispatch, callback);
}

void tox_events_callback_friend_name(Tox_Dispatch *_Nonnull dispatch, tox_events_friend_name_cb *_Nullable callback)
{
    tox_dispatch_callback_friend_name(dispatch, callback);
}

void tox_events_callback_friend_read_receipt(Tox_Dispatch *_Nonnull dispatch, tox_events_friend_read_receipt_cb *_Nullable callback)
{
    tox_dispatch_callback_friend_read_receipt(dispatch, callback);
}

void tox_events_callback_friend_request(Tox_Dispatch *_Nonnull dispatch, tox_events_friend_request_cb *_Nullable callback)
{
    tox_dispatch_callback_friend_request(dispatch, callback);
}

void tox_events_callback_friend_status(Tox_Dispatch *_Nonnull dispatch, tox_events_friend_status_cb *_Nullable callback)
{
    tox_dispatch_callback_friend_status(dispatch, callback);
}

void tox_events_callback_friend_status_message(Tox_Dispatch *_Nonnull dispatch, tox_events_friend_status_message_cb *_Nullable callback)
{
    tox_dispatch_callback_friend_status_message(dispatch, callback);
}

void tox_events_callback_friend_typing(Tox_Dispatch *_Nonnull dispatch, tox_events_friend_typing_cb *_Nullable callback)
{
    tox_dispatch_callback_friend_typing(dispatch, callback);
}

void tox_events_callback_self_connection_status(Tox_Dispatch *_Nonnull dispatch, tox_events_self_connection_status_cb *_Nullable callback)
{
    tox_dispatch_callback_self_connection_status(dispatch, callback);
}

void tox_events_callback_group_peer_name(Tox_Dispatch *_Nonnull dispatch, tox_events_group_peer_name_cb *_Nullable callback)
{
    tox_dispatch_callback_group_peer_name(dispatch, callback);
}

void tox_events_callback_group_peer_status(Tox_Dispatch *_Nonnull dispatch, tox_events_group_peer_status_cb *_Nullable callback)
{
    tox_dispatch_callback_group_peer_status(dispatch, callback);
}

void tox_events_callback_group_topic(Tox_Dispatch *_Nonnull dispatch, tox_events_group_topic_cb *_Nullable callback)
{
    tox_dispatch_callback_group_topic(dispatch, callback);
}

void tox_events_callback_group_privacy_state(Tox_Dispatch *_Nonnull dispatch, tox_events_group_privacy_state_cb *_Nullable callback)
{
    tox_dispatch_callback_group_privacy_state(dispatch, callback);
}

void tox_events_callback_group_voice_state(Tox_Dispatch *_Nonnull dispatch, tox_events_group_voice_state_cb *_Nullable callback)
{
    tox_dispatch_callback_group_voice_state(dispatch, callback);
}

void tox_events_callback_group_topic_lock(Tox_Dispatch *_Nonnull dispatch, tox_events_group_topic_lock_cb *_Nullable callback)
{
    tox_dispatch_callback_group_topic_lock(dispatch, callback);
}

void tox_events_callback_group_peer_limit(Tox_Dispatch *_Nonnull dispatch, tox_events_group_peer_limit_cb *_Nullable callback)
{
    tox_dispatch_callback_group_peer_limit(dispatch, callback);
}

void tox_events_callback_group_password(Tox_Dispatch *_Nonnull dispatch, tox_events_group_password_cb *_Nullable callback)
{
    tox_dispatch_callback_group_password(dispatch, callback);
}

void tox_events_callback_group_message(Tox_Dispatch *_Nonnull dispatch, tox_events_group_message_cb *_Nullable callback)
{
    tox_dispatch_callback_group_message(dispatch, callback);
}

void tox_events_callback_group_private_message(Tox_Dispatch *_Nonnull dispatch, tox_events_group_private_message_cb *_Nullable callback)
{
    tox_dispatch_callback_group_private_message(dispatch, callback);
}

void tox_events_callback_group_custom_packet(Tox_Dispatch *_Nonnull dispatch, tox_events_group_custom_packet_cb *_Nullable callback)
{
    tox_dispatch_callback_group_custom_packet(dispatch, callback);
}

void tox_events_callback_group_custom_private_packet(Tox_Dispatch *_Nonnull dispatch, tox_events_group_custom_private_packet_cb *_Nullable callback)
{
    tox_dispatch_callback_group_custom_private_packet(dispatch, callback);
}

void tox_events_callback_group_invite(Tox_Dispatch *_Nonnull dispatch, tox_events_group_invite_cb *_Nullable callback)
{
    tox_dispatch_callback_group_invite(dispatch, callback);
}

void tox_events_callback_group_peer_join(Tox_Dispatch *_Nonnull dispatch, tox_events_group_peer_join_cb *_Nullable callback)
{
    tox_dispatch_callback_group_peer_join(dispatch, callback);
}

void tox_events_callback_group_peer_exit(Tox_Dispatch *_Nonnull dispatch, tox_events_group_peer_exit_cb *_Nullable callback)
{
    tox_dispatch_callback_group_peer_exit(dispatch, callback);
}

void tox_events_callback_group_self_join(Tox_Dispatch *_Nonnull dispatch, tox_events_group_self_join_cb *_Nullable callback)
{
    tox_dispatch_callback_group_self_join(dispatch, callback);
}

void tox_events_callback_group_join_fail(Tox_Dispatch *_Nonnull dispatch, tox_events_group_join_fail_cb *_Nullable callback)
{
    tox_dispatch_callback_group_join_fail(dispatch, callback);
}

void tox_events_callback_group_moderation(Tox_Dispatch *_Nonnull dispatch, tox_events_group_moderation_cb *_Nullable callback)
{
    tox_dispatch_callback_group_moderation(dispatch, callback);
}

void tox_events_callback_dht_nodes_response(Tox_Dispatch *_Nonnull dispatch, tox_events_dht_nodes_response_cb *_Nullable callback)
{
    tox_dispatch_callback_dht_nodes_response(dispatch, callback);
}

//!TOKSTYLE+

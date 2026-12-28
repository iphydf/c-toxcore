/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2022-2026 The TokTok team.
 */

#include "tox_events.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include "attributes.h"
#include "bin_pack.h"
#include "bin_unpack.h"
#include "ccompat.h"
#include "events/events_alloc.h"
#include "logger.h"
#include "mem.h"
#include "tox.h"
#include "tox_event_struct.h"
#include "tox_private.h"
#include "tox_struct.h" // IWYU pragma: keep

/*****************************************************
 *
 * :: Set up event handlers.
 *
 *****************************************************/
void tox_events_init(Tox *tox)
{
    tox->self_connection_status_callback = nullptr;
    tox->friend_name_callback = nullptr;
    tox->friend_status_message_callback = nullptr;
    tox->friend_status_callback = nullptr;
    tox->friend_connection_status_callback = nullptr;
    tox->friend_typing_callback = nullptr;
    tox->friend_read_receipt_callback = nullptr;
    tox->friend_request_callback = nullptr;
    tox->friend_message_callback = nullptr;
    tox->file_recv_control_callback = nullptr;
    tox->file_chunk_request_callback = nullptr;
    tox->file_recv_callback = nullptr;
    tox->file_recv_chunk_callback = nullptr;
    tox->conference_invite_callback = nullptr;
    tox->conference_connected_callback = nullptr;
    tox->conference_message_callback = nullptr;
    tox->conference_title_callback = nullptr;
    tox->conference_peer_name_callback = nullptr;
    tox->conference_peer_list_changed_callback = nullptr;
    tox->dht_nodes_response_callback = nullptr;

    tox_callback_friend_lossy_packet(tox, nullptr);
    tox_callback_friend_lossless_packet(tox, nullptr);

    tox->group_peer_name_callback = nullptr;
    tox->group_peer_status_callback = nullptr;
    tox->group_topic_callback = nullptr;
    tox->group_privacy_state_callback = nullptr;
    tox->group_topic_lock_callback = nullptr;
    tox->group_voice_state_callback = nullptr;
    tox->group_peer_limit_callback = nullptr;
    tox->group_password_callback = nullptr;
    tox->group_message_callback = nullptr;
    tox->group_private_message_callback = nullptr;
    tox->group_custom_packet_callback = nullptr;
    tox->group_custom_private_packet_callback = nullptr;
    tox->group_invite_callback = nullptr;
    tox->group_peer_join_callback = nullptr;
    tox->group_peer_exit_callback = nullptr;
    tox->group_self_join_callback = nullptr;
    tox->group_join_fail_callback = nullptr;
    tox->group_moderation_callback = nullptr;
}

uint32_t tox_events_get_size(const Tox_Events *events)
{
    return events == nullptr ? 0 : events->events_count;
}

const Tox_Event *tox_events_get(const Tox_Events *events, uint32_t index)
{
    if (events == nullptr || events->events == nullptr || index >= events->events_count) {
        return nullptr;
    }

    return &events->events[index];
}

Tox_Events *TOX_OWNED _Nullable tox_events_iterate(Tox *tox, const Tox_Iterate_Options *options, Tox_Err_Events_Iterate *error)
{
    tox_lock(tox);
    Tox_Err_Events_Iterate err = TOX_ERR_EVENTS_ITERATE_OK;
    Tox_Events *events = tox_iterate_internal(tox, options, &err);

    if (error != nullptr) {
        *error = err;
    }

    if (err != TOX_ERR_EVENTS_ITERATE_OK && tox_iterate_options_get_fail_hard(options)) {
        tox_events_free(events);
        tox_unlock(tox);
        return nullptr;
    }

    tox_events_dispatch(tox, events, nullptr);
    tox_unlock(tox);
    return events;
}

static bool tox_events_pack_into(const Tox_Events *_Nullable events, Bin_Pack *_Nonnull bp)
{
    if (events == nullptr || events->events == nullptr) {
        return bin_pack_array(bp, 0);
    }
    if (!bin_pack_array(bp, events->events_count)) {
        return false;
    }
    for (uint32_t i = 0; i < events->events_count; ++i) {
        if (!tox_event_pack(&events->events[i], bp)) {
            return false;
        }
    }
    return true;
}

uint32_t tox_events_bytes_size(const Tox_Events *events)
{
    Bin_Pack bp = bin_pack_new_buf(nullptr, 0);
    if (!tox_events_pack_into(events, &bp)) {
        return UINT32_MAX;
    }
    return bin_pack_pos(&bp);
}

bool tox_events_get_bytes(const Tox_Events *events, uint8_t *TOX_COUNTED_BY(bytes_size) bytes, uint32_t bytes_size, Tox_Err_Events_Get_Bytes *error)
{
    Bin_Pack bp = bin_pack_new_buf(bytes, bytes_size);
    const bool packed = tox_events_pack_into(events, &bp);

    if (error != nullptr) {
        *error = packed ? TOX_ERR_EVENTS_GET_BYTES_OK : TOX_ERR_EVENTS_GET_BYTES_TOO_SMALL;
    }

    return packed;
}

static bool tox_events_unpack_into(Tox_Events *_Nonnull events, Bin_Unpack *_Nonnull bu, const Memory *_Nonnull mem)
{
    uint32_t size = 0;
    if (!bin_unpack_array(bu, &size)) {
        return false;
    }

    for (uint32_t i = 0; i < size; ++i) {
        Tox_Event event = {0};
        event.type = TOX_EVENT_TYPE_INVALID;
        if (!tox_event_unpack_into(&event, bu, mem)) {
            tox_event_destruct(&event, mem);
            return false;
        }

        if (!tox_events_add(events, &event)) {
            return false;
        }
    }

    return tox_events_get_size(events) == size;
}

Tox_Events *TOX_OWNED _Nullable tox_events_load(const Tox_System *sys, const uint8_t *TOX_COUNTED_BY(bytes_size) bytes, uint32_t bytes_size)
{
    if (sys->mem == nullptr) {
        return nullptr;
    }

    Tox_Events *events = (Tox_Events *)calloc(1, sizeof(Tox_Events));

    if (events == nullptr) {
        return nullptr;
    }

    Bin_Unpack bu = bin_unpack_new(bytes, bytes_size);
    if (!tox_events_unpack_into(events, &bu, sys->mem)) {
        tox_events_free(events);
        return nullptr;
    }

    return events;
}

void tox_events_dispatch(Tox *tox, Tox_Events *events, void *user_data)
{
    if (events == nullptr || events->events == nullptr) {
        return;
    }

    for (uint32_t i = 0; i < events->events_count; ++i) {
        const Tox_Event *event = &events->events[i];

        switch (event->type) {
            case TOX_EVENT_TYPE_SELF_CONNECTION_STATUS: {
                if (event->data.self_connection_status != nullptr) {
                    tox_events_handle_self_connection_status_dispatch(tox, event->data.self_connection_status, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_FRIEND_REQUEST: {
                if (event->data.friend_request != nullptr) {
                    tox_events_handle_friend_request_dispatch(tox, event->data.friend_request, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_FRIEND_CONNECTION_STATUS: {
                if (event->data.friend_connection_status != nullptr) {
                    tox_events_handle_friend_connection_status_dispatch(tox, event->data.friend_connection_status, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_FRIEND_LOSSY_PACKET: {
                if (event->data.friend_lossy_packet != nullptr) {
                    tox_events_handle_friend_lossy_packet_dispatch(tox, event->data.friend_lossy_packet, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_FRIEND_LOSSLESS_PACKET: {
                if (event->data.friend_lossless_packet != nullptr) {
                    tox_events_handle_friend_lossless_packet_dispatch(tox, event->data.friend_lossless_packet, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_FRIEND_NAME: {
                if (event->data.friend_name != nullptr) {
                    tox_events_handle_friend_name_dispatch(tox, event->data.friend_name, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_FRIEND_STATUS: {
                if (event->data.friend_status != nullptr) {
                    tox_events_handle_friend_status_dispatch(tox, event->data.friend_status, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_FRIEND_STATUS_MESSAGE: {
                if (event->data.friend_status_message != nullptr) {
                    tox_events_handle_friend_status_message_dispatch(tox, event->data.friend_status_message, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_FRIEND_MESSAGE: {
                if (event->data.friend_message != nullptr) {
                    tox_events_handle_friend_message_dispatch(tox, event->data.friend_message, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_FRIEND_READ_RECEIPT: {
                if (event->data.friend_read_receipt != nullptr) {
                    tox_events_handle_friend_read_receipt_dispatch(tox, event->data.friend_read_receipt, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_FRIEND_TYPING: {
                if (event->data.friend_typing != nullptr) {
                    tox_events_handle_friend_typing_dispatch(tox, event->data.friend_typing, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_FILE_CHUNK_REQUEST: {
                if (event->data.file_chunk_request != nullptr) {
                    tox_events_handle_file_chunk_request_dispatch(tox, event->data.file_chunk_request, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_FILE_RECV: {
                if (event->data.file_recv != nullptr) {
                    tox_events_handle_file_recv_dispatch(tox, event->data.file_recv, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_FILE_RECV_CHUNK: {
                if (event->data.file_recv_chunk != nullptr) {
                    tox_events_handle_file_recv_chunk_dispatch(tox, event->data.file_recv_chunk, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_FILE_RECV_CONTROL: {
                if (event->data.file_recv_control != nullptr) {
                    tox_events_handle_file_recv_control_dispatch(tox, event->data.file_recv_control, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_CONFERENCE_INVITE: {
                if (event->data.conference_invite != nullptr) {
                    tox_events_handle_conference_invite_dispatch(tox, event->data.conference_invite, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_CONFERENCE_CONNECTED: {
                if (event->data.conference_connected != nullptr) {
                    tox_events_handle_conference_connected_dispatch(tox, event->data.conference_connected, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_CONFERENCE_PEER_LIST_CHANGED: {
                if (event->data.conference_peer_list_changed != nullptr) {
                    tox_events_handle_conference_peer_list_changed_dispatch(tox, event->data.conference_peer_list_changed, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_CONFERENCE_PEER_NAME: {
                if (event->data.conference_peer_name != nullptr) {
                    tox_events_handle_conference_peer_name_dispatch(tox, event->data.conference_peer_name, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_CONFERENCE_TITLE: {
                if (event->data.conference_title != nullptr) {
                    tox_events_handle_conference_title_dispatch(tox, event->data.conference_title, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_CONFERENCE_MESSAGE: {
                if (event->data.conference_message != nullptr) {
                    tox_events_handle_conference_message_dispatch(tox, event->data.conference_message, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_GROUP_PEER_NAME: {
                if (event->data.group_peer_name != nullptr) {
                    tox_events_handle_group_peer_name_dispatch(tox, event->data.group_peer_name, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_GROUP_PEER_STATUS: {
                if (event->data.group_peer_status != nullptr) {
                    tox_events_handle_group_peer_status_dispatch(tox, event->data.group_peer_status, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_GROUP_TOPIC: {
                if (event->data.group_topic != nullptr) {
                    tox_events_handle_group_topic_dispatch(tox, event->data.group_topic, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_GROUP_PRIVACY_STATE: {
                if (event->data.group_privacy_state != nullptr) {
                    tox_events_handle_group_privacy_state_dispatch(tox, event->data.group_privacy_state, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_GROUP_VOICE_STATE: {
                if (event->data.group_voice_state != nullptr) {
                    tox_events_handle_group_voice_state_dispatch(tox, event->data.group_voice_state, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_GROUP_TOPIC_LOCK: {
                if (event->data.group_topic_lock != nullptr) {
                    tox_events_handle_group_topic_lock_dispatch(tox, event->data.group_topic_lock, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_GROUP_PEER_LIMIT: {
                if (event->data.group_peer_limit != nullptr) {
                    tox_events_handle_group_peer_limit_dispatch(tox, event->data.group_peer_limit, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_GROUP_PASSWORD: {
                if (event->data.group_password != nullptr) {
                    tox_events_handle_group_password_dispatch(tox, event->data.group_password, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_GROUP_MESSAGE: {
                if (event->data.group_message != nullptr) {
                    tox_events_handle_group_message_dispatch(tox, event->data.group_message, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_GROUP_PRIVATE_MESSAGE: {
                if (event->data.group_private_message != nullptr) {
                    tox_events_handle_group_private_message_dispatch(tox, event->data.group_private_message, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_GROUP_CUSTOM_PACKET: {
                if (event->data.group_custom_packet != nullptr) {
                    tox_events_handle_group_custom_packet_dispatch(tox, event->data.group_custom_packet, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_GROUP_CUSTOM_PRIVATE_PACKET: {
                if (event->data.group_custom_private_packet != nullptr) {
                    tox_events_handle_group_custom_private_packet_dispatch(tox, event->data.group_custom_private_packet, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_GROUP_INVITE: {
                if (event->data.group_invite != nullptr) {
                    tox_events_handle_group_invite_dispatch(tox, event->data.group_invite, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_GROUP_PEER_JOIN: {
                if (event->data.group_peer_join != nullptr) {
                    tox_events_handle_group_peer_join_dispatch(tox, event->data.group_peer_join, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_GROUP_PEER_EXIT: {
                if (event->data.group_peer_exit != nullptr) {
                    tox_events_handle_group_peer_exit_dispatch(tox, event->data.group_peer_exit, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_GROUP_SELF_JOIN: {
                if (event->data.group_self_join != nullptr) {
                    tox_events_handle_group_self_join_dispatch(tox, event->data.group_self_join, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_GROUP_JOIN_FAIL: {
                if (event->data.group_join_fail != nullptr) {
                    tox_events_handle_group_join_fail_dispatch(tox, event->data.group_join_fail, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_GROUP_MODERATION: {
                if (event->data.group_moderation != nullptr) {
                    tox_events_handle_group_moderation_dispatch(tox, event->data.group_moderation, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_DHT_NODES_RESPONSE: {
                if (event->data.dht_nodes_response != nullptr) {
                    tox_events_handle_dht_nodes_response_dispatch(tox, event->data.dht_nodes_response, user_data);
                }
                break;
            }

            case TOX_EVENT_TYPE_INVALID:
                break;
        }
    }
}

bool tox_events_equal(const Tox_System *sys, const Tox_Events *a, const Tox_Events *b)
{
    assert(sys != nullptr);

    if (sys->mem == nullptr) {
        return false;
    }

    const uint32_t a_size = tox_events_bytes_size(a);
    const uint32_t b_size = tox_events_bytes_size(b);

    if (a_size != b_size) {
        return false;
    }

    if (a_size == 0) {
        return true;
    }
    uint8_t *a_bytes = (uint8_t *)calloc(a_size, 1);
    uint8_t *b_bytes = (uint8_t *)calloc(b_size, 1);

    if (a_bytes == nullptr || b_bytes == nullptr) {
        mem_delete(sys->mem, b_bytes);
        mem_delete(sys->mem, a_bytes);
        return false;
    }

    const bool ret = tox_events_get_bytes(a, a_bytes, a_size, nullptr)
                     && tox_events_get_bytes(b, b_bytes, b_size, nullptr)
                     && memcmp(a_bytes, b_bytes, a_size) == 0;

    mem_delete(sys->mem, b_bytes);
    mem_delete(sys->mem, a_bytes);

    return ret;
}

const char *tox_err_events_iterate_to_string(Tox_Err_Events_Iterate value)
{
    switch (value) {
        case TOX_ERR_EVENTS_ITERATE_OK:
            return "TOX_ERR_EVENTS_ITERATE_OK";

        case TOX_ERR_EVENTS_ITERATE_MALLOC:
            return "TOX_ERR_EVENTS_ITERATE_MALLOC";
    }

    return "<invalid Tox_Err_Events_Iterate>";
}

const char *tox_err_events_get_bytes_to_string(Tox_Err_Events_Get_Bytes value)
{
    switch (value) {
        case TOX_ERR_EVENTS_GET_BYTES_OK:
            return "TOX_ERR_EVENTS_GET_BYTES_OK";

        case TOX_ERR_EVENTS_GET_BYTES_TOO_SMALL:
            return "TOX_ERR_EVENTS_GET_BYTES_TOO_SMALL";
    }

    return "<invalid Tox_Err_Events_Get_Bytes>";
}

//!TOKSTYLE-

#ifndef __SAFE_C__
/* The 0.2 API, until the clients have moved: see the start of tox.h. */
bool tox_events_get_bytes(const Tox_Events *events, uint8_t *bytes)
{
    Tox_Err_Events_Get_Bytes error;
    return tox_events_get_bytes(events, bytes, tox_events_bytes_size(events), &error);
}
#endif

//!TOKSTYLE+

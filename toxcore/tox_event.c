/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2022-2026 The TokTok team.
 */

#include "tox_event.h"

#include <assert.h>

#include "attributes.h"
#include "bin_pack.h"
#include "bin_unpack.h"
#include "ccompat.h"
#include "mem.h"
#include "os_memory.h"
#include "tox_event_struct.h"
#include "tox_events.h"

const char *tox_event_type_to_string(Tox_Event_Type value)
{
    switch (value) {
        case TOX_EVENT_TYPE_SELF_CONNECTION_STATUS:
            return "TOX_EVENT_TYPE_SELF_CONNECTION_STATUS";

        case TOX_EVENT_TYPE_FRIEND_REQUEST:
            return "TOX_EVENT_TYPE_FRIEND_REQUEST";

        case TOX_EVENT_TYPE_FRIEND_CONNECTION_STATUS:
            return "TOX_EVENT_TYPE_FRIEND_CONNECTION_STATUS";

        case TOX_EVENT_TYPE_FRIEND_LOSSY_PACKET:
            return "TOX_EVENT_TYPE_FRIEND_LOSSY_PACKET";

        case TOX_EVENT_TYPE_FRIEND_LOSSLESS_PACKET:
            return "TOX_EVENT_TYPE_FRIEND_LOSSLESS_PACKET";

        case TOX_EVENT_TYPE_FRIEND_NAME:
            return "TOX_EVENT_TYPE_FRIEND_NAME";

        case TOX_EVENT_TYPE_FRIEND_STATUS:
            return "TOX_EVENT_TYPE_FRIEND_STATUS";

        case TOX_EVENT_TYPE_FRIEND_STATUS_MESSAGE:
            return "TOX_EVENT_TYPE_FRIEND_STATUS_MESSAGE";

        case TOX_EVENT_TYPE_FRIEND_MESSAGE:
            return "TOX_EVENT_TYPE_FRIEND_MESSAGE";

        case TOX_EVENT_TYPE_FRIEND_READ_RECEIPT:
            return "TOX_EVENT_TYPE_FRIEND_READ_RECEIPT";

        case TOX_EVENT_TYPE_FRIEND_TYPING:
            return "TOX_EVENT_TYPE_FRIEND_TYPING";

        case TOX_EVENT_TYPE_FILE_CHUNK_REQUEST:
            return "TOX_EVENT_TYPE_FILE_CHUNK_REQUEST";

        case TOX_EVENT_TYPE_FILE_RECV:
            return "TOX_EVENT_TYPE_FILE_RECV";

        case TOX_EVENT_TYPE_FILE_RECV_CHUNK:
            return "TOX_EVENT_TYPE_FILE_RECV_CHUNK";

        case TOX_EVENT_TYPE_FILE_RECV_CONTROL:
            return "TOX_EVENT_TYPE_FILE_RECV_CONTROL";

        case TOX_EVENT_TYPE_CONFERENCE_INVITE:
            return "TOX_EVENT_TYPE_CONFERENCE_INVITE";

        case TOX_EVENT_TYPE_CONFERENCE_CONNECTED:
            return "TOX_EVENT_TYPE_CONFERENCE_CONNECTED";

        case TOX_EVENT_TYPE_CONFERENCE_PEER_LIST_CHANGED:
            return "TOX_EVENT_TYPE_CONFERENCE_PEER_LIST_CHANGED";

        case TOX_EVENT_TYPE_CONFERENCE_PEER_NAME:
            return "TOX_EVENT_TYPE_CONFERENCE_PEER_NAME";

        case TOX_EVENT_TYPE_CONFERENCE_TITLE:
            return "TOX_EVENT_TYPE_CONFERENCE_TITLE";

        case TOX_EVENT_TYPE_CONFERENCE_MESSAGE:
            return "TOX_EVENT_TYPE_CONFERENCE_MESSAGE";

        case TOX_EVENT_TYPE_GROUP_PEER_NAME:
            return "TOX_EVENT_TYPE_GROUP_PEER_NAME";

        case TOX_EVENT_TYPE_GROUP_PEER_STATUS:
            return "TOX_EVENT_TYPE_GROUP_PEER_STATUS";

        case TOX_EVENT_TYPE_GROUP_TOPIC:
            return "TOX_EVENT_TYPE_GROUP_TOPIC";

        case TOX_EVENT_TYPE_GROUP_PRIVACY_STATE:
            return "TOX_EVENT_TYPE_GROUP_PRIVACY_STATE";

        case TOX_EVENT_TYPE_GROUP_VOICE_STATE:
            return "TOX_EVENT_TYPE_GROUP_VOICE_STATE";

        case TOX_EVENT_TYPE_GROUP_TOPIC_LOCK:
            return "TOX_EVENT_TYPE_GROUP_TOPIC_LOCK";

        case TOX_EVENT_TYPE_GROUP_PEER_LIMIT:
            return "TOX_EVENT_TYPE_GROUP_PEER_LIMIT";

        case TOX_EVENT_TYPE_GROUP_PASSWORD:
            return "TOX_EVENT_TYPE_GROUP_PASSWORD";

        case TOX_EVENT_TYPE_GROUP_MESSAGE:
            return "TOX_EVENT_TYPE_GROUP_MESSAGE";

        case TOX_EVENT_TYPE_GROUP_PRIVATE_MESSAGE:
            return "TOX_EVENT_TYPE_GROUP_PRIVATE_MESSAGE";

        case TOX_EVENT_TYPE_GROUP_CUSTOM_PACKET:
            return "TOX_EVENT_TYPE_GROUP_CUSTOM_PACKET";

        case TOX_EVENT_TYPE_GROUP_CUSTOM_PRIVATE_PACKET:
            return "TOX_EVENT_TYPE_GROUP_CUSTOM_PRIVATE_PACKET";

        case TOX_EVENT_TYPE_GROUP_INVITE:
            return "TOX_EVENT_TYPE_GROUP_INVITE";

        case TOX_EVENT_TYPE_GROUP_PEER_JOIN:
            return "TOX_EVENT_TYPE_GROUP_PEER_JOIN";

        case TOX_EVENT_TYPE_GROUP_PEER_EXIT:
            return "TOX_EVENT_TYPE_GROUP_PEER_EXIT";

        case TOX_EVENT_TYPE_GROUP_SELF_JOIN:
            return "TOX_EVENT_TYPE_GROUP_SELF_JOIN";

        case TOX_EVENT_TYPE_GROUP_JOIN_FAIL:
            return "TOX_EVENT_TYPE_GROUP_JOIN_FAIL";

        case TOX_EVENT_TYPE_GROUP_MODERATION:
            return "TOX_EVENT_TYPE_GROUP_MODERATION";

        case TOX_EVENT_TYPE_DHT_NODES_RESPONSE:
            return "TOX_EVENT_TYPE_DHT_NODES_RESPONSE";

        case TOX_EVENT_TYPE_INVALID:
            return "TOX_EVENT_TYPE_INVALID";
    }

    return "<invalid Tox_Event_Type>";
}

Tox_Event_Type tox_event_get_type(const Tox_Event *event)
{
    assert(event != nullptr);
    return event->type;
}

void tox_event_destruct(Tox_Event *TOX_EMPTIES event, const Memory *mem)
{
    tox_event_self_connection_status_free(TOX_TAKE(event->data.self_connection_status), mem);
    tox_event_friend_request_free(TOX_TAKE(event->data.friend_request), mem);
    tox_event_friend_connection_status_free(TOX_TAKE(event->data.friend_connection_status), mem);
    tox_event_friend_lossy_packet_free(TOX_TAKE(event->data.friend_lossy_packet), mem);
    tox_event_friend_lossless_packet_free(TOX_TAKE(event->data.friend_lossless_packet), mem);
    tox_event_friend_name_free(TOX_TAKE(event->data.friend_name), mem);
    tox_event_friend_status_free(TOX_TAKE(event->data.friend_status), mem);
    tox_event_friend_status_message_free(TOX_TAKE(event->data.friend_status_message), mem);
    tox_event_friend_message_free(TOX_TAKE(event->data.friend_message), mem);
    tox_event_friend_read_receipt_free(TOX_TAKE(event->data.friend_read_receipt), mem);
    tox_event_friend_typing_free(TOX_TAKE(event->data.friend_typing), mem);
    tox_event_file_chunk_request_free(TOX_TAKE(event->data.file_chunk_request), mem);
    tox_event_file_recv_free(TOX_TAKE(event->data.file_recv), mem);
    tox_event_file_recv_chunk_free(TOX_TAKE(event->data.file_recv_chunk), mem);
    tox_event_file_recv_control_free(TOX_TAKE(event->data.file_recv_control), mem);
    tox_event_conference_invite_free(TOX_TAKE(event->data.conference_invite), mem);
    tox_event_conference_connected_free(TOX_TAKE(event->data.conference_connected), mem);
    tox_event_conference_peer_list_changed_free(TOX_TAKE(event->data.conference_peer_list_changed), mem);
    tox_event_conference_peer_name_free(TOX_TAKE(event->data.conference_peer_name), mem);
    tox_event_conference_title_free(TOX_TAKE(event->data.conference_title), mem);
    tox_event_conference_message_free(TOX_TAKE(event->data.conference_message), mem);
    tox_event_group_peer_name_free(TOX_TAKE(event->data.group_peer_name), mem);
    tox_event_group_peer_status_free(TOX_TAKE(event->data.group_peer_status), mem);
    tox_event_group_topic_free(TOX_TAKE(event->data.group_topic), mem);
    tox_event_group_privacy_state_free(TOX_TAKE(event->data.group_privacy_state), mem);
    tox_event_group_voice_state_free(TOX_TAKE(event->data.group_voice_state), mem);
    tox_event_group_topic_lock_free(TOX_TAKE(event->data.group_topic_lock), mem);
    tox_event_group_peer_limit_free(TOX_TAKE(event->data.group_peer_limit), mem);
    tox_event_group_password_free(TOX_TAKE(event->data.group_password), mem);
    tox_event_group_message_free(TOX_TAKE(event->data.group_message), mem);
    tox_event_group_private_message_free(TOX_TAKE(event->data.group_private_message), mem);
    tox_event_group_custom_packet_free(TOX_TAKE(event->data.group_custom_packet), mem);
    tox_event_group_custom_private_packet_free(TOX_TAKE(event->data.group_custom_private_packet), mem);
    tox_event_group_invite_free(TOX_TAKE(event->data.group_invite), mem);
    tox_event_group_peer_join_free(TOX_TAKE(event->data.group_peer_join), mem);
    tox_event_group_peer_exit_free(TOX_TAKE(event->data.group_peer_exit), mem);
    tox_event_group_self_join_free(TOX_TAKE(event->data.group_self_join), mem);
    tox_event_group_join_fail_free(TOX_TAKE(event->data.group_join_fail), mem);
    tox_event_group_moderation_free(TOX_TAKE(event->data.group_moderation), mem);
    tox_event_dht_nodes_response_free(TOX_TAKE(event->data.dht_nodes_response), mem);
    event->type = TOX_EVENT_TYPE_INVALID;
}

void tox_event_move(Tox_Event *dst, Tox_Event *TOX_EMPTIES src)
{
    const Memory *mem = os_memory();
    dst->type = src->type;
    src->type = TOX_EVENT_TYPE_INVALID;
    tox_event_self_connection_status_free(TOX_TAKE(dst->data.self_connection_status), mem);
    dst->data.self_connection_status = TOX_TAKE(src->data.self_connection_status);
    tox_event_friend_request_free(TOX_TAKE(dst->data.friend_request), mem);
    dst->data.friend_request = TOX_TAKE(src->data.friend_request);
    tox_event_friend_connection_status_free(TOX_TAKE(dst->data.friend_connection_status), mem);
    dst->data.friend_connection_status = TOX_TAKE(src->data.friend_connection_status);
    tox_event_friend_lossy_packet_free(TOX_TAKE(dst->data.friend_lossy_packet), mem);
    dst->data.friend_lossy_packet = TOX_TAKE(src->data.friend_lossy_packet);
    tox_event_friend_lossless_packet_free(TOX_TAKE(dst->data.friend_lossless_packet), mem);
    dst->data.friend_lossless_packet = TOX_TAKE(src->data.friend_lossless_packet);
    tox_event_friend_name_free(TOX_TAKE(dst->data.friend_name), mem);
    dst->data.friend_name = TOX_TAKE(src->data.friend_name);
    tox_event_friend_status_free(TOX_TAKE(dst->data.friend_status), mem);
    dst->data.friend_status = TOX_TAKE(src->data.friend_status);
    tox_event_friend_status_message_free(TOX_TAKE(dst->data.friend_status_message), mem);
    dst->data.friend_status_message = TOX_TAKE(src->data.friend_status_message);
    tox_event_friend_message_free(TOX_TAKE(dst->data.friend_message), mem);
    dst->data.friend_message = TOX_TAKE(src->data.friend_message);
    tox_event_friend_read_receipt_free(TOX_TAKE(dst->data.friend_read_receipt), mem);
    dst->data.friend_read_receipt = TOX_TAKE(src->data.friend_read_receipt);
    tox_event_friend_typing_free(TOX_TAKE(dst->data.friend_typing), mem);
    dst->data.friend_typing = TOX_TAKE(src->data.friend_typing);
    tox_event_file_chunk_request_free(TOX_TAKE(dst->data.file_chunk_request), mem);
    dst->data.file_chunk_request = TOX_TAKE(src->data.file_chunk_request);
    tox_event_file_recv_free(TOX_TAKE(dst->data.file_recv), mem);
    dst->data.file_recv = TOX_TAKE(src->data.file_recv);
    tox_event_file_recv_chunk_free(TOX_TAKE(dst->data.file_recv_chunk), mem);
    dst->data.file_recv_chunk = TOX_TAKE(src->data.file_recv_chunk);
    tox_event_file_recv_control_free(TOX_TAKE(dst->data.file_recv_control), mem);
    dst->data.file_recv_control = TOX_TAKE(src->data.file_recv_control);
    tox_event_conference_invite_free(TOX_TAKE(dst->data.conference_invite), mem);
    dst->data.conference_invite = TOX_TAKE(src->data.conference_invite);
    tox_event_conference_connected_free(TOX_TAKE(dst->data.conference_connected), mem);
    dst->data.conference_connected = TOX_TAKE(src->data.conference_connected);
    tox_event_conference_peer_list_changed_free(TOX_TAKE(dst->data.conference_peer_list_changed), mem);
    dst->data.conference_peer_list_changed = TOX_TAKE(src->data.conference_peer_list_changed);
    tox_event_conference_peer_name_free(TOX_TAKE(dst->data.conference_peer_name), mem);
    dst->data.conference_peer_name = TOX_TAKE(src->data.conference_peer_name);
    tox_event_conference_title_free(TOX_TAKE(dst->data.conference_title), mem);
    dst->data.conference_title = TOX_TAKE(src->data.conference_title);
    tox_event_conference_message_free(TOX_TAKE(dst->data.conference_message), mem);
    dst->data.conference_message = TOX_TAKE(src->data.conference_message);
    tox_event_group_peer_name_free(TOX_TAKE(dst->data.group_peer_name), mem);
    dst->data.group_peer_name = TOX_TAKE(src->data.group_peer_name);
    tox_event_group_peer_status_free(TOX_TAKE(dst->data.group_peer_status), mem);
    dst->data.group_peer_status = TOX_TAKE(src->data.group_peer_status);
    tox_event_group_topic_free(TOX_TAKE(dst->data.group_topic), mem);
    dst->data.group_topic = TOX_TAKE(src->data.group_topic);
    tox_event_group_privacy_state_free(TOX_TAKE(dst->data.group_privacy_state), mem);
    dst->data.group_privacy_state = TOX_TAKE(src->data.group_privacy_state);
    tox_event_group_voice_state_free(TOX_TAKE(dst->data.group_voice_state), mem);
    dst->data.group_voice_state = TOX_TAKE(src->data.group_voice_state);
    tox_event_group_topic_lock_free(TOX_TAKE(dst->data.group_topic_lock), mem);
    dst->data.group_topic_lock = TOX_TAKE(src->data.group_topic_lock);
    tox_event_group_peer_limit_free(TOX_TAKE(dst->data.group_peer_limit), mem);
    dst->data.group_peer_limit = TOX_TAKE(src->data.group_peer_limit);
    tox_event_group_password_free(TOX_TAKE(dst->data.group_password), mem);
    dst->data.group_password = TOX_TAKE(src->data.group_password);
    tox_event_group_message_free(TOX_TAKE(dst->data.group_message), mem);
    dst->data.group_message = TOX_TAKE(src->data.group_message);
    tox_event_group_private_message_free(TOX_TAKE(dst->data.group_private_message), mem);
    dst->data.group_private_message = TOX_TAKE(src->data.group_private_message);
    tox_event_group_custom_packet_free(TOX_TAKE(dst->data.group_custom_packet), mem);
    dst->data.group_custom_packet = TOX_TAKE(src->data.group_custom_packet);
    tox_event_group_custom_private_packet_free(TOX_TAKE(dst->data.group_custom_private_packet), mem);
    dst->data.group_custom_private_packet = TOX_TAKE(src->data.group_custom_private_packet);
    tox_event_group_invite_free(TOX_TAKE(dst->data.group_invite), mem);
    dst->data.group_invite = TOX_TAKE(src->data.group_invite);
    tox_event_group_peer_join_free(TOX_TAKE(dst->data.group_peer_join), mem);
    dst->data.group_peer_join = TOX_TAKE(src->data.group_peer_join);
    tox_event_group_peer_exit_free(TOX_TAKE(dst->data.group_peer_exit), mem);
    dst->data.group_peer_exit = TOX_TAKE(src->data.group_peer_exit);
    tox_event_group_self_join_free(TOX_TAKE(dst->data.group_self_join), mem);
    dst->data.group_self_join = TOX_TAKE(src->data.group_self_join);
    tox_event_group_join_fail_free(TOX_TAKE(dst->data.group_join_fail), mem);
    dst->data.group_join_fail = TOX_TAKE(src->data.group_join_fail);
    tox_event_group_moderation_free(TOX_TAKE(dst->data.group_moderation), mem);
    dst->data.group_moderation = TOX_TAKE(src->data.group_moderation);
    tox_event_dht_nodes_response_free(TOX_TAKE(dst->data.dht_nodes_response), mem);
    dst->data.dht_nodes_response = TOX_TAKE(src->data.dht_nodes_response);
}

static bool tox_event_type_pack(Tox_Event_Type type, Bin_Pack *_Nonnull bp)
{
    return bin_pack_u32(bp, (uint32_t)type);
}

static bool tox_event_data_pack(const Tox_Event *_Nonnull event, Bin_Pack *_Nonnull bp)
{
    switch (event->type) {
        case TOX_EVENT_TYPE_CONFERENCE_CONNECTED:
            return event->data.conference_connected != nullptr && tox_event_conference_connected_pack(event->data.conference_connected, bp);

        case TOX_EVENT_TYPE_CONFERENCE_INVITE:
            return event->data.conference_invite != nullptr && tox_event_conference_invite_pack(event->data.conference_invite, bp);

        case TOX_EVENT_TYPE_CONFERENCE_MESSAGE:
            return event->data.conference_message != nullptr && tox_event_conference_message_pack(event->data.conference_message, bp);

        case TOX_EVENT_TYPE_CONFERENCE_PEER_LIST_CHANGED:
            return event->data.conference_peer_list_changed != nullptr && tox_event_conference_peer_list_changed_pack(event->data.conference_peer_list_changed, bp);

        case TOX_EVENT_TYPE_CONFERENCE_PEER_NAME:
            return event->data.conference_peer_name != nullptr && tox_event_conference_peer_name_pack(event->data.conference_peer_name, bp);

        case TOX_EVENT_TYPE_CONFERENCE_TITLE:
            return event->data.conference_title != nullptr && tox_event_conference_title_pack(event->data.conference_title, bp);

        case TOX_EVENT_TYPE_FILE_CHUNK_REQUEST:
            return event->data.file_chunk_request != nullptr && tox_event_file_chunk_request_pack(event->data.file_chunk_request, bp);

        case TOX_EVENT_TYPE_FILE_RECV_CHUNK:
            return event->data.file_recv_chunk != nullptr && tox_event_file_recv_chunk_pack(event->data.file_recv_chunk, bp);

        case TOX_EVENT_TYPE_FILE_RECV_CONTROL:
            return event->data.file_recv_control != nullptr && tox_event_file_recv_control_pack(event->data.file_recv_control, bp);

        case TOX_EVENT_TYPE_FILE_RECV:
            return event->data.file_recv != nullptr && tox_event_file_recv_pack(event->data.file_recv, bp);

        case TOX_EVENT_TYPE_FRIEND_CONNECTION_STATUS:
            return event->data.friend_connection_status != nullptr && tox_event_friend_connection_status_pack(event->data.friend_connection_status, bp);

        case TOX_EVENT_TYPE_FRIEND_LOSSLESS_PACKET:
            return event->data.friend_lossless_packet != nullptr && tox_event_friend_lossless_packet_pack(event->data.friend_lossless_packet, bp);

        case TOX_EVENT_TYPE_FRIEND_LOSSY_PACKET:
            return event->data.friend_lossy_packet != nullptr && tox_event_friend_lossy_packet_pack(event->data.friend_lossy_packet, bp);

        case TOX_EVENT_TYPE_FRIEND_MESSAGE:
            return event->data.friend_message != nullptr && tox_event_friend_message_pack(event->data.friend_message, bp);

        case TOX_EVENT_TYPE_FRIEND_NAME:
            return event->data.friend_name != nullptr && tox_event_friend_name_pack(event->data.friend_name, bp);

        case TOX_EVENT_TYPE_FRIEND_READ_RECEIPT:
            return event->data.friend_read_receipt != nullptr && tox_event_friend_read_receipt_pack(event->data.friend_read_receipt, bp);

        case TOX_EVENT_TYPE_FRIEND_REQUEST:
            return event->data.friend_request != nullptr && tox_event_friend_request_pack(event->data.friend_request, bp);

        case TOX_EVENT_TYPE_FRIEND_STATUS:
            return event->data.friend_status != nullptr && tox_event_friend_status_pack(event->data.friend_status, bp);

        case TOX_EVENT_TYPE_FRIEND_STATUS_MESSAGE:
            return event->data.friend_status_message != nullptr && tox_event_friend_status_message_pack(event->data.friend_status_message, bp);

        case TOX_EVENT_TYPE_FRIEND_TYPING:
            return event->data.friend_typing != nullptr && tox_event_friend_typing_pack(event->data.friend_typing, bp);

        case TOX_EVENT_TYPE_SELF_CONNECTION_STATUS:
            return event->data.self_connection_status != nullptr && tox_event_self_connection_status_pack(event->data.self_connection_status, bp);

        case TOX_EVENT_TYPE_GROUP_PEER_NAME:
            return event->data.group_peer_name != nullptr && tox_event_group_peer_name_pack(event->data.group_peer_name, bp);

        case TOX_EVENT_TYPE_GROUP_PEER_STATUS:
            return event->data.group_peer_status != nullptr && tox_event_group_peer_status_pack(event->data.group_peer_status, bp);

        case TOX_EVENT_TYPE_GROUP_TOPIC:
            return event->data.group_topic != nullptr && tox_event_group_topic_pack(event->data.group_topic, bp);

        case TOX_EVENT_TYPE_GROUP_PRIVACY_STATE:
            return event->data.group_privacy_state != nullptr && tox_event_group_privacy_state_pack(event->data.group_privacy_state, bp);

        case TOX_EVENT_TYPE_GROUP_VOICE_STATE:
            return event->data.group_voice_state != nullptr && tox_event_group_voice_state_pack(event->data.group_voice_state, bp);

        case TOX_EVENT_TYPE_GROUP_TOPIC_LOCK:
            return event->data.group_topic_lock != nullptr && tox_event_group_topic_lock_pack(event->data.group_topic_lock, bp);

        case TOX_EVENT_TYPE_GROUP_PEER_LIMIT:
            return event->data.group_peer_limit != nullptr && tox_event_group_peer_limit_pack(event->data.group_peer_limit, bp);

        case TOX_EVENT_TYPE_GROUP_PASSWORD:
            return event->data.group_password != nullptr && tox_event_group_password_pack(event->data.group_password, bp);

        case TOX_EVENT_TYPE_GROUP_MESSAGE:
            return event->data.group_message != nullptr && tox_event_group_message_pack(event->data.group_message, bp);

        case TOX_EVENT_TYPE_GROUP_PRIVATE_MESSAGE:
            return event->data.group_private_message != nullptr && tox_event_group_private_message_pack(event->data.group_private_message, bp);

        case TOX_EVENT_TYPE_GROUP_CUSTOM_PACKET:
            return event->data.group_custom_packet != nullptr && tox_event_group_custom_packet_pack(event->data.group_custom_packet, bp);

        case TOX_EVENT_TYPE_GROUP_CUSTOM_PRIVATE_PACKET:
            return event->data.group_custom_private_packet != nullptr && tox_event_group_custom_private_packet_pack(event->data.group_custom_private_packet, bp);

        case TOX_EVENT_TYPE_GROUP_INVITE:
            return event->data.group_invite != nullptr && tox_event_group_invite_pack(event->data.group_invite, bp);

        case TOX_EVENT_TYPE_GROUP_PEER_JOIN:
            return event->data.group_peer_join != nullptr && tox_event_group_peer_join_pack(event->data.group_peer_join, bp);

        case TOX_EVENT_TYPE_GROUP_PEER_EXIT:
            return event->data.group_peer_exit != nullptr && tox_event_group_peer_exit_pack(event->data.group_peer_exit, bp);

        case TOX_EVENT_TYPE_GROUP_SELF_JOIN:
            return event->data.group_self_join != nullptr && tox_event_group_self_join_pack(event->data.group_self_join, bp);

        case TOX_EVENT_TYPE_GROUP_JOIN_FAIL:
            return event->data.group_join_fail != nullptr && tox_event_group_join_fail_pack(event->data.group_join_fail, bp);

        case TOX_EVENT_TYPE_GROUP_MODERATION:
            return event->data.group_moderation != nullptr && tox_event_group_moderation_pack(event->data.group_moderation, bp);

        case TOX_EVENT_TYPE_DHT_NODES_RESPONSE:
            return event->data.dht_nodes_response != nullptr && tox_event_dht_nodes_response_pack(event->data.dht_nodes_response, bp);

        case TOX_EVENT_TYPE_INVALID:
            return false;
    }

    return false;
}

bool tox_event_pack(const Tox_Event *event, Bin_Pack *bp)
{
    return bin_pack_array(bp, 2)
           && tox_event_type_pack(event->type, bp)
           && tox_event_data_pack(event, bp);
}

static bool tox_event_type_from_int(uint32_t value, Tox_Event_Type *_Nonnull out_enum)
{
    switch (value) {
        case TOX_EVENT_TYPE_SELF_CONNECTION_STATUS: {
            *out_enum = TOX_EVENT_TYPE_SELF_CONNECTION_STATUS;
            return true;
        }

        case TOX_EVENT_TYPE_FRIEND_REQUEST: {
            *out_enum = TOX_EVENT_TYPE_FRIEND_REQUEST;
            return true;
        }

        case TOX_EVENT_TYPE_FRIEND_CONNECTION_STATUS: {
            *out_enum = TOX_EVENT_TYPE_FRIEND_CONNECTION_STATUS;
            return true;
        }

        case TOX_EVENT_TYPE_FRIEND_LOSSY_PACKET: {
            *out_enum = TOX_EVENT_TYPE_FRIEND_LOSSY_PACKET;
            return true;
        }

        case TOX_EVENT_TYPE_FRIEND_LOSSLESS_PACKET: {
            *out_enum = TOX_EVENT_TYPE_FRIEND_LOSSLESS_PACKET;
            return true;
        }

        case TOX_EVENT_TYPE_FRIEND_NAME: {
            *out_enum = TOX_EVENT_TYPE_FRIEND_NAME;
            return true;
        }

        case TOX_EVENT_TYPE_FRIEND_STATUS: {
            *out_enum = TOX_EVENT_TYPE_FRIEND_STATUS;
            return true;
        }

        case TOX_EVENT_TYPE_FRIEND_STATUS_MESSAGE: {
            *out_enum = TOX_EVENT_TYPE_FRIEND_STATUS_MESSAGE;
            return true;
        }

        case TOX_EVENT_TYPE_FRIEND_MESSAGE: {
            *out_enum = TOX_EVENT_TYPE_FRIEND_MESSAGE;
            return true;
        }

        case TOX_EVENT_TYPE_FRIEND_READ_RECEIPT: {
            *out_enum = TOX_EVENT_TYPE_FRIEND_READ_RECEIPT;
            return true;
        }

        case TOX_EVENT_TYPE_FRIEND_TYPING: {
            *out_enum = TOX_EVENT_TYPE_FRIEND_TYPING;
            return true;
        }

        case TOX_EVENT_TYPE_FILE_CHUNK_REQUEST: {
            *out_enum = TOX_EVENT_TYPE_FILE_CHUNK_REQUEST;
            return true;
        }

        case TOX_EVENT_TYPE_FILE_RECV: {
            *out_enum = TOX_EVENT_TYPE_FILE_RECV;
            return true;
        }

        case TOX_EVENT_TYPE_FILE_RECV_CHUNK: {
            *out_enum = TOX_EVENT_TYPE_FILE_RECV_CHUNK;
            return true;
        }

        case TOX_EVENT_TYPE_FILE_RECV_CONTROL: {
            *out_enum = TOX_EVENT_TYPE_FILE_RECV_CONTROL;
            return true;
        }

        case TOX_EVENT_TYPE_CONFERENCE_INVITE: {
            *out_enum = TOX_EVENT_TYPE_CONFERENCE_INVITE;
            return true;
        }

        case TOX_EVENT_TYPE_CONFERENCE_CONNECTED: {
            *out_enum = TOX_EVENT_TYPE_CONFERENCE_CONNECTED;
            return true;
        }

        case TOX_EVENT_TYPE_CONFERENCE_PEER_LIST_CHANGED: {
            *out_enum = TOX_EVENT_TYPE_CONFERENCE_PEER_LIST_CHANGED;
            return true;
        }

        case TOX_EVENT_TYPE_CONFERENCE_PEER_NAME: {
            *out_enum = TOX_EVENT_TYPE_CONFERENCE_PEER_NAME;
            return true;
        }

        case TOX_EVENT_TYPE_CONFERENCE_TITLE: {
            *out_enum = TOX_EVENT_TYPE_CONFERENCE_TITLE;
            return true;
        }

        case TOX_EVENT_TYPE_CONFERENCE_MESSAGE: {
            *out_enum = TOX_EVENT_TYPE_CONFERENCE_MESSAGE;
            return true;
        }

        case TOX_EVENT_TYPE_GROUP_PEER_NAME: {
            *out_enum = TOX_EVENT_TYPE_GROUP_PEER_NAME;
            return true;
        }

        case TOX_EVENT_TYPE_GROUP_PEER_STATUS: {
            *out_enum = TOX_EVENT_TYPE_GROUP_PEER_STATUS;
            return true;
        }

        case TOX_EVENT_TYPE_GROUP_TOPIC: {
            *out_enum = TOX_EVENT_TYPE_GROUP_TOPIC;
            return true;
        }

        case TOX_EVENT_TYPE_GROUP_PRIVACY_STATE: {
            *out_enum = TOX_EVENT_TYPE_GROUP_PRIVACY_STATE;
            return true;
        }

        case TOX_EVENT_TYPE_GROUP_VOICE_STATE: {
            *out_enum = TOX_EVENT_TYPE_GROUP_VOICE_STATE;
            return true;
        }

        case TOX_EVENT_TYPE_GROUP_TOPIC_LOCK: {
            *out_enum = TOX_EVENT_TYPE_GROUP_TOPIC_LOCK;
            return true;
        }

        case TOX_EVENT_TYPE_GROUP_PEER_LIMIT: {
            *out_enum = TOX_EVENT_TYPE_GROUP_PEER_LIMIT;
            return true;
        }

        case TOX_EVENT_TYPE_GROUP_PASSWORD: {
            *out_enum = TOX_EVENT_TYPE_GROUP_PASSWORD;
            return true;
        }

        case TOX_EVENT_TYPE_GROUP_MESSAGE: {
            *out_enum = TOX_EVENT_TYPE_GROUP_MESSAGE;
            return true;
        }

        case TOX_EVENT_TYPE_GROUP_PRIVATE_MESSAGE: {
            *out_enum = TOX_EVENT_TYPE_GROUP_PRIVATE_MESSAGE;
            return true;
        }

        case TOX_EVENT_TYPE_GROUP_CUSTOM_PACKET: {
            *out_enum = TOX_EVENT_TYPE_GROUP_CUSTOM_PACKET;
            return true;
        }

        case TOX_EVENT_TYPE_GROUP_CUSTOM_PRIVATE_PACKET: {
            *out_enum = TOX_EVENT_TYPE_GROUP_CUSTOM_PRIVATE_PACKET;
            return true;
        }

        case TOX_EVENT_TYPE_GROUP_INVITE: {
            *out_enum = TOX_EVENT_TYPE_GROUP_INVITE;
            return true;
        }

        case TOX_EVENT_TYPE_GROUP_PEER_JOIN: {
            *out_enum = TOX_EVENT_TYPE_GROUP_PEER_JOIN;
            return true;
        }

        case TOX_EVENT_TYPE_GROUP_PEER_EXIT: {
            *out_enum = TOX_EVENT_TYPE_GROUP_PEER_EXIT;
            return true;
        }

        case TOX_EVENT_TYPE_GROUP_SELF_JOIN: {
            *out_enum = TOX_EVENT_TYPE_GROUP_SELF_JOIN;
            return true;
        }

        case TOX_EVENT_TYPE_GROUP_JOIN_FAIL: {
            *out_enum = TOX_EVENT_TYPE_GROUP_JOIN_FAIL;
            return true;
        }

        case TOX_EVENT_TYPE_GROUP_MODERATION: {
            *out_enum = TOX_EVENT_TYPE_GROUP_MODERATION;
            return true;
        }

        case TOX_EVENT_TYPE_DHT_NODES_RESPONSE: {
            *out_enum = TOX_EVENT_TYPE_DHT_NODES_RESPONSE;
            return true;
        }

        case TOX_EVENT_TYPE_INVALID: {
            *out_enum = TOX_EVENT_TYPE_INVALID;
            return true;
        }

        default: {
            *out_enum = TOX_EVENT_TYPE_INVALID;
            return false;
        }
    }
}

static bool tox_event_type_unpack(Tox_Event_Type *_Nonnull val, Bin_Unpack *_Nonnull bu)
{
    uint32_t u32;
    return bin_unpack_u32(bu, &u32)
           && tox_event_type_from_int(u32, val);
}

static bool tox_event_data_unpack(Tox_Event *_Nonnull event, Bin_Unpack *_Nonnull bu, const Memory *_Nonnull mem)
{
    switch (event->type) {
        case TOX_EVENT_TYPE_CONFERENCE_CONNECTED:
            tox_event_conference_connected_free(TOX_TAKE(event->data.conference_connected), mem);
            event->data.conference_connected = tox_event_conference_connected_unpack(bu, mem);
            return event->data.conference_connected != nullptr;

        case TOX_EVENT_TYPE_CONFERENCE_INVITE:
            tox_event_conference_invite_free(TOX_TAKE(event->data.conference_invite), mem);
            event->data.conference_invite = tox_event_conference_invite_unpack(bu, mem);
            return event->data.conference_invite != nullptr;

        case TOX_EVENT_TYPE_CONFERENCE_MESSAGE:
            tox_event_conference_message_free(TOX_TAKE(event->data.conference_message), mem);
            event->data.conference_message = tox_event_conference_message_unpack(bu, mem);
            return event->data.conference_message != nullptr;

        case TOX_EVENT_TYPE_CONFERENCE_PEER_LIST_CHANGED:
            tox_event_conference_peer_list_changed_free(TOX_TAKE(event->data.conference_peer_list_changed), mem);
            event->data.conference_peer_list_changed = tox_event_conference_peer_list_changed_unpack(bu, mem);
            return event->data.conference_peer_list_changed != nullptr;

        case TOX_EVENT_TYPE_CONFERENCE_PEER_NAME:
            tox_event_conference_peer_name_free(TOX_TAKE(event->data.conference_peer_name), mem);
            event->data.conference_peer_name = tox_event_conference_peer_name_unpack(bu, mem);
            return event->data.conference_peer_name != nullptr;

        case TOX_EVENT_TYPE_CONFERENCE_TITLE:
            tox_event_conference_title_free(TOX_TAKE(event->data.conference_title), mem);
            event->data.conference_title = tox_event_conference_title_unpack(bu, mem);
            return event->data.conference_title != nullptr;

        case TOX_EVENT_TYPE_FILE_CHUNK_REQUEST:
            tox_event_file_chunk_request_free(TOX_TAKE(event->data.file_chunk_request), mem);
            event->data.file_chunk_request = tox_event_file_chunk_request_unpack(bu, mem);
            return event->data.file_chunk_request != nullptr;

        case TOX_EVENT_TYPE_FILE_RECV_CHUNK:
            tox_event_file_recv_chunk_free(TOX_TAKE(event->data.file_recv_chunk), mem);
            event->data.file_recv_chunk = tox_event_file_recv_chunk_unpack(bu, mem);
            return event->data.file_recv_chunk != nullptr;

        case TOX_EVENT_TYPE_FILE_RECV_CONTROL:
            tox_event_file_recv_control_free(TOX_TAKE(event->data.file_recv_control), mem);
            event->data.file_recv_control = tox_event_file_recv_control_unpack(bu, mem);
            return event->data.file_recv_control != nullptr;

        case TOX_EVENT_TYPE_FILE_RECV:
            tox_event_file_recv_free(TOX_TAKE(event->data.file_recv), mem);
            event->data.file_recv = tox_event_file_recv_unpack(bu, mem);
            return event->data.file_recv != nullptr;

        case TOX_EVENT_TYPE_FRIEND_CONNECTION_STATUS:
            tox_event_friend_connection_status_free(TOX_TAKE(event->data.friend_connection_status), mem);
            event->data.friend_connection_status = tox_event_friend_connection_status_unpack(bu, mem);
            return event->data.friend_connection_status != nullptr;

        case TOX_EVENT_TYPE_FRIEND_LOSSLESS_PACKET:
            tox_event_friend_lossless_packet_free(TOX_TAKE(event->data.friend_lossless_packet), mem);
            event->data.friend_lossless_packet = tox_event_friend_lossless_packet_unpack(bu, mem);
            return event->data.friend_lossless_packet != nullptr;

        case TOX_EVENT_TYPE_FRIEND_LOSSY_PACKET:
            tox_event_friend_lossy_packet_free(TOX_TAKE(event->data.friend_lossy_packet), mem);
            event->data.friend_lossy_packet = tox_event_friend_lossy_packet_unpack(bu, mem);
            return event->data.friend_lossy_packet != nullptr;

        case TOX_EVENT_TYPE_FRIEND_MESSAGE:
            tox_event_friend_message_free(TOX_TAKE(event->data.friend_message), mem);
            event->data.friend_message = tox_event_friend_message_unpack(bu, mem);
            return event->data.friend_message != nullptr;

        case TOX_EVENT_TYPE_FRIEND_NAME:
            tox_event_friend_name_free(TOX_TAKE(event->data.friend_name), mem);
            event->data.friend_name = tox_event_friend_name_unpack(bu, mem);
            return event->data.friend_name != nullptr;

        case TOX_EVENT_TYPE_FRIEND_READ_RECEIPT:
            tox_event_friend_read_receipt_free(TOX_TAKE(event->data.friend_read_receipt), mem);
            event->data.friend_read_receipt = tox_event_friend_read_receipt_unpack(bu, mem);
            return event->data.friend_read_receipt != nullptr;

        case TOX_EVENT_TYPE_FRIEND_REQUEST:
            tox_event_friend_request_free(TOX_TAKE(event->data.friend_request), mem);
            event->data.friend_request = tox_event_friend_request_unpack(bu, mem);
            return event->data.friend_request != nullptr;

        case TOX_EVENT_TYPE_FRIEND_STATUS_MESSAGE:
            tox_event_friend_status_message_free(TOX_TAKE(event->data.friend_status_message), mem);
            event->data.friend_status_message = tox_event_friend_status_message_unpack(bu, mem);
            return event->data.friend_status_message != nullptr;

        case TOX_EVENT_TYPE_FRIEND_STATUS:
            tox_event_friend_status_free(TOX_TAKE(event->data.friend_status), mem);
            event->data.friend_status = tox_event_friend_status_unpack(bu, mem);
            return event->data.friend_status != nullptr;

        case TOX_EVENT_TYPE_FRIEND_TYPING:
            tox_event_friend_typing_free(TOX_TAKE(event->data.friend_typing), mem);
            event->data.friend_typing = tox_event_friend_typing_unpack(bu, mem);
            return event->data.friend_typing != nullptr;

        case TOX_EVENT_TYPE_SELF_CONNECTION_STATUS:
            tox_event_self_connection_status_free(TOX_TAKE(event->data.self_connection_status), mem);
            event->data.self_connection_status = tox_event_self_connection_status_unpack(bu, mem);
            return event->data.self_connection_status != nullptr;

        case TOX_EVENT_TYPE_GROUP_PEER_NAME:
            tox_event_group_peer_name_free(TOX_TAKE(event->data.group_peer_name), mem);
            event->data.group_peer_name = tox_event_group_peer_name_unpack(bu, mem);
            return event->data.group_peer_name != nullptr;

        case TOX_EVENT_TYPE_GROUP_PEER_STATUS:
            tox_event_group_peer_status_free(TOX_TAKE(event->data.group_peer_status), mem);
            event->data.group_peer_status = tox_event_group_peer_status_unpack(bu, mem);
            return event->data.group_peer_status != nullptr;

        case TOX_EVENT_TYPE_GROUP_TOPIC:
            tox_event_group_topic_free(TOX_TAKE(event->data.group_topic), mem);
            event->data.group_topic = tox_event_group_topic_unpack(bu, mem);
            return event->data.group_topic != nullptr;

        case TOX_EVENT_TYPE_GROUP_PRIVACY_STATE:
            tox_event_group_privacy_state_free(TOX_TAKE(event->data.group_privacy_state), mem);
            event->data.group_privacy_state = tox_event_group_privacy_state_unpack(bu, mem);
            return event->data.group_privacy_state != nullptr;

        case TOX_EVENT_TYPE_GROUP_VOICE_STATE:
            tox_event_group_voice_state_free(TOX_TAKE(event->data.group_voice_state), mem);
            event->data.group_voice_state = tox_event_group_voice_state_unpack(bu, mem);
            return event->data.group_voice_state != nullptr;

        case TOX_EVENT_TYPE_GROUP_TOPIC_LOCK:
            tox_event_group_topic_lock_free(TOX_TAKE(event->data.group_topic_lock), mem);
            event->data.group_topic_lock = tox_event_group_topic_lock_unpack(bu, mem);
            return event->data.group_topic_lock != nullptr;

        case TOX_EVENT_TYPE_GROUP_PEER_LIMIT:
            tox_event_group_peer_limit_free(TOX_TAKE(event->data.group_peer_limit), mem);
            event->data.group_peer_limit = tox_event_group_peer_limit_unpack(bu, mem);
            return event->data.group_peer_limit != nullptr;

        case TOX_EVENT_TYPE_GROUP_PASSWORD:
            tox_event_group_password_free(TOX_TAKE(event->data.group_password), mem);
            event->data.group_password = tox_event_group_password_unpack(bu, mem);
            return event->data.group_password != nullptr;

        case TOX_EVENT_TYPE_GROUP_MESSAGE:
            tox_event_group_message_free(TOX_TAKE(event->data.group_message), mem);
            event->data.group_message = tox_event_group_message_unpack(bu, mem);
            return event->data.group_message != nullptr;

        case TOX_EVENT_TYPE_GROUP_PRIVATE_MESSAGE:
            tox_event_group_private_message_free(TOX_TAKE(event->data.group_private_message), mem);
            event->data.group_private_message = tox_event_group_private_message_unpack(bu, mem);
            return event->data.group_private_message != nullptr;

        case TOX_EVENT_TYPE_GROUP_CUSTOM_PACKET:
            tox_event_group_custom_packet_free(TOX_TAKE(event->data.group_custom_packet), mem);
            event->data.group_custom_packet = tox_event_group_custom_packet_unpack(bu, mem);
            return event->data.group_custom_packet != nullptr;

        case TOX_EVENT_TYPE_GROUP_CUSTOM_PRIVATE_PACKET:
            tox_event_group_custom_private_packet_free(TOX_TAKE(event->data.group_custom_private_packet), mem);
            event->data.group_custom_private_packet = tox_event_group_custom_private_packet_unpack(bu, mem);
            return event->data.group_custom_private_packet != nullptr;

        case TOX_EVENT_TYPE_GROUP_INVITE:
            tox_event_group_invite_free(TOX_TAKE(event->data.group_invite), mem);
            event->data.group_invite = tox_event_group_invite_unpack(bu, mem);
            return event->data.group_invite != nullptr;

        case TOX_EVENT_TYPE_GROUP_PEER_JOIN:
            tox_event_group_peer_join_free(TOX_TAKE(event->data.group_peer_join), mem);
            event->data.group_peer_join = tox_event_group_peer_join_unpack(bu, mem);
            return event->data.group_peer_join != nullptr;

        case TOX_EVENT_TYPE_GROUP_PEER_EXIT:
            tox_event_group_peer_exit_free(TOX_TAKE(event->data.group_peer_exit), mem);
            event->data.group_peer_exit = tox_event_group_peer_exit_unpack(bu, mem);
            return event->data.group_peer_exit != nullptr;

        case TOX_EVENT_TYPE_GROUP_SELF_JOIN:
            tox_event_group_self_join_free(TOX_TAKE(event->data.group_self_join), mem);
            event->data.group_self_join = tox_event_group_self_join_unpack(bu, mem);
            return event->data.group_self_join != nullptr;

        case TOX_EVENT_TYPE_GROUP_JOIN_FAIL:
            tox_event_group_join_fail_free(TOX_TAKE(event->data.group_join_fail), mem);
            event->data.group_join_fail = tox_event_group_join_fail_unpack(bu, mem);
            return event->data.group_join_fail != nullptr;

        case TOX_EVENT_TYPE_GROUP_MODERATION:
            tox_event_group_moderation_free(TOX_TAKE(event->data.group_moderation), mem);
            event->data.group_moderation = tox_event_group_moderation_unpack(bu, mem);
            return event->data.group_moderation != nullptr;

        case TOX_EVENT_TYPE_DHT_NODES_RESPONSE:
            tox_event_dht_nodes_response_free(TOX_TAKE(event->data.dht_nodes_response), mem);
            event->data.dht_nodes_response = tox_event_dht_nodes_response_unpack(bu, mem);
            return event->data.dht_nodes_response != nullptr;

        case TOX_EVENT_TYPE_INVALID:
            return false;
    }

    return false;
}

bool tox_event_unpack_into(Tox_Event *event, Bin_Unpack *bu, const Memory *mem)
{
    tox_event_destruct(event, mem);
    return bin_unpack_array_fixed(bu, 2, nullptr)  //
           && tox_event_type_unpack(&event->type, bu)  //
           && tox_event_data_unpack(event, bu, mem);
}

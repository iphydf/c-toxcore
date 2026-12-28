/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2023-2026 The TokTok team.
 */

#include "events_alloc.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include "../attributes.h"
#include "../bin_pack.h"
#include "../bin_unpack.h"
#include "../ccompat.h"
#include "../mem.h"
#include "../os_memory.h"
#include "../tox.h"
#include "../tox_event.h"
#include "../tox_event_struct.h"
#include "../tox_events.h"
#include "../tox_struct.h"

/*****************************************************
 *
 * :: struct and accessors
 *
 *****************************************************/

struct Tox_Event_Group_Topic {
    uint32_t group_number;
    uint8_t group_chat_id[TOX_GROUP_CHAT_ID_SIZE];
    uint32_t peer_id;
    uint8_t peer_public_key[TOX_PUBLIC_KEY_SIZE];
    uint8_t *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(topic_length) topic;
    uint32_t topic_length;
};

static void tox_event_group_topic_set_group_number(Tox_Event_Group_Topic *_Nonnull group_topic, uint32_t group_number)
{
    assert(group_topic != nullptr);
    group_topic->group_number = group_number;
}
uint32_t tox_event_group_topic_get_group_number(const Tox_Event_Group_Topic *group_topic)
{
    assert(group_topic != nullptr);
    return group_topic->group_number;
}

static bool unpack_field_topic(Tox_Event_Group_Topic *_Nonnull event, Bin_Unpack *_Nonnull bu)
{
    Bin_Unpack_Bytes tmp = {nullptr, 0};
    if (!bin_unpack_bin(bu, &tmp)) {
        free(TOX_TAKE(tmp.data));
        return false;
    }
    uint8_t *old = TOX_TAKE(event->topic);
    uint8_t *new_data = TOX_TAKE(tmp.data);
    TOX_SET(event->topic, event->topic_length, new_data, tmp.length);
    free(old);
    return true;
}

static bool tox_event_group_topic_set_group_chat_id(Tox_Event_Group_Topic *_Nonnull group_topic, const uint8_t group_chat_id[_Nonnull TOX_GROUP_CHAT_ID_SIZE])
{
    assert(group_topic != nullptr);
    memcpy(group_topic->group_chat_id, group_chat_id, TOX_GROUP_CHAT_ID_SIZE);
    return true;
}
const uint8_t *tox_event_group_topic_get_group_chat_id(const Tox_Event_Group_Topic *group_topic)
{
    assert(group_topic != nullptr);
    return group_topic->group_chat_id;
}

static void tox_event_group_topic_set_peer_id(Tox_Event_Group_Topic *_Nonnull group_topic, uint32_t peer_id)
{
    assert(group_topic != nullptr);
    group_topic->peer_id = peer_id;
}
uint32_t tox_event_group_topic_get_peer_id(const Tox_Event_Group_Topic *group_topic)
{
    assert(group_topic != nullptr);
    return group_topic->peer_id;
}

static bool tox_event_group_topic_set_peer_public_key(Tox_Event_Group_Topic *_Nonnull group_topic, const uint8_t peer_public_key[_Nonnull TOX_PUBLIC_KEY_SIZE])
{
    assert(group_topic != nullptr);
    memcpy(group_topic->peer_public_key, peer_public_key, TOX_PUBLIC_KEY_SIZE);
    return true;
}
const uint8_t *tox_event_group_topic_get_peer_public_key(const Tox_Event_Group_Topic *group_topic)
{
    assert(group_topic != nullptr);
    return group_topic->peer_public_key;
}

static bool tox_event_group_topic_set_topic(Tox_Event_Group_Topic *_Nonnull group_topic,
        const Memory *_Nonnull mem, const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(topic_length) topic, uint32_t topic_length)
{
    assert(group_topic != nullptr);
    uint8_t *old_topic = TOX_TAKE(group_topic->topic);
    TOX_SET(group_topic->topic, group_topic->topic_length, nullptr, 0);
    free(old_topic);

    if (topic == nullptr) {
        assert(topic_length == 0);
        return true;
    }

    if (topic_length == 0) {
        TOX_SET(group_topic->topic, group_topic->topic_length, nullptr, 0);
        return true;
    }

    uint8_t *topic_copy = (uint8_t *)mem_balloc(mem, topic_length);

    if (topic_copy == nullptr) {
        return false;
    }

    memcpy(topic_copy, topic, topic_length);
    TOX_SET(group_topic->topic, group_topic->topic_length, topic_copy, topic_length);
    return true;
}
uint32_t tox_event_group_topic_get_topic_length(const Tox_Event_Group_Topic *group_topic)
{
    assert(group_topic != nullptr);
    return group_topic->topic_length;
}
const uint8_t *tox_event_group_topic_get_topic(const Tox_Event_Group_Topic *group_topic)
{
    assert(group_topic != nullptr);
    return group_topic->topic;
}

static void tox_event_group_topic_construct(Tox_Event_Group_Topic *_Nonnull group_topic)
{
    (void)group_topic;
}
static void tox_event_group_topic_destruct(Tox_Event_Group_Topic *TOX_EMPTIES _Nonnull group_topic, const Memory *_Nonnull mem)
{
    uint8_t *old_topic = TOX_TAKE(group_topic->topic);
    TOX_SET(group_topic->topic, group_topic->topic_length, nullptr, 0);
    free(old_topic);
}

bool tox_event_group_topic_pack(
    const Tox_Event_Group_Topic *event, Bin_Pack *bp)
{
    return bin_pack_array(bp, 5)
           && bin_pack_u32(bp, event->group_number)
           && bin_pack_bin(bp, event->group_chat_id, TOX_GROUP_CHAT_ID_SIZE)
           && bin_pack_u32(bp, event->peer_id)
           && bin_pack_bin(bp, event->peer_public_key, TOX_PUBLIC_KEY_SIZE)
           && bin_pack_bin(bp, event->topic, event->topic_length);
}

static bool tox_event_group_topic_unpack_into(Tox_Event_Group_Topic *_Nonnull event, Bin_Unpack *_Nonnull bu)
{
    assert(event != nullptr);
    if (!bin_unpack_array_fixed(bu, 5, nullptr)) {
        return false;
    }

    return bin_unpack_u32(bu, &event->group_number)
           && bin_unpack_bin_fixed(bu, event->group_chat_id, TOX_GROUP_CHAT_ID_SIZE)
           && bin_unpack_u32(bu, &event->peer_id)
           && bin_unpack_bin_fixed(bu, event->peer_public_key, TOX_PUBLIC_KEY_SIZE)
           && unpack_field_topic(event, bu);
}

/*****************************************************
 *
 * :: new/free/add/get/size/unpack
 *
 *****************************************************/

const Tox_Event_Group_Topic *tox_event_get_group_topic(const Tox_Event *event)
{
    return event->type == TOX_EVENT_TYPE_GROUP_TOPIC ? event->data.group_topic : nullptr;
}

Tox_Event_Group_Topic *TOX_OWNED _Nullable tox_event_group_topic_new(const Memory *mem)
{
    Tox_Event_Group_Topic *const group_topic =
        (Tox_Event_Group_Topic *)calloc(1, sizeof(Tox_Event_Group_Topic));

    if (group_topic == nullptr) {
        return nullptr;
    }

    tox_event_group_topic_construct(group_topic);
    return group_topic;
}

void tox_event_group_topic_free(Tox_Event_Group_Topic *TOX_OWNED _Nullable group_topic, const Memory *mem)
{
    (void)mem;
    if (group_topic != nullptr) {
        tox_event_group_topic_destruct(group_topic, mem);
        free(group_topic);
    }
}

static void tox_events_add_group_topic(Tox_Events_State *_Nonnull state, Tox_Event_Group_Topic *TOX_OWNED _Nonnull group_topic)
{
    const Memory *mem = os_memory();
    if (state->events == nullptr) {
        tox_event_group_topic_free(group_topic, mem);
        return;
    }

    Tox_Event event = {0};
    event.type = TOX_EVENT_TYPE_GROUP_TOPIC;
    event.data.group_topic = group_topic;

    if (!tox_events_add(state->events, &event)) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
    }
}

Tox_Event_Group_Topic *TOX_OWNED _Nullable tox_event_group_topic_unpack(Bin_Unpack *bu, const Memory *mem)
{
    Tox_Event_Group_Topic *TOX_SINGLE const unpacked = tox_event_group_topic_new(mem);

    if (unpacked == nullptr) {
        return nullptr;
    }

    if (!tox_event_group_topic_unpack_into(unpacked, bu)) {
        tox_event_group_topic_free(unpacked, mem);
        return nullptr;
    }

    return unpacked;
}

/*****************************************************
 *
 * :: event handler
 *
 *****************************************************/

void tox_events_handle_group_topic(
    uint32_t group_number,
    const uint8_t group_chat_id[_Nonnull TOX_GROUP_CHAT_ID_SIZE],
    uint32_t peer_id,
    const uint8_t peer_public_key[_Nonnull TOX_PUBLIC_KEY_SIZE],
    const uint8_t *TOX_COUNTED_BY_OR_NULL(topic_length) topic, size_t topic_length,
    Tox_Events_State *state)
{
    Tox_Event_Group_Topic *TOX_SINGLE group_topic = tox_event_group_topic_new(os_memory());

    if (group_topic == nullptr) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return;
    }

    tox_event_group_topic_set_group_number(group_topic, group_number);
    tox_event_group_topic_set_group_chat_id(group_topic, group_chat_id);
    tox_event_group_topic_set_peer_id(group_topic, peer_id);
    tox_event_group_topic_set_peer_public_key(group_topic, peer_public_key);
    if (!tox_event_group_topic_set_topic(group_topic, os_memory(), topic, topic_length)) {
        tox_event_group_topic_free(group_topic, os_memory());
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return;
    }

    tox_events_add_group_topic(tox_events_alloc(state), group_topic);
}

void tox_events_handle_group_topic_dispatch(Tox *tox, const Tox_Event_Group_Topic *event, void *user_data)
{
    tox_group_topic_cb *const callback = tox->group_topic_callback;

    if (callback == nullptr) {
        return;
    }

    tox_unlock(tox);
    callback(tox, event->group_number, event->peer_id, event->topic, event->topic_length, user_data);
    tox_lock(tox);
}

/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2023-2026 The TokTok team.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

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
#include "../tox_options.h"
#include "../tox_struct.h"

/*****************************************************
 *
 * :: struct and accessors
 *
 *****************************************************/

struct Tox_Event_Dht_Nodes_Response {
    uint8_t public_key[TOX_PUBLIC_KEY_SIZE];
    char *TOX_OWNED _Nullable TOX_NULL_TERMINATED ip;
    uint32_t ip_length;
    Tox_Port port;
};

static bool tox_event_dht_nodes_response_set_public_key(Tox_Event_Dht_Nodes_Response *_Nonnull dht_nodes_response, const uint8_t public_key[_Nonnull TOX_PUBLIC_KEY_SIZE])
{
    assert(dht_nodes_response != nullptr);
    memcpy(dht_nodes_response->public_key, public_key, TOX_PUBLIC_KEY_SIZE);
    return true;
}
const uint8_t *tox_event_dht_nodes_response_get_public_key(const Tox_Event_Dht_Nodes_Response *dht_nodes_response)
{
    assert(dht_nodes_response != nullptr);
    return dht_nodes_response->public_key;
}

static bool tox_event_dht_nodes_response_set_ip(Tox_Event_Dht_Nodes_Response *_Nonnull dht_nodes_response,
        const Memory *_Nonnull mem, const char *_Nullable TOX_COUNTED_BY_OR_NULL(ip_length) ip, uint32_t ip_length)
{
    (void)mem;
    assert(dht_nodes_response != nullptr);
    free(TOX_TAKE(dht_nodes_response->ip));
    dht_nodes_response->ip_length = 0;

    if (ip == nullptr) {
        assert(ip_length == 0);
        return true;
    }

    if (ip_length == UINT32_MAX) {
        return false;
    }

    char *TOX_NULL_TERMINATED _Nullable nt_copy = strndup(ip, ip_length);
    if (nt_copy == nullptr) {
        return false;
    }
    dht_nodes_response->ip = nt_copy;
    dht_nodes_response->ip_length = ip_length;
    return true;
}
uint32_t tox_event_dht_nodes_response_get_ip_length(const Tox_Event_Dht_Nodes_Response *dht_nodes_response)
{
    assert(dht_nodes_response != nullptr);
    return dht_nodes_response->ip_length;
}
const char *tox_event_dht_nodes_response_get_ip(const Tox_Event_Dht_Nodes_Response *dht_nodes_response)
{
    assert(dht_nodes_response != nullptr);
    return dht_nodes_response->ip;
}

static void tox_event_dht_nodes_response_set_port(Tox_Event_Dht_Nodes_Response *_Nonnull dht_nodes_response, Tox_Port port)
{
    assert(dht_nodes_response != nullptr);
    dht_nodes_response->port = port;
}
Tox_Port tox_event_dht_nodes_response_get_port(const Tox_Event_Dht_Nodes_Response *dht_nodes_response)
{
    assert(dht_nodes_response != nullptr);
    return dht_nodes_response->port;
}

static void tox_event_dht_nodes_response_construct(Tox_Event_Dht_Nodes_Response *_Nonnull dht_nodes_response)
{
    (void)dht_nodes_response;
}
static void tox_event_dht_nodes_response_destruct(Tox_Event_Dht_Nodes_Response *TOX_EMPTIES _Nonnull dht_nodes_response, const Memory *_Nonnull mem)
{
    (void)mem;
    free(TOX_TAKE(dht_nodes_response->ip));
    dht_nodes_response->ip_length = 0;
}

bool tox_event_dht_nodes_response_pack(
    const Tox_Event_Dht_Nodes_Response *event, Bin_Pack *bp)
{
    return bin_pack_array(bp, 3)
           && bin_pack_bin(bp, event->public_key, TOX_PUBLIC_KEY_SIZE)
           && (event->ip == nullptr ? bin_pack_str(bp, nullptr, 0) : bin_pack_str(bp, TOX_STR_TO_INDEXABLE(event->ip), event->ip_length))
           && bin_pack_u16(bp, event->port);
}

static bool tox_event_dht_nodes_response_unpack_into(Tox_Event_Dht_Nodes_Response *_Nonnull event, Bin_Unpack *_Nonnull bu)
{
    assert(event != nullptr);
    if (!bin_unpack_array_fixed(bu, 3, nullptr)) {
        return false;
    }

    if (!bin_unpack_bin_fixed(bu, event->public_key, TOX_PUBLIC_KEY_SIZE)) {
        return false;
    }

    Bin_Unpack_Str tmp = {nullptr, 0, 0};
    if (!bin_unpack_str(bu, &tmp)) {
        free(TOX_TAKE(tmp.data));
        return false;
    }
    const bool set_ok = tox_event_dht_nodes_response_set_ip(event, os_memory(), tmp.data, tmp.length);
    free(TOX_TAKE(tmp.data));
    if (!set_ok) {
        return false;
    }

    return bin_unpack_u16(bu, &event->port);
}

/*****************************************************
 *
 * :: new/free/add/get/size/unpack
 *
 *****************************************************/

const Tox_Event_Dht_Nodes_Response *tox_event_get_dht_nodes_response(const Tox_Event *event)
{
    return event->type == TOX_EVENT_TYPE_DHT_NODES_RESPONSE ? event->data.dht_nodes_response : nullptr;
}

Tox_Event_Dht_Nodes_Response *TOX_OWNED _Nullable tox_event_dht_nodes_response_new(const Memory *mem)
{
    Tox_Event_Dht_Nodes_Response *const dht_nodes_response =
        (Tox_Event_Dht_Nodes_Response *)calloc(1, sizeof(Tox_Event_Dht_Nodes_Response));

    if (dht_nodes_response == nullptr) {
        return nullptr;
    }

    tox_event_dht_nodes_response_construct(dht_nodes_response);
    return dht_nodes_response;
}

void tox_event_dht_nodes_response_free(Tox_Event_Dht_Nodes_Response *TOX_OWNED _Nullable dht_nodes_response, const Memory *mem)
{
    (void)mem;
    if (dht_nodes_response != nullptr) {
        tox_event_dht_nodes_response_destruct(dht_nodes_response, mem);
        free(dht_nodes_response);
    }
}

static void tox_events_add_dht_nodes_response(Tox_Events_State *_Nonnull state, Tox_Event_Dht_Nodes_Response *TOX_OWNED _Nonnull dht_nodes_response)
{
    const Memory *mem = os_memory();
    if (state->events == nullptr) {
        tox_event_dht_nodes_response_free(dht_nodes_response, mem);
        return;
    }

    Tox_Event event = {0};
    event.type = TOX_EVENT_TYPE_DHT_NODES_RESPONSE;
    event.data.dht_nodes_response = dht_nodes_response;

    if (!tox_events_add(state->events, &event)) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
    }
}

Tox_Event_Dht_Nodes_Response *TOX_OWNED _Nullable tox_event_dht_nodes_response_unpack(Bin_Unpack *bu, const Memory *mem)
{
    Tox_Event_Dht_Nodes_Response *TOX_SINGLE const unpacked = tox_event_dht_nodes_response_new(mem);

    if (unpacked == nullptr) {
        return nullptr;
    }

    if (!tox_event_dht_nodes_response_unpack_into(unpacked, bu)) {
        tox_event_dht_nodes_response_free(unpacked, mem);
        return nullptr;
    }

    return unpacked;
}

/*****************************************************
 *
 * :: event handler
 *
 *****************************************************/

void tox_events_handle_dht_nodes_response(
    const uint8_t public_key[_Nonnull TOX_PUBLIC_KEY_SIZE],
    const char *TOX_COUNTED_BY_OR_NULL(ip_length) ip, uint32_t ip_length,
    Tox_Port port,
    Tox_Events_State *state)
{
    Tox_Event_Dht_Nodes_Response *TOX_SINGLE dht_nodes_response = tox_event_dht_nodes_response_new(os_memory());

    if (dht_nodes_response == nullptr) {
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return;
    }

    tox_event_dht_nodes_response_set_public_key(dht_nodes_response, public_key);
    if (!tox_event_dht_nodes_response_set_ip(dht_nodes_response, os_memory(), ip, ip_length)) {
        tox_event_dht_nodes_response_free(dht_nodes_response, os_memory());
        state->error = TOX_ERR_EVENTS_ITERATE_MALLOC;
        return;
    }
    tox_event_dht_nodes_response_set_port(dht_nodes_response, port);

    tox_events_add_dht_nodes_response(tox_events_alloc(state), dht_nodes_response);
}

void tox_events_handle_dht_nodes_response_dispatch(Tox *tox, const Tox_Event_Dht_Nodes_Response *event, void *user_data)
{
    tox_dht_nodes_response_cb *const callback = tox->dht_nodes_response_callback;

    if (callback == nullptr) {
        return;
    }

    tox_unlock(tox);
    callback(tox, event->public_key, event->ip, event->ip_length, event->port, user_data);
    tox_lock(tox);
}

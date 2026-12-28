/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013 Tox project.
 */

/**
 * Handle friend requests.
 */
#include "friend_requests.h"

#include <stdlib.h>
#include <string.h>

#include "attributes.h"
#include "ccompat.h"
#include "crypto_core.h"
#include "mem.h"
#include "network.h"
#include "onion.h"
#include "onion_announce.h"

static_assert(ONION_CLIENT_MAX_DATA_SIZE <= MAX_DATA_REQUEST_SIZE, "ONION_CLIENT_MAX_DATA_SIZE is too big");
static_assert(MAX_DATA_REQUEST_SIZE <= ONION_MAX_DATA_SIZE, "MAX_DATA_REQUEST_SIZE is too big");
static_assert(SIZE_IPPORT <= ONION_SEND_BASE, "IP_Port does not fit in the onion packet");

#define MAX_RECEIVED_STORED 32U

struct Received_Requests {
    uint8_t requests[MAX_RECEIVED_STORED][CRYPTO_PUBLIC_KEY_SIZE];
    uint16_t requests_index;
};

struct Friend_Requests {
    uint32_t nospam;
    struct Received_Requests received;
};

void set_nospam(Friend_Requests *fr, uint32_t num)
{
    fr->nospam = num;
}

uint32_t get_nospam(const Friend_Requests *fr)
{
    return fr->nospam;
}

static void addto_receivedlist(Friend_Requests *_Nonnull fr, const uint8_t real_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    if (fr->received.requests_index >= MAX_RECEIVED_STORED) {
        fr->received.requests_index = 0;
    }

    pk_copy(fr->received.requests[fr->received.requests_index], real_pk);
    ++fr->received.requests_index;
}

static bool request_received(const Friend_Requests *_Nonnull fr, const uint8_t real_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    for (uint32_t i = 0; i < MAX_RECEIVED_STORED; ++i) {
        if (pk_equal(fr->received.requests[i], real_pk)) {
            return true;
        }
    }

    return false;
}

int remove_request_received(Friend_Requests *fr, const uint8_t real_pk[CRYPTO_PUBLIC_KEY_SIZE])
{
    for (uint32_t i = 0; i < MAX_RECEIVED_STORED; ++i) {
        if (pk_equal(fr->received.requests[i], real_pk)) {
            memset(fr->received.requests[i], 0, CRYPTO_PUBLIC_KEY_SIZE);
            return 0;
        }
    }

    return -1;
}

int friendreq_handle_packet(Friend_Requests *fr,
                            const uint8_t source_pubkey[CRYPTO_PUBLIC_KEY_SIZE],
                            const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length,
                            bool filtered_out, Friend_Request_Event *out)
{
    if (length <= 1U + sizeof(fr->nospam) || length > ONION_CLIENT_MAX_DATA_SIZE) {
        return 1;
    }

    if (request_received(fr, source_pubkey)) {
        return 1;
    }

    if (memcmp(data + 1, &fr->nospam, sizeof(fr->nospam)) != 0) {
        return 1;
    }

    if (filtered_out) {
        return 1;
    }

    addto_receivedlist(fr, source_pubkey);

    const uint16_t message_len = (uint16_t)(length - 1U - sizeof(fr->nospam));

    if (message_len >= sizeof(out->message)) {
        return 1;
    }

    memcpy(out->source_pubkey, source_pubkey, CRYPTO_PUBLIC_KEY_SIZE);
    memcpy(out->message, data + 1 + sizeof(fr->nospam), message_len);
    out->message[message_len] = 0;
    out->message_len = message_len;
    return 0;
}

Friend_Requests *TOX_OWNED _Nullable friendreq_new(const Memory *mem)
{
    (void)mem;
    return (Friend_Requests *)calloc(1, sizeof(Friend_Requests));
}

void friendreq_kill(Friend_Requests *TOX_OWNED _Nullable fr)
{
    free(fr);
}

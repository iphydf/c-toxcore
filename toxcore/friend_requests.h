/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2014 Tox project.
 */

/**
 * Handle friend requests.
 */
#ifndef C_TOXCORE_TOXCORE_FRIEND_REQUESTS_H
#define C_TOXCORE_TOXCORE_FRIEND_REQUESTS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "attributes.h"
#include "crypto_core.h"
#include "mem.h"
#include "onion_announce.h"

// TODO(Jfreegman): This should be the maximum size that an onion client can handle.
#define MAX_FRIEND_REQUEST_DATA_SIZE (ONION_CLIENT_MAX_DATA_SIZE - 100U)

#ifdef __cplusplus
extern "C" {
#endif

typedef struct Friend_Requests Friend_Requests;

typedef struct Friend_Request_Event {
    uint8_t source_pubkey[CRYPTO_PUBLIC_KEY_SIZE];
    uint8_t message[ONION_CLIENT_MAX_DATA_SIZE];
    uint16_t message_len;
} Friend_Request_Event;

/** Set and get the nospam variable used to prevent one type of friend request spam. */
void set_nospam(Friend_Requests *_Nonnull fr, uint32_t num);
uint32_t get_nospam(const Friend_Requests *_Nonnull fr);

/** @brief Remove real_pk from received_requests list.
 *
 * @retval 0 if it removed it successfully.
 * @retval -1 if it didn't find it.
 */
int remove_request_received(Friend_Requests *_Nonnull fr, const uint8_t real_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);

/**
 * Process an incoming friend request packet.
 * If `filtered_out` is true (e.g. already a friend or self), rejects it.
 * On success returns 0 and fills `out`; otherwise returns 1.
 */
int friendreq_handle_packet(Friend_Requests *_Nonnull fr,
                            const uint8_t source_pubkey[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                            const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length,
                            bool filtered_out, Friend_Request_Event *_Nonnull out);

Friend_Requests *TOX_OWNED _Nullable friendreq_new(const Memory *_Nonnull mem);

void friendreq_kill(Friend_Requests *TOX_OWNED _Nullable fr);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_FRIEND_REQUESTS_H */

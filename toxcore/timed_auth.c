/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2019-2026 The TokTok team.
 */
#include "timed_auth.h"

#include <stdlib.h>
#include <string.h>

#include "attributes.h"
#include "ccompat.h"
#include "crypto_core.h"
#include "mono_time.h"

#define TIMED_AUTH_STACK_BUF_SIZE 256

static void create_timed_auth_to_hash(const Mono_Time *_Nonnull mono_time, uint16_t timeout, bool previous, const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data,
                                      uint16_t length, uint8_t *_Nonnull TOX_COUNTED_BY(sizeof(uint64_t) + length) to_hash)
{
    const uint64_t t = (mono_time_get(mono_time) / timeout) - (previous ? 1 : 0);
    memcpy(to_hash, &t, sizeof(t));

    if (data != nullptr) {
        memcpy(to_hash + sizeof(t), data, length);
    }
}

void generate_timed_auth(const Mono_Time *mono_time, uint16_t timeout, const uint8_t key[CRYPTO_HMAC_KEY_SIZE],
                         const uint8_t *TOX_COUNTED_BY_OR_NULL(length) data, uint16_t length, uint8_t timed_auth[TIMED_AUTH_SIZE])
{
    const size_t to_hash_size = sizeof(uint64_t) + length;
    if (to_hash_size <= TIMED_AUTH_STACK_BUF_SIZE) {
        uint8_t to_hash[TIMED_AUTH_STACK_BUF_SIZE];
        create_timed_auth_to_hash(mono_time, timeout, false, data, length, to_hash);
        crypto_hmac(timed_auth, key, to_hash, to_hash_size);
        return;
    }

    uint8_t *to_hash = (uint8_t *)malloc(to_hash_size);
    if (to_hash == nullptr) {
        return;
    }
    create_timed_auth_to_hash(mono_time, timeout, false, data, length, to_hash);
    crypto_hmac(timed_auth, key, to_hash, to_hash_size);
    free(to_hash);
}

bool check_timed_auth(const Mono_Time *mono_time, uint16_t timeout, const uint8_t key[CRYPTO_HMAC_KEY_SIZE], const uint8_t *TOX_COUNTED_BY_OR_NULL(length) data,
                      uint16_t length, const uint8_t timed_auth[TIMED_AUTH_SIZE])
{
    const size_t to_hash_size = sizeof(uint64_t) + length;
    if (to_hash_size <= TIMED_AUTH_STACK_BUF_SIZE) {
        uint8_t to_hash[TIMED_AUTH_STACK_BUF_SIZE];

        for (uint8_t i = 0; i < 2; ++i) {
            create_timed_auth_to_hash(mono_time, timeout, i != 0, data, length, to_hash);

            if (crypto_hmac_verify(timed_auth, key, to_hash, to_hash_size)) {
                return true;
            }
        }

        return false;
    }

    uint8_t *to_hash = (uint8_t *)malloc(to_hash_size);
    if (to_hash == nullptr) {
        return false;
    }

    bool ok = false;
    for (uint8_t i = 0; i < 2; ++i) {
        create_timed_auth_to_hash(mono_time, timeout, i != 0, data, length, to_hash);

        if (crypto_hmac_verify(timed_auth, key, to_hash, to_hash_size)) {
            ok = true;
            break;
        }
    }

    free(to_hash);
    return ok;
}

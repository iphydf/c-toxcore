/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2022-2026 The TokTok team.
 */

#include "shared_key_cache.h"

#include <sodium.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>     // memcpy(...)

#include "attributes.h"
#include "ccompat.h"
#include "crypto_core.h"
#include "logger.h"
#include "mem.h"
#include "mono_time.h"

typedef struct Shared_Key {
    uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE];
    uint8_t shared_key[CRYPTO_SHARED_KEY_SIZE];
    uint64_t time_last_requested;
} Shared_Key;

struct Shared_Key_Cache {
    Shared_Key *TOX_OWNED_BY(sodium_free) _Nullable TOX_COUNTED_BY_OR_NULL(keys_count) keys;
    size_t keys_count;
    uint8_t self_secret_key[CRYPTO_SECRET_KEY_SIZE];
    uint64_t timeout; /** After this time (in seconds), a key is erased on the next housekeeping cycle */
    uint8_t keys_per_slot;
};

static bool shared_key_is_empty(const Logger *_Nonnull log, const Shared_Key *_Nonnull k)
{
    LOGGER_ASSERT(log, k != nullptr, "shared key must not be NULL");
    return k->time_last_requested == 0;
}

static void shared_key_set_empty(const Logger *_Nonnull log, Shared_Key *_Nonnull k)
{
    crypto_memzero(k, sizeof(Shared_Key));
    LOGGER_ASSERT(log, shared_key_is_empty(log, k), "shared key must be empty after clearing it");
}

Shared_Key_Cache *TOX_OWNED _Nullable shared_key_cache_new(
    const Logger *log, const Mono_Time *mono_time, const Memory *mem, const Memory *secure_mem,
    const uint8_t self_secret_key[CRYPTO_SECRET_KEY_SIZE], uint64_t timeout, uint8_t keys_per_slot)
{
    (void)mem;
    (void)secure_mem;
    if (mono_time == nullptr || self_secret_key == nullptr || timeout == 0 || keys_per_slot == 0) {
        return nullptr;
    }

    if (mono_time_get(mono_time) == 0) {
        LOGGER_FATAL(log, "time must not be zero (mono_time not initialised?)");
        return nullptr;
    }

    if (sodium_init() == -1) {
        return nullptr;
    }

    Shared_Key_Cache *res = (Shared_Key_Cache *)calloc(1, sizeof(Shared_Key_Cache));
    if (res == nullptr) {
        return nullptr;
    }

    memcpy(res->self_secret_key, self_secret_key, CRYPTO_SECRET_KEY_SIZE);
    res->timeout = timeout;
    res->keys_per_slot = keys_per_slot;

    const size_t cache_size = 256u * keys_per_slot;
    const size_t alloc_bytes = cache_size * sizeof(Shared_Key);
    Shared_Key *keys = (Shared_Key *)sodium_malloc(alloc_bytes);

    if (keys == nullptr) {
        crypto_memzero(res->self_secret_key, CRYPTO_SECRET_KEY_SIZE);
        sodium_free(TOX_TAKE(res->keys));
        free(res);
        return nullptr;
    }

    crypto_memzero(keys, alloc_bytes);
    TOX_SET(res->keys, res->keys_count, keys, cache_size);

    return res;
}

void shared_key_cache_free(Shared_Key_Cache *TOX_OWNED _Nullable cache)
{
    if (cache == nullptr) {
        return;
    }

    crypto_memzero(cache->self_secret_key, CRYPTO_SECRET_KEY_SIZE);
    const size_t cache_size = cache->keys_count;
    Shared_Key *keys = TOX_TAKE(cache->keys);
    if (keys != nullptr) {
        crypto_memzero(keys, cache_size * sizeof(Shared_Key));
        sodium_free(keys);
    }
    free(cache);
}

const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(CRYPTO_SHARED_KEY_SIZE) shared_key_cache_lookup(
    Shared_Key_Cache *cache, const Logger *log, const Mono_Time *mono_time,
    const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE])
{
    if (cache->keys == nullptr) {
        return nullptr;
    }
    const uint64_t cur_time = mono_time_get(mono_time);
    const uint8_t bucket_idx = public_key[8];
    const size_t base = (size_t)bucket_idx * cache->keys_per_slot;

    const uint8_t *found = nullptr;

    for (size_t i = 0; i < cache->keys_per_slot; ++i) {
        if (shared_key_is_empty(log, &cache->keys[base + i])) {
            continue;
        }

        if (pk_equal(public_key, cache->keys[base + i].public_key)) {
            found = cache->keys[base + i].shared_key;
            cache->keys[base + i].time_last_requested = cur_time;
            break;
        }
    }

    for (size_t i = 0; i < cache->keys_per_slot; ++i) {
        if (shared_key_is_empty(log, &cache->keys[base + i])) {
            continue;
        }

        if (mono_time_is_timeout(mono_time, cache->keys[base + i].time_last_requested, cache->timeout)) {
            shared_key_set_empty(log, &cache->keys[base + i]);
        }
    }

    if (found == nullptr) {
        uint64_t oldest_timestamp = UINT64_MAX;
        size_t oldest_index = 0;

        for (size_t i = 0; i < cache->keys_per_slot; ++i) {
            if (cache->keys[base + i].time_last_requested < oldest_timestamp) {
                oldest_timestamp = cache->keys[base + i].time_last_requested;
                oldest_index = i;
            }
        }

        if (encrypt_precompute(public_key, cache->self_secret_key, cache->keys[base + oldest_index].shared_key) != 0) {
            return nullptr;
        }

        memcpy(cache->keys[base + oldest_index].public_key, public_key, CRYPTO_PUBLIC_KEY_SIZE);
        cache->keys[base + oldest_index].time_last_requested = cur_time;
        found = cache->keys[base + oldest_index].shared_key;
    }

    return found;
}

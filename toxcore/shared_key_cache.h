/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2022-2026 The TokTok team.
 */

#ifndef C_TOXCORE_TOXCORE_SHARED_KEY_CACHE_H
#define C_TOXCORE_TOXCORE_SHARED_KEY_CACHE_H

#include <stdint.h>     // uint*_t

#include "attributes.h"
#include "crypto_core.h"
#include "logger.h"
#include "mem.h"
#include "mono_time.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * This implements a cache for shared keys, since key generation is expensive.
 */

typedef struct Shared_Key_Cache Shared_Key_Cache;

/**
 * @brief Deletes the cache and frees all resources.
 * @param cache Cache to delete or nullptr.
 */
void shared_key_cache_free(Shared_Key_Cache *TOX_OWNED _Nullable cache);

/**
 * @brief Initializes a new shared key cache.
 */
Shared_Key_Cache *TOX_OWNED _Nullable shared_key_cache_new(
    const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time, const Memory *_Nonnull mem, const Memory *_Nonnull secure_mem,
    const uint8_t self_secret_key[_Nonnull CRYPTO_SECRET_KEY_SIZE], uint64_t timeout, uint8_t keys_per_slot);

/**
 * @brief Looks up a key from the cache or computes it if it didn't exist yet.
 */
const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(CRYPTO_SHARED_KEY_SIZE) shared_key_cache_lookup(
    Shared_Key_Cache *_Nonnull cache, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
    const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_SHARED_KEY_CACHE_H */

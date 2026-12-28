/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2022-2026 The TokTok team.
 */

#ifndef C_TOXCORE_TOXCORE_RNG_H
#define C_TOXCORE_TOXCORE_RNG_H

#include <stdint.h>

#include "attributes.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef void random_bytes_cb(uint8_t *_Nonnull TOX_COUNTED_BY(length) bytes, uint32_t length);

typedef uint32_t random_uniform_cb(uint32_t upper_bound);

typedef struct Random_Funcs {
    random_bytes_cb *_Nonnull bytes_callback;
    random_uniform_cb *_Nonnull uniform_callback;
} Random_Funcs;

typedef struct Random {
    const Random_Funcs *TOX_STATIC _Nonnull funcs;
} Random;

void rng_bytes(const Random *_Nonnull rng, uint8_t *_Nonnull TOX_COUNTED_BY(length) bytes, uint32_t length);
uint32_t rng_uniform(const Random *_Nonnull rng, uint32_t upper_bound);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_RNG_H */

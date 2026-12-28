/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2022-2026 The TokTok team.
 */
#include "os_random.h"

#include <sodium.h>
#include <stdbool.h>

#include "attributes.h"
#include "ccompat.h"
#include "rng.h"

static void os_random_bytes(uint8_t *_Nonnull TOX_COUNTED_BY(length) bytes, uint32_t length)
{
    randombytes(bytes, length);
}

static uint32_t os_random_uniform(uint32_t upper_bound)
{
    return randombytes_uniform(upper_bound);
}

static const Random_Funcs os_random_funcs = {
    os_random_bytes,
    os_random_uniform,
};

const Random os_random_obj = {&os_random_funcs};

const Random *TOX_STATIC os_random(void)
{
#ifdef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
    if ((true)) {
        return nullptr;
    }
#endif /* FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION */
    if (sodium_init() == -1) {
        return nullptr;
    }
    return &os_random_obj;
}

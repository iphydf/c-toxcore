/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2026 The TokTok team.
 */

#include "os_secure_memory.h"

#include <sodium.h>

#include "os_memory.h"

static const Memory os_secure_memory_obj = {true};

const Memory *TOX_STATIC os_secure_memory(void)
{
#if defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)
    return os_memory();
#else
    (void)sodium_init();
    return &os_secure_memory_obj;
#endif /* FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION */
}

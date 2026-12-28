/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2022-2026 The TokTok team.
 */
#include "os_memory.h"

const Memory os_memory_obj = {false};

const Memory *TOX_STATIC os_memory(void)
{
    return &os_memory_obj;
}

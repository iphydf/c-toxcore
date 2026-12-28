/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013 Tox project.
 */

#include "mem.h"

bool mem_is_secure(const Memory *mem)
{
    return mem->is_secure;
}

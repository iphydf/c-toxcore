/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013 Tox project.
 */

/**
 * Memory allocation and deallocation functions.
 *
 * In Safe C mode, allocations map directly to standard `calloc`/`realloc`/`free`
 * so the compiler tracks `_Owned` lifetimes and zero-initialisation for structs
 * containing pointers without any `__unsafe` allocator wrappers.
 */
#ifndef C_TOXCORE_TOXCORE_MEM_H
#define C_TOXCORE_TOXCORE_MEM_H

#include <stdbool.h>
#include <stdint.h>     // uint*_t
#include <stdlib.h>

#include "attributes.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct Memory {
    bool is_secure;
} Memory;

bool mem_is_secure(const Memory *_Nonnull mem);

#define mem_alloc(mem, size) calloc(1, (size))
#define mem_valloc(mem, nmemb, size) calloc((nmemb), (size))
#define mem_balloc(mem, size) calloc(1, (size))
#define mem_brealloc(mem, ptr, new_size) realloc((ptr), (new_size))
#define mem_vrealloc(mem, ptr, nmemb, size) realloc((ptr), (size_t)(nmemb) * (size_t)(size))
#define mem_delete(mem, ptr) free((ptr))

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_MEM_H */

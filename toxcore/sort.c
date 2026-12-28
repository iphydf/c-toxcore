/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2023-2026 The TokTok team.
 */

#include "sort.h"

#include "ccompat.h"

typedef struct Sort_U32_Ctx {
    uint8_t unused;
} Sort_U32_Ctx;

static bool sort_u32_less(const Sort_U32_Ctx *_Nonnull ctx, const uint32_t *_Nonnull a, const uint32_t *_Nonnull b)
{
    (void)ctx;
    return *a < *b;
}

TOX_DEFINE_MERGE_SORT(u32_impl, uint32_t, Sort_U32_Ctx, sort_u32_less)

bool merge_sort_u32(uint32_t *TOX_COUNTED_BY(arr_count) arr, uint32_t arr_count)
{
    const Sort_U32_Ctx ctx = {0};
    return u32_impl_merge_sort(arr, arr_count, &ctx);
}

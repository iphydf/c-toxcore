/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2023-2026 The TokTok team.
 */

#ifndef C_TOXCORE_TOXCORE_SORT_H
#define C_TOXCORE_TOXCORE_SORT_H

#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>

#include "attributes.h"

#ifdef __cplusplus
extern "C" {
#endif

#define TOX_INSERTION_SORT_MAX 24U

/**
 * Defines a type-safe, zero-unsafe bottom-up merge sort for element type `T`
 * with context type `CTX_T` and comparator `LESS_FN(ctx, &a, &b)`.
 */
#define TOX_DEFINE_MERGE_SORT(PREFIX, T, CTX_T, LESS_FN)                                              \
    static void PREFIX##_merge_back(T *_Nonnull TOX_COUNTED_BY(arr_count) arr, uint32_t arr_count,    \
                                    const T *_Nonnull TOX_COUNTED_BY(l_count) l_arr, uint32_t l_count,\
                                    const T *_Nonnull TOX_COUNTED_BY(r_count) r_arr, uint32_t r_count,\
                                    uint32_t left_start, const CTX_T *_Nonnull ctx)                   \
    {                                                                                                 \
        (void)arr_count;                                                                              \
        uint32_t li = 0;                                                                              \
        uint32_t ri = 0;                                                                              \
        uint32_t k = left_start;                                                                      \
        while (li < l_count && ri < r_count) {                                                        \
            if (LESS_FN(ctx, &r_arr[ri], &l_arr[li])) {                                               \
                arr[k] = r_arr[ri];                                                                   \
                ++ri;                                                                                 \
            } else {                                                                                  \
                arr[k] = l_arr[li];                                                                   \
                ++li;                                                                                 \
            }                                                                                         \
            ++k;                                                                                      \
        }                                                                                             \
        while (li < l_count) {                                                                        \
            arr[k] = l_arr[li];                                                                       \
            ++li;                                                                                     \
            ++k;                                                                                      \
        }                                                                                             \
        while (ri < r_count) {                                                                        \
            arr[k] = r_arr[ri];                                                                       \
            ++ri;                                                                                     \
            ++k;                                                                                      \
        }                                                                                             \
    }                                                                                                 \
    static void PREFIX##_merge(T *_Nonnull TOX_COUNTED_BY(arr_count) arr, uint32_t arr_count,         \
                               uint32_t left_start, uint32_t mid, uint32_t right_end,                 \
                               T *_Nonnull TOX_COUNTED_BY(tmp_count) tmp, uint32_t tmp_count,         \
                               const CTX_T *_Nonnull ctx)                                             \
    {                                                                                                 \
        (void)tmp_count;                                                                              \
        const uint32_t l_count = mid - left_start;                                                    \
        const uint32_t r_count = right_end - mid;                                                     \
        for (uint32_t i = 0; i < l_count; ++i) {                                                      \
            tmp[i] = arr[left_start + i];                                                             \
        }                                                                                             \
        for (uint32_t j = 0; j < r_count; ++j) {                                                      \
            tmp[l_count + j] = arr[mid + j];                                                          \
        }                                                                                             \
        PREFIX##_merge_back(arr, arr_count, tmp, l_count, tmp + l_count, r_count, left_start, ctx);   \
    }                                                                                                 \
    static void PREFIX##_insertion_sort(T *_Nonnull TOX_COUNTED_BY(arr_count) arr, uint32_t arr_count,\
                                        const CTX_T *_Nonnull ctx)                                    \
    {                                                                                                 \
        for (uint32_t i = 1; i < arr_count; ++i) {                                                    \
            const T key = arr[i];                                                                     \
            uint32_t j = i;                                                                           \
            while (j > 0 && LESS_FN(ctx, &key, &arr[j - 1])) {                                        \
                arr[j] = arr[j - 1];                                                                  \
                --j;                                                                                  \
            }                                                                                         \
            arr[j] = key;                                                                             \
        }                                                                                             \
    }                                                                                                 \
    static void PREFIX##_merge_sort_with_buf(T *_Nonnull TOX_COUNTED_BY(arr_count) arr,               \
                                             uint32_t arr_count,                                      \
                                             T *_Nonnull TOX_COUNTED_BY(tmp_count) tmp,               \
                                             uint32_t tmp_count,                                      \
                                             const CTX_T *_Nonnull ctx)                               \
    {                                                                                                 \
        if (arr_count < 2) {                                                                          \
            return;                                                                                   \
        }                                                                                             \
        if (arr_count <= TOX_INSERTION_SORT_MAX) {                                                    \
            PREFIX##_insertion_sort(arr, arr_count, ctx);                                             \
            return;                                                                                   \
        }                                                                                             \
        for (uint32_t curr_size = 1; curr_size < arr_count; curr_size *= 2) {                         \
            for (uint32_t left_start = 0; left_start + curr_size < arr_count;                         \
                 left_start += 2 * curr_size) {                                                       \
                const uint32_t mid = left_start + curr_size;                                          \
                const uint32_t right_end =                                                            \
                    left_start + 2 * curr_size < arr_count ? left_start + 2 * curr_size : arr_count;  \
                PREFIX##_merge(arr, arr_count, left_start, mid, right_end, tmp, tmp_count, ctx);      \
            }                                                                                         \
        }                                                                                             \
    }                                                                                                 \
    static bool PREFIX##_merge_sort(T *_Nonnull TOX_COUNTED_BY(arr_count) arr, uint32_t arr_count,    \
                                    const CTX_T *_Nonnull ctx)                                        \
    {                                                                                                 \
        if (arr_count < 2) {                                                                          \
            return true;                                                                              \
        }                                                                                             \
        if (arr_count <= TOX_INSERTION_SORT_MAX) {                                                    \
            PREFIX##_insertion_sort(arr, arr_count, ctx);                                             \
            return true;                                                                              \
        }                                                                                             \
        T *_Nullable tmp = (T *)calloc(arr_count, sizeof(T));                                         \
        if (tmp == nullptr) {                                                                         \
            return false;                                                                             \
        }                                                                                             \
        PREFIX##_merge_sort_with_buf(arr, arr_count, tmp, arr_count, ctx);                            \
        free(tmp);                                                                                    \
        return true;                                                                                  \
    }

bool merge_sort_u32(uint32_t *_Nonnull TOX_COUNTED_BY(arr_count) arr, uint32_t arr_count);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_SORT_H */

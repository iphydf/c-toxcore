/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2014 Tox project.
 */

#ifndef C_TOXCORE_TOXCORE_LIST_H
#define C_TOXCORE_TOXCORE_LIST_H

#include <stdbool.h>
#include <stddef.h>  // size_t
#include <stdint.h>

#include "attributes.h"
#include "mem.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef int bs_list_cmp_cb(const uint8_t *_Nonnull TOX_COUNTED_BY(size) a, const uint8_t *_Nonnull TOX_COUNTED_BY(size) b, size_t size);

typedef struct BS_List {
    uint32_t n; // number of elements
    uint32_t capacity; // number of elements memory is allocated for
    uint32_t element_size; // size of the elements
    uint32_t data_bytes; // capacity * element_size
    uint8_t *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(data_bytes) data; // array of elements
    int *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(capacity) ids; // array of element ids
    bs_list_cmp_cb *_Nullable cmp_callback;
} BS_List;

/** @brief Initialize a zero-initialized list. */
int bs_list_init(BS_List *_Nonnull list, const Memory *_Nonnull mem, uint32_t element_size, uint32_t initial_capacity, bs_list_cmp_cb *_Nonnull cmp_callback);

/** Free a list initiated with bs_list_init */
void bs_list_free(BS_List *TOX_EMPTIES _Nonnull list);

/** @brief Retrieve the id of an element in the list */
int bs_list_find(const BS_List *_Nonnull list, const uint8_t *_Nonnull TOX_COUNTED_BY(data_size) data, uint32_t data_size);

/** @brief Add an element with associated id to the list */
bool bs_list_add(BS_List *_Nonnull list, const uint8_t *_Nonnull TOX_COUNTED_BY(data_size) data, uint32_t data_size, int id);

/** @brief Remove element from the list */
bool bs_list_remove(BS_List *_Nonnull list, const uint8_t *_Nonnull TOX_COUNTED_BY(data_size) data, uint32_t data_size, int id);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_LIST_H */

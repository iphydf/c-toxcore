/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2014 Tox project.
 */

/**
 * Simple struct with functions to create a list which associates ids with data
 * - Allows for finding ids associated with data such as IPs or public keys in a short time
 * - Should only be used if there are relatively few add/remove calls to the list
 */
#include "list.h"

#include <assert.h>
#include <stdbool.h>
#include <string.h>

#include "attributes.h"
#include "ccompat.h"
#include "mem.h"

/** @brief Find data in list.
 *
 * @param index Where data is, or where it would go.
 *
 * @return true if data is in the list.
 */
static bool find(const BS_List *_Nonnull list, const void *_Nonnull data, uint32_t *_Nonnull index)
{
    // The elements before `lo` are less than data, those from `hi` on are
    // greater.
    uint32_t lo = 0;
    uint32_t hi = list->n;

    while (lo < hi) {
        const uint32_t mid = lo + (hi - lo) / 2;
        const int r = list->cmp_callback(data, list->data + list->element_size * mid, list->element_size);

        if (r == 0) {
            *index = mid;
            return true;
        }

        if (r > 0) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }

    *index = lo;
    return false;
}

/**
 * Resizes the list to hold new_size elements, which isn't 0.
 *
 * @return true on success.
 */
static bool resize(BS_List *_Nonnull list, uint32_t new_size)
{
    assert(new_size > 0);

    uint8_t *data = (uint8_t *)mem_vrealloc(list->mem, list->data, new_size, list->element_size);

    if (data == nullptr) {
        return false;
    }

    list->data = data;

    int *ids = (int *)mem_vrealloc(list->mem, list->ids, new_size, sizeof(int));

    if (ids == nullptr) {
        // The elements may have been shrunk: there's room for no more.
        if (new_size < list->capacity) {
            list->capacity = new_size;
        }

        return false;
    }

    list->ids = ids;
    list->capacity = new_size;

    return true;
}

int bs_list_init(BS_List *list, const Memory *mem, uint32_t element_size, uint32_t initial_capacity, bs_list_cmp_cb *cmp_callback)
{
    list->mem = mem;

    // set initial values
    list->n = 0;
    list->element_size = element_size;
    list->capacity = 0;
    list->data = nullptr;
    list->ids = nullptr;
    list->cmp_callback = cmp_callback;

    if (initial_capacity != 0) {
        if (!resize(list, initial_capacity)) {
            return 0;
        }
    }

    return 1;
}

void bs_list_free(BS_List *list)
{
    if (list == nullptr) {
        return;
    }

    // free both arrays
    mem_delete(list->mem, list->data);
    list->data = nullptr;

    mem_delete(list->mem, list->ids);
    list->ids = nullptr;

    list->n = 0;
    list->capacity = 0;
}

int bs_list_find(const BS_List *list, const void *data)
{
    uint32_t i;

    if (!find(list, data, &i)) {
        return -1;
    }

    return list->ids[i];
}

bool bs_list_add(BS_List *list, const void *data, uint32_t data_size, int id)
{
    if (data_size < list->element_size) {
        return false;
    }

    uint32_t i;

    if (find(list, data, &i)) {
        // already in list
        return false;
    }

    if (list->n >= INT32_MAX) {
        // Keeps the new capacity below from wrapping.
        return false;
    }

    // increase the size of the arrays if needed
    if (list->n == list->capacity) {
        // 1.5 * n + 1
        const uint32_t new_capacity = list->n + list->n / 2 + 1;

        if (!resize(list, new_capacity)) {
            return false;
        }
    }

    // insert data to element array
    assert(list->data != nullptr);
    memmove(list->data + (i + 1) * list->element_size, list->data + i * list->element_size,
            (list->n - i) * list->element_size);
    memcpy(list->data + i * list->element_size, data, list->element_size);

    // insert id to id array
    memmove(&list->ids[i + 1], &list->ids[i], (list->n - i) * sizeof(int));
    list->ids[i] = id;

    // increase n
    ++list->n;

    return true;
}

bool bs_list_remove(BS_List *list, const void *data, int id)
{
    uint32_t i;

    if (!find(list, data, &i)) {
        return false;
    }

    if (list->ids[i] != id) {
        // this should never happen
        return false;
    }

    // decrease the size of the arrays if needed
    if (list->n < list->capacity / 2) {
        // Where it fails, the list keeps the arrays it has.
        resize(list, list->capacity / 2);
    }

    --list->n;

    memmove(list->data + i * list->element_size, list->data + (i + 1) * list->element_size,
            (list->n - i) * list->element_size);
    memmove(&list->ids[i], &list->ids[i + 1], (list->n - i) * sizeof(int));

    return true;
}

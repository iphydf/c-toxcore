/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2014 Tox project.
 */

#include "list.h"

#include <assert.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "attributes.h"
#include "ccompat.h"
#include "mem.h"

static bool find(const BS_List *_Nonnull list, const uint8_t *_Nonnull TOX_COUNTED_BY(data_size) data, uint32_t data_size, uint32_t *_Nonnull index)
{
    if (list->n == 0 || list->data == nullptr || list->cmp_callback == nullptr || data_size < list->element_size) {
        *index = 0;
        return false;
    }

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

static bool resize(BS_List *_Nonnull list, uint32_t new_size)
{
    assert(new_size > 0);
    if (list->element_size != 0 && new_size > UINT32_MAX / list->element_size) {
        return false;
    }
    const uint32_t new_bytes = new_size * list->element_size;

    uint8_t *new_data = (uint8_t *)calloc(new_bytes > 0 ? new_bytes : 1, 1);
    if (new_data == nullptr) {
        return false;
    }

    int *new_ids = (int *)calloc(new_size, sizeof(int));
    if (new_ids == nullptr) {
        free(new_data);
        return false;
    }

    const uint32_t copy_n = list->n < new_size ? list->n : new_size;
    if (copy_n > 0 && list->data != nullptr && list->ids != nullptr) {
        memcpy(new_data, list->data, (size_t)copy_n * list->element_size);
        memcpy(new_ids, list->ids, (size_t)copy_n * sizeof(int));
    }

    uint8_t *_Nullable old_data = TOX_TAKE(list->data);
    int *_Nullable old_ids = TOX_TAKE(list->ids);

    TOX_SET(list->data, list->data_bytes, new_data, new_bytes);
    TOX_SET(list->ids, list->capacity, new_ids, new_size);

    free(old_data);
    free(old_ids);

    return true;
}

int bs_list_init(BS_List *list, const Memory *mem, uint32_t element_size, uint32_t initial_capacity, bs_list_cmp_cb *cmp_callback)
{
    (void)mem;
    bs_list_free(list);

    list->n = 0;
    list->element_size = element_size;
    list->cmp_callback = cmp_callback;

    if (initial_capacity != 0) {
        if (!resize(list, initial_capacity)) {
            return 0;
        }
    }

    return 1;
}

void bs_list_free(BS_List *TOX_EMPTIES list)
{
    uint8_t *_Nullable old_data = TOX_TAKE(list->data);
    int *_Nullable old_ids = TOX_TAKE(list->ids);
    TOX_SET(list->data, list->data_bytes, nullptr, 0);
    TOX_SET(list->ids, list->capacity, nullptr, 0);
    list->n = 0;

    free(old_data);
    free(old_ids);
}

int bs_list_find(const BS_List *list, const uint8_t *TOX_COUNTED_BY(data_size) data, uint32_t data_size)
{
    uint32_t i = 0;

    if (!find(list, data, data_size, &i) || list->ids == nullptr) {
        return -1;
    }

    return list->ids[i];
}

bool bs_list_add(BS_List *list, const uint8_t *TOX_COUNTED_BY(data_size) data, uint32_t data_size, int id)
{
    if (data_size < list->element_size) {
        return false;
    }

    uint32_t i = 0;

    if (find(list, data, data_size, &i)) {
        return false;
    }

    if (list->n >= INT32_MAX) {
        return false;
    }

    if (list->n == list->capacity) {
        const uint32_t new_capacity = list->n + list->n / 2 + 1;

        if (!resize(list, new_capacity)) {
            return false;
        }
    }

    if (list->data == nullptr || list->ids == nullptr) {
        return false;
    }

    memmove(list->data + (i + 1) * list->element_size, list->data + i * list->element_size,
            (list->n - i) * list->element_size);
    memcpy(list->data + i * list->element_size, data, list->element_size);

    memmove(&list->ids[i + 1], &list->ids[i], (list->n - i) * sizeof(int));
    list->ids[i] = id;

    ++list->n;

    return true;
}

bool bs_list_remove(BS_List *list, const uint8_t *TOX_COUNTED_BY(data_size) data, uint32_t data_size, int id)
{
    uint32_t i = 0;

    if (!find(list, data, data_size, &i)) {
        return false;
    }

    if (list->ids == nullptr || list->data == nullptr || list->ids[i] != id) {
        return false;
    }

    if (list->n < list->capacity / 2 && list->capacity / 2 > 0) {
        resize(list, list->capacity / 2);
    }

    if (list->ids == nullptr || list->data == nullptr) {
        return false;
    }

    --list->n;

    memmove(list->data + i * list->element_size, list->data + (i + 1) * list->element_size,
            (list->n - i) * list->element_size);
    memmove(&list->ids[i], &list->ids[i + 1], (list->n - i) * sizeof(int));

    return true;
}

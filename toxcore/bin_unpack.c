/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2022-2026 The TokTok team.
 */

#include "bin_unpack.h"

#include <stdlib.h>
#include <string.h>

#include "ccompat.h"

Bin_Unpack bin_unpack_new(const uint8_t *TOX_COUNTED_BY(buf_size) buf, uint32_t buf_size)
{
    return cmp_reader_init(buf, buf_size);
}

bool bin_unpack_array(Bin_Unpack *bu, uint32_t *size)
{
    return cmp_read_array(bu, size) && *size <= cmp_reader_remaining(bu);
}

bool bin_unpack_array_fixed(Bin_Unpack *bu, uint32_t required_size, uint32_t *actual_size)
{
    uint32_t size = 0;
    const bool success = cmp_read_array(bu, &size) && size == required_size;
    if (actual_size != nullptr) {
        *actual_size = size;
    }
    return success;
}

bool bin_unpack_bool(Bin_Unpack *bu, bool *val)
{
    return cmp_read_bool(bu, val);
}

bool bin_unpack_u08(Bin_Unpack *bu, uint8_t *val)
{
    return cmp_read_uchar(bu, val);
}

bool bin_unpack_u16(Bin_Unpack *bu, uint16_t *val)
{
    return cmp_read_ushort(bu, val);
}

bool bin_unpack_u32(Bin_Unpack *bu, uint32_t *val)
{
    return cmp_read_uint(bu, val);
}

bool bin_unpack_u64(Bin_Unpack *bu, uint64_t *val)
{
    return cmp_read_ulong(bu, val);
}

bool bin_unpack_nil(Bin_Unpack *bu)
{
    return cmp_read_nil(bu);
}

bool bin_unpack_bin(Bin_Unpack *bu, Bin_Unpack_Bytes *out)
{
    uint32_t bin_size = 0;
    if (!bin_unpack_bin_size(bu, &bin_size) || bin_size > cmp_reader_remaining(bu)) {
        return false;
    }

    if (bin_size == 0) {
        uint8_t *old = TOX_TAKE(out->data);
        TOX_SET(out->data, out->length, nullptr, 0);
        free(old);
        return true;
    }

    uint8_t *const data = (uint8_t *)calloc(bin_size, 1);
    if (data == nullptr) {
        return false;
    }

    if (!bin_unpack_bin_b(bu, data, bin_size)) {
        free(data);
        return false;
    }

    uint8_t *old = TOX_TAKE(out->data);
    TOX_SET(out->data, out->length, data, bin_size);
    free(old);
    return true;
}

bool bin_unpack_str(Bin_Unpack *bu, Bin_Unpack_Str *out)
{
    uint32_t str_size = 0;
    if (!cmp_read_str_size(bu, &str_size) || str_size > cmp_reader_remaining(bu)) {
        return false;
    }

    if (str_size == UINT32_MAX) {
        return false;
    }

    const uint32_t alloc_len = str_size + 1U;
    uint8_t *const raw = (uint8_t *)calloc(alloc_len, 1);
    if (raw == nullptr) {
        return false;
    }

    if (str_size > 0) {
        if (!bin_unpack_bin_b(bu, raw, str_size)) {
            free(raw);
            return false;
        }
    }

    raw[str_size] = 0;
    char *const str = (char *)calloc(alloc_len, 1);
    if (str == nullptr) {
        free(raw);
        return false;
    }
    memcpy(str, raw, alloc_len);
    free(raw);

    char *old = TOX_TAKE(out->data);
    TOX_SET(out->data, out->alloc_len, str, alloc_len);
    out->length = str_size;
    free(old);
    return true;
}

bool bin_unpack_bin_max(Bin_Unpack *bu, uint8_t *TOX_COUNTED_BY(max_data_length) data, uint16_t max_data_length, uint16_t *data_length_ptr)
{
    uint32_t bin_size = 0;
    if (!bin_unpack_bin_size(bu, &bin_size) || bin_size > max_data_length) {
        return false;
    }

    *data_length_ptr = (uint16_t)bin_size;

    return bin_unpack_bin_b(bu, data, bin_size);
}

bool bin_unpack_bin_fixed(Bin_Unpack *bu, uint8_t *TOX_COUNTED_BY(data_length) data, uint32_t data_length)
{
    uint32_t bin_size = 0;
    if (!bin_unpack_bin_size(bu, &bin_size) || bin_size != data_length) {
        return false;
    }

    return bin_unpack_bin_b(bu, data, bin_size);
}

bool bin_unpack_bin_size(Bin_Unpack *bu, uint32_t *size)
{
    return cmp_read_bin_size(bu, size);
}

bool bin_unpack_u08_b(Bin_Unpack *bu, uint8_t *val)
{
    return bin_unpack_bin_b(bu, val, 1);
}

bool bin_unpack_u16_b(Bin_Unpack *bu, uint16_t *val)
{
    uint8_t hi = 0;
    uint8_t lo = 0;
    if (!(bin_unpack_u08_b(bu, &hi)
            && bin_unpack_u08_b(bu, &lo))) {
        return false;
    }
    *val = (uint16_t)(((uint16_t)hi << 8) | lo);
    return true;
}

bool bin_unpack_u32_b(Bin_Unpack *bu, uint32_t *val)
{
    uint16_t hi = 0;
    uint16_t lo = 0;
    if (!(bin_unpack_u16_b(bu, &hi)
            && bin_unpack_u16_b(bu, &lo))) {
        return false;
    }
    *val = ((uint32_t)hi << 16) | lo;
    return true;
}

bool bin_unpack_u64_b(Bin_Unpack *bu, uint64_t *val)
{
    uint32_t hi = 0;
    uint32_t lo = 0;
    if (!(bin_unpack_u32_b(bu, &hi)
            && bin_unpack_u32_b(bu, &lo))) {
        return false;
    }
    *val = ((uint64_t)hi << 32) | lo;
    return true;
}

bool bin_unpack_bin_b(Bin_Unpack *bu, uint8_t *TOX_COUNTED_BY_OR_NULL(length) data, uint32_t length)
{
    return cmp_read_raw(bu, data, length);
}

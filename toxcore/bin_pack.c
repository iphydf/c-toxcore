/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2022-2026 The TokTok team.
 */

#include "bin_pack.h"

#include "ccompat.h"

Bin_Pack bin_pack_new_buf(uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(buf_size) buf, uint32_t buf_size)
{
    return cmp_writer_init(buf, buf_size);
}

uint32_t bin_pack_pos(const Bin_Pack *bp)
{
    return bp->pos;
}

bool bin_pack_array(Bin_Pack *bp, uint32_t size)
{
    return cmp_write_array(bp, size);
}

bool bin_pack_bool(Bin_Pack *bp, bool val)
{
    return cmp_write_bool(bp, val);
}

bool bin_pack_u08(Bin_Pack *bp, uint8_t val)
{
    return cmp_write_uinteger(bp, val);
}

bool bin_pack_u16(Bin_Pack *bp, uint16_t val)
{
    return cmp_write_uinteger(bp, val);
}

bool bin_pack_u32(Bin_Pack *bp, uint32_t val)
{
    return cmp_write_uinteger(bp, val);
}

bool bin_pack_u64(Bin_Pack *bp, uint64_t val)
{
    return cmp_write_uinteger(bp, val);
}

bool bin_pack_bin(Bin_Pack *bp, const uint8_t *TOX_COUNTED_BY_OR_NULL(length) data, uint32_t length)
{
    if (length == 0) {
        return cmp_write_bin_marker(bp, 0);
    }

    if (data == nullptr) {
        return false;
    }

    return cmp_write_bin(bp, data, length);
}

bool bin_pack_str(Bin_Pack *bp, const char *TOX_COUNTED_BY_OR_NULL(length) data, uint32_t length)
{
    if (length == 0) {
        return cmp_write_str_marker(bp, 0);
    }

    if (data == nullptr) {
        return false;
    }

    return cmp_write_str(bp, data, length);
}

bool bin_pack_nil(Bin_Pack *bp)
{
    return cmp_write_nil(bp);
}

bool bin_pack_bin_marker(Bin_Pack *bp, uint32_t size)
{
    return cmp_write_bin_marker(bp, size);
}

bool bin_pack_u08_b(Bin_Pack *bp, uint8_t val)
{
    return cmp_write_raw(bp, &val, 1);
}

bool bin_pack_u16_b(Bin_Pack *bp, uint16_t val)
{
    return bin_pack_u08_b(bp, (uint8_t)((val >> 8) & 0xffU))
           && bin_pack_u08_b(bp, (uint8_t)(val & 0xffU));
}

bool bin_pack_u32_b(Bin_Pack *bp, uint32_t val)
{
    return bin_pack_u16_b(bp, (uint16_t)((val >> 16) & 0xffffU))
           && bin_pack_u16_b(bp, (uint16_t)(val & 0xffffU));
}

bool bin_pack_u64_b(Bin_Pack *bp, uint64_t val)
{
    return bin_pack_u32_b(bp, (uint32_t)((val >> 32) & 0xffffffffU))
           && bin_pack_u32_b(bp, (uint32_t)(val & 0xffffffffU));
}

bool bin_pack_bin_b(Bin_Pack *bp, const uint8_t *TOX_COUNTED_BY_OR_NULL(length) data, uint32_t length)
{
    if (length > 0 && data == nullptr) {
        return false;
    }

    return cmp_write_raw(bp, data, length);
}

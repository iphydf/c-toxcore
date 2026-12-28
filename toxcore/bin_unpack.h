/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2022-2026 The TokTok team.
 */

#ifndef C_TOXCORE_TOXCORE_BIN_UNPACK_H
#define C_TOXCORE_TOXCORE_BIN_UNPACK_H

#include <stdbool.h>
#include <stdint.h>

#include "../third_party/cmp/cmp.h"
#include "attributes.h"
#include "mem.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cmp_reader_t Bin_Unpack;

Bin_Unpack bin_unpack_new(const uint8_t *_Nonnull TOX_COUNTED_BY(buf_size) buf, uint32_t buf_size);

bool bin_unpack_array(Bin_Unpack *_Nonnull bu, uint32_t *_Nonnull size);
bool bin_unpack_array_fixed(Bin_Unpack *_Nonnull bu, uint32_t required_size, uint32_t *_Nullable actual_size);
bool bin_unpack_bool(Bin_Unpack *_Nonnull bu, bool *_Nonnull val);
bool bin_unpack_u08(Bin_Unpack *_Nonnull bu, uint8_t *_Nonnull val);
bool bin_unpack_u16(Bin_Unpack *_Nonnull bu, uint16_t *_Nonnull val);
bool bin_unpack_u32(Bin_Unpack *_Nonnull bu, uint32_t *_Nonnull val);
bool bin_unpack_u64(Bin_Unpack *_Nonnull bu, uint64_t *_Nonnull val);
bool bin_unpack_nil(Bin_Unpack *_Nonnull bu);

typedef struct Bin_Unpack_Bytes {
    uint8_t *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(length) data;
    uint32_t length;
} Bin_Unpack_Bytes;

typedef struct Bin_Unpack_Str {
    char *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(alloc_len) data;
    uint32_t length;
    uint32_t alloc_len;
} Bin_Unpack_Str;

bool bin_unpack_bin(Bin_Unpack *_Nonnull bu, Bin_Unpack_Bytes *_Nonnull out);
bool bin_unpack_str(Bin_Unpack *_Nonnull bu, Bin_Unpack_Str *_Nonnull out);

bool bin_unpack_bin_max(Bin_Unpack *_Nonnull bu, uint8_t *_Nonnull TOX_COUNTED_BY(max_data_length) data, uint16_t max_data_length, uint16_t *_Nonnull data_length_ptr);
bool bin_unpack_bin_fixed(Bin_Unpack *_Nonnull bu, uint8_t *_Nonnull TOX_COUNTED_BY(data_length) data, uint32_t data_length);

bool bin_unpack_bin_size(Bin_Unpack *_Nonnull bu, uint32_t *_Nonnull size);
bool bin_unpack_u08_b(Bin_Unpack *_Nonnull bu, uint8_t *_Nonnull val);
bool bin_unpack_u16_b(Bin_Unpack *_Nonnull bu, uint16_t *_Nonnull val);
bool bin_unpack_u32_b(Bin_Unpack *_Nonnull bu, uint32_t *_Nonnull val);
bool bin_unpack_u64_b(Bin_Unpack *_Nonnull bu, uint64_t *_Nonnull val);
bool bin_unpack_bin_b(Bin_Unpack *_Nonnull bu, uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data, uint32_t length);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_BIN_UNPACK_H */

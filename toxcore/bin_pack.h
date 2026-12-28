/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2022-2026 The TokTok team.
 */

#ifndef C_TOXCORE_TOXCORE_BIN_PACK_H
#define C_TOXCORE_TOXCORE_BIN_PACK_H

#include <stdbool.h>
#include <stdint.h>

#include "../third_party/cmp/cmp.h"
#include "attributes.h"
#include "logger.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cmp_writer_t Bin_Pack;

Bin_Pack bin_pack_new_buf(uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(buf_size) buf, uint32_t buf_size);
uint32_t bin_pack_pos(const Bin_Pack *_Nonnull bp);

bool bin_pack_array(Bin_Pack *_Nonnull bp, uint32_t size);
bool bin_pack_bool(Bin_Pack *_Nonnull bp, bool val);
bool bin_pack_u08(Bin_Pack *_Nonnull bp, uint8_t val);
bool bin_pack_u16(Bin_Pack *_Nonnull bp, uint16_t val);
bool bin_pack_u32(Bin_Pack *_Nonnull bp, uint32_t val);
bool bin_pack_u64(Bin_Pack *_Nonnull bp, uint64_t val);
bool bin_pack_nil(Bin_Pack *_Nonnull bp);
bool bin_pack_bin(Bin_Pack *_Nonnull bp, const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data, uint32_t length);
bool bin_pack_str(Bin_Pack *_Nonnull bp, const char *_Nullable TOX_COUNTED_BY_OR_NULL(length) data, uint32_t length);

bool bin_pack_bin_marker(Bin_Pack *_Nonnull bp, uint32_t size);
bool bin_pack_u08_b(Bin_Pack *_Nonnull bp, uint8_t val);
bool bin_pack_u16_b(Bin_Pack *_Nonnull bp, uint16_t val);
bool bin_pack_u32_b(Bin_Pack *_Nonnull bp, uint32_t val);
bool bin_pack_u64_b(Bin_Pack *_Nonnull bp, uint64_t val);
bool bin_pack_bin_b(Bin_Pack *_Nonnull bp, const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data, uint32_t length);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_BIN_PACK_H */

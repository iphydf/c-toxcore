/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2020 The TokTok team.
 * Copyright © 2015 Tox project.
 */

/**
 * Packer and unpacker functions for saving and loading groups.
 */

#ifndef C_TOXCORE_TOXCORE_GROUP_PACK_H
#define C_TOXCORE_TOXCORE_GROUP_PACK_H

#include <stdbool.h>
#include <stdint.h>

#include "attributes.h"
#include "bin_pack.h"
#include "bin_unpack.h"
#include "group_common.h"
#include "logger.h"
#include "mem.h"
#include "mono_time.h"
#include "rng.h"

#ifdef __cplusplus
extern "C" {
#endif

void gc_save_pack_group(const GC_Chat *_Nonnull chat, const Logger *_Nonnull log, Bin_Pack *_Nonnull bp);

bool gc_load_unpack_group(GC_Chat *_Nonnull chat, const Logger *_Nonnull log,
                          const Memory *_Nonnull mem, const Memory *_Nonnull secure_mem,
                          const Random *_Nonnull rng, const Mono_Time *_Nonnull mono_time,
                          Bin_Unpack *_Nonnull bu);

bool group_privacy_state_from_int(uint8_t value, Group_Privacy_State *_Nonnull out_enum);
bool group_voice_state_from_int(uint8_t value, Group_Voice_State *_Nonnull out_enum);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_GROUP_PACK_H */

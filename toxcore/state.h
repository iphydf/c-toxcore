/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2014 Tox project.
 */

#ifndef C_TOXCORE_TOXCORE_STATE_H
#define C_TOXCORE_TOXCORE_STATE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "attributes.h"
#include "logger.h"

#ifdef __cplusplus
extern "C" {
#endif

#define STATE_COOKIE_GLOBAL 0x15ed1b1fU
#define STATE_COOKIE_TYPE   0x01ceU

typedef enum State_Type {
    STATE_TYPE_NOSPAMKEYS    = 1,
    STATE_TYPE_DHT           = 2,
    STATE_TYPE_FRIENDS       = 3,
    STATE_TYPE_NAME          = 4,
    STATE_TYPE_STATUSMESSAGE = 5,
    STATE_TYPE_STATUS        = 6,
    STATE_TYPE_GROUPS        = 7,
    STATE_TYPE_TCP_RELAY     = 10,
    STATE_TYPE_PATH_NODE     = 11,
    STATE_TYPE_CONFERENCES   = 20,
    STATE_TYPE_END           = 255,
} State_Type;

typedef enum State_Load_Status {
    STATE_LOAD_STATUS_CONTINUE,
    STATE_LOAD_STATUS_ERROR,
    STATE_LOAD_STATUS_END,
} State_Load_Status;

typedef struct State_Section_Span {
    uint32_t offset;
    uint32_t length;
    uint16_t type;
} State_Section_Span;

/** The size of a section's header: its length, then its cookie and type. */
#define STATE_SECTION_HEADER_SIZE (2U * sizeof(uint32_t))

/**
 * Pull-iterator over serialized state sections.
 * Returns true if a section was read into `out` (and advances `*pos`),
 * or false if at end of stream or on error (sets `*failed = true` on error).
 */
bool state_reader_next(const Logger *_Nonnull log, const uint8_t *_Nonnull TOX_COUNTED_BY(data_len) data,
                       uint32_t data_len, uint16_t cookie_inner, uint32_t *_Nonnull pos,
                       State_Section_Span *_Nonnull out, bool *_Nonnull failed);

size_t state_write_section_header(uint8_t data[_Nonnull STATE_SECTION_HEADER_SIZE],
                                  uint16_t cookie_type, uint32_t len, uint32_t section_type);

uint16_t lendian_to_host16(uint16_t lendian);
uint16_t host_to_lendian16(uint16_t host);

void host_to_lendian_bytes64(uint8_t dest[_Nonnull 8], uint64_t num);
void lendian_bytes_to_host64(uint64_t *_Nonnull dest, const uint8_t lendian[_Nonnull 8]);

void host_to_lendian_bytes32(uint8_t dest[_Nonnull 4], uint32_t num);
void lendian_bytes_to_host32(uint32_t *_Nonnull dest, const uint8_t lendian[_Nonnull 4]);

void host_to_lendian_bytes16(uint8_t dest[_Nonnull 2], uint16_t num);
void lendian_bytes_to_host16(uint16_t *_Nonnull dest, const uint8_t lendian[_Nonnull 2]);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_STATE_H */

/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2014 Tox project.
 */
#include "state.h"

#include <string.h>

#include "ccompat.h"
#include "logger.h"

bool state_reader_next(const Logger *log, const uint8_t *TOX_COUNTED_BY(data_len) data,
                       uint32_t data_len, uint16_t cookie_inner, uint32_t *pos,
                       State_Section_Span *out, bool *failed)
{
    *failed = false;
    const uint32_t size_head = (uint32_t)STATE_SECTION_HEADER_SIZE;

    if (*pos > data_len) {
        *failed = true;
        return false;
    }

    const uint32_t rem = data_len - *pos;
    if (rem == 0) {
        return false;
    }

    if (rem < size_head) {
        LOGGER_ERROR(log, "unparsed data in state file of length %u", rem);
        *failed = true;
        return false;
    }

    uint32_t length_sub = 0;
    lendian_bytes_to_host32(&length_sub, &data[*pos]);

    uint32_t cookie_type = 0;
    lendian_bytes_to_host32(&cookie_type, &data[*pos + sizeof(uint32_t)]);

    const uint32_t payload_offset = *pos + size_head;
    const uint32_t rem_after = data_len - payload_offset;

    if (rem_after < length_sub) {
        LOGGER_ERROR(log, "state file too short: %u < %u", rem_after, length_sub);
        *failed = true;
        return false;
    }

    if (lendian_to_host16((uint16_t)(cookie_type >> 16)) != cookie_inner) {
        LOGGER_ERROR(log, "state file garbled: %04x != %04x", cookie_type >> 16, cookie_inner);
        *failed = true;
        return false;
    }

    out->offset = payload_offset;
    out->length = length_sub;
    out->type = lendian_to_host16((uint16_t)(cookie_type & 0xFFFFU));
    *pos = payload_offset + length_sub;
    return true;
}

size_t state_write_section_header(uint8_t data[STATE_SECTION_HEADER_SIZE],
                                  uint16_t cookie_type, uint32_t len, uint32_t section_type)
{
    host_to_lendian_bytes32(data, len);
    host_to_lendian_bytes32(data + sizeof(uint32_t),
                            ((uint32_t)host_to_lendian16(cookie_type) << 16)
                            | host_to_lendian16((uint16_t)section_type));
    return STATE_SECTION_HEADER_SIZE;
}

uint16_t lendian_to_host16(uint16_t lendian)
{
#ifdef WORDS_BIGENDIAN
    return (uint16_t)((lendian << 8) | (lendian >> 8));
#else
    return lendian;
#endif /* WORDS_BIGENDIAN */
}

uint16_t host_to_lendian16(uint16_t host)
{
    return lendian_to_host16(host);
}

void host_to_lendian_bytes64(uint8_t dest[8], uint64_t num)
{
#ifdef WORDS_BIGENDIAN
    num = ((num << 8) & 0xFF00FF00FF00FF00ULL) | ((num >> 8) & 0x00FF00FF00FF00FFULL);
    num = ((num << 16) & 0xFFFF0000FFFF0000ULL) | ((num >> 16) & 0x0000FFFF0000FFFFULL);
    num = (num << 32) | (num >> 32);
#endif /* WORDS_BIGENDIAN */
    memcpy(dest, &num, sizeof(uint64_t));
}

void lendian_bytes_to_host64(uint64_t *dest, const uint8_t lendian[8])
{
    uint64_t d = 0;
    memcpy(&d, lendian, sizeof(uint64_t));
#ifdef WORDS_BIGENDIAN
    d = ((d << 8) & 0xFF00FF00FF00FF00ULL) | ((d >> 8) & 0x00FF00FF00FF00FFULL);
    d = ((d << 16) & 0xFFFF0000FFFF0000ULL) | ((d >> 16) & 0x0000FFFF0000FFFFULL);
    d = (d << 32) | (d >> 32);
#endif /* WORDS_BIGENDIAN */
    *dest = d;
}

void host_to_lendian_bytes32(uint8_t dest[4], uint32_t num)
{
#ifdef WORDS_BIGENDIAN
    num = ((num << 8) & 0xFF00FF00U) | ((num >> 8) & 0x00FF00FFU);
    num = (num << 16) | (num >> 16);
#endif /* WORDS_BIGENDIAN */
    memcpy(dest, &num, sizeof(uint32_t));
}

void lendian_bytes_to_host32(uint32_t *dest, const uint8_t lendian[4])
{
    uint32_t d = 0;
    memcpy(&d, lendian, sizeof(uint32_t));
#ifdef WORDS_BIGENDIAN
    d = ((d << 8) & 0xFF00FF00U) | ((d >> 8) & 0x00FF00FFU);
    d = (d << 16) | (d >> 16);
#endif /* WORDS_BIGENDIAN */
    *dest = d;
}

void host_to_lendian_bytes16(uint8_t dest[2], uint16_t num)
{
#ifdef WORDS_BIGENDIAN
    num = (uint16_t)((num << 8) | (num >> 8));
#endif /* WORDS_BIGENDIAN */
    memcpy(dest, &num, sizeof(uint16_t));
}

void lendian_bytes_to_host16(uint16_t *dest, const uint8_t lendian[2])
{
    uint16_t d = 0;
    memcpy(&d, lendian, sizeof(uint16_t));
#ifdef WORDS_BIGENDIAN
    d = (uint16_t)((d << 8) | (d >> 8));
#endif /* WORDS_BIGENDIAN */
    *dest = d;
}

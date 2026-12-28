/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2026 The TokTok team.
 */

#ifndef C_TOXCORE_TOXCORE_TOX_MACHINE_H
#define C_TOXCORE_TOXCORE_TOX_MACHINE_H

#include <stdbool.h>
#include <stdint.h>

#include "tox.h"
#include "tox_attributes.h"
#include "tox_options.h"

#ifdef __cplusplus
extern "C" {
#endif

#define TOX_MACHINE_IP_SIZE 16

uint32_t tox_machine_ip_size(void);

typedef uint8_t Tox_Machine_Ip[TOX_MACHINE_IP_SIZE];

typedef struct Tox_Machine Tox_Machine;

typedef void tox_machine_random_cb(uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(bytes_size) bytes,
                                   uint32_t bytes_size, void *_Nullable user_data);

typedef void tox_machine_send_cb(
    const Tox_Machine_Ip _Nonnull ip, uint16_t port,
    const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(packet_length) packet, uint32_t packet_length,
    void *_Nullable user_data);

typedef void tox_machine_open_cb(
    uint32_t stream, const Tox_Machine_Ip _Nonnull ip, uint16_t port, void *_Nullable user_data);

typedef void tox_machine_write_cb(
    uint32_t stream, const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(bytes_length) bytes,
    uint32_t bytes_length, void *_Nullable user_data);

typedef void tox_machine_close_cb(uint32_t stream, void *_Nullable user_data);

Tox_Machine *TOX_OWNED _Nullable tox_machine_new(
    const Tox_Options *_Nullable options, uint64_t now_ms,
    tox_machine_random_cb *_Nullable random_callback, tox_machine_send_cb *_Nullable send_callback,
    tox_machine_open_cb *_Nullable open_callback, tox_machine_write_cb *_Nullable write_callback,
    tox_machine_close_cb *_Nullable close_callback, void *_Nullable user_data,
    Tox_Err_New *_Nullable error);

void tox_machine_kill(Tox_Machine *TOX_OWNED _Nullable machine, void *_Nullable user_data);

Tox *_Nullable tox_machine_get_tox(const Tox_Machine *_Nonnull machine);

void tox_machine_set_time(Tox_Machine *_Nonnull machine, uint64_t now_ms);

void tox_machine_iterate(Tox_Machine *_Nonnull machine, void *_Nullable user_data);

bool tox_machine_receive(
    Tox_Machine *_Nonnull machine, const Tox_Machine_Ip _Nonnull ip, uint16_t port,
    const uint8_t *_Nonnull TOX_COUNTED_BY(packet_length) packet, uint32_t packet_length);

uint32_t tox_machine_accept(Tox_Machine *_Nonnull machine);

bool tox_machine_read(
    Tox_Machine *_Nonnull machine, uint32_t stream,
    const uint8_t *_Nonnull TOX_COUNTED_BY(bytes_length) bytes, uint32_t bytes_length);

void tox_machine_closed(Tox_Machine *_Nonnull machine, uint32_t stream);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_TOX_MACHINE_H */

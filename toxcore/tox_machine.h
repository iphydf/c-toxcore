/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2026 The TokTok team.
 */

/**
 * WARNING: This is an experimental API and is subject to change.
 *
 * Runs a Tox instance without sockets or a clock. The caller sets the time and
 * carries all data between the instance and the network. Tests use this to run
 * many instances on a network in memory and don't need to wait for real time.
 *
 * IP addresses are 16 bytes in network byte order. IPv4 addresses are mapped to
 * IPv6 (`::ffff:1.2.3.4`). Ports are in host byte order.
 *
 * There is no DNS, and LAN discovery finds no network interfaces.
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

/** @brief The size of an IP address in bytes. */
#define TOX_MACHINE_IP_SIZE 16

uint32_t tox_machine_ip_size(void);

typedef uint8_t Tox_Machine_Ip[TOX_MACHINE_IP_SIZE];

typedef struct Tox_Machine Tox_Machine;

/** @brief Fill `bytes` with random bytes. Tox makes its keys and nonces from these. */
typedef void tox_machine_random_cb(uint8_t bytes[_Nullable], uint32_t bytes_size, void *_Nullable user_data);

/** @brief Send a UDP packet. */
typedef void tox_machine_send_cb(
    const Tox_Machine_Ip _Nonnull ip, uint16_t port, const uint8_t packet[_Nullable], uint32_t packet_length,
    void *_Nullable user_data);

/**
 * @brief Open a TCP stream.
 *
 * The machine can write to it immediately. If the connection fails, call
 * `tox_machine_closed`.
 *
 * @param stream The number of the new stream. Each machine counts its own.
 */
typedef void tox_machine_open_cb(
    uint32_t stream, const Tox_Machine_Ip _Nonnull ip, uint16_t port, void *_Nullable user_data);

/** @brief Write to a TCP stream. */
typedef void tox_machine_write_cb(
    uint32_t stream, const uint8_t bytes[_Nullable], uint32_t bytes_length, void *_Nullable user_data);

/** @brief Close a TCP stream. The machine won't use this number again. */
typedef void tox_machine_close_cb(uint32_t stream, void *_Nullable user_data);

/**
 * @brief Create a machine with a new Tox instance.
 *
 * The callbacks must not call the machine or its Tox instance.
 *
 * @param now_ms The time in milliseconds since any fixed point.
 * @param error The error code from `tox_new`.
 *
 * @return NULL on failure. Free the machine with `tox_machine_kill`.
 */
Tox_Machine *_Nullable tox_machine_new(
    const Tox_Options *_Nullable options, uint64_t now_ms,
    tox_machine_random_cb *_Nullable random_callback, tox_machine_send_cb *_Nullable send_callback,
    tox_machine_open_cb *_Nullable open_callback, tox_machine_write_cb *_Nullable write_callback,
    tox_machine_close_cb *_Nullable close_callback, void *_Nullable user_data,
    Tox_Err_New *_Nullable error);

/** @brief Free the machine and the Tox instance. */
void tox_machine_kill(Tox_Machine *_Nullable machine);

/** @brief The Tox instance of this machine. Don't pass it to `tox_kill`. */
Tox *_Nonnull tox_machine_get_tox(const Tox_Machine *_Nonnull machine);

/** @brief Set the time for the next iteration. Earlier timestamps are ignored. */
void tox_machine_set_time(Tox_Machine *_Nonnull machine, uint64_t now_ms);

/**
 * @brief A UDP packet arrived. The next iteration handles it.
 *
 * @return false if the packet was dropped because it's too long, the buffer is
 *   full, or memory allocation failed.
 */
bool tox_machine_receive(
    Tox_Machine *_Nonnull machine, const Tox_Machine_Ip _Nonnull ip, uint16_t port,
    const uint8_t packet[_Nonnull], uint32_t packet_length);

/**
 * @brief Somebody opened a TCP stream to the TCP server of this machine.
 *
 * @return the number of the new stream, or 0 if no TCP server is listening,
 *   there are too many sockets, or memory allocation failed.
 */
uint32_t tox_machine_accept(Tox_Machine *_Nonnull machine);

/**
 * @brief Bytes arrived on a TCP stream. The next iteration handles them.
 *
 * @return false if there is no such stream, the buffer is full, or memory
 *   allocation failed. When the buffer is full, try again after an iteration.
 */
bool tox_machine_read(
    Tox_Machine *_Nonnull machine, uint32_t stream, const uint8_t bytes[_Nonnull], uint32_t bytes_length);

/** @brief The other side closed a TCP stream. */
void tox_machine_closed(Tox_Machine *_Nonnull machine, uint32_t stream);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_TOX_MACHINE_H */

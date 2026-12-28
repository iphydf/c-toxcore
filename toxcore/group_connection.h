/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2020 The TokTok team.
 * Copyright © 2015 Tox project.
 */

/**
 * An implementation of massive text only group chats.
 */

#ifndef C_TOXCORE_TOXCORE_GROUP_CONNECTION_H
#define C_TOXCORE_TOXCORE_GROUP_CONNECTION_H

#include <stdbool.h>
#include <stdint.h>

#include "DHT.h"
#include "Messenger.h"
#include "TCP_connection.h"
#include "attributes.h"
#include "crypto_core.h"
#include "group_common.h"
#include "logger.h"
#include "mem.h"
#include "mono_time.h"
#include "net.h"
#include "network.h"

#ifdef __cplusplus
extern "C" {
#endif

#define GCC_MAX_TCP_SHARED_RELAYS 3U

void gcc_mark_for_deletion(GC_Chat *_Nonnull chat, int peer_number, const Logger *_Nonnull log,
                           Group_Exit_Type type,
                           const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) part_message, uint16_t length);

int gcc_handle_received_message(const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
                                GC_Connection *_Nonnull gconn,
                                const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data, uint16_t length,
                                uint8_t packet_type, uint64_t message_id);

int gcc_handle_packet_fragment(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                               Ev *_Nonnull ev, Tox_Events_State *_Nullable events,
                               GC_Chat *_Nonnull chat, int peer_number,
                               const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) chunk, uint16_t length,
                               uint8_t packet_type, uint64_t message_id);

uint16_t gcc_get_array_index(uint64_t message_id);

bool gcc_handle_ack(const Logger *_Nonnull log, GC_Connection *_Nonnull gconn, uint64_t message_id);

bool gcc_all_acked(const GC_Connection *_Nonnull gconn);

void gcc_set_send_message_id(GC_Connection *_Nonnull gconn, uint64_t id);

void gcc_set_recv_message_id(GC_Connection *_Nonnull gconn, uint64_t id);

bool gcc_ip_port_is_set(const GC_Connection *_Nonnull gconn);

void gcc_set_ip_port(GC_Connection *_Nonnull gconn, const IP_Port *_Nullable ipp);

bool gcc_copy_tcp_relay(const Random *_Nonnull rng, Node_format *_Nonnull tcp_node, const GC_Connection *_Nonnull gconn);

int gcc_save_tcp_relay(const Random *_Nonnull rng, GC_Connection *_Nonnull gconn, const Node_format *_Nonnull tcp_node);

void gcc_check_recv_array(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                          Ev *_Nonnull ev, Tox_Events_State *_Nullable events,
                          GC_Chat *_Nonnull chat, int peer_number);

void gcc_resend_packets(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                        int peer_number);

bool gcc_make_session_shared_key(GC_Connection *_Nonnull gconn, const uint8_t sender_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);

bool gcc_set_direct_source(const Mono_Time *_Nonnull mono_time, GC_Connection *_Nonnull gconn,
                           const IP_Port *_Nonnull source, bool is_new);

bool gcc_make_next_session(GC_Connection *_Nonnull gconn, const uint8_t sender_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                           uint8_t handshake_type, const IP_Port *_Nullable ipp);

void gcc_start_next_session(GC_Connection *_Nonnull gconn);

bool gcc_conn_is_direct(const Mono_Time *_Nonnull mono_time, const GC_Connection *_Nonnull gconn);

bool gcc_conn_should_try_direct(const Mono_Time *_Nonnull mono_time, const GC_Connection *_Nonnull gconn);

bool gcc_direct_conn_is_possible(const Networking_Core *_Nonnull net, const GC_Connection *_Nonnull gconn);

bool gcc_send_packet(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                     int peer_number, const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length);

int gcc_send_lossless_packet(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                             int peer_number, const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data,
                             uint16_t length, uint8_t packet_type);

bool gcc_send_lossless_packet_fragments(GC_Chat *_Nonnull chat, Messenger *_Nonnull m,
                                        const Messenger_Env *_Nonnull env, int peer_number,
                                        const uint8_t *_Nonnull TOX_COUNTED_BY(length) data,
                                        uint16_t length, uint8_t packet_type);

int gcc_encrypt_and_send_lossless_packet(GC_Chat *_Nonnull chat, Messenger *_Nonnull m,
        const Messenger_Env *_Nonnull env, int peer_number,
        const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data,
        uint16_t length, uint64_t message_id, uint8_t packet_type);

void gcc_peer_cleanup(GC_Connection *TOX_EMPTIES _Nonnull gconn);

void gcc_move_connection(GC_Connection *_Nonnull dst, GC_Connection *TOX_EMPTIES _Nonnull src);

void gcc_cleanup(GC_Chat *_Nonnull chat);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_GROUP_CONNECTION_H */

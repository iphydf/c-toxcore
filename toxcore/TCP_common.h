/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2014 Tox project.
 */

#ifndef C_TOXCORE_TOXCORE_TCP_COMMON_H
#define C_TOXCORE_TOXCORE_TCP_COMMON_H

#include <stdbool.h>
#include <stdint.h>

#include "attributes.h"
#include "crypto_core.h"
#include "logger.h"
#include "mem.h"
#include "net.h"
#include "net_profile.h"
#include "network.h"
#include "rng.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct TCP_Priority_Item {
    uint8_t *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(size) data;
    uint16_t size;
    uint16_t sent;
} TCP_Priority_Item;

#define NUM_RESERVED_PORTS 16
#define NUM_CLIENT_CONNECTIONS (256 - NUM_RESERVED_PORTS)

typedef enum Tcp_Packet {
    TCP_PACKET_ROUTING_REQUEST          = 0,
    TCP_PACKET_ROUTING_RESPONSE         = 1,
    TCP_PACKET_CONNECTION_NOTIFICATION  = 2,
    TCP_PACKET_DISCONNECT_NOTIFICATION  = 3,
    TCP_PACKET_PING                     = 4,
    TCP_PACKET_PONG                     = 5,
    TCP_PACKET_OOB_SEND                 = 6,
    TCP_PACKET_OOB_RECV                 = 7,
    TCP_PACKET_ONION_REQUEST            = 8,
    TCP_PACKET_ONION_RESPONSE           = 9,
    TCP_PACKET_FORWARD_REQUEST          = 10,
    TCP_PACKET_FORWARDING               = 11,
} Tcp_Packet;

const char *TOX_STATIC _Nonnull tcp_packet_type_to_string(Tcp_Packet type);
bool tcp_packet_from_int(uint32_t value, Tcp_Packet *_Nonnull out_enum);

#define TCP_HANDSHAKE_PLAIN_SIZE (CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE)
#define TCP_SERVER_HANDSHAKE_SIZE (CRYPTO_NONCE_SIZE + TCP_HANDSHAKE_PLAIN_SIZE + CRYPTO_MAC_SIZE)
#define TCP_CLIENT_HANDSHAKE_SIZE (CRYPTO_PUBLIC_KEY_SIZE + TCP_SERVER_HANDSHAKE_SIZE)
#define TCP_MAX_OOB_DATA_LENGTH 1024

#define TCP_PING_FREQUENCY 30
#define TCP_PING_TIMEOUT 10

#define MAX_PACKET_SIZE 2048U
#define TCP_MAX_PRIORITY_PACKETS 1024U

typedef struct TCP_Connection {
    const Memory *TOX_STATIC _Nonnull mem;
    const Random *TOX_STATIC _Nonnull rng;
    const Network *TOX_STATIC _Nonnull ns;
    Socket sock;
    IP_Port ip_port;
    uint8_t sent_nonce[CRYPTO_NONCE_SIZE];
    uint8_t shared_key[CRYPTO_SHARED_KEY_SIZE];
    uint8_t last_packet[2 + MAX_PACKET_SIZE];
    uint16_t last_packet_length;
    uint16_t last_packet_sent;

    TCP_Priority_Item *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(priority_queue_cap) priority_queue;
    uint32_t priority_queue_head;
    uint32_t priority_queue_length;
    uint32_t priority_queue_cap;

    uint8_t *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(recv_partial_wanted) recv_partial;
    uint16_t recv_partial_length;
    uint16_t recv_partial_wanted;
} TCP_Connection;

void wipe_priority_list(TCP_Connection *_Nonnull con);
void tcp_connection_cleanup(TCP_Connection *TOX_EMPTIES _Nonnull con);

int send_pending_data_nonpriority(const Logger *_Nonnull logger, TCP_Connection *_Nonnull con);
int send_pending_data(const Logger *_Nonnull logger, TCP_Connection *_Nonnull con);

int write_packet_tcp_secure_connection(const Logger *_Nonnull logger, TCP_Connection *_Nonnull con,
                                       Net_Profile *_Nullable net_profile,
                                       const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length, bool priority);

int read_tcp_packet(const Logger *_Nonnull logger, TCP_Connection *_Nonnull con,
                    uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length);

void tcp_free_recv_partial(TCP_Connection *_Nonnull con);

int read_packet_tcp_secure_connection(const Logger *_Nonnull logger, TCP_Connection *_Nonnull con,
                                      uint16_t *_Nonnull next_packet_length,
                                      uint8_t recv_nonce[_Nonnull CRYPTO_NONCE_SIZE],
                                      uint8_t *_Nonnull TOX_COUNTED_BY(max_len) data, uint16_t max_len);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_TCP_COMMON_H */

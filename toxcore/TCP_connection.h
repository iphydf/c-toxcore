/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2015 Tox project.
 */

/**
 * Handles TCP relay connections between two Tox clients.
 */
#ifndef C_TOXCORE_TOXCORE_TCP_CONNECTION_H
#define C_TOXCORE_TOXCORE_TCP_CONNECTION_H

#include <stdbool.h>
#include <stdint.h>

#include "DHT.h"  // for Node_format
#include "TCP_client.h"
#include "TCP_common.h"
#include "attributes.h"
#include "crypto_core.h"
#include "ev.h"
#include "forwarding.h"
#include "logger.h"
#include "mem.h"
#include "mono_time.h"
#include "net.h"
#include "net_profile.h"
#include "network.h"
#include "rng.h"

#ifdef __cplusplus
extern "C" {
#endif

#define TCP_CONN_NONE 0
#define TCP_CONN_VALID 1

/** NOTE: only used by TCP_con */
#define TCP_CONN_CONNECTED 2

/** Connection is not connected but can be quickly reconnected in case it is needed. */
#define TCP_CONN_SLEEPING 3

#define TCP_CONNECTIONS_STATUS_NONE 0
#define TCP_CONNECTIONS_STATUS_REGISTERED 1
#define TCP_CONNECTIONS_STATUS_ONLINE 2

#define MAX_FRIEND_TCP_CONNECTIONS 6

#define TCP_CONNECTION_ANNOUNCE_TIMEOUT TCP_CONNECTION_TIMEOUT

#define TCP_RECONNECT_TIMEOUT 60
#define MAX_QUICK_LOSSES 5

#define RECOMMENDED_FRIEND_TCP_CONNECTIONS (MAX_FRIEND_TCP_CONNECTIONS / 2)

#define NUM_ONION_TCP_CONNECTIONS RECOMMENDED_FRIEND_TCP_CONNECTIONS

typedef struct TCP_Conn_to {
    int tcp_connection;
    uint8_t status;
    uint8_t connection_id;
} TCP_Conn_to;

typedef struct TCP_Connection_to {
    uint8_t status;
    uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE];

    TCP_Conn_to connections[MAX_FRIEND_TCP_CONNECTIONS];

    int id;
} TCP_Connection_to;

typedef struct TCP_con {
    uint8_t status;
    TCP_Client_Connection *TOX_OWNED _Nullable connection;
    uint64_t connected_time;
    uint64_t online_time;
    uint64_t lost_time;
    uint64_t last_try_time;
    uint32_t try_interval;
    uint32_t num_quick_losses;
    uint32_t lock_count;
    uint32_t sleep_count;
    bool onion;

    IP_Port ip_port;
    uint8_t relay_pk[CRYPTO_PUBLIC_KEY_SIZE];
    bool unsleep;
} TCP_con;

typedef enum TCP_Connections_Event_Type {
    TCP_CONN_EVENT_NONE = 0,
    TCP_CONN_EVENT_DATA,
    TCP_CONN_EVENT_OOB,
    TCP_CONN_EVENT_ONION,
    TCP_CONN_EVENT_FORWARDING,
} TCP_Connections_Event_Type;

typedef struct TCP_Connections_Event {
    TCP_Connections_Event_Type type;
    int crypt_connection_id;
    TCP_Connections_Number tcp_connections_number;
    uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE];
    uint16_t length;
    uint8_t data[MAX_PACKET_SIZE];
} TCP_Connections_Event;

typedef struct TCP_Connections TCP_Connections;

const uint8_t *_Nonnull TOX_COUNTED_BY(CRYPTO_PUBLIC_KEY_SIZE) tcp_connections_public_key(const TCP_Connections *_Nonnull tcp_c);

uint32_t tcp_connections_count(const TCP_Connections *_Nonnull tcp_c);

uint32_t tcp_connected_relays_count(const TCP_Connections *_Nonnull tcp_c);

bool tcp_relay_is_valid(const TCP_Connections *_Nonnull tcp_c, const Logger *_Nonnull logger,
                        const uint8_t relay_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);

int send_packet_tcp_connection(TCP_Connections *_Nonnull tcp_c, const Logger *_Nonnull logger,
                               int connections_number,
                               const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length);

bool get_random_tcp_onion_conn_number(const TCP_Connections *_Nonnull tcp_c, TCP_Connections_Number *_Nonnull number);

const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(CRYPTO_PUBLIC_KEY_SIZE) tcp_connections_relay_public_key(const TCP_Connections *_Nonnull tcp_c,
        TCP_Connections_Number number);

bool tcp_get_random_conn_ip_port(const TCP_Connections *_Nonnull tcp_c, const Logger *_Nonnull logger,
                                 IP_Port *_Nonnull ip_port);

int tcp_send_onion_request(TCP_Connections *_Nonnull tcp_c, const Logger *_Nonnull logger,
                           TCP_Connections_Number tcp_connections_number,
                           const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length);

int set_tcp_onion_status(TCP_Connections *_Nonnull tcp_c, bool status);

bool tcp_keep_relay(TCP_Connections *_Nonnull tcp_c, const Logger *_Nonnull logger,
                    const uint8_t relay_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);

uint32_t tcp_copy_known_relays(const TCP_Connections *_Nonnull tcp_c, const Logger *_Nonnull logger,
                               Node_format *_Nonnull TOX_COUNTED_BY(max_num) tcp_relays, uint16_t max_num);

int tcp_send_forward_request(const Logger *_Nonnull logger, TCP_Connections *_Nonnull tcp_c,
                             const IP_Port *_Nonnull tcp_forwarder, const IP_Port *_Nonnull dht_node,
                             const uint8_t *_Nonnull TOX_COUNTED_BY(chain_length * CRYPTO_PUBLIC_KEY_SIZE) chain_keys,
                             uint16_t chain_length,
                             const uint8_t *_Nonnull TOX_COUNTED_BY(data_length) data, uint16_t data_length);

int tcp_send_oob_packet(TCP_Connections *_Nonnull tcp_c, const Logger *_Nonnull logger,
                        TCP_Connections_Number tcp_connections_number,
                        const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                        const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length);

int tcp_send_oob_packet_using_relay(TCP_Connections *_Nonnull tcp_c, const Logger *_Nonnull logger,
                                    const uint8_t relay_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                    const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                    const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length);

Destination tcp_connections_number_to_destination(TCP_Connections_Number tcp_connections_number);

int new_tcp_connection_to(TCP_Connections *_Nonnull tcp_c, const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE], int id);

int kill_tcp_connection_to(TCP_Connections *_Nonnull tcp_c, const Logger *_Nonnull logger, int connections_number);

int set_tcp_connection_to_status(TCP_Connections *_Nonnull tcp_c, int connections_number, bool status);

uint32_t tcp_connection_to_online_tcp_relays(const TCP_Connections *_Nonnull tcp_c, int connections_number);

int add_tcp_number_relay_connection(TCP_Connections *_Nonnull tcp_c, const Logger *_Nonnull logger,
                                    const Mono_Time *_Nonnull mono_time, int connections_number,
                                    TCP_Connections_Number tcp_connections_number);

int add_tcp_relay_connection(TCP_Connections *_Nonnull tcp_c, const Logger *_Nonnull logger,
                             const Mono_Time *_Nonnull mono_time, Ev *_Nonnull ev,
                             int connections_number, const IP_Port *_Nonnull ip_port,
                             const uint8_t relay_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);

int add_tcp_relay_global(TCP_Connections *_Nonnull tcp_c, const Logger *_Nonnull logger,
                         const Mono_Time *_Nonnull mono_time, Ev *_Nonnull ev,
                         const IP_Port *_Nonnull ip_port,
                         const uint8_t relay_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);

uint32_t tcp_copy_connected_relays(const TCP_Connections *_Nonnull tcp_c, const Logger *_Nonnull logger,
                                   Node_format *_Nonnull TOX_COUNTED_BY(max_num) tcp_relays, uint16_t max_num);

uint32_t tcp_copy_connected_relays_index(const TCP_Connections *_Nonnull tcp_c, const Logger *_Nonnull logger,
        Node_format *_Nonnull TOX_COUNTED_BY(max_num) tcp_relays, uint16_t max_num, uint32_t idx);

void tcp_connections_handle_ev_error(TCP_Connections *_Nonnull tcp_c, Ev *_Nonnull ev,
                                     const Logger *_Nullable logger, uint32_t owner_id);

const Net_Profile *_Nullable tcp_connections_get_net_profile(const TCP_Connections *_Nullable tcp_c);

TCP_Connections *TOX_OWNED _Nullable new_tcp_connections(
    const Logger *_Nonnull logger, const Memory *TOX_STATIC _Nonnull mem,
    const Random *TOX_STATIC _Nonnull rng, const Network *TOX_STATIC _Nonnull ns,
    const uint8_t secret_key[_Nonnull CRYPTO_SECRET_KEY_SIZE],
    const TCP_Proxy_Info *_Nonnull proxy_info);

/** Advance TCP relay state machines (handshakes, pings, reconnects, sleeps, cleanup). */
void do_tcp_connections(const Logger *_Nonnull logger, const Mono_Time *_Nonnull mono_time,
                        Ev *_Nonnull ev, TCP_Connections *_Nonnull tcp_c);

/** Poll the next received TCP event (data, OOB, onion, forwarding) across all active relays. */
bool tcp_connections_poll_event(const Logger *_Nonnull logger, TCP_Connections *_Nonnull tcp_c,
                                TCP_Connections_Event *_Nonnull out_event);

void kill_tcp_connections(TCP_Connections *TOX_OWNED _Nullable tcp_c, Ev *_Nullable ev,
                          const Logger *_Nullable logger);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_TCP_CONNECTION_H */

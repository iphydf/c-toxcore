/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2014 Tox project.
 */

/**
 * Connection to friends.
 */
#ifndef C_TOXCORE_TOXCORE_FRIEND_CONNECTION_H
#define C_TOXCORE_TOXCORE_FRIEND_CONNECTION_H

#include <stdbool.h>
#include <stdint.h>

#include "DHT.h"
#include "attributes.h"
#include "ev.h"
#include "logger.h"
#include "mem.h"
#include "mono_time.h"
#include "net.h"
#include "net_crypto.h"
#include "network.h"
#include "onion_client.h"

#define MAX_FRIEND_CONNECTION_CALLBACKS 2U
#define MESSENGER_CALLBACK_INDEX 0U
#define GROUPCHAT_CALLBACK_INDEX 1U

#define PACKET_ID_ALIVE 16U
#define PACKET_ID_SHARE_RELAYS 17U
#define PACKET_ID_FRIEND_REQUESTS 18U

/** Interval between the sending of ping packets. */
#define FRIEND_PING_INTERVAL 8U

/** If no packets are received from friend in this time interval, kill the connection. */
#define FRIEND_CONNECTION_TIMEOUT (FRIEND_PING_INTERVAL * 4U)

/** Time before friend is removed from the DHT after last hearing about him. */
#define FRIEND_DHT_TIMEOUT BAD_NODE_TIMEOUT

#define FRIEND_MAX_STORED_TCP_RELAYS (MAX_FRIEND_TCP_CONNECTIONS * 4U)

/** Max number of tcp relays sent to friends */
#define MAX_SHARED_RELAYS RECOMMENDED_FRIEND_TCP_CONNECTIONS

/** How often we share our TCP relays with each friend connection */
#define SHARE_RELAYS_INTERVAL (60U * 2U)

typedef enum Friendconn_Status {
    FRIENDCONN_STATUS_NONE,
    FRIENDCONN_STATUS_CONNECTING,
    FRIENDCONN_STATUS_CONNECTED,
} Friendconn_Status;

#ifdef __cplusplus
extern "C" {
#endif

typedef struct Friend_Connections Friend_Connections;
typedef struct Friend_Conn Friend_Conn;

typedef enum Friend_Conn_Event_Type {
    FRIEND_CONN_EVENT_NONE = 0,
    FRIEND_CONN_EVENT_GLOBAL_STATUS,
    FRIEND_CONN_EVENT_STATUS,
    FRIEND_CONN_EVENT_DATA,
    FRIEND_CONN_EVENT_LOSSY_DATA,
    FRIEND_CONN_EVENT_FRIEND_REQUEST,
} Friend_Conn_Event_Type;

typedef struct Friend_Conn_Event {
    Friend_Conn_Event_Type type;
    unsigned int cb_index;
    int id;
    bool status;
    uint8_t source_pubkey[CRYPTO_PUBLIC_KEY_SIZE];
    uint16_t length;
    uint8_t data[MAX_CRYPTO_DATA_SIZE];
} Friend_Conn_Event;

bool friend_connections_poll_event(Friend_Connections *_Nonnull fr_c, Friend_Conn_Event *_Nonnull out_event);

int getfriend_conn_id_pk(const Friend_Connections *_Nonnull fr_c,
                         const uint8_t real_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);

int friend_connection_lock(Friend_Connections *_Nonnull fr_c, int friendcon_id);

unsigned int friend_con_connected(const Friend_Connections *_Nonnull fr_c, int friendcon_id);

int get_friendcon_public_keys(uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(CRYPTO_PUBLIC_KEY_SIZE) real_pk,
                              uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(CRYPTO_PUBLIC_KEY_SIZE) dht_temp_pk,
                              const Friend_Connections *_Nonnull fr_c, int friendcon_id);

void set_dht_temp_pk(Friend_Connections *_Nonnull fr_c, const Logger *_Nonnull log,
                     const Mono_Time *_Nonnull mono_time, DHT *_Nonnull dht,
                     Net_Crypto *_Nonnull net_crypto, Onion_Client *_Nonnull onion_c,
                     Networking_Core *_Nonnull net, int friendcon_id,
                     const uint8_t dht_temp_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);

int friend_connection_set_callback_id(Friend_Connections *_Nonnull fr_c, int friendcon_id,
                                      unsigned int index, bool active, int number);

int friend_connection_crypt_connection_id(const Friend_Connections *_Nonnull fr_c, int friendcon_id);

int new_friend_connection(Friend_Connections *_Nonnull fr_c, const Logger *_Nonnull log,
                          Onion_Client *_Nonnull onion_c,
                          const uint8_t real_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);

int kill_friend_connection(Friend_Connections *_Nonnull fr_c, const Logger *_Nonnull log,
                           const Mono_Time *_Nonnull mono_time, DHT *_Nonnull dht,
                           Net_Crypto *_Nonnull net_crypto, Onion_Client *_Nonnull onion_c,
                           Networking_Core *_Nonnull net, int friendcon_id);

int send_friend_request_packet(Friend_Connections *_Nonnull fr_c, const Logger *_Nonnull log,
                               const Mono_Time *_Nonnull mono_time, const DHT *_Nonnull dht,
                               Net_Crypto *_Nonnull net_crypto, Onion_Client *_Nonnull onion_c,
                               Networking_Core *_Nonnull net, int friendcon_id, uint32_t nospam_num,
                               const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length);

/** Event handlers fed from DHT, Onion_Client, and Net_Crypto by Messenger. */
void friend_connections_handle_dht_ip(Friend_Connections *_Nonnull fr_c, const Logger *_Nonnull log,
                                      const Mono_Time *_Nonnull mono_time, Ev *_Nonnull ev,
                                      Net_Crypto *_Nonnull net_crypto, int32_t number,
                                      const IP_Port *_Nonnull ip_port);

int friend_connections_handle_tcp_relay(Friend_Connections *_Nonnull fr_c, const Logger *_Nonnull log,
                                        const Mono_Time *_Nonnull mono_time, Ev *_Nonnull ev,
                                        Net_Crypto *_Nonnull net_crypto, int32_t number,
                                        const IP_Port *_Nonnull ip_port,
                                        const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);

void friend_connections_handle_nc_event(Friend_Connections *_Nonnull fr_c, const Logger *_Nonnull log,
                                        const Mono_Time *_Nonnull mono_time, Ev *_Nonnull ev,
                                        DHT *_Nonnull dht, Net_Crypto *_Nonnull net_crypto,
                                        Onion_Client *_Nonnull onion_c, Networking_Core *_Nonnull net,
                                        const Net_Crypto_Event *_Nonnull nc_ev);

Friend_Connections *TOX_OWNED _Nullable new_friend_connections(
    const Logger *_Nonnull logger, const Memory *_Nonnull mem, const Network *_Nonnull ns,
    bool local_discovery_enabled);

void do_friend_connections(Friend_Connections *_Nonnull fr_c, const Logger *_Nonnull log,
                           const Mono_Time *_Nonnull mono_time, Ev *_Nonnull ev,
                           DHT *_Nonnull dht, Net_Crypto *_Nonnull net_crypto,
                           Onion_Client *_Nonnull onion_c, Networking_Core *_Nonnull net);

void kill_friend_connections(Friend_Connections *TOX_OWNED _Nullable fr_c, const Logger *_Nullable log,
                             const Mono_Time *_Nullable mono_time, DHT *_Nullable dht,
                             Net_Crypto *_Nullable net_crypto, Onion_Client *_Nullable onion_c,
                             Networking_Core *_Nullable net);

const Friend_Conn *_Nullable get_conn_const(const Friend_Connections *_Nonnull fr_c, int friendcon_id);
int friend_conn_get_onion_friendnum(const Friend_Conn *_Nonnull fc);
const IP_Port *_Nonnull friend_conn_get_dht_ip_port(const Friend_Conn *_Nonnull fc);

/* The declarations below are not public, they are exposed only for tests. */

typedef struct Friend_TCP_Relays {
    Node_format relays[FRIEND_MAX_STORED_TCP_RELAYS];
    uint16_t next;
} Friend_TCP_Relays;

void friend_tcp_relays_add(Friend_TCP_Relays *_Nonnull relays, const IP_Port *_Nonnull ip_port,
                           const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);

const Node_format *_Nullable friend_tcp_relays_get(const Friend_TCP_Relays *_Nonnull relays, uint32_t age);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_FRIEND_CONNECTION_H */

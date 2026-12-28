/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013 Tox project.
 */

/**
 * Implementation of the client part of docs/Prevent_Tracking.txt (The part that
 * uses the onion stuff to connect to the friend)
 */
#ifndef C_TOXCORE_TOXCORE_ONION_CLIENT_H
#define C_TOXCORE_TOXCORE_ONION_CLIENT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "DHT.h"
#include "attributes.h"
#include "crypto_core.h"
#include "group_announce.h"
#include "group_onion_announce.h"
#include "logger.h"
#include "mem.h"
#include "mono_time.h"
#include "net.h"
#include "net_crypto.h"
#include "network.h"
#include "onion_announce.h"
#include "rng.h"

#define MAX_ONION_CLIENTS 8U
#define MAX_ONION_CLIENTS_ANNOUNCE 12U // Number of nodes to announce ourselves to.
#define ONION_NODE_PING_INTERVAL 15U
#define ONION_NODE_TIMEOUT ONION_NODE_PING_INTERVAL

#define ONION_DHTPK_SEND_INTERVAL 30U
#define ONION_DHTPK_MIN_SEND_INTERVAL 3U
#define DHT_DHTPK_SEND_INTERVAL 20U

#define NUMBER_ONION_PATHS 6U

#define ONION_PATH_FIRST_TIMEOUT 4U
#define ONION_PATH_TIMEOUT 10U
#define ONION_PATH_MAX_LIFETIME 1200U
#define ONION_PATH_MAX_NO_RESPONSE_USES 4U

#define MAX_STORED_PINGED_NODES 9U
#define MIN_NODE_PING_TIME 10U

#define ONION_NODE_MAX_PINGS 3U

#define MAX_PATH_NODES 32U

#define ONION_OFFLINE_TIMEOUT (ONION_NODE_PING_INTERVAL * (ONION_NODE_MAX_PINGS + 2U))

/** Onion data packet ids. */
#define ONION_DATA_FRIEND_REQ CRYPTO_PACKET_FRIEND_REQ
#define ONION_DATA_DHTPK CRYPTO_PACKET_DHTPK

#ifdef __cplusplus
extern "C" {
#endif

typedef struct Onion_Client Onion_Client;
typedef struct Onion_Friend Onion_Friend;

typedef enum Onion_Connection_Status {
    ONION_CONNECTION_STATUS_NONE = 0,
    ONION_CONNECTION_STATUS_TCP = 1,
    ONION_CONNECTION_STATUS_UDP = 2,
} Onion_Connection_Status;

typedef enum Onion_Client_Event_Type {
    ONION_EVENT_NONE = 0,
    ONION_EVENT_TCP_RELAY,
    ONION_EVENT_DHT_PK,
    ONION_EVENT_DATA,
    ONION_EVENT_GROUP_ANNOUNCE,
} Onion_Client_Event_Type;

typedef struct Onion_Client_Event {
    Onion_Client_Event_Type type;
    int32_t number;
    uint32_t sendback_num;
    IP_Port ip_port;
    uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE];
    uint16_t length;
    uint8_t data[ONION_CLIENT_MAX_DATA_SIZE > GCA_ANNOUNCE_RESPONSE_MAX_SIZE
                 ? ONION_CLIENT_MAX_DATA_SIZE : GCA_ANNOUNCE_RESPONSE_MAX_SIZE];
} Onion_Client_Event;

bool onion_client_poll_event(Onion_Client *_Nonnull onion_c, Onion_Client_Event *_Nonnull out_event);

bool onion_add_bs_path_node(Onion_Client *_Nonnull onion_c, const IP_Port *_Nonnull ip_port,
                            const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);

uint16_t onion_backup_nodes(const Onion_Client *_Nonnull onion_c,
                            Node_format *_Nonnull TOX_COUNTED_BY(max_num) nodes, uint16_t max_num);

int onion_friend_num(const Onion_Client *_Nonnull onion_c,
                     const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);

int onion_addfriend(Onion_Client *_Nonnull onion_c, const Logger *_Nonnull log,
                    const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);

int onion_delfriend(Onion_Client *_Nonnull onion_c, const Logger *_Nonnull log, int friend_num);

int onion_set_friend_online(Onion_Client *_Nonnull onion_c, int friend_num, bool is_online);

int onion_getfriendip(const Onion_Client *_Nonnull onion_c, const DHT *_Nonnull dht,
                      int friend_num, IP_Port *_Nonnull ip_port);

int onion_set_tcp_relay_number(Onion_Client *_Nonnull onion_c, int friend_num, int32_t number);
int onion_set_dht_pk_number(Onion_Client *_Nonnull onion_c, int friend_num, int32_t number);

int onion_set_friend_dht_pubkey(Onion_Client *_Nonnull onion_c, int friend_num,
                                const uint8_t dht_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);

unsigned int onion_getfriend_dht_pubkey(const Onion_Client *_Nonnull onion_c, int friend_num,
                                        uint8_t dht_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);

int send_onion_data(Onion_Client *_Nonnull onion_c, const Logger *_Nonnull log,
                    const Mono_Time *_Nonnull mono_time, const DHT *_Nonnull dht,
                    Net_Crypto *_Nonnull c, Networking_Core *_Nonnull net,
                    int friend_num,
                    const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length);

/** Packet handlers called by Messenger's UDP / TCP / DHT-crypto dispatchers. */
int onion_client_handle_announce_response(
    Onion_Client *_Nonnull onion_c, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
    const DHT *_Nonnull dht, Net_Crypto *_Nonnull c, Networking_Core *_Nonnull net,
    const IP_Port *_Nonnull source,
    const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length);

int onion_client_handle_announce_response_old(
    Onion_Client *_Nonnull onion_c, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
    const DHT *_Nonnull dht, Net_Crypto *_Nonnull c, Networking_Core *_Nonnull net,
    const IP_Port *_Nonnull source,
    const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length);

int onion_client_handle_data_response(
    Onion_Client *_Nonnull onion_c, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
    DHT *_Nonnull dht, const Net_Crypto *_Nonnull c, Networking_Core *_Nonnull net,
    const IP_Port *_Nonnull source,
    const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length);

int onion_client_handle_tcp_onion(
    Onion_Client *_Nonnull onion_c, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
    DHT *_Nonnull dht, Net_Crypto *_Nonnull c, Networking_Core *_Nonnull net,
    const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length);

int onion_client_handle_dht_dhtpk(
    Onion_Client *_Nonnull onion_c, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
    DHT *_Nonnull dht, const Net_Crypto *_Nonnull c, Networking_Core *_Nonnull net,
    const IP_Port *_Nonnull source,
    const uint8_t source_pubkey[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
    const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length);

void do_onion_client(Onion_Client *_Nonnull onion_c, const Logger *_Nonnull log,
                     const Mono_Time *_Nonnull mono_time, const DHT *_Nonnull dht,
                     Net_Crypto *_Nonnull c, Networking_Core *_Nonnull net);

Onion_Client *TOX_OWNED _Nullable new_onion_client(
    const Memory *TOX_STATIC _Nonnull mem, const Random *TOX_STATIC _Nonnull rng);

void kill_onion_client(Onion_Client *TOX_OWNED _Nullable onion_c);

Onion_Connection_Status onion_connection_status(const Onion_Client *_Nonnull onion_c);

uint32_t onion_get_friend_count(const Onion_Client *_Nonnull onion_c);
Onion_Friend *_Nullable onion_get_friend(Onion_Client *_Nonnull onion_c, uint32_t friend_num);
const uint8_t *_Nonnull TOX_COUNTED_BY(ENC_PUBLIC_KEY_SIZE) onion_friend_get_gc_public_key(
    const Onion_Friend *_Nonnull onion_friend);
const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(ENC_PUBLIC_KEY_SIZE) onion_friend_get_gc_public_key_num(
    const Onion_Client *_Nonnull onion_c, uint32_t num);
void onion_friend_set_gc_public_key(Onion_Friend *_Nonnull onion_friend,
                                    const uint8_t public_key[_Nonnull ENC_PUBLIC_KEY_SIZE]);
void onion_friend_set_gc_data(Onion_Friend *_Nonnull onion_friend,
                              const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(gc_data_length) gc_data,
                              uint16_t gc_data_length);
bool onion_friend_is_groupchat(const Onion_Friend *_Nonnull onion_friend);

/** Unit test support functions. Do not use outside tests. */
uint64_t onion_testonly_get_last_packet_recv(const Onion_Client *_Nonnull onion_c);
void onion_testonly_get_temp_public_key(const Onion_Client *_Nonnull onion_c,
                                        uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);
void onion_testonly_get_secret_symmetric_key(const Onion_Client *_Nonnull onion_c,
        uint8_t secret_key[_Nonnull CRYPTO_SYMMETRIC_KEY_SIZE]);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_ONION_CLIENT_H */

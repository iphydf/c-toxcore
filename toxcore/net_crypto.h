/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013 Tox project.
 */

/**
 * Functions for the core network crypto.
 */
#ifndef C_TOXCORE_TOXCORE_NET_CRYPTO_H
#define C_TOXCORE_TOXCORE_NET_CRYPTO_H

#include <stdbool.h>
#include <stdint.h>

#include "DHT.h" // Node_format
#include "TCP_client.h"
#include "TCP_connection.h"
#include "attributes.h"
#include "crypto_core.h"
#include "ev.h"
#include "logger.h"
#include "mem.h"
#include "mono_time.h"
#include "net.h"
#include "net_profile.h"
#include "network.h"
#include "noise.h"
#include "rng.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Handshake mode selection for crypto connections.
 */
typedef enum Crypto_Handshake_Mode {
    CRYPTO_HANDSHAKE_MODE_NOISE_BOTH,   /* NoiseIK preferred, fall back to legacy (default) */
    CRYPTO_HANDSHAKE_MODE_NOISE_ONLY,   /* Only NoiseIK handshake */
    CRYPTO_HANDSHAKE_MODE_LEGACY_ONLY,  /* Only legacy handshake (for old peers / testing) */
} Crypto_Handshake_Mode;

/*** Crypto payloads. */

/*** Ranges. */

/** Packets in this range are reserved for net_crypto events_alloc use. */
#define PACKET_ID_RANGE_RESERVED_START 0U
#define PACKET_ID_RANGE_RESERVED_END 15U
/** Packets in this range are reserved for Messenger use. */
#define PACKET_ID_RANGE_LOSSLESS_START 16U
#define PACKET_ID_RANGE_LOSSLESS_NORMAL_START 16U
#define PACKET_ID_RANGE_LOSSLESS_NORMAL_END 159U
/** Packets in this range can be used for anything. */
#define PACKET_ID_RANGE_LOSSLESS_CUSTOM_START 160U
#define PACKET_ID_RANGE_LOSSLESS_CUSTOM_END 191U
#define PACKET_ID_RANGE_LOSSLESS_END 191U
/** Packets in this range are reserved for AV use. */
#define PACKET_ID_RANGE_LOSSY_START 192U
#define PACKET_ID_RANGE_LOSSY_AV_START 192U
#define PACKET_ID_RANGE_LOSSY_AV_END 199U
/** Packets in this range can be used for anything. */
#define PACKET_ID_RANGE_LOSSY_CUSTOM_START 200U
#define PACKET_ID_RANGE_LOSSY_CUSTOM_END 254U
#define PACKET_ID_RANGE_LOSSY_END 254U

/*** Messages. */

typedef enum Packet_Id {
    PACKET_ID_REQUEST            = 1, // Used to request unreceived packets
    PACKET_ID_KILL               = 2, // Used to kill connection

    PACKET_ID_ONLINE             = 24,
    PACKET_ID_OFFLINE            = 25,
    PACKET_ID_NICKNAME           = 48,
    PACKET_ID_STATUSMESSAGE      = 49,
    PACKET_ID_USERSTATUS         = 50,
    PACKET_ID_TYPING             = 51,
    PACKET_ID_MESSAGE            = 64,
    PACKET_ID_ACTION             = 65, // PACKET_ID_MESSAGE + MESSAGE_ACTION
    PACKET_ID_MSI                = 69, // Used by AV to setup calls and etc
    PACKET_ID_FILE_SENDREQUEST   = 80,
    PACKET_ID_FILE_CONTROL       = 81,
    PACKET_ID_FILE_DATA          = 82,
    PACKET_ID_INVITE_GROUPCHAT   = 95,
    PACKET_ID_INVITE_CONFERENCE  = 96,
    PACKET_ID_ONLINE_PACKET      = 97,
    PACKET_ID_DIRECT_CONFERENCE  = 98,
    PACKET_ID_MESSAGE_CONFERENCE = 99,
    PACKET_ID_REJOIN_CONFERENCE  = 100,
    PACKET_ID_LOSSY_CONFERENCE   = 199,
} Packet_Id;

/** Maximum size of receiving and sending packet buffers. */
#define CRYPTO_PACKET_BUFFER_SIZE 32768U // Must be a power of 2

/** Minimum packet rate per second. */
#define CRYPTO_PACKET_MIN_RATE 4.0

/** Minimum packet queue max length. */
#define CRYPTO_MIN_QUEUE_LENGTH 64U

/** Maximum total size of packets that net_crypto sends. */
#define MAX_CRYPTO_PACKET_SIZE 1400U

#define CRYPTO_DATA_PACKET_MIN_SIZE (1U + sizeof(uint16_t) + (sizeof(uint32_t) + sizeof(uint32_t)) + CRYPTO_MAC_SIZE)

/** Max size of data in packets */
#define MAX_CRYPTO_DATA_SIZE (MAX_CRYPTO_PACKET_SIZE - CRYPTO_DATA_PACKET_MIN_SIZE)

#define COOKIE_DATA_LENGTH (CRYPTO_PUBLIC_KEY_SIZE * 2U)
#define COOKIE_CONTENTS_LENGTH (sizeof(uint64_t) + COOKIE_DATA_LENGTH)
#define COOKIE_LENGTH (CRYPTO_NONCE_SIZE + COOKIE_CONTENTS_LENGTH + CRYPTO_MAC_SIZE)

#define COOKIE_REQUEST_PLAIN_LENGTH (COOKIE_DATA_LENGTH + sizeof(uint64_t))
#define COOKIE_REQUEST_LENGTH (1U + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE + COOKIE_REQUEST_PLAIN_LENGTH + CRYPTO_MAC_SIZE)
#define COOKIE_RESPONSE_LENGTH (1U + CRYPTO_NONCE_SIZE + COOKIE_LENGTH + sizeof(uint64_t) + CRYPTO_MAC_SIZE)

/** Interval in ms between sending cookie request/handshake packets. */
#define CRYPTO_SEND_PACKET_INTERVAL 1000U

/**
 * The maximum number of times we try to send the cookie request and handshake
 * before giving up.
 */
#define MAX_NUM_SENDPACKET_TRIES 8U

/** The timeout of no received UDP packets before the direct UDP connection is considered dead. */
#define UDP_DIRECT_TIMEOUT 8U

#define MAX_TCP_CONNECTIONS 64U
#define MAX_TCP_RELAYS_PEER 4U

/** All packets will be padded a number of bytes based on this number. */
#define CRYPTO_MAX_PADDING 8U

/**
 * Base current transfer speed on last CONGESTION_QUEUE_ARRAY_SIZE number of points taken
 * at the dT defined in net_crypto.c
 */
#define CONGESTION_QUEUE_ARRAY_SIZE 12U

/** Default connection ping in ms. */
#define DEFAULT_PING_CONNECTION 1000U
#define DEFAULT_TCP_PING_CONNECTION 500U

typedef struct Net_Crypto Net_Crypto;

const uint8_t *_Nonnull TOX_COUNTED_BY(CRYPTO_PUBLIC_KEY_SIZE) nc_get_self_public_key(const Net_Crypto *_Nonnull c);
const uint8_t *_Nonnull TOX_COUNTED_BY(CRYPTO_SECRET_KEY_SIZE) nc_get_self_secret_key(const Net_Crypto *_Nonnull c);
TCP_Connections *_Nullable nc_get_tcp_c(Net_Crypto *_Nonnull c);
const TCP_Connections *_Nullable nc_get_tcp_c_const(const Net_Crypto *_Nonnull c);

typedef struct New_Connection {
    Destination source;
    uint8_t peer_id_public_key[CRYPTO_PUBLIC_KEY_SIZE];
    uint8_t peer_dht_public_key[CRYPTO_PUBLIC_KEY_SIZE];
    uint8_t recv_nonce[CRYPTO_NONCE_SIZE];
    uint8_t peer_ephemeral_public_key[CRYPTO_PUBLIC_KEY_SIZE];
    bool has_noise_handshake;
    Noise_Handshake noise_handshake;
    uint8_t peer_cookie[COOKIE_LENGTH];
    uint8_t peer_cookie_length;
} New_Connection;

typedef enum Net_Crypto_Event_Type {
    NET_CRYPTO_EVENT_NONE = 0,
    NET_CRYPTO_EVENT_NEW_CONNECTION,
    NET_CRYPTO_EVENT_STATUS,
    NET_CRYPTO_EVENT_DATA,
    NET_CRYPTO_EVENT_LOSSY_DATA,
    NET_CRYPTO_EVENT_DHT_PK,
    NET_CRYPTO_EVENT_TCP_ONION,
    NET_CRYPTO_EVENT_TCP_FORWARDING,
} Net_Crypto_Event_Type;

typedef struct Net_Crypto_Event {
    Net_Crypto_Event_Type type;
    int id;
    bool status;
    uint8_t dht_public_key[CRYPTO_PUBLIC_KEY_SIZE];
    New_Connection new_conn;
    uint16_t length;
    uint8_t data[MAX_PACKET_SIZE];
} Net_Crypto_Event;

/** Poll the next queued event produced by Net_Crypto or its owned TCP_Connections. */
bool net_crypto_poll_event(Net_Crypto *_Nonnull c, Net_Crypto_Event *_Nonnull out_event);

/** Associate caller-owned friendcon_id with a crypto connection for event tagging. */
int nc_set_connection_callback_id(Net_Crypto *_Nonnull c, int crypt_connection_id, int id);

int accept_crypto_connection(Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
                             const Mono_Time *_Nonnull mono_time, Networking_Core *_Nonnull net,
                             const New_Connection *_Nonnull n_c);

int new_crypto_connection(Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
                          const Mono_Time *_Nonnull mono_time, DHT *_Nonnull dht,
                          const uint8_t real_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                          const uint8_t dht_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);

int set_direct_ip_port(Net_Crypto *_Nonnull c, const Mono_Time *_Nonnull mono_time,
                       int crypt_connection_id, const IP_Port *_Nonnull ip_port, bool connected);

uint32_t crypto_num_free_sendqueue_slots(const Net_Crypto *_Nonnull c, int crypt_connection_id);

bool max_speed_reached(Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
                       const Mono_Time *_Nonnull mono_time, Networking_Core *_Nonnull net,
                       int crypt_connection_id);

int64_t write_cryptpacket(Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
                          const Mono_Time *_Nonnull mono_time, Networking_Core *_Nonnull net,
                          int crypt_connection_id,
                          const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length,
                          bool congestion_control);

int cryptpacket_received(const Net_Crypto *_Nonnull c, int crypt_connection_id, uint32_t packet_number);

int send_lossy_cryptpacket(Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
                           const Mono_Time *_Nonnull mono_time, Networking_Core *_Nonnull net,
                           int crypt_connection_id,
                           const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length);

int add_tcp_relay_peer(Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
                       const Mono_Time *_Nonnull mono_time, Ev *_Nonnull ev,
                       int crypt_connection_id, const IP_Port *_Nonnull ip_port,
                       const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);

int add_tcp_relay(Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
                  const Mono_Time *_Nonnull mono_time, Ev *_Nonnull ev,
                  const IP_Port *_Nonnull ip_port,
                  const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);

bool get_random_tcp_con_number(const Net_Crypto *_Nonnull c, TCP_Connections_Number *_Nonnull number);

bool get_random_tcp_conn_ip_port(const Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
                                 IP_Port *_Nonnull ip_port);

int send_tcp_onion_request(Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
                           TCP_Connections_Number tcp_connections_number,
                           const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length);

int send_tcp_forward_request(const Logger *_Nonnull logger, Net_Crypto *_Nonnull c,
                             const IP_Port *_Nonnull tcp_forwarder, const IP_Port *_Nonnull dht_node,
                             const uint8_t *_Nonnull TOX_COUNTED_BY(chain_length * CRYPTO_PUBLIC_KEY_SIZE) chain_keys,
                             uint16_t chain_length,
                             const uint8_t *_Nonnull TOX_COUNTED_BY(data_length) data, uint16_t data_length);

unsigned int copy_connected_tcp_relays(const Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
                                       Node_format *_Nonnull TOX_COUNTED_BY(num) tcp_relays, uint16_t num);

uint32_t copy_connected_tcp_relays_index(const Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
        Node_format *_Nonnull TOX_COUNTED_BY(num) tcp_relays, uint16_t num, uint32_t idx);

int crypto_kill(Net_Crypto *_Nonnull c, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
                Networking_Core *_Nonnull net, int crypt_connection_id);

uint64_t crypto_last_received_time(const Net_Crypto *_Nonnull c, int crypt_connection_id);

bool crypto_connection_status(
    const Net_Crypto *_Nonnull c, const Mono_Time *_Nonnull mono_time, int crypt_connection_id,
    bool *_Nullable direct_connected, uint32_t *_Nullable online_tcp_relays);

IP_Port crypto_connection_ip_port(const Net_Crypto *_Nonnull c, const Mono_Time *_Nonnull mono_time,
                                  int crypt_connection_id);

void new_keys(Net_Crypto *_Nonnull c);

void save_keys(const Net_Crypto *_Nonnull c, uint8_t keys[_Nonnull CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_SECRET_KEY_SIZE]);

void load_secret_key(Net_Crypto *_Nonnull c, const uint8_t sk[_Nonnull CRYPTO_SECRET_KEY_SIZE]);

/** UDP packet handlers called by Messenger's UDP switch. */
int net_crypto_handle_cookie_request(Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
                                     const Mono_Time *_Nonnull mono_time, DHT *_Nonnull dht,
                                     Networking_Core *_Nonnull net, const IP_Port *_Nonnull source,
                                     const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length);

int net_crypto_handle_udp_packet(Net_Crypto *_Nonnull c, const Logger *_Nonnull log,
                                 const Mono_Time *_Nonnull mono_time, Networking_Core *_Nonnull net,
                                 const IP_Port *_Nonnull source,
                                 const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length);

Net_Crypto *TOX_OWNED _Nullable new_net_crypto(
    const Logger *_Nonnull log, const Memory *TOX_STATIC _Nonnull mem,
    const Random *TOX_STATIC _Nonnull rng, const Network *TOX_STATIC _Nonnull ns,
    const Mono_Time *_Nonnull mono_time, const DHT *_Nonnull dht,
    const TCP_Proxy_Info *_Nonnull proxy_info, Crypto_Handshake_Mode handshake_mode);

uint32_t crypto_run_interval(const Net_Crypto *_Nonnull c);

void do_net_crypto(Net_Crypto *_Nonnull c, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
                   Ev *_Nonnull ev, DHT *_Nonnull dht, Networking_Core *_Nonnull net);

void kill_net_crypto(Net_Crypto *TOX_OWNED _Nullable c, Ev *_Nullable ev, const Logger *_Nullable log);

/** Unit test support functions. Do not use outside tests. */
void nc_testonly_get_secrets(const Net_Crypto *_Nonnull c, int conn_id,
                             uint8_t shared_key[_Nonnull CRYPTO_SHARED_KEY_SIZE],
                             uint8_t sent_nonce[_Nonnull CRYPTO_NONCE_SIZE],
                             uint8_t recv_nonce[_Nonnull CRYPTO_NONCE_SIZE]);
bool nc_testonly_get_noise_enabled(const Net_Crypto *_Nonnull c, int conn_id);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_NET_CRYPTO_H */

/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2014 Tox project.
 */

/**
 * Implementation of the TCP relay client part of Tox.
 */
#ifndef C_TOXCORE_TOXCORE_TCP_CLIENT_H
#define C_TOXCORE_TOXCORE_TCP_CLIENT_H

#include <stdbool.h>
#include <stdint.h>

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

#define TCP_CONNECTION_TIMEOUT 10

typedef enum TCP_Proxy_Type {
    TCP_PROXY_NONE,
    TCP_PROXY_HTTP,
    TCP_PROXY_SOCKS5,
} TCP_Proxy_Type;

typedef struct TCP_Proxy_Info {
    IP_Port ip_port;
    uint8_t proxy_type; // a value from TCP_PROXY_TYPE
} TCP_Proxy_Info;

typedef enum TCP_Client_Status {
    TCP_CLIENT_NO_STATUS,
    TCP_CLIENT_PROXY_HTTP_CONNECTING,
    TCP_CLIENT_PROXY_SOCKS5_CONNECTING,
    TCP_CLIENT_PROXY_SOCKS5_UNCONFIRMED,
    TCP_CLIENT_CONNECTING,
    TCP_CLIENT_UNCONFIRMED,
    TCP_CLIENT_CONFIRMED,
    TCP_CLIENT_DISCONNECTED,
} TCP_Client_Status;

typedef enum TCP_Client_Event_Type {
    TCP_CLIENT_EVENT_NONE = 0,
    TCP_CLIENT_EVENT_ROUTING_RESPONSE,
    TCP_CLIENT_EVENT_STATUS,
    TCP_CLIENT_EVENT_DATA,
    TCP_CLIENT_EVENT_OOB_DATA,
    TCP_CLIENT_EVENT_ONION_RESPONSE,
    TCP_CLIENT_EVENT_FORWARDING,
} TCP_Client_Event_Type;

typedef struct TCP_Client_Event {
    TCP_Client_Event_Type type;
    uint8_t connection_id;
    int number;
    uint8_t status;
    uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE];
    uint16_t length;
    uint8_t data[MAX_PACKET_SIZE];
} TCP_Client_Event;

typedef struct TCP_Client_Connection TCP_Client_Connection;

const uint8_t *_Nonnull TOX_COUNTED_BY(CRYPTO_PUBLIC_KEY_SIZE) tcp_con_public_key(const TCP_Client_Connection *_Nonnull con);
IP_Port tcp_con_ip_port(const TCP_Client_Connection *_Nonnull con);
TCP_Client_Status tcp_con_status(const TCP_Client_Connection *_Nonnull con);
int tcp_con_custom_number(const TCP_Client_Connection *_Nonnull con);
Ev_Watch_Id tcp_con_watch(const TCP_Client_Connection *_Nonnull con);

/** @brief Handle an EV_ERROR event from the event loop for this TCP client. */
void tcp_client_handle_ev_error(TCP_Client_Connection *_Nonnull conn, Ev *_Nonnull ev, const Logger *_Nullable logger);

/** @brief Create new TCP connection to ip_port/public_key. */
TCP_Client_Connection *TOX_OWNED _Nullable new_tcp_connection(
    const Logger *_Nonnull logger, const Memory *TOX_STATIC _Nonnull mem, const Mono_Time *_Nonnull mono_time,
    const Random *TOX_STATIC _Nonnull rng, const Network *TOX_STATIC _Nonnull ns, Ev *_Nonnull ev,
    const IP_Port *_Nonnull ip_port, const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
    const uint8_t self_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
    const uint8_t self_secret_key[_Nonnull CRYPTO_SECRET_KEY_SIZE],
    const TCP_Proxy_Info *_Nullable proxy_info, int custom_number);

/** Advance TCP handshake, proxy negotiation, pending sends, and keepalive pings. */
void do_tcp_connection(const Logger *_Nonnull logger, const Mono_Time *_Nonnull mono_time,
                       TCP_Client_Connection *_Nonnull tcp_connection, Net_Profile *_Nullable net_profile);

/** Poll the next decoded packet event from a confirmed TCP client connection. */
bool tcp_client_poll_event(const Logger *_Nonnull logger, TCP_Client_Connection *_Nonnull tcp_connection,
                           Net_Profile *_Nullable net_profile, TCP_Client_Event *_Nonnull out_event);

/** Kill the TCP connection. */
void kill_tcp_connection(TCP_Client_Connection *TOX_OWNED _Nullable tcp_connection, Ev *_Nullable ev,
                         const Logger *_Nullable logger);

int send_onion_request(const Logger *_Nonnull logger, TCP_Client_Connection *_Nonnull con,
                       Net_Profile *_Nullable net_profile,
                       const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length);

int send_forward_request_tcp(const Logger *_Nonnull logger, TCP_Client_Connection *_Nonnull con,
                             Net_Profile *_Nullable net_profile, const IP_Port *_Nonnull dest,
                             const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length);

int send_routing_request(const Logger *_Nonnull logger, TCP_Client_Connection *_Nonnull con,
                         Net_Profile *_Nullable net_profile,
                         const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);

int send_disconnect_request(const Logger *_Nonnull logger, TCP_Client_Connection *_Nonnull con,
                            Net_Profile *_Nullable net_profile, uint8_t con_id);

int set_tcp_connection_number(TCP_Client_Connection *_Nonnull con, uint8_t con_id, int number);

int send_data(const Logger *_Nonnull logger, TCP_Client_Connection *_Nonnull con,
              Net_Profile *_Nullable net_profile, uint8_t con_id,
              const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length);

int send_oob_packet(const Logger *_Nonnull logger, TCP_Client_Connection *_Nonnull con,
                    Net_Profile *_Nullable net_profile,
                    const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                    const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_TCP_CLIENT_H */

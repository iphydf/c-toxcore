/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2014 Tox project.
 */

/**
 * Implementation of the TCP relay server part of Tox.
 */
#ifndef C_TOXCORE_TOXCORE_TCP_SERVER_H
#define C_TOXCORE_TOXCORE_TCP_SERVER_H

#include <stdbool.h>
#include <stdint.h>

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
#include "onion.h"
#include "rng.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MAX_INCOMING_CONNECTIONS 256U

/** The most clients we relay for at once. */
#define MAX_ACCEPTED_CONNECTIONS 32768U

#define TCP_MAX_BACKLOG MAX_INCOMING_CONNECTIONS

#define ARRAY_ENTRY_SIZE 6

typedef enum TCP_Status {
    TCP_STATUS_NO_STATUS,
    TCP_STATUS_CONNECTED,
    TCP_STATUS_UNCONFIRMED,
    TCP_STATUS_CONFIRMED,
} TCP_Status;

typedef struct TCP_Server TCP_Server;

const uint8_t *_Nonnull TOX_COUNTED_BY(CRYPTO_PUBLIC_KEY_SIZE) tcp_server_public_key(const TCP_Server *_Nonnull tcp_server);
size_t tcp_server_listen_count(const TCP_Server *_Nonnull tcp_server);

/** Create new TCP server instance. */
TCP_Server *TOX_OWNED _Nullable new_tcp_server(
    const Logger *_Nonnull logger, const Memory *TOX_STATIC _Nonnull mem,
    const Random *TOX_STATIC _Nonnull rng, const Network *TOX_STATIC _Nonnull ns,
    Ev *_Nonnull ev, bool ipv6_enabled, uint16_t num_sockets,
    const uint16_t *_Nonnull TOX_COUNTED_BY(num_sockets) ports,
    const uint8_t secret_key[_Nonnull CRYPTO_SECRET_KEY_SIZE]);

/** Handle a ready socket event reported by `ev_poll` with `EV_TAG_TCP_SERVER`. */
void tcp_server_handle_event(TCP_Server *_Nonnull tcp_server, const Logger *_Nonnull logger,
                             const Mono_Time *_Nonnull mono_time, Ev *_Nonnull ev,
                             Networking_Core *_Nullable net, const Onion *_Nullable onion,
                             const Forwarding *_Nullable forwarding, uint32_t key, Ev_Events events);

/** Deliver an onion RECV_1 response to a connected TCP relay client. */
int tcp_server_handle_onion_recv_1(TCP_Server *_Nonnull tcp_server, const Logger *_Nonnull logger,
                                   const Destination *_Nonnull dest,
                                   const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length);

/** Deliver a forwarded reply with SENDBACK_TCP to a connected TCP relay client. */
bool tcp_server_handle_forward_reply(TCP_Server *_Nonnull tcp_server, const Logger *_Nonnull logger,
                                     const uint8_t *_Nonnull TOX_COUNTED_BY(sendback_data_len) sendback_data,
                                     uint16_t sendback_data_len,
                                     const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length);

/** Run periodic TCP server maintenance (pings, pending sends). */
void do_tcp_server(TCP_Server *_Nonnull tcp_server, const Logger *_Nonnull logger,
                   const Mono_Time *_Nonnull mono_time, Ev *_Nonnull ev);

/** Kill the TCP server. */
void kill_tcp_server(TCP_Server *TOX_OWNED _Nullable tcp_server, Ev *_Nullable ev,
                     const Logger *_Nullable logger);

/** Returns a pointer to the net profile associated with `tcp_server`. */
const Net_Profile *_Nullable tcp_server_get_net_profile(const TCP_Server *_Nullable tcp_server);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_TCP_SERVER_H */

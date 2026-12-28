/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2019-2026 The TokTok team.
 */

#ifndef C_TOXCORE_TOXCORE_FORWARDING_H
#define C_TOXCORE_TOXCORE_FORWARDING_H

#include <stdbool.h>
#include <stdint.h>

#include "DHT.h"
#include "attributes.h"
#include "crypto_core.h"
#include "logger.h"
#include "mem.h"
#include "mono_time.h"
#include "net.h"
#include "network.h"
#include "rng.h"

#ifdef __cplusplus
extern "C" {
#endif

#define SENDBACK_IPPORT 0
#define SENDBACK_FORWARD 1
#define SENDBACK_TCP 2

#define MAX_SENDBACK_SIZE (0xff - 1)
#define MAX_FORWARD_DATA_SIZE (MAX_UDP_PACKET_SIZE - (1 + 1 + MAX_SENDBACK_SIZE))

#define MAX_FORWARD_CHAIN_LENGTH 4

#define MAX_PACKED_IPPORT_SIZE (1 + SIZE_IP6 + sizeof(uint16_t))

typedef struct Forwarding Forwarding;

typedef enum Forwarding_Event_Type {
    FORWARDING_EVENT_NONE = 0,
    FORWARDING_EVENT_REQUEST,
    FORWARDING_EVENT_RESPONSE,
    FORWARDING_EVENT_TCP_REPLY,
} Forwarding_Event_Type;

typedef struct Forwarding_Event {
    Forwarding_Event_Type type;
    IP_Port forwarder;
    uint16_t sendback_offset;
    uint16_t sendback_length;
    uint16_t data_offset;
    uint16_t data_length;
} Forwarding_Event;

bool send_forward_request(Networking_Core *_Nonnull net, const Logger *_Nonnull log,
                          const IP_Port *_Nonnull forwarder,
                          const uint8_t *_Nonnull TOX_COUNTED_BY(chain_length * CRYPTO_PUBLIC_KEY_SIZE) chain_keys,
                          uint16_t chain_length,
                          const uint8_t *_Nonnull TOX_COUNTED_BY(data_length) data, uint16_t data_length);

uint16_t forward_chain_packet_size(uint16_t chain_length, uint16_t data_length);

bool create_forward_chain_packet(const uint8_t *_Nonnull TOX_COUNTED_BY(chain_length * CRYPTO_PUBLIC_KEY_SIZE) chain_keys,
                                 uint16_t chain_length,
                                 const uint8_t *_Nonnull TOX_COUNTED_BY(data_length) data, uint16_t data_length,
                                 uint8_t *_Nonnull TOX_COUNTED_BY(packet_length) packet, uint16_t packet_length);

bool forward_reply(Networking_Core *_Nonnull net, const Logger *_Nonnull log,
                   const IP_Port *_Nonnull forwarder,
                   const uint8_t *_Nonnull TOX_COUNTED_BY(sendback_length) sendback, uint16_t sendback_length,
                   const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length);

bool send_forwarding(const Forwarding *_Nonnull forwarding, const Logger *_Nonnull log,
                     const Mono_Time *_Nonnull mono_time, Networking_Core *_Nonnull net,
                     const IP_Port *_Nonnull dest,
                     const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(sendback_data_len) sendback_data,
                     uint16_t sendback_data_len,
                     const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length);

int forwarding_handle_forward_request(const Forwarding *_Nonnull forwarding, const Logger *_Nonnull log,
                                      const Mono_Time *_Nonnull mono_time, const DHT *_Nonnull dht,
                                      Networking_Core *_Nonnull net, const IP_Port *_Nonnull source,
                                      const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length);

int forwarding_handle_forward_reply(const Forwarding *_Nonnull forwarding, const Logger *_Nonnull log,
                                    const Mono_Time *_Nonnull mono_time, Networking_Core *_Nonnull net,
                                    const IP_Port *_Nonnull source,
                                    const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length,
                                    Forwarding_Event *_Nonnull out_event);

int forwarding_handle_forwarding(const Forwarding *_Nonnull forwarding, const Logger *_Nonnull log,
                                 const Mono_Time *_Nonnull mono_time, const DHT *_Nonnull dht,
                                 Networking_Core *_Nonnull net, const IP_Port *_Nonnull source,
                                 const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length,
                                 Forwarding_Event *_Nonnull out_event);

Forwarding *TOX_OWNED _Nullable new_forwarding(const Memory *_Nonnull mem, const Random *_Nonnull rng);

void kill_forwarding(Forwarding *TOX_OWNED _Nullable forwarding);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_FORWARDING_H */

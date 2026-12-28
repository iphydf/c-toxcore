/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2019-2026 The TokTok team.
 */

#include "forwarding.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include "DHT.h"
#include "attributes.h"
#include "ccompat.h"
#include "crypto_core.h"
#include "logger.h"
#include "mem.h"
#include "mono_time.h"
#include "network.h"
#include "timed_auth.h"

struct Forwarding {
    uint8_t hmac_key[CRYPTO_HMAC_KEY_SIZE];
};

#define SENDBACK_TIMEOUT 3600

bool send_forward_request(Networking_Core *net, const Logger *log, const IP_Port *forwarder,
                          const uint8_t *TOX_COUNTED_BY(chain_length * CRYPTO_PUBLIC_KEY_SIZE) chain_keys,
                          uint16_t chain_length,
                          const uint8_t *TOX_COUNTED_BY(data_length) data, uint16_t data_length)
{
    if (chain_length == 0 || chain_length > MAX_FORWARD_CHAIN_LENGTH
            || data_length > MAX_FORWARD_DATA_SIZE) {
        return false;
    }

    const uint16_t len = forward_chain_packet_size(chain_length, data_length);
    uint8_t packet[MAX_FORWARD_CHAIN_LENGTH * (1 + CRYPTO_PUBLIC_KEY_SIZE) + MAX_FORWARD_DATA_SIZE] = {0};

    if (len > sizeof(packet)) {
        return false;
    }

    return create_forward_chain_packet(chain_keys, chain_length, data, data_length, packet, len)
           && sendpacket(net, log, forwarder, packet, len) == len;
}

uint16_t forward_chain_packet_size(uint16_t chain_length, uint16_t data_length)
{
    return (uint16_t)(chain_length * (1 + CRYPTO_PUBLIC_KEY_SIZE) + data_length);
}

bool create_forward_chain_packet(const uint8_t *TOX_COUNTED_BY(chain_length * CRYPTO_PUBLIC_KEY_SIZE) chain_keys,
                                 uint16_t chain_length,
                                 const uint8_t *TOX_COUNTED_BY(data_length) data, uint16_t data_length,
                                 uint8_t *TOX_COUNTED_BY(packet_length) packet, uint16_t packet_length)
{
    if (chain_length == 0 || chain_length > MAX_FORWARD_CHAIN_LENGTH
            || data_length > MAX_FORWARD_DATA_SIZE
            || packet_length < forward_chain_packet_size(chain_length, data_length)) {
        return false;
    }

    uint16_t offset = 0;

    for (uint16_t j = 0; j < chain_length; ++j) {
        packet[offset] = NET_PACKET_FORWARD_REQUEST;
        ++offset;
        memcpy(packet + offset, chain_keys + (size_t)j * CRYPTO_PUBLIC_KEY_SIZE, CRYPTO_PUBLIC_KEY_SIZE);
        offset += CRYPTO_PUBLIC_KEY_SIZE;
    }

    if (data_length > 0) {
        memcpy(packet + offset, data, data_length);
    }
    return true;
}

static uint16_t forwarding_packet_length(uint16_t sendback_data_len, uint16_t data_length)
{
    const uint16_t sendback_len = sendback_data_len == 0 ? 0 : (uint16_t)(TIMED_AUTH_SIZE + sendback_data_len);
    return (uint16_t)(1 + 1 + sendback_len + data_length);
}

static bool create_forwarding_packet(const Forwarding *_Nonnull forwarding, const Mono_Time *_Nonnull mono_time,
                                     const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(sendback_data_len) sendback_data,
                                     uint16_t sendback_data_len,
                                     const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length,
                                     uint8_t *_Nonnull TOX_COUNTED_BY(packet_length) packet, uint16_t packet_length)
{
    if (packet_length < 2) {
        return false;
    }

    packet[0] = NET_PACKET_FORWARDING;
    if (sendback_data_len == 0) {
        if (packet_length < 2U + length) {
            return false;
        }

        packet[1] = 0;
        if (length > 0) {
            memcpy(packet + 2, data, length);
        }
    } else {
        if (sendback_data == nullptr || sendback_data_len > MAX_SENDBACK_SIZE - TIMED_AUTH_SIZE) {
            return false;
        }

        const uint16_t sendback_len = (uint16_t)(TIMED_AUTH_SIZE + sendback_data_len);

        if (packet_length < 2U + sendback_len + length) {
            return false;
        }

        packet[1] = (uint8_t)sendback_len;
        generate_timed_auth(mono_time, SENDBACK_TIMEOUT, forwarding->hmac_key, sendback_data,
                            sendback_data_len, packet + 2);
        memcpy(packet + 2 + TIMED_AUTH_SIZE, sendback_data, sendback_data_len);

        if (length > 0) {
            memcpy(packet + 2 + sendback_len, data, length);
        }
    }

    return true;
}

bool send_forwarding(const Forwarding *forwarding, const Logger *log, const Mono_Time *mono_time,
                     Networking_Core *net, const IP_Port *dest,
                     const uint8_t *TOX_COUNTED_BY_OR_NULL(sendback_data_len) sendback_data,
                     uint16_t sendback_data_len,
                     const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length > MAX_FORWARD_DATA_SIZE) {
        return false;
    }
    if (sendback_data_len > 0 && sendback_data_len > MAX_SENDBACK_SIZE - TIMED_AUTH_SIZE) {
        return false;
    }

    const uint16_t len = forwarding_packet_length(sendback_data_len, length);
    uint8_t packet[MAX_UDP_PACKET_SIZE] = {0};
    if (len > sizeof(packet)) {
        return false;
    }

    if (!create_forwarding_packet(forwarding, mono_time, sendback_data, sendback_data_len, data, length, packet, len)) {
        return false;
    }
    return sendpacket(net, log, dest, packet, len) == len;
}

#define FORWARD_REQUEST_MIN_PACKET_SIZE (1U + CRYPTO_PUBLIC_KEY_SIZE)

static bool handle_forward_request_dht(const Forwarding *_Nonnull forwarding, const Logger *_Nonnull log,
                                       const Mono_Time *_Nonnull mono_time, const DHT *_Nonnull dht,
                                       Networking_Core *_Nonnull net,
                                       const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(sendback_data_len) sendback_data,
                                       uint16_t sendback_data_len,
                                       const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length)
{
    if (length < FORWARD_REQUEST_MIN_PACKET_SIZE) {
        return false;
    }

    const uint8_t *const public_key = packet + 1;
    const uint16_t forward_data_len = (uint16_t)(length - (1 + CRYPTO_PUBLIC_KEY_SIZE));
    const uint8_t *const forward_data = packet + (1 + CRYPTO_PUBLIC_KEY_SIZE);

    if (TIMED_AUTH_SIZE + sendback_data_len > MAX_SENDBACK_SIZE ||
            forward_data_len > MAX_FORWARD_DATA_SIZE) {
        return false;
    }

    const uint16_t len = forwarding_packet_length(sendback_data_len, forward_data_len);
    uint8_t forwarding_packet[MAX_UDP_PACKET_SIZE] = {0};
    if (len > sizeof(forwarding_packet)) {
        return false;
    }

    if (!create_forwarding_packet(forwarding, mono_time, sendback_data, sendback_data_len, forward_data, forward_data_len,
                                  forwarding_packet, len)) {
        return false;
    }

    return route_packet(dht, net, log, public_key, forwarding_packet, len) == len;
}

int forwarding_handle_forward_request(const Forwarding *forwarding, const Logger *log,
                                      const Mono_Time *mono_time, const DHT *dht,
                                      Networking_Core *net, const IP_Port *source,
                                      const uint8_t *TOX_COUNTED_BY(length) packet, uint16_t length)
{
    uint8_t sendback_data[1 + MAX_PACKED_IPPORT_SIZE] = {0};
    sendback_data[0] = SENDBACK_IPPORT;

    const int ipport_length = pack_ip_port(log, sendback_data + 1, MAX_PACKED_IPPORT_SIZE, source);

    if (ipport_length < 0) {
        return 1;
    }

    return handle_forward_request_dht(forwarding, log, mono_time, dht, net,
                                      sendback_data, (uint16_t)(1 + ipport_length), packet, length) ? 0 : 1;
}

#define MIN_NONEMPTY_SENDBACK_SIZE TIMED_AUTH_SIZE
#define FORWARD_REPLY_MIN_PACKET_SIZE (1U + 1U + MIN_NONEMPTY_SENDBACK_SIZE)

int forwarding_handle_forward_reply(const Forwarding *forwarding, const Logger *log,
                                    const Mono_Time *mono_time, Networking_Core *net,
                                    const IP_Port *source,
                                    const uint8_t *TOX_COUNTED_BY(length) packet, uint16_t length,
                                    Forwarding_Event *out_event)
{
    (void)source;
    memset(out_event, 0, sizeof(*out_event));

    if (length < FORWARD_REPLY_MIN_PACKET_SIZE) {
        return 1;
    }

    const uint8_t sendback_len = packet[1];

    if (sendback_len > MAX_SENDBACK_SIZE) {
        return 1;
    }

    if (sendback_len < TIMED_AUTH_SIZE + 1) {
        return 1;
    }

    const uint16_t sendback_data_len = (uint16_t)(sendback_len - TIMED_AUTH_SIZE);

    if (length < 2U + sendback_len) {
        return 1;
    }

    const uint16_t sendback_data_off = (uint16_t)(2U + TIMED_AUTH_SIZE);
    const uint16_t to_forward_off = (uint16_t)(2U + sendback_len);
    const uint16_t to_forward_len = (uint16_t)(length - to_forward_off);

    if (!check_timed_auth(mono_time, SENDBACK_TIMEOUT, forwarding->hmac_key,
                          packet + sendback_data_off, sendback_data_len, packet + 2)) {
        return 1;
    }

    if (packet[sendback_data_off] == SENDBACK_IPPORT) {
        IP_Port dest = {0};

        if (unpack_ip_port(&dest, packet + sendback_data_off + 1, (uint16_t)(sendback_data_len - 1))
                != (int)(sendback_data_len - 1)) {
            return 1;
        }

        return send_forwarding(forwarding, log, mono_time, net, &dest, nullptr, 0,
                               packet + to_forward_off, to_forward_len) ? 0 : 1;
    }

    if (packet[sendback_data_off] == SENDBACK_FORWARD) {
        IP_Port forwarder = {0};
        const int ipport_length = unpack_ip_port(&forwarder, packet + sendback_data_off + 1, (uint16_t)(sendback_data_len - 1));

        if (ipport_length < 0) {
            return 1;
        }

        const uint16_t forward_sendback_off = (uint16_t)(sendback_data_off + 1 + ipport_length);
        const uint16_t forward_sendback_len = (uint16_t)(sendback_data_len - (1 + ipport_length));

        return forward_reply(net, log, &forwarder, packet + forward_sendback_off, forward_sendback_len,
                             packet + to_forward_off, to_forward_len) ? 0 : 1;
    }

    out_event->type = FORWARDING_EVENT_TCP_REPLY;
    out_event->sendback_offset = sendback_data_off;
    out_event->sendback_length = sendback_data_len;
    out_event->data_offset = to_forward_off;
    out_event->data_length = to_forward_len;
    return 0;
}

#define FORWARDING_MIN_PACKET_SIZE 2U

int forwarding_handle_forwarding(const Forwarding *forwarding, const Logger *log,
                                 const Mono_Time *mono_time, const DHT *dht,
                                 Networking_Core *net, const IP_Port *source,
                                 const uint8_t *TOX_COUNTED_BY(length) packet, uint16_t length,
                                 Forwarding_Event *out_event)
{
    memset(out_event, 0, sizeof(*out_event));

    if (length < FORWARDING_MIN_PACKET_SIZE) {
        return 1;
    }

    const uint8_t sendback_len = packet[1];

    if (length < 2U + sendback_len) {
        return 1;
    }

    const uint16_t sendback_off = 2U;
    const uint16_t forwarded_off = (uint16_t)(2U + sendback_len);
    const uint16_t forwarded_len = (uint16_t)(length - forwarded_off);

    if (forwarded_len >= 1 && packet[forwarded_off] == NET_PACKET_FORWARD_REQUEST) {
        uint8_t sendback_data[1 + MAX_PACKED_IPPORT_SIZE + MAX_SENDBACK_SIZE + 1] = {0};
        sendback_data[0] = SENDBACK_FORWARD;

        const int ipport_length = pack_ip_port(log, sendback_data + 1, MAX_PACKED_IPPORT_SIZE, source);

        if (ipport_length < 0) {
            return 1;
        }

        if (sendback_len > 0) {
            memcpy(sendback_data + 1 + ipport_length, packet + sendback_off, sendback_len);
        }

        return handle_forward_request_dht(forwarding, log, mono_time, dht, net,
                                          sendback_data, (uint16_t)(1 + ipport_length + sendback_len),
                                          packet + forwarded_off, forwarded_len) ? 0 : 1;
    }

    if (sendback_len > 0) {
        out_event->type = FORWARDING_EVENT_REQUEST;
        out_event->forwarder = *source;
        out_event->sendback_offset = sendback_off;
        out_event->sendback_length = sendback_len;
        out_event->data_offset = forwarded_off;
        out_event->data_length = forwarded_len;
        return 0;
    }

    out_event->type = FORWARDING_EVENT_RESPONSE;
    out_event->data_offset = forwarded_off;
    out_event->data_length = forwarded_len;
    return 0;
}

bool forward_reply(Networking_Core *net, const Logger *log, const IP_Port *forwarder,
                   const uint8_t *TOX_COUNTED_BY(sendback_length) sendback, uint16_t sendback_length,
                   const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (sendback_length > MAX_SENDBACK_SIZE || length > MAX_FORWARD_DATA_SIZE) {
        return false;
    }

    const uint16_t len = (uint16_t)(2U + sendback_length + length);
    uint8_t packet[MAX_UDP_PACKET_SIZE] = {0};
    if (len > sizeof(packet)) {
        return false;
    }

    packet[0] = NET_PACKET_FORWARD_REPLY;
    packet[1] = (uint8_t)sendback_length;
    if (sendback_length > 0) {
        memcpy(packet + 2, sendback, sendback_length);
    }
    if (length > 0) {
        memcpy(packet + 2 + sendback_length, data, length);
    }
    return sendpacket(net, log, forwarder, packet, len) == len;
}

Forwarding *TOX_OWNED _Nullable new_forwarding(const Memory *mem, const Random *rng)
{
    (void)mem;
    Forwarding *forwarding = (Forwarding *)calloc(1, sizeof(Forwarding));

    if (forwarding == nullptr) {
        return nullptr;
    }

    new_hmac_key(rng, forwarding->hmac_key);
    return forwarding;
}

void kill_forwarding(Forwarding *TOX_OWNED _Nullable forwarding)
{
    if (forwarding == nullptr) {
        return;
    }

    crypto_memzero(forwarding->hmac_key, CRYPTO_HMAC_KEY_SIZE);
    free(forwarding);
}

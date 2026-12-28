/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2014 Tox project.
 */

#include "TCP_common.h"

#include <stdlib.h>
#include <string.h>

#include "attributes.h"
#include "ccompat.h"
#include "crypto_core.h"
#include "logger.h"
#include "mem.h"
#include "net.h"
#include "network.h"

void wipe_priority_list(TCP_Connection *con)
{
    const uint32_t cap = con->priority_queue_cap;
    TCP_Priority_Item *queue = TOX_TAKE(con->priority_queue);
    TOX_SET(con->priority_queue, con->priority_queue_cap, nullptr, 0);
    con->priority_queue_head = 0;
    con->priority_queue_length = 0;

    if (queue != nullptr) {
        for (uint32_t i = 0; i < cap; ++i) {
            TCP_Priority_Item *it = &queue[i];
            uint8_t *old = TOX_TAKE(it->data);
            TOX_SET(it->data, it->size, nullptr, 0);
            free(old);
        }
        uint8_t *first = TOX_TAKE(queue->data);
        free(first);
        free(queue);
    }
}

void tcp_connection_cleanup(TCP_Connection *TOX_EMPTIES con)
{
    const uint32_t cap = con->priority_queue_cap;
    TCP_Priority_Item *queue = TOX_TAKE(con->priority_queue);
    TOX_SET(con->priority_queue, con->priority_queue_cap, nullptr, 0);
    con->priority_queue_head = 0;
    con->priority_queue_length = 0;

    if (queue != nullptr) {
        for (uint32_t i = 0; i < cap; ++i) {
            TCP_Priority_Item *it = &queue[i];
            uint8_t *old = TOX_TAKE(it->data);
            TOX_SET(it->data, it->size, nullptr, 0);
            free(old);
        }
        uint8_t *first = TOX_TAKE(queue->data);
        free(first);
        free(queue);
    }

    uint8_t *partial = TOX_TAKE(con->recv_partial);
    TOX_SET(con->recv_partial, con->recv_partial_wanted, nullptr, 0);
    con->recv_partial_length = 0;
    free(partial);
}

int send_pending_data_nonpriority(const Logger *logger, TCP_Connection *con)
{
    if (con->last_packet_length == 0) {
        return 0;
    }

    if (con->last_packet_sent > con->last_packet_length || con->last_packet_length > sizeof(con->last_packet)) {
        return -1;
    }

    const uint16_t left = con->last_packet_length - con->last_packet_sent;
    const int len = net_send(con->ns, logger, con->sock, con->last_packet + con->last_packet_sent, left, &con->ip_port);

    if (len <= 0) {
        return -1;
    }

    if ((uint16_t)len == left) {
        con->last_packet_length = 0;
        con->last_packet_sent = 0;
        return 0;
    }

    con->last_packet_sent += (uint16_t)len;
    return -1;
}

int send_pending_data(const Logger *logger, TCP_Connection *con)
{
    if (send_pending_data_nonpriority(logger, con) == -1) {
        return -1;
    }

    if (con->priority_queue == nullptr || con->priority_queue_cap == 0) {
        return 0;
    }

    while (con->priority_queue_length > 0) {
        const uint32_t idx = con->priority_queue_head % con->priority_queue_cap;
        TCP_Priority_Item *it = &con->priority_queue[idx];
        if (it->data == nullptr || it->sent > it->size) {
            uint8_t *old = TOX_TAKE(it->data);
            TOX_SET(it->data, it->size, nullptr, 0);
            it->sent = 0;
            free(old);
            con->priority_queue_head = (con->priority_queue_head + 1U) % con->priority_queue_cap;
            --con->priority_queue_length;
            continue;
        }

        const uint16_t left = it->size - it->sent;
        const int len = net_send(con->ns, logger, con->sock, it->data + it->sent, left, &con->ip_port);

        if (len != left) {
            if (len > 0) {
                it->sent += (uint16_t)len;
            }
            break;
        }

        uint8_t *old = TOX_TAKE(it->data);
        TOX_SET(it->data, it->size, nullptr, 0);
        it->sent = 0;
        free(old);
        con->priority_queue_head = (con->priority_queue_head + 1U) % con->priority_queue_cap;
        --con->priority_queue_length;
    }

    return con->priority_queue_length == 0 ? 0 : -1;
}

static bool grow_priority_queue(TCP_Connection *_Nonnull con)
{
    const uint32_t new_cap = con->priority_queue_cap == 0 ? 16U : con->priority_queue_cap * 2U;
    if (new_cap > TCP_MAX_PRIORITY_PACKETS * 2U) {
        return false;
    }

    TCP_Priority_Item *new_q = (TCP_Priority_Item *)calloc(new_cap, sizeof(TCP_Priority_Item));
    if (new_q == nullptr) {
        return false;
    }

    const uint32_t old_cap = con->priority_queue_cap;
    const uint32_t old_head = con->priority_queue_head;
    const uint32_t old_len = con->priority_queue_length;
    TCP_Priority_Item *old_q = TOX_TAKE(con->priority_queue);

    if (old_q != nullptr) {
        if (old_cap > 0) {
            for (uint32_t i = 0; i < old_len; ++i) {
                TCP_Priority_Item *src = &old_q[(old_head + i) % old_cap];
                TCP_Priority_Item *dst = &new_q[i];
                const uint16_t sz = src->size;
                const uint16_t sent = src->sent;
                uint8_t *buf = TOX_TAKE(src->data);
                TOX_SET(src->data, src->size, nullptr, 0);
                uint8_t *old_dst = TOX_TAKE(dst->data);
                TOX_SET(dst->data, dst->size, buf, sz);
                free(old_dst);
                dst->sent = sent;
            }
            for (uint32_t i = 0; i < old_cap; ++i) {
                TCP_Priority_Item *it = &old_q[i];
                uint8_t *rem = TOX_TAKE(it->data);
                TOX_SET(it->data, it->size, nullptr, 0);
                free(rem);
            }
        }
        uint8_t *first = TOX_TAKE(old_q->data);
        free(first);
        free(old_q);
    }

    TOX_SET(con->priority_queue, con->priority_queue_cap, new_q, new_cap);
    con->priority_queue_head = 0;
    return true;
}

static bool add_priority(TCP_Connection *_Nonnull con, const uint8_t *_Nonnull TOX_COUNTED_BY(size) packet, uint16_t size, uint16_t sent)
{
    if (con->priority_queue_length >= con->priority_queue_cap) {
        if (!grow_priority_queue(con)) {
            return false;
        }
    }

    if (con->priority_queue == nullptr || con->priority_queue_cap == 0) {
        return false;
    }

    uint8_t *data = (uint8_t *)calloc(size > 0 ? size : 1U, 1);
    if (data == nullptr) {
        return false;
    }

    if (size > 0) {
        memcpy(data, packet, size);
    }

    const uint32_t tail = (con->priority_queue_head + con->priority_queue_length) % con->priority_queue_cap;
    TCP_Priority_Item *it = &con->priority_queue[tail];
    uint8_t *old = TOX_TAKE(it->data);
    TOX_SET(it->data, it->size, data, size);
    it->sent = sent;
    free(old);
    ++con->priority_queue_length;
    return true;
}

int write_packet_tcp_secure_connection(const Logger *logger, TCP_Connection *con, Net_Profile *net_profile,
                                       const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length, bool priority)
{
    if (length == 0 || length + CRYPTO_MAC_SIZE > MAX_PACKET_SIZE) {
        return -1;
    }

    bool sendpriority = true;

    if (send_pending_data(logger, con) == -1) {
        if (priority) {
            if (con->priority_queue_length >= TCP_MAX_PRIORITY_PACKETS) {
                return 0;
            }
            sendpriority = false;
        } else {
            return 0;
        }
    }

    const uint16_t packet_size = (uint16_t)(sizeof(uint16_t) + length + CRYPTO_MAC_SIZE);
    uint8_t packet[2 + MAX_PACKET_SIZE] = {0};

    const uint16_t c_length = net_htons((uint16_t)(length + CRYPTO_MAC_SIZE));
    memcpy(packet, &c_length, sizeof(uint16_t));
    int len = encrypt_data_symmetric(con->mem, con->shared_key, con->sent_nonce, data, length, packet + sizeof(uint16_t));

    if (len < 0 || (unsigned int)len != (packet_size - sizeof(uint16_t))) {
        return -1;
    }

    if (priority) {
        len = sendpriority ? net_send(con->ns, logger, con->sock, packet, packet_size, &con->ip_port) : 0;

        if (len <= 0) {
            len = 0;
        }

        increment_nonce(con->sent_nonce);

        if ((unsigned int)len != packet_size && !add_priority(con, packet, packet_size, (uint16_t)len)) {
            return 0;
        }

        netprof_record_packet(net_profile, data[0], length, PACKET_DIRECTION_SEND);
        return 1;
    }

    len = net_send(con->ns, logger, con->sock, packet, packet_size, &con->ip_port);

    if (len <= 0) {
        return 0;
    }

    increment_nonce(con->sent_nonce);
    netprof_record_packet(net_profile, data[0], length, PACKET_DIRECTION_SEND);

    if ((unsigned int)len == packet_size) {
        return 1;
    }

    memcpy(con->last_packet, packet, packet_size);
    con->last_packet_length = packet_size;
    con->last_packet_sent = (uint16_t)len;
    return 1;
}

void tcp_free_recv_partial(TCP_Connection *con)
{
    uint8_t *old = TOX_TAKE(con->recv_partial);
    TOX_SET(con->recv_partial, con->recv_partial_wanted, nullptr, 0);
    con->recv_partial_length = 0;
    free(old);
}

int read_tcp_packet(const Logger *logger, TCP_Connection *con, uint8_t *TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length == 0) {
        return 0;
    }

    const uint16_t count = net_socket_data_recv_buffer(con->ns, con->sock);

    if (con->recv_partial == nullptr) {
        if (count >= length) {
            const int len = net_recv(con->ns, logger, con->sock, data, length, &con->ip_port);

            if (len != length) {
                LOGGER_ERROR(logger, "FAIL recv packet");
                return -1;
            }

            return len;
        }

        if (count == 0) {
            return -1;
        }

        uint8_t *partial = (uint8_t *)calloc(length, 1);

        if (partial == nullptr) {
            return -1;
        }

        uint8_t *old = TOX_TAKE(con->recv_partial);
        TOX_SET(con->recv_partial, con->recv_partial_wanted, partial, length);
        con->recv_partial_length = 0;
        free(old);
    }

    if (con->recv_partial_wanted != length) {
        LOGGER_ERROR(logger, "asked for %d bytes while waiting for the rest of %d", length, con->recv_partial_wanted);
        return -1;
    }

    const uint16_t missing = length - con->recv_partial_length;
    const uint16_t take = count < missing ? count : missing;

    if (take > 0) {
        const int len = net_recv(con->ns, logger, con->sock, con->recv_partial + con->recv_partial_length, take, &con->ip_port);

        if (len != take) {
            LOGGER_ERROR(logger, "FAIL recv packet");
            return -1;
        }

        con->recv_partial_length += take;
    }

    if (con->recv_partial_length < length) {
        LOGGER_TRACE(logger, "have %d of the %d bytes asked for", con->recv_partial_length, length);
        return -1;
    }

    memcpy(data, con->recv_partial, length);
    tcp_free_recv_partial(con);
    return length;
}

static uint16_t read_tcp_length(const Logger *_Nonnull logger, TCP_Connection *_Nonnull con)
{
    if (ns_recvbuf(con->ns, con->sock) < 0) {
        LOGGER_DEBUG(logger, "connection was closed");
        return UINT16_MAX;
    }

    uint8_t length_buf[sizeof(uint16_t)] = {0};

    if (read_tcp_packet(logger, con, length_buf, sizeof(length_buf)) == -1) {
        return 0;
    }

    uint16_t length = 0;
    net_unpack_u16(length_buf, &length);

    if (length > MAX_PACKET_SIZE) {
        LOGGER_ERROR(logger, "TCP packet too large: %d > %d", length, MAX_PACKET_SIZE);
        return UINT16_MAX;
    }

    return length;
}

int read_packet_tcp_secure_connection(
    const Logger *logger, TCP_Connection *con, uint16_t *next_packet_length,
    uint8_t recv_nonce[CRYPTO_NONCE_SIZE], uint8_t *TOX_COUNTED_BY(max_len) data, uint16_t max_len)
{
    if (*next_packet_length == 0) {
        const uint16_t len = read_tcp_length(logger, con);

        if (len == UINT16_MAX) {
            return -1;
        }

        if (len == 0) {
            return 0;
        }

        *next_packet_length = len;
    }

    if (*next_packet_length > MAX_PACKET_SIZE || (uint32_t)max_len + CRYPTO_MAC_SIZE < *next_packet_length) {
        LOGGER_DEBUG(logger, "packet too large");
        return -1;
    }

    uint8_t data_encrypted[MAX_PACKET_SIZE] = {0};
    const uint16_t expected_len = *next_packet_length;
    const int len_packet = read_tcp_packet(logger, con, data_encrypted, expected_len);

    if (len_packet == -1) {
        return 0;
    }

    if (len_packet != expected_len) {
        LOGGER_WARNING(logger, "invalid packet length: %d, expected %d", len_packet, expected_len);
        return 0;
    }

    *next_packet_length = 0;

    if (len_packet < (int)CRYPTO_MAC_SIZE) {
        return -1;
    }

    const int len = decrypt_data_symmetric(con->mem, con->shared_key, recv_nonce, data_encrypted, (uint32_t)len_packet, data);

    if (len + (int)CRYPTO_MAC_SIZE != len_packet) {
        LOGGER_ERROR(logger, "decrypted length %d does not match expected length %d", len + CRYPTO_MAC_SIZE, len_packet);
        return -1;
    }

    increment_nonce(recv_nonce);

    return len;
}

const char *TOX_STATIC tcp_packet_type_to_string(Tcp_Packet type)
{
    switch (type) {
        case TCP_PACKET_ROUTING_REQUEST:
            return "TCP_PACKET_ROUTING_REQUEST";
        case TCP_PACKET_ROUTING_RESPONSE:
            return "TCP_PACKET_ROUTING_RESPONSE";
        case TCP_PACKET_CONNECTION_NOTIFICATION:
            return "TCP_PACKET_CONNECTION_NOTIFICATION";
        case TCP_PACKET_DISCONNECT_NOTIFICATION:
            return "TCP_PACKET_DISCONNECT_NOTIFICATION";
        case TCP_PACKET_PING:
            return "TCP_PACKET_PING";
        case TCP_PACKET_PONG:
            return "TCP_PACKET_PONG";
        case TCP_PACKET_OOB_SEND:
            return "TCP_PACKET_OOB_SEND";
        case TCP_PACKET_OOB_RECV:
            return "TCP_PACKET_OOB_RECV";
        case TCP_PACKET_ONION_REQUEST:
            return "TCP_PACKET_ONION_REQUEST";
        case TCP_PACKET_ONION_RESPONSE:
            return "TCP_PACKET_ONION_RESPONSE";
        case TCP_PACKET_FORWARD_REQUEST:
            return "TCP_PACKET_FORWARD_REQUEST";
        case TCP_PACKET_FORWARDING:
            return "TCP_PACKET_FORWARDING";
    }

    return "<invalid Tcp_Packet>";
}

bool tcp_packet_from_int(uint32_t value, Tcp_Packet *out_enum)
{
    switch (value) {
        case TCP_PACKET_ROUTING_REQUEST:
        case TCP_PACKET_ROUTING_RESPONSE:
        case TCP_PACKET_CONNECTION_NOTIFICATION:
        case TCP_PACKET_DISCONNECT_NOTIFICATION:
        case TCP_PACKET_PING:
        case TCP_PACKET_PONG:
        case TCP_PACKET_OOB_SEND:
        case TCP_PACKET_OOB_RECV:
        case TCP_PACKET_ONION_REQUEST:
        case TCP_PACKET_ONION_RESPONSE:
        case TCP_PACKET_FORWARD_REQUEST:
        case TCP_PACKET_FORWARDING: {
            *out_enum = (Tcp_Packet)value;
            return true;
        }
    }

    return false;
}

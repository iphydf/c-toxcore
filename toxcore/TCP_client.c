/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2014 Tox project.
 */

/**
 * Implementation of the TCP relay client part of Tox.
 */
#include "TCP_client.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "TCP_common.h"
#include "attributes.h"
#include "ccompat.h"
#include "crypto_core.h"
#include "forwarding.h"
#include "logger.h"
#include "mem.h"
#include "mono_time.h"
#include "net_profile.h"
#include "network.h"
#include "util.h"

typedef struct TCP_Client_Conn {
    uint8_t status; /* 0 if not used, 1 if other is offline, 2 if other is online. */
    uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE];
    int number;
} TCP_Client_Conn;

struct TCP_Client_Connection {
    TCP_Connection con;
    Ev_Watch_Id watch;
    TCP_Client_Status status;
    uint8_t self_public_key[CRYPTO_PUBLIC_KEY_SIZE]; /* our public key */
    uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE]; /* public key of the server */
    IP_Port ip_port; /* The ip and port of the server */
    TCP_Proxy_Info proxy_info;
    uint16_t proxy_answer_length; /* how much of the proxy's answer is in `con.last_packet` */
    uint8_t recv_nonce[CRYPTO_NONCE_SIZE]; /* Nonce of received packets. */
    uint16_t next_packet_length;

    uint8_t temp_secret_key[CRYPTO_SECRET_KEY_SIZE];

    uint64_t kill_at;

    uint64_t last_pinged;
    uint64_t ping_id;

    uint64_t ping_response_id;
    uint64_t ping_request_id;

    TCP_Client_Conn connections[NUM_CLIENT_CONNECTIONS];
    int custom_number;
};

const uint8_t *TOX_COUNTED_BY(CRYPTO_PUBLIC_KEY_SIZE) tcp_con_public_key(const TCP_Client_Connection *con)
{
    return con->public_key;
}

IP_Port tcp_con_ip_port(const TCP_Client_Connection *con)
{
    return con->ip_port;
}

TCP_Client_Status tcp_con_status(const TCP_Client_Connection *con)
{
    return con->status;
}

int tcp_con_custom_number(const TCP_Client_Connection *con)
{
    return con->custom_number;
}

Ev_Watch_Id tcp_con_watch(const TCP_Client_Connection *con)
{
    return con->watch;
}

void tcp_client_handle_ev_error(TCP_Client_Connection *conn, Ev *ev, const Logger *logger)
{
    if (conn->watch != EV_WATCH_INVALID) {
        ev_del(ev, logger, conn->watch);
        conn->watch = EV_WATCH_INVALID;
    }
}

static bool connect_sock_to(const Network *_Nonnull ns, const Logger *_Nonnull logger, const Memory *_Nonnull mem,
                            Socket sock, const IP_Port *_Nonnull ip_port,
                            const TCP_Proxy_Info *_Nonnull proxy_info, Net_Err_Connect *_Nonnull err)
{
    if (proxy_info->proxy_type != TCP_PROXY_NONE) {
        net_connect(ns, mem, logger, sock, &proxy_info->ip_port, err);
    } else {
        net_connect(ns, mem, logger, sock, ip_port, err);
    }
    switch (*err) {
        case NET_ERR_CONNECT_OK:
        case NET_ERR_CONNECT_FAILED: {
            /* nonblocking socket, connect will never return success */
            return true;
        }
        case NET_ERR_CONNECT_INVALID_FAMILY:
            return false;
    }
    LOGGER_ERROR(logger, "unexpected error code %s from net_connect", net_err_connect_to_string(*err));
    return false;
}

static int proxy_http_generate_connection_request(TCP_Client_Connection *_Nonnull tcp_conn)
{
    char ip[TOX_INET6_ADDRSTRLEN] = {0};

    if (!ip_parse_addr(&tcp_conn->ip_port.ip, ip, sizeof(ip))) {
        return 0;
    }

    const bool is_ipv6 = tcp_conn->ip_port.ip.type == IP_TYPE_V6;
    const uint16_t port = net_ntohs(tcp_conn->ip_port.port);
    char req[MAX_PACKET_SIZE] = {0};
    const int written = is_ipv6
                        ? snprintf(req, sizeof(req),
                                   "CONNECT [%s]:%hu HTTP/1.1\r\nHost: [%s]:%hu\r\n\r\n",
                                   ip, port, ip, port)
                        : snprintf(req, sizeof(req),
                                   "CONNECT %s:%hu HTTP/1.1\r\nHost: %s:%hu\r\n\r\n",
                                   ip, port, ip, port);

    if (written < 0 || (size_t)written >= sizeof(req)) {
        return 0;
    }

    memcpy(tcp_conn->con.last_packet, req, (size_t)written);
    tcp_conn->con.last_packet_length = (uint16_t)written;
    tcp_conn->con.last_packet_sent = 0;
    return 1;
}

static bool proxy_read_byte(const Logger *_Nonnull logger, TCP_Client_Connection *_Nonnull tcp_conn)
{
    TCP_Connection *const con = &tcp_conn->con;

    if (tcp_conn->proxy_answer_length >= MAX_PACKET_SIZE) {
        return false;
    }

    uint8_t byte = 0;
    if (read_tcp_packet(logger, con, &byte, 1) == -1) {
        return false;
    }

    con->last_packet[tcp_conn->proxy_answer_length] = byte;
    ++tcp_conn->proxy_answer_length;
    return true;
}

static bool http_header_is_complete(const uint8_t *_Nonnull TOX_COUNTED_BY(length) answer, uint16_t length)
{
    if (length < 3 || answer[length - 1] != '\n') {
        return false;
    }

    return answer[length - 2] == '\n' || (answer[length - 2] == '\r' && answer[length - 3] == '\n');
}

#define HTTP_STATUS_POS 9U
#define HTTP_STATUS_SIZE 3U

static int proxy_http_read_connection_response(const Logger *_Nonnull logger, TCP_Client_Connection *_Nonnull tcp_conn)
{
    while (proxy_read_byte(logger, tcp_conn)) {
        const uint16_t length = tcp_conn->proxy_answer_length;

        if (length > sizeof(tcp_conn->con.last_packet)) {
            return -1;
        }

        if (http_header_is_complete(tcp_conn->con.last_packet, length)) {
            return length >= HTTP_STATUS_POS + HTTP_STATUS_SIZE
                   && memcmp(&tcp_conn->con.last_packet[HTTP_STATUS_POS], "200", HTTP_STATUS_SIZE) == 0 ? 1 : -1;
        }
    }

    return 0;
}

enum Tcp_Socks5_Proxy_Hs {
    TCP_SOCKS5_PROXY_HS_VERSION_SOCKS5          = 0x05,
    TCP_SOCKS5_PROXY_HS_COMM_ESTABLISH_REQUEST  = 0x01,
    TCP_SOCKS5_PROXY_HS_COMM_REQUEST_GRANTED    = 0x00,
    TCP_SOCKS5_PROXY_HS_AUTH_METHODS_SUPPORTED  = 0x01,
    TCP_SOCKS5_PROXY_HS_NO_AUTH                 = 0x00,
    TCP_SOCKS5_PROXY_HS_RESERVED                = 0x00,
    TCP_SOCKS5_PROXY_HS_ADDR_TYPE_IPV4          = 0x01,
    TCP_SOCKS5_PROXY_HS_ADDR_TYPE_NAME          = 0x03,
    TCP_SOCKS5_PROXY_HS_ADDR_TYPE_IPV6          = 0x04,
};

static void proxy_socks5_generate_greetings(TCP_Client_Connection *_Nonnull tcp_conn)
{
    tcp_conn->con.last_packet[0] = TCP_SOCKS5_PROXY_HS_VERSION_SOCKS5;
    tcp_conn->con.last_packet[1] = TCP_SOCKS5_PROXY_HS_AUTH_METHODS_SUPPORTED;
    tcp_conn->con.last_packet[2] = TCP_SOCKS5_PROXY_HS_NO_AUTH;

    tcp_conn->con.last_packet_length = 3;
    tcp_conn->con.last_packet_sent = 0;
}

static int socks5_read_handshake_response(const Logger *_Nonnull logger, TCP_Client_Connection *_Nonnull tcp_conn)
{
    uint8_t data[2] = {0};
    const int ret = read_tcp_packet(logger, &tcp_conn->con, data, sizeof(data));

    if (ret == -1) {
        return 0;
    }

    if (data[0] == TCP_SOCKS5_PROXY_HS_VERSION_SOCKS5 && data[1] == TCP_SOCKS5_PROXY_HS_COMM_REQUEST_GRANTED) {
        return 1;
    }

    return -1;
}

static void proxy_socks5_generate_connection_request(TCP_Client_Connection *_Nonnull tcp_conn)
{
    tcp_conn->con.last_packet[0] = TCP_SOCKS5_PROXY_HS_VERSION_SOCKS5;
    tcp_conn->con.last_packet[1] = TCP_SOCKS5_PROXY_HS_COMM_ESTABLISH_REQUEST;
    tcp_conn->con.last_packet[2] = TCP_SOCKS5_PROXY_HS_RESERVED;
    uint16_t length = 3;

    if (tcp_conn->ip_port.ip.type == IP_TYPE_V4) {
        const IP4 v4 = tcp_conn->ip_port.ip.value.v4;
        uint8_t v4_bytes[SIZE_IP4] = {0};
        ip4_to_bytes(v4, v4_bytes);
        tcp_conn->con.last_packet[3] = TCP_SOCKS5_PROXY_HS_ADDR_TYPE_IPV4;
        ++length;
        memcpy(tcp_conn->con.last_packet + length, v4_bytes, SIZE_IP4);
        length += SIZE_IP4;
    } else if (tcp_conn->ip_port.ip.type == IP_TYPE_V6) {
        const IP6 v6 = tcp_conn->ip_port.ip.value.v6;
        tcp_conn->con.last_packet[3] = TCP_SOCKS5_PROXY_HS_ADDR_TYPE_IPV6;
        ++length;
        memcpy(tcp_conn->con.last_packet + length, v6.uint8, SIZE_IP6);
        length += SIZE_IP6;
    }

    memcpy(tcp_conn->con.last_packet + length, &tcp_conn->ip_port.port, sizeof(uint16_t));
    length += sizeof(uint16_t);

    tcp_conn->con.last_packet_length = length;
    tcp_conn->con.last_packet_sent = 0;
}

static uint16_t socks5_answer_size(const uint8_t *_Nonnull TOX_COUNTED_BY(length) answer, uint16_t length)
{
    const uint16_t head_size = 4;

    if (length <= head_size) {
        return head_size + 1;
    }

    switch (answer[3]) {
        case TCP_SOCKS5_PROXY_HS_ADDR_TYPE_NAME: {
            return (uint16_t)(head_size + 1 + answer[head_size] + sizeof(uint16_t));
        }

        case TCP_SOCKS5_PROXY_HS_ADDR_TYPE_IPV6: {
            return (uint16_t)(head_size + sizeof(IP6) + sizeof(uint16_t));
        }

        default: {
            return (uint16_t)(head_size + sizeof(IP4) + sizeof(uint16_t));
        }
    }
}

static int proxy_socks5_read_connection_response(const Logger *_Nonnull logger, TCP_Client_Connection *_Nonnull tcp_conn)
{
    while (proxy_read_byte(logger, tcp_conn)) {
        const uint16_t length = tcp_conn->proxy_answer_length;

        if (length > sizeof(tcp_conn->con.last_packet)) {
            return -1;
        }

        if (length == socks5_answer_size(tcp_conn->con.last_packet, length)) {
            return tcp_conn->con.last_packet[0] == TCP_SOCKS5_PROXY_HS_VERSION_SOCKS5
                   && tcp_conn->con.last_packet[1] == TCP_SOCKS5_PROXY_HS_COMM_REQUEST_GRANTED ? 1 : -1;
        }
    }

    return 0;
}

static int generate_handshake(TCP_Client_Connection *_Nonnull tcp_conn)
{
    uint8_t plain[CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE] = {0};
    crypto_new_keypair(tcp_conn->con.rng, plain, tcp_conn->temp_secret_key);
    random_nonce(tcp_conn->con.rng, tcp_conn->con.sent_nonce);
    memcpy(plain + CRYPTO_PUBLIC_KEY_SIZE, tcp_conn->con.sent_nonce, CRYPTO_NONCE_SIZE);
    memcpy(tcp_conn->con.last_packet, tcp_conn->self_public_key, CRYPTO_PUBLIC_KEY_SIZE);
    random_nonce(tcp_conn->con.rng, tcp_conn->con.last_packet + CRYPTO_PUBLIC_KEY_SIZE);
    const int len = encrypt_data_symmetric(
                        tcp_conn->con.mem, tcp_conn->con.shared_key,
                        tcp_conn->con.last_packet + CRYPTO_PUBLIC_KEY_SIZE, plain, sizeof(plain),
                        tcp_conn->con.last_packet + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE);

    if (len != (int)(sizeof(plain) + CRYPTO_MAC_SIZE)) {
        return -1;
    }

    tcp_conn->con.last_packet_length = (uint16_t)(CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE + sizeof(plain) + CRYPTO_MAC_SIZE);
    tcp_conn->con.last_packet_sent = 0;
    return 0;
}

static int handle_handshake(TCP_Client_Connection *_Nonnull tcp_conn, const uint8_t data[_Nonnull TCP_SERVER_HANDSHAKE_SIZE])
{
    uint8_t plain[CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE] = {0};
    const int len = decrypt_data_symmetric(tcp_conn->con.mem, tcp_conn->con.shared_key, data, data + CRYPTO_NONCE_SIZE,
                                           TCP_SERVER_HANDSHAKE_SIZE - CRYPTO_NONCE_SIZE, plain);

    if (len != (int)sizeof(plain)) {
        return -1;
    }

    memcpy(tcp_conn->recv_nonce, plain + CRYPTO_PUBLIC_KEY_SIZE, CRYPTO_NONCE_SIZE);
    const int ret = encrypt_precompute(plain, tcp_conn->temp_secret_key, tcp_conn->con.shared_key);
    crypto_memzero(tcp_conn->temp_secret_key, CRYPTO_SECRET_KEY_SIZE);
    return ret;
}

int send_routing_request(const Logger *logger, TCP_Client_Connection *con, Net_Profile *net_profile,
                         const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE])
{
    uint8_t packet[1 + CRYPTO_PUBLIC_KEY_SIZE] = {0};
    packet[0] = TCP_PACKET_ROUTING_REQUEST;
    memcpy(packet + 1, public_key, CRYPTO_PUBLIC_KEY_SIZE);
    return write_packet_tcp_secure_connection(logger, &con->con, net_profile, packet, sizeof(packet), true);
}

static int tcp_send_ping_response(const Logger *_Nonnull logger, TCP_Client_Connection *_Nonnull con, Net_Profile *_Nullable net_profile);
static int tcp_send_ping_request(const Logger *_Nonnull logger, TCP_Client_Connection *_Nonnull con, Net_Profile *_Nullable net_profile);

int send_data(const Logger *logger, TCP_Client_Connection *con, Net_Profile *net_profile,
              uint8_t con_id, const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (con_id >= NUM_CLIENT_CONNECTIONS) {
        return -1;
    }

    if (con->connections[con_id].status != 2) {
        return -1;
    }

    if (tcp_send_ping_response(logger, con, net_profile) == 0 || tcp_send_ping_request(logger, con, net_profile) == 0) {
        return 0;
    }

    if (1U + length > MAX_PACKET_SIZE) {
        LOGGER_ERROR(logger, "Packet length too long: %u", length);
        return -1;
    }

    const uint16_t packet_size = (uint16_t)(1U + length);
    uint8_t packet[MAX_PACKET_SIZE] = {0};
    packet[0] = (uint8_t)(con_id + NUM_RESERVED_PORTS);
    if (length > 0) {
        memcpy(packet + 1, data, length);
    }
    return write_packet_tcp_secure_connection(logger, &con->con, net_profile, packet, packet_size, false);
}

int send_oob_packet(const Logger *logger, TCP_Client_Connection *con, Net_Profile *net_profile,
                    const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE],
                    const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length == 0 || length > TCP_MAX_OOB_DATA_LENGTH) {
        return -1;
    }

    const uint16_t packet_size = (uint16_t)(1U + CRYPTO_PUBLIC_KEY_SIZE + length);
    uint8_t packet[1 + CRYPTO_PUBLIC_KEY_SIZE + TCP_MAX_OOB_DATA_LENGTH] = {0};
    packet[0] = TCP_PACKET_OOB_SEND;
    memcpy(packet + 1, public_key, CRYPTO_PUBLIC_KEY_SIZE);
    memcpy(packet + 1 + CRYPTO_PUBLIC_KEY_SIZE, data, length);
    return write_packet_tcp_secure_connection(logger, &con->con, net_profile, packet, packet_size, false);
}

int set_tcp_connection_number(TCP_Client_Connection *con, uint8_t con_id, int number)
{
    if (con_id >= NUM_CLIENT_CONNECTIONS) {
        return -1;
    }

    if (con->connections[con_id].status == 0) {
        return -1;
    }

    con->connections[con_id].number = number;
    return 0;
}

static int client_send_disconnect_notification(const Logger *_Nonnull logger, TCP_Client_Connection *_Nonnull con,
        Net_Profile *_Nullable net_profile, uint8_t id)
{
    uint8_t packet[2] = {TCP_PACKET_DISCONNECT_NOTIFICATION, id};
    return write_packet_tcp_secure_connection(logger, &con->con, net_profile, packet, sizeof(packet), true);
}

static int tcp_send_ping_request(const Logger *logger, TCP_Client_Connection *con, Net_Profile *net_profile)
{
    if (con->ping_request_id == 0) {
        return 1;
    }

    uint8_t packet[1 + sizeof(uint64_t)] = {0};
    packet[0] = TCP_PACKET_PING;
    memcpy(packet + 1, &con->ping_request_id, sizeof(uint64_t));
    const int ret = write_packet_tcp_secure_connection(logger, &con->con, net_profile, packet, sizeof(packet), true);

    if (ret == 1) {
        con->ping_request_id = 0;
    }

    return ret;
}

static int tcp_send_ping_response(const Logger *logger, TCP_Client_Connection *con, Net_Profile *net_profile)
{
    if (con->ping_response_id == 0) {
        return 1;
    }

    uint8_t packet[1 + sizeof(uint64_t)] = {0};
    packet[0] = TCP_PACKET_PONG;
    memcpy(packet + 1, &con->ping_response_id, sizeof(uint64_t));
    const int ret = write_packet_tcp_secure_connection(logger, &con->con, net_profile, packet, sizeof(packet), true);

    if (ret == 1) {
        con->ping_response_id = 0;
    }

    return ret;
}

int send_disconnect_request(const Logger *logger, TCP_Client_Connection *con, Net_Profile *net_profile, uint8_t con_id)
{
    if (con_id >= NUM_CLIENT_CONNECTIONS) {
        return -1;
    }

    con->connections[con_id].status = 0;
    con->connections[con_id].number = 0;
    return client_send_disconnect_notification(logger, con, net_profile, (uint8_t)(con_id + NUM_RESERVED_PORTS));
}

int send_onion_request(const Logger *logger, TCP_Client_Connection *con, Net_Profile *net_profile,
                       const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (1U + length > MAX_PACKET_SIZE) {
        LOGGER_ERROR(logger, "Packet length too long: %u", length);
        return -1;
    }

    const uint16_t packet_size = (uint16_t)(1U + length);
    uint8_t packet[MAX_PACKET_SIZE] = {0};
    packet[0] = TCP_PACKET_ONION_REQUEST;
    if (length > 0) {
        memcpy(packet + 1, data, length);
    }
    return write_packet_tcp_secure_connection(logger, &con->con, net_profile, packet, packet_size, false);
}

int send_forward_request_tcp(const Logger *logger, TCP_Client_Connection *con, Net_Profile *net_profile,
                             const IP_Port *dest, const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length > MAX_FORWARD_DATA_SIZE) {
        return -1;
    }

    uint8_t packet[1 + MAX_PACKED_IPPORT_SIZE + MAX_FORWARD_DATA_SIZE] = {0};
    packet[0] = TCP_PACKET_FORWARD_REQUEST;
    const int ipport_length = pack_ip_port(logger, packet + 1, MAX_PACKED_IPPORT_SIZE, dest);

    if (ipport_length < 0) {
        return 0;
    }

    if (length > 0) {
        memcpy(packet + 1 + ipport_length, data, length);
    }
    return write_packet_tcp_secure_connection(logger, &con->con, net_profile, packet,
            (uint16_t)(1 + ipport_length + length), false);
}

TCP_Client_Connection *TOX_OWNED _Nullable new_tcp_connection(
    const Logger *logger, const Memory *TOX_STATIC mem, const Mono_Time *mono_time,
    const Random *TOX_STATIC rng, const Network *TOX_STATIC ns, Ev *ev,
    const IP_Port *ip_port, const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE],
    const uint8_t self_public_key[CRYPTO_PUBLIC_KEY_SIZE],
    const uint8_t self_secret_key[CRYPTO_SECRET_KEY_SIZE],
    const TCP_Proxy_Info *proxy_info, int custom_number)
{
    assert(logger != nullptr);
    assert(mem != nullptr);
    assert(mono_time != nullptr);
    assert(rng != nullptr);
    assert(ns != nullptr);
    assert(ev != nullptr);

    if (ip_port->ip.type != IP_TYPE_V4 && ip_port->ip.type != IP_TYPE_V6) {
        LOGGER_ERROR(logger, "Invalid IP type: %u", (unsigned int)ip_port->ip.type);
        return nullptr;
    }

    TCP_Proxy_Info pinfo = {0};
    if (proxy_info != nullptr) {
        pinfo = *proxy_info;
    }

    IP_Type type = ip_port->ip.type;

    if (pinfo.proxy_type != TCP_PROXY_NONE) {
        type = pinfo.ip_port.ip.type;
    }

    const Socket sock = net_socket(ns, type, TOX_SOCK_STREAM, TOX_PROTO_TCP);

    if (!sock_valid(sock)) {
        LOGGER_ERROR(logger, "Failed to create TCP socket with IP type %u", (unsigned int)type);
        return nullptr;
    }

    if (!set_socket_nosigpipe(ns, sock)) {
        LOGGER_ERROR(logger, "Failed to set TCP socket to ignore SIGPIPE");
        kill_sock(ns, sock);
        return nullptr;
    }

    if (!set_socket_nonblock(ns, sock)) {
        LOGGER_ERROR(logger, "Failed to set TCP socket to non-blocking");
        kill_sock(ns, sock);
        return nullptr;
    }

    Net_Err_Connect err = NET_ERR_CONNECT_FAILED;

    if (!connect_sock_to(ns, logger, mem, sock, ip_port, &pinfo, &err)) {
        char ip_ntoa[IP_NTOA_LEN] = {0};
        net_ip_ntoa(&ip_port->ip, ip_ntoa, nullptr);
        const uint16_t port = net_ntohs(ip_port->port);
        LOGGER_WARNING(logger, "Failed to connect TCP socket to %s:%u", ip_ntoa, port);
        kill_sock(ns, sock);
        return nullptr;
    }

    TCP_Client_Connection *temp = (TCP_Client_Connection *)calloc(1, sizeof(TCP_Client_Connection));

    if (temp == nullptr) {
        LOGGER_ERROR(logger, "Failed to allocate memory for TCP_Client_Connection");
        kill_sock(ns, sock);
        return nullptr;
    }

    temp->con.ns = ns;
    temp->con.mem = mem;
    temp->con.rng = rng;
    temp->con.sock = sock;
    temp->con.ip_port = *ip_port;
    temp->watch = EV_WATCH_INVALID;
    temp->custom_number = custom_number;
    memcpy(temp->public_key, public_key, CRYPTO_PUBLIC_KEY_SIZE);
    memcpy(temp->self_public_key, self_public_key, CRYPTO_PUBLIC_KEY_SIZE);

    if (encrypt_precompute(temp->public_key, self_secret_key, temp->con.shared_key) != 0) {
        LOGGER_WARNING(logger, "Failed to precompute shared key.");
        tcp_connection_cleanup(&temp->con);
        kill_sock(ns, sock);
        free(temp);
        return nullptr;
    }

    temp->ip_port = *ip_port;
    temp->proxy_info = pinfo;

    switch (pinfo.proxy_type) {
        case TCP_PROXY_HTTP: {
            temp->status = TCP_CLIENT_PROXY_HTTP_CONNECTING;
            proxy_http_generate_connection_request(temp);
            break;
        }

        case TCP_PROXY_SOCKS5: {
            temp->status = TCP_CLIENT_PROXY_SOCKS5_CONNECTING;
            proxy_socks5_generate_greetings(temp);
            break;
        }

        case TCP_PROXY_NONE: {
            temp->status = TCP_CLIENT_CONNECTING;

            if (generate_handshake(temp) == -1) {
                LOGGER_ERROR(logger, "Failed to generate handshake");
                crypto_memzero(temp->temp_secret_key, sizeof(temp->temp_secret_key));
                crypto_memzero(temp->con.shared_key, sizeof(temp->con.shared_key));
                tcp_connection_cleanup(&temp->con);
                kill_sock(ns, sock);
                free(temp);
                return nullptr;
            }

            break;
        }
    }

    temp->kill_at = err == NET_ERR_CONNECT_FAILED ? 0 : mono_time_get(mono_time) + TCP_CONNECTION_TIMEOUT;

    temp->watch = ev_add(ev, logger, sock, EV_READ, EV_TAG_TCP_CLIENT, (uint32_t)custom_number, 0);

    if (temp->watch == EV_WATCH_INVALID) {
        LOGGER_ERROR(logger, "Failed to watch the TCP socket");
        kill_tcp_connection(temp, ev, logger);
        return nullptr;
    }

    return temp;
}

static int handle_tcp_client_routing_response(TCP_Client_Connection *_Nonnull conn,
        const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length,
        TCP_Client_Event *_Nonnull out_event)
{
    if (length != 1 + 1 + CRYPTO_PUBLIC_KEY_SIZE) {
        return -1;
    }

    if (data[1] < NUM_RESERVED_PORTS) {
        return 0;
    }

    const uint8_t con_id = (uint8_t)(data[1] - NUM_RESERVED_PORTS);

    if (conn->connections[con_id].status != 0) {
        return 0;
    }

    conn->connections[con_id].status = 1;
    conn->connections[con_id].number = -1;
    memcpy(conn->connections[con_id].public_key, data + 2, CRYPTO_PUBLIC_KEY_SIZE);

    out_event->type = TCP_CLIENT_EVENT_ROUTING_RESPONSE;
    out_event->connection_id = con_id;
    memcpy(out_event->public_key, conn->connections[con_id].public_key, CRYPTO_PUBLIC_KEY_SIZE);
    return 1;
}

static int handle_tcp_client_connection_notification(TCP_Client_Connection *_Nonnull conn,
        const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length,
        TCP_Client_Event *_Nonnull out_event)
{
    if (length != 2) {
        return -1;
    }

    if (data[1] < NUM_RESERVED_PORTS) {
        return -1;
    }

    const uint8_t con_id = (uint8_t)(data[1] - NUM_RESERVED_PORTS);

    if (conn->connections[con_id].status != 1) {
        return 0;
    }

    conn->connections[con_id].status = 2;

    out_event->type = TCP_CLIENT_EVENT_STATUS;
    out_event->connection_id = con_id;
    out_event->number = conn->connections[con_id].number;
    out_event->status = conn->connections[con_id].status;
    return 1;
}

static int handle_tcp_client_disconnect_notification(TCP_Client_Connection *_Nonnull conn,
        const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length,
        TCP_Client_Event *_Nonnull out_event)
{
    if (length != 2) {
        return -1;
    }

    if (data[1] < NUM_RESERVED_PORTS) {
        return -1;
    }

    const uint8_t con_id = (uint8_t)(data[1] - NUM_RESERVED_PORTS);

    if (conn->connections[con_id].status == 0) {
        return 0;
    }

    if (conn->connections[con_id].status != 2) {
        return 0;
    }

    conn->connections[con_id].status = 1;

    out_event->type = TCP_CLIENT_EVENT_STATUS;
    out_event->connection_id = con_id;
    out_event->number = conn->connections[con_id].number;
    out_event->status = conn->connections[con_id].status;
    return 1;
}

static int handle_tcp_client_ping(const Logger *_Nonnull logger, TCP_Client_Connection *_Nonnull conn,
                                  Net_Profile *_Nullable net_profile,
                                  const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length != 1 + sizeof(uint64_t)) {
        return -1;
    }

    uint64_t ping_id = 0;
    memcpy(&ping_id, data + 1, sizeof(uint64_t));
    conn->ping_response_id = ping_id;
    tcp_send_ping_response(logger, conn, net_profile);
    return 0;
}

static int handle_tcp_client_pong(TCP_Client_Connection *_Nonnull conn,
                                  const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length != 1 + sizeof(uint64_t)) {
        return -1;
    }

    uint64_t ping_id = 0;
    memcpy(&ping_id, data + 1, sizeof(uint64_t));

    if (ping_id != 0) {
        if (ping_id == conn->ping_id) {
            conn->ping_id = 0;
        }

        return 0;
    }

    return -1;
}

static int handle_tcp_client_oob_recv(const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length,
                                      TCP_Client_Event *_Nonnull out_event)
{
    if (length <= 1 + CRYPTO_PUBLIC_KEY_SIZE) {
        return -1;
    }

    const uint16_t payload_len = (uint16_t)(length - (1 + CRYPTO_PUBLIC_KEY_SIZE));
    out_event->type = TCP_CLIENT_EVENT_OOB_DATA;
    memcpy(out_event->public_key, data + 1, CRYPTO_PUBLIC_KEY_SIZE);
    out_event->length = payload_len;
    memcpy(out_event->data, data + 1 + CRYPTO_PUBLIC_KEY_SIZE, payload_len);
    return 1;
}

/**
 * @retval 1 if an event was emitted to out_event
 * @retval 0 if packet handled internally (e.g. ping/pong)
 * @retval -1 on protocol error
 */
static int handle_tcp_client_packet(const Logger *_Nonnull logger, TCP_Client_Connection *_Nonnull conn,
                                    Net_Profile *_Nullable net_profile,
                                    const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length,
                                    TCP_Client_Event *_Nonnull out_event)
{
    if (length <= 1) {
        return -1;
    }

    netprof_record_packet(net_profile, data[0], length, PACKET_DIRECTION_RECV);

    switch (data[0]) {
        case TCP_PACKET_ROUTING_RESPONSE:
            return handle_tcp_client_routing_response(conn, data, length, out_event);

        case TCP_PACKET_CONNECTION_NOTIFICATION:
            return handle_tcp_client_connection_notification(conn, data, length, out_event);

        case TCP_PACKET_DISCONNECT_NOTIFICATION:
            return handle_tcp_client_disconnect_notification(conn, data, length, out_event);

        case TCP_PACKET_PING:
            return handle_tcp_client_ping(logger, conn, net_profile, data, length);

        case TCP_PACKET_PONG:
            return handle_tcp_client_pong(conn, data, length);

        case TCP_PACKET_OOB_RECV:
            return handle_tcp_client_oob_recv(data, length, out_event);

        case TCP_PACKET_ONION_RESPONSE: {
            out_event->type = TCP_CLIENT_EVENT_ONION_RESPONSE;
            out_event->length = (uint16_t)(length - 1);
            memcpy(out_event->data, data + 1, out_event->length);
            return 1;
        }

        case TCP_PACKET_FORWARDING: {
            out_event->type = TCP_CLIENT_EVENT_FORWARDING;
            out_event->length = (uint16_t)(length - 1);
            memcpy(out_event->data, data + 1, out_event->length);
            return 1;
        }

        default: {
            if (data[0] < NUM_RESERVED_PORTS) {
                return -1;
            }

            const uint8_t con_id = (uint8_t)(data[0] - NUM_RESERVED_PORTS);
            out_event->type = TCP_CLIENT_EVENT_DATA;
            out_event->connection_id = con_id;
            out_event->number = conn->connections[con_id].number;
            out_event->length = (uint16_t)(length - 1);
            memcpy(out_event->data, data + 1, out_event->length);
            return 1;
        }
    }
}

bool tcp_client_poll_event(const Logger *logger, TCP_Client_Connection *conn, Net_Profile *net_profile,
                           TCP_Client_Event *out_event)
{
    memset(out_event, 0, sizeof(*out_event));

    if (conn->status != TCP_CLIENT_CONFIRMED) {
        return false;
    }

    while (conn->status == TCP_CLIENT_CONFIRMED) {
        uint8_t packet[MAX_PACKET_SIZE] = {0};
        const int len = read_packet_tcp_secure_connection(logger, &conn->con, &conn->next_packet_length,
                        conn->recv_nonce, packet, sizeof(packet));

        if (len == 0) {
            return false;
        }

        if (len < 0) {
            conn->status = TCP_CLIENT_DISCONNECTED;
            return false;
        }

        const int res = handle_tcp_client_packet(logger, conn, net_profile, packet, (uint16_t)len, out_event);

        if (res == -1) {
            conn->status = TCP_CLIENT_DISCONNECTED;
            return false;
        }

        if (res == 1) {
            return true;
        }
    }

    return false;
}

static void do_confirmed_tcp_timers(const Logger *_Nonnull logger, TCP_Client_Connection *_Nonnull conn,
                                    const Mono_Time *_Nonnull mono_time, Net_Profile *_Nullable net_profile)
{
    send_pending_data(logger, &conn->con);
    tcp_send_ping_response(logger, conn, net_profile);
    tcp_send_ping_request(logger, conn, net_profile);

    const bool was_asleep = conn->last_pinged != 0
                            && mono_time_is_timeout(mono_time, conn->last_pinged, TCP_PING_FREQUENCY + TCP_PING_TIMEOUT);

    if (mono_time_is_timeout(mono_time, conn->last_pinged, TCP_PING_FREQUENCY)) {
        uint64_t ping_id = random_u64(conn->con.rng);

        if (ping_id == 0) {
            ++ping_id;
        }

        conn->ping_request_id = ping_id;
        conn->ping_id = ping_id;
        tcp_send_ping_request(logger, conn, net_profile);
        conn->last_pinged = mono_time_get(mono_time);
    }

    if (conn->ping_id != 0 && mono_time_is_timeout(mono_time, conn->last_pinged, TCP_PING_TIMEOUT)) {
        conn->status = TCP_CLIENT_DISCONNECTED;
        return;
    }

    if (was_asleep) {
        conn->status = TCP_CLIENT_DISCONNECTED;
    }
}

void do_tcp_connection(const Logger *logger, const Mono_Time *mono_time,
                       TCP_Client_Connection *tcp_connection, Net_Profile *net_profile)
{
    if (tcp_connection->status == TCP_CLIENT_DISCONNECTED) {
        return;
    }

    if (tcp_connection->status == TCP_CLIENT_PROXY_HTTP_CONNECTING) {
        if (send_pending_data(logger, &tcp_connection->con) == 0) {
            const int ret = proxy_http_read_connection_response(logger, tcp_connection);

            if (ret == -1) {
                tcp_connection->kill_at = 0;
                tcp_connection->status = TCP_CLIENT_DISCONNECTED;
            }

            if (ret == 1) {
                generate_handshake(tcp_connection);
                tcp_connection->status = TCP_CLIENT_CONNECTING;
            }
        }
    }

    if (tcp_connection->status == TCP_CLIENT_PROXY_SOCKS5_CONNECTING) {
        if (send_pending_data(logger, &tcp_connection->con) == 0) {
            const int ret = socks5_read_handshake_response(logger, tcp_connection);

            if (ret == -1) {
                tcp_connection->kill_at = 0;
                tcp_connection->status = TCP_CLIENT_DISCONNECTED;
            }

            if (ret == 1) {
                proxy_socks5_generate_connection_request(tcp_connection);
                tcp_connection->status = TCP_CLIENT_PROXY_SOCKS5_UNCONFIRMED;
            }
        }
    }

    if (tcp_connection->status == TCP_CLIENT_PROXY_SOCKS5_UNCONFIRMED) {
        if (send_pending_data(logger, &tcp_connection->con) == 0) {
            const int ret = proxy_socks5_read_connection_response(logger, tcp_connection);

            if (ret == -1) {
                tcp_connection->kill_at = 0;
                tcp_connection->status = TCP_CLIENT_DISCONNECTED;
            }

            if (ret == 1) {
                generate_handshake(tcp_connection);
                tcp_connection->status = TCP_CLIENT_CONNECTING;
            }
        }
    }

    if (tcp_connection->status == TCP_CLIENT_CONNECTING) {
        if (send_pending_data(logger, &tcp_connection->con) == 0) {
            tcp_connection->status = TCP_CLIENT_UNCONFIRMED;
        }
    }

    if (tcp_connection->status == TCP_CLIENT_UNCONFIRMED) {
        uint8_t data[TCP_SERVER_HANDSHAKE_SIZE] = {0};
        const int len = read_tcp_packet(logger, &tcp_connection->con, data, sizeof(data));

        if ((int)sizeof(data) == len) {
            if (handle_handshake(tcp_connection, data) == 0) {
                tcp_connection->kill_at = UINT64_MAX;
                tcp_connection->status = TCP_CLIENT_CONFIRMED;
            } else {
                tcp_connection->kill_at = 0;
                tcp_connection->status = TCP_CLIENT_DISCONNECTED;
            }
        }
    }

    if (tcp_connection->status == TCP_CLIENT_CONFIRMED) {
        do_confirmed_tcp_timers(logger, tcp_connection, mono_time, net_profile);
    }

    if (tcp_connection->kill_at <= mono_time_get(mono_time)) {
        tcp_connection->status = TCP_CLIENT_DISCONNECTED;
    }
}

void kill_tcp_connection(TCP_Client_Connection *TOX_OWNED _Nullable tcp_connection, Ev *ev, const Logger *logger)
{
    if (tcp_connection == nullptr) {
        return;
    }

    if (ev != nullptr && tcp_connection->watch != EV_WATCH_INVALID) {
        ev_del(ev, logger, tcp_connection->watch);
        tcp_connection->watch = EV_WATCH_INVALID;
    }

    kill_sock(tcp_connection->con.ns, tcp_connection->con.sock);
    crypto_memzero(tcp_connection->temp_secret_key, sizeof(tcp_connection->temp_secret_key));
    crypto_memzero(tcp_connection->con.shared_key, sizeof(tcp_connection->con.shared_key));
    crypto_memzero(tcp_connection->con.sent_nonce, sizeof(tcp_connection->con.sent_nonce));
    crypto_memzero(tcp_connection->recv_nonce, sizeof(tcp_connection->recv_nonce));
    tcp_connection_cleanup(&tcp_connection->con);
    free(tcp_connection);
}

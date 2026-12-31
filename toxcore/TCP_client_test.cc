// clang-format off
#include "../testing/support/public/simulated_environment.hh"
#include "TCP_client.h"
// clang-format on

#include <gtest/gtest.h>

#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

#include "../testing/support/doubles/fake_event.hh"
#include "TCP_common.h"
#include "attributes.h"
#include "crypto_core.h"
#include "logger.h"
#include "mono_time.h"
#include "net_profile.h"
#include "network.h"
#include "test_util.hh"
#include "util.h"

namespace {

using namespace tox::test;

class TCPClientTest : public ::testing::Test {
protected:
    SimulatedEnvironment env{12345};

    Mono_Time *_Nonnull create_mono_time(const Memory *_Nonnull mem)
    {
        Mono_Time *_Nonnull mt = REQUIRE_NOT_NULL(mono_time_new(mem, nullptr, nullptr));
        mono_time_set_current_time_callback(
            mt,
            [](void *_Nullable user_data) -> std::uint64_t {
                auto *clock = static_cast<FakeClock *>(user_data);
                return clock->current_time_ms();
            },
            &env.fake_clock());
        mono_time_update(mt);
        return mt;
    }

    static void log_cb(void *_Nullable context, Logger_Level level, const char *_Nonnull file,
        std::uint32_t line, const char *_Nonnull func, const char *_Nonnull message,
        void *_Nullable userdata)
    {
        if (level > LOGGER_LEVEL_TRACE) {
            fprintf(stderr, "[%d] %s:%u %s: %s\n", level, file, line, func, message);
        }
    }

    static void net_profile_deleter(Net_Profile *_Nullable p, const Memory *_Nonnull mem)
    {
        netprof_kill(mem, p);
    }

    void check_http_connect(const char *host, const std::string &authority)
    {
        constexpr uint16_t port = 8080;
        auto proxy = env.create_node();
        auto client = env.create_node();
        const auto *ns = &proxy->c_network;
        const auto *mem = &client->c_memory;
        IP_Port relay = {};
        ASSERT_TRUE(addr_parse_ip(host, &relay.ip));
        relay.port = net_htons(443);
        TCP_Proxy_Info http = {};
        http.proxy_type = TCP_PROXY_HTTP;
        http.ip_port.ip = proxy->node->ip;
        http.ip_port.port = net_htons(port);

        const Socket listener = net_socket(ns, IP_TYPE_V4, TOX_SOCK_STREAM, TOX_PROTO_TCP);
        ASSERT_TRUE(sock_valid(listener));
        ASSERT_TRUE(set_socket_nonblock(ns, listener));
        ASSERT_TRUE(bind_to_port(ns, listener, IP_TYPE_V4, port));
        ASSERT_EQ(net_listen(ns, listener, 1), 0);

        uint8_t relay_pk[CRYPTO_PUBLIC_KEY_SIZE];
        uint8_t relay_sk[CRYPTO_SECRET_KEY_SIZE];
        crypto_new_keypair(&proxy->c_random, relay_pk, relay_sk);
        uint8_t client_pk[CRYPTO_PUBLIC_KEY_SIZE];
        uint8_t client_sk[CRYPTO_SECRET_KEY_SIZE];
        crypto_new_keypair(&client->c_random, client_pk, client_sk);

        Logger *log = logger_new(mem);
        Mono_Time *clock = create_mono_time(mem);
        Net_Profile *profile = netprof_new(log, mem);
        Ev *ev = FakeEvent::create(client->node->fake_network(), mem);
        TCP_Client_Connection *conn
            = new_tcp_connection(log, mem, clock, &client->c_random, &client->c_network, ev, &relay,
                relay_pk, client_pk, client_sk, &http, profile, this, 0);
        ASSERT_NE(conn, nullptr);

        Socket peer = net_invalid_socket();
        std::string request;
        const auto deadline = env.clock().current_time_ms() + 5000;
        while (env.clock().current_time_ms() < deadline) {
            env.advance_time(10);
            mono_time_update(clock);
            do_tcp_connection(log, clock, conn, nullptr);
            if (!sock_valid(peer)) {
                peer = net_accept(ns, listener);
                if (!sock_valid(peer)) {
                    continue;
                }
                EXPECT_TRUE(set_socket_nonblock(ns, peer));
            }
            uint8_t bytes[256];
            IP_Port remote = {};
            const int len = net_recv(ns, log, peer, bytes, sizeof(bytes), &remote);
            if (len > 0) {
                request.append(reinterpret_cast<const char *>(bytes), len);
                if (request.find("\r\n\r\n") != std::string::npos) {
                    break;
                }
            }
        }

        kill_tcp_connection(conn);
        ev_kill(ev);
        netprof_kill(mem, profile);
        logger_kill(log);
        mono_time_free(mem, clock);
        if (sock_valid(peer)) {
            kill_sock(ns, peer);
        }
        kill_sock(ns, listener);

        EXPECT_EQ(request, "CONNECT " + authority + " HTTP/1.1\r\nHost: " + authority + "\r\n\r\n");
    }
};

TEST_F(TCPClientTest, ConnectsToRelay)
{
    auto server_node = env.create_node();
    auto client_node = env.create_node();  // Ephemeral port

    Logger *server_log = logger_new(&server_node->c_memory);
    logger_callback_log(server_log, &TCPClientTest::log_cb, nullptr, nullptr);
    Logger *client_log = logger_new(&client_node->c_memory);
    logger_callback_log(client_log, &TCPClientTest::log_cb, nullptr, nullptr);

    Mono_Time *client_time = create_mono_time(&client_node->c_memory);

    // 1. Setup Server Socket
    Socket server_sock
        = net_socket(&server_node->c_network, IP_TYPE_V4, TOX_SOCK_STREAM, TOX_PROTO_TCP);
    ASSERT_TRUE(sock_valid(server_sock));
    ASSERT_TRUE(set_socket_nonblock(&server_node->c_network, server_sock));
    ASSERT_TRUE(bind_to_port(&server_node->c_network, server_sock, IP_TYPE_V4, 33445));
    ASSERT_EQ(0, net_listen(&server_node->c_network, server_sock, 5));

    // Server Keys
    std::uint8_t server_pk[CRYPTO_PUBLIC_KEY_SIZE];
    std::uint8_t server_sk[CRYPTO_SECRET_KEY_SIZE];
    crypto_new_keypair(&server_node->c_random, server_pk, server_sk);

    // Client Keys
    std::uint8_t client_pk[CRYPTO_PUBLIC_KEY_SIZE];
    std::uint8_t client_sk[CRYPTO_SECRET_KEY_SIZE];
    crypto_new_keypair(&client_node->c_random, client_pk, client_sk);

    Net_Profile *client_profile = netprof_new(client_log, &client_node->c_memory);
    Ev *client_ev
        = tox::test::FakeEvent::create(client_node->node->fake_network(), &client_node->c_memory);

    // 2. Client connects to Server
    IP_Port server_ip_port;
    server_ip_port.ip = server_node->node->ip;
    server_ip_port.port = net_htons(33445);

    TCP_Client_Connection *client_conn = new_tcp_connection(client_log, &client_node->c_memory,
        client_time, &client_node->c_random, &client_node->c_network, client_ev, &server_ip_port,
        server_pk, client_pk, client_sk, nullptr, client_profile, this, 0);
    ASSERT_NE(client_conn, nullptr);

    // 3. Simulation Loop
    bool connected = false;
    Socket accepted_sock = net_invalid_socket();
    std::uint64_t start_time = env.clock().current_time_ms();

    while (env.clock().current_time_ms() - start_time < 5000) {
        env.advance_time(10);
        do_tcp_connection(client_log, client_time, client_conn, nullptr);

        // Server accepts connection
        if (!sock_valid(accepted_sock)) {
            accepted_sock = net_accept(&server_node->c_network, server_sock);
            if (sock_valid(accepted_sock)) {
                fprintf(stderr, "Server accepted connection! Socket: %d\n", accepted_sock.value);
                set_socket_nonblock(&server_node->c_network, accepted_sock);
            }
        }

        // Server handles handshake
        if (sock_valid(accepted_sock)) {
            std::uint8_t buf[TCP_CLIENT_HANDSHAKE_SIZE];
            IP_Port remote = {{IP_TYPE_UNSPEC}};
            int len = net_recv(
                &server_node->c_network, server_log, accepted_sock, buf, sizeof(buf), &remote);

            if (len > 0) {
                fprintf(stderr, "Server received %d bytes\n", len);
            }

            if (len == TCP_CLIENT_HANDSHAKE_SIZE) {
                // Verify client PK
                EXPECT_EQ(0, std::memcmp(buf, client_pk, CRYPTO_PUBLIC_KEY_SIZE));

                // Decrypt
                std::uint8_t shared_key[CRYPTO_SHARED_KEY_SIZE];
                encrypt_precompute(client_pk, server_sk, shared_key);

                std::uint8_t plain[TCP_HANDSHAKE_PLAIN_SIZE];
                const std::uint8_t *nonce_ptr = buf + CRYPTO_PUBLIC_KEY_SIZE;
                const std::uint8_t *ciphertext_ptr
                    = buf + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE;

                int res = decrypt_data_symmetric(&server_node->c_memory, shared_key, nonce_ptr,
                    ciphertext_ptr,
                    TCP_CLIENT_HANDSHAKE_SIZE - (CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE),
                    plain);

                if (res != TCP_HANDSHAKE_PLAIN_SIZE) {
                    fprintf(stderr, "Decryption failed: res=%d\n", res);
                }

                if (res == TCP_HANDSHAKE_PLAIN_SIZE) {
                    // Generate Response
                    // [Nonce (24)] [Encrypted (PK(32)+Nonce(24)+MAC(16))]

                    std::uint8_t resp_nonce[CRYPTO_NONCE_SIZE];
                    random_nonce(&server_node->c_random, resp_nonce);

                    std::uint8_t temp_pk[CRYPTO_PUBLIC_KEY_SIZE];
                    std::uint8_t temp_sk[CRYPTO_SECRET_KEY_SIZE];
                    crypto_new_keypair(&server_node->c_random, temp_pk, temp_sk);

                    std::uint8_t resp_plain[TCP_HANDSHAKE_PLAIN_SIZE];
                    std::memcpy(resp_plain, temp_pk, CRYPTO_PUBLIC_KEY_SIZE);
                    random_nonce(&server_node->c_random, resp_plain + CRYPTO_PUBLIC_KEY_SIZE);

                    std::uint8_t response[TCP_SERVER_HANDSHAKE_SIZE];
                    std::memcpy(response, resp_nonce, CRYPTO_NONCE_SIZE);

                    encrypt_data_symmetric(&server_node->c_memory, shared_key,
                        resp_nonce,  // nonce
                        resp_plain,  // plain
                        TCP_HANDSHAKE_PLAIN_SIZE,  // plain len
                        response + CRYPTO_NONCE_SIZE  // dest
                    );

                    net_send(&server_node->c_network, server_log, accepted_sock, response,
                        sizeof(response), &remote);
                }
            }
        }

        if (tcp_con_status(client_conn) == TCP_CLIENT_CONFIRMED) {
            connected = true;
            break;
        }
    }

    EXPECT_TRUE(connected);

    // The client sleeps for a minute. By then, relays have closed the connection.
    do_tcp_connection(client_log, client_time, client_conn, nullptr);
    env.advance_time(60000);
    mono_time_update(client_time);
    do_tcp_connection(client_log, client_time, client_conn, nullptr);
    EXPECT_EQ(tcp_con_status(client_conn), TCP_CLIENT_DISCONNECTED);

    // Cleanup
    kill_tcp_connection(client_conn);
    ev_kill(client_ev);
    net_profile_deleter(client_profile, &client_node->c_memory);
    kill_sock(&server_node->c_network, server_sock);
    if (sock_valid(accepted_sock))
        kill_sock(&server_node->c_network, accepted_sock);

    logger_kill(client_log);
    logger_kill(server_log);
    mono_time_free(&client_node->c_memory, client_time);
}

TEST_F(TCPClientTest, HttpConnectToIPv4Relay) { check_http_connect("192.0.2.1", "192.0.2.1:443"); }

TEST_F(TCPClientTest, HttpConnectToIPv6Relay)
{
    check_http_connect("2001:db8::1", "[2001:db8::1]:443");
}

TEST_F(TCPClientTest, SendDataIntegerOverflow)
{
    auto server_node = env.create_node();
    auto client_node = env.create_node();

    Logger *server_log = logger_new(&server_node->c_memory);
    logger_callback_log(server_log, &TCPClientTest::log_cb, nullptr, nullptr);
    Logger *client_log = logger_new(&client_node->c_memory);
    logger_callback_log(client_log, &TCPClientTest::log_cb, nullptr, nullptr);

    Mono_Time *client_time = create_mono_time(&client_node->c_memory);

    Socket server_sock
        = net_socket(&server_node->c_network, IP_TYPE_V4, TOX_SOCK_STREAM, TOX_PROTO_TCP);
    ASSERT_TRUE(sock_valid(server_sock));
    ASSERT_TRUE(set_socket_nonblock(&server_node->c_network, server_sock));
    ASSERT_TRUE(bind_to_port(&server_node->c_network, server_sock, IP_TYPE_V4, 33446));
    ASSERT_EQ(0, net_listen(&server_node->c_network, server_sock, 5));

    std::uint8_t server_pk[CRYPTO_PUBLIC_KEY_SIZE];
    std::uint8_t server_sk[CRYPTO_SECRET_KEY_SIZE];
    crypto_new_keypair(&server_node->c_random, server_pk, server_sk);

    std::uint8_t client_pk[CRYPTO_PUBLIC_KEY_SIZE];
    std::uint8_t client_sk[CRYPTO_SECRET_KEY_SIZE];
    crypto_new_keypair(&client_node->c_random, client_pk, client_sk);

    Net_Profile *client_profile = netprof_new(client_log, &client_node->c_memory);
    Ev *client_ev
        = tox::test::FakeEvent::create(client_node->node->fake_network(), &client_node->c_memory);

    IP_Port server_ip_port;
    server_ip_port.ip = server_node->node->ip;
    server_ip_port.port = net_htons(33446);

    TCP_Client_Connection *client_conn = new_tcp_connection(client_log, &client_node->c_memory,
        client_time, &client_node->c_random, &client_node->c_network, client_ev, &server_ip_port,
        server_pk, client_pk, client_sk, nullptr, client_profile, this, 0);
    ASSERT_NE(client_conn, nullptr);

    bool connected = false;
    Socket accepted_sock = net_invalid_socket();
    std::uint64_t start_time = env.clock().current_time_ms();
    std::uint8_t shared_key[CRYPTO_SHARED_KEY_SIZE];
    std::uint8_t sent_nonce[CRYPTO_NONCE_SIZE] = {0};
    std::uint8_t recv_nonce[CRYPTO_NONCE_SIZE] = {0};

    // Helper to send encrypted packet from server to client
    auto server_send_packet = [&](const std::uint8_t *data, std::uint16_t length) {
        std::uint16_t packet_size = sizeof(std::uint16_t) + length + CRYPTO_MAC_SIZE;
        std::vector<std::uint8_t> packet(packet_size);
        std::uint16_t c_length = net_htons(length + CRYPTO_MAC_SIZE);
        std::memcpy(packet.data(), &c_length, sizeof(std::uint16_t));

        encrypt_data_symmetric(&server_node->c_memory, shared_key, sent_nonce, data, length,
            packet.data() + sizeof(std::uint16_t));
        increment_nonce(sent_nonce);

        IP_Port remote = {{IP_TYPE_UNSPEC}};
        net_send(&server_node->c_network, server_log, accepted_sock, packet.data(), packet_size,
            &remote);
    };

    while (env.clock().current_time_ms() - start_time < 5000) {
        env.advance_time(10);
        do_tcp_connection(client_log, client_time, client_conn, nullptr);

        if (!sock_valid(accepted_sock)) {
            accepted_sock = net_accept(&server_node->c_network, server_sock);
            if (sock_valid(accepted_sock)) {
                set_socket_nonblock(&server_node->c_network, accepted_sock);
            }
        }

        if (sock_valid(accepted_sock) && !connected) {
            std::uint8_t buf[TCP_CLIENT_HANDSHAKE_SIZE];
            IP_Port remote = {{IP_TYPE_UNSPEC}};
            int len = net_recv(
                &server_node->c_network, server_log, accepted_sock, buf, sizeof(buf), &remote);

            if (len == TCP_CLIENT_HANDSHAKE_SIZE) {
                encrypt_precompute(client_pk, server_sk, shared_key);
                std::uint8_t plain[TCP_HANDSHAKE_PLAIN_SIZE];
                if (decrypt_data_symmetric(&server_node->c_memory, shared_key,
                        buf + CRYPTO_PUBLIC_KEY_SIZE,
                        buf + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE,
                        TCP_CLIENT_HANDSHAKE_SIZE - (CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE),
                        plain)
                    == TCP_HANDSHAKE_PLAIN_SIZE) {
                    std::memcpy(recv_nonce, plain + CRYPTO_PUBLIC_KEY_SIZE, CRYPTO_NONCE_SIZE);

                    std::uint8_t resp_nonce[CRYPTO_NONCE_SIZE];
                    random_nonce(&server_node->c_random, resp_nonce);
                    std::memcpy(sent_nonce, resp_nonce, CRYPTO_NONCE_SIZE);

                    std::uint8_t temp_pk[CRYPTO_PUBLIC_KEY_SIZE];
                    std::uint8_t temp_sk[CRYPTO_SECRET_KEY_SIZE];
                    crypto_new_keypair(&server_node->c_random, temp_pk, temp_sk);

                    std::uint8_t resp_plain[TCP_HANDSHAKE_PLAIN_SIZE];
                    std::memcpy(resp_plain, temp_pk, CRYPTO_PUBLIC_KEY_SIZE);
                    random_nonce(&server_node->c_random, resp_plain + CRYPTO_PUBLIC_KEY_SIZE);

                    // FIX: Save the nonce that client will use for receiving
                    std::memcpy(sent_nonce, resp_plain + CRYPTO_PUBLIC_KEY_SIZE, CRYPTO_NONCE_SIZE);

                    std::uint8_t response[TCP_SERVER_HANDSHAKE_SIZE];
                    std::memcpy(response, resp_nonce, CRYPTO_NONCE_SIZE);
                    encrypt_data_symmetric(&server_node->c_memory, shared_key, resp_nonce,
                        resp_plain, TCP_HANDSHAKE_PLAIN_SIZE, response + CRYPTO_NONCE_SIZE);
                    net_send(&server_node->c_network, server_log, accepted_sock, response,
                        sizeof(response), &remote);

                    // FIX: Update shared key using Client's Ephemeral PK and Server's Ephemeral SK
                    encrypt_precompute(plain, temp_sk, shared_key);
                }
            }
        }

        if (tcp_con_status(client_conn) == TCP_CLIENT_CONFIRMED) {
            connected = true;
            break;
        }
    }
    ASSERT_TRUE(connected);

    // Establish sub-connection 0
    std::uint8_t con_id = 0;
    std::uint8_t other_pk[CRYPTO_PUBLIC_KEY_SIZE] = {0};  // Dummy PK
    // 1. Send Routing Response to set status=1
    {
        std::uint8_t packet[1 + 1 + CRYPTO_PUBLIC_KEY_SIZE];
        packet[0] = TCP_PACKET_ROUTING_RESPONSE;
        packet[1] = con_id + NUM_RESERVED_PORTS;
        std::memcpy(packet + 2, other_pk, CRYPTO_PUBLIC_KEY_SIZE);
        server_send_packet(packet, sizeof(packet));
    }

    // Pump loop to process packet
    for (int i = 0; i < 10; ++i) {
        env.advance_time(10);
        do_tcp_connection(client_log, client_time, client_conn, nullptr);
    }

    // 2. Send Connection Notification to set status=2
    {
        std::uint8_t packet[1 + 1];
        packet[0] = TCP_PACKET_CONNECTION_NOTIFICATION;
        packet[1] = con_id + NUM_RESERVED_PORTS;
        server_send_packet(packet, sizeof(packet));
    }

    // Pump loop to process packet
    for (int i = 0; i < 10; ++i) {
        env.advance_time(10);
        do_tcp_connection(client_log, client_time, client_conn, nullptr);
    }

    // Now call send_data with 65535 bytes
    std::vector<std::uint8_t> large_data(65535);
    // This should trigger integer overflow: 1 + 65535 = 0. VLA(0). packet[0] write -> Crash/UB
    send_data(client_log, client_conn, con_id, large_data.data(), 65535);

    // Cleanup
    kill_tcp_connection(client_conn);
    ev_kill(client_ev);
    net_profile_deleter(client_profile, &client_node->c_memory);
    kill_sock(&server_node->c_network, server_sock);
    if (sock_valid(accepted_sock))
        kill_sock(&server_node->c_network, accepted_sock);
    logger_kill(client_log);
    logger_kill(server_log);
    mono_time_free(&client_node->c_memory, client_time);
}

// The test is the proxy here.
class TCPProxyTest : public TCPClientTest {
protected:
    static constexpr std::uint16_t kPort = 8080;

    void SetUp() override
    {
        listening_ = net_socket(&proxy_->c_network, IP_TYPE_V4, TOX_SOCK_STREAM, TOX_PROTO_TCP);
        ASSERT_TRUE(set_socket_nonblock(&proxy_->c_network, listening_));
        ASSERT_TRUE(bind_to_port(&proxy_->c_network, listening_, IP_TYPE_V4, kPort));
        ASSERT_EQ(net_listen(&proxy_->c_network, listening_, 5), 0);
    }

    void TearDown() override
    {
        kill_tcp_connection(client_);
        ev_kill(ev_);
        kill_sock(&proxy_->c_network, listening_);
        if (sock_valid(accepted_)) {
            kill_sock(&proxy_->c_network, accepted_);
        }
        mono_time_free(&node_->c_memory, time_);
        logger_kill(log_);
    }

    void connect(TCP_Proxy_Type type, const char *relay_ip)
    {
        TCP_Proxy_Info proxy = {{{IP_TYPE_UNSPEC}}};
        proxy.ip_port.ip = proxy_->node->ip;
        proxy.ip_port.port = net_htons(kPort);
        proxy.proxy_type = type;
        IP_Port relay = {{IP_TYPE_UNSPEC}};
        ASSERT_TRUE(addr_parse_ip(relay_ip, &relay.ip));
        relay.port = net_htons(33445);
        std::uint8_t pk[CRYPTO_PUBLIC_KEY_SIZE];
        std::uint8_t sk[CRYPTO_SECRET_KEY_SIZE];
        crypto_new_keypair(&node_->c_random, pk, sk);
        client_ = new_tcp_connection(log_, &node_->c_memory, time_, &node_->c_random,
            &node_->c_network, ev_, &relay, pk, pk, sk, &proxy, nullptr, this, 0);
        ASSERT_NE(client_, nullptr);
    }

    // Say something and get the client's answer.
    std::string say(const std::string &answer)
    {
        IP_Port remote = {{IP_TYPE_UNSPEC}};
        if (!answer.empty()) {
            net_send(&proxy_->c_network, log_, accepted_,
                reinterpret_cast<const std::uint8_t *>(answer.data()), answer.size(), &remote);
        }
        std::string received;
        for (int i = 0; i < 20; ++i) {
            env.advance_time(10);
            do_tcp_connection(log_, time_, client_, nullptr);
            if (!sock_valid(accepted_)) {
                accepted_ = net_accept(&proxy_->c_network, listening_);
                continue;
            }
            std::uint8_t buf[1024];
            const int len
                = net_recv(&proxy_->c_network, log_, accepted_, buf, sizeof(buf), &remote);
            if (len > 0) {
                received.append(reinterpret_cast<const char *>(buf), len);
            }
        }
        return received;
    }

    std::unique_ptr<ScopedToxSystem> proxy_ = env.create_node();
    std::unique_ptr<ScopedToxSystem> node_ = env.create_node();
    Logger *log_ = logger_new(&node_->c_memory);
    Mono_Time *time_ = create_mono_time(&node_->c_memory);
    Ev *ev_ = FakeEvent::create(node_->node->fake_network(), &node_->c_memory);
    Socket listening_ = net_invalid_socket();
    Socket accepted_ = net_invalid_socket();
    TCP_Client_Connection *client_ = nullptr;
};

TEST_F(TCPProxyTest, SendsAnHttpRequest)
{
    connect(TCP_PROXY_HTTP, "1.2.3.4");
    EXPECT_EQ(say(""), "CONNECT 1.2.3.4:33445 HTTP/1.1\r\nHost: 1.2.3.4:33445\r\n\r\n");
    EXPECT_EQ(say("HTTP/1.1 200 OK\r\n\r\n").size(), TCP_CLIENT_HANDSHAKE_SIZE);
}

TEST_F(TCPProxyTest, SendsAnHttpRequestForAnIPv6Relay)
{
    connect(TCP_PROXY_HTTP, "2001:db8::1");
    EXPECT_EQ(say(""), "CONNECT [2001:db8::1]:33445 HTTP/1.1\r\nHost: [2001:db8::1]:33445\r\n\r\n");
}

TEST_F(TCPProxyTest, WaitsForTheWholeHttpAnswer)
{
    connect(TCP_PROXY_HTTP, "1.2.3.4");
    say("");
    EXPECT_EQ(say("HTTP/1.0 200 Connection established\r\nProxy-"), "");
    EXPECT_EQ(say("agent: test\r\n\r\n").size(), TCP_CLIENT_HANDSHAKE_SIZE);
}

TEST_F(TCPProxyTest, GivesUpIfTheHttpProxyRefuses)
{
    connect(TCP_PROXY_HTTP, "1.2.3.4");
    say("");
    EXPECT_EQ(say("HTTP/1.1 403 Forbidden\r\n\r\n"), "");
    EXPECT_EQ(tcp_con_status(client_), TCP_CLIENT_DISCONNECTED);
}

class TCPSocks5Test : public TCPProxyTest, public ::testing::WithParamInterface<std::string> { };

// The type and address in the answer can be anything. Some proxies always send an IPv4 address.
TEST_P(TCPSocks5Test, UnderstandsTheAnswer)
{
    connect(TCP_PROXY_SOCKS5, "2001:db8::1");
    EXPECT_EQ(say(""), std::string("\x05\x01\x00", 3));
    const std::string request("\x05\x01\x00\x04\x20\x01\x0d\xb8", 8);
    EXPECT_EQ(say(std::string("\x05\x00", 2)).substr(0, request.size()), request);
    const std::string port(2, '\0');
    EXPECT_EQ(
        say(std::string("\x05\x00\x00", 3) + GetParam() + port).size(), TCP_CLIENT_HANDSHAKE_SIZE);
}

INSTANTIATE_TEST_SUITE_P(Addresses, TCPSocks5Test,
    ::testing::Values('\x01' + std::string(4, '\0'), '\x04' + std::string(16, '\0'),
        std::string("\x03\x04name")));

TEST_F(TCPProxyTest, GivesUpIfHttpAnswerExceedsMaxSize)
{
    connect(TCP_PROXY_HTTP, "1.2.3.4");
    say("");
    const std::string huge_header(MAX_PACKET_SIZE, 'A');
    EXPECT_EQ(say(huge_header), "");
    EXPECT_EQ(tcp_con_status(client_), TCP_CLIENT_DISCONNECTED);
}

TEST_F(TCPProxyTest, GivesUpIfHttpProxyClosesBeforeAnswer)
{
    connect(TCP_PROXY_HTTP, "1.2.3.4");
    say("");
    kill_sock(&proxy_->c_network, accepted_);
    accepted_ = net_invalid_socket();
    for (int i = 0; i < 5; ++i) {
        env.advance_time(10);
        do_tcp_connection(log_, time_, client_, nullptr);
    }
    EXPECT_EQ(tcp_con_status(client_), TCP_CLIENT_DISCONNECTED);
}

TEST_F(TCPProxyTest, GivesUpEarlyIfSocks5ProxyRefuses)
{
    connect(TCP_PROXY_SOCKS5, "1.2.3.4");
    EXPECT_EQ(say(""), std::string("\x05\x01\x00", 3));
    EXPECT_FALSE(say(std::string("\x05\x00", 2)).empty());
    // Send only VER=5, REP=5 (connection refused) without remaining address bytes.
    EXPECT_EQ(say(std::string("\x05\x05", 2)), "");
    EXPECT_EQ(tcp_con_status(client_), TCP_CLIENT_DISCONNECTED);
}

TEST_F(TCPProxyTest, GivesUpIfSocks5AddressTypeIsInvalid)
{
    connect(TCP_PROXY_SOCKS5, "1.2.3.4");
    EXPECT_EQ(say(""), std::string("\x05\x01\x00", 3));
    EXPECT_FALSE(say(std::string("\x05\x00", 2)).empty());
    // VER=5, REP=0, RSV=0, ATYP=2 (invalid).
    EXPECT_EQ(say(std::string("\x05\x00\x00\x02", 4)), "");
    EXPECT_EQ(tcp_con_status(client_), TCP_CLIENT_DISCONNECTED);
}

TEST_F(TCPClientTest, DisconnectsImmediatelyOnServerEofDuringHandshake)
{
    auto server_node = env.create_node();
    auto client_node = env.create_node();
    Logger *log = logger_new(&client_node->c_memory);
    Mono_Time *clock = create_mono_time(&client_node->c_memory);
    Ev *ev = FakeEvent::create(client_node->node->fake_network(), &client_node->c_memory);

    Socket listener
        = net_socket(&server_node->c_network, IP_TYPE_V4, TOX_SOCK_STREAM, TOX_PROTO_TCP);
    ASSERT_TRUE(sock_valid(listener));
    ASSERT_TRUE(set_socket_nonblock(&server_node->c_network, listener));
    ASSERT_TRUE(bind_to_port(&server_node->c_network, listener, IP_TYPE_V4, 33447));
    ASSERT_EQ(net_listen(&server_node->c_network, listener, 1), 0);

    uint8_t pk[CRYPTO_PUBLIC_KEY_SIZE];
    uint8_t sk[CRYPTO_SECRET_KEY_SIZE];
    crypto_new_keypair(&client_node->c_random, pk, sk);

    IP_Port relay{};
    relay.ip = server_node->node->ip;
    relay.port = net_htons(33447);

    TCP_Client_Connection *conn
        = new_tcp_connection(log, &client_node->c_memory, clock, &client_node->c_random,
            &client_node->c_network, ev, &relay, pk, pk, sk, nullptr, nullptr, this, 0);
    ASSERT_NE(conn, nullptr);

    Socket accepted = net_invalid_socket();
    for (int i = 0; i < 20 && !sock_valid(accepted); ++i) {
        env.advance_time(10);
        ev_run(ev, 0);
        do_tcp_connection(log, clock, conn, nullptr);
        accepted = net_accept(&server_node->c_network, listener);
    }
    ASSERT_TRUE(sock_valid(accepted));
    // Close immediately without sending a server handshake.
    kill_sock(&server_node->c_network, accepted);

    for (int i = 0; i < 10; ++i) {
        env.advance_time(10);
        mono_time_update(clock);
        ev_run(ev, 0);
        do_tcp_connection(log, clock, conn, nullptr);
    }
    EXPECT_EQ(tcp_con_status(conn), TCP_CLIENT_DISCONNECTED);

    kill_tcp_connection(conn);
    ev_kill(ev);
    kill_sock(&server_node->c_network, listener);
    mono_time_free(&client_node->c_memory, clock);
    logger_kill(log);
}

TEST_F(TCPClientTest, WatchesWriteUntilConnectAndPendingDataFlush)
{
    auto server_node = env.create_node();
    auto client_node = env.create_node();
    Logger *log = logger_new(&client_node->c_memory);
    Mono_Time *clock = create_mono_time(&client_node->c_memory);
    Ev *ev = FakeEvent::create(client_node->node->fake_network(), &client_node->c_memory);

    Socket listener
        = net_socket(&server_node->c_network, IP_TYPE_V4, TOX_SOCK_STREAM, TOX_PROTO_TCP);
    ASSERT_TRUE(sock_valid(listener));
    ASSERT_TRUE(set_socket_nonblock(&server_node->c_network, listener));
    ASSERT_TRUE(bind_to_port(&server_node->c_network, listener, IP_TYPE_V4, 33448));
    ASSERT_EQ(net_listen(&server_node->c_network, listener, 1), 0);

    uint8_t pk[CRYPTO_PUBLIC_KEY_SIZE];
    uint8_t sk[CRYPTO_SECRET_KEY_SIZE];
    crypto_new_keypair(&client_node->c_random, pk, sk);

    IP_Port relay{};
    relay.ip = server_node->node->ip;
    relay.port = net_htons(33448);

    TCP_Client_Connection *conn
        = new_tcp_connection(log, &client_node->c_memory, clock, &client_node->c_random,
            &client_node->c_network, ev, &relay, pk, pk, sk, nullptr, nullptr, this, 0);
    ASSERT_NE(conn, nullptr);

    // Complete 3-way TCP handshake without calling do_tcp_connection yet.
    for (int i = 0; i < 5; ++i) {
        env.advance_time(10);
    }

    // Event loop must wake on EV_WRITE and flush the client handshake.
    EXPECT_GE(ev_run(ev, 0), 1);

    // Once flushed, the socket must no longer watch EV_WRITE (no busy wakeup while idle).
    EXPECT_EQ(ev_run(ev, 0), 0);

    // Server receives the client handshake flushed by handle_tcp_client_event.
    env.advance_time(10);
    Socket accepted = net_accept(&server_node->c_network, listener);
    ASSERT_TRUE(sock_valid(accepted));
    uint8_t buf[TCP_CLIENT_HANDSHAKE_SIZE];
    IP_Port remote{};
    EXPECT_EQ(net_recv(&server_node->c_network, log, accepted, buf, sizeof(buf), &remote),
        TCP_CLIENT_HANDSHAKE_SIZE);

    kill_tcp_connection(conn);
    ev_kill(ev);
    kill_sock(&server_node->c_network, accepted);
    kill_sock(&server_node->c_network, listener);
    mono_time_free(&client_node->c_memory, clock);
    logger_kill(log);
}

TEST_F(TCPClientTest, SurvivesShortStreamRecvAndRejectsZeroLengthWrite)
{
    auto server_node = env.create_node();
    auto client_node = env.create_node();
    Logger *log = logger_new(&client_node->c_memory);
    Mono_Time *clock = create_mono_time(&client_node->c_memory);
    Ev *ev = FakeEvent::create(client_node->node->fake_network(), &client_node->c_memory);

    Socket listener
        = net_socket(&server_node->c_network, IP_TYPE_V4, TOX_SOCK_STREAM, TOX_PROTO_TCP);
    ASSERT_TRUE(sock_valid(listener));
    ASSERT_TRUE(set_socket_nonblock(&server_node->c_network, listener));
    ASSERT_TRUE(bind_to_port(&server_node->c_network, listener, IP_TYPE_V4, 33449));
    ASSERT_EQ(net_listen(&server_node->c_network, listener, 1), 0);

    struct ShortRecvCtx {
        Network base;
        int short_recvs;
    } ctx{client_node->c_network, 0};

    Network_Funcs funcs = *client_node->c_network.funcs;
    funcs.close = [](void *obj, Socket s) {
        auto *c = static_cast<ShortRecvCtx *>(obj);
        return c->base.funcs->close(c->base.obj, s);
    };
    funcs.connect = [](void *obj, Socket s, const IP_Port *a) {
        auto *c = static_cast<ShortRecvCtx *>(obj);
        return c->base.funcs->connect(c->base.obj, s, a);
    };
    funcs.recvbuf = [](void *obj, Socket s) {
        auto *c = static_cast<ShortRecvCtx *>(obj);
        return c->base.funcs->recvbuf(c->base.obj, s);
    };
    funcs.recv = [](void *obj, Socket s, uint8_t *buf, size_t len) {
        auto *c = static_cast<ShortRecvCtx *>(obj);
        size_t req = len;
        if (len > 1) {
            req = len / 2;
            ++c->short_recvs;
        }
        return c->base.funcs->recv(c->base.obj, s, buf, req);
    };
    funcs.send = [](void *obj, Socket s, const uint8_t *buf, size_t len) {
        auto *c = static_cast<ShortRecvCtx *>(obj);
        return c->base.funcs->send(c->base.obj, s, buf, len);
    };
    funcs.socket = [](void *obj, int d, int t, int p) {
        auto *c = static_cast<ShortRecvCtx *>(obj);
        return c->base.funcs->socket(c->base.obj, d, t, p);
    };
    funcs.socket_nonblock = [](void *obj, Socket s, bool nb) {
        auto *c = static_cast<ShortRecvCtx *>(obj);
        return c->base.funcs->socket_nonblock(c->base.obj, s, nb);
    };
    funcs.setsockopt = [](void *obj, Socket s, int l, int o, const void *v, size_t n) {
        auto *c = static_cast<ShortRecvCtx *>(obj);
        return c->base.funcs->setsockopt(c->base.obj, s, l, o, v, n);
    };
    Network short_ns{&funcs, &ctx};

    uint8_t server_pk[CRYPTO_PUBLIC_KEY_SIZE];
    uint8_t server_sk[CRYPTO_SECRET_KEY_SIZE];
    crypto_new_keypair(&server_node->c_random, server_pk, server_sk);
    uint8_t client_pk[CRYPTO_PUBLIC_KEY_SIZE];
    uint8_t client_sk[CRYPTO_SECRET_KEY_SIZE];
    crypto_new_keypair(&client_node->c_random, client_pk, client_sk);

    IP_Port relay{};
    relay.ip = server_node->node->ip;
    relay.port = net_htons(33449);

    TCP_Client_Connection *conn
        = new_tcp_connection(log, &client_node->c_memory, clock, &client_node->c_random, &short_ns,
            ev, &relay, server_pk, client_pk, client_sk, nullptr, nullptr, this, 0);
    ASSERT_NE(conn, nullptr);

    Socket accepted = net_invalid_socket();
    for (int i = 0; i < 50 && tcp_con_status(conn) != TCP_CLIENT_CONFIRMED; ++i) {
        env.advance_time(10);
        do_tcp_connection(log, clock, conn, nullptr);

        if (!sock_valid(accepted)) {
            accepted = net_accept(&server_node->c_network, listener);
            if (sock_valid(accepted)) {
                set_socket_nonblock(&server_node->c_network, accepted);
            }
        }
        if (sock_valid(accepted)) {
            uint8_t buf[TCP_CLIENT_HANDSHAKE_SIZE];
            IP_Port remote{};
            if (net_recv(&server_node->c_network, log, accepted, buf, sizeof(buf), &remote)
                == TCP_CLIENT_HANDSHAKE_SIZE) {
                uint8_t shared_key[CRYPTO_SHARED_KEY_SIZE];
                encrypt_precompute(client_pk, server_sk, shared_key);
                uint8_t resp_nonce[CRYPTO_NONCE_SIZE];
                random_nonce(&server_node->c_random, resp_nonce);
                uint8_t temp_pk[CRYPTO_PUBLIC_KEY_SIZE];
                uint8_t temp_sk[CRYPTO_SECRET_KEY_SIZE];
                crypto_new_keypair(&server_node->c_random, temp_pk, temp_sk);
                uint8_t resp_plain[TCP_HANDSHAKE_PLAIN_SIZE];
                memcpy(resp_plain, temp_pk, CRYPTO_PUBLIC_KEY_SIZE);
                random_nonce(&server_node->c_random, resp_plain + CRYPTO_PUBLIC_KEY_SIZE);
                uint8_t response[TCP_SERVER_HANDSHAKE_SIZE];
                memcpy(response, resp_nonce, CRYPTO_NONCE_SIZE);
                encrypt_data_symmetric(&server_node->c_memory, shared_key, resp_nonce, resp_plain,
                    TCP_HANDSHAKE_PLAIN_SIZE, response + CRYPTO_NONCE_SIZE);
                net_send(
                    &server_node->c_network, log, accepted, response, sizeof(response), &remote);
            }
        }
    }

    EXPECT_GT(ctx.short_recvs, 0);
    EXPECT_EQ(tcp_con_status(conn), TCP_CLIENT_CONFIRMED);

    // Zero-length write must be rejected.
    TCP_Connection dummy_con{};
    dummy_con.mem = &client_node->c_memory;
    dummy_con.rng = &client_node->c_random;
    dummy_con.ns = &client_node->c_network;
    const uint8_t dummy_byte = 0;
    EXPECT_EQ(write_packet_tcp_secure_connection(log, &dummy_con, &dummy_byte, 0, false), -1);

    kill_tcp_connection(conn);
    ev_kill(ev);
    if (sock_valid(accepted)) {
        kill_sock(&server_node->c_network, accepted);
    }
    kill_sock(&server_node->c_network, listener);
    mono_time_free(&client_node->c_memory, clock);
    logger_kill(log);
}

}  // namespace

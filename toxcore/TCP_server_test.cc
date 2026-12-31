#include <gtest/gtest.h>

#ifndef _WIN32
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>
#endif /* _WIN32 */

#include <chrono>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "../testing/support/public/simulation.hh"
#include "../testing/support/public/tox_network.hh"
#include "TCP_client.h"
#include "TCP_server.h"
#include "crypto_core.h"
#include "ev.h"
#include "logger.h"
#include "mono_time.h"
#include "net.h"
#include "network.h"
#include "os_event.h"
#include "os_memory.h"
#include "os_network.h"
#include "os_random.h"
#include "tox.h"
#include "tox_options.h"
#include "tox_private.h"

namespace {

constexpr uint16_t kRelayPort = 33455;

void sleep_ms(int ms) { std::this_thread::sleep_for(std::chrono::milliseconds(ms)); }

uint16_t find_free_tcp_port()
{
#ifndef _WIN32
    const int fd = socket(AF_INET, SOCK_STREAM, 0);
    EXPECT_GE(fd, 0);
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    EXPECT_EQ(bind(fd, reinterpret_cast<const sockaddr *>(&addr), sizeof(addr)), 0);

    socklen_t len = sizeof(addr);
    EXPECT_EQ(getsockname(fd, reinterpret_cast<sockaddr *>(&addr), &len), 0);
    const uint16_t port = ntohs(addr.sin_port);
    close(fd);
    return port;
#else
    return kRelayPort;
#endif /* _WIN32 */
}

// A relay must not read from a slot evicted earlier in the same epoll batch.
TEST(TCPServer, SurvivesSameKeyReconnectWithPendingData)
{
    const uint16_t relay_port = find_free_tcp_port();
    ASSERT_NE(relay_port, 0);

    Tox_Options *opts = tox_options_new(nullptr);
    ASSERT_NE(opts, nullptr);
    tox_options_set_ipv6_enabled(opts, false);
    tox_options_set_udp_enabled(opts, false);
    tox_options_set_local_discovery_enabled(opts, false);
    tox_options_set_tcp_port(opts, relay_port);

    Tox_Err_New err;
    Tox *tox = tox_new(opts, &err);
    tox_options_free(opts);
    ASSERT_EQ(err, TOX_ERR_NEW_OK);
    ASSERT_NE(tox, nullptr);

    auto pump_relay = [&] { tox_iterate(tox, nullptr); };

    // Let the node settle, including its relay to itself (slot 0).
    for (int i = 0; i < 10; ++i) {
        pump_relay();
        sleep_ms(10);
    }

    uint8_t relay_pk[TOX_PUBLIC_KEY_SIZE];
    tox_self_get_dht_id(tox, relay_pk);

    const Random *rng = os_random();
    const Network *ns = os_network();
    const Memory *mem = os_memory();
    ASSERT_NE(rng, nullptr);
    ASSERT_NE(ns, nullptr);
    ASSERT_NE(mem, nullptr);

    Logger *logger = logger_new(mem);
    Mono_Time *mono_time = mono_time_new(mem, nullptr, nullptr);
    Ev *ev = os_event_new(mem, logger);

    IP_Port relay;
    relay.ip.type = IP_TYPE_V4;
    relay.ip.value.v4 = get_ip4_loopback();
    relay.port = net_htons(relay_port);

    int custom_object = 0;
    auto confirm = [&](const uint8_t *pk, const uint8_t *sk) -> TCP_Client_Connection * {
        TCP_Client_Connection *c = new_tcp_connection(logger, mem, mono_time, rng, ns, ev, &relay,
            relay_pk, pk, sk, nullptr, nullptr, &custom_object, 0);
        sleep_ms(50);
        for (int i = 0; i < 30 && tcp_con_status(c) != TCP_CLIENT_CONFIRMED; ++i) {
            mono_time_update(mono_time);
            do_tcp_connection(logger, mono_time, c, nullptr);
            sleep_ms(10);
            pump_relay();
            sleep_ms(10);
        }
        return c;
    };

    // Shared by A and B.
    uint8_t key_pk[CRYPTO_PUBLIC_KEY_SIZE];
    uint8_t key_sk[CRYPTO_SECRET_KEY_SIZE];
    crypto_new_keypair(rng, key_pk, key_sk);

    uint8_t pk[CRYPTO_PUBLIC_KEY_SIZE];
    uint8_t sk[CRYPTO_SECRET_KEY_SIZE];

    // Slots are allocated from the top: put two above A, then free the top one so
    // B doesn't reuse A's slot.
    crypto_new_keypair(rng, pk, sk);
    TCP_Client_Connection *high = confirm(pk, sk);
    ASSERT_EQ(tcp_con_status(high), TCP_CLIENT_CONFIRMED);
    crypto_new_keypair(rng, pk, sk);
    TCP_Client_Connection *mid = confirm(pk, sk);
    ASSERT_EQ(tcp_con_status(mid), TCP_CLIENT_CONFIRMED);
    TCP_Client_Connection *a = confirm(key_pk, key_sk);
    ASSERT_EQ(tcp_con_status(a), TCP_CLIENT_CONFIRMED);

    kill_tcp_connection(high);
    for (int i = 0; i < 3; ++i) {
        pump_relay();
        sleep_ms(10);
    }

    // Confirm B without letting the relay handle its confirming packet yet.
    TCP_Client_Connection *b = new_tcp_connection(logger, mem, mono_time, rng, ns, ev, &relay,
        relay_pk, key_pk, key_sk, nullptr, nullptr, &custom_object, 1);
    ASSERT_NE(b, nullptr);
    sleep_ms(50);
    mono_time_update(mono_time);
    do_tcp_connection(logger, mono_time, b, nullptr);
    sleep_ms(20);
    pump_relay();
    sleep_ms(20);
    mono_time_update(mono_time);
    do_tcp_connection(logger, mono_time, b, nullptr);
    sleep_ms(20);
    ASSERT_EQ(tcp_con_status(b), TCP_CLIENT_CONFIRMED);

    // Queue a packet on A behind B's, in the same batch.
    ASSERT_EQ(send_routing_request(logger, a, relay_pk), 1);
    mono_time_update(mono_time);
    do_tcp_connection(logger, mono_time, a, nullptr);
    sleep_ms(20);

    // Confirming B evicts A's slot before A's packet is handled.
    pump_relay();
    sleep_ms(20);
    pump_relay();

    kill_tcp_connection(a);
    kill_tcp_connection(b);
    kill_tcp_connection(mid);
    ev_kill(ev);
    logger_kill(logger);
    mono_time_free(mem, mono_time);
    tox_kill(tox);
}

#ifndef _WIN32
int count_open_fds()
{
    int count = 0;
    for (int fd = 0; fd < 1024; ++fd) {
        if (fcntl(fd, F_GETFD) != -1) {
            ++count;
        }
    }
    return count;
}

// Callers retry with another port, so a failed start must not use up descriptors.
TEST(TCPServer, FailedStartClosesItsDescriptors)
{
    const Random *rng = os_random();
    const Network *ns = os_network();
    const Memory *mem = os_memory();
    Logger *logger = logger_new(mem);
    ASSERT_NE(logger, nullptr);
    Mono_Time *mono_time = mono_time_new(mem, nullptr, nullptr);
    ASSERT_NE(mono_time, nullptr);
    Ev *ev = os_event_new(mem, logger);
    ASSERT_NE(ev, nullptr);

    uint8_t pk[CRYPTO_PUBLIC_KEY_SIZE];
    uint8_t sk[CRYPTO_SECRET_KEY_SIZE];
    crypto_new_keypair(rng, pk, sk);

    const uint16_t port = kRelayPort + 1;
    TCP_Server *running = new_tcp_server(
        logger, mem, rng, ns, mono_time, ev, false, 1, &port, sk, nullptr, nullptr);
    ASSERT_NE(running, nullptr);

    const int before = count_open_fds();
    EXPECT_EQ(new_tcp_server(
                  logger, mem, rng, ns, mono_time, ev, false, 1, &port, sk, nullptr, nullptr),
        nullptr);
    EXPECT_EQ(count_open_fds(), before);

    kill_tcp_server(running);
    ev_kill(ev);
    mono_time_free(mem, mono_time);
    logger_kill(logger);
}

// If the relay has no file descriptors left, clients wait until their queue is full.
TEST(TCPServer, AcceptsClientsAgainAfterItRanOutOfFileDescriptors)
{
    const uint16_t relay_port = find_free_tcp_port();
    ASSERT_NE(relay_port, 0);

    std::unique_ptr<Tox_Options, decltype(&tox_options_free)> opts(
        tox_options_new(nullptr), tox_options_free);
    tox_options_set_ipv6_enabled(opts.get(), false);
    tox_options_set_udp_enabled(opts.get(), false);
    tox_options_set_local_discovery_enabled(opts.get(), false);
    tox_options_set_tcp_port(opts.get(), relay_port);
    std::unique_ptr<Tox, decltype(&tox_kill)> tox(tox_new(opts.get(), nullptr), tox_kill);
    ASSERT_NE(tox, nullptr);

    sockaddr_in relay{};
    relay.sin_family = AF_INET;
    relay.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    relay.sin_port = htons(relay_port);
    const auto new_client = [&relay]() {
        const int sock = socket(AF_INET, SOCK_STREAM, 0);
        fcntl(sock, F_SETFL, O_NONBLOCK);
        connect(sock, reinterpret_cast<const sockaddr *>(&relay), sizeof(relay));
        return sock;
    };

    // The queue has 256 places.
    std::vector<int> clients;
    for (int i = 0; i < 300; ++i) {
        clients.push_back(new_client());
    }
    rlimit limit;
    ASSERT_EQ(getrlimit(RLIMIT_NOFILE, &limit), 0);
    const rlimit none = {0, limit.rlim_max};
    ASSERT_EQ(setrlimit(RLIMIT_NOFILE, &none), 0);
    tox_iterate(tox.get(), nullptr);
    ASSERT_EQ(setrlimit(RLIMIT_NOFILE, &limit), 0);
    for (const int client : clients) {
        close(client);
    }

    const int client = new_client();
    pollfd connected = {client, POLLOUT, 0};
    for (int i = 0; i < 500 && poll(&connected, 1, 0) == 0; ++i) {
        tox_iterate(tox.get(), nullptr);
        sleep_ms(10);
    }
    EXPECT_EQ(connected.revents, POLLOUT);
    close(client);
}
#endif /* _WIN32 */

TEST(TCPServer, ConnectsFriendsInASimulatedNetwork)
{
    tox::test::Simulation sim{1};
    std::unique_ptr<Tox_Options, decltype(&tox_options_free)> opts(
        tox_options_new(nullptr), tox_options_free);
    tox_options_set_ipv6_enabled(opts.get(), false);
    tox_options_set_local_discovery_enabled(opts.get(), false);
    tox_options_set_tcp_port(opts.get(), kRelayPort);
    const auto relay_node = sim.create_node();
    const auto relay = relay_node->create_tox(opts.get());
    ASSERT_NE(relay, nullptr);

    tox_options_set_tcp_port(opts.get(), 0);
    tox_options_set_udp_enabled(opts.get(), false);
    const auto alice_node = sim.create_node();
    const auto bob_node = sim.create_node();
    const auto alice = alice_node->create_tox(opts.get());
    const auto bob = bob_node->create_tox(opts.get());
    ASSERT_NE(alice, nullptr);
    ASSERT_NE(bob, nullptr);

    for (Tox *tox : {alice.get(), bob.get()}) {
        ASSERT_TRUE(tox::test::bootstrap(tox, *relay_node, relay.get(), kRelayPort));
    }
    uint8_t friend_pk[TOX_PUBLIC_KEY_SIZE];
    tox_self_get_public_key(bob.get(), friend_pk);
    tox_friend_add_norequest(alice.get(), friend_pk, nullptr);
    tox_self_get_public_key(alice.get(), friend_pk);
    tox_friend_add_norequest(bob.get(), friend_pk, nullptr);

    sim.run_until(
        [&] {
            for (Tox *tox : {relay.get(), alice.get(), bob.get()}) {
                tox_iterate(tox, nullptr);
            }
            return tox_friend_get_connection_status(alice.get(), 0, nullptr) == TOX_CONNECTION_TCP
                && tox_friend_get_connection_status(bob.get(), 0, nullptr) == TOX_CONNECTION_TCP;
        },
        60000);
    EXPECT_EQ(tox_friend_get_connection_status(alice.get(), 0, nullptr), TOX_CONNECTION_TCP);
    EXPECT_EQ(tox_friend_get_connection_status(bob.get(), 0, nullptr), TOX_CONNECTION_TCP);
}

// A relay must drain buffered packets before tearing down a connection that closed with FIN/RST.
TEST(TCPServer, DeliversFinalMessageBeforeCloseInSimulation)
{
    tox::test::Simulation sim{1};
    std::unique_ptr<Tox_Options, decltype(&tox_options_free)> opts(
        tox_options_new(nullptr), tox_options_free);
    tox_options_set_ipv6_enabled(opts.get(), false);
    tox_options_set_local_discovery_enabled(opts.get(), false);
    tox_options_set_tcp_port(opts.get(), kRelayPort);
    const auto relay_node = sim.create_node();
    const auto relay = relay_node->create_tox(opts.get());
    ASSERT_NE(relay, nullptr);

    tox_options_set_tcp_port(opts.get(), 0);
    tox_options_set_udp_enabled(opts.get(), false);
    const auto alice_node = sim.create_node();
    const auto bob_node = sim.create_node();
    auto alice = alice_node->create_tox(opts.get());
    const auto bob = bob_node->create_tox(opts.get());
    ASSERT_NE(alice, nullptr);
    ASSERT_NE(bob, nullptr);

    std::vector<std::string> bob_msgs;
    tox_callback_friend_message(
        bob.get(), [](Tox *, uint32_t, Tox_Message_Type, const uint8_t *msg, size_t len, void *ud) {
            static_cast<std::vector<std::string> *>(ud)->emplace_back(
                reinterpret_cast<const char *>(msg), len);
        });

    for (Tox *tox : {alice.get(), bob.get()}) {
        ASSERT_TRUE(tox::test::bootstrap(tox, *relay_node, relay.get(), kRelayPort));
    }
    uint8_t friend_pk[TOX_PUBLIC_KEY_SIZE];
    tox_self_get_public_key(bob.get(), friend_pk);
    tox_friend_add_norequest(alice.get(), friend_pk, nullptr);
    tox_self_get_public_key(alice.get(), friend_pk);
    tox_friend_add_norequest(bob.get(), friend_pk, nullptr);

    sim.run_until(
        [&] {
            tox_iterate(relay.get(), nullptr);
            tox_iterate(alice.get(), nullptr);
            tox_iterate(bob.get(), &bob_msgs);
            return tox_friend_get_connection_status(alice.get(), 0, nullptr) == TOX_CONNECTION_TCP
                && tox_friend_get_connection_status(bob.get(), 0, nullptr) == TOX_CONNECTION_TCP;
        },
        60000);
    ASSERT_EQ(tox_friend_get_connection_status(alice.get(), 0, nullptr), TOX_CONNECTION_TCP);
    ASSERT_EQ(tox_friend_get_connection_status(bob.get(), 0, nullptr), TOX_CONNECTION_TCP);

    // Send final message and immediately close before relay iterates.
    const std::string final_msg = "goodbye-before-close";
    Tox_Err_Friend_Send_Message send_err = TOX_ERR_FRIEND_SEND_MESSAGE_OK;
    tox_friend_send_message(alice.get(), 0, TOX_MESSAGE_TYPE_NORMAL,
        reinterpret_cast<const uint8_t *>(final_msg.data()), final_msg.size(), &send_err);
    ASSERT_EQ(send_err, TOX_ERR_FRIEND_SEND_MESSAGE_OK);
    tox_iterate(alice.get(), nullptr);
    alice.reset();

    sim.advance_time(50);
    sim.run_until(
        [&] {
            tox_iterate(relay.get(), nullptr);
            tox_iterate(bob.get(), &bob_msgs);
            return !bob_msgs.empty();
        },
        2000);

    ASSERT_EQ(bob_msgs.size(), 1u);
    EXPECT_EQ(bob_msgs[0], final_msg);
}

#ifndef _WIN32
// An incoming TCP client that closes immediately (0-byte FIN) must be torn down
// rather than causing subsequent timed iterations to busy-spin.
TEST(TCPServer, ClosedIncomingClientDoesNotCauseBusySpin)
{
    const uint16_t relay_port = find_free_tcp_port();
    ASSERT_NE(relay_port, 0);

    std::unique_ptr<Tox_Options, decltype(&tox_options_free)> opts(
        tox_options_new(nullptr), tox_options_free);
    tox_options_set_ipv6_enabled(opts.get(), false);
    tox_options_set_udp_enabled(opts.get(), false);
    tox_options_set_local_discovery_enabled(opts.get(), false);
    tox_options_set_tcp_port(opts.get(), relay_port);
    std::unique_ptr<Tox, decltype(&tox_kill)> tox(tox_new(opts.get(), nullptr), tox_kill);
    ASSERT_NE(tox, nullptr);

    std::unique_ptr<Tox_Iterate_Options, decltype(&tox_iterate_options_free)> iter_opts(
        tox_iterate_options_new(nullptr), tox_iterate_options_free);
    ASSERT_NE(iter_opts, nullptr);
    tox_iterate_options_set_iterate_timeout_ms(iter_opts.get(), 50);

    for (int i = 0; i < 5; ++i) {
        tox_iterate(tox.get(), nullptr);
        sleep_ms(10);
    }

    const int client_fd = socket(AF_INET, SOCK_STREAM, 0);
    ASSERT_GE(client_fd, 0);
    sockaddr_in relay_addr{};
    relay_addr.sin_family = AF_INET;
    relay_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    relay_addr.sin_port = htons(relay_port);
    ASSERT_EQ(
        connect(client_fd, reinterpret_cast<const sockaddr *>(&relay_addr), sizeof(relay_addr)), 0);
    ASSERT_EQ(close(client_fd), 0);

    sleep_ms(20);
    tox_iterate(tox.get(), nullptr);

    const auto start = std::chrono::steady_clock::now();
    for (int i = 0; i < 4; ++i) {
        tox_iterate_with_options(tox.get(), iter_opts.get(), nullptr);
    }
    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - start)
                                .count();
    EXPECT_GE(elapsed_ms, 150);
}

// An unconfirmed connection that sends a confirming packet immediately followed by FIN
// must still have its confirming packet processed before teardown.
TEST(TCPServer, ProcessesConfirmingPacketBeforeClose)
{
    const uint16_t relay_port = find_free_tcp_port();
    ASSERT_NE(relay_port, 0);

    std::unique_ptr<Tox_Options, decltype(&tox_options_free)> opts(
        tox_options_new(nullptr), tox_options_free);
    tox_options_set_ipv6_enabled(opts.get(), false);
    tox_options_set_udp_enabled(opts.get(), false);
    tox_options_set_local_discovery_enabled(opts.get(), false);
    tox_options_set_tcp_port(opts.get(), relay_port);
    std::unique_ptr<Tox, decltype(&tox_kill)> relay(tox_new(opts.get(), nullptr), tox_kill);
    ASSERT_NE(relay, nullptr);

    for (int i = 0; i < 5; ++i) {
        tox_iterate(relay.get(), nullptr);
        sleep_ms(10);
    }

    uint8_t relay_pk[TOX_PUBLIC_KEY_SIZE];
    tox_self_get_dht_id(relay.get(), relay_pk);

    const Random *rng = os_random();
    const Network *ns = os_network();
    const Memory *mem = os_memory();
    Logger *logger = logger_new(mem);
    Mono_Time *mono_time = mono_time_new(mem, nullptr, nullptr);
    Ev *ev = os_event_new(mem, logger);

    IP_Port relay_ipp{};
    relay_ipp.ip.type = IP_TYPE_V4;
    relay_ipp.ip.value.v4 = get_ip4_loopback();
    relay_ipp.port = net_htons(relay_port);

    uint8_t client_pk[CRYPTO_PUBLIC_KEY_SIZE];
    uint8_t client_sk[CRYPTO_SECRET_KEY_SIZE];
    crypto_new_keypair(rng, client_pk, client_sk);
    uint8_t target_pk[CRYPTO_PUBLIC_KEY_SIZE];
    uint8_t target_sk[CRYPTO_SECRET_KEY_SIZE];
    crypto_new_keypair(rng, target_pk, target_sk);

    int custom_obj = 0;
    TCP_Client_Connection *c = new_tcp_connection(logger, mem, mono_time, rng, ns, ev, &relay_ipp,
        relay_pk, client_pk, client_sk, nullptr, nullptr, &custom_obj, 0);
    ASSERT_NE(c, nullptr);

    sleep_ms(20);
    for (int i = 0; i < 20 && tcp_con_status(c) != TCP_CLIENT_CONFIRMED; ++i) {
        mono_time_update(mono_time);
        do_tcp_connection(logger, mono_time, c, nullptr);
        sleep_ms(10);
        tox_iterate(relay.get(), nullptr);
        sleep_ms(10);
    }
    ASSERT_EQ(tcp_con_status(c), TCP_CLIENT_CONFIRMED);

    const uint64_t routing_req_before = tox_netprof_get_packet_id_count(relay.get(),
        TOX_NETPROF_PACKET_TYPE_TCP_SERVER, TOX_NETPROF_PACKET_ID_ZERO, TOX_NETPROF_DIRECTION_RECV);

    ASSERT_EQ(send_routing_request(logger, c, target_pk), 1);
    mono_time_update(mono_time);
    do_tcp_connection(logger, mono_time, c, nullptr);
    kill_tcp_connection(c);

    sleep_ms(30);
    for (int i = 0; i < 5; ++i) {
        tox_iterate(relay.get(), nullptr);
        sleep_ms(5);
    }

    const uint64_t routing_req_after = tox_netprof_get_packet_id_count(relay.get(),
        TOX_NETPROF_PACKET_TYPE_TCP_SERVER, TOX_NETPROF_PACKET_ID_ZERO, TOX_NETPROF_DIRECTION_RECV);

    ev_kill(ev);
    logger_kill(logger);
    mono_time_free(mem, mono_time);

    EXPECT_GT(routing_req_after, routing_req_before);
}
#endif /* _WIN32 */

}  // namespace

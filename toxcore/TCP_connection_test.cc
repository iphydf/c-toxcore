#include "TCP_connection.h"

#include <gtest/gtest.h>

#include <cerrno>
#include <cstdint>
#include <memory>
#include <vector>

#include "../testing/support/doubles/fake_event.hh"
#include "../testing/support/doubles/fake_network_stack.hh"
#include "../testing/support/public/simulated_environment.hh"
#include "../testing/support/public/simulation.hh"
#include "../testing/support/public/tox_network.hh"
#include "Messenger.h"
#include "TCP_server.h"
#include "attributes.h"
#include "crypto_core.h"
#include "ev.h"
#include "logger.h"
#include "mono_time.h"
#include "net_crypto.h"
#include "net_profile.h"
#include "network.h"
#include "test_util.hh"
#include "tox.h"
#include "tox_options.h"
#include "tox_struct.h"

namespace {

TEST(TCP_connection, OpensNoMoreRelaysThanAConnectionCanUse)
{
    tox::test::Simulation sim{1};
    auto node = sim.create_node();
    auto tox = node->create_tox();
    ASSERT_NE(tox, nullptr);
    TCP_Connections *tcp_c = nc_get_tcp_c(tox->m->net_crypto);

    uint8_t peer_pk[CRYPTO_PUBLIC_KEY_SIZE];
    random_bytes(&node->c_random, peer_pk, sizeof(peer_pk));
    const int connection = new_tcp_connection_to(tcp_c, peer_pk, 0);
    ASSERT_NE(connection, -1);

    IP_Port ip_port = {};
    ip_port.ip.type = IP_TYPE_V4;
    ip_port.ip.value.v4.uint32 = net_htonl(0x0a000002);
    ip_port.port = net_htons(33445);

    for (int i = 0; i < 100; ++i) {
        uint8_t relay_pk[CRYPTO_PUBLIC_KEY_SIZE];
        random_bytes(&node->c_random, relay_pk, sizeof(relay_pk));
        EXPECT_EQ(add_tcp_relay_connection(tcp_c, connection, &ip_port, relay_pk),
            i < MAX_FRIEND_TCP_CONNECTIONS ? 0 : -1);
    }

    EXPECT_EQ(tcp_connections_count(tcp_c), MAX_FRIEND_TCP_CONNECTIONS);
}

struct LanAddress {
    const char *ip;
    bool is_private;
};

class TcpLanRelays : public ::testing::TestWithParam<LanAddress> {
protected:
    void SetUp() override
    {
        ASSERT_NE(tox_, nullptr);
        ASSERT_TRUE(addr_parse_ip(GetParam().ip, &ip_port_.ip));
        ip_port_.port = net_htons(33445);

        uint8_t peer_pk[CRYPTO_PUBLIC_KEY_SIZE];
        random_bytes(&node_->c_random, peer_pk, sizeof(peer_pk));
        connection_ = new_tcp_connection_to(tcp_c_, peer_pk, 0);
        ASSERT_NE(connection_, -1);
        random_bytes(&node_->c_random, relay_pk_, sizeof(relay_pk_));
    }

    tox::test::Simulation sim_{1};
    std::unique_ptr<tox::test::SimulatedNode> node_ = sim_.create_node();
    tox::test::SimulatedNode::ToxPtr tox_ = node_->create_tox();
    TCP_Connections *tcp_c_ = nc_get_tcp_c(tox_->m->net_crypto);
    int connection_ = -1;
    IP_Port ip_port_ = {};
    uint8_t relay_pk_[CRYPTO_PUBLIC_KEY_SIZE];
};

TEST_P(TcpLanRelays, AreOnlyAcceptedFromPeersIfPrivate)
{
    EXPECT_EQ(add_tcp_relay_connection(tcp_c_, connection_, &ip_port_, relay_pk_),
        GetParam().is_private ? 0 : -1);
    EXPECT_EQ(tcp_connections_count(tcp_c_), GetParam().is_private ? 1 : 0);
}

TEST_P(TcpLanRelays, CanBeSharedWithPeersIfWeAddedThem)
{
    ASSERT_EQ(add_tcp_relay_global(tcp_c_, &ip_port_, relay_pk_), 0);
    EXPECT_EQ(add_tcp_relay_connection(tcp_c_, connection_, &ip_port_, relay_pk_), 0);
}

INSTANTIATE_TEST_SUITE_P(Addresses, TcpLanRelays,
    ::testing::Values(LanAddress{"10.0.0.99", true}, LanAddress{"172.16.0.1", true},
        LanAddress{"192.168.1.1", true}, LanAddress{"100.64.0.1", true},
        LanAddress{"fd00::1", true}, LanAddress{"::ffff:10.0.0.99", true},
        LanAddress{"127.0.0.1", false}, LanAddress{"::1", false},
        LanAddress{"::ffff:127.0.0.1", false}, LanAddress{"169.254.0.1", false},
        LanAddress{"169.254.169.254", false}, LanAddress{"::ffff:169.254.169.254", false},
        LanAddress{"fe80::1", false}, LanAddress{"0.0.0.0", false}, LanAddress{"0.0.0.1", false},
        LanAddress{"::ffff:0.0.0.0", false}, LanAddress{"::", false}));

// All of our clients use the same relay.
class TcpFriends : public ::testing::Test {
protected:
    static constexpr uint16_t kRelayPort = 443;

    void SetUp() override
    {
        relay_ = create_tox(true, kRelayPort);
        relay_ip_port_ = {nodes_[0]->ip, net_htons(kRelayPort)};
        tox_self_get_dht_id(relay_, relay_public_key_);
    }

    Tox *create_tox(bool udp_enabled, uint16_t tcp_port)
    {
        std::unique_ptr<Tox_Options, decltype(&tox_options_free)> opts(
            tox_options_new(nullptr), tox_options_free);
        tox_options_set_ipv6_enabled(opts.get(), false);
        tox_options_set_udp_enabled(opts.get(), udp_enabled);
        tox_options_set_local_discovery_enabled(opts.get(), false);
        tox_options_set_tcp_port(opts.get(), tcp_port);
        nodes_.push_back(sim_.create_node());
        toxes_.push_back(nodes_.back()->create_tox(opts.get()));
        return toxes_.back().get();
    }

    TCP_Connections *create_client()
    {
        Tox *tox = create_tox(false, 0);
        EXPECT_TRUE(tox::test::bootstrap(tox, *nodes_[0], relay_, kRelayPort));
        return nc_get_tcp_c(tox->m->net_crypto);
    }

    int add_friend(TCP_Connections *tcp_c, const TCP_Connections *other)
    {
        const int id = new_tcp_connection_to(tcp_c, tcp_connections_public_key(other), 0);
        add_tcp_relay_connection(tcp_c, id, &relay_ip_port_, relay_public_key_);
        return id;
    }

    void run_for(uint64_t ms)
    {
        sim_.run_until(
            [this]() {
                for (const auto &tox : toxes_) {
                    tox_iterate(tox.get(), nullptr);
                }
                return false;
            },
            ms);
    }

    tox::test::Simulation sim_{1};
    std::vector<std::unique_ptr<tox::test::SimulatedNode>> nodes_;
    std::vector<tox::test::SimulatedNode::ToxPtr> toxes_;
    Tox *relay_ = nullptr;
    IP_Port relay_ip_port_{};
    uint8_t relay_public_key_[TOX_PUBLIC_KEY_SIZE];
};

TEST_F(TcpFriends, OnlyLosesTheFriendWeKill)
{
    TCP_Connections *us = create_client();
    TCP_Connections *alice = create_client();
    TCP_Connections *bob = create_client();
    run_for(2000);
    const int alice_id = add_friend(us, alice);
    const int id_for_alice = add_friend(alice, us);
    run_for(1000);
    ASSERT_EQ(tcp_connection_to_online_tcp_relays(alice, id_for_alice), 1);

    // Alice is number 0 on the relay. We don't know Bob's number yet.
    EXPECT_EQ(kill_tcp_connection_to(us, add_friend(us, bob)), 0);
    const int id_for_bob = add_friend(bob, us);
    run_for(1000);
    EXPECT_EQ(tcp_connection_to_online_tcp_relays(us, alice_id), 1);
    EXPECT_EQ(tcp_connection_to_online_tcp_relays(alice, id_for_alice), 1);
    // The relay must not tell Bob that we're online.
    EXPECT_EQ(tcp_connection_to_online_tcp_relays(bob, id_for_bob), 0);
}

TEST_F(TcpFriends, DelayedRoutingResponseForUnboundFriendSendsDisconnect)
{
    Tox *relay2 = create_tox(true, kRelayPort);
    const IP_Port relay2_ip_port = {nodes_.back()->ip, net_htons(kRelayPort)};
    uint8_t relay2_pk[TOX_PUBLIC_KEY_SIZE];
    tox_self_get_dht_id(relay2, relay2_pk);

    TCP_Connections *us = create_client();
    const IP us_ip = nodes_.back()->ip;
    ASSERT_EQ(add_tcp_relay_global(us, &relay2_ip_port, relay2_pk), 0);

    TCP_Connections *bob = create_client();
    run_for(2000);
    ASSERT_EQ(tcp_connected_relays_count(us), 2u);
    ASSERT_EQ(tcp_connected_relays_count(bob), 1u);

    // Hold packets from relay1 -> us so relay1's ROUTING_RESPONSE arrives late.
    struct HoldState {
        bool hold = true;
        std::vector<tox::test::Packet> held;
        IP relay1_ip;
        IP us_ip;
    };
    auto state = std::make_shared<HoldState>(HoldState{true, {}, relay_ip_port_.ip, us_ip});
    sim_.net().add_filter([state](const tox::test::Packet &p) {
        if (state->hold && p.is_tcp && !p.data.empty() && ip_equal(&p.from.ip, &state->relay1_ip)
            && ip_equal(&p.to.ip, &state->us_ip)) {
            state->held.push_back(p);
            return false;
        }
        return true;
    });

    const int bob_on_r1 = add_friend(us, bob);
    ASSERT_NE(bob_on_r1, -1);
    run_for(300);
    ASSERT_FALSE(state->held.empty());

    // Kill bob on relay1 and recreate a connection to bob bound ONLY to relay2.
    ASSERT_EQ(kill_tcp_connection_to(us, bob_on_r1), 0);
    const int bob_on_r2 = new_tcp_connection_to(us, tcp_connections_public_key(bob), 1);
    ASSERT_NE(bob_on_r2, -1);
    ASSERT_EQ(add_tcp_relay_connection(us, bob_on_r2, &relay2_ip_port, relay2_pk), 0);

    // Deliver the delayed ROUTING_RESPONSE from relay1.
    state->hold = false;
    for (const auto &pkt : state->held) {
        sim_.net().send_packet(pkt);
    }
    state->held.clear();
    run_for(500);

    // Bob routes to us on relay1; us must have disconnected so relay1 reports 0 online.
    const int us_on_bob = add_friend(bob, us);
    ASSERT_NE(us_on_bob, -1);
    run_for(1000);
    EXPECT_EQ(tcp_connection_to_online_tcp_relays(bob, us_on_bob), 0u);
}

using namespace tox::test;

class PhoneNetworkStack : public FakeNetworkStack {
public:
    using FakeNetworkStack::FakeNetworkStack;

    int connect(Socket sock, const IP_Port *_Nonnull addr) override
    {
        ++num_tries;
        if (!has_network) {
            errno = ENETUNREACH;
            return -1;
        }
        return FakeNetworkStack::connect(sock, addr);
    }

    bool has_network = true;
    int num_tries = 0;
};

// A phone and a relay.
class TcpRelayTest : public ::testing::Test {
protected:
    static constexpr std::uint16_t kPort = 443;

    void SetUp() override
    {
        mono_time_set_current_time_callback(
            mono_time_,
            [](void *_Nullable user_data) -> std::uint64_t {
                return static_cast<FakeClock *>(user_data)->current_time_ms();
            },
            &env_.fake_clock());

        std::uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE];
        std::uint8_t secret_key[CRYPTO_SECRET_KEY_SIZE];
        crypto_new_keypair(&phone_->c_random, public_key, secret_key);
        const TCP_Proxy_Info proxy_info = {{}, TCP_PROXY_NONE};
        tcp_c_ = new_tcp_connections(log_, &phone_->c_memory, &phone_->c_random, &phone_ns_,
            mono_time_, ev_, secret_key, &proxy_info, net_profile_);
        ASSERT_NE(tcp_c_, nullptr);

        crypto_new_keypair(&relay_node_->c_random, relay_public_key_, relay_secret_key_);
        start_relay(kPort);
        ASSERT_EQ(add_relay(kPort), 0);
        run(1000);
        ASSERT_EQ(tcp_connected_relays_count(tcp_c_), 1);
    }

    void TearDown() override
    {
        kill_tcp_connections(tcp_c_);
        stop_relay();
        ev_kill(ev_);
        ev_kill(relay_ev_);
        netprof_kill(&phone_->c_memory, net_profile_);
        mono_time_free(&phone_->c_memory, mono_time_);
        logger_kill(log_);
    }

    void start_relay(std::uint16_t port)
    {
        relay_ = new_tcp_server(log_, &relay_node_->c_memory, &relay_node_->c_random,
            &relay_node_->c_network, mono_time_, relay_ev_, false, 1, &port, relay_secret_key_,
            nullptr, nullptr);
        ASSERT_NE(relay_, nullptr);
    }

    void stop_relay()
    {
        kill_tcp_server(relay_);
        relay_ = nullptr;
    }

    void restart_relay()
    {
        stop_relay();
        start_relay(kPort);
    }

    int add_relay(std::uint16_t port)
    {
        const IP_Port ip_port = {relay_node_->node->ip, net_htons(port)};
        return add_tcp_relay_global(tcp_c_, &ip_port, relay_public_key_);
    }

    void run(std::uint64_t ms)
    {
        for (std::uint64_t time = 0; time < ms; time += 50) {
            mono_time_update(mono_time_);
            num_events_ += ev_run(ev_, 0);
            do_tcp_connections(log_, tcp_c_, nullptr);
            if (relay_ != nullptr) {
                ev_run(relay_ev_, 0);
                do_tcp_server(relay_);
            }
            env_.advance_time(50);
        }
    }

    SimulatedEnvironment env_{12345};
    std::unique_ptr<ScopedToxSystem> phone_ = env_.create_node();
    std::unique_ptr<ScopedToxSystem> relay_node_ = env_.create_node();
    Logger *_Nonnull log_ = REQUIRE_NOT_NULL(logger_new(&phone_->c_memory));
    Mono_Time *_Nonnull mono_time_
        = REQUIRE_NOT_NULL(mono_time_new(&phone_->c_memory, nullptr, nullptr));
    Net_Profile *_Nonnull net_profile_ = REQUIRE_NOT_NULL(netprof_new(log_, &phone_->c_memory));
    PhoneNetworkStack phone_network_{env_.simulation().net(), phone_->node->ip};
    Network phone_ns_ = phone_network_.c_network();
    Ev *_Nonnull ev_ = FakeEvent::create(phone_network_, &phone_->c_memory);
    TCP_Connections *_Nullable tcp_c_ = nullptr;
    int num_events_ = 0;

    Ev *_Nonnull relay_ev_
        = FakeEvent::create(relay_node_->node->fake_network(), &relay_node_->c_memory);
    TCP_Server *_Nullable relay_ = nullptr;
    std::uint8_t relay_public_key_[CRYPTO_PUBLIC_KEY_SIZE];
    std::uint8_t relay_secret_key_[CRYPTO_SECRET_KEY_SIZE];
};

TEST_F(TcpRelayTest, ConnectsAgainWhenTheConnectionIsClosed)
{
    restart_relay();
    run(1000);
    EXPECT_EQ(phone_network_.num_tries, 2);
    EXPECT_EQ(tcp_connected_relays_count(tcp_c_), 1);
}

TEST_F(TcpRelayTest, ComesBackAfterAWhileWithoutNetwork)
{
    phone_network_.has_network = false;
    restart_relay();
    run(30000);
    EXPECT_EQ(tcp_connected_relays_count(tcp_c_), 0);

    phone_network_.has_network = true;
    run(2000);
    EXPECT_EQ(tcp_connected_relays_count(tcp_c_), 1);
}

// After a restart of the relay, all clients would come back at the same time.
TEST_F(TcpRelayTest, TriesAgainAtRandomTimes)
{
    stop_relay();
    run(1000);

    std::vector<int> waits = {0};
    for (int i = 0; i < 58; ++i) {
        const int num_tries = phone_network_.num_tries;
        run(1000);
        ++waits.back();
        if (phone_network_.num_tries != num_tries) {
            waits.push_back(0);
        }
    }
    ASSERT_GE(waits.size(), 4);
    EXPECT_FALSE(waits[0] == waits[1] && waits[1] == waits[2]);
}

TEST_F(TcpRelayTest, SleepsWhileThereIsNoNetwork)
{
    phone_network_.has_network = false;
    restart_relay();
    num_events_ = 0;
    run(30000);
    // One for every time we try to connect.
    EXPECT_LT(num_events_, 40);
}

TEST_F(TcpRelayTest, TriesANewAddressAfterItLostTheRelay)
{
    EXPECT_EQ(add_relay(kPort + 1), -1);

    stop_relay();
    start_relay(kPort + 1);
    run(3000);
    EXPECT_EQ(tcp_connected_relays_count(tcp_c_), 0);

    EXPECT_EQ(add_relay(kPort + 1), 0);
    run(1000);
    EXPECT_EQ(tcp_connected_relays_count(tcp_c_), 1);
}

// Re-adding a dual-stack relay (IPv4 + unreachable IPv6) while lost must not
// drop friend associations or forget the working IPv4 address.
TEST_F(TcpRelayTest, ReaddingLostDualStackRelayKeepsFriendAndReconnectsOverIpv4)
{
    std::uint8_t friend_pk[CRYPTO_PUBLIC_KEY_SIZE];
    random_bytes(&phone_->c_random, friend_pk, sizeof(friend_pk));
    const int friend_conn = new_tcp_connection_to(tcp_c_, friend_pk, 0);
    ASSERT_NE(friend_conn, -1);

    const IP_Port ipv4 = {relay_node_->node->ip, net_htons(kPort)};
    ASSERT_EQ(add_tcp_relay_connection(tcp_c_, friend_conn, &ipv4, relay_public_key_), 0);

    // Relay drops while we were connected over IPv4.
    stop_relay();
    run(1000);
    ASSERT_EQ(tcp_connected_relays_count(tcp_c_), 0u);

    // App re-adds the relay from DNS (A + AAAA): IPv4 matches, IPv6 is unreachable.
    IP_Port ipv6{};
    ASSERT_TRUE(addr_parse_ip("2001:db8::1", &ipv6.ip));
    ipv6.port = net_htons(kPort);
    EXPECT_EQ(add_tcp_relay_global(tcp_c_, &ipv4, relay_public_key_), -1);
    EXPECT_EQ(add_tcp_relay_global(tcp_c_, &ipv6, relay_public_key_), 0);

    // IPv6 fails while the relay is still down.
    run(3000);
    EXPECT_EQ(tcp_connected_relays_count(tcp_c_), 0u);

    // Relay comes back on IPv4: it must still be tracked, reconnect over IPv4,
    // and keep its association with friend_conn.
    start_relay(kPort);
    run(25000);
    EXPECT_EQ(tcp_connected_relays_count(tcp_c_), 1u);
    EXPECT_EQ(add_tcp_relay_connection(tcp_c_, friend_conn, &ipv4, relay_public_key_), -1);
}

TEST_F(TcpRelayTest, ForgetsARelayThatAlwaysClosesTheConnection)
{
    for (int i = 0; i < 60; ++i) {
        if (tcp_connected_relays_count(tcp_c_) == 1) {
            restart_relay();
        }
        run(1000);
    }
    EXPECT_LT(phone_network_.num_tries, 10);
}

TEST_F(TcpRelayTest, ReconnectAndDropWithinSameSecondDoesNotKillRelay)
{
    // Work cleanly past TCP_CONNECTION_TIMEOUT, then align to an integer second boundary.
    run((TCP_CONNECTION_TIMEOUT + 1) * 1000);
    const std::uint64_t rem = env_.fake_clock().current_time_ms() % 1000;
    if (rem != 0) {
        run(1000 - rem);
    }
    const std::uint64_t drop_sec = env_.fake_clock().current_time_s();

    // Drop #1: reconnects within the same second.
    restart_relay();
    for (int i = 0; i < 15 && tcp_connected_relays_count(tcp_c_) == 0; ++i) {
        run(50);
    }
    ASSERT_EQ(tcp_connected_relays_count(tcp_c_), 1u);
    ASSERT_EQ(env_.fake_clock().current_time_s(), drop_sec);

    // Drop #2 inside the exact same second must not spin num_quick_losses and kill the relay.
    restart_relay();
    run(3000);
    EXPECT_EQ(tcp_connected_relays_count(tcp_c_), 1u);
}

TEST_F(TcpRelayTest, DropAfterWorkingClearsOnlineStateAndReconnectsPromptly)
{
    // Drop #1 and reconnect cleanly.
    restart_relay();
    run(1000);
    ASSERT_EQ(tcp_connected_relays_count(tcp_c_), 1u);

    // Relay works cleanly past TCP_CONNECTION_TIMEOUT (10s).
    run((TCP_CONNECTION_TIMEOUT + 1) * 1000);
    ASSERT_EQ(tcp_connected_relays_count(tcp_c_), 1u);

    // Drop #2 with relay online: must reconnect within 2s (no stale try_interval backoff).
    const int tries_before = phone_network_.num_tries;
    restart_relay();
    run(2000);
    EXPECT_GT(phone_network_.num_tries, tries_before);
    EXPECT_EQ(tcp_connected_relays_count(tcp_c_), 1u);

    // Work cleanly for another 11s, then stop relay completely: online count must drop to 0 at
    // once.
    run((TCP_CONNECTION_TIMEOUT + 1) * 1000);
    stop_relay();
    run(1000);
    EXPECT_EQ(tcp_connected_relays_count(tcp_c_), 0u);
}

// When alt_ip_ports is already full and the active relay connection is
// disconnected, adding another address must be rejected instead of silently
// discarding the current address.
TEST_F(TcpRelayTest, FullAltAddrListDoesNotDiscardOldAddress)
{
    stop_relay();
    run(1000);
    ASSERT_EQ(tcp_connected_relays_count(tcp_c_), 0u);

    // Advance to the start of a fresh mono_time second so a 50 ms tick stays
    // inside that second and does not fire the 1-second retry timer prematurely.
    const std::uint64_t sec_before = mono_time_get(mono_time_);
    for (int i = 0; i < 25 && mono_time_get(mono_time_) == sec_before; ++i) {
        run(50);
    }
    ASSERT_GT(mono_time_get(mono_time_), sec_before);

    // Fill all TCP_RELAY_MAX_ALT_ADDRS alternate slots while network is down so
    // kPort + 1 becomes active (saving kPort), kPort + 2..4 fill the remaining
    // alternate slots, and the next tick marks kPort + 1 TCP_CLIENT_DISCONNECTED.
    phone_network_.has_network = false;
    for (std::uint16_t i = 1; i <= TCP_RELAY_MAX_ALT_ADDRS; ++i) {
        ASSERT_EQ(add_relay(kPort + i), 0);
    }

    // One tick marks kPort + 1 TCP_CLIENT_DISCONNECTED (kill_at == 0) before the
    // 1-second retry timer rotates addresses.
    run(50);

    // Adding a fifth alternate address must fail rather than discarding kPort + 1.
    EXPECT_EQ(add_relay(kPort + TCP_RELAY_MAX_ALT_ADDRS + 1), -1);

    // Rotate past the TCP_RELAY_MAX_ALT_ADDRS other addresses while network is
    // down so kPort + 1 is next in line, then restore network and relay.
    const int tries_before = phone_network_.num_tries;
    for (int i = 0; i < 400 && phone_network_.num_tries < tries_before + TCP_RELAY_MAX_ALT_ADDRS;
        ++i) {
        run(50);
    }
    ASSERT_EQ(phone_network_.num_tries, tries_before + TCP_RELAY_MAX_ALT_ADDRS);

    phone_network_.has_network = true;
    start_relay(kPort + 1);
    run(2000);
    EXPECT_EQ(tcp_connected_relays_count(tcp_c_), 1u);
}

TEST(TCP_connection, HasNonLanConnectedRelayScansAllRelaysDeterministically)
{
    tox::test::Simulation sim{12345};
    constexpr uint16_t kTestRelayPort = 443;

    std::vector<std::unique_ptr<tox::test::SimulatedNode>> nodes;
    std::vector<tox::test::SimulatedNode::ToxPtr> toxes;
    auto create_tox = [&](bool udp_enabled, uint16_t tcp_port, const IP *custom_ip = nullptr) {
        std::unique_ptr<Tox_Options, decltype(&tox_options_free)> opts(
            tox_options_new(nullptr), tox_options_free);
        tox_options_set_ipv6_enabled(opts.get(), false);
        tox_options_set_udp_enabled(opts.get(), udp_enabled);
        tox_options_set_local_discovery_enabled(opts.get(), false);
        tox_options_set_tcp_port(opts.get(), tcp_port);
        nodes.push_back(custom_ip != nullptr ? sim.create_node(*custom_ip) : sim.create_node());
        toxes.push_back(nodes.back()->create_tox(opts.get()));
        return toxes.back().get();
    };

    // 5 LAN relays + 1 WAN relay (> NUM_ONION_TCP_CONNECTIONS = 3).
    constexpr uint32_t kNumLanRelays = 5;
    for (uint32_t i = 0; i < kNumLanRelays; ++i) {
        const IP lan_ip = tox::test::make_ip(0xC0A80010 + i);
        ASSERT_NE(create_tox(false, kTestRelayPort, &lan_ip), nullptr);
    }
    ASSERT_NE(create_tox(false, kTestRelayPort), nullptr);  // WAN relay at index kNumLanRelays.

    const IP client_ip = tox::test::make_ip(0xC0A80002);
    Tox *client = create_tox(false, 0, &client_ip);
    ASSERT_NE(client, nullptr);
    TCP_Connections *tcp_c = nc_get_tcp_c(client->m->net_crypto);

    // Bind all relays to a peer connection so they don't get culled on the first tick before
    // tcp_keep_relay() marks them as kept.
    uint8_t dummy_peer_pk[CRYPTO_PUBLIC_KEY_SIZE];
    random_bytes(&nodes.back()->c_random, dummy_peer_pk, sizeof(dummy_peer_pk));
    const int peer_conn = new_tcp_connection_to(tcp_c, dummy_peer_pk, 0);
    ASSERT_NE(peer_conn, -1);

    // Connect only the 5 LAN relays first (keeping all 5 alive via tcp_keep_relay).
    std::vector<std::array<uint8_t, TOX_PUBLIC_KEY_SIZE>> relay_pks(kNumLanRelays + 1);
    for (uint32_t i = 0; i <= kNumLanRelays; ++i) {
        tox_self_get_dht_id(toxes[i].get(), relay_pks[i].data());
    }
    for (uint32_t i = 0; i < kNumLanRelays; ++i) {
        const IP_Port ipp = {nodes[i]->ip, net_htons(kTestRelayPort)};
        ASSERT_EQ(add_tcp_relay_global(tcp_c, &ipp, relay_pks[i].data()), 0);
        ASSERT_EQ(add_tcp_relay_connection(tcp_c, peer_conn, &ipp, relay_pks[i].data()), 0);
    }

    auto run_keeping_relays = [&](uint64_t ms, uint32_t keep_count) {
        sim.run_until(
            [&]() {
                for (const auto &t : toxes) {
                    tox_iterate(t.get(), nullptr);
                }
                for (uint32_t i = 0; i < keep_count; ++i) {
                    tcp_keep_relay(tcp_c, relay_pks[i].data());
                }
                return false;
            },
            ms);
    };

    run_keeping_relays(2000, kNumLanRelays);
    ASSERT_EQ(tcp_connected_relays_count(tcp_c), kNumLanRelays);
    EXPECT_FALSE(tcp_has_non_lan_connected_relay(tcp_c));

    // Add the single WAN relay: deterministic scan must always return true.
    const IP_Port wan_ipp = {nodes[kNumLanRelays]->ip, net_htons(kTestRelayPort)};
    ASSERT_EQ(add_tcp_relay_global(tcp_c, &wan_ipp, relay_pks[kNumLanRelays].data()), 0);
    ASSERT_EQ(
        add_tcp_relay_connection(tcp_c, peer_conn, &wan_ipp, relay_pks[kNumLanRelays].data()), 0);
    run_keeping_relays(2000, kNumLanRelays + 1);
    ASSERT_EQ(tcp_connected_relays_count(tcp_c), kNumLanRelays + 1);
    for (int i = 0; i < 20; ++i) {
        EXPECT_TRUE(tcp_has_non_lan_connected_relay(tcp_c));
    }
}

}  // namespace

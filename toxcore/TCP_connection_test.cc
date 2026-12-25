#include "TCP_connection.h"

#include <gtest/gtest.h>

#include <memory>
#include <vector>

#include "../testing/support/public/simulation.hh"
#include "../testing/support/public/tox_network.hh"
#include "Messenger.h"
#include "crypto_core.h"
#include "net_crypto.h"
#include "network.h"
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

}  // namespace

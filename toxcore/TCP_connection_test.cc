#include "TCP_connection.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <memory>
#include <vector>

#include "../testing/support/public/simulated_environment.hh"
#include "../testing/support/public/simulation.hh"
#include "Messenger.h"
#include "TCP_common.h"
#include "attributes.h"
#include "crypto_core.h"
#include "logger.h"
#include "mono_time.h"
#include "net_crypto.h"
#include "net_profile.h"
#include "network.h"
#include "test_util.hh"
#include "tox.h"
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

using namespace tox::test;

// A client with friends on one relay. The real relay doesn't work with simulated sockets yet.
class TcpFriendsTest : public ::testing::Test {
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

        listening_ = net_socket(relay_ns_, IP_TYPE_V4, TOX_SOCK_STREAM, TOX_PROTO_TCP);
        set_socket_nonblock(relay_ns_, listening_);
        bind_to_port(relay_ns_, listening_, IP_TYPE_V4, kPort);
        net_listen(relay_ns_, listening_, 1);

        std::uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE];
        std::uint8_t secret_key[CRYPTO_SECRET_KEY_SIZE];
        crypto_new_keypair(&client_->c_random, public_key, secret_key);
        const TCP_Proxy_Info proxy_info = {{}, TCP_PROXY_NONE};
        tcp_c_ = new_tcp_connections(log_, &client_->c_memory, &client_->c_random,
            &client_->c_network, mono_time_, secret_key, &proxy_info, net_profile_);
        ASSERT_NE(tcp_c_, nullptr);

        crypto_new_keypair(&relay_->c_random, relay_public_key_, relay_secret_key_);
        relay_ip_port_ = {relay_->node->ip, net_htons(kPort)};
        ASSERT_EQ(add_tcp_relay_global(tcp_c_, &relay_ip_port_, relay_public_key_), 0);
        run();
        ASSERT_EQ(tcp_connected_relays_count(tcp_c_), 1);
    }

    void TearDown() override
    {
        kill_tcp_connections(tcp_c_);
        netprof_kill(&client_->c_memory, net_profile_);
        mono_time_free(&client_->c_memory, mono_time_);
        logger_kill(log_);
    }

    int add_friend(std::uint8_t name)
    {
        const std::uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE] = {name};
        const int friend_id = new_tcp_connection_to(tcp_c_, public_key, name);
        add_tcp_relay_connection(tcp_c_, friend_id, &relay_ip_port_, relay_public_key_);
        return friend_id;
    }

    void run()
    {
        for (int i = 0; i < 20; ++i) {
            mono_time_update(mono_time_);
            do_tcp_connections(log_, tcp_c_, nullptr);
            if (!sock_valid(connection_)) {
                connection_ = net_accept(relay_ns_, listening_);
            } else if (!connected_) {
                connected_ = handle_handshake();
            } else {
                handle_packet();
            }
            env_.advance_time(50);
        }
    }

    bool handle_handshake()
    {
        std::uint8_t request[TCP_CLIENT_HANDSHAKE_SIZE];
        if (read_tcp_packet(log_, &relay_->c_memory, relay_ns_, connection_, request,
                sizeof(request), &address_)
            != sizeof(request)) {
            return false;
        }

        const std::uint8_t *nonce = request + CRYPTO_PUBLIC_KEY_SIZE;
        std::uint8_t plain[TCP_HANDSHAKE_PLAIN_SIZE];
        decrypt_data(&relay_->c_memory, request, relay_secret_key_, nonce,
            nonce + CRYPTO_NONCE_SIZE, sizeof(plain) + CRYPTO_MAC_SIZE, plain);
        std::copy_n(plain + CRYPTO_PUBLIC_KEY_SIZE, CRYPTO_NONCE_SIZE, recv_nonce_);

        std::uint8_t secret_key[CRYPTO_SECRET_KEY_SIZE];
        std::uint8_t response_plain[TCP_HANDSHAKE_PLAIN_SIZE];
        crypto_new_keypair(&relay_->c_random, response_plain, secret_key);
        random_nonce(&relay_->c_random, sent_nonce_);
        std::copy_n(sent_nonce_, CRYPTO_NONCE_SIZE, response_plain + CRYPTO_PUBLIC_KEY_SIZE);
        encrypt_precompute(plain, secret_key, shared_key_);

        std::uint8_t response[TCP_SERVER_HANDSHAKE_SIZE];
        random_nonce(&relay_->c_random, response);
        encrypt_data(&relay_->c_memory, request, relay_secret_key_, response, response_plain,
            sizeof(response_plain), response + CRYPTO_NONCE_SIZE);
        net_send(relay_ns_, log_, connection_, response, sizeof(response), &address_, nullptr);
        return true;
    }

    void handle_packet()
    {
        std::uint8_t packet[MAX_PACKET_SIZE];
        const int length
            = read_packet_tcp_secure_connection(log_, &relay_->c_memory, relay_ns_, connection_,
                &next_packet_length_, shared_key_, recv_nonce_, packet, sizeof(packet), &address_);
        if (length <= 0) {
            return;
        }
        if (packet[0] == TCP_PACKET_ROUTING_REQUEST) {
            // Insert the friend number before the public key.
            std::vector<std::uint8_t> response(packet, packet + length);
            response[0] = TCP_PACKET_ROUTING_RESPONSE;
            response.insert(response.begin() + 1, NUM_RESERVED_PORTS + num_friends_);
            ++num_friends_;
            send(response);
        } else if (packet[0] == TCP_PACKET_DISCONNECT_NOTIFICATION) {
            disconnected_.push_back(packet[1] - NUM_RESERVED_PORTS);
        }
    }

    void send(const std::vector<std::uint8_t> &packet)
    {
        std::vector<std::uint8_t> encrypted(
            sizeof(std::uint16_t) + packet.size() + CRYPTO_MAC_SIZE);
        net_pack_u16(encrypted.data(), packet.size() + CRYPTO_MAC_SIZE);
        encrypt_data_symmetric(&relay_->c_memory, shared_key_, sent_nonce_, packet.data(),
            packet.size(), encrypted.data() + sizeof(std::uint16_t));
        increment_nonce(sent_nonce_);
        net_send(
            relay_ns_, log_, connection_, encrypted.data(), encrypted.size(), &address_, nullptr);
    }

    SimulatedEnvironment env_{12345};
    std::unique_ptr<ScopedToxSystem> client_ = env_.create_node();
    std::unique_ptr<ScopedToxSystem> relay_ = env_.create_node();
    Logger *_Nonnull log_ = REQUIRE_NOT_NULL(logger_new(&client_->c_memory));
    Mono_Time *_Nonnull mono_time_
        = REQUIRE_NOT_NULL(mono_time_new(&client_->c_memory, nullptr, nullptr));
    Net_Profile *_Nonnull net_profile_ = REQUIRE_NOT_NULL(netprof_new(log_, &client_->c_memory));
    TCP_Connections *_Nullable tcp_c_ = nullptr;

    const Network *relay_ns_ = &relay_->c_network;
    IP_Port relay_ip_port_{};
    std::uint8_t relay_public_key_[CRYPTO_PUBLIC_KEY_SIZE];
    std::uint8_t relay_secret_key_[CRYPTO_SECRET_KEY_SIZE];
    Socket listening_ = net_invalid_socket();
    Socket connection_ = net_invalid_socket();
    IP_Port address_{};
    bool connected_ = false;
    std::uint8_t shared_key_[CRYPTO_SHARED_KEY_SIZE];
    std::uint8_t recv_nonce_[CRYPTO_NONCE_SIZE];
    std::uint8_t sent_nonce_[CRYPTO_NONCE_SIZE];
    std::uint16_t next_packet_length_ = 0;
    int num_friends_ = 0;
    std::vector<int> disconnected_;
};

TEST_F(TcpFriendsTest, OnlyDisconnectsTheFriendWeKill)
{
    const int alice = add_friend('A');
    run();
    // Alice is number 0. We don't know yet that Bob is number 1.
    const int bob = add_friend('B');
    EXPECT_EQ(kill_tcp_connection_to(tcp_c_, bob), 0);
    run();
    EXPECT_EQ(disconnected_, std::vector<int>{1});

    EXPECT_EQ(kill_tcp_connection_to(tcp_c_, alice), 0);
    run();
    EXPECT_EQ(disconnected_, (std::vector<int>{1, 0}));
}

}  // namespace

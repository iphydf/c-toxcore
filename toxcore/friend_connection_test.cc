#include "friend_connection.h"

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <vector>

#include "../testing/support/public/simulated_environment.hh"
#include "DHT_test_util.hh"
#include "attributes.h"
#include "crypto_core.h"
#include "logger.h"
#include "mono_time.h"
#include "net_crypto.h"
#include "net_profile.h"
#include "network.h"
#include "onion_client.h"
#include "test_util.hh"

namespace {

using namespace tox::test;

// --- Helper Class ---

template <typename DHTWrapper>
class FriendConnTestNode {
public:
    FriendConnTestNode(SimulatedEnvironment &env, std::uint16_t port)
        : dht_wrapper_(env, port)
        , net_profile_(netprof_new(dht_wrapper_.logger(), &dht_wrapper_.node().c_memory),
              [mem = &dht_wrapper_.node().c_memory](Net_Profile *p) { netprof_kill(mem, p); })
        , net_crypto_(nullptr, [](Net_Crypto *c) { kill_net_crypto(c); })
        , onion_client_(nullptr, [](Onion_Client *c) { kill_onion_client(c); })
        , friend_connections_(nullptr, [](Friend_Connections *c) { kill_friend_connections(c); })
    {
        logger_callback_log(
            dht_wrapper_.logger(),
            [](void *_Nullable context, Logger_Level level, const char *_Nonnull file,
                std::uint32_t line, const char *_Nonnull func, const char *_Nonnull message,
                void *_Nullable userdata) {
                fprintf(stderr, "[%d] %s:%u: %s: %s\n", level, file, line, func, message);
            },
            nullptr, nullptr);

        // Setup NetCrypto
        TCP_Proxy_Info proxy_info = {{}, TCP_PROXY_NONE};
        const Net_Crypto_DHT nc_dht = {&DHTWrapper::funcs, dht_wrapper_.get_dht()};
        net_crypto_.reset(new_net_crypto(dht_wrapper_.logger(), &dht_wrapper_.node().c_memory,
            &dht_wrapper_.node().c_random, &dht_wrapper_.node().c_network, dht_wrapper_.mono_time(),
            dht_wrapper_.ev(), dht_wrapper_.networking(), &nc_dht, &proxy_info, net_profile_.get(),
            CRYPTO_HANDSHAKE_MODE_NOISE_ONLY));

        new_keys(net_crypto_.get());

        // Setup Onion Client
        onion_client_.reset(new_onion_client(dht_wrapper_.logger(), &dht_wrapper_.node().c_memory,
            &dht_wrapper_.node().c_random, dht_wrapper_.mono_time(), net_crypto_.get(),
            dht_wrapper_.get_dht(), dht_wrapper_.networking()));

        // Setup Friend Connections
        friend_connections_.reset(
            new_friend_connections(dht_wrapper_.logger(), &dht_wrapper_.node().c_memory,
                dht_wrapper_.mono_time(), &dht_wrapper_.node().c_network, onion_client_.get(),
                dht_wrapper_.get_dht(), net_crypto_.get(), dht_wrapper_.networking(), true));
    }

    Friend_Connections *_Nonnull get_friend_connections()
    {
        return REQUIRE_NOT_NULL(friend_connections_.get());
    }
    Onion_Client *_Nonnull get_onion_client() { return REQUIRE_NOT_NULL(onion_client_.get()); }
    Net_Crypto *_Nonnull get_net_crypto() { return REQUIRE_NOT_NULL(net_crypto_.get()); }
    DHT *_Nonnull get_dht() { return dht_wrapper_.get_dht(); }
    const std::uint8_t *dht_public_key() const { return dht_wrapper_.dht_public_key(); }
    const std::uint8_t *real_public_key() const
    {
        return nc_get_self_public_key(net_crypto_.get());
    }
    const Random *get_random() { return &dht_wrapper_.node().c_random; }

    IP_Port get_ip_port() const { return dht_wrapper_.get_ip_port(); }

    void poll()
    {
        dht_wrapper_.poll();
        do_net_crypto(net_crypto_.get(), nullptr);
        do_onion_client(onion_client_.get());
        do_friend_connections(friend_connections_.get(), nullptr);
    }

    ~FriendConnTestNode();

private:
    DHTWrapper dht_wrapper_;
    std::unique_ptr<Net_Profile, std::function<void(Net_Profile *)>> net_profile_;
    std::unique_ptr<Net_Crypto, void (*)(Net_Crypto *)> net_crypto_;
    std::unique_ptr<Onion_Client, void (*)(Onion_Client *)> onion_client_;
    std::unique_ptr<Friend_Connections, void (*)(Friend_Connections *)> friend_connections_;
};

template <typename DHTWrapper>
FriendConnTestNode<DHTWrapper>::~FriendConnTestNode() = default;

using FriendConnNode = FriendConnTestNode<WrappedDHT>;

class FriendConnectionTest : public ::testing::Test {
protected:
    SimulatedEnvironment env{12345};
};

// Tell our DHT and friend connections where a friend is.
void inject_peer(FriendConnNode &self, const FriendConnNode &peer, int conn_id)
{
    const IP_Port peer_ip = peer.get_ip_port();
    addto_lists(self.get_dht(), &peer_ip, peer.dht_public_key());
    set_dht_temp_pk(self.get_friend_connections(), conn_id, peer.dht_public_key(), nullptr);
}

TEST_F(FriendConnectionTest, CreationAndDestruction)
{
    FriendConnNode alice(env, 33445);
    EXPECT_NE(alice.get_friend_connections(), nullptr);
}

TEST_F(FriendConnectionTest, AddKillConnection)
{
    FriendConnNode alice(env, 33445);
    std::uint8_t friend_pk[CRYPTO_PUBLIC_KEY_SIZE];
    std::uint8_t friend_sk[CRYPTO_SECRET_KEY_SIZE];
    crypto_new_keypair(alice.get_random(), friend_pk, friend_sk);

    // Add Connection
    int conn_id = new_friend_connection(alice.get_friend_connections(), friend_pk);
    EXPECT_NE(conn_id, -1);

    // Verify status (should be connecting or none initially, but ID is valid)
    EXPECT_NE(
        friend_con_connected(alice.get_friend_connections(), conn_id), FRIENDCONN_STATUS_NONE);

    // Kill Connection
    EXPECT_EQ(kill_friend_connection(alice.get_friend_connections(), conn_id), 0);
}

// Alice and Bob are friends, and connected to each other.
class ConnectedFriendsTest : public FriendConnectionTest {
protected:
    void SetUp() override
    {
        const IP_Port alice_ip_port = alice_.get_ip_port();
        const IP_Port bob_ip_port = bob_.get_ip_port();
        addto_lists(alice_.get_dht(), &bob_ip_port, bob_.dht_public_key());
        addto_lists(bob_.get_dht(), &alice_ip_port, alice_.dht_public_key());
        set_dht_temp_pk(
            alice_.get_friend_connections(), alice_conn_id_, bob_.dht_public_key(), nullptr);
        set_dht_temp_pk(
            bob_.get_friend_connections(), bob_conn_id_, alice_.dht_public_key(), nullptr);
        run_until(
            [this]() { return connected(alice_, alice_conn_id_) && connected(bob_, bob_conn_id_); },
            5000);
        ASSERT_TRUE(connected(alice_, alice_conn_id_));
        ASSERT_TRUE(connected(bob_, bob_conn_id_));
    }

    static bool connected(FriendConnNode &node, int conn_id)
    {
        return friend_con_connected(node.get_friend_connections(), conn_id)
            == FRIENDCONN_STATUS_CONNECTED;
    }

    void run_until(const std::function<bool()> &condition, std::uint64_t timeout_ms)
    {
        for (std::uint64_t time = 0; time < timeout_ms && !condition(); time += 50) {
            alice_.poll();
            if (!bob_is_gone_) {
                bob_.poll();
            }
            env.advance_time(50);
        }
    }

    static constexpr std::uint64_t kLongTimeMs = 2 * FRIEND_CONNECTION_TIMEOUT * 1000;

    FriendConnNode alice_{env, 33445};
    FriendConnNode bob_{env, 33446};
    int alice_conn_id_
        = new_friend_connection(alice_.get_friend_connections(), bob_.real_public_key());
    int bob_conn_id_
        = new_friend_connection(bob_.get_friend_connections(), alice_.real_public_key());
    bool bob_is_gone_ = false;
};

// Pings wait behind lost packets. That takes a while if a phone sends a file with a weak signal.
TEST_F(ConnectedFriendsTest, StayConnectedWhileOtherPacketsArrive)
{
    env.simulation().net().add_filter(
        [](const Packet &p) { return p.data.size() < MAX_CRYPTO_DATA_SIZE; });
    const std::vector<std::uint8_t> data(
        MAX_CRYPTO_DATA_SIZE, PACKET_ID_RANGE_LOSSLESS_CUSTOM_START);
    ASSERT_NE(
        write_cryptpacket(alice_.get_net_crypto(),
            friend_connection_crypt_connection_id(alice_.get_friend_connections(), alice_conn_id_),
            data.data(), data.size(), false),
        -1);
    run_until([this]() { return !connected(bob_, bob_conn_id_); }, kLongTimeMs);
    EXPECT_TRUE(connected(bob_, bob_conn_id_));
}

// An MTU black hole drops large packets forever while small pings still arrive.
// Delivery is permanently stalled, so the connection must eventually disconnect.
TEST_F(ConnectedFriendsTest, DisconnectWhenStalledBehindDroppedPackets)
{
    env.simulation().net().add_filter(
        [](const Packet &p) { return p.data.size() < MAX_CRYPTO_DATA_SIZE; });
    const std::vector<std::uint8_t> data(
        MAX_CRYPTO_DATA_SIZE, PACKET_ID_RANGE_LOSSLESS_CUSTOM_START);
    ASSERT_NE(
        write_cryptpacket(alice_.get_net_crypto(),
            friend_connection_crypt_connection_id(alice_.get_friend_connections(), alice_conn_id_),
            data.data(), data.size(), false),
        -1);
    run_until([this]() { return !connected(bob_, bob_conn_id_); }, 240 * 1000);
    EXPECT_FALSE(connected(bob_, bob_conn_id_));
}

// A bad TCP relay could do this.
TEST_F(ConnectedFriendsTest, NoticeWhenSomebodyRepeatsOldPackets)
{
    // Shared state outlives TestBody() because env.simulation().net() keeps
    // invoking observers while ~ConnectedFriendsTest() tears down alice_/bob_.
    auto old_packets = std::make_shared<std::vector<Packet>>();
    auto capturing = std::make_shared<bool>(true);
    const IP_Port bob_ip_port = bob_.get_ip_port();
    env.simulation().net().add_observer(
        [old_packets, capturing, bob_ip_port](const Packet &p) {
            if (*capturing && ipport_equal(&p.from, &bob_ip_port)
                && p.data[0] == NET_PACKET_CRYPTO_DATA) {
                old_packets->push_back(p);
            }
        });
    run_until([]() { return false; }, 10000);
    *capturing = false;
    bob_is_gone_ = true;
    ASSERT_FALSE(old_packets->empty());

    for (std::uint64_t time = 0; time < kLongTimeMs; time += 1000) {
        for (const Packet &p : *old_packets) {
            env.simulation().net().send_packet(p);
        }
        run_until([]() { return false; }, 1000);
    }
    EXPECT_FALSE(connected(alice_, alice_conn_id_));
}

TEST_F(FriendConnectionTest, ConnectTwoNodes)
{
    FriendConnNode alice(env, 33445);
    FriendConnNode bob(env, 33446);

    // Alice adds Bob as friend
    int alice_conn_id
        = new_friend_connection(alice.get_friend_connections(), bob.real_public_key());
    ASSERT_NE(alice_conn_id, -1);

    // Bob adds Alice as friend
    int bob_conn_id = new_friend_connection(bob.get_friend_connections(), alice.real_public_key());
    ASSERT_NE(bob_conn_id, -1);

    // Helper to inject peer info into DHT and trigger connection
    auto inject_peer = [](FriendConnNode &self, const FriendConnNode &peer, int conn_id) {
        // 1. Tell DHT where the peer is (IP/Port + DHT Public Key)
        IP_Port peer_ip = peer.get_ip_port();
        addto_lists(self.get_dht(), &peer_ip, peer.dht_public_key());

        // 2. Tell friend_connection the peer's DHT Public Key (normally found via Onion)
        set_dht_temp_pk(self.get_friend_connections(), conn_id, peer.dht_public_key(), nullptr);
    };

    inject_peer(alice, bob, alice_conn_id);
    inject_peer(bob, alice, bob_conn_id);

    auto start = env.clock().current_time_ms();
    bool connected = false;

    while ((env.clock().current_time_ms() - start) < 5000) {  // 5 seconds timeout
        alice.poll();
        bob.poll();
        env.advance_time(10);

        if (friend_con_connected(alice.get_friend_connections(), alice_conn_id)
                == FRIENDCONN_STATUS_CONNECTED
            && friend_con_connected(bob.get_friend_connections(), bob_conn_id)
                == FRIENDCONN_STATUS_CONNECTED) {
            connected = true;
            break;
        }
    }

    EXPECT_TRUE(connected) << "Alice and Bob failed to connect";
}

// Alice knows Bob's DHT key, but not his address, so he has to connect to her.
TEST_F(FriendConnectionTest, KnowsTheAddressOfAFriendWhoConnectsToUs)
{
    // He does that before they find each other in the DHT.
    env.simulation().net().add_filter(
        [](const Packet &p) { return p.data.empty() || p.data[0] > NET_PACKET_NODES_RESPONSE; });
    FriendConnNode alice(env, 33445);
    FriendConnNode bob(env, 33446);

    const int alice_conn_id
        = new_friend_connection(alice.get_friend_connections(), bob.real_public_key());
    const int bob_conn_id
        = new_friend_connection(bob.get_friend_connections(), alice.real_public_key());
    ASSERT_NE(alice_conn_id, -1);
    ASSERT_NE(bob_conn_id, -1);

    set_dht_temp_pk(alice.get_friend_connections(), alice_conn_id, bob.dht_public_key(), nullptr);
    set_dht_temp_pk(bob.get_friend_connections(), bob_conn_id, alice.dht_public_key(), nullptr);
    const IP_Port alice_ip_port = alice.get_ip_port();
    addto_lists(bob.get_dht(), &alice_ip_port, alice.dht_public_key());

    const Friend_Connections *fr_c = alice.get_friend_connections();
    const auto connected = [&]() {
        return friend_con_connected(fr_c, alice_conn_id) == FRIENDCONN_STATUS_CONNECTED;
    };
    for (int i = 0; i < 500 && !connected(); ++i) {
        alice.poll();
        bob.poll();
        env.advance_time(10);
    }

    ASSERT_TRUE(connected());
    const IP_Port bob_ip_port = bob.get_ip_port();
    EXPECT_TRUE(
        ipport_equal(friend_conn_get_dht_ip_port(get_conn(fr_c, alice_conn_id)), &bob_ip_port));
}

TEST_F(FriendConnectionTest, ReconnectsRightAfterSleeping)
{
    FriendConnNode alice(env, 33445);
    FriendConnNode bob(env, 33446);
    const int alice_conn_id
        = new_friend_connection(alice.get_friend_connections(), bob.real_public_key());
    const int bob_conn_id
        = new_friend_connection(bob.get_friend_connections(), alice.real_public_key());
    inject_peer(alice, bob, alice_conn_id);
    inject_peer(bob, alice, bob_conn_id);

    const auto run = [&](std::uint64_t ms, bool alice_sleeps) {
        for (std::uint64_t time = 0; time < ms; time += 50) {
            if (!alice_sleeps) {
                alice.poll();
            }
            bob.poll();
            env.advance_time(50);
        }
        return friend_con_connected(bob.get_friend_connections(), bob_conn_id);
    };

    ASSERT_EQ(run(5000, false), FRIENDCONN_STATUS_CONNECTED);
    ASSERT_EQ(run(60000, true), FRIENDCONN_STATUS_CONNECTING);
    EXPECT_EQ(run(5000, false), FRIENDCONN_STATUS_CONNECTED);
}

TEST_F(FriendConnectionTest, StatusCallbackCanKillTheConnection)
{
    FriendConnNode alice(env, 33445);
    FriendConnNode bob(env, 33446);

    const int alice_conn_id
        = new_friend_connection(alice.get_friend_connections(), bob.real_public_key());
    ASSERT_NE(alice_conn_id, -1);
    const int bob_conn_id
        = new_friend_connection(bob.get_friend_connections(), alice.real_public_key());
    ASSERT_NE(bob_conn_id, -1);

    IP_Port alice_ip = alice.get_ip_port();
    IP_Port bob_ip = bob.get_ip_port();
    addto_lists(alice.get_dht(), &bob_ip, bob.dht_public_key());
    addto_lists(bob.get_dht(), &alice_ip, alice.dht_public_key());
    set_dht_temp_pk(alice.get_friend_connections(), alice_conn_id, bob.dht_public_key(), nullptr);
    set_dht_temp_pk(bob.get_friend_connections(), bob_conn_id, alice.dht_public_key(), nullptr);

    auto poll_until = [&](auto done) {
        for (int i = 0; i < 500 && !done(); ++i) {
            alice.poll();
            bob.poll();
            env.advance_time(10);
        }
        return done();
    };
    ASSERT_TRUE(poll_until([&] {
        return friend_con_connected(alice.get_friend_connections(), alice_conn_id)
            == FRIENDCONN_STATUS_CONNECTED
            && friend_con_connected(bob.get_friend_connections(), bob_conn_id)
            == FRIENDCONN_STATUS_CONNECTED;
    }));

    struct Calls {
        Friend_Connections *fr_c;
        int first = 0;
        int second = 0;
    } calls{alice.get_friend_connections()};

    auto on_status = [&](unsigned int index, fc_status_cb *callback) {
        return friend_connection_callbacks(
            calls.fr_c, alice_conn_id, index, callback,
            [](void *object, int id, const std::uint8_t *data, std::uint16_t length,
                void *userdata) { return 0; },
            [](void *object, int id, const std::uint8_t *data, std::uint16_t length,
                void *userdata) { return 0; },
            &calls, alice_conn_id);
    };
    ASSERT_EQ(on_status(0,
                  [](void *object, int id, bool status, void *userdata) {
                      Calls *c = static_cast<Calls *>(object);
                      ++c->first;
                      return kill_friend_connection(c->fr_c, id);
                  }),
        0);
    // There's nothing left to tell this one.
    ASSERT_EQ(on_status(1,
                  [](void *object, int id, bool status, void *userdata) {
                      ++static_cast<Calls *>(object)->second;
                      return 0;
                  }),
        0);

    ASSERT_EQ(kill_friend_connection(bob.get_friend_connections(), bob_conn_id), 0);
    ASSERT_TRUE(poll_until([&] { return calls.first != 0; }));

    EXPECT_EQ(calls.first, 1);
    EXPECT_EQ(calls.second, 0);
    EXPECT_EQ(friend_con_connected(calls.fr_c, alice_conn_id), FRIENDCONN_STATUS_NONE);
}

TEST(FriendTcpRelays, NewestFirstJustPastSixteenBitCount)
{
    Friend_TCP_Relays relays{};
    IP_Port ip_port{};
    ip_port.ip.type = IP_TYPE_V4;

    // A 16-bit count of the added relays wraps around here.
    const std::uint32_t count = (1 << 16) + 2;
    for (std::uint32_t id = 0; id < count; ++id) {
        std::uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE] = {};
        std::memcpy(public_key, &id, sizeof(id));
        friend_tcp_relays_add(&relays, &ip_port, public_key);
    }

    for (std::uint32_t age = 0; age < FRIEND_MAX_STORED_TCP_RELAYS; ++age) {
        const Node_format *relay = friend_tcp_relays_get(&relays, age);
        ASSERT_NE(relay, nullptr) << "age " << age;
        std::uint32_t id;
        std::memcpy(&id, relay->public_key, sizeof(id));
        EXPECT_EQ(id, count - 1 - age) << "age " << age;
    }
}

}  // namespace

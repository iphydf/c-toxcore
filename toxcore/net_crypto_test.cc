#include "net_crypto.h"

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <random>
#include <vector>

#include "../testing/support/public/simulated_environment.hh"
#include "../testing/support/public/simulation.hh"
#include "../testing/support/public/tox_network.hh"
#include "DHT_test_util.hh"
#include "attributes.h"
#include "crypto_core.h"
#include "logger.h"
#include "mono_time.h"
#include "net_profile.h"
#include "network.h"
#include "test_util.hh"

namespace {

using namespace tox::test;

using Messages = std::vector<std::vector<std::uint8_t>>;

// --- Helper Class ---

template <typename DHTWrapper>
class TestNode {
public:
    TestNode(SimulatedEnvironment &env, std::uint16_t port,
        Crypto_Handshake_Mode mode = CRYPTO_HANDSHAKE_MODE_NOISE_BOTH, bool enable_trace = false)
        : dht_wrapper_(env, port)
        , trace_enabled_(enable_trace)
        , net_profile_(netprof_new(dht_wrapper_.logger(), &dht_wrapper_.node().c_memory),
              [mem = &dht_wrapper_.node().c_memory](Net_Profile *p) { netprof_kill(mem, p); })
        , net_crypto_(nullptr, [](Net_Crypto *c) { kill_net_crypto(c); })
    {
        // Setup Logger to stderr
        logger_callback_log(
            dht_wrapper_.logger(),
            [](void *_Nullable context, Logger_Level level, const char *_Nonnull file,
                std::uint32_t line, const char *_Nonnull func, const char *_Nonnull message,
                void *_Nullable) {
                auto *self = static_cast<TestNode *>(REQUIRE_NOT_NULL(context));
                if (self->trace_enabled_ || level >= LOGGER_LEVEL_DEBUG) {
                    fprintf(stderr, "[%d] %s:%u %s: %s\n", level, file, line, func, message);
                }
            },
            this, nullptr);

        // 3. Setup NetCrypto
        TCP_Proxy_Info proxy_info = {{}, TCP_PROXY_NONE};
        const Net_Crypto_DHT nc_dht = {&DHTWrapper::funcs, dht_wrapper_.get_dht()};
        net_crypto_.reset(new_net_crypto(dht_wrapper_.logger(), &dht_wrapper_.node().c_memory,
            &dht_wrapper_.node().c_random, &dht_wrapper_.node().c_network, dht_wrapper_.mono_time(),
            dht_wrapper_.ev(), dht_wrapper_.networking(), &nc_dht, &proxy_info, net_profile_.get(),
            mode));

        // 4. Register Callbacks
        new_connection_handler(net_crypto_.get(), &TestNode::static_new_connection_cb, this);
    }

    Net_Crypto *_Nonnull get_net_crypto() { return REQUIRE_NOT_NULL(net_crypto_.get()); }
    const std::uint8_t *_Nonnull dht_public_key() const { return dht_wrapper_.dht_public_key(); }
    const std::uint8_t *_Nonnull dht_secret_key() const { return dht_wrapper_.dht_secret_key(); }
    const std::uint8_t *_Nonnull real_public_key() const
    {
        return nc_get_self_public_key(net_crypto_.get());
    }
    const std::uint8_t *_Nonnull real_secret_key() const
    {
        return nc_get_self_secret_key(net_crypto_.get());
    }
    int dht_computation_count() const { return dht_wrapper_.dht_computation_count(); }
    const Memory *_Nonnull get_memory() const { return &dht_wrapper_.node().c_memory; }
    const Random *_Nonnull get_random() const { return &dht_wrapper_.node().c_random; }

    IP_Port get_ip_port() const { return dht_wrapper_.get_ip_port(); }

    void poll()
    {
        dht_wrapper_.poll();
        do_net_crypto(net_crypto_.get(), nullptr);
    }

    // -- High Level Operations --

    // Initiates a connection to 'other'. Returns the connection ID.
    template <typename OtherDHTWrapper>
    int connect_to(TestNode<OtherDHTWrapper> &other)
    {
        int id = new_crypto_connection(
            net_crypto_.get(), other.real_public_key(), other.dht_public_key());
        if (id == -1)
            return -1;

        // "Cheating" by telling net_crypto the direct IP immediately
        IP_Port addr = other.get_ip_port();
        set_direct_ip_port(net_crypto_.get(), id, &addr, true);

        // Setup monitoring for this connection
        setup_connection_callbacks(id);
        return id;
    }

    // Sends data to the connected peer (assuming only 1 for simplicity or last connected)
    bool send_data(int conn_id, const std::vector<std::uint8_t> &data)
    {
        if (data.empty())
            return false;

        return write_cryptpacket(net_crypto_.get(), conn_id, data.data(), data.size(), false) != -1;
    }

    void send_direct_packet(const IP_Port &dest, const std::vector<std::uint8_t> &data)
    {
        if (data.empty())
            return;
        sendpacket(dht_wrapper_.networking(), &dest, data.data(), data.size());
    }

    // -- Observability --

    bool is_connected(int conn_id) const
    {
        if (conn_id < 0 || conn_id >= static_cast<int>(connections_.size()))
            return false;
        return connections_[conn_id].connected;
    }

    const Messages &received(int conn_id) const { return connections_.at(conn_id).received_data; }
    const Messages &received_lossy(int conn_id) const
    {
        return connections_.at(conn_id).received_lossy_data;
    }

    // Helper to get the ID assigned to a peer by Public Key (for the acceptor side)
    int get_connection_id_by_pk(const std::uint8_t * /*pk*/) { return last_accepted_id_; }

    bool is_noise_enabled(int conn_id) const
    {
        return nc_testonly_get_noise_enabled(net_crypto_.get(), conn_id);
    }

    ~TestNode();

private:
    DHTWrapper dht_wrapper_;

    struct ConnectionState {
        bool connected = false;
        Messages received_data;
        Messages received_lossy_data;
    };

    // We map connection IDs to state. connection IDs are small ints.
    std::vector<ConnectionState> connections_{128};
    int last_accepted_id_ = -1;

    void setup_connection_callbacks(int id)
    {
        if (id >= static_cast<int>(connections_.size()))
            connections_.resize(id + 1);

        // Reset the state: the ID may have belonged to a killed connection.
        connections_[id] = ConnectionState{};

        connection_status_handler(
            net_crypto_.get(), id, &TestNode::static_connection_status_cb, this, id);
        connection_data_handler(
            net_crypto_.get(), id, &TestNode::static_connection_data_cb, this, id);
        connection_lossy_data_handler(
            net_crypto_.get(), id, &TestNode::static_connection_lossy_data_cb, this, id);
    }

    // -- Static Callbacks --

    static int static_new_connection_cb(void *_Nonnull object, const New_Connection *_Nonnull n_c)
    {
        auto *self = static_cast<TestNode *>(object);
        int id = accept_crypto_connection(self->net_crypto_.get(), n_c);
        if (id != -1) {
            self->last_accepted_id_ = id;
            self->setup_connection_callbacks(id);
        }
        return id;  // Return ID on success
    }

    static int static_connection_status_cb(
        void *_Nonnull object, int id, bool status, void *_Nullable /*userdata*/)
    {
        auto *self = static_cast<TestNode *>(object);
        if (id < static_cast<int>(self->connections_.size())) {
            self->connections_[id].connected = status;
        }
        return 0;
    }

    static int static_connection_data_cb(void *_Nonnull object, int id,
        const std::uint8_t *_Nonnull data, std::uint16_t length, void *_Nullable /*userdata*/)
    {
        auto *self = static_cast<TestNode *>(object);
        if (id < static_cast<int>(self->connections_.size())) {
            self->connections_[id].received_data.emplace_back(data, data + length);
        }
        return 0;
    }

    static int static_connection_lossy_data_cb(void *_Nonnull object, int id,
        const std::uint8_t *_Nonnull data, std::uint16_t length, void *_Nullable /*userdata*/)
    {
        auto *self = static_cast<TestNode *>(object);
        if (id < static_cast<int>(self->connections_.size())) {
            self->connections_[id].received_lossy_data.emplace_back(data, data + length);
        }
        return 0;
    }

    // This must outlive net_crypto_. The logger reads it while net_crypto_ is being destroyed.
    bool trace_enabled_ = false;
    // Use std::function for the deleter to allow capturing memory pointer
    std::unique_ptr<Net_Profile, std::function<void(Net_Profile *)>> net_profile_;
    std::unique_ptr<Net_Crypto, void (*)(Net_Crypto *)> net_crypto_;
};

template <typename DHTWrapper>
TestNode<DHTWrapper>::~TestNode() = default;

using NetCryptoNode = TestNode<WrappedMockDHT>;
using RealDHTNode = TestNode<WrappedDHT>;

class NetCryptoTest : public ::testing::Test {
protected:
    SimulatedEnvironment env{12345};

    void CheckRetransmission(const Messages &messages);

    template <typename Node>
    void RunEndToEndDataExchange(Node &alice, Node &bob)
    {
        // 1. Alice initiates connection to Bob
        int alice_conn_id = alice.connect_to(bob);
        ASSERT_NE(alice_conn_id, -1);

        // 2. Run simulation until connected
        auto start = env.clock().current_time_ms();
        int bob_conn_id = -1;
        bool connected = false;

        while ((env.clock().current_time_ms() - start) < 5000) {
            alice.poll();
            bob.poll();
            env.advance_time(10);  // 10ms steps

            bob_conn_id = bob.get_connection_id_by_pk(alice.real_public_key());
            if (alice.is_connected(alice_conn_id) && bob_conn_id != -1
                && bob.is_connected(bob_conn_id)) {
                connected = true;
                break;
            }
        }

        ASSERT_TRUE(connected) << "Failed to establish connection within timeout";

        // 3. Exchange Data
        // Packet ID must be in custom range (160+)
        std::vector<std::uint8_t> message = {160, 'H', 'e', 'l', 'l', 'o'};

        EXPECT_TRUE(alice.send_data(alice_conn_id, message));

        start = env.clock().current_time_ms();
        bool data_received = false;
        while ((env.clock().current_time_ms() - start) < 1000) {
            alice.poll();
            bob.poll();
            env.advance_time(10);

            if (!bob.received(bob_conn_id).empty()) {
                data_received = true;
                break;
            }
        }

        ASSERT_TRUE(data_received);
        EXPECT_THAT(bob.received(bob_conn_id), ::testing::ElementsAre(message));
    }
};

TEST_F(NetCryptoTest, EndToEndDataExchange)
{
    NetCryptoNode alice(env, 33445);
    NetCryptoNode bob(env, 33446);

    RunEndToEndDataExchange(alice, bob);
}

TEST_F(NetCryptoTest, ConnectionTimeout)
{
    NetCryptoNode alice(env, 33445);
    NetCryptoNode bob(env, 33446);

    // Alice tries to connect to Bob
    int alice_conn_id = alice.connect_to(bob);
    ASSERT_NE(alice_conn_id, -1);

    // Filter: Drop ALL packets from Bob to Alice
    env.simulation().net().add_filter([&](tox::test::Packet &p) {
        // Drop if destination is Alice (33445)
        if (net_ntohs(p.to.port) == 33445) {
            return false;
        }
        return true;
    });

    // Run simulation for longer than timeout (approx 8-10s)
    auto start = env.clock().current_time_ms();
    bool timeout_detected = false;

    // expect Alice to kill the connection after MAX_NUM_SENDPACKET_TRIES * INTERVAL (8*1s=8s).
    //
    // Run for 15 seconds to be safe
    while ((env.clock().current_time_ms() - start) < 15000) {
        alice.poll();
        bob.poll();
        env.advance_time(100);

        bool direct;
        if (!crypto_connection_status(alice.get_net_crypto(), alice_conn_id, &direct, nullptr)) {
            timeout_detected = true;
            break;
        }
    }

    EXPECT_TRUE(timeout_detected) << "Alice should have killed the timed-out connection";
}

void NetCryptoTest::CheckRetransmission(const Messages &messages)
{
    bool dropped = false;
    NetCryptoNode alice(env, 33445);
    NetCryptoNode bob(env, 33446);

    int alice_conn_id = alice.connect_to(bob);
    ASSERT_NE(alice_conn_id, -1);

    // Establish connection
    auto start = env.clock().current_time_ms();
    int bob_conn_id = -1;
    bool connected = false;

    while ((env.clock().current_time_ms() - start) < 5000) {
        alice.poll();
        bob.poll();
        env.advance_time(10);

        bob_conn_id = bob.get_connection_id_by_pk(alice.real_public_key());
        if (alice.is_connected(alice_conn_id) && bob_conn_id != -1
            && bob.is_connected(bob_conn_id)) {
            connected = true;
            break;
        }
    }
    ASSERT_TRUE(connected);

    // Drop the first data packet from Alice.
    env.simulation().net().add_filter([&](tox::test::Packet &p) {
        if (!dropped && net_ntohs(p.to.port) == 33446 && p.data.size() > 0
            && p.data[0] == NET_PACKET_CRYPTO_DATA) {
            dropped = true;
            return false;  // Drop it
        }
        return true;
    });

    for (const auto &message : messages) {
        ASSERT_TRUE(alice.send_data(alice_conn_id, message));
    }

    // Keep polling after delivery so a duplicate would also count.
    start = env.clock().current_time_ms();
    while (env.clock().current_time_ms() - start < 5000) {
        alice.poll();
        bob.poll();
        env.advance_time(50);
    }

    ASSERT_TRUE(dropped);
    EXPECT_EQ(bob.received(bob_conn_id), messages);
}

TEST_F(NetCryptoTest, DataLossAndRetransmission)
{
    CheckRetransmission({{161, 'R', 'e', 't', 'r', 'y'}});
}

TEST_F(NetCryptoTest, DeliversInOrderAfterLosingTheFirstPacket)
{
    CheckRetransmission({{161, 'a'}, {161, 'b'}, {161, 'c'}});
}

// Alice sends as much as she can to Bob. Her router keeps packets until the line is free, but not
// many of them.
class NetCryptoSpeedTest : public NetCryptoTest {
protected:
    static constexpr std::uint64_t kStepMs = 5;

    void SetUp() override
    {
        alice_conn_id_ = alice_.connect_to(bob_);
        ASSERT_NE(alice_conn_id_, -1);
        for (int i = 0; i < 100; ++i) {
            step();
        }
        ASSERT_TRUE(alice_.is_connected(alice_conn_id_));

        env.simulation().net().set_latency(50);
        env.simulation().net().add_filter([this](Packet &p) {
            if (net_ntohs(p.to.port) != 33446) {
                return true;
            }
            ++packets_sent_;
            const double now = env.clock().current_time_ms();
            const double start = std::max(now, line_free_at_);
            if (start - now > max_wait_ms_) {
                ++packets_dropped_;
                return false;
            }
            total_wait_ms_ += start - now;
            line_free_at_ = start + p.data.size() / line_bytes_per_ms_;
            p.delivery_time += static_cast<std::uint64_t>(line_free_at_ - now);
            return true;
        });
    }

    void step()
    {
        alice_.poll();
        bob_.poll();
        env.advance_time(kStepMs);
    }

    // Return how much of the line we use for new data.
    double send(double line_bytes_per_ms, std::uint64_t duration_ms, bool in_call = false)
    {
        // File transfers keep these free for packets that have to be sent again.
        constexpr std::uint32_t kReservedSlots = CRYPTO_MIN_QUEUE_LENGTH / 4;

        line_bytes_per_ms_ = line_bytes_per_ms;
        packets_sent_ = 0;
        packets_dropped_ = 0;
        total_wait_ms_ = 0;
        const std::uint32_t received_before = num_received();
        Net_Crypto *net_crypto = alice_.get_net_crypto();
        std::vector<std::uint8_t> packet(MAX_CRYPTO_DATA_SIZE);
        packet[0] = PACKET_ID_RANGE_LOSSLESS_CUSTOM_START;
        std::vector<std::uint8_t> sound(100);
        sound[0] = PACKET_ID_RANGE_LOSSY_AV_START;
        for (std::uint64_t time = 0; time < duration_ms; time += kStepMs) {
            while (crypto_num_free_sendqueue_slots(net_crypto, alice_conn_id_) > kReservedSlots) {
                net_pack_u32(&packet[1], ++num_sent_);
                write_cryptpacket(net_crypto, alice_conn_id_, packet.data(), packet.size(), true);
            }
            if (in_call && time % 20 == 0) {
                send_lossy_cryptpacket(net_crypto, alice_conn_id_, sound.data(), sound.size());
            }
            step();
        }
        return (num_received() - received_before) * packet.size()
            / (line_bytes_per_ms * duration_ms);
    }

    // Packets contain a number. They arrive in order.
    std::uint32_t num_received()
    {
        const int conn_id = bob_.get_connection_id_by_pk(alice_.real_public_key());
        const auto &messages = bob_.received(conn_id);
        std::uint32_t number = 0;
        if (!messages.empty()) {
            net_unpack_u32(&messages.back()[1], &number);
        }
        return number;
    }

    int alice_conn_id_ = -1;
    std::uint32_t num_sent_ = 0;
    double line_bytes_per_ms_ = 0;
    double max_wait_ms_ = 200;
    double line_free_at_ = 0;
    int packets_sent_ = 0;
    int packets_dropped_ = 0;
    double total_wait_ms_ = 0;
    NetCryptoNode alice_{env, 33445};
    NetCryptoNode bob_{env, 33446};
};

TEST_F(NetCryptoSpeedTest, UsesMostOfASlowLine) { EXPECT_GT(send(125, 20000), 0.5); }

TEST_F(NetCryptoSpeedTest, LeavesRoomForCalls)
{
    max_wait_ms_ = 1000;
    send(250, 5000, true);
    EXPECT_GT(send(250, 20000, true), 0.5);
    EXPECT_LT(total_wait_ms_ / packets_sent_, 200);
}

// Bob leaves home and uses a satellite phone.
TEST_F(NetCryptoSpeedTest, UsesTheLineAfterAChangeToALongerOne)
{
    env.simulation().net().set_latency(10);
    send(1250, 5000);

    const IP_Port old_address = bob_.get_ip_port();
    IP_Port new_address = old_address;
    new_address.ip.value.v4.uint32 = net_htonl(0x0a010101);
    env.simulation().net().add_filter([=](Packet &p) {
        if (ip_equal(&p.from.ip, &old_address.ip)) {
            p.from.ip = new_address.ip;
        }
        if (ip_equal(&p.to.ip, &new_address.ip)) {
            p.to.ip = old_address.ip;
        }
        return true;
    });
    set_direct_ip_port(alice_.get_net_crypto(), alice_conn_id_, &new_address, true);
    env.simulation().net().set_latency(300);
    send(1250, 10000);
    EXPECT_GT(send(1250, 20000), 0.5);
}

TEST_F(NetCryptoSpeedTest, DoesNotFloodALineThatGetsSlower)
{
    env.simulation().net().set_latency(10);
    max_wait_ms_ = 50;
    send(1250, 10000);
    // It takes some time to find out.
    send(125, 5000);
    EXPECT_GT(send(125, 20000), 0.5);
    EXPECT_LT(packets_dropped_, packets_sent_ / 4);
}

// Moderate random packet loss during a call on a 100 ms RTT path must not
// look like router bufferbloat and collapse file transfer throughput.
TEST_F(NetCryptoSpeedTest, KeepsSpeedDuringCallsWithRandomPacketLoss)
{
    env.simulation().net().set_latency(50);  // 100 ms RTT
    max_wait_ms_ = 1000;
    auto rng = std::make_shared<std::minstd_rand>(42);
    env.simulation().net().add_filter([rng](const Packet &p) {
        if (net_ntohs(p.to.port) != 33446) {
            return true;
        }
        return ((*rng)() % 100) >= 5;  // 5% random loss
    });
    send(250, 5000, true);
    EXPECT_GT(send(250, 20000, true), 0.5);
}

// If route latency increases without an address or transport change, minimum
// RTT must eventually expire so throughput recovers instead of staying stuck.
TEST_F(NetCryptoSpeedTest, RecoversSpeedAfterLatencyIncreasesWithoutAddressChange)
{
    env.simulation().net().set_latency(10);
    send(1250, 5000);

    env.simulation().net().set_latency(300);
    send(1250, 25000);
    EXPECT_GT(send(1250, 20000), 0.5);
}

TEST_F(NetCryptoTest, CookieRequestCPUExhaustion)
{
    NetCryptoNode victim(env, 33445);
    NetCryptoNode attacker(env, 33446);

    // Cookie Request Packet Length
    // From net_crypto.c:
    // #define COOKIE_REQUEST_LENGTH (std::uint16_t)(1 + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE
    // + COOKIE_REQUEST_PLAIN_LENGTH + CRYPTO_MAC_SIZE) 1 + 32 + 24 + (32 * 2 + 8) + 16 = 145
    const int TEST_COOKIE_REQUEST_LENGTH = 145;

    // Send enough packets to trigger rate limiting
    const int NUM_PACKETS = 50;

    std::minstd_rand rng(42);
    std::uniform_int_distribution<unsigned int> dist(0, 255);
    auto gen = [&]() { return static_cast<std::uint8_t>(dist(rng)); };

    for (int i = 0; i < NUM_PACKETS; ++i) {
        std::vector<std::uint8_t> packet(TEST_COOKIE_REQUEST_LENGTH);
        packet[0] = NET_PACKET_COOKIE_REQUEST;

        // Random public key at offset 1 (size 32)
        std::generate(packet.begin() + 1, packet.begin() + 1 + CRYPTO_PUBLIC_KEY_SIZE, gen);

        // Fill the rest with random data just to be safe
        std::generate(packet.begin() + 1 + CRYPTO_PUBLIC_KEY_SIZE, packet.end(), gen);

        attacker.send_direct_packet(victim.get_ip_port(), packet);

        // Advance time to allow network delivery
        env.advance_time(1);
        victim.poll();
    }

    // Verify that the victim performed some computations (as it must for the first few packets)
    // but filtered out the majority of the flood due to rate limiting.
    int computations = victim.dht_computation_count();
    EXPECT_GT(computations, 0) << "Should handle at least some packets";
    EXPECT_LT(computations, NUM_PACKETS) << "Victim performed expensive shared key computations "
                                            "for ALL packets! CPU exhaustion mitigation failed.";
}

TEST_F(NetCryptoTest, CookieRequestRateLimiting)
{
    NetCryptoNode victim(env, 33445);
    NetCryptoNode attacker(env, 33446);

    const int TEST_COOKIE_REQUEST_LENGTH = 145;
    std::minstd_rand rng(42);
    std::uniform_int_distribution<unsigned int> dist(0, 255);
    auto gen = [&]() { return static_cast<std::uint8_t>(dist(rng)); };

    auto send_packet = [&]() {
        std::vector<std::uint8_t> packet(TEST_COOKIE_REQUEST_LENGTH);
        packet[0] = NET_PACKET_COOKIE_REQUEST;
        std::generate(packet.begin() + 1, packet.begin() + 1 + CRYPTO_PUBLIC_KEY_SIZE, gen);
        std::generate(packet.begin() + 1 + CRYPTO_PUBLIC_KEY_SIZE, packet.end(), gen);
        attacker.send_direct_packet(victim.get_ip_port(), packet);
        env.advance_time(1);  // Network delivery
        victim.poll();
    };

    // 1. Initial Burst: Consume all 10 tokens
    int initial_computations = victim.dht_computation_count();
    for (int i = 0; i < 10; ++i) {
        send_packet();
    }
    int burst_computations = victim.dht_computation_count();
    EXPECT_EQ(burst_computations - initial_computations, 10)
        << "Should accept initial burst of 10 packets";

    // 2. Verify Limit Reached: 11th packet should be dropped
    send_packet();
    EXPECT_EQ(victim.dht_computation_count(), burst_computations) << "Should drop 11th packet";

    // 3. Partial Refill Check: Advance 80ms (total < 100ms since empty)
    env.advance_time(80);
    send_packet();
    EXPECT_EQ(victim.dht_computation_count(), burst_computations)
        << "Should drop packet before 100ms refill";

    // 4. Full Refill Check: Advance to > 100ms
    env.advance_time(20);
    send_packet();
    EXPECT_EQ(victim.dht_computation_count(), burst_computations + 1)
        << "Should accept packet after 100ms refill";
}

// Wrong-length UDP cookie requests must be rejected before consuming
// rate-limit tokens, so 1-byte packets cannot starve legitimate requests.
TEST_F(NetCryptoTest, MalformedCookieRequestsDoNotSpendRateLimitTokens)
{
    NetCryptoNode victim(env, 33445);
    NetCryptoNode attacker(env, 33446);
    NetCryptoNode legit(env, 33447);

    const std::vector<std::uint8_t> short_packet = {NET_PACKET_COOKIE_REQUEST};
    for (int i = 0; i < 20; ++i) {
        attacker.send_direct_packet(victim.get_ip_port(), short_packet);
        env.advance_time(1);
        victim.poll();
    }
    EXPECT_EQ(victim.dht_computation_count(), 0);

    // Immediately send a valid cookie request (total elapsed 20 ms < 100 ms refill).
    ASSERT_NE(legit.connect_to(victim), -1);
    legit.poll();
    env.advance_time(1);
    victim.poll();
    EXPECT_EQ(victim.dht_computation_count(), 1)
        << "Valid cookie request was starved by 1-byte malformed cookie requests";
}

TEST_F(NetCryptoTest, HandleRequestPacketOOB)
{
    NetCryptoNode alice(env, 33445);
    NetCryptoNode bob(env, 33446);

    // 1. Establish connection
    int alice_conn_id = alice.connect_to(bob);
    ASSERT_NE(alice_conn_id, -1);

    auto start = env.clock().current_time_ms();
    int bob_conn_id = -1;
    bool connected = false;

    while ((env.clock().current_time_ms() - start) < 5000) {
        alice.poll();
        bob.poll();
        env.advance_time(10);

        bob_conn_id = bob.get_connection_id_by_pk(alice.real_public_key());
        if (alice.is_connected(alice_conn_id) && bob_conn_id != -1
            && bob.is_connected(bob_conn_id)) {
            connected = true;
            break;
        }
    }
    ASSERT_TRUE(connected);

    // 2. Alice sends many packets to populate her send_array.
    std::vector<std::uint8_t> dummy_data(50, 'A');
    for (int i = 0; i < 300; ++i) {
        dummy_data[0] = 160 + (i % 30);  // Valid packet ID range
        alice.send_data(alice_conn_id, dummy_data);
    }
    alice.poll();  // Process sends

    // 3. Construct the malicious packet.
    std::uint8_t shared_key[CRYPTO_SHARED_KEY_SIZE];
    std::uint8_t alice_sent_nonce[CRYPTO_NONCE_SIZE];
    std::uint8_t alice_recv_nonce[CRYPTO_NONCE_SIZE];

    // Retrieve secrets
    nc_testonly_get_secrets(
        alice.get_net_crypto(), alice_conn_id, shared_key, alice_sent_nonce, alice_recv_nonce);

    // Use Alice's recv_nonce (which Bob uses to encrypt)
    std::uint8_t nonce[CRYPTO_NONCE_SIZE];
    std::memcpy(nonce, alice_recv_nonce, CRYPTO_NONCE_SIZE);

    // Payload: [PACKET_ID_REQUEST (1), 255]
    // The length of 2 will trigger the OOB read when n wraps around.
    std::uint8_t plaintext[] = {PACKET_ID_REQUEST, 255};
    std::uint16_t plaintext_len = sizeof(plaintext);

    std::uint16_t packet_size = 1 + sizeof(std::uint16_t) + plaintext_len + CRYPTO_MAC_SIZE;
    std::vector<std::uint8_t> malicious_packet(packet_size);

    malicious_packet[0] = NET_PACKET_CRYPTO_DATA;
    std::memcpy(&malicious_packet[1], nonce + (CRYPTO_NONCE_SIZE - sizeof(std::uint16_t)),
        sizeof(std::uint16_t));

    int len = encrypt_data_symmetric(
        alice.get_memory(), shared_key, nonce, plaintext, plaintext_len, &malicious_packet[3]);
    ASSERT_EQ(len, plaintext_len + CRYPTO_MAC_SIZE);

    // 4. Inject the packet
    tox::test::Packet p{};
    p.to = alice.get_ip_port();
    p.data = malicious_packet;
    p.from = bob.get_ip_port();

    env.simulation().net().send_packet(p);

    // 5. Trigger processing - Expect ASAN/UBSAN failure if vulnerable
    alice.poll();
}

/** Append a nonce and `plain` encrypted with `shared_key` to `head`. */
std::vector<std::uint8_t> seal(const Memory *_Nonnull mem, const std::uint8_t *_Nonnull shared_key,
    std::vector<std::uint8_t> head, const std::vector<std::uint8_t> &plain)
{
    std::uint8_t nonce[CRYPTO_NONCE_SIZE] = {};
    nonce[0] = 1;
    head.insert(head.end(), nonce, nonce + CRYPTO_NONCE_SIZE);
    std::vector<std::uint8_t> cipher(plain.size() + CRYPTO_MAC_SIZE);
    EXPECT_EQ(
        encrypt_data_symmetric(mem, shared_key, nonce, plain.data(), plain.size(), cipher.data()),
        static_cast<int>(cipher.size()));
    head.insert(head.end(), cipher.begin(), cipher.end());
    return head;
}

/** Decrypt the `plain_length` bytes after a nonce at `offset` in `packet`. */
std::vector<std::uint8_t> open(const Memory *_Nonnull mem, const std::uint8_t *_Nonnull shared_key,
    const std::vector<std::uint8_t> &packet, std::size_t offset, std::size_t plain_length)
{
    std::vector<std::uint8_t> plain(plain_length);
    EXPECT_EQ(packet.size(), offset + CRYPTO_NONCE_SIZE + plain_length + CRYPTO_MAC_SIZE);
    EXPECT_EQ(
        decrypt_data_symmetric(mem, shared_key, &packet[offset],
            &packet[offset + CRYPTO_NONCE_SIZE], plain_length + CRYPTO_MAC_SIZE, plain.data()),
        static_cast<int>(plain_length));
    return plain;
}

TEST_F(NetCryptoTest, HandshakeReflectionIsRejected)
{
    NetCryptoNode alice(env, 33445);
    NetCryptoNode bob(env, 33446);

    // An attacker has Bob's DHT secret key. Bob never gets a packet.
    std::uint8_t shared_key[CRYPTO_SHARED_KEY_SIZE];
    encrypt_precompute(alice.dht_public_key(), bob.dht_secret_key(), shared_key);
    std::vector<std::vector<std::uint8_t>> to_bob;
    bool reflect = false;
    env.simulation().net().add_filter([&](tox::test::Packet &p) {
        if (net_ntohs(p.to.port) != 33446) {
            return true;
        }
        if (!reflect) {
            to_bob.push_back(p.data);
            return false;
        }
        std::swap(p.from, p.to);
        return true;
    });
    auto step = [&]() {
        alice.poll();
        env.advance_time(10);
    };

    const int alice_conn_id = alice.connect_to(bob);
    ASSERT_NE(alice_conn_id, -1);
    for (int i = 0; i < 10 && to_bob.empty(); ++i) {
        step();
    }
    ASSERT_FALSE(to_bob.empty());
    ASSERT_EQ(to_bob[0][0], NET_PACKET_COOKIE_REQUEST);
    const std::vector<std::uint8_t> request = open(alice.get_memory(), shared_key, to_bob[0],
        1 + CRYPTO_PUBLIC_KEY_SIZE, COOKIE_REQUEST_PLAIN_LENGTH);
    to_bob.clear();

    // Ask Alice for a cookie for Bob.
    std::vector<std::uint8_t> bob_request(COOKIE_REQUEST_PLAIN_LENGTH);
    std::memcpy(bob_request.data(), bob.real_public_key(), CRYPTO_PUBLIC_KEY_SIZE);
    std::vector<std::uint8_t> head = {NET_PACKET_COOKIE_REQUEST};
    head.insert(head.end(), bob.dht_public_key(), bob.dht_public_key() + CRYPTO_PUBLIC_KEY_SIZE);
    tox::test::Packet ask{};
    ask.from = bob.get_ip_port();
    ask.to = alice.get_ip_port();
    ask.data = seal(alice.get_memory(), shared_key, head, bob_request);
    env.simulation().net().send_packet(ask);
    std::vector<std::uint8_t> cookie;
    for (int i = 0; i < 10 && cookie.empty(); ++i) {
        step();
        for (const auto &packet : to_bob) {
            if (packet[0] == NET_PACKET_COOKIE_RESPONSE) {
                const std::vector<std::uint8_t> plain = open(alice.get_memory(), shared_key, packet,
                    1, COOKIE_LENGTH + sizeof(std::uint64_t));
                cookie.assign(plain.begin(), plain.begin() + COOKIE_LENGTH);
            }
        }
    }
    ASSERT_FALSE(cookie.empty());

    // Answer the cookie request of Alice with a cookie that Alice made. From now
    // on, packets to Bob go back to Alice.
    std::vector<std::uint8_t> answer = cookie;
    answer.insert(answer.end(), request.end() - sizeof(std::uint64_t), request.end());
    tox::test::Packet forged{};
    forged.from = bob.get_ip_port();
    forged.to = alice.get_ip_port();
    forged.data = seal(alice.get_memory(), shared_key, {NET_PACKET_COOKIE_RESPONSE}, answer);
    reflect = true;
    env.simulation().net().send_packet(forged);
    for (int i = 0; i < 300; ++i) {
        step();
    }

    EXPECT_FALSE(alice.is_connected(alice_conn_id)) << "Alice took her own handshake for Bob's";
}

TEST_F(NetCryptoTest, CookieRequestReflectionIsIgnored)
{
    NetCryptoNode alice(env, 33445);
    NetCryptoNode bob(env, 33446);

    std::vector<std::vector<std::uint8_t>> to_bob;
    env.simulation().net().add_filter([&](tox::test::Packet &p) {
        if (net_ntohs(p.to.port) != 33446) {
            return true;
        }
        to_bob.push_back(p.data);
        return false;
    });
    auto step = [&]() {
        alice.poll();
        env.advance_time(10);
    };

    ASSERT_NE(alice.connect_to(bob), -1);
    for (int i = 0; i < 10 && to_bob.empty(); ++i) {
        step();
    }
    ASSERT_FALSE(to_bob.empty());
    ASSERT_EQ(to_bob[0][0], NET_PACKET_COOKIE_REQUEST);

    // Send Alice the cookie request that she sent, with the DHT key of Bob as
    // the sender. The shared key is the same both ways, so the request decrypts.
    tox::test::Packet reflected{};
    reflected.from = bob.get_ip_port();
    reflected.to = alice.get_ip_port();
    reflected.data = {NET_PACKET_COOKIE_REQUEST};
    reflected.data.insert(
        reflected.data.end(), bob.dht_public_key(), bob.dht_public_key() + CRYPTO_PUBLIC_KEY_SIZE);
    reflected.data.insert(
        reflected.data.end(), to_bob[0].begin() + 1 + CRYPTO_PUBLIC_KEY_SIZE, to_bob[0].end());
    to_bob.clear();
    env.simulation().net().send_packet(reflected);
    for (int i = 0; i < 10; ++i) {
        step();
    }

    for (const auto &packet : to_bob) {
        EXPECT_NE(packet[0], NET_PACKET_COOKIE_RESPONSE) << "Alice answered her own cookie request";
    }
}

// Test with Real DHT (but fake network) to ensure integration works
TEST_F(NetCryptoTest, EndToEndDataExchange_RealDHT)
{
    RealDHTNode alice(env, 33445);
    RealDHTNode bob(env, 33446);

    RunEndToEndDataExchange(alice, bob);
}

// --- Handshake Mode Integration Tests ---

// Helper: run until both sides are connected, return true on success.
template <typename NodeA, typename NodeB>
bool wait_for_connection(SimulatedEnvironment &env, NodeA &a, int a_conn_id, NodeB &b,
    int &b_conn_id, std::uint64_t timeout_ms = 5000)
{
    auto start = env.clock().current_time_ms();
    while ((env.clock().current_time_ms() - start) < timeout_ms) {
        a.poll();
        b.poll();
        env.advance_time(10);

        b_conn_id = b.get_connection_id_by_pk(a.real_public_key());
        if (a.is_connected(a_conn_id) && b_conn_id != -1 && b.is_connected(b_conn_id)) {
            return true;
        }
    }
    return false;
}

// Helper: send data from a to b, wait for delivery, return true on success.
template <typename NodeA, typename NodeB>
bool exchange_data(SimulatedEnvironment &env, NodeA &a, int a_conn_id, NodeB &b, int b_conn_id,
    const std::vector<std::uint8_t> &message, std::uint64_t timeout_ms = 2000)
{
    if (!a.send_data(a_conn_id, message)) {
        return false;
    }
    auto start = env.clock().current_time_ms();
    while ((env.clock().current_time_ms() - start) < timeout_ms) {
        a.poll();
        b.poll();
        env.advance_time(10);
        const Messages &received = b.received(b_conn_id);
        if (!received.empty() && received.back() == message) {
            return true;
        }
    }
    return false;
}

TEST_F(NetCryptoTest, NoiseHandshakeDataExchange)
{
    NetCryptoNode alice(env, 33445, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);
    NetCryptoNode bob(env, 33446, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);

    int alice_conn_id = alice.connect_to(bob);
    ASSERT_NE(alice_conn_id, -1);

    int bob_conn_id = -1;
    ASSERT_TRUE(wait_for_connection(env, alice, alice_conn_id, bob, bob_conn_id));

    // Both should have used Noise handshake
    EXPECT_TRUE(alice.is_noise_enabled(alice_conn_id));
    EXPECT_TRUE(bob.is_noise_enabled(bob_conn_id));

    // Exchange data
    std::vector<std::uint8_t> message = {160, 'N', 'o', 'i', 's', 'e'};
    EXPECT_TRUE(exchange_data(env, alice, alice_conn_id, bob, bob_conn_id, message));
}

TEST_F(NetCryptoTest, LegacyHandshakeDataExchange)
{
    NetCryptoNode alice(env, 33445, CRYPTO_HANDSHAKE_MODE_LEGACY_ONLY);
    NetCryptoNode bob(env, 33446, CRYPTO_HANDSHAKE_MODE_LEGACY_ONLY);

    int alice_conn_id = alice.connect_to(bob);
    ASSERT_NE(alice_conn_id, -1);

    int bob_conn_id = -1;
    ASSERT_TRUE(wait_for_connection(env, alice, alice_conn_id, bob, bob_conn_id));

    // Both should have used legacy handshake
    EXPECT_FALSE(alice.is_noise_enabled(alice_conn_id));
    EXPECT_FALSE(bob.is_noise_enabled(bob_conn_id));

    // Exchange data
    std::vector<std::uint8_t> message = {160, 'L', 'e', 'g', 'a', 'c', 'y'};
    EXPECT_TRUE(exchange_data(env, alice, alice_conn_id, bob, bob_conn_id, message));
}

TEST_F(NetCryptoTest, NoiseToLegacyFallback)
{
    // One NOISE_BOTH node connects to one LEGACY_ONLY node.
    // Both sides initiate (mirrors real friend_connection behavior).
    // Bob's legacy handshake triggers Alice to fall back from Noise.
    NetCryptoNode alice(env, 33445, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);
    NetCryptoNode bob(env, 33446, CRYPTO_HANDSHAKE_MODE_LEGACY_ONLY);

    int alice_conn_id = alice.connect_to(bob);
    ASSERT_NE(alice_conn_id, -1);

    // Bob also initiates (as friend_connection would do bidirectionally)
    int bob_conn_id_init = bob.connect_to(alice);
    ASSERT_NE(bob_conn_id_init, -1);

    // Run until connected
    auto start = env.clock().current_time_ms();
    bool connected = false;
    int bob_conn_id = -1;
    while ((env.clock().current_time_ms() - start) < 10000) {
        alice.poll();
        bob.poll();
        env.advance_time(10);

        // Check both possible connection IDs on Bob's side
        if (alice.is_connected(alice_conn_id)) {
            // Bob may have connected via his initiated connection or accepted Alice's
            if (bob.is_connected(bob_conn_id_init)) {
                bob_conn_id = bob_conn_id_init;
                connected = true;
                break;
            }
            int bob_accepted = bob.get_connection_id_by_pk(alice.real_public_key());
            if (bob_accepted != -1 && bob.is_connected(bob_accepted)) {
                bob_conn_id = bob_accepted;
                connected = true;
                break;
            }
        }
    }

    ASSERT_TRUE(connected) << "Noise-to-legacy fallback should succeed";

    // Both should have fallen back to legacy
    EXPECT_FALSE(alice.is_noise_enabled(alice_conn_id));
    EXPECT_FALSE(bob.is_noise_enabled(bob_conn_id));

    // Exchange data
    std::vector<std::uint8_t> message = {160, 'F', 'a', 'l', 'l'};
    EXPECT_TRUE(exchange_data(env, alice, alice_conn_id, bob, bob_conn_id, message));
}

TEST_F(NetCryptoTest, NoiseSimultaneousOpen)
{
    NetCryptoNode alice(env, 33445, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);
    NetCryptoNode bob(env, 33446, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);

    // Both sides initiate simultaneously
    int alice_conn_id = alice.connect_to(bob);
    int bob_conn_id_init = bob.connect_to(alice);
    ASSERT_NE(alice_conn_id, -1);
    ASSERT_NE(bob_conn_id_init, -1);

    // Run until at least one side is connected
    auto start = env.clock().current_time_ms();
    bool connected = false;
    while ((env.clock().current_time_ms() - start) < 5000) {
        alice.poll();
        bob.poll();
        env.advance_time(10);

        if (alice.is_connected(alice_conn_id) && bob.is_connected(bob_conn_id_init)) {
            connected = true;
            break;
        }
        // Also check if bob accepted alice's connection
        int bob_accepted = bob.get_connection_id_by_pk(alice.real_public_key());
        if (alice.is_connected(alice_conn_id) && bob_accepted != -1
            && bob.is_connected(bob_accepted)) {
            connected = true;
            break;
        }
    }

    ASSERT_TRUE(connected) << "Simultaneous open should succeed";

    // Exchange data (use alice's initiated connection)
    std::vector<std::uint8_t> message = {160, 'S', 'i', 'm'};
    // Try sending from Alice; Bob may have accepted via callback
    int bob_conn_id = bob.get_connection_id_by_pk(alice.real_public_key());
    if (bob_conn_id != -1 && bob.is_connected(bob_conn_id)) {
        EXPECT_TRUE(exchange_data(env, alice, alice_conn_id, bob, bob_conn_id, message));
    }
}

TEST_F(NetCryptoTest, NoiseHandshakePacketLoss)
{
    // Declare before nodes so it outlives them (filter is invoked during destruction).
    bool dropped = false;

    NetCryptoNode alice(env, 33445, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);
    NetCryptoNode bob(env, 33446, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);

    // Drop the first Noise handshake packet
    env.simulation().net().add_filter([&](tox::test::Packet &p) {
        if (!dropped && p.data.size() > 0 && p.data[0] == NET_PACKET_CRYPTO_NOISE_HS) {
            dropped = true;
            return false;  // Drop it
        }
        return true;
    });

    int alice_conn_id = alice.connect_to(bob);
    ASSERT_NE(alice_conn_id, -1);

    int bob_conn_id = -1;
    // Allow more time for retransmission (handshake retransmit interval ~1s)
    ASSERT_TRUE(wait_for_connection(env, alice, alice_conn_id, bob, bob_conn_id, 10000))
        << "Handshake should succeed after retransmission";
    EXPECT_TRUE(dropped) << "Filter should have dropped a handshake packet";

    // Exchange data
    std::vector<std::uint8_t> message = {160, 'R', 'e', 't', 'r', 'y'};
    EXPECT_TRUE(exchange_data(env, alice, alice_conn_id, bob, bob_conn_id, message));
}

// --- Security Regression Tests ---

// Compute legacy HANDSHAKE_PACKET_LENGTH from public constants.
// COOKIE_LENGTH = NONCE + sizeof(uint64_t) + 2*PK + MAC = 24+8+64+16 = 112
constexpr std::size_t kCookieLength
    = CRYPTO_NONCE_SIZE + sizeof(std::uint64_t) + CRYPTO_PUBLIC_KEY_SIZE * 2 + CRYPTO_MAC_SIZE;
constexpr std::size_t kLegacyHandshakePacketLength = 1 + kCookieLength + CRYPTO_NONCE_SIZE
    + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_SHA512_SIZE + kCookieLength
    + CRYPTO_MAC_SIZE;

// A NOISE_BOTH node must not destroy its Noise handshake state when it receives
// an invalid packet that happens to be legacy handshake length. The Noise state
// must survive so the handshake can complete via retransmission.
TEST_F(NetCryptoTest, NoiseStateSurvivesGarbageLegacyLengthPacket)
{
    // Declare before nodes so they outlive them (filter is invoked during destruction).
    int hs_count = 0;
    bool injected = false;

    NetCryptoNode alice(env, 33445, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);
    NetCryptoNode bob(env, 33446, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);

    int alice_conn_id = alice.connect_to(bob);
    ASSERT_NE(alice_conn_id, -1);

    // Replace the first Noise HS packet arriving at Alice (Bob's response) with
    // garbage of exactly legacy handshake length using the legacy type (0x1a).
    // The first Noise HS on the wire is Alice's initiator HS to Bob; the second
    // is Bob's response to Alice.
    env.simulation().net().add_filter([&](tox::test::Packet &p) {
        if (p.data.size() > 0 && p.data[0] == NET_PACKET_CRYPTO_NOISE_HS) {
            ++hs_count;
            if (hs_count == 2 && !injected) {
                p.data.assign(kLegacyHandshakePacketLength, 0xAA);
                p.data[0] = NET_PACKET_CRYPTO_HS;
                injected = true;
            }
        }
        return true;
    });

    int bob_conn_id = -1;
    ASSERT_TRUE(wait_for_connection(env, alice, alice_conn_id, bob, bob_conn_id, 10000))
        << "Noise handshake must recover after receiving a garbage legacy-length packet";
    EXPECT_TRUE(injected) << "Filter should have injected a garbage packet";

    // Connection completed via Noise (not downgraded to legacy).
    EXPECT_TRUE(alice.is_noise_enabled(alice_conn_id));
    EXPECT_TRUE(bob.is_noise_enabled(bob_conn_id));

    std::vector<std::uint8_t> message = {160, 'O', 'K'};
    EXPECT_TRUE(exchange_data(env, alice, alice_conn_id, bob, bob_conn_id, message));
}

// Two nodes with the same identity key attempting simultaneous open must not
// deadlock. The connection should be cleanly rejected (self-connection).
TEST_F(NetCryptoTest, SimultaneousOpenEqualKeysIsRejected)
{
    NetCryptoNode alice(env, 33445, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);
    NetCryptoNode bob(env, 33446, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);

    // Give both nodes the same identity key.
    std::uint8_t shared_sk[CRYPTO_SECRET_KEY_SIZE];
    std::memset(shared_sk, 42, CRYPTO_SECRET_KEY_SIZE);
    load_secret_key(alice.get_net_crypto(), shared_sk);
    load_secret_key(bob.get_net_crypto(), shared_sk);
    ASSERT_EQ(
        std::memcmp(alice.real_public_key(), bob.real_public_key(), CRYPTO_PUBLIC_KEY_SIZE), 0);

    // Both sides initiate simultaneously.
    int alice_conn_id = alice.connect_to(bob);
    int bob_conn_id_init = bob.connect_to(alice);
    ASSERT_NE(alice_conn_id, -1);
    ASSERT_NE(bob_conn_id_init, -1);

    // Neither side should reach CONNECTED, so the equal-key case must be detected
    // and the connection rejected rather than silently deadlocking.
    auto start = env.clock().current_time_ms();
    bool connected = false;
    while ((env.clock().current_time_ms() - start) < 10000) {
        alice.poll();
        bob.poll();
        env.advance_time(10);

        if (alice.is_connected(alice_conn_id) || bob.is_connected(bob_conn_id_init)) {
            connected = true;
            break;
        }
    }

    EXPECT_FALSE(connected) << "Equal-key nodes must not establish a connection";
}

// --- Additional Noise IK Handshake Tests ---

TEST_F(NetCryptoTest, NoiseOnlyBothSidesConnect)
{
    NetCryptoNode alice(env, 33445, CRYPTO_HANDSHAKE_MODE_NOISE_ONLY);
    NetCryptoNode bob(env, 33446, CRYPTO_HANDSHAKE_MODE_NOISE_ONLY);

    int alice_conn_id = alice.connect_to(bob);
    ASSERT_NE(alice_conn_id, -1);

    int bob_conn_id = -1;
    ASSERT_TRUE(wait_for_connection(env, alice, alice_conn_id, bob, bob_conn_id));

    // Both should have used Noise handshake
    EXPECT_TRUE(alice.is_noise_enabled(alice_conn_id));
    EXPECT_TRUE(bob.is_noise_enabled(bob_conn_id));

    // Exchange data in both directions
    std::vector<std::uint8_t> msg_ab = {160, 'N', 'O', 'a', 'b'};
    EXPECT_TRUE(exchange_data(env, alice, alice_conn_id, bob, bob_conn_id, msg_ab));

    std::vector<std::uint8_t> msg_ba = {160, 'N', 'O', 'b', 'a'};
    EXPECT_TRUE(exchange_data(env, bob, bob_conn_id, alice, alice_conn_id, msg_ba));
}

TEST_F(NetCryptoTest, NoiseOnlyVsLegacyOnlyFails)
{
    NetCryptoNode alice(env, 33445, CRYPTO_HANDSHAKE_MODE_NOISE_ONLY);
    NetCryptoNode bob(env, 33446, CRYPTO_HANDSHAKE_MODE_LEGACY_ONLY);

    // Both sides initiate (mirrors real friend_connection behavior)
    int alice_conn_id = alice.connect_to(bob);
    int bob_conn_id_init = bob.connect_to(alice);
    ASSERT_NE(alice_conn_id, -1);
    ASSERT_NE(bob_conn_id_init, -1);

    // Poll for 15s simulated time, exceeding handshake retry budget
    auto start = env.clock().current_time_ms();
    bool connected = false;
    while ((env.clock().current_time_ms() - start) < 15000) {
        alice.poll();
        bob.poll();
        env.advance_time(50);

        if (alice.is_connected(alice_conn_id) || bob.is_connected(bob_conn_id_init)) {
            connected = true;
            break;
        }
        int bob_accepted = bob.get_connection_id_by_pk(alice.real_public_key());
        if (bob_accepted != -1 && bob.is_connected(bob_accepted)) {
            connected = true;
            break;
        }
        int alice_accepted = alice.get_connection_id_by_pk(bob.real_public_key());
        if (alice_accepted != -1 && alice.is_connected(alice_accepted)) {
            connected = true;
            break;
        }
    }

    EXPECT_FALSE(connected) << "NOISE_ONLY and LEGACY_ONLY should not be able to connect";
}

TEST_F(NetCryptoTest, LegacyOnlyVsNoiseOnlyFails)
{
    NetCryptoNode alice(env, 33445, CRYPTO_HANDSHAKE_MODE_LEGACY_ONLY);
    NetCryptoNode bob(env, 33446, CRYPTO_HANDSHAKE_MODE_NOISE_ONLY);

    // Only LEGACY_ONLY side initiates to NOISE_ONLY
    int alice_conn_id = alice.connect_to(bob);
    ASSERT_NE(alice_conn_id, -1);

    // Poll for 15s simulated time
    auto start = env.clock().current_time_ms();
    bool connected = false;
    while ((env.clock().current_time_ms() - start) < 15000) {
        alice.poll();
        bob.poll();
        env.advance_time(50);

        if (alice.is_connected(alice_conn_id)) {
            connected = true;
            break;
        }
        int bob_accepted = bob.get_connection_id_by_pk(alice.real_public_key());
        if (bob_accepted != -1 && bob.is_connected(bob_accepted)) {
            connected = true;
            break;
        }
    }

    EXPECT_FALSE(connected) << "LEGACY_ONLY initiator should not connect to NOISE_ONLY responder";
}

TEST_F(NetCryptoTest, SimultaneousOpenForcedRoleSwitch)
{
    NetCryptoNode alice(env, 33445, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);
    NetCryptoNode bob(env, 33446, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);

    // Set up controlled keys so that memcmp(alice_pk, bob_pk) < 0.
    // Alice gets the lower key, so she has to switch from initiator to responder
    // during simultaneous open.
    std::uint8_t sk_a[CRYPTO_SECRET_KEY_SIZE];
    std::uint8_t sk_b[CRYPTO_SECRET_KEY_SIZE];
    std::memset(sk_a, 1, CRYPTO_SECRET_KEY_SIZE);
    std::memset(sk_b, 2, CRYPTO_SECRET_KEY_SIZE);

    load_secret_key(alice.get_net_crypto(), sk_a);
    load_secret_key(bob.get_net_crypto(), sk_b);

    // Verify ordering: alice_pk < bob_pk. If not, swap the keys.
    if (std::memcmp(alice.real_public_key(), bob.real_public_key(), CRYPTO_PUBLIC_KEY_SIZE) >= 0) {
        load_secret_key(alice.get_net_crypto(), sk_b);
        load_secret_key(bob.get_net_crypto(), sk_a);
    }
    ASSERT_LT(
        std::memcmp(alice.real_public_key(), bob.real_public_key(), CRYPTO_PUBLIC_KEY_SIZE), 0)
        << "Test setup error: alice_pk must be less than bob_pk";

    // Both sides initiate simultaneously
    int alice_conn_id = alice.connect_to(bob);
    int bob_conn_id_init = bob.connect_to(alice);
    ASSERT_NE(alice_conn_id, -1);
    ASSERT_NE(bob_conn_id_init, -1);

    // Run until connected
    auto start = env.clock().current_time_ms();
    bool connected = false;
    int bob_conn_id = -1;
    while ((env.clock().current_time_ms() - start) < 10000) {
        alice.poll();
        bob.poll();
        env.advance_time(10);

        if (alice.is_connected(alice_conn_id)) {
            if (bob.is_connected(bob_conn_id_init)) {
                bob_conn_id = bob_conn_id_init;
                connected = true;
                break;
            }
            int bob_accepted = bob.get_connection_id_by_pk(alice.real_public_key());
            if (bob_accepted != -1 && bob.is_connected(bob_accepted)) {
                bob_conn_id = bob_accepted;
                connected = true;
                break;
            }
        }
    }

    ASSERT_TRUE(connected) << "Simultaneous open with forced role switch should succeed";

    // Connection must use Noise
    EXPECT_TRUE(alice.is_noise_enabled(alice_conn_id));
    EXPECT_TRUE(bob.is_noise_enabled(bob_conn_id));

    // Bidirectional data exchange
    std::vector<std::uint8_t> msg_ab = {160, 'R', 'o', 'l', 'e'};
    EXPECT_TRUE(exchange_data(env, alice, alice_conn_id, bob, bob_conn_id, msg_ab));

    std::vector<std::uint8_t> msg_ba = {160, 'S', 'w', 'a', 'p'};
    EXPECT_TRUE(exchange_data(env, bob, bob_conn_id, alice, alice_conn_id, msg_ba));
}

// Alice's NAT gives her a new port just before her initiator packet, so it takes
// the new connection path on Bob's side.
TEST_F(NetCryptoTest, SimultaneousOpenFromUnknownSource)
{
    // Declare before nodes so it outlives them (filter is invoked during destruction).
    bool rebound = false;

    NetCryptoNode alice(env, 33445, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);
    NetCryptoNode bob(env, 33446, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);

    // Alice has the lower key, so she becomes the responder and Bob stays the initiator.
    std::uint8_t sk_a[CRYPTO_SECRET_KEY_SIZE];
    std::uint8_t sk_b[CRYPTO_SECRET_KEY_SIZE];
    std::memset(sk_a, 1, CRYPTO_SECRET_KEY_SIZE);
    std::memset(sk_b, 2, CRYPTO_SECRET_KEY_SIZE);
    load_secret_key(alice.get_net_crypto(), sk_a);
    load_secret_key(bob.get_net_crypto(), sk_b);
    if (std::memcmp(alice.real_public_key(), bob.real_public_key(), CRYPTO_PUBLIC_KEY_SIZE) >= 0) {
        load_secret_key(alice.get_net_crypto(), sk_b);
        load_secret_key(bob.get_net_crypto(), sk_a);
    }

    const IP_Port alice_addr = alice.get_ip_port();
    const IP_Port bob_addr = bob.get_ip_port();
    IP_Port nat_addr = alice_addr;
    nat_addr.port = net_htons(net_ntohs(alice_addr.port) + 100);

    env.simulation().net().add_filter(
        [&rebound, alice_addr, bob_addr, nat_addr](tox::test::Packet &p) {
            if (ipport_equal(&p.from, &alice_addr) && ipport_equal(&p.to, &bob_addr)) {
                rebound = rebound || (!p.data.empty() && p.data[0] == NET_PACKET_CRYPTO_NOISE_HS);
                if (rebound) {
                    p.from = nat_addr;
                }
            } else if (ipport_equal(&p.to, &nat_addr)) {
                p.to = alice_addr;
            }
            return true;
        });

    const int alice_conn_id = alice.connect_to(bob);
    const int bob_conn_id = bob.connect_to(alice);
    ASSERT_NE(alice_conn_id, -1);
    ASSERT_NE(bob_conn_id, -1);

    auto start = env.clock().current_time_ms();
    while ((env.clock().current_time_ms() - start) < 10000
        && !(alice.is_connected(alice_conn_id) && bob.is_connected(bob_conn_id))) {
        alice.poll();
        bob.poll();
        env.advance_time(10);
    }

    ASSERT_TRUE(alice.is_connected(alice_conn_id));
    ASSERT_TRUE(bob.is_connected(bob_conn_id));

    std::vector<std::uint8_t> msg_ab = {160, 'N', 'a', 't'};
    EXPECT_TRUE(exchange_data(env, alice, alice_conn_id, bob, bob_conn_id, msg_ab));
    std::vector<std::uint8_t> msg_ba = {160, 'T', 'a', 'n'};
    EXPECT_TRUE(exchange_data(env, bob, bob_conn_id, alice, alice_conn_id, msg_ba));
}

TEST_F(NetCryptoTest, InvalidPacketLengthDoesNotCorruptState)
{
    // Declare before nodes so it outlives them (filter is invoked during destruction).
    bool injected = false;

    NetCryptoNode alice(env, 33445, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);
    NetCryptoNode bob(env, 33446, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);

    int alice_conn_id = alice.connect_to(bob);
    ASSERT_NE(alice_conn_id, -1);

    // Inject a 50-byte NET_PACKET_CRYPTO_NOISE_HS packet (not a valid handshake length)
    // targeting Bob's port. This should be silently rejected without corrupting state.
    env.simulation().net().add_filter([&](tox::test::Packet &p) {
        if (!injected && p.data.size() > 0 && p.data[0] == NET_PACKET_CRYPTO_NOISE_HS
            && net_ntohs(p.to.port) == 33446) {
            // Replace with a garbage packet of invalid length (50 bytes)
            p.data.assign(50, 0xBB);
            p.data[0] = NET_PACKET_CRYPTO_NOISE_HS;
            injected = true;
        }
        return true;
    });

    int bob_conn_id = -1;
    ASSERT_TRUE(wait_for_connection(env, alice, alice_conn_id, bob, bob_conn_id, 10000))
        << "Connection should succeed via retransmission after invalid-length packet";
    EXPECT_TRUE(injected) << "Filter should have injected the invalid-length packet";

    // Noise should still be used
    EXPECT_TRUE(alice.is_noise_enabled(alice_conn_id));
    EXPECT_TRUE(bob.is_noise_enabled(bob_conn_id));

    // Data exchange should work
    std::vector<std::uint8_t> message = {160, 'O', 'K'};
    EXPECT_TRUE(exchange_data(env, alice, alice_conn_id, bob, bob_conn_id, message));
}

TEST_F(NetCryptoTest, HighPacketCountNonceWrap)
{
    NetCryptoNode alice(env, 33445, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);
    NetCryptoNode bob(env, 33446, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);

    int alice_conn_id = alice.connect_to(bob);
    ASSERT_NE(alice_conn_id, -1);

    int bob_conn_id = -1;
    ASSERT_TRUE(wait_for_connection(env, alice, alice_conn_id, bob, bob_conn_id));

    EXPECT_TRUE(alice.is_noise_enabled(alice_conn_id));
    EXPECT_TRUE(bob.is_noise_enabled(bob_conn_id));

    // Send many small packets to exercise the 2-byte nonce counter well past
    // DATA_NUM_THRESHOLD (21845) and past the buffer size (32768), verifying
    // that nonce management and buffer cycling work correctly under sustained
    // high-throughput transfer.
    constexpr int kTargetPackets = 34000;
    int packets_sent = 0;
    std::vector<std::uint8_t> small_msg = {160, 'X'};

    auto start = env.clock().current_time_ms();
    while (packets_sent < kTargetPackets && (env.clock().current_time_ms() - start) < 600000) {
        // Try to send as many packets as the buffer allows
        bool sent_any = false;
        while (packets_sent < kTargetPackets && alice.send_data(alice_conn_id, small_msg)) {
            ++packets_sent;
            sent_any = true;
        }

        // Poll to drain buffers and advance time.
        // When buffer is full, poll more aggressively to drain it.
        int drain_rounds = sent_any ? 5 : 20;
        for (int i = 0; i < drain_rounds; ++i) {
            alice.poll();
            bob.poll();
            env.advance_time(5);
        }
    }

    ASSERT_GE(packets_sent, kTargetPackets) << "Should have sent at least " << kTargetPackets
                                            << " packets (sent " << packets_sent << ")";

    // Connection must still be alive.
    ASSERT_TRUE(alice.is_connected(alice_conn_id))
        << "Alice connection should still be alive after high packet count";
    ASSERT_TRUE(bob.is_connected(bob_conn_id))
        << "Bob connection should still be alive after high packet count";

    // Drain buffered packets before the final exchange. The congestion control
    // rate-limits sending, so we need significant simulated time.
    std::vector<std::uint8_t> final_msg = {160, 'F', 'i', 'n', 'a', 'l'};
    bool final_ok = false;
    auto drain_start = env.clock().current_time_ms();
    while ((env.clock().current_time_ms() - drain_start) < 120000) {
        alice.poll();
        bob.poll();
        env.advance_time(50);

        // Try the final exchange once the buffer has drained enough.
        if (!final_ok && alice.send_data(alice_conn_id, final_msg)) {
            // Send succeeded, now wait for delivery.
            for (int i = 0; i < 200; ++i) {
                alice.poll();
                bob.poll();
                env.advance_time(10);
                const Messages &received = bob.received(bob_conn_id);
                if (!received.empty() && received.back() == final_msg) {
                    final_ok = true;
                    break;
                }
            }
        }
        if (final_ok) {
            break;
        }
    }

    EXPECT_TRUE(final_ok) << "Data exchange should succeed after high packet count";
}

// --- Noise IK Handshake Regression & Edge Case Tests ---

// Regression test for the bug where handle_noise_hs returned 0 in the
// "stay initiator" simultaneous open path (bob_pk > alice_pk) without
// populating dht_public_key, leading to use of uninitialized stack data.
TEST_F(NetCryptoTest, SimultaneousOpenStayInitiatorCompletes)
{
    NetCryptoNode alice(env, 33445, CRYPTO_HANDSHAKE_MODE_NOISE_ONLY);
    NetCryptoNode bob(env, 33446, CRYPTO_HANDSHAKE_MODE_NOISE_ONLY);

    // Force bob_pk > alice_pk so bob takes the "stay initiator, ignore packet"
    // path during simultaneous open.
    std::uint8_t sk_a[CRYPTO_SECRET_KEY_SIZE];
    std::uint8_t sk_b[CRYPTO_SECRET_KEY_SIZE];
    std::memset(sk_a, 1, CRYPTO_SECRET_KEY_SIZE);
    std::memset(sk_b, 2, CRYPTO_SECRET_KEY_SIZE);

    load_secret_key(alice.get_net_crypto(), sk_a);
    load_secret_key(bob.get_net_crypto(), sk_b);

    // Ensure bob_pk > alice_pk; swap if needed.
    if (std::memcmp(bob.real_public_key(), alice.real_public_key(), CRYPTO_PUBLIC_KEY_SIZE) <= 0) {
        load_secret_key(alice.get_net_crypto(), sk_b);
        load_secret_key(bob.get_net_crypto(), sk_a);
    }
    ASSERT_GT(
        std::memcmp(bob.real_public_key(), alice.real_public_key(), CRYPTO_PUBLIC_KEY_SIZE), 0)
        << "Test setup error: bob_pk must be greater than alice_pk";

    // Both sides initiate simultaneously
    int alice_conn_id = alice.connect_to(bob);
    int bob_conn_id_init = bob.connect_to(alice);
    ASSERT_NE(alice_conn_id, -1);
    ASSERT_NE(bob_conn_id_init, -1);

    // Wait for connection with extended timeout for simultaneous open
    auto start = env.clock().current_time_ms();
    bool connected = false;
    int bob_conn_id = -1;
    while ((env.clock().current_time_ms() - start) < 10000) {
        alice.poll();
        bob.poll();
        env.advance_time(10);

        if (alice.is_connected(alice_conn_id)) {
            if (bob.is_connected(bob_conn_id_init)) {
                bob_conn_id = bob_conn_id_init;
                connected = true;
                break;
            }
            int bob_accepted = bob.get_connection_id_by_pk(alice.real_public_key());
            if (bob_accepted != -1 && bob.is_connected(bob_accepted)) {
                bob_conn_id = bob_accepted;
                connected = true;
                break;
            }
        }
    }

    ASSERT_TRUE(connected) << "Simultaneous open with bob_pk > alice_pk should succeed";

    // Must use Noise
    EXPECT_TRUE(alice.is_noise_enabled(alice_conn_id));
    EXPECT_TRUE(bob.is_noise_enabled(bob_conn_id));

    // Bidirectional data exchange
    std::vector<std::uint8_t> msg_ab = {160, 'S', 't', 'a', 'y'};
    EXPECT_TRUE(exchange_data(env, alice, alice_conn_id, bob, bob_conn_id, msg_ab));

    std::vector<std::uint8_t> msg_ba = {160, 'I', 'n', 'i', 't'};
    EXPECT_TRUE(exchange_data(env, bob, bob_conn_id, alice, alice_conn_id, msg_ba));
}

// NOISE_ONLY simultaneous open with random keys (non-deterministic role).
// Existing simultaneous open tests use NOISE_BOTH; this verifies NOISE_ONLY.
TEST_F(NetCryptoTest, NoiseOnlySimultaneousOpen)
{
    NetCryptoNode alice(env, 33445, CRYPTO_HANDSHAKE_MODE_NOISE_ONLY);
    NetCryptoNode bob(env, 33446, CRYPTO_HANDSHAKE_MODE_NOISE_ONLY);

    // Both sides initiate simultaneously
    int alice_conn_id = alice.connect_to(bob);
    int bob_conn_id_init = bob.connect_to(alice);
    ASSERT_NE(alice_conn_id, -1);
    ASSERT_NE(bob_conn_id_init, -1);

    // Wait for connection
    auto start = env.clock().current_time_ms();
    bool connected = false;
    int bob_conn_id = -1;
    while ((env.clock().current_time_ms() - start) < 10000) {
        alice.poll();
        bob.poll();
        env.advance_time(10);

        if (alice.is_connected(alice_conn_id)) {
            if (bob.is_connected(bob_conn_id_init)) {
                bob_conn_id = bob_conn_id_init;
                connected = true;
                break;
            }
            int bob_accepted = bob.get_connection_id_by_pk(alice.real_public_key());
            if (bob_accepted != -1 && bob.is_connected(bob_accepted)) {
                bob_conn_id = bob_accepted;
                connected = true;
                break;
            }
        }
    }

    ASSERT_TRUE(connected) << "NOISE_ONLY simultaneous open should succeed";

    EXPECT_TRUE(alice.is_noise_enabled(alice_conn_id));
    EXPECT_TRUE(bob.is_noise_enabled(bob_conn_id));

    // Data exchange
    std::vector<std::uint8_t> msg_ab = {160, 'N', 'O', 's', 'i', 'm'};
    EXPECT_TRUE(exchange_data(env, alice, alice_conn_id, bob, bob_conn_id, msg_ab));

    std::vector<std::uint8_t> msg_ba = {160, 'N', 'O', 'b', 'a'};
    EXPECT_TRUE(exchange_data(env, bob, bob_conn_id, alice, alice_conn_id, msg_ba));
}

// Flipping a byte in the Noise HS encrypted payload simulates AEAD authentication
// failure (wrong peer identity or packet tampering). The receiver rejects the
// corrupted packet, but Noise state survives for retransmission.
TEST_F(NetCryptoTest, NoiseHandshakeCorruptedPayloadRejected)
{
    // Declare before nodes so it outlives them (filter is invoked during destruction).
    bool corrupted = false;

    NetCryptoNode alice(env, 33445, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);
    NetCryptoNode bob(env, 33446, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);

    // Flip a byte in the first Noise HS encrypted payload arriving at Bob.
    // Offset 200 is past the cookie, ephemeral key and encrypted static key.
    env.simulation().net().add_filter([&](tox::test::Packet &p) {
        if (!corrupted && p.data.size() > 200 && p.data[0] == NET_PACKET_CRYPTO_NOISE_HS
            && net_ntohs(p.to.port) == 33446) {
            p.data[200] ^= 0xFF;
            corrupted = true;
        }
        return true;
    });

    int alice_conn_id = alice.connect_to(bob);
    ASSERT_NE(alice_conn_id, -1);

    int bob_conn_id = -1;
    ASSERT_TRUE(wait_for_connection(env, alice, alice_conn_id, bob, bob_conn_id, 10000))
        << "Connection should succeed via retransmission after corrupted handshake";
    EXPECT_TRUE(corrupted) << "Filter should have corrupted a handshake packet";

    EXPECT_TRUE(alice.is_noise_enabled(alice_conn_id));
    EXPECT_TRUE(bob.is_noise_enabled(bob_conn_id));

    std::vector<std::uint8_t> message = {160, 'A', 'E', 'A', 'D'};
    EXPECT_TRUE(exchange_data(env, alice, alice_conn_id, bob, bob_conn_id, message));
}

// After handshake completes and noise_split_and_cleanup destroys handshake
// state, a replayed Noise HS packet should be rejected without disrupting the
// established connection.
TEST_F(NetCryptoTest, NoiseHandshakeReplayAfterCompletion)
{
    // Declare before nodes so they outlive them (filter is invoked during destruction).
    std::vector<std::uint8_t> saved_hs_data;
    IP_Port saved_to{};
    IP_Port saved_from{};

    NetCryptoNode alice(env, 33445, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);
    NetCryptoNode bob(env, 33446, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);

    // Capture a copy of a Noise HS packet seen on the wire.
    env.simulation().net().add_filter([&](tox::test::Packet &p) {
        if (saved_hs_data.empty() && p.data.size() > 0 && p.data[0] == NET_PACKET_CRYPTO_NOISE_HS) {
            saved_hs_data = p.data;
            saved_to = p.to;
            saved_from = p.from;
        }
        return true;
    });

    int alice_conn_id = alice.connect_to(bob);
    ASSERT_NE(alice_conn_id, -1);

    int bob_conn_id = -1;
    ASSERT_TRUE(wait_for_connection(env, alice, alice_conn_id, bob, bob_conn_id));
    ASSERT_FALSE(saved_hs_data.empty()) << "Should have captured a Noise HS packet";

    // Re-inject the saved handshake packet after the connection is established.
    tox::test::Packet replay{};
    replay.to = saved_to;
    replay.from = saved_from;
    replay.data = saved_hs_data;
    env.simulation().net().send_packet(replay);

    // Poll for a bit to ensure the replayed packet is processed.
    auto start = env.clock().current_time_ms();
    while ((env.clock().current_time_ms() - start) < 2000) {
        alice.poll();
        bob.poll();
        env.advance_time(10);
    }

    // Connection must remain established.
    EXPECT_TRUE(alice.is_connected(alice_conn_id))
        << "Replayed HS packet must not disrupt established connection";
    EXPECT_TRUE(bob.is_connected(bob_conn_id))
        << "Replayed HS packet must not disrupt established connection";

    // Data exchange still works.
    std::vector<std::uint8_t> message = {160, 'R', 'p', 'l', 'y'};
    EXPECT_TRUE(exchange_data(env, alice, alice_conn_id, bob, bob_conn_id, message));
}

// A NOISE_ONLY node receiving a legacy handshake packet should reject it
// without corrupting its Noise state. The connection succeeds via
// retransmission of the real Noise HS.
TEST_F(NetCryptoTest, NoiseOnlyStateIntactAfterLegacyPacket)
{
    // Declare before nodes so it outlives them (filter is invoked during destruction).
    bool replaced = false;

    NetCryptoNode alice(env, 33445, CRYPTO_HANDSHAKE_MODE_NOISE_ONLY);
    NetCryptoNode bob(env, 33446, CRYPTO_HANDSHAKE_MODE_NOISE_ONLY);

    // Replace the first Noise HS packet arriving at Bob with a legacy-type
    // packet of correct legacy handshake length.
    env.simulation().net().add_filter([&](tox::test::Packet &p) {
        if (!replaced && p.data.size() > 0 && p.data[0] == NET_PACKET_CRYPTO_NOISE_HS
            && net_ntohs(p.to.port) == 33446) {
            p.data.assign(kLegacyHandshakePacketLength, 0xCC);
            p.data[0] = NET_PACKET_CRYPTO_HS;
            replaced = true;
        }
        return true;
    });

    int alice_conn_id = alice.connect_to(bob);
    ASSERT_NE(alice_conn_id, -1);

    int bob_conn_id = -1;
    ASSERT_TRUE(wait_for_connection(env, alice, alice_conn_id, bob, bob_conn_id, 10000))
        << "NOISE_ONLY should recover via retransmission after receiving legacy packet";
    EXPECT_TRUE(replaced) << "Filter should have replaced a Noise HS with legacy packet";

    // Both sides must still be using Noise (not downgraded)
    EXPECT_TRUE(alice.is_noise_enabled(alice_conn_id));
    EXPECT_TRUE(bob.is_noise_enabled(bob_conn_id));

    // Data exchange works
    std::vector<std::uint8_t> message = {160, 'N', 'O', 'l', 'g'};
    EXPECT_TRUE(exchange_data(env, alice, alice_conn_id, bob, bob_conn_id, message));
}

// --- Parameterised reconnect test (all compatible mode pairs) ---

using ModePair = std::pair<Crypto_Handshake_Mode, Crypto_Handshake_Mode>;

class NetCryptoReconnectTest : public ::testing::TestWithParam<ModePair> {
protected:
    SimulatedEnvironment env{12345};
};

static const char *mode_name(Crypto_Handshake_Mode m)
{
    switch (m) {
    case CRYPTO_HANDSHAKE_MODE_NOISE_ONLY:
        return "NoiseOnly";
    case CRYPTO_HANDSHAKE_MODE_NOISE_BOTH:
        return "NoiseBoth";
    case CRYPTO_HANDSHAKE_MODE_LEGACY_ONLY:
        return "LegacyOnly";
    }
    return "Unknown";
}

// After total packet loss (simulating extreme network outage), a new
// handshake must succeed and data exchange must resume normally.
//
// Note: net_crypto does not currently time out established connections
// (TODO in net_crypto.c). This test verifies the reconnect path by
// simulating the outage as a blackout period, then killing both connections
// and starting a new one, as the upper layer (friend_connection) would. Without
// the kill, connecting again would only return the old connection.
TEST_P(NetCryptoReconnectTest, ReconnectAfterExtremePacketLoss)
{
    const auto [alice_mode, bob_mode] = GetParam();
    bool blackout = false;

    NetCryptoNode alice(env, 33445, alice_mode);
    NetCryptoNode bob(env, 33446, bob_mode);

    // Drop all packets while blackout is active.
    env.simulation().net().add_filter([&](tox::test::Packet & /*p*/) { return !blackout; });

    int alice_conn_id = alice.connect_to(bob);
    ASSERT_NE(alice_conn_id, -1);

    int bob_conn_id = -1;
    ASSERT_TRUE(wait_for_connection(env, alice, alice_conn_id, bob, bob_conn_id, 15000))
        << "Initial connection should establish before blackout";

    // Simulate a total network outage for 5 seconds.
    blackout = true;
    for (int i = 0; i < 50; ++i) {
        alice.poll();
        bob.poll();
        env.advance_time(100);
    }
    blackout = false;

    // Reconnect on the restored network (as the upper layer would do).
    ASSERT_EQ(crypto_kill(alice.get_net_crypto(), alice_conn_id), 0);
    ASSERT_EQ(crypto_kill(bob.get_net_crypto(), bob_conn_id), 0);
    alice_conn_id = alice.connect_to(bob);
    ASSERT_NE(alice_conn_id, -1);
    ASSERT_FALSE(alice.is_connected(alice_conn_id)) << "Reconnecting must start a new handshake";

    bob_conn_id = -1;
    ASSERT_TRUE(wait_for_connection(env, alice, alice_conn_id, bob, bob_conn_id, 15000))
        << "Reconnection should succeed after packet loss cleared";

    std::vector<std::uint8_t> message = {160, 'R', 'e', 'c', 'o', 'n'};
    EXPECT_TRUE(exchange_data(env, alice, alice_conn_id, bob, bob_conn_id, message))
        << "Data exchange should work on reconnected session";
}

INSTANTIATE_TEST_SUITE_P(AllCompatiblePairs, NetCryptoReconnectTest,
    ::testing::Values(
        // Both Noise-only
        ModePair{CRYPTO_HANDSHAKE_MODE_NOISE_ONLY, CRYPTO_HANDSHAKE_MODE_NOISE_ONLY},
        // Noise-only with BOTH (negotiates Noise)
        ModePair{CRYPTO_HANDSHAKE_MODE_NOISE_ONLY, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH},
        ModePair{CRYPTO_HANDSHAKE_MODE_NOISE_BOTH, CRYPTO_HANDSHAKE_MODE_NOISE_ONLY},
        // Both BOTH
        ModePair{CRYPTO_HANDSHAKE_MODE_NOISE_BOTH, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH},
        // BOTH initiating one-way to legacy-only (falls back after half the retry budget)
        ModePair{CRYPTO_HANDSHAKE_MODE_NOISE_BOTH, CRYPTO_HANDSHAKE_MODE_LEGACY_ONLY},
        // Legacy-only initiating to BOTH (BOTH accepts legacy)
        ModePair{CRYPTO_HANDSHAKE_MODE_LEGACY_ONLY, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH},
        // Both legacy-only
        ModePair{CRYPTO_HANDSHAKE_MODE_LEGACY_ONLY, CRYPTO_HANDSHAKE_MODE_LEGACY_ONLY}),
    [](const ::testing::TestParamInfo<ModePair> &param_info) {
        std::string name = mode_name(param_info.param.first);
        name += "_";
        name += mode_name(param_info.param.second);
        return name;
    });

TEST_F(NetCryptoTest, NoiseHandshakeResponderReplyDropRecovers)
{
    bool dropped = false;

    NetCryptoNode alice(env, 33445, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);
    NetCryptoNode bob(env, 33446, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);

    env.simulation().net().add_filter([&](tox::test::Packet &p) {
        if (!dropped && p.data.size() > 0 && p.data[0] == NET_PACKET_CRYPTO_NOISE_HS
            && net_ntohs(p.to.port) == 33445) {
            dropped = true;
            return false;
        }
        return true;
    });

    int alice_conn_id = alice.connect_to(bob);
    ASSERT_NE(alice_conn_id, -1);

    int bob_conn_id = -1;
    ASSERT_TRUE(wait_for_connection(env, alice, alice_conn_id, bob, bob_conn_id, 15000))
        << "Connection must recover after responder reply is dropped";
    EXPECT_TRUE(dropped);

    std::vector<std::uint8_t> message = {160, 'R', 'p', 'D', 'r', 'p'};
    EXPECT_TRUE(exchange_data(env, alice, alice_conn_id, bob, bob_conn_id, message));
}

TEST_F(NetCryptoTest, NoiseHandshakeInitiatorReplayBeforeCompletion)
{
    std::vector<std::uint8_t> saved;
    IP_Port saved_to{};
    IP_Port saved_from{};
    bool injected = false;

    NetCryptoNode alice(env, 33445, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);
    NetCryptoNode bob(env, 33446, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);

    env.simulation().net().add_filter([&](tox::test::Packet &p) {
        if (saved.empty() && p.data.size() > 0 && p.data[0] == NET_PACKET_CRYPTO_NOISE_HS
            && net_ntohs(p.to.port) == 33446) {
            saved = p.data;
            saved_to = p.to;
            saved_from = p.from;
        }
        return true;
    });

    int alice_conn_id = alice.connect_to(bob);
    ASSERT_NE(alice_conn_id, -1);

    auto start = env.clock().current_time_ms();
    while ((env.clock().current_time_ms() - start) < 200) {
        alice.poll();
        bob.poll();
        env.advance_time(5);
        if (!injected && !saved.empty()) {
            tox::test::Packet replay{};
            replay.to = saved_to;
            replay.from = saved_from;
            replay.data = saved;
            env.simulation().net().send_packet(replay);
            injected = true;
        }
    }
    ASSERT_TRUE(injected) << "Should have captured + replayed initiator HS";

    int bob_conn_id = -1;
    ASSERT_TRUE(wait_for_connection(env, alice, alice_conn_id, bob, bob_conn_id, 10000))
        << "Replay during handshake must not break completion";
    EXPECT_TRUE(alice.is_noise_enabled(alice_conn_id));
    EXPECT_TRUE(bob.is_noise_enabled(bob_conn_id));

    std::vector<std::uint8_t> message = {160, 'R', 'p', 'l', 'y'};
    EXPECT_TRUE(exchange_data(env, alice, alice_conn_id, bob, bob_conn_id, message));
}

class NoiseHandshakeTamperTest : public ::testing::TestWithParam<std::size_t> {
protected:
    SimulatedEnvironment env{12345};
};

TEST_P(NoiseHandshakeTamperTest, ByteFlipRejectedAndRecovers)
{
    const std::size_t offset = GetParam();
    bool tampered = false;

    NetCryptoNode alice(env, 33445, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);
    NetCryptoNode bob(env, 33446, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);

    env.simulation().net().add_filter([&](tox::test::Packet &p) {
        if (!tampered && p.data.size() > offset && p.data[0] == NET_PACKET_CRYPTO_NOISE_HS
            && net_ntohs(p.to.port) == 33446) {
            p.data[offset] ^= 0xFF;
            tampered = true;
        }
        return true;
    });

    int alice_conn_id = alice.connect_to(bob);
    ASSERT_NE(alice_conn_id, -1);

    int bob_conn_id = -1;
    ASSERT_TRUE(wait_for_connection(env, alice, alice_conn_id, bob, bob_conn_id, 15000))
        << "Tampered handshake at offset " << offset << " should recover via retransmission";
    EXPECT_TRUE(tampered);
    EXPECT_TRUE(alice.is_noise_enabled(alice_conn_id));
    EXPECT_TRUE(bob.is_noise_enabled(bob_conn_id));
}

INSTANTIATE_TEST_SUITE_P(EachRegion, NoiseHandshakeTamperTest,
    ::testing::Values(std::size_t{4},  // responder cookie region (offset 2-113)
        std::size_t{120},  // ephemeral region (offset 114-145)
        std::size_t{160},  // encrypted static region (offset 146-193)
        std::size_t{250}  // encrypted payload region (offset 194+)
        ));

TEST_F(NetCryptoTest, NoiseInitiatorSurvivesGarbageInitiatorLengthPacket)
{
    // Declare before nodes so it outlives them (filter is invoked during destruction).
    bool injected = false;

    NetCryptoNode alice(env, 33445, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);
    NetCryptoNode bob(env, 33446, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);

    // Attack only triggers when initiator_pk < peer_pk (cmp<0 branch in dispatcher).
    const bool alice_lower
        = std::memcmp(alice.real_public_key(), bob.real_public_key(), CRYPTO_PUBLIC_KEY_SIZE) < 0;
    NetCryptoNode &victim = alice_lower ? alice : bob;
    NetCryptoNode &peer = alice_lower ? bob : alice;
    const std::uint16_t victim_port = alice_lower ? 33445 : 33446;

    constexpr std::size_t kNoiseInitLen = 1 + 1 + kCookieLength + CRYPTO_PUBLIC_KEY_SIZE
        + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_MAC_SIZE + kCookieLength + CRYPTO_MAC_SIZE;

    env.simulation().net().add_filter([this, &injected, victim_port](tox::test::Packet &p) {
        if (!injected && p.data.size() > 0 && p.data[0] == NET_PACKET_CRYPTO_NOISE_HS
            && net_ntohs(p.from.port) == victim_port) {
            tox::test::Packet attack{};
            attack.from = p.to;
            attack.to = p.from;
            attack.data.assign(kNoiseInitLen, 0xCC);
            attack.data[0] = NET_PACKET_CRYPTO_NOISE_HS;
            attack.data[1] = 0x01;
            env.simulation().net().send_packet(attack);
            injected = true;
        }
        return true;
    });

    int victim_conn_id = victim.connect_to(peer);
    ASSERT_NE(victim_conn_id, -1);

    int peer_conn_id = -1;
    EXPECT_TRUE(wait_for_connection(env, victim, victim_conn_id, peer, peer_conn_id, 10000))
        << "Initiator must not be bricked by one garbage initiator-length packet";
    EXPECT_TRUE(injected) << "Filter should have seen a NOISE_HS from victim";
}

TEST_F(NetCryptoTest, NoiseInitiatorSurvivesGarbageResponderLengthPacket)
{
    // Declare before nodes so it outlives them (filter is invoked during destruction).
    bool replaced = false;

    NetCryptoNode alice(env, 33445, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);
    NetCryptoNode bob(env, 33446, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);

    // Bob's first reply turns into garbage, so only his resent reply can work.
    env.simulation().net().add_filter([&](tox::test::Packet &p) {
        if (!replaced && p.data.size() > 2 && p.data[0] == NET_PACKET_CRYPTO_NOISE_HS
            && net_ntohs(p.to.port) == 33445) {
            std::fill(p.data.begin() + 2, p.data.end(), 0xCC);
            replaced = true;
        }
        return true;
    });

    int alice_conn_id = alice.connect_to(bob);
    ASSERT_NE(alice_conn_id, -1);

    int bob_conn_id = -1;
    EXPECT_TRUE(wait_for_connection(env, alice, alice_conn_id, bob, bob_conn_id, 10000))
        << "Initiator must not be bricked by one garbage responder-length packet";
    EXPECT_TRUE(replaced);
}

// Mallory sends her own initiator packet from Alice's address to Bob, who has
// the lower key and so would take the responder role for Alice.
TEST_F(NetCryptoTest, InitiatorPacketFromAnotherPeerIsRejected)
{
    NetCryptoNode alice(env, 33445, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);
    NetCryptoNode bob(env, 33446, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);
    NetCryptoNode mallory(env, 33447, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);

    std::uint8_t sk_a[CRYPTO_SECRET_KEY_SIZE];
    std::uint8_t sk_b[CRYPTO_SECRET_KEY_SIZE];
    std::memset(sk_a, 1, CRYPTO_SECRET_KEY_SIZE);
    std::memset(sk_b, 2, CRYPTO_SECRET_KEY_SIZE);
    load_secret_key(alice.get_net_crypto(), sk_a);
    load_secret_key(bob.get_net_crypto(), sk_b);
    if (std::memcmp(bob.real_public_key(), alice.real_public_key(), CRYPTO_PUBLIC_KEY_SIZE) >= 0) {
        load_secret_key(alice.get_net_crypto(), sk_b);
        load_secret_key(bob.get_net_crypto(), sk_a);
    }

    const IP_Port alice_addr = alice.get_ip_port();
    const IP_Port bob_addr = bob.get_ip_port();
    const IP_Port mallory_addr = mallory.get_ip_port();
    env.simulation().net().add_filter([alice_addr, bob_addr, mallory_addr](tox::test::Packet &p) {
        if (ipport_equal(&p.from, &mallory_addr) && ipport_equal(&p.to, &bob_addr)
            && !p.data.empty() && p.data[0] == NET_PACKET_CRYPTO_NOISE_HS) {
            p.from = alice_addr;
        }
        return true;
    });

    const int bob_conn_id = bob.connect_to(alice);
    ASSERT_NE(bob_conn_id, -1);

    bool dht_key_changed = false;
    nc_dht_pk_callback(
        bob.get_net_crypto(), bob_conn_id,
        [](void *_Nonnull obj, std::int32_t, const std::uint8_t *_Nonnull, void *_Nullable) {
            *static_cast<bool *>(obj) = true;
        },
        &dht_key_changed, 0);

    ASSERT_NE(mallory.connect_to(bob), -1);

    // Alice is offline.
    auto start = env.clock().current_time_ms();
    while ((env.clock().current_time_ms() - start) < 3000) {
        bob.poll();
        mallory.poll();
        env.advance_time(10);
    }

    EXPECT_FALSE(dht_key_changed) << "Mallory changed Alice's DHT key on Bob's side";
}

// Anyone who saw a legacy handshake can send it again from anywhere for as long
// as its cookie is valid.
TEST_F(NetCryptoTest, ReplayedLegacyHandshakeDoesNotResetConnection)
{
    std::vector<std::uint8_t> captured;

    NetCryptoNode alice(env, 33445, CRYPTO_HANDSHAKE_MODE_LEGACY_ONLY);
    NetCryptoNode bob(env, 33446, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);
    NetCryptoNode mallory(env, 33447, CRYPTO_HANDSHAKE_MODE_LEGACY_ONLY);

    const IP_Port alice_addr = alice.get_ip_port();
    env.simulation().net().add_filter([&captured, alice_addr](tox::test::Packet &p) {
        if (captured.empty() && ipport_equal(&p.from, &alice_addr) && !p.data.empty()
            && p.data[0] == NET_PACKET_CRYPTO_HS) {
            captured = p.data;
        }
        return true;
    });

    const int alice_conn_id = alice.connect_to(bob);
    ASSERT_NE(alice_conn_id, -1);
    int bob_conn_id = -1;
    ASSERT_TRUE(wait_for_connection(env, alice, alice_conn_id, bob, bob_conn_id));
    ASSERT_FALSE(captured.empty());

    mallory.send_direct_packet(bob.get_ip_port(), captured);

    std::vector<std::uint8_t> message = {160, 'S', 't', 'i', 'l', 'l'};
    EXPECT_TRUE(exchange_data(env, alice, alice_conn_id, bob, bob_conn_id, message));
}

// Alice restarts her connection while Bob still waits for her to confirm the
// old one. Bob must take her new keys rather than wait for his side to time out.
TEST_F(NetCryptoTest, LegacyPeerCanRestartBeforeConfirming)
{
    bool hold_bob_handshakes = true;

    NetCryptoNode alice(env, 33445, CRYPTO_HANDSHAKE_MODE_LEGACY_ONLY);
    NetCryptoNode bob(env, 33446, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);

    const IP_Port bob_addr = bob.get_ip_port();
    env.simulation().net().add_filter([&hold_bob_handshakes, bob_addr](tox::test::Packet &p) {
        return !(hold_bob_handshakes && ipport_equal(&p.from, &bob_addr) && !p.data.empty()
            && p.data[0] == NET_PACKET_CRYPTO_HS);
    });

    const int old_conn_id = alice.connect_to(bob);
    ASSERT_NE(old_conn_id, -1);

    auto start = env.clock().current_time_ms();
    while ((env.clock().current_time_ms() - start) < 1000
        && bob.get_connection_id_by_pk(alice.real_public_key()) == -1) {
        alice.poll();
        bob.poll();
        env.advance_time(10);
    }
    const int bob_conn_id = bob.get_connection_id_by_pk(alice.real_public_key());
    ASSERT_NE(bob_conn_id, -1);

    ASSERT_EQ(crypto_kill(alice.get_net_crypto(), old_conn_id), 0);
    const int alice_conn_id = alice.connect_to(bob);
    ASSERT_NE(alice_conn_id, -1);

    // Let Alice's new handshake reach Bob before his get through.
    start = env.clock().current_time_ms();
    while ((env.clock().current_time_ms() - start) < 500) {
        alice.poll();
        bob.poll();
        env.advance_time(10);
    }
    hold_bob_handshakes = false;

    start = env.clock().current_time_ms();
    while ((env.clock().current_time_ms() - start) < 2000
        && !(alice.is_connected(alice_conn_id) && bob.is_connected(bob_conn_id))) {
        alice.poll();
        bob.poll();
        env.advance_time(10);
    }

    EXPECT_TRUE(alice.is_connected(alice_conn_id));
    EXPECT_TRUE(bob.is_connected(bob_conn_id));
}

// Mallory sends an initiator-length packet from Bob's address to Alice, who has
// the higher key and so ignores it without reading it. That isn't hearing from
// Bob, so it mustn't make his address look alive.
TEST_F(NetCryptoTest, IgnoredInitiatorPacketDoesNotMarkAddressAlive)
{
    NetCryptoNode node_a(env, 33445, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);
    NetCryptoNode node_b(env, 33446, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);
    const bool a_higher
        = std::memcmp(node_a.real_public_key(), node_b.real_public_key(), CRYPTO_PUBLIC_KEY_SIZE)
        > 0;
    NetCryptoNode &alice = a_higher ? node_a : node_b;
    NetCryptoNode &bob = a_higher ? node_b : node_a;

    // Bob is gone: nothing reaches him.
    const IP_Port bob_addr = bob.get_ip_port();
    env.simulation().net().add_filter(
        [bob_addr](tox::test::Packet &p) { return !ipport_equal(&p.to, &bob_addr); });

    const int conn_id = new_crypto_connection(
        alice.get_net_crypto(), bob.real_public_key(), bob.dht_public_key());
    ASSERT_NE(conn_id, -1);
    ASSERT_EQ(set_direct_ip_port(alice.get_net_crypto(), conn_id, &bob_addr, false), 0);
    alice.poll();

    constexpr std::size_t kNoiseInitLen = 1 + 1 + kCookieLength + CRYPTO_PUBLIC_KEY_SIZE
        + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_MAC_SIZE + kCookieLength + CRYPTO_MAC_SIZE;
    tox::test::Packet forged{};
    forged.from = bob_addr;
    forged.to = alice.get_ip_port();
    forged.data.assign(kNoiseInitLen, 0xCC);
    forged.data[0] = NET_PACKET_CRYPTO_NOISE_HS;
    forged.data[1] = 0x01;
    env.simulation().net().send_packet(forged);

    for (int i = 0; i < 5; ++i) {
        alice.poll();
        env.advance_time(10);
    }

    bool direct = true;
    ASSERT_TRUE(crypto_connection_status(alice.get_net_crypto(), conn_id, &direct, nullptr));
    EXPECT_FALSE(direct);
}

// Just before Bob replies, his NAT gives him a new port, so Alice gets the
// reply from an address she doesn't know yet. With no TCP relays, it can only
// come over UDP.
TEST_F(NetCryptoTest, NoiseReplyFromNewPortCompletes)
{
    // Declare before nodes so it outlives them (filter is invoked during destruction).
    bool rebound = false;

    NetCryptoNode alice(env, 33445, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);
    NetCryptoNode bob(env, 33446, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);

    const IP_Port alice_addr = alice.get_ip_port();
    const IP_Port bob_addr = bob.get_ip_port();
    IP_Port nat_addr = bob_addr;
    nat_addr.port = net_htons(net_ntohs(bob_addr.port) + 100);

    env.simulation().net().add_filter(
        [&rebound, alice_addr, bob_addr, nat_addr](tox::test::Packet &p) {
            if (ipport_equal(&p.from, &bob_addr) && ipport_equal(&p.to, &alice_addr)) {
                rebound = rebound || (!p.data.empty() && p.data[0] == NET_PACKET_CRYPTO_NOISE_HS);
                if (rebound) {
                    p.from = nat_addr;
                }
            } else if (ipport_equal(&p.to, &nat_addr)) {
                p.to = bob_addr;
            }
            return true;
        });

    const int alice_conn_id = alice.connect_to(bob);
    ASSERT_NE(alice_conn_id, -1);

    int bob_conn_id = -1;
    EXPECT_TRUE(wait_for_connection(env, alice, alice_conn_id, bob, bob_conn_id, 10000));
    EXPECT_TRUE(rebound);
    EXPECT_TRUE(alice.is_noise_enabled(alice_conn_id));
}

// Data packets confirm the connection. Until then, both sides accept handshakes.
TEST_F(NetCryptoTest, OnlyRepliesToOneHandshake)
{
    int handshakes = 0;

    NetCryptoNode alice(env, 33445, CRYPTO_HANDSHAKE_MODE_LEGACY_ONLY);
    NetCryptoNode bob(env, 33446, CRYPTO_HANDSHAKE_MODE_LEGACY_ONLY);

    env.simulation().net().add_filter([&handshakes](tox::test::Packet &p) {
        if (!p.data.empty() && p.data[0] == NET_PACKET_CRYPTO_HS) {
            ++handshakes;
        }
        return p.data.empty() || p.data[0] != NET_PACKET_CRYPTO_DATA;
    });

    ASSERT_NE(alice.connect_to(bob), -1);

    for (int i = 0; i < 50; ++i) {
        alice.poll();
        bob.poll();
        env.advance_time(10);
    }

    EXPECT_EQ(handshakes, 2);
}

class NetCryptoRestartTest : public NetCryptoTest, public ::testing::WithParamInterface<bool> { };

// Bob restarted. He has the same address, but a new DHT key. Alice is still
// trying to connect to the old one.
TEST_P(NetCryptoRestartTest, NoticesNewDhtKey)
{
    int alice_replies = 0;

    NetCryptoNode node_a(env, 33445);
    NetCryptoNode node_b(env, 33446);
    NetCryptoNode old_bob(env, 33447);
    const bool a_higher
        = std::memcmp(node_a.real_public_key(), node_b.real_public_key(), CRYPTO_PUBLIC_KEY_SIZE)
        > 0;
    const bool alice_higher = GetParam();
    NetCryptoNode &alice = a_higher == alice_higher ? node_a : node_b;
    NetCryptoNode &bob = a_higher == alice_higher ? node_b : node_a;

    const IP_Port alice_addr = alice.get_ip_port();
    const IP_Port bob_addr = bob.get_ip_port();
    env.simulation().net().add_filter([&alice_replies, alice_addr](tox::test::Packet &p) {
        if (ipport_equal(&p.from, &alice_addr) && !p.data.empty()
            && p.data[0] == NET_PACKET_CRYPTO_NOISE_HS) {
            ++alice_replies;
        }
        return true;
    });

    const int conn_id = new_crypto_connection(
        alice.get_net_crypto(), bob.real_public_key(), old_bob.dht_public_key());
    ASSERT_NE(conn_id, -1);
    ASSERT_EQ(set_direct_ip_port(alice.get_net_crypto(), conn_id, &bob_addr, false), 0);

    std::vector<std::uint8_t> new_dht_key;
    nc_dht_pk_callback(
        alice.get_net_crypto(), conn_id,
        [](void *_Nonnull obj, std::int32_t, const std::uint8_t *_Nonnull key, void *_Nullable) {
            static_cast<std::vector<std::uint8_t> *>(obj)->assign(
                key, key + CRYPTO_PUBLIC_KEY_SIZE);
        },
        &new_dht_key, 0);

    ASSERT_NE(bob.connect_to(alice), -1);

    for (int i = 0; i < 50; ++i) {
        alice.poll();
        bob.poll();
        env.advance_time(10);
    }

    EXPECT_THAT(
        new_dht_key, ::testing::ElementsAreArray(bob.dht_public_key(), CRYPTO_PUBLIC_KEY_SIZE));
    // Bob would use the keys of a connection that Alice is about to kill.
    EXPECT_EQ(alice_replies, 0);
}

INSTANTIATE_TEST_SUITE_P(HigherKey, NetCryptoRestartTest, ::testing::Bool());

// --- Additional Noise IK Security & Protocol Regression Tests ---

constexpr std::uint8_t kNoiseVersion = 0x01;
constexpr std::size_t kNoisePrologueLen = 1 + kCookieLength;
constexpr std::size_t kNoiseInitiatorLen = 1 + kNoisePrologueLen + CRYPTO_PUBLIC_KEY_SIZE
    + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_MAC_SIZE + kCookieLength + CRYPTO_MAC_SIZE;
constexpr std::size_t kNoiseResponderLen
    = 1 + 1 + CRYPTO_PUBLIC_KEY_SIZE + kCookieLength + CRYPTO_MAC_SIZE;

// Request a cookie from `victim` (using `requester_dht_pk`/`requester_dht_sk` and
// `requester_addr`) for `claimed_id_pk`.
std::vector<std::uint8_t> request_cookie_from(SimulatedEnvironment &env, NetCryptoNode &victim,
    const IP_Port &requester_addr, const std::uint8_t requester_dht_pk[CRYPTO_PUBLIC_KEY_SIZE],
    const std::uint8_t requester_dht_sk[CRYPTO_SECRET_KEY_SIZE],
    const std::uint8_t claimed_id_pk[CRYPTO_PUBLIC_KEY_SIZE], std::uint64_t req_num)
{
    struct CaptureState {
        bool active = true;
        IP_Port victim_addr{};
        IP_Port requester_addr{};
        std::uint64_t req_num = 0;
        std::uint8_t shared_key[CRYPTO_SHARED_KEY_SIZE] = {};
        const Memory *mem = nullptr;
        std::vector<std::uint8_t> cookie;
    };

    auto state = std::make_shared<CaptureState>();
    state->victim_addr = victim.get_ip_port();
    state->requester_addr = requester_addr;
    state->req_num = req_num;
    state->mem = victim.get_memory();
    EXPECT_EQ(encrypt_precompute(victim.dht_public_key(), requester_dht_sk, state->shared_key), 0);

    env.simulation().net().add_filter([state](Packet &p) {
        if (state->active && state->cookie.empty() && ipport_equal(&p.from, &state->victim_addr)
            && ipport_equal(&p.to, &state->requester_addr)
            && p.data.size() == COOKIE_RESPONSE_LENGTH && p.data[0] == NET_PACKET_COOKIE_RESPONSE) {
            const std::vector<std::uint8_t> plain = open(
                state->mem, state->shared_key, p.data, 1, COOKIE_LENGTH + sizeof(std::uint64_t));
            std::uint64_t got_num = 0;
            std::memcpy(&got_num, plain.data() + COOKIE_LENGTH, sizeof(got_num));
            if (got_num == state->req_num) {
                state->cookie.assign(plain.begin(), plain.begin() + COOKIE_LENGTH);
            }
            return false;
        }
        return true;
    });

    std::vector<std::uint8_t> req_plain(COOKIE_REQUEST_PLAIN_LENGTH, 0);
    std::memcpy(req_plain.data(), claimed_id_pk, CRYPTO_PUBLIC_KEY_SIZE);
    std::memcpy(req_plain.data() + CRYPTO_PUBLIC_KEY_SIZE * 2, &req_num, sizeof(req_num));

    std::vector<std::uint8_t> head = {NET_PACKET_COOKIE_REQUEST};
    head.insert(head.end(), requester_dht_pk, requester_dht_pk + CRYPTO_PUBLIC_KEY_SIZE);

    Packet req{};
    req.from = requester_addr;
    req.to = state->victim_addr;
    req.data = seal(state->mem, state->shared_key, head, req_plain);
    env.simulation().net().send_packet(req);

    for (int i = 0; i < 20 && state->cookie.empty(); ++i) {
        victim.poll();
        env.advance_time(10);
    }
    state->active = false;
    return state->cookie;
}

// Craft a 162-byte Noise responder packet exploiting an all-zero initiator
// ephemeral secret ([clamp(0)]*G), using zero secret keys of Bob.
std::vector<std::uint8_t> craft_forged_zero_ephemeral_responder(const Random *rng,
    const std::uint8_t alice_id_pk[CRYPTO_PUBLIC_KEY_SIZE],
    const std::uint8_t bob_id_pk[CRYPTO_PUBLIC_KEY_SIZE],
    const std::uint8_t alice_cookie[COOKIE_LENGTH],
    std::uint8_t out_mallory_send_key[CRYPTO_SYMMETRIC_KEY_SIZE],
    std::uint8_t out_mallory_recv_key[CRYPTO_SYMMETRIC_KEY_SIZE])
{
    Noise_Handshake nh = {};
    EXPECT_EQ(noise_handshake_init(&nh, alice_id_pk, bob_id_pk, true, nullptr, 0), 0);

    std::uint8_t e_m_pk[CRYPTO_PUBLIC_KEY_SIZE];
    std::uint8_t e_m_sk[CRYPTO_SECRET_KEY_SIZE];
    crypto_new_keypair(rng, e_m_pk, e_m_sk);

    const std::uint8_t zero_sk[CRYPTO_SECRET_KEY_SIZE] = {};
    std::uint8_t zero_pk[CRYPTO_PUBLIC_KEY_SIZE] = {};
    crypto_derive_public_key(zero_pk, zero_sk);

    std::vector<std::uint8_t> pkt(kNoiseResponderLen, 0);
    pkt[0] = NET_PACKET_CRYPTO_NOISE_HS;
    pkt[1] = kNoiseVersion;
    std::memcpy(pkt.data() + 2, e_m_pk, CRYPTO_PUBLIC_KEY_SIZE);

    noise_mix_hash(nh.hash, e_m_pk, CRYPTO_PUBLIC_KEY_SIZE);

    std::uint8_t temp_key[CRYPTO_SHARED_KEY_SIZE];
    EXPECT_EQ(noise_mix_key(nh.chaining_key, temp_key, e_m_sk, zero_pk), 0);
    EXPECT_EQ(noise_mix_key(nh.chaining_key, temp_key, e_m_sk, alice_id_pk), 0);
    EXPECT_EQ(noise_encrypt_and_hash(pkt.data() + 2 + CRYPTO_PUBLIC_KEY_SIZE, alice_cookie,
                  COOKIE_LENGTH, temp_key, nh.hash),
        0);

    EXPECT_TRUE(noise_hkdf(out_mallory_recv_key, CRYPTO_SYMMETRIC_KEY_SIZE, out_mallory_send_key,
        CRYPTO_SYMMETRIC_KEY_SIZE, nullptr, 0, nh.chaining_key));
    return pkt;
}

// Build an encrypted Noise transport packet (NET_PACKET_CRYPTO_DATA).
std::vector<std::uint8_t> build_noise_transport_packet(
    const std::uint8_t send_key[CRYPTO_SYMMETRIC_KEY_SIZE],
    std::uint8_t send_nonce[CRYPTO_NONCE_SIZE], std::uint32_t buffer_start, std::uint32_t num,
    const std::vector<std::uint8_t> &payload)
{
    std::vector<std::uint8_t> plain(sizeof(std::uint32_t) * 2 + payload.size());
    const std::uint32_t bs_net = net_htonl(buffer_start);
    const std::uint32_t num_net = net_htonl(num);
    std::memcpy(plain.data(), &bs_net, sizeof(bs_net));
    std::memcpy(plain.data() + sizeof(std::uint32_t), &num_net, sizeof(num_net));
    std::memcpy(plain.data() + sizeof(std::uint32_t) * 2, payload.data(), payload.size());

    std::vector<std::uint8_t> pkt(1 + sizeof(std::uint16_t) + plain.size() + CRYPTO_MAC_SIZE);
    pkt[0] = NET_PACKET_CRYPTO_DATA;
    std::memcpy(pkt.data() + 1, send_nonce + (CRYPTO_NONCE_SIZE - sizeof(std::uint16_t)),
        sizeof(std::uint16_t));

    const int enc_len = encrypt_data_symmetric_xaead(send_key, send_nonce, plain.data(),
        plain.size(), pkt.data() + 1 + sizeof(std::uint16_t), nullptr, 0);
    EXPECT_EQ(enc_len, static_cast<int>(plain.size() + CRYPTO_MAC_SIZE));

    increment_nonce(send_nonce);
    return pkt;
}

// Craft a 322-byte Noise initiator packet (-> e, es, s, ss) using the Noise IK API.
std::vector<std::uint8_t> craft_noise_initiator_packet(const Random *rng,
    const std::uint8_t sender_id_pk[CRYPTO_PUBLIC_KEY_SIZE],
    const std::uint8_t sender_id_sk[CRYPTO_SECRET_KEY_SIZE],
    const std::uint8_t recipient_id_pk[CRYPTO_PUBLIC_KEY_SIZE],
    const std::uint8_t responder_cookie[COOKIE_LENGTH],
    const std::uint8_t payload_cookie[COOKIE_LENGTH])
{
    std::vector<std::uint8_t> pkt(kNoiseInitiatorLen, 0);
    pkt[0] = NET_PACKET_CRYPTO_NOISE_HS;
    pkt[1] = kNoiseVersion;
    std::memcpy(pkt.data() + 2, responder_cookie, COOKIE_LENGTH);

    Noise_Handshake nh = {};
    EXPECT_EQ(noise_handshake_init(
                  &nh, sender_id_pk, recipient_id_pk, true, pkt.data() + 1, kNoisePrologueLen),
        0);

    std::uint8_t e_sk[CRYPTO_SECRET_KEY_SIZE];
    random_bytes(rng, e_sk, sizeof(e_sk));
    EXPECT_EQ(noise_ik_write_initiator(&nh, sender_id_pk, sender_id_sk, e_sk, payload_cookie,
                  COOKIE_LENGTH, pkt.data() + 1 + kNoisePrologueLen),
        0);
    return pkt;
}

// High-level peer impersonation regression test (Noise IK):
// While Alice is in CRYPTO_CONN_COOKIE_REQUESTING (before Msg 1 has been sent and
// while her ephemeral_private is all zeros), an attacker without Bob's static secret
// key must NOT be able to forge a 162-byte Noise responder packet — neither from a
// new port (to hijack Bob's DHT key) nor from Bob's known address (to impersonate
// offline Bob and inject encrypted transport data).
TEST_F(NetCryptoTest, ForgedNoiseResponderBeforeInitiatorSentIsRejected)
{
    NetCryptoNode alice(env, 33445, CRYPTO_HANDSHAKE_MODE_NOISE_ONLY);
    NetCryptoNode bob(env, 33446, CRYPTO_HANDSHAKE_MODE_NOISE_ONLY);
    NetCryptoNode mallory(env, 33447, CRYPTO_HANDSHAKE_MODE_NOISE_ONLY);

    const IP_Port alice_addr = alice.get_ip_port();
    const IP_Port bob_addr = bob.get_ip_port();
    const IP_Port mallory_addr = mallory.get_ip_port();

    // Bob is completely offline; nothing sent to Bob ever reaches him.
    env.simulation().net().add_filter(
        [bob_addr](Packet &p) { return !ipport_equal(&p.to, &bob_addr); });

    const int alice_conn_id = alice.connect_to(bob);
    ASSERT_NE(alice_conn_id, -1);

    bool dht_pk_changed = false;
    ASSERT_EQ(nc_dht_pk_callback(
                  alice.get_net_crypto(), alice_conn_id,
                  [](void *_Nonnull obj, std::int32_t, const std::uint8_t *_Nonnull,
                      void *_Nullable) { *static_cast<bool *>(obj) = true; },
                  &dht_pk_changed, 0),
        0);

    // Let Alice send COOKIE_REQUEST while staying in CRYPTO_CONN_COOKIE_REQUESTING.
    for (int i = 0; i < 5; ++i) {
        alice.poll();
        env.advance_time(10);
    }

    // Vector 1: Mallory gets an Alice-signed cookie for (bob_id_pk, mallory_dht_pk)
    // and sends a forged 162-byte responder packet from Bob's IP on a different port
    // (targeting handle_noise_reply_from_new_port -> dht_pk_callback hijack).
    const std::vector<std::uint8_t> hijack_cookie = request_cookie_from(env, alice, mallory_addr,
        mallory.dht_public_key(), mallory.dht_secret_key(), bob.real_public_key(), 0x1337ULL);
    ASSERT_EQ(hijack_cookie.size(), static_cast<std::size_t>(COOKIE_LENGTH));

    std::uint8_t dummy_send_key[CRYPTO_SYMMETRIC_KEY_SIZE];
    std::uint8_t dummy_recv_key[CRYPTO_SYMMETRIC_KEY_SIZE];
    Packet spoofed_new_port{};
    spoofed_new_port.from = bob_addr;
    spoofed_new_port.from.port = net_htons(net_ntohs(bob_addr.port) + 77);
    spoofed_new_port.to = alice_addr;
    spoofed_new_port.data
        = craft_forged_zero_ephemeral_responder(mallory.get_random(), alice.real_public_key(),
            bob.real_public_key(), hijack_cookie.data(), dummy_send_key, dummy_recv_key);
    env.simulation().net().send_packet(spoofed_new_port);

    for (int i = 0; i < 10; ++i) {
        alice.poll();
        env.advance_time(10);
    }
    EXPECT_FALSE(dht_pk_changed)
        << "Forged responder packet during COOKIE_REQUESTING hijacked Bob's DHT key";
    EXPECT_FALSE(alice.is_connected(alice_conn_id));

    // Vector 2: Even with a cookie matching Bob's DHT key (e.g., if Mallory already
    // became the target DHT key) sent from Bob's exact known address, Alice MUST
    // reject the forged responder packet and subsequent encrypted transport data.
    const std::vector<std::uint8_t> bob_dht_cookie = request_cookie_from(env, alice, mallory_addr,
        bob.dht_public_key(), bob.dht_secret_key(), bob.real_public_key(), 0x1338ULL);
    ASSERT_EQ(bob_dht_cookie.size(), static_cast<std::size_t>(COOKIE_LENGTH));

    std::uint8_t mallory_send_key[CRYPTO_SYMMETRIC_KEY_SIZE];
    std::uint8_t mallory_recv_key[CRYPTO_SYMMETRIC_KEY_SIZE];
    Packet forged_same_port{};
    forged_same_port.from = bob_addr;
    forged_same_port.to = alice_addr;
    forged_same_port.data
        = craft_forged_zero_ephemeral_responder(mallory.get_random(), alice.real_public_key(),
            bob.real_public_key(), bob_dht_cookie.data(), mallory_send_key, mallory_recv_key);
    env.simulation().net().send_packet(forged_same_port);

    for (int i = 0; i < 5; ++i) {
        alice.poll();
        env.advance_time(10);
    }

    std::uint8_t mallory_nonce[CRYPTO_NONCE_SIZE] = {};
    Packet forged_data{};
    forged_data.from = bob_addr;
    forged_data.to = alice_addr;
    forged_data.data = build_noise_transport_packet(
        mallory_send_key, mallory_nonce, 0, 0, {160, 'F', 'o', 'r', 'g', 'e', 'd'});
    env.simulation().net().send_packet(forged_data);

    for (int i = 0; i < 10; ++i) {
        alice.poll();
        env.advance_time(10);
    }

    EXPECT_FALSE(alice.is_connected(alice_conn_id))
        << "Alice established connection to offline Bob from forged Noise responder packet";
    EXPECT_TRUE(alice.received(alice_conn_id).empty())
        << "Alice accepted forged encrypted message as offline Bob";
}

// Default NOISE_BOTH initiator must fall back to legacy after half the retry
// budget when initiating one-way to a LEGACY_ONLY peer.
TEST_F(NetCryptoTest, NoiseBothOneWayInitiatorFallsBackToLegacy)
{
    NetCryptoNode alice(env, 33445, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);
    NetCryptoNode bob(env, 33446, CRYPTO_HANDSHAKE_MODE_LEGACY_ONLY);

    const int alice_conn_id = alice.connect_to(bob);
    ASSERT_NE(alice_conn_id, -1);

    int bob_conn_id = -1;
    ASSERT_TRUE(wait_for_connection(env, alice, alice_conn_id, bob, bob_conn_id, 10000))
        << "NOISE_BOTH one-way initiator should fall back to legacy and connect";

    EXPECT_FALSE(alice.is_noise_enabled(alice_conn_id));
    EXPECT_FALSE(bob.is_noise_enabled(bob_conn_id));

    const std::vector<std::uint8_t> msg_ab = {160, 'F', 'b', 'k', '1'};
    const std::vector<std::uint8_t> msg_ba = {160, 'F', 'b', 'k', '2'};
    EXPECT_TRUE(exchange_data(env, alice, alice_conn_id, bob, bob_conn_id, msg_ab));
    EXPECT_TRUE(exchange_data(env, bob, bob_conn_id, alice, alice_conn_id, msg_ba));
}

// NOISE_ONLY initiator must NEVER fall back to legacy when talking one-way to a
// LEGACY_ONLY peer.
TEST_F(NetCryptoTest, NoiseOnlyOneWayInitiatorNeverFallsBackToLegacy)
{
    int legacy_hs_sent = 0;

    NetCryptoNode alice(env, 33445, CRYPTO_HANDSHAKE_MODE_NOISE_ONLY);
    NetCryptoNode bob(env, 33446, CRYPTO_HANDSHAKE_MODE_LEGACY_ONLY);

    const IP_Port alice_addr = alice.get_ip_port();
    env.simulation().net().add_filter([&legacy_hs_sent, alice_addr](Packet &p) {
        if (ipport_equal(&p.from, &alice_addr) && !p.data.empty()
            && p.data[0] == NET_PACKET_CRYPTO_HS) {
            ++legacy_hs_sent;
        }
        return true;
    });

    const int alice_conn_id = alice.connect_to(bob);
    ASSERT_NE(alice_conn_id, -1);

    const auto start = env.clock().current_time_ms();
    while ((env.clock().current_time_ms() - start) < 12000) {
        alice.poll();
        bob.poll();
        env.advance_time(50);
    }

    EXPECT_FALSE(alice.is_connected(alice_conn_id));
    EXPECT_EQ(bob.get_connection_id_by_pk(alice.real_public_key()), -1);
    EXPECT_EQ(legacy_hs_sent, 0) << "NOISE_ONLY must never send legacy handshake packets";
}

// When two NOISE_BOTH peers initiate simultaneously and handshake packets are
// lost long enough (>4 s) for both to start probing legacy, restoring delivery
// must connect promptly via Noise instead of stalling or downgrading to legacy.
TEST_F(NetCryptoTest, NoiseBothSimultaneousOpenAfterDropoutConnectsViaNoise)
{
    auto drop_handshakes = std::make_shared<bool>(true);
    auto alice_legacy_probes = std::make_shared<int>(0);
    auto bob_legacy_probes = std::make_shared<int>(0);

    NetCryptoNode alice(env, 33445, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);
    NetCryptoNode bob(env, 33446, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);

    const IP_Port alice_addr = alice.get_ip_port();
    const IP_Port bob_addr = bob.get_ip_port();
    env.simulation().net().add_filter(
        [drop_handshakes, alice_legacy_probes, bob_legacy_probes, alice_addr, bob_addr](Packet &p) {
            if (p.data.empty()) {
                return true;
            }
            if (p.data[0] == NET_PACKET_CRYPTO_HS) {
                if (ipport_equal(&p.from, &alice_addr)) {
                    ++*alice_legacy_probes;
                } else if (ipport_equal(&p.from, &bob_addr)) {
                    ++*bob_legacy_probes;
                }
            }
            if (*drop_handshakes
                && (p.data[0] == NET_PACKET_CRYPTO_HS || p.data[0] == NET_PACKET_CRYPTO_NOISE_HS)) {
                return false;
            }
            return true;
        });

    const int alice_conn_id = alice.connect_to(bob);
    const int bob_conn_id = bob.connect_to(alice);
    ASSERT_NE(alice_conn_id, -1);
    ASSERT_NE(bob_conn_id, -1);

    // Let cookies exchange, then drop handshakes for 5 s so both start legacy probes.
    const auto dropout_start = env.clock().current_time_ms();
    while ((env.clock().current_time_ms() - dropout_start) < 5000) {
        alice.poll();
        bob.poll();
        env.advance_time(50);
    }
    ASSERT_GT(*alice_legacy_probes, 0) << "Alice should have started probing legacy";
    ASSERT_GT(*bob_legacy_probes, 0) << "Bob should have started probing legacy";
    ASSERT_FALSE(alice.is_connected(alice_conn_id));
    ASSERT_FALSE(bob.is_connected(bob_conn_id));

    // Restore delivery: both must connect promptly (no ~8 s stall) via Noise.
    *drop_handshakes = false;
    const auto restore_time = env.clock().current_time_ms();
    bool connected = false;
    while ((env.clock().current_time_ms() - restore_time) < 2000) {
        alice.poll();
        bob.poll();
        env.advance_time(10);
        if (alice.is_connected(alice_conn_id) && bob.is_connected(bob_conn_id)) {
            connected = true;
            break;
        }
    }

    ASSERT_TRUE(connected) << "Simultaneous open stalled after legacy probes crossed";
    EXPECT_TRUE(alice.is_noise_enabled(alice_conn_id)) << "Alice downgraded to legacy";
    EXPECT_TRUE(bob.is_noise_enabled(bob_conn_id)) << "Bob downgraded to legacy";

    const std::vector<std::uint8_t> msg_ab = {160, 'N', 'o', 'i', 's', 'e'};
    const std::vector<std::uint8_t> msg_ba = {160, 'O', 'K', '!'};
    EXPECT_TRUE(exchange_data(env, alice, alice_conn_id, bob, bob_conn_id, msg_ab));
    EXPECT_TRUE(exchange_data(env, bob, bob_conn_id, alice, alice_conn_id, msg_ba));
}

// Once a valid Noise initiator arrives for an existing connection from a new
// port (simultaneous open where we stay initiator), peer_supports_noise must be
// recorded and a subsequent legacy handshake from another new port must not
// downgrade the connection to legacy.
TEST_F(NetCryptoTest, LegacyHandshakeFromNewPortDoesNotDowngradeAfterNoiseInitiator)
{
    struct FilterState {
        bool restore = false;
        bool bob_noise_delivered = false;
        bool bob_legacy_delivered = false;
    };
    auto fs = std::make_shared<FilterState>();

    NetCryptoNode node_a(env, 33445, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);
    NetCryptoNode node_b(env, 33446, CRYPTO_HANDSHAKE_MODE_NOISE_BOTH);
    const bool a_higher
        = std::memcmp(node_a.real_public_key(), node_b.real_public_key(), CRYPTO_PUBLIC_KEY_SIZE)
        > 0;
    NetCryptoNode &alice = a_higher ? node_a : node_b;
    NetCryptoNode &bob = a_higher ? node_b : node_a;

    const IP_Port alice_addr = alice.get_ip_port();
    const IP_Port bob_addr = bob.get_ip_port();
    IP_Port nat_port_1 = bob_addr;
    nat_port_1.port = net_htons(net_ntohs(bob_addr.port) + 100);
    IP_Port nat_port_2 = bob_addr;
    nat_port_2.port = net_htons(net_ntohs(bob_addr.port) + 200);

    env.simulation().net().add_filter(
        [fs, alice_addr, bob_addr, nat_port_1, nat_port_2](Packet &p) {
            if (p.data.empty()) {
                return true;
            }
            if (fs->restore) {
                if (ipport_equal(&p.to, &nat_port_1)) {
                    p.to = bob_addr;
                } else if (ipport_equal(&p.from, &bob_addr) && ipport_equal(&p.to, &alice_addr)) {
                    p.from = nat_port_1;
                }
                return true;
            }
            if (ipport_equal(&p.from, &alice_addr)
                && (ipport_equal(&p.to, &bob_addr) || ipport_equal(&p.to, &nat_port_1))) {
                // Drop Alice's handshakes so Bob keeps retrying until he sends a legacy probe.
                if (p.data[0] == NET_PACKET_CRYPTO_NOISE_HS || p.data[0] == NET_PACKET_CRYPTO_HS) {
                    return false;
                }
            }
            if (ipport_equal(&p.from, &bob_addr) && ipport_equal(&p.to, &alice_addr)) {
                if (p.data[0] == NET_PACKET_CRYPTO_NOISE_HS) {
                    if (!fs->bob_noise_delivered) {
                        // Deliver exactly one Noise initiator from an unknown port so it takes
                        // handle_new_connection_handshake()'s cmp > 0 path.
                        p.from = nat_port_1;
                        fs->bob_noise_delivered = true;
                        return true;
                    }
                    return false;
                }
                if (p.data[0] == NET_PACKET_CRYPTO_HS) {
                    if (!fs->bob_legacy_delivered) {
                        // Deliver Bob's legacy probe from a different unknown port so it enters
                        // handle_new_connection_handshake()'s legacy branch.
                        p.from = nat_port_2;
                        fs->bob_legacy_delivered = true;
                        return true;
                    }
                    return false;
                }
            }
            return true;
        });

    const int alice_conn_id = alice.connect_to(bob);
    const int bob_conn_id = bob.connect_to(alice);
    ASSERT_NE(alice_conn_id, -1);
    ASSERT_NE(bob_conn_id, -1);

    const auto start = env.clock().current_time_ms();
    while ((env.clock().current_time_ms() - start) < 6000 && !fs->bob_legacy_delivered) {
        alice.poll();
        bob.poll();
        env.advance_time(50);
    }
    ASSERT_TRUE(fs->bob_noise_delivered) << "Bob did not send Noise initiator";
    ASSERT_TRUE(fs->bob_legacy_delivered) << "Bob did not send legacy fallback probe";

    // Let Alice process Bob's legacy handshake from nat_port_2.
    for (int i = 0; i < 5; ++i) {
        alice.poll();
        env.advance_time(10);
    }
    EXPECT_TRUE(alice.is_noise_enabled(alice_conn_id))
        << "Legacy handshake from new port downgraded Alice after Noise initiator";

    // Restore delivery: both sides must complete the handshake via Noise.
    fs->restore = true;
    const auto restore_time = env.clock().current_time_ms();
    bool connected = false;
    while ((env.clock().current_time_ms() - restore_time) < 3000) {
        alice.poll();
        bob.poll();
        env.advance_time(10);
        if (alice.is_connected(alice_conn_id) && bob.is_connected(bob_conn_id)) {
            connected = true;
            break;
        }
    }
    ASSERT_TRUE(connected) << "Connection failed to complete via Noise";
    EXPECT_TRUE(alice.is_noise_enabled(alice_conn_id));
    EXPECT_TRUE(bob.is_noise_enabled(bob_conn_id));

    const std::vector<std::uint8_t> msg_ab = {160, 'N', 'o', 'i', 's', 'e'};
    const std::vector<std::uint8_t> msg_ba = {160, 'O', 'K', '!'};
    EXPECT_TRUE(exchange_data(env, alice, alice_conn_id, bob, bob_conn_id, msg_ab));
    EXPECT_TRUE(exchange_data(env, bob, bob_conn_id, alice, alice_conn_id, msg_ba));
}

// Packet type byte confusion (0x1c rewritten to 0x1a) must be rejected on existing
// NOISE_ONLY connections.
TEST_F(NetCryptoTest, NoiseOnlyRejectsRewrittenLegacyTypeByte)
{
    int rewritten = 0;

    NetCryptoNode alice(env, 33445, CRYPTO_HANDSHAKE_MODE_NOISE_ONLY);
    NetCryptoNode bob(env, 33446, CRYPTO_HANDSHAKE_MODE_NOISE_ONLY);

    env.simulation().net().add_filter([&rewritten](Packet &p) {
        if (!p.data.empty() && p.data[0] == NET_PACKET_CRYPTO_NOISE_HS) {
            p.data[0] = NET_PACKET_CRYPTO_HS;
            ++rewritten;
        }
        return true;
    });

    const int alice_conn_id = alice.connect_to(bob);
    const int bob_conn_id = bob.connect_to(alice);
    ASSERT_NE(alice_conn_id, -1);
    ASSERT_NE(bob_conn_id, -1);

    const auto start = env.clock().current_time_ms();
    while ((env.clock().current_time_ms() - start) < 12000) {
        alice.poll();
        bob.poll();
        env.advance_time(50);
    }

    ASSERT_GT(rewritten, 0);
    EXPECT_FALSE(alice.is_connected(alice_conn_id));
    EXPECT_FALSE(bob.is_connected(bob_conn_id));
}

// Packet type byte confusion (0x1a rewritten to 0x1c) must be rejected on existing
// LEGACY_ONLY connections.
TEST_F(NetCryptoTest, LegacyOnlyRejectsRewrittenNoiseTypeByte)
{
    int rewritten = 0;

    NetCryptoNode alice(env, 33445, CRYPTO_HANDSHAKE_MODE_LEGACY_ONLY);
    NetCryptoNode bob(env, 33446, CRYPTO_HANDSHAKE_MODE_LEGACY_ONLY);

    env.simulation().net().add_filter([&rewritten](Packet &p) {
        if (!p.data.empty() && p.data[0] == NET_PACKET_CRYPTO_HS) {
            p.data[0] = NET_PACKET_CRYPTO_NOISE_HS;
            ++rewritten;
        }
        return true;
    });

    const int alice_conn_id = alice.connect_to(bob);
    const int bob_conn_id = bob.connect_to(alice);
    ASSERT_NE(alice_conn_id, -1);
    ASSERT_NE(bob_conn_id, -1);

    const auto start = env.clock().current_time_ms();
    while ((env.clock().current_time_ms() - start) < 12000) {
        alice.poll();
        bob.poll();
        env.advance_time(50);
    }

    ASSERT_GT(rewritten, 0);
    EXPECT_FALSE(alice.is_connected(alice_conn_id));
    EXPECT_FALSE(bob.is_connected(bob_conn_id));
}

// A Noise initiator packet echoing our own cookie must not overwrite our in-flight
// Noise_Handshake before create_send_handshake() rejects it, so the real responder
// reply still completes the handshake.
TEST_F(NetCryptoTest, OwnCookieInitiatorDoesNotCorruptInFlightNoiseHandshake)
{
    std::vector<std::uint8_t> captured_alice_cookie;
    std::optional<Packet> held_responder_hs;
    bool inject_phase = false;
    bool injected = false;

    NetCryptoNode node_a(env, 33445, CRYPTO_HANDSHAKE_MODE_NOISE_ONLY);
    NetCryptoNode node_b(env, 33446, CRYPTO_HANDSHAKE_MODE_NOISE_ONLY);

    // Ensure Alice has the lower identity key so she takes the simultaneous-open
    // responder-switch path in noise_respond_to_initiator().
    const bool a_lower
        = std::memcmp(node_a.real_public_key(), node_b.real_public_key(), CRYPTO_PUBLIC_KEY_SIZE)
        < 0;
    NetCryptoNode &alice = a_lower ? node_a : node_b;
    NetCryptoNode &bob = a_lower ? node_b : node_a;

    const IP_Port alice_addr = alice.get_ip_port();
    const IP_Port bob_addr = bob.get_ip_port();

    // First obtain a fresh Alice-signed cookie for (bob_id_pk, bob_dht_pk).
    captured_alice_cookie = request_cookie_from(env, alice, bob_addr, bob.dht_public_key(),
        bob.dht_secret_key(), bob.real_public_key(), 0x4242ULL);
    ASSERT_EQ(captured_alice_cookie.size(), static_cast<std::size_t>(COOKIE_LENGTH));

    // Hold Bob's genuine 162-byte responder reply to Alice while we inject one
    // 322-byte initiator packet echoing Alice's own cookie as its encrypted payload.
    env.simulation().net().add_filter([&held_responder_hs, &inject_phase, bob_addr, alice_addr](
                                          Packet &p) {
        if (!inject_phase && ipport_equal(&p.from, &bob_addr) && ipport_equal(&p.to, &alice_addr)
            && p.data.size() == kNoiseResponderLen && p.data[0] == NET_PACKET_CRYPTO_NOISE_HS) {
            held_responder_hs = p;
            inject_phase = true;
            return false;
        }
        return true;
    });

    const int alice_conn_id = alice.connect_to(bob);
    ASSERT_NE(alice_conn_id, -1);

    const auto wait_start = env.clock().current_time_ms();
    while (!held_responder_hs.has_value() && (env.clock().current_time_ms() - wait_start) < 5000) {
        alice.poll();
        bob.poll();
        env.advance_time(10);
    }
    ASSERT_TRUE(held_responder_hs.has_value()) << "Did not capture Bob's genuine responder reply";

    // Inject valid initiator packet whose inner payload is Alice's own cookie.
    Packet bad_init{};
    bad_init.from = bob_addr;
    bad_init.to = alice_addr;
    bad_init.data = craft_noise_initiator_packet(bob.get_random(), bob.real_public_key(),
        bob.real_secret_key(), alice.real_public_key(), captured_alice_cookie.data(),
        captured_alice_cookie.data());
    env.simulation().net().send_packet(bad_init);
    injected = true;

    for (int i = 0; i < 5; ++i) {
        alice.poll();
        env.advance_time(10);
    }

    // Release Bob's genuine responder reply and verify the in-flight handshake
    // completes immediately (well before the 8s retry timeout).
    env.simulation().net().send_packet(*held_responder_hs);

    int bob_conn_id = -1;
    ASSERT_TRUE(injected);
    ASSERT_TRUE(wait_for_connection(env, alice, alice_conn_id, bob, bob_conn_id, 2000))
        << "Own-cookie initiator packet corrupted Alice's in-flight Noise_Handshake";
    EXPECT_TRUE(alice.is_noise_enabled(alice_conn_id));
    EXPECT_TRUE(bob.is_noise_enabled(bob_conn_id));

    const std::vector<std::uint8_t> message = {160, 'O', 'K'};
    EXPECT_TRUE(exchange_data(env, alice, alice_conn_id, bob, bob_conn_id, message));
}

// A Noise responder reply carrying a different peer DHT key in the echoed cookie
// must trigger dht_pk_callback without committing scratch into conn->noise_handshake.
TEST_F(NetCryptoTest, NoiseResponderWithDifferentDhtKeyDoesNotCorruptState)
{
    std::vector<std::uint8_t> captured_init_hs;
    std::optional<Packet> held_real_reply;

    NetCryptoNode alice(env, 33445, CRYPTO_HANDSHAKE_MODE_NOISE_ONLY);
    NetCryptoNode bob(env, 33446, CRYPTO_HANDSHAKE_MODE_NOISE_ONLY);
    NetCryptoNode other_dht(env, 33447, CRYPTO_HANDSHAKE_MODE_NOISE_ONLY);

    const IP_Port alice_addr = alice.get_ip_port();
    const IP_Port bob_addr = bob.get_ip_port();

    // Obtain an Alice-signed cookie for (bob_id_pk, other_dht_pk).
    const std::vector<std::uint8_t> alt_cookie
        = request_cookie_from(env, alice, other_dht.get_ip_port(), other_dht.dht_public_key(),
            other_dht.dht_secret_key(), bob.real_public_key(), 0x7777ULL);
    ASSERT_EQ(alt_cookie.size(), static_cast<std::size_t>(COOKIE_LENGTH));

    // Capture Alice's initiator HS and hold Bob's real responder reply.
    env.simulation().net().add_filter(
        [&captured_init_hs, &held_real_reply, alice_addr, bob_addr](Packet &p) {
            if (captured_init_hs.empty() && ipport_equal(&p.from, &alice_addr)
                && ipport_equal(&p.to, &bob_addr) && p.data.size() == kNoiseInitiatorLen
                && p.data[0] == NET_PACKET_CRYPTO_NOISE_HS) {
                captured_init_hs = p.data;
            }
            if (!held_real_reply.has_value() && ipport_equal(&p.from, &bob_addr)
                && ipport_equal(&p.to, &alice_addr) && p.data.size() == kNoiseResponderLen
                && p.data[0] == NET_PACKET_CRYPTO_NOISE_HS) {
                held_real_reply = p;
                return false;
            }
            return true;
        });

    const int alice_conn_id = alice.connect_to(bob);
    ASSERT_NE(alice_conn_id, -1);

    std::vector<std::uint8_t> observed_new_dht_pk;
    ASSERT_EQ(nc_dht_pk_callback(
                  alice.get_net_crypto(), alice_conn_id,
                  [](void *_Nonnull obj, std::int32_t, const std::uint8_t *_Nonnull key,
                      void *_Nullable) {
                      static_cast<std::vector<std::uint8_t> *>(obj)->assign(
                          key, key + CRYPTO_PUBLIC_KEY_SIZE);
                  },
                  &observed_new_dht_pk, 0),
        0);

    const auto start = env.clock().current_time_ms();
    while ((!held_real_reply.has_value() || captured_init_hs.empty())
        && (env.clock().current_time_ms() - start) < 5000) {
        alice.poll();
        bob.poll();
        env.advance_time(10);
    }
    ASSERT_FALSE(captured_init_hs.empty());
    ASSERT_TRUE(held_real_reply.has_value());

    // Build an authentic responder reply to Alice's Msg 1 using Bob's real identity
    // key, but echoing `alt_cookie` (which carries other_dht's DHT key).
    Noise_Handshake resp_hs = {};
    ASSERT_EQ(noise_handshake_init(&resp_hs, bob.real_public_key(), nullptr, false,
                  captured_init_hs.data() + 1, kNoisePrologueLen),
        0);
    std::uint8_t orig_payload[COOKIE_LENGTH];
    ASSERT_EQ(noise_ik_read_initiator(&resp_hs, bob.real_secret_key(),
                  captured_init_hs.data() + 1 + kNoisePrologueLen,
                  kNoiseInitiatorLen - (1 + kNoisePrologueLen), orig_payload, sizeof(orig_payload)),
        0);

    std::vector<std::uint8_t> alt_reply(kNoiseResponderLen, 0);
    alt_reply[0] = NET_PACKET_CRYPTO_NOISE_HS;
    alt_reply[1] = kNoiseVersion;
    std::uint8_t resp_e_sk[CRYPTO_SECRET_KEY_SIZE];
    random_bytes(bob.get_random(), resp_e_sk, sizeof(resp_e_sk));
    ASSERT_EQ(noise_ik_write_responder(
                  &resp_hs, resp_e_sk, alt_cookie.data(), COOKIE_LENGTH, alt_reply.data() + 2),
        0);

    Packet alt_pkt{};
    alt_pkt.from = bob_addr;
    alt_pkt.to = alice_addr;
    alt_pkt.data = std::move(alt_reply);
    env.simulation().net().send_packet(alt_pkt);

    for (int i = 0; i < 5; ++i) {
        alice.poll();
        env.advance_time(10);
    }

    EXPECT_THAT(observed_new_dht_pk,
        ::testing::ElementsAreArray(other_dht.dht_public_key(), CRYPTO_PUBLIC_KEY_SIZE));
    EXPECT_FALSE(alice.is_connected(alice_conn_id));

    // Because scratch was NOT committed on DHT-key mismatch, releasing Bob's real
    // responder reply must still complete Alice's in-flight handshake!
    env.simulation().net().send_packet(*held_real_reply);

    int bob_conn_id = -1;
    ASSERT_TRUE(wait_for_connection(env, alice, alice_conn_id, bob, bob_conn_id, 2000))
        << "DHT-mismatch responder reply corrupted Alice's in-flight Noise_Handshake";
}

// send_lossy_cryptpacket() must reject sends until the connection reaches
// CRYPTO_CONN_ESTABLISHED, preventing transmission under uninitialized keys.
TEST_F(NetCryptoTest, SendLossyPacketRejectedBeforeEstablished)
{
    bool drop_noise_hs = true;
    bool drop_cookie_resp = true;

    NetCryptoNode alice(env, 33445, CRYPTO_HANDSHAKE_MODE_NOISE_ONLY);
    NetCryptoNode bob(env, 33446, CRYPTO_HANDSHAKE_MODE_NOISE_ONLY);

    env.simulation().net().add_filter([&drop_cookie_resp, &drop_noise_hs](Packet &p) {
        if (p.data.empty()) {
            return true;
        }
        if (drop_cookie_resp && p.data[0] == NET_PACKET_COOKIE_RESPONSE) {
            return false;
        }
        if (drop_noise_hs && p.data[0] == NET_PACKET_CRYPTO_NOISE_HS) {
            return false;
        }
        return true;
    });

    const int alice_conn_id = alice.connect_to(bob);
    ASSERT_NE(alice_conn_id, -1);

    const std::vector<std::uint8_t> lossy_msg = {PACKET_ID_RANGE_LOSSY_CUSTOM_START, 'A', 'V'};

    // Phase 1: CRYPTO_CONN_COOKIE_REQUESTING -> must reject.
    for (int i = 0; i < 5; ++i) {
        alice.poll();
        bob.poll();
        env.advance_time(10);
    }
    EXPECT_EQ(send_lossy_cryptpacket(
                  alice.get_net_crypto(), alice_conn_id, lossy_msg.data(), lossy_msg.size()),
        -1);

    // Phase 2: CRYPTO_CONN_HANDSHAKE_SENT -> must reject.
    drop_cookie_resp = false;
    for (int i = 0; i < 120; ++i) {
        alice.poll();
        bob.poll();
        env.advance_time(10);
    }
    EXPECT_FALSE(alice.is_connected(alice_conn_id));
    EXPECT_EQ(send_lossy_cryptpacket(
                  alice.get_net_crypto(), alice_conn_id, lossy_msg.data(), lossy_msg.size()),
        -1);

    // Phase 3: CRYPTO_CONN_ESTABLISHED -> must succeed and deliver to Bob.
    drop_noise_hs = false;
    int bob_conn_id = -1;
    ASSERT_TRUE(wait_for_connection(env, alice, alice_conn_id, bob, bob_conn_id, 5000));
    ASSERT_EQ(send_lossy_cryptpacket(
                  alice.get_net_crypto(), alice_conn_id, lossy_msg.data(), lossy_msg.size()),
        0);

    for (int i = 0; i < 50 && bob.received_lossy(bob_conn_id).empty(); ++i) {
        alice.poll();
        bob.poll();
        env.advance_time(10);
    }
    EXPECT_THAT(bob.received_lossy(bob_conn_id), ::testing::ElementsAre(lossy_msg));
}

// A Noise responder reply arriving over an unassociated TCP relay (via
// tcp_oob_callback) must be matched to the initiating connection and complete
// the handshake in NOISE_ONLY mode.
TEST(NetCryptoTcpOobTest, NoiseResponderReplyOverTcpOobConnects)
{
    Simulation sim(44444);
    sim.net().set_latency(10);

    auto make_peer = [&](Tox_Options_Handshake_Mode mode, bool udp_enabled, std::uint16_t tcp_port) {
        std::unique_ptr<Tox_Options, decltype(&tox_options_free)> opts(
            tox_options_new(nullptr), tox_options_free);
        tox_options_default(opts.get());
        tox_options_set_ipv6_enabled(opts.get(), false);
        tox_options_set_local_discovery_enabled(opts.get(), false);
        tox_options_set_udp_enabled(opts.get(), udp_enabled);
        tox_options_set_tcp_port(opts.get(), tcp_port);
        tox_options_set_handshake_mode(opts.get(), mode);
        auto node = sim.create_node();
        auto tox = node->create_tox(opts.get());
        EXPECT_NE(tox, nullptr);
        return std::make_pair(std::move(node), std::move(tox));
    };

    auto add_relay
        = [](Tox *tox, const SimulatedNode &relay_node, const Tox *relay_tox, std::uint16_t port) {
              std::uint8_t dht_id[TOX_PUBLIC_KEY_SIZE];
              tox_self_get_dht_id(relay_tox, dht_id);
              char ip_str[TOX_INET_ADDRSTRLEN];
              ip_parse_addr(&relay_node.ip, ip_str, sizeof(ip_str));
              ASSERT_TRUE(tox_add_tcp_relay(tox, ip_str, port, dht_id, nullptr));
          };

    // 4-node DHT cluster for reliable onion announce/search.
    std::vector<std::pair<std::unique_ptr<SimulatedNode>, SimulatedNode::ToxPtr>> dht;
    for (int i = 0; i < 4; ++i) {
        dht.push_back(make_peer(TOX_OPTIONS_HANDSHAKE_MODE_NOISE_AND_LEGACY, true, 0));
    }
    for (std::size_t i = 1; i < dht.size(); ++i) {
        ASSERT_TRUE(bootstrap(dht[i].second.get(), *dht[0].first, dht[0].second.get()));
        if (i > 1) {
            ASSERT_TRUE(bootstrap(dht[i].second.get(), *dht[i - 1].first, dht[i - 1].second.get()));
        }
    }

    constexpr std::uint16_t kRelay1Port = 33811;
    constexpr std::uint16_t kRelay2Port = 33812;
    auto relay1 = make_peer(TOX_OPTIONS_HANDSHAKE_MODE_NOISE_AND_LEGACY, true, kRelay1Port);
    auto relay2 = make_peer(TOX_OPTIONS_HANDSHAKE_MODE_NOISE_AND_LEGACY, true, kRelay2Port);
    ASSERT_TRUE(bootstrap(relay1.second.get(), *dht[0].first, dht[0].second.get()));
    ASSERT_TRUE(bootstrap(relay2.second.get(), *dht[0].first, dht[0].second.get()));

    // Two TCP-only NOISE_ONLY peers; pick higher PK as Alice (initiator).
    auto peer_a = make_peer(TOX_OPTIONS_HANDSHAKE_MODE_NOISE_ONLY, false, 0);
    auto peer_b = make_peer(TOX_OPTIONS_HANDSHAKE_MODE_NOISE_ONLY, false, 0);
    std::uint8_t pk_a[TOX_PUBLIC_KEY_SIZE];
    std::uint8_t pk_b[TOX_PUBLIC_KEY_SIZE];
    tox_self_get_public_key(peer_a.second.get(), pk_a);
    tox_self_get_public_key(peer_b.second.get(), pk_b);
    const bool a_higher = std::memcmp(pk_a, pk_b, TOX_PUBLIC_KEY_SIZE) > 0;
    auto &alice = a_higher ? peer_a : peer_b;
    auto &bob = a_higher ? peer_b : peer_a;

    ASSERT_TRUE(bootstrap(alice.second.get(), *dht[0].first, dht[0].second.get()));
    ASSERT_TRUE(bootstrap(bob.second.get(), *dht[0].first, dht[0].second.get()));
    add_relay(alice.second.get(), *relay2.first, relay2.second.get(), kRelay2Port);
    add_relay(bob.second.get(), *relay1.first, relay1.second.get(), kRelay1Port);

    struct FilterState {
        IP alice_ip{};
        IP bob_ip{};
        IP relay1_ip{};
        IP relay2_ip{};
        bool drop_relay1 = false;
        bool hold_bob_to_relay2 = true;
        bool relay1_cut = false;
        std::vector<Packet> held_bob_relay2;
        int alice_large_to_relay1 = 0;
    };
    auto fs = std::make_shared<FilterState>();
    fs->alice_ip = alice.first->ip;
    fs->bob_ip = bob.first->ip;
    fs->relay1_ip = relay1.first->ip;
    fs->relay2_ip = relay2.first->ip;

    sim.net().add_filter([fs](Packet &p) {
        if (!p.is_tcp
            && ((ip_equal(&p.from.ip, &fs->alice_ip) && ip_equal(&p.to.ip, &fs->bob_ip))
                || (ip_equal(&p.from.ip, &fs->bob_ip) && ip_equal(&p.to.ip, &fs->alice_ip)))) {
            return false;
        }
        if (fs->hold_bob_to_relay2 && p.is_tcp && ip_equal(&p.from.ip, &fs->bob_ip)
            && ip_equal(&p.to.ip, &fs->relay2_ip)) {
            fs->held_bob_relay2.push_back(p);
            return false;
        }
        if (fs->drop_relay1
            && (ip_equal(&p.from.ip, &fs->relay1_ip) || ip_equal(&p.to.ip, &fs->relay1_ip))) {
            return false;
        }
        if (p.is_tcp && p.data.size() >= 240) {
            if (ip_equal(&p.from.ip, &fs->alice_ip) && ip_equal(&p.to.ip, &fs->relay1_ip)) {
                ++fs->alice_large_to_relay1;
            }
            if (fs->alice_large_to_relay1 > 0 && ip_equal(&p.from.ip, &fs->relay1_ip)
                && ip_equal(&p.to.ip, &fs->bob_ip)) {
                fs->drop_relay1 = true;
                fs->hold_bob_to_relay2 = false;
                fs->relay1_cut = true;
                return true;
            }
        }
        return true;
    });

    auto tick_all = [&]() {
        for (auto &d : dht) {
            tox_iterate(d.second.get(), nullptr);
        }
        tox_iterate(relay1.second.get(), nullptr);
        tox_iterate(relay2.second.get(), nullptr);
        tox_iterate(alice.second.get(), nullptr);
        tox_iterate(bob.second.get(), nullptr);
    };

    sim.run_until(
        [&]() {
            tick_all();
            bool dht_ok = true;
            for (const auto &d : dht) {
                if (tox_self_get_connection_status(d.second.get()) == TOX_CONNECTION_NONE) {
                    dht_ok = false;
                    break;
                }
            }
            return dht_ok
                && tox_self_get_connection_status(alice.second.get()) != TOX_CONNECTION_NONE
                && tox_self_get_connection_status(bob.second.get()) != TOX_CONNECTION_NONE;
        },
        20000);
    for (int i = 0; i < 60; ++i) {
        tick_all();
        sim.advance_time(50);
    }

    std::uint8_t alice_pk[TOX_PUBLIC_KEY_SIZE];
    std::uint8_t bob_pk[TOX_PUBLIC_KEY_SIZE];
    tox_self_get_public_key(alice.second.get(), alice_pk);
    tox_self_get_public_key(bob.second.get(), bob_pk);
    const std::uint32_t f_bob = tox_friend_add_norequest(alice.second.get(), bob_pk, nullptr);
    const std::uint32_t f_alice = tox_friend_add_norequest(bob.second.get(), alice_pk, nullptr);
    ASSERT_NE(f_bob, UINT32_MAX);
    ASSERT_NE(f_alice, UINT32_MAX);

    sim.run_until(
        [&]() {
            tick_all();
            return fs->relay1_cut;
        },
        25000);
    ASSERT_TRUE(fs->relay1_cut) << "Relay1 did not forward Alice's initiator HS to Bob";

    for (auto &hp : fs->held_bob_relay2) {
        sim.net().send_packet(hp);
    }
    fs->held_bob_relay2.clear();

    // Bob's responder reply now arrives at Alice via Relay2 -> tcp_oob_callback.
    // Must complete within 6s (before the 8s handshake retry timeout).
    sim.run_until(
        [&]() {
            tick_all();
            return tox_friend_get_connection_status(alice.second.get(), f_bob, nullptr)
                != TOX_CONNECTION_NONE
                && tox_friend_get_connection_status(bob.second.get(), f_alice, nullptr)
                != TOX_CONNECTION_NONE;
        },
        6000);

    EXPECT_NE(
        tox_friend_get_connection_status(alice.second.get(), f_bob, nullptr), TOX_CONNECTION_NONE);
    EXPECT_NE(
        tox_friend_get_connection_status(bob.second.get(), f_alice, nullptr), TOX_CONNECTION_NONE);
}

}  // namespace

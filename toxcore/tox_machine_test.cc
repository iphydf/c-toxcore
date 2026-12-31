#include "tox_machine.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <random>
#include <string>
#include <utility>
#include <vector>

#include "tox.h"
#include "tox_options.h"

namespace {

constexpr uint16_t kUdpPort = 33445;
constexpr uint16_t kTcpPort = 3389;

using Options_Ptr = std::unique_ptr<Tox_Options, decltype(&tox_options_free)>;
using Ip = std::array<uint8_t, TOX_MACHINE_IP_SIZE>;

Ip ip_of(uint8_t node, uint8_t network = 1)
{
    return {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, network, 2, 3, node};
}

// Machines on a network in memory. Everything arrives in the next step.
class World {
public:
    struct Node {
        World *world;
        Ip ip;
        std::unique_ptr<Tox_Machine, decltype(&tox_machine_kill)> machine{
            nullptr, tox_machine_kill};
        std::string received;
        bool friend_typing = false;
        // A firewall stops UDP packets from and to other networks.
        bool udp_blocked = false;

        Tox *tox() const { return tox_machine_get_tox(machine.get()); }
        bool online() const { return tox_self_get_connection_status(tox()) != TOX_CONNECTION_NONE; }
    };

    explicit World(uint32_t seed)
        : random_(seed)
    {
    }

    ~World()
    {
        // Machines still send packets when they're freed, so all nodes must exist.
        for (const auto &node : nodes_) {
            node->machine.reset();
        }
    }

    Node &spawn(const Tox_Options *options)
    {
        const uint8_t id = nodes_.size() + 1;
        return spawn(options, ip_of(id));
    }

    Node &spawn(const Tox_Options *options, const Ip &ip)
    {
        nodes_.push_back(std::unique_ptr<Node>(new Node{this, ip}));
        Node &node = *nodes_.back();
        Tox_Err_New err;
        node.machine.reset(tox_machine_new(
            options, now_, on_random, on_send, on_open, on_write, on_close, &node, &err));
        EXPECT_EQ(err, TOX_ERR_NEW_OK);
        tox_callback_friend_message(node.tox(),
            [](Tox *, Tox_Friend_Number, Tox_Message_Type, const uint8_t *message, size_t length,
                void *self) {
                static_cast<Node *>(self)->received.assign(message, message + length);
            });
        return node;
    }

    // Give up after 5 simulated minutes.
    bool run_until(const std::function<bool()> &done)
    {
        for (const uint64_t end = now_ + 300000; now_ < end && !done(); now_ += 50) {
            for (const auto &event : std::exchange(events_, {})) {
                event();
            }
            for (const auto &node : nodes_) {
                if (node->machine != nullptr) {
                    tox_machine_set_time(node->machine.get(), now_);
                    tox_iterate(node->tox(), node.get());
                }
            }
        }
        return done();
    }

    // Close all connections and drop all packets until the network is back.
    void set_online(bool online)
    {
        online_ = online;
        for (const auto &[here, there] : std::exchange(streams_, {})) {
            if (here.first->machine != nullptr) {
                tox_machine_closed(here.first->machine.get(), here.second);
            }
        }
    }

    uint64_t now() const { return now_; }
    uint64_t packets() const { return packets_; }
    std::size_t streams() const { return streams_.size(); }

    void close_streams()
    {
        for (const auto &stream : std::exchange(streams_, {})) {
            const End here = stream.first;
            tox_machine_closed(here.first->machine.get(), here.second);
        }
    }

private:
    // One side of a stream.
    using End = std::pair<Node *, uint32_t>;

    static Node &self(void *user_data) { return *static_cast<Node *>(user_data); }

    static void on_random(uint8_t *bytes, uint32_t size, void *user_data)
    {
        std::generate_n(bytes, size, std::ref(self(user_data).world->random_));
    }

    static void on_send(
        const uint8_t *ip, uint16_t port, const uint8_t *packet, uint32_t size, void *user_data)
    {
        World &world = *self(user_data).world;
        ++world.packets_;
        const Ip from = self(user_data).ip;
        if (Node *to = world.find(ip); to != nullptr && port == kUdpPort
            && (from[12] == to->ip[12] || !(self(user_data).udp_blocked || to->udp_blocked))) {
            world.events_.push_back([=, data = std::vector<uint8_t>(packet, packet + size)] {
                if (to->machine != nullptr) {
                    EXPECT_TRUE(tox_machine_receive(
                        to->machine.get(), from.data(), kUdpPort, data.data(), data.size()));
                }
            });
        }
    }

    static void on_open(uint32_t stream, const uint8_t *ip, uint16_t port, void *user_data)
    {
        Node *from = &self(user_data);
        World *world = from->world;
        Node *to = port == kTcpPort ? world->find(ip) : nullptr;
        world->events_.push_back([=] {
            if (from->machine == nullptr) {
                return;
            }
            if (to == nullptr || to->machine == nullptr) {
                tox_machine_closed(from->machine.get(), stream);
                return;
            }
            const End here{from, stream};
            const End there{to, tox_machine_accept(to->machine.get())};
            EXPECT_NE(there.second, 0);
            world->streams_[here] = there;
            world->streams_[there] = here;
        });
    }

    static void on_write(uint32_t stream, const uint8_t *bytes, uint32_t size, void *user_data)
    {
        self(user_data).world->at_other_end({&self(user_data), stream},
            [data = std::vector<uint8_t>(bytes, bytes + size)](Tox_Machine *to, uint32_t there) {
                tox_machine_read(to, there, data.data(), data.size());
            });
    }

    static void on_close(uint32_t stream, void *user_data)
    {
        World *world = self(user_data).world;
        const End here{&self(user_data), stream};
        world->at_other_end(here, tox_machine_closed);
        world->events_.push_back([=] {
            const auto it = world->streams_.find(here);
            if (it != world->streams_.end()) {
                world->streams_.erase(it->second);
                world->streams_.erase(here);
            }
        });
    }

    void at_other_end(End here, std::function<void(Tox_Machine *, uint32_t)> f)
    {
        events_.push_back([=, this] {
            const auto it = streams_.find(here);
            if (it != streams_.end() && it->second.first->machine != nullptr) {
                f(it->second.first->machine.get(), it->second.second);
            }
        });
    }

    Node *find(const uint8_t *ip) const
    {
        for (const auto &node : nodes_) {
            if (online_ && std::equal(ip, ip + TOX_MACHINE_IP_SIZE, node->ip.begin())) {
                return node.get();
            }
        }
        return nullptr;
    }

    std::independent_bits_engine<std::mt19937, 8, uint32_t> random_;
    uint64_t now_ = 1000;
    uint64_t packets_ = 0;
    bool online_ = true;
    std::vector<std::function<void()>> events_;
    // Each stream from both sides.
    std::map<End, End> streams_;
    std::vector<std::unique_ptr<Node>> nodes_;
};

struct Scenario {
    World world{12345};
    World::Node *relay;
    World::Node *alice;
    World::Node *bob;

    explicit Scenario(bool udp)
    {
        const Options_Ptr options(tox_options_new(nullptr), tox_options_free);
        tox_options_set_start_port(options.get(), kUdpPort);
        tox_options_set_tcp_port(options.get(), kTcpPort);
        relay = &world.spawn(options.get());

        tox_options_set_tcp_port(options.get(), 0);
        tox_options_set_udp_enabled(options.get(), udp);
        alice = &world.spawn(options.get());
        bob = &world.spawn(options.get());

        Tox_Dht_Id dht_id;
        tox_self_get_dht_id(relay->tox(), dht_id);
        for (const World::Node *node : {alice, bob}) {
            EXPECT_TRUE(tox_bootstrap(node->tox(), "1.2.3.1", kUdpPort, dht_id, nullptr));
            EXPECT_TRUE(tox_add_tcp_relay(node->tox(), "1.2.3.1", kTcpPort, dht_id, nullptr));
        }

        befriend(*alice, *bob);
        befriend(*bob, *alice);
    }

    static void befriend(const World::Node &node, const World::Node &other)
    {
        Tox_Public_Key public_key;
        tox_self_get_public_key(other.tox(), public_key);
        tox_friend_add_norequest(node.tox(), public_key, nullptr);
    }

    Tox_Connection connection() const
    {
        return tox_friend_get_connection_status(alice->tox(), 0, nullptr);
    }

    bool talk()
    {
        return world.run_until([&] {
            return connection() != TOX_CONNECTION_NONE
                && tox_friend_get_connection_status(bob->tox(), 0, nullptr) != TOX_CONNECTION_NONE;
        })
            && tox_friend_send_message(alice->tox(), 0, TOX_MESSAGE_TYPE_NORMAL,
                   reinterpret_cast<const uint8_t *>("hello"), 5, nullptr)
            != 0
            && world.run_until([&] { return bob->received == "hello"; });
    }
};

TEST(ToxMachine, ReportsUdpWithOnlyLanNodes)
{
    World world{12345};
    const Options_Ptr options(tox_options_new(nullptr), tox_options_free);
    ASSERT_NE(options, nullptr);
    tox_options_set_start_port(options.get(), kUdpPort);
    tox_options_set_tcp_port(options.get(), 0);
    tox_options_set_local_discovery_enabled(options.get(), false);
    const auto &alice = world.spawn(options.get(), ip_of(1, 10));
    const auto &bob = world.spawn(options.get(), ip_of(2, 10));

    Tox_Dht_Id dht_id;
    tox_self_get_dht_id(alice.tox(), dht_id);
    ASSERT_TRUE(tox_bootstrap(bob.tox(), "10.2.3.1", kUdpPort, dht_id, nullptr));
    ASSERT_TRUE(world.run_until([&] { return bob.online(); }));
    ASSERT_EQ(world.streams(), 0);
    EXPECT_EQ(tox_self_get_connection_status(bob.tox()), TOX_CONNECTION_UDP);
}

// Alice starts without internet. Another client on her phone answers, so she's online and has no
// reason to bootstrap again. Then the internet comes back. Does she find a friend?
bool finds_friend_after_starting_in_lan(bool udp_blocked)
{
    World world{12345};
    const Options_Ptr options(tox_options_new(nullptr), tox_options_free);
    tox_options_set_start_port(options.get(), kUdpPort);
    tox_options_set_tcp_port(options.get(), kTcpPort);
    tox_options_set_local_discovery_enabled(options.get(), false);
    auto &node = world.spawn(options.get(), ip_of(1));
    Tox_Dht_Id node_id;
    tox_self_get_dht_id(node.tox(), node_id);
    for (uint8_t i = 2; i < 7; ++i) {
        const auto &other = world.spawn(options.get(), ip_of(i));
        EXPECT_TRUE(tox_bootstrap(other.tox(), "1.2.3.1", kUdpPort, node_id, nullptr));
    }

    tox_options_set_tcp_port(options.get(), 0);
    const auto &bob = world.spawn(options.get(), ip_of(7));
    auto &alice = world.spawn(options.get(), ip_of(1, 10));
    alice.udp_blocked = udp_blocked;
    const auto &neighbour = world.spawn(options.get(), ip_of(2, 10));
    Tox_Dht_Id neighbour_id;
    tox_self_get_dht_id(neighbour.tox(), neighbour_id);

    auto unreachable = std::move(node.machine);
    EXPECT_TRUE(tox_bootstrap(alice.tox(), "1.2.3.1", kUdpPort, node_id, nullptr));
    if (udp_blocked) {
        EXPECT_TRUE(tox_add_tcp_relay(alice.tox(), "1.2.3.1", kTcpPort, node_id, nullptr));
    }
    EXPECT_TRUE(tox_bootstrap(alice.tox(), "10.2.3.2", kUdpPort, neighbour_id, nullptr));
    EXPECT_TRUE(world.run_until([&] { return alice.online(); }));
    node.machine = std::move(unreachable);

    EXPECT_TRUE(tox_bootstrap(bob.tox(), "1.2.3.1", kUdpPort, node_id, nullptr));
    Scenario::befriend(alice, bob);
    Scenario::befriend(bob, alice);
    return world.run_until([&] {
        return tox_friend_get_connection_status(alice.tox(), 0, nullptr) != TOX_CONNECTION_NONE;
    });
}

TEST(ToxMachine, AsksNodesAgainWithOnlyLanNodes)
{
    EXPECT_TRUE(finds_friend_after_starting_in_lan(false));
}

TEST(ToxMachine, AsksRelaysAgainWithOnlyLanNodes)
{
    EXPECT_TRUE(finds_friend_after_starting_in_lan(true));
}

TEST(ToxMachine, TypingStopsWhenFriendGoesOffline)
{
    Scenario scenario{true};
    ASSERT_TRUE(
        scenario.world.run_until([&] { return scenario.connection() != TOX_CONNECTION_NONE; }));
    Tox *alice = scenario.alice->tox();
    tox_callback_friend_typing(alice, [](Tox *, Tox_Friend_Number, bool typing, void *self) {
        static_cast<World::Node *>(self)->friend_typing = typing;
    });
    ASSERT_TRUE(tox_self_set_typing(scenario.bob->tox(), 0, true, nullptr));
    ASSERT_TRUE(scenario.world.run_until([&] { return scenario.alice->friend_typing; }));
    EXPECT_TRUE(tox_friend_get_typing(alice, 0, nullptr));

    scenario.bob->machine.reset();
    ASSERT_TRUE(
        scenario.world.run_until([&] { return scenario.connection() == TOX_CONNECTION_NONE; }));
    Tox_Err_Friend_Query error;
    EXPECT_FALSE(tox_friend_get_typing(alice, 0, &error));
    EXPECT_EQ(error, TOX_ERR_FRIEND_QUERY_OK);
    EXPECT_FALSE(scenario.alice->friend_typing);
}

TEST(ToxMachine, FriendsTalkOverUdp)
{
    Scenario scenario{true};
    ASSERT_TRUE(scenario.talk());
    EXPECT_TRUE(
        scenario.world.run_until([&] { return scenario.connection() == TOX_CONNECTION_UDP; }));
}

TEST(ToxMachine, FriendsTalkThroughRelayWithoutUdp)
{
    Scenario scenario{false};
    ASSERT_TRUE(scenario.talk());
    EXPECT_EQ(scenario.connection(), TOX_CONNECTION_TCP);
    ASSERT_TRUE(scenario.world.run_until([&] { return scenario.alice->online(); }));
    EXPECT_EQ(tox_self_get_connection_status(scenario.alice->tox()), TOX_CONNECTION_TCP);
}

TEST(ToxMachine, ReconnectsWhenStreamsAreClosed)
{
    Scenario scenario{false};
    ASSERT_TRUE(scenario.talk());
    const std::size_t streams = scenario.world.streams();
    scenario.world.close_streams();
    const uint64_t later = scenario.world.now() + 2000;
    ASSERT_TRUE(scenario.world.run_until([&] { return scenario.world.now() >= later; }));
    EXPECT_EQ(scenario.world.streams(), streams);
}

TEST(ToxMachine, NodesGoOfflineWhenRelayDies)
{
    Scenario scenario{false};
    ASSERT_TRUE(scenario.talk());
    scenario.relay->machine.reset();
    EXPECT_TRUE(scenario.world.run_until(
        [&] { return !scenario.alice->online() && !scenario.bob->online(); }));
    EXPECT_EQ(scenario.world.streams(), 0);
}

void replace_all_relays(uint8_t count)
{
    World world{12345};
    const Options_Ptr server(tox_options_new(nullptr), tox_options_free);
    const Options_Ptr client(tox_options_new(nullptr), tox_options_free);
    ASSERT_NE(server, nullptr);
    ASSERT_NE(client, nullptr);
    tox_options_set_start_port(server.get(), kUdpPort);
    tox_options_set_tcp_port(server.get(), kTcpPort);
    tox_options_set_udp_enabled(client.get(), false);

    const auto &alice = world.spawn(client.get(), ip_of(100));
    Tox_Dht_Id id;
    std::vector<World::Node *> relays;
    for (uint8_t i = 1; i <= count; ++i) {
        relays.push_back(&world.spawn(server.get(), ip_of(i)));
        tox_self_get_dht_id(relays.back()->tox(), id);
        const std::string ip = "1.2.3." + std::to_string(i);
        ASSERT_TRUE(tox_bootstrap(alice.tox(), ip.c_str(), kUdpPort, id, nullptr));
        ASSERT_TRUE(tox_add_tcp_relay(alice.tox(), ip.c_str(), kTcpPort, id, nullptr));
    }
    ASSERT_TRUE(world.run_until([&] { return alice.online(); }));
    // Alice needs some time to use all of them.
    const uint64_t later = world.now() + 60000;
    ASSERT_TRUE(world.run_until([&] { return world.now() >= later; }));
    for (World::Node *relay : relays) {
        relay->machine.reset();
    }
    ASSERT_TRUE(world.run_until([&] { return !alice.online(); }));
    ASSERT_EQ(world.streams(), 0);

    // Bob starts fresh. Both clients use the same replacement node.
    const auto &replacement = world.spawn(server.get(), ip_of(101));
    const auto &bob = world.spawn(client.get(), ip_of(102));
    tox_self_get_dht_id(replacement.tox(), id);
    for (const auto *node : {&alice, &bob}) {
        ASSERT_TRUE(tox_bootstrap(node->tox(), "1.2.3.101", kUdpPort, id, nullptr));
        ASSERT_TRUE(tox_add_tcp_relay(node->tox(), "1.2.3.101", kTcpPort, id, nullptr));
    }
    ASSERT_TRUE(world.run_until([&] { return bob.online(); }));
    EXPECT_TRUE(world.run_until([&] { return alice.online(); }));
}

TEST(ToxMachine, TcpOnlyClientCanBootstrapAgainAfterLosingItsOnlyRelay) { replace_all_relays(1); }

TEST(ToxMachine, TcpOnlyClientCanBootstrapAgainAfterLosingSeveralRelays) { replace_all_relays(3); }

TEST(ToxMachine, TcpOnlyFriendsTalkAgainAfterAnOutage)
{
    World world{12345};
    const Options_Ptr options(tox_options_new(nullptr), tox_options_free);
    ASSERT_NE(options, nullptr);
    tox_options_set_start_port(options.get(), kUdpPort);
    tox_options_set_tcp_port(options.get(), kTcpPort);
    const auto &relay = world.spawn(options.get());
    Tox_Dht_Id id;
    tox_self_get_dht_id(relay.tox(), id);
    for (int i = 0; i < 5; ++i) {
        const auto &node = world.spawn(options.get());
        ASSERT_TRUE(tox_bootstrap(node.tox(), "1.2.3.1", kUdpPort, id, nullptr));
    }

    tox_options_set_tcp_port(options.get(), 0);
    tox_options_set_udp_enabled(options.get(), false);
    const auto &alice = world.spawn(options.get());
    const auto &bob = world.spawn(options.get());
    Scenario::befriend(alice, bob);
    Scenario::befriend(bob, alice);
    const auto bootstrap = [&] {
        for (const auto *node : {&alice, &bob}) {
            ASSERT_TRUE(tox_bootstrap(node->tox(), "1.2.3.1", kUdpPort, id, nullptr));
            ASSERT_TRUE(tox_add_tcp_relay(node->tox(), "1.2.3.1", kTcpPort, id, nullptr));
        }
    };
    const auto connected = [&] {
        return tox_friend_get_connection_status(alice.tox(), 0, nullptr) != TOX_CONNECTION_NONE
            && tox_friend_get_connection_status(bob.tox(), 0, nullptr) != TOX_CONNECTION_NONE;
    };
    bootstrap();
    ASSERT_TRUE(world.run_until(connected));

    // Long enough to forget the DHT key of a friend.
    world.set_online(false);
    const uint64_t later = world.now() + 200000;
    ASSERT_TRUE(world.run_until([&] { return world.now() >= later; }));
    ASSERT_FALSE(connected());
    world.set_online(true);
    bootstrap();
    EXPECT_TRUE(world.run_until(connected));
}

TEST(ToxMachine, ComesOnlineThroughLiveNodeWhenBootstrapNodeIsDead)
{
    World world{12345};
    const Options_Ptr options(tox_options_new(nullptr), tox_options_free);
    ASSERT_NE(options, nullptr);
    tox_options_set_start_port(options.get(), kUdpPort);
    auto &dead = world.spawn(options.get(), ip_of(1));
    const auto &alice = world.spawn(options.get(), ip_of(2));
    const auto &bob = world.spawn(options.get(), ip_of(3));

    Tox_Dht_Id id;
    tox_self_get_dht_id(dead.tox(), id);
    dead.machine.reset();
    ASSERT_TRUE(tox_bootstrap(alice.tox(), "1.2.3.1", kUdpPort, id, nullptr));

    // Alice only learns about Bob because he bootstraps from her.
    tox_self_get_dht_id(alice.tox(), id);
    ASSERT_TRUE(tox_bootstrap(bob.tox(), "1.2.3.2", kUdpPort, id, nullptr));
    ASSERT_TRUE(world.run_until([&] { return bob.online(); }));
    EXPECT_TRUE(world.run_until([&] { return alice.online(); }));
}

TEST(ToxMachine, SameSeedGivesSameRun)
{
    // Two scenarios don't fit on the stack.
    const auto first = std::make_unique<Scenario>(true);
    const auto second = std::make_unique<Scenario>(true);
    ASSERT_TRUE(first->talk());
    ASSERT_TRUE(second->talk());
    EXPECT_EQ(first->world.now(), second->world.now());
    EXPECT_EQ(first->world.packets(), second->world.packets());
}

TEST(ToxMachine, DropsTooLongPackets)
{
    World world{1};
    const World::Node &node = world.spawn(nullptr);
    const std::vector<uint8_t> packet(2049);
    const Ip ip = ip_of(9);
    EXPECT_TRUE(tox_machine_receive(node.machine.get(), ip.data(), 1, packet.data(), 2048));
    EXPECT_FALSE(tox_machine_receive(node.machine.get(), ip.data(), 1, packet.data(), 2049));
}

TEST(ToxMachine, ClosesStreamsNobodyAccepted)
{
    World world{1};
    const Options_Ptr options(tox_options_new(nullptr), tox_options_free);
    ASSERT_NE(options, nullptr);
    tox_options_set_tcp_port(options.get(), kTcpPort);
    const World::Node &node = world.spawn(options.get());
    const uint32_t stream = tox_machine_accept(node.machine.get());
    EXPECT_NE(stream, 0u);
    EXPECT_TRUE(tox_machine_read(node.machine.get(), stream, ip_of(1).data(), TOX_MACHINE_IP_SIZE));
    EXPECT_TRUE(tox_machine_read(node.machine.get(), stream, ip_of(1).data(), 0));
    EXPECT_FALSE(
        tox_machine_read(node.machine.get(), stream + 1, ip_of(1).data(), TOX_MACHINE_IP_SIZE));
    EXPECT_FALSE(
        tox_machine_read(node.machine.get(), UINT32_MAX, ip_of(1).data(), TOX_MACHINE_IP_SIZE));
}

TEST(ToxMachine, RejectsAcceptWithoutTcpServer)
{
    World world{1};
    const World::Node &node = world.spawn(nullptr);
    EXPECT_EQ(tox_machine_accept(node.machine.get()), 0u);
}

TEST(ToxMachine, ClosedUnacceptedStreamsDoNotLeak)
{
    World world{1};
    const Options_Ptr options(tox_options_new(nullptr), tox_options_free);
    ASSERT_NE(options, nullptr);
    tox_options_set_tcp_port(options.get(), kTcpPort);
    tox_options_set_local_discovery_enabled(options.get(), false);
    const World::Node &node = world.spawn(options.get());

    const std::array<uint8_t, 64> payload{};
    constexpr uint32_t kTotalStreams = 66000;  // Exceeds EV_MAX_WATCHES (65536).
    for (uint32_t i = 0; i < kTotalStreams; ++i) {
        const uint32_t stream = tox_machine_accept(node.machine.get());
        ASSERT_NE(stream, 0u) << "Failed at iteration " << i;
        ASSERT_TRUE(tox_machine_read(node.machine.get(), stream, payload.data(), payload.size()));
        tox_machine_closed(node.machine.get(), stream);
        EXPECT_FALSE(tox_machine_read(node.machine.get(), stream, payload.data(), payload.size()));
    }
}

TEST(ToxMachine, LastOnlineTracksSimulatedTimeAndSavedataIsDeterministic)
{
    struct RunResult {
        uint64_t before;
        uint64_t after;
        std::vector<uint8_t> savedata;
    };

    auto run_once = []() -> RunResult {
        auto scenario = std::make_unique<Scenario>(true);
        EXPECT_TRUE(scenario->talk());
        const uint64_t before = tox_friend_get_last_online(scenario->alice->tox(), 0, nullptr);
        std::vector<uint8_t> savedata(tox_get_savedata_size(scenario->alice->tox()));
        EXPECT_TRUE(
            tox_get_savedata(scenario->alice->tox(), savedata.data(), savedata.size(), nullptr));

        const uint64_t target = scenario->world.now() + 600000;
        // Run in two 300s steps because World::run_until caps each call at 5 minutes.
        scenario->world.run_until([&] { return scenario->world.now() >= target; });
        scenario->world.run_until([&] { return scenario->world.now() >= target; });
        const uint64_t after = tox_friend_get_last_online(scenario->alice->tox(), 0, nullptr);
        return {before, after, std::move(savedata)};
    };

    const RunResult run1 = run_once();
    const RunResult run2 = run_once();

    EXPECT_EQ(run1.before, run2.before);
    EXPECT_EQ(run1.after, run2.after);
    EXPECT_EQ(run1.savedata, run2.savedata);
    // Uses deterministic non-zero epoch (~1,000,000s), not real wall-clock Unix time,
    // and advances with simulated time.
    EXPECT_GT(run1.before, 0u);
    EXPECT_LT(run1.before, 2000000u);
    EXPECT_GE(run1.after, run1.before + 500u);
}

TEST(ToxMachine, SetTimeIgnoresBackwardsTimestamps)
{
    Scenario scenario{true};
    ASSERT_TRUE(scenario.talk());

    const uint64_t t_high = scenario.world.now() + 60000;
    tox_machine_set_time(scenario.alice->machine.get(), t_high);
    tox_iterate(scenario.alice->tox(), scenario.alice);
    const uint64_t last_online_high = tox_friend_get_last_online(scenario.alice->tox(), 0, nullptr);

    // Attempt to jump backwards: must be ignored.
    tox_machine_set_time(scenario.alice->machine.get(), 1000);
    tox_iterate(scenario.alice->tox(), scenario.alice);
    const uint64_t last_online_after
        = tox_friend_get_last_online(scenario.alice->tox(), 0, nullptr);

    EXPECT_EQ(last_online_after, last_online_high);
}

TEST(ToxMachine, RandomUniformUsesBigEndianRejectionSampling)
{
    auto probe_disconnect_draws
        = [](std::array<uint8_t, 4> first_u32, std::array<uint8_t, 4> fallback_u32) -> uint32_t {
        struct ProbeNode {
            std::minstd_rand rng;
            bool trap_u32 = false;
            std::array<uint8_t, 4> first_u32{};
            std::array<uint8_t, 4> fallback_u32{};
            uint32_t u32_draws = 0;
            bool drop_opens = false;
            uint32_t dropped_opens = 0;
            ProbeNode *other = nullptr;
            std::vector<std::function<void()>> *events = nullptr;
            std::map<uint32_t, uint32_t> stream_map{};
            std::unique_ptr<Tox_Machine, decltype(&tox_machine_kill)> machine{
                nullptr, tox_machine_kill};
        };

        uint64_t now_ms = 1000;
        std::vector<std::function<void()>> events;
        ProbeNode relay{std::minstd_rand{111}};
        ProbeNode client{std::minstd_rand{222}};
        relay.events = &events;
        client.events = &events;
        client.first_u32 = first_u32;
        client.fallback_u32 = fallback_u32;
        relay.other = &client;
        client.other = &relay;

        auto on_random = [](uint8_t *b, uint32_t sz, void *ud) {
            auto *n = static_cast<ProbeNode *>(ud);
            if (n->trap_u32 && sz == 4) {
                const auto &src = (n->u32_draws == 0) ? n->first_u32 : n->fallback_u32;
                std::copy(src.begin(), src.end(), b);
                ++n->u32_draws;
                return;
            }
            for (uint32_t i = 0; i < sz; ++i) {
                b[i] = static_cast<uint8_t>(n->rng());
            }
        };
        auto noop_send = [](const uint8_t *, uint16_t, const uint8_t *, uint32_t, void *) { };
        auto on_open = [](uint32_t stream, const uint8_t *, uint16_t, void *ud) {
            auto *n = static_cast<ProbeNode *>(ud);
            if (n->drop_opens) {
                ++n->dropped_opens;
                return;
            }
            n->events->push_back([n, stream] {
                if (n->machine == nullptr || n->other->machine == nullptr) {
                    return;
                }
                const uint32_t accepted = tox_machine_accept(n->other->machine.get());
                n->stream_map[stream] = accepted;
                n->other->stream_map[accepted] = stream;
            });
        };
        auto on_write = [](uint32_t stream, const uint8_t *bytes, uint32_t sz, void *ud) {
            auto *n = static_cast<ProbeNode *>(ud);
            if (n->drop_opens) {
                return;
            }
            n->events->push_back([n, stream, data = std::vector<uint8_t>(bytes, bytes + sz)] {
                if (n->other->machine == nullptr) {
                    return;
                }
                const auto it = n->stream_map.find(stream);
                if (it != n->stream_map.end()) {
                    tox_machine_read(n->other->machine.get(), it->second, data.data(), data.size());
                }
            });
        };
        auto on_close = [](uint32_t stream, void *ud) {
            auto *n = static_cast<ProbeNode *>(ud);
            n->events->push_back([n, stream] {
                const auto it = n->stream_map.find(stream);
                if (it != n->stream_map.end()) {
                    const uint32_t peer_s = it->second;
                    n->stream_map.erase(it);
                    n->other->stream_map.erase(peer_s);
                    if (n->other->machine != nullptr) {
                        tox_machine_closed(n->other->machine.get(), peer_s);
                    }
                }
            });
        };

        const Options_Ptr server_opts(tox_options_new(nullptr), tox_options_free);
        tox_options_set_start_port(server_opts.get(), kUdpPort);
        tox_options_set_tcp_port(server_opts.get(), kTcpPort);
        tox_options_set_local_discovery_enabled(server_opts.get(), false);
        relay.machine.reset(tox_machine_new(server_opts.get(), now_ms, on_random, noop_send,
            on_open, on_write, on_close, &relay, nullptr));

        const Options_Ptr client_opts(tox_options_new(nullptr), tox_options_free);
        tox_options_set_udp_enabled(client_opts.get(), false);
        tox_options_set_tcp_port(client_opts.get(), 0);
        tox_options_set_local_discovery_enabled(client_opts.get(), false);
        client.machine.reset(tox_machine_new(client_opts.get(), now_ms, on_random, noop_send,
            on_open, on_write, on_close, &client, nullptr));

        Tox_Dht_Id relay_id;
        tox_self_get_dht_id(tox_machine_get_tox(relay.machine.get()), relay_id);
        EXPECT_TRUE(tox_add_tcp_relay(
            tox_machine_get_tox(client.machine.get()), "1.2.3.1", kTcpPort, relay_id, nullptr));

        for (int i = 0; i < 600; ++i) {
            now_ms += 50;
            for (const auto &ev : std::exchange(events, {})) {
                ev();
            }
            tox_machine_set_time(relay.machine.get(), now_ms);
            tox_machine_set_time(client.machine.get(), now_ms);
            tox_iterate(tox_machine_get_tox(relay.machine.get()), nullptr);
            tox_iterate(tox_machine_get_tox(client.machine.get()), nullptr);
        }
        EXPECT_FALSE(client.stream_map.empty());

        // Trigger handle_disconnected_relay -> random_range_u32(rng, 10), where
        // 2^32 mod 10 == 6, so big-endian values [0..5] must be rejected and >= 6 accepted.
        const uint32_t open_stream = client.stream_map.begin()->first;
        client.drop_opens = true;
        client.trap_u32 = true;
        client.u32_draws = 0;
        tox_machine_closed(client.machine.get(), open_stream);

        uint32_t draws = 0;
        for (int i = 0; i < 200 && client.dropped_opens == 0; ++i) {
            now_ms += 50;
            for (const auto &ev : std::exchange(events, {})) {
                ev();
            }
            tox_machine_set_time(client.machine.get(), now_ms);
            tox_iterate(tox_machine_get_tox(client.machine.get()), nullptr);
            if (client.dropped_opens > 0) {
                draws = client.u32_draws;
                client.trap_u32 = false;
            }
        }

        client.machine.reset();
        relay.machine.reset();
        events.clear();
        return draws;
    };

    // Big-endian 5 is in the rejection zone [0..5] for upper_bound=10, while big-endian 6 is not.
    EXPECT_EQ(probe_disconnect_draws({0x00, 0x00, 0x00, 0x00}, {0x00, 0x00, 0x00, 0x06}), 2u);
    EXPECT_EQ(probe_disconnect_draws({0x00, 0x00, 0x00, 0x05}, {0x00, 0x00, 0x00, 0x06}), 2u);
    EXPECT_EQ(probe_disconnect_draws({0x00, 0x00, 0x00, 0x06}, {0x00, 0x00, 0x00, 0x07}), 1u);
}

TEST(ToxMachine, Ipv4OnlyMachineRejectsNonMappedIpv6PacketsAndAcceptsZeroLengthPacket)
{
    World world{1};
    const Options_Ptr options(tox_options_new(nullptr), tox_options_free);
    ASSERT_NE(options, nullptr);
    tox_options_set_ipv6_enabled(options.get(), false);
    const World::Node &node = world.spawn(options.get());

    const Ip native_v6 = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    const Ip mapped_v4 = ip_of(9);
    const std::array<uint8_t, 16> packet{};

    EXPECT_FALSE(tox_machine_receive(
        node.machine.get(), native_v6.data(), kUdpPort, packet.data(), packet.size()));
    EXPECT_TRUE(tox_machine_receive(
        node.machine.get(), mapped_v4.data(), kUdpPort, packet.data(), packet.size()));
    EXPECT_TRUE(
        tox_machine_receive(node.machine.get(), mapped_v4.data(), kUdpPort, packet.data(), 0));
    tox_iterate(node.tox(), nullptr);
}

TEST(ToxMachine, LargeUdpBurstDrainsWithoutQuadraticOverhead)
{
    World world{1};
    const Options_Ptr options(tox_options_new(nullptr), tox_options_free);
    ASSERT_NE(options, nullptr);
    tox_options_set_local_discovery_enabled(options.get(), false);
    const World::Node &node = world.spawn(options.get());

    const Ip from = ip_of(9);
    const std::array<uint8_t, 64> packet{};

    // Queue ~1.5 MiB across multiple rounds and drain completely each time to exercise
    // geometric growth, offset compaction, and shrinking/freeing on drain.
    for (int round = 0; round < 3; ++round) {
        for (int i = 0; i < 15000; ++i) {
            ASSERT_TRUE(tox_machine_receive(
                node.machine.get(), from.data(), kUdpPort, packet.data(), packet.size()));
        }
        tox_machine_set_time(node.machine.get(), 2000 + static_cast<uint64_t>(round) * 100);
        tox_iterate(node.tox(), nullptr);
    }
}

TEST(ToxMachine, FailsWhenToxFails)
{
    const Options_Ptr options(tox_options_new(nullptr), tox_options_free);
    ASSERT_NE(options, nullptr);
    tox_options_set_proxy_type(options.get(), TOX_PROXY_TYPE_SOCKS5);
    tox_options_set_proxy_port(options.get(), 0);
    Tox_Err_New err;
    EXPECT_EQ(tox_machine_new(
                  options.get(), 1000, [](uint8_t *, uint32_t, void *) { },
                  [](const uint8_t *, uint16_t, const uint8_t *, uint32_t, void *) { },
                  [](uint32_t, const uint8_t *, uint16_t, void *) { },
                  [](uint32_t, const uint8_t *, uint32_t, void *) { }, [](uint32_t, void *) { },
                  nullptr, &err),
        nullptr);
    EXPECT_EQ(err, TOX_ERR_NEW_PROXY_BAD_PORT);
}

}  // namespace

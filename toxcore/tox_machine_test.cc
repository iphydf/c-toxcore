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

Ip ip_of(uint8_t node) { return {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 1, 2, 3, node}; }

// Machines on a network in memory. Everything arrives in the next step.
class World {
public:
    struct Node {
        World *world;
        uint8_t id;
        std::unique_ptr<Tox_Machine, decltype(&tox_machine_kill)> machine{
            nullptr, tox_machine_kill};
        std::string received;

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
        nodes_.push_back(std::unique_ptr<Node>(new Node{this, id}));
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
        const Ip from = ip_of(self(user_data).id);
        if (Node *to = world.find(ip); to != nullptr && port == kUdpPort) {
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
            if (std::equal(ip, ip + TOX_MACHINE_IP_SIZE, ip_of(node->id).begin())) {
                return node.get();
            }
        }
        return nullptr;
    }

    std::independent_bits_engine<std::mt19937, 8, uint32_t> random_;
    uint64_t now_ = 1000;
    uint64_t packets_ = 0;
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
    const World::Node &node = world.spawn(nullptr);
    const uint32_t stream = tox_machine_accept(node.machine.get());
    EXPECT_NE(stream, 0);
    EXPECT_TRUE(tox_machine_read(node.machine.get(), stream, ip_of(1).data(), TOX_MACHINE_IP_SIZE));
    EXPECT_TRUE(tox_machine_read(node.machine.get(), stream, ip_of(1).data(), 0));
    EXPECT_FALSE(
        tox_machine_read(node.machine.get(), stream + 1, ip_of(1).data(), TOX_MACHINE_IP_SIZE));
    EXPECT_FALSE(
        tox_machine_read(node.machine.get(), UINT32_MAX, ip_of(1).data(), TOX_MACHINE_IP_SIZE));
}

TEST(ToxMachine, FailsWhenToxFails)
{
    const Options_Ptr options(tox_options_new(nullptr), tox_options_free);
    ASSERT_NE(options, nullptr);
    tox_options_set_proxy_type(options.get(), TOX_PROXY_TYPE_SOCKS5);
    tox_options_set_proxy_port(options.get(), 0);
    Tox_Err_New err;
    EXPECT_EQ(tox_machine_new(
                  options.get(), 1000, [](uint8_t *, uint32_t, void *) {},
                  [](const uint8_t *, uint16_t, const uint8_t *, uint32_t, void *) {},
                  [](uint32_t, const uint8_t *, uint16_t, void *) {},
                  [](uint32_t, const uint8_t *, uint32_t, void *) {}, [](uint32_t, void *) {},
                  nullptr, &err),
        nullptr);
    EXPECT_EQ(err, TOX_ERR_NEW_PROXY_BAD_PORT);
}

}  // namespace

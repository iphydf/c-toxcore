#include "DHT.h"

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <memory>
#include <random>
#include <vector>

#include "../testing/support/public/simulated_environment.hh"
#include "DHT_test_util.hh"
#include "attributes.h"
#include "crypto_core.h"
#include "crypto_core_test_util.hh"
#include "logger.h"
#include "mono_time.h"
#include "network.h"
#include "network_test_util.hh"
#include "os_event.h"
#include "test_util.hh"

namespace {

using ::testing::Each;
using ::testing::ElementsAre;
using ::testing::Eq;
using ::testing::PrintToString;
using ::testing::UnorderedElementsAre;
using namespace tox::test;

using SecretKey = std::array<std::uint8_t, CRYPTO_SECRET_KEY_SIZE>;

struct KeyPair {
    PublicKey pk;
    SecretKey sk;

    explicit KeyPair(const Random *_Nonnull rng) { crypto_new_keypair(rng, pk.data(), sk.data()); }
};

TEST(IdClosest, KeyIsClosestToItself)
{
    SimulatedEnvironment env{12345};
    auto c_rng = env.fake_random().c_random();

    PublicKey pk0 = random_pk(&c_rng);
    PublicKey pk1;
    do {
        // Get a random key that's not the same as pk0.
        pk1 = random_pk(&c_rng);
    } while (pk0 == pk1);

    EXPECT_EQ(id_closest(pk0.data(), pk0.data(), pk1.data()), 1);
}

TEST(IdClosest, IdenticalKeysAreSameDistance)
{
    SimulatedEnvironment env{12345};
    auto c_rng = env.fake_random().c_random();

    PublicKey pk0 = random_pk(&c_rng);
    PublicKey pk1 = random_pk(&c_rng);

    EXPECT_EQ(id_closest(pk0.data(), pk1.data(), pk1.data()), 0);
}

TEST(IdClosest, DistanceIsCommutative)
{
    SimulatedEnvironment env{12345};
    auto c_rng = env.fake_random().c_random();

    PublicKey pk0 = random_pk(&c_rng);
    PublicKey pk1 = random_pk(&c_rng);
    PublicKey pk2 = random_pk(&c_rng);

    ASSERT_NE(pk1, pk2);  // RNG can't produce the same random key twice

    // Two non-equal keys can't have the same distance from any given key.
    EXPECT_NE(id_closest(pk0.data(), pk1.data(), pk2.data()), 0);

    if (id_closest(pk0.data(), pk1.data(), pk2.data()) == 1) {
        EXPECT_EQ(id_closest(pk0.data(), pk2.data(), pk1.data()), 2);
    }

    if (id_closest(pk0.data(), pk1.data(), pk2.data()) == 2) {
        EXPECT_EQ(id_closest(pk0.data(), pk2.data(), pk1.data()), 1);
    }
}

TEST(IdClosest, SmallXorDistanceIsCloser)
{
    PublicKey const pk0 = {0xaa};
    PublicKey const pk1 = {0xa0};
    PublicKey const pk2 = {0x0a};

    EXPECT_EQ(id_closest(pk0.data(), pk1.data(), pk2.data()), 1);
}

TEST(IdClosest, DistinctKeysCannotHaveTheSameDistance)
{
    PublicKey const pk0 = {0x06};
    PublicKey const pk1 = {0x00};
    PublicKey pk2 = {0x00};

    for (std::uint8_t i = 1; i < 0xff; ++i) {
        pk2[0] = i;
        EXPECT_NE(id_closest(pk0.data(), pk1.data(), pk2.data()), 0);
    }
}

TEST(AddToList, OverridesKeysWithCloserKeys)
{
    PublicKey const self_pk = {0xaa};
    PublicKey const keys[] = {
        {0xa0},  // closest
        {0x0a},  //
        {0x0b},  //
        {0x0c},  //
        {0x0d},  //
        {0xa1},  // closer than the 4 keys above
    };

    std::array<Node_format, 4> nodes{};

    IP_Port ip_port = {};
    EXPECT_TRUE(add_to_list(nodes.data(), nodes.size(), keys[0].data(), &ip_port, self_pk.data()));
    EXPECT_TRUE(add_to_list(nodes.data(), nodes.size(), keys[1].data(), &ip_port, self_pk.data()));
    EXPECT_TRUE(add_to_list(nodes.data(), nodes.size(), keys[2].data(), &ip_port, self_pk.data()));
    EXPECT_TRUE(add_to_list(nodes.data(), nodes.size(), keys[3].data(), &ip_port, self_pk.data()));

    EXPECT_EQ(to_array(nodes[0].public_key), keys[0]);
    EXPECT_EQ(to_array(nodes[1].public_key), keys[1]);
    EXPECT_EQ(to_array(nodes[2].public_key), keys[2]);
    EXPECT_EQ(to_array(nodes[3].public_key), keys[3]);

    // key 4 is less close than keys 0-3
    EXPECT_FALSE(add_to_list(nodes.data(), nodes.size(), keys[4].data(), &ip_port, self_pk.data()));
    // 5 is closer than all except key 0
    EXPECT_TRUE(add_to_list(nodes.data(), nodes.size(), keys[5].data(), &ip_port, self_pk.data()));

    EXPECT_EQ(to_array(nodes[0].public_key), keys[0]);
    EXPECT_EQ(to_array(nodes[1].public_key), keys[5]);
    EXPECT_EQ(to_array(nodes[2].public_key), keys[1]);
    EXPECT_EQ(to_array(nodes[3].public_key), keys[2]);
}

Node_format fill(Node_format v, PublicKey const &pk, IP_Port const &ip_port)
{
    std::copy(pk.begin(), pk.end(), v.public_key);
    v.ip_port = ip_port;
    return v;
}

TEST(AddToList, AddsFirstKeysInOrder)
{
    SimulatedEnvironment env{12345};
    auto c_rng = env.fake_random().c_random();

    // Make cmp_key the furthest away from 00000... as possible, so all initial inserts succeed.
    PublicKey const cmp_pk{0xff, 0xff, 0xff, 0xff};

    // Generate a bunch of other keys, sorted by distance from cmp_pk.
    auto const keys
        = sorted(array_of<20>(random_pk, &c_rng), [&cmp_pk](auto const &pk1, auto const &pk2) {
              return id_closest(cmp_pk.data(), pk1.data(), pk2.data()) == 1;
          });
    auto const ips = array_of<20>(increasing_ip_port(0, &c_rng));

    std::vector<Node_format> nodes(4);

    // Add a bunch of nodes.
    ASSERT_TRUE(add_to_list(nodes.data(), nodes.size(), keys[2].data(), &ips[2], cmp_pk.data()))
        << "failed to insert\n"
        << "  cmp_pk = " << cmp_pk << "\n"
        << "  pk     = " << keys[2] << "\n"
        << "  nodes_list = " << PrintToString(nodes);
    ASSERT_TRUE(add_to_list(nodes.data(), nodes.size(), keys[5].data(), &ips[5], cmp_pk.data()))
        << "failed to insert\n"
        << "  cmp_pk = " << cmp_pk << "\n"
        << "  pk     = " << keys[5] << "\n"
        << "  nodes_list = " << PrintToString(nodes);
    ASSERT_TRUE(add_to_list(nodes.data(), nodes.size(), keys[7].data(), &ips[7], cmp_pk.data()))
        << "failed to insert\n"
        << "  cmp_pk = " << cmp_pk << "\n"
        << "  pk     = " << keys[7] << "\n"
        << "  nodes_list = " << PrintToString(nodes);
    ASSERT_TRUE(add_to_list(nodes.data(), nodes.size(), keys[9].data(), &ips[9], cmp_pk.data()))
        << "failed to insert\n"
        << "  cmp_pk = " << cmp_pk << "\n"
        << "  pk     = " << keys[9] << "\n"
        << "  nodes_list = " << PrintToString(nodes);

    // They should all appear in order.
    EXPECT_THAT(nodes,
        ElementsAre(  //
            fill(Node_format{}, keys[2], ips[2]),  //
            fill(Node_format{}, keys[5], ips[5]),  //
            fill(Node_format{}, keys[7], ips[7]),  //
            fill(Node_format{}, keys[9], ips[9])));

    // Adding another node that's further away will not happen.
    ASSERT_FALSE(add_to_list(nodes.data(), nodes.size(), keys[10].data(), &ips[10], cmp_pk.data()))
        << "incorrectly inserted\n"
        << "  cmp_pk = " << cmp_pk << "\n"
        << "  pk     = " << keys[10] << "\n"
        << "  nodes_list = " << PrintToString(nodes);

    // Now shuffle each time we add a node, which should work fine.
    std::minstd_rand mt_rng;

    // Adding one that's closer will happen.
    std::shuffle(nodes.begin(), nodes.end(), mt_rng);
    ASSERT_TRUE(add_to_list(nodes.data(), nodes.size(), keys[8].data(), &ips[8], cmp_pk.data()))
        << "failed to insert\n"
        << "  cmp_pk = " << cmp_pk << "\n"
        << "  pk     = " << keys[8] << "\n"
        << "  nodes_list = " << PrintToString(nodes);

    EXPECT_THAT(nodes,
        UnorderedElementsAre(  //
            fill(Node_format{}, keys[2], ips[2]),  //
            fill(Node_format{}, keys[5], ips[5]),  //
            fill(Node_format{}, keys[7], ips[7]),  //
            fill(Node_format{}, keys[8], ips[8])));

    // Adding one that's closer than almost all of them will happen.
    std::shuffle(nodes.begin(), nodes.end(), mt_rng);
    ASSERT_TRUE(add_to_list(nodes.data(), nodes.size(), keys[4].data(), &ips[4], cmp_pk.data()))
        << "failed to insert\n"
        << "  cmp_pk = " << cmp_pk << "\n"
        << "  pk     = " << keys[4] << "\n"
        << "  nodes_list = " << PrintToString(nodes);

    EXPECT_THAT(nodes,
        UnorderedElementsAre(  //
            fill(Node_format{}, keys[2], ips[2]),  //
            fill(Node_format{}, keys[4], ips[4]),  //
            fill(Node_format{}, keys[5], ips[5]),  //
            fill(Node_format{}, keys[7], ips[7])));

    // Adding one that's closer than all of them will happen.
    std::shuffle(nodes.begin(), nodes.end(), mt_rng);
    ASSERT_TRUE(add_to_list(nodes.data(), nodes.size(), keys[1].data(), &ips[1], cmp_pk.data()))
        << "failed to insert\n"
        << "  cmp_pk = " << cmp_pk << "\n"
        << "  pk     = " << keys[1] << "\n"
        << "  nodes_list = " << PrintToString(nodes);

    EXPECT_THAT(nodes,
        UnorderedElementsAre(  //
            fill(Node_format{}, keys[1], ips[1]),  //
            fill(Node_format{}, keys[2], ips[2]),  //
            fill(Node_format{}, keys[4], ips[4]),  //
            fill(Node_format{}, keys[5], ips[5])));
}

TEST(AddToList, KeepsKeysInOrder)
{
    SimulatedEnvironment env{12345};
    auto c_rng = env.fake_random().c_random();

    // Any random cmp_pk should work, as well as the smallest or (approximately) largest pk.
    for (PublicKey const cmp_pk : {random_pk(&c_rng), PublicKey{0x00}, PublicKey{0xff, 0xff}}) {
        auto const by_distance = [&cmp_pk](auto const &node1, auto const &node2) {
            return id_closest(cmp_pk.data(), node1.public_key, node2.public_key) == 1;
        };

        // Generate a bunch of other keys, not sorted.
        auto const nodes = vector_of(16, random_node_format, &c_rng);

        std::vector<Node_format> node_list(4);

        // Add all of them.
        for (Node_format const &node : nodes) {
            add_to_list(
                node_list.data(), node_list.size(), node.public_key, &node.ip_port, cmp_pk.data());
            // Nodes should always be sorted.
            EXPECT_THAT(node_list, Eq(sorted(node_list, by_distance)));
        }
    }
}

TEST(Request, CreateAndParse)
{
    SimulatedEnvironment env{12345};
    auto c_mem = env.fake_memory().c_memory();
    auto c_rng = env.fake_random().c_random();

    // Peers.
    const KeyPair sender(&c_rng);
    const KeyPair receiver(&c_rng);
    const std::uint8_t sent_pkt_id = CRYPTO_PACKET_FRIEND_REQ;

    // Encoded packet.
    std::array<std::uint8_t, MAX_CRYPTO_REQUEST_SIZE> packet;

    // Received components.
    PublicKey pk;
    std::array<std::uint8_t, MAX_CRYPTO_REQUEST_SIZE> incoming;
    std::uint8_t recvd_pkt_id;

    // Request data: maximum payload is 918 bytes, so create a payload 1 byte larger than max.
    std::vector<std::uint8_t> outgoing(919);
    random_bytes(&c_rng, outgoing.data(), outgoing.size());

    EXPECT_LT(create_request(&c_mem, &c_rng, sender.pk.data(), sender.sk.data(), packet.data(),
                  receiver.pk.data(), outgoing.data(), outgoing.size(), sent_pkt_id),
        0);

    // Pop one element so the payload is 918 bytes. Packing should now succeed.
    outgoing.pop_back();

    const int max_sent_length = create_request(&c_mem, &c_rng, sender.pk.data(), sender.sk.data(),
        packet.data(), receiver.pk.data(), outgoing.data(), outgoing.size(), sent_pkt_id);
    ASSERT_GT(max_sent_length, 0);  // success.

    // Check that handle_request rejects packets larger than the maximum created packet size.
    EXPECT_LT(handle_request(&c_mem, receiver.pk.data(), receiver.sk.data(), pk.data(),
                  incoming.data(), &recvd_pkt_id, packet.data(), max_sent_length + 1),
        0);

    // Now try all possible packet sizes from max (918) to 0.
    while (!outgoing.empty()) {
        // Pack:
        const int sent_length = create_request(&c_mem, &c_rng, sender.pk.data(), sender.sk.data(),
            packet.data(), receiver.pk.data(), outgoing.data(), outgoing.size(), sent_pkt_id);
        ASSERT_GT(sent_length, 0);

        // Unpack:
        const int recvd_length = handle_request(&c_mem, receiver.pk.data(), receiver.sk.data(),
            pk.data(), incoming.data(), &recvd_pkt_id, packet.data(), sent_length);
        ASSERT_GE(recvd_length, 0);

        EXPECT_EQ(
            std::vector<std::uint8_t>(incoming.begin(), incoming.begin() + recvd_length), outgoing);

        outgoing.pop_back();
    }
}

// Alice can only find Bob because he contacts her.
TEST(FriendSearch, FindsAFriendWhoContactsUs)
{
    SimulatedEnvironment env{12345};
    WrappedDHT alice(env, 33445);
    WrappedDHT bob(env, 33445);
    const IP_Port alice_ip_port = alice.get_ip_port();
    const IP_Port bob_ip_port = bob.get_ip_port();

    // Alice already knows enough nodes that are as close to her as Bob.
    const Random *rng = &alice.node().c_random;
    while (node_addable_to_close_list(alice.get_dht(), bob.dht_public_key(), &bob_ip_port)) {
        const Node_format node = random_node_format(rng);
        addto_lists(alice.get_dht(), &node.ip_port, node.public_key);
    }

    std::uint32_t token;
    ASSERT_EQ(dht_addfriend(alice.get_dht(), bob.dht_public_key(), nullptr, nullptr, 0, &token), 0);
    dht_bootstrap(bob.get_dht(), &alice_ip_port, alice.dht_public_key());

    for (int i = 0; i < 10; ++i) {
        alice.poll();
        bob.poll();
        env.advance_time(100);
    }

    IP_Port found;
    ASSERT_EQ(dht_getfriendip(alice.get_dht(), bob.dht_public_key(), &found), 1);
    EXPECT_TRUE(ipport_equal(&found, &bob_ip_port));
}

TEST(FriendSearch, RediscoversTimedOutFriendWhenCloseListFull)
{
    SimulatedEnvironment env{12345};
    WrappedDHT alice(env, 33445);
    WrappedDHT bob(env, 33445);
    const IP_Port alice_ip_port = alice.get_ip_port();
    const IP_Port bob_ip_port = bob.get_ip_port();

    auto fill_close_list = [&]() {
        const Random *rng = &alice.node().c_random;
        while (node_addable_to_close_list(alice.get_dht(), bob.dht_public_key(), &bob_ip_port)) {
            const Node_format node = random_node_format(rng);
            addto_lists(alice.get_dht(), &node.ip_port, node.public_key);
        }
    };
    fill_close_list();

    std::uint32_t token;
    ASSERT_EQ(dht_addfriend(alice.get_dht(), bob.dht_public_key(), nullptr, nullptr, 0, &token), 0);
    dht_bootstrap(bob.get_dht(), &alice_ip_port, alice.dht_public_key());

    for (int i = 0; i < 10; ++i) {
        alice.poll();
        bob.poll();
        env.advance_time(100);
    }

    IP_Port found;
    ASSERT_EQ(dht_getfriendip(alice.get_dht(), bob.dht_public_key(), &found), 1);
    ASSERT_TRUE(ipport_equal(&found, &bob_ip_port));

    // Let Bob's friend association time out while keeping Alice's close list full.
    bool block_bob = true;
    env.simulation().net().add_filter([&](const Packet &p) {
        return !block_bob
            || (!ip_equal(&p.from.ip, &bob_ip_port.ip) && !ip_equal(&p.to.ip, &bob_ip_port.ip));
    });
    for (int s = 0; s < BAD_NODE_TIMEOUT + 10; ++s) {
        alice.poll();
        env.advance_time(1000);
    }
    fill_close_list();

    // Friend still exists in DHT, so dht_getfriendip must return 0 (not -1).
    ASSERT_EQ(dht_getfriendip(alice.get_dht(), bob.dht_public_key(), &found), 0);

    // Bob contacts Alice again; Alice must ping Bob back and rediscover him.
    block_bob = false;
    dht_bootstrap(bob.get_dht(), &alice_ip_port, alice.dht_public_key());
    for (int i = 0; i < 20; ++i) {
        alice.poll();
        bob.poll();
        env.advance_time(100);
    }

    ASSERT_EQ(dht_getfriendip(alice.get_dht(), bob.dht_public_key(), &found), 1);
    EXPECT_TRUE(ipport_equal(&found, &bob_ip_port));
}

TEST(FriendSearch, RediscoversFriendWhoChangedAddressWhenCloseListFull)
{
    SimulatedEnvironment env{12345};
    WrappedDHT alice(env, 33445);
    WrappedDHT bob(env, 33445);
    const IP_Port alice_ip_port = alice.get_ip_port();
    const IP_Port bob_old_ip_port = bob.get_ip_port();
    IP_Port bob_new_ip_port = bob_old_ip_port;
    bob_new_ip_port.ip = make_ip(0x14636363);

    const Random *rng = &alice.node().c_random;
    while (node_addable_to_close_list(alice.get_dht(), bob.dht_public_key(), &bob_new_ip_port)) {
        const Node_format node = random_node_format(rng);
        addto_lists(alice.get_dht(), &node.ip_port, node.public_key);
    }

    bool bob_moved = false;
    env.simulation().net().add_filter([&](Packet &p) {
        if (!bob_moved) {
            return true;
        }
        if (ip_equal(&p.to.ip, &bob_old_ip_port.ip)) {
            return false;
        }
        if (ip_equal(&p.from.ip, &bob_old_ip_port.ip)) {
            p.from.ip = bob_new_ip_port.ip;
        } else if (ip_equal(&p.to.ip, &bob_new_ip_port.ip)) {
            p.to.ip = bob_old_ip_port.ip;
        }
        return true;
    });

    std::uint32_t token;
    ASSERT_EQ(dht_addfriend(alice.get_dht(), bob.dht_public_key(), nullptr, nullptr, 0, &token), 0);
    dht_bootstrap(bob.get_dht(), &alice_ip_port, alice.dht_public_key());

    for (int i = 0; i < 10; ++i) {
        alice.poll();
        bob.poll();
        env.advance_time(100);
    }

    IP_Port found;
    ASSERT_EQ(dht_getfriendip(alice.get_dht(), bob.dht_public_key(), &found), 1);
    ASSERT_TRUE(ipport_equal(&found, &bob_old_ip_port));

    // Bob moves to a new IP before timeout and contacts Alice directly.
    bob_moved = true;
    env.advance_time(3000);
    dht_bootstrap(bob.get_dht(), &alice_ip_port, alice.dht_public_key());

    for (int i = 0; i < 20; ++i) {
        alice.poll();
        bob.poll();
        env.advance_time(100);
    }

    ASSERT_EQ(dht_getfriendip(alice.get_dht(), bob.dht_public_key(), &found), 1);
    EXPECT_TRUE(ipport_equal(&found, &bob_new_ip_port));
}

TEST(FriendSearch, RateLimitsReplayedFriendNodesRequests)
{
    SimulatedEnvironment env{12345};
    WrappedDHT alice(env, 33445);
    WrappedDHT bob(env, 33445);
    const IP_Port alice_ip_port = alice.get_ip_port();
    const IP_Port bob_ip_port = bob.get_ip_port();
    const IP_Port spoofed_src = {make_ip(0x14555555), net_htons(12345)};

    std::vector<std::uint8_t> captured_nodes_req;
    int pings_to_victim = 0;

    env.simulation().net().add_filter([&](const Packet &p) {
        if (ip_equal(&p.from.ip, &bob_ip_port.ip) && ip_equal(&p.to.ip, &alice_ip_port.ip)) {
            if (captured_nodes_req.empty() && !p.data.empty()
                && p.data[0] == NET_PACKET_NODES_REQUEST) {
                captured_nodes_req = p.data;
            }
            return false;
        }
        if (ip_equal(&p.from.ip, &alice_ip_port.ip) && ip_equal(&p.to.ip, &spoofed_src.ip)
            && !p.data.empty() && p.data[0] == NET_PACKET_PING_REQUEST) {
            ++pings_to_victim;
        }
        return true;
    });

    std::uint32_t token;
    ASSERT_EQ(dht_addfriend(alice.get_dht(), bob.dht_public_key(), nullptr, nullptr, 0, &token), 0);

    dht_bootstrap(bob.get_dht(), &alice_ip_port, alice.dht_public_key());
    bob.poll();
    ASSERT_FALSE(captured_nodes_req.empty());

    // Replay the captured packet 50 times in 500ms with a spoofed source address.
    for (int i = 0; i < 50; ++i) {
        Packet pkt{};
        pkt.from = spoofed_src;
        pkt.to = alice_ip_port;
        pkt.data = captured_nodes_req;
        pkt.is_tcp = false;
        env.simulation().net().send_packet(pkt);
    }

    for (int i = 0; i < 10; ++i) {
        alice.poll();
        env.advance_time(50);
    }

    EXPECT_EQ(pings_to_victim, 1);

    // After the cooldown elapses, a fresh request is allowed to trigger one more ping.
    env.advance_time(3000);
    Packet pkt{};
    pkt.from = spoofed_src;
    pkt.to = alice_ip_port;
    pkt.data = captured_nodes_req;
    pkt.is_tcp = false;
    env.simulation().net().send_packet(pkt);
    env.advance_time(50);
    alice.poll();
    EXPECT_EQ(pings_to_victim, 2);
}

// Alice and Bob know their addresses from other nodes, but can't reach each other directly.
TEST(HolePunching, SlowsDownIfItNeverWorks)
{
    SimulatedEnvironment env{12345};
    std::vector<std::unique_ptr<WrappedDHT>> nodes;
    for (int i = 0; i < 10; ++i) {
        nodes.push_back(std::make_unique<WrappedDHT>(env, 33445));
        const IP_Port ip_port = nodes[0]->get_ip_port();
        dht_bootstrap(nodes[i]->get_dht(), &ip_port, nodes[0]->dht_public_key());
    }
    WrappedDHT &alice = *nodes[8];
    WrappedDHT &bob = *nodes[9];

    int num_packets = 0;
    bool has_moved = false;
    const IP_Port alice_ip_port = alice.get_ip_port();
    const IP_Port bob_ip_port = bob.get_ip_port();
    IP_Port new_ip_port = bob_ip_port;
    new_ip_port.ip.value.v4.uint32 = net_htonl(0x15010101);
    env.simulation().net().add_filter([&](Packet &p) {
        if (has_moved && ip_equal(&p.to.ip, &bob_ip_port.ip)) {
            return false;
        }
        if (ip_equal(&p.to.ip, &new_ip_port.ip)) {
            p.to.ip = bob_ip_port.ip;
        }
        const bool from_alice = ip_equal(&p.from.ip, &alice_ip_port.ip);
        const bool from_bob = ip_equal(&p.from.ip, &bob_ip_port.ip);
        const bool to_alice = ip_equal(&p.to.ip, &alice_ip_port.ip);
        const bool to_bob = ip_equal(&p.to.ip, &bob_ip_port.ip);
        if (from_alice && to_bob) {
            ++num_packets;
        }
        if (from_bob && has_moved) {
            p.from.ip = new_ip_port.ip;
        }
        return !(from_alice && to_bob) && !(from_bob && to_alice);
    });

    std::uint32_t token;
    ASSERT_EQ(dht_addfriend(alice.get_dht(), bob.dht_public_key(), nullptr, nullptr, 0, &token), 0);
    ASSERT_EQ(dht_addfriend(bob.get_dht(), alice.dht_public_key(), nullptr, nullptr, 0, &token), 0);

    const auto run_minutes = [&](int minutes) {
        for (int i = 0; i < minutes * 60; ++i) {
            for (const auto &node : nodes) {
                node->poll();
            }
            env.advance_time(1000);
        }
    };

    run_minutes(1);
    EXPECT_GT(num_packets, 100);
    run_minutes(4);
    num_packets = 0;
    run_minutes(10);
    // Fewer than 2 packets per second.
    EXPECT_LT(num_packets, 1200);

    // It may work after Bob moved to another network, so they try that soon.
    has_moved = true;
    num_packets = 0;
    run_minutes(3);
    EXPECT_GT(num_packets, 150);
}

TEST(PackNodes, NodesHaveThePackedNodeSize)
{
    SimulatedEnvironment env{12345};
    auto c_mem = env.fake_memory().c_memory();
    Logger *log = logger_new(&c_mem);
    ASSERT_NE(log, nullptr);

    for (const IP_Type type : {IP_TYPE_V4, IP_TYPE_V6}) {
        Node_format node{};
        node.ip_port.ip.type = type;
        node.ip_port.port = net_htons(33445);

        std::array<std::uint8_t, PACKED_NODE_SIZE_IP6> data{};
        const int packed = pack_nodes(log, data.data(), data.size(), &node, 1);
        EXPECT_EQ(packed, packed_node_size(type));

        Node_format unpacked{};
        std::uint16_t processed = 0;
        EXPECT_EQ(unpack_nodes(&unpacked, 1, &processed, data.data(), data.size(), false), 1);
        EXPECT_EQ(processed, packed);
        EXPECT_EQ(unpacked.ip_port.ip.type, type);
    }

    logger_kill(log);
}

TEST(AnnounceNodes, SetAndTest)
{
    SimulatedEnvironment env{12345};
    auto c_mem = env.fake_memory().c_memory();
    auto c_rng = env.fake_random().c_random();

    // Use FakeNetwork instead of Test_Network (which wrapped os_network)
    auto node = env.create_node();
    struct Network net_struct = node->c_network;

    Logger *log = logger_new(&c_mem);
    ASSERT_NE(log, nullptr);

    Mono_Time *mono_time = mono_time_new(&c_mem, nullptr, nullptr);
    ASSERT_NE(mono_time, nullptr);

    // Hook up simulation clock to mono_time
    mono_time_set_current_time_callback(
        mono_time,
        [](void *user_data) -> std::uint64_t {
            auto *clock = static_cast<FakeClock *>(user_data);
            return clock->current_time_ms();
        },
        &env.fake_clock());

    Ptr<Ev> ev(os_event_new(&c_mem, log));
    Ptr<Networking_Core> net(new_networking_no_udp(log, &c_mem, &net_struct, ev.get()));
    ASSERT_NE(net, nullptr);
    Ptr<DHT> dht(
        new_dht(log, &c_mem, &c_mem, &c_rng, &net_struct, mono_time, net.get(), true, true));
    ASSERT_NE(dht, nullptr);

    std::uint8_t pk_data[CRYPTO_PUBLIC_KEY_SIZE];
    std::memcpy(pk_data, dht_get_self_public_key(dht.get()), sizeof(pk_data));
    PublicKey self_pk(to_array(pk_data));

    PublicKey pk1 = random_pk(&c_rng);
    ASSERT_NE(pk1, self_pk);

    // Test with maximally close key to self
    pk_data[CRYPTO_PUBLIC_KEY_SIZE - 1] = ~pk_data[CRYPTO_PUBLIC_KEY_SIZE - 1];
    PublicKey pk2(to_array(pk_data));
    ASSERT_NE(pk2, pk1);

    IP_Port ip_port = {};
    ip_port.ip.type = IP_TYPE_V4;

    set_announce_node(dht.get(), pk1.data());
    set_announce_node(dht.get(), pk2.data());

    EXPECT_TRUE(addto_lists(dht.get(), &ip_port, pk1.data()));
    EXPECT_TRUE(addto_lists(dht.get(), &ip_port, pk2.data()));

    Node_format nodes[MAX_SENT_NODES];
    EXPECT_EQ(0, get_close_nodes(dht.get(), self_pk.data(), nodes, IP_TYPE_UNSPEC, true, true));
    set_announce_node(dht.get(), pk1.data());
    set_announce_node(dht.get(), pk2.data());
    EXPECT_EQ(2, get_close_nodes(dht.get(), self_pk.data(), nodes, IP_TYPE_UNSPEC, true, true));

    mono_time_free(&c_mem, mono_time);
    logger_kill(log);
}

TEST(AddFriend, GivesEachUserOfAKeyItsOwnLock)
{
    SimulatedEnvironment env{12345};
    auto c_mem = env.fake_memory().c_memory();
    auto c_rng = env.fake_random().c_random();
    auto node = env.create_node();
    struct Network net_struct = node->c_network;

    Logger *log = logger_new(&c_mem);
    ASSERT_NE(log, nullptr);
    Mono_Time *mono_time = mono_time_new(&c_mem, nullptr, nullptr);
    ASSERT_NE(mono_time, nullptr);
    Ptr<Ev> ev(os_event_new(&c_mem, log));
    ASSERT_NE(ev, nullptr);
    Ptr<Networking_Core> net(new_networking_no_udp(log, &c_mem, &net_struct, ev.get()));
    ASSERT_NE(net, nullptr);
    Ptr<DHT> dht(
        new_dht(log, &c_mem, &c_mem, &c_rng, &net_struct, mono_time, net.get(), true, true));
    ASSERT_NE(dht, nullptr);

    const PublicKey pk = random_pk(&c_rng);
    const std::uint16_t before = dht_get_num_friends(dht.get());

    std::uint32_t first = 0;
    std::uint32_t second = 0;
    ASSERT_EQ(dht_addfriend(dht.get(), pk.data(), nullptr, nullptr, 0, &first), 0);
    ASSERT_EQ(dht_addfriend(dht.get(), pk.data(), nullptr, nullptr, 1, &second), 0);
    EXPECT_NE(first, 0);
    EXPECT_NE(second, 0);
    EXPECT_NE(first, second);

    // The friend stays while either still holds its lock.
    EXPECT_EQ(dht_delfriend(dht.get(), pk.data(), first), 0);
    EXPECT_EQ(dht_get_num_friends(dht.get()), before + 1);
    EXPECT_EQ(dht_delfriend(dht.get(), pk.data(), second), 0);
    EXPECT_EQ(dht_get_num_friends(dht.get()), before);

    dht.reset();
    net.reset();
    mono_time_free(&c_mem, mono_time);
    logger_kill(log);
}

}  // namespace

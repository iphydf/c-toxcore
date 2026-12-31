#include "group.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

#include "../testing/support/public/simulated_environment.hh"
#include "../testing/support/public/simulation.hh"
#include "../testing/support/public/tox_network.hh"
#include "mem.h"
#include "tox.h"
#include "tox_private.h"

namespace {

// Like ASan's and unlike glibc's, this realloc always moves the block, so an
// array that grows by one at a time takes quadratic time to fill.
struct alignas(std::max_align_t) Block {
    std::uint32_t size;
};

void *_Nullable moving_malloc(void *_Nullable self, std::uint32_t size)
{
    Block *block = static_cast<Block *>(std::malloc(sizeof(Block) + size));
    if (block == nullptr) {
        return nullptr;
    }
    block->size = size;
    return block + 1;
}

void moving_dealloc(void *_Nullable self, void *_Nullable ptr)
{
    if (ptr != nullptr) {
        std::free(static_cast<Block *>(ptr) - 1);
    }
}

void *_Nullable moving_realloc(void *_Nullable self, void *_Nullable ptr, std::uint32_t new_size)
{
    void *moved = moving_malloc(self, new_size);
    if (moved != nullptr && ptr != nullptr) {
        std::memcpy(moved, ptr, std::min(new_size, (static_cast<Block *>(ptr) - 1)->size));
        moving_dealloc(self, ptr);
    }
    return moved;
}

const Memory_Funcs moving_funcs = {moving_malloc, moving_realloc, moving_dealloc};
const Memory moving_memory = {&moving_funcs, nullptr};

TEST(Group, NewStopsAtTheMostTheirCountHolds)
{
    tox::test::SimulatedEnvironment env{12345};
    const auto node = env.create_node();
    node->system.mem = &moving_memory;
    Tox_Options_Testing testing{};
    testing.operating_system = &node->system;
    Tox *tox = tox_new_testing(nullptr, nullptr, &testing, nullptr);
    ASSERT_NE(tox, nullptr);

    for (std::uint32_t i = 0; i < UINT16_MAX; ++i) {
        ASSERT_EQ(tox_conference_new(tox, nullptr), i);
    }

    Tox_Err_Conference_New err;
    EXPECT_EQ(tox_conference_new(tox, &err), UINT32_MAX);
    EXPECT_EQ(err, TOX_ERR_CONFERENCE_NEW_INIT);
    EXPECT_EQ(tox_conference_get_chatlist_size(tox), UINT16_MAX);

    tox_kill(tox);
}

TEST(Group, OwnNameChangesInASoloConference)
{
    tox::test::Simulation sim{1};
    const auto node = sim.create_node();
    const auto tox = node->create_tox();
    ASSERT_NE(tox, nullptr);
    const uint8_t original[] = "Alice";
    ASSERT_TRUE(tox_self_set_name(tox.get(), original, sizeof(original) - 1, nullptr));
    const auto conference = tox_conference_new(tox.get(), nullptr);
    ASSERT_NE(conference, UINT32_MAX);
    ASSERT_EQ(tox_conference_peer_count(tox.get(), conference, nullptr), 1);
    ASSERT_TRUE(tox_conference_peer_number_is_ours(tox.get(), conference, 0, nullptr));

    const uint8_t renamed[] = "Carol";
    ASSERT_TRUE(tox_self_set_name(tox.get(), renamed, sizeof(renamed) - 1, nullptr));
    tox_iterate(tox.get(), nullptr);

    uint8_t name[TOX_MAX_NAME_LENGTH];
    ASSERT_TRUE(tox_self_get_name(tox.get(), name, sizeof(name), nullptr));
    ASSERT_EQ(std::string(name, name + tox_self_get_name_size(tox.get())), "Carol");
    uint8_t peer_name[TOX_MAX_NAME_LENGTH] = {};
    const auto size = tox_conference_peer_get_name_size(tox.get(), conference, 0, nullptr);
    ASSERT_TRUE(tox_conference_peer_get_name(
        tox.get(), conference, 0, peer_name, sizeof(peer_name), nullptr));
    EXPECT_EQ(std::string(peer_name, peer_name + size), "Carol");
}

TEST(Group, NewTakesTheLowestFreeNumber)
{
    tox::test::Simulation sim{1};
    const auto node = sim.create_node();
    const auto tox = node->create_tox();
    ASSERT_NE(tox, nullptr);

    for (std::uint32_t i = 0; i < 10; ++i) {
        ASSERT_EQ(tox_conference_new(tox.get(), nullptr), i);
    }

    ASSERT_TRUE(tox_conference_delete(tox.get(), 7, nullptr));
    ASSERT_TRUE(tox_conference_delete(tox.get(), 3, nullptr));

    EXPECT_EQ(tox_conference_new(tox.get(), nullptr), 3);
    EXPECT_EQ(tox_conference_new(tox.get(), nullptr), 7);
    EXPECT_EQ(tox_conference_new(tox.get(), nullptr), 10);
}

TEST(Group, JoinedPeerUpdatesOwnNameWhenConnected)
{
    tox::test::Simulation sim{1};
    const auto alice_node = sim.create_node();
    const auto bob_node = sim.create_node();
    const auto alice = alice_node->create_tox();
    const auto bob = bob_node->create_tox();
    ASSERT_NE(alice, nullptr);
    ASSERT_NE(bob, nullptr);
    ASSERT_TRUE(tox::test::connect_friends(sim, *alice_node, alice.get(), *bob_node, bob.get()));

    const uint8_t alice_name[] = "Alice";
    const uint8_t bob_name[] = "Bob";
    ASSERT_TRUE(tox_self_set_name(alice.get(), alice_name, sizeof(alice_name) - 1, nullptr));
    ASSERT_TRUE(tox_self_set_name(bob.get(), bob_name, sizeof(bob_name) - 1, nullptr));

    uint32_t bob_conference = UINT32_MAX;
    bool bob_connected = false;
    tox_callback_conference_invite(bob.get(),
        [](Tox *t, uint32_t friend_number, Tox_Conference_Type, const uint8_t *cookie,
            size_t length, void *ud) {
            *static_cast<uint32_t *>(ud)
                = tox_conference_join(t, friend_number, cookie, length, nullptr);
        });
    tox_callback_conference_connected(
        bob.get(), [](Tox *, uint32_t, void *ud) { *static_cast<bool *>(ud) = true; });

    const uint32_t alice_conference = tox_conference_new(alice.get(), nullptr);
    ASSERT_NE(alice_conference, UINT32_MAX);
    ASSERT_TRUE(tox_conference_invite(alice.get(), 0, alice_conference, nullptr));

    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), nullptr);
            tox_iterate(bob.get(), &bob_conference);
            return bob_conference != UINT32_MAX;
        },
        10000);
    ASSERT_NE(bob_conference, UINT32_MAX);

    // Change Bob's name before the conference finishes connecting, then let do_groupchats flush it.
    const uint8_t bob_renamed[] = "Bobby";
    ASSERT_TRUE(tox_self_set_name(bob.get(), bob_renamed, sizeof(bob_renamed) - 1, nullptr));

    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), nullptr);
            tox_iterate(bob.get(), &bob_connected);
            return bob_connected
                && tox_conference_peer_count(bob.get(), bob_conference, nullptr) == 2;
        },
        10000);
    ASSERT_TRUE(bob_connected);
    // One more iteration ensures do_groupchats flushes need_send_name after peer list arrival.
    sim.advance_time(50);
    tox_iterate(bob.get(), &bob_connected);
    tox_iterate(alice.get(), nullptr);

    const uint32_t peer_count = tox_conference_peer_count(bob.get(), bob_conference, nullptr);
    ASSERT_EQ(peer_count, 2u);
    uint32_t our_peer = UINT32_MAX;
    for (uint32_t i = 0; i < peer_count; ++i) {
        if (tox_conference_peer_number_is_ours(bob.get(), bob_conference, i, nullptr)) {
            our_peer = i;
            break;
        }
    }
    ASSERT_NE(our_peer, UINT32_MAX);

    uint8_t peer_name[TOX_MAX_NAME_LENGTH] = {};
    const auto size
        = tox_conference_peer_get_name_size(bob.get(), bob_conference, our_peer, nullptr);
    ASSERT_TRUE(tox_conference_peer_get_name(
        bob.get(), bob_conference, our_peer, peer_name, sizeof(peer_name), nullptr));
    EXPECT_EQ(std::string(peer_name, peer_name + size), "Bobby");
}

TEST(Group, OwnNameChangeFiresPeerNameCallbackInTwoPeerConference)
{
    tox::test::Simulation sim{1};
    const auto alice_node = sim.create_node();
    const auto bob_node = sim.create_node();
    const auto alice = alice_node->create_tox();
    const auto bob = bob_node->create_tox();
    ASSERT_NE(alice, nullptr);
    ASSERT_NE(bob, nullptr);
    ASSERT_TRUE(tox::test::connect_friends(sim, *alice_node, alice.get(), *bob_node, bob.get()));

    const uint8_t alice_name[] = "Alice";
    const uint8_t bob_name[] = "Bob";
    ASSERT_TRUE(tox_self_set_name(alice.get(), alice_name, sizeof(alice_name) - 1, nullptr));
    ASSERT_TRUE(tox_self_set_name(bob.get(), bob_name, sizeof(bob_name) - 1, nullptr));

    uint32_t bob_conference = UINT32_MAX;
    tox_callback_conference_invite(bob.get(),
        [](Tox *t, uint32_t friend_number, Tox_Conference_Type, const uint8_t *cookie,
            size_t length, void *ud) {
            *static_cast<uint32_t *>(ud)
                = tox_conference_join(t, friend_number, cookie, length, nullptr);
        });

    const uint32_t alice_conference = tox_conference_new(alice.get(), nullptr);
    ASSERT_NE(alice_conference, UINT32_MAX);
    ASSERT_TRUE(tox_conference_invite(alice.get(), 0, alice_conference, nullptr));

    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), nullptr);
            tox_iterate(bob.get(), &bob_conference);
            return bob_conference != UINT32_MAX
                && tox_conference_peer_count(alice.get(), alice_conference, nullptr) == 2
                && tox_conference_peer_count(bob.get(), bob_conference, nullptr) == 2;
        },
        10000);
    ASSERT_EQ(tox_conference_peer_count(alice.get(), alice_conference, nullptr), 2u);
    ASSERT_EQ(tox_conference_peer_count(bob.get(), bob_conference, nullptr), 2u);

    // Let initial nick exchanges settle before recording renames.
    for (int i = 0; i < 20; ++i) {
        sim.advance_time(50);
        tox_iterate(alice.get(), nullptr);
        tox_iterate(bob.get(), nullptr);
    }

    std::vector<std::string> alice_own_renames;
    std::vector<std::string> bob_seen_renames;
    tox_callback_conference_peer_name(alice.get(),
        [](Tox *t, uint32_t conf, uint32_t peer, const uint8_t *name, size_t len, void *ud) {
            if (tox_conference_peer_number_is_ours(t, conf, peer, nullptr)) {
                static_cast<std::vector<std::string> *>(ud)->emplace_back(
                    reinterpret_cast<const char *>(name), len);
            }
        });
    tox_callback_conference_peer_name(bob.get(),
        [](Tox *t, uint32_t conf, uint32_t peer, const uint8_t *name, size_t len, void *ud) {
            if (!tox_conference_peer_number_is_ours(t, conf, peer, nullptr)) {
                static_cast<std::vector<std::string> *>(ud)->emplace_back(
                    reinterpret_cast<const char *>(name), len);
            }
        });

    for (const std::string &new_name : {"Alice1", "Alice2", "Alice3"}) {
        ASSERT_TRUE(tox_self_set_name(alice.get(),
            reinterpret_cast<const uint8_t *>(new_name.data()), new_name.size(), nullptr));
        for (int i = 0; i < 40; ++i) {
            sim.advance_time(50);
            tox_iterate(alice.get(), &alice_own_renames);
            tox_iterate(bob.get(), &bob_seen_renames);
        }
    }

    const std::vector<std::string> expected{"Alice1", "Alice2", "Alice3"};
    EXPECT_EQ(alice_own_renames, expected);
    EXPECT_EQ(bob_seen_renames, expected);
}

TEST(Group, ReusedConferenceSlotKeepsOfflinePeers)
{
    tox::test::Simulation sim{1};
    const auto alice_node = sim.create_node();
    const auto bob_node = sim.create_node();
    const auto alice = alice_node->create_tox();
    const auto bob = bob_node->create_tox();
    ASSERT_NE(alice, nullptr);
    ASSERT_NE(bob, nullptr);
    ASSERT_TRUE(tox::test::connect_friends(sim, *alice_node, alice.get(), *bob_node, bob.get()));

    // Create conferences 0 and 1, delete 0, then create another to reuse slot 0.
    const uint32_t conf0 = tox_conference_new(alice.get(), nullptr);
    const uint32_t conf1 = tox_conference_new(alice.get(), nullptr);
    ASSERT_EQ(conf0, 0u);
    ASSERT_EQ(conf1, 1u);
    ASSERT_TRUE(tox_conference_delete(alice.get(), conf0, nullptr));
    const uint32_t reused = tox_conference_new(alice.get(), nullptr);
    ASSERT_EQ(reused, 0u);

    uint32_t bob_conference = UINT32_MAX;
    tox_callback_conference_invite(bob.get(),
        [](Tox *t, uint32_t friend_number, Tox_Conference_Type, const uint8_t *cookie,
            size_t length, void *ud) {
            *static_cast<uint32_t *>(ud)
                = tox_conference_join(t, friend_number, cookie, length, nullptr);
        });

    ASSERT_TRUE(tox_conference_invite(alice.get(), 0, reused, nullptr));
    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), nullptr);
            tox_iterate(bob.get(), &bob_conference);
            return bob_conference != UINT32_MAX
                && tox_conference_peer_count(alice.get(), reused, nullptr) == 2
                && tox_conference_peer_count(bob.get(), bob_conference, nullptr) == 2;
        },
        10000);
    ASSERT_EQ(tox_conference_peer_count(alice.get(), reused, nullptr), 2u);

    // Stop iterating Bob until Alice freezes him as an offline peer.
    for (int i = 0; i < 400; ++i) {
        sim.advance_time(500);
        tox_iterate(alice.get(), nullptr);
    }

    ASSERT_EQ(tox_conference_peer_count(alice.get(), reused, nullptr), 1u);
    EXPECT_EQ(tox_conference_offline_peer_count(alice.get(), reused, nullptr), 1u);
}

}  // namespace

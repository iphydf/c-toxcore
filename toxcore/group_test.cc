#include "group.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>

#include "../testing/support/public/simulated_environment.hh"
#include "../testing/support/public/simulation.hh"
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
    Tox *tox = node->create_tox().release();
    ASSERT_NE(tox, nullptr);

    for (std::uint32_t i = 0; i < 10; ++i) {
        ASSERT_EQ(tox_conference_new(tox, nullptr), i);
    }

    ASSERT_TRUE(tox_conference_delete(tox, 7, nullptr));
    ASSERT_TRUE(tox_conference_delete(tox, 3, nullptr));

    EXPECT_EQ(tox_conference_new(tox, nullptr), 3);
    EXPECT_EQ(tox_conference_new(tox, nullptr), 7);
    EXPECT_EQ(tox_conference_new(tox, nullptr), 10);

    tox_kill(tox);
}

}  // namespace

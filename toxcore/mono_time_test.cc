// clang-format off
#include "../testing/support/public/simulated_environment.hh"
#include "mono_time.h"
// clang-format on

#include <gtest/gtest.h>

#include <ctime>

#include "attributes.h"
#include "mono_time_test_util.hh"

namespace {

using tox::test::FakeClock;
using tox::test::SimulatedEnvironment;

TEST(MonoTime, TimeIncreasesWhenAdvanced)
{
    SimulatedEnvironment env{12345};
    auto c_mem = env.fake_memory().c_memory();
    Mono_Time *mono_time = mono_time_new(&c_mem, nullptr, nullptr);
    ASSERT_NE(mono_time, nullptr);
    setup_fake_clock(mono_time, env.fake_clock());

    mono_time_update(mono_time);
    std::uint64_t const start = mono_time_get(mono_time);

    // Advance 10 seconds to ensure we definitely cross second boundaries and see an increase
    env.fake_clock().advance(10000);
    mono_time_update(mono_time);

    std::uint64_t const end = mono_time_get(mono_time);
    EXPECT_GT(end, start);
    EXPECT_EQ(end, start + 10);

    mono_time_free(&c_mem, mono_time);
}

TEST(MonoTime, IsTimeout)
{
    SimulatedEnvironment env{12345};
    auto c_mem = env.fake_memory().c_memory();
    Mono_Time *mono_time = mono_time_new(&c_mem, nullptr, nullptr);
    ASSERT_NE(mono_time, nullptr);
    setup_fake_clock(mono_time, env.fake_clock());

    mono_time_update(mono_time);  // Ensure start is consistent with fake clock
    std::uint64_t const start = mono_time_get(mono_time);
    EXPECT_FALSE(mono_time_is_timeout(mono_time, start, 1));

    env.fake_clock().advance(2000);  // 2 seconds
    mono_time_update(mono_time);

    EXPECT_TRUE(mono_time_is_timeout(mono_time, start, 1));

    mono_time_free(&c_mem, mono_time);
}

TEST(MonoTime, IsTimeoutWithIntermediateUpdates)
{
    SimulatedEnvironment env{12345};
    auto c_mem = env.fake_memory().c_memory();
    Mono_Time *mono_time = mono_time_new(&c_mem, nullptr, nullptr);
    ASSERT_NE(mono_time, nullptr);
    setup_fake_clock(mono_time, env.fake_clock());

    mono_time_update(mono_time);
    std::uint64_t const start = mono_time_get(mono_time);
    EXPECT_FALSE(mono_time_is_timeout(mono_time, start, 5));

    env.fake_clock().advance(100);
    mono_time_update(mono_time);

    // Should not have timed out (5sec) after 100ms
    EXPECT_FALSE(mono_time_is_timeout(mono_time, start, 5));

    env.fake_clock().advance(5000);
    mono_time_update(mono_time);
    EXPECT_TRUE(mono_time_is_timeout(mono_time, start, 5));

    mono_time_free(&c_mem, mono_time);
}

TEST(MonoTime, InstancesSampleTheSameClockIndependently)
{
    SimulatedEnvironment env{12345};
    auto mem = env.fake_memory().c_memory();
    std::uint64_t now_ms = 1000;
    const auto now = [](void *_Nullable data) { return *static_cast<std::uint64_t *>(data); };
    Mono_Time *first = mono_time_new(&mem, now, &now_ms);
    Mono_Time *second = mono_time_new(&mem, now, &now_ms);
    ASSERT_NE(first, nullptr);
    ASSERT_NE(second, nullptr);
    const auto first_start = mono_time_get_ms(first);
    const auto second_start = mono_time_get_ms(second);

    // Stop one millisecond before the deadline.
    now_ms += 999;
    mono_time_update(first);
    EXPECT_EQ(mono_time_get_ms(first), first_start + 999);
    EXPECT_FALSE(mono_time_is_timeout(first, first_start / 1000, 1));

    // Only the second instance has started its next iteration.
    ++now_ms;
    mono_time_update(second);
    EXPECT_EQ(mono_time_get_ms(second), second_start + 1000);
    EXPECT_TRUE(mono_time_is_timeout(second, second_start / 1000, 1));
    EXPECT_EQ(current_time_monotonic(first), now_ms);
    EXPECT_EQ(mono_time_get_ms(first), first_start + 999);
    EXPECT_FALSE(mono_time_is_timeout(first, first_start / 1000, 1));

    mono_time_update(first);
    EXPECT_TRUE(mono_time_is_timeout(first, first_start / 1000, 1));
    mono_time_free(&mem, second);
    mono_time_free(&mem, first);
}

TEST(MonoTime, CustomTime)
{
    SimulatedEnvironment env{12345};
    auto c_mem = env.fake_memory().c_memory();
    Mono_Time *mono_time = mono_time_new(&c_mem, nullptr, nullptr);
    ASSERT_NE(mono_time, nullptr);

    std::uint64_t test_time = 123456;
    mono_time_set_current_time_callback(
        mono_time,
        [](void *_Nullable user_data) { return *static_cast<std::uint64_t *>(user_data); },
        &test_time);
    mono_time_update(mono_time);

    EXPECT_EQ(current_time_monotonic(mono_time), test_time);

    std::uint64_t const start = mono_time_get(mono_time);

    test_time += 7000;
    mono_time_update(mono_time);

    EXPECT_EQ(mono_time_get(mono_time) - start, 7);
    EXPECT_EQ(current_time_monotonic(mono_time), test_time);

    mono_time_free(&c_mem, mono_time);
}

TEST(MonoTime, CustomClockIsDeterministicAndAlignedAcrossInstances)
{
    SimulatedEnvironment env{12345};
    auto mem = env.fake_memory().c_memory();
    std::uint64_t now_ms = 0;
    const auto now = [](void *_Nullable data) { return *static_cast<std::uint64_t *>(data); };

    Mono_Time *first = mono_time_new(&mem, now, &now_ms);
    ASSERT_NE(first, nullptr);

    // Even when the custom clock starts at 0, mono_time must be non-zero so
    // timeouts relative to timestamp 0 have already expired.
    EXPECT_GT(mono_time_get(first), 0u);
    EXPECT_TRUE(mono_time_is_timeout(first, 0, 1000));
    const std::uint64_t epoch_ms = mono_time_get_ms(first);

    // Advance by 10 simulated minutes and construct a second instance on the same clock.
    now_ms += 600000;
    mono_time_update(first);
    Mono_Time *second = mono_time_new(&mem, now, &now_ms);
    ASSERT_NE(second, nullptr);

    // Both instances must report the exact same simulated time (zero clock skew).
    EXPECT_EQ(mono_time_get_ms(first), epoch_ms + 600000);
    EXPECT_EQ(mono_time_get_ms(second), mono_time_get_ms(first));
    EXPECT_EQ(mono_time_get(second), mono_time_get(first));

    // A fresh instance starting at now_ms = 0 must match the deterministic epoch.
    std::uint64_t zero_ms = 0;
    Mono_Time *third = mono_time_new(&mem, now, &zero_ms);
    ASSERT_NE(third, nullptr);
    EXPECT_EQ(mono_time_get_ms(third), epoch_ms);

    mono_time_free(&mem, third);
    mono_time_free(&mem, second);
    mono_time_free(&mem, first);
}

TEST(MonoTime, WallTimeUsesCustomClockWhenSet)
{
    SimulatedEnvironment env{12345};
    auto mem = env.fake_memory().c_memory();
    std::uint64_t now_ms = 0;
    const auto now = [](void *_Nullable data) { return *static_cast<std::uint64_t *>(data); };

    Mono_Time *mono_time = mono_time_new(&mem, now, &now_ms);
    ASSERT_NE(mono_time, nullptr);

    const std::uint64_t start = mono_time_wall_time(mono_time);
    EXPECT_EQ(start, mono_time_get(mono_time));
    EXPECT_GT(start, 0u);
    EXPECT_LT(start, 2000000u);

    now_ms += 600000;
    mono_time_update(mono_time);
    EXPECT_EQ(mono_time_wall_time(mono_time), mono_time_get(mono_time));
    EXPECT_EQ(mono_time_wall_time(mono_time), start + 600u);

    mono_time_free(&mem, mono_time);
}

TEST(MonoTime, WallTimeUsesSystemClockByDefault)
{
    SimulatedEnvironment env{12345};
    auto mem = env.fake_memory().c_memory();

    Mono_Time *mono_time = mono_time_new(&mem, nullptr, nullptr);
    ASSERT_NE(mono_time, nullptr);

    const std::uint64_t before = static_cast<std::uint64_t>(std::time(nullptr));
    const std::uint64_t wall = mono_time_wall_time(mono_time);
    const std::uint64_t after = static_cast<std::uint64_t>(std::time(nullptr));
    EXPECT_GE(wall, before);
    EXPECT_LE(wall, after);

    // Switching to a custom clock switches wall time to the custom clock, and
    // restoring the default callback switches back to system wall time.
    std::uint64_t custom_ms = 0;
    const auto custom = [](void *_Nullable data) { return *static_cast<std::uint64_t *>(data); };
    mono_time_set_current_time_callback(mono_time, custom, &custom_ms);
    mono_time_update(mono_time);
    EXPECT_EQ(mono_time_wall_time(mono_time), mono_time_get(mono_time));

    mono_time_set_current_time_callback(mono_time, nullptr, nullptr);
    const std::uint64_t before_restored = static_cast<std::uint64_t>(std::time(nullptr));
    const std::uint64_t wall_restored = mono_time_wall_time(mono_time);
    const std::uint64_t after_restored = static_cast<std::uint64_t>(std::time(nullptr));
    EXPECT_GE(wall_restored, before_restored);
    EXPECT_LE(wall_restored, after_restored);

    mono_time_free(&mem, mono_time);
}

}  // namespace

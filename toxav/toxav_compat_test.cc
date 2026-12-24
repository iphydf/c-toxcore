#include <gtest/gtest.h>

#include <atomic>
#include <cstdint>
#include <memory>
#include <thread>
#include <vector>

#include "../testing/support/public/simulation.hh"
#include "../testing/support/public/tox_network.hh"
#include "../toxcore/tox.h"
#include "../toxcore/tox_options.h"
#include "toxav.h"

namespace {

TEST(ToxAV, OneSessionPerTox)
{
    tox::test::Simulation sim{1};
    const auto node = sim.create_node();
    Tox *tox = node->create_tox().release();
    ASSERT_NE(tox, nullptr);

    ToxAV *av = toxav_new(tox, nullptr);
    ASSERT_NE(av, nullptr);

    Toxav_Err_New err;
    EXPECT_EQ(toxav_new(tox, &err), nullptr);
    EXPECT_EQ(err, TOXAV_ERR_NEW_MULTIPLE);

    // Once the first one is gone, a new one can take its place.
    toxav_kill(av);
    av = toxav_new(tox, &err);
    EXPECT_NE(av, nullptr);
    EXPECT_EQ(err, TOXAV_ERR_NEW_OK);

    toxav_kill(av);
    tox_kill(tox);
}

TEST(ToxAV, NullArgumentsGetTheirDocumentedErrors)
{
    Toxav_Err_New new_err;
    EXPECT_EQ(toxav_new(nullptr, &new_err), nullptr);
    EXPECT_EQ(new_err, TOXAV_ERR_NEW_NULL);

    tox::test::Simulation sim{1};
    const auto node = sim.create_node();
    Tox *tox = node->create_tox().release();
    ASSERT_NE(tox, nullptr);
    ToxAV *av = toxav_new(tox, nullptr);
    ASSERT_NE(av, nullptr);

    const std::uint8_t plane[4] = {0};
    Toxav_Err_Send_Frame frame_err;
    EXPECT_FALSE(toxav_audio_send_frame(av, 0, nullptr, 960, 1, 48000, &frame_err));
    EXPECT_EQ(frame_err, TOXAV_ERR_SEND_FRAME_NULL);
    EXPECT_FALSE(toxav_video_send_frame(av, 0, 2, 2, nullptr, plane, plane, &frame_err));
    EXPECT_EQ(frame_err, TOXAV_ERR_SEND_FRAME_NULL);
    EXPECT_FALSE(toxav_video_send_frame(av, 0, 2, 2, plane, nullptr, plane, &frame_err));
    EXPECT_EQ(frame_err, TOXAV_ERR_SEND_FRAME_NULL);
    EXPECT_FALSE(toxav_video_send_frame(av, 0, 2, 2, plane, plane, nullptr, &frame_err));
    EXPECT_EQ(frame_err, TOXAV_ERR_SEND_FRAME_NULL);

    toxav_kill(av);
    tox_kill(tox);
}

TEST(ToxAV, KillTakesNull) { toxav_kill(nullptr); }

// Most clients run `toxav_iterate` in its own thread.
TEST(ToxAV, EndsRingingCallsWhileAnotherThreadIterates)
{
    const std::unique_ptr<Tox_Options, decltype(&tox_options_free)> opts(
        tox_options_new(nullptr), tox_options_free);
    tox_options_set_experimental_thread_safety(opts.get(), true);

    tox::test::Simulation sim{1};
    const auto alice_node = sim.create_node();
    const auto bob_node = sim.create_node();
    const auto alice = alice_node->create_tox(opts.get());
    const auto bob = bob_node->create_tox(opts.get());
    ASSERT_TRUE(tox::test::connect_friends(sim, *alice_node, alice.get(), *bob_node, bob.get()));
    const std::unique_ptr<ToxAV, decltype(&toxav_kill)> alice_av(
        toxav_new(alice.get(), nullptr), toxav_kill);
    const std::unique_ptr<ToxAV, decltype(&toxav_kill)> bob_av(
        toxav_new(bob.get(), nullptr), toxav_kill);

    int calls = 0;
    int ends = 0;
    toxav_callback_call(
        bob_av.get(),
        [](ToxAV *, std::uint32_t, bool, bool, void *user_data) {
            ++*static_cast<int *>(user_data);
        },
        &calls);
    toxav_callback_call_state(
        bob_av.get(),
        [](ToxAV *, std::uint32_t, std::uint32_t, void *user_data) {
            ++*static_cast<int *>(user_data);
        },
        &ends);
    const auto run_until = [&](const int &count, int expected) {
        sim.run_until(
            [&]() {
                tox_iterate(alice.get(), nullptr);
                tox_iterate(bob.get(), nullptr);
                return count == expected;
            },
            5000);
    };

    std::atomic<bool> stop{false};
    std::thread av_thread([&]() {
        while (!stop) {
            toxav_iterate(bob_av.get());
        }
    });
    for (int i = 1; i <= 100; ++i) {
        EXPECT_TRUE(toxav_call(alice_av.get(), 0, 48, 0, nullptr));
        run_until(calls, i);
        EXPECT_TRUE(toxav_call_control(alice_av.get(), 0, TOXAV_CALL_CONTROL_CANCEL, nullptr));
        run_until(ends, i);
    }
    stop = true;
    av_thread.join();
    EXPECT_EQ(calls, 100);
    EXPECT_EQ(ends, 100);
}

// Otherwise, the sound comes late when the friend answers.
TEST(ToxAV, IteratesOftenWhileACallIsRinging)
{
    tox::test::Simulation sim{1};
    const auto alice_node = sim.create_node();
    const auto bob_node = sim.create_node();
    const auto alice = alice_node->create_tox();
    const auto bob = bob_node->create_tox();
    ASSERT_TRUE(tox::test::connect_friends(sim, *alice_node, alice.get(), *bob_node, bob.get()));
    const std::unique_ptr<ToxAV, decltype(&toxav_kill)> alice_av(
        toxav_new(alice.get(), nullptr), toxav_kill);
    const std::unique_ptr<ToxAV, decltype(&toxav_kill)> bob_av(
        toxav_new(bob.get(), nullptr), toxav_kill);
    EXPECT_EQ(toxav_iteration_interval(alice_av.get()), 1000);

    bool is_ringing = false;
    toxav_callback_call(
        bob_av.get(),
        [](ToxAV *, std::uint32_t, bool, bool, void *user_data) {
            *static_cast<bool *>(user_data) = true;
        },
        &is_ringing);
    ASSERT_TRUE(toxav_call(alice_av.get(), 0, 48, 0, nullptr));
    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), nullptr);
            tox_iterate(bob.get(), nullptr);
            return is_ringing;
        },
        5000);
    ASSERT_TRUE(is_ringing);

    for (ToxAV *av : {alice_av.get(), bob_av.get()}) {
        toxav_iterate(av);
        EXPECT_LE(toxav_iteration_interval(av), 20);
    }
}

TEST(ToxAV, HangupAndDisconnectInSameIterationReportsFinished)
{
    tox::test::Simulation sim{1};
    const auto alice_node = sim.create_node();
    const auto bob_node = sim.create_node();
    const auto alice = alice_node->create_tox();
    const auto bob = bob_node->create_tox();
    ASSERT_TRUE(tox::test::connect_friends(sim, *alice_node, alice.get(), *bob_node, bob.get()));

    const std::unique_ptr<ToxAV, decltype(&toxav_kill)> alice_av(
        toxav_new(alice.get(), nullptr), toxav_kill);
    const std::unique_ptr<ToxAV, decltype(&toxav_kill)> bob_av(
        toxav_new(bob.get(), nullptr), toxav_kill);
    ASSERT_NE(alice_av, nullptr);
    ASSERT_NE(bob_av, nullptr);

    const auto noop_audio = [](ToxAV *, std::uint32_t, const std::int16_t *, std::size_t,
                                std::uint8_t, std::uint32_t, void *) { };
    toxav_callback_audio_receive_frame(alice_av.get(), noop_audio, nullptr);
    toxav_callback_audio_receive_frame(bob_av.get(), noop_audio, nullptr);

    bool bob_invited = false;
    toxav_callback_call(
        bob_av.get(),
        [](ToxAV *, std::uint32_t, bool, bool, void *ud) { *static_cast<bool *>(ud) = true; },
        &bob_invited);

    std::vector<std::uint32_t> alice_states;
    toxav_callback_call_state(
        alice_av.get(),
        [](ToxAV *, std::uint32_t, std::uint32_t state, void *ud) {
            static_cast<std::vector<std::uint32_t> *>(ud)->push_back(state);
        },
        &alice_states);

    ASSERT_TRUE(toxav_call(alice_av.get(), 0, 48, 0, nullptr));
    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), nullptr);
            tox_iterate(bob.get(), nullptr);
            return bob_invited;
        },
        5000);
    ASSERT_TRUE(bob_invited);

    ASSERT_TRUE(toxav_answer(bob_av.get(), 0, 48, 0, nullptr));
    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), nullptr);
            tox_iterate(bob.get(), nullptr);
            return !alice_states.empty();
        },
        5000);
    ASSERT_FALSE(alice_states.empty());
    alice_states.clear();

    // Bob hangs up and immediately goes offline before Alice's next tox_iterate,
    // so both the MSI hangup packet and the disconnect arrive in the same iteration.
    ASSERT_TRUE(toxav_call_control(bob_av.get(), 0, TOXAV_CALL_CONTROL_CANCEL, nullptr));
    ASSERT_TRUE(tox_friend_delete(bob.get(), 0, nullptr));
    tox_iterate(bob.get(), nullptr);
    sim.advance_time(100);

    tox_iterate(alice.get(), nullptr);
    ASSERT_EQ(tox_friend_get_connection_status(alice.get(), 0, nullptr), TOX_CONNECTION_NONE);
    toxav_iterate(alice_av.get());

    ASSERT_EQ(alice_states.size(), 1u);
    EXPECT_EQ(alice_states[0], TOXAV_FRIEND_CALL_STATE_FINISHED);
}

TEST(ToxAV, DeletingFriendInFinishedCallbackDoesNotEmitSpuriousError)
{
    tox::test::Simulation sim{1};
    const auto alice_node = sim.create_node();
    const auto bob_node = sim.create_node();
    const auto alice = alice_node->create_tox();
    const auto bob = bob_node->create_tox();
    ASSERT_TRUE(tox::test::connect_friends(sim, *alice_node, alice.get(), *bob_node, bob.get()));

    const std::unique_ptr<ToxAV, decltype(&toxav_kill)> alice_av(
        toxav_new(alice.get(), nullptr), toxav_kill);
    const std::unique_ptr<ToxAV, decltype(&toxav_kill)> bob_av(
        toxav_new(bob.get(), nullptr), toxav_kill);
    ASSERT_NE(alice_av, nullptr);
    ASSERT_NE(bob_av, nullptr);

    const auto noop_audio = [](ToxAV *, std::uint32_t, const std::int16_t *, std::size_t,
                                std::uint8_t, std::uint32_t, void *) { };
    toxav_callback_audio_receive_frame(alice_av.get(), noop_audio, nullptr);
    toxav_callback_audio_receive_frame(bob_av.get(), noop_audio, nullptr);

    bool bob_invited = false;
    toxav_callback_call(
        bob_av.get(),
        [](ToxAV *, std::uint32_t, bool, bool, void *ud) { *static_cast<bool *>(ud) = true; },
        &bob_invited);

    struct AliceCtx {
        Tox *tox;
        std::vector<std::uint32_t> states;
        bool deleted = false;
        Tox_Err_Friend_Delete del_err = TOX_ERR_FRIEND_DELETE_FRIEND_NOT_FOUND;
    } ctx{alice.get(), {}, false, TOX_ERR_FRIEND_DELETE_FRIEND_NOT_FOUND};

    toxav_callback_call_state(
        alice_av.get(),
        [](ToxAV *, std::uint32_t friend_number, std::uint32_t state, void *ud) {
            auto *c = static_cast<AliceCtx *>(ud);
            c->states.push_back(state);
            if (state == TOXAV_FRIEND_CALL_STATE_FINISHED && !c->deleted) {
                c->deleted = true;
                tox_friend_delete(c->tox, friend_number, &c->del_err);
            }
        },
        &ctx);

    ASSERT_TRUE(toxav_call(alice_av.get(), 0, 48, 0, nullptr));
    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), nullptr);
            tox_iterate(bob.get(), nullptr);
            return bob_invited;
        },
        5000);
    ASSERT_TRUE(bob_invited);

    ASSERT_TRUE(toxav_answer(bob_av.get(), 0, 48, 0, nullptr));
    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), nullptr);
            tox_iterate(bob.get(), nullptr);
            return !ctx.states.empty();
        },
        5000);
    ASSERT_FALSE(ctx.states.empty());

    ASSERT_TRUE(toxav_call_control(bob_av.get(), 0, TOXAV_CALL_CONTROL_CANCEL, nullptr));
    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), nullptr);
            tox_iterate(bob.get(), nullptr);
            return ctx.deleted;
        },
        5000);

    for (int i = 0; i < 5; ++i) {
        tox_iterate(alice.get(), nullptr);
        toxav_iterate(alice_av.get());
        tox_iterate(bob.get(), nullptr);
        toxav_iterate(bob_av.get());
    }

    EXPECT_TRUE(ctx.deleted);
    EXPECT_EQ(ctx.del_err, TOX_ERR_FRIEND_DELETE_OK);
    ASSERT_GE(ctx.states.size(), 2u);
    EXPECT_EQ(ctx.states.back(), static_cast<std::uint32_t>(TOXAV_FRIEND_CALL_STATE_FINISHED));
}

}  // namespace

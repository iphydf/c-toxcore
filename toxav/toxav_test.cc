#include <gtest/gtest.h>

#include <atomic>
#include <cstring>
#include <deque>
#include <mutex>
#include <thread>
#include <vector>

#include "av_test_support.hh"
#include "bwcontroller.h"
#include "tox_av.h"

class VirtualNetwork {
public:
    void connect(Tox_Av *alice, Tox_Av *bob)
    {
        alice_ = alice;
        bob_ = bob;
    }

    static bool send_lossy_cb(
        Tox_Av *av, uint32_t friend_number, const uint8_t *data, uint32_t length, void *user_data)
    {
        return static_cast<VirtualNetwork *>(user_data)->send(av, data, length);
    }
    static bool send_lossless_cb(
        Tox_Av *av, uint32_t friend_number, const uint8_t *data, uint32_t length, void *user_data)
    {
        return static_cast<VirtualNetwork *>(user_data)->send(av, data, length);
    }

    size_t pending()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return queue_.size();
    }

    void process()
    {
        while (true) {
            QueuedPacket pkt;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                if (queue_.empty())
                    break;
                pkt = queue_.front();
                queue_.pop_front();
            }
            Tox_Av *target = pkt.from_alice ? bob_ : alice_;
            if (target) {
                tox_av_receive_packet(
                    target, 0, pkt.data.data(), static_cast<uint32_t>(pkt.data.size()), nullptr);
            }
        }
    }

private:
    struct QueuedPacket {
        bool from_alice;
        std::vector<uint8_t> data;
    };

    bool send(const Tox_Av *from, const uint8_t *data, size_t length)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        QueuedPacket pkt;
        pkt.from_alice = from == alice_;
        pkt.data.assign(data, data + length);
        queue_.push_back(pkt);
        return true;
    }

    Tox_Av *alice_ = nullptr;
    Tox_Av *bob_ = nullptr;
    std::deque<QueuedPacket> queue_;
    std::mutex mutex_;
};

class ToxAvTest : public ::testing::Test {
protected:
    Tox_Av *alice = nullptr;
    Tox_Av *bob = nullptr;
    VirtualNetwork network;

    bool bob_invited = false;
    uint32_t alice_state = 0;
    uint32_t bob_state = 0;
    int bob_audio_frames = 0;
    int bob_video_frames = 0;
    int alice_audio_frames = 0;
    int alice_video_frames = 0;

    static void on_call(Tox_Av *av, uint32_t friend_number, bool audio, bool video, void *user_data)
    {
        static_cast<ToxAvTest *>(user_data)->bob_invited = true;
    }

    static void on_call_state(Tox_Av *av, uint32_t friend_number, uint32_t state, void *user_data)
    {
        ToxAvTest *test = static_cast<ToxAvTest *>(user_data);
        if (av == test->alice)
            test->alice_state = state;
        if (av == test->bob)
            test->bob_state = state;
    }

    static void on_audio_frame(Tox_Av *av, uint32_t friend_number, const int16_t *pcm,
        uint32_t sample_count, uint8_t channels, uint32_t sampling_rate, void *user_data)
    {
        ToxAvTest *test = static_cast<ToxAvTest *>(user_data);
        if (av == test->bob)
            test->bob_audio_frames++;
        if (av == test->alice)
            test->alice_audio_frames++;
    }

    static void on_video_frame(Tox_Av *av, uint32_t friend_number, uint16_t width, uint16_t height,
        const uint8_t *y, const uint8_t *u, const uint8_t *v, int32_t ystride, int32_t ustride,
        int32_t vstride, void *user_data)
    {
        ToxAvTest *test = static_cast<ToxAvTest *>(user_data);
        if (av == test->bob)
            test->bob_video_frames++;
        if (av == test->alice)
            test->alice_video_frames++;
    }

    /** Sends what each queued, delivers it, and lets each handle it. */
    void step()
    {
        tox_av_iterate(alice);
        tox_av_iterate(bob);
        network.process();
        tox_av_iterate(alice);
        tox_av_iterate(bob);
    }

    void SetUp() override;
    void TearDown() override;
};

void ToxAvTest::SetUp()
{
    Tox_Err_Av_New err;
    alice = tox_av_new(&err);
    ASSERT_EQ(err, TOX_ERR_AV_NEW_OK);
    bob = tox_av_new(&err);
    ASSERT_EQ(err, TOX_ERR_AV_NEW_OK);

    network.connect(alice, bob);

    for (Tox_Av *av : {alice, bob}) {
        tox_av_callback_send_lossy_packet(av, VirtualNetwork::send_lossy_cb, &network);
        tox_av_callback_send_lossless_packet(av, VirtualNetwork::send_lossless_cb, &network);
        ASSERT_TRUE(tox_av_friend_connection_status(av, 0, true, nullptr));
    }

    tox_av_callback_call_state(alice, on_call_state, this);
    tox_av_callback_call_state(bob, on_call_state, this);
    tox_av_callback_call(bob, on_call, this);
    tox_av_callback_audio_receive_frame(bob, on_audio_frame, this);
    tox_av_callback_video_receive_frame(bob, on_video_frame, this);
    // Alice needs callbacks too for the call to be established (call_prepare_transmission
    // requirement)
    tox_av_callback_audio_receive_frame(alice, on_audio_frame, this);
    tox_av_callback_video_receive_frame(alice, on_video_frame, this);
}
void ToxAvTest::TearDown()
{
    if (alice)
        tox_av_kill(alice);
    if (bob)
        tox_av_kill(bob);
}

TEST_F(ToxAvTest, AudioVideoCall)
{
    Tox_Err_Av_Call call_err;
    bool res = tox_av_call(alice, 0, 48, 1000, &call_err);
    ASSERT_TRUE(res);
    ASSERT_EQ(call_err, TOX_ERR_AV_CALL_OK);

    // Process packets to deliver invite
    step();

    ASSERT_TRUE(bob_invited);

    Tox_Err_Av_Answer answer_err;
    res = tox_av_answer(bob, 0, 48, 1000, &answer_err);
    ASSERT_TRUE(res);
    ASSERT_EQ(answer_err, TOX_ERR_AV_ANSWER_OK);

    // Process packets to deliver answer
    step();

    ASSERT_NE(alice_state, 0) << "Alice call state is 0 (not connected?)";

    // Send Audio
    std::vector<int16_t> pcm(960 * 1);
    fill_audio_frame(48000, 1, 0, 960, pcm);  // 20ms frame
    Tox_Err_Av_Send_Frame send_err;
    res = tox_av_audio_send_frame(alice, 0, pcm.data(), 960, 1, 48000, &send_err);
    ASSERT_TRUE(res) << "tox_av_audio_send_frame failed with error: " << send_err;

    // Process packets
    step();

    ASSERT_GT(bob_audio_frames, 0);

    // Send Video
    std::vector<uint8_t> y, u, v;
    fill_video_frame(640, 480, 0, y, u, v);
    res = tox_av_video_send_frame(alice, 0, 640, 480, y.data(), u.data(), v.data(), &send_err);
    ASSERT_TRUE(res);
    ASSERT_EQ(send_err, TOX_ERR_AV_SEND_FRAME_OK);

    // Process packets
    step();

    ASSERT_GT(bob_video_frames, 0);

    // Hangup
    Tox_Err_Av_Call_Control cc_err;
    tox_av_call_control(alice, 0, TOX_AV_CALL_CONTROL_CANCEL, &cc_err);
    ASSERT_EQ(cc_err, TOX_ERR_AV_CALL_CONTROL_OK);

    step();

    ASSERT_EQ(bob_state, TOX_AV_FRIEND_CALL_STATE_FINISHED);
}

TEST_F(ToxAvTest, AnsweringAnActiveCallKeepsItRunning)
{
    ASSERT_TRUE(tox_av_call(alice, 0, 48, 0, nullptr));
    step();
    ASSERT_TRUE(tox_av_answer(bob, 0, 48, 0, nullptr));
    step();

    Tox_Err_Av_Answer answer_err;
    EXPECT_FALSE(tox_av_answer(bob, 0, 48, 0, &answer_err));
    EXPECT_EQ(answer_err, TOX_ERR_AV_ANSWER_FRIEND_NOT_CALLING);

    std::vector<int16_t> pcm(960);
    fill_audio_frame(48000, 1, 0, 960, pcm);
    Tox_Err_Av_Send_Frame send_err;
    EXPECT_TRUE(tox_av_audio_send_frame(bob, 0, pcm.data(), 960, 1, 48000, &send_err));
    EXPECT_EQ(send_err, TOX_ERR_AV_SEND_FRAME_OK);
}

TEST_F(ToxAvTest, HangingUpWhenTheCallEndedFails)
{
    ASSERT_TRUE(tox_av_call(alice, 0, 48, 0, nullptr));
    step();
    ASSERT_TRUE(tox_av_answer(bob, 0, 48, 0, nullptr));
    step();

    // Clients should not do this, but it must not free the call twice.
    static Tox_Err_Av_Call_Control hangup_err;
    hangup_err = TOX_ERR_AV_CALL_CONTROL_OK;
    tox_av_callback_call_state(
        bob,
        [](Tox_Av *av, uint32_t friend_number, uint32_t state, void *) {
            if (state == TOX_AV_FRIEND_CALL_STATE_FINISHED) {
                tox_av_call_control(av, friend_number, TOX_AV_CALL_CONTROL_CANCEL, &hangup_err);
            }
        },
        nullptr);

    ASSERT_TRUE(tox_av_call_control(alice, 0, TOX_AV_CALL_CONTROL_CANCEL, nullptr));
    step();
    EXPECT_EQ(hangup_err, TOX_ERR_AV_CALL_CONTROL_FRIEND_NOT_IN_CALL);
}

/** Hang up the next time that a callback runs, if we want to. */
struct HangUp {
    bool wanted = false;
    int callbacks = 0;
    Tox_Err_Av_Call_Control err = TOX_ERR_AV_CALL_CONTROL_SYNC;

    static void now(Tox_Av *av, uint32_t friend_number, void *user_data)
    {
        HangUp *self = static_cast<HangUp *>(user_data);
        if (!self->wanted) {
            return;
        }
        if (self->callbacks == 0) {
            tox_av_call_control(av, friend_number, TOX_AV_CALL_CONTROL_CANCEL, &self->err);
        }
        ++self->callbacks;
    }
};

class ToxAvHangUpTest : public ToxAvTest {
protected:
    ~ToxAvHangUpTest() override;

    void answer_call(uint32_t video_bit_rate)
    {
        ASSERT_TRUE(tox_av_call(alice, 0, 48, 1000, nullptr));
        step();
        ASSERT_TRUE(tox_av_answer(bob, 0, 48, video_bit_rate, nullptr));
        step();
    }

    void send_audio()
    {
        std::vector<int16_t> pcm(960);
        fill_audio_frame(48000, 1, 0, 960, pcm);
        ASSERT_TRUE(tox_av_audio_send_frame(alice, 0, pcm.data(), 960, 1, 48000, nullptr));
    }

    /** Bob hung up in the callback. Both can start another call. */
    void check_hung_up()
    {
        EXPECT_EQ(hang_up.callbacks, 1);
        EXPECT_EQ(hang_up.err, TOX_ERR_AV_CALL_CONTROL_OK);
        step();
        EXPECT_EQ(alice_state, TOX_AV_FRIEND_CALL_STATE_FINISHED);
        EXPECT_FALSE(tox_av_call_control(bob, 0, TOX_AV_CALL_CONTROL_CANCEL, nullptr));

        tox_av_callback_audio_receive_frame(bob, on_audio_frame, this);
        tox_av_callback_call(bob, on_call, this);
        answer_call(1000);
        send_audio();
        step();
        EXPECT_GT(bob_audio_frames, 0);
    }

    HangUp hang_up;
};

ToxAvHangUpTest::~ToxAvHangUpTest() = default;

TEST_F(ToxAvHangUpTest, InTheCallCallback)
{
    tox_av_callback_call(
        bob,
        [](Tox_Av *av, uint32_t friend_number, bool, bool, void *user_data) {
            HangUp::now(av, friend_number, user_data);
        },
        &hang_up);
    hang_up.wanted = true;
    ASSERT_TRUE(tox_av_call(alice, 0, 48, 0, nullptr));
    step();
    check_hung_up();
}

TEST_F(ToxAvHangUpTest, InTheCallStateCallback)
{
    tox_av_callback_call_state(
        bob,
        [](Tox_Av *av, uint32_t friend_number, uint32_t, void *user_data) {
            HangUp::now(av, friend_number, user_data);
        },
        &hang_up);
    answer_call(0);
    hang_up.wanted = true;
    ASSERT_TRUE(tox_av_call_control(alice, 0, TOX_AV_CALL_CONTROL_MUTE_AUDIO, nullptr));
    step();
    check_hung_up();
}

TEST_F(ToxAvHangUpTest, InTheAudioCallback)
{
    tox_av_callback_audio_receive_frame(
        bob,
        [](Tox_Av *av, uint32_t friend_number, const int16_t *, uint32_t, uint8_t, uint32_t,
            void *user_data) { HangUp::now(av, friend_number, user_data); },
        &hang_up);
    answer_call(0);
    hang_up.wanted = true;
    // The second frame is still in the queue when Bob hangs up.
    send_audio();
    send_audio();
    step();
    check_hung_up();
}

TEST_F(ToxAvHangUpTest, InTheVideoCallback)
{
    tox_av_callback_video_receive_frame(
        bob,
        [](Tox_Av *av, uint32_t friend_number, uint16_t, uint16_t, const uint8_t *, const uint8_t *,
            const uint8_t *, int32_t, int32_t, int32_t,
            void *user_data) { HangUp::now(av, friend_number, user_data); },
        &hang_up);
    answer_call(1000);
    hang_up.wanted = true;
    std::vector<uint8_t> y, u, v;
    fill_video_frame(320, 240, 0, y, u, v);
    ASSERT_TRUE(tox_av_video_send_frame(alice, 0, 320, 240, y.data(), u.data(), v.data(), nullptr));
    step();
    check_hung_up();
}

TEST_F(ToxAvHangUpTest, InTheBitRateCallbacks)
{
    const auto on_bit_rate = [](Tox_Av *av, uint32_t friend_number, uint32_t, void *user_data) {
        HangUp::now(av, friend_number, user_data);
    };
    // Alice lost half of the bytes.
    const std::vector<uint8_t> loss = {BWC_PACKET_ID, 0, 0, 1, 0, 0, 0, 1, 0};

    // We only get one of the callbacks: the one for video if Bob sends video.
    for (const uint32_t video_bit_rate : {0u, 1000u}) {
        hang_up = HangUp{};
        tox_av_callback_audio_bit_rate(bob, video_bit_rate == 0 ? on_bit_rate : nullptr, &hang_up);
        tox_av_callback_video_bit_rate(bob, video_bit_rate != 0 ? on_bit_rate : nullptr, &hang_up);
        answer_call(video_bit_rate);
        hang_up.wanted = true;
        ASSERT_TRUE(tox_av_receive_packet(bob, 0, loss.data(), loss.size(), nullptr));
        check_hung_up();
        ASSERT_TRUE(tox_av_call_control(alice, 0, TOX_AV_CALL_CONTROL_CANCEL, nullptr));
        step();
        bob_audio_frames = 0;
    }
}

TEST_F(ToxAvTest, BidirectionalCall)
{
    Tox_Err_Av_Call call_err;
    ASSERT_TRUE(tox_av_call(alice, 0, 48, 1000, &call_err));
    ASSERT_EQ(call_err, TOX_ERR_AV_CALL_OK);

    step();

    ASSERT_TRUE(bob_invited);

    Tox_Err_Av_Answer answer_err;
    ASSERT_TRUE(tox_av_answer(bob, 0, 48, 1000, &answer_err));
    ASSERT_EQ(answer_err, TOX_ERR_AV_ANSWER_OK);

    step();

    // Process potentially queued state changes
    step();

    ASSERT_NE(alice_state, 0);

    // Alice -> Bob Audio
    std::vector<int16_t> pcm(960 * 1);
    fill_audio_frame(48000, 1, 0, 960, pcm);
    Tox_Err_Av_Send_Frame send_err;
    ASSERT_TRUE(tox_av_audio_send_frame(alice, 0, pcm.data(), 960, 1, 48000, &send_err));

    // Bob -> Alice Audio
    ASSERT_TRUE(tox_av_audio_send_frame(bob, 0, pcm.data(), 960, 1, 48000, &send_err));

    step();

    ASSERT_GT(bob_audio_frames, 0);
    ASSERT_GT(alice_audio_frames, 0);

    // Alice -> Bob Video
    std::vector<uint8_t> y, u, v;
    fill_video_frame(640, 480, 0, y, u, v);
    ASSERT_TRUE(
        tox_av_video_send_frame(alice, 0, 640, 480, y.data(), u.data(), v.data(), &send_err));

    // Bob -> Alice Video
    ASSERT_TRUE(tox_av_video_send_frame(bob, 0, 640, 480, y.data(), u.data(), v.data(), &send_err));

    step();

    ASSERT_GT(bob_video_frames, 0);
    ASSERT_GT(alice_video_frames, 0);
}

TEST_F(ToxAvTest, BobMutesAlice)
{
    Tox_Err_Av_Call call_err;
    ASSERT_TRUE(tox_av_call(alice, 0, 48, 1000, &call_err));
    step();

    Tox_Err_Av_Answer answer_err;
    ASSERT_TRUE(tox_av_answer(bob, 0, 48, 1000, &answer_err));
    step();

    // Extra process for state
    step();

    // Initial Send
    std::vector<int16_t> pcm(960 * 1);
    fill_audio_frame(48000, 1, 0, 960, pcm);
    Tox_Err_Av_Send_Frame send_err;
    ASSERT_TRUE(tox_av_audio_send_frame(alice, 0, pcm.data(), 960, 1, 48000, &send_err));

    step();

    ASSERT_EQ(bob_audio_frames, 1);

    // Bob Mutes Alice
    Tox_Err_Av_Call_Control cc_err;
    ASSERT_TRUE(tox_av_call_control(bob, 0, TOX_AV_CALL_CONTROL_MUTE_AUDIO, &cc_err));
    ASSERT_EQ(cc_err, TOX_ERR_AV_CALL_CONTROL_OK);

    step();

    // Alice sends again
    bool res = tox_av_audio_send_frame(alice, 0, pcm.data(), 960, 1, 48000, &send_err);
    if (!res) {
        ASSERT_EQ(send_err, TOX_ERR_AV_SEND_FRAME_PAYLOAD_TYPE_DISABLED);
    } else {
        step();

        // Should still be 1
        ASSERT_EQ(bob_audio_frames, 1);
    }
}

/**
 * Clients iterate as often as tox_av_iteration_interval says, which is about
 * once a second when nothing comes in, so frames can't wait for an iterate.
 */
TEST_F(ToxAvTest, FramesAreSentByTheFrameSend)
{
    Tox_Err_Av_Call call_err;
    ASSERT_TRUE(tox_av_call(alice, 0, 48, 1000, &call_err));
    step();
    Tox_Err_Av_Answer answer_err;
    ASSERT_TRUE(tox_av_answer(bob, 0, 0, 0, &answer_err));  // Bob only listens.
    step();
    step();

    std::vector<int16_t> pcm(960);
    fill_audio_frame(48000, 1, 0, 960, pcm);
    std::vector<uint8_t> y, u, v;
    fill_video_frame(640, 480, 0, y, u, v);
    Tox_Err_Av_Send_Frame send_err;
    size_t before = network.pending();
    ASSERT_TRUE(tox_av_audio_send_frame(alice, 0, pcm.data(), 960, 1, 48000, &send_err));
    EXPECT_GT(network.pending(), before);
    before = network.pending();
    ASSERT_TRUE(
        tox_av_video_send_frame(alice, 0, 640, 480, y.data(), u.data(), v.data(), &send_err));
    EXPECT_GT(network.pending(), before);
}

TEST_F(ToxAvTest, AFriendNotConnectedIsNotFound)
{
    ASSERT_TRUE(tox_av_friend_connection_status(alice, 0, false, nullptr));

    Tox_Err_Av_Call call_err;
    EXPECT_FALSE(tox_av_call(alice, 0, 48, 0, &call_err));
    EXPECT_EQ(call_err, TOX_ERR_AV_CALL_FRIEND_NOT_FOUND);

    Tox_Err_Av_Answer answer_err;
    EXPECT_FALSE(tox_av_answer(alice, 0, 48, 0, &answer_err));
    EXPECT_EQ(answer_err, TOX_ERR_AV_ANSWER_FRIEND_NOT_FOUND);

    Tox_Err_Av_Call_Control control_err;
    EXPECT_FALSE(tox_av_call_control(alice, 0, TOX_AV_CALL_CONTROL_CANCEL, &control_err));
    EXPECT_EQ(control_err, TOX_ERR_AV_CALL_CONTROL_FRIEND_NOT_FOUND);

    Tox_Err_Av_Bit_Rate_Set bit_rate_err;
    EXPECT_FALSE(tox_av_audio_set_bit_rate(alice, 0, 48, &bit_rate_err));
    EXPECT_EQ(bit_rate_err, TOX_ERR_AV_BIT_RATE_SET_FRIEND_NOT_FOUND);

    std::vector<int16_t> pcm(960);
    Tox_Err_Av_Send_Frame send_err;
    EXPECT_FALSE(tox_av_audio_send_frame(alice, 0, pcm.data(), 960, 1, 48000, &send_err));
    EXPECT_EQ(send_err, TOX_ERR_AV_SEND_FRAME_FRIEND_NOT_FOUND);

    const uint8_t packet[] = {0x45, 0};
    Tox_Err_Av_Receive_Packet receive_err;
    EXPECT_FALSE(tox_av_receive_packet(alice, 0, packet, sizeof(packet), &receive_err));
    EXPECT_EQ(receive_err, TOX_ERR_AV_RECEIVE_PACKET_FRIEND_NOT_FOUND);

    Tox_Err_Av_Friend_Connection_Status status_err;
    EXPECT_FALSE(tox_av_friend_connection_status(alice, 0, false, &status_err));
    EXPECT_EQ(status_err, TOX_ERR_AV_FRIEND_CONNECTION_STATUS_FRIEND_NOT_FOUND);
}

TEST_F(ToxAvTest, AConnectedFriendWithoutACallIsNotInACall)
{
    std::vector<int16_t> pcm(960);
    Tox_Err_Av_Send_Frame send_err;
    EXPECT_FALSE(tox_av_audio_send_frame(alice, 0, pcm.data(), 960, 1, 48000, &send_err));
    EXPECT_EQ(send_err, TOX_ERR_AV_SEND_FRAME_FRIEND_NOT_IN_CALL);
}

TEST_F(ToxAvTest, CallEndsWhenTheFriendDisconnects)
{
    Tox_Err_Av_Call call_err;
    ASSERT_TRUE(tox_av_call(alice, 0, 48, 0, &call_err));
    step();
    Tox_Err_Av_Answer answer_err;
    ASSERT_TRUE(tox_av_answer(bob, 0, 48, 0, &answer_err));
    step();

    ASSERT_TRUE(tox_av_friend_connection_status(alice, 0, false, nullptr));
    EXPECT_EQ(alice_state, TOX_AV_FRIEND_CALL_STATE_ERROR);
}

TEST_F(ToxAvTest, RingingEndsWhenTheFriendDisconnects)
{
    Tox_Err_Av_Call call_err;
    ASSERT_TRUE(tox_av_call(alice, 0, 48, 0, &call_err));
    step();

    ASSERT_TRUE(tox_av_friend_connection_status(alice, 0, false, nullptr));
    EXPECT_EQ(alice_state, TOX_AV_FRIEND_CALL_STATE_ERROR);
}

TEST_F(ToxAvTest, AnyFriendNumberWorks)
{
    const uint32_t friend_number = UINT32_MAX - 1;
    ASSERT_TRUE(tox_av_friend_connection_status(alice, friend_number, true, nullptr));

    Tox_Err_Av_Call call_err;
    EXPECT_TRUE(tox_av_call(alice, friend_number, 48, 0, &call_err));
    EXPECT_EQ(call_err, TOX_ERR_AV_CALL_OK);
}

TEST_F(ToxAvTest, IterationIntervalDropsImmediatelyWhenCallStarts)
{
    EXPECT_EQ(tox_av_iteration_interval(alice), 1000u);
    ASSERT_TRUE(tox_av_call(alice, 0, 48, 0, nullptr));
    EXPECT_LE(tox_av_iteration_interval(alice), 20u);
    EXPECT_LE(tox_av_audio_iteration_interval(alice), 20u);
    EXPECT_LE(tox_av_video_iteration_interval(alice), 20u);
}

TEST_F(ToxAvTest, NullFramePointersReturnNullError)
{
    const std::uint8_t plane[4] = {0};
    Tox_Err_Av_Send_Frame err;

    // Connected friend, not in a call.
    EXPECT_FALSE(tox_av_audio_send_frame(alice, 0, nullptr, 960, 1, 48000, &err));
    EXPECT_EQ(err, TOX_ERR_AV_SEND_FRAME_NULL);
    EXPECT_FALSE(tox_av_video_send_frame(alice, 0, 2, 2, nullptr, plane, plane, &err));
    EXPECT_EQ(err, TOX_ERR_AV_SEND_FRAME_NULL);
    EXPECT_FALSE(tox_av_video_send_frame(alice, 0, 2, 2, plane, nullptr, plane, &err));
    EXPECT_EQ(err, TOX_ERR_AV_SEND_FRAME_NULL);
    EXPECT_FALSE(tox_av_video_send_frame(alice, 0, 2, 2, plane, plane, nullptr, &err));
    EXPECT_EQ(err, TOX_ERR_AV_SEND_FRAME_NULL);

    // Disconnected friend.
    ASSERT_TRUE(tox_av_friend_connection_status(alice, 0, false, nullptr));
    EXPECT_FALSE(tox_av_audio_send_frame(alice, 0, nullptr, 960, 1, 48000, &err));
    EXPECT_EQ(err, TOX_ERR_AV_SEND_FRAME_NULL);
    EXPECT_FALSE(tox_av_video_send_frame(alice, 0, 2, 2, nullptr, plane, plane, &err));
    EXPECT_EQ(err, TOX_ERR_AV_SEND_FRAME_NULL);
}

TEST_F(ToxAvTest, OversizedPacketsAreIgnored)
{
    ASSERT_TRUE(tox_av_call(alice, 0, 48, 1000, nullptr));
    step();
    ASSERT_TRUE(tox_av_answer(bob, 0, 48, 1000, nullptr));
    step();

    // Malformed 65541-byte MSI packet whose (length - 1) mod 65536 == 4 would look like REQU_POP.
    std::vector<std::uint8_t> oversized_msi(65536 + 1 + 4, 0xFF);
    oversized_msi[0] = 0x45;  // MSI packet ID
    oversized_msi[1] = 1;  // ID_REQUEST
    oversized_msi[2] = 1;
    oversized_msi[3] = 2;  // REQU_POP
    oversized_msi[4] = 0;

    Tox_Err_Av_Receive_Packet recv_err;
    EXPECT_TRUE(tox_av_receive_packet(
        bob, 0, oversized_msi.data(), static_cast<uint32_t>(oversized_msi.size()), &recv_err));
    EXPECT_EQ(recv_err, TOX_ERR_AV_RECEIVE_PACKET_OK);
    EXPECT_NE(bob_state, TOX_AV_FRIEND_CALL_STATE_FINISHED);

    // Oversized RTP packets must also be ignored without harming the active call.
    std::vector<std::uint8_t> oversized_rtp(65536, 0);
    oversized_rtp[0] = 0xC1;  // RTP Video packet ID
    EXPECT_TRUE(tox_av_receive_packet(
        bob, 0, oversized_rtp.data(), static_cast<uint32_t>(oversized_rtp.size()), &recv_err));
    EXPECT_EQ(recv_err, TOX_ERR_AV_RECEIVE_PACKET_OK);

    std::vector<int16_t> pcm(960);
    fill_audio_frame(48000, 1, 0, 960, pcm);
    Tox_Err_Av_Send_Frame send_err;
    EXPECT_TRUE(tox_av_audio_send_frame(bob, 0, pcm.data(), 960, 1, 48000, &send_err));
    EXPECT_EQ(send_err, TOX_ERR_AV_SEND_FRAME_OK);
}

TEST_F(ToxAvTest, AnsweringOutgoingRingingCallFailsWithoutMutatingCall)
{
    struct BwcObs {
        int video_cbs = 0;
        uint32_t last_video_br = 0;
    } obs;

    tox_av_callback_video_bit_rate(
        alice,
        [](Tox_Av *, uint32_t, uint32_t br, void *ud) {
            auto *o = static_cast<BwcObs *>(ud);
            ++o->video_cbs;
            o->last_video_br = br;
        },
        &obs);

    ASSERT_TRUE(tox_av_call(alice, 0, 48, 500, nullptr));

    Tox_Err_Av_Answer answer_err;
    EXPECT_FALSE(tox_av_answer(alice, 0, 64, 1000, &answer_err));
    EXPECT_EQ(answer_err, TOX_ERR_AV_ANSWER_FRIEND_NOT_CALLING);

    // BWC must not be active while the outgoing call is still ringing.
    const std::vector<std::uint8_t> loss = {BWC_PACKET_ID, 0, 0, 1, 0, 0, 0, 1, 0};
    ASSERT_TRUE(tox_av_receive_packet(alice, 0, loss.data(), loss.size(), nullptr));
    EXPECT_EQ(obs.video_cbs, 0);

    // Once Bob actually answers, Alice's original 500 kbps bitrate must still be intact.
    step();
    ASSERT_TRUE(tox_av_answer(bob, 0, 48, 500, nullptr));
    step();
    ASSERT_TRUE(tox_av_receive_packet(alice, 0, loss.data(), loss.size(), nullptr));
    EXPECT_EQ(obs.video_cbs, 1);
    EXPECT_EQ(obs.last_video_br, 250u);
}

TEST_F(ToxAvTest, RedialingInFinishedCallbackSucceeds)
{
    ASSERT_TRUE(tox_av_call(alice, 0, 48, 0, nullptr));
    step();
    ASSERT_TRUE(tox_av_answer(bob, 0, 48, 0, nullptr));
    step();

    struct RedialCtx {
        bool attempted = false;
        bool ok = false;
        Tox_Err_Av_Call err = TOX_ERR_AV_CALL_MALLOC;
    } ctx;

    tox_av_callback_call_state(
        alice,
        [](Tox_Av *av, uint32_t friend_number, uint32_t state, void *ud) {
            auto *c = static_cast<RedialCtx *>(ud);
            if (state == TOX_AV_FRIEND_CALL_STATE_FINISHED && !c->attempted) {
                c->attempted = true;
                c->ok = tox_av_call(av, friend_number, 48, 0, &c->err);
            }
        },
        &ctx);

    bob_invited = false;
    ASSERT_TRUE(tox_av_call_control(bob, 0, TOX_AV_CALL_CONTROL_CANCEL, nullptr));
    step();

    EXPECT_TRUE(ctx.attempted);
    EXPECT_TRUE(ctx.ok);
    EXPECT_EQ(ctx.err, TOX_ERR_AV_CALL_OK);
    ASSERT_TRUE(bob_invited);

    // Bob can answer the new call and Alice can send audio on it.
    Tox_Err_Av_Answer ans_err;
    ASSERT_TRUE(tox_av_answer(bob, 0, 48, 0, &ans_err));
    ASSERT_EQ(ans_err, TOX_ERR_AV_ANSWER_OK);
    step();

    std::vector<int16_t> pcm(960);
    fill_audio_frame(48000, 1, 0, 960, pcm);
    Tox_Err_Av_Send_Frame send_err;
    EXPECT_TRUE(tox_av_audio_send_frame(alice, 0, pcm.data(), 960, 1, 48000, &send_err));
    EXPECT_EQ(send_err, TOX_ERR_AV_SEND_FRAME_OK);
}

TEST_F(ToxAvTest, ConcurrentBitRateUpdateAndFrameSend)
{
    ASSERT_TRUE(tox_av_call(alice, 0, 48, 500, nullptr));
    step();
    ASSERT_TRUE(tox_av_answer(bob, 0, 48, 500, nullptr));
    step();

    // Discard outgoing media packets so the test exercises concurrent bitrate updates and sends.
    tox_av_callback_send_lossy_packet(
        alice, [](Tox_Av *, uint32_t, const uint8_t *, uint32_t, void *) { return true; }, nullptr);

    std::vector<int16_t> pcm(960);
    fill_audio_frame(48000, 1, 0, 960, pcm);
    std::vector<uint8_t> y, u, v;
    fill_video_frame(64, 64, 0, y, u, v);
    ASSERT_TRUE(tox_av_video_send_frame(alice, 0, 64, 64, y.data(), u.data(), v.data(), nullptr));

    std::atomic<bool> stop{false};
    std::thread audio_sender([&]() {
        while (!stop.load(std::memory_order_relaxed)) {
            tox_av_audio_send_frame(alice, 0, pcm.data(), 960, 1, 48000, nullptr);
        }
    });
    std::thread video_sender([&]() {
        while (!stop.load(std::memory_order_relaxed)) {
            tox_av_video_send_frame(alice, 0, 64, 64, y.data(), u.data(), v.data(), nullptr);
        }
    });

    for (int i = 0; i < 400; ++i) {
        ASSERT_TRUE(tox_av_audio_set_bit_rate(alice, 0, (i % 2 == 0) ? 32u : 64u, nullptr));
        ASSERT_TRUE(tox_av_video_set_bit_rate(alice, 0, (i % 2 == 0) ? 400u : 800u, nullptr));
    }

    stop.store(true, std::memory_order_relaxed);
    audio_sender.join();
    video_sender.join();
}

TEST_F(ToxAvTest, ConcurrentRtpReceiveAndEndedCallCleanup)
{
    constexpr uint32_t kNumFriends = 64;
    constexpr uint32_t kProbeFriend = 999;

    for (uint32_t f = 1; f < kNumFriends; ++f) {
        ASSERT_TRUE(tox_av_friend_connection_status(bob, f, true, nullptr));
    }
    ASSERT_TRUE(tox_av_friend_connection_status(bob, kProbeFriend, true, nullptr));

    // Drop outgoing invites during the race loop.
    tox_av_callback_send_lossless_packet(
        bob, [](Tox_Av *, uint32_t, const uint8_t *, uint32_t, void *) { return true; }, nullptr);

    std::vector<std::uint8_t> rtp_pkt(96, 0);
    rtp_pkt[0] = 0xC1;  // RTP Video packet ID

    std::atomic<bool> stop{false};
    std::thread iter_thread([&]() {
        while (!stop.load(std::memory_order_relaxed)) {
            tox_av_video_iterate(bob);
        }
    });

    for (int round = 0; round < 30; ++round) {
        for (uint32_t f = 0; f < kNumFriends; ++f) {
            ASSERT_TRUE(tox_av_call(bob, f, 48, 500, nullptr));
        }
        for (uint32_t f = 0; f < kNumFriends; ++f) {
            ASSERT_TRUE(tox_av_call_control(bob, f, TOX_AV_CALL_CONTROL_CANCEL, nullptr));
        }
        for (int i = 0; i < 32; ++i) {
            tox_av_receive_packet(
                bob, kProbeFriend, rtp_pkt.data(), static_cast<uint32_t>(rtp_pkt.size()), nullptr);
        }
    }

    stop.store(true, std::memory_order_relaxed);
    iter_thread.join();
}

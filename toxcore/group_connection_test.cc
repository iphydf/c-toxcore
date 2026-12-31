// clang-format off
#include "group_connection.h"
// clang-format on

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include "../testing/support/public/simulation.hh"
#include "../testing/support/public/tox_network.hh"
#include "Messenger.h"
#include "group_chats.h"
#include "group_common.h"
#include "logger.h"
#include "mem.h"
#include "mono_time.h"
#include "network.h"
#include "os_memory.h"
#include "os_random.h"
#include "tox.h"
#include "tox_struct.h"

namespace {

using tox::test::SimulatedNode;

// Alice and Bob share a private group on a simulated network that can drop
// packets between them.
class GroupLossless : public ::testing::Test {
protected:
    void SetUp() override
    {
        ASSERT_NE(alice_, nullptr);
        ASSERT_NE(bob_, nullptr);
        ASSERT_TRUE(
            tox::test::connect_friends(sim_, *alice_node_, alice_.get(), *bob_node_, bob_.get()));

        set_bob_callbacks();
        tox_callback_group_peer_exit(alice_.get(),
            [](Tox *, uint32_t, uint32_t, Tox_Group_Exit_Type, const uint8_t *, size_t,
                const uint8_t *, size_t,
                void *user_data) { ++static_cast<GroupLossless *>(user_data)->exits_; });

        const uint8_t group_name[] = "lossless";
        const uint8_t name[] = "alice";
        Tox_Err_Group_New err;
        alice_group_ = tox_group_new(alice_.get(), TOX_GROUP_PRIVACY_STATE_PRIVATE, group_name,
            sizeof(group_name) - 1, name, sizeof(name) - 1, &err);
        ASSERT_EQ(err, TOX_ERR_GROUP_NEW_OK);
        ASSERT_TRUE(tox_group_invite_friend(alice_.get(), alice_group_, 0, nullptr));

        run_until([&]() { return joined_; }, 30000);
        ASSERT_TRUE(joined_);
        run_for(5000);
        const GC_Connection *alice_conn = conn(alice_.get(), alice_group_);
        const GC_Connection *bob_conn = conn(bob_.get(), bob_group_);
        ASSERT_NE(alice_conn, nullptr);
        ASSERT_NE(bob_conn, nullptr);
        ASSERT_TRUE(alice_conn->confirmed);
        ASSERT_TRUE(bob_conn->confirmed);

        sim_.net().add_filter([this](tox::test::Packet &p) { return !(drop_ && drop_(p)); });
    }

    void set_bob_callbacks()
    {
        tox_callback_group_invite(bob_.get(),
            [](Tox *tox, uint32_t friend_number, const uint8_t *data, size_t length,
                const uint8_t *, size_t, void *user_data) {
                const uint8_t name[] = "bob";
                static_cast<GroupLossless *>(user_data)->bob_group_ = tox_group_invite_accept(
                    tox, friend_number, data, length, name, sizeof(name) - 1, nullptr, 0, nullptr);
            });
        tox_callback_group_self_join(bob_.get(), [](Tox *, uint32_t, void *user_data) {
            static_cast<GroupLossless *>(user_data)->joined_ = true;
        });
        tox_callback_group_join_fail(
            bob_.get(), [](Tox *, uint32_t, Tox_Group_Join_Fail, void *user_data) {
                ++static_cast<GroupLossless *>(user_data)->join_failures_;
            });
        tox_callback_group_message(bob_.get(),
            [](Tox *, uint32_t, uint32_t, Tox_Message_Type, const uint8_t *message, size_t length,
                uint32_t, void *user_data) {
                static_cast<GroupLossless *>(user_data)->received_.emplace_back(
                    reinterpret_cast<const char *>(message), length);
            });
    }

    // Bob crashes, so Alice still holds him as a peer, and comes back from his
    // savedata.
    void restart_bob()
    {
        std::vector<uint8_t> savedata(tox_get_savedata_size(bob_.get()));
        tox_get_savedata(bob_.get(), savedata.data());

        drop_ = [this](const tox::test::Packet &p) { return ip_equal(&p.from.ip, &bob_node_->ip); };
        bob_.reset();
        drop_ = nullptr;

        bob_ = new_tox(*bob_node_, savedata);
        ASSERT_NE(bob_, nullptr);
        set_bob_callbacks();
    }

    static SimulatedNode::ToxPtr new_tox(
        SimulatedNode &node, const std::vector<uint8_t> &savedata = {})
    {
        std::unique_ptr<Tox_Options, decltype(&tox_options_free)> opts(
            tox_options_new(nullptr), tox_options_free);
        tox_options_set_ipv6_enabled(opts.get(), false);
        tox_options_set_experimental_groups_persistence(opts.get(), true);
        if (!savedata.empty()) {
            tox_options_set_savedata_type(opts.get(), TOX_SAVEDATA_TYPE_TOX_SAVE);
            tox_options_set_savedata_data(opts.get(), savedata.data(), savedata.size());
        }
        return node.create_tox(opts.get());
    }

    // The filter outlives the test's locals.
    void TearDown() override { drop_ = nullptr; }

    static bool is_group_packet(const tox::test::Packet &p, uint8_t type, const SimulatedNode &to)
    {
        return !p.data.empty() && p.data[0] == type && ip_equal(&p.to.ip, &to.ip);
    }

    // Bob's connection to Alice, the only other peer.
    GC_Connection *bob_conn() { return conn(bob_.get(), bob_group_); }

    // Peer 0 is us, so peer 1 is the other one.
    static GC_Connection *conn(const Tox *tox, uint32_t group_number)
    {
        GC_Chat *chat = gc_get_group(tox->m->group_handler, group_number);
        return chat == nullptr ? nullptr : get_gc_connection(chat, 1);
    }

    void send(const std::string &message)
    {
        Tox_Err_Group_Send_Message err;
        tox_group_send_message(alice_.get(), alice_group_, TOX_MESSAGE_TYPE_NORMAL,
            reinterpret_cast<const uint8_t *>(message.data()), message.size(), &err);
        EXPECT_EQ(err, TOX_ERR_GROUP_SEND_MESSAGE_OK);
    }

    void run_until(std::function<bool()> condition, uint64_t timeout_ms)
    {
        sim_.run_until(
            [&]() {
                tox_iterate(alice_.get(), this);
                tox_iterate(bob_.get(), this);
                return condition();
            },
            timeout_ms);
    }

    void run_for(uint64_t ms)
    {
        run_until([]() { return false; }, ms);
    }

    void watch_bob()
    {
        tox_callback_group_peer_join(alice_.get(), [](Tox *, uint32_t, uint32_t, void *user_data) {
            ++static_cast<GroupLossless *>(user_data)->bob_joins_;
        });
        tox_callback_group_peer_name(alice_.get(),
            [](Tox *, uint32_t, uint32_t, const uint8_t *name, size_t length, void *user_data) {
                static_cast<GroupLossless *>(user_data)->bob_name_.assign(
                    reinterpret_cast<const char *>(name), length);
            });
    }

    std::function<bool(const tox::test::Packet &)> drop_;

    tox::test::Simulation sim_{12345};
    std::unique_ptr<SimulatedNode> alice_node_ = sim_.create_node();
    std::unique_ptr<SimulatedNode> bob_node_ = sim_.create_node();
    SimulatedNode::ToxPtr alice_ = new_tox(*alice_node_);
    SimulatedNode::ToxPtr bob_ = new_tox(*bob_node_);
    uint32_t alice_group_ = 0;
    uint32_t bob_group_ = 0;
    bool joined_ = false;
    // Bob as Alice's client sees him.
    std::string bob_name_ = "bob";
    int bob_joins_ = 0;
    int exits_ = 0;
    std::vector<std::string> received_;
    int join_failures_ = 0;
};

// Alice was offline when the password changed. Bob comes back with the new one.
TEST_F(GroupLossless, KeepsTryingWhenAPeerHasAnOldPassword)
{
    const uint8_t old_password[] = {'o', 'l', 'd'};
    ASSERT_TRUE(tox_group_set_password(
        alice_.get(), alice_group_, old_password, sizeof(old_password), nullptr));
    run_for(1000);
    // The founder always knows the new one, so that can't be Alice.
    GC_Chat *bob_chat = gc_get_group(bob_->m->group_handler, bob_group_);
    ASSERT_NE(bob_chat, nullptr);
    bob_chat->shared_state.founder_public_key.enc[0] ^= 1;

    // Even if Alice's lossless packets are lost or arrive after her reject, Bob keeps trying.
    drop_ = [&](const tox::test::Packet &p) {
        return is_group_packet(p, NET_PACKET_GC_LOSSLESS, *bob_node_);
    };

    uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
    ASSERT_TRUE(tox_group_get_chat_id(bob_.get(), bob_group_, chat_id, nullptr));
    const uint8_t name[] = "bob";
    const uint8_t new_password[] = {'n', 'e', 'w'};
    tox_group_join(
        bob_.get(), chat_id, name, sizeof(name) - 1, new_password, sizeof(new_password), nullptr);
    run_for(10000);

    EXPECT_EQ(join_failures_, 0);
}

// Bob rejoins with the wrong password and the founder rejects him.
TEST_F(GroupLossless, FailsWhenFounderRejectsRejoinPassword)
{
    const uint8_t password[] = {'o', 'l', 'd'};
    ASSERT_TRUE(
        tox_group_set_password(alice_.get(), alice_group_, password, sizeof(password), nullptr));
    run_for(1000);

    uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
    ASSERT_TRUE(tox_group_get_chat_id(bob_.get(), bob_group_, chat_id, nullptr));
    const uint8_t name[] = "bob";
    const uint8_t wrong_password[] = {'b', 'a', 'd'};
    tox_group_join(bob_.get(), chat_id, name, sizeof(name) - 1, wrong_password,
        sizeof(wrong_password), nullptr);
    run_for(10000);

    EXPECT_EQ(join_failures_, 1);
}

class GroupKeyRotation : public GroupLossless, public ::testing::WithParamInterface<int> {
protected:
    void SetUp() override
    {
        GroupLossless::SetUp();
        tox_callback_group_message(alice_.get(), count_message);
        tox_callback_group_message(bob_.get(), count_message);
        tox_callback_group_peer_exit(alice_.get(), count_exit);
        tox_callback_group_peer_exit(bob_.get(), count_exit);
    }

    static void count_message(Tox *, uint32_t, uint32_t, Tox_Message_Type, const uint8_t *, size_t,
        uint32_t, void *user_data)
    {
        ++static_cast<GroupKeyRotation *>(user_data)->messages_;
    }

    static void count_exit(Tox *, uint32_t, uint32_t, Tox_Group_Exit_Type, const uint8_t *, size_t,
        const uint8_t *, size_t, void *user_data)
    {
        ++static_cast<GroupKeyRotation *>(user_data)->exits_;
    }

    static std::vector<uint8_t> shared_key(const GC_Connection *gconn)
    {
        const uint8_t *key = gconn->session_keys->shared_key;
        return std::vector<uint8_t>(key, key + CRYPTO_SHARED_KEY_SIZE);
    }

    int messages_ = 0;
};

TEST_P(GroupKeyRotation, SurvivesALostPacket)
{
    GC_Connection *alice_conn = conn(alice_.get(), alice_group_);
    GC_Connection *bob_conn = conn(bob_.get(), bob_group_);
    GC_Connection *asking = alice_conn->self_is_closer ? alice_conn : bob_conn;
    GC_Connection *answering = alice_conn->self_is_closer ? bob_conn : alice_conn;
    const std::vector<uint8_t> old_key = shared_key(alice_conn);

    // The 5 minutes are over for the answering peer first.
    asking->last_key_rotation -= 295;
    answering->last_key_rotation -= 300;
    run_until([&]() { return asking->pending_key_rotation_request; }, 10000);
    ASSERT_TRUE(asking->pending_key_rotation_request);

    int packets = 0;
    drop_ = [&](const tox::test::Packet &p) {
        return (is_group_packet(p, NET_PACKET_GC_LOSSLESS, *alice_node_)
                   || is_group_packet(p, NET_PACKET_GC_LOSSLESS, *bob_node_)
                   || is_group_packet(p, NET_PACKET_GC_LOSSY, *alice_node_)
                   || is_group_packet(p, NET_PACKET_GC_LOSSY, *bob_node_))
            && packets++ == GetParam();
    };

    const uint8_t message[] = {'a'};
    tox_group_send_message(
        alice_.get(), alice_group_, TOX_MESSAGE_TYPE_NORMAL, message, sizeof(message), nullptr);
    tox_group_send_message(
        bob_.get(), bob_group_, TOX_MESSAGE_TYPE_NORMAL, message, sizeof(message), nullptr);
    // Longer than we wait for an ack.
    run_for(70000);

    EXPECT_EQ(exits_, 0);
    EXPECT_EQ(messages_, 2);
    ASSERT_NE(conn(alice_.get(), alice_group_), nullptr);
    ASSERT_NE(conn(bob_.get(), bob_group_), nullptr);
    EXPECT_NE(shared_key(conn(alice_.get(), alice_group_)), old_key);
    EXPECT_EQ(
        shared_key(conn(alice_.get(), alice_group_)), shared_key(conn(bob_.get(), bob_group_)));
}

INSTANTIATE_TEST_SUITE_P(Packets, GroupKeyRotation, ::testing::Range(0, 10));

// Bob gets the second message first and keeps it until the first comes. His
// ack then stops Alice from sending it again.
TEST_F(GroupLossless, AcknowledgesAMessageHeldForAnEarlierOne)
{
    const std::string first(1, 'a');
    const std::string second(400, 'b');
    constexpr size_t kLarge = 200;

    // The first send of the first message is lost.
    bool lost_first = false;
    int sends_of_second = 0;
    drop_ = [&](const tox::test::Packet &p) {
        if (!is_group_packet(p, NET_PACKET_GC_LOSSLESS, *bob_node_)) {
            return false;
        }
        if (p.data.size() < kLarge) {
            return !std::exchange(lost_first, true);
        }
        ++sends_of_second;
        return false;
    };

    // Send them 1 s apart, so Bob acks the second message before Alice would send it
    // again.
    send(first);
    run_for(1000);
    send(second);
    run_for(10000);

    EXPECT_TRUE(lost_first);
    EXPECT_EQ(sends_of_second, 1);
}

// Alice would only send it again after two seconds.
TEST_F(GroupLossless, AsksForAMissingMessageAtOnce)
{
    int num_messages = 0;
    drop_ = [&](const tox::test::Packet &p) {
        return is_group_packet(p, NET_PACKET_GC_LOSSLESS, *bob_node_) && ++num_messages == 2;
    };
    const std::vector<std::string> sent = {"a", "b", "c"};
    for (const std::string &message : sent) {
        send(message);
    }
    run_for(1000);
    EXPECT_EQ(received_, sent);
}

TEST_F(GroupLossless, ReceivesMessagesAfterRejectingAFragmentedOne)
{
    // Longer than the maximum message.
    const std::vector<uint8_t> invalid(2 * MAX_GC_MESSAGE_SIZE, GM_PLAIN_MESSAGE);
    ASSERT_TRUE(
        gcc_send_lossless_packet_fragments(gc_get_group(alice_->m->group_handler, alice_group_),
            conn(alice_.get(), alice_group_), invalid.data(), invalid.size(), GP_BROADCAST));
    send("hello");
    run_for(10000);

    EXPECT_EQ(received_, std::vector<std::string>{"hello"});
}

// Alice sends a message when Bob joins. We drop his request for peer info.
TEST_F(GroupLossless, ReceivesAMessageSentWhenHeJoins)
{
    ASSERT_TRUE(tox_group_leave(bob_.get(), bob_group_, nullptr, 0, nullptr));
    run_for(5000);
    ASSERT_EQ(conn(alice_.get(), alice_group_), nullptr);

    watch_bob();
    bool got_info = false;
    bool lost = false;
    drop_ = [&](const tox::test::Packet &p) {
        if (lost || !is_group_packet(p, NET_PACKET_GC_LOSSLESS, *alice_node_)) {
            return false;
        }
        lost = got_info;
        got_info = got_info || p.data.size() > MAX_GC_NICK_SIZE;
        return lost;
    };
    ASSERT_TRUE(tox_group_invite_friend(alice_.get(), alice_group_, 0, nullptr));
    run_until([&]() { return bob_joins_ == 1; }, 20000);
    send("welcome");
    run_for(20000);

    EXPECT_TRUE(lost);
    EXPECT_EQ(received_, std::vector<std::string>{"welcome"});
}

TEST_F(GroupLossless, ForgetsEarlyMessagesWhenThePeerReconnects)
{
    // Bob can't handle the short messages without the long one.
    drop_ = [&](const tox::test::Packet &p) {
        return is_group_packet(p, NET_PACKET_GC_LOSSLESS, *bob_node_) && p.data.size() > 400;
    };
    send(std::string(400, 'x'));
    for (int i = 0; i < 10; ++i) {
        send("old" + std::to_string(i));
    }
    run_for(200);
    EXPECT_TRUE(received_.empty());

    // Bob must not hear her leave.
    drop_ = [&](const tox::test::Packet &p) { return ip_equal(&p.to.ip, &bob_node_->ip); };
    uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
    ASSERT_TRUE(tox_group_get_chat_id(alice_.get(), alice_group_, chat_id, nullptr));
    ASSERT_TRUE(tox_group_disconnect(alice_.get(), alice_group_, nullptr));
    run_for(1000);
    drop_ = nullptr;
    const uint8_t name[] = "alice";
    Tox_Err_Group_Join err;
    tox_group_join(alice_.get(), chat_id, name, sizeof(name) - 1, nullptr, 0, &err);
    ASSERT_EQ(err, TOX_ERR_GROUP_JOIN_OK);
    run_for(20000);
    ASSERT_NE(conn(alice_.get(), alice_group_), nullptr);

    std::vector<std::string> messages;
    for (int i = 0; i < 30; ++i) {
        messages.push_back("new" + std::to_string(i));
        send(messages.back());
    }
    run_for(10000);
    EXPECT_EQ(received_, messages);
}

// Bob's client restarts with a new name before Alice times him out, so only
// his peer info carries it.
TEST_F(GroupLossless, ReportsANameChangedWhileAway)
{
    watch_bob();

    // Alice must not hear him leave.
    drop_ = [&](const tox::test::Packet &p) { return ip_equal(&p.to.ip, &alice_node_->ip); };
    ASSERT_TRUE(tox_group_disconnect(bob_.get(), bob_group_, nullptr));
    const uint8_t new_name[] = "bobby";
    Tox_Err_Group_Self_Name_Set err;
    tox_group_self_set_name(bob_.get(), bob_group_, new_name, sizeof(new_name) - 1, &err);
    ASSERT_TRUE(
        err == TOX_ERR_GROUP_SELF_NAME_SET_OK || err == TOX_ERR_GROUP_SELF_NAME_SET_FAIL_SEND);
    run_for(1000);

    drop_ = nullptr;
    // Joining a group we're already in reconnects to it (the name is ignored).
    uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
    ASSERT_TRUE(tox_group_get_chat_id(bob_.get(), bob_group_, chat_id, nullptr));
    Tox_Err_Group_Join join_err;
    tox_group_join(bob_.get(), chat_id, new_name, sizeof(new_name) - 1, nullptr, 0, &join_err);
    ASSERT_EQ(join_err, TOX_ERR_GROUP_JOIN_OK);
    run_until([&]() { return bob_name_ == "bobby"; }, 30000);

    EXPECT_EQ(bob_name_, "bobby");
    // Alice still had him as a member.
    EXPECT_EQ(bob_joins_, 0);
}

// Parameters: Alice gets the old packet, Alice connects last, the group was public at first.
class GroupOldHandshake : public GroupLossless,
                          public ::testing::WithParamInterface<std::tuple<bool, bool, bool>> {
protected:
    void reconnect(Tox *tox, uint32_t group_number)
    {
        ASSERT_TRUE(tox_group_disconnect(tox, group_number, nullptr));
        run_for(1000);
        uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
        ASSERT_TRUE(tox_group_get_chat_id(tox, group_number, chat_id, nullptr));
        const uint8_t name[] = "name";
        tox_group_join(tox, chat_id, name, sizeof(name) - 1, nullptr, 0, nullptr);
        run_until([&]() { return is_connected(); }, 60000);
        ASSERT_TRUE(is_connected());
        run_for(5000);
    }

    void set_privacy(Tox_Group_Privacy_State state)
    {
        tox_group_set_privacy_state(alice_.get(), alice_group_, state, nullptr);
        run_for(1000);
    }

    bool is_connected()
    {
        const GC_Connection *alice_conn = conn(alice_.get(), alice_group_);
        const GC_Connection *bob_conn = conn(bob_.get(), bob_group_);
        return alice_conn != nullptr && bob_conn != nullptr && alice_conn->confirmed
            && bob_conn->confirmed;
    }
};

// Relays can delay a request or its response. The peers may have connected again since.
TEST_P(GroupOldHandshake, DoesNotBreakTheConnection)
{
    const auto [is_request, is_alice_last, was_public] = GetParam();
    const SimulatedNode &receiver = is_request ? *alice_node_ : *bob_node_;
    std::optional<tox::test::Packet> packet;
    drop_ = [&](const tox::test::Packet &p) {
        if (!packet.has_value() && is_group_packet(p, NET_PACKET_GC_HANDSHAKE, receiver)) {
            packet = p;
        }
        return false;
    };
    if (was_public) {
        set_privacy(TOX_GROUP_PRIVACY_STATE_PUBLIC);
    }
    reconnect(bob_.get(), bob_group_);
    ASSERT_TRUE(packet.has_value());
    set_privacy(TOX_GROUP_PRIVACY_STATE_PRIVATE);
    if (is_alice_last) {
        reconnect(alice_.get(), alice_group_);
    } else {
        reconnect(bob_.get(), bob_group_);
    }

    sim_.net().send_packet(*packet);
    for (int i = 0; i < 10; ++i) {
        send(std::to_string(i));
        run_for(500);
    }
    EXPECT_EQ(received_.size(), 10);
}

INSTANTIATE_TEST_SUITE_P(Handshakes, GroupOldHandshake,
    ::testing::Combine(::testing::Bool(), ::testing::Bool(), ::testing::Bool()));

// Bob holds the second message until the first comes, and then both come again
// together. Every message still reaches him once, also a full ring later.
TEST_F(GroupLossless, DeliversEachMessageOnceWhenOneArrivesTwice)
{
    // Bob can't ask for the first message, so Alice sends both again.
    bool lost_first = false;
    drop_ = [&](const tox::test::Packet &p) {
        if (is_group_packet(p, NET_PACKET_GC_LOSSLESS, *bob_node_)) {
            return !std::exchange(lost_first, true);
        }
        return is_group_packet(p, NET_PACKET_GC_LOSSY, *alice_node_) && received_.size() < 2;
    };

    std::vector<std::string> sent{"a", "b"};
    send(sent[0]);
    send(sent[1]);
    run_for(5000);
    ASSERT_EQ(received_, sent);

    run_until(
        [&]() {
            if (sent.size() < 2 + GCC_BUFFER_SIZE) {
                sent.push_back(std::to_string(sent.size()));
                send(sent.back());
            }
            return false;
        },
        (GCC_BUFFER_SIZE + 100) * tox::test::Simulation::kDefaultTickIntervalMs);

    EXPECT_THAT(received_, ::testing::ElementsAreArray(sent));
}

// Bob comes back while Alice still waits for him to acknowledge messages from
// before. Those can't be sent on the new connection, and they mustn't keep the
// new messages from him.
TEST_F(GroupLossless, DeliversNewMessagesAfterAPeerReconnects)
{
    drop_ = [this](const tox::test::Packet &p) { return ip_equal(&p.to.ip, &bob_node_->ip); };
    for (int i = 0; i < 5; ++i) {
        send("lost");
    }
    run_for(1000);
    drop_ = nullptr;

    received_.clear();
    restart_bob();
    run_until([&]() { return bob_conn() != nullptr && bob_conn()->confirmed; }, 30000);
    const GC_Connection *gconn = bob_conn();
    ASSERT_NE(gconn, nullptr);
    ASSERT_TRUE(gconn->confirmed);

    std::vector<std::string> sent;
    run_until(
        [&]() {
            if (sent.size() < 100) {
                sent.push_back(std::to_string(sent.size()));
                send(sent.back());
            }
            return false;
        },
        (GC_CONFIRMED_PEER_TIMEOUT + 10) * 1000);

    EXPECT_THAT(received_, ::testing::ElementsAreArray(sent));
    EXPECT_EQ(exits_, 0);
}

// Replaying Session 1's handshake request and a Session 1 lossless packet during
// active Session 2 must not tear down Session 2.
TEST_F(GroupLossless, ReplayedOldSessionHandshakeAndPacketDoNotBreakSession2)
{
    uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
    ASSERT_TRUE(tox_group_get_chat_id(bob_.get(), bob_group_, chat_id, nullptr));
    const uint8_t name[] = "bob";

    std::optional<tox::test::Packet> s1_hs;
    std::optional<tox::test::Packet> s1_lossless;
    bool capture_s1 = false;
    bool drop_bob_to_alice = false;

    drop_ = [&](const tox::test::Packet &p) {
        if (ip_equal(&p.from.ip, &bob_node_->ip) && ip_equal(&p.to.ip, &alice_node_->ip)) {
            if (drop_bob_to_alice) {
                return true;
            }
            if (capture_s1 && !p.is_tcp && !p.data.empty()) {
                if (p.data[0] == NET_PACKET_GC_HANDSHAKE && !s1_hs.has_value()) {
                    s1_hs = p;
                } else if (p.data[0] == NET_PACKET_GC_LOSSLESS && s1_hs.has_value()
                    && !s1_lossless.has_value()) {
                    s1_lossless = p;
                }
            }
        }
        return false;
    };

    // Session 1: Bob silently reconnects.
    drop_bob_to_alice = true;
    ASSERT_TRUE(tox_group_disconnect(bob_.get(), bob_group_, nullptr));
    run_for(500);
    drop_bob_to_alice = false;
    capture_s1 = true;
    joined_ = false;
    ASSERT_EQ(tox_group_join(bob_.get(), chat_id, name, sizeof(name) - 1, nullptr, 0, nullptr),
        bob_group_);
    run_until([&]() { return joined_ && s1_hs.has_value() && s1_lossless.has_value(); }, 30000);
    ASSERT_TRUE(joined_);
    ASSERT_TRUE(s1_hs.has_value());
    ASSERT_TRUE(s1_lossless.has_value());
    capture_s1 = false;

    // Session 2: Bob silently reconnects again.
    drop_bob_to_alice = true;
    ASSERT_TRUE(tox_group_disconnect(bob_.get(), bob_group_, nullptr));
    run_for(500);
    drop_bob_to_alice = false;
    joined_ = false;
    ASSERT_EQ(tox_group_join(bob_.get(), chat_id, name, sizeof(name) - 1, nullptr, 0, nullptr),
        bob_group_);
    run_until([&]() { return joined_; }, 30000);
    ASSERT_TRUE(joined_);
    run_for(2000);

    // Replay Session 1's handshake request and lossless packet into Alice during Session 2.
    sim_.net().send_packet(*s1_hs);
    run_for(100);
    sim_.net().send_packet(*s1_lossless);
    run_for(200);

    received_.clear();
    const std::vector<std::string> expected = {"m0", "m1", "m2", "m3"};
    for (const std::string &m : expected) {
        send(m);
        run_for(300);
    }
    run_until([&]() { return received_.size() == expected.size(); }, 10000);
    EXPECT_EQ(received_, expected);
}

// Replaying a captured GH_RESPONSE from a spoofed IP must not hijack the peer's
// direct UDP address or disrupt message delivery.
TEST_F(GroupLossless, ReplayedHandshakeResponseWithSpoofedIpDoesNotHijackAddress)
{
    std::optional<tox::test::Packet> captured_hs;
    bool capture = true;
    drop_ = [&](const tox::test::Packet &p) {
        if (capture && !p.is_tcp && !p.data.empty() && p.data[0] == NET_PACKET_GC_HANDSHAKE
            && ip_equal(&p.from.ip, &alice_node_->ip) && ip_equal(&p.to.ip, &bob_node_->ip)
            && !captured_hs.has_value()) {
            captured_hs = p;
        }
        return false;
    };

    uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
    ASSERT_TRUE(tox_group_get_chat_id(bob_.get(), bob_group_, chat_id, nullptr));
    const uint8_t name[] = "bob";
    ASSERT_TRUE(tox_group_disconnect(bob_.get(), bob_group_, nullptr));
    run_for(500);
    joined_ = false;
    ASSERT_EQ(tox_group_join(bob_.get(), chat_id, name, sizeof(name) - 1, nullptr, 0, nullptr),
        bob_group_);
    run_until([&]() { return joined_ && captured_hs.has_value(); }, 30000);
    ASSERT_TRUE(joined_);
    ASSERT_TRUE(captured_hs.has_value());
    capture = false;
    run_for(2000);

    tox::test::Packet spoofed = *captured_hs;
    spoofed.from.ip.type = IP_TYPE_V4;
    spoofed.from.ip.value.v4.uint32 = net_htonl(0x0a636363);
    spoofed.from.port = net_htons(44444);
    sim_.net().send_packet(spoofed);
    run_for(200);

    received_.clear();
    send("still_works");
    run_until([&]() { return !received_.empty(); }, 5000);
    EXPECT_EQ(received_, std::vector<std::string>{"still_works"});
}

class GroupConnection : public ::testing::Test {
protected:
    void SetUp() override
    {
        ASSERT_NE(log_, nullptr);
        ASSERT_NE(mono_time_, nullptr);

        chat_->log = log_;
        chat_->mem = mem_;
        chat_->secure_mem = mem_;
        chat_->rng = os_random();
        chat_->mono_time = mono_time_;

        gconn_.session_keys
            = static_cast<GC_Session_Keys *>(mem_alloc(mem_, sizeof(GC_Session_Keys)));
        ASSERT_NE(gconn_.session_keys, nullptr);
    }

    void TearDown() override
    {
        gcc_peer_cleanup(mem_, mem_, &gconn_);
        mono_time_free(mem_, mono_time_);
        logger_kill(log_);
    }

    int send(const std::uint8_t *data, std::uint16_t length)
    {
        return gcc_send_lossless_packet(chat_.get(), &gconn_, data, length, GP_BROADCAST);
    }

    const Memory *mem_ = os_memory();
    Logger *log_ = logger_new(mem_);
    Mono_Time *mono_time_ = mono_time_new(mem_, nullptr, nullptr);
    std::unique_ptr<GC_Chat> chat_ = std::make_unique<GC_Chat>();
    GC_Connection gconn_{};
};

TEST_F(GroupConnection, HandlesPacketsBeforeItHasMessageArrays)
{
    const GC_Session session{};

    EXPECT_TRUE(gcc_handle_ack(log_, mem_, &gconn_, 1));
    gcc_resend_packets(chat_.get(), &gconn_);
    gcc_check_recv_array(&session, chat_.get(), &gconn_, 0, nullptr);
    // The end of a fragmented message we got nothing of.
    EXPECT_EQ(gcc_handle_packet_fragment(
                  &session, chat_.get(), 0, &gconn_, nullptr, 0, GP_FRAGMENT, 1, nullptr),
        -1);
    EXPECT_EQ(
        gcc_handle_received_message(log_, mem_, mono_time_, &gconn_, nullptr, 0, GP_BROADCAST, 1),
        2);

    EXPECT_EQ(gconn_.send_array, nullptr);
    EXPECT_EQ(gconn_.recv_array, nullptr);
}

TEST_F(GroupConnection, NeedsANewPacketToTrustAnAddress)
{
    const auto address = [](std::uint32_t ip) {
        IP_Port ip_port{};
        ip_port.ip.type = IP_TYPE_V4;
        ip_port.ip.value.v4.uint32 = net_htonl(ip);
        ip_port.port = net_htons(33445);
        return ip_port;
    };
    const IP_Port peer = address(0x0a000001);
    const IP_Port attacker = address(0x0a000002);

    // Someone sends us copies of an old packet. We must not stop using TCP relays.
    EXPECT_FALSE(gcc_set_direct_source(mono_time_, &gconn_, &attacker, false));
    EXPECT_FALSE(gcc_set_direct_source(mono_time_, &gconn_, &attacker, false));
    EXPECT_FALSE(gcc_conn_is_direct(mono_time_, &gconn_));

    EXPECT_TRUE(gcc_set_direct_source(mono_time_, &gconn_, &peer, true));
    EXPECT_TRUE(gcc_conn_is_direct(mono_time_, &gconn_));
    EXPECT_FALSE(gcc_set_direct_source(mono_time_, &gconn_, &attacker, false));
    EXPECT_TRUE(ipport_equal(&gconn_.addr.ip_port, &peer));
}

TEST_F(GroupConnection, OldPacketAfterDirectTimeoutDoesNotReconfirmAddress)
{
    uint64_t now_ms = 100000;
    Mono_Time *fake_time = mono_time_new(
        mem_, [](void *ud) -> uint64_t { return *static_cast<uint64_t *>(ud); }, &now_ms);
    ASSERT_NE(fake_time, nullptr);
    mono_time_update(fake_time);

    IP_Port peer{};
    peer.ip.type = IP_TYPE_V4;
    peer.ip.value.v4.uint32 = net_htonl(0x0a000001);
    peer.port = net_htons(33445);

    ASSERT_TRUE(gcc_set_direct_source(fake_time, &gconn_, &peer, true));
    ASSERT_TRUE(gcc_conn_is_direct(fake_time, &gconn_));
    ASSERT_TRUE(gconn_.addr_confirmed);

    // Advance past GCC_UDP_DIRECT_TIMEOUT (16s).
    now_ms += 20000;
    mono_time_update(fake_time);
    ASSERT_FALSE(gcc_conn_is_direct(fake_time, &gconn_));

    // Replaying an old packet from the peer's old IP must not re-enable direct UDP.
    EXPECT_FALSE(gcc_set_direct_source(fake_time, &gconn_, &peer, false));
    EXPECT_FALSE(gconn_.addr_confirmed);
    EXPECT_FALSE(gcc_conn_is_direct(fake_time, &gconn_));

    // A genuinely new packet reconfirms the address.
    EXPECT_TRUE(gcc_set_direct_source(fake_time, &gconn_, &peer, true));
    EXPECT_TRUE(gconn_.addr_confirmed);
    EXPECT_TRUE(gcc_conn_is_direct(fake_time, &gconn_));

    mono_time_free(mem_, fake_time);
}

TEST_F(GroupConnection, NextSessionUsesFreshKeyAndClearsDirectOnTcp)
{
    const Random *rng = os_random();
    crypto_new_keypair(rng, gconn_.session_public_key, gconn_.session_keys->secret_key);

    uint8_t peer_pk1[ENC_PUBLIC_KEY_SIZE];
    uint8_t peer_sk1[ENC_SECRET_KEY_SIZE];
    crypto_new_keypair(rng, peer_pk1, peer_sk1);
    ASSERT_TRUE(gcc_make_session_shared_key(&gconn_, peer_pk1));

    const std::vector<uint8_t> session1_shared(
        gconn_.session_keys->shared_key, gconn_.session_keys->shared_key + CRYPTO_SHARED_KEY_SIZE);

    // Prepare next session over TCP (ipp == nullptr) with the same peer_pk1 (simulating replay).
    gconn_.last_received_direct_time = mono_time_get(mono_time_);
    gconn_.addr_confirmed = true;
    gconn_.pending_key_rotation_request = true;
    std::memset(gconn_.session_keys->other_shared_key, 0xaa, CRYPTO_SHARED_KEY_SIZE);

    ASSERT_TRUE(gcc_make_next_session(rng, &gconn_, peer_pk1, 0, nullptr, nullptr));
    EXPECT_FALSE(pk_equal(gconn_.next_session_public_key, gconn_.session_public_key));
    const std::vector<uint8_t> next_shared(gconn_.session_keys->next_shared_key,
        gconn_.session_keys->next_shared_key + CRYPTO_SHARED_KEY_SIZE);
    EXPECT_NE(next_shared, session1_shared);

    const std::vector<uint8_t> expected_pk(
        gconn_.next_session_public_key, gconn_.next_session_public_key + ENC_PUBLIC_KEY_SIZE);
    gcc_start_next_session(mem_, &gconn_);

    EXPECT_EQ(std::vector<uint8_t>(
                  gconn_.session_public_key, gconn_.session_public_key + ENC_PUBLIC_KEY_SIZE),
        expected_pk);
    EXPECT_EQ(std::vector<uint8_t>(gconn_.session_keys->shared_key,
                  gconn_.session_keys->shared_key + CRYPTO_SHARED_KEY_SIZE),
        next_shared);
    EXPECT_EQ(gconn_.last_received_direct_time, 0u);
    EXPECT_FALSE(gconn_.addr_confirmed);
    EXPECT_FALSE(gconn_.pending_key_rotation_request);

    const std::vector<uint8_t> zero_key(CRYPTO_SHARED_KEY_SIZE, 0);
    EXPECT_EQ(std::vector<uint8_t>(gconn_.session_keys->next_secret_key,
                  gconn_.session_keys->next_secret_key + ENC_SECRET_KEY_SIZE),
        zero_key);
    EXPECT_EQ(std::vector<uint8_t>(gconn_.session_keys->other_shared_key,
                  gconn_.session_keys->other_shared_key + CRYPTO_SHARED_KEY_SIZE),
        zero_key);
}

TEST_F(GroupConnection, MarkForDeletionResetsTcpConnectionNum)
{
    gconn_.tcp_connection_num = 7;
    gcc_mark_for_deletion(&gconn_, nullptr, GC_EXIT_TYPE_DISCONNECTED, nullptr, 0);
    EXPECT_TRUE(gconn_.pending_delete);
    EXPECT_EQ(gconn_.tcp_connection_num, -1);
}

TEST_F(GroupConnection, StoresAMessageThatCameTooEarly)
{
    const std::uint8_t data[1] = {0};
    EXPECT_EQ(gcc_handle_received_message(
                  log_, mem_, mono_time_, &gconn_, data, sizeof(data), GP_BROADCAST, 2),
        1);
    ASSERT_NE(gconn_.recv_array, nullptr);
    EXPECT_EQ(gconn_.recv_array[gcc_get_array_index(2)].message_id, 2);
}

// The send array keeps one slot free to tell a full array from an empty one,
// also when its oldest entry is in the first slot.
TEST_F(GroupConnection, SendArrayIsFullWhenOldestEntryIsInFirstSlot)
{
    gcc_set_send_message_id(mem_, &gconn_, 0);

    const std::uint8_t data[1] = {0};
    for (int i = 0; i < GCC_BUFFER_SIZE - 1; ++i) {
        ASSERT_EQ(send(data, sizeof(data)), 0);
    }
    EXPECT_EQ(send(data, sizeof(data)), -1);
}

// A new handshake starts the message ids over. A message the old session never
// got acked doesn't keep the new session from sending under the same id.
TEST_F(GroupConnection, NewHandshakeCanReuseTheOldSessionsIds)
{
    gcc_set_send_message_id(mem_, &gconn_, 2);

    const std::uint8_t data[1] = {0};
    ASSERT_EQ(send(data, sizeof(data)), 0);

    gcc_set_send_message_id(mem_, &gconn_, 2);
    EXPECT_EQ(send(data, sizeof(data)), 0);
}

// A message whose fragments don't all fit gives their ids back, also once the
// ids no longer fit in 16 bits.
TEST_F(GroupConnection, FragmentsThatDontFitGiveBackTheirIds)
{
    gcc_set_send_message_id(mem_, &gconn_, UINT16_MAX + 10);

    // Two slots stay free, for the first two fragments.
    const std::uint8_t data[1] = {0};
    for (int i = 0; i < GCC_BUFFER_SIZE - 3; ++i) {
        ASSERT_EQ(send(data, sizeof(data)), 0);
    }
    const std::uint64_t next_id = gconn_.send_message_id;

    const std::vector<std::uint8_t> message(3 * MAX_GC_PACKET_CHUNK_SIZE);
    EXPECT_FALSE(gcc_send_lossless_packet_fragments(
        chat_.get(), &gconn_, message.data(), message.size(), GP_BROADCAST));
    EXPECT_EQ(gconn_.send_message_id, next_id);
}

}  // namespace

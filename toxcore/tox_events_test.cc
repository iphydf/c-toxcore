// clang-format off
#include "../testing/support/public/simulated_environment.hh"
#include "tox_events.h"
// clang-format on

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <vector>

#include "crypto_core.h"
#include "events/events_alloc.h"
#include "mem.h"
#include "tox_event_struct.h"
#include "tox_private.h"

namespace {

using tox::test::SimulatedEnvironment;

TEST(ToxEvents, UnpackRandomDataDoesntCrash)
{
    SimulatedEnvironment env{12345};
    auto node = env.create_node();
    ASSERT_NE(node->system.rng, nullptr);
    std::array<std::uint8_t, 128> data;
    random_bytes(node->system.rng, data.data(), data.size());
    tox_events_free(tox_events_load(&node->system, data.data(), data.size()));
}

TEST(ToxEvents, UnpackEmptyDataFails)
{
    SimulatedEnvironment env{12345};
    auto node = env.create_node();
    std::array<std::uint8_t, 1> data;
    Tox_Events *events = tox_events_load(&node->system, data.data(), 0);
    EXPECT_EQ(events, nullptr);
}

TEST(ToxEvents, UnpackEmptyArrayCreatesEmptyEvents)
{
    SimulatedEnvironment env{12345};
    auto node = env.create_node();
    std::array<std::uint8_t, 1> data{0x90};  // empty msgpack array
    Tox_Events *events = tox_events_load(&node->system, data.data(), data.size());
    ASSERT_NE(events, nullptr);
    EXPECT_EQ(tox_events_get_size(events), 0);
    tox_events_free(events);
}

TEST(ToxEvents, IdleIteration)
{
    SimulatedEnvironment env{12345};
    auto node = env.create_node();
    Tox_Options_Testing options{};
    options.operating_system = &node->system;
    Tox *tox = tox_new_testing(nullptr, nullptr, &options, nullptr);
    ASSERT_NE(tox, nullptr);
    Tox_Err_Events_Iterate error;
    Tox_Events *events = tox_events_iterate(tox, nullptr, &error);
    EXPECT_EQ(error, TOX_ERR_EVENTS_ITERATE_OK);
    EXPECT_EQ(tox_events_get_size(events), 0);
    EXPECT_EQ(events, nullptr);
    tox_events_free(events);
    tox_kill(tox);
}

TEST(ToxEvents, NullEventsPacksToEmptyArray)
{
    std::array<std::uint8_t, 1> bytes;
    ASSERT_EQ(tox_events_bytes_size(nullptr), bytes.size());
    EXPECT_TRUE(tox_events_get_bytes(nullptr, bytes.data(), bytes.size(), nullptr));
    EXPECT_EQ(bytes, (std::array<std::uint8_t, 1>{0x90}));
}

TEST(ToxEvents, PackedEventsCanBeUnpacked)
{
    SimulatedEnvironment env{12345};
    auto node = env.create_node();
    // [[0, 1]] == Tox_Self_Connection_Status { .connection_status = TOX_CONNECTION_TCP }
    std::array<std::uint8_t, 6> packed{0x91, 0x92, 0xcc, 0x00, 0xcc, 0x01};
    Tox_Events *events = tox_events_load(&node->system, packed.data(), packed.size());
    ASSERT_NE(events, nullptr);
    std::array<std::uint8_t, 4> bytes;
    ASSERT_EQ(tox_events_bytes_size(events), bytes.size());
    EXPECT_TRUE(tox_events_get_bytes(events, bytes.data(), bytes.size(), nullptr));
    EXPECT_EQ(bytes, (std::array<std::uint8_t, 4>{0x91, 0x92, 0x00, 0x01}));

    Tox_Err_Events_Get_Bytes error;
    EXPECT_FALSE(tox_events_get_bytes(events, bytes.data(), bytes.size() - 1, &error));
    EXPECT_EQ(error, TOX_ERR_EVENTS_GET_BYTES_TOO_SMALL);

    uint8_t *null_buf = nullptr;
    error = TOX_ERR_EVENTS_GET_BYTES_OK;
    EXPECT_FALSE(tox_events_get_bytes(events, null_buf, 0, &error));
    EXPECT_EQ(error, TOX_ERR_EVENTS_GET_BYTES_TOO_SMALL);

    error = TOX_ERR_EVENTS_GET_BYTES_OK;
    EXPECT_FALSE(tox_events_get_bytes(events, null_buf, 100, &error));
    EXPECT_EQ(error, TOX_ERR_EVENTS_GET_BYTES_TOO_SMALL);

    // 0.2 compat form via TOX_COMPAT_EXPAND_/TOX_COMPAT_PICK_.
    std::array<std::uint8_t, 4> compat_bytes{};
    EXPECT_TRUE(tox_events_get_bytes(events, compat_bytes.data()));
    EXPECT_EQ(compat_bytes, bytes);

    tox_events_free(events);
}

TEST(ToxEvents, DealsWithHugeMsgpackArrays)
{
    SimulatedEnvironment env{12345};
    auto node = env.create_node();
    std::vector<std::uint8_t> data{0xdd, 0xff, 0xff, 0xff, 0xff};
    EXPECT_EQ(tox_events_load(&node->system, data.data(), data.size()), nullptr);
}

TEST(ToxEvents, LoadsNothingWithoutAnAllocator)
{
    SimulatedEnvironment env{12345};
    auto node = env.create_node();
    Tox_System sys = node->system;
    sys.mem = nullptr;
    std::vector<std::uint8_t> data{0x90};
    EXPECT_EQ(tox_events_load(&sys, data.data(), data.size()), nullptr);
}

// A failed copy of a message leaves no half-made event in the list.
TEST(ToxEvents, FailedFieldCopyAddsNoEvent)
{
    SimulatedEnvironment env{12345};
    constexpr std::size_t kLength = 101;
    env.fake_memory().set_failure_injector([](std::size_t size) { return size == kLength; });
    const Memory mem = env.fake_memory().c_memory();
    Tox_Events_State state = {TOX_ERR_EVENTS_ITERATE_OK, &mem, nullptr};

    const std::array<std::uint8_t, TOX_PUBLIC_KEY_SIZE> public_key{};
    const std::array<std::uint8_t, kLength> message{};
    tox_events_handle_friend_message(
        0, public_key.data(), TOX_MESSAGE_TYPE_NORMAL, message.data(), 1, &state);
    ASSERT_EQ(state.error, TOX_ERR_EVENTS_ITERATE_OK);
    ASSERT_EQ(tox_events_get_size(state.events), 1);

    tox_events_handle_friend_message(
        0, public_key.data(), TOX_MESSAGE_TYPE_NORMAL, message.data(), message.size(), &state);
    EXPECT_EQ(state.error, TOX_ERR_EVENTS_ITERATE_MALLOC);
    EXPECT_EQ(tox_events_get_size(state.events), 1);

    tox_events_free(state.events);
}

TEST(ToxEvents, CompatEventTypeNamesMatchEventTypes)
{
    auto roundtrip = [](Tox_Event_Type type) -> Tox_Event_Type {
        switch (type) {
        case TOX_EVENT_SELF_CONNECTION_STATUS:
            return TOX_EVENT_TYPE_SELF_CONNECTION_STATUS;
        case TOX_EVENT_FRIEND_REQUEST:
            return TOX_EVENT_TYPE_FRIEND_REQUEST;
        case TOX_EVENT_FRIEND_CONNECTION_STATUS:
            return TOX_EVENT_TYPE_FRIEND_CONNECTION_STATUS;
        case TOX_EVENT_FRIEND_LOSSY_PACKET:
            return TOX_EVENT_TYPE_FRIEND_LOSSY_PACKET;
        case TOX_EVENT_FRIEND_LOSSLESS_PACKET:
            return TOX_EVENT_TYPE_FRIEND_LOSSLESS_PACKET;
        case TOX_EVENT_FRIEND_NAME:
            return TOX_EVENT_TYPE_FRIEND_NAME;
        case TOX_EVENT_FRIEND_STATUS:
            return TOX_EVENT_TYPE_FRIEND_STATUS;
        case TOX_EVENT_FRIEND_STATUS_MESSAGE:
            return TOX_EVENT_TYPE_FRIEND_STATUS_MESSAGE;
        case TOX_EVENT_FRIEND_MESSAGE:
            return TOX_EVENT_TYPE_FRIEND_MESSAGE;
        case TOX_EVENT_FRIEND_READ_RECEIPT:
            return TOX_EVENT_TYPE_FRIEND_READ_RECEIPT;
        case TOX_EVENT_FRIEND_TYPING:
            return TOX_EVENT_TYPE_FRIEND_TYPING;
        case TOX_EVENT_FILE_CHUNK_REQUEST:
            return TOX_EVENT_TYPE_FILE_CHUNK_REQUEST;
        case TOX_EVENT_FILE_RECV:
            return TOX_EVENT_TYPE_FILE_RECV;
        case TOX_EVENT_FILE_RECV_CHUNK:
            return TOX_EVENT_TYPE_FILE_RECV_CHUNK;
        case TOX_EVENT_FILE_RECV_CONTROL:
            return TOX_EVENT_TYPE_FILE_RECV_CONTROL;
        case TOX_EVENT_CONFERENCE_INVITE:
            return TOX_EVENT_TYPE_CONFERENCE_INVITE;
        case TOX_EVENT_CONFERENCE_CONNECTED:
            return TOX_EVENT_TYPE_CONFERENCE_CONNECTED;
        case TOX_EVENT_CONFERENCE_PEER_LIST_CHANGED:
            return TOX_EVENT_TYPE_CONFERENCE_PEER_LIST_CHANGED;
        case TOX_EVENT_CONFERENCE_PEER_NAME:
            return TOX_EVENT_TYPE_CONFERENCE_PEER_NAME;
        case TOX_EVENT_CONFERENCE_TITLE:
            return TOX_EVENT_TYPE_CONFERENCE_TITLE;
        case TOX_EVENT_CONFERENCE_MESSAGE:
            return TOX_EVENT_TYPE_CONFERENCE_MESSAGE;
        case TOX_EVENT_GROUP_PEER_NAME:
            return TOX_EVENT_TYPE_GROUP_PEER_NAME;
        case TOX_EVENT_GROUP_PEER_STATUS:
            return TOX_EVENT_TYPE_GROUP_PEER_STATUS;
        case TOX_EVENT_GROUP_TOPIC:
            return TOX_EVENT_TYPE_GROUP_TOPIC;
        case TOX_EVENT_GROUP_PRIVACY_STATE:
            return TOX_EVENT_TYPE_GROUP_PRIVACY_STATE;
        case TOX_EVENT_GROUP_VOICE_STATE:
            return TOX_EVENT_TYPE_GROUP_VOICE_STATE;
        case TOX_EVENT_GROUP_TOPIC_LOCK:
            return TOX_EVENT_TYPE_GROUP_TOPIC_LOCK;
        case TOX_EVENT_GROUP_PEER_LIMIT:
            return TOX_EVENT_TYPE_GROUP_PEER_LIMIT;
        case TOX_EVENT_GROUP_PASSWORD:
            return TOX_EVENT_TYPE_GROUP_PASSWORD;
        case TOX_EVENT_GROUP_MESSAGE:
            return TOX_EVENT_TYPE_GROUP_MESSAGE;
        case TOX_EVENT_GROUP_PRIVATE_MESSAGE:
            return TOX_EVENT_TYPE_GROUP_PRIVATE_MESSAGE;
        case TOX_EVENT_GROUP_CUSTOM_PACKET:
            return TOX_EVENT_TYPE_GROUP_CUSTOM_PACKET;
        case TOX_EVENT_GROUP_CUSTOM_PRIVATE_PACKET:
            return TOX_EVENT_TYPE_GROUP_CUSTOM_PRIVATE_PACKET;
        case TOX_EVENT_GROUP_INVITE:
            return TOX_EVENT_TYPE_GROUP_INVITE;
        case TOX_EVENT_GROUP_PEER_JOIN:
            return TOX_EVENT_TYPE_GROUP_PEER_JOIN;
        case TOX_EVENT_GROUP_PEER_EXIT:
            return TOX_EVENT_TYPE_GROUP_PEER_EXIT;
        case TOX_EVENT_GROUP_SELF_JOIN:
            return TOX_EVENT_TYPE_GROUP_SELF_JOIN;
        case TOX_EVENT_GROUP_JOIN_FAIL:
            return TOX_EVENT_TYPE_GROUP_JOIN_FAIL;
        case TOX_EVENT_GROUP_MODERATION:
            return TOX_EVENT_TYPE_GROUP_MODERATION;
        case TOX_EVENT_DHT_NODES_RESPONSE:
            return TOX_EVENT_TYPE_DHT_NODES_RESPONSE;
        case TOX_EVENT_INVALID:
            return TOX_EVENT_TYPE_INVALID;
        }
        return TOX_EVENT_TYPE_INVALID;
    };

    const std::array<Tox_Event_Type, 41> all_types{
        TOX_EVENT_SELF_CONNECTION_STATUS,
        TOX_EVENT_FRIEND_REQUEST,
        TOX_EVENT_FRIEND_CONNECTION_STATUS,
        TOX_EVENT_FRIEND_LOSSY_PACKET,
        TOX_EVENT_FRIEND_LOSSLESS_PACKET,
        TOX_EVENT_FRIEND_NAME,
        TOX_EVENT_FRIEND_STATUS,
        TOX_EVENT_FRIEND_STATUS_MESSAGE,
        TOX_EVENT_FRIEND_MESSAGE,
        TOX_EVENT_FRIEND_READ_RECEIPT,
        TOX_EVENT_FRIEND_TYPING,
        TOX_EVENT_FILE_CHUNK_REQUEST,
        TOX_EVENT_FILE_RECV,
        TOX_EVENT_FILE_RECV_CHUNK,
        TOX_EVENT_FILE_RECV_CONTROL,
        TOX_EVENT_CONFERENCE_INVITE,
        TOX_EVENT_CONFERENCE_CONNECTED,
        TOX_EVENT_CONFERENCE_PEER_LIST_CHANGED,
        TOX_EVENT_CONFERENCE_PEER_NAME,
        TOX_EVENT_CONFERENCE_TITLE,
        TOX_EVENT_CONFERENCE_MESSAGE,
        TOX_EVENT_GROUP_PEER_NAME,
        TOX_EVENT_GROUP_PEER_STATUS,
        TOX_EVENT_GROUP_TOPIC,
        TOX_EVENT_GROUP_PRIVACY_STATE,
        TOX_EVENT_GROUP_VOICE_STATE,
        TOX_EVENT_GROUP_TOPIC_LOCK,
        TOX_EVENT_GROUP_PEER_LIMIT,
        TOX_EVENT_GROUP_PASSWORD,
        TOX_EVENT_GROUP_MESSAGE,
        TOX_EVENT_GROUP_PRIVATE_MESSAGE,
        TOX_EVENT_GROUP_CUSTOM_PACKET,
        TOX_EVENT_GROUP_CUSTOM_PRIVATE_PACKET,
        TOX_EVENT_GROUP_INVITE,
        TOX_EVENT_GROUP_PEER_JOIN,
        TOX_EVENT_GROUP_PEER_EXIT,
        TOX_EVENT_GROUP_SELF_JOIN,
        TOX_EVENT_GROUP_JOIN_FAIL,
        TOX_EVENT_GROUP_MODERATION,
        TOX_EVENT_DHT_NODES_RESPONSE,
        TOX_EVENT_INVALID,
    };

    for (Tox_Event_Type type : all_types) {
        EXPECT_EQ(roundtrip(type), type);
    }
}

}  // namespace

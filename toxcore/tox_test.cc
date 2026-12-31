// clang-format off
#include "../testing/support/public/simulated_environment.hh"
#include "../testing/support/public/simulation.hh"
#include "../testing/support/public/tox_network.hh"
#include "tox.h"
// clang-format on

#include <gtest/gtest.h>

#include <array>
#include <cstring>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "Messenger.h"
#include "attributes.h"
#include "crypto_core.h"
#include "group.h"
#include "network.h"
#include "tox_dispatch.h"
#include "tox_log_level.h"
#include "tox_options.h"
#include "tox_private.h"
#include "tox_struct.h"

namespace {

using tox::test::SimulatedEnvironment;

static void set_random_name_and_status_message(Tox *_Nonnull tox, const Random *_Nonnull rng,
    std::uint8_t *_Nonnull name, std::uint8_t *_Nonnull status_message)
{
    for (std::uint16_t i = 0; i < tox_max_name_length(); ++i) {
        name[i] = random_u08(rng);
    }

    for (std::uint16_t i = 0; i < tox_max_status_message_length(); ++i) {
        status_message[i] = random_u08(rng);
    }
}

TEST(Tox, CurrentVersionIsCompatibleWithItself)
{
    EXPECT_TRUE(
        TOX_VERSION_IS_API_COMPATIBLE(TOX_VERSION_MAJOR, TOX_VERSION_MINOR, TOX_VERSION_PATCH));
    EXPECT_TRUE(TOX_VERSION_IS_ABI_COMPATIBLE());
    EXPECT_TRUE(
        tox_version_is_compatible(tox_version_major(), tox_version_minor(), tox_version_patch()));
}

TEST(Tox, ConstantsAreNonZero)
{
    EXPECT_GT(tox_public_key_size(), 0);
    EXPECT_GT(tox_secret_key_size(), 0);
    EXPECT_GT(tox_conference_id_size(), 0);
    EXPECT_GT(tox_nospam_size(), 0);
    EXPECT_GT(tox_address_size(), 0);
    EXPECT_GT(tox_max_name_length(), 0);
    EXPECT_GT(tox_max_status_message_length(), 0);
    EXPECT_GT(tox_max_friend_request_length(), 0);
    EXPECT_GT(tox_max_message_length(), 0);
    EXPECT_GT(tox_max_custom_packet_length(), 0);
    EXPECT_GT(tox_hash_size(), 0);
    EXPECT_GT(tox_file_id_size(), 0);
    EXPECT_GT(tox_max_filename_length(), 0);
    EXPECT_GT(tox_max_hostname_length(), 0);
    EXPECT_GT(tox_group_max_topic_length(), 0);
    EXPECT_GT(tox_group_max_part_length(), 0);
    EXPECT_GT(tox_group_max_message_length(), 0);
    EXPECT_GT(tox_group_max_custom_lossy_packet_length(), 0);
    EXPECT_GT(tox_group_max_custom_lossless_packet_length(), 0);
    EXPECT_GT(tox_group_max_group_name_length(), 0);
    EXPECT_GT(tox_group_max_password_length(), 0);
    EXPECT_GT(tox_group_chat_id_size(), 0);
    EXPECT_GT(tox_group_peer_public_key_size(), 0);
    EXPECT_GT(tox_dht_node_ip_string_size(), 0);
    EXPECT_GT(tox_dht_node_public_key_size(), 0);
    EXPECT_GT(tox_group_secret_key_size(), 0);
}

TEST(Tox, BootstrapErrorCodes)
{
    tox::test::Simulation sim{1};
    const auto node = sim.create_node();
    Tox *tox = node->create_tox().release();
    ASSERT_NE(tox, nullptr);

    Tox_Err_Bootstrap err;
    std::array<std::uint8_t, TOX_PUBLIC_KEY_SIZE> pk;
    tox_bootstrap(tox, "127.0.0.1", 0, pk.data(), &err);
    EXPECT_EQ(err, TOX_ERR_BOOTSTRAP_BAD_PORT);

    tox_kill(tox);
}

// As tox.h says: with length 0, the name and status message can be NULL, and
// are set back to empty.
TEST(Tox, NullWithLengthZeroClearsNameAndStatusMessage)
{
    tox::test::Simulation sim{1};
    const auto node = sim.create_node();
    Tox *tox = node->create_tox().release();
    ASSERT_NE(tox, nullptr);

    const std::array<std::uint8_t, 4> text = {'t', 'e', 'x', 't'};
    ASSERT_TRUE(tox_self_set_name(tox, text.data(), text.size(), nullptr));
    ASSERT_TRUE(tox_self_set_status_message(tox, text.data(), text.size(), nullptr));

    Tox_Err_Set_Info err;
    EXPECT_TRUE(tox_self_set_name(tox, nullptr, 0, &err));
    EXPECT_EQ(err, TOX_ERR_SET_INFO_OK);
    EXPECT_EQ(tox_self_get_name_size(tox), 0);

    EXPECT_TRUE(tox_self_set_status_message(tox, nullptr, 0, &err));
    EXPECT_EQ(err, TOX_ERR_SET_INFO_OK);
    EXPECT_EQ(tox_self_get_status_message_size(tox), 0);

    tox_kill(tox);
}

TEST(Tox, FileSendTakesNullFilenameWithLengthZero)
{
    tox::test::Simulation sim{1};
    const auto node = sim.create_node();
    Tox *tox = node->create_tox().release();
    ASSERT_NE(tox, nullptr);

    std::array<std::uint8_t, TOX_PUBLIC_KEY_SIZE> friend_pk;
    friend_pk.fill(0x01);
    const Tox_Friend_Number friend_number
        = tox_friend_add_norequest(tox, friend_pk.data(), nullptr);
    ASSERT_NE(friend_number, UINT32_MAX);

    // The friend isn't online, so this only gets past the argument checks.
    Tox_Err_File_Send err;
    tox_file_send(tox, friend_number, TOX_FILE_KIND_AVATAR, 0, nullptr, nullptr, 0, &err);
    EXPECT_EQ(err, TOX_ERR_FILE_SEND_FRIEND_NOT_CONNECTED);

    tox_kill(tox);
}

// As tox.h says: these group functions take NULL as they take an empty buffer,
// a NULL topic unsets the topic, and a NULL buffer to write into has room for
// nothing, so only an empty value fits.
TEST(Tox, GroupFunctionsTakeNullAsDocumented)
{
    tox::test::Simulation sim{1};
    const auto node = sim.create_node();
    Tox *tox = node->create_tox().release();
    ASSERT_NE(tox, nullptr);

    const std::array<std::uint8_t, 4> text = {'t', 'e', 'x', 't'};
    Tox_Err_Group_New new_err;
    const Tox_Group_Number group = tox_group_new(tox, TOX_GROUP_PRIVACY_STATE_PRIVATE, text.data(),
        text.size(), text.data(), text.size(), &new_err);
    ASSERT_EQ(new_err, TOX_ERR_GROUP_NEW_OK);

    ASSERT_TRUE(tox_group_set_topic(tox, group, text.data(), text.size(), nullptr));
    Tox_Err_Group_Topic_Set topic_err;
    EXPECT_TRUE(tox_group_set_topic(tox, group, nullptr, text.size(), &topic_err));
    EXPECT_EQ(topic_err, TOX_ERR_GROUP_TOPIC_SET_OK);
    EXPECT_EQ(tox_group_get_topic_size(tox, group, nullptr), 0);

    const Tox_Group_Peer_Number self = tox_group_self_get_peer_id(tox, group, nullptr);
    Tox_Err_Group_Peer_Query peer_err;
    EXPECT_TRUE(tox_group_peer_get_public_key(tox, group, self, nullptr, &peer_err));
    EXPECT_EQ(peer_err, TOX_ERR_GROUP_PEER_QUERY_OK);
    EXPECT_FALSE(tox_group_peer_get_name(tox, group, self, nullptr, 0, &peer_err));
    EXPECT_EQ(peer_err, TOX_ERR_GROUP_PEER_QUERY_TOO_SMALL);

    Tox_Err_Group_Self_Query self_err;
    EXPECT_FALSE(tox_group_self_get_name(tox, group, nullptr, 0, &self_err));
    EXPECT_EQ(self_err, TOX_ERR_GROUP_SELF_QUERY_TOO_SMALL);
    EXPECT_TRUE(tox_group_self_get_public_key(tox, group, nullptr, &self_err));
    EXPECT_EQ(self_err, TOX_ERR_GROUP_SELF_QUERY_OK);

    Tox_Err_Group_State_Query state_err;
    EXPECT_FALSE(tox_group_get_name(tox, group, nullptr, 0, &state_err));
    EXPECT_EQ(state_err, TOX_ERR_GROUP_STATE_QUERY_TOO_SMALL);
    EXPECT_TRUE(tox_group_get_chat_id(tox, group, nullptr, &state_err));
    EXPECT_EQ(state_err, TOX_ERR_GROUP_STATE_QUERY_OK);
    EXPECT_TRUE(tox_group_get_password(tox, group, nullptr, 0, &state_err));
    EXPECT_EQ(state_err, TOX_ERR_GROUP_STATE_QUERY_OK);

    Tox_Err_Group_Self_Name_Set name_err;
    EXPECT_FALSE(tox_group_self_set_name(tox, group, nullptr, 0, &name_err));
    EXPECT_EQ(name_err, TOX_ERR_GROUP_SELF_NAME_SET_INVALID);

    Tox_Err_Group_Send_Message message_err;
    tox_group_send_message(tox, group, TOX_MESSAGE_TYPE_NORMAL, nullptr, 0, &message_err);
    EXPECT_EQ(message_err, TOX_ERR_GROUP_SEND_MESSAGE_EMPTY);

    Tox_Err_Group_Send_Private_Message private_err;
    tox_group_send_private_message(
        tox, group, self, TOX_MESSAGE_TYPE_NORMAL, nullptr, 0, &private_err);
    EXPECT_EQ(private_err, TOX_ERR_GROUP_SEND_PRIVATE_MESSAGE_EMPTY);

    Tox_Err_Group_Send_Custom_Packet packet_err;
    tox_group_send_custom_packet(tox, group, true, nullptr, 0, &packet_err);
    EXPECT_EQ(packet_err, TOX_ERR_GROUP_SEND_CUSTOM_PACKET_EMPTY);

    Tox_Err_Group_Send_Custom_Private_Packet private_packet_err;
    tox_group_send_custom_private_packet(tox, group, self, true, nullptr, 0, &private_packet_err);
    EXPECT_EQ(private_packet_err, TOX_ERR_GROUP_SEND_CUSTOM_PRIVATE_PACKET_EMPTY);

    tox_kill(tox);
}

// What a getter of an enum gives back on failure is unspecified, but it's one
// of the enum's values: the one that grants the least.
TEST(Tox, EnumGettersGiveAValueOfTheirEnumOnFailure)
{
    tox::test::Simulation sim{1};
    const auto node = sim.create_node();
    Tox *tox = node->create_tox().release();
    ASSERT_NE(tox, nullptr);

    const std::array<std::uint8_t, 4> text = {'t', 'e', 'x', 't'};
    const Tox_Group_Number group = tox_group_new(tox, TOX_GROUP_PRIVACY_STATE_PUBLIC, text.data(),
        text.size(), text.data(), text.size(), nullptr);
    ASSERT_NE(group, UINT32_MAX);
    const Tox_Group_Number no_group = group + 1;
    const Tox_Group_Peer_Number no_peer = 1234;

    Tox_Err_Group_Self_Query self_err;
    EXPECT_EQ(tox_group_self_get_status(tox, no_group, &self_err), TOX_USER_STATUS_NONE);
    EXPECT_EQ(self_err, TOX_ERR_GROUP_SELF_QUERY_GROUP_NOT_FOUND);
    EXPECT_EQ(tox_group_self_get_role(tox, no_group, &self_err), TOX_GROUP_ROLE_OBSERVER);
    EXPECT_EQ(self_err, TOX_ERR_GROUP_SELF_QUERY_GROUP_NOT_FOUND);

    Tox_Err_Group_Peer_Query peer_err;
    EXPECT_EQ(tox_group_peer_get_status(tox, no_group, 0, &peer_err), TOX_USER_STATUS_NONE);
    EXPECT_EQ(peer_err, TOX_ERR_GROUP_PEER_QUERY_GROUP_NOT_FOUND);
    EXPECT_EQ(tox_group_peer_get_status(tox, group, no_peer, &peer_err), TOX_USER_STATUS_NONE);
    EXPECT_EQ(peer_err, TOX_ERR_GROUP_PEER_QUERY_PEER_NOT_FOUND);
    EXPECT_EQ(tox_group_peer_get_role(tox, no_group, 0, &peer_err), TOX_GROUP_ROLE_OBSERVER);
    EXPECT_EQ(peer_err, TOX_ERR_GROUP_PEER_QUERY_GROUP_NOT_FOUND);
    EXPECT_EQ(tox_group_peer_get_role(tox, group, no_peer, &peer_err), TOX_GROUP_ROLE_OBSERVER);
    EXPECT_EQ(peer_err, TOX_ERR_GROUP_PEER_QUERY_PEER_NOT_FOUND);

    Tox_Err_Group_State_Query state_err;
    EXPECT_EQ(
        tox_group_get_privacy_state(tox, no_group, &state_err), TOX_GROUP_PRIVACY_STATE_PRIVATE);
    EXPECT_EQ(state_err, TOX_ERR_GROUP_STATE_QUERY_GROUP_NOT_FOUND);
    EXPECT_EQ(tox_group_get_topic_lock(tox, no_group, &state_err), TOX_GROUP_TOPIC_LOCK_ENABLED);
    EXPECT_EQ(state_err, TOX_ERR_GROUP_STATE_QUERY_GROUP_NOT_FOUND);
    EXPECT_EQ(tox_group_get_voice_state(tox, no_group, &state_err), TOX_GROUP_VOICE_STATE_FOUNDER);
    EXPECT_EQ(state_err, TOX_ERR_GROUP_STATE_QUERY_GROUP_NOT_FOUND);

    Tox_Err_Conference_Get_Type type_err;
    EXPECT_EQ(tox_conference_get_type(tox, 1234, &type_err), TOX_CONFERENCE_TYPE_TEXT);
    EXPECT_EQ(type_err, TOX_ERR_CONFERENCE_GET_TYPE_CONFERENCE_NOT_FOUND);

    tox_kill(tox);
}

// A NULL public key buffer has no effect, as tox.h says, but the error still
// says whether the friend exists.
TEST(Tox, FriendPublicKeyIntoNullStillSaysWhetherTheFriendExists)
{
    tox::test::Simulation sim{1};
    const auto node = sim.create_node();
    Tox *tox = node->create_tox().release();
    ASSERT_NE(tox, nullptr);

    Tox_Err_Friend_Get_Public_Key err = TOX_ERR_FRIEND_GET_PUBLIC_KEY_OK;
    EXPECT_FALSE(tox_friend_get_public_key(tox, 0, nullptr, &err));
    EXPECT_EQ(err, TOX_ERR_FRIEND_GET_PUBLIC_KEY_FRIEND_NOT_FOUND);

    std::array<std::uint8_t, TOX_PUBLIC_KEY_SIZE> public_key{};
    public_key[0] = 1;
    const Tox_Friend_Number friend_number
        = tox_friend_add_norequest(tox, public_key.data(), nullptr);
    ASSERT_NE(friend_number, UINT32_MAX);

    err = TOX_ERR_FRIEND_GET_PUBLIC_KEY_FRIEND_NOT_FOUND;
    EXPECT_TRUE(tox_friend_get_public_key(tox, friend_number, nullptr, &err));
    EXPECT_EQ(err, TOX_ERR_FRIEND_GET_PUBLIC_KEY_OK);

    tox_kill(tox);
}

// The DNS server would see the names, although all other packets go through the proxy.
TEST(Tox, NodeNamesAreNotLookedUpWithAProxy)
{
    SimulatedEnvironment env{12345};
    const auto node = env.create_node();
    const Tox_Options_Testing testing = {&node->system};
    const uint8_t key[TOX_PUBLIC_KEY_SIZE] = {1};

    for (const Tox_Proxy_Type type :
        {TOX_PROXY_TYPE_NONE, TOX_PROXY_TYPE_HTTP, TOX_PROXY_TYPE_SOCKS5}) {
        Tox_Options *opts = tox_options_new(nullptr);
        ASSERT_NE(opts, nullptr);
        tox_options_set_proxy_type(opts, type);
        // We still need to find the proxy itself.
        tox_options_set_proxy_host(opts, "localhost");
        tox_options_set_proxy_port(opts, 9050);
        Tox *tox = tox_new_testing(opts, nullptr, &testing, nullptr);
        tox_options_free(opts);
        ASSERT_NE(tox, nullptr);

        const bool found = type == TOX_PROXY_TYPE_NONE;
        Tox_Err_Bootstrap err;
        EXPECT_EQ(tox_add_tcp_relay(tox, "localhost", 33445, key, &err), found);
        EXPECT_EQ(err, found ? TOX_ERR_BOOTSTRAP_OK : TOX_ERR_BOOTSTRAP_BAD_HOST);
        EXPECT_TRUE(tox_add_tcp_relay(tox, "127.0.0.1", 33445, key, nullptr));
        tox_kill(tox);
    }
}

// A conference lossy packet too long to send is rejected before it is put
// together.
TEST(Tox, ConferenceLossyPacketTooLongIsRejected)
{
    SimulatedEnvironment env{12345};
    struct Tox_Options *options = tox_options_new(nullptr);
    ASSERT_NE(options, nullptr);
    auto node = env.create_node();
    Tox_Options_Testing testing_opts = {};
    testing_opts.operating_system = &node->system;
    Tox *tox = tox_new_testing(options, nullptr, &testing_opts, nullptr);
    tox_options_free(options);
    ASSERT_NE(tox, nullptr);

    Tox_Err_Conference_New err;
    const std::uint32_t conference = tox_conference_new(tox, &err);
    ASSERT_EQ(err, TOX_ERR_CONFERENCE_NEW_OK);

    const std::vector<std::uint8_t> data(UINT16_MAX);
    EXPECT_EQ(
        send_group_lossy_packet(tox->m->conferences_object, conference, data.data(), UINT16_MAX),
        -1);

    tox_kill(tox);
}

TEST(Tox, GroupComesBackFromItsKeysAndState)
{
    SimulatedEnvironment env{12345};
    struct Tox_Options *options = tox_options_new(nullptr);
    ASSERT_NE(options, nullptr);
    auto node = env.create_node();
    auto other_node = env.create_node();
    auto third_node = env.create_node();
    Tox_Options_Testing testing_opts = {};
    testing_opts.operating_system = &node->system;
    Tox *tox = tox_new_testing(options, nullptr, &testing_opts, nullptr);
    testing_opts.operating_system = &other_node->system;
    Tox *other = tox_new_testing(options, nullptr, &testing_opts, nullptr);
    testing_opts.operating_system = &third_node->system;
    Tox *third = tox_new_testing(options, nullptr, &testing_opts, nullptr);
    tox_options_free(options);
    ASSERT_NE(tox, nullptr);
    ASSERT_NE(other, nullptr);
    ASSERT_NE(third, nullptr);

    const std::array<std::uint8_t, 3> name{'L', 'a', 'b'};
    const std::array<std::uint8_t, 2> nick{'M', 'e'};
    const std::array<std::uint8_t, 4> password{'p', 'a', 's', 's'};
    const std::array<std::uint8_t, 5> topic{'t', 'o', 'p', 'i', 'c'};
    const std::uint32_t group = tox_group_new(tox, TOX_GROUP_PRIVACY_STATE_PRIVATE, name.data(),
        name.size(), nick.data(), nick.size(), nullptr);
    ASSERT_NE(group, UINT32_MAX);

    Tox_Err_Group_State_Get err_state_get;
    Tox_Group_State *empty_state = tox_group_get_state(tox, group, nullptr);
    ASSERT_NE(empty_state, nullptr);
    EXPECT_EQ(tox_group_state_get_password_size(empty_state), 0);
    EXPECT_TRUE(tox_group_state_get_password(empty_state, nullptr, 0, &err_state_get));
    EXPECT_EQ(err_state_get, TOX_ERR_GROUP_STATE_GET_OK);
    EXPECT_EQ(tox_group_state_get_topic_size(empty_state), 0);
    EXPECT_TRUE(tox_group_state_get_topic(empty_state, nullptr, 0, &err_state_get));
    EXPECT_EQ(err_state_get, TOX_ERR_GROUP_STATE_GET_OK);
    tox_group_state_free(empty_state);

    ASSERT_TRUE(tox_group_set_password(tox, group, password.data(), password.size(), nullptr));
    ASSERT_TRUE(tox_group_set_peer_limit(tox, group, 7, nullptr));
    ASSERT_TRUE(tox_group_set_topic(tox, group, topic.data(), topic.size(), nullptr));

    std::array<std::uint8_t, TOX_GROUP_CHAT_ID_SIZE> chat_id{};
    ASSERT_TRUE(tox_group_get_chat_id(tox, group, chat_id.data(), nullptr));
    std::array<std::uint8_t, TOX_GROUP_SECRET_KEY_SIZE> self_key{};
    ASSERT_TRUE(tox_group_self_get_secret_key(tox, group, self_key.data(), nullptr));
    std::array<std::uint8_t, TOX_GROUP_SECRET_KEY_SIZE> chat_key{};
    ASSERT_TRUE(tox_group_get_chat_secret_key(tox, group, chat_key.data(), nullptr));

    Tox_Err_Group_Self_Query err_self_key;
    EXPECT_FALSE(tox_group_self_get_secret_key(tox, UINT32_MAX, self_key.data(), &err_self_key));
    EXPECT_EQ(err_self_key, TOX_ERR_GROUP_SELF_QUERY_GROUP_NOT_FOUND);
    Tox_Err_Group_Get_Chat_Secret_Key err_chat_key;
    EXPECT_FALSE(tox_group_get_chat_secret_key(tox, UINT32_MAX, chat_key.data(), &err_chat_key));
    EXPECT_EQ(err_chat_key, TOX_ERR_GROUP_GET_CHAT_SECRET_KEY_GROUP_NOT_FOUND);
    Tox_Err_Group_Get_State err_get;
    EXPECT_EQ(tox_group_get_state(tox, UINT32_MAX, &err_get), nullptr);
    EXPECT_EQ(err_get, TOX_ERR_GROUP_GET_STATE_GROUP_NOT_FOUND);

    Tox_Group_State *state = tox_group_get_state(tox, group, nullptr);
    ASSERT_NE(state, nullptr);
    std::vector<std::uint8_t> bytes(tox_group_state_bytes_size(state));
    ASSERT_FALSE(bytes.empty());
    EXPECT_FALSE(tox_group_state_get_bytes(state, bytes.data(), bytes.size() - 1, &err_state_get));
    EXPECT_EQ(err_state_get, TOX_ERR_GROUP_STATE_GET_TOO_SMALL);
    ASSERT_TRUE(tox_group_state_get_bytes(state, bytes.data(), bytes.size(), &err_state_get));
    EXPECT_EQ(err_state_get, TOX_ERR_GROUP_STATE_GET_OK);
    tox_group_state_free(state);

    // Loading requires an allocator.
    Tox_Err_Group_State_Load err_load;
    Tox_System no_mem_sys = node->system;
    no_mem_sys.mem = nullptr;
    EXPECT_EQ(tox_group_state_load(&no_mem_sys, bytes.data(), bytes.size(), &err_load), nullptr);
    EXPECT_EQ(err_load, TOX_ERR_GROUP_STATE_LOAD_NULL);

    // A modified state fails the signature check.
    std::vector<std::uint8_t> forged = bytes;
    forged[forged.size() / 2] ^= 1;
    EXPECT_EQ(
        tox_group_state_load(&node->system, forged.data(), forged.size(), &err_load), nullptr);
    EXPECT_EQ(err_load, TOX_ERR_GROUP_STATE_LOAD_BAD_STATE);
    EXPECT_EQ(
        tox_group_state_load(&node->system, bytes.data(), bytes.size() / 2, &err_load), nullptr);
    EXPECT_EQ(err_load, TOX_ERR_GROUP_STATE_LOAD_BAD_STATE);

    // The loaded state has the same values as the group.
    state = tox_group_state_load(&node->system, bytes.data(), bytes.size(), &err_load);
    ASSERT_EQ(err_load, TOX_ERR_GROUP_STATE_LOAD_OK);
    ASSERT_NE(state, nullptr);

    std::array<std::uint8_t, TOX_GROUP_CHAT_ID_SIZE> state_chat_id{};
    tox_group_state_get_chat_id(state, state_chat_id.data());
    EXPECT_EQ(state_chat_id, chat_id);
    std::array<std::uint8_t, 3> state_name{};
    ASSERT_EQ(tox_group_state_get_name_size(state), name.size());
    EXPECT_FALSE(tox_group_state_get_name(state, nullptr, 0, &err_state_get));
    EXPECT_EQ(err_state_get, TOX_ERR_GROUP_STATE_GET_TOO_SMALL);
    EXPECT_FALSE(
        tox_group_state_get_name(state, state_name.data(), state_name.size() - 1, &err_state_get));
    EXPECT_EQ(err_state_get, TOX_ERR_GROUP_STATE_GET_TOO_SMALL);
    ASSERT_TRUE(
        tox_group_state_get_name(state, state_name.data(), state_name.size(), &err_state_get));
    EXPECT_EQ(err_state_get, TOX_ERR_GROUP_STATE_GET_OK);
    EXPECT_EQ(state_name, name);
    std::array<std::uint8_t, 4> state_password{};
    ASSERT_EQ(tox_group_state_get_password_size(state), password.size());
    EXPECT_FALSE(tox_group_state_get_password(state, nullptr, 0, &err_state_get));
    EXPECT_EQ(err_state_get, TOX_ERR_GROUP_STATE_GET_TOO_SMALL);
    EXPECT_FALSE(tox_group_state_get_password(
        state, state_password.data(), state_password.size() - 1, &err_state_get));
    EXPECT_EQ(err_state_get, TOX_ERR_GROUP_STATE_GET_TOO_SMALL);
    ASSERT_TRUE(tox_group_state_get_password(
        state, state_password.data(), state_password.size(), &err_state_get));
    EXPECT_EQ(err_state_get, TOX_ERR_GROUP_STATE_GET_OK);
    EXPECT_EQ(state_password, password);
    std::array<std::uint8_t, 5> state_topic{};
    ASSERT_EQ(tox_group_state_get_topic_size(state), topic.size());
    EXPECT_FALSE(tox_group_state_get_topic(state, nullptr, 0, &err_state_get));
    EXPECT_EQ(err_state_get, TOX_ERR_GROUP_STATE_GET_TOO_SMALL);
    EXPECT_FALSE(tox_group_state_get_topic(
        state, state_topic.data(), state_topic.size() - 1, &err_state_get));
    EXPECT_EQ(err_state_get, TOX_ERR_GROUP_STATE_GET_TOO_SMALL);
    ASSERT_TRUE(
        tox_group_state_get_topic(state, state_topic.data(), state_topic.size(), &err_state_get));
    EXPECT_EQ(err_state_get, TOX_ERR_GROUP_STATE_GET_OK);
    EXPECT_EQ(state_topic, topic);
    EXPECT_EQ(tox_group_state_get_privacy_state(state), TOX_GROUP_PRIVACY_STATE_PRIVATE);
    EXPECT_EQ(tox_group_state_get_peer_limit(state), 7);
    EXPECT_EQ(tox_group_state_get_topic_lock(state), tox_group_get_topic_lock(tox, group, nullptr));
    EXPECT_EQ(
        tox_group_state_get_voice_state(state), tox_group_get_voice_state(tox, group, nullptr));

    // We can't join a group we are already in.
    Tox_Err_Group_Join_As err;
    tox_group_join_as(tox, chat_id.data(), TOX_GROUP_PRIVACY_STATE_PRIVATE, self_key.data(),
        nullptr, nick.data(), nick.size(), nullptr, 0, state, &err);
    EXPECT_EQ(err, TOX_ERR_GROUP_JOIN_AS_DUPLICATE);

    std::array<std::uint8_t, TOX_GROUP_CHAT_ID_SIZE> other_chat_id = chat_id;
    other_chat_id[0] ^= 1;
    tox_group_join_as(other, other_chat_id.data(), TOX_GROUP_PRIVACY_STATE_PRIVATE, self_key.data(),
        nullptr, nick.data(), nick.size(), nullptr, 0, state, &err);
    EXPECT_EQ(err, TOX_ERR_GROUP_JOIN_AS_BAD_STATE);

    std::array<std::uint8_t, TOX_GROUP_SECRET_KEY_SIZE> wrong_key = chat_key;
    wrong_key[0] ^= 1;
    tox_group_join_as(other, chat_id.data(), TOX_GROUP_PRIVACY_STATE_PRIVATE, self_key.data(),
        wrong_key.data(), nick.data(), nick.size(), nullptr, 0, state, &err);
    EXPECT_EQ(err, TOX_ERR_GROUP_JOIN_AS_BAD_CHAT_SECRET_KEY);

    // With a state, the settings are available immediately, and the privacy_state argument is
    // ignored.
    const std::uint32_t restored
        = tox_group_join_as(other, chat_id.data(), TOX_GROUP_PRIVACY_STATE_PUBLIC, self_key.data(),
            chat_key.data(), nick.data(), nick.size(), nullptr, 0, state, &err);
    ASSERT_EQ(err, TOX_ERR_GROUP_JOIN_AS_OK);
    EXPECT_EQ(tox_group_get_group_list_size(other), 1);
    EXPECT_EQ(
        tox_group_get_privacy_state(other, restored, nullptr), TOX_GROUP_PRIVACY_STATE_PRIVATE);
    EXPECT_EQ(tox_group_self_get_role(other, restored, nullptr), TOX_GROUP_ROLE_FOUNDER);

    std::array<std::uint8_t, 4> restored_password{};
    ASSERT_EQ(tox_group_get_password_size(other, restored, nullptr), password.size());
    ASSERT_TRUE(tox_group_get_password(other, restored, restored_password.data(), nullptr));
    EXPECT_EQ(restored_password, password);

    // The state of the restored group is identical to the original.
    Tox_Group_State *again = tox_group_get_state(other, restored, nullptr);
    ASSERT_NE(again, nullptr);
    std::vector<std::uint8_t> again_bytes(tox_group_state_bytes_size(again));
    ASSERT_TRUE(tox_group_state_get_bytes(again, again_bytes.data(), again_bytes.size(), nullptr));
    EXPECT_EQ(again_bytes, bytes);
    tox_group_state_free(again);

    // Without a state, we join as the same peer and have no settings yet.
    const std::uint32_t keys_only
        = tox_group_join_as(third, chat_id.data(), TOX_GROUP_PRIVACY_STATE_PRIVATE, self_key.data(),
            nullptr, nick.data(), nick.size(), password.data(), password.size(), nullptr, &err);
    ASSERT_EQ(err, TOX_ERR_GROUP_JOIN_AS_OK);
    std::array<std::uint8_t, TOX_GROUP_PEER_PUBLIC_KEY_SIZE> self_pk{};
    std::array<std::uint8_t, TOX_GROUP_PEER_PUBLIC_KEY_SIZE> keys_only_pk{};
    ASSERT_TRUE(tox_group_self_get_public_key(tox, group, self_pk.data(), nullptr));
    ASSERT_TRUE(tox_group_self_get_public_key(third, keys_only, keys_only_pk.data(), nullptr));
    EXPECT_EQ(keys_only_pk, self_pk);
    EXPECT_EQ(tox_group_get_state(third, keys_only, &err_get), nullptr);
    EXPECT_EQ(err_get, TOX_ERR_GROUP_GET_STATE_NO_STATE);

    tox_group_state_free(state);
    tox_kill(third);
    tox_kill(other);
    tox_kill(tox);
}

// A length too large for the type toxcore keeps it in is rejected, and not
// taken as what is left of it in that type.
TEST(Tox, LengthTooLargeForItsTypeIsRejected)
{
    SimulatedEnvironment env{12345};
    struct Tox_Options *options = tox_options_new(nullptr);
    ASSERT_NE(options, nullptr);
    auto node = env.create_node();
    Tox_Options_Testing testing_opts = {};
    testing_opts.operating_system = &node->system;
    Tox *tox = tox_new_testing(options, nullptr, &testing_opts, nullptr);
    tox_options_free(options);
    ASSERT_NE(tox, nullptr);

    const std::vector<std::uint8_t> data(UINT16_MAX + 4, 'a');

    Tox_Err_Set_Info name_err;
    EXPECT_FALSE(tox_self_set_name(tox, data.data(), data.size(), &name_err));
    EXPECT_EQ(name_err, TOX_ERR_SET_INFO_TOO_LONG);
    EXPECT_EQ(tox_self_get_name_size(tox), 0);

    Tox_Err_Conference_New conference_err;
    const std::uint32_t conference = tox_conference_new(tox, &conference_err);
    ASSERT_EQ(conference_err, TOX_ERR_CONFERENCE_NEW_OK);
    Tox_Err_Conference_Title title_err;
    EXPECT_FALSE(tox_conference_set_title(tox, conference, data.data(), UINT8_MAX + 4, &title_err));
    EXPECT_EQ(title_err, TOX_ERR_CONFERENCE_TITLE_INVALID_LENGTH);

    Tox_Err_Group_New group_err;
    EXPECT_EQ(tox_group_new(tox, TOX_GROUP_PRIVACY_STATE_PRIVATE, data.data(), data.size(),
                  data.data(), 1, &group_err),
        UINT32_MAX);
    EXPECT_EQ(group_err, TOX_ERR_GROUP_NEW_TOO_LONG);

    tox_kill(tox);
}

TEST(Tox, OneTest)
{
    SimulatedEnvironment env{12345};
    struct Tox_Options *options = tox_options_new(nullptr);
    ASSERT_NE(options, nullptr);

    tox_options_set_log_callback(options,
        [](Tox *_Nonnull tox, Tox_Log_Level level, const char *_Nonnull file, std::uint32_t line,
            const char *_Nonnull func, const char *_Nonnull message, void *_Nullable user_data) {
            fprintf(stderr, "[%c] %s:%u(%s): %s\n", tox_log_level_to_string(level)[0], file, line,
                func, message);
        });

    // Higher start/end point here to avoid conflict with the LAN discovery test.
    tox_options_set_start_port(options, 33545);
    tox_options_set_end_port(options, 33545 + 2000);

    std::vector<std::uint8_t> name(tox_max_name_length());
    std::vector<std::uint8_t> status_message(tox_max_status_message_length());

    std::vector<std::uint8_t> name2(tox_max_name_length());
    std::vector<std::uint8_t> status_message2(tox_max_status_message_length());

    auto node1 = env.create_node();
    Tox_Options_Testing testing_opts1 = {};
    testing_opts1.operating_system = &node1->system;

    Tox *tox1 = tox_new_testing(options, nullptr, &testing_opts1, nullptr);
    ASSERT_NE(tox1, nullptr);
    const Random *rng = &node1->c_random;
    set_random_name_and_status_message(tox1, rng, name.data(), status_message.data());

    auto node2 = env.create_node();
    Tox_Options_Testing testing_opts2 = {};
    testing_opts2.operating_system = &node2->system;

    Tox *tox2 = tox_new_testing(options, nullptr, &testing_opts2, nullptr);
    ASSERT_NE(tox2, nullptr);
    set_random_name_and_status_message(tox2, rng, name2.data(), status_message2.data());

    std::array<std::uint8_t, TOX_ADDRESS_SIZE> address;
    tox_self_get_address(tox1, address.data());
    Tox_Err_Friend_Add error;
    std::uint32_t ret = tox_friend_add(
        tox1, address.data(), reinterpret_cast<const std::uint8_t *>("m"), 1, &error);
    EXPECT_EQ(error, TOX_ERR_FRIEND_ADD_OWN_KEY) << "Adding own address worked.";
    EXPECT_EQ(ret, UINT32_MAX);

    tox_self_get_address(tox2, address.data());
    std::vector<std::uint8_t> message(tox_max_friend_request_length() + 1);
    ret = tox_friend_add(tox1, address.data(), message.data(), 0, &error);
    EXPECT_EQ(error, TOX_ERR_FRIEND_ADD_NO_MESSAGE) << "Sending request with no message worked.";
    EXPECT_EQ(ret, UINT32_MAX);
    ret = tox_friend_add(tox1, address.data(), message.data(), message.size(), &error);
    EXPECT_EQ(error, TOX_ERR_FRIEND_ADD_TOO_LONG) << "tox_max_friend_request_length() is too big.";
    EXPECT_EQ(ret, UINT32_MAX);

    address[0]++;
    ret = tox_friend_add(
        tox1, address.data(), reinterpret_cast<const std::uint8_t *>("m"), 1, &error);
    EXPECT_EQ(error, TOX_ERR_FRIEND_ADD_BAD_CHECKSUM) << "Adding address with bad checksum worked.";
    EXPECT_EQ(ret, UINT32_MAX);

    tox_self_get_address(tox2, address.data());
    ret = tox_friend_add(
        tox1, address.data(), message.data(), tox_max_friend_request_length(), &error);
    EXPECT_EQ(error, TOX_ERR_FRIEND_ADD_OK) << "Failed to add friend.";
    EXPECT_EQ(ret, 0);
    ret = tox_friend_add(
        tox1, address.data(), message.data(), tox_max_friend_request_length(), &error);
    EXPECT_EQ(error, TOX_ERR_FRIEND_ADD_ALREADY_SENT) << "Adding friend twice worked.";
    EXPECT_EQ(ret, UINT32_MAX);

    tox_self_set_name(tox1, name.data(), name.size(), nullptr);
    EXPECT_EQ(tox_self_get_name_size(tox1), name.size())
        << "Can't set name of length " << tox_max_name_length();

    tox_self_set_status_message(tox1, status_message.data(), status_message.size(), nullptr);
    EXPECT_EQ(tox_self_get_status_message_size(tox1), status_message.size())
        << "Can't set status message of length " << tox_max_status_message_length();

    tox_self_get_address(tox1, address.data());
    std::vector<std::uint8_t> data(tox_get_savedata_size(tox1));
    ASSERT_TRUE(tox_get_savedata(tox1, data.data(), data.size(), nullptr));

    tox_kill(tox2);
    Tox_Err_New err_n;

    tox_options_set_savedata_type(options, TOX_OPTIONS_SAVEDATA_TYPE_TOX_SAVE);
    tox_options_set_savedata_data(options, data.data(), data.size());
    tox2 = tox_new_testing(options, &err_n, &testing_opts2, nullptr);
    EXPECT_EQ(err_n, TOX_ERR_NEW_OK) << "Load failed";

    EXPECT_EQ(tox_self_get_name_size(tox2), name.size()) << "Wrong name size.";
    EXPECT_EQ(tox_self_get_status_message_size(tox2), status_message.size())
        << "Wrong status message size";

    std::vector<std::uint8_t> name_loaded(tox_max_name_length());
    ASSERT_TRUE(tox_self_get_name(tox2, name_loaded.data(), name_loaded.size(), nullptr));
    EXPECT_EQ(name, name_loaded) << "Wrong name.";

    std::vector<std::uint8_t> status_message_loaded(tox_max_status_message_length());
    ASSERT_TRUE(tox_self_get_status_message(
        tox2, status_message_loaded.data(), status_message_loaded.size(), nullptr));
    EXPECT_EQ(status_message, status_message_loaded) << "Wrong status message.";

    std::array<std::uint8_t, TOX_ADDRESS_SIZE> address2;
    tox_self_get_address(tox2, address2.data());
    EXPECT_EQ(address2, address) << "Wrong address.";
    std::vector<std::uint8_t> new_name(tox_max_name_length());
    ASSERT_TRUE(tox_self_get_name(tox2, new_name.data(), new_name.size(), nullptr));
    EXPECT_EQ(name, new_name) << "Wrong name";

    std::array<std::uint8_t, TOX_SECRET_KEY_SIZE> sk;
    tox_self_get_secret_key(tox2, sk.data());
    tox_kill(tox2);

    tox_options_default(options);
    tox_options_set_savedata_type(options, TOX_OPTIONS_SAVEDATA_TYPE_SECRET_KEY);
    tox_options_set_savedata_data(options, sk.data(), sk.size());
    tox2 = tox_new_testing(options, &err_n, &testing_opts2, nullptr);
    ASSERT_EQ(err_n, TOX_ERR_NEW_OK) << "Load failed";
    tox_self_set_nospam(tox2, tox_self_get_nospam(tox1));
    std::array<std::uint8_t, TOX_ADDRESS_SIZE> address3;
    tox_self_get_address(tox2, address3.data());
    EXPECT_EQ(address3, address) << "Wrong public key.";
    std::array<std::uint8_t, TOX_PUBLIC_KEY_SIZE> pk;
    tox_self_get_public_key(tox2, pk.data());
    std::array<std::uint8_t, TOX_PUBLIC_KEY_SIZE> pk_from_addr;
    std::copy(address.begin(), address.begin() + TOX_PUBLIC_KEY_SIZE, pk_from_addr.begin());
    EXPECT_EQ(pk, pk_from_addr) << "Wrong public key.";

    tox_options_free(options);
    tox_kill(tox1);
    tox_kill(tox2);
}

uint32_t no_state_size(const Messenger *_Nonnull m) { return 0; }
uint32_t no_state_save(const Messenger *_Nonnull m, uint8_t *_Nonnull data, uint32_t length)
{
    return 0;
}
State_Load_Status no_state_load(
    Messenger *_Nonnull m, const uint8_t *_Nonnull data, uint32_t length)
{
    return STATE_LOAD_STATUS_CONTINUE;
}

TEST(Tox, StatePluginsStopAtTheMostTheirCountHolds)
{
    tox::test::Simulation sim{1};
    const auto node = sim.create_node();
    Tox *tox = node->create_tox().release();
    ASSERT_NE(tox, nullptr);
    Messenger *m = tox->m;

    while (m->options.state_plugins_count < UINT8_MAX) {
        ASSERT_TRUE(m_register_state_plugin(
            m, static_cast<State_Type>(200), no_state_size, no_state_load, no_state_save));
    }

    EXPECT_FALSE(m_register_state_plugin(
        m, static_cast<State_Type>(200), no_state_size, no_state_load, no_state_save));
    EXPECT_EQ(m->options.state_plugins_count, UINT8_MAX);

    tox_kill(tox);
}

TEST(Tox, NullArgumentsGetTheirDocumentedErrors)
{
    tox::test::Simulation sim{1};
    const auto node = sim.create_node();
    Tox *tox = node->create_tox().release();
    ASSERT_NE(tox, nullptr);

    const std::array<std::uint8_t, TOX_ADDRESS_SIZE> key{};
    const std::array<std::uint8_t, 4> data = {200, 'a', 'b', 'c'};

    Tox_Err_Bootstrap bootstrap_err;
    EXPECT_FALSE(tox_bootstrap(tox, nullptr, 33445, key.data(), &bootstrap_err));
    EXPECT_EQ(bootstrap_err, TOX_ERR_BOOTSTRAP_NULL);
    EXPECT_FALSE(tox_bootstrap(tox, "127.0.0.1", 33445, nullptr, &bootstrap_err));
    EXPECT_EQ(bootstrap_err, TOX_ERR_BOOTSTRAP_NULL);
    EXPECT_FALSE(tox_add_tcp_relay(tox, nullptr, 33445, key.data(), &bootstrap_err));
    EXPECT_EQ(bootstrap_err, TOX_ERR_BOOTSTRAP_NULL);
    EXPECT_FALSE(tox_add_tcp_relay(tox, "127.0.0.1", 33445, nullptr, &bootstrap_err));
    EXPECT_EQ(bootstrap_err, TOX_ERR_BOOTSTRAP_NULL);

    Tox_Err_Friend_Add add_err;
    EXPECT_EQ(tox_friend_add(tox, nullptr, data.data(), data.size(), &add_err), UINT32_MAX);
    EXPECT_EQ(add_err, TOX_ERR_FRIEND_ADD_NULL);
    EXPECT_EQ(tox_friend_add(tox, key.data(), nullptr, data.size(), &add_err), UINT32_MAX);
    EXPECT_EQ(add_err, TOX_ERR_FRIEND_ADD_NULL);
    EXPECT_EQ(tox_friend_add_norequest(tox, nullptr, &add_err), UINT32_MAX);
    EXPECT_EQ(add_err, TOX_ERR_FRIEND_ADD_NULL);

    Tox_Err_Friend_By_Public_Key by_key_err;
    EXPECT_EQ(tox_friend_by_public_key(tox, nullptr, &by_key_err), UINT32_MAX);
    EXPECT_EQ(by_key_err, TOX_ERR_FRIEND_BY_PUBLIC_KEY_NULL);

    Tox_Err_Friend_Query query_err;
    EXPECT_FALSE(tox_friend_get_name(tox, 0, nullptr, 0, &query_err));
    EXPECT_EQ(query_err, TOX_ERR_FRIEND_QUERY_FRIEND_NOT_FOUND);
    EXPECT_FALSE(tox_friend_get_status_message(tox, 0, nullptr, 0, &query_err));
    EXPECT_EQ(query_err, TOX_ERR_FRIEND_QUERY_FRIEND_NOT_FOUND);

    Tox_Err_Friend_Send_Message send_err;
    tox_friend_send_message(tox, 0, TOX_MESSAGE_TYPE_NORMAL, nullptr, data.size(), &send_err);
    EXPECT_EQ(send_err, TOX_ERR_FRIEND_SEND_MESSAGE_NULL);

    EXPECT_FALSE(tox_hash(nullptr, data.data(), data.size()));
    Tox_Hash empty_hash;
    EXPECT_TRUE(tox_hash(empty_hash, nullptr, 0));

    Tox_Err_File_Get file_get_err;
    EXPECT_FALSE(tox_file_get_file_id(tox, 0, 0, nullptr, &file_get_err));
    EXPECT_EQ(file_get_err, TOX_ERR_FILE_GET_NULL);
    Tox_Err_File_By_Id file_by_id_err;
    EXPECT_EQ(tox_file_by_id(tox, 0, nullptr, &file_by_id_err), UINT32_MAX);
    EXPECT_EQ(file_by_id_err, TOX_ERR_FILE_BY_ID_NULL);
    Tox_Err_File_Send_Chunk chunk_err;
    EXPECT_FALSE(tox_file_send_chunk(tox, 0, 0, 0, nullptr, data.size(), &chunk_err));
    EXPECT_EQ(chunk_err, TOX_ERR_FILE_SEND_CHUNK_NULL);

    Tox_Err_Conference_Join join_err;
    EXPECT_EQ(tox_conference_join(tox, 0, nullptr, data.size(), &join_err), UINT32_MAX);
    EXPECT_EQ(join_err, TOX_ERR_CONFERENCE_JOIN_NULL);
    Tox_Err_Conference_By_Id conference_by_id_err;
    EXPECT_EQ(tox_conference_by_id(tox, nullptr, &conference_by_id_err), UINT32_MAX);
    EXPECT_EQ(conference_by_id_err, TOX_ERR_CONFERENCE_BY_ID_NULL);

    Tox_Err_Friend_Custom_Packet packet_err;
    EXPECT_FALSE(tox_friend_send_lossy_packet(tox, 0, nullptr, data.size(), &packet_err));
    EXPECT_EQ(packet_err, TOX_ERR_FRIEND_CUSTOM_PACKET_NULL);
    EXPECT_FALSE(tox_friend_send_lossless_packet(tox, 0, nullptr, data.size(), &packet_err));
    EXPECT_EQ(packet_err, TOX_ERR_FRIEND_CUSTOM_PACKET_NULL);

    Tox_Err_Group_Join group_join_err;
    EXPECT_EQ(tox_group_join(tox, nullptr, data.data(), data.size(), nullptr, 0, &group_join_err),
        UINT32_MAX);
    EXPECT_EQ(group_join_err, TOX_ERR_GROUP_JOIN_BAD_CHAT_ID);
    Tox_Err_Group_By_Id group_by_id_err;
    EXPECT_EQ(tox_group_by_id(tox, nullptr, &group_by_id_err), UINT32_MAX);
    EXPECT_EQ(group_by_id_err, TOX_ERR_GROUP_BY_ID_NULL);
    Tox_Err_Group_Invite_Accept accept_err;
    EXPECT_EQ(tox_group_invite_accept(
                  tox, 0, nullptr, data.size(), data.data(), data.size(), nullptr, 0, &accept_err),
        UINT32_MAX);
    EXPECT_EQ(accept_err, TOX_ERR_GROUP_INVITE_ACCEPT_NULL);
    EXPECT_EQ(tox_group_invite_accept(
                  tox, 0, data.data(), data.size(), nullptr, data.size(), nullptr, 0, &accept_err),
        UINT32_MAX);
    EXPECT_EQ(accept_err, TOX_ERR_GROUP_INVITE_ACCEPT_NULL);

    tox_kill(tox);
}

TEST(Tox, PrivateNullArgumentsGetTheirDocumentedErrors)
{
    SimulatedEnvironment env{12345};
    const auto node = env.create_node();
    Tox_Options_Testing testing{};
    testing.operating_system = &node->system;

    Tox_Err_New new_err;
    Tox_Err_New_Testing testing_err;
    EXPECT_EQ(tox_new_testing(nullptr, &new_err, nullptr, &testing_err), nullptr);
    EXPECT_EQ(new_err, TOX_ERR_NEW_NULL);
    EXPECT_EQ(testing_err, TOX_ERR_NEW_TESTING_NULL);

    // NULL options are the default options, as in tox_new.
    Tox *tox = tox_new_testing(nullptr, &new_err, &testing, &testing_err);
    ASSERT_NE(tox, nullptr);
    EXPECT_EQ(new_err, TOX_ERR_NEW_OK);

    const std::array<std::uint8_t, TOX_DHT_NODE_PUBLIC_KEY_SIZE> key{};
    const std::array<std::uint8_t, 4> data = {160, 'a', 'b', 'c'};

    Tox_Err_Friend_Custom_Packet packet_err;
    EXPECT_FALSE(tox_friend_send_lossless_packet_any_id(tox, 0, nullptr, data.size(), &packet_err));
    EXPECT_EQ(packet_err, TOX_ERR_FRIEND_CUSTOM_PACKET_NULL);

    Tox_Err_Dht_Send_Nodes_Request nodes_err;
    EXPECT_FALSE(
        tox_dht_send_nodes_request(tox, nullptr, "127.0.0.1", 33445, key.data(), &nodes_err));
    EXPECT_EQ(nodes_err, TOX_ERR_DHT_SEND_NODES_REQUEST_NULL);
    EXPECT_FALSE(
        tox_dht_send_nodes_request(tox, key.data(), nullptr, 33445, key.data(), &nodes_err));
    EXPECT_EQ(nodes_err, TOX_ERR_DHT_SEND_NODES_REQUEST_NULL);
    EXPECT_FALSE(
        tox_dht_send_nodes_request(tox, key.data(), "127.0.0.1", 33445, nullptr, &nodes_err));
    EXPECT_EQ(nodes_err, TOX_ERR_DHT_SEND_NODES_REQUEST_NULL);

    tox_kill(tox);
}

// The network of Alice and Carol blocks UDP to the internet, but they know each other from LAN
// discovery.
TEST(Tox, FindsFriendsIfOnlyTheLanAllowsUdp)
{
    tox::test::Simulation sim{12345};
    const auto is_lan = [](const IP &ip) { return ip.value.v4.uint8[0] == 192; };
    sim.net().add_filter([&](const tox::test::Packet &p) {
        return p.is_tcp || is_lan(p.from.ip) == is_lan(p.to.ip);
    });

    constexpr uint16_t kHttpsPort = 443;
    constexpr size_t kNumRelays = 4;
    std::vector<std::unique_ptr<tox::test::SimulatedNode>> nodes;
    std::vector<tox::test::SimulatedNode::ToxPtr> toxes;
    const auto create = [&](std::unique_ptr<tox::test::SimulatedNode> node) {
        std::unique_ptr<Tox_Options, decltype(&tox_options_free)> opts(
            tox_options_new(nullptr), tox_options_free);
        tox_options_set_ipv6_enabled(opts.get(), false);
        tox_options_set_local_discovery_enabled(opts.get(), false);
        tox_options_set_tcp_port(opts.get(), nodes.size() < kNumRelays ? kHttpsPort : 0);
        nodes.push_back(std::move(node));
        toxes.push_back(nodes.back()->create_tox(opts.get()));
        return toxes.back().get();
    };
    const auto bootstrap = [&](Tox *tox, size_t to) {
        EXPECT_TRUE(tox::test::bootstrap(
            tox, *nodes[to], toxes[to].get(), to < kNumRelays ? kHttpsPort : 0));
    };
    const auto add_friend = [](Tox *tox, const Tox *other) {
        uint8_t pk[TOX_PUBLIC_KEY_SIZE];
        tox_self_get_public_key(other, pk);
        tox_friend_add_norequest(tox, pk, nullptr);
    };

    for (size_t i = 0; i < kNumRelays; ++i) {
        create(sim.create_node());
    }
    Tox *bob = create(sim.create_node());
    Tox *alice = create(sim.create_node(tox::test::make_ip(0xC0A80002)));
    Tox *carol = create(sim.create_node(tox::test::make_ip(0xC0A80003)));
    for (size_t i = 0; i < toxes.size(); ++i) {
        for (size_t to = 0; to < kNumRelays; ++to) {
            if (to != i) {
                bootstrap(toxes[i].get(), to);
            }
        }
    }
    bootstrap(alice, toxes.size() - 1);
    bootstrap(carol, toxes.size() - 2);
    add_friend(alice, bob);
    add_friend(bob, alice);

    const auto sees_bob = [alice]() {
        return tox_friend_get_connection_status(alice, 0, nullptr) != TOX_CONNECTION_NONE;
    };
    sim.run_until(
        [&]() {
            for (const auto &tox : toxes) {
                tox_iterate(tox.get(), nullptr);
            }
            return sees_bob();
        },
        60000);
    EXPECT_TRUE(sees_bob());
}

TEST(Tox, FreeFunctionsTakeNull)
{
    tox_kill(nullptr);
    tox_options_free(nullptr);
    tox_events_free(nullptr);
    tox_dispatch_free(nullptr);
    tox_iterate_options_free(nullptr);
}

TEST(Tox, OptionsCopyFreesWhatTheDestinationOwned)
{
    Tox_Options *src = tox_options_new(nullptr);
    Tox_Options *dest = tox_options_new(nullptr);
    ASSERT_NE(src, nullptr);
    ASSERT_NE(dest, nullptr);
    tox_options_set_experimental_owned_data(src, true);
    tox_options_set_experimental_owned_data(dest, true);

    const std::array<std::uint8_t, 3> old_savedata{1, 2, 3};
    const std::array<std::uint8_t, 2> new_savedata{4, 5};
    ASSERT_TRUE(tox_options_set_proxy_host(dest, "old-host"));
    ASSERT_TRUE(tox_options_set_savedata_data(dest, old_savedata.data(), old_savedata.size()));
    ASSERT_TRUE(tox_options_set_proxy_host(src, "localhost"));
    ASSERT_TRUE(tox_options_set_savedata_data(src, new_savedata.data(), new_savedata.size()));

    tox_options_copy(dest, src);
    EXPECT_STREQ(tox_options_get_proxy_host(dest), "localhost");
    ASSERT_EQ(tox_options_get_savedata_length(dest), new_savedata.size());
    EXPECT_EQ(tox_options_get_savedata_data(dest)[1], 5);

    tox_options_free(dest);
    tox_options_free(src);
}

TEST(Tox, OptionsCopyToItselfKeepsThem)
{
    Tox_Options *options = tox_options_new(nullptr);
    ASSERT_NE(options, nullptr);
    tox_options_set_experimental_owned_data(options, true);

    const std::array<std::uint8_t, 2> savedata{4, 5};
    ASSERT_TRUE(tox_options_set_proxy_host(options, "localhost"));
    ASSERT_TRUE(tox_options_set_savedata_data(options, savedata.data(), savedata.size()));

    tox_options_copy(options, options);
    EXPECT_STREQ(tox_options_get_proxy_host(options), "localhost");
    ASSERT_EQ(tox_options_get_savedata_length(options), savedata.size());
    EXPECT_EQ(tox_options_get_savedata_data(options)[1], 5);

    tox_options_free(options);
}

TEST(Tox, OptionsCanBeSetToWhatTheyOwn)
{
    Tox_Options *options = tox_options_new(nullptr);
    ASSERT_NE(options, nullptr);
    tox_options_set_experimental_owned_data(options, true);

    const std::array<std::uint8_t, 4> savedata{4, 5, 6, 7};
    ASSERT_TRUE(tox_options_set_proxy_host(options, "localhost"));
    ASSERT_TRUE(tox_options_set_savedata_data(options, savedata.data(), savedata.size()));

    EXPECT_TRUE(tox_options_set_proxy_host(options, tox_options_get_proxy_host(options)));
    EXPECT_STREQ(tox_options_get_proxy_host(options), "localhost");

    // Only the end of the old data.
    EXPECT_TRUE(
        tox_options_set_savedata_data(options, tox_options_get_savedata_data(options) + 2, 2));
    ASSERT_EQ(tox_options_get_savedata_length(options), 2);
    EXPECT_EQ(tox_options_get_savedata_data(options)[0], 6);
    EXPECT_EQ(tox_options_get_savedata_data(options)[1], 7);

    tox_options_free(options);
}

TEST(Tox, GroupTopicEventHasZeroPublicKeyWhenSetterIsNotInPeerList)
{
    tox::test::Simulation sim{1};
    const auto alice_node = sim.create_node();
    const auto bob_node = sim.create_node();
    const auto carol_node = sim.create_node();
    const auto alice = alice_node->create_tox();
    const auto bob = bob_node->create_tox();
    const auto carol = carol_node->create_tox();

    std::uint8_t alice_pk[TOX_PUBLIC_KEY_SIZE];
    std::uint8_t bob_pk[TOX_PUBLIC_KEY_SIZE];
    std::uint8_t carol_pk[TOX_PUBLIC_KEY_SIZE];
    tox_self_get_public_key(alice.get(), alice_pk);
    tox_self_get_public_key(bob.get(), bob_pk);
    tox_self_get_public_key(carol.get(), carol_pk);

    const std::uint32_t carol_friend_num
        = tox_friend_add_norequest(alice.get(), carol_pk, nullptr);
    const std::uint32_t bob_friend_num
        = tox_friend_add_norequest(alice.get(), bob_pk, nullptr);
    ASSERT_NE(carol_friend_num, UINT32_MAX);
    ASSERT_NE(bob_friend_num, UINT32_MAX);
    ASSERT_NE(tox_friend_add_norequest(carol.get(), alice_pk, nullptr), UINT32_MAX);
    ASSERT_NE(tox_friend_add_norequest(bob.get(), alice_pk, nullptr), UINT32_MAX);

    ASSERT_TRUE(tox::test::bootstrap(alice.get(), *carol_node, carol.get()));
    ASSERT_TRUE(tox::test::bootstrap(carol.get(), *alice_node, alice.get()));
    ASSERT_TRUE(tox::test::bootstrap(bob.get(), *alice_node, alice.get()));

    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), nullptr);
            tox_iterate(bob.get(), nullptr);
            tox_iterate(carol.get(), nullptr);
            return tox_friend_get_connection_status(alice.get(), carol_friend_num, nullptr)
                != TOX_CONNECTION_NONE
                && tox_friend_get_connection_status(carol.get(), 0, nullptr) != TOX_CONNECTION_NONE
                && tox_friend_get_connection_status(alice.get(), bob_friend_num, nullptr)
                != TOX_CONNECTION_NONE
                && tox_friend_get_connection_status(bob.get(), 0, nullptr) != TOX_CONNECTION_NONE;
        },
        60000);
    ASSERT_NE(tox_friend_get_connection_status(alice.get(), carol_friend_num, nullptr),
        TOX_CONNECTION_NONE);
    ASSERT_NE(
        tox_friend_get_connection_status(alice.get(), bob_friend_num, nullptr), TOX_CONNECTION_NONE);

    auto partition_carol = std::make_shared<bool>(false);
    sim.net().add_filter([partition_carol, carol_ip = carol_node->ip](tox::test::Packet &p) {
        if (*partition_carol && (ip_equal(&p.from.ip, &carol_ip) || ip_equal(&p.to.ip, &carol_ip))) {
            return false;
        }
        return true;
    });

    const std::uint8_t group_name[] = "room";
    const std::uint8_t alice_name[] = "alice";
    const std::uint8_t carol_name[] = "carol";

    Tox_Err_Group_New err_new;
    const std::uint32_t alice_group = tox_group_new(alice.get(), TOX_GROUP_PRIVACY_STATE_PRIVATE,
        group_name, sizeof(group_name) - 1, alice_name, sizeof(alice_name) - 1, &err_new);
    ASSERT_EQ(err_new, TOX_ERR_GROUP_NEW_OK);
    ASSERT_TRUE(
        tox_group_set_topic_lock(alice.get(), alice_group, TOX_GROUP_TOPIC_LOCK_DISABLED, nullptr));

    struct AliceState {
        int joins = 0;
        int exits = 0;
        std::string topic;
    } alice_state;
    tox_callback_group_peer_join(alice.get(), [](Tox *, std::uint32_t, std::uint32_t, void *ud) {
        ++static_cast<AliceState *>(ud)->joins;
    });
    tox_callback_group_peer_exit(alice.get(),
        [](Tox *, std::uint32_t, std::uint32_t, Tox_Group_Exit_Type, const std::uint8_t *,
            std::size_t, const std::uint8_t *, std::size_t,
            void *ud) { ++static_cast<AliceState *>(ud)->exits; });
    tox_callback_group_topic(alice.get(),
        [](Tox *, std::uint32_t, std::uint32_t, const std::uint8_t *topic, std::size_t length,
            void *ud) {
            static_cast<AliceState *>(ud)->topic.assign(
                reinterpret_cast<const char *>(topic), length);
        });

    // Carol uses the events API so we can inspect Tox_Event_Group_Topic's peer public key directly.
    tox_events_init(carol.get());

    std::uint32_t carol_group = UINT32_MAX;
    bool carol_joined = false;
    int carol_peer_exits = 0;
    std::string last_topic;
    std::array<std::uint8_t, TOX_PUBLIC_KEY_SIZE> last_topic_pk{};
    int topic_events = 0;

    const auto pump_carol = [&]() {
        Tox_Events *events = tox_events_iterate(carol.get(), nullptr, nullptr);
        if (events == nullptr) {
            return;
        }
        const std::uint32_t count = tox_events_get_size(events);
        for (std::uint32_t i = 0; i < count; ++i) {
            const Tox_Event *ev = tox_events_get(events, i);
            if (const Tox_Event_Group_Invite *inv = tox_event_get_group_invite(ev)) {
                Tox_Err_Group_Invite_Accept err;
                carol_group = tox_group_invite_accept(carol.get(),
                    tox_event_group_invite_get_friend_number(inv),
                    tox_event_group_invite_get_invite_data(inv),
                    tox_event_group_invite_get_invite_data_length(inv), carol_name,
                    sizeof(carol_name) - 1, nullptr, 0, &err);
                EXPECT_EQ(err, TOX_ERR_GROUP_INVITE_ACCEPT_OK);
            } else if (tox_event_get_group_self_join(ev) != nullptr) {
                carol_joined = true;
            } else if (tox_event_get_group_peer_exit(ev) != nullptr) {
                ++carol_peer_exits;
            } else if (const Tox_Event_Group_Topic *t = tox_event_get_group_topic(ev)) {
                ++topic_events;
                const std::uint8_t *bytes = tox_event_group_topic_get_topic(t);
                const std::uint32_t len = tox_event_group_topic_get_topic_length(t);
                last_topic.assign(reinterpret_cast<const char *>(bytes), len);
                std::memcpy(last_topic_pk.data(), tox_event_group_topic_get_peer_public_key(t),
                    last_topic_pk.size());
            }
        }
        tox_events_free(events);
    };

    // Carol joins Alice first while there is no topic, so Carol enters CS_CONNECTED.
    ASSERT_TRUE(tox_group_invite_friend(alice.get(), alice_group, carol_friend_num, nullptr));
    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), &alice_state);
            tox_iterate(bob.get(), nullptr);
            pump_carol();
            return alice_state.joins >= 1 && carol_joined;
        },
        30000);
    ASSERT_GE(alice_state.joins, 1);
    ASSERT_TRUE(carol_joined);
    ASSERT_NE(carol_group, UINT32_MAX);

    // Partition Carol until Alice and Carol drop each other from their peer lists.
    *partition_carol = true;
    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), &alice_state);
            tox_iterate(bob.get(), nullptr);
            pump_carol();
            return alice_state.exits >= 1 && carol_peer_exits >= 1;
        },
        120000);
    ASSERT_GE(alice_state.exits, 1);
    ASSERT_GE(carol_peer_exits, 1);

    // While Carol is partitioned, Bob joins Alice, sets the topic, and leaves.

    struct BobState {
        std::uint32_t group = UINT32_MAX;
        bool joined = false;
    } bob_state;
    tox_callback_group_invite(bob.get(),
        [](Tox *tox, std::uint32_t friend_number, const std::uint8_t *invite_data,
            std::size_t length, const std::uint8_t *, std::size_t, void *ud) {
            const std::uint8_t name[] = "bob";
            Tox_Err_Group_Invite_Accept err;
            static_cast<BobState *>(ud)->group = tox_group_invite_accept(
                tox, friend_number, invite_data, length, name, sizeof(name) - 1, nullptr, 0, &err);
            EXPECT_EQ(err, TOX_ERR_GROUP_INVITE_ACCEPT_OK);
        });
    tox_callback_group_self_join(bob.get(),
        [](Tox *, std::uint32_t, void *ud) { static_cast<BobState *>(ud)->joined = true; });

    ASSERT_TRUE(tox_group_invite_friend(alice.get(), alice_group, bob_friend_num, nullptr));
    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), &alice_state);
            tox_iterate(bob.get(), &bob_state);
            return alice_state.joins >= 2 && bob_state.joined;
        },
        30000);
    ASSERT_GE(alice_state.joins, 2);
    ASSERT_TRUE(bob_state.joined);

    const std::uint8_t bob_topic[] = "set by bob";
    Tox_Err_Group_Topic_Set err_topic;
    ASSERT_TRUE(tox_group_set_topic(
        bob.get(), bob_state.group, bob_topic, sizeof(bob_topic) - 1, &err_topic));
    ASSERT_EQ(err_topic, TOX_ERR_GROUP_TOPIC_SET_OK);
    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), &alice_state);
            tox_iterate(bob.get(), &bob_state);
            return alice_state.topic == "set by bob";
        },
        30000);
    ASSERT_EQ(alice_state.topic, "set by bob");

    ASSERT_TRUE(tox_group_leave(bob.get(), bob_state.group, nullptr, 0, nullptr));
    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), &alice_state);
            tox_iterate(bob.get(), &bob_state);
            return alice_state.exits >= 2;
        },
        30000);
    ASSERT_GE(alice_state.exits, 2);

    // Heal the partition: Carol reconnects to Alice and receives Bob's topic even though Bob
    // is not in Carol's peer list. The event must report an all-zero key, not Carol's own key.
    *partition_carol = false;
    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), &alice_state);
            pump_carol();
            return topic_events >= 1;
        },
        120000);
    ASSERT_EQ(topic_events, 1);
    EXPECT_EQ(last_topic, "set by bob");

    std::array<std::uint8_t, TOX_PUBLIC_KEY_SIZE> carol_group_pk{};
    ASSERT_TRUE(
        tox_group_self_get_public_key(carol.get(), carol_group, carol_group_pk.data(), nullptr));
    const std::array<std::uint8_t, TOX_PUBLIC_KEY_SIZE> zero_pk{};
    ASSERT_NE(carol_group_pk, zero_pk);
    EXPECT_NE(last_topic_pk, carol_group_pk);
    EXPECT_EQ(last_topic_pk, zero_pk);

    // When a peer in Carol's peer list (Alice) changes the topic, the event carries Alice's key.
    const std::uint8_t alice_topic[] = "set by alice";
    ASSERT_TRUE(tox_group_set_topic(
        alice.get(), alice_group, alice_topic, sizeof(alice_topic) - 1, &err_topic));
    ASSERT_EQ(err_topic, TOX_ERR_GROUP_TOPIC_SET_OK);

    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), &alice_state);
            pump_carol();
            return topic_events >= 2;
        },
        30000);
    ASSERT_EQ(topic_events, 2);
    EXPECT_EQ(last_topic, "set by alice");

    std::array<std::uint8_t, TOX_PUBLIC_KEY_SIZE> alice_group_pk{};
    ASSERT_TRUE(
        tox_group_self_get_public_key(alice.get(), alice_group, alice_group_pk.data(), nullptr));
    EXPECT_EQ(last_topic_pk, alice_group_pk);
}

}  // namespace

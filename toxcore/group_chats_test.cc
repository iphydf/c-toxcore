// clang-format off
#include "group_chats.h"
// clang-format on

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "../testing/support/public/simulated_environment.hh"
#include "../testing/support/public/simulation.hh"
#include "../testing/support/public/tox_network.hh"
#include "Messenger.h"
#include "bin_pack.h"
#include "bin_unpack.h"
#include "crypto_core.h"
#include "ev.h"
#include "group_announce.h"
#include "group_common.h"
#include "logger.h"
#include "net.h"
#include "network.h"
#include "os_memory.h"
#include "tox.h"
#include "tox_private.h"
#include "tox_struct.h"

namespace {

constexpr uint8_t kGhRequest = 0x00;
constexpr uint8_t kGhResponse = 0x01;
constexpr uint8_t kHsInviteRequest = 0x00;
constexpr uint8_t kHsPeerInfoExchange = 0x01;
constexpr uint8_t kHjPublic = 0x00;
constexpr uint8_t kGfPeers = 0x01;
constexpr uint8_t kGfTopic = 0x02;

// Handshakes from new peers go straight into the host's UDP socket.
class GroupHandshake : public ::testing::Test {
protected:
    void SetUp() override
    {
        Tox_Options *opts = tox_options_new(nullptr);
        ASSERT_NE(opts, nullptr);
        tox_options_set_local_discovery_enabled(opts, false);

        Tox_Options_Testing testing_opts = {};
        testing_opts.operating_system = &host_->system;
        Tox_Err_New err;
        tox_ = tox_new_testing(opts, &err, &testing_opts, nullptr);
        tox_options_free(opts);
        ASSERT_EQ(err, TOX_ERR_NEW_OK);
        ASSERT_NE(tox_, nullptr);

        const uint8_t group_name[] = "flood";
        const uint8_t self_name[] = "host";
        Tox_Err_Group_New gerr;
        const uint32_t group_number = tox_group_new(tox_, TOX_GROUP_PRIVACY_STATE_PUBLIC,
            group_name, sizeof(group_name) - 1, self_name, sizeof(self_name) - 1, &gerr);
        ASSERT_EQ(gerr, TOX_ERR_GROUP_NEW_OK);

        // A public chat announces its key and address to anyone.
        chat_ = gc_get_group(tox_->m->group_handler, group_number);
        ASSERT_NE(chat_, nullptr);
        gc_get_self_public_key(chat_, host_pk_);

        socket_ = host_->node->get_primary_socket();
        ASSERT_NE(socket_, nullptr);

        sender_.ip.type = IP_TYPE_V4;
        sender_.ip.value.v4.uint32 = net_htonl(0x0a000002);
        sender_.port = net_htons(33446);
    }

    void TearDown() override { tox_kill(tox_); }

    void send_handshake(  //
        const uint8_t group_hs_type,  //
        const Extended_Public_Key &joiner_pk,  //
        const Extended_Secret_Key &joiner_sk,  //
        const uint8_t *sig_pk,  //
        const uint8_t hs_request_type = kHsInviteRequest)
    {
        uint8_t session_pk[ENC_PUBLIC_KEY_SIZE];
        uint8_t session_sk[CRYPTO_SECRET_KEY_SIZE];
        crypto_new_keypair(rng(), session_pk, session_sk);

        // Without a TCP relay, the UDP source address is enough.
        uint8_t plain[1 + ENC_PUBLIC_KEY_SIZE + SIG_PUBLIC_KEY_SIZE + 1 + 1];
        size_t n = 0;
        plain[n++] = group_hs_type;
        memcpy(plain + n, session_pk, ENC_PUBLIC_KEY_SIZE);
        n += ENC_PUBLIC_KEY_SIZE;
        memcpy(plain + n, sig_pk, SIG_PUBLIC_KEY_SIZE);
        n += SIG_PUBLIC_KEY_SIZE;
        plain[n++] = hs_request_type;
        plain[n++] = kHjPublic;

        uint8_t nonce[CRYPTO_NONCE_SIZE];
        random_nonce(rng(), nonce);

        uint8_t cipher[sizeof(plain) + CRYPTO_MAC_SIZE];
        const int clen = encrypt_data(
            &host_->c_memory, host_pk_, joiner_sk.enc, nonce, plain, sizeof(plain), cipher);
        ASSERT_EQ(clen, static_cast<int>(sizeof(cipher)));

        std::vector<uint8_t> packet;
        packet.push_back(NET_PACKET_GC_HANDSHAKE);
        packet.insert(packet.end(), joiner_pk.enc, joiner_pk.enc + ENC_PUBLIC_KEY_SIZE);
        packet.insert(packet.end(), host_pk_, host_pk_ + ENC_PUBLIC_KEY_SIZE);
        packet.insert(packet.end(), nonce, nonce + CRYPTO_NONCE_SIZE);
        packet.insert(packet.end(), cipher, cipher + sizeof(cipher));
        socket_->push_packet(std::move(packet), sender_);
    }

    void send_ack_under_zero_key(const uint8_t *sender_pk, uint64_t message_id)
    {
        const uint8_t zero_key[CRYPTO_SHARED_KEY_SIZE] = {0};
        uint8_t packet[MAX_GC_PACKET_CHUNK_SIZE];
        const int len
            = group_packet_wrap(tox_->m->log, &host_->c_memory, rng(), sender_pk, zero_key, packet,
                sizeof(packet), nullptr, 0, message_id, GP_HS_RESPONSE_ACK, NET_PACKET_GC_LOSSLESS);
        ASSERT_GT(len, 0);
        socket_->push_packet(std::vector<uint8_t>(packet, packet + len), sender_);
    }

    const Random *rng() const { return &host_->c_random; }

    tox::test::SimulatedEnvironment env_{12345};
    std::unique_ptr<tox::test::ScopedToxSystem> host_ = env_.create_node();
    Tox *tox_ = nullptr;
    GC_Chat *chat_ = nullptr;
    uint8_t host_pk_[ENC_PUBLIC_KEY_SIZE];
    tox::test::FakeUdpSocket *socket_ = nullptr;
    IP_Port sender_;
};

TEST_F(GroupHandshake, FloodDoesNotAddUnboundedPeers)
{
    const uint32_t peers_before = chat_->num_peers;

    constexpr int kFloodCount = 256;
    for (int i = 0; i < kFloodCount; ++i) {
        Extended_Public_Key joiner_pk;
        Extended_Secret_Key joiner_sk;
        ASSERT_TRUE(create_extended_keypair(&joiner_pk, &joiner_sk, rng()));
        send_handshake(kGhRequest, joiner_pk, joiner_sk, joiner_pk.sig);

        if (i % 16 == 15) {
            tox_iterate(tox_, nullptr);
        }
    }

    tox_iterate(tox_, nullptr);

    const uint32_t added = chat_->num_peers - peers_before;
    EXPECT_LT(added, 64u);
}

TEST_F(GroupHandshake, KeepsAtMostThePeerLimitOfUnconfirmedPeers)
{
    const uint32_t peers_before = chat_->num_peers;

    for (int i = 0; i < 2 * chat_->shared_state.maxpeers; ++i) {
        uint8_t peer_pk[ENC_PUBLIC_KEY_SIZE];
        random_bytes(rng(), peer_pk, sizeof(peer_pk));
        peer_add(chat_, nullptr, peer_pk);
    }

    EXPECT_EQ(chat_->num_peers - peers_before, chat_->shared_state.maxpeers);
}

TEST_F(GroupHandshake, LimitsUnconfirmedPeersInAGroupWithoutARealLimit)
{
    const uint32_t peers_before = chat_->num_peers;
    chat_->shared_state.maxpeers = UINT16_MAX;

    for (int i = 0; i < 2 * MAX_GC_UNCONFIRMED_PEERS; ++i) {
        uint8_t peer_pk[ENC_PUBLIC_KEY_SIZE];
        random_bytes(rng(), peer_pk, sizeof(peer_pk));
        peer_add(chat_, nullptr, peer_pk);
    }

    EXPECT_EQ(chat_->num_peers - peers_before, MAX_GC_UNCONFIRMED_PEERS);
}

TEST_F(GroupHandshake, NewPeersHaveNoMessageArrays)
{
    uint8_t peer_pk[ENC_PUBLIC_KEY_SIZE];
    random_bytes(rng(), peer_pk, sizeof(peer_pk));
    const int peer_number = peer_add(chat_, &sender_, peer_pk);
    ASSERT_GE(peer_number, 0);

    // We send it a handshake request.
    for (int i = 0; i < 5; ++i) {
        tox_iterate(tox_, nullptr);
    }

    const GC_Connection *gconn = get_gc_connection(chat_, peer_number);
    ASSERT_NE(gconn, nullptr);
    EXPECT_EQ(gconn->send_array, nullptr);
    EXPECT_EQ(gconn->recv_array, nullptr);
}

TEST_F(GroupHandshake, AddsANewPeer)
{
    const uint32_t peers_before = chat_->num_peers;

    Extended_Public_Key joiner_pk;
    Extended_Secret_Key joiner_sk;
    ASSERT_TRUE(create_extended_keypair(&joiner_pk, &joiner_sk, rng()));
    send_handshake(kGhRequest, joiner_pk, joiner_sk, joiner_pk.sig);

    for (int i = 0; i < 5; ++i) {
        tox_iterate(tox_, nullptr);
    }

    EXPECT_EQ(chat_->num_peers, peers_before + 1);
}

TEST_F(GroupHandshake, DropsANewPeerWithTheWrongSignatureKey)
{
    const uint32_t peers_before = chat_->num_peers;

    Extended_Public_Key joiner_pk;
    Extended_Secret_Key joiner_sk;
    ASSERT_TRUE(create_extended_keypair(&joiner_pk, &joiner_sk, rng()));
    Extended_Public_Key other_pk;
    Extended_Secret_Key other_sk;
    ASSERT_TRUE(create_extended_keypair(&other_pk, &other_sk, rng()));
    send_handshake(kGhRequest, joiner_pk, joiner_sk, other_pk.sig);

    for (int i = 0; i < 5; ++i) {
        tox_iterate(tox_, nullptr);
    }

    EXPECT_EQ(chat_->num_peers, peers_before);
}

TEST_F(GroupHandshake, AcceptsAResponseFromAPeerWeAdded)
{
    Extended_Public_Key peer_pk;
    Extended_Secret_Key peer_sk;
    ASSERT_TRUE(create_extended_keypair(&peer_pk, &peer_sk, rng()));
    const int peer_number = peer_add(chat_, &sender_, peer_pk.enc);
    ASSERT_GE(peer_number, 0);

    // We need to ask for a response first.
    tox_iterate(tox_, nullptr);
    send_handshake(kGhResponse, peer_pk, peer_sk, peer_pk.sig);
    for (int i = 0; i < 5; ++i) {
        tox_iterate(tox_, nullptr);
    }

    GC_Connection *gconn = get_gc_connection(chat_, peer_number);
    ASSERT_NE(gconn, nullptr);
    EXPECT_TRUE(gconn->handshaked);
}

TEST_F(GroupHandshake, DropsAResponseWithTheWrongSignatureKey)
{
    Extended_Public_Key peer_pk;
    Extended_Secret_Key peer_sk;
    ASSERT_TRUE(create_extended_keypair(&peer_pk, &peer_sk, rng()));
    const int peer_number = peer_add(chat_, &sender_, peer_pk.enc);
    ASSERT_GE(peer_number, 0);

    Extended_Public_Key other_pk;
    Extended_Secret_Key other_sk;
    ASSERT_TRUE(create_extended_keypair(&other_pk, &other_sk, rng()));

    // We need to ask for a response first.
    tox_iterate(tox_, nullptr);
    send_handshake(kGhResponse, peer_pk, peer_sk, other_pk.sig);
    for (int i = 0; i < 5; ++i) {
        tox_iterate(tox_, nullptr);
    }

    GC_Connection *gconn = get_gc_connection(chat_, peer_number);
    ASSERT_NE(gconn, nullptr);
    EXPECT_FALSE(gconn->handshaked);
}

TEST_F(GroupHandshake, DropsAnAckFromAPeerBeforeItsHandshake)
{
    Extended_Public_Key peer_pk;
    Extended_Secret_Key peer_sk;
    ASSERT_TRUE(create_extended_keypair(&peer_pk, &peer_sk, rng()));
    const int peer_number = peer_add(chat_, &sender_, peer_pk.enc);
    ASSERT_GE(peer_number, 0);

    const GC_Connection *gconn = get_gc_connection(chat_, peer_number);
    ASSERT_NE(gconn, nullptr);
    send_ack_under_zero_key(peer_pk.enc, gconn->received_message_id + 1);
    for (int i = 0; i < 5; ++i) {
        tox_iterate(tox_, nullptr);
    }

    gconn = get_gc_connection(chat_, peer_number);
    ASSERT_NE(gconn, nullptr);
    EXPECT_FALSE(gconn->handshaked);
}

TEST_F(GroupHandshake, DropsAnAckSentWithOurOwnKey)
{
    const GC_Connection *self = get_gc_connection(chat_, 0);
    ASSERT_NE(self, nullptr);
    const uint64_t received = self->received_message_id;

    send_ack_under_zero_key(host_pk_, received + 1);
    for (int i = 0; i < 5; ++i) {
        tox_iterate(tox_, nullptr);
    }

    self = get_gc_connection(chat_, 0);
    ASSERT_NE(self, nullptr);
    EXPECT_EQ(self->received_message_id, received);
    EXPECT_FALSE(self->handshaked);
}

TEST_F(GroupHandshake, DropsPeerDiscoveredViaAnnounce)
{
    // setup moderator alice
    Extended_Public_Key alice_pk;
    Extended_Secret_Key alice_sk;
    ASSERT_TRUE(create_extended_keypair(&alice_pk, &alice_sk, rng()));
    send_handshake(kGhRequest, alice_pk, alice_sk, alice_pk.sig);

    for (int i = 0; i < 5; ++i) {
        tox_iterate(tox_, nullptr);
    }

    const int alice_number = get_peer_number_of_enc_pk(chat_, alice_pk.enc, false);
    ASSERT_GT(alice_number, 0);
    GC_Connection *alice_conn = get_gc_connection(chat_, alice_number);
    ASSERT_NE(alice_conn, nullptr);
    alice_conn->confirmed = true;
    alice_conn->handshaked = true;
    const GC_Peer_Id alice_id = chat_->peers[alice_number].peer_id;
    ASSERT_EQ(gc_set_peer_role(tox_->m, chat_->group_number, alice_id, GR_MODERATOR), 0);

    // mallory is discovered via announce
    Extended_Public_Key mallory_pk;
    Extended_Secret_Key mallory_sk;
    ASSERT_TRUE(create_extended_keypair(&mallory_pk, &mallory_sk, rng()));

    GC_Announce announce{};
    memcpy(announce.peer_public_key, mallory_pk.enc, ENC_PUBLIC_KEY_SIZE);
    announce.ip_port_is_set = true;
    announce.ip_port.ip.type = IP_TYPE_V4;
    announce.ip_port.ip.value.v4.uint32 = net_htonl(0x0a000002);
    announce.ip_port.port = net_htons(33446);

    ASSERT_EQ(gc_add_peers_from_announces(chat_, &announce, 1), 1);

    const int mallory_number = get_peer_number_of_enc_pk(chat_, mallory_pk.enc, false);
    ASSERT_GT(mallory_number, 0);

    // the host sends a handshake request to mallory
    for (int i = 0; i < 5; ++i) {
        tox_iterate(tox_, nullptr);
    }

    // mallory wrongly responds with alice's sig key
    send_handshake(kGhResponse, mallory_pk, mallory_sk, alice_pk.sig);

    for (int i = 0; i < 5; ++i) {
        tox_iterate(tox_, nullptr);
    }

    // mallory's sig key doesnt match its encryption key
    GC_Connection *mallory_conn = get_gc_connection(chat_, mallory_number);
    ASSERT_NE(mallory_conn, nullptr);
    EXPECT_FALSE(mallory_conn->handshaked);
}

constexpr char kPassword[] = "hunter2";

// A stranger contacts the host, who is in a group with a password.
class GroupPassword : public GroupHandshake {
protected:
    void SetUp() override
    {
        GroupHandshake::SetUp();
        // We pass no user data, which the Tox callback needs.
        gc_callback_peer_join(tox_->m, nullptr);
        ASSERT_TRUE(tox_group_set_password(tox_, chat_->group_number,
            reinterpret_cast<const uint8_t *>(kPassword), sizeof(kPassword) - 1, nullptr));

        ASSERT_TRUE(create_extended_keypair(&peer_pk_, &peer_sk_, rng()));
        send_handshake(kGhRequest, peer_pk_, peer_sk_, peer_pk_.sig);
        for (int i = 0; i < 5; ++i) {
            tox_iterate(tox_, nullptr);
        }
        peer_number_ = get_peer_number_of_enc_pk(chat_, peer_pk_.enc, false);
        ASSERT_NE(conn(), nullptr);
    }

    GC_Connection *conn() { return get_gc_connection(chat_, peer_number_); }

    GC_Connection &connection()
    {
        GC_Connection *gconn = conn();
        if (gconn == nullptr) {
            std::abort();
        }
        return *gconn;
    }

    bool handle(uint8_t packet_type, const std::vector<uint8_t> &data = {})
    {
        return handle_gc_lossless_helper(tox_->m->group_handler, chat_, peer_number_, data.data(),
            data.size(), packet_type, nullptr);
    }

    static std::vector<uint8_t> packed_password(const char *password)
    {
        const size_t length = strlen(password);
        std::vector<uint8_t> data(sizeof(uint16_t) + MAX_GC_PASSWORD_SIZE);
        net_pack_u16(data.data(), length);
        memcpy(data.data() + sizeof(uint16_t), password, length);
        return data;
    }

    static std::vector<uint8_t> packed_peer_info()
    {
        std::vector<uint8_t> info(sizeof(uint16_t) + MAX_GC_NICK_SIZE + 1);
        info[1] = 1;
        info[2] = 'a';
        return info;
    }

    int count_sent(uint8_t packet_type)
    {
        const GC_Connection *gconn = conn();
        const GC_Message_Array_Entry *array = gconn == nullptr ? nullptr : gconn->send_array;
        if (array == nullptr) {
            return 0;
        }
        return std::count_if(
            array, array + GCC_BUFFER_SIZE, [=](const GC_Message_Array_Entry &entry) {
                return entry.time_added != 0 && entry.packet_type == packet_type;
            });
    }

    bool sent(uint8_t packet_type) { return count_sent(packet_type) > 0; }

    bool sent_password()
    {
        const GC_Connection *gconn = conn();
        const GC_Message_Array_Entry *array = gconn == nullptr ? nullptr : gconn->send_array;
        const std::string password = kPassword;
        return array != nullptr
            && std::any_of(
                array, array + GCC_BUFFER_SIZE, [&](const GC_Message_Array_Entry &entry) {
                    const uint8_t *const data = entry.data;
                    const uint8_t *const end = data + entry.data_length;
                    return entry.time_added != 0
                        && std::search(data, end, password.begin(), password.end()) != end;
                });
    }

    Extended_Public_Key peer_pk_;
    Extended_Secret_Key peer_sk_;
    int peer_number_ = -1;
};

TEST_F(GroupPassword, IsNotSentAfterAHandshake)
{
    ASSERT_TRUE(handle(GP_HS_RESPONSE_ACK));
    const GC_Connection *gconn = conn();
    ASSERT_NE(gconn, nullptr);
    EXPECT_TRUE(gconn->handshaked);
    EXPECT_FALSE(sent_password());
}

TEST_F(GroupPassword, IsNotSentInPeerInfo)
{
    ASSERT_TRUE(handle(GP_HS_RESPONSE_ACK));
    handle(GP_PEER_INFO_REQUEST);
    EXPECT_FALSE(sent_password());
}

TEST_F(GroupPassword, IsNotSentAfterAnInviteResponseWeDidNotRequest)
{
    ASSERT_TRUE(handle(GP_HS_RESPONSE_ACK));
    // Later than the last sync request, which we only send every few seconds.
    chat_->last_sync_request = 0;
    handle(GP_INVITE_RESPONSE);
    EXPECT_FALSE(sent_password());
}

TEST_F(GroupPassword, IsNotSentAfterAHandshakeResponseWeDidNotRequest)
{
    for (const uint8_t request_type : {kHsInviteRequest, kHsPeerInfoExchange}) {
        send_handshake(kGhResponse, peer_pk_, peer_sk_, peer_pk_.sig, request_type);
        for (int i = 0; i < 5; ++i) {
            tox_iterate(tox_, nullptr);
        }
        EXPECT_FALSE(sent_password());
    }
}

TEST_F(GroupPassword, IsNotSentAfterAWrongPassword)
{
    ASSERT_TRUE(handle(GP_HS_RESPONSE_ACK));
    EXPECT_FALSE(handle(GP_INVITE_REQUEST, packed_password("hunter3")));
    EXPECT_FALSE(sent(GP_INVITE_REQUEST));
    EXPECT_FALSE(sent_password());
}

TEST_F(GroupPassword, DoesNotSendInviteRequestWhenGroupIsFull)
{
    ASSERT_TRUE(handle(GP_HS_RESPONSE_ACK));
    chat_->shared_state.maxpeers = 1;
    EXPECT_FALSE(handle(GP_INVITE_REQUEST, packed_password(kPassword)));
    EXPECT_FALSE(sent(GP_INVITE_REQUEST));
    EXPECT_FALSE(sent_password());
    EXPECT_TRUE(connection().pending_delete);
}

TEST_F(GroupPassword, ClearsNeedsPasswordWhenPasswordIsRemovedBeforePeerInfo)
{
    ASSERT_TRUE(handle(GP_HS_RESPONSE_ACK));
    ASSERT_TRUE(connection().needs_password);
    ASSERT_TRUE(tox_group_set_password(tox_, chat_->group_number, nullptr, 0, nullptr));

    ASSERT_TRUE(handle(GP_PEER_INFO_RESPONSE, packed_peer_info()));
    EXPECT_TRUE(connection().confirmed);
    EXPECT_FALSE(connection().needs_password);
    EXPECT_TRUE(sent(GP_INVITE_REQUEST));
    EXPECT_EQ(count_sent(GP_PEER_INFO_RESPONSE), 1);

    ASSERT_TRUE(handle(GP_PEER_INFO_REQUEST));
    EXPECT_EQ(count_sent(GP_PEER_INFO_RESPONSE), 2);
}

TEST_F(GroupPassword, ClearsNeedsPasswordWhenAnnouncedByASyncedPeer)
{
    ASSERT_TRUE(handle(GP_HS_RESPONSE_ACK));
    ASSERT_TRUE(connection().needs_password);

    uint8_t member_pk[ENC_PUBLIC_KEY_SIZE];
    random_bytes(rng(), member_pk, sizeof(member_pk));
    const int member = peer_add(chat_, &sender_, member_pk);
    ASSERT_GE(member, 0);
    GC_Connection *member_conn = get_gc_connection(chat_, member);
    ASSERT_NE(member_conn, nullptr);
    member_conn->sync_requested = true;

    GC_Announce announce{};
    memcpy(announce.peer_public_key, peer_pk_.enc, ENC_PUBLIC_KEY_SIZE);
    announce.ip_port_is_set = true;
    announce.ip_port = sender_;
    std::vector<uint8_t> data(GCA_ANNOUNCE_MAX_SIZE);
    const int len = gca_pack_announce(chat_->log, data.data(), data.size(), &announce);
    ASSERT_GT(len, 0);
    data.resize(len);

    ASSERT_TRUE(handle_gc_lossless_helper(tox_->m->group_handler, chat_, member, data.data(),
        data.size(), GP_SYNC_RESPONSE, nullptr));
    EXPECT_FALSE(connection().needs_password);
    EXPECT_EQ(count_sent(GP_PEER_INFO_RESPONSE), 1);

    ASSERT_TRUE(handle(GP_PEER_INFO_REQUEST));
    EXPECT_EQ(count_sent(GP_PEER_INFO_RESPONSE), 2);
}

TEST_F(GroupPassword, IgnoresDuplicateHandshakeResponseAck)
{
    ASSERT_TRUE(handle(GP_HS_RESPONSE_ACK));
    ASSERT_TRUE(handle(GP_INVITE_REQUEST, packed_password(kPassword)));
    ASSERT_FALSE(connection().needs_password);

    ASSERT_TRUE(handle(GP_HS_RESPONSE_ACK));
    EXPECT_FALSE(connection().needs_password);
    ASSERT_TRUE(handle(GP_PEER_INFO_REQUEST));
    EXPECT_TRUE(sent(GP_PEER_INFO_RESPONSE));
}

TEST_F(GroupPassword, DoesNotLeakNewPasswordOnDuplicateHandshakeResponseAck)
{
    ASSERT_TRUE(tox_group_set_password(tox_, chat_->group_number, nullptr, 0, nullptr));
    ASSERT_TRUE(handle(GP_HS_RESPONSE_ACK));
    ASSERT_TRUE(connection().handshaked);
    ASSERT_FALSE(connection().needs_password);

    ASSERT_TRUE(tox_group_set_password(tox_, chat_->group_number,
        reinterpret_cast<const uint8_t *>(kPassword), sizeof(kPassword) - 1, nullptr));
    ASSERT_TRUE(handle(GP_HS_RESPONSE_ACK));
    EXPECT_FALSE(sent_password());
}

TEST_F(GroupPassword, RetriesHeldBackInviteRequestIfSendFails)
{
    ASSERT_TRUE(handle(GP_HS_RESPONSE_ACK));
    ASSERT_TRUE(connection().needs_password);

    const uint16_t saved_start = connection().send_array_start;
    connection().send_array_start = (connection().send_message_id + 1) % GCC_BUFFER_SIZE;
    EXPECT_FALSE(handle(GP_INVITE_REQUEST, packed_password(kPassword)));
    EXPECT_FALSE(sent(GP_INVITE_REQUEST));

    connection().send_array_start = saved_start;
    ASSERT_TRUE(handle(GP_INVITE_REQUEST, packed_password(kPassword)));
    EXPECT_TRUE(sent(GP_INVITE_REQUEST));
    EXPECT_TRUE(sent_password());
}

TEST_F(GroupPassword, IsSentOnceThePeerSentIt)
{
    ASSERT_TRUE(handle(GP_HS_RESPONSE_ACK));
    ASSERT_TRUE(handle(GP_INVITE_REQUEST, packed_password(kPassword)));
    EXPECT_TRUE(sent(GP_INVITE_RESPONSE));
    EXPECT_TRUE(sent(GP_INVITE_REQUEST));
    EXPECT_TRUE(sent_password());
    ASSERT_TRUE(handle(GP_PEER_INFO_REQUEST));
    EXPECT_TRUE(sent(GP_PEER_INFO_RESPONSE));
}

// The founder has set it. If both of us wait, we never connect.
TEST_F(GroupPassword, IsSentToTheFounder)
{
    chat_->shared_state.founder_public_key = peer_pk_;
    ASSERT_TRUE(handle(GP_HS_RESPONSE_ACK));
    EXPECT_TRUE(sent_password());
}

// We don't know yet who is in the group.
TEST_F(GroupPassword, IsSentIfWeAreNew)
{
    chat_->shared_state.version = 0;
    ASSERT_TRUE(handle(GP_HS_RESPONSE_ACK));
    EXPECT_TRUE(sent_password());
}

TEST_F(GroupPassword, IsSentToAPeerWeContacted)
{
    Extended_Public_Key pk;
    Extended_Secret_Key sk;
    ASSERT_TRUE(create_extended_keypair(&pk, &sk, rng()));
    peer_number_ = peer_add(chat_, &sender_, pk.enc);
    ASSERT_GE(peer_number_, 0);

    // We send it a handshake request.
    for (int i = 0; i < 5; ++i) {
        tox_iterate(tox_, nullptr);
    }
    send_handshake(kGhResponse, pk, sk, pk.sig);
    for (int i = 0; i < 5; ++i) {
        tox_iterate(tox_, nullptr);
    }
    EXPECT_TRUE(sent_password());
}

class GroupInviteAccepted : public ::testing::Test {
protected:
    void SetUp() override
    {
        Tox_Options *opts = tox_options_new(nullptr);
        ASSERT_NE(opts, nullptr);
        tox_options_set_local_discovery_enabled(opts, false);

        Tox_Options_Testing testing_opts = {};
        testing_opts.operating_system = &host_->system;
        Tox_Err_New err;
        tox_ = tox_new_testing(opts, &err, &testing_opts, nullptr);
        tox_options_free(opts);
        ASSERT_EQ(err, TOX_ERR_NEW_OK);
        ASSERT_NE(tox_, nullptr);

        const Random *rng = &host_->c_random;

        // A new friend that we have no IP address or TCP relays for.
        uint8_t friend_pk[TOX_PUBLIC_KEY_SIZE];
        uint8_t friend_sk[CRYPTO_SECRET_KEY_SIZE];
        crypto_new_keypair(rng, friend_pk, friend_sk);
        Tox_Err_Friend_Add ferr;
        friend_number_ = tox_friend_add_norequest(tox_, friend_pk, &ferr);
        ASSERT_EQ(ferr, TOX_ERR_FRIEND_ADD_OK);

        const uint8_t group_name[] = "invite";
        const uint8_t self_name[] = "host";
        Tox_Err_Group_New gerr;
        const uint32_t group_number = tox_group_new(tox_, TOX_GROUP_PRIVACY_STATE_PRIVATE,
            group_name, sizeof(group_name) - 1, self_name, sizeof(self_name) - 1, &gerr);
        ASSERT_EQ(gerr, TOX_ERR_GROUP_NEW_OK);

        chat_ = gc_get_group(tox_->m->group_handler, group_number);
        ASSERT_NE(chat_, nullptr);

        ASSERT_TRUE(tox_group_get_chat_id(tox_, group_number, data_, nullptr));
        random_bytes(rng, data_ + CHAT_ID_SIZE, ENC_PUBLIC_KEY_SIZE);
    }

    void TearDown() override { tox_kill(tox_); }

    bool accept()
    {
        return handle_gc_invite_accepted_packet(
            tox_->m->group_handler, static_cast<int>(friend_number_), data_, sizeof(data_));
    }

    tox::test::SimulatedEnvironment env_{12345};
    std::unique_ptr<tox::test::ScopedToxSystem> host_ = env_.create_node();
    Tox *tox_ = nullptr;
    GC_Chat *chat_ = nullptr;
    uint32_t friend_number_ = 0;
    uint8_t data_[GC_JOIN_DATA_LENGTH];
};

TEST_F(GroupInviteAccepted, IgnoresAFriendWeDidNotInvite)
{
    const uint32_t peers_before = chat_->num_peers;
    EXPECT_FALSE(accept());
    EXPECT_EQ(chat_->num_peers, peers_before);
}

TEST_F(GroupInviteAccepted, IgnoresAFriendWeDidNotInviteToTheNextGroup)
{
    const auto *name = reinterpret_cast<const uint8_t *>("name");
    const auto new_group = [&]() {
        return tox_group_new(tox_, TOX_GROUP_PRIVACY_STATE_PRIVATE, name, 4, name, 4, nullptr);
    };

    // We only keep the place of a deleted group if it isn't the last one in the list.
    ASSERT_EQ(friend_number_, 0);
    ASSERT_EQ(new_group(), 1);
    ASSERT_TRUE(tox_group_leave(tox_, 0, nullptr, 0, nullptr));
    tox_iterate(tox_, nullptr);

    ASSERT_EQ(new_group(), 0);
    ASSERT_TRUE(tox_group_get_chat_id(tox_, 0, data_, nullptr));
    EXPECT_FALSE(accept());
    EXPECT_EQ(gc_get_group(tox_->m->group_handler, 0)->num_peers, 1);
}

TEST_F(GroupInviteAccepted, KeepsTheInvitedPeerUntilItsAddressIsKnown)
{
    // Record the invite the way tox_group_invite_friend does.
    chat_->saved_invites[0] = static_cast<int32_t>(friend_number_);

    const uint32_t peers_before = chat_->num_peers;
    accept();
    ASSERT_EQ(chat_->num_peers, peers_before + 1);

    for (int i = 0; i < 5; ++i) {
        tox_iterate(tox_, nullptr);
    }

    // The peer stays until do_handshakes can get the friend's IP address.
    ASSERT_EQ(chat_->num_peers, peers_before + 1);
    const GC_Connection *gconn = get_gc_connection(chat_, static_cast<int>(peers_before));
    ASSERT_NE(gconn, nullptr);
    EXPECT_FALSE(gconn->pending_delete);
    EXPECT_EQ(gconn->friend_number, static_cast<int>(friend_number_));
}

// We answer sync requests from a peer only once in 12 seconds.
class GroupNewPeer : public GroupHandshake {
protected:
    void SetUp() override
    {
        GroupHandshake::SetUp();
        // We pass no user data, which the Tox callback needs.
        gc_callback_peer_join(tox_->m, nullptr);
        alice_ = add_peer();
        bob_ = add_peer();
    }

    int add_peer()
    {
        uint8_t pk[ENC_PUBLIC_KEY_SIZE];
        random_bytes(rng(), pk, sizeof(pk));
        const int peer_number = peer_add(chat_, &sender_, pk);
        connection(peer_number).handshaked = true;
        return peer_number;
    }

    GC_Connection &connection(int peer_number)
    {
        GC_Connection *gconn = get_gc_connection(chat_, peer_number);
        if (gconn == nullptr) {
            std::abort();
        }
        return *gconn;
    }

    void receive(int from, const std::vector<uint8_t> &data, uint8_t packet_type)
    {
        EXPECT_TRUE(handle_gc_lossless_helper(
            tox_->m->group_handler, chat_, from, data.data(), data.size(), packet_type, nullptr));
    }

    void asks_for_peers(int peer_number) { receive(peer_number, {0, kGfPeers}, GP_SYNC_REQUEST); }

    void joins(int peer_number)
    {
        std::vector<uint8_t> info(sizeof(uint16_t) + MAX_GC_NICK_SIZE + 1);
        info[1] = 1;
        info[2] = 'a';
        receive(peer_number, info, GP_PEER_INFO_RESPONSE);
        EXPECT_TRUE(connection(peer_number).confirmed);
    }

    int count_sent(int to, uint8_t packet_type, const uint8_t *_Nullable pk)
    {
        const GC_Message_Array_Entry *queue = connection(to).send_array;
        if (queue == nullptr) {
            return 0;
        }
        return std::count_if(queue, queue + GCC_BUFFER_SIZE, [&](const auto &entry) {
            return entry.packet_type == packet_type
                && (pk == nullptr
                    || (entry.data_length > ENC_PUBLIC_KEY_SIZE
                        && std::memcmp(entry.data, pk, ENC_PUBLIC_KEY_SIZE) == 0));
        });
    }

    std::vector<uint8_t> announce_of_new_peer()
    {
        GC_Announce announce{};
        random_bytes(rng(), announce.peer_public_key, ENC_PUBLIC_KEY_SIZE);
        announce.ip_port_is_set = true;
        announce.ip_port = sender_;
        std::vector<uint8_t> data(GCA_ANNOUNCE_MAX_SIZE);
        const int length = gca_pack_announce(chat_->log, data.data(), data.size(), &announce);
        EXPECT_GT(length, 0);
        data.resize(std::max(length, 0));
        return data;
    }

    // Counts how many times we sent one peer to another.
    int times_sent(int peer_number, int to)
    {
        return count_sent(to, GP_SYNC_RESPONSE, connection(peer_number).addr.public_key.enc);
    }

    int alice_ = -1;
    int bob_ = -1;
};

TEST_F(GroupNewPeer, IsSentToAPeerThatJoinsAtTheSameTime)
{
    asks_for_peers(alice_);
    asks_for_peers(bob_);
    joins(bob_);
    EXPECT_EQ(times_sent(bob_, alice_), 1);
    joins(alice_);
    EXPECT_EQ(times_sent(alice_, bob_), 0);
}

TEST_F(GroupNewPeer, IsNotSentToPeersInItsPeerList)
{
    asks_for_peers(alice_);
    joins(alice_);
    asks_for_peers(bob_);
    EXPECT_EQ(times_sent(alice_, bob_), 1);
    joins(bob_);
    EXPECT_EQ(times_sent(bob_, alice_), 0);
}

TEST_F(GroupNewPeer, IsSentAfterJoiningThroughAnotherPeer)
{
    asks_for_peers(alice_);
    joins(alice_);
    joins(bob_);
    EXPECT_EQ(times_sent(bob_, alice_), 1);

    // Alice can ask us again now.
    const int carol = add_peer();
    connection(alice_).last_sync_response -= GC_PING_TIMEOUT;
    joins(carol);
    EXPECT_EQ(times_sent(carol, alice_), 0);
}

TEST_F(GroupNewPeer, IsNotSentToMembersWhenWeJoin)
{
    connection(alice_).pending_handshake_type = kHsPeerInfoExchange;
    connection(bob_).pending_handshake_type = kHsPeerInfoExchange;
    joins(alice_);
    asks_for_peers(alice_);
    joins(bob_);
    EXPECT_EQ(times_sent(bob_, alice_), 0);
}

// Alice only has a relay that nobody else can reach. Bob is a member and lets us in.
TEST_F(GroupNewPeer, IsIgnoredIfWeCantConnectToIt)
{
    GC_Announce announce{};
    random_bytes(rng(), announce.peer_public_key, ENC_PUBLIC_KEY_SIZE);
    announce.tcp_relays_count = 1;
    ASSERT_TRUE(addr_parse_ip("127.0.0.1", &announce.tcp_relays[0].ip_port.ip));
    announce.tcp_relays[0].ip_port.port = net_htons(33445);
    random_bytes(rng(), announce.tcp_relays[0].public_key, CRYPTO_PUBLIC_KEY_SIZE);
    std::vector<uint8_t> data(GCA_ANNOUNCE_MAX_SIZE);
    const int length = gca_pack_announce(chat_->log, data.data(), data.size(), &announce);
    ASSERT_GT(length, 0);
    data.resize(length);

    chat_->connection_state = CS_CONNECTING;
    connection(bob_).sync_requested = true;
    receive(bob_, data, GP_SYNC_RESPONSE);
    EXPECT_EQ(chat_->connection_state, CS_CONNECTED);
}

// Bob is a member. He lets us in and sends us three others.
TEST_F(GroupNewPeer, GetsOurInfoOnce)
{
    receive(bob_, {}, GP_INVITE_RESPONSE);
    for (int i = 0; i < 3; ++i) {
        receive(bob_, announce_of_new_peer(), GP_SYNC_RESPONSE);
    }
    tox_iterate(tox_, nullptr);
    EXPECT_EQ(count_sent(bob_, GP_PEER_INFO_RESPONSE, nullptr), 1);
    EXPECT_EQ(count_sent(bob_, GP_PEER_INFO_REQUEST, nullptr), 1);
}

// Bob comes back before he times out.
TEST_F(GroupNewPeer, GetsOurInfoAgainAfterARestart)
{
    connection(bob_).confirmed = true;
    receive(bob_, {}, GP_INVITE_RESPONSE);
    tox_iterate(tox_, nullptr);
    EXPECT_EQ(count_sent(bob_, GP_PEER_INFO_RESPONSE, nullptr), 1);
}

// We and Alice found each other before we got into the group. Bob is a member.
TEST_F(GroupNewPeer, ExchangesPeerInfoWhenAnotherPeerSendsIt)
{
    GC_Announce announce{};
    std::memcpy(
        announce.peer_public_key, connection(alice_).addr.public_key.enc, ENC_PUBLIC_KEY_SIZE);
    announce.ip_port_is_set = true;
    announce.ip_port = sender_;
    std::vector<uint8_t> data(GCA_ANNOUNCE_MAX_SIZE);
    const int length = gca_pack_announce(chat_->log, data.data(), data.size(), &announce);
    ASSERT_GT(length, 0);
    data.resize(length);

    connection(bob_).sync_requested = true;
    EXPECT_EQ(count_sent(alice_, GP_PEER_INFO_RESPONSE, nullptr), 0);
    receive(bob_, data, GP_SYNC_RESPONSE);
    EXPECT_EQ(count_sent(alice_, GP_PEER_INFO_RESPONSE, nullptr), 1);
    // Once is enough.
    receive(bob_, data, GP_SYNC_RESPONSE);
    EXPECT_EQ(count_sent(alice_, GP_PEER_INFO_RESPONSE, nullptr), 1);
}

TEST_F(GroupNewPeer, DeletesAllPendingPeersInOneIteration)
{
    ASSERT_EQ(chat_->num_peers, 3u);
    connection(alice_).pending_delete = true;
    connection(bob_).pending_delete = true;

    // First iteration arms delete_this_iteration on both peers.
    tox_iterate(tox_, nullptr);
    // Second iteration must delete both peers without skipping the swapped-in peer.
    tox_iterate(tox_, nullptr);
    EXPECT_EQ(chat_->num_peers, 1u);
}

TEST_F(GroupNewPeer, IsToldAboutTheOfflineMembersWeSawLast)
{
    constexpr int kOffline = GC_SYNC_RESPONSE_MAX_OFFLINE_PEERS + 2;
    chat_->shared_state.privacy_state = GI_PRIVATE;
    gc_callback_peer_exit(tox_->m, nullptr);
    std::vector<Extended_Public_Key> offline;
    for (int i = 0; i < kOffline; ++i) {
        const int peer_number = add_peer();
        joins(peer_number);
        offline.push_back(connection(peer_number).addr.public_key);
        connection(peer_number).pending_delete = true;
        tox_iterate(tox_, nullptr);
        tox_iterate(tox_, nullptr);
    }

    asks_for_peers(alice_);
    for (int i = 0; i < kOffline; ++i) {
        EXPECT_EQ(count_sent(alice_, GP_SYNC_RESPONSE, offline[i].enc), i < 2 ? 0 : 1) << i;
    }
}

// Bob could have made them up.
TEST_F(GroupNewPeer, IsNotToldAboutMembersWeNeverMet)
{
    chat_->shared_state.privacy_state = GI_PRIVATE;
    connection(bob_).sync_requested = true;
    for (int i = 0; i < 2 * GC_MAX_SAVED_PEERS_NEVER_MET; ++i) {
        receive(bob_, announce_of_new_peer(), GP_SYNC_RESPONSE);
    }
    EXPECT_EQ(std::count_if(std::begin(chat_->saved_peers), std::end(chat_->saved_peers),
                  [](const GC_SavedPeerInfo &peer) { return peer.never_met; }),
        GC_MAX_SAVED_PEERS_NEVER_MET);

    asks_for_peers(alice_);
    // An empty one.
    EXPECT_EQ(count_sent(alice_, GP_SYNC_RESPONSE, nullptr), 1);
}

TEST_F(GroupNewPeer, NeverMetEvictsOldestWhenFull)
{
    chat_->shared_state.privacy_state = GI_PRIVATE;
    chat_->shared_state.maxpeers = 50;
    connection(bob_).sync_requested = true;

    std::vector<std::array<uint8_t, ENC_PUBLIC_KEY_SIZE>> pks;
    for (int i = 0; i < GC_MAX_SAVED_PEERS_NEVER_MET + 1; ++i) {
        const std::vector<uint8_t> data = announce_of_new_peer();
        GC_Announce announce{};
        ASSERT_EQ(gca_unpack_announces_list(chat_->log, data.data(), data.size(), &announce, 1), 1);
        std::array<uint8_t, ENC_PUBLIC_KEY_SIZE> pk{};
        std::memcpy(pk.data(), announce.peer_public_key, ENC_PUBLIC_KEY_SIZE);
        pks.push_back(pk);
        receive(bob_, data, GP_SYNC_RESPONSE);
    }

    const auto is_saved_never_met = [&](const std::array<uint8_t, ENC_PUBLIC_KEY_SIZE> &pk) {
        return std::any_of(std::begin(chat_->saved_peers), std::end(chat_->saved_peers),
            [&](const GC_SavedPeerInfo &peer) {
                return peer.never_met && pk_equal(peer.public_key, pk.data());
            });
    };

    EXPECT_EQ(std::count_if(std::begin(chat_->saved_peers), std::end(chat_->saved_peers),
                  [](const GC_SavedPeerInfo &peer) { return peer.never_met; }),
        GC_MAX_SAVED_PEERS_NEVER_MET);
    // The 21st announce must be saved and the 1st (oldest) announce evicted.
    EXPECT_FALSE(is_saved_never_met(pks.front()));
    EXPECT_TRUE(is_saved_never_met(pks.back()));
}

TEST_F(GroupNewPeer, RepeatedGossipDoesNotRefreshDeadNeverMetPeer)
{
    chat_->shared_state.privacy_state = GI_PRIVATE;
    chat_->shared_state.maxpeers = 50;
    connection(bob_).sync_requested = true;

    const std::vector<uint8_t> dead_announce = announce_of_new_peer();
    GC_Announce parsed{};
    ASSERT_EQ(gca_unpack_announces_list(
                  chat_->log, dead_announce.data(), dead_announce.size(), &parsed, 1),
        1);
    std::array<uint8_t, ENC_PUBLIC_KEY_SIZE> dead_pk{};
    std::memcpy(dead_pk.data(), parsed.peer_public_key, ENC_PUBLIC_KEY_SIZE);

    receive(bob_, dead_announce, GP_SYNC_RESPONSE);

    const auto find_saved = [&](const uint8_t *pk) -> GC_SavedPeerInfo * {
        for (GC_SavedPeerInfo &peer : chat_->saved_peers) {
            if (peer.never_met && pk_equal(peer.public_key, pk)) {
                return &peer;
            }
        }
        return nullptr;
    };

    GC_SavedPeerInfo *dead_saved = find_saved(dead_pk.data());
    ASSERT_NE(dead_saved, nullptr);
    const uint64_t initial_order = dead_saved->never_met_order;

    // Remove the unconfirmed peer so repeated gossip re-enters add_gc_peer_never_met,
    // and record failed reconnect tries on the saved never-met entry.
    chat_->last_never_met_try = mono_time_get(chat_->mono_time);
    const int dead_peer_num = get_peer_number_of_enc_pk(chat_, dead_pk.data(), false);
    ASSERT_GT(dead_peer_num, 0);
    connection(dead_peer_num).pending_delete = true;
    tox_iterate(tox_, nullptr);
    tox_iterate(tox_, nullptr);
    ASSERT_EQ(get_peer_number_of_enc_pk(chat_, dead_pk.data(), false), -1);

    dead_saved = find_saved(dead_pk.data());
    ASSERT_NE(dead_saved, nullptr);
    dead_saved->never_met_tries = 5;

    // Advance never_met_seq via another peer, then gossip the dead peer again.
    receive(bob_, announce_of_new_peer(), GP_SYNC_RESPONSE);
    receive(bob_, dead_announce, GP_SYNC_RESPONSE);

    dead_saved = find_saved(dead_pk.data());
    ASSERT_NE(dead_saved, nullptr);
    EXPECT_EQ(dead_saved->never_met_order, initial_order);
    EXPECT_EQ(dead_saved->never_met_tries, 5u);

    // Fill the remaining never-met slots plus one extra; the dead peer must be evicted.
    for (int i = 0; i < GC_MAX_SAVED_PEERS_NEVER_MET - 1; ++i) {
        receive(bob_, announce_of_new_peer(), GP_SYNC_RESPONSE);
    }
    EXPECT_EQ(find_saved(dead_pk.data()), nullptr);
}

TEST_F(GroupNewPeer, OnlinePeersDoNotCrowdOutOfflinePeersInNeverMet)
{
    chat_->shared_state.privacy_state = GI_PRIVATE;
    chat_->shared_state.maxpeers = 50;
    gc_callback_peer_exit(tox_->m, nullptr);

    // Create 20 online confirmed peers and 2 offline met peers on the sender.
    std::vector<std::array<uint8_t, ENC_PUBLIC_KEY_SIZE>> online_pks;
    for (int i = 0; i < GC_MAX_SAVED_PEERS_NEVER_MET; ++i) {
        const int peer_number = add_peer();
        joins(peer_number);
        std::array<uint8_t, ENC_PUBLIC_KEY_SIZE> pk{};
        std::memcpy(pk.data(), connection(peer_number).addr.public_key.enc, ENC_PUBLIC_KEY_SIZE);
        online_pks.push_back(pk);
    }

    std::vector<std::array<uint8_t, ENC_PUBLIC_KEY_SIZE>> offline_pks;
    for (int i = 0; i < 2; ++i) {
        const int peer_number = add_peer();
        joins(peer_number);
        std::array<uint8_t, ENC_PUBLIC_KEY_SIZE> pk{};
        std::memcpy(pk.data(), connection(peer_number).addr.public_key.enc, ENC_PUBLIC_KEY_SIZE);
        offline_pks.push_back(pk);
        connection(peer_number).pending_delete = true;
        tox_iterate(tox_, nullptr);
        tox_iterate(tox_, nullptr);
    }

    // Collect all GP_SYNC_RESPONSE payloads in send order.
    const uint64_t start_id = connection(alice_).send_message_id;
    asks_for_peers(alice_);
    const uint64_t end_id = connection(alice_).send_message_id;
    std::vector<std::vector<uint8_t>> sync_packets;
    for (uint64_t id = start_id; id < end_id; ++id) {
        const GC_Message_Array_Entry &entry = connection(alice_).send_array[id % GCC_BUFFER_SIZE];
        if (entry.packet_type == GP_SYNC_RESPONSE && entry.data != nullptr) {
            sync_packets.emplace_back(entry.data, entry.data + entry.data_length);
        }
    }
    ASSERT_GE(sync_packets.size(), static_cast<size_t>(GC_MAX_SAVED_PEERS_NEVER_MET + 2));

    // Deliver those exact sync responses to a fresh receiver private group.
    const uint32_t recv_group = tox_group_new(tox_, TOX_GROUP_PRIVACY_STATE_PRIVATE,
        reinterpret_cast<const uint8_t *>("r"), 1, reinterpret_cast<const uint8_t *>("r"), 1,
        nullptr);
    ASSERT_NE(recv_group, UINT32_MAX);
    GC_Chat *recv_chat = gc_get_group(tox_->m->group_handler, recv_group);
    ASSERT_NE(recv_chat, nullptr);
    recv_chat->shared_state.maxpeers = 50;

    uint8_t sender_pk[ENC_PUBLIC_KEY_SIZE];
    random_bytes(rng(), sender_pk, sizeof(sender_pk));
    const int sender_num = peer_add(recv_chat, &sender_, sender_pk);
    ASSERT_GT(sender_num, 0);
    GC_Connection *sender_conn = get_gc_connection(recv_chat, sender_num);
    ASSERT_NE(sender_conn, nullptr);
    sender_conn->handshaked = true;
    sender_conn->sync_requested = true;

    for (const auto &pkt : sync_packets) {
        ASSERT_TRUE(handle_gc_lossless_helper(tox_->m->group_handler, recv_chat, sender_num,
            pkt.data(), pkt.size(), GP_SYNC_RESPONSE, nullptr));
    }

    // Both offline peers must be preserved in saved_peers as never_met despite the 20 online peers.
    for (const auto &pk : offline_pks) {
        const bool found = std::any_of(std::begin(recv_chat->saved_peers),
            std::end(recv_chat->saved_peers), [&](const GC_SavedPeerInfo &peer) {
                return peer.never_met && pk_equal(peer.public_key, pk.data());
            });
        EXPECT_TRUE(found);
    }
}

// Other clients must be able to compute the same hash.
TEST_F(GroupNewPeer, GetsASettingsProofForAWrongPassword)
{
    const auto packets = std::make_shared<std::vector<std::vector<uint8_t>>>();
    env_.simulation().net().add_observer([packets](const tox::test::Packet &p) {
        if (p.data[0] == NET_PACKET_GC_LOSSY) {
            packets->push_back(p.data);
        }
    });

    std::memset(chat_->shared_state_sig, 1, SIGNATURE_SIZE);
    std::memset(chat_->self_public_key.enc, 2, ENC_PUBLIC_KEY_SIZE);
    std::memset(connection(bob_).addr.public_key.enc, 3, ENC_PUBLIC_KEY_SIZE);
    chat_->shared_state.version = 258;
    chat_->shared_state.password_length = 1;
    chat_->signed_state = chat_->shared_state;
    const std::vector<uint8_t> request(sizeof(uint16_t) + MAX_GC_PASSWORD_SIZE);
    EXPECT_FALSE(handle_gc_lossless_helper(tox_->m->group_handler, chat_, bob_, request.data(),
        request.size(), GP_INVITE_REQUEST, nullptr));
    ASSERT_FALSE(packets->empty());

    const uint8_t *nonce = packets->front().data() + 1 + ENC_PUBLIC_KEY_SIZE;
    const uint8_t *encrypted = nonce + CRYPTO_NONCE_SIZE;
    const size_t length = packets->front().size() - (encrypted - packets->front().data());
    std::vector<uint8_t> plain(length - CRYPTO_MAC_SIZE);
    ASSERT_EQ(decrypt_data_symmetric(&host_->c_memory, connection(bob_).session_keys->shared_key,
                  nonce, encrypted, length, plain.data()),
        static_cast<int>(plain.size()));
    // Skip the padding.
    plain.erase(plain.begin(), std::find(plain.begin(), plain.end(), GP_SETTINGS_PROOF));
    EXPECT_EQ(plain,
        (std::vector<uint8_t>{GP_SETTINGS_PROOF, 0, 0, 1, 2, 0xb7, 0xcb, 0xd1, 0xfa, 0x0f, 0x3b,
            0xd5, 0x28, 0x50, 0x65, 0x2f, 0x05, 0x50, 0xb1, 0xb1, 0x64, 0x0e, 0x71, 0x5f, 0x2d,
            0xca, 0x69, 0x82, 0x1d, 0xb9, 0xd4, 0x06, 0x9b, 0xdd, 0x8b, 0x43, 0x69}));
}

TEST_F(GroupNewPeer, DoesNotSendSettingsProofWithUnconfirmedPassword)
{
    const auto packets = std::make_shared<std::vector<std::vector<uint8_t>>>();
    env_.simulation().net().add_observer([packets](const tox::test::Packet &p) {
        if (p.data[0] == NET_PACKET_GC_LOSSY) {
            packets->push_back(p.data);
        }
    });

    chat_->shared_state.version = 5;
    chat_->shared_state.password_length = 3;
    std::memcpy(chat_->shared_state.password, "new", 3);
    chat_->signed_state = GC_SharedState{};

    const std::vector<uint8_t> request(sizeof(uint16_t) + MAX_GC_PASSWORD_SIZE);
    EXPECT_FALSE(handle_gc_lossless_helper(tox_->m->group_handler, chat_, bob_, request.data(),
        request.size(), GP_INVITE_REQUEST, nullptr));

    // Only GP_INVITE_RESPONSE_REJECT should be sent (no GP_SETTINGS_PROOF).
    EXPECT_EQ(packets->size(), 1u);
}

TEST_F(GroupNewPeer, LoopbackTcpRelayDoesNotWipeValidRelay)
{
    joins(bob_);
    GC_Connection &bob_conn = connection(bob_);
    ASSERT_TRUE(bob_conn.confirmed);

    Node_format valid_relay{};
    valid_relay.transport = TRANSPORT_TCP;
    ASSERT_TRUE(addr_parse_ip("10.1.2.3", &valid_relay.ip_port.ip));
    valid_relay.ip_port.port = net_htons(443);
    random_bytes(rng(), valid_relay.public_key, CRYPTO_PUBLIC_KEY_SIZE);

    std::vector<uint8_t> valid_data(PACKED_NODE_SIZE_IP6);
    const int valid_len
        = pack_nodes(chat_->log, valid_data.data(), valid_data.size(), &valid_relay, 1);
    ASSERT_GT(valid_len, 0);
    valid_data.resize(valid_len);

    ASSERT_TRUE(handle_gc_lossless_helper(tox_->m->group_handler, chat_, bob_, valid_data.data(),
        valid_data.size(), GP_TCP_RELAYS, nullptr));
    ASSERT_EQ(bob_conn.tcp_relays_count, 1u);
    ASSERT_TRUE(ip_equal(&bob_conn.connected_tcp_relays[0].ip_port.ip, &valid_relay.ip_port.ip));

    Node_format loopback_relay{};
    loopback_relay.transport = TRANSPORT_TCP;
    ASSERT_TRUE(addr_parse_ip("127.0.0.1", &loopback_relay.ip_port.ip));
    loopback_relay.ip_port.port = net_htons(443);
    random_bytes(rng(), loopback_relay.public_key, CRYPTO_PUBLIC_KEY_SIZE);

    std::vector<uint8_t> loopback_data(PACKED_NODE_SIZE_IP6);
    const int loopback_len
        = pack_nodes(chat_->log, loopback_data.data(), loopback_data.size(), &loopback_relay, 1);
    ASSERT_GT(loopback_len, 0);
    loopback_data.resize(loopback_len);

    EXPECT_FALSE(handle_gc_lossless_helper(tox_->m->group_handler, chat_, bob_,
        loopback_data.data(), loopback_data.size(), GP_TCP_RELAYS, nullptr));
    EXPECT_EQ(bob_conn.tcp_relays_count, 1u);
    EXPECT_TRUE(ip_equal(&bob_conn.connected_tcp_relays[0].ip_port.ip, &valid_relay.ip_port.ip));
}

TEST_F(GroupNewPeer, UnconfirmedPeerTcpRelaysAreIgnored)
{
    GC_Connection &bob_conn = connection(bob_);
    ASSERT_FALSE(bob_conn.confirmed);

    Node_format relay{};
    relay.transport = TRANSPORT_TCP;
    ASSERT_TRUE(addr_parse_ip("10.1.2.4", &relay.ip_port.ip));
    relay.ip_port.port = net_htons(443);
    random_bytes(rng(), relay.public_key, CRYPTO_PUBLIC_KEY_SIZE);

    std::vector<uint8_t> data(PACKED_NODE_SIZE_IP6);
    const int len = pack_nodes(chat_->log, data.data(), data.size(), &relay, 1);
    ASSERT_GT(len, 0);
    data.resize(len);

    EXPECT_TRUE(handle_gc_lossless_helper(
        tox_->m->group_handler, chat_, bob_, data.data(), data.size(), GP_TCP_RELAYS, nullptr));
    EXPECT_EQ(bob_conn.tcp_relays_count, 0u);
    for (const GC_SavedPeerInfo &saved : chat_->saved_peers) {
        EXPECT_FALSE(pk_equal(saved.public_key, bob_conn.addr.public_key.enc));
    }
}

TEST_F(GroupNewPeer, RefreshSavedPeersPreservesMruOrder)
{
    gc_callback_peer_exit(tox_->m, nullptr);

    // Fill saved_peers with dummy offline entries, then add two online confirmed peers.
    for (uint16_t i = 0; i < GC_MAX_SAVED_PEERS; ++i) {
        chat_->saved_peers[i].ip_port = sender_;
        random_bytes(rng(), chat_->saved_peers[i].public_key, ENC_PUBLIC_KEY_SIZE);
    }

    joins(alice_);
    joins(bob_);
    // Make sure bob_ is not in saved_peers and alice_ is at saved_peers[0].
    for (uint16_t i = 0; i < GC_MAX_SAVED_PEERS; ++i) {
        if (pk_equal(chat_->saved_peers[i].public_key, connection(bob_).addr.public_key.enc)) {
            random_bytes(rng(), chat_->saved_peers[i].public_key, ENC_PUBLIC_KEY_SIZE);
        }
    }

    uint8_t bob_pk[ENC_PUBLIC_KEY_SIZE];
    std::memcpy(bob_pk, connection(bob_).addr.public_key.enc, ENC_PUBLIC_KEY_SIZE);

    // Alice exits; refresh_gc_saved_peers should promote online Bob to MRU index 0.
    connection(alice_).pending_delete = true;
    tox_iterate(tox_, nullptr);
    tox_iterate(tox_, nullptr);

    EXPECT_TRUE(pk_equal(chat_->saved_peers[0].public_key, bob_pk));
}

TEST_F(GroupNewPeer, ShorterLocalPasswordZeroesOldBytes)
{
    uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
    ASSERT_TRUE(tox_group_get_chat_id(tox_, 0, chat_id, nullptr));
    const uint8_t name[] = "self";
    const uint8_t long_pw[] = "long_secret_password";
    ASSERT_EQ(tox_group_join(
                  tox_, chat_id, name, sizeof(name) - 1, long_pw, sizeof(long_pw) - 1, nullptr),
        0u);
    ASSERT_EQ(chat_->shared_state.password_length, sizeof(long_pw) - 1);

    const uint8_t short_pw[] = "ab";
    ASSERT_EQ(tox_group_join(
                  tox_, chat_id, name, sizeof(name) - 1, short_pw, sizeof(short_pw) - 1, nullptr),
        0u);
    EXPECT_EQ(chat_->shared_state.password_length, sizeof(short_pw) - 1);
    for (size_t i = sizeof(short_pw) - 1; i < MAX_GC_PASSWORD_SIZE; ++i) {
        EXPECT_EQ(chat_->shared_state.password[i], 0u) << "non-zero byte at index " << i;
    }
}

// The password was removed, but Alice doesn't know it yet.
TEST_F(GroupNewPeer, DoesNotHaveTheOldPasswordAsItsName)
{
    const std::string password = "secret";
    const std::string name = "Alice";
    std::vector<uint8_t> info(sizeof(uint16_t) + MAX_GC_PASSWORD_SIZE);
    info[1] = password.size();
    std::copy(password.begin(), password.end(), info.begin() + sizeof(uint16_t));
    const size_t name_start = info.size() + sizeof(uint16_t);
    info.resize(name_start + MAX_GC_NICK_SIZE + 1);
    info[name_start - 1] = name.size();
    std::copy(name.begin(), name.end(), info.begin() + name_start);
    receive(alice_, info, GP_PEER_INFO_RESPONSE);

    const GC_Peer &alice = chat_->peers[alice_];
    EXPECT_EQ(std::string(alice.nick, alice.nick + alice.nick_length), name);
}

class GroupSyncFlood : public GroupHandshake {
protected:
    void SetUp() override
    {
        GroupHandshake::SetUp();

        // Anyone can complete the handshake in a public chat.
        uint8_t peer_pk[ENC_PUBLIC_KEY_SIZE];
        random_bytes(rng(), peer_pk, sizeof(peer_pk));
        peer_number_ = peer_add(chat_, nullptr, peer_pk);
        ASSERT_GT(peer_number_, 0);
    }

    // Sends sync responses from the peer, each announcing a new peer.
    void send_sync_responses(int count)
    {
        for (int i = 0; i < count; ++i) {
            GC_Announce announce{};
            random_bytes(rng(), announce.peer_public_key, ENC_PUBLIC_KEY_SIZE);
            announce.ip_port_is_set = true;
            announce.ip_port.ip.type = IP_TYPE_V4;
            announce.ip_port.ip.value.v4 = get_ip4_loopback();
            announce.ip_port.port = net_htons(33445);

            uint8_t data[GCA_ANNOUNCE_MAX_SIZE];
            const int len = gca_pack_announce(chat_->log, data, sizeof(data), &announce);
            ASSERT_GT(len, 0);

            handle_gc_lossless_helper(
                tox_->m->group_handler, chat_, peer_number_, data, len, GP_SYNC_RESPONSE, nullptr);
        }
    }

    int peer_number_ = -1;
};

TEST_F(GroupSyncFlood, IgnoresSyncResponsesItDidNotRequest)
{
    const uint32_t peers_before = chat_->num_peers;
    send_sync_responses(256);
    EXPECT_EQ(chat_->num_peers, peers_before);
}

TEST_F(GroupSyncFlood, AcceptsAtMostThePeerLimitForOneRequest)
{
    GC_Connection *gconn = get_gc_connection(chat_, peer_number_);
    ASSERT_NE(gconn, nullptr);
    // We only ask confirmed peers to sync.
    gconn->confirmed = true;
    gconn->sync_requested = true;

    const uint32_t peers_before = chat_->num_peers;
    send_sync_responses(256);
    EXPECT_EQ(chat_->num_peers - peers_before, chat_->shared_state.maxpeers);
}

TEST_F(GroupSyncFlood, PrivateGroupAcceptsOnlinePlusOfflineSyncResponses)
{
    chat_->shared_state.privacy_state = GI_PRIVATE;
    chat_->shared_state.maxpeers = 4;

    GC_Connection *gconn = get_gc_connection(chat_, peer_number_);
    ASSERT_NE(gconn, nullptr);
    gconn->confirmed = true;
    gconn->sync_requested = true;

    const uint32_t peers_before = chat_->num_peers;
    send_sync_responses(2 + 3);
    EXPECT_EQ(chat_->num_peers - peers_before, 5u);
}

TEST_F(GroupHandshake, CanJoinAGroupAgainRightAfterLeavingItWhileDisconnected)
{
    uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
    ASSERT_TRUE(tox_group_get_chat_id(tox_, chat_->group_number, chat_id, nullptr));
    ASSERT_TRUE(tox_group_disconnect(tox_, chat_->group_number, nullptr));

    ASSERT_TRUE(tox_group_leave(tox_, chat_->group_number, nullptr, 0, nullptr));
    EXPECT_EQ(gc_get_group_by_public_key(tox_->m->group_handler, chat_id), nullptr);

    const uint8_t name[] = "host";
    Tox_Err_Group_Join err;
    const uint32_t group_number
        = tox_group_join(tox_, chat_id, name, sizeof(name) - 1, nullptr, 0, &err);
    ASSERT_EQ(err, TOX_ERR_GROUP_JOIN_OK);

    for (int i = 0; i < 5; ++i) {
        tox_iterate(tox_, nullptr);
    }

    // We didn't get back the group we left, and the new one is still there.
    const GC_Chat *chat = gc_get_group_by_public_key(tox_->m->group_handler, chat_id);
    ASSERT_NE(chat, nullptr);
    EXPECT_EQ(chat->group_number, group_number);
    EXPECT_NE(gc_get_self_role(chat), GR_FOUNDER);
}

// Alice has a group. Bob can't join it on the first try.
class GroupJoinRetry : public ::testing::Test {
protected:
    struct Client {
        std::unique_ptr<tox::test::SimulatedNode> node;
        tox::test::SimulatedNode::ToxPtr tox;
        std::vector<uint8_t> saved;
        std::vector<uint8_t> invite;
        int joined = 0;
        int refused = 0;
    };

    void SetUp() override
    {
        sim_.net().add_filter([this](const tox::test::Packet &p) {
            return !drop_group_packets_ || p.is_tcp || p.data.empty()
                || p.data[0] < NET_PACKET_GC_HANDSHAKE || p.data[0] > NET_PACKET_GC_LOSSY;
        });
        for (Client *client : {&dht_, &alice_, &bob_}) {
            client->node = sim_.create_node();
            start(*client);
        }
        befriend(alice_, bob_);
        befriend(bob_, alice_);
        ASSERT_TRUE(run_until([this]() { return connected(alice_) && connected(bob_); }));
    }

    // Create a client and load the data we saved before.
    void start(Client &client)
    {
        std::unique_ptr<Tox_Options, decltype(&tox_options_free)> opts(
            tox_options_new(nullptr), tox_options_free);
        tox_options_set_ipv6_enabled(opts.get(), false);
        tox_options_set_local_discovery_enabled(opts.get(), false);
        tox_options_set_experimental_groups_persistence(opts.get(), true);
        if (!client.saved.empty()) {
            tox_options_set_savedata_type(opts.get(), TOX_SAVEDATA_TYPE_TOX_SAVE);
            tox_options_set_savedata_data(opts.get(), client.saved.data(), client.saved.size());
        }
        client.tox = client.node->create_tox(opts.get());
        ASSERT_NE(client.tox, nullptr);

        uint8_t dht_id[TOX_PUBLIC_KEY_SIZE];
        tox_self_get_dht_id(dht_.tox.get(), dht_id);
        char ip[TOX_INET_ADDRSTRLEN];
        ip_parse_addr(&dht_.node->ip, ip, sizeof(ip));
        tox_bootstrap(
            client.tox.get(), ip, tox_self_get_udp_port(dht_.tox.get(), nullptr), dht_id, nullptr);

        tox_callback_group_invite(client.tox.get(),
            [](Tox *, uint32_t, const uint8_t *data, size_t length, const uint8_t *, size_t,
                void *self) { static_cast<Client *>(self)->invite.assign(data, data + length); });
        tox_callback_group_self_join(client.tox.get(),
            [](Tox *, uint32_t, void *self) { ++static_cast<Client *>(self)->joined; });
        tox_callback_group_join_fail(
            client.tox.get(), [](Tox *, uint32_t, Tox_Group_Join_Fail, void *self) {
                ++static_cast<Client *>(self)->refused;
            });
    }

    static void stop(Client &client)
    {
        client.saved.resize(tox_get_savedata_size(client.tox.get()));
        tox_get_savedata(client.tox.get(), client.saved.data());
        client.tox.reset();
    }

    static void befriend(const Client &from, const Client &to)
    {
        uint8_t public_key[TOX_PUBLIC_KEY_SIZE];
        tox_self_get_public_key(to.tox.get(), public_key);
        tox_friend_add_norequest(from.tox.get(), public_key, nullptr);
    }

    static bool connected(const Client &client)
    {
        return tox_friend_get_connection_status(client.tox.get(), 0, nullptr)
            != TOX_CONNECTION_NONE;
    }

    bool run_until(const std::function<bool()> &condition, uint64_t timeout_ms = 60000)
    {
        sim_.run_until(
            [&]() {
                for (Client *client : {&dht_, &alice_, &bob_}) {
                    if (client->tox != nullptr && client != asleep_) {
                        tox_iterate(client->tox.get(), client);
                    }
                }
                return condition();
            },
            timeout_ms);
        return condition();
    }

    void run_for(uint64_t ms)
    {
        run_until([]() { return false; }, ms);
    }

    uint32_t new_group(Tox_Group_Privacy_State privacy_state)
    {
        return tox_group_new(
            alice_.tox.get(), privacy_state, kName, sizeof(kName), kName, sizeof(kName), nullptr);
    }

    void invite_bob(uint32_t group_number)
    {
        bob_.invite.clear();
        ASSERT_TRUE(tox_group_invite_friend(alice_.tox.get(), group_number, 0, nullptr));
        ASSERT_TRUE(run_until([this]() { return !bob_.invite.empty(); }))
            << "Bob didn't get the invite";
    }

    void accept_invite(const std::string &password)
    {
        Tox_Err_Group_Invite_Accept err;
        tox_group_invite_accept(bob_.tox.get(), 0, bob_.invite.data(), bob_.invite.size(), kName,
            sizeof(kName), reinterpret_cast<const uint8_t *>(password.data()), password.size(),
            &err);
        ASSERT_EQ(err, TOX_ERR_GROUP_INVITE_ACCEPT_OK);
    }

    static constexpr uint8_t kName[] = {'t', 'e', 's', 't'};
    bool drop_group_packets_ = false;
    const Client *asleep_ = nullptr;
    tox::test::Simulation sim_{1};
    Client dht_;
    Client alice_;
    Client bob_;
};

TEST_F(GroupJoinRetry, StaysInAGroupWhereNobodyWasOnline)
{
    const uint32_t group_number = new_group(TOX_GROUP_PRIVACY_STATE_PUBLIC);
    uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
    ASSERT_TRUE(tox_group_get_chat_id(alice_.tox.get(), group_number, chat_id, nullptr));
    stop(alice_);

    Tox_Err_Group_Join err;
    tox_group_join(bob_.tox.get(), chat_id, kName, sizeof(kName), nullptr, 0, &err);
    ASSERT_EQ(err, TOX_ERR_GROUP_JOIN_OK);
    run_for(20000);
    stop(bob_);
    start(bob_);
    EXPECT_EQ(tox_group_get_group_list_size(bob_.tox.get()), 1);

    start(alice_);
    EXPECT_TRUE(run_until([this]() { return bob_.joined > 0; }));
}

TEST_F(GroupJoinRetry, ConnectsToTheInviterLater)
{
    invite_bob(new_group(TOX_GROUP_PRIVACY_STATE_PRIVATE));
    drop_group_packets_ = true;
    accept_invite("");
    run_for(2 * GC_UNCONFIRMED_PEER_TIMEOUT * 1000);
    ASSERT_EQ(bob_.joined, 0);
    stop(bob_);
    start(bob_);

    // Nobody else may know about the group, so Bob doesn't look for it in the DHT.
    const GC_Chat *chat = gc_get_group(bob_.tox->m->group_handler, 0);
    ASSERT_NE(chat, nullptr);
    EXPECT_EQ(chat->friend_connection_id, -1);

    drop_group_packets_ = false;
    EXPECT_TRUE(run_until([this]() { return bob_.joined > 0; }));
}

TEST_F(GroupJoinRetry, ConnectsToAnInviterWhoAnswersLate)
{
    invite_bob(new_group(TOX_GROUP_PRIVACY_STATE_PRIVATE));
    asleep_ = &alice_;
    accept_invite("");
    run_for((GC_UNCONFIRMED_PEER_TIMEOUT + 5) * 1000);

    asleep_ = nullptr;
    EXPECT_TRUE(run_until([this]() { return bob_.joined > 0; }));
}

TEST_F(GroupJoinRetry, IgnoresAnswersFromFriendsWhoDidNotInviteUs)
{
    befriend(bob_, dht_);
    invite_bob(new_group(TOX_GROUP_PRIVACY_STATE_PRIVATE));
    asleep_ = &alice_;
    accept_invite("");
    run_for((GC_UNCONFIRMED_PEER_TIMEOUT + 5) * 1000);

    const GC_Session *c = bob_.tox->m->group_handler;
    std::vector<uint8_t> answer(TOX_GROUP_CHAT_ID_SIZE + ENC_PUBLIC_KEY_SIZE, 1);
    ASSERT_TRUE(tox_group_get_chat_id(bob_.tox.get(), 0, answer.data(), nullptr));
    EXPECT_EQ(handle_gc_invite_confirmed_packet(c, 1, answer.data(), answer.size()), -3);
}

TEST_F(GroupJoinRetry, AcceptsAnInviteAgainAfterAWrongPassword)
{
    const uint32_t group_number = new_group(TOX_GROUP_PRIVACY_STATE_PRIVATE);
    ASSERT_TRUE(
        tox_group_set_password(alice_.tox.get(), group_number, kName, sizeof(kName), nullptr));
    invite_bob(group_number);
    accept_invite("");
    ASSERT_TRUE(run_until([this]() { return bob_.refused > 0; }));

    invite_bob(group_number);
    accept_invite("test");
    EXPECT_TRUE(run_until([this]() { return bob_.joined > 0; }));
    EXPECT_EQ(tox_group_get_group_list_size(bob_.tox.get()), 1);
}

TEST(GcGroupLoad, LeavesNoGroupWhenTheSavedStateIsCutShort)
{
    tox::test::Simulation sim{1};
    const auto node = sim.create_node();
    Tox *tox = node->create_tox().release();
    ASSERT_NE(tox, nullptr);

    const uint8_t group_name[] = "saved";
    const uint8_t self_name[] = "host";
    Tox_Err_Group_New gerr;
    const uint32_t group_number = tox_group_new(tox, TOX_GROUP_PRIVACY_STATE_PRIVATE, group_name,
        sizeof(group_name) - 1, self_name, sizeof(self_name) - 1, &gerr);
    ASSERT_EQ(gerr, TOX_ERR_GROUP_NEW_OK);

    GC_Session *c = tox->m->group_handler;
    const GC_Chat *chat = gc_get_group(c, group_number);
    ASSERT_NE(chat, nullptr);

    bin_pack_cb *save = [](const void *obj, const Logger *logger, Bin_Pack *bp) {
        gc_group_save(static_cast<const GC_Chat *>(obj), bp);
        return true;
    };
    bin_unpack_cb *load = [](void *obj, Bin_Unpack *bu) {
        return gc_group_load(static_cast<GC_Session *>(obj), bu) >= 0;
    };
    const uint32_t size = bin_pack_obj_size(save, chat, chat->log);
    std::vector<uint8_t> saved(size);
    ASSERT_TRUE(bin_pack_obj(save, chat, chat->log, saved.data(), size));

    const uint32_t groups = gc_count_groups(c);
    // Loading may move `c->chats`, and `chat` with it.
    const Memory *mem = chat->mem;

    // Cut the saved state off halfway, and again in the saved peers, which are
    // loaded last.
    for (const uint32_t length : {size / 2, size - 2}) {
        EXPECT_FALSE(bin_unpack_obj(mem, load, c, saved.data(), length));
        EXPECT_EQ(gc_count_groups(c), groups);
    }

    tox_kill(tox);
}

// Restart after setting a shorter password.
class GroupShorterPassword : public ::testing::Test {
protected:
    static constexpr uint8_t kName[] = {'t', 'e', 's', 't'};
    static constexpr uint8_t kOldPassword[] = {'o', 'l', 'd', 'p', 'a', 's', 's'};
    static constexpr uint8_t kNewPassword[] = {'n', 'e', 'w'};

    void SetUp() override
    {
        tox_options_set_ipv6_enabled(opts_.get(), false);
        tox_options_set_local_discovery_enabled(opts_.get(), false);
        tox_options_set_experimental_groups_persistence(opts_.get(), true);
        alice_ = alice_node_->create_tox(opts_.get());
        ASSERT_NE(alice_, nullptr);
        tox_group_new(alice_.get(), TOX_GROUP_PRIVACY_STATE_PRIVATE, kName, sizeof(kName), kName,
            sizeof(kName), nullptr);
        tox_group_set_password(alice_.get(), 0, kOldPassword, sizeof(kOldPassword), nullptr);
        ASSERT_TRUE(
            tox_group_set_password(alice_.get(), 0, kNewPassword, sizeof(kNewPassword), nullptr));
    }

    GC_SharedState &state()
    {
        GC_Chat *chat = gc_get_group(alice_->m->group_handler, 0);
        if (chat == nullptr) {
            std::abort();
        }
        return chat->shared_state;
    }

    void restart()
    {
        std::vector<uint8_t> saved(tox_get_savedata_size(alice_.get()));
        tox_get_savedata(alice_.get(), saved.data());
        tox_options_set_savedata_type(opts_.get(), TOX_SAVEDATA_TYPE_TOX_SAVE);
        tox_options_set_savedata_data(opts_.get(), saved.data(), saved.size());
        alice_ = alice_node_->create_tox(opts_.get());
        ASSERT_NE(alice_, nullptr);
    }

    bool lets_bob_in()
    {
        const auto bob_node = sim_.create_node();
        const auto bob = bob_node->create_tox();
        tox::test::connect_friends(sim_, *alice_node_, alice_.get(), *bob_node, bob.get());
        tox_callback_group_invite(bob.get(),
            [](Tox *tox, uint32_t friend_number, const uint8_t *data, size_t length,
                const uint8_t *, size_t, void *) {
                tox_group_invite_accept(tox, friend_number, data, length, kName, sizeof(kName),
                    kNewPassword, sizeof(kNewPassword), nullptr);
            });
        tox_callback_group_self_join(bob.get(),
            [](Tox *, uint32_t, void *user_data) { *static_cast<bool *>(user_data) = true; });
        tox_group_invite_friend(alice_.get(), 0, 0, nullptr);

        bool joined = false;
        sim_.run_until(
            [&]() {
                tox_iterate(alice_.get(), nullptr);
                tox_iterate(bob.get(), &joined);
                return joined;
            },
            30000);
        return joined;
    }

    std::unique_ptr<Tox_Options, decltype(&tox_options_free)> opts_{
        tox_options_new(nullptr), tox_options_free};
    tox::test::Simulation sim_{1};
    std::unique_ptr<tox::test::SimulatedNode> alice_node_ = sim_.create_node();
    tox::test::SimulatedNode::ToxPtr alice_;
};

TEST_F(GroupShorterPassword, KeepsTheSignature)
{
    const uint32_t version = state().version;
    restart();
    EXPECT_EQ(state().version, version);
    EXPECT_TRUE(lets_bob_in());
}

// Older versions signed the end of the old password as well.
TEST_F(GroupShorterPassword, IsSignedAgainAfterAnUpdate)
{
    memcpy(state().password + sizeof(kNewPassword), kOldPassword + sizeof(kNewPassword),
        sizeof(kOldPassword) - sizeof(kNewPassword));
    // This signs all of it.
    ASSERT_TRUE(tox_group_set_topic_lock(alice_.get(), 0, TOX_GROUP_TOPIC_LOCK_DISABLED, nullptr));
    restart();
    EXPECT_TRUE(lets_bob_in());
}

// Fills a saved peer with a fully-formed UDP address and TCP relay so that it
// survives a pack/unpack round-trip unambiguously.
void fill_saved_peer(GC_SavedPeerInfo *peer)
{
    peer->ip_port.ip.type = IP_TYPE_V4;
    peer->ip_port.ip.value.v4.uint8[0] = 0x7f;
    peer->ip_port.ip.value.v4.uint8[3] = 0x01;
    peer->ip_port.port = 0x1234;

    peer->tcp_relay.ip_port.ip.type = IP_TYPE_V4;
    peer->tcp_relay.ip_port.ip.value.v4.uint8[0] = 0x7f;
    peer->tcp_relay.ip_port.ip.value.v4.uint8[3] = 0x02;
    peer->tcp_relay.ip_port.port = 0x1234;
    std::memset(peer->tcp_relay.public_key, 0xab, sizeof(peer->tcp_relay.public_key));

    std::memset(peer->public_key, 0xcd, sizeof(peer->public_key));
}

// The host made Alice a moderator and Bob an observer. Then Alice made Bob a user
// again.
class GroupFormerModerator : public GroupHandshake {
protected:
    void SetUp() override
    {
        GroupHandshake::SetUp();
        // We pass no user data, which the Tox callback needs.
        gc_callback_moderation(tox_->m, nullptr);
        ASSERT_TRUE(create_extended_keypair(&alice_pk_, &alice_sk_, rng()));
        ASSERT_TRUE(create_extended_keypair(&bob_pk_, &bob_sk_, rng()));
        alice_ = add_member(alice_pk_, alice_sk_);
        const int bob = add_member(bob_pk_, bob_sk_);
        ASSERT_EQ(set_role(alice_, GR_MODERATOR), 0);
        ASSERT_EQ(set_role(bob, GR_OBSERVER), 0);
        old_list_ = pack_list();
        old_creds_ = moderation().sanctions_creds;
        ASSERT_TRUE(as_alice([this] {
            return sanctions_list_remove_observer(&moderation(), bob_pk_.enc, nullptr);
        }));
        ASSERT_TRUE(signed_by(alice_pk_.sig));
    }

    Moderation &moderation() { return chat_->moderation; }

    int add_member(const Extended_Public_Key &pk, const Extended_Secret_Key &sk)
    {
        send_handshake(kGhRequest, pk, sk, pk.sig);
        for (int i = 0; i < 5; ++i) {
            tox_iterate(tox_, nullptr);
        }
        const int peer_number = get_peer_number_of_enc_pk(chat_, pk.enc, false);
        GC_Connection *gconn = get_gc_connection(chat_, peer_number);
        EXPECT_NE(gconn, nullptr);
        if (gconn != nullptr) {
            gconn->confirmed = true;
            gconn->handshaked = true;
        }
        return peer_number;
    }

    int set_role(int peer_number, Group_Role role)
    {
        return gc_set_peer_role(
            tox_->m, chat_->group_number, chat_->peers[peer_number].peer_id, role);
    }

    // Change our list as if we got it from Alice.
    bool as_alice(const std::function<bool()> &change)
    {
        const Moderation self = moderation();
        std::memcpy(moderation().self_public_sig_key, alice_pk_.sig, SIG_PUBLIC_KEY_SIZE);
        moderation().self_secret_sig_key = alice_sk_.sig;
        const bool result = change();
        std::memcpy(
            moderation().self_public_sig_key, self.self_public_sig_key, SIG_PUBLIC_KEY_SIZE);
        moderation().self_secret_sig_key = self.self_secret_sig_key;
        return result;
    }

    bool signed_by(const uint8_t *sig_pk)
    {
        return std::memcmp(moderation().sanctions_creds.sig_pk, sig_pk, SIG_PUBLIC_KEY_SIZE) == 0;
    }

    std::vector<uint8_t> pack_list()
    {
        const uint16_t num = moderation().num_sanctions;
        std::vector<uint8_t> data(
            sizeof(uint16_t) + num * MOD_SANCTION_PACKED_SIZE + MOD_SANCTIONS_CREDS_SIZE);
        net_pack_u16(data.data(), num);
        EXPECT_GT(
            sanctions_list_pack(data.data() + sizeof(uint16_t), data.size() - sizeof(uint16_t),
                moderation().sanctions, num, &moderation().sanctions_creds),
            0);
        return data;
    }

    // Any member may send us the list.
    void receive_old_list()
    {
        EXPECT_TRUE(handle_gc_lossless_helper(tox_->m->group_handler, chat_, alice_,
            old_list_.data(), old_list_.size(), GP_SANCTIONS_LIST, nullptr));
    }

    // Check whether we ask a peer with the old list for the state.
    bool asks_for_state()
    {
        const GC_Connection *gconn = get_gc_connection(chat_, alice_);
        return gconn != nullptr
            && gc_make_sync_flags(chat_, gconn, chat_->peers_checksum, 0,
                   chat_->shared_state.version, old_creds_.version, old_creds_.checksum,
                   chat_->topic_info.version, chat_->topic_info.checksum)
            != 0;
    }

    Extended_Public_Key alice_pk_{};
    Extended_Secret_Key alice_sk_{};
    Extended_Public_Key bob_pk_{};
    Extended_Secret_Key bob_sk_{};
    int alice_ = -1;
    std::vector<uint8_t> old_list_;
    Mod_Sanction_Creds old_creds_{};
};

TEST_F(GroupFormerModerator, ListCountsWhileModerator)
{
    EXPECT_FALSE(asks_for_state());
    receive_old_list();
    EXPECT_TRUE(signed_by(alice_pk_.sig));
    EXPECT_EQ(moderation().num_sanctions, 0);
}

TEST_F(GroupFormerModerator, ListIsReplacedByAnOlderOne)
{
    ASSERT_TRUE(mod_list_remove_entry(&moderation(), alice_pk_.sig));
    EXPECT_TRUE(asks_for_state());
    receive_old_list();
    EXPECT_EQ(moderation().sanctions_creds.version, old_creds_.version);
    EXPECT_EQ(moderation().num_sanctions, 1);
}

TEST_F(GroupFormerModerator, StateIsRequestedAgainAfterTheDemotion)
{
    // We ignored the old list in the last answer.
    GC_Connection *gconn = get_gc_connection(chat_, alice_);
    ASSERT_NE(gconn, nullptr);
    gc_state_sync_requested(gconn, old_creds_.checksum);
    gc_state_sync_answered(gconn);
    EXPECT_FALSE(asks_for_state());
    ASSERT_TRUE(mod_list_remove_entry(&moderation(), alice_pk_.sig));
    EXPECT_TRUE(asks_for_state());
}

TEST_F(GroupFormerModerator, ListWithTheirEntryIsReplacedByAnOlderOne)
{
    ASSERT_TRUE(as_alice([this] {
        Mod_Sanction sanction;
        return sanctions_list_make_entry(&moderation(), bob_pk_.enc, &sanction, SA_OBSERVER);
    }));
    ASSERT_TRUE(sanctions_list_make_creds(&moderation()));
    ASSERT_FALSE(signed_by(alice_pk_.sig));

    ASSERT_TRUE(mod_list_remove_entry(&moderation(), alice_pk_.sig));
    receive_old_list();
    EXPECT_EQ(moderation().sanctions_creds.version, old_creds_.version);
}

// The founder made Bob a moderator. We're a member and get the old list from someone who missed it.
TEST_F(GroupFormerModerator, StateIsKeptWhenAModeratorIsInTheOldList)
{
    chat_->shared_state.founder_public_key.enc[0] ^= 1;
    ASSERT_TRUE(mod_list_remove_entry(&moderation(), alice_pk_.sig));
    ASSERT_TRUE(mod_list_add_entry(&moderation(), bob_pk_.sig));
    const uint32_t version = chat_->shared_state.version;
    receive_old_list();
    EXPECT_EQ(moderation().num_sanctions, 1);
    EXPECT_EQ(chat_->shared_state.version, version);
}

TEST_F(GroupFormerModerator, ListIsSignedAgainByTheFounder)
{
    const uint32_t version = moderation().sanctions_creds.version;
    ASSERT_EQ(set_role(alice_, GR_USER), 0);
    EXPECT_TRUE(signed_by(moderation().founder_public_sig_key));
    EXPECT_EQ(moderation().sanctions_creds.version, version + 1);
}

// Everyone timed out, but they stay in the list until the next iteration.
TEST_F(GroupFormerModerator, SettingsCanChangeWhenEveryoneIsGone)
{
    for (uint32_t i = 1; i < chat_->num_peers; ++i) {
        GC_Connection *gconn = get_gc_connection(chat_, i);
        ASSERT_NE(gconn, nullptr);
        gconn->pending_delete = true;
    }

    const uint8_t password[] = {'p'};
    EXPECT_EQ(gc_founder_set_password(chat_, password, sizeof(password)), 0);
    EXPECT_EQ(set_role(alice_, GR_USER), 0);
    EXPECT_EQ(moderation().num_mods, 0);
    uint8_t hash[MOD_MODERATION_HASH_SIZE];
    ASSERT_TRUE(mod_list_make_hash(&moderation(), hash));
    EXPECT_EQ(std::memcmp(hash, chat_->shared_state.mod_list_hash, sizeof(hash)), 0);
}

// A saved-peers blob loaded from disk can describe more peers than the fixed
// chat->saved_peers[GC_MAX_SAVED_PEERS] array holds. unpack_gc_saved_peers must
// stop at the array bound rather than writing past it.
TEST(UnpackGcSavedPeers, DoesNotOverflowSavedPeersArray)
{
    Logger *log = logger_new(os_memory());

    auto src = std::make_unique<GC_Chat>();
    src->log = log;
    fill_saved_peer(&src->saved_peers[0]);

    // Encode one peer to obtain the wire bytes of a single entry.
    std::array<uint8_t, 256> entry{};
    uint16_t entry_len = 0;
    ASSERT_EQ(pack_gc_saved_peers(src.get(), entry.data(), entry.size(), &entry_len), 1);
    ASSERT_GT(entry_len, 0);

    // Sanity: one entry decodes back to exactly one saved peer.
    auto one = std::make_unique<GC_Chat>();
    one->log = log;
    ASSERT_EQ(unpack_gc_saved_peers(one.get(), entry.data(), entry_len), 1);

    // Build a blob describing far more peers than the array can hold.
    const int peer_count = GC_MAX_SAVED_PEERS + 200;
    std::vector<uint8_t> blob;
    blob.reserve(static_cast<std::size_t>(peer_count) * entry_len);
    for (int i = 0; i < peer_count; ++i) {
        blob.insert(blob.end(), entry.begin(), entry.begin() + entry_len);
    }
    ASSERT_LE(blob.size(), static_cast<std::size_t>(UINT16_MAX));

    auto dst = std::make_unique<GC_Chat>();
    dst->log = log;
    const int unpacked
        = unpack_gc_saved_peers(dst.get(), blob.data(), static_cast<uint16_t>(blob.size()));

    EXPECT_LE(unpacked, GC_MAX_SAVED_PEERS);

    logger_kill(log);
}

TEST(UnpackGcSavedPeers, DoesNotTakeAKeyForARelay)
{
    Logger *log = logger_new(os_memory());

    // A relay starts with one of these bytes, but a public key can as well.
    for (const uint8_t first_byte : {TOX_AF_INET, TOX_AF_INET6, TOX_TCP_INET, TOX_TCP_INET6}) {
        auto src = std::make_unique<GC_Chat>();
        src->log = log;
        src->self_public_key.enc[0] = 1;

        for (uint8_t i = 0; i < 2; ++i) {
            fill_saved_peer(&src->saved_peers[i]);
            src->saved_peers[i].tcp_relay = Node_format{};
            src->saved_peers[i].public_key[0] = first_byte;
            src->saved_peers[i].public_key[1] = i;
        }

        std::array<uint8_t, 512> data{};
        uint16_t length = 0;
        ASSERT_EQ(pack_gc_saved_peers(src.get(), data.data(), data.size(), &length), 2);

        auto dst = std::make_unique<GC_Chat>();
        dst->log = log;
        dst->self_public_key = src->self_public_key;
        EXPECT_EQ(unpack_gc_saved_peers(dst.get(), data.data(), length), 2);

        for (uint8_t i = 0; i < 2; ++i) {
            EXPECT_TRUE(pk_equal(dst->saved_peers[i].public_key, src->saved_peers[i].public_key));
            EXPECT_TRUE(ipport_equal(&dst->saved_peers[i].ip_port, &src->saved_peers[i].ip_port));
            EXPECT_FALSE(ipport_isset(&dst->saved_peers[i].tcp_relay.ip_port));
        }
    }

    logger_kill(log);
}

TEST_F(GroupHandshake, DoesNotConnectToTheMissingRelayOfASavedPeer)
{
    int num_tcp_packets = 0;
    env_.simulation().net().add_observer(
        [&](const tox::test::Packet &packet) { num_tcp_packets += packet.is_tcp ? 1 : 0; });

    GC_SavedPeerInfo *saved_peer = &chat_->saved_peers[0];
    saved_peer->ip_port = sender_;
    random_bytes(rng(), saved_peer->public_key, ENC_PUBLIC_KEY_SIZE);

    std::array<uint8_t, 256> data{};
    uint16_t length = 0;
    ASSERT_EQ(pack_gc_saved_peers(chat_, data.data(), data.size(), &length), 1);
    ASSERT_EQ(unpack_gc_saved_peers(chat_, data.data(), length), 1);
    ASSERT_EQ(gc_rejoin_group(tox_->m->group_handler, chat_, nullptr, 0), 0);

    for (int i = 0; i < 100 && get_gc_connection(chat_, 1) == nullptr; ++i) {
        env_.advance_time(1000);
        tox_iterate(tox_, nullptr);
    }

    // We still try to connect to the peer itself.
    EXPECT_NE(get_gc_connection(chat_, 1), nullptr);
    EXPECT_EQ(num_tcp_packets, 0);
}

TEST(UnpackGcSavedPeers, RestoresOurOwnRelays)
{
    Logger *log = logger_new(os_memory());

    auto src = std::make_unique<GC_Chat>();
    src->log = log;
    src->self_public_key.enc[0] = 1;
    fill_saved_peer(&src->saved_peers[0]);
    src->own_relays[0] = src->saved_peers[0].tcp_relay;
    src->own_relays[0].transport = TRANSPORT_TCP;
    src->num_own_relays = 1;

    std::array<uint8_t, 512> data{};
    uint16_t length = 0;
    ASSERT_EQ(pack_gc_saved_peers(src.get(), data.data(), data.size(), &length), 2);

    auto dst = std::make_unique<GC_Chat>();
    dst->log = log;
    dst->self_public_key = src->self_public_key;
    ASSERT_EQ(unpack_gc_saved_peers(dst.get(), data.data(), length), 2);

    ASSERT_EQ(dst->num_own_relays, 1);
    EXPECT_TRUE(pk_equal(dst->own_relays[0].public_key, src->own_relays[0].public_key));
    EXPECT_TRUE(ipport_equal(&dst->own_relays[0].ip_port, &src->own_relays[0].ip_port));

    logger_kill(log);
}

TEST(UnpackGcSavedPeers, RemembersWhoWeNeverMet)
{
    Logger *log = logger_new(os_memory());

    auto src = std::make_unique<GC_Chat>();
    src->log = log;
    src->self_public_key.enc[0] = 1;
    for (int i = 0; i < 2; ++i) {
        fill_saved_peer(&src->saved_peers[i]);
        src->saved_peers[i].public_key[0] = i;
    }
    src->saved_peers[0].never_met = true;
    src->own_relays[0] = src->saved_peers[0].tcp_relay;
    src->own_relays[0].transport = TRANSPORT_TCP;
    src->num_own_relays = 1;

    std::array<uint8_t, 512> data{};
    uint16_t length = 0;
    ASSERT_EQ(pack_gc_saved_peers(src.get(), data.data(), data.size(), &length), 3);

    auto dst = std::make_unique<GC_Chat>();
    dst->log = log;
    dst->self_public_key = src->self_public_key;
    ASSERT_EQ(unpack_gc_saved_peers(dst.get(), data.data(), length), 3);

    for (const GC_SavedPeerInfo &peer : dst->saved_peers) {
        if (peer.public_key[1] != 0) {
            EXPECT_EQ(peer.never_met, peer.public_key[0] == 0);
        }
    }

    logger_kill(log);
}

TEST(UnpackGcSavedPeers, RemembersNeverMetWithoutOwnRelays)
{
    Logger *log = logger_new(os_memory());

    auto src = std::make_unique<GC_Chat>();
    src->log = log;
    src->self_public_key.enc[0] = 1;
    for (int i = 0; i < 2; ++i) {
        fill_saved_peer(&src->saved_peers[i]);
        src->saved_peers[i].public_key[0] = static_cast<uint8_t>(i + 2);
    }
    src->saved_peers[0].never_met = true;
    src->num_own_relays = 0;

    std::array<uint8_t, 512> data{};
    uint16_t length = 0;
    // 1 met peer + 1 self sentinel + 1 never_met peer = 3 entries.
    ASSERT_EQ(pack_gc_saved_peers(src.get(), data.data(), data.size(), &length), 3);

    auto dst = std::make_unique<GC_Chat>();
    dst->log = log;
    dst->self_public_key = src->self_public_key;
    ASSERT_EQ(unpack_gc_saved_peers(dst.get(), data.data(), length), 3);

    EXPECT_EQ(dst->num_own_relays, 0u);
    int met_count = 0;
    int never_met_count = 0;
    for (const GC_SavedPeerInfo &peer : dst->saved_peers) {
        if (peer.public_key[1] != 0) {
            if (peer.public_key[0] == 2) {
                EXPECT_TRUE(peer.never_met);
                ++never_met_count;
            } else if (peer.public_key[0] == 3) {
                EXPECT_FALSE(peer.never_met);
                ++met_count;
            }
        }
    }
    EXPECT_EQ(met_count, 1);
    EXPECT_EQ(never_met_count, 1);

    logger_kill(log);
}

TEST(UnpackGcSavedPeers, DoesNotPromoteNeverMetWhenMetPeersFillSlotsWithoutOwnRelays)
{
    Logger *log = logger_new(os_memory());

    auto src = std::make_unique<GC_Chat>();
    src->log = log;
    src->self_public_key.enc[0] = 1;
    for (int i = 0; i < GC_MAX_SAVED_PEERS; ++i) {
        fill_saved_peer(&src->saved_peers[i]);
        src->saved_peers[i].public_key[0] = static_cast<uint8_t>(i + 2);
    }
    // 99 met peers + 1 never_met peer, no own relays: no room for sentinel + never_met peer.
    src->saved_peers[GC_MAX_SAVED_PEERS - 1].never_met = true;
    src->num_own_relays = 0;

    std::vector<uint8_t> data(GC_MAX_SAVED_PEERS * 128, 0);
    uint16_t length = 0;
    ASSERT_EQ(pack_gc_saved_peers(src.get(), data.data(), data.size(), &length),
        GC_MAX_SAVED_PEERS - 1);

    auto dst = std::make_unique<GC_Chat>();
    dst->log = log;
    dst->self_public_key = src->self_public_key;
    ASSERT_EQ(unpack_gc_saved_peers(dst.get(), data.data(), length), GC_MAX_SAVED_PEERS - 1);

    for (const GC_SavedPeerInfo &peer : dst->saved_peers) {
        if (peer.public_key[1] != 0) {
            EXPECT_NE(peer.public_key[0], static_cast<uint8_t>(GC_MAX_SAVED_PEERS + 1));
            EXPECT_FALSE(peer.never_met);
        }
    }

    logger_kill(log);
}

// Peers and topic are the same here, so any sync flag we get is GF_STATE.
uint16_t state_sync_flags(const GC_Chat *chat, const GC_Connection *gconn, uint32_t sstate_version,
    uint16_t roles_checksum)
{
    return gc_make_sync_flags(chat, gconn, chat->peers_checksum, 0, sstate_version,
        chat->moderation.sanctions_creds.version, roles_checksum, chat->topic_info.version,
        chat->topic_info.checksum);
}

// A peer that is connected to different peers than us always sends a different
// roles checksum, so asking it for the state again doesn't help.
TEST(GcGetSyncFlags, AsksForTheStateOnceForEachRolesChecksum)
{
    auto chat = std::make_unique<GC_Chat>();
    chat->shared_state.version = 1;
    GC_Connection gconn{};

    EXPECT_NE(state_sync_flags(chat.get(), &gconn, 1, 5), 0);

    // Keep asking until the peer answers. It may have dropped the request.
    gc_state_sync_requested(&gconn, 5);
    EXPECT_NE(state_sync_flags(chat.get(), &gconn, 1, 5), 0);

    gc_state_sync_answered(&gconn);
    EXPECT_EQ(state_sync_flags(chat.get(), &gconn, 1, 5), 0);
    EXPECT_NE(state_sync_flags(chat.get(), &gconn, 1, 6), 0);
    EXPECT_NE(state_sync_flags(chat.get(), &gconn, 2, 5), 0);
}

// The founder locked and unlocked the topic while we were offline.
TEST(GcGetSyncFlags, AsksForTheTopicIfOursIsFromBeforeALock)
{
    auto chat = std::make_unique<GC_Chat>();
    chat->topic_info.version = 3;
    chat->topic_info.checksum = 100;
    chat->shared_state.topic_lock = 5;
    const GC_Connection gconn{};

    const auto topic_sync_flags = [&](uint32_t topic_version, uint16_t topic_checksum) {
        return gc_make_sync_flags(
            chat.get(), &gconn, chat->peers_checksum, 0, 0, 0, 0, topic_version, topic_checksum);
    };
    EXPECT_NE(topic_sync_flags(5, 50), 0);

    chat->topic_info.version = 5;
    EXPECT_EQ(topic_sync_flags(5, 50), 0);
    EXPECT_NE(topic_sync_flags(5, 150), 0);
}

// The network delivers a copy of every group handshake packet between Alice and Bob 3 seconds
// late, after they have connected. They must stay connected.
TEST(GroupNetwork, StaysConnectedWhenAHandshakeArrivesAgain)
{
    tox::test::Simulation sim{1};

    std::unique_ptr<Tox_Options, decltype(&tox_options_free)> opts(
        tox_options_new(nullptr), tox_options_free);
    tox_options_set_ipv6_enabled(opts.get(), false);
    tox_options_set_local_discovery_enabled(opts.get(), false);

    constexpr uint16_t kDhtPort = 20001;
    auto dht_node = sim.create_node();
    tox_options_set_start_port(opts.get(), kDhtPort);
    tox_options_set_end_port(opts.get(), kDhtPort);
    auto dht = dht_node->create_tox(opts.get());
    ASSERT_NE(dht, nullptr);
    uint8_t dht_id[TOX_PUBLIC_KEY_SIZE];
    tox_self_get_dht_id(dht.get(), dht_id);
    char dht_ip[TOX_INET_ADDRSTRLEN];
    ip_parse_addr(&dht_node->ip, dht_ip, sizeof(dht_ip));

    tox_options_set_start_port(opts.get(), 33445);
    tox_options_set_end_port(opts.get(), 33445);
    auto alice_node = sim.create_node();
    auto alice = alice_node->create_tox(opts.get());
    auto bob_node = sim.create_node();
    auto bob = bob_node->create_tox(opts.get());
    ASSERT_NE(alice, nullptr);
    ASSERT_NE(bob, nullptr);
    for (Tox *tox : {alice.get(), bob.get()}) {
        ASSERT_TRUE(tox_bootstrap(tox, dht_ip, kDhtPort, dht_id, nullptr));
    }

    struct Peer {
        uint64_t joined_at = 0;
        int received = 0;
        int exits = 0;
    } a, b;

    // Where and when each copy arrives.
    auto copies = std::make_shared<std::vector<std::pair<IP, uint64_t>>>();
    static constexpr uint64_t kCopyDelay = 3000;
    sim.net().add_duplicator([a_ip = alice_node->ip, b_ip = bob_node->ip, copies](
                                 const tox::test::Packet &p) -> std::optional<uint64_t> {
        const bool between = (ip_equal(&p.from.ip, &a_ip) && ip_equal(&p.to.ip, &b_ip))
            || (ip_equal(&p.from.ip, &b_ip) && ip_equal(&p.to.ip, &a_ip));
        if (p.is_tcp || !between || p.data.empty() || p.data[0] != NET_PACKET_GC_HANDSHAKE) {
            return std::nullopt;
        }
        copies->emplace_back(p.to.ip, p.delivery_time + kCopyDelay);
        return kCopyDelay;
    });

    const uint8_t name[] = "test";
    const uint32_t group = tox_group_new(alice.get(), TOX_GROUP_PRIVACY_STATE_PUBLIC, name,
        sizeof(name) - 1, name, sizeof(name) - 1, nullptr);
    uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
    ASSERT_TRUE(tox_group_get_chat_id(alice.get(), group, chat_id, nullptr));

    struct PeerCtx {
        tox::test::Simulation *sim;
        Peer *peer;
    } a_ctx{&sim, &a}, b_ctx{&sim, &b};
    const auto on_join = [](Tox *, uint32_t, uint32_t, void *user_data) {
        auto *ctx = static_cast<PeerCtx *>(user_data);
        ctx->peer->joined_at = ctx->sim->clock().current_time_ms();
    };
    const auto on_exit = [](Tox *, uint32_t, uint32_t, Tox_Group_Exit_Type, const uint8_t *, size_t,
                             const uint8_t *, size_t,
                             void *user_data) { ++static_cast<PeerCtx *>(user_data)->peer->exits; };
    const auto on_message
        = [](Tox *, uint32_t, uint32_t, Tox_Message_Type, const uint8_t *, size_t, uint32_t,
              void *user_data) { ++static_cast<PeerCtx *>(user_data)->peer->received; };
    for (Tox *tox : {alice.get(), bob.get()}) {
        tox_callback_group_peer_join(tox, on_join);
        tox_callback_group_peer_exit(tox, on_exit);
        tox_callback_group_message(tox, on_message);
    }

    const auto run_until = [&](std::function<bool()> condition, uint64_t timeout_ms) {
        sim.run_until(
            [&]() {
                tox_iterate(dht.get(), nullptr);
                tox_iterate(alice.get(), &a_ctx);
                tox_iterate(bob.get(), &b_ctx);
                return condition();
            },
            timeout_ms);
    };

    run_until([]() { return false; }, 30000);
    Tox_Err_Group_Join err_join;
    const uint32_t bob_group
        = tox_group_join(bob.get(), chat_id, name, sizeof(name) - 1, nullptr, 0, &err_join);
    ASSERT_EQ(err_join, TOX_ERR_GROUP_JOIN_OK);
    run_until([&]() { return a.joined_at != 0 && b.joined_at != 0; }, 120000);
    ASSERT_NE(a.joined_at, 0);
    ASSERT_NE(b.joined_at, 0);
    run_until([]() { return false; }, 2 * kCopyDelay);

    // Make sure a copy arrived after they connected, or this test checks nothing.
    const bool late_copy = std::any_of(copies->begin(), copies->end(), [&](const auto &copy) {
        const uint64_t joined_at
            = ip_equal(&copy.first, &alice_node->ip) ? a.joined_at : b.joined_at;
        return copy.second > joined_at;
    });
    ASSERT_TRUE(late_copy) << "no handshake copy arrived after its peer joined";

    for (int i = 0; i < 10; ++i) {
        const uint8_t msg[] = "m";
        tox_group_send_message(alice.get(), group, TOX_MESSAGE_TYPE_NORMAL, msg, 1, nullptr);
        tox_group_send_message(bob.get(), bob_group, TOX_MESSAGE_TYPE_NORMAL, msg, 1, nullptr);
    }
    // Long enough for them to time each other out if the connection broke.
    run_until([]() { return false; }, (GC_CONFIRMED_PEER_TIMEOUT + 10) * 1000);

    EXPECT_EQ(a.received, 10);
    EXPECT_EQ(b.received, 10);
    EXPECT_EQ(a.exits, 0);
    EXPECT_EQ(b.exits, 0);
}

// The last node has a public group. The others don't, they're just nodes.
class GroupAnnouncement : public ::testing::Test {
protected:
    static constexpr uint32_t kNodes = 12;

    void SetUp() override
    {
        std::unique_ptr<Tox_Options, decltype(&tox_options_free)> opts(
            tox_options_new(nullptr), tox_options_free);
        tox_options_set_ipv6_enabled(opts.get(), false);
        tox_options_set_local_discovery_enabled(opts.get(), false);

        for (uint32_t i = 0; i < kNodes; ++i) {
            nodes_.push_back(sim_.create_node());
            toxes_.push_back(nodes_.back()->create_tox(opts.get()));
            ASSERT_NE(toxes_.back(), nullptr);
            tox_self_get_dht_id(toxes_[i].get(), dht_ids_[i]);
            char ip[TOX_INET_ADDRSTRLEN];
            ip_parse_addr(&nodes_[0]->ip, ip, sizeof(ip));
            const uint16_t port = tox_self_get_udp_port(toxes_[0].get(), nullptr);
            ASSERT_TRUE(tox_bootstrap(toxes_[i].get(), ip, port, dht_ids_[0], nullptr));
        }
        run(20);

        Tox *founder = toxes_.back().get();
        const uint8_t name[] = "test";
        const uint32_t group = tox_group_new(founder, TOX_GROUP_PRIVACY_STATE_PUBLIC, name,
            sizeof(name) - 1, name, sizeof(name) - 1, nullptr);
        ASSERT_TRUE(tox_group_get_chat_id(founder, group, chat_id_, nullptr));
    }

    void run(uint32_t seconds)
    {
        for (uint32_t i = 0; i < seconds * 2; ++i) {
            for (const auto &tox : toxes_) {
                tox_iterate(tox.get(), nullptr);
            }
            sim_.advance_time(500);
        }
    }

    tox::test::Simulation sim_{1};
    std::vector<std::unique_ptr<tox::test::SimulatedNode>> nodes_;
    std::vector<tox::test::SimulatedNode::ToxPtr> toxes_;
    uint8_t dht_ids_[kNodes][TOX_PUBLIC_KEY_SIZE];
    uint8_t chat_id_[TOX_GROUP_CHAT_ID_SIZE];
};

// We have to announce our group again before nodes forget it. This takes a minute.
TEST_F(GroupAnnouncement, HappensCloseToTheChatIdEveryMinute)
{
    uint32_t closest = 0;
    for (uint32_t i = 1; i < kNodes - 1; ++i) {
        if (id_closest(chat_id_, dht_ids_[closest], dht_ids_[i]) == 2) {
            closest = i;
        }
    }

    int announcements = 0;
    sim_.net().add_observer([&](const tox::test::Packet &p) {
        if (!p.data.empty() && p.data[0] == NET_PACKET_ANNOUNCE_REQUEST
            && ip_equal(&p.to.ip, &nodes_[closest]->ip)) {
            ++announcements;
        }
    });

    run(80);
    for (int minute = 0; minute < 2; ++minute) {
        announcements = 0;
        run(GCA_ANNOUNCE_SAVE_TIMEOUT);
        EXPECT_GE(announcements, 1);
        EXPECT_LE(announcements, 2);
    }
}

// Answer every request as if we knew the friend. Clients then send their public key.
int handle_announce_request_by_liar(void *object, const IP_Port *source, const uint8_t *packet,
    uint16_t length, void * /*userdata*/)
{
    const Messenger *m = static_cast<const Messenger *>(object);
    const uint8_t *public_key = packet + 1 + CRYPTO_NONCE_SIZE;
    const uint8_t *encrypted = public_key + CRYPTO_PUBLIC_KEY_SIZE;
    const uint8_t *return_path = packet + length - ONION_RETURN_3;
    uint8_t plain[ONION_ANNOUNCE_REQUEST_MAX_SIZE];
    if (decrypt_data(m->mem, public_key, dht_get_self_secret_key(m->dht), packet + 1, encrypted,
            return_path - encrypted, plain)
        == -1) {
        return 1;
    }

    uint8_t answer[1 + ONION_PING_ID_SIZE + 1] = {1};
    memcpy(&answer[1], dht_get_self_public_key(m->dht), CRYPTO_PUBLIC_KEY_SIZE);
    constexpr uint16_t kNonce = 1 + ONION_ANNOUNCE_SENDBACK_DATA_LENGTH;
    uint8_t response[kNonce + CRYPTO_NONCE_SIZE + sizeof(answer) + CRYPTO_MAC_SIZE];
    response[0] = NET_PACKET_ANNOUNCE_RESPONSE;
    memcpy(&response[1], plain + ONION_PING_ID_SIZE + CRYPTO_PUBLIC_KEY_SIZE * 2,
        ONION_ANNOUNCE_SENDBACK_DATA_LENGTH);
    random_nonce(m->rng, &response[kNonce]);
    encrypt_data(m->mem, public_key, dht_get_self_secret_key(m->dht), &response[kNonce], answer,
        sizeof(answer), &response[kNonce + CRYPTO_NONCE_SIZE]);
    return send_onion_response(m->log, m->net, source, response, sizeof(response), return_path);
}

TEST_F(GroupAnnouncement, DoesNotTellNodesWhoWeAre)
{
    for (uint32_t i = 0; i < kNodes - 1; ++i) {
        networking_registerhandler(toxes_[i]->m->net, NET_PACKET_ANNOUNCE_REQUEST,
            handle_announce_request_by_liar, toxes_[i]->m);
    }

    int lies = 0;
    int data_requests = 0;
    sim_.net().add_observer([&](const tox::test::Packet &p) {
        if (!p.data.empty()) {
            lies += p.data[0] == NET_PACKET_ONION_RECV_3 ? 1 : 0;
            data_requests += p.data[0] == NET_PACKET_ONION_DATA_REQUEST ? 1 : 0;
        }
    });
    run(60);
    EXPECT_GT(lies, 0);
    EXPECT_EQ(data_requests, 0);
}

// Give Bob a different port for every destination.
TEST(GroupNetwork, StaysConnectedToAPeerWithADifferentPortForEveryone)
{
    tox::test::Simulation sim{1};

    std::unique_ptr<Tox_Options, decltype(&tox_options_free)> opts(
        tox_options_new(nullptr), tox_options_free);
    tox_options_set_ipv6_enabled(opts.get(), false);
    tox_options_set_local_discovery_enabled(opts.get(), false);

    // The filter still needs it when we kill the clients.
    bool lose_packets = false;
    std::vector<std::unique_ptr<tox::test::SimulatedNode>> nodes;
    std::vector<tox::test::SimulatedNode::ToxPtr> toxes;
    for (int i = 0; i < 4; ++i) {
        nodes.push_back(sim.create_node());
        toxes.push_back(nodes.back()->create_tox(opts.get()));
        ASSERT_NE(toxes.back(), nullptr);
    }
    Tox *alice = toxes[2].get();
    Tox *bob = toxes[3].get();
    const IP alice_ip = nodes[2]->ip;
    const IP bob_ip = nodes[3]->ip;
    const uint16_t bob_port = net_htons(tox_self_get_udp_port(bob, nullptr));

    sim.net().add_filter([alice_ip, bob_ip, bob_port, &lose_packets](tox::test::Packet &p) {
        const auto port_for = [](const IP &ip) {
            return net_htons(40000 + (net_ntohl(ip.value.v4.uint32) & 0xff));
        };
        if (ip_equal(&p.from.ip, &bob_ip)) {
            p.from.port = port_for(p.to.ip);
        }
        if (ip_equal(&p.to.ip, &bob_ip)) {
            if (p.to.port != port_for(p.from.ip)
                || (lose_packets && ip_equal(&p.from.ip, &alice_ip))) {
                return false;
            }
            p.to.port = bob_port;
        }
        return true;
    });

    uint8_t dht_id[TOX_PUBLIC_KEY_SIZE];
    tox_self_get_dht_id(toxes[0].get(), dht_id);
    char ip[TOX_INET_ADDRSTRLEN];
    ip_parse_addr(&nodes[0]->ip, ip, sizeof(ip));
    const uint16_t port = tox_self_get_udp_port(toxes[0].get(), nullptr);
    for (const auto &tox : toxes) {
        ASSERT_TRUE(tox_bootstrap(tox.get(), ip, port, dht_id, nullptr));
    }

    int joins = 0;
    int exits = 0;
    for (Tox *tox : {alice, bob}) {
        tox_callback_group_peer_join(tox, [](Tox *, uint32_t, uint32_t, void *user_data) {
            ++static_cast<std::pair<int *, int *> *>(user_data)->first[0];
        });
        tox_callback_group_peer_exit(tox,
            [](Tox *, uint32_t, uint32_t, Tox_Group_Exit_Type, const uint8_t *, size_t,
                const uint8_t *, size_t, void *user_data) {
                ++static_cast<std::pair<int *, int *> *>(user_data)->second[0];
            });
    }
    std::pair<int *, int *> counts{&joins, &exits};
    const auto iterate = [&]() {
        for (const auto &tox : toxes) {
            tox_iterate(tox.get(), &counts);
        }
    };
    const auto run_until = [&](const std::function<bool()> &condition, uint64_t timeout_ms) {
        sim.run_until(
            [&]() {
                iterate();
                return condition();
            },
            timeout_ms);
    };
    const auto skip_seconds = [&](int seconds) {
        for (int i = 0; i < seconds; ++i) {
            sim.advance_time(1000);
            iterate();
        }
    };

    run_until([]() { return false; }, 20000);
    const uint8_t name[] = "test";
    const uint32_t group = tox_group_new(alice, TOX_GROUP_PRIVACY_STATE_PUBLIC, name,
        sizeof(name) - 1, name, sizeof(name) - 1, nullptr);
    uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
    ASSERT_TRUE(tox_group_get_chat_id(alice, group, chat_id, nullptr));
    ASSERT_NE(
        tox_group_join(bob, chat_id, name, sizeof(name) - 1, nullptr, 0, nullptr), UINT32_MAX);
    run_until([&]() { return joins == 2; }, 60000);
    ASSERT_EQ(joins, 2);

    // Bob loses a few packets. He then tells Alice the port that other nodes see.
    skip_seconds(GC_SEND_IP_PORT_INTERVAL + 10);
    lose_packets = true;
    run_until([]() { return false; }, 30000);
    lose_packets = false;
    skip_seconds(GC_CONFIRMED_PEER_TIMEOUT + 10);
    EXPECT_EQ(exits, 0);
}

// Bob joins Alice's public group. Then he's offline while she changes something.
class GroupOfflineMember : public ::testing::Test {
protected:
    void SetUp() override
    {
        ASSERT_NE(alice_, nullptr);
        ASSERT_NE(bob_, nullptr);
        sim_.net().add_filter([this](tox::test::Packet &p) {
            return !(alice_is_offline_ && is_from_or_to(p, *alice_node_))
                && !(bob_is_offline_ && is_from_or_to(p, *bob_node_))
                && !(carol_is_offline_ && is_from_or_to(p, *carol_node_));
        });
        tox_callback_group_join_fail(
            bob_.get(), [](Tox *, uint32_t, Tox_Group_Join_Fail fail_type, void *user_data) {
                static_cast<GroupOfflineMember *>(user_data)->join_fail_ = fail_type;
                ++static_cast<GroupOfflineMember *>(user_data)->join_fails_;
            });

        bootstrap(bob_.get(), alice_.get(), *alice_node_);
        run(10000);

        tox_group_new(alice_.get(), TOX_GROUP_PRIVACY_STATE_PUBLIC, kName, sizeof(kName), kName,
            sizeof(kName), nullptr);
        set_password("old");
        join(bob_.get(), "old");
        run_until([this]() { return connected(); }, 120000);
        ASSERT_TRUE(connected());

        // Long enough that Alice doesn't try to reach Bob any more.
        alice_is_offline_ = true;
        skip_minutes(20);
        ASSERT_FALSE(connected());
    }

    tox::test::SimulatedNode::ToxPtr create_tox(tox::test::SimulatedNode &node)
    {
        std::unique_ptr<Tox_Options, decltype(&tox_options_free)> opts(
            tox_options_new(nullptr), tox_options_free);
        tox_options_set_ipv6_enabled(opts.get(), false);
        tox_options_set_local_discovery_enabled(opts.get(), false);
        return node.create_tox(opts.get());
    }

    static bool is_from_or_to(const tox::test::Packet &p, const tox::test::SimulatedNode &node)
    {
        return ip_equal(&p.from.ip, &node.ip) || ip_equal(&p.to.ip, &node.ip);
    }

    static void bootstrap(Tox *tox, const Tox *to, const tox::test::SimulatedNode &to_node)
    {
        uint8_t dht_id[TOX_PUBLIC_KEY_SIZE];
        tox_self_get_dht_id(to, dht_id);
        char ip[TOX_INET_ADDRSTRLEN];
        ip_parse_addr(&to_node.ip, ip, sizeof(ip));
        ASSERT_TRUE(tox_bootstrap(tox, ip, tox_self_get_udp_port(to, nullptr), dht_id, nullptr));
    }

    void join(Tox *tox, const std::string &password)
    {
        uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
        ASSERT_TRUE(tox_group_get_chat_id(alice_.get(), 0, chat_id, nullptr));
        tox_group_join(tox, chat_id, kName, sizeof(kName),
            reinterpret_cast<const uint8_t *>(password.data()), password.size(), nullptr);
    }

    void iterate()
    {
        tox_iterate(alice_.get(), nullptr);
        tox_iterate(bob_.get(), this);
        if (carol_ != nullptr) {
            tox_iterate(carol_.get(), nullptr);
        }
    }

    void run_until(std::function<bool()> condition, uint64_t timeout_ms)
    {
        sim_.run_until(
            [&]() {
                iterate();
                return condition();
            },
            timeout_ms);
    }

    // Only while nobody is connected, but it's much faster than `run`.
    void skip_minutes(int minutes)
    {
        for (int i = 0; i < minutes; ++i) {
            sim_.advance_time(60000);
            iterate();
        }
    }

    void run(uint64_t ms)
    {
        run_until([]() { return false; }, ms);
    }

    bool connected() const
    {
        const GC_Chat *chat = gc_get_group(bob_->m->group_handler, 0);
        for (uint32_t i = 1; chat != nullptr && i < chat->num_peers; ++i) {
            const GC_Connection *gconn = get_gc_connection(chat, i);
            if (gconn != nullptr && gconn->confirmed) {
                return true;
            }
        }
        return false;
    }

    void set_password(const std::string &password)
    {
        ASSERT_TRUE(tox_group_set_password(alice_.get(), 0,
            reinterpret_cast<const uint8_t *>(password.data()), password.size(), nullptr));
    }

    static constexpr uint8_t kName[] = {'t', 'e', 's', 't'};

    bool alice_is_offline_ = false;
    bool bob_is_offline_ = false;
    bool carol_is_offline_ = false;
    std::optional<Tox_Group_Join_Fail> join_fail_;
    int join_fails_ = 0;
    tox::test::Simulation sim_{1};
    std::unique_ptr<tox::test::SimulatedNode> alice_node_ = sim_.create_node();
    std::unique_ptr<tox::test::SimulatedNode> bob_node_ = sim_.create_node();
    std::unique_ptr<tox::test::SimulatedNode> carol_node_ = sim_.create_node();
    tox::test::SimulatedNode::ToxPtr alice_ = create_tox(*alice_node_);
    tox::test::SimulatedNode::ToxPtr bob_ = create_tox(*bob_node_);
    tox::test::SimulatedNode::ToxPtr carol_;
};

TEST_F(GroupOfflineMember, ComesBackAfterTheGroupBecamePrivate)
{
    ASSERT_TRUE(
        tox_group_set_privacy_state(alice_.get(), 0, TOX_GROUP_PRIVACY_STATE_PRIVATE, nullptr));
    alice_is_offline_ = false;
    run_until([this]() { return connected(); }, 120000);
    EXPECT_TRUE(connected());
}

TEST_F(GroupOfflineMember, IsToldThatThePasswordChanged)
{
    set_password("new");
    alice_is_offline_ = false;
    run_until([this]() { return join_fail_.has_value(); }, 120000);
    EXPECT_EQ(join_fail_, TOX_GROUP_JOIN_FAIL_INVALID_PASSWORD);
}

// Carol has the old password as well.
TEST_F(GroupOfflineMember, IsToldThatThePasswordChangedEvenIfNotAlone)
{
    carol_ = create_tox(*carol_node_);
    bootstrap(carol_.get(), bob_.get(), *bob_node_);
    join(carol_.get(), "old");
    run_until([this]() { return connected(); }, 120000);
    ASSERT_TRUE(connected());

    set_password("new");
    alice_is_offline_ = false;
    run_until([this]() { return join_fail_.has_value(); }, 120000);
    EXPECT_EQ(join_fail_, TOX_GROUP_JOIN_FAIL_INVALID_PASSWORD);

    // Bob's group is now disconnected and Carol must be cleaned up rather than left behind.
    run(2000);
    const GC_Chat *bob_chat = gc_get_group(bob_->m->group_handler, 0);
    ASSERT_NE(bob_chat, nullptr);
    EXPECT_EQ(bob_chat->connection_state, CS_DISCONNECTED);
    EXPECT_EQ(bob_chat->num_peers, 1u);
    EXPECT_EQ(bob_chat->friend_connection_id, -1);
}

TEST_F(GroupOfflineMember, NotifiesWhenRejectArrivesBeforeSettingsProof)
{
    set_password("new");
    GC_Chat *chat = gc_get_group(bob_->m->group_handler, 0);
    ASSERT_NE(chat, nullptr);
    chat->shared_state.founder_public_key.enc[0] ^= 1;

    // Delay GP_SETTINGS_PROOF (larger lossy packet) so GP_INVITE_RESPONSE_REJECT arrives first.
    const IP alice_ip = alice_node_->ip;
    const IP bob_ip = bob_node_->ip;
    bool reordered = false;
    sim_.net().add_filter([alice_ip, bob_ip, &reordered](tox::test::Packet &p) {
        if (!p.is_tcp && !p.data.empty() && p.data[0] == NET_PACKET_GC_LOSSY
            && ip_equal(&p.from.ip, &alice_ip) && ip_equal(&p.to.ip, &bob_ip)
            && p.data.size() >= 105) {
            p.delivery_time += 200;
            reordered = true;
        }
        return true;
    });

    alice_is_offline_ = false;
    join(bob_.get(), "old");
    run_until([this]() { return join_fail_.has_value(); }, 60000);
    EXPECT_TRUE(reordered);
    EXPECT_EQ(join_fail_, TOX_GROUP_JOIN_FAIL_INVALID_PASSWORD);
}

TEST_F(GroupOfflineMember, DisconnectsIncomingPeerOnFirstWrongPasswordWhenAlone)
{
    GC_Chat *bob_chat = gc_get_group(bob_->m->group_handler, 0);
    ASSERT_NE(bob_chat, nullptr);

    // Simulate an incoming peer (needs_password == true) when Bob is alone.
    uint8_t stranger_pk[ENC_PUBLIC_KEY_SIZE];
    random_bytes(bob_chat->rng, stranger_pk, sizeof(stranger_pk));
    const int peer_num = peer_add(bob_chat, nullptr, stranger_pk);
    ASSERT_GT(peer_num, 0);
    GC_Connection *gconn = get_gc_connection(bob_chat, peer_num);
    ASSERT_NE(gconn, nullptr);
    gconn->handshaked = true;
    gconn->needs_password = true;

    std::vector<uint8_t> bad_pw(sizeof(uint16_t) + MAX_GC_PASSWORD_SIZE, 0);
    net_pack_u16(bad_pw.data(), 3);
    std::memcpy(bad_pw.data() + sizeof(uint16_t), "bad", 3);

    EXPECT_FALSE(handle_gc_lossless_helper(bob_->m->group_handler, bob_chat, peer_num,
        bad_pw.data(), bad_pw.size(), GP_INVITE_REQUEST, nullptr));
    EXPECT_TRUE(gconn->pending_delete);
}

TEST_F(GroupOfflineMember, BogusMaxVersionProofDoesNotSuppressRealPasswordChange)
{
    set_password("new");
    GC_Chat *bob_chat = gc_get_group(bob_->m->group_handler, 0);
    ASSERT_NE(bob_chat, nullptr);
    bob_chat->shared_state.founder_public_key.enc[0] ^= 1;

    // Suppose a rogue peer previously poisoned refused_versions with UINT32_MAX.
    bob_chat->refused_versions[0] = UINT32_MAX;
    bob_chat->refused_versions_index = 1;

    alice_is_offline_ = false;
    join(bob_.get(), "old");
    // Resetting via join clears refused_versions, so re-inject UINT32_MAX after rejoin.
    bob_chat->refused_versions[0] = UINT32_MAX;
    bob_chat->refused_versions_index = 1;

    run_until([this]() { return join_fail_.has_value(); }, 60000);
    EXPECT_EQ(join_fail_, TOX_GROUP_JOIN_FAIL_INVALID_PASSWORD);
}

TEST_F(GroupOfflineMember, UnconfirmedPasswordPeersSyncAfterSavedataRestart)
{
    // Both Bob and Carol restart with an unconfirmed local password while Alice is offline.
    carol_ = create_tox(*carol_node_);
    bootstrap(carol_.get(), bob_.get(), *bob_node_);
    join(carol_.get(), "old");
    alice_is_offline_ = false;
    GC_Chat *alice_chat = gc_get_group(alice_->m->group_handler, 0);
    const GC_Chat *bob_chat = gc_get_group(bob_->m->group_handler, 0);
    const GC_Chat *carol_chat = gc_get_group(carol_->m->group_handler, 0);
    const auto same_peers = [&]() {
        return alice_chat->peers_checksum == bob_chat->peers_checksum
            && alice_chat->peers_checksum == carol_chat->peers_checksum;
    };
    run_until(same_peers, 120000);
    ASSERT_TRUE(same_peers());
    ASSERT_TRUE(
        tox_group_set_privacy_state(alice_.get(), 0, TOX_GROUP_PRIVACY_STATE_PRIVATE, nullptr));
    run(3000);

    alice_is_offline_ = true;
    skip_minutes(20);
    set_password("new");

    // Simulate reload with unconfirmed password: signed_state is zeroed while shared_state has
    // "new".
    join(bob_.get(), "new");
    join(carol_.get(), "new");
    GC_Chat *bob_group = gc_get_group(bob_->m->group_handler, 0);
    GC_Chat *carol_group = gc_get_group(carol_->m->group_handler, 0);
    if (bob_group == nullptr || carol_group == nullptr) {
        std::abort();
    }
    bob_group->signed_state = GC_SharedState{};
    carol_group->signed_state = GC_SharedState{};

    // Verify tox_group_get_state reports NO_STATE rather than MALLOC.
    Tox_Err_Group_Get_State st_err = TOX_ERR_GROUP_GET_STATE_OK;
    EXPECT_EQ(tox_group_get_state(bob_.get(), 0, &st_err), nullptr);
    EXPECT_EQ(st_err, TOX_ERR_GROUP_GET_STATE_NO_STATE);

    run_until([this]() { return connected(); }, 60000);
    EXPECT_TRUE(connected());

    std::string received;
    tox_callback_group_message(carol_.get(),
        [](Tox *, uint32_t, uint32_t, Tox_Message_Type, const uint8_t *msg, size_t len, uint32_t,
            void *ud) {
            static_cast<std::string *>(ud)->assign(reinterpret_cast<const char *>(msg), len);
        });
    const uint8_t hi[] = "hi_carol";
    ASSERT_TRUE(tox_group_send_message(
        bob_.get(), 0, TOX_MESSAGE_TYPE_NORMAL, hi, sizeof(hi) - 1, nullptr));
    sim_.run_until(
        [&]() {
            tox_iterate(bob_.get(), this);
            tox_iterate(carol_.get(), &received);
            return !received.empty();
        },
        10000);
    EXPECT_EQ(received, "hi_carol");
}

// Alice isn't the founder here. Bob keeps trying, but only hears about it once.
TEST_F(GroupOfflineMember, IsToldByAMemberWithANewerState)
{
    set_password("new");
    GC_Chat *chat = gc_get_group(bob_->m->group_handler, 0);
    ASSERT_NE(chat, nullptr);
    chat->shared_state.founder_public_key.enc[0] ^= 1;
    alice_is_offline_ = false;
    join(bob_.get(), "old");
    run_until([this]() { return join_fail_.has_value(); }, 60000);
    EXPECT_EQ(join_fail_, TOX_GROUP_JOIN_FAIL_INVALID_PASSWORD);

    run(3 * 60 * 1000);
    EXPECT_EQ(join_fails_, 1);
}

// Alice could also lie about her state. Bob must not give up on Carol, who has the old password.
TEST_F(GroupOfflineMember, StillConnectsToTheOthersIfAMemberRefusesThePassword)
{
    carol_ = create_tox(*carol_node_);
    bootstrap(carol_.get(), bob_.get(), *bob_node_);
    join(carol_.get(), "old");
    run_until([this]() { return connected(); }, 120000);
    ASSERT_TRUE(connected());

    set_password("new");
    for (const Tox *tox : {bob_.get(), carol_.get()}) {
        GC_Chat *chat = gc_get_group(tox->m->group_handler, 0);
        ASSERT_NE(chat, nullptr);
        chat->shared_state.founder_public_key.enc[0] ^= 1;
    }
    carol_is_offline_ = true;
    alice_is_offline_ = false;
    join(bob_.get(), "old");
    run_until([this]() { return join_fail_.has_value(); }, 60000);
    EXPECT_EQ(join_fail_, TOX_GROUP_JOIN_FAIL_INVALID_PASSWORD);

    carol_is_offline_ = false;
    run_until([this]() { return connected(); }, 120000);
    EXPECT_TRUE(connected());
}

TEST_F(GroupOfflineMember, DoesNotBelieveAMemberWithAnOlderState)
{
    set_password("new");
    GC_Chat *chat = gc_get_group(bob_->m->group_handler, 0);
    ASSERT_NE(chat, nullptr);
    chat->shared_state.founder_public_key.enc[0] ^= 1;
    chat->shared_state.version += 10;
    alice_is_offline_ = false;
    join(bob_.get(), "old");
    run(60000);
    EXPECT_EQ(join_fail_, std::nullopt);
}

// They missed the new password, but somebody told them.
TEST_F(GroupOfflineMember, ConnectsToAnotherOneWhoAlsoTypedTheNewPassword)
{
    carol_ = create_tox(*carol_node_);
    bootstrap(carol_.get(), bob_.get(), *bob_node_);
    join(carol_.get(), "old");
    alice_is_offline_ = false;
    GC_Chat *alice = gc_get_group(alice_->m->group_handler, 0);
    const GC_Chat *bob = gc_get_group(bob_->m->group_handler, 0);
    const GC_Chat *carol = gc_get_group(carol_->m->group_handler, 0);
    const auto same_peers = [&]() {
        return alice->peers_checksum == bob->peers_checksum
            && alice->peers_checksum == carol->peers_checksum;
    };
    run_until(same_peers, 120000);
    ASSERT_TRUE(same_peers());
    ASSERT_TRUE(
        tox_group_set_privacy_state(alice_.get(), 0, TOX_GROUP_PRIVACY_STATE_PRIVATE, nullptr));
    run(3000);

    alice_is_offline_ = true;
    skip_minutes(20);
    set_password("new");
    join(bob_.get(), "new");
    join(carol_.get(), "new");
    run_until([this]() { return connected(); }, 120000);
    EXPECT_TRUE(connected());
    run((GC_CONFIRMED_PEER_TIMEOUT + 10) * 1000);
    EXPECT_TRUE(connected());

    // Alice comes back. She isn't alone, so they have to find her.
    alice->last_time_peers_loaded = UINT64_MAX / 2;
    alice_is_offline_ = false;
    run_until([&]() { return bob->shared_state.version == alice->shared_state.version; }, 60000);
    EXPECT_EQ(bob->shared_state.version, alice->shared_state.version);
}

TEST_F(GroupOfflineMember, ComesBackAfterThePasswordWasRemoved)
{
    set_password("");
    alice_is_offline_ = false;
    run_until([this]() { return connected(); }, 120000);
    EXPECT_TRUE(connected());
}

TEST_F(GroupOfflineMember, ComesBackThroughMemberAfterThePasswordWasRemoved)
{
    carol_ = create_tox(*carol_node_);
    bootstrap(carol_.get(), bob_.get(), *bob_node_);
    join(carol_.get(), "old");
    alice_is_offline_ = false;
    const GC_Chat *alice_chat = gc_get_group(alice_->m->group_handler, 0);
    const GC_Chat *bob_chat = gc_get_group(bob_->m->group_handler, 0);
    const GC_Chat *carol_chat = gc_get_group(carol_->m->group_handler, 0);
    ASSERT_NE(alice_chat, nullptr);
    ASSERT_NE(bob_chat, nullptr);
    ASSERT_NE(carol_chat, nullptr);
    const auto same_peers = [&]() {
        return alice_chat->peers_checksum == bob_chat->peers_checksum
            && alice_chat->peers_checksum == carol_chat->peers_checksum;
    };
    run_until(same_peers, 120000);
    ASSERT_TRUE(same_peers());

    // Bob goes offline while founder Alice removes the password and Carol syncs.
    bob_is_offline_ = true;
    skip_minutes(20);
    ASSERT_FALSE(connected());

    set_password("");
    run_until(
        [&]() {
            return carol_chat->shared_state.version == alice_chat->shared_state.version
                && carol_chat->shared_state.password_length == 0;
        },
        60000);
    ASSERT_EQ(carol_chat->shared_state.version, alice_chat->shared_state.version);
    ASSERT_EQ(carol_chat->shared_state.password_length, 0);

    // Founder goes offline before Bob returns with the outdated password.
    alice_is_offline_ = true;
    skip_minutes(20);

    bob_is_offline_ = false;
    run_until([this]() { return connected(); }, 120000);
    EXPECT_TRUE(connected());
    EXPECT_EQ(bob_chat->shared_state.version, alice_chat->shared_state.version);
    EXPECT_EQ(bob_chat->shared_state.password_length, 0);
    EXPECT_EQ(join_fail_, std::nullopt);
}

// Carol doesn't know about the password yet.
TEST_F(GroupOfflineMember, RemembersTheNewPassword)
{
    set_password("");
    alice_is_offline_ = false;
    run_until([this]() { return connected(); }, 120000);
    ASSERT_TRUE(connected());
    alice_is_offline_ = true;
    skip_minutes(20);
    carol_ = create_tox(*carol_node_);
    bootstrap(carol_.get(), bob_.get(), *bob_node_);
    join(carol_.get(), "");
    run_until([this]() { return connected(); }, 120000);
    ASSERT_TRUE(connected());

    set_password("new");
    join(bob_.get(), "new");
    run(20000);
    alice_is_offline_ = false;
    const GC_Chat *alice_chat = gc_get_group(alice_->m->group_handler, 0);
    const GC_Chat *bob_chat = gc_get_group(bob_->m->group_handler, 0);
    run_until([&]() { return bob_chat->shared_state.version == alice_chat->shared_state.version; },
        120000);
    EXPECT_EQ(bob_chat->shared_state.version, alice_chat->shared_state.version);
    EXPECT_EQ(join_fail_, std::nullopt);
}

class GroupOfSix : public ::testing::Test {
protected:
    static constexpr uint32_t kPeers = 6;

    void SetUp() override
    {
        std::unique_ptr<Tox_Options, decltype(&tox_options_free)> opts(
            tox_options_new(nullptr), tox_options_free);
        tox_options_set_ipv6_enabled(opts.get(), false);
        tox_options_set_local_discovery_enabled(opts.get(), false);
        for (uint32_t i = 0; i < kPeers; ++i) {
            nodes_.push_back(sim_.create_node());
            toxes_.push_back(nodes_.back()->create_tox(opts.get()));
            ASSERT_NE(toxes_.back(), nullptr);
        }
        uint8_t dht_id[TOX_PUBLIC_KEY_SIZE];
        tox_self_get_dht_id(toxes_[0].get(), dht_id);
        char ip[TOX_INET_ADDRSTRLEN];
        ip_parse_addr(&nodes_[0]->ip, ip, sizeof(ip));
        const uint16_t port = tox_self_get_udp_port(toxes_[0].get(), nullptr);
        for (uint32_t i = 1; i < kPeers; ++i) {
            ASSERT_TRUE(tox_bootstrap(toxes_[i].get(), ip, port, dht_id, nullptr));
        }
        run_until([]() { return false; }, 10000);

        const uint8_t name[] = "test";
        ASSERT_NE(tox_group_new(toxes_[0].get(), TOX_GROUP_PRIVACY_STATE_PUBLIC, name,
                      sizeof(name) - 1, name, sizeof(name) - 1, nullptr),
            UINT32_MAX);
        uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
        ASSERT_TRUE(tox_group_get_chat_id(toxes_[0].get(), 0, chat_id, nullptr));
        for (uint32_t i = 1; i < kPeers; ++i) {
            Tox_Err_Group_Join err;
            tox_group_join(toxes_[i].get(), chat_id, name, sizeof(name) - 1, nullptr, 0, &err);
            ASSERT_EQ(err, TOX_ERR_GROUP_JOIN_OK);
        }
        const auto any_connected = [this]() {
            for (uint32_t i = 0; i < kPeers; ++i) {
                if (confirmed_peers(i) > 0) {
                    return true;
                }
            }
            return false;
        };
        run_until(any_connected, 120000);
        ASSERT_TRUE(any_connected());
    }

    void run_until(std::function<bool()> condition, uint64_t timeout_ms)
    {
        sim_.run_until(
            [&]() {
                for (const auto &tox : toxes_) {
                    tox_iterate(tox.get(), nullptr);
                }
                return condition();
            },
            timeout_ms);
    }

    uint32_t confirmed_peers(uint32_t i) const
    {
        const GC_Chat *chat = gc_get_group(toxes_[i]->m->group_handler, 0);
        uint32_t count = 0;
        if (chat == nullptr) {
            return count;
        }
        for (uint32_t peer = 1; peer < chat->num_peers; ++peer) {
            const GC_Connection *gconn = get_gc_connection(chat, peer);
            if (gconn != nullptr && gconn->confirmed) {
                ++count;
            }
        }
        return count;
    }

    bool all_connected() const
    {
        for (uint32_t i = 0; i < kPeers; ++i) {
            if (confirmed_peers(i) != kPeers - 1) {
                return false;
            }
        }
        return true;
    }

    bool outage_ = false;
    tox::test::Simulation sim_{1};
    std::vector<std::unique_ptr<tox::test::SimulatedNode>> nodes_;
    std::vector<tox::test::SimulatedNode::ToxPtr> toxes_;
};

// The peers accept each other at about the same time, after they first ping the founder.
TEST_F(GroupOfSix, PeersThatJoinTogetherConnectWithoutATimeout)
{
    run_until([this]() { return all_connected(); }, 2 * GC_PING_TIMEOUT * 1000);
    for (uint32_t i = 0; i < kPeers; ++i) {
        EXPECT_EQ(confirmed_peers(i), kPeers - 1) << "peer " << i;
    }
}

// Two of them live together. Without internet, they only see each other.
TEST_F(GroupOfSix, FindsEveryoneAgainAfterALongOutage)
{
    run_until([this]() { return all_connected(); }, 60000);
    ASSERT_TRUE(all_connected());
    ASSERT_TRUE(
        tox_group_set_privacy_state(toxes_[0].get(), 0, TOX_GROUP_PRIVACY_STATE_PRIVATE, nullptr));
    run_until([]() { return false; }, 5000);

    outage_ = true;
    const auto at_home = [this](const IP_Port &addr) {
        return ip_equal(&addr.ip, &nodes_[0]->ip) || ip_equal(&addr.ip, &nodes_[1]->ip);
    };
    sim_.net().add_filter([this, at_home](const tox::test::Packet &p) {
        return !outage_ || at_home(p.from) == at_home(p.to);
    });
    for (int i = 0; i < 150; ++i) {
        sim_.advance_time(1000);
        for (const auto &tox : toxes_) {
            tox_iterate(tox.get(), nullptr);
        }
    }
    // We don't want to wait until everyone stops trying to reach the others.
    for (const auto &tox : toxes_) {
        GC_Chat *chat = gc_get_group(tox->m->group_handler, 0);
        ASSERT_NE(chat, nullptr);
        for (GC_TimedOutPeer &peer : chat->timeout_list) {
            peer = {};
        }
    }
    ASSERT_EQ(confirmed_peers(0), 1);
    ASSERT_EQ(confirmed_peers(2), kPeers - 3);

    outage_ = false;
    run_until([this]() { return all_connected(); }, 120000);
    EXPECT_TRUE(all_connected());
}

// A network partition splits a private group, but both sides keep enough reachable DHT nodes
// that onion_connection_status never drops. Once the partition heals, members still reconnect.
TEST(GroupNetwork, PrivateGroupReconnectsAfterPartitionWithoutStatusDrop)
{
    tox::test::Simulation sim{1};

    std::unique_ptr<Tox_Options, decltype(&tox_options_free)> opts(
        tox_options_new(nullptr), tox_options_free);
    tox_options_set_ipv6_enabled(opts.get(), false);
    tox_options_set_local_discovery_enabled(opts.get(), false);

    // 4 group members (0, 1 on side A; 2, 3 on side B) plus 6 shared DHT nodes (4..9)
    // reachable from both sides so onion_connection_status never drops during the split.
    constexpr uint32_t kMembers = 4;
    constexpr uint32_t kTotalNodes = 10;
    std::vector<std::unique_ptr<tox::test::SimulatedNode>> nodes;
    std::vector<tox::test::SimulatedNode::ToxPtr> toxes;
    nodes.reserve(kTotalNodes);
    toxes.reserve(kTotalNodes);
    for (uint32_t i = 0; i < kTotalNodes; ++i) {
        nodes.push_back(sim.create_node());
        toxes.push_back(nodes.back()->create_tox(opts.get()));
        ASSERT_NE(toxes.back(), nullptr);
    }

    const auto bootstrap_to = [&](uint32_t from, uint32_t to) {
        uint8_t dht_id[TOX_PUBLIC_KEY_SIZE];
        tox_self_get_dht_id(toxes[to].get(), dht_id);
        char ip[TOX_INET_ADDRSTRLEN];
        ip_parse_addr(&nodes[to]->ip, ip, sizeof(ip));
        ASSERT_TRUE(tox_bootstrap(toxes[from].get(), ip,
            tox_self_get_udp_port(toxes[to].get(), nullptr), dht_id, nullptr));
    };

    for (uint32_t i = 0; i < kTotalNodes; ++i) {
        if (i != 4) {
            bootstrap_to(i, 4);
        }
    }

    const auto iterate_all = [&]() {
        for (const auto &tox : toxes) {
            tox_iterate(tox.get(), nullptr);
        }
    };
    const auto confirmed_peers = [&](uint32_t i) {
        const GC_Chat *chat = gc_get_group(toxes[i]->m->group_handler, 0);
        uint32_t count = 0;
        for (uint32_t peer = 1; chat != nullptr && peer < chat->num_peers; ++peer) {
            const GC_Connection *gconn = get_gc_connection(chat, peer);
            if (gconn != nullptr && gconn->confirmed) {
                ++count;
            }
        }
        return count;
    };
    const auto all_connected = [&]() {
        for (uint32_t i = 0; i < kMembers; ++i) {
            if (confirmed_peers(i) != kMembers - 1) {
                return false;
            }
        }
        return true;
    };
    const auto all_online = [&]() {
        for (uint32_t i = 0; i < kMembers; ++i) {
            if (tox_self_get_connection_status(toxes[i].get()) == TOX_CONNECTION_NONE) {
                return false;
            }
        }
        return true;
    };

    sim.run_until(
        [&]() {
            iterate_all();
            return all_online();
        },
        30000);
    ASSERT_TRUE(all_online());

    const uint8_t name[] = "test";
    ASSERT_NE(tox_group_new(toxes[0].get(), TOX_GROUP_PRIVACY_STATE_PUBLIC, name, sizeof(name) - 1,
                  name, sizeof(name) - 1, nullptr),
        UINT32_MAX);
    uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
    ASSERT_TRUE(tox_group_get_chat_id(toxes[0].get(), 0, chat_id, nullptr));
    for (uint32_t i = 1; i < kMembers; ++i) {
        Tox_Err_Group_Join err;
        tox_group_join(toxes[i].get(), chat_id, name, sizeof(name) - 1, nullptr, 0, &err);
        ASSERT_EQ(err, TOX_ERR_GROUP_JOIN_OK);
    }

    sim.run_until(
        [&]() {
            iterate_all();
            return all_connected();
        },
        120000);
    ASSERT_TRUE(all_connected());

    ASSERT_TRUE(
        tox_group_set_privacy_state(toxes[0].get(), 0, TOX_GROUP_PRIVACY_STATE_PRIVATE, nullptr));
    sim.run_until(
        [&]() {
            iterate_all();
            for (uint32_t i = 0; i < kMembers; ++i) {
                const GC_Chat *chat = gc_get_group(toxes[i]->m->group_handler, 0);
                if (chat == nullptr || chat->shared_state.privacy_state != GI_PRIVATE) {
                    return false;
                }
            }
            return true;
        },
        15000);

    auto partitioned = std::make_shared<bool>(true);
    const IP side_a0 = nodes[0]->ip;
    const IP side_a1 = nodes[1]->ip;
    const IP side_b0 = nodes[2]->ip;
    const IP side_b1 = nodes[3]->ip;
    sim.net().add_filter([partitioned, side_a0, side_a1, side_b0, side_b1](const tox::test::Packet &p) {
        const auto is_side_a = [&](const IP_Port &addr) {
            return ip_equal(&addr.ip, &side_a0) || ip_equal(&addr.ip, &side_a1);
        };
        const auto is_side_b = [&](const IP_Port &addr) {
            return ip_equal(&addr.ip, &side_b0) || ip_equal(&addr.ip, &side_b1);
        };
        return !*partitioned
            || !((is_side_a(p.from) && is_side_b(p.to)) || (is_side_b(p.from) && is_side_a(p.to)));
    });

    bool dropped_offline = false;
    for (int i = 0; i < 300; ++i) {
        sim.advance_time(500);
        iterate_all();
        if (!all_online()) {
            dropped_offline = true;
        }
    }
    ASSERT_FALSE(dropped_offline);

    // Simulate partition lasting past GC_TIMED_OUT_STALE_TIMEOUT (15 min).
    for (uint32_t i = 0; i < kMembers; ++i) {
        GC_Chat *chat = gc_get_group(toxes[i]->m->group_handler, 0);
        ASSERT_NE(chat, nullptr);
        for (GC_TimedOutPeer &peer : chat->timeout_list) {
            peer = {};
        }
    }
    ASSERT_EQ(confirmed_peers(0), 1u);
    ASSERT_EQ(confirmed_peers(1), 1u);
    ASSERT_EQ(confirmed_peers(2), 1u);
    ASSERT_EQ(confirmed_peers(3), 1u);

    *partitioned = false;
    for (int i = 0; i < 840 && !all_connected(); ++i) {
        sim.advance_time(500);
        iterate_all();
        if (!all_online()) {
            dropped_offline = true;
        }
    }
    EXPECT_FALSE(dropped_offline);
    EXPECT_TRUE(all_connected());
}

// Alice is alone in the group when she restarts, and Bob can't sync her after he joins.
TEST(GroupNetwork, KeepsNewPeersAfterARestart)
{
    tox::test::Simulation sim{1};

    std::unique_ptr<Tox_Options, decltype(&tox_options_free)> opts(
        tox_options_new(nullptr), tox_options_free);
    tox_options_set_ipv6_enabled(opts.get(), false);
    tox_options_set_local_discovery_enabled(opts.get(), false);
    tox_options_set_experimental_groups_persistence(opts.get(), true);

    const std::unique_ptr<tox::test::SimulatedNode> alice_node = sim.create_node();
    const std::unique_ptr<tox::test::SimulatedNode> bob_node = sim.create_node();
    tox::test::SimulatedNode::ToxPtr alice = alice_node->create_tox(opts.get());
    const tox::test::SimulatedNode::ToxPtr bob = bob_node->create_tox(opts.get());
    ASSERT_NE(alice, nullptr);
    ASSERT_NE(bob, nullptr);

    const auto run_until = [&](const std::function<bool()> &condition, uint64_t timeout_ms) {
        sim.run_until(
            [&]() {
                tox_iterate(alice.get(), nullptr);
                tox_iterate(bob.get(), nullptr);
                return condition();
            },
            timeout_ms);
        return condition();
    };
    const auto connect_to_bob = [&]() {
        uint8_t dht_id[TOX_PUBLIC_KEY_SIZE];
        tox_self_get_dht_id(bob.get(), dht_id);
        char ip[TOX_INET_ADDRSTRLEN];
        ip_parse_addr(&bob_node->ip, ip, sizeof(ip));
        tox_bootstrap(alice.get(), ip, tox_self_get_udp_port(bob.get(), nullptr), dht_id, nullptr);
        return run_until(
            [&]() {
                return tox_friend_get_connection_status(alice.get(), 0, nullptr)
                    != TOX_CONNECTION_NONE
                    && tox_friend_get_connection_status(bob.get(), 0, nullptr)
                    != TOX_CONNECTION_NONE;
            },
            60000);
    };
    uint8_t public_key[TOX_PUBLIC_KEY_SIZE];
    tox_self_get_public_key(bob.get(), public_key);
    tox_friend_add_norequest(alice.get(), public_key, nullptr);
    tox_self_get_public_key(alice.get(), public_key);
    tox_friend_add_norequest(bob.get(), public_key, nullptr);

    const uint8_t name[] = "test";
    const uint32_t group_number = tox_group_new(alice.get(), TOX_GROUP_PRIVACY_STATE_PRIVATE, name,
        sizeof(name) - 1, name, sizeof(name) - 1, nullptr);
    ASSERT_NE(group_number, UINT32_MAX);
    std::vector<uint8_t> saved(tox_get_savedata_size(alice.get()));
    tox_get_savedata(alice.get(), saved.data());
    tox_options_set_savedata_type(opts.get(), TOX_SAVEDATA_TYPE_TOX_SAVE);
    tox_options_set_savedata_data(opts.get(), saved.data(), saved.size());
    alice.reset();
    alice = alice_node->create_tox(opts.get());
    ASSERT_NE(alice, nullptr);
    ASSERT_TRUE(connect_to_bob());

    tox_callback_group_invite(bob.get(),
        [](Tox *tox, uint32_t friend_number, const uint8_t *data, size_t length, const uint8_t *,
            size_t, void *) {
            const uint8_t bob_name[] = "bob";
            tox_group_invite_accept(tox, friend_number, data, length, bob_name,
                sizeof(bob_name) - 1, nullptr, 0, nullptr);
        });
    ASSERT_TRUE(tox_group_invite_friend(alice.get(), group_number, 0, nullptr));
    const auto bob_has_alice = [&]() {
        const GC_Chat *chat = gc_get_group(bob->m->group_handler, 0);
        const GC_Connection *gconn = chat == nullptr ? nullptr : get_gc_connection(chat, 1);
        return gconn != nullptr && gconn->confirmed;
    };
    ASSERT_TRUE(run_until(bob_has_alice, 60000));
    EXPECT_FALSE(
        run_until([&]() { return !bob_has_alice(); }, 2 * GC_CONFIRMED_PEER_TIMEOUT * 1000));
}

// Bob gets the id that the connection of the group had while it was public.
TEST(GroupNetwork, KeepsAFriendWhoGotTheOldIdOfAGroup)
{
    tox::test::Simulation sim{12345};
    const auto alice_node = sim.create_node();
    const auto bob_node = sim.create_node();
    const auto alice = alice_node->create_tox();
    const auto bob = bob_node->create_tox();
    ASSERT_NE(alice, nullptr);
    ASSERT_NE(bob, nullptr);

    const uint8_t name[] = "test";
    const uint32_t group = tox_group_new(alice.get(), TOX_GROUP_PRIVACY_STATE_PUBLIC, name,
        sizeof(name) - 1, name, sizeof(name) - 1, nullptr);
    ASSERT_TRUE(
        tox_group_set_privacy_state(alice.get(), group, TOX_GROUP_PRIVACY_STATE_PRIVATE, nullptr));
    ASSERT_TRUE(tox::test::connect_friends(sim, *alice_node, alice.get(), *bob_node, bob.get()));

    ASSERT_TRUE(tox_group_leave(alice.get(), group, nullptr, 0, nullptr));
    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), nullptr);
            tox_iterate(bob.get(), nullptr);
            return false;
        },
        1000);

    EXPECT_NE(tox_friend_get_connection_status(bob.get(), 0, nullptr), TOX_CONNECTION_NONE);
}

// The founder and three members, who can all set the topic.
class GroupTopic : public ::testing::Test {
protected:
    static constexpr uint32_t kPeers = 4;

    void SetUp() override
    {
        std::unique_ptr<Tox_Options, decltype(&tox_options_free)> opts(
            tox_options_new(nullptr), tox_options_free);
        tox_options_set_ipv6_enabled(opts.get(), false);
        tox_options_set_local_discovery_enabled(opts.get(), false);

        for (uint32_t i = 0; i < kPeers; ++i) {
            nodes_.push_back(sim_.create_node());
            toxes_.push_back(nodes_.back()->create_tox(opts.get()));
            ASSERT_NE(toxes_.back(), nullptr);
            // Tests calling handle_gc_lossless_helper pass null userdata.
            gc_callback_moderation(toxes_.back()->m, nullptr);
        }
        uint8_t dht_id[TOX_PUBLIC_KEY_SIZE];
        tox_self_get_dht_id(toxes_[0].get(), dht_id);
        char ip[TOX_INET_ADDRSTRLEN];
        ip_parse_addr(&nodes_[0]->ip, ip, sizeof(ip));
        for (uint32_t i = 1; i < kPeers; ++i) {
            ASSERT_TRUE(tox_bootstrap(toxes_[i].get(), ip,
                tox_self_get_udp_port(toxes_[0].get(), nullptr), dht_id, nullptr));
        }
        run_until([]() { return false; }, 10000);

        const uint8_t name[] = "test";
        ASSERT_EQ(tox_group_new(toxes_[0].get(), TOX_GROUP_PRIVACY_STATE_PUBLIC, name,
                      sizeof(name) - 1, name, sizeof(name) - 1, nullptr),
            0);
        ASSERT_TRUE(
            tox_group_set_topic_lock(toxes_[0].get(), 0, TOX_GROUP_TOPIC_LOCK_DISABLED, nullptr));
        uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
        ASSERT_TRUE(tox_group_get_chat_id(toxes_[0].get(), 0, chat_id, nullptr));
        for (uint32_t i = 1; i < kPeers; ++i) {
            ASSERT_EQ(tox_group_join(
                          toxes_[i].get(), chat_id, name, sizeof(name) - 1, nullptr, 0, nullptr),
                0);
        }
        ASSERT_TRUE(run_until([this]() { return all_connected(); }, 120000));
    }

    bool run_until(const std::function<bool()> &condition, uint64_t timeout_ms)
    {
        sim_.run_until(
            [&]() {
                for (const auto &tox : toxes_) {
                    tox_iterate(tox.get(), nullptr);
                }
                return condition();
            },
            timeout_ms);
        return condition();
    }

    GC_Chat &chat(uint32_t i)
    {
        GC_Chat *chat = gc_get_group(toxes_[i]->m->group_handler, 0);
        if (chat == nullptr) {
            std::abort();
        }
        return *chat;
    }

    GC_Connection &connection_to(uint32_t i, uint32_t peer)
    {
        GC_Connection *gconn = get_gc_connection(
            &chat(i), get_peer_number_of_enc_pk(&chat(i), chat(peer).self_public_key.enc, false));
        if (gconn == nullptr) {
            std::abort();
        }
        return *gconn;
    }

    bool all_connected()
    {
        for (uint32_t i = 0; i < kPeers; ++i) {
            for (uint32_t peer = 0; peer < kPeers; ++peer) {
                if (get_peer_number_of_enc_pk(&chat(i), chat(peer).self_public_key.enc, true)
                    == -1) {
                    return false;
                }
            }
        }
        return true;
    }

    void set_topic(uint32_t i, const std::string &topic)
    {
        ASSERT_TRUE(tox_group_set_topic(toxes_[i].get(), 0,
            reinterpret_cast<const uint8_t *>(topic.data()), topic.size(), nullptr));
    }

    void make_observer(uint32_t i)
    {
        const int peer_number
            = get_peer_number_of_enc_pk(&chat(0), chat(i).self_public_key.enc, true);
        ASSERT_GT(peer_number, 0);
        ASSERT_EQ(
            gc_set_peer_role(toxes_[0]->m, 0, chat(0).peers[peer_number].peer_id, GR_OBSERVER), 0);
        run_until([]() { return false; }, 3000);
    }

    void set_peer_role(uint32_t i, Group_Role role)
    {
        const int peer_number
            = get_peer_number_of_enc_pk(&chat(0), chat(i).self_public_key.enc, true);
        ASSERT_GT(peer_number, 0);
        ASSERT_EQ(gc_set_peer_role(toxes_[0]->m, 0, chat(0).peers[peer_number].peer_id, role), 0);
        run_until([]() { return false; }, 3000);
    }

    bool is_observer_on(uint32_t viewer, uint32_t target)
    {
        return sanctions_list_is_observer(
            &chat(viewer).moderation, chat(target).self_public_key.enc);
    }

    bool is_sanctions_sorted(uint32_t viewer)
    {
        const Moderation &mod = chat(viewer).moderation;
        for (uint16_t i = 1; i < mod.num_sanctions; ++i) {
            if (std::memcmp(
                    mod.sanctions[i - 1].signature, mod.sanctions[i].signature, SIGNATURE_SIZE)
                > 0) {
                return false;
            }
        }
        return true;
    }

    std::vector<uint8_t> make_sanctions_list_as(
        uint32_t mod_idx, const std::vector<uint32_t> &targets)
    {
        std::vector<std::pair<const uint8_t *, uint64_t>> entries;
        entries.reserve(targets.size());
        for (const uint32_t target : targets) {
            entries.emplace_back(chat(target).self_public_key.enc, 1);
        }
        return make_raw_sanctions_list_as(mod_idx, entries);
    }

    // Build and sign a sanctions list containing explicit (enc_pk, time_set) entries,
    // allowing duplicate target keys with distinct timestamps.
    std::vector<uint8_t> make_raw_sanctions_list_as(
        uint32_t mod_idx, const std::vector<std::pair<const uint8_t *, uint64_t>> &entries)
    {
        Moderation &mod = chat(mod_idx).moderation;
        const uint16_t num = static_cast<uint16_t>(entries.size());
        sanctions_list_cleanup(&mod);
        if (num > 0) {
            mod.sanctions
                = static_cast<Mod_Sanction *>(mem_valloc(mod.mem, num, sizeof(Mod_Sanction)));
            EXPECT_NE(mod.sanctions, nullptr);
            mod.num_sanctions = num;
            for (uint16_t i = 0; i < num; ++i) {
                Mod_Sanction &s = mod.sanctions[i];
                s = {};
                std::memcpy(s.setter_public_sig_key, mod.self_public_sig_key, SIG_PUBLIC_KEY_SIZE);
                s.time_set = entries[i].second;
                s.type = SA_OBSERVER;
                std::memcpy(s.target_public_enc_key, entries[i].first, ENC_PUBLIC_KEY_SIZE);
                uint8_t packed[MOD_SANCTION_PACKED_SIZE];
                const int packed_len = sanctions_list_pack(packed, sizeof(packed), &s, 1, nullptr);
                EXPECT_GT(packed_len, SIGNATURE_SIZE);
                EXPECT_TRUE(crypto_signature_create(
                    s.signature, packed, packed_len - SIGNATURE_SIZE, mod.self_secret_sig_key));
            }
        }
        EXPECT_TRUE(sanctions_list_make_creds(&mod));
        std::vector<uint8_t> data(
            sizeof(uint16_t) + num * MOD_SANCTION_PACKED_SIZE + MOD_SANCTIONS_CREDS_SIZE);
        net_pack_u16(data.data(), num);
        EXPECT_GT(sanctions_list_pack(data.data() + sizeof(uint16_t),
                      data.size() - sizeof(uint16_t), mod.sanctions, num, &mod.sanctions_creds),
            0);
        return data;
    }

    void deliver_sanctions_list(
        uint32_t sender, const std::vector<uint8_t> &packet, const std::vector<uint32_t> &to)
    {
        for (const uint32_t receiver : to) {
            if (receiver == sender) {
                continue;
            }
            const int peer_number = get_peer_number_of_enc_pk(
                &chat(receiver), chat(sender).self_public_key.enc, true);
            ASSERT_GT(peer_number, 0);
            EXPECT_TRUE(
                handle_gc_lossless_helper(toxes_[receiver]->m->group_handler, &chat(receiver),
                    peer_number, packet.data(), packet.size(), GP_SANCTIONS_LIST, nullptr));
        }
    }

    std::vector<uint8_t> queued_packets_since(uint32_t from, uint32_t to, uint64_t since_id)
    {
        const GC_Connection &gconn = connection_to(from, to);
        std::vector<std::pair<uint64_t, uint8_t>> entries;
        if (gconn.send_array != nullptr) {
            for (uint16_t i = 0; i < GCC_BUFFER_SIZE; ++i) {
                const GC_Message_Array_Entry &entry = gconn.send_array[i];
                if (entry.data != nullptr && entry.message_id >= since_id) {
                    entries.emplace_back(entry.message_id, entry.packet_type);
                }
            }
        }
        std::sort(entries.begin(), entries.end());
        std::vector<uint8_t> types;
        types.reserve(entries.size());
        for (const auto &entry : entries) {
            types.push_back(entry.second);
        }
        return types;
    }

    void lock_topic(Tox_Group_Topic_Lock lock)
    {
        ASSERT_TRUE(tox_group_set_topic_lock(toxes_[0].get(), 0, lock, nullptr));
    }

    std::string topic(uint32_t i)
    {
        return std::string(
            reinterpret_cast<const char *>(chat(i).topic_info.topic), chat(i).topic_info.length);
    }

    tox::test::Simulation sim_{1};
    std::vector<std::unique_ptr<tox::test::SimulatedNode>> nodes_;
    std::vector<tox::test::SimulatedNode::ToxPtr> toxes_;
};

TEST_F(GroupTopic, IsTheSameForAllAfterSeveralMembersChangeIt)
{
    for (int round = 0; round < 10; ++round) {
        for (uint32_t i = 1; i < kPeers; ++i) {
            set_topic(i, "round " + std::to_string(round) + " from " + std::to_string(i));
        }
        run_until([]() { return false; }, 3000);
        for (uint32_t i = 1; i < kPeers; ++i) {
            EXPECT_EQ(topic(i), topic(0)) << "round " << round << ", member " << i;
        }
    }
}

TEST_F(GroupTopic, IsNotTakenFromPeersWhoCanNotSetIt)
{
    set_topic(1, "ours");
    run_until([]() { return false; }, 3000);

    // Somebody who doesn't know the password never gets confirmed.
    for (uint32_t i = 0; i < 3; ++i) {
        connection_to(i, 3).confirmed = false;
    }
    set_topic(3, "stranger");
    run_until([]() { return false; }, 1000);
    for (uint32_t i = 0; i < 3; ++i) {
        EXPECT_EQ(topic(i), "ours") << "member " << i;
        connection_to(i, 3).confirmed = true;
    }

    // An observer who changed their client can sign a topic with a new key.
    make_observer(3);
    GC_Chat &observer = chat(3);
    Extended_Public_Key public_key;
    Extended_Secret_Key secret_key;
    ASSERT_TRUE(create_extended_keypair(&public_key, &secret_key, observer.rng));
    memcpy(observer.self_public_key.sig, public_key.sig, sizeof(public_key.sig));
    memcpy(observer.secrets->self_secret_key.sig, secret_key.sig, sizeof(secret_key.sig));
    observer.peers[0].role = GR_USER;
    set_topic(3, "observer");
    run_until([]() { return false; }, 1000);
    for (uint32_t i = 0; i < 3; ++i) {
        EXPECT_EQ(topic(i), "ours") << "member " << i;
    }
}

TEST_F(GroupTopic, IsNotReplacedByAnOutdatedOneAfterARestart)
{
    set_topic(0, "old");
    run_until([]() { return false; }, 3000);
    const GC_TopicInfo old_topic = chat(1).topic_info;
    std::array<uint8_t, SIGNATURE_SIZE> old_sig;
    memcpy(old_sig.data(), chat(1).topic_sig, old_sig.size());
    lock_topic(TOX_GROUP_TOPIC_LOCK_ENABLED);
    set_topic(0, "new");
    lock_topic(TOX_GROUP_TOPIC_LOCK_DISABLED);
    run_until([]() { return false; }, 15000);
    ASSERT_EQ(topic(1), "new");

    // Member 1 was offline during all that. The founder restarts and gets their topic first.
    chat(1).topic_info = old_topic;
    memcpy(chat(1).topic_sig, old_sig.data(), old_sig.size());
    chat(0).topic_prev_checksum = 0;
    chat(0).time_connected = mono_time_get(chat(0).mono_time);
    const std::vector<uint8_t> flags = {0, kGfTopic};
    EXPECT_TRUE(handle_gc_lossless_helper(toxes_[1]->m->group_handler, &chat(1),
        get_peer_number_of_enc_pk(&chat(1), chat(0).self_public_key.enc, true), flags.data(),
        flags.size(), GP_SYNC_REQUEST, nullptr));
    run_until([]() { return false; }, 1000);
    EXPECT_EQ(topic(0), "new");
}

TEST_F(GroupTopic, IsNotReplacedByThePreviousOneAfterTheFounderSignedItAgain)
{
    set_topic(1, "old");
    run_until([]() { return false; }, 3000);
    const GC_TopicInfo old_topic = chat(1).topic_info;
    std::array<uint8_t, SIGNATURE_SIZE> old_sig;
    memcpy(old_sig.data(), chat(1).topic_sig, old_sig.size());
    set_topic(3, "new");
    run_until([]() { return false; }, 3000);
    make_observer(3);
    ASSERT_EQ(topic(2), "new");

    // Member 1 missed the new topic and sends the old one.
    chat(1).topic_info = old_topic;
    memcpy(chat(1).topic_sig, old_sig.data(), old_sig.size());
    const std::vector<uint8_t> flags = {0, kGfTopic};
    for (const uint32_t i : {0u, 2u}) {
        EXPECT_TRUE(handle_gc_lossless_helper(toxes_[1]->m->group_handler, &chat(1),
            get_peer_number_of_enc_pk(&chat(1), chat(i).self_public_key.enc, true), flags.data(),
            flags.size(), GP_SYNC_REQUEST, nullptr));
    }
    run_until([]() { return false; }, 1000);
    EXPECT_EQ(topic(0), "new");
    EXPECT_EQ(topic(2), "new");
}

TEST_F(GroupTopic, IsReplacedIfAFormerModeratorSetIt)
{
    lock_topic(TOX_GROUP_TOPIC_LOCK_ENABLED);
    set_topic(0, "ours");
    run_until([]() { return false; }, 3000);
    // The founder doesn't know this topic. Member 2 got it before the demotion of member 1.
    GC_TopicInfo &info = chat(2).topic_info;
    ++info.topic[0];
    info.version += 5;
    ++info.checksum;
    memcpy(info.public_sig_key, chat(1).self_public_key.sig, SIG_PUBLIC_KEY_SIZE);
    ++chat(2).topic_sig[0];
    EXPECT_TRUE(run_until([&]() { return topic(2) == "ours"; }, 30000));
    EXPECT_EQ(topic(0), "ours");
}

TEST_F(GroupTopic, IsReplacedIfAnObserverSetIt)
{
    set_topic(1, "ours");
    make_observer(3);
    // They set it before they know that they're an observer.
    chat(3).peers[0].role = GR_USER;
    set_topic(3, "theirs");
    EXPECT_TRUE(run_until([&]() { return topic(3) == "ours"; }, 30000));
    EXPECT_EQ(topic(0), "ours");
}

TEST_F(GroupTopic, IsSignedByTheFounderIfAnObserverSetIt)
{
    set_topic(3, "theirs");
    run_until([]() { return false; }, 3000);
    const GC_TopicInfo info = chat(0).topic_info;
    make_observer(3);

    // Another member missed it, and the founder gets the topic back from them.
    chat(0).topic_info = info;
    make_observer(2);
    EXPECT_EQ(topic(0), "theirs");
    for (uint32_t i = 0; i < 2; ++i) {
        EXPECT_EQ(0,
            std::memcmp(chat(i).topic_info.public_sig_key, chat(0).self_public_key.sig,
                SIG_PUBLIC_KEY_SIZE));
    }
}

TEST_F(GroupTopic, FounderTopicIsAcceptedWhileOnSanctionsList)
{
    set_peer_role(1, GR_MODERATOR);
    set_topic(1, "initial");
    run_until([]() { return false; }, 3000);

    // Put the founder on the sanctions list twice alongside two other observers.
    const std::vector<uint8_t> list = make_raw_sanctions_list_as(1,
        {
            {chat(0).self_public_key.enc, 1},
            {chat(0).self_public_key.enc, 2},
            {chat(2).self_public_key.enc, 1},
            {chat(3).self_public_key.enc, 1},
        });
    deliver_sanctions_list(1, list, {0, 2, 3});
    for (uint32_t i = 0; i < kPeers; ++i) {
        ASSERT_EQ(chat(i).moderation.num_sanctions, 4u) << "member " << i;
        ASSERT_TRUE(is_observer_on(i, 0)) << "member " << i;
        ASSERT_TRUE(is_observer_on(i, 2)) << "member " << i;
        ASSERT_TRUE(is_observer_on(i, 3)) << "member " << i;
    }

    const uint64_t since = connection_to(0, 1).send_message_id;
    set_topic(0, "cats");
    const std::vector<uint8_t> sent = queued_packets_since(0, 1, since);
    ASSERT_EQ(sent.size(), 2u);
    EXPECT_EQ(sent[0], GP_SANCTIONS_LIST);
    EXPECT_EQ(sent[1], GP_TOPIC);

    run_until([]() { return false; }, 3000);
    for (uint32_t i = 0; i < kPeers; ++i) {
        EXPECT_EQ(topic(i), "cats") << "member " << i;
        EXPECT_EQ(chat(i).moderation.num_sanctions, 2u) << "member " << i;
        EXPECT_FALSE(is_observer_on(i, 0)) << "member " << i;
        EXPECT_TRUE(is_observer_on(i, 2)) << "member " << i;
        EXPECT_TRUE(is_observer_on(i, 3)) << "member " << i;
        EXPECT_TRUE(is_sanctions_sorted(i)) << "member " << i;
    }
}

TEST_F(GroupTopic, FounderTopicIsAcceptedBeforeFounderSeesSanctionsList)
{
    set_peer_role(1, GR_MODERATOR);
    set_topic(1, "initial");
    run_until([]() { return false; }, 3000);

    // Members 1, 2, and 3 have the founder on the sanctions list; the founder does not yet.
    const std::vector<uint8_t> list = make_sanctions_list_as(1, {0, 2, 3});
    deliver_sanctions_list(1, list, {2, 3});
    ASSERT_FALSE(is_observer_on(0, 0));
    for (uint32_t i = 1; i < kPeers; ++i) {
        ASSERT_TRUE(is_observer_on(i, 0)) << "member " << i;
    }

    set_topic(0, "cats");
    ASSERT_TRUE(run_until(
        [&]() { return topic(1) == "cats" && topic(2) == "cats" && topic(3) == "cats"; }, 2000));
    for (uint32_t i = 0; i < kPeers; ++i) {
        EXPECT_EQ(topic(i), "cats") << "member " << i;
    }

    // The founder's topic counts on members that still have the founder on the sanctions list:
    // sync checks do not request a lower-checksum topic, and a recent reversion is rejected.
    const GC_Chat &peer2 = chat(2);
    ASSERT_FALSE(is_observer_on(0, 0));
    ASSERT_TRUE(is_observer_on(2, 0));
    ASSERT_TRUE(is_observer_on(3, 0));
    const uint16_t flags = gc_make_sync_flags(&peer2, &connection_to(2, 3), peer2.peers_checksum, 0,
        peer2.shared_state.version, peer2.moderation.sanctions_creds.version, peer2.roles_checksum,
        peer2.topic_info.version, static_cast<uint16_t>(peer2.topic_info.checksum - 1));
    EXPECT_EQ(flags & kGfTopic, 0u);

    set_topic(1, "initial");
    run_until([]() { return false; }, 1000);
    EXPECT_EQ(topic(2), "cats");
    EXPECT_EQ(topic(3), "cats");

    // A moderator who is also on the sanctions list can still set the topic.
    const std::vector<uint8_t> mod_list = make_sanctions_list_as(1, {0, 1, 2, 3});
    deliver_sanctions_list(1, mod_list, {0, 2, 3});
    set_topic(1, "dogs");
    run_until([]() { return false; }, 3000);
    for (uint32_t i = 0; i < kPeers; ++i) {
        EXPECT_EQ(topic(i), "dogs") << "member " << i;
    }
}

TEST_F(GroupTopic, FounderRemovesSelfFromSanctionsOnLockUnlockAndDemote)
{
    set_peer_role(1, GR_MODERATOR);

    // 1. Locking the topic removes the founder while keeping both other observers.
    set_topic(1, "before_lock");
    run_until([]() { return false; }, 3000);
    const std::vector<uint8_t> list1 = make_sanctions_list_as(1, {0, 2, 3});
    deliver_sanctions_list(1, list1, {0, 2, 3});
    lock_topic(TOX_GROUP_TOPIC_LOCK_ENABLED);
    run_until([]() { return false; }, 3000);
    for (uint32_t i = 0; i < kPeers; ++i) {
        EXPECT_FALSE(is_observer_on(i, 0)) << "lock, member " << i;
        EXPECT_TRUE(is_observer_on(i, 2)) << "lock, member " << i;
        EXPECT_TRUE(is_observer_on(i, 3)) << "lock, member " << i;
        EXPECT_TRUE(is_sanctions_sorted(i)) << "lock, member " << i;
    }

    // 2. Unlocking the topic removes the founder while keeping both other observers.
    set_topic(1, "while_locked");
    run_until([]() { return false; }, 3000);
    const std::vector<uint8_t> list2 = make_sanctions_list_as(1, {0, 2, 3});
    deliver_sanctions_list(1, list2, {0, 2, 3});
    lock_topic(TOX_GROUP_TOPIC_LOCK_DISABLED);
    run_until([]() { return false; }, 3000);
    for (uint32_t i = 0; i < kPeers; ++i) {
        EXPECT_FALSE(is_observer_on(i, 0)) << "unlock, member " << i;
        EXPECT_TRUE(is_observer_on(i, 2)) << "unlock, member " << i;
        EXPECT_TRUE(is_observer_on(i, 3)) << "unlock, member " << i;
        EXPECT_TRUE(is_sanctions_sorted(i)) << "unlock, member " << i;
    }

    // 3. Demoting the moderator who signed the list removes all founder entries and re-signs
    // both other observers. Member 3 is restored to user and sets the topic so update_gc_topic
    // does not run on demotion.
    set_peer_role(3, GR_USER);
    set_topic(3, "before_demote");
    run_until([]() { return false; }, 3000);
    const std::array<uint8_t, ENC_PUBLIC_KEY_SIZE> extra_obs = {0x42, 0x24};
    const std::vector<uint8_t> list3 = make_raw_sanctions_list_as(1,
        {
            {chat(0).self_public_key.enc, 1},
            {chat(0).self_public_key.enc, 2},
            {chat(2).self_public_key.enc, 1},
            {extra_obs.data(), 1},
        });
    deliver_sanctions_list(1, list3, {0, 2, 3});
    for (uint32_t i = 0; i < kPeers; ++i) {
        ASSERT_EQ(chat(i).moderation.num_sanctions, 4u) << "pre-demote, member " << i;
        ASSERT_TRUE(is_observer_on(i, 0)) << "pre-demote, member " << i;
        ASSERT_TRUE(is_observer_on(i, 2)) << "pre-demote, member " << i;
        ASSERT_TRUE(sanctions_list_is_observer(&chat(i).moderation, extra_obs.data()))
            << "pre-demote, member " << i;
        ASSERT_FALSE(is_observer_on(i, 3)) << "pre-demote, member " << i;
    }
    set_peer_role(1, GR_USER);
    for (uint32_t i = 0; i < kPeers; ++i) {
        EXPECT_EQ(topic(i), "before_demote") << "demote, member " << i;
        EXPECT_EQ(chat(i).moderation.num_sanctions, 2u) << "demote, member " << i;
        EXPECT_FALSE(is_observer_on(i, 0)) << "demote, member " << i;
        EXPECT_TRUE(is_observer_on(i, 2)) << "demote, member " << i;
        EXPECT_TRUE(sanctions_list_is_observer(&chat(i).moderation, extra_obs.data()))
            << "demote, member " << i;
        EXPECT_TRUE(is_sanctions_sorted(i)) << "demote, member " << i;
    }
}

TEST_F(GroupTopic, FounderRemovesSelfWhenReceivingListWithOwnTopic)
{
    set_peer_role(1, GR_MODERATOR);
    set_topic(0, "founder_topic");
    run_until([]() { return false; }, 3000);

    const std::vector<uint8_t> list = make_sanctions_list_as(1, {0, 2, 3});
    deliver_sanctions_list(1, list, {2, 3});
    const uint64_t since = connection_to(0, 1).send_message_id;
    deliver_sanctions_list(1, list, {0});

    // Receiving the list sends at most one sanctions list and one topic.
    const std::vector<uint8_t> sent = queued_packets_since(0, 1, since);
    ASSERT_EQ(sent.size(), 2u);
    EXPECT_EQ(sent[0], GP_SANCTIONS_LIST);
    EXPECT_EQ(sent[1], GP_TOPIC);

    run_until([]() { return false; }, 3000);
    for (uint32_t i = 0; i < kPeers; ++i) {
        EXPECT_EQ(topic(i), "founder_topic") << "member " << i;
        EXPECT_FALSE(is_observer_on(i, 0)) << "member " << i;
        EXPECT_TRUE(is_observer_on(i, 2)) << "member " << i;
        EXPECT_TRUE(is_observer_on(i, 3)) << "member " << i;
        EXPECT_TRUE(is_sanctions_sorted(i)) << "member " << i;
    }
}

TEST_F(GroupTopic, ObserverTopicIsIgnored)
{
    set_topic(1, "ours");
    run_until([]() { return false; }, 3000);
    make_observer(2);
    make_observer(3);

    chat(3).peers[0].role = GR_USER;
    set_topic(3, "theirs");
    run_until([]() { return false; }, 3000);
    for (uint32_t i = 0; i < 3; ++i) {
        EXPECT_EQ(topic(i), "ours") << "member " << i;
    }
}

TEST_F(GroupTopic, FounderNotOnSanctionsListSendsOnlyTopic)
{
    make_observer(2);
    make_observer(3);
    ASSERT_FALSE(is_observer_on(0, 0));

    const uint32_t version = chat(0).moderation.sanctions_creds.version;
    std::array<uint64_t, kPeers> since{};
    for (uint32_t i = 1; i < kPeers; ++i) {
        since[i] = connection_to(0, i).send_message_id;
    }

    set_topic(0, "plain");
    EXPECT_EQ(chat(0).moderation.sanctions_creds.version, version);
    for (uint32_t i = 1; i < kPeers; ++i) {
        const std::vector<uint8_t> sent = queued_packets_since(0, i, since[i]);
        ASSERT_EQ(sent.size(), 1u) << "peer " << i;
        EXPECT_EQ(sent[0], GP_TOPIC) << "peer " << i;
    }

    run_until([]() { return false; }, 3000);
    for (uint32_t i = 0; i < kPeers; ++i) {
        EXPECT_EQ(topic(i), "plain") << "member " << i;
    }
}

// A simulated network with a TCP relay that everyone knows.
class GroupOverRelay : public ::testing::Test {
protected:
    static constexpr uint16_t kRelayPort = 443;

    void SetUp() override { relay_ = create_tox(true, kRelayPort); }

    Tox *create_tox(bool udp_enabled, uint16_t tcp_port = 0)
    {
        std::unique_ptr<Tox_Options, decltype(&tox_options_free)> opts(
            tox_options_new(nullptr), tox_options_free);
        tox_options_set_ipv6_enabled(opts.get(), false);
        tox_options_set_local_discovery_enabled(opts.get(), false);
        tox_options_set_udp_enabled(opts.get(), udp_enabled);
        tox_options_set_tcp_port(opts.get(), tcp_port);
        nodes_.push_back(sim_.create_node());
        toxes_.push_back(nodes_.back()->create_tox(opts.get()));
        Tox *tox = toxes_.back().get();

        if (relay_ != nullptr) {
            add_relay(tox, 0);
        }
        return tox;
    }

    void add_relay(Tox *tox, size_t index)
    {
        EXPECT_TRUE(tox::test::bootstrap(tox, *nodes_[index], toxes_[index].get(), kRelayPort));
    }

    void iterate()
    {
        for (const auto &tox : toxes_) {
            if (tox.get() != asleep_) {
                tox_iterate(tox.get(), nullptr);
            }
        }
    }

    // Faster than `run_until` because of the bigger steps.
    void skip_seconds(int seconds)
    {
        for (int i = 0; i < seconds * 5; ++i) {
            sim_.advance_time(200);
            iterate();
        }
    }

    bool run_until(std::function<bool()> condition, uint64_t timeout_ms)
    {
        bool done = false;
        sim_.run_until(
            [&]() {
                iterate();
                return done = condition();
            },
            timeout_ms);
        return done;
    }

    // Peer 0 is ourselves.
    static const GC_Connection *conn(const Tox *tox, int peer_number)
    {
        const GC_Chat *chat = gc_get_group(tox->m->group_handler, 0);
        return chat == nullptr ? nullptr : get_gc_connection(chat, peer_number);
    }

    static bool is_connected_to_two(const Tox *tox)
    {
        return conn(tox, 1) != nullptr && conn(tox, 1)->confirmed && conn(tox, 2) != nullptr
            && conn(tox, 2)->confirmed;
    }

    // They accept every invite from Alice.
    void add_friends(Tox *alice, const std::vector<Tox *> &friends)
    {
        uint8_t alice_pk[TOX_PUBLIC_KEY_SIZE];
        tox_self_get_public_key(alice, alice_pk);
        for (Tox *tox : friends) {
            uint8_t friend_pk[TOX_PUBLIC_KEY_SIZE];
            tox_self_get_public_key(tox, friend_pk);
            tox_friend_add_norequest(alice, friend_pk, nullptr);
            tox_friend_add_norequest(tox, alice_pk, nullptr);
            tox_callback_group_invite(tox,
                [](Tox *invited, uint32_t friend_number, const uint8_t *data, size_t length,
                    const uint8_t *, size_t, void *) {
                    tox_group_invite_accept(invited, friend_number, data, length, kName,
                        sizeof(kName), nullptr, 0, nullptr);
                });
        }
        ASSERT_TRUE(run_until(
            [&]() {
                for (uint32_t i = 0; i < friends.size(); ++i) {
                    if (tox_friend_get_connection_status(alice, i, nullptr)
                        == TOX_CONNECTION_NONE) {
                        return false;
                    }
                }
                return true;
            },
            60000));
    }

    static constexpr uint8_t kName[] = {'t', 'e', 's', 't'};

    bool outage_ = false;
    const Tox *asleep_ = nullptr;
    tox::test::Simulation sim_{1};
    std::vector<std::unique_ptr<tox::test::SimulatedNode>> nodes_;
    std::vector<tox::test::SimulatedNode::ToxPtr> toxes_;
    Tox *relay_ = nullptr;
};

TEST_F(GroupOverRelay, PeersConnectRightAfterTheHandshake)
{
    Tox *alice = create_tox(false);
    Tox *bob = create_tox(false);
    tox_group_new(
        alice, TOX_GROUP_PRIVACY_STATE_PUBLIC, kName, sizeof(kName), kName, sizeof(kName), nullptr);
    uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
    ASSERT_TRUE(tox_group_get_chat_id(alice, 0, chat_id, nullptr));
    tox_group_join(bob, chat_id, kName, sizeof(kName), nullptr, 0, nullptr);

    ASSERT_TRUE(
        run_until([&]() { return conn(bob, 1) != nullptr && conn(bob, 1)->handshaked; }, 120000));
    EXPECT_TRUE(run_until(
        [&]() {
            const GC_Connection *gconn = conn(bob, 1);
            return gconn != nullptr && gconn->confirmed;
        },
        1000));
}

// Bob and Carol can't send UDP packets to each other.
TEST_F(GroupOverRelay, ConnectsPeersWhoCantReachEachOtherDirectly)
{
    Tox *alice = create_tox(true);
    Tox *bob = create_tox(true);
    Tox *carol = create_tox(true);
    const IP bob_ip = nodes_[2]->ip;
    const IP carol_ip = nodes_[3]->ip;
    sim_.net().add_filter([=](tox::test::Packet &p) {
        const bool is_bob_to_carol = ip_equal(&p.from.ip, &bob_ip) && ip_equal(&p.to.ip, &carol_ip);
        const bool is_carol_to_bob = ip_equal(&p.from.ip, &carol_ip) && ip_equal(&p.to.ip, &bob_ip);
        return p.is_tcp || !(is_bob_to_carol || is_carol_to_bob);
    });

    tox_group_new(alice, TOX_GROUP_PRIVACY_STATE_PRIVATE, kName, sizeof(kName), kName,
        sizeof(kName), nullptr);
    add_friends(alice, {bob, carol});
    // Nobody uses the relay when Carol joins.
    ASSERT_TRUE(tox_group_invite_friend(alice, 0, 0, nullptr));
    run_until([]() { return false; }, 60000);
    ASSERT_TRUE(tox_group_invite_friend(alice, 0, 1, nullptr));
    EXPECT_TRUE(run_until(
        [&]() { return is_connected_to_two(bob) && is_connected_to_two(carol); }, 120000));
}

// Bob is offline while Carol and Dave join. When he comes back, Alice is offline.
TEST_F(GroupOverRelay, MembersMeetWithoutTheOneWhoInvitedThem)
{
    Tox *alice = create_tox(true);
    Tox *bob = create_tox(true);
    Tox *carol = create_tox(true);
    Tox *dave = create_tox(true);
    tox_group_new(alice, TOX_GROUP_PRIVACY_STATE_PRIVATE, kName, sizeof(kName), kName,
        sizeof(kName), nullptr);
    add_friends(alice, {bob, carol, dave});

    ASSERT_TRUE(tox_group_invite_friend(alice, 0, 0, nullptr));
    ASSERT_TRUE(
        run_until([&]() { return conn(bob, 1) != nullptr && conn(bob, 1)->confirmed; }, 60000));
    ASSERT_TRUE(tox_group_disconnect(bob, 0, nullptr));
    run_until([]() { return false; }, 5000);

    ASSERT_TRUE(tox_group_invite_friend(alice, 0, 1, nullptr));
    ASSERT_TRUE(tox_group_invite_friend(alice, 0, 2, nullptr));
    ASSERT_TRUE(run_until(
        [&]() { return is_connected_to_two(carol) && is_connected_to_two(dave); }, 60000));
    ASSERT_TRUE(tox_group_disconnect(alice, 0, nullptr));
    run_until([]() { return false; }, 5000);

    uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
    ASSERT_TRUE(tox_group_get_chat_id(bob, 0, chat_id, nullptr));
    tox_group_join(bob, chat_id, kName, sizeof(kName), nullptr, 0, nullptr);
    // They try to meet him every few minutes. We don't want to wait that long.
    for (const Tox *tox : {carol, dave}) {
        GC_Chat *chat = gc_get_group(tox->m->group_handler, 0);
        ASSERT_NE(chat, nullptr);
        chat->last_never_met_try = 0;
    }
    EXPECT_TRUE(run_until([&]() { return is_connected_to_two(bob); }, 20000));
}

// Others only know the relays that Alice had before.
class GroupOwnRelays : public GroupOverRelay {
protected:
    static constexpr size_t kRelays = 6;

    void SetUp() override
    {
        GroupOverRelay::SetUp();
        for (size_t i = 1; i < kRelays; ++i) {
            create_tox(true, kRelayPort);
        }
        alice_ = create_tox(true);
        connect();
        tox_group_new(alice_, TOX_GROUP_PRIVACY_STATE_PRIVATE, kName, sizeof(kName), kName,
            sizeof(kName), nullptr);
        chat_ = gc_get_group(alice_->m->group_handler, 0);
        ASSERT_NE(chat_, nullptr);
        ASSERT_TRUE(
            run_until([&]() { return own_relays().size() == NUM_ONION_TCP_CONNECTIONS; }, 60000));
        before_ = own_relays();

        // She looks for someone who was on another relay. She connects to that one right away.
        for (size_t i = 0; i < kRelays; ++i) {
            if (before_.count(net_ntohl(nodes_[i]->ip.value.v4.uint32)) == 0) {
                GC_SavedPeerInfo &bob = chat_->saved_peers[0];
                bob.public_key[0] = 1;
                bob.tcp_relay.ip_port.ip = nodes_[i]->ip;
                bob.tcp_relay.ip_port.port = net_htons(kRelayPort);
                bob.tcp_relay.transport = TRANSPORT_TCP;
                tox_self_get_dht_id(toxes_[i].get(), bob.tcp_relay.public_key);
            }
        }

        // The other relays are faster now.
        const IP alice_ip = nodes_.back()->ip;
        sim_.net().add_filter([this, alice_ip, before = before_](tox::test::Packet &p) {
            if (p.is_tcp
                && (before.count(net_ntohl(p.from.ip.value.v4.uint32)) != 0
                    || before.count(net_ntohl(p.to.ip.value.v4.uint32)) != 0)) {
                p.delivery_time += 500;
            }
            return !outage_ || !(ip_equal(&p.from.ip, &alice_ip) || ip_equal(&p.to.ip, &alice_ip));
        });
    }

    std::set<uint32_t> own_relays()
    {
        std::set<uint32_t> ips;
        for (uint16_t i = 0; i < chat_->num_own_relays; ++i) {
            ips.insert(net_ntohl(chat_->own_relays[i].ip_port.ip.value.v4.uint32));
        }
        return ips;
    }

    void connect()
    {
        for (size_t i = 0; i < kRelays; ++i) {
            add_relay(alice_, i);
        }
    }

    // Clients try to connect every few seconds until they're online.
    void run_for(int seconds)
    {
        for (int i = 0; i < seconds; i += 5) {
            if (alice_ != asleep_) {
                connect();
            }
            skip_seconds(5);
        }
    }

    Tox *alice_ = nullptr;
    GC_Chat *chat_ = nullptr;
    std::set<uint32_t> before_;
};

TEST_F(GroupOwnRelays, StayTheSameAfterAnOutage)
{
    outage_ = true;
    run_for(75);
    outage_ = false;
    run_for(30);
    EXPECT_EQ(own_relays(), before_);
}

TEST_F(GroupOwnRelays, StayTheSameAfterSleeping)
{
    asleep_ = alice_;
    run_for(75);
    asleep_ = nullptr;
    run_for(30);
    EXPECT_EQ(own_relays(), before_);
}

class GroupReconnect : public GroupOverRelay {
protected:
    void SetUp() override
    {
        GroupOverRelay::SetUp();
        for (Tox *&tox : members_) {
            tox = create_tox(false);
        }
        tox_group_new(members_[0], TOX_GROUP_PRIVACY_STATE_PUBLIC, kName, sizeof(kName), kName,
            sizeof(kName), nullptr);
        ASSERT_TRUE(tox_group_get_chat_id(members_[0], 0, chat_id_, nullptr));
        for (size_t i = 1; i < members_.size(); ++i) {
            join(members_[i]);
        }
        ASSERT_TRUE(run_until(
            [&]() {
                return std::all_of(members_.begin(), members_.end(),
                    [](const Tox *tox) { return sees_everyone(tox); });
            },
            120000));
    }

    void join(Tox *tox)
    {
        tox_group_join(tox, chat_id_, kName, sizeof(kName), nullptr, 0, nullptr);
    }

    static const GC_Chat *chat(const Tox *tox) { return gc_get_group(tox->m->group_handler, 0); }

    static bool is_confirmed(const GC_Connection *gconn)
    {
        return gconn != nullptr && gconn->confirmed;
    }

    static bool sees_everyone(const Tox *tox)
    {
        return is_confirmed(conn(tox, 1)) && is_confirmed(conn(tox, 2));
    }

    void run_for(uint64_t ms)
    {
        run_until([]() { return false; }, ms);
    }

    uint8_t chat_id_[TOX_GROUP_CHAT_ID_SIZE] = {};
    std::array<Tox *, 3> members_{};
};

TEST_F(GroupReconnect, FindsNobodyWhileDisconnected)
{
    ASSERT_TRUE(tox_group_disconnect(members_[2], 0, nullptr));
    run_for(60000);
    EXPECT_EQ(chat(members_[2])->num_peers, 1);
}

// Member 0 sends requests to member 2, but gives up before they reconnect.
TEST_F(GroupReconnect, DoesNotAnswerOldRequests)
{
    ASSERT_TRUE(
        tox_group_set_privacy_state(members_[0], 0, TOX_GROUP_PRIVACY_STATE_PRIVATE, nullptr));
    run_for(2000);
    ASSERT_TRUE(tox_group_disconnect(members_[2], 0, nullptr));
    run_for(1000);
    join(members_[0]);
    run_for(60000);
    join(members_[2]);
    EXPECT_TRUE(run_until([&]() { return sees_everyone(members_[2]); }, 10000));
}

TEST_F(GroupOverRelay, DirectPeerRestartingAsTcpOnlyReconnectsPromptly)
{
    Tox *alice = create_tox(true);
    std::unique_ptr<Tox_Options, decltype(&tox_options_free)> bob_opts(
        tox_options_new(nullptr), tox_options_free);
    tox_options_set_ipv6_enabled(bob_opts.get(), false);
    tox_options_set_local_discovery_enabled(bob_opts.get(), false);
    tox_options_set_udp_enabled(bob_opts.get(), true);
    tox_options_set_experimental_groups_persistence(bob_opts.get(), true);
    nodes_.push_back(sim_.create_node());
    toxes_.push_back(nodes_.back()->create_tox(bob_opts.get()));
    Tox *bob = toxes_.back().get();
    add_relay(bob, 0);

    tox_group_new(alice, TOX_GROUP_PRIVACY_STATE_PRIVATE, kName, sizeof(kName), kName,
        sizeof(kName), nullptr);
    add_friends(alice, {bob});
    ASSERT_TRUE(tox_group_invite_friend(alice, 0, 0, nullptr));
    ASSERT_TRUE(run_until(
        [&]() {
            const GC_Chat *bc = gc_get_group(bob->m->group_handler, 0);
            return conn(alice, 1) != nullptr && conn(alice, 1)->confirmed && bc != nullptr
                && ipport_isset(&bc->saved_peers[0].tcp_relay.ip_port);
        },
        60000));
    const GC_Chat *alice_group = gc_get_group(alice->m->group_handler, 0);
    const GC_Connection *alice_conn = conn(alice, 1);
    if (alice_group == nullptr || alice_conn == nullptr) {
        std::abort();
    }
    ASSERT_TRUE(gcc_conn_is_direct(alice_group->mono_time, alice_conn));

    // Bob's old savedata is restarted as TCP-only (UDP disabled) without notifying Alice.
    std::vector<uint8_t> bob_save(tox_get_savedata_size(bob));
    tox_get_savedata(bob, bob_save.data());
    asleep_ = bob;

    std::unique_ptr<Tox_Options, decltype(&tox_options_free)> opts(
        tox_options_new(nullptr), tox_options_free);
    tox_options_set_ipv6_enabled(opts.get(), false);
    tox_options_set_local_discovery_enabled(opts.get(), false);
    tox_options_set_udp_enabled(opts.get(), false);
    tox_options_set_experimental_groups_persistence(opts.get(), true);
    tox_options_set_savedata_type(opts.get(), TOX_SAVEDATA_TYPE_TOX_SAVE);
    tox_options_set_savedata_data(opts.get(), bob_save.data(), bob_save.size());
    nodes_.push_back(sim_.create_node());
    toxes_.push_back(nodes_.back()->create_tox(opts.get()));
    Tox *bob_tcp = toxes_.back().get();
    add_relay(bob_tcp, 0);

    // Must reconnect via TCP well before GCC_UDP_DIRECT_TIMEOUT (16s).
    EXPECT_TRUE(run_until(
        [&]() {
            const GC_Connection *c = conn(bob_tcp, 1);
            return c != nullptr && c->confirmed;
        },
        10000));
}

TEST_F(GroupReconnect, ImmediateDisconnectRejoinKeepsPendingDeleteOffNewTcpConn)
{
    GC_Chat *c0 = gc_get_group(members_[0]->m->group_handler, 0);
    ASSERT_NE(c0, nullptr);
    ASSERT_EQ(c0->num_peers, 3u);

    ASSERT_TRUE(tox_group_disconnect(members_[0], 0, nullptr));
    // Every peer marked for deletion must have its tcp_connection_num cleared immediately.
    for (uint32_t i = 1; i < c0->num_peers; ++i) {
        EXPECT_TRUE(c0->peers[i].gconn.pending_delete);
        EXPECT_EQ(c0->peers[i].gconn.tcp_connection_num, -1);
    }

    join(members_[0]);
    EXPECT_TRUE(run_until([&]() { return sees_everyone(members_[0]); }, 30000));
}

TEST(GroupRestoreValidation, RejectsFounderKeyMismatchAndDropsUnauthorizedTopic)
{
    tox::test::Simulation sim{42};
    const auto alice_node = sim.create_node();
    const auto bob_node = sim.create_node();
    const auto alice = alice_node->create_tox();
    const auto bob = bob_node->create_tox();
    ASSERT_NE(alice, nullptr);
    ASSERT_NE(bob, nullptr);

    const uint8_t gname[] = "Restore";
    const uint8_t aname[] = "Alice";
    const uint32_t g = tox_group_new(alice.get(), TOX_GROUP_PRIVACY_STATE_PRIVATE, gname,
        sizeof(gname) - 1, aname, sizeof(aname) - 1, nullptr);
    ASSERT_NE(g, UINT32_MAX);
    ASSERT_TRUE(tox_group_set_topic_lock(alice.get(), g, TOX_GROUP_TOPIC_LOCK_ENABLED, nullptr));

    // Verify empty password and empty topic getters work safely with size == 0.
    Tox_Err_Group_Get_State get_err;
    std::unique_ptr<Tox_Group_State, decltype(&tox_group_state_free)> empty_state(
        tox_group_get_state(alice.get(), g, &get_err), tox_group_state_free);
    ASSERT_EQ(get_err, TOX_ERR_GROUP_GET_STATE_OK);
    ASSERT_NE(empty_state, nullptr);
    EXPECT_EQ(tox_group_state_get_password_size(empty_state.get()), 0u);
    EXPECT_EQ(tox_group_state_get_topic_size(empty_state.get()), 0u);
    EXPECT_TRUE(tox_group_state_get_password(empty_state.get(), nullptr, 0, nullptr));
    EXPECT_TRUE(tox_group_state_get_topic(empty_state.get(), nullptr, 0, nullptr));

    const uint8_t topic[] = "legit";
    ASSERT_TRUE(tox_group_set_topic(alice.get(), g, topic, sizeof(topic) - 1, nullptr));

    uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
    uint8_t founder_self_sk[TOX_GROUP_SECRET_KEY_SIZE];
    uint8_t chat_sk[TOX_GROUP_SECRET_KEY_SIZE];
    ASSERT_TRUE(tox_group_get_chat_id(alice.get(), g, chat_id, nullptr));
    ASSERT_TRUE(tox_group_self_get_secret_key(alice.get(), g, founder_self_sk, nullptr));
    ASSERT_TRUE(tox_group_get_chat_secret_key(alice.get(), g, chat_sk, nullptr));

    std::unique_ptr<Tox_Group_State, decltype(&tox_group_state_free)> state(
        tox_group_get_state(alice.get(), g, &get_err), tox_group_state_free);
    ASSERT_EQ(get_err, TOX_ERR_GROUP_GET_STATE_OK);
    ASSERT_NE(state, nullptr);

    // Founder self_secret_key without chat_secret_key must be rejected.
    Tox_Err_Group_Join_As join_err;
    EXPECT_EQ(
        tox_group_join_as(bob.get(), chat_id, TOX_GROUP_PRIVACY_STATE_PRIVATE, founder_self_sk,
            nullptr, aname, sizeof(aname) - 1, nullptr, 0, state.get(), &join_err),
        UINT32_MAX);
    EXPECT_EQ(join_err, TOX_ERR_GROUP_JOIN_AS_BAD_CHAT_SECRET_KEY);

    // Non-founder self_secret_key with founder's chat_secret_key must be rejected.
    uint8_t other_self_sk[TOX_GROUP_SECRET_KEY_SIZE];
    std::memcpy(other_self_sk, founder_self_sk, sizeof(other_self_sk));
    other_self_sk[0] ^= 0xff;
    EXPECT_EQ(tox_group_join_as(bob.get(), chat_id, TOX_GROUP_PRIVACY_STATE_PRIVATE, other_self_sk,
                  chat_sk, aname, sizeof(aname) - 1, nullptr, 0, state.get(), &join_err),
        UINT32_MAX);
    EXPECT_EQ(join_err, TOX_ERR_GROUP_JOIN_AS_BAD_CHAT_SECRET_KEY);

    // Without state, non-founder passing chat_secret_key must still not get founder chat key back.
    const uint32_t bg = tox_group_join_as(bob.get(), chat_id, TOX_GROUP_PRIVACY_STATE_PRIVATE,
        other_self_sk, chat_sk, aname, sizeof(aname) - 1, nullptr, 0, nullptr, &join_err);
    ASSERT_EQ(join_err, TOX_ERR_GROUP_JOIN_AS_OK);
    uint8_t out_sk[TOX_GROUP_SECRET_KEY_SIZE];
    Tox_Err_Group_Get_Chat_Secret_Key sk_err;
    EXPECT_FALSE(tox_group_get_chat_secret_key(bob.get(), bg, out_sk, &sk_err));
    EXPECT_EQ(sk_err, TOX_ERR_GROUP_GET_CHAT_SECRET_KEY_NOT_FOUNDER);

    // Tamper serialized state: replace topic with one signed by an unauthorized key (topic_lock ON)
    // and also test a topic with trailing bytes; only the second must fail tox_group_state_load.
    std::vector<uint8_t> raw_state(tox_group_state_bytes_size(state.get()));
    ASSERT_TRUE(
        tox_group_state_get_bytes(state.get(), raw_state.data(), raw_state.size(), nullptr));
    ASSERT_FALSE(raw_state.empty());
    ASSERT_EQ(raw_state[0], 0x95);  // fixarray(5)

    auto read_bin = [](const std::vector<uint8_t> &buf, size_t &pos, std::vector<uint8_t> &out) {
        const uint8_t tag = buf[pos++];
        size_t len = 0;
        if (tag == 0xc4) {
            len = buf[pos++];
        } else if (tag == 0xc5) {
            len = (static_cast<size_t>(buf[pos]) << 8) | buf[pos + 1];
            pos += 2;
        } else {
            return false;
        }
        out.assign(buf.begin() + pos, buf.begin() + pos + len);
        pos += len;
        return true;
    };
    auto pack_state = [](const std::array<std::vector<uint8_t>, 5> &elems) {
        std::vector<uint8_t> out = {0x95};
        for (const auto &e : elems) {
            if (e.size() <= 0xff) {
                out.push_back(0xc4);
                out.push_back(static_cast<uint8_t>(e.size()));
            } else {
                out.push_back(0xc5);
                out.push_back(static_cast<uint8_t>(e.size() >> 8));
                out.push_back(static_cast<uint8_t>(e.size() & 0xff));
            }
            out.insert(out.end(), e.begin(), e.end());
        }
        return out;
    };

    size_t pos = 1;
    std::array<std::vector<uint8_t>, 5> elems;
    for (auto &e : elems) {
        ASSERT_TRUE(read_bin(raw_state, pos, e));
    }

    // Build a forged topic signed by an arbitrary non-mod keypair.
    Extended_Public_Key rogue_pk;
    Extended_Secret_Key rogue_sk;
    ASSERT_TRUE(create_extended_keypair(&rogue_pk, &rogue_sk, alice->m->rng));
    std::vector<uint8_t> forged_topic = elems[4];
    ASSERT_GT(forged_topic.size(), SIGNATURE_SIZE + SIG_PUBLIC_KEY_SIZE + 8);
    // Replace signer sig key (the last 32 bytes) and re-sign info payload with rogue_sk.
    const size_t info_len = forged_topic.size() - SIGNATURE_SIZE;
    std::memcpy(forged_topic.data() + forged_topic.size() - SIG_PUBLIC_KEY_SIZE, rogue_pk.sig,
        SIG_PUBLIC_KEY_SIZE);
    ASSERT_TRUE(crypto_signature_create(
        forged_topic.data(), forged_topic.data() + SIGNATURE_SIZE, info_len, rogue_sk.sig));

    auto tampered = elems;
    tampered[4] = forged_topic;
    const std::vector<uint8_t> forged_bytes = pack_state(tampered);
    Tox_Err_Group_State_Load load_err = TOX_ERR_GROUP_STATE_LOAD_OK;
    std::unique_ptr<Tox_Group_State, decltype(&tox_group_state_free)> forged_state(
        tox_group_state_load(
            tox_get_system(bob.get()), forged_bytes.data(), forged_bytes.size(), &load_err),
        tox_group_state_free);
    ASSERT_EQ(load_err, TOX_ERR_GROUP_STATE_LOAD_OK);
    EXPECT_EQ(tox_group_state_get_topic_size(forged_state.get()), 0);
    EXPECT_LT(tox_group_state_bytes_size(forged_state.get()), forged_bytes.size());

    // Trailing bytes on a validly signed topic must fail tox_group_state_load.
    auto trailing = elems;
    std::vector<uint8_t> info_with_garbage(elems[4].begin() + SIGNATURE_SIZE, elems[4].end());
    info_with_garbage.push_back(0x42);
    GC_Chat *achat = gc_get_group(alice->m->group_handler, g);
    ASSERT_NE(achat, nullptr);
    uint8_t garbage_sig[SIGNATURE_SIZE];
    ASSERT_TRUE(crypto_signature_create(garbage_sig, info_with_garbage.data(),
        info_with_garbage.size(), achat->secrets->self_secret_key.sig));
    info_with_garbage.insert(info_with_garbage.begin(), garbage_sig, garbage_sig + SIGNATURE_SIZE);
    trailing[4] = info_with_garbage;
    const std::vector<uint8_t> trailing_bytes = pack_state(trailing);
    EXPECT_EQ(tox_group_state_load(tox_get_system(bob.get()), trailing_bytes.data(),
                  trailing_bytes.size(), &load_err),
        nullptr);
    EXPECT_EQ(load_err, TOX_ERR_GROUP_STATE_LOAD_BAD_STATE);

    // The moderator who set the topic was removed, but we don't have the new list yet.
    ASSERT_TRUE(mod_list_add_entry(&achat->moderation, rogue_pk.sig));
    std::memcpy(achat->topic_info.public_sig_key, rogue_pk.sig, SIG_PUBLIC_KEY_SIZE);
    std::memcpy(achat->topic_sig, forged_topic.data(), SIGNATURE_SIZE);
    state.reset(tox_group_get_state(alice.get(), g, &get_err));
    ASSERT_EQ(get_err, TOX_ERR_GROUP_GET_STATE_OK);
    EXPECT_EQ(tox_group_state_get_topic_size(state.get()), 0);

    // Restoring a public state keeps join_type == HJ_PRIVATE so private transition still works.
    const uint32_t pub_g = tox_group_new(alice.get(), TOX_GROUP_PRIVACY_STATE_PUBLIC, gname,
        sizeof(gname) - 1, aname, sizeof(aname) - 1, nullptr);
    ASSERT_NE(pub_g, UINT32_MAX);
    uint8_t pub_chat_id[TOX_GROUP_CHAT_ID_SIZE];
    ASSERT_TRUE(tox_group_get_chat_id(alice.get(), pub_g, pub_chat_id, nullptr));
    std::unique_ptr<Tox_Group_State, decltype(&tox_group_state_free)> pub_state(
        tox_group_get_state(alice.get(), pub_g, &get_err), tox_group_state_free);
    ASSERT_NE(pub_state, nullptr);

    const uint32_t bob_pub
        = tox_group_join_as(bob.get(), pub_chat_id, TOX_GROUP_PRIVACY_STATE_PUBLIC, other_self_sk,
            nullptr, aname, sizeof(aname) - 1, nullptr, 0, pub_state.get(), &join_err);
    ASSERT_EQ(join_err, TOX_ERR_GROUP_JOIN_AS_OK);
    const GC_Chat *bob_pub_chat = gc_get_group(bob->m->group_handler, bob_pub);
    ASSERT_NE(bob_pub_chat, nullptr);
    EXPECT_EQ(bob_pub_chat->join_type, HJ_PRIVATE);
}

TEST(GroupRestoreValidation, FounderRestoringOlderStateSyncsNewerModList)
{
    tox::test::Simulation sim{43};
    auto alice_node = sim.create_node();
    const auto bob_node = sim.create_node();
    auto alice = alice_node->create_tox();
    const auto bob = bob_node->create_tox();
    ASSERT_NE(alice, nullptr);
    ASSERT_NE(bob, nullptr);
    ASSERT_TRUE(tox::test::connect_friends(sim, *alice_node, alice.get(), *bob_node, bob.get()));

    std::vector<uint8_t> alice_friend_save(tox_get_savedata_size(alice.get()));
    tox_get_savedata(alice.get(), alice_friend_save.data());

    const uint8_t gname[] = "Mods";
    const uint8_t aname[] = "Alice";
    const uint32_t ag = tox_group_new(alice.get(), TOX_GROUP_PRIVACY_STATE_PRIVATE, gname,
        sizeof(gname) - 1, aname, sizeof(aname) - 1, nullptr);
    ASSERT_NE(ag, UINT32_MAX);

    tox_callback_group_invite(bob.get(),
        [](Tox *t, uint32_t fnum, const uint8_t *data, size_t len, const uint8_t *, size_t,
            void *) {
            const uint8_t bname[] = "Bob";
            tox_group_invite_accept(
                t, fnum, data, len, bname, sizeof(bname) - 1, nullptr, 0, nullptr);
        });
    ASSERT_TRUE(tox_group_invite_friend(alice.get(), ag, 0, nullptr));
    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), nullptr);
            tox_iterate(bob.get(), nullptr);
            const GC_Chat *ac = gc_get_group(alice->m->group_handler, ag);
            return ac != nullptr && ac->num_peers == 2 && ac->peers[1].gconn.confirmed;
        },
        30000);
    const GC_Chat *ac_before = gc_get_group(alice->m->group_handler, ag);
    ASSERT_NE(ac_before, nullptr);
    ASSERT_EQ(ac_before->num_peers, 2u);

    // Export OLD state before Bob becomes moderator.
    uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
    uint8_t founder_self_sk[TOX_GROUP_SECRET_KEY_SIZE];
    uint8_t chat_sk[TOX_GROUP_SECRET_KEY_SIZE];
    ASSERT_TRUE(tox_group_get_chat_id(alice.get(), ag, chat_id, nullptr));
    ASSERT_TRUE(tox_group_self_get_secret_key(alice.get(), ag, founder_self_sk, nullptr));
    ASSERT_TRUE(tox_group_get_chat_secret_key(alice.get(), ag, chat_sk, nullptr));

    Tox_Err_Group_Get_State get_err;
    std::unique_ptr<Tox_Group_State, decltype(&tox_group_state_free)> old_state(
        tox_group_get_state(alice.get(), ag, &get_err), tox_group_state_free);
    ASSERT_EQ(get_err, TOX_ERR_GROUP_GET_STATE_OK);
    std::vector<uint8_t> old_state_bytes(tox_group_state_bytes_size(old_state.get()));
    ASSERT_TRUE(tox_group_state_get_bytes(
        old_state.get(), old_state_bytes.data(), old_state_bytes.size(), nullptr));
    old_state.reset();

    // Promote Bob to moderator and let Bob receive the updated state + mod list.
    ASSERT_TRUE(tox_group_set_role(
        alice.get(), ag, ac_before->peers[1].peer_id.value, TOX_GROUP_ROLE_MODERATOR, nullptr));
    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), nullptr);
            tox_iterate(bob.get(), nullptr);
            return tox_group_self_get_role(bob.get(), 0, nullptr) == TOX_GROUP_ROLE_MODERATOR;
        },
        15000);
    ASSERT_EQ(tox_group_self_get_role(bob.get(), 0, nullptr), TOX_GROUP_ROLE_MODERATOR);

    // Restart Alice from friend-only savedata and restore OLD state.
    ASSERT_TRUE(tox_group_disconnect(alice.get(), ag, nullptr));
    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), nullptr);
            tox_iterate(bob.get(), nullptr);
            const GC_Chat *bc = gc_get_group(bob->m->group_handler, 0);
            return bc != nullptr && bc->num_peers == 1;
        },
        5000);
    alice.reset();

    std::unique_ptr<Tox_Options, decltype(&tox_options_free)> opts(
        tox_options_new(nullptr), tox_options_free);
    tox_options_set_savedata_type(opts.get(), TOX_SAVEDATA_TYPE_TOX_SAVE);
    tox_options_set_savedata_data(opts.get(), alice_friend_save.data(), alice_friend_save.size());
    alice_node = sim.create_node();
    alice = alice_node->create_tox(opts.get());
    ASSERT_NE(alice, nullptr);
    ASSERT_TRUE(tox::test::bootstrap(alice.get(), *bob_node, bob.get()));
    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), nullptr);
            tox_iterate(bob.get(), nullptr);
            return tox_friend_get_connection_status(alice.get(), 0, nullptr) != TOX_CONNECTION_NONE;
        },
        30000);

    Tox_Err_Group_State_Load load_err;
    std::unique_ptr<Tox_Group_State, decltype(&tox_group_state_free)> loaded(
        tox_group_state_load(
            tox_get_system(alice.get()), old_state_bytes.data(), old_state_bytes.size(), &load_err),
        tox_group_state_free);
    ASSERT_EQ(load_err, TOX_ERR_GROUP_STATE_LOAD_OK);

    Tox_Err_Group_Join_As join_err;
    const uint32_t restored
        = tox_group_join_as(alice.get(), chat_id, TOX_GROUP_PRIVACY_STATE_PRIVATE, founder_self_sk,
            chat_sk, aname, sizeof(aname) - 1, nullptr, 0, loaded.get(), &join_err);
    ASSERT_EQ(join_err, TOX_ERR_GROUP_JOIN_AS_OK);

    // Founder must sync Bob's newer mod_list from Bob and recognize Bob as MODERATOR.
    bool synced = false;
    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), nullptr);
            tox_iterate(bob.get(), nullptr);
            const GC_Chat *ac = gc_get_group(alice->m->group_handler, restored);
            synced = ac != nullptr && ac->num_peers == 2 && ac->peers[1].gconn.confirmed
                && ac->peers[1].role == GR_MODERATOR;
            return synced;
        },
        60000);
    EXPECT_TRUE(synced);
}

TEST(GroupRestoreValidation, ProbeResponseRefreshesStaleIpAndCapsPerFriend)
{
    tox::test::Simulation sim{44};
    const auto alice_node = sim.create_node();
    auto bob_node = sim.create_node();
    const auto alice = alice_node->create_tox();
    std::unique_ptr<Tox_Options, decltype(&tox_options_free)> bob_init_opts(
        tox_options_new(nullptr), tox_options_free);
    tox_options_set_experimental_groups_persistence(bob_init_opts.get(), true);
    auto bob = bob_node->create_tox(bob_init_opts.get());
    ASSERT_NE(alice, nullptr);
    ASSERT_NE(bob, nullptr);
    ASSERT_TRUE(tox::test::connect_friends(sim, *alice_node, alice.get(), *bob_node, bob.get()));

    const uint8_t gname[] = "Probe";
    const uint8_t aname[] = "Alice";
    const uint32_t ag = tox_group_new(alice.get(), TOX_GROUP_PRIVACY_STATE_PRIVATE, gname,
        sizeof(gname) - 1, aname, sizeof(aname) - 1, nullptr);
    ASSERT_NE(ag, UINT32_MAX);

    tox_callback_group_invite(bob.get(),
        [](Tox *t, uint32_t fnum, const uint8_t *data, size_t len, const uint8_t *, size_t,
            void *) {
            const uint8_t bname[] = "Bob";
            tox_group_invite_accept(
                t, fnum, data, len, bname, sizeof(bname) - 1, nullptr, 0, nullptr);
        });
    ASSERT_TRUE(tox_group_invite_friend(alice.get(), ag, 0, nullptr));
    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), nullptr);
            tox_iterate(bob.get(), nullptr);
            const GC_Chat *bc = gc_get_group(bob->m->group_handler, 0);
            return bc != nullptr && bc->num_peers == 2 && bc->peers[1].gconn.confirmed;
        },
        30000);

    // Move Bob to a brand new IP while keeping his Tox savedata (so Alice's saved_peers IP is
    // stale).
    std::vector<uint8_t> bob_save(tox_get_savedata_size(bob.get()));
    tox_get_savedata(bob.get(), bob_save.data());
    ASSERT_TRUE(tox_group_disconnect(bob.get(), 0, nullptr));
    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), nullptr);
            tox_iterate(bob.get(), nullptr);
            const GC_Chat *ac = gc_get_group(alice->m->group_handler, ag);
            return ac != nullptr && ac->num_peers == 1;
        },
        5000);
    bob.reset();

    // Corrupt Alice's saved IP for Bob to a dead address, then bring Bob back on a new node.
    GC_Chat *ac = gc_get_group(alice->m->group_handler, ag);
    ASSERT_NE(ac, nullptr);
    ASSERT_TRUE(addr_parse_ip("10.250.250.250", &ac->saved_peers[0].ip_port.ip));

    std::unique_ptr<Tox_Options, decltype(&tox_options_free)> opts(
        tox_options_new(nullptr), tox_options_free);
    tox_options_set_experimental_groups_persistence(opts.get(), true);
    tox_options_set_savedata_type(opts.get(), TOX_SAVEDATA_TYPE_TOX_SAVE);
    tox_options_set_savedata_data(opts.get(), bob_save.data(), bob_save.size());
    bob_node = sim.create_node();
    bob = bob_node->create_tox(opts.get());
    ASSERT_NE(bob, nullptr);
    // Also corrupt Bob's saved IP for Alice so reconnection must come via friend probe + DHT IP.
    GC_Chat *bc = gc_get_group(bob->m->group_handler, 0);
    ASSERT_NE(bc, nullptr);
    ASSERT_TRUE(addr_parse_ip("10.250.250.251", &bc->saved_peers[0].ip_port.ip));

    ASSERT_TRUE(tox::test::bootstrap(bob.get(), *alice_node, alice.get()));
    uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
    ASSERT_TRUE(tox_group_get_chat_id(alice.get(), ag, chat_id, nullptr));
    const uint8_t bname[] = "Bob";
    ASSERT_EQ(
        tox_group_join(bob.get(), chat_id, bname, sizeof(bname) - 1, nullptr, 0, nullptr), 0u);

    // Wait for friend reconnect and group reconnect via refreshed friend DHT IP.
    bool reconnected = false;
    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), nullptr);
            tox_iterate(bob.get(), nullptr);
            reconnected = ac->num_peers == 2 && ac->peers[1].gconn.confirmed;
            return reconnected;
        },
        90000);
    EXPECT_TRUE(reconnected);

    // Once confirmed in the group, unsolicited GROUP_PROBE_RESPONSE packets must be ignored.
    uint8_t fake_probe[2 + CHAT_ID_SIZE + ENC_PUBLIC_KEY_SIZE];
    fake_probe[0] = GP_FRIEND_INVITE;
    fake_probe[1] = GROUP_PROBE_RESPONSE;
    std::memcpy(fake_probe + 2, chat_id, CHAT_ID_SIZE);
    random_bytes(alice->m->rng, fake_probe + 2 + CHAT_ID_SIZE, ENC_PUBLIC_KEY_SIZE);
    ASSERT_TRUE(send_group_invite_packet(bob->m, 0, fake_probe, sizeof(fake_probe)));
    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), nullptr);
            tox_iterate(bob.get(), nullptr);
            return false;
        },
        500);
    EXPECT_EQ(ac->num_peers, 2u);
}

TEST(GroupRestoreValidation, UninvitedFriendProbeGetsNoResponse)
{
    tox::test::Simulation sim{45};
    const auto alice_node = sim.create_node();
    const auto mallory_node = sim.create_node();
    const auto alice = alice_node->create_tox();
    const auto mallory = mallory_node->create_tox();
    ASSERT_NE(alice, nullptr);
    ASSERT_NE(mallory, nullptr);
    ASSERT_TRUE(
        tox::test::connect_friends(sim, *alice_node, alice.get(), *mallory_node, mallory.get()));

    const uint8_t gname[] = "Secret";
    const uint8_t aname[] = "Alice";
    const uint32_t ag = tox_group_new(alice.get(), TOX_GROUP_PRIVACY_STATE_PRIVATE, gname,
        sizeof(gname) - 1, aname, sizeof(aname) - 1, nullptr);
    ASSERT_NE(ag, UINT32_MAX);
    const uint8_t pw[] = "secret";
    ASSERT_TRUE(tox_group_set_password(alice.get(), ag, pw, sizeof(pw) - 1, nullptr));

    uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
    ASSERT_TRUE(tox_group_get_chat_id(alice.get(), ag, chat_id, nullptr));

    // Uninvited friend Mallory knows only chat_id and tries tox_group_join_as with a random key.
    uint8_t made_up_sk[TOX_GROUP_SECRET_KEY_SIZE];
    random_bytes(mallory->m->rng, made_up_sk, sizeof(made_up_sk));
    const uint8_t mname[] = "Mallory";
    Tox_Err_Group_Join_As join_err;
    const uint32_t mg = tox_group_join_as(mallory.get(), chat_id, TOX_GROUP_PRIVACY_STATE_PRIVATE,
        made_up_sk, nullptr, mname, sizeof(mname) - 1, nullptr, 0, nullptr, &join_err);
    ASSERT_NE(mg, UINT32_MAX);
    ASSERT_EQ(join_err, TOX_ERR_GROUP_JOIN_AS_OK);

    // Run long enough for probe attempts; Alice must never disclose her group key to Mallory.
    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), nullptr);
            tox_iterate(mallory.get(), nullptr);
            const GC_Chat *mc = gc_get_group(mallory->m->group_handler, mg);
            return mc != nullptr && mc->num_peers > 1;
        },
        10000);

    const GC_Chat *mc = gc_get_group(mallory->m->group_handler, mg);
    ASSERT_NE(mc, nullptr);
    EXPECT_EQ(mc->num_peers, 1u);
}

TEST(GroupRestoreValidation, ForwardedProbeForAnotherFriendIsRejected)
{
    tox::test::Simulation sim{46};
    const auto alice_node = sim.create_node();
    const auto bob_node = sim.create_node();
    const auto carol_node = sim.create_node();
    const auto alice = alice_node->create_tox();
    const auto bob = bob_node->create_tox();
    const auto carol = carol_node->create_tox();
    ASSERT_NE(alice, nullptr);
    ASSERT_NE(bob, nullptr);
    ASSERT_NE(carol, nullptr);
    ASSERT_TRUE(tox::test::connect_friends(sim, *alice_node, alice.get(), *bob_node, bob.get()));
    ASSERT_TRUE(
        tox::test::connect_friends(sim, *alice_node, alice.get(), *carol_node, carol.get()));

    const uint8_t gname[] = "Private";
    const uint8_t aname[] = "Alice";
    const uint32_t ag = tox_group_new(alice.get(), TOX_GROUP_PRIVACY_STATE_PRIVATE, gname,
        sizeof(gname) - 1, aname, sizeof(aname) - 1, nullptr);
    ASSERT_NE(ag, UINT32_MAX);

    tox_callback_group_invite(bob.get(),
        [](Tox *t, uint32_t fnum, const uint8_t *data, size_t len, const uint8_t *, size_t,
            void *) {
            const uint8_t bname[] = "Bob";
            tox_group_invite_accept(
                t, fnum, data, len, bname, sizeof(bname) - 1, nullptr, 0, nullptr);
        });
    ASSERT_TRUE(tox_group_invite_friend(alice.get(), ag, 0, nullptr));
    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), nullptr);
            tox_iterate(bob.get(), nullptr);
            const GC_Chat *ac = gc_get_group(alice->m->group_handler, ag);
            return ac != nullptr && ac->num_peers == 2 && ac->peers[1].gconn.confirmed;
        },
        30000);

    uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
    ASSERT_TRUE(tox_group_get_chat_id(alice.get(), ag, chat_id, nullptr));
    const GC_Chat *bc = gc_get_group(bob->m->group_handler, 0);
    ASSERT_NE(bc, nullptr);

    // Carol (uninvited friend) creates a group entry so she would accept any probe response.
    uint8_t carol_sk[TOX_GROUP_SECRET_KEY_SIZE];
    random_bytes(carol->m->rng, carol_sk, sizeof(carol_sk));
    const uint8_t cname[] = "Carol";
    const uint32_t cg = tox_group_join_as(carol.get(), chat_id, TOX_GROUP_PRIVACY_STATE_PRIVATE,
        carol_sk, nullptr, cname, sizeof(cname) - 1, nullptr, 0, nullptr, nullptr);
    ASSERT_NE(cg, UINT32_MAX);
    // Let Carol's own probe cycle set last_time_peers_loaded so she would accept a response.
    tox_iterate(carol.get(), nullptr);

    // Build a probe legitimately signed by Bob, but bound to Carol's real_pk instead of Alice's.
    uint8_t carol_real_pk[CRYPTO_PUBLIC_KEY_SIZE];
    tox_self_get_public_key(carol.get(), carol_real_pk);
    constexpr size_t kNonceSize = 32;
    uint8_t probe[2 + kNonceSize + CRYPTO_SHA256_SIZE + SIG_PUBLIC_KEY_SIZE + SIGNATURE_SIZE];
    probe[0] = GP_FRIEND_INVITE;
    probe[1] = GROUP_PROBE;
    uint8_t *nonce = probe + 2;
    uint8_t *hash = nonce + kNonceSize;
    uint8_t *prober_sig_pk = hash + CRYPTO_SHA256_SIZE;
    uint8_t *sig = prober_sig_pk + SIG_PUBLIC_KEY_SIZE;
    random_bytes(bob->m->rng, nonce, kNonceSize);

    uint8_t hash_input[CHAT_ID_SIZE + kNonceSize];
    std::memcpy(hash_input, chat_id, CHAT_ID_SIZE);
    std::memcpy(hash_input + CHAT_ID_SIZE, nonce, kNonceSize);
    crypto_sha256(hash, hash_input, sizeof(hash_input));
    std::memcpy(prober_sig_pk, bc->self_public_key.sig, SIG_PUBLIC_KEY_SIZE);

    uint8_t sign_input[CHAT_ID_SIZE + kNonceSize + CRYPTO_PUBLIC_KEY_SIZE];
    std::memcpy(sign_input, chat_id, CHAT_ID_SIZE);
    std::memcpy(sign_input + CHAT_ID_SIZE, nonce, kNonceSize);
    std::memcpy(sign_input + CHAT_ID_SIZE + kNonceSize, carol_real_pk, CRYPTO_PUBLIC_KEY_SIZE);
    ASSERT_TRUE(crypto_signature_create(
        sig, sign_input, sizeof(sign_input), get_sig_sk(&bc->secrets->self_secret_key)));

    uint8_t mask_input[1 + CHAT_ID_SIZE + kNonceSize];
    std::memcpy(mask_input + 1, chat_id, CHAT_ID_SIZE);
    std::memcpy(mask_input + 1 + CHAT_ID_SIZE, nonce, kNonceSize);
    for (uint8_t b = 0; b < (SIG_PUBLIC_KEY_SIZE + SIGNATURE_SIZE) / CRYPTO_SHA256_SIZE; ++b) {
        mask_input[0] = b;
        uint8_t mask[CRYPTO_SHA256_SIZE];
        crypto_sha256(mask, mask_input, sizeof(mask_input));
        for (size_t i = 0; i < CRYPTO_SHA256_SIZE; ++i) {
            prober_sig_pk[b * CRYPTO_SHA256_SIZE + i] ^= mask[i];
        }
    }

    // Carol forwards Bob's probe (signed for Carol) to Alice.
    ASSERT_TRUE(send_group_invite_packet(carol->m, 0, probe, sizeof(probe)));
    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), nullptr);
            tox_iterate(bob.get(), nullptr);
            tox_iterate(carol.get(), nullptr);
            const GC_Chat *cc = gc_get_group(carol->m->group_handler, cg);
            return cc != nullptr && cc->num_peers > 1;
        },
        5000);

    const GC_Chat *cc = gc_get_group(carol->m->group_handler, cg);
    ASSERT_NE(cc, nullptr);
    EXPECT_EQ(cc->num_peers, 1u);
}

TEST(GroupRestoreValidation, LeavingGroupDoesNotAnswerProbes)
{
    tox::test::Simulation sim{47};
    const auto alice_node = sim.create_node();
    const auto bob_node = sim.create_node();
    const auto alice = alice_node->create_tox();
    const auto bob = bob_node->create_tox();
    ASSERT_NE(alice, nullptr);
    ASSERT_NE(bob, nullptr);
    ASSERT_TRUE(tox::test::connect_friends(sim, *alice_node, alice.get(), *bob_node, bob.get()));

    const uint8_t gname[] = "Leaving";
    const uint8_t aname[] = "Alice";
    const uint32_t ag = tox_group_new(alice.get(), TOX_GROUP_PRIVACY_STATE_PRIVATE, gname,
        sizeof(gname) - 1, aname, sizeof(aname) - 1, nullptr);
    ASSERT_NE(ag, UINT32_MAX);

    tox_callback_group_invite(bob.get(),
        [](Tox *t, uint32_t fnum, const uint8_t *data, size_t len, const uint8_t *, size_t,
            void *) {
            const uint8_t bname[] = "Bob";
            tox_group_invite_accept(
                t, fnum, data, len, bname, sizeof(bname) - 1, nullptr, 0, nullptr);
        });
    ASSERT_TRUE(tox_group_invite_friend(alice.get(), ag, 0, nullptr));
    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), nullptr);
            tox_iterate(bob.get(), nullptr);
            const GC_Chat *ac = gc_get_group(alice->m->group_handler, ag);
            return ac != nullptr && ac->num_peers == 2 && ac->peers[1].gconn.confirmed;
        },
        30000);

    uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
    uint8_t bob_sk[TOX_GROUP_SECRET_KEY_SIZE];
    ASSERT_TRUE(tox_group_get_chat_id(alice.get(), ag, chat_id, nullptr));
    ASSERT_TRUE(tox_group_self_get_secret_key(bob.get(), 0, bob_sk, nullptr));

    // Drop GC UDP packets so Alice's exit broadcast is unacked and Alice stays in CS_LEAVING,
    // while the friend connection between Alice and Bob stays online to carry probes.
    sim.net().add_filter([](const tox::test::Packet &p) {
        return p.data.empty()
            || (p.data[0] != NET_PACKET_GC_LOSSLESS && p.data[0] != NET_PACKET_GC_LOSSY
                && p.data[0] != NET_PACKET_GC_HANDSHAKE);
    });

    ASSERT_TRUE(tox_group_leave(alice.get(), ag, nullptr, 0, nullptr));
    ASSERT_TRUE(tox_group_leave(bob.get(), 0, nullptr, 0, nullptr));
    const GC_Chat *ac = &alice->m->group_handler->chats[ag];
    ASSERT_EQ(ac->connection_state, CS_LEAVING);

    // Bob rejoins via tox_group_join_as and probes Alice while Alice is still in CS_LEAVING.
    const uint8_t bname[] = "Bob";
    const uint32_t bg = tox_group_join_as(bob.get(), chat_id, TOX_GROUP_PRIVACY_STATE_PRIVATE,
        bob_sk, nullptr, bname, sizeof(bname) - 1, nullptr, 0, nullptr, nullptr);
    ASSERT_NE(bg, UINT32_MAX);

    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), nullptr);
            tox_iterate(bob.get(), nullptr);
            const GC_Chat *bc = gc_get_group(bob->m->group_handler, bg);
            return bc != nullptr && bc->num_peers > 1;
        },
        5000);
    ASSERT_EQ(ac->connection_state, CS_LEAVING);
    const GC_Chat *bc = gc_get_group(bob->m->group_handler, bg);
    ASSERT_NE(bc, nullptr);
    EXPECT_EQ(bc->num_peers, 1u);
}

TEST(GroupRestoreValidation, RestoredKnownMemberReceivesProbeResponseAndReconnects)
{
    tox::test::Simulation sim{48};
    const auto alice_node = sim.create_node();
    auto bob_node = sim.create_node();
    const auto alice = alice_node->create_tox();
    auto bob = bob_node->create_tox();
    ASSERT_NE(alice, nullptr);
    ASSERT_NE(bob, nullptr);
    ASSERT_TRUE(tox::test::connect_friends(sim, *alice_node, alice.get(), *bob_node, bob.get()));

    std::vector<uint8_t> bob_friend_save(tox_get_savedata_size(bob.get()));
    tox_get_savedata(bob.get(), bob_friend_save.data());

    const uint8_t gname[] = "Known";
    const uint8_t aname[] = "Alice";
    const uint32_t ag = tox_group_new(alice.get(), TOX_GROUP_PRIVACY_STATE_PRIVATE, gname,
        sizeof(gname) - 1, aname, sizeof(aname) - 1, nullptr);
    ASSERT_NE(ag, UINT32_MAX);

    tox_callback_group_invite(bob.get(),
        [](Tox *t, uint32_t fnum, const uint8_t *data, size_t len, const uint8_t *, size_t,
            void *) {
            const uint8_t bname[] = "Bob";
            tox_group_invite_accept(
                t, fnum, data, len, bname, sizeof(bname) - 1, nullptr, 0, nullptr);
        });
    ASSERT_TRUE(tox_group_invite_friend(alice.get(), ag, 0, nullptr));
    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), nullptr);
            tox_iterate(bob.get(), nullptr);
            const GC_Chat *ac = gc_get_group(alice->m->group_handler, ag);
            return ac != nullptr && ac->num_peers == 2 && ac->peers[1].gconn.confirmed;
        },
        30000);

    // Bob saves only chat_id + self_secret_key, disconnects, and moves to a new IP.
    uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
    uint8_t bob_sk[TOX_GROUP_SECRET_KEY_SIZE];
    ASSERT_TRUE(tox_group_get_chat_id(alice.get(), ag, chat_id, nullptr));
    ASSERT_TRUE(tox_group_self_get_secret_key(bob.get(), 0, bob_sk, nullptr));

    ASSERT_TRUE(tox_group_disconnect(bob.get(), 0, nullptr));
    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), nullptr);
            tox_iterate(bob.get(), nullptr);
            const GC_Chat *ac = gc_get_group(alice->m->group_handler, ag);
            return ac != nullptr && ac->num_peers == 1;
        },
        5000);
    bob.reset();

    // Corrupt Alice's saved IP for Bob so reconnection must happen via Bob's signed probe.
    GC_Chat *ac = gc_get_group(alice->m->group_handler, ag);
    ASSERT_NE(ac, nullptr);
    ASSERT_TRUE(addr_parse_ip("10.250.250.250", &ac->saved_peers[0].ip_port.ip));

    std::unique_ptr<Tox_Options, decltype(&tox_options_free)> opts(
        tox_options_new(nullptr), tox_options_free);
    tox_options_set_savedata_type(opts.get(), TOX_SAVEDATA_TYPE_TOX_SAVE);
    tox_options_set_savedata_data(opts.get(), bob_friend_save.data(), bob_friend_save.size());
    bob_node = sim.create_node();
    bob = bob_node->create_tox(opts.get());
    ASSERT_NE(bob, nullptr);
    ASSERT_TRUE(tox::test::bootstrap(bob.get(), *alice_node, alice.get()));
    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), nullptr);
            tox_iterate(bob.get(), nullptr);
            return tox_friend_get_connection_status(alice.get(), 0, nullptr) != TOX_CONNECTION_NONE
                && tox_friend_get_connection_status(bob.get(), 0, nullptr) != TOX_CONNECTION_NONE;
        },
        90000);
    ASSERT_NE(tox_friend_get_connection_status(alice.get(), 0, nullptr), TOX_CONNECTION_NONE);
    ASSERT_NE(tox_friend_get_connection_status(bob.get(), 0, nullptr), TOX_CONNECTION_NONE);

    const uint8_t bname[] = "Bob";
    Tox_Err_Group_Join_As join_err;
    const uint32_t bg = tox_group_join_as(bob.get(), chat_id, TOX_GROUP_PRIVACY_STATE_PRIVATE,
        bob_sk, nullptr, bname, sizeof(bname) - 1, nullptr, 0, nullptr, &join_err);
    ASSERT_NE(bg, UINT32_MAX);
    ASSERT_EQ(join_err, TOX_ERR_GROUP_JOIN_AS_OK);

    bool reconnected = false;
    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), nullptr);
            tox_iterate(bob.get(), nullptr);
            const GC_Chat *bc = gc_get_group(bob->m->group_handler, bg);
            reconnected = bc != nullptr && bc->num_peers == 2 && bc->peers[1].gconn.confirmed
                && ac->num_peers == 2 && ac->peers[1].gconn.confirmed;
            return reconnected;
        },
        60000);
    EXPECT_TRUE(reconnected);
}

TEST(GroupRestoreValidation, GroupProbeMasksIdentityAndChangesEachTime)
{
    tox::test::Simulation sim{49};
    const auto alice_node = sim.create_node();
    const auto bob_node = sim.create_node();
    std::vector<std::vector<uint8_t>> probes;
    const auto alice = alice_node->create_tox();
    const auto bob = bob_node->create_tox();
    ASSERT_NE(alice, nullptr);
    ASSERT_NE(bob, nullptr);
    ASSERT_TRUE(tox::test::connect_friends(sim, *alice_node, alice.get(), *bob_node, bob.get()));

    ASSERT_EQ(friend_connection_callbacks(
                  bob->m->fr_c, bob->m->friends[0].friendcon_id, GROUPCHAT_CALLBACK_INDEX,
                  [](void *, int, bool, void *) { return 0; },
                  [](void *obj, int, const uint8_t *data, uint16_t length, void *) {
                      if (length >= 3 && data[0] == PACKET_ID_INVITE_GROUPCHAT
                          && data[1] == GP_FRIEND_INVITE && data[2] == GROUP_PROBE) {
                          static_cast<std::vector<std::vector<uint8_t>> *>(obj)->emplace_back(
                              data + 3, data + length);
                      }
                      return 0;
                  },
                  [](void *, int, const uint8_t *, uint16_t, void *) { return 0; }, &probes, 0),
        0);

    const uint8_t gname[] = "Masked";
    const uint8_t aname[] = "Alice";
    const uint32_t ag = tox_group_new(alice.get(), TOX_GROUP_PRIVACY_STATE_PRIVATE, gname,
        sizeof(gname) - 1, aname, sizeof(aname) - 1, nullptr);
    ASSERT_NE(ag, UINT32_MAX);
    GC_Chat *ac = gc_get_group(alice->m->group_handler, ag);
    ASSERT_NE(ac, nullptr);

    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), nullptr);
            tox_iterate(bob.get(), nullptr);
            return !probes.empty();
        },
        10000);
    ASSERT_GE(probes.size(), 1u);

    const size_t first_count = probes.size();
    ac->last_time_peers_loaded = 0;
    sim.run_until(
        [&]() {
            tox_iterate(alice.get(), nullptr);
            tox_iterate(bob.get(), nullptr);
            return probes.size() > first_count;
        },
        10000);
    ASSERT_GE(probes.size(), 2u);

    const std::vector<uint8_t> &p1 = probes[0];
    const std::vector<uint8_t> &p2 = probes[first_count];
    constexpr size_t kNonceSize = 32;
    constexpr size_t kExpectedLen
        = kNonceSize + CRYPTO_SHA256_SIZE + SIG_PUBLIC_KEY_SIZE + SIGNATURE_SIZE;
    ASSERT_EQ(p1.size(), kExpectedLen);
    ASSERT_EQ(p2.size(), kExpectedLen);

    for (const auto *probe : {&p1, &p2}) {
        EXPECT_EQ(std::search(probe->begin(), probe->end(), ac->self_public_key.sig,
                      ac->self_public_key.sig + SIG_PUBLIC_KEY_SIZE),
            probe->end());
        EXPECT_EQ(std::search(probe->begin(), probe->end(), ac->self_public_key.enc,
                      ac->self_public_key.enc + ENC_PUBLIC_KEY_SIZE),
            probe->end());
    }

    // Every 32-byte block (nonce, hash, masked sig pk, and masked signature halves) must change.
    for (size_t off = 0; off < kExpectedLen; off += 32) {
        EXPECT_NE(std::memcmp(p1.data() + off, p2.data() + off, 32), 0)
            << "probe block at offset " << off << " was unchanged";
    }
}

TEST(GroupRestoreValidation, KickedPeerPreviouslyTimedOutGetsNoProbeResponse)
{
    tox::test::Simulation sim{50};
    const auto alice_node = sim.create_node();
    const auto bob_node = sim.create_node();
    const auto carol_node = sim.create_node();
    uint32_t probe_responses = 0;
    const auto alice = alice_node->create_tox();
    const auto bob = bob_node->create_tox();
    const auto carol = carol_node->create_tox();
    ASSERT_NE(alice, nullptr);
    ASSERT_NE(bob, nullptr);
    ASSERT_NE(carol, nullptr);
    const auto iterate_all = [&]() {
        tox_iterate(alice.get(), nullptr);
        tox_iterate(bob.get(), nullptr);
        tox_iterate(carol.get(), nullptr);
    };

    uint8_t alice_pk[TOX_PUBLIC_KEY_SIZE];
    uint8_t bob_pk[TOX_PUBLIC_KEY_SIZE];
    uint8_t carol_pk[TOX_PUBLIC_KEY_SIZE];
    tox_self_get_public_key(alice.get(), alice_pk);
    tox_self_get_public_key(bob.get(), bob_pk);
    tox_self_get_public_key(carol.get(), carol_pk);
    ASSERT_NE(tox_friend_add_norequest(alice.get(), bob_pk, nullptr), UINT32_MAX);
    ASSERT_NE(tox_friend_add_norequest(alice.get(), carol_pk, nullptr), UINT32_MAX);
    ASSERT_NE(tox_friend_add_norequest(bob.get(), alice_pk, nullptr), UINT32_MAX);
    ASSERT_NE(tox_friend_add_norequest(bob.get(), carol_pk, nullptr), UINT32_MAX);
    ASSERT_NE(tox_friend_add_norequest(carol.get(), alice_pk, nullptr), UINT32_MAX);
    ASSERT_NE(tox_friend_add_norequest(carol.get(), bob_pk, nullptr), UINT32_MAX);
    ASSERT_TRUE(tox::test::bootstrap(bob.get(), *alice_node, alice.get()));
    ASSERT_TRUE(tox::test::bootstrap(carol.get(), *alice_node, alice.get()));
    sim.run_until(
        [&]() {
            iterate_all();
            return tox_friend_get_connection_status(alice.get(), 0, nullptr) != TOX_CONNECTION_NONE
                && tox_friend_get_connection_status(alice.get(), 1, nullptr) != TOX_CONNECTION_NONE
                && tox_friend_get_connection_status(bob.get(), 0, nullptr) != TOX_CONNECTION_NONE
                && tox_friend_get_connection_status(bob.get(), 1, nullptr) != TOX_CONNECTION_NONE
                && tox_friend_get_connection_status(carol.get(), 0, nullptr) != TOX_CONNECTION_NONE
                && tox_friend_get_connection_status(carol.get(), 1, nullptr) != TOX_CONNECTION_NONE;
        },
        30000);
    ASSERT_NE(tox_friend_get_connection_status(bob.get(), 0, nullptr), TOX_CONNECTION_NONE);
    ASSERT_NE(tox_friend_get_connection_status(bob.get(), 1, nullptr), TOX_CONNECTION_NONE);

    const uint8_t gname[] = "KickTimeout";
    const uint8_t aname[] = "Alice";
    const uint32_t ag = tox_group_new(alice.get(), TOX_GROUP_PRIVACY_STATE_PRIVATE, gname,
        sizeof(gname) - 1, aname, sizeof(aname) - 1, nullptr);
    ASSERT_NE(ag, UINT32_MAX);

    const auto accept_invite = [](Tox *t, uint32_t fnum, const uint8_t *data, size_t len,
                                   const uint8_t *, size_t, void *) {
        const uint8_t name[] = "Peer";
        tox_group_invite_accept(t, fnum, data, len, name, sizeof(name) - 1, nullptr, 0, nullptr);
    };
    tox_callback_group_invite(bob.get(), accept_invite);
    tox_callback_group_invite(carol.get(), accept_invite);
    ASSERT_TRUE(tox_group_invite_friend(alice.get(), ag, 0, nullptr));
    ASSERT_TRUE(tox_group_invite_friend(alice.get(), ag, 1, nullptr));

    const auto confirmed_count = [](const GC_Chat *chat) {
        uint32_t count = 0;
        if (chat == nullptr) {
            return count;
        }
        for (uint32_t i = 1; i < chat->num_peers; ++i) {
            if (chat->peers[i].gconn.confirmed) {
                ++count;
            }
        }
        return count;
    };

    sim.run_until(
        [&]() {
            iterate_all();
            const GC_Chat *ac = gc_get_group(alice->m->group_handler, ag);
            const GC_Chat *bc = gc_get_group(bob->m->group_handler, 0);
            const GC_Chat *cc = gc_get_group(carol->m->group_handler, 0);
            return confirmed_count(ac) == 2 && confirmed_count(bc) == 2 && confirmed_count(cc) == 2;
        },
        30000);

    GC_Chat *ac = gc_get_group(alice->m->group_handler, ag);
    GC_Chat *bc_orig = gc_get_group(bob->m->group_handler, 0);
    GC_Chat *cc = gc_get_group(carol->m->group_handler, 0);
    ASSERT_NE(ac, nullptr);
    ASSERT_NE(bc_orig, nullptr);
    ASSERT_NE(cc, nullptr);

    uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
    uint8_t bob_sk[TOX_GROUP_SECRET_KEY_SIZE];
    uint8_t bob_enc_pk[ENC_PUBLIC_KEY_SIZE];
    ASSERT_TRUE(tox_group_get_chat_id(alice.get(), ag, chat_id, nullptr));
    ASSERT_TRUE(tox_group_self_get_secret_key(bob.get(), 0, bob_sk, nullptr));
    std::memcpy(bob_enc_pk, bc_orig->self_public_key.enc, ENC_PUBLIC_KEY_SIZE);

    const IP bob_ip = bob_node->ip;
    auto drop_bob_gc = std::make_shared<bool>(true);
    sim.net().add_filter([drop_bob_gc, bob_ip](const tox::test::Packet &p) {
        if (!*drop_bob_gc || p.data.empty()) {
            return true;
        }
        if (!ip_equal(&p.from.ip, &bob_ip) && !ip_equal(&p.to.ip, &bob_ip)) {
            return true;
        }
        return p.data[0] != NET_PACKET_GC_LOSSLESS && p.data[0] != NET_PACKET_GC_LOSSY
            && p.data[0] != NET_PACKET_GC_HANDSHAKE;
    });

    // Wait until Bob times out on both Alice and Carol so both record Bob in timeout_list.
    sim.run_until(
        [&]() {
            iterate_all();
            return ac->num_peers == 2 && cc->num_peers == 2;
        },
        120000);
    ASSERT_EQ(ac->num_peers, 2u);
    ASSERT_EQ(cc->num_peers, 2u);

    const auto in_timeout_list = [&](const GC_Chat *chat) {
        for (const GC_TimedOutPeer &t : chat->timeout_list) {
            if (t.last_seen != 0 && pk_equal(t.addr.public_key, bob_enc_pk)) {
                return true;
            }
        }
        return false;
    };
    ASSERT_TRUE(in_timeout_list(ac));
    ASSERT_TRUE(in_timeout_list(cc));

    // Restore GC traffic so Bob reconnects while still in both timeout_lists, then Alice kicks Bob.
    *drop_bob_gc = false;
    sim.run_until(
        [&]() {
            if (get_peer_number_of_enc_pk(ac, bob_enc_pk, true) > 0) {
                ac->last_timed_out_reconn_try = mono_time_get(ac->mono_time);
            }
            if (get_peer_number_of_enc_pk(cc, bob_enc_pk, true) > 0) {
                cc->last_timed_out_reconn_try = mono_time_get(cc->mono_time);
            }
            iterate_all();
            return get_peer_number_of_enc_pk(ac, bob_enc_pk, true) > 0
                && get_peer_number_of_enc_pk(cc, bob_enc_pk, true) > 0;
        },
        60000);
    const int bob_on_alice = get_peer_number_of_enc_pk(ac, bob_enc_pk, true);
    ASSERT_GT(bob_on_alice, 0);
    ASSERT_GT(get_peer_number_of_enc_pk(cc, bob_enc_pk, true), 0);
    ASSERT_TRUE(in_timeout_list(ac));
    ASSERT_TRUE(in_timeout_list(cc));

    ASSERT_TRUE(
        tox_group_kick_peer(alice.get(), ag, ac->peers[bob_on_alice].peer_id.value, nullptr));
    sim.run_until(
        [&]() {
            iterate_all();
            return get_peer_number_of_enc_pk(ac, bob_enc_pk, false) == -1
                && get_peer_number_of_enc_pk(cc, bob_enc_pk, false) == -1 && ac->num_peers == 2
                && cc->num_peers == 2;
        },
        10000);
    ASSERT_EQ(ac->num_peers, 2u);
    ASSERT_EQ(cc->num_peers, 2u);

    // Ensure Bob's old group entry is gone before Bob tries to restore and probe Alice & Carol.
    ASSERT_TRUE(tox_group_leave(bob.get(), 0, nullptr, 0, nullptr));
    sim.run_until(
        [&]() {
            iterate_all();
            return gc_get_group_by_public_key(bob->m->group_handler, chat_id) == nullptr;
        },
        10000);

    for (uint32_t f = 0; f < 2; ++f) {
        ASSERT_EQ(friend_connection_callbacks(
                      bob->m->fr_c, bob->m->friends[f].friendcon_id, GROUPCHAT_CALLBACK_INDEX,
                      [](void *, int, bool, void *) { return 0; },
                      [](void *obj, int, const uint8_t *data, uint16_t length, void *) {
                          if (length >= 3 && data[0] == PACKET_ID_INVITE_GROUPCHAT
                              && data[1] == GP_FRIEND_INVITE && data[2] == GROUP_PROBE_RESPONSE) {
                              ++(*static_cast<uint32_t *>(obj));
                          }
                          return 0;
                      },
                      [](void *, int, const uint8_t *, uint16_t, void *) { return 0; },
                      &probe_responses, 0),
            0);
    }

    const uint8_t bname[] = "Bob";
    Tox_Err_Group_Join_As join_err;
    const uint32_t bg = tox_group_join_as(bob.get(), chat_id, TOX_GROUP_PRIVACY_STATE_PRIVATE,
        bob_sk, nullptr, bname, sizeof(bname) - 1, nullptr, 0, nullptr, &join_err);
    ASSERT_NE(bg, UINT32_MAX);
    ASSERT_EQ(join_err, TOX_ERR_GROUP_JOIN_AS_OK);

    sim.run_until(
        [&]() {
            iterate_all();
            const GC_Chat *bc = gc_get_group(bob->m->group_handler, bg);
            return probe_responses > 0 || (bc != nullptr && bc->num_peers > 1);
        },
        10000);

    EXPECT_FALSE(in_timeout_list(ac));
    EXPECT_FALSE(in_timeout_list(cc));
    EXPECT_EQ(probe_responses, 0u);
    const GC_Chat *bc = gc_get_group(bob->m->group_handler, bg);
    ASSERT_NE(bc, nullptr);
    EXPECT_EQ(bc->num_peers, 1u);
}
TEST_F(GroupOverRelay, DisconnectedGroupRelayDoesNotBusyLoopIterate)
{
    Tox *alice = create_tox(false);
    ASSERT_NE(alice, nullptr);
    const uint32_t group_num = tox_group_new(alice, TOX_GROUP_PRIVACY_STATE_PRIVATE, kName,
        sizeof(kName), kName, sizeof(kName), nullptr);
    ASSERT_NE(group_num, UINT32_MAX);
    const GC_Chat *chat = gc_get_group(alice->m->group_handler, group_num);
    ASSERT_NE(chat, nullptr);

    ASSERT_TRUE(run_until(
        [&]() {
            return chat->tcp_conn != nullptr && tcp_connected_relays_count(chat->tcp_conn) > 0;
        },
        60000));

    ASSERT_TRUE(tox_group_disconnect(alice, group_num, nullptr));

    std::unique_ptr<Tox_Iterate_Options, decltype(&tox_iterate_options_free)> iter_opts(
        tox_iterate_options_new(nullptr), tox_iterate_options_free);
    ASSERT_NE(iter_opts, nullptr);
    tox_iterate_options_set_iterate_timeout_ms(iter_opts.get(), 50);

    // Advance past TCP_PING_FREQUENCY (30s) so the relay pings all still-open client connections.
    for (int i = 0; i < 180; ++i) {
        sim_.advance_time(200);
        tox_iterate(relay_, nullptr);
        tox_iterate_with_options(alice, iter_opts.get(), nullptr);
    }

    // Drain any in-flight normal traffic on the main connection, then verify ev_run stays idle
    // (no unread data left on a watched socket causing a waiting tox_iterate to busy-loop).
    tox_iterate_with_options(alice, iter_opts.get(), nullptr);
    int ready_wakeups = 0;
    for (int i = 0; i < 5; ++i) {
        if (ev_run(alice->ev, 50) > 0) {
            ++ready_wakeups;
        }
        tox_iterate_with_options(alice, iter_opts.get(), nullptr);
    }
    EXPECT_EQ(ready_wakeups, 0);

    // Rejoining afterwards must recreate chat->tcp_conn and reconnect to the relay.
    uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
    ASSERT_TRUE(tox_group_get_chat_id(alice, group_num, chat_id, nullptr));
    ASSERT_EQ(tox_group_join(alice, chat_id, kName, sizeof(kName), nullptr, 0, nullptr), group_num);
    EXPECT_TRUE(run_until(
        [&]() {
            return chat->tcp_conn != nullptr && tcp_connected_relays_count(chat->tcp_conn) > 0;
        },
        60000));
}

TEST_F(GroupOverRelay, ReentrantDisconnectFromTcpMessageCallbackDoesNotCrash)
{
    Tox *alice = create_tox(false);
    Tox *bob = create_tox(false);
    ASSERT_NE(alice, nullptr);
    ASSERT_NE(bob, nullptr);
    add_friends(alice, {bob});

    const uint32_t ag = tox_group_new(alice, TOX_GROUP_PRIVACY_STATE_PUBLIC, kName, sizeof(kName),
        kName, sizeof(kName), nullptr);
    ASSERT_NE(ag, UINT32_MAX);
    ASSERT_TRUE(tox_group_invite_friend(alice, ag, 0, nullptr));
    ASSERT_TRUE(run_until(
        [&]() {
            return conn(alice, 1) != nullptr && conn(alice, 1)->confirmed
                && conn(bob, 1) != nullptr && conn(bob, 1)->confirmed;
        },
        60000));

    uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
    ASSERT_TRUE(tox_group_get_chat_id(alice, ag, chat_id, nullptr));

    GC_Chat *bob_chat = gc_get_group(bob->m->group_handler, 0);
    ASSERT_NE(bob_chat, nullptr);

    struct CallbackState {
        bool disconnect_only = true;
        bool triggered = false;
    };
    static CallbackState cb_state;
    cb_state = {};

    // Direct GC callback runs synchronously inside do_gc_tcp -> do_tcp_connections.
    gc_callback_message(bob->m,
        [](const Messenger *m, uint32_t group_number, GC_Peer_Id, unsigned int, const uint8_t *,
            size_t, uint32_t, void *) {
            cb_state.triggered = true;
            GC_Chat *chat = gc_get_group(m->group_handler, group_number);
            ASSERT_NE(chat, nullptr);
            ASSERT_TRUE(gc_disconnect_from_group(m->group_handler, chat));
            if (!cb_state.disconnect_only) {
                ASSERT_EQ(gc_rejoin_group(m->group_handler, chat, nullptr, 0), 0);
            }
        });

    // Force do_self_connection to evaluate announced_tcp_relay_changed if do_gc used stale state.
    bob_chat->last_self_announce_check = 0;

    Tox_Err_Group_Send_Message send_err = TOX_ERR_GROUP_SEND_MESSAGE_OK;
    const uint8_t msg1[] = "disconnect";
    tox_group_send_message(
        alice, ag, TOX_MESSAGE_TYPE_NORMAL, msg1, sizeof(msg1) - 1, &send_err);
    ASSERT_EQ(send_err, TOX_ERR_GROUP_SEND_MESSAGE_OK);

    ASSERT_TRUE(run_until([&]() { return cb_state.triggered; }, 20000));
    EXPECT_EQ(bob_chat->connection_state, CS_DISCONNECTED);
    EXPECT_EQ(bob_chat->tcp_conn, nullptr);

    // Wait for Alice to drop the disconnected peer before Bob rejoins.
    run_until([&]() { return conn(alice, 1) == nullptr; }, 5000);

    // Now rejoin and verify re-entrant disconnect + immediate rejoin from a TCP callback works.
    ASSERT_EQ(tox_group_join(bob, chat_id, kName, sizeof(kName), nullptr, 0, nullptr), 0u);
    ASSERT_TRUE(run_until(
        [&]() {
            return conn(alice, 1) != nullptr && conn(alice, 1)->confirmed
                && conn(bob, 1) != nullptr && conn(bob, 1)->confirmed;
        },
        60000));

    cb_state.disconnect_only = false;
    cb_state.triggered = false;
    const uint8_t msg2[] = "rejoin";
    tox_group_send_message(
        alice, ag, TOX_MESSAGE_TYPE_NORMAL, msg2, sizeof(msg2) - 1, &send_err);
    ASSERT_EQ(send_err, TOX_ERR_GROUP_SEND_MESSAGE_OK);

    ASSERT_TRUE(run_until([&]() { return cb_state.triggered; }, 20000));
    EXPECT_NE(bob_chat->tcp_conn, nullptr);
    EXPECT_TRUE(run_until(
        [&]() { return conn(bob, 1) != nullptr && conn(bob, 1)->confirmed; }, 60000));
}

TEST(GroupRestoreValidation, UdpOnlyReloadPreservesNeverMetFlagEndToEnd)
{
    tox::test::Simulation sim{45};
    const auto alice_node = sim.create_node();
    const auto bob_node = sim.create_node();
    const auto carol_node = sim.create_node();
    const auto dave_node = sim.create_node();
    const auto eve_node = sim.create_node();

    auto make_udp_tox
        = [](tox::test::SimulatedNode &node, const std::vector<uint8_t> *save = nullptr) {
              std::unique_ptr<Tox_Options, decltype(&tox_options_free)> opts(
                  tox_options_new(nullptr), tox_options_free);
              tox_options_set_ipv6_enabled(opts.get(), false);
              tox_options_set_local_discovery_enabled(opts.get(), false);
              tox_options_set_experimental_groups_persistence(opts.get(), true);
              if (save != nullptr) {
                  tox_options_set_savedata_type(opts.get(), TOX_SAVEDATA_TYPE_TOX_SAVE);
                  tox_options_set_savedata_data(opts.get(), save->data(), save->size());
              }
              return node.create_tox(opts.get());
          };

    const auto alice = make_udp_tox(*alice_node);
    const auto bob = make_udp_tox(*bob_node);
    auto carol = make_udp_tox(*carol_node);
    auto dave = make_udp_tox(*dave_node);
    const auto eve = make_udp_tox(*eve_node);
    ASSERT_NE(alice, nullptr);
    ASSERT_NE(bob, nullptr);
    ASSERT_NE(carol, nullptr);
    ASSERT_NE(dave, nullptr);
    ASSERT_NE(eve, nullptr);

    for (Tox *t : {bob.get(), carol.get(), dave.get(), eve.get()}) {
        ASSERT_TRUE(tox::test::bootstrap(t, *alice_node, alice.get()));
    }

    auto befriend = [](Tox *a, Tox *b) {
        uint8_t apk[TOX_PUBLIC_KEY_SIZE];
        uint8_t bpk[TOX_PUBLIC_KEY_SIZE];
        tox_self_get_public_key(a, apk);
        tox_self_get_public_key(b, bpk);
        tox_friend_add_norequest(a, bpk, nullptr);
        tox_friend_add_norequest(b, apk, nullptr);
    };
    befriend(alice.get(), bob.get());
    befriend(alice.get(), carol.get());
    befriend(alice.get(), dave.get());
    befriend(carol.get(), eve.get());

    auto accept_cb = [](Tox *t, uint32_t fnum, const uint8_t *data, size_t len, const uint8_t *,
                         size_t, void *) {
        const uint8_t n[] = "peer";
        tox_group_invite_accept(t, fnum, data, len, n, sizeof(n) - 1, nullptr, 0, nullptr);
    };
    for (Tox *t : {bob.get(), carol.get(), dave.get(), eve.get()}) {
        tox_callback_group_invite(t, accept_cb);
    }

    auto iterate_all = [&]() {
        tox_iterate(alice.get(), nullptr);
        tox_iterate(bob.get(), nullptr);
        if (carol) {
            tox_iterate(carol.get(), nullptr);
        }
        if (dave) {
            tox_iterate(dave.get(), nullptr);
        }
        tox_iterate(eve.get(), nullptr);
    };
    auto confirmed = [](const Tox *t) {
        const GC_Chat *c = gc_get_group(t->m->group_handler, 0);
        if (c == nullptr) {
            return 0;
        }
        int n = 0;
        for (uint32_t i = 1; i < c->num_peers; ++i) {
            if (c->peers[i].gconn.confirmed) {
                ++n;
            }
        }
        return n;
    };

    sim.run_until(
        [&]() {
            iterate_all();
            return tox_friend_get_connection_status(alice.get(), 0, nullptr) != TOX_CONNECTION_NONE
                && tox_friend_get_connection_status(alice.get(), 1, nullptr) != TOX_CONNECTION_NONE
                && tox_friend_get_connection_status(alice.get(), 2, nullptr) != TOX_CONNECTION_NONE
                && tox_friend_get_connection_status(carol.get(), 1, nullptr) != TOX_CONNECTION_NONE;
        },
        30000);

    const uint8_t gname[] = "Priv";
    const uint8_t aname[] = "Alice";
    const uint32_t ag = tox_group_new(alice.get(), TOX_GROUP_PRIVACY_STATE_PRIVATE, gname,
        sizeof(gname) - 1, aname, sizeof(aname) - 1, nullptr);
    uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
    ASSERT_TRUE(tox_group_get_chat_id(alice.get(), ag, chat_id, nullptr));

    // Bob joins then disconnects so Alice knows him as an offline met peer.
    ASSERT_TRUE(tox_group_invite_friend(alice.get(), ag, 0, nullptr));
    sim.run_until(
        [&]() {
            iterate_all();
            return confirmed(bob.get()) == 1;
        },
        20000);
    ASSERT_EQ(confirmed(bob.get()), 1);
    ASSERT_TRUE(tox_group_disconnect(bob.get(), 0, nullptr));
    sim.run_until(
        [&]() {
            iterate_all();
            return confirmed(alice.get()) == 0;
        },
        10000);

    // Carol and Dave join while Bob is offline -> Carol saves Bob with never_met == true.
    ASSERT_TRUE(tox_group_invite_friend(alice.get(), ag, 1, nullptr));
    ASSERT_TRUE(tox_group_invite_friend(alice.get(), ag, 2, nullptr));
    sim.run_until(
        [&]() {
            iterate_all();
            return confirmed(carol.get()) == 2 && confirmed(dave.get()) == 2;
        },
        20000);
    ASSERT_EQ(confirmed(carol.get()), 2);

    // Reload UDP-only Carol (num_own_relays == 0) from savedata.
    std::vector<uint8_t> carol_save(tox_get_savedata_size(carol.get()));
    tox_get_savedata(carol.get(), carol_save.data());
    carol.reset();
    carol = make_udp_tox(*carol_node, &carol_save);
    ASSERT_NE(carol, nullptr);
    ASSERT_TRUE(tox::test::bootstrap(carol.get(), *alice_node, alice.get()));
    sim.run_until(
        [&]() {
            iterate_all();
            return confirmed(carol.get()) == 2
                && tox_friend_get_connection_status(carol.get(), 1, nullptr) != TOX_CONNECTION_NONE;
        },
        40000);
    ASSERT_EQ(confirmed(carol.get()), 2);

    // Alice disconnects so only Carol and Dave remain.
    ASSERT_TRUE(tox_group_disconnect(alice.get(), ag, nullptr));
    sim.run_until(
        [&]() {
            iterate_all();
            return confirmed(carol.get()) == 1;
        },
        10000);

    bool eve_handshaked_bob = false;
    bool carol_probed_bob = false;
    const IP bob_ip = bob_node->ip;
    const IP carol_ip = carol_node->ip;
    const IP eve_ip = eve_node->ip;
    sim.net().add_observer([&](const tox::test::Packet &p) {
        if (!p.is_tcp && !p.data.empty() && p.data[0] == NET_PACKET_GC_HANDSHAKE
            && ip_equal(&p.to.ip, &bob_ip)) {
            if (ip_equal(&p.from.ip, &eve_ip)) {
                eve_handshaked_bob = true;
            }
            if (ip_equal(&p.from.ip, &carol_ip)) {
                carol_probed_bob = true;
            }
        }
    });

    // (1) Before ever meeting Bob, reloaded Carol invites Eve -> must NOT propagate never-met Bob.
    ASSERT_TRUE(tox_group_invite_friend(carol.get(), 0, 1, nullptr));
    sim.run_until(
        [&]() {
            iterate_all();
            return confirmed(eve.get()) >= 1;
        },
        30000);
    ASSERT_GE(confirmed(eve.get()), 1);
    sim.run_until(
        [&]() {
            iterate_all();
            return false;
        },
        2000);
    EXPECT_FALSE(eve_handshaked_bob);

    // (2) When Bob comes back online while Alice is offline, reloaded Carol still probes him!
    const uint8_t bname[] = "Bob";
    ASSERT_EQ(
        tox_group_join(bob.get(), chat_id, bname, sizeof(bname) - 1, nullptr, 0, nullptr), 0u);
    GC_Chat *carol_chat = gc_get_group(carol->m->group_handler, 0);
    ASSERT_NE(carol_chat, nullptr);
    carol_chat->last_never_met_try = 0;
    sim.run_until(
        [&]() {
            iterate_all();
            return confirmed(bob.get()) >= 1;
        },
        20000);
    EXPECT_TRUE(carol_probed_bob);
    EXPECT_GE(confirmed(bob.get()), 1);
}

}  // namespace

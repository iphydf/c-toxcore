#include "onion_client.h"

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <queue>
#include <set>
#include <vector>

#include "../testing/support/public/simulated_environment.hh"
#include "DHT_test_util.hh"
#include "TCP_server.h"
#include "attributes.h"
#include "crypto_core.h"
#include "group_onion_announce.h"
#include "logger.h"
#include "mono_time.h"
#include "net_crypto.h"
#include "net_profile.h"
#include "network.h"
#include "onion.h"
#include "onion_announce.h"

namespace {

using namespace tox::test;

// --- Helper Class ---

template <typename DHTWrapper>
class OnionTestNode {
public:
    OnionTestNode(SimulatedEnvironment &env, std::uint16_t port)
        : dht_wrapper_(env, port)
        , net_profile_(netprof_new(dht_wrapper_.logger(), &dht_wrapper_.node().c_memory),
              [mem = &dht_wrapper_.node().c_memory](Net_Profile *p) { netprof_kill(mem, p); })
        , net_crypto_(nullptr, [](Net_Crypto *c) { kill_net_crypto(c); })
        , onion_client_(nullptr, [](Onion_Client *c) { kill_onion_client(c); })
        , onion_server_(nullptr, [](Onion *o) { kill_onion(o); })
        , onion_announce_(nullptr, [](Onion_Announce *a) { kill_onion_announce(a); })
    {
        // Setup NetCrypto
        TCP_Proxy_Info proxy_info = {{}, TCP_PROXY_NONE};
        const Net_Crypto_DHT nc_dht = {&DHTWrapper::funcs, dht_wrapper_.get_dht()};
        net_crypto_.reset(new_net_crypto(dht_wrapper_.logger(), &dht_wrapper_.node().c_memory,
            &dht_wrapper_.node().c_random, &dht_wrapper_.node().c_network, dht_wrapper_.mono_time(),
            dht_wrapper_.networking(), &nc_dht, &proxy_info, net_profile_.get()));

        // Setup Onion Client
        onion_client_.reset(new_onion_client(dht_wrapper_.logger(), &dht_wrapper_.node().c_memory,
            &dht_wrapper_.node().c_random, dht_wrapper_.mono_time(), net_crypto_.get(),
            dht_wrapper_.get_dht(), dht_wrapper_.networking()));

        // Setup Onion Server
        onion_server_.reset(new_onion(dht_wrapper_.logger(), &dht_wrapper_.node().c_memory,
            &dht_wrapper_.node().c_memory, dht_wrapper_.mono_time(), &dht_wrapper_.node().c_random,
            dht_wrapper_.get_dht(), dht_wrapper_.networking()));

        // Setup Onion Announce
        onion_announce_.reset(
            new_onion_announce(dht_wrapper_.logger(), &dht_wrapper_.node().c_memory,
                &dht_wrapper_.node().c_memory, &dht_wrapper_.node().c_random,
                dht_wrapper_.mono_time(), dht_wrapper_.get_dht(), dht_wrapper_.networking()));
    }

    Onion_Client *_Nonnull get_onion_client() { return REQUIRE_NOT_NULL(onion_client_.get()); }
    Net_Crypto *_Nonnull get_net_crypto() { return REQUIRE_NOT_NULL(net_crypto_.get()); }
    DHT *_Nonnull get_dht() { return dht_wrapper_.get_dht(); }
    Logger *_Nonnull get_logger() { return dht_wrapper_.logger(); }
    const std::uint8_t *_Nonnull dht_public_key() const { return dht_wrapper_.dht_public_key(); }
    const std::uint8_t *_Nonnull real_public_key() const
    {
        return nc_get_self_public_key(net_crypto_.get());
    }
    const std::uint8_t *_Nonnull dht_secret_key() const { return dht_wrapper_.dht_secret_key(); }
    const Random *_Nonnull get_random() { return &dht_wrapper_.node().c_random; }

    IP_Port get_ip_port() const { return dht_wrapper_.get_ip_port(); }
    tox::test::ScopedToxSystem &node() { return dht_wrapper_.node(); }
    const Mono_Time *_Nonnull get_mono_time() { return dht_wrapper_.mono_time(); }
    Onion *_Nonnull get_onion() { return REQUIRE_NOT_NULL(onion_server_.get()); }
    Onion_Announce *_Nonnull get_onion_announce()
    {
        return REQUIRE_NOT_NULL(onion_announce_.get());
    }

    void poll(bool poll_onion = true)
    {
        dht_wrapper_.poll();
        do_net_crypto(net_crypto_.get(), nullptr);
        if (poll_onion)
            do_onion_client(onion_client_.get());
    }

    ~OnionTestNode();

private:
    DHTWrapper dht_wrapper_;
    std::unique_ptr<Net_Profile, std::function<void(Net_Profile *)>> net_profile_;
    std::unique_ptr<Net_Crypto, void (*)(Net_Crypto *)> net_crypto_;
    std::unique_ptr<Onion_Client, void (*)(Onion_Client *)> onion_client_;
    std::unique_ptr<Onion, void (*)(Onion *)> onion_server_;
    std::unique_ptr<Onion_Announce, void (*)(Onion_Announce *)> onion_announce_;
};

template <typename DHTWrapper>
OnionTestNode<DHTWrapper>::~OnionTestNode() = default;

using OnionNode = OnionTestNode<WrappedDHT>;

class OnionClientTest : public ::testing::Test {
public:
    static void print_log(void *context, Logger_Level level, const char *file, std::uint32_t line,
        const char *func, const char *message, void *userdata)
    {
        if (level == LOGGER_LEVEL_TRACE)
            return;
        fprintf(stderr, "[%d] %s:%u %s: %s\n", level, file, line, func, message);
    }

protected:
    SimulatedEnvironment env{12345};
};

TEST_F(OnionClientTest, CreationAndDestruction)
{
    OnionNode alice(env, 33445);
    EXPECT_NE(alice.get_onion_client(), nullptr);
}

TEST_F(OnionClientTest, FriendManagement)
{
    OnionNode alice(env, 33445);
    std::uint8_t friend_pk[CRYPTO_PUBLIC_KEY_SIZE];
    std::uint8_t friend_sk[CRYPTO_SECRET_KEY_SIZE];
    crypto_new_keypair(alice.get_random(), friend_pk, friend_sk);

    // Add Friend
    int friend_num = onion_addfriend(alice.get_onion_client(), friend_pk);
    ASSERT_NE(friend_num, -1);

    // Check Friend Num
    EXPECT_EQ(onion_friend_num(alice.get_onion_client(), friend_pk), friend_num);

    // Add Same Friend Again
    EXPECT_EQ(onion_addfriend(alice.get_onion_client(), friend_pk), friend_num);

    // Check Friend Count
    EXPECT_EQ(onion_get_friend_count(alice.get_onion_client()), 1);

    // Delete Friend
    EXPECT_NE(onion_delfriend(alice.get_onion_client(), friend_num), -1);
    EXPECT_EQ(onion_get_friend_count(alice.get_onion_client()), 0);

    // Check Friend Num after deletion
    EXPECT_EQ(onion_friend_num(alice.get_onion_client(), friend_pk), -1);

    // Delete Invalid Friend
    EXPECT_EQ(onion_delfriend(alice.get_onion_client(), friend_num), -1);
}

TEST_F(OnionClientTest, FriendStatus)
{
    OnionNode alice(env, 33445);
    std::uint8_t friend_pk[CRYPTO_PUBLIC_KEY_SIZE];
    std::uint8_t friend_sk[CRYPTO_SECRET_KEY_SIZE];
    crypto_new_keypair(alice.get_random(), friend_pk, friend_sk);

    int friend_num = onion_addfriend(alice.get_onion_client(), friend_pk);
    ASSERT_NE(friend_num, -1);

    // Set DHT Key so we can get IP
    std::uint8_t dht_key[CRYPTO_PUBLIC_KEY_SIZE];
    crypto_new_keypair(alice.get_random(), dht_key, friend_sk);
    EXPECT_EQ(onion_set_friend_dht_pubkey(alice.get_onion_client(), friend_num, dht_key), 0);

    std::uint32_t lock_token;
    EXPECT_EQ(
        dht_addfriend(alice.get_dht(), dht_key, nullptr, nullptr, friend_num, &lock_token), 0);

    // Set Online
    EXPECT_EQ(onion_set_friend_online(alice.get_onion_client(), friend_num, true), 0);

    // Get Friend IP (should be 0 as not connected)
    IP_Port ip;
    EXPECT_EQ(onion_getfriendip(alice.get_onion_client(), friend_num, &ip), 0);

    // Set Offline
    EXPECT_EQ(onion_set_friend_online(alice.get_onion_client(), friend_num, false), 0);

    // Invalid friend num
    EXPECT_EQ(onion_set_friend_online(alice.get_onion_client(), 12345, true), -1);
}

TEST_F(OnionClientTest, DHTKey)
{
    OnionNode alice(env, 33445);
    std::uint8_t friend_pk[CRYPTO_PUBLIC_KEY_SIZE];
    std::uint8_t friend_sk[CRYPTO_SECRET_KEY_SIZE];
    crypto_new_keypair(alice.get_random(), friend_pk, friend_sk);

    int friend_num = onion_addfriend(alice.get_onion_client(), friend_pk);
    ASSERT_NE(friend_num, -1);

    std::uint8_t dht_key[CRYPTO_PUBLIC_KEY_SIZE];
    crypto_new_keypair(alice.get_random(), dht_key, friend_sk);

    // Set DHT Key
    EXPECT_EQ(onion_set_friend_dht_pubkey(alice.get_onion_client(), friend_num, dht_key), 0);

    // Get DHT Key
    std::uint8_t retrieved_key[CRYPTO_PUBLIC_KEY_SIZE];
    EXPECT_EQ(onion_getfriend_dht_pubkey(alice.get_onion_client(), friend_num, retrieved_key), 1);
    EXPECT_EQ(std::memcmp(dht_key, retrieved_key, CRYPTO_PUBLIC_KEY_SIZE), 0);

    // Invalid friend
    EXPECT_EQ(onion_set_friend_dht_pubkey(alice.get_onion_client(), 12345, dht_key), -1);
    EXPECT_EQ(onion_getfriend_dht_pubkey(alice.get_onion_client(), 12345, retrieved_key), 0);
}

TEST_F(OnionClientTest, BootstrapNodes)
{
    OnionNode alice(env, 33445);
    IP_Port ip_port;
    ip_init(&ip_port.ip, 1);
    ip_port.port = 1234;
    std::uint8_t pk[CRYPTO_PUBLIC_KEY_SIZE];
    crypto_new_keypair(alice.get_random(), pk, pk);

    EXPECT_TRUE(onion_add_bs_path_node(alice.get_onion_client(), &ip_port, pk));

    Node_format nodes[MAX_ONION_CLIENTS];
    std::uint16_t count = onion_backup_nodes(alice.get_onion_client(), nodes, MAX_ONION_CLIENTS);
    EXPECT_GE(count, 0);
}

TEST_F(OnionClientTest, ConnectionStatus)
{
    OnionNode alice(env, 33445);
    Onion_Connection_Status status = onion_connection_status(alice.get_onion_client());
    EXPECT_GE(status, ONION_CONNECTION_STATUS_NONE);
    EXPECT_LE(status, ONION_CONNECTION_STATUS_UDP);
}

TEST_F(OnionClientTest, GroupChatHelpers)
{
    OnionNode alice(env, 33445);
    std::uint8_t friend_pk[CRYPTO_PUBLIC_KEY_SIZE];
    std::uint8_t friend_sk[CRYPTO_SECRET_KEY_SIZE];
    crypto_new_keypair(alice.get_random(), friend_pk, friend_sk);

    int friend_num = onion_addfriend(alice.get_onion_client(), friend_pk);
    ASSERT_NE(friend_num, -1);

    Onion_Friend *friend_obj = onion_get_friend(alice.get_onion_client(), friend_num);
    EXPECT_NE(friend_obj, nullptr);

    // Test Group Chat Public Key
    std::uint8_t gc_pk[CRYPTO_PUBLIC_KEY_SIZE];
    crypto_new_keypair(alice.get_random(), gc_pk, friend_sk);

    onion_friend_set_gc_public_key(friend_obj, gc_pk);
    const std::uint8_t *retrieved_gc_pk = onion_friend_get_gc_public_key(friend_obj);
    EXPECT_EQ(std::memcmp(gc_pk, retrieved_gc_pk, CRYPTO_PUBLIC_KEY_SIZE), 0);

    // Test Group Chat Flag
    EXPECT_FALSE(onion_friend_is_groupchat(friend_obj));
    std::uint8_t data[] = {1, 2, 3};
    onion_friend_set_gc_data(friend_obj, data, sizeof(data));
    EXPECT_TRUE(onion_friend_is_groupchat(friend_obj));
}

TEST_F(OnionClientTest, OOBReadInHandleAnnounceResponse)
{
    constexpr bool kEnableLogging = false;

    OnionNode alice(env, 33445);
    if (kEnableLogging) {
        logger_callback_log(alice.get_logger(), OnionClientTest::print_log, nullptr, nullptr);
    }
    WrappedDHT bob(env, 12345);
    FakeUdpSocket *bob_socket = bob.node().endpoint();

    IP_Port bob_ip = bob.get_ip_port();
    const std::uint8_t *bob_pk = bob.dht_public_key();
    const std::uint8_t *bob_sk = bob.dht_secret_key();

    // Bootstrap Alice to Bob
    dht_bootstrap(alice.get_dht(), &bob_ip, bob_pk);

    // Add Bob as Onion Bootstrap node
    onion_add_bs_path_node(alice.get_onion_client(), &bob_ip, bob_pk);

    // Get internal state
    std::uint64_t initial_recv_time = onion_testonly_get_last_packet_recv(alice.get_onion_client());

    // Setup Memory
    Memory mem_struct = env.fake_memory().c_memory();
    const Memory *mem = &mem_struct;

    // Observer
    bool triggered = false;
    bob_socket->set_recv_observer([&](const std::vector<std::uint8_t> &data, const IP_Port &from) {
        if (triggered)
            return;
        if (data.size() < 1 + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_MAC_SIZE)
            return;

        // Layer 1
        if (data[0] != NET_PACKET_ONION_SEND_INITIAL)
            return;

        std::uint8_t shared_key[CRYPTO_SHARED_KEY_SIZE];
        std::uint8_t nonce[CRYPTO_NONCE_SIZE];
        std::memcpy(nonce, data.data() + 1, CRYPTO_NONCE_SIZE);
        const std::uint8_t *ephem_pk = data.data() + 1 + CRYPTO_NONCE_SIZE;

        encrypt_precompute(ephem_pk, bob_sk, shared_key);

        std::vector<std::uint8_t> decrypted1(
            data.size() - (1 + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_MAC_SIZE));
        int dlen = decrypt_data_symmetric(mem, shared_key, nonce,
            data.data() + 1 + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE,
            data.size() - (1 + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE), decrypted1.data());
        if (dlen <= 0)
            return;

        // Decrypted 1: [IP] [PK] [Encrypted 2]
        std::size_t offset = SIZE_IPPORT + CRYPTO_PUBLIC_KEY_SIZE;
        if (static_cast<std::size_t>(dlen) <= offset + CRYPTO_MAC_SIZE)
            return;
        ephem_pk = decrypted1.data() + SIZE_IPPORT;

        encrypt_precompute(ephem_pk, bob_sk, shared_key);

        std::vector<std::uint8_t> decrypted2(dlen - offset - CRYPTO_MAC_SIZE);
        dlen = decrypt_data_symmetric(
            mem, shared_key, nonce, decrypted1.data() + offset, dlen - offset, decrypted2.data());
        if (dlen <= 0)
            return;

        // Decrypted 2: [IP] [PK] [Encrypted 3]
        if (static_cast<std::size_t>(dlen) <= offset + CRYPTO_MAC_SIZE)
            return;
        ephem_pk = decrypted2.data() + SIZE_IPPORT;
        encrypt_precompute(ephem_pk, bob_sk, shared_key);

        std::vector<std::uint8_t> decrypted3(dlen - offset - CRYPTO_MAC_SIZE);
        dlen = decrypt_data_symmetric(
            mem, shared_key, nonce, decrypted2.data() + offset, dlen - offset, decrypted3.data());
        if (dlen <= 0)
            return;

        // Decrypted 3: [IP] [Data]
        std::size_t data_offset = SIZE_IPPORT;
        if (static_cast<std::size_t>(dlen) <= data_offset)
            return;
        std::uint8_t *req = decrypted3.data() + data_offset;
        std::size_t req_len = dlen - data_offset;

        // Announce Request: [131] [Nonce] [Alice PK] [Encrypted]
        if (req[0] != 0x87 && req[0] != 0x83)
            return;

        std::uint8_t req_nonce[CRYPTO_NONCE_SIZE];
        std::memcpy(req_nonce, req + 1, CRYPTO_NONCE_SIZE);
        std::uint8_t alice_pk[CRYPTO_PUBLIC_KEY_SIZE];
        std::memcpy(alice_pk, req + 1 + CRYPTO_NONCE_SIZE, CRYPTO_PUBLIC_KEY_SIZE);

        std::uint8_t *req_enc = req + 1 + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE;
        std::size_t req_enc_len = req_len - (1 + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE);

        std::vector<std::uint8_t> req_plain(req_enc_len - CRYPTO_MAC_SIZE);
        int plen = decrypt_data(
            mem, alice_pk, bob_sk, req_nonce, req_enc, req_enc_len, req_plain.data());

        if (plen <= 0)
            return;

        // Payload: [Ping ID (32)] [Search ID (32)] [Data PK (32)] [Sendback (Rest)]
        std::size_t sendback_offset = 32 + 32 + 32;
        if (static_cast<std::size_t>(plen) < sendback_offset + ONION_ANNOUNCE_SENDBACK_DATA_LENGTH)
            return;
        std::uint8_t *sendback = req_plain.data() + sendback_offset;
        std::size_t sendback_len = ONION_ANNOUNCE_SENDBACK_DATA_LENGTH;

        // Construct Malicious Response
        std::vector<std::uint8_t> resp;
        resp.push_back(NET_PACKET_ANNOUNCE_RESPONSE);
        resp.insert(resp.end(), sendback, sendback + sendback_len);

        std::uint8_t resp_nonce[CRYPTO_NONCE_SIZE];
        random_nonce(alice.get_random(), resp_nonce);
        resp.insert(resp.end(), resp_nonce, resp_nonce + CRYPTO_NONCE_SIZE);

        // Encrypted Payload: [is_stored (1)] [ping_id (32)]
        // Total 33 bytes. OMIT count.
        std::vector<std::uint8_t> payload(33, 0);

        std::vector<std::uint8_t> ciphertext(33 + CRYPTO_MAC_SIZE);
        encrypt_data(mem, alice_pk, bob_sk, resp_nonce, payload.data(), 33, ciphertext.data());

        resp.insert(resp.end(), ciphertext.begin(), ciphertext.end());

        // Send to Alice
        bob_socket->sendto(resp.data(), resp.size(), &from);
        triggered = true;
    });

    // Run simulation
    for (int i = 0; i < 200; ++i) {
        env.advance_time(50);
        alice.poll();
        bob.poll();
        if (triggered) {
            // Give Alice time to process the malicious packet
            env.advance_time(50);
            alice.poll();
            break;
        }
    }

    ASSERT_TRUE(triggered) << "Failed to trigger vulnerability (Alice didn't send announce request "
                              "or we failed to parse it)";

    // Check if the packet was accepted
    // If accepted, last_packet_recv should be updated
    std::uint64_t final_recv_time = onion_testonly_get_last_packet_recv(alice.get_onion_client());

    // IF the vulnerability is present, the code accepts the packet and updates last_packet_recv.
    // We want the test to FAIL if vulnerability is present.
    // So we Assert that the packet was NOT accepted.
    EXPECT_EQ(initial_recv_time, final_recv_time)
        << "Vulnerability Present: Malformed packet was accepted!";
}

TEST_F(OnionClientTest, DISABLED_IntegerOverflowNumFriends)
{
    OnionNode alice(env, 33445);
    std::uint8_t friend_pk[CRYPTO_PUBLIC_KEY_SIZE];
    std::memset(friend_pk, 0, sizeof(friend_pk));

    // Add 65536 friends to trigger integer overflow of std::uint16_t num_friends
    // This loop demonstrates that we can add enough friends to wrap the counter.
    for (int i = 0; i < 65536; ++i) {
        // Ensure unique public key
        std::memcpy(friend_pk, &i, sizeof(int));

        int res = onion_addfriend(alice.get_onion_client(), friend_pk);
        if (res == -1) {
            FAIL() << "Failed to add friend " << i << ". May be out of memory.";
        }
    }

    // After 65536 adds, num_friends should be 65536 (no overflow with std::uint32_t)
    EXPECT_EQ(onion_get_friend_count(alice.get_onion_client()), 65536);

    // Add one more friend with a GUARANTEED unique key.
    // Previous keys only modified first 4 bytes.
    // Setting the last byte ensures uniqueness against all 65536 previous keys.
    std::memset(friend_pk, 0, sizeof(friend_pk));
    friend_pk[CRYPTO_PUBLIC_KEY_SIZE - 1] = 1;

    int res = onion_addfriend(alice.get_onion_client(), friend_pk);
    EXPECT_EQ(res, 65536) << "Failed to add extra friend. Got index: " << res;
    EXPECT_EQ(onion_get_friend_count(alice.get_onion_client()), 65537);

    // Now demonstrate access is safe.
    Onion_Friend *f = onion_get_friend(alice.get_onion_client(), 65536);
    // Dereferencing 'f' triggers ASAN error if OOB.
    onion_friend_get_gc_public_key(f);
}

TEST_F(OnionClientTest, OnionAnnounceResponse_TooShort)
{
    constexpr bool kEnableLogging = false;

    OnionNode alice(env, 33445);
    if (kEnableLogging) {
        logger_callback_log(alice.get_logger(), OnionClientTest::print_log, nullptr, nullptr);
    }
    WrappedDHT bob(env, 12345);
    if (kEnableLogging) {
        logger_callback_log(bob.logger(), OnionClientTest::print_log, nullptr, nullptr);
    }
    FakeUdpSocket *bob_socket = bob.node().endpoint();

    IP_Port bob_ip = bob.get_ip_port();
    const std::uint8_t *bob_pk = bob.dht_public_key();
    const std::uint8_t *bob_sk = bob.dht_secret_key();

    dht_bootstrap(alice.get_dht(), &bob_ip, bob_pk);
    onion_add_bs_path_node(alice.get_onion_client(), &bob_ip, bob_pk);

    std::uint64_t initial_recv_time = onion_testonly_get_last_packet_recv(alice.get_onion_client());
    bool triggered = false;

    // Setup Memory
    Memory mem_struct = env.fake_memory().c_memory();
    const Memory *mem = &mem_struct;

    bob_socket->set_recv_observer([&](const std::vector<std::uint8_t> &data, const IP_Port &from) {
        if (triggered)
            return;
        if (data.size() < 1 + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_MAC_SIZE)
            return;

        if (data[0] != NET_PACKET_ONION_SEND_INITIAL)
            return;

        std::uint8_t shared_key[CRYPTO_SHARED_KEY_SIZE];
        std::uint8_t nonce[CRYPTO_NONCE_SIZE];
        std::memcpy(nonce, data.data() + 1, CRYPTO_NONCE_SIZE);
        const std::uint8_t *ephem_pk = data.data() + 1 + CRYPTO_NONCE_SIZE;

        encrypt_precompute(ephem_pk, bob_sk, shared_key);

        std::vector<std::uint8_t> decrypted1(
            data.size() - (1 + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_MAC_SIZE));
        int dlen = decrypt_data_symmetric(mem, shared_key, nonce,
            data.data() + 1 + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE,
            data.size() - (1 + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE), decrypted1.data());
        if (dlen <= 0)
            return;

        std::size_t offset = SIZE_IPPORT + CRYPTO_PUBLIC_KEY_SIZE;
        if (static_cast<std::size_t>(dlen) <= offset + CRYPTO_MAC_SIZE)
            return;
        ephem_pk = decrypted1.data() + SIZE_IPPORT;

        encrypt_precompute(ephem_pk, bob_sk, shared_key);

        std::vector<std::uint8_t> decrypted2(dlen - offset - CRYPTO_MAC_SIZE);
        dlen = decrypt_data_symmetric(
            mem, shared_key, nonce, decrypted1.data() + offset, dlen - offset, decrypted2.data());
        if (dlen <= 0)
            return;

        if (static_cast<std::size_t>(dlen) <= offset + CRYPTO_MAC_SIZE)
            return;
        ephem_pk = decrypted2.data() + SIZE_IPPORT;
        encrypt_precompute(ephem_pk, bob_sk, shared_key);

        std::vector<std::uint8_t> decrypted3(dlen - offset - CRYPTO_MAC_SIZE);
        dlen = decrypt_data_symmetric(
            mem, shared_key, nonce, decrypted2.data() + offset, dlen - offset, decrypted3.data());
        if (dlen <= 0)
            return;

        std::size_t data_offset = SIZE_IPPORT;
        if (static_cast<std::size_t>(dlen) <= data_offset)
            return;
        std::uint8_t *req = decrypted3.data() + data_offset;
        std::size_t req_len = dlen - data_offset;

        if (req[0] != 0x87 && req[0] != 0x83)
            return;

        std::uint8_t req_nonce[CRYPTO_NONCE_SIZE];
        std::memcpy(req_nonce, req + 1, CRYPTO_NONCE_SIZE);
        std::uint8_t alice_pk[CRYPTO_PUBLIC_KEY_SIZE];
        std::memcpy(alice_pk, req + 1 + CRYPTO_NONCE_SIZE, CRYPTO_PUBLIC_KEY_SIZE);

        std::uint8_t *req_enc = req + 1 + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE;
        std::size_t req_enc_len = req_len - (1 + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE);

        std::vector<std::uint8_t> req_plain(req_enc_len - CRYPTO_MAC_SIZE);
        int plen = decrypt_data(
            mem, alice_pk, bob_sk, req_nonce, req_enc, req_enc_len, req_plain.data());

        if (plen <= 0)
            return;

        std::size_t sendback_offset = 32 + 32 + 32;
        if (static_cast<std::size_t>(plen) < sendback_offset + ONION_ANNOUNCE_SENDBACK_DATA_LENGTH)
            return;
        std::uint8_t *sendback = req_plain.data() + sendback_offset;
        std::size_t sendback_len = ONION_ANNOUNCE_SENDBACK_DATA_LENGTH;

        std::vector<std::uint8_t> resp;
        resp.push_back(NET_PACKET_ANNOUNCE_RESPONSE);
        resp.insert(resp.end(), sendback, sendback + sendback_len);

        std::uint8_t resp_nonce[CRYPTO_NONCE_SIZE];
        random_nonce(alice.get_random(), resp_nonce);
        resp.insert(resp.end(), resp_nonce, resp_nonce + CRYPTO_NONCE_SIZE);

        // PAYLOAD SIZE 33 (1 + 32)
        // This is exactly what triggers the missing byte read for nodes_count
        std::vector<std::uint8_t> payload(33, 0);

        std::vector<std::uint8_t> ciphertext(payload.size() + CRYPTO_MAC_SIZE);
        encrypt_data(
            mem, alice_pk, bob_sk, resp_nonce, payload.data(), payload.size(), ciphertext.data());

        resp.insert(resp.end(), ciphertext.begin(), ciphertext.end());

        bob_socket->sendto(resp.data(), resp.size(), &from);
        triggered = true;
    });

    for (int i = 0; i < 200; ++i) {
        env.advance_time(50);
        alice.poll();
        bob.poll();
        if (triggered) {
            env.advance_time(50);
            alice.poll();
            break;
        }
    }

    ASSERT_TRUE(triggered);
    EXPECT_EQ(onion_testonly_get_last_packet_recv(alice.get_onion_client()), initial_recv_time);
}

// Extra data for announce responses that claims to be of a given size.
int pack_extra_data(void *_Nonnull object, const Logger *_Nonnull /*logger*/,
    const Memory *_Nonnull /*mem*/, const Mono_Time *_Nonnull /*mono_time*/,
    std::uint8_t /*num_nodes*/, std::uint8_t *_Nonnull /*plain*/, std::uint16_t /*plain_size*/,
    std::uint8_t *_Nonnull /*response*/, std::uint16_t /*response_size*/, std::uint16_t /*offset*/)
{
    return *static_cast<int *>(object);
}

// Whether an announce server answers a group announce request, given how much
// extra data it makes room for and how much its callback says it wrote.
bool answers_group_announce(SimulatedEnvironment &env, std::uint16_t max_extra_size, int extra_size)
{
    OnionNode bob(env, 33445);
    WrappedDHT alice(env, 12345);
    onion_announce_extra_data_callback(
        bob.get_onion_announce(), max_extra_size, pack_extra_data, &extra_size);

    bool answered = false;
    alice.node().endpoint()->set_recv_observer(
        [&](const std::vector<std::uint8_t> &data, const IP_Port & /*from*/) {
            answered = answered || (!data.empty() && data[0] == NET_PACKET_ONION_RECV_3);
        });

    const std::array<std::uint8_t, ONION_PING_ID_SIZE> ping_id{};
    const std::array<std::uint8_t, CRYPTO_PUBLIC_KEY_SIZE> client_id{};
    const std::array<std::uint8_t, CRYPTO_PUBLIC_KEY_SIZE> data_public_key{};
    const std::array<std::uint8_t, 1> gc_data{};
    std::vector<std::uint8_t> packet(ONION_ANNOUNCE_REQUEST_MAX_SIZE);
    const int length = create_gca_announce_request(&alice.node().c_memory, &alice.node().c_random,
        packet.data(), packet.size(), bob.dht_public_key(), alice.dht_public_key(),
        alice.dht_secret_key(), ping_id.data(), client_id.data(), data_public_key.data(), 0,
        gc_data.data(), gc_data.size());
    if (length <= 0) {
        ADD_FAILURE() << "failed to create group announce request";
        return false;
    }
    // The return path the onion layer appends.
    packet.resize(length + ONION_RETURN_3);

    const IP_Port bob_ip = bob.get_ip_port();
    sendpacket(alice.networking(), &bob_ip, packet.data(), packet.size());

    for (int i = 0; i < 20 && !answered; ++i) {
        env.advance_time(50);
        bob.poll();
        alice.poll();
    }
    return answered;
}

TEST_F(OnionClientTest, AnnounceServerAnswersGroupAnnounce)
{
    EXPECT_TRUE(answers_group_announce(env, 100, 0));
}

TEST_F(OnionClientTest, AnnounceServerRefusesExtraDataLargerThanAResponse)
{
    EXPECT_FALSE(answers_group_announce(env, UINT16_MAX, 0));
}

TEST_F(OnionClientTest, AnnounceServerRefusesMoreExtraDataThanItMadeRoomFor)
{
    EXPECT_FALSE(answers_group_announce(env, 100, 101));
}

TEST_F(OnionClientTest, SharedKeyCacheUseAfterFreeRegression)
{
    OnionNode alice(env, 33445);
    OnionNode bob(env, 33446);
    OnionNode charlie(env, 33447);
    OnionNode dave(env, 33448);

    std::vector<OnionNode *> nodes = {&bob, &charlie, &dave};

    // Make everyone know everyone via bootstrap
    for (auto n1 : nodes) {
        for (auto n2 : nodes) {
            if (n1 == n2)
                continue;
            IP_Port ip = n2->get_ip_port();
            dht_bootstrap(n1->get_dht(), &ip, n2->dht_public_key());
        }
    }

    for (auto node : nodes) {
        IP_Port ip = node->get_ip_port();
        const std::uint8_t *pk = node->dht_public_key();
        dht_bootstrap(alice.get_dht(), &ip, pk);
        onion_add_bs_path_node(alice.get_onion_client(), &ip, pk);
    }

    Memory mem_struct = env.fake_memory().c_memory();
    const Memory *mem = &mem_struct;

    int total_decryption_failures = 0;
    std::set<std::array<std::uint8_t, CRYPTO_PUBLIC_KEY_SIZE>> seen_announcements;

    auto observer
        = [&](OnionNode *node, const std::vector<std::uint8_t> &data, const IP_Port &from) {
              if (data.empty())
                  return;
              // If it's an onion packet, it will be handled by Onion server.
              // We want to catch the final hop announce request.
              if (data[0] == 0x83 || data[0] == 0x87) {
                  // An announce request has 57 bytes of header and 120 bytes of ciphertext.
                  // There's also RETURN_3 appended, but we don't need it for decryption.
                  const std::size_t kHeaderSize = 1 + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE;
                  const std::size_t kCiphertextSize = 120;

                  if (data.size() < kHeaderSize + kCiphertextSize)
                      return;

                  const std::uint8_t *nonce = data.data() + 1;
                  const std::uint8_t *sender_pk = data.data() + 1 + CRYPTO_NONCE_SIZE;
                  const std::uint8_t *ciphertext = sender_pk + CRYPTO_PUBLIC_KEY_SIZE;

                  std::vector<std::uint8_t> plain(kCiphertextSize - CRYPTO_MAC_SIZE);
                  int plen = decrypt_data(mem, sender_pk, node->dht_secret_key(), nonce, ciphertext,
                      kCiphertextSize, plain.data());

                  if (plen > 0) {
                      // The real PK (client_id) is in the payload at offset ONION_PING_ID_SIZE
                      // (32).
                      const std::uint8_t *real_pk = plain.data() + 32;
                      std::array<std::uint8_t, CRYPTO_PUBLIC_KEY_SIZE> real_pk_arr;
                      std::memcpy(real_pk_arr.data(), real_pk, CRYPTO_PUBLIC_KEY_SIZE);
                      seen_announcements.insert(real_pk_arr);
                  } else {
                      total_decryption_failures++;
#if 0
                fprintf(stderr, "Node %02x%02x... FAILED to decrypt announcement from %02x%02x... (size %zu)\n",
                       node->dht_public_key()[0], node->dht_public_key()[1], sender_pk[0],
                       sender_pk[1], data.size());
#endif
                  }
              }
          };

    bob.node().endpoint()->set_recv_observer(
        [&](const std::vector<std::uint8_t> &data, const IP_Port &from) {
            observer(&bob, data, from);
        });
    charlie.node().endpoint()->set_recv_observer(
        [&](const std::vector<std::uint8_t> &data, const IP_Port &from) {
            observer(&charlie, data, from);
        });
    dave.node().endpoint()->set_recv_observer(
        [&](const std::vector<std::uint8_t> &data, const IP_Port &from) {
            observer(&dave, data, from);
        });

    // Give Alice time to connect.
    for (int i = 0; i < 30; ++i) {
        env.advance_time(500);
        alice.poll();
        for (auto node : nodes)
            node->poll();
        if (onion_connection_status(alice.get_onion_client()) != ONION_CONNECTION_STATUS_NONE) {
            break;
        }
    }

    ASSERT_NE(onion_connection_status(alice.get_onion_client()), ONION_CONNECTION_STATUS_NONE);

    const int kNumFriends = 2;
    std::vector<std::array<std::uint8_t, CRYPTO_PUBLIC_KEY_SIZE>> friend_pks;

    for (int i = 0; i < kNumFriends; ++i) {
        std::uint8_t pk[CRYPTO_PUBLIC_KEY_SIZE], sk[CRYPTO_SECRET_KEY_SIZE];
        crypto_new_keypair(alice.get_random(), pk, sk);
        onion_addfriend(alice.get_onion_client(), pk);
        std::array<std::uint8_t, CRYPTO_PUBLIC_KEY_SIZE> pk_arr;
        std::memcpy(pk_arr.data(), pk, CRYPTO_PUBLIC_KEY_SIZE);
        friend_pks.push_back(pk_arr);
    }

    // Wait for announcements.
    for (int i = 0; i < 20; ++i) {
        env.advance_time(1000);
        alice.poll();
        for (auto node : nodes)
            node->poll();

        // If we've seen most friends announced, we can stop early.
        int found_count = 0;
        for (const auto &pk : friend_pks) {
            if (seen_announcements.count(pk))
                found_count++;
        }
        if (found_count >= kNumFriends) {
            break;
        }
    }

    // On incorrect code, we expect many decryption failures because Alice reuses shared keys.
    // On correct code, there should be zero decryption failures.
    EXPECT_EQ(total_decryption_failures, 0) << "Decryption failed at the target node! This "
                                               "indicates Alice reused a shared key incorrectly.";

    int found_count = 0;
    for (const auto &pk : friend_pks) {
        if (seen_announcements.count(pk))
            found_count++;
    }
    EXPECT_GE(found_count, kNumFriends / 2)
        << "At least some friends should have been announced successfully.";
}

TEST_F(OnionClientTest, SharedKeyReuseOnEviction)
{
    OnionNode alice(env, 33445);

    // Alice adds a friend
    std::uint8_t friend_pk[CRYPTO_PUBLIC_KEY_SIZE];
    std::uint8_t friend_sk[CRYPTO_SECRET_KEY_SIZE];
    crypto_new_keypair(alice.get_random(), friend_pk, friend_sk);
    onion_addfriend(alice.get_onion_client(), friend_pk);

    // We use 20 nodes to ensure we fill the announcement list (size 12) and trigger evictions.
    std::vector<std::unique_ptr<OnionNode>> nodes;
    for (int i = 0; i < 20; ++i) {
        nodes.push_back(std::make_unique<OnionNode>(env, 33446 + i));
        IP_Port ip = nodes.back()->get_ip_port();
        onion_add_bs_path_node(alice.get_onion_client(), &ip, nodes.back()->dht_public_key());
    }

    // Make everyone know everyone via bootstrap
    for (auto &n1 : nodes) {
        // Bootstrap Alice to this node
        IP_Port ip1 = n1->get_ip_port();
        dht_bootstrap(alice.get_dht(), &ip1, n1->dht_public_key());

        for (auto &n2 : nodes) {
            if (n1 == n2)
                continue;
            IP_Port ip2 = n2->get_ip_port();
            dht_bootstrap(n1->get_dht(), &ip2, n2->dht_public_key());
        }
    }

    // Alice connects
    for (int i = 0; i < 20; ++i) {
        env.advance_time(500);
        alice.poll();
        for (auto &n : nodes)
            n->poll();
        if (onion_connection_status(alice.get_onion_client()) != ONION_CONNECTION_STATUS_NONE)
            break;
    }

    int total_decrypted = 0;
    int total_failed = 0;
    Memory mem_struct = env.fake_memory().c_memory();
    const Memory *mem = &mem_struct;

    auto observer = [&](OnionNode *node, const std::vector<std::uint8_t> &data) {
        if (data.size() < 1 + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE)
            return;

        // Check for announce request (0x83 or 0x87)
        if (data[0] != 0x83 && data[0] != 0x87)
            return;

        const std::uint8_t *nonce = data.data() + 1;
        const std::uint8_t *sender_pk = data.data() + 1 + CRYPTO_NONCE_SIZE;

        const std::uint8_t *ciphertext = sender_pk + CRYPTO_PUBLIC_KEY_SIZE;
        // The announce request ciphertext is exactly 120 bytes.
        const std::size_t kCiphertextSize = 120;

        if (data.size() < (1 + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE + kCiphertextSize))
            return;

        std::vector<std::uint8_t> plain(kCiphertextSize - CRYPTO_MAC_SIZE);
        int plen = decrypt_data(mem, sender_pk, node->dht_secret_key(), nonce, ciphertext,
            kCiphertextSize, plain.data());

        if (plen > 0) {
            total_decrypted++;
        } else {
            total_failed++;
        }
    };

    for (auto &n : nodes) {
        n->node().endpoint()->set_recv_observer(
            [&, ptr = n.get()](const std::vector<std::uint8_t> &data, const IP_Port &from) {
                observer(ptr, data);
            });
    }

    // Run for a while to ensure many announcements are sent and some slots are reused.
    for (int i = 0; i < 30; ++i) {
        env.advance_time(1000);
        alice.poll();
        for (auto &n : nodes)
            n->poll();
    }

    EXPECT_GT(total_decrypted, 0);
    EXPECT_EQ(total_failed, 0)
        << "Decryption failed! This indicates Alice reused a shared key incorrectly after a node "
           "slot was evicted and replaced.";
}

// A small network in which friends can find each other.
class OnionSearchTest : public OnionClientTest {
protected:
    static constexpr std::size_t kNodes = 12;
    static constexpr std::uint64_t kStepMs = 50;

    void SetUp() override
    {
        for (std::size_t i = 0; i < kNodes; ++i) {
            nodes_.push_back(std::make_unique<OnionNode>(env, 33445));
            if (i > 0) {
                const IP_Port ip_port = nodes_[0]->get_ip_port();
                dht_bootstrap(nodes_[i]->get_dht(), &ip_port, nodes_[0]->dht_public_key());
                onion_add_bs_path_node(
                    nodes_[i]->get_onion_client(), &ip_port, nodes_[0]->dht_public_key());
            }
        }
        const IP_Port client = nodes_[1]->get_ip_port();
        env.simulation().net().add_filter([this, client](const Packet &p) {
            if (p.data.empty()) {
                return true;
            }
            if (p.data[0] == NET_PACKET_ONION_SEND_INITIAL && ip_equal(&p.from.ip, &client.ip)) {
                ++requests_;
            }
            if (p.data[0] == NET_PACKET_ONION_DATA_RESPONSE && lose_data_) {
                ++lost_;
                return false;
            }
            return true;
        });
    }

    bool run_until(const std::function<bool()> &condition, std::uint64_t timeout_ms)
    {
        for (std::uint64_t time = 0; time < timeout_ms && !condition(); time += kStepMs) {
            for (const auto &node : nodes_) {
                node->poll();
            }
            env.advance_time(kStepMs);
        }
        return condition();
    }

    std::vector<std::unique_ptr<OnionNode>> nodes_;
    std::size_t requests_ = 0;
    bool lose_data_ = false;
    std::size_t lost_ = 0;
};

TEST_F(OnionSearchTest, SpreadsTheRequestsForManyFriends)
{
    constexpr std::size_t kFriends = 100;
    OnionNode &client = *nodes_[1];
    for (std::size_t i = 0; i < kFriends; ++i) {
        std::uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE];
        std::uint8_t secret_key[CRYPTO_SECRET_KEY_SIZE];
        crypto_new_keypair(client.get_random(), public_key, secret_key);
        ASSERT_NE(onion_addfriend(client.get_onion_client(), public_key), -1);
    }

    std::size_t most = 0;
    std::size_t total = 0;
    run_until(
        [&]() {
            most = std::max(most, requests_);
            total += requests_;
            requests_ = 0;
            return false;
        },
        20000);
    EXPECT_LT(most, kFriends);
    // Check that we don't skip anyone.
    EXPECT_GT(total, 8 * kFriends);
}

TEST_F(OnionSearchTest, SendsOurDhtKeyAgainWhenItGetsLost)
{
    OnionNode &alice = *nodes_[1];
    OnionNode &bob = *nodes_[2];
    ASSERT_NE(onion_addfriend(bob.get_onion_client(), alice.real_public_key()), -1);
    const int bob_number = onion_addfriend(alice.get_onion_client(), bob.real_public_key());
    ASSERT_NE(bob_number, -1);
    bool found_bob = false;
    onion_dht_pk_callback(
        alice.get_onion_client(), bob_number,
        [](void *object, std::int32_t, const std::uint8_t *, void *) {
            *static_cast<bool *>(object) = true;
        },
        &found_bob, 0);

    lose_data_ = true;
    ASSERT_TRUE(run_until([this]() { return lost_ > 0; }, 60000));
    run_until([]() { return false; }, 1000);
    lose_data_ = false;
    EXPECT_TRUE(run_until([&]() { return found_bob; }, 10000));
}

bool is_onion_request(const Packet &p)
{
    return !p.data.empty()
        && (p.data[0] == NET_PACKET_ANNOUNCE_REQUEST || p.data[0] == NET_PACKET_ANNOUNCE_REQUEST_OLD
            || p.data[0] == NET_PACKET_ONION_DATA_REQUEST);
}

// Record the paths of all onion packets that our clients send.
class OnionPathTest : public OnionClientTest {
protected:
    static constexpr std::uint64_t kStepMs = 100;

    explicit OnionPathTest(std::size_t num_nodes = 16, std::size_t num_clients = 3)
        : num_nodes_(num_nodes)
        , num_clients_(num_clients)
    {
    }

    void SetUp() override
    {
        for (std::size_t i = 0; i < num_nodes_; ++i) {
            add_node();
        }
        run(10000);
        env.simulation().net().add_observer([this](const Packet &p) {
            if (is_onion_request(p)) {
                // Nodes send the packets in order.
                auto &waiting = waiting_[p.from.ip.value.v4.uint32];
                ASSERT_FALSE(waiting.empty());
                destinations_[waiting.front()] = p.to.ip.value.v4.uint32;
                waiting.pop();
                return;
            }
            if (p.data.size() < 1 + CRYPTO_NONCE_SIZE || p.data[0] < NET_PACKET_ONION_SEND_INITIAL
                || p.data[0] > NET_PACKET_ONION_SEND_2) {
                return;
            }
            // Nodes don't change the nonce.
            const std::vector<std::uint8_t> nonce(
                p.data.begin() + 1, p.data.begin() + 1 + CRYPTO_NONCE_SIZE);
            const std::uint32_t sender = p.from.ip.value.v4.uint32;
            if ((p.data[0] == NET_PACKET_ONION_SEND_INITIAL && clients_.count(sender) != 0)
                || paths_.count(nonce) != 0) {
                paths_[nonce].push_back(p.to.ip.value.v4.uint32);
            }
            if (p.data[0] == NET_PACKET_ONION_SEND_2) {
                waiting_[p.to.ip.value.v4.uint32].push(nonce);
            }
        });
        for (std::size_t i = 0; i < num_clients_; ++i) {
            add_node();
            clients_.insert(nodes_.back()->get_ip_port().ip.value.v4.uint32);
        }
    }

    void add_node()
    {
        nodes_.push_back(std::make_unique<OnionNode>(env, 33445));
        const IP_Port ip_port = nodes_.front()->get_ip_port();
        const std::uint8_t *public_key = nodes_.front()->dht_public_key();
        dht_bootstrap(nodes_.back()->get_dht(), &ip_port, public_key);
        onion_add_bs_path_node(nodes_.back()->get_onion_client(), &ip_port, public_key);
    }

    void run(std::uint64_t ms)
    {
        for (std::uint64_t time = 0; time < ms; time += kStepMs) {
            for (const auto &node : nodes_) {
                node->poll();
            }
            env.advance_time(kStepMs);
        }
    }

    void check_paths(std::size_t min_paths)
    {
        std::size_t complete = 0;
        for (const auto &path : paths_) {
            const std::vector<std::uint32_t> &nodes = path.second;
            if (nodes.size() == ONION_PATH_LENGTH) {
                ++complete;
                EXPECT_EQ(std::set<std::uint32_t>(nodes.begin(), nodes.end()).size(), nodes.size());
            }
        }
        EXPECT_GT(complete, min_paths);
    }

    const std::size_t num_nodes_;
    const std::size_t num_clients_;
    std::vector<std::unique_ptr<OnionNode>> nodes_;
    std::set<std::uint32_t> clients_;
    // The nonce is the key.
    std::map<std::vector<std::uint8_t>, std::vector<std::uint32_t>> paths_;
    std::map<std::vector<std::uint8_t>, std::uint32_t> destinations_;
    std::map<std::uint32_t, std::queue<std::vector<std::uint8_t>>> waiting_;
};

TEST_F(OnionPathTest, GoesThroughDifferentNodes)
{
    run(60000);
    check_paths(100);
}

// This node sees our IP address. It must not see our public key.
TEST_F(OnionPathTest, DoesNotStartAtItsDestination)
{
    for (std::size_t i = num_nodes_; i < nodes_.size(); ++i) {
        std::uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE];
        std::uint8_t secret_key[CRYPTO_SECRET_KEY_SIZE];
        crypto_new_keypair(nodes_[i]->get_random(), public_key, secret_key);
        ASSERT_NE(onion_addfriend(nodes_[i]->get_onion_client(), public_key), -1);
    }
    run(20000);

    std::size_t complete = 0;
    for (const auto &path : paths_) {
        const auto destination = destinations_.find(path.first);
        if (destination != destinations_.end()) {
            ++complete;
            EXPECT_NE(path.second.front(), destination->second);
        }
    }
    EXPECT_GT(complete, 100);
}

// We announce ourselves to the nodes closest to our key, and anyone can run such a node.
TEST_F(OnionPathTest, DoesNotStartAtNodesThatOnlyTheOnionKnows)
{
    // Half of the nodes don't answer the DHT packets of our clients.
    std::set<std::uint32_t> hidden;
    for (std::size_t i = num_nodes_ / 2; i < num_nodes_; ++i) {
        hidden.insert(nodes_[i]->get_ip_port().ip.value.v4.uint32);
    }
    env.simulation().net().add_filter([&](const Packet &p) {
        const std::uint32_t from = p.from.ip.value.v4.uint32;
        const std::uint32_t to = p.to.ip.value.v4.uint32;
        return hidden.count(from) == 0 || clients_.count(to) == 0
            || p.data[0] > NET_PACKET_NODES_RESPONSE;
    });
    run(20000);

    // Now they announce themselves. They need new paths to look for a friend.
    paths_.clear();
    for (std::size_t i = num_nodes_; i < nodes_.size(); ++i) {
        std::uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE];
        std::uint8_t secret_key[CRYPTO_SECRET_KEY_SIZE];
        crypto_new_keypair(nodes_[i]->get_random(), public_key, secret_key);
        ASSERT_NE(onion_addfriend(nodes_[i]->get_onion_client(), public_key), -1);
    }
    run(20000);
    EXPECT_GT(paths_.size(), 50);
    for (const auto &path : paths_) {
        EXPECT_EQ(hidden.count(path.second.front()), 0);
    }
}

// After that, the first node that answers must not be the only one in our paths.
TEST_F(OnionPathTest, GoesThroughDifferentNodesAfterAnOutage)
{
    run(20000);
    const std::uint32_t first_node = nodes_.front()->get_ip_port().ip.value.v4.uint32;
    bool has_network = false;
    env.simulation().net().add_filter([&](const Packet &p) {
        const std::uint32_t from = p.from.ip.value.v4.uint32;
        const std::uint32_t to = p.to.ip.value.v4.uint32;
        if (clients_.count(from) == 0 && clients_.count(to) == 0) {
            return true;
        }
        return has_network && (from == first_node || to == first_node);
    });
    run(BAD_NODE_TIMEOUT * 1000 + 10000);

    has_network = true;
    for (std::size_t i = num_nodes_; i < nodes_.size(); ++i) {
        const IP_Port ip_port = nodes_.front()->get_ip_port();
        dht_bootstrap(nodes_[i]->get_dht(), &ip_port, nodes_.front()->dht_public_key());
    }
    paths_.clear();
    run(40000);
    check_paths(5);
}

// Fresh clients whose DHT responses arrive before their first do_onion_client() call must still
// enforce path privacy on startup (last_time_alone initialized properly).
TEST_F(OnionPathTest, StartupPathsAreDistinctWhenAlreadyBootstrapped)
{
    clients_.clear();
    std::vector<std::unique_ptr<OnionNode>> fresh_clients;
    for (std::size_t c = 0; c < 6; ++c) {
        fresh_clients.push_back(std::make_unique<OnionNode>(env, 33445));
        clients_.insert(fresh_clients.back()->get_ip_port().ip.value.v4.uint32);
        for (std::size_t i = 0; i < 10; ++i) {
            const IP_Port ip_port = nodes_[i]->get_ip_port();
            dht_bootstrap(fresh_clients.back()->get_dht(), &ip_port, nodes_[i]->dht_public_key());
            onion_add_bs_path_node(
                fresh_clients.back()->get_onion_client(), &ip_port, nodes_[i]->dht_public_key());
        }
    }

    // Advance while infra nodes reply, before fresh clients ever call do_onion_client().
    for (int i = 0; i < 2; ++i) {
        for (std::size_t n = 0; n < num_nodes_; ++n) {
            nodes_[n]->poll();
        }
        env.advance_time(50);
    }

    paths_.clear();
    destinations_.clear();
    for (int t = 0; t < 150; ++t) {
        for (std::size_t n = 0; n < num_nodes_; ++n) {
            nodes_[n]->poll();
        }
        for (const auto &client : fresh_clients) {
            client->poll();
        }
        env.advance_time(100);
    }

    check_paths(50);
    for (const auto &path : paths_) {
        const auto dest = destinations_.find(path.first);
        if (dest != destinations_.end() && path.second.size() == ONION_PATH_LENGTH) {
            EXPECT_NE(path.second.front(), dest->second);
        }
    }
}

// We want to announce ourselves to 12 nodes, but there aren't that many.
class OnionSmallNetworkTest : public OnionPathTest {
protected:
    OnionSmallNetworkTest()
        : OnionPathTest(9, 1)
    {
    }
};

TEST_F(OnionSmallNetworkTest, DoesNotLookForMoreNodesAllTheTime)
{
    run(60000);
    paths_.clear();
    run(60000);
    EXPECT_GT(paths_.size(), 10);
    EXPECT_LT(paths_.size(), 100);
}

// Alice only uses TCP. The first of her bootstrap nodes are online, and some of these have a relay.
class OnionRelayTest : public OnionClientTest {
protected:
    static constexpr std::uint16_t kRelayPort = 443;

    void run(int num_nodes, int num_online, int num_relays, int seconds)
    {
        OnionNode alice(env, 33445);
        std::vector<std::unique_ptr<OnionNode>> nodes;
        for (int i = 0; i < num_nodes; ++i) {
            nodes.push_back(std::make_unique<OnionNode>(env, 33445));
            const IP_Port ip_port = nodes[i]->get_ip_port();
            onion_add_bs_path_node(alice.get_onion_client(), &ip_port, nodes[i]->dht_public_key());
        }
        std::vector<std::unique_ptr<TCP_Server, decltype(&kill_tcp_server)>> relays;
        for (int i = 0; i < num_relays; ++i) {
            relays.emplace_back(
                new_tcp_server(nodes[i]->get_logger(), &nodes[i]->node().c_memory,
                    nodes[i]->get_random(), &nodes[i]->node().c_network, false, 1, &kRelayPort,
                    nodes[i]->dht_secret_key(), nodes[i]->get_onion(), nullptr),
                kill_tcp_server);
            IP_Port ip_port = nodes[i]->get_ip_port();
            ip_port.port = net_htons(kRelayPort);
            add_tcp_relay(alice.get_net_crypto(), &ip_port, nodes[i]->dht_public_key());
        }

        const IP_Port relay_ip_port = nodes[0]->get_ip_port();
        env.simulation().net().add_observer([&](const Packet &p) {
            const bool is_end
                = is_onion_request(p) || (!p.data.empty() && p.data[0] == NET_PACKET_ONION_SEND_2);
            if (is_end && ip_equal(&p.to.ip, &relay_ip_port.ip)) {
                ++num_paths_to_relay_;
            }
            if (p.data.empty()
                || (p.data[0] != NET_PACKET_ONION_SEND_1 && p.data[0] != NET_PACKET_ONION_SEND_2)) {
                return;
            }
            for (int i = 0; i < num_nodes; ++i) {
                const IP_Port ip_port = nodes[i]->get_ip_port();
                if (ip_equal(&p.to.ip, &ip_port.ip)) {
                    ++(i < num_online ? num_packets_online_ : num_packets_offline_);
                    if (p.data[0] == NET_PACKET_ONION_SEND_1) {
                        ++(i < num_online ? num_hop2_online_ : num_hop2_offline_);
                    }
                }
            }
        });

        for (int i = 0; i < seconds * 10; ++i) {
            for (int j = 0; j < num_online; ++j) {
                nodes[j]->poll(false);
            }
            for (int j = 0; j < num_relays; ++j) {
                do_tcp_server(relays[j].get(), nodes[j]->get_mono_time());
            }
            alice.poll();
            env.advance_time(100);
            if (online_time_ms_ < 0
                && onion_connection_status(alice.get_onion_client())
                    == ONION_CONNECTION_STATUS_TCP) {
                online_time_ms_ = (i + 1) * 100;
            }
        }
    }

    int num_packets_online_ = 0;
    int num_packets_offline_ = 0;
    int num_hop2_online_ = 0;
    int num_hop2_offline_ = 0;
    int num_paths_to_relay_ = 0;
    int online_time_ms_ = -1;
};

TEST_F(OnionRelayTest, StartsPathsThroughNodesThatAreOnline)
{
    run(10, 3, 3, 30);
    // Hop 2 (ONION_SEND_1) uses the other online connected relays. When all non-relay bootstrap
    // nodes are offline, Alice falls back to another connected relay as exit after the initial
    // privacy window and comes online promptly instead of waiting for ONION_OFFLINE_TIMEOUT.
    EXPECT_GT(num_hop2_online_, 20);
    EXPECT_EQ(num_hop2_offline_, 0);
    EXPECT_GE(online_time_ms_, 0);
    EXPECT_LT(online_time_ms_, 20000);
}

TEST_F(OnionRelayTest, IsNotTheEndOfAPath)
{
    run(6, 6, 1, 60);
    EXPECT_GT(num_packets_online_, 50);
    EXPECT_EQ(num_paths_to_relay_, 0);
}

TEST_F(OnionRelayTest, IsTheOnlyNodeOnline)
{
    run(3, 1, 1, 60);
    EXPECT_GT(num_paths_to_relay_, 0);
}

// Some clients have an old list of nodes.
TEST_F(OnionRelayTest, IsTheOnlyNodeOnlineInALongList)
{
    run(8, 1, 1, 300);
    EXPECT_GT(num_paths_to_relay_, 0);
}

// Connected relays whose inbound UDP is firewalled must not lock a TCP-only client offline forever
// when other bootstrap nodes have working UDP.
TEST_F(OnionRelayTest, ConnectsWhenRelaysHaveBlockedInboundUdp)
{
    constexpr std::size_t kNumRelays = 2;
    constexpr std::size_t kNumHealthy = 6;
    std::vector<std::unique_ptr<OnionNode>> relays;
    std::vector<std::unique_ptr<TCP_Server, decltype(&kill_tcp_server)>> tcp_servers;
    std::vector<std::unique_ptr<OnionNode>> healthy;

    for (std::size_t i = 0; i < kNumRelays; ++i) {
        relays.push_back(std::make_unique<OnionNode>(env, 33445));
        tcp_servers.emplace_back(
            new_tcp_server(relays.back()->get_logger(), &relays.back()->node().c_memory,
                relays.back()->get_random(), &relays.back()->node().c_network, false, 1,
                &kRelayPort, relays.back()->dht_secret_key(), relays.back()->get_onion(), nullptr),
            kill_tcp_server);
    }
    for (std::size_t i = 0; i < kNumHealthy; ++i) {
        healthy.push_back(std::make_unique<OnionNode>(env, 33445));
    }

    const std::uint32_t r0_ip = relays[0]->get_ip_port().ip.value.v4.uint32;
    const std::uint32_t r1_ip = relays[1]->get_ip_port().ip.value.v4.uint32;
    constexpr std::uint16_t kR0NatPort = 41000;
    constexpr std::uint16_t kR1NatPort = 41001;
    env.simulation().net().add_filter([=](Packet &p) {
        if (p.is_tcp) {
            return true;
        }
        if ((p.to.ip.value.v4.uint32 == r0_ip || p.to.ip.value.v4.uint32 == r1_ip)
            && net_ntohs(p.to.port) == 33445) {
            return false;
        }
        if (p.from.ip.value.v4.uint32 == r0_ip && net_ntohs(p.from.port) == 33445) {
            p.from.port = net_htons(kR0NatPort);
        } else if (p.from.ip.value.v4.uint32 == r1_ip && net_ntohs(p.from.port) == 33445) {
            p.from.port = net_htons(kR1NatPort);
        }
        if (p.to.ip.value.v4.uint32 == r0_ip && net_ntohs(p.to.port) == kR0NatPort) {
            p.to.port = net_htons(33445);
        } else if (p.to.ip.value.v4.uint32 == r1_ip && net_ntohs(p.to.port) == kR1NatPort) {
            p.to.port = net_htons(33445);
        }
        return true;
    });

    for (std::size_t i = 0; i < kNumHealthy; ++i) {
        for (std::size_t j = 0; j < kNumHealthy; ++j) {
            if (i != j) {
                const IP_Port ip = healthy[j]->get_ip_port();
                dht_bootstrap(healthy[i]->get_dht(), &ip, healthy[j]->dht_public_key());
            }
        }
    }

    OnionNode alice(env, 33445);
    for (std::size_t i = 0; i < kNumRelays; ++i) {
        IP_Port udp_ip = relays[i]->get_ip_port();
        onion_add_bs_path_node(alice.get_onion_client(), &udp_ip, relays[i]->dht_public_key());
        IP_Port tcp_ip = udp_ip;
        tcp_ip.port = net_htons(kRelayPort);
        add_tcp_relay(alice.get_net_crypto(), &tcp_ip, relays[i]->dht_public_key());
    }
    for (std::size_t i = 0; i < kNumHealthy; ++i) {
        const IP_Port ip = healthy[i]->get_ip_port();
        onion_add_bs_path_node(alice.get_onion_client(), &ip, healthy[i]->dht_public_key());
    }

    for (int step = 0; step < 180 * 10; ++step) {
        for (auto &r : relays) {
            r->poll(false);
        }
        for (std::size_t i = 0; i < kNumRelays; ++i) {
            do_tcp_server(tcp_servers[i].get(), relays[i]->get_mono_time());
        }
        for (auto &h : healthy) {
            h->poll(false);
        }
        alice.poll();
        env.advance_time(100);
        if (onion_connection_status(alice.get_onion_client()) == ONION_CONNECTION_STATUS_TCP) {
            break;
        }
    }

    EXPECT_EQ(onion_connection_status(alice.get_onion_client()), ONION_CONNECTION_STATUS_TCP);
}

// With multiple connected TCP relays and healthy non-relay bootstrap nodes, no connected TCP relay
// should act as hop 3 (exit hop) of Alice's onion paths.
TEST_F(OnionRelayTest, MultipleRelaysAreNotExitHopOnStartup)
{
    constexpr std::size_t kNumNodes = 8;
    constexpr std::size_t kNumRelays = 2;
    std::vector<std::unique_ptr<OnionNode>> nodes;
    std::vector<std::unique_ptr<TCP_Server, decltype(&kill_tcp_server)>> relays;
    std::set<std::uint32_t> relay_ips;

    for (std::size_t i = 0; i < kNumNodes; ++i) {
        nodes.push_back(std::make_unique<OnionNode>(env, 33445));
        if (i < kNumRelays) {
            relay_ips.insert(nodes.back()->get_ip_port().ip.value.v4.uint32);
            relays.emplace_back(
                new_tcp_server(nodes.back()->get_logger(), &nodes.back()->node().c_memory,
                    nodes.back()->get_random(), &nodes.back()->node().c_network, false, 1,
                    &kRelayPort, nodes.back()->dht_secret_key(), nodes.back()->get_onion(),
                    nullptr),
                kill_tcp_server);
        }
    }
    for (std::size_t i = 0; i < kNumNodes; ++i) {
        for (std::size_t j = 0; j < kNumNodes; ++j) {
            if (i != j) {
                const IP_Port ip = nodes[j]->get_ip_port();
                dht_bootstrap(nodes[i]->get_dht(), &ip, nodes[j]->dht_public_key());
            }
        }
    }
    for (int i = 0; i < 100; ++i) {
        for (auto &n : nodes) {
            n->poll(false);
        }
        env.advance_time(100);
    }

    OnionNode alice(env, 33445);
    for (std::size_t i = 0; i < kNumNodes; ++i) {
        const IP_Port ip = nodes[i]->get_ip_port();
        onion_add_bs_path_node(alice.get_onion_client(), &ip, nodes[i]->dht_public_key());
        if (i < kNumRelays) {
            IP_Port tcp_ip = ip;
            tcp_ip.port = net_htons(kRelayPort);
            add_tcp_relay(alice.get_net_crypto(), &tcp_ip, nodes[i]->dht_public_key());
        }
    }

    int relay_as_hop3 = 0;
    int alice_announces = 0;
    env.simulation().net().add_observer([&](const Packet &p) {
        if (p.is_tcp || p.data.empty()) {
            return;
        }
        if ((p.data[0] == NET_PACKET_ANNOUNCE_REQUEST
                || p.data[0] == NET_PACKET_ANNOUNCE_REQUEST_OLD)
            && p.data.size() >= 1 + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE
            && std::memcmp(p.data.data() + 1 + CRYPTO_NONCE_SIZE, alice.real_public_key(),
                   CRYPTO_PUBLIC_KEY_SIZE)
                == 0) {
            ++alice_announces;
            if (relay_ips.count(p.from.ip.value.v4.uint32) != 0) {
                ++relay_as_hop3;
            }
        }
    });

    for (int step = 0; step < 30 * 10; ++step) {
        for (auto &n : nodes) {
            n->poll(false);
        }
        for (std::size_t i = 0; i < kNumRelays; ++i) {
            do_tcp_server(relays[i].get(), nodes[i]->get_mono_time());
        }
        alice.poll();
        env.advance_time(100);
    }

    EXPECT_GT(alice_announces, 0);
    EXPECT_EQ(relay_as_hop3, 0);
    EXPECT_EQ(onion_connection_status(alice.get_onion_client()), ONION_CONNECTION_STATUS_TCP);
}

// When only 1 TCP relay is online in a 5-node bootstrap list, clients stay stably online (no 75s
// flapping), discover each other, and expire degenerate paths once non-relay nodes come online.
TEST_F(OnionRelayTest, SingleOnlineRelayStaysOnlineFindsFriendsAndRecoversPrivacy)
{
    constexpr std::size_t kNumNodes = 6;
    std::vector<std::unique_ptr<OnionNode>> nodes;
    for (std::size_t i = 0; i < kNumNodes; ++i) {
        nodes.push_back(std::make_unique<OnionNode>(env, 33445));
    }
    std::unique_ptr<TCP_Server, decltype(&kill_tcp_server)> relay(
        new_tcp_server(nodes[0]->get_logger(), &nodes[0]->node().c_memory, nodes[0]->get_random(),
            &nodes[0]->node().c_network, false, 1, &kRelayPort, nodes[0]->dht_secret_key(),
            nodes[0]->get_onion(), nullptr),
        kill_tcp_server);

    OnionNode alice(env, 33445);
    OnionNode bob(env, 33445);
    for (OnionNode *c : {&alice, &bob}) {
        for (std::size_t i = 0; i < kNumNodes; ++i) {
            const IP_Port ip = nodes[i]->get_ip_port();
            onion_add_bs_path_node(c->get_onion_client(), &ip, nodes[i]->dht_public_key());
        }
        IP_Port tcp_ip = nodes[0]->get_ip_port();
        tcp_ip.port = net_htons(kRelayPort);
        add_tcp_relay(c->get_net_crypto(), &tcp_ip, nodes[0]->dht_public_key());
    }

    const int bob_num = onion_addfriend(alice.get_onion_client(), bob.real_public_key());
    ASSERT_NE(bob_num, -1);
    ASSERT_NE(onion_addfriend(bob.get_onion_client(), alice.real_public_key()), -1);
    bool alice_found_bob = false;
    onion_dht_pk_callback(
        alice.get_onion_client(), bob_num,
        [](void *obj, std::int32_t, const std::uint8_t *, void *) {
            *static_cast<bool *>(obj) = true;
        },
        &alice_found_bob, 0);

    bool others_online = false;
    auto tick = [&](int seconds) {
        for (int s = 0; s < seconds * 10; ++s) {
            nodes[0]->poll(false);
            if (others_online) {
                for (std::size_t i = 1; i < kNumNodes; ++i) {
                    nodes[i]->poll(false);
                }
            }
            do_tcp_server(relay.get(), nodes[0]->get_mono_time());
            alice.poll();
            bob.poll();
            env.advance_time(100);
        }
    };

    // Wait for both Alice and Bob to come online with only nodes[0] running.
    bool both_online = false;
    for (int s = 0; s < 240; ++s) {
        tick(1);
        if (onion_connection_status(alice.get_onion_client()) == ONION_CONNECTION_STATUS_TCP
            && onion_connection_status(bob.get_onion_client()) == ONION_CONNECTION_STATUS_TCP) {
            both_online = true;
            break;
        }
    }
    ASSERT_TRUE(both_online);

    // Stay online for 160s (> 2 * ONION_OFFLINE_TIMEOUT) with 0 drops and discover Bob.
    int drops = 0;
    for (int s = 0; s < 160; ++s) {
        tick(1);
        if (onion_connection_status(alice.get_onion_client()) != ONION_CONNECTION_STATUS_TCP) {
            ++drops;
        }
    }
    EXPECT_EQ(drops, 0);
    EXPECT_TRUE(alice_found_bob);

    // Bring the other 5 nodes online and mesh them with the relay: degenerate paths must expire
    // well before ONION_PATH_MAX_LIFETIME (1200s).
    others_online = true;
    for (std::size_t i = 1; i < kNumNodes; ++i) {
        const IP_Port r_ip = nodes[0]->get_ip_port();
        dht_bootstrap(nodes[i]->get_dht(), &r_ip, nodes[0]->dht_public_key());
        const IP_Port n_ip = nodes[i]->get_ip_port();
        dht_bootstrap(nodes[0]->get_dht(), &n_ip, nodes[i]->dht_public_key());
    }
    tick(60);

    const std::uint32_t relay_ip = nodes[0]->get_ip_port().ip.value.v4.uint32;
    int hop3_relay_packets = 0;
    int total_hop3_packets = 0;
    env.simulation().net().add_observer([&](const Packet &p) {
        if (!p.is_tcp && !p.data.empty() && p.data[0] == NET_PACKET_ONION_SEND_2) {
            ++total_hop3_packets;
            if (p.to.ip.value.v4.uint32 == relay_ip) {
                ++hop3_relay_packets;
            }
        }
    });
    tick(60);
    EXPECT_GT(total_hop3_packets, 0);
    EXPECT_EQ(hop3_relay_packets, 0);
}

// With 3 online TCP relays and 7 offline bootstrap nodes, a TCP-only client must come online
// promptly (instead of stalling until ONION_OFFLINE_TIMEOUT) and switch to non-relay exits as soon
// as live non-relay nodes become available.
TEST_F(OnionRelayTest, OnlineRelaysWithOfflineBootstrapListConnectFastAndRecoverPrivacy)
{
    constexpr std::size_t kNumNodes = 10;
    constexpr std::size_t kNumRelays = 3;
    std::vector<std::unique_ptr<OnionNode>> nodes;
    std::vector<std::unique_ptr<TCP_Server, decltype(&kill_tcp_server)>> relays;
    std::set<std::uint32_t> relay_ips;

    for (std::size_t i = 0; i < kNumNodes; ++i) {
        nodes.push_back(std::make_unique<OnionNode>(env, 33445));
        if (i < kNumRelays) {
            relay_ips.insert(nodes.back()->get_ip_port().ip.value.v4.uint32);
            relays.emplace_back(
                new_tcp_server(nodes.back()->get_logger(), &nodes.back()->node().c_memory,
                    nodes.back()->get_random(), &nodes.back()->node().c_network, false, 1,
                    &kRelayPort, nodes.back()->dht_secret_key(), nodes.back()->get_onion(),
                    nullptr),
                kill_tcp_server);
        }
    }

    OnionNode alice(env, 33445);
    for (std::size_t i = 0; i < kNumNodes; ++i) {
        const IP_Port ip = nodes[i]->get_ip_port();
        onion_add_bs_path_node(alice.get_onion_client(), &ip, nodes[i]->dht_public_key());
        if (i < kNumRelays) {
            IP_Port tcp_ip = ip;
            tcp_ip.port = net_htons(kRelayPort);
            add_tcp_relay(alice.get_net_crypto(), &tcp_ip, nodes[i]->dht_public_key());
        }
    }

    bool others_online = false;
    auto tick = [&](int seconds) {
        for (int s = 0; s < seconds * 10; ++s) {
            for (std::size_t i = 0; i < (others_online ? kNumNodes : kNumRelays); ++i) {
                nodes[i]->poll(false);
            }
            for (std::size_t i = 0; i < kNumRelays; ++i) {
                do_tcp_server(relays[i].get(), nodes[i]->get_mono_time());
            }
            alice.poll();
            env.advance_time(100);
        }
    };

    // Phase 1: Only the 3 relays are online; the other 7 bootstrap nodes are offline.
    // Alice must come online within 20s (not 80-120s).
    int online_sec = -1;
    for (int s = 1; s <= 20; ++s) {
        tick(1);
        if (onion_connection_status(alice.get_onion_client()) == ONION_CONNECTION_STATUS_TCP) {
            online_sec = s;
            break;
        }
    }
    ASSERT_GE(online_sec, 0) << "Alice failed to come online within 20s with 3 online relays";

    // Phase 2: Bring the 7 non-relay nodes online and mesh them with the relays.
    others_online = true;
    for (std::size_t i = 0; i < kNumNodes; ++i) {
        for (std::size_t j = 0; j < kNumNodes; ++j) {
            if (i != j) {
                const IP_Port ip = nodes[j]->get_ip_port();
                dht_bootstrap(nodes[i]->get_dht(), &ip, nodes[j]->dht_public_key());
            }
        }
    }
    tick(60);

    int hop3_relay_packets = 0;
    int total_hop3_packets = 0;
    env.simulation().net().add_observer([&](const Packet &p) {
        if (!p.is_tcp && !p.data.empty() && p.data[0] == NET_PACKET_ONION_SEND_2) {
            ++total_hop3_packets;
            if (relay_ips.count(p.to.ip.value.v4.uint32) != 0) {
                ++hop3_relay_packets;
            }
        }
    });
    tick(60);
    EXPECT_GT(total_hop3_packets, 0);
    EXPECT_EQ(hop3_relay_packets, 0);
    EXPECT_EQ(onion_connection_status(alice.get_onion_client()), ONION_CONNECTION_STATUS_TCP);
}

// When a 2nd TCP relay connects late (more than ONION_RELAY_EXIT_FALLBACK_TIMEOUT after the 1st
// relay connected), Alice must still give non-relay bootstrap nodes the full privacy window instead
// of using a connected relay as the exit hop on the first multi-relay announce.
TEST_F(OnionRelayTest, LateSecondRelayStillTriesNonRelayExitsFirst)
{
    constexpr std::size_t kNumNodes = 8;
    constexpr std::size_t kNumRelays = 2;
    std::vector<std::unique_ptr<OnionNode>> nodes;
    std::vector<std::unique_ptr<TCP_Server, decltype(&kill_tcp_server)>> relays;
    std::set<std::uint32_t> relay_ips;

    for (std::size_t i = 0; i < kNumNodes; ++i) {
        nodes.push_back(std::make_unique<OnionNode>(env, 33445));
        if (i < kNumRelays) {
            relay_ips.insert(nodes.back()->get_ip_port().ip.value.v4.uint32);
            relays.emplace_back(
                new_tcp_server(nodes.back()->get_logger(), &nodes.back()->node().c_memory,
                    nodes.back()->get_random(), &nodes.back()->node().c_network, false, 1,
                    &kRelayPort, nodes.back()->dht_secret_key(), nodes.back()->get_onion(),
                    nullptr),
                kill_tcp_server);
        }
    }

    OnionNode alice(env, 33445);
    IP_Port relay0_tcp = nodes[0]->get_ip_port();
    relay0_tcp.port = net_htons(kRelayPort);
    add_tcp_relay(alice.get_net_crypto(), &relay0_tcp, nodes[0]->dht_public_key());

    // Phase 1: Relay 0 connects immediately and stays connected for >10s (>
    // ONION_RELAY_EXIT_FALLBACK_TIMEOUT) before Alice learns bootstrap nodes and connects to
    // relay 1. Ending at step 101 places us just past a whole-second tick so relay 1 completes its
    // TCP handshake before the next do_onion_client() announce tick.
    for (int step = 0; step < 101; ++step) {
        nodes[0]->poll(false);
        do_tcp_server(relays[0].get(), nodes[0]->get_mono_time());
        alice.poll();
        env.advance_time(100);
    }
    ASSERT_EQ(tcp_connected_relays_count(nc_get_tcp_c(alice.get_net_crypto())), 1u);
    ASSERT_EQ(onion_connection_status(alice.get_onion_client()), ONION_CONNECTION_STATUS_NONE);

    // Phase 2: Add all 8 bootstrap nodes (2 relays + 6 online non-relay nodes) and connect relay 1.
    for (std::size_t i = 0; i < kNumNodes; ++i) {
        const IP_Port ip = nodes[i]->get_ip_port();
        onion_add_bs_path_node(alice.get_onion_client(), &ip, nodes[i]->dht_public_key());
        for (std::size_t j = 0; j < kNumNodes; ++j) {
            if (i != j) {
                const IP_Port peer_ip = nodes[j]->get_ip_port();
                dht_bootstrap(nodes[i]->get_dht(), &peer_ip, nodes[j]->dht_public_key());
            }
        }
    }
    IP_Port relay1_tcp = nodes[1]->get_ip_port();
    relay1_tcp.port = net_htons(kRelayPort);
    add_tcp_relay(alice.get_net_crypto(), &relay1_tcp, nodes[1]->dht_public_key());

    int relay_as_hop3 = 0;
    int hop3_relay_packets = 0;
    int alice_announces = 0;
    env.simulation().net().add_observer([&](const Packet &p) {
        if (p.is_tcp || p.data.empty()) {
            return;
        }
        if (p.data[0] == NET_PACKET_ONION_SEND_2 && relay_ips.count(p.to.ip.value.v4.uint32) != 0) {
            ++hop3_relay_packets;
        }
        if ((p.data[0] == NET_PACKET_ANNOUNCE_REQUEST
                || p.data[0] == NET_PACKET_ANNOUNCE_REQUEST_OLD)
            && p.data.size() >= 1 + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE
            && std::memcmp(p.data.data() + 1 + CRYPTO_NONCE_SIZE, alice.real_public_key(),
                   CRYPTO_PUBLIC_KEY_SIZE)
                == 0) {
            ++alice_announces;
            if (relay_ips.count(p.from.ip.value.v4.uint32) != 0) {
                ++relay_as_hop3;
            }
        }
    });

    for (int step = 0; step < 30 * 10; ++step) {
        for (auto &n : nodes) {
            n->poll(false);
        }
        for (std::size_t i = 0; i < kNumRelays; ++i) {
            do_tcp_server(relays[i].get(), nodes[i]->get_mono_time());
        }
        alice.poll();
        env.advance_time(100);
    }

    EXPECT_EQ(onion_connection_status(alice.get_onion_client()), ONION_CONNECTION_STATUS_TCP);
    EXPECT_GT(alice_announces, 0);
    EXPECT_EQ(relay_as_hop3, 0);
    EXPECT_EQ(hop3_relay_packets, 0);
}

// When path_nodes has only 1 live non-relay node (so path selection falls back to path_nodes_bs
// for intermediate hops) and all non-relay bootstrap nodes are offline, that 1 live non-relay node
// must still be used as the exit hop instead of stalling on dead bootstrap nodes.
TEST_F(OnionRelayTest, SingleLiveNonRelayPathNodeUsedAsExitWithoutStalling)
{
    OnionNode r0(env, 33445);
    std::unique_ptr<TCP_Server, decltype(&kill_tcp_server)> r0_server(
        new_tcp_server(r0.get_logger(), &r0.node().c_memory, r0.get_random(), &r0.node().c_network,
            false, 1, &kRelayPort, r0.dht_secret_key(), r0.get_onion(), nullptr),
        kill_tcp_server);
    OnionNode live_exit(env, 33445);

    OnionNode alice(env, 33445);
    const IP_Port live_exit_ip = live_exit.get_ip_port();
    onion_add_bs_path_node(alice.get_onion_client(), &live_exit_ip, live_exit.dht_public_key());
    IP_Port r0_tcp = r0.get_ip_port();
    r0_tcp.port = net_htons(kRelayPort);
    add_tcp_relay(alice.get_net_crypto(), &r0_tcp, r0.dht_public_key());

    // Phase 1: Come online with only live_exit in path_nodes (path_nodes_index == 1).
    for (int step = 0; step < 30 * 10; ++step) {
        r0.poll(false);
        do_tcp_server(r0_server.get(), r0.get_mono_time());
        live_exit.poll(false);
        alice.poll();
        env.advance_time(100);
        if (onion_connection_status(alice.get_onion_client()) == ONION_CONNECTION_STATUS_TCP) {
            break;
        }
    }
    ASSERT_EQ(onion_connection_status(alice.get_onion_client()), ONION_CONNECTION_STATUS_TCP);

    // Phase 2: Replace r0 with two new online relays (r1, r2) and fill all MAX_PATH_NODES slots of
    // path_nodes_bs with r1, r2, and 30 offline nodes so live_exit is no longer in path_nodes_bs.
    std::vector<std::unique_ptr<OnionNode>> new_relays;
    std::vector<std::unique_ptr<TCP_Server, decltype(&kill_tcp_server)>> new_servers;
    std::set<std::uint32_t> relay_ips;
    for (int i = 0; i < 2; ++i) {
        new_relays.push_back(std::make_unique<OnionNode>(env, 33445));
        relay_ips.insert(new_relays.back()->get_ip_port().ip.value.v4.uint32);
        new_servers.emplace_back(
            new_tcp_server(new_relays.back()->get_logger(), &new_relays.back()->node().c_memory,
                new_relays.back()->get_random(), &new_relays.back()->node().c_network, false, 1,
                &kRelayPort, new_relays.back()->dht_secret_key(), new_relays.back()->get_onion(),
                nullptr),
            kill_tcp_server);
        const IP_Port udp_ip = new_relays.back()->get_ip_port();
        onion_add_bs_path_node(
            alice.get_onion_client(), &udp_ip, new_relays.back()->dht_public_key());
        IP_Port tcp_ip = udp_ip;
        tcp_ip.port = net_htons(kRelayPort);
        add_tcp_relay(alice.get_net_crypto(), &tcp_ip, new_relays.back()->dht_public_key());
    }
    std::vector<std::unique_ptr<OnionNode>> offline_bs;
    for (int i = 0; i < MAX_PATH_NODES - 2; ++i) {
        offline_bs.push_back(std::make_unique<OnionNode>(env, 33445));
        const IP_Port ip = offline_bs.back()->get_ip_port();
        onion_add_bs_path_node(alice.get_onion_client(), &ip, offline_bs.back()->dht_public_key());
    }
    r0_server.reset();

    const std::uint32_t live_exit_ip_u32 = live_exit_ip.ip.value.v4.uint32;
    int hop3_to_live_exit = 0;
    int hop3_to_relays = 0;
    env.simulation().net().add_observer([&](const Packet &p) {
        if (!p.is_tcp && !p.data.empty() && p.data[0] == NET_PACKET_ONION_SEND_2) {
            if (p.to.ip.value.v4.uint32 == live_exit_ip_u32) {
                ++hop3_to_live_exit;
            }
            if (relay_ips.count(p.to.ip.value.v4.uint32) != 0) {
                ++hop3_to_relays;
            }
        }
    });

    int drops = 0;
    for (int step = 0; step < 120 * 10; ++step) {
        for (std::size_t i = 0; i < new_relays.size(); ++i) {
            new_relays[i]->poll(false);
            do_tcp_server(new_servers[i].get(), new_relays[i]->get_mono_time());
        }
        live_exit.poll(false);
        alice.poll();
        env.advance_time(100);
        if (onion_connection_status(alice.get_onion_client()) != ONION_CONNECTION_STATUS_TCP) {
            ++drops;
        }
    }

    EXPECT_EQ(drops, 0);
    EXPECT_GT(hop3_to_live_exit, 0);
    EXPECT_EQ(hop3_to_relays, 0);
    EXPECT_EQ(onion_connection_status(alice.get_onion_client()), ONION_CONNECTION_STATUS_TCP);
}

// Helper for testing LAN-only vs WAN onion transitions at the Onion_Client layer.
class LanOnionNode {
public:
    LanOnionNode(Simulation &sim, IP ip, std::uint16_t port)
        : node_(sim.create_node(ip))
        , log_(logger_new(&node_->c_memory), [](Logger *l) { logger_kill(l); })
        , mono_time_(mono_time_new(
                         &node_->c_memory,
                         [](void *_Nullable ud) -> std::uint64_t {
                             return static_cast<FakeClock *>(ud)->current_time_ms();
                         },
                         &sim.clock()),
              [mem = &node_->c_memory](Mono_Time *t) { mono_time_free(mem, t); })
        , net_(nullptr, [](Networking_Core *n) { kill_networking(n); })
        , dht_(nullptr, [](DHT *d) { kill_dht(d); })
        , net_profile_(netprof_new(log_.get(), &node_->c_memory),
              [mem = &node_->c_memory](Net_Profile *p) { netprof_kill(mem, p); })
        , net_crypto_(nullptr, [](Net_Crypto *c) { kill_net_crypto(c); })
        , onion_client_(nullptr, [](Onion_Client *c) { kill_onion_client(c); })
        , onion_(nullptr, [](Onion *o) { kill_onion(o); })
        , onion_announce_(nullptr, [](Onion_Announce *a) { kill_onion_announce(a); })
    {
        IP bind_ip;
        ip_init(&bind_ip, false);
        unsigned int err = 0;
        net_.reset(new_networking_ex(
            log_.get(), &node_->c_memory, &node_->c_network, &bind_ip, port, port + 1, &err));
        assert(err == 0);
        dht_.reset(new_dht(log_.get(), &node_->c_memory, &node_->c_memory, &node_->c_random,
            &node_->c_network, mono_time_.get(), net_.get(), true, false));
        TCP_Proxy_Info proxy = {{}, TCP_PROXY_NONE};
        const Net_Crypto_DHT nc_dht = {&WrappedDHT::funcs, dht_.get()};
        net_crypto_.reset(new_net_crypto(log_.get(), &node_->c_memory, &node_->c_random,
            &node_->c_network, mono_time_.get(), net_.get(), &nc_dht, &proxy, net_profile_.get()));
        onion_client_.reset(new_onion_client(log_.get(), &node_->c_memory, &node_->c_random,
            mono_time_.get(), net_crypto_.get(), dht_.get(), net_.get()));
        onion_.reset(new_onion(log_.get(), &node_->c_memory, &node_->c_memory, mono_time_.get(),
            &node_->c_random, dht_.get(), net_.get()));
        onion_announce_.reset(new_onion_announce(log_.get(), &node_->c_memory, &node_->c_memory,
            &node_->c_random, mono_time_.get(), dht_.get(), net_.get()));
    }

    IP_Port ip_port() const
    {
        return {node_->ip, net_htons(REQUIRE_NOT_NULL(node_->get_primary_socket())->local_port())};
    }
    DHT *_Nonnull dht() { return REQUIRE_NOT_NULL(dht_.get()); }
    Net_Crypto *_Nonnull net_crypto() { return REQUIRE_NOT_NULL(net_crypto_.get()); }
    Onion_Client *_Nonnull onion_client() { return REQUIRE_NOT_NULL(onion_client_.get()); }
    const std::uint8_t *_Nonnull dht_pk() const { return dht_get_self_public_key(dht_.get()); }
    const std::uint8_t *_Nonnull real_pk() const
    {
        return nc_get_self_public_key(net_crypto_.get());
    }

    void poll(bool poll_onion = true)
    {
        mono_time_update(mono_time_.get());
        networking_poll(net_.get(), nullptr);
        do_dht(dht_.get());
        do_net_crypto(net_crypto_.get(), nullptr);
        if (poll_onion) {
            do_onion_client(onion_client_.get());
        }
    }

private:
    std::unique_ptr<SimulatedNode> node_;
    std::unique_ptr<Logger, void (*)(Logger *)> log_;
    std::unique_ptr<Mono_Time, std::function<void(Mono_Time *)>> mono_time_;
    std::unique_ptr<Networking_Core, void (*)(Networking_Core *)> net_;
    std::unique_ptr<DHT, void (*)(DHT *)> dht_;
    std::unique_ptr<Net_Profile, std::function<void(Net_Profile *)>> net_profile_;
    std::unique_ptr<Net_Crypto, void (*)(Net_Crypto *)> net_crypto_;
    std::unique_ptr<Onion_Client, void (*)(Onion_Client *)> onion_client_;
    std::unique_ptr<Onion, void (*)(Onion *)> onion_;
    std::unique_ptr<Onion_Announce, void (*)(Onion_Announce *)> onion_announce_;
};

// >= 6 LAN peers must not wipe external TCP path nodes when WAN UDP is blocked.
TEST_F(OnionClientTest, WanTcpWithSixLanPeersStaysOnline)
{
    constexpr std::uint16_t kRelayPort = 443;
    const auto is_lan
        = [](const IP &ip) { return ip.type == IP_TYPE_V4 && ip.value.v4.uint8[0] == 192; };
    env.simulation().net().add_filter(
        [&](const Packet &p) { return p.is_tcp || is_lan(p.from.ip) == is_lan(p.to.ip); });

    std::vector<std::unique_ptr<OnionNode>> relays;
    std::vector<std::unique_ptr<TCP_Server, decltype(&kill_tcp_server)>> servers;
    for (int i = 0; i < 4; ++i) {
        relays.push_back(std::make_unique<OnionNode>(env, 33445));
        servers.emplace_back(
            new_tcp_server(relays.back()->get_logger(), &relays.back()->node().c_memory,
                relays.back()->get_random(), &relays.back()->node().c_network, false, 1,
                &kRelayPort, relays.back()->dht_secret_key(), relays.back()->get_onion(), nullptr),
            kill_tcp_server);
    }
    for (std::size_t i = 0; i < relays.size(); ++i) {
        for (std::size_t j = 0; j < relays.size(); ++j) {
            if (i != j) {
                const IP_Port ip = relays[j]->get_ip_port();
                dht_bootstrap(relays[i]->get_dht(), &ip, relays[j]->dht_public_key());
            }
        }
    }

    LanOnionNode alice(env.simulation(), make_ip(0xC0A80002), 33445);
    std::vector<std::unique_ptr<LanOnionNode>> lan_peers;
    for (std::uint32_t i = 0; i < 6; ++i) {
        lan_peers.push_back(
            std::make_unique<LanOnionNode>(env.simulation(), make_ip(0xC0A80003 + i), 33445));
        const IP_Port lp = lan_peers.back()->ip_port();
        const IP_Port ap = alice.ip_port();
        dht_bootstrap(alice.dht(), &lp, lan_peers.back()->dht_pk());
        dht_bootstrap(lan_peers.back()->dht(), &ap, alice.dht_pk());
    }
    for (auto &r : relays) {
        IP_Port ip = r->get_ip_port();
        onion_add_bs_path_node(alice.onion_client(), &ip, r->dht_public_key());
        ip.port = net_htons(kRelayPort);
        add_tcp_relay(alice.net_crypto(), &ip, r->dht_public_key());
    }

    for (int step = 0; step < 60 * 10; ++step) {
        for (std::size_t i = 0; i < relays.size(); ++i) {
            relays[i]->poll(false);
            do_tcp_server(servers[i].get(), relays[i]->get_mono_time());
        }
        for (auto &lp : lan_peers) {
            lp->poll(false);
        }
        alice.poll();
        env.advance_time(100);
        if (onion_connection_status(alice.onion_client()) == ONION_CONNECTION_STATUS_TCP) {
            break;
        }
    }

    EXPECT_EQ(onion_connection_status(alice.onion_client()), ONION_CONNECTION_STATUS_TCP);
}

// Transitioning from LAN-only UDP to an external TCP relay must reset stale LAN paths/lists and
// find external friends promptly (not stalled for 20 minutes).
TEST_F(OnionClientTest, TransitionsFromLanOnlyToExternalTcpRelayPromptly)
{
    constexpr std::uint16_t kRelayPort = 443;
    bool wan_tcp_allowed = false;
    const auto is_lan
        = [](const IP &ip) { return ip.type == IP_TYPE_V4 && ip.value.v4.uint8[0] == 192; };
    env.simulation().net().add_filter([&](const Packet &p) {
        if (is_lan(p.from.ip) == is_lan(p.to.ip)) {
            return true;
        }
        return p.is_tcp && wan_tcp_allowed;
    });

    std::vector<std::unique_ptr<OnionNode>> relays;
    std::vector<std::unique_ptr<TCP_Server, decltype(&kill_tcp_server)>> servers;
    for (int i = 0; i < 4; ++i) {
        relays.push_back(std::make_unique<OnionNode>(env, 33445));
        servers.emplace_back(
            new_tcp_server(relays.back()->get_logger(), &relays.back()->node().c_memory,
                relays.back()->get_random(), &relays.back()->node().c_network, false, 1,
                &kRelayPort, relays.back()->dht_secret_key(), relays.back()->get_onion(), nullptr),
            kill_tcp_server);
    }
    OnionNode bob(env, 33445);
    for (std::size_t i = 0; i < relays.size(); ++i) {
        for (std::size_t j = 0; j < relays.size(); ++j) {
            if (i != j) {
                const IP_Port ip = relays[j]->get_ip_port();
                dht_bootstrap(relays[i]->get_dht(), &ip, relays[j]->dht_public_key());
            }
        }
        const IP_Port ip = relays[i]->get_ip_port();
        dht_bootstrap(bob.get_dht(), &ip, relays[i]->dht_public_key());
        onion_add_bs_path_node(bob.get_onion_client(), &ip, relays[i]->dht_public_key());
    }

    LanOnionNode alice(env.simulation(), make_ip(0xC0A80002), 33445);
    std::vector<std::unique_ptr<LanOnionNode>> lan_peers;
    for (std::uint32_t i = 0; i < 5; ++i) {
        lan_peers.push_back(
            std::make_unique<LanOnionNode>(env.simulation(), make_ip(0xC0A80003 + i), 33445));
        const IP_Port lp = lan_peers.back()->ip_port();
        const IP_Port ap = alice.ip_port();
        dht_bootstrap(alice.dht(), &lp, lan_peers.back()->dht_pk());
        dht_bootstrap(lan_peers.back()->dht(), &ap, alice.dht_pk());
    }
    for (std::size_t i = 0; i < lan_peers.size(); ++i) {
        for (std::size_t j = 0; j < lan_peers.size(); ++j) {
            if (i != j) {
                const IP_Port lp = lan_peers[j]->ip_port();
                dht_bootstrap(lan_peers[i]->dht(), &lp, lan_peers[j]->dht_pk());
            }
        }
    }

    const int bob_num = onion_addfriend(alice.onion_client(), bob.real_public_key());
    ASSERT_NE(bob_num, -1);
    ASSERT_NE(onion_addfriend(bob.get_onion_client(), alice.real_pk()), -1);
    bool bob_got_alice_key = false;
    onion_dht_pk_callback(
        bob.get_onion_client(), 0,
        [](void *obj, std::int32_t, const std::uint8_t *, void *) {
            *static_cast<bool *>(obj) = true;
        },
        &bob_got_alice_key, 0);

    auto tick = [&](int seconds) {
        for (int s = 0; s < seconds * 10; ++s) {
            for (std::size_t i = 0; i < relays.size(); ++i) {
                relays[i]->poll(false);
                do_tcp_server(servers[i].get(), relays[i]->get_mono_time());
            }
            for (auto &lp : lan_peers) {
                lp->poll(false);
            }
            bob.poll();
            alice.poll();
            env.advance_time(100);
        }
    };

    // Phase 1: LAN-only for 15s -> Alice comes online over LAN UDP and caches LAN paths/lists.
    tick(15);
    ASSERT_EQ(onion_connection_status(alice.onion_client()), ONION_CONNECTION_STATUS_UDP);
    ASSERT_NE(onion_connection_status(bob.get_onion_client()), ONION_CONNECTION_STATUS_NONE);

    // Phase 2: WAN TCP comes up -> Alice must switch to WAN TCP and reach Bob within 60s.
    wan_tcp_allowed = true;
    for (auto &r : relays) {
        IP_Port ip = r->get_ip_port();
        onion_add_bs_path_node(alice.onion_client(), &ip, r->dht_public_key());
        ip.port = net_htons(kRelayPort);
        add_tcp_relay(alice.net_crypto(), &ip, r->dht_public_key());
    }

    for (int s = 0; s < 60 && !bob_got_alice_key; ++s) {
        tick(1);
    }

    EXPECT_EQ(onion_connection_status(alice.onion_client()), ONION_CONNECTION_STATUS_TCP);
    EXPECT_TRUE(bob_got_alice_key);
}

// Briefly losing all external TCP relays when we never had LAN connectivity must not run
// leave_lan_only_mode() and wipe cached paths/last_packet_recv on reconnect.
TEST_F(OnionClientTest, BriefWanRelayDropWithoutLanDoesNotResetOnionState)
{
    constexpr std::uint16_t kRelayPort = 443;
    std::vector<std::unique_ptr<OnionNode>> relays;
    std::vector<std::unique_ptr<TCP_Server, decltype(&kill_tcp_server)>> servers;
    for (int i = 0; i < 4; ++i) {
        relays.push_back(std::make_unique<OnionNode>(env, 33445));
        servers.emplace_back(
            new_tcp_server(relays.back()->get_logger(), &relays.back()->node().c_memory,
                relays.back()->get_random(), &relays.back()->node().c_network, false, 1,
                &kRelayPort, relays.back()->dht_secret_key(), relays.back()->get_onion(), nullptr),
            kill_tcp_server);
    }
    for (std::size_t i = 0; i < relays.size(); ++i) {
        for (std::size_t j = 0; j < relays.size(); ++j) {
            if (i != j) {
                const IP_Port ip = relays[j]->get_ip_port();
                dht_bootstrap(relays[i]->get_dht(), &ip, relays[j]->dht_public_key());
            }
        }
    }

    OnionNode alice(env, 33445);
    for (auto &r : relays) {
        IP_Port ip = r->get_ip_port();
        onion_add_bs_path_node(alice.get_onion_client(), &ip, r->dht_public_key());
        ip.port = net_htons(kRelayPort);
        add_tcp_relay(alice.get_net_crypto(), &ip, r->dht_public_key());
    }

    auto tick_once = [&]() {
        for (std::size_t i = 0; i < relays.size(); ++i) {
            relays[i]->poll(false);
            if (servers[i] != nullptr) {
                do_tcp_server(servers[i].get(), relays[i]->get_mono_time());
            }
        }
        alice.poll();
        env.advance_time(100);
    };

    // Come online over WAN TCP with zero LAN peers.
    for (int step = 0; step < 60 * 10; ++step) {
        tick_once();
        if (onion_connection_status(alice.get_onion_client()) == ONION_CONNECTION_STATUS_TCP) {
            break;
        }
    }
    ASSERT_EQ(onion_connection_status(alice.get_onion_client()), ONION_CONNECTION_STATUS_TCP);
    const std::uint64_t recv_before_drop
        = onion_testonly_get_last_packet_recv(alice.get_onion_client());
    ASSERT_GT(recv_before_drop, 0u);

    // Briefly drop all relays so tcp_has_non_lan_connected_relay() becomes false while no LAN nodes
    // exist.
    for (auto &s : servers) {
        s.reset();
    }
    bool saw_all_disconnected = false;
    for (int step = 0; step < 400; ++step) {
        tick_once();
        if (tcp_connected_relays_count(nc_get_tcp_c(alice.get_net_crypto())) == 0) {
            saw_all_disconnected = true;
            // Tick one full second so do_onion_client() observes the disconnected state.
            for (int k = 0; k < 12; ++k) {
                tick_once();
            }
            break;
        }
    }
    ASSERT_TRUE(saw_all_disconnected);

    // Bring relays back up and reconnect.
    for (std::size_t i = 0; i < relays.size(); ++i) {
        servers[i].reset(new_tcp_server(relays[i]->get_logger(), &relays[i]->node().c_memory,
            relays[i]->get_random(), &relays[i]->node().c_network, false, 1, &kRelayPort,
            relays[i]->dht_secret_key(), relays[i]->get_onion(), nullptr));
        IP_Port ip = relays[i]->get_ip_port();
        ip.port = net_htons(kRelayPort);
        add_tcp_relay(alice.get_net_crypto(), &ip, relays[i]->dht_public_key());
    }

    bool reconnected = false;
    bool wiped_last_packet_recv = false;
    for (int step = 0; step < 50; ++step) {
        tick_once();
        if (onion_testonly_get_last_packet_recv(alice.get_onion_client()) < recv_before_drop) {
            wiped_last_packet_recv = true;
        }
        if (tcp_has_non_lan_connected_relay(nc_get_tcp_c(alice.get_net_crypto()))) {
            reconnected = true;
        }
    }
    ASSERT_TRUE(reconnected);
    EXPECT_FALSE(wiped_last_packet_recv)
        << "leave_lan_only_mode() wiped last_packet_recv despite never using LAN-only mode";
}

// New group announce data must not be lost while offline or skipped for newly added nodes whose
// last_pinged == 0.
TEST_F(OnionClientTest, GroupAnnounceSendsNewDataOnceOnline)
{
    std::vector<std::unique_ptr<OnionNode>> nodes;
    for (int i = 0; i < 8; ++i) {
        nodes.push_back(std::make_unique<OnionNode>(env, 33445));
        if (i > 0) {
            const IP_Port ip = nodes[0]->get_ip_port();
            dht_bootstrap(nodes[i]->get_dht(), &ip, nodes[0]->dht_public_key());
        }
    }

    OnionNode alice(env, 33445);
    std::uint8_t chat_id[CRYPTO_PUBLIC_KEY_SIZE];
    std::uint8_t dummy_sk[CRYPTO_SECRET_KEY_SIZE];
    crypto_new_keypair(alice.get_random(), chat_id, dummy_sk);

    const int gc_num = onion_addfriend(alice.get_onion_client(), chat_id);
    ASSERT_NE(gc_num, -1);
    Onion_Friend *gc_friend = onion_get_friend(alice.get_onion_client(), gc_num);
    ASSERT_NE(gc_friend, nullptr);
    onion_friend_set_gc_public_key(gc_friend, chat_id);

    // Set initial gc_data while Alice is completely offline (path_nodes empty).
    const std::uint8_t gc_data_v1[] = {0x11, 0x22, 0x33, 0x44};
    onion_friend_set_gc_data(gc_friend, gc_data_v1, sizeof(gc_data_v1));
    for (int i = 0; i < 20; ++i) {
        alice.poll();
        env.advance_time(500);
    }

    // Bring Alice online and wait for steady state (high backoff interval).
    for (auto &n : nodes) {
        const IP_Port ip = n->get_ip_port();
        dht_bootstrap(alice.get_dht(), &ip, n->dht_public_key());
        onion_add_bs_path_node(alice.get_onion_client(), &ip, n->dht_public_key());
    }
    for (int i = 0; i < 60 * 10; ++i) {
        for (auto &n : nodes) {
            n->poll(false);
        }
        alice.poll();
        env.advance_time(100);
    }
    ASSERT_EQ(onion_connection_status(alice.get_onion_client()), ONION_CONNECTION_STATUS_UDP);

    // Count new group announce requests triggered by updating gc_data after backoff has grown.
    int new_gc_announces = 0;
    env.simulation().net().add_observer([&](const Packet &p) {
        if (!p.is_tcp && !p.data.empty() && p.data[0] == NET_PACKET_ANNOUNCE_REQUEST
            && p.data.size() > ONION_ANNOUNCE_REQUEST_SIZE) {
            ++new_gc_announces;
        }
    });

    const std::uint8_t gc_data_v2[] = {0x55, 0x66, 0x77, 0x88, 0x99};
    onion_friend_set_gc_data(gc_friend, gc_data_v2, sizeof(gc_data_v2));
    for (int i = 0; i < 50; ++i) {
        for (auto &n : nodes) {
            n->poll(false);
        }
        alice.poll();
        env.advance_time(100);
    }

    EXPECT_GT(new_gc_announces, 0);
}

}  // namespace

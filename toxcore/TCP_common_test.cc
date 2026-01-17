#include "TCP_common.h"

#include <gtest/gtest.h>

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <utility>
#include <vector>

#include "../testing/support/doubles/fake_memory.hh"
#include "../testing/support/doubles/fake_network_stack.hh"
#include "../testing/support/doubles/network_universe.hh"
#include "crypto_core.h"
#include "logger.h"
#include "net_profile.h"
#include "network.h"
#include "os_memory.h"
#include "os_network.h"
#include "os_random.h"

namespace {

constexpr int kFullWrite = -1;

// The first write to the socket returns first_write.
void check_ping_profile(int first_write, bool priority = true, int expected = 1)
{
    Network_Funcs funcs = *os_network()->funcs;
    funcs.send = [](void *obj, Socket, const uint8_t *, std::size_t len) {
        const int result = std::exchange(*static_cast<int *>(obj), kFullWrite);
        return result == kFullWrite ? static_cast<int>(len) : result;
    };
    Network ns = {&funcs, &first_write};
    TCP_Connection con = {};
    con.mem = os_memory();
    con.rng = os_random();
    con.ns = &ns;
    Logger *logger = logger_new(con.mem);
    ASSERT_NE(logger, nullptr);
    con.net_profile = netprof_new(logger, con.mem);
    ASSERT_NE(con.net_profile, nullptr);

    const uint8_t ping[1 + sizeof(uint64_t)] = {TCP_PACKET_PING, 1};
    EXPECT_EQ(
        write_packet_tcp_secure_connection(logger, &con, ping, sizeof(ping), priority), expected);
    EXPECT_EQ(send_pending_data(logger, &con), 0);
    EXPECT_EQ(netprof_get_packet_count_total(con.net_profile, PACKET_DIRECTION_SEND), expected);
    EXPECT_EQ(netprof_get_packet_count_id(con.net_profile, TCP_PACKET_PING, PACKET_DIRECTION_SEND),
        expected);
    EXPECT_EQ(
        netprof_get_bytes_total(con.net_profile, PACKET_DIRECTION_SEND), expected * sizeof(ping));

    wipe_priority_list(con.mem, con.priority_queue_start);
    netprof_kill(con.mem, con.net_profile);
    logger_kill(logger);
}

TEST(TCP_common, ProfilesPingByPacketType) { check_ping_profile(kFullWrite); }

TEST(TCP_common, ProfilesPingOnceAcrossTwoWrites)
{
    check_ping_profile(1);
    check_ping_profile(1, false);
}

TEST(TCP_common, ProfilesQueuedPingOnce) { check_ping_profile(0); }

TEST(TCP_common, DoesNotProfileRejectedPing) { check_ping_profile(0, false, 0); }

TEST(TCP_common, PriorityQueueOrderingAndIntegrity)
{
    constexpr Network_Funcs mock_funcs = {
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        // Mock net_send to simulate a full buffer (returns 0)
        // This forces packets into the priority queue.
        [](void *obj, Socket sock, const uint8_t *buf, std::size_t len) {
            (void)obj;
            (void)sock;
            (void)buf;
            (void)len;
            return 0;
        },
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
    };

    TCP_Connection con;
    memset(&con, 0, sizeof(con));
    con.mem = os_memory();
    con.rng = os_random();
    Network ns = {&mock_funcs, nullptr};
    con.ns = &ns;

    Logger *logger = logger_new(con.mem);
    ASSERT_NE(logger, nullptr);

    // Minimal initialization to make write_packet_tcp_secure_connection happy
    // It calls encrypt_data_symmetric which needs shared_key and sent_nonce
    memset(con.shared_key, 0x42, sizeof(con.shared_key));
    memset(con.sent_nonce, 0x12, sizeof(con.sent_nonce));

    uint8_t data1[] = "packet1";
    uint8_t data2[] = "packet2";
    uint8_t data3[] = "packet3";

    // First packet: will fail net_send (mocked to 0) and go to add_priority
    // Queue: [packet1]
    int ret1 = write_packet_tcp_secure_connection(logger, &con, data1, sizeof(data1), true);
    ASSERT_EQ(ret1, 1);
    ASSERT_NE(con.priority_queue_start, nullptr);
    ASSERT_EQ(con.priority_queue_start, con.priority_queue_end);

    // Second packet: will go to add_priority
    // Queue: [packet1] -> [packet2]
    int ret2 = write_packet_tcp_secure_connection(logger, &con, data2, sizeof(data2), true);
    ASSERT_EQ(ret2, 1);
    ASSERT_NE(con.priority_queue_start->next, nullptr);
    ASSERT_EQ(con.priority_queue_start->next, con.priority_queue_end);

    // Third packet: will go to add_priority
    // WITH BUG: Queue becomes [packet1] -> [packet3], packet2 is LOST
    // WITHOUT BUG: Queue: [packet1] -> [packet2] -> [packet3]
    int ret3 = write_packet_tcp_secure_connection(logger, &con, data3, sizeof(data3), true);
    ASSERT_EQ(ret3, 1);

    // Verify integrity
    TCP_Priority_List *p = con.priority_queue_start;
    int count = 0;
    while (p) {
        count++;
        p = p->next;
    }

    // This is where it will fail if the change in
    // https://github.com/TokTok/c-toxcore/pull/2387 is applied.
    // The count will be 2 instead of 3.
    EXPECT_EQ(count, 3)
        << "Priority queue lost packets! (likely due to incorrect tail pointer usage)";

    // Clean up
    wipe_priority_list(con.mem, con.priority_queue_start);
    logger_kill(logger);
}

TEST(TCP_common, PriorityQueueIsBoundedUntilDrained)
{
    constexpr Network_Funcs mock_funcs = {
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        // `send`: nothing goes out until the test makes the socket writable.
        [](void *obj, Socket sock, const uint8_t *buf, std::size_t len) {
            (void)sock;
            (void)buf;
            return *static_cast<const bool *>(obj) ? static_cast<int>(len) : 0;
        },
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
    };

    bool writable = false;
    TCP_Connection con;
    memset(&con, 0, sizeof(con));
    con.mem = os_memory();
    con.rng = os_random();
    Network ns = {&mock_funcs, &writable};
    con.ns = &ns;

    Logger *logger = logger_new(con.mem);
    ASSERT_NE(logger, nullptr);

    memset(con.shared_key, 0x42, sizeof(con.shared_key));
    memset(con.sent_nonce, 0x12, sizeof(con.sent_nonce));

    uint8_t data[] = "packet";

    for (uint32_t i = 0; i < TCP_MAX_PRIORITY_PACKETS; ++i) {
        ASSERT_EQ(write_packet_tcp_secure_connection(logger, &con, data, sizeof(data), true), 1);
    }

    uint8_t nonce[CRYPTO_NONCE_SIZE];
    memcpy(nonce, con.sent_nonce, sizeof(nonce));
    EXPECT_EQ(write_packet_tcp_secure_connection(logger, &con, data, sizeof(data), true), 0);
    EXPECT_EQ(memcmp(nonce, con.sent_nonce, sizeof(nonce)), 0);

    writable = true;
    EXPECT_EQ(send_pending_data(logger, &con), 0);
    EXPECT_EQ(con.priority_queue_length, 0u);

    writable = false;
    EXPECT_EQ(write_packet_tcp_secure_connection(logger, &con, data, sizeof(data), true), 1);

    wipe_priority_list(con.mem, con.priority_queue_start);
    logger_kill(logger);
}

// Bytes left in the socket would keep it readable, and an event loop that waits for readable
// sockets would never wait again until the rest of the packet arrived.
TEST(TCP_common, TakesTheStartOfAPacketOutOfTheSocket)
{
    tox::test::NetworkUniverse universe;
    IP ip;
    ip_init(&ip, false);
    ip.value.v4.uint32 = net_htonl(0x7F000001);
    tox::test::FakeNetworkStack net_stack{universe, ip};
    Network ns = net_stack.c_network();
    tox::test::FakeMemory memory;
    Memory mem = memory.c_memory();
    Logger *logger = logger_new(&mem);
    ASSERT_NE(logger, nullptr);

    IP_Port server_addr;
    server_addr.ip = ip;
    server_addr.port = net_htons(8080);
    const Socket server = net_socket(&ns, IP_TYPE_V4, TOX_SOCK_STREAM, TOX_PROTO_TCP);
    ASSERT_EQ(net_stack.bind(server, &server_addr), 0);
    ASSERT_EQ(net_stack.listen(server, 1), 0);
    const Socket sender = net_socket(&ns, IP_TYPE_V4, TOX_SOCK_STREAM, TOX_PROTO_TCP);
    net_stack.connect(sender, &server_addr);
    for (int i = 0; i < 3; ++i) {
        universe.process_events(0);
    }

    TCP_Connection con = {&mem};
    con.ns = &ns;
    con.sock = net_stack.accept(server);
    con.ip_port = server_addr;

    const uint8_t packet[] = {1, 2, 3, 4, 5, 6, 7, 8};
    uint8_t received[sizeof(packet)] = {0};

    // Nothing has arrived: nothing to keep.
    EXPECT_EQ(read_tcp_packet(logger, &con, received, sizeof(received)), -1);
    EXPECT_EQ(con.recv_partial, nullptr);

    ASSERT_EQ(net_stack.send(sender, packet, 3), 3);
    universe.process_events(0);
    ASSERT_EQ(net_socket_data_recv_buffer(&ns, con.sock), 3);

    EXPECT_EQ(read_tcp_packet(logger, &con, received, sizeof(received)), -1);
    EXPECT_EQ(net_socket_data_recv_buffer(&ns, con.sock), 0);

    // The bytes of the next packet stay in the socket until it's asked for.
    const uint8_t next[] = {9, 10};
    ASSERT_EQ(net_stack.send(sender, packet + 3, sizeof(packet) - 3),
        static_cast<int>(sizeof(packet) - 3));
    ASSERT_EQ(net_stack.send(sender, next, sizeof(next)), static_cast<int>(sizeof(next)));
    universe.process_events(0);

    EXPECT_EQ(read_tcp_packet(logger, &con, received, sizeof(received)),
        static_cast<int>(sizeof(received)));
    EXPECT_EQ(std::memcmp(received, packet, sizeof(packet)), 0);
    EXPECT_EQ(net_socket_data_recv_buffer(&ns, con.sock), sizeof(next));
    EXPECT_EQ(con.recv_partial, nullptr);

    // A connection that is closed while it waits for the rest frees what it kept.
    uint8_t never[4];
    EXPECT_EQ(read_tcp_packet(logger, &con, never, sizeof(never)), -1);
    EXPECT_NE(con.recv_partial, nullptr);
    tcp_free_recv_partial(&con);
    EXPECT_EQ(con.recv_partial, nullptr);

    net_stack.close(con.sock);
    net_stack.close(sender);
    net_stack.close(server);
    logger_kill(logger);
}

#if !defined(_WIN32)
TEST(TCP_common, ReadTcpPacketIgnoresEintr)
{
    Network_Funcs funcs = *os_network()->funcs;
    funcs.recvbuf = [](void *, Socket) { return 4; };
    funcs.recv = [](void *, Socket, uint8_t *, std::size_t) {
        errno = EINTR;
        return -1;
    };
    Network ns = {&funcs, nullptr};
    TCP_Connection con = {};
    con.mem = os_memory();
    con.ns = &ns;
    Logger *logger = logger_new(con.mem);
    ASSERT_NE(logger, nullptr);

    uint8_t buf[4] = {0};
    EXPECT_EQ(read_tcp_packet(logger, &con, buf, sizeof(buf)), -1);

    tcp_free_recv_partial(&con);
    logger_kill(logger);
}

TEST(TCP_common, SendPendingDataDistinguishesFatalErrorFromWouldBlock)
{
    int err_to_set = EWOULDBLOCK;
    Network_Funcs funcs = *os_network()->funcs;
    funcs.send = [](void *obj, Socket, const uint8_t *, std::size_t) {
        errno = *static_cast<int *>(obj);
        return -1;
    };
    Network ns = {&funcs, &err_to_set};
    TCP_Connection con = {};
    con.mem = os_memory();
    con.ns = &ns;
    con.last_packet_length = 4;
    con.last_packet_sent = 0;
    Logger *logger = logger_new(con.mem);
    ASSERT_NE(logger, nullptr);

    EXPECT_EQ(send_pending_data(logger, &con), -1);

    err_to_set = EINTR;
    EXPECT_EQ(send_pending_data(logger, &con), -1);

    err_to_set = EPIPE;
    EXPECT_EQ(send_pending_data(logger, &con), -2);

    logger_kill(logger);
}
#endif

// A socket which takes only part of the first packet. After that, allocations fail.
struct FullSocket {
    std::size_t first_write;
    bool first = true;
    bool out_of_memory = false;
    std::vector<std::uint8_t> bytes = {};
};

// Sends 2 priority packets. There is no memory to queue what's left of the first one.
void send_without_queue_memory(std::size_t first_write, int first_result)
{
    FullSocket sock{first_write};
    Network_Funcs funcs{};
    funcs.send = [](void *obj, Socket, const std::uint8_t *buf, std::size_t len) {
        auto &s = *static_cast<FullSocket *>(obj);
        const std::size_t sent = s.first ? s.first_write : len;
        s.out_of_memory = s.first;
        s.first = false;
        s.bytes.insert(s.bytes.end(), buf, buf + sent);
        return static_cast<int>(sent);
    };
    const Network ns = {&funcs, &sock};

    tox::test::FakeMemory fake_memory;
    fake_memory.set_failure_injector([&sock](std::size_t) { return sock.out_of_memory; });
    const Memory mem = fake_memory.c_memory();

    Logger *logger = logger_new(os_memory());
    ASSERT_NE(logger, nullptr);

    TCP_Connection con{};
    con.mem = &mem;
    con.rng = os_random();
    con.ns = &ns;

    const std::vector<std::uint8_t> first = {1, 2, 3};
    const std::vector<std::uint8_t> second = {4, 5, 6};
    EXPECT_EQ(write_packet_tcp_secure_connection(logger, &con, first.data(), first.size(), true),
        first_result);
    sock.out_of_memory = false;
    EXPECT_EQ(
        write_packet_tcp_secure_connection(logger, &con, second.data(), second.size(), true), 1);
    logger_kill(logger);

    // The peer can read everything that was reported as sent.
    std::vector<std::vector<std::uint8_t>> expected = {second};
    if (first_result == 1) {
        expected.insert(expected.begin(), first);
    }

    std::uint8_t nonce[CRYPTO_NONCE_SIZE] = {0};
    std::size_t pos = 0;
    for (const auto &packet : expected) {
        const std::size_t encrypted_size = packet.size() + CRYPTO_MAC_SIZE;
        pos += sizeof(std::uint16_t);
        ASSERT_LE(pos + encrypted_size, sock.bytes.size());
        std::vector<std::uint8_t> plain(packet.size());
        ASSERT_EQ(decrypt_data_symmetric(os_memory(), con.shared_key, nonce,
                      sock.bytes.data() + pos, encrypted_size, plain.data()),
            static_cast<int>(packet.size()));
        EXPECT_EQ(plain, packet);
        increment_nonce(nonce);
        pos += encrypted_size;
    }
    EXPECT_EQ(pos, sock.bytes.size());
}

TEST(TCP_common, KeepsPartOfPriorityPacketWithoutQueueMemory) { send_without_queue_memory(1, 1); }

TEST(TCP_common, DroppedPriorityPacketDoesNotUseUpNonce) { send_without_queue_memory(0, 0); }

}

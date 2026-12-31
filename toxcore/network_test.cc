// clang-format off
#include "../testing/support/doubles/fake_event.hh"
#include "../testing/support/public/simulated_environment.hh"
#include "network.h"
// clang-format on

#include <gtest/gtest.h>

#ifdef __linux__
#include <netinet/in.h>
#endif /* __linux__ */

#ifdef _WIN32
#include <winsock2.h>
#else
#include <cerrno>
#endif /* _WIN32 */

#include <cstddef>
#include <cstring>

#include "ev.h"
#include "logger.h"
#include "net.h"
#include "net_profile.h"
#include "network_test_util.hh"

namespace {

TEST(SimulatedEnvironment, ProducesNonNullNetwork)
{
    tox::test::SimulatedEnvironment env{12345};
    auto node = env.create_node();
    struct Network net = node->c_network;
    EXPECT_NE(net.funcs, nullptr);
    EXPECT_NE(net.obj, nullptr);
}

#ifdef __linux__
int last_mtu_discover = -1;

TEST(NewNetworking, LetsRoutersSplitLargePackets)
{
    tox::test::SimulatedEnvironment env{12345};
    auto node = env.create_node();
    Network_Funcs funcs = *node->c_network.funcs;
    funcs.setsockopt = [](void *_Nullable, Socket, int level, int optname,
                           const void *_Nonnull optval, std::size_t) {
        if (level == IPPROTO_IP && optname == IP_MTU_DISCOVER) {
            last_mtu_discover = *static_cast<const int *>(optval);
        }
        return 0;
    };
    const Network net = {&funcs, node->c_network.obj};

    Logger *log = logger_new(&node->c_memory);
    IP ip;
    ip_init(&ip, false);
    Ev *ev = tox::test::FakeEvent::create(node->node->fake_network(), &node->c_memory);
    Networking_Core *core = new_networking_ex(log, &node->c_memory, &net, ev, &ip, 0, 0, nullptr);
    ASSERT_NE(core, nullptr);
    kill_networking(core);
    ev_kill(ev);
    logger_kill(log);

    EXPECT_EQ(last_mtu_discover, IP_PMTUDISC_DONT);
}
#endif /* __linux__ */

TEST(IpNtoa, DoesntWriteOutOfBounds)
{
    Ip_Ntoa ip_str;
    IP ip;
    ip.type = IP_TYPE_V6;
    ip.value.v6.uint64[0] = -1;
    ip.value.v6.uint64[1] = -1;

    net_ip_ntoa(&ip, &ip_str);

    EXPECT_EQ(std::string(ip_str.buf), "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff");
    EXPECT_LT(std::string(ip_str.buf).length(), IP_NTOA_LEN);
}

TEST(IpNtoa, ReportsInvalidIpFamily)
{
    Ip_Ntoa ip_str;
    IP ip;
    ip.type = static_cast<IP_Type>(3);
    ip.value.v4.uint32 = 0;

    net_ip_ntoa(&ip, &ip_str);

    EXPECT_EQ(std::string(ip_str.buf), "(IP invalid, type 3)");
}

TEST(IpNtoa, FormatsIPv4)
{
    Ip_Ntoa ip_str;
    IP ip;
    ip.type = IP_TYPE_V4;
    ip.value.v4.uint8[0] = 192;
    ip.value.v4.uint8[1] = 168;
    ip.value.v4.uint8[2] = 0;
    ip.value.v4.uint8[3] = 13;

    net_ip_ntoa(&ip, &ip_str);

    EXPECT_EQ(std::string(ip_str.buf), "192.168.0.13");
}

TEST(IpParseAddr, FormatsIPv4)
{
    char ip_str[IP_NTOA_LEN];
    IP ip;
    ip.type = IP_TYPE_V4;
    ip.value.v4.uint8[0] = 192;
    ip.value.v4.uint8[1] = 168;
    ip.value.v4.uint8[2] = 0;
    ip.value.v4.uint8[3] = 13;

    ip_parse_addr(&ip, ip_str, sizeof(ip_str));

    EXPECT_EQ(std::string(ip_str), "192.168.0.13");
}

TEST(IpParseAddr, FormatsIPv6)
{
    char ip_str[IP_NTOA_LEN];
    IP ip;
    ip.type = IP_TYPE_V6;
    ip.value.v6.uint64[0] = -1;
    ip.value.v6.uint64[1] = -1;

    ip_parse_addr(&ip, ip_str, sizeof(ip_str));

    EXPECT_EQ(std::string(ip_str), "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff");
}

TEST(IpportCmp, BehavesLikeMemcmp)
{
    auto cmp_val = [](int val) { return val < 0 ? -1 : val > 0 ? 1 : 0; };

    IP_Port a = {};
    IP_Port b = {};

    a.ip.type = IP_TYPE_V4;
    b.ip.type = IP_TYPE_V4;

    a.port = 10;
    b.port = 20;

    EXPECT_EQ(  //
        ipport_cmp_handler(&a, &b, sizeof(IP_Port)), -1)
        << "a=" << a << "\n"
        << "b=" << b;
    EXPECT_EQ(  //
        ipport_cmp_handler(&a, &b, sizeof(IP_Port)),  //
        cmp_val(std::memcmp(&a, &b, sizeof(IP_Port))))
        << "a=" << a << "\n"
        << "b=" << b;

    a.ip.value.v4.uint8[0] = 192;
    b.ip.value.v4.uint8[0] = 10;

    EXPECT_EQ(  //
        ipport_cmp_handler(&a, &b, sizeof(IP_Port)), 1)
        << "a=" << a << "\n"
        << "b=" << b;
    EXPECT_EQ(  //
        ipport_cmp_handler(&a, &b, sizeof(IP_Port)),  //
        cmp_val(std::memcmp(&a, &b, sizeof(IP_Port))))
        << "a=" << a << "\n"
        << "b=" << b;
}

TEST(IpportCmp, Ipv6BeginAndEndCompareCorrectly)
{
    IP_Port a = {};
    IP_Port b = {};

    a.ip.type = IP_TYPE_V6;
    b.ip.type = IP_TYPE_V6;

    a.ip.value.v6.uint8[0] = 0xab;
    b.ip.value.v6.uint8[0] = 0xba;

    EXPECT_EQ(ipport_cmp_handler(&a, &b, sizeof(IP_Port)), -1);

    a.ip.value.v6.uint8[0] = 0;
    b.ip.value.v6.uint8[0] = 0;

    a.ip.value.v6.uint8[15] = 0xba;

    EXPECT_EQ(ipport_cmp_handler(&a, &b, sizeof(IP_Port)), 1);
}

TEST(IpportCmp, UnspecAlwaysComparesEqual)
{
    IP_Port a = {};
    IP_Port b = {};

    a.ip.type = IP_TYPE_UNSPEC;
    b.ip.type = IP_TYPE_UNSPEC;

    a.ip.value.v4.uint8[0] = 0xab;
    b.ip.value.v4.uint8[0] = 0xba;

    EXPECT_EQ(ipport_cmp_handler(&a, &b, sizeof(IP_Port)), 0);
}

TEST(IpportCmp, InvalidAlwaysComparesEqual)
{
    IP_Port a = {};
    IP_Port b = {};

    a.ip.type = static_cast<IP_Type>(3);
    b.ip.type = static_cast<IP_Type>(3);

    a.ip.value.v4.uint8[0] = 0xab;
    b.ip.value.v4.uint8[0] = 0xba;

    EXPECT_EQ(ipport_cmp_handler(&a, &b, sizeof(IP_Port)), 0);
}

// The network of a phone. The system can take its socket away.
struct PhoneNetwork {
    static const Network_Funcs *_Nullable funcs;
    static int lost_socket;

    static int recvfrom(void *_Nullable obj, Socket sock, std::uint8_t *_Nonnull buf,
        std::size_t len, IP_Port *_Nonnull addr)
    {
        if (sock.value == lost_socket) {
#ifdef _WIN32
            WSASetLastError(WSAENOTCONN);
#else
            errno = ENOTCONN;
#endif /* _WIN32 */
            return -1;
        }
        return funcs->recvfrom(obj, sock, buf, len, addr);
    }

    static Socket socket(void *_Nullable obj, int domain, int type, int protocol)
    {
        last_socket = funcs->socket(obj, domain, type, protocol);
        return last_socket;
    }

    static Socket last_socket;
};

const Network_Funcs *_Nullable PhoneNetwork::funcs = nullptr;
int PhoneNetwork::lost_socket = -1;
Socket PhoneNetwork::last_socket = {-1};

TEST(NetworkingPoll, OpensANewSocketWhenTheSystemTakesOurs)
{
    tox::test::SimulatedEnvironment env{12345};
    auto phone = env.create_node();
    auto computer = env.create_node();
    PhoneNetwork::funcs = phone->c_network.funcs;
    Network_Funcs funcs = *PhoneNetwork::funcs;
    funcs.recvfrom = PhoneNetwork::recvfrom;
    funcs.socket = PhoneNetwork::socket;
    const Network net = {&funcs, phone->c_network.obj};

    Logger *log = logger_new(&phone->c_memory);
    IP ip;
    ip_init(&ip, false);
    Ev *our_ev = tox::test::FakeEvent::create(phone->node->fake_network(), &phone->c_memory);
    Ev *their_ev
        = tox::test::FakeEvent::create(computer->node->fake_network(), &computer->c_memory);
    Networking_Core *ours
        = new_networking_ex(log, &phone->c_memory, &net, our_ev, &ip, 0, 0, nullptr);
    Networking_Core *theirs = new_networking_ex(
        log, &computer->c_memory, &computer->c_network, their_ev, &ip, 0, 0, nullptr);
    ASSERT_NE(ours, nullptr);
    ASSERT_NE(theirs, nullptr);
    const std::uint16_t port = net_port(ours);
    int num_packets = 0;
    networking_registerhandler(
        ours, 42,
        [](void *_Nullable object, const IP_Port *_Nonnull, const std::uint8_t *_Nonnull,
            std::uint16_t, void *_Nullable) { return ++*static_cast<int *>(object); },
        &num_packets);

    PhoneNetwork::lost_socket = PhoneNetwork::last_socket.value;
    networking_poll(ours, nullptr);

    const IP_Port phone_address = {phone->node->ip, port};
    const std::uint8_t packet[] = {42};
    sendpacket(theirs, &phone_address, packet, sizeof(packet));
    env.advance_time(100);
    networking_poll(ours, nullptr);
    EXPECT_EQ(net_port(ours), port);
    EXPECT_EQ(num_packets, 1);

    kill_networking(ours);
    kill_networking(theirs);
    ev_kill(our_ev);
    ev_kill(their_ev);
    logger_kill(log);
}

TEST(Sendpacket, RecordsNoPacketOfLengthZero)
{
    tox::test::SimulatedEnvironment env{12345};
    auto node = env.create_node();
    Logger *log = logger_new(&node->c_memory);
    ASSERT_NE(log, nullptr);

    IP ip;
    ip_init(&ip, false);
    Ev *ev = tox::test::FakeEvent::create(node->node->fake_network(), &node->c_memory);
    ASSERT_NE(ev, nullptr);
    Networking_Core *net
        = new_networking_ex(log, &node->c_memory, &node->c_network, ev, &ip, 33445, 33446, nullptr);
    ASSERT_NE(net, nullptr);

    IP_Port target;
    target.ip = node->node->ip;
    target.port = net_htons(33447);
    const uint8_t data[1] = {NET_PACKET_PING_REQUEST};
    EXPECT_EQ(sendpacket(net, &target, data, 0), 0);
    EXPECT_EQ(netprof_get_packet_count_total(net_get_net_profile(net), PACKET_DIRECTION_SEND), 0);

    kill_networking(net);
    ev_kill(ev);
    logger_kill(log);
}

TEST(ResolveAddress, FailsWhenTheNetworkGivesNoAddresses)
{
    tox::test::SimulatedEnvironment env{12345};
    auto node = env.create_node();
    Network_Funcs funcs = *node->c_network.funcs;
    funcs.getaddrinfo
        = [](void *, const Memory *, const char *, int, int, IP_Port **) { return 1; };
    const Network ns = {&funcs, node->c_network.obj};

    IP to;
    ip_init(&to, false);
    EXPECT_FALSE(addr_resolve_or_parse_ip(&ns, &node->c_memory, "example.com", &to, nullptr, true));

    IP_Port *res = nullptr;
    EXPECT_EQ(net_getipport(&ns, &node->c_memory, "example.com", &res, TOX_SOCK_DGRAM, true), -1);
    EXPECT_EQ(res, nullptr);
}

}  // namespace

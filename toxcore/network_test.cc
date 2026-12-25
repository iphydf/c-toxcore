// clang-format off
#include "../testing/support/public/simulated_environment.hh"
#include "network.h"
// clang-format on

#include <gtest/gtest.h>

#ifdef __linux__
#include <netinet/in.h>
#endif /* __linux__ */

#include <cstddef>
#include <cstring>

#include "logger.h"
#include "net.h"
#include "network_test_util.hh"

namespace {

TEST(SimulatedEnvironment, ProducesNonNullNetwork)
{
    tox::test::SimulatedEnvironment env{12345};
    auto node = env.create_node(0);
    struct Network net = node->c_network;
    EXPECT_NE(net.funcs, nullptr);
    EXPECT_NE(net.obj, nullptr);
}

#ifdef __linux__
int last_mtu_discover = -1;

TEST(NewNetworking, LetsRoutersSplitLargePackets)
{
    tox::test::SimulatedEnvironment env{12345};
    auto node = env.create_node(0);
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
    Networking_Core *core = new_networking_ex(log, &node->c_memory, &net, &ip, 0, 0, nullptr);
    ASSERT_NE(core, nullptr);
    kill_networking(core);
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

}  // namespace

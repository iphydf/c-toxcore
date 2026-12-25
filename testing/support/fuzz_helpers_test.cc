#include "public/fuzz_helpers.hh"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

#include "../../toxcore/network.h"
#include "../../toxcore/tox.h"
#include "../../toxcore/tox_options.h"
#include "../../toxcore/tox_private.h"
#include "public/fuzz_data.hh"
#include "public/simulated_environment.hh"

namespace {

using tox::test::configure_fuzz_packet_source;
using tox::test::Fuzz_Data;
using tox::test::Packet;
using tox::test::ScopedToxSystem;
using tox::test::SimulatedEnvironment;

// If the input doesn't get to toxcore, the fuzz tests still pass, but test nothing.
class FuzzHelpersTest : public ::testing::Test {
protected:
    FuzzHelpersTest()
        : opts_(tox_options_new(nullptr), tox_options_free)
        , tox_(nullptr, tox_kill)
    {
        env_.simulation().net().add_observer([this](const Packet &p) { sent_.push_back(p); });
    }

    // Creates a Tox that only receives this packet.
    void start(const std::vector<std::uint8_t> &packet)
    {
        data_ = {static_cast<std::uint8_t>(packet.size() >> 8),
            static_cast<std::uint8_t>(packet.size() & 0xff)};
        data_.insert(data_.end(), packet.begin(), packet.end());
        input_ = std::make_unique<Fuzz_Data>(data_.data(), data_.size());
        configure_fuzz_packet_source(*node_->node, *input_);

        Tox_Options_Testing testing = {};
        testing.operating_system = &node_->system;
        tox_.reset(tox_new_testing(opts_.get(), nullptr, &testing, nullptr));
        ASSERT_NE(tox_, nullptr);
    }

    void iterate()
    {
        for (int i = 0; i < 10; ++i) {
            tox_iterate(tox_.get(), nullptr);
            env_.advance_time(200);
        }
    }

    SimulatedEnvironment env_{12345};
    std::unique_ptr<ScopedToxSystem> node_ = env_.create_node();
    std::unique_ptr<Tox_Options, decltype(&tox_options_free)> opts_;
    std::vector<std::uint8_t> data_;
    std::unique_ptr<Fuzz_Data> input_;
    std::vector<Packet> sent_;
    std::unique_ptr<Tox, decltype(&tox_kill)> tox_;
};

TEST_F(FuzzHelpersTest, ToxAnswersAPacketFromTheInput)
{
    std::vector<std::uint8_t> packet(1 + TOX_PUBLIC_KEY_SIZE, 1);
    packet[0] = NET_PACKET_LAN_DISCOVERY;
    start(packet);
    iterate();

    EXPECT_TRUE(input_->empty());
    // The sender is a new node for us, so we ask it for other nodes.
    const auto is_answer = [](const Packet &p) {
        return p.data[0] == NET_PACKET_NODES_REQUEST && net_ntohs(p.to.port) == 33446;
    };
    EXPECT_NE(std::find_if(sent_.begin(), sent_.end(), is_answer), sent_.end());
}

TEST_F(FuzzHelpersTest, TcpClientReadsTheInput)
{
    tox_options_set_udp_enabled(opts_.get(), false);
    start(std::vector<std::uint8_t>(200, 1));
    std::uint8_t public_key[TOX_PUBLIC_KEY_SIZE];
    tox_self_get_dht_id(tox_.get(), public_key);
    ASSERT_TRUE(tox_add_tcp_relay(tox_.get(), "127.0.0.2", 33446, public_key, nullptr));
    iterate();

    EXPECT_TRUE(input_->empty());
}

}  // namespace

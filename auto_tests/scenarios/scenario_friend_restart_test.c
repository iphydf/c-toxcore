/* Restart Bob from the save data on another port. Then check that Bob and
 * Alice connect again soon, although Bob has a new DHT key and address.
 */

#include <stdio.h>
#include <string.h>

#include "framework/framework.h"

#define NUM_HELPERS 8
#define RECONNECT_TIMEOUT_MS 12000

static void alice_script(ToxNode *self, void *ctx)
{
    ToxScenario *s = tox_node_get_scenario(self);
    ToxNode *bob = tox_scenario_get_node(s, NUM_HELPERS + 1);

    WAIT_UNTIL(tox_node_is_friend_connected(self, 0));
    WAIT_FOR_EVENT(TOX_EVENT_TYPE_FRIEND_MESSAGE);
    WAIT_UNTIL(tox_node_is_finished(bob));
}

static void bob_script(ToxNode *self, void *ctx)
{
    ToxScenario *s = tox_node_get_scenario(self);

    WAIT_UNTIL(tox_node_is_friend_connected(self, 0));
    tox_node_log(self, "Connected to Alice, restarting");

    Tox_Address before;
    tox_self_get_address(tox_node_get_tox(self), before);
    const Tox_Port old_port = tox_self_get_udp_port(tox_node_get_tox(self), nullptr);
    ck_assert(old_port != 0);
    tox_node_reload_moved(self);
    const uint64_t restarted = tox_scenario_get_time(s);
    Tox *tox = tox_node_get_tox(self);
    Tox_Address after;
    tox_self_get_address(tox, after);
    ck_assert(memcmp(before, after, sizeof(before)) == 0);
    const Tox_Port new_port = tox_self_get_udp_port(tox, nullptr);
    ck_assert(new_port != 0 && new_port != old_port);

    WAIT_UNTIL(tox_node_is_friend_connected(self, 0));
    const uint64_t took = tox_scenario_get_time(s) - restarted;
    tox_node_log(self, "Connected to Alice %u ms after the restart", (unsigned)took);
    ck_assert_msg(took < RECONNECT_TIMEOUT_MS, "took %u ms to connect again", (unsigned)took);

    // Check that Alice can receive a message from the new port.
    const uint8_t message[] = "Back online";
    Tox_Err_Friend_Send_Message err;
    tox_friend_send_message(tox, 0, TOX_MESSAGE_TYPE_NORMAL, message, sizeof(message) - 1, &err);
    ck_assert(err == TOX_ERR_FRIEND_SEND_MESSAGE_OK);
    WAIT_FOR_EVENT(TOX_EVENT_TYPE_FRIEND_READ_RECEIPT);
}

static void helper_script(ToxNode *self, void *ctx)
{
    ToxScenario *s = tox_node_get_scenario(self);
    // Node order: helpers first, then Alice and Bob.
    ToxNode *alice = tox_scenario_get_node(s, NUM_HELPERS);
    ToxNode *bob = tox_scenario_get_node(s, NUM_HELPERS + 1);

    WAIT_UNTIL(tox_node_is_finished(alice) && tox_node_is_finished(bob));
}

int main(int argc, char *argv[])
{
    ToxScenario *s = tox_scenario_new(argc, argv, 300000);

    struct Tox_Options *opts = tox_options_new(nullptr);
    tox_options_set_ipv6_enabled(opts, false);
    tox_options_set_local_discovery_enabled(opts, false);

    ToxNode *helpers[NUM_HELPERS];

    for (uint32_t i = 0; i < NUM_HELPERS; ++i) {
        char alias[16];
        snprintf(alias, sizeof(alias), "Helper%u", (unsigned)i);
        helpers[i] = tox_scenario_add_node_ex(s, alias, helper_script, nullptr, 0, opts);

        if (i > 0) {
            tox_node_bootstrap(helpers[i], helpers[0]);
        }
    }

    ToxNode *alice = tox_scenario_add_node_ex(s, "Alice", alice_script, nullptr, 0, opts);
    ToxNode *bob = tox_scenario_add_node_ex(s, "Bob", bob_script, nullptr, 0, opts);
    tox_options_free(opts);

    tox_node_bootstrap(alice, helpers[0]);
    tox_node_bootstrap(bob, helpers[0]);
    tox_node_friend_add(alice, bob);
    tox_node_friend_add(bob, alice);

    const ToxScenarioStatus res = tox_scenario_run(s);

    if (res != TOX_SCENARIO_DONE) {
        tox_scenario_log(s, "Test failed with status %u", res);
        return 1;
    }

    tox_scenario_free(s);
    return 0;
}

#undef RECONNECT_TIMEOUT_MS
#undef NUM_HELPERS

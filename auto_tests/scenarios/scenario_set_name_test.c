#include "framework/framework.h"
#include <stdio.h>
#include <string.h>

#define NICKNAME "Gentoo"

static void alice_script(ToxNode *self, void *ctx)
{
    WAIT_UNTIL(tox_node_is_self_connected(self));
    WAIT_UNTIL(tox_node_is_friend_connected(self, 0));

    tox_node_log(self, "Setting name to %s", NICKNAME);
    Tox *tox = tox_node_get_tox(self);
    ck_assert(tox_self_set_name(tox, (const uint8_t *)NICKNAME, sizeof(NICKNAME), nullptr));
    tox_scenario_barrier_wait(self);

    ck_assert(tox_self_set_name(tox, nullptr, 0, nullptr));
    ck_assert(tox_self_get_name_size(tox) == 0);
    tox_scenario_barrier_wait(self);
}

static void on_clear(const Tox_Event_Friend_Name *event, void *user_data)
{
    ToxNode *self = (ToxNode *)user_data;
    bool *cleared = (bool *)tox_node_get_script_ctx(self);
    ck_assert(tox_event_friend_name_get_friend_number(event) == 0);
    ck_assert(tox_event_friend_name_get_name_length(event) == 0);
    *cleared = true;
}

static void bob_script(ToxNode *self, void *ctx)
{
    WAIT_UNTIL(tox_node_is_self_connected(self));
    WAIT_UNTIL(tox_node_is_friend_connected(self, 0));

    tox_node_log(self, "Waiting for Alice to change name...");
    WAIT_UNTIL(tox_node_friend_name_is(self, 0, (const uint8_t *)NICKNAME, sizeof(NICKNAME)));
    // Only listen for the clear after we have seen the non-empty value.
    tox_dispatch_callback_friend_name(tox_node_get_dispatch(self), on_clear);
    tox_scenario_barrier_wait(self);
    const bool *cleared = (const bool *)ctx;
    WAIT_UNTIL(*cleared);
    Tox_Err_Friend_Query error;
    ck_assert(tox_friend_get_name_size(tox_node_get_tox(self), 0, &error) == 0);
    ck_assert(error == TOX_ERR_FRIEND_QUERY_OK);
    ck_assert(tox_friend_get_name(tox_node_get_tox(self), 0, nullptr, 0, &error));
    ck_assert(error == TOX_ERR_FRIEND_QUERY_OK);
    tox_scenario_barrier_wait(self);
}

int main(int argc, char *argv[])
{
    ToxScenario *s = tox_scenario_new(argc, argv, 60000);

    ToxNode *alice = tox_scenario_add_node(s, "Alice", alice_script, nullptr, 0);
    bool cleared = false;
    ToxNode *bob = tox_scenario_add_node(s, "Bob", bob_script, &cleared, sizeof(cleared));

    tox_node_bootstrap(bob, alice);
    tox_node_friend_add(alice, bob);
    tox_node_friend_add(bob, alice);

    ToxScenarioStatus res = tox_scenario_run(s);
    if (res != TOX_SCENARIO_DONE) {
        tox_scenario_log(s, "Test failed with status %u", res);
        return 1;
    }

    tox_scenario_free(s);
    return 0;
}

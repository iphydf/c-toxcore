#include "framework/framework.h"
#include <stdio.h>
#include <string.h>

#define STATUS_MESSAGE "Installing Gentoo"

static void alice_script(ToxNode *self, void *ctx)
{
    WAIT_UNTIL(tox_node_is_self_connected(self));
    WAIT_UNTIL(tox_node_is_friend_connected(self, 0));

    tox_node_log(self, "Setting status message to %s", STATUS_MESSAGE);
    Tox *tox = tox_node_get_tox(self);
    ck_assert(tox_self_set_status_message(tox, (const uint8_t *)STATUS_MESSAGE, sizeof(STATUS_MESSAGE), nullptr));
    tox_scenario_barrier_wait(self);

    ck_assert(tox_self_set_status_message(tox, nullptr, 0, nullptr));
    ck_assert(tox_self_get_status_message_size(tox) == 0);
    tox_scenario_barrier_wait(self);
}

static void on_clear(const Tox_Event_Friend_Status_Message *event, void *user_data)
{
    ToxNode *self = (ToxNode *)user_data;
    bool *cleared = (bool *)tox_node_get_script_ctx(self);
    ck_assert(tox_event_friend_status_message_get_friend_number(event) == 0);
    ck_assert(tox_event_friend_status_message_get_message_length(event) == 0);
    *cleared = true;
}

static void bob_script(ToxNode *self, void *ctx)
{
    WAIT_UNTIL(tox_node_is_self_connected(self));
    WAIT_UNTIL(tox_node_is_friend_connected(self, 0));

    tox_node_log(self, "Waiting for Alice to change status message...");
    WAIT_UNTIL(tox_node_friend_status_message_is(self, 0, (const uint8_t *)STATUS_MESSAGE, sizeof(STATUS_MESSAGE)));
    // Only listen for the clear after we have seen the non-empty value.
    tox_dispatch_callback_friend_status_message(tox_node_get_dispatch(self), on_clear);
    tox_scenario_barrier_wait(self);
    const bool *cleared = (const bool *)ctx;
    WAIT_UNTIL(*cleared);
    Tox_Err_Friend_Query error;
    ck_assert(tox_friend_get_status_message_size(tox_node_get_tox(self), 0, &error) == 0);
    ck_assert(error == TOX_ERR_FRIEND_QUERY_OK);
    ck_assert(tox_friend_get_status_message(tox_node_get_tox(self), 0, nullptr, 0, &error));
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

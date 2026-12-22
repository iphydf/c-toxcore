#include "framework/framework.h"
#include <stdio.h>

typedef struct {
    uint32_t message_id;
    bool acknowledged;
} AliceState;

static void on_receipt(const Tox_Event_Friend_Read_Receipt *event, void *user_data)
{
    AliceState *state = (AliceState *)tox_node_get_script_ctx((ToxNode *)user_data);
    ck_assert(tox_event_friend_read_receipt_get_friend_number(event) == 0);
    ck_assert(tox_event_friend_read_receipt_get_message_id(event) == state->message_id);
    state->acknowledged = true;
}

static void alice_script(ToxNode *self, void *ctx)
{
    WAIT_UNTIL(tox_node_is_self_connected(self));
    WAIT_UNTIL(tox_node_is_friend_connected(self, 0));
    tox_scenario_barrier_wait(self);

    // Bob will go offline now.
    tox_node_log(self, "Waiting for Bob to time out...");
    WAIT_UNTIL(!tox_node_is_friend_connected(self, 0));
    tox_node_log(self, "Bob timed out as expected.");

    tox_node_log(self, "Waiting for Bob to reconnect...");
    WAIT_UNTIL(tox_node_is_friend_connected(self, 0));
    AliceState *state = (AliceState *)ctx;
    tox_dispatch_callback_friend_read_receipt(tox_node_get_dispatch(self), on_receipt);
    const uint8_t message[] = "Welcome back";
    Tox_Err_Friend_Send_Message error;
    state->message_id = tox_friend_send_message(tox_node_get_tox(self), 0, TOX_MESSAGE_TYPE_NORMAL,
                                               message, sizeof(message) - 1, &error);
    ck_assert(error == TOX_ERR_FRIEND_SEND_MESSAGE_OK);
    WAIT_UNTIL(state->acknowledged);
}

static void bob_script(ToxNode *self, void *ctx)
{
    WAIT_UNTIL(tox_node_is_self_connected(self));
    WAIT_UNTIL(tox_node_is_friend_connected(self, 0));
    tox_scenario_barrier_wait(self);
    tox_node_log(self, "Connected to Alice. Going offline for 40 seconds...");

    tox_node_set_offline(self, true);

    // In our virtual clock, 40 seconds is 40000 / TOX_SCENARIO_TICK_MS ticks.
    for (int i = 0; i < 40000 / TOX_SCENARIO_TICK_MS; ++i) {
        tox_scenario_yield(self);
    }

    tox_node_log(self, "Coming back online.");
    tox_node_set_offline(self, false);

    // Bob hasn't iterated while offline. His old connection may still look live.
    WAIT_FOR_EVENT(TOX_EVENT_TYPE_FRIEND_MESSAGE);
    ck_assert(tox_node_is_friend_connected(self, 0));
}

int main(int argc, char *argv[])
{
    ToxScenario *s = tox_scenario_new(argc, argv, 300000);

    AliceState state = {0};
    ToxNode *alice = tox_scenario_add_node(s, "Alice", alice_script, &state, sizeof(state));
    ToxNode *bob = tox_scenario_add_node(s, "Bob", bob_script, nullptr, 0);

    tox_node_friend_add(alice, bob);
    tox_node_friend_add(bob, alice);

    tox_node_bootstrap(alice, bob);
    tox_node_bootstrap(bob, alice);

    ToxScenarioStatus res = tox_scenario_run(s);
    if (res != TOX_SCENARIO_DONE) {
        tox_scenario_log(s, "Test failed with status %u", res);
        return 1;
    }

    tox_scenario_free(s);
    return 0;
}

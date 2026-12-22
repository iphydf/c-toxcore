#include "framework/framework.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void alice_script(ToxNode *self, void *ctx)
{
    Tox *tox = tox_node_get_tox(self);
    tox_node_wait_for_self_connected(self);
    tox_node_wait_for_friend_connected(self, 0);
    Tox_Public_Key bob_key;
    ck_assert(tox_friend_get_public_key(tox, 0, bob_key, nullptr));
    tox_scenario_barrier_wait(self);
    tox_node_log(self, "Connected to Bob. Deleting Bob now...");

    Tox_Err_Friend_Delete err;
    const bool success = tox_friend_delete(tox, 0, &err);
    ck_assert(success);
    ck_assert(err == TOX_ERR_FRIEND_DELETE_OK);

    tox_node_log(self, "Bob deleted. Bob should see Alice as offline.");

    ck_assert(!tox_friend_exists(tox, 0));
    ck_assert(tox_self_get_friend_list_size(tox) == 0);
    Tox_Err_Friend_By_Public_Key lookup_err;
    ck_assert(tox_friend_by_public_key(tox, bob_key, &lookup_err) == UINT32_MAX);
    ck_assert(lookup_err == TOX_ERR_FRIEND_BY_PUBLIC_KEY_NOT_FOUND);
    ck_assert(!tox_friend_delete(tox, 0, &err));
    ck_assert(err == TOX_ERR_FRIEND_DELETE_FRIEND_NOT_FOUND);

    // Don't add Bob again until he has seen us go offline.
    tox_scenario_barrier_wait(self);
    Tox_Err_Friend_Add add_err;
    const uint32_t number = tox_friend_add_norequest(tox, bob_key, &add_err);
    ck_assert(add_err == TOX_ERR_FRIEND_ADD_OK);
    ck_assert(tox_friend_by_public_key(tox, bob_key, &lookup_err) == number);
    ck_assert(lookup_err == TOX_ERR_FRIEND_BY_PUBLIC_KEY_OK);
    ck_assert(tox_self_get_friend_list_size(tox) == 1);
    tox_node_wait_for_friend_connected(self, number);
    const uint8_t message[] = "Hello again";
    Tox_Err_Friend_Send_Message send_err;
    tox_friend_send_message(tox, number, TOX_MESSAGE_TYPE_NORMAL, message, sizeof(message) - 1, &send_err);
    ck_assert(send_err == TOX_ERR_FRIEND_SEND_MESSAGE_OK);

    ToxNode *bob = tox_scenario_get_node(tox_node_get_scenario(self), 1);
    WAIT_UNTIL(tox_node_is_finished(bob));
}

typedef struct {
    bool alice_went_offline;
    bool alice_connected;
} BobState;

static void on_bob_friend_connection_status(const Tox_Event_Friend_Connection_Status *event, void *user_data)
{
    ToxNode *self = (ToxNode *)user_data;
    BobState *state = (BobState *)tox_node_get_script_ctx(self);

    Tox_Connection status = tox_event_friend_connection_status_get_connection_status(event);
    tox_node_log(self, "Friend connection status changed to %u", status);

    if (status != TOX_CONNECTION_NONE) {
        state->alice_connected = true;
    }

    if (state->alice_connected && status == TOX_CONNECTION_NONE) {
        state->alice_went_offline = true;
    }
}

static void bob_script(ToxNode *self, void *ctx)
{
    const BobState *state = (const BobState *)ctx;
    tox_dispatch_callback_friend_connection_status(tox_node_get_dispatch(self), on_bob_friend_connection_status);

    tox_node_wait_for_self_connected(self);
    WAIT_UNTIL(state->alice_connected);
    tox_node_log(self, "Connected to Alice. Waiting for Alice to delete me...");

    Tox *tox = tox_node_get_tox(self);
    Tox_Public_Key alice_key;
    ck_assert(tox_friend_get_public_key(tox, 0, alice_key, nullptr));
    tox_scenario_barrier_wait(self);
    WAIT_UNTIL(state->alice_went_offline);
    ck_assert(tox_friend_by_public_key(tox, alice_key, nullptr) == 0);
    ck_assert(tox_friend_get_connection_status(tox, 0, nullptr) == TOX_CONNECTION_NONE);
    tox_node_log(self, "Alice went offline as expected!");
    tox_scenario_barrier_wait(self);
    tox_node_wait_for_friend_connected(self, 0);
    WAIT_FOR_EVENT(TOX_EVENT_TYPE_FRIEND_MESSAGE);
}

int main(int argc, char *argv[])
{
    ToxScenario *s = tox_scenario_new(argc, argv, 60000);

    BobState bob_state = {false, false};

    tox_scenario_add_node(s, "Alice", alice_script, nullptr, 0);
    tox_scenario_add_node(s, "Bob", bob_script, &bob_state, sizeof(BobState));

    ToxNode *alice = tox_scenario_get_node(s, 0);
    ToxNode *bob = tox_scenario_get_node(s, 1);

    tox_node_bootstrap(alice, bob);
    tox_node_friend_add(alice, bob);
    tox_node_friend_add(bob, alice);

    ToxScenarioStatus res = tox_scenario_run(s);
    if (res != TOX_SCENARIO_DONE) {
        fprintf(stderr, "Scenario failed with status %u\n", res);
        return 1;
    }

    tox_scenario_free(s);
    return 0;
}

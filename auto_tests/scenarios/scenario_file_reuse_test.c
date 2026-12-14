#include "framework/framework.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Test that a new transfer gets a new serial even when its file number and id
// are those of an earlier transfer. Alice sends one avatar twice and Bob
// cancels the first.

typedef struct {
    bool cancelled;
} AliceState;

typedef struct {
    uint32_t transfers;
    uint32_t file_number;
    Tox_File_Serial serial;
} BobState;

static const uint8_t avatar_hash[TOX_FILE_ID_LENGTH] = {1, 2, 3, 4};

static void on_file_recv_control(const Tox_Event_File_Recv_Control *event, void *user_data)
{
    ToxNode *self = (ToxNode *)user_data;
    AliceState *state = (AliceState *)tox_node_get_script_ctx(self);

    if (tox_event_file_recv_control_get_control(event) == TOX_FILE_CONTROL_CANCEL) {
        state->cancelled = true;
    }
}

static void alice_script(ToxNode *self, void *ctx)
{
    AliceState *state = (AliceState *)ctx;
    tox_events_callback_file_recv_control(tox_node_get_dispatch(self), on_file_recv_control);

    tox_node_wait_for_self_connected(self);
    tox_node_wait_for_friend_connected(self, 0);

    Tox *tox = tox_node_get_tox(self);
    tox_file_send(tox, 0, TOX_FILE_KIND_AVATAR, 1000, avatar_hash, (const uint8_t *)"avatar.png", 10, nullptr);
    WAIT_UNTIL(state->cancelled);
    tox_file_send(tox, 0, TOX_FILE_KIND_AVATAR, 1000, avatar_hash, (const uint8_t *)"avatar.png", 10, nullptr);

    ToxNode *bob = tox_scenario_get_node(tox_node_get_scenario(self), 1);
    WAIT_UNTIL(tox_node_is_finished(bob));
}

static void on_file_recv(const Tox_Event_File_Recv *event, void *user_data)
{
    ToxNode *self = (ToxNode *)user_data;
    BobState *state = (BobState *)tox_node_get_script_ctx(self);
    const uint32_t file_number = tox_event_file_recv_get_file_number(event);
    const uint32_t friend_number = tox_event_file_recv_get_friend_number(event);
    const Tox_File_Serial serial = tox_event_file_recv_get_file_serial(event);
    ck_assert(serial == tox_file_get_serial(tox_node_get_tox(self), friend_number, file_number, nullptr));

    if (state->transfers == 0) {
        state->file_number = file_number;
        state->serial = serial;
        tox_file_control(tox_node_get_tox(self), friend_number, file_number, TOX_FILE_CONTROL_CANCEL, nullptr);
    } else {
        // A handle of the first transfer must not reach this one.
        ck_assert(file_number == state->file_number);
        ck_assert(serial != state->serial);
    }

    ++state->transfers;
}

static void bob_script(ToxNode *self, void *ctx)
{
    BobState *state = (BobState *)ctx;
    tox_events_callback_file_recv(tox_node_get_dispatch(self), on_file_recv);

    tox_node_wait_for_self_connected(self);
    tox_node_wait_for_friend_connected(self, 0);

    WAIT_UNTIL(state->transfers == 2);
    tox_node_log(self, "The second transfer has a serial of its own.");
}

int main(int argc, char *argv[])
{
    ToxScenario *s = tox_scenario_new(argc, argv, 60000);

    AliceState alice_state = {false};
    BobState bob_state = {0, 0, 0};

    tox_scenario_add_node(s, "Alice", alice_script, &alice_state, sizeof(AliceState));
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

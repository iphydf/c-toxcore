#include "framework/framework.h"
#include "../../toxav/toxav.h"
#include <stdio.h>

typedef struct {
    bool incoming;
    uint32_t state;
} CallState;

static void on_call(ToxAV *av, uint32_t friend_number, bool audio_enabled, bool video_enabled, void *user_data)
{
    const ToxNode *self = (const ToxNode *)user_data;
    CallState *state = (CallState *)tox_node_get_script_ctx(self);
    state->incoming = true;
}

static void on_call_state(ToxAV *av, uint32_t friend_number, uint32_t call_state, void *user_data)
{
    const ToxNode *self = (const ToxNode *)user_data;
    CallState *state = (CallState *)tox_node_get_script_ctx(self);
    state->state = call_state;
}

static ToxAV *start_av(ToxNode *self)
{
    Toxav_Err_New av_err;
    ToxAV *av = toxav_new(tox_node_get_tox(self), &av_err);
    ck_assert(av_err == TOXAV_ERR_NEW_OK);
    toxav_callback_call(av, on_call, self);
    toxav_callback_call_state(av, on_call_state, self);

    tox_node_wait_for_self_connected(self);
    tox_node_wait_for_friend_connected(self, 0);
    // Wait for the other node, because Alice deletes Bob right after her call.
    tox_scenario_barrier_wait(self);
    return av;
}

static void alice_script(ToxNode *self, void *ctx)
{
    const CallState *state = (const CallState *)ctx;
    ToxAV *av = start_av(self);

    const ToxNode *bob = tox_scenario_get_node(tox_node_get_scenario(self), 1);
    const CallState *bob_state = (const CallState *)tox_node_get_peer_ctx(bob);

    Toxav_Err_Call call_err;
    toxav_call(av, 0, 48, 0, &call_err);
    ck_assert(call_err == TOXAV_ERR_CALL_OK);
    WAIT_UNTIL(bob_state->incoming);

    // Deleting the friend ends the call.
    ck_assert(tox_friend_delete(tox_node_get_tox(self), 0, nullptr));
    ck_assert(state->state == TOXAV_FRIEND_CALL_STATE_ERROR);

    toxav_kill(av);
}

static void bob_script(ToxNode *self, void *ctx)
{
    const CallState *state = (const CallState *)ctx;
    ToxAV *av = start_av(self);

    // It ends for the deleted friend, too.
    WAIT_UNTIL(state->state != 0);
    ck_assert(state->state == TOXAV_FRIEND_CALL_STATE_ERROR);

    toxav_kill(av);
}

int main(int argc, char *argv[])
{
    ToxScenario *s = tox_scenario_new(argc, argv, 120000);
    CallState alice_state = {false};
    CallState bob_state = {false};

    ToxNode *alice = tox_scenario_add_node(s, "Alice", alice_script, &alice_state, sizeof(CallState));
    ToxNode *bob = tox_scenario_add_node(s, "Bob", bob_script, &bob_state, sizeof(CallState));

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

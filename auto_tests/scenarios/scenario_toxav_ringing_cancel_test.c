#include "framework/framework.h"
#include "../../toxav/toxav.h"
#include <pthread.h>
#include <stdio.h>

#define NUM_CALLS 200

typedef struct {
    uint32_t incoming;
    uint32_t ended;
} BobState;

typedef struct {
    ToxAV *av;
    void (*iterate)(ToxAV *av);
    pthread_mutex_t *mutex;
    const bool *stop;
} AvThread;

static void on_call(ToxAV *av, uint32_t friend_number, bool audio_enabled, bool video_enabled, void *user_data)
{
    ToxNode *self = (ToxNode *)user_data;
    BobState *state = (BobState *)tox_node_get_script_ctx(self);
    ++state->incoming;
}

static void on_call_state(ToxAV *av, uint32_t friend_number, uint32_t call_state, void *user_data)
{
    ToxNode *self = (ToxNode *)user_data;
    BobState *state = (BobState *)tox_node_get_script_ctx(self);
    ck_assert(call_state == TOXAV_FRIEND_CALL_STATE_FINISHED);
    ++state->ended;
}

static void *iterate_av(void *arg)
{
    AvThread *thread = (AvThread *)arg;

    // Don't sleep between iterations. That makes it likely that a call ends during one.
    while (true) {
        thread->iterate(thread->av);

        pthread_mutex_lock(thread->mutex);
        const bool stop = *thread->stop;
        pthread_mutex_unlock(thread->mutex);

        if (stop) {
            return nullptr;
        }
    }
}

static void alice_script(ToxNode *self, void *ctx)
{
    Toxav_Err_New av_err;
    ToxAV *av = toxav_new(tox_node_get_tox(self), &av_err);
    ck_assert(av_err == TOXAV_ERR_NEW_OK);

    tox_node_wait_for_self_connected(self);
    tox_node_wait_for_friend_connected(self, 0);

    const ToxNode *bob = tox_scenario_get_node(tox_node_get_scenario(self), 1);
    const BobState *bob_state = (const BobState *)tox_node_get_peer_ctx(bob);

    for (uint32_t call = 1; call <= NUM_CALLS; ++call) {
        Toxav_Err_Call call_err;
        toxav_call(av, 0, 48, 0, &call_err);
        ck_assert(call_err == TOXAV_ERR_CALL_OK);
        WAIT_UNTIL(bob_state->incoming == call);

        // Bob doesn't answer.
        Toxav_Err_Call_Control control_err;
        toxav_call_control(av, 0, TOXAV_CALL_CONTROL_CANCEL, &control_err);
        ck_assert(control_err == TOXAV_ERR_CALL_CONTROL_OK);
        WAIT_UNTIL(bob_state->ended == call);
    }

    toxav_kill(av);
}

static void bob_script(ToxNode *self, void *ctx)
{
    const BobState *state = (const BobState *)ctx;
    Toxav_Err_New av_err;
    ToxAV *av = toxav_new(tox_node_get_tox(self), &av_err);
    ck_assert(av_err == TOXAV_ERR_NEW_OK);
    toxav_callback_call(av, on_call, self);
    toxav_callback_call_state(av, on_call_state, self);

    tox_node_wait_for_self_connected(self);
    tox_node_wait_for_friend_connected(self, 0);

    pthread_mutex_t mutex;
    pthread_mutex_init(&mutex, nullptr);
    bool stop = false;
    AvThread audio = {av, toxav_audio_iterate, &mutex, &stop};
    AvThread video = {av, toxav_video_iterate, &mutex, &stop};
    pthread_t audio_thread;
    pthread_t video_thread;
    ck_assert(pthread_create(&audio_thread, nullptr, iterate_av, &audio) == 0);
    ck_assert(pthread_create(&video_thread, nullptr, iterate_av, &video) == 0);

    WAIT_UNTIL(state->ended == NUM_CALLS);

    pthread_mutex_lock(&mutex);
    stop = true;
    pthread_mutex_unlock(&mutex);
    pthread_join(audio_thread, nullptr);
    pthread_join(video_thread, nullptr);
    pthread_mutex_destroy(&mutex);

    ck_assert(state->ended == NUM_CALLS);
    toxav_kill(av);
}

int main(int argc, char *argv[])
{
    ToxScenario *s = tox_scenario_new(argc, argv, 120000);
    BobState bob_state = {0};

    ToxNode *alice = tox_scenario_add_node(s, "Alice", alice_script, nullptr, 0);
    ToxNode *bob = tox_scenario_add_node(s, "Bob", bob_script, &bob_state, sizeof(BobState));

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

#undef NUM_CALLS

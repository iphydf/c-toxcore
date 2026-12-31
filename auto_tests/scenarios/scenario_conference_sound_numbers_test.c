// Lossy numbers in a conference only advance the window within a rate budget.
#include "framework/framework.h"
#include "../../toxav/toxav.h"
#include <stdio.h>
#include <string.h>

typedef enum {
    CASE_REPEAT_AFTER_JUMPS,
    CASE_WRAP_PAST_MAX,
    CASE_OUT_OF_ORDER_AND_DUPES,
    CASE_SILENT_GAPS,
    CASE_RESTARTS,
} TestCase;

typedef struct {
    TestCase test_case;
    uint32_t peers;
    uint32_t audio_frames;
    uint32_t barrier_seen;
} State;

static void on_audio(void *tox, uint32_t conference_number, uint32_t peer_number,
                     const int16_t *pcm, unsigned int samples, uint8_t channels,
                     uint32_t sample_rate, void *user_data)
{
    (void)tox;
    (void)conference_number;
    (void)peer_number;
    (void)pcm;
    (void)channels;
    (void)sample_rate;
    ToxNode *self = (ToxNode *)user_data;
    State *state = (State *)tox_node_get_script_ctx(self);

    if (samples > 0) {
        ++state->audio_frames;
    }
}

static void on_conference_invite(const Tox_Event_Conference_Invite *event, void *user_data)
{
    ToxNode *self = (ToxNode *)user_data;
    const uint32_t conf = toxav_join_av_groupchat(
                              tox_node_get_tox(self),
                              tox_event_conference_invite_get_friend_number(event),
                              tox_event_conference_invite_get_cookie(event),
                              tox_event_conference_invite_get_cookie_length(event),
                              on_audio, self);
    ck_assert(conf != UINT32_MAX);
}

static void on_peer_list_changed(const Tox_Event_Conference_Peer_List_Changed *event, void *user_data)
{
    ToxNode *self = (ToxNode *)user_data;
    State *state = (State *)tox_node_get_script_ctx(self);
    state->peers = tox_conference_peer_count(tox_node_get_tox(self),
        tox_event_conference_peer_list_changed_get_conference_number(event), nullptr);
}

static void on_lossless_packet(const Tox_Event_Friend_Lossless_Packet *event, void *user_data)
{
    ToxNode *self = (ToxNode *)user_data;
    State *state = (State *)tox_node_get_script_ctx(self);
    const uint8_t *data = tox_event_friend_lossless_packet_get_data(event);
    const uint32_t len = tox_event_friend_lossless_packet_get_data_length(event);

    if (len == 5 && memcmp(data, "\xa0" "sync", 5) == 0) {
        ++state->barrier_seen;
    }
}

// Send one conference audio packet with an explicit lossy message number and
// jitter-buffer sequence number.
static void send_audio_packet(ToxNode *self, uint16_t message_number, uint16_t audio_seq)
{
    // Minimal valid Opus frame (20 ms mono silence at 48 kHz).
    static const uint8_t opus_silence[3] = {0xf8, 0xff, 0xfe};
    uint8_t packet[1 + sizeof(uint16_t) * 3 + 1 + sizeof(uint16_t) + sizeof(opus_silence)];
    packet[0] = 199;  // PACKET_ID_LOSSY_CONFERENCE
    // Alice is in one conference (0); the founder Bob is peer 0.
    packet[1] = 0;
    packet[2] = 0;
    packet[3] = 0;
    packet[4] = 0;
    packet[5] = (uint8_t)(message_number >> 8);
    packet[6] = (uint8_t)message_number;
    packet[7] = 192;  // GROUP_AUDIO_PACKET_ID
    packet[8] = (uint8_t)(audio_seq >> 8);
    packet[9] = (uint8_t)audio_seq;
    memcpy(packet + 10, opus_silence, sizeof(opus_silence));
    ck_assert(tox_friend_send_lossy_packet(tox_node_get_tox(self), 0, packet, sizeof(packet), nullptr));
}

static void sync_with_alice(ToxNode *self, const State *alice_view, uint32_t *barriers)
{
    // Wait one tick so preceding lossy packets are delivered before the barrier.
    tox_scenario_yield(self);
    ck_assert(tox_friend_send_lossless_packet(
                  tox_node_get_tox(self), 0, (const uint8_t *)"\xa0" "sync", 5, nullptr));
    ++(*barriers);
    WAIT_UNTIL(alice_view->barrier_seen >= *barriers);
}

static void wait_ticks(ToxNode *self, uint32_t ticks)
{
    for (uint32_t i = 0; i < ticks; ++i) {
        tox_scenario_yield(self);
    }
}

static void alice_script(ToxNode *self, void *ctx)
{
    const State *state = (const State *)ctx;
    tox_dispatch_callback_conference_invite(tox_node_get_dispatch(self), on_conference_invite);
    tox_dispatch_callback_conference_peer_list_changed(tox_node_get_dispatch(self), on_peer_list_changed);
    tox_dispatch_callback_friend_lossless_packet(tox_node_get_dispatch(self), on_lossless_packet);

    const ToxNode *bob = tox_scenario_get_node(tox_node_get_scenario(self), 1);
    WAIT_UNTIL(tox_node_is_finished(bob));
    (void)state;
}

static void bob_script(ToxNode *self, void *ctx)
{
    const State *state = (const State *)ctx;
    Tox *tox = tox_node_get_tox(self);
    WAIT_UNTIL(tox_node_is_friend_connected(self, 0));

    const uint32_t conference = toxav_add_av_groupchat(tox, on_audio, self);
    ck_assert(conference != UINT32_MAX);
    ck_assert(tox_conference_invite(tox, 0, conference, nullptr));

    const ToxNode *alice = tox_scenario_get_node(tox_node_get_scenario(self), 0);
    const State *alice_view = (const State *)tox_node_get_peer_ctx(alice);
    WAIT_UNTIL(alice_view->peers == 2);

    uint32_t barriers = 0;
    uint16_t audio_seq = 0;

    switch (state->test_case) {
        case CASE_REPEAT_AFTER_JUMPS: {
            // Three numbers spaced a third of the 16-bit range apart, repeated.
            const uint16_t cycle[3] = {0, 0x5555, 0xaaaa};

            for (uint32_t round = 0; round < 3; ++round) {
                for (uint32_t i = 0; i < 3; ++i) {
                    send_audio_packet(self, cycle[i], audio_seq++);
                }
            }

            sync_with_alice(self, alice_view, &barriers);
            // Only the first packet and the first jump fit in the initial budget;
            // the repeated 0 must not be taken a second time.
            ck_assert_uint_eq(alice_view->audio_frames, 2);

            // Dropped packets must not have moved the window or spent budget:
            // an unseen in-window number is still taken once at no cost, and a
            // jump of 10,000 still fits in the remaining budget (32,768 - 21,845).
            // Continue audio_seq from 2 so the jitter buffer emits no PLC frames.
            send_audio_packet(self, (uint16_t)(0x5555 - 1), 2);
            send_audio_packet(self, (uint16_t)(0x5555 - 1), 3);
            send_audio_packet(self, (uint16_t)(0x5555 + 10000), 3);
            sync_with_alice(self, alice_view, &barriers);
            ck_assert_uint_eq(alice_view->audio_frames, 4);
            break;
        }

        case CASE_WRAP_PAST_MAX: {
            // Continuous sound starting near 65,535 and wrapping past 0.
            // 1,000 packets at 4 per 50 ms tick (80/s) crosses 65,535 -> 0 cleanly.
            uint16_t num = 65000;

            for (uint32_t i = 0; i < 1000; ++i) {
                send_audio_packet(self, num++, audio_seq++);

                if (i % 4 == 3) {
                    tox_scenario_yield(self);
                }
            }

            sync_with_alice(self, alice_view, &barriers);
            ck_assert_uint_eq(alice_view->audio_frames, 1000);
            break;
        }

        case CASE_OUT_OF_ORDER_AND_DUPES: {
            const uint16_t seq[4] = {10, 9, 12, 11};

            for (uint32_t i = 0; i < 4; ++i) {
                send_audio_packet(self, seq[i], audio_seq++);
            }

            sync_with_alice(self, alice_view, &barriers);
            ck_assert_uint_eq(alice_view->audio_frames, 4);

            // Repeat all four: none should be taken again.
            for (uint32_t i = 0; i < 4; ++i) {
                send_audio_packet(self, seq[i], (uint16_t)(audio_seq + i));
            }

            sync_with_alice(self, alice_view, &barriers);
            ck_assert_uint_eq(alice_view->audio_frames, 4);

            // Next unseen number still arrives immediately.
            send_audio_packet(self, 13, audio_seq++);
            sync_with_alice(self, alice_view, &barriers);
            ck_assert_uint_eq(alice_view->audio_frames, 5);
            break;
        }

        case CASE_SILENT_GAPS: {
            uint16_t num = 100;
            send_audio_packet(self, num, audio_seq++);
            sync_with_alice(self, alice_view, &barriers);
            ck_assert_uint_eq(alice_view->audio_frames, 1);

            // Jump ahead by 30,000 right away (fits in initial 32,768 budget),
            // wait 10 s (regaining 10,000), then jump another 12,000 (total
            // 42,000 > 32,768, verifying the budget refills during silence).
            num = (uint16_t)(num + 30000);
            send_audio_packet(self, num, audio_seq++);
            sync_with_alice(self, alice_view, &barriers);
            ck_assert_uint_eq(alice_view->audio_frames, 2);

            wait_ticks(self, 10 * (1000 / TOX_SCENARIO_TICK_MS));
            num = (uint16_t)(num + 12000);
            send_audio_packet(self, num, audio_seq++);
            sync_with_alice(self, alice_view, &barriers);
            ck_assert_uint_eq(alice_view->audio_frames, 3);
            break;
        }

        case CASE_RESTARTS: {
            // Right after meeting (clock near start of scenario), the peer jumps
            // by 8,192 three times in a row without waiting.
            uint16_t num = 100;
            send_audio_packet(self, num, audio_seq++);

            for (uint32_t r = 0; r < 3; ++r) {
                num = (uint16_t)(num + 8192);
                send_audio_packet(self, num, audio_seq++);
            }

            sync_with_alice(self, alice_view, &barriers);
            ck_assert_uint_eq(alice_view->audio_frames, 4);
            break;
        }
    }
}

static int run_case(int argc, char *argv[], TestCase test_case, uint64_t timeout_ms)
{
    ToxScenario *s = tox_scenario_new(argc, argv, timeout_ms);
    State s1 = {test_case, 0, 0, 0};
    State s2 = {test_case, 0, 0, 0};

    ToxNode *alice = tox_scenario_add_node(s, "Alice", alice_script, &s1, sizeof(State));
    ToxNode *bob = tox_scenario_add_node(s, "Bob", bob_script, &s2, sizeof(State));

    tox_node_friend_add(bob, alice);
    tox_node_friend_add(alice, bob);
    tox_node_bootstrap(bob, alice);

    const ToxScenarioStatus res = tox_scenario_run(s);
    if (res != TOX_SCENARIO_DONE) {
        tox_scenario_log(s, "Case %d failed with status %u", (int)test_case, res);
        tox_scenario_free(s);
        return 1;
    }

    tox_scenario_free(s);
    return 0;
}

int main(int argc, char *argv[])
{
    if (run_case(argc, argv, CASE_REPEAT_AFTER_JUMPS, 60000) != 0) {
        return 1;
    }

    if (run_case(argc, argv, CASE_WRAP_PAST_MAX, 120000) != 0) {
        return 1;
    }

    if (run_case(argc, argv, CASE_OUT_OF_ORDER_AND_DUPES, 60000) != 0) {
        return 1;
    }

    if (run_case(argc, argv, CASE_SILENT_GAPS, 60000) != 0) {
        return 1;
    }

    if (run_case(argc, argv, CASE_RESTARTS, 60000) != 0) {
        return 1;
    }

    return 0;
}

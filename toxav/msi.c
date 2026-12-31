/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013-2015 Tox project.
 */
#include "msi.h"

#include <assert.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "../toxcore/ccompat.h"
#include "../toxcore/logger.h"
#include "../toxcore/util.h"

#define MSI_MAXMSG_SIZE 256

/**
 * Protocol:
 *
 * `|id [1 byte]| |size [1 byte]| |data [$size bytes]| |...{repeat}| |0 {end byte}|`
 */

typedef enum MSIHeaderID {
    ID_REQUEST = 1,
    ID_ERROR,
    ID_CAPABILITIES,
} MSIHeaderID;

typedef enum MSIRequest {
    REQU_INIT,
    REQU_PUSH,
    REQU_POP,
} MSIRequest;

typedef struct MSIHeaderRequest {
    MSIRequest value;
    bool exists;
} MSIHeaderRequest;

typedef struct MSIHeaderError {
    MSIError value;
    bool exists;
} MSIHeaderError;

typedef struct MSIHeaderCapabilities {
    uint8_t value;
    bool exists;
} MSIHeaderCapabilities;

typedef struct MSIMessage {
    MSIHeaderRequest      request;
    MSIHeaderError        error;
    MSIHeaderCapabilities capabilities;
} MSIMessage;

static void msg_init(MSIMessage *_Nonnull dest, MSIRequest request);
static void kill_call(const Logger *_Nonnull log, MSISession *_Nonnull session, MSICall *_Nonnull call);
static void end_call(const Logger *_Nonnull log, MSISession *_Nonnull session, uint32_t friend_number, MSICallbackID cb);
static int msg_parse_in(const Logger *_Nonnull log, MSIMessage *_Nonnull dest, const uint8_t *_Nonnull data, uint16_t length);
static int send_message(const Logger *_Nonnull log, MSISession *_Nonnull session, uint32_t friend_number, const MSIMessage *_Nonnull msg);
static int send_capabilities(const Logger *_Nonnull log, MSISession *_Nonnull session, uint32_t friend_number, uint8_t capabilities);
static int send_error(const Logger *_Nonnull log, MSISession *_Nonnull session, uint32_t friend_number, MSIError error);
static MSICall *_Nullable get_call(MSISession *_Nonnull session, uint32_t friend_number);
static MSICall *_Nullable new_call(MSISession *_Nonnull session, uint32_t friend_number);
static bool invoke_callback(const Logger *_Nonnull log, MSICall *_Nonnull call, MSICallbackID cb);
static void handle_init(const Logger *_Nonnull log, MSISession *_Nonnull session, MSICall *_Nonnull call, const MSIMessage *_Nonnull msg);
static void handle_push(const Logger *_Nonnull log, MSISession *_Nonnull session, MSICall *_Nonnull call, const MSIMessage *_Nonnull msg);
static void handle_pop(const Logger *_Nonnull log, MSISession *_Nonnull session, MSICall *_Nonnull call, const MSIMessage *_Nonnull msg);

/*
 * Public functions
 */

MSISession *msi_new(const Logger *log, msi_send_packet_cb *send_packet, void *send_packet_user_data,
                    const MSICallbacks *callbacks, void *user_data)
{
    MSISession *retu = (MSISession *)calloc(1, sizeof(MSISession));

    if (retu == nullptr) {
        LOGGER_ERROR(log, "Allocation failed! Program might misbehave!");
        return nullptr;
    }

    if (create_recursive_mutex(retu->mutex) != 0) {
        LOGGER_ERROR(log, "Failed to init mutex! Program might misbehave");
        free(retu);
        return nullptr;
    }

    retu->send_packet = send_packet;
    retu->send_packet_user_data = send_packet_user_data;
    retu->user_data = user_data;

    retu->invite_callback = callbacks->invite;
    retu->start_callback = callbacks->start;
    retu->end_callback = callbacks->end;
    retu->error_callback = callbacks->error;
    retu->peertimeout_callback = callbacks->peertimeout;
    retu->capabilities_callback = callbacks->capabilities;

    LOGGER_DEBUG(log, "New msi session: %p ", (void *)retu);
    return retu;
}

int msi_kill(const Logger *log, MSISession *session)
{
    if (session == nullptr) {
        LOGGER_ERROR(log, "Tried to terminate non-existing session");
        return -1;
    }

    if (pthread_mutex_trylock(session->mutex) != 0) {
        LOGGER_ERROR(log, "Failed to acquire lock on msi mutex");
        return -1;
    }

    MSIMessage msg;
    msg_init(&msg, REQU_POP);

    while (session->calls != nullptr) {
        MSICall *call = session->calls;
        send_message(log, session, call->friend_number, &msg);
        kill_call(log, session, call);
    }

    pthread_mutex_unlock(session->mutex);
    pthread_mutex_destroy(session->mutex);

    LOGGER_DEBUG(log, "Terminated session: %p", (void *)session);
    free(session);
    return 0;
}

void msi_call_timeout(MSISession *session, const Logger *log, uint32_t friend_number)
{
    if (session == nullptr) {
        return;
    }

    pthread_mutex_lock(session->mutex);
    end_call(log, session, friend_number, MSI_ON_PEERTIMEOUT);
    pthread_mutex_unlock(session->mutex);
}

int msi_invite(const Logger *log, MSISession *session, uint32_t friend_number, uint8_t capabilities)
{
    LOGGER_DEBUG(log, "msi_invite:session:%p", (void *)session);

    if (session == nullptr) {
        return -1;
    }

    LOGGER_DEBUG(log, "Session: %p Inviting friend: %u", (void *)session, friend_number);

    if (pthread_mutex_trylock(session->mutex) != 0) {
        LOGGER_ERROR(log, "Failed to acquire lock on msi mutex");
        return -1;
    }

    if (get_call(session, friend_number) != nullptr) {
        LOGGER_ERROR(log, "Already in a call");
        pthread_mutex_unlock(session->mutex);
        return -1;
    }

    MSIMessage msg;
    msg_init(&msg, REQU_INIT);

    msg.capabilities.exists = true;
    msg.capabilities.value = capabilities;

    // Nothing resends it, so a call the friend won't hear of is no call.
    if (send_message(log, session, friend_number, &msg) != 0) {
        LOGGER_WARNING(log, "Failed to send the invite to friend %u", friend_number);
        pthread_mutex_unlock(session->mutex);
        return -1;
    }

    MSICall *call = new_call(session, friend_number);

    if (call == nullptr) {
        // The friend stops ringing.
        msg_init(&msg, REQU_POP);
        send_message(log, session, friend_number, &msg);
        pthread_mutex_unlock(session->mutex);
        return -1;
    }

    call->self_capabilities = capabilities;
    call->state = MSI_CALL_REQUESTING;

    LOGGER_DEBUG(log, "Invite sent");
    pthread_mutex_unlock(session->mutex);
    return 0;
}

int msi_hangup(const Logger *log, MSISession *session, uint32_t friend_number)
{
    LOGGER_DEBUG(log, "Session: %p Hanging up call with friend: %u", (void *)session, friend_number);

    if (pthread_mutex_trylock(session->mutex) != 0) {
        LOGGER_ERROR(log, "Failed to acquire lock on msi mutex");
        return -1;
    }

    MSICall *call = get_call(session, friend_number);

    if (call == nullptr || call->state == MSI_CALL_INACTIVE) {
        LOGGER_ERROR(log, "Call is in invalid state!");
        pthread_mutex_unlock(session->mutex);
        return -1;
    }

    MSIMessage msg;
    msg_init(&msg, REQU_POP);

    // Nothing resends it, so a call the friend won't hear ended goes on.
    if (send_message(log, session, friend_number, &msg) != 0) {
        LOGGER_WARNING(log, "Failed to send the hangup to friend %u", friend_number);
        pthread_mutex_unlock(session->mutex);
        return -1;
    }

    kill_call(log, session, call);
    pthread_mutex_unlock(session->mutex);
    return 0;
}

int msi_answer(const Logger *log, MSISession *session, uint32_t friend_number, uint8_t capabilities)
{
    LOGGER_DEBUG(log, "Session: %p Answering call from: %u", (void *)session, friend_number);

    if (pthread_mutex_trylock(session->mutex) != 0) {
        LOGGER_ERROR(log, "Failed to acquire lock on msi mutex");
        return -1;
    }

    MSICall *call = get_call(session, friend_number);

    if (call == nullptr || call->state != MSI_CALL_REQUESTED) {
        /* Though sending in invalid state will not cause anything weird
         * Its better to not do it like a maniac */
        LOGGER_ERROR(log, "Call is in invalid state!");
        pthread_mutex_unlock(session->mutex);
        return -1;
    }

    // Nothing resends it, so a call the friend won't hear answered still rings.
    if (send_capabilities(log, session, friend_number, capabilities) != 0) {
        LOGGER_WARNING(log, "Failed to send the answer to friend %u", friend_number);
        pthread_mutex_unlock(session->mutex);
        return -1;
    }

    call->self_capabilities = capabilities;
    call->state = MSI_CALL_ACTIVE;
    pthread_mutex_unlock(session->mutex);

    return 0;
}

int msi_change_capabilities(const Logger *log, MSISession *session, uint32_t friend_number, uint8_t capabilities)
{
    LOGGER_DEBUG(log, "Session: %p Trying to change capabilities to friend %u", (void *)session, friend_number);

    if (pthread_mutex_trylock(session->mutex) != 0) {
        LOGGER_ERROR(log, "Failed to acquire lock on msi mutex");
        return -1;
    }

    MSICall *call = get_call(session, friend_number);

    if (call == nullptr || call->state != MSI_CALL_ACTIVE) {
        LOGGER_ERROR(log, "Call is in invalid state!");
        pthread_mutex_unlock(session->mutex);
        return -1;
    }

    // Nothing resends it, so one the friend won't hear of is no change.
    if (send_capabilities(log, session, friend_number, capabilities) != 0) {
        LOGGER_WARNING(log, "Failed to send capabilities to friend %u", friend_number);
        pthread_mutex_unlock(session->mutex);
        return -1;
    }

    call->self_capabilities = capabilities;

    pthread_mutex_unlock(session->mutex);
    return 0;
}

/**
 * Private functions
 */
static void msg_init(MSIMessage *dest, MSIRequest request)
{
    memset(dest, 0, sizeof(*dest));
    dest->request.exists = true;
    dest->request.value = request;
}

/** Size of a header. It has an id, the size of the value and the value itself. All values are 1 byte. */
#define MSI_HEADER_SIZE 3

/** Set the field of the message that the header is for. */
static bool msg_set_field(const Logger *_Nonnull log, MSIMessage *_Nonnull dest, uint8_t id, uint8_t value)
{
    switch (id) {
        case ID_REQUEST: {
            if (value > REQU_POP) {
                LOGGER_ERROR(log, "Invalid request: %u", value);
                return false;
            }

            dest->request.value = (MSIRequest)value;
            dest->request.exists = true;
            return true;
        }

        case ID_ERROR: {
            if (value > MSI_E_UNDISCLOSED) {
                LOGGER_ERROR(log, "Invalid error: %u", value);
                return false;
            }

            dest->error.value = (MSIError)value;
            dest->error.exists = true;
            return true;
        }

        case ID_CAPABILITIES: {
            /* Ignore bits that aren't capabilities. They would turn into other call states. */
            dest->capabilities.value = value & (MSI_CAP_S_AUDIO | MSI_CAP_S_VIDEO | MSI_CAP_R_AUDIO | MSI_CAP_R_VIDEO);
            dest->capabilities.exists = true;
            return true;
        }

        default: {
            LOGGER_ERROR(log, "Invalid id byte: %u", id);
            return false;
        }
    }
}

static int msg_parse_in(const Logger *log, MSIMessage *dest, const uint8_t *data, uint16_t length)
{
    /* Parse raw data received from socket into MSIMessage struct */
    assert(dest != nullptr);

    if (length == 0 || data[length - 1] != 0) { /* End byte must have value 0 */
        LOGGER_ERROR(log, "Invalid end byte");
        return -1;
    }

    memset(dest, 0, sizeof(*dest));

    uint16_t pos = 0;

    while (data[pos] != 0) {/* until end byte is hit */
        /* The end byte comes after the header. */
        if (length - pos < MSI_HEADER_SIZE + 1) {
            LOGGER_ERROR(log, "Read over length!");
            return -1;
        }

        if (data[pos + 1] != 1) {
            LOGGER_ERROR(log, "Invalid data size!");
            return -1;
        }

        if (!msg_set_field(log, dest, data[pos], data[pos + 2])) {
            return -1;
        }

        pos += MSI_HEADER_SIZE;
    }

    if (!dest->request.exists) {
        LOGGER_ERROR(log, "Invalid request field!");
        return -1;
    }

    return 0;
}

/** Write a header for sending. */
static void msg_pack_header(uint8_t dest[_Nonnull MSI_HEADER_SIZE], MSIHeaderID id, uint8_t value)
{
    dest[0] = id;
    dest[1] = 1;
    dest[2] = value;
}

static int send_message(const Logger *log, MSISession *session, uint32_t friend_number, const MSIMessage *msg)
{
    /* Parse and send message */
    uint8_t parsed[MSI_MAXMSG_SIZE];

    uint16_t size = 0;

    if (!msg->request.exists) {
        LOGGER_DEBUG(log, "Must have request field");
        return -1;
    }

    msg_pack_header(&parsed[size], ID_REQUEST, (uint8_t)msg->request.value);
    size += MSI_HEADER_SIZE;

    if (msg->error.exists) {
        msg_pack_header(&parsed[size], ID_ERROR, (uint8_t)msg->error.value);
        size += MSI_HEADER_SIZE;
    }

    if (msg->capabilities.exists) {
        msg_pack_header(&parsed[size], ID_CAPABILITIES, msg->capabilities.value);
        size += MSI_HEADER_SIZE;
    }

    parsed[size] = 0;
    ++size;

    if (session->send_packet != nullptr && session->send_packet(session->send_packet_user_data, friend_number, parsed, size) == 0) {
        LOGGER_DEBUG(log, "Sent message");
        return 0;
    }

    return -1;
}

/** Send a push message with our capabilities. */
static int send_capabilities(const Logger *log, MSISession *session, uint32_t friend_number, uint8_t capabilities)
{
    MSIMessage msg;
    msg_init(&msg, REQU_PUSH);

    msg.capabilities.exists = true;
    msg.capabilities.value = capabilities;

    return send_message(log, session, friend_number, &msg);
}

static int send_error(const Logger *log, MSISession *session, uint32_t friend_number, MSIError error)
{
    /* Send error message */
    LOGGER_DEBUG(log, "Sending error: %u to friend: %u", error, friend_number);

    MSIMessage msg;
    msg_init(&msg, REQU_POP);

    msg.error.exists = true;
    msg.error.value = error;

    send_message(log, session, friend_number, &msg);
    return 0;
}

static int invoke_callback_inner(const Logger *_Nonnull log, MSICall *_Nonnull call, MSICallbackID id)
{
    MSISession *session = call->session;
    LOGGER_DEBUG(log, "invoking callback function: %u", id);

    switch (id) {
        case MSI_ON_INVITE:
            return session->invite_callback(session->user_data, call);

        case MSI_ON_START:
            return session->start_callback(session->user_data, call);

        case MSI_ON_END:
            return session->end_callback(session->user_data, call);

        case MSI_ON_ERROR:
            return session->error_callback(session->user_data, call);

        case MSI_ON_PEERTIMEOUT:
            return session->peertimeout_callback(session->user_data, call);

        case MSI_ON_CAPABILITIES:
            return session->capabilities_callback(session->user_data, call);
    }

    LOGGER_FATAL(log, "invalid callback id: %u", id);
    return -1;
}

static bool invoke_callback(const Logger *log, MSICall *call, MSICallbackID cb)
{
    assert(call != nullptr);

    MSISession *session = call->session;
    const uint32_t friend_number = call->friend_number;

    if (invoke_callback_inner(log, call, cb) != 0) {
        LOGGER_WARNING(log,
                       "Callback state handling failed, sending error");

        // The client may have hung up in the callback.
        MSICall *failed = get_call(session, friend_number);

        /* If no callback present or error happened while handling,
         * an error message will be sent to friend
         */
        if (failed != nullptr && failed->error == MSI_E_NONE) {
            failed->error = MSI_E_HANDLE;
        }

        return false;
    }

    return true;
}

static MSICall *get_call(MSISession *session, uint32_t friend_number)
{
    assert(session != nullptr);

    for (MSICall *it = session->calls; it != nullptr; it = it->next) {
        if (it->friend_number == friend_number) {
            return it;
        }
    }

    return nullptr;
}

static MSICall *new_call(MSISession *session, uint32_t friend_number)
{
    assert(session != nullptr);

    MSICall *rc = (MSICall *)calloc(1, sizeof(MSICall));

    if (rc == nullptr) {
        return nullptr;
    }

    rc->session = session;
    rc->friend_number = friend_number;
    rc->prev = nullptr;
    rc->next = session->calls;

    if (session->calls != nullptr) {
        session->calls->prev = rc;
    }

    session->calls = rc;
    return rc;
}

/** Unlink a call from `session->calls` without freeing it. Assumes session mutex is locked. */
static void detach_call(MSISession *_Nonnull session, MSICall *_Nonnull call)
{
    if (call->prev != nullptr) {
        call->prev->next = call->next;
    } else {
        session->calls = call->next;
    }

    if (call->next != nullptr) {
        call->next->prev = call->prev;
    }

    call->prev = nullptr;
    call->next = nullptr;
}

static void kill_call(const Logger *log, MSISession *session, MSICall *call)
{
    /* Assume that session mutex is locked */
    LOGGER_DEBUG(log, "Killing call: %p", (void *)call);
    detach_call(session, call);
    free(call);
}

/** Invoke the last callback of a call and free the call. Failure of the callback is ignored. */
static void end_call(const Logger *log, MSISession *session, uint32_t friend_number, MSICallbackID cb)
{
    MSICall *call = get_call(session, friend_number);

    if (call == nullptr) {
        return;
    }

    // Detach before invoking the callback so re-entrant operations (e.g. friend
    // deletion or redialing in the callback) see the call as already ended and
    // we only free this dying call afterwards.
    detach_call(session, call);
    invoke_callback_inner(log, call, cb);
    LOGGER_DEBUG(log, "Killing call: %p", (void *)call);
    free(call);
}

/** Tell the friend about an error in the call and end it. */
static void fail_call(const Logger *_Nonnull log, MSISession *_Nonnull session, uint32_t friend_number)
{
    const MSICall *call = get_call(session, friend_number);

    if (call != nullptr) {
        send_error(log, session, friend_number, call->error);
        end_call(log, session, friend_number, MSI_ON_ERROR);
    }
}

static bool try_handle_init(const Logger *_Nonnull log, MSICall *_Nonnull call, const MSIMessage *_Nonnull msg)
{
    if (!msg->capabilities.exists) {
        LOGGER_WARNING(log, "Session: %p Invalid capabilities on 'init'", (void *)call->session);
        call->error = MSI_E_INVALID_MESSAGE;
        return false;
    }

    switch (call->state) {
        case MSI_CALL_INACTIVE: {
            /* Call requested */
            call->peer_capabilities = msg->capabilities.value;
            call->state = MSI_CALL_REQUESTED;

            if (!invoke_callback(log, call, MSI_ON_INVITE)) {
                return false;
            }

            break;
        }

        case MSI_CALL_ACTIVE: {
            /* If peer sent init while the call is already
             * active it's probable that he is trying to
             * re-call us while the call is not terminated
             * on our side. We can assume that in this case
             * we can automatically answer the re-call.
             */

            LOGGER_INFO(log, "Friend is recalling us");

            // Answer first: the client may hang up in the callback, which frees the call.
            send_capabilities(log, call->session, call->friend_number, call->self_capabilities);

            if (call->peer_capabilities != msg->capabilities.value) {
                LOGGER_INFO(log, "Friend is changing capabilities to: %u", msg->capabilities.value);

                call->peer_capabilities = msg->capabilities.value;

                if (!invoke_callback(log, call, MSI_ON_CAPABILITIES)) {
                    return false;
                }
            }

            /* If peer changed capabilities during re-call they will
             * be handled accordingly during the next step
             */
            break;
        }

        case MSI_CALL_REQUESTING: {
            LOGGER_INFO(log, "Friend called us at the same time");

            // They want to talk to us, so we answer right away.
            call->peer_capabilities = msg->capabilities.value;
            call->state = MSI_CALL_ACTIVE;
            call->crossed = true;
            send_capabilities(log, call->session, call->friend_number, call->self_capabilities);

            if (!invoke_callback(log, call, MSI_ON_START)) {
                return false;
            }

            break;
        }

        case MSI_CALL_REQUESTED: {
            LOGGER_WARNING(log, "Session: %p Invalid state on 'init'", (void *)call->session);
            call->error = MSI_E_INVALID_STATE;
            return false;
        }
    }

    return true;
}

static void handle_init(const Logger *log, MSISession *session, MSICall *call, const MSIMessage *msg)
{
    assert(call != nullptr);
    const uint32_t friend_number = call->friend_number;
    LOGGER_DEBUG(log,
                 "Session: %p Handling 'init' friend: %u", (void *)session, friend_number);

    if (!try_handle_init(log, call, msg)) {
        fail_call(log, session, friend_number);
    }
}

static void handle_push(const Logger *log, MSISession *session, MSICall *call, const MSIMessage *msg)
{
    assert(call != nullptr);

    const uint32_t friend_number = call->friend_number;
    LOGGER_DEBUG(log, "Session: %p Handling 'push' friend: %u", (void *)session, friend_number);

    if (!msg->capabilities.exists) {
        LOGGER_WARNING(log, "Session: %p Invalid capabilities on 'push'", (void *)session);
        call->error = MSI_E_INVALID_MESSAGE;
        goto FAILURE;
    }

    switch (call->state) {
        case MSI_CALL_ACTIVE: {
            call->crossed = false;

            if (call->peer_capabilities != msg->capabilities.value) {
                LOGGER_INFO(log, "Friend is changing capabilities to: %u", msg->capabilities.value);

                call->peer_capabilities = msg->capabilities.value;

                if (!invoke_callback(log, call, MSI_ON_CAPABILITIES)) {
                    goto FAILURE;
                }
            }

            break;
        }

        case MSI_CALL_REQUESTING: {
            LOGGER_INFO(log, "Friend answered our call");

            /* Call started */
            call->peer_capabilities = msg->capabilities.value;
            call->state = MSI_CALL_ACTIVE;

            if (!invoke_callback(log, call, MSI_ON_START)) {
                goto FAILURE;
            }

            break;
        }

        case MSI_CALL_INACTIVE: // fall-through
        case MSI_CALL_REQUESTED: {
            LOGGER_WARNING(log, "Ignoring invalid push");
            break;
        }
    }

    return;

FAILURE:
    fail_call(log, session, friend_number);
}

static void handle_pop(const Logger *log, MSISession *session, MSICall *call, const MSIMessage *msg)
{
    assert(call != nullptr);

    const uint32_t friend_number = call->friend_number;
    LOGGER_DEBUG(log, "Session: %p Handling 'pop', friend id: %u", (void *)session, friend_number);

    if (msg->error.exists) {
        LOGGER_WARNING(log, "Friend detected an error: %u", msg->error.value);
        call->error = msg->error.value;
        end_call(log, session, friend_number, MSI_ON_ERROR);
        return;
    }

    const bool crossed = call->crossed;

    switch (call->state) {
        case MSI_CALL_INACTIVE: {
            LOGGER_FATAL(log, "Handling what should be impossible case");
            break;
        }

        case MSI_CALL_ACTIVE: {
            LOGGER_INFO(log, "Friend hung up on us");
            break;
        }

        case MSI_CALL_REQUESTING: {
            LOGGER_INFO(log, "Friend rejected our call");
            break;
        }

        case MSI_CALL_REQUESTED: {
            LOGGER_INFO(log, "Friend canceled call invite");
            break;
        }
    }

    if (crossed) {
        // The friend may get the invite after hanging up. Stop the ringing.
        MSIMessage out_msg;
        msg_init(&out_msg, REQU_POP);
        send_message(log, session, friend_number, &out_msg);
    }

    end_call(log, session, friend_number, MSI_ON_END);
}

void msi_handle_packet(MSISession *session, const Logger *log, uint32_t friend_number, const uint8_t *data,
                       size_t length)
{
    if (session == nullptr) {
        return;
    }

    if (length < 1 || length > UINT16_MAX) {
        LOGGER_ERROR(log, "MSI packet has invalid length");
        return;
    }

    LOGGER_DEBUG(log, "Got msi message");

    MSIMessage msg;

    if (msg_parse_in(log, &msg, data, (uint16_t)length) == -1) {
        LOGGER_WARNING(log, "Error parsing message");
        send_error(log, session, friend_number, MSI_E_INVALID_MESSAGE);
        return;
    }

    LOGGER_DEBUG(log, "Successfully parsed message");

    pthread_mutex_lock(session->mutex);
    MSICall *call = get_call(session, friend_number);

    if (call == nullptr) {
        if (msg.request.value != REQU_INIT) {
            /* A pop for a call we ended too needs no answer. */
            if (msg.request.value != REQU_POP) {
                send_error(log, session, friend_number, MSI_E_STRAY_MESSAGE);
            }

            pthread_mutex_unlock(session->mutex);
            return;
        }

        call = new_call(session, friend_number);

        if (call == nullptr) {
            send_error(log, session, friend_number, MSI_E_SYSTEM);
            pthread_mutex_unlock(session->mutex);
            return;
        }

        handle_init(log, session, call, &msg);
        pthread_mutex_unlock(session->mutex);
        return;
    }

    switch (msg.request.value) {
        case REQU_INIT: {
            handle_init(log, session, call, &msg);
            break;
        }

        case REQU_PUSH: {
            handle_push(log, session, call, &msg);
            break;
        }

        case REQU_POP: {
            handle_pop(log, session, call, &msg); /* always kills the call */
            break;
        }
    }

    pthread_mutex_unlock(session->mutex);
}

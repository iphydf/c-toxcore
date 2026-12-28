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

struct MSISession {
    MSICall *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(calls_cap) calls;
    uint32_t calls_count;
    uint32_t calls_cap;

    pthread_mutex_t mutex;
};

#define MSI_HEADER_SIZE 3U

static void msg_init(MSIMessage *_Nonnull dest, MSIRequest request)
{
    *dest = (MSIMessage) {
        0
    };
    dest->request.exists = true;
    dest->request.value = request;
}

static void msg_pack_header(uint8_t dest[_Nonnull MSI_HEADER_SIZE], MSIHeaderID id, uint8_t value)
{
    dest[0] = (uint8_t)id;
    dest[1] = 1;
    dest[2] = value;
}

static bool build_packet(const Logger *_Nonnull log, uint32_t friend_number,
                         const MSIMessage *_Nonnull msg, MSI_Out_Packet *_Nonnull out_packet)
{
    *out_packet = (MSI_Out_Packet) {
        0
    };

    if (!msg->request.exists) {
        LOGGER_DEBUG(log, "Must have request field");
        return false;
    }

    uint16_t size = 0;

    msg_pack_header(&out_packet->data[size], ID_REQUEST, (uint8_t)msg->request.value);
    size = (uint16_t)(size + MSI_HEADER_SIZE);

    if (msg->error.exists) {
        msg_pack_header(&out_packet->data[size], ID_ERROR, (uint8_t)msg->error.value);
        size = (uint16_t)(size + MSI_HEADER_SIZE);
    }

    if (msg->capabilities.exists) {
        msg_pack_header(&out_packet->data[size], ID_CAPABILITIES, msg->capabilities.value);
        size = (uint16_t)(size + MSI_HEADER_SIZE);
    }

    out_packet->data[size] = 0;
    ++size;

    out_packet->friend_number = friend_number;
    out_packet->length = size;
    return true;
}

static void push_packet(const Logger *_Nonnull log, MSI_Result *_Nonnull res,
                        uint32_t friend_number, const MSIMessage *_Nonnull msg)
{
    if (res->packet_count >= MSI_MAX_OUT_PACKETS) {
        LOGGER_WARNING(log, "MSI outgoing packet queue full");
        return;
    }

    if (build_packet(log, friend_number, msg, &res->packets[res->packet_count])) {
        ++res->packet_count;
    }
}

static void push_error_packet(const Logger *_Nonnull log, MSI_Result *_Nonnull res,
                              uint32_t friend_number, MSIError error)
{
    LOGGER_DEBUG(log, "Building error: %u to friend: %u", (unsigned)error, friend_number);

    MSIMessage msg;
    msg_init(&msg, REQU_POP);
    msg.error.exists = true;
    msg.error.value = error;

    push_packet(log, res, friend_number, &msg);
}

static void push_event(const Logger *_Nonnull log, MSI_Result *_Nonnull res,
                       MSICallbackID id, const MSICall *_Nonnull call)
{
    if (res->event_count >= MSI_MAX_EVENTS) {
        LOGGER_WARNING(log, "MSI event queue full");
        return;
    }

    res->events[res->event_count].id = id;
    res->events[res->event_count].call = *call;
    ++res->event_count;
}

static int32_t find_call_index(const MSISession *_Nonnull session, uint32_t friend_number)
{
    if (session->calls == nullptr) {
        return -1;
    }

    const uint32_t count = session->calls_count < session->calls_cap ? session->calls_count : session->calls_cap;

    for (uint32_t i = 0; i < count; ++i) {
        if (session->calls[i].friend_number == friend_number) {
            return (int32_t)i;
        }
    }

    return -1;
}

static int32_t add_call(MSISession *_Nonnull session, uint32_t friend_number)
{
    if (session->calls_count == session->calls_cap) {
        const uint32_t new_cap = session->calls_cap == 0 ? 4U : session->calls_cap * 2U;
        if (new_cap <= session->calls_cap) {
            return -1;
        }

        MSICall *new_calls = (MSICall *)calloc(new_cap, sizeof(MSICall));
        if (new_calls == nullptr) {
            return -1;
        }

        if (session->calls != nullptr && session->calls_count > 0) {
            const uint32_t copy_n = session->calls_count < session->calls_cap ? session->calls_count : session->calls_cap;
            memcpy(new_calls, session->calls, (size_t)copy_n * sizeof(MSICall));
        }

        MSICall *old = TOX_TAKE(session->calls);
        TOX_SET(session->calls, session->calls_cap, new_calls, new_cap);
        free(old);
    }

    if (session->calls == nullptr || session->calls_count >= session->calls_cap) {
        return -1;
    }

    const uint32_t idx = session->calls_count;
    session->calls[idx] = (MSICall) {
        0
    };
    session->calls[idx].friend_number = friend_number;
    ++session->calls_count;
    return (int32_t)idx;
}

static void remove_call_at(const Logger *_Nonnull log, MSISession *_Nonnull session, uint32_t idx)
{
    if (session->calls == nullptr || idx >= session->calls_count || idx >= session->calls_cap) {
        return;
    }

    LOGGER_DEBUG(log, "Killing call for friend: %u", session->calls[idx].friend_number);

    const uint32_t last = session->calls_count - 1U;
    if (idx != last && last < session->calls_cap) {
        session->calls[idx] = session->calls[last];
    }
    if (last < session->calls_cap) {
        session->calls[last] = (MSICall) {
            0
        };
    }
    --session->calls_count;
}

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

static int msg_parse_in(const Logger *_Nonnull log, MSIMessage *_Nonnull dest,
                        const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length == 0 || data[length - 1U] != 0) {
        LOGGER_ERROR(log, "Invalid end byte");
        return -1;
    }

    *dest = (MSIMessage) {
        0
    };

    uint16_t pos = 0;

    while (pos < length && data[pos] != 0) {
        if ((uint16_t)(length - pos) < MSI_HEADER_SIZE + 1U) {
            LOGGER_ERROR(log, "Read over length!");
            return -1;
        }

        if (data[pos + 1U] != 1) {
            LOGGER_ERROR(log, "Invalid data size!");
            return -1;
        }

        if (!msg_set_field(log, dest, data[pos], data[pos + 2U])) {
            return -1;
        }

        pos = (uint16_t)(pos + MSI_HEADER_SIZE);
    }

    if (!dest->request.exists) {
        LOGGER_ERROR(log, "Invalid request field!");
        return -1;
    }

    return 0;
}

static void push_answer_packet(const Logger *_Nonnull log, MSI_Result *_Nonnull res, const MSICall *_Nonnull call)
{
    MSIMessage msg;
    msg_init(&msg, REQU_PUSH);
    msg.capabilities.exists = true;
    msg.capabilities.value = call->self_capabilities;
    push_packet(log, res, call->friend_number, &msg);
}

static void handle_init(const Logger *_Nonnull log, MSISession *_Nonnull session, uint32_t call_idx,
                        const MSIMessage *_Nonnull msg, MSI_Result *_Nonnull out_result)
{
    if (session->calls == nullptr || call_idx >= session->calls_cap) {
        return;
    }

    MSICall *call = &session->calls[call_idx];
    LOGGER_DEBUG(log, "Handling 'init' friend: %u", call->friend_number);

    if (!msg->capabilities.exists) {
        LOGGER_WARNING(log, "Invalid capabilities on 'init'");
        call->error = MSI_E_INVALID_MESSAGE;
        push_error_packet(log, out_result, call->friend_number, call->error);
        push_event(log, out_result, MSI_ON_ERROR, call);
        remove_call_at(log, session, call_idx);
        return;
    }

    switch (call->state) {
        case MSI_CALL_INACTIVE: {
            call->peer_capabilities = msg->capabilities.value;
            call->state = MSI_CALL_REQUESTED;
            push_event(log, out_result, MSI_ON_INVITE, call);
            break;
        }

        case MSI_CALL_ACTIVE: {
            LOGGER_INFO(log, "Friend is recalling us");

            if (call->peer_capabilities != msg->capabilities.value) {
                LOGGER_INFO(log, "Friend is changing capabilities to: %u", msg->capabilities.value);
                call->peer_capabilities = msg->capabilities.value;
                push_event(log, out_result, MSI_ON_CAPABILITIES, call);
            }

            push_answer_packet(log, out_result, call);
            break;
        }

        case MSI_CALL_REQUESTING: {
            LOGGER_INFO(log, "Friend called us at the same time");
            call->peer_capabilities = msg->capabilities.value;
            call->state = MSI_CALL_ACTIVE;
            call->crossed = true;
            push_answer_packet(log, out_result, call);
            push_event(log, out_result, MSI_ON_START, call);
            break;
        }

        case MSI_CALL_REQUESTED: {
            LOGGER_WARNING(log, "Invalid state on 'init'");
            call->error = MSI_E_INVALID_STATE;
            push_error_packet(log, out_result, call->friend_number, call->error);
            push_event(log, out_result, MSI_ON_ERROR, call);
            remove_call_at(log, session, call_idx);
            break;
        }
    }
}

static void handle_push(const Logger *_Nonnull log, MSISession *_Nonnull session, uint32_t call_idx,
                        const MSIMessage *_Nonnull msg, MSI_Result *_Nonnull out_result)
{
    if (session->calls == nullptr || call_idx >= session->calls_cap) {
        return;
    }

    MSICall *call = &session->calls[call_idx];
    LOGGER_DEBUG(log, "Handling 'push' friend: %u", call->friend_number);

    if (!msg->capabilities.exists) {
        LOGGER_WARNING(log, "Invalid capabilities on 'push'");
        call->error = MSI_E_INVALID_MESSAGE;
        push_error_packet(log, out_result, call->friend_number, call->error);
        push_event(log, out_result, MSI_ON_ERROR, call);
        remove_call_at(log, session, call_idx);
        return;
    }

    switch (call->state) {
        case MSI_CALL_ACTIVE: {
            call->crossed = false;

            if (call->peer_capabilities != msg->capabilities.value) {
                LOGGER_INFO(log, "Friend is changing capabilities to: %u", msg->capabilities.value);
                call->peer_capabilities = msg->capabilities.value;
                push_event(log, out_result, MSI_ON_CAPABILITIES, call);
            }

            break;
        }

        case MSI_CALL_REQUESTING: {
            LOGGER_INFO(log, "Friend answered our call");
            call->peer_capabilities = msg->capabilities.value;
            call->state = MSI_CALL_ACTIVE;
            push_event(log, out_result, MSI_ON_START, call);
            break;
        }

        case MSI_CALL_INACTIVE:
        case MSI_CALL_REQUESTED: {
            LOGGER_WARNING(log, "Ignoring invalid push");
            break;
        }
    }
}

static void handle_pop(const Logger *_Nonnull log, MSISession *_Nonnull session, uint32_t call_idx,
                       const MSIMessage *_Nonnull msg, MSI_Result *_Nonnull out_result)
{
    if (session->calls == nullptr || call_idx >= session->calls_cap) {
        return;
    }

    MSICall *call = &session->calls[call_idx];
    LOGGER_DEBUG(log, "Handling 'pop', friend id: %u", call->friend_number);

    if (msg->error.exists) {
        LOGGER_WARNING(log, "Friend detected an error: %u", (unsigned)msg->error.value);
        call->error = msg->error.value;
        push_event(log, out_result, MSI_ON_ERROR, call);
    } else {
        switch (call->state) {
            case MSI_CALL_INACTIVE: {
                LOGGER_FATAL(log, "Handling what should be impossible case");
                break;
            }

            case MSI_CALL_ACTIVE: {
                LOGGER_INFO(log, "Friend hung up on us");
                push_event(log, out_result, MSI_ON_END, call);
                break;
            }

            case MSI_CALL_REQUESTING: {
                LOGGER_INFO(log, "Friend rejected our call");
                push_event(log, out_result, MSI_ON_END, call);
                break;
            }

            case MSI_CALL_REQUESTED: {
                LOGGER_INFO(log, "Friend canceled call invite");
                push_event(log, out_result, MSI_ON_END, call);
                break;
            }
        }
    }

    if (call->crossed) {
        MSIMessage out_msg;
        msg_init(&out_msg, REQU_POP);
        push_packet(log, out_result, call->friend_number, &out_msg);
    }

    remove_call_at(log, session, call_idx);
}

/*
 * Public functions
 */

MSISession *TOX_OWNED msi_new(const Logger *log)
{
    MSISession *retu = (MSISession *)calloc(1, sizeof(MSISession));

    if (retu == nullptr) {
        LOGGER_ERROR(log, "Allocation failed! Program might misbehave!");
        return nullptr;
    }

    if (create_recursive_mutex(&retu->mutex) != 0) {
        LOGGER_ERROR(log, "Failed to init mutex! Program might misbehave");
        free(retu);
        return nullptr;
    }

    LOGGER_DEBUG(log, "New msi session created");
    return retu;
}

bool msi_pop_next_call(const Logger *log, MSISession *session, MSI_Out_Packet *out_packet)
{
    *out_packet = (MSI_Out_Packet) {
        0
    };

    if (pthread_mutex_trylock(&session->mutex) != 0) {
        LOGGER_ERROR(log, "Failed to acquire lock on msi mutex");
        return false;
    }

    if (session->calls == nullptr || session->calls_count == 0 || session->calls_cap == 0) {
        pthread_mutex_unlock(&session->mutex);
        return false;
    }

    const uint32_t friend_number = session->calls[0].friend_number;
    MSIMessage msg;
    msg_init(&msg, REQU_POP);
    const bool built = build_packet(log, friend_number, &msg, out_packet);
    remove_call_at(log, session, 0);

    pthread_mutex_unlock(&session->mutex);
    return built;
}

int msi_kill(const Logger *_Nullable log, MSISession *TOX_OWNED session)
{
    if (session == nullptr) {
        if (log != nullptr) {
            LOGGER_ERROR(log, "Tried to terminate non-existing session");
        }
        return -1;
    }

    pthread_mutex_destroy(&session->mutex);

    MSICall *calls = TOX_TAKE(session->calls);
    TOX_SET(session->calls, session->calls_cap, nullptr, 0);
    free(calls);

    if (log != nullptr) {
        LOGGER_DEBUG(log, "Terminated msi session");
    }
    free(session);
    return 0;
}

bool msi_get_call(MSISession *session, uint32_t friend_number, MSICall *out_call)
{
    *out_call = (MSICall) {
        0
    };

    pthread_mutex_lock(&session->mutex);
    const int32_t idx = find_call_index(session, friend_number);
    const bool found = idx >= 0 && session->calls != nullptr && (uint32_t)idx < session->calls_cap;

    if (found) {
        *out_call = session->calls[idx];
    }

    pthread_mutex_unlock(&session->mutex);
    return found;
}

int msi_invite(const Logger *log, MSISession *session, uint32_t friend_number, uint8_t capabilities,
               MSICall *out_call, MSI_Out_Packet *out_packet)
{
    *out_call = (MSICall) {
        0
    };
    *out_packet = (MSI_Out_Packet) {
        0
    };

    LOGGER_DEBUG(log, "Inviting friend: %u", friend_number);

    if (pthread_mutex_trylock(&session->mutex) != 0) {
        LOGGER_ERROR(log, "Failed to acquire lock on msi mutex");
        return -1;
    }

    if (find_call_index(session, friend_number) >= 0) {
        LOGGER_ERROR(log, "Already in a call");
        pthread_mutex_unlock(&session->mutex);
        return -1;
    }

    MSIMessage msg;
    msg_init(&msg, REQU_INIT);
    msg.capabilities.exists = true;
    msg.capabilities.value = capabilities;

    if (!build_packet(log, friend_number, &msg, out_packet)) {
        pthread_mutex_unlock(&session->mutex);
        return -1;
    }

    const int32_t idx = add_call(session, friend_number);

    if (idx < 0 || session->calls == nullptr || (uint32_t)idx >= session->calls_cap) {
        pthread_mutex_unlock(&session->mutex);
        return -1;
    }

    session->calls[idx].self_capabilities = capabilities;
    session->calls[idx].state = MSI_CALL_REQUESTING;
    *out_call = session->calls[idx];

    LOGGER_DEBUG(log, "Invite prepared");
    pthread_mutex_unlock(&session->mutex);
    return 0;
}

void msi_invite_rollback(const Logger *log, MSISession *session, uint32_t friend_number)
{
    pthread_mutex_lock(&session->mutex);
    const int32_t idx = find_call_index(session, friend_number);
    if (idx >= 0) {
        remove_call_at(log, session, (uint32_t)idx);
    }
    pthread_mutex_unlock(&session->mutex);
}

int msi_hangup_prepare(const Logger *log, MSISession *session, uint32_t friend_number,
                       MSI_Out_Packet *out_packet)
{
    *out_packet = (MSI_Out_Packet) {
        0
    };

    if (pthread_mutex_trylock(&session->mutex) != 0) {
        LOGGER_ERROR(log, "Failed to acquire lock on msi mutex");
        return -1;
    }

    const int32_t idx = find_call_index(session, friend_number);

    if (idx < 0 || session->calls == nullptr || (uint32_t)idx >= session->calls_cap) {
        pthread_mutex_unlock(&session->mutex);
        return -1;
    }

    if (session->calls[idx].state == MSI_CALL_INACTIVE) {
        LOGGER_ERROR(log, "Call is in invalid state!");
        pthread_mutex_unlock(&session->mutex);
        return -1;
    }

    MSIMessage msg;
    msg_init(&msg, REQU_POP);
    const bool built = build_packet(log, friend_number, &msg, out_packet);

    pthread_mutex_unlock(&session->mutex);
    return built ? 0 : -1;
}

int msi_hangup_commit(const Logger *log, MSISession *session, uint32_t friend_number)
{
    if (pthread_mutex_trylock(&session->mutex) != 0) {
        LOGGER_ERROR(log, "Failed to acquire lock on msi mutex");
        return -1;
    }

    const int32_t idx = find_call_index(session, friend_number);

    if (idx < 0) {
        pthread_mutex_unlock(&session->mutex);
        return -1;
    }

    remove_call_at(log, session, (uint32_t)idx);
    pthread_mutex_unlock(&session->mutex);
    return 0;
}

int msi_answer_prepare(const Logger *log, MSISession *session, uint32_t friend_number,
                       uint8_t capabilities, MSI_Out_Packet *out_packet)
{
    *out_packet = (MSI_Out_Packet) {
        0
    };

    if (pthread_mutex_trylock(&session->mutex) != 0) {
        LOGGER_ERROR(log, "Failed to acquire lock on msi mutex");
        return -1;
    }

    const int32_t idx = find_call_index(session, friend_number);

    if (idx < 0 || session->calls == nullptr || (uint32_t)idx >= session->calls_cap) {
        pthread_mutex_unlock(&session->mutex);
        return -1;
    }

    if (session->calls[idx].state != MSI_CALL_REQUESTED) {
        LOGGER_ERROR(log, "Call is in invalid state!");
        pthread_mutex_unlock(&session->mutex);
        return -1;
    }

    MSIMessage msg;
    msg_init(&msg, REQU_PUSH);
    msg.capabilities.exists = true;
    msg.capabilities.value = capabilities;
    const bool built = build_packet(log, friend_number, &msg, out_packet);

    pthread_mutex_unlock(&session->mutex);
    return built ? 0 : -1;
}

int msi_answer_commit(const Logger *log, MSISession *session, uint32_t friend_number,
                      uint8_t capabilities, MSICall *out_call)
{
    *out_call = (MSICall) {
        0
    };

    if (pthread_mutex_trylock(&session->mutex) != 0) {
        LOGGER_ERROR(log, "Failed to acquire lock on msi mutex");
        return -1;
    }

    const int32_t idx = find_call_index(session, friend_number);

    if (idx < 0 || session->calls == nullptr || (uint32_t)idx >= session->calls_cap) {
        pthread_mutex_unlock(&session->mutex);
        return -1;
    }

    if (session->calls[idx].state != MSI_CALL_REQUESTED) {
        LOGGER_ERROR(log, "Call is in invalid state!");
        pthread_mutex_unlock(&session->mutex);
        return -1;
    }

    session->calls[idx].self_capabilities = capabilities;
    session->calls[idx].state = MSI_CALL_ACTIVE;
    *out_call = session->calls[idx];

    pthread_mutex_unlock(&session->mutex);
    return 0;
}

int msi_change_capabilities_prepare(const Logger *log, MSISession *session, uint32_t friend_number,
                                    uint8_t capabilities, MSI_Out_Packet *out_packet)
{
    *out_packet = (MSI_Out_Packet) {
        0
    };

    if (pthread_mutex_trylock(&session->mutex) != 0) {
        LOGGER_ERROR(log, "Failed to acquire lock on msi mutex");
        return -1;
    }

    const int32_t idx = find_call_index(session, friend_number);

    if (idx < 0 || session->calls == nullptr || (uint32_t)idx >= session->calls_cap) {
        pthread_mutex_unlock(&session->mutex);
        return -1;
    }

    if (session->calls[idx].state != MSI_CALL_ACTIVE) {
        LOGGER_ERROR(log, "Call is in invalid state!");
        pthread_mutex_unlock(&session->mutex);
        return -1;
    }

    MSIMessage msg;
    msg_init(&msg, REQU_PUSH);
    msg.capabilities.exists = true;
    msg.capabilities.value = capabilities;
    const bool built = build_packet(log, friend_number, &msg, out_packet);

    pthread_mutex_unlock(&session->mutex);
    return built ? 0 : -1;
}

int msi_change_capabilities_commit(const Logger *log, MSISession *session, uint32_t friend_number,
                                   uint8_t capabilities)
{
    if (pthread_mutex_trylock(&session->mutex) != 0) {
        LOGGER_ERROR(log, "Failed to acquire lock on msi mutex");
        return -1;
    }

    const int32_t idx = find_call_index(session, friend_number);

    if (idx < 0 || session->calls == nullptr || (uint32_t)idx >= session->calls_cap) {
        pthread_mutex_unlock(&session->mutex);
        return -1;
    }

    if (session->calls[idx].state != MSI_CALL_ACTIVE) {
        LOGGER_ERROR(log, "Call is in invalid state!");
        pthread_mutex_unlock(&session->mutex);
        return -1;
    }

    session->calls[idx].self_capabilities = capabilities;
    pthread_mutex_unlock(&session->mutex);
    return 0;
}

void msi_handle_packet(MSISession *session, const Logger *log, uint32_t friend_number,
                       const uint8_t *TOX_COUNTED_BY(length) data, size_t length,
                       MSI_Result *out_result)
{
    *out_result = (MSI_Result) {
        0
    };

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
        push_error_packet(log, out_result, friend_number, MSI_E_INVALID_MESSAGE);
        return;
    }

    LOGGER_DEBUG(log, "Successfully parsed message");

    pthread_mutex_lock(&session->mutex);
    int32_t idx = find_call_index(session, friend_number);

    if (idx < 0) {
        if (msg.request.value != REQU_INIT) {
            if (msg.request.value != REQU_POP) {
                push_error_packet(log, out_result, friend_number, MSI_E_STRAY_MESSAGE);
            }

            pthread_mutex_unlock(&session->mutex);
            return;
        }

        idx = add_call(session, friend_number);

        if (idx < 0) {
            push_error_packet(log, out_result, friend_number, MSI_E_SYSTEM);
            pthread_mutex_unlock(&session->mutex);
            return;
        }

        handle_init(log, session, (uint32_t)idx, &msg, out_result);
        pthread_mutex_unlock(&session->mutex);
        return;
    }

    switch (msg.request.value) {
        case REQU_INIT: {
            handle_init(log, session, (uint32_t)idx, &msg, out_result);
            break;
        }

        case REQU_PUSH: {
            handle_push(log, session, (uint32_t)idx, &msg, out_result);
            break;
        }

        case REQU_POP: {
            handle_pop(log, session, (uint32_t)idx, &msg, out_result);
            break;
        }
    }

    pthread_mutex_unlock(&session->mutex);
}

void msi_handle_callback_error(MSISession *session, const Logger *log, uint32_t friend_number,
                               MSIError error, MSI_Result *out_result)
{
    *out_result = (MSI_Result) {
        0
    };

    pthread_mutex_lock(&session->mutex);
    const int32_t idx = find_call_index(session, friend_number);

    if (idx < 0 || session->calls == nullptr || (uint32_t)idx >= session->calls_cap) {
        pthread_mutex_unlock(&session->mutex);
        return;
    }

    MSICall *call = &session->calls[idx];
    if (call->error == MSI_E_NONE) {
        call->error = error == MSI_E_NONE ? MSI_E_HANDLE : error;
    }

    push_error_packet(log, out_result, call->friend_number, call->error);
    push_event(log, out_result, MSI_ON_ERROR, call);
    remove_call_at(log, session, (uint32_t)idx);

    pthread_mutex_unlock(&session->mutex);
}

void msi_call_timeout(MSISession *session, const Logger *log, uint32_t friend_number,
                      MSI_Result *out_result)
{
    *out_result = (MSI_Result) {
        0
    };

    if (session == nullptr) {
        return;
    }

    pthread_mutex_lock(&session->mutex);
    const int32_t idx = find_call_index(session, friend_number);

    if (idx < 0 || session->calls == nullptr || (uint32_t)idx >= session->calls_cap) {
        pthread_mutex_unlock(&session->mutex);
        return;
    }

    push_event(log, out_result, MSI_ON_PEERTIMEOUT, &session->calls[idx]);
    remove_call_at(log, session, (uint32_t)idx);

    pthread_mutex_unlock(&session->mutex);
}

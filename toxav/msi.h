/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013-2015 Tox project.
 */
#ifndef C_TOXCORE_TOXAV_MSI_H
#define C_TOXCORE_TOXAV_MSI_H

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../toxcore/attributes.h"
#include "../toxcore/logger.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MSI_PACKET_ID 69U
#define MSI_MAXMSG_SIZE 256U
#define MSI_MAX_OUT_PACKETS 2U
#define MSI_MAX_EVENTS 2U

/**
 * Error codes.
 */
typedef enum MSIError {
    MSI_E_NONE,
    MSI_E_INVALID_MESSAGE,
    MSI_E_INVALID_PARAM,
    MSI_E_INVALID_STATE,
    MSI_E_STRAY_MESSAGE,
    MSI_E_SYSTEM,
    MSI_E_HANDLE,
    MSI_E_UNDISCLOSED, /* NOTE: must be last enum otherwise parsing will not work */
} MSIError;

/**
 * Supported capabilities
 */
typedef enum MSICapabilities {
    MSI_CAP_S_AUDIO = 4,  /* sending audio */
    MSI_CAP_S_VIDEO = 8,  /* sending video */
    MSI_CAP_R_AUDIO = 16, /* receiving audio */
    MSI_CAP_R_VIDEO = 32, /* receiving video */
} MSICapabilities;

/**
 * Call state identifiers.
 */
typedef enum MSICallState {
    MSI_CALL_INACTIVE = 0, /* Default */
    MSI_CALL_ACTIVE = 1,
    MSI_CALL_REQUESTING = 2, /* when sending call invite */
    MSI_CALL_REQUESTED = 3, /* when getting call invite */
} MSICallState;

/**
 * Callbacks ids that handle the states
 */
typedef enum MSICallbackID {
    MSI_ON_INVITE = 0, /* Incoming call */
    MSI_ON_START = 1, /* Call (RTP transmission) started */
    MSI_ON_END = 2, /* Call that was active ended */
    MSI_ON_ERROR = 3, /* On protocol error */
    MSI_ON_PEERTIMEOUT = 4, /* Peer timed out; stop the call */
    MSI_ON_CAPABILITIES = 5, /* Peer requested capabilities change */
} MSICallbackID;

/**
 * The call state snapshot/entry.
 */
typedef struct MSICall {
    MSICallState state;
    bool crossed; /* We called each other at the same time, and the friend may not know it yet. */
    uint8_t peer_capabilities; /* Peer capabilities */
    uint8_t self_capabilities; /* Self capabilities */
    uint16_t peer_vfpsz; /* Video frame piece size */
    uint32_t friend_number; /* Friend number for this call */
    MSIError error; /* Last error */
} MSICall;

typedef struct MSI_Out_Packet {
    uint32_t friend_number;
    uint8_t data[MSI_MAXMSG_SIZE];
    uint16_t length;
} MSI_Out_Packet;

typedef struct MSI_Event {
    MSICallbackID id;
    MSICall call;
} MSI_Event;

typedef struct MSI_Result {
    MSI_Out_Packet packets[MSI_MAX_OUT_PACKETS];
    uint8_t packet_count;
    MSI_Event events[MSI_MAX_EVENTS];
    uint8_t event_count;
} MSI_Result;

typedef struct MSISession MSISession;

/**
 * Start the control session.
 */
MSISession *TOX_OWNED _Nullable msi_new(const Logger *_Nonnull log);

/**
 * Pop the next active call from `session` and build its REQU_POP hangup packet.
 * Returns true if a call was popped, false when no calls remain.
 */
bool msi_pop_next_call(const Logger *_Nonnull log, MSISession *_Nonnull session,
                       MSI_Out_Packet *_Nonnull out_packet);

/**
 * Terminate control session. NOTE: all remaining calls will be freed.
 */
int msi_kill(const Logger *_Nullable log, MSISession *TOX_OWNED _Nullable session);

/**
 * Look up a call by friend number and copy its current state to `out_call`.
 */
bool msi_get_call(MSISession *_Nonnull session, uint32_t friend_number, MSICall *_Nonnull out_call);

/**
 * Prepare and register an invite request to friend_number.
 * On send failure, call `msi_invite_rollback`.
 */
int msi_invite(const Logger *_Nonnull log, MSISession *_Nonnull session,
               uint32_t friend_number, uint8_t capabilities,
               MSICall *_Nonnull out_call, MSI_Out_Packet *_Nonnull out_packet);

/**
 * Roll back an invite if sending the invite packet failed.
 */
void msi_invite_rollback(const Logger *_Nonnull log, MSISession *_Nonnull session,
                         uint32_t friend_number);

/**
 * Prepare a hangup packet for friend_number (does not remove the call until commit).
 */
int msi_hangup_prepare(const Logger *_Nonnull log, MSISession *_Nonnull session,
                       uint32_t friend_number, MSI_Out_Packet *_Nonnull out_packet);

/**
 * Commit a hangup after the hangup packet was sent.
 */
int msi_hangup_commit(const Logger *_Nonnull log, MSISession *_Nonnull session,
                      uint32_t friend_number);

/**
 * Prepare an answer packet for friend_number.
 */
int msi_answer_prepare(const Logger *_Nonnull log, MSISession *_Nonnull session,
                       uint32_t friend_number, uint8_t capabilities,
                       MSI_Out_Packet *_Nonnull out_packet);

/**
 * Commit an answer after the answer packet was sent.
 */
int msi_answer_commit(const Logger *_Nonnull log, MSISession *_Nonnull session,
                      uint32_t friend_number, uint8_t capabilities, MSICall *_Nonnull out_call);

/**
 * Prepare a capabilities change packet for friend_number.
 */
int msi_change_capabilities_prepare(const Logger *_Nonnull log, MSISession *_Nonnull session,
                                    uint32_t friend_number, uint8_t capabilities,
                                    MSI_Out_Packet *_Nonnull out_packet);

/**
 * Commit a capabilities change after the packet was sent.
 */
int msi_change_capabilities_commit(const Logger *_Nonnull log, MSISession *_Nonnull session,
                                   uint32_t friend_number, uint8_t capabilities);

/**
 * Handle incoming MSI packet. Emits outgoing packets and events into `out_result`.
 */
void msi_handle_packet(MSISession *_Nullable session, const Logger *_Nonnull log, uint32_t friend_number,
                       const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, size_t length,
                       MSI_Result *_Nonnull out_result);

/**
 * Report that a caller event handler failed; builds the error POP packet,
 * emits MSI_ON_ERROR, and removes the call.
 */
void msi_handle_callback_error(MSISession *_Nonnull session, const Logger *_Nonnull log,
                               uint32_t friend_number, MSIError error,
                               MSI_Result *_Nonnull out_result);

/**
 * Mark a call as timed out; emits MSI_ON_PEERTIMEOUT and removes the call.
 */
void msi_call_timeout(MSISession *_Nullable session, const Logger *_Nonnull log, uint32_t friend_number,
                      MSI_Result *_Nonnull out_result);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXAV_MSI_H */

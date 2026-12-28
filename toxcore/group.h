/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2014 Tox project.
 */

/**
 * Slightly better groupchats (conferences) implementation.
 */
#ifndef C_TOXCORE_TOXCORE_GROUP_H
#define C_TOXCORE_TOXCORE_GROUP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "Messenger.h"
#include "attributes.h"
#include "crypto_core.h"
#include "mem.h"
#include "mono_time.h"
#include "state.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum Groupchat_Type {
    GROUPCHAT_TYPE_TEXT,
    GROUPCHAT_TYPE_AV,
} Groupchat_Type;

/** Typed AV hooks using integer handle IDs (zero void *). */
typedef void peer_on_join_cb(int32_t group_av_id, uint32_t conference_number, uint32_t peer_number);
typedef void peer_on_leave_cb(int32_t group_av_id, uint32_t conference_number, int32_t peer_av_id);
typedef void group_on_delete_cb(int32_t group_av_id, uint32_t conference_number);
typedef int lossy_packet_cb(int32_t group_av_id, uint32_t conference_number, uint32_t peer_number,
                            int32_t peer_av_id,
                            const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length);

typedef struct Group_Chats Group_Chats;

int add_groupchat(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                  Tox_Events_State *_Nullable events, const Random *_Nonnull rng, uint8_t type);

bool del_groupchat(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                   Tox_Events_State *_Nullable events, uint32_t groupnumber, bool leave_permanently);

int group_peer_pubkey(const Group_Chats *_Nonnull g_c, uint32_t groupnumber, uint32_t peernumber,
                      uint8_t pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE], bool frozen);

int group_peername_size(const Group_Chats *_Nonnull g_c, uint32_t groupnumber, uint32_t peernumber, bool frozen);

int group_peername(const Group_Chats *_Nonnull g_c, uint32_t groupnumber, uint32_t peernumber,
                   uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(name_size) name, uint32_t name_size, bool frozen);

int group_frozen_last_active(const Group_Chats *_Nonnull g_c, uint32_t groupnumber, uint32_t peernumber,
                             uint64_t *_Nonnull last_active);

int group_set_max_frozen(Group_Chats *_Nonnull g_c, uint32_t groupnumber, uint32_t maxfrozen);

int invite_friend(const Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                  Tox_Events_State *_Nullable events, int32_t friendnumber, uint32_t groupnumber);

int join_groupchat(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                   Tox_Events_State *_Nullable events, int32_t friendnumber, uint8_t expected_type,
                   const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length);

int group_message_send(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                       Tox_Events_State *_Nullable events, uint32_t groupnumber,
                       const uint8_t *_Nonnull TOX_COUNTED_BY(length) message, uint16_t length);

int group_action_send(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                      Tox_Events_State *_Nullable events, uint32_t groupnumber,
                      const uint8_t *_Nonnull TOX_COUNTED_BY(length) action, uint16_t length);

int group_title_send(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                     Tox_Events_State *_Nullable events, uint32_t groupnumber,
                     const uint8_t *_Nonnull TOX_COUNTED_BY(title_len) title, uint8_t title_len);

int group_title_get_size(const Group_Chats *_Nonnull g_c, uint32_t groupnumber);

int group_title_get(const Group_Chats *_Nonnull g_c, uint32_t groupnumber,
                    uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(title_size) title, uint32_t title_size);

int group_number_peers(const Group_Chats *_Nonnull g_c, uint32_t groupnumber, bool frozen);

int group_peernumber_is_ours(const Group_Chats *_Nonnull g_c, uint32_t groupnumber, uint32_t peernumber);

void group_lossy_packet_registerhandler(Group_Chats *_Nonnull g_c, uint8_t byte, lossy_packet_cb *_Nullable function);

int send_group_lossy_packet(const Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                            Tox_Events_State *_Nullable events, uint32_t groupnumber,
                            const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length);

uint32_t count_chatlist(const Group_Chats *_Nonnull g_c);

uint32_t copy_chatlist(const Group_Chats *_Nonnull g_c,
                       uint32_t *_Nullable TOX_COUNTED_BY_OR_NULL(list_size) out_list, uint32_t list_size);

int group_get_type(const Group_Chats *_Nonnull g_c, uint32_t groupnumber);

bool conference_get_id(const Group_Chats *_Nonnull g_c, uint32_t groupnumber,
                       uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(CRYPTO_PUBLIC_KEY_SIZE) id);

int32_t conference_by_id(const Group_Chats *_Nonnull g_c, const uint8_t id[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);

void send_name_all_groups(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                          Tox_Events_State *_Nullable events);

int group_set_av_id(Group_Chats *_Nonnull g_c, uint32_t groupnumber, int32_t av_id);
int group_peer_set_av_id(Group_Chats *_Nonnull g_c, uint32_t groupnumber, uint32_t peernumber, int32_t peer_av_id);
int32_t group_get_av_id(const Group_Chats *_Nonnull g_c, uint32_t groupnumber);
int32_t group_peer_get_av_id(const Group_Chats *_Nonnull g_c, uint32_t groupnumber, uint32_t peernumber);

int callback_groupchat_peer_new(Group_Chats *_Nonnull g_c, uint32_t groupnumber, peer_on_join_cb *_Nullable function);
int callback_groupchat_peer_delete(Group_Chats *_Nonnull g_c, uint32_t groupnumber, peer_on_leave_cb *_Nullable function);
int callback_groupchat_delete(Group_Chats *_Nonnull g_c, uint32_t groupnumber, group_on_delete_cb *_Nullable function);

/** Friend_Connections & Messenger event dispatchers. */
void group_handle_any_status(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                             Tox_Events_State *_Nullable events, int friendcon_id, bool status);
int group_handle_status(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                        Tox_Events_State *_Nullable events, int friendcon_id, bool status);
int group_handle_packet(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                        Tox_Events_State *_Nullable events, int friendcon_id,
                        const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length);
int group_handle_lossy_packet(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                              Tox_Events_State *_Nullable events, int friendcon_id,
                              const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length);
void group_handle_invite_packet(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                Tox_Events_State *_Nullable events, uint32_t friendnumber,
                                const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length);

uint32_t conferences_size(const Group_Chats *_Nonnull g_c);

uint32_t conferences_save(const Group_Chats *_Nonnull g_c,
                          uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length);

bool conferences_load_state_section(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                    Tox_Events_State *_Nullable events,
                                    const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length,
                                    uint16_t type, State_Load_Status *_Nonnull status);

Group_Chats *TOX_OWNED _Nullable new_groupchats(const Memory *_Nonnull mem);

void do_groupchats(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                   Tox_Events_State *_Nullable events);

void kill_groupchats(Group_Chats *TOX_OWNED _Nullable g_c, Messenger *_Nullable m, const Messenger_Env *_Nullable env);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_GROUP_H */

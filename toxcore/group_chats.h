/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2020 The TokTok team.
 * Copyright © 2015 Tox project.
 */

/**
 * An implementation of massive text only group chats.
 */

#ifndef C_TOXCORE_TOXCORE_GROUP_CHATS_H
#define C_TOXCORE_TOXCORE_GROUP_CHATS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "Messenger.h"
#include "TCP_connection.h"
#include "attributes.h"
#include "bin_pack.h"
#include "bin_unpack.h"
#include "crypto_core.h"
#include "group_announce.h"
#include "group_common.h"
#include "group_connection.h"
#include "logger.h"
#include "mem.h"
#include "network.h"

#ifdef __cplusplus
extern "C" {
#endif

#define GC_PING_TIMEOUT 12U
#define GC_SEND_IP_PORT_INTERVAL (GC_PING_TIMEOUT * 5U)
#define GC_CONFIRMED_PEER_TIMEOUT (GC_PING_TIMEOUT * 4U + 10U)
#define GC_UNCONFIRMED_PEER_TIMEOUT GC_PING_TIMEOUT

#define GC_NEVER_MET_INTERVAL (60U * 3U)
#define GC_SYNC_RESPONSE_MAX_OFFLINE_PEERS 10U
#define GC_JOIN_DATA_LENGTH (ENC_PUBLIC_KEY_SIZE + CHAT_ID_SIZE)

typedef enum Group_Topic_Lock {
    TL_ENABLED  = 0x00,
    TL_DISABLED = 0x01,
} Group_Topic_Lock;

typedef enum Group_Moderation_Event {
    MV_KICK      = 0x00,
    MV_OBSERVER  = 0x01,
    MV_USER      = 0x02,
    MV_MOD       = 0x03,
} Group_Moderation_Event;

typedef enum Group_Invite_Message_Type {
    GROUP_INVITE              = 0x00,
    GROUP_INVITE_ACCEPTED     = 0x01,
    GROUP_INVITE_CONFIRMATION = 0x02,
    GROUP_PROBE               = 0x03,
    GROUP_PROBE_RESPONSE      = 0x04,
} Group_Invite_Message_Type;

typedef enum Group_Join_Rejected {
    GJ_GROUP_FULL       = 0x00,
    GJ_INVALID_PASSWORD = 0x01,
    GJ_INVITE_FAILED    = 0x02,
    GJ_INVALID          = 0x03,
} Group_Join_Rejected;

typedef enum Group_Broadcast_Type {
    GM_STATUS          = 0x00,
    GM_NICK            = 0x01,
    GM_PLAIN_MESSAGE   = 0x02,
    GM_ACTION_MESSAGE  = 0x03,
    GM_PRIVATE_MESSAGE = 0x04,
    GM_PEER_EXIT       = 0x05,
    GM_KICK_PEER       = 0x06,
    GM_SET_MOD         = 0x07,
    GM_SET_OBSERVER    = 0x08,
} Group_Broadcast_Type;

typedef enum Group_Packet_Type {
    GP_PING                     = 0x01,
    GP_MESSAGE_ACK              = 0x02,
    GP_INVITE_RESPONSE_REJECT   = 0x03,
    GP_SETTINGS_PROOF           = 0x20,

    GP_CUSTOM_PRIVATE_PACKET    = 0xee,
    GP_FRAGMENT                 = 0xef,
    GP_KEY_ROTATION             = 0xf0,
    GP_TCP_RELAYS               = 0xf1,
    GP_CUSTOM_PACKET            = 0xf2,
    GP_BROADCAST                = 0xf3,
    GP_PEER_INFO_REQUEST        = 0xf4,
    GP_PEER_INFO_RESPONSE       = 0xf5,
    GP_INVITE_REQUEST           = 0xf6,
    GP_INVITE_RESPONSE          = 0xf7,
    GP_SYNC_REQUEST             = 0xf8,
    GP_SYNC_RESPONSE            = 0xf9,
    GP_TOPIC                    = 0xfa,
    GP_SHARED_STATE             = 0xfb,
    GP_MOD_LIST                 = 0xfc,
    GP_SANCTIONS_LIST           = 0xfd,
    GP_FRIEND_INVITE            = 0xfe,
    GP_HS_RESPONSE_ACK          = 0xff,
} Group_Packet_Type;

typedef enum Group_Message_Ack_Type {
    GR_ACK_RECV    = 0x00,
    GR_ACK_REQ     = 0x01,
} Group_Message_Ack_Type;

GC_Connection *_Nullable get_gc_connection(GC_Chat *_Nonnull chat, int peer_number);
const GC_Connection *_Nullable get_gc_connection_const(const GC_Chat *_Nonnull chat, int peer_number);

uint32_t gc_get_pk_jenkins_hash(const uint8_t public_key[_Nonnull ENC_PUBLIC_KEY_SIZE]);

int get_peer_number_of_enc_pk(const GC_Chat *_Nonnull chat,
                              const uint8_t public_enc_key[_Nonnull ENC_PUBLIC_KEY_SIZE], bool confirmed);

int group_packet_wrap(
    const Logger *_Nonnull log, const Memory *_Nonnull mem, const Random *_Nonnull rng,
    const uint8_t self_pk[_Nonnull ENC_PUBLIC_KEY_SIZE],
    const uint8_t shared_key[_Nonnull CRYPTO_SHARED_KEY_SIZE],
    uint8_t *_Nonnull TOX_COUNTED_BY(packet_size) packet, uint16_t packet_size,
    const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data, uint16_t length,
    uint64_t message_id, uint8_t gp_packet_type, Net_Packet_Type net_packet_type);

uint16_t gc_get_wrapped_packet_size(uint16_t length, Net_Packet_Type packet_type);

int gc_send_message(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                    const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) message, uint16_t length,
                    uint8_t type, uint32_t *_Nullable message_id);

int gc_send_private_message(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                            GC_Peer_Id peer_id, uint8_t type,
                            const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) message, uint16_t length,
                            uint32_t *_Nullable message_id);

int gc_send_custom_packet(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                          bool lossless, const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data, uint16_t length);

int gc_send_custom_private_packet(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                  bool lossless, GC_Peer_Id peer_id,
                                  const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) message, uint16_t length);

int gc_set_ignore(GC_Chat *_Nonnull chat, GC_Peer_Id peer_id, bool ignore);

int gc_set_topic(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                 const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) topic, uint16_t length);

bool gc_get_topic(const GC_Chat *_Nonnull chat, uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(topic_size) topic, uint32_t topic_size);
uint16_t gc_get_topic_size(const GC_Chat *_Nonnull chat);

bool gc_get_group_name(const GC_Chat *_Nonnull chat, uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(group_name_size) group_name, uint32_t group_name_size);
uint16_t gc_get_group_name_size(const GC_Chat *_Nonnull chat);

bool gc_get_password(const GC_Chat *_Nonnull chat, uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(password_size) password, uint32_t password_size);
uint16_t gc_get_password_size(const GC_Chat *_Nonnull chat);

Group_Privacy_State gc_get_privacy_state(const GC_Chat *_Nonnull chat);
Group_Topic_Lock gc_get_topic_lock_state(const GC_Chat *_Nonnull chat);
Group_Voice_State gc_get_voice_state(const GC_Chat *_Nonnull chat);
uint16_t gc_get_max_peers(const GC_Chat *_Nonnull chat);

int gc_set_self_nick(GC_Session *_Nonnull c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                     int group_number, const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) nick, uint16_t length);

bool gc_get_self_nick(const GC_Chat *_Nonnull chat, uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(nick_size) nick, uint32_t nick_size);
uint16_t gc_get_self_nick_size(const GC_Chat *_Nonnull chat);
Group_Role gc_get_self_role(const GC_Chat *_Nonnull chat);
uint8_t gc_get_self_status(const GC_Chat *_Nonnull chat);
GC_Peer_Id gc_get_self_peer_id(const GC_Chat *_Nonnull chat);
void gc_get_self_public_key(const GC_Chat *_Nonnull chat, uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(ENC_PUBLIC_KEY_SIZE) public_key);

int gc_get_peer_nick(const GC_Chat *_Nonnull chat, GC_Peer_Id peer_id,
                     uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(name_size) name, uint32_t name_size);
int gc_get_peer_nick_size(const GC_Chat *_Nonnull chat, GC_Peer_Id peer_id);

int gc_get_peer_public_key_by_peer_id(const GC_Chat *_Nonnull chat, GC_Peer_Id peer_id,
                                      uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(ENC_PUBLIC_KEY_SIZE) public_key);

int gc_get_peer_ip_address_size(const GC_Chat *_Nonnull chat, GC_Peer_Id peer_id);

int gc_get_peer_ip_address(const GC_Chat *_Nonnull chat, GC_Peer_Id peer_id,
                           uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(ip_addr_size) ip_addr, uint32_t ip_addr_size);

unsigned int gc_get_peer_connection_status(const GC_Chat *_Nonnull chat, const Mono_Time *_Nonnull mono_time, GC_Peer_Id peer_id);

int gc_set_self_status(GC_Session *_Nonnull c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                       int group_number, Group_Peer_Status status);

uint8_t gc_get_status(const GC_Chat *_Nonnull chat, GC_Peer_Id peer_id);
uint8_t gc_get_role(const GC_Chat *_Nonnull chat, GC_Peer_Id peer_id);

int gc_set_peer_role(GC_Session *_Nonnull c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                     int group_number, GC_Peer_Id peer_id, Group_Role new_role);

int gc_founder_set_password(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                            const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(password_length) password, uint16_t password_length);

int gc_founder_set_topic_lock(GC_Session *_Nonnull c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                              int group_number, Group_Topic_Lock new_lock_state);

int gc_founder_set_privacy_state(GC_Session *_Nonnull c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                 int group_number, Group_Privacy_State new_privacy_state);

int gc_founder_set_voice_state(GC_Session *_Nonnull c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                               int group_number, Group_Voice_State new_voice_state);

int gc_founder_set_max_peers(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                             uint16_t max_peers);

int gc_kick_peer(GC_Session *_Nonnull c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                 int group_number, GC_Peer_Id peer_id);

void gc_get_chat_id(const GC_Chat *_Nonnull chat, uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(CHAT_ID_SIZE) dest);

/** UDP & Onion announce dispatchers called by Messenger. */
int gc_handle_udp_packet(GC_Session *_Nonnull c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                         Ev *_Nonnull ev, Tox_Events_State *_Nullable events,
                         const IP_Port *_Nonnull source,
                         const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length);

bool gc_handle_announce_response(GC_Session *_Nonnull c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                 Ev *_Nonnull ev, uint32_t sendback_num,
                                 const uint8_t *_Nonnull TOX_COUNTED_BY(data_length) data, size_t data_length);

void do_gc(GC_Session *_Nonnull c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
           Ev *_Nonnull ev, Tox_Events_State *_Nullable events);

void gc_find_peers(GC_Session *_Nonnull c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev);

GC_Session *TOX_OWNED _Nullable new_dht_groupchats(const Memory *_Nonnull mem);

void kill_dht_groupchats(GC_Session *TOX_OWNED _Nullable c, Messenger *_Nullable m,
                         const Messenger_Env *_Nullable env, Ev *_Nullable ev);

int gc_group_load(GC_Session *_Nonnull c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                  Ev *_Nonnull ev, Bin_Unpack *_Nonnull bu);

void gc_group_save(const GC_Chat *_Nonnull chat, const Logger *_Nonnull log, Bin_Pack *_Nonnull bp);

int gc_group_add(GC_Session *_Nonnull c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev,
                 Group_Privacy_State privacy_state,
                 const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(group_name_length) group_name, uint16_t group_name_length,
                 const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(nick_length) nick, size_t nick_length);

int gc_group_join(GC_Session *_Nonnull c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev,
                  const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(CHAT_ID_SIZE) chat_id,
                  const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(nick_length) nick, size_t nick_length,
                  const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(passwd_len) passwd, uint16_t passwd_len);

typedef struct GC_State GC_State;

int gc_group_join_as(GC_Session *_Nonnull c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev,
                     const uint8_t chat_id[_Nonnull CHAT_ID_SIZE], Group_Privacy_State privacy_state,
                     const uint8_t self_secret_key[_Nonnull EXT_KEY_SEED_SIZE],
                     const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(EXT_KEY_SEED_SIZE) chat_secret_key,
                     const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(nick_length) nick, size_t nick_length,
                     const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(passwd_len) passwd, uint16_t passwd_len,
                     const GC_State *_Nullable state);

void gc_get_self_secret_key(const GC_Chat *_Nonnull chat, uint8_t secret_key[_Nonnull EXT_KEY_SEED_SIZE]);
bool gc_get_chat_secret_key(const GC_Chat *_Nonnull chat, uint8_t secret_key[_Nonnull EXT_KEY_SEED_SIZE]);

GC_State *TOX_OWNED _Nullable gc_get_state(const GC_Chat *_Nonnull chat, const Logger *_Nonnull log);

GC_State *TOX_OWNED _Nullable gc_state_load(const Memory *_Nonnull mem,
        const uint8_t *_Nonnull TOX_COUNTED_BY(length) bytes, uint32_t length, bool *_Nonnull bad_state);

void gc_state_free(GC_State *TOX_OWNED _Nullable state);

uint32_t gc_state_bytes_size(const GC_State *_Nonnull state);

bool gc_state_get_bytes(const GC_State *_Nonnull state,
                        uint8_t *_Nonnull TOX_COUNTED_BY(length) bytes, uint32_t length);

const uint8_t *_Nonnull TOX_COUNTED_BY(CHAT_ID_SIZE) gc_state_get_chat_id(const GC_State *_Nonnull state);
const uint8_t *_Nonnull TOX_COUNTED_BY(MAX_GC_GROUP_NAME_SIZE) gc_state_get_group_name(const GC_State *_Nonnull state);
uint16_t gc_state_get_group_name_size(const GC_State *_Nonnull state);
Group_Privacy_State gc_state_get_privacy_state(const GC_State *_Nonnull state);
const uint8_t *_Nonnull TOX_COUNTED_BY(MAX_GC_PASSWORD_SIZE) gc_state_get_password(const GC_State *_Nonnull state);
uint16_t gc_state_get_password_size(const GC_State *_Nonnull state);
uint16_t gc_state_get_max_peers(const GC_State *_Nonnull state);
const uint8_t *_Nonnull TOX_COUNTED_BY(MAX_GC_TOPIC_SIZE) gc_state_get_topic(const GC_State *_Nonnull state);
uint16_t gc_state_get_topic_size(const GC_State *_Nonnull state);
Group_Topic_Lock gc_state_get_topic_lock_state(const GC_State *_Nonnull state);
Group_Voice_State gc_state_get_voice_state(const GC_State *_Nonnull state);

bool gc_disconnect_from_group(GC_Session *_Nonnull c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                              int group_number);

int gc_rejoin_group(GC_Session *_Nonnull c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev,
                    int group_number,
                    const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(passwd_len) passwd, uint16_t passwd_len);

int gc_accept_invite(GC_Session *_Nonnull c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                     Ev *_Nonnull ev, Tox_Events_State *_Nullable events,
                     int32_t friend_number,
                     const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length,
                     const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(nick_length) nick, size_t nick_length,
                     const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(passwd_len) passwd, uint16_t passwd_len);

int gc_invite_friend(GC_Session *_Nonnull c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                     int group_number, int32_t friend_number);

int gc_group_exit(GC_Session *_Nonnull c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                  int group_number,
                  const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) message, uint16_t length);

bool gc_group_is_valid(const GC_Chat *_Nonnull chat);
uint32_t gc_count_groups(const GC_Session *_Nonnull c);

uint32_t gc_get_group_list(const GC_Session *_Nonnull c,
                           uint32_t *_Nullable TOX_COUNTED_BY_OR_NULL(group_list_size) group_list,
                           uint32_t group_list_size);

bool gc_peer_number_is_valid(const GC_Chat *_Nonnull chat, int peer_number);

GC_Chat *_Nullable gc_get_group(GC_Session *_Nonnull c, int group_number);
const GC_Chat *_Nullable gc_get_group_const(const GC_Session *_Nonnull c, int group_number);

int gc_group_number(uint32_t number);

bool gc_send_message_ack(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                         int peer_number, uint64_t message_id, Group_Message_Ack_Type type);

bool handle_gc_lossless_helper(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                               Ev *_Nonnull ev, Tox_Events_State *_Nullable events,
                               GC_Chat *_Nonnull chat, int peer_number,
                               const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data, uint16_t length,
                               uint8_t packet_type);

bool handle_gc_invite_accepted_packet(GC_Session *_Nonnull c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                      Ev *_Nonnull ev, int friend_number,
                                      const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length);

bool gc_needs_invite(const GC_Session *_Nonnull c, const uint8_t chat_id[_Nonnull CHAT_ID_SIZE]);

int handle_gc_invite_confirmed_packet(GC_Session *_Nonnull c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                      Ev *_Nonnull ev, int friend_number,
                                      const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length);

void handle_gc_probe_packet(GC_Session *_Nonnull c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                            int friend_number,
                            const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length);

bool handle_gc_probe_response_packet(GC_Session *_Nonnull c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                     Ev *_Nonnull ev, int friend_number,
                                     const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length);

GC_Chat *_Nullable gc_get_group_by_public_key(GC_Session *_Nonnull c,
        const uint8_t public_key[_Nonnull ENC_PUBLIC_KEY_SIZE]);

int gc_add_peers_from_announces(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                Ev *_Nonnull ev,
                                const GC_Announce *_Nonnull TOX_COUNTED_BY(gc_announces_count) announces,
                                uint8_t gc_announces_count);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_GROUP_CHATS_H */

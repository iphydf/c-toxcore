/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 */

/**
 * Common groupchat data structures.
 */

#ifndef C_TOXCORE_TOXCORE_GROUP_COMMON_H
#define C_TOXCORE_TOXCORE_GROUP_COMMON_H

#include <stdbool.h>
#include <stdint.h>

#include "DHT.h"
#include "TCP_connection.h"
#include "attributes.h"
#include "crypto_core.h"
#include "group_announce.h"
#include "group_moderation.h"
#include "logger.h"
#include "mem.h"
#include "mono_time.h"
#include "net.h"
#include "net_profile.h"
#include "network.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MAX_GC_PART_MESSAGE_SIZE 128U
#define MAX_GC_NICK_SIZE 128U
#define MAX_GC_TOPIC_SIZE 512U
#define MAX_GC_GROUP_NAME_SIZE 48U
#define GC_MESSAGE_PSEUDO_ID_SIZE 4U
#define GROUP_MAX_MESSAGE_LENGTH 1372U

#define MAX_GC_PACKET_CHUNK_SIZE 500U
#define MAX_GC_PACKET_INCOMING_CHUNK_SIZE 1372U

#define MAX_GC_MESSAGE_SIZE GROUP_MAX_MESSAGE_LENGTH
#define MAX_GC_MESSAGE_RAW_SIZE (MAX_GC_MESSAGE_SIZE + GC_MESSAGE_PSEUDO_ID_SIZE)
#define MAX_GC_CUSTOM_LOSSLESS_PACKET_SIZE 1373U
#define MAX_GC_CUSTOM_LOSSY_PACKET_SIZE 1373U
#define MAX_GC_PASSWORD_SIZE 32U
#define MAX_GC_SAVED_INVITES 10U
#define MAX_GC_PEERS_DEFAULT 100U
#define MAX_GC_UNCONFIRMED_PEERS 1024U
#define MAX_GC_SAVED_TIMEOUTS 12U
#define GC_MAX_SAVED_PEERS 100U
#define GC_MAX_SAVED_PEERS_NEVER_MET 20U
#define GC_SAVED_PEER_SIZE (ENC_PUBLIC_KEY_SIZE + sizeof(Node_format) + sizeof(IP_Port))

/* Max size of a complete encrypted packet including headers. */
#define MAX_GC_PACKET_SIZE (MAX_GC_PACKET_CHUNK_SIZE * 100U)

/* Max number of messages to store in the send/recv arrays */
#define GCC_BUFFER_SIZE 2048U

typedef enum Self_UDP_Status {
    SELF_UDP_STATUS_NONE = 0x00,
    SELF_UDP_STATUS_WAN  = 0x01,
    SELF_UDP_STATUS_LAN  = 0x02,
} Self_UDP_Status;

typedef enum Group_Exit_Type {
    GC_EXIT_TYPE_QUIT              = 0x00,
    GC_EXIT_TYPE_TIMEOUT           = 0x01,
    GC_EXIT_TYPE_DISCONNECTED      = 0x02,
    GC_EXIT_TYPE_SELF_DISCONNECTED = 0x03,
    GC_EXIT_TYPE_KICKED            = 0x04,
    GC_EXIT_TYPE_SYNC_ERR          = 0x05,
    GC_EXIT_TYPE_NO_CALLBACK       = 0x06,
} Group_Exit_Type;

typedef struct GC_Exit_Info {
    uint8_t  part_message[MAX_GC_PART_MESSAGE_SIZE];
    uint16_t length;
    Group_Exit_Type exit_type;
} GC_Exit_Info;

typedef struct GC_PeerAddress {
    Extended_Public_Key public_key;
    IP_Port     ip_port;
} GC_PeerAddress;

typedef struct GC_Message_Array_Entry {
    uint8_t *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(data_length) data;
    uint16_t data_length;
    uint8_t  packet_type;
    uint64_t message_id;
    uint64_t time_added;
    uint64_t last_send_try;
} GC_Message_Array_Entry;

typedef struct GC_Session_Keys {
    uint8_t     secret_key[ENC_SECRET_KEY_SIZE];
    uint8_t     shared_key[CRYPTO_SHARED_KEY_SIZE];
    uint8_t     other_shared_key[CRYPTO_SHARED_KEY_SIZE];
    uint8_t     next_shared_key[CRYPTO_SHARED_KEY_SIZE];
} GC_Session_Keys;

typedef struct GC_Connection {
    uint64_t send_message_id;

    uint16_t send_array_start;
    GC_Message_Array_Entry *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(send_array_cap) send_array;
    uint16_t send_array_cap;

    uint64_t received_message_id;
    GC_Message_Array_Entry *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(recv_array_cap) recv_array;
    uint16_t recv_array_cap;

    uint64_t    last_chunk_id;

    GC_PeerAddress   addr;
    uint32_t    public_key_hash;

    uint8_t     session_public_key[ENC_PUBLIC_KEY_SIZE];
    GC_Session_Keys *TOX_OWNED _Nullable session_keys;
    uint8_t     peer_session_public_key[ENC_PUBLIC_KEY_SIZE];
    bool        has_shared_key;

    int         tcp_connection_num;
    int32_t     friend_number;
    uint64_t    last_sent_tcp_relays_time;
    uint64_t    last_received_direct_time;
    bool        addr_confirmed;
    uint64_t    last_sent_direct_try_time;
    uint64_t    last_sent_ip_time;

    Node_format connected_tcp_relays[MAX_FRIEND_TCP_CONNECTIONS];
    uint16_t    tcp_relays_count;

    uint64_t    last_received_packet_time;
    uint64_t    last_requested_packet_time;
    uint64_t    last_sent_ping_time;
    uint64_t    last_sync_response;
    uint16_t    requested_roles_checksum;
    bool        roles_checksum_requested;
    uint16_t    synced_roles_checksum;
    bool        roles_checksum_synced;
    bool        sync_requested;
    bool        needs_peer_exchange;
    uint16_t    sync_responses;
    uint32_t    settings_version;
    uint8_t     oob_relay_pk[CRYPTO_PUBLIC_KEY_SIZE];
    bool        self_is_closer;

    bool        confirmed;
    bool        handshaked;
    uint16_t    handshake_attempts;
    uint64_t    last_handshake_request;
    uint64_t    last_handshake_response;
    uint8_t     pending_handshake_type;
    bool        is_pending_handshake_response;
    bool        is_oob_handshake;
    bool        needs_password;

    bool        has_next_session;
    uint8_t     next_session_public_key[ENC_PUBLIC_KEY_SIZE];
    uint8_t     next_handshake_type;
    IP_Port     next_ip_port;

    uint64_t    last_key_rotation;
    bool        pending_key_rotation_request;
    bool        has_old_shared_key;
    bool        has_new_shared_key;

    bool        pending_delete;
    bool        delete_this_iteration;
    GC_Exit_Info exit_info;
} GC_Connection;

typedef enum Group_Role {
    GR_FOUNDER   = 0x00,
    GR_MODERATOR = 0x01,
    GR_USER      = 0x02,
    GR_OBSERVER  = 0x03,
} Group_Role;

typedef enum Group_Peer_Status {
    GS_NONE    = 0x00,
    GS_AWAY    = 0x01,
    GS_BUSY    = 0x02,
} Group_Peer_Status;

typedef enum Group_Voice_State {
    GV_ALL       = 0x00,
    GV_MODS      = 0x01,
    GV_FOUNDER   = 0x02,
} Group_Voice_State;

typedef enum GC_Conn_State {
    CS_NONE         = 0x00,
    CS_DISCONNECTED = 0x01,
    CS_CONNECTING   = 0x02,
    CS_CONNECTED    = 0x03,
    CS_LEAVING      = 0x04,
} GC_Conn_State;

typedef enum Group_Privacy_State {
    GI_PUBLIC   = 0x00,
    GI_PRIVATE  = 0x01,
} Group_Privacy_State;

typedef enum Group_Handshake_Join_Type {
    HJ_PUBLIC = 0x00,
    HJ_PRIVATE = 0x01,
} Group_Handshake_Join_Type;

typedef struct GC_SavedPeerInfo {
    uint8_t     public_key[ENC_PUBLIC_KEY_SIZE];
    Node_format tcp_relay;
    IP_Port     ip_port;
    bool        never_met;
} GC_SavedPeerInfo;

typedef struct GC_TimedOutPeer {
    GC_SavedPeerInfo addr;
    uint64_t    last_seen;
    uint64_t    last_reconn_try;
} GC_TimedOutPeer;

typedef bitwise uint32_t GC_Peer_Id_Value;

typedef struct GC_Peer_Id {
    GC_Peer_Id_Value value;
} GC_Peer_Id;

GC_Peer_Id gc_peer_id_from_int(uint32_t value);
uint32_t gc_peer_id_to_int(GC_Peer_Id peer_id);

typedef struct GC_Peer {
    uint8_t       nick[MAX_GC_NICK_SIZE];
    uint16_t      nick_length;
    uint8_t       status;

    Group_Role    role;
    GC_Peer_Id    peer_id;
    bool          ignore;

    GC_Connection gconn;
} GC_Peer;

typedef struct GC_SharedState {
    uint32_t    version;
    Extended_Public_Key founder_public_key;
    uint16_t    maxpeers;
    uint16_t    group_name_len;
    uint8_t     group_name[MAX_GC_GROUP_NAME_SIZE];
    Group_Privacy_State privacy_state;
    uint16_t    password_length;
    uint8_t     password[MAX_GC_PASSWORD_SIZE];
    uint8_t     mod_list_hash[MOD_MODERATION_HASH_SIZE];
    uint32_t    topic_lock;
    Group_Voice_State voice_state;
} GC_SharedState;

typedef struct GC_TopicInfo {
    uint32_t    version;
    uint16_t    checksum;
    uint16_t    length;
    uint8_t     topic[MAX_GC_TOPIC_SIZE];
    uint8_t     public_sig_key[SIG_PUBLIC_KEY_SIZE];
} GC_TopicInfo;

typedef struct GC_Chat_Secrets {
    Extended_Secret_Key chat_secret_key;
    Extended_Secret_Key self_secret_key;
} GC_Chat_Secrets;

typedef struct GC_Chat {
    Self_UDP_Status self_udp_status;
    IP_Port         self_ip_port;

    TCP_Connections *TOX_OWNED _Nullable tcp_conn;

    uint64_t        last_checked_tcp_relays;
    Group_Handshake_Join_Type join_type;

    GC_Peer *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(peers_cap) peers;
    uint32_t        num_peers;
    uint32_t        peers_cap;

    Moderation      moderation;

    GC_Conn_State   connection_state;

    GC_SharedState  shared_state;
    GC_SharedState  signed_state;
    uint8_t         shared_state_sig[SIGNATURE_SIZE];
    uint32_t        refused_version;

    GC_TopicInfo    topic_info;
    uint8_t         topic_sig[SIGNATURE_SIZE];
    uint16_t        topic_prev_checksum;
    uint64_t        topic_time_set;

    uint16_t    peers_checksum;
    uint16_t    roles_checksum;

    int         group_number;

    Extended_Public_Key chat_public_key;
    Extended_Public_Key self_public_key;
    GC_Chat_Secrets *TOX_OWNED _Nullable secrets;

    uint64_t    time_connected;
    uint64_t    last_ping_interval;
    uint64_t    last_sync_request;
    uint64_t    last_sync_response_peer_list;
    uint64_t    last_time_peers_loaded;

    uint8_t     connection_o_metre;
    uint64_t    connection_cooldown_timer;
    bool        block_handshakes;

    int32_t     saved_invites[MAX_GC_SAVED_INVITES];
    uint8_t     saved_invites_index;

    GC_SavedPeerInfo saved_peers[GC_MAX_SAVED_PEERS];
    Node_format own_relays[NUM_ONION_TCP_CONNECTIONS];
    uint16_t    num_own_relays;
    uint8_t     own_relays_checks;

    GC_TimedOutPeer timeout_list[MAX_GC_SAVED_TIMEOUTS];
    size_t      timeout_list_index;
    uint64_t    last_timed_out_reconn_try;

    uint16_t    never_met_index;
    uint64_t    last_never_met_try;

    bool        update_self_announces;
    uint64_t    last_self_announce_check;
    uint64_t    last_time_self_announce;
    uint8_t     announced_tcp_relay_pk[CRYPTO_PUBLIC_KEY_SIZE];

    uint8_t     m_group_public_key[CRYPTO_PUBLIC_KEY_SIZE];
    int         friend_connection_id;

    uint64_t    exit_time;
} GC_Chat;

#ifndef MESSENGER_DEFINED
#define MESSENGER_DEFINED
typedef struct Messenger Messenger;
typedef struct Messenger_Env Messenger_Env;
#endif /* MESSENGER_DEFINED */

typedef struct GC_Session {
    GC_Chat *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(chats_cap) chats;
    uint32_t num_chats;
    uint32_t chats_cap;
} GC_Session;

int peer_add(GC_Chat *_Nonnull chat, const Logger *_Nonnull log, const Memory *_Nonnull mem,
             const Memory *_Nonnull secure_mem, const Random *_Nonnull rng,
             const Mono_Time *_Nonnull mono_time, const IP_Port *_Nullable ipp,
             const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);

int unpack_gc_saved_peers(GC_Chat *_Nonnull chat, const Logger *_Nonnull log,
                          const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length);

int pack_gc_saved_peers(const GC_Chat *_Nonnull chat, const Logger *_Nonnull log,
                        uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length,
                        uint16_t *_Nullable processed);

uint16_t gc_make_sync_flags(const GC_Chat *_Nonnull chat, const GC_Connection *_Nonnull gconn,
                            uint16_t peers_checksum, uint16_t peer_count, uint32_t sstate_version,
                            uint32_t screds_version, uint16_t roles_checksum,
                            uint32_t topic_version, uint16_t topic_checksum);

void gc_state_sync_requested(GC_Connection *_Nonnull gconn, uint16_t roles_checksum);
void gc_state_sync_answered(GC_Connection *_Nonnull gconn);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_GROUP_COMMON_H */

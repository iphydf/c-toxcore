/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2015 Tox project.
 */

/**
 * An implementation of massive text only group chats.
 */

#include "group_chats.h"

#include <sodium.h>

#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include "DHT.h"
#include "Messenger.h"
#include "TCP_connection.h"
#include "attributes.h"
#include "bin_pack.h"
#include "bin_unpack.h"
#include "ccompat.h"
#include "crypto_core.h"
#include "friend_connection.h"
#include "group_announce.h"
#include "group_common.h"
#include "group_connection.h"
#include "group_moderation.h"
#include "group_pack.h"
#include "logger.h"
#include "mem.h"
#include "mono_time.h"
#include "net_crypto.h"
#include "network.h"
#include "onion_announce.h"
#include "onion_client.h"
#include "tox_event_struct.h"
#include "util.h"

/* The minimum size of a plaintext group handshake packet */
#define GC_MIN_HS_PACKET_PAYLOAD_SIZE (1U + ENC_PUBLIC_KEY_SIZE + SIG_PUBLIC_KEY_SIZE + 1U + 1U)

/* The minimum size of an encrypted group handshake packet. */
#define GC_MIN_ENCRYPTED_HS_PAYLOAD_SIZE (1U + ENC_PUBLIC_KEY_SIZE + ENC_PUBLIC_KEY_SIZE +\
                                          GC_MIN_HS_PACKET_PAYLOAD_SIZE + CRYPTO_NONCE_SIZE + CRYPTO_MAC_SIZE)

/* Size of a group's shared state in packed format */
#define GC_PACKED_SHARED_STATE_SIZE (EXT_PUBLIC_KEY_SIZE + sizeof(uint16_t) + MAX_GC_GROUP_NAME_SIZE +\
                                     sizeof(uint16_t) + 1U + sizeof(uint16_t) + MAX_GC_PASSWORD_SIZE +\
                                     MOD_MODERATION_HASH_SIZE + sizeof(uint32_t) + sizeof(uint32_t) + 1U)

/* Minimum size of a topic packet; includes topic length, public signature key, topic version and checksum */
#define GC_MIN_PACKED_TOPIC_INFO_SIZE (sizeof(uint16_t) + SIG_PUBLIC_KEY_SIZE + sizeof(uint32_t) + sizeof(uint16_t))

#define GC_SHARED_STATE_ENC_PACKET_SIZE (SIGNATURE_SIZE + GC_PACKED_SHARED_STATE_SIZE)

/* Size of the nonce that is hashed with the chat ID in a group probe */
#define GC_PROBE_NONCE_SIZE 32U

/* Header information attached to all broadcast messages: broadcast_type */
#define GC_BROADCAST_ENC_HEADER_SIZE 1U

/* Size of a group packet message ID */
#define GC_MESSAGE_ID_BYTES sizeof(uint64_t)

/* Size of a lossless ack packet */
#define GC_LOSSLESS_ACK_PACKET_SIZE (GC_MESSAGE_ID_BYTES + 1U)

/* Smallest possible size of an encrypted lossless payload.
 *
 * Data includes the message_id, group packet type, and the nonce and MAC for decryption.
 */
#define GC_MIN_LOSSLESS_PAYLOAD_SIZE (GC_MESSAGE_ID_BYTES + CRYPTO_NONCE_SIZE + 1U + CRYPTO_MAC_SIZE)

/* Smallest possible size of a lossy group packet */
#define GC_MIN_LOSSY_PAYLOAD_SIZE (GC_MIN_LOSSLESS_PAYLOAD_SIZE - GC_MESSAGE_ID_BYTES)

/* Maximum number of bytes to pad packets with.
 *
 * Packets are padded with a random number of zero bytes between zero and this value in order to hide
 * the true length of the message, which reduces the amount of metadata leaked through packet analysis.
 *
 * Note: This behaviour was copied from the toxcore encryption implementation in net_crypto.c.
 */
#define GC_MAX_PACKET_PADDING 8U

/* Minimum size of a ping packet, which contains the peer count, peer list checksum, shared state version,
 * sanctions list version, sanctions list checksum, topic version, and topic checksum
 */
#define GC_PING_PACKET_MIN_DATA_SIZE ((sizeof(uint16_t) * 4U) + (sizeof(uint32_t) * 3U))

/* How often in seconds we can send a group sync request packet */
#define GC_SYNC_REQUEST_LIMIT (GC_PING_TIMEOUT + 1U)

/* How often in seconds we can send the peer list to any peer in the group in a sync response */
#define GC_SYNC_RESPONSE_PEER_LIST_LIMIT 3U

/* How often in seconds we try to handshake with an unconfirmed peer */
#define GC_SEND_HANDSHAKE_INTERVAL 3U

/* How often in seconds we rotate session encryption keys with a peer */
#define GC_KEY_ROTATION_TIMEOUT (5U * 60U)

/* How often in seconds we try to reconnect to peers that recently timed out */
#define GC_TIMED_OUT_RECONN_TIMEOUT (GC_UNCONFIRMED_PEER_TIMEOUT * 3U)

/* How long in seconds before we stop trying to reconnect with a timed out peer */
#define GC_TIMED_OUT_STALE_TIMEOUT (60U * 15U)

/* The value the topic lock is set to when the topic lock is enabled. */
#define GC_TOPIC_LOCK_ENABLED 0U

/* Force refresh a DHT announcement for the group if we haven't refreshed after this interval */
#define GC_MAX_SELF_ANNOUNCE_INTERVAL (60U * 60U)

static_assert(CHAT_ID_SIZE == TOX_GROUP_CHAT_ID_SIZE,
              "CHAT_ID_SIZE must match TOX_GROUP_CHAT_ID_SIZE");

static_assert(ENC_PUBLIC_KEY_SIZE == TOX_PUBLIC_KEY_SIZE,
              "ENC_PUBLIC_KEY_SIZE must match TOX_PUBLIC_KEY_SIZE");

static_assert(GCC_BUFFER_SIZE <= UINT16_MAX,
              "GCC_BUFFER_SIZE must be <= UINT16_MAX)");

static_assert(MAX_GC_PACKET_CHUNK_SIZE < MAX_GC_PACKET_SIZE,
              "MAX_GC_PACKET_CHUNK_SIZE must be < MAX_GC_PACKET_SIZE");

static_assert(MAX_GC_PACKET_INCOMING_CHUNK_SIZE < MAX_GC_PACKET_SIZE,
              "MAX_GC_PACKET_INCOMING_CHUNK_SIZE must be < MAX_GC_PACKET_SIZE");

static_assert(MAX_GC_PACKET_INCOMING_CHUNK_SIZE >= MAX_GC_PACKET_CHUNK_SIZE,
              "MAX_GC_PACKET_INCOMING_CHUNK_SIZE must be >= MAX_GC_PACKET_CHUNK_SIZE");

// size of a lossless handshake packet - lossless packets can't/shouldn't be split up
static_assert(MAX_GC_PACKET_CHUNK_SIZE >= 171,
              "MAX_GC_PACKET_CHUNK_SIZE must be >= 171");

static_assert(MAX_GC_PACKET_INCOMING_CHUNK_SIZE >= 171,
              "MAX_GC_PACKET_INCOMING_CHUNK_SIZE must be >= 171");

// group_moderation constants assume this is the max packet size.
static_assert(MAX_GC_PACKET_SIZE >= 50000,
              "MAX_GC_PACKET_SIZE doesn't match constants in group_moderation.h");

static_assert(MAX_GC_PACKET_SIZE <= UINT16_MAX - MAX_GC_PACKET_CHUNK_SIZE,
              "MAX_GC_PACKET_SIZE must be <= UINT16_MAX - MAX_GC_PACKET_CHUNK_SIZE");

static_assert(MAX_GC_PACKET_SIZE <= UINT16_MAX - MAX_GC_PACKET_INCOMING_CHUNK_SIZE,
              "MAX_GC_PACKET_SIZE must be <= UINT16_MAX - MAX_GC_PACKET_INCOMING_CHUNK_SIZE");

/** Types of broadcast messages. */
typedef enum Group_Message_Type {
    GC_MESSAGE_TYPE_NORMAL = 0x00,
    GC_MESSAGE_TYPE_ACTION = 0x01,
} Group_Message_Type;

/** Types of handshake request packets. */
typedef enum Group_Handshake_Packet_Type {
    GH_REQUEST  = 0x00,  // Requests a handshake
    GH_RESPONSE = 0x01,  // Responds to a handshake request
} Group_Handshake_Packet_Type;

/** Types of handshake requests (within a handshake request packet). */
typedef enum Group_Handshake_Request_Type {
    HS_INVITE_REQUEST     = 0x00,   // Requests an invite to the group
    HS_PEER_INFO_EXCHANGE = 0x01,   // Requests a peer info exchange
} Group_Handshake_Request_Type;

/** These bitmasks determine what group state info a peer is requesting in a sync request */
typedef enum Group_Sync_Flags {
    GF_PEERS      = (1 << 0), // 1
    GF_TOPIC      = (1 << 1), // 2
    GF_STATE      = (1 << 2), // 4
} Group_Sync_Flags;

/** Non-owning peer display fields for packing/unpacking peer info packets. */
typedef struct GC_Peer_Info {
    uint8_t  nick[MAX_GC_NICK_SIZE];
    uint16_t nick_length;
    uint8_t  status;
} GC_Peer_Info;

static bool self_gc_is_founder(const GC_Chat *_Nonnull chat);
static bool group_number_valid(const GC_Session *_Nonnull c, int group_number);
static bool peer_update(GC_Peer *_Nonnull curr_peer, const GC_Peer_Info *_Nonnull peer);
static void group_delete_at(GC_Session *_Nonnull c, Messenger *_Nullable m, const Messenger_Env *_Nullable env, Ev *_Nullable ev, int group_number);
static void add_tcp_relays_to_chat(GC_Chat *_Nonnull chat, const Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev);
static void create_gc_session_keypair(const Logger *_Nonnull log, const Random *_Nonnull rng,
                                      uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                      uint8_t secret_key[_Nonnull CRYPTO_SECRET_KEY_SIZE]);
static bool load_gc_peer(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev,
                         const GC_SavedPeerInfo *_Nonnull addr);
static size_t load_gc_saved_peers(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev);
static bool saved_peer_is_valid(const GC_SavedPeerInfo *_Nonnull saved_peer);
static bool sign_gc_shared_state(GC_Chat *_Nonnull chat, const Logger *_Nonnull log);
static bool broadcast_gc_mod_list(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env);
static bool broadcast_gc_shared_state(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env);
static bool update_gc_sanctions_list(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                     const uint8_t public_sig_key[_Nonnull SIG_PUBLIC_KEY_SIZE]);
static bool update_gc_topic(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                            const uint8_t public_sig_key[_Nonnull SIG_PUBLIC_KEY_SIZE]);
static bool send_gc_set_observer(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                 const Extended_Public_Key *_Nonnull target_ext_pk,
                                 const uint8_t *_Nonnull TOX_COUNTED_BY(length) sanction_data, uint16_t length,
                                 bool add_obs);
static int re_sign_current_topic(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env);

#define GC_INVALID_PEER_ID_VALUE ((force GC_Peer_Id_Value)-1)

static GC_Peer_Id gc_invalid_peer_id(void)
{
    const GC_Peer_Id invalid = {GC_INVALID_PEER_ID_VALUE};
    return invalid;
}

static bool gc_peer_id_is_valid(GC_Peer_Id peer_id)
{
    return peer_id.value != GC_INVALID_PEER_ID_VALUE;
}

GC_Peer_Id gc_peer_id_from_int(uint32_t value)
{
    const GC_Peer_Id peer_id = {(force GC_Peer_Id_Value)value};
    return peer_id;
}

uint32_t gc_peer_id_to_int(GC_Peer_Id peer_id)
{
    return (force uint32_t)peer_id.value;
}

static GC_Peer_Id gc_unknown_peer_id(void)
{
    return gc_peer_id_from_int(0);
}

/* ============================================================================
 * Tox Event Helpers & Enum Conversions
 * ============================================================================ */

static void gc_event_peer_public_key(const GC_Chat *_Nonnull chat, GC_Peer_Id peer_id,
                                     uint8_t public_key[_Nonnull TOX_PUBLIC_KEY_SIZE])
{
    if (gc_get_peer_public_key_by_peer_id(chat, peer_id, public_key) != 0) {
        memzero(public_key, TOX_PUBLIC_KEY_SIZE);
    }
}

static Tox_User_Status gc_status_to_tox(uint8_t status)
{
    switch (status) {
        case GS_AWAY:
            return TOX_USER_STATUS_AWAY;

        case GS_BUSY:
            return TOX_USER_STATUS_BUSY;

        default:
            return TOX_USER_STATUS_NONE;
    }
}

static Tox_Group_Privacy_State gc_privacy_state_to_tox(Group_Privacy_State state)
{
    return state == GI_PRIVATE ? TOX_GROUP_PRIVACY_STATE_PRIVATE : TOX_GROUP_PRIVACY_STATE_PUBLIC;
}

static Tox_Group_Voice_State gc_voice_state_to_tox(Group_Voice_State state)
{
    switch (state) {
        case GV_MODS:
            return TOX_GROUP_VOICE_STATE_MODERATOR;

        case GV_FOUNDER:
            return TOX_GROUP_VOICE_STATE_FOUNDER;

        default:
            return TOX_GROUP_VOICE_STATE_ALL;
    }
}

static Tox_Group_Exit_Type gc_exit_type_to_tox(Group_Exit_Type exit_type)
{
    switch (exit_type) {
        case GC_EXIT_TYPE_QUIT:
            return TOX_GROUP_EXIT_TYPE_QUIT;

        case GC_EXIT_TYPE_TIMEOUT:
            return TOX_GROUP_EXIT_TYPE_TIMEOUT;

        case GC_EXIT_TYPE_DISCONNECTED:
            return TOX_GROUP_EXIT_TYPE_DISCONNECTED;

        case GC_EXIT_TYPE_SELF_DISCONNECTED:
            return TOX_GROUP_EXIT_TYPE_SELF_DISCONNECTED;

        case GC_EXIT_TYPE_KICKED:
            return TOX_GROUP_EXIT_TYPE_KICK;

        case GC_EXIT_TYPE_SYNC_ERR:
        default:
            return TOX_GROUP_EXIT_TYPE_SYNC_ERROR;
    }
}

static Tox_Group_Join_Fail gc_join_fail_to_tox(uint8_t fail_type)
{
    switch (fail_type) {
        case GJ_GROUP_FULL:
            return TOX_GROUP_JOIN_FAIL_PEER_LIMIT;

        case GJ_INVALID_PASSWORD:
            return TOX_GROUP_JOIN_FAIL_INVALID_PASSWORD;

        default:
            return TOX_GROUP_JOIN_FAIL_UNKNOWN;
    }
}

static Tox_Group_Mod_Event gc_mod_event_to_tox(Group_Moderation_Event mod_type)
{
    switch (mod_type) {
        case MV_KICK:
            return TOX_GROUP_MOD_EVENT_KICK;

        case MV_OBSERVER:
            return TOX_GROUP_MOD_EVENT_OBSERVER;

        case MV_USER:
            return TOX_GROUP_MOD_EVENT_USER;

        case MV_MOD:
            return TOX_GROUP_MOD_EVENT_MODERATOR;

        default:
            return TOX_GROUP_MOD_EVENT_KICK;
    }
}

static void emit_gc_moderation_event(const GC_Chat *_Nonnull chat, Tox_Events_State *_Nullable events,
                                     GC_Peer_Id source_peer_id, GC_Peer_Id target_peer_id,
                                     Group_Moderation_Event mod_type)
{
    if (events == nullptr) {
        return;
    }

    uint8_t source_pk[TOX_PUBLIC_KEY_SIZE] = {0};
    uint8_t target_pk[TOX_PUBLIC_KEY_SIZE] = {0};
    gc_event_peer_public_key(chat, source_peer_id, source_pk);
    gc_event_peer_public_key(chat, target_peer_id, target_pk);

    tox_events_handle_group_moderation((uint32_t)chat->group_number,
                                       get_chat_id(&chat->chat_public_key),
                                       gc_peer_id_to_int(source_peer_id), source_pk,
                                       gc_peer_id_to_int(target_peer_id), target_pk,
                                       gc_mod_event_to_tox(mod_type),
                                       events);
}

/* ============================================================================
 * Safe C Ownership Cleanup, Move, and Dynamic Array Resizing Helpers
 * ============================================================================ */

static void reset_gc_peer_non_owning(GC_Peer *_Nonnull peer)
{
    memzero(peer->nick, sizeof(peer->nick));
    peer->nick_length = 0;
    peer->status = 0;
    peer->role = GR_FOUNDER;
    peer->peer_id = gc_peer_id_from_int(0);
    peer->ignore = false;
}

static void cleanup_gc_peer(GC_Peer *TOX_EMPTIES _Nonnull peer)
{
    reset_gc_peer_non_owning(peer);
    gcc_peer_cleanup(&peer->gconn);
}

static void move_gc_peer(GC_Peer *_Nonnull dst, GC_Peer *TOX_EMPTIES _Nonnull src)
{
    memcpy(dst->nick, src->nick, sizeof(dst->nick));
    dst->nick_length = src->nick_length;
    dst->status = src->status;
    dst->role = src->role;
    dst->peer_id = src->peer_id;
    dst->ignore = src->ignore;
    reset_gc_peer_non_owning(src);
    gcc_move_connection(&dst->gconn, &src->gconn);
}

static bool resize_gc_peers(GC_Chat *_Nonnull chat, uint32_t new_cap)
{
    if (new_cap == 0) {
        if (chat->peers != nullptr) {
            for (uint32_t i = 0; i < chat->peers_cap; ++i) {
                cleanup_gc_peer(&chat->peers[i]);
            }

            GC_Peer *old = TOX_TAKE(chat->peers);
            TOX_SET(chat->peers, chat->peers_cap, nullptr, 0);
            cleanup_gc_peer(old);
            free(old);
        }

        chat->num_peers = 0;
        return true;
    }

    GC_Peer *new_peers = (GC_Peer *)calloc(new_cap, sizeof(GC_Peer));

    if (new_peers == nullptr) {
        return false;
    }

    const uint32_t copy_count = min_u32(chat->num_peers, min_u32(chat->peers_cap, new_cap));

    if (chat->peers != nullptr) {
        for (uint32_t i = 0; i < copy_count; ++i) {
            move_gc_peer(&new_peers[i], &chat->peers[i]);
        }

        for (uint32_t i = copy_count; i < chat->peers_cap; ++i) {
            cleanup_gc_peer(&chat->peers[i]);
        }
    }

    GC_Peer *old = TOX_TAKE(chat->peers);
    TOX_SET(chat->peers, chat->peers_cap, new_peers, new_cap);

    if (old != nullptr) {
        cleanup_gc_peer(old);
        free(old);
    }

    if (chat->num_peers > new_cap) {
        chat->num_peers = new_cap;
    }

    return true;
}

static void reset_moderation_non_owning(Moderation *_Nonnull mod)
{
    const Mod_Sanction_Creds zero_creds = {0};
    mod->sanctions_creds = zero_creds;
    memzero(mod->founder_public_sig_key, sizeof(mod->founder_public_sig_key));
    memzero(mod->self_public_sig_key, sizeof(mod->self_public_sig_key));
    mod->shared_state_version = 0;
}

static void move_moderation(Moderation *_Nonnull dst, Moderation *TOX_EMPTIES _Nonnull src)
{
    moderation_cleanup(dst);

    dst->sanctions_creds = src->sanctions_creds;
    memcpy(dst->founder_public_sig_key, src->founder_public_sig_key, sizeof(dst->founder_public_sig_key));
    memcpy(dst->self_public_sig_key, src->self_public_sig_key, sizeof(dst->self_public_sig_key));
    dst->shared_state_version = src->shared_state_version;

    reset_moderation_non_owning(src);

    const uint16_t n_sanc = src->num_sanctions;
    Mod_Sanction *sanc = TOX_TAKE(src->sanctions);
    TOX_SET(src->sanctions, src->num_sanctions, nullptr, 0);
    TOX_SET(dst->sanctions, dst->num_sanctions, sanc, n_sanc);

    const uint16_t n_mods = src->num_mods;
    Mod_List_Entry *mods = TOX_TAKE(src->mods);
    TOX_SET(src->mods, src->num_mods, nullptr, 0);
    TOX_SET(dst->mods, dst->num_mods, mods, n_mods);
}

/** @brief Forget which friends we invited. Friend numbers start at 0. */
static void clear_saved_invites(GC_Chat *_Nonnull chat)
{
    for (uint32_t i = 0; i < MAX_GC_SAVED_INVITES; ++i) {
        chat->saved_invites[i] = -1;
    }

    chat->saved_invites_index = 0;
}

static void reset_gc_chat_non_owning(GC_Chat *_Nonnull chat)
{
    chat->self_udp_status = SELF_UDP_STATUS_NONE;
    ipport_reset(&chat->self_ip_port);
    chat->last_checked_tcp_relays = 0;
    chat->join_type = HJ_PUBLIC;
    chat->num_peers = 0;
    reset_moderation_non_owning(&chat->moderation);
    chat->connection_state = CS_NONE;

    crypto_memzero(chat->shared_state.password, sizeof(chat->shared_state.password));
    crypto_memzero(chat->signed_state.password, sizeof(chat->signed_state.password));
    const GC_SharedState zero_ss = {0};
    chat->shared_state = zero_ss;
    chat->signed_state = zero_ss;
    memzero(chat->shared_state_sig, sizeof(chat->shared_state_sig));
    chat->refused_version = 0;

    const GC_TopicInfo zero_topic = {0};
    chat->topic_info = zero_topic;
    memzero(chat->topic_sig, sizeof(chat->topic_sig));
    chat->topic_prev_checksum = 0;
    chat->topic_time_set = 0;

    chat->peers_checksum = 0;
    chat->roles_checksum = 0;
    chat->group_number = 0;

    const Extended_Public_Key zero_epk = {0};
    chat->chat_public_key = zero_epk;
    chat->self_public_key = zero_epk;

    chat->time_connected = 0;
    chat->last_ping_interval = 0;
    chat->last_sync_request = 0;
    chat->last_sync_response_peer_list = 0;
    chat->last_time_peers_loaded = 0;

    chat->connection_o_metre = 0;
    chat->connection_cooldown_timer = 0;
    chat->block_handshakes = false;

    clear_saved_invites(chat);

    const GC_SavedPeerInfo zero_sp = {0};
    for (uint16_t i = 0; i < GC_MAX_SAVED_PEERS; ++i) {
        chat->saved_peers[i] = zero_sp;
    }

    for (uint16_t i = 0; i < NUM_ONION_TCP_CONNECTIONS; ++i) {
        chat->own_relays[i] = empty_node_format;
    }

    chat->num_own_relays = 0;
    chat->own_relays_checks = 0;

    const GC_TimedOutPeer zero_to = {0};
    for (size_t i = 0; i < MAX_GC_SAVED_TIMEOUTS; ++i) {
        chat->timeout_list[i] = zero_to;
    }

    chat->timeout_list_index = 0;
    chat->last_timed_out_reconn_try = 0;
    chat->never_met_index = 0;
    chat->last_never_met_try = 0;

    chat->update_self_announces = false;
    chat->last_self_announce_check = 0;
    chat->last_time_self_announce = 0;
    memzero(chat->announced_tcp_relay_pk, sizeof(chat->announced_tcp_relay_pk));
    memzero(chat->m_group_public_key, sizeof(chat->m_group_public_key));
    chat->friend_connection_id = -1;
    chat->exit_time = 0;
}

static void wipe_and_free_chat_secrets(GC_Chat_Secrets *TOX_OWNED _Nullable secrets)
{
    if (secrets == nullptr) {
        return;
    }

    crypto_memzero(secrets->chat_secret_key.enc, sizeof(secrets->chat_secret_key.enc));
    crypto_memzero(secrets->chat_secret_key.sig, sizeof(secrets->chat_secret_key.sig));
    crypto_memzero(secrets->self_secret_key.enc, sizeof(secrets->self_secret_key.enc));
    crypto_memzero(secrets->self_secret_key.sig, sizeof(secrets->self_secret_key.sig));
    free(secrets);
}

static void cleanup_gc_chat_empties(GC_Chat *TOX_EMPTIES _Nonnull chat, Ev *_Nullable ev, const Logger *_Nullable log)
{
    reset_gc_chat_non_owning(chat);

    if (chat->peers != nullptr) {
        for (uint32_t i = 0; i < chat->peers_cap; ++i) {
            cleanup_gc_peer(&chat->peers[i]);
        }
    }

    TCP_Connections *tcp = TOX_TAKE(chat->tcp_conn);
    GC_Peer *peers = TOX_TAKE(chat->peers);
    TOX_SET(chat->peers, chat->peers_cap, nullptr, 0);
    moderation_cleanup(&chat->moderation);
    GC_Chat_Secrets *secrets = TOX_TAKE(chat->secrets);

    kill_tcp_connections(tcp, ev, log);

    if (peers != nullptr) {
        cleanup_gc_peer(peers);
        free(peers);
    }

    wipe_and_free_chat_secrets(secrets);
}

static void move_gc_chat(GC_Chat *_Nonnull dst, GC_Chat *TOX_EMPTIES _Nonnull src, Ev *_Nullable ev, const Logger *_Nullable log)
{
    cleanup_gc_chat_empties(dst, ev, log);

    dst->self_udp_status = src->self_udp_status;
    dst->self_ip_port = src->self_ip_port;
    dst->last_checked_tcp_relays = src->last_checked_tcp_relays;
    dst->join_type = src->join_type;
    dst->num_peers = src->num_peers;
    dst->connection_state = src->connection_state;
    dst->shared_state = src->shared_state;
    dst->signed_state = src->signed_state;
    memcpy(dst->shared_state_sig, src->shared_state_sig, sizeof(dst->shared_state_sig));
    dst->refused_version = src->refused_version;
    dst->topic_info = src->topic_info;
    memcpy(dst->topic_sig, src->topic_sig, sizeof(dst->topic_sig));
    dst->topic_prev_checksum = src->topic_prev_checksum;
    dst->topic_time_set = src->topic_time_set;
    dst->peers_checksum = src->peers_checksum;
    dst->roles_checksum = src->roles_checksum;
    dst->group_number = src->group_number;
    dst->chat_public_key = src->chat_public_key;
    dst->self_public_key = src->self_public_key;
    dst->time_connected = src->time_connected;
    dst->last_ping_interval = src->last_ping_interval;
    dst->last_sync_request = src->last_sync_request;
    dst->last_sync_response_peer_list = src->last_sync_response_peer_list;
    dst->last_time_peers_loaded = src->last_time_peers_loaded;
    dst->connection_o_metre = src->connection_o_metre;
    dst->connection_cooldown_timer = src->connection_cooldown_timer;
    dst->block_handshakes = src->block_handshakes;

    for (uint32_t i = 0; i < MAX_GC_SAVED_INVITES; ++i) {
        dst->saved_invites[i] = src->saved_invites[i];
    }

    dst->saved_invites_index = src->saved_invites_index;

    for (uint16_t i = 0; i < GC_MAX_SAVED_PEERS; ++i) {
        dst->saved_peers[i] = src->saved_peers[i];
    }

    for (uint16_t i = 0; i < NUM_ONION_TCP_CONNECTIONS; ++i) {
        dst->own_relays[i] = src->own_relays[i];
    }

    dst->num_own_relays = src->num_own_relays;
    dst->own_relays_checks = src->own_relays_checks;

    for (size_t i = 0; i < MAX_GC_SAVED_TIMEOUTS; ++i) {
        dst->timeout_list[i] = src->timeout_list[i];
    }

    dst->timeout_list_index = src->timeout_list_index;
    dst->last_timed_out_reconn_try = src->last_timed_out_reconn_try;
    dst->never_met_index = src->never_met_index;
    dst->last_never_met_try = src->last_never_met_try;
    dst->update_self_announces = src->update_self_announces;
    dst->last_self_announce_check = src->last_self_announce_check;
    dst->last_time_self_announce = src->last_time_self_announce;
    memcpy(dst->announced_tcp_relay_pk, src->announced_tcp_relay_pk, sizeof(dst->announced_tcp_relay_pk));
    memcpy(dst->m_group_public_key, src->m_group_public_key, sizeof(dst->m_group_public_key));
    dst->friend_connection_id = src->friend_connection_id;
    dst->exit_time = src->exit_time;

    reset_gc_chat_non_owning(src);

    dst->tcp_conn = TOX_TAKE(src->tcp_conn);

    const uint32_t p_cap = src->peers_cap;
    GC_Peer *p = TOX_TAKE(src->peers);
    TOX_SET(src->peers, src->peers_cap, nullptr, 0);
    TOX_SET(dst->peers, dst->peers_cap, p, p_cap);

    move_moderation(&dst->moderation, &src->moderation);
    dst->secrets = TOX_TAKE(src->secrets);
}

static void cleanup_gc_session_empties(GC_Session *TOX_EMPTIES _Nonnull c, Ev *_Nullable ev, const Logger *_Nullable log)
{
    if (c->chats != nullptr) {
        for (uint32_t i = 0; i < c->chats_cap; ++i) {
            cleanup_gc_chat_empties(&c->chats[i], ev, log);
        }
    }

    c->num_chats = 0;
    GC_Chat *old = TOX_TAKE(c->chats);
    TOX_SET(c->chats, c->chats_cap, nullptr, 0);

    if (old != nullptr) {
        cleanup_gc_chat_empties(old, ev, log);
        free(old);
    }
}

/** @brief Set the size of the groupchat list to n.
 *
 * Return true on success.
 */
static bool realloc_groupchats(GC_Session *_Nonnull c, uint32_t n, Ev *_Nullable ev, const Logger *_Nullable log)
{
    if (n == 0) {
        if (c->chats != nullptr) {
            for (uint32_t i = 0; i < c->chats_cap; ++i) {
                cleanup_gc_chat_empties(&c->chats[i], ev, log);
            }

            GC_Chat *old = TOX_TAKE(c->chats);
            TOX_SET(c->chats, c->chats_cap, nullptr, 0);
            cleanup_gc_chat_empties(old, ev, log);
            free(old);
        }

        c->num_chats = 0;
        return true;
    }

    GC_Chat *new_chats = (GC_Chat *)calloc(n, sizeof(GC_Chat));

    if (new_chats == nullptr) {
        return false;
    }

    const uint32_t copy_count = min_u32(c->num_chats, min_u32(c->chats_cap, n));

    if (c->chats != nullptr) {
        for (uint32_t i = 0; i < copy_count; ++i) {
            move_gc_chat(&new_chats[i], &c->chats[i], ev, log);
        }

        for (uint32_t i = copy_count; i < c->chats_cap; ++i) {
            cleanup_gc_chat_empties(&c->chats[i], ev, log);
        }
    }

    GC_Chat *old = TOX_TAKE(c->chats);
    TOX_SET(c->chats, c->chats_cap, new_chats, n);

    if (old != nullptr) {
        cleanup_gc_chat_empties(old, ev, log);
        free(old);
    }

    if (c->num_chats > n) {
        c->num_chats = n;
    }

    return true;
}

static void kill_group_friend_connection(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, GC_Chat *_Nonnull chat)
{
    if (chat->friend_connection_id != -1) {
        m_kill_group_connection(m, env, chat);
        // The next friend may get this id.
        chat->friend_connection_id = -1;
    }
}

uint16_t gc_get_wrapped_packet_size(uint16_t length, Net_Packet_Type packet_type)
{
    assert(length <= (packet_type == NET_PACKET_GC_LOSSY ? MAX_GC_CUSTOM_LOSSY_PACKET_SIZE : MAX_GC_PACKET_CHUNK_SIZE));

    const uint16_t min_header_size = packet_type == NET_PACKET_GC_LOSSY
                                     ? GC_MIN_LOSSY_PAYLOAD_SIZE
                                     : GC_MIN_LOSSLESS_PAYLOAD_SIZE;
    const uint16_t header_size = (uint16_t)(ENC_PUBLIC_KEY_SIZE + GC_MAX_PACKET_PADDING + min_header_size);

    assert(length <= UINT16_MAX - header_size);

    return (uint16_t)(length + header_size);
}

/** Return true if `peer_number` is our own. */
static bool peer_number_is_self(int peer_number)
{
    return peer_number == 0;
}

bool gc_peer_number_is_valid(const GC_Chat *chat, int peer_number)
{
    return peer_number >= 0
           && (uint32_t)peer_number < chat->num_peers
           && (uint32_t)peer_number < chat->peers_cap
           && chat->peers != nullptr;
}

static GC_Peer *_Nullable get_gc_peer(GC_Chat *_Nonnull chat, int peer_number)
{
    if (!gc_peer_number_is_valid(chat, peer_number) || chat->peers == nullptr || (uint32_t)peer_number >= chat->peers_cap) {
        return nullptr;
    }

    return &chat->peers[peer_number];
}

static const GC_Peer *_Nullable get_gc_peer_const(const GC_Chat *_Nonnull chat, int peer_number)
{
    if (!gc_peer_number_is_valid(chat, peer_number) || chat->peers == nullptr || (uint32_t)peer_number >= chat->peers_cap) {
        return nullptr;
    }

    return &chat->peers[peer_number];
}

/** Return our own peer, which every group has from when it's created. */
static GC_Peer *_Nonnull get_self_gc_peer(GC_Chat *_Nonnull chat)
{
    GC_Peer *self = get_gc_peer(chat, 0);

    if (self == nullptr) {
        logger_abort();
        abort();
    }

    return self;
}

static const GC_Peer *_Nonnull get_self_gc_peer_const(const GC_Chat *_Nonnull chat)
{
    const GC_Peer *self = get_gc_peer_const(chat, 0);

    if (self == nullptr) {
        logger_abort();
        abort();
    }

    return self;
}

GC_Connection *get_gc_connection(GC_Chat *chat, int peer_number)
{
    GC_Peer *peer = get_gc_peer(chat, peer_number);

    if (peer == nullptr) {
        return nullptr;
    }

    return &peer->gconn;
}

const GC_Connection *get_gc_connection_const(const GC_Chat *chat, int peer_number)
{
    const GC_Peer *peer = get_gc_peer_const(chat, peer_number);

    if (peer == nullptr) {
        return nullptr;
    }

    return &peer->gconn;
}

/** Returns the max packet size, not wrapped */
static uint16_t group_packet_max_packet_size(Net_Packet_Type net_packet_type)
{
    if (net_packet_type == NET_PACKET_GC_LOSSY) {
        return MAX_GC_CUSTOM_LOSSY_PACKET_SIZE;
    }

    return MAX_GC_PACKET_CHUNK_SIZE;
}

/** Returns the amount of empty padding a packet of designated length should have. */
static uint16_t group_packet_padding_length(uint16_t length, uint16_t max_length)
{
    if (length >= max_length) {
        return 0;
    }

    return (uint16_t)((max_length - length) % GC_MAX_PACKET_PADDING);
}

bool gc_get_self_nick(const GC_Chat *chat, uint8_t *TOX_COUNTED_BY_OR_NULL(nick_size) nick, uint32_t nick_size)
{
    const GC_Peer *peer = get_self_gc_peer_const(chat);
    const uint16_t len = min_u16(peer->nick_length, MAX_GC_NICK_SIZE);

    if (nick == nullptr || nick_size < len) {
        return false;
    }

    if (len > 0) {
        memcpy(nick, peer->nick, len);
    }

    return true;
}

uint16_t gc_get_self_nick_size(const GC_Chat *chat)
{
    return get_self_gc_peer_const(chat)->nick_length;
}

/** @brief Sets self nick to `nick`.
 *
 * Returns false if `nick` is null or `length` is greater than MAX_GC_NICK_SIZE.
 */
static bool self_gc_set_nick(GC_Chat *_Nonnull chat, const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) nick, uint16_t length)
{
    if (nick == nullptr || length > MAX_GC_NICK_SIZE) {
        return false;
    }

    GC_Peer *peer = get_self_gc_peer(chat);

    if (length > 0) {
        memcpy(peer->nick, nick, length);
    }

    peer->nick_length = length;

    return true;
}

Group_Role gc_get_self_role(const GC_Chat *chat)
{
    return get_self_gc_peer_const(chat)->role;
}

/** Sets self role. If role is invalid this function has no effect. */
static void self_gc_set_role(GC_Chat *_Nonnull chat, Group_Role role)
{
    if (role <= GR_OBSERVER) {
        get_self_gc_peer(chat)->role = role;
    }
}

uint8_t gc_get_self_status(const GC_Chat *chat)
{
    return get_self_gc_peer_const(chat)->status;
}

/** Sets self status. If status is invalid this function has no effect. */
static void self_gc_set_status(GC_Chat *_Nonnull chat, const Logger *_Nonnull log, Group_Peer_Status status)
{
    if (status == GS_NONE || status == GS_AWAY || status == GS_BUSY) {
        get_self_gc_peer(chat)->status = (uint8_t)status;
        return;
    }

    LOGGER_WARNING(log, "Attempting to set user status with invalid status: %u", (unsigned int)status);
}

GC_Peer_Id gc_get_self_peer_id(const GC_Chat *chat)
{
    return get_self_gc_peer_const(chat)->peer_id;
}

/** Sets self confirmed status. */
static void self_gc_set_confirmed(GC_Chat *_Nonnull chat, bool confirmed)
{
    get_self_gc_peer(chat)->gconn.confirmed = confirmed;
}

/** Returns true if self has the founder role */
static bool self_gc_is_founder(const GC_Chat *chat)
{
    return gc_get_self_role(chat) == GR_FOUNDER;
}

void gc_get_self_public_key(const GC_Chat *chat, uint8_t *TOX_COUNTED_BY_OR_NULL(ENC_PUBLIC_KEY_SIZE) public_key)
{
    if (public_key != nullptr) {
        memcpy(public_key, chat->self_public_key.enc, ENC_PUBLIC_KEY_SIZE);
    }
}

/**
 * Return true if `peer` has permission to speak according to the `voice_state`.
 */
static bool peer_has_voice(const GC_Peer *_Nonnull peer, Group_Voice_State voice_state)
{
    const Group_Role role = peer->role;

    switch (voice_state) {
        case GV_ALL:
            return role <= GR_USER;

        case GV_MODS:
            return role <= GR_MODERATOR;

        case GV_FOUNDER:
            return role == GR_FOUNDER;

        default:
            return false;
    }
}

/** @brief Packs a saved peer into `data` after the first `packed_len` bytes.
 *
 * Return false if buffer is too small.
 */
static bool pack_gc_saved_peer(const Logger *_Nonnull log, const GC_SavedPeerInfo *_Nonnull saved_peer,
                               uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length,
                               uint16_t *_Nonnull packed_len, uint16_t *_Nonnull count)
{
    if (!saved_peer_is_valid(saved_peer)) {
        return true;
    }

    int packed_ipp_len = 0;
    int packed_tcp_len = 0;

    if (ipport_isset(&saved_peer->ip_port)) {
        if (*packed_len > length) {
            return false;
        }

        packed_ipp_len = pack_ip_port(log, data + *packed_len, (uint16_t)(length - *packed_len), &saved_peer->ip_port);

        if (packed_ipp_len > 0) {
            if ((uint32_t)*packed_len + (uint32_t)packed_ipp_len > length) {
                return false;
            }

            *packed_len = (uint16_t)(*packed_len + (uint16_t)packed_ipp_len);
        }
    }

    if (ipport_isset(&saved_peer->tcp_relay.ip_port)) {
        if (*packed_len > length) {
            return false;
        }

        Node_format relay_arr[1] = {saved_peer->tcp_relay};
        packed_tcp_len = pack_nodes(log, data + *packed_len, (uint16_t)(length - *packed_len), relay_arr, 1);

        if (packed_tcp_len > 0) {
            if ((uint32_t)*packed_len + (uint32_t)packed_tcp_len > length) {
                return false;
            }

            *packed_len = (uint16_t)(*packed_len + (uint16_t)packed_tcp_len);
        }
    }

    if ((uint32_t)*packed_len + ENC_PUBLIC_KEY_SIZE > length) {
        return false;
    }

    if (packed_tcp_len > 0 || packed_ipp_len > 0) {
        memcpy(data + *packed_len, saved_peer->public_key, ENC_PUBLIC_KEY_SIZE);
        *packed_len = (uint16_t)(*packed_len + ENC_PUBLIC_KEY_SIZE);
        ++*count;
    } else {
        LOGGER_WARNING(log, "Failed to pack saved peer");
    }

    return true;
}

int pack_gc_saved_peers(const GC_Chat *chat, const Logger *log,
                        uint8_t *TOX_COUNTED_BY(length) data, uint16_t length,
                        uint16_t *processed)
{
    uint16_t packed_len = 0;
    uint16_t count = 0;
    const uint16_t num_own_relays = min_u16(chat->num_own_relays, NUM_ONION_TCP_CONNECTIONS);

    // Leave out the last few peers if there isn't enough space.
    for (uint16_t i = 0; i < GC_MAX_SAVED_PEERS && (uint32_t)count + num_own_relays < GC_MAX_SAVED_PEERS; ++i) {
        const GC_SavedPeerInfo *saved_peer = &chat->saved_peers[i];

        if (!saved_peer->never_met && !pack_gc_saved_peer(log, saved_peer, data, length, &packed_len, &count)) {
            return -1;
        }
    }

    for (uint16_t i = 0; i < num_own_relays; ++i) {
        GC_SavedPeerInfo own_relay = {0};
        memcpy(own_relay.public_key, chat->self_public_key.enc, ENC_PUBLIC_KEY_SIZE);
        own_relay.tcp_relay = chat->own_relays[i];

        if (!pack_gc_saved_peer(log, &own_relay, data, length, &packed_len, &count)) {
            return -1;
        }
    }

    for (uint16_t i = 0; i < GC_MAX_SAVED_PEERS && count < GC_MAX_SAVED_PEERS; ++i) {
        const GC_SavedPeerInfo *saved_peer = &chat->saved_peers[i];

        if (saved_peer->never_met && !pack_gc_saved_peer(log, saved_peer, data, length, &packed_len, &count)) {
            return -1;
        }
    }

    if (processed != nullptr) {
        *processed = packed_len;
    }

    return (int)count;
}

int unpack_gc_saved_peers(GC_Chat *chat, const Logger *log,
                          const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length)
{
    uint16_t count = 0;
    uint16_t unpacked_len = 0;

    for (size_t i = 0; unpacked_len < length && i < GC_MAX_SAVED_PEERS; ++i) {
        GC_SavedPeerInfo *saved_peer = &chat->saved_peers[i];

        const int ipp_len = unpack_ip_port(&saved_peer->ip_port, data + unpacked_len, (uint16_t)(length - unpacked_len));

        if (ipp_len > 0) {
            if ((uint32_t)unpacked_len + (uint32_t)ipp_len > length) {
                return -1;
            }

            unpacked_len = (uint16_t)(unpacked_len + (uint16_t)ipp_len);
        }

        if (unpacked_len > length) {
            return -1;
        }

        uint16_t tcp_len_processed = 0;
        Node_format relay_arr[1] = {empty_node_format};
        const int tcp_len = unpack_nodes(relay_arr, 1, &tcp_len_processed, data + unpacked_len,
                                         (uint16_t)(length - unpacked_len), true);

        if (tcp_len == 1 && tcp_len_processed > 0) {
            if ((uint32_t)unpacked_len + tcp_len_processed > length) {
                return -1;
            }

            saved_peer->tcp_relay = relay_arr[0];
            unpacked_len = (uint16_t)(unpacked_len + tcp_len_processed);
        } else if (ipp_len <= 0) {
            LOGGER_WARNING(log, "Failed to unpack saved peer: Invalid connection info.");
            return -1;
        }

        if ((uint32_t)unpacked_len + ENC_PUBLIC_KEY_SIZE > length) {
            return -1;
        }

        if (tcp_len > 0 || ipp_len > 0) {
            memcpy(saved_peer->public_key, data + unpacked_len, ENC_PUBLIC_KEY_SIZE);
            unpacked_len = (uint16_t)(unpacked_len + ENC_PUBLIC_KEY_SIZE);
            ++count;
        } else {
            LOGGER_ERROR(log, "Unpacked peer with bad connection info");
            return -1;
        }

        if (pk_equal(saved_peer->public_key, chat->self_public_key.enc)) {
            if (chat->num_own_relays < NUM_ONION_TCP_CONNECTIONS) {
                chat->own_relays[chat->num_own_relays] = saved_peer->tcp_relay;
                ++chat->num_own_relays;
            }

            const GC_SavedPeerInfo zero_sp = {0};
            *saved_peer = zero_sp;
        } else {
            // Peers that we never met come after our own relays.
            saved_peer->never_met = chat->num_own_relays > 0;
        }
    }

    return (int)count;
}

/** Returns true if chat privacy state is set to public. */
static bool is_public_chat(const GC_Chat *_Nonnull chat)
{
    return chat->shared_state.privacy_state == GI_PUBLIC;
}

/** Returns true if group is password protected */
static bool chat_is_password_protected(const GC_Chat *_Nonnull chat)
{
    return chat->shared_state.password_length > 0;
}

/** @brief Checks whether we typed a password that isn't in the shared state from the founder.
 *
 * Other peers have a newer state then.
 */
static bool has_unconfirmed_password(const GC_Chat *_Nonnull chat)
{
    const uint16_t len = min_u16(chat->shared_state.password_length, MAX_GC_PASSWORD_SIZE);
    return chat->signed_state.password_length != chat->shared_state.password_length
           || (len > 0 && memcmp(chat->signed_state.password, chat->shared_state.password, len) != 0);
}

/** Returns true if `password` matches the current group password. */
static bool validate_password(const GC_Chat *_Nonnull chat,
                              const uint8_t password[_Nonnull MAX_GC_PASSWORD_SIZE], uint16_t length)
{
    if (length > MAX_GC_PASSWORD_SIZE) {
        return false;
    }

    if (length != chat->shared_state.password_length) {
        return false;
    }

    if (length == 0) {
        return true;
    }

    return memcmp(chat->shared_state.password, password, length) == 0;
}

/** Returns true if `data` starts with the length and bytes of the current group password. */
static bool unpack_validate_password(const GC_Chat *_Nonnull chat,
                                     const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data, uint16_t length)
{
    if (data == nullptr || length < sizeof(uint16_t) + MAX_GC_PASSWORD_SIZE) {
        return false;
    }

    uint16_t password_length = 0;
    net_unpack_u16(data, &password_length);

    return validate_password(chat, data + sizeof(uint16_t), password_length);
}

/** @brief Returns the chat object that contains a peer with a public key equal to `id`.
 *
 * `id` must be at least ENC_PUBLIC_KEY_SIZE bytes in length.
 */
static GC_Chat *_Nullable get_chat_by_id(GC_Session *_Nonnull c, const uint8_t id[_Nonnull ENC_PUBLIC_KEY_SIZE])
{
    if (c->chats == nullptr) {
        return nullptr;
    }

    const uint32_t limit = min_u32(c->num_chats, c->chats_cap);

    for (uint32_t i = 0; i < limit; ++i) {
        GC_Chat *chat = &c->chats[i];

        if (chat->connection_state == CS_NONE) {
            continue;
        }

        if (memcmp(id, chat->self_public_key.enc, ENC_PUBLIC_KEY_SIZE) == 0) {
            return chat;
        }

        if (get_peer_number_of_enc_pk(chat, id, false) != -1) {
            return chat;
        }
    }

    return nullptr;
}

/** @brief Returns the jenkins hash of a 32 byte public encryption key. */
uint32_t gc_get_pk_jenkins_hash(const uint8_t public_key[ENC_PUBLIC_KEY_SIZE])
{
    return jenkins_one_at_a_time_hash(public_key, ENC_PUBLIC_KEY_SIZE);
}

/** @brief Sets the sum of the public_key_hash of all confirmed peers.
 *
 * Must be called every time a peer is confirmed or deleted.
 */
static void set_gc_peerlist_checksum(GC_Chat *_Nonnull chat)
{
    uint16_t sum = 0;

    for (uint32_t i = 0; i < chat->num_peers; ++i) {
        const GC_Connection *gconn = get_gc_connection_const(chat, (int)i);

        if (gconn != nullptr && gconn->confirmed) {
            sum = (uint16_t)(sum + (uint16_t)gconn->public_key_hash);
        }
    }

    chat->peers_checksum = sum;
}

/** Returns a checksum of the topic currently set in `topic_info`. */
static uint16_t get_gc_topic_checksum(const GC_TopicInfo *_Nonnull topic_info)
{
    const uint16_t len = min_u16(topic_info->length, MAX_GC_TOPIC_SIZE);
    return data_checksum(topic_info->topic, len);
}

int get_peer_number_of_enc_pk(const GC_Chat *chat, const uint8_t public_enc_key[ENC_PUBLIC_KEY_SIZE], bool confirmed)
{
    for (uint32_t i = 0; i < chat->num_peers; ++i) {
        const GC_Connection *gconn = get_gc_connection_const(chat, (int)i);

        if (gconn == nullptr) {
            continue;
        }

        if (gconn->pending_delete) {
            continue;
        }

        if (confirmed && !gconn->confirmed) {
            continue;
        }

        if (memcmp(gconn->addr.public_key.enc, public_enc_key, ENC_PUBLIC_KEY_SIZE) == 0) {
            return (int)i;
        }
    }

    return -1;
}

/** @brief Check if peer associated with `public_sig_key` is in peer list.
 *
 * Returns the peer number if peer is in the peer list.
 * Returns -1 if peer is not in the peer list.
 */
static int get_peer_number_of_sig_pk(const GC_Chat *_Nonnull chat,
                                     const uint8_t public_sig_key[_Nonnull SIG_PUBLIC_KEY_SIZE])
{
    for (uint32_t i = 0; i < chat->num_peers; ++i) {
        const GC_Connection *gconn = get_gc_connection_const(chat, (int)i);

        if (gconn == nullptr) {
            continue;
        }

        if (memcmp(get_sig_pk(&gconn->addr.public_key), public_sig_key, SIG_PUBLIC_KEY_SIZE) == 0) {
            return (int)i;
        }
    }

    return -1;
}

static bool gc_get_enc_pk_from_sig_pk(const GC_Chat *_Nonnull chat,
                                      uint8_t public_key[_Nonnull ENC_PUBLIC_KEY_SIZE],
                                      const uint8_t public_sig_key[_Nonnull SIG_PUBLIC_KEY_SIZE])
{
    for (uint32_t i = 0; i < chat->num_peers; ++i) {
        const GC_Connection *gconn = get_gc_connection_const(chat, (int)i);

        if (gconn == nullptr) {
            continue;
        }

        const Extended_Public_Key *full_pk = &gconn->addr.public_key;

        if (memcmp(public_sig_key, get_sig_pk(full_pk), SIG_PUBLIC_KEY_SIZE) == 0) {
            memcpy(public_key, get_enc_key(full_pk), ENC_PUBLIC_KEY_SIZE);
            return true;
        }
    }

    return false;
}

static int random_gc_peer_number(const GC_Chat *_Nonnull chat, const Random *_Nonnull rng)
{
    if (chat->num_peers <= 1) {
        return -1;
    }

    const uint32_t base = random_range_u32(rng, chat->num_peers - 1U);

    for (uint32_t i = 0; i < chat->num_peers - 1U; ++i) {
        const uint32_t index = 1U + (base + i) % (chat->num_peers - 1U);
        const GC_Connection *rand_gconn = get_gc_connection_const(chat, (int)index);

        if (rand_gconn == nullptr) {
            return -1;
        }

        if (!rand_gconn->pending_delete && rand_gconn->confirmed) {
            return (int)index;
        }
    }

    return -1;
}

/** @brief Returns the peer number associated with peer_id.
 * Returns -1 if peer_id is invalid.
 */
static int get_peer_number_of_peer_id(const GC_Chat *_Nonnull chat, GC_Peer_Id peer_id)
{
    if (chat->peers == nullptr) {
        return -1;
    }

    const uint32_t limit = min_u32(chat->num_peers, chat->peers_cap);

    for (uint32_t i = 0; i < limit; ++i) {
        if (chat->peers[i].peer_id.value == peer_id.value) {
            return (int)i;
        }
    }

    return -1;
}

/** @brief Returns a unique peer ID.
 * Returns UINT32_MAX if all possible peer ID's are taken.
 *
 * These ID's are permanently assigned to a peer when they join the group and should be
 * considered arbitrary values.
 */
static GC_Peer_Id get_new_peer_id(const GC_Chat *_Nonnull chat)
{
    for (uint32_t i = 0; i < UINT32_MAX - 1U; ++i) {
        const GC_Peer_Id peer_id = gc_peer_id_from_int(i);

        if (get_peer_number_of_peer_id(chat, peer_id) == -1) {
            return peer_id;
        }
    }

    return gc_invalid_peer_id();
}

/** @brief Sets the password for the group (locally only).
 *
 * Return true on success.
 */
static bool set_gc_password_local(GC_Chat *_Nonnull chat,
                                  const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) passwd, uint16_t length)
{
    if (length > MAX_GC_PASSWORD_SIZE) {
        return false;
    }

    // Clear the rest of the old password. The founder signs the whole buffer, but we only save the new one.
    memzero(chat->shared_state.password, MAX_GC_PASSWORD_SIZE);

    if (passwd == nullptr || length == 0) {
        chat->shared_state.password_length = 0;
    } else {
        chat->shared_state.password_length = length;
        memcpy(chat->shared_state.password, passwd, length);
    }

    return true;
}

/** @brief Sets the local shared state to `version`.
 *
 * This should always be called instead of setting the variables manually.
 */
static void set_gc_shared_state_version(GC_Chat *_Nonnull chat, uint32_t version)
{
    chat->shared_state.version = version;
    chat->moderation.shared_state_version = version;
}

/** @brief Expands the chat_id into the extended chat public key (encryption key + signature key).
 *
 * @param dest must have room for EXT_PUBLIC_KEY_SIZE bytes.
 *
 * Return true on success.
 */
static bool expand_chat_id(Extended_Public_Key *_Nonnull dest, const uint8_t chat_id[_Nonnull CHAT_ID_SIZE])
{
    assert(dest != nullptr);

    const int ret = crypto_sign_ed25519_pk_to_curve25519(dest->enc, chat_id);
    memcpy(dest->sig, chat_id, SIG_PUBLIC_KEY_SIZE);

    return ret != -1;
}

/** Copies peer connect info from `gconn` to `addr`. */
static void copy_gc_saved_peer(const Random *_Nonnull rng, const GC_Connection *_Nonnull gconn, GC_SavedPeerInfo *_Nonnull addr)
{
    if (!gcc_copy_tcp_relay(rng, &addr->tcp_relay, gconn)) {
        addr->tcp_relay = empty_node_format;
    }

    addr->ip_port = gconn->addr.ip_port;
    addr->never_met = !gconn->confirmed;
    memcpy(addr->public_key, gconn->addr.public_key.enc, ENC_PUBLIC_KEY_SIZE);
}

/** Return true if `saved_peer` has either a valid IP_Port or a valid TCP relay. */
static bool saved_peer_is_valid(const GC_SavedPeerInfo *saved_peer)
{
    return ipport_isset(&saved_peer->ip_port) || ipport_isset(&saved_peer->tcp_relay.ip_port);
}

/** @brief Returns the index of the saved peers entry for `public_key`.
 * Returns -1 if key is not found.
 */
static int saved_peer_index(const GC_Chat *_Nonnull chat, const uint8_t public_key[_Nonnull ENC_PUBLIC_KEY_SIZE])
{
    for (uint16_t i = 0; i < GC_MAX_SAVED_PEERS; ++i) {
        const GC_SavedPeerInfo *saved_peer = &chat->saved_peers[i];

        if (memcmp(saved_peer->public_key, public_key, ENC_PUBLIC_KEY_SIZE) == 0) {
            return (int)i;
        }
    }

    return -1;
}

/** @brief Removes entry containing `public_key` from the saved peers list. */
static void saved_peers_remove_entry(GC_Chat *_Nonnull chat, const uint8_t public_key[_Nonnull ENC_PUBLIC_KEY_SIZE])
{
    const int idx = saved_peer_index(chat, public_key);

    if (idx < 0 || (uint16_t)idx >= GC_MAX_SAVED_PEERS) {
        return;
    }

    const GC_SavedPeerInfo zero_sp = {0};
    chat->saved_peers[idx] = zero_sp;
}

/** @brief Returns the index of the first vacant entry in saved peers list.
 *
 * If `public_key` is non-null and already exists in the list, its index will be returned.
 *
 * A vacant entry is an entry that does not have either an IP_port or tcp relay set (invalid),
 * or an entry containing info on a peer that is not presently online (offline).
 *
 * Invalid entries are given priority over offline entries. We take the offline entry
 * that we haven't heard from for the longest time.
 *
 * Returns -1 if there are no vacant indices.
 */
static int saved_peers_get_new_index(const GC_Chat *_Nonnull chat,
                                     const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(ENC_PUBLIC_KEY_SIZE) public_key)
{
    if (public_key != nullptr) {
        const int idx = saved_peer_index(chat, public_key);

        if (idx != -1) {
            return idx;
        }
    }

    // first check for invalid spots
    for (uint16_t i = 0; i < GC_MAX_SAVED_PEERS; ++i) {
        const GC_SavedPeerInfo *saved_peer = &chat->saved_peers[i];

        if (!saved_peer_is_valid(saved_peer)) {
            return (int)i;
        }
    }

    // now look for entries with offline peers
    for (int i = (int)GC_MAX_SAVED_PEERS - 1; i >= 0; --i) {
        const GC_SavedPeerInfo *saved_peer = &chat->saved_peers[i];
        const int peernumber = get_peer_number_of_enc_pk(chat, saved_peer->public_key, true);

        if (peernumber < 0) {
            return i;
        }
    }

    return -1;
}

/** @brief Attempts to add peer at `peer_number` to the saved peer list.
 *
 * If an entry already exists it will be updated.
 *
 * Older peers will only be overwritten if the peer is no longer
 * present in the chat. This gives priority to more stable connections.
 *
 * This function should be called every time a new peer joins the group.
 */
static void add_gc_saved_peers(GC_Chat *_Nonnull chat, const Random *_Nonnull rng, int peer_number)
{
    const GC_Connection *gconn = get_gc_connection_const(chat, peer_number);

    if (gconn == nullptr) {
        return;
    }

    GC_SavedPeerInfo new_entry = {0};
    copy_gc_saved_peer(rng, gconn, &new_entry);

    const int idx = saved_peers_get_new_index(chat, new_entry.public_key);

    if (idx < 0 || (uint16_t)idx >= GC_MAX_SAVED_PEERS) {
        return;
    }

    for (int i = idx; i > 0; --i) {
        chat->saved_peers[i] = chat->saved_peers[i - 1];
    }

    chat->saved_peers[0] = new_entry;
}

/** @brief Saves a peer that another member told us about.
 *
 * If it's offline, we try to connect to it later.
 */
static void add_gc_peer_never_met(GC_Chat *_Nonnull chat, const Random *_Nonnull rng, int peer_number)
{
    const GC_Connection *gconn = get_gc_connection_const(chat, peer_number);

    if (gconn == nullptr) {
        return;
    }

    GC_SavedPeerInfo new_entry = {0};
    copy_gc_saved_peer(rng, gconn, &new_entry);

    const int known_idx = saved_peer_index(chat, new_entry.public_key);

    if (known_idx >= 0 && (uint16_t)known_idx < GC_MAX_SAVED_PEERS) {
        if (chat->saved_peers[known_idx].never_met) {
            chat->saved_peers[known_idx] = new_entry;
        }

        return;
    }

    int free_idx = -1;
    uint16_t num_never_met = 0;

    for (uint16_t i = 0; i < GC_MAX_SAVED_PEERS; ++i) {
        if (!saved_peer_is_valid(&chat->saved_peers[i])) {
            free_idx = (int)i;
        } else if (chat->saved_peers[i].never_met) {
            ++num_never_met;
        }
    }

    if (free_idx >= 0 && (uint16_t)free_idx < GC_MAX_SAVED_PEERS && num_never_met < GC_MAX_SAVED_PEERS_NEVER_MET) {
        chat->saved_peers[free_idx] = new_entry;
    }
}

/** @brief Finds the first vacant spot in the saved peers list and fills it with a present
 * peer who isn't already in the list.
 *
 * This function should be called after a confirmed peer exits the group.
 */
static void refresh_gc_saved_peers(GC_Chat *_Nonnull chat, const Random *_Nonnull rng)
{
    const int idx = saved_peers_get_new_index(chat, nullptr);

    if (idx < 0 || (uint16_t)idx >= GC_MAX_SAVED_PEERS) {
        return;
    }

    for (uint32_t i = 1; i < chat->num_peers; ++i) {
        const GC_Connection *gconn = get_gc_connection_const(chat, (int)i);

        if (gconn == nullptr || !gconn->confirmed) {
            continue;
        }

        if (saved_peer_index(chat, gconn->addr.public_key.enc) == -1) {
            GC_SavedPeerInfo entry = {0};
            copy_gc_saved_peer(rng, gconn, &entry);
            chat->saved_peers[idx] = entry;
            return;
        }
    }
}

/** Returns the number of confirmed peers in peerlist. */
static uint16_t get_gc_confirmed_numpeers(const GC_Chat *_Nonnull chat)
{
    uint16_t count = 0;

    for (uint32_t i = 0; i < chat->num_peers; ++i) {
        const GC_Connection *gconn = get_gc_connection_const(chat, (int)i);

        if (gconn != nullptr && gconn->confirmed) {
            ++count;
        }
    }

    return count;
}

/** @brief Returns the group's peer limit, or the default before we know it. */
static uint16_t get_gc_peer_limit(const GC_Chat *_Nonnull chat)
{
    return chat->shared_state.maxpeers > 0 ? chat->shared_state.maxpeers : MAX_GC_PEERS_DEFAULT;
}

/** Returns true if peer designated by `peer_number` is in the sanctions list as an observer. */
static bool peer_is_observer(const GC_Chat *_Nonnull chat, int peer_number)
{
    const GC_Connection *gconn = get_gc_connection_const(chat, peer_number);

    if (gconn == nullptr) {
        return false;
    }

    return sanctions_list_is_observer(&chat->moderation, get_enc_key(&gconn->addr.public_key));
}

static bool gconn_is_founder(const GC_Chat *_Nonnull chat, const GC_Connection *_Nonnull gconn)
{
    return pk_equal(chat->shared_state.founder_public_key.enc, gconn->addr.public_key.enc);
}

/** Returns true if peer designated by `peer_number` is the group founder. */
static bool peer_is_founder(const GC_Chat *_Nonnull chat, int peer_number)
{
    const GC_Connection *gconn = get_gc_connection_const(chat, peer_number);

    if (gconn == nullptr) {
        return false;
    }

    return gconn_is_founder(chat, gconn);
}

/** @brief Checks whether a peer may know a newer password than we do.
 *
 * The founder always knows the newest one. If we're not connected to anyone, we may have been offline
 * when it changed.
 */
static bool may_know_newer_password(const GC_Chat *_Nonnull chat, const GC_Connection *_Nonnull gconn)
{
    // One of the confirmed peers is ourselves.
    return !self_gc_is_founder(chat) && (gconn_is_founder(chat, gconn) || get_gc_confirmed_numpeers(chat) <= 1);
}

/** Returns true if peer designated by `peer_number` is in the moderator list. */
static bool peer_is_moderator(const GC_Chat *_Nonnull chat, int peer_number)
{
    const GC_Connection *gconn = get_gc_connection_const(chat, peer_number);

    if (gconn == nullptr) {
        return false;
    }

    if (peer_is_founder(chat, peer_number)) {
        return false;
    }

    return mod_list_verify_sig_pk(&chat->moderation, get_sig_pk(&gconn->addr.public_key));
}

/** Returns true if an observer set the topic, as far as we know. */
static bool topic_is_by_observer(const GC_Chat *_Nonnull chat)
{
    const int peer_number = get_peer_number_of_sig_pk(chat, chat->topic_info.public_sig_key);

    return peer_number >= 0 && peer_is_observer(chat, peer_number);
}

/** @brief Iterates through the peerlist and updates group roles according to the
 * current group state.
 *
 * Also updates the roles checksum. If a peer is in both lists, only the moderator
 * list counts.
 *
 * This should be called every time the moderator list or sanctions list changes,
 * and after a new peer is marked as confirmed.
 */
static void update_gc_peer_roles(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env)
{
    chat->roles_checksum = 0;

    if (chat->peers == nullptr) {
        return;
    }

    const uint32_t limit = min_u32(chat->num_peers, chat->peers_cap);

    for (uint32_t i = 0; i < limit; ++i) {
        const GC_Connection *gconn = get_gc_connection_const(chat, (int)i);

        if (gconn == nullptr || !gconn->confirmed) {
            continue;
        }

        const uint8_t first_byte = gconn->addr.public_key.enc[0];
        const bool is_founder = peer_is_founder(chat, (int)i);

        if (is_founder) {
            chat->peers[i].role = GR_FOUNDER;
            chat->roles_checksum = (uint16_t)(chat->roles_checksum + GR_FOUNDER + first_byte);
            continue;
        }

        const bool is_observer = peer_is_observer(chat, (int)i);
        const bool is_moderator = peer_is_moderator(chat, (int)i);
        const bool is_user = !(is_founder || is_moderator || is_observer);

        if (is_user) {
            chat->peers[i].role = GR_USER;
            chat->roles_checksum = (uint16_t)(chat->roles_checksum + GR_USER + first_byte);
            continue;
        }

        if (is_moderator) {
            chat->peers[i].role = GR_MODERATOR;
            chat->roles_checksum = (uint16_t)(chat->roles_checksum + GR_MODERATOR + first_byte);
            continue;
        }

        if (is_observer) {
            chat->peers[i].role = GR_OBSERVER;
            chat->roles_checksum = (uint16_t)(chat->roles_checksum + GR_OBSERVER + first_byte);
            continue;
        }
    }

    // New peers don't accept the topic of an observer.
    if (self_gc_is_founder(chat) && topic_is_by_observer(chat)
            && re_sign_current_topic(chat, m, env) != 0) {
        LOGGER_WARNING(env->log, "Failed to sign the topic of an observer");
    }
}

/** @brief Removes the first found offline mod from the mod list.
 *
 * Broadcasts the shared state and moderator list on success, as well as the updated
 * sanctions list if necessary.
 *
 * Returns false on failure.
 */
static bool prune_gc_mod_list(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env)
{
    if (chat->moderation.num_mods == 0 || chat->moderation.mods == nullptr) {
        return true;
    }

    uint8_t public_sig_key[SIG_PUBLIC_KEY_SIZE] = {0};
    bool pruned_mod = false;

    for (uint16_t i = 0; i < chat->moderation.num_mods; ++i) {
        memcpy(public_sig_key, chat->moderation.mods[i].public_sig_key, SIG_PUBLIC_KEY_SIZE);

        if (get_peer_number_of_sig_pk(chat, public_sig_key) == -1) {
            if (!mod_list_remove_index(&chat->moderation, i)) {
                continue;
            }

            pruned_mod = true;
            break;
        }
    }

    if (!pruned_mod) {
        return false;
    }

    uint8_t new_hash[MOD_MODERATION_HASH_SIZE] = {0};

    if (!mod_list_make_hash(&chat->moderation, new_hash)) {
        return false;
    }

    memcpy(chat->shared_state.mod_list_hash, new_hash, MOD_MODERATION_HASH_SIZE);

    return sign_gc_shared_state(chat, env->log)
           && broadcast_gc_shared_state(chat, m, env)
           && broadcast_gc_mod_list(chat, m, env)
           && update_gc_sanctions_list(chat, m, env, public_sig_key)
           && update_gc_topic(chat, m, env, public_sig_key);
}

static bool prune_gc_sanctions_list_inner(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
        const uint8_t target_enc_pk[_Nonnull ENC_PUBLIC_KEY_SIZE],
        const Extended_Public_Key *_Nonnull target_ext_pk)
{
    if (chat->secrets == nullptr) {
        return false;
    }

    uint8_t self_sig_sk[SIG_SECRET_KEY_SIZE] = {0};
    memcpy(self_sig_sk, get_sig_sk(&chat->secrets->self_secret_key), sizeof(self_sig_sk));

    const bool removed = sanctions_list_remove_observer(&chat->moderation, env->log, self_sig_sk, target_enc_pk, nullptr);
    crypto_memzero(self_sig_sk, sizeof(self_sig_sk));

    if (!removed) {
        LOGGER_WARNING(env->log, "Failed to remove entry from observer list");
        return false;
    }

    uint8_t data[MOD_SANCTIONS_CREDS_SIZE] = {0};
    const uint16_t length = sanctions_creds_pack(&chat->moderation.sanctions_creds, data);

    if (length != MOD_SANCTIONS_CREDS_SIZE) {
        LOGGER_ERROR(env->log, "Failed to pack credentials (invalid length: %u)", length);
        return false;
    }

    if (!send_gc_set_observer(chat, m, env, target_ext_pk, data, length, false)) {
        LOGGER_WARNING(env->log, "Failed to broadcast set observer");
        return false;
    }

    return true;
}

/** @brief Removes the first found offline sanctioned peer from the sanctions list and sends the
 * event to the rest of the group.
 *
 * @retval false on failure or if no presently sanctioned peer is offline.
 */
static bool prune_gc_sanctions_list(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env)
{
    if (chat->moderation.num_sanctions == 0 || chat->moderation.sanctions == nullptr) {
        return true;
    }

    for (uint16_t i = 0; i < chat->moderation.num_sanctions; ++i) {
        uint8_t target_enc_pk[ENC_PUBLIC_KEY_SIZE] = {0};
        memcpy(target_enc_pk, chat->moderation.sanctions[i].target_public_enc_key, ENC_PUBLIC_KEY_SIZE);

        const int peer_number = get_peer_number_of_enc_pk(chat, target_enc_pk, true);

        if (peer_number == -1) {
            Extended_Public_Key target_ext_pk = {0};
            memcpy(target_ext_pk.enc, target_enc_pk, ENC_PUBLIC_KEY_SIZE);
            memcpy(target_ext_pk.sig, chat->moderation.sanctions[i].setter_public_sig_key, SIG_PUBLIC_KEY_SIZE);
            return prune_gc_sanctions_list_inner(chat, m, env, target_enc_pk, &target_ext_pk);
        }
    }

    return false;
}

/** @brief Size of peer data that we pack for transfer (nick length must be accounted for separately).
 * packed data consists of: nick length, nick, and status.
 */
#define PACKED_GC_PEER_SIZE (sizeof(uint16_t) + MAX_GC_NICK_SIZE + sizeof(uint8_t))

/** @brief Packs peer info into data of maxlength length.
 *
 * Return length of packed peer on success.
 * Return -1 on failure.
 */
static int pack_gc_peer(uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length, const GC_Peer_Info *_Nonnull peer)
{
    if (PACKED_GC_PEER_SIZE > length) {
        return -1;
    }

    uint16_t packed_len = 0;

    net_pack_u16(data + packed_len, peer->nick_length);
    packed_len = (uint16_t)(packed_len + sizeof(uint16_t));
    memcpy(data + packed_len, peer->nick, MAX_GC_NICK_SIZE);
    packed_len = (uint16_t)(packed_len + MAX_GC_NICK_SIZE);
    data[packed_len] = peer->status;
    packed_len = (uint16_t)(packed_len + sizeof(uint8_t));

    return (int)packed_len;
}

/** @brief Unpacks peer info of size length into peer.
 *
 * Returns the length of processed data on success.
 * Returns -1 on failure.
 */
static int unpack_gc_peer(GC_Peer_Info *_Nonnull peer, const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (PACKED_GC_PEER_SIZE > length) {
        return -1;
    }

    uint16_t len_processed = 0;

    net_unpack_u16(data + len_processed, &peer->nick_length);
    len_processed = (uint16_t)(len_processed + sizeof(uint16_t));
    peer->nick_length = min_u16(MAX_GC_NICK_SIZE, peer->nick_length);
    memcpy(peer->nick, data + len_processed, MAX_GC_NICK_SIZE);
    len_processed = (uint16_t)(len_processed + MAX_GC_NICK_SIZE);
    peer->status = data[len_processed];
    len_processed = (uint16_t)(len_processed + sizeof(uint8_t));

    return (int)len_processed;
}

/** @brief Packs shared_state into data.
 *
 * @param data must have room for at least GC_PACKED_SHARED_STATE_SIZE bytes.
 *
 * Returns packed data length.
 */
static uint16_t pack_gc_shared_state(uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length,
                                     const GC_SharedState *_Nonnull shared_state)
{
    if (length < GC_PACKED_SHARED_STATE_SIZE) {
        return 0;
    }

    const uint8_t privacy_state = (uint8_t)shared_state->privacy_state;
    const uint8_t voice_state = (uint8_t)shared_state->voice_state;

    uint16_t packed_len = 0;

    // version is always first
    net_pack_u32(data + packed_len, shared_state->version);
    packed_len = (uint16_t)(packed_len + sizeof(uint32_t));

    memcpy(data + packed_len, shared_state->founder_public_key.enc, ENC_PUBLIC_KEY_SIZE);
    packed_len = (uint16_t)(packed_len + ENC_PUBLIC_KEY_SIZE);
    memcpy(data + packed_len, shared_state->founder_public_key.sig, SIG_PUBLIC_KEY_SIZE);
    packed_len = (uint16_t)(packed_len + SIG_PUBLIC_KEY_SIZE);
    net_pack_u16(data + packed_len, shared_state->maxpeers);
    packed_len = (uint16_t)(packed_len + sizeof(uint16_t));
    net_pack_u16(data + packed_len, shared_state->group_name_len);
    packed_len = (uint16_t)(packed_len + sizeof(uint16_t));
    memcpy(data + packed_len, shared_state->group_name, MAX_GC_GROUP_NAME_SIZE);
    packed_len = (uint16_t)(packed_len + MAX_GC_GROUP_NAME_SIZE);
    data[packed_len] = privacy_state;
    packed_len = (uint16_t)(packed_len + sizeof(uint8_t));
    net_pack_u16(data + packed_len, shared_state->password_length);
    packed_len = (uint16_t)(packed_len + sizeof(uint16_t));
    memcpy(data + packed_len, shared_state->password, MAX_GC_PASSWORD_SIZE);
    packed_len = (uint16_t)(packed_len + MAX_GC_PASSWORD_SIZE);
    memcpy(data + packed_len, shared_state->mod_list_hash, MOD_MODERATION_HASH_SIZE);
    packed_len = (uint16_t)(packed_len + MOD_MODERATION_HASH_SIZE);
    net_pack_u32(data + packed_len, shared_state->topic_lock);
    packed_len = (uint16_t)(packed_len + sizeof(uint32_t));
    data[packed_len] = voice_state;
    packed_len = (uint16_t)(packed_len + sizeof(uint8_t));

    return packed_len;
}

/** @brief Unpacks shared state data into shared_state.
 *
 * @param data must contain at least GC_PACKED_SHARED_STATE_SIZE bytes.
 *
 * Returns the length of processed data.
 */
static uint16_t unpack_gc_shared_state(GC_SharedState *_Nonnull shared_state,
                                       const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length < GC_PACKED_SHARED_STATE_SIZE) {
        return 0;
    }

    uint16_t len_processed = 0;

    // version is always first
    net_unpack_u32(data + len_processed, &shared_state->version);
    len_processed = (uint16_t)(len_processed + sizeof(uint32_t));

    memcpy(shared_state->founder_public_key.enc, data + len_processed, ENC_PUBLIC_KEY_SIZE);
    len_processed = (uint16_t)(len_processed + ENC_PUBLIC_KEY_SIZE);
    memcpy(shared_state->founder_public_key.sig, data + len_processed, SIG_PUBLIC_KEY_SIZE);
    len_processed = (uint16_t)(len_processed + SIG_PUBLIC_KEY_SIZE);
    net_unpack_u16(data + len_processed, &shared_state->maxpeers);
    len_processed = (uint16_t)(len_processed + sizeof(uint16_t));
    net_unpack_u16(data + len_processed, &shared_state->group_name_len);
    shared_state->group_name_len = min_u16(shared_state->group_name_len, MAX_GC_GROUP_NAME_SIZE);
    len_processed = (uint16_t)(len_processed + sizeof(uint16_t));
    memcpy(shared_state->group_name, data + len_processed, MAX_GC_GROUP_NAME_SIZE);
    len_processed = (uint16_t)(len_processed + MAX_GC_GROUP_NAME_SIZE);

    const uint8_t privacy_state = data[len_processed];
    len_processed = (uint16_t)(len_processed + sizeof(uint8_t));

    uint16_t password_length = 0;
    net_unpack_u16(data + len_processed, &password_length);
    len_processed = (uint16_t)(len_processed + sizeof(uint16_t));

    if (password_length > MAX_GC_PASSWORD_SIZE) {
        return 0;
    }

    shared_state->password_length = password_length;
    memcpy(shared_state->password, data + len_processed, MAX_GC_PASSWORD_SIZE);
    len_processed = (uint16_t)(len_processed + MAX_GC_PASSWORD_SIZE);
    memcpy(shared_state->mod_list_hash, data + len_processed, MOD_MODERATION_HASH_SIZE);
    len_processed = (uint16_t)(len_processed + MOD_MODERATION_HASH_SIZE);
    net_unpack_u32(data + len_processed, &shared_state->topic_lock);
    len_processed = (uint16_t)(len_processed + sizeof(uint32_t));

    const uint8_t voice_state = data[len_processed];
    len_processed = (uint16_t)(len_processed + sizeof(uint8_t));

    group_voice_state_from_int(voice_state, &shared_state->voice_state);
    group_privacy_state_from_int(privacy_state, &shared_state->privacy_state);

    return len_processed;
}

/** @brief Packs topic info into data.
 *
 * @param data must have room for at least topic length + GC_MIN_PACKED_TOPIC_INFO_SIZE bytes.
 *
 * Returns packed data length.
 */
static uint16_t pack_gc_topic_info(uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length,
                                   const GC_TopicInfo *_Nonnull topic_info)
{
    const uint16_t topic_length = min_u16(topic_info->length, MAX_GC_TOPIC_SIZE);

    if (length < (uint32_t)topic_length + GC_MIN_PACKED_TOPIC_INFO_SIZE) {
        return 0;
    }

    uint16_t packed_len = 0;

    net_pack_u32(data + packed_len, topic_info->version);
    packed_len = (uint16_t)(packed_len + sizeof(uint32_t));
    net_pack_u16(data + packed_len, topic_info->checksum);
    packed_len = (uint16_t)(packed_len + sizeof(uint16_t));
    net_pack_u16(data + packed_len, topic_length);
    packed_len = (uint16_t)(packed_len + sizeof(uint16_t));

    if (topic_length > 0) {
        memcpy(data + packed_len, topic_info->topic, topic_length);
        packed_len = (uint16_t)(packed_len + topic_length);
    }

    memcpy(data + packed_len, topic_info->public_sig_key, SIG_PUBLIC_KEY_SIZE);
    packed_len = (uint16_t)(packed_len + SIG_PUBLIC_KEY_SIZE);

    return packed_len;
}

/** @brief Unpacks topic info into `topic_info`.
 *
 * Returns -1 on failure.
 * Returns the length of the processed data on success.
 */
static int unpack_gc_topic_info(GC_TopicInfo *_Nonnull topic_info,
                                const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length < sizeof(uint16_t) + sizeof(uint16_t) + sizeof(uint32_t)) {
        return -1;
    }

    uint16_t len_processed = 0;

    net_unpack_u32(data + len_processed, &topic_info->version);
    len_processed = (uint16_t)(len_processed + sizeof(uint32_t));
    net_unpack_u16(data + len_processed, &topic_info->checksum);
    len_processed = (uint16_t)(len_processed + sizeof(uint16_t));
    net_unpack_u16(data + len_processed, &topic_info->length);
    len_processed = (uint16_t)(len_processed + sizeof(uint16_t));

    if (topic_info->length > MAX_GC_TOPIC_SIZE) {
        topic_info->length = MAX_GC_TOPIC_SIZE;
    }

    if ((uint32_t)(length - len_processed) < (uint32_t)topic_info->length + SIG_PUBLIC_KEY_SIZE) {
        return -1;
    }

    if (topic_info->length > 0) {
        memcpy(topic_info->topic, data + len_processed, topic_info->length);
        len_processed = (uint16_t)(len_processed + topic_info->length);
    }

    memcpy(topic_info->public_sig_key, data + len_processed, SIG_PUBLIC_KEY_SIZE);
    len_processed = (uint16_t)(len_processed + SIG_PUBLIC_KEY_SIZE);

    return (int)len_processed;
}

/** @brief Creates a shared state packet and puts it in data.
 * Packet includes shared state signature and packed shared state info.
 * data must have room for at least GC_SHARED_STATE_ENC_PACKET_SIZE bytes.
 *
 * Returns packet length on success.
 * Returns -1 on failure.
 */
static int make_gc_shared_state_packet(const GC_Chat *_Nonnull chat,
                                       uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length < GC_SHARED_STATE_ENC_PACKET_SIZE) {
        return -1;
    }

    memcpy(data, chat->shared_state_sig, SIGNATURE_SIZE);
    const uint16_t header_len = SIGNATURE_SIZE;

    const uint16_t packed_len = pack_gc_shared_state(data + header_len, (uint16_t)(length - header_len), &chat->signed_state);

    if (packed_len != GC_PACKED_SHARED_STATE_SIZE) {
        return -1;
    }

    return (int)(header_len + packed_len);
}

/** @brief Return true if the shared state has a valid signature. */
static bool shared_state_sig_is_valid(const GC_Chat *_Nonnull chat)
{
    uint8_t packet[GC_SHARED_STATE_ENC_PACKET_SIZE] = {0};

    return make_gc_shared_state_packet(chat, packet, sizeof(packet)) == (int)GC_SHARED_STATE_ENC_PACKET_SIZE
           && crypto_signature_verify(packet, packet + SIGNATURE_SIZE, GC_PACKED_SHARED_STATE_SIZE,
                                      get_sig_pk(&chat->chat_public_key));
}

/** @brief Creates a signature for the group's shared state in packed form.
 *
 * This function only works for the Founder.
 *
 * Returns true on success and increments the shared state version.
 */
static bool sign_gc_shared_state(GC_Chat *chat, const Logger *log)
{
    if (!self_gc_is_founder(chat)) {
        LOGGER_ERROR(log, "Failed to sign shared state (invalid permission)");
        return false;
    }

    if (chat->secrets == nullptr) {
        LOGGER_ERROR(log, "Failed to sign shared state (missing secrets)");
        return false;
    }

    if (chat->shared_state.version != UINT32_MAX) {
        /* improbable, but an overflow would break everything */
        set_gc_shared_state_version(chat, chat->shared_state.version + 1U);
    } else {
        LOGGER_WARNING(log, "Shared state version wraparound");
    }

    uint8_t shared_state[GC_PACKED_SHARED_STATE_SIZE] = {0};
    const uint16_t packed_len = pack_gc_shared_state(shared_state, sizeof(shared_state), &chat->shared_state);

    if (packed_len != GC_PACKED_SHARED_STATE_SIZE) {
        set_gc_shared_state_version(chat, chat->shared_state.version - 1U);
        LOGGER_ERROR(log, "Failed to pack shared state");
        return false;
    }

    uint8_t chat_sig_sk[SIG_SECRET_KEY_SIZE] = {0};
    memcpy(chat_sig_sk, get_sig_sk(&chat->secrets->chat_secret_key), sizeof(chat_sig_sk));

    const bool ok = crypto_signature_create(chat->shared_state_sig, shared_state, packed_len, chat_sig_sk);
    crypto_memzero(chat_sig_sk, sizeof(chat_sig_sk));

    if (!ok) {
        set_gc_shared_state_version(chat, chat->shared_state.version - 1U);
        LOGGER_ERROR(log, "Failed to sign shared state");
        return false;
    }

    chat->signed_state = chat->shared_state;

    return true;
}

/** @brief Decrypts a packet from a peer.
 *
 * During a key rotation, we accept packets with both keys until the peer uses the new one.
 *
 * Return length of decrypted data on success.
 * Return -1 on failure.
 */
static int decrypt_group_packet(const Memory *_Nonnull mem, GC_Connection *_Nonnull gconn,
                                const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length,
                                uint8_t *_Nonnull TOX_COUNTED_BY(length - CRYPTO_NONCE_SIZE - CRYPTO_MAC_SIZE) plain)
{
    if (gconn->session_keys == nullptr || length <= CRYPTO_NONCE_SIZE + CRYPTO_MAC_SIZE) {
        return -1;
    }

    GC_Session_Keys *const keys = gconn->session_keys;
    const uint8_t *const encrypted = packet + CRYPTO_NONCE_SIZE;
    const uint16_t encrypted_len = (uint16_t)(length - CRYPTO_NONCE_SIZE);

    int plain_len = decrypt_data_symmetric(mem, keys->shared_key, packet, encrypted, encrypted_len, plain);

    if (plain_len >= 0) {
        if (gconn->has_old_shared_key) {
            crypto_memzero(keys->other_shared_key, sizeof(keys->other_shared_key));
            gconn->has_old_shared_key = false;
        }

        return plain_len;
    }

    if (!gconn->has_old_shared_key && !gconn->has_new_shared_key) {
        return plain_len;
    }

    plain_len = decrypt_data_symmetric(mem, keys->other_shared_key, packet, encrypted, encrypted_len, plain);

    // The peer uses the new key now, so we can too.
    if (plain_len >= 0 && gconn->has_new_shared_key) {
        memcpy(keys->shared_key, keys->other_shared_key, sizeof(keys->shared_key));
        crypto_memzero(keys->other_shared_key, sizeof(keys->other_shared_key));
        gconn->has_new_shared_key = false;
    }

    return plain_len;
}

/** @brief Decrypts the first packet of the next session, and starts that session.
 *
 * Return length of decrypted data on success.
 * Return -1 on failure.
 */
static int decrypt_next_session_packet(const Memory *_Nonnull mem, GC_Connection *_Nonnull gconn,
                                       const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length,
                                       uint8_t *_Nonnull TOX_COUNTED_BY(length - CRYPTO_NONCE_SIZE - CRYPTO_MAC_SIZE) plain)
{
    if (gconn->session_keys == nullptr || length <= CRYPTO_NONCE_SIZE + CRYPTO_MAC_SIZE) {
        return -1;
    }

    const int plain_len = decrypt_data_symmetric(mem, gconn->session_keys->next_shared_key, packet,
                          packet + CRYPTO_NONCE_SIZE,
                          (size_t)(length - CRYPTO_NONCE_SIZE), plain);

    if (plain_len >= 0) {
        gcc_start_next_session(gconn);
    }

    return plain_len;
}

/** @brief Decrypts data using the shared key associated with `gconn`.
 *
 * The packet payload should begin with a nonce.
 *
 * @param message_id should be set to NULL for lossy packets.
 *
 * Returns length of the plaintext data on success.
 * Return -1 if encrypted payload length is invalid.
 * Return -2 on decryption failure.
 * Return -3 if plaintext payload length is invalid.
 */
static int group_packet_unwrap(const Logger *_Nonnull log, const Memory *_Nonnull mem, GC_Connection *_Nonnull gconn,
                               uint8_t *_Nonnull TOX_COUNTED_BY(data_size) data, uint16_t data_size,
                               uint64_t *_Nullable message_id, uint8_t *_Nonnull packet_type,
                               const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length)
{
    assert(data != nullptr);
    assert(packet != nullptr);

    if (length <= CRYPTO_NONCE_SIZE) {
        LOGGER_FATAL(log, "Invalid packet length: %u", length);
        return -1;
    }

    if (length <= CRYPTO_NONCE_SIZE + CRYPTO_MAC_SIZE) {
        return -2;
    }

    // Anyone can encrypt with an all-zero key.
    if (!gconn->has_shared_key || gconn->session_keys == nullptr) {
        return -2;
    }

    const uint16_t plain_cap = (uint16_t)(length - CRYPTO_NONCE_SIZE - CRYPTO_MAC_SIZE);
    uint8_t *plain = (uint8_t *)calloc(plain_cap, 1);

    if (plain == nullptr) {
        LOGGER_ERROR(log, "Failed to allocate memory for plain data buffer");
        return -1;
    }

    int plain_len = decrypt_group_packet(mem, gconn, packet, length, plain);

    // A session always starts with a lossless packet.
    if (plain_len < 0 && gconn->has_next_session && message_id != nullptr) {
        plain_len = decrypt_next_session_packet(mem, gconn, packet, length, plain);
    }

    if (plain_len <= 0 || plain_len > (int)plain_cap) {
        free(plain);
        return plain_len == 0 ? -3 : -2;
    }

    /* The packet type, and the message id of a lossless packet. */
    const int header_len = message_id != nullptr ? (int)(1U + GC_MESSAGE_ID_BYTES) : 1;

    if (plain_len < header_len) {
        free(plain);
        return -3;
    }

    /* remove padding */
    uint16_t offset = 0;

    while (offset < plain_cap && plain[offset] == 0) {
        ++offset;
        --plain_len;

        if (plain_len < header_len) {
            free(plain);
            return -3;
        }
    }

    if ((uint32_t)offset + (uint32_t)plain_len > plain_cap) {
        free(plain);
        return -3;
    }

    *packet_type = plain[offset];

    if (message_id != nullptr) {
        net_unpack_u64(plain + offset + sizeof(uint8_t), message_id);
    }

    plain_len -= header_len;

    if (plain_len > (int)data_size) {
        free(plain);
        return -3;
    }

    if (plain_len > 0) {
        memcpy(data, plain + offset + (uint16_t)header_len, (size_t)plain_len);
    }

    free(plain);

    return plain_len;
}

int group_packet_wrap(
    const Logger *log, const Memory *mem, const Random *rng,
    const uint8_t self_pk[ENC_PUBLIC_KEY_SIZE],
    const uint8_t shared_key[CRYPTO_SHARED_KEY_SIZE],
    uint8_t *TOX_COUNTED_BY(packet_size) packet, uint16_t packet_size,
    const uint8_t *TOX_COUNTED_BY_OR_NULL(length) data, uint16_t length,
    uint64_t message_id, uint8_t gp_packet_type, Net_Packet_Type net_packet_type)
{
    const uint16_t max_packet_size = group_packet_max_packet_size(net_packet_type);
    const uint16_t padding_len = group_packet_padding_length(length, max_packet_size);
    const uint16_t enc_header_len = net_packet_type == NET_PACKET_GC_LOSSLESS ? (uint16_t)(1U + GC_MESSAGE_ID_BYTES) : 1U;
    const uint32_t min_packet_size = (uint32_t)length + padding_len + enc_header_len + CRYPTO_MAC_SIZE + 1U
                                     + ENC_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE;

    if (min_packet_size > packet_size) {
        LOGGER_ERROR(log, "Invalid packet buffer size: %u", packet_size);
        return -1;
    }

    if (length > max_packet_size) {
        LOGGER_ERROR(log, "Packet payload size (%u) exceeds maximum (%u)", length, max_packet_size);
        return -1;
    }

    const uint16_t plain_len = (uint16_t)(padding_len + enc_header_len + length);
    uint8_t *plain = (uint8_t *)calloc(plain_len, 1);

    if (plain == nullptr) {
        return -1;
    }

    plain[padding_len] = gp_packet_type;

    if (net_packet_type == NET_PACKET_GC_LOSSLESS) {
        net_pack_u64(plain + padding_len + sizeof(uint8_t), message_id);
    }

    if (length > 0 && data != nullptr) {
        memcpy(plain + padding_len + enc_header_len, data, length);
    }

    uint8_t nonce[CRYPTO_NONCE_SIZE] = {0};
    random_nonce(rng, nonce);

    const uint16_t encrypt_buf_size = (uint16_t)(plain_len + CRYPTO_MAC_SIZE);

    uint8_t *encrypt = (uint8_t *)calloc(encrypt_buf_size, 1);

    if (encrypt == nullptr) {
        free(plain);
        return -2;
    }

    const int enc_len = encrypt_data_symmetric(mem, shared_key, nonce, plain, plain_len, encrypt);

    free(plain);

    if (enc_len != (int)encrypt_buf_size) {
        LOGGER_ERROR(log, "encryption failed. packet type: 0x%02x, enc_len: %d", gp_packet_type, enc_len);
        free(encrypt);
        return -3;
    }

    packet[0] = (uint8_t)net_packet_type;
    memcpy(packet + 1, self_pk, ENC_PUBLIC_KEY_SIZE);
    memcpy(packet + 1 + ENC_PUBLIC_KEY_SIZE, nonce, CRYPTO_NONCE_SIZE);
    memcpy(packet + 1 + ENC_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE, encrypt, (size_t)enc_len);

    free(encrypt);

    return (int)(1U + ENC_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE + (uint32_t)enc_len);
}

/** @brief Sends a lossy packet to peer_number in chat instance.
 *
 * Returns true on success.
 */
static bool send_lossy_group_packet(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                    int peer_number, const uint8_t *_Nonnull TOX_COUNTED_BY(length) data,
                                    uint16_t length, uint8_t packet_type)
{
    assert(length <= MAX_GC_CUSTOM_LOSSY_PACKET_SIZE);

    const GC_Connection *gconn = get_gc_connection_const(chat, peer_number);

    if (gconn == nullptr || !gconn->handshaked || gconn->pending_delete || gconn->session_keys == nullptr) {
        return false;
    }

    if (length == 0) {
        return false;
    }

    const uint16_t packet_size = gc_get_wrapped_packet_size(length, NET_PACKET_GC_LOSSY);
    uint8_t *packet = (uint8_t *)calloc(packet_size, 1);

    if (packet == nullptr) {
        return false;
    }

    const int len = group_packet_wrap(
                        env->log, m->mem, m->rng, chat->self_public_key.enc, gconn->session_keys->shared_key, packet,
                        packet_size, data, length, 0, packet_type, NET_PACKET_GC_LOSSY);

    if (len < 0 || (uint16_t)len > packet_size) {
        LOGGER_ERROR(env->log, "Failed to encrypt packet (type: 0x%02x, error: %d)", packet_type, len);
        free(packet);
        return false;
    }

    const bool ret = gcc_send_packet(chat, m, env, peer_number, packet, (uint16_t)len);

    free(packet);

    return ret;
}

/** @brief Sends a lossless packet to peer_number in chat instance.
 *
 * Returns true on success.
 */
static bool send_lossless_group_packet(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                       int peer_number,
                                       const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data, uint16_t length,
                                       uint8_t packet_type)
{
    assert(length <= MAX_GC_PACKET_SIZE);

    const GC_Connection *gconn = get_gc_connection_const(chat, peer_number);

    if (gconn == nullptr || !gconn->handshaked || gconn->pending_delete) {
        return false;
    }

    if (length > MAX_GC_PACKET_CHUNK_SIZE) {
        if (data == nullptr) {
            return false;
        }

        return gcc_send_lossless_packet_fragments(chat, m, env, peer_number, data, length, packet_type);
    }

    return gcc_send_lossless_packet(chat, m, env, peer_number, data, length, packet_type) == 0;
}

static bool gc_sync_request_limited(const Mono_Time *_Nonnull mono_time, const GC_Chat *_Nonnull chat)
{
    return !mono_time_is_timeout(mono_time, chat->last_sync_request, GC_SYNC_REQUEST_LIMIT);
}

/** @brief Sends a group sync request to peer.
 *
 * Returns true on success or if sync request timeout has not expired.
 */
static bool send_gc_sync_request(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                 int peer_number, uint16_t sync_flags)
{
    if (gc_sync_request_limited(env->mono_time, chat)) {
        return true;
    }

    chat->last_sync_request = mono_time_get(env->mono_time);

    uint8_t data[(sizeof(uint16_t) * 2U) + MAX_GC_PASSWORD_SIZE] = {0};
    uint16_t length = sizeof(uint16_t);

    net_pack_u16(data, sync_flags);

    if (chat_is_password_protected(chat)) {
        net_pack_u16(data + length, chat->shared_state.password_length);
        length = (uint16_t)(length + sizeof(uint16_t));

        memcpy(data + length, chat->shared_state.password, MAX_GC_PASSWORD_SIZE);
        length = (uint16_t)(length + MAX_GC_PASSWORD_SIZE);
    }

    if (!send_lossless_group_packet(chat, m, env, peer_number, data, length, GP_SYNC_REQUEST)) {
        return false;
    }

    // Only a request for peers gets sync responses.
    if ((sync_flags & GF_PEERS) > 0) {
        GC_Connection *gconn = get_gc_connection(chat, peer_number);

        if (gconn != nullptr) {
            gconn->sync_requested = true;
            gconn->sync_responses = 0;
        }
    }

    return true;
}

/** @brief Sends a sync response packet to peer designated by `peer_number`.
 *
 * Return true on success.
 */
static bool send_gc_sync_response(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                  int peer_number,
                                  const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data, uint16_t length)
{
    return send_lossless_group_packet(chat, m, env, peer_number, data, length, GP_SYNC_RESPONSE);
}

static bool send_gc_peer_exchange(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, int peer_number);
static bool send_gc_handshake_packet(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                     int peer_number, uint8_t handshake_type, uint8_t request_type, uint8_t join_type);
static bool send_gc_oob_handshake_request(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
        int peer_number);
static int get_gc_peer_public_key(const GC_Chat *_Nonnull chat, int peer_number,
                                  uint8_t public_key[_Nonnull ENC_PUBLIC_KEY_SIZE]);
static bool send_peer_shared_state(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, int peer_number);
static bool send_peer_mod_list(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, int peer_number);
static bool send_peer_sanctions_list(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, int peer_number);
static bool send_peer_topic(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, int peer_number);
static bool group_topic_lock_enabled(const GC_Chat *_Nonnull chat);
static bool send_gc_peer_info_request(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, int peer_number);

/** @brief Exchanges peer info with a peer that didn't let us in.
 *
 * This happens if we found the peer before one of us was in the group.
 *
 * Returns true on success, or if there is nothing to do.
 */
static bool send_gc_known_peer_exchange(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                        const uint8_t public_key[_Nonnull ENC_PUBLIC_KEY_SIZE])
{
    const int peer_number = get_peer_number_of_enc_pk(chat, public_key, false);
    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr || !gconn->handshaked || gconn->confirmed
            || gconn->pending_handshake_type != HS_INVITE_REQUEST) {
        return true;
    }

    gconn->pending_handshake_type = HS_PEER_INFO_EXCHANGE;

    return send_gc_peer_exchange(chat, m, env, peer_number);
}

/** @brief Unpacks a sync announce.
 *
 * If the announced peer is not already confirmed, we attempt to
 * initiate a peer info exchange with them.
 *
 * Return true on success (whether or not the peer was added).
 */
static bool unpack_gc_sync_announce(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev,
                                    const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, const uint16_t length)
{
    GC_Announce announce_arr[1] = {0};

    const int unpacked_announces = gca_unpack_announces_list(env->log, data, length, announce_arr, 1);

    if (unpacked_announces <= 0) {
        LOGGER_WARNING(env->log, "Failed to unpack announces: %d", unpacked_announces);
        return false;
    }

    const GC_Announce *announce = &announce_arr[0];

    if (memcmp(announce->peer_public_key, chat->self_public_key.enc, ENC_PUBLIC_KEY_SIZE) == 0) {
        LOGGER_WARNING(env->log, "Attempted to unpack our own announce");
        return true;
    }

    if (!gca_is_valid_announce(announce)) {
        LOGGER_WARNING(env->log, "got invalid announce");
        return false;
    }

    int new_peer_number = -1;

    if (announce->ip_port_is_set) {
        new_peer_number = peer_add(chat, env->log, m->mem, m->secure_mem, m->rng, env->mono_time,
                                   &announce->ip_port, announce->peer_public_key);
    } else {
        new_peer_number = peer_add(chat, env->log, m->mem, m->secure_mem, m->rng, env->mono_time,
                                   nullptr, announce->peer_public_key);
    }

    if (new_peer_number == -1) {
        LOGGER_ERROR(env->log, "peer_add() failed");
        return false;
    }

    if (new_peer_number == -2) {  // peer already added
        return send_gc_known_peer_exchange(chat, m, env, announce->peer_public_key);
    }

    if (new_peer_number > 0) {
        const GC_Connection *new_gconn_c = get_gc_connection_const(chat, new_peer_number);

        if (new_gconn_c == nullptr) {
            return false;
        }

        const int tcp_num = new_gconn_c->tcp_connection_num;
        uint32_t added_tcp_relays = 0;
        const uint8_t relay_count = (uint8_t)min_u16(announce->tcp_relays_count, GCA_MAX_ANNOUNCED_TCP_RELAYS);

        for (uint8_t i = 0; i < relay_count; ++i) {
            if (chat->tcp_conn == nullptr) {
                break;
            }

            const int add_tcp_result = add_tcp_relay_connection(chat->tcp_conn, env->log, env->mono_time, ev,
                                       tcp_num, &announce->tcp_relays[i].ip_port,
                                       announce->tcp_relays[i].public_key);

            if (add_tcp_result == -1) {
                continue;
            }

            GC_Connection *new_gconn = get_gc_connection(chat, new_peer_number);

            if (new_gconn != nullptr && gcc_save_tcp_relay(m->rng, new_gconn, &announce->tcp_relays[i]) == 0) {
                ++added_tcp_relays;
            }
        }

        if (!announce->ip_port_is_set && added_tcp_relays == 0) {
            gcc_mark_for_deletion(chat, new_peer_number, env->log, GC_EXIT_TYPE_DISCONNECTED, nullptr, 0);
            LOGGER_WARNING(env->log, "Sync warning: We can't connect to this peer");
            return true;
        }

        GC_Connection *new_gconn = get_gc_connection(chat, new_peer_number);

        if (new_gconn == nullptr) {
            return false;
        }

        new_gconn->pending_handshake_type = HS_PEER_INFO_EXCHANGE;

        if (!is_public_chat(chat)) {
            add_gc_peer_never_met(chat, m->rng, new_peer_number);
        }

        return true;
    }

    LOGGER_FATAL(env->log, "got impossible return value %d", new_peer_number);

    return false;
}

/** @brief Tell the client that we're in the group, once each time we connect to it. */
static void self_joined(GC_Chat *_Nonnull chat, const Messenger_Env *_Nonnull env, Tox_Events_State *_Nullable events)
{
    if (chat->time_connected == 0) {
        if (events != nullptr) {
            tox_events_handle_group_self_join((uint32_t)chat->group_number,
                                              get_chat_id(&chat->chat_public_key),
                                              events);
        }

        chat->time_connected = mono_time_get(env->mono_time);
    }
}

/** @brief Handles a sync response packet.
 *
 * Note: This function may change peer numbers.
 *
 * Return 0 on success.
 * Return -1 if the group is full or the peer failed to unpack.
 * Return -2 if `peer_number` does not designate a valid peer.
 */
static int handle_gc_sync_response(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev, Tox_Events_State *_Nullable events,
                                   int peer_number,
                                   const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data, uint16_t length)
{
    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return -2;
    }

    if (!gconn->sync_requested) {
        LOGGER_DEBUG(env->log, "Ignoring sync response we did not request from peer %d", peer_number);
        return 0;
    }

    // A peer sends one sync response for each of its peers.
    if (gconn->sync_responses >= get_gc_peer_limit(chat)) {
        LOGGER_DEBUG(env->log, "Ignoring sync response over the peer limit from peer %d", peer_number);
        return 0;
    }

    ++gconn->sync_responses;

    if (length > 0) {
        if (data == nullptr) {
            return -1;
        }

        if (!unpack_gc_sync_announce(chat, m, env, ev, data, length)) {
            return -1;
        }
    }

    chat->connection_state = CS_CONNECTED;
    // We're a member now. The group may become private while we're offline, and then nobody would
    // let us in again.
    chat->join_type = HJ_PRIVATE;

    const GC_Connection *gconn_after = get_gc_connection_const(chat, peer_number);

    if (gconn_after == nullptr) {
        return -2;
    }

    /* If the group is full, we only allow already confirmed peers to sync.
     * This prevents disconnecting existing peers during re-syncing.
     */
    if (!gconn_after->confirmed && get_gc_confirmed_numpeers(chat) >= chat->shared_state.maxpeers
            && !peer_is_founder(chat, peer_number)) {
        return -1;
    }

    self_joined(chat, env, events);

    return 0;
}

/** @brief Creates a sync announce for peer designated by `peer_number` and puts it in `announce`, which
 * must be zeroed by the caller.
 *
 * Returns true if announce was successfully created.
 */
static bool create_sync_announce(const GC_Chat *_Nonnull chat, const Random *_Nonnull rng, int peer_number,
                                 GC_Announce *_Nonnull announce)
{
    const GC_Connection *gconn = get_gc_connection_const(chat, peer_number);

    if (gconn == nullptr) {
        return false;
    }

    if (gconn->tcp_relays_count > 0) {
        if (gcc_copy_tcp_relay(rng, &announce->tcp_relays[0], gconn)) {
            announce->tcp_relays_count = 1;
        }
    }

    get_gc_peer_public_key(chat, peer_number, announce->peer_public_key);

    if (gcc_ip_port_is_set(gconn)) {
        announce->ip_port = gconn->addr.ip_port;
        announce->ip_port_is_set = true;
    }

    return true;
}

/** @brief Tells a peer about the offline members that we saw last.
 *
 * When they come back, we may be offline ourselves.
 *
 * Return the number of members we sent.
 */
static uint32_t send_gc_offline_peers(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                      int peer_number)
{
    const GC_Connection *target_gconn = get_gc_connection_const(chat, peer_number);

    if (target_gconn == nullptr) {
        return 0;
    }

    uint8_t target_pk[ENC_PUBLIC_KEY_SIZE] = {0};
    memcpy(target_pk, target_gconn->addr.public_key.enc, ENC_PUBLIC_KEY_SIZE);

    uint32_t num_sent = 0;

    for (uint16_t i = 0; i < GC_MAX_SAVED_PEERS && num_sent < GC_SYNC_RESPONSE_MAX_OFFLINE_PEERS; ++i) {
        const GC_SavedPeerInfo saved_peer = chat->saved_peers[i];

        // Somebody may have made them up.
        if (!saved_peer_is_valid(&saved_peer) || saved_peer.never_met) {
            continue;
        }

        if (get_peer_number_of_enc_pk(chat, saved_peer.public_key, true) != -1
                || pk_equal(saved_peer.public_key, target_pk)) {
            continue;
        }

        GC_Announce announce = {0};
        memcpy(announce.peer_public_key, saved_peer.public_key, ENC_PUBLIC_KEY_SIZE);

        if (ipport_isset(&saved_peer.ip_port)) {
            announce.ip_port = saved_peer.ip_port;
            announce.ip_port_is_set = true;
        }

        if (ipport_isset(&saved_peer.tcp_relay.ip_port)) {
            announce.tcp_relays[0] = saved_peer.tcp_relay;
            announce.tcp_relays_count = 1;
        }

        uint8_t data[GCA_ANNOUNCE_MAX_SIZE] = {0};
        const int length = gca_pack_announce(env->log, data, sizeof(data), &announce);

        if (length <= 0 || (uint32_t)length > sizeof(data)) {
            LOGGER_WARNING(env->log, "Failed to pack announce: %d", length);
            continue;
        }

        if (!send_gc_sync_response(chat, m, env, peer_number, data, (uint16_t)length)) {
            LOGGER_WARNING(env->log, "Failed to send peer announce info");
            continue;
        }

        ++num_sent;
    }

    return num_sent;
}

static bool sync_response_send_peers(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                     int peer_number, bool first_sync)
{
    // Always respond to a peer's first sync request
    if (!first_sync && !mono_time_is_timeout(env->mono_time,
            chat->last_sync_response_peer_list,
            GC_SYNC_RESPONSE_PEER_LIST_LIMIT)) {
        return true;
    }

    const GC_Connection *target_gconn = get_gc_connection_const(chat, peer_number);

    if (target_gconn == nullptr) {
        return false;
    }

    const uint32_t target_hash = target_gconn->public_key_hash;

    uint8_t *response = (uint8_t *)calloc(MAX_GC_PACKET_CHUNK_SIZE, 1);

    if (response == nullptr) {
        return false;
    }

    size_t num_announces = 0;

    for (uint32_t i = 1; i < chat->num_peers; ++i) {
        const GC_Connection *peer_gconn = get_gc_connection_const(chat, (int)i);

        if (peer_gconn == nullptr || !peer_gconn->confirmed) {
            continue;
        }

        if (peer_gconn->public_key_hash == target_hash || (int)i == peer_number) {
            continue;
        }

        GC_Announce announce = {0};

        if (!create_sync_announce(chat, m->rng, (int)i, &announce)) {
            continue;
        }

        const int packed_length = gca_pack_announce(env->log, response, MAX_GC_PACKET_CHUNK_SIZE, &announce);

        if (packed_length <= 0 || (uint32_t)packed_length > MAX_GC_PACKET_CHUNK_SIZE) {
            LOGGER_WARNING(env->log, "Failed to pack announce: %d", packed_length);
            continue;
        }

        if (!send_gc_sync_response(chat, m, env, peer_number, response, (uint16_t)packed_length)) {
            LOGGER_WARNING(env->log, "Failed to send peer announce info");
            continue;
        }

        ++num_announces;
    }

    free(response);

    // Peers of public groups find each other on the DHT.
    if (first_sync && !is_public_chat(chat)) {
        num_announces += send_gc_offline_peers(chat, m, env, peer_number);
    }

    if (num_announces == 0) {
        // we send an empty sync response even if we didn't send any peers as an acknowledgement
        if (!send_gc_sync_response(chat, m, env, peer_number, nullptr, 0)) {
            LOGGER_WARNING(env->log, "Failed to send peer announce info");
            return false;
        }
    } else {
        chat->last_sync_response_peer_list = mono_time_get(env->mono_time);
    }

    return true;
}

/** @brief Sends group state specified by `sync_flags` to peer designated by `peer_number`.
 *
 * Return true on success.
 */
static bool sync_response_send_state(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                     int peer_number, uint16_t sync_flags)
{
    const GC_Connection *gconn_c = get_gc_connection_const(chat, peer_number);

    if (gconn_c == nullptr) {
        return false;
    }

    const bool first_sync = gconn_c->last_sync_response == 0;

    // Do not change the order of these four send calls. See: https://toktok.ltd/spec.html#sync_request-0xf8
    if ((sync_flags & GF_STATE) > 0 && chat->shared_state.version > 0) {
        if (!send_peer_shared_state(chat, m, env, peer_number)) {
            LOGGER_WARNING(env->log, "Failed to send shared state");
            return false;
        }

        if (!send_peer_mod_list(chat, m, env, peer_number)) {
            LOGGER_WARNING(env->log, "Failed to send mod list");
            return false;
        }

        if (!send_peer_sanctions_list(chat, m, env, peer_number)) {
            LOGGER_WARNING(env->log, "Failed to send sanctions list");
            return false;
        }

        GC_Connection *gconn = get_gc_connection(chat, peer_number);

        if (gconn != nullptr) {
            gconn->last_sync_response = mono_time_get(env->mono_time);
        }
    }

    if ((sync_flags & GF_TOPIC) > 0 && chat->time_connected > 0 && chat->topic_info.version > 0) {
        if (!send_peer_topic(chat, m, env, peer_number)) {
            LOGGER_WARNING(env->log, "Failed to send topic");
            return false;
        }

        GC_Connection *gconn = get_gc_connection(chat, peer_number);

        if (gconn != nullptr) {
            gconn->last_sync_response = mono_time_get(env->mono_time);
        }
    }

    if ((sync_flags & GF_PEERS) > 0) {
        if (!sync_response_send_peers(chat, m, env, peer_number, first_sync)) {
            return false;
        }

        GC_Connection *gconn = get_gc_connection(chat, peer_number);

        if (gconn != nullptr) {
            gconn->last_sync_response = mono_time_get(env->mono_time);
        }
    }

    return true;
}

/** Returns true if we sent a sync response to this peer less than `GC_PING_TIMEOUT` seconds ago. */
static bool gc_sync_response_limited(const Mono_Time *_Nonnull mono_time, const GC_Connection *_Nonnull gconn)
{
    return !mono_time_is_timeout(mono_time, gconn->last_sync_response, GC_PING_TIMEOUT);
}

/** @brief Sends a new peer to all peers that got our peer list shortly before.
 *
 * We ignore their sync requests for now.
 */
static void send_gc_new_peer(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                             int peer_number)
{
    const GC_Connection *new_gconn = get_gc_connection_const(chat, peer_number);

    if (new_gconn == nullptr) {
        return;
    }

    const bool new_has_synced = new_gconn->last_sync_response > 0;

    GC_Announce announce = {0};

    if (!create_sync_announce(chat, m->rng, peer_number, &announce)) {
        return;
    }

    uint8_t data[GCA_ANNOUNCE_MAX_SIZE] = {0};
    const int length = gca_pack_announce(env->log, data, sizeof(data), &announce);

    if (length <= 0 || (uint32_t)length > sizeof(data)) {
        LOGGER_WARNING(env->log, "Failed to pack announce: %d", length);
        return;
    }

    for (uint32_t i = 1; i < chat->num_peers; ++i) {
        const GC_Connection *gconn = get_gc_connection_const(chat, (int)i);

        if ((int)i == peer_number || gconn == nullptr || !gconn->handshaked
                || !gc_sync_response_limited(env->mono_time, gconn)) {
            continue;
        }

        // Only peers that joined through us need this.
        if (gconn->pending_handshake_type != HS_INVITE_REQUEST) {
            continue;
        }

        // The new peer knows this one from our list.
        if (gconn->confirmed && new_has_synced) {
            continue;
        }

        if (!send_gc_sync_response(chat, m, env, (int)i, data, (uint16_t)length)) {
            LOGGER_WARNING(env->log, "Failed to send new peer to peer %u", i);
        }
    }
}

/** @brief Handles a sync request packet and sends a response containing the peer list.
 *
 * May send additional group info in separate packets, including the topic, shared state, mod list,
 * and sanctions list, if respective sync flags are set.
 *
 * If the group is password protected the password in the request data must first be verified.
 *
 * Return 0 if packet is handled correctly.
 * Return -1 if packet has invalid size.
 * Return -2 if password is invalid.
 * Return -3 if we fail to send a response packet.
 * Return -4 if `peer_number` does not designate a valid peer.
 */
static int handle_gc_sync_request(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                  int peer_number,
                                  const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data, uint16_t length)
{
    const GC_Connection *gconn = get_gc_connection_const(chat, peer_number);

    if (gconn == nullptr) {
        return -4;
    }

    if (data == nullptr || length < sizeof(uint16_t)) {
        return -1;
    }

    if (chat->num_peers <= 1) {
        return 0;
    }

    if (chat->shared_state.version == 0) {
        LOGGER_DEBUG(env->log, "Got sync request with uninitialized state");
        return 0;
    }

    if (gc_sync_response_limited(env->mono_time, gconn)) {
        LOGGER_DEBUG(env->log, "sync request rate limit for peer %d", peer_number);
        return 0;
    }

    uint16_t sync_flags = 0;
    net_unpack_u16(data, &sync_flags);

    if (chat_is_password_protected(chat)) {
        if (!unpack_validate_password(chat, data + sizeof(uint16_t), (uint16_t)(length - sizeof(uint16_t)))) {
            LOGGER_DEBUG(env->log, "Invalid password");
            return -2;
        }
    }

    if (!sync_response_send_state(chat, m, env, peer_number, sync_flags)) {
        return -3;
    }

    return 0;
}

/** @brief Shares our TCP relays with peer and adds shared relays to our connection with them.
 *
 * Returns true on success.
 */
static bool send_gc_tcp_relays(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev,
                               int peer_number)
{
    const GC_Connection *gconn = get_gc_connection_const(chat, peer_number);

    if (gconn == nullptr) {
        return false;
    }

    const int tcp_num = gconn->tcp_connection_num;
    const uint16_t num_own = min_u16(chat->num_own_relays, NUM_ONION_TCP_CONNECTIONS);

    if (chat->tcp_conn != nullptr) {
        for (uint16_t i = 0; i < num_own; ++i) {
            const IP_Port relay_ipp = chat->own_relays[i].ip_port;
            uint8_t relay_pk[CRYPTO_PUBLIC_KEY_SIZE] = {0};
            memcpy(relay_pk, chat->own_relays[i].public_key, CRYPTO_PUBLIC_KEY_SIZE);
            add_tcp_relay_connection(chat->tcp_conn, env->log, env->mono_time, ev,
                                     tcp_num, &relay_ipp, relay_pk);
        }
    }

    uint8_t data[NUM_ONION_TCP_CONNECTIONS * PACKED_NODE_SIZE_IP6] = {0};
    const int nodes_len = pack_nodes(env->log, data, sizeof(data), chat->own_relays, num_own);

    if (nodes_len <= 0 || (uint32_t)nodes_len > sizeof(data)) {
        LOGGER_ERROR(env->log, "Failed to pack tcp relays (nodes_len: %d)", nodes_len);
        return false;
    }

    if (!send_lossless_group_packet(chat, m, env, peer_number, data, (uint16_t)nodes_len, GP_TCP_RELAYS)) {
        LOGGER_ERROR(env->log, "Failed to send tcp relays");
        return false;
    }

    return true;
}

/** @brief Adds a peer's shared TCP relays to our connection with them.
 *
 * Return 0 if packet is handled correctly.
 * Return -1 if packet has invalid size.
 * Return -2 if packet contains invalid data.
 */
static int handle_gc_tcp_relays(GC_Chat *_Nonnull chat, const Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev,
                                int peer_number,
                                const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data, uint16_t length)
{
    if (data == nullptr || length == 0) {
        return -1;
    }

    Node_format tcp_relays[GCC_MAX_TCP_SHARED_RELAYS];
    const int num_nodes = unpack_nodes(tcp_relays, GCC_MAX_TCP_SHARED_RELAYS, nullptr, data, length, true);

    if (num_nodes <= 0 || num_nodes > (int)GCC_MAX_TCP_SHARED_RELAYS) {
        return -2;
    }

    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return -2;
    }

    // The others in our list may be old, or relays that only we use.
    gconn->tcp_relays_count = 0;
    const int tcp_num = gconn->tcp_connection_num;

    for (int i = 0; i < num_nodes; ++i) {
        const Node_format *tcp_node = &tcp_relays[i];

        if (chat->tcp_conn != nullptr) {
            add_tcp_relay_connection(chat->tcp_conn, env->log, env->mono_time, ev,
                                     tcp_num, &tcp_node->ip_port, tcp_node->public_key);
        }

        gconn = get_gc_connection(chat, peer_number);

        if (gconn != nullptr) {
            gcc_save_tcp_relay(m->rng, gconn, tcp_node);
        }
    }

    add_gc_saved_peers(chat, m->rng, peer_number);

    return 0;
}

/** @brief Send invite request to peer_number.
 *
 * If the group requires a password, the packet will
 * contain the password supplied by the invite requestor.
 *
 * Return true on success.
 */
static bool send_gc_invite_request(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                   int peer_number, bool with_password)
{
    if (!chat_is_password_protected(chat)) {
        return send_lossless_group_packet(chat, m, env, peer_number, nullptr, 0, GP_INVITE_REQUEST);
    }

    uint8_t data[sizeof(uint16_t) + MAX_GC_PASSWORD_SIZE] = {0};

    if (with_password) {
        net_pack_u16(data, chat->shared_state.password_length);
        memcpy(data + sizeof(uint16_t), chat->shared_state.password, MAX_GC_PASSWORD_SIZE);
    }

    return send_lossless_group_packet(chat, m, env, peer_number, data, sizeof(data), GP_INVITE_REQUEST);
}

/** @brief Sends the invite request that we held back until the peer sent the group password.
 *
 * If the password is wrong, we send the request without one. This tells members with a newer
 * password that we have an old one.
 *
 * Return true on success, or if we didn't hold back a request.
 */
static bool send_gc_held_back_invite_request(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
        int peer_number, bool valid_password)
{
    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr || !gconn->needs_password) {
        return true;
    }

    gconn->needs_password = !valid_password;

    return send_gc_invite_request(chat, m, env, peer_number, valid_password);
}

static bool send_gc_invite_response(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                    int peer_number)
{
    return send_lossless_group_packet(chat, m, env, peer_number, nullptr, 0, GP_INVITE_RESPONSE);
}

/** @brief Handles an invite response packet.
 *
 * Return 0 if packet is correctly handled.
 * Return -1 if we fail to send a sync request.
 */
static int handle_gc_invite_response(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                     int peer_number)
{
    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return -1;
    }

    if (gconn->needs_password) {
        LOGGER_DEBUG(env->log, "Ignoring invite response we didn't request");
        return 0;
    }

    // After a restart, the peer doesn't know us any more.
    gconn->needs_peer_exchange = true;

    const uint16_t flags = GF_PEERS | GF_TOPIC | GF_STATE;

    if (!send_gc_sync_request(chat, m, env, peer_number, flags)) {
        return -1;
    }

    return 0;
}

/** The version of the shared state and a hash. */
#define GC_SETTINGS_PROOF_SIZE (sizeof(uint32_t) + CRYPTO_SHA256_SIZE)

/** @brief Handles a proof that a peer has the shared state.
 *
 * Return 0 on success.
 * Return -1 if packet has invalid size.
 */
static int handle_gc_settings_proof(GC_Chat *_Nonnull chat, int peer_number,
                                    const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length < GC_SETTINGS_PROOF_SIZE) {
        return -1;
    }

    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return -1;
    }

    net_unpack_u32(data, &gconn->settings_version);

    return 0;
}

/** @brief Proves to a peer that we have the shared state.
 *
 * If it has the same one, it now knows that we have the same password. Others only learn the version.
 *
 * Return true on success.
 */
static bool send_gc_settings_proof(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                   int peer_number)
{
    const GC_Connection *gconn = get_gc_connection_const(chat, peer_number);

    if (gconn == nullptr) {
        return false;
    }

    uint8_t input[SIGNATURE_SIZE + ENC_PUBLIC_KEY_SIZE + ENC_PUBLIC_KEY_SIZE] = {0};
    memcpy(input, chat->shared_state_sig, SIGNATURE_SIZE);
    memcpy(input + SIGNATURE_SIZE, chat->self_public_key.enc, ENC_PUBLIC_KEY_SIZE);
    memcpy(input + SIGNATURE_SIZE + ENC_PUBLIC_KEY_SIZE, gconn->addr.public_key.enc, ENC_PUBLIC_KEY_SIZE);

    uint8_t data[GC_SETTINGS_PROOF_SIZE] = {0};
    net_pack_u32(data, chat->shared_state.version);
    crypto_sha256(data + sizeof(uint32_t), input, sizeof(input));

    return send_lossy_group_packet(chat, m, env, peer_number, data, sizeof(data), GP_SETTINGS_PROOF);
}

/** @brief Tells the client that a member refused our password and has a newer state than we do.
 *
 * We can't check whether that's true. So we stay connected to the others.
 */
static void handle_gc_refused_password(GC_Chat *_Nonnull chat, Tox_Events_State *_Nullable events, int peer_number)
{
    const GC_Connection *gconn = get_gc_connection_const(chat, peer_number);

    if (gconn == nullptr) {
        return;
    }

    const uint32_t settings_ver = gconn->settings_version;

    if (settings_ver <= chat->shared_state.version || settings_ver <= chat->refused_version) {
        return;
    }

    chat->refused_version = settings_ver;

    if (events != nullptr) {
        tox_events_handle_group_join_fail((uint32_t)chat->group_number,
                                          get_chat_id(&chat->chat_public_key),
                                          TOX_GROUP_JOIN_FAIL_INVALID_PASSWORD,
                                          events);
    }
}

/**
 * @brief Handles an invite response reject packet.
 *
 * Return 0 if packet is handled correctly.
 * Return -1 if packet has invalid size.
 */
static int handle_gc_invite_response_reject(GC_Chat *_Nonnull chat, Tox_Events_State *_Nullable events,
        int peer_number, const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length < sizeof(uint8_t)) {
        return -1;
    }

    if (gc_get_self_role(chat) == GR_FOUNDER) {
        return 0;
    }

    uint8_t type = data[0];

    if (type >= GJ_INVALID) {
        type = GJ_INVITE_FAILED;
    }

    if (type == GJ_INVALID_PASSWORD && chat->shared_state.version > 0) {
        // Other members may have an old one. The founder is always right.
        if (!peer_is_founder(chat, peer_number)) {
            handle_gc_refused_password(chat, events, peer_number);
            return 0;
        }
    } else if (chat->connection_state == CS_CONNECTED) {
        return 0;
    }

    chat->connection_state = CS_DISCONNECTED;

    if (events != nullptr) {
        tox_events_handle_group_join_fail((uint32_t)chat->group_number,
                                          get_chat_id(&chat->chat_public_key),
                                          gc_join_fail_to_tox(type),
                                          events);
    }

    return 0;
}

/** @brief Sends an invite response rejection packet to peer designated by `peer_number`.
 *
 * Return true on success.
 */
static bool send_gc_invite_response_reject(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
        int peer_number, uint8_t type)
{
    if (type >= GJ_INVALID) {
        type = GJ_INVITE_FAILED;
    }

    uint8_t data[1] = {type};
    const uint16_t length = 1;

    return send_lossy_group_packet(chat, m, env, peer_number, data, length, GP_INVITE_RESPONSE_REJECT);
}

/** @brief Handles an invite request and verifies that the correct password has been supplied
 * if the group is password protected.
 *
 * Return 0 if invite request is successfully handled.
 * Return -1 if the group is full.
 * Return -2 if the supplied password is invalid.
 * Return -3 if we fail to send an invite response.
 * Return -4 if peer_number does not designate a valid peer.
 */
static int handle_gc_invite_request(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                    int peer_number,
                                    const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data, uint16_t length)
{
    if (chat->shared_state.version == 0) {  // we aren't synced yet; ignore request
        return 0;
    }

    if (get_gc_connection_const(chat, peer_number) == nullptr) {
        return -4;
    }

    const bool valid_password = !chat_is_password_protected(chat) || unpack_validate_password(chat, data, length);

    if (!send_gc_held_back_invite_request(chat, m, env, peer_number, valid_password)) {
        return -3;
    }

    const GC_Connection *gconn = get_gc_connection_const(chat, peer_number);

    if (gconn == nullptr) {
        return -4;
    }

    int ret = -1;
    uint8_t invite_error = GJ_INVITE_FAILED;

    if (!gconn->confirmed && get_gc_confirmed_numpeers(chat) >= chat->shared_state.maxpeers
            && !peer_is_founder(chat, peer_number)) {
        invite_error = GJ_GROUP_FULL;
        goto FAILED_INVITE;
    }

    if (!valid_password) {
        invite_error = GJ_INVALID_PASSWORD;
        ret = -2;
        goto FAILED_INVITE;
    }

    if (!send_gc_invite_response(chat, m, env, peer_number)) {
        return -3;
    }

    return 0;

FAILED_INVITE:
    if (invite_error == GJ_INVALID_PASSWORD) {
        // If our version is newer, the peer has an old password.
        send_gc_settings_proof(chat, m, env, peer_number);
    }

    send_gc_invite_response_reject(chat, m, env, peer_number, invite_error);

    gconn = get_gc_connection_const(chat, peer_number);

    // The peer may know the new password. Then we need the answer to our own request.
    if (gconn != nullptr && (invite_error != GJ_INVALID_PASSWORD || !may_know_newer_password(chat, gconn))) {
        gcc_mark_for_deletion(chat, peer_number, env->log, GC_EXIT_TYPE_DISCONNECTED, nullptr, 0);
    }

    return ret;
}

/** @brief Sends a lossless packet of type and length to all confirmed peers.
 *
 * Return true if packet is successfully sent to at least one peer or the
 * group is empty.
 */
static bool send_gc_lossless_packet_all_peers(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
        const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length, uint8_t type)
{
    uint32_t sent = 0;
    uint32_t confirmed_peers = 0;

    for (uint32_t i = 1; i < chat->num_peers; ++i) {
        const GC_Connection *gconn = get_gc_connection_const(chat, (int)i);

        if (gconn == nullptr || !gconn->confirmed || gconn->pending_delete) {
            continue;
        }

        ++confirmed_peers;

        if (send_lossless_group_packet(chat, m, env, (int)i, data, length, type)) {
            ++sent;
        }
    }

    return sent > 0 || confirmed_peers == 0;
}

/** @brief Sends a lossy packet of type and length to all confirmed peers.
 *
 * Return true if packet is successfully sent to at least one peer or the
 * group is empty.
 */
static bool send_gc_lossy_packet_all_peers(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
        const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length, uint8_t type)
{
    uint32_t sent = 0;
    uint32_t confirmed_peers = 0;

    for (uint32_t i = 1; i < chat->num_peers; ++i) {
        const GC_Connection *gconn = get_gc_connection_const(chat, (int)i);

        if (gconn == nullptr || !gconn->confirmed || gconn->pending_delete) {
            continue;
        }

        ++confirmed_peers;

        if (send_lossy_group_packet(chat, m, env, (int)i, data, length, type)) {
            ++sent;
        }
    }

    return sent > 0 || confirmed_peers == 0;
}

/** @brief Creates packet with broadcast header info followed by data of length.
 *
 * Returns length of packet including header.
 */
static uint16_t make_gc_broadcast_header(const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data, uint16_t length,
        uint8_t *_Nonnull TOX_COUNTED_BY(length + GC_BROADCAST_ENC_HEADER_SIZE) packet, uint8_t bc_type)
{
    packet[0] = bc_type;
    const uint16_t header_len = sizeof(uint8_t);

    if (data != nullptr && length > 0) {
        memcpy(packet + header_len, data, length);
    }

    return (uint16_t)(length + header_len);
}

/** @brief sends a group broadcast packet to all confirmed peers.
 *
 * Returns true on success.
 */
static bool send_gc_broadcast_message(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                      const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data, uint16_t length,
                                      uint8_t bc_type)
{
    if ((uint32_t)length + GC_BROADCAST_ENC_HEADER_SIZE > MAX_GC_PACKET_SIZE) {
        LOGGER_ERROR(env->log, "Failed to broadcast message: invalid length %u", length);
        return false;
    }

    const uint16_t buf_len = (uint16_t)(length + GC_BROADCAST_ENC_HEADER_SIZE);
    uint8_t *packet = (uint8_t *)calloc(buf_len, 1);

    if (packet == nullptr) {
        return false;
    }

    const uint16_t packet_len = make_gc_broadcast_header(data, length, packet, bc_type);

    const bool ret = send_gc_lossless_packet_all_peers(chat, m, env, packet, packet_len, GP_BROADCAST);

    free(packet);

    return ret;
}

void gc_state_sync_requested(GC_Connection *gconn, uint16_t roles_checksum)
{
    gconn->requested_roles_checksum = roles_checksum;
    gconn->roles_checksum_requested = true;
}

void gc_state_sync_answered(GC_Connection *gconn)
{
    if (!gconn->roles_checksum_requested) {
        return;
    }

    gconn->synced_roles_checksum = gconn->requested_roles_checksum;
    gconn->roles_checksum_synced = true;
    gconn->roles_checksum_requested = false;
}

/** @brief Checks whether our topic still counts.
 *
 * It doesn't if whoever set it can't do that any more, or if the founder locked and unlocked the topic
 * since then.
 */
static bool own_topic_counts(const GC_Chat *_Nonnull chat)
{
    if (group_topic_lock_enabled(chat)) {
        return mod_list_verify_sig_pk(&chat->moderation, chat->topic_info.public_sig_key);
    }

    return chat->topic_info.version == chat->shared_state.topic_lock && !topic_is_by_observer(chat);
}

uint16_t gc_make_sync_flags(const GC_Chat *chat, const GC_Connection *gconn, uint16_t peers_checksum,
                            uint16_t peer_count, uint32_t sstate_version, uint32_t screds_version,
                            uint16_t roles_checksum, uint32_t topic_version, uint16_t topic_checksum)
{
    uint16_t sync_flags = 0;

    if (peers_checksum != chat->peers_checksum && peer_count >= get_gc_confirmed_numpeers(chat)) {
        sync_flags |= GF_PEERS;
    }

    if (sstate_version > 0) {
        const uint16_t self_roles_checksum = (uint16_t)(chat->moderation.sanctions_creds.checksum + chat->roles_checksum);
        // Only ask for the state once per roles checksum, as the checksum also
        // depends on which peers the sender is connected to, and syncing
        // doesn't change that.
        const bool roles_checksum_news = !gconn->roles_checksum_synced || roles_checksum != gconn->synced_roles_checksum;
        // Our list can have a higher version than the right one if we got it
        // from a moderator who had already lost that role. Keep asking then,
        // because we ignore the right one until we know about the demotion.
        const bool ours_counts = sanctions_list_signed_by_mods(&chat->moderation);

        if ((sstate_version > chat->shared_state.version || screds_version > chat->moderation.sanctions_creds.version)
                || (screds_version == chat->moderation.sanctions_creds.version
                    && roles_checksum != self_roles_checksum && roles_checksum_news)
                || (roles_checksum != self_roles_checksum && !ours_counts)) {
            sync_flags |= GF_STATE;
        }
    }

    const bool is_other = topic_version != chat->topic_info.version || topic_checksum != chat->topic_info.checksum;

    if (group_topic_lock_enabled(chat)) {
        const bool is_newer = topic_version > chat->topic_info.version ||
                              (topic_version == chat->topic_info.version && topic_checksum > chat->topic_info.checksum);

        if (is_newer || (is_other && !own_topic_counts(chat))) {
            sync_flags |= GF_TOPIC;
        }
    } else {
        const bool theirs_counts = topic_version == chat->shared_state.topic_lock;

        if ((is_other && theirs_counts && !own_topic_counts(chat)) || topic_checksum > chat->topic_info.checksum) {
            sync_flags |= GF_TOPIC;
        }
    }

    return sync_flags;
}

/** @brief Compares a peer's group sync info that we received in a ping packet to our own.
 *
 * If their info appears to be more recent than ours we send them a sync request.
 *
 * This function should only be called from `handle_gc_ping()`.
 *
 * Returns true if a sync request packet is successfully sent.
 */
static bool do_gc_peer_state_sync(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                  int peer_number,
                                  const uint8_t *_Nonnull TOX_COUNTED_BY(length) sync_data, const uint16_t length)
{
    if (length < GC_PING_PACKET_MIN_DATA_SIZE) {
        return false;
    }

    const GC_Connection *gconn_c = get_gc_connection_const(chat, peer_number);

    if (gconn_c == nullptr) {
        return false;
    }

    uint16_t peers_checksum = 0;
    uint16_t peer_count = 0;
    uint32_t sstate_version = 0;
    uint32_t screds_version = 0;
    uint16_t roles_checksum = 0;
    uint32_t topic_version = 0;
    uint16_t topic_checksum = 0;

    size_t unpacked_len = 0;

    net_unpack_u16(sync_data, &peers_checksum);
    unpacked_len += sizeof(uint16_t);

    net_unpack_u16(sync_data + unpacked_len, &peer_count);
    unpacked_len += sizeof(uint16_t);

    net_unpack_u32(sync_data + unpacked_len, &sstate_version);
    unpacked_len += sizeof(uint32_t);

    net_unpack_u32(sync_data + unpacked_len, &screds_version);
    unpacked_len += sizeof(uint32_t);

    net_unpack_u16(sync_data + unpacked_len, &roles_checksum);
    unpacked_len += sizeof(uint16_t);

    net_unpack_u32(sync_data + unpacked_len, &topic_version);
    unpacked_len += sizeof(uint32_t);

    net_unpack_u16(sync_data + unpacked_len, &topic_checksum);
    unpacked_len += sizeof(uint16_t);

    if (unpacked_len != GC_PING_PACKET_MIN_DATA_SIZE) {
        LOGGER_FATAL(env->log, "Unpacked length is impossible (%zu)", unpacked_len);
        return false;
    }

    const uint16_t sync_flags = gc_make_sync_flags(chat, gconn_c, peers_checksum, peer_count, sstate_version, screds_version,
                                roles_checksum, topic_version, topic_checksum);

    if (sync_flags == 0) {
        return false;
    }

    if ((sync_flags & GF_STATE) > 0 && !gc_sync_request_limited(env->mono_time, chat)) {
        GC_Connection *gconn = get_gc_connection(chat, peer_number);

        if (gconn != nullptr) {
            gc_state_sync_requested(gconn, roles_checksum);
        }
    }

    return send_gc_sync_request(chat, m, env, peer_number, sync_flags);
}

/** @brief Handles a ping packet.
 *
 * The packet contains sync information including peer's peer list checksum,
 * shared state version, topic version, and sanction credentials version.
 *
 * Return 0 if packet is handled correctly.
 * Return -1 if packet has invalid size or peer is not confirmed.
 */
static int handle_gc_ping(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                          int peer_number, const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length < GC_PING_PACKET_MIN_DATA_SIZE) {
        return -1;
    }

    const GC_Connection *gconn_c = get_gc_connection_const(chat, peer_number);

    if (gconn_c == nullptr || !gconn_c->confirmed) {
        return -1;
    }

    do_gc_peer_state_sync(chat, m, env, peer_number, data, length);

    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn != nullptr && length > GC_PING_PACKET_MIN_DATA_SIZE && !gcc_conn_is_direct(env->mono_time, gconn)) {
        IP_Port ip_port = {0};

        if (unpack_ip_port(&ip_port, data + GC_PING_PACKET_MIN_DATA_SIZE,
                           (uint16_t)(length - GC_PING_PACKET_MIN_DATA_SIZE)) > 0) {
            gcc_set_ip_port(gconn, &ip_port);
            add_gc_saved_peers(chat, m->rng, peer_number);
        }
    }

    return 0;
}

int gc_set_self_status(GC_Session *c, Messenger *m, const Messenger_Env *env,
                       int group_number, Group_Peer_Status status)
{
    GC_Chat *chat = gc_get_group(c, group_number);

    if (chat == nullptr) {
        return -1;
    }

    self_gc_set_status(chat, env->log, status);

    uint8_t data[1] = {gc_get_self_status(chat)};

    if (!send_gc_broadcast_message(chat, m, env, data, 1, GM_STATUS)) {
        return -2;
    }

    return 0;
}

/** @brief Handles a status broadcast from `peer_number`.
 *
 * Return 0 if packet is handled correctly.
 * Return -1 if packet has invalid length.
 */
static int handle_gc_status(GC_Chat *_Nonnull chat, const Messenger_Env *_Nonnull env, Tox_Events_State *_Nullable events, int peer_number,
                            const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length < sizeof(uint8_t)) {
        return -1;
    }

    GC_Peer *peer = get_gc_peer(chat, peer_number);

    if (peer == nullptr) {
        return -1;
    }

    const uint8_t status_byte = data[0];

    if (status_byte > GS_BUSY) {
        LOGGER_WARNING(env->log, "Received invalid status %u", (unsigned int)status_byte);
        return 0;
    }

    peer->status = status_byte;

    if (events != nullptr) {
        tox_events_handle_group_peer_status((uint32_t)chat->group_number,
                                            get_chat_id(&chat->chat_public_key),
                                            gc_peer_id_to_int(peer->peer_id),
                                            peer->gconn.addr.public_key.enc,
                                            gc_status_to_tox(status_byte),
                                            events);
    }

    return 0;
}

uint8_t gc_get_status(const GC_Chat *chat, GC_Peer_Id peer_id)
{
    const int peer_number = get_peer_number_of_peer_id(chat, peer_id);
    const GC_Peer *peer = get_gc_peer_const(chat, peer_number);

    if (peer == nullptr) {
        return UINT8_MAX;
    }

    return peer->status;
}

uint8_t gc_get_role(const GC_Chat *chat, GC_Peer_Id peer_id)
{
    const int peer_number = get_peer_number_of_peer_id(chat, peer_id);
    const GC_Peer *peer = get_gc_peer_const(chat, peer_number);

    if (peer == nullptr) {
        return UINT8_MAX;
    }

    return (uint8_t)peer->role;
}

void gc_get_chat_id(const GC_Chat *chat, uint8_t *TOX_COUNTED_BY_OR_NULL(CHAT_ID_SIZE) dest)
{
    if (dest != nullptr) {
        memcpy(dest, get_chat_id(&chat->chat_public_key), CHAT_ID_SIZE);
    }
}

/** @brief Copies own peer display info to `info`. */
static void copy_self_info(const GC_Chat *_Nonnull chat, GC_Peer_Info *_Nonnull info)
{
    const GC_Peer_Info zero_info = {0};
    *info = zero_info;

    const GC_Peer *self = get_self_gc_peer_const(chat);
    const uint16_t nick_len = min_u16(self->nick_length, MAX_GC_NICK_SIZE);

    info->status = self->status;

    if (nick_len > 0) {
        memcpy(info->nick, self->nick, nick_len);
    }

    info->nick_length = nick_len;
}

/** @brief Sends self peer info to `peer_number`.
 *
 * If the group is password protected the request will contain the group
 * password, which the recipient will validate in the respective
 * group message handler.
 *
 * Returns true on success.
 */
static bool send_self_to_peer(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                              int peer_number)
{
    GC_Peer_Info self_info = {0};
    copy_self_info(chat, &self_info);

    const uint16_t data_size = (uint16_t)(PACKED_GC_PEER_SIZE + sizeof(uint16_t) + MAX_GC_PASSWORD_SIZE);
    uint8_t data[PACKED_GC_PEER_SIZE + sizeof(uint16_t) + MAX_GC_PASSWORD_SIZE] = {0};
    uint16_t length = 0;

    if (chat_is_password_protected(chat)) {
        net_pack_u16(data, chat->shared_state.password_length);
        length = (uint16_t)(length + sizeof(uint16_t));

        memcpy(data + sizeof(uint16_t), chat->shared_state.password, MAX_GC_PASSWORD_SIZE);
        length = (uint16_t)(length + MAX_GC_PASSWORD_SIZE);
    }

    const int packed_len = pack_gc_peer(data + length, (uint16_t)(data_size - length), &self_info);

    if (packed_len <= 0 || (uint32_t)length + (uint32_t)packed_len > data_size) {
        LOGGER_DEBUG(env->log, "pack_gc_peer failed in send_self_to_peer %d", packed_len);
        return false;
    }

    length = (uint16_t)(length + (uint16_t)packed_len);

    return send_lossless_group_packet(chat, m, env, peer_number, data, length, GP_PEER_INFO_RESPONSE);
}

/** @brief Handles a peer info request packet.
 *
 * Return 0 on success.
 * Return -1 if unconfirmed peer is trying to join a full group.
 * Return -2 if response fails.
 * Return -3 if `peer_number` does not designate a valid peer.
 */
static int handle_gc_peer_info_request(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                       int peer_number)
{
    const GC_Connection *gconn = get_gc_connection_const(chat, peer_number);

    if (gconn == nullptr) {
        return -3;
    }

    if (!gconn->confirmed && get_gc_confirmed_numpeers(chat) >= chat->shared_state.maxpeers
            && !peer_is_founder(chat, peer_number)) {
        return -1;
    }

    if (gconn->needs_password) {
        LOGGER_DEBUG(env->log, "Ignoring peer info request from a peer that didn't send the password");
        return 0;
    }

    if (!send_self_to_peer(chat, m, env, peer_number)) {
        return -2;
    }

    return 0;
}

/** @brief Sends a peer info request to peer designated by `peer_number`.
 *
 * Return true on success.
 */
static bool send_gc_peer_info_request(GC_Chat *chat, Messenger *m, const Messenger_Env *env, int peer_number)
{
    return send_lossless_group_packet(chat, m, env, peer_number, nullptr, 0, GP_PEER_INFO_REQUEST);
}

/** @brief Do peer info exchange with peer designated by `peer_number`.
 *
 * This function sends two packets to a peer. The first packet is a peer info response containing our own info,
 * and the second packet is a peer info request.
 *
 * Return false if either packet fails to send.
 */
static bool send_gc_peer_exchange(GC_Chat *chat, Messenger *m, const Messenger_Env *env, int peer_number)
{
    return send_self_to_peer(chat, m, env, peer_number) && send_gc_peer_info_request(chat, m, env, peer_number);
}

/** @brief Updates peer's info, validates their group role, and sets them as a confirmed peer.
 * If the group is password protected the password must first be validated.
 *
 * Return 0 if packet is handled correctly.
 * Return -1 if packet has invalid size.
 * Return -2 if group number is invalid.
 * Return -3 if peer number is invalid.
 * Return -4 if unconfirmed peer is trying to join a full group.
 * Return -5 if supplied group password is invalid.
 * Return -6 if we fail to add the peer to the peer list.
 * Return -7 if peer's role cannot be validated.
 * Return -8 if memory allocation fails.
 */
static int handle_gc_peer_info_response(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Tox_Events_State *_Nullable events,
                                        int peer_number,
                                        const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data, uint16_t length)
{
    if (data == nullptr || length < PACKED_GC_PEER_SIZE) {
        return -1;
    }

    const GC_Peer *peer_c = get_gc_peer_const(chat, peer_number);

    if (peer_c == nullptr) {
        return -3;
    }

    if (!peer_c->gconn.confirmed && get_gc_confirmed_numpeers(chat) >= chat->shared_state.maxpeers
            && !peer_is_founder(chat, peer_number)) {
        return -4;
    }

    uint16_t unpacked_len = 0;

    if (chat_is_password_protected(chat)) {
        if (!unpack_validate_password(chat, data, length)) {
            return -5;
        }

        unpacked_len = (uint16_t)(unpacked_len + sizeof(uint16_t) + MAX_GC_PASSWORD_SIZE);

        if (!send_gc_held_back_invite_request(chat, m, env, peer_number, true)) {
            LOGGER_WARNING(env->log, "Failed to send invite request");
        }
    } else if (length >= sizeof(uint16_t) + MAX_GC_PASSWORD_SIZE + PACKED_GC_PEER_SIZE) {
        // The peer doesn't know yet that there is no password any more.
        unpacked_len = (uint16_t)(unpacked_len + sizeof(uint16_t) + MAX_GC_PASSWORD_SIZE);
    }

    if (length <= unpacked_len) {
        return -1;
    }

    GC_Peer_Info peer_info = {0};

    if (unpack_gc_peer(&peer_info, data + unpacked_len, (uint16_t)(length - unpacked_len)) == -1) {
        LOGGER_ERROR(env->log, "unpack_gc_peer() failed");
        return -6;
    }

    GC_Peer *peer = get_gc_peer(chat, peer_number);

    if (peer == nullptr) {
        return -3;
    }

    // A confirmed peer that reconnects may have changed its name or status.
    const bool new_nick = peer->nick_length != peer_info.nick_length
                          || (peer_info.nick_length > 0 && memcmp(peer->nick, peer_info.nick, peer_info.nick_length) != 0);
    const bool new_status = peer->status != peer_info.status;

    if (!peer_update(peer, &peer_info)) {
        LOGGER_WARNING(env->log, "peer_update() failed");
        return -6;
    }

    const bool was_confirmed = peer->gconn.confirmed;
    peer->gconn.confirmed = true;

    const GC_Peer_Id peer_id = peer->peer_id;
    uint8_t peer_pk[TOX_PUBLIC_KEY_SIZE] = {0};
    memcpy(peer_pk, peer->gconn.addr.public_key.enc, TOX_PUBLIC_KEY_SIZE);

    // Introduce ourselves first. Peers ignore messages from unknown peers.
    if (!was_confirmed && !send_self_to_peer(chat, m, env, peer_number)) {
        LOGGER_WARNING(env->log, "Failed to send our info to a new peer");
    }

    if (was_confirmed && new_nick && events != nullptr) {
        tox_events_handle_group_peer_name((uint32_t)chat->group_number,
                                          get_chat_id(&chat->chat_public_key),
                                          gc_peer_id_to_int(peer_id),
                                          peer_pk,
                                          peer_info.nick,
                                          peer_info.nick_length,
                                          events);
    }

    if (was_confirmed && new_status && events != nullptr) {
        tox_events_handle_group_peer_status((uint32_t)chat->group_number,
                                            get_chat_id(&chat->chat_public_key),
                                            gc_peer_id_to_int(peer_id),
                                            peer_pk,
                                            gc_status_to_tox(peer_info.status),
                                            events);
    }

    update_gc_peer_roles(chat, m, env);

    add_gc_saved_peers(chat, m->rng, peer_number);

    set_gc_peerlist_checksum(chat);

    if (!was_confirmed) {
        send_gc_new_peer(chat, m, env, peer_number);
    }

    // New members can't sync us after a restart, because they don't know the group yet.
    if (chat->connection_state == CS_CONNECTING && chat->shared_state.version > 0) {
        chat->connection_state = CS_CONNECTED;
        self_joined(chat, env, events);
    }

    if (!was_confirmed && events != nullptr) {
        tox_events_handle_group_peer_join((uint32_t)chat->group_number,
                                          get_chat_id(&chat->chat_public_key),
                                          gc_peer_id_to_int(peer_id),
                                          peer_pk,
                                          events);
    }

    return 0;
}

/** @brief Sends the group shared state and its signature to peer_number.
 *
 * Returns true on success.
 */
static bool send_peer_shared_state(GC_Chat *chat, Messenger *m, const Messenger_Env *env, int peer_number)
{
    if (chat->signed_state.version == 0) {
        return false;
    }

    uint8_t packet[GC_SHARED_STATE_ENC_PACKET_SIZE] = {0};
    const int length = make_gc_shared_state_packet(chat, packet, sizeof(packet));

    if (length != (int)GC_SHARED_STATE_ENC_PACKET_SIZE) {
        return false;
    }

    return send_lossless_group_packet(chat, m, env, peer_number, packet, (uint16_t)length, GP_SHARED_STATE);
}

/** @brief Sends the group shared state and signature to all confirmed peers.
 *
 * Returns true on success.
 */
static bool broadcast_gc_shared_state(GC_Chat *chat, Messenger *m, const Messenger_Env *env)
{
    uint8_t packet[GC_SHARED_STATE_ENC_PACKET_SIZE] = {0};
    const int packet_len = make_gc_shared_state_packet(chat, packet, sizeof(packet));

    if (packet_len != (int)GC_SHARED_STATE_ENC_PACKET_SIZE) {
        return false;
    }

    return send_gc_lossless_packet_all_peers(chat, m, env, packet, (uint16_t)packet_len, GP_SHARED_STATE);
}

/** @brief Helper function for `do_gc_shared_state_changes()`.
 *
 * If the privacy state has been set to private, we kill our group's connection to the DHT.
 * Otherwise, we create a new connection with the DHT and flag an announcement.
 */
static void do_privacy_state_change(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Tox_Events_State *_Nullable events)
{
    if (is_public_chat(chat)) {
        if (!m_create_group_connection(m, env, chat)) {
            LOGGER_ERROR(env->log, "Failed to initialize group friend connection");
        } else {
            chat->update_self_announces = true;
        }
    } else {
        kill_group_friend_connection(m, env, chat);

        if (m->group_announce != nullptr) {
            cleanup_gca(m->group_announce, get_chat_id(&chat->chat_public_key));
        }
    }

    if (events != nullptr) {
        tox_events_handle_group_privacy_state((uint32_t)chat->group_number,
                                              get_chat_id(&chat->chat_public_key),
                                              gc_privacy_state_to_tox(chat->shared_state.privacy_state),
                                              events);
    }
}

/**
 * Compares old_shared_state with the chat instance's current shared state and triggers the
 * appropriate events depending on what pieces of state information changed. Also
 * handles DHT announcement/removal if the privacy state changed.
 */
static void do_gc_shared_state_changes(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Tox_Events_State *_Nullable events,
                                       const GC_SharedState *_Nonnull old_shared_state)
{
    /* Max peers changed */
    if (chat->shared_state.maxpeers != old_shared_state->maxpeers && events != nullptr) {
        tox_events_handle_group_peer_limit((uint32_t)chat->group_number,
                                           get_chat_id(&chat->chat_public_key),
                                           chat->shared_state.maxpeers,
                                           events);
    }

    /* privacy state changed */
    if (chat->shared_state.privacy_state != old_shared_state->privacy_state) {
        do_privacy_state_change(chat, m, env, events);
    }

    /* password changed */
    const uint16_t old_pw_len = min_u16(old_shared_state->password_length, MAX_GC_PASSWORD_SIZE);

    if (chat->shared_state.password_length != old_shared_state->password_length
            || (old_pw_len > 0 && memcmp(chat->shared_state.password, old_shared_state->password, old_pw_len) != 0)) {
        if (events != nullptr) {
            const uint16_t pw_len = min_u16(chat->shared_state.password_length, MAX_GC_PASSWORD_SIZE);
            tox_events_handle_group_password((uint32_t)chat->group_number,
                                             get_chat_id(&chat->chat_public_key),
                                             chat->shared_state.password,
                                             pw_len,
                                             events);
        }
    }

    /* topic lock state changed */
    if (chat->shared_state.topic_lock != old_shared_state->topic_lock && events != nullptr) {
        const Tox_Group_Topic_Lock lock_state = group_topic_lock_enabled(chat)
                                                ? TOX_GROUP_TOPIC_LOCK_ENABLED
                                                : TOX_GROUP_TOPIC_LOCK_DISABLED;
        tox_events_handle_group_topic_lock((uint32_t)chat->group_number,
                                           get_chat_id(&chat->chat_public_key),
                                           lock_state,
                                           events);
    }

    /* voice state changed */
    if (chat->shared_state.voice_state != old_shared_state->voice_state && events != nullptr) {
        tox_events_handle_group_voice_state((uint32_t)chat->group_number,
                                            get_chat_id(&chat->chat_public_key),
                                            gc_voice_state_to_tox(chat->shared_state.voice_state),
                                            events);
    }
}

/** @brief Sends a sync request to a random peer in the group with the specified sync flags.
 *
 * Return true on success.
 */
static bool send_gc_random_sync_request(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                        uint16_t sync_flags)
{
    const int rand_peer = random_gc_peer_number(chat, m->rng);

    if (rand_peer < 0) {
        return false;
    }

    return send_gc_sync_request(chat, m, env, rand_peer, sync_flags);
}

/** @brief Returns true if all shared state values are legal. */
static bool validate_gc_shared_state(const GC_SharedState *_Nonnull state)
{
    return state->maxpeers > 0
           && state->password_length <= MAX_GC_PASSWORD_SIZE
           && state->group_name_len > 0
           && state->group_name_len <= MAX_GC_GROUP_NAME_SIZE
           && state->privacy_state <= GI_PRIVATE
           && state->voice_state <= GV_FOUNDER;
}

/** @brief Handles a shared state error and attempts to send a sync request to a random peer.
 *
 * Return 0 if error is correctly handled.
 * Return -1 on failure.
 */
static int handle_gc_shared_state_error(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                        int peer_number)
{
    gcc_mark_for_deletion(chat, peer_number, env->log, GC_EXIT_TYPE_SYNC_ERR, nullptr, 0);

    if (chat->shared_state.version == 0) {
        chat->connection_state = CS_CONNECTING;
        return 0;
    }

    if (chat->num_peers <= 1) {
        return 0;
    }

    if (!send_gc_random_sync_request(chat, m, env, GF_STATE)) {
        return -1;
    }

    return 0;
}

/** @brief Handles a shared state packet and validates the new shared state.
 *
 * Return 0 if packet is successfully handled.
 * Return -1 if packet is invalid and this is not successfully handled.
 */
static int handle_gc_shared_state(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Tox_Events_State *_Nullable events,
                                  int peer_number,
                                  const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data, uint16_t length)
{
    if (data == nullptr || length < GC_SHARED_STATE_ENC_PACKET_SIZE) {
        return handle_gc_shared_state_error(chat, m, env, peer_number);
    }

    const uint8_t *signature = data;
    const uint8_t *ss_data = data + SIGNATURE_SIZE;
    const uint16_t ss_length = (uint16_t)(length - SIGNATURE_SIZE);

    if (!crypto_signature_verify(signature, ss_data, GC_PACKED_SHARED_STATE_SIZE,
                                 get_sig_pk(&chat->chat_public_key))) {
        LOGGER_DEBUG(env->log, "Failed to validate shared state signature");
        return handle_gc_shared_state_error(chat, m, env, peer_number);
    }

    uint32_t version = 0;
    net_unpack_u32(ss_data, &version);  // version is the first 4 bytes of shared state data payload

    if (version == 0 || version < chat->shared_state.version) {
        LOGGER_DEBUG(env->log, "Invalid shared state version (got %u, expected >= %u)",
                     version, chat->shared_state.version);
        return 0;
    }

    const GC_SharedState old_shared_state = chat->shared_state;
    GC_SharedState new_shared_state = {0};

    if (unpack_gc_shared_state(&new_shared_state, ss_data, ss_length) == 0) {
        LOGGER_WARNING(env->log, "Failed to unpack shared state");
        return 0;
    }

    if (!validate_gc_shared_state(&new_shared_state)) {
        LOGGER_WARNING(env->log, "Failed to validate shared state");
        return 0;
    }

    chat->signed_state = new_shared_state;

    if (version == chat->shared_state.version) {
        // Keep our password. We may have typed a newer one.
        new_shared_state.password_length = chat->shared_state.password_length;
        memcpy(new_shared_state.password, chat->shared_state.password, sizeof(new_shared_state.password));
    }

    if (chat->shared_state.version == 0) {  // init founder public sig key in moderation object
        memcpy(chat->moderation.founder_public_sig_key,
               get_sig_pk(&new_shared_state.founder_public_key), SIG_PUBLIC_KEY_SIZE);
    }

    chat->shared_state = new_shared_state;

    memcpy(chat->shared_state_sig, signature, sizeof(chat->shared_state_sig));

    set_gc_shared_state_version(chat, chat->shared_state.version);

    do_gc_shared_state_changes(chat, m, env, events, &old_shared_state);

    return 0;
}

/** @brief Validates `data` containing a moderation list and unpacks it into the
 * shared state of `chat`.
 *
 * Return 1 if data is valid but mod list doesn't match shared state.
 * Return 0 if data is valid.
 * Return -1 if data is invalid.
 */
static int validate_unpack_mod_list(GC_Chat *_Nonnull chat, const Logger *_Nonnull log,
                                    const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length, uint16_t num_mods)
{
    if (num_mods > MOD_MAX_NUM_MODERATORS) {
        return -1;
    }

    // Refuse until a founder-signed hash to check the mod list against.
    if (chat->shared_state.version == 0) {
        return 1;
    }

    uint8_t mod_list_hash[MOD_MODERATION_HASH_SIZE] = {0};

    if (length > 0) {
        mod_list_get_data_hash(mod_list_hash, data, length);
    }

    // we make sure that this mod list's hash matches the one we got in our last shared state update
    if (memcmp(mod_list_hash, chat->shared_state.mod_list_hash, MOD_MODERATION_HASH_SIZE) != 0) {
        LOGGER_WARNING(log, "failed to validate mod list hash");
        return 1;
    }

    if (mod_list_unpack(&chat->moderation, data, length, num_mods) == -1) {
        LOGGER_WARNING(log, "failed to unpack mod list");
        return -1;
    }

    return 0;
}

/** @brief Handles new mod_list and compares its hash against the mod_list_hash in the shared state.
 *
 * If the new list fails validation, we attempt to send a sync request to a random peer.
 *
 * Return 0 if packet is handled correctly.
 * Return -1 if packet has invalid size.
 * Return -2 if packet contained invalid data.
 */
static int handle_gc_mod_list(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Tox_Events_State *_Nullable events,
                              const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data, uint16_t length)
{
    if (data == nullptr || length < sizeof(uint16_t)) {
        return -1;
    }

    // only the founder can modify the list; the founder can never be out of sync
    if (self_gc_is_founder(chat)) {
        return 0;
    }

    uint16_t num_mods = 0;
    net_unpack_u16(data, &num_mods);

    // Only send the moderation event if the mod list changed, as sync packets
    // send the same list again.
    uint8_t old_hash[MOD_MODERATION_HASH_SIZE] = {0};
    const bool had_hash = mod_list_make_hash(&chat->moderation, old_hash);

    const int unpack_ret = validate_unpack_mod_list(chat, env->log, data + sizeof(uint16_t),
                           (uint16_t)(length - sizeof(uint16_t)), num_mods);

    if (unpack_ret == 0) {
        update_gc_peer_roles(chat, m, env);

        uint8_t new_hash[MOD_MODERATION_HASH_SIZE] = {0};
        const bool changed = !had_hash || !mod_list_make_hash(&chat->moderation, new_hash)
                             || memcmp(old_hash, new_hash, MOD_MODERATION_HASH_SIZE) != 0;

        if (changed && chat->connection_state == CS_CONNECTED) {
            emit_gc_moderation_event(chat, events, gc_invalid_peer_id(), gc_invalid_peer_id(), MV_MOD);
        }

        return 0;
    }

    if (unpack_ret == 1) {
        // ignore bad hash
        return 0;
    }

    // unpack failed: handle error

    if (chat->shared_state.version == 0) {
        chat->connection_state = CS_CONNECTING;
        return -2;
    }

    if (chat->num_peers <= 1) {
        return 0;
    }

    send_gc_random_sync_request(chat, m, env, GF_STATE);

    return 0;
}

/** @brief Handles a sanctions list validation error and attempts to send a sync request to a random peer.
 *
 * Return 0 on success.
 * Return -1 on failure.
 */
static int handle_gc_sanctions_list_error(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env)
{
    if (chat->moderation.sanctions_creds.version > 0) {
        return 0;
    }

    if (chat->shared_state.version == 0) {
        chat->connection_state = CS_CONNECTING;
        return 0;
    }

    if (chat->num_peers <= 1) {
        return 0;
    }

    if (!send_gc_random_sync_request(chat, m, env, GF_STATE)) {
        return -1;
    }

    return 0;
}

/** @brief Unpacks a sanctions list packet into `sanctions` and validates it against the moderator list.
 *
 * @param sanctions must have room for `num_sanctions` entries.
 */
static bool unpack_checked_gc_sanctions_list(const GC_Chat *_Nonnull chat, const Logger *_Nonnull log,
        const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length,
        Mod_Sanction *_Nonnull TOX_COUNTED_BY(num_sanctions) sanctions, uint16_t num_sanctions,
        Mod_Sanction_Creds *_Nonnull creds)
{
    if (length < sizeof(uint16_t)) {
        return false;
    }

    const int unpacked_num = sanctions_list_unpack(sanctions, creds, num_sanctions, data + sizeof(uint16_t),
                             (uint16_t)(length - sizeof(uint16_t)), nullptr);

    if (unpacked_num != (int)num_sanctions) {
        LOGGER_WARNING(log, "Failed to unpack sanctions list: %d", unpacked_num);
        return false;
    }

    if (!sanctions_list_check_integrity(&chat->moderation, log, creds, sanctions, num_sanctions)) {
        LOGGER_WARNING(log, "Sanctions list failed integrity check");
        return false;
    }

    return true;
}

/** @brief Handles a sanctions list packet.
 *
 * Return 0 if packet is handled correctly.
 * Return -1 if we failed to gracefully handle a sanctions list error.
 * Return -2 if packet has invalid size.
 */
static int handle_gc_sanctions_list(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Tox_Events_State *_Nullable events,
                                    const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data, uint16_t length)
{
    if (data == nullptr || length < sizeof(uint16_t)) {
        return -2;
    }

    uint16_t num_sanctions = 0;
    net_unpack_u16(data, &num_sanctions);

    if (num_sanctions > MOD_MAX_NUM_SANCTIONS) {
        LOGGER_DEBUG(env->log, "num_sanctions: %u exceeds maximum", (unsigned int)num_sanctions);
        return handle_gc_sanctions_list_error(chat, m, env);
    }

    Mod_Sanction_Creds creds = {0};

    if (num_sanctions == 0) {
        Mod_Sanction dummy[1] = {0};

        if (sanctions_list_unpack(dummy, &creds, 0, data + sizeof(uint16_t),
                                  (uint16_t)(length - sizeof(uint16_t)), nullptr) != 0
                || !sanctions_list_check_integrity(&chat->moderation, env->log, &creds, nullptr, 0)) {
            return handle_gc_sanctions_list_error(chat, m, env);
        }

        const bool ours_counts = sanctions_list_signed_by_mods(&chat->moderation);

        if (ours_counts && creds.version < chat->moderation.sanctions_creds.version) {
            return 0;
        }

        if (ours_counts && creds.version == chat->moderation.sanctions_creds.version
                && creds.checksum <= chat->moderation.sanctions_creds.checksum) {
            return 0;
        }

        sanctions_list_cleanup(&chat->moderation);
        chat->moderation.sanctions_creds = creds;
    } else {
        Mod_Sanction *sanctions = (Mod_Sanction *)calloc(num_sanctions, sizeof(Mod_Sanction));

        if (sanctions == nullptr) {
            return -1;
        }

        if (!unpack_checked_gc_sanctions_list(chat, env->log, data, length, sanctions, num_sanctions, &creds)) {
            free(sanctions);
            return handle_gc_sanctions_list_error(chat, m, env);
        }

        const bool ours_counts = sanctions_list_signed_by_mods(&chat->moderation);

        if (ours_counts && creds.version < chat->moderation.sanctions_creds.version) {
            free(sanctions);
            return 0;
        }

        // this may occur if two mods change the sanctions list at the exact same time
        if (ours_counts && creds.version == chat->moderation.sanctions_creds.version
                && creds.checksum <= chat->moderation.sanctions_creds.checksum) {
            free(sanctions);
            return 0;
        }

        Mod_Sanction *old = TOX_TAKE(chat->moderation.sanctions);
        TOX_SET(chat->moderation.sanctions, chat->moderation.num_sanctions, sanctions, num_sanctions);
        free(old);
        chat->moderation.sanctions_creds = creds;
    }

    update_gc_peer_roles(chat, m, env);

    if (chat->connection_state == CS_CONNECTED) {
        emit_gc_moderation_event(chat, events, gc_invalid_peer_id(), gc_invalid_peer_id(), MV_OBSERVER);
    }

    return 0;
}

/** @brief Makes a mod_list packet.
 *
 * Returns length of packet data on success.
 * Returns -1 on failure.
 */
static int make_gc_mod_list_packet(const GC_Chat *_Nonnull chat,
                                   uint8_t *_Nonnull TOX_COUNTED_BY(data_size) data, uint32_t data_size,
                                   uint16_t mod_list_size)
{
    if (data_size < sizeof(uint16_t) + (uint32_t)mod_list_size) {
        return -1;
    }

    net_pack_u16(data, chat->moderation.num_mods);
    const uint16_t length = (uint16_t)(sizeof(uint16_t) + mod_list_size);

    if (mod_list_size > 0) {
        if (!mod_list_pack(&chat->moderation, data + sizeof(uint16_t), mod_list_size)) {
            return -1;
        }
    }

    return (int)length;
}

/** @brief Sends the moderator list to peer.
 *
 * Return true on success.
 */
static bool send_peer_mod_list(GC_Chat *chat, Messenger *m, const Messenger_Env *env, int peer_number)
{
    const uint16_t mod_list_size = mod_list_packed_size(&chat->moderation);
    const uint16_t length = (uint16_t)(sizeof(uint16_t) + mod_list_size);
    uint8_t *packet = (uint8_t *)calloc(length, 1);

    if (packet == nullptr) {
        return false;
    }

    const int packet_len = make_gc_mod_list_packet(chat, packet, length, mod_list_size);

    if (packet_len != (int)length) {
        free(packet);
        return false;
    }

    const bool ret = send_lossless_group_packet(chat, m, env, peer_number, packet, length, GP_MOD_LIST);

    free(packet);

    return ret;
}

/** @brief Makes a sanctions list packet.
 *
 * Returns packet length on success.
 * Returns -1 on failure.
 */
static int make_gc_sanctions_list_packet(const GC_Chat *_Nonnull chat,
        uint8_t *_Nonnull TOX_COUNTED_BY(data_size) data, uint16_t data_size)
{
    if (data_size < sizeof(uint16_t)) {
        return -1;
    }

    net_pack_u16(data, chat->moderation.num_sanctions);
    const uint16_t length = sizeof(uint16_t);

    const int packed_len = sanctions_list_pack(data + length, (uint16_t)(data_size - length),
                           chat->moderation.sanctions, chat->moderation.num_sanctions,
                           &chat->moderation.sanctions_creds);

    if (packed_len < 0) {
        return -1;
    }

    return (int)(length + (uint16_t)packed_len);
}

/** @brief Sends the sanctions list to peer.
 *
 * Returns true on success.
 */
static bool send_peer_sanctions_list(GC_Chat *chat, Messenger *m, const Messenger_Env *env, int peer_number)
{
    if (chat->moderation.sanctions_creds.version == 0) {
        return true;
    }

    const uint16_t packet_size = (uint16_t)(MOD_SANCTION_PACKED_SIZE * chat->moderation.num_sanctions
                                            + sizeof(uint16_t) + MOD_SANCTIONS_CREDS_SIZE);

    uint8_t *packet = (uint8_t *)calloc(packet_size, 1);

    if (packet == nullptr) {
        return false;
    }

    const int packet_len = make_gc_sanctions_list_packet(chat, packet, packet_size);

    if (packet_len < 0 || (uint16_t)packet_len > packet_size) {
        free(packet);
        return false;
    }

    const bool ret = send_lossless_group_packet(chat, m, env, peer_number, packet, (uint16_t)packet_len, GP_SANCTIONS_LIST);

    free(packet);

    return ret;
}

/** @brief Sends the sanctions list to all peers in group.
 *
 * Returns true on success.
 */
static bool broadcast_gc_sanctions_list(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env)
{
    const uint16_t packet_size = (uint16_t)(MOD_SANCTION_PACKED_SIZE * chat->moderation.num_sanctions
                                            + sizeof(uint16_t) + MOD_SANCTIONS_CREDS_SIZE);

    uint8_t *packet = (uint8_t *)calloc(packet_size, 1);

    if (packet == nullptr) {
        return false;
    }

    const int packet_len = make_gc_sanctions_list_packet(chat, packet, packet_size);

    if (packet_len < 0 || (uint16_t)packet_len > packet_size) {
        free(packet);
        return false;
    }

    const bool ret = send_gc_lossless_packet_all_peers(chat, m, env, packet, (uint16_t)packet_len, GP_SANCTIONS_LIST);

    free(packet);

    return ret;
}

/** @brief Re-signs all sanctions list entries signed by public_sig_key and broadcasts
 * the updated sanctions list to all group peers.
 *
 * Also does this if public_sig_key only signed the list as a whole. New peers couldn't
 * verify it anymore.
 *
 * Returns true on success.
 */
static bool update_gc_sanctions_list(GC_Chat *chat, Messenger *m, const Messenger_Env *env,
                                     const uint8_t public_sig_key[SIG_PUBLIC_KEY_SIZE])
{
    if (chat->secrets == nullptr) {
        return false;
    }

    uint8_t self_sig_sk[SIG_SECRET_KEY_SIZE] = {0};
    memcpy(self_sig_sk, get_sig_sk(&chat->secrets->self_secret_key), sizeof(self_sig_sk));

    const bool signed_list = memcmp(chat->moderation.sanctions_creds.sig_pk, public_sig_key, SIG_PUBLIC_KEY_SIZE) == 0;
    const uint16_t num_replaced = sanctions_list_replace_sig(&chat->moderation, env->log, self_sig_sk, public_sig_key);

    if (num_replaced == 0) {
        if (!signed_list) {
            crypto_memzero(self_sig_sk, sizeof(self_sig_sk));
            return true;
        }

        const bool ok = sanctions_list_make_creds(&chat->moderation, self_sig_sk);
        crypto_memzero(self_sig_sk, sizeof(self_sig_sk));

        if (!ok) {
            return false;
        }
    } else {
        crypto_memzero(self_sig_sk, sizeof(self_sig_sk));
    }

    return broadcast_gc_sanctions_list(chat, m, env);
}

/** @brief Sends mod_list to all peers in group.
 *
 * Returns true on success.
 */
static bool broadcast_gc_mod_list(GC_Chat *chat, Messenger *m, const Messenger_Env *env)
{
    const uint16_t mod_list_size = mod_list_packed_size(&chat->moderation);
    const uint16_t length = (uint16_t)(sizeof(uint16_t) + mod_list_size);
    uint8_t *packet = (uint8_t *)calloc(length, 1);

    if (packet == nullptr) {
        return false;
    }

    const int packet_len = make_gc_mod_list_packet(chat, packet, length, mod_list_size);

    if (packet_len != (int)length) {
        free(packet);
        return false;
    }

    const bool ret = send_gc_lossless_packet_all_peers(chat, m, env, packet, length, GP_MOD_LIST);

    free(packet);

    return ret;
}

/** @brief Sends a parting signal to the group.
 *
 * Returns 0 on success.
 * Returns -1 if the message is too long.
 * Returns -2 if the packet failed to send.
 */
static int send_gc_self_exit(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                             const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) partmessage, uint16_t length)
{
    if (length > MAX_GC_PART_MESSAGE_SIZE) {
        return -1;
    }

    if (!send_gc_broadcast_message(chat, m, env, partmessage, length, GM_PEER_EXIT)) {
        return -2;
    }

    return 0;
}

/** @brief Handles a peer exit broadcast. */
static void handle_gc_peer_exit(GC_Chat *_Nonnull chat, const Messenger_Env *_Nonnull env, int peer_number,
                                const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data, uint16_t length)
{
    const uint16_t part_len = min_u16(length, MAX_GC_PART_MESSAGE_SIZE);
    gcc_mark_for_deletion(chat, peer_number, env->log, GC_EXIT_TYPE_QUIT, data, part_len);
}

int gc_set_self_nick(GC_Session *c, Messenger *m, const Messenger_Env *env,
                     int group_number,
                     const uint8_t *TOX_COUNTED_BY_OR_NULL(length) nick, uint16_t length)
{
    GC_Chat *chat = gc_get_group(c, group_number);

    if (chat == nullptr) {
        return -1;
    }

    if (length > MAX_GC_NICK_SIZE) {
        return -2;
    }

    if (length == 0 || nick == nullptr) {
        return -3;
    }

    if (!self_gc_set_nick(chat, nick, length)) {
        return -2;
    }

    if (!send_gc_broadcast_message(chat, m, env, nick, length, GM_NICK)) {
        return -4;
    }

    return 0;
}

int gc_get_peer_nick(const GC_Chat *chat, GC_Peer_Id peer_id,
                     uint8_t *TOX_COUNTED_BY_OR_NULL(name_size) name, uint32_t name_size)
{
    const int peer_number = get_peer_number_of_peer_id(chat, peer_id);
    const GC_Peer *peer = get_gc_peer_const(chat, peer_number);

    if (peer == nullptr) {
        return -1;
    }

    const uint16_t nick_len = min_u16(peer->nick_length, MAX_GC_NICK_SIZE);

    if (nick_len == 0) {
        return 0;
    }

    if (name == nullptr || name_size < nick_len) {
        return -2;
    }

    memcpy(name, peer->nick, nick_len);
    return (int)nick_len;
}

int gc_get_peer_nick_size(const GC_Chat *chat, GC_Peer_Id peer_id)
{
    const int peer_number = get_peer_number_of_peer_id(chat, peer_id);
    const GC_Peer *peer = get_gc_peer_const(chat, peer_number);

    if (peer == nullptr) {
        return -1;
    }

    return (int)peer->nick_length;
}

/** @brief Handles a nick change broadcast.
 *
 * Return 0 if packet is handled correctly.
 * Return -1 on failure.
 */
static int handle_gc_nick(GC_Chat *_Nonnull chat, const Messenger_Env *_Nonnull env, Tox_Events_State *_Nullable events, int peer_number,
                          const uint8_t *_Nonnull TOX_COUNTED_BY(length) nick, uint16_t length)
{
    GC_Peer *peer = get_gc_peer(chat, peer_number);

    if (peer == nullptr) {
        return -1;
    }

    /* If this happens malicious behaviour is highly suspect */
    if (length == 0 || length > MAX_GC_NICK_SIZE) {
        const uint32_t peer_id_int = gc_peer_id_to_int(peer->peer_id);
        gcc_mark_for_deletion(chat, peer_number, env->log, GC_EXIT_TYPE_SYNC_ERR, nullptr, 0);
        LOGGER_WARNING(env->log, "Invalid nick length (%u) for peer (id:%u)", length, peer_id_int);
        return -1;
    }

    memcpy(peer->nick, nick, length);
    peer->nick_length = length;

    if (events != nullptr) {
        tox_events_handle_group_peer_name((uint32_t)chat->group_number,
                                          get_chat_id(&chat->chat_public_key),
                                          gc_peer_id_to_int(peer->peer_id),
                                          peer->gconn.addr.public_key.enc,
                                          nick, length,
                                          events);
    }

    return 0;
}

/** @brief Copies peer_number's public key to `public_key`.
 *
 * Returns 0 on success.
 * Returns -1 if peer_number is invalid.
 */
static int get_gc_peer_public_key(const GC_Chat *chat, int peer_number,
                                  uint8_t public_key[ENC_PUBLIC_KEY_SIZE])
{
    const GC_Connection *gconn = get_gc_connection_const(chat, peer_number);

    if (gconn == nullptr) {
        return -1;
    }

    memcpy(public_key, gconn->addr.public_key.enc, ENC_PUBLIC_KEY_SIZE);

    return 0;
}

int gc_get_peer_public_key_by_peer_id(const GC_Chat *chat, GC_Peer_Id peer_id,
                                      uint8_t *TOX_COUNTED_BY_OR_NULL(ENC_PUBLIC_KEY_SIZE) public_key)
{
    const int peer_number = get_peer_number_of_peer_id(chat, peer_id);
    const GC_Connection *gconn = get_gc_connection_const(chat, peer_number);

    if (gconn == nullptr) {
        return -1;
    }

    if (public_key == nullptr) {
        return -2;
    }

    memcpy(public_key, gconn->addr.public_key.enc, ENC_PUBLIC_KEY_SIZE);

    return 0;
}

/** @brief Puts a string of the IP associated with `ip_port` in `buf` if the
 * connection is direct, otherwise puts a placeholder in the buffer indicating that
 * the IP cannot be displayed.
 *
 * Returns the length of the formatted string (excluding null terminator).
 */
static uint16_t get_gc_ip_ntoa(const IP_Port *_Nonnull ip_port, char buf[_Nonnull IP_NTOA_LEN])
{
    bool ip_is_valid = false;
    const uint16_t len = net_ip_ntoa(&ip_port->ip, buf, &ip_is_valid);

    if (!ip_is_valid) {
        buf[0] = '-';
        buf[1] = '\0';
        return 1;
    }

    return len;
}

int gc_get_peer_ip_address_size(const GC_Chat *chat, GC_Peer_Id peer_id)
{
    const int peer_number = get_peer_number_of_peer_id(chat, peer_id);
    const GC_Connection *gconn = get_gc_connection_const(chat, peer_number);

    if (gconn == nullptr) {
        return -1;
    }

    IP_Port ip_port = {0};

    if (peer_number == 0) {
        ip_port = chat->self_ip_port;
    } else {
        ip_port = gconn->addr.ip_port;
    }

    char ip_str[IP_NTOA_LEN] = {0};
    return (int)get_gc_ip_ntoa(&ip_port, ip_str);
}

int gc_get_peer_ip_address(const GC_Chat *chat, GC_Peer_Id peer_id,
                           uint8_t *TOX_COUNTED_BY_OR_NULL(ip_addr_size) ip_addr, uint32_t ip_addr_size)
{
    const int peer_number = get_peer_number_of_peer_id(chat, peer_id);
    const GC_Connection *gconn = get_gc_connection_const(chat, peer_number);

    if (gconn == nullptr) {
        return -1;
    }

    IP_Port ip_port = {0};

    if (peer_number == 0) {
        ip_port = chat->self_ip_port;
    } else {
        ip_port = gconn->addr.ip_port;
    }

    char ip_str[IP_NTOA_LEN] = {0};
    const uint16_t ip_len = get_gc_ip_ntoa(&ip_port, ip_str);

    if (ip_addr == nullptr || ip_addr_size < ip_len || ip_len > IP_NTOA_LEN) {
        return -2;
    }

    for (uint16_t i = 0; i < ip_len; ++i) {
        ip_addr[i] = (uint8_t)ip_str[i];
    }

    return 0;
}

unsigned int gc_get_peer_connection_status(const GC_Chat *chat, const Mono_Time *mono_time, GC_Peer_Id peer_id)
{
    const int peer_number = get_peer_number_of_peer_id(chat, peer_id);

    if (peer_number_is_self(peer_number)) {
        return chat->self_udp_status == SELF_UDP_STATUS_NONE ? 1U : 2U;
    }

    const GC_Connection *gconn = get_gc_connection_const(chat, peer_number);

    if (gconn == nullptr) {
        return 0;
    }

    if (gcc_conn_is_direct(mono_time, gconn)) {
        return 2;
    }

    return 1;
}

/** @brief Creates a topic packet and puts it in data.
 *
 * Packet includes the topic, topic length, public signature key of the
 * setter, topic version, and the signature.
 *
 * Returns packet length on success.
 * Returns -1 on failure.
 */
static int make_gc_topic_packet(const GC_Chat *_Nonnull chat,
                                uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    const uint16_t topic_len = min_u16(chat->topic_info.length, MAX_GC_TOPIC_SIZE);

    if (length < SIGNATURE_SIZE + (uint32_t)topic_len + GC_MIN_PACKED_TOPIC_INFO_SIZE) {
        return -1;
    }

    memcpy(data, chat->topic_sig, SIGNATURE_SIZE);
    uint16_t data_length = SIGNATURE_SIZE;

    const uint16_t packed_len = pack_gc_topic_info(data + data_length, (uint16_t)(length - data_length), &chat->topic_info);
    data_length = (uint16_t)(data_length + packed_len);

    if (packed_len != (uint16_t)(topic_len + GC_MIN_PACKED_TOPIC_INFO_SIZE)) {
        return -1;
    }

    return (int)data_length;
}

/** @brief Sends the group topic to peer.
 *
 * Returns true on success.
 */
static bool send_peer_topic(GC_Chat *chat, Messenger *m, const Messenger_Env *env, int peer_number)
{
    const uint16_t topic_len = min_u16(chat->topic_info.length, MAX_GC_TOPIC_SIZE);
    const uint16_t packet_buf_size = (uint16_t)(SIGNATURE_SIZE + topic_len + GC_MIN_PACKED_TOPIC_INFO_SIZE);
    uint8_t *packet = (uint8_t *)calloc(packet_buf_size, 1);

    if (packet == nullptr) {
        return false;
    }

    const int packet_len = make_gc_topic_packet(chat, packet, packet_buf_size);

    if (packet_len != (int)packet_buf_size) {
        free(packet);
        return false;
    }

    const bool ret = send_lossless_group_packet(chat, m, env, peer_number, packet, packet_buf_size, GP_TOPIC);

    free(packet);

    return ret;
}

/**
 * @brief Initiates a session key rotation with peer designated by `peer_number`.
 *
 * Return true on success.
 */
static bool send_peer_key_rotation_request(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
        int peer_number)
{
    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr || gconn->session_keys == nullptr) {
        return false;
    }

    // Only the peer closest to the chat_id sends requests. This is to prevent both peers from sending
    // requests at the same time and ending up with a different resulting shared key
    if (!gconn->self_is_closer) {
        return false;
    }

    uint8_t packet[1 + ENC_PUBLIC_KEY_SIZE] = {0};

    net_pack_bool(&packet[0], false); // request type

    create_gc_session_keypair(env->log, m->rng, gconn->session_public_key, gconn->session_keys->secret_key);

    // copy new session public key to packet
    memcpy(packet + 1, gconn->session_public_key, ENC_PUBLIC_KEY_SIZE);

    if (!send_lossless_group_packet(chat, m, env, peer_number, packet, sizeof(packet), GP_KEY_ROTATION)) {
        return false;
    }

    gconn = get_gc_connection(chat, peer_number);

    if (gconn != nullptr) {
        gconn->pending_key_rotation_request = true;
    }

    return true;
}

/** @brief Sends the group topic to all group members.
 *
 * Returns true on success.
 */
static bool broadcast_gc_topic(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env)
{
    const uint16_t topic_len = min_u16(chat->topic_info.length, MAX_GC_TOPIC_SIZE);
    const uint16_t packet_buf_size = (uint16_t)(SIGNATURE_SIZE + topic_len + GC_MIN_PACKED_TOPIC_INFO_SIZE);
    uint8_t *packet = (uint8_t *)calloc(packet_buf_size, 1);

    if (packet == nullptr) {
        return false;
    }

    const int packet_len = make_gc_topic_packet(chat, packet, packet_buf_size);

    if (packet_len != (int)packet_buf_size) {
        free(packet);
        return false;
    }

    const bool ret = send_gc_lossless_packet_all_peers(chat, m, env, packet, packet_buf_size, GP_TOPIC);

    free(packet);

    return ret;
}

static int re_sign_current_topic(GC_Chat *chat, Messenger *m, const Messenger_Env *env)
{
    uint8_t topic_copy[MAX_GC_TOPIC_SIZE] = {0};
    const uint16_t topic_len = min_u16(chat->topic_info.length, MAX_GC_TOPIC_SIZE);

    if (topic_len > 0) {
        memcpy(topic_copy, chat->topic_info.topic, topic_len);
    }

    return gc_set_topic(chat, m, env, topic_copy, topic_len);
}

int gc_set_topic(GC_Chat *chat, Messenger *m, const Messenger_Env *env,
                 const uint8_t *TOX_COUNTED_BY_OR_NULL(length) topic, uint16_t length)
{
    if (length > MAX_GC_TOPIC_SIZE) {
        return -1;
    }

    const bool topic_lock_enabled = group_topic_lock_enabled(chat);

    if (topic_lock_enabled && gc_get_self_role(chat) > GR_MODERATOR) {
        return -2;
    }

    if (gc_get_self_role(chat) > GR_USER) {
        return -2;
    }

    if (chat->secrets == nullptr) {
        return -3;
    }

    const GC_TopicInfo old_topic_info = chat->topic_info;

    uint8_t old_topic_sig[SIGNATURE_SIZE] = {0};
    memcpy(old_topic_sig, chat->topic_sig, SIGNATURE_SIZE);

    // TODO(jfreegman): improbable, but an overflow would break topic setting
    if (chat->topic_info.version == UINT32_MAX) {
        return -3;
    }

    // only increment topic version when lock is enabled
    if (topic_lock_enabled) {
        ++chat->topic_info.version;
    }

    chat->topic_info.length = length;

    if (length > 0) {
        if (topic == nullptr) {
            chat->topic_info = old_topic_info;
            return -3;
        }

        memcpy(chat->topic_info.topic, topic, length);
    } else {
        memzero(chat->topic_info.topic, sizeof(chat->topic_info.topic));
    }

    memcpy(chat->topic_info.public_sig_key, get_sig_pk(&chat->self_public_key), SIG_PUBLIC_KEY_SIZE);

    chat->topic_info.checksum = get_gc_topic_checksum(&chat->topic_info);

    const uint16_t packet_buf_size = (uint16_t)(length + GC_MIN_PACKED_TOPIC_INFO_SIZE);
    uint8_t *packed_topic = (uint8_t *)calloc(packet_buf_size, 1);

    if (packed_topic == nullptr) {
        chat->topic_info = old_topic_info;
        return -3;
    }

    int err = -3;

    const uint16_t packed_len = pack_gc_topic_info(packed_topic, packet_buf_size, &chat->topic_info);

    if (packed_len != packet_buf_size) {
        goto ON_ERROR;
    }

    uint8_t self_sig_sk[SIG_SECRET_KEY_SIZE] = {0};
    memcpy(self_sig_sk, get_sig_sk(&chat->secrets->self_secret_key), sizeof(self_sig_sk));
    const bool signed_ok = crypto_signature_create(chat->topic_sig, packed_topic, packet_buf_size, self_sig_sk);
    crypto_memzero(self_sig_sk, sizeof(self_sig_sk));

    if (!signed_ok) {
        goto ON_ERROR;
    }

    if (!broadcast_gc_topic(chat, m, env)) {
        err = -4;
        goto ON_ERROR;
    }

    chat->topic_prev_checksum = old_topic_info.checksum;
    chat->topic_time_set = mono_time_get(env->mono_time);

    free(packed_topic);
    return 0;

ON_ERROR:
    chat->topic_info = old_topic_info;
    memcpy(chat->topic_sig, old_topic_sig, SIGNATURE_SIZE);
    free(packed_topic);
    return err;
}

bool gc_get_topic(const GC_Chat *chat, uint8_t *TOX_COUNTED_BY_OR_NULL(topic_size) topic, uint32_t topic_size)
{
    const uint16_t topic_len = min_u16(chat->topic_info.length, MAX_GC_TOPIC_SIZE);

    if (topic_len == 0) {
        return true;
    }

    if (topic == nullptr || topic_size < topic_len) {
        return false;
    }

    memcpy(topic, chat->topic_info.topic, topic_len);
    return true;
}

uint16_t gc_get_topic_size(const GC_Chat *chat)
{
    return chat->topic_info.length;
}

/**
 * If public_sig_key is equal to the key of the topic setter, replaces topic credentials
 * and re-broadcasts the updated topic info to the group.
 *
 * Returns true on success
 */
static bool update_gc_topic(GC_Chat *chat, Messenger *m, const Messenger_Env *env,
                            const uint8_t public_sig_key[SIG_PUBLIC_KEY_SIZE])
{
    if (memcmp(public_sig_key, chat->topic_info.public_sig_key, SIG_PUBLIC_KEY_SIZE) != 0) {
        return true;
    }

    LOGGER_TRACE(env->log, "founder is re-signing topic");
    return re_sign_current_topic(chat, m, env) == 0;
}

/** @brief Validates `topic_info`.
 *
 * Return true if topic info is valid.
 */
static bool handle_gc_topic_validate(const GC_Chat *_Nonnull chat, const Messenger_Env *_Nonnull env,
                                     int peer_number, const GC_TopicInfo *_Nonnull topic_info, bool topic_lock_enabled)
{
    const GC_Peer *peer = get_gc_peer_const(chat, peer_number);

    if (peer == nullptr) {
        return false;
    }

    if (topic_info->checksum != get_gc_topic_checksum(topic_info)) {
        LOGGER_WARNING(env->log, "received invalid topic checksum");
        return false;
    }

    if (topic_lock_enabled) {
        if (!mod_list_verify_sig_pk(&chat->moderation, topic_info->public_sig_key)) {
            LOGGER_DEBUG(env->log, "Invalid topic signature (bad credentials)");
            return false;
        }

        if (topic_info->version < chat->topic_info.version && own_topic_counts(chat)) {
            return false;
        }
    } else {
        // When we join, we get the first topic from a peer that we don't know yet.
        const bool joining = chat->connection_state != CS_CONNECTED;

        if (!joining && !peer->gconn.confirmed) {
            LOGGER_DEBUG(env->log, "Ignoring topic from an unconfirmed peer");
            return false;
        }

        uint8_t public_enc_key[ENC_PUBLIC_KEY_SIZE] = {0};

        if (gc_get_enc_pk_from_sig_pk(chat, public_enc_key, topic_info->public_sig_key)) {
            if (sanctions_list_is_observer(&chat->moderation, public_enc_key)) {
                LOGGER_DEBUG(env->log, "Invalid topic signature (sanctioned peer attempted to change topic)");
                return false;
            }
        } else if (!joining && peer->role == GR_OBSERVER) {
            // The setter may have left, but observers could also make a new key.
            LOGGER_DEBUG(env->log, "Invalid topic signature (observer sent the topic of an unknown peer)");
            return false;
        }

        // When we just connected, an old topic is better than none.
        const bool accept_old = !own_topic_counts(chat)
                                && !mono_time_is_timeout(env->mono_time, chat->time_connected, GC_PING_TIMEOUT);

        if (topic_info->version == chat->shared_state.topic_lock || accept_old) {
            // If several members change the topic at once, the founder decides.
            if (peer->role != GR_FOUNDER && own_topic_counts(chat) && chat->topic_prev_checksum == topic_info->checksum &&
                    !mono_time_is_timeout(env->mono_time, chat->topic_time_set, GC_CONFIRMED_PEER_TIMEOUT)) {
                LOGGER_DEBUG(env->log, "Topic reversion (probable sync error)");
                return false;
            }

            return true;
        }

        // the topic version should never change when the topic lock is disabled except when
        // the founder changes the topic prior to enabling the lock
        if (!(peer->role == GR_FOUNDER && topic_info->version == chat->shared_state.topic_lock + 1U)) {
            LOGGER_ERROR(env->log, "topic version %u differs from topic lock %u", topic_info->version,
                         chat->shared_state.topic_lock);
            return false;
        }
    }

    return true;
}

static bool unpack_signed_gc_topic(const Logger *_Nonnull log, GC_TopicInfo *_Nonnull topic_info,
                                   const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length < SIGNATURE_SIZE) {
        return false;
    }

    if (unpack_gc_topic_info(topic_info, data + SIGNATURE_SIZE, (uint16_t)(length - SIGNATURE_SIZE)) == -1) {
        LOGGER_WARNING(log, "failed to unpack topic");
        return false;
    }

    if (!crypto_signature_verify(data, data + SIGNATURE_SIZE, (uint64_t)(length - SIGNATURE_SIZE),
                                 topic_info->public_sig_key)) {
        LOGGER_WARNING(log, "failed to verify topic signature");
        return false;
    }

    return true;
}

/** @brief Handles a topic packet.
 *
 * Return 0 if packet is correctly handled.
 * Return -1 if packet has invalid size.
 */
static int handle_gc_topic(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Tox_Events_State *_Nullable events,
                           int peer_number,
                           const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data, uint16_t length)
{
    if (data == nullptr || length < SIGNATURE_SIZE + GC_MIN_PACKED_TOPIC_INFO_SIZE) {
        return -1;
    }

    const uint16_t old_checksum = chat->topic_info.checksum;

    // We get most topics twice, because the founder sends them again.
    if (memcmp(data, chat->topic_sig, SIGNATURE_SIZE) == 0) {
        return 0;
    }

    GC_TopicInfo topic_info = {0};

    if (!unpack_signed_gc_topic(env->log, &topic_info, data, length)) {
        return 0;
    }

    const bool topic_lock_enabled = group_topic_lock_enabled(chat);

    if (!handle_gc_topic_validate(chat, env, peer_number, &topic_info, topic_lock_enabled)) {
        return 0;
    }

    const uint16_t topic_len = min_u16(topic_info.length, MAX_GC_TOPIC_SIZE);

    // prevents sync issues from triggering the callback needlessly
    const bool skip_callback = chat->topic_info.length == topic_info.length
                               && (topic_len == 0 || memcmp(chat->topic_info.topic, topic_info.topic, topic_len) == 0);

    chat->topic_prev_checksum = old_checksum;
    chat->topic_time_set = mono_time_get(env->mono_time);
    chat->topic_info = topic_info;
    memcpy(chat->topic_sig, data, SIGNATURE_SIZE);

    if (!skip_callback && chat->connection_state == CS_CONNECTED) {
        if (gc_get_self_role(chat) == GR_FOUNDER) {
            broadcast_gc_topic(chat, m, env);
        }

        if (events != nullptr) {
            const int setter_peer_number = get_peer_number_of_sig_pk(chat, topic_info.public_sig_key);
            const GC_Peer *setter_peer = get_gc_peer_const(chat, setter_peer_number);
            const GC_Peer_Id peer_id = setter_peer != nullptr ? setter_peer->peer_id : gc_unknown_peer_id();
            uint8_t setter_pk[TOX_PUBLIC_KEY_SIZE] = {0};
            gc_event_peer_public_key(chat, peer_id, setter_pk);

            tox_events_handle_group_topic((uint32_t)chat->group_number,
                                          get_chat_id(&chat->chat_public_key),
                                          gc_peer_id_to_int(peer_id),
                                          setter_pk,
                                          topic_info.topic,
                                          topic_len,
                                          events);
        }
    }

    return 0;
}

/** @brief Handles a key exchange packet.
 *
 * @retval 0 if packet is handled correctly.
 * @retval -1 if length is invalid.
 * @retval -2 if we failed to create a new session shared key.
 * @retval -3 if response packet fails to send.
 */
static int handle_gc_key_exchange(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                  int peer_number,
                                  const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data, uint16_t length)
{
    if (data == nullptr || length < 1U + ENC_PUBLIC_KEY_SIZE) {
        return -1;
    }

    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr || gconn->session_keys == nullptr) {
        return -2;
    }

    bool is_response = false;
    net_unpack_bool(&data[0], &is_response);

    const uint8_t *sender_public_session_key = data + 1;

    if (is_response) {
        if (!gconn->pending_key_rotation_request) {
            LOGGER_WARNING(env->log, "got unsolicited key rotation response from peer %u", gconn->public_key_hash);
            return 0;
        }

        memcpy(gconn->session_keys->other_shared_key, gconn->session_keys->shared_key, CRYPTO_SHARED_KEY_SIZE);

        // now that we have response we can compute our new shared key and begin using it
        if (!gcc_make_session_shared_key(gconn, sender_public_session_key)) {
            LOGGER_WARNING(env->log, "failed generating session shared key with peer %u", gconn->public_key_hash);
            return -2;
        }

        gconn->has_old_shared_key = true;
        gconn->pending_key_rotation_request = false;

        return 0;
    }

    // key generation is pretty cpu intensive so we make sure a peer can't DOS us by spamming requests
    if (!mono_time_is_timeout(env->mono_time, gconn->last_key_rotation, GC_KEY_ROTATION_TIMEOUT / 2U)) {
        return 0;
    }

    create_gc_session_keypair(env->log, m->rng, gconn->session_public_key, gconn->session_keys->secret_key);

    // equivalent to gcc_make_session_shared_key()
    if (encrypt_precompute(sender_public_session_key, gconn->session_keys->secret_key,
                           gconn->session_keys->other_shared_key) != 0) {
        return -2;
    }

    memcpy(gconn->peer_session_public_key, sender_public_session_key, ENC_PUBLIC_KEY_SIZE);

    uint8_t response[1 + ENC_PUBLIC_KEY_SIZE] = {0};
    net_pack_bool(&response[0], true);
    memcpy(response + 1, gconn->session_public_key, ENC_PUBLIC_KEY_SIZE);

    if (!send_lossless_group_packet(chat, m, env, peer_number, response, sizeof(response), GP_KEY_ROTATION)) {
        return -3;
    }

    gconn = get_gc_connection(chat, peer_number);

    if (gconn != nullptr) {
        // We keep using the old key until the peer has our response, as it can get lost.
        gconn->has_new_shared_key = true;
        gconn->last_key_rotation = mono_time_get(env->mono_time);
    }

    return 0;
}

bool gc_get_group_name(const GC_Chat *chat, uint8_t *TOX_COUNTED_BY_OR_NULL(group_name_size) group_name,
                       uint32_t group_name_size)
{
    const uint16_t name_len = min_u16(chat->shared_state.group_name_len, MAX_GC_GROUP_NAME_SIZE);

    if (name_len == 0) {
        return true;
    }

    if (group_name == nullptr || group_name_size < name_len) {
        return false;
    }

    memcpy(group_name, chat->shared_state.group_name, name_len);
    return true;
}

uint16_t gc_get_group_name_size(const GC_Chat *chat)
{
    return chat->shared_state.group_name_len;
}

bool gc_get_password(const GC_Chat *chat, uint8_t *TOX_COUNTED_BY_OR_NULL(password_size) password,
                     uint32_t password_size)
{
    const uint16_t pw_len = min_u16(chat->shared_state.password_length, MAX_GC_PASSWORD_SIZE);

    if (pw_len == 0) {
        return true;
    }

    if (password == nullptr || password_size < pw_len) {
        return false;
    }

    memcpy(password, chat->shared_state.password, pw_len);
    return true;
}

uint16_t gc_get_password_size(const GC_Chat *chat)
{
    return chat->shared_state.password_length;
}

int gc_founder_set_password(GC_Chat *chat, Messenger *m, const Messenger_Env *env,
                            const uint8_t *TOX_COUNTED_BY_OR_NULL(password_length) password, uint16_t password_length)
{
    if (!self_gc_is_founder(chat)) {
        return -1;
    }

    const uint16_t oldlen = min_u16(chat->shared_state.password_length, MAX_GC_PASSWORD_SIZE);
    uint8_t oldpasswd[MAX_GC_PASSWORD_SIZE] = {0};

    if (oldlen > 0) {
        memcpy(oldpasswd, chat->shared_state.password, oldlen);
    }

    if (!set_gc_password_local(chat, password, password_length)) {
        crypto_memzero(oldpasswd, sizeof(oldpasswd));
        return -2;
    }

    if (!sign_gc_shared_state(chat, env->log)) {
        set_gc_password_local(chat, oldpasswd, oldlen);
        crypto_memzero(oldpasswd, sizeof(oldpasswd));
        return -2;
    }

    crypto_memzero(oldpasswd, sizeof(oldpasswd));

    if (!broadcast_gc_shared_state(chat, m, env)) {
        return -3;
    }

    return 0;
}

/** @brief Validates change to moderator list and either adds or removes peer from our moderator list.
 *
 * Return target's peer number on success.
 * Return -1 on packet handle failure.
 * Return -2 if target peer is not online.
 * Return -3 if target peer is not a valid role (probably indicates sync issues).
 * Return -4 on validation failure.
 */
static int validate_unpack_gc_set_mod(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                      const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length, bool add_mod)
{
    if (length < 1U + MOD_LIST_ENTRY_SIZE) {
        return -1;
    }

    uint8_t mod_data[MOD_LIST_ENTRY_SIZE] = {0};
    memcpy(mod_data, data + 1, MOD_LIST_ENTRY_SIZE);

    const int target_peer_number = get_peer_number_of_sig_pk(chat, mod_data);
    const GC_Peer *target_peer = get_gc_peer_const(chat, target_peer_number);

    if (target_peer == nullptr) {
        return -2;
    }

    const Group_Role target_role = target_peer->role;

    if (add_mod) {
        if (target_role != GR_USER) {
            return -3;
        }

        if (!mod_list_add_entry(&chat->moderation, mod_data)) {
            return -4;
        }
    } else {
        if (target_role != GR_MODERATOR) {
            return -3;
        }

        if (!mod_list_remove_entry(&chat->moderation, mod_data)) {
            return -4;
        }
    }

    update_gc_peer_roles(chat, m, env);

    return target_peer_number;
}

/** @brief Handles a moderator set broadcast.
 *
 * Return 0 if packet is handled correctly.
 * Return -1 if packet has invalid size.
 * Return -2 if the packet contains invalid data.
 * Return -3 if `peer_number` does not designate a valid peer.
 */
static int handle_gc_set_mod(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Tox_Events_State *_Nullable events,
                             int peer_number, const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length < 1U + SIG_PUBLIC_KEY_SIZE) {
        return -1;
    }

    const GC_Peer *setter_peer = get_gc_peer_const(chat, peer_number);

    if (setter_peer == nullptr) {
        return -3;
    }

    if (setter_peer->role != GR_FOUNDER) {
        return 0;
    }

    const GC_Peer_Id setter_peer_id = setter_peer->peer_id;

    bool add_mod = false;
    net_unpack_bool(&data[0], &add_mod);

    const int target_peer_number = validate_unpack_gc_set_mod(chat, m, env, data, length, add_mod);

    if (target_peer_number == -1) {
        return -2;
    }

    const GC_Peer *target_peer = get_gc_peer_const(chat, target_peer_number);

    if (target_peer == nullptr) {
        return 0;
    }

    emit_gc_moderation_event(chat, events, setter_peer_id, target_peer->peer_id, add_mod ? MV_MOD : MV_USER);

    return 0;
}

/** @brief Sends a set mod broadcast to the group.
 *
 * Return true on success.
 */
static bool send_gc_set_mod(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                            const uint8_t target_sig_pk[_Nonnull SIG_PUBLIC_KEY_SIZE], bool add_mod)
{
    uint8_t data[1 + SIG_PUBLIC_KEY_SIZE] = {0};

    net_pack_bool(&data[0], add_mod);
    memcpy(data + 1, target_sig_pk, SIG_PUBLIC_KEY_SIZE);

    return send_gc_broadcast_message(chat, m, env, data, sizeof(data), GM_SET_MOD);
}

/**
 * Adds or removes the peer designated by peer_number from moderator list if `add_mod` is true or false respectively.
 * Re-signs and re-distributes an updated mod_list hash.
 *
 * Returns true on success.
 */
static bool founder_gc_set_moderator(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                     int peer_number, bool add_mod)
{
    if (!self_gc_is_founder(chat)) {
        return false;
    }

    const GC_Connection *gconn = get_gc_connection_const(chat, peer_number);

    if (gconn == nullptr) {
        return false;
    }

    uint8_t target_sig_pk[SIG_PUBLIC_KEY_SIZE] = {0};
    memcpy(target_sig_pk, get_sig_pk(&gconn->addr.public_key), SIG_PUBLIC_KEY_SIZE);

    if (add_mod) {
        if (chat->moderation.num_mods >= MOD_MAX_NUM_MODERATORS) {
            if (!prune_gc_mod_list(chat, m, env)) {
                return false;
            }
        }

        if (!mod_list_add_entry(&chat->moderation, target_sig_pk)) {
            return false;
        }
    } else {
        if (!mod_list_remove_entry(&chat->moderation, target_sig_pk)) {
            return false;
        }

        if (!update_gc_sanctions_list(chat, m, env, target_sig_pk)
                || !update_gc_topic(chat, m, env, target_sig_pk)) {
            return false;
        }
    }

    uint8_t old_hash[MOD_MODERATION_HASH_SIZE] = {0};
    memcpy(old_hash, chat->shared_state.mod_list_hash, MOD_MODERATION_HASH_SIZE);

    uint8_t new_hash[MOD_MODERATION_HASH_SIZE] = {0};

    if (!mod_list_make_hash(&chat->moderation, new_hash)) {
        return false;
    }

    memcpy(chat->shared_state.mod_list_hash, new_hash, MOD_MODERATION_HASH_SIZE);

    if (!sign_gc_shared_state(chat, env->log) || !broadcast_gc_shared_state(chat, m, env)) {
        memcpy(chat->shared_state.mod_list_hash, old_hash, MOD_MODERATION_HASH_SIZE);
        return false;
    }

    return send_gc_set_mod(chat, m, env, target_sig_pk, add_mod);
}

/** @brief Validates `data` containing a change for the sanction list and unpacks it
 * into the sanctions list for `chat`.
 *
 * if `add_obs` is true we're adding an observer to the list.
 *
 * Return 1 if sanctions list is not modified.
 * Return 0 if data is valid and sanctions list is successfully modified.
 * Return -1 if data is invalid format.
 */
static int validate_unpack_observer_entry(GC_Chat *_Nonnull chat, const Logger *_Nonnull log,
        const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length,
        const uint8_t public_key[_Nonnull ENC_PUBLIC_KEY_SIZE], bool add_obs)
{
    Mod_Sanction_Creds creds = {0};

    if (add_obs) {
        Mod_Sanction sanctions[1] = {0};

        if (sanctions_list_unpack(sanctions, &creds, 1, data, length, nullptr) != 1) {
            return -1;
        }

        // this may occur if two mods change the sanctions list at the exact same time
        if (creds.version == chat->moderation.sanctions_creds.version
                && creds.checksum <= chat->moderation.sanctions_creds.checksum) {
            return 1;
        }

        if (sanctions_list_entry_exists(&chat->moderation, &sanctions[0])
                || !sanctions_list_add_entry(&chat->moderation, log, &sanctions[0], &creds)) {
            return -1;
        }
    } else {
        if (length < MOD_SANCTIONS_CREDS_SIZE) {
            return -1;
        }

        if (sanctions_creds_unpack(&creds, data) != MOD_SANCTIONS_CREDS_SIZE) {
            return -1;
        }

        if (creds.version == chat->moderation.sanctions_creds.version
                && creds.checksum <= chat->moderation.sanctions_creds.checksum) {
            return 1;
        }

        uint8_t self_sig_sk[SIG_SECRET_KEY_SIZE] = {0};

        if (chat->secrets != nullptr) {
            memcpy(self_sig_sk, get_sig_sk(&chat->secrets->self_secret_key), sizeof(self_sig_sk));
        }

        const bool is_obs = sanctions_list_is_observer(&chat->moderation, public_key);
        const bool removed = is_obs && sanctions_list_remove_observer(&chat->moderation, log, self_sig_sk, public_key, &creds);
        crypto_memzero(self_sig_sk, sizeof(self_sig_sk));

        if (!removed) {
            return 1;
        }
    }

    return 0;
}

/** @brief Handles a set observer broadcast.
 *
 * Return 0 if packet is handled correctly.
 * Return -1 if packet has invalid size.
 * Return -2 if the packet contains invalid data.
 * Return -3 if `peer_number` does not designate a valid peer.
 */
static int handle_gc_set_observer(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Tox_Events_State *_Nullable events,
                                  int peer_number, const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length <= 1U + EXT_PUBLIC_KEY_SIZE) {
        return -1;
    }

    const GC_Peer *setter_peer = get_gc_peer_const(chat, peer_number);

    if (setter_peer == nullptr) {
        return -3;
    }

    if (setter_peer->role > GR_MODERATOR) {
        LOGGER_DEBUG(env->log, "peer with insufficient permissions tried to modify sanctions list");
        return 0;
    }

    const GC_Peer_Id setter_peer_id = setter_peer->peer_id;

    bool add_obs = false;
    net_unpack_bool(&data[0], &add_obs);

    const uint8_t *public_key = data + 1;

    const int target_peer_number = get_peer_number_of_enc_pk(chat, public_key, false);

    if (target_peer_number == peer_number) {
        return -2;
    }

    const GC_Peer *target_peer = get_gc_peer_const(chat, target_peer_number);
    bool has_target = false;
    GC_Peer_Id target_peer_id = gc_invalid_peer_id();

    if (target_peer != nullptr) {
        if ((add_obs && target_peer->role != GR_USER) || (!add_obs && target_peer->role != GR_OBSERVER)) {
            return 0;
        }

        has_target = true;
        target_peer_id = target_peer->peer_id;
    }

    const int ret = validate_unpack_observer_entry(chat, env->log,
                    data + 1 + EXT_PUBLIC_KEY_SIZE,
                    (uint16_t)(length - 1U - EXT_PUBLIC_KEY_SIZE),
                    public_key, add_obs);

    if (ret == -1) {
        return -2;
    }

    if (ret == 1) {
        return 0;
    }

    update_gc_peer_roles(chat, m, env);

    if (has_target) {
        emit_gc_moderation_event(chat, events, setter_peer_id, target_peer_id, add_obs ? MV_OBSERVER : MV_USER);
    }

    return 0;
}

/** @brief Broadcasts observer role data to the group.
 *
 * Returns true on success.
 */
static bool send_gc_set_observer(GC_Chat *chat, Messenger *m, const Messenger_Env *env,
                                 const Extended_Public_Key *target_ext_pk,
                                 const uint8_t *TOX_COUNTED_BY(length) sanction_data, uint16_t length, bool add_obs)
{
    const uint32_t total_len = 1U + ENC_PUBLIC_KEY_SIZE + SIG_PUBLIC_KEY_SIZE + (uint32_t)length;

    if (total_len > UINT16_MAX) {
        return false;
    }

    const uint16_t packet_len = (uint16_t)total_len;
    uint8_t *packet = (uint8_t *)calloc(packet_len, 1);

    if (packet == nullptr) {
        return false;
    }

    net_pack_bool(&packet[0], add_obs);

    memcpy(packet + 1, target_ext_pk->enc, ENC_PUBLIC_KEY_SIZE);
    memcpy(packet + 1 + ENC_PUBLIC_KEY_SIZE, target_ext_pk->sig, SIG_PUBLIC_KEY_SIZE);

    if (length > 0) {
        memcpy(packet + 1 + ENC_PUBLIC_KEY_SIZE + SIG_PUBLIC_KEY_SIZE, sanction_data, length);
    }

    const bool ret = send_gc_broadcast_message(chat, m, env, packet, packet_len, GM_SET_OBSERVER);

    free(packet);

    return ret;
}

/** @brief Adds or removes peer_number from the observer list if add_obs is true or false respectively.
 * Broadcasts this change to the entire group.
 *
 * Returns true on success.
 */
static bool mod_gc_set_observer(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                int peer_number, bool add_obs)
{
    const GC_Connection *gconn = get_gc_connection_const(chat, peer_number);

    if (gconn == nullptr || chat->secrets == nullptr) {
        return false;
    }

    if (gc_get_self_role(chat) >= GR_USER) {
        return false;
    }

    const Extended_Public_Key target_ext_pk = gconn->addr.public_key;

    uint8_t sanction_data[MOD_SANCTION_PACKED_SIZE + MOD_SANCTIONS_CREDS_SIZE] = {0};
    uint16_t length = 0;

    if (add_obs) {
        if (chat->moderation.num_sanctions >= MOD_MAX_NUM_SANCTIONS) {
            if (!prune_gc_sanctions_list(chat, m, env)) {
                return false;
            }
        }

        // if sanctioned peer set the topic we need to overwrite his signature and redistribute
        // topic info
        const int setter_peer_number = get_peer_number_of_sig_pk(chat, chat->topic_info.public_sig_key);

        if (setter_peer_number == peer_number) {
            if (re_sign_current_topic(chat, m, env) != 0) {
                return false;
            }
        }

        uint8_t self_sig_sk[SIG_SECRET_KEY_SIZE] = {0};
        memcpy(self_sig_sk, get_sig_sk(&chat->secrets->self_secret_key), sizeof(self_sig_sk));

        Mod_Sanction sanctions[1] = {0};
        const bool made = sanctions_list_make_entry(&chat->moderation, env->log, self_sig_sk,
                          target_ext_pk.enc, &sanctions[0], SA_OBSERVER);
        crypto_memzero(self_sig_sk, sizeof(self_sig_sk));

        if (!made) {
            LOGGER_WARNING(env->log, "sanctions_list_make_entry failed in mod_gc_set_observer");
            return false;
        }

        const int packed_len = sanctions_list_pack(sanction_data, sizeof(sanction_data), sanctions, 1,
                               &chat->moderation.sanctions_creds);

        if (packed_len < 0 || (uint32_t)packed_len > sizeof(sanction_data)) {
            return false;
        }

        length = (uint16_t)packed_len;
    } else {
        uint8_t self_sig_sk[SIG_SECRET_KEY_SIZE] = {0};
        memcpy(self_sig_sk, get_sig_sk(&chat->secrets->self_secret_key), sizeof(self_sig_sk));
        const bool removed = sanctions_list_remove_observer(&chat->moderation, env->log, self_sig_sk,
                             target_ext_pk.enc, nullptr);
        crypto_memzero(self_sig_sk, sizeof(self_sig_sk));

        if (!removed) {
            LOGGER_WARNING(env->log, "failed to remove sanction");
            return false;
        }

        const uint16_t packed_len = sanctions_creds_pack(&chat->moderation.sanctions_creds, sanction_data);

        if (packed_len != MOD_SANCTIONS_CREDS_SIZE) {
            return false;
        }

        length = packed_len;
    }

    if (length > sizeof(sanction_data)) {
        LOGGER_FATAL(env->log, "Invalid sanction data length: %u", length);
        return false;
    }

    update_gc_peer_roles(chat, m, env);

    return send_gc_set_observer(chat, m, env, &target_ext_pk, sanction_data, length, add_obs);
}

/** @brief Sets the role of `peer_number` to `new_role`. If necessary this function will first
 * remove the peer's current role before applying the new one.
 *
 * Return true on success.
 */
static bool apply_new_gc_role(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                              int peer_number, Group_Role current_role, Group_Role new_role)
{
    if (get_gc_connection_const(chat, peer_number) == nullptr) {
        return false;
    }

    switch (current_role) {
        case GR_MODERATOR: {
            if (!founder_gc_set_moderator(chat, m, env, peer_number, false)) {
                return false;
            }

            update_gc_peer_roles(chat, m, env);

            if (new_role == GR_OBSERVER) {
                return mod_gc_set_observer(chat, m, env, peer_number, true);
            }

            break;
        }

        case GR_OBSERVER: {
            if (!mod_gc_set_observer(chat, m, env, peer_number, false)) {
                return false;
            }

            update_gc_peer_roles(chat, m, env);

            if (new_role == GR_MODERATOR) {
                return founder_gc_set_moderator(chat, m, env, peer_number, true);
            }

            break;
        }

        case GR_USER: {
            if (new_role == GR_MODERATOR) {
                return founder_gc_set_moderator(chat, m, env, peer_number, true);
            }

            if (new_role == GR_OBSERVER) {
                return mod_gc_set_observer(chat, m, env, peer_number, true);
            }

            break;
        }

        case GR_FOUNDER:
        default: {
            return false;
        }
    }

    return true;
}

int gc_set_peer_role(GC_Session *c, Messenger *m, const Messenger_Env *env,
                     int group_number, GC_Peer_Id peer_id, Group_Role new_role)
{
    GC_Chat *chat = gc_get_group(c, group_number);

    if (chat == nullptr) {
        return -1;
    }

    const int peer_number = get_peer_number_of_peer_id(chat, peer_id);
    const GC_Peer *peer = get_gc_peer_const(chat, peer_number);

    if (peer == nullptr) {
        return -2;
    }

    if (!peer->gconn.confirmed) {
        return -2;
    }

    const Group_Role current_role = peer->role;

    if (new_role == GR_FOUNDER || current_role == new_role) {
        return -4;
    }

    if (peer_number_is_self(peer_number)) {
        return -6;
    }

    if (current_role == GR_FOUNDER || gc_get_self_role(chat) >= GR_USER) {
        return -3;
    }

    // moderators can't demote moderators or promote peers to moderator
    if (!self_gc_is_founder(chat) && (new_role == GR_MODERATOR || current_role == GR_MODERATOR)) {
        return -3;
    }

    if (!apply_new_gc_role(chat, m, env, peer_number, current_role, new_role)) {
        return -5;
    }

    update_gc_peer_roles(chat, m, env);

    return 0;
}

/** @brief Return true if topic lock is enabled */
static bool group_topic_lock_enabled(const GC_Chat *chat)
{
    return chat->shared_state.topic_lock == GC_TOPIC_LOCK_ENABLED;
}

Group_Privacy_State gc_get_privacy_state(const GC_Chat *chat)
{
    return chat->shared_state.privacy_state;
}

Group_Topic_Lock gc_get_topic_lock_state(const GC_Chat *chat)
{
    return group_topic_lock_enabled(chat) ? TL_ENABLED : TL_DISABLED;
}

Group_Voice_State gc_get_voice_state(const GC_Chat *chat)
{
    return chat->shared_state.voice_state;
}

int gc_founder_set_topic_lock(GC_Session *c, Messenger *m, const Messenger_Env *env,
                              int group_number, Group_Topic_Lock new_lock_state)
{
    GC_Chat *chat = gc_get_group(c, group_number);

    if (chat == nullptr) {
        return -1;
    }

    if (new_lock_state > TL_DISABLED) {
        return -2;
    }

    if (!self_gc_is_founder(chat)) {
        return -3;
    }

    if (chat->connection_state <= CS_DISCONNECTED) {
        return -4;
    }

    const Group_Topic_Lock old_lock_state = gc_get_topic_lock_state(chat);

    if (new_lock_state == old_lock_state) {
        return 0;
    }

    const uint32_t old_topic_lock = chat->shared_state.topic_lock;

    // If we're enabling the lock the founder needs to sign the current topic and re-broadcast
    // it with a new version. This needs to happen before we re-broadcast the shared state because
    // if it fails we don't want to enable the topic lock with an invalid topic signature or version.
    if (new_lock_state == TL_ENABLED) {
        chat->shared_state.topic_lock = GC_TOPIC_LOCK_ENABLED;

        if (re_sign_current_topic(chat, m, env) != 0) {
            chat->shared_state.topic_lock = old_topic_lock;
            return -6;
        }
    } else {
        chat->shared_state.topic_lock = chat->topic_info.version;
    }

    if (!sign_gc_shared_state(chat, env->log)) {
        chat->shared_state.topic_lock = old_topic_lock;
        return -5;
    }

    if (!broadcast_gc_shared_state(chat, m, env)) {
        return -6;
    }

    return 0;
}

int gc_founder_set_voice_state(GC_Session *c, Messenger *m, const Messenger_Env *env,
                               int group_number, Group_Voice_State new_voice_state)
{
    GC_Chat *chat = gc_get_group(c, group_number);

    if (chat == nullptr) {
        return -1;
    }

    if (!self_gc_is_founder(chat)) {
        return -2;
    }

    if (chat->connection_state == CS_DISCONNECTED || chat->connection_state == CS_NONE) {
        return -3;
    }

    const Group_Voice_State old_voice_state = chat->shared_state.voice_state;

    if (new_voice_state == old_voice_state) {
        return 0;
    }

    chat->shared_state.voice_state = new_voice_state;

    if (!sign_gc_shared_state(chat, env->log)) {
        chat->shared_state.voice_state = old_voice_state;
        return -4;
    }

    if (!broadcast_gc_shared_state(chat, m, env)) {
        return -5;
    }

    return 0;
}

int gc_founder_set_privacy_state(GC_Session *c, Messenger *m, const Messenger_Env *env,
                                 int group_number, Group_Privacy_State new_privacy_state)
{
    GC_Chat *chat = gc_get_group(c, group_number);

    if (chat == nullptr) {
        return -1;
    }

    if (!self_gc_is_founder(chat)) {
        return -2;
    }

    if (chat->connection_state == CS_DISCONNECTED || chat->connection_state == CS_NONE) {
        return -3;
    }

    const Group_Privacy_State old_privacy_state = chat->shared_state.privacy_state;

    if (new_privacy_state == old_privacy_state) {
        return 0;
    }

    chat->shared_state.privacy_state = new_privacy_state;

    if (!sign_gc_shared_state(chat, env->log)) {
        chat->shared_state.privacy_state = old_privacy_state;
        return -4;
    }

    if (new_privacy_state == GI_PRIVATE) {
        if (m->group_announce != nullptr) {
            cleanup_gca(m->group_announce, get_chat_id(&chat->chat_public_key));
        }

        kill_group_friend_connection(m, env, chat);
    } else {
        if (!m_create_group_connection(m, env, chat)) {
            LOGGER_ERROR(env->log, "Failed to initialize group friend connection");
        } else {
            chat->update_self_announces = true;
        }
    }

    if (!broadcast_gc_shared_state(chat, m, env)) {
        return -5;
    }

    return 0;
}

uint16_t gc_get_max_peers(const GC_Chat *chat)
{
    return chat->shared_state.maxpeers;
}

int gc_founder_set_max_peers(GC_Chat *chat, Messenger *m, const Messenger_Env *env, uint16_t max_peers)
{
    if (!self_gc_is_founder(chat)) {
        return -1;
    }

    const uint16_t old_maxpeers = chat->shared_state.maxpeers;

    if (max_peers == chat->shared_state.maxpeers) {
        return 0;
    }

    chat->shared_state.maxpeers = max_peers;

    if (!sign_gc_shared_state(chat, env->log)) {
        chat->shared_state.maxpeers = old_maxpeers;
        return -2;
    }

    if (!broadcast_gc_shared_state(chat, m, env)) {
        return -3;
    }

    return 0;
}

int gc_send_message(GC_Chat *chat, Messenger *m, const Messenger_Env *env,
                    const uint8_t *TOX_COUNTED_BY_OR_NULL(length) message, uint16_t length,
                    uint8_t type, uint32_t *message_id)
{
    if (length > MAX_GC_MESSAGE_SIZE) {
        return -1;
    }

    if (message == nullptr || length == 0) {
        return -2;
    }

    if (type != GC_MESSAGE_TYPE_NORMAL && type != GC_MESSAGE_TYPE_ACTION) {
        return -3;
    }

    if (gc_get_self_role(chat) >= GR_OBSERVER
            || !peer_has_voice(get_self_gc_peer_const(chat), chat->shared_state.voice_state)) {
        return -4;
    }

    const uint8_t packet_type = type == GC_MESSAGE_TYPE_NORMAL ? (uint8_t)GM_PLAIN_MESSAGE : (uint8_t)GM_ACTION_MESSAGE;

    const uint16_t length_raw = (uint16_t)(length + GC_MESSAGE_PSEUDO_ID_SIZE);
    uint8_t *message_raw = (uint8_t *)calloc(length_raw, 1);

    if (message_raw == nullptr) {
        return -5;
    }

    const uint32_t pseudo_msg_id = random_u32(m->rng);

    net_pack_u32(message_raw, pseudo_msg_id);
    memcpy(message_raw + GC_MESSAGE_PSEUDO_ID_SIZE, message, length);

    if (!send_gc_broadcast_message(chat, m, env, message_raw, length_raw, packet_type)) {
        free(message_raw);
        return -5;
    }

    free(message_raw);

    if (message_id != nullptr) {
        *message_id = pseudo_msg_id;
    }

    return 0;
}

/** @brief Handles a message broadcast.
 *
 * Return 0 if packet is handled correctly.
 * Return -1 if packet has invalid size.
 */
static int handle_gc_message(const GC_Chat *_Nonnull chat, const Messenger_Env *_Nonnull env, Tox_Events_State *_Nullable events, int peer_number,
                             const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length, uint8_t type)
{
    if (length > MAX_GC_MESSAGE_RAW_SIZE || length <= GC_MESSAGE_PSEUDO_ID_SIZE) {
        return -1;
    }

    const GC_Peer *peer = get_gc_peer_const(chat, peer_number);

    if (peer == nullptr) {
        return -1;
    }

    if (peer->ignore || peer->role >= GR_OBSERVER || !peer_has_voice(peer, chat->shared_state.voice_state)) {
        return 0;
    }

    if (type != GM_PLAIN_MESSAGE && type != GM_ACTION_MESSAGE) {
        LOGGER_WARNING(env->log, "received invalid message type: %u", type);
        return 0;
    }

    const Tox_Message_Type cb_type = (type == GM_PLAIN_MESSAGE) ? TOX_MESSAGE_TYPE_NORMAL : TOX_MESSAGE_TYPE_ACTION;

    uint32_t pseudo_msg_id = 0;
    net_unpack_u32(data, &pseudo_msg_id);

    if (events != nullptr) {
        tox_events_handle_group_message((uint32_t)chat->group_number,
                                        get_chat_id(&chat->chat_public_key),
                                        gc_peer_id_to_int(peer->peer_id),
                                        peer->gconn.addr.public_key.enc,
                                        cb_type,
                                        data + GC_MESSAGE_PSEUDO_ID_SIZE,
                                        (size_t)(length - GC_MESSAGE_PSEUDO_ID_SIZE),
                                        pseudo_msg_id,
                                        events);
    }

    return 0;
}

int gc_send_private_message(GC_Chat *chat, Messenger *m, const Messenger_Env *env,
                            GC_Peer_Id peer_id, uint8_t type,
                            const uint8_t *TOX_COUNTED_BY_OR_NULL(length) message, uint16_t length,
                            uint32_t *message_id)
{
    if (length > MAX_GC_MESSAGE_SIZE) {
        return -1;
    }

    if (message == nullptr || length == 0) {
        return -2;
    }

    const int peer_number = get_peer_number_of_peer_id(chat, peer_id);

    if (get_gc_connection_const(chat, peer_number) == nullptr) {
        return -3;
    }

    if (type > MESSAGE_ACTION) {
        return -4;
    }

    if (gc_get_self_role(chat) >= GR_OBSERVER) {
        return -5;
    }

    const uint16_t raw_length = (uint16_t)(1U + length + GC_MESSAGE_PSEUDO_ID_SIZE);
    uint8_t *message_with_type = (uint8_t *)calloc(raw_length, 1);

    if (message_with_type == nullptr) {
        return -6;
    }

    message_with_type[0] = type;

    const uint32_t pseudo_msg_id = random_u32(m->rng);
    net_pack_u32(message_with_type + 1, pseudo_msg_id);

    memcpy(message_with_type + 1 + GC_MESSAGE_PSEUDO_ID_SIZE, message, length);

    const uint16_t pkt_cap = (uint16_t)(raw_length + GC_BROADCAST_ENC_HEADER_SIZE);
    uint8_t *packet = (uint8_t *)calloc(pkt_cap, 1);

    if (packet == nullptr) {
        free(message_with_type);
        return -6;
    }

    const uint16_t packet_len = make_gc_broadcast_header(message_with_type, raw_length, packet, GM_PRIVATE_MESSAGE);

    free(message_with_type);

    if (!send_lossless_group_packet(chat, m, env, peer_number, packet, packet_len, GP_BROADCAST)) {
        free(packet);
        return -6;
    }

    free(packet);

    if (message_id != nullptr) {
        *message_id = pseudo_msg_id;
    }

    return 0;
}

/** @brief Handles a private message.
 *
 * Return 0 if packet is handled correctly.
 * Return -1 if packet has invalid size.
 */
static int handle_gc_private_message(const GC_Chat *_Nonnull chat, const Messenger_Env *_Nonnull env, Tox_Events_State *_Nullable events, int peer_number,
                                     const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length > 1U + MAX_GC_MESSAGE_RAW_SIZE || length <= 1U + GC_MESSAGE_PSEUDO_ID_SIZE) {
        return -1;
    }

    const GC_Peer *peer = get_gc_peer_const(chat, peer_number);

    if (peer == nullptr) {
        return -1;
    }

    if (peer->ignore || peer->role >= GR_OBSERVER) {
        return 0;
    }

    const uint8_t message_type = data[0];

    if (message_type > MESSAGE_ACTION) {
        LOGGER_WARNING(env->log, "Received invalid private message type: %u", message_type);
        return 0;
    }

    uint32_t message_id = 0;
    net_unpack_u32(data + 1, &message_id);

    const Tox_Message_Type cb_type = (message_type == MESSAGE_NORMAL) ? TOX_MESSAGE_TYPE_NORMAL : TOX_MESSAGE_TYPE_ACTION;

    if (events != nullptr) {
        tox_events_handle_group_private_message((uint32_t)chat->group_number,
                                                get_chat_id(&chat->chat_public_key),
                                                gc_peer_id_to_int(peer->peer_id),
                                                peer->gconn.addr.public_key.enc,
                                                cb_type,
                                                data + 1 + GC_MESSAGE_PSEUDO_ID_SIZE,
                                                (size_t)(length - 1U - GC_MESSAGE_PSEUDO_ID_SIZE),
                                                message_id,
                                                events);
    }

    return 0;
}

/** @brief Returns false if a custom packet is too large. */
static bool custom_gc_packet_length_is_valid(uint16_t length, bool lossless)
{
    return length <= (lossless ? MAX_GC_CUSTOM_LOSSLESS_PACKET_SIZE : MAX_GC_CUSTOM_LOSSY_PACKET_SIZE);
}

int gc_send_custom_private_packet(GC_Chat *chat, Messenger *m, const Messenger_Env *env,
                                  bool lossless, GC_Peer_Id peer_id,
                                  const uint8_t *TOX_COUNTED_BY_OR_NULL(length) message, uint16_t length)
{
    if (!custom_gc_packet_length_is_valid(length, lossless)) {
        return -1;
    }

    if (message == nullptr || length == 0) {
        return -2;
    }

    const int peer_number = get_peer_number_of_peer_id(chat, peer_id);

    if (get_gc_connection_const(chat, peer_number) == nullptr) {
        return -3;
    }

    bool ret = false;

    if (lossless) {
        ret = send_lossless_group_packet(chat, m, env, peer_number, message, length, GP_CUSTOM_PRIVATE_PACKET);
    } else {
        ret = send_lossy_group_packet(chat, m, env, peer_number, message, length, GP_CUSTOM_PRIVATE_PACKET);
    }

    return ret ? 0 : -4;
}

/** @brief Handles a custom private packet.
 *
 * @retval 0 if packet is handled correctly.
 * @retval -1 if packet has invalid size.
 */
static int handle_gc_custom_private_packet(const GC_Chat *_Nonnull chat, Tox_Events_State *_Nullable events,
        int peer_number, const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data, uint16_t length, bool lossless)
{
    if (!custom_gc_packet_length_is_valid(length, lossless)) {
        return -1;
    }

    if (data == nullptr || length == 0) {
        return -1;
    }

    const GC_Peer *peer = get_gc_peer_const(chat, peer_number);

    if (peer == nullptr) {
        return -1;
    }

    if (peer->ignore) {
        return 0;
    }

    if (events != nullptr) {
        tox_events_handle_group_custom_private_packet((uint32_t)chat->group_number,
                get_chat_id(&chat->chat_public_key),
                gc_peer_id_to_int(peer->peer_id),
                peer->gconn.addr.public_key.enc,
                data, length,
                events);
    }

    return 0;
}

int gc_send_custom_packet(GC_Chat *chat, Messenger *m, const Messenger_Env *env,
                          bool lossless,
                          const uint8_t *TOX_COUNTED_BY_OR_NULL(length) data, uint16_t length)
{
    if (!custom_gc_packet_length_is_valid(length, lossless)) {
        return -1;
    }

    if (data == nullptr || length == 0) {
        return -2;
    }

    bool success = false;

    if (lossless) {
        success = send_gc_lossless_packet_all_peers(chat, m, env, data, length, GP_CUSTOM_PACKET);
    } else {
        success = send_gc_lossy_packet_all_peers(chat, m, env, data, length, GP_CUSTOM_PACKET);
    }

    return success ? 0 : -3;
}

/** @brief Handles a custom packet.
 *
 * Return 0 if packet is handled correctly.
 * Return -1 if packet has invalid size.
 */
static int handle_gc_custom_packet(const GC_Chat *_Nonnull chat, Tox_Events_State *_Nullable events,
                                   int peer_number,
                                   const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data, uint16_t length, bool lossless)
{
    if (!custom_gc_packet_length_is_valid(length, lossless)) {
        return -1;
    }

    if (data == nullptr || length == 0) {
        return -1;
    }

    const GC_Peer *peer = get_gc_peer_const(chat, peer_number);

    if (peer == nullptr) {
        return -1;
    }

    if (peer->ignore) {
        return 0;
    }

    if (events != nullptr) {
        tox_events_handle_group_custom_packet((uint32_t)chat->group_number,
                                              get_chat_id(&chat->chat_public_key),
                                              gc_peer_id_to_int(peer->peer_id),
                                              peer->gconn.addr.public_key.enc,
                                              data, length,
                                              events);
    }

    return 0;
}

/** @brief Handles a peer kick broadcast.
 *
 * Return 0 if packet is handled correctly.
 * Return -1 if packet has invalid size.
 */
static int handle_gc_kick_peer(GC_Chat *_Nonnull chat, const Messenger_Env *_Nonnull env, Tox_Events_State *_Nullable events, int setter_peer_number,
                               const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length < ENC_PUBLIC_KEY_SIZE) {
        return -1;
    }

    const GC_Peer *setter_peer = get_gc_peer_const(chat, setter_peer_number);

    if (setter_peer == nullptr) {
        return -1;
    }

    if (setter_peer->role >= GR_USER) {
        return 0;
    }

    const GC_Peer_Id setter_peer_id = setter_peer->peer_id;
    const uint8_t *target_pk = data;

    const int target_peer_number = get_peer_number_of_enc_pk(chat, target_pk, false);
    const GC_Peer *target_peer = get_gc_peer_const(chat, target_peer_number);

    if (target_peer == nullptr) {   /** we don't need to/can't kick a peer that isn't in our peerlist */
        return 0;
    }

    if (target_peer->role != GR_USER) {
        return 0;
    }

    const GC_Peer_Id target_peer_id = target_peer->peer_id;

    if (peer_number_is_self(target_peer_number)) {
        for (uint32_t i = 1; i < chat->num_peers; ++i) {
            gcc_mark_for_deletion(chat, (int)i, env->log, GC_EXIT_TYPE_SELF_DISCONNECTED, nullptr, 0);
        }

        chat->connection_state = CS_DISCONNECTED;

        emit_gc_moderation_event(chat, events, setter_peer_id, target_peer_id, MV_KICK);

        return 0;
    }

    gcc_mark_for_deletion(chat, target_peer_number, env->log, GC_EXIT_TYPE_KICKED, nullptr, 0);

    emit_gc_moderation_event(chat, events, setter_peer_id, target_peer_id, MV_KICK);

    return 0;
}

/** @brief Sends a packet to instruct all peers to remove `peer_number` from their peerlist.
 *
 * Returns true on success.
 */
static bool send_gc_kick_peer(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                              int peer_number)
{
    const GC_Connection *gconn = get_gc_connection_const(chat, peer_number);

    if (gconn == nullptr) {
        return false;
    }

    uint8_t packet[ENC_PUBLIC_KEY_SIZE] = {0};
    memcpy(packet, gconn->addr.public_key.enc, ENC_PUBLIC_KEY_SIZE);

    return send_gc_broadcast_message(chat, m, env, packet, ENC_PUBLIC_KEY_SIZE, GM_KICK_PEER);
}

int gc_kick_peer(GC_Session *c, Messenger *m, const Messenger_Env *env, int group_number, GC_Peer_Id peer_id)
{
    GC_Chat *chat = gc_get_group(c, group_number);

    if (chat == nullptr) {
        return -1;
    }

    const int peer_number = get_peer_number_of_peer_id(chat, peer_id);

    if (peer_number_is_self(peer_number)) {
        return -6;
    }

    const GC_Peer *peer = get_gc_peer_const(chat, peer_number);

    if (peer == nullptr) {
        return -2;
    }

    if (gc_get_self_role(chat) >= GR_USER || peer->role == GR_FOUNDER) {
        return -3;
    }

    if (!self_gc_is_founder(chat) && peer->role == GR_MODERATOR) {
        return -3;
    }

    const Group_Role peer_role = peer->role;

    if (peer_role == GR_MODERATOR || peer_role == GR_OBSERVER) {
        // this first removes peer from any lists they're on and broadcasts new lists to group
        if (gc_set_peer_role(c, m, env, group_number, peer_id, GR_USER) < 0) {
            return -4;
        }
    }

    chat = gc_get_group(c, group_number);

    if (chat == nullptr) {
        return -1;
    }

    const int cur_peer_number = get_peer_number_of_peer_id(chat, peer_id);

    if (get_gc_peer_const(chat, cur_peer_number) == nullptr) {
        return -2;
    }

    if (!send_gc_kick_peer(chat, m, env, cur_peer_number)) {
        return -5;
    }

    gcc_mark_for_deletion(chat, cur_peer_number, env->log, GC_EXIT_TYPE_NO_CALLBACK, nullptr, 0);

    return 0;
}

bool gc_send_message_ack(GC_Chat *chat, Messenger *m, const Messenger_Env *env,
                         int peer_number, uint64_t message_id, Group_Message_Ack_Type type)
{
    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return false;
    }

    if (gconn->pending_delete) {
        return true;
    }

    if (type == GR_ACK_REQ) {
        const uint64_t tm = mono_time_get(env->mono_time);

        if (gconn->last_requested_packet_time == tm) {
            return true;
        }

        gconn->last_requested_packet_time = tm;
    } else if (type != GR_ACK_RECV) {
        return false;
    }

    uint8_t data[GC_LOSSLESS_ACK_PACKET_SIZE] = {0};
    data[0] = (uint8_t)type;
    net_pack_u64(data + 1, message_id);

    return send_lossy_group_packet(chat, m, env, peer_number, data, GC_LOSSLESS_ACK_PACKET_SIZE, GP_MESSAGE_ACK);
}

/** @brief Handles a lossless message acknowledgement.
 *
 * If the type is GR_ACK_RECV we remove the packet from our
 * send array. If the type is GR_ACK_REQ we re-send the packet
 * associated with the requested message_id.
 *
 * Returns 0 if packet is handled correctly.
 * Return -1 if packet has invalid size.
 * Return -2 if we failed to handle the ack (may be caused by connection issues).
 * Return -3 if we failed to re-send a requested packet.
 */
static int handle_gc_message_ack(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                 int peer_number, const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length < GC_LOSSLESS_ACK_PACKET_SIZE) {
        return -1;
    }

    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return -2;
    }

    uint64_t message_id = 0;
    net_unpack_u64(data + 1, &message_id);

    const Group_Message_Ack_Type type = (Group_Message_Ack_Type)data[0];

    if (type == GR_ACK_RECV) {
        if (!gcc_handle_ack(env->log, gconn, message_id)) {
            return -2;
        }

        return 0;
    }

    if (type != GR_ACK_REQ) {
        return 0;
    }

    const uint16_t idx = gcc_get_array_index(message_id);

    if (gconn->send_array == nullptr || idx >= gconn->send_array_cap) {
        return 0;
    }

    const uint64_t tm = mono_time_get(env->mono_time);

    /* re-send requested packet */
    if (gconn->send_array[idx].message_id == message_id) {
        const uint16_t dlen = gconn->send_array[idx].data_length;
        const uint64_t mid = gconn->send_array[idx].message_id;
        const uint8_t ptype = gconn->send_array[idx].packet_type;

        int send_ret = -1;

        if (dlen == 0) {
            send_ret = gcc_encrypt_and_send_lossless_packet(chat, m, env, peer_number, nullptr, 0, mid, ptype);
        } else if (gconn->send_array[idx].data != nullptr) {
            uint8_t *copy = (uint8_t *)calloc(dlen, 1);

            if (copy != nullptr) {
                memcpy(copy, gconn->send_array[idx].data, dlen);
                send_ret = gcc_encrypt_and_send_lossless_packet(chat, m, env, peer_number, copy, dlen, mid, ptype);
                free(copy);
            }
        }

        if (send_ret == 0) {
            gconn = get_gc_connection(chat, peer_number);

            if (gconn != nullptr && gconn->send_array != nullptr && idx < gconn->send_array_cap) {
                gconn->send_array[idx].last_send_try = tm;
            }

            LOGGER_DEBUG(env->log, "Re-sent requested packet %llu", (unsigned long long)message_id);
        } else {
            return -3;
        }
    }

    return 0;
}

/** @brief Sends a handshake response ack to peer.
 *
 * Return true on success.
 */
static bool send_gc_hs_response_ack(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                    int peer_number)
{
    return send_lossless_group_packet(chat, m, env, peer_number, nullptr, 0, GP_HS_RESPONSE_ACK);
}

/** @brief Handles a handshake response ack.
 *
 * Return 0 if packet is handled correctly.
 * Return -1 if we failed to respond with an invite request.
 */
static int handle_gc_hs_response_ack(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                     int peer_number)
{
    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return -1;
    }

    gconn->handshaked = true;  // has to be true before we can send a lossless packet

    // Anyone can do a handshake. Peers that contact us need to send the password first. The founder already
    // knows it. If we're new, we don't know who is in the group, so we go first.
    const bool is_founder = peer_is_founder(chat, peer_number);
    gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return -1;
    }

    gconn->needs_password = chat_is_password_protected(chat) && chat->shared_state.version > 0
                            && !is_founder
                            && gconn->last_handshake_request == 0 && !gconn->confirmed;

    if (gconn->needs_password) {
        return 0;
    }

    if (!send_gc_invite_request(chat, m, env, peer_number, true)) {
        gconn = get_gc_connection(chat, peer_number);

        if (gconn != nullptr) {
            gconn->handshaked = false;
        }

        return -1;
    }

    return 0;
}

int gc_set_ignore(GC_Chat *chat, GC_Peer_Id peer_id, bool ignore)
{
    const int peer_number = get_peer_number_of_peer_id(chat, peer_id);
    GC_Peer *peer = get_gc_peer(chat, peer_number);

    if (peer == nullptr) {
        return -1;
    }

    if (peer_number_is_self(peer_number)) {
        return -2;
    }

    peer->ignore = ignore;

    return 0;
}

/** @brief Handles a broadcast packet.
 *
 * Returns 0 if packet is handled correctly.
 * Returns -1 on failure.
 */
static int handle_gc_broadcast(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Tox_Events_State *_Nullable events,
                               int peer_number,
                               const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data, uint16_t length)
{
    if (data == nullptr || length < GC_BROADCAST_ENC_HEADER_SIZE) {
        return -1;
    }

    const GC_Peer *peer = get_gc_peer_const(chat, peer_number);

    if (peer == nullptr) {
        return -1;
    }

    if (!peer->gconn.confirmed) {
        return -1;
    }

    const uint8_t broadcast_type = data[0];
    const uint16_t m_len = (uint16_t)(length - 1U);
    const uint8_t *message = data + 1;

    int ret = 0;

    switch (broadcast_type) {
        case GM_STATUS: {
            ret = handle_gc_status(chat, env, events, peer_number, message, m_len);
            break;
        }

        case GM_NICK: {
            ret = handle_gc_nick(chat, env, events, peer_number, message, m_len);
            break;
        }

        case GM_ACTION_MESSAGE:
        case GM_PLAIN_MESSAGE: {
            ret = handle_gc_message(chat, env, events, peer_number, message, m_len, broadcast_type);
            break;
        }

        case GM_PRIVATE_MESSAGE: {
            ret = handle_gc_private_message(chat, env, events, peer_number, message, m_len);
            break;
        }

        case GM_PEER_EXIT: {
            handle_gc_peer_exit(chat, env, peer_number, m_len > 0 ? message : nullptr, m_len);
            ret = 0;
            break;
        }

        case GM_KICK_PEER: {
            ret = handle_gc_kick_peer(chat, env, events, peer_number, message, m_len);
            break;
        }

        case GM_SET_MOD: {
            ret = handle_gc_set_mod(chat, m, env, events, peer_number, message, m_len);
            break;
        }

        case GM_SET_OBSERVER: {
            ret = handle_gc_set_observer(chat, m, env, events, peer_number, message, m_len);
            break;
        }

        default: {
            LOGGER_DEBUG(env->log, "Received an invalid broadcast type 0x%02x", broadcast_type);
            break;
        }
    }

    if (ret < 0) {
        LOGGER_DEBUG(env->log, "Broadcast handle error %d: type: 0x%02x, peernumber: %d",
                     ret, broadcast_type, peer_number);
        return -1;
    }

    return 0;
}

/** @brief Decrypts data of size `length` using self secret key and sender's public key.
 *
 * The packet payload should begin with a nonce.
 *
 * Returns length of plaintext data on success.
 * Return -1 if length is invalid.
 * Return -2 if decryption fails.
 */
static int unwrap_group_handshake_packet(const Logger *_Nonnull log, const Memory *_Nonnull mem,
        const uint8_t self_sk[_Nonnull CRYPTO_SECRET_KEY_SIZE],
        const uint8_t sender_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
        uint8_t *_Nonnull TOX_COUNTED_BY(plain_size) plain, size_t plain_size,
        const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length)
{
    if (length <= CRYPTO_NONCE_SIZE) {
        LOGGER_FATAL(log, "Invalid handshake packet length %u", length);
        return -1;
    }

    if (length <= CRYPTO_NONCE_SIZE + CRYPTO_MAC_SIZE) {
        return -2;
    }

    const size_t enc_len = (size_t)(length - CRYPTO_NONCE_SIZE);

    if (plain_size < enc_len - CRYPTO_MAC_SIZE) {
        return -1;
    }

    const int plain_len = decrypt_data(mem, sender_pk, self_sk, packet, packet + CRYPTO_NONCE_SIZE, enc_len, plain);

    if (plain_len < 0 || (size_t)plain_len != plain_size) {
        LOGGER_DEBUG(log, "decrypt handshake request failed: len: %d, size: %zu", plain_len, plain_size);
        return -2;
    }

    return plain_len;
}

/** @brief Encrypts data of length using the peer's shared key and a new nonce.
 *
 * Adds plaintext header consisting of: packet identifier, target public encryption key,
 * self public encryption key, nonce.
 *
 * Return length of encrypted packet on success.
 * Return -1 if packet size is invalid.
 * Return -2 on memory allocation failure.
 * Return -3 if encryption fails.
 */
static int wrap_group_handshake_packet(const Logger *_Nonnull log, const Memory *_Nonnull mem, const Random *_Nonnull rng,
                                       const uint8_t self_pk[_Nonnull ENC_PUBLIC_KEY_SIZE],
                                       const uint8_t self_sk[_Nonnull CRYPTO_SECRET_KEY_SIZE],
                                       const uint8_t target_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                       uint8_t *_Nonnull TOX_COUNTED_BY(packet_size) packet, uint32_t packet_size,
                                       const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (packet_size != GC_MIN_ENCRYPTED_HS_PAYLOAD_SIZE + sizeof(Node_format)) {
        LOGGER_FATAL(log, "Invalid packet size: %u", packet_size);
        return -1;
    }

    const size_t encrypt_buf_size = (size_t)length + CRYPTO_MAC_SIZE;
    const size_t header_len = 1U + ENC_PUBLIC_KEY_SIZE + ENC_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE;

    if (header_len + encrypt_buf_size > packet_size) {
        return -1;
    }

    uint8_t nonce[CRYPTO_NONCE_SIZE] = {0};
    random_nonce(rng, nonce);

    uint8_t *encrypt = (uint8_t *)calloc(encrypt_buf_size, 1);

    if (encrypt == nullptr) {
        return -2;
    }

    const int enc_len = encrypt_data(mem, target_pk, self_sk, nonce, data, length, encrypt);

    if (enc_len < 0 || (size_t)enc_len != encrypt_buf_size) {
        LOGGER_ERROR(log, "Failed to encrypt group handshake packet (len: %d)", enc_len);
        free(encrypt);
        return -3;
    }

    packet[0] = NET_PACKET_GC_HANDSHAKE;
    memcpy(packet + 1, self_pk, ENC_PUBLIC_KEY_SIZE);
    memcpy(packet + 1 + ENC_PUBLIC_KEY_SIZE, target_pk, ENC_PUBLIC_KEY_SIZE);
    memcpy(packet + 1 + ENC_PUBLIC_KEY_SIZE + ENC_PUBLIC_KEY_SIZE, nonce, CRYPTO_NONCE_SIZE);
    memcpy(packet + header_len, encrypt, encrypt_buf_size);

    free(encrypt);

    return (int)(header_len + encrypt_buf_size);
}

/** @brief Makes, wraps and encrypts a group handshake packet (both request and response are the same format).
 *
 * Packet contains the packet header, handshake type, self public encryption key, self public signature key,
 * request type, and a single TCP relay node.
 *
 * Returns length of encrypted packet on success.
 * Returns -1 on failure.
 */
static int make_gc_handshake_packet(const GC_Chat *_Nonnull chat, const Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                    int peer_number, uint8_t handshake_type, uint8_t request_type, uint8_t join_type,
                                    uint8_t *_Nonnull TOX_COUNTED_BY(packet_size) packet, size_t packet_size,
                                    const Node_format *_Nonnull node)
{
    const GC_Connection *gconn = get_gc_connection_const(chat, peer_number);

    if (gconn == nullptr || chat->secrets == nullptr) {
        return -1;
    }

    if (packet_size != GC_MIN_ENCRYPTED_HS_PAYLOAD_SIZE + sizeof(Node_format)) {
        LOGGER_FATAL(env->log, "invalid packet size: %zu", packet_size);
        return -1;
    }

    uint8_t data[GC_MIN_HS_PACKET_PAYLOAD_SIZE + sizeof(Node_format)] = {0};

    uint16_t length = sizeof(uint8_t);

    data[0] = handshake_type;
    memcpy(data + length, gconn->session_public_key, ENC_PUBLIC_KEY_SIZE);
    length = (uint16_t)(length + ENC_PUBLIC_KEY_SIZE);
    memcpy(data + length, get_sig_pk(&chat->self_public_key), SIG_PUBLIC_KEY_SIZE);
    length = (uint16_t)(length + SIG_PUBLIC_KEY_SIZE);
    data[length] = request_type;
    length = (uint16_t)(length + sizeof(uint8_t));
    data[length] = join_type;
    length = (uint16_t)(length + sizeof(uint8_t));

    Node_format node_arr[MAX_SENT_GC_NODES] = {*node};
    int nodes_size = pack_nodes(env->log, data + length, (uint16_t)sizeof(Node_format), node_arr, MAX_SENT_GC_NODES);

    if (nodes_size > 0 && (size_t)length + (size_t)nodes_size <= sizeof(data)) {
        length = (uint16_t)(length + (uint16_t)nodes_size);
    } else {
        nodes_size = 0;
    }

    const int enc_len = wrap_group_handshake_packet(
                            env->log, m->mem, m->rng, chat->self_public_key.enc, chat->secrets->self_secret_key.enc,
                            gconn->addr.public_key.enc, packet, (uint32_t)packet_size, data, length);

    if (enc_len != (int)(GC_MIN_ENCRYPTED_HS_PAYLOAD_SIZE + (uint32_t)nodes_size)) {
        LOGGER_WARNING(env->log, "Failed to wrap handshake packet: %d", enc_len);
        return -1;
    }

    return enc_len;
}

/** @brief Sends a handshake packet to `peer_number`.
 *
 * Handshake_type should be GH_REQUEST or GH_RESPONSE.
 *
 * Returns true on success.
 */
static bool send_gc_handshake_packet(GC_Chat *chat, Messenger *m, const Messenger_Env *env,
                                     int peer_number, uint8_t handshake_type, uint8_t request_type, uint8_t join_type)
{
    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return false;
    }

    Node_format node = empty_node_format;

    if (!gcc_copy_tcp_relay(m->rng, &node, gconn)) {
        LOGGER_TRACE(env->log, "Failed to copy TCP relay during handshake (%u TCP relays)", gconn->tcp_relays_count);
    }

    uint8_t packet[GC_MIN_ENCRYPTED_HS_PAYLOAD_SIZE + sizeof(Node_format)] = {0};
    const int length = make_gc_handshake_packet(chat, m, env, peer_number, handshake_type, request_type, join_type,
                       packet, sizeof(packet), &node);

    if (length < 0 || (size_t)length > sizeof(packet)) {
        return false;
    }

    gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return false;
    }

    const bool try_tcp_fallback = (gconn->handshake_attempts % 2U == 1U) && gconn->tcp_relays_count > 0;
    ++gconn->handshake_attempts;

    const uint16_t tcp_relays_count = gconn->tcp_relays_count;
    const int tcp_num = gconn->tcp_connection_num;
    const IP_Port target_ipp = gconn->addr.ip_port;
    const bool direct_possible = m->net != nullptr && gcc_direct_conn_is_possible(m->net, gconn);

    int ret = -1;

    if (!try_tcp_fallback && direct_possible && m->net != nullptr) {
        ret = sendpacket(m->net, env->log, &target_ipp, packet, (uint16_t)length);
    }

    if (ret != length && tcp_relays_count == 0) {
        char ip_str[IP_NTOA_LEN] = {0};
        net_ip_ntoa(&target_ipp.ip, ip_str, nullptr);
        LOGGER_WARNING(env->log, "UDP handshake failed and no TCP relays to fall back on. ret: %d, target: %s:%u",
                       ret, ip_str, net_ntohs(target_ipp.port));
        return false;
    }

    // Send a TCP handshake if UDP fails, or if UDP succeeded last time but we never got a response
    if (tcp_relays_count > 0 && (ret != length || try_tcp_fallback)) {
        if (chat->tcp_conn == nullptr
                || send_packet_tcp_connection(chat->tcp_conn, env->log, tcp_num, packet, (uint16_t)length) == -1) {
            LOGGER_DEBUG(env->log, "Send handshake packet failed. Type 0x%02x", request_type);
            return false;
        }
    }

    gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return false;
    }

    if (gconn->is_pending_handshake_response) {
        gcc_set_send_message_id(gconn, 3);  // handshake response is always second packet
    } else {
        gcc_set_send_message_id(gconn, 2);  // handshake request is always first packet
    }

    return true;
}

/** @brief Sends an out-of-band TCP handshake request packet to `peer_number`.
 *
 * Return true on success.
 */
static bool send_gc_oob_handshake_request(GC_Chat *chat, Messenger *m, const Messenger_Env *env, int peer_number)
{
    const GC_Connection *gconn_c = get_gc_connection_const(chat, peer_number);

    if (gconn_c == nullptr || chat->tcp_conn == nullptr) {
        return false;
    }

    Node_format node = empty_node_format;

    if (!gcc_copy_tcp_relay(m->rng, &node, gconn_c)) {
        LOGGER_WARNING(env->log, "Failed to copy TCP relay");
        return false;
    }

    const uint8_t req_type = gconn_c->pending_handshake_type;
    uint8_t oob_relay_pk[CRYPTO_PUBLIC_KEY_SIZE] = {0};
    uint8_t target_pk[ENC_PUBLIC_KEY_SIZE] = {0};
    memcpy(oob_relay_pk, gconn_c->oob_relay_pk, sizeof(oob_relay_pk));
    memcpy(target_pk, gconn_c->addr.public_key.enc, sizeof(target_pk));

    uint8_t packet[GC_MIN_ENCRYPTED_HS_PAYLOAD_SIZE + sizeof(Node_format)] = {0};
    const int length = make_gc_handshake_packet(chat, m, env, peer_number, GH_REQUEST, req_type, (uint8_t)chat->join_type,
                       packet, sizeof(packet), &node);

    if (length < 0 || (size_t)length > sizeof(packet)) {
        LOGGER_WARNING(env->log, "Failed to make handshake packet");
        return false;
    }

    if (tcp_send_oob_packet_using_relay(chat->tcp_conn, env->log, oob_relay_pk, target_pk,
                                        packet, (uint16_t)length) != 0) {
        return false;
    }

    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn != nullptr) {
        gcc_set_send_message_id(gconn, 2);  // handshake request is always first packet
    }

    return true;
}

/** @brief Handles a handshake response packet and takes appropriate action depending on the value of request_type.
 *
 * This function assumes the length has already been validated.
 *
 * Returns peer_number of new connected peer on success.
 * Returns -1 on failure.
 */
static int handle_gc_handshake_response(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                        const IP_Port *_Nullable ipp,
                                        const uint8_t sender_pk[_Nonnull ENC_PUBLIC_KEY_SIZE],
                                        const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length < ENC_PUBLIC_KEY_SIZE + SIG_PUBLIC_KEY_SIZE + 1U) {
        LOGGER_FATAL(env->log, "Invalid handshake response size (%u)", length);
        return -1;
    }

    const int peer_number = get_peer_number_of_enc_pk(chat, sender_pk, false);

    if (peer_number == -1) {
        return -1;
    }

    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return -1;
    }

    if (gconn->last_handshake_request == 0) {
        LOGGER_DEBUG(env->log, "Got a handshake response we didn't request");
        return -1;
    }

    const uint8_t *sender_session_pk = data;

    // With the same session key, we handled this response before: it's a copy, or the peer sent
    // it again because our ack was lost. A peer that starts over sends a new key.
    const bool again = gconn->handshaked && pk_equal(gconn->peer_session_public_key, sender_session_pk);

    if (gconn->handshaked && gconn->confirmed && !again) {
        LOGGER_DEBUG(env->log, "Peer %d answered an old handshake request; ignoring", peer_number);
        return peer_number;
    }

    if (ipp != nullptr) {
        gcc_set_ip_port(gconn, ipp);
        gconn->addr_confirmed = true;
        gconn->last_received_direct_time = mono_time_get(env->mono_time);
    }

    if (!gcc_make_session_shared_key(gconn, sender_session_pk)) {
        return -1;
    }

    const uint8_t *sig_pk = data + ENC_PUBLIC_KEY_SIZE;

    if (!validate_sig_pk(gconn->addr.public_key.enc, sig_pk)) {
        LOGGER_ERROR(env->log, "Signature key did not match encryption key.");
        return -1;
    }

    set_sig_pk(&gconn->addr.public_key, sig_pk);

    // Resetting the id again would make us wait for messages we already received.
    if (!again) {
        gcc_set_recv_message_id(gconn, 2);  // handshake response is always second packet
    }

    gconn->handshaked = true;

    send_gc_hs_response_ack(chat, m, env, peer_number);

    const uint8_t request_type = data[ENC_PUBLIC_KEY_SIZE + SIG_PUBLIC_KEY_SIZE];

    switch (request_type) {
        case HS_INVITE_REQUEST: {
            if (!send_gc_invite_request(chat, m, env, peer_number, true)) {
                return -1;
            }

            break;
        }

        case HS_PEER_INFO_EXCHANGE: {
            if (!send_gc_peer_exchange(chat, m, env, peer_number)) {
                return -1;
            }

            break;
        }

        default: {
            return -1;
        }
    }

    return peer_number;
}

/** @brief Sends a handshake response packet of type `request_type` to `peer_number`.
 *
 * Return true on success.
 */
static bool send_gc_handshake_response(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                       int peer_number)
{
    const GC_Connection *gconn = get_gc_connection_const(chat, peer_number);

    if (gconn == nullptr) {
        return false;
    }

    return send_gc_handshake_packet(chat, m, env, peer_number, GH_RESPONSE, gconn->pending_handshake_type, 0);
}

/** @brief Tells a connected peer our session key for the next session.
 *
 * Send it to where the request came from. The peer may have a new address.
 *
 * Return true on success.
 */
static bool send_gc_next_session_response(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
        int peer_number, const IP_Port *_Nullable ipp)
{
    const GC_Connection *gconn = get_gc_connection_const(chat, peer_number);

    if (gconn == nullptr) {
        return false;
    }

    Node_format node = empty_node_format;

    if (!gcc_copy_tcp_relay(m->rng, &node, gconn)) {
        LOGGER_TRACE(env->log, "Failed to copy TCP relay during handshake (%u TCP relays)", gconn->tcp_relays_count);
    }

    const uint8_t next_hs_type = gconn->next_handshake_type;
    const int tcp_num = gconn->tcp_connection_num;

    uint8_t packet[GC_MIN_ENCRYPTED_HS_PAYLOAD_SIZE + sizeof(Node_format)] = {0};
    const int length = make_gc_handshake_packet(chat, m, env, peer_number, GH_RESPONSE, next_hs_type, 0, packet,
                       sizeof(packet), &node);

    if (length < 0 || (size_t)length > sizeof(packet)) {
        return false;
    }

    if (ipp != nullptr) {
        return m->net != nullptr && sendpacket(m->net, env->log, ipp, packet, (uint16_t)length) == length;
    }

    return chat->tcp_conn != nullptr
           && send_packet_tcp_connection(chat->tcp_conn, env->log, tcp_num, packet, (uint16_t)length) == 0;
}

/** @brief Handles handshake request packets.
 *
 * Peer is added to peerlist and a lossless connection is established.
 *
 * This function assumes the length has already been validated.
 *
 * Return new peer's peer_number on success.
 * Return -1 on failure.
 */
#define GC_NEW_PEER_CONNECTION_LIMIT 32U
static int handle_gc_handshake_request(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev,
                                       const IP_Port *_Nullable ipp,
                                       const uint8_t sender_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                       const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length < ENC_PUBLIC_KEY_SIZE + SIG_PUBLIC_KEY_SIZE + 1U + 1U) {
        LOGGER_FATAL(env->log, "Invalid length (%u)", length);
        return -1;
    }

    if (chat->connection_state <= CS_DISCONNECTED) {
        LOGGER_DEBUG(env->log, "Handshake request ignored; state is disconnected");
        return -1;
    }

    const uint8_t *public_sig_key = data + ENC_PUBLIC_KEY_SIZE;
    const uint8_t request_type = data[ENC_PUBLIC_KEY_SIZE + SIG_PUBLIC_KEY_SIZE];
    const uint8_t join_type = data[ENC_PUBLIC_KEY_SIZE + SIG_PUBLIC_KEY_SIZE + 1];

    int peer_number = get_peer_number_of_enc_pk(chat, sender_pk, false);
    const bool is_new_peer = peer_number < 0;

    // Before peer_add, so a handshake flood cannot grow the peer list.
    if (chat->connection_o_metre >= GC_NEW_PEER_CONNECTION_LIMIT) {
        chat->block_handshakes = true;
        LOGGER_DEBUG(env->log, "Handshake overflow. Blocking handshakes.");
        return -1;
    }

    ++chat->connection_o_metre;

    if (is_new_peer) {
        peer_number = peer_add(chat, env->log, m->mem, m->secure_mem, m->rng, env->mono_time, ipp, sender_pk);

        if (peer_number < 0) {
            LOGGER_WARNING(env->log, "Failed to add peer during handshake request");
            return -1;
        }
    } else {
        const GC_Connection *gconn_c = get_gc_connection_const(chat, peer_number);

        if (gconn_c == nullptr) {
            LOGGER_WARNING(env->log, "Invalid peer number");
            return -1;
        }

        if (gconn_c->handshaked) {
            // A request with the same session key is a copy. A peer that starts over sends a
            // new key.
            if (pk_equal(gconn_c->peer_session_public_key, data)) {
                LOGGER_DEBUG(env->log, "Handshaked peer %d sent its handshake request again; ignoring", peer_number);
                return peer_number;
            }

            LOGGER_DEBUG(env->log, "Handshaked peer %d sent a handshake request; re-handshaking", peer_number);
        }
    }

    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        LOGGER_DEBUG(env->log, "Peer connection invalid");
        return -1;
    }

    if (ipp != nullptr && !gconn->handshaked) {
        gcc_set_ip_port(gconn, ipp);
        gconn->addr_confirmed = true;
        gconn->last_received_direct_time = mono_time_get(env->mono_time);
    }

    const int tcp_num = gconn->tcp_connection_num;

    Node_format node[GCA_MAX_ANNOUNCED_TCP_RELAYS];
    const uint16_t processed = (uint16_t)(ENC_PUBLIC_KEY_SIZE + SIG_PUBLIC_KEY_SIZE + 1U + 1U);

    const int nodes_count = unpack_nodes(node, GCA_MAX_ANNOUNCED_TCP_RELAYS, nullptr,
                                         data + processed, (uint16_t)(length - processed), true);

    if (nodes_count <= 0 && ipp == nullptr) {
        if (is_new_peer) {
            LOGGER_WARNING(env->log, "Broken tcp relay for new peer");
            gcc_mark_for_deletion(chat, peer_number, env->log, GC_EXIT_TYPE_DISCONNECTED, nullptr, 0);
        }

        return -1;
    }

    if (nodes_count > 0) {
        const int add_tcp_result = chat->tcp_conn != nullptr
                                   ? add_tcp_relay_connection(chat->tcp_conn, env->log, env->mono_time, ev,
                                           tcp_num, &node[0].ip_port, node[0].public_key)
                                   : -1;

        if (add_tcp_result < 0 && is_new_peer && ipp == nullptr) {
            LOGGER_WARNING(env->log, "Broken tcp relay for new peer");
            gcc_mark_for_deletion(chat, peer_number, env->log, GC_EXIT_TYPE_DISCONNECTED, nullptr, 0);
            return -1;
        }

        if (add_tcp_result == 0) {
            gconn = get_gc_connection(chat, peer_number);

            if (gconn != nullptr) {
                gcc_save_tcp_relay(m->rng, gconn, &node[0]);
            }
        }
    }

    const uint8_t *sender_session_pk = data;

    gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return -1;
    }

    // The request may be an old one that arrives late. So we keep our session until the peer uses the next one.
    if (gconn->handshaked) {
        const bool made_next = gcc_make_next_session(gconn, sender_session_pk, request_type, ipp);

        if (!made_next || !send_gc_next_session_response(chat, m, env, peer_number, ipp)) {
            LOGGER_DEBUG(env->log, "Failed to answer the handshake request from peer %d", peer_number);
        }

        return peer_number;
    }

    if (!gcc_make_session_shared_key(gconn, sender_session_pk)) {
        LOGGER_WARNING(env->log, "Session shared key generation failed.");
        gcc_mark_for_deletion(chat, peer_number, env->log, GC_EXIT_TYPE_DISCONNECTED, nullptr, 0);
        return -1;
    }

    if (!validate_sig_pk(gconn->addr.public_key.enc, public_sig_key)) {
        LOGGER_ERROR(env->log, "Signature key did not match encryption key.");

        if (is_new_peer) {
            gcc_mark_for_deletion(chat, peer_number, env->log, GC_EXIT_TYPE_DISCONNECTED, nullptr, 0);
        }

        return -1;
    }

    set_sig_pk(&gconn->addr.public_key, public_sig_key);

    // Before our first sync, we don't know whether the group is public.
    if (join_type == HJ_PUBLIC && !is_public_chat(chat) && chat->shared_state.version > 0) {
        LOGGER_DEBUG(env->log, "Ignoring invalid invite request");
        gcc_mark_for_deletion(chat, peer_number, env->log, GC_EXIT_TYPE_DISCONNECTED, nullptr, 0);
        return -1;
    }

    gcc_set_recv_message_id(gconn, 1);  // handshake request is always first packet

    gconn->is_pending_handshake_response = true;
    gconn->pending_handshake_type = request_type;

    return peer_number;
}

/** @brief Handles handshake request and handshake response packets.
 *
 * Returns the peer_number of the connecting peer on success.
 * Returns -1 on failure.
 */
static int handle_gc_handshake_packet(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev,
                                      const uint8_t sender_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                      const IP_Port *_Nullable ipp,
                                      const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length)
{
    if (chat->secrets == nullptr || length < GC_MIN_HS_PACKET_PAYLOAD_SIZE + CRYPTO_MAC_SIZE + CRYPTO_NONCE_SIZE) {
        return -1;
    }

    const uint16_t data_buf_size = (uint16_t)(length - CRYPTO_NONCE_SIZE - CRYPTO_MAC_SIZE);
    uint8_t *data = (uint8_t *)calloc(data_buf_size, 1);

    if (data == nullptr) {
        return -1;
    }

    const int plain_len = unwrap_group_handshake_packet(env->log, m->mem, chat->secrets->self_secret_key.enc, sender_pk,
                          data, data_buf_size, packet, length);

    if (plain_len < (int)GC_MIN_HS_PACKET_PAYLOAD_SIZE || (uint16_t)plain_len > data_buf_size) {
        LOGGER_DEBUG(env->log, "Failed to unwrap handshake packet (probably a stale request using an old key)");
        free(data);
        return -1;
    }

    const uint8_t handshake_type = data[0];
    const uint8_t *real_data = data + 1;
    const uint16_t real_len = (uint16_t)((uint16_t)plain_len - 1U);

    int peer_number = -1;

    if (handshake_type == GH_REQUEST) {
        peer_number = handle_gc_handshake_request(chat, m, env, ev, ipp, sender_pk, real_data, real_len);
    } else if (handshake_type == GH_RESPONSE) {
        peer_number = handle_gc_handshake_response(chat, m, env, ipp, sender_pk, real_data, real_len);
    } else {
        free(data);
        return -1;
    }

    free(data);

    return peer_number;
}

static bool handle_gc_lossless_inner(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev, Tox_Events_State *_Nullable events,
                                     int peer_number,
                                     const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data, uint16_t length,
                                     uint8_t packet_type)
{
    if (get_gc_peer_const(chat, peer_number) == nullptr) {
        return false;
    }

    int ret = -1;

    switch (packet_type) {
        case GP_BROADCAST: {
            ret = handle_gc_broadcast(chat, m, env, events, peer_number, data, length);
            break;
        }

        case GP_PEER_INFO_REQUEST: {
            ret = handle_gc_peer_info_request(chat, m, env, peer_number);
            break;
        }

        case GP_PEER_INFO_RESPONSE: {
            ret = handle_gc_peer_info_response(chat, m, env, events, peer_number, data, length);
            break;
        }

        case GP_SYNC_REQUEST: {
            ret = handle_gc_sync_request(chat, m, env, peer_number, data, length);
            break;
        }

        case GP_SYNC_RESPONSE: {
            ret = handle_gc_sync_response(chat, m, env, ev, events, peer_number, data, length);
            break;
        }

        case GP_INVITE_REQUEST: {
            ret = handle_gc_invite_request(chat, m, env, peer_number, data, length);
            break;
        }

        case GP_INVITE_RESPONSE: {
            ret = handle_gc_invite_response(chat, m, env, peer_number);
            break;
        }

        case GP_TOPIC: {
            ret = handle_gc_topic(chat, m, env, events, peer_number, data, length);
            break;
        }

        case GP_SHARED_STATE: {
            ret = handle_gc_shared_state(chat, m, env, events, peer_number, data, length);
            break;
        }

        case GP_MOD_LIST: {
            ret = handle_gc_mod_list(chat, m, env, events, data, length);
            break;
        }

        case GP_SANCTIONS_LIST: {
            ret = handle_gc_sanctions_list(chat, m, env, events, data, length);

            // The sanctions list is the last packet of a state sync response.
            if (ret == 0) {
                GC_Connection *gconn = get_gc_connection(chat, peer_number);

                if (gconn != nullptr) {
                    gc_state_sync_answered(gconn);
                }
            }

            break;
        }

        case GP_HS_RESPONSE_ACK: {
            ret = handle_gc_hs_response_ack(chat, m, env, peer_number);
            break;
        }

        case GP_TCP_RELAYS: {
            ret = handle_gc_tcp_relays(chat, m, env, ev, peer_number, data, length);
            break;
        }

        case GP_KEY_ROTATION: {
            ret = handle_gc_key_exchange(chat, m, env, peer_number, data, length);
            break;
        }

        case GP_CUSTOM_PACKET: {
            ret = handle_gc_custom_packet(chat, events, peer_number, data, length, true);
            break;
        }

        case GP_CUSTOM_PRIVATE_PACKET: {
            ret = handle_gc_custom_private_packet(chat, events, peer_number, data, length, true);
            break;
        }

        default: {
            LOGGER_DEBUG(env->log, "Handling invalid lossless group packet type 0x%02x", packet_type);
            return false;
        }
    }

    if (ret < 0) {
        LOGGER_DEBUG(env->log, "Lossless packet handle error %d: type: 0x%02x, peernumber: %d",
                     ret, packet_type, peer_number);
        return false;
    }

    return true;
}

bool handle_gc_lossless_helper(Messenger *m, const Messenger_Env *env,
                               Ev *ev, Tox_Events_State *events,
                               GC_Chat *chat, int peer_number,
                               const uint8_t *TOX_COUNTED_BY_OR_NULL(length) data, uint16_t length,
                               uint8_t packet_type)
{
    return handle_gc_lossless_inner(chat, m, env, ev, events, peer_number, data, length, packet_type);
}

/** @brief Handles a packet fragment.
 *
 * If the fragment is the last one in a sequence we send an ack. Otherwise we
 * store the fragment in the receive array and wait for the next segment.
 *
 * Segments must be processed in correct sequence, and we cannot handle
 * non-fragment packets while a sequence is incomplete.
 *
 * Return true if packet is handled successfully.
 */
static bool handle_gc_packet_fragment(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev, Tox_Events_State *_Nullable events,
                                      int peer_number,
                                      const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data, uint16_t length,
                                      uint8_t packet_type, uint64_t message_id,
                                      const uint8_t sender_pk[_Nonnull ENC_PUBLIC_KEY_SIZE])
{
    const GC_Connection *gconn = get_gc_connection_const(chat, peer_number);

    if (gconn == nullptr) {
        return false;
    }

    if (gconn->last_chunk_id != 0 && message_id != gconn->last_chunk_id + 1U) {
        return gc_send_message_ack(chat, m, env, peer_number, gconn->last_chunk_id + 1U, GR_ACK_REQ);
    }

    if (gconn->last_chunk_id == 0 && message_id != gconn->received_message_id + 1U) {
        return gc_send_message_ack(chat, m, env, peer_number, gconn->received_message_id + 1U, GR_ACK_REQ);
    }

    const int frag_ret = gcc_handle_packet_fragment(m, env, ev, events, chat, peer_number,
                         data, length, packet_type, message_id);

    if (frag_ret == -1) {
        return false;
    }

    /* peer number can change from peer add operations in packet handlers */
    peer_number = get_peer_number_of_enc_pk(chat, sender_pk, false);

    if (get_gc_connection_const(chat, peer_number) == nullptr) {
        return false;
    }

    if (frag_ret == 0) {
        gc_send_message_ack(chat, m, env, peer_number, message_id, GR_ACK_RECV);
    }

    GC_Connection *const sender_gconn = get_gc_connection(chat, peer_number);

    if (sender_gconn == nullptr) {
        return false;
    }

    sender_gconn->last_received_packet_time = mono_time_get(env->mono_time);

    return true;
}

/** @brief Handles lossless groupchat packets.
 *
 * This function assumes the length has already been validated.
 *
 * Returns true if packet is successfully handled.
 */
static bool handle_gc_lossless_packet(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev, Tox_Events_State *_Nullable events,
                                      const uint8_t sender_pk[_Nonnull ENC_PUBLIC_KEY_SIZE],
                                      const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length,
                                      const IP_Port *_Nullable source)
{
    if (length < GC_MIN_LOSSLESS_PAYLOAD_SIZE) {
        return false;
    }

    int peer_number = get_peer_number_of_enc_pk(chat, sender_pk, false);
    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return false;
    }

    if (gconn->pending_delete) {
        return true;
    }

    uint8_t *data = (uint8_t *)calloc(length, 1);

    if (data == nullptr) {
        LOGGER_DEBUG(env->log, "Failed to allocate memory for packet data buffer");
        return false;
    }

    uint8_t packet_type = 0;
    uint64_t message_id = 0;

    const int len = group_packet_unwrap(env->log, m->mem, gconn, data, length, &message_id, &packet_type, packet, length);

    if (len < 0 || (uint16_t)len > length) {
        char ip_str[IP_NTOA_LEN] = {0};
        net_ip_ntoa(&gconn->addr.ip_port.ip, ip_str, nullptr);
        LOGGER_DEBUG(env->log, "Failed to unwrap lossless packet from %s:%d: %d",
                     ip_str, net_ntohs(gconn->addr.ip_port.port), len);
        free(data);
        return false;
    }

    if (!gconn->handshaked && (packet_type != GP_HS_RESPONSE_ACK && packet_type != GP_INVITE_REQUEST)) {
        LOGGER_DEBUG(env->log, "Got lossless packet type 0x%02x from unconfirmed peer", packet_type);
        free(data);
        return false;
    }

    const bool is_invite_packet = packet_type == GP_INVITE_REQUEST || packet_type == GP_INVITE_RESPONSE
                                  || packet_type == GP_INVITE_RESPONSE_REJECT;

    if (message_id == 3 && is_invite_packet && gconn->received_message_id <= 1) {
        // we missed initial handshake request. Drop this packet and wait for another handshake request.
        LOGGER_DEBUG(env->log, "Missed handshake packet, type: 0x%02x", packet_type);
        free(data);
        return false;
    }

    if (source != nullptr) {
        const bool is_new = message_id > gconn->received_message_id;

        if (gcc_set_direct_source(env->mono_time, gconn, source, is_new)) {
            add_gc_saved_peers(chat, m->rng, peer_number);
        }
    }

    gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        free(data);
        return false;
    }

    const int lossless_ret = gcc_handle_received_message(env->log, env->mono_time, gconn, data,
                             (uint16_t)len, packet_type, message_id);

    /* peer number can change from peer add operations in packet handlers */
    peer_number = get_peer_number_of_enc_pk(chat, sender_pk, false);
    const GC_Connection *gconn_c = get_gc_connection_const(chat, peer_number);

    if (gconn_c == nullptr) {
        free(data);
        return false;
    }

    if (packet_type == GP_INVITE_REQUEST && !gconn_c->handshaked) {  // Both peers sent request at same time
        free(data);
        return true;
    }

    if (lossless_ret < 0) {
        LOGGER_DEBUG(env->log, "failed to handle packet %llu (type: 0x%02x, id: %llu)",
                     (unsigned long long)message_id, packet_type, (unsigned long long)message_id);
        free(data);
        return false;
    }

    /* Duplicate packet */
    if (lossless_ret == 0) {
        free(data);
        return gc_send_message_ack(chat, m, env, peer_number, message_id, GR_ACK_RECV);
    }

    /* request missing packet */
    if (lossless_ret == 1) {
        const uint64_t expected_id = gconn_c->received_message_id + 1U;
        LOGGER_TRACE(env->log, "received out of order packet from peer %d. expected %llu, got %llu", peer_number,
                     (unsigned long long)expected_id, (unsigned long long)message_id);
        free(data);
        return gc_send_message_ack(chat, m, env, peer_number, expected_id, GR_ACK_REQ);
    }

    /* handle packet fragment */
    if (lossless_ret == 3) {
        const bool frag_ret = handle_gc_packet_fragment(chat, m, env, ev, events, peer_number, data, (uint16_t)len, packet_type,
                              message_id, sender_pk);
        free(data);
        return frag_ret;
    }

    const bool ret = handle_gc_lossless_inner(chat, m, env, ev, events, peer_number, data, (uint16_t)len, packet_type);

    free(data);

    if (!ret) {
        return false;
    }

    /* peer number can change from peer add operations in packet handlers */
    peer_number = get_peer_number_of_enc_pk(chat, sender_pk, false);

    if (get_gc_connection_const(chat, peer_number) != nullptr && lossless_ret == 2) {
        gc_send_message_ack(chat, m, env, peer_number, message_id, GR_ACK_RECV);
    }

    return true;
}

static int handle_gc_lossy_packet_decoded(
    GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Tox_Events_State *_Nullable events,
    int peer_number, uint8_t packet_type,
    const uint8_t *_Nonnull TOX_COUNTED_BY(payload_len) data, uint16_t payload_len)
{
    switch (packet_type) {
        case GP_MESSAGE_ACK: {
            return handle_gc_message_ack(chat, m, env, peer_number, data, payload_len);
        }

        case GP_PING: {
            return handle_gc_ping(chat, m, env, peer_number, data, payload_len);
        }

        case GP_INVITE_RESPONSE_REJECT: {
            return handle_gc_invite_response_reject(chat, events, peer_number, data, payload_len);
        }

        case GP_SETTINGS_PROOF: {
            return handle_gc_settings_proof(chat, peer_number, data, payload_len);
        }

        case GP_CUSTOM_PACKET: {
            return handle_gc_custom_packet(chat, events, peer_number, data, payload_len, false);
        }

        case GP_CUSTOM_PRIVATE_PACKET: {
            return handle_gc_custom_private_packet(chat, events, peer_number, data, payload_len, false);
        }

        default: {
            LOGGER_WARNING(env->log, "Warning: handling invalid lossy group packet type 0x%02x", packet_type);
            return -1;
        }
    }
}

/** @brief Handles lossy groupchat message packets.
 *
 * This function assumes the length has already been validated.
 *
 * Return true if packet is handled successfully.
 */
static bool handle_gc_lossy_packet(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Tox_Events_State *_Nullable events,
                                   const uint8_t sender_pk[_Nonnull ENC_PUBLIC_KEY_SIZE],
                                   const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length,
                                   const IP_Port *_Nullable source)
{
    if (length < GC_MIN_LOSSY_PAYLOAD_SIZE) {
        return false;
    }

    const int peer_number = get_peer_number_of_enc_pk(chat, sender_pk, false);
    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return false;
    }

    if (!gconn->handshaked || gconn->pending_delete) {
        LOGGER_DEBUG(env->log, "Got lossy packet from invalid peer");
        return false;
    }

    uint8_t *data = (uint8_t *)calloc(length, 1);

    if (data == nullptr) {
        LOGGER_ERROR(env->log, "Failed to allocate memory for packet buffer");
        return false;
    }

    uint8_t packet_type = 0;

    const int len = group_packet_unwrap(env->log, m->mem, gconn, data, length, nullptr, &packet_type, packet, length);

    if (len <= 0 || (uint16_t)len > length) {
        char ip_str[IP_NTOA_LEN] = {0};
        net_ip_ntoa(&gconn->addr.ip_port.ip, ip_str, nullptr);
        LOGGER_DEBUG(env->log, "Failed to unwrap lossy packet from %s:%d: %d",
                     ip_str, net_ntohs(gconn->addr.ip_port.port), len);
        free(data);
        return false;
    }

    if (chat->connection_state == CS_LEAVING && packet_type != GP_MESSAGE_ACK) {
        free(data);
        return false;
    }

    const int ret = handle_gc_lossy_packet_decoded(chat, m, env, events, peer_number, packet_type, data, (uint16_t)len);

    free(data);

    if (ret < 0) {
        LOGGER_DEBUG(env->log, "Lossy packet handle error %d: type: 0x%02x, peernumber %d", ret, packet_type,
                     peer_number);
        return false;
    }

    gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return false;
    }

    // The peer may have told us another address in this packet, but this is the one we can use.
    if (source != nullptr) {
        gcc_set_direct_source(env->mono_time, gconn, source, false);
    }

    gconn->last_received_packet_time = mono_time_get(env->mono_time);

    return true;
}

/** @brief Return true if group is either connected or attempting to connect. */
static bool group_can_handle_packets(const GC_Chat *_Nonnull chat)
{
    const GC_Conn_State state = chat->connection_state;
    return state == CS_CONNECTING || state == CS_CONNECTED;
}

/** @brief Return true if the group takes network packets of `packet_type`.
 *
 * A group we left only takes the acks for our exit message, which come in lossy packets.
 */
static bool group_takes_packet(const GC_Chat *_Nonnull chat, uint8_t packet_type)
{
    return group_can_handle_packets(chat)
           || (chat->connection_state == CS_LEAVING && packet_type == NET_PACKET_GC_LOSSY);
}

/** @brief Sends a group TCP packet to appropriate handler function.
 *
 * Returns non-negative value on success.
 * Returns -1 on failure.
 */
#define MIN_TCP_PACKET_SIZE (1U + ENC_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE + CRYPTO_MAC_SIZE)
static int handle_gc_tcp_packet(GC_Session *_Nonnull c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev, Tox_Events_State *_Nullable events,
                                int crypt_connection_id,
                                const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length)
{
    (void)crypt_connection_id;

    if (length <= MIN_TCP_PACKET_SIZE) {
        LOGGER_WARNING(env->log, "Got tcp packet with invalid length: %u (expected %u to %u)", length,
                       (unsigned int)MIN_TCP_PACKET_SIZE,
                       (unsigned int)(MAX_GC_PACKET_INCOMING_CHUNK_SIZE + MIN_TCP_PACKET_SIZE + ENC_PUBLIC_KEY_SIZE));
        return -1;
    }

    if (length > MAX_GC_PACKET_INCOMING_CHUNK_SIZE + MIN_TCP_PACKET_SIZE + ENC_PUBLIC_KEY_SIZE) {
        LOGGER_WARNING(env->log, "Got tcp packet with invalid length: %u (expected %u to %u)", length,
                       (unsigned int)MIN_TCP_PACKET_SIZE,
                       (unsigned int)(MAX_GC_PACKET_INCOMING_CHUNK_SIZE + MIN_TCP_PACKET_SIZE + ENC_PUBLIC_KEY_SIZE));
        return -1;
    }

    const uint8_t packet_type = packet[0];
    const uint8_t *sender_pk = packet + 1;
    GC_Chat *chat = nullptr;

    if (packet_type == NET_PACKET_GC_HANDSHAKE) {
        if (length <= 1U + ENC_PUBLIC_KEY_SIZE + ENC_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE + CRYPTO_MAC_SIZE) {
            return -1;
        }

        chat = get_chat_by_id(c, packet + 1 + ENC_PUBLIC_KEY_SIZE);
    } else {
        chat = get_chat_by_id(c, sender_pk);
    }

    if (chat == nullptr) {
        return -1;
    }

    if (!group_takes_packet(chat, packet_type)) {
        return -1;
    }

    const uint8_t *payload = packet + 1 + ENC_PUBLIC_KEY_SIZE;
    const uint16_t payload_len = (uint16_t)(length - 1U - ENC_PUBLIC_KEY_SIZE);

    switch (packet_type) {
        case NET_PACKET_GC_LOSSLESS: {
            if (!handle_gc_lossless_packet(chat, m, env, ev, events, sender_pk, payload, payload_len, nullptr)) {
                return -1;
            }

            return 0;
        }

        case NET_PACKET_GC_LOSSY: {
            if (!handle_gc_lossy_packet(chat, m, env, events, sender_pk, payload, payload_len, nullptr)) {
                return -1;
            }

            return 0;
        }

        case NET_PACKET_GC_HANDSHAKE: {
            // handshake packets have an extra public key in plaintext header
            const uint16_t hs_payload_len = (uint16_t)(payload_len - ENC_PUBLIC_KEY_SIZE);
            const uint8_t *hs_payload = payload + ENC_PUBLIC_KEY_SIZE;

            return handle_gc_handshake_packet(chat, m, env, ev, sender_pk, nullptr, hs_payload, hs_payload_len);
        }

        default: {
            return -1;
        }
    }
}

static int handle_gc_tcp_oob_packet(GC_Session *_Nonnull c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev,
                                    const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                    TCP_Connections_Number tcp_connections_number,
                                    const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length)
{
    (void)public_key;
    (void)tcp_connections_number;

    if (length <= GC_MIN_HS_PACKET_PAYLOAD_SIZE) {
        LOGGER_WARNING(env->log, "Got tcp oob packet with invalid length: %u (expected %u to %u)", length,
                       (unsigned int)GC_MIN_HS_PACKET_PAYLOAD_SIZE,
                       (unsigned int)(MAX_GC_PACKET_INCOMING_CHUNK_SIZE + CRYPTO_MAC_SIZE + CRYPTO_NONCE_SIZE));
        return -1;
    }

    if (length > MAX_GC_PACKET_INCOMING_CHUNK_SIZE + CRYPTO_MAC_SIZE + CRYPTO_NONCE_SIZE) {
        LOGGER_WARNING(env->log, "Got tcp oob packet with invalid length: %u (expected %u to %u)", length,
                       (unsigned int)GC_MIN_HS_PACKET_PAYLOAD_SIZE,
                       (unsigned int)(MAX_GC_PACKET_INCOMING_CHUNK_SIZE + CRYPTO_MAC_SIZE + CRYPTO_NONCE_SIZE));
        return -1;
    }

    if (length < GC_MIN_ENCRYPTED_HS_PAYLOAD_SIZE) {
        return -1;
    }

    GC_Chat *chat = get_chat_by_id(c, packet + 1 + ENC_PUBLIC_KEY_SIZE);

    if (chat == nullptr) {
        return -1;
    }

    if (!group_can_handle_packets(chat)) {
        return -1;
    }

    const uint8_t packet_type = packet[0];

    if (packet_type != NET_PACKET_GC_HANDSHAKE) {
        return -1;
    }

    const uint8_t *sender_pk = packet + 1;
    const uint8_t *payload = packet + 1 + ENC_PUBLIC_KEY_SIZE + ENC_PUBLIC_KEY_SIZE;
    const uint16_t payload_len = (uint16_t)(length - 1U - ENC_PUBLIC_KEY_SIZE - ENC_PUBLIC_KEY_SIZE);

    if (handle_gc_handshake_packet(chat, m, env, ev, sender_pk, nullptr, payload, payload_len) == -1) {
        return -1;
    }

    return 0;
}

#define MIN_UDP_PACKET_SIZE (1U + ENC_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE + CRYPTO_MAC_SIZE)
int gc_handle_udp_packet(GC_Session *c, Messenger *m, const Messenger_Env *env, Ev *_Nonnull ev, Tox_Events_State *_Nullable events,
                         const IP_Port *source,
                         const uint8_t *TOX_COUNTED_BY(length) packet, uint16_t length)
{
    if (length <= MIN_UDP_PACKET_SIZE) {
        LOGGER_WARNING(env->log, "Got UDP packet with invalid length: %u (expected %u to %u)", length,
                       (unsigned int)MIN_UDP_PACKET_SIZE,
                       (unsigned int)(MAX_GC_PACKET_INCOMING_CHUNK_SIZE + MIN_UDP_PACKET_SIZE + ENC_PUBLIC_KEY_SIZE));
        return -1;
    }

    if (length > MAX_GC_PACKET_INCOMING_CHUNK_SIZE + MIN_UDP_PACKET_SIZE + ENC_PUBLIC_KEY_SIZE) {
        LOGGER_WARNING(env->log, "Got UDP packet with invalid length: %u (expected %u to %u)", length,
                       (unsigned int)MIN_UDP_PACKET_SIZE,
                       (unsigned int)(MAX_GC_PACKET_INCOMING_CHUNK_SIZE + MIN_UDP_PACKET_SIZE + ENC_PUBLIC_KEY_SIZE));
        return -1;
    }

    const uint8_t packet_type = packet[0];
    const uint8_t *sender_pk = packet + 1;
    GC_Chat *chat = nullptr;

    if (packet_type == NET_PACKET_GC_HANDSHAKE) {
        if (length <= 1U + ENC_PUBLIC_KEY_SIZE + ENC_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE + CRYPTO_MAC_SIZE) {
            return -1;
        }

        chat = get_chat_by_id(c, packet + 1 + ENC_PUBLIC_KEY_SIZE);
    } else {
        chat = get_chat_by_id(c, sender_pk);
    }

    if (chat == nullptr) {
        return -1;
    }

    if (!group_takes_packet(chat, packet_type)) {
        return -1;
    }

    const uint8_t *payload = packet + 1 + ENC_PUBLIC_KEY_SIZE;
    const uint16_t payload_len = (uint16_t)(length - 1U - ENC_PUBLIC_KEY_SIZE);
    bool ret = false;

    switch (packet_type) {
        case NET_PACKET_GC_LOSSLESS: {
            ret = handle_gc_lossless_packet(chat, m, env, ev, events, sender_pk, payload, payload_len, source);
            break;
        }

        case NET_PACKET_GC_LOSSY: {
            ret = handle_gc_lossy_packet(chat, m, env, events, sender_pk, payload, payload_len, source);
            break;
        }

        case NET_PACKET_GC_HANDSHAKE: {
            // handshake packets have an extra public key in plaintext header
            const uint16_t hs_payload_len = (uint16_t)(payload_len - ENC_PUBLIC_KEY_SIZE);
            const uint8_t *hs_payload = payload + ENC_PUBLIC_KEY_SIZE;

            ret = handle_gc_handshake_packet(chat, m, env, ev, sender_pk, source, hs_payload, hs_payload_len) != -1;
            break;
        }

        default: {
            return -1;
        }
    }

    return ret ? 0 : -1;
}

/** @brief Deletes peer_number from group.
 *
 * Return true on success.
 */
static bool peer_delete(GC_Chat *_Nonnull chat, const Messenger *_Nonnull m, Tox_Events_State *_Nullable events,
                        int peer_number)
{
    const GC_Peer *peer = get_gc_peer_const(chat, peer_number);

    if (peer == nullptr) {
        return false;
    }

    const GC_Connection *gconn = &peer->gconn;

    // We need to save some peer info for the callback before deleting it
    const bool peer_confirmed = gconn->confirmed;
    const GC_Peer_Id peer_id = peer->peer_id;
    uint8_t public_key[ENC_PUBLIC_KEY_SIZE] = {0};
    memcpy(public_key, gconn->addr.public_key.enc, ENC_PUBLIC_KEY_SIZE);
    uint8_t nick[MAX_GC_NICK_SIZE] = {0};
    const uint16_t nick_length = min_u16(peer->nick_length, MAX_GC_NICK_SIZE);
    const GC_Exit_Info exit_info = gconn->exit_info;

    if (nick_length > 0) {
        memcpy(nick, peer->nick, nick_length);
    }

    if (exit_info.exit_type == GC_EXIT_TYPE_KICKED) {
        saved_peers_remove_entry(chat, public_key);
    }

    if (chat->peers == nullptr || (uint32_t)peer_number >= chat->peers_cap) {
        return false;
    }

    cleanup_gc_peer(&chat->peers[peer_number]);

    --chat->num_peers;

    if (chat->num_peers != (uint32_t)peer_number && chat->num_peers < chat->peers_cap) {
        GC_Peer tmp = {0};
        move_gc_peer(&tmp, &chat->peers[chat->num_peers]);
        move_gc_peer(&chat->peers[peer_number], &tmp);
    }

    resize_gc_peers(chat, chat->num_peers);

    set_gc_peerlist_checksum(chat);

    if (peer_confirmed) {
        refresh_gc_saved_peers(chat, m->rng);
    }

    if (exit_info.exit_type != GC_EXIT_TYPE_NO_CALLBACK && peer_confirmed && events != nullptr) {
        const uint16_t part_len = min_u16(exit_info.length, MAX_GC_PART_MESSAGE_SIZE);
        tox_events_handle_group_peer_exit((uint32_t)chat->group_number,
                                          get_chat_id(&chat->chat_public_key),
                                          gc_peer_id_to_int(peer_id),
                                          public_key,
                                          gc_exit_type_to_tox(exit_info.exit_type),
                                          nick, nick_length,
                                          exit_info.part_message, part_len,
                                          events);
    }

    return true;
}

/** @brief Updates `curr_peer` with info from `peer` and validates peer data.
 *
 * Returns true on success.
 */
static bool peer_update(GC_Peer *curr_peer, const GC_Peer_Info *peer)
{
    if (peer->nick_length == 0 || peer->nick_length > MAX_GC_NICK_SIZE) {
        return false;
    }

    if (peer->status > GS_BUSY) {
        return false;
    }

    curr_peer->status = peer->status;
    curr_peer->nick_length = peer->nick_length;

    memcpy(curr_peer->nick, peer->nick, peer->nick_length);

    return true;
}

int peer_add(GC_Chat *chat, const Logger *log, const Memory *mem,
             const Memory *secure_mem, const Random *rng,
             const Mono_Time *mono_time, const IP_Port *ipp,
             const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE])
{
    (void)mem;
    (void)secure_mem;

    if (get_peer_number_of_enc_pk(chat, public_key, false) != -1) {
        return -2;
    }

    // Only confirmed peers count towards the peer limit, so limit the
    // unconfirmed ones too. Joining a full group adds about that many.
    if (chat->num_peers - get_gc_confirmed_numpeers(chat) >= min_u16(get_gc_peer_limit(chat), MAX_GC_UNCONFIRMED_PEERS)) {
        LOGGER_DEBUG(log, "Not adding peer: too many unconfirmed peers");
        return -1;
    }

    const GC_Peer_Id peer_id = get_new_peer_id(chat);

    if (!gc_peer_id_is_valid(peer_id)) {
        LOGGER_WARNING(log, "Failed to add peer: all peer ID's are taken?");
        return -1;
    }

    if (chat->num_peers >= INT32_MAX) {
        return -1;
    }

    const int peer_number = (int)chat->num_peers;

    GC_Session_Keys *session_keys = (GC_Session_Keys *)calloc(1, sizeof(GC_Session_Keys));

    if (session_keys == nullptr) {
        LOGGER_ERROR(log, "Failed to allocate memory for session keys");
        return -1;
    }

    if (!resize_gc_peers(chat, chat->num_peers + 1U)) {
        LOGGER_ERROR(log, "Failed to allocate memory for group peer array");
        free(session_keys);
        return -1;
    }

    if (chat->peers == nullptr || (uint32_t)peer_number >= chat->peers_cap) {
        free(session_keys);
        return -1;
    }

    ++chat->num_peers;
    cleanup_gc_peer(&chat->peers[peer_number]);

    int tcp_connection_num = -1;

    if (peer_number > 0 && chat->tcp_conn != nullptr) {  // we don't need a connection to ourself
        tcp_connection_num = new_tcp_connection_to(chat->tcp_conn, public_key, 0);

        if (tcp_connection_num == -1) {
            LOGGER_WARNING(log, "Failed to init tcp connection for peer %d", peer_number);
        }
    }

    const bool self_is_closer = id_closest(get_chat_id(&chat->chat_public_key),
                                           get_enc_key(&chat->self_public_key),
                                           public_key) == 1;
    const Extended_Public_Key self_pk_copy = chat->self_public_key;

    chat->peers[peer_number].role = GR_USER;
    chat->peers[peer_number].peer_id = peer_id;
    chat->peers[peer_number].ignore = false;

    GC_Connection *gconn = &chat->peers[peer_number].gconn;

    GC_Session_Keys *old_keys = TOX_TAKE(gconn->session_keys);
    gconn->session_keys = session_keys;
    free(old_keys);
    gcc_set_ip_port(gconn, ipp);

    create_gc_session_keypair(log, rng, gconn->session_public_key, gconn->session_keys->secret_key);

    if (peer_number > 0) {
        memcpy(gconn->addr.public_key.enc, public_key, ENC_PUBLIC_KEY_SIZE);  // we get the sig key in the handshake
    } else {
        gconn->addr.public_key = self_pk_copy;
    }

    const uint64_t tm = mono_time_get(mono_time);

    gcc_set_send_message_id(gconn, 1);
    gconn->public_key_hash = gc_get_pk_jenkins_hash(public_key);
    gconn->last_received_packet_time = tm;
    gconn->last_key_rotation = tm;
    gconn->tcp_connection_num = tcp_connection_num;
    gconn->friend_number = -1;
    gconn->last_sent_ip_time = tm;
    gconn->last_sent_ping_time = tm - (GC_PING_TIMEOUT / 2U) + ((uint64_t)peer_number % (GC_PING_TIMEOUT / 2U));
    gconn->self_is_closer = self_is_closer;

    return peer_number;
}

/** @brief Returns true if we haven't received a ping from this peer after n seconds.
 * n depends on whether or not the peer has been confirmed.
 */
static bool peer_timed_out(const Mono_Time *_Nonnull mono_time, const GC_Connection *_Nonnull gconn)
{
    return mono_time_is_timeout(mono_time, gconn->last_received_packet_time, gconn->confirmed
                                ? GC_CONFIRMED_PEER_TIMEOUT
                                : GC_UNCONFIRMED_PEER_TIMEOUT);
}

/** @brief Attempts to send pending handshake packets to peer designated by `peer_number`.
 *
 * One request of each type can be sent per `GC_SEND_HANDSHAKE_INTERVAL` seconds.
 *
 * Return true on success.
 */
static bool send_pending_handshake(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                   int peer_number)
{
    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return false;
    }

    if (gconn->is_pending_handshake_response) {
        if (!mono_time_is_timeout(env->mono_time, gconn->last_handshake_response, GC_SEND_HANDSHAKE_INTERVAL)) {
            return true;
        }

        gconn->last_handshake_response = mono_time_get(env->mono_time);

        return send_gc_handshake_response(chat, m, env, peer_number);
    }

    if (!mono_time_is_timeout(env->mono_time, gconn->last_handshake_request, GC_SEND_HANDSHAKE_INTERVAL)) {
        return true;
    }

    gconn->last_handshake_request = mono_time_get(env->mono_time);

    if (gconn->is_oob_handshake) {
        return send_gc_oob_handshake_request(chat, m, env, peer_number);
    }

    const uint8_t req_type = gconn->pending_handshake_type;
    return send_gc_handshake_packet(chat, m, env, peer_number, GH_REQUEST, req_type, (uint8_t)chat->join_type);
}

#define GC_TCP_RELAY_SEND_INTERVAL (60U * 3U)
static void do_peer_connections(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev, Tox_Events_State *_Nullable events)
{
    for (uint32_t i = 1; i < chat->num_peers; ++i) {
        const GC_Connection *gconn_c = get_gc_connection_const(chat, (int)i);

        if (gconn_c == nullptr || gconn_c->pending_delete) {
            continue;
        }

        if (peer_timed_out(env->mono_time, gconn_c)) {
            gcc_mark_for_deletion(chat, (int)i, env->log, GC_EXIT_TYPE_TIMEOUT, nullptr, 0);
            continue;
        }

        gcc_resend_packets(chat, m, env, (int)i);

        GC_Connection *gconn = get_gc_connection(chat, (int)i);

        if (gconn == nullptr) {
            continue;
        }

        if (gconn->needs_peer_exchange && chat->connection_state == CS_CONNECTED) {
            gconn->needs_peer_exchange = false;

            if (!send_gc_peer_exchange(chat, m, env, (int)i)) {
                LOGGER_WARNING(env->log, "Failed to send peer exchange to a peer that accepted us");
            }
        }

        gconn = get_gc_connection(chat, (int)i);

        if (gconn != nullptr && gconn->confirmed && chat->num_own_relays > 0
                && mono_time_is_timeout(env->mono_time, gconn->last_sent_tcp_relays_time, GC_TCP_RELAY_SEND_INTERVAL)) {
            send_gc_tcp_relays(chat, m, env, ev, (int)i);
            gconn = get_gc_connection(chat, (int)i);

            if (gconn != nullptr) {
                gconn->last_sent_tcp_relays_time = mono_time_get(env->mono_time);
            }
        }

        gcc_check_recv_array(m, env, ev, events, chat, (int)i);   // may change peer numbers
    }
}

static void make_gc_probe_hash(uint8_t hash[_Nonnull CRYPTO_SHA256_SIZE], const uint8_t chat_id[_Nonnull CHAT_ID_SIZE],
                               const uint8_t nonce[_Nonnull GC_PROBE_NONCE_SIZE])
{
    uint8_t data[CHAT_ID_SIZE + GC_PROBE_NONCE_SIZE] = {0};
    memcpy(data, chat_id, CHAT_ID_SIZE);
    memcpy(data + CHAT_ID_SIZE, nonce, GC_PROBE_NONCE_SIZE);
    crypto_sha256(hash, data, sizeof(data));
}

/** @brief Sends a group probe to all online friends.
 *
 * The probe contains a hash of the chat ID, so friends who are not in the group don't learn the chat ID.
 */
static void probe_friends(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, const GC_Chat *_Nonnull chat)
{
    if (m->friends == nullptr) {
        return;
    }

    uint8_t packet[2 + GC_PROBE_NONCE_SIZE + CRYPTO_SHA256_SIZE] = {0};
    packet[0] = GP_FRIEND_INVITE;
    packet[1] = GROUP_PROBE;

    uint8_t nonce[GC_PROBE_NONCE_SIZE] = {0};
    random_bytes(m->rng, nonce, GC_PROBE_NONCE_SIZE);
    memcpy(packet + 2, nonce, GC_PROBE_NONCE_SIZE);
    make_gc_probe_hash(packet + 2 + GC_PROBE_NONCE_SIZE, get_chat_id(&chat->chat_public_key), nonce);

    const uint32_t limit = min_u32(m->num_friends, m->friends_cap);

    for (uint32_t i = 0; i < limit; ++i) {
        if (m->friends != nullptr && i < m->friends_cap && m->friends[i].status == FRIEND_ONLINE) {
            send_group_invite_packet(m, env, i, packet, sizeof(packet));
        }
    }
}

/** @brief Executes pending handshakes for peers.
 *
 * If our peerlist is empty we periodically try to
 * load peers from our saved peers list and initiate handshake requests with them.
 * We also send a group probe to our friends, because a friend can be reached even
 * if their address has changed.
 */
#define LOAD_PEERS_TIMEOUT (GC_UNCONFIRMED_PEER_TIMEOUT + 10U)
static bool copy_friend_ip_port_to_gconn(const Messenger *_Nonnull m, int friend_number, GC_Connection *_Nonnull gconn);

static void do_handshakes(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev)
{
    for (uint32_t i = 1; i < chat->num_peers; ++i) {
        GC_Connection *gconn = get_gc_connection(chat, (int)i);

        if (gconn == nullptr || gconn->pending_delete) {
            continue;
        }

        /* If we don't have an IP/port for this peer yet, try to get it from the messenger friend connection.
         * This might happen if the friend's DHT IP/port was not yet known when we handled the invite.
         */
        if (!gconn->handshaked && !gcc_ip_port_is_set(gconn) && gconn->friend_number != -1) {
            copy_friend_ip_port_to_gconn(m, gconn->friend_number, gconn);
        }

        if (gconn->handshaked) {
            continue;
        }

        send_pending_handshake(chat, m, env, (int)i);
    }

    if (chat->num_peers <= 1 || has_unconfirmed_password(chat)) {
        const uint64_t tm = mono_time_get(env->mono_time);

        if (mono_time_is_timeout(env->mono_time, chat->last_time_peers_loaded, LOAD_PEERS_TIMEOUT)) {
            load_gc_saved_peers(chat, m, env, ev);
            probe_friends(m, env, chat);
            chat->last_time_peers_loaded = tm;
        }
    }
}

/** @brief Adds peer at `peer_number` to the group timeout list. */
static void add_gc_peer_timeout_list(GC_Chat *_Nonnull chat, const Random *_Nonnull rng,
                                     const Mono_Time *_Nonnull mono_time, int peer_number)
{
    const GC_Connection *gconn = get_gc_connection_const(chat, peer_number);

    if (gconn == nullptr) {
        return;
    }

    const size_t idx = chat->timeout_list_index % MAX_GC_SAVED_TIMEOUTS;
    const uint64_t tm = mono_time_get(mono_time);

    GC_SavedPeerInfo addr = {0};
    copy_gc_saved_peer(rng, gconn, &addr);

    chat->timeout_list[idx].addr = addr;
    chat->timeout_list[idx].last_seen = tm;
    chat->timeout_list[idx].last_reconn_try = 0;
    chat->timeout_list_index = (idx + 1U) % MAX_GC_SAVED_TIMEOUTS;
}

static void do_peer_delete(GC_Chat *_Nonnull chat, const Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Tox_Events_State *_Nullable events)
{
    for (uint32_t i = 1; i < chat->num_peers; ++i) {
        GC_Connection *gconn = get_gc_connection(chat, (int)i);

        if (gconn == nullptr || !gconn->pending_delete) {
            continue;
        }

        if (!gconn->delete_this_iteration) {
            gconn->delete_this_iteration = true;
            continue;
        }

        if (gconn->exit_info.exit_type == GC_EXIT_TYPE_TIMEOUT && gconn->confirmed) {
            add_gc_peer_timeout_list(chat, m->rng, env->mono_time, (int)i);
        }

        if (!peer_delete(chat, m, events, (int)i)) {
            LOGGER_ERROR(env->log, "Failed to delete peer %u", i);
        }

        if (i >= chat->num_peers) {
            break;
        }
    }
}

/** @brief Constructs and sends a ping packet to `peer_number` containing info needed for group syncing
 * and connection maintenance.
 *
 * Return true on success.
 */
static bool ping_peer(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, int peer_number)
{
    const GC_Connection *gconn = get_gc_connection_const(chat, peer_number);

    if (gconn == nullptr) {
        return false;
    }

    uint8_t data[GC_PING_PACKET_MIN_DATA_SIZE + sizeof(IP_Port)] = {0};

    const uint16_t roles_checksum = (uint16_t)(chat->moderation.sanctions_creds.checksum + chat->roles_checksum);
    uint16_t packed_len = 0;

    net_pack_u16(data, chat->peers_checksum);
    packed_len = (uint16_t)(packed_len + sizeof(uint16_t));

    net_pack_u16(data + packed_len, get_gc_confirmed_numpeers(chat));
    packed_len = (uint16_t)(packed_len + sizeof(uint16_t));

    net_pack_u32(data + packed_len, chat->shared_state.version);
    packed_len = (uint16_t)(packed_len + sizeof(uint32_t));

    net_pack_u32(data + packed_len, chat->moderation.sanctions_creds.version);
    packed_len = (uint16_t)(packed_len + sizeof(uint32_t));

    net_pack_u16(data + packed_len, roles_checksum);
    packed_len = (uint16_t)(packed_len + sizeof(uint16_t));

    net_pack_u32(data + packed_len, chat->topic_info.version);
    packed_len = (uint16_t)(packed_len + sizeof(uint32_t));

    net_pack_u16(data + packed_len, chat->topic_info.checksum);
    packed_len = (uint16_t)(packed_len + sizeof(uint16_t));

    if (packed_len != GC_PING_PACKET_MIN_DATA_SIZE) {
        LOGGER_FATAL(env->log, "Packed length is impossible");
    }

    if (chat->self_udp_status == SELF_UDP_STATUS_WAN && !gcc_conn_is_direct(env->mono_time, gconn)
            && mono_time_is_timeout(env->mono_time, gconn->last_sent_ip_time, GC_SEND_IP_PORT_INTERVAL)) {
        const int packed_ipp_len = pack_ip_port(env->log, data + GC_PING_PACKET_MIN_DATA_SIZE,
                                                (uint16_t)sizeof(IP_Port), &chat->self_ip_port);

        if (packed_ipp_len > 0 && (size_t)packed_len + (size_t)packed_ipp_len <= sizeof(data)) {
            packed_len = (uint16_t)(packed_len + (uint16_t)packed_ipp_len);
        }
    }

    return send_lossy_group_packet(chat, m, env, peer_number, data, packed_len, GP_PING);
}

/**
 * Sends a ping packet to peers that haven't been pinged in at least GC_PING_TIMEOUT seconds, and
 * a key rotation request to peers with whom we haven't refreshed keys in at least GC_KEY_ROTATION_TIMEOUT
 * seconds.
 *
 * Ping packet always includes your confirmed peer count, a peer list checksum, your shared state and sanctions
 * list version for syncing purposes. We also occasionally try to send our own IP info to peers that we
 * do not have a direct connection with.
 */
#define GC_DO_PINGS_INTERVAL 2U
static void do_gc_ping_and_key_rotation(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env)
{
    if (!mono_time_is_timeout(env->mono_time, chat->last_ping_interval, GC_DO_PINGS_INTERVAL)) {
        return;
    }

    const uint64_t tm = mono_time_get(env->mono_time);

    for (uint32_t i = 1; i < chat->num_peers; ++i) {
        const GC_Connection *gconn_c = get_gc_connection_const(chat, (int)i);

        if (gconn_c == nullptr || !gconn_c->confirmed) {
            continue;
        }

        if (mono_time_is_timeout(env->mono_time, gconn_c->last_sent_ping_time, GC_PING_TIMEOUT)) {
            if (ping_peer(chat, m, env, (int)i)) {
                GC_Connection *gconn = get_gc_connection(chat, (int)i);

                if (gconn != nullptr) {
                    gconn->last_sent_ping_time = tm;
                }
            }
        }

        gconn_c = get_gc_connection_const(chat, (int)i);

        if (gconn_c != nullptr && mono_time_is_timeout(env->mono_time, gconn_c->last_key_rotation, GC_KEY_ROTATION_TIMEOUT)) {
            if (send_peer_key_rotation_request(chat, m, env, (int)i)) {
                GC_Connection *gconn = get_gc_connection(chat, (int)i);

                if (gconn != nullptr) {
                    gconn->last_key_rotation = tm;
                }
            }
        }
    }

    chat->last_ping_interval = tm;
}

static void do_new_connection_cooldown(GC_Chat *_Nonnull chat, const Messenger_Env *_Nonnull env)
{
    if (chat->connection_o_metre == 0) {
        return;
    }

    const uint64_t tm = mono_time_get(env->mono_time);

    if (chat->connection_cooldown_timer < tm) {
        chat->connection_cooldown_timer = tm;
        --chat->connection_o_metre;

        if (chat->connection_o_metre == 0 && chat->block_handshakes) {
            chat->block_handshakes = false;
            LOGGER_DEBUG(env->log, "Unblocking handshakes");
        }
    }
}

#define TCP_RELAYS_CHECK_INTERVAL 10U
/** After this many checks without some of our own relays, we replace them by others. */
#define OWN_RELAYS_MAX_CHECKS 6U

static void connect_own_relays(GC_Chat *_Nonnull chat, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev)
{
    if (chat->tcp_conn == nullptr) {
        return;
    }

    const uint16_t num_own = min_u16(chat->num_own_relays, NUM_ONION_TCP_CONNECTIONS);

    for (uint16_t i = 0; i < num_own; ++i) {
        const IP_Port relay_ipp = chat->own_relays[i].ip_port;
        uint8_t relay_pk[CRYPTO_PUBLIC_KEY_SIZE] = {0};
        memcpy(relay_pk, chat->own_relays[i].public_key, CRYPTO_PUBLIC_KEY_SIZE);
        add_tcp_relay_global(chat->tcp_conn, env->log, env->mono_time, ev, &relay_ipp, relay_pk);
    }
}

/** @brief Make this relay one of our own, if we need another one.
 *
 * It only replaces a relay that we couldn't connect to for a while.
 */
static void add_own_relay(GC_Chat *_Nonnull chat, const Logger *_Nonnull log, const Node_format *_Nonnull relay)
{
    const uint16_t num_own = min_u16(chat->num_own_relays, NUM_ONION_TCP_CONNECTIONS);

    for (uint16_t i = 0; i < num_own; ++i) {
        if (pk_equal(chat->own_relays[i].public_key, relay->public_key)) {
            return;
        }
    }

    if (chat->num_own_relays < NUM_ONION_TCP_CONNECTIONS) {
        chat->own_relays[chat->num_own_relays] = *relay;
        ++chat->num_own_relays;
        return;
    }

    if (chat->own_relays_checks < OWN_RELAYS_MAX_CHECKS || chat->tcp_conn == nullptr) {
        return;
    }

    for (uint16_t i = 0; i < num_own; ++i) {
        uint8_t relay_pk[CRYPTO_PUBLIC_KEY_SIZE] = {0};
        memcpy(relay_pk, chat->own_relays[i].public_key, CRYPTO_PUBLIC_KEY_SIZE);

        if (!tcp_keep_relay(chat->tcp_conn, log, relay_pk)) {
            chat->own_relays[i] = *relay;
            return;
        }
    }
}

/** @brief Stays connected to a few relays, so that the others can always find us.
 *
 * We may get a new address while someone else is offline. They still find us on the same relays.
 */
static void do_own_relays(GC_Chat *_Nonnull chat, const Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev)
{
    if (chat->tcp_conn == nullptr) {
        return;
    }

    uint16_t num_connected = 0;
    const uint16_t num_own = min_u16(chat->num_own_relays, NUM_ONION_TCP_CONNECTIONS);

    for (uint16_t i = 0; i < num_own; ++i) {
        uint8_t relay_pk[CRYPTO_PUBLIC_KEY_SIZE] = {0};
        memcpy(relay_pk, chat->own_relays[i].public_key, CRYPTO_PUBLIC_KEY_SIZE);

        if (tcp_keep_relay(chat->tcp_conn, env->log, relay_pk)) {
            ++num_connected;
        }
    }

    // The relays may be fine if our whole network is down.
    if (num_connected == chat->num_own_relays
            || (num_connected == 0 && (m->onion_c == nullptr
                                       || onion_connection_status(m->onion_c) == ONION_CONNECTION_STATUS_NONE))) {
        chat->own_relays_checks = 0;
    }

    const bool need_others = chat->num_own_relays < NUM_ONION_TCP_CONNECTIONS
                             || chat->own_relays_checks == OWN_RELAYS_MAX_CHECKS;

    if (need_others) {
        Node_format relays[2 * NUM_ONION_TCP_CONNECTIONS];
        const uint32_t num_relays = tcp_copy_connected_relays(chat->tcp_conn, env->log, relays, 2 * NUM_ONION_TCP_CONNECTIONS);

        for (uint32_t i = 0; i < num_relays && i < 2U * NUM_ONION_TCP_CONNECTIONS; ++i) {
            add_own_relay(chat, env->log, &relays[i]);
        }
    }

    if (num_connected == NUM_ONION_TCP_CONNECTIONS
            || !mono_time_is_timeout(env->mono_time, chat->last_checked_tcp_relays, TCP_RELAYS_CHECK_INTERVAL)) {
        return;
    }

    chat->last_checked_tcp_relays = mono_time_get(env->mono_time);
    connect_own_relays(chat, env, ev);

    // This isn't a timeout, because we don't try to connect while we're asleep.
    if (chat->own_relays_checks < OWN_RELAYS_MAX_CHECKS) {
        ++chat->own_relays_checks;
    }

    if (need_others) {
        add_tcp_relays_to_chat(chat, m, env, ev);
    }
}

static void poll_gc_tcp_events(GC_Session *_Nonnull c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev, Tox_Events_State *_Nullable events,
                               uint32_t chat_idx)
{
    TCP_Connections_Event tcp_ev = {0};

    while (c->chats != nullptr && chat_idx < c->num_chats && chat_idx < c->chats_cap
            && c->chats[chat_idx].tcp_conn != nullptr
            && tcp_connections_poll_event(env->log, c->chats[chat_idx].tcp_conn, &tcp_ev)) {
        switch (tcp_ev.type) {
            case TCP_CONN_EVENT_DATA: {
                if (tcp_ev.length <= MAX_PACKET_SIZE) {
                    handle_gc_tcp_packet(c, m, env, ev, events, tcp_ev.crypt_connection_id, tcp_ev.data, tcp_ev.length);
                }

                break;
            }

            case TCP_CONN_EVENT_OOB: {
                if (tcp_ev.length <= MAX_PACKET_SIZE) {
                    handle_gc_tcp_oob_packet(c, m, env, ev, tcp_ev.public_key, tcp_ev.tcp_connections_number,
                                             tcp_ev.data, tcp_ev.length);
                }

                break;
            }

            default: {
                break;
            }
        }
    }
}

static void do_gc_tcp(GC_Session *_Nonnull c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev, Tox_Events_State *_Nullable events, uint32_t chat_idx)
{
    if (c->chats == nullptr || chat_idx >= c->num_chats || chat_idx >= c->chats_cap) {
        return;
    }

    if (c->chats[chat_idx].tcp_conn == nullptr || !group_can_handle_packets(&c->chats[chat_idx])) {
        return;
    }

    do_tcp_connections(env->log, env->mono_time, ev, c->chats[chat_idx].tcp_conn);
    poll_gc_tcp_events(c, m, env, ev, events, chat_idx);

    if (c->chats == nullptr || chat_idx >= c->num_chats || chat_idx >= c->chats_cap) {
        return;
    }

    GC_Chat *chat = &c->chats[chat_idx];

    if (chat->tcp_conn == nullptr) {
        return;
    }

    for (uint32_t i = 1; i < chat->num_peers; ++i) {
        const GC_Connection *gconn = get_gc_connection_const(chat, (int)i);

        if (gconn == nullptr) {
            continue;
        }

        const bool tcp_set = !gcc_conn_is_direct(env->mono_time, gconn);
        const int tcp_num = gconn->tcp_connection_num;
        set_tcp_connection_to_status(chat->tcp_conn, tcp_num, tcp_set);
    }

    do_own_relays(chat, m, env, ev);
}

/*
 * Returns how often in seconds we refresh our group announcement to the DHT.
 */
#define SELF_GC_ANNOUNCE_TIMEOUT (GCA_ANNOUNCE_SAVE_TIMEOUT - 10U)
static uint16_t get_gc_self_announce_refresh_interval(const GC_Chat *_Nonnull chat, const Random *_Nonnull rng)
{
    if (chat->num_peers <= 1) {
        return SELF_GC_ANNOUNCE_TIMEOUT;
    }

    // Slightly randomize interval each call to ensure that the group doesn't get stuck
    // with a bad case scenario where every or most peers in the group announce at the
    // same time indefinitely.
    const int rand_increment = (random_u16(rng) % 2U == 0U) ? 5 : -5;
    const uint32_t base = chat->num_peers * SELF_GC_ANNOUNCE_TIMEOUT;
    const uint32_t interval = rand_increment >= 0
                              ? base + (uint32_t)rand_increment
                              : (base > (uint32_t)(-rand_increment) ? base - (uint32_t)(-rand_increment) : 0U);
    return (uint16_t)min_u32(GC_MAX_SELF_ANNOUNCE_INTERVAL, interval);
}

/** @brief Return true if our last announcement doesn't have a relay that we're connected to. */
static bool announced_tcp_relay_changed(const GC_Chat *_Nonnull chat, const Logger *_Nonnull log)
{
    if (chat->tcp_conn == nullptr) {
        return false;
    }

    return !tcp_relay_is_valid(chat->tcp_conn, log, chat->announced_tcp_relay_pk)
           && tcp_connected_relays_count(chat->tcp_conn) > 0;
}

/**
 * Updates our TCP and UDP connection status and flags a new announcement if we need one.
 */
#define GC_SELF_CONNECTION_CHECK_INTERVAL 5U  // how often in seconds we should run this function
static void do_self_connection(GC_Chat *_Nonnull chat, const Messenger *_Nonnull m, const Messenger_Env *_Nonnull env)
{
    if (!mono_time_is_timeout(env->mono_time, chat->last_self_announce_check, GC_SELF_CONNECTION_CHECK_INTERVAL)) {
        return;
    }

    const unsigned int self_udp_status = m->dht != nullptr ? ipport_self_copy(m->dht, &chat->self_ip_port) : 0U;
    const bool udp_change = (chat->self_udp_status != (Self_UDP_Status)self_udp_status)
                            && (self_udp_status != SELF_UDP_STATUS_NONE);
    const uint16_t refresh_interval = get_gc_self_announce_refresh_interval(chat, m->rng);

    // We flag a group announce if our UDP status has changed since last run, or if our last announced TCP
    // relay is no longer valid. Additionally, we will always flag an announce in the specified interval
    // regardless of the prior conditions. Private groups are never announced.
    if (is_public_chat(chat) &&
            ((udp_change || announced_tcp_relay_changed(chat, env->log))
             || mono_time_is_timeout(env->mono_time, chat->last_time_self_announce, refresh_interval))) {
        chat->update_self_announces = true;
    }

    chat->self_udp_status = (Self_UDP_Status)self_udp_status;
    chat->last_self_announce_check = mono_time_get(env->mono_time);
}

/** @brief Attempts to initiate a new connection with peers in the timeout list.
 *
 * This function is not used for public groups as the DHT and group sync mechanism
 * should automatically do this for us.
 */
#define TIMED_OUT_RECONN_INTERVAL 2U
static void do_timed_out_reconn(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev)
{
    if (is_public_chat(chat)) {
        return;
    }

    if (!mono_time_is_timeout(env->mono_time, chat->last_timed_out_reconn_try, TIMED_OUT_RECONN_INTERVAL)) {
        return;
    }

    const uint64_t curr_time = mono_time_get(env->mono_time);

    for (size_t i = 0; i < MAX_GC_SAVED_TIMEOUTS; ++i) {
        const uint64_t last_seen = chat->timeout_list[i].last_seen;

        if (last_seen == 0 || last_seen == curr_time) {
            continue;
        }

        uint8_t pk_copy[ENC_PUBLIC_KEY_SIZE] = {0};
        memcpy(pk_copy, chat->timeout_list[i].addr.public_key, ENC_PUBLIC_KEY_SIZE);

        if (mono_time_is_timeout(env->mono_time, last_seen, GC_TIMED_OUT_STALE_TIMEOUT)
                || get_peer_number_of_enc_pk(chat, pk_copy, true) != -1) {
            const GC_TimedOutPeer zero_to = {0};
            chat->timeout_list[i] = zero_to;
            continue;
        }

        if (mono_time_is_timeout(env->mono_time, chat->timeout_list[i].last_reconn_try, GC_TIMED_OUT_RECONN_TIMEOUT)) {
            const GC_SavedPeerInfo addr_copy = chat->timeout_list[i].addr;

            if (!load_gc_peer(chat, m, env, ev, &addr_copy)) {
                LOGGER_WARNING(env->log, "Failed to load timed out peer");
            }

            chat->timeout_list[i].last_reconn_try = curr_time;
        }
    }

    chat->last_timed_out_reconn_try = curr_time;
}

/** @brief Attempts to connect to one of the peers that we never met.
 *
 * When such a peer comes back, it may not know about us.
 */
static void do_never_met_peers(GC_Chat *_Nonnull chat, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev)
{
    if (is_public_chat(chat)
            || !mono_time_is_timeout(env->mono_time, chat->last_never_met_try, GC_NEVER_MET_INTERVAL)) {
        return;
    }

    chat->last_never_met_try = mono_time_get(env->mono_time);

    for (uint16_t i = 0; i < GC_MAX_SAVED_PEERS; ++i) {
        chat->never_met_index = (uint16_t)((chat->never_met_index + 1U) % GC_MAX_SAVED_PEERS);
        const GC_SavedPeerInfo saved_peer = chat->saved_peers[chat->never_met_index];

        if (saved_peer.never_met && load_gc_peer(chat, m, env, ev, &saved_peer)) {
            return;
        }
    }
}

/** @brief Resends our exit message until every peer has acked it, then deletes the group.
 *
 * After `GC_PING_TIMEOUT` seconds, peers that haven't acked are taken to be gone.
 */
static void do_leaving(GC_Session *_Nonnull c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev, Tox_Events_State *_Nullable events, uint32_t chat_idx)
{
    if (c->chats == nullptr || chat_idx >= c->num_chats || chat_idx >= c->chats_cap) {
        return;
    }

    if (c->chats[chat_idx].tcp_conn != nullptr) {
        do_tcp_connections(env->log, env->mono_time, ev, c->chats[chat_idx].tcp_conn);
        poll_gc_tcp_events(c, m, env, ev, events, chat_idx);
    }

    if (c->chats == nullptr || chat_idx >= c->num_chats || chat_idx >= c->chats_cap) {
        return;
    }

    GC_Chat *chat = &c->chats[chat_idx];
    bool acked = true;

    for (uint32_t i = 1; i < chat->num_peers; ++i) {
        const GC_Connection *gconn = get_gc_connection_const(chat, (int)i);

        // We only sent the exit message to confirmed peers.
        if (gconn == nullptr || !gconn->confirmed || gconn->pending_delete) {
            continue;
        }

        gcc_resend_packets(chat, m, env, (int)i);
        gconn = get_gc_connection_const(chat, (int)i);
        acked = acked && (gconn == nullptr || gcc_all_acked(gconn));
    }

    const uint64_t exit_time = chat->exit_time;

    if (acked || mono_time_is_timeout(env->mono_time, exit_time, GC_PING_TIMEOUT)) {
        group_delete_at(c, m, env, ev, (int)chat_idx);
    }
}

void gc_find_peers(GC_Session *c, Messenger *m, const Messenger_Env *env, Ev *_Nonnull ev)
{
    if (c->chats == nullptr) {
        return;
    }

    const uint32_t limit = min_u32(c->num_chats, c->chats_cap);

    for (uint32_t i = 0; i < limit; ++i) {
        GC_Chat *chat = &c->chats[i];

        // Peers of public groups find each other on the DHT.
        if (chat->connection_state == CS_CONNECTED && !is_public_chat(chat)) {
            load_gc_saved_peers(chat, m, env, ev);
        }
    }
}

void do_gc(GC_Session *c, Messenger *m, const Messenger_Env *env, Ev *_Nonnull ev, Tox_Events_State *_Nullable events)
{
    if (c->chats == nullptr) {
        return;
    }

    for (uint32_t i = 0; i < c->num_chats; ++i) {
        if (c->chats == nullptr || i >= c->chats_cap) {
            break;
        }

        const GC_Conn_State state = c->chats[i].connection_state;

        if (state == CS_NONE) {
            continue;
        }

        if (state == CS_LEAVING) {
            do_leaving(c, m, env, ev, events, i);
            continue;
        }

        if (state != CS_DISCONNECTED) {
            do_peer_connections(&c->chats[i], m, env, ev, events);
            do_gc_tcp(c, m, env, ev, events, i);

            if (c->chats == nullptr || i >= c->num_chats || i >= c->chats_cap) {
                break;
            }

            do_handshakes(&c->chats[i], m, env, ev);
            do_self_connection(&c->chats[i], m, env);
        }

        if (c->chats[i].connection_state == CS_CONNECTED) {
            do_gc_ping_and_key_rotation(&c->chats[i], m, env);
            do_timed_out_reconn(&c->chats[i], m, env, ev);
            do_never_met_peers(&c->chats[i], m, env, ev);
        }

        do_new_connection_cooldown(&c->chats[i], env);
        do_peer_delete(&c->chats[i], m, env, events);
    }
}

static int get_new_group_index(GC_Session *_Nonnull c, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev)
{
    if (c->num_chats >= INT32_MAX) {
        return -1;
    }

    if (c->chats != nullptr) {
        const uint32_t limit = min_u32(c->num_chats, c->chats_cap);

        for (uint32_t i = 0; i < limit; ++i) {
            if (c->chats[i].connection_state == CS_NONE) {
                if (c->chats[i].secrets == nullptr) {
                    GC_Chat_Secrets *const secrets = (GC_Chat_Secrets *)calloc(1, sizeof(GC_Chat_Secrets));

                    if (secrets == nullptr) {
                        return -1;
                    }

                    c->chats[i].secrets = secrets;
                }

                clear_saved_invites(&c->chats[i]);
                return (int)i;
            }
        }
    }

    GC_Chat_Secrets *const secrets = (GC_Chat_Secrets *)calloc(1, sizeof(GC_Chat_Secrets));

    if (secrets == nullptr) {
        return -1;
    }

    if (!realloc_groupchats(c, c->num_chats + 1U, ev, env->log)) {
        free(secrets);
        return -1;
    }

    const int new_index = (int)c->num_chats;

    if (c->chats == nullptr || (uint32_t)new_index >= c->chats_cap) {
        free(secrets);
        return -1;
    }

    cleanup_gc_chat_empties(&c->chats[new_index], ev, env->log);
    GC_Chat_Secrets *old_secrets = TOX_TAKE(c->chats[new_index].secrets);
    c->chats[new_index].secrets = secrets;
    wipe_and_free_chat_secrets(old_secrets);
    clear_saved_invites(&c->chats[new_index]);

    ++c->num_chats;

    return new_index;
}

/** Attempts to associate new TCP relays with our group connection. */
static void add_tcp_relays_to_chat(GC_Chat *chat, const Messenger *m, const Messenger_Env *env, Ev *_Nonnull ev)
{
    if (chat->tcp_conn == nullptr || m->net_crypto == nullptr) {
        return;
    }

    const TCP_Connections *nc_tcp = nc_get_tcp_c_const(m->net_crypto);

    if (nc_tcp == nullptr) {
        return;
    }

    const uint32_t num_relays = tcp_connections_count(nc_tcp);

    if (num_relays == 0 || num_relays > UINT16_MAX) {
        return;
    }

    Node_format *tcp_relays = (Node_format *)calloc(num_relays, sizeof(Node_format));

    if (tcp_relays == nullptr) {
        return;
    }

    const uint32_t num_copied = tcp_copy_known_relays(nc_tcp, env->log, tcp_relays, (uint16_t)num_relays);

    for (uint32_t i = 0; i < num_copied && i < num_relays; ++i) {
        add_tcp_relay_global(chat->tcp_conn, env->log, env->mono_time, ev,
                             &tcp_relays[i].ip_port, tcp_relays[i].public_key);
    }

    free(tcp_relays);
}

static bool init_gc_tcp_connection(GC_Chat *_Nonnull chat, const Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev)
{
    if (chat->secrets == nullptr) {
        return false;
    }

    TCP_Connections *tcp_conn = new_tcp_connections(env->log, m->mem, m->rng, m->ns,
                                chat->secrets->self_secret_key.enc, &m->options.proxy_info);

    if (tcp_conn == nullptr) {
        return false;
    }

    TCP_Connections *old = TOX_TAKE(chat->tcp_conn);
    chat->tcp_conn = tcp_conn;
    kill_tcp_connections(old, ev, env->log);

    chat->own_relays_checks = 0;
    connect_own_relays(chat, env, ev);

    return true;
}

/** Initializes default shared state values. */
static void init_gc_shared_state(GC_Chat *_Nonnull chat, Group_Privacy_State privacy_state)
{
    chat->shared_state.maxpeers = MAX_GC_PEERS_DEFAULT;
    chat->shared_state.privacy_state = privacy_state;
    chat->shared_state.topic_lock = GC_TOPIC_LOCK_ENABLED;
    chat->shared_state.voice_state = GV_ALL;
}

/** @brief Initializes the group shared state for the founder.
 *
 * Return true on success.
 */
static bool init_gc_shared_state_founder(GC_Chat *_Nonnull chat, const Logger *_Nonnull log,
        Group_Privacy_State privacy_state,
        const uint8_t *_Nonnull TOX_COUNTED_BY(name_length) group_name, uint16_t name_length)
{
    if (name_length > MAX_GC_GROUP_NAME_SIZE) {
        return false;
    }

    chat->shared_state.founder_public_key = chat->self_public_key;

    if (name_length > 0) {
        memcpy(chat->shared_state.group_name, group_name, name_length);
    }

    chat->shared_state.group_name_len = name_length;
    chat->shared_state.privacy_state = privacy_state;

    return sign_gc_shared_state(chat, log);
}

/** @brief Initializes shared state for moderation object.
 *
 * This must be called before any moderation
 * or sanctions related operations.
 */
static void init_gc_moderation(GC_Chat *_Nonnull chat)
{
    memcpy(chat->moderation.founder_public_sig_key,
           get_sig_pk(&chat->shared_state.founder_public_key), SIG_PUBLIC_KEY_SIZE);
    memcpy(chat->moderation.self_public_sig_key, get_sig_pk(&chat->self_public_key), SIG_PUBLIC_KEY_SIZE);
    chat->moderation.shared_state_version = chat->shared_state.version;
}

static bool create_new_chat_ext_keypair(GC_Chat *_Nonnull chat, const Random *_Nonnull rng,
                                        const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(EXT_KEY_SEED_SIZE) seed);

static int create_new_group(GC_Session *_Nonnull c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev,
                            const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(nick_length) nick, size_t nick_length,
                            bool founder, const Group_Privacy_State privacy_state,
                            const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(EXT_KEY_SEED_SIZE) self_seed)
{
    if (nick == nullptr || nick_length == 0) {
        return -1;
    }

    if (nick_length > MAX_GC_NICK_SIZE) {
        return -1;
    }

    const int group_number = get_new_group_index(c, env, ev);

    if (group_number == -1) {
        LOGGER_DEBUG(env->log, "get_new_group_index failed");
        return -1;
    }

    if (c->chats == nullptr || (uint32_t)group_number >= c->chats_cap) {
        return -1;
    }

    GC_Chat *chat = &c->chats[group_number];
    const uint64_t tm = mono_time_get(env->mono_time);

    chat->group_number = group_number;
    chat->num_peers = 0;
    chat->connection_state = CS_CONNECTING;
    chat->last_ping_interval = tm;
    chat->friend_connection_id = -1;

    if (!create_new_chat_ext_keypair(chat, m->rng, self_seed)) {
        LOGGER_ERROR(env->log, "Failed to create extended keypair");
        group_delete_at(c, m, env, ev, group_number);
        return -1;
    }

    init_gc_shared_state(chat, privacy_state);
    init_gc_moderation(chat);

    if (!init_gc_tcp_connection(chat, m, env, ev)) {
        LOGGER_DEBUG(env->log, "init_gc_tcp_connection failed");
        group_delete_at(c, m, env, ev, group_number);
        return -1;
    }

    uint8_t self_enc_pk[ENC_PUBLIC_KEY_SIZE] = {0};
    memcpy(self_enc_pk, chat->self_public_key.enc, ENC_PUBLIC_KEY_SIZE);

    if (peer_add(chat, env->log, m->mem, m->secure_mem, m->rng, env->mono_time, nullptr, self_enc_pk) != 0) {
        LOGGER_DEBUG(env->log, "peer_add failed");
        group_delete_at(c, m, env, ev, group_number);
        return -1;
    }

    if (!self_gc_set_nick(chat, nick, (uint16_t)nick_length)) {
        LOGGER_DEBUG(env->log, "self_gc_set_nick failed");
        group_delete_at(c, m, env, ev, group_number);
        return -1;
    }

    self_gc_set_status(chat, env->log, GS_NONE);
    self_gc_set_role(chat, founder ? GR_FOUNDER : GR_USER);
    self_gc_set_confirmed(chat, true);
    const Extended_Public_Key self_pk_copy = chat->self_public_key;
    get_self_gc_peer(chat)->gconn.addr.public_key = self_pk_copy;

    return group_number;
}

/** @brief Inits the sanctions list credentials.
 *
 * This should be called by the group founder on creation.
 *
 * This function must be called after `init_gc_moderation()`.
 *
 * Return true on success.
 */
static bool init_gc_sanctions_creds(GC_Chat *_Nonnull chat)
{
    if (chat->secrets == nullptr) {
        return false;
    }

    uint8_t self_sig_sk[SIG_SECRET_KEY_SIZE] = {0};
    memcpy(self_sig_sk, get_sig_sk(&chat->secrets->self_secret_key), sizeof(self_sig_sk));
    const bool ok = sanctions_list_make_creds(&chat->moderation, self_sig_sk);
    crypto_memzero(self_sig_sk, sizeof(self_sig_sk));
    return ok;
}

/** @brief Attempts to add a single saved peer `addr` to our peerlist and initiate an invite request.
 *
 * Returns true if peer was loaded.
 */
static bool load_gc_peer(GC_Chat *chat, Messenger *m, const Messenger_Env *env, Ev *_Nonnull ev, const GC_SavedPeerInfo *addr)
{
    if (!saved_peer_is_valid(addr)) {
        return false;
    }

    const bool ip_port_is_set = ipport_isset(&addr->ip_port);
    int peer_number = -1;

    if (ip_port_is_set) {
        peer_number = peer_add(chat, env->log, m->mem, m->secure_mem, m->rng, env->mono_time,
                               &addr->ip_port, addr->public_key);
    } else {
        peer_number = peer_add(chat, env->log, m->mem, m->secure_mem, m->rng, env->mono_time,
                               nullptr, addr->public_key);
    }

    const GC_Connection *gconn_c = get_gc_connection_const(chat, peer_number);

    if (gconn_c == nullptr) {
        return false;
    }

    const int tcp_num = gconn_c->tcp_connection_num;
    const int add_tcp_result = chat->tcp_conn != nullptr
                               ? add_tcp_relay_connection(chat->tcp_conn, env->log, env->mono_time, ev,
                                       tcp_num, &addr->tcp_relay.ip_port, addr->tcp_relay.public_key)
                               : -1;

    if (add_tcp_result == -1 && !ip_port_is_set) {
        gcc_mark_for_deletion(chat, peer_number, env->log, GC_EXIT_TYPE_DISCONNECTED, nullptr, 0);
        return false;
    }

    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return false;
    }

    if (add_tcp_result == 0) {
        const int save_tcp_result = gcc_save_tcp_relay(m->rng, gconn, &addr->tcp_relay);

        if (save_tcp_result == -1) {
            gcc_mark_for_deletion(chat, peer_number, env->log, GC_EXIT_TYPE_DISCONNECTED, nullptr, 0);
            return false;
        }

        memcpy(gconn->oob_relay_pk, addr->tcp_relay.public_key, CRYPTO_PUBLIC_KEY_SIZE);
    }

    const uint64_t tm = mono_time_get(env->mono_time);

    gconn->is_oob_handshake = (m->net == nullptr) || !gcc_direct_conn_is_possible(m->net, gconn);
    gconn->is_pending_handshake_response = false;
    gconn->pending_handshake_type = HS_INVITE_REQUEST;
    gconn->last_received_packet_time = tm;
    gconn->last_key_rotation = tm;

    update_gc_peer_roles(chat, m, env);

    return true;
}

/** @brief Attempts to load all valid peers from `chat->saved_peers`.
 *
 * Returns the number of peers successfully loaded.
 */
static size_t load_gc_saved_peers(GC_Chat *chat, Messenger *m, const Messenger_Env *env, Ev *_Nonnull ev)
{
    size_t count = 0;

    for (uint16_t i = 0; i < GC_MAX_SAVED_PEERS; ++i) {
        const GC_SavedPeerInfo addr = chat->saved_peers[i];

        if (load_gc_peer(chat, m, env, ev, &addr)) {
            ++count;
        }
    }

    if (count == 0) {
        update_gc_peer_roles(chat, m, env);
    }

    return count;
}

void gc_group_save(const GC_Chat *chat, const Logger *log, Bin_Pack *bp)
{
    gc_save_pack_group(chat, log, bp);
}

/** @brief Takes the shared state that we loaded as the one that the founder signed.
 *
 * If we typed another password before the restart, we need a new one from another peer.
 */
static void load_gc_signed_state(GC_Chat *_Nonnull chat, const Logger *_Nonnull log)
{
    chat->signed_state = chat->shared_state;

    if (shared_state_sig_is_valid(chat)) {
        return;
    }

    // Older versions signed the end of a longer old password as well, but didn't save it.
    if (self_gc_is_founder(chat) && sign_gc_shared_state(chat, log)) {
        return;
    }

    const GC_SharedState zero_ss = {0};
    chat->signed_state = zero_ss;
}

int gc_group_load(GC_Session *c, Messenger *m, const Messenger_Env *env, Ev *_Nonnull ev, Bin_Unpack *bu)
{
    const int group_number = get_new_group_index(c, env, ev);

    if (group_number < 0 || c->chats == nullptr || (uint32_t)group_number >= c->chats_cap) {
        return -1;
    }

    const uint64_t tm = mono_time_get(env->mono_time);
    GC_Chat *chat = &c->chats[group_number];

    chat->group_number = group_number;
    chat->num_peers = 0;
    chat->last_ping_interval = tm;
    chat->friend_connection_id = -1;

    if (!gc_load_unpack_group(chat, env->log, m->mem, m->secure_mem, m->rng, env->mono_time, bu)) {
        LOGGER_ERROR(env->log, "Failed to unpack group");
        group_delete_at(c, m, env, ev, group_number);
        return -1;
    }

    load_gc_signed_state(chat, env->log);

    init_gc_moderation(chat);

    if (!init_gc_tcp_connection(chat, m, env, ev)) {
        LOGGER_ERROR(env->log, "Failed to init tcp connection");
        group_delete_at(c, m, env, ev, group_number);
        return -1;
    }

    if (chat->connection_state == CS_DISCONNECTED) {
        return group_number;
    }

    if (is_public_chat(chat)) {
        if (!m_create_group_connection(m, env, chat)) {
            LOGGER_ERROR(env->log, "Failed to initialize group friend connection");
        }
    }

    return group_number;
}

int gc_group_add(GC_Session *c, Messenger *m, const Messenger_Env *env, Ev *_Nonnull ev,
                 Group_Privacy_State privacy_state,
                 const uint8_t *TOX_COUNTED_BY_OR_NULL(group_name_length) group_name, uint16_t group_name_length,
                 const uint8_t *TOX_COUNTED_BY_OR_NULL(nick_length) nick, size_t nick_length)
{
    if (group_name_length > MAX_GC_GROUP_NAME_SIZE) {
        return -1;
    }

    if (nick_length > MAX_GC_NICK_SIZE) {
        return -1;
    }

    if (group_name_length == 0 || group_name == nullptr) {
        return -2;
    }

    if (nick_length == 0 || nick == nullptr) {
        return -2;
    }

    const int group_number = create_new_group(c, m, env, ev, nick, nick_length, true, privacy_state, nullptr);

    if (group_number == -1) {
        return -3;
    }

    GC_Chat *chat = gc_get_group(c, group_number);

    if (chat == nullptr || chat->secrets == nullptr) {
        group_delete_at(c, m, env, ev, group_number);
        return -3;
    }

    /* Ensure we have a valid keypair for the group. */
    if (!create_extended_keypair(&chat->chat_public_key, &chat->secrets->chat_secret_key, m->rng)) {
        group_delete_at(c, m, env, ev, group_number);
        return -3;
    }

    if (!init_gc_shared_state_founder(chat, env->log, privacy_state, group_name, group_name_length)) {
        group_delete_at(c, m, env, ev, group_number);
        return -4;
    }

    init_gc_moderation(chat);

    if (!init_gc_sanctions_creds(chat)) {
        group_delete_at(c, m, env, ev, group_number);
        return -4;
    }

    if (gc_set_topic(chat, m, env, nullptr, 0) != 0) {
        group_delete_at(c, m, env, ev, group_number);
        return -4;
    }

    chat->join_type = HJ_PRIVATE;
    chat->connection_state = CS_CONNECTED;
    chat->time_connected = mono_time_get(env->mono_time);

    if (is_public_chat(chat)) {
        if (!m_create_group_connection(m, env, chat)) {
            LOGGER_ERROR(env->log, "Failed to initialize group friend connection");
            group_delete_at(c, m, env, ev, group_number);
            return -5;
        }
    }

    update_gc_peer_roles(chat, m, env);

    return group_number;
}

int gc_rejoin_group(GC_Session *c, Messenger *m, const Messenger_Env *env, Ev *_Nonnull ev,
                    int group_number,
                    const uint8_t *TOX_COUNTED_BY_OR_NULL(passwd_len) passwd, uint16_t passwd_len)
{
    GC_Chat *chat = gc_get_group(c, group_number);

    if (chat == nullptr) {
        return -1;
    }

    if (passwd != nullptr && passwd_len > 0) {
        if (!set_gc_password_local(chat, passwd, passwd_len)) {
            LOGGER_WARNING(env->log, "Failed to set new password during reconnect.");
        }
    }

    chat->refused_version = 0;
    chat->time_connected = 0;

    if (group_can_handle_packets(chat)) {
        send_gc_self_exit(chat, m, env, nullptr, 0);
    }

    for (uint32_t i = 1; i < chat->num_peers; ++i) {
        gcc_mark_for_deletion(chat, (int)i, env->log, GC_EXIT_TYPE_SELF_DISCONNECTED, nullptr, 0);
    }

    if (chat->connection_state == CS_DISCONNECTED) {
        // Ignore old packets from the relays. We didn't read any while disconnected.
        if (!init_gc_tcp_connection(chat, m, env, ev)) {
            return -2;
        }
    }

    if (is_public_chat(chat)) {
        kill_group_friend_connection(m, env, chat);

        if (!m_create_group_connection(m, env, chat)) {
            LOGGER_WARNING(env->log, "Failed to create new messenger connection for group");
            return -1;
        }

        chat->update_self_announces = true;
    }

    chat->connection_state = CS_CONNECTING;

    return 0;
}

/** @brief Delete the group with `chat_id` that we left, so we can join it again. */
static void delete_left_group(GC_Session *_Nonnull c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev,
                              const uint8_t chat_id[_Nonnull CHAT_ID_SIZE])
{
    if (c->chats == nullptr) {
        return;
    }

    const uint32_t limit = min_u32(c->num_chats, c->chats_cap);

    for (uint32_t i = 0; i < limit; ++i) {
        if (c->chats[i].connection_state == CS_LEAVING
                && memcmp(chat_id, get_chat_id(&c->chats[i].chat_public_key), CHAT_ID_SIZE) == 0) {
            group_delete_at(c, m, env, ev, (int)i);
            return;
        }
    }
}

int gc_group_join(GC_Session *c, Messenger *m, const Messenger_Env *env, Ev *_Nonnull ev,
                  const uint8_t *TOX_COUNTED_BY_OR_NULL(CHAT_ID_SIZE) chat_id,
                  const uint8_t *TOX_COUNTED_BY_OR_NULL(nick_length) nick, size_t nick_length,
                  const uint8_t *TOX_COUNTED_BY_OR_NULL(passwd_len) passwd, uint16_t passwd_len)
{
    if (chat_id == nullptr) {
        return -2;
    }

    if (nick_length > MAX_GC_NICK_SIZE) {
        return -3;
    }

    if (nick == nullptr || nick_length == 0) {
        return -4;
    }

    const GC_Chat *existing_group = gc_get_group_by_public_key(c, chat_id);

    // If we're already in the group we try to reconnect to it
    if (existing_group != nullptr) {
        const int existing_num = existing_group->group_number;
        const int ret = gc_rejoin_group(c, m, env, ev, existing_num, passwd, passwd_len);
        return ret != 0 ? -6 : existing_num;
    }

    delete_left_group(c, m, env, ev, chat_id);

    const int group_number = create_new_group(c, m, env, ev, nick, nick_length, false, GI_PUBLIC, nullptr);

    if (group_number == -1) {
        return -1;
    }

    GC_Chat *chat = gc_get_group(c, group_number);

    if (chat == nullptr) {
        return -1;
    }

    if (!expand_chat_id(&chat->chat_public_key, chat_id)) {
        group_delete_at(c, m, env, ev, group_number);
        return -1;
    }

    chat->connection_state = CS_CONNECTING;

    if (passwd != nullptr && passwd_len > 0) {
        if (!set_gc_password_local(chat, passwd, passwd_len)) {
            group_delete_at(c, m, env, ev, group_number);
            return -5;
        }
    }

    if (!m_create_group_connection(m, env, chat)) {
        group_delete_at(c, m, env, ev, group_number);
        return -6;
    }

    update_gc_peer_roles(chat, m, env);

    return group_number;
}

#define GC_MOD_LIST_PACKET_MAX_SIZE (sizeof(uint16_t) + MOD_MAX_NUM_MODERATORS * MOD_LIST_ENTRY_SIZE)
#define GC_SANCTIONS_LIST_PACKET_MAX_SIZE (sizeof(uint16_t) + MOD_MAX_NUM_SANCTIONS * MOD_SANCTION_PACKED_SIZE +\
                                           MOD_SANCTIONS_CREDS_SIZE)
#define GC_TOPIC_PACKET_MAX_SIZE (SIGNATURE_SIZE + MAX_GC_TOPIC_SIZE + GC_MIN_PACKED_TOPIC_INFO_SIZE)

/** @brief The chat ID and the group state packets as they are sent during a sync. */
typedef struct GC_Packed_State {
    uint8_t chat_id[CHAT_ID_SIZE];
    uint8_t shared_state[GC_SHARED_STATE_ENC_PACKET_SIZE];
    uint8_t mod_list[GC_MOD_LIST_PACKET_MAX_SIZE];
    uint16_t mod_list_length;
    // Empty if we have no signed sanctions credentials.
    uint8_t sanctions_list[GC_SANCTIONS_LIST_PACKET_MAX_SIZE];
    uint16_t sanctions_list_length;
    // Empty if we have no signed topic.
    uint8_t topic[GC_TOPIC_PACKET_MAX_SIZE];
    uint16_t topic_length;
} GC_Packed_State;

/** @retval false if the group has no settings yet. */
static bool make_gc_packed_state(const GC_Chat *_Nonnull chat, GC_Packed_State *_Nonnull packed)
{
    if (chat->shared_state.version == 0) {
        return false;
    }

    memcpy(packed->chat_id, get_chat_id(&chat->chat_public_key), CHAT_ID_SIZE);

    if (make_gc_shared_state_packet(chat, packed->shared_state, sizeof(packed->shared_state)) != (int)GC_SHARED_STATE_ENC_PACKET_SIZE) {
        return false;
    }

    const int mod_list_length = make_gc_mod_list_packet(chat, packed->mod_list, sizeof(packed->mod_list),
                                mod_list_packed_size(&chat->moderation));

    if (mod_list_length < 0 || (size_t)mod_list_length > sizeof(packed->mod_list)) {
        return false;
    }

    packed->mod_list_length = (uint16_t)mod_list_length;
    packed->sanctions_list_length = 0;

    if (chat->moderation.sanctions_creds.version > 0) {
        const int sanctions_list_length = make_gc_sanctions_list_packet(chat, packed->sanctions_list,
                                          sizeof(packed->sanctions_list));

        if (sanctions_list_length < 0 || (size_t)sanctions_list_length > sizeof(packed->sanctions_list)) {
            return false;
        }

        packed->sanctions_list_length = (uint16_t)sanctions_list_length;
    }

    packed->topic_length = 0;
    const int topic_length = make_gc_topic_packet(chat, packed->topic, sizeof(packed->topic));

    if (topic_length > (int)SIGNATURE_SIZE && (size_t)topic_length <= sizeof(packed->topic)
            && crypto_signature_verify(packed->topic, packed->topic + SIGNATURE_SIZE,
                                       (uint64_t)((uint16_t)topic_length - SIGNATURE_SIZE),
                                       chat->topic_info.public_sig_key)) {
        packed->topic_length = (uint16_t)topic_length;
    }

    return true;
}

static bool pack_gc_packed_state(const GC_Packed_State *_Nonnull packed, Bin_Pack *_Nonnull bp)
{
    const uint16_t mod_len = min_u16(packed->mod_list_length, (uint16_t)sizeof(packed->mod_list));
    const uint16_t sanc_len = min_u16(packed->sanctions_list_length, (uint16_t)sizeof(packed->sanctions_list));
    const uint16_t topic_len = min_u16(packed->topic_length, (uint16_t)sizeof(packed->topic));

    return bin_pack_array(bp, 5)
           && bin_pack_bin(bp, packed->chat_id, CHAT_ID_SIZE)
           && bin_pack_bin(bp, packed->shared_state, GC_SHARED_STATE_ENC_PACKET_SIZE)
           && bin_pack_bin(bp, packed->mod_list, mod_len)
           && bin_pack_bin(bp, packed->sanctions_list, sanc_len)
           && bin_pack_bin(bp, packed->topic, topic_len);
}

static bool unpack_gc_packed_state(GC_Packed_State *_Nonnull packed, Bin_Unpack *_Nonnull bu)
{
    return bin_unpack_array_fixed(bu, 5, nullptr)
           && bin_unpack_bin_fixed(bu, packed->chat_id, CHAT_ID_SIZE)
           && bin_unpack_bin_fixed(bu, packed->shared_state, GC_SHARED_STATE_ENC_PACKET_SIZE)
           && bin_unpack_bin_max(bu, packed->mod_list, sizeof(packed->mod_list), &packed->mod_list_length)
           && bin_unpack_bin_max(bu, packed->sanctions_list, sizeof(packed->sanctions_list), &packed->sanctions_list_length)
           && bin_unpack_bin_max(bu, packed->topic, sizeof(packed->topic), &packed->topic_length);
}

struct GC_State {
    GC_Packed_State packed;
    GC_SharedState shared_state;
    /* Empty if `packed` has no topic with a valid signature. */
    GC_TopicInfo topic_info;
};

/** @brief Unpacks the settings and topic from `state->packed`.
 *
 * @retval false if the settings are not signed by the founder of the group.
 */
static bool check_gc_state(GC_State *_Nonnull state)
{
    const GC_Packed_State *packed = &state->packed;
    Extended_Public_Key chat_public_key = {0};

    if (!expand_chat_id(&chat_public_key, packed->chat_id)
            || !crypto_signature_verify(packed->shared_state, packed->shared_state + SIGNATURE_SIZE,
                                        GC_PACKED_SHARED_STATE_SIZE, get_sig_pk(&chat_public_key))
            || unpack_gc_shared_state(&state->shared_state, packed->shared_state + SIGNATURE_SIZE,
                                      GC_PACKED_SHARED_STATE_SIZE) == 0
            || state->shared_state.version == 0
            || !validate_gc_shared_state(&state->shared_state)) {
        return false;
    }

    const GC_TopicInfo no_topic = {0};
    state->topic_info = no_topic;

    if (packed->topic_length >= SIGNATURE_SIZE + GC_MIN_PACKED_TOPIC_INFO_SIZE
            && packed->topic_length <= sizeof(packed->topic)) {
        GC_TopicInfo topic_info = {0};
        const uint16_t info_length = (uint16_t)(packed->topic_length - SIGNATURE_SIZE);

        if (unpack_gc_topic_info(&topic_info, packed->topic + SIGNATURE_SIZE, info_length) != -1
                && crypto_signature_verify(packed->topic, packed->topic + SIGNATURE_SIZE,
                                           info_length, topic_info.public_sig_key)
                && topic_info.checksum == get_gc_topic_checksum(&topic_info)) {
            state->topic_info = topic_info;
        }
    }

    return true;
}

GC_State *TOX_OWNED gc_get_state(const GC_Chat *chat, const Logger *log)
{
    (void)log;
    GC_State *state = (GC_State *)calloc(1, sizeof(GC_State));

    if (state == nullptr) {
        return nullptr;
    }

    if (!make_gc_packed_state(chat, &state->packed) || !check_gc_state(state)) {
        gc_state_free(state);
        return nullptr;
    }

    return state;
}

GC_State *TOX_OWNED gc_state_load(const Memory *mem,
                                  const uint8_t *TOX_COUNTED_BY(length) bytes, uint32_t length, bool *bad_state)
{
    (void)mem;
    *bad_state = false;

    GC_State *state = (GC_State *)calloc(1, sizeof(GC_State));

    if (state == nullptr) {
        return nullptr;
    }

    Bin_Unpack bu = bin_unpack_new(bytes, length);

    if (!unpack_gc_packed_state(&state->packed, &bu) || !check_gc_state(state)) {
        *bad_state = true;
        gc_state_free(state);
        return nullptr;
    }

    return state;
}

void gc_state_free(GC_State *TOX_OWNED state)
{
    if (state == nullptr) {
        return;
    }

    // The settings contain the group password.
    crypto_memzero(state->packed.chat_id, sizeof(state->packed.chat_id));
    crypto_memzero(state->packed.shared_state, sizeof(state->packed.shared_state));
    crypto_memzero(state->packed.mod_list, sizeof(state->packed.mod_list));
    crypto_memzero(state->packed.sanctions_list, sizeof(state->packed.sanctions_list));
    crypto_memzero(state->packed.topic, sizeof(state->packed.topic));
    crypto_memzero(state->shared_state.password, sizeof(state->shared_state.password));
    crypto_memzero(state->shared_state.group_name, sizeof(state->shared_state.group_name));
    crypto_memzero(state->topic_info.topic, sizeof(state->topic_info.topic));
    free(state);
}

uint32_t gc_state_bytes_size(const GC_State *state)
{
    Bin_Pack bp = bin_pack_new_buf(nullptr, 0);

    if (!pack_gc_packed_state(&state->packed, &bp)) {
        return UINT32_MAX;
    }

    return bin_pack_pos(&bp);
}

bool gc_state_get_bytes(const GC_State *state,
                        uint8_t *TOX_COUNTED_BY(length) bytes, uint32_t length)
{
    Bin_Pack bp = bin_pack_new_buf(bytes, length);
    return pack_gc_packed_state(&state->packed, &bp);
}

const uint8_t *TOX_COUNTED_BY(CHAT_ID_SIZE) gc_state_get_chat_id(const GC_State *state)
{
    return state->packed.chat_id;
}

const uint8_t *TOX_COUNTED_BY(MAX_GC_GROUP_NAME_SIZE) gc_state_get_group_name(const GC_State *state)
{
    return state->shared_state.group_name;
}

uint16_t gc_state_get_group_name_size(const GC_State *state)
{
    return state->shared_state.group_name_len;
}

Group_Privacy_State gc_state_get_privacy_state(const GC_State *state)
{
    return state->shared_state.privacy_state;
}

const uint8_t *TOX_COUNTED_BY(MAX_GC_PASSWORD_SIZE) gc_state_get_password(const GC_State *state)
{
    return state->shared_state.password;
}

uint16_t gc_state_get_password_size(const GC_State *state)
{
    return state->shared_state.password_length;
}

uint16_t gc_state_get_max_peers(const GC_State *state)
{
    return state->shared_state.maxpeers;
}

const uint8_t *TOX_COUNTED_BY(MAX_GC_TOPIC_SIZE) gc_state_get_topic(const GC_State *state)
{
    return state->topic_info.topic;
}

uint16_t gc_state_get_topic_size(const GC_State *state)
{
    return state->topic_info.length;
}

Group_Topic_Lock gc_state_get_topic_lock_state(const GC_State *state)
{
    return state->shared_state.topic_lock == GC_TOPIC_LOCK_ENABLED ? TL_ENABLED : TL_DISABLED;
}

Group_Voice_State gc_state_get_voice_state(const GC_State *state)
{
    return state->shared_state.voice_state;
}

/** @brief Loads the sanctions list from `packed` if it is valid for our moderator list. */
static void restore_gc_sanctions_list(GC_Chat *_Nonnull chat, const Logger *_Nonnull log,
                                      const GC_Packed_State *_Nonnull packed)
{
    const uint16_t length = min_u16(packed->sanctions_list_length, (uint16_t)sizeof(packed->sanctions_list));

    if (length < sizeof(uint16_t)) {
        return;
    }

    uint16_t num_sanctions = 0;
    net_unpack_u16(packed->sanctions_list, &num_sanctions);

    if (num_sanctions > MOD_MAX_NUM_SANCTIONS) {
        return;
    }

    Mod_Sanction_Creds creds = {0};

    if (num_sanctions == 0) {
        Mod_Sanction dummy[1] = {0};

        if (sanctions_list_unpack(dummy, &creds, 0, packed->sanctions_list + sizeof(uint16_t),
                                  (uint16_t)(length - sizeof(uint16_t)), nullptr) != 0
                || !sanctions_list_check_integrity(&chat->moderation, log, &creds, nullptr, 0)) {
            return;
        }

        sanctions_list_cleanup(&chat->moderation);
        chat->moderation.sanctions_creds = creds;
        return;
    }

    Mod_Sanction *sanctions = (Mod_Sanction *)calloc(num_sanctions, sizeof(Mod_Sanction));

    if (sanctions == nullptr) {
        return;
    }

    if (!unpack_checked_gc_sanctions_list(chat, log, packed->sanctions_list, length, sanctions,
                                          num_sanctions, &creds)) {
        free(sanctions);
        return;
    }

    Mod_Sanction *old = TOX_TAKE(chat->moderation.sanctions);
    TOX_SET(chat->moderation.sanctions, chat->moderation.num_sanctions, sanctions, num_sanctions);
    free(old);
    chat->moderation.sanctions_creds = creds;
}

/** @brief Loads the moderator list, sanctions list, and topic from `packed`, skipping the ones that are invalid.
 *
 * Skipped parts are received from peers later.
 */
static void restore_gc_moderation_and_topic(GC_Chat *_Nonnull chat, const Logger *_Nonnull log,
        const GC_Packed_State *_Nonnull packed)
{
    const uint16_t mod_len = min_u16(packed->mod_list_length, (uint16_t)sizeof(packed->mod_list));

    if (mod_len >= sizeof(uint16_t)) {
        uint16_t num_mods = 0;
        net_unpack_u16(packed->mod_list, &num_mods);

        if (validate_unpack_mod_list(chat, log, packed->mod_list + sizeof(uint16_t),
                                     (uint16_t)(mod_len - sizeof(uint16_t)), num_mods) != 0) {
            LOGGER_WARNING(log, "Kept moderator list doesn't match the settings");
        }
    }

    restore_gc_sanctions_list(chat, log, packed);

    const uint16_t topic_len = min_u16(packed->topic_length, (uint16_t)sizeof(packed->topic));

    if (topic_len >= SIGNATURE_SIZE + GC_MIN_PACKED_TOPIC_INFO_SIZE) {
        GC_TopicInfo topic_info = {0};

        if (unpack_signed_gc_topic(log, &topic_info, packed->topic, topic_len)
                && topic_info.checksum == get_gc_topic_checksum(&topic_info)) {
            chat->topic_info = topic_info;
            memcpy(chat->topic_sig, packed->topic, SIGNATURE_SIZE);
        }
    }
}

int gc_group_join_as(GC_Session *c, Messenger *m, const Messenger_Env *env, Ev *_Nonnull ev,
                     const uint8_t chat_id[CHAT_ID_SIZE], Group_Privacy_State privacy_state,
                     const uint8_t self_secret_key[EXT_KEY_SEED_SIZE],
                     const uint8_t *TOX_COUNTED_BY_OR_NULL(EXT_KEY_SEED_SIZE) chat_secret_key,
                     const uint8_t *TOX_COUNTED_BY_OR_NULL(nick_length) nick, size_t nick_length,
                     const uint8_t *TOX_COUNTED_BY_OR_NULL(passwd_len) passwd, uint16_t passwd_len,
                     const GC_State *state)
{
    if (nick_length > MAX_GC_NICK_SIZE) {
        return -3;
    }

    if (nick == nullptr || nick_length == 0) {
        return -4;
    }

    if (state != nullptr && memcmp(state->packed.chat_id, chat_id, CHAT_ID_SIZE) != 0) {
        return -5;
    }

    if (gc_get_group_by_public_key(c, chat_id) != nullptr) {
        return -2;
    }

    delete_left_group(c, m, env, ev, chat_id);

    const Group_Privacy_State privacy = state != nullptr ? state->shared_state.privacy_state : privacy_state;

    const int group_number = create_new_group(c, m, env, ev, nick, nick_length, false, privacy, self_secret_key);

    if (group_number == -1) {
        return -1;
    }

    GC_Chat *chat = gc_get_group(c, group_number);

    if (chat == nullptr || chat->secrets == nullptr) {
        group_delete_at(c, m, env, ev, group_number);
        return -1;
    }

    if (!expand_chat_id(&chat->chat_public_key, chat_id)) {
        group_delete_at(c, m, env, ev, group_number);
        return -1;
    }

    if (chat_secret_key != nullptr) {
        Extended_Public_Key public_key_from_secret = {0};

        if (!create_extended_keypair_from_seed(&public_key_from_secret, &chat->secrets->chat_secret_key, chat_secret_key)
                || memcmp(public_key_from_secret.sig, get_chat_id(&chat->chat_public_key), CHAT_ID_SIZE) != 0) {
            group_delete_at(c, m, env, ev, group_number);
            return -6;
        }
    }

    if (state != nullptr) {
        chat->shared_state = state->shared_state;
        chat->signed_state = state->shared_state;
        memcpy(chat->shared_state_sig, state->packed.shared_state, SIGNATURE_SIZE);
        init_gc_moderation(chat);
        restore_gc_moderation_and_topic(chat, env->log, &state->packed);
    } else if (passwd != nullptr && passwd_len > 0) {
        // We need the password to connect before a peer sends us the settings.
        if (!set_gc_password_local(chat, passwd, passwd_len)) {
            group_delete_at(c, m, env, ev, group_number);
            return -8;
        }
    }

    chat->connection_state = CS_CONNECTING;

    // Private groups are not announced on the DHT, so we find peers through our friends.
    chat->join_type = HJ_PRIVATE;

    if (privacy == GI_PUBLIC) {
        if (!m_create_group_connection(m, env, chat)) {
            group_delete_at(c, m, env, ev, group_number);
            return -7;
        }

        chat->join_type = HJ_PUBLIC;
    }

    update_gc_peer_roles(chat, m, env);

    return group_number;
}

void gc_get_self_secret_key(const GC_Chat *chat, uint8_t secret_key[EXT_KEY_SEED_SIZE])
{
    if (chat->secrets == nullptr) {
        memzero(secret_key, EXT_KEY_SEED_SIZE);
        return;
    }

    extended_secret_key_seed(&chat->secrets->self_secret_key, secret_key);
}

bool gc_get_chat_secret_key(const GC_Chat *chat, uint8_t secret_key[EXT_KEY_SEED_SIZE])
{
    if (chat->secrets == nullptr) {
        return false;
    }

    uint8_t seed[EXT_KEY_SEED_SIZE] = {0};
    extended_secret_key_seed(&chat->secrets->chat_secret_key, seed);

    Extended_Public_Key chat_public_key = {0};
    Extended_Secret_Key chat_secret_key = {0};

    // Only the founder has the secret key that matches the chat ID.
    const bool founder = create_extended_keypair_from_seed(&chat_public_key, &chat_secret_key, seed)
                         && memcmp(chat_public_key.sig, get_chat_id(&chat->chat_public_key), CHAT_ID_SIZE) == 0;
    crypto_memzero(chat_secret_key.enc, sizeof(chat_secret_key.enc));
    crypto_memzero(chat_secret_key.sig, sizeof(chat_secret_key.sig));

    if (founder) {
        memcpy(secret_key, seed, EXT_KEY_SEED_SIZE);
    }

    crypto_memzero(seed, sizeof(seed));
    return founder;
}

bool gc_disconnect_from_group(GC_Session *c, Messenger *m, const Messenger_Env *env, int group_number)
{
    GC_Chat *chat = gc_get_group(c, group_number);

    if (chat == nullptr) {
        return false;
    }

    chat->connection_state = CS_DISCONNECTED;

    if (!send_gc_broadcast_message(chat, m, env, nullptr, 0, GM_PEER_EXIT)) {
        LOGGER_DEBUG(env->log, "Failed to broadcast group exit packet");
    }

    for (uint32_t i = 1; i < chat->num_peers; ++i) {
        gcc_mark_for_deletion(chat, (int)i, env->log, GC_EXIT_TYPE_SELF_DISCONNECTED, nullptr, 0);
    }

    // We don't want to find any peers now.
    kill_group_friend_connection(m, env, chat);

    return true;
}

/** @brief Return true if we're connected to at least one other peer. */
static bool group_has_peers(const GC_Chat *_Nonnull chat)
{
    return get_gc_confirmed_numpeers(chat) > 1;
}

static const GC_Chat *_Nullable get_group_by_public_key_const(const GC_Session *_Nonnull c,
        const uint8_t public_key[_Nonnull CHAT_ID_SIZE])
{
    if (c->chats == nullptr) {
        return nullptr;
    }

    const uint32_t limit = min_u32(c->num_chats, c->chats_cap);

    for (uint32_t i = 0; i < limit; ++i) {
        const GC_Chat *chat = &c->chats[i];

        if (!gc_group_is_valid(chat)) {
            continue;
        }

        if (memcmp(public_key, get_chat_id(&chat->chat_public_key), CHAT_ID_SIZE) == 0) {
            return chat;
        }
    }

    return nullptr;
}

bool gc_needs_invite(const GC_Session *c, const uint8_t chat_id[CHAT_ID_SIZE])
{
    const GC_Chat *chat = get_group_by_public_key_const(c, chat_id);

    return chat == nullptr || !group_has_peers(chat);
}

int gc_invite_friend(GC_Session *c, Messenger *m, const Messenger_Env *env,
                     int group_number, int32_t friend_number)
{
    GC_Chat *chat = gc_get_group(c, group_number);

    if (chat == nullptr) {
        return -1;
    }

    if (!friend_is_valid(m, friend_number) || friend_number < 0) {
        return -1;
    }

    const uint16_t group_name_length = min_u16(chat->shared_state.group_name_len, MAX_GC_GROUP_NAME_SIZE);
    const uint16_t total_len = (uint16_t)(2U + CHAT_ID_SIZE + ENC_PUBLIC_KEY_SIZE + group_name_length);
    uint8_t packet[2 + CHAT_ID_SIZE + ENC_PUBLIC_KEY_SIZE + MAX_GC_GROUP_NAME_SIZE] = {0};

    packet[0] = GP_FRIEND_INVITE;
    packet[1] = GROUP_INVITE;

    memcpy(packet + 2, get_chat_id(&chat->chat_public_key), CHAT_ID_SIZE);
    uint16_t length = (uint16_t)(2U + CHAT_ID_SIZE);

    memcpy(packet + length, chat->self_public_key.enc, ENC_PUBLIC_KEY_SIZE);
    length = (uint16_t)(length + ENC_PUBLIC_KEY_SIZE);

    if (group_name_length > 0) {
        memcpy(packet + length, chat->shared_state.group_name, group_name_length);
        length = (uint16_t)(length + group_name_length);
    }

    assert(length == total_len);
    assert(length <= MAX_GC_PACKET_SIZE);

    if (!send_group_invite_packet(m, env, (uint32_t)friend_number, packet, total_len)) {
        return -2;
    }

    const uint8_t idx = (uint8_t)(chat->saved_invites_index % MAX_GC_SAVED_INVITES);

    if (chat->saved_invites[idx] != -1) {
        LOGGER_WARNING(env->log, "Overwriting pending group invite for friend %d due to buffer overflow",
                       chat->saved_invites[idx]);
    }

    chat->saved_invites[idx] = friend_number;
    chat->saved_invites_index = (uint8_t)((idx + 1U) % MAX_GC_SAVED_INVITES);

    return 0;
}

/** @brief Sends an invite accepted packet to `friend_number`.
 *
 * Return 0 on success.
 * Return -1 if `friend_number` does not designate a valid friend.
 * Return -3 if packet failed to send.
 */
static int send_gc_invite_accepted_packet(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
        const GC_Chat *_Nonnull chat, int32_t friend_number)
{
    if (!friend_is_valid(m, friend_number) || friend_number < 0) {
        return -1;
    }

    uint8_t packet[1 + 1 + CHAT_ID_SIZE + ENC_PUBLIC_KEY_SIZE] = {0};
    packet[0] = GP_FRIEND_INVITE;
    packet[1] = GROUP_INVITE_ACCEPTED;

    memcpy(packet + 2, get_chat_id(&chat->chat_public_key), CHAT_ID_SIZE);
    uint16_t length = (uint16_t)(2U + CHAT_ID_SIZE);

    memcpy(packet + length, chat->self_public_key.enc, ENC_PUBLIC_KEY_SIZE);
    length = (uint16_t)(length + ENC_PUBLIC_KEY_SIZE);

    if (!send_group_invite_packet(m, env, (uint32_t)friend_number, packet, length)) {
        LOGGER_ERROR(env->log, "Failed to send group invite packet.");
        return -3;
    }

    return 0;
}

/** @brief Sends an invite confirmed packet to friend designated by `friend_number`.
 *
 * `data` must contain the group's Chat ID, the sender's public encryption key,
 * and either the sender's packed IP_Port, or at least one packed TCP node that
 * the sender can be connected to through (or both).
 *
 * Return true on success.
 */
static bool send_gc_invite_confirmed_packet(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
        int32_t friend_number, const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (!friend_is_valid(m, friend_number) || friend_number < 0) {
        return false;
    }

    if (length > MAX_GC_PACKET_SIZE) {
        return false;
    }

    const uint16_t packet_length = (uint16_t)(2U + length);
    uint8_t *packet = (uint8_t *)calloc(packet_length, 1);

    if (packet == nullptr) {
        return false;
    }

    packet[0] = GP_FRIEND_INVITE;
    packet[1] = GROUP_INVITE_CONFIRMATION;

    if (length > 0) {
        memcpy(packet + 2, data, length);
    }

    const bool ok = send_group_invite_packet(m, env, (uint32_t)friend_number, packet, packet_length);

    free(packet);

    return ok;
}

/** @brief Adds `num_nodes` tcp relays from `tcp_relays` to tcp relays list associated with `peer_number`.
 *
 * Returns the number of relays successfully added.
 */
static uint32_t add_gc_tcp_relays(GC_Chat *_Nonnull chat, const Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev,
                                  int peer_number,
                                  const Node_format *_Nonnull TOX_COUNTED_BY(num_nodes) tcp_relays, size_t num_nodes)
{
    const GC_Connection *gconn_c = get_gc_connection_const(chat, peer_number);

    if (gconn_c == nullptr || chat->tcp_conn == nullptr) {
        return 0;
    }

    const int tcp_num = gconn_c->tcp_connection_num;
    uint32_t relays_added = 0;

    for (size_t i = 0; i < num_nodes; ++i) {
        const int add_tcp_result = add_tcp_relay_connection(chat->tcp_conn, env->log, env->mono_time, ev,
                                   tcp_num, &tcp_relays[i].ip_port, tcp_relays[i].public_key);

        if (add_tcp_result == 0) {
            GC_Connection *gconn = get_gc_connection(chat, peer_number);

            if (gconn != nullptr && gcc_save_tcp_relay(m->rng, gconn, &tcp_relays[i]) == 0) {
                ++relays_added;
            }
        }
    }

    return relays_added;
}

static bool copy_friend_ip_port_to_gconn(const Messenger *m, int friend_number, GC_Connection *gconn)
{
    if (!friend_is_valid(m, friend_number) || friend_number < 0 || m->friends == nullptr
            || (uint32_t)friend_number >= m->friends_cap || m->fr_c == nullptr) {
        return false;
    }

    const Friend *f = &m->friends[friend_number];
    const int friend_connection_id = f->friendcon_id;
    const Friend_Conn *connection = get_conn_const(m->fr_c, friend_connection_id);

    if (connection == nullptr) {
        return false;
    }

    const IP_Port *friend_ip_port = friend_conn_get_dht_ip_port(connection);

    if (!ipport_isset(friend_ip_port)) {
        return false;
    }

    gconn->addr.ip_port = *friend_ip_port;

    return true;
}

/** @brief Starts a handshake with `peer_number` using the connection info of friend `friend_number`.
 *
 * Uses the IP/port of the friend and the TCP relays in `tcp_relays`.
 *
 * @retval false if neither is available.
 */
static bool connect_through_friend(const Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev,
                                   GC_Chat *_Nonnull chat, int peer_number, int friend_number,
                                   const Node_format *_Nonnull TOX_COUNTED_BY(num_nodes) tcp_relays, size_t num_nodes)
{
    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return false;
    }

    bool has_ip_port = gcc_ip_port_is_set(gconn);

    if (!has_ip_port) {
        has_ip_port = copy_friend_ip_port_to_gconn(m, friend_number, gconn);
    }

    gconn->friend_number = friend_number;

    uint32_t tcp_relays_added = 0;

    if (num_nodes > 0) {
        tcp_relays_added = add_gc_tcp_relays(chat, m, env, ev, peer_number, tcp_relays, num_nodes);
    }

    if (tcp_relays_added == 0 && !has_ip_port) {
        LOGGER_ERROR(env->log, "Got invalid connection info from peer");
        return false;
    }

    gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return false;
    }

    gconn->pending_handshake_type = HS_INVITE_REQUEST;

    return true;
}

int handle_gc_invite_confirmed_packet(GC_Session *c, Messenger *m, const Messenger_Env *env, Ev *_Nonnull ev,
                                      int friend_number,
                                      const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length < GC_JOIN_DATA_LENGTH) {
        return -1;
    }

    if (!friend_is_valid(m, friend_number)) {
        return -4;
    }

    uint8_t chat_id[CHAT_ID_SIZE] = {0};
    uint8_t invite_chat_pk[ENC_PUBLIC_KEY_SIZE] = {0};

    memcpy(chat_id, data, CHAT_ID_SIZE);
    memcpy(invite_chat_pk, data + CHAT_ID_SIZE, ENC_PUBLIC_KEY_SIZE);

    GC_Chat *chat = gc_get_group_by_public_key(c, chat_id);

    if (chat == nullptr) {
        return -2;
    }

    const int peer_number = get_peer_number_of_enc_pk(chat, invite_chat_pk, false);

    if (get_gc_connection_const(chat, peer_number) == nullptr) {
        return -3;
    }

    Node_format tcp_relays[GCC_MAX_TCP_SHARED_RELAYS];
    const int num_nodes = unpack_nodes(tcp_relays, GCC_MAX_TCP_SHARED_RELAYS,
                                       nullptr, data + ENC_PUBLIC_KEY_SIZE + CHAT_ID_SIZE,
                                       (uint16_t)(length - GC_JOIN_DATA_LENGTH), true);

    if (num_nodes <= 0) {
        LOGGER_WARNING(env->log, "Invite confirm packet did not contain any TCP relays");
    }

    const size_t relay_count = (num_nodes > 0 && num_nodes <= (int)GCC_MAX_TCP_SHARED_RELAYS) ? (size_t)num_nodes : 0U;

    if (!connect_through_friend(m, env, ev, chat, peer_number, friend_number, tcp_relays, relay_count)) {
        return -5;
    }

    // If this doesn't work, we try again later.
    add_gc_saved_peers(chat, m->rng, peer_number);

    return 0;
}

/** Return true if we have a pending sent invite for our friend designated by `friend_number`. */
static bool friend_was_invited(const Messenger *_Nonnull m, GC_Chat *_Nonnull chat, int friend_number)
{
    for (size_t i = 0; i < MAX_GC_SAVED_INVITES; ++i) {
        if (chat->saved_invites[i] == friend_number) {
            chat->saved_invites[i] = -1;
            return friend_is_valid(m, friend_number);
        }
    }

    return false;
}

bool handle_gc_invite_accepted_packet(GC_Session *c, Messenger *m, const Messenger_Env *env, Ev *_Nonnull ev,
                                      int friend_number,
                                      const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length < GC_JOIN_DATA_LENGTH) {
        return false;
    }

    const uint8_t *chat_id = data;
    GC_Chat *chat = gc_get_group_by_public_key(c, chat_id);

    if (chat == nullptr || !group_can_handle_packets(chat)) {
        return false;
    }

    if (!friend_was_invited(m, chat, friend_number)) {
        LOGGER_WARNING(env->log, "Group invite acceptance from friend %d rejected (not invited or invite buffer overflowed)",
                       friend_number);
        return false;
    }

    const uint8_t *invite_chat_pk = data + CHAT_ID_SIZE;
    const int peer_number = peer_add(chat, env->log, m->mem, m->secure_mem, m->rng, env->mono_time,
                                     nullptr, invite_chat_pk);

    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return false;
    }

    Node_format tcp_relays[GCC_MAX_TCP_SHARED_RELAYS];
    uint32_t num_tcp_relays = 0;

    if (m->net_crypto != nullptr) {
        const TCP_Connections *nc_tcp = nc_get_tcp_c_const(m->net_crypto);

        if (nc_tcp != nullptr) {
            num_tcp_relays = tcp_copy_connected_relays(nc_tcp, env->log, tcp_relays, GCC_MAX_TCP_SHARED_RELAYS);
        }
    }

    if (num_tcp_relays > GCC_MAX_TCP_SHARED_RELAYS) {
        num_tcp_relays = GCC_MAX_TCP_SHARED_RELAYS;
    }

    bool has_ip_port = gcc_ip_port_is_set(gconn);

    if (!has_ip_port) {
        has_ip_port = copy_friend_ip_port_to_gconn(m, friend_number, gconn);
    }

    // Remember the friend so do_handshakes can get their IP address from the
    // friend connection if we don't have it yet.
    gconn->friend_number = friend_number;

    if (num_tcp_relays == 0 && !has_ip_port) {
        return true;
    }

    uint16_t len = GC_JOIN_DATA_LENGTH;
    uint8_t out_data[GC_JOIN_DATA_LENGTH + (GCC_MAX_TCP_SHARED_RELAYS * PACKED_NODE_SIZE_IP6)] = {0};

    memcpy(out_data, chat_id, CHAT_ID_SIZE);
    memcpy(out_data + CHAT_ID_SIZE, chat->self_public_key.enc, ENC_PUBLIC_KEY_SIZE);

    if (num_tcp_relays > 0) {
        const uint32_t tcp_relays_added = add_gc_tcp_relays(chat, m, env, ev, peer_number, tcp_relays, num_tcp_relays);

        if (tcp_relays_added == 0 && !has_ip_port) {
            LOGGER_ERROR(env->log, "Got invalid connection info from peer");
            return true;
        }

        const int nodes_len = pack_nodes(env->log, out_data + len, (uint16_t)(sizeof(out_data) - len), tcp_relays,
                                         (uint16_t)num_tcp_relays);

        if (nodes_len <= 0 && !has_ip_port) {
            return true;
        }

        if (nodes_len > 0 && (size_t)len + (size_t)nodes_len <= sizeof(out_data)) {
            len = (uint16_t)(len + (uint16_t)nodes_len);
        }
    }

    return send_gc_invite_confirmed_packet(m, env, friend_number, out_data, len);
}

/** @brief Add the friend who invited us as a peer.
 *
 * @retval true on success.
 */
static bool add_inviter(GC_Chat *_Nonnull chat, const Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                        int32_t friend_number, const uint8_t invite_chat_pk[_Nonnull ENC_PUBLIC_KEY_SIZE])
{
    const int peer_number = peer_add(chat, env->log, m->mem, m->secure_mem, m->rng, env->mono_time,
                                     nullptr, invite_chat_pk);

    if (peer_number < 0) {
        return false;
    }

    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return false;
    }

    // Remember the friend so do_handshakes can get their IP address before they answer.
    gconn->friend_number = friend_number;
    chat->join_type = HJ_PRIVATE;

    return true;
}

/** @brief Sends a group probe response with our public key and TCP relays to friend `friend_number`. */
static void send_gc_probe_response(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                   const GC_Chat *_Nonnull chat, int friend_number)
{
    if (friend_number < 0) {
        return;
    }

    uint8_t packet[2 + GC_JOIN_DATA_LENGTH + (GCC_MAX_TCP_SHARED_RELAYS * PACKED_NODE_SIZE_IP6)] = {0};
    packet[0] = GP_FRIEND_INVITE;
    packet[1] = GROUP_PROBE_RESPONSE;
    uint16_t length = 2;

    memcpy(packet + length, get_chat_id(&chat->chat_public_key), CHAT_ID_SIZE);
    length = (uint16_t)(length + CHAT_ID_SIZE);
    memcpy(packet + length, chat->self_public_key.enc, ENC_PUBLIC_KEY_SIZE);
    length = (uint16_t)(length + ENC_PUBLIC_KEY_SIZE);

    Node_format tcp_relays[GCC_MAX_TCP_SHARED_RELAYS];
    uint32_t num_tcp_relays = 0;

    if (m->net_crypto != nullptr) {
        const TCP_Connections *nc_tcp = nc_get_tcp_c_const(m->net_crypto);

        if (nc_tcp != nullptr) {
            num_tcp_relays = tcp_copy_connected_relays(nc_tcp, env->log, tcp_relays, GCC_MAX_TCP_SHARED_RELAYS);
        }
    }

    if (num_tcp_relays > GCC_MAX_TCP_SHARED_RELAYS) {
        num_tcp_relays = GCC_MAX_TCP_SHARED_RELAYS;
    }

    if (num_tcp_relays > 0) {
        const int nodes_len = pack_nodes(env->log, packet + length, (uint16_t)(sizeof(packet) - length), tcp_relays,
                                         (uint16_t)num_tcp_relays);

        if (nodes_len > 0 && (size_t)length + (size_t)nodes_len <= sizeof(packet)) {
            length = (uint16_t)(length + (uint16_t)nodes_len);
        }
    }

    if (!send_group_invite_packet(m, env, (uint32_t)friend_number, packet, length)) {
        LOGGER_WARNING(env->log, "Failed to send group probe response");
    }
}

void handle_gc_probe_packet(GC_Session *c, Messenger *m, const Messenger_Env *env,
                            int friend_number,
                            const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length < GC_PROBE_NONCE_SIZE + CRYPTO_SHA256_SIZE || c->chats == nullptr) {
        return;
    }

    const uint8_t *nonce = data;
    const uint8_t *hash = data + GC_PROBE_NONCE_SIZE;
    const uint32_t limit = min_u32(c->num_chats, c->chats_cap);

    for (uint32_t i = 0; i < limit; ++i) {
        const GC_Chat *chat = &c->chats[i];

        // We can't accept new peers without the group settings.
        if (chat->connection_state == CS_NONE || chat->connection_state == CS_DISCONNECTED
                || chat->shared_state.version == 0) {
            continue;
        }

        uint8_t chat_hash[CRYPTO_SHA256_SIZE] = {0};
        make_gc_probe_hash(chat_hash, get_chat_id(&chat->chat_public_key), nonce);

        if (crypto_sha256_eq(chat_hash, hash)) {
            send_gc_probe_response(m, env, chat, friend_number);
        }
    }
}

bool handle_gc_probe_response_packet(GC_Session *c, Messenger *m, const Messenger_Env *env, Ev *_Nonnull ev,
                                     int friend_number,
                                     const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length < GC_JOIN_DATA_LENGTH || !friend_is_valid(m, friend_number)) {
        return false;
    }

    const uint8_t *chat_id = data;
    const uint8_t *peer_pk = data + CHAT_ID_SIZE;

    GC_Chat *chat = gc_get_group_by_public_key(c, chat_id);

    if (chat == nullptr || !group_can_handle_packets(chat)) {
        return false;
    }

    // A probe is sent on each attempt to load peers. Responses are accepted until the next attempt.
    if (chat->last_time_peers_loaded == 0
            || mono_time_is_timeout(env->mono_time, chat->last_time_peers_loaded, LOAD_PEERS_TIMEOUT)) {
        return false;
    }

    if (memcmp(peer_pk, chat->self_public_key.enc, ENC_PUBLIC_KEY_SIZE) == 0) {
        return false;
    }

    int peer_number = get_peer_number_of_enc_pk(chat, peer_pk, false);
    const bool is_new_peer = peer_number < 0;

    if (is_new_peer) {
        peer_number = peer_add(chat, env->log, m->mem, m->secure_mem, m->rng, env->mono_time, nullptr, peer_pk);
    }

    const GC_Connection *gconn = get_gc_connection_const(chat, peer_number);

    if (gconn == nullptr) {
        return false;
    }

    if (gconn->handshaked) {
        return true;
    }

    Node_format tcp_relays[GCC_MAX_TCP_SHARED_RELAYS];
    const int num_nodes = unpack_nodes(tcp_relays, GCC_MAX_TCP_SHARED_RELAYS, nullptr, data + GC_JOIN_DATA_LENGTH,
                                       (uint16_t)(length - GC_JOIN_DATA_LENGTH), true);
    const size_t relay_count = (num_nodes > 0 && num_nodes <= (int)GCC_MAX_TCP_SHARED_RELAYS) ? (size_t)num_nodes : 0U;

    if (!connect_through_friend(m, env, ev, chat, peer_number, friend_number, tcp_relays, relay_count)) {
        if (is_new_peer) {
            gcc_mark_for_deletion(chat, peer_number, env->log, GC_EXIT_TYPE_DISCONNECTED, nullptr, 0);
        }

        return false;
    }

    return true;
}

/** @brief Accept an invite to a group that we're in, but not connected to.
 *
 * @return the same as `gc_accept_invite`.
 */
static int accept_invite_again(GC_Session *_Nonnull c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev, Tox_Events_State *_Nullable events,
                               int group_number, int32_t friend_number,
                               const uint8_t invite_chat_pk[_Nonnull ENC_PUBLIC_KEY_SIZE],
                               const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(passwd_len) passwd, uint16_t passwd_len)
{
    const GC_Chat *chat_c = gc_get_group_const(c, group_number);

    if (chat_c == nullptr) {
        return -2;
    }

    if (send_gc_invite_accepted_packet(m, env, chat_c, friend_number) != 0) {
        return -7;
    }

    if (gc_rejoin_group(c, m, env, ev, group_number, passwd, passwd_len) != 0) {
        return -2;
    }

    GC_Chat *chat = gc_get_group(c, group_number);

    if (chat == nullptr) {
        return -2;
    }

    // We may still have the inviter from the last time we tried.
    for (uint32_t i = chat->num_peers; i > 1; --i) {
        peer_delete(chat, m, events, (int)(i - 1U));
    }

    return add_inviter(chat, m, env, friend_number, invite_chat_pk) ? chat->group_number : -2;
}

int gc_accept_invite(GC_Session *c, Messenger *m, const Messenger_Env *env, Ev *_Nonnull ev, Tox_Events_State *_Nullable events,
                     int32_t friend_number,
                     const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length,
                     const uint8_t *TOX_COUNTED_BY_OR_NULL(nick_length) nick, size_t nick_length,
                     const uint8_t *TOX_COUNTED_BY_OR_NULL(passwd_len) passwd, uint16_t passwd_len)
{
    if (length < CHAT_ID_SIZE + ENC_PUBLIC_KEY_SIZE) {
        return -1;
    }

    if (nick_length > MAX_GC_NICK_SIZE) {
        return -3;
    }

    if (nick == nullptr || nick_length == 0) {
        return -4;
    }

    if (!friend_is_valid(m, friend_number)) {
        return -6;
    }

    const uint8_t *chat_id = data;
    const uint8_t *invite_chat_pk = data + CHAT_ID_SIZE;

    // Another invite to a group we're in doesn't make a second copy of it.
    const GC_Chat *existing_group = gc_get_group_by_public_key(c, chat_id);

    if (existing_group != nullptr) {
        const int existing_num = existing_group->group_number;
        const bool has_peers = group_has_peers(existing_group);

        return has_peers
               ? existing_num
               : accept_invite_again(c, m, env, ev, events, existing_num, friend_number, invite_chat_pk, passwd, passwd_len);
    }

    delete_left_group(c, m, env, ev, chat_id);

    // Don't announce the group in the DHT before we know that it's public.
    const int group_number = create_new_group(c, m, env, ev, nick, nick_length, false, GI_PRIVATE, nullptr);

    if (group_number == -1) {
        return -2;
    }

    GC_Chat *chat = gc_get_group(c, group_number);

    if (chat == nullptr) {
        return -2;
    }

    if (!expand_chat_id(&chat->chat_public_key, chat_id)) {
        group_delete_at(c, m, env, ev, group_number);
        return -2;
    }

    if (passwd != nullptr && passwd_len > 0) {
        if (!set_gc_password_local(chat, passwd, passwd_len)) {
            group_delete_at(c, m, env, ev, group_number);
            return -5;
        }
    }

    if (!add_inviter(chat, m, env, friend_number, invite_chat_pk)) {
        group_delete_at(c, m, env, ev, group_number);
        return -2;
    }

    if (send_gc_invite_accepted_packet(m, env, chat, friend_number) != 0) {
        group_delete_at(c, m, env, ev, group_number);
        return -7;
    }

    return group_number;
}

GC_Session *TOX_OWNED new_dht_groupchats(const Memory *mem)
{
    (void)mem;
    return (GC_Session *)calloc(1, sizeof(GC_Session));
}

/** Deletes chat at `group_number` from group chat array and cleans up. */
static void group_delete_at(GC_Session *c, Messenger *m, const Messenger_Env *env, Ev *_Nullable ev, int group_number)
{
    if (c->chats == nullptr || group_number < 0 || (uint32_t)group_number >= c->num_chats
            || (uint32_t)group_number >= c->chats_cap) {
        return;
    }

    if (m != nullptr && env != nullptr) {
        kill_group_friend_connection(m, env, &c->chats[group_number]);
    }

    const Logger *log = nullptr;

    if (env != nullptr) {
        log = env->log;
    }

    cleanup_gc_chat_empties(&c->chats[group_number], ev, log);

    uint32_t i = c->num_chats;

    while (i > 0) {
        if (c->chats != nullptr && (i - 1U) < c->chats_cap && c->chats[i - 1U].connection_state != CS_NONE) {
            break;
        }

        --i;
    }

    if (c->num_chats != i) {
        c->num_chats = i;

        if (!realloc_groupchats(c, c->num_chats, ev, log)) {
            if (log != nullptr) {
                LOGGER_ERROR(log, "Failed to reallocate groupchats array");
            }
        }
    }
}

int gc_group_exit(GC_Session *c, Messenger *m, const Messenger_Env *env,
                  int group_number,
                  const uint8_t *TOX_COUNTED_BY_OR_NULL(length) message, uint16_t length)
{
    GC_Chat *chat = gc_get_group(c, group_number);

    if (chat == nullptr) {
        return -1;
    }

    const int ret = group_can_handle_packets(chat) ? send_gc_self_exit(chat, m, env, message, length) : 0;

    // Peers see us quit when the exit message arrives. Keep the group until it's acked.
    chat->connection_state = CS_LEAVING;
    chat->exit_time = mono_time_get(env->mono_time);

    return ret;
}

static int kill_group(GC_Session *_Nonnull c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nullable ev, int group_number)
{
    if (c->chats == nullptr || group_number < 0 || (uint32_t)group_number >= c->num_chats
            || (uint32_t)group_number >= c->chats_cap) {
        return -1;
    }

    GC_Chat *chat = &c->chats[group_number];
    const int ret = group_can_handle_packets(chat) ? send_gc_self_exit(chat, m, env, nullptr, 0) : 0;
    chat->connection_state = CS_LEAVING;
    chat->exit_time = mono_time_get(env->mono_time);

    group_delete_at(c, m, env, ev, group_number);
    return ret;
}

void kill_dht_groupchats(GC_Session *TOX_OWNED c, Messenger *m, const Messenger_Env *env, Ev *_Nullable ev)
{
    if (c == nullptr) {
        return;
    }

    if (c->chats != nullptr && m != nullptr && env != nullptr) {
        for (uint32_t i = 0; i < c->num_chats; ++i) {
            if (c->chats == nullptr || i >= c->chats_cap) {
                break;
            }

            if (c->chats[i].connection_state == CS_NONE) {
                continue;
            }

            if (kill_group(c, m, env, ev, (int)i) != 0) {
                LOGGER_WARNING(env->log, "Failed to send group exit packet");
            }
        }
    }

    const Logger *log = nullptr;

    if (env != nullptr) {
        log = env->log;
    }

    cleanup_gc_session_empties(c, ev, log);
    free(c);
}

bool gc_group_is_valid(const GC_Chat *chat)
{
    return chat->connection_state != CS_NONE && chat->connection_state != CS_LEAVING;
}

/** Return true if `group_number` designates an active group in session `c`. */
static bool group_number_valid(const GC_Session *c, int group_number)
{
    if (group_number < 0 || (uint32_t)group_number >= c->num_chats || (uint32_t)group_number >= c->chats_cap) {
        return false;
    }

    if (c->chats == nullptr) {
        return false;
    }

    return gc_group_is_valid(&c->chats[group_number]);
}

uint32_t gc_count_groups(const GC_Session *c)
{
    if (c->chats == nullptr) {
        return 0;
    }

    const uint32_t limit = min_u32(c->num_chats, c->chats_cap);
    uint32_t count = 0;

    for (uint32_t i = 0; i < limit; ++i) {
        if (gc_group_is_valid(&c->chats[i])) {
            ++count;
        }
    }

    return count;
}

uint32_t gc_get_group_list(const GC_Session *c,
                           uint32_t *TOX_COUNTED_BY_OR_NULL(group_list_size) group_list,
                           uint32_t group_list_size)
{
    if (c->chats == nullptr || group_list == nullptr) {
        return 0;
    }

    const uint32_t limit = min_u32(c->num_chats, c->chats_cap);
    uint32_t count = 0;

    for (uint32_t i = 0; i < limit && count < group_list_size; ++i) {
        if (gc_group_is_valid(&c->chats[i])) {
            group_list[count] = i;
            ++count;
        }
    }

    return count;
}

GC_Chat *gc_get_group(GC_Session *c, int group_number)
{
    if (!group_number_valid(c, group_number) || c->chats == nullptr || (uint32_t)group_number >= c->chats_cap) {
        return nullptr;
    }

    return &c->chats[group_number];
}

const GC_Chat *gc_get_group_const(const GC_Session *c, int group_number)
{
    if (!group_number_valid(c, group_number) || c->chats == nullptr || (uint32_t)group_number >= c->chats_cap) {
        return nullptr;
    }

    return &c->chats[group_number];
}

int gc_group_number(uint32_t number)
{
    return number <= INT32_MAX ? (int)number : -1;
}

GC_Chat *gc_get_group_by_public_key(GC_Session *c, const uint8_t public_key[ENC_PUBLIC_KEY_SIZE])
{
    if (c->chats == nullptr) {
        return nullptr;
    }

    const uint32_t limit = min_u32(c->num_chats, c->chats_cap);

    for (uint32_t i = 0; i < limit; ++i) {
        GC_Chat *chat = &c->chats[i];

        if (!gc_group_is_valid(chat)) {
            continue;
        }

        if (memcmp(public_key, get_chat_id(&chat->chat_public_key), CHAT_ID_SIZE) == 0) {
            return chat;
        }
    }

    return nullptr;
}

/** Creates a new 32-byte session encryption keypair and puts the results in `public_key` and `secret_key`. */
static void create_gc_session_keypair(const Logger *log, const Random *rng,
                                      uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE],
                                      uint8_t secret_key[CRYPTO_SECRET_KEY_SIZE])
{
    if (crypto_new_keypair(rng, public_key, secret_key) != 0) {
        LOGGER_FATAL(log, "Failed to create group session keypair");
    }
}

/**
 * Creates a new 64-byte extended keypair for `chat` and puts results in `self_public_key`
 * and `self_secret_key` buffers. The first 32-bytes of the generated keys are used for
 * encryption, while the remaining 32-bytes are used for signing.
 *
 * The keypair is created from `seed`, or from a random seed if `seed` is null.
 *
 * Return false if key generation fails.
 */
static bool create_new_chat_ext_keypair(GC_Chat *chat, const Random *rng,
                                        const uint8_t *TOX_COUNTED_BY_OR_NULL(EXT_KEY_SEED_SIZE) seed)
{
    if (chat->secrets == nullptr) {
        return false;
    }

    if (seed != nullptr) {
        return create_extended_keypair_from_seed(&chat->self_public_key, &chat->secrets->self_secret_key, seed);
    }

    return create_extended_keypair(&chat->self_public_key, &chat->secrets->self_secret_key, rng);
}

/** @brief Handles a group announce onion response.
 *
 * Return true on success.
 */
bool gc_handle_announce_response(GC_Session *c, Messenger *m, const Messenger_Env *env, Ev *_Nonnull ev,
                                 uint32_t sendback_num,
                                 const uint8_t *TOX_COUNTED_BY(data_length) data, size_t data_length)
{
    if (sendback_num == 0 || m->onion_c == nullptr || data_length > UINT16_MAX) {
        return false;
    }

    const uint8_t *gc_public_key = onion_friend_get_gc_public_key_num(m->onion_c, sendback_num - 1U);

    if (gc_public_key == nullptr) {
        return false;
    }

    GC_Chat *chat = gc_get_group_by_public_key(c, gc_public_key);

    if (chat == nullptr) {
        return false;
    }

    GC_Announce announces[GCA_MAX_SENT_ANNOUNCES] = {0};
    const int gc_announces_count = gca_unpack_announces_list(env->log, data, (uint16_t)data_length,
                                   announces, GCA_MAX_SENT_ANNOUNCES);

    if (gc_announces_count < 0 || gc_announces_count > (int)GCA_MAX_SENT_ANNOUNCES) {
        return false;
    }

    const int added_peers = gc_add_peers_from_announces(chat, m, env, ev, announces, (uint8_t)gc_announces_count);

    return added_peers >= 0;
}

/** @brief Adds TCP relays from `announce` to the TCP relays list for `peer_number`.
 *
 * Returns the number of relays successfully added.
 */
static uint32_t add_gc_tcp_relays_from_announce(GC_Chat *_Nonnull chat, const Messenger *_Nonnull m,
        const Messenger_Env *_Nonnull env, Ev *_Nonnull ev, int peer_number, const GC_Announce *_Nonnull announce)
{
    const GC_Connection *gconn_c = get_gc_connection_const(chat, peer_number);

    if (gconn_c == nullptr || chat->tcp_conn == nullptr) {
        return 0;
    }

    const int tcp_num = gconn_c->tcp_connection_num;
    uint32_t added_relays = 0;
    const uint8_t relay_count = (uint8_t)min_u16(announce->tcp_relays_count, GCA_MAX_ANNOUNCED_TCP_RELAYS);

    for (uint8_t j = 0; j < relay_count; ++j) {
        const int add_tcp_result = add_tcp_relay_connection(chat->tcp_conn, env->log, env->mono_time, ev,
                                   tcp_num, &announce->tcp_relays[j].ip_port, announce->tcp_relays[j].public_key);

        if (add_tcp_result == -1) {
            continue;
        }

        GC_Connection *gconn = get_gc_connection(chat, peer_number);

        if (gconn == nullptr || gcc_save_tcp_relay(m->rng, gconn, &announce->tcp_relays[j]) == -1) {
            continue;
        }

        if (added_relays == 0) {
            memcpy(gconn->oob_relay_pk, announce->tcp_relays[j].public_key, CRYPTO_PUBLIC_KEY_SIZE);
        }

        ++added_relays;
    }

    return added_relays;
}

int gc_add_peers_from_announces(GC_Chat *chat, Messenger *m, const Messenger_Env *env, Ev *_Nonnull ev,
                                const GC_Announce *TOX_COUNTED_BY(gc_announces_count) announces,
                                uint8_t gc_announces_count)
{
    if (!is_public_chat(chat)) {
        return 0;
    }

    int added_peers = 0;

    for (uint8_t i = 0; i < gc_announces_count; ++i) {
        const GC_Announce *announce = &announces[i];

        if (!gca_is_valid_announce(announce)) {
            continue;
        }

        const bool ip_port_set = announce->ip_port_is_set;
        int peer_number = -1;

        if (ip_port_set) {
            peer_number = peer_add(chat, env->log, m->mem, m->secure_mem, m->rng, env->mono_time,
                                   &announce->ip_port, announce->peer_public_key);
        } else {
            peer_number = peer_add(chat, env->log, m->mem, m->secure_mem, m->rng, env->mono_time,
                                   nullptr, announce->peer_public_key);
        }

        if (get_gc_connection_const(chat, peer_number) == nullptr) {
            continue;
        }

        const uint32_t added_tcp_relays = add_gc_tcp_relays_from_announce(chat, m, env, ev, peer_number, announce);

        if (!ip_port_set && added_tcp_relays == 0) {
            LOGGER_ERROR(env->log, "Got invalid announcement: %u relays, IPP set: %d",
                         added_tcp_relays, (int)ip_port_set);
            continue;
        }

        GC_Connection *gconn = get_gc_connection(chat, peer_number);

        if (gconn == nullptr) {
            continue;
        }

        gconn->pending_handshake_type = HS_INVITE_REQUEST;

        if (!ip_port_set) {
            gconn->is_oob_handshake = true;
        }

        ++added_peers;
    }

    return added_peers;
}

/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2020 The TokTok team.
 * Copyright © 2015 Tox project.
 */

/**
 * An implementation of massive text only group chats.
 */

#include "group_chats.h"

#include <sodium.h>

#include <assert.h>
#include <string.h>

#include "DHT.h"
#include "LAN_discovery.h"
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
#include "util.h"

/* The minimum size of a plaintext group handshake packet */
#define GC_MIN_HS_PACKET_PAYLOAD_SIZE (1 + ENC_PUBLIC_KEY_SIZE + SIG_PUBLIC_KEY_SIZE + 1 + 1)

/* The minimum size of an encrypted group handshake packet. */
#define GC_MIN_ENCRYPTED_HS_PAYLOAD_SIZE (1 + ENC_PUBLIC_KEY_SIZE + ENC_PUBLIC_KEY_SIZE +\
                                          GC_MIN_HS_PACKET_PAYLOAD_SIZE + CRYPTO_NONCE_SIZE + CRYPTO_MAC_SIZE)

/* Size of a group's shared state in packed format */
#define GC_PACKED_SHARED_STATE_SIZE (EXT_PUBLIC_KEY_SIZE + sizeof(uint16_t) + MAX_GC_GROUP_NAME_SIZE +\
                                     sizeof(uint16_t) + 1 + sizeof(uint16_t) + MAX_GC_PASSWORD_SIZE +\
                                     MOD_MODERATION_HASH_SIZE + sizeof(uint32_t) + sizeof(uint32_t) + 1)

/* Minimum size of a topic packet; includes topic length, public signature key, topic version and checksum */
#define GC_MIN_PACKED_TOPIC_INFO_SIZE (sizeof(uint16_t) + SIG_PUBLIC_KEY_SIZE + sizeof(uint32_t) + sizeof(uint16_t))

#define GC_SHARED_STATE_ENC_PACKET_SIZE (SIGNATURE_SIZE + GC_PACKED_SHARED_STATE_SIZE)

/* Size of the nonce that is hashed with the chat ID in a group probe */
#define GC_PROBE_NONCE_SIZE 32
/* Size of the masked authentication block in a group probe: prober sig pk || signature */
#define GC_PROBE_AUTH_SIZE (SIG_PUBLIC_KEY_SIZE + SIGNATURE_SIZE)
/* Size of a signed group probe payload: nonce, hash, masked(prober sig pk || signature) */
#define GC_PROBE_DATA_SIZE (GC_PROBE_NONCE_SIZE + CRYPTO_SHA256_SIZE + GC_PROBE_AUTH_SIZE)
/* Size of the message signed by a group probe: chat_id || nonce || target_real_pk */
#define GC_PROBE_SIGN_DATA_SIZE (CHAT_ID_SIZE + GC_PROBE_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE)

/* Header information attached to all broadcast messages: broadcast_type */
#define GC_BROADCAST_ENC_HEADER_SIZE 1

/* Size of a group packet message ID */
#define GC_MESSAGE_ID_BYTES sizeof(uint64_t)

/* Size of a lossless ack packet */
#define GC_LOSSLESS_ACK_PACKET_SIZE (GC_MESSAGE_ID_BYTES + 1)

/* Smallest possible size of an encrypted lossless payload.
 *
 * Data includes the message_id, group packet type, and the nonce and MAC for decryption.
 */
#define GC_MIN_LOSSLESS_PAYLOAD_SIZE (GC_MESSAGE_ID_BYTES + CRYPTO_NONCE_SIZE + 1 + CRYPTO_MAC_SIZE)

/* Smallest possible size of a lossy group packet */
#define GC_MIN_LOSSY_PAYLOAD_SIZE (GC_MIN_LOSSLESS_PAYLOAD_SIZE - GC_MESSAGE_ID_BYTES)

/* Maximum number of bytes to pad packets with.
 *
 * Packets are padded with a random number of zero bytes between zero and this value in order to hide
 * the true length of the message, which reduces the amount of metadata leaked through packet analysis.
 *
 * Note: This behaviour was copied from the toxcore encryption implementation in net_crypto.c.
 */
#define GC_MAX_PACKET_PADDING 8

/* Minimum size of a ping packet, which contains the peer count, peer list checksum, shared state version,
 * sanctions list version, sanctions list checksum, topic version, and topic checksum
 */
#define GC_PING_PACKET_MIN_DATA_SIZE ((sizeof(uint16_t) * 4) + (sizeof(uint32_t) * 3))

/* How often in seconds we can send a group sync request packet */
#define GC_SYNC_REQUEST_LIMIT (GC_PING_TIMEOUT + 1)

/* How often in seconds we can send the peer list to any peer in the group in a sync response */
#define GC_SYNC_RESPONSE_PEER_LIST_LIMIT 3

/* How often in seconds we try to handshake with an unconfirmed peer */
#define GC_SEND_HANDSHAKE_INTERVAL 3

/* How often in seconds we rotate session encryption keys with a peer */
#define GC_KEY_ROTATION_TIMEOUT (5 * 60)

/* How often in seconds we try to reconnect to peers that recently timed out */
#define GC_TIMED_OUT_RECONN_TIMEOUT (GC_UNCONFIRMED_PEER_TIMEOUT * 3)

/* How long in seconds before we stop trying to reconnect with a timed out peer */
#define GC_TIMED_OUT_STALE_TIMEOUT (60 * 15)

/* The value the topic lock is set to when the topic lock is enabled. */
#define GC_TOPIC_LOCK_ENABLED 0

/* Force refresh a DHT announcement for the group if we haven't refreshed after this interval */
#define GC_MAX_SELF_ANNOUNCE_INTERVAL (60 * 60)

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

static bool self_gc_is_founder(const GC_Chat *_Nonnull chat);
static bool chat_has_valid_chat_secret_key(const GC_Chat *_Nonnull chat);
static bool group_number_valid(const GC_Session *_Nonnull c, int group_number);
static bool peer_update(GC_Peer *_Nonnull curr_peer, const GC_Peer *_Nonnull peer);
static void group_delete(GC_Session *_Nonnull c, GC_Chat *_Nonnull chat);
static void group_cleanup(const GC_Session *_Nonnull c, GC_Chat *_Nonnull chat);
static void add_tcp_relays_to_chat(const GC_Session *_Nonnull c, GC_Chat *_Nonnull chat);
static void create_gc_session_keypair(const Logger *_Nonnull log, const Random *_Nonnull rng, uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE], uint8_t secret_key[_Nonnull CRYPTO_SECRET_KEY_SIZE]);
static size_t load_gc_peers(GC_Chat *_Nonnull chat, const GC_SavedPeerInfo *_Nonnull addrs, uint16_t num_addrs);
static bool saved_peer_is_valid(const GC_SavedPeerInfo *_Nonnull saved_peer);

static const GC_Chat empty_gc_chat = {nullptr};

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

static void kill_group_friend_connection(const GC_Session *_Nonnull c, GC_Chat *_Nonnull chat)
{
    if (chat->friend_connection_id != -1) {
        m_kill_group_connection(c->messenger, chat);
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
    const uint16_t header_size = ENC_PUBLIC_KEY_SIZE + GC_MAX_PACKET_PADDING + min_header_size;

    assert(length <= UINT16_MAX - header_size);

    return length + header_size;
}

/** Return true if `peer_number` is our own. */
static bool peer_number_is_self(int peer_number)
{
    return peer_number == 0;
}

bool gc_peer_number_is_valid(const GC_Chat *chat, int peer_number)
{
    return peer_number >= 0 && peer_number < (int)chat->num_peers;
}

static GC_Peer *_Nullable get_gc_peer(const GC_Chat *_Nonnull chat, int peer_number)
{
    if (!gc_peer_number_is_valid(chat, peer_number)) {
        return nullptr;
    }

    return &chat->peers[peer_number];
}

/** Return our own peer, which every group has from when it's created. */
static GC_Peer *_Nonnull get_self_gc_peer(const GC_Chat *_Nonnull chat)
{
    GC_Peer *self = get_gc_peer(chat, 0);

    if (self == nullptr) {
        logger_abort();
    }

    return self;
}

GC_Connection *get_gc_connection(const GC_Chat *chat, int peer_number)
{
    GC_Peer *peer = get_gc_peer(chat, peer_number);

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
    } else {
        return MAX_GC_PACKET_CHUNK_SIZE;
    }
}

/** Returns the amount of empty padding a packet of designated length should have. */
static uint16_t group_packet_padding_length(uint16_t length, uint16_t max_length)
{
    if (length >= max_length) {
        return 0;
    }

    return (max_length - length) % GC_MAX_PACKET_PADDING;
}

bool gc_get_self_nick(const GC_Chat *chat, uint8_t *nick, uint32_t nick_size)
{
    const GC_Peer *peer = get_self_gc_peer(chat);

    if (nick == nullptr || nick_size < peer->nick_length) {
        return false;
    }

    memcpy(nick, peer->nick, peer->nick_length);
    return true;
}

uint16_t gc_get_self_nick_size(const GC_Chat *chat)
{
    return get_self_gc_peer(chat)->nick_length;
}

/** @brief Sets self nick to `nick`.
 *
 * Returns false if `nick` is null or `length` is greater than MAX_GC_NICK_SIZE.
 */
static bool self_gc_set_nick(const GC_Chat *_Nonnull chat, const uint8_t *_Nonnull nick, uint16_t length)
{
    if (nick == nullptr || length > MAX_GC_NICK_SIZE) {
        return false;
    }

    GC_Peer *peer = get_self_gc_peer(chat);

    memcpy(peer->nick, nick, length);
    peer->nick_length = length;

    return true;
}

Group_Role gc_get_self_role(const GC_Chat *chat)
{
    return get_self_gc_peer(chat)->role;
}

/** Sets self role. If role is invalid this function has no effect. */
static void self_gc_set_role(const GC_Chat *_Nonnull chat, Group_Role role)
{
    if (role <= GR_OBSERVER) {
        get_self_gc_peer(chat)->role = role;
    }
}

uint8_t gc_get_self_status(const GC_Chat *chat)
{
    return get_self_gc_peer(chat)->status;
}

/** Sets self status. If status is invalid this function has no effect. */
static void self_gc_set_status(const GC_Chat *_Nonnull chat, Group_Peer_Status status)
{
    if (status == GS_NONE || status == GS_AWAY || status == GS_BUSY) {
        get_self_gc_peer(chat)->status = status;
        return;
    }

    LOGGER_WARNING(chat->log, "Attempting to set user status with invalid status: %u", (uint8_t)status);
}

GC_Peer_Id gc_get_self_peer_id(const GC_Chat *chat)
{
    return get_self_gc_peer(chat)->peer_id;
}

/** Sets self confirmed status. */
static void self_gc_set_confirmed(const GC_Chat *_Nonnull chat, bool confirmed)
{
    get_self_gc_peer(chat)->gconn.confirmed = confirmed;
}

/** Returns true if self has the founder role */
static bool self_gc_is_founder(const GC_Chat *chat)
{
    return gc_get_self_role(chat) == GR_FOUNDER;
}

void gc_get_self_public_key(const GC_Chat *chat, uint8_t *public_key)
{
    if (public_key != nullptr) {
        memcpy(public_key, chat->self_public_key.enc, ENC_PUBLIC_KEY_SIZE);
    }
}

/** @brief Sets self extended public key to `ext_public_key`.
 *
 * If `ext_public_key` is null this function has no effect.
 */
static void self_gc_set_ext_public_key(const GC_Chat *_Nonnull chat, const Extended_Public_Key *_Nonnull ext_public_key)
{
    if (ext_public_key != nullptr) {
        get_self_gc_peer(chat)->gconn.addr.public_key = *ext_public_key;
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
 * If `allow_empty` is true, an entry with no IP_Port or TCP relay is still packed with
 * a placeholder zero relay (used as a separator before never-met peers).
 *
 * Return false if buffer is too small.
 */
static bool pack_gc_saved_peer(const Logger *_Nonnull log, const GC_SavedPeerInfo *_Nonnull saved_peer, uint8_t *_Nonnull data, uint16_t length,
                               uint16_t *_Nonnull packed_len, uint16_t *_Nonnull count, bool allow_empty)
{
    if (!allow_empty && !saved_peer_is_valid(saved_peer)) {
        return true;
    }

    int packed_ipp_len = 0;
    int packed_tcp_len = 0;

    if (ipport_isset(&saved_peer->ip_port)) {
        if (*packed_len > length) {
            return false;
        }

        packed_ipp_len = pack_ip_port(log, data + *packed_len, length - *packed_len, &saved_peer->ip_port);

        if (packed_ipp_len > 0) {
            *packed_len += packed_ipp_len;
        }
    }

    if (*packed_len > length) {
        return false;
    }

    // Always write a relay, because otherwise the public key could be mistaken for one.
    Node_format tcp_relay = saved_peer->tcp_relay;

    if (!ipport_isset(&tcp_relay.ip_port)) {
        tcp_relay = (Node_format) {
            0
        };
        tcp_relay.transport = TRANSPORT_TCP;
        tcp_relay.ip_port.ip.type = IP_TYPE_V4;
    }

    packed_tcp_len = pack_nodes(log, data + *packed_len, length - *packed_len, &tcp_relay, 1);

    if (packed_tcp_len > 0) {
        *packed_len += packed_tcp_len;
    }

    if (*packed_len + ENC_PUBLIC_KEY_SIZE > length) {
        return false;
    }

    if (packed_tcp_len > 0 || packed_ipp_len > 0) {
        memcpy(data + *packed_len, saved_peer->public_key, ENC_PUBLIC_KEY_SIZE);
        *packed_len += ENC_PUBLIC_KEY_SIZE;
        ++*count;
    } else {
        LOGGER_WARNING(log, "Failed to pack saved peer");
    }

    return true;
}

int pack_gc_saved_peers(const GC_Chat *chat, uint8_t *data, uint16_t length, uint16_t *processed)
{
    uint16_t packed_len = 0;
    uint16_t count = 0;

    bool has_never_met = false;

    for (uint16_t i = 0; i < GC_MAX_SAVED_PEERS; ++i) {
        if (saved_peer_is_valid(&chat->saved_peers[i]) && chat->saved_peers[i].never_met) {
            has_never_met = true;
            break;
        }
    }

    const uint16_t num_separators = chat->num_own_relays > 0 ? chat->num_own_relays : (has_never_met ? 1 : 0);

    // Leave out the last few peers if there isn't enough space.
    for (uint16_t i = 0; i < GC_MAX_SAVED_PEERS && count + num_separators < GC_MAX_SAVED_PEERS; ++i) {
        const GC_SavedPeerInfo *saved_peer = &chat->saved_peers[i];

        if (!saved_peer->never_met && !pack_gc_saved_peer(chat->log, saved_peer, data, length, &packed_len, &count, false)) {
            return -1;
        }
    }

    const uint16_t count_before_sep = count;

    if (chat->num_own_relays > 0) {
        for (uint16_t i = 0; i < chat->num_own_relays; ++i) {
            GC_SavedPeerInfo own_relay = {{0}};
            memcpy(own_relay.public_key, chat->self_public_key.enc, ENC_PUBLIC_KEY_SIZE);
            own_relay.tcp_relay = chat->own_relays[i];

            if (!pack_gc_saved_peer(chat->log, &own_relay, data, length, &packed_len, &count, false)) {
                return -1;
            }
        }
    } else if (has_never_met && count + 1 < GC_MAX_SAVED_PEERS) {
        // Without own relays, write a self-keyed sentinel with an unset relay so unpacking
        // still distinguishes never-met peers from met ones (and older versions ignore it).
        GC_SavedPeerInfo sentinel = {{0}};
        memcpy(sentinel.public_key, chat->self_public_key.enc, ENC_PUBLIC_KEY_SIZE);

        if (!pack_gc_saved_peer(chat->log, &sentinel, data, length, &packed_len, &count, true)) {
            return -1;
        }
    }

    if (count > count_before_sep) {
        for (uint16_t i = 0; i < GC_MAX_SAVED_PEERS && count < GC_MAX_SAVED_PEERS; ++i) {
            const GC_SavedPeerInfo *saved_peer = &chat->saved_peers[i];

            if (saved_peer->never_met && !pack_gc_saved_peer(chat->log, saved_peer, data, length, &packed_len, &count, false)) {
                return -1;
            }
        }
    }

    if (processed != nullptr) {
        *processed = packed_len;
    }

    return count;
}

int unpack_gc_saved_peers(GC_Chat *chat, const uint8_t *data, uint16_t length)
{
    uint16_t count = 0;
    uint16_t unpacked_len = 0;
    bool seen_self = false;

    for (size_t i = 0; unpacked_len < length && i < GC_MAX_SAVED_PEERS; ++i) {
        GC_SavedPeerInfo *saved_peer = &chat->saved_peers[i];

        const int ipp_len = unpack_ip_port(&saved_peer->ip_port, data + unpacked_len, length - unpacked_len);

        if (ipp_len > 0) {
            unpacked_len += ipp_len;
        }

        if (unpacked_len > length) {
            return -1;
        }

        uint16_t tcp_len_processed = 0;
        const int tcp_len = unpack_nodes(&saved_peer->tcp_relay, 1, &tcp_len_processed, data + unpacked_len,
                                         length - unpacked_len, true);

        if (tcp_len == 1 && tcp_len_processed > 0) {
            unpacked_len += tcp_len_processed;
        } else if (ipp_len <= 0) {
            LOGGER_WARNING(chat->log, "Failed to unpack saved peer: Invalid connection info.");
            return -1;
        }

        if (unpacked_len + ENC_PUBLIC_KEY_SIZE > length) {
            return -1;
        }

        if (tcp_len > 0 || ipp_len > 0) {
            memcpy(saved_peer->public_key, data + unpacked_len, ENC_PUBLIC_KEY_SIZE);
            unpacked_len += ENC_PUBLIC_KEY_SIZE;
            ++count;
        } else {
            LOGGER_ERROR(chat->log, "Unpacked peer with bad connection info");
            return -1;
        }

        if (pk_equal(saved_peer->public_key, chat->self_public_key.enc)) {
            seen_self = true;

            if (ipport_isset(&saved_peer->tcp_relay.ip_port) && chat->num_own_relays < NUM_ONION_TCP_CONNECTIONS) {
                chat->own_relays[chat->num_own_relays] = saved_peer->tcp_relay;
                ++chat->num_own_relays;
            }

            *saved_peer = (GC_SavedPeerInfo) {
                {
                    0
                }
            };
        } else {
            // Peers that we never met come after our own relays (or the self sentinel).
            saved_peer->never_met = seen_self;

            if (seen_self) {
                ++chat->never_met_seq;
                saved_peer->never_met_order = chat->never_met_seq;
            }
        }
    }

    return count;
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
    return chat->signed_state.password_length != chat->shared_state.password_length
           || sodium_memcmp(chat->signed_state.password, chat->shared_state.password, chat->shared_state.password_length) != 0;
}

/** Returns true if `password` matches the current group password. */
static bool validate_password(const GC_Chat *_Nonnull chat, const uint8_t password[_Nonnull MAX_GC_PASSWORD_SIZE], uint16_t length)
{
    if (length > MAX_GC_PASSWORD_SIZE) {
        return false;
    }

    if (length != chat->shared_state.password_length) {
        return false;
    }

    return sodium_memcmp(chat->shared_state.password, password, length) == 0;
}

/** Returns true if `data` starts with the length and bytes of the current group password. */
static bool unpack_validate_password(const GC_Chat *_Nonnull chat, const uint8_t *_Nullable data, uint16_t length)
{
    if (data == nullptr || length < sizeof(uint16_t) + MAX_GC_PASSWORD_SIZE) {
        return false;
    }

    uint16_t password_length;
    net_unpack_u16(data, &password_length);

    return validate_password(chat, data + sizeof(uint16_t), password_length);
}

/** @brief Returns the chat object that contains a peer with a public key equal to `id`.
 *
 * `id` must be at least ENC_PUBLIC_KEY_SIZE bytes in length.
 */
static GC_Chat *_Nullable get_chat_by_id(const GC_Session *_Nonnull c, const uint8_t *_Nonnull id)
{
    if (c == nullptr) {
        return nullptr;
    }

    for (uint32_t i = 0; i < c->num_chats; ++i) {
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
uint32_t gc_get_pk_jenkins_hash(const uint8_t *public_key)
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
        const GC_Connection *gconn = get_gc_connection(chat, i);

        assert(gconn != nullptr);

        if (gconn->confirmed) {
            sum += gconn->public_key_hash;
        }
    }

    chat->peers_checksum = sum;
}

/** Returns a checksum of the topic currently set in `topic_info`. */
static uint16_t get_gc_topic_checksum(const GC_TopicInfo *_Nonnull topic_info)
{
    return data_checksum(topic_info->topic, topic_info->length);
}

int get_peer_number_of_enc_pk(const GC_Chat *chat, const uint8_t *public_enc_key, bool confirmed)
{
    for (uint32_t i = 0; i < chat->num_peers; ++i) {
        const GC_Connection *gconn = get_gc_connection(chat, i);

        assert(gconn != nullptr);

        if (gconn->pending_delete) {
            continue;
        }

        if (confirmed && !gconn->confirmed) {
            continue;
        }

        if (memcmp(gconn->addr.public_key.enc, public_enc_key, ENC_PUBLIC_KEY_SIZE) == 0) {
            return i;
        }
    }

    return -1;
}

/** @brief Check if peer associated with `public_sig_key` is in peer list.
 *
 * Returns the peer number if peer is in the peer list.
 * Returns -1 if peer is not in the peer list.
 */
static int get_peer_number_of_sig_pk(const GC_Chat *_Nonnull chat, const uint8_t *_Nonnull public_sig_key)
{
    for (uint32_t i = 0; i < chat->num_peers; ++i) {
        const GC_Connection *gconn = get_gc_connection(chat, i);

        assert(gconn != nullptr);

        if (memcmp(get_sig_pk(&gconn->addr.public_key), public_sig_key, SIG_PUBLIC_KEY_SIZE) == 0) {
            return i;
        }
    }

    return -1;
}

static bool gc_get_enc_pk_from_sig_pk(const GC_Chat *_Nonnull chat, uint8_t *_Nonnull public_key, const uint8_t *_Nonnull public_sig_key)
{
    for (uint32_t i = 0; i < chat->num_peers; ++i) {
        const GC_Connection *gconn = get_gc_connection(chat, i);

        assert(gconn != nullptr);

        const Extended_Public_Key *full_pk = &gconn->addr.public_key;

        if (memcmp(public_sig_key, get_sig_pk(full_pk), SIG_PUBLIC_KEY_SIZE) == 0) {
            memcpy(public_key, get_enc_key(full_pk), ENC_PUBLIC_KEY_SIZE);
            return true;
        }
    }

    return false;
}

static GC_Connection *_Nullable random_gc_connection(const GC_Chat *_Nonnull chat)
{
    if (chat->num_peers <= 1) {
        return nullptr;
    }

    const uint32_t base = random_range_u32(chat->rng, chat->num_peers - 1);

    for (uint32_t i = 0; i < chat->num_peers - 1; ++i) {
        const uint32_t index = 1 + (base + i) % (chat->num_peers - 1);
        GC_Connection *rand_gconn = get_gc_connection(chat, index);

        if (rand_gconn == nullptr) {
            return nullptr;
        }

        if (!rand_gconn->pending_delete && rand_gconn->confirmed) {
            return rand_gconn;
        }
    }

    return nullptr;
}

/** @brief Returns the peer number associated with peer_id.
 * Returns -1 if peer_id is invalid.
 */
static int get_peer_number_of_peer_id(const GC_Chat *_Nonnull chat, GC_Peer_Id peer_id)
{
    for (uint32_t i = 0; i < chat->num_peers; ++i) {
        if (chat->peers[i].peer_id.value == peer_id.value) {
            return i;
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
    for (uint32_t i = 0; i < UINT32_MAX - 1; ++i) {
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
static bool set_gc_password_local(GC_Chat *_Nonnull chat, const uint8_t *_Nullable passwd, uint16_t length)
{
    if (length > MAX_GC_PASSWORD_SIZE) {
        return false;
    }

    // Clear the rest of the old password. The founder signs the whole buffer, but we only save the new one.
    crypto_memzero(chat->shared_state.password, MAX_GC_PASSWORD_SIZE);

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
static bool expand_chat_id(Extended_Public_Key *_Nonnull dest, const uint8_t *_Nonnull chat_id)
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
        addr->tcp_relay = (Node_format) {
            0
        };
    }

    addr->ip_port = gconn->addr.ip_port;
    addr->never_met = !gconn->confirmed;
    addr->never_met_order = 0;
    addr->never_met_tries = 0;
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
static int saved_peer_index(const GC_Chat *_Nonnull chat, const uint8_t *_Nonnull public_key)
{
    for (uint16_t i = 0; i < GC_MAX_SAVED_PEERS; ++i) {
        const GC_SavedPeerInfo *saved_peer = &chat->saved_peers[i];

        if (memcmp(saved_peer->public_key, public_key, ENC_PUBLIC_KEY_SIZE) == 0) {
            return i;
        }
    }

    return -1;
}

/** @brief Removes entry containing `public_key` from the saved peers list. */
static void saved_peers_remove_entry(GC_Chat *_Nonnull chat, const uint8_t *_Nonnull public_key)
{
    const int idx = saved_peer_index(chat, public_key);

    if (idx < 0) {
        return;
    }

    chat->saved_peers[idx] = (GC_SavedPeerInfo) {
        0
    };
}

/** @brief Removes any entries containing `public_key` from the timeout list. */
static void timeout_list_remove_entry(GC_Chat *_Nonnull chat, const uint8_t public_key[_Nonnull ENC_PUBLIC_KEY_SIZE])
{
    for (size_t i = 0; i < MAX_GC_SAVED_TIMEOUTS; ++i) {
        if (chat->timeout_list[i].last_seen != 0
                && pk_equal(chat->timeout_list[i].addr.public_key, public_key)) {
            chat->timeout_list[i] = (GC_TimedOutPeer) {
                {{
                        0
                    }
                }
            };
        }
    }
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
static int saved_peers_get_new_index(const GC_Chat *_Nonnull chat, const uint8_t *_Nullable public_key)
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
            return i;
        }
    }

    // now look for entries with offline peers
    for (int i = GC_MAX_SAVED_PEERS - 1; i >= 0; --i) {
        const GC_SavedPeerInfo *saved_peer = &chat->saved_peers[i];

        const int peernumber = get_peer_number_of_enc_pk(chat, saved_peer->public_key, true);

        if (peernumber < 0) {
            return i;
        }
    }

    return -1;
}

/** @brief Attempts to add `gconn` to the saved peer list.
 *
 * If an entry already exists it will be updated.
 *
 * Older peers will only be overwritten if the peer is no longer
 * present in the chat. This gives priority to more stable connections.
 *
 * This function should be called every time a new peer joins the group.
 */
static void add_gc_saved_peers(GC_Chat *_Nonnull chat, const GC_Connection *_Nonnull gconn)
{
    const int idx = saved_peers_get_new_index(chat, gconn->addr.public_key.enc);

    if (idx == -1) {
        return;
    }

    memmove(&chat->saved_peers[1], &chat->saved_peers[0], idx * sizeof(GC_SavedPeerInfo));
    copy_gc_saved_peer(chat->rng, gconn, &chat->saved_peers[0]);
}

/** @brief Saves a peer that another member told us about.
 *
 * If it's offline, we try to connect to it later. When all never-met slots are
 * full, the entry with the most failed attempts (oldest on a tie) is replaced so
 * online, dead or forged peers cannot permanently block new ones.
 */
static void add_gc_peer_never_met(GC_Chat *_Nonnull chat, const GC_Connection *_Nonnull gconn)
{
    const int known_idx = saved_peer_index(chat, gconn->addr.public_key.enc);

    if (known_idx != -1) {
        if (chat->saved_peers[known_idx].never_met) {
            const uint64_t never_met_order = chat->saved_peers[known_idx].never_met_order;
            const uint16_t never_met_tries = chat->saved_peers[known_idx].never_met_tries;
            copy_gc_saved_peer(chat->rng, gconn, &chat->saved_peers[known_idx]);
            chat->saved_peers[known_idx].never_met_order = never_met_order;
            chat->saved_peers[known_idx].never_met_tries = never_met_tries;
        }

        return;
    }

    int free_idx = -1;
    int evict_idx = -1;
    uint16_t num_never_met = 0;

    for (uint16_t i = 0; i < GC_MAX_SAVED_PEERS; ++i) {
        const GC_SavedPeerInfo *peer = &chat->saved_peers[i];

        if (!saved_peer_is_valid(peer)) {
            free_idx = i;
        } else if (peer->never_met) {
            ++num_never_met;

            if (evict_idx == -1
                    || peer->never_met_tries > chat->saved_peers[evict_idx].never_met_tries
                    || (peer->never_met_tries == chat->saved_peers[evict_idx].never_met_tries
                        && peer->never_met_order < chat->saved_peers[evict_idx].never_met_order)) {
                evict_idx = i;
            }
        }
    }

    int target_idx = -1;

    if (free_idx != -1 && num_never_met < GC_MAX_SAVED_PEERS_NEVER_MET) {
        target_idx = free_idx;
    } else if (evict_idx != -1) {
        target_idx = evict_idx;
    }

    if (target_idx != -1) {
        copy_gc_saved_peer(chat->rng, gconn, &chat->saved_peers[target_idx]);
        ++chat->never_met_seq;
        chat->saved_peers[target_idx].never_met_order = chat->never_met_seq;
    }
}

/** @brief Finds the first vacant spot in the saved peers list and fills it with a present
 * peer who isn't already in the list.
 *
 * This function should be called after a confirmed peer exits the group.
 */
static void refresh_gc_saved_peers(GC_Chat *_Nonnull chat)
{
    if (saved_peers_get_new_index(chat, nullptr) == -1) {
        return;
    }

    for (uint32_t i = 1; i < chat->num_peers; ++i) {
        const GC_Connection *gconn = get_gc_connection(chat, i);

        if (gconn == nullptr || !gconn->confirmed) {
            continue;
        }

        if (saved_peer_index(chat, gconn->addr.public_key.enc) == -1) {
            add_gc_saved_peers(chat, gconn);
            return;
        }
    }
}

/** Returns the number of confirmed peers in peerlist. */
static uint16_t get_gc_confirmed_numpeers(const GC_Chat *_Nonnull chat)
{
    uint16_t count = 0;

    for (uint32_t i = 0; i < chat->num_peers; ++i) {
        const GC_Connection *gconn = get_gc_connection(chat, i);

        assert(gconn != nullptr);

        if (gconn->confirmed) {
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

static bool sign_gc_shared_state(GC_Chat *_Nonnull chat);
static bool broadcast_gc_mod_list(const GC_Chat *_Nonnull chat);
static bool broadcast_gc_shared_state(const GC_Chat *_Nonnull chat);
static bool update_gc_sanctions_list(GC_Chat *_Nonnull chat, const uint8_t *_Nonnull public_sig_key);
static bool update_gc_topic(GC_Chat *_Nonnull chat, const uint8_t *_Nonnull public_sig_key);
static bool send_gc_set_observer(const GC_Chat *_Nonnull chat, const Extended_Public_Key *_Nonnull target_ext_pk, const uint8_t *_Nonnull sanction_data, uint16_t length, bool add_obs);

/** Returns true if peer designated by `peer_number` is in the sanctions list as an observer. */
static bool peer_is_observer(const GC_Chat *_Nonnull chat, int peer_number)
{
    const GC_Connection *gconn = get_gc_connection(chat, peer_number);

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

    const GC_Connection *gconn = get_gc_connection(chat, peer_number);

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
    const GC_Connection *gconn = get_gc_connection(chat, peer_number);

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
static void update_gc_peer_roles(GC_Chat *_Nonnull chat)
{
    chat->roles_checksum = 0;

    for (uint32_t i = 0; i < chat->num_peers; ++i) {
        const GC_Connection *gconn = get_gc_connection(chat, i);

        if (gconn == nullptr) {
            continue;
        }

        if (!gconn->confirmed) {
            continue;
        }

        const uint8_t first_byte = gconn->addr.public_key.enc[0];
        const bool is_founder = peer_is_founder(chat, i)
                                && (!peer_number_is_self(i) || chat_has_valid_chat_secret_key(chat));

        if (is_founder) {
            chat->peers[i].role = GR_FOUNDER;
            chat->roles_checksum += GR_FOUNDER + first_byte;
            continue;
        }

        const bool is_observer  = peer_is_observer(chat, i);
        const bool is_moderator = peer_is_moderator(chat, i);
        const bool is_user = !(is_founder || is_moderator || is_observer);

        if (is_user) {
            chat->peers[i].role = GR_USER;
            chat->roles_checksum += GR_USER + first_byte;
            continue;
        }

        if (is_moderator) {
            chat->peers[i].role = GR_MODERATOR;
            chat->roles_checksum += GR_MODERATOR + first_byte;
            continue;
        }

        if (is_observer) {
            chat->peers[i].role = GR_OBSERVER;
            chat->roles_checksum += GR_OBSERVER + first_byte;
            continue;
        }
    }

    // New peers don't accept the topic of an observer.
    if (self_gc_is_founder(chat) && topic_is_by_observer(chat)
            && gc_set_topic(chat, chat->topic_info.topic, chat->topic_info.length) != 0) {
        LOGGER_WARNING(chat->log, "Failed to sign the topic of an observer");
    }
}

/** @brief Removes the first found offline mod from the mod list.
 *
 * Broadcasts the shared state and moderator list on success, as well as the updated
 * sanctions list if necessary.
 *
 * TODO(Jfreegman): Make this smarter in who to remove (e.g. the mod who hasn't been seen online in the longest time)
 *
 * Returns false on failure.
 */
static bool prune_gc_mod_list(GC_Chat *_Nonnull chat)
{
    if (chat->moderation.num_mods == 0) {
        return true;
    }

    uint8_t public_sig_key[SIG_PUBLIC_KEY_SIZE];
    bool pruned_mod = false;

    for (uint16_t i = 0; i < chat->moderation.num_mods; ++i) {
        if (get_peer_number_of_sig_pk(chat, chat->moderation.mods[i].public_sig_key) == -1) {
            memcpy(public_sig_key, chat->moderation.mods[i].public_sig_key, SIG_PUBLIC_KEY_SIZE);

            if (!mod_list_remove_index(&chat->moderation, i)) {
                continue;
            }

            pruned_mod = true;
            break;
        }
    }

    return pruned_mod
           && mod_list_make_hash(&chat->moderation, chat->shared_state.mod_list_hash)
           && sign_gc_shared_state(chat)
           && broadcast_gc_shared_state(chat)
           && broadcast_gc_mod_list(chat)
           && update_gc_sanctions_list(chat, public_sig_key)
           && update_gc_topic(chat, public_sig_key);
}

static bool prune_gc_sanctions_list_inner(GC_Chat *_Nonnull chat, const Mod_Sanction *_Nonnull sanction, const Extended_Public_Key *_Nonnull target_ext_pk)
{
    if (!sanctions_list_remove_observer(&chat->moderation, sanction->target_public_enc_key, nullptr)) {
        LOGGER_WARNING(chat->log, "Failed to remove entry from observer list");
        return false;
    }

    uint8_t data[MOD_SANCTIONS_CREDS_SIZE];
    const uint16_t length = sanctions_creds_pack(&chat->moderation.sanctions_creds, data);

    if (length != MOD_SANCTIONS_CREDS_SIZE) {
        LOGGER_ERROR(chat->log, "Failed to pack credentials (invalid length: %u)", length);
        return false;
    }

    if (!send_gc_set_observer(chat, target_ext_pk, data, length, false)) {
        LOGGER_WARNING(chat->log, "Failed to broadcast set observer");
        return false;
    }

    return true;
}

/** @brief Removes the first found offline sanctioned peer from the sanctions list and sends the
 * event to the rest of the group.
 *
 * @retval false on failure or if no presently sanctioned peer is offline.
 */
static bool prune_gc_sanctions_list(GC_Chat *_Nonnull chat)
{
    if (chat->moderation.num_sanctions == 0) {
        return true;
    }

    for (uint16_t i = 0; i < chat->moderation.num_sanctions; ++i) {
        const int peer_number = get_peer_number_of_enc_pk(chat, chat->moderation.sanctions[i].target_public_enc_key, true);

        if (peer_number == -1) {
            const Mod_Sanction *sanction = &chat->moderation.sanctions[i];
            Extended_Public_Key target_ext_pk;
            memcpy(target_ext_pk.enc, sanction->target_public_enc_key, ENC_PUBLIC_KEY_SIZE);
            memcpy(target_ext_pk.sig, sanction->setter_public_sig_key, SIG_PUBLIC_KEY_SIZE);
            return prune_gc_sanctions_list_inner(chat, sanction, &target_ext_pk);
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
static int pack_gc_peer(uint8_t *_Nonnull data, uint16_t length, const GC_Peer *_Nonnull peer)
{
    if (PACKED_GC_PEER_SIZE > length) {
        return -1;
    }

    uint32_t packed_len = 0;

    net_pack_u16(data + packed_len, peer->nick_length);
    packed_len += sizeof(uint16_t);
    memcpy(data + packed_len, peer->nick, MAX_GC_NICK_SIZE);
    packed_len += MAX_GC_NICK_SIZE;
    memcpy(data + packed_len, &peer->status, sizeof(uint8_t));
    packed_len += sizeof(uint8_t);

    return packed_len;
}

/** @brief Unpacks peer info of size length into peer.
 *
 * Returns the length of processed data on success.
 * Returns -1 on failure.
 */
static int unpack_gc_peer(GC_Peer *_Nonnull peer, const uint8_t *_Nonnull data, uint16_t length)
{
    if (PACKED_GC_PEER_SIZE > length) {
        return -1;
    }

    uint16_t len_processed = 0;

    net_unpack_u16(data + len_processed, &peer->nick_length);
    len_processed += sizeof(uint16_t);
    peer->nick_length = min_u16(MAX_GC_NICK_SIZE, peer->nick_length);
    memcpy(peer->nick, data + len_processed, MAX_GC_NICK_SIZE);
    len_processed += MAX_GC_NICK_SIZE;
    memcpy(&peer->status, data + len_processed, sizeof(uint8_t));
    len_processed += sizeof(uint8_t);

    return len_processed;
}

/** @brief Packs shared_state into data.
 *
 * @param data must have room for at least GC_PACKED_SHARED_STATE_SIZE bytes.
 *
 * Returns packed data length.
 */
static uint16_t pack_gc_shared_state(uint8_t *_Nonnull data, uint16_t length, const GC_SharedState *_Nonnull shared_state)
{
    if (length < GC_PACKED_SHARED_STATE_SIZE) {
        return 0;
    }

    const uint8_t privacy_state = shared_state->privacy_state;
    const uint8_t voice_state = shared_state->voice_state;

    uint16_t packed_len = 0;

    // version is always first
    net_pack_u32(data + packed_len, shared_state->version);
    packed_len += sizeof(uint32_t);

    memcpy(data + packed_len, shared_state->founder_public_key.enc, ENC_PUBLIC_KEY_SIZE);
    packed_len += ENC_PUBLIC_KEY_SIZE;
    memcpy(data + packed_len, shared_state->founder_public_key.sig, SIG_PUBLIC_KEY_SIZE);
    packed_len += SIG_PUBLIC_KEY_SIZE;
    net_pack_u16(data + packed_len, shared_state->maxpeers);
    packed_len += sizeof(uint16_t);
    net_pack_u16(data + packed_len, shared_state->group_name_len);
    packed_len += sizeof(uint16_t);
    memcpy(data + packed_len, shared_state->group_name, MAX_GC_GROUP_NAME_SIZE);
    packed_len += MAX_GC_GROUP_NAME_SIZE;
    memcpy(data + packed_len, &privacy_state, sizeof(uint8_t));
    packed_len += sizeof(uint8_t);
    net_pack_u16(data + packed_len, shared_state->password_length);
    packed_len += sizeof(uint16_t);
    memcpy(data + packed_len, shared_state->password, MAX_GC_PASSWORD_SIZE);
    packed_len += MAX_GC_PASSWORD_SIZE;
    memcpy(data + packed_len, shared_state->mod_list_hash, MOD_MODERATION_HASH_SIZE);
    packed_len += MOD_MODERATION_HASH_SIZE;
    net_pack_u32(data + packed_len, shared_state->topic_lock);
    packed_len += sizeof(uint32_t);
    memcpy(data + packed_len, &voice_state, sizeof(uint8_t));
    packed_len += sizeof(uint8_t);

    return packed_len;
}

/** @brief Unpacks shared state data into shared_state.
 *
 * @param data must contain at least GC_PACKED_SHARED_STATE_SIZE bytes.
 *
 * Returns the length of processed data.
 */
static uint16_t unpack_gc_shared_state(GC_SharedState *_Nonnull shared_state, const uint8_t *_Nonnull data, uint16_t length)
{
    if (length < GC_PACKED_SHARED_STATE_SIZE) {
        return 0;
    }

    uint16_t len_processed = 0;

    // version is always first
    net_unpack_u32(data + len_processed, &shared_state->version);
    len_processed += sizeof(uint32_t);

    memcpy(shared_state->founder_public_key.enc, data + len_processed, ENC_PUBLIC_KEY_SIZE);
    len_processed += ENC_PUBLIC_KEY_SIZE;
    memcpy(shared_state->founder_public_key.sig, data + len_processed, SIG_PUBLIC_KEY_SIZE);
    len_processed += SIG_PUBLIC_KEY_SIZE;
    net_unpack_u16(data + len_processed, &shared_state->maxpeers);
    len_processed += sizeof(uint16_t);
    net_unpack_u16(data + len_processed, &shared_state->group_name_len);
    shared_state->group_name_len = min_u16(shared_state->group_name_len, MAX_GC_GROUP_NAME_SIZE);
    len_processed += sizeof(uint16_t);
    memcpy(shared_state->group_name, data + len_processed, MAX_GC_GROUP_NAME_SIZE);
    len_processed += MAX_GC_GROUP_NAME_SIZE;

    uint8_t privacy_state;
    memcpy(&privacy_state, data + len_processed, sizeof(uint8_t));
    len_processed += sizeof(uint8_t);

    uint16_t password_length;
    net_unpack_u16(data + len_processed, &password_length);
    len_processed += sizeof(uint16_t);

    if (password_length > MAX_GC_PASSWORD_SIZE) {
        return 0;
    }

    shared_state->password_length = password_length;
    memcpy(shared_state->password, data + len_processed, MAX_GC_PASSWORD_SIZE);
    len_processed += MAX_GC_PASSWORD_SIZE;
    memcpy(shared_state->mod_list_hash, data + len_processed, MOD_MODERATION_HASH_SIZE);
    len_processed += MOD_MODERATION_HASH_SIZE;
    net_unpack_u32(data + len_processed, &shared_state->topic_lock);
    len_processed += sizeof(uint32_t);

    uint8_t voice_state;
    memcpy(&voice_state, data + len_processed, sizeof(uint8_t));
    len_processed += sizeof(uint8_t);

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
static uint16_t pack_gc_topic_info(uint8_t *_Nonnull data, uint16_t length, const GC_TopicInfo *_Nonnull topic_info)
{
    const uint16_t topic_length = topic_info->length;

    if (length < topic_length + GC_MIN_PACKED_TOPIC_INFO_SIZE) {
        return 0;
    }

    uint16_t packed_len = 0;

    net_pack_u32(data + packed_len, topic_info->version);
    packed_len += sizeof(uint32_t);
    net_pack_u16(data + packed_len, topic_info->checksum);
    packed_len += sizeof(uint16_t);
    net_pack_u16(data + packed_len, topic_length);
    packed_len += sizeof(uint16_t);
    memcpy(data + packed_len, topic_info->topic, topic_length);
    packed_len += topic_length;
    memcpy(data + packed_len, topic_info->public_sig_key, SIG_PUBLIC_KEY_SIZE);
    packed_len += SIG_PUBLIC_KEY_SIZE;

    return packed_len;
}

/** @brief Unpacks topic info into `topic_info`.
 *
 * Returns -1 on failure.
 * Returns the length of the processed data on success.
 */
static int unpack_gc_topic_info(GC_TopicInfo *_Nonnull topic_info, const uint8_t *_Nonnull data, uint16_t length)
{
    if (length < sizeof(uint16_t) + sizeof(uint16_t) + sizeof(uint32_t)) {
        return -1;
    }

    uint16_t len_processed = 0;

    net_unpack_u32(data + len_processed, &topic_info->version);
    len_processed += sizeof(uint32_t);
    net_unpack_u16(data + len_processed, &topic_info->checksum);
    len_processed += sizeof(uint16_t);
    uint16_t topic_len;
    net_unpack_u16(data + len_processed, &topic_len);
    len_processed += sizeof(uint16_t);

    if (topic_len > MAX_GC_TOPIC_SIZE) {
        return -1;
    }

    if (length - len_processed < topic_len + SIG_PUBLIC_KEY_SIZE) {
        return -1;
    }

    topic_info->length = topic_len;

    if (topic_len > 0) {
        memcpy(topic_info->topic, data + len_processed, topic_len);
        len_processed += topic_len;
    }

    memcpy(topic_info->public_sig_key, data + len_processed, SIG_PUBLIC_KEY_SIZE);
    len_processed += SIG_PUBLIC_KEY_SIZE;

    return len_processed;
}

/** @brief Creates a shared state packet and puts it in data.
 * Packet includes self pk hash, shared state signature, and packed shared state info.
 * data must have room for at least GC_SHARED_STATE_ENC_PACKET_SIZE bytes.
 *
 * Returns packet length on success.
 * Returns -1 on failure.
 */
static int make_gc_shared_state_packet(const GC_Chat *_Nonnull chat, uint8_t *_Nonnull data, uint16_t length)
{
    if (length < GC_SHARED_STATE_ENC_PACKET_SIZE) {
        return -1;
    }

    memcpy(data, chat->shared_state_sig, SIGNATURE_SIZE);
    const uint16_t header_len = SIGNATURE_SIZE;

    const uint16_t packed_len = pack_gc_shared_state(data + header_len, length - header_len, &chat->signed_state);

    if (packed_len != GC_PACKED_SHARED_STATE_SIZE) {
        return -1;
    }

    return header_len + packed_len;
}

/** @brief Return true if the shared state has a valid signature. */
static bool shared_state_sig_is_valid(const GC_Chat *_Nonnull chat)
{
    uint8_t packet[GC_SHARED_STATE_ENC_PACKET_SIZE];

    return make_gc_shared_state_packet(chat, packet, sizeof(packet)) == GC_SHARED_STATE_ENC_PACKET_SIZE
           && crypto_sign_verify_detached(packet, packet + SIGNATURE_SIZE, GC_PACKED_SHARED_STATE_SIZE,
                                          get_sig_pk(&chat->chat_public_key)) == 0;
}

/** @brief Creates a signature for the group's shared state in packed form.
 *
 * This function only works for the Founder.
 *
 * Returns true on success and increments the shared state version.
 */
static bool sign_gc_shared_state(GC_Chat *chat)
{
    if (!self_gc_is_founder(chat) || !chat_has_valid_chat_secret_key(chat)) {
        LOGGER_ERROR(chat->log, "Failed to sign shared state (invalid permission)");
        return false;
    }

    if (chat->shared_state.version != UINT32_MAX) {
        /* improbable, but an overflow would break everything */
        set_gc_shared_state_version(chat, chat->shared_state.version + 1);
    } else {
        LOGGER_WARNING(chat->log, "Shared state version wraparound");
    }

    uint8_t shared_state[GC_PACKED_SHARED_STATE_SIZE];
    const uint16_t packed_len = pack_gc_shared_state(shared_state, sizeof(shared_state), &chat->shared_state);

    if (packed_len != GC_PACKED_SHARED_STATE_SIZE) {
        set_gc_shared_state_version(chat, chat->shared_state.version - 1);
        LOGGER_ERROR(chat->log, "Failed to pack shared state");
        return false;
    }

    const int ret = crypto_sign_detached(chat->shared_state_sig, nullptr, shared_state, packed_len,
                                         get_sig_sk(&chat->secrets->chat_secret_key));

    if (ret != 0) {
        set_gc_shared_state_version(chat, chat->shared_state.version - 1);
        LOGGER_ERROR(chat->log, "Failed to sign shared state (%d)", ret);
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
static int decrypt_group_packet(const Memory *_Nonnull mem, GC_Connection *_Nonnull gconn, const uint8_t packet[_Nonnull], uint16_t length, uint8_t *_Nonnull plain)
{
    GC_Session_Keys *const keys = gconn->session_keys;
    const uint8_t *const encrypted = packet + CRYPTO_NONCE_SIZE;
    const uint16_t encrypted_len = length - CRYPTO_NONCE_SIZE;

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

/** @brief Decrypts data using the shared key associated with `gconn`.
 *
 * The packet payload should begin with a nonce.
 *
 * @param message_id should be set to NULL for lossy packets.
 * @param started_next_session if non-null, set to true if this packet started the next session.
 *
 * Returns length of the plaintext data on success.
 * Return -1 if encrypted payload length is invalid.
 * Return -2 on decryption failure.
 * Return -3 if plaintext payload length is invalid.
 */
static int group_packet_unwrap(const Logger *_Nonnull log, const Memory *_Nonnull mem, GC_Connection *_Nonnull gconn, uint8_t *_Nonnull data, uint64_t *_Nullable message_id,
                               uint8_t *_Nonnull packet_type, const uint8_t packet[_Nonnull], uint16_t length, bool *_Nullable started_next_session)
{
    assert(data != nullptr);
    assert(packet != nullptr);

    if (started_next_session != nullptr) {
        *started_next_session = false;
    }

    if (length <= CRYPTO_NONCE_SIZE) {
        LOGGER_FATAL(log, "Invalid packet length: %u", length);
        return -1;
    }

    // Anyone can encrypt with an all-zero key.
    if (!gconn->has_shared_key) {
        return -2;
    }

    uint8_t *plain = (uint8_t *)mem_balloc(mem, length);

    if (plain == nullptr) {
        LOGGER_ERROR(log, "Failed to allocate memory for plain data buffer");
        return -1;
    }

    bool used_next_session = false;
    int plain_len = decrypt_group_packet(mem, gconn, packet, length, plain);

    // A session always starts with a lossless GP_HS_RESPONSE_ACK (message_id == 2).
    if (plain_len < 0 && gconn->has_next_session && message_id != nullptr) {
        plain_len = decrypt_data_symmetric(mem, gconn->session_keys->next_shared_key, packet,
                                           packet + CRYPTO_NONCE_SIZE, length - CRYPTO_NONCE_SIZE, plain);
        used_next_session = plain_len > 0;
    }

    if (plain_len <= 0) {
        mem_delete(mem, plain);
        return plain_len == 0 ? -3 : -2;
    }

    /* The packet type, and the message id of a lossless packet. */
    const int header_len = message_id != nullptr ? 1 + GC_MESSAGE_ID_BYTES : 1;

    if (plain_len < header_len) {
        mem_delete(mem, plain);
        return -3;
    }

    /* remove padding */
    const uint8_t *real_plain = plain;

    while (real_plain[0] == 0) {
        ++real_plain;
        --plain_len;

        if (plain_len < header_len) {
            mem_delete(mem, plain);
            return -3;
        }
    }

    const uint8_t unpacked_type = real_plain[0];
    uint64_t unpacked_id = 0;

    if (message_id != nullptr) {
        net_unpack_u64(real_plain + sizeof(uint8_t), &unpacked_id);
    }

    if (used_next_session) {
        if (unpacked_type != GP_HS_RESPONSE_ACK || unpacked_id != 2) {
            mem_delete(mem, plain);
            return -2;
        }

        gcc_start_next_session(mem, gconn);

        if (started_next_session != nullptr) {
            *started_next_session = true;
        }
    }

    *packet_type = unpacked_type;

    if (message_id != nullptr) {
        *message_id = unpacked_id;
    }

    plain_len -= header_len;
    memcpy(data, real_plain + header_len, plain_len);

    mem_delete(mem, plain);

    return plain_len;
}

int group_packet_wrap(
    const Logger *log, const Memory *mem, const Random *rng, const uint8_t *self_pk, const uint8_t shared_key[CRYPTO_SHARED_KEY_SIZE], uint8_t *packet,
    uint16_t packet_size, const uint8_t *data, uint16_t length, uint64_t message_id,
    uint8_t gp_packet_type, Net_Packet_Type net_packet_type)
{
    const uint16_t max_packet_size = group_packet_max_packet_size(net_packet_type);
    const uint16_t padding_len = group_packet_padding_length(length, max_packet_size);
    const uint16_t enc_header_len = net_packet_type == NET_PACKET_GC_LOSSLESS ? 1 + GC_MESSAGE_ID_BYTES : 1;
    const uint32_t min_packet_size = length + padding_len + enc_header_len + CRYPTO_MAC_SIZE + 1 + ENC_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE;

    if (min_packet_size > packet_size) {
        LOGGER_ERROR(log, "Invalid packet buffer size: %u", packet_size);
        return -1;
    }

    if (length > max_packet_size) {
        LOGGER_ERROR(log, "Packet payload size (%u) exceeds maximum (%u)", length, max_packet_size);
        return -1;
    }

    uint8_t *plain = (uint8_t *)mem_balloc(mem, packet_size);

    if (plain == nullptr) {
        return -1;
    }

    assert(padding_len < packet_size);

    memzero(plain, padding_len);

    plain[padding_len] = gp_packet_type;

    if (net_packet_type == NET_PACKET_GC_LOSSLESS) {
        net_pack_u64(plain + padding_len + sizeof(uint8_t), message_id);
    }

    if (length > 0 && data != nullptr) {
        memcpy(plain + padding_len + enc_header_len, data, length);
    }

    uint8_t nonce[CRYPTO_NONCE_SIZE];
    random_nonce(rng, nonce);

    const uint16_t plain_len = padding_len + enc_header_len + length;
    const uint16_t encrypt_buf_size = plain_len + CRYPTO_MAC_SIZE;

    uint8_t *encrypt = (uint8_t *)mem_balloc(mem, encrypt_buf_size);

    if (encrypt == nullptr) {
        mem_delete(mem, plain);
        return -2;
    }

    const int enc_len = encrypt_data_symmetric(mem, shared_key, nonce, plain, plain_len, encrypt);

    mem_delete(mem, plain);

    if (enc_len != encrypt_buf_size) {
        LOGGER_ERROR(log, "encryption failed. packet type: 0x%02x, enc_len: %d", gp_packet_type, enc_len);
        mem_delete(mem, encrypt);
        return -3;
    }

    packet[0] = net_packet_type;
    memcpy(packet + 1, self_pk, ENC_PUBLIC_KEY_SIZE);
    memcpy(packet + 1 + ENC_PUBLIC_KEY_SIZE, nonce, CRYPTO_NONCE_SIZE);
    memcpy(packet + 1 + ENC_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE, encrypt, enc_len);

    mem_delete(mem, encrypt);

    return 1 + ENC_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE + enc_len;
}

/** @brief Sends a lossy packet to peer_number in chat instance.
 *
 * Returns true on success.
 */
static bool send_lossy_group_packet(const GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn, const uint8_t *_Nonnull data, uint16_t length, uint8_t packet_type)
{
    assert(length <= MAX_GC_CUSTOM_LOSSY_PACKET_SIZE);

    if (!gconn->handshaked || gconn->pending_delete) {
        return false;
    }

    if (data == nullptr || length == 0) {
        return false;
    }

    const uint16_t packet_size = gc_get_wrapped_packet_size(length, NET_PACKET_GC_LOSSY);
    uint8_t *packet = (uint8_t *)mem_balloc(chat->mem, packet_size);

    if (packet == nullptr) {
        return false;
    }

    const int len = group_packet_wrap(
                        chat->log, chat->mem, chat->rng, chat->self_public_key.enc, gconn->session_keys->shared_key, packet,
                        packet_size, data, length, 0, packet_type, NET_PACKET_GC_LOSSY);

    if (len < 0) {
        LOGGER_ERROR(chat->log, "Failed to encrypt packet (type: 0x%02x, error: %d)", packet_type, len);
        mem_delete(chat->mem, packet);
        return false;
    }

    const bool ret = gcc_send_packet(chat, gconn, packet, (uint16_t)len);

    mem_delete(chat->mem, packet);

    return ret;
}

/** @brief Sends a lossless packet to peer_number in chat instance.
 *
 * Returns true on success.
 */
static bool send_lossless_group_packet(const GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn, const uint8_t *_Nullable data, uint16_t length,
                                       uint8_t packet_type)
{
    assert(length <= MAX_GC_PACKET_SIZE);
    if (!gconn->handshaked || gconn->pending_delete) {
        return false;
    }

    if (length > MAX_GC_PACKET_CHUNK_SIZE) {
        if (data == nullptr) {
            return false;
        }
        return gcc_send_lossless_packet_fragments(chat, gconn, data, length, packet_type);
    }

    return gcc_send_lossless_packet(chat, gconn, data, length, packet_type) == 0;
}

static bool gc_sync_request_limited(const GC_Chat *_Nonnull chat)
{
    return !mono_time_is_timeout(chat->mono_time, chat->last_sync_request, GC_SYNC_REQUEST_LIMIT);
}

/** @brief Sends a group sync request to peer.
 *
 * Returns true on success or if sync request timeout has not expired.
 */
static bool send_gc_sync_request(GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn, uint16_t sync_flags)
{
    if (gc_sync_request_limited(chat)) {
        return true;
    }

    chat->last_sync_request = mono_time_get(chat->mono_time);

    uint8_t data[(sizeof(uint16_t) * 2) + MAX_GC_PASSWORD_SIZE];
    uint16_t length = sizeof(uint16_t);

    net_pack_u16(data, sync_flags);

    if (chat_is_password_protected(chat)) {
        net_pack_u16(data + length, chat->shared_state.password_length);
        length += sizeof(uint16_t);

        memcpy(data + length, chat->shared_state.password, MAX_GC_PASSWORD_SIZE);
        length += MAX_GC_PASSWORD_SIZE;
    }

    if (!send_lossless_group_packet(chat, gconn, data, length, GP_SYNC_REQUEST)) {
        return false;
    }

    // Only a request for peers gets sync responses.
    if ((sync_flags & GF_PEERS) > 0) {
        gconn->sync_requested = true;
        gconn->sync_responses = 0;
    }

    return true;
}

/** @brief Sends a sync response packet to peer designated by `gconn`.
 *
 * Return true on success.
 */
static bool send_gc_sync_response(const GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn, const uint8_t *_Nullable data, uint16_t length)
{
    return send_lossless_group_packet(chat, gconn, data, length, GP_SYNC_RESPONSE);
}

static bool send_gc_peer_exchange(const GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn);
static bool send_gc_handshake_packet(const GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn, uint8_t handshake_type, uint8_t request_type, uint8_t join_type);
static bool send_gc_oob_handshake_request(const GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn);

/** @brief Exchanges peer info with a peer that didn't let us in.
 *
 * This happens if we found the peer before one of us was in the group.
 *
 * Returns true on success, or if there is nothing to do.
 */
static bool send_gc_known_peer_exchange(const GC_Chat *_Nonnull chat, const uint8_t *_Nonnull public_key)
{
    GC_Connection *gconn = get_gc_connection(chat, get_peer_number_of_enc_pk(chat, public_key, false));

    if (gconn == nullptr || !gconn->handshaked || gconn->confirmed
            || gconn->pending_handshake_type != HS_INVITE_REQUEST) {
        return true;
    }

    gconn->pending_handshake_type = HS_PEER_INFO_EXCHANGE;
    gconn->needs_password = false;

    return send_gc_peer_exchange(chat, gconn);
}

/** @brief Unpacks a sync announce.
 *
 * If the announced peer is not already confirmed, we attempt to
 * initiate a peer info exchange with them.
 *
 * Return true on success (whether or not the peer was added).
 */
static bool unpack_gc_sync_announce(GC_Chat *_Nonnull chat, const uint8_t *_Nonnull data, const uint16_t length)
{
    GC_Announce announce = {0};

    const int unpacked_announces = gca_unpack_announces_list(chat->log, data, length, &announce, 1);

    if (unpacked_announces <= 0) {
        LOGGER_WARNING(chat->log, "Failed to unpack announces: %d", unpacked_announces);
        return false;
    }

    if (memcmp(announce.peer_public_key, chat->self_public_key.enc, ENC_PUBLIC_KEY_SIZE) == 0) {
        LOGGER_WARNING(chat->log, "Attempted to unpack our own announce");
        return true;
    }

    if (!gca_is_valid_announce(&announce)) {
        LOGGER_WARNING(chat->log, "got invalid announce");
        return false;
    }

    const IP_Port *ip_port = announce.ip_port_is_set ? &announce.ip_port : nullptr;
    const int new_peer_number = peer_add(chat, ip_port, announce.peer_public_key);

    if (new_peer_number == -1) {
        LOGGER_ERROR(chat->log, "peer_add() failed");
        return false;
    }

    if (new_peer_number == -2) {  // peer already added
        return send_gc_known_peer_exchange(chat, announce.peer_public_key);
    }

    if (new_peer_number > 0) {
        GC_Connection *new_gconn = get_gc_connection(chat, new_peer_number);

        if (new_gconn == nullptr) {
            return false;
        }

        uint32_t added_tcp_relays = 0;

        if (chat->tcp_conn != nullptr) {
            for (uint8_t i = 0; i < announce.tcp_relays_count; ++i) {
                const int add_tcp_result = add_tcp_relay_connection(chat->tcp_conn, new_gconn->tcp_connection_num,
                                           &announce.tcp_relays[i].ip_port,
                                           announce.tcp_relays[i].public_key);

                if (add_tcp_result == -1) {
                    continue;
                }

                if (gcc_save_tcp_relay(chat->rng, new_gconn, &announce.tcp_relays[i]) == 0) {
                    ++added_tcp_relays;
                }
            }
        }

        if (!announce.ip_port_is_set && added_tcp_relays == 0) {
            gcc_mark_for_deletion(new_gconn, chat->tcp_conn, GC_EXIT_TYPE_DISCONNECTED, nullptr, 0);
            LOGGER_WARNING(chat->log, "Sync warning: We can't connect to this peer");
            return true;
        }

        new_gconn->pending_handshake_type = HS_PEER_INFO_EXCHANGE;

        if (!is_public_chat(chat)) {
            add_gc_peer_never_met(chat, new_gconn);
        }

        return true;
    }

    LOGGER_FATAL(chat->log, "got impossible return value %d", new_peer_number);

    return false;
}

/** @brief Tell the client that we're in the group, once each time we connect to it. */
static void self_joined(const GC_Session *_Nonnull c, GC_Chat *_Nonnull chat, void *_Nullable userdata)
{
    if (c->self_join != nullptr && chat->time_connected == 0) {
        c->self_join(c->messenger, chat->group_number, userdata);
        chat->time_connected = mono_time_get(chat->mono_time);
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
static int handle_gc_sync_response(const GC_Session *_Nonnull c, GC_Chat *_Nonnull chat, int peer_number, const uint8_t *_Nullable data,
                                   uint16_t length, void *_Nullable userdata)
{
    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return -2;
    }

    if (!gconn->sync_requested) {
        LOGGER_DEBUG(chat->log, "Ignoring sync response we did not request from peer %d", peer_number);
        return 0;
    }

    // A peer sends one sync response for each of its peers (plus offline peers in private groups).
    const uint32_t max_sync_responses = (uint32_t)get_gc_peer_limit(chat)
                                        + (is_public_chat(chat) ? 0 : GC_SYNC_RESPONSE_MAX_OFFLINE_PEERS);

    if (gconn->sync_responses >= max_sync_responses) {
        LOGGER_DEBUG(chat->log, "Ignoring sync response over the peer limit from peer %d", peer_number);
        return 0;
    }

    ++gconn->sync_responses;

    if (length > 0) {
        if (data == nullptr) {
            return -1;
        }
        if (!unpack_gc_sync_announce(chat, data, length)) {
            return -1;
        }
    }

    chat->connection_state = CS_CONNECTED;
    // We're a member now. The group may become private while we're offline, and then nobody would
    // let us in again.
    chat->join_type = HJ_PRIVATE;

    gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return -2;
    }

    /* If the group is full, we only allow already confirmed peers to sync.
     * This prevents disconnecting existing peers during re-syncing.
     */
    if (!gconn->confirmed && get_gc_confirmed_numpeers(chat) >= chat->shared_state.maxpeers
            && !peer_is_founder(chat, peer_number)) {
        return -1;
    }

    self_joined(c, chat, userdata);

    return 0;
}

static int get_gc_peer_public_key(const GC_Chat *_Nonnull chat, int peer_number, uint8_t *_Nonnull public_key);
static bool send_peer_shared_state(const GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn);
static bool send_peer_mod_list(const GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn);
static bool send_peer_sanctions_list(const GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn);
static bool send_peer_topic(const GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn);

/** @brief Creates a sync announce for peer designated by `gconn` and puts it in `announce`, which
 * must be zeroed by the caller.
 *
 * Returns true if announce was successfully created.
 */
static bool create_sync_announce(const GC_Chat *_Nonnull chat, const GC_Connection *_Nonnull gconn, int peer_number, GC_Announce *_Nonnull announce)
{
    if (chat == nullptr || gconn == nullptr) {
        return false;
    }

    if (gconn->tcp_relays_count > 0) {
        if (gcc_copy_tcp_relay(chat->rng, &announce->tcp_relays[0], gconn)) {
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
static uint32_t send_gc_offline_peers(const GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn)
{
    uint32_t num_sent = 0;

    for (uint16_t i = 0; i < GC_MAX_SAVED_PEERS && num_sent < GC_SYNC_RESPONSE_MAX_OFFLINE_PEERS; ++i) {
        const GC_SavedPeerInfo *saved_peer = &chat->saved_peers[i];

        // Somebody may have made them up.
        if (!saved_peer_is_valid(saved_peer) || saved_peer->never_met) {
            continue;
        }

        if (get_peer_number_of_enc_pk(chat, saved_peer->public_key, true) != -1
                || pk_equal(saved_peer->public_key, gconn->addr.public_key.enc)) {
            continue;
        }

        GC_Announce announce = {0};
        memcpy(announce.peer_public_key, saved_peer->public_key, ENC_PUBLIC_KEY_SIZE);

        if (ipport_isset(&saved_peer->ip_port)) {
            announce.ip_port = saved_peer->ip_port;
            announce.ip_port_is_set = true;
        }

        if (ipport_isset(&saved_peer->tcp_relay.ip_port)) {
            announce.tcp_relays[0] = saved_peer->tcp_relay;
            announce.tcp_relays_count = 1;
        }

        uint8_t data[GCA_ANNOUNCE_MAX_SIZE];
        const int length = gca_pack_announce(chat->log, data, sizeof(data), &announce);

        if (length <= 0) {
            LOGGER_WARNING(chat->log, "Failed to pack announce: %d", length);
            continue;
        }

        if (!send_gc_sync_response(chat, gconn, data, (uint16_t)length)) {
            LOGGER_WARNING(chat->log, "Failed to send peer announce info");
            continue;
        }

        ++num_sent;
    }

    return num_sent;
}

static bool sync_response_send_peers(GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn, int peer_number, bool first_sync)
{
    // Always respond to a peer's first sync request
    if (!first_sync && !mono_time_is_timeout(chat->mono_time,
            chat->last_sync_response_peer_list,
            GC_SYNC_RESPONSE_PEER_LIST_LIMIT)) {
        return true;
    }

    uint8_t *response = (uint8_t *)mem_balloc(chat->mem, MAX_GC_PACKET_CHUNK_SIZE);

    if (response == nullptr) {
        return false;
    }

    size_t num_announces = 0;

    for (uint32_t i = 1; i < chat->num_peers; ++i) {
        const GC_Connection *peer_gconn = get_gc_connection(chat, i);

        if (peer_gconn == nullptr || !peer_gconn->confirmed) {
            continue;
        }

        if (peer_gconn->public_key_hash == gconn->public_key_hash || (int)i == peer_number) {
            continue;
        }

        GC_Announce announce = {0};

        if (!create_sync_announce(chat, peer_gconn, i, &announce)) {
            continue;
        }

        const int packed_length = gca_pack_announce(chat->log, response, MAX_GC_PACKET_CHUNK_SIZE, &announce);

        if (packed_length <= 0) {
            LOGGER_WARNING(chat->log, "Failed to pack announce: %d", packed_length);
            continue;
        }

        if (!send_gc_sync_response(chat, gconn, response, packed_length)) {
            LOGGER_WARNING(chat->log, "Failed to send peer announce info");
            continue;
        }

        ++num_announces;
    }

    mem_delete(chat->mem, response);

    // Peers of public groups find each other on the DHT.
    if (first_sync && !is_public_chat(chat)) {
        num_announces += send_gc_offline_peers(chat, gconn);
    }

    if (num_announces == 0) {
        // we send an empty sync response even if we didn't send any peers as an acknowledgement
        if (!send_gc_sync_response(chat, gconn, nullptr, 0)) {
            LOGGER_WARNING(chat->log, "Failed to send peer announce info");
            return false;
        }
    } else {
        chat->last_sync_response_peer_list = mono_time_get(chat->mono_time);
    }

    return true;
}

/** @brief Sends group state specified by `sync_flags` peer designated by `peer_number`.
 *
 * Return true on success.
 */
static bool sync_response_send_state(GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn, int peer_number, uint16_t sync_flags)
{
    const bool first_sync = gconn->last_sync_response == 0;

    // Do not change the order of these four send calls. See: https://toktok.ltd/spec.html#sync_request-0xf8
    if ((sync_flags & GF_STATE) > 0 && chat->signed_state.version > 0) {
        if (!send_peer_shared_state(chat, gconn)) {
            LOGGER_WARNING(chat->log, "Failed to send shared state");
            return false;
        }

        if (!send_peer_mod_list(chat, gconn)) {
            LOGGER_WARNING(chat->log, "Failed to send mod list");
            return false;
        }

        if (!send_peer_sanctions_list(chat, gconn)) {
            LOGGER_WARNING(chat->log, "Failed to send sanctions list");
            return false;
        }

        gconn->last_sync_response = mono_time_get(chat->mono_time);
    }

    if ((sync_flags & GF_TOPIC) > 0 && chat->time_connected > 0 && chat->topic_info.version > 0) {
        if (!send_peer_topic(chat, gconn)) {
            LOGGER_WARNING(chat->log, "Failed to send topic");
            return false;
        }

        gconn->last_sync_response = mono_time_get(chat->mono_time);
    }

    if ((sync_flags & GF_PEERS) > 0) {
        if (!sync_response_send_peers(chat, gconn, peer_number, first_sync)) {
            return false;
        }

        gconn->last_sync_response = mono_time_get(chat->mono_time);
    }

    return true;
}

/** Returns true if we sent a sync response to this peer less than `GC_PING_TIMEOUT` seconds ago. */
static bool gc_sync_response_limited(const GC_Chat *_Nonnull chat, const GC_Connection *_Nonnull gconn)
{
    return !mono_time_is_timeout(chat->mono_time, gconn->last_sync_response, GC_PING_TIMEOUT);
}

/** @brief Sends a new peer to all peers that got our peer list shortly before.
 *
 * We ignore their sync requests for now.
 */
static void send_gc_new_peer(const GC_Chat *_Nonnull chat, int peer_number)
{
    const GC_Connection *new_gconn = get_gc_connection(chat, peer_number);

    if (new_gconn == nullptr) {
        return;
    }

    GC_Announce announce = {0};

    if (!create_sync_announce(chat, new_gconn, peer_number, &announce)) {
        return;
    }

    uint8_t data[GCA_ANNOUNCE_MAX_SIZE];
    const int length = gca_pack_announce(chat->log, data, sizeof(data), &announce);

    if (length <= 0) {
        LOGGER_WARNING(chat->log, "Failed to pack announce: %d", length);
        return;
    }

    for (uint32_t i = 1; i < chat->num_peers; ++i) {
        GC_Connection *gconn = get_gc_connection(chat, i);

        if ((int)i == peer_number || gconn == nullptr || !gconn->handshaked || !gc_sync_response_limited(chat, gconn)) {
            continue;
        }

        // Only peers that joined through us need this.
        if (gconn->pending_handshake_type != HS_INVITE_REQUEST) {
            continue;
        }

        // The new peer knows this one from our list.
        if (gconn->confirmed && new_gconn->last_sync_response > 0) {
            continue;
        }

        if (!send_gc_sync_response(chat, gconn, data, (uint16_t)length)) {
            LOGGER_WARNING(chat->log, "Failed to send new peer to peer %u", i);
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
static int handle_gc_sync_request(GC_Chat *_Nonnull chat, int peer_number, const uint8_t *_Nullable data, uint16_t length)
{
    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return -4;
    }

    if (length < sizeof(uint16_t)) {
        return -1;
    }

    if (chat->num_peers <= 1) {
        return 0;
    }

    if (chat->shared_state.version == 0) {
        LOGGER_DEBUG(chat->log, "Got sync request with uninitialized state");
        return 0;
    }

    if (gc_sync_response_limited(chat, gconn)) {
        LOGGER_DEBUG(chat->log, "sync request rate limit for peer %d", peer_number);
        return 0;
    }

    uint16_t sync_flags;
    net_unpack_u16(data, &sync_flags);

    if (chat_is_password_protected(chat)) {
        if (!unpack_validate_password(chat, data + sizeof(uint16_t), length - sizeof(uint16_t))) {
            LOGGER_DEBUG(chat->log, "Invalid password");
            return -2;
        }
    }

    if (!sync_response_send_state(chat, gconn, peer_number, sync_flags)) {
        return -3;
    }

    return 0;
}

static void copy_self(const GC_Chat *_Nonnull chat, GC_Peer *_Nonnull peer);
static bool send_gc_peer_info_request(const GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn);

/** @brief Shares our TCP relays with peer and adds shared relays to our connection with them.
 *
 * Returns true on success.
 */
static bool send_gc_tcp_relays(const GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn)
{
    uint8_t data[NUM_ONION_TCP_CONNECTIONS * PACKED_NODE_SIZE_IP6];

    if (chat->tcp_conn != nullptr) {
        for (uint16_t i = 0; i < chat->num_own_relays; ++i) {
            add_tcp_relay_connection(chat->tcp_conn, gconn->tcp_connection_num, &chat->own_relays[i].ip_port,
                                     chat->own_relays[i].public_key);
        }
    }

    const int nodes_len = pack_nodes(chat->log, data, sizeof(data), chat->own_relays, chat->num_own_relays);

    if (nodes_len <= 0 || (uint32_t)nodes_len > sizeof(data)) {
        LOGGER_ERROR(chat->log, "Failed to pack tcp relays (nodes_len: %d)", nodes_len);
        return false;
    }

    if (!send_lossless_group_packet(chat, gconn, data, (uint16_t)nodes_len, GP_TCP_RELAYS)) {
        LOGGER_ERROR(chat->log, "Failed to send tcp relays");
        return false;
    }

    return true;
}

/** @brief Returns true if `tcp_node` has a routable address for a peer-advertised TCP relay. */
static bool gc_tcp_relay_is_valid(const Node_format *_Nonnull tcp_node)
{
    return ipport_isset(&tcp_node->ip_port)
           && !(ip_is_lan(&tcp_node->ip_port.ip) && !ip_is_private(&tcp_node->ip_port.ip));
}

/** @brief Adds a peer's shared TCP relays to our connection with them.
 *
 * Return 0 if packet is handled correctly.
 * Return -1 if packet has invalid size.
 * Return -2 if packet contains invalid data.
 */
static int handle_gc_tcp_relays(GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn, const uint8_t *_Nullable data, uint16_t length)
{
    if (length == 0) {
        return -1;
    }

    if (!gconn->confirmed) {
        return 0;
    }

    Node_format tcp_relays[GCC_MAX_TCP_SHARED_RELAYS];
    const int num_nodes = unpack_nodes(tcp_relays, GCC_MAX_TCP_SHARED_RELAYS, nullptr, data, length, true);

    if (num_nodes <= 0) {
        return -2;
    }

    Node_format valid_relays[GCC_MAX_TCP_SHARED_RELAYS];
    int num_valid = 0;

    for (int i = 0; i < num_nodes; ++i) {
        if (gc_tcp_relay_is_valid(&tcp_relays[i])) {
            valid_relays[num_valid] = tcp_relays[i];
            ++num_valid;
        }
    }

    if (num_valid == 0) {
        return -2;
    }

    // The others in our list may be old, or relays that only we use.
    gconn->tcp_relays_count = 0;

    for (int i = 0; i < num_valid; ++i) {
        const Node_format *tcp_node = &valid_relays[i];

        if (chat->tcp_conn != nullptr) {
            add_tcp_relay_connection(chat->tcp_conn, gconn->tcp_connection_num, &tcp_node->ip_port, tcp_node->public_key);
        }

        gcc_save_tcp_relay(chat->rng, gconn, tcp_node);
    }

    add_gc_saved_peers(chat, gconn);

    return 0;
}

/** @brief Send invite request to peer_number.
 *
 * If the group requires a password, the packet will
 * contain the password supplied by the invite requestor.
 *
 * Return true on success.
 */
static bool send_gc_invite_request(const GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn)
{
    if (!chat_is_password_protected(chat)) {
        return send_lossless_group_packet(chat, gconn, nullptr, 0, GP_INVITE_REQUEST);
    }

    uint8_t data[sizeof(uint16_t) + MAX_GC_PASSWORD_SIZE] = {0};

    net_pack_u16(data, chat->shared_state.password_length);
    memcpy(data + sizeof(uint16_t), chat->shared_state.password, MAX_GC_PASSWORD_SIZE);

    return send_lossless_group_packet(chat, gconn, data, sizeof(data), GP_INVITE_REQUEST);
}

/** @brief Sends the invite request that we held back until the peer sent the group password.
 *
 * Return true on success, or if we didn't hold back a request.
 */
static bool send_gc_held_back_invite_request(const GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn)
{
    if (!gconn->needs_password) {
        return true;
    }

    if (!send_gc_invite_request(chat, gconn)) {
        return false;
    }

    gconn->needs_password = false;

    return true;
}

static bool send_gc_invite_response(const GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn)
{
    return send_lossless_group_packet(chat, gconn, nullptr, 0, GP_INVITE_RESPONSE);
}

/** @brief Handles an invite response packet.
 *
 * Return 0 if packet is correctly handled.
 * Return -1 if we fail to send a sync request.
 */
static int handle_gc_invite_response(GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn)
{
    if (gconn->needs_password) {
        LOGGER_DEBUG(chat->log, "Ignoring invite response we didn't request");
        return 0;
    }

    // After a restart, the peer doesn't know us any more.
    gconn->needs_peer_exchange = true;

    const uint16_t flags = GF_PEERS | GF_TOPIC | GF_STATE;

    if (!send_gc_sync_request(chat, gconn, flags)) {
        return -1;
    }

    return 0;
}

/** The version of the shared state and a hash. */
#define GC_SETTINGS_PROOF_SIZE (sizeof(uint32_t) + CRYPTO_SHA256_SIZE)

/** @brief Tells the client that a member refused our password and has a newer state than we do.
 *
 * We can't check whether that's true. So we stay connected to the others.
 */
static void handle_gc_refused_password(const GC_Session *_Nonnull c, GC_Chat *_Nonnull chat, const GC_Connection *_Nonnull gconn,
                                       void *_Nullable userdata)
{
    if (gconn->settings_version <= chat->shared_state.version) {
        return;
    }

    for (size_t i = 0; i < GC_MAX_REFUSED_VERSIONS; ++i) {
        if (chat->refused_versions[i] == gconn->settings_version) {
            return;
        }
    }

    chat->refused_versions[chat->refused_versions_index] = gconn->settings_version;
    chat->refused_versions_index = (chat->refused_versions_index + 1) % GC_MAX_REFUSED_VERSIONS;

    if (c->rejected != nullptr) {
        c->rejected(c->messenger, chat->group_number, GJ_INVALID_PASSWORD, userdata);
    }
}

/** @brief Handles a proof that a peer has the shared state.
 *
 * Return 0 on success.
 * Return -1 if packet has invalid size.
 */
static int handle_gc_settings_proof(const GC_Session *_Nonnull c, GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn,
                                    const uint8_t *_Nonnull data, uint16_t length, void *_Nullable userdata)
{
    if (length < GC_SETTINGS_PROOF_SIZE) {
        return -1;
    }

    if (gconn->has_settings_proof || gconn->needs_password || gconn->confirmed) {
        return 0;
    }

    net_unpack_u32(data, &gconn->settings_version);
    gconn->has_settings_proof = true;

    if (gconn->password_refused && gconn->settings_version > chat->shared_state.version) {
        handle_gc_refused_password(c, chat, gconn, userdata);
        gcc_mark_for_deletion(gconn, chat->tcp_conn, GC_EXIT_TYPE_DISCONNECTED, nullptr, 0);
    }

    return 0;
}

/** @brief Proves to a peer that we have the shared state.
 *
 * If it has the same one, it now knows that we have the same password. Others only learn the version.
 *
 * Return true on success.
 */
static bool send_gc_settings_proof(const GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn)
{
    if (chat->signed_state.version == 0 || has_unconfirmed_password(chat)) {
        return false;
    }

    uint8_t input[SIGNATURE_SIZE + ENC_PUBLIC_KEY_SIZE + ENC_PUBLIC_KEY_SIZE];
    memcpy(input, chat->shared_state_sig, SIGNATURE_SIZE);
    memcpy(input + SIGNATURE_SIZE, chat->self_public_key.enc, ENC_PUBLIC_KEY_SIZE);
    memcpy(input + SIGNATURE_SIZE + ENC_PUBLIC_KEY_SIZE, gconn->addr.public_key.enc, ENC_PUBLIC_KEY_SIZE);

    uint8_t data[GC_SETTINGS_PROOF_SIZE];
    net_pack_u32(data, chat->signed_state.version);
    crypto_sha256(data + sizeof(uint32_t), input, sizeof(input));

    return send_lossy_group_packet(chat, gconn, data, sizeof(data), GP_SETTINGS_PROOF);
}

/**
 * @brief Handles an invite response reject packet.
 *
 * Return 0 if packet is handled correctly.
 * Return -1 if packet has invalid size.
 */
static int handle_gc_invite_response_reject(const GC_Session *_Nonnull c, GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn,
        const uint8_t *_Nonnull data, uint16_t length, void *_Nullable userdata)
{
    if (length < sizeof(uint8_t)) {
        return -1;
    }

    if (gc_get_self_role(chat) == GR_FOUNDER || gconn->needs_password || gconn->confirmed) {
        return 0;
    }

    uint8_t type = data[0];

    if (type >= GJ_INVALID) {
        type = GJ_INVITE_FAILED;
    }

    if (type == GJ_INVALID_PASSWORD && chat->shared_state.version > 0) {
        // Other members may have an old one. The founder is always right.
        if (!gconn_is_founder(chat, gconn)) {
            if (gconn->password_refused) {
                return 0;
            }

            gconn->password_refused = true;

            if (gconn->has_settings_proof && gconn->settings_version > chat->shared_state.version) {
                handle_gc_refused_password(c, chat, gconn, userdata);
                gcc_mark_for_deletion(gconn, chat->tcp_conn, GC_EXIT_TYPE_DISCONNECTED, nullptr, 0);
            }

            return 0;
        }
    } else if (chat->connection_state == CS_CONNECTED) {
        return 0;
    }

    chat->connection_state = CS_DISCONNECTED;

    for (uint32_t i = 1; i < chat->num_peers; ++i) {
        GC_Connection *peer_gconn = get_gc_connection(chat, i);
        assert(peer_gconn != nullptr);

        gcc_mark_for_deletion(peer_gconn, chat->tcp_conn, GC_EXIT_TYPE_SELF_DISCONNECTED, nullptr, 0);
    }

    kill_group_friend_connection(c, chat);

    if (c->rejected != nullptr) {
        c->rejected(c->messenger, chat->group_number, type, userdata);
    }

    return 0;
}

/** @brief Sends an invite response rejection packet to peer designated by `gconn`.
 *
 * Return true on success.
 */
static bool send_gc_invite_response_reject(const GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn, uint8_t type)
{
    if (type >= GJ_INVALID) {
        type = GJ_INVITE_FAILED;
    }

    uint8_t data[1];
    data[0] = type;
    const uint16_t length = 1;

    return send_lossy_group_packet(chat, gconn, data, length, GP_INVITE_RESPONSE_REJECT);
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
static int handle_gc_invite_request(GC_Chat *_Nonnull chat, int peer_number, const uint8_t *_Nullable data, uint16_t length)
{
    if (chat->shared_state.version == 0) {  // we aren't synced yet; ignore request
        return 0;
    }

    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return -4;
    }

    int ret = -1;

    uint8_t invite_error;

    if (!gconn->confirmed && get_gc_confirmed_numpeers(chat) >= chat->shared_state.maxpeers && !peer_is_founder(chat, peer_number)) {
        invite_error = GJ_GROUP_FULL;
        goto FAILED_INVITE;
    }

    if (chat_is_password_protected(chat) && !unpack_validate_password(chat, data, length)) {
        invite_error = GJ_INVALID_PASSWORD;
        ret = -2;
        goto FAILED_INVITE;
    }

    if (!send_gc_held_back_invite_request(chat, gconn)) {
        return -3;
    }

    if (!send_gc_invite_response(chat, gconn)) {
        return -3;
    }

    return 0;

FAILED_INVITE:
    if (invite_error == GJ_INVALID_PASSWORD) {
        // If our version is newer, the peer has an old password.
        send_gc_settings_proof(chat, gconn);
    }

    send_gc_invite_response_reject(chat, gconn, invite_error);

    // The peer may know the new password. Then we need the answer to our own request.
    if (invite_error != GJ_INVALID_PASSWORD || gconn->needs_password || !may_know_newer_password(chat, gconn)) {
        gcc_mark_for_deletion(gconn, chat->tcp_conn, GC_EXIT_TYPE_DISCONNECTED, nullptr, 0);
    }

    return ret;
}

/** @brief Sends a lossless packet of type and length to all confirmed peers.
 *
 * Return true if packet is successfully sent to at least one peer or the
 * group is empty.
 */
static bool send_gc_lossless_packet_all_peers(const GC_Chat *_Nonnull chat, const uint8_t *_Nonnull data, uint16_t length, uint8_t type)
{
    uint32_t sent = 0;
    uint32_t confirmed_peers = 0;

    for (uint32_t i = 1; i < chat->num_peers; ++i) {
        GC_Connection *gconn = get_gc_connection(chat, i);

        assert(gconn != nullptr);

        if (!gconn->confirmed || gconn->pending_delete) {
            continue;
        }

        ++confirmed_peers;

        if (send_lossless_group_packet(chat, gconn, data, length, type)) {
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
static bool send_gc_lossy_packet_all_peers(const GC_Chat *_Nonnull chat, const uint8_t *_Nonnull data, uint16_t length, uint8_t type)
{
    uint32_t sent = 0;
    uint32_t confirmed_peers = 0;

    for (uint32_t i = 1; i < chat->num_peers; ++i) {
        GC_Connection *gconn = get_gc_connection(chat, i);

        assert(gconn != nullptr);

        if (!gconn->confirmed || gconn->pending_delete) {
            continue;
        }

        ++confirmed_peers;

        if (send_lossy_group_packet(chat, gconn, data, length, type)) {
            ++sent;
        }
    }

    return sent > 0 || confirmed_peers == 0;
}

/** @brief Creates packet with broadcast header info followed by data of length.
 *
 * Returns length of packet including header.
 */
static uint16_t make_gc_broadcast_header(const uint8_t *_Nullable data, uint16_t length, uint8_t *_Nonnull packet, uint8_t bc_type)
{
    packet[0] = bc_type;
    const uint16_t header_len = sizeof(uint8_t);

    if (data != nullptr && length > 0) {
        memcpy(packet + header_len, data, length);
    }

    return length + header_len;
}

/** @brief sends a group broadcast packet to all confirmed peers.
 *
 * Returns true on success.
 */
static bool send_gc_broadcast_message(const GC_Chat *_Nonnull chat, const uint8_t *_Nullable data, uint16_t length, uint8_t bc_type)
{
    if (length + GC_BROADCAST_ENC_HEADER_SIZE > MAX_GC_PACKET_SIZE) {
        LOGGER_ERROR(chat->log, "Failed to broadcast message: invalid length %u", length);
        return false;
    }

    uint8_t *packet = (uint8_t *)mem_balloc(chat->mem, length + GC_BROADCAST_ENC_HEADER_SIZE);

    if (packet == nullptr) {
        return false;
    }

    const uint16_t packet_len = make_gc_broadcast_header(data, length, packet, bc_type);

    const bool ret = send_gc_lossless_packet_all_peers(chat, packet, packet_len, GP_BROADCAST);

    mem_delete(chat->mem, packet);

    return ret;
}

static bool group_topic_lock_enabled(const GC_Chat *_Nonnull chat);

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

    return chat->topic_info.version == chat->shared_state.topic_lock
           && (mod_list_verify_sig_pk(&chat->moderation, chat->topic_info.public_sig_key)
               || !topic_is_by_observer(chat));
}

uint16_t gc_make_sync_flags(const GC_Chat *chat, const GC_Connection *gconn, uint16_t peers_checksum, uint16_t peer_count, uint32_t sstate_version, uint32_t screds_version,
                            uint16_t roles_checksum, uint32_t topic_version, uint16_t topic_checksum)
{
    uint16_t sync_flags = 0;

    if (peers_checksum != chat->peers_checksum && peer_count >= get_gc_confirmed_numpeers(chat)) {
        sync_flags |= GF_PEERS;
    }

    if (sstate_version > 0) {
        const uint16_t self_roles_checksum = chat->moderation.sanctions_creds.checksum + chat->roles_checksum;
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
static bool do_gc_peer_state_sync(GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn, const uint8_t *_Nonnull sync_data, const uint16_t length)
{
    if (length < GC_PING_PACKET_MIN_DATA_SIZE) {
        return false;
    }

    uint16_t peers_checksum;
    uint16_t peer_count;
    uint32_t sstate_version;
    uint32_t screds_version;
    uint16_t roles_checksum;
    uint32_t topic_version;
    uint16_t topic_checksum;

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
        LOGGER_FATAL(chat->log, "Unpacked length is impossible (%zu)", unpacked_len);
        return false;
    }

    const uint16_t sync_flags = gc_make_sync_flags(chat, gconn, peers_checksum, peer_count, sstate_version, screds_version,
                                roles_checksum, topic_version, topic_checksum);

    if (sync_flags == 0) {
        return false;
    }

    if ((sync_flags & GF_STATE) > 0 && !gc_sync_request_limited(chat)) {
        gc_state_sync_requested(gconn, roles_checksum);
    }

    return send_gc_sync_request(chat, gconn, sync_flags);
}

/** @brief Handles a ping packet.
 *
 * The packet contains sync information including peer's peer list checksum,
 * shared state version, topic version, and sanction credentials version.
 *
 * Return 0 if packet is handled correctly.
 * Return -1 if packet has invalid size or peer is not confirmed.
 */
static int handle_gc_ping(GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn, const uint8_t *_Nonnull data, uint16_t length)
{
    if (length < GC_PING_PACKET_MIN_DATA_SIZE) {
        return -1;
    }

    if (!gconn->confirmed) {
        return -1;
    }

    do_gc_peer_state_sync(chat, gconn, data, length);

    if (length > GC_PING_PACKET_MIN_DATA_SIZE && !gcc_conn_is_direct(chat->mono_time, gconn)) {
        IP_Port ip_port = {{IP_TYPE_UNSPEC}};

        if (unpack_ip_port(&ip_port, data + GC_PING_PACKET_MIN_DATA_SIZE,
                           length - GC_PING_PACKET_MIN_DATA_SIZE) > 0) {
            gcc_set_ip_port(gconn, &ip_port);
            add_gc_saved_peers(chat, gconn);
        }
    }

    return 0;
}

int gc_set_self_status(const Messenger *m, int group_number, Group_Peer_Status status)
{
    const GC_Session *c = m->group_handler;
    const GC_Chat *chat = gc_get_group(c, group_number);

    if (chat == nullptr) {
        return -1;
    }

    self_gc_set_status(chat, status);

    uint8_t data[1];
    data[0] = gc_get_self_status(chat);

    if (!send_gc_broadcast_message(chat, data, 1, GM_STATUS)) {
        return -2;
    }

    return 0;
}

/** @brief Handles a status broadcast from `peer`.
 *
 * Return 0 if packet is handled correctly.
 * Return -1 if packet has invalid length.
 */
static int handle_gc_status(const GC_Session *_Nonnull c, const GC_Chat *_Nonnull chat, GC_Peer *_Nonnull peer, const uint8_t *_Nonnull data,
                            uint16_t length, void *_Nullable userdata)
{
    if (length < sizeof(uint8_t)) {
        return -1;
    }

    const Group_Peer_Status status = (Group_Peer_Status)data[0];

    if (status > GS_BUSY) {
        LOGGER_WARNING(chat->log, "Received invalid status %u", status);
        return 0;
    }

    peer->status = status;

    if (c->status_change != nullptr) {
        c->status_change(c->messenger, chat->group_number, peer->peer_id, status, userdata);
    }

    return 0;
}

uint8_t gc_get_status(const GC_Chat *chat, GC_Peer_Id peer_id)
{
    const int peer_number = get_peer_number_of_peer_id(chat, peer_id);

    const GC_Peer *peer = get_gc_peer(chat, peer_number);

    if (peer == nullptr) {
        return UINT8_MAX;
    }

    return peer->status;
}

uint8_t gc_get_role(const GC_Chat *chat, GC_Peer_Id peer_id)
{
    const int peer_number = get_peer_number_of_peer_id(chat, peer_id);

    const GC_Peer *peer = get_gc_peer(chat, peer_number);

    if (peer == nullptr) {
        return UINT8_MAX;
    }

    return peer->role;
}

void gc_get_chat_id(const GC_Chat *chat, uint8_t *dest)
{
    if (dest != nullptr) {
        memcpy(dest, get_chat_id(&chat->chat_public_key), CHAT_ID_SIZE);
    }
}

/** @brief Sends self peer info to `gconn`.
 *
 * If the group is password protected the request will contain the group
 * password, which the recipient will validate in the respective
 * group message handler.
 *
 * Returns true on success.
 */
static bool send_self_to_peer(const GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn)
{
    GC_Peer *self = (GC_Peer *)mem_alloc(chat->mem, sizeof(GC_Peer));

    if (self == nullptr) {
        return false;
    }

    copy_self(chat, self);

    const uint16_t data_size = PACKED_GC_PEER_SIZE + sizeof(uint16_t) + MAX_GC_PASSWORD_SIZE;
    uint8_t *data = (uint8_t *)mem_balloc(chat->mem, data_size);

    if (data == nullptr) {
        mem_delete(chat->mem, self);
        return false;
    }

    uint16_t length = 0;

    if (chat_is_password_protected(chat)) {
        net_pack_u16(data, chat->shared_state.password_length);
        length += sizeof(uint16_t);

        memcpy(data + sizeof(uint16_t), chat->shared_state.password, MAX_GC_PASSWORD_SIZE);
        length += MAX_GC_PASSWORD_SIZE;
    }

    const int packed_len = pack_gc_peer(data + length, data_size - length, self);
    length += packed_len;

    mem_delete(chat->mem, self);

    if (packed_len <= 0) {
        LOGGER_DEBUG(chat->log, "pack_gc_peer failed in handle_gc_peer_info_request_request %d", packed_len);
        mem_delete(chat->mem, data);
        return false;
    }

    const bool ret = send_lossless_group_packet(chat, gconn, data, length, GP_PEER_INFO_RESPONSE);

    mem_delete(chat->mem, data);

    return ret;
}

/** @brief Handles a peer info request packet.
 *
 * Return 0 on success.
 * Return -1 if unconfirmed peer is trying to join a full group.
 * Return -2 if response fails.
 * Return -3 if `peer_number` does not designate a valid peer.
 */
static int handle_gc_peer_info_request(const GC_Chat *_Nonnull chat, int peer_number)
{
    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return -3;
    }

    if (!gconn->confirmed && get_gc_confirmed_numpeers(chat) >= chat->shared_state.maxpeers
            && !peer_is_founder(chat, peer_number)) {
        return -1;
    }

    if (gconn->needs_password) {
        LOGGER_DEBUG(chat->log, "Ignoring peer info request from a peer that didn't send the password");
        return 0;
    }

    if (!send_self_to_peer(chat, gconn)) {
        return -2;
    }

    return 0;
}

/** @brief Sends a peer info request to peer designated by `gconn`.
 *
 * Return true on success.
 */
static bool send_gc_peer_info_request(const GC_Chat *chat, GC_Connection *gconn)
{
    return send_lossless_group_packet(chat, gconn, nullptr, 0, GP_PEER_INFO_REQUEST);
}

/** @brief Do peer info exchange with peer designated by `gconn`.
 *
 * This function sends two packets to a peer. The first packet is a peer info response containing our own info,
 * and the second packet is a peer info request.
 *
 * Return false if either packet fails to send.
 */
static bool send_gc_peer_exchange(const GC_Chat *chat, GC_Connection *gconn)
{
    return send_self_to_peer(chat, gconn) && send_gc_peer_info_request(chat, gconn);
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
static int handle_gc_peer_info_response(const GC_Session *_Nonnull c, GC_Chat *_Nonnull chat, int peer_number,
                                        const uint8_t *_Nullable data, uint16_t length, void *_Nullable userdata)
{
    if (length < PACKED_GC_PEER_SIZE) {
        return -1;
    }

    GC_Peer *peer = get_gc_peer(chat, peer_number);

    if (peer == nullptr) {
        return -3;
    }

    GC_Connection *gconn = &peer->gconn;

    if (!gconn->confirmed && get_gc_confirmed_numpeers(chat) >= chat->shared_state.maxpeers
            && !peer_is_founder(chat, peer_number)) {
        return -4;
    }

    uint16_t unpacked_len = 0;

    if (chat_is_password_protected(chat)) {
        if (!unpack_validate_password(chat, data, length)) {
            return -5;
        }

        unpacked_len += sizeof(uint16_t) + MAX_GC_PASSWORD_SIZE;
    } else if (length >= sizeof(uint16_t) + MAX_GC_PASSWORD_SIZE + PACKED_GC_PEER_SIZE) {
        // The peer doesn't know yet that there is no password any more.
        unpacked_len += sizeof(uint16_t) + MAX_GC_PASSWORD_SIZE;
    }

    if (length <= unpacked_len) {
        return -1;
    }

    GC_Peer *peer_info = (GC_Peer *)mem_alloc(chat->mem, sizeof(GC_Peer));

    if (peer_info == nullptr) {
        return -8;
    }

    if (unpack_gc_peer(peer_info, data + unpacked_len, length - unpacked_len) == -1) {
        LOGGER_ERROR(chat->log, "unpack_gc_peer() failed");
        mem_delete(chat->mem, peer_info);
        return -6;
    }

    // A confirmed peer that reconnects may have changed its name or status.
    const bool new_nick = peer->nick_length != peer_info->nick_length
                          || memcmp(peer->nick, peer_info->nick, peer_info->nick_length) != 0;
    const bool new_status = peer->status != peer_info->status;

    if (!peer_update(peer, peer_info)) {
        LOGGER_WARNING(chat->log, "peer_update() failed");
        mem_delete(chat->mem, peer_info);
        return -6;
    }

    mem_delete(chat->mem, peer_info);

    if (!send_gc_held_back_invite_request(chat, gconn)) {
        LOGGER_WARNING(chat->log, "Failed to send invite request");
        gconn->needs_password = false;
    }

    const bool was_confirmed = gconn->confirmed;
    gconn->confirmed = true;

    // Introduce ourselves first. Peers ignore messages from unknown peers.
    if (!was_confirmed && !send_self_to_peer(chat, gconn)) {
        LOGGER_WARNING(chat->log, "Failed to send our info to a new peer");
    }

    if (was_confirmed && new_nick && c->nick_change != nullptr) {
        c->nick_change(c->messenger, chat->group_number, peer->peer_id, peer->nick, peer->nick_length, userdata);
    }

    if (was_confirmed && new_status && c->status_change != nullptr) {
        c->status_change(c->messenger, chat->group_number, peer->peer_id, peer->status, userdata);
    }

    update_gc_peer_roles(chat);

    add_gc_saved_peers(chat, gconn);

    set_gc_peerlist_checksum(chat);

    if (!was_confirmed) {
        send_gc_new_peer(chat, peer_number);
    }

    // New members can't sync us after a restart, because they don't know the group yet.
    if (chat->connection_state == CS_CONNECTING && chat->shared_state.version > 0) {
        chat->connection_state = CS_CONNECTED;
        self_joined(c, chat, userdata);
    }

    if (c->peer_join != nullptr && !was_confirmed) {
        c->peer_join(c->messenger, chat->group_number, peer->peer_id, userdata);
    }

    return 0;
}

/** @brief Sends the group shared state and its signature to peer_number.
 *
 * Returns true on success.
 */
static bool send_peer_shared_state(const GC_Chat *chat, GC_Connection *gconn)
{
    if (chat->signed_state.version == 0) {
        return false;
    }

    uint8_t packet[GC_SHARED_STATE_ENC_PACKET_SIZE];
    const int length = make_gc_shared_state_packet(chat, packet, sizeof(packet));

    if (length != GC_SHARED_STATE_ENC_PACKET_SIZE) {
        return false;
    }

    return send_lossless_group_packet(chat, gconn, packet, (uint16_t)length, GP_SHARED_STATE);
}

/** @brief Sends the group shared state and signature to all confirmed peers.
 *
 * Returns true on success.
 */
static bool broadcast_gc_shared_state(const GC_Chat *chat)
{
    uint8_t packet[GC_SHARED_STATE_ENC_PACKET_SIZE];
    const int packet_len = make_gc_shared_state_packet(chat, packet, sizeof(packet));

    if (packet_len != GC_SHARED_STATE_ENC_PACKET_SIZE) {
        return false;
    }

    return send_gc_lossless_packet_all_peers(chat, packet, (uint16_t)packet_len, GP_SHARED_STATE);
}

/** @brief Helper function for `do_gc_shared_state_changes()`.
 *
 * If the privacy state has been set to private, we kill our group's connection to the DHT.
 * Otherwise, we create a new connection with the DHT and flag an announcement.
 */
static void do_privacy_state_change(const GC_Session *_Nonnull c, GC_Chat *_Nonnull chat, void *_Nullable userdata)
{
    if (is_public_chat(chat)) {
        if (!m_create_group_connection(c->messenger, chat)) {
            LOGGER_ERROR(chat->log, "Failed to initialize group friend connection");
        } else {
            chat->update_self_announces = true;
        }
    } else {
        kill_group_friend_connection(c, chat);
        cleanup_gca(c->announces_list, get_chat_id(&chat->chat_public_key));
    }

    if (c->privacy_state != nullptr) {
        c->privacy_state(c->messenger, chat->group_number, chat->shared_state.privacy_state, userdata);
    }
}

/**
 * Compares old_shared_state with the chat instance's current shared state and triggers the
 * appropriate callbacks depending on what pieces of state information changed. Also
 * handles DHT announcement/removal if the privacy state changed.
 *
 * The initial retrieval of the shared state on group join will be ignored by this function.
 */
static void do_gc_shared_state_changes(const GC_Session *_Nonnull c, GC_Chat *_Nonnull chat, const GC_SharedState *_Nonnull old_shared_state,
                                       void *_Nullable userdata)
{
    /* Max peers changed */
    if (chat->shared_state.maxpeers != old_shared_state->maxpeers && c->peer_limit != nullptr) {
        c->peer_limit(c->messenger, chat->group_number, chat->shared_state.maxpeers, userdata);
    }

    /* privacy state changed */
    if (chat->shared_state.privacy_state != old_shared_state->privacy_state) {
        do_privacy_state_change(c, chat, userdata);
    }

    /* password changed */
    if (chat->shared_state.password_length != old_shared_state->password_length
            || sodium_memcmp(chat->shared_state.password, old_shared_state->password, old_shared_state->password_length) != 0) {

        if (c->password != nullptr) {
            c->password(c->messenger, chat->group_number, chat->shared_state.password,
                        chat->shared_state.password_length, userdata);
        }
    }

    /* topic lock state changed */
    if (chat->shared_state.topic_lock != old_shared_state->topic_lock && c->topic_lock != nullptr) {
        const Group_Topic_Lock lock_state = group_topic_lock_enabled(chat) ? TL_ENABLED : TL_DISABLED;
        c->topic_lock(c->messenger, chat->group_number, lock_state, userdata);
    }

    /* voice state changed */
    if (chat->shared_state.voice_state != old_shared_state->voice_state && c->voice_state != nullptr) {
        c->voice_state(c->messenger, chat->group_number, chat->shared_state.voice_state, userdata);
    }
}

/** @brief Sends a sync request to a random peer in the group with the specificed sync flags.
 *
 * Return true on success.
 */
static bool send_gc_random_sync_request(GC_Chat *_Nonnull chat, uint16_t sync_flags)
{
    GC_Connection *rand_gconn = random_gc_connection(chat);

    if (rand_gconn == nullptr) {
        return false;
    }

    return send_gc_sync_request(chat, rand_gconn, sync_flags);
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
 * Return 0 if error is currectly handled.
 * Return -1 on failure.
 */
static int handle_gc_shared_state_error(GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn)
{
    gcc_mark_for_deletion(gconn, chat->tcp_conn, GC_EXIT_TYPE_SYNC_ERR, nullptr, 0);

    if (chat->shared_state.version == 0) {
        chat->connection_state = CS_CONNECTING;
        return 0;
    }

    if (chat->num_peers <= 1) {
        return 0;
    }

    if (!send_gc_random_sync_request(chat, GF_STATE)) {
        return -1;
    }

    return 0;
}

/** @brief Handles a shared state packet and validates the new shared state.
 *
 * Return 0 if packet is successfully handled.
 * Return -1 if packet is invalid and this is not successfully handled.
 */
static int handle_gc_shared_state(const GC_Session *_Nonnull c, GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn, const uint8_t *_Nullable data,
                                  uint16_t length, void *_Nullable userdata)
{
    if (length < GC_SHARED_STATE_ENC_PACKET_SIZE) {
        return handle_gc_shared_state_error(chat, gconn);
    }

    const uint8_t *signature = data;
    const uint8_t *ss_data = data + SIGNATURE_SIZE;
    const uint16_t ss_length = length - SIGNATURE_SIZE;

    if (crypto_sign_verify_detached(signature, ss_data, GC_PACKED_SHARED_STATE_SIZE,
                                    get_sig_pk(&chat->chat_public_key)) == -1) {
        LOGGER_DEBUG(chat->log, "Failed to validate shared state signature");
        return handle_gc_shared_state_error(chat, gconn);
    }

    uint32_t version;
    net_unpack_u32(ss_data, &version);  // version is the first 4 bytes of shared state data payload

    if (version == 0 || version < chat->shared_state.version) {
        LOGGER_DEBUG(chat->log, "Invalid shared state version (got %u, expected >= %u)",
                     version, chat->shared_state.version);
        return 0;
    }

    const GC_SharedState old_shared_state = chat->shared_state;
    GC_SharedState new_shared_state;

    if (unpack_gc_shared_state(&new_shared_state, ss_data, ss_length) == 0) {
        LOGGER_WARNING(chat->log, "Failed to unpack shared state");
        return 0;
    }

    if (!validate_gc_shared_state(&new_shared_state)) {
        LOGGER_WARNING(chat->log, "Failed to validate shared state");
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

    do_gc_shared_state_changes(c, chat, &old_shared_state, userdata);

    return 0;
}

/** @brief Validates `data` containing a moderation list and unpacks it into the
 * shared state of `chat`.
 *
 * Return 1 if data is valid but mod list doesn't match shared state.
 * Return 0 if data is valid.
 * Return -1 if data is invalid.
 */
static int validate_unpack_mod_list(GC_Chat *_Nonnull chat, const uint8_t *_Nonnull data, uint16_t length, uint16_t num_mods)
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
        LOGGER_WARNING(chat->log, "failed to validate mod list hash");
        return 1;
    }

    if (mod_list_unpack(&chat->moderation, data, length, num_mods) == -1) {
        LOGGER_WARNING(chat->log, "failed to unpack mod list");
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
static int handle_gc_mod_list(const GC_Session *_Nonnull c, GC_Chat *_Nonnull chat, const uint8_t *_Nullable data, uint16_t length, void *_Nullable userdata)
{
    if (length < sizeof(uint16_t)) {
        return -1;
    }

    // Only send the moderation event if the mod list changed, as sync packets
    // send the same list again.
    uint8_t old_hash[MOD_MODERATION_HASH_SIZE];
    const bool had_hash = mod_list_make_hash(&chat->moderation, old_hash);

    // Only the founder can modify the list, so the founder is only out of sync after
    // restoring an older state whose mod list doesn't match the founder-signed hash.
    if (self_gc_is_founder(chat) && had_hash
            && memcmp(old_hash, chat->shared_state.mod_list_hash, MOD_MODERATION_HASH_SIZE) == 0) {
        return 0;
    }

    uint16_t num_mods;
    net_unpack_u16(data, &num_mods);

    const int unpack_ret = validate_unpack_mod_list(chat, data + sizeof(uint16_t), length - sizeof(uint16_t), num_mods);

    if (unpack_ret == 0) {
        update_gc_peer_roles(chat);

        uint8_t new_hash[MOD_MODERATION_HASH_SIZE];
        const bool changed = !had_hash || !mod_list_make_hash(&chat->moderation, new_hash)
                             || memcmp(old_hash, new_hash, MOD_MODERATION_HASH_SIZE) != 0;

        if (changed && chat->connection_state == CS_CONNECTED && c->moderation != nullptr) {
            c->moderation(c->messenger, chat->group_number, gc_invalid_peer_id(), gc_invalid_peer_id(), MV_MOD, userdata);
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

    send_gc_random_sync_request(chat, GF_STATE);

    return 0;
}

/** @brief Handles a sanctions list validation error and attempts to send a sync request to a random peer.
 *
 * Return 0 on success.
 * Return -1 on failure.
 */
static int handle_gc_sanctions_list_error(GC_Chat *_Nonnull chat)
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

    if (!send_gc_random_sync_request(chat, GF_STATE)) {
        return -1;
    }

    return 0;
}

/** @brief Unpacks a sanctions list packet into `sanctions` and validates it against the moderator list.
 *
 * @param sanctions must have room for `num_sanctions` entries.
 */
static bool unpack_checked_gc_sanctions_list(const GC_Chat *_Nonnull chat, const uint8_t *_Nonnull data, uint16_t length,
        Mod_Sanction *_Nonnull sanctions, uint16_t num_sanctions, Mod_Sanction_Creds *_Nonnull creds)
{
    const int unpacked_num = sanctions_list_unpack(sanctions, creds, num_sanctions, data + sizeof(uint16_t),
                             length - sizeof(uint16_t), nullptr);

    if (unpacked_num != num_sanctions) {
        LOGGER_WARNING(chat->log, "Failed to unpack sanctions list: %d", unpacked_num);
        return false;
    }

    if (!sanctions_list_check_integrity(&chat->moderation, creds, sanctions, num_sanctions)) {
        LOGGER_WARNING(chat->log, "Sanctions list failed integrity check");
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
static int handle_gc_sanctions_list(const GC_Session *_Nonnull c, GC_Chat *_Nonnull chat, const uint8_t *_Nullable data, uint16_t length,
                                    void *_Nullable userdata)
{
    if (length < sizeof(uint16_t)) {
        return -2;
    }

    uint16_t num_sanctions;
    net_unpack_u16(data, &num_sanctions);

    if (num_sanctions > MOD_MAX_NUM_SANCTIONS) {
        LOGGER_DEBUG(chat->log, "num_sanctions: %u exceeds maximum", num_sanctions);
        return handle_gc_sanctions_list_error(chat);
    }

    Mod_Sanction_Creds creds;

    if (num_sanctions == 0) {
        Mod_Sanction empty_sanction;

        if (!unpack_checked_gc_sanctions_list(chat, data, length, &empty_sanction, 0, &creds)) {
            return handle_gc_sanctions_list_error(chat);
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
        Mod_Sanction *sanctions = (Mod_Sanction *)mem_valloc(chat->mem, num_sanctions, sizeof(Mod_Sanction));

        if (sanctions == nullptr) {
            return -1;
        }

        if (!unpack_checked_gc_sanctions_list(chat, data, length, sanctions, num_sanctions, &creds)) {
            mem_delete(chat->mem, sanctions);
            return handle_gc_sanctions_list_error(chat);
        }

        const bool ours_counts = sanctions_list_signed_by_mods(&chat->moderation);

        if (ours_counts && creds.version < chat->moderation.sanctions_creds.version) {
            mem_delete(chat->mem, sanctions);
            return 0;
        }

        // this may occur if two mods change the sanctions list at the exact same time
        if (ours_counts && creds.version == chat->moderation.sanctions_creds.version
                && creds.checksum <= chat->moderation.sanctions_creds.checksum) {
            mem_delete(chat->mem, sanctions);
            return 0;
        }

        sanctions_list_cleanup(&chat->moderation);

        chat->moderation.sanctions_creds = creds;
        chat->moderation.sanctions = sanctions;
        chat->moderation.num_sanctions = num_sanctions;
    }

    update_gc_peer_roles(chat);

    if (chat->connection_state == CS_CONNECTED) {
        if (c->moderation != nullptr) {
            c->moderation(c->messenger, chat->group_number, gc_invalid_peer_id(), gc_invalid_peer_id(), MV_OBSERVER, userdata);
        }
    }

    return 0;
}

/** @brief Makes a mod_list packet.
 *
 * Returns length of packet data on success.
 * Returns -1 on failure.
 */
static int make_gc_mod_list_packet(const GC_Chat *_Nonnull chat, uint8_t *_Nonnull data, uint32_t data_size, uint16_t mod_list_size)
{
    if (data_size < sizeof(uint16_t) + mod_list_size) {
        return -1;
    }

    net_pack_u16(data, chat->moderation.num_mods);
    const uint16_t length = sizeof(uint16_t) + mod_list_size;

    if (mod_list_size > 0) {
        uint8_t *packed_mod_list = (uint8_t *)mem_balloc(chat->mem, mod_list_size);

        if (packed_mod_list == nullptr) {
            return -1;
        }

        if (!mod_list_pack(&chat->moderation, packed_mod_list, mod_list_size)) {
            mem_delete(chat->mem, packed_mod_list);
            return -1;
        }

        memcpy(data + sizeof(uint16_t), packed_mod_list, mod_list_size);

        mem_delete(chat->mem, packed_mod_list);
    }

    return length;
}

/** @brief Sends the moderator list to peer.
 *
 * Return true on success.
 */
static bool send_peer_mod_list(const GC_Chat *chat, GC_Connection *gconn)
{
    const uint16_t mod_list_size = chat->moderation.num_mods * MOD_LIST_ENTRY_SIZE;
    const uint16_t length = sizeof(uint16_t) + mod_list_size;
    uint8_t *packet = (uint8_t *)mem_balloc(chat->mem, length);

    if (packet == nullptr) {
        return false;
    }

    const int packet_len = make_gc_mod_list_packet(chat, packet, length, mod_list_size);

    if (packet_len != length) {
        mem_delete(chat->mem, packet);
        return false;
    }

    const bool ret = send_lossless_group_packet(chat, gconn, packet, length, GP_MOD_LIST);

    mem_delete(chat->mem, packet);

    return ret;
}

/** @brief Makes a sanctions list packet.
 *
 * Returns packet length on success.
 * Returns -1 on failure.
 */
static int make_gc_sanctions_list_packet(const GC_Chat *_Nonnull chat, uint8_t *_Nonnull data, uint16_t data_size)
{
    if (data_size < sizeof(uint16_t)) {
        return -1;
    }

    net_pack_u16(data, chat->moderation.num_sanctions);
    const uint16_t length = sizeof(uint16_t);

    const int packed_len = sanctions_list_pack(data + length, data_size - length, chat->moderation.sanctions,
                           chat->moderation.num_sanctions, &chat->moderation.sanctions_creds);

    if (packed_len < 0) {
        return -1;
    }

    return length + packed_len;
}

/** @brief Sends the sanctions list to peer.
 *
 * Returns true on success.
 */
static bool send_peer_sanctions_list(const GC_Chat *chat, GC_Connection *gconn)
{
    if (chat->moderation.sanctions_creds.version == 0) {
        return true;
    }

    const uint16_t packet_size = MOD_SANCTION_PACKED_SIZE * chat->moderation.num_sanctions +
                                 sizeof(uint16_t) + MOD_SANCTIONS_CREDS_SIZE;

    uint8_t *packet = (uint8_t *)mem_balloc(chat->mem, packet_size);

    if (packet == nullptr) {
        return false;
    }

    const int packet_len = make_gc_sanctions_list_packet(chat, packet, packet_size);

    if (packet_len == -1) {
        mem_delete(chat->mem, packet);
        return false;
    }

    const bool ret = send_lossless_group_packet(chat, gconn, packet, (uint16_t)packet_len, GP_SANCTIONS_LIST);

    mem_delete(chat->mem, packet);

    return ret;
}

/** @brief Sends the sanctions list to all peers in group.
 *
 * Returns true on success.
 */
static bool broadcast_gc_sanctions_list(const GC_Chat *_Nonnull chat)
{
    const uint16_t packet_size = MOD_SANCTION_PACKED_SIZE * chat->moderation.num_sanctions +
                                 sizeof(uint16_t) + MOD_SANCTIONS_CREDS_SIZE;

    uint8_t *packet = (uint8_t *)mem_balloc(chat->mem, packet_size);

    if (packet == nullptr) {
        return false;
    }

    const int packet_len = make_gc_sanctions_list_packet(chat, packet, packet_size);

    if (packet_len == -1) {
        mem_delete(chat->mem, packet);
        return false;
    }

    const bool ret = send_gc_lossless_packet_all_peers(chat, packet, (uint16_t)packet_len, GP_SANCTIONS_LIST);

    mem_delete(chat->mem, packet);

    return ret;
}

static bool founder_remove_self_sanctions(GC_Chat *_Nonnull chat)
{
    const uint8_t *const self_enc_pk = get_enc_key(&chat->self_public_key);

    while (sanctions_list_is_observer(&chat->moderation, self_enc_pk)) {
        if (!sanctions_list_remove_observer(&chat->moderation, self_enc_pk, nullptr)) {
            return false;
        }
    }

    return true;
}

/** @brief Removes the founder from the sanctions list and broadcasts the full list.
 *
 * The founder is never an observer. Sends the full sanctions list because older
 * releases ignore a single-observer removal packet targeting its own sender.
 *
 * Returns true if the founder was not on the list or was removed and broadcast.
 */
static bool founder_clear_self_sanction(GC_Chat *_Nonnull chat)
{
    if (!self_gc_is_founder(chat)) {
        return true;
    }

    if (!sanctions_list_is_observer(&chat->moderation, get_enc_key(&chat->self_public_key))) {
        return true;
    }

    if (!founder_remove_self_sanctions(chat)) {
        return false;
    }

    return broadcast_gc_sanctions_list(chat);
}

/** @brief Re-signs all sanctions list entries signed by public_sig_key and broadcasts
 * the updated sanctions list to all group peers.
 *
 * Also does this if public_sig_key only signed the list as a whole. New peers couldn't
 * verify it anymore. Removes any entries targeting the founder at the same time.
 *
 * Returns true on success.
 */
static bool update_gc_sanctions_list(GC_Chat *chat, const uint8_t *public_sig_key)
{
    const bool signed_list = memcmp(chat->moderation.sanctions_creds.sig_pk, public_sig_key, SIG_PUBLIC_KEY_SIZE) == 0;
    const uint16_t num_replaced = sanctions_list_replace_sig(&chat->moderation, public_sig_key);

    if (num_replaced == 0) {
        if (!signed_list) {
            return true;
        }

        if (!sanctions_list_make_creds(&chat->moderation)) {
            return false;
        }
    }

    if (self_gc_is_founder(chat) && !founder_remove_self_sanctions(chat)) {
        return false;
    }

    return broadcast_gc_sanctions_list(chat);
}

/** @brief Sends mod_list to all peers in group.
 *
 * Returns true on success.
 */
static bool broadcast_gc_mod_list(const GC_Chat *chat)
{
    const uint16_t mod_list_size = chat->moderation.num_mods * MOD_LIST_ENTRY_SIZE;
    const uint16_t length = sizeof(uint16_t) + mod_list_size;
    uint8_t *packet = (uint8_t *)mem_balloc(chat->mem, length);

    if (packet == nullptr) {
        return false;
    }

    const int packet_len = make_gc_mod_list_packet(chat, packet, length, mod_list_size);

    if (packet_len != length) {
        mem_delete(chat->mem, packet);
        return false;
    }

    const bool ret = send_gc_lossless_packet_all_peers(chat, packet, length, GP_MOD_LIST);

    mem_delete(chat->mem, packet);

    return ret;
}

/** @brief Sends a parting signal to the group.
 *
 * Returns 0 on success.
 * Returns -1 if the message is too long.
 * Returns -2 if the packet failed to send.
 */
static int send_gc_self_exit(const GC_Chat *_Nonnull chat, const uint8_t *_Nullable partmessage, uint16_t length)
{
    if (length > MAX_GC_PART_MESSAGE_SIZE) {
        return -1;
    }

    if (!send_gc_broadcast_message(chat, partmessage, length, GM_PEER_EXIT)) {
        return -2;
    }

    return 0;
}

/** @brief Handles a peer exit broadcast. */
static void handle_gc_peer_exit(const GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn, const uint8_t *_Nullable data, uint16_t length)
{
    if (length > MAX_GC_PART_MESSAGE_SIZE) {
        length = MAX_GC_PART_MESSAGE_SIZE;
    }

    gcc_mark_for_deletion(gconn, chat->tcp_conn, GC_EXIT_TYPE_QUIT, data, length);
}

int gc_set_self_nick(const Messenger *m, int group_number, const uint8_t *nick, uint16_t length)
{
    const GC_Session *c = m->group_handler;
    const GC_Chat *chat = gc_get_group(c, group_number);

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

    if (!send_gc_broadcast_message(chat, nick, length, GM_NICK)) {
        return -4;
    }

    return 0;
}

int gc_get_peer_nick(const GC_Chat *chat, GC_Peer_Id peer_id, uint8_t *name, uint32_t name_size)
{
    const int peer_number = get_peer_number_of_peer_id(chat, peer_id);

    const GC_Peer *peer = get_gc_peer(chat, peer_number);

    if (peer == nullptr) {
        return -1;
    }

    if (peer->nick_length == 0) {
        return 0;
    }

    if (name == nullptr || name_size < peer->nick_length) {
        return -2;
    }

    memcpy(name, peer->nick, peer->nick_length);
    return peer->nick_length;
}

int gc_get_peer_nick_size(const GC_Chat *chat, GC_Peer_Id peer_id)
{
    const int peer_number = get_peer_number_of_peer_id(chat, peer_id);

    const GC_Peer *peer = get_gc_peer(chat, peer_number);

    if (peer == nullptr) {
        return -1;
    }

    return peer->nick_length;
}

/** @brief Handles a nick change broadcast.
 *
 * Return 0 if packet is handled correctly.
 * Return -1 on failure.
 */
static int handle_gc_nick(const GC_Session *_Nonnull c, GC_Chat *_Nonnull chat, GC_Peer *_Nonnull peer, const uint8_t *_Nonnull nick,
                          uint16_t length, void *_Nullable userdata)
{
    /* If this happens malicious behaviour is highly suspect */
    if (length == 0 || length > MAX_GC_NICK_SIZE) {
        GC_Connection *gconn = &peer->gconn;
        gcc_mark_for_deletion(gconn, chat->tcp_conn, GC_EXIT_TYPE_SYNC_ERR, nullptr, 0);
        LOGGER_WARNING(chat->log, "Invalid nick length (%u) for peer (id:%u)", length, gc_peer_id_to_int(peer->peer_id));
        return -1;
    }

    memcpy(peer->nick, nick, length);
    peer->nick_length = length;

    if (c->nick_change != nullptr) {
        c->nick_change(c->messenger, chat->group_number, peer->peer_id, nick, length, userdata);
    }

    return 0;
}

/** @brief Copies peer_number's public key to `public_key`.
 *
 * Returns 0 on success.
 * Returns -1 if peer_number is invalid.
 * Returns -2 if `public_key` is null.
 */
static int get_gc_peer_public_key(const GC_Chat *chat, int peer_number, uint8_t *public_key)
{
    const GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return -1;
    }

    if (public_key == nullptr) {
        return -2;
    }

    memcpy(public_key, gconn->addr.public_key.enc, ENC_PUBLIC_KEY_SIZE);

    return 0;
}

int gc_get_peer_public_key_by_peer_id(const GC_Chat *chat, GC_Peer_Id peer_id, uint8_t *public_key)
{
    const int peer_number = get_peer_number_of_peer_id(chat, peer_id);

    const GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return -1;
    }

    if (public_key == nullptr) {
        return -2;
    }

    memcpy(public_key, gconn->addr.public_key.enc, ENC_PUBLIC_KEY_SIZE);

    return 0;
}

/** @brief Puts a string of the IP associated with `ip_port` in `ip_str` if the
 * connection is direct, otherwise puts a placeholder in the buffer indicating that
 * the IP cannot be displayed.
 */
static void get_gc_ip_ntoa(const IP_Port *_Nonnull ip_port, Ip_Ntoa *_Nonnull ip_str)
{
    net_ip_ntoa(&ip_port->ip, ip_str);

    if (!ip_str->ip_is_valid) {
        ip_str->buf[0] = '-';
        ip_str->buf[1] = '\0';
        ip_str->length = 1;
    }
}

int gc_get_peer_ip_address_size(const GC_Chat *chat, GC_Peer_Id peer_id)
{
    const int peer_number = get_peer_number_of_peer_id(chat, peer_id);
    const GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return -1;
    }

    const IP_Port *ip_port = peer_number == 0 ? &chat->self_ip_port : &gconn->addr.ip_port;

    Ip_Ntoa ip_str;
    get_gc_ip_ntoa(ip_port, &ip_str);

    return ip_str.length;
}

int gc_get_peer_ip_address(const GC_Chat *chat, GC_Peer_Id peer_id, uint8_t *ip_addr, uint32_t ip_addr_size)
{
    const int peer_number = get_peer_number_of_peer_id(chat, peer_id);
    const GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return -1;
    }

    const IP_Port *ip_port = peer_number == 0 ? &chat->self_ip_port : &gconn->addr.ip_port;

    Ip_Ntoa ip_str;
    get_gc_ip_ntoa(ip_port, &ip_str);

    if (ip_addr == nullptr || ip_addr_size < ip_str.length) {
        return -2;
    }

    memcpy(ip_addr, ip_str.buf, ip_str.length);

    return 0;
}

unsigned int gc_get_peer_connection_status(const GC_Chat *chat, GC_Peer_Id peer_id)
{
    const int peer_number = get_peer_number_of_peer_id(chat, peer_id);

    if (peer_number_is_self(peer_number)) {
        return chat->self_udp_status ==  SELF_UDP_STATUS_NONE ? 1 : 2;
    }

    const GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return 0;
    }

    if (gcc_conn_is_direct(chat->mono_time, gconn)) {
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
static int make_gc_topic_packet(const GC_Chat *_Nonnull chat, uint8_t *_Nonnull data, uint16_t length)
{
    if (length < SIGNATURE_SIZE + chat->topic_info.length + GC_MIN_PACKED_TOPIC_INFO_SIZE) {
        return -1;
    }

    memcpy(data, chat->topic_sig, SIGNATURE_SIZE);
    uint16_t data_length = SIGNATURE_SIZE;

    const uint16_t packed_len = pack_gc_topic_info(data + data_length, length - data_length, &chat->topic_info);
    data_length += packed_len;

    if (packed_len != chat->topic_info.length + GC_MIN_PACKED_TOPIC_INFO_SIZE) {
        return -1;
    }

    return data_length;
}

/** @brief Sends the group topic to peer.
 *
 * Returns true on success.
 */
static bool send_peer_topic(const GC_Chat *chat, GC_Connection *gconn)
{
    const uint16_t packet_buf_size = SIGNATURE_SIZE + chat->topic_info.length + GC_MIN_PACKED_TOPIC_INFO_SIZE;
    uint8_t *packet = (uint8_t *)mem_balloc(chat->mem, packet_buf_size);

    if (packet == nullptr) {
        return false;
    }

    const int packet_len = make_gc_topic_packet(chat, packet, packet_buf_size);

    if (packet_len != packet_buf_size) {
        mem_delete(chat->mem, packet);
        return false;
    }

    if (!send_lossless_group_packet(chat, gconn, packet, packet_buf_size, GP_TOPIC)) {
        mem_delete(chat->mem, packet);
        return false;
    }

    mem_delete(chat->mem, packet);

    return true;
}

/**
 * @brief Initiates a session key rotation with peer designated by `gconn`.
 *
 * Return true on success.
 */
static bool send_peer_key_rotation_request(const GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn)
{
    // Only the peer closest to the chat_id sends requests. This is to prevent both peers from sending
    // requests at the same time and ending up with a different resulting shared key
    if (!gconn->self_is_closer) {
        return false;
    }

    uint8_t packet[1 + ENC_PUBLIC_KEY_SIZE];

    net_pack_bool(&packet[0], false); // request type

    create_gc_session_keypair(chat->log, chat->rng, gconn->session_public_key, gconn->session_keys->secret_key);

    // copy new session public key to packet
    memcpy(packet + 1, gconn->session_public_key, ENC_PUBLIC_KEY_SIZE);

    if (!send_lossless_group_packet(chat, gconn, packet, sizeof(packet), GP_KEY_ROTATION)) {
        return false;
    }

    gconn->pending_key_rotation_request = true;

    return true;
}

/** @brief Sends the group topic to all group members.
 *
 * Returns true on success.
 */
static bool broadcast_gc_topic(const GC_Chat *_Nonnull chat)
{
    const uint16_t packet_buf_size = SIGNATURE_SIZE + chat->topic_info.length + GC_MIN_PACKED_TOPIC_INFO_SIZE;
    uint8_t *packet = (uint8_t *)mem_balloc(chat->mem, packet_buf_size);

    if (packet == nullptr) {
        return false;
    }

    const int packet_len = make_gc_topic_packet(chat, packet, packet_buf_size);

    if (packet_len != packet_buf_size) {
        mem_delete(chat->mem, packet);
        return false;
    }

    const bool ret = send_gc_lossless_packet_all_peers(chat, packet, packet_buf_size, GP_TOPIC);

    mem_delete(chat->mem, packet);

    return ret;
}

int gc_set_topic(GC_Chat *chat, const uint8_t *topic, uint16_t length)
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

    const GC_TopicInfo old_topic_info = chat->topic_info;

    uint8_t old_topic_sig[SIGNATURE_SIZE];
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
        assert(topic != nullptr);
        memcpy(chat->topic_info.topic, topic, length);
    } else {
        memzero(chat->topic_info.topic, sizeof(chat->topic_info.topic));
    }

    memcpy(chat->topic_info.public_sig_key, get_sig_pk(&chat->self_public_key), SIG_PUBLIC_KEY_SIZE);

    chat->topic_info.checksum = get_gc_topic_checksum(&chat->topic_info);

    const uint16_t packet_buf_size = length + GC_MIN_PACKED_TOPIC_INFO_SIZE;
    uint8_t *packed_topic = (uint8_t *)mem_balloc(chat->mem, packet_buf_size);

    if (packed_topic == nullptr) {
        return -3;
    }

    int err = -3;

    const uint16_t packed_len = pack_gc_topic_info(packed_topic, packet_buf_size, &chat->topic_info);

    if (packed_len != packet_buf_size) {
        goto ON_ERROR;
    }

    if (crypto_sign_detached(chat->topic_sig, nullptr, packed_topic, packet_buf_size,
                             get_sig_sk(&chat->secrets->self_secret_key)) == -1) {
        goto ON_ERROR;
    }

    if (!founder_clear_self_sanction(chat)) {
        err = -4;
        goto ON_ERROR;
    }

    if (!broadcast_gc_topic(chat)) {
        err = -4;
        goto ON_ERROR;
    }

    // The founder may only have signed the same topic again.
    if (chat->topic_info.checksum != old_topic_info.checksum) {
        chat->topic_prev_checksum = old_topic_info.checksum;
    }

    chat->topic_time_set = mono_time_get(chat->mono_time);

    mem_delete(chat->mem, packed_topic);
    return 0;

ON_ERROR:
    chat->topic_info = old_topic_info;
    memcpy(chat->topic_sig, old_topic_sig, SIGNATURE_SIZE);
    mem_delete(chat->mem, packed_topic);
    return err;
}

bool gc_get_topic(const GC_Chat *chat, uint8_t *topic, uint32_t topic_size)
{
    if (chat->topic_info.length == 0) {
        return true;
    }

    if (topic == nullptr || topic_size < chat->topic_info.length) {
        return false;
    }

    memcpy(topic, chat->topic_info.topic, chat->topic_info.length);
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
static bool update_gc_topic(GC_Chat *chat, const uint8_t *public_sig_key)
{
    if (memcmp(public_sig_key, chat->topic_info.public_sig_key, SIG_PUBLIC_KEY_SIZE) != 0) {
        return true;
    }

    LOGGER_TRACE(chat->log, "founder is re-signing topic");
    return gc_set_topic(chat, chat->topic_info.topic, chat->topic_info.length) == 0;
}

/** @brief Validates `topic_info`.
 *
 * Return true if topic info is valid.
 */
static bool handle_gc_topic_validate(const GC_Chat *_Nonnull chat, const GC_Peer *_Nonnull peer, const GC_TopicInfo *_Nonnull topic_info, bool topic_lock_enabled)
{
    if (topic_info->checksum != get_gc_topic_checksum(topic_info)) {
        LOGGER_WARNING(chat->log, "received invalid topic checksum");
        return false;
    }

    if (topic_lock_enabled) {
        if (!mod_list_verify_sig_pk(&chat->moderation, topic_info->public_sig_key)) {
            LOGGER_DEBUG(chat->log, "Invalid topic signature (bad credentials)");
            return false;
        }

        if (topic_info->version < chat->topic_info.version && own_topic_counts(chat)) {
            return false;
        }
    } else {
        // When we join, we get the first topic from a peer that we don't know yet.
        const bool joining = chat->connection_state != CS_CONNECTED;

        if (!joining && !peer->gconn.confirmed) {
            LOGGER_DEBUG(chat->log, "Ignoring topic from an unconfirmed peer");
            return false;
        }

        uint8_t public_enc_key[ENC_PUBLIC_KEY_SIZE];

        if (gc_get_enc_pk_from_sig_pk(chat, public_enc_key, topic_info->public_sig_key)) {
            if (!mod_list_verify_sig_pk(&chat->moderation, topic_info->public_sig_key)
                    && sanctions_list_is_observer(&chat->moderation, public_enc_key)) {
                LOGGER_DEBUG(chat->log, "Invalid topic signature (sanctioned peer attempted to change topic)");
                return false;
            }
        } else if (!joining && peer->role == GR_OBSERVER) {
            // The setter may have left, but observers could also make a new key.
            LOGGER_DEBUG(chat->log, "Invalid topic signature (observer sent the topic of an unknown peer)");
            return false;
        }

        // When we just connected, an old topic is better than none.
        const bool accept_old = !own_topic_counts(chat)
                                && !mono_time_is_timeout(chat->mono_time, chat->time_connected, GC_PING_TIMEOUT);

        if (topic_info->version == chat->shared_state.topic_lock || accept_old) {
            // If several members change the topic at once, the founder decides.
            if (peer->role != GR_FOUNDER && own_topic_counts(chat) && chat->topic_prev_checksum == topic_info->checksum &&
                    !mono_time_is_timeout(chat->mono_time, chat->topic_time_set, GC_CONFIRMED_PEER_TIMEOUT)) {
                LOGGER_DEBUG(chat->log, "Topic reversion (probable sync error)");
                return false;
            }

            return true;
        }

        // the topic version should never change when the topic lock is disabled except when
        // the founder changes the topic prior to enabling the lock
        if (!(peer->role == GR_FOUNDER && topic_info->version == chat->shared_state.topic_lock + 1)) {
            LOGGER_ERROR(chat->log, "topic version %u differs from topic lock %u", topic_info->version,
                         chat->shared_state.topic_lock);
            return false;
        }
    }

    return true;
}

static bool unpack_signed_gc_topic(const Logger *_Nonnull log, GC_TopicInfo *_Nonnull topic_info, const uint8_t *_Nonnull data,
                                   uint16_t length)
{
    if (length < SIGNATURE_SIZE + GC_MIN_PACKED_TOPIC_INFO_SIZE) {
        return false;
    }

    const uint16_t info_length = length - SIGNATURE_SIZE;

    if (unpack_gc_topic_info(topic_info, data + SIGNATURE_SIZE, info_length) != info_length) {
        LOGGER_WARNING(log, "failed to unpack topic");
        return false;
    }

    const uint8_t *signature = data;

    if (crypto_sign_verify_detached(signature, data + SIGNATURE_SIZE, info_length,
                                    topic_info->public_sig_key) == -1) {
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
static int handle_gc_topic(const GC_Session *_Nonnull c, GC_Chat *_Nonnull chat, const GC_Peer *_Nonnull peer, const uint8_t *_Nullable data,
                           uint16_t length, void *_Nullable userdata)
{
    if (length < SIGNATURE_SIZE + GC_MIN_PACKED_TOPIC_INFO_SIZE) {
        return -1;
    }

    const uint16_t old_checksum = chat->topic_info.checksum;

    const uint8_t *signature = data;

    // We get most topics twice, because the founder sends them again.
    if (memcmp(signature, chat->topic_sig, SIGNATURE_SIZE) == 0) {
        return 0;
    }

    GC_TopicInfo topic_info;

    if (!unpack_signed_gc_topic(chat->log, &topic_info, data, length)) {
        return 0;
    }

    const bool topic_lock_enabled = group_topic_lock_enabled(chat);

    if (!handle_gc_topic_validate(chat, peer, &topic_info, topic_lock_enabled)) {
        return 0;
    }

    // prevents sync issues from triggering the callback needlessly
    const bool skip_callback = chat->topic_info.length == topic_info.length
                               && memcmp(chat->topic_info.topic, topic_info.topic, topic_info.length) == 0;

    if (topic_info.checksum != old_checksum) {
        chat->topic_prev_checksum = old_checksum;
    }

    chat->topic_time_set = mono_time_get(chat->mono_time);
    chat->topic_info = topic_info;
    memcpy(chat->topic_sig, signature, SIGNATURE_SIZE);

    if (!skip_callback && chat->connection_state == CS_CONNECTED) {
        if (gc_get_self_role(chat) == GR_FOUNDER) {
            broadcast_gc_topic(chat);
        }

        if (c->topic_change != nullptr) {
            const int setter_peer_number = get_peer_number_of_sig_pk(chat, topic_info.public_sig_key);
            const GC_Peer_Id peer_id = setter_peer_number >= 0 ? chat->peers[setter_peer_number].peer_id : gc_unknown_peer_id();
            uint8_t public_key[ENC_PUBLIC_KEY_SIZE] = {0};

            if (setter_peer_number >= 0) {
                const GC_Connection *setter_gconn = get_gc_connection(chat, setter_peer_number);

                if (setter_gconn != nullptr) {
                    memcpy(public_key, setter_gconn->addr.public_key.enc, ENC_PUBLIC_KEY_SIZE);
                }
            }

            c->topic_change(c->messenger, chat->group_number, peer_id, public_key, topic_info.topic, topic_info.length, userdata);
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
static int handle_gc_key_exchange(const GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn, const uint8_t *_Nullable data, uint16_t length)
{
    if (length < 1 + ENC_PUBLIC_KEY_SIZE) {
        return -1;
    }

    bool is_response;
    net_unpack_bool(&data[0], &is_response);

    const uint8_t *sender_public_session_key = data + 1;

    if (is_response) {
        if (!gconn->pending_key_rotation_request) {
            LOGGER_WARNING(chat->log, "got unsolicited key rotation response from peer %u", gconn->public_key_hash);
            return 0;
        }

        memcpy(gconn->session_keys->other_shared_key, gconn->session_keys->shared_key, CRYPTO_SHARED_KEY_SIZE);

        // now that we have response we can compute our new shared key and begin using it
        if (!gcc_make_session_shared_key(gconn, sender_public_session_key)) {
            LOGGER_WARNING(chat->log, "failed generating session shared key with peer %u", gconn->public_key_hash);
            return -2;
        }

        gconn->has_old_shared_key = true;
        gconn->pending_key_rotation_request = false;

        return 0;
    }

    // key generation is pretty cpu intensive so we make sure a peer can't DOS us by spamming requests
    if (!mono_time_is_timeout(chat->mono_time, gconn->last_key_rotation, GC_KEY_ROTATION_TIMEOUT / 2)) {
        return 0;
    }

    create_gc_session_keypair(chat->log, chat->rng, gconn->session_public_key, gconn->session_keys->secret_key);

    // equivalent to gcc_make_session_shared_key()
    if (encrypt_precompute(sender_public_session_key, gconn->session_keys->secret_key, gconn->session_keys->other_shared_key) != 0) {
        return -2;
    }

    memcpy(gconn->peer_session_public_key, sender_public_session_key, ENC_PUBLIC_KEY_SIZE);

    uint8_t response[1 + ENC_PUBLIC_KEY_SIZE];
    net_pack_bool(&response[0], true);
    memcpy(response + 1, gconn->session_public_key, ENC_PUBLIC_KEY_SIZE);

    if (!send_lossless_group_packet(chat, gconn, response, sizeof(response), GP_KEY_ROTATION)) {
        return -3;
    }

    // We keep using the old key until the peer has our response, as it can get lost.
    gconn->has_new_shared_key = true;
    gconn->last_key_rotation = mono_time_get(chat->mono_time);

    return 0;
}

bool gc_get_group_name(const GC_Chat *chat, uint8_t *group_name, uint32_t group_name_size)
{
    if (chat->shared_state.group_name_len == 0) {
        return true;
    }

    if (group_name == nullptr || group_name_size < chat->shared_state.group_name_len) {
        return false;
    }

    memcpy(group_name, chat->shared_state.group_name, chat->shared_state.group_name_len);
    return true;
}

uint16_t gc_get_group_name_size(const GC_Chat *chat)
{
    return chat->shared_state.group_name_len;
}

bool gc_get_password(const GC_Chat *chat, uint8_t *password, uint32_t password_size)
{
    if (chat->shared_state.password_length == 0) {
        return true;
    }

    if (password == nullptr || password_size < chat->shared_state.password_length) {
        return false;
    }

    memcpy(password, chat->shared_state.password, chat->shared_state.password_length);
    return true;
}

uint16_t gc_get_password_size(const GC_Chat *chat)
{
    return chat->shared_state.password_length;
}

int gc_founder_set_password(GC_Chat *chat, const uint8_t *password, uint16_t password_length)
{
    if (!self_gc_is_founder(chat)) {
        return -1;
    }

    const uint16_t oldlen = chat->shared_state.password_length;
    uint8_t *oldpasswd = memdup(chat->mem, chat->shared_state.password, oldlen);

    if (oldpasswd == nullptr && oldlen > 0) {
        return -4;
    }

    if (!set_gc_password_local(chat, password, password_length)) {
        mem_delete(chat->mem, oldpasswd);
        return -2;
    }

    if (!sign_gc_shared_state(chat)) {
        set_gc_password_local(chat, oldpasswd, oldlen);
        mem_delete(chat->mem, oldpasswd);
        return -2;
    }

    mem_delete(chat->mem, oldpasswd);

    if (!broadcast_gc_shared_state(chat)) {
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
static int validate_unpack_gc_set_mod(GC_Chat *_Nonnull chat, int peer_number, const uint8_t *_Nonnull data, uint16_t length, bool add_mod)
{
    int target_peer_number;
    uint8_t mod_data[MOD_LIST_ENTRY_SIZE];

    if (add_mod) {
        if (length < 1 + MOD_LIST_ENTRY_SIZE) {
            return -1;
        }

        memcpy(mod_data, data + 1, MOD_MODERATION_HASH_SIZE);
        target_peer_number = get_peer_number_of_sig_pk(chat, mod_data);

        if (!gc_peer_number_is_valid(chat, target_peer_number)) {
            return -2;
        }

        const Group_Role target_role = chat->peers[target_peer_number].role;

        if (target_role != GR_USER) {
            return -3;
        }

        if (!mod_list_add_entry(&chat->moderation, mod_data)) {
            return -4;
        }
    } else {
        memcpy(mod_data, data + 1, SIG_PUBLIC_KEY_SIZE);
        target_peer_number = get_peer_number_of_sig_pk(chat, mod_data);

        if (!gc_peer_number_is_valid(chat, target_peer_number)) {
            return -2;
        }

        const Group_Role target_role = chat->peers[target_peer_number].role;

        if (target_role != GR_MODERATOR) {
            return -3;
        }

        if (!mod_list_remove_entry(&chat->moderation, mod_data)) {
            return -4;
        }
    }

    update_gc_peer_roles(chat);

    return target_peer_number;
}

/** @brief Handles a moderator set broadcast.
 *
 * Return 0 if packet is handled correctly.
 * Return -1 if packet has invalid size.
 * Return -2 if the packet contains invalid data.
 * Return -3 if `peer_number` does not designate a valid peer.
 */
static int handle_gc_set_mod(const GC_Session *_Nonnull c, GC_Chat *_Nonnull chat, int peer_number, const uint8_t *_Nonnull data,
                             uint16_t length, void *_Nullable userdata)
{
    if (length < 1 + SIG_PUBLIC_KEY_SIZE) {
        return -1;
    }

    const GC_Peer *setter_peer = get_gc_peer(chat, peer_number);

    if (setter_peer == nullptr) {
        return -3;
    }

    if (setter_peer->role != GR_FOUNDER) {
        return 0;
    }

    bool add_mod;
    net_unpack_bool(&data[0], &add_mod);

    const int target_peer_number = validate_unpack_gc_set_mod(chat, peer_number, data, length, add_mod);

    if (target_peer_number == -1) {
        return -2;
    }

    const GC_Peer *target_peer = get_gc_peer(chat, target_peer_number);

    if (target_peer == nullptr) {
        return 0;
    }

    if (c->moderation != nullptr) {
        c->moderation(c->messenger, chat->group_number, setter_peer->peer_id, target_peer->peer_id,
                      add_mod ? MV_MOD : MV_USER, userdata);
    }

    return 0;
}

/** @brief Sends a set mod broadcast to the group.
 *
 * Return true on success.
 */
static bool send_gc_set_mod(const GC_Chat *_Nonnull chat, const GC_Connection *_Nonnull gconn, bool add_mod)
{
    const uint16_t length = 1 + SIG_PUBLIC_KEY_SIZE;
    uint8_t *data = (uint8_t *)mem_balloc(chat->mem, length);

    if (data == nullptr) {
        return false;
    }

    net_pack_bool(&data[0], add_mod);

    memcpy(data + 1, get_sig_pk(&gconn->addr.public_key), SIG_PUBLIC_KEY_SIZE);

    if (!send_gc_broadcast_message(chat, data, length, GM_SET_MOD)) {
        mem_delete(chat->mem, data);
        return false;
    }

    mem_delete(chat->mem, data);

    return true;
}

/**
 * Adds or removes the peer designated by gconn from moderator list if `add_mod` is true or false respectively.
 * Re-signs and re-distributes an updated mod_list hash.
 *
 * Returns true on success.
 */
static bool founder_gc_set_moderator(GC_Chat *_Nonnull chat, const GC_Connection *_Nonnull gconn, bool add_mod)
{
    if (!self_gc_is_founder(chat)) {
        return false;
    }

    if (add_mod) {
        if (chat->moderation.num_mods >= MOD_MAX_NUM_MODERATORS) {
            if (!prune_gc_mod_list(chat)) {
                return false;
            }
        }

        if (!mod_list_add_entry(&chat->moderation, get_sig_pk(&gconn->addr.public_key))) {
            return false;
        }
    } else {
        if (!mod_list_remove_entry(&chat->moderation, get_sig_pk(&gconn->addr.public_key))) {
            return false;
        }

        if (!update_gc_sanctions_list(chat, get_sig_pk(&gconn->addr.public_key))
                || !update_gc_topic(chat, get_sig_pk(&gconn->addr.public_key))) {
            return false;
        }
    }

    uint8_t old_hash[MOD_MODERATION_HASH_SIZE];
    memcpy(old_hash, chat->shared_state.mod_list_hash, MOD_MODERATION_HASH_SIZE);

    if (!mod_list_make_hash(&chat->moderation, chat->shared_state.mod_list_hash)) {
        return false;
    }

    if (!sign_gc_shared_state(chat) || !broadcast_gc_shared_state(chat)) {
        memcpy(chat->shared_state.mod_list_hash, old_hash, MOD_MODERATION_HASH_SIZE);
        return false;
    }

    return send_gc_set_mod(chat, gconn, add_mod);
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
static int validate_unpack_observer_entry(GC_Chat *_Nonnull chat, const uint8_t *_Nonnull data, uint16_t length, const uint8_t *_Nonnull public_key, bool add_obs)
{
    Mod_Sanction_Creds creds;

    if (add_obs) {
        Mod_Sanction sanction;

        if (sanctions_list_unpack(&sanction, &creds, 1, data, length, nullptr) != 1) {
            return -1;
        }

        // this may occur if two mods change the sanctions list at the exact same time
        if (creds.version == chat->moderation.sanctions_creds.version
                && creds.checksum <= chat->moderation.sanctions_creds.checksum) {
            return 1;
        }

        if (sanctions_list_entry_exists(&chat->moderation, &sanction)
                || !sanctions_list_add_entry(&chat->moderation, &sanction, &creds)) {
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

        if (!sanctions_list_is_observer(&chat->moderation, public_key)
                || !sanctions_list_remove_observer(&chat->moderation, public_key, &creds)) {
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
static int handle_gc_set_observer(const GC_Session *_Nonnull c, GC_Chat *_Nonnull chat, int peer_number, const uint8_t *_Nonnull data,
                                  uint16_t length, void *_Nullable userdata)
{
    if (length <= 1 + EXT_PUBLIC_KEY_SIZE) {
        return -1;
    }

    const GC_Peer *setter_peer = get_gc_peer(chat, peer_number);

    if (setter_peer == nullptr) {
        return -3;
    }

    if (setter_peer->role > GR_MODERATOR) {
        LOGGER_DEBUG(chat->log, "peer with insufficient permissions tried to modify sanctions list");
        return 0;
    }

    bool add_obs;
    net_unpack_bool(&data[0], &add_obs);

    const uint8_t *public_key = data + 1;

    const int target_peer_number = get_peer_number_of_enc_pk(chat, public_key, false);

    if (target_peer_number == peer_number) {
        return -2;
    }

    const GC_Peer *target_peer = get_gc_peer(chat, target_peer_number);

    if (target_peer != nullptr) {
        if ((add_obs && target_peer->role != GR_USER) || (!add_obs && target_peer->role != GR_OBSERVER)) {
            return 0;
        }
    }

    const int ret = validate_unpack_observer_entry(chat,
                    data + 1 + EXT_PUBLIC_KEY_SIZE,
                    length - 1 - EXT_PUBLIC_KEY_SIZE,
                    public_key, add_obs);

    if (ret == -1) {
        return -2;
    }

    if (ret == 1) {
        return 0;
    }

    update_gc_peer_roles(chat);

    if (target_peer != nullptr) {
        if (c->moderation != nullptr) {
            c->moderation(c->messenger, chat->group_number, setter_peer->peer_id, target_peer->peer_id,
                          add_obs ? MV_OBSERVER : MV_USER, userdata);
        }
    }

    return 0;
}

/** @brief Broadcasts observer role data to the group.
 *
 * Returns true on success.
 */
static bool send_gc_set_observer(const GC_Chat *chat, const Extended_Public_Key *target_ext_pk, const uint8_t *sanction_data, uint16_t length, bool add_obs)
{
    const uint16_t packet_len = 1 + ENC_PUBLIC_KEY_SIZE + SIG_PUBLIC_KEY_SIZE + length;
    uint8_t *packet = (uint8_t *)mem_balloc(chat->mem, packet_len);

    if (packet == nullptr) {
        return false;
    }

    net_pack_bool(&packet[0], add_obs);

    memcpy(packet + 1, target_ext_pk->enc, ENC_PUBLIC_KEY_SIZE);
    memcpy(packet + 1 + ENC_PUBLIC_KEY_SIZE, target_ext_pk->sig, SIG_PUBLIC_KEY_SIZE);
    memcpy(packet + 1 + ENC_PUBLIC_KEY_SIZE + SIG_PUBLIC_KEY_SIZE, sanction_data, length);

    if (!send_gc_broadcast_message(chat, packet, packet_len, GM_SET_OBSERVER)) {
        mem_delete(chat->mem, packet);
        return false;
    }

    mem_delete(chat->mem, packet);

    return true;
}

/** @brief Adds or removes peer_number from the observer list if add_obs is true or false respectively.
 * Broadcasts this change to the entire group.
 *
 * Returns true on success.
 */
static bool mod_gc_set_observer(GC_Chat *_Nonnull chat, int peer_number, bool add_obs)
{
    const GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return false;
    }

    if (gc_get_self_role(chat) >= GR_USER) {
        return false;
    }

    uint8_t sanction_data[MOD_SANCTION_PACKED_SIZE + MOD_SANCTIONS_CREDS_SIZE];
    uint16_t length = 0;

    if (add_obs) {
        if (chat->moderation.num_sanctions >= MOD_MAX_NUM_SANCTIONS) {
            if (!prune_gc_sanctions_list(chat)) {
                return false;
            }
        }

        // if sanctioned peer set the topic we need to overwrite his signature and redistribute
        // topic info
        const int setter_peer_number = get_peer_number_of_sig_pk(chat, chat->topic_info.public_sig_key);

        if (setter_peer_number == peer_number) {
            if (gc_set_topic(chat, chat->topic_info.topic, chat->topic_info.length) != 0) {
                return false;
            }
        }

        Mod_Sanction sanction;

        if (!sanctions_list_make_entry(&chat->moderation, gconn->addr.public_key.enc, &sanction, SA_OBSERVER)) {
            LOGGER_WARNING(chat->log, "sanctions_list_make_entry failed in mod_gc_set_observer");
            return false;
        }

        const int packed_len = sanctions_list_pack(sanction_data, sizeof(sanction_data), &sanction, 1,
                               &chat->moderation.sanctions_creds);

        if (packed_len == -1) {
            return false;
        }

        length += packed_len;
    } else {
        if (!sanctions_list_remove_observer(&chat->moderation, gconn->addr.public_key.enc, nullptr)) {
            LOGGER_WARNING(chat->log, "failed to remove sanction");
            return false;
        }

        const uint16_t packed_len = sanctions_creds_pack(&chat->moderation.sanctions_creds, sanction_data);

        if (packed_len != MOD_SANCTIONS_CREDS_SIZE) {
            return false;
        }

        length += packed_len;
    }

    if (length > sizeof(sanction_data)) {
        LOGGER_FATAL(chat->log, "Invalid sanction data length: %u", length);
        return false;
    }

    update_gc_peer_roles(chat);

    return send_gc_set_observer(chat, &gconn->addr.public_key, sanction_data, length, add_obs);
}

/** @brief Sets the role of `peer_number` to `new_role`. If necessary this function will first
 * remove the peer's current role before applying the new one.
 *
 * Return true on success.
 */
static bool apply_new_gc_role(GC_Chat *_Nonnull chat, int peer_number, Group_Role current_role, Group_Role new_role)
{
    const GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return false;
    }

    switch (current_role) {
        case GR_MODERATOR: {
            if (!founder_gc_set_moderator(chat, gconn, false)) {
                return false;
            }

            update_gc_peer_roles(chat);

            if (new_role == GR_OBSERVER) {
                return mod_gc_set_observer(chat, peer_number, true);
            }

            break;
        }

        case GR_OBSERVER: {
            if (!mod_gc_set_observer(chat, peer_number, false)) {
                return false;
            }

            update_gc_peer_roles(chat);

            if (new_role == GR_MODERATOR) {
                return founder_gc_set_moderator(chat, gconn, true);
            }

            break;
        }

        case GR_USER: {
            if (new_role == GR_MODERATOR) {
                return founder_gc_set_moderator(chat, gconn, true);
            } else if (new_role == GR_OBSERVER) {
                return mod_gc_set_observer(chat, peer_number, true);
            }

            break;
        }

        case GR_FOUNDER:

        // Intentional fallthrough
        default: {
            return false;
        }
    }

    return true;
}

int gc_set_peer_role(const Messenger *m, int group_number, GC_Peer_Id peer_id, Group_Role new_role)
{
    const GC_Session *c = m->group_handler;
    GC_Chat *chat = gc_get_group(c, group_number);

    if (chat == nullptr) {
        return -1;
    }

    const int peer_number = get_peer_number_of_peer_id(chat, peer_id);

    const GC_Peer *peer = get_gc_peer(chat, peer_number);

    if (peer == nullptr) {
        return -2;
    }

    const GC_Connection *gconn = &peer->gconn;

    if (!gconn->confirmed) {
        return -2;
    }

    const Group_Role current_role = peer->role;

    if (new_role == GR_FOUNDER || peer->role == new_role) {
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

    if (!apply_new_gc_role(chat, peer_number, current_role, new_role)) {
        return -5;
    }

    update_gc_peer_roles(chat);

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

int gc_founder_set_topic_lock(const Messenger *m, int group_number, Group_Topic_Lock new_lock_state)
{
    const GC_Session *c = m->group_handler;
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

        if (gc_set_topic(chat, chat->topic_info.topic, chat->topic_info.length) != 0) {
            chat->shared_state.topic_lock = old_topic_lock;
            return -6;
        }
    } else {
        if (!founder_clear_self_sanction(chat)) {
            return -6;
        }

        chat->shared_state.topic_lock = chat->topic_info.version;
    }

    if (!sign_gc_shared_state(chat)) {
        chat->shared_state.topic_lock = old_topic_lock;
        return -5;
    }

    if (!broadcast_gc_shared_state(chat)) {
        return -6;
    }

    return 0;
}

int gc_founder_set_voice_state(const Messenger *m, int group_number, Group_Voice_State new_voice_state)
{
    const GC_Session *c = m->group_handler;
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

    if (!sign_gc_shared_state(chat)) {
        chat->shared_state.voice_state = old_voice_state;
        return -4;
    }

    if (!broadcast_gc_shared_state(chat)) {
        return -5;
    }

    return 0;
}

int gc_founder_set_privacy_state(const Messenger *m, int group_number, Group_Privacy_State new_privacy_state)
{
    const GC_Session *c = m->group_handler;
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

    if (!sign_gc_shared_state(chat)) {
        chat->shared_state.privacy_state = old_privacy_state;
        return -4;
    }

    if (new_privacy_state == GI_PRIVATE) {
        cleanup_gca(c->announces_list, get_chat_id(&chat->chat_public_key));
        kill_group_friend_connection(c, chat);
    } else {
        if (!m_create_group_connection(c->messenger, chat)) {
            LOGGER_ERROR(chat->log, "Failed to initialize group friend connection");
        } else {
            chat->update_self_announces = true;
        }
    }

    if (!broadcast_gc_shared_state(chat)) {
        return -5;
    }

    return 0;
}

uint16_t gc_get_max_peers(const GC_Chat *chat)
{
    return chat->shared_state.maxpeers;
}

int gc_founder_set_max_peers(GC_Chat *chat, uint16_t max_peers)
{
    if (!self_gc_is_founder(chat)) {
        return -1;
    }

    const uint16_t old_maxpeers = chat->shared_state.maxpeers;

    if (max_peers == chat->shared_state.maxpeers) {
        return 0;
    }

    chat->shared_state.maxpeers = max_peers;

    if (!sign_gc_shared_state(chat)) {
        chat->shared_state.maxpeers = old_maxpeers;
        return -2;
    }

    if (!broadcast_gc_shared_state(chat)) {
        return -3;
    }

    return 0;
}

int gc_send_message(const GC_Chat *chat, const uint8_t *message, uint16_t length, uint8_t type, uint32_t *message_id)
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

    if (gc_get_self_role(chat) >= GR_OBSERVER || !peer_has_voice(get_self_gc_peer(chat), chat->shared_state.voice_state)) {
        return -4;
    }

    const uint8_t packet_type = type == GC_MESSAGE_TYPE_NORMAL ? GM_PLAIN_MESSAGE : GM_ACTION_MESSAGE;

    const uint16_t length_raw = length + GC_MESSAGE_PSEUDO_ID_SIZE;
    uint8_t *message_raw = (uint8_t *)mem_balloc(chat->mem, length_raw);

    if (message_raw == nullptr) {
        return -5;
    }

    const uint32_t pseudo_msg_id = random_u32(chat->rng);

    net_pack_u32(message_raw, pseudo_msg_id);
    memcpy(message_raw + GC_MESSAGE_PSEUDO_ID_SIZE, message, length);

    if (!send_gc_broadcast_message(chat, message_raw, length_raw, packet_type)) {
        mem_delete(chat->mem, message_raw);
        return -5;
    }

    mem_delete(chat->mem, message_raw);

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
static int handle_gc_message(const GC_Session *_Nonnull c, const GC_Chat *_Nonnull chat, const GC_Peer *_Nonnull peer, const uint8_t *_Nonnull data,
                             uint16_t length, uint8_t type, void *_Nullable userdata)
{
    if (data == nullptr || length > MAX_GC_MESSAGE_RAW_SIZE || length <= GC_MESSAGE_PSEUDO_ID_SIZE) {
        return -1;
    }

    if (peer->ignore || peer->role >= GR_OBSERVER || !peer_has_voice(peer, chat->shared_state.voice_state)) {
        return 0;
    }

    if (type != GM_PLAIN_MESSAGE && type != GM_ACTION_MESSAGE) {
        LOGGER_WARNING(chat->log, "received invalid message type: %u", type);
        return 0;
    }

    const uint8_t cb_type = (type == GM_PLAIN_MESSAGE) ? MESSAGE_NORMAL : MESSAGE_ACTION;

    uint32_t pseudo_msg_id;
    net_unpack_u32(data, &pseudo_msg_id);

    if (c->message != nullptr) {
        c->message(c->messenger, chat->group_number, peer->peer_id, cb_type, data + GC_MESSAGE_PSEUDO_ID_SIZE,
                   length - GC_MESSAGE_PSEUDO_ID_SIZE, pseudo_msg_id, userdata);
    }

    return 0;
}

int gc_send_private_message(const GC_Chat *chat, GC_Peer_Id peer_id, uint8_t type, const uint8_t *message,
                            uint16_t length, uint32_t *message_id)
{
    if (length > MAX_GC_MESSAGE_SIZE) {
        return -1;
    }

    if (message == nullptr || length == 0) {
        return -2;
    }

    const int peer_number = get_peer_number_of_peer_id(chat, peer_id);

    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return -3;
    }

    if (type > MESSAGE_ACTION) {
        return -4;
    }

    if (gc_get_self_role(chat) >= GR_OBSERVER) {
        return -5;
    }

    const uint16_t raw_length = 1 + length + GC_MESSAGE_PSEUDO_ID_SIZE;
    uint8_t *message_with_type = (uint8_t *)mem_balloc(chat->mem, raw_length);

    if (message_with_type == nullptr) {
        return -6;
    }

    message_with_type[0] = type;

    const uint32_t pseudo_msg_id = random_u32(chat->rng);
    net_pack_u32(message_with_type + 1, pseudo_msg_id);

    memcpy(message_with_type + 1 + GC_MESSAGE_PSEUDO_ID_SIZE, message, length);

    uint8_t *packet = (uint8_t *)mem_balloc(chat->mem, raw_length + GC_BROADCAST_ENC_HEADER_SIZE);

    if (packet == nullptr) {
        mem_delete(chat->mem, message_with_type);
        return -6;
    }

    const uint16_t packet_len = make_gc_broadcast_header(message_with_type, raw_length, packet, GM_PRIVATE_MESSAGE);

    mem_delete(chat->mem, message_with_type);

    if (!send_lossless_group_packet(chat, gconn, packet, packet_len, GP_BROADCAST)) {
        mem_delete(chat->mem, packet);
        return -6;
    }

    mem_delete(chat->mem, packet);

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
static int handle_gc_private_message(const GC_Session *_Nonnull c, const GC_Chat *_Nonnull chat, const GC_Peer *_Nonnull peer, const uint8_t *_Nonnull data,
                                     uint16_t length, void *_Nullable userdata)
{
    if (data == nullptr || length > 1 + MAX_GC_MESSAGE_RAW_SIZE || length <= 1 + GC_MESSAGE_PSEUDO_ID_SIZE) {
        return -1;
    }

    if (peer->ignore || peer->role >= GR_OBSERVER) {
        return 0;
    }

    const uint8_t message_type = data[0];

    if (message_type > MESSAGE_ACTION) {
        LOGGER_WARNING(chat->log, "Received invalid private message type: %u", message_type);
        return 0;
    }

    uint32_t message_id;
    net_unpack_u32(data + 1, &message_id);

    if (c->private_message != nullptr) {
        c->private_message(c->messenger, chat->group_number, peer->peer_id, message_type,
                           data + 1 + GC_MESSAGE_PSEUDO_ID_SIZE, length - 1 - GC_MESSAGE_PSEUDO_ID_SIZE,
                           message_id, userdata);
    }

    return 0;
}

/** @brief Returns false if a custom packet is too large. */
static bool custom_gc_packet_length_is_valid(uint16_t length, bool lossless)
{
    return length <= (lossless ? MAX_GC_CUSTOM_LOSSLESS_PACKET_SIZE : MAX_GC_CUSTOM_LOSSY_PACKET_SIZE);
}

int gc_send_custom_private_packet(const GC_Chat *chat, bool lossless, GC_Peer_Id peer_id, const uint8_t *message,
                                  uint16_t length)
{
    if (!custom_gc_packet_length_is_valid(length, lossless)) {
        return -1;
    }

    if (message == nullptr || length == 0) {
        return -2;
    }

    const int peer_number = get_peer_number_of_peer_id(chat, peer_id);

    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return -3;
    }

    bool ret;

    if (lossless) {
        ret = send_lossless_group_packet(chat, gconn, message, length, GP_CUSTOM_PRIVATE_PACKET);
    } else {
        ret = send_lossy_group_packet(chat, gconn, message, length, GP_CUSTOM_PRIVATE_PACKET);
    }

    return ret ? 0 : -4;
}

/** @brief Handles a custom private packet.
 *
 * @retval 0 if packet is handled correctly.
 * @retval -1 if packet has invalid size.
 */
static int handle_gc_custom_private_packet(const GC_Session *_Nonnull c, const GC_Chat *_Nonnull chat, const GC_Peer *_Nonnull peer,
        const uint8_t *_Nullable data, uint16_t length, bool lossless, void *_Nullable userdata)
{
    if (!custom_gc_packet_length_is_valid(length, lossless)) {
        return -1;
    }

    if (data == nullptr || length == 0) {
        return -1;
    }

    if (peer->ignore) {
        return 0;
    }

    if (c->custom_private_packet != nullptr) {
        c->custom_private_packet(c->messenger, chat->group_number, peer->peer_id, data, length, userdata);
    }

    return 0;
}

int gc_send_custom_packet(const GC_Chat *chat, bool lossless, const uint8_t *data, uint16_t length)
{
    if (!custom_gc_packet_length_is_valid(length, lossless)) {
        return -1;
    }

    if (data == nullptr || length == 0) {
        return -2;
    }

    bool success;

    if (lossless) {
        success = send_gc_lossless_packet_all_peers(chat, data, length, GP_CUSTOM_PACKET);
    } else {
        success = send_gc_lossy_packet_all_peers(chat, data, length, GP_CUSTOM_PACKET);
    }

    return success ? 0 : -3;
}

/** @brief Handles a custom packet.
 *
 * Return 0 if packet is handled correctly.
 * Return -1 if packet has invalid size.
 */
static int handle_gc_custom_packet(const GC_Session *_Nonnull c, const GC_Chat *_Nonnull chat, const GC_Peer *_Nonnull peer, const uint8_t *_Nullable data,
                                   uint16_t length, bool lossless, void *_Nullable userdata)
{
    if (!custom_gc_packet_length_is_valid(length, lossless)) {
        return -1;
    }

    if (data == nullptr || length == 0) {
        return -1;
    }

    if (peer->ignore) {
        return 0;
    }

    if (c->custom_packet != nullptr) {
        c->custom_packet(c->messenger, chat->group_number, peer->peer_id, data, length, userdata);
    }

    return 0;
}

/** @brief Handles a peer kick broadcast.
 *
 * Return 0 if packet is handled correctly.
 * Return -1 if packet has invalid size.
 */
static int handle_gc_kick_peer(const GC_Session *_Nonnull c, GC_Chat *_Nonnull chat, const GC_Peer *_Nonnull setter_peer, const uint8_t *_Nonnull data,
                               uint16_t length, void *_Nullable userdata)
{
    if (length < ENC_PUBLIC_KEY_SIZE) {
        return -1;
    }

    if (setter_peer->role >= GR_USER) {
        return 0;
    }

    const uint8_t *target_pk = data;

    const int target_peer_number = get_peer_number_of_enc_pk(chat, target_pk, false);
    GC_Peer *target_peer = get_gc_peer(chat, target_peer_number);

    if (target_peer == nullptr) {   /** we don't need to/can't kick a peer that isn't in our peerlist */
        return 0;
    }

    if (target_peer->role != GR_USER) {
        return 0;
    }

    if (peer_number_is_self(target_peer_number)) {
        for (uint32_t i = 1; i < chat->num_peers; ++i) {
            GC_Connection *gconn = get_gc_connection(chat, i);
            assert(gconn != nullptr);

            gcc_mark_for_deletion(gconn, chat->tcp_conn, GC_EXIT_TYPE_SELF_DISCONNECTED, nullptr, 0);
        }

        chat->connection_state = CS_DISCONNECTED;

        if (c->moderation != nullptr) {
            c->moderation(c->messenger, chat->group_number, setter_peer->peer_id, target_peer->peer_id,
                          MV_KICK, userdata);
        }

        return 0;
    }

    gcc_mark_for_deletion(&target_peer->gconn, chat->tcp_conn, GC_EXIT_TYPE_KICKED, nullptr, 0);

    if (c->moderation != nullptr) {
        c->moderation(c->messenger, chat->group_number, setter_peer->peer_id, target_peer->peer_id, MV_KICK, userdata);
    }

    return 0;
}

/** @brief Sends a packet to instruct all peers to remove gconn from their peerlist.
 *
 * Returns true on success.
 */
static bool send_gc_kick_peer(const GC_Chat *_Nonnull chat, const GC_Connection *_Nonnull gconn)
{
    uint8_t packet[ENC_PUBLIC_KEY_SIZE];
    memcpy(packet, gconn->addr.public_key.enc, ENC_PUBLIC_KEY_SIZE);

    return send_gc_broadcast_message(chat, packet, ENC_PUBLIC_KEY_SIZE, GM_KICK_PEER);
}

int gc_kick_peer(const Messenger *m, int group_number, GC_Peer_Id peer_id)
{
    const GC_Session *c = m->group_handler;
    GC_Chat *chat = gc_get_group(c, group_number);

    if (chat == nullptr) {
        return -1;
    }

    const int peer_number = get_peer_number_of_peer_id(chat, peer_id);

    if (peer_number_is_self(peer_number)) {
        return -6;
    }

    GC_Peer *peer = get_gc_peer(chat, peer_number);

    if (peer == nullptr) {
        return -2;
    }

    if (gc_get_self_role(chat) >= GR_USER || peer->role == GR_FOUNDER) {
        return -3;
    }

    if (!self_gc_is_founder(chat) && peer->role == GR_MODERATOR) {
        return -3;
    }

    if (peer->role == GR_MODERATOR || peer->role == GR_OBSERVER) {
        // this first removes peer from any lists they're on and broadcasts new lists to group
        if (gc_set_peer_role(c->messenger, chat->group_number, peer_id, GR_USER) < 0) {
            return -4;
        }
    }

    if (!send_gc_kick_peer(chat, &peer->gconn)) {
        return -5;
    }

    gcc_mark_for_deletion(&peer->gconn, chat->tcp_conn, GC_EXIT_TYPE_NO_CALLBACK, nullptr, 0);

    return 0;
}

bool gc_send_message_ack(const GC_Chat *chat, GC_Connection *gconn, uint64_t message_id, Group_Message_Ack_Type type)
{
    if (gconn->pending_delete) {
        return true;
    }

    if (type == GR_ACK_REQ) {
        const uint64_t tm = mono_time_get(chat->mono_time);

        if (gconn->last_requested_packet_time == tm) {
            return true;
        }

        gconn->last_requested_packet_time = tm;
    } else if (type != GR_ACK_RECV) {
        return false;
    }

    uint8_t data[GC_LOSSLESS_ACK_PACKET_SIZE];
    data[0] = (uint8_t) type;
    net_pack_u64(data + 1, message_id);

    return send_lossy_group_packet(chat, gconn, data, GC_LOSSLESS_ACK_PACKET_SIZE, GP_MESSAGE_ACK);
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
static int handle_gc_message_ack(const GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn, const uint8_t *_Nonnull data, uint16_t length)
{
    if (length < GC_LOSSLESS_ACK_PACKET_SIZE) {
        return -1;
    }

    uint64_t message_id;
    net_unpack_u64(data + 1, &message_id);

    const Group_Message_Ack_Type type = (Group_Message_Ack_Type) data[0];

    if (type == GR_ACK_RECV) {
        if (!gcc_handle_ack(chat->log, chat->mem, gconn, message_id)) {
            return -2;
        }

        return 0;
    }

    if (type != GR_ACK_REQ) {
        return 0;
    }

    if (gconn->send_array == nullptr) {
        return 0;
    }

    const uint64_t tm = mono_time_get(chat->mono_time);
    const uint16_t idx = gcc_get_array_index(message_id);

    /* re-send requested packet */
    if (gconn->send_array[idx].message_id == message_id) {
        if (gcc_encrypt_and_send_lossless_packet(chat, gconn, gconn->send_array[idx].data,
                gconn->send_array[idx].data_length,
                gconn->send_array[idx].message_id,
                gconn->send_array[idx].packet_type) == 0) {
            gconn->send_array[idx].last_send_try = tm;
            LOGGER_DEBUG(chat->log, "Re-sent requested packet %llu", (unsigned long long)message_id);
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
static bool send_gc_hs_response_ack(const GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn)
{
    return send_lossless_group_packet(chat, gconn, nullptr, 0, GP_HS_RESPONSE_ACK);
}

/** @brief Handles a handshake response ack.
 *
 * Return 0 if packet is handled correctly.
 * Return -1 if we failed to respond with an invite request.
 */
static int handle_gc_hs_response_ack(const GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn)
{
    if (gconn->handshaked) {
        return 0;
    }

    gconn->handshaked = true;  // has to be true before we can send a lossless packet

    // Anyone can do a handshake. Peers that contact us need to send the password first. The founder already
    // knows it. If we're new, we don't know who is in the group, so we go first.
    gconn->needs_password = chat_is_password_protected(chat) && chat->shared_state.version > 0
                            && !gconn_is_founder(chat, gconn)
                            && gconn->last_handshake_request == 0 && !gconn->confirmed;

    if (gconn->needs_password) {
        return 0;
    }

    if (!send_gc_invite_request(chat, gconn)) {
        gconn->handshaked = false;
        return -1;
    }

    return 0;
}

int gc_set_ignore(const GC_Chat *chat, GC_Peer_Id peer_id, bool ignore)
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
static int handle_gc_broadcast(const GC_Session *_Nonnull c, GC_Chat *_Nonnull chat, int peer_number, const uint8_t *_Nullable data,
                               uint16_t length, void *_Nullable userdata)
{
    if (length < GC_BROADCAST_ENC_HEADER_SIZE) {
        return -1;
    }

    GC_Peer *peer = get_gc_peer(chat, peer_number);

    if (peer == nullptr) {
        return -1;
    }

    GC_Connection *gconn = &peer->gconn;

    if (!gconn->confirmed) {
        return -1;
    }

    const uint8_t broadcast_type = data[0];

    const uint16_t m_len = length - 1;
    const uint8_t *message = data + 1;

    int ret = 0;

    switch (broadcast_type) {
        case GM_STATUS: {
            ret = handle_gc_status(c, chat, peer, message, m_len, userdata);
            break;
        }

        case GM_NICK: {
            ret = handle_gc_nick(c, chat, peer, message, m_len, userdata);
            break;
        }

        case GM_ACTION_MESSAGE:

        // intentional fallthrough
        case GM_PLAIN_MESSAGE: {
            ret = handle_gc_message(c, chat, peer, message, m_len, broadcast_type, userdata);
            break;
        }

        case GM_PRIVATE_MESSAGE: {
            ret = handle_gc_private_message(c, chat, peer, message, m_len, userdata);
            break;
        }

        case GM_PEER_EXIT: {
            handle_gc_peer_exit(chat, gconn, message, m_len);
            ret = 0;
            break;
        }

        case GM_KICK_PEER: {
            ret = handle_gc_kick_peer(c, chat, peer, message, m_len, userdata);
            break;
        }

        case GM_SET_MOD: {
            ret = handle_gc_set_mod(c, chat, peer_number, message, m_len, userdata);
            break;
        }

        case GM_SET_OBSERVER: {
            ret = handle_gc_set_observer(c, chat, peer_number, message, m_len, userdata);
            break;
        }

        default: {
            LOGGER_DEBUG(chat->log, "Received an invalid broadcast type 0x%02x", broadcast_type);
            break;
        }
    }

    if (ret < 0) {
        LOGGER_DEBUG(chat->log, "Broadcast handle error %d: type: 0x%02x, peernumber: %d",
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
static int unwrap_group_handshake_packet(const Logger *_Nonnull log, const Memory *_Nonnull mem, const uint8_t self_sk[_Nonnull CRYPTO_SECRET_KEY_SIZE],
        const uint8_t sender_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE], uint8_t *_Nonnull plain,
        size_t plain_size, const uint8_t packet[_Nonnull], uint16_t length)
{
    if (length <= CRYPTO_NONCE_SIZE) {
        LOGGER_FATAL(log, "Invalid handshake packet length %u", length);
        return -1;
    }

    const int plain_len = decrypt_data(mem, sender_pk, self_sk, packet, packet + CRYPTO_NONCE_SIZE,
                                       length - CRYPTO_NONCE_SIZE, plain);

    if (plain_len < 0 || (uint32_t)plain_len != plain_size) {
        LOGGER_DEBUG(log, "decrypt handshake request failed: len: %d, size: %zu", plain_len, plain_size);
        return -2;
    }

    return plain_len;
}

/** @brief Encrypts data of length using the peer's shared key a new nonce.
 *
 * Adds plaintext header consisting of: packet identifier, target public encryption key,
 * self public encryption key, nonce.
 *
 * Return length of encrypted packet on success.
 * Return -1 if packet size is invalid.
 * Return -2 on memory allocation failure.
 * Return -3 if encryption fails.
 */
static int wrap_group_handshake_packet(const Logger *_Nonnull log, const Memory *_Nonnull mem, const Random *_Nonnull rng, const uint8_t *_Nonnull self_pk,
                                       const uint8_t self_sk[_Nonnull CRYPTO_SECRET_KEY_SIZE], const uint8_t target_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                       uint8_t *_Nonnull packet, uint32_t packet_size, const uint8_t *_Nonnull data, uint16_t length)
{
    if (packet_size != GC_MIN_ENCRYPTED_HS_PAYLOAD_SIZE + sizeof(Node_format)) {
        LOGGER_FATAL(log, "Invalid packet size: %u", packet_size);
        return -1;
    }

    uint8_t nonce[CRYPTO_NONCE_SIZE];
    random_nonce(rng, nonce);

    const size_t encrypt_buf_size = length + CRYPTO_MAC_SIZE;
    uint8_t *encrypt = (uint8_t *)mem_balloc(mem, encrypt_buf_size);

    if (encrypt == nullptr) {
        return -2;
    }

    const int enc_len = encrypt_data(mem, target_pk, self_sk, nonce, data, length, encrypt);

    if (enc_len < 0 || (size_t)enc_len != encrypt_buf_size) {
        LOGGER_ERROR(log, "Failed to encrypt group handshake packet (len: %d)", enc_len);
        mem_delete(mem, encrypt);
        return -3;
    }

    packet[0] = NET_PACKET_GC_HANDSHAKE;
    memcpy(packet + 1, self_pk, ENC_PUBLIC_KEY_SIZE);
    memcpy(packet + 1 + ENC_PUBLIC_KEY_SIZE, target_pk, ENC_PUBLIC_KEY_SIZE);
    memcpy(packet + 1 + ENC_PUBLIC_KEY_SIZE + ENC_PUBLIC_KEY_SIZE, nonce, CRYPTO_NONCE_SIZE);
    memcpy(packet + 1 + ENC_PUBLIC_KEY_SIZE + ENC_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE, encrypt, enc_len);

    mem_delete(mem, encrypt);

    return 1 + ENC_PUBLIC_KEY_SIZE + ENC_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE + enc_len;
}

/** @brief Makes, wraps and encrypts a group handshake packet (both request and response are the same format).
 *
 * Packet contains the packet header, handshake type, self public encryption key, self public signature key,
 * request type, and a single TCP relay node.
 *
 * Returns length of encrypted packet on success.
 * Returns -1 on failure.
 */
static int make_gc_handshake_packet(const GC_Chat *_Nonnull chat, const GC_Connection *_Nonnull gconn,
                                    const uint8_t session_pk[_Nonnull ENC_PUBLIC_KEY_SIZE], uint8_t handshake_type,
                                    uint8_t request_type, uint8_t join_type, uint8_t *_Nonnull packet,
                                    size_t packet_size, const Node_format *_Nonnull node)
{
    if (chat == nullptr || gconn == nullptr || node == nullptr) {
        return -1;
    }

    if (packet_size != GC_MIN_ENCRYPTED_HS_PAYLOAD_SIZE + sizeof(Node_format)) {
        LOGGER_FATAL(chat->log, "invalid packet size: %zu", packet_size);
        return -1;
    }

    uint8_t data[GC_MIN_HS_PACKET_PAYLOAD_SIZE + sizeof(Node_format)];

    uint32_t length = sizeof(uint8_t);

    data[0] = handshake_type;
    memcpy(data + length, session_pk, ENC_PUBLIC_KEY_SIZE);
    length += ENC_PUBLIC_KEY_SIZE;
    memcpy(data + length, get_sig_pk(&chat->self_public_key), SIG_PUBLIC_KEY_SIZE);
    length += SIG_PUBLIC_KEY_SIZE;
    memcpy(data + length, &request_type, sizeof(uint8_t));
    length += sizeof(uint8_t);
    memcpy(data + length, &join_type, sizeof(uint8_t));
    length += sizeof(uint8_t);

    int nodes_size = pack_nodes(chat->log, data + length, sizeof(Node_format), node, MAX_SENT_GC_NODES);

    if (nodes_size > 0) {
        length += nodes_size;
    } else {
        nodes_size = 0;
    }

    const int enc_len = wrap_group_handshake_packet(
                            chat->log, chat->mem, chat->rng, chat->self_public_key.enc, chat->secrets->self_secret_key.enc,
                            gconn->addr.public_key.enc, packet, (uint16_t)packet_size, data, (uint16_t)length);

    if (enc_len != GC_MIN_ENCRYPTED_HS_PAYLOAD_SIZE + nodes_size) {
        LOGGER_WARNING(chat->log, "Failed to wrap handshake packet: %d", enc_len);
        return -1;
    }

    return enc_len;
}

/** @brief Sends a handshake packet to `gconn`.
 *
 * Handshake_type should be GH_REQUEST or GH_RESPONSE.
 *
 * Returns true on success.
 */
static bool send_gc_handshake_packet(const GC_Chat *chat, GC_Connection *gconn, uint8_t handshake_type, uint8_t request_type, uint8_t join_type)
{
    if (gconn == nullptr) {
        return false;
    }

    Node_format node = {{0}};

    if (!gcc_copy_tcp_relay(chat->rng, &node, gconn)) {
        LOGGER_TRACE(chat->log, "Failed to copy TCP relay during handshake (%u TCP relays)", gconn->tcp_relays_count);
    }

    uint8_t packet[GC_MIN_ENCRYPTED_HS_PAYLOAD_SIZE + sizeof(Node_format)];
    const int length = make_gc_handshake_packet(chat, gconn, gconn->session_public_key, handshake_type, request_type,
                       join_type, packet, sizeof(packet), &node);

    if (length < 0) {
        return false;
    }

    const bool try_tcp_fallback = gconn->handshake_attempts % 2 == 1 && gconn->tcp_relays_count > 0;
    ++gconn->handshake_attempts;

    int ret = -1;

    if (!try_tcp_fallback && gcc_direct_conn_is_possible(chat, gconn)) {
        ret = sendpacket(chat->net, &gconn->addr.ip_port, packet, (uint16_t)length);
    }

    if (ret != length && gconn->tcp_relays_count == 0) {
        Ip_Ntoa ip_str;
        LOGGER_WARNING(chat->log, "UDP handshake failed and no TCP relays to fall back on. ret: %d, target: %s:%u",
                       ret, net_ip_ntoa(&gconn->addr.ip_port.ip, &ip_str), net_ntohs(gconn->addr.ip_port.port));
        return false;
    }

    // Send a TCP handshake if UDP fails, or if UDP succeeded last time but we never got a response
    if (gconn->tcp_relays_count > 0 && (ret != length || try_tcp_fallback)) {
        if (chat->tcp_conn == nullptr
                || send_packet_tcp_connection(chat->tcp_conn, gconn->tcp_connection_num, packet, (uint16_t)length) == -1) {
            LOGGER_DEBUG(chat->log, "Send handshake packet failed. Type 0x%02x", request_type);
            return false;
        }
    }

    if (gconn->is_pending_handshake_response) {
        gcc_set_send_message_id(chat->mem, gconn, 3);  // handshake response is always second packet
    }  else {
        gcc_set_send_message_id(chat->mem, gconn, 2);  // handshake request is always first packet
    }

    return true;
}

/** @brief Sends an out-of-band TCP handshake request packet to `gconn`.
 *
 * Return true on success.
 */
static bool send_gc_oob_handshake_request(const GC_Chat *chat, GC_Connection *gconn)
{
    if (gconn == nullptr) {
        return false;
    }

    Node_format node = {{0}};

    if (!gcc_copy_tcp_relay(chat->rng, &node, gconn)) {
        LOGGER_WARNING(chat->log, "Failed to copy TCP relay");
        return false;
    }

    uint8_t packet[GC_MIN_ENCRYPTED_HS_PAYLOAD_SIZE + sizeof(Node_format)];
    const int length = make_gc_handshake_packet(chat, gconn, gconn->session_public_key, GH_REQUEST,
                       gconn->pending_handshake_type, chat->join_type, packet, sizeof(packet), &node);

    if (length < 0) {
        LOGGER_WARNING(chat->log, "Failed to make handshake packet");
        return false;
    }

    if (chat->tcp_conn == nullptr
            || tcp_send_oob_packet_using_relay(chat->tcp_conn, gconn->oob_relay_pk, gconn->addr.public_key.enc,
                    packet, (uint16_t)length) != 0) {
        return false;
    }

    gcc_set_send_message_id(chat->mem, gconn, 2);  // handshake request is always first packet

    return true;
}

/** @brief Handles a handshake response packet and takes appropriate action depending on the value of request_type.
 *
 * This function assumes the length has already been validated.
 *
 * Returns peer_number of new connected peer on success.
 * Returns -1 on failure.
 */
static int handle_gc_handshake_response(const GC_Chat *_Nonnull chat, const IP_Port *_Nullable ipp,
                                        const uint8_t *_Nonnull sender_pk, const uint8_t *_Nonnull data, uint16_t length)
{
    // this should be checked at lower level; this is a redundant defense check. Ideally we should
    // guarantee that this can never happen in the future.
    if (length < ENC_PUBLIC_KEY_SIZE + SIG_PUBLIC_KEY_SIZE + 1) {
        LOGGER_FATAL(chat->log, "Invalid handshake response size (%u)", length);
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
        LOGGER_DEBUG(chat->log, "Got a handshake response we didn't request");
        return -1;
    }

    const uint8_t *sender_session_pk = data;

    // With the same session key, we handled this response before: it's a copy, or the peer sent
    // it again because our ack was lost. A peer that starts over sends a new key.
    const bool again = gconn->handshaked && pk_equal(gconn->peer_session_public_key, sender_session_pk);

    if (gconn->handshaked && gconn->confirmed && !again) {
        LOGGER_DEBUG(chat->log, "Peer %d answered an old handshake request; ignoring", peer_number);
        return peer_number;
    }

    const uint8_t *sig_pk = data + ENC_PUBLIC_KEY_SIZE;

    if (!validate_sig_pk(gconn->addr.public_key.enc, sig_pk)) {
        LOGGER_ERROR(chat->log, "Signature key did not match encryption key.");
        return -1;
    }

    const uint8_t request_type = data[ENC_PUBLIC_KEY_SIZE + SIG_PUBLIC_KEY_SIZE];

    if (request_type != HS_INVITE_REQUEST && request_type != HS_PEER_INFO_EXCHANGE) {
        return -1;
    }

    if (!again && !gcc_make_session_shared_key(gconn, sender_session_pk)) {
        return -1;
    }

    if (ipp != nullptr) {
        gcc_set_direct_source(chat->mono_time, gconn, ipp, !again);
    }

    set_sig_pk(&gconn->addr.public_key, sig_pk);

    // Resetting the id again would make us wait for messages we already received.
    if (!again) {
        gcc_set_recv_message_id(chat->mem, gconn, 2);  // handshake response is always second packet
    }

    gconn->handshaked = true;

    send_gc_hs_response_ack(chat, gconn);

    switch (request_type) {
        case HS_INVITE_REQUEST: {
            if (!send_gc_invite_request(chat, gconn)) {
                return -1;
            }

            break;
        }

        case HS_PEER_INFO_EXCHANGE: {
            if (!send_gc_peer_exchange(chat, gconn)) {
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

/** @brief Sends a handshake response packet of type `request_type` to `gconn`.
 *
 * Return true on success.
 */
static bool send_gc_handshake_response(const GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn)
{
    return send_gc_handshake_packet(chat, gconn, GH_RESPONSE, gconn->pending_handshake_type, 0);
}

/** @brief Tells a connected peer our session key for the next session.
 *
 * Send it to where the request came from. The peer may have a new address.
 *
 * Return true on success.
 */
static bool send_gc_next_session_response(const GC_Chat *_Nonnull chat, const GC_Connection *_Nonnull gconn, const IP_Port *_Nullable ipp)
{
    Node_format node = {{0}};

    if (!gcc_copy_tcp_relay(chat->rng, &node, gconn)) {
        LOGGER_TRACE(chat->log, "Failed to copy TCP relay during handshake (%u TCP relays)", gconn->tcp_relays_count);
    }

    uint8_t packet[GC_MIN_ENCRYPTED_HS_PAYLOAD_SIZE + sizeof(Node_format)];
    const int length = make_gc_handshake_packet(chat, gconn, gconn->next_session_public_key, GH_RESPONSE,
                       gconn->next_handshake_type, 0, packet, sizeof(packet), &node);

    if (length < 0) {
        return false;
    }

    if (ipp != nullptr) {
        return sendpacket(chat->net, ipp, packet, (uint16_t)length) == length;
    }

    if (chat->tcp_conn == nullptr) {
        return false;
    }

    if (send_packet_tcp_connection(chat->tcp_conn, gconn->tcp_connection_num, packet, (uint16_t)length) == 0) {
        return true;
    }

    if (ipport_isset(&gconn->next_tcp_relay.ip_port)) {
        return tcp_send_oob_packet_using_relay(chat->tcp_conn, gconn->next_tcp_relay.public_key,
                                               gconn->addr.public_key.enc, packet, (uint16_t)length) == 0;
    }

    return false;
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
#define GC_NEW_PEER_CONNECTION_LIMIT 32
static int handle_gc_handshake_request(GC_Chat *_Nonnull chat, const IP_Port *_Nullable ipp, const uint8_t sender_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                       const uint8_t *_Nonnull data, uint16_t length)
{
    // this should be checked at lower level; this is a redundant defense check. Ideally we should
    // guarantee that this can never happen in the future.
    if (length < ENC_PUBLIC_KEY_SIZE + SIG_PUBLIC_KEY_SIZE + 1 + 1) {
        LOGGER_FATAL(chat->log, "Invalid length (%u)", length);
        return -1;
    }

    if (chat->connection_state <= CS_DISCONNECTED) {
        LOGGER_DEBUG(chat->log, "Handshake request ignored; state is disconnected");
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
        LOGGER_DEBUG(chat->log, "Handshake overflow. Blocking handshakes.");
        return -1;
    }

    ++chat->connection_o_metre;

    if (!validate_sig_pk(sender_pk, public_sig_key)) {
        LOGGER_ERROR(chat->log, "Signature key did not match encryption key.");
        return -1;
    }

    Node_format node[GCA_MAX_ANNOUNCED_TCP_RELAYS];
    const int processed = ENC_PUBLIC_KEY_SIZE + SIG_PUBLIC_KEY_SIZE + 1 + 1;
    const int nodes_count = unpack_nodes(node, GCA_MAX_ANNOUNCED_TCP_RELAYS, nullptr,
                                         data + processed, length - processed, true);

    if (nodes_count <= 0 && ipp == nullptr) {
        LOGGER_WARNING(chat->log, "Broken tcp relay for peer");
        return -1;
    }

    if (is_new_peer) {
        // Before our first sync, we don't know whether the group is public.
        if (join_type == HJ_PUBLIC && !is_public_chat(chat) && chat->shared_state.version > 0) {
            LOGGER_DEBUG(chat->log, "Ignoring invalid invite request");
            return -1;
        }

        peer_number = peer_add(chat, ipp, sender_pk);

        if (peer_number < 0) {
            LOGGER_WARNING(chat->log, "Failed to add peer during handshake request");
            return -1;
        }
    } else  {
        GC_Connection *gconn = get_gc_connection(chat, peer_number);

        if (gconn == nullptr) {
            LOGGER_WARNING(chat->log, "Invalid peer number");
            return -1;
        }

        if (gconn->handshaked) {
            // A request with the same session key is a copy. A peer that starts over sends a
            // new key.
            if (pk_equal(gconn->peer_session_public_key, data)) {
                LOGGER_DEBUG(chat->log, "Handshaked peer %d sent its handshake request again; ignoring", peer_number);
                return peer_number;
            }

            LOGGER_DEBUG(chat->log, "Handshaked peer %d sent a handshake request; re-handshaking", peer_number);
        }
    }

    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        LOGGER_DEBUG(chat->log, "Peer connection invalid");
        return -1;
    }

    const uint8_t *sender_session_pk = data;

    // The request may be an old one that arrives late. So we keep our session and its relays
    // untouched until the peer proves it is using the next session.
    if (gconn->handshaked) {
        if (!gcc_make_next_session(chat->rng, gconn, sender_session_pk, request_type, ipp,
                                   nodes_count > 0 ? node : nullptr)
                || !send_gc_next_session_response(chat, gconn, ipp)) {
            LOGGER_DEBUG(chat->log, "Failed to answer the handshake request from peer %d", peer_number);
        }

        return peer_number;
    }

    // Before our first sync, we don't know whether the group is public.
    if (join_type == HJ_PUBLIC && !is_public_chat(chat) && chat->shared_state.version > 0) {
        LOGGER_DEBUG(chat->log, "Ignoring invalid invite request");
        gcc_mark_for_deletion(gconn, chat->tcp_conn, GC_EXIT_TYPE_DISCONNECTED, nullptr, 0);
        return -1;
    }

    const bool again_req = gconn->is_pending_handshake_response && gconn->has_shared_key
                           && pk_equal(gconn->peer_session_public_key, sender_session_pk);

    if (!gcc_make_session_shared_key(gconn, sender_session_pk)) {
        LOGGER_WARNING(chat->log, "Session shared key generation failed.");
        gcc_mark_for_deletion(gconn, chat->tcp_conn, GC_EXIT_TYPE_DISCONNECTED, nullptr, 0);
        return -1;
    }

    if (nodes_count > 0) {
        const int add_tcp_result = chat->tcp_conn != nullptr
                                   ? add_tcp_relay_connection(chat->tcp_conn, gconn->tcp_connection_num,
                                           &node->ip_port, node->public_key)
                                   : -1;

        if (add_tcp_result < 0 && is_new_peer && ipp == nullptr) {
            LOGGER_WARNING(chat->log, "Broken tcp relay for new peer");
            gcc_mark_for_deletion(gconn, chat->tcp_conn, GC_EXIT_TYPE_DISCONNECTED, nullptr, 0);
            return -1;
        }

        if (add_tcp_result == 0) {
            gcc_save_tcp_relay(chat->rng, gconn, node);
        }
    }

    set_sig_pk(&gconn->addr.public_key, public_sig_key);

    if (ipp != nullptr) {
        gcc_set_direct_source(chat->mono_time, gconn, ipp, !again_req);
    }

    gcc_set_recv_message_id(chat->mem, gconn, 1);  // handshake request is always first packet

    gconn->is_pending_handshake_response = true;
    gconn->pending_handshake_type = request_type;

    return peer_number;
}

/** @brief Handles handshake request and handshake response packets.
 *
 * Returns the peer_number of the connecting peer on success.
 * Returns -1 on failure.
 */
static int handle_gc_handshake_packet(GC_Chat *_Nonnull chat, const uint8_t sender_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE], const IP_Port *_Nullable ipp,
                                      const uint8_t *_Nonnull packet, uint16_t length, bool direct_conn, void *_Nullable userdata)
{
    if (length < GC_MIN_HS_PACKET_PAYLOAD_SIZE + CRYPTO_MAC_SIZE + CRYPTO_NONCE_SIZE) {
        return -1;
    }

    const size_t data_buf_size = length - CRYPTO_NONCE_SIZE - CRYPTO_MAC_SIZE;
    uint8_t *data = (uint8_t *)mem_balloc(chat->mem, data_buf_size);

    if (data == nullptr) {
        return -1;
    }

    const int plain_len = unwrap_group_handshake_packet(chat->log, chat->mem, chat->secrets->self_secret_key.enc, sender_pk, data,
                          data_buf_size, packet, length);

    if (plain_len < GC_MIN_HS_PACKET_PAYLOAD_SIZE)  {
        LOGGER_DEBUG(chat->log, "Failed to unwrap handshake packet (probably a stale request using an old key)");
        mem_delete(chat->mem, data);
        return -1;
    }

    const uint8_t handshake_type = data[0];

    const uint8_t *real_data = data + 1;
    const uint16_t real_len = (uint16_t)plain_len - 1;

    int peer_number;

    if (handshake_type == GH_REQUEST) {
        peer_number = handle_gc_handshake_request(chat, ipp, sender_pk, real_data, real_len);
    } else if (handshake_type == GH_RESPONSE) {
        peer_number = handle_gc_handshake_response(chat, ipp, sender_pk, real_data, real_len);
    } else {
        mem_delete(chat->mem, data);
        return -1;
    }

    mem_delete(chat->mem, data);

    return peer_number;
}

bool handle_gc_lossless_helper(const GC_Session *c, GC_Chat *chat, int peer_number, const uint8_t *data,
                               uint16_t length, uint8_t packet_type, void *userdata)
{
    GC_Peer *peer = get_gc_peer(chat, peer_number);

    if (peer == nullptr) {
        return false;
    }

    GC_Connection *gconn = &peer->gconn;

    int ret;

    switch (packet_type) {
        case GP_BROADCAST: {
            ret = handle_gc_broadcast(c, chat, peer_number, data, length, userdata);
            break;
        }

        case GP_PEER_INFO_REQUEST: {
            ret = handle_gc_peer_info_request(chat, peer_number);
            break;
        }

        case GP_PEER_INFO_RESPONSE: {
            ret = handle_gc_peer_info_response(c, chat, peer_number, data, length, userdata);
            break;
        }

        case GP_SYNC_REQUEST: {
            ret = handle_gc_sync_request(chat, peer_number, data, length);
            break;
        }

        case GP_SYNC_RESPONSE: {
            ret = handle_gc_sync_response(c, chat, peer_number, data, length, userdata);
            break;
        }

        case GP_INVITE_REQUEST: {
            ret = handle_gc_invite_request(chat, peer_number, data, length);
            break;
        }

        case GP_INVITE_RESPONSE: {
            ret = handle_gc_invite_response(chat, gconn);
            break;
        }

        case GP_TOPIC: {
            ret = handle_gc_topic(c, chat, peer, data, length, userdata);
            break;
        }

        case GP_SHARED_STATE: {
            ret = handle_gc_shared_state(c, chat, gconn, data, length, userdata);
            break;
        }

        case GP_MOD_LIST: {
            ret = handle_gc_mod_list(c, chat, data, length, userdata);
            break;
        }

        case GP_SANCTIONS_LIST: {
            ret = handle_gc_sanctions_list(c, chat, data, length, userdata);

            // The sanctions list is the last packet of a state sync response.
            if (ret == 0) {
                gc_state_sync_answered(gconn);
            }

            break;
        }

        case GP_HS_RESPONSE_ACK: {
            ret = handle_gc_hs_response_ack(chat, gconn);
            break;
        }

        case GP_TCP_RELAYS: {
            ret = handle_gc_tcp_relays(chat, gconn, data, length);
            break;
        }

        case GP_KEY_ROTATION: {
            ret = handle_gc_key_exchange(chat, gconn, data, length);
            break;
        }

        case GP_CUSTOM_PACKET: {
            ret = handle_gc_custom_packet(c, chat, peer, data, length, true, userdata);
            break;
        }

        case GP_CUSTOM_PRIVATE_PACKET: {
            ret = handle_gc_custom_private_packet(c, chat, peer, data, length, true, userdata);
            break;
        }

        default: {
            LOGGER_DEBUG(chat->log, "Handling invalid lossless group packet type 0x%02x", packet_type);
            return false;
        }
    }

    if (ret < 0) {
        LOGGER_DEBUG(chat->log, "Lossless packet handle error %d: type: 0x%02x, peernumber: %d",
                     ret, packet_type, peer_number);
        return false;
    }

    return true;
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
static bool handle_gc_packet_fragment(const GC_Session *_Nonnull c, GC_Chat *_Nonnull chat, int peer_number, GC_Connection *_Nonnull gconn,
                                      const uint8_t *_Nullable data, uint16_t length, uint8_t packet_type, uint64_t message_id,
                                      const uint8_t *_Nonnull sender_pk, const IP_Port *_Nullable source, void *_Nullable userdata)
{
    if (gconn->last_chunk_id != 0 && message_id != gconn->last_chunk_id + 1) {
        if (source != nullptr) {
            gcc_set_direct_source(chat->mono_time, gconn, source, false);
        }

        return gc_send_message_ack(chat, gconn, gconn->last_chunk_id + 1, GR_ACK_REQ);
    }

    if (gconn->last_chunk_id == 0 && message_id != gconn->received_message_id + 1) {
        if (source != nullptr) {
            gcc_set_direct_source(chat->mono_time, gconn, source, false);
        }

        return gc_send_message_ack(chat, gconn, gconn->received_message_id + 1, GR_ACK_REQ);
    }

    const int frag_ret = gcc_handle_packet_fragment(c, chat, peer_number, gconn, data, length, packet_type,
                         message_id, userdata);

    if (frag_ret == -1) {
        return false;
    }

    /* peer number can change from peer add operations in packet handlers */
    peer_number = get_peer_number_of_enc_pk(chat, sender_pk, false);
    GC_Connection *const sender_gconn = get_gc_connection(chat, peer_number);

    if (sender_gconn == nullptr) {
        return false;
    }

    if (source != nullptr && gcc_set_direct_source(chat->mono_time, sender_gconn, source, true)
            && sender_gconn->confirmed) {
        add_gc_saved_peers(chat, sender_gconn);
    }

    if (frag_ret == 0) {
        gc_send_message_ack(chat, sender_gconn, message_id, GR_ACK_RECV);
    }

    sender_gconn->last_received_packet_time = mono_time_get(chat->mono_time);

    return true;
}

/** @brief Handles lossless groupchat packets.
 *
 * This function assumes the length has already been validated.
 *
 * Returns true if packet is successfully handled.
 */
static bool handle_gc_lossless_packet(const GC_Session *_Nonnull c, GC_Chat *_Nonnull chat, const uint8_t *_Nonnull sender_pk,
                                      const uint8_t *_Nonnull packet, uint16_t length, const IP_Port *_Nullable source, void *_Nullable userdata)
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

    uint8_t *data = (uint8_t *)mem_balloc(chat->mem, length);

    if (data == nullptr) {
        LOGGER_DEBUG(chat->log, "Failed to allocate memory for packet data buffer");
        return false;
    }

    uint8_t packet_type;
    uint64_t message_id;
    bool started_next_session = false;

    const int len = group_packet_unwrap(chat->log, chat->mem, gconn, data, &message_id, &packet_type, packet, length,
                                        &started_next_session);

    if (len < 0) {
        Ip_Ntoa ip_str;
        LOGGER_DEBUG(chat->log, "Failed to unwrap lossless packet from %s:%d: %d",
                     net_ip_ntoa(&gconn->addr.ip_port.ip, &ip_str), net_ntohs(gconn->addr.ip_port.port), len);
        mem_delete(chat->mem, data);
        return false;
    }

    if (started_next_session) {
        if (chat->tcp_conn != nullptr && ipport_isset(&gconn->next_tcp_relay.ip_port)) {
            if (add_tcp_relay_connection(chat->tcp_conn, gconn->tcp_connection_num,
                                         &gconn->next_tcp_relay.ip_port, gconn->next_tcp_relay.public_key) == 0) {
                gcc_save_tcp_relay(chat->rng, gconn, &gconn->next_tcp_relay);
            }

            gconn->next_tcp_relay = (Node_format) {
                0
            };
        }

        if (!ipport_isset(&gconn->next_ip_port) && chat->tcp_conn != nullptr) {
            set_tcp_connection_to_status(chat->tcp_conn, gconn->tcp_connection_num, true);
        }
    }

    if (!gconn->handshaked && (packet_type != GP_HS_RESPONSE_ACK && packet_type != GP_INVITE_REQUEST)) {
        LOGGER_DEBUG(chat->log, "Got lossless packet type 0x%02x from unconfirmed peer", packet_type);
        mem_delete(chat->mem, data);
        return false;
    }

    const bool is_invite_packet = packet_type == GP_INVITE_REQUEST || packet_type == GP_INVITE_RESPONSE
                                  || packet_type == GP_INVITE_RESPONSE_REJECT;

    if (message_id == 3 && is_invite_packet && gconn->received_message_id <= 1) {
        // we missed initial handshake request. Drop this packet and wait for another handshake request.
        LOGGER_DEBUG(chat->log, "Missed handshake packet, type: 0x%02x", packet_type);
        mem_delete(chat->mem, data);
        return false;
    }

    const int lossless_ret = gcc_handle_received_message(chat->log, chat->mem, chat->mono_time, gconn, data, (uint16_t) len, packet_type, message_id);

    /* peer number can change from peer add operations in packet handlers */
    peer_number = get_peer_number_of_enc_pk(chat, sender_pk, false);
    gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        mem_delete(chat->mem, data);
        return false;
    }

    if (packet_type == GP_INVITE_REQUEST && !gconn->handshaked) {  // Both peers sent request at same time
        mem_delete(chat->mem, data);
        return true;
    }

    if (lossless_ret < 0) {
        LOGGER_DEBUG(chat->log, "failed to handle packet %llu (type: 0x%02x, id: %llu)",
                     (unsigned long long)message_id, packet_type, (unsigned long long)message_id);
        mem_delete(chat->mem, data);
        return false;
    }

    /* Duplicate packet */
    if (lossless_ret == 0) {
        if (source != nullptr) {
            gcc_set_direct_source(chat->mono_time, gconn, source, false);
        }

        mem_delete(chat->mem, data);
        return gc_send_message_ack(chat, gconn, message_id, GR_ACK_RECV);
    }

    /* request missing packet */
    if (lossless_ret == 1) {
        if (source != nullptr && gcc_set_direct_source(chat->mono_time, gconn, source, true) && gconn->confirmed) {
            add_gc_saved_peers(chat, gconn);
        }

        LOGGER_TRACE(chat->log, "received out of order packet from peer %d. expected %llu, got %llu", peer_number,
                     (unsigned long long)gconn->received_message_id + 1, (unsigned long long)message_id);
        mem_delete(chat->mem, data);
        return gc_send_message_ack(chat, gconn, gconn->received_message_id + 1, GR_ACK_REQ);
    }

    /* handle packet fragment */
    if (lossless_ret == 3) {
        const bool frag_ret = handle_gc_packet_fragment(c, chat, peer_number, gconn, data, (uint16_t)len, packet_type,
                              message_id, sender_pk, source, userdata);
        mem_delete(chat->mem, data);
        return frag_ret;
    }

    if (source != nullptr && gcc_set_direct_source(chat->mono_time, gconn, source, true) && gconn->confirmed) {
        add_gc_saved_peers(chat, gconn);
    }

    const bool ret = handle_gc_lossless_helper(c, chat, peer_number, data, (uint16_t)len, packet_type, userdata);

    mem_delete(chat->mem, data);

    if (!ret) {
        return false;
    }

    /* peer number can change from peer add operations in packet handlers */
    peer_number = get_peer_number_of_enc_pk(chat, sender_pk, false);
    gconn = get_gc_connection(chat, peer_number);

    if (gconn != nullptr && lossless_ret == 2) {
        gc_send_message_ack(chat, gconn, message_id, GR_ACK_RECV);
    }

    return true;
}

static int handle_gc_lossy_packet_decoded(
    const GC_Session *_Nonnull c, GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn, const GC_Peer *_Nonnull peer,
    uint8_t packet_type, const uint8_t *_Nonnull data, uint16_t payload_len, void *_Nullable userdata)
{
    switch (packet_type) {
        case GP_MESSAGE_ACK: {
            return handle_gc_message_ack(chat, gconn, data, payload_len);
        }

        case GP_PING: {
            return handle_gc_ping(chat, gconn, data, payload_len);
        }

        case GP_INVITE_RESPONSE_REJECT: {
            return handle_gc_invite_response_reject(c, chat, gconn, data, payload_len, userdata);
        }

        case GP_SETTINGS_PROOF: {
            return handle_gc_settings_proof(c, chat, gconn, data, payload_len, userdata);
        }

        case GP_CUSTOM_PACKET: {
            return handle_gc_custom_packet(c, chat, peer, data, payload_len, false, userdata);
        }

        case GP_CUSTOM_PRIVATE_PACKET: {
            return handle_gc_custom_private_packet(c, chat, peer, data, payload_len, false, userdata);
        }

        default: {
            LOGGER_WARNING(chat->log, "Warning: handling invalid lossy group packet type 0x%02x", packet_type);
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
static bool handle_gc_lossy_packet(const GC_Session *_Nonnull c, GC_Chat *_Nonnull chat, const uint8_t *_Nonnull sender_pk,
                                   const uint8_t *_Nonnull packet, uint16_t length, const IP_Port *_Nullable source, void *_Nullable userdata)
{
    if (length < GC_MIN_LOSSY_PAYLOAD_SIZE) {
        return false;
    }

    const int peer_number = get_peer_number_of_enc_pk(chat, sender_pk, false);

    GC_Peer *peer = get_gc_peer(chat, peer_number);

    if (peer == nullptr) {
        return false;
    }

    GC_Connection *gconn = &peer->gconn;

    if (!gconn->handshaked || gconn->pending_delete) {
        LOGGER_DEBUG(chat->log, "Got lossy packet from invalid peer");
        return false;
    }

    uint8_t *data = (uint8_t *)mem_balloc(chat->mem, length);

    if (data == nullptr) {
        LOGGER_ERROR(chat->log, "Failed to allocate memory for packet buffer");
        return false;
    }

    uint8_t packet_type;

    const int len = group_packet_unwrap(chat->log, chat->mem, gconn, data, nullptr, &packet_type, packet, length, nullptr);

    if (len <= 0) {
        Ip_Ntoa ip_str;
        LOGGER_DEBUG(chat->log, "Failed to unwrap lossy packet from %s:%d: %d",
                     net_ip_ntoa(&gconn->addr.ip_port.ip, &ip_str), net_ntohs(gconn->addr.ip_port.port), len);
        mem_delete(chat->mem, data);
        return false;
    }

    if (chat->connection_state == CS_LEAVING && packet_type != GP_MESSAGE_ACK) {
        mem_delete(chat->mem, data);
        return false;
    }

    const int ret = handle_gc_lossy_packet_decoded(c, chat, gconn, peer, packet_type, data, (uint16_t)len, userdata);

    mem_delete(chat->mem, data);

    if (ret < 0) {
        LOGGER_DEBUG(chat->log, "Lossy packet handle error %d: type: 0x%02x, peernumber %d", ret, packet_type,
                     peer_number);
        return false;
    }

    // The peer may have told us another address in this packet, but this is the one we can use.
    if (source != nullptr) {
        gcc_set_direct_source(chat->mono_time, gconn, source, false);
    }

    gconn->last_received_packet_time = mono_time_get(chat->mono_time);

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

/** @brief Sends a group packet to appropriate handler function.
 *
 * Returns non-negative value on success.
 * Returns -1 on failure.
 */
#define MIN_TCP_PACKET_SIZE (1 + ENC_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE + CRYPTO_MAC_SIZE)
static int handle_gc_tcp_packet(void *_Nonnull object, int crypt_connection_id, const uint8_t *_Nonnull packet, uint16_t length, void *_Nullable userdata)
{
    const Messenger *m = (Messenger *)object;
    if (m == nullptr) {
        return -1;
    }

    if (length <= MIN_TCP_PACKET_SIZE) {
        LOGGER_WARNING(m->log, "Got tcp packet with invalid length: %u (expected %u to %u)", length,
                       (unsigned int)MIN_TCP_PACKET_SIZE, (unsigned int)(MAX_GC_PACKET_INCOMING_CHUNK_SIZE + MIN_TCP_PACKET_SIZE + ENC_PUBLIC_KEY_SIZE));
        return -1;
    }

    if (length > MAX_GC_PACKET_INCOMING_CHUNK_SIZE + MIN_TCP_PACKET_SIZE + ENC_PUBLIC_KEY_SIZE) {
        LOGGER_WARNING(m->log, "Got tcp packet with invalid length: %u (expected %u to %u)", length,
                       (unsigned int)MIN_TCP_PACKET_SIZE, (unsigned int)(MAX_GC_PACKET_INCOMING_CHUNK_SIZE + MIN_TCP_PACKET_SIZE + ENC_PUBLIC_KEY_SIZE));
        return -1;
    }

    const uint8_t packet_type = packet[0];

    const uint8_t *sender_pk = packet + 1;

    const GC_Session *c = m->group_handler;
    GC_Chat *chat = nullptr;

    if (packet_type == NET_PACKET_GC_HANDSHAKE) {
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
    uint16_t payload_len = length - 1 - ENC_PUBLIC_KEY_SIZE;

    switch (packet_type) {
        case NET_PACKET_GC_LOSSLESS: {
            if (!handle_gc_lossless_packet(c, chat, sender_pk, payload, payload_len, nullptr, userdata)) {
                return -1;
            }

            return 0;
        }

        case NET_PACKET_GC_LOSSY: {
            if (!handle_gc_lossy_packet(c, chat, sender_pk, payload, payload_len, nullptr, userdata)) {
                return -1;
            }

            return 0;
        }

        case NET_PACKET_GC_HANDSHAKE: {
            // handshake packets have an extra public key in plaintext header
            if (length <= 1 + ENC_PUBLIC_KEY_SIZE + ENC_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE + CRYPTO_MAC_SIZE) {
                return -1;
            }

            payload_len = payload_len - ENC_PUBLIC_KEY_SIZE;
            payload = payload + ENC_PUBLIC_KEY_SIZE;

            return handle_gc_handshake_packet(chat, sender_pk, nullptr, payload, payload_len, false, userdata);
        }

        default: {
            return -1;
        }
    }
}

static int handle_gc_tcp_oob_packet(void *_Nonnull object, const uint8_t *_Nonnull public_key, TCP_Connections_Number tcp_connections_number,
                                    const uint8_t *_Nonnull packet, uint16_t length, void *_Nullable userdata)
{
    const Messenger *m = (Messenger *)object;
    if (m == nullptr) {
        return -1;
    }

    if (length <= GC_MIN_HS_PACKET_PAYLOAD_SIZE) {
        LOGGER_WARNING(m->log, "Got tcp oob packet with invalid length: %u (expected %u to %u)", length,
                       (unsigned int)GC_MIN_HS_PACKET_PAYLOAD_SIZE, (unsigned int)(MAX_GC_PACKET_INCOMING_CHUNK_SIZE + CRYPTO_MAC_SIZE + CRYPTO_NONCE_SIZE));
        return -1;
    }

    if (length > MAX_GC_PACKET_INCOMING_CHUNK_SIZE + CRYPTO_MAC_SIZE + CRYPTO_NONCE_SIZE) {
        LOGGER_WARNING(m->log, "Got tcp oob packet with invalid length: %u (expected %u to %u)", length,
                       (unsigned int)GC_MIN_HS_PACKET_PAYLOAD_SIZE, (unsigned int)(MAX_GC_PACKET_INCOMING_CHUNK_SIZE + CRYPTO_MAC_SIZE + CRYPTO_NONCE_SIZE));
        return -1;
    }

    const GC_Session *c = m->group_handler;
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
    const uint16_t payload_len = length - 1 - ENC_PUBLIC_KEY_SIZE - ENC_PUBLIC_KEY_SIZE;

    if (payload_len < GC_MIN_HS_PACKET_PAYLOAD_SIZE + CRYPTO_MAC_SIZE + CRYPTO_NONCE_SIZE) {
        return -1;
    }

    if (handle_gc_handshake_packet(chat, sender_pk, nullptr, payload, payload_len, false, userdata) == -1) {
        return -1;
    }

    return 0;
}

#define MIN_UDP_PACKET_SIZE (1 + ENC_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE + CRYPTO_MAC_SIZE)
static int handle_gc_udp_packet(void *_Nonnull object, const IP_Port *_Nonnull source, const uint8_t *_Nonnull packet, uint16_t length,
                                void *_Nullable userdata)
{
    const Messenger *m = (Messenger *)object;
    if (m == nullptr) {
        return -1;
    }

    if (length <= MIN_UDP_PACKET_SIZE) {
        LOGGER_WARNING(m->log, "Got UDP packet with invalid length: %u (expected %u to %u)", length,
                       (unsigned int)MIN_UDP_PACKET_SIZE, (unsigned int)(MAX_GC_PACKET_INCOMING_CHUNK_SIZE + MIN_UDP_PACKET_SIZE + ENC_PUBLIC_KEY_SIZE));
        return -1;
    }

    if (length > MAX_GC_PACKET_INCOMING_CHUNK_SIZE + MIN_UDP_PACKET_SIZE + ENC_PUBLIC_KEY_SIZE) {
        LOGGER_WARNING(m->log, "Got UDP packet with invalid length: %u (expected %u to %u)", length,
                       (unsigned int)MIN_UDP_PACKET_SIZE, (unsigned int)(MAX_GC_PACKET_INCOMING_CHUNK_SIZE + MIN_UDP_PACKET_SIZE + ENC_PUBLIC_KEY_SIZE));
        return -1;
    }

    const uint8_t packet_type = packet[0];
    const uint8_t *sender_pk = packet + 1;

    const GC_Session *c = m->group_handler;
    GC_Chat *chat = nullptr;

    if (packet_type == NET_PACKET_GC_HANDSHAKE) {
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
    uint16_t payload_len = length - 1 - ENC_PUBLIC_KEY_SIZE;
    bool ret = false;

    switch (packet_type) {
        case NET_PACKET_GC_LOSSLESS: {
            ret = handle_gc_lossless_packet(c, chat, sender_pk, payload, payload_len, source, userdata);
            break;
        }

        case NET_PACKET_GC_LOSSY: {
            ret = handle_gc_lossy_packet(c, chat, sender_pk, payload, payload_len, source, userdata);
            break;
        }

        case NET_PACKET_GC_HANDSHAKE: {
            // handshake packets have an extra public key in plaintext header
            if (length <= 1 + ENC_PUBLIC_KEY_SIZE + ENC_PUBLIC_KEY_SIZE + CRYPTO_NONCE_SIZE + CRYPTO_MAC_SIZE) {
                return -1;
            }

            payload_len = payload_len - ENC_PUBLIC_KEY_SIZE;
            payload = payload + ENC_PUBLIC_KEY_SIZE;

            ret = handle_gc_handshake_packet(chat, sender_pk, source, payload, payload_len, true, userdata) != -1;
            break;
        }

        default: {
            return -1;
        }
    }

    return ret ? 0 : -1;
}

void gc_callback_message(const Messenger *m, gc_message_cb *function)
{
    GC_Session *c = m->group_handler;
    c->message = function;
}

void gc_callback_private_message(const Messenger *m, gc_private_message_cb *function)
{
    GC_Session *c = m->group_handler;
    c->private_message = function;
}

void gc_callback_custom_packet(const Messenger *m, gc_custom_packet_cb *function)
{
    GC_Session *c = m->group_handler;
    c->custom_packet = function;
}

void gc_callback_custom_private_packet(const Messenger *m, gc_custom_private_packet_cb *function)
{
    GC_Session *c = m->group_handler;
    c->custom_private_packet = function;
}

void gc_callback_moderation(const Messenger *m, gc_moderation_cb *function)
{
    GC_Session *c = m->group_handler;
    c->moderation = function;
}

void gc_callback_nick_change(const Messenger *m, gc_nick_change_cb *function)
{
    GC_Session *c = m->group_handler;
    c->nick_change = function;
}

void gc_callback_status_change(const Messenger *m, gc_status_change_cb *function)
{
    GC_Session *c = m->group_handler;
    c->status_change = function;
}

void gc_callback_topic_change(const Messenger *m, gc_topic_change_cb *function)
{
    GC_Session *c = m->group_handler;
    c->topic_change = function;
}

void gc_callback_topic_lock(const Messenger *m, gc_topic_lock_cb *function)
{
    GC_Session *c = m->group_handler;
    c->topic_lock = function;
}

void gc_callback_voice_state(const Messenger *m, gc_voice_state_cb *function)
{
    GC_Session *c = m->group_handler;
    c->voice_state = function;
}

void gc_callback_peer_limit(const Messenger *m, gc_peer_limit_cb *function)
{
    GC_Session *c = m->group_handler;
    c->peer_limit = function;
}

void gc_callback_privacy_state(const Messenger *m, gc_privacy_state_cb *function)
{
    GC_Session *c = m->group_handler;
    c->privacy_state = function;
}

void gc_callback_password(const Messenger *m, gc_password_cb *function)
{
    GC_Session *c = m->group_handler;
    c->password = function;
}

void gc_callback_peer_join(const Messenger *m, gc_peer_join_cb *function)
{
    GC_Session *c = m->group_handler;
    c->peer_join = function;
}

void gc_callback_peer_exit(const Messenger *m, gc_peer_exit_cb *function)
{
    GC_Session *c = m->group_handler;
    c->peer_exit = function;
}

void gc_callback_self_join(const Messenger *m, gc_self_join_cb *function)
{
    GC_Session *c = m->group_handler;
    c->self_join = function;
}

void gc_callback_rejected(const Messenger *m, gc_rejected_cb *function)
{
    GC_Session *c = m->group_handler;
    c->rejected = function;
}

/** @brief Deletes peer_number from group.
 *
 * `no_callback` should be set to true if the `peer_exit` callback
 * should not be triggered.
 *
 * Return true on success.
 */
static bool peer_delete(const GC_Session *_Nonnull c, GC_Chat *_Nonnull chat, int peer_number, void *_Nullable userdata)
{
    GC_Peer *peer = get_gc_peer(chat, peer_number);
    if (peer == nullptr) {
        return false;
    }

    GC_Connection *gconn = &peer->gconn;

    // We need to save some peer info for the callback before deleting it
    const bool peer_confirmed = gconn->confirmed;
    const GC_Peer_Id peer_id = peer->peer_id;
    uint8_t public_key[ENC_PUBLIC_KEY_SIZE];
    memcpy(public_key, gconn->addr.public_key.enc, ENC_PUBLIC_KEY_SIZE);
    uint8_t nick[MAX_GC_NICK_SIZE];
    const uint16_t nick_length = peer->nick_length;
    const GC_Exit_Info exit_info = gconn->exit_info;

    assert(nick_length <= MAX_GC_NICK_SIZE);
    memcpy(nick, peer->nick, nick_length);

    if (exit_info.exit_type == GC_EXIT_TYPE_KICKED || exit_info.exit_type == GC_EXIT_TYPE_NO_CALLBACK) {
        saved_peers_remove_entry(chat, gconn->addr.public_key.enc);
        timeout_list_remove_entry(chat, gconn->addr.public_key.enc);
    }

    gcc_peer_cleanup(chat->mem, chat->secure_mem, gconn);

    --chat->num_peers;

    if (chat->num_peers != (uint32_t)peer_number) {
        chat->peers[peer_number] = chat->peers[chat->num_peers];
    }

    chat->peers[chat->num_peers] = (GC_Peer) {
        0
    };

    GC_Peer *tmp_group = (GC_Peer *)mem_vrealloc(chat->mem, chat->peers, chat->num_peers, sizeof(GC_Peer));

    if (tmp_group != nullptr) {
        chat->peers = tmp_group;
    }

    set_gc_peerlist_checksum(chat);

    if (peer_confirmed) {
        refresh_gc_saved_peers(chat);
    }

    if (exit_info.exit_type != GC_EXIT_TYPE_NO_CALLBACK && c->peer_exit != nullptr && peer_confirmed) {
        c->peer_exit(c->messenger, chat->group_number, peer_id, public_key, exit_info.exit_type, nick,
                     nick_length, exit_info.part_message, exit_info.length, userdata);
    }

    return true;
}

/** @brief Updates `curr_peer` with info from `peer` and validates peer data.
 *
 * Returns true on success.
 */
static bool peer_update(GC_Peer *curr_peer, const GC_Peer *peer)
{
    if (peer->nick_length == 0) {
        return false;
    }

    if (peer->status > GS_BUSY) {
        return false;
    }

    if (peer->role > GR_OBSERVER) {
        return false;
    }

    curr_peer->status = peer->status;
    curr_peer->nick_length = peer->nick_length;

    memcpy(curr_peer->nick, peer->nick, peer->nick_length);

    return true;
}

int peer_add(GC_Chat *chat, const IP_Port *ipp, const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE])
{
    if (get_peer_number_of_enc_pk(chat, public_key, false) != -1) {
        return -2;
    }

    // Only confirmed peers count towards the peer limit, so limit the
    // unconfirmed ones too. Joining a full group adds about that many
    // (plus offline peers in private groups).
    const uint32_t max_unconfirmed = min_u32((uint32_t)get_gc_peer_limit(chat)
                                     + (is_public_chat(chat) ? 0 : GC_SYNC_RESPONSE_MAX_OFFLINE_PEERS),
                                     MAX_GC_UNCONFIRMED_PEERS);

    if (chat->num_peers - get_gc_confirmed_numpeers(chat) >= max_unconfirmed) {
        LOGGER_DEBUG(chat->log, "Not adding peer: too many unconfirmed peers");
        return -1;
    }

    const GC_Peer_Id peer_id = get_new_peer_id(chat);

    if (!gc_peer_id_is_valid(peer_id)) {
        LOGGER_WARNING(chat->log, "Failed to add peer: all peer ID's are taken?");
        return -1;
    }

    if (chat->num_peers >= INT32_MAX) {
        return -1;
    }

    const int peer_number = chat->num_peers;

    GC_Session_Keys *session_keys = (GC_Session_Keys *)mem_alloc(chat->secure_mem, sizeof(GC_Session_Keys));

    if (session_keys == nullptr) {
        LOGGER_ERROR(chat->log, "Failed to allocate memory for session keys");
        return -1;
    }

    GC_Peer *tmp_group = (GC_Peer *)mem_vrealloc(chat->mem, chat->peers, chat->num_peers + 1, sizeof(GC_Peer));

    if (tmp_group == nullptr) {
        LOGGER_ERROR(chat->log, "Failed to allocate memory for group mem_vrealloc");
        mem_delete(chat->secure_mem, session_keys);
        return -1;
    }

    ++chat->num_peers;
    chat->peers = tmp_group;

    chat->peers[peer_number] = (GC_Peer) {
        0
    };

    int tcp_connection_num = -1;

    if (peer_number > 0 && chat->tcp_conn != nullptr) {  // we don't need a connection to ourself
        tcp_connection_num = new_tcp_connection_to(chat->tcp_conn, public_key, 0);

        if (tcp_connection_num == -1) {
            LOGGER_WARNING(chat->log, "Failed to init tcp connection for peer %d", peer_number);
        }
    }

    GC_Connection *gconn = &chat->peers[peer_number].gconn;

    gconn->session_keys = session_keys;

    gcc_set_ip_port(gconn, ipp);
    chat->peers[peer_number].role = GR_USER;
    chat->peers[peer_number].peer_id = peer_id;
    chat->peers[peer_number].ignore = false;

    create_gc_session_keypair(chat->log, chat->rng, gconn->session_public_key, gconn->session_keys->secret_key);

    if (peer_number > 0) {
        memcpy(gconn->addr.public_key.enc, public_key, ENC_PUBLIC_KEY_SIZE);  // we get the sig key in the handshake
    } else {
        gconn->addr.public_key = chat->self_public_key;
    }

    const uint64_t tm = mono_time_get(chat->mono_time);

    gcc_set_send_message_id(chat->mem, gconn, 1);
    gconn->public_key_hash = gc_get_pk_jenkins_hash(public_key);
    gconn->last_received_packet_time = tm;
    gconn->last_key_rotation = tm;
    gconn->tcp_connection_num = tcp_connection_num;
    gconn->friend_number = -1;
    gconn->last_sent_ip_time = tm;
    gconn->last_sent_ping_time = tm - (GC_PING_TIMEOUT / 2) + (peer_number % (GC_PING_TIMEOUT / 2));
    gconn->self_is_closer = id_closest(get_chat_id(&chat->chat_public_key),
                                       get_enc_key(&chat->self_public_key),
                                       get_enc_key(&gconn->addr.public_key)) == 1;
    return peer_number;
}

/** @brief Copies own peer data to `peer`. */
static void copy_self(const GC_Chat *chat, GC_Peer *peer)
{
    *peer = (GC_Peer) {
        0
    };

    const GC_Peer *self = get_self_gc_peer(chat);

    peer->status = self->status;
    memcpy(peer->nick, self->nick, self->nick_length);
    peer->nick_length = self->nick_length;
    peer->role = self->role;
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

/** @brief Attempts to send pending handshake packets to peer designated by `gconn`.
 *
 * One request of each type can be sent per `GC_SEND_HANDSHAKE_INTERVAL` seconds.
 *
 * Return true on success.
 */
static bool send_pending_handshake(const GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn)
{
    if (chat == nullptr || gconn == nullptr) {
        return false;
    }

    if (gconn->is_pending_handshake_response) {
        if (!mono_time_is_timeout(chat->mono_time, gconn->last_handshake_response, GC_SEND_HANDSHAKE_INTERVAL)) {
            return true;
        }

        gconn->last_handshake_response = mono_time_get(chat->mono_time);

        return send_gc_handshake_response(chat, gconn);
    }

    if (!mono_time_is_timeout(chat->mono_time, gconn->last_handshake_request, GC_SEND_HANDSHAKE_INTERVAL)) {
        return true;
    }

    gconn->last_handshake_request = mono_time_get(chat->mono_time);

    if (gconn->is_oob_handshake) {
        return send_gc_oob_handshake_request(chat, gconn);
    }

    return send_gc_handshake_packet(chat, gconn, GH_REQUEST, gconn->pending_handshake_type, chat->join_type);
}

#define GC_TCP_RELAY_SEND_INTERVAL (60 * 3)
static void do_peer_connections(const GC_Session *_Nonnull c, GC_Chat *_Nonnull chat, void *_Nullable userdata)
{
    for (uint32_t i = 1; i < chat->num_peers; ++i) {
        GC_Connection *gconn = get_gc_connection(chat, i);
        assert(gconn != nullptr);

        if (gconn->pending_delete) {
            continue;
        }

        if (peer_timed_out(chat->mono_time, gconn)) {
            gcc_mark_for_deletion(gconn, chat->tcp_conn, GC_EXIT_TYPE_TIMEOUT, nullptr, 0);
            continue;
        }

        gcc_resend_packets(chat, gconn);

        if (gconn->needs_peer_exchange && chat->connection_state == CS_CONNECTED) {
            gconn->needs_peer_exchange = false;

            if (!send_gc_peer_exchange(chat, gconn)) {
                LOGGER_WARNING(chat->log, "Failed to send peer exchange to a peer that accepted us");
            }
        }

        if (gconn->confirmed && chat->num_own_relays > 0
                && mono_time_is_timeout(chat->mono_time, gconn->last_sent_tcp_relays_time, GC_TCP_RELAY_SEND_INTERVAL)) {
            send_gc_tcp_relays(chat, gconn);
            gconn->last_sent_tcp_relays_time = mono_time_get(chat->mono_time);
        }

        gcc_check_recv_array(c, chat, gconn, i, userdata);   // may change peer numbers

        if (!group_can_handle_packets(chat)) {
            break;
        }
    }
}

static void make_gc_probe_hash(uint8_t hash[_Nonnull CRYPTO_SHA256_SIZE], const uint8_t chat_id[_Nonnull CHAT_ID_SIZE],
                               const uint8_t nonce[_Nonnull GC_PROBE_NONCE_SIZE])
{
    uint8_t data[CHAT_ID_SIZE + GC_PROBE_NONCE_SIZE];
    memcpy(data, chat_id, CHAT_ID_SIZE);
    memcpy(data + CHAT_ID_SIZE, nonce, GC_PROBE_NONCE_SIZE);
    crypto_sha256(hash, data, sizeof(data));
}

static void make_gc_probe_sign_data(uint8_t out[_Nonnull GC_PROBE_SIGN_DATA_SIZE],
                                    const uint8_t chat_id[_Nonnull CHAT_ID_SIZE],
                                    const uint8_t nonce[_Nonnull GC_PROBE_NONCE_SIZE],
                                    const uint8_t target_real_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    memcpy(out, chat_id, CHAT_ID_SIZE);
    memcpy(out + CHAT_ID_SIZE, nonce, GC_PROBE_NONCE_SIZE);
    memcpy(out + CHAT_ID_SIZE + GC_PROBE_NONCE_SIZE, target_real_pk, CRYPTO_PUBLIC_KEY_SIZE);
}

/** @brief XOR-masks or unmasks `prober_sig_pk || signature` using `chat_id` and `nonce`.
 *
 * Each 32-byte block `b` is XORed with SHA256(b || chat_id || nonce) so non-member
 * friends who do not know `chat_id` cannot read `prober_sig_pk` or correlate probes.
 */
static void mask_gc_probe_payload(uint8_t payload[_Nonnull GC_PROBE_AUTH_SIZE],
                                  const uint8_t chat_id[_Nonnull CHAT_ID_SIZE],
                                  const uint8_t nonce[_Nonnull GC_PROBE_NONCE_SIZE])
{
    uint8_t input[1 + CHAT_ID_SIZE + GC_PROBE_NONCE_SIZE];
    memcpy(input + 1, chat_id, CHAT_ID_SIZE);
    memcpy(input + 1 + CHAT_ID_SIZE, nonce, GC_PROBE_NONCE_SIZE);

    for (uint8_t b = 0; b < GC_PROBE_AUTH_SIZE / CRYPTO_SHA256_SIZE; ++b) {
        input[0] = b;
        uint8_t mask[CRYPTO_SHA256_SIZE];
        crypto_sha256(mask, input, sizeof(input));

        const size_t offset = (size_t)b * CRYPTO_SHA256_SIZE;

        for (size_t i = 0; i < CRYPTO_SHA256_SIZE; ++i) {
            payload[offset + i] ^= mask[i];
        }
    }
}

/** @brief Sends a signed group probe to all online friends.
 *
 * The probe contains a hash of the chat ID and a masked signature proving possession
 * of our group member key, bound to each recipient's Tox public key so a friend
 * cannot forward it to another friend or correlate probes without knowing the chat ID.
 */
static void probe_friends(const Messenger *_Nonnull m, const GC_Chat *_Nonnull chat)
{
    const uint8_t *chat_id = get_chat_id(&chat->chat_public_key);

    for (uint32_t i = 0; i < m->num_friends; ++i) {
        if (m->friends[i].status != FRIEND_ONLINE) {
            continue;
        }

        uint8_t packet[2 + GC_PROBE_DATA_SIZE];
        packet[0] = GP_FRIEND_INVITE;
        packet[1] = GROUP_PROBE;

        uint8_t *nonce = packet + 2;
        uint8_t *hash = nonce + GC_PROBE_NONCE_SIZE;
        uint8_t *auth = hash + CRYPTO_SHA256_SIZE;
        uint8_t *prober_sig_pk = auth;
        uint8_t *signature = auth + SIG_PUBLIC_KEY_SIZE;

        random_bytes(chat->rng, nonce, GC_PROBE_NONCE_SIZE);
        make_gc_probe_hash(hash, chat_id, nonce);
        memcpy(prober_sig_pk, chat->self_public_key.sig, SIG_PUBLIC_KEY_SIZE);

        uint8_t sign_data[GC_PROBE_SIGN_DATA_SIZE];
        make_gc_probe_sign_data(sign_data, chat_id, nonce, m->friends[i].real_pk);

        if (!crypto_signature_create(signature, sign_data, sizeof(sign_data),
                                     get_sig_sk(&chat->secrets->self_secret_key))) {
            continue;
        }

        mask_gc_probe_payload(auth, chat_id, nonce);

        send_group_invite_packet(m, i, packet, sizeof(packet));
    }
}

/** @brief Executes pending handshakes for peers.
 *
 * If our peerlist is empty we periodically try to
 * load peers from our saved peers list and initiate handshake requests with them.
 * We also send a group probe to our friends, because a friend can be reached even
 * if their address has changed.
 */
#define LOAD_PEERS_TIMEOUT (GC_UNCONFIRMED_PEER_TIMEOUT + 10)
static bool copy_friend_ip_port_to_gconn(const Messenger *_Nonnull m, int friend_number, GC_Connection *_Nonnull gconn);

static void do_handshakes(const GC_Session *_Nonnull c, GC_Chat *_Nonnull chat)
{
    for (uint32_t i = 1; i < chat->num_peers; ++i) {
        GC_Connection *gconn = get_gc_connection(chat, i);
        assert(gconn != nullptr);

        if (gconn->pending_delete) {
            continue;
        }

        /* If we don't have an IP/port for this peer yet, try to get it from the messenger friend connection.
         * This might happen if the friend's DHT IP/port was not yet known when we handled the invite.
         */
        if (!gconn->handshaked && !gcc_ip_port_is_set(gconn) && gconn->friend_number != -1) {
            copy_friend_ip_port_to_gconn(c->messenger, gconn->friend_number, gconn);
        }

        if (gconn->handshaked) {
            continue;
        }

        send_pending_handshake(chat, gconn);
    }

    if (chat->probe_friends && get_gc_confirmed_numpeers(chat) > 1) {
        chat->probe_friends = false;
    }

    if (chat->num_peers <= 1 || has_unconfirmed_password(chat)) {
        const uint64_t tm = mono_time_get(chat->mono_time);

        if (mono_time_is_timeout(chat->mono_time, chat->last_time_peers_loaded, LOAD_PEERS_TIMEOUT)) {
            load_gc_peers(chat, chat->saved_peers, GC_MAX_SAVED_PEERS);

            if (chat->probe_friends || !is_public_chat(chat)) {
                probe_friends(c->messenger, chat);
            }

            chat->last_time_peers_loaded = tm;
        }
    }
}

/** @brief Adds `gconn` to the group timeout list. */
static void add_gc_peer_timeout_list(GC_Chat *_Nonnull chat, const GC_Connection *_Nonnull gconn)
{
    const size_t idx = chat->timeout_list_index;
    const uint64_t tm = mono_time_get(chat->mono_time);

    copy_gc_saved_peer(chat->rng, gconn, &chat->timeout_list[idx].addr);

    chat->timeout_list[idx].last_seen = tm;
    chat->timeout_list[idx].last_reconn_try = 0;
    chat->timeout_list_index = (idx + 1) % MAX_GC_SAVED_TIMEOUTS;
}

static void do_peer_delete(const GC_Session *_Nonnull c, GC_Chat *_Nonnull chat, void *_Nullable userdata)
{
    for (uint32_t i = chat->num_peers; i > 1; --i) {
        const uint32_t peer_num = i - 1;
        GC_Connection *gconn = get_gc_connection(chat, peer_num);

        if (gconn == nullptr) {
            LOGGER_ERROR(chat->log, "Invalid peer number %u", peer_num);
            continue;
        }

        if (!gconn->pending_delete) {
            continue;
        }

        if (!gconn->delete_this_iteration) {
            gconn->delete_this_iteration = true;
            continue;
        }

        const GC_Exit_Info *exit_info = &gconn->exit_info;

        if (exit_info->exit_type == GC_EXIT_TYPE_TIMEOUT && gconn->confirmed) {
            add_gc_peer_timeout_list(chat, gconn);
        }

        if (!peer_delete(c, chat, peer_num, userdata)) {
            LOGGER_ERROR(chat->log, "Failed to delete peer %u", peer_num);
        }
    }
}

/** @brief Constructs and sends a ping packet to `gconn` containing info needed for group syncing
 * and connection maintenance.
 *
 * Return true on success.
 */
static bool ping_peer(const GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn)
{
    const uint16_t buf_size = GC_PING_PACKET_MIN_DATA_SIZE + sizeof(IP_Port);
    uint8_t *data = (uint8_t *)mem_balloc(chat->mem, buf_size);

    if (data == nullptr) {
        return false;
    }

    const uint16_t roles_checksum = chat->moderation.sanctions_creds.checksum + chat->roles_checksum;
    uint16_t packed_len = 0;

    net_pack_u16(data, chat->peers_checksum);
    packed_len += sizeof(uint16_t);

    net_pack_u16(data + packed_len, get_gc_confirmed_numpeers(chat));
    packed_len += sizeof(uint16_t);

    net_pack_u32(data + packed_len, chat->shared_state.version);
    packed_len += sizeof(uint32_t);

    net_pack_u32(data + packed_len, chat->moderation.sanctions_creds.version);
    packed_len += sizeof(uint32_t);

    net_pack_u16(data + packed_len, roles_checksum);
    packed_len += sizeof(uint16_t);

    net_pack_u32(data + packed_len, chat->topic_info.version);
    packed_len += sizeof(uint32_t);

    net_pack_u16(data + packed_len, chat->topic_info.checksum);
    packed_len += sizeof(uint16_t);

    if (packed_len != GC_PING_PACKET_MIN_DATA_SIZE) {
        LOGGER_FATAL(chat->log, "Packed length is impossible");
    }

    if (chat->self_udp_status == SELF_UDP_STATUS_WAN && !gcc_conn_is_direct(chat->mono_time, gconn)
            && mono_time_is_timeout(chat->mono_time, gconn->last_sent_ip_time, GC_SEND_IP_PORT_INTERVAL)) {

        const int packed_ipp_len = pack_ip_port(chat->log, data + buf_size - sizeof(IP_Port), sizeof(IP_Port),
                                                &chat->self_ip_port);

        if (packed_ipp_len > 0) {
            packed_len += packed_ipp_len;
        }
    }

    if (!send_lossy_group_packet(chat, gconn, data, packed_len, GP_PING)) {
        mem_delete(chat->mem, data);
        return false;
    }

    mem_delete(chat->mem, data);

    return true;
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
#define GC_DO_PINGS_INTERVAL 2
static void do_gc_ping_and_key_rotation(GC_Chat *_Nonnull chat)
{
    if (!mono_time_is_timeout(chat->mono_time, chat->last_ping_interval, GC_DO_PINGS_INTERVAL)) {
        return;
    }

    const uint64_t tm = mono_time_get(chat->mono_time);

    for (uint32_t i = 1; i < chat->num_peers; ++i) {
        GC_Connection *gconn = get_gc_connection(chat, i);
        assert(gconn != nullptr);

        if (!gconn->confirmed) {
            continue;
        }

        if (mono_time_is_timeout(chat->mono_time, gconn->last_sent_ping_time, GC_PING_TIMEOUT)) {
            if (ping_peer(chat, gconn)) {
                gconn->last_sent_ping_time = tm;
            }
        }

        if (mono_time_is_timeout(chat->mono_time, gconn->last_key_rotation, GC_KEY_ROTATION_TIMEOUT)) {
            if (send_peer_key_rotation_request(chat, gconn)) {
                gconn->last_key_rotation = tm;
            }
        }
    }

    chat->last_ping_interval = tm;
}

static void do_new_connection_cooldown(GC_Chat *_Nonnull chat)
{
    if (chat->connection_o_metre == 0) {
        return;
    }

    const uint64_t tm = mono_time_get(chat->mono_time);

    if (chat->connection_cooldown_timer < tm) {
        chat->connection_cooldown_timer = tm;
        --chat->connection_o_metre;

        if (chat->connection_o_metre == 0 && chat->block_handshakes) {
            chat->block_handshakes = false;
            LOGGER_DEBUG(chat->log, "Unblocking handshakes");
        }
    }
}

#define TCP_RELAYS_CHECK_INTERVAL 10
/** After this many checks without some of our own relays, we replace them by others. */
#define OWN_RELAYS_MAX_CHECKS 6

static void connect_own_relays(GC_Chat *_Nonnull chat)
{
    if (chat->tcp_conn == nullptr) {
        return;
    }

    for (uint16_t i = 0; i < chat->num_own_relays; ++i) {
        add_tcp_relay_global(chat->tcp_conn, &chat->own_relays[i].ip_port, chat->own_relays[i].public_key);
    }
}

/** @brief Make this relay one of our own, if we need another one.
 *
 * It only replaces a relay that we couldn't connect to for a while.
 */
static void add_own_relay(GC_Chat *_Nonnull chat, const Node_format *_Nonnull relay)
{
    for (uint16_t i = 0; i < chat->num_own_relays; ++i) {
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

    for (uint16_t i = 0; i < chat->num_own_relays; ++i) {
        if (!tcp_keep_relay(chat->tcp_conn, chat->own_relays[i].public_key)) {
            chat->own_relays[i] = *relay;
            return;
        }
    }
}

/** @brief Stays connected to a few relays, so that the others can always find us.
 *
 * We may get a new address while someone else is offline. They still find us on the same relays.
 */
static void do_own_relays(const GC_Session *_Nonnull c, GC_Chat *_Nonnull chat)
{
    if (chat->tcp_conn == nullptr) {
        return;
    }

    uint16_t num_connected = 0;

    for (uint16_t i = 0; i < chat->num_own_relays; ++i) {
        if (tcp_keep_relay(chat->tcp_conn, chat->own_relays[i].public_key)) {
            ++num_connected;
        }
    }

    // The relays may be fine if our whole network is down.
    if (num_connected == chat->num_own_relays
            || (num_connected == 0 && onion_connection_status(c->messenger->onion_c) == ONION_CONNECTION_STATUS_NONE)) {
        chat->own_relays_checks = 0;
    }

    const bool need_others = chat->num_own_relays < NUM_ONION_TCP_CONNECTIONS
                             || chat->own_relays_checks == OWN_RELAYS_MAX_CHECKS;

    if (need_others) {
        Node_format relays[2 * NUM_ONION_TCP_CONNECTIONS];
        const uint32_t num_relays = tcp_copy_connected_relays(chat->tcp_conn, relays, 2 * NUM_ONION_TCP_CONNECTIONS);

        for (uint32_t i = 0; i < num_relays; ++i) {
            add_own_relay(chat, &relays[i]);
        }
    }

    if (num_connected == NUM_ONION_TCP_CONNECTIONS
            || !mono_time_is_timeout(chat->mono_time, chat->last_checked_tcp_relays, TCP_RELAYS_CHECK_INTERVAL)) {
        return;
    }

    chat->last_checked_tcp_relays = mono_time_get(chat->mono_time);
    connect_own_relays(chat);

    // This isn't a timeout, because we don't try to connect while we're asleep.
    if (chat->own_relays_checks < OWN_RELAYS_MAX_CHECKS) {
        ++chat->own_relays_checks;
    }

    if (need_others) {
        add_tcp_relays_to_chat(c, chat);
    }
}

static void do_gc_tcp(const GC_Session *_Nonnull c, GC_Chat *_Nonnull chat, void *_Nullable userdata)
{
    if (chat->tcp_conn == nullptr || !group_can_handle_packets(chat)) {
        return;
    }

    TCP_Connections *const tcp_conn = chat->tcp_conn;
    chat->polling_tcp_conn = tcp_conn;
    do_tcp_connections(chat->log, tcp_conn, userdata);
    chat->polling_tcp_conn = nullptr;

    if (chat->tcp_conn != tcp_conn) {
        kill_tcp_connections(tcp_conn);
    }

    if (chat->connection_state == CS_DISCONNECTED && chat->tcp_conn != nullptr) {
        kill_tcp_connections(chat->tcp_conn);
        chat->tcp_conn = nullptr;
    }

    if (!group_can_handle_packets(chat) || chat->tcp_conn == nullptr) {
        return;
    }

    for (uint32_t i = 1; i < chat->num_peers; ++i) {
        const GC_Connection *gconn = get_gc_connection(chat, i);
        assert(gconn != nullptr);

        if (gconn->pending_delete) {
            continue;
        }

        const bool tcp_set = !gcc_conn_is_direct(chat->mono_time, gconn);
        set_tcp_connection_to_status(chat->tcp_conn, gconn->tcp_connection_num, tcp_set);
    }

    do_own_relays(c, chat);
}

/*
 * Returns how often in seconds we refresh our group announcement to the DHT.
 */
#define SELF_GC_ANNOUNCE_TIMEOUT (GCA_ANNOUNCE_SAVE_TIMEOUT - 10)
static uint16_t get_gc_self_announce_refresh_interval(const GC_Chat *_Nonnull chat)
{
    if (chat->num_peers <= 1) {
        return SELF_GC_ANNOUNCE_TIMEOUT;
    }

    // Slightly randomize interval each call to ensure that the group doesn't get stuck
    // with a bad case scenario where every or most peers in the group announce at the
    // same time indefinitely.
    const int rand_increment = random_u16(chat->rng) % 2 == 0 ? 5 : -5;
    const uint32_t interval = chat->num_peers * SELF_GC_ANNOUNCE_TIMEOUT + rand_increment;
    return (uint16_t)min_u32(GC_MAX_SELF_ANNOUNCE_INTERVAL, interval);
}

/** @brief Return true if our last announcement doesn't have a relay that we're connected to. */
static bool announced_tcp_relay_changed(const GC_Chat *_Nonnull chat)
{
    if (chat->tcp_conn == nullptr) {
        return false;
    }

    return !tcp_relay_is_valid(chat->tcp_conn, chat->announced_tcp_relay_pk)
           && tcp_connected_relays_count(chat->tcp_conn) > 0;
}

/**
 * Updates our TCP and UDP connection status and flags a new announcement if we need one.
 */
#define GC_SELF_CONNECTION_CHECK_INTERVAL 5  // how often in seconds we should run this function
static void do_self_connection(const GC_Session *_Nonnull c, GC_Chat *_Nonnull chat)
{
    if (!mono_time_is_timeout(chat->mono_time, chat->last_self_announce_check, GC_SELF_CONNECTION_CHECK_INTERVAL)) {
        return;
    }

    const unsigned int self_udp_status = ipport_self_copy(c->messenger->dht, &chat->self_ip_port);
    const bool udp_change = (chat->self_udp_status != self_udp_status) && (self_udp_status != SELF_UDP_STATUS_NONE);
    const uint16_t refresh_interval = get_gc_self_announce_refresh_interval(chat);

    // We flag a group announce if our UDP status has changed since last run, or if our last announced TCP
    // relay is no longer valid. Additionally, we will always flag an announce in the specified interval
    // regardless of the prior conditions. Private groups are never announced.
    if (is_public_chat(chat) &&
            ((udp_change || announced_tcp_relay_changed(chat))
             || mono_time_is_timeout(chat->mono_time, chat->last_time_self_announce, refresh_interval))) {
        chat->update_self_announces = true;
    }

    chat->self_udp_status = (Self_UDP_Status) self_udp_status;
    chat->last_self_announce_check = mono_time_get(chat->mono_time);
}

/** @brief Attempts to initiate a new connection with peers in the timeout list.
 *
 * This function is not used for public groups as the DHT and group sync mechanism
 * should automatically do this for us.
 */
#define TIMED_OUT_RECONN_INTERVAL 2
static void do_timed_out_reconn(GC_Chat *_Nonnull chat)
{
    if (is_public_chat(chat)) {
        return;
    }

    if (!mono_time_is_timeout(chat->mono_time, chat->last_timed_out_reconn_try, TIMED_OUT_RECONN_INTERVAL)) {
        return;
    }

    const uint64_t curr_time = mono_time_get(chat->mono_time);

    for (size_t i = 0; i < MAX_GC_SAVED_TIMEOUTS; ++i) {
        GC_TimedOutPeer *timeout = &chat->timeout_list[i];

        if (timeout->last_seen == 0 || timeout->last_seen == curr_time) {
            continue;
        }

        if (mono_time_is_timeout(chat->mono_time, timeout->last_seen, GC_TIMED_OUT_STALE_TIMEOUT)
                || get_peer_number_of_enc_pk(chat, timeout->addr.public_key, true) != -1) {
            *timeout = (GC_TimedOutPeer) {
                {{
                        0
                    }
                }
            };
            continue;
        }

        if (mono_time_is_timeout(chat->mono_time, timeout->last_reconn_try, GC_TIMED_OUT_RECONN_TIMEOUT)) {
            if (load_gc_peers(chat, &timeout->addr, 1) != 1) {
                LOGGER_WARNING(chat->log, "Failed to load timed out peer");
            }

            timeout->last_reconn_try = curr_time;
        }
    }

    chat->last_timed_out_reconn_try = curr_time;
}

/** How often in seconds we slowly retry absent saved peers in a connected private group. */
#define GC_SAVED_PEER_RECONN_INTERVAL (60 * 5)
/** Maximum random jitter in seconds added to `GC_SAVED_PEER_RECONN_INTERVAL`. */
#define GC_SAVED_PEER_RECONN_JITTER 60
/** Maximum number of absent saved peers retried per interval. */
#define GC_SAVED_PEER_RECONN_BATCH 4

/** @brief Periodically retries absent saved peers in connected private groups.
 *
 * A network partition can split a private group without dropping our onion connection status,
 * so `gc_find_peers` never runs after the partition heals and `timeout_list` eventually expires.
 */
static void do_saved_peers_reconn(GC_Chat *_Nonnull chat)
{
    if (is_public_chat(chat) || chat->num_peers <= 1) {
        return;
    }

    const uint64_t curr_time = mono_time_get(chat->mono_time);

    if (chat->next_saved_peer_reconn_try == 0) {
        chat->next_saved_peer_reconn_try = curr_time + GC_SAVED_PEER_RECONN_INTERVAL
                                           + random_range_u32(chat->rng, GC_SAVED_PEER_RECONN_JITTER);
        return;
    }

    if (curr_time < chat->next_saved_peer_reconn_try) {
        return;
    }

    chat->next_saved_peer_reconn_try = curr_time + GC_SAVED_PEER_RECONN_INTERVAL
                                       + random_range_u32(chat->rng, GC_SAVED_PEER_RECONN_JITTER);

    uint16_t retried = 0;

    for (uint16_t i = 0; i < GC_MAX_SAVED_PEERS && retried < GC_SAVED_PEER_RECONN_BATCH; ++i) {
        const uint16_t idx = chat->saved_peer_reconn_index;
        chat->saved_peer_reconn_index = (idx + 1) % GC_MAX_SAVED_PEERS;

        const GC_SavedPeerInfo *saved_peer = &chat->saved_peers[idx];

        if (!saved_peer_is_valid(saved_peer) || saved_peer->never_met) {
            continue;
        }

        if (get_peer_number_of_enc_pk(chat, saved_peer->public_key, true) != -1) {
            continue;
        }

        if (load_gc_peers(chat, saved_peer, 1) == 1) {
            ++retried;
        }
    }
}

/** After this many failed reconnect attempts, forget a peer we never met. */
#define GC_NEVER_MET_MAX_TRIES 100

/** @brief Attempts to connect to one of the peers that we never met.
 *
 * When such a peer comes back, it may not know about us.
 */
static void do_never_met_peers(GC_Chat *_Nonnull chat)
{
    if (is_public_chat(chat)
            || !mono_time_is_timeout(chat->mono_time, chat->last_never_met_try, GC_NEVER_MET_INTERVAL)) {
        return;
    }

    chat->last_never_met_try = mono_time_get(chat->mono_time);

    for (uint16_t i = 0; i < GC_MAX_SAVED_PEERS; ++i) {
        chat->never_met_index = (chat->never_met_index + 1) % GC_MAX_SAVED_PEERS;
        GC_SavedPeerInfo *saved_peer = &chat->saved_peers[chat->never_met_index];

        if (!saved_peer_is_valid(saved_peer) || !saved_peer->never_met) {
            continue;
        }

        if (saved_peer->never_met_tries >= GC_NEVER_MET_MAX_TRIES) {
            *saved_peer = (GC_SavedPeerInfo) {
                {
                    0
                }
            };
            continue;
        }

        if (load_gc_peers(chat, saved_peer, 1) == 1) {
            ++saved_peer->never_met_tries;
            return;
        }
    }
}
/** @brief Resends our exit message until every peer has acked it, then deletes the group.
 *
 * After `GC_PING_TIMEOUT` seconds, peers that haven't acked are taken to be gone.
 */
static void do_leaving(GC_Session *_Nonnull c, GC_Chat *_Nonnull chat, void *_Nullable userdata)
{
    if (chat->tcp_conn != nullptr) {
        do_tcp_connections(chat->log, chat->tcp_conn, userdata);
    }

    bool acked = true;

    for (uint32_t i = 1; i < chat->num_peers; ++i) {
        GC_Connection *gconn = get_gc_connection(chat, i);
        assert(gconn != nullptr);

        // We only sent the exit message to confirmed peers.
        if (!gconn->confirmed || gconn->pending_delete) {
            continue;
        }

        gcc_resend_packets(chat, gconn);
        acked = acked && gcc_all_acked(gconn);
    }

    if (acked || mono_time_is_timeout(chat->mono_time, chat->exit_time, GC_PING_TIMEOUT)) {
        group_delete(c, chat);
    }
}

void gc_find_peers(GC_Session *c)
{
    for (uint32_t i = 0; i < c->num_chats; ++i) {
        GC_Chat *chat = &c->chats[i];

        // Peers of public groups find each other on the DHT.
        if (chat->connection_state == CS_CONNECTED && !is_public_chat(chat)) {
            load_gc_peers(chat, chat->saved_peers, GC_MAX_SAVED_PEERS);
            chat->next_saved_peer_reconn_try = 0;
        }
    }
}

void do_gc(GC_Session *c, void *userdata)
{
    if (c == nullptr) {
        return;
    }

    for (uint32_t i = 0; i < c->num_chats; ++i) {
        GC_Chat *chat = &c->chats[i];

        if (chat->connection_state == CS_NONE) {
            continue;
        }

        if (chat->connection_state == CS_LEAVING) {
            do_leaving(c, chat, userdata);
            continue;
        }

        if (group_can_handle_packets(chat)) {
            do_peer_connections(c, chat, userdata);
        }

        if (group_can_handle_packets(chat)) {
            do_gc_tcp(c, chat, userdata);
        }

        if (group_can_handle_packets(chat)) {
            do_handshakes(c, chat);
            do_self_connection(c, chat);
        }

        if (chat->connection_state == CS_CONNECTED) {
            do_gc_ping_and_key_rotation(chat);
            do_timed_out_reconn(chat);
            do_saved_peers_reconn(chat);
            do_never_met_peers(chat);
        }

        do_new_connection_cooldown(chat);
        do_peer_delete(c, chat, userdata);

        if (chat->connection_state == CS_DISCONNECTED && chat->tcp_conn != nullptr) {
            kill_tcp_connections(chat->tcp_conn);
            chat->tcp_conn = nullptr;
        }
    }
}

/** @brief Set the size of the groupchat list to n.
 *
 * Return true on success.
 */
static bool realloc_groupchats(const Memory *_Nonnull mem, GC_Session *_Nonnull c, uint32_t n)
{
    if (n == 0) {
        mem_delete(mem, c->chats);
        c->chats = nullptr;
        return true;
    }

    GC_Chat *temp = (GC_Chat *)mem_vrealloc(mem, c->chats, n, sizeof(GC_Chat));

    if (temp == nullptr) {
        return false;
    }

    c->chats = temp;
    return true;
}

/** @brief Forget which friends we invited. Friend numbers start at 0. */
static void clear_saved_invites(GC_Chat *_Nonnull chat)
{
    for (uint32_t i = 0; i < MAX_GC_SAVED_INVITES; ++i) {
        chat->saved_invites[i] = -1;
    }
}

static int get_new_group_index(const Memory *_Nonnull mem, GC_Session *_Nonnull c)
{
    if (c == nullptr) {
        return -1;
    }

    if (c->num_chats >= INT32_MAX) {
        return -1;
    }

    for (uint32_t i = 0; i < c->num_chats; ++i) {
        if (c->chats[i].connection_state == CS_NONE) {
            return i;
        }
    }

    GC_Chat_Secrets *const secrets = (GC_Chat_Secrets *)mem_alloc(c->messenger->secure_mem, sizeof(GC_Chat_Secrets));

    if (secrets == nullptr) {
        return -1;
    }

    if (!realloc_groupchats(mem, c, c->num_chats + 1)) {
        mem_delete(c->messenger->secure_mem, secrets);
        return -1;
    }

    const int new_index = c->num_chats;

    c->chats[new_index] = empty_gc_chat;
    c->chats[new_index].secrets = secrets;
    clear_saved_invites(&c->chats[new_index]);

    ++c->num_chats;

    return new_index;
}

/** Attempts to associate new TCP relays with our group connection. */
static void add_tcp_relays_to_chat(const GC_Session *c, GC_Chat *chat)
{
    if (chat->tcp_conn == nullptr) {
        return;
    }

    const Messenger *m = c->messenger;

    const uint32_t num_relays = tcp_connections_count(nc_get_tcp_c(m->net_crypto));

    if (num_relays == 0) {
        return;
    }

    Node_format *tcp_relays = (Node_format *)mem_valloc(chat->mem, num_relays, sizeof(Node_format));

    if (tcp_relays == nullptr) {
        return;
    }

    const uint32_t num_copied = tcp_copy_known_relays(nc_get_tcp_c(m->net_crypto), tcp_relays, (uint16_t)num_relays);

    for (uint32_t i = 0; i < num_copied; ++i) {
        add_tcp_relay_global(chat->tcp_conn, &tcp_relays[i].ip_port, tcp_relays[i].public_key);
    }

    mem_delete(chat->mem, tcp_relays);
}

static bool init_gc_tcp_connection(const GC_Session *_Nonnull c, GC_Chat *_Nonnull chat)
{
    const Messenger *m = c->messenger;

    TCP_Connections *tcp_conn = new_tcp_connections(chat->log, chat->mem, chat->rng, m->ns, chat->mono_time, m->ev, chat->secrets->self_secret_key.enc,
                                &m->options.proxy_info, c->tcp_np);

    if (tcp_conn == nullptr) {
        return false;
    }

    chat->tcp_conn = tcp_conn;
    chat->own_relays_checks = 0;

    connect_own_relays(chat);

    set_packet_tcp_connection_callback(tcp_conn, &handle_gc_tcp_packet, c->messenger);
    set_oob_packet_tcp_connection_callback(tcp_conn, &handle_gc_tcp_oob_packet, c->messenger);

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
static bool init_gc_shared_state_founder(GC_Chat *_Nonnull chat, Group_Privacy_State privacy_state, const uint8_t *_Nonnull group_name, uint16_t name_length)
{
    chat->shared_state.founder_public_key = chat->self_public_key;
    memcpy(chat->shared_state.group_name, group_name, name_length);
    chat->shared_state.group_name_len = name_length;
    chat->shared_state.privacy_state = privacy_state;

    return sign_gc_shared_state(chat);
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
    chat->moderation.self_secret_sig_key = get_sig_sk(&chat->secrets->self_secret_key);
    chat->moderation.shared_state_version = chat->shared_state.version;
    chat->moderation.log = chat->log;
    chat->moderation.mem = chat->mem;
}

static bool create_new_chat_ext_keypair(GC_Chat *_Nonnull chat, const uint8_t seed[_Nullable EXT_KEY_SEED_SIZE]);

static int create_new_group(const Memory *_Nonnull mem, GC_Session *_Nonnull c, const uint8_t *_Nonnull nick, size_t nick_length, bool founder, const Group_Privacy_State privacy_state,
                            const uint8_t self_seed[_Nullable EXT_KEY_SEED_SIZE])
{
    if (nick == nullptr || nick_length == 0) {
        return -1;
    }

    if (nick_length > MAX_GC_NICK_SIZE) {
        return -1;
    }

    const int group_number = get_new_group_index(mem, c);

    if (group_number == -1) {
        LOGGER_DEBUG(c->messenger->log, "get_new_group_index failed");
        return -1;
    }

    Messenger *m = c->messenger;
    GC_Chat *chat = &c->chats[group_number];

    chat->log = m->log;
    chat->mem = m->mem;
    chat->secure_mem = m->secure_mem;
    chat->rng = m->rng;

    const uint64_t tm = mono_time_get(m->mono_time);

    chat->group_number = group_number;
    chat->num_peers = 0;
    chat->connection_state = CS_CONNECTING;
    chat->net = m->net;
    chat->mono_time = m->mono_time;
    chat->last_ping_interval = tm;
    chat->friend_connection_id = -1;
    chat->inviter = -1;

    if (!create_new_chat_ext_keypair(chat, self_seed)) {
        LOGGER_ERROR(chat->log, "Failed to create extended keypair");
        group_delete(c, chat);
        return -1;
    }

    init_gc_shared_state(chat, privacy_state);
    init_gc_moderation(chat);

    if (!init_gc_tcp_connection(c, chat)) {
        LOGGER_DEBUG(chat->log, "init_gc_tcp_connection failed");
        group_delete(c, chat);
        return -1;
    }

    if (peer_add(chat, nullptr, chat->self_public_key.enc) != 0) {    /* you are always peer_number/index 0 */
        LOGGER_DEBUG(chat->log, "peer_add failed");
        group_delete(c, chat);
        return -1;
    }

    if (!self_gc_set_nick(chat, nick, (uint16_t)nick_length)) {
        LOGGER_DEBUG(chat->log, "self_gc_set_nick failed");
        group_delete(c, chat);
        return -1;
    }

    self_gc_set_status(chat, GS_NONE);
    self_gc_set_role(chat, founder ? GR_FOUNDER : GR_USER);
    self_gc_set_confirmed(chat, true);
    self_gc_set_ext_public_key(chat, &chat->self_public_key);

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
    return sanctions_list_make_creds(&chat->moderation);
}

/** @brief Attempts to add `num_addrs` peers from `addrs` to our peerlist and initiate invite requests
 * for all of them.
 *
 * Returns the number of peers successfully loaded.
 */
static size_t load_gc_peers(GC_Chat *chat, const GC_SavedPeerInfo *addrs, uint16_t num_addrs)
{
    size_t count = 0;

    for (size_t i = 0; i < num_addrs; ++i) {
        if (!saved_peer_is_valid(&addrs[i])) {
            continue;
        }

        const bool ip_port_is_set = ipport_isset(&addrs[i].ip_port);
        const IP_Port *ip_port = ip_port_is_set ? &addrs[i].ip_port : nullptr;

        const int peer_number = peer_add(chat, ip_port, addrs[i].public_key);

        GC_Connection *gconn = get_gc_connection(chat, peer_number);

        if (gconn == nullptr) {
            continue;
        }

        int add_tcp_result = -1;

        if (chat->tcp_conn != nullptr && ipport_isset(&addrs[i].tcp_relay.ip_port)) {
            add_tcp_result = add_tcp_relay_connection(chat->tcp_conn, gconn->tcp_connection_num,
                             &addrs[i].tcp_relay.ip_port,
                             addrs[i].tcp_relay.public_key);
        }

        if (add_tcp_result == -1 && !ip_port_is_set) {
            gcc_mark_for_deletion(gconn, chat->tcp_conn, GC_EXIT_TYPE_DISCONNECTED, nullptr, 0);
            continue;
        }

        if (add_tcp_result == 0) {
            const int save_tcp_result = gcc_save_tcp_relay(chat->rng, gconn, &addrs[i].tcp_relay);

            if (save_tcp_result == -1) {
                gcc_mark_for_deletion(gconn, chat->tcp_conn, GC_EXIT_TYPE_DISCONNECTED, nullptr, 0);
                continue;
            }

            memcpy(gconn->oob_relay_pk, addrs[i].tcp_relay.public_key, CRYPTO_PUBLIC_KEY_SIZE);
        }

        const uint64_t tm = mono_time_get(chat->mono_time);

        gconn->is_oob_handshake = !gcc_direct_conn_is_possible(chat, gconn);
        gconn->is_pending_handshake_response = false;
        gconn->pending_handshake_type = HS_INVITE_REQUEST;
        gconn->last_received_packet_time = tm;
        gconn->last_key_rotation = tm;

        ++count;
    }

    update_gc_peer_roles(chat);

    return count;
}

void gc_group_save(const GC_Chat *chat, Bin_Pack *bp)
{
    gc_save_pack_group(chat, bp);
}

/** @brief Takes the shared state that we loaded as the one that the founder signed.
 *
 * If we typed another password before the restart, we need a new one from another peer.
 */
static void load_gc_signed_state(GC_Chat *_Nonnull chat)
{
    chat->signed_state = chat->shared_state;

    if (shared_state_sig_is_valid(chat)) {
        return;
    }

    // Older versions signed the end of a longer old password as well, but didn't save it.
    if (self_gc_is_founder(chat) && sign_gc_shared_state(chat)) {
        return;
    }

    chat->signed_state = (GC_SharedState) {
        0
    };
}

int gc_group_load(GC_Session *c, Bin_Unpack *bu)
{
    const int group_number = get_new_group_index(c->messenger->mem, c);

    if (group_number < 0) {
        return -1;
    }

    const uint64_t tm = mono_time_get(c->messenger->mono_time);

    Messenger *m = c->messenger;
    GC_Chat *chat = &c->chats[group_number];

    chat->group_number = group_number;
    chat->num_peers = 0;
    chat->net = m->net;
    chat->mono_time = m->mono_time;
    chat->log = m->log;
    chat->mem = m->mem;
    chat->secure_mem = m->secure_mem;
    chat->rng = m->rng;
    chat->last_ping_interval = tm;
    chat->friend_connection_id = -1;
    chat->inviter = -1;

    // Initialise these first, because we may need to log/dealloc things on cleanup.
    chat->moderation.log = m->log;
    chat->moderation.mem = m->mem;

    if (!gc_load_unpack_group(chat, bu)) {
        LOGGER_ERROR(chat->log, "Failed to unpack group");
        group_delete(c, chat);
        return -1;
    }

    load_gc_signed_state(chat);

    init_gc_moderation(chat);

    if (chat->connection_state == CS_DISCONNECTED) {
        return group_number;
    }

    if (!init_gc_tcp_connection(c, chat)) {
        LOGGER_ERROR(chat->log, "Failed to init tcp connection");
        group_delete(c, chat);
        return -1;
    }

    if (is_public_chat(chat)) {
        if (!m_create_group_connection(m, chat)) {
            LOGGER_ERROR(chat->log, "Failed to initialize group friend connection");
        }
    }

    return group_number;
}

int gc_group_add(GC_Session *c, Group_Privacy_State privacy_state,
                 const uint8_t *group_name, uint16_t group_name_length,
                 const uint8_t *nick, size_t nick_length)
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

    const int group_number = create_new_group(c->messenger->mem, c, nick, nick_length, true, privacy_state, nullptr);

    if (group_number == -1) {
        return -3;
    }

    GC_Chat *chat = gc_get_group(c, group_number);

    if (chat == nullptr) {
        return -3;
    }

    /* Ensure we have a valid keypair for the group. */
    if (!create_extended_keypair(&chat->chat_public_key, &chat->secrets->chat_secret_key, chat->rng)) {
        group_delete(c, chat);
        return -3;
    }

    if (!init_gc_shared_state_founder(chat, privacy_state, group_name, group_name_length)) {
        group_delete(c, chat);
        return -4;
    }

    init_gc_moderation(chat);

    if (!init_gc_sanctions_creds(chat)) {
        group_delete(c, chat);
        return -4;
    }

    if (gc_set_topic(chat, nullptr, 0) != 0) {
        group_delete(c, chat);
        return -4;
    }

    chat->join_type = HJ_PRIVATE;
    chat->connection_state = CS_CONNECTED;
    chat->time_connected = mono_time_get(c->messenger->mono_time);

    if (is_public_chat(chat)) {
        if (!m_create_group_connection(c->messenger, chat)) {
            LOGGER_ERROR(chat->log, "Failed to initialize group friend connection");
            group_delete(c, chat);
            return -5;
        }
    }

    update_gc_peer_roles(chat);

    return group_number;
}

int gc_rejoin_group(GC_Session *c, GC_Chat *chat, const uint8_t *passwd, uint16_t passwd_len)
{
    if (c == nullptr) {
        LOGGER_ERROR(chat->log, "NULL group session pointer.");
        return -1;
    }

    if (passwd != nullptr && passwd_len > 0) {
        if (!set_gc_password_local(chat, passwd, passwd_len)) {
            LOGGER_WARNING(chat->log, "Failed to set new password during reconnect.");
        }
    }

    memset(chat->refused_versions, 0, sizeof(chat->refused_versions));
    chat->refused_versions_index = 0;
    chat->time_connected = 0;

    if (group_can_handle_packets(chat)) {
        send_gc_self_exit(chat, nullptr, 0);
    }

    for (uint32_t i = 1; i < chat->num_peers; ++i) {
        GC_Connection *gconn = get_gc_connection(chat, i);
        assert(gconn != nullptr);

        gcc_mark_for_deletion(gconn, chat->tcp_conn, GC_EXIT_TYPE_SELF_DISCONNECTED, nullptr, 0);
    }

    if (chat->connection_state == CS_DISCONNECTED) {
        // Ignore old packets from the relays. We didn't read any while disconnected.
        TCP_Connections *const old_tcp_conn = chat->tcp_conn;

        if (!init_gc_tcp_connection(c, chat)) {
            return -2;
        }

        if (old_tcp_conn != chat->polling_tcp_conn) {
            kill_tcp_connections(old_tcp_conn);
        }
    }

    if (is_public_chat(chat)) {
        kill_group_friend_connection(c, chat);

        if (!m_create_group_connection(c->messenger, chat)) {
            LOGGER_WARNING(chat->log, "Failed to create new messenger connection for group");
            return -2;
        }

        chat->update_self_announces = true;
    }

    chat->connection_state = CS_CONNECTING;

    return 0;
}

/** @brief Delete the group with `chat_id` that we left, so we can join it again. */
static void delete_left_group(GC_Session *_Nonnull c, const uint8_t *_Nonnull chat_id)
{
    for (uint32_t i = 0; i < c->num_chats; ++i) {
        GC_Chat *chat = &c->chats[i];

        if (chat->connection_state == CS_LEAVING
                && memcmp(chat_id, get_chat_id(&chat->chat_public_key), CHAT_ID_SIZE) == 0) {
            group_delete(c, chat);
            return;
        }
    }
}

int gc_group_join(GC_Session *c, const uint8_t *chat_id, const uint8_t *nick, size_t nick_length, const uint8_t *passwd,
                  uint16_t passwd_len)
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

    GC_Chat *existing_group = gc_get_group_by_public_key(c, chat_id);

    // If we're already in the group we try to reconnect to it
    if (existing_group != nullptr) {
        const int ret = gc_rejoin_group(c, existing_group, passwd, passwd_len);
        return ret != 0 ? -6 : existing_group->group_number;
    }

    delete_left_group(c, chat_id);

    const int group_number = create_new_group(c->messenger->mem, c, nick, nick_length, false, GI_PUBLIC, nullptr);

    if (group_number == -1) {
        return -1;
    }

    GC_Chat *chat = gc_get_group(c, group_number);

    if (chat == nullptr) {
        return -1;
    }

    if (!expand_chat_id(&chat->chat_public_key, chat_id)) {
        group_delete(c, chat);
        return -1;
    }

    chat->connection_state = CS_CONNECTING;

    if (passwd != nullptr && passwd_len > 0) {
        if (!set_gc_password_local(chat, passwd, passwd_len)) {
            group_delete(c, chat);
            return -5;
        }
    }

    if (!m_create_group_connection(c->messenger, chat)) {
        group_delete(c, chat);
        return -6;
    }

    update_gc_peer_roles(chat);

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

/** @brief Returns true if `topic_info` is authorized under `shared_state` and `moderation`. */
static bool gc_topic_is_authorized(const GC_SharedState *_Nonnull shared_state,
                                   const Moderation *_Nonnull moderation,
                                   const GC_TopicInfo *_Nonnull topic_info)
{
    if (shared_state->topic_lock == GC_TOPIC_LOCK_ENABLED) {
        return mod_list_verify_sig_pk(moderation, topic_info->public_sig_key);
    }

    if (topic_info->version != shared_state->topic_lock) {
        return false;
    }

    if (mod_list_verify_sig_pk(moderation, topic_info->public_sig_key)) {
        return true;
    }

    uint8_t public_enc_key[ENC_PUBLIC_KEY_SIZE];

    if (crypto_sign_ed25519_pk_to_curve25519(public_enc_key, topic_info->public_sig_key) == -1) {
        return false;
    }

    return !sanctions_list_is_observer(moderation, public_enc_key);
}

/** @retval false if the group has no signed settings yet. */
static bool make_gc_packed_state(const GC_Chat *_Nonnull chat, GC_Packed_State *_Nonnull packed)
{
    if (chat->signed_state.version == 0) {
        return false;
    }

    memcpy(packed->chat_id, get_chat_id(&chat->chat_public_key), CHAT_ID_SIZE);

    if (make_gc_shared_state_packet(chat, packed->shared_state, sizeof(packed->shared_state)) != GC_SHARED_STATE_ENC_PACKET_SIZE) {
        return false;
    }

    const int mod_list_length = make_gc_mod_list_packet(chat, packed->mod_list, sizeof(packed->mod_list),
                                chat->moderation.num_mods * MOD_LIST_ENTRY_SIZE);

    if (mod_list_length < 0) {
        return false;
    }

    packed->mod_list_length = (uint16_t)mod_list_length;
    packed->sanctions_list_length = 0;

    if (chat->moderation.sanctions_creds.version > 0) {
        const int sanctions_list_length = make_gc_sanctions_list_packet(chat, packed->sanctions_list,
                                          sizeof(packed->sanctions_list));

        if (sanctions_list_length < 0) {
            return false;
        }

        packed->sanctions_list_length = (uint16_t)sanctions_list_length;
    }

    packed->topic_length = 0;
    const int topic_length = make_gc_topic_packet(chat, packed->topic, sizeof(packed->topic));

    if (topic_length > SIGNATURE_SIZE
            && crypto_sign_verify_detached(packed->topic, packed->topic + SIGNATURE_SIZE, topic_length - SIGNATURE_SIZE,
                                           chat->topic_info.public_sig_key) == 0
            && gc_topic_is_authorized(&chat->signed_state, &chat->moderation, &chat->topic_info)) {
        packed->topic_length = (uint16_t)topic_length;
    }

    return true;
}

static bool pack_gc_packed_state(const void *_Nullable obj, const Logger *_Nullable logger, Bin_Pack *_Nonnull bp)
{
    const GC_Packed_State *packed = (const GC_Packed_State *)obj;

    if (packed == nullptr) {
        return false;
    }

    return bin_pack_array(bp, 5)
           && bin_pack_bin(bp, packed->chat_id, CHAT_ID_SIZE)
           && bin_pack_bin(bp, packed->shared_state, GC_SHARED_STATE_ENC_PACKET_SIZE)
           && bin_pack_bin(bp, packed->mod_list, packed->mod_list_length)
           && bin_pack_bin(bp, packed->sanctions_list, packed->sanctions_list_length)
           && bin_pack_bin(bp, packed->topic, packed->topic_length);
}

static bool unpack_gc_packed_state(void *_Nonnull obj, Bin_Unpack *_Nonnull bu)
{
    GC_Packed_State *packed = (GC_Packed_State *)obj;

    return bin_unpack_array_fixed(bu, 5, nullptr)
           && bin_unpack_bin_fixed(bu, packed->chat_id, CHAT_ID_SIZE)
           && bin_unpack_bin_fixed(bu, packed->shared_state, GC_SHARED_STATE_ENC_PACKET_SIZE)
           && bin_unpack_bin_max(bu, packed->mod_list, sizeof(packed->mod_list), &packed->mod_list_length)
           && bin_unpack_bin_max(bu, packed->sanctions_list, sizeof(packed->sanctions_list), &packed->sanctions_list_length)
           && bin_unpack_bin_max(bu, packed->topic, sizeof(packed->topic), &packed->topic_length);
}

struct GC_State {
    const Memory *_Nonnull mem;
    GC_Packed_State packed;
    GC_SharedState shared_state;
    /* Empty if `packed` has no topic with a valid signature. */
    GC_TopicInfo topic_info;
};

/** @brief Unpacks the settings and topic from `state->packed`.
 *
 * Removes an unauthorized topic. The settings can be newer than the moderator list.
 *
 * @retval false if the settings are not signed by the founder of the group,
 *   or if a packed topic is malformed.
 */
static bool check_gc_state(GC_State *_Nonnull state)
{
    GC_Packed_State *packed = &state->packed;
    Extended_Public_Key chat_public_key;

    if (!expand_chat_id(&chat_public_key, packed->chat_id)
            || crypto_sign_verify_detached(packed->shared_state, packed->shared_state + SIGNATURE_SIZE, GC_PACKED_SHARED_STATE_SIZE,
                                           get_sig_pk(&chat_public_key)) == -1
            || unpack_gc_shared_state(&state->shared_state, packed->shared_state + SIGNATURE_SIZE, GC_PACKED_SHARED_STATE_SIZE) == 0
            || state->shared_state.version == 0
            || !validate_gc_shared_state(&state->shared_state)) {
        return false;
    }

    const GC_TopicInfo no_topic = {0};
    state->topic_info = no_topic;

    if (packed->topic_length == 0) {
        return true;
    }

    if (packed->topic_length < SIGNATURE_SIZE + GC_MIN_PACKED_TOPIC_INFO_SIZE) {
        return false;
    }

    GC_TopicInfo topic_info;
    const uint16_t info_length = packed->topic_length - SIGNATURE_SIZE;

    if (unpack_gc_topic_info(&topic_info, packed->topic + SIGNATURE_SIZE, info_length) != info_length
            || crypto_sign_verify_detached(packed->topic, packed->topic + SIGNATURE_SIZE, info_length, topic_info.public_sig_key) != 0
            || topic_info.checksum != get_gc_topic_checksum(&topic_info)) {
        return false;
    }

    // Build a temporary verified Moderation view (founder + hash-verified mod list + valid sanctions)
    // to check topic authority.
    Moderation mod = {state->mem};
    memcpy(mod.founder_public_sig_key, get_sig_pk(&state->shared_state.founder_public_key), SIG_PUBLIC_KEY_SIZE);
    mod.shared_state_version = state->shared_state.version;

    if (packed->mod_list_length >= sizeof(uint16_t) && packed->mod_list_length <= sizeof(packed->mod_list)) {
        uint16_t num_mods;
        net_unpack_u16(packed->mod_list, &num_mods);

        const uint16_t mod_data_len = packed->mod_list_length - sizeof(uint16_t);
        uint8_t mod_list_hash[MOD_MODERATION_HASH_SIZE] = {0};

        if (mod_data_len > 0) {
            mod_list_get_data_hash(mod_list_hash, packed->mod_list + sizeof(uint16_t), mod_data_len);
        }

        if (num_mods <= MOD_MAX_NUM_MODERATORS
                && mod_data_len == num_mods * MOD_LIST_ENTRY_SIZE
                && memcmp(mod_list_hash, state->shared_state.mod_list_hash, MOD_MODERATION_HASH_SIZE) == 0) {
            mod_list_unpack(&mod, packed->mod_list + sizeof(uint16_t), mod_data_len, num_mods);
        }
    }

    if (packed->sanctions_list_length >= sizeof(uint16_t)
            && packed->sanctions_list_length <= sizeof(packed->sanctions_list)) {
        const uint16_t sanctions_data_len = packed->sanctions_list_length - sizeof(uint16_t);
        uint16_t num_sanctions;
        net_unpack_u16(packed->sanctions_list, &num_sanctions);

        if (num_sanctions == 0) {
            Mod_Sanction empty_sanction;
            Mod_Sanction_Creds creds;

            if (sanctions_list_unpack(&empty_sanction, &creds, 0, packed->sanctions_list + sizeof(uint16_t),
                                      sanctions_data_len, nullptr) == 0
                    && sanctions_list_check_integrity(&mod, &creds, &empty_sanction, 0)) {
                mod.sanctions_creds = creds;
            }
        } else if (num_sanctions <= MOD_MAX_NUM_SANCTIONS) {
            Mod_Sanction *sanctions = (Mod_Sanction *)mem_valloc(state->mem, num_sanctions, sizeof(Mod_Sanction));

            if (sanctions != nullptr) {
                Mod_Sanction_Creds creds;

                if (sanctions_list_unpack(sanctions, &creds, num_sanctions, packed->sanctions_list + sizeof(uint16_t),
                                          sanctions_data_len, nullptr) == num_sanctions
                        && sanctions_list_check_integrity(&mod, &creds, sanctions, num_sanctions)) {
                    mod.sanctions_creds = creds;
                    mod.sanctions = sanctions;
                    mod.num_sanctions = num_sanctions;
                } else {
                    mem_delete(state->mem, sanctions);
                }
            }
        }
    }

    const bool authorized = gc_topic_is_authorized(&state->shared_state, &mod, &topic_info);
    mod_list_cleanup(&mod);
    sanctions_list_cleanup(&mod);

    if (authorized) {
        state->topic_info = topic_info;
    } else {
        packed->topic_length = 0;
    }

    return true;
}

GC_State *gc_get_state(const GC_Chat *chat)
{
    GC_State *state = (GC_State *)mem_alloc(chat->mem, sizeof(GC_State));

    if (state == nullptr) {
        return nullptr;
    }

    state->mem = chat->mem;

    if (!make_gc_packed_state(chat, &state->packed) || !check_gc_state(state)) {
        gc_state_free(state);
        return nullptr;
    }

    return state;
}

GC_State *gc_state_load(const Memory *mem, const uint8_t bytes[], uint32_t length, bool *bad_state)
{
    *bad_state = false;

    GC_State *state = (GC_State *)mem_alloc(mem, sizeof(GC_State));

    if (state == nullptr) {
        return nullptr;
    }

    state->mem = mem;

    if (!bin_unpack_obj(mem, unpack_gc_packed_state, &state->packed, bytes, length) || !check_gc_state(state)) {
        *bad_state = true;
        gc_state_free(state);
        return nullptr;
    }

    return state;
}

void gc_state_free(GC_State *state)
{
    if (state == nullptr) {
        return;
    }

    // The settings contain the group password.
    const Memory *mem = state->mem;
    crypto_memzero(state, sizeof(GC_State));
    mem_delete(mem, state);
}

uint32_t gc_state_bytes_size(const GC_State *state)
{
    return bin_pack_obj_size(pack_gc_packed_state, &state->packed, nullptr);
}

bool gc_state_get_bytes(const GC_State *state, uint8_t bytes[], uint32_t length)
{
    return bin_pack_obj(pack_gc_packed_state, &state->packed, nullptr, bytes, length);
}

const uint8_t *gc_state_get_chat_id(const GC_State *state)
{
    return state->packed.chat_id;
}

const uint8_t *gc_state_get_group_name(const GC_State *state)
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

const uint8_t *gc_state_get_password(const GC_State *state)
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

const uint8_t *gc_state_get_topic(const GC_State *state)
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
static void restore_gc_sanctions_list(GC_Chat *_Nonnull chat, const GC_Packed_State *_Nonnull packed)
{
    const uint16_t length = packed->sanctions_list_length;

    if (length < sizeof(uint16_t)) {
        return;
    }

    uint16_t num_sanctions;
    net_unpack_u16(packed->sanctions_list, &num_sanctions);

    if (num_sanctions > MOD_MAX_NUM_SANCTIONS) {
        return;
    }

    Mod_Sanction_Creds creds;

    if (num_sanctions == 0) {
        Mod_Sanction empty_sanction;

        if (!unpack_checked_gc_sanctions_list(chat, packed->sanctions_list, length, &empty_sanction, 0, &creds)) {
            return;
        }

        chat->moderation.sanctions_creds = creds;
    } else {
        Mod_Sanction *sanctions = (Mod_Sanction *)mem_valloc(chat->mem, num_sanctions, sizeof(Mod_Sanction));

        if (sanctions == nullptr) {
            return;
        }

        if (!unpack_checked_gc_sanctions_list(chat, packed->sanctions_list, length, sanctions, num_sanctions, &creds)) {
            mem_delete(chat->mem, sanctions);
            return;
        }

        chat->moderation.sanctions_creds = creds;
        chat->moderation.sanctions = sanctions;
        chat->moderation.num_sanctions = num_sanctions;
    }
}

/** @brief Loads the moderator list, sanctions list, and topic from `packed`, skipping the ones that are invalid.
 *
 * Skipped parts are received from peers later.
 */
static void restore_gc_moderation_and_topic(GC_Chat *_Nonnull chat, const GC_Packed_State *_Nonnull packed)
{
    if (packed->mod_list_length >= sizeof(uint16_t)) {
        uint16_t num_mods;
        net_unpack_u16(packed->mod_list, &num_mods);

        if (validate_unpack_mod_list(chat, packed->mod_list + sizeof(uint16_t), packed->mod_list_length - sizeof(uint16_t),
                                     num_mods) != 0) {
            LOGGER_WARNING(chat->log, "Kept moderator list doesn't match the settings");
        }
    }

    restore_gc_sanctions_list(chat, packed);

    if (packed->topic_length >= SIGNATURE_SIZE + GC_MIN_PACKED_TOPIC_INFO_SIZE) {
        GC_TopicInfo topic_info;

        if (unpack_signed_gc_topic(chat->log, &topic_info, packed->topic, packed->topic_length)
                && topic_info.checksum == get_gc_topic_checksum(&topic_info)
                && gc_topic_is_authorized(&chat->shared_state, &chat->moderation, &topic_info)) {
            chat->topic_info = topic_info;
            memcpy(chat->topic_sig, packed->topic, SIGNATURE_SIZE);
        }
    }
}

int gc_group_join_as(GC_Session *c, const uint8_t chat_id[CHAT_ID_SIZE], Group_Privacy_State privacy_state,
                     const uint8_t self_secret_key[EXT_KEY_SEED_SIZE], const uint8_t chat_secret_key[EXT_KEY_SEED_SIZE],
                     const uint8_t nick[], size_t nick_length, const uint8_t passwd[], uint16_t passwd_len,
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

    delete_left_group(c, chat_id);

    const Group_Privacy_State privacy = state != nullptr ? state->shared_state.privacy_state : privacy_state;

    const int group_number = create_new_group(c->messenger->mem, c, nick, nick_length, false, privacy, self_secret_key);

    if (group_number == -1) {
        return -1;
    }

    GC_Chat *chat = gc_get_group(c, group_number);

    if (chat == nullptr) {
        return -1;
    }

    if (!expand_chat_id(&chat->chat_public_key, chat_id)) {
        group_delete(c, chat);
        return -1;
    }

    if (chat_secret_key != nullptr) {
        Extended_Public_Key public_key_from_secret;

        if (!create_extended_keypair_from_seed(&public_key_from_secret, &chat->secrets->chat_secret_key, chat_secret_key)
                || memcmp(public_key_from_secret.sig, get_chat_id(&chat->chat_public_key), CHAT_ID_SIZE) != 0) {
            group_delete(c, chat);
            return -6;
        }
    }

    if (state != nullptr) {
        const bool is_founder = pk_equal(chat->self_public_key.enc, state->shared_state.founder_public_key.enc);

        if (is_founder != (chat_secret_key != nullptr)) {
            group_delete(c, chat);
            return -6;
        }

        chat->shared_state = state->shared_state;
        chat->signed_state = state->shared_state;
        memcpy(chat->shared_state_sig, state->packed.shared_state, SIGNATURE_SIZE);
        init_gc_moderation(chat);
        restore_gc_moderation_and_topic(chat, &state->packed);
    } else if (passwd != nullptr && passwd_len > 0) {
        // We need the password to connect before a peer sends us the settings.
        if (!set_gc_password_local(chat, passwd, passwd_len)) {
            group_delete(c, chat);
            return -8;
        }
    }

    chat->connection_state = CS_CONNECTING;
    chat->probe_friends = true;

    // Always rejoin as HJ_PRIVATE in case the group became private while we were offline.
    // This has no detrimental effect if the group is still public.
    chat->join_type = HJ_PRIVATE;

    if (privacy == GI_PUBLIC) {
        if (!m_create_group_connection(c->messenger, chat)) {
            group_delete(c, chat);
            return -7;
        }
    }

    update_gc_peer_roles(chat);

    return group_number;
}

void gc_get_self_secret_key(const GC_Chat *chat, uint8_t secret_key[EXT_KEY_SEED_SIZE])
{
    extended_secret_key_seed(&chat->secrets->self_secret_key, secret_key);
}

static bool chat_has_valid_chat_secret_key(const GC_Chat *chat)
{
    uint8_t seed[EXT_KEY_SEED_SIZE];
    extended_secret_key_seed(&chat->secrets->chat_secret_key, seed);

    Extended_Public_Key chat_public_key;
    Extended_Secret_Key chat_secret_key;

    const bool valid = create_extended_keypair_from_seed(&chat_public_key, &chat_secret_key, seed)
                       && memcmp(chat_public_key.sig, get_chat_id(&chat->chat_public_key), CHAT_ID_SIZE) == 0;
    crypto_memzero(&chat_secret_key, sizeof(chat_secret_key));
    crypto_memzero(seed, sizeof(seed));
    return valid;
}

bool gc_get_chat_secret_key(const GC_Chat *chat, uint8_t secret_key[EXT_KEY_SEED_SIZE])
{
    if (!self_gc_is_founder(chat)) {
        return false;
    }

    uint8_t seed[EXT_KEY_SEED_SIZE];
    extended_secret_key_seed(&chat->secrets->chat_secret_key, seed);

    Extended_Public_Key chat_public_key;
    Extended_Secret_Key chat_secret_key;

    // Only the founder has the secret key that matches the chat ID.
    const bool founder = create_extended_keypair_from_seed(&chat_public_key, &chat_secret_key, seed)
                         && memcmp(chat_public_key.sig, get_chat_id(&chat->chat_public_key), CHAT_ID_SIZE) == 0;
    crypto_memzero(&chat_secret_key, sizeof(chat_secret_key));

    if (founder) {
        memcpy(secret_key, seed, EXT_KEY_SEED_SIZE);
    }

    crypto_memzero(seed, sizeof(seed));
    return founder;
}

bool gc_disconnect_from_group(const GC_Session *c, GC_Chat *chat)
{
    if (c == nullptr || chat == nullptr) {
        return false;
    }

    const bool was_connected = group_can_handle_packets(chat);
    chat->connection_state = CS_DISCONNECTED;

    if (was_connected && !send_gc_broadcast_message(chat, nullptr, 0, GM_PEER_EXIT)) {
        LOGGER_DEBUG(chat->log, "Failed to broadcast group exit packet");
    }

    for (uint32_t i = 1; i < chat->num_peers; ++i) {
        GC_Connection *gconn = get_gc_connection(chat, i);
        assert(gconn != nullptr);

        gcc_mark_for_deletion(gconn, chat->tcp_conn, GC_EXIT_TYPE_SELF_DISCONNECTED, nullptr, 0);
    }

    // We don't want to find any peers now.
    kill_group_friend_connection(c, chat);

    // Close relay sockets so their EV_READ watches don't busy-loop waiting iterations while
    // do_gc skips do_gc_tcp for CS_DISCONNECTED. gc_rejoin_group recreates chat->tcp_conn.
    // Defer freeing while do_tcp_connections is polling this instance.
    if (chat->tcp_conn != nullptr) {
        if (chat->tcp_conn != chat->polling_tcp_conn) {
            kill_tcp_connections(chat->tcp_conn);
        }

        chat->tcp_conn = nullptr;
    }

    return true;
}

/** @brief Return true if we're connected to at least one other peer. */
static bool group_has_peers(const GC_Chat *_Nonnull chat)
{
    return get_gc_confirmed_numpeers(chat) > 1;
}

bool gc_needs_invite(const GC_Session *c, const uint8_t chat_id[CHAT_ID_SIZE])
{
    const GC_Chat *chat = gc_get_group_by_public_key(c, chat_id);

    return chat == nullptr || !group_has_peers(chat);
}

int gc_invite_friend(const GC_Session *c, GC_Chat *chat, int32_t friend_number,
                     gc_send_group_invite_packet_cb *callback)
{
    if (!friend_is_valid(c->messenger, friend_number)) {
        return -1;
    }

    const uint16_t group_name_length = chat->shared_state.group_name_len;

    assert(group_name_length <= MAX_GC_GROUP_NAME_SIZE);

    uint8_t *packet = (uint8_t *)mem_balloc(chat->mem, 2 + CHAT_ID_SIZE + ENC_PUBLIC_KEY_SIZE + group_name_length);

    if (packet == nullptr) {
        return -1;
    }

    packet[0] = GP_FRIEND_INVITE;
    packet[1] = GROUP_INVITE;

    memcpy(packet + 2, get_chat_id(&chat->chat_public_key), CHAT_ID_SIZE);
    uint16_t length = 2 + CHAT_ID_SIZE;

    memcpy(packet + length, chat->self_public_key.enc, ENC_PUBLIC_KEY_SIZE);
    length += ENC_PUBLIC_KEY_SIZE;

    memcpy(packet + length, chat->shared_state.group_name, group_name_length);
    length += group_name_length;

    assert(length <= MAX_GC_PACKET_SIZE);

    if (!callback(c->messenger, friend_number, packet, length)) {
        mem_delete(chat->mem, packet);
        return -2;
    }

    mem_delete(chat->mem, packet);

    if (chat->saved_invites[chat->saved_invites_index] != -1) {
        LOGGER_WARNING(chat->log, "Overwriting pending group invite for friend %d due to buffer overflow",
                       chat->saved_invites[chat->saved_invites_index]);
    }

    chat->saved_invites[chat->saved_invites_index] = friend_number;
    chat->saved_invites_index = (chat->saved_invites_index + 1) % MAX_GC_SAVED_INVITES;

    return 0;
}

/** @brief Sends an invite accepted packet to `friend_number`.
 *
 * Return 0 on success.
 * Return -1 if `friend_number` does not designate a valid friend.
 * Return -2 if `chat `is null.
 * Return -3 if packet failed to send.
 */
static int send_gc_invite_accepted_packet(const Messenger *_Nonnull m, const GC_Chat *_Nonnull chat, uint32_t friend_number)
{
    if (!friend_is_valid(m, friend_number)) {
        return -1;
    }

    if (chat == nullptr) {
        return -2;
    }

    uint8_t packet[1 + 1 + CHAT_ID_SIZE + ENC_PUBLIC_KEY_SIZE];
    packet[0] = GP_FRIEND_INVITE;
    packet[1] = GROUP_INVITE_ACCEPTED;

    memcpy(packet + 2, get_chat_id(&chat->chat_public_key), CHAT_ID_SIZE);
    uint16_t length = 2 + CHAT_ID_SIZE;

    memcpy(packet + length, chat->self_public_key.enc, ENC_PUBLIC_KEY_SIZE);
    length += ENC_PUBLIC_KEY_SIZE;

    if (!send_group_invite_packet(m, friend_number, packet, length)) {
        LOGGER_ERROR(chat->log, "Failed to send group invite packet.");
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
static bool send_gc_invite_confirmed_packet(const Messenger *_Nonnull m, const GC_Chat *_Nonnull chat, uint32_t friend_number, const uint8_t *_Nonnull data, uint16_t length)
{
    if (!friend_is_valid(m, friend_number)) {
        return false;
    }

    if (chat == nullptr) {
        return false;
    }

    if (length > MAX_GC_PACKET_SIZE) {
        return false;
    }

    const uint16_t packet_length = 2 + length;
    uint8_t *packet = (uint8_t *)mem_balloc(chat->mem, packet_length);

    if (packet == nullptr) {
        return false;
    }

    packet[0] = GP_FRIEND_INVITE;
    packet[1] = GROUP_INVITE_CONFIRMATION;

    memcpy(packet + 2, data, length);

    if (!send_group_invite_packet(m, friend_number, packet, packet_length)) {
        mem_delete(chat->mem, packet);
        return false;
    }

    mem_delete(chat->mem, packet);

    return true;
}

/** @brief Adds `num_nodes` tcp relays from `tcp_relays` to tcp relays list associated with `gconn`
 *
 * Returns the number of relays successfully added.
 */
static uint32_t add_gc_tcp_relays(const GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn, const Node_format *_Nonnull tcp_relays, size_t num_nodes)
{
    if (chat->tcp_conn == nullptr) {
        return 0;
    }

    uint32_t relays_added = 0;

    for (size_t i = 0; i < num_nodes; ++i) {
        const int add_tcp_result = add_tcp_relay_connection(chat->tcp_conn,
                                   gconn->tcp_connection_num, &tcp_relays[i].ip_port,
                                   tcp_relays[i].public_key);

        if (add_tcp_result == 0) {
            if (gcc_save_tcp_relay(chat->rng, gconn, &tcp_relays[i]) == 0) {
                ++relays_added;
            }
        }
    }

    return relays_added;
}

static bool copy_friend_ip_port_to_gconn(const Messenger *m, int friend_number, GC_Connection *gconn)
{
    if (!friend_is_valid(m, friend_number)) {
        return false;
    }

    const Friend *f = &m->friends[friend_number];
    const int friend_connection_id = f->friendcon_id;
    const Friend_Conn *connection = get_conn(m->fr_c, friend_connection_id);

    if (connection == nullptr) {
        return false;
    }

    const IP_Port *friend_ip_port = friend_conn_get_dht_ip_port(connection);

    if (!ipport_isset(friend_ip_port)) {
        return false;
    }

    gcc_set_ip_port(gconn, friend_ip_port);

    return true;
}

/** @brief Starts a handshake with `gconn` using the connection info of friend `friend_number`.
 *
 * Uses the IP/port of the friend and the TCP relays in `tcp_relays`.
 *
 * @retval false if neither is available.
 */
static bool connect_through_friend(const Messenger *_Nonnull m, const GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn,
                                   int friend_number, const Node_format *_Nonnull tcp_relays, int num_nodes)
{
    const bool has_ip_port = (!gconn->handshaked && copy_friend_ip_port_to_gconn(m, friend_number, gconn))
                             || gcc_ip_port_is_set(gconn);
    gconn->friend_number = friend_number;

    uint32_t tcp_relays_added = 0;

    if (num_nodes > 0) {
        tcp_relays_added = add_gc_tcp_relays(chat, gconn, tcp_relays, num_nodes);
    }

    if (tcp_relays_added == 0 && !has_ip_port) {
        LOGGER_ERROR(chat->log, "Got invalid connection info from peer");
        return false;
    }

    gconn->pending_handshake_type = HS_INVITE_REQUEST;

    return true;
}

static bool setup_invite_confirmed_connection(const GC_Session *_Nonnull c, GC_Chat *_Nonnull chat,
        GC_Connection *_Nonnull gconn, int friend_number, const uint8_t *_Nonnull data, uint16_t length)
{
    Node_format tcp_relays[GCC_MAX_TCP_SHARED_RELAYS];
    const int num_nodes = unpack_nodes(tcp_relays, GCC_MAX_TCP_SHARED_RELAYS,
                                       nullptr, data + ENC_PUBLIC_KEY_SIZE + CHAT_ID_SIZE,
                                       length - GC_JOIN_DATA_LENGTH, true);

    if (num_nodes <= 0) {
        LOGGER_WARNING(chat->log, "Invite confirm packet did not contain any TCP relays");
    }

    if (!connect_through_friend(c->messenger, chat, gconn, friend_number, tcp_relays, num_nodes)) {
        return false;
    }

    // If this doesn't work, we try again later.
    add_gc_saved_peers(chat, gconn);

    return true;
}

int handle_gc_invite_confirmed_packet(const GC_Session *c, int friend_number, const uint8_t *data, uint16_t length)
{
    if (length < GC_JOIN_DATA_LENGTH) {
        return -1;
    }

    if (!friend_is_valid(c->messenger, friend_number)) {
        return -4;
    }

    uint8_t chat_id[CHAT_ID_SIZE];
    uint8_t invite_chat_pk[ENC_PUBLIC_KEY_SIZE];

    memcpy(chat_id, data, CHAT_ID_SIZE);
    memcpy(invite_chat_pk, data + CHAT_ID_SIZE, ENC_PUBLIC_KEY_SIZE);

    GC_Chat *chat = gc_get_group_by_public_key(c, chat_id);

    if (chat == nullptr || !group_can_handle_packets(chat)) {
        return -2;
    }

    const int peer_number = get_peer_number_of_enc_pk(chat, invite_chat_pk, false);

    if (peer_number == -1 && chat->inviter == friend_number) {
        chat->inviter = -1;

        // They timed out before they answered.
        const int added = peer_add(chat, nullptr, invite_chat_pk);
        GC_Connection *gconn = get_gc_connection(chat, added);

        if (gconn == nullptr) {
            return -3;
        }

        if (!setup_invite_confirmed_connection(c, chat, gconn, friend_number, data, length)) {
            peer_delete(c, chat, added, nullptr);
            return -5;
        }

        return 0;
    }

    if (chat->inviter == friend_number) {
        chat->inviter = -1;
    }

    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return -3;
    }

    if (!setup_invite_confirmed_connection(c, chat, gconn, friend_number, data, length)) {
        return -5;
    }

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

bool handle_gc_invite_accepted_packet(const GC_Session *c, int friend_number, const uint8_t *data, uint16_t length)
{
    if (length < GC_JOIN_DATA_LENGTH) {
        return false;
    }

    const Messenger *m = c->messenger;

    const uint8_t *chat_id = data;

    GC_Chat *chat = gc_get_group_by_public_key(c, chat_id);

    if (chat == nullptr || !group_can_handle_packets(chat)) {
        return false;
    }

    if (!friend_was_invited(m, chat, friend_number)) {
        LOGGER_WARNING(chat->log, "Group invite acceptance from friend %d rejected (not invited or invite buffer overflowed)",
                       friend_number);
        return false;
    }

    const uint8_t *invite_chat_pk = data + CHAT_ID_SIZE;

    const int peer_number = peer_add(chat, nullptr, invite_chat_pk);

    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return false;
    }

    Node_format tcp_relays[GCC_MAX_TCP_SHARED_RELAYS];
    const uint32_t num_tcp_relays = tcp_copy_connected_relays(nc_get_tcp_c(m->net_crypto), tcp_relays, GCC_MAX_TCP_SHARED_RELAYS);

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
    uint8_t out_data[GC_JOIN_DATA_LENGTH + (GCC_MAX_TCP_SHARED_RELAYS * PACKED_NODE_SIZE_IP6)];

    memcpy(out_data, chat_id, CHAT_ID_SIZE);
    memcpy(out_data + CHAT_ID_SIZE, chat->self_public_key.enc, ENC_PUBLIC_KEY_SIZE);

    if (num_tcp_relays > 0) {
        const uint32_t tcp_relays_added = add_gc_tcp_relays(chat, gconn, tcp_relays, num_tcp_relays);

        if (tcp_relays_added == 0 && !has_ip_port) {
            LOGGER_ERROR(chat->log, "Got invalid connection info from peer");
            return true;
        }

        const int nodes_len = pack_nodes(chat->log, out_data + len, sizeof(out_data) - len, tcp_relays,
                                         (uint16_t)num_tcp_relays);

        if (nodes_len <= 0 && !has_ip_port) {
            return true;
        }

        len += nodes_len;
    }

    return send_gc_invite_confirmed_packet(m, chat, friend_number, out_data, len);
}

/** @brief Add the friend who invited us as a peer.
 *
 * @retval true on success.
 */
static bool add_inviter(GC_Chat *_Nonnull chat, int32_t friend_number, const uint8_t invite_chat_pk[_Nonnull ENC_PUBLIC_KEY_SIZE])
{
    const int peer_number = peer_add(chat, nullptr, invite_chat_pk);

    if (peer_number < 0) {
        return false;
    }

    GC_Connection *gconn = get_gc_connection(chat, peer_number);
    assert(gconn != nullptr);

    // Remember the friend so do_handshakes can get their IP address before they answer.
    gconn->friend_number = friend_number;
    chat->inviter = friend_number;
    chat->join_type = HJ_PRIVATE;

    return true;
}

/** @brief Sends a group probe response with our public key and TCP relays to friend `friend_number`. */
static void send_gc_probe_response(const Messenger *_Nonnull m, const GC_Chat *_Nonnull chat, int friend_number)
{
    uint8_t packet[2 + GC_JOIN_DATA_LENGTH + (GCC_MAX_TCP_SHARED_RELAYS * PACKED_NODE_SIZE_IP6)];
    packet[0] = GP_FRIEND_INVITE;
    packet[1] = GROUP_PROBE_RESPONSE;
    uint16_t length = 2;

    memcpy(packet + length, get_chat_id(&chat->chat_public_key), CHAT_ID_SIZE);
    length += CHAT_ID_SIZE;
    memcpy(packet + length, chat->self_public_key.enc, ENC_PUBLIC_KEY_SIZE);
    length += ENC_PUBLIC_KEY_SIZE;

    Node_format tcp_relays[GCC_MAX_TCP_SHARED_RELAYS];
    const uint32_t num_tcp_relays = tcp_copy_connected_relays(nc_get_tcp_c(m->net_crypto), tcp_relays, GCC_MAX_TCP_SHARED_RELAYS);

    if (num_tcp_relays > 0) {
        const int nodes_len = pack_nodes(chat->log, packet + length, sizeof(packet) - length, tcp_relays,
                                         (uint16_t)num_tcp_relays);

        if (nodes_len > 0) {
            length += nodes_len;
        }
    }

    if (!send_group_invite_packet(m, friend_number, packet, length)) {
        LOGGER_WARNING(chat->log, "Failed to send group probe response");
    }
}

/** @brief Returns true if `prober_sig_pk` / `prober_enc_pk` is a known member of `chat`. */
static bool is_known_group_member(const GC_Chat *_Nonnull chat,
                                  const uint8_t prober_sig_pk[_Nonnull SIG_PUBLIC_KEY_SIZE],
                                  const uint8_t prober_enc_pk[_Nonnull ENC_PUBLIC_KEY_SIZE])
{
    if (pk_equal(prober_enc_pk, chat->self_public_key.enc)
            || pk_equal(prober_sig_pk, chat->self_public_key.sig)) {
        return false;
    }

    const int peer_num = get_peer_number_of_enc_pk(chat, prober_enc_pk, true);

    if (peer_num > 0) {
        const GC_Peer *peer = get_gc_peer(chat, peer_num);

        if (peer != nullptr) {
            if (peer->ignore) {
                return false;
            }

            if (peer->gconn.confirmed) {
                return true;
            }
        }
    }

    if (pk_equal(prober_sig_pk, chat->shared_state.founder_public_key.sig)
            || mod_list_verify_sig_pk(&chat->moderation, prober_sig_pk)) {
        return true;
    }

    const int saved_idx = saved_peer_index(chat, prober_enc_pk);

    if (saved_idx >= 0 && saved_peer_is_valid(&chat->saved_peers[saved_idx])) {
        return true;
    }

    for (size_t i = 0; i < MAX_GC_SAVED_TIMEOUTS; ++i) {
        const GC_TimedOutPeer *timeout = &chat->timeout_list[i];

        if (timeout->last_seen != 0 && pk_equal(timeout->addr.public_key, prober_enc_pk)) {
            return true;
        }
    }

    return false;
}

void handle_gc_probe_packet(const GC_Session *c, int friend_number, const uint8_t data[], uint16_t length)
{
    if (length < GC_PROBE_DATA_SIZE) {
        return;
    }

    const uint8_t *nonce = data;
    const uint8_t *hash = nonce + GC_PROBE_NONCE_SIZE;
    const uint8_t *masked_auth = hash + CRYPTO_SHA256_SIZE;

    const uint8_t *self_real_pk = nc_get_self_public_key(c->messenger->net_crypto);

    for (uint32_t i = 0; i < c->num_chats; ++i) {
        const GC_Chat *chat = &c->chats[i];

        // We can't accept new peers without the group settings, or while leaving/disconnected.
        if (!group_can_handle_packets(chat) || chat->shared_state.version == 0) {
            continue;
        }

        const uint8_t *chat_id = get_chat_id(&chat->chat_public_key);
        uint8_t chat_hash[CRYPTO_SHA256_SIZE];
        make_gc_probe_hash(chat_hash, chat_id, nonce);

        if (!crypto_sha256_eq(chat_hash, hash)) {
            continue;
        }

        uint8_t auth[GC_PROBE_AUTH_SIZE];
        memcpy(auth, masked_auth, sizeof(auth));
        mask_gc_probe_payload(auth, chat_id, nonce);

        const uint8_t *prober_sig_pk = auth;
        const uint8_t *signature = auth + SIG_PUBLIC_KEY_SIZE;

        uint8_t prober_enc_pk[ENC_PUBLIC_KEY_SIZE];

        if (crypto_sign_ed25519_pk_to_curve25519(prober_enc_pk, prober_sig_pk) != 0) {
            continue;
        }

        if (!is_known_group_member(chat, prober_sig_pk, prober_enc_pk)) {
            continue;
        }

        uint8_t sign_data[GC_PROBE_SIGN_DATA_SIZE];
        make_gc_probe_sign_data(sign_data, chat_id, nonce, self_real_pk);

        if (!crypto_signature_verify(signature, sign_data, sizeof(sign_data), prober_sig_pk)) {
            continue;
        }

        send_gc_probe_response(c->messenger, chat, friend_number);
    }
}

bool handle_gc_probe_response_packet(const GC_Session *c, int friend_number, const uint8_t data[], uint16_t length)
{
    if (length < GC_JOIN_DATA_LENGTH || !friend_is_valid(c->messenger, friend_number)) {
        return false;
    }

    const uint8_t *chat_id = data;
    const uint8_t *peer_pk = data + CHAT_ID_SIZE;

    GC_Chat *chat = gc_get_group_by_public_key(c, chat_id);

    if (chat == nullptr || !group_can_handle_packets(chat)) {
        return false;
    }

    // A probe is sent on each attempt to load peers. Responses are accepted until the next attempt,
    // and only while we still need peers or have an unconfirmed password.
    if (chat->last_time_peers_loaded == 0
            || mono_time_is_timeout(chat->mono_time, chat->last_time_peers_loaded, LOAD_PEERS_TIMEOUT)
            || (get_gc_confirmed_numpeers(chat) > 1 && !has_unconfirmed_password(chat))) {
        return false;
    }

    if (memcmp(peer_pk, chat->self_public_key.enc, ENC_PUBLIC_KEY_SIZE) == 0) {
        return false;
    }

    // A friend can only have one identity in the group; reject extra peer keys from the same friend.
    for (uint32_t i = 1; i < chat->num_peers; ++i) {
        const GC_Connection *other = get_gc_connection(chat, i);

        if (other != nullptr && !other->pending_delete && other->friend_number == friend_number
                && !pk_equal(other->addr.public_key.enc, peer_pk)) {
            return false;
        }
    }

    int peer_number = get_peer_number_of_enc_pk(chat, peer_pk, false);
    const bool is_new_peer = peer_number < 0;

    if (!is_new_peer) {
        const GC_Connection *existing = get_gc_connection(chat, peer_number);

        if (existing == nullptr) {
            return false;
        }

        if (existing->handshaked) {
            return true;
        }

        if (existing->friend_number != -1 && existing->friend_number != friend_number) {
            return false;
        }
    } else {
        peer_number = peer_add(chat, nullptr, peer_pk);
    }

    GC_Connection *gconn = get_gc_connection(chat, peer_number);

    if (gconn == nullptr) {
        return false;
    }

    Node_format tcp_relays[GCC_MAX_TCP_SHARED_RELAYS];
    const int num_nodes = unpack_nodes(tcp_relays, GCC_MAX_TCP_SHARED_RELAYS, nullptr, data + GC_JOIN_DATA_LENGTH,
                                       length - GC_JOIN_DATA_LENGTH, true);

    if (!connect_through_friend(c->messenger, chat, gconn, friend_number, tcp_relays, num_nodes)) {
        if (is_new_peer) {
            gcc_mark_for_deletion(gconn, chat->tcp_conn, GC_EXIT_TYPE_DISCONNECTED, nullptr, 0);
        }

        return false;
    }

    return true;
}

/** @brief Accept an invite to a group that we're in, but not connected to.
 *
 * @return the same as `gc_accept_invite`.
 */
static int accept_invite_again(GC_Session *_Nonnull c, GC_Chat *_Nonnull chat, int32_t friend_number, const uint8_t invite_chat_pk[_Nonnull ENC_PUBLIC_KEY_SIZE],
                               const uint8_t *_Nullable passwd, uint16_t passwd_len)
{
    if (send_gc_invite_accepted_packet(c->messenger, chat, friend_number) != 0) {
        return -7;
    }

    if (gc_rejoin_group(c, chat, passwd, passwd_len) != 0) {
        return -2;
    }

    // We may still have the inviter from the last time we tried.
    for (uint32_t i = chat->num_peers; i > 1; --i) {
        peer_delete(c, chat, i - 1, nullptr);
    }

    return add_inviter(chat, friend_number, invite_chat_pk) ? chat->group_number : -2;
}

int gc_accept_invite(GC_Session *c, int32_t friend_number, const uint8_t *data, uint16_t length, const uint8_t *nick,
                     size_t nick_length, const uint8_t *passwd, uint16_t passwd_len)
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

    if (!friend_is_valid(c->messenger, friend_number)) {
        return -6;
    }

    const uint8_t *chat_id = data;
    const uint8_t *invite_chat_pk = data + CHAT_ID_SIZE;

    // Another invite to a group we're in doesn't make a second copy of it.
    GC_Chat *existing_group = gc_get_group_by_public_key(c, chat_id);

    if (existing_group != nullptr) {
        return group_has_peers(existing_group)
               ? existing_group->group_number
               : accept_invite_again(c, existing_group, friend_number, invite_chat_pk, passwd, passwd_len);
    }

    delete_left_group(c, chat_id);

    // Don't announce the group in the DHT before we know that it's public.
    const int group_number = create_new_group(c->messenger->mem, c, nick, nick_length, false, GI_PRIVATE, nullptr);

    if (group_number == -1) {
        return -2;
    }

    GC_Chat *chat = gc_get_group(c, group_number);

    if (chat == nullptr) {
        return -2;
    }

    if (!expand_chat_id(&chat->chat_public_key, chat_id)) {
        group_delete(c, chat);
        return -2;
    }

    if (passwd != nullptr && passwd_len > 0) {
        if (!set_gc_password_local(chat, passwd, passwd_len)) {
            group_delete(c, chat);
            return -5;
        }
    }

    if (!add_inviter(chat, friend_number, invite_chat_pk)) {
        group_delete(c, chat);
        return -2;
    }

    if (send_gc_invite_accepted_packet(c->messenger, chat, friend_number) != 0) {
        group_delete(c, chat);
        return -7;
    }

    return group_number;
}

static bool gc_handle_announce_response_callback(Onion_Client *_Nonnull onion_c, uint32_t sendback_num, const uint8_t *_Nonnull data,
        size_t data_length, void *_Nullable user_data);
GC_Session *new_dht_groupchats(Messenger *m)
{
    if (m == nullptr) {
        return nullptr;
    }

    GC_Session *c = (GC_Session *)mem_alloc(m->mem, sizeof(GC_Session));

    if (c == nullptr) {
        return nullptr;
    }

    c->messenger = m;
    c->announces_list = m->group_announce;
    c->tcp_np = m->tcp_np;

    networking_registerhandler(m->net, NET_PACKET_GC_LOSSLESS, &handle_gc_udp_packet, m);
    networking_registerhandler(m->net, NET_PACKET_GC_LOSSY, &handle_gc_udp_packet, m);
    networking_registerhandler(m->net, NET_PACKET_GC_HANDSHAKE, &handle_gc_udp_packet, m);
    onion_group_announce_register(m->onion_c, gc_handle_announce_response_callback, c);

    return c;
}

static void group_cleanup(const GC_Session *c, GC_Chat *chat)
{
    kill_group_friend_connection(c, chat);

    mod_list_cleanup(&chat->moderation);
    sanctions_list_cleanup(&chat->moderation);

    if (chat->tcp_conn != nullptr) {
        if (chat->tcp_conn != chat->polling_tcp_conn) {
            kill_tcp_connections(chat->tcp_conn);
        }

        chat->tcp_conn = nullptr;
    }

    gcc_cleanup(chat);

    if (chat->peers != nullptr) {
        mem_delete(chat->mem, chat->peers);
        chat->peers = nullptr;
        chat->num_peers = 0;
    }

    crypto_memzero(chat->shared_state.password, sizeof(chat->shared_state.password));
    crypto_memzero(chat->signed_state.password, sizeof(chat->signed_state.password));
}

/** Frees the secret keys of the groupchat list entries from `first` on, which are about to be removed. */
static void free_group_secrets(const GC_Session *_Nonnull c, uint32_t first)
{
    for (uint32_t i = first; i < c->num_chats; ++i) {
        mem_delete(c->messenger->secure_mem, c->chats[i].secrets);
    }
}

/** Deletes chat from group chat array and cleans up. */
static void group_delete(GC_Session *c, GC_Chat *chat)
{
    if (c == nullptr || chat == nullptr) {
        if (chat != nullptr) {
            LOGGER_ERROR(chat->log, "Null pointer");
        }

        return;
    }

    group_cleanup(c, chat);

    // The entry keeps its secret key memory for the next group that uses it.
    GC_Chat_Secrets *const secrets = chat->secrets;
    crypto_memzero(secrets, sizeof(GC_Chat_Secrets));
    *chat = empty_gc_chat;
    chat->secrets = secrets;
    clear_saved_invites(chat);

    uint32_t i;

    for (i = c->num_chats; i > 0; --i) {
        if (c->chats[i - 1].connection_state != CS_NONE) {
            break;
        }
    }

    if (c->num_chats != i) {
        free_group_secrets(c, i);
        c->num_chats = i;

        if (!realloc_groupchats(c->messenger->mem, c, c->num_chats)) {
            LOGGER_ERROR(c->messenger->log, "Failed to reallocate groupchats array");
        }
    }
}

int gc_group_exit(GC_Session *c, GC_Chat *chat, const uint8_t *message, uint16_t length)
{
    const int ret = group_can_handle_packets(chat) ? send_gc_self_exit(chat, message, length) : 0;

    // Peers see us quit when the exit message arrives. Keep the group until it's acked.
    chat->connection_state = CS_LEAVING;
    chat->exit_time = mono_time_get(chat->mono_time);

    return ret;
}

static int kill_group(GC_Session *_Nonnull c, GC_Chat *_Nonnull chat)
{
    const int ret = gc_group_exit(c, chat, nullptr, 0);
    group_delete(c, chat);
    return ret;
}

void kill_dht_groupchats(GC_Session *c)
{
    if (c == nullptr) {
        return;
    }

    for (uint32_t i = 0; i < c->num_chats; ++i) {
        GC_Chat *chat = &c->chats[i];

        if (chat->connection_state == CS_NONE) {
            continue;
        }

        if (kill_group(c, chat) != 0) {
            LOGGER_WARNING(c->messenger->log, "Failed to send group exit packet");
        }
    }

    networking_registerhandler(c->messenger->net, NET_PACKET_GC_LOSSY, nullptr, nullptr);
    networking_registerhandler(c->messenger->net, NET_PACKET_GC_LOSSLESS, nullptr, nullptr);
    networking_registerhandler(c->messenger->net, NET_PACKET_GC_HANDSHAKE, nullptr, nullptr);
    onion_group_announce_register(c->messenger->onion_c, nullptr, nullptr);

    free_group_secrets(c, 0);
    mem_delete(c->messenger->mem, c->chats);
    mem_delete(c->messenger->mem, c);
}

bool gc_group_is_valid(const GC_Chat *chat)
{
    return chat->connection_state != CS_NONE && chat->connection_state != CS_LEAVING;
}

/** Return true if `group_number` designates an active group in session `c`. */
static bool group_number_valid(const GC_Session *c, int group_number)
{
    if (group_number < 0 || (uint32_t)group_number >= c->num_chats) {
        return false;
    }

    if (c->chats == nullptr) {
        return false;
    }

    return gc_group_is_valid(&c->chats[group_number]);
}

uint32_t gc_count_groups(const GC_Session *c)
{
    uint32_t count = 0;

    for (uint32_t i = 0; i < c->num_chats; ++i) {
        const GC_Chat *chat = &c->chats[i];

        if (gc_group_is_valid(chat)) {
            ++count;
        }
    }

    return count;
}

uint32_t gc_get_group_list(const GC_Session *c, uint32_t *group_list, uint32_t group_list_size)
{
    uint32_t count = 0;

    for (uint32_t i = 0; i < c->num_chats && count < group_list_size; ++i) {
        if (gc_group_is_valid(&c->chats[i])) {
            group_list[count] = i;
            ++count;
        }
    }

    return count;
}

GC_Chat *gc_get_group(const GC_Session *c, int group_number)
{
    if (!group_number_valid(c, group_number)) {
        return nullptr;
    }

    return &c->chats[group_number];
}

int gc_group_number(uint32_t number)
{
    return number <= INT32_MAX ? (int)number : -1;
}

GC_Chat *gc_get_group_by_public_key(const GC_Session *c, const uint8_t *public_key)
{
    for (uint32_t i = 0; i < c->num_chats; ++i) {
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
static void create_gc_session_keypair(const Logger *log, const Random *rng, uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE], uint8_t secret_key[CRYPTO_SECRET_KEY_SIZE])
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
static bool create_new_chat_ext_keypair(GC_Chat *chat, const uint8_t seed[EXT_KEY_SEED_SIZE])
{
    return seed != nullptr
           ? create_extended_keypair_from_seed(&chat->self_public_key, &chat->secrets->self_secret_key, seed)
           : create_extended_keypair(&chat->self_public_key, &chat->secrets->self_secret_key, chat->rng);
}

/** @brief Handles a group announce onion response.
 *
 * Return true on success.
 */
static bool gc_handle_announce_response_callback(Onion_Client *onion_c, uint32_t sendback_num, const uint8_t *data,
        size_t data_length, void *user_data)
{
    const GC_Session *c = (GC_Session *)user_data;

    if (c == nullptr) {
        return false;
    }

    if (sendback_num == 0) {
        return false;
    }

    GC_Announce announces[GCA_MAX_SENT_ANNOUNCES];
    const uint8_t *gc_public_key = onion_friend_get_gc_public_key_num(onion_c, sendback_num - 1);
    GC_Chat *chat = gc_get_group_by_public_key(c, gc_public_key);

    if (chat == nullptr || !group_can_handle_packets(chat)) {
        return false;
    }

    const int gc_announces_count = gca_unpack_announces_list(chat->log, data, data_length,
                                   announces, GCA_MAX_SENT_ANNOUNCES);

    if (gc_announces_count == -1) {
        return false;
    }

    const int added_peers = gc_add_peers_from_announces(chat, announces, gc_announces_count);

    return added_peers >= 0;
}

/** @brief Adds TCP relays from `announce` to the TCP relays list for `gconn`.
 *
 * Returns the number of relays successfully added.
 */
static uint32_t add_gc_tcp_relays_from_announce(const GC_Chat *_Nonnull chat, GC_Connection *_Nonnull gconn, const GC_Announce *_Nonnull announce)
{
    if (chat->tcp_conn == nullptr) {
        return 0;
    }

    uint32_t added_relays = 0;

    for (uint8_t j = 0; j < announce->tcp_relays_count; ++j) {
        const int add_tcp_result = add_tcp_relay_connection(chat->tcp_conn, gconn->tcp_connection_num,
                                   &announce->tcp_relays[j].ip_port,
                                   announce->tcp_relays[j].public_key);

        if (add_tcp_result == -1) {
            continue;
        }

        if (gcc_save_tcp_relay(chat->rng, gconn, &announce->tcp_relays[j]) == -1) {
            continue;
        }

        if (added_relays == 0) {
            memcpy(gconn->oob_relay_pk, announce->tcp_relays[j].public_key, CRYPTO_PUBLIC_KEY_SIZE);
        }

        ++added_relays;
    }

    return added_relays;
}

int gc_add_peers_from_announces(GC_Chat *chat, const GC_Announce *announces, uint8_t gc_announces_count)
{
    if (chat == nullptr || announces == nullptr) {
        return -1;
    }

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
        const IP_Port *ip_port = ip_port_set ? &announce->ip_port : nullptr;
        const int peer_number = peer_add(chat, ip_port, announce->peer_public_key);

        GC_Connection *gconn = get_gc_connection(chat, peer_number);

        if (gconn == nullptr) {
            continue;
        }

        const uint32_t added_tcp_relays = add_gc_tcp_relays_from_announce(chat, gconn, announce);

        if (!ip_port_set && added_tcp_relays == 0) {
            LOGGER_ERROR(chat->log, "Got invalid announcement: %u relays, IPP set: %d",
                         added_tcp_relays, ip_port_set);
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

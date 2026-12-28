/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2014 Tox project.
 */

/**
 * Slightly better groupchats implementation.
 */
#include "group.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include "DHT.h"
#include "Messenger.h"
#include "attributes.h"
#include "ccompat.h"
#include "crypto_core.h"
#include "friend_connection.h"
#include "group_common.h"
#include "logger.h"
#include "mem.h"
#include "mono_time.h"
#include "net_crypto.h"
#include "network.h"
#include "sort.h"
#include "state.h"
#include "tox.h"
#include "tox_event_struct.h"
#include "util.h"

enum {
    /** Connection is to one of the closest DESIRED_CLOSEST peers */
    GROUPCHAT_CONNECTION_REASON_CLOSEST     = 1 << 0,

    /** Connection is to a peer we are introducing to the conference */
    GROUPCHAT_CONNECTION_REASON_INTRODUCING = 1 << 1,

    /** Connection is to a peer who is introducing us to the conference */
    GROUPCHAT_CONNECTION_REASON_INTRODUCER  = 1 << 2,
};

typedef enum Groupchat_Connection_Type {
    GROUPCHAT_CONNECTION_NONE,
    GROUPCHAT_CONNECTION_CONNECTING,
    GROUPCHAT_CONNECTION_ONLINE,
} Groupchat_Connection_Type;

typedef enum Groupchat_Status {
    GROUPCHAT_STATUS_NONE,
    GROUPCHAT_STATUS_VALID,
    GROUPCHAT_STATUS_CONNECTED,
} Groupchat_Status;

#define GROUP_ID_LENGTH CRYPTO_SYMMETRIC_KEY_SIZE

#define DESIRED_CLOSEST 4U
#define MAX_GROUP_CONNECTIONS 16U
#define MAX_LAST_MESSAGE_INFOS 8U
#define MAX_LOSSY_COUNT 256U

/** Maximum number of frozen peers to store; `group_set_max_frozen()` overrides. */
#define MAX_FROZEN_DEFAULT 128U

/** Any member can introduce peers, so we only keep this many. */
#define MAX_GROUP_PEERS 1024U

typedef struct Message_Info {
    uint32_t message_number;
    uint8_t  message_id;
} Message_Info;

typedef struct Group_Peer {
    uint8_t     real_pk[CRYPTO_PUBLIC_KEY_SIZE];
    uint8_t     temp_pk[CRYPTO_PUBLIC_KEY_SIZE];
    bool        temp_pk_updated;
    bool        is_friend;

    uint64_t    last_active;

    Message_Info
    last_message_infos[MAX_LAST_MESSAGE_INFOS]; /* received messages, strictly decreasing in message_number */
    uint8_t     num_last_message_infos;

    uint8_t     nick[MAX_NAME_LENGTH];
    uint8_t     nick_len;
    bool        nick_updated;

    uint16_t peer_number;

    uint8_t  recv_lossy[MAX_LOSSY_COUNT];
    uint16_t bottom_lossy_number;
    uint16_t top_lossy_number;

    int32_t  av_id;
} Group_Peer;

typedef struct Groupchat_Connection {
    uint8_t type; /* `GROUPCHAT_CONNECTION_*` */
    uint8_t reasons; /* bit field with flags `GROUPCHAT_CONNECTION_REASON_*` */
    int number;
    uint16_t group_number;
} Groupchat_Connection;

typedef struct Groupchat_Closest {
    /**
     * Whether this peer is active in the closest_peers array.
     */
    bool active;
    uint8_t real_pk[CRYPTO_PUBLIC_KEY_SIZE];
    uint8_t temp_pk[CRYPTO_PUBLIC_KEY_SIZE];
} Groupchat_Closest;

typedef struct Group_c {
    uint8_t status;

    bool need_send_name;
    bool title_fresh;

    Group_Peer *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(peers_cap) peers;
    uint32_t num_peers;
    uint32_t peers_cap;

    Group_Peer *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(frozen_cap) frozen;
    uint32_t num_frozen;
    uint32_t frozen_cap;

    uint32_t maxfrozen;

    Groupchat_Connection connections[MAX_GROUP_CONNECTIONS];

    uint8_t real_pk[CRYPTO_PUBLIC_KEY_SIZE];
    /** Peers must be unique. Always use `add_to_closest` to add one. */
    Groupchat_Closest closest_peers[DESIRED_CLOSEST];
    uint8_t changed;

    uint8_t type;
    uint8_t id[GROUP_ID_LENGTH];

    uint8_t title[MAX_NAME_LENGTH];
    uint8_t title_len;

    uint32_t message_number;
    uint16_t lossy_message_number;
    uint16_t peer_number;

    uint64_t last_sent_ping;

    uint32_t num_introducer_connections;

    int32_t av_id;

    peer_on_join_cb *_Nullable peer_on_join;
    peer_on_leave_cb *_Nullable peer_on_leave;
    group_on_delete_cb *_Nullable group_on_delete;
} Group_c;

struct Group_Chats {
    Group_c *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(chats_capacity) chats;
    uint16_t num_chats;
    /** How many conferences `chats` has room for. */
    uint16_t chats_capacity;
    /** Every slot below this one is in use, so the search for a free one starts here. */
    uint16_t first_free;

    lossy_packet_cb *_Nullable lossy_packethandlers[256];
};

static Group_Peer make_empty_group_peer(void)
{
    Group_Peer peer = {0};
    peer.av_id = -1;
    return peer;
}

/**
 * Packet type IDs as per the protocol specification.
 */
typedef enum Group_Message_Id {
    GROUP_MESSAGE_PING_ID        = 0,
    GROUP_MESSAGE_NEW_PEER_ID    = 16,
    GROUP_MESSAGE_KILL_PEER_ID   = 17,
    GROUP_MESSAGE_FREEZE_PEER_ID = 18,
    GROUP_MESSAGE_NAME_ID        = 48,
    GROUP_MESSAGE_TITLE_ID       = 49,
} Group_Message_Id;

#define GROUP_MESSAGE_NEW_PEER_LENGTH (sizeof(uint16_t) + CRYPTO_PUBLIC_KEY_SIZE * 2U)
#define GROUP_MESSAGE_KILL_PEER_LENGTH (sizeof(uint16_t))

#define MAX_GROUP_MESSAGE_DATA_LEN (MAX_CRYPTO_DATA_SIZE - (1U + MIN_MESSAGE_PACKET_LEN))

typedef enum Invite_Id {
    INVITE_ID             = 0,
    INVITE_ACCEPT_ID      = 1,
    INVITE_MEMBER_ID      = 2,
} Invite_Id;

#define INVITE_PACKET_SIZE (1U + sizeof(uint16_t) + 1U + GROUP_ID_LENGTH)
#define INVITE_ACCEPT_PACKET_SIZE (1U + sizeof(uint16_t) * 2U + 1U + GROUP_ID_LENGTH)
#define INVITE_MEMBER_PACKET_SIZE (1U + sizeof(uint16_t) * 2U + 1U + GROUP_ID_LENGTH + sizeof(uint16_t))

#define ONLINE_PACKET_DATA_SIZE (sizeof(uint16_t) + 1U + GROUP_ID_LENGTH)

typedef enum Peer_Id {
    PEER_INTRODUCED_ID  = 1,
    PEER_QUERY_ID       = 8,
    PEER_RESPONSE_ID    = 9,
    PEER_TITLE_ID       = 10,
} Peer_Id;

#define MIN_MESSAGE_PACKET_LEN (sizeof(uint16_t) * 2U + sizeof(uint32_t) + 1U)

static_assert(GROUP_ID_LENGTH == CRYPTO_PUBLIC_KEY_SIZE,
              "GROUP_ID_LENGTH should be equal to CRYPTO_PUBLIC_KEY_SIZE");
static_assert(TOX_CONFERENCE_ID_SIZE == GROUP_ID_LENGTH,
              "TOX_CONFERENCE_ID_SIZE should be equal to GROUP_ID_LENGTH");
static_assert(TOX_PUBLIC_KEY_SIZE == CRYPTO_PUBLIC_KEY_SIZE,
              "TOX_PUBLIC_KEY_SIZE should be equal to CRYPTO_PUBLIC_KEY_SIZE");

static Tox_Conference_Type groupchat_type_to_tox(uint8_t type)
{
    return type == GROUPCHAT_TYPE_AV ? TOX_CONFERENCE_TYPE_AV : TOX_CONFERENCE_TYPE_TEXT;
}

static void event_friend_public_key(const Messenger *_Nonnull m, uint32_t friend_number,
                                    uint8_t public_key[_Nonnull TOX_PUBLIC_KEY_SIZE])
{
    if (get_real_pk(m, m_friend_number(friend_number), public_key) == -1) {
        memzero(public_key, TOX_PUBLIC_KEY_SIZE);
    }
}

static void event_conference_id(const Group_Chats *_Nonnull g_c, uint32_t conference_number,
                                uint8_t id[_Nonnull TOX_CONFERENCE_ID_SIZE])
{
    if (!conference_get_id(g_c, conference_number, id)) {
        memzero(id, TOX_CONFERENCE_ID_SIZE);
    }
}

static void event_conference_peer_public_key(const Group_Chats *_Nonnull g_c, uint32_t conference_number,
        uint32_t peer_number, uint8_t public_key[_Nonnull TOX_PUBLIC_KEY_SIZE])
{
    if (group_peer_pubkey(g_c, conference_number, peer_number, public_key, false) != 0) {
        memzero(public_key, TOX_PUBLIC_KEY_SIZE);
    }
}

static bool group_id_eq(const uint8_t a[_Nonnull CRYPTO_PUBLIC_KEY_SIZE], const uint8_t b[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    return pk_equal(a, b);
}

static bool g_title_eq(const Group_c *_Nonnull g, const uint8_t *_Nonnull TOX_COUNTED_BY(title_len) title, uint8_t title_len)
{
    const uint8_t cur_len = g->title_len <= MAX_NAME_LENGTH ? g->title_len : MAX_NAME_LENGTH;
    return memeq(g->title, cur_len, title, title_len);
}

static bool g_peer_nick_eq(const Group_Peer *_Nonnull peer, const uint8_t *_Nonnull TOX_COUNTED_BY(nick_len) nick, uint8_t nick_len)
{
    const uint8_t cur_len = peer->nick_len <= MAX_NAME_LENGTH ? peer->nick_len : MAX_NAME_LENGTH;
    return memeq(peer->nick, cur_len, nick, nick_len);
}

static void reset_group_c_non_owned(Group_c *_Nonnull g)
{
    g->status = GROUPCHAT_STATUS_NONE;
    g->need_send_name = false;
    g->title_fresh = false;
    g->num_peers = 0;
    g->num_frozen = 0;
    g->maxfrozen = 0;

    for (uint32_t i = 0; i < MAX_GROUP_CONNECTIONS; ++i) {
        g->connections[i].type = GROUPCHAT_CONNECTION_NONE;
        g->connections[i].reasons = 0;
        g->connections[i].number = 0;
        g->connections[i].group_number = 0;
    }

    crypto_memzero(g->real_pk, sizeof(g->real_pk));

    for (uint32_t i = 0; i < DESIRED_CLOSEST; ++i) {
        g->closest_peers[i].active = false;
        crypto_memzero(g->closest_peers[i].real_pk, sizeof(g->closest_peers[i].real_pk));
        crypto_memzero(g->closest_peers[i].temp_pk, sizeof(g->closest_peers[i].temp_pk));
    }

    g->changed = 0;
    g->type = 0;
    crypto_memzero(g->id, sizeof(g->id));
    crypto_memzero(g->title, sizeof(g->title));
    g->title_len = 0;
    g->message_number = 0;
    g->lossy_message_number = 0;
    g->peer_number = 0;
    g->last_sent_ping = 0;
    g->num_introducer_connections = 0;
    g->av_id = -1;
    g->peer_on_join = nullptr;
    g->peer_on_leave = nullptr;
    g->group_on_delete = nullptr;
}

static void wipe_group_c(Group_c *TOX_EMPTIES _Nonnull g)
{
    reset_group_c_non_owned(g);

    Group_Peer *old_frozen = TOX_TAKE(g->frozen);
    TOX_SET(g->frozen, g->frozen_cap, nullptr, 0);
    free(old_frozen);

    Group_Peer *old_peers = TOX_TAKE(g->peers);
    TOX_SET(g->peers, g->peers_cap, nullptr, 0);
    free(old_peers);
}

static void move_group_c(Group_c *_Nonnull dst, Group_c *TOX_EMPTIES _Nonnull src)
{
    dst->status = src->status;
    dst->need_send_name = src->need_send_name;
    dst->title_fresh = src->title_fresh;
    dst->num_peers = src->num_peers;
    dst->num_frozen = src->num_frozen;
    dst->maxfrozen = src->maxfrozen;

    for (uint32_t i = 0; i < MAX_GROUP_CONNECTIONS; ++i) {
        dst->connections[i] = src->connections[i];
    }

    memcpy(dst->real_pk, src->real_pk, sizeof(dst->real_pk));

    for (uint32_t i = 0; i < DESIRED_CLOSEST; ++i) {
        dst->closest_peers[i] = src->closest_peers[i];
    }

    dst->changed = src->changed;
    dst->type = src->type;
    memcpy(dst->id, src->id, sizeof(dst->id));
    memcpy(dst->title, src->title, sizeof(dst->title));
    dst->title_len = src->title_len;
    dst->message_number = src->message_number;
    dst->lossy_message_number = src->lossy_message_number;
    dst->peer_number = src->peer_number;
    dst->last_sent_ping = src->last_sent_ping;
    dst->num_introducer_connections = src->num_introducer_connections;
    dst->av_id = src->av_id;
    dst->peer_on_join = src->peer_on_join;
    dst->peer_on_leave = src->peer_on_leave;
    dst->group_on_delete = src->group_on_delete;

    reset_group_c_non_owned(src);

    Group_Peer *src_peers = TOX_TAKE(src->peers);
    const uint32_t src_peers_cap = src->peers_cap;
    TOX_SET(src->peers, src->peers_cap, nullptr, 0);
    Group_Peer *old_dst_peers = TOX_TAKE(dst->peers);
    TOX_SET(dst->peers, dst->peers_cap, src_peers, src_peers_cap);
    free(old_dst_peers);

    Group_Peer *src_frozen = TOX_TAKE(src->frozen);
    const uint32_t src_frozen_cap = src->frozen_cap;
    TOX_SET(src->frozen, src->frozen_cap, nullptr, 0);
    Group_Peer *old_dst_frozen = TOX_TAKE(dst->frozen);
    TOX_SET(dst->frozen, dst->frozen_cap, src_frozen, src_frozen_cap);
    free(old_dst_frozen);
}

static bool realloc_peers(Group_c *_Nonnull g, uint32_t num)
{
    if (num == 0) {
        Group_Peer *old = TOX_TAKE(g->peers);
        TOX_SET(g->peers, g->peers_cap, nullptr, 0);
        free(old);
        return true;
    }

    Group_Peer *new_peers = (Group_Peer *)calloc(num, sizeof(Group_Peer));

    if (new_peers == nullptr) {
        return false;
    }

    if (g->peers != nullptr) {
        const uint32_t copy_n = min_u32(min_u32(g->num_peers, g->peers_cap), num);

        for (uint32_t i = 0; i < copy_n; ++i) {
            new_peers[i] = g->peers[i];
        }
    }

    Group_Peer *old = TOX_TAKE(g->peers);
    TOX_SET(g->peers, g->peers_cap, new_peers, num);
    free(old);
    return true;
}

static bool realloc_frozen(Group_c *_Nonnull g, uint32_t num)
{
    if (num == 0) {
        Group_Peer *old = TOX_TAKE(g->frozen);
        TOX_SET(g->frozen, g->frozen_cap, nullptr, 0);
        free(old);
        return true;
    }

    Group_Peer *new_frozen = (Group_Peer *)calloc(num, sizeof(Group_Peer));

    if (new_frozen == nullptr) {
        return false;
    }

    if (g->frozen != nullptr) {
        const uint32_t copy_n = min_u32(min_u32(g->num_frozen, g->frozen_cap), num);

        for (uint32_t i = 0; i < copy_n; ++i) {
            new_frozen[i] = g->frozen[i];
        }
    }

    Group_Peer *old = TOX_TAKE(g->frozen);
    TOX_SET(g->frozen, g->frozen_cap, new_frozen, num);
    free(old);
    return true;
}

/**
 * @retval false if the groupnumber is not valid.
 * @retval true if the groupnumber is valid.
 */
static bool is_groupnumber_valid(const Group_Chats *_Nonnull g_c, uint32_t groupnumber)
{
    return groupnumber < g_c->num_chats
           && groupnumber < g_c->chats_capacity
           && g_c->chats != nullptr
           && g_c->chats[groupnumber].status != GROUPCHAT_STATUS_NONE;
}

/** @brief Make room for one more conference.
 *
 * The array doubles when it's full, so adding conferences one at a time takes
 * linear time whatever the allocator does.
 *
 * @retval false if allocation fails.
 * @retval true if it succeeds.
 */
static bool grow_conferences(Group_Chats *_Nonnull g_c)
{
    if (g_c->num_chats < g_c->chats_capacity) {
        return true;
    }

    const uint32_t doubled = g_c->chats_capacity == 0 ? 1U : 2U * (uint32_t)g_c->chats_capacity;
    const uint16_t capacity = doubled > UINT16_MAX ? UINT16_MAX : (uint16_t)doubled;
    Group_c *newgroup_chats = (Group_c *)calloc(capacity, sizeof(Group_c));

    if (newgroup_chats == nullptr) {
        return false;
    }

    const uint16_t old_cap = g_c->chats_capacity;
    Group_c *old_chats = TOX_TAKE(g_c->chats);
    TOX_SET(g_c->chats, g_c->chats_capacity, newgroup_chats, capacity);

    if (old_chats != nullptr) {
        const uint16_t move_count = min_u16(old_cap, capacity);

        for (uint16_t i = 0; i < move_count; ++i) {
            move_group_c(&g_c->chats[i], &old_chats[i]);
        }

        for (uint16_t i = move_count; i < old_cap; ++i) {
            wipe_group_c(&old_chats[i]);
        }

        wipe_group_c(old_chats);
        free(old_chats);
    }

    return true;
}

static void setup_conference(Group_c *_Nonnull g)
{
    wipe_group_c(g);
    g->maxfrozen = MAX_FROZEN_DEFAULT;
    g->av_id = -1;
}

/** @brief Create a new empty groupchat connection.
 *
 * @retval -1 on failure.
 * @return groupnumber on success.
 */
static int32_t create_group_chat(Group_Chats *_Nonnull g_c)
{
    if (g_c->chats != nullptr) {
        const uint16_t limit = min_u16(g_c->num_chats, g_c->chats_capacity);

        for (uint16_t i = g_c->first_free; i < limit; ++i) {
            if (g_c->chats[i].status == GROUPCHAT_STATUS_NONE) {
                g_c->first_free = i;
                setup_conference(&g_c->chats[i]);
                return i;
            }
        }
    }

    g_c->first_free = g_c->num_chats;

    if (g_c->num_chats == UINT16_MAX) {
        return -1;
    }

    if (grow_conferences(g_c)) {
        if (g_c->chats == nullptr || g_c->num_chats >= g_c->chats_capacity) {
            return -1;
        }

        const uint16_t id = g_c->num_chats;
        ++g_c->num_chats;
        setup_conference(&g_c->chats[id]);
        return id;
    }

    return -1;
}

/** @brief Wipe a groupchat.
 *
 * @retval true on success.
 */
static bool wipe_group_chat(Group_Chats *_Nonnull g_c, uint32_t groupnumber)
{
    if (groupnumber >= g_c->num_chats || groupnumber >= g_c->chats_capacity || g_c->chats == nullptr) {
        return false;
    }

    wipe_group_c(&g_c->chats[groupnumber]);

    if (groupnumber < g_c->first_free) {
        g_c->first_free = (uint16_t)groupnumber;
    }

    uint16_t i = min_u16(g_c->num_chats, g_c->chats_capacity);

    for (; i != 0; --i) {
        if (g_c->chats[i - 1U].status != GROUPCHAT_STATUS_NONE) {
            break;
        }
    }

    g_c->num_chats = i;

    if (g_c->num_chats == 0) {
        const uint16_t old_cap = g_c->chats_capacity;
        Group_c *old_chats = TOX_TAKE(g_c->chats);
        TOX_SET(g_c->chats, g_c->chats_capacity, nullptr, 0);

        if (old_chats != nullptr) {
            for (uint16_t j = 0; j < old_cap; ++j) {
                wipe_group_c(&old_chats[j]);
            }

            wipe_group_c(old_chats);
            free(old_chats);
        }
    }

    return true;
}

static Group_c *_Nullable get_group_c(const Group_Chats *_Nonnull g_c, uint32_t groupnumber)
{
    if (!is_groupnumber_valid(g_c, groupnumber) || g_c->chats == nullptr || groupnumber >= g_c->chats_capacity) {
        return nullptr;
    }

    return &g_c->chats[groupnumber];
}

/**
 * check if peer with real_pk is in peer array.
 *
 * @return peer index if peer is in group.
 * @retval -1 if peer is not in group.
 *
 * TODO(irungentoo): make this more efficient.
 */
static int peer_in_group(const Group_c *_Nonnull g, const uint8_t real_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    if (g->peers == nullptr) {
        return -1;
    }

    const uint32_t limit = min_u32(g->num_peers, g->peers_cap);

    for (uint32_t i = 0; i < limit; ++i) {
        if (pk_equal(g->peers[i].real_pk, real_pk)) {
            return (int)i;
        }
    }

    return -1;
}

static int frozen_in_group(const Group_c *_Nonnull g, const uint8_t real_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    if (g->frozen == nullptr) {
        return -1;
    }

    const uint32_t limit = min_u32(g->num_frozen, g->frozen_cap);

    for (uint32_t i = 0; i < limit; ++i) {
        if (pk_equal(g->frozen[i].real_pk, real_pk)) {
            return (int)i;
        }
    }

    return -1;
}

/**
 * check if group with the given type and id is in group array.
 *
 * @return group number if peer is in list.
 * @retval -1 if group is not in list.
 *
 * TODO(irungentoo): make this more efficient and maybe use constant time comparisons?
 */
static int32_t get_group_num(const Group_Chats *_Nonnull g_c, const uint8_t type, const uint8_t id[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    if (g_c->chats == nullptr) {
        return -1;
    }

    const uint16_t limit = min_u16(g_c->num_chats, g_c->chats_capacity);

    for (uint16_t i = 0; i < limit; ++i) {
        if (g_c->chats[i].status != GROUPCHAT_STATUS_NONE
                && g_c->chats[i].type == type
                && group_id_eq(g_c->chats[i].id, id)) {
            return i;
        }
    }

    return -1;
}

int32_t conference_by_id(const Group_Chats *g_c, const uint8_t id[CRYPTO_PUBLIC_KEY_SIZE])
{
    if (g_c->chats == nullptr) {
        return -1;
    }

    const uint16_t limit = min_u16(g_c->num_chats, g_c->chats_capacity);

    for (uint16_t i = 0; i < limit; ++i) {
        if (g_c->chats[i].status != GROUPCHAT_STATUS_NONE && group_id_eq(g_c->chats[i].id, id)) {
            return i;
        }
    }

    return -1;
}

/**
 * check if peer with peer_number is in peer array.
 *
 * @return peer index if peer is in chat.
 * @retval -1 if peer is not in chat.
 *
 * TODO(irungentoo): make this more efficient.
 */
static int get_peer_index(const Group_c *_Nonnull g, uint16_t peer_number)
{
    if (g->peers == nullptr) {
        return -1;
    }

    const uint32_t limit = min_u32(g->num_peers, g->peers_cap);

    for (uint32_t i = 0; i < limit; ++i) {
        if (g->peers[i].peer_number == peer_number) {
            return (int)i;
        }
    }

    return -1;
}

static uint64_t calculate_comp_value(const uint8_t pk1[_Nonnull CRYPTO_PUBLIC_KEY_SIZE], const uint8_t pk2[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    uint64_t cmp1 = 0;
    uint64_t cmp2 = 0;

    for (size_t i = 0; i < sizeof(uint64_t); ++i) {
        cmp1 = (cmp1 << 8) + (uint64_t)pk1[i];
        cmp2 = (cmp2 << 8) + (uint64_t)pk2[i];
    }

    return cmp1 - cmp2;
}

typedef enum Groupchat_Closest_Change {
    GROUPCHAT_CLOSEST_CHANGE_NONE,
    GROUPCHAT_CLOSEST_CHANGE_ADDED,
    GROUPCHAT_CLOSEST_CHANGE_REMOVED,
} Groupchat_Closest_Change;

static bool pk_in_closest_peers(const Group_c *_Nonnull g, const uint8_t real_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    for (unsigned int i = 0; i < DESIRED_CLOSEST; ++i) {
        if (!g->closest_peers[i].active) {
            continue;
        }

        if (pk_equal(g->closest_peers[i].real_pk, real_pk)) {
            return true;
        }
    }

    return false;
}

/** @brief Get the distance to a peer in the direction of a slot.
 *
 * The first half of the slots is for peers with smaller keys. The second half is for larger ones.
 */
static uint64_t closest_distance(const Group_c *_Nonnull g, unsigned int slot, const uint8_t real_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    return slot < DESIRED_CLOSEST / 2U
           ? calculate_comp_value(g->real_pk, real_pk)
           : calculate_comp_value(real_pk, g->real_pk);
}

/** @brief Find a slot for a peer.
 *
 * @return a free slot, or the one with the furthest peer that is further away than this one.
 * @retval DESIRED_CLOSEST if all others are closer.
 */
static unsigned int closest_slot(const Group_c *_Nonnull g, const uint8_t real_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    unsigned int slot = DESIRED_CLOSEST;
    uint64_t max_distance = 0;

    for (unsigned int i = 0; i < DESIRED_CLOSEST; ++i) {
        if (!g->closest_peers[i].active) {
            return i;
        }

        const uint64_t distance = closest_distance(g, i, g->closest_peers[i].real_pk);

        if (distance > max_distance && distance > closest_distance(g, i, real_pk)) {
            slot = i;
            max_distance = distance;
        }
    }

    return slot;
}

static void add_to_closest(Group_c *_Nonnull g, const uint8_t real_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE], const uint8_t temp_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    if (pk_equal(g->real_pk, real_pk) || pk_in_closest_peers(g, real_pk)) {
        return;
    }

    Groupchat_Closest peer = {false, {0}, {0}};
    peer.active = true;
    memcpy(peer.real_pk, real_pk, CRYPTO_PUBLIC_KEY_SIZE);
    memcpy(peer.temp_pk, temp_pk, CRYPTO_PUBLIC_KEY_SIZE);

    // If we replace another peer, it may still fit into a slot for the other direction.
    while (peer.active) {
        const unsigned int slot = closest_slot(g, peer.real_pk);

        if (slot >= DESIRED_CLOSEST) {
            return;
        }

        const Groupchat_Closest old = g->closest_peers[slot];
        g->closest_peers[slot] = peer;
        peer = old;

        if (g->changed == GROUPCHAT_CLOSEST_CHANGE_NONE) {
            g->changed = GROUPCHAT_CLOSEST_CHANGE_ADDED;
        }
    }
}

static void remove_connection_reason(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                     Group_c *_Nonnull g, uint16_t i, uint8_t reason);

static void purge_closest(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                          uint32_t groupnumber)
{
    Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr || m->fr_c == nullptr) {
        return;
    }

    for (uint16_t i = 0; i < MAX_GROUP_CONNECTIONS; ++i) {
        if (g->connections[i].type == GROUPCHAT_CONNECTION_NONE) {
            continue;
        }

        if ((g->connections[i].reasons & GROUPCHAT_CONNECTION_REASON_CLOSEST) == 0) {
            continue;
        }

        uint8_t real_pk[CRYPTO_PUBLIC_KEY_SIZE] = {0};
        get_friendcon_public_keys(real_pk, nullptr, m->fr_c, g->connections[i].number);

        if (!pk_in_closest_peers(g, real_pk)) {
            remove_connection_reason(m, env, g, i, GROUPCHAT_CONNECTION_REASON_CLOSEST);
        }
    }
}

static bool send_packet_online(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                               int friendcon_id, uint16_t group_num, uint8_t type,
                               const uint8_t id[_Nonnull GROUP_ID_LENGTH]);

static int add_conn_to_groupchat(Messenger *_Nonnull m, int friendcon_id, Group_c *_Nonnull g, uint8_t reason, bool lock);

static void add_closest_connections(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                    uint32_t groupnumber)
{
    Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr || m->fr_c == nullptr || m->onion_c == nullptr
            || m->dht == nullptr || m->net_crypto == nullptr || m->net == nullptr) {
        return;
    }

    for (uint32_t i = 0; i < DESIRED_CLOSEST; ++i) {
        if (!g->closest_peers[i].active) {
            continue;
        }

        int friendcon_id = getfriend_conn_id_pk(m->fr_c, g->closest_peers[i].real_pk);

        bool fresh = false;

        if (friendcon_id == -1) {
            friendcon_id = new_friend_connection(m->fr_c, env->log, m->onion_c, g->closest_peers[i].real_pk);
            fresh = true;

            if (friendcon_id == -1) {
                continue;
            }

            set_dht_temp_pk(m->fr_c, env->log, env->mono_time, m->dht, m->net_crypto, m->onion_c, m->net,
                            friendcon_id, g->closest_peers[i].temp_pk);
        }

        const int connection_index = add_conn_to_groupchat(m, friendcon_id, g,
                                     GROUPCHAT_CONNECTION_REASON_CLOSEST, !fresh);

        if (connection_index == -1) {
            if (fresh) {
                kill_friend_connection(m->fr_c, env->log, env->mono_time, m->dht, m->net_crypto, m->onion_c, m->net,
                                       friendcon_id);
            }

            continue;
        }

        if ((uint32_t)connection_index < MAX_GROUP_CONNECTIONS
                && friend_con_connected(m->fr_c, friendcon_id) == FRIENDCONN_STATUS_CONNECTED
                && g->connections[connection_index].type == GROUPCHAT_CONNECTION_CONNECTING) {
            send_packet_online(m, env, friendcon_id, (uint16_t)groupnumber, g->type, g->id);
        }
    }
}

static bool connect_to_closest(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                               uint32_t groupnumber)
{
    Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return false;
    }

    if (g->changed == GROUPCHAT_CLOSEST_CHANGE_NONE) {
        return true;
    }

    if (g->changed == GROUPCHAT_CLOSEST_CHANGE_REMOVED && g->peers != nullptr) {
        const uint32_t limit = min_u32(g->num_peers, g->peers_cap);

        for (uint32_t i = 0; i < limit; ++i) {
            uint8_t real_pk[CRYPTO_PUBLIC_KEY_SIZE];
            uint8_t temp_pk[CRYPTO_PUBLIC_KEY_SIZE];
            pk_copy(real_pk, g->peers[i].real_pk);
            pk_copy(temp_pk, g->peers[i].temp_pk);
            add_to_closest(g, real_pk, temp_pk);
        }
    }

    purge_closest(g_c, m, env, groupnumber);

    add_closest_connections(g_c, m, env, groupnumber);

    g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return false;
    }

    g->changed = GROUPCHAT_CLOSEST_CHANGE_NONE;

    return true;
}

static int get_frozen_index(const Group_c *_Nonnull g, uint16_t peer_number)
{
    if (g->frozen == nullptr) {
        return -1;
    }

    const uint32_t limit = min_u32(g->num_frozen, g->frozen_cap);

    for (uint32_t i = 0; i < limit; ++i) {
        if (g->frozen[i].peer_number == peer_number) {
            return (int)i;
        }
    }

    return -1;
}

static bool delete_frozen(Group_c *_Nonnull g, uint32_t frozen_index)
{
    if (frozen_index >= g->num_frozen || g->frozen == nullptr || frozen_index >= g->frozen_cap) {
        return false;
    }

    --g->num_frozen;

    if (g->num_frozen == 0) {
        realloc_frozen(g, 0);
    } else {
        if (g->num_frozen != frozen_index && g->num_frozen < g->frozen_cap) {
            g->frozen[frozen_index] = g->frozen[g->num_frozen];
        }

        realloc_frozen(g, g->num_frozen);
    }

    return true;
}

/** @brief Update last_active timestamp on peer, and thaw the peer if it is frozen.
 *
 * @return peer index if peer is in the conference.
 * @retval -1 otherwise, and on error.
 */
static int note_peer_active(Group_Chats *_Nonnull g_c, const Messenger_Env *_Nonnull env,
                            Tox_Events_State *_Nullable events, uint32_t groupnumber, uint16_t peer_number)
{
    Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return -1;
    }

    const int peer_index = get_peer_index(g, peer_number);

    if (peer_index != -1 && g->peers != nullptr && (uint32_t)peer_index < g->peers_cap) {
        g->peers[peer_index].last_active = mono_time_get(env->mono_time);
        return peer_index;
    }

    const int frozen_index = get_frozen_index(g, peer_number);

    if (frozen_index == -1 || g->frozen == nullptr || (uint32_t)frozen_index >= g->frozen_cap) {
        return -1;
    }

    /* Now thaw the peer */

    if (g->num_peers >= (uint32_t)INT32_MAX) {
        return -1;
    }

    if (!realloc_peers(g, g->num_peers + 1U)) {
        return -1;
    }

    if (g->peers == nullptr || g->num_peers >= g->peers_cap) {
        return -1;
    }

    const uint32_t thawed_index = g->num_peers;

    g->peers[thawed_index] = g->frozen[frozen_index];
    g->peers[thawed_index].temp_pk_updated = false;
    g->peers[thawed_index].last_active = mono_time_get(env->mono_time);

    uint8_t real_pk[CRYPTO_PUBLIC_KEY_SIZE];
    uint8_t temp_pk[CRYPTO_PUBLIC_KEY_SIZE];
    pk_copy(real_pk, g->peers[thawed_index].real_pk);
    pk_copy(temp_pk, g->peers[thawed_index].temp_pk);
    add_to_closest(g, real_pk, temp_pk);

    ++g->num_peers;

    delete_frozen(g, (uint32_t)frozen_index);

    if (events != nullptr) {
        uint8_t conference_id[TOX_CONFERENCE_ID_SIZE];
        event_conference_id(g_c, groupnumber, conference_id);
        tox_events_handle_conference_peer_list_changed(groupnumber, conference_id, events);
    }

    if (g->peer_on_join != nullptr) {
        g->peer_on_join(g->av_id, groupnumber, thawed_index);
    }

    g->need_send_name = true;

    return (int)thawed_index;
}

static bool delpeer(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                    Tox_Events_State *_Nullable events, uint32_t groupnumber, int peer_index);

static void delete_any_peer_with_pk(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                    Tox_Events_State *_Nullable events, uint32_t groupnumber,
                                    const uint8_t real_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return;
    }

    const int peer_index = peer_in_group(g, real_pk);

    if (peer_index >= 0) {
        delpeer(g_c, m, env, events, groupnumber, peer_index);
    }

    g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return;
    }

    const int frozen_index = frozen_in_group(g, real_pk);

    if (frozen_index >= 0) {
        delete_frozen(g, (uint32_t)frozen_index);
    }
}

/** @brief Add a peer to the group chat, or update an existing peer.
 *
 * fresh indicates whether we should consider this information on the peer to
 * be current, and so should update temp_pk and consider the peer active.
 *
 * do_gc_callback indicates whether we want to trigger callbacks set by the client
 * via the public API. This should be set to false if this function is called
 * from outside of the `tox_iterate()` loop.
 *
 * @return peer_index if success or peer already in chat.
 * @retval -1 if error.
 */
static int addpeer(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                   Tox_Events_State *_Nullable events, uint32_t groupnumber,
                   const uint8_t real_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                   const uint8_t temp_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                   uint16_t peer_number, bool fresh, bool do_gc_callback)
{
    Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return -1;
    }

    const int peer_index = fresh
                           ? note_peer_active(g_c, env, events, groupnumber, peer_number)
                           : get_peer_index(g, peer_number);

    g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return -1;
    }

    if (peer_index != -1 && g->peers != nullptr && (uint32_t)peer_index < g->peers_cap) {
        if (!pk_equal(g->peers[peer_index].real_pk, real_pk)) {
            LOGGER_ERROR(env->log, "peer public key is incorrect for peer %u", peer_number);
            return -1;
        }

        if (fresh || !g->peers[peer_index].temp_pk_updated) {
            pk_copy(g->peers[peer_index].temp_pk, temp_pk);
            g->peers[peer_index].temp_pk_updated = true;
        }

        return peer_index;
    }

    if (!fresh) {
        const int frozen_index = get_frozen_index(g, peer_number);

        if (frozen_index != -1 && g->frozen != nullptr && (uint32_t)frozen_index < g->frozen_cap) {
            if (!pk_equal(g->frozen[frozen_index].real_pk, real_pk)) {
                return -1;
            }

            pk_copy(g->frozen[frozen_index].temp_pk, temp_pk);

            return -1;
        }
    }

    delete_any_peer_with_pk(g_c, m, env, events, groupnumber, real_pk);

    g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return -1;
    }

    if (g->num_peers >= MAX_GROUP_PEERS) {
        return -1;
    }

    if (!realloc_peers(g, g->num_peers + 1U)) {
        return -1;
    }

    if (g->peers == nullptr || g->num_peers >= g->peers_cap) {
        return -1;
    }

    const uint32_t new_index = g->num_peers;

    g->peers[new_index] = make_empty_group_peer();
    pk_copy(g->peers[new_index].real_pk, real_pk);
    pk_copy(g->peers[new_index].temp_pk, temp_pk);
    g->peers[new_index].temp_pk_updated = true;
    g->peers[new_index].peer_number = peer_number;
    g->peers[new_index].last_active = mono_time_get(env->mono_time);
    g->peers[new_index].is_friend = getfriend_id(m, real_pk) != -1;
    ++g->num_peers;

    add_to_closest(g, real_pk, temp_pk);

    if (do_gc_callback && events != nullptr) {
        uint8_t conference_id[TOX_CONFERENCE_ID_SIZE];
        event_conference_id(g_c, groupnumber, conference_id);
        tox_events_handle_conference_peer_list_changed(groupnumber, conference_id, events);
    }

    if (g->peer_on_join != nullptr) {
        g->peer_on_join(g->av_id, groupnumber, new_index);
    }

    return (int)new_index;
}

static void remove_connection(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Group_c *_Nonnull g, uint16_t i)
{
    if (i >= MAX_GROUP_CONNECTIONS) {
        return;
    }

    if ((g->connections[i].reasons & GROUPCHAT_CONNECTION_REASON_INTRODUCER) != 0) {
        --g->num_introducer_connections;
    }

    if (m->fr_c != nullptr && m->dht != nullptr && m->net_crypto != nullptr
            && m->onion_c != nullptr && m->net != nullptr) {
        kill_friend_connection(m->fr_c, env->log, env->mono_time, m->dht, m->net_crypto, m->onion_c, m->net,
                               g->connections[i].number);
    }

    g->connections[i].type = GROUPCHAT_CONNECTION_NONE;
}

static void remove_from_closest(Group_c *_Nonnull g, int peer_index)
{
    if (peer_index < 0 || g->peers == nullptr || (uint32_t)peer_index >= g->peers_cap) {
        return;
    }

    for (uint32_t i = 0; i < DESIRED_CLOSEST; ++i) {
        if (g->closest_peers[i].active
                && pk_equal(g->closest_peers[i].real_pk, g->peers[peer_index].real_pk)) {
            g->closest_peers[i].active = false;
            g->changed = GROUPCHAT_CLOSEST_CHANGE_REMOVED;
            break;
        }
    }
}

/**
 * Delete a peer from the group chat.
 *
 * return true on success
 */
static bool delpeer(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                    Tox_Events_State *_Nullable events, uint32_t groupnumber, int peer_index)
{
    Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr || peer_index < 0 || g->peers == nullptr
            || (uint32_t)peer_index >= g->num_peers || (uint32_t)peer_index >= g->peers_cap) {
        return false;
    }

    remove_from_closest(g, peer_index);

    if (m->fr_c != nullptr) {
        const int friendcon_id = getfriend_conn_id_pk(m->fr_c, g->peers[peer_index].real_pk);

        if (friendcon_id >= 0) {
            for (uint16_t i = 0; i < MAX_GROUP_CONNECTIONS; ++i) {
                if (g->connections[i].type == GROUPCHAT_CONNECTION_NONE) {
                    continue;
                }

                if (g->connections[i].number == friendcon_id) {
                    remove_connection(m, env, g, i);
                    break;
                }
            }
        }
    }

    --g->num_peers;

    const int32_t peer_av_id = g->peers[peer_index].av_id;

    if (g->num_peers == 0) {
        realloc_peers(g, 0);
    } else {
        if (g->num_peers != (uint32_t)peer_index && g->num_peers < g->peers_cap) {
            g->peers[peer_index] = g->peers[g->num_peers];
        }

        realloc_peers(g, g->num_peers);
    }

    if (events != nullptr) {
        uint8_t conference_id[TOX_CONFERENCE_ID_SIZE];
        event_conference_id(g_c, groupnumber, conference_id);
        tox_events_handle_conference_peer_list_changed(groupnumber, conference_id, events);
    }

    if (g->peer_on_leave != nullptr) {
        g->peer_on_leave(g->av_id, groupnumber, peer_av_id);
    }

    return true;
}

/** Order peers with friends first and with more recently active earlier */
static bool group_peer_less(const uint8_t *_Nonnull ctx, const Group_Peer *_Nonnull pa, const Group_Peer *_Nonnull pb)
{
    (void)ctx;

    if (((pa->is_friend ? 1 : 0) ^ (pb->is_friend ? 1 : 0)) != 0) {
        return pa->is_friend;
    }

    return cmp_uint(pb->last_active, pa->last_active) < 0;
}

TOX_DEFINE_MERGE_SORT(group_peer, Group_Peer, uint8_t, group_peer_less)

/** @brief Delete frozen peers as necessary to ensure at most `g->maxfrozen` remain.
 *
 * @retval true if any frozen peers are removed.
 */
static bool delete_old_frozen(Group_c *_Nonnull g)
{
    if (g->num_frozen <= g->maxfrozen) {
        return false;
    }

    if (g->maxfrozen == 0) {
        realloc_frozen(g, 0);
        g->num_frozen = 0;
        return true;
    }

    if (g->frozen == nullptr) {
        g->num_frozen = 0;
        return false;
    }

    const uint32_t count = min_u32(g->num_frozen, g->frozen_cap);
    const uint8_t dummy_ctx = 0;

    if (!group_peer_merge_sort(g->frozen, count, &dummy_ctx)) {
        return false;
    }

    if (!realloc_frozen(g, g->maxfrozen)) {
        return false;
    }

    g->num_frozen = g->maxfrozen;

    return true;
}

static bool try_send_rejoin(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                            Group_c *_Nonnull g, const uint8_t real_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);

static bool freeze_peer(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                        Tox_Events_State *_Nullable events, uint32_t groupnumber, int peer_index)
{
    Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr || peer_index < 0 || g->peers == nullptr
            || (uint32_t)peer_index >= g->num_peers || (uint32_t)peer_index >= g->peers_cap) {
        return false;
    }

    if (g->num_frozen >= (uint32_t)INT32_MAX) {
        return false;
    }

    if (!realloc_frozen(g, g->num_frozen + 1U)) {
        return false;
    }

    if (g->frozen == nullptr || g->num_frozen >= g->frozen_cap) {
        return false;
    }

    const uint32_t frozen_idx = g->num_frozen;
    g->frozen[frozen_idx] = g->peers[peer_index];
    g->frozen[frozen_idx].av_id = -1;

    uint8_t real_pk[CRYPTO_PUBLIC_KEY_SIZE];
    pk_copy(real_pk, g->frozen[frozen_idx].real_pk);

    if (!delpeer(g_c, m, env, events, groupnumber, peer_index)) {
        return false;
    }

    g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return false;
    }

    try_send_rejoin(m, env, g, real_pk);

    ++g->num_frozen;

    delete_old_frozen(g);

    return true;
}

/** @brief Set the nick for a peer.
 *
 * do_gc_callback indicates whether we want to trigger callbacks set by the client
 * via the public API. This should be set to false if this function is called
 * from outside of the `tox_iterate()` loop.
 *
 * @retval true on success.
 */
static bool setnick(Group_Chats *_Nonnull g_c, Tox_Events_State *_Nullable events,
                    uint32_t groupnumber, int peer_index,
                    const uint8_t *_Nonnull TOX_COUNTED_BY(nick_len) nick, uint16_t nick_len, bool do_gc_callback)
{
    if (nick_len > MAX_NAME_LENGTH) {
        return false;
    }

    Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr || peer_index < 0 || g->peers == nullptr
            || (uint32_t)peer_index >= g->num_peers || (uint32_t)peer_index >= g->peers_cap) {
        return false;
    }

    g->peers[peer_index].nick_updated = true;

    if (g_peer_nick_eq(&g->peers[peer_index], nick, (uint8_t)nick_len)) {
        /* same name as already stored */
        return true;
    }

    if (nick_len > 0) {
        memcpy(g->peers[peer_index].nick, nick, nick_len);
    }

    g->peers[peer_index].nick_len = (uint8_t)nick_len;

    if (do_gc_callback && events != nullptr) {
        uint8_t conference_id[TOX_CONFERENCE_ID_SIZE];
        event_conference_id(g_c, groupnumber, conference_id);
        uint8_t peer_public_key[TOX_PUBLIC_KEY_SIZE];
        event_conference_peer_public_key(g_c, groupnumber, (uint32_t)peer_index, peer_public_key);
        tox_events_handle_conference_peer_name(groupnumber, conference_id, (uint32_t)peer_index,
                                               peer_public_key, nick, nick_len, events);
    }

    return true;
}

/** @brief Set the title for a group.
 *
 * @retval true on success.
 */
static bool settitle(Group_Chats *_Nonnull g_c, Tox_Events_State *_Nullable events, uint32_t groupnumber,
                     uint32_t peer_index, const uint8_t *_Nonnull TOX_COUNTED_BY(title_len) title, uint16_t title_len)
{
    if (title_len > MAX_NAME_LENGTH || title_len == 0) {
        return false;
    }

    Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return false;
    }

    if (g_title_eq(g, title, (uint8_t)title_len)) {
        /* same title as already set */
        return true;
    }

    memcpy(g->title, title, title_len);
    g->title_len = (uint8_t)title_len;

    g->title_fresh = true;

    if (events != nullptr) {
        uint8_t conference_id[TOX_CONFERENCE_ID_SIZE];
        event_conference_id(g_c, groupnumber, conference_id);
        uint8_t peer_public_key[TOX_PUBLIC_KEY_SIZE];
        event_conference_peer_public_key(g_c, groupnumber, peer_index, peer_public_key);
        tox_events_handle_conference_title(groupnumber, conference_id, peer_index, peer_public_key,
                                           title, title_len, events);
    }

    return true;
}

/** Check if the group has no online connection, and freeze all peers if so */
static void check_disconnected(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                               Tox_Events_State *_Nullable events, uint32_t groupnumber)
{
    const Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return;
    }

    for (uint32_t i = 0; i < MAX_GROUP_CONNECTIONS; ++i) {
        if (g->connections[i].type == GROUPCHAT_CONNECTION_ONLINE) {
            return;
        }
    }

    for (uint32_t i = 0; i < g->num_peers; ++i) {
        while (g->peers != nullptr && i < g->num_peers && i < g->peers_cap
                && !pk_equal(g->peers[i].real_pk, g->real_pk)) {
            if (!freeze_peer(g_c, m, env, events, groupnumber, (int)i)) {
                return;
            }

            g = get_group_c(g_c, groupnumber);

            if (g == nullptr) {
                return;
            }
        }
    }
}

static void set_conns_type_connections(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                       Tox_Events_State *_Nullable events, uint32_t groupnumber, int friendcon_id, uint8_t type)
{
    Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return;
    }

    for (uint32_t i = 0; i < MAX_GROUP_CONNECTIONS; ++i) {
        if (g->connections[i].type == GROUPCHAT_CONNECTION_NONE) {
            continue;
        }

        if (g->connections[i].number != friendcon_id) {
            continue;
        }

        if (type == GROUPCHAT_CONNECTION_ONLINE) {
            send_packet_online(m, env, friendcon_id, (uint16_t)groupnumber, g->type, g->id);
        } else {
            g->connections[i].type = type;
            check_disconnected(g_c, m, env, events, groupnumber);
            g = get_group_c(g_c, groupnumber);

            if (g == nullptr) {
                return;
            }
        }
    }
}

/** Set the type for all connections with friendcon_id */
static void set_conns_status_groups(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                    Tox_Events_State *_Nullable events, int friendcon_id, uint8_t type)
{
    const uint16_t limit = min_u16(g_c->num_chats, g_c->chats_capacity);

    for (uint16_t i = 0; i < limit; ++i) {
        set_conns_type_connections(g_c, m, env, events, i, friendcon_id, type);
    }
}

static void rejoin_frozen_friend(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                 int friendcon_id)
{
    if (m->fr_c == nullptr) {
        return;
    }

    uint8_t real_pk[CRYPTO_PUBLIC_KEY_SIZE] = {0};

    if (get_friendcon_public_keys(real_pk, nullptr, m->fr_c, friendcon_id) == -1) {
        return;
    }

    const uint16_t limit = min_u16(g_c->num_chats, g_c->chats_capacity);

    for (uint16_t i = 0; i < limit; ++i) {
        Group_c *g = get_group_c(g_c, i);

        if (g == nullptr || g->frozen == nullptr) {
            continue;
        }

        const uint32_t flimit = min_u32(g->num_frozen, g->frozen_cap);

        for (uint32_t j = 0; j < flimit; ++j) {
            if (pk_equal(g->frozen[j].real_pk, real_pk)) {
                try_send_rejoin(m, env, g, real_pk);
                break;
            }
        }
    }
}

void group_handle_any_status(Group_Chats *g_c, Messenger *m, const Messenger_Env *env,
                             Tox_Events_State *events, int friendcon_id, bool status)
{
    (void)events;

    if (status) {
        rejoin_frozen_friend(g_c, m, env, friendcon_id);
    }
}

int group_handle_status(Group_Chats *g_c, Messenger *m, const Messenger_Env *env,
                        Tox_Events_State *events, int friendcon_id, bool status)
{
    if (status) { /* Went online */
        set_conns_status_groups(g_c, m, env, events, friendcon_id, GROUPCHAT_CONNECTION_ONLINE);
    } else { /* Went offline */
        set_conns_status_groups(g_c, m, env, events, friendcon_id, GROUPCHAT_CONNECTION_CONNECTING);
        // TODO(irungentoo): remove timedout connections?
    }

    return 0;
}

/** @brief Add friend to group chat.
 *
 * @return connections index on success
 * @retval -1 on failure.
 */
static int add_conn_to_groupchat(Messenger *_Nonnull m, int friendcon_id, Group_c *_Nonnull g, uint8_t reason,
                                 bool lock)
{
    if (m->fr_c == nullptr) {
        return -1;
    }

    uint16_t empty = MAX_GROUP_CONNECTIONS;
    uint16_t ind = MAX_GROUP_CONNECTIONS;

    for (uint16_t i = 0; i < MAX_GROUP_CONNECTIONS; ++i) {
        if (g->connections[i].type == GROUPCHAT_CONNECTION_NONE) {
            empty = i;
            continue;
        }

        if (g->connections[i].number == friendcon_id) {
            ind = i; /* Already in list. */
            break;
        }
    }

    if (ind == MAX_GROUP_CONNECTIONS) {
        if (empty == MAX_GROUP_CONNECTIONS) {
            return -1;
        }

        if (lock) {
            friend_connection_lock(m->fr_c, friendcon_id);
        }

        g->connections[empty].type = GROUPCHAT_CONNECTION_CONNECTING;
        g->connections[empty].number = friendcon_id;
        g->connections[empty].reasons = 0;
        friend_connection_set_callback_id(m->fr_c, friendcon_id, GROUPCHAT_CALLBACK_INDEX, true, friendcon_id);
        ind = empty;
    }

    if ((g->connections[ind].reasons & reason) == 0) {
        g->connections[ind].reasons |= reason;

        if (reason == GROUPCHAT_CONNECTION_REASON_INTRODUCER) {
            ++g->num_introducer_connections;
        }
    }

    return (int)ind;
}

static bool send_peer_introduced(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                 int friendcon_id, uint16_t group_num);

/** @brief Removes reason for keeping connection.
 *
 * Kills connection if this was the last reason.
 */
static void remove_connection_reason(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                     Group_c *_Nonnull g, uint16_t i, uint8_t reason)
{
    if (i >= MAX_GROUP_CONNECTIONS) {
        return;
    }

    if ((g->connections[i].reasons & reason) == 0) {
        return;
    }

    g->connections[i].reasons &= (uint8_t)~reason;

    if (reason == GROUPCHAT_CONNECTION_REASON_INTRODUCER) {
        --g->num_introducer_connections;

        if (g->connections[i].type == GROUPCHAT_CONNECTION_ONLINE) {
            send_peer_introduced(m, env, g->connections[i].number, g->connections[i].group_number);
        }
    }

    if (g->connections[i].reasons == 0) {
        if (m->fr_c != nullptr && m->dht != nullptr && m->net_crypto != nullptr
                && m->onion_c != nullptr && m->net != nullptr) {
            kill_friend_connection(m->fr_c, env->log, env->mono_time, m->dht, m->net_crypto, m->onion_c, m->net,
                                   g->connections[i].number);
        }

        g->connections[i].type = GROUPCHAT_CONNECTION_NONE;
    }
}

/** @brief Creates a new groupchat and puts it in the chats array.
 *
 * @param rng Random number generator used for generating the group ID.
 * @param type is one of `GROUPCHAT_TYPE_*`
 *
 * @return group number on success.
 * @retval -1 on failure.
 */
int add_groupchat(Group_Chats *g_c, Messenger *m, const Messenger_Env *env,
                  Tox_Events_State *events, const Random *rng, uint8_t type)
{
    if (m->net_crypto == nullptr || m->dht == nullptr) {
        return -1;
    }

    const int32_t groupnumber = create_group_chat(g_c);

    if (groupnumber == -1 || g_c->chats == nullptr || (uint32_t)groupnumber >= g_c->chats_capacity) {
        return -1;
    }

    Group_c *g = &g_c->chats[groupnumber];

    g->status = GROUPCHAT_STATUS_CONNECTED;
    g->type = type;
    new_symmetric_key(rng, g->id);
    g->peer_number = 0; /* Founder is peer 0. */
    uint8_t self_pk[CRYPTO_PUBLIC_KEY_SIZE];
    uint8_t dht_pk[CRYPTO_PUBLIC_KEY_SIZE];
    pk_copy(self_pk, nc_get_self_public_key(m->net_crypto));
    pk_copy(dht_pk, dht_get_self_public_key(m->dht));
    memcpy(g->real_pk, self_pk, CRYPTO_PUBLIC_KEY_SIZE);
    const int peer_index = addpeer(g_c, m, env, events, (uint32_t)groupnumber, self_pk, dht_pk, 0, true, false);

    if (peer_index == -1) {
        return -1;
    }

    const uint16_t name_len = min_u16(m->name_length, MAX_NAME_LENGTH);
    setnick(g_c, events, (uint32_t)groupnumber, peer_index, m->name, name_len, false);

    return groupnumber;
}

static bool group_leave(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                        uint32_t groupnumber, bool permanent);

/** @brief Delete a groupchat from the chats array, informing the group first as
 * appropriate.
 *
 * @retval true on success.
 * @retval false if groupnumber is invalid.
 */
bool del_groupchat(Group_Chats *g_c, Messenger *m, const Messenger_Env *env,
                   Tox_Events_State *events, uint32_t groupnumber, bool leave_permanently)
{
    (void)events;
    Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return false;
    }

    group_leave(g_c, m, env, groupnumber, leave_permanently);

    g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return false;
    }

    for (uint32_t i = 0; i < MAX_GROUP_CONNECTIONS; ++i) {
        if (g->connections[i].type == GROUPCHAT_CONNECTION_NONE) {
            continue;
        }

        g->connections[i].type = GROUPCHAT_CONNECTION_NONE;

        if (m->fr_c != nullptr && m->dht != nullptr && m->net_crypto != nullptr
                && m->onion_c != nullptr && m->net != nullptr) {
            kill_friend_connection(m->fr_c, env->log, env->mono_time, m->dht, m->net_crypto, m->onion_c, m->net,
                                   g->connections[i].number);
        }
    }

    if (g->peers != nullptr) {
        const uint32_t plimit = min_u32(g->num_peers, g->peers_cap);

        for (uint32_t i = 0; i < plimit; ++i) {
            if (g->peer_on_leave != nullptr) {
                g->peer_on_leave(g->av_id, groupnumber, g->peers[i].av_id);
                g->peers[i].av_id = -1;
            }
        }
    }

    if (g->group_on_delete != nullptr) {
        g->group_on_delete(g->av_id, groupnumber);
        g->av_id = -1;
    }

    return wipe_group_chat(g_c, groupnumber);
}

static const Group_Peer *_Nullable peer_in_list(const Group_c *_Nonnull g, uint32_t peernumber, bool frozen)
{
    if (frozen) {
        return (g->frozen != nullptr && peernumber < g->num_frozen && peernumber < g->frozen_cap)
               ? &g->frozen[peernumber] : nullptr;
    }

    return (g->peers != nullptr && peernumber < g->num_peers && peernumber < g->peers_cap)
           ? &g->peers[peernumber] : nullptr;
}

/**
 * @brief Copy the public key of (frozen, if frozen is true) peernumber who is in
 *   groupnumber to pk.
 *
 * @param pk must be CRYPTO_PUBLIC_KEY_SIZE long.
 *
 * @retval 0 on success
 * @retval -1 if groupnumber is invalid.
 * @retval -2 if peernumber is invalid.
 */
int group_peer_pubkey(const Group_Chats *g_c, uint32_t groupnumber, uint32_t peernumber,
                      uint8_t pk[CRYPTO_PUBLIC_KEY_SIZE], bool frozen)
{
    const Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return -1;
    }

    const Group_Peer *peer = peer_in_list(g, peernumber, frozen);

    if (peer == nullptr) {
        return -2;
    }

    memcpy(pk, peer->real_pk, CRYPTO_PUBLIC_KEY_SIZE);
    return 0;
}

/**
 * @brief Return the size of (frozen, if frozen is true) peernumber's name.
 *
 * @retval -1 if groupnumber is invalid.
 * @retval -2 if peernumber is invalid.
 */
int group_peername_size(const Group_Chats *g_c, uint32_t groupnumber, uint32_t peernumber, bool frozen)
{
    const Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return -1;
    }

    const Group_Peer *peer = peer_in_list(g, peernumber, frozen);

    if (peer == nullptr) {
        return -2;
    }

    return peer->nick_len;
}

/**
 * @brief Copy the name of (frozen, if frozen is true) peernumber who is in
 *   groupnumber into name, which has name_size bytes of room.
 *
 * @return length of name if success
 * @retval -1 if groupnumber is invalid.
 * @retval -2 if peernumber is invalid.
 * @retval -3 if it doesn't fit.
 */
int group_peername(const Group_Chats *g_c, uint32_t groupnumber, uint32_t peernumber,
                   uint8_t *TOX_COUNTED_BY_OR_NULL(name_size) name, uint32_t name_size, bool frozen)
{
    const Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return -1;
    }

    const Group_Peer *peer = peer_in_list(g, peernumber, frozen);

    if (peer == nullptr) {
        return -2;
    }

    if (peer->nick_len == 0) {
        return 0;
    }

    if (name == nullptr || name_size < peer->nick_len || peer->nick_len > MAX_NAME_LENGTH) {
        return -3;
    }

    memcpy(name, peer->nick, peer->nick_len);
    return peer->nick_len;
}

/**
 * @brief Copy last active timestamp of frozen peernumber who is in groupnumber to
 *   last_active.
 *
 * @retval 0 on success.
 * @retval -1 if groupnumber is invalid.
 * @retval -2 if peernumber is invalid.
 */
int group_frozen_last_active(const Group_Chats *g_c, uint32_t groupnumber, uint32_t peernumber,
                             uint64_t *last_active)
{
    const Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return -1;
    }

    if (g->frozen == nullptr || peernumber >= g->num_frozen || peernumber >= g->frozen_cap) {
        return -2;
    }

    *last_active = g->frozen[peernumber].last_active;
    return 0;
}

/** @brief Set maximum number of frozen peers.
 *
 * @retval 0 on success.
 * @retval -1 if groupnumber is invalid.
 */
int group_set_max_frozen(Group_Chats *g_c, uint32_t groupnumber, uint32_t maxfrozen)
{
    Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return -1;
    }

    g->maxfrozen = maxfrozen;
    delete_old_frozen(g);
    return 0;
}

/**
 * @return the number of (frozen, if frozen is true) peers in the group chat on success.
 * @retval -1 if groupnumber is invalid.
 */
int group_number_peers(const Group_Chats *g_c, uint32_t groupnumber, bool frozen)
{
    const Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return -1;
    }

    return frozen ? (int)g->num_frozen : (int)g->num_peers;
}

/**
 * @retval 1 if the peernumber corresponds to ours.
 * @retval 0 if the peernumber is not ours.
 * @retval -1 if groupnumber is invalid.
 * @retval -2 if peernumber is invalid.
 * @retval -3 if we are not connected to the group chat.
 */
int group_peernumber_is_ours(const Group_Chats *g_c, uint32_t groupnumber, uint32_t peernumber)
{
    const Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return -1;
    }

    if (g->peers == nullptr || peernumber >= g->num_peers || peernumber >= g->peers_cap) {
        return -2;
    }

    if (g->status != GROUPCHAT_STATUS_CONNECTED) {
        return -3;
    }

    return (g->peer_number == g->peers[peernumber].peer_number) ? 1 : 0;
}

/** @brief return the type of groupchat (GROUPCHAT_TYPE_) that groupnumber is.
 *
 * @retval -1 on failure.
 * @return type on success.
 */
int group_get_type(const Group_Chats *g_c, uint32_t groupnumber)
{
    const Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return -1;
    }

    return g->type;
}

/** @brief Copies the unique id of `group_chat[groupnumber]` into `id`.
 *
 * @retval false on failure.
 * @retval true on success.
 */
bool conference_get_id(const Group_Chats *g_c, uint32_t groupnumber,
                       uint8_t *TOX_COUNTED_BY_OR_NULL(CRYPTO_PUBLIC_KEY_SIZE) id)
{
    const Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return false;
    }

    if (id != nullptr) {
        memcpy(id, g->id, CRYPTO_PUBLIC_KEY_SIZE);
    }

    return true;
}

/** @brief Send a group packet to friendcon_id.
 *
 * @retval true on success
 * @retval false on failure
 */
static bool send_packet_group_peer(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                   int friendcon_id, uint8_t packet_id, uint16_t group_num,
                                   const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (1U + sizeof(uint16_t) + length > MAX_CRYPTO_DATA_SIZE) {
        return false;
    }

    if (m->fr_c == nullptr || m->net_crypto == nullptr || m->net == nullptr) {
        return false;
    }

    group_num = net_htons(group_num);
    const uint16_t packet_size = (uint16_t)(1U + sizeof(uint16_t) + length);
    uint8_t packet[MAX_CRYPTO_DATA_SIZE];
    packet[0] = packet_id;
    memcpy(packet + 1, &group_num, sizeof(uint16_t));

    if (length > 0) {
        memcpy(packet + 1 + sizeof(uint16_t), data, length);
    }

    return write_cryptpacket(m->net_crypto, env->log, env->mono_time, m->net,
                             friend_connection_crypt_connection_id(m->fr_c, friendcon_id),
                             packet, packet_size, false) != -1;
}

/** @brief Send a group lossy packet to friendcon_id.
 *
 * @retval true on success
 * @retval false on failure
 */
static bool send_lossy_group_peer(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                  int friendcon_id, uint8_t packet_id, uint16_t group_num,
                                  const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (1U + sizeof(uint16_t) + length > MAX_CRYPTO_DATA_SIZE) {
        return false;
    }

    if (m->fr_c == nullptr || m->net_crypto == nullptr || m->net == nullptr) {
        return false;
    }

    group_num = net_htons(group_num);
    const uint16_t packet_size = (uint16_t)(1U + sizeof(uint16_t) + length);
    uint8_t packet[MAX_CRYPTO_DATA_SIZE];
    packet[0] = packet_id;
    memcpy(packet + 1, &group_num, sizeof(uint16_t));

    if (length > 0) {
        memcpy(packet + 1 + sizeof(uint16_t), data, length);
    }

    return send_lossy_cryptpacket(m->net_crypto, env->log, env->mono_time, m->net,
                                  friend_connection_crypt_connection_id(m->fr_c, friendcon_id),
                                  packet, packet_size) != -1;
}

/** @brief invite friendnumber to groupnumber.
 *
 * @retval 0 on success.
 * @retval -1 if groupnumber is invalid.
 * @retval -2 if invite packet failed to send.
 * @retval -3 if we are not connected to the group chat.
 */
int invite_friend(const Group_Chats *g_c, Messenger *m, const Messenger_Env *env,
                  Tox_Events_State *events, int32_t friendnumber, uint32_t groupnumber)
{
    (void)events;
    const Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return -1;
    }

    if (g->status != GROUPCHAT_STATUS_CONNECTED) {
        return -3;
    }

    uint8_t invite[INVITE_PACKET_SIZE];
    invite[0] = INVITE_ID;
    const uint16_t groupchat_num = net_htons((uint16_t)groupnumber);
    memcpy(invite + 1, &groupchat_num, sizeof(groupchat_num));
    invite[1 + sizeof(groupchat_num)] = g->type;
    memcpy(invite + 1 + sizeof(groupchat_num) + 1, g->id, GROUP_ID_LENGTH);

    if (send_conference_invite_packet(m, env, friendnumber, invite, sizeof(invite))) {
        return 0;
    }

    return -2;
}

/** @brief Send a rejoin packet to a peer if we have a friend connection to the peer.
 * @retval true if a packet was sent.
 * @retval false otherwise.
 */
static bool try_send_rejoin(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                            Group_c *_Nonnull g, const uint8_t real_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    if (m->fr_c == nullptr || m->net_crypto == nullptr || m->net == nullptr) {
        return false;
    }

    const int friendcon_id = getfriend_conn_id_pk(m->fr_c, real_pk);

    if (friendcon_id == -1) {
        return false;
    }

    uint8_t packet[1U + 1U + GROUP_ID_LENGTH];
    packet[0] = PACKET_ID_REJOIN_CONFERENCE;
    packet[1] = g->type;
    memcpy(packet + 2, g->id, GROUP_ID_LENGTH);

    if (write_cryptpacket(m->net_crypto, env->log, env->mono_time, m->net,
                          friend_connection_crypt_connection_id(m->fr_c, friendcon_id),
                          packet, sizeof(packet), false) == -1) {
        return false;
    }

    add_conn_to_groupchat(m, friendcon_id, g, GROUPCHAT_CONNECTION_REASON_INTRODUCER, true);

    return true;
}

static bool send_peer_query(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                            int friendcon_id, uint16_t group_num);

static bool send_invite_response(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                 uint32_t groupnumber, int32_t friendnumber,
                                 const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length);

/** @brief Join a group (we need to have been invited first).
 *
 * @param expected_type is the groupchat type we expect the chat we are joining
 *   to have.
 *
 * @return group number on success.
 * @retval -1 if data length is invalid.
 * @retval -2 if group is not the expected type.
 * @retval -3 if friendnumber is invalid.
 * @retval -4 if client is already in this group.
 * @retval -5 if group instance failed to initialize.
 * @retval -6 if join packet fails to send.
 */
int join_groupchat(Group_Chats *g_c, Messenger *m, const Messenger_Env *env,
                   Tox_Events_State *events, int32_t friendnumber, uint8_t expected_type,
                   const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length)
{
    (void)events;
    if (length != sizeof(uint16_t) + 1U + GROUP_ID_LENGTH) {
        return -1;
    }

    if (data[sizeof(uint16_t)] != expected_type) {
        return -2;
    }

    const int friendcon_id = getfriendcon_id(m, friendnumber);

    if (friendcon_id == -1) {
        return -3;
    }

    if (get_group_num(g_c, data[sizeof(uint16_t)], data + sizeof(uint16_t) + 1U) != -1) {
        return -4;
    }

    if (m->net_crypto == nullptr) {
        return -5;
    }

    const int32_t groupnumber = create_group_chat(g_c);

    if (groupnumber == -1 || g_c->chats == nullptr || (uint32_t)groupnumber >= g_c->chats_capacity) {
        return -5;
    }

    Group_c *g = &g_c->chats[groupnumber];

    g->status = GROUPCHAT_STATUS_VALID;
    memcpy(g->real_pk, nc_get_self_public_key(m->net_crypto), CRYPTO_PUBLIC_KEY_SIZE);

    if (!send_invite_response(g_c, m, env, (uint32_t)groupnumber, friendnumber, data, length)) {
        wipe_group_chat(g_c, (uint32_t)groupnumber);
        return -6;
    }

    return groupnumber;
}

static bool send_invite_response(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                 uint32_t groupnumber, int32_t friendnumber,
                                 const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length != sizeof(uint16_t) + 1U + GROUP_ID_LENGTH) {
        return false;
    }

    Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return false;
    }

    const bool member = g->status == GROUPCHAT_STATUS_CONNECTED;

    const uint16_t response_size = (uint16_t)(member ? INVITE_MEMBER_PACKET_SIZE : INVITE_ACCEPT_PACKET_SIZE);
    uint8_t response[INVITE_MEMBER_PACKET_SIZE];
    response[0] = member ? INVITE_MEMBER_ID : INVITE_ACCEPT_ID;
    net_pack_u16(response + 1, (uint16_t)groupnumber);
    memcpy(response + 1 + sizeof(uint16_t), data, length);

    if (member) {
        net_pack_u16(response + 1 + sizeof(uint16_t) + length, g->peer_number);
    }

    if (!send_conference_invite_packet(m, env, friendnumber, response, response_size)) {
        return false;
    }

    if (!member) {
        g->type = data[sizeof(uint16_t)];
        memcpy(g->id, data + sizeof(uint16_t) + 1, GROUP_ID_LENGTH);
    }

    uint16_t other_groupnum = 0;
    net_unpack_u16(data, &other_groupnum);

    const int friendcon_id = getfriendcon_id(m, friendnumber);

    if (friendcon_id == -1) {
        return false;
    }

    const int connection_index = add_conn_to_groupchat(m, friendcon_id, g, GROUPCHAT_CONNECTION_REASON_INTRODUCER, true);

    if (member) {
        add_conn_to_groupchat(m, friendcon_id, g, GROUPCHAT_CONNECTION_REASON_INTRODUCING, false);
    }

    if (connection_index != -1 && (uint32_t)connection_index < MAX_GROUP_CONNECTIONS) {
        g->connections[connection_index].group_number = other_groupnum;
        g->connections[connection_index].type = GROUPCHAT_CONNECTION_ONLINE;
    }

    send_peer_query(m, env, friendcon_id, other_groupnum);

    return true;
}

/** Set handlers for custom lossy packets. */
void group_lossy_packet_registerhandler(Group_Chats *g_c, uint8_t byte, lossy_packet_cb *function)
{
    g_c->lossy_packethandlers[byte] = function;
}

/** @brief Set a function to be called when a new peer joins a group chat.
 *
 * @retval 0 on success.
 * @retval -1 on failure.
 */
int callback_groupchat_peer_new(Group_Chats *g_c, uint32_t groupnumber, peer_on_join_cb *function)
{
    Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return -1;
    }

    g->peer_on_join = function;
    return 0;
}

/** @brief Set a function to be called when a peer leaves a group chat.
 *
 * @retval 0 on success.
 * @retval -1 on failure.
 */
int callback_groupchat_peer_delete(Group_Chats *g_c, uint32_t groupnumber, peer_on_leave_cb *function)
{
    Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return -1;
    }

    g->peer_on_leave = function;
    return 0;
}

/** @brief Set a function to be called when the group chat is deleted.
 *
 * @retval 0 on success.
 * @retval -1 on failure.
 */
int callback_groupchat_delete(Group_Chats *g_c, uint32_t groupnumber, group_on_delete_cb *function)
{
    Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return -1;
    }

    g->group_on_delete = function;
    return 0;
}

static int send_message_group(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                              uint32_t groupnumber, uint8_t message_id,
                              const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(len) data, uint16_t len);

/** @brief send a ping message
 * return true on success
 */
static bool group_ping_send(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                            uint32_t groupnumber)
{
    return send_message_group(g_c, m, env, groupnumber, GROUP_MESSAGE_PING_ID, nullptr, 0) > 0;
}

/** @brief send a new_peer message
 * return true on success
 */
static bool group_new_peer_send(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                uint32_t groupnumber, uint16_t peer_num,
                                const uint8_t real_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                const uint8_t temp_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    uint8_t packet[GROUP_MESSAGE_NEW_PEER_LENGTH];

    peer_num = net_htons(peer_num);
    memcpy(packet, &peer_num, sizeof(uint16_t));
    memcpy(packet + sizeof(uint16_t), real_pk, CRYPTO_PUBLIC_KEY_SIZE);
    memcpy(packet + sizeof(uint16_t) + CRYPTO_PUBLIC_KEY_SIZE, temp_pk, CRYPTO_PUBLIC_KEY_SIZE);

    return send_message_group(g_c, m, env, groupnumber, GROUP_MESSAGE_NEW_PEER_ID, packet, sizeof(packet)) > 0;
}

/** @brief send a kill_peer message
 * return true on success
 */
static bool group_kill_peer_send(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                 uint32_t groupnumber, uint16_t peer_num)
{
    uint8_t packet[GROUP_MESSAGE_KILL_PEER_LENGTH];

    peer_num = net_htons(peer_num);
    memcpy(packet, &peer_num, sizeof(uint16_t));

    return send_message_group(g_c, m, env, groupnumber, GROUP_MESSAGE_KILL_PEER_ID, packet, sizeof(packet)) > 0;
}

/** @brief send a freeze_peer message
 * return true on success
 */
static bool group_freeze_peer_send(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                   uint32_t groupnumber, uint16_t peer_num)
{
    uint8_t packet[GROUP_MESSAGE_KILL_PEER_LENGTH];

    peer_num = net_htons(peer_num);
    memcpy(packet, &peer_num, sizeof(uint16_t));

    return send_message_group(g_c, m, env, groupnumber, GROUP_MESSAGE_FREEZE_PEER_ID, packet, sizeof(packet)) > 0;
}

/** @brief send a name message
 * return true on success
 */
static bool group_name_send(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                            uint32_t groupnumber, const uint8_t *_Nonnull TOX_COUNTED_BY(nick_len) nick, uint16_t nick_len)
{
    if (nick_len > MAX_NAME_LENGTH) {
        return false;
    }

    return send_message_group(g_c, m, env, groupnumber, GROUP_MESSAGE_NAME_ID, nick, nick_len) > 0;
}

/** @brief send message to announce leaving group
 * return true on success
 */
static bool group_leave(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                        uint32_t groupnumber, bool permanent)
{
    const Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return false;
    }

    if (permanent) {
        return group_kill_peer_send(g_c, m, env, groupnumber, g->peer_number);
    }

    return group_freeze_peer_send(g_c, m, env, groupnumber, g->peer_number);
}

/** @brief set the group's title, limited to MAX_NAME_LENGTH.
 * @retval 0 on success
 * @retval -1 if groupnumber is invalid.
 * @retval -2 if title is too long or empty.
 * @retval -3 if packet fails to send.
 */
int group_title_send(Group_Chats *g_c, Messenger *m, const Messenger_Env *env,
                     Tox_Events_State *events, uint32_t groupnumber,
                     const uint8_t *TOX_COUNTED_BY(title_len) title, uint8_t title_len)
{
    (void)events;
    Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return -1;
    }

    if (title_len > MAX_NAME_LENGTH || title_len == 0) {
        return -2;
    }

    /* same as already set? */
    if (g_title_eq(g, title, title_len)) {
        return 0;
    }

    memcpy(g->title, title, title_len);
    g->title_len = title_len;

    if (g->num_peers == 1) {
        return 0;
    }

    if (send_message_group(g_c, m, env, groupnumber, GROUP_MESSAGE_TITLE_ID, title, title_len) > 0) {
        return 0;
    }

    return -3;
}

/** @brief return the group's title size.
 * @retval -1 of groupnumber is invalid.
 * @retval -2 if title is too long or empty.
 */
int group_title_get_size(const Group_Chats *g_c, uint32_t groupnumber)
{
    const Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return -1;
    }

    if (g->title_len > MAX_NAME_LENGTH || g->title_len == 0) {
        return -2;
    }

    return g->title_len;
}

/** @brief Copy the title of groupnumber into title, which has title_size bytes of room.
 *
 * @return length of copied title if success.
 * @retval -1 if groupnumber is invalid.
 * @retval -2 if title is too long or empty.
 * @retval -3 if it doesn't fit.
 */
int group_title_get(const Group_Chats *g_c, uint32_t groupnumber,
                    uint8_t *TOX_COUNTED_BY_OR_NULL(title_size) title, uint32_t title_size)
{
    const Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return -1;
    }

    if (g->title_len > MAX_NAME_LENGTH || g->title_len == 0) {
        return -2;
    }

    if (title == nullptr || title_size < g->title_len) {
        return -3;
    }

    memcpy(title, g->title, g->title_len);
    return g->title_len;
}

static bool get_peer_number(const Group_c *_Nonnull g, const uint8_t real_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE], uint16_t *_Nonnull peer_number)
{
    const int peer_index = peer_in_group(g, real_pk);

    if (peer_index >= 0 && g->peers != nullptr && (uint32_t)peer_index < g->peers_cap) {
        *peer_number = g->peers[peer_index].peer_number;
        return true;
    }

    const int frozen_index = frozen_in_group(g, real_pk);

    if (frozen_index >= 0 && g->frozen != nullptr && (uint32_t)frozen_index < g->frozen_cap) {
        *peer_number = g->frozen[frozen_index].peer_number;
        return true;
    }

    return false;
}

void group_handle_invite_packet(Group_Chats *g_c, Messenger *m, const Messenger_Env *env,
                                Tox_Events_State *events, uint32_t friend_number,
                                const uint8_t *TOX_COUNTED_BY(length) cookie, uint16_t length)
{
    if (length <= 1) {
        return;
    }

    switch (cookie[0]) {
        case INVITE_ID: {
            if (length != INVITE_PACKET_SIZE) {
                return;
            }

            const uint8_t type = cookie[1 + sizeof(uint16_t)];

            if (type != GROUPCHAT_TYPE_TEXT && type != GROUPCHAT_TYPE_AV) {
                return;
            }

            const int32_t groupnumber = get_group_num(g_c, type, cookie + 1 + sizeof(uint16_t) + 1);

            const uint8_t *invite_data = cookie + 1;
            const uint16_t invite_length = (uint16_t)(length - 1U);

            if (groupnumber == -1) {
                if (events != nullptr) {
                    uint8_t friend_public_key[TOX_PUBLIC_KEY_SIZE];
                    event_friend_public_key(m, friend_number, friend_public_key);
                    tox_events_handle_conference_invite(friend_number, friend_public_key,
                                                        groupchat_type_to_tox(type),
                                                        invite_data, invite_length, events);
                }

                return;
            } else {
                const Group_c *g = get_group_c(g_c, (uint32_t)groupnumber);

                if (g != nullptr && g->status == GROUPCHAT_STATUS_CONNECTED) {
                    send_invite_response(g_c, m, env, (uint32_t)groupnumber,
                                         m_friend_number(friend_number), invite_data, invite_length);
                }
            }

            break;
        }

        case INVITE_ACCEPT_ID:
        case INVITE_MEMBER_ID: {
            const bool member = cookie[0] == INVITE_MEMBER_ID;

            if (length != (member ? INVITE_MEMBER_PACKET_SIZE : INVITE_ACCEPT_PACKET_SIZE)) {
                return;
            }

            uint16_t other_groupnum = 0;
            uint16_t groupnum = 0;
            net_unpack_u16(cookie + 1, &other_groupnum);
            net_unpack_u16(cookie + 1 + sizeof(uint16_t), &groupnum);

            Group_c *g = get_group_c(g_c, groupnum);

            if (g == nullptr) {
                return;
            }

            if (cookie[1 + sizeof(uint16_t) * 2U] != g->type) {
                return;
            }

            if (!group_id_eq(cookie + 1 + sizeof(uint16_t) * 2U + 1, g->id)) {
                return;
            }

            uint16_t peer_number = 0;

            if (member) {
                net_unpack_u16(cookie + 1 + sizeof(uint16_t) * 2U + 1 + GROUP_ID_LENGTH, &peer_number);
            } else {
                /* TODO(irungentoo): what if two people enter the group at the
                 * same time and are given the same peer_number by different
                 * nodes? */
                peer_number = random_u16(m->rng);

                unsigned int tries = 0;

                while (get_peer_index(g, peer_number) != -1 || get_frozen_index(g, peer_number) != -1) {
                    peer_number = random_u16(m->rng);
                    ++tries;

                    if (tries > 32) {
                        return;
                    }
                }
            }

            if (m->fr_c == nullptr) {
                return;
            }

            const int friendcon_id = getfriendcon_id(m, m_friend_number(friend_number));

            if (friendcon_id == -1) {
                // TODO(iphydf): Log something?
                return;
            }

            uint8_t real_pk[CRYPTO_PUBLIC_KEY_SIZE] = {0};
            uint8_t temp_pk[CRYPTO_PUBLIC_KEY_SIZE] = {0};
            get_friendcon_public_keys(real_pk, temp_pk, m->fr_c, friendcon_id);

            addpeer(g_c, m, env, events, groupnum, real_pk, temp_pk, peer_number, true, true);
            g = get_group_c(g_c, groupnum);

            if (g == nullptr) {
                return;
            }

            const int connection_index = add_conn_to_groupchat(m, friendcon_id, g,
                                         GROUPCHAT_CONNECTION_REASON_INTRODUCING, true);

            if (member) {
                add_conn_to_groupchat(m, friendcon_id, g, GROUPCHAT_CONNECTION_REASON_INTRODUCER, false);
                send_peer_query(m, env, friendcon_id, other_groupnum);
            }

            if (connection_index != -1 && (uint32_t)connection_index < MAX_GROUP_CONNECTIONS) {
                g->connections[connection_index].group_number = other_groupnum;
                g->connections[connection_index].type = GROUPCHAT_CONNECTION_ONLINE;
            }

            group_new_peer_send(g_c, m, env, groupnum, peer_number, real_pk, temp_pk);

            break;
        }

        default: {
            return;
        }
    }
}

/** @brief Find index of friend in the connections list.
 *
 * return index on success
 * return -1 on failure.
 */
static int friend_in_connections(const Group_c *_Nonnull g, int friendcon_id)
{
    for (unsigned int i = 0; i < MAX_GROUP_CONNECTIONS; ++i) {
        if (g->connections[i].type == GROUPCHAT_CONNECTION_NONE) {
            continue;
        }

        if (g->connections[i].number == friendcon_id) {
            return (int)i;
        }
    }

    return -1;
}

/** return number of connections. */
static unsigned int count_connected(const Group_c *_Nonnull g)
{
    unsigned int count = 0;

    for (unsigned int i = 0; i < MAX_GROUP_CONNECTIONS; ++i) {
        if (g->connections[i].type == GROUPCHAT_CONNECTION_ONLINE) {
            ++count;
        }
    }

    return count;
}

static bool send_packet_online(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                               int friendcon_id, uint16_t group_num,
                               uint8_t type, const uint8_t id[_Nonnull GROUP_ID_LENGTH])
{
    if (m->fr_c == nullptr || m->net_crypto == nullptr || m->net == nullptr) {
        return false;
    }

    uint8_t packet[1U + ONLINE_PACKET_DATA_SIZE];
    group_num = net_htons(group_num);
    packet[0] = PACKET_ID_ONLINE_PACKET;
    memcpy(packet + 1, &group_num, sizeof(uint16_t));
    packet[1 + sizeof(uint16_t)] = type;
    memcpy(packet + 1 + sizeof(uint16_t) + 1, id, GROUP_ID_LENGTH);
    return write_cryptpacket(m->net_crypto, env->log, env->mono_time, m->net,
                             friend_connection_crypt_connection_id(m->fr_c, friendcon_id), packet,
                             sizeof(packet), false) != -1;
}

static bool ping_groupchat(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                           uint32_t groupnumber);

static int handle_packet_online(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                int friendcon_id,
                                const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length != ONLINE_PACKET_DATA_SIZE) {
        return -1;
    }

    const int32_t groupnumber = get_group_num(g_c, data[sizeof(uint16_t)], data + sizeof(uint16_t) + 1);

    if (groupnumber == -1) {
        return -1;
    }

    uint16_t other_groupnum = 0;
    memcpy(&other_groupnum, data, sizeof(uint16_t));
    other_groupnum = net_ntohs(other_groupnum);

    Group_c *g = get_group_c(g_c, (uint32_t)groupnumber);

    if (g == nullptr) {
        return -1;
    }

    const int index = friend_in_connections(g, friendcon_id);

    if (index == -1 || (uint32_t)index >= MAX_GROUP_CONNECTIONS) {
        return -1;
    }

    if (g->connections[index].type == GROUPCHAT_CONNECTION_ONLINE) {
        return -1;
    }

    if (count_connected(g) == 0 || (g->connections[index].reasons & GROUPCHAT_CONNECTION_REASON_INTRODUCER) != 0) {
        send_peer_query(m, env, friendcon_id, other_groupnum);
    }

    g->connections[index].group_number = other_groupnum;
    g->connections[index].type = GROUPCHAT_CONNECTION_ONLINE;
    send_packet_online(m, env, friendcon_id, (uint16_t)groupnumber, g->type, g->id);

    if ((g->connections[index].reasons & GROUPCHAT_CONNECTION_REASON_INTRODUCING) != 0 && m->fr_c != nullptr) {
        uint8_t real_pk[CRYPTO_PUBLIC_KEY_SIZE] = {0};
        uint8_t temp_pk[CRYPTO_PUBLIC_KEY_SIZE] = {0};
        get_friendcon_public_keys(real_pk, temp_pk, m->fr_c, friendcon_id);

        const int peer_index = peer_in_group(g, real_pk);

        if (peer_index != -1 && g->peers != nullptr && (uint32_t)peer_index < g->peers_cap) {
            const uint16_t peer_num = g->peers[peer_index].peer_number;
            group_new_peer_send(g_c, m, env, (uint32_t)groupnumber, peer_num, real_pk, temp_pk);
            g = get_group_c(g_c, (uint32_t)groupnumber);

            if (g == nullptr) {
                return -1;
            }
        }

        g->need_send_name = true;
    }

    ping_groupchat(g_c, m, env, (uint32_t)groupnumber);

    return 0;
}

static int handle_packet_rejoin(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                Tox_Events_State *_Nullable events, int friendcon_id,
                                const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length < 1U + GROUP_ID_LENGTH || m->fr_c == nullptr) {
        return -1;
    }

    const int32_t groupnum = get_group_num(g_c, data[0], data + 1);

    if (groupnum == -1) {
        return -1;
    }

    Group_c *g = get_group_c(g_c, (uint32_t)groupnum);

    if (g == nullptr) {
        return -1;
    }

    uint8_t real_pk[CRYPTO_PUBLIC_KEY_SIZE] = {0};
    uint8_t temp_pk[CRYPTO_PUBLIC_KEY_SIZE] = {0};
    get_friendcon_public_keys(real_pk, temp_pk, m->fr_c, friendcon_id);

    uint16_t peer_number = 0;

    if (!get_peer_number(g, real_pk, &peer_number)) {
        return -1;
    }

    addpeer(g_c, m, env, events, (uint32_t)groupnum, real_pk, temp_pk, peer_number, true, true);
    g = get_group_c(g_c, (uint32_t)groupnum);

    if (g == nullptr) {
        return -1;
    }

    const int connection_index = add_conn_to_groupchat(m, friendcon_id, g,
                                 GROUPCHAT_CONNECTION_REASON_INTRODUCING, true);

    if (connection_index != -1) {
        send_packet_online(m, env, friendcon_id, (uint16_t)groupnum, g->type, g->id);
    }

    return 0;
}

// we could send title with invite, but then if it changes between sending and accepting inv, joinee won't see it

/**
 * @retval true on success.
 * @retval false on failure
 */
static bool send_peer_introduced(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                 int friendcon_id, uint16_t group_num)
{
    uint8_t packet[1];
    packet[0] = PEER_INTRODUCED_ID;
    return send_packet_group_peer(m, env, friendcon_id, PACKET_ID_DIRECT_CONFERENCE, group_num, packet, sizeof(packet));
}

/**
 * @retval true on success.
 * @retval false on failure
 */
static bool send_peer_query(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                            int friendcon_id, uint16_t group_num)
{
    uint8_t packet[1];
    packet[0] = PEER_QUERY_ID;
    return send_packet_group_peer(m, env, friendcon_id, PACKET_ID_DIRECT_CONFERENCE, group_num, packet, sizeof(packet));
}

/**
 * @return number of peers sent on success.
 * @retval 0 on failure.
 */
static unsigned int send_peers(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                               const Group_c *_Nonnull g, int friendcon_id, uint16_t group_num)
{
    uint8_t response_packet[MAX_CRYPTO_DATA_SIZE - (1U + sizeof(uint16_t))];
    response_packet[0] = PEER_RESPONSE_ID;
    uint16_t pos = 1;

    uint16_t sent = 0;
    const uint32_t num_peers = g->peers != nullptr ? min_u32(g->num_peers, g->peers_cap) : 0;

    for (uint32_t i = 0; i <= num_peers; ++i) {
        bool should_flush = (i == num_peers);

        if (!should_flush && g->peers != nullptr) {
            const uint8_t nick_len = g->peers[i].nick_len <= MAX_NAME_LENGTH ? g->peers[i].nick_len : MAX_NAME_LENGTH;
            should_flush = (size_t)pos + sizeof(uint16_t) + CRYPTO_PUBLIC_KEY_SIZE * 2U + 1U + nick_len
                           > sizeof(response_packet);
        }

        if (should_flush) {
            if (send_packet_group_peer(m, env, friendcon_id, PACKET_ID_DIRECT_CONFERENCE, group_num, response_packet,
                                       pos)) {
                sent = (uint16_t)i;
            } else {
                return sent;
            }

            if (i == num_peers) {
                break;
            }

            pos = 1;
        }

        if (g->peers == nullptr) {
            break;
        }

        const uint8_t nick_len = g->peers[i].nick_len <= MAX_NAME_LENGTH ? g->peers[i].nick_len : MAX_NAME_LENGTH;

        if ((size_t)pos + sizeof(uint16_t) + CRYPTO_PUBLIC_KEY_SIZE * 2U + 1U + nick_len > sizeof(response_packet)) {
            return sent;
        }

        const uint16_t peer_num = net_htons(g->peers[i].peer_number);
        memcpy(response_packet + pos, &peer_num, sizeof(peer_num));
        pos += (uint16_t)sizeof(peer_num);
        memcpy(response_packet + pos, g->peers[i].real_pk, CRYPTO_PUBLIC_KEY_SIZE);
        pos += CRYPTO_PUBLIC_KEY_SIZE;
        memcpy(response_packet + pos, g->peers[i].temp_pk, CRYPTO_PUBLIC_KEY_SIZE);
        pos += CRYPTO_PUBLIC_KEY_SIZE;
        response_packet[pos] = nick_len;
        pos += 1U;

        if (nick_len > 0) {
            memcpy(response_packet + pos, g->peers[i].nick, nick_len);
            pos += nick_len;
        }
    }

    if (g->title_len > 0 && g->title_len <= MAX_NAME_LENGTH) {
        const uint16_t title_packet_size = (uint16_t)(1U + g->title_len);
        uint8_t title_packet[1U + MAX_NAME_LENGTH];
        title_packet[0] = PEER_TITLE_ID;
        memcpy(title_packet + 1, g->title, g->title_len);
        send_packet_group_peer(m, env, friendcon_id, PACKET_ID_DIRECT_CONFERENCE, group_num,
                               title_packet, title_packet_size);
    }

    return sent;
}

static int handle_send_peers(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                             Tox_Events_State *_Nullable events, uint32_t groupnumber,
                             const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length == 0 || m->net_crypto == nullptr) {
        return -1;
    }

    Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return -1;
    }

    const uint16_t entry_header = (uint16_t)(sizeof(uint16_t) + CRYPTO_PUBLIC_KEY_SIZE * 2U + 1U);
    uint16_t pos = 0;

    while ((uint16_t)(length - pos) >= entry_header) {
        uint16_t peer_num = 0;
        memcpy(&peer_num, data + pos, sizeof(peer_num));
        peer_num = net_ntohs(peer_num);
        pos += (uint16_t)sizeof(uint16_t);

        uint8_t real_pk[CRYPTO_PUBLIC_KEY_SIZE];
        uint8_t temp_pk[CRYPTO_PUBLIC_KEY_SIZE];
        memcpy(real_pk, data + pos, CRYPTO_PUBLIC_KEY_SIZE);
        memcpy(temp_pk, data + pos + CRYPTO_PUBLIC_KEY_SIZE, CRYPTO_PUBLIC_KEY_SIZE);

        if (g->status == GROUPCHAT_STATUS_VALID
                && pk_equal(real_pk, nc_get_self_public_key(m->net_crypto))) {
            g->peer_number = peer_num;
            g->status = GROUPCHAT_STATUS_CONNECTED;

            if (events != nullptr) {
                uint8_t conference_id[TOX_CONFERENCE_ID_SIZE];
                event_conference_id(g_c, groupnumber, conference_id);
                tox_events_handle_conference_connected(groupnumber, conference_id, events);
            }

            g->need_send_name = true;
        }

        const int peer_index = addpeer(g_c, m, env, events, groupnumber, real_pk, temp_pk, peer_num, false, true);

        g = get_group_c(g_c, groupnumber);

        if (g == nullptr) {
            return -1;
        }

        pos += (uint16_t)(CRYPTO_PUBLIC_KEY_SIZE * 2U);
        const uint8_t name_length = data[pos];
        pos += 1U;

        if (name_length > (uint16_t)(length - pos) || name_length > MAX_NAME_LENGTH) {
            return -1;
        }

        // Frozen peers have no index. We still need the peers after them.
        if (peer_index != -1 && g->peers != nullptr && (uint32_t)peer_index < g->peers_cap
                && !g->peers[peer_index].nick_updated) {
            setnick(g_c, events, groupnumber, peer_index, data + pos, name_length, true);
            g = get_group_c(g_c, groupnumber);

            if (g == nullptr) {
                return -1;
            }
        }

        pos += name_length;
    }

    return 0;
}

static void handle_direct_packet(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                 Tox_Events_State *_Nullable events, uint32_t groupnumber,
                                 const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length,
                                 uint32_t connection_index)
{
    if (length == 0 || connection_index >= MAX_GROUP_CONNECTIONS) {
        return;
    }

    Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return;
    }

    switch (data[0]) {
        case PEER_INTRODUCED_ID: {
            remove_connection_reason(m, env, g, (uint16_t)connection_index, GROUPCHAT_CONNECTION_REASON_INTRODUCING);
            break;
        }

        case PEER_QUERY_ID: {
            if (g->connections[connection_index].type != GROUPCHAT_CONNECTION_ONLINE) {
                return;
            }

            send_peers(m, env, g, g->connections[connection_index].number, g->connections[connection_index].group_number);
            break;
        }

        case PEER_RESPONSE_ID: {
            handle_send_peers(g_c, m, env, events, groupnumber, data + 1, (uint16_t)(length - 1U));
            break;
        }

        case PEER_TITLE_ID: {
            if (!g->title_fresh) {
                settitle(g_c, events, groupnumber, UINT32_MAX, data + 1, (uint16_t)(length - 1U));
            }

            break;
        }

        default: {
            break;
        }
    }
}

/** @brief Send message to all connections except receiver (if receiver isn't -1)
 *
 * NOTE: this function appends the group chat number to the data passed to it.
 *
 * @return number of messages sent.
 */
static unsigned int send_message_all_connections(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
        const Group_c *_Nonnull g,
        const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length, int receiver)
{
    uint16_t sent = 0;

    for (uint16_t i = 0; i < MAX_GROUP_CONNECTIONS; ++i) {
        if (g->connections[i].type != GROUPCHAT_CONNECTION_ONLINE) {
            continue;
        }

        if ((int)i == receiver) {
            continue;
        }

        if (send_packet_group_peer(m, env, g->connections[i].number, PACKET_ID_MESSAGE_CONFERENCE,
                                   g->connections[i].group_number, data, length)) {
            ++sent;
        }
    }

    return sent;
}

/** @brief Send lossy message to all connections except receiver (if receiver isn't -1)
 *
 * NOTE: this function appends the group chat number to the data passed to it.
 *
 * @return number of messages sent.
 */
static unsigned int send_lossy_all_connections(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
        const Group_c *_Nonnull g,
        const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length, int receiver)
{
    unsigned int sent = 0;
    unsigned int num_connected_closest = 0;
    unsigned int connected_closest[DESIRED_CLOSEST] = {0};

    for (unsigned int i = 0; i < MAX_GROUP_CONNECTIONS; ++i) {
        if (g->connections[i].type != GROUPCHAT_CONNECTION_ONLINE) {
            continue;
        }

        if ((int)i == receiver) {
            continue;
        }

        if ((g->connections[i].reasons & GROUPCHAT_CONNECTION_REASON_CLOSEST) != 0) {
            if (num_connected_closest < DESIRED_CLOSEST) {
                connected_closest[num_connected_closest] = i;
                ++num_connected_closest;
            }

            continue;
        }

        if (send_lossy_group_peer(m, env, g->connections[i].number, PACKET_ID_LOSSY_CONFERENCE,
                                  g->connections[i].group_number, data, length)) {
            ++sent;
        }
    }

    if (num_connected_closest == 0 || m->fr_c == nullptr) {
        return sent;
    }

    unsigned int to_send[2] = {0, 0};
    uint64_t comp_val_old[2] = {UINT64_MAX, UINT64_MAX};

    for (unsigned int i = 0; i < num_connected_closest; ++i) {
        const unsigned int conn_idx = connected_closest[i];

        if (conn_idx >= MAX_GROUP_CONNECTIONS) {
            continue;
        }

        uint8_t real_pk[CRYPTO_PUBLIC_KEY_SIZE] = {0};
        get_friendcon_public_keys(real_pk, nullptr, m->fr_c, g->connections[conn_idx].number);
        const uint64_t comp_val = calculate_comp_value(g->real_pk, real_pk);

        for (uint8_t j = 0; j < 2; ++j) {
            if (j > 0 ? (comp_val > comp_val_old[j]) : (comp_val < comp_val_old[j])) {
                to_send[j] = conn_idx;
                comp_val_old[j] = comp_val;
            }
        }
    }

    for (uint8_t j = 0; j < 2; ++j) {
        if (j > 0 && to_send[1] == to_send[0]) {
            break;
        }

        if (to_send[j] < MAX_GROUP_CONNECTIONS
                && send_lossy_group_peer(m, env, g->connections[to_send[j]].number, PACKET_ID_LOSSY_CONFERENCE,
                                         g->connections[to_send[j]].group_number, data, length)) {
            ++sent;
        }
    }

    return sent;
}

/** @brief Send data of len with message_id to groupnumber.
 *
 * @return number of peers it was sent to on success.
 * @retval -1 if groupnumber is invalid.
 * @retval -2 if message is too long.
 * @retval -3 if we are not connected to the group.
 * @retval -4 if message failed to send.
 */
static int send_message_group(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                              uint32_t groupnumber, uint8_t message_id,
                              const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(len) data, uint16_t len)
{
    assert(len == 0 || data != nullptr);
    Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return -1;
    }

    if (len > MAX_GROUP_MESSAGE_DATA_LEN) {
        return -2;
    }

    if (g->status != GROUPCHAT_STATUS_CONNECTED || count_connected(g) == 0) {
        return -3;
    }

    const uint16_t packet_size = (uint16_t)(sizeof(uint16_t) + sizeof(uint32_t) + 1U + len);
    uint8_t packet[MAX_CRYPTO_DATA_SIZE];
    const uint16_t peer_num = net_htons(g->peer_number);
    memcpy(packet, &peer_num, sizeof(peer_num));

    ++g->message_number;

    if (g->message_number == 0) {
        ++g->message_number;
    }

    const uint32_t message_num = net_htonl(g->message_number);
    memcpy(packet + sizeof(uint16_t), &message_num, sizeof(message_num));

    packet[sizeof(uint16_t) + sizeof(uint32_t)] = message_id;

    if (len != 0 && data != nullptr) {
        memcpy(packet + sizeof(uint16_t) + sizeof(uint32_t) + 1U, data, len);
    }

    const unsigned int ret = send_message_all_connections(m, env, g, packet, packet_size, -1);

    if (ret == 0) {
        return -4;
    }

    return (int)ret;
}

/** @brief send a group message
 * @retval 0 on success
 * @see send_message_group for error codes.
 */
int group_message_send(Group_Chats *g_c, Messenger *m, const Messenger_Env *env,
                       Tox_Events_State *events, uint32_t groupnumber,
                       const uint8_t *TOX_COUNTED_BY(length) message, uint16_t length)
{
    (void)events;
    const int ret = send_message_group(g_c, m, env, groupnumber, PACKET_ID_MESSAGE, message, length);

    if (ret > 0) {
        return 0;
    }

    return ret;
}

/** @brief send a group action
 * @retval 0 on success
 * @see send_message_group for error codes.
 */
int group_action_send(Group_Chats *g_c, Messenger *m, const Messenger_Env *env,
                      Tox_Events_State *events, uint32_t groupnumber,
                      const uint8_t *TOX_COUNTED_BY(length) action, uint16_t length)
{
    (void)events;
    const int ret = send_message_group(g_c, m, env, groupnumber, PACKET_ID_ACTION, action, length);

    if (ret > 0) {
        return 0;
    }

    return ret;
}

/** @brief High level function to send custom lossy packets.
 *
 * @retval -1 on failure.
 * @retval 0 on success.
 */
int send_group_lossy_packet(const Group_Chats *g_c, Messenger *m, const Messenger_Env *env,
                            Tox_Events_State *events, uint32_t groupnumber,
                            const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length)
{
    (void)events;
    if (1U + sizeof(uint16_t) + sizeof(uint16_t) * 2U + length > MAX_CRYPTO_DATA_SIZE) {
        return -1;
    }

    Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return -1;
    }

    const uint16_t packet_size = (uint16_t)(sizeof(uint16_t) * 2U + length);
    uint8_t packet[MAX_CRYPTO_DATA_SIZE];
    const uint16_t peer_number = net_htons(g->peer_number);
    memcpy(packet, &peer_number, sizeof(uint16_t));
    const uint16_t message_num = net_htons(g->lossy_message_number);
    memcpy(packet + sizeof(uint16_t), &message_num, sizeof(uint16_t));

    if (length > 0) {
        memcpy(packet + sizeof(uint16_t) * 2U, data, length);
    }

    if (send_lossy_all_connections(m, env, g, packet, packet_size, -1) == 0) {
        return -1;
    }

    ++g->lossy_message_number;
    return 0;
}

/** @brief Find where a message's info goes in `peer->last_message_infos`.
 *
 * @return the index, or -1 if the message should not be processed.
 */
static int find_message_slot_or_reject(uint32_t message_number, uint8_t message_id, const Group_Peer *_Nonnull peer)
{
    const bool ignore_older = message_id == GROUP_MESSAGE_NAME_ID || message_id == GROUP_MESSAGE_TITLE_ID;

    uint8_t i;
    const uint8_t count = peer->num_last_message_infos <= MAX_LAST_MESSAGE_INFOS
                          ? peer->num_last_message_infos : (uint8_t)MAX_LAST_MESSAGE_INFOS;

    for (i = 0; i < count; ++i) {
        const Message_Info *const info = &peer->last_message_infos[i];

        if (message_number - (info->message_number + 1U) <= ((uint32_t)1 << 31)) {
            break;
        }

        if (message_number == info->message_number) {
            return -1;
        }

        if (ignore_older && message_id == info->message_id) {
            return -1;
        }
    }

    return i;
}

/** @brief Stores message info in `peer->last_message_infos`.
 *
 * @retval true if message should be processed.
 * @retval false otherwise.
 */
static bool check_message_info(uint32_t message_number, uint8_t message_id, Group_Peer *_Nonnull peer)
{
    const int slot = find_message_slot_or_reject(message_number, message_id, peer);

    if (slot < 0 || (uint32_t)slot >= MAX_LAST_MESSAGE_INFOS) {
        return false;
    }

    if (peer->num_last_message_infos < MAX_LAST_MESSAGE_INFOS) {
        ++peer->num_last_message_infos;
    }

    for (uint8_t i = (uint8_t)(peer->num_last_message_infos - 1U); i > (uint8_t)slot; --i) {
        peer->last_message_infos[i] = peer->last_message_infos[i - 1U];
    }

    peer->last_message_infos[slot].message_number = message_number;
    peer->last_message_infos[slot].message_id = message_id;

    return true;
}

static void handle_message_packet_group(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                        Tox_Events_State *_Nullable events, uint32_t groupnumber,
                                        const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length,
                                        int connection_index)
{
    if (length < sizeof(uint16_t) + sizeof(uint32_t) + 1U
            || connection_index < 0 || (uint32_t)connection_index >= MAX_GROUP_CONNECTIONS) {
        return;
    }

    Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr || m->fr_c == nullptr) {
        return;
    }

    uint16_t peer_number = 0;
    memcpy(&peer_number, data, sizeof(uint16_t));
    peer_number = net_ntohs(peer_number);

    uint32_t message_number = 0;
    memcpy(&message_number, data + sizeof(uint16_t), sizeof(message_number));
    message_number = net_ntohl(message_number);

    const uint16_t header_len = (uint16_t)(sizeof(uint16_t) + sizeof(message_number) + 1U);
    const uint8_t message_id = data[sizeof(uint16_t) + sizeof(message_number)];
    const uint8_t *msg_data = data + header_len;
    const uint16_t msg_data_len = (uint16_t)(length - header_len);

    const bool ignore_frozen = message_id == GROUP_MESSAGE_FREEZE_PEER_ID;

    const int index = ignore_frozen ? get_peer_index(g, peer_number)
                      : note_peer_active(g_c, env, events, groupnumber, peer_number);

    g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return;
    }

    if (index == -1 || g->peers == nullptr || (uint32_t)index >= g->peers_cap) {
        if (ignore_frozen) {
            return;
        }

        if (g->connections[connection_index].type != GROUPCHAT_CONNECTION_ONLINE) {
            return;
        }

        /* If we don't know the peer this packet came from, then we query the
         * list of peers from the relaying peer.
         * (They wouldn't have relayed it if they didn't know the peer.) */
        send_peer_query(m, env, g->connections[connection_index].number, g->connections[connection_index].group_number);
        return;
    }

    if (g->num_introducer_connections > 0 && count_connected(g) > DESIRED_CLOSEST) {
        for (uint16_t i = 0; i < MAX_GROUP_CONNECTIONS; ++i) {
            if (g->connections[i].type == GROUPCHAT_CONNECTION_NONE
                    || (g->connections[i].reasons & GROUPCHAT_CONNECTION_REASON_INTRODUCER) == 0
                    || (int)i == connection_index) {
                continue;
            }

            uint8_t real_pk[CRYPTO_PUBLIC_KEY_SIZE] = {0};
            get_friendcon_public_keys(real_pk, nullptr, m->fr_c, g->connections[i].number);

            if (pk_equal(g->peers[index].real_pk, real_pk)) {
                /* Received message from peer relayed via another peer, so
                 * the introduction was successful */
                remove_connection_reason(m, env, g, i, GROUPCHAT_CONNECTION_REASON_INTRODUCER);
            }
        }
    }

    if (!check_message_info(message_number, message_id, &g->peers[index])) {
        return;
    }

    uint8_t real_pk[CRYPTO_PUBLIC_KEY_SIZE] = {0};
    get_friendcon_public_keys(real_pk, nullptr, m->fr_c, g->connections[connection_index].number);
    const bool direct_from_sender = pk_equal(g->peers[index].real_pk, real_pk);

    switch (message_id) {
        case GROUP_MESSAGE_PING_ID: {
            break;
        }

        case GROUP_MESSAGE_NEW_PEER_ID: {
            if (msg_data_len != GROUP_MESSAGE_NEW_PEER_LENGTH) {
                return;
            }

            uint16_t new_peer_number = 0;
            memcpy(&new_peer_number, msg_data, sizeof(uint16_t));
            new_peer_number = net_ntohs(new_peer_number);
            uint8_t new_real_pk[CRYPTO_PUBLIC_KEY_SIZE];
            uint8_t new_temp_pk[CRYPTO_PUBLIC_KEY_SIZE];
            memcpy(new_real_pk, msg_data + sizeof(uint16_t), CRYPTO_PUBLIC_KEY_SIZE);
            memcpy(new_temp_pk, msg_data + sizeof(uint16_t) + CRYPTO_PUBLIC_KEY_SIZE, CRYPTO_PUBLIC_KEY_SIZE);
            addpeer(g_c, m, env, events, groupnumber, new_real_pk, new_temp_pk, new_peer_number, true, true);
            break;
        }

        case GROUP_MESSAGE_KILL_PEER_ID:
        case GROUP_MESSAGE_FREEZE_PEER_ID: {
            if (msg_data_len != GROUP_MESSAGE_KILL_PEER_LENGTH) {
                return;
            }

            uint16_t kill_peer_number = 0;
            memcpy(&kill_peer_number, msg_data, sizeof(uint16_t));
            kill_peer_number = net_ntohs(kill_peer_number);

            if (peer_number == kill_peer_number) {
                if (message_id == GROUP_MESSAGE_KILL_PEER_ID) {
                    delpeer(g_c, m, env, events, groupnumber, index);
                } else {
                    freeze_peer(g_c, m, env, events, groupnumber, index);
                }
            } else {
                return;
                // TODO(irungentoo):
            }

            break;
        }

        case GROUP_MESSAGE_NAME_ID: {
            if (!setnick(g_c, events, groupnumber, index, msg_data, msg_data_len, true)) {
                return;
            }

            break;
        }

        case GROUP_MESSAGE_TITLE_ID: {
            if (!settitle(g_c, events, groupnumber, (uint32_t)index, msg_data, msg_data_len)) {
                return;
            }

            break;
        }

        case PACKET_ID_MESSAGE: {
            if (msg_data_len == 0) {
                return;
            }

            if (events != nullptr) {
                uint8_t conference_id[TOX_CONFERENCE_ID_SIZE];
                event_conference_id(g_c, groupnumber, conference_id);
                uint8_t peer_public_key[TOX_PUBLIC_KEY_SIZE];
                event_conference_peer_public_key(g_c, groupnumber, (uint32_t)index, peer_public_key);
                tox_events_handle_conference_message(groupnumber, conference_id, (uint32_t)index,
                                                     peer_public_key, TOX_MESSAGE_TYPE_NORMAL,
                                                     msg_data, msg_data_len, events);
            }

            break;
        }

        case PACKET_ID_ACTION: {
            if (msg_data_len == 0) {
                return;
            }

            if (events != nullptr) {
                uint8_t conference_id[TOX_CONFERENCE_ID_SIZE];
                event_conference_id(g_c, groupnumber, conference_id);
                uint8_t peer_public_key[TOX_PUBLIC_KEY_SIZE];
                event_conference_peer_public_key(g_c, groupnumber, (uint32_t)index, peer_public_key);
                tox_events_handle_conference_message(groupnumber, conference_id, (uint32_t)index,
                                                     peer_public_key, TOX_MESSAGE_TYPE_ACTION,
                                                     msg_data, msg_data_len, events);
            }

            break;
        }

        default: {
            return;
        }
    }

    /* If the packet was received from the peer who sent the message, relay it
     * back. When the sender only has one group connection (e.g. because there
     * are only two peers in the group), this is the only way for them to
     * receive their own message. */
    g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return;
    }

    send_message_all_connections(m, env, g, data, length, direct_from_sender ? -1 : connection_index);
}

int group_handle_packet(Group_Chats *g_c, Messenger *m, const Messenger_Env *env,
                        Tox_Events_State *events, int friendcon_id,
                        const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length < 1U + sizeof(uint16_t) + 1U) {
        return -1;
    }

    if (data[0] == PACKET_ID_ONLINE_PACKET) {
        return handle_packet_online(g_c, m, env, friendcon_id, data + 1, (uint16_t)(length - 1U));
    }

    if (data[0] == PACKET_ID_REJOIN_CONFERENCE) {
        return handle_packet_rejoin(g_c, m, env, events, friendcon_id, data + 1, (uint16_t)(length - 1U));
    }

    uint16_t groupnumber = 0;
    memcpy(&groupnumber, data + 1, sizeof(uint16_t));
    groupnumber = net_ntohs(groupnumber);
    const Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return -1;
    }

    const int index = friend_in_connections(g, friendcon_id);

    if (index == -1) {
        return -1;
    }

    const uint16_t header_len = (uint16_t)(1U + sizeof(uint16_t));

    if (data[0] == PACKET_ID_DIRECT_CONFERENCE) {
        handle_direct_packet(g_c, m, env, events, groupnumber, data + header_len,
                             (uint16_t)(length - header_len), (uint32_t)index);
        return 0;
    }

    if (data[0] == PACKET_ID_MESSAGE_CONFERENCE) {
        handle_message_packet_group(g_c, m, env, events, groupnumber, data + header_len,
                                    (uint16_t)(length - header_len), index);
        return 0;
    }

    return -1;
}

/** @brief Did we already receive the lossy packet or not.
 *
 * @retval -1 on failure.
 * @retval 0 if packet was not received.
 * @retval 1 if packet was received.
 *
 * TODO(irungentoo): test this
 */
static int lossy_packet_not_received(const Group_c *_Nonnull g, int peer_index, uint16_t message_number)
{
    if (peer_index < 0 || g->peers == nullptr || (uint32_t)peer_index >= g->peers_cap) {
        return -1;
    }

    if (g->peers[peer_index].bottom_lossy_number == g->peers[peer_index].top_lossy_number) {
        g->peers[peer_index].top_lossy_number = message_number;
        g->peers[peer_index].bottom_lossy_number = (uint16_t)(message_number - (MAX_LOSSY_COUNT - 1U));
        g->peers[peer_index].recv_lossy[message_number % MAX_LOSSY_COUNT] = 1;
        return 0;
    }

    if ((uint16_t)(message_number - g->peers[peer_index].bottom_lossy_number) < MAX_LOSSY_COUNT) {
        if (g->peers[peer_index].recv_lossy[message_number % MAX_LOSSY_COUNT] != 0) {
            return 1;
        }

        g->peers[peer_index].recv_lossy[message_number % MAX_LOSSY_COUNT] = 1;
        return 0;
    }

    if ((uint16_t)(message_number - g->peers[peer_index].bottom_lossy_number) > (1U << 15)) {
        return -1;
    }

    const uint16_t top_distance = (uint16_t)(message_number - g->peers[peer_index].top_lossy_number);

    if (top_distance >= MAX_LOSSY_COUNT) {
        memset(g->peers[peer_index].recv_lossy, 0, sizeof(g->peers[peer_index].recv_lossy));
    } else {  // top_distance < MAX_LOSSY_COUNT
        for (unsigned int i = g->peers[peer_index].bottom_lossy_number;
                i != (unsigned int)g->peers[peer_index].bottom_lossy_number + top_distance;
                ++i) {
            g->peers[peer_index].recv_lossy[i % MAX_LOSSY_COUNT] = 0;
        }
    }

    g->peers[peer_index].top_lossy_number = message_number;
    g->peers[peer_index].bottom_lossy_number = (uint16_t)(message_number - (MAX_LOSSY_COUNT - 1U));
    g->peers[peer_index].recv_lossy[message_number % MAX_LOSSY_COUNT] = 1;

    return 0;
}

/** Does this group type make use of lossy packets? */
static bool type_uses_lossy(uint8_t type)
{
    return type == GROUPCHAT_TYPE_AV;
}

int group_handle_lossy_packet(Group_Chats *g_c, Messenger *m, const Messenger_Env *env,
                              Tox_Events_State *events, int friendcon_id,
                              const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length)
{
    (void)events;
    if (length < 1U + sizeof(uint16_t) * 3U + 1U) {
        return -1;
    }

    if (data[0] != PACKET_ID_LOSSY_CONFERENCE) {
        return -1;
    }

    uint16_t groupnumber = 0;
    uint16_t peer_number = 0;
    uint16_t message_number = 0;
    memcpy(&groupnumber, data + 1, sizeof(uint16_t));
    memcpy(&peer_number, data + 1 + sizeof(uint16_t), sizeof(uint16_t));
    memcpy(&message_number, data + 1 + sizeof(uint16_t) * 2U, sizeof(uint16_t));
    groupnumber = net_ntohs(groupnumber);
    peer_number = net_ntohs(peer_number);
    message_number = net_ntohs(message_number);

    const Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return -1;
    }

    if (!type_uses_lossy(g->type)) {
        return -1;
    }

    const int index = friend_in_connections(g, friendcon_id);

    if (index == -1) {
        return -1;
    }

    if (peer_number == g->peer_number) {
        return -1;
    }

    const int peer_index = get_peer_index(g, peer_number);

    if (peer_index == -1 || g->peers == nullptr || (uint32_t)peer_index >= g->peers_cap) {
        return -1;
    }

    if (lossy_packet_not_received(g, peer_index, message_number) != 0) {
        return -1;
    }

    const uint16_t lossy_offset = (uint16_t)(1U + sizeof(uint16_t) * 3U);
    const uint8_t message_id = data[lossy_offset];
    const uint8_t *lossy_data = data + lossy_offset + 1U;
    const uint16_t lossy_length = (uint16_t)(length - lossy_offset - 1U);

    send_lossy_all_connections(m, env, g, data + 1 + sizeof(uint16_t),
                               (uint16_t)(length - (1U + sizeof(uint16_t))), index);

    lossy_packet_cb *const handler = g_c->lossy_packethandlers[message_id];

    if (handler == nullptr) {
        return -1;
    }

    if (handler(g->av_id, groupnumber, (uint32_t)peer_index, g->peers[peer_index].av_id,
                lossy_data, lossy_length) == -1) {
        return -1;
    }

    return 0;
}

/** @brief Set the AV handle ID tied to the group chat.
 *
 * @retval 0 on success.
 * @retval -1 on failure.
 */
int group_set_av_id(Group_Chats *g_c, uint32_t groupnumber, int32_t av_id)
{
    Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return -1;
    }

    g->av_id = av_id;
    return 0;
}

/** @brief Set the AV handle ID tied to the group peer.
 *
 * @retval 0 on success.
 * @retval -1 on failure.
 */
int group_peer_set_av_id(Group_Chats *g_c, uint32_t groupnumber, uint32_t peernumber, int32_t peer_av_id)
{
    Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return -1;
    }

    if (g->peers == nullptr || peernumber >= g->num_peers || peernumber >= g->peers_cap) {
        return -1;
    }

    g->peers[peernumber].av_id = peer_av_id;
    return 0;
}

/** @brief Return the AV handle ID tied to the group chat previously set by group_set_av_id.
 *
 * @retval -1 on failure or unset.
 * @return av_id on success.
 */
int32_t group_get_av_id(const Group_Chats *g_c, uint32_t groupnumber)
{
    const Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return -1;
    }

    return g->av_id;
}

/** @brief Return the AV handle ID tied to the group chat peer previously set by group_peer_set_av_id.
 *
 * @retval -1 on failure or unset.
 * @return peer_av_id on success.
 */
int32_t group_peer_get_av_id(const Group_Chats *g_c, uint32_t groupnumber, uint32_t peernumber)
{
    const Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return -1;
    }

    if (g->peers == nullptr || peernumber >= g->num_peers || peernumber >= g->peers_cap) {
        return -1;
    }

    return g->peers[peernumber].av_id;
}

/** Interval in seconds to send ping messages */
#define GROUP_PING_INTERVAL 20U

static bool ping_groupchat(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                           uint32_t groupnumber)
{
    Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return false;
    }

    if (mono_time_is_timeout(env->mono_time, g->last_sent_ping, GROUP_PING_INTERVAL)) {
        if (group_ping_send(g_c, m, env, groupnumber)) {
            g = get_group_c(g_c, groupnumber);

            if (g == nullptr) {
                return false;
            }

            g->last_sent_ping = mono_time_get(env->mono_time);
        }
    }

    return true;
}

/** Seconds of inactivity after which to freeze a peer */
#define FREEZE_TIMEOUT (GROUP_PING_INTERVAL * 3U)

static bool groupchat_freeze_timedout(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                      Tox_Events_State *_Nullable events, uint32_t groupnumber)
{
    Group_c *g = get_group_c(g_c, groupnumber);

    if (g == nullptr) {
        return false;
    }

    for (uint32_t i = 0; i < g->num_peers; ++i) {
        if (g->peers == nullptr || i >= g->peers_cap) {
            break;
        }

        if (g->peers[i].peer_number == g->peer_number) {
            continue;
        }

        if (mono_time_is_timeout(env->mono_time, g->peers[i].last_active, FREEZE_TIMEOUT)) {
            freeze_peer(g_c, m, env, events, groupnumber, (int)i);
            g = get_group_c(g_c, groupnumber);

            if (g == nullptr) {
                return false;
            }
        }
    }

    if (g->num_peers <= 1) {
        g->title_fresh = false;
    }

    return true;
}

/** Push non-empty slots to start. */
static void squash_connections(Group_c *_Nonnull g)
{
    uint16_t num_connected = 0;

    for (uint16_t i = 0; i < MAX_GROUP_CONNECTIONS; ++i) {
        if (g->connections[i].type != GROUPCHAT_CONNECTION_NONE) {
            g->connections[num_connected] = g->connections[i];
            ++num_connected;
        }
    }

    for (uint16_t i = num_connected; i < MAX_GROUP_CONNECTIONS; ++i) {
        g->connections[i].type = GROUPCHAT_CONNECTION_NONE;
    }
}

#define MIN_EMPTY_CONNECTIONS (1U + MAX_GROUP_CONNECTIONS / 10U)

static uint16_t empty_connection_count(const Group_c *_Nonnull g)
{
    uint16_t to_clear = MIN_EMPTY_CONNECTIONS;

    for (uint16_t i = 0; i < MAX_GROUP_CONNECTIONS; ++i) {
        if (g->connections[i].type == GROUPCHAT_CONNECTION_NONE) {
            --to_clear;

            if (to_clear == 0) {
                break;
            }
        }
    }

    return to_clear;
}

/**
 * @brief Remove old connections as necessary to ensure we have space for new
 *   connections.
 *
 * This invalidates connections array indices (which is
 * why we do this periodically rather than on adding a connection).
 */
static void clean_connections(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Group_c *_Nonnull g)
{
    for (uint16_t to_clear = empty_connection_count(g); to_clear > 0; --to_clear) {
        // Remove a connection. Prefer non-closest connections, and given
        // that prefer non-online connections, and given that prefer earlier
        // slots.
        uint16_t i = 0;

        while (i < MAX_GROUP_CONNECTIONS
                && (g->connections[i].type != GROUPCHAT_CONNECTION_CONNECTING
                    || (g->connections[i].reasons & GROUPCHAT_CONNECTION_REASON_CLOSEST) != 0)) {
            ++i;
        }

        if (i == MAX_GROUP_CONNECTIONS) {
            i = 0;

            while (i < MAX_GROUP_CONNECTIONS - to_clear
                    && (g->connections[i].type != GROUPCHAT_CONNECTION_ONLINE
                        || (g->connections[i].reasons & GROUPCHAT_CONNECTION_REASON_CLOSEST) != 0)) {
                ++i;
            }
        }

        if (i < MAX_GROUP_CONNECTIONS && g->connections[i].type != GROUPCHAT_CONNECTION_NONE) {
            remove_connection(m, env, g, i);
        }
    }

    squash_connections(g);
}

/** Send current name (set in messenger) to all online groups. */
void send_name_all_groups(Group_Chats *g_c, Messenger *m, const Messenger_Env *env,
                          Tox_Events_State *events)
{
    const uint16_t limit = min_u16(g_c->num_chats, g_c->chats_capacity);
    const uint16_t name_len = min_u16(m->name_length, MAX_NAME_LENGTH);
    uint8_t self_name[MAX_NAME_LENGTH] = {0};

    if (name_len > 0) {
        memcpy(self_name, m->name, name_len);
    }

    for (uint16_t i = 0; i < limit; ++i) {
        Group_c *g = get_group_c(g_c, i);

        if (g == nullptr) {
            continue;
        }

        if (g->status == GROUPCHAT_STATUS_CONNECTED) {
            const int peer_index = peer_in_group(g, g->real_pk);

            if (peer_index != -1) {
                setnick(g_c, events, i, peer_index, self_name, name_len, false);
            }

            group_name_send(g_c, m, env, i, self_name, name_len);
            g = get_group_c(g_c, i);

            if (g != nullptr) {
                g->need_send_name = false;
            }
        }
    }
}

#define SAVED_PEER_SIZE_CONSTANT (2U * CRYPTO_PUBLIC_KEY_SIZE + sizeof(uint16_t) + sizeof(uint64_t) + 1U)

static uint32_t saved_peer_size(const Group_Peer *_Nonnull peer)
{
    return (uint32_t)(SAVED_PEER_SIZE_CONSTANT + peer->nick_len);
}

/** @brief Save a peer in data, which has length bytes of room.
 *
 * @return how many bytes it wrote, or 0 if it doesn't fit.
 */
static uint32_t save_peer(const Group_Peer *_Nonnull peer,
                          uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length)
{
    const uint32_t size = saved_peer_size(peer);

    if (length < size || peer->nick_len > MAX_NAME_LENGTH) {
        return 0;
    }

    uint32_t pos = 0;

    memcpy(data + pos, peer->real_pk, CRYPTO_PUBLIC_KEY_SIZE);
    pos += CRYPTO_PUBLIC_KEY_SIZE;

    memcpy(data + pos, peer->temp_pk, CRYPTO_PUBLIC_KEY_SIZE);
    pos += CRYPTO_PUBLIC_KEY_SIZE;

    host_to_lendian_bytes16(data + pos, peer->peer_number);
    pos += sizeof(uint16_t);

    host_to_lendian_bytes64(data + pos, peer->last_active);
    pos += sizeof(uint64_t);

    // TODO(iphydf): This looks broken: nick_len can be > 255.
    data[pos] = peer->nick_len;
    ++pos;

    if (peer->nick_len > 0) {
        memcpy(data + pos, peer->nick, peer->nick_len);
        pos += peer->nick_len;
    }

    return pos;
}

#define SAVED_CONF_SIZE_CONSTANT (1U + GROUP_ID_LENGTH + sizeof(uint32_t) \
      + sizeof(uint16_t) + sizeof(uint16_t) + sizeof(uint32_t) + 1U)

static uint32_t saved_conf_size(const Group_c *_Nonnull g)
{
    uint32_t len = (uint32_t)(SAVED_CONF_SIZE_CONSTANT + g->title_len);

    if (g->peers != nullptr) {
        const uint32_t num_peers = min_u32(g->num_peers, g->peers_cap);

        for (uint32_t j = 0; j < num_peers; ++j) {
            const Group_Peer *peer = &g->peers[j];

            if (pk_equal(peer->real_pk, g->real_pk)) {
                continue;
            }

            len += saved_peer_size(peer);
        }
    }

    if (g->frozen != nullptr) {
        const uint32_t num_frozen = min_u32(g->num_frozen, g->frozen_cap);

        for (uint32_t j = 0; j < num_frozen; ++j) {
            const Group_Peer *peer = &g->frozen[j];

            if (pk_equal(peer->real_pk, g->real_pk)) {
                continue;
            }

            len += saved_peer_size(peer);
        }
    }

    return len;
}

/**
 * Save a future message number. The save will remain valid until we have sent
 * this many more messages.
 */
#define SAVE_OFFSET_MESSAGE_NUMBER (1U << 16)
#define SAVE_OFFSET_LOSSY_MESSAGE_NUMBER (1U << 13)

/** @brief Save a conference in data, which has length bytes of room.
 *
 * @return how many bytes it wrote, or 0 if it doesn't fit.
 */
static uint32_t save_conf(const Group_c *_Nonnull g,
                          uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length)
{
    const uint32_t header_size = (uint32_t)(SAVED_CONF_SIZE_CONSTANT + g->title_len);

    if (length < header_size || g->title_len > MAX_NAME_LENGTH) {
        return 0;
    }

    uint32_t pos = 0;

    data[pos] = g->type;
    ++pos;

    memcpy(data + pos, g->id, GROUP_ID_LENGTH);
    pos += GROUP_ID_LENGTH;

    host_to_lendian_bytes32(data + pos, g->message_number + SAVE_OFFSET_MESSAGE_NUMBER);
    pos += sizeof(uint32_t);

    host_to_lendian_bytes16(data + pos, (uint16_t)(g->lossy_message_number + SAVE_OFFSET_LOSSY_MESSAGE_NUMBER));
    pos += sizeof(uint16_t);

    host_to_lendian_bytes16(data + pos, g->peer_number);
    pos += sizeof(uint16_t);

    const uint32_t numsaved_pos = pos;
    pos += sizeof(uint32_t);

    data[pos] = g->title_len;
    ++pos;

    if (g->title_len > 0) {
        memcpy(data + pos, g->title, g->title_len);
        pos += g->title_len;
    }

    uint32_t numsaved = 0;

    if (g->peers != nullptr) {
        const uint32_t num_peers = min_u32(g->num_peers, g->peers_cap);

        for (uint32_t j = 0; j < num_peers; ++j) {
            const Group_Peer *peer = &g->peers[j];

            if (pk_equal(peer->real_pk, g->real_pk)) {
                continue;
            }

            const uint32_t peer_size = save_peer(peer, data + pos, length - pos);

            if (peer_size == 0) {
                return 0;
            }

            pos += peer_size;
            ++numsaved;
        }
    }

    if (g->frozen != nullptr) {
        const uint32_t num_frozen = min_u32(g->num_frozen, g->frozen_cap);

        for (uint32_t j = 0; j < num_frozen; ++j) {
            const Group_Peer *peer = &g->frozen[j];

            if (pk_equal(peer->real_pk, g->real_pk)) {
                continue;
            }

            const uint32_t peer_size = save_peer(peer, data + pos, length - pos);

            if (peer_size == 0) {
                return 0;
            }

            pos += peer_size;
            ++numsaved;
        }
    }

    host_to_lendian_bytes32(data + numsaved_pos, numsaved);

    return pos;
}

static uint32_t conferences_section_size(const Group_Chats *_Nonnull g_c)
{
    uint32_t len = 0;
    const uint16_t limit = min_u16(g_c->num_chats, g_c->chats_capacity);

    for (uint16_t i = 0; i < limit; ++i) {
        const Group_c *g = get_group_c(g_c, i);

        if (g == nullptr || g->status != GROUPCHAT_STATUS_CONNECTED) {
            continue;
        }

        len += saved_conf_size(g);
    }

    return len;
}

uint32_t conferences_size(const Group_Chats *g_c)
{
    return (uint32_t)(2U * sizeof(uint32_t)) + conferences_section_size(g_c);
}

uint32_t conferences_save(const Group_Chats *g_c,
                          uint8_t *TOX_COUNTED_BY(length) data, uint32_t length)
{
    const uint32_t len = conferences_section_size(g_c);

    if (length < STATE_SECTION_HEADER_SIZE || length - STATE_SECTION_HEADER_SIZE < len) {
        return 0;
    }

    state_write_section_header(data, STATE_COOKIE_TYPE, len, STATE_TYPE_CONFERENCES);
    uint32_t written = STATE_SECTION_HEADER_SIZE;
    const uint16_t limit = min_u16(g_c->num_chats, g_c->chats_capacity);

    for (uint16_t i = 0; i < limit; ++i) {
        const Group_c *g = get_group_c(g_c, i);

        if (g == nullptr || g->status != GROUPCHAT_STATUS_CONNECTED) {
            continue;
        }

        const uint32_t conf_size = save_conf(g, data + written, length - written);

        if (conf_size == 0) {
            return 0;
        }

        written += conf_size;
    }

    return written;
}

/**
 * @brief load_group Load a Group section from a save file
 * @param g Group to load
 * @param m Reference to Messenger
 * @param data Start of the data to deserialize
 * @param length Length of data
 * @return 0 on error, number of consumed bytes otherwise
 */
static uint32_t load_group(Group_c *_Nonnull g, const Messenger *_Nonnull m,
                           const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length)
{
    if (length < SAVED_CONF_SIZE_CONSTANT || m->net_crypto == nullptr) {
        return 0;
    }

    // Initialize to default values so we can unconditionally free in case of an error
    setup_conference(g);

    uint32_t pos = 0;

    g->type = data[pos];
    ++pos;

    memcpy(g->id, data + pos, GROUP_ID_LENGTH);
    pos += GROUP_ID_LENGTH;

    lendian_bytes_to_host32(&g->message_number, data + pos);
    pos += sizeof(uint32_t);

    lendian_bytes_to_host16(&g->lossy_message_number, data + pos);
    pos += sizeof(uint16_t);

    lendian_bytes_to_host16(&g->peer_number, data + pos);
    pos += sizeof(uint16_t);

    uint32_t num_frozen = 0;
    lendian_bytes_to_host32(&num_frozen, data + pos);
    pos += sizeof(uint32_t);

    const uint8_t title_len = data[pos];

    if (title_len > MAX_NAME_LENGTH) {
        return 0;
    }

    ++pos;

    if (length - pos < title_len) {
        return 0;
    }

    if (title_len > 0) {
        memcpy(g->title, data + pos, title_len);
        pos += title_len;
    }

    g->title_len = title_len;

    for (uint32_t j = 0; j < num_frozen; ++j) {
        if (length - pos < SAVED_PEER_SIZE_CONSTANT) {
            return 0;
        }

        // Check data consistency before allocating memory.
        if (!realloc_frozen(g, j + 1U)) {
            // Memory allocation failure
            return 0;
        }

        if (g->frozen == nullptr || j >= g->frozen_cap) {
            return 0;
        }

        Group_Peer *peer = &g->frozen[j];
        *peer = make_empty_group_peer();

        pk_copy(peer->real_pk, data + pos);
        pos += CRYPTO_PUBLIC_KEY_SIZE;
        pk_copy(peer->temp_pk, data + pos);
        pos += CRYPTO_PUBLIC_KEY_SIZE;

        lendian_bytes_to_host16(&peer->peer_number, data + pos);
        pos += sizeof(uint16_t);

        lendian_bytes_to_host64(&peer->last_active, data + pos);
        pos += sizeof(uint64_t);

        const uint8_t nick_len = data[pos];

        if (nick_len > MAX_NAME_LENGTH) {
            return 0;
        }

        ++pos;

        if (length - pos < nick_len) {
            return 0;
        }

        if (nick_len > 0) {
            memcpy(peer->nick, data + pos, nick_len);
            pos += nick_len;
        }

        peer->nick_len = nick_len;

        // NOTE: this relies on friends being loaded before conferences.
        peer->is_friend = getfriend_id(m, peer->real_pk) != -1;
        ++g->num_frozen;
    }

    if (num_frozen > g->maxfrozen) {
        g->maxfrozen = num_frozen;
    }

    g->status = GROUPCHAT_STATUS_CONNECTED;

    pk_copy(g->real_pk, nc_get_self_public_key(m->net_crypto));

    return pos;
}

static State_Load_Status load_conferences_helper(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m,
        const Messenger_Env *_Nonnull env, Tox_Events_State *_Nullable events,
        const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length)
{
    if (m->dht == nullptr) {
        return STATE_LOAD_STATUS_ERROR;
    }

    uint32_t pos = 0;

    while (length - pos >= SAVED_CONF_SIZE_CONSTANT) {
        const int32_t groupnumber = create_group_chat(g_c);

        if (groupnumber == -1 || g_c->chats == nullptr || (uint32_t)groupnumber >= g_c->chats_capacity) {
            // If this fails there's a serious problem, don't bother with cleanup
            LOGGER_ERROR(env->log, "conference creation failed");
            return STATE_LOAD_STATUS_ERROR;
        }

        Group_c *g = &g_c->chats[groupnumber];

        const uint32_t consumed = load_group(g, m, data + pos, length - pos);

        if (consumed == 0) {
            // remove partially loaded stuff, wipe_group_chat must be able to wipe a partially loaded group
            if (!wipe_group_chat(g_c, (uint32_t)groupnumber)) {
                LOGGER_ERROR(env->log, "failed to wipe partially loaded conference %d", groupnumber);
            }

            LOGGER_ERROR(env->log, "conference loading failed");
            return STATE_LOAD_STATUS_ERROR;
        }

        pos += consumed;

        uint8_t self_real_pk[CRYPTO_PUBLIC_KEY_SIZE];
        uint8_t self_dht_pk[CRYPTO_PUBLIC_KEY_SIZE];
        pk_copy(self_real_pk, g->real_pk);
        pk_copy(self_dht_pk, dht_get_self_public_key(m->dht));
        const uint16_t self_peer_num = g->peer_number;

        const int peer_index = addpeer(g_c, m, env, events, (uint32_t)groupnumber, self_real_pk,
                                       self_dht_pk, self_peer_num, true, false);

        if (peer_index == -1) {
            LOGGER_ERROR(env->log, "adding peer %u failed", self_peer_num);
            return STATE_LOAD_STATUS_ERROR;
        }

        const uint16_t name_len = min_u16(m->name_length, MAX_NAME_LENGTH);
        setnick(g_c, events, (uint32_t)groupnumber, peer_index, m->name, name_len, false);
    }

    return STATE_LOAD_STATUS_CONTINUE;
}

static State_Load_Status load_conferences(Group_Chats *_Nonnull g_c, Messenger *_Nonnull m,
        const Messenger_Env *_Nonnull env, Tox_Events_State *_Nullable events,
        const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length)
{
    const State_Load_Status res = load_conferences_helper(g_c, m, env, events, data, length);

    if (res == STATE_LOAD_STATUS_CONTINUE) {
        return res;
    }

    // Loading failed, cleanup all Group_c

    // save locally, because wipe_group_chat(...) modifies it
    const uint16_t num_groups = g_c->num_chats;

    for (uint16_t i = 0; i < num_groups; ++i) {
        wipe_group_chat(g_c, i);
    }

    return res;
}

bool conferences_load_state_section(Group_Chats *g_c, Messenger *m, const Messenger_Env *env,
                                    Tox_Events_State *events,
                                    const uint8_t *TOX_COUNTED_BY(length) data, uint32_t length,
                                    uint16_t type, State_Load_Status *status)
{
    if (type != STATE_TYPE_CONFERENCES) {
        return false;
    }

    *status = load_conferences(g_c, m, env, events, data, length);
    return true;
}

/** Create new groupchat instance. */
Group_Chats *TOX_OWNED _Nullable new_groupchats(const Memory *mem)
{
    (void)mem;
    return (Group_Chats *)calloc(1, sizeof(Group_Chats));
}

/** main groupchats loop. */
void do_groupchats(Group_Chats *g_c, Messenger *m, const Messenger_Env *env,
                   Tox_Events_State *events)
{
    const uint16_t limit = min_u16(g_c->num_chats, g_c->chats_capacity);
    const uint16_t name_len = min_u16(m->name_length, MAX_NAME_LENGTH);
    uint8_t self_name[MAX_NAME_LENGTH] = {0};

    if (name_len > 0) {
        memcpy(self_name, m->name, name_len);
    }

    for (uint16_t i = 0; i < limit; ++i) {
        Group_c *g = get_group_c(g_c, i);

        if (g == nullptr) {
            continue;
        }

        if (g->status == GROUPCHAT_STATUS_CONNECTED) {
            connect_to_closest(g_c, m, env, i);
            ping_groupchat(g_c, m, env, i);
            groupchat_freeze_timedout(g_c, m, env, events, i);

            g = get_group_c(g_c, i);

            if (g == nullptr) {
                continue;
            }

            clean_connections(m, env, g);

            if (g->need_send_name) {
                group_name_send(g_c, m, env, i, self_name, name_len);
                g = get_group_c(g_c, i);

                if (g != nullptr) {
                    g->need_send_name = false;
                }
            }
        }
    }

    // TODO(irungentoo):
}

/** Free everything related with group chats. */
void kill_groupchats(Group_Chats *TOX_OWNED _Nullable g_c, Messenger *m, const Messenger_Env *env)
{
    if (g_c == nullptr) {
        return;
    }

    if (m != nullptr && env != nullptr) {
        const uint16_t count = g_c->num_chats;

        for (uint16_t i = 0; i < count; ++i) {
            del_groupchat(g_c, m, env, nullptr, i, false);
        }
    } else if (g_c->chats != nullptr) {
        const uint16_t limit = min_u16(g_c->num_chats, g_c->chats_capacity);

        for (uint16_t i = 0; i < limit; ++i) {
            Group_c *g = &g_c->chats[i];

            if (g->status == GROUPCHAT_STATUS_NONE) {
                continue;
            }

            if (g->peers != nullptr) {
                const uint32_t plimit = min_u32(g->num_peers, g->peers_cap);

                for (uint32_t j = 0; j < plimit; ++j) {
                    if (g->peer_on_leave != nullptr) {
                        g->peer_on_leave(g->av_id, i, g->peers[j].av_id);
                        g->peers[j].av_id = -1;
                    }
                }
            }

            if (g->group_on_delete != nullptr) {
                g->group_on_delete(g->av_id, i);
                g->av_id = -1;
            }
        }
    }

    const uint16_t old_cap = g_c->chats_capacity;
    Group_c *old_chats = TOX_TAKE(g_c->chats);
    TOX_SET(g_c->chats, g_c->chats_capacity, nullptr, 0);
    g_c->num_chats = 0;
    g_c->first_free = 0;

    if (old_chats != nullptr) {
        for (uint16_t i = 0; i < old_cap; ++i) {
            wipe_group_c(&old_chats[i]);
        }

        wipe_group_c(old_chats);
        free(old_chats);
    }

    free(g_c);
}

/**
 * @brief Return the number of chats in the instance m.
 *
 * You should use this to determine how much memory to allocate
 * for copy_chatlist.
 */
uint32_t count_chatlist(const Group_Chats *g_c)
{
    if (g_c->chats == nullptr) {
        return 0;
    }

    uint32_t ret = 0;
    const uint16_t limit = min_u16(g_c->num_chats, g_c->chats_capacity);

    for (uint16_t i = 0; i < limit; ++i) {
        if (g_c->chats[i].status != GROUPCHAT_STATUS_NONE) {
            ++ret;
        }
    }

    return ret;
}

/** @brief Copy a list of valid chat IDs into the array out_list.
 *
 * If out_list is NULL, returns 0.
 * Otherwise, returns the number of elements copied.
 * If the array was too small, the contents
 * of out_list will be truncated to list_size.
 */
uint32_t copy_chatlist(const Group_Chats *g_c,
                       uint32_t *TOX_COUNTED_BY_OR_NULL(list_size) out_list, uint32_t list_size)
{
    if (out_list == nullptr || g_c->chats == nullptr || g_c->num_chats == 0) {
        return 0;
    }

    uint32_t ret = 0;
    const uint16_t limit = min_u16(g_c->num_chats, g_c->chats_capacity);

    for (uint16_t i = 0; i < limit; ++i) {
        if (ret >= list_size) {
            break;  /* Abandon ship */
        }

        if (g_c->chats[i].status > GROUPCHAT_STATUS_NONE) {
            out_list[ret] = i;
            ++ret;
        }
    }

    return ret;
}

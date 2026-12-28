/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013 Tox project.
 */

/**
 * An implementation of a simple text chat only messenger on the tox network
 * core.
 */
#include "Messenger.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "DHT.h"
#include "LAN_discovery.h"
#include "TCP_client.h"
#include "TCP_connection.h"
#include "TCP_server.h"
#include "announce.h"
#include "attributes.h"
#include "bin_pack.h"
#include "bin_unpack.h"
#include "ccompat.h"
#include "crypto_core.h"
#include "ev.h"
#include "forwarding.h"
#include "friend_connection.h"
#include "friend_requests.h"
#include "group.h"
#include "group_announce.h"
#include "group_chats.h"
#include "group_common.h"
#include "group_onion_announce.h"
#include "logger.h"
#include "mem.h"
#include "mono_time.h"
#include "net.h"
#include "net_crypto.h"
#include "net_profile.h"
#include "network.h"
#include "onion.h"
#include "onion_announce.h"
#include "onion_client.h"
#include "state.h"
#include "tox.h"
#include "tox_event_struct.h"
#include "util.h"

static_assert(MAX_CONCURRENT_FILE_PIPES <= UINT8_MAX + 1,
              "uint8_t cannot represent all file transfer numbers");
static_assert(TOX_PUBLIC_KEY_SIZE == CRYPTO_PUBLIC_KEY_SIZE,
              "TOX_PUBLIC_KEY_SIZE must equal CRYPTO_PUBLIC_KEY_SIZE");

void m_put_group_handler(Messenger *m, const Messenger_Env *env, Ev *ev, GC_Session *TOX_OWNED _Nullable c)
{
    GC_Session *old = TOX_TAKE(m->group_handler);
    m->group_handler = c;
    kill_dht_groupchats(old, m, env, ev);
}

void m_put_conferences(Messenger *m, const Messenger_Env *env, struct Group_Chats *TOX_OWNED _Nullable g_c)
{
    struct Group_Chats *old = TOX_TAKE(m->conferences_object);
    m->conferences_object = g_c;
    kill_groupchats(old, m, env);
}

static Tox_Connection onion_connection_status_to_tox(Onion_Connection_Status status)
{
    switch (status) {
        case ONION_CONNECTION_STATUS_NONE:
            return TOX_CONNECTION_NONE;
        case ONION_CONNECTION_STATUS_TCP:
            return TOX_CONNECTION_TCP;
        case ONION_CONNECTION_STATUS_UDP:
            return TOX_CONNECTION_UDP;
    }

    return TOX_CONNECTION_NONE;
}

static Tox_Connection connection_status_to_tox(Connection_Status status)
{
    switch (status) {
        case CONNECTION_NONE:
            return TOX_CONNECTION_NONE;
        case CONNECTION_TCP:
            return TOX_CONNECTION_TCP;
        case CONNECTION_UDP:
            return TOX_CONNECTION_UDP;
    }

    return TOX_CONNECTION_NONE;
}

static bool userstatus_to_tox(Userstatus status, Tox_User_Status *_Nonnull out)
{
    switch (status) {
        case USERSTATUS_NONE:
            *out = TOX_USER_STATUS_NONE;
            return true;
        case USERSTATUS_AWAY:
            *out = TOX_USER_STATUS_AWAY;
            return true;
        case USERSTATUS_BUSY:
            *out = TOX_USER_STATUS_BUSY;
            return true;
        case USERSTATUS_INVALID:
            *out = TOX_USER_STATUS_NONE;
            return false;
    }

    *out = TOX_USER_STATUS_NONE;
    return false;
}

static Tox_Message_Type message_type_to_tox(Message_Type type)
{
    switch (type) {
        case MESSAGE_NORMAL:
            return TOX_MESSAGE_TYPE_NORMAL;
        case MESSAGE_ACTION:
            return TOX_MESSAGE_TYPE_ACTION;
    }

    return TOX_MESSAGE_TYPE_NORMAL;
}

static bool filecontrol_to_tox(uint8_t control, Tox_File_Control *_Nonnull out)
{
    switch (control) {
        case FILECONTROL_ACCEPT:
            *out = TOX_FILE_CONTROL_RESUME;
            return true;
        case FILECONTROL_PAUSE:
            *out = TOX_FILE_CONTROL_PAUSE;
            return true;
        case FILECONTROL_KILL:
            *out = TOX_FILE_CONTROL_CANCEL;
            return true;
        default:
            *out = TOX_FILE_CONTROL_CANCEL;
            return false;
    }
}

static void event_friend_public_key(const Messenger *_Nonnull m, uint32_t friend_number,
                                    uint8_t public_key[_Nonnull TOX_PUBLIC_KEY_SIZE])
{
    if (get_real_pk(m, m_friend_number(friend_number), public_key) == -1) {
        memzero(public_key, TOX_PUBLIC_KEY_SIZE);
    }
}

static void cleanup_friend(Friend *TOX_EMPTIES _Nonnull f)
{
    Receipt_Entry *old = TOX_TAKE(f->receipts);
    TOX_SET(f->receipts, f->receipts_cap, nullptr, 0);
    free(old);
    f->receipts_head = 0;
    f->receipts_count = 0;

    memset(f->real_pk, 0, sizeof(f->real_pk));
    f->friendcon_id = 0;
    f->friendrequest_lastsent = 0;
    f->friendrequest_timeout = 0;
    f->status = NOFRIEND;
    memset(f->info, 0, sizeof(f->info));
    memset(f->name, 0, sizeof(f->name));
    f->name_length = 0;
    f->name_sent = false;
    memset(f->statusmessage, 0, sizeof(f->statusmessage));
    f->statusmessage_length = 0;
    f->statusmessage_sent = false;
    f->userstatus = USERSTATUS_NONE;
    f->userstatus_sent = false;
    f->user_istyping = false;
    f->user_istyping_sent = false;
    f->is_typing = false;
    f->info_size = 0;
    f->message_id = 0;
    f->friendrequest_nospam = 0;
    f->last_seen_time = 0;
    f->last_connection_udp_tcp = CONNECTION_NONE;

    const struct File_Transfers empty_ft = {0};
    for (uint32_t i = 0; i < MAX_CONCURRENT_FILE_PIPES; ++i) {
        f->file_sending[i] = empty_ft;
        f->file_receiving[i] = empty_ft;
    }
    f->num_sending_files = 0;
}

static void move_friend(Friend *_Nonnull dst, Friend *TOX_EMPTIES _Nonnull src)
{
    Receipt_Entry *old_dst = TOX_TAKE(dst->receipts);
    TOX_SET(dst->receipts, dst->receipts_cap, nullptr, 0);
    free(old_dst);

    memcpy(dst->real_pk, src->real_pk, sizeof(dst->real_pk));
    dst->friendcon_id = src->friendcon_id;
    dst->friendrequest_lastsent = src->friendrequest_lastsent;
    dst->friendrequest_timeout = src->friendrequest_timeout;
    dst->status = src->status;
    memcpy(dst->info, src->info, sizeof(dst->info));
    memcpy(dst->name, src->name, sizeof(dst->name));
    dst->name_length = src->name_length;
    dst->name_sent = src->name_sent;
    memcpy(dst->statusmessage, src->statusmessage, sizeof(dst->statusmessage));
    dst->statusmessage_length = src->statusmessage_length;
    dst->statusmessage_sent = src->statusmessage_sent;
    dst->userstatus = src->userstatus;
    dst->userstatus_sent = src->userstatus_sent;
    dst->user_istyping = src->user_istyping;
    dst->user_istyping_sent = src->user_istyping_sent;
    dst->is_typing = src->is_typing;
    dst->info_size = src->info_size;
    dst->message_id = src->message_id;
    dst->friendrequest_nospam = src->friendrequest_nospam;
    dst->last_seen_time = src->last_seen_time;
    dst->last_connection_udp_tcp = src->last_connection_udp_tcp;

    for (uint32_t i = 0; i < MAX_CONCURRENT_FILE_PIPES; ++i) {
        dst->file_sending[i] = src->file_sending[i];
        dst->file_receiving[i] = src->file_receiving[i];
    }
    dst->num_sending_files = src->num_sending_files;

    const uint32_t r_cap = src->receipts_cap;
    Receipt_Entry *r = TOX_TAKE(src->receipts);
    TOX_SET(src->receipts, src->receipts_cap, nullptr, 0);
    TOX_SET(dst->receipts, dst->receipts_cap, r, r_cap);
    dst->receipts_head = src->receipts_head;
    dst->receipts_count = src->receipts_count;

    cleanup_friend(src);
}

static Friend *_Nullable get_friend_mut(Messenger *_Nonnull m, int32_t friendnumber)
{
    if (friendnumber < 0 || m->friends == nullptr
            || (uint32_t)friendnumber >= m->num_friends
            || (uint32_t)friendnumber >= m->friends_cap
            || m->friends[friendnumber].status == NOFRIEND) {
        return nullptr;
    }

    return &m->friends[friendnumber];
}

static const Friend *_Nullable get_friend_const(const Messenger *_Nonnull m, int32_t friendnumber)
{
    if (friendnumber < 0 || m->friends == nullptr
            || (uint32_t)friendnumber >= m->num_friends
            || (uint32_t)friendnumber >= m->friends_cap
            || m->friends[friendnumber].status == NOFRIEND) {
        return nullptr;
    }

    return &m->friends[friendnumber];
}

/**
 * Determines if the friendnumber passed is valid in the Messenger object.
 *
 * @param friendnumber The index in the friend list.
 */
bool friend_is_valid(const Messenger *m, int32_t friendnumber)
{
    return get_friend_const(m, friendnumber) != nullptr;
}

/** @brief Set the size of the friend list to num.
 *
 * @retval -1 if allocation fails.
 */
static int realloc_friendlist(Messenger *_Nonnull m, uint32_t num)
{
    const uint32_t old_cap = m->friends_cap;

    if (num == 0) {
        Friend *old = TOX_TAKE(m->friends);
        TOX_SET(m->friends, m->friends_cap, nullptr, 0);
        if (old != nullptr) {
            for (uint32_t i = 0; i < old_cap; ++i) {
                cleanup_friend(&old[i]);
            }
            cleanup_friend(old);
            free(old);
        }
        return 0;
    }

    Friend *newfriendlist = (Friend *)calloc(num, sizeof(Friend));

    if (newfriendlist == nullptr) {
        return -1;
    }

    Friend *old = TOX_TAKE(m->friends);
    TOX_SET(m->friends, m->friends_cap, newfriendlist, num);

    if (old != nullptr) {
        const uint32_t move_count = min_u32(old_cap, num);
        for (uint32_t i = 0; i < move_count; ++i) {
            move_friend(&m->friends[i], &old[i]);
        }
        for (uint32_t i = move_count; i < old_cap; ++i) {
            cleanup_friend(&old[i]);
        }
        cleanup_friend(old);
        free(old);
    }

    return 0;
}

/** @return the friend number associated to that public key.
 * @retval -1 if no such friend.
 */
int32_t getfriend_id(const Messenger *m, const uint8_t real_pk[CRYPTO_PUBLIC_KEY_SIZE])
{
    if (m->friends == nullptr) {
        return -1;
    }

    const uint32_t limit = min_u32(m->num_friends, m->friends_cap);
    for (uint32_t i = 0; i < limit; ++i) {
        if (m->friends[i].status > 0 && pk_equal(real_pk, m->friends[i].real_pk)) {
            return (int32_t)i;
        }
    }

    return -1;
}

/** @brief Copies the public key associated to that friend id into real_pk buffer.
 *
 * Make sure that real_pk is of size CRYPTO_PUBLIC_KEY_SIZE.
 *
 * @retval 0 if success.
 * @retval -1 if failure.
 */
int get_real_pk(const Messenger *m, int32_t friendnumber, uint8_t real_pk[CRYPTO_PUBLIC_KEY_SIZE])
{
    const Friend *f = get_friend_const(m, friendnumber);
    if (f == nullptr) {
        return -1;
    }

    memcpy(real_pk, f->real_pk, CRYPTO_PUBLIC_KEY_SIZE);
    return 0;
}

/** @return friend connection id on success.
 * @retval -1 if failure.
 */
int getfriendcon_id(const Messenger *m, int32_t friendnumber)
{
    const Friend *f = get_friend_const(m, friendnumber);
    if (f == nullptr) {
        return -1;
    }

    return f->friendcon_id;
}

/**
 * Format: `[real_pk (32 bytes)][nospam number (4 bytes)][checksum (2 bytes)]`
 *
 * @param[out] address FRIEND_ADDRESS_SIZE byte address to give to others.
 */
void getaddress(const Messenger *m, uint8_t address[FRIEND_ADDRESS_SIZE])
{
    if (m->net_crypto == nullptr || m->fr == nullptr) {
        memzero(address, FRIEND_ADDRESS_SIZE);
        return;
    }

    pk_copy(address, nc_get_self_public_key(m->net_crypto));
    const uint32_t nospam = get_nospam(m->fr);
    memcpy(address + CRYPTO_PUBLIC_KEY_SIZE, &nospam, sizeof(nospam));
    const uint16_t checksum = data_checksum(address, FRIEND_ADDRESS_SIZE - (uint32_t)sizeof(checksum));
    memcpy(address + CRYPTO_PUBLIC_KEY_SIZE + sizeof(nospam), &checksum, sizeof(checksum));
}

static bool send_online_packet(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, int friendcon_id)
{
    if (m->net_crypto == nullptr || m->fr_c == nullptr || m->net == nullptr) {
        return false;
    }

    const uint8_t packet[1] = {PACKET_ID_ONLINE};
    return write_cryptpacket(m->net_crypto, env->log, env->mono_time, m->net,
                             friend_connection_crypt_connection_id(m->fr_c, friendcon_id),
                             packet, sizeof(packet), false) != -1;
}

static bool send_offline_packet(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, int friendcon_id)
{
    if (m->net_crypto == nullptr || m->fr_c == nullptr || m->net == nullptr) {
        return false;
    }

    const uint8_t packet[1] = {PACKET_ID_OFFLINE};
    return write_cryptpacket(m->net_crypto, env->log, env->mono_time, m->net,
                             friend_connection_crypt_connection_id(m->fr_c, friendcon_id),
                             packet, sizeof(packet), false) != -1;
}

static int32_t init_new_friend(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                               const uint8_t real_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE], uint8_t status)
{
    if (m->fr_c == nullptr || m->onion_c == nullptr) {
        return FAERR_NOMEM;
    }

    if (m->num_friends >= (uint32_t)INT32_MAX) {
        LOGGER_ERROR(env->log, "Friend list full: we have more than 2 billion friends");
        /* This is technically incorrect, but close enough. */
        return FAERR_NOMEM;
    }

    /* Resize the friend list if necessary. */
    if (m->friends_cap <= m->num_friends) {
        if (realloc_friendlist(m, m->num_friends + 1U) != 0) {
            return FAERR_NOMEM;
        }
    }

    if (m->friends == nullptr || m->num_friends >= m->friends_cap) {
        return FAERR_NOMEM;
    }

    cleanup_friend(&m->friends[m->num_friends]);

    const int friendcon_id = new_friend_connection(m->fr_c, env->log, m->onion_c, real_pk);

    if (friendcon_id == -1) {
        return FAERR_NOMEM;
    }

    for (uint32_t i = 0; i <= m->num_friends && i < m->friends_cap; ++i) {
        if (m->friends[i].status == NOFRIEND) {
            cleanup_friend(&m->friends[i]);
            m->friends[i].status = status;
            m->friends[i].friendcon_id = friendcon_id;
            m->friends[i].friendrequest_lastsent = 0;
            pk_copy(m->friends[i].real_pk, real_pk);
            m->friends[i].statusmessage_length = 0;
            m->friends[i].userstatus = USERSTATUS_NONE;
            m->friends[i].is_typing = false;
            m->friends[i].message_id = 0;
            friend_connection_set_callback_id(m->fr_c, friendcon_id, MESSENGER_CALLBACK_INDEX, true, (int)i);

            if (m->num_friends == i) {
                ++m->num_friends;
            }

            if (friend_con_connected(m->fr_c, friendcon_id) == FRIENDCONN_STATUS_CONNECTED) {
                send_online_packet(m, env, friendcon_id);
            }

            return (int32_t)i;
        }
    }

    return FAERR_NOMEM;
}

static int32_t m_add_friend_contact_norequest(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
        const uint8_t real_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    if (m->net_crypto == nullptr) {
        return FAERR_NOMEM;
    }

    if (getfriend_id(m, real_pk) != -1) {
        return FAERR_ALREADYSENT;
    }

    if (pk_equal(real_pk, nc_get_self_public_key(m->net_crypto))) {
        return FAERR_OWNKEY;
    }

    return init_new_friend(m, env, real_pk, FRIEND_CONFIRMED);
}

/**
 * Add a friend.
 *
 * Set the data that will be sent along with friend request.
 *
 * @param address is the address of the friend (returned by getaddress of the friend
 *   you wish to add) it must be FRIEND_ADDRESS_SIZE bytes.
 * @param data is the data.
 * @param length is the length.
 *
 * @return the friend number if success.
 * @retval FAERR_TOOLONG if message length is too long.
 * @retval FAERR_NOMESSAGE if no message (message length must be >= 1 byte).
 * @retval FAERR_OWNKEY if user's own key.
 * @retval FAERR_ALREADYSENT if friend request already sent or already a friend.
 * @retval FAERR_BADCHECKSUM if bad checksum in address.
 * @retval FAERR_SETNEWNOSPAM if the friend was already there but the nospam was different.
 *   (the nospam for that friend was set to the new one).
 * @retval FAERR_NOMEM if increasing the friend list size fails.
 */
int32_t m_addfriend(Messenger *m, const Messenger_Env *env,
                    const uint8_t address[FRIEND_ADDRESS_SIZE],
                    const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length > MAX_FRIEND_REQUEST_DATA_SIZE) {
        return FAERR_TOOLONG;
    }

    if (m->net_crypto == nullptr) {
        return FAERR_NOMEM;
    }

    uint8_t real_pk[CRYPTO_PUBLIC_KEY_SIZE] = {0};
    pk_copy(real_pk, address);

    if (!public_key_valid(real_pk)) {
        return FAERR_BADCHECKSUM;
    }

    uint16_t check = 0;
    const uint16_t checksum = data_checksum(address, FRIEND_ADDRESS_SIZE - (uint32_t)sizeof(checksum));
    memcpy(&check, address + CRYPTO_PUBLIC_KEY_SIZE + sizeof(uint32_t), sizeof(check));

    if (check != checksum) {
        return FAERR_BADCHECKSUM;
    }

    if (length < 1) {
        return FAERR_NOMESSAGE;
    }

    if (pk_equal(real_pk, nc_get_self_public_key(m->net_crypto))) {
        return FAERR_OWNKEY;
    }

    const int32_t friend_id = getfriend_id(m, real_pk);

    if (friend_id != -1) {
        Friend *existing = get_friend_mut(m, friend_id);
        if (existing == nullptr) {
            return FAERR_NOMEM;
        }

        if (existing->status >= FRIEND_CONFIRMED) {
            return FAERR_ALREADYSENT;
        }

        uint32_t nospam = 0;
        memcpy(&nospam, address + CRYPTO_PUBLIC_KEY_SIZE, sizeof(nospam));

        if (existing->friendrequest_nospam == nospam) {
            return FAERR_ALREADYSENT;
        }

        existing->friendrequest_nospam = nospam;
        return FAERR_SETNEWNOSPAM;
    }

    const int32_t ret = init_new_friend(m, env, real_pk, FRIEND_ADDED);

    if (ret < 0) {
        return ret;
    }

    Friend *added = get_friend_mut(m, ret);
    if (added == nullptr) {
        return FAERR_NOMEM;
    }

    added->friendrequest_timeout = FRIENDREQUEST_TIMEOUT;
    memcpy(added->info, data, length);
    added->info_size = length;
    memcpy(&added->friendrequest_nospam, address + CRYPTO_PUBLIC_KEY_SIZE, sizeof(uint32_t));

    return ret;
}

int32_t m_addfriend_norequest(Messenger *m, const Messenger_Env *env,
                              const uint8_t real_pk[CRYPTO_PUBLIC_KEY_SIZE])
{
    if (m->net_crypto == nullptr) {
        return FAERR_NOMEM;
    }

    if (!public_key_valid(real_pk)) {
        return FAERR_BADCHECKSUM;
    }

    if (pk_equal(real_pk, nc_get_self_public_key(m->net_crypto))) {
        return FAERR_OWNKEY;
    }

    return m_add_friend_contact_norequest(m, env, real_pk);
}

static int clear_receipts(Messenger *_Nonnull m, int32_t friendnumber)
{
    Friend *f = get_friend_mut(m, friendnumber);
    if (f == nullptr) {
        return -1;
    }

    Receipt_Entry *old = TOX_TAKE(f->receipts);
    TOX_SET(f->receipts, f->receipts_cap, nullptr, 0);
    free(old);
    f->receipts_head = 0;
    f->receipts_count = 0;
    return 0;
}

static int add_receipt(Messenger *_Nonnull m, int32_t friendnumber, int crypt_connection_id,
                       uint32_t packet_num, uint32_t msg_id)
{
    Friend *f = get_friend_mut(m, friendnumber);
    if (f == nullptr) {
        return -1;
    }

    if (f->receipts_count == f->receipts_cap) {
        const uint32_t new_cap = f->receipts_cap == 0 ? 16U : f->receipts_cap * 2U;
        if (new_cap < f->receipts_cap) {
            return -1;
        }
        Receipt_Entry *new_buf = (Receipt_Entry *)calloc(new_cap, sizeof(Receipt_Entry));
        if (new_buf == nullptr) {
            return -1;
        }
        if (f->receipts != nullptr && f->receipts_cap > 0) {
            for (uint32_t i = 0; i < f->receipts_count; ++i) {
                new_buf[i] = f->receipts[(f->receipts_head + i) % f->receipts_cap];
            }
        }
        Receipt_Entry *old = TOX_TAKE(f->receipts);
        TOX_SET(f->receipts, f->receipts_cap, new_buf, new_cap);
        free(old);
        f->receipts_head = 0;
    }

    if (f->receipts == nullptr || f->receipts_cap == 0) {
        return -1;
    }

    const uint32_t tail = (f->receipts_head + f->receipts_count) % f->receipts_cap;
    f->receipts[tail].crypt_connection_id = crypt_connection_id;
    f->receipts[tail].packet_num = packet_num;
    f->receipts[tail].msg_id = msg_id;
    ++f->receipts_count;
    return 0;
}

/**
 * return -1 on failure.
 * return 0 if packet was received.
 */
static int friend_received_packet(const Messenger *_Nonnull m, int32_t friendnumber, uint32_t number)
{
    const Friend *f = get_friend_const(m, friendnumber);
    if (f == nullptr || m->net_crypto == nullptr || m->fr_c == nullptr) {
        return -1;
    }

    return cryptpacket_received(m->net_crypto, friend_connection_crypt_connection_id(m->fr_c,
                                f->friendcon_id), number);
}

bool m_create_group_connection(Messenger *m, const Messenger_Env *env, GC_Chat *chat)
{
    if (m->fr_c == nullptr || m->onion_c == nullptr) {
        return false;
    }

    random_bytes(m->rng, chat->m_group_public_key, CRYPTO_PUBLIC_KEY_SIZE);
    const int friendcon_id = new_friend_connection(m->fr_c, env->log, m->onion_c, chat->m_group_public_key);

    if (friendcon_id == -1) {
        return false;
    }

    const Friend_Conn *connection = get_conn_const(m->fr_c, friendcon_id);

    if (connection == nullptr) {
        return false;
    }

    chat->friend_connection_id = friendcon_id;

    if (friend_con_connected(m->fr_c, friendcon_id) == FRIENDCONN_STATUS_CONNECTED) {
        send_online_packet(m, env, friendcon_id);
    }

    connection = get_conn_const(m->fr_c, friendcon_id);
    if (connection == nullptr) {
        return false;
    }

    const int onion_friend_number = friend_conn_get_onion_friendnum(connection);

    if (onion_friend_number < 0) {
        return false;
    }

    Onion_Friend *onion_friend = onion_get_friend(m->onion_c, (uint32_t)onion_friend_number);

    if (onion_friend == nullptr) {
        return false;
    }

    onion_friend_set_gc_public_key(onion_friend, get_chat_id(&chat->chat_public_key));
    onion_friend_set_gc_data(onion_friend, nullptr, 0);

    return true;
}

/**
 * Kills the friend connection for a groupchat.
 */
void m_kill_group_connection(Messenger *m, const Messenger_Env *env, const GC_Chat *chat)
{
    if (m->fr != nullptr) {
        remove_request_received(m->fr, chat->m_group_public_key);
    }

    if (m->fr_c == nullptr) {
        return;
    }

    friend_connection_set_callback_id(m->fr_c, chat->friend_connection_id, MESSENGER_CALLBACK_INDEX, false, 0);

    if (friend_con_connected(m->fr_c, chat->friend_connection_id) == FRIENDCONN_STATUS_CONNECTED) {
        send_offline_packet(m, env, chat->friend_connection_id);
    }

    if (m->dht != nullptr && m->net_crypto != nullptr && m->onion_c != nullptr && m->net != nullptr) {
        kill_friend_connection(m->fr_c, env->log, env->mono_time, m->dht, m->net_crypto, m->onion_c, m->net,
                               chat->friend_connection_id);
    }
}

static int do_receipts(Messenger *_Nonnull m, Tox_Events_State *_Nullable events, int32_t friendnumber)
{
    Friend *f = get_friend_mut(m, friendnumber);
    if (f == nullptr || m->net_crypto == nullptr) {
        return -1;
    }

    while (f->receipts_count > 0 && f->receipts != nullptr && f->receipts_cap > 0) {
        const uint32_t idx = f->receipts_head % f->receipts_cap;
        const Receipt_Entry entry = f->receipts[idx];

        if (cryptpacket_received(m->net_crypto, entry.crypt_connection_id, entry.packet_num) == -1) {
            break;
        }

        f->receipts_head = (idx + 1U) % f->receipts_cap;
        --f->receipts_count;

        if (events != nullptr) {
            tox_events_handle_friend_read_receipt((uint32_t)friendnumber, f->real_pk, entry.msg_id, events);
        }
    }

    if (f->receipts_count == 0) {
        f->receipts_head = 0;
    }

    return 0;
}

/** @brief Remove a friend.
 *
 * @retval 0 if success.
 * @retval -1 if failure.
 */
int m_delfriend(Messenger *m, const Messenger_Env *env, int32_t friendnumber)
{
    const Friend *f = get_friend_const(m, friendnumber);
    if (f == nullptr) {
        return -1;
    }

    const int friendcon_id = f->friendcon_id;
    uint8_t real_pk[CRYPTO_PUBLIC_KEY_SIZE] = {0};
    pk_copy(real_pk, f->real_pk);

    clear_receipts(m, friendnumber);
    if (m->fr != nullptr) {
        remove_request_received(m->fr, real_pk);
    }

    if (m->fr_c != nullptr) {
        friend_connection_set_callback_id(m->fr_c, friendcon_id, MESSENGER_CALLBACK_INDEX, false, 0);

        if (friend_con_connected(m->fr_c, friendcon_id) == FRIENDCONN_STATUS_CONNECTED) {
            send_offline_packet(m, env, friendcon_id);
        }

        if (m->dht != nullptr && m->net_crypto != nullptr && m->onion_c != nullptr && m->net != nullptr) {
            kill_friend_connection(m->fr_c, env->log, env->mono_time, m->dht, m->net_crypto, m->onion_c, m->net,
                                   friendcon_id);
        }
    }

    if (m->friends != nullptr && (uint32_t)friendnumber < m->friends_cap) {
        cleanup_friend(&m->friends[friendnumber]);
    }

    uint32_t i = min_u32(m->num_friends, m->friends_cap);

    if (m->friends != nullptr) {
        for (; i != 0; --i) {
            if (m->friends[i - 1U].status != NOFRIEND) {
                break;
            }
        }
    }

    m->num_friends = i;

    if (realloc_friendlist(m, m->num_friends) != 0) {
        return FAERR_NOMEM;
    }

    return 0;
}

Connection_Status m_get_friend_connectionstatus(const Messenger *m, const Mono_Time *mono_time, int32_t friendnumber)
{
    const Friend *f = get_friend_const(m, friendnumber);
    if (f == nullptr || f->status != FRIEND_ONLINE || m->net_crypto == nullptr || m->fr_c == nullptr) {
        return CONNECTION_NONE;
    }

    bool direct_connected = false;
    uint32_t num_online_relays = 0;
    const int crypt_conn_id = friend_connection_crypt_connection_id(m->fr_c, f->friendcon_id);

    if (!crypto_connection_status(m->net_crypto, mono_time, crypt_conn_id, &direct_connected, &num_online_relays)) {
        return CONNECTION_NONE;
    }

    if (direct_connected) {
        return CONNECTION_UDP;
    }

    if (num_online_relays != 0) {
        return CONNECTION_TCP;
    }

    /* if we have a valid friend connection but do not have an established connection
     * we leave the connection status unchanged until the friend connection is either
     * established or dropped.
     */
    return f->last_connection_udp_tcp;
}

/**
 * Checks if there exists a friend with given friendnumber.
 *
 * @param friendnumber The index in the friend list.
 *
 * @retval true if friend exists.
 * @retval false if friend doesn't exist.
 */
bool m_friend_exists(const Messenger *m, int32_t friendnumber)
{
    return get_friend_const(m, friendnumber) != nullptr;
}

int32_t m_friend_number(uint32_t number)
{
    return number <= (uint32_t)INT32_MAX ? (int32_t)number : -1;
}

/** @brief Send a message of type to an online friend.
 *
 * @retval -1 if friend not valid.
 * @retval -2 if too large.
 * @retval -3 if friend not online.
 * @retval -4 if send failed (because queue is full).
 * @retval -5 if bad type.
 * @retval 0 if success.
 *
 * The value in message_id will be passed to your read_receipt callback when the other receives the message.
 */
int m_send_message_generic(Messenger *m, const Messenger_Env *env, int32_t friendnumber, uint8_t type,
                           const uint8_t *TOX_COUNTED_BY(length) message, uint32_t length, uint32_t *message_id)
{
    if (type > MESSAGE_ACTION) {
        LOGGER_WARNING(env->log, "message type %d is invalid", type);
        return -5;
    }

    const Friend *f = get_friend_const(m, friendnumber);
    if (f == nullptr) {
        LOGGER_WARNING(env->log, "friend number %d is invalid", friendnumber);
        return -1;
    }

    if (length >= MAX_CRYPTO_DATA_SIZE) {
        LOGGER_WARNING(env->log, "message length %u is too large", length);
        return -2;
    }

    if (f->status != FRIEND_ONLINE) {
        LOGGER_WARNING(env->log, "friend %d is not online", friendnumber);
        return -3;
    }

    if (m->net_crypto == nullptr || m->fr_c == nullptr || m->net == nullptr) {
        return -4;
    }

    uint8_t packet[MAX_CRYPTO_DATA_SIZE] = {0};
    packet[0] = (uint8_t)(PACKET_ID_MESSAGE + type);

    if (length > 0) {
        memcpy(packet + 1, message, length);
    }

    const int crypt_connection_id = friend_connection_crypt_connection_id(m->fr_c, f->friendcon_id);
    const int64_t packet_num = write_cryptpacket(m->net_crypto, env->log, env->mono_time, m->net,
                               crypt_connection_id, packet, (uint16_t)(length + 1U), false);

    if (packet_num == -1) {
        return -4;
    }

    Friend *f_mut = get_friend_mut(m, friendnumber);
    if (f_mut == nullptr) {
        return -1;
    }

    ++f_mut->message_id;
    const uint32_t msg_id = f_mut->message_id;

    add_receipt(m, friendnumber, crypt_connection_id, (uint32_t)packet_num, msg_id);

    if (message_id != nullptr) {
        *message_id = msg_id;
    }

    return 0;
}

static bool write_cryptpacket_id(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, int32_t friendnumber,
                                 uint8_t packet_id,
                                 const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data, uint32_t length,
                                 bool congestion_control)
{
    const Friend *f = get_friend_const(m, friendnumber);
    if (f == nullptr || m->net_crypto == nullptr || m->fr_c == nullptr || m->net == nullptr) {
        return false;
    }

    if (length >= MAX_CRYPTO_DATA_SIZE || f->status != FRIEND_ONLINE) {
        return false;
    }

    uint8_t packet[MAX_CRYPTO_DATA_SIZE] = {0};
    packet[0] = packet_id;

    if (length > 0) {
        if (data == nullptr) {
            return false;
        }
        memcpy(packet + 1, data, length);
    }

    return write_cryptpacket(m->net_crypto, env->log, env->mono_time, m->net,
                             friend_connection_crypt_connection_id(m->fr_c, f->friendcon_id),
                             packet, (uint16_t)(length + 1U), congestion_control) != -1;
}

/** @brief Send a name packet to friendnumber. */
static bool m_sendname(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, int32_t friendnumber,
                       const uint8_t *_Nonnull TOX_COUNTED_BY(length) name, uint16_t length)
{
    if (length > MAX_NAME_LENGTH) {
        return false;
    }

    return write_cryptpacket_id(m, env, friendnumber, PACKET_ID_NICKNAME, name, length, false);
}

/** @brief Set the name and name_length of a friend.
 *
 * name must be a string of maximum MAX_NAME_LENGTH length.
 * length must be at least 1 byte.
 *
 * @retval 0 if success.
 * @retval -1 if failure.
 */
int setfriendname(Messenger *m, int32_t friendnumber, const uint8_t *TOX_COUNTED_BY(length) name, uint16_t length)
{
    Friend *f = get_friend_mut(m, friendnumber);
    if (f == nullptr) {
        return -1;
    }

    if (length > MAX_NAME_LENGTH || length == 0) {
        return -1;
    }

    f->name_length = length;
    memcpy(f->name, name, length);
    return 0;
}

/** @brief Set our nickname.
 *
 * name must be a string of maximum MAX_NAME_LENGTH length.
 *
 * @retval 0 if success.
 * @retval -1 if failure.
 */
int setname(Messenger *m, const uint8_t *TOX_COUNTED_BY_OR_NULL(length) name, uint16_t length)
{
    if (length > MAX_NAME_LENGTH) {
        return -1;
    }

    if (length > 0 && name == nullptr) {
        return -1;
    }

    if (m->name_length == length && (length == 0 || (name != nullptr && memcmp(name, m->name, length) == 0))) {
        return 0;
    }

    if (length > 0 && name != nullptr) {
        memcpy(m->name, name, length);
    }

    m->name_length = length;

    if (m->friends != nullptr) {
        const uint32_t limit = min_u32(m->num_friends, m->friends_cap);
        for (uint32_t i = 0; i < limit; ++i) {
            m->friends[i].name_sent = false;
        }
    }

    return 0;
}

/**
 * @brief Copy your nickname into name, which has name_size bytes of room.
 *
 * @return the length of the name.
 * @retval -1 if it doesn't fit.
 */
int getself_name(const Messenger *m, uint8_t *TOX_COUNTED_BY_OR_NULL(name_size) name, uint32_t name_size)
{
    if (name == nullptr || name_size < m->name_length) {
        return m->name_length == 0 ? 0 : -1;
    }

    if (m->name_length > 0) {
        memcpy(name, m->name, m->name_length);
    }

    return m->name_length;
}

/** @brief Copy the name of friendnumber into name, which has name_size bytes of room.
 *
 * @return the length of the name.
 * @retval -1 if there is no such friend.
 * @retval -2 if it doesn't fit.
 */
int getname(const Messenger *m, int32_t friendnumber, uint8_t *TOX_COUNTED_BY_OR_NULL(name_size) name, uint32_t name_size)
{
    const Friend *const f = get_friend_const(m, friendnumber);
    if (f == nullptr) {
        return -1;
    }

    if (name == nullptr || name_size < f->name_length) {
        return f->name_length == 0 ? 0 : -2;
    }

    if (f->name_length > 0) {
        memcpy(name, f->name, f->name_length);
    }

    return f->name_length;
}

int m_get_name_size(const Messenger *m, int32_t friendnumber)
{
    const Friend *f = get_friend_const(m, friendnumber);
    if (f == nullptr) {
        return -1;
    }

    return f->name_length;
}

int m_get_self_name_size(const Messenger *m)
{
    return m->name_length;
}

int m_set_statusmessage(Messenger *m, const uint8_t *TOX_COUNTED_BY_OR_NULL(length) status, uint16_t length)
{
    if (length > MAX_STATUSMESSAGE_LENGTH) {
        return -1;
    }

    if (length > 0 && status == nullptr) {
        return -1;
    }

    if (m->statusmessage_length == length && (length == 0 || (status != nullptr && memcmp(m->statusmessage, status, length) == 0))) {
        return 0;
    }

    if (length > 0 && status != nullptr) {
        memcpy(m->statusmessage, status, length);
    }

    m->statusmessage_length = length;

    if (m->friends != nullptr) {
        const uint32_t limit = min_u32(m->num_friends, m->friends_cap);
        for (uint32_t i = 0; i < limit; ++i) {
            m->friends[i].statusmessage_sent = false;
        }
    }

    return 0;
}

static bool userstatus_from_int(uint8_t status, Userstatus *_Nonnull out_enum)
{
    switch (status) {
        case USERSTATUS_NONE: {
            *out_enum = USERSTATUS_NONE;
            return true;
        }

        case USERSTATUS_AWAY: {
            *out_enum = USERSTATUS_AWAY;
            return true;
        }

        case USERSTATUS_BUSY: {
            *out_enum = USERSTATUS_BUSY;
            return true;
        }

        case USERSTATUS_INVALID: {
            *out_enum = USERSTATUS_INVALID;
            return true;
        }

        default: {
            *out_enum = USERSTATUS_INVALID;
            return false;
        }
    }
}

int m_set_userstatus(Messenger *m, uint8_t status)
{
    if (status >= USERSTATUS_INVALID) {
        return -1;
    }

    if (m->userstatus == status) {
        return 0;
    }

    userstatus_from_int(status, &m->userstatus);

    if (m->friends != nullptr) {
        const uint32_t limit = min_u32(m->num_friends, m->friends_cap);
        for (uint32_t i = 0; i < limit; ++i) {
            m->friends[i].userstatus_sent = false;
        }
    }

    return 0;
}

/**
 * Guaranteed to be at most MAX_STATUSMESSAGE_LENGTH.
 *
 * @return the length of friendnumber's status message on success.
 * @retval -1 on failure.
 */
int m_get_statusmessage_size(const Messenger *m, int32_t friendnumber)
{
    const Friend *f = get_friend_const(m, friendnumber);
    if (f == nullptr) {
        return -1;
    }

    return f->statusmessage_length;
}

/** @brief Copy friendnumber's status message into buf, which has buf_size bytes of room.
 *
 * @return the length of the status message.
 * @retval -1 if there is no such friend.
 * @retval -2 if it doesn't fit.
 */
int m_copy_statusmessage(const Messenger *m, int32_t friendnumber, uint8_t *TOX_COUNTED_BY_OR_NULL(buf_size) buf, uint32_t buf_size)
{
    const Friend *const f = get_friend_const(m, friendnumber);
    if (f == nullptr) {
        return -1;
    }

    if (buf == nullptr || buf_size < f->statusmessage_length) {
        return f->statusmessage_length == 0 ? 0 : -2;
    }

    if (f->statusmessage_length > 0) {
        memcpy(buf, f->statusmessage, f->statusmessage_length);
    }

    return f->statusmessage_length;
}

/** @return the size of self status message.
 * Guaranteed to be at most MAX_STATUSMESSAGE_LENGTH.
 */
int m_get_self_statusmessage_size(const Messenger *m)
{
    return m->statusmessage_length;
}

int m_copy_self_statusmessage(const Messenger *m, uint8_t *TOX_COUNTED_BY_OR_NULL(buf_size) buf, uint32_t buf_size)
{
    if (buf == nullptr || buf_size < m->statusmessage_length) {
        return m->statusmessage_length == 0 ? 0 : -1;
    }

    if (m->statusmessage_length > 0) {
        memcpy(buf, m->statusmessage, m->statusmessage_length);
    }

    return m->statusmessage_length;
}

uint8_t m_get_userstatus(const Messenger *m, int32_t friendnumber)
{
    const Friend *f = get_friend_const(m, friendnumber);
    if (f == nullptr) {
        return USERSTATUS_INVALID;
    }

    uint8_t status = f->userstatus;

    if (status >= USERSTATUS_INVALID) {
        status = USERSTATUS_NONE;
    }

    return status;
}

uint8_t m_get_self_userstatus(const Messenger *m)
{
    return m->userstatus;
}

uint64_t m_get_last_online(const Messenger *m, int32_t friendnumber)
{
    const Friend *f = get_friend_const(m, friendnumber);
    if (f == nullptr) {
        return UINT64_MAX;
    }

    return f->last_seen_time;
}

int m_set_usertyping(Messenger *m, int32_t friendnumber, bool is_typing)
{
    Friend *f = get_friend_mut(m, friendnumber);
    if (f == nullptr) {
        return -1;
    }

    if (f->user_istyping == is_typing) {
        return 0;
    }

    f->user_istyping = is_typing;
    f->user_istyping_sent = false;

    return 0;
}

int m_get_istyping(const Messenger *m, int32_t friendnumber)
{
    const Friend *f = get_friend_const(m, friendnumber);
    if (f == nullptr) {
        return -1;
    }

    return f->is_typing ? 1 : 0;
}

static bool send_statusmessage(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, int32_t friendnumber,
                               const uint8_t *_Nonnull TOX_COUNTED_BY(length) status, uint16_t length)
{
    return write_cryptpacket_id(m, env, friendnumber, PACKET_ID_STATUSMESSAGE, status, length, false);
}

static bool send_userstatus(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, int32_t friendnumber, uint8_t status)
{
    return write_cryptpacket_id(m, env, friendnumber, PACKET_ID_USERSTATUS, &status, (uint32_t)sizeof(status), false);
}

static bool send_user_istyping(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, int32_t friendnumber, bool is_typing)
{
    const uint8_t typing = is_typing ? 1 : 0;
    return write_cryptpacket_id(m, env, friendnumber, PACKET_ID_TYPING, &typing, (uint32_t)sizeof(typing), false);
}

static int set_friend_statusmessage(Messenger *_Nonnull m, int32_t friendnumber,
                                    const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) status, uint16_t length)
{
    Friend *f = get_friend_mut(m, friendnumber);
    if (f == nullptr) {
        return -1;
    }

    if (length > MAX_STATUSMESSAGE_LENGTH) {
        return -1;
    }

    if (length > 0) {
        if (status == nullptr) {
            return -1;
        }
        memcpy(f->statusmessage, status, length);
    }

    f->statusmessage_length = length;
    return 0;
}

static void set_friend_userstatus(Messenger *_Nonnull m, int32_t friendnumber, uint8_t status)
{
    Friend *f = get_friend_mut(m, friendnumber);
    if (f == nullptr) {
        return;
    }

    userstatus_from_int(status, &f->userstatus);
}

static void set_friend_typing(Messenger *_Nonnull m, int32_t friendnumber, bool is_typing)
{
    Friend *f = get_friend_mut(m, friendnumber);
    if (f == nullptr) {
        return;
    }

    f->is_typing = is_typing;
}

static void check_friend_tcp_udp(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                 Tox_Events_State *_Nullable events, int32_t friendnumber)
{
    Friend *f = get_friend_mut(m, friendnumber);
    if (f == nullptr) {
        return;
    }

    const Connection_Status last_connection_udp_tcp = f->last_connection_udp_tcp;
    const Connection_Status connection_udp_tcp = m_get_friend_connectionstatus(m, env->mono_time, friendnumber);

    if (last_connection_udp_tcp != connection_udp_tcp) {
        if (events != nullptr) {
            uint8_t friend_pk[TOX_PUBLIC_KEY_SIZE] = {0};
            event_friend_public_key(m, (uint32_t)friendnumber, friend_pk);
            tox_events_handle_friend_connection_status((uint32_t)friendnumber, friend_pk,
                    connection_status_to_tox(connection_udp_tcp), events);
        }
    }

    f = get_friend_mut(m, friendnumber);
    if (f != nullptr) {
        f->last_connection_udp_tcp = connection_udp_tcp;
    }
}

static void break_files(Messenger *_Nonnull m, int32_t friendnumber);

static void check_friend_connectionstatus(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
        Tox_Events_State *_Nullable events, int32_t friendnumber, uint8_t status)
{
    if (status == NOFRIEND) {
        return;
    }

    Friend *f = get_friend_mut(m, friendnumber);
    if (f == nullptr) {
        return;
    }

    const bool was_online = f->status == FRIEND_ONLINE;
    const bool is_online = status == FRIEND_ONLINE;

    if (is_online != was_online) {
        if (was_online) {
            break_files(m, friendnumber);
            // If our friend just quit, we now know which messages arrived.
            do_receipts(m, events, friendnumber);
            clear_receipts(m, friendnumber);

            f = get_friend_mut(m, friendnumber);
            if (f != nullptr && f->is_typing) {
                f->is_typing = false;

                if (events != nullptr) {
                    uint8_t friend_pk[TOX_PUBLIC_KEY_SIZE] = {0};
                    event_friend_public_key(m, (uint32_t)friendnumber, friend_pk);
                    tox_events_handle_friend_typing((uint32_t)friendnumber, friend_pk, false, events);
                }
            }
        } else {
            f->name_sent = false;
            f->userstatus_sent = false;
            f->statusmessage_sent = false;
            f->user_istyping_sent = false;
        }

        f = get_friend_mut(m, friendnumber);
        if (f != nullptr) {
            f->status = status;
        }

        check_friend_tcp_udp(m, env, events, friendnumber);
    }
}

static void set_friend_status(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                              Tox_Events_State *_Nullable events, int32_t friendnumber, uint8_t status)
{
    check_friend_connectionstatus(m, env, events, friendnumber, status);
    Friend *f = get_friend_mut(m, friendnumber);
    if (f != nullptr) {
        f->status = status;
    }
}

/*** CONFERENCES */

/** @brief Send a conference invite packet.
 *
 * return true on success
 * return false on failure
 */
bool send_conference_invite_packet(Messenger *m, const Messenger_Env *env, int32_t friendnumber,
                                   const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length)
{
    return write_cryptpacket_id(m, env, friendnumber, PACKET_ID_INVITE_CONFERENCE, data, length, false);
}

/** @brief Send a group invite packet.
 *
 * @retval true if success
 */
bool send_group_invite_packet(Messenger *m, const Messenger_Env *env, uint32_t friendnumber,
                              const uint8_t *TOX_COUNTED_BY(length) packet, uint16_t length)
{
    return write_cryptpacket_id(m, env, m_friend_number(friendnumber), PACKET_ID_INVITE_GROUPCHAT, packet, length, false);
}

/*** FILE SENDING */

#define MAX_FILENAME_LENGTH 255U

/** @brief Find the file transfer of a file number.
 *
 * @retval 0 on success.
 * @retval -1 if friend not valid.
 * @retval -2 if filenumber not valid.
 */
static const struct File_Transfers *_Nullable find_file_transfer(
    const Messenger *_Nonnull m, int32_t friendnumber, uint32_t filenumber, int *_Nonnull out_err)
{
    const Friend *f = get_friend_const(m, friendnumber);
    if (f == nullptr) {
        *out_err = -1;
        return nullptr;
    }

    if (f->status != FRIEND_ONLINE) {
        *out_err = -2;
        return nullptr;
    }

    uint32_t temp_filenum = 0;
    bool inbound = false;

    if (filenumber >= (1U << 16)) {
        inbound = true;
        temp_filenum = (filenumber >> 16) - 1U;
    } else {
        inbound = false;
        temp_filenum = filenumber;
    }

    if (temp_filenum >= MAX_CONCURRENT_FILE_PIPES) {
        *out_err = -2;
        return nullptr;
    }

    const uint8_t file_number = (uint8_t)temp_filenum;

    const struct File_Transfers *const found = inbound
                                               ? &f->file_receiving[file_number]
                                               : &f->file_sending[file_number];

    if (found->status == FILESTATUS_NONE) {
        *out_err = -2;
        return nullptr;
    }

    *out_err = 0;
    return found;
}

/** @brief Copy the file transfer file id to file_id
 *
 * @retval 0 on success.
 * @retval -1 if friend not valid.
 * @retval -2 if filenumber not valid
 */
int file_get_id(const Messenger *m, int32_t friendnumber, uint32_t filenumber, uint8_t file_id[FILE_ID_LENGTH])
{
    int ret = 0;
    const struct File_Transfers *const ft = find_file_transfer(m, friendnumber, filenumber, &ret);

    if (ret != 0 || ft == nullptr) {
        return ret != 0 ? ret : -2;
    }

    memcpy(file_id, ft->id, FILE_ID_LENGTH);
    return 0;
}

int file_get_serial(const Messenger *m, int32_t friendnumber, uint32_t filenumber, uint64_t *serial)
{
    int ret = 0;
    const struct File_Transfers *const ft = find_file_transfer(m, friendnumber, filenumber, &ret);

    if (ret != 0 || ft == nullptr) {
        return ret != 0 ? ret : -2;
    }

    *serial = ft->serial;
    return 0;
}

int32_t file_by_id(const Messenger *m, uint32_t friendnumber, const uint8_t file_id[FILE_ID_LENGTH])
{
    const int32_t fnum = m_friend_number(friendnumber);
    const Friend *f = get_friend_const(m, fnum);
    if (f == nullptr) {
        return -1;
    }

    for (uint32_t j = 0; j < MAX_CONCURRENT_FILE_PIPES; ++j) {
        if (f->file_sending[j].status != FILESTATUS_NONE) {
            if (memcmp(f->file_sending[j].id, file_id, FILE_ID_LENGTH) == 0) {
                return (int32_t)j;
            }
        }

        if (f->file_receiving[j].status != FILESTATUS_NONE) {
            if (memcmp(f->file_receiving[j].id, file_id, FILE_ID_LENGTH) == 0) {
                return (int32_t)((j + 1U) << 16);
            }
        }
    }

    return -2;
}

/** @brief Send a file send request.
 * Maximum filename length is 255 bytes.
 * @retval true on success
 * @retval false on failure
 */
static bool file_sendrequest(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, int32_t friendnumber,
                             uint8_t filenumber, uint32_t file_type, uint64_t filesize,
                             const uint8_t file_id[_Nonnull FILE_ID_LENGTH],
                             const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(filename_length) filename,
                             uint16_t filename_length)
{
    if (!m_friend_exists(m, friendnumber)) {
        return false;
    }

    if (filename_length > MAX_FILENAME_LENGTH) {
        return false;
    }

    const uint16_t packet_size = (uint16_t)(1U + sizeof(file_type) + sizeof(filesize) + FILE_ID_LENGTH + filename_length);
    uint8_t packet[1U + sizeof(uint32_t) + sizeof(uint64_t) + FILE_ID_LENGTH + MAX_FILENAME_LENGTH] = {0};
    packet[0] = filenumber;
    const uint32_t net_file_type = net_htonl(file_type);
    memcpy(packet + 1, &net_file_type, sizeof(net_file_type));
    net_pack_u64(packet + 1 + sizeof(net_file_type), filesize);
    memcpy(packet + 1 + sizeof(net_file_type) + sizeof(filesize), file_id, FILE_ID_LENGTH);

    if (filename_length > 0) {
        if (filename == nullptr) {
            return false;
        }
        memcpy(packet + 1 + sizeof(net_file_type) + sizeof(filesize) + FILE_ID_LENGTH, filename, filename_length);
    }

    return write_cryptpacket_id(m, env, friendnumber, PACKET_ID_FILE_SENDREQUEST, packet, packet_size, false);
}

/** @brief Send a file send request.
 *
 * Maximum filename length is 255 bytes.
 *
 * @return file number on success
 * @retval -1 if friend not found.
 * @retval -2 if filename length invalid.
 * @retval -3 if no more file sending slots left.
 * @retval -4 if could not send packet (friend offline).
 */
long int new_filesender(Messenger *m, const Messenger_Env *env, int32_t friendnumber, uint32_t file_type,
                        uint64_t filesize, const uint8_t file_id[FILE_ID_LENGTH],
                        const uint8_t *TOX_COUNTED_BY_OR_NULL(filename_length) filename, uint16_t filename_length)
{
    const Friend *f = get_friend_const(m, friendnumber);
    if (f == nullptr) {
        return -1;
    }

    if (filename_length > MAX_FILENAME_LENGTH) {
        return -2;
    }

    uint32_t i = 0;

    for (i = 0; i < MAX_CONCURRENT_FILE_PIPES; ++i) {
        if (f->file_sending[i].status == FILESTATUS_NONE) {
            break;
        }
    }

    if (i == MAX_CONCURRENT_FILE_PIPES) {
        return -3;
    }

    if (!file_sendrequest(m, env, friendnumber, (uint8_t)i, file_type, filesize, file_id, filename, filename_length)) {
        return -4;
    }

    Friend *f_mut = get_friend_mut(m, friendnumber);
    if (f_mut == nullptr) {
        return -1;
    }

    struct File_Transfers *ft = &f_mut->file_sending[i];

    ft->status = FILESTATUS_NOT_ACCEPTED;

    ++m->file_serial;
    ft->serial = m->file_serial;

    ft->size = filesize;
    ft->transferred = 0;
    ft->requested = 0;
    ft->paused = FILE_PAUSE_NOT;

    memcpy(ft->id, file_id, FILE_ID_LENGTH);

    return (long int)i;
}

static bool send_file_control_packet(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, int32_t friendnumber,
                                     bool inbound, uint8_t filenumber, uint8_t control_type,
                                     const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(data_length) data,
                                     uint16_t data_length)
{
    if (1U + 3U + (uint32_t)data_length > MAX_CRYPTO_DATA_SIZE) {
        return false;
    }

    const uint16_t packet_size = (uint16_t)(3U + data_length);
    uint8_t packet[MAX_CRYPTO_DATA_SIZE] = {0};

    packet[0] = inbound ? 1 : 0;
    packet[1] = filenumber;
    packet[2] = control_type;

    if (data_length > 0) {
        if (data == nullptr) {
            return false;
        }
        memcpy(packet + 3, data, data_length);
    }

    return write_cryptpacket_id(m, env, friendnumber, PACKET_ID_FILE_CONTROL, packet, packet_size, false);
}

/** @brief Send a file control request.
 *
 * @retval 0 on success
 * @retval -1 if friend not valid.
 * @retval -2 if friend not online.
 * @retval -3 if file number invalid.
 * @retval -4 if file control is bad.
 * @retval -5 if file already paused.
 * @retval -6 if resume file failed because it was only paused by the other.
 * @retval -7 if resume file failed because it wasn't paused.
 * @retval -8 if packet failed to send.
 */
int file_control(Messenger *m, const Messenger_Env *env, int32_t friendnumber, uint32_t filenumber, unsigned int control)
{
    const Friend *f = get_friend_const(m, friendnumber);
    if (f == nullptr) {
        return -1;
    }

    if (f->status != FRIEND_ONLINE) {
        return -2;
    }

    uint32_t temp_filenum = 0;
    bool inbound = false;

    if (filenumber >= (1U << 16)) {
        inbound = true;
        temp_filenum = (filenumber >> 16) - 1U;
    } else {
        inbound = false;
        temp_filenum = filenumber;
    }

    if (temp_filenum >= MAX_CONCURRENT_FILE_PIPES) {
        return -3;
    }

    const uint8_t file_number = (uint8_t)temp_filenum;

    const struct File_Transfers *ft_check = inbound
                                            ? &f->file_receiving[file_number]
                                            : &f->file_sending[file_number];

    if (ft_check->status == FILESTATUS_NONE) {
        return -3;
    }

    if (control > FILECONTROL_KILL) {
        return -4;
    }

    if (control == FILECONTROL_PAUSE
            && ((ft_check->paused & FILE_PAUSE_US) != 0 || ft_check->status != FILESTATUS_TRANSFERRING)) {
        return -5;
    }

    if (control == FILECONTROL_ACCEPT) {
        if (ft_check->status == FILESTATUS_TRANSFERRING) {
            if ((ft_check->paused & FILE_PAUSE_US) == 0) {
                if ((ft_check->paused & FILE_PAUSE_OTHER) != 0) {
                    return -6;
                }

                return -7;
            }
        } else {
            if (ft_check->status != FILESTATUS_NOT_ACCEPTED) {
                return -7;
            }

            if (!inbound) {
                return -6;
            }
        }
    }

    if (send_file_control_packet(m, env, friendnumber, inbound, file_number, (uint8_t)control, nullptr, 0)) {
        Friend *f_mut = get_friend_mut(m, friendnumber);
        if (f_mut == nullptr) {
            return -1;
        }
        struct File_Transfers *ft = inbound
                                    ? &f_mut->file_receiving[file_number]
                                    : &f_mut->file_sending[file_number];

        switch (control) {
            case FILECONTROL_KILL: {
                if (!inbound && (ft->status == FILESTATUS_TRANSFERRING || ft->status == FILESTATUS_FINISHED)) {
                    // We are actively sending that file, remove from list
                    --f_mut->num_sending_files;
                }

                ft->status = FILESTATUS_NONE;
                break;
            }
            case FILECONTROL_PAUSE: {
                ft->paused |= FILE_PAUSE_US;
                break;
            }
            case FILECONTROL_ACCEPT: {
                ft->status = FILESTATUS_TRANSFERRING;

                if ((ft->paused & FILE_PAUSE_US) != 0) {
                    ft->paused ^= FILE_PAUSE_US;
                }
                break;
            }
        }
    } else {
        return -8;
    }

    return 0;
}

/** @brief Send a seek file control request.
 *
 * @retval 0 on success
 * @retval -1 if friend not valid.
 * @retval -2 if friend not online.
 * @retval -3 if file number invalid.
 * @retval -4 if not receiving file.
 * @retval -5 if file status wrong.
 * @retval -6 if position bad.
 * @retval -8 if packet failed to send.
 */
int file_seek(Messenger *m, const Messenger_Env *env, int32_t friendnumber, uint32_t filenumber, uint64_t position)
{
    const Friend *f = get_friend_const(m, friendnumber);
    if (f == nullptr) {
        return -1;
    }

    if (f->status != FRIEND_ONLINE) {
        return -2;
    }

    if (filenumber < (1U << 16)) {
        // Not receiving.
        return -4;
    }

    const uint32_t temp_filenum = (filenumber >> 16) - 1U;

    if (temp_filenum >= MAX_CONCURRENT_FILE_PIPES) {
        return -3;
    }

    const uint8_t file_number = (uint8_t)temp_filenum;

    // We're always receiving at this point.
    const struct File_Transfers *ft_check = &f->file_receiving[file_number];

    if (ft_check->status == FILESTATUS_NONE) {
        return -3;
    }

    if (ft_check->status != FILESTATUS_NOT_ACCEPTED) {
        return -5;
    }

    if (position >= ft_check->size) {
        return -6;
    }

    uint8_t sending_pos[sizeof(uint64_t)] = {0};
    net_pack_u64(sending_pos, position);

    if (send_file_control_packet(m, env, friendnumber, true, file_number, FILECONTROL_SEEK, sending_pos,
                                 (uint16_t)sizeof(sending_pos))) {
        Friend *f_mut = get_friend_mut(m, friendnumber);
        if (f_mut != nullptr) {
            f_mut->file_receiving[file_number].transferred = position;
        }
    } else {
        return -8;
    }

    return 0;
}

#define MAX_FILE_DATA_SIZE (MAX_CRYPTO_DATA_SIZE - 2U)

/** @return packet number on success.
 * @retval -1 on failure.
 */
static int64_t send_file_data_packet(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, int32_t friendnumber,
                                     uint8_t filenumber,
                                     const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data, uint16_t length)
{
    const Friend *f = get_friend_const(m, friendnumber);
    if (f == nullptr || length > MAX_FILE_DATA_SIZE
            || m->net_crypto == nullptr || m->fr_c == nullptr || m->net == nullptr) {
        return -1;
    }

    const uint16_t packet_size = (uint16_t)(2U + length);
    uint8_t packet[MAX_CRYPTO_DATA_SIZE] = {0};
    packet[0] = PACKET_ID_FILE_DATA;
    packet[1] = filenumber;

    if (length > 0) {
        if (data == nullptr) {
            return -1;
        }
        memcpy(packet + 2, data, length);
    }

    return write_cryptpacket(m->net_crypto, env->log, env->mono_time, m->net,
                             friend_connection_crypt_connection_id(m->fr_c, f->friendcon_id),
                             packet, packet_size, true);
}

#define MIN_SLOTS_FREE (CRYPTO_MIN_QUEUE_LENGTH / 4U)
/** @brief Send file data.
 *
 * @retval 0 on success
 * @retval -1 if friend not valid.
 * @retval -2 if friend not online.
 * @retval -3 if filenumber invalid.
 * @retval -4 if file transfer not transferring.
 * @retval -5 if bad data size.
 * @retval -6 if packet queue full.
 * @retval -7 if wrong position.
 */
int send_file_data(Messenger *m, const Messenger_Env *env, int32_t friendnumber, uint32_t filenumber, uint64_t position,
                   const uint8_t *TOX_COUNTED_BY_OR_NULL(length) data, uint16_t length)
{
    const Friend *f = get_friend_const(m, friendnumber);
    if (f == nullptr) {
        return -1;
    }

    if (f->status != FRIEND_ONLINE) {
        return -2;
    }

    if (filenumber >= MAX_CONCURRENT_FILE_PIPES) {
        return -3;
    }

    const struct File_Transfers *ft_check = &f->file_sending[filenumber];

    if (ft_check->status != FILESTATUS_TRANSFERRING) {
        return -4;
    }

    if (length > MAX_FILE_DATA_SIZE) {
        return -5;
    }

    if (ft_check->size - ft_check->transferred < length) {
        return -5;
    }

    if (ft_check->size != UINT64_MAX && length != MAX_FILE_DATA_SIZE && (ft_check->transferred + length) != ft_check->size) {
        return -5;
    }

    if (position != ft_check->transferred || (ft_check->requested <= position && ft_check->size != 0)) {
        return -7;
    }

    if (m->net_crypto == nullptr || m->fr_c == nullptr) {
        return -6;
    }

    /* Prevent file sending from filling up the entire buffer preventing messages from being sent. */
    if (crypto_num_free_sendqueue_slots(m->net_crypto, friend_connection_crypt_connection_id(m->fr_c,
                                        f->friendcon_id)) < MIN_SLOTS_FREE) {
        return -6;
    }

    const int64_t ret = send_file_data_packet(m, env, friendnumber, (uint8_t)filenumber, data, length);

    if (ret != -1) {
        Friend *f_mut = get_friend_mut(m, friendnumber);
        if (f_mut != nullptr) {
            struct File_Transfers *ft = &f_mut->file_sending[filenumber];
            ft->transferred += length;

            if (length != MAX_FILE_DATA_SIZE || ft->size == ft->transferred) {
                ft->status = FILESTATUS_FINISHED;
                ft->last_packet_number = (uint32_t)ret;
            }
        }

        return 0;
    }

    return -6;
}

/**
 * Iterate over all file transfers and request chunks (from the client) for each
 * of them.
 *
 * The free_slots parameter is updated by this function.
 *
 * @return true if there's still work to do, false otherwise.
 */
static bool do_all_filetransfers(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                 Tox_Events_State *_Nullable events,
                                 int32_t friendnumber, uint32_t *_Nonnull free_slots)
{
    if (m->net_crypto == nullptr || m->fr_c == nullptr || m->net == nullptr) {
        return false;
    }

    // Iterate over file transfers as long as we're sending files
    for (uint32_t i = 0; i < MAX_CONCURRENT_FILE_PIPES; ++i) {
        const Friend *f = get_friend_const(m, friendnumber);
        if (f == nullptr || f->num_sending_files == 0) {
            // no active file transfers anymore
            return false;
        }

        if (*free_slots == 0) {
            // send buffer full enough
            return false;
        }

        const uint8_t ft_status = f->file_sending[i].status;
        const uint8_t ft_paused = f->file_sending[i].paused;
        const uint32_t ft_last_pkt = f->file_sending[i].last_packet_number;
        const uint64_t ft_size = f->file_sending[i].size;
        const uint64_t ft_transferred = f->file_sending[i].transferred;
        const uint64_t ft_requested = f->file_sending[i].requested;
        const uint64_t ft_serial = f->file_sending[i].serial;
        const int friendcon_id = f->friendcon_id;

        if (ft_status == FILESTATUS_NONE || ft_status == FILESTATUS_NOT_ACCEPTED) {
            // Filetransfers not actively sending, nothing to do
            continue;
        }

        if (max_speed_reached(m->net_crypto, env->log, env->mono_time, m->net,
                              friend_connection_crypt_connection_id(m->fr_c, friendcon_id))) {
            LOGGER_DEBUG(env->log, "maximum connection speed reached");
            // connection doesn't support any more data
            return false;
        }

        // If the file transfer is complete, we request a chunk of size 0.
        if (ft_status == FILESTATUS_FINISHED && friend_received_packet(m, friendnumber, ft_last_pkt) == 0) {
            if (events != nullptr) {
                uint8_t friend_pk[TOX_PUBLIC_KEY_SIZE] = {0};
                event_friend_public_key(m, (uint32_t)friendnumber, friend_pk);
                tox_events_handle_file_chunk_request((uint32_t)friendnumber, friend_pk, i, ft_serial,
                                                     ft_transferred, 0, events);
            }

            // Now it's inactive, we're no longer sending this.
            Friend *f_mut = get_friend_mut(m, friendnumber);
            if (f_mut != nullptr) {
                f_mut->file_sending[i].status = FILESTATUS_NONE;
                --f_mut->num_sending_files;
            }
        } else if (ft_status == FILESTATUS_TRANSFERRING && ft_paused == FILE_PAUSE_NOT) {
            if (ft_size == 0) {
                /* Send 0 data to friend if file is 0 length. */
                send_file_data(m, env, friendnumber, i, 0, nullptr, 0);
                continue;
            }

            if (ft_size == ft_requested) {
                // This file transfer is done.
                continue;
            }

            const uint16_t length = (uint16_t)min_u64(ft_size - ft_requested, MAX_FILE_DATA_SIZE);
            const uint64_t position = ft_requested;

            Friend *f_mut = get_friend_mut(m, friendnumber);
            if (f_mut != nullptr) {
                f_mut->file_sending[i].requested += length;
            }

            if (events != nullptr) {
                uint8_t friend_pk[TOX_PUBLIC_KEY_SIZE] = {0};
                event_friend_public_key(m, (uint32_t)friendnumber, friend_pk);
                tox_events_handle_file_chunk_request((uint32_t)friendnumber, friend_pk, i, ft_serial,
                                                     position, length, events);
            }

            // The allocated slot is no longer free.
            --*free_slots;
        }
    }

    return true;
}

static void do_reqchunk_filecb(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                               Tox_Events_State *_Nullable events, int32_t friendnumber)
{
    const Friend *f = get_friend_const(m, friendnumber);
    // We're not currently doing any file transfers.
    if (f == nullptr || f->num_sending_files == 0 || m->net_crypto == nullptr || m->fr_c == nullptr) {
        return;
    }

    // The number of packet slots left in the sendbuffer.
    // This is a per friend count (CRYPTO_PACKET_BUFFER_SIZE).
    uint32_t free_slots = crypto_num_free_sendqueue_slots(
                              m->net_crypto,
                              friend_connection_crypt_connection_id(m->fr_c, f->friendcon_id));

    // We keep MIN_SLOTS_FREE slots free for other packets, otherwise file
    // transfers might block other traffic for a long time.
    free_slots = free_slots > MIN_SLOTS_FREE ? free_slots - MIN_SLOTS_FREE : 0;

    // Maximum number of outer loops below. If the client doesn't send file
    // chunks from within the chunk request callback handler, we never realise
    // that the file transfer has finished and may end up in an infinite loop.
    const uint32_t max_ft_loops = 128U;

    for (uint32_t i = 0; i < max_ft_loops; ++i) {
        if (!do_all_filetransfers(m, env, events, friendnumber, &free_slots)) {
            break;
        }

        if (free_slots == 0) {
            // stop when the buffer is full enough
            break;
        }
    }
}

/** @brief Run this when the friend disconnects.
 * Kill all current file transfers.
 */
static void break_files(Messenger *m, int32_t friendnumber)
{
    Friend *const f = get_friend_mut(m, friendnumber);
    if (f == nullptr) {
        return;
    }

    for (uint32_t i = 0; i < MAX_CONCURRENT_FILE_PIPES; ++i) {
        f->file_sending[i].status = FILESTATUS_NONE;
        f->file_receiving[i].status = FILESTATUS_NONE;
    }
}

static struct File_Transfers *_Nullable get_file_transfer(Friend *_Nonnull sender, bool outbound,
        uint8_t filenumber, uint32_t *_Nonnull real_filenumber)
{
    struct File_Transfers *ft = nullptr;

    if (outbound) {
        *real_filenumber = filenumber;
        ft = &sender->file_sending[filenumber];
    } else {
        *real_filenumber = ((uint32_t)filenumber + 1U) << 16;
        ft = &sender->file_receiving[filenumber];
    }

    if (ft->status == FILESTATUS_NONE) {
        return nullptr;
    }

    return ft;
}

/** @retval -1 on failure
 * @retval 0 on success.
 */
static int handle_filecontrol(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                              Tox_Events_State *_Nullable events, int32_t friendnumber,
                              bool outbound, uint8_t filenumber, uint8_t control_type,
                              const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data, uint16_t length)
{
    Friend *f = get_friend_mut(m, friendnumber);
    if (f == nullptr) {
        return -1;
    }

    uint32_t real_filenumber = 0;
    struct File_Transfers *ft = get_file_transfer(f, outbound, filenumber, &real_filenumber);

    if (ft == nullptr) {
        /* A kill for a transfer we ended too needs no answer. */
        if (control_type != FILECONTROL_KILL) {
            LOGGER_DEBUG(env->log, "file control (friend %d, file %d): file transfer does not exist; telling the other to kill it",
                         friendnumber, filenumber);
            send_file_control_packet(m, env, friendnumber, !outbound, filenumber, FILECONTROL_KILL, nullptr, 0);
        }

        return -1;
    }

    const uint64_t file_serial = ft->serial;
    uint8_t friend_pk[TOX_PUBLIC_KEY_SIZE] = {0};
    pk_copy(friend_pk, f->real_pk);

    switch (control_type) {
        case FILECONTROL_ACCEPT: {
            if (outbound && ft->status == FILESTATUS_NOT_ACCEPTED) {
                ft->status = FILESTATUS_TRANSFERRING;
                ++f->num_sending_files;
            } else {
                if ((ft->paused & FILE_PAUSE_OTHER) != 0) {
                    ft->paused ^= FILE_PAUSE_OTHER;
                } else {
                    LOGGER_DEBUG(env->log, "file control (friend %d, file %d): friend told us to resume file transfer that wasn't paused",
                                 friendnumber, filenumber);
                    return -1;
                }
            }

            Tox_File_Control tox_ctrl = TOX_FILE_CONTROL_RESUME;
            if (events != nullptr && filecontrol_to_tox(control_type, &tox_ctrl)) {
                tox_events_handle_file_recv_control((uint32_t)friendnumber, friend_pk, real_filenumber,
                                                    file_serial, tox_ctrl, events);
            }

            return 0;
        }

        case FILECONTROL_PAUSE: {
            if ((ft->paused & FILE_PAUSE_OTHER) != 0 || ft->status != FILESTATUS_TRANSFERRING) {
                LOGGER_DEBUG(env->log, "file control (friend %d, file %d): friend told us to pause file transfer that is already paused",
                             friendnumber, filenumber);
                return -1;
            }

            ft->paused |= FILE_PAUSE_OTHER;

            Tox_File_Control tox_ctrl = TOX_FILE_CONTROL_PAUSE;
            if (events != nullptr && filecontrol_to_tox(control_type, &tox_ctrl)) {
                tox_events_handle_file_recv_control((uint32_t)friendnumber, friend_pk, real_filenumber,
                                                    file_serial, tox_ctrl, events);
            }

            return 0;
        }

        case FILECONTROL_KILL: {
            Tox_File_Control tox_ctrl = TOX_FILE_CONTROL_CANCEL;
            if (events != nullptr && filecontrol_to_tox(control_type, &tox_ctrl)) {
                tox_events_handle_file_recv_control((uint32_t)friendnumber, friend_pk, real_filenumber,
                                                    file_serial, tox_ctrl, events);
            }

            if (outbound && (ft->status == FILESTATUS_TRANSFERRING || ft->status == FILESTATUS_FINISHED)) {
                --f->num_sending_files;
            }

            ft->status = FILESTATUS_NONE;

            return 0;
        }

        case FILECONTROL_SEEK: {
            uint64_t position = 0;

            if (length != sizeof(position) || data == nullptr) {
                LOGGER_DEBUG(env->log, "file control (friend %d, file %d): expected payload of length %u, but got %d",
                             friendnumber, filenumber, (unsigned int)sizeof(position), length);
                return -1;
            }

            /* seek can only be sent by the receiver to seek before resuming broken transfers. */
            if (ft->status != FILESTATUS_NOT_ACCEPTED || !outbound) {
                LOGGER_DEBUG(env->log,
                             "file control (friend %d, file %d): seek was either sent by a sender or by the receiver after accepting",
                             friendnumber, filenumber);
                return -1;
            }

            net_unpack_u64(data, &position);

            if (position >= ft->size) {
                LOGGER_DEBUG(env->log,
                             "file control (friend %d, file %d): seek position %lu exceeds file size %lu",
                             friendnumber, filenumber, (unsigned long)position, (unsigned long)ft->size);
                return -1;
            }

            ft->requested = position;
            ft->transferred = position;
            return 0;
        }

        default: {
            LOGGER_DEBUG(env->log, "file control (friend %d, file %d): invalid file control: %d",
                         friendnumber, filenumber, control_type);
            return -1;
        }
    }
}

static int m_handle_lossy_packet(Messenger *_Nonnull m, Tox_Events_State *_Nullable events, int friendcon_id,
                                 const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (!m_friend_exists(m, friendcon_id) || length == 0) {
        return 1;
    }

    if (events != nullptr) {
        uint8_t friend_pk[TOX_PUBLIC_KEY_SIZE] = {0};
        event_friend_public_key(m, (uint32_t)friendcon_id, friend_pk);
        tox_events_handle_friend_lossy_packet((uint32_t)friendcon_id, friend_pk, data, length, events);
    }

    return 1;
}

int m_send_custom_lossy_packet(Messenger *m, const Messenger_Env *env, int32_t friendnumber,
                               const uint8_t *TOX_COUNTED_BY(length) data, uint32_t length)
{
    const Friend *f = get_friend_const(m, friendnumber);
    if (f == nullptr) {
        return -1;
    }

    if (length == 0 || length > MAX_CRYPTO_DATA_SIZE) {
        return -2;
    }

    if (data[0] < PACKET_ID_RANGE_LOSSY_START || data[0] > PACKET_ID_RANGE_LOSSY_END) {
        return -3;
    }

    if (f->status != FRIEND_ONLINE) {
        return -4;
    }

    if (m->net_crypto == nullptr || m->fr_c == nullptr || m->net == nullptr) {
        return -5;
    }

    if (send_lossy_cryptpacket(m->net_crypto, env->log, env->mono_time, m->net,
                               friend_connection_crypt_connection_id(m->fr_c, f->friendcon_id),
                               data, (uint16_t)length) == -1) {
        return -5;
    }

    return 0;
}

static int handle_custom_lossless_packet(Messenger *_Nonnull m, Tox_Events_State *_Nullable events, int friend_num,
        const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length)
{
    if (!m_friend_exists(m, friend_num) || length == 0) {
        return -1;
    }

    if (packet[0] < PACKET_ID_RANGE_LOSSLESS_CUSTOM_START || packet[0] > PACKET_ID_RANGE_LOSSLESS_CUSTOM_END) {
        // allow PACKET_ID_MSI packets to be handled by custom packet handler
        if (packet[0] != PACKET_ID_MSI) {
            return -1;
        }
    }

    if (events != nullptr) {
        uint8_t friend_pk[TOX_PUBLIC_KEY_SIZE] = {0};
        event_friend_public_key(m, (uint32_t)friend_num, friend_pk);
        tox_events_handle_friend_lossless_packet((uint32_t)friend_num, friend_pk, packet, length, events);
    }

    return 1;
}

int send_custom_lossless_packet(Messenger *m, const Messenger_Env *env, int32_t friendnumber,
                                const uint8_t *TOX_COUNTED_BY(length) data, uint32_t length)
{
    if (m_friend_exists(m, friendnumber) && length > 0 && length <= MAX_CRYPTO_DATA_SIZE
            && (data[0] < PACKET_ID_RANGE_LOSSLESS_CUSTOM_START || data[0] > PACKET_ID_RANGE_LOSSLESS_CUSTOM_END)
            && data[0] != PACKET_ID_MSI) {
        return -3;
    }

    return m_send_lossless_packet(m, env, friendnumber, data, length);
}

int m_send_lossless_packet(Messenger *m, const Messenger_Env *env, int32_t friendnumber,
                           const uint8_t *TOX_COUNTED_BY(length) data, uint32_t length)
{
    const Friend *f = get_friend_const(m, friendnumber);
    if (f == nullptr) {
        return -1;
    }

    if (length == 0 || length > MAX_CRYPTO_DATA_SIZE) {
        return -2;
    }

    if (f->status != FRIEND_ONLINE) {
        return -4;
    }

    if (m->net_crypto == nullptr || m->fr_c == nullptr || m->net == nullptr) {
        return -5;
    }

    if (write_cryptpacket(m->net_crypto, env->log, env->mono_time, m->net,
                          friend_connection_crypt_connection_id(m->fr_c, f->friendcon_id),
                          data, (uint16_t)length, true) == -1) {
        return -5;
    }

    return 0;
}

/** Function to filter out friend requests from already-added friends. */
static bool friend_already_added(const Messenger *_Nonnull m, const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE])
{
    return getfriend_id(m, public_key) != -1;
}

static void handle_incoming_friend_request(Messenger *_Nonnull m, Tox_Events_State *_Nullable events,
        const uint8_t source_pubkey[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
        const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (m->fr == nullptr) {
        return;
    }

    Friend_Request_Event req = {0};
    if (friendreq_handle_packet(m->fr, source_pubkey, data, length,
                                friend_already_added(m, source_pubkey), &req) == 0) {
        if (events != nullptr && req.message_len <= sizeof(req.message)) {
            tox_events_handle_friend_request(req.source_pubkey,
                                             req.message_len > 0 ? req.message : nullptr,
                                             req.message_len, events);
        }
    }
}

/** @brief Check for and handle a timed-out friend request.
 *
 * If the request has timed-out then the friend status is set back to FRIEND_ADDED.
 */
static void check_friend_request_timed_out(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
        Tox_Events_State *_Nullable events, uint32_t friendcon_id, uint64_t t)
{
    const Friend *f = get_friend_const(m, (int32_t)friendcon_id);
    if (f == nullptr) {
        return;
    }

    if (f->friendrequest_lastsent + f->friendrequest_timeout < t) {
        set_friend_status(m, env, events, (int32_t)friendcon_id, FRIEND_ADDED);
        /* Double the default timeout every time if friendrequest is assumed
         * to have been sent unsuccessfully.
         */
        Friend *f_mut = get_friend_mut(m, (int32_t)friendcon_id);
        if (f_mut != nullptr) {
            f_mut->friendrequest_timeout *= 2U;
        }
    }
}

static int m_handle_status(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                           Tox_Events_State *_Nullable events, int friendcon_id, bool status)
{
    const Friend *f = get_friend_const(m, friendcon_id);
    if (f == nullptr) {
        return -1;
    }

    if (status) { /* Went online. */
        send_online_packet(m, env, f->friendcon_id);
    } else { /* Went offline. */
        if (f->status == FRIEND_ONLINE) {
            set_friend_status(m, env, events, friendcon_id, FRIEND_CONFIRMED);
        }
    }

    return 0;
}

static int m_handle_packet_offline(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                   Tox_Events_State *_Nullable events,
                                   const int friendcon_id, const uint16_t data_length)
{
    if (data_length == 0) {
        set_friend_status(m, env, events, friendcon_id, FRIEND_CONFIRMED);
    }

    return 0;
}

static int m_handle_packet_nickname(Messenger *_Nonnull m, Tox_Events_State *_Nullable events,
                                    const int friendcon_id,
                                    const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(data_length) data,
                                    const uint16_t data_length)
{
    if (data_length > MAX_NAME_LENGTH) {
        return 0;
    }

    if (data_length > 0 && data == nullptr) {
        return 0;
    }

    /* inform of namechange before we overwrite the old name */
    if (events != nullptr) {
        uint8_t friend_pk[TOX_PUBLIC_KEY_SIZE] = {0};
        event_friend_public_key(m, (uint32_t)friendcon_id, friend_pk);
        tox_events_handle_friend_name((uint32_t)friendcon_id, friend_pk, data, data_length, events);
    }

    Friend *f = get_friend_mut(m, friendcon_id);
    if (f != nullptr) {
        if (data_length > 0 && data != nullptr) {
            memcpy(f->name, data, data_length);
        }
        f->name_length = data_length;
    }

    return 0;
}

static int m_handle_packet_statusmessage(Messenger *_Nonnull m, Tox_Events_State *_Nullable events,
        const int friendcon_id,
        const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(data_length) data,
        const uint16_t data_length)
{
    if (data_length > MAX_STATUSMESSAGE_LENGTH) {
        return 0;
    }

    if (data_length > 0 && data == nullptr) {
        return 0;
    }

    if (events != nullptr) {
        uint8_t friend_pk[TOX_PUBLIC_KEY_SIZE] = {0};
        event_friend_public_key(m, (uint32_t)friendcon_id, friend_pk);
        tox_events_handle_friend_status_message((uint32_t)friendcon_id, friend_pk, data, data_length, events);
    }

    set_friend_statusmessage(m, friendcon_id, data, data_length);

    return 0;
}

static int m_handle_packet_userstatus(Messenger *_Nonnull m, Tox_Events_State *_Nullable events,
                                      const int friendcon_id,
                                      const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(data_length) data,
                                      const uint16_t data_length)
{
    if (data_length != 1 || data == nullptr) {
        return 0;
    }

    Userstatus status = USERSTATUS_INVALID;
    if (!userstatus_from_int(data[0], &status)) {
        return 0;
    }

    Tox_User_Status tox_status = TOX_USER_STATUS_NONE;
    if (!userstatus_to_tox(status, &tox_status)) {
        return 0;
    }

    if (events != nullptr) {
        uint8_t friend_pk[TOX_PUBLIC_KEY_SIZE] = {0};
        event_friend_public_key(m, (uint32_t)friendcon_id, friend_pk);
        tox_events_handle_friend_status((uint32_t)friendcon_id, friend_pk, tox_status, events);
    }

    set_friend_userstatus(m, friendcon_id, status);

    return 0;
}

static int m_handle_packet_typing(Messenger *_Nonnull m, Tox_Events_State *_Nullable events,
                                  const int friendcon_id,
                                  const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(data_length) data,
                                  const uint16_t data_length)
{
    if (data_length != 1 || data == nullptr) {
        return 0;
    }

    const bool typing = data[0] != 0;

    set_friend_typing(m, friendcon_id, typing);

    if (events != nullptr) {
        uint8_t friend_pk[TOX_PUBLIC_KEY_SIZE] = {0};
        event_friend_public_key(m, (uint32_t)friendcon_id, friend_pk);
        tox_events_handle_friend_typing((uint32_t)friendcon_id, friend_pk, typing, events);
    }

    return 0;
}

static int m_handle_packet_message(Messenger *_Nonnull m, Tox_Events_State *_Nullable events,
                                   const int friendcon_id,
                                   const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(data_length) data,
                                   const uint16_t data_length, const Message_Type message_type)
{
    if (data_length == 0 || data == nullptr) {
        return 0;
    }

    if (events != nullptr) {
        uint8_t friend_pk[TOX_PUBLIC_KEY_SIZE] = {0};
        event_friend_public_key(m, (uint32_t)friendcon_id, friend_pk);
        tox_events_handle_friend_message((uint32_t)friendcon_id, friend_pk,
                                         message_type_to_tox(message_type), data, data_length, events);
    }

    return 0;
}

static int m_handle_packet_invite_conference(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
        Tox_Events_State *_Nullable events,
        const int friendcon_id,
        const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(data_length) data,
        const uint16_t data_length)
{
    if (data_length == 0 || data == nullptr) {
        return 0;
    }

    struct Group_Chats *g_c = TOX_TAKE(m->conferences_object);
    if (g_c != nullptr) {
        group_handle_invite_packet(g_c, m, env, events, (uint32_t)friendcon_id, data, data_length);
        m_put_conferences(m, env, g_c);
    }

    return 0;
}

static int m_handle_packet_file_sendrequest(Messenger *_Nonnull m, Tox_Events_State *_Nullable events,
        const int friendcon_id,
        const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(data_length) data,
        const uint16_t data_length)
{
    const uint32_t head_length = 1U + (uint32_t)sizeof(uint32_t) + (uint32_t)sizeof(uint64_t) + FILE_ID_LENGTH;
    if (data_length < head_length || data == nullptr) {
        return 0;
    }

    const uint8_t filenumber = data[0];

#if UINT8_MAX >= MAX_CONCURRENT_FILE_PIPES
    if (filenumber >= MAX_CONCURRENT_FILE_PIPES) {
        return 0;
    }
#endif /* UINT8_MAX >= MAX_CONCURRENT_FILE_PIPES */

    uint64_t filesize = 0;
    uint32_t file_type = 0;
    const uint16_t filename_length = (uint16_t)(data_length - head_length);

    if (filename_length > MAX_FILENAME_LENGTH) {
        return 0;
    }

    memcpy(&file_type, data + 1, sizeof(file_type));
    file_type = net_ntohl(file_type);

    net_unpack_u64(data + 1 + sizeof(uint32_t), &filesize);

    Friend *f = get_friend_mut(m, friendcon_id);
    if (f == nullptr) {
        return 0;
    }

    struct File_Transfers *ft = &f->file_receiving[filenumber];

    if (ft->status != FILESTATUS_NONE) {
        return 0;
    }

    ft->status = FILESTATUS_NOT_ACCEPTED;
    ++m->file_serial;
    const uint64_t serial = m->file_serial;
    ft->serial = serial;
    ft->size = filesize;
    ft->transferred = 0;
    ft->paused = FILE_PAUSE_NOT;
    memcpy(ft->id, data + 1 + sizeof(uint32_t) + sizeof(uint64_t), FILE_ID_LENGTH);

    uint8_t friend_pk[TOX_PUBLIC_KEY_SIZE] = {0};
    pk_copy(friend_pk, f->real_pk);

    const uint32_t real_filenumber = ((uint32_t)filenumber + 1U) << 16;

    if (events != nullptr) {
        tox_events_handle_file_recv((uint32_t)friendcon_id, friend_pk, real_filenumber, serial,
                                    file_type, filesize,
                                    filename_length > 0 ? (data + head_length) : nullptr,
                                    filename_length, events);
    }

    return 0;
}

static int m_handle_packet_file_control(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                        Tox_Events_State *_Nullable events,
                                        const int friendcon_id,
                                        const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(data_length) data,
                                        const uint16_t data_length)
{
    if (data_length < 3 || data == nullptr) {
        return 0;
    }

    // On the other side, "outbound" is "inbound", i.e. if they send 1,
    // that means "inbound" on their side, but we call it "outbound"
    // here.
    const bool outbound = data[0] == 1;
    const uint8_t filenumber = data[1];
    const uint8_t control_type = data[2];

#if UINT8_MAX >= MAX_CONCURRENT_FILE_PIPES
    if (filenumber >= MAX_CONCURRENT_FILE_PIPES) {
        return 0;
    }
#endif /* UINT8_MAX >= MAX_CONCURRENT_FILE_PIPES */

    const uint16_t extra_len = (uint16_t)(data_length - 3U);
    handle_filecontrol(m, env, events, friendcon_id, outbound, filenumber, control_type,
                       extra_len > 0 ? (data + 3) : nullptr, extra_len);

    return 0;
}

static int m_handle_packet_file_data(Messenger *_Nonnull m, Tox_Events_State *_Nullable events,
                                     const int friendcon_id,
                                     const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(data_length) data,
                                     const uint16_t data_length)
{
    if (data_length < 1 || data == nullptr) {
        return 0;
    }

    const uint8_t filenumber = data[0];

#if UINT8_MAX >= MAX_CONCURRENT_FILE_PIPES
    if (filenumber >= MAX_CONCURRENT_FILE_PIPES) {
        return 0;
    }
#endif /* UINT8_MAX >= MAX_CONCURRENT_FILE_PIPES */

    Friend *f = get_friend_mut(m, friendcon_id);
    if (f == nullptr) {
        return 0;
    }

    struct File_Transfers *ft = &f->file_receiving[filenumber];

    if (ft->status != FILESTATUS_TRANSFERRING) {
        return 0;
    }

    uint64_t position = ft->transferred;
    const uint64_t serial = ft->serial;
    const uint32_t real_filenumber = ((uint32_t)filenumber + 1U) << 16;

    uint8_t friend_pk[TOX_PUBLIC_KEY_SIZE] = {0};
    pk_copy(friend_pk, f->real_pk);

    /* Prevent more data than the filesize from being passed to clients. */
    uint16_t file_data_length = (uint16_t)min_u64((uint64_t)(data_length - 1U), ft->size - ft->transferred);

    if (events != nullptr) {
        tox_events_handle_file_recv_chunk((uint32_t)friendcon_id, friend_pk, real_filenumber, serial,
                                          position,
                                          file_data_length > 0 ? (data + 1) : nullptr,
                                          file_data_length, events);
    }

    ft->transferred += file_data_length;

    if (file_data_length > 0 && (ft->transferred >= ft->size || file_data_length != MAX_FILE_DATA_SIZE)) {
        file_data_length = 0;
        position = ft->transferred;

        /* Full file received. */
        if (events != nullptr) {
            tox_events_handle_file_recv_chunk((uint32_t)friendcon_id, friend_pk, real_filenumber, serial,
                                              position, nullptr, 0, events);
        }
    }

    /* Data is zero, filetransfer is over. */
    if (file_data_length == 0) {
        ft->status = FILESTATUS_NONE;
    }

    return 0;
}

static int m_handle_packet_invite_groupchat(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
        Ev *_Nonnull ev, Tox_Events_State *_Nullable events,
        const int friendcon_id,
        const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(data_length) data,
        const uint16_t data_length)
{
    // first two bytes are messenger packet type and group invite type
    if (data_length < 2U + GC_JOIN_DATA_LENGTH || data == nullptr) {
        return 0;
    }

    const uint8_t invite_type = data[1];
    const uint8_t *join_data = data + 2;
    const uint16_t join_data_len = (uint16_t)(data_length - 2U);

    if (invite_type == GROUP_INVITE && data_length != 2U + GC_JOIN_DATA_LENGTH) {
        if (m->group_handler != nullptr) {
            uint8_t chat_id[CHAT_ID_SIZE] = {0};
            memcpy(chat_id, join_data, CHAT_ID_SIZE);
            if (gc_needs_invite(m->group_handler, chat_id) && events != nullptr) {
                uint8_t friend_pk[TOX_PUBLIC_KEY_SIZE] = {0};
                event_friend_public_key(m, (uint32_t)friendcon_id, friend_pk);
                const uint16_t group_name_len = (uint16_t)(join_data_len - GC_JOIN_DATA_LENGTH);
                tox_events_handle_group_invite((uint32_t)friendcon_id, friend_pk,
                                               join_data, GC_JOIN_DATA_LENGTH,
                                               join_data + GC_JOIN_DATA_LENGTH, group_name_len,
                                               events);
            }
        }
    } else if (invite_type == GROUP_INVITE_ACCEPTED) {
        GC_Session *gh = TOX_TAKE(m->group_handler);
        if (gh != nullptr) {
            handle_gc_invite_accepted_packet(gh, m, env, ev, friendcon_id, join_data, join_data_len);
            m_put_group_handler(m, env, ev, gh);
        }
    } else if (invite_type == GROUP_INVITE_CONFIRMATION) {
        GC_Session *gh = TOX_TAKE(m->group_handler);
        if (gh != nullptr) {
            handle_gc_invite_confirmed_packet(gh, m, env, ev, friendcon_id, join_data, join_data_len);
            m_put_group_handler(m, env, ev, gh);
        }
    } else if (invite_type == GROUP_PROBE) {
        GC_Session *gh = TOX_TAKE(m->group_handler);
        if (gh != nullptr) {
            handle_gc_probe_packet(gh, m, env, friendcon_id, join_data, join_data_len);
            m_put_group_handler(m, env, ev, gh);
        }
    } else if (invite_type == GROUP_PROBE_RESPONSE) {
        GC_Session *gh = TOX_TAKE(m->group_handler);
        if (gh != nullptr) {
            handle_gc_probe_response_packet(gh, m, env, ev, friendcon_id, join_data, join_data_len);
            m_put_group_handler(m, env, ev, gh);
        }
    }

    return 0;
}

static int m_handle_packet(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                           Ev *_Nonnull ev, Tox_Events_State *_Nullable events, int friendcon_id,
                           const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    const Friend *f = get_friend_const(m, friendcon_id);
    if (f == nullptr) {
        return -1;
    }

    if (length == 0) {
        return -1;
    }

    const uint8_t packet_id = data[0];
    const uint16_t payload_length = (uint16_t)(length - 1U);
    const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(payload_length) payload =
        payload_length > 0 ? (data + 1) : nullptr;

    if (f->status != FRIEND_ONLINE) {
        if (packet_id == PACKET_ID_ONLINE && length == 1) {
            const int fc_id = f->friendcon_id;
            set_friend_status(m, env, events, friendcon_id, FRIEND_ONLINE);
            send_online_packet(m, env, fc_id);
        } else {
            return -1;
        }
    }

    switch (packet_id) {
        case PACKET_ID_OFFLINE:
            return m_handle_packet_offline(m, env, events, friendcon_id, payload_length);
        case PACKET_ID_NICKNAME:
            return m_handle_packet_nickname(m, events, friendcon_id, payload, payload_length);
        case PACKET_ID_STATUSMESSAGE:
            return m_handle_packet_statusmessage(m, events, friendcon_id, payload, payload_length);
        case PACKET_ID_USERSTATUS:
            return m_handle_packet_userstatus(m, events, friendcon_id, payload, payload_length);
        case PACKET_ID_TYPING:
            return m_handle_packet_typing(m, events, friendcon_id, payload, payload_length);
        case PACKET_ID_MESSAGE:
            return m_handle_packet_message(m, events, friendcon_id, payload, payload_length, MESSAGE_NORMAL);
        case PACKET_ID_ACTION:
            return m_handle_packet_message(m, events, friendcon_id, payload, payload_length, MESSAGE_ACTION);
        case PACKET_ID_INVITE_CONFERENCE:
            return m_handle_packet_invite_conference(m, env, events, friendcon_id, payload, payload_length);
        case PACKET_ID_FILE_SENDREQUEST:
            return m_handle_packet_file_sendrequest(m, events, friendcon_id, payload, payload_length);
        case PACKET_ID_FILE_CONTROL:
            return m_handle_packet_file_control(m, env, events, friendcon_id, payload, payload_length);
        case PACKET_ID_FILE_DATA:
            return m_handle_packet_file_data(m, events, friendcon_id, payload, payload_length);
        case PACKET_ID_MSI:
            return handle_custom_lossless_packet(m, events, friendcon_id, data, length);
        case PACKET_ID_INVITE_GROUPCHAT:
            return m_handle_packet_invite_groupchat(m, env, ev, events, friendcon_id, payload, payload_length);
    }

    return handle_custom_lossless_packet(m, events, friendcon_id, data, length);
}

static void do_friends(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Tox_Events_State *_Nullable events)
{
    const uint64_t temp_time = mono_time_get(env->mono_time);
    for (uint32_t i = 0; i < m->num_friends && i < m->friends_cap; ++i) {
        if (m->friends == nullptr) {
            break;
        }

        if (m->friends[i].status == FRIEND_ADDED) {
            if (m->fr_c != nullptr && m->dht != nullptr && m->net_crypto != nullptr
                    && m->onion_c != nullptr && m->net != nullptr
                    && m->friends[i].info_size <= MAX_FRIEND_REQUEST_DATA_SIZE) {
                const int fc_id = m->friends[i].friendcon_id;
                const uint32_t nospam = m->friends[i].friendrequest_nospam;
                const uint16_t info_size = m->friends[i].info_size;
                uint8_t info[MAX_FRIEND_REQUEST_DATA_SIZE] = {0};
                if (info_size > 0) {
                    memcpy(info, m->friends[i].info, info_size);
                }

                const int fr = send_friend_request_packet(m->fr_c, env->log, env->mono_time, m->dht,
                               m->net_crypto, m->onion_c, m->net, fc_id, nospam, info, info_size);

                if (fr >= 0) {
                    set_friend_status(m, env, events, (int32_t)i, FRIEND_REQUESTED);
                    Friend *f_mut = get_friend_mut(m, (int32_t)i);
                    if (f_mut != nullptr) {
                        f_mut->friendrequest_lastsent = temp_time;
                    }
                }
            }
        }

        if (m->friends == nullptr || i >= m->num_friends || i >= m->friends_cap) {
            break;
        }

        if (m->friends[i].status == FRIEND_REQUESTED) {
            /* If we didn't connect to friend after successfully sending him a friend
             * request the request is deemed unsuccessful so we set the status back to
             * FRIEND_ADDED and try again.
             */
            check_friend_request_timed_out(m, env, events, i, temp_time);
        }

        if (m->friends == nullptr || i >= m->num_friends || i >= m->friends_cap) {
            break;
        }

        if (m->friends[i].status == FRIEND_ONLINE) { /* friend is online. */
            if (!m->friends[i].name_sent) {
                uint8_t self_name[MAX_NAME_LENGTH] = {0};
                const uint16_t self_name_len = m->name_length <= MAX_NAME_LENGTH ? m->name_length : MAX_NAME_LENGTH;
                if (self_name_len > 0) {
                    memcpy(self_name, m->name, self_name_len);
                }
                if (m_sendname(m, env, (int32_t)i, self_name, self_name_len)) {
                    Friend *f_mut = get_friend_mut(m, (int32_t)i);
                    if (f_mut != nullptr) {
                        f_mut->name_sent = true;
                    }
                }
            }

            if (m->friends != nullptr && i < m->friends_cap && !m->friends[i].statusmessage_sent) {
                uint8_t self_sm[MAX_STATUSMESSAGE_LENGTH] = {0};
                const uint16_t self_sm_len = m->statusmessage_length <= MAX_STATUSMESSAGE_LENGTH
                                             ? m->statusmessage_length : MAX_STATUSMESSAGE_LENGTH;
                if (self_sm_len > 0) {
                    memcpy(self_sm, m->statusmessage, self_sm_len);
                }
                if (send_statusmessage(m, env, (int32_t)i, self_sm, self_sm_len)) {
                    Friend *f_mut = get_friend_mut(m, (int32_t)i);
                    if (f_mut != nullptr) {
                        f_mut->statusmessage_sent = true;
                    }
                }
            }

            if (m->friends != nullptr && i < m->friends_cap && !m->friends[i].userstatus_sent) {
                if (send_userstatus(m, env, (int32_t)i, m->userstatus)) {
                    Friend *f_mut = get_friend_mut(m, (int32_t)i);
                    if (f_mut != nullptr) {
                        f_mut->userstatus_sent = true;
                    }
                }
            }

            if (m->friends != nullptr && i < m->friends_cap && !m->friends[i].user_istyping_sent) {
                const bool is_typing = m->friends[i].user_istyping;
                if (send_user_istyping(m, env, (int32_t)i, is_typing)) {
                    Friend *f_mut = get_friend_mut(m, (int32_t)i);
                    if (f_mut != nullptr) {
                        f_mut->user_istyping_sent = true;
                    }
                }
            }

            check_friend_tcp_udp(m, env, events, (int32_t)i);
            do_receipts(m, events, (int32_t)i);
            do_reqchunk_filecb(m, env, events, (int32_t)i);

            Friend *f_mut = get_friend_mut(m, (int32_t)i);
            if (f_mut != nullptr) {
                f_mut->last_seen_time = (uint64_t)time(nullptr);
            }
        }
    }
}

static void m_connection_status_callback(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
        Ev *_Nonnull ev, Tox_Events_State *_Nullable events)
{
    if (m->onion_c == nullptr) {
        return;
    }

    const Onion_Connection_Status conn_status = onion_connection_status(m->onion_c);
    if (conn_status != m->last_connection_status) {
        if (events != nullptr) {
            tox_events_handle_self_connection_status(onion_connection_status_to_tox(conn_status), events);
        }

        if (conn_status != ONION_CONNECTION_STATUS_NONE) {
            GC_Session *gh = TOX_TAKE(m->group_handler);
            if (gh != nullptr) {
                gc_find_peers(gh, m, env, ev);
                m_put_group_handler(m, env, ev, gh);
            }
        }

        m->last_connection_status = conn_status;
    }
}

#define DUMPING_CLIENTS_FRIENDS_EVERY_N_SECONDS 60UL

/** @brief Minimum messenger run interval in ms */
#define MIN_RUN_INTERVAL 50U

/**
 * @brief Return the time in milliseconds before `do_messenger()` should be called again
 *   for optimal performance.
 *
 * @return time (in ms) before the next `do_messenger()` needs to be run on success.
 */
uint32_t messenger_run_interval(const Messenger *m)
{
    if (m->net_crypto == nullptr) {
        return MIN_RUN_INTERVAL;
    }

    const uint32_t crypto_interval = crypto_run_interval(m->net_crypto);

    if (crypto_interval > MIN_RUN_INTERVAL) {
        return MIN_RUN_INTERVAL;
    }

    return crypto_interval;
}

static void set_onion_friend_gc_data(Onion_Client *_Nonnull onion_c, uint32_t onion_friend_idx,
                                     const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data,
                                     uint16_t length)
{
    Onion_Friend *onion_friend = onion_get_friend(onion_c, onion_friend_idx);
    if (onion_friend != nullptr) {
        onion_friend_set_gc_data(onion_friend, data, length);
    }
}

/** @brief Attempts to create a DHT announcement for a group chat with our connection info. An
 * announcement can only be created if we either have a UDP or TCP connection to the network.
 *
 * @retval true if success.
 */
static bool self_announce_group(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                GC_Chat *_Nonnull chat, uint32_t onion_friend_idx)
{
    if (m->onion_c == nullptr) {
        return false;
    }

    if (m->group_announce == nullptr || chat->tcp_conn == nullptr) {
        set_onion_friend_gc_data(m->onion_c, onion_friend_idx, nullptr, 0);
        return false;
    }

    GC_Public_Announce announce = {0};

    const bool ip_port_is_set = chat->self_udp_status != SELF_UDP_STATUS_NONE;
    const uint32_t tcp_num = tcp_copy_connected_relays(chat->tcp_conn, env->log, announce.base_announce.tcp_relays,
                             GCA_MAX_ANNOUNCED_TCP_RELAYS);

    if (tcp_num == 0 && !ip_port_is_set) {
        set_onion_friend_gc_data(m->onion_c, onion_friend_idx, nullptr, 0);
        return false;
    }

    // Wait for a relay before the first one. Some nodes tell others about it for a long time, even if
    // we announce the group again.
    if (tcp_num == 0 && chat->last_time_self_announce == 0 && tcp_connections_count(chat->tcp_conn) > 0) {
        return false;
    }

    announce.base_announce.tcp_relays_count = (uint8_t)tcp_num;
    announce.base_announce.ip_port_is_set = ip_port_is_set;

    if (ip_port_is_set) {
        announce.base_announce.ip_port = chat->self_ip_port;
    }

    memcpy(announce.base_announce.peer_public_key, chat->self_public_key.enc, ENC_PUBLIC_KEY_SIZE);
    memcpy(announce.chat_public_key, get_chat_id(&chat->chat_public_key), ENC_PUBLIC_KEY_SIZE);

    uint8_t gc_data[GCA_PUBLIC_ANNOUNCE_MAX_SIZE] = {0};
    const int length = gca_pack_public_announce(env->log, gc_data, sizeof(gc_data), &announce);

    if (length <= 0 || (uint32_t)length > sizeof(gc_data)) {
        set_onion_friend_gc_data(m->onion_c, onion_friend_idx, nullptr, 0);
        return false;
    }

    if (gca_add_self_announce(m->group_announce, m->mem, env->mono_time, &announce) == nullptr) {
        set_onion_friend_gc_data(m->onion_c, onion_friend_idx, nullptr, 0);
        return false;
    }

    set_onion_friend_gc_data(m->onion_c, onion_friend_idx, gc_data, (uint16_t)length);
    chat->update_self_announces = false;
    chat->last_time_self_announce = mono_time_get(env->mono_time);

    if (tcp_num > 0) {
        pk_copy(chat->announced_tcp_relay_pk, announce.base_announce.tcp_relays[0].public_key);
    } else {
        memzero(chat->announced_tcp_relay_pk, sizeof(chat->announced_tcp_relay_pk));
    }

    LOGGER_DEBUG(env->log, "Published group announce. TCP relays: %u, UDP status: %u", tcp_num,
                 (unsigned int)chat->self_udp_status);
    return true;
}

static void do_gc_onion_friends(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev)
{
    if (m->onion_c == nullptr) {
        return;
    }

    GC_Session *gh = TOX_TAKE(m->group_handler);
    if (gh == nullptr) {
        return;
    }

    const uint32_t num_friends = onion_get_friend_count(m->onion_c);

    for (uint32_t i = 0; i < num_friends; ++i) {
        const Onion_Friend *onion_friend = onion_get_friend(m->onion_c, i);

        if (onion_friend == nullptr || !onion_friend_is_groupchat(onion_friend)) {
            continue;
        }

        uint8_t gc_pk[CRYPTO_PUBLIC_KEY_SIZE] = {0};
        pk_copy(gc_pk, onion_friend_get_gc_public_key(onion_friend));

        GC_Chat *chat = gc_get_group_by_public_key(gh, gc_pk);

        if (chat == nullptr) {
            continue;
        }

        if (chat->update_self_announces) {
            self_announce_group(m, env, chat, i);
        }
    }

    m_put_group_handler(m, env, ev, gh);
}

static void dispatch_dht_found_ips(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev,
                                   const DHT_Found_Ip_List *_Nonnull found)
{
    if (m->fr_c == nullptr || m->net_crypto == nullptr) {
        return;
    }

    for (uint32_t i = 0; i < found->count && i < DHT_FRIEND_MAX_LOCKS; ++i) {
        friend_connections_handle_dht_ip(m->fr_c, env->log, env->mono_time, ev, m->net_crypto,
                                         found->entries[i].number, &found->entries[i].ip_port);
    }
}

static void drain_net_crypto_events(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev)
{
    if (m->net_crypto == nullptr) {
        return;
    }

    Net_Crypto_Event nc_ev = {0};
    while (net_crypto_poll_event(m->net_crypto, &nc_ev)) {
        switch (nc_ev.type) {
            case NET_CRYPTO_EVENT_NEW_CONNECTION:
            case NET_CRYPTO_EVENT_STATUS:
            case NET_CRYPTO_EVENT_DATA:
            case NET_CRYPTO_EVENT_LOSSY_DATA:
            case NET_CRYPTO_EVENT_DHT_PK: {
                if (m->fr_c != nullptr && m->dht != nullptr && m->onion_c != nullptr && m->net != nullptr) {
                    friend_connections_handle_nc_event(m->fr_c, env->log, env->mono_time, ev,
                                                       m->dht, m->net_crypto, m->onion_c, m->net, &nc_ev);
                }
                break;
            }

            case NET_CRYPTO_EVENT_TCP_ONION: {
                if (m->onion_c != nullptr && m->dht != nullptr && m->net != nullptr
                        && nc_ev.length <= sizeof(nc_ev.data)) {
                    onion_client_handle_tcp_onion(m->onion_c, env->log, env->mono_time,
                                                  m->dht, m->net_crypto, m->net,
                                                  nc_ev.data, nc_ev.length);
                }
                break;
            }

            case NET_CRYPTO_EVENT_TCP_FORWARDING:
            case NET_CRYPTO_EVENT_NONE:
                break;
        }
    }
}

static void drain_onion_client_events(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                      Ev *_Nonnull ev, Tox_Events_State *_Nullable events)
{
    if (m->onion_c == nullptr) {
        return;
    }

    Onion_Client_Event oc_ev = {0};
    while (onion_client_poll_event(m->onion_c, &oc_ev)) {
        switch (oc_ev.type) {
            case ONION_EVENT_TCP_RELAY: {
                if (m->fr_c != nullptr && m->net_crypto != nullptr) {
                    friend_connections_handle_tcp_relay(m->fr_c, env->log, env->mono_time, ev,
                                                        m->net_crypto, oc_ev.number, &oc_ev.ip_port,
                                                        oc_ev.public_key);
                }
                break;
            }

            case ONION_EVENT_DHT_PK: {
                if (m->fr_c != nullptr && m->dht != nullptr && m->net_crypto != nullptr && m->net != nullptr) {
                    set_dht_temp_pk(m->fr_c, env->log, env->mono_time, m->dht, m->net_crypto, m->onion_c, m->net,
                                    oc_ev.number, oc_ev.public_key);
                }
                break;
            }

            case ONION_EVENT_DATA: {
                if (oc_ev.length > 0 && oc_ev.length <= sizeof(oc_ev.data)
                        && oc_ev.data[0] == ONION_DATA_FRIEND_REQ) {
                    handle_incoming_friend_request(m, events, oc_ev.public_key, oc_ev.data, oc_ev.length);
                }
                break;
            }

            case ONION_EVENT_GROUP_ANNOUNCE: {
                if (oc_ev.length <= sizeof(oc_ev.data)) {
                    GC_Session *gh = TOX_TAKE(m->group_handler);
                    if (gh != nullptr) {
                        gc_handle_announce_response(gh, m, env, ev, oc_ev.sendback_num, oc_ev.data, oc_ev.length);
                        m_put_group_handler(m, env, ev, gh);
                    }
                }
                break;
            }

            case ONION_EVENT_NONE:
                break;
        }
    }
}

static void drain_friend_conn_events(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                     Ev *_Nonnull ev, Tox_Events_State *_Nullable events)
{
    if (m->fr_c == nullptr) {
        return;
    }

    Friend_Conn_Event fc_ev = {0};
    while (friend_connections_poll_event(m->fr_c, &fc_ev)) {
        switch (fc_ev.type) {
            case FRIEND_CONN_EVENT_GLOBAL_STATUS: {
                struct Group_Chats *g_c = TOX_TAKE(m->conferences_object);
                if (g_c != nullptr) {
                    group_handle_any_status(g_c, m, env, events, fc_ev.id, fc_ev.status);
                    m_put_conferences(m, env, g_c);
                }
                break;
            }

            case FRIEND_CONN_EVENT_STATUS: {
                if (fc_ev.cb_index == MESSENGER_CALLBACK_INDEX) {
                    m_handle_status(m, env, events, fc_ev.id, fc_ev.status);
                } else if (fc_ev.cb_index == GROUPCHAT_CALLBACK_INDEX) {
                    struct Group_Chats *g_c = TOX_TAKE(m->conferences_object);
                    if (g_c != nullptr) {
                        group_handle_status(g_c, m, env, events, fc_ev.id, fc_ev.status);
                        m_put_conferences(m, env, g_c);
                    }
                }
                break;
            }

            case FRIEND_CONN_EVENT_DATA: {
                if (fc_ev.length <= sizeof(fc_ev.data)) {
                    if (fc_ev.cb_index == MESSENGER_CALLBACK_INDEX) {
                        m_handle_packet(m, env, ev, events, fc_ev.id, fc_ev.data, fc_ev.length);
                    } else if (fc_ev.cb_index == GROUPCHAT_CALLBACK_INDEX) {
                        struct Group_Chats *g_c = TOX_TAKE(m->conferences_object);
                        if (g_c != nullptr) {
                            group_handle_packet(g_c, m, env, events, fc_ev.id, fc_ev.data, fc_ev.length);
                            m_put_conferences(m, env, g_c);
                        }
                    }
                }
                break;
            }

            case FRIEND_CONN_EVENT_LOSSY_DATA: {
                if (fc_ev.length <= sizeof(fc_ev.data)) {
                    if (fc_ev.cb_index == MESSENGER_CALLBACK_INDEX) {
                        m_handle_lossy_packet(m, events, fc_ev.id, fc_ev.data, fc_ev.length);
                    } else if (fc_ev.cb_index == GROUPCHAT_CALLBACK_INDEX) {
                        struct Group_Chats *g_c = TOX_TAKE(m->conferences_object);
                        if (g_c != nullptr) {
                            group_handle_lossy_packet(g_c, m, env, events, fc_ev.id, fc_ev.data, fc_ev.length);
                            m_put_conferences(m, env, g_c);
                        }
                    }
                }
                break;
            }

            case FRIEND_CONN_EVENT_FRIEND_REQUEST: {
                if (fc_ev.length <= sizeof(fc_ev.data)) {
                    handle_incoming_friend_request(m, events, fc_ev.source_pubkey, fc_ev.data, fc_ev.length);
                }
                break;
            }

            case FRIEND_CONN_EVENT_NONE:
                break;
        }
    }
}

static void drain_all_events(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                             Ev *_Nonnull ev, Tox_Events_State *_Nullable events)
{
    drain_net_crypto_events(m, env, ev);
    drain_onion_client_events(m, env, ev, events);
    drain_friend_conn_events(m, env, ev, events);
}

static void dispatch_udp_packet(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                Ev *_Nonnull ev, Tox_Events_State *_Nullable events,
                                const IP_Port *_Nonnull source,
                                const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length)
{
    if (length == 0 || m->net == nullptr) {
        return;
    }

    switch (packet[0]) {
        case NET_PACKET_PING_REQUEST: {
            if (m->dht != nullptr) {
                dht_handle_ping_request(m->dht, env->log, env->mono_time, m->net, source, packet, length);
            }
            break;
        }

        case NET_PACKET_PING_RESPONSE: {
            if (m->dht != nullptr) {
                DHT_Found_Ip_List found = {0};
                dht_handle_ping_response(m->dht, env->log, env->mono_time, m->net, source, packet, length, &found);
                dispatch_dht_found_ips(m, env, ev, &found);
            }
            break;
        }

        case NET_PACKET_NODES_REQUEST: {
            if (m->dht != nullptr) {
                dht_handle_nodes_request(m->dht, env->log, env->mono_time, m->net, source, packet, length);
            }
            break;
        }

        case NET_PACKET_NODES_RESPONSE: {
            if (m->dht != nullptr) {
                Node_format out_nodes[MAX_SENT_NODES] = {0};
                uint32_t out_num_nodes = 0;
                DHT_Found_Ip_List found = {0};
                const int ret = dht_handle_nodes_response(m->dht, env->log, env->mono_time, m->net, source,
                                packet, length, out_nodes, &out_num_nodes, &found);
                dispatch_dht_found_ips(m, env, ev, &found);

                if (ret == 0 && events != nullptr) {
                    for (uint32_t i = 0; i < out_num_nodes && i < MAX_SENT_NODES; ++i) {
                        char ip_str[IP_NTOA_LEN] = {0};
                        const uint16_t ip_len = net_ip_ntoa(&out_nodes[i].ip_port.ip, ip_str, nullptr);
                        tox_events_handle_dht_nodes_response(out_nodes[i].public_key, ip_str, ip_len,
                                                             net_ntohs(out_nodes[i].ip_port.port), events);
                    }
                }
            }
            break;
        }

        case NET_PACKET_COOKIE_REQUEST: {
            if (m->net_crypto != nullptr && m->dht != nullptr) {
                net_crypto_handle_cookie_request(m->net_crypto, env->log, env->mono_time, m->dht,
                                                 m->net, source, packet, length);
            }
            break;
        }

        case NET_PACKET_COOKIE_RESPONSE:
        case NET_PACKET_CRYPTO_HS:
        case NET_PACKET_CRYPTO_DATA:
        case NET_PACKET_CRYPTO_NOISE_HS: {
            if (m->net_crypto != nullptr) {
                net_crypto_handle_udp_packet(m->net_crypto, env->log, env->mono_time, m->net, source, packet, length);
            }
            break;
        }

        case NET_PACKET_CRYPTO: {
            if (m->dht != nullptr) {
                DHT_Crypto_Packet crypto_pkt = {0};
                dht_handle_crypto_packet(m->dht, env->log, env->mono_time, m->net, source, packet, length, &crypto_pkt);
                if (crypto_pkt.has_packet && crypto_pkt.request_id == CRYPTO_PACKET_DHTPK
                        && crypto_pkt.length <= sizeof(crypto_pkt.data)
                        && m->onion_c != nullptr && m->net_crypto != nullptr) {
                    onion_client_handle_dht_dhtpk(m->onion_c, env->log, env->mono_time, m->dht, m->net_crypto,
                                                  m->net, &crypto_pkt.source, crypto_pkt.source_pubkey,
                                                  crypto_pkt.data, crypto_pkt.length);
                }
            }
            break;
        }

        case NET_PACKET_LAN_DISCOVERY: {
            if (m->dht != nullptr) {
                dht_handle_lan_discovery(m->dht, env->log, env->mono_time, m->net, source, packet, length);
            }
            break;
        }

        case NET_PACKET_GC_HANDSHAKE:
        case NET_PACKET_GC_LOSSLESS:
        case NET_PACKET_GC_LOSSY: {
            GC_Session *gh = TOX_TAKE(m->group_handler);
            if (gh != nullptr) {
                gc_handle_udp_packet(gh, m, env, ev, events, source, packet, length);
                m_put_group_handler(m, env, ev, gh);
            }
            break;
        }

        case NET_PACKET_ONION_SEND_INITIAL: {
            if (m->onion != nullptr) {
                onion_handle_send_initial(m->onion, env->log, env->mono_time, m->net, source, packet, length);
            }
            break;
        }

        case NET_PACKET_ONION_SEND_1: {
            if (m->onion != nullptr) {
                onion_handle_send_1(m->onion, env->log, env->mono_time, m->net, source, packet, length);
            }
            break;
        }

        case NET_PACKET_ONION_SEND_2: {
            if (m->onion != nullptr) {
                onion_handle_send_2(m->onion, env->log, env->mono_time, m->net, source, packet, length);
            }
            break;
        }

        case NET_PACKET_ANNOUNCE_REQUEST_OLD: {
            if (m->onion_a != nullptr && m->dht != nullptr) {
                onion_announce_handle_announce_request_old(m->onion_a, env->log, env->mono_time, m->dht,
                        m->net, source, packet, length);
            }
            break;
        }

        case NET_PACKET_ANNOUNCE_RESPONSE_OLD: {
            if (m->onion_c != nullptr && m->dht != nullptr && m->net_crypto != nullptr) {
                onion_client_handle_announce_response_old(m->onion_c, env->log, env->mono_time, m->dht,
                        m->net_crypto, m->net, source, packet, length);
            }
            break;
        }

        case NET_PACKET_ONION_DATA_REQUEST: {
            if (m->onion_a != nullptr) {
                onion_announce_handle_data_request(m->onion_a, env->log, env->mono_time, m->net,
                                                   source, packet, length);
            }
            break;
        }

        case NET_PACKET_ONION_DATA_RESPONSE: {
            if (m->onion_c != nullptr && m->dht != nullptr && m->net_crypto != nullptr) {
                onion_client_handle_data_response(m->onion_c, env->log, env->mono_time, m->dht,
                                                  m->net_crypto, m->net, source, packet, length);
            }
            break;
        }

        case NET_PACKET_ANNOUNCE_REQUEST: {
            if (m->onion_a != nullptr && m->dht != nullptr) {
                if (m->group_announce != nullptr) {
                    Onion_Announce_Pending pending = {0};
                    onion_announce_handle_announce_request(m->onion_a, env->log, env->mono_time, m->dht,
                                                           m->net, source, packet, length, &pending);
                    if (pending.active) {
                        gca_onion_finish_announce(m->group_announce, m->onion_a, env->log, m->mem,
                                                  env->mono_time, m->net, source, &pending);
                    }
                    crypto_memzero(pending.shared_key, sizeof(pending.shared_key));
                } else {
                    onion_announce_handle_announce_request(m->onion_a, env->log, env->mono_time, m->dht,
                                                           m->net, source, packet, length, nullptr);
                }
            }
            break;
        }

        case NET_PACKET_ANNOUNCE_RESPONSE: {
            if (m->onion_c != nullptr && m->dht != nullptr && m->net_crypto != nullptr) {
                onion_client_handle_announce_response(m->onion_c, env->log, env->mono_time, m->dht,
                                                      m->net_crypto, m->net, source, packet, length);
            }
            break;
        }

        case NET_PACKET_ONION_RECV_3: {
            if (m->onion != nullptr) {
                onion_handle_recv_3(m->onion, env->log, m->net, source, packet, length);
            }
            break;
        }

        case NET_PACKET_ONION_RECV_2: {
            if (m->onion != nullptr) {
                onion_handle_recv_2(m->onion, env->log, m->net, source, packet, length);
            }
            break;
        }

        case NET_PACKET_ONION_RECV_1: {
            if (m->onion != nullptr) {
                Onion_Recv1_Tcp out_tcp = {0};
                onion_handle_recv_1(m->onion, env->log, m->net, source, packet, length, &out_tcp);
                if (out_tcp.is_tcp && m->tcp_server != nullptr && out_tcp.data_len <= sizeof(out_tcp.data)) {
                    tcp_server_handle_onion_recv_1(m->tcp_server, env->log, &out_tcp.dest,
                                                   out_tcp.data, out_tcp.data_len);
                }
            }
            break;
        }

        case NET_PACKET_FORWARD_REQUEST: {
            if (m->forwarding != nullptr && m->dht != nullptr) {
                forwarding_handle_forward_request(m->forwarding, env->log, env->mono_time, m->dht,
                                                  m->net, source, packet, length);
            }
            break;
        }

        case NET_PACKET_FORWARDING: {
            if (m->forwarding != nullptr && m->dht != nullptr) {
                Forwarding_Event fwd_ev = {0};
                forwarding_handle_forwarding(m->forwarding, env->log, env->mono_time, m->dht,
                                             m->net, source, packet, length, &fwd_ev);
                if (fwd_ev.type == FORWARDING_EVENT_REQUEST && m->announce != nullptr) {
                    if ((uint32_t)fwd_ev.sendback_offset + fwd_ev.sendback_length <= length
                            && (uint32_t)fwd_ev.data_offset + fwd_ev.data_length <= length) {
                        announce_handle_forwarded_request(m->announce, env->log, env->mono_time, m->dht, m->net,
                                                          &fwd_ev.forwarder,
                                                          packet + fwd_ev.sendback_offset, fwd_ev.sendback_length,
                                                          packet + fwd_ev.data_offset, fwd_ev.data_length);
                    }
                }
            }
            break;
        }

        case NET_PACKET_FORWARD_REPLY: {
            if (m->forwarding != nullptr) {
                Forwarding_Event fwd_ev = {0};
                forwarding_handle_forward_reply(m->forwarding, env->log, env->mono_time, m->net,
                                                source, packet, length, &fwd_ev);
                if (fwd_ev.type == FORWARDING_EVENT_TCP_REPLY && m->tcp_server != nullptr) {
                    if ((uint32_t)fwd_ev.sendback_offset + fwd_ev.sendback_length <= length
                            && (uint32_t)fwd_ev.data_offset + fwd_ev.data_length <= length) {
                        tcp_server_handle_forward_reply(m->tcp_server, env->log,
                                                        packet + fwd_ev.sendback_offset, fwd_ev.sendback_length,
                                                        packet + fwd_ev.data_offset, fwd_ev.data_length);
                    }
                }
            }
            break;
        }

        case NET_PACKET_DATA_SEARCH_REQUEST:
        case NET_PACKET_DATA_RETRIEVE_REQUEST:
        case NET_PACKET_STORE_ANNOUNCE_REQUEST: {
            if (m->announce != nullptr && m->dht != nullptr) {
                announce_handle_dht_request(m->announce, env->log, env->mono_time, m->dht,
                                            m->net, source, packet, length);
            }
            break;
        }

#ifdef CHECK_ANNOUNCE_NODE
        case NET_PACKET_DATA_SEARCH_RESPONSE: {
            if (m->dht != nullptr) {
                dht_handle_data_search_response(m->dht, env->log, env->mono_time, source, packet, length);
            }
            break;
        }
#endif

        default:
            break;
    }
}

#define MESSENGER_EV_BATCH 64U

void messenger_poll_ev(Messenger *m, const Messenger_Env *env, Ev *ev, int32_t timeout_ms)
{
    Ev_Ready ready[MESSENGER_EV_BATCH] = {0};
    const int32_t n_ready = ev_poll(ev, env->log, ready, MESSENGER_EV_BATCH, timeout_ms);

    for (int32_t i = 0; i < n_ready && (uint32_t)i < MESSENGER_EV_BATCH; ++i) {
        switch (ready[i].tag) {
            case EV_TAG_TCP_SERVER: {
                if (m->tcp_server != nullptr) {
                    tcp_server_handle_event(m->tcp_server, env->log, env->mono_time, ev,
                                            m->net, m->onion, m->forwarding,
                                            ready[i].key, ready[i].events);
                }
                break;
            }

            case EV_TAG_TCP_CLIENT: {
                if ((ready[i].events & EV_ERROR) != 0 && m->net_crypto != nullptr) {
                    TCP_Connections *tcp_c = nc_get_tcp_c(m->net_crypto);
                    if (tcp_c != nullptr) {
                        tcp_connections_handle_ev_error(tcp_c, ev, env->log, ready[i].owner_id);
                    }
                }
                break;
            }

            case EV_TAG_UDP:
            case EV_TAG_NONE:
                break;
        }
    }
}

/** @brief The main loop that needs to be run at least 20 times per second. */
void do_messenger(Messenger *m, const Messenger_Env *env, Ev *ev, Tox_Events_State *events)
{
    // Add the TCP relays, but only if this is the first time calling do_messenger
    if (!m->has_added_relays) {
        m->has_added_relays = true;

        if (m->net_crypto != nullptr) {
            for (uint16_t i = 0; i < m->num_loaded_relays && i < NUM_SAVED_TCP_RELAYS; ++i) {
                add_tcp_relay(m->net_crypto, env->log, env->mono_time, ev,
                              &m->loaded_relays[i].ip_port, m->loaded_relays[i].public_key);
            }

            m->num_loaded_relays = 0;

            if (m->tcp_server != nullptr) {
                /* Add self tcp server. */
                IP local_ip = {IP_TYPE_V4, {.v4 = get_ip4_loopback()}};
                IP_Port local_ip_port = {local_ip, net_htons(m->options.tcp_server_port)};
                add_tcp_relay(m->net_crypto, env->log, env->mono_time, ev,
                              &local_ip_port, tcp_server_public_key(m->tcp_server));
            }
        }
    }

    messenger_poll_ev(m, env, ev, 0);

    if (!m->options.udp_disabled && m->net != nullptr) {
        IP_Port source = {0};
        uint8_t packet[MAX_UDP_PACKET_SIZE] = {0};
        int len = 0;

        while ((len = networking_recv_packet(m->net, env->log, ev, &source, packet, (uint16_t)sizeof(packet))) >= 0) {
            if (len < 1 || (uint32_t)len > sizeof(packet)) {
                continue;
            }
            dispatch_udp_packet(m, env, ev, events, &source, packet, (uint16_t)len);
            drain_all_events(m, env, ev, events);
        }

        if (m->dht != nullptr) {
            do_dht(m->dht, env->log, env->mono_time, m->net);
        }
    }

    if (m->tcp_server != nullptr) {
        do_tcp_server(m->tcp_server, env->log, env->mono_time, ev);
    }

    if (m->net_crypto != nullptr && m->dht != nullptr && m->net != nullptr) {
        do_net_crypto(m->net_crypto, env->log, env->mono_time, ev, m->dht, m->net);
        drain_all_events(m, env, ev, events);
    }

    if (m->onion_c != nullptr && m->dht != nullptr && m->net_crypto != nullptr && m->net != nullptr) {
        do_onion_client(m->onion_c, env->log, env->mono_time, m->dht, m->net_crypto, m->net);
        drain_all_events(m, env, ev, events);
    }

    if (m->fr_c != nullptr && m->dht != nullptr && m->net_crypto != nullptr && m->onion_c != nullptr && m->net != nullptr) {
        do_friend_connections(m->fr_c, env->log, env->mono_time, ev, m->dht, m->net_crypto, m->onion_c, m->net);
        drain_all_events(m, env, ev, events);
    }

    do_friends(m, env, events);

    struct Group_Chats *g_c = TOX_TAKE(m->conferences_object);
    if (g_c != nullptr) {
        do_groupchats(g_c, m, env, events);
        m_put_conferences(m, env, g_c);
    }

    GC_Session *gh = TOX_TAKE(m->group_handler);
    if (gh != nullptr) {
        do_gc(gh, m, env, ev, events);
        m_put_group_handler(m, env, ev, gh);
    }

    if (m->group_announce != nullptr) {
        do_gca(env->mono_time, m->group_announce);
    }

    do_gc_onion_friends(m, env, ev);
    m_connection_status_callback(m, env, ev, events);
    drain_all_events(m, env, ev, events);

    if (m->dht != nullptr && mono_time_get(env->mono_time) > m->lastdump + DUMPING_CLIENTS_FRIENDS_EVERY_N_SECONDS) {
        m->lastdump = mono_time_get(env->mono_time);

        for (uint32_t client = 0; client < LCLIENT_LIST; ++client) {
            const Client_data *cptr = dht_get_close_client(m->dht, client);

            for (uint32_t a = 0; a < 2U; ++a) {
                const IPPTsPng *const assoc = (a == 0) ? &cptr->assoc4 : &cptr->assoc6;

                if (ip_isset(&assoc->ip_port.ip)) {
                    uint64_t last_pinged = m->lastdump - assoc->last_pinged;

                    if (last_pinged > 999U) {
                        last_pinged = 999U;
                    }

                    char ip_str[IP_NTOA_LEN] = {0};
                    net_ip_ntoa(&assoc->ip_port.ip, ip_str, nullptr);
                    char id_str[TOX_BYTES_TO_STRING_BUF_SIZE] = {0};
                    bytes_to_string(cptr->public_key, CRYPTO_PUBLIC_KEY_SIZE, id_str, sizeof(id_str));
                    LOGGER_TRACE(env->log, "C[%2u] %s:%u [%3u] %s",
                                 client, ip_str,
                                 (unsigned int)net_ntohs(assoc->ip_port.port), (unsigned int)last_pinged,
                                 id_str);
                }
            }
        }

        /* dht contains additional "friends" (requests) */
        const uint16_t dht_friends = dht_get_num_friends(m->dht);
        if (m->num_friends != dht_friends) {
            LOGGER_TRACE(env->log, "Friend num in DHT %u != friend num in msger %u",
                         (unsigned int)dht_friends, m->num_friends);
        }

        for (uint32_t friend_idx = 0; friend_idx < dht_friends; ++friend_idx) {
            const DHT_Friend *const dhtfptr = dht_get_friend(m->dht, friend_idx);
            if (dhtfptr == nullptr) {
                continue;
            }

            const int32_t friend_number = getfriend_id(m, dht_friend_public_key(dhtfptr));
            char friend_id_str[TOX_BYTES_TO_STRING_BUF_SIZE] = {0};
            bytes_to_string(dht_friend_public_key(dhtfptr), CRYPTO_PUBLIC_KEY_SIZE, friend_id_str, sizeof(friend_id_str));

            const Friend *const msgfptr = get_friend_const(m, friend_number);
            if (msgfptr != nullptr) {
                char name_str[MAX_NAME_LENGTH + 1U] = {0};
                const uint16_t nlen = msgfptr->name_length <= MAX_NAME_LENGTH ? msgfptr->name_length : MAX_NAME_LENGTH;
                if (nlen > 0) {
                    memcpy(name_str, msgfptr->name, nlen);
                }
                name_str[nlen] = '\0';
                LOGGER_TRACE(env->log, "F[%2d:%2u] <%s> %s",
                             friend_number, friend_idx, name_str, friend_id_str);
            } else {
                LOGGER_TRACE(env->log, "F[--:%2u] %s", friend_idx, friend_id_str);
            }

            for (uint32_t client = 0; client < MAX_FRIEND_CLIENTS; ++client) {
                const Client_data *cptr = dht_friend_client(dhtfptr, client);

                for (uint32_t a = 0; a < 2U; ++a) {
                    const IPPTsPng *const assoc = (a == 0) ? &cptr->assoc4 : &cptr->assoc6;

                    if (ip_isset(&assoc->ip_port.ip)) {
                        uint64_t last_pinged = m->lastdump - assoc->last_pinged;

                        if (last_pinged > 999U) {
                            last_pinged = 999U;
                        }

                        char ip_str[IP_NTOA_LEN] = {0};
                        net_ip_ntoa(&assoc->ip_port.ip, ip_str, nullptr);
                        char id_str[TOX_BYTES_TO_STRING_BUF_SIZE] = {0};
                        bytes_to_string(cptr->public_key, CRYPTO_PUBLIC_KEY_SIZE, id_str, sizeof(id_str));
                        LOGGER_TRACE(env->log, "F[%2u] => C[%2u] %s:%u [%3u] %s",
                                     friend_idx, client, ip_str,
                                     (unsigned int)net_ntohs(assoc->ip_port.port), (unsigned int)last_pinged,
                                     id_str);
                    }
                }
            }
        }
    }
}

/** new messenger format for load/save, more robust and forward compatible */

#define SAVED_FRIEND_REQUEST_SIZE 1024U
#define NUM_SAVED_PATH_NODES 8U

struct Saved_Friend {
    uint8_t status;
    uint8_t real_pk[CRYPTO_PUBLIC_KEY_SIZE];
    uint8_t info[SAVED_FRIEND_REQUEST_SIZE]; // the data that is sent during the friend requests we do.
    uint16_t info_size; // Length of the info.
    uint8_t name[MAX_NAME_LENGTH];
    uint16_t name_length;
    uint8_t statusmessage[MAX_STATUSMESSAGE_LENGTH];
    uint16_t statusmessage_length;
    uint8_t userstatus;
    uint32_t friendrequest_nospam;
    uint8_t last_seen_time[sizeof(uint64_t)];
};

#define SAVED_FRIEND_SERIALIZED_SIZE ( \
    1U + CRYPTO_PUBLIC_KEY_SIZE + SAVED_FRIEND_REQUEST_SIZE + 1U + (uint32_t)sizeof(uint16_t) + \
    MAX_NAME_LENGTH + (uint32_t)sizeof(uint16_t) + MAX_STATUSMESSAGE_LENGTH + 1U + (uint32_t)sizeof(uint16_t) + \
    1U + 3U + (uint32_t)sizeof(uint32_t) + (uint32_t)sizeof(uint64_t))

static uint32_t friend_size(void)
{
    return SAVED_FRIEND_SERIALIZED_SIZE;
}

static uint32_t friend_save(const struct Saved_Friend *_Nonnull temp,
                            uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length)
{
    if (length < SAVED_FRIEND_SERIALIZED_SIZE) {
        return 0;
    }

    uint32_t pos = 0;

    data[pos] = temp->status;
    pos += 1U;

    memcpy(data + pos, temp->real_pk, CRYPTO_PUBLIC_KEY_SIZE);
    pos += CRYPTO_PUBLIC_KEY_SIZE;

    memcpy(data + pos, temp->info, SAVED_FRIEND_REQUEST_SIZE);
    pos += SAVED_FRIEND_REQUEST_SIZE;

    data[pos] = 0; // padding
    pos += 1U;

    pos += (uint32_t)net_pack_u16(data + pos, temp->info_size);

    memcpy(data + pos, temp->name, MAX_NAME_LENGTH);
    pos += MAX_NAME_LENGTH;

    pos += (uint32_t)net_pack_u16(data + pos, temp->name_length);

    memcpy(data + pos, temp->statusmessage, MAX_STATUSMESSAGE_LENGTH);
    pos += MAX_STATUSMESSAGE_LENGTH;

    data[pos] = 0; // padding
    pos += 1U;

    pos += (uint32_t)net_pack_u16(data + pos, temp->statusmessage_length);

    data[pos] = temp->userstatus;
    pos += 1U;

    data[pos] = 0;
    data[pos + 1U] = 0;
    data[pos + 2U] = 0;
    pos += 3U; // padding

    memcpy(data + pos, &temp->friendrequest_nospam, sizeof(temp->friendrequest_nospam));
    pos += (uint32_t)sizeof(temp->friendrequest_nospam);

    memcpy(data + pos, temp->last_seen_time, sizeof(temp->last_seen_time));
    pos += (uint32_t)sizeof(temp->last_seen_time);

    assert(pos == SAVED_FRIEND_SERIALIZED_SIZE);
    return pos;
}

static uint32_t friend_load(struct Saved_Friend *_Nonnull temp,
                            const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length)
{
    if (length < SAVED_FRIEND_SERIALIZED_SIZE) {
        return 0;
    }

    uint32_t pos = 0;

    temp->status = data[pos];
    pos += 1U;

    memcpy(temp->real_pk, data + pos, CRYPTO_PUBLIC_KEY_SIZE);
    pos += CRYPTO_PUBLIC_KEY_SIZE;

    memcpy(temp->info, data + pos, SAVED_FRIEND_REQUEST_SIZE);
    pos += SAVED_FRIEND_REQUEST_SIZE;

    pos += 1U; // padding

    pos += (uint32_t)net_unpack_u16(data + pos, &temp->info_size);

    memcpy(temp->name, data + pos, MAX_NAME_LENGTH);
    pos += MAX_NAME_LENGTH;

    pos += (uint32_t)net_unpack_u16(data + pos, &temp->name_length);

    memcpy(temp->statusmessage, data + pos, MAX_STATUSMESSAGE_LENGTH);
    pos += MAX_STATUSMESSAGE_LENGTH;

    pos += 1U; // padding

    pos += (uint32_t)net_unpack_u16(data + pos, &temp->statusmessage_length);

    temp->userstatus = data[pos];
    pos += 1U;

    pos += 3U; // padding

    memcpy(&temp->friendrequest_nospam, data + pos, sizeof(temp->friendrequest_nospam));
    pos += (uint32_t)sizeof(temp->friendrequest_nospam);

    memcpy(temp->last_seen_time, data + pos, sizeof(temp->last_seen_time));
    pos += (uint32_t)sizeof(temp->last_seen_time);

    // A length longer than what it measures is taken as none.
    if (temp->info_size > sizeof(temp->info)) {
        temp->info_size = 0;
    }

    if (temp->name_length > sizeof(temp->name)) {
        temp->name_length = 0;
    }

    if (temp->statusmessage_length > sizeof(temp->statusmessage)) {
        temp->statusmessage_length = 0;
    }

    assert(pos == SAVED_FRIEND_SERIALIZED_SIZE);
    return pos;
}

/** Whether a section of len bytes and its header fit in length bytes. */
static bool section_fits(uint32_t length, uint32_t len)
{
    return length >= STATE_SECTION_HEADER_SIZE && length - (uint32_t)STATE_SECTION_HEADER_SIZE >= len;
}

// nospam and keys section
static uint32_t nospam_keys_size(void)
{
    return (uint32_t)sizeof(uint32_t) + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_SECRET_KEY_SIZE;
}

static State_Load_Status load_nospam_keys(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
        const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length)
{
    if (length != nospam_keys_size() || m->fr == nullptr || m->net_crypto == nullptr) {
        return STATE_LOAD_STATUS_ERROR;
    }

    uint32_t nospam = 0;
    lendian_bytes_to_host32(&nospam, data);
    set_nospam(m->fr, nospam);

    uint8_t pk[CRYPTO_PUBLIC_KEY_SIZE] = {0};
    uint8_t sk[CRYPTO_SECRET_KEY_SIZE] = {0};
    memcpy(pk, data + sizeof(uint32_t), CRYPTO_PUBLIC_KEY_SIZE);
    memcpy(sk, data + sizeof(uint32_t) + CRYPTO_PUBLIC_KEY_SIZE, CRYPTO_SECRET_KEY_SIZE);
    load_secret_key(m->net_crypto, sk);
    crypto_memzero(sk, sizeof(sk));

    if (!pk_equal(pk, nc_get_self_public_key(m->net_crypto))) {
        LOGGER_ERROR(env->log, "public key stored in savedata does not match its secret key");
        return STATE_LOAD_STATUS_ERROR;
    }

    return STATE_LOAD_STATUS_CONTINUE;
}

static uint32_t save_nospam_keys(const Messenger *_Nonnull m,
                                 uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length)
{
    if (m->fr == nullptr || m->net_crypto == nullptr) {
        return 0;
    }

    const uint32_t len = nospam_keys_size();

    if (!section_fits(length, len)) {
        return 0;
    }

    static_assert(sizeof(get_nospam(m->fr)) == sizeof(uint32_t), "nospam doesn't fit in a 32 bit int");
    state_write_section_header(data, STATE_COOKIE_TYPE, len, STATE_TYPE_NOSPAMKEYS);
    const uint32_t nospam = get_nospam(m->fr);
    host_to_lendian_bytes32(data + STATE_SECTION_HEADER_SIZE, nospam);

    uint8_t keys[CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_SECRET_KEY_SIZE] = {0};
    save_keys(m->net_crypto, keys);
    memcpy(data + STATE_SECTION_HEADER_SIZE + sizeof(uint32_t), keys, sizeof(keys));
    crypto_memzero(keys, sizeof(keys));

    return (uint32_t)STATE_SECTION_HEADER_SIZE + len;
}

// DHT section
static uint32_t m_dht_size(const Messenger *_Nonnull m)
{
    return m->dht != nullptr ? dht_size(m->dht) : 0;
}

static uint32_t save_dht(const Messenger *_Nonnull m, const Logger *_Nonnull log,
                         uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length)
{
    if (m->dht == nullptr) {
        return 0;
    }

    const uint32_t len = m_dht_size(m);

    if (!section_fits(length, len)) {
        return 0;
    }

    state_write_section_header(data, STATE_COOKIE_TYPE, len, STATE_TYPE_DHT);
    if (!dht_save(m->dht, log, data + STATE_SECTION_HEADER_SIZE, len)) {
        LOGGER_ERROR(log, "could not save the DHT nodes");
    }

    return (uint32_t)STATE_SECTION_HEADER_SIZE + len;
}

static State_Load_Status m_dht_load(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                                    const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length)
{
    if (m->dht != nullptr) {
        dht_load(m->dht, env->log, data, length);
    }
    return STATE_LOAD_STATUS_CONTINUE;
}

// friendlist section
static uint32_t saved_friendslist_size(const Messenger *_Nonnull m)
{
    return count_friendlist(m) * friend_size();
}

static uint32_t friends_list_save(const Messenger *_Nonnull m,
                                  uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length)
{
    const uint32_t count = count_friendlist(m);
    const uint32_t f_size = friend_size();

    if (count > UINT32_MAX / f_size) {
        return 0;
    }

    const uint32_t len = count * f_size;

    if (!section_fits(length, len)) {
        return 0;
    }

    state_write_section_header(data, STATE_COOKIE_TYPE, len, STATE_TYPE_FRIENDS);

    uint32_t num = 0;
    uint32_t offset = (uint32_t)STATE_SECTION_HEADER_SIZE;

    if (m->friends != nullptr) {
        const uint32_t limit = min_u32(m->num_friends, m->friends_cap);
        for (uint32_t i = 0; i < limit && num < count; ++i) {
            if (m->friends[i].status > 0) {
                struct Saved_Friend temp = {0};
                temp.status = m->friends[i].status;
                memcpy(temp.real_pk, m->friends[i].real_pk, CRYPTO_PUBLIC_KEY_SIZE);

                if (temp.status < 3) {
                    const uint32_t friendrequest_length =
                        min_u32(m->friends[i].info_size,
                                min_u32(SAVED_FRIEND_REQUEST_SIZE, MAX_FRIEND_REQUEST_DATA_SIZE));
                    if (friendrequest_length > 0) {
                        memcpy(temp.info, m->friends[i].info, friendrequest_length);
                    }

                    temp.info_size = m->friends[i].info_size;
                    temp.friendrequest_nospam = m->friends[i].friendrequest_nospam;
                } else {
                    temp.status = 3;
                    const uint16_t nlen = min_u16(m->friends[i].name_length, MAX_NAME_LENGTH);
                    if (nlen > 0) {
                        memcpy(temp.name, m->friends[i].name, nlen);
                    }
                    temp.name_length = nlen;

                    const uint16_t smlen = min_u16(m->friends[i].statusmessage_length, MAX_STATUSMESSAGE_LENGTH);
                    if (smlen > 0) {
                        memcpy(temp.statusmessage, m->friends[i].statusmessage, smlen);
                    }
                    temp.statusmessage_length = smlen;
                    temp.userstatus = m->friends[i].userstatus;

                    net_pack_u64(temp.last_seen_time, m->friends[i].last_seen_time);
                }

                const uint32_t wrote = friend_save(&temp, data + offset, length - offset);
                assert(wrote == f_size);
                offset += wrote;
                ++num;
            }
        }
    }

    assert(offset - (uint32_t)STATE_SECTION_HEADER_SIZE == num * f_size);

    return (uint32_t)STATE_SECTION_HEADER_SIZE + len;
}

static State_Load_Status friends_list_load(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
        const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length)
{
    const uint32_t l_friend_size = friend_size();

    if (length % l_friend_size != 0) {
        return STATE_LOAD_STATUS_ERROR;
    }

    const uint32_t num = length / l_friend_size;
    uint32_t offset = 0;

    for (uint32_t i = 0; i < num; ++i) {
        struct Saved_Friend temp = {0};
        const uint32_t consumed = friend_load(&temp, data + offset, length - offset);
        assert(consumed == l_friend_size);
        offset += consumed;

        if (temp.status >= 3) {
            const int32_t fnum = m_addfriend_norequest(m, env, temp.real_pk);

            if (fnum < 0) {
                continue;
            }

            setfriendname(m, fnum, temp.name, temp.name_length);
            set_friend_statusmessage(m, fnum, temp.statusmessage, temp.statusmessage_length);
            set_friend_userstatus(m, fnum, temp.userstatus);
            Friend *f = get_friend_mut(m, fnum);
            if (f != nullptr) {
                net_unpack_u64(temp.last_seen_time, &f->last_seen_time);
            }
        } else if (temp.status != 0) {
            uint8_t address[FRIEND_ADDRESS_SIZE] = {0};
            pk_copy(address, temp.real_pk);
            memcpy(address + CRYPTO_PUBLIC_KEY_SIZE, &temp.friendrequest_nospam, sizeof(uint32_t));
            const uint16_t checksum = data_checksum(address, FRIEND_ADDRESS_SIZE - (uint32_t)sizeof(checksum));
            memcpy(address + CRYPTO_PUBLIC_KEY_SIZE + sizeof(uint32_t), &checksum, sizeof(checksum));
            m_addfriend(m, env, address, temp.info, temp.info_size);
        }
    }

    return STATE_LOAD_STATUS_CONTINUE;
}

// groups section
static void pack_groupchats(const GC_Session *_Nonnull c, const Logger *_Nonnull log, Bin_Pack *_Nonnull bp)
{
    bin_pack_array(bp, gc_count_groups(c));

    if (c->chats == nullptr) {
        return;
    }

    const uint32_t limit = min_u32(c->num_chats, c->chats_cap);
    for (uint32_t i = 0; i < limit; ++i) { // this loop must match the one in gc_count_groups()
        const GC_Chat *chat = &c->chats[i];

        if (!gc_group_is_valid(chat)) {
            continue;
        }

        gc_group_save(chat, log, bp);
    }
}

static uint32_t saved_groups_size(const Messenger *_Nonnull m, const Logger *_Nonnull log)
{
    if (m->group_handler == nullptr) {
        return 0;
    }

    Bin_Pack sz = bin_pack_new_buf(nullptr, 0);
    pack_groupchats(m->group_handler, log, &sz);
    return bin_pack_pos(&sz);
}

static uint32_t groups_save(const Messenger *_Nonnull m, const Logger *_Nonnull log,
                            uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length)
{
    const GC_Session *c = m->group_handler;
    if (c == nullptr) {
        return 0;
    }

    const uint32_t num_groups = gc_count_groups(c);

    if (num_groups == 0) {
        return 0;
    }

    const uint32_t len = saved_groups_size(m, log);

    if (len == 0 || !section_fits(length, len)) {
        return 0;
    }

    state_write_section_header(data, STATE_COOKIE_TYPE, len, STATE_TYPE_GROUPS);

    Bin_Pack bp = bin_pack_new_buf(data + STATE_SECTION_HEADER_SIZE, len);
    pack_groupchats(c, log, &bp);

    if (bin_pack_pos(&bp) != len) {
        LOGGER_FATAL(log, "failed to pack group chats into buffer of length %u", len);
        return (uint32_t)STATE_SECTION_HEADER_SIZE;
    }

    LOGGER_DEBUG(log, "Saved %u groups (length %u)", num_groups, len);
    return (uint32_t)STATE_SECTION_HEADER_SIZE + len;
}

static State_Load_Status groups_load(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev,
                                     const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length)
{
    Bin_Unpack bu = bin_unpack_new(data, length);

    uint32_t num_groups = 0;
    if (!bin_unpack_array(&bu, &num_groups)) {
        LOGGER_ERROR(env->log, "msgpack failed to unpack groupchats array: expected array");
        return STATE_LOAD_STATUS_ERROR;
    }

    LOGGER_DEBUG(env->log, "Loading %u groups", num_groups);

    GC_Session *gh = TOX_TAKE(m->group_handler);
    if (gh == nullptr) {
        return STATE_LOAD_STATUS_ERROR;
    }

    for (uint32_t i = 0; i < num_groups; ++i) {
        const int group_number = gc_group_load(gh, m, env, ev, &bu);

        if (group_number < 0) {
            LOGGER_WARNING(env->log, "Failed to load group %u", i);
            // Can't recover trivially. We may need to skip over some data here.
            break;
        }
    }

    LOGGER_DEBUG(env->log, "Successfully loaded %u groups", gc_count_groups(gh));
    m_put_group_handler(m, env, ev, gh);

    return STATE_LOAD_STATUS_CONTINUE;
}

// name section
static uint32_t name_size(const Messenger *_Nonnull m)
{
    return m->name_length;
}

static uint32_t save_name(const Messenger *_Nonnull m,
                          uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length)
{
    const uint32_t len = min_u32(m->name_length, MAX_NAME_LENGTH);

    if (!section_fits(length, len)) {
        return 0;
    }

    state_write_section_header(data, STATE_COOKIE_TYPE, len, STATE_TYPE_NAME);
    if (len > 0) {
        memcpy(data + STATE_SECTION_HEADER_SIZE, m->name, len);
    }
    return (uint32_t)STATE_SECTION_HEADER_SIZE + len;
}

static State_Load_Status load_name(Messenger *_Nonnull m,
                                   const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length)
{
    if (length > 0 && length <= MAX_NAME_LENGTH) {
        setname(m, data, (uint16_t)length);
    }

    return STATE_LOAD_STATUS_CONTINUE;
}

// status message section
static uint32_t status_message_size(const Messenger *_Nonnull m)
{
    return m->statusmessage_length;
}

static uint32_t save_status_message(const Messenger *_Nonnull m,
                                    uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length)
{
    const uint32_t len = min_u32(m->statusmessage_length, MAX_STATUSMESSAGE_LENGTH);

    if (!section_fits(length, len)) {
        return 0;
    }

    state_write_section_header(data, STATE_COOKIE_TYPE, len, STATE_TYPE_STATUSMESSAGE);
    if (len > 0) {
        memcpy(data + STATE_SECTION_HEADER_SIZE, m->statusmessage, len);
    }
    return (uint32_t)STATE_SECTION_HEADER_SIZE + len;
}

static State_Load_Status load_status_message(Messenger *_Nonnull m,
        const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length)
{
    if (length > 0 && length <= MAX_STATUSMESSAGE_LENGTH) {
        m_set_statusmessage(m, data, (uint16_t)length);
    }

    return STATE_LOAD_STATUS_CONTINUE;
}

// status section
static uint32_t status_size(void)
{
    return 1U;
}

static uint32_t save_status(const Messenger *_Nonnull m,
                            uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length)
{
    const uint32_t len = status_size();

    if (!section_fits(length, len)) {
        return 0;
    }

    state_write_section_header(data, STATE_COOKIE_TYPE, len, STATE_TYPE_STATUS);
    data[STATE_SECTION_HEADER_SIZE] = (uint8_t)m->userstatus;
    return (uint32_t)STATE_SECTION_HEADER_SIZE + len;
}

static State_Load_Status load_status(Messenger *_Nonnull m,
                                     const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length)
{
    if (length == 1) {
        m_set_userstatus(m, data[0]);
    }

    return STATE_LOAD_STATUS_CONTINUE;
}

// TCP Relay section
static uint32_t tcp_relay_size(void)
{
    return NUM_SAVED_TCP_RELAYS * PACKED_NODE_SIZE_IP6;
}

static uint32_t save_tcp_relays(const Messenger *_Nonnull m, const Logger *_Nonnull log,
                                uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length)
{
    const uint32_t max_len = tcp_relay_size();
    if (!section_fits(length, max_len)) {
        return 0;
    }

    Node_format relays[NUM_SAVED_TCP_RELAYS] = {0};
    state_write_section_header(data, STATE_COOKIE_TYPE, 0, STATE_TYPE_TCP_RELAY);

    const uint16_t loaded = min_u16(m->num_loaded_relays, NUM_SAVED_TCP_RELAYS);
    for (uint16_t i = 0; i < loaded; ++i) {
        relays[i] = m->loaded_relays[i];
    }

    uint32_t num = loaded;
    if (m->net_crypto != nullptr && num < NUM_SAVED_TCP_RELAYS) {
        num += copy_connected_tcp_relays(m->net_crypto, log, &relays[num],
                                         (uint16_t)(NUM_SAVED_TCP_RELAYS - num));
    }

    if (num > NUM_SAVED_TCP_RELAYS) {
        num = NUM_SAVED_TCP_RELAYS;
    }

    const int l = pack_nodes(log, data + STATE_SECTION_HEADER_SIZE, (uint16_t)max_len, relays, (uint16_t)num);

    if (l <= 0) {
        return (uint32_t)STATE_SECTION_HEADER_SIZE;
    }

    const uint32_t len = (uint32_t)l;
    state_write_section_header(data, STATE_COOKIE_TYPE, len, STATE_TYPE_TCP_RELAY);
    return (uint32_t)STATE_SECTION_HEADER_SIZE + len;
}

static State_Load_Status load_tcp_relays(Messenger *_Nonnull m,
        const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length)
{
    if (length > 0 && length <= UINT16_MAX) {
        const int num = unpack_nodes(m->loaded_relays, NUM_SAVED_TCP_RELAYS, nullptr,
                                     data, (uint16_t)length, true);

        if (num < 0) {
            m->num_loaded_relays = 0;
            return STATE_LOAD_STATUS_CONTINUE;
        }

        m->num_loaded_relays = (uint16_t)min_u32((uint32_t)num, NUM_SAVED_TCP_RELAYS);
        m->has_added_relays = false;
    }

    return STATE_LOAD_STATUS_CONTINUE;
}

// path node section
static uint32_t path_node_size(void)
{
    return NUM_SAVED_PATH_NODES * PACKED_NODE_SIZE_IP6;
}

static uint32_t save_path_nodes(const Messenger *_Nonnull m, const Logger *_Nonnull log,
                                uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length)
{
    const uint32_t max_len = path_node_size();
    if (!section_fits(length, max_len)) {
        return 0;
    }

    Node_format nodes[NUM_SAVED_PATH_NODES] = {0};
    state_write_section_header(data, STATE_COOKIE_TYPE, 0, STATE_TYPE_PATH_NODE);

    const uint16_t num = m->onion_c != nullptr ? onion_backup_nodes(m->onion_c, nodes, NUM_SAVED_PATH_NODES) : 0;
    const int l = pack_nodes(log, data + STATE_SECTION_HEADER_SIZE, (uint16_t)max_len, nodes, num);

    if (l <= 0) {
        return (uint32_t)STATE_SECTION_HEADER_SIZE;
    }

    const uint32_t len = (uint32_t)l;
    state_write_section_header(data, STATE_COOKIE_TYPE, len, STATE_TYPE_PATH_NODE);
    return (uint32_t)STATE_SECTION_HEADER_SIZE + len;
}

static State_Load_Status load_path_nodes(Messenger *_Nonnull m,
        const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length)
{
    if (length > 0 && length <= UINT16_MAX && m->onion_c != nullptr) {
        Node_format nodes[NUM_SAVED_PATH_NODES] = {0};
        const int num = unpack_nodes(nodes, NUM_SAVED_PATH_NODES, nullptr, data, (uint16_t)length, false);

        if (num < 0) {
            return STATE_LOAD_STATUS_CONTINUE;
        }

        for (int i = 0; i < num && (uint32_t)i < NUM_SAVED_PATH_NODES; ++i) {
            onion_add_bs_path_node(m->onion_c, &nodes[i].ip_port, nodes[i].public_key);
        }
    }

    return STATE_LOAD_STATUS_CONTINUE;
}

/** Return size of the messenger data (for saving). */
uint32_t messenger_size(const Messenger *m, const Logger *log)
{
    const uint32_t hdr = (uint32_t)STATE_SECTION_HEADER_SIZE;
    uint32_t size = 0;

    size += hdr + nospam_keys_size();
    size += hdr + m_dht_size(m);
    size += hdr + saved_friendslist_size(m);
    size += hdr + name_size(m);
    size += hdr + status_message_size(m);
    size += hdr + status_size();
    if (m->options.groups_persistence_enabled) {
        size += hdr + saved_groups_size(m, log);
    }
    size += hdr + tcp_relay_size();
    size += hdr + path_node_size();

    return size;
}

/** @brief Save the messenger in data, which has length bytes of room (`messenger_size()` is enough).
 *
 * @return how many bytes it wrote: at most length.
 */
uint32_t messenger_save(const Messenger *m, const Logger *log,
                        uint8_t *TOX_COUNTED_BY(length) data, uint32_t length)
{
    uint32_t written = 0;

    uint32_t sec = save_nospam_keys(m, data + written, length - written);
    if (sec > length - written) {
        LOGGER_ERROR(log, "state section %u wrote past the end of its buffer", (unsigned int)STATE_TYPE_NOSPAMKEYS);
        return written;
    }
    written += sec;

    sec = save_dht(m, log, data + written, length - written);
    if (sec > length - written) {
        LOGGER_ERROR(log, "state section %u wrote past the end of its buffer", (unsigned int)STATE_TYPE_DHT);
        return written;
    }
    written += sec;

    sec = friends_list_save(m, data + written, length - written);
    if (sec > length - written) {
        LOGGER_ERROR(log, "state section %u wrote past the end of its buffer", (unsigned int)STATE_TYPE_FRIENDS);
        return written;
    }
    written += sec;

    sec = save_name(m, data + written, length - written);
    if (sec > length - written) {
        LOGGER_ERROR(log, "state section %u wrote past the end of its buffer", (unsigned int)STATE_TYPE_NAME);
        return written;
    }
    written += sec;

    sec = save_status_message(m, data + written, length - written);
    if (sec > length - written) {
        LOGGER_ERROR(log, "state section %u wrote past the end of its buffer", (unsigned int)STATE_TYPE_STATUSMESSAGE);
        return written;
    }
    written += sec;

    sec = save_status(m, data + written, length - written);
    if (sec > length - written) {
        LOGGER_ERROR(log, "state section %u wrote past the end of its buffer", (unsigned int)STATE_TYPE_STATUS);
        return written;
    }
    written += sec;

    if (m->options.groups_persistence_enabled) {
        sec = groups_save(m, log, data + written, length - written);
        if (sec > length - written) {
            LOGGER_ERROR(log, "state section %u wrote past the end of its buffer", (unsigned int)STATE_TYPE_GROUPS);
            return written;
        }
        written += sec;
    }

    sec = save_tcp_relays(m, log, data + written, length - written);
    if (sec > length - written) {
        LOGGER_ERROR(log, "state section %u wrote past the end of its buffer", (unsigned int)STATE_TYPE_TCP_RELAY);
        return written;
    }
    written += sec;

    sec = save_path_nodes(m, log, data + written, length - written);
    if (sec > length - written) {
        LOGGER_ERROR(log, "state section %u wrote past the end of its buffer", (unsigned int)STATE_TYPE_PATH_NODE);
        return written;
    }
    written += sec;

    return written;
}

bool messenger_load_state_section(Messenger *m, const Messenger_Env *env, Ev *ev,
                                  Tox_Events_State *events,
                                  const uint8_t *TOX_COUNTED_BY(length) data, uint32_t length,
                                  uint16_t type, State_Load_Status *status)
{
    switch (type) {
        case STATE_TYPE_NOSPAMKEYS:
            *status = load_nospam_keys(m, env, data, length);
            return true;

        case STATE_TYPE_DHT:
            *status = m_dht_load(m, env, data, length);
            return true;

        case STATE_TYPE_FRIENDS:
            *status = friends_list_load(m, env, data, length);
            return true;

        case STATE_TYPE_NAME:
            *status = load_name(m, data, length);
            return true;

        case STATE_TYPE_STATUSMESSAGE:
            *status = load_status_message(m, data, length);
            return true;

        case STATE_TYPE_STATUS:
            *status = load_status(m, data, length);
            return true;

        case STATE_TYPE_GROUPS:
            if (!m->options.groups_persistence_enabled) {
                return false;
            }
            *status = groups_load(m, env, ev, data, length);
            return true;

        case STATE_TYPE_TCP_RELAY:
            *status = load_tcp_relays(m, data, length);
            return true;

        case STATE_TYPE_PATH_NODE:
            *status = load_path_nodes(m, data, length);
            return true;

        case STATE_TYPE_CONFERENCES: {
            struct Group_Chats *g_c = TOX_TAKE(m->conferences_object);
            if (g_c == nullptr) {
                return false;
            }
            const bool handled = conferences_load_state_section(g_c, m, env, events, data, length, type, status);
            m_put_conferences(m, env, g_c);
            return handled;
        }

        case STATE_TYPE_END:
            *status = length != 0 ? STATE_LOAD_STATUS_ERROR : STATE_LOAD_STATUS_END;
            return true;

        default:
            return false;
    }
}

/** @brief Return the number of friends in the instance m.
 *
 * You should use this to determine how much memory to allocate
 * for copy_friendlist.
 */
uint32_t count_friendlist(const Messenger *m)
{
    if (m->friends == nullptr) {
        return 0;
    }

    uint32_t ret = 0;
    const uint32_t limit = min_u32(m->num_friends, m->friends_cap);

    for (uint32_t i = 0; i < limit; ++i) {
        if (m->friends[i].status > 0) {
            ++ret;
        }
    }

    return ret;
}

/** @brief Copy a list of valid friend IDs into the array out_list.
 * If out_list is NULL, returns 0.
 * Otherwise, returns the number of elements copied.
 * If the array was too small, the contents
 * of out_list will be truncated to list_size.
 */
uint32_t copy_friendlist(const Messenger *m, uint32_t *TOX_COUNTED_BY_OR_NULL(list_size) out_list, uint32_t list_size)
{
    if (out_list == nullptr || m->friends == nullptr || m->num_friends == 0) {
        return 0;
    }

    uint32_t ret = 0;
    const uint32_t limit = min_u32(m->num_friends, m->friends_cap);

    for (uint32_t i = 0; i < limit; ++i) {
        if (ret >= list_size) {
            break; /* Abandon ship */
        }

        if (m->friends[i].status > 0) {
            out_list[ret] = i;
            ++ret;
        }
    }

    return ret;
}

/** @brief Run this at startup.
 *
 * @return allocated instance of Messenger on success.
 * @retval nullptr if there are problems.
 */
Messenger *TOX_OWNED _Nullable new_messenger(
    const Messenger_Env *env, Ev *ev,
    const Memory *TOX_STATIC mem, const Memory *TOX_STATIC secure_mem,
    const Random *TOX_STATIC rng, const Network *TOX_STATIC ns,
    const Messenger_Options *options, Messenger_Error *error)
{
    *error = MESSENGER_ERROR_OTHER;

    Messenger_Options opts = *options;

    Friend_Requests *fr = friendreq_new(mem);
    if (fr == nullptr) {
        return nullptr;
    }

    unsigned int net_err = 0;

    if (!opts.udp_disabled && opts.proxy_info.proxy_type != TCP_PROXY_NONE) {
        // We don't currently support UDP over proxy.
        LOGGER_INFO(env->log, "UDP enabled and proxy set: disabling UDP");
        opts.udp_disabled = true;
    }

    Networking_Core *TOX_OWNED _Nullable net = nullptr;
    if (opts.udp_disabled) {
        net = new_networking_no_udp(env->log, mem, ns);
    } else {
        IP ip = {0};
        ip_init(&ip, opts.ipv6enabled);
        net = new_networking_ex(env->log, mem, ns, ev, &ip, opts.port_range[0], opts.port_range[1], &net_err);
    }

    if (net == nullptr) {
        friendreq_kill(fr);

        if (net_err == 1) {
            LOGGER_WARNING(env->log, "network initialisation failed (no ports available)");
            *error = MESSENGER_ERROR_PORT;
        }

        return nullptr;
    }

    DHT *TOX_OWNED _Nullable dht = new_dht(env->log, mem, secure_mem, rng, ns, env->mono_time,
                                           opts.hole_punching_enabled, opts.local_discovery_enabled);
    if (dht == nullptr) {
        kill_networking(net, env->log, ev);
        friendreq_kill(fr);
        return nullptr;
    }

    Net_Crypto *TOX_OWNED _Nullable net_crypto = new_net_crypto(env->log, mem, rng, ns, env->mono_time, dht,
            &opts.proxy_info, opts.handshake_mode);
    if (net_crypto == nullptr) {
        LOGGER_WARNING(env->log, "net_crypto initialisation failed");
        kill_dht(dht);
        kill_networking(net, env->log, ev);
        friendreq_kill(fr);
        return nullptr;
    }

    GC_Announces_List *TOX_OWNED _Nullable group_announce = new_gca_list(mem);
    if (group_announce == nullptr) {
        LOGGER_WARNING(env->log, "DHT group chats initialisation failed");
        kill_net_crypto(net_crypto, ev, env->log);
        kill_dht(dht);
        kill_networking(net, env->log, ev);
        friendreq_kill(fr);
        return nullptr;
    }

    Forwarding *TOX_OWNED _Nullable forwarding = nullptr;
    Announcements *TOX_OWNED _Nullable announce = nullptr;

    if (opts.dht_announcements_enabled) {
        forwarding = new_forwarding(mem, rng);
        if (forwarding != nullptr) {
            announce = new_announcements(env->log, mem, secure_mem, rng, env->mono_time, dht);
        }
    }

    Onion *TOX_OWNED _Nullable onion = new_onion(env->log, mem, secure_mem, env->mono_time, rng, dht);
    Onion_Announce *TOX_OWNED _Nullable onion_a = new_onion_announce(env->log, mem, secure_mem, rng, env->mono_time, dht);
    Onion_Client *TOX_OWNED _Nullable onion_c = new_onion_client(mem, rng);
    Friend_Connections *TOX_OWNED _Nullable fr_c = nullptr;

    if (onion_c != nullptr) {
        fr_c = new_friend_connections(env->log, mem, ns, opts.local_discovery_enabled);
    }

    if ((opts.dht_announcements_enabled && (forwarding == nullptr || announce == nullptr)) ||
            onion == nullptr || onion_a == nullptr || onion_c == nullptr || fr_c == nullptr) {
        LOGGER_WARNING(env->log, "onion initialisation failed");

        kill_onion(onion);
        kill_onion_announce(onion_a);
        kill_friend_connections(fr_c, env->log, env->mono_time, dht, net_crypto, onion_c, net);
        kill_onion_client(onion_c);
        kill_gca(group_announce);
        kill_announcements(announce);
        kill_forwarding(forwarding);
        kill_net_crypto(net_crypto, ev, env->log);
        kill_dht(dht);
        kill_networking(net, env->log, ev);
        friendreq_kill(fr);
        return nullptr;
    }

    GC_Session *TOX_OWNED _Nullable group_handler = new_dht_groupchats(mem);
    if (group_handler == nullptr) {
        LOGGER_WARNING(env->log, "conferences initialisation failed");

        kill_onion(onion);
        kill_onion_announce(onion_a);
        kill_friend_connections(fr_c, env->log, env->mono_time, dht, net_crypto, onion_c, net);
        kill_onion_client(onion_c);
        kill_gca(group_announce);
        kill_announcements(announce);
        kill_forwarding(forwarding);
        kill_net_crypto(net_crypto, ev, env->log);
        kill_dht(dht);
        kill_networking(net, env->log, ev);
        friendreq_kill(fr);
        return nullptr;
    }

    TCP_Server *TOX_OWNED _Nullable tcp_server = nullptr;
    if (opts.tcp_server_port != 0) {
        const uint16_t port = opts.tcp_server_port;
        tcp_server = new_tcp_server(env->log, mem, rng, ns, ev, opts.ipv6enabled, 1,
                                    &port, dht_get_self_secret_key(dht));

        if (tcp_server == nullptr) {
            LOGGER_WARNING(env->log, "TCP server initialisation failed");

            kill_onion(onion);
            kill_onion_announce(onion_a);
            kill_dht_groupchats(group_handler, nullptr, env, ev);
            kill_friend_connections(fr_c, env->log, env->mono_time, dht, net_crypto, onion_c, net);
            kill_onion_client(onion_c);
            kill_gca(group_announce);
            kill_announcements(announce);
            kill_forwarding(forwarding);
            kill_net_crypto(net_crypto, ev, env->log);
            kill_dht(dht);
            kill_networking(net, env->log, ev);
            friendreq_kill(fr);

            *error = MESSENGER_ERROR_TCP_SERVER;
            return nullptr;
        }
    }

    Messenger *m = (Messenger *)calloc(1, sizeof(Messenger));
    if (m == nullptr) {
        kill_tcp_server(tcp_server, ev, env->log);
        kill_onion(onion);
        kill_onion_announce(onion_a);
        kill_dht_groupchats(group_handler, nullptr, env, ev);
        kill_friend_connections(fr_c, env->log, env->mono_time, dht, net_crypto, onion_c, net);
        kill_onion_client(onion_c);
        kill_gca(group_announce);
        kill_announcements(announce);
        kill_forwarding(forwarding);
        kill_net_crypto(net_crypto, ev, env->log);
        kill_dht(dht);
        kill_networking(net, env->log, ev);
        friendreq_kill(fr);
        return nullptr;
    }

    m->mem = mem;
    m->secure_mem = secure_mem;
    m->rng = rng;
    m->ns = ns;

    m->net = net;
    m->net_crypto = net_crypto;
    m->dht = dht;
    m->forwarding = forwarding;
    m->announce = announce;
    m->onion = onion;
    m->onion_a = onion_a;
    m->onion_c = onion_c;
    m->fr_c = fr_c;
    m->tcp_server = tcp_server;
    m->fr = fr;
    m->group_handler = group_handler;
    m->group_announce = group_announce;
    m->conferences_object = nullptr;

    m->options = opts;
    set_nospam(m->fr, random_u32(m->rng));

    m->lastdump = 0;
    m->is_receiving_file = 0;

    *error = MESSENGER_ERROR_NONE;
    return m;
}

/** @brief Run this before closing shop.
 *
 * Free all datastructures.
 */
void kill_messenger(Messenger *TOX_OWNED _Nullable m, const Messenger_Env *env, Ev *ev)
{
    if (m == nullptr) {
        return;
    }

    const Logger *log = env != nullptr ? env->log : nullptr;
    const Mono_Time *mono_time = env != nullptr ? env->mono_time : nullptr;

    struct Group_Chats *confs = TOX_TAKE(m->conferences_object);
    kill_groupchats(confs, m, env);

    GC_Session *gh = TOX_TAKE(m->group_handler);
    kill_dht_groupchats(gh, m, env, ev);

    kill_groupchats(TOX_TAKE(m->conferences_object), nullptr, env);
    kill_dht_groupchats(TOX_TAKE(m->group_handler), nullptr, env, ev);

    kill_tcp_server(TOX_TAKE(m->tcp_server), ev, log);
    kill_onion(TOX_TAKE(m->onion));
    kill_onion_announce(TOX_TAKE(m->onion_a));

    Friend_Connections *fr_c = TOX_TAKE(m->fr_c);
    Onion_Client *onion_c = TOX_TAKE(m->onion_c);
    Net_Crypto *net_crypto = TOX_TAKE(m->net_crypto);
    DHT *dht = TOX_TAKE(m->dht);
    Networking_Core *net = TOX_TAKE(m->net);

    kill_friend_connections(fr_c, log, mono_time, dht, net_crypto, onion_c, net);
    kill_onion_client(onion_c);
    kill_gca(TOX_TAKE(m->group_announce));
    kill_announcements(TOX_TAKE(m->announce));
    kill_forwarding(TOX_TAKE(m->forwarding));
    kill_net_crypto(net_crypto, ev, log);
    kill_dht(dht);
    kill_networking(net, log, ev);

    const uint32_t f_cap = m->friends_cap;
    Friend *friends = TOX_TAKE(m->friends);
    TOX_SET(m->friends, m->friends_cap, nullptr, 0);
    m->num_friends = 0;
    if (friends != nullptr) {
        for (uint32_t i = 0; i < f_cap; ++i) {
            cleanup_friend(&friends[i]);
        }
        cleanup_friend(friends);
        free(friends);
    }

    friendreq_kill(TOX_TAKE(m->fr));
    free(m);
}

bool m_is_receiving_file(const Messenger *m)
{
    if (m->friends == nullptr) {
        return false;
    }

    const uint32_t limit = min_u32(m->num_friends, m->friends_cap);
    for (uint32_t friend_number = 0; friend_number < limit; ++friend_number) {
        for (uint32_t i = 0; i < MAX_CONCURRENT_FILE_PIPES; ++i) {
            if (m->friends[friend_number].file_receiving[i].status == FILESTATUS_TRANSFERRING) {
                return true;
            }
        }
    }

    return false;
}

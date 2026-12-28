/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013 Tox project.
 */

/**
 * An implementation of a simple text chat only messenger on the tox network
 * core.
 */
#ifndef C_TOXCORE_TOXCORE_MESSENGER_H
#define C_TOXCORE_TOXCORE_MESSENGER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "DHT.h"
#include "TCP_client.h"
#include "TCP_server.h"
#include "announce.h"
#include "attributes.h"
#include "crypto_core.h"
#include "ev.h"
#include "events/events_alloc.h"
#include "forwarding.h"
#include "friend_connection.h"
#include "friend_requests.h"
#include "group_announce.h"
#include "group_common.h"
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
#include "rng.h"
#include "state.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MAX_NAME_LENGTH 128U
#define MAX_STATUSMESSAGE_LENGTH 1007U
#define NUM_SAVED_TCP_RELAYS 8U
#define MAX_CONCURRENT_FILE_PIPES 256U

#define FRIEND_ADDRESS_SIZE (CRYPTO_PUBLIC_KEY_SIZE + sizeof(uint32_t) + sizeof(uint16_t))

typedef enum Message_Type {
    MESSAGE_NORMAL,
    MESSAGE_ACTION,
} Message_Type;

#ifndef MESSENGER_DEFINED
#define MESSENGER_DEFINED
typedef struct Messenger Messenger;
typedef struct Messenger_Env Messenger_Env;
#endif /* MESSENGER_DEFINED */

struct Group_Chats;

/** Stack-only read-only runtime environment passed into Messenger, Conferences, and Group Chats. */
struct TOX_VIEW Messenger_Env {
    const Logger *_Nonnull log;
    const Mono_Time *_Nonnull mono_time;
};

typedef struct Messenger_Options {
    bool ipv6enabled;
    Crypto_Handshake_Mode handshake_mode;
    bool udp_disabled;
    TCP_Proxy_Info proxy_info;
    uint16_t port_range[2];
    uint16_t tcp_server_port;

    bool hole_punching_enabled;
    bool local_discovery_enabled;
    bool dht_announcements_enabled;
    bool groups_persistence_enabled;
    bool dns_enabled;
} Messenger_Options;

typedef struct Receipt_Entry {
    int crypt_connection_id;
    uint32_t packet_num;
    uint32_t msg_id;
} Receipt_Entry;

typedef enum Friend_Status {
    NOFRIEND,
    FRIEND_ADDED,
    FRIEND_REQUESTED,
    FRIEND_CONFIRMED,
    FRIEND_ONLINE,
} Friend_Status;

typedef enum Friend_Add_Error {
    FAERR_TOOLONG = -1,
    FAERR_NOMESSAGE = -2,
    FAERR_OWNKEY = -3,
    FAERR_ALREADYSENT = -4,
    FAERR_BADCHECKSUM = -6,
    FAERR_SETNEWNOSPAM = -7,
    FAERR_NOMEM = -8,
} Friend_Add_Error;

#define FRIENDREQUEST_TIMEOUT 5U

typedef enum Connection_Status {
    CONNECTION_NONE,
    CONNECTION_TCP,
    CONNECTION_UDP,
} Connection_Status;

typedef enum Userstatus {
    USERSTATUS_NONE,
    USERSTATUS_AWAY,
    USERSTATUS_BUSY,
    USERSTATUS_INVALID,
} Userstatus;

#define FILE_ID_LENGTH 32U

struct File_Transfers {
    uint64_t size;
    uint64_t transferred;
    uint8_t status;
    uint8_t paused;
    uint32_t last_packet_number;
    uint64_t requested;
    uint8_t id[FILE_ID_LENGTH];
    uint64_t serial;
};

typedef enum Filestatus {
    FILESTATUS_NONE,
    FILESTATUS_NOT_ACCEPTED,
    FILESTATUS_TRANSFERRING,
    FILESTATUS_FINISHED,
} Filestatus;

typedef enum File_Pause {
    FILE_PAUSE_NOT,
    FILE_PAUSE_US,
    FILE_PAUSE_OTHER,
    FILE_PAUSE_BOTH,
} File_Pause;

typedef enum Filecontrol {
    FILECONTROL_ACCEPT,
    FILECONTROL_PAUSE,
    FILECONTROL_KILL,
    FILECONTROL_SEEK,
} Filecontrol;

typedef enum Filekind {
    FILEKIND_DATA,
    FILEKIND_AVATAR,
} Filekind;

typedef struct Friend {
    uint8_t real_pk[CRYPTO_PUBLIC_KEY_SIZE];
    int friendcon_id;

    uint64_t friendrequest_lastsent;
    uint32_t friendrequest_timeout;
    uint8_t status;
    uint8_t info[MAX_FRIEND_REQUEST_DATA_SIZE];
    uint8_t name[MAX_NAME_LENGTH];
    uint16_t name_length;
    bool name_sent;
    uint8_t statusmessage[MAX_STATUSMESSAGE_LENGTH];
    uint16_t statusmessage_length;
    bool statusmessage_sent;
    Userstatus userstatus;
    bool userstatus_sent;
    bool user_istyping;
    bool user_istyping_sent;
    bool is_typing;
    uint16_t info_size;
    uint32_t message_id;
    uint32_t friendrequest_nospam;
    uint64_t last_seen_time;
    Connection_Status last_connection_udp_tcp;
    struct File_Transfers file_sending[MAX_CONCURRENT_FILE_PIPES];
    uint32_t num_sending_files;
    struct File_Transfers file_receiving[MAX_CONCURRENT_FILE_PIPES];

    Receipt_Entry *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(receipts_cap) receipts;
    uint32_t receipts_cap;
    uint32_t receipts_head;
    uint32_t receipts_count;
} Friend;

struct Messenger {
    const Memory *TOX_STATIC _Nonnull mem;
    const Memory *TOX_STATIC _Nonnull secure_mem;
    const Random *TOX_STATIC _Nonnull rng;
    const Network *TOX_STATIC _Nonnull ns;

    Networking_Core *TOX_OWNED _Nullable net;
    Net_Crypto *TOX_OWNED _Nullable net_crypto;
    DHT *TOX_OWNED _Nullable dht;

    Forwarding *TOX_OWNED _Nullable forwarding;
    Announcements *TOX_OWNED _Nullable announce;

    Onion *TOX_OWNED _Nullable onion;
    Onion_Announce *TOX_OWNED _Nullable onion_a;
    Onion_Client *TOX_OWNED _Nullable onion_c;

    Friend_Connections *TOX_OWNED _Nullable fr_c;

    TCP_Server *TOX_OWNED _Nullable tcp_server;
    Friend_Requests *TOX_OWNED _Nullable fr;

    uint8_t name[MAX_NAME_LENGTH];
    uint16_t name_length;

    uint8_t statusmessage[MAX_STATUSMESSAGE_LENGTH];
    uint16_t statusmessage_length;

    Userstatus userstatus;

    Friend *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(friends_cap) friends;
    uint32_t num_friends;
    uint32_t friends_cap;

    uint64_t lastdump;
    uint8_t is_receiving_file;
    uint64_t file_serial;

    GC_Session *TOX_OWNED _Nullable group_handler;
    GC_Announces_List *TOX_OWNED _Nullable group_announce;
    struct Group_Chats *TOX_OWNED _Nullable conferences_object;

    bool has_added_relays;
    uint16_t num_loaded_relays;
    Node_format loaded_relays[NUM_SAVED_TCP_RELAYS];

    Onion_Connection_Status last_connection_status;

    Messenger_Options options;
};

/** Safe ownership helpers to put back taken subsystems. */
void m_put_group_handler(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nullable ev,
                         GC_Session *TOX_OWNED _Nullable c);
void m_put_conferences(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, struct Group_Chats *TOX_OWNED _Nullable g_c);

bool friend_is_valid(const Messenger *_Nonnull m, int32_t friendnumber);

void getaddress(const Messenger *_Nonnull m, uint8_t address[_Nonnull FRIEND_ADDRESS_SIZE]);

int32_t m_addfriend(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                    const uint8_t address[_Nonnull FRIEND_ADDRESS_SIZE],
                    const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length);

int32_t m_addfriend_norequest(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env,
                              const uint8_t real_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);

bool m_create_group_connection(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, GC_Chat *_Nonnull chat);

void m_kill_group_connection(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, const GC_Chat *_Nonnull chat);

int32_t getfriend_id(const Messenger *_Nonnull m, const uint8_t real_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);

int get_real_pk(const Messenger *_Nonnull m, int32_t friendnumber, uint8_t real_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);

int getfriendcon_id(const Messenger *_Nonnull m, int32_t friendnumber);

int m_delfriend(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, int32_t friendnumber);

Connection_Status m_get_friend_connectionstatus(const Messenger *_Nonnull m, const Mono_Time *_Nonnull mono_time, int32_t friendnumber);

bool m_friend_exists(const Messenger *_Nonnull m, int32_t friendnumber);

int32_t m_friend_number(uint32_t number);

int m_send_message_generic(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, int32_t friendnumber,
                           uint8_t type, const uint8_t *_Nonnull TOX_COUNTED_BY(length) message,
                           uint32_t length, uint32_t *_Nullable message_id);

int setfriendname(Messenger *_Nonnull m, int32_t friendnumber,
                  const uint8_t *_Nonnull TOX_COUNTED_BY(length) name, uint16_t length);

int setname(Messenger *_Nonnull m, const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) name, uint16_t length);

int getself_name(const Messenger *_Nonnull m, uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(name_size) name, uint32_t name_size);

int getname(const Messenger *_Nonnull m, int32_t friendnumber,
            uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(name_size) name, uint32_t name_size);

int m_get_name_size(const Messenger *_Nonnull m, int32_t friendnumber);
int m_get_self_name_size(const Messenger *_Nonnull m);

int m_set_statusmessage(Messenger *_Nonnull m, const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) status, uint16_t length);
int m_set_userstatus(Messenger *_Nonnull m, uint8_t status);

int m_get_statusmessage_size(const Messenger *_Nonnull m, int32_t friendnumber);
int m_get_self_statusmessage_size(const Messenger *_Nonnull m);

int m_copy_statusmessage(const Messenger *_Nonnull m, int32_t friendnumber,
                         uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(buf_size) buf, uint32_t buf_size);

int m_copy_self_statusmessage(const Messenger *_Nonnull m,
                              uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(buf_size) buf, uint32_t buf_size);

uint8_t m_get_userstatus(const Messenger *_Nonnull m, int32_t friendnumber);
uint8_t m_get_self_userstatus(const Messenger *_Nonnull m);

uint64_t m_get_last_online(const Messenger *_Nonnull m, int32_t friendnumber);

int m_set_usertyping(Messenger *_Nonnull m, int32_t friendnumber, bool is_typing);
int m_get_istyping(const Messenger *_Nonnull m, int32_t friendnumber);

bool send_conference_invite_packet(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, int32_t friendnumber,
                                   const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length);

bool send_group_invite_packet(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, uint32_t friendnumber,
                              const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length);

int file_get_id(const Messenger *_Nonnull m, int32_t friendnumber, uint32_t filenumber,
                uint8_t file_id[_Nonnull FILE_ID_LENGTH]);

int file_get_serial(const Messenger *_Nonnull m, int32_t friendnumber, uint32_t filenumber, uint64_t *_Nonnull serial);

int32_t file_by_id(const Messenger *_Nonnull m, uint32_t friendnumber, const uint8_t file_id[_Nonnull FILE_ID_LENGTH]);

long int new_filesender(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, int32_t friendnumber,
                        uint32_t file_type, uint64_t filesize,
                        const uint8_t file_id[_Nonnull FILE_ID_LENGTH],
                        const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(filename_length) filename,
                        uint16_t filename_length);

int file_control(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, int32_t friendnumber,
                 uint32_t filenumber, unsigned int control);

int file_seek(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, int32_t friendnumber,
              uint32_t filenumber, uint64_t position);

int send_file_data(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, int32_t friendnumber,
                   uint32_t filenumber, uint64_t position,
                   const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data, uint16_t length);

int m_send_custom_lossy_packet(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, int32_t friendnumber,
                               const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length);

int send_custom_lossless_packet(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, int32_t friendnumber,
                                const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length);

int m_send_lossless_packet(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, int32_t friendnumber,
                           const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length);

typedef enum Messenger_Error {
    MESSENGER_ERROR_NONE,
    MESSENGER_ERROR_PORT,
    MESSENGER_ERROR_TCP_SERVER,
    MESSENGER_ERROR_OTHER,
} Messenger_Error;

Messenger *TOX_OWNED _Nullable new_messenger(
    const Messenger_Env *_Nonnull env, Ev *_Nonnull ev,
    const Memory *TOX_STATIC _Nonnull mem, const Memory *TOX_STATIC _Nonnull secure_mem,
    const Random *TOX_STATIC _Nonnull rng, const Network *TOX_STATIC _Nonnull ns,
    const Messenger_Options *_Nonnull options, Messenger_Error *_Nonnull error);

void kill_messenger(Messenger *TOX_OWNED _Nullable m, const Messenger_Env *_Nullable env, Ev *_Nullable ev);

void messenger_poll_ev(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev,
                       int32_t timeout_ms);

void do_messenger(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev,
                  Tox_Events_State *_Nullable events);

uint32_t messenger_run_interval(const Messenger *_Nonnull m);

uint32_t messenger_size(const Messenger *_Nonnull m, const Logger *_Nonnull log);

uint32_t messenger_save(const Messenger *_Nonnull m, const Logger *_Nonnull log,
                        uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length);

bool messenger_load_state_section(Messenger *_Nonnull m, const Messenger_Env *_Nonnull env, Ev *_Nonnull ev,
                                  Tox_Events_State *_Nullable events,
                                  const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length,
                                  uint16_t type, State_Load_Status *_Nonnull status);

uint32_t count_friendlist(const Messenger *_Nonnull m);

uint32_t copy_friendlist(const Messenger *_Nonnull m,
                         uint32_t *_Nullable TOX_COUNTED_BY_OR_NULL(list_size) out_list, uint32_t list_size);

bool m_is_receiving_file(const Messenger *_Nonnull m);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_MESSENGER_H */

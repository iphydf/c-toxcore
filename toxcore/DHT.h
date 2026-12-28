/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013 Tox project.
 */

/** @file
 * @brief An implementation of the DHT as seen in docs/updates/DHT.md
 */
#ifndef C_TOXCORE_TOXCORE_DHT_H
#define C_TOXCORE_TOXCORE_DHT_H

#include <stdbool.h>
#include <stdint.h>

#include "attributes.h"
#include "crypto_core.h"
#include "logger.h"
#include "mem.h"
#include "mono_time.h"
#include "net.h"
#include "network.h"
#include "ping_array.h"
#include "rng.h"

#ifdef __cplusplus
extern "C" {
#endif

#define SIGNATURE_SIZE CRYPTO_SIGNATURE_SIZE
#define MAX_FRIEND_CLIENTS 8U

#define LCLIENT_NODES MAX_FRIEND_CLIENTS
#define LCLIENT_LENGTH 128U

#define LCLIENT_LIST (LCLIENT_LENGTH * LCLIENT_NODES)

#define MAX_CLOSE_TO_BOOTSTRAP_NODES 8U

#define MAX_SENT_NODES 4U

#define PING_TIMEOUT 5U

#define DHT_PING_ARRAY_SIZE 512U

#define PING_INTERVAL 60U

#define PINGS_MISSED_NODE_GOES_BAD 1U
#define PING_ROUNDTRIP 2U
#define BAD_NODE_TIMEOUT (PING_INTERVAL + PINGS_MISSED_NODE_GOES_BAD * (PING_INTERVAL + PING_ROUNDTRIP))

#define DHT_FAKE_FRIEND_NUMBER 2U

#define MAX_CRYPTO_REQUEST_SIZE 1024U

#define CRYPTO_PACKET_FRIEND_REQ    32
#define CRYPTO_PACKET_DHTPK         156
#define CRYPTO_PACKET_NAT_PING      254

#define PACKED_NODE_SIZE_IP4 (1 + SIZE_IP4 + sizeof(uint16_t) + CRYPTO_PUBLIC_KEY_SIZE)
#define PACKED_NODE_SIZE_IP6 (1 + SIZE_IP6 + sizeof(uint16_t) + CRYPTO_PUBLIC_KEY_SIZE)

#define CHECK_ANNOUNCE_NODE

#define DHT_FRIEND_MAX_LOCKS 32U

int create_request(const Memory *_Nonnull mem, const Random *_Nonnull rng,
                   const uint8_t send_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                   const uint8_t send_secret_key[_Nonnull CRYPTO_SECRET_KEY_SIZE],
                   uint8_t packet[_Nonnull MAX_CRYPTO_REQUEST_SIZE],
                   const uint8_t recv_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                   const uint8_t *_Nonnull TOX_COUNTED_BY(data_length) data, uint32_t data_length,
                   uint8_t request_id);

int handle_request(const Memory *_Nonnull mem,
                   const uint8_t self_public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                   const uint8_t self_secret_key[_Nonnull CRYPTO_SECRET_KEY_SIZE],
                   uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                   uint8_t data[_Nonnull MAX_CRYPTO_REQUEST_SIZE],
                   uint8_t *_Nonnull request_id,
                   const uint8_t *_Nonnull TOX_COUNTED_BY(packet_length) packet, uint16_t packet_length);

typedef struct IPPTs {
    IP_Port     ip_port;
    uint64_t    timestamp;
} IPPTs;

typedef struct IPPTsPng {
    IP_Port     ip_port;
    uint64_t    timestamp;
    uint64_t    last_pinged;

    IP_Port     ret_ip_port;
    uint64_t    ret_timestamp;
    bool        ret_ip_self;
} IPPTsPng;

typedef struct Client_data {
    uint8_t     public_key[CRYPTO_PUBLIC_KEY_SIZE];
    IPPTsPng    assoc4;
    IPPTsPng    assoc6;

#ifdef CHECK_ANNOUNCE_NODE
    bool        announce_node;
#endif
} Client_data;

typedef struct Node_format {
    uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE];
    IP_Port ip_port;
    Transport transport;
} Node_format;

extern const Node_format empty_node_format;

/** Friend IP notifications produced when DHT learns a tracked friend's IP. */
typedef struct DHT_Found_Ip_Entry {
    int32_t number;
    IP_Port ip_port;
} DHT_Found_Ip_Entry;

typedef struct DHT_Found_Ip_List {
    uint32_t count;
    DHT_Found_Ip_Entry entries[DHT_FRIEND_MAX_LOCKS];
} DHT_Found_Ip_List;

/** Unhandled decrypted DHT crypto packet (e.g. CRYPTO_PACKET_DHTPK) for caller dispatch. */
typedef struct DHT_Crypto_Packet {
    bool has_packet;
    uint8_t request_id;
    IP_Port source;
    uint8_t source_pubkey[CRYPTO_PUBLIC_KEY_SIZE];
    uint16_t length;
    uint8_t data[MAX_CRYPTO_REQUEST_SIZE];
} DHT_Crypto_Packet;

typedef struct DHT_Friend DHT_Friend;

const uint8_t *_Nonnull TOX_COUNTED_BY(CRYPTO_PUBLIC_KEY_SIZE) dht_friend_public_key(const DHT_Friend *_Nonnull dht_friend);
const Client_data *_Nonnull dht_friend_client(const DHT_Friend *_Nonnull dht_friend, size_t index);

int packed_node_size(IP_Type type);

int dht_create_packet(const Memory *_Nonnull mem, const Random *_Nonnull rng,
                      const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                      const uint8_t shared_key[_Nonnull CRYPTO_SHARED_KEY_SIZE], uint8_t type,
                      const uint8_t *_Nonnull TOX_COUNTED_BY(plain_length) plain, size_t plain_length,
                      uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, size_t length);

int pack_nodes(const Logger *_Nonnull logger, uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length,
               const Node_format *_Nonnull TOX_COUNTED_BY(number) nodes, uint16_t number);

int unpack_nodes(Node_format *_Nullable TOX_COUNTED_BY_OR_NULL(max_num_nodes) nodes, uint16_t max_num_nodes,
                 uint16_t *_Nullable processed_data_len,
                 const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length, bool tcp_enabled);

typedef struct DHT DHT;

const uint8_t *_Nonnull TOX_COUNTED_BY(CRYPTO_PUBLIC_KEY_SIZE) dht_get_self_public_key(const DHT *_Nonnull dht);
const uint8_t *_Nonnull TOX_COUNTED_BY(CRYPTO_SECRET_KEY_SIZE) dht_get_self_secret_key(const DHT *_Nonnull dht);
void dht_set_self_public_key(DHT *_Nonnull dht, const uint8_t key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);
void dht_set_self_secret_key(DHT *_Nonnull dht, const uint8_t key[_Nonnull CRYPTO_SECRET_KEY_SIZE]);

const Client_data *_Nonnull TOX_COUNTED_BY(LCLIENT_LIST) dht_get_close_clientlist(const DHT *_Nonnull dht);
const Client_data *_Nonnull dht_get_close_client(const DHT *_Nonnull dht, uint32_t client_num);
uint16_t dht_get_num_friends(const DHT *_Nonnull dht);

DHT_Friend *_Nullable dht_get_friend(DHT *_Nonnull dht, uint32_t friend_num);

const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(CRYPTO_SHARED_KEY_SIZE) dht_get_shared_key_recv(
    DHT *_Nonnull dht, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
    const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);

const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(CRYPTO_SHARED_KEY_SIZE) dht_get_shared_key_sent(
    DHT *_Nonnull dht, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
    const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);

bool dht_send_nodes_request(DHT *_Nonnull dht, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
                            Networking_Core *_Nonnull net, const IP_Port *_Nonnull ip_port,
                            const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                            const uint8_t client_id[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);

int dht_addfriend(DHT *_Nonnull dht, const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                  bool has_ip_callback, int32_t number, uint32_t *_Nonnull lock_token);

int dht_delfriend(DHT *_Nonnull dht, const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE], uint32_t lock_token);

int dht_getfriendip(const DHT *_Nonnull dht, const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE], IP_Port *_Nonnull ip_port);

int id_closest(const uint8_t pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
               const uint8_t pk1[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
               const uint8_t pk2[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);

unsigned int bit_by_bit_cmp(const uint8_t pk1[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                            const uint8_t pk2[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);

bool add_to_list(Node_format *_Nonnull TOX_COUNTED_BY(length) nodes_list, uint32_t length,
                 const uint8_t pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE], const IP_Port *_Nonnull ip_port,
                 const uint8_t cmp_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);

bool node_addable_to_close_list(const DHT *_Nonnull dht, const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                                const IP_Port *_Nonnull ip_port);

#ifdef CHECK_ANNOUNCE_NODE
void set_announce_node(DHT *_Nonnull dht, const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);
#endif

int get_close_nodes(const DHT *_Nonnull dht, const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                    Node_format nodes_list[_Nonnull MAX_SENT_NODES], IP_Type sa_family, bool is_lan, bool want_announce);

uint16_t randfriends_nodes(const DHT *_Nonnull dht, Node_format *_Nonnull TOX_COUNTED_BY(max_num) nodes, uint16_t max_num);

uint16_t closelist_nodes(const DHT *_Nonnull dht, Node_format *_Nonnull TOX_COUNTED_BY(max_num) nodes, uint16_t max_num);

#define DHT_NUM_FAR_NODES (2U * LCLIENT_NODES)

uint16_t dht_far_nodes(const DHT *_Nonnull dht, Node_format nodes[_Nonnull DHT_NUM_FAR_NODES]);

void do_dht(DHT *_Nonnull dht, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time, Networking_Core *_Nonnull net);

bool dht_bootstrap(DHT *_Nonnull dht, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
                   Networking_Core *_Nonnull net, const IP_Port *_Nonnull ip_port,
                   const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);

bool dht_bootstrap_from_address(DHT *_Nonnull dht, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
                                Networking_Core *_Nonnull net, const char *_Nonnull address,
                                bool ipv6enabled, bool dns_enabled, uint16_t port,
                                const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE]);

int dht_connect_after_load(DHT *_Nonnull dht, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
                           Networking_Core *_Nonnull net);

int route_packet(const DHT *_Nonnull dht, Networking_Core *_Nonnull net, const Logger *_Nonnull log,
                 const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                 const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length);

uint32_t route_to_friend(const DHT *_Nonnull dht, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
                         Networking_Core *_Nonnull net, const uint8_t friend_id[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                         const Net_Packet *_Nonnull packet);

/** Packet handlers called by Messenger's UDP switch. */
int dht_handle_ping_request(DHT *_Nonnull dht, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
                            Networking_Core *_Nonnull net, const IP_Port *_Nonnull source,
                            const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length);

int dht_handle_ping_response(DHT *_Nonnull dht, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
                             Networking_Core *_Nonnull net, const IP_Port *_Nonnull source,
                             const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length,
                             DHT_Found_Ip_List *_Nullable out_found);

int dht_handle_nodes_request(DHT *_Nonnull dht, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
                             Networking_Core *_Nonnull net, const IP_Port *_Nonnull source,
                             const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length);

int dht_handle_nodes_response(DHT *_Nonnull dht, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
                              Networking_Core *_Nonnull net, const IP_Port *_Nonnull source,
                              const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length,
                              Node_format *_Nullable TOX_COUNTED_BY_OR_NULL(MAX_SENT_NODES) out_nodes, uint32_t *_Nullable out_num_nodes,
                              DHT_Found_Ip_List *_Nullable out_found);

int dht_handle_crypto_packet(DHT *_Nonnull dht, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
                             Networking_Core *_Nonnull net, const IP_Port *_Nonnull source,
                             const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length,
                             DHT_Crypto_Packet *_Nonnull out_crypto);

int dht_handle_lan_discovery(DHT *_Nonnull dht, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
                             Networking_Core *_Nonnull net, const IP_Port *_Nonnull source,
                             const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length);

#ifdef CHECK_ANNOUNCE_NODE
int dht_handle_data_search_response(DHT *_Nonnull dht, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
                                    const IP_Port *_Nonnull source,
                                    const uint8_t *_Nonnull TOX_COUNTED_BY(length) packet, uint16_t length);
#endif

uint32_t dht_size(const DHT *_Nonnull dht);

bool dht_save(const DHT *_Nonnull dht, const Logger *_Nonnull log,
              uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length);

int dht_load(DHT *_Nonnull dht, const Logger *_Nonnull log,
             const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length);

DHT *TOX_OWNED _Nullable new_dht(
    const Logger *_Nonnull log, const Memory *TOX_STATIC _Nonnull mem, const Memory *_Nonnull secure_mem,
    const Random *TOX_STATIC _Nonnull rng, const Network *TOX_STATIC _Nonnull ns,
    const Mono_Time *_Nonnull mono_time, bool hole_punching_enabled, bool lan_discovery_enabled);

void kill_dht(DHT *TOX_OWNED _Nullable dht);

bool dht_isconnected(const DHT *_Nonnull dht);
bool dht_non_lan_connected(const DHT *_Nonnull dht);
uint16_t dht_get_num_closelist(const DHT *_Nonnull dht);
uint16_t dht_get_num_closelist_announce_capable(const DHT *_Nonnull dht);

uint32_t addto_lists(DHT *_Nonnull dht, const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
                     Networking_Core *_Nonnull net, const IP_Port *_Nonnull ip_port,
                     const uint8_t public_key[_Nonnull CRYPTO_PUBLIC_KEY_SIZE],
                     DHT_Found_Ip_List *_Nullable out_found);

unsigned int ipport_self_copy(const DHT *_Nonnull dht, IP_Port *_Nonnull dest);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_DHT_H */

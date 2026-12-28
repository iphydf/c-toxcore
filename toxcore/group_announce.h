/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2020 The TokTok team.
 * Copyright © 2015 Tox project.
 */

/**
 * Similar to ping.h, but designed for group chat purposes
 */
#ifndef C_TOXCORE_TOXCORE_GROUP_ANNOUNCE_H
#define C_TOXCORE_TOXCORE_GROUP_ANNOUNCE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "DHT.h"
#include "attributes.h"
#include "crypto_core.h"
#include "logger.h"
#include "mem.h"
#include "mono_time.h"
#include "net.h"
#include "network.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The maximum number of announces to save for a particular group chat. */
#define GCA_MAX_SAVED_ANNOUNCES_PER_GC 16U

/* The maximum number of group chats we store announces for. */
#define GCA_MAX_SAVED_GROUPS 512U

/* Maximum number of TCP relays that can be in an announce. */
#define GCA_MAX_ANNOUNCED_TCP_RELAYS 1U

/* Maximum number of announces we can send in an announce response. */
#define GCA_MAX_SENT_ANNOUNCES 4U

/* Maximum size of an announce. */
#define GCA_ANNOUNCE_MAX_SIZE (ENC_PUBLIC_KEY_SIZE + 1U + 1U + (1U + SIZE_IP6 + sizeof(uint16_t)) + PACKED_NODE_SIZE_IP6)

/* Maximum size of a public announce. */
#define GCA_PUBLIC_ANNOUNCE_MAX_SIZE (ENC_PUBLIC_KEY_SIZE + GCA_ANNOUNCE_MAX_SIZE)

/* How long we save a peer's announce before we consider it stale and remove it. */
#define GCA_ANNOUNCE_SAVE_TIMEOUT 60U

typedef struct GC_Announce GC_Announce;
typedef struct GC_Peer_Announce GC_Peer_Announce;
typedef struct GC_Announces GC_Announces;
typedef struct GC_Announces_List GC_Announces_List;
typedef struct GC_Public_Announce GC_Public_Announce;

/* Base announce. */
struct GC_Announce {
    Node_format tcp_relays[GCA_MAX_ANNOUNCED_TCP_RELAYS];
    uint8_t tcp_relays_count;
    bool ip_port_is_set;
    IP_Port ip_port;
    uint8_t peer_public_key[ENC_PUBLIC_KEY_SIZE];
};

/* Peer announce for specific group. */
struct GC_Peer_Announce {
    GC_Announce base_announce;
    uint64_t timestamp;
};

/* Used for announces in public groups. */
struct GC_Public_Announce {
    GC_Announce base_announce;
    uint8_t chat_public_key[ENC_PUBLIC_KEY_SIZE];
};

/* Entry holding all announces for a particular group. */
struct GC_Announces {
    uint8_t chat_id[CHAT_ID_SIZE];
    uint64_t index;
    uint64_t last_announce_received_timestamp;
    GC_Peer_Announce peer_announces[GCA_MAX_SAVED_ANNOUNCES_PER_GC];
};

/* A list of all announces. */
struct GC_Announces_List {
    GC_Announces *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(capacity) items;
    uint32_t capacity;
    uint32_t count;
    uint64_t last_timeout_check;
};

GC_Announces_List *TOX_OWNED _Nullable new_gca_list(const Memory *_Nonnull mem);

void kill_gca(GC_Announces_List *TOX_OWNED _Nullable announces_list);

void do_gca(const Mono_Time *_Nonnull mono_time, GC_Announces_List *_Nonnull gc_announces_list);

void cleanup_gca(GC_Announces_List *_Nonnull gc_announces_list,
                 const uint8_t chat_id[_Nonnull CHAT_ID_SIZE]);

int gca_get_announces(const GC_Announces_List *_Nonnull gc_announces_list,
                      GC_Announce *_Nonnull TOX_COUNTED_BY(max_nodes) gc_announces, uint8_t max_nodes,
                      const uint8_t chat_id[_Nonnull CHAT_ID_SIZE],
                      const uint8_t except_public_key[_Nonnull ENC_PUBLIC_KEY_SIZE]);

GC_Peer_Announce *_Nullable gca_add_announce(GC_Announces_List *_Nonnull gc_announces_list,
        const Memory *_Nonnull mem, const Mono_Time *_Nonnull mono_time,
        const GC_Public_Announce *_Nonnull public_announce);

GC_Peer_Announce *_Nullable gca_add_self_announce(GC_Announces_List *_Nonnull gc_announces_list,
        const Memory *_Nonnull mem, const Mono_Time *_Nonnull mono_time,
        const GC_Public_Announce *_Nonnull public_announce);

int gca_pack_announce(const Logger *_Nonnull log,
                      uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length,
                      const GC_Announce *_Nonnull announce);

uint16_t gca_pack_announces_list_size(uint16_t count);

int gca_pack_announces_list(const Logger *_Nonnull log,
                            uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length,
                            const GC_Announce *_Nonnull TOX_COUNTED_BY(announces_count) announces,
                            uint8_t announces_count, size_t *_Nullable processed);

int gca_unpack_announces_list(const Logger *_Nonnull log,
                              const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length,
                              GC_Announce *_Nonnull TOX_COUNTED_BY(max_count) announces, uint8_t max_count);

int gca_pack_public_announce(const Logger *_Nonnull log,
                             uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length,
                             const GC_Public_Announce *_Nonnull public_announce);

int gca_unpack_public_announce(const Logger *_Nonnull log,
                               const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length,
                               GC_Public_Announce *_Nonnull public_announce);

bool gca_is_valid_announce(const GC_Announce *_Nullable announce);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_GROUP_ANNOUNCE_H */

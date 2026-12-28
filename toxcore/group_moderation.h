/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2020 The TokTok team.
 * Copyright © 2015 Tox project.
 */

/**
 * An implementation of massive text only group chats.
 */

#ifndef C_TOXCORE_TOXCORE_GROUP_MODERATION_H
#define C_TOXCORE_TOXCORE_GROUP_MODERATION_H

#include <stdbool.h>
#include <stdint.h>

#include "DHT.h"
#include "attributes.h"
#include "crypto_core.h"
#include "logger.h"
#include "mem.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MOD_MODERATION_HASH_SIZE CRYPTO_SHA256_SIZE
#define MOD_LIST_ENTRY_SIZE SIG_PUBLIC_KEY_SIZE
#define MOD_SANCTION_HASH_SIZE CRYPTO_SHA256_SIZE

#define TIME_STAMP_SIZE sizeof(uint64_t)

/* The packed size of a Mod_Sanction_Creds */
#define MOD_SANCTIONS_CREDS_SIZE (sizeof(uint32_t) + MOD_SANCTION_HASH_SIZE + sizeof(uint16_t) +\
                                  SIG_PUBLIC_KEY_SIZE + SIGNATURE_SIZE)

/* The packed size of a Mod_Sanction */
#define MOD_SANCTION_PACKED_SIZE (SIG_PUBLIC_KEY_SIZE + TIME_STAMP_SIZE + 1U + ENC_PUBLIC_KEY_SIZE + SIGNATURE_SIZE)

/* The max size of a groupchat packet with 100 bytes reserved for header data */
#define MAX_PACKET_SIZE_NO_HEADERS 49900U

/* The maximum possible number of moderators that can be sent in a group packet sequence. */
#define MOD_MAX_NUM_MODERATORS_LIMIT (((MAX_PACKET_SIZE_NO_HEADERS) / (MOD_LIST_ENTRY_SIZE)))

/* The maximum number of moderators that we allow in a group: 100 */
#define MOD_MAX_NUM_MODERATORS       ((MOD_MAX_NUM_MODERATORS_LIMIT / 16U) + 3U)

/* The maximum number of sanctions that be sent in a group packet sequence. */
#define MOD_MAX_NUM_SANCTIONS_LIMIT  (((MAX_PACKET_SIZE_NO_HEADERS - (MOD_SANCTIONS_CREDS_SIZE)) / (MOD_SANCTION_PACKED_SIZE)))

/* The maximum number of sanctions that we allow in a group: 30 */
#define MOD_MAX_NUM_SANCTIONS        (MOD_MAX_NUM_SANCTIONS_LIMIT / 12U)

typedef enum Mod_Sanction_Type {
    SA_OBSERVER = 0x00,
    SA_INVALID  = 0x01,
} Mod_Sanction_Type;

typedef struct Mod_Sanction_Creds {
    uint32_t    version;
    uint8_t     hash[MOD_SANCTION_HASH_SIZE];
    uint16_t    checksum;
    uint8_t     sig_pk[SIG_PUBLIC_KEY_SIZE];
    uint8_t     sig[SIGNATURE_SIZE];
} Mod_Sanction_Creds;

typedef struct Mod_Sanction {
    uint8_t     setter_public_sig_key[SIG_PUBLIC_KEY_SIZE];
    uint64_t    time_set;
    uint8_t     type;
    uint8_t     target_public_enc_key[ENC_PUBLIC_KEY_SIZE];
    uint8_t     signature[SIGNATURE_SIZE];
} Mod_Sanction;

typedef struct Mod_List_Entry {
    uint8_t     public_sig_key[SIG_PUBLIC_KEY_SIZE];
} Mod_List_Entry;

typedef struct Moderation {
    Mod_Sanction *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(num_sanctions) sanctions;
    uint16_t    num_sanctions;

    Mod_Sanction_Creds sanctions_creds;

    Mod_List_Entry *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(num_mods) mods;
    uint16_t    num_mods;

    uint8_t     founder_public_sig_key[CRYPTO_PUBLIC_KEY_SIZE];
    uint8_t     self_public_sig_key[SIG_PUBLIC_KEY_SIZE];
    uint32_t    shared_state_version;
} Moderation;

uint16_t mod_list_packed_size(const Moderation *_Nonnull moderation);

int mod_list_unpack(Moderation *_Nonnull moderation,
                    const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length, uint16_t num_mods);

bool mod_list_pack(const Moderation *_Nonnull moderation,
                   uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length);

bool mod_list_make_hash(const Moderation *_Nonnull moderation, uint8_t hash[_Nonnull CRYPTO_SHA256_SIZE]);

void mod_list_get_data_hash(uint8_t hash[_Nonnull CRYPTO_SHA256_SIZE],
                            const uint8_t *_Nonnull TOX_COUNTED_BY(length) packed_mod_list, uint16_t length);

bool mod_list_remove_index(Moderation *_Nonnull moderation, uint16_t index);

bool mod_list_remove_entry(Moderation *_Nonnull moderation,
                           const uint8_t public_sig_key[_Nonnull SIG_PUBLIC_KEY_SIZE]);

bool mod_list_add_entry(Moderation *_Nonnull moderation,
                        const uint8_t mod_data[_Nonnull MOD_LIST_ENTRY_SIZE]);

bool mod_list_verify_sig_pk(const Moderation *_Nonnull moderation,
                            const uint8_t sig_pk[_Nonnull SIG_PUBLIC_KEY_SIZE]);

void mod_list_cleanup(Moderation *_Nonnull moderation);

uint16_t sanctions_list_packed_size(uint16_t num_sanctions);

int sanctions_list_pack(uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length,
                        const Mod_Sanction *_Nullable TOX_COUNTED_BY_OR_NULL(num_sanctions) sanctions,
                        uint16_t num_sanctions, const Mod_Sanction_Creds *_Nullable creds);

int sanctions_list_unpack(Mod_Sanction *_Nonnull TOX_COUNTED_BY(max_sanctions) sanctions,
                          Mod_Sanction_Creds *_Nonnull creds, uint16_t max_sanctions,
                          const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length,
                          uint16_t *_Nullable processed_data_len);

uint16_t sanctions_creds_pack(const Mod_Sanction_Creds *_Nonnull creds,
                              uint8_t data[_Nonnull MOD_SANCTIONS_CREDS_SIZE]);

uint16_t sanctions_creds_unpack(Mod_Sanction_Creds *_Nonnull creds,
                                const uint8_t data[_Nonnull MOD_SANCTIONS_CREDS_SIZE]);

bool sanctions_list_make_creds(Moderation *_Nonnull moderation,
                               const uint8_t self_secret_sig_key[_Nonnull SIG_SECRET_KEY_SIZE]);

bool sanctions_list_signed_by_mods(const Moderation *_Nonnull moderation);

bool sanctions_list_check_integrity(const Moderation *_Nonnull moderation, const Logger *_Nonnull log,
                                    const Mod_Sanction_Creds *_Nonnull creds,
                                    const Mod_Sanction *_Nullable TOX_COUNTED_BY_OR_NULL(num_sanctions) sanctions,
                                    uint16_t num_sanctions);

bool sanctions_list_add_entry(Moderation *_Nonnull moderation, const Logger *_Nonnull log,
                              const Mod_Sanction *_Nonnull sanction,
                              const Mod_Sanction_Creds *_Nullable creds);

bool sanctions_list_make_entry(Moderation *_Nonnull moderation, const Logger *_Nonnull log,
                               const uint8_t self_secret_sig_key[_Nonnull SIG_SECRET_KEY_SIZE],
                               const uint8_t public_key[_Nonnull ENC_PUBLIC_KEY_SIZE],
                               Mod_Sanction *_Nonnull sanction, uint8_t type);

bool sanctions_list_is_observer(const Moderation *_Nonnull moderation,
                                const uint8_t public_key[_Nonnull ENC_PUBLIC_KEY_SIZE]);

bool sanctions_list_entry_exists(const Moderation *_Nonnull moderation, const Mod_Sanction *_Nonnull sanction);

bool sanctions_list_remove_observer(Moderation *_Nonnull moderation, const Logger *_Nonnull log,
                                    const uint8_t self_secret_sig_key[_Nonnull SIG_SECRET_KEY_SIZE],
                                    const uint8_t public_key[_Nonnull ENC_PUBLIC_KEY_SIZE],
                                    const Mod_Sanction_Creds *_Nullable creds);

uint16_t sanctions_list_replace_sig(Moderation *_Nonnull moderation, const Logger *_Nonnull log,
                                    const uint8_t self_secret_sig_key[_Nonnull SIG_SECRET_KEY_SIZE],
                                    const uint8_t public_sig_key[_Nonnull SIG_PUBLIC_KEY_SIZE]);

void sanctions_list_cleanup(Moderation *_Nonnull moderation);

void moderation_cleanup(Moderation *TOX_EMPTIES _Nonnull moderation);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_GROUP_MODERATION_H */

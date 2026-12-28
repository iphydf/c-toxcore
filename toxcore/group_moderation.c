/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2020 The TokTok team.
 * Copyright © 2015 Tox project.
 */

/**
 * An implementation of massive text only group chats.
 */

#include "group_moderation.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include "DHT.h"
#include "attributes.h"
#include "ccompat.h"
#include "crypto_core.h"
#include "logger.h"
#include "mem.h"
#include "network.h"
#include "sort.h"
#include "util.h"

typedef struct Mod_Sort_Empty {
    uint8_t dummy;
} Mod_Sort_Empty;

typedef struct Sig_Bytes {
    uint8_t bytes[SIGNATURE_SIZE];
} Sig_Bytes;

typedef struct Sig_Pk_Bytes {
    uint8_t bytes[SIG_PUBLIC_KEY_SIZE];
} Sig_Pk_Bytes;

static bool sig_bytes_less(const Mod_Sort_Empty *_Nonnull ctx, const Sig_Bytes *_Nonnull a, const Sig_Bytes *_Nonnull b)
{
    (void)ctx;
    return memcmp(a->bytes, b->bytes, SIGNATURE_SIZE) < 0;
}

static bool sig_pk_bytes_less(const Mod_Sort_Empty *_Nonnull ctx, const Sig_Pk_Bytes *_Nonnull a, const Sig_Pk_Bytes *_Nonnull b)
{
    (void)ctx;
    return memcmp(a->bytes, b->bytes, SIG_PUBLIC_KEY_SIZE) < 0;
}

static bool mod_sanction_less(const Mod_Sort_Empty *_Nonnull ctx, const Mod_Sanction *_Nonnull a, const Mod_Sanction *_Nonnull b)
{
    (void)ctx;
    return memcmp(a->signature, b->signature, SIGNATURE_SIZE) < 0;
}

static bool mod_entry_less(const Mod_Sort_Empty *_Nonnull ctx, const Mod_List_Entry *_Nonnull a, const Mod_List_Entry *_Nonnull b)
{
    (void)ctx;
    return memcmp(a->public_sig_key, b->public_sig_key, SIG_PUBLIC_KEY_SIZE) < 0;
}

TOX_DEFINE_MERGE_SORT(sig_bytes, Sig_Bytes, Mod_Sort_Empty, sig_bytes_less)
TOX_DEFINE_MERGE_SORT(sig_pk_bytes, Sig_Pk_Bytes, Mod_Sort_Empty, sig_pk_bytes_less)
TOX_DEFINE_MERGE_SORT(mod_sanction, Mod_Sanction, Mod_Sort_Empty, mod_sanction_less)
TOX_DEFINE_MERGE_SORT(mod_entry, Mod_List_Entry, Mod_Sort_Empty, mod_entry_less)

static_assert(MOD_SANCTIONS_CREDS_SIZE <= MAX_PACKET_SIZE_NO_HEADERS,
              "MOD_SANCTIONS_CREDS_SIZE must be <= the maximum allowed payload size");
static_assert(MOD_MAX_NUM_SANCTIONS * MOD_SANCTION_PACKED_SIZE + MOD_SANCTIONS_CREDS_SIZE <= MAX_PACKET_SIZE_NO_HEADERS,
              "MOD_MAX_NUM_SANCTIONS must be able to fit inside the maximum allowed payload size");
static_assert(MOD_MAX_NUM_MODERATORS * MOD_LIST_ENTRY_SIZE <= MAX_PACKET_SIZE_NO_HEADERS,
              "MOD_MAX_NUM_MODERATORS must be able to fit insize the maximum allowed payload size");
static_assert(MOD_MAX_NUM_MODERATORS <= MOD_MAX_NUM_MODERATORS_LIMIT,
              "MOD_MAX_NUM_MODERATORS must be <= MOD_MAX_NUM_MODERATORS_LIMIT");
static_assert(MOD_MAX_NUM_SANCTIONS <= MOD_MAX_NUM_SANCTIONS_LIMIT,
              "MOD_MAX_NUM_SANCTIONS must be <= MOD_MAX_NUM_SANCTIONS_LIMIT");

uint16_t mod_list_packed_size(const Moderation *moderation)
{
    return (uint16_t)(moderation->num_mods * MOD_LIST_ENTRY_SIZE);
}

int mod_list_unpack(Moderation *moderation,
                    const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length, uint16_t num_mods)
{
    if (num_mods > MOD_MAX_NUM_MODERATORS) {
        return -1;
    }

    if ((uint32_t)length != (uint32_t)num_mods * MOD_LIST_ENTRY_SIZE) {
        return -1;
    }

    mod_list_cleanup(moderation);

    if (num_mods == 0) {
        return 0;
    }

    Mod_List_Entry *tmp_list = (Mod_List_Entry *)calloc(num_mods, sizeof(Mod_List_Entry));

    if (tmp_list == nullptr) {
        return -1;
    }

    for (uint16_t i = 0; i < num_mods; ++i) {
        memcpy(tmp_list[i].public_sig_key, &data[(uint32_t)i * MOD_LIST_ENTRY_SIZE], MOD_LIST_ENTRY_SIZE);
    }

    const Mod_Sort_Empty empty = {0};
    mod_entry_merge_sort(tmp_list, num_mods, &empty);

    Mod_List_Entry *old = TOX_TAKE(moderation->mods);
    TOX_SET(moderation->mods, moderation->num_mods, tmp_list, num_mods);
    free(old);

    return (int)((uint32_t)num_mods * MOD_LIST_ENTRY_SIZE);
}

bool mod_list_pack(const Moderation *moderation, uint8_t *TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (length < mod_list_packed_size(moderation)) {
        return false;
    }

    if (moderation->num_mods == 0) {
        return true;
    }

    if (moderation->mods == nullptr) {
        return false;
    }

    for (uint16_t i = 0; i < moderation->num_mods; ++i) {
        memcpy(&data[(uint32_t)i * MOD_LIST_ENTRY_SIZE], moderation->mods[i].public_sig_key, MOD_LIST_ENTRY_SIZE);
    }

    return true;
}

void mod_list_get_data_hash(uint8_t hash[CRYPTO_SHA256_SIZE],
                            const uint8_t *TOX_COUNTED_BY(length) packed_mod_list, uint16_t length)
{
    crypto_sha256(hash, packed_mod_list, length);
}

bool mod_list_make_hash(const Moderation *moderation, uint8_t hash[CRYPTO_SHA256_SIZE])
{
    if (moderation->num_mods == 0 || moderation->mods == nullptr) {
        memzero(hash, MOD_MODERATION_HASH_SIZE);
        return true;
    }

    const uint16_t n = moderation->num_mods;
    if (n > MOD_MAX_NUM_MODERATORS) {
        return false;
    }

    Sig_Pk_Bytes pks[MOD_MAX_NUM_MODERATORS] = {0};
    for (uint16_t i = 0; i < n; ++i) {
        memcpy(pks[i].bytes, moderation->mods[i].public_sig_key, SIG_PUBLIC_KEY_SIZE);
    }

    const Mod_Sort_Empty empty = {0};
    sig_pk_bytes_merge_sort(pks, n, &empty);

    uint8_t data[MOD_MAX_NUM_MODERATORS * SIG_PUBLIC_KEY_SIZE] = {0};
    for (uint16_t i = 0; i < n; ++i) {
        memcpy(&data[(uint32_t)i * SIG_PUBLIC_KEY_SIZE], pks[i].bytes, SIG_PUBLIC_KEY_SIZE);
    }

    mod_list_get_data_hash(hash, data, (uint16_t)((uint32_t)n * SIG_PUBLIC_KEY_SIZE));
    return true;
}

static int mod_list_index_of_sig_pk(const Moderation *_Nonnull moderation,
                                    const uint8_t public_sig_key[_Nonnull SIG_PUBLIC_KEY_SIZE])
{
    if (moderation->mods == nullptr) {
        return -1;
    }

    for (uint16_t i = 0; i < moderation->num_mods; ++i) {
        if (memcmp(moderation->mods[i].public_sig_key, public_sig_key, SIG_PUBLIC_KEY_SIZE) == 0) {
            return (int)i;
        }
    }

    return -1;
}

bool mod_list_verify_sig_pk(const Moderation *moderation, const uint8_t sig_pk[SIG_PUBLIC_KEY_SIZE])
{
    if (memcmp(moderation->founder_public_sig_key, sig_pk, SIG_PUBLIC_KEY_SIZE) == 0) {
        return true;
    }

    if (moderation->mods == nullptr) {
        return false;
    }

    for (uint16_t i = 0; i < moderation->num_mods; ++i) {
        if (memcmp(moderation->mods[i].public_sig_key, sig_pk, SIG_PUBLIC_KEY_SIZE) == 0) {
            return true;
        }
    }

    return false;
}

bool mod_list_remove_index(Moderation *moderation, uint16_t index)
{
    if (index >= moderation->num_mods || moderation->mods == nullptr) {
        return false;
    }

    const uint16_t new_num = (uint16_t)(moderation->num_mods - 1U);

    if (new_num == 0) {
        mod_list_cleanup(moderation);
        return true;
    }

    Mod_List_Entry *tmp_list = (Mod_List_Entry *)calloc(new_num, sizeof(Mod_List_Entry));
    if (tmp_list == nullptr) {
        return false;
    }

    uint16_t out = 0;
    for (uint16_t i = 0; i < moderation->num_mods; ++i) {
        if (i != index && out < new_num) {
            tmp_list[out] = moderation->mods[i];
            ++out;
        }
    }

    const Mod_Sort_Empty empty = {0};
    mod_entry_merge_sort(tmp_list, new_num, &empty);

    Mod_List_Entry *old = TOX_TAKE(moderation->mods);
    TOX_SET(moderation->mods, moderation->num_mods, tmp_list, new_num);
    free(old);
    return true;
}

bool mod_list_remove_entry(Moderation *moderation, const uint8_t public_sig_key[SIG_PUBLIC_KEY_SIZE])
{
    if (moderation->num_mods == 0) {
        return false;
    }

    const int idx = mod_list_index_of_sig_pk(moderation, public_sig_key);

    if (idx < 0 || idx > UINT16_MAX) {
        return false;
    }

    return mod_list_remove_index(moderation, (uint16_t)idx);
}

bool mod_list_add_entry(Moderation *moderation, const uint8_t mod_data[MOD_LIST_ENTRY_SIZE])
{
    if (moderation->num_mods >= MOD_MAX_NUM_MODERATORS) {
        return false;
    }

    const uint16_t new_num = (uint16_t)(moderation->num_mods + 1U);
    Mod_List_Entry *tmp_list = (Mod_List_Entry *)calloc(new_num, sizeof(Mod_List_Entry));

    if (tmp_list == nullptr) {
        return false;
    }

    if (moderation->mods != nullptr) {
        for (uint16_t i = 0; i < moderation->num_mods; ++i) {
            tmp_list[i] = moderation->mods[i];
        }
    }

    memcpy(tmp_list[moderation->num_mods].public_sig_key, mod_data, MOD_LIST_ENTRY_SIZE);

    const Mod_Sort_Empty empty = {0};
    mod_entry_merge_sort(tmp_list, new_num, &empty);

    Mod_List_Entry *old = TOX_TAKE(moderation->mods);
    TOX_SET(moderation->mods, moderation->num_mods, tmp_list, new_num);
    free(old);
    return true;
}

void mod_list_cleanup(Moderation *moderation)
{
    Mod_List_Entry *old = TOX_TAKE(moderation->mods);
    TOX_SET(moderation->mods, moderation->num_mods, nullptr, 0);
    free(old);
}

uint16_t sanctions_creds_pack(const Mod_Sanction_Creds *creds, uint8_t data[MOD_SANCTIONS_CREDS_SIZE])
{
    uint16_t packed_len = 0;

    net_pack_u32(&data[packed_len], creds->version);
    packed_len += sizeof(uint32_t);
    memcpy(&data[packed_len], creds->hash, MOD_SANCTION_HASH_SIZE);
    packed_len += MOD_SANCTION_HASH_SIZE;
    net_pack_u16(&data[packed_len], creds->checksum);
    packed_len += sizeof(uint16_t);
    memcpy(&data[packed_len], creds->sig_pk, SIG_PUBLIC_KEY_SIZE);
    packed_len += SIG_PUBLIC_KEY_SIZE;
    memcpy(&data[packed_len], creds->sig, SIGNATURE_SIZE);
    packed_len += SIGNATURE_SIZE;

    return packed_len;
}

uint16_t sanctions_list_packed_size(uint16_t num_sanctions)
{
    return (uint16_t)(MOD_SANCTION_PACKED_SIZE * num_sanctions);
}

int sanctions_list_pack(uint8_t *TOX_COUNTED_BY(length) data, uint16_t length,
                        const Mod_Sanction *TOX_COUNTED_BY_OR_NULL(num_sanctions) sanctions,
                        uint16_t num_sanctions, const Mod_Sanction_Creds *creds)
{
    uint16_t packed_len = 0;

    if (num_sanctions > 0) {
        if (sanctions == nullptr) {
            return -1;
        }

        for (uint16_t i = 0; i < num_sanctions; ++i) {
            if ((uint32_t)packed_len + 1U + SIG_PUBLIC_KEY_SIZE + TIME_STAMP_SIZE > length) {
                return -1;
            }

            data[packed_len] = sanctions[i].type;
            packed_len += 1U;
            memcpy(&data[packed_len], sanctions[i].setter_public_sig_key, SIG_PUBLIC_KEY_SIZE);
            packed_len += SIG_PUBLIC_KEY_SIZE;
            net_pack_u64(&data[packed_len], sanctions[i].time_set);
            packed_len += TIME_STAMP_SIZE;

            const uint8_t sanctions_type = sanctions[i].type;

            if (sanctions_type == SA_OBSERVER) {
                if ((uint32_t)packed_len + ENC_PUBLIC_KEY_SIZE > length) {
                    return -1;
                }

                memcpy(&data[packed_len], sanctions[i].target_public_enc_key, ENC_PUBLIC_KEY_SIZE);
                packed_len += ENC_PUBLIC_KEY_SIZE;
            } else {
                return -1;
            }

            if ((uint32_t)packed_len + SIGNATURE_SIZE > length) {
                return -1;
            }

            memcpy(&data[packed_len], sanctions[i].signature, SIGNATURE_SIZE);
            packed_len += SIGNATURE_SIZE;
        }
    }

    if (creds == nullptr) {
        return (int)packed_len;
    }

    if (length < packed_len || (uint32_t)(length - packed_len) < MOD_SANCTIONS_CREDS_SIZE) {
        return -1;
    }

    const uint16_t cred_len = sanctions_creds_pack(creds, &data[packed_len]);

    if (cred_len != MOD_SANCTIONS_CREDS_SIZE) {
        return -1;
    }

    return (int)((uint32_t)packed_len + cred_len);
}

uint16_t sanctions_creds_unpack(Mod_Sanction_Creds *creds, const uint8_t data[MOD_SANCTIONS_CREDS_SIZE])
{
    uint16_t len_processed = 0;

    net_unpack_u32(&data[len_processed], &creds->version);
    len_processed += sizeof(uint32_t);
    memcpy(creds->hash, &data[len_processed], MOD_SANCTION_HASH_SIZE);
    len_processed += MOD_SANCTION_HASH_SIZE;
    net_unpack_u16(&data[len_processed], &creds->checksum);
    len_processed += sizeof(uint16_t);
    memcpy(creds->sig_pk, &data[len_processed], SIG_PUBLIC_KEY_SIZE);
    len_processed += SIG_PUBLIC_KEY_SIZE;
    memcpy(creds->sig, &data[len_processed], SIGNATURE_SIZE);
    len_processed += SIGNATURE_SIZE;

    return len_processed;
}

int sanctions_list_unpack(Mod_Sanction *TOX_COUNTED_BY(max_sanctions) sanctions,
                          Mod_Sanction_Creds *creds, uint16_t max_sanctions,
                          const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length,
                          uint16_t *processed_data_len)
{
    uint16_t num = 0;
    uint16_t len_processed = 0;

    while (num < max_sanctions && num < MOD_MAX_NUM_SANCTIONS && len_processed < length) {
        if ((uint32_t)len_processed + 1U + SIG_PUBLIC_KEY_SIZE + TIME_STAMP_SIZE > length) {
            return -1;
        }

        sanctions[num].type = data[len_processed];
        len_processed += 1U;
        memcpy(sanctions[num].setter_public_sig_key, &data[len_processed], SIG_PUBLIC_KEY_SIZE);
        len_processed += SIG_PUBLIC_KEY_SIZE;
        net_unpack_u64(&data[len_processed], &sanctions[num].time_set);
        len_processed += TIME_STAMP_SIZE;

        if (sanctions[num].type == SA_OBSERVER) {
            if ((uint32_t)len_processed + ENC_PUBLIC_KEY_SIZE > length) {
                return -1;
            }

            memcpy(sanctions[num].target_public_enc_key, &data[len_processed], ENC_PUBLIC_KEY_SIZE);
            len_processed += ENC_PUBLIC_KEY_SIZE;
        } else {
            return -1;
        }

        if ((uint32_t)len_processed + SIGNATURE_SIZE > length) {
            return -1;
        }

        memcpy(sanctions[num].signature, &data[len_processed], SIGNATURE_SIZE);
        len_processed += SIGNATURE_SIZE;

        ++num;
    }

    if (length < len_processed || (uint32_t)(length - len_processed) < MOD_SANCTIONS_CREDS_SIZE) {
        return -1;
    }

    const uint16_t creds_len = sanctions_creds_unpack(creds, &data[len_processed]);

    if (creds_len != MOD_SANCTIONS_CREDS_SIZE) {
        return -1;
    }

    if (processed_data_len != nullptr) {
        *processed_data_len = (uint16_t)(len_processed + creds_len);
    }

    return (int)num;
}

static bool sanctions_list_make_hash(const Mod_Sanction *_Nullable TOX_COUNTED_BY_OR_NULL(num_sanctions) sanctions,
                                     uint32_t new_version, uint16_t num_sanctions, bool sort,
                                     uint8_t hash[_Nonnull CRYPTO_SHA256_SIZE])
{
    if (num_sanctions == 0 || sanctions == nullptr) {
        memzero(hash, MOD_SANCTION_HASH_SIZE);
        return true;
    }

    if (num_sanctions > MOD_MAX_NUM_SANCTIONS) {
        return false;
    }

    Sig_Bytes sigs[MOD_MAX_NUM_SANCTIONS] = {0};
    for (uint16_t i = 0; i < num_sanctions; ++i) {
        memcpy(sigs[i].bytes, sanctions[i].signature, SIGNATURE_SIZE);
    }

    if (sort) {
        const Mod_Sort_Empty empty = {0};
        sig_bytes_merge_sort(sigs, num_sanctions, &empty);
    }

    const size_t sig_data_size = (size_t)num_sanctions * SIGNATURE_SIZE;
    const size_t data_buf_size = sig_data_size + sizeof(uint32_t);
    uint8_t data[MOD_MAX_NUM_SANCTIONS * SIGNATURE_SIZE + sizeof(uint32_t)] = {0};

    for (uint16_t i = 0; i < num_sanctions; ++i) {
        memcpy(&data[(size_t)i * SIGNATURE_SIZE], sigs[i].bytes, SIGNATURE_SIZE);
    }

    memcpy(&data[sig_data_size], &new_version, sizeof(uint32_t));
    crypto_sha256(hash, data, data_buf_size);

    return true;
}

static bool sanctions_list_validate_entry(const Moderation *_Nonnull moderation, const Mod_Sanction *_Nonnull sanction)
{
    if (!mod_list_verify_sig_pk(moderation, sanction->setter_public_sig_key)) {
        return false;
    }

    if (sanction->type >= SA_INVALID) {
        return false;
    }

    if (sanction->time_set == 0) {
        return false;
    }

    Mod_Sanction one[1] = {*sanction};
    uint8_t packed_data[MOD_SANCTION_PACKED_SIZE] = {0};
    const int packed_len = sanctions_list_pack(packed_data, sizeof(packed_data), one, 1, nullptr);

    if (packed_len <= (int)SIGNATURE_SIZE || (uint32_t)packed_len > sizeof(packed_data)) {
        return false;
    }

    return crypto_signature_verify(sanction->signature, packed_data, (size_t)packed_len - SIGNATURE_SIZE,
                                   sanction->setter_public_sig_key);
}

static uint16_t sanctions_creds_get_checksum(const Mod_Sanction_Creds *_Nonnull creds)
{
    return data_checksum(creds->hash, sizeof(creds->hash));
}

static void sanctions_creds_set_checksum(Mod_Sanction_Creds *_Nonnull creds)
{
    creds->checksum = sanctions_creds_get_checksum(creds);
}

bool sanctions_list_make_creds(Moderation *moderation,
                               const uint8_t self_secret_sig_key[SIG_SECRET_KEY_SIZE])
{
    const Mod_Sanction_Creds old_creds = moderation->sanctions_creds;

    ++moderation->sanctions_creds.version;
    memcpy(moderation->sanctions_creds.sig_pk, moderation->self_public_sig_key, SIG_PUBLIC_KEY_SIZE);

    uint8_t hash[MOD_SANCTION_HASH_SIZE] = {0};

    if (!sanctions_list_make_hash(moderation->sanctions, moderation->sanctions_creds.version,
                                  moderation->num_sanctions, true, hash)) {
        moderation->sanctions_creds = old_creds;
        return false;
    }

    memcpy(moderation->sanctions_creds.hash, hash, MOD_SANCTION_HASH_SIZE);
    sanctions_creds_set_checksum(&moderation->sanctions_creds);

    if (!crypto_signature_create(moderation->sanctions_creds.sig, moderation->sanctions_creds.hash,
                                 MOD_SANCTION_HASH_SIZE, self_secret_sig_key)) {
        moderation->sanctions_creds = old_creds;
        return false;
    }

    return true;
}

static bool sanctions_creds_validate(const Moderation *_Nonnull moderation, const Logger *_Nonnull log,
                                     const Mod_Sanction *_Nullable TOX_COUNTED_BY_OR_NULL(num_sanctions) sanctions,
                                     const Mod_Sanction_Creds *_Nonnull creds, uint16_t num_sanctions)
{
    if (!mod_list_verify_sig_pk(moderation, creds->sig_pk)) {
        LOGGER_WARNING(log, "Invalid credentials signature pk");
        return false;
    }

    uint8_t hash[MOD_SANCTION_HASH_SIZE] = {0};

    if (!sanctions_list_make_hash(sanctions, creds->version, num_sanctions, true, hash)) {
        return false;
    }

    if (memcmp(hash, creds->hash, MOD_SANCTION_HASH_SIZE) != 0) {
        if (!sanctions_list_make_hash(sanctions, creds->version, num_sanctions, false, hash)) {
            return false;
        }

        if (memcmp(hash, creds->hash, MOD_SANCTION_HASH_SIZE) != 0) {
            LOGGER_WARNING(log, "Invalid credentials hash");
            return false;
        }
    }

    if (creds->checksum != sanctions_creds_get_checksum(creds)) {
        LOGGER_WARNING(log, "Invalid credentials checksum");
        return false;
    }

    if (moderation->shared_state_version > 0 && sanctions_list_signed_by_mods(moderation)) {
        if ((creds->version < moderation->sanctions_creds.version)
                && !(creds->version == 0 && moderation->sanctions_creds.version == UINT32_MAX)) {
            LOGGER_WARNING(log, "Invalid version");
            return false;
        }
    }

    if (!crypto_signature_verify(creds->sig, hash, MOD_SANCTION_HASH_SIZE, creds->sig_pk)) {
        LOGGER_WARNING(log, "Invalid signature");
        return false;
    }

    return true;
}

bool sanctions_list_signed_by_mods(const Moderation *moderation)
{
    if (moderation->sanctions != nullptr) {
        for (uint16_t i = 0; i < moderation->num_sanctions; ++i) {
            if (!mod_list_verify_sig_pk(moderation, moderation->sanctions[i].setter_public_sig_key)) {
                return false;
            }
        }
    }

    return mod_list_verify_sig_pk(moderation, moderation->sanctions_creds.sig_pk);
}

bool sanctions_list_check_integrity(const Moderation *moderation, const Logger *log,
                                    const Mod_Sanction_Creds *creds,
                                    const Mod_Sanction *TOX_COUNTED_BY_OR_NULL(num_sanctions) sanctions,
                                    uint16_t num_sanctions)
{
    if (num_sanctions > 0) {
        if (sanctions == nullptr) {
            return false;
        }

        for (uint16_t i = 0; i < num_sanctions; ++i) {
            if (!sanctions_list_validate_entry(moderation, &sanctions[i])) {
                LOGGER_WARNING(log, "Invalid entry");
                return false;
            }
        }
    }

    return sanctions_creds_validate(moderation, log, sanctions, creds, num_sanctions);
}

static bool sanctions_apply_new(Moderation *_Nonnull moderation, const Logger *_Nonnull log,
                                Mod_Sanction *TOX_OWNED _Nonnull TOX_COUNTED_BY(num_sanctions) new_sanctions,
                                const Mod_Sanction_Creds *_Nullable new_creds,
                                uint16_t num_sanctions)
{
    if (new_creds != nullptr) {
        if (!sanctions_creds_validate(moderation, log, new_sanctions, new_creds, num_sanctions)) {
            LOGGER_WARNING(log, "Failed to validate credentials");
            free(new_sanctions);
            return false;
        }

        moderation->sanctions_creds = *new_creds;
    }

    const Mod_Sort_Empty empty = {0};
    mod_sanction_merge_sort(new_sanctions, num_sanctions, &empty);

    Mod_Sanction *old = TOX_TAKE(moderation->sanctions);
    TOX_SET(moderation->sanctions, moderation->num_sanctions, new_sanctions, num_sanctions);
    free(old);

    return true;
}

static bool sanctions_list_remove_index(Moderation *_Nonnull moderation, const Logger *_Nonnull log,
                                        uint16_t index, const Mod_Sanction_Creds *_Nullable creds)
{
    if (index >= moderation->num_sanctions || moderation->sanctions == nullptr) {
        return false;
    }

    const uint16_t new_num = (uint16_t)(moderation->num_sanctions - 1U);

    if (new_num == 0) {
        if (creds != nullptr) {
            if (!sanctions_creds_validate(moderation, log, nullptr, creds, 0)) {
                return false;
            }

            moderation->sanctions_creds = *creds;
        }

        sanctions_list_cleanup(moderation);
        return true;
    }

    Mod_Sanction *new_list = (Mod_Sanction *)calloc(new_num, sizeof(Mod_Sanction));

    if (new_list == nullptr) {
        return false;
    }

    uint16_t out = 0;
    for (uint16_t i = 0; i < moderation->num_sanctions; ++i) {
        if (i != index && out < new_num) {
            new_list[out] = moderation->sanctions[i];
            ++out;
        }
    }

    return sanctions_apply_new(moderation, log, new_list, creds, new_num);
}

bool sanctions_list_remove_observer(Moderation *moderation, const Logger *log,
                                    const uint8_t self_secret_sig_key[SIG_SECRET_KEY_SIZE],
                                    const uint8_t public_key[ENC_PUBLIC_KEY_SIZE],
                                    const Mod_Sanction_Creds *creds)
{
    if (moderation->sanctions == nullptr) {
        return false;
    }

    for (uint16_t i = 0; i < moderation->num_sanctions; ++i) {
        const Mod_Sanction curr_sanction = moderation->sanctions[i];

        if (curr_sanction.type != SA_OBSERVER) {
            continue;
        }

        if (memcmp(public_key, curr_sanction.target_public_enc_key, ENC_PUBLIC_KEY_SIZE) == 0) {
            if (!sanctions_list_remove_index(moderation, log, i, creds)) {
                return false;
            }

            if (creds == nullptr) {
                return sanctions_list_make_creds(moderation, self_secret_sig_key);
            }

            return true;
        }
    }

    return false;
}

bool sanctions_list_is_observer(const Moderation *moderation, const uint8_t public_key[ENC_PUBLIC_KEY_SIZE])
{
    if (moderation->sanctions == nullptr) {
        return false;
    }

    for (uint16_t i = 0; i < moderation->num_sanctions; ++i) {
        const Mod_Sanction *curr_sanction = &moderation->sanctions[i];

        if (curr_sanction->type != SA_OBSERVER) {
            continue;
        }

        if (memcmp(curr_sanction->target_public_enc_key, public_key, ENC_PUBLIC_KEY_SIZE) == 0) {
            return true;
        }
    }

    return false;
}

bool sanctions_list_entry_exists(const Moderation *moderation, const Mod_Sanction *sanction)
{
    if (sanction->type == SA_OBSERVER) {
        return sanctions_list_is_observer(moderation, sanction->target_public_enc_key);
    }

    return false;
}

bool sanctions_list_add_entry(Moderation *moderation, const Logger *log,
                              const Mod_Sanction *sanction, const Mod_Sanction_Creds *creds)
{
    if (moderation->num_sanctions >= MOD_MAX_NUM_SANCTIONS) {
        LOGGER_WARNING(log, "num_sanctions %u exceeds maximum", (unsigned int)moderation->num_sanctions);
        return false;
    }

    if (!sanctions_list_validate_entry(moderation, sanction)) {
        LOGGER_ERROR(log, "Failed to validate sanction");
        return false;
    }

    if (sanctions_list_entry_exists(moderation, sanction)) {
        LOGGER_WARNING(log, "Attempted to add duplicate sanction");
        return false;
    }

    const uint16_t index = moderation->num_sanctions;
    const uint16_t new_num = (uint16_t)(index + 1U);
    Mod_Sanction *new_list = (Mod_Sanction *)calloc(new_num, sizeof(Mod_Sanction));

    if (new_list == nullptr) {
        return false;
    }

    if (moderation->sanctions != nullptr) {
        for (uint16_t i = 0; i < index; ++i) {
            new_list[i] = moderation->sanctions[i];
        }
    }

    new_list[index] = *sanction;

    return sanctions_apply_new(moderation, log, new_list, creds, new_num);
}

static bool sanctions_list_sign_entry(const Logger *_Nonnull log,
                                      const uint8_t self_secret_sig_key[_Nonnull SIG_SECRET_KEY_SIZE],
                                      Mod_Sanction *_Nonnull sanction)
{
    Mod_Sanction one[1] = {*sanction};
    uint8_t packed_data[MOD_SANCTION_PACKED_SIZE] = {0};
    const int packed_len = sanctions_list_pack(packed_data, sizeof(packed_data), one, 1, nullptr);

    if (packed_len <= (int)SIGNATURE_SIZE || (uint32_t)packed_len > sizeof(packed_data)) {
        LOGGER_ERROR(log, "Failed to pack sanctions list: %d", packed_len);
        return false;
    }

    return crypto_signature_create(sanction->signature, packed_data, (size_t)packed_len - SIGNATURE_SIZE,
                                   self_secret_sig_key);
}

bool sanctions_list_make_entry(Moderation *moderation, const Logger *log,
                               const uint8_t self_secret_sig_key[SIG_SECRET_KEY_SIZE],
                               const uint8_t public_key[ENC_PUBLIC_KEY_SIZE],
                               Mod_Sanction *sanction, uint8_t type)
{
    const Mod_Sanction zero = {0};
    *sanction = zero;

    if (type == SA_OBSERVER) {
        memcpy(sanction->target_public_enc_key, public_key, ENC_PUBLIC_KEY_SIZE);
    } else {
        LOGGER_ERROR(log, "Tried to create sanction with invalid type: %u", (unsigned int)type);
        return false;
    }

    memcpy(sanction->setter_public_sig_key, moderation->self_public_sig_key, SIG_PUBLIC_KEY_SIZE);
    sanction->time_set = 1;
    sanction->type = type;

    if (!sanctions_list_sign_entry(log, self_secret_sig_key, sanction)) {
        LOGGER_ERROR(log, "Failed to sign sanction");
        return false;
    }

    if (!sanctions_list_add_entry(moderation, log, sanction, nullptr)) {
        return false;
    }

    if (!sanctions_list_make_creds(moderation, self_secret_sig_key)) {
        LOGGER_ERROR(log, "Failed to make credentials for new sanction");
        return false;
    }

    return true;
}

uint16_t sanctions_list_replace_sig(Moderation *moderation, const Logger *log,
                                    const uint8_t self_secret_sig_key[SIG_SECRET_KEY_SIZE],
                                    const uint8_t public_sig_key[SIG_PUBLIC_KEY_SIZE])
{
    if (moderation->sanctions == nullptr) {
        return 0;
    }

    uint16_t count = 0;

    for (uint16_t i = 0; i < moderation->num_sanctions; ++i) {
        if (memcmp(moderation->sanctions[i].setter_public_sig_key, public_sig_key, SIG_PUBLIC_KEY_SIZE) != 0) {
            continue;
        }

        memcpy(moderation->sanctions[i].setter_public_sig_key, moderation->self_public_sig_key, SIG_PUBLIC_KEY_SIZE);

        if (!sanctions_list_sign_entry(log, self_secret_sig_key, &moderation->sanctions[i])) {
            LOGGER_ERROR(log, "Failed to sign sanction");
            continue;
        }

        ++count;
    }

    if (count > 0) {
        if (!sanctions_list_make_creds(moderation, self_secret_sig_key)) {
            return 0;
        }
    }

    return count;
}

void sanctions_list_cleanup(Moderation *moderation)
{
    Mod_Sanction *old = TOX_TAKE(moderation->sanctions);
    TOX_SET(moderation->sanctions, moderation->num_sanctions, nullptr, 0);
    free(old);
}

void moderation_cleanup(Moderation *TOX_EMPTIES moderation)
{
    Mod_Sanction *old_s = TOX_TAKE(moderation->sanctions);
    TOX_SET(moderation->sanctions, moderation->num_sanctions, nullptr, 0);
    free(old_s);

    Mod_List_Entry *old_m = TOX_TAKE(moderation->mods);
    TOX_SET(moderation->mods, moderation->num_mods, nullptr, 0);
    free(old_m);
}

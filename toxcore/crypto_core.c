/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013 Tox project.
 */

#include "crypto_core.h"

#include <assert.h>
#include <string.h>

#include <sodium.h>

#include "attributes.h"
#include "ccompat.h"
#include "mem.h"
#include "rng.h"
#include "util.h"

static_assert(CRYPTO_PUBLIC_KEY_SIZE == crypto_box_PUBLICKEYBYTES,
              "CRYPTO_PUBLIC_KEY_SIZE should be equal to crypto_box_PUBLICKEYBYTES");
static_assert(CRYPTO_SECRET_KEY_SIZE == crypto_box_SECRETKEYBYTES,
              "CRYPTO_SECRET_KEY_SIZE should be equal to crypto_box_SECRETKEYBYTES");
static_assert(CRYPTO_SHARED_KEY_SIZE == crypto_box_BEFORENMBYTES,
              "CRYPTO_SHARED_KEY_SIZE should be equal to crypto_box_BEFORENMBYTES");
static_assert(CRYPTO_SYMMETRIC_KEY_SIZE == crypto_box_BEFORENMBYTES,
              "CRYPTO_SYMMETRIC_KEY_SIZE should be equal to crypto_box_BEFORENMBYTES");
static_assert(CRYPTO_MAC_SIZE == crypto_box_MACBYTES,
              "CRYPTO_MAC_SIZE should be equal to crypto_box_MACBYTES");
static_assert(CRYPTO_NONCE_SIZE == crypto_box_NONCEBYTES,
              "CRYPTO_NONCE_SIZE should be equal to crypto_box_NONCEBYTES");
static_assert(CRYPTO_NOISE_NONCE_SIZE == crypto_stream_chacha20_ietf_NONCEBYTES,
              "CRYPTO_NOISE_NONCE_SIZE should be equal to crypto_stream_chacha20_ietf_NONCEBYTES");
static_assert(CRYPTO_HMAC_SIZE == crypto_auth_BYTES,
              "CRYPTO_HMAC_SIZE should be equal to crypto_auth_BYTES");
static_assert(CRYPTO_HMAC_KEY_SIZE == crypto_auth_KEYBYTES,
              "CRYPTO_HMAC_KEY_SIZE should be equal to crypto_auth_KEYBYTES");
static_assert(CRYPTO_SHA256_SIZE == crypto_hash_sha256_BYTES,
              "CRYPTO_SHA256_SIZE should be equal to crypto_hash_sha256_BYTES");
static_assert(CRYPTO_SHA512_SIZE == crypto_hash_sha512_BYTES,
              "CRYPTO_SHA512_SIZE should be equal to crypto_hash_sha512_BYTES");
static_assert(CRYPTO_PUBLIC_KEY_SIZE == 32,
              "CRYPTO_PUBLIC_KEY_SIZE is required to be 32 bytes for pk_equal to work");

static_assert(CRYPTO_SIGNATURE_SIZE == crypto_sign_BYTES,
              "CRYPTO_SIGNATURE_SIZE should be equal to crypto_sign_BYTES");
static_assert(CRYPTO_SIGN_PUBLIC_KEY_SIZE == crypto_sign_PUBLICKEYBYTES,
              "CRYPTO_SIGN_PUBLIC_KEY_SIZE should be equal to crypto_sign_PUBLICKEYBYTES");
static_assert(EXT_KEY_SEED_SIZE == crypto_sign_SEEDBYTES,
              "EXT_KEY_SEED_SIZE should be equal to crypto_sign_SEEDBYTES");
static_assert(CRYPTO_SIGN_SECRET_KEY_SIZE == crypto_sign_SECRETKEYBYTES,
              "CRYPTO_SIGN_SECRET_KEY_SIZE should be equal to crypto_sign_SECRETKEYBYTES");


static_assert(CRYPTO_MAC_SIZE == crypto_aead_chacha20poly1305_IETF_ABYTES,
              "CRYPTO_MAC_SIZE should be equal to crypto_aead_chacha20poly1305_IETF_ABYTES");
static_assert(CRYPTO_MAC_SIZE == crypto_aead_xchacha20poly1305_ietf_ABYTES,
              "CRYPTO_MAC_SIZE should be equal to crypto_aead_xchacha20poly1305_ietf_ABYTES");
static_assert(CRYPTO_SHARED_KEY_SIZE == CRYPTO_SYMMETRIC_KEY_SIZE,
              "CRYPTO_SHARED_KEY_SIZE should be equal to CRYPTO_SYMMETRIC_KEY_SIZE");

bool create_extended_keypair(Extended_Public_Key *pk, Extended_Secret_Key *sk, const Random *rng)
{
    uint8_t seed[EXT_KEY_SEED_SIZE];
    random_bytes(rng, seed, EXT_KEY_SEED_SIZE);
    const bool ok = create_extended_keypair_from_seed(pk, sk, seed);
    crypto_memzero(seed, EXT_KEY_SEED_SIZE);
    return ok;
}

bool create_extended_keypair_from_seed(Extended_Public_Key *pk, Extended_Secret_Key *sk, const uint8_t seed[EXT_KEY_SEED_SIZE])
{
    /* create signature key pair */
    crypto_sign_seed_keypair(pk->sig, sk->sig, seed);

    /* convert public signature key to public encryption key */
    const int res1 = crypto_sign_ed25519_pk_to_curve25519(pk->enc, pk->sig);

    /* convert secret signature key to secret encryption key */
    const int res2 = crypto_sign_ed25519_sk_to_curve25519(sk->enc, sk->sig);

    return res1 == 0 && res2 == 0;
}

void extended_secret_key_seed(const Extended_Secret_Key *sk, uint8_t seed[EXT_KEY_SEED_SIZE])
{
    crypto_sign_ed25519_sk_to_seed(seed, sk->sig);
}

const uint8_t *TOX_COUNTED_BY(ENC_PUBLIC_KEY_SIZE) get_enc_key(const Extended_Public_Key *key)
{
    return key->enc;
}

const uint8_t *TOX_COUNTED_BY(SIG_PUBLIC_KEY_SIZE) get_sig_pk(const Extended_Public_Key *key)
{
    return key->sig;
}

void set_sig_pk(Extended_Public_Key *key, const uint8_t sig_pk[SIG_PUBLIC_KEY_SIZE])
{
    memcpy(key->sig, sig_pk, SIG_PUBLIC_KEY_SIZE);
}

bool validate_sig_pk(const uint8_t enc_pk[ENC_PUBLIC_KEY_SIZE], const uint8_t sig_pk[SIG_PUBLIC_KEY_SIZE])
{
    uint8_t expected_enc_pk[ENC_PUBLIC_KEY_SIZE];

    if (crypto_sign_ed25519_pk_to_curve25519(expected_enc_pk, sig_pk) != 0) {
        return false;
    }

    return memcmp(expected_enc_pk, enc_pk, ENC_PUBLIC_KEY_SIZE) == 0;
}

const uint8_t *TOX_COUNTED_BY(SIG_SECRET_KEY_SIZE) get_sig_sk(const Extended_Secret_Key *key)
{
    return key->sig;
}

const uint8_t *TOX_COUNTED_BY(CHAT_ID_SIZE) get_chat_id(const Extended_Public_Key *key)
{
    return key->sig;
}

void crypto_memzero(void *TOX_SIZED_BY(length) data, size_t length)
{
#if defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)
    memset(data, 0, length);
#else
    sodium_memzero(data, length);
#endif /* FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION */
}

bool pk_equal(const uint8_t pk1[CRYPTO_PUBLIC_KEY_SIZE], const uint8_t pk2[CRYPTO_PUBLIC_KEY_SIZE])
{
    return memcmp(pk1, pk2, CRYPTO_PUBLIC_KEY_SIZE) == 0;
}

void pk_copy(uint8_t dest[CRYPTO_PUBLIC_KEY_SIZE], const uint8_t src[CRYPTO_PUBLIC_KEY_SIZE])
{
    memcpy(dest, src, CRYPTO_PUBLIC_KEY_SIZE);
}

bool crypto_sha512_eq(const uint8_t cksum1[CRYPTO_SHA512_SIZE], const uint8_t cksum2[CRYPTO_SHA512_SIZE])
{
#if defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)
    // Hope that this is better for the fuzzer
    return memcmp(cksum1, cksum2, CRYPTO_SHA512_SIZE) == 0;
#else
    return crypto_verify_64(cksum1, cksum2) == 0;
#endif /* FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION */
}

bool crypto_sha256_eq(const uint8_t cksum1[CRYPTO_SHA256_SIZE], const uint8_t cksum2[CRYPTO_SHA256_SIZE])
{
    return memcmp(cksum1, cksum2, CRYPTO_SHA256_SIZE) == 0;
}

uint8_t random_u08(const Random *rng)
{
    uint8_t randnum;
    random_bytes(rng, &randnum, 1);
    return randnum;
}

uint16_t random_u16(const Random *rng)
{
    uint8_t bytes[sizeof(uint16_t)];
    random_bytes(rng, bytes, sizeof(bytes));
    return (uint16_t)((bytes[0] << 8) | bytes[1]);
}

uint32_t random_u32(const Random *rng)
{
    const uint16_t high = random_u16(rng);
    const uint16_t low = random_u16(rng);
    return ((uint32_t)high << 16) | low;
}

uint64_t random_u64(const Random *rng)
{
    const uint32_t high = random_u32(rng);
    const uint32_t low = random_u32(rng);
    return ((uint64_t)high << 32) | low;
}

uint32_t random_range_u32(const Random *rng, uint32_t upper_bound)
{
    return rng_uniform(rng, upper_bound);
}

bool crypto_signature_create(uint8_t signature[CRYPTO_SIGNATURE_SIZE],
                             const uint8_t *TOX_COUNTED_BY(message_length) message, uint64_t message_length,
                             const uint8_t secret_key[SIG_SECRET_KEY_SIZE])
{
    return crypto_sign_detached(signature, nullptr, message, message_length, secret_key) == 0;
}

bool crypto_signature_verify(const uint8_t signature[CRYPTO_SIGNATURE_SIZE],
                             const uint8_t *TOX_COUNTED_BY(message_length) message, uint64_t message_length,
                             const uint8_t public_key[SIG_PUBLIC_KEY_SIZE])
{
    return crypto_sign_verify_detached(signature, message, message_length, public_key) == 0;
}

bool public_key_valid(const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE])
{
    /* Last bit of key is always zero. */
    return public_key[31] < 128;
}

int32_t encrypt_precompute(const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE],
                           const uint8_t secret_key[CRYPTO_SECRET_KEY_SIZE],
                           uint8_t shared_key[CRYPTO_SHARED_KEY_SIZE])
{
#ifdef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
    memcpy(shared_key, public_key, CRYPTO_SHARED_KEY_SIZE);
    return 0;
#else
    return crypto_box_beforenm(shared_key, public_key, secret_key);
#endif /* FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION */
}

int32_t encrypt_data_symmetric(const Memory *mem,
                               const uint8_t shared_key[CRYPTO_SHARED_KEY_SIZE],
                               const uint8_t nonce[CRYPTO_NONCE_SIZE],
                               const uint8_t *TOX_COUNTED_BY(length) plain, size_t length, uint8_t *TOX_COUNTED_BY(length + CRYPTO_MAC_SIZE) encrypted)
{
    if (length == 0 || length >= INT32_MAX - CRYPTO_MAC_SIZE || shared_key == nullptr || nonce == nullptr || plain == nullptr || encrypted == nullptr) {
        return -1;
    }

#ifdef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
    // Don't encrypt anything.
    memcpy(encrypted, plain, length);
    // Zero MAC to avoid uninitialized memory reads.
    memzero(encrypted + length, CRYPTO_MAC_SIZE);
#else
    if (crypto_box_easy_afternm(encrypted, plain, length, nonce, shared_key) != 0) {
        return -1;
    }
#endif /* FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION */
    return (int32_t)(length + CRYPTO_MAC_SIZE);
}

int32_t decrypt_data_symmetric(const Memory *mem,
                               const uint8_t shared_key[CRYPTO_SHARED_KEY_SIZE],
                               const uint8_t nonce[CRYPTO_NONCE_SIZE],
                               const uint8_t *TOX_COUNTED_BY(length) encrypted, size_t length, uint8_t *TOX_COUNTED_BY(length - CRYPTO_MAC_SIZE) plain)
{
    if (length <= CRYPTO_MAC_SIZE || length >= INT32_MAX || shared_key == nullptr || nonce == nullptr || encrypted == nullptr
            || plain == nullptr) {
        return -1;
    }

#ifdef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
    memcpy(plain, encrypted, length - CRYPTO_MAC_SIZE);  // Don't encrypt anything
#else
    if (crypto_box_open_easy_afternm(plain, encrypted, length, nonce, shared_key) != 0) {
        return -1;
    }
#endif /* FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION */
    return (int32_t)(length - CRYPTO_MAC_SIZE);
}

int32_t encrypt_data(const Memory *mem,
                     const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE],
                     const uint8_t secret_key[CRYPTO_SECRET_KEY_SIZE],
                     const uint8_t nonce[CRYPTO_NONCE_SIZE],
                     const uint8_t *TOX_COUNTED_BY(length) plain, size_t length, uint8_t *TOX_COUNTED_BY(length + CRYPTO_MAC_SIZE) encrypted)
{
    if (public_key == nullptr || secret_key == nullptr) {
        return -1;
    }

    uint8_t k[CRYPTO_SHARED_KEY_SIZE];
    if (encrypt_precompute(public_key, secret_key, k) != 0) {
        return -1;
    }
    const int ret = encrypt_data_symmetric(mem, k, nonce, plain, length, encrypted);
    crypto_memzero(k, sizeof(k));
    return ret;
}

int32_t decrypt_data(const Memory *mem,
                     const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE],
                     const uint8_t secret_key[CRYPTO_SECRET_KEY_SIZE],
                     const uint8_t nonce[CRYPTO_NONCE_SIZE],
                     const uint8_t *TOX_COUNTED_BY(length) encrypted, size_t length, uint8_t *TOX_COUNTED_BY(length - CRYPTO_MAC_SIZE) plain)
{
    if (public_key == nullptr || secret_key == nullptr) {
        return -1;
    }

    uint8_t k[CRYPTO_SHARED_KEY_SIZE];
    if (encrypt_precompute(public_key, secret_key, k) != 0) {
        return -1;
    }
    const int ret = decrypt_data_symmetric(mem, k, nonce, encrypted, length, plain);
    crypto_memzero(k, sizeof(k));
    return ret;
}

void increment_nonce(uint8_t nonce[CRYPTO_NONCE_SIZE])
{
    increment_nonce_number(nonce, 1);
}

void increment_nonce_number(uint8_t nonce[CRYPTO_NONCE_SIZE], uint32_t increment)
{
    /* NOTE don't use breaks inside this loop
     * In particular, make sure, as far as possible,
     * that loop bounds and their potential underflow or overflow
     * are independent of user-controlled input (you may have heard of the Heartbleed bug).
     */
    uint8_t num_as_nonce[CRYPTO_NONCE_SIZE] = {0};
    num_as_nonce[CRYPTO_NONCE_SIZE - 4] = increment >> 24;
    num_as_nonce[CRYPTO_NONCE_SIZE - 3] = increment >> 16;
    num_as_nonce[CRYPTO_NONCE_SIZE - 2] = increment >> 8;
    num_as_nonce[CRYPTO_NONCE_SIZE - 1] = increment;

    uint_fast16_t carry = 0U;

    for (uint32_t i = CRYPTO_NONCE_SIZE; i != 0; --i) {
        carry += (uint_fast16_t)nonce[i - 1] + (uint_fast16_t)num_as_nonce[i - 1];
        nonce[i - 1] = (uint8_t)carry;
        carry >>= 8;
    }
}

void random_nonce(const Random *rng, uint8_t nonce[CRYPTO_NONCE_SIZE])
{
    random_bytes(rng, nonce, CRYPTO_NONCE_SIZE);
}

void new_symmetric_key(const Random *rng, uint8_t key[CRYPTO_SYMMETRIC_KEY_SIZE])
{
    random_bytes(rng, key, CRYPTO_SYMMETRIC_KEY_SIZE);
}

int32_t crypto_new_keypair(const Random *rng,
                           uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE],
                           uint8_t secret_key[CRYPTO_SECRET_KEY_SIZE])
{
    random_bytes(rng, secret_key, CRYPTO_SECRET_KEY_SIZE);
    memzero(public_key, CRYPTO_PUBLIC_KEY_SIZE);  // Make MSAN happy
    crypto_derive_public_key(public_key, secret_key);
    return 0;
}

void crypto_derive_public_key(uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE],
                              const uint8_t secret_key[CRYPTO_SECRET_KEY_SIZE])
{
    crypto_scalarmult_curve25519_base(public_key, secret_key);
}

void new_hmac_key(const Random *rng, uint8_t key[CRYPTO_HMAC_KEY_SIZE])
{
    random_bytes(rng, key, CRYPTO_HMAC_KEY_SIZE);
}

void crypto_hmac(uint8_t auth[CRYPTO_HMAC_SIZE], const uint8_t key[CRYPTO_HMAC_KEY_SIZE],
                 const uint8_t *TOX_COUNTED_BY(length) data, size_t length)
{
#ifdef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
    memcpy(auth, key, 16);
    memcpy(auth + 16, data, length < 16 ? length : 16);
#else
    crypto_auth(auth, data, length, key);
#endif /* FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION */
}

bool crypto_hmac_verify(const uint8_t auth[CRYPTO_HMAC_SIZE], const uint8_t key[CRYPTO_HMAC_KEY_SIZE],
                        const uint8_t *TOX_COUNTED_BY(length) data, size_t length)
{
#ifdef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
    return memcmp(auth, key, 16) == 0 && memcmp(auth + 16, data, length < 16 ? length : 16) == 0;
#else
    return crypto_auth_verify(auth, data, length, key) == 0;
#endif /* FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION */
}

void crypto_sha256(uint8_t hash[CRYPTO_SHA256_SIZE], const uint8_t *TOX_COUNTED_BY_OR_NULL(length) data, size_t length)
{
#ifdef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
    memzero(hash, CRYPTO_SHA256_SIZE);

    if (data != nullptr) {
        memcpy(hash, data, length < CRYPTO_SHA256_SIZE ? length : CRYPTO_SHA256_SIZE);
    }
#else
    crypto_hash_sha256(hash, data, length);
#endif /* FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION */
}

void crypto_sha512(uint8_t hash[CRYPTO_SHA512_SIZE], const uint8_t *TOX_COUNTED_BY(length) data, size_t length)
{
#ifdef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
    memzero(hash, CRYPTO_SHA512_SIZE);
    memcpy(hash, data, length < CRYPTO_SHA512_SIZE ? length : CRYPTO_SHA512_SIZE);
#else
    crypto_hash_sha512(hash, data, length);
#endif /* FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION */
}

void random_bytes(const Random *rng, uint8_t *TOX_COUNTED_BY(length) bytes, size_t length)
{
    rng_bytes(rng, bytes, (uint32_t)length);
}

// Necessary functions for Noise, cf. https://noiseprotocol.org/noise.html (Revision 34)

int32_t encrypt_data_symmetric_aead(const uint8_t shared_key[CRYPTO_SHARED_KEY_SIZE], const uint8_t nonce[CRYPTO_NOISE_NONCE_SIZE],
                                    const uint8_t *TOX_COUNTED_BY(plain_length) plain, size_t plain_length, uint8_t encrypted[TOX_COUNTED_BY(plain_length + CRYPTO_MAC_SIZE)],
                                    const uint8_t *TOX_COUNTED_BY_OR_NULL(ad_length) ad, size_t ad_length)
{
    if (plain_length == 0 || plain_length >= INT32_MAX - CRYPTO_MAC_SIZE
            || shared_key == nullptr || nonce == nullptr || plain == nullptr || encrypted == nullptr) {
        return -1;
    }

#ifdef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
    memcpy(encrypted, plain, plain_length);
    memzero(encrypted + plain_length, CRYPTO_MAC_SIZE);
#else
    if (crypto_aead_chacha20poly1305_ietf_encrypt(encrypted, nullptr, plain, plain_length,
            ad, ad_length, nullptr, nonce, shared_key) != 0) {
        return -1;
    }
#endif /* FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION */

    return (int32_t)(plain_length + CRYPTO_MAC_SIZE);
}

int32_t decrypt_data_symmetric_aead(const uint8_t shared_key[CRYPTO_SHARED_KEY_SIZE], const uint8_t nonce[CRYPTO_NOISE_NONCE_SIZE],
                                    const uint8_t *TOX_COUNTED_BY(encrypted_length) encrypted, size_t encrypted_length, uint8_t *TOX_COUNTED_BY(encrypted_length - CRYPTO_MAC_SIZE) plain,
                                    const uint8_t *TOX_COUNTED_BY_OR_NULL(ad_length) ad, size_t ad_length)
{
    if (encrypted_length <= CRYPTO_MAC_SIZE || encrypted_length >= INT32_MAX
            || shared_key == nullptr || nonce == nullptr || encrypted == nullptr || plain == nullptr) {
        return -1;
    }

#ifdef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
    memcpy(plain, encrypted, encrypted_length - CRYPTO_MAC_SIZE);
#else
    if (crypto_aead_chacha20poly1305_ietf_decrypt(plain, nullptr, nullptr, encrypted,
            encrypted_length, ad, ad_length, nonce, shared_key) != 0) {
        return -1;
    }
#endif /* FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION */

    return (int32_t)(encrypted_length - CRYPTO_MAC_SIZE);
}

int32_t encrypt_data_symmetric_xaead(const uint8_t shared_key[CRYPTO_SHARED_KEY_SIZE], const uint8_t nonce[CRYPTO_NONCE_SIZE],
                                     const uint8_t *TOX_COUNTED_BY(plain_length) plain, size_t plain_length, uint8_t *TOX_COUNTED_BY(plain_length + CRYPTO_MAC_SIZE) encrypted,
                                     const uint8_t *TOX_COUNTED_BY_OR_NULL(ad_length) ad, size_t ad_length)
{
    if (plain_length == 0 || plain_length >= INT32_MAX - CRYPTO_MAC_SIZE
            || shared_key == nullptr || nonce == nullptr || plain == nullptr || encrypted == nullptr) {
        return -1;
    }

#ifdef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
    memcpy(encrypted, plain, plain_length);
    memzero(encrypted + plain_length, CRYPTO_MAC_SIZE);
#else
    if (crypto_aead_xchacha20poly1305_ietf_encrypt(encrypted, nullptr, plain, plain_length,
            ad, ad_length, nullptr, nonce, shared_key) != 0) {
        return -1;
    }
#endif /* FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION */

    return (int32_t)(plain_length + CRYPTO_MAC_SIZE);
}

int32_t decrypt_data_symmetric_xaead(const uint8_t shared_key[CRYPTO_SHARED_KEY_SIZE], const uint8_t nonce[CRYPTO_NONCE_SIZE],
                                     const uint8_t *TOX_COUNTED_BY(encrypted_length) encrypted, size_t encrypted_length, uint8_t *TOX_COUNTED_BY(encrypted_length - CRYPTO_MAC_SIZE) plain,
                                     const uint8_t *TOX_COUNTED_BY_OR_NULL(ad_length) ad, size_t ad_length)
{
    if (encrypted_length <= CRYPTO_MAC_SIZE || encrypted_length >= INT32_MAX
            || shared_key == nullptr || nonce == nullptr || encrypted == nullptr || plain == nullptr) {
        return -1;
    }

#ifdef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
    memcpy(plain, encrypted, encrypted_length - CRYPTO_MAC_SIZE);
#else
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(plain, nullptr, nullptr, encrypted,
            encrypted_length, ad, ad_length, nonce, shared_key) != 0) {
        return -1;
    }
#endif /* FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION */

    return (int32_t)(encrypted_length - CRYPTO_MAC_SIZE);
}


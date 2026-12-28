#ifndef TOX_SAFEC_TYPES_SODIUM_H
#define TOX_SAFEC_TYPES_SODIUM_H

#include_next <sodium.h>

#ifdef __SAFE_C__
#pragma clang safe_c types

int sodium_init(void);

void sodium_memzero(void *const __sized_by(len) pnt, const size_t len);
int sodium_is_zero(const unsigned char *__counted_by(nlen) n, const size_t nlen);
void sodium_free(void *_Owned_by(sodium_free) _Nullable ptr);
void *_Owned_by(sodium_free) _Nullable __sized_by_or_null(size) sodium_malloc(const size_t size)
    __attribute__((malloc(sodium_free, 1), alloc_size(1)));

void randombytes(unsigned char *const __counted_by(buf_len) buf, const unsigned long long buf_len);
uint32_t randombytes_uniform(const uint32_t upper_bound);
uint32_t randombytes_random(void);

int crypto_verify_64(const unsigned char *__counted_by(crypto_verify_64_BYTES) x,
                     const unsigned char *__counted_by(crypto_verify_64_BYTES) y);

int crypto_sign_seed_keypair(unsigned char *__counted_by(crypto_sign_PUBLICKEYBYTES) pk,
                             unsigned char *__counted_by(crypto_sign_SECRETKEYBYTES) sk,
                             const unsigned char *__counted_by(crypto_sign_SEEDBYTES) seed);
int crypto_sign_detached(unsigned char *__counted_by(crypto_sign_BYTES) sig,
                         unsigned long long *_Nullable siglen_p,
                         const unsigned char *__counted_by_or_null(mlen) m,
                         unsigned long long mlen,
                         const unsigned char *__counted_by(crypto_sign_SECRETKEYBYTES) sk);
int crypto_sign_verify_detached(const unsigned char *__counted_by(crypto_sign_BYTES) sig,
                                const unsigned char *__counted_by_or_null(mlen) m,
                                unsigned long long mlen,
                                const unsigned char *__counted_by(crypto_sign_PUBLICKEYBYTES) pk);

int crypto_sign_ed25519_pk_to_curve25519(
    unsigned char *__counted_by(crypto_scalarmult_curve25519_BYTES) curve25519_pk,
    const unsigned char *__counted_by(crypto_sign_ed25519_PUBLICKEYBYTES) ed25519_pk);
int crypto_sign_ed25519_sk_to_curve25519(
    unsigned char *__counted_by(crypto_scalarmult_curve25519_BYTES) curve25519_sk,
    const unsigned char *__counted_by(crypto_sign_ed25519_SECRETKEYBYTES) ed25519_sk);
int crypto_sign_ed25519_sk_to_seed(
    unsigned char *__counted_by(crypto_sign_ed25519_SEEDBYTES) seed,
    const unsigned char *__counted_by(crypto_sign_ed25519_SECRETKEYBYTES) sk);

int crypto_box_beforenm(unsigned char *__counted_by(crypto_box_BEFORENMBYTES) k,
                        const unsigned char *__counted_by(crypto_box_PUBLICKEYBYTES) pk,
                        const unsigned char *__counted_by(crypto_box_SECRETKEYBYTES) sk);
int crypto_box_easy_afternm(unsigned char *__counted_by(mlen + crypto_box_MACBYTES) c,
                            const unsigned char *__counted_by_or_null(mlen) m,
                            unsigned long long mlen,
                            const unsigned char *__counted_by(crypto_box_NONCEBYTES) n,
                            const unsigned char *__counted_by(crypto_box_BEFORENMBYTES) k);
int crypto_box_open_easy_afternm(unsigned char *__counted_by(clen - crypto_box_MACBYTES) m,
                                 const unsigned char *__counted_by(clen) c,
                                 unsigned long long clen,
                                 const unsigned char *__counted_by(crypto_box_NONCEBYTES) n,
                                 const unsigned char *__counted_by(crypto_box_BEFORENMBYTES) k);

int crypto_scalarmult_curve25519(unsigned char *__counted_by(crypto_scalarmult_curve25519_BYTES) q,
                                 const unsigned char *__counted_by(crypto_scalarmult_curve25519_SCALARBYTES) n,
                                 const unsigned char *__counted_by(crypto_scalarmult_curve25519_BYTES) p);
int crypto_scalarmult_curve25519_base(
    unsigned char *__counted_by(crypto_scalarmult_curve25519_BYTES) q,
    const unsigned char *__counted_by(crypto_scalarmult_curve25519_SCALARBYTES) n);

int crypto_auth(unsigned char *__counted_by(crypto_auth_BYTES) out,
                const unsigned char *__counted_by_or_null(inlen) in,
                unsigned long long inlen,
                const unsigned char *__counted_by(crypto_auth_KEYBYTES) k);
int crypto_auth_verify(const unsigned char *__counted_by(crypto_auth_BYTES) h,
                       const unsigned char *__counted_by_or_null(inlen) in,
                       unsigned long long inlen,
                       const unsigned char *__counted_by(crypto_auth_KEYBYTES) k);

int crypto_hash_sha256(unsigned char *__counted_by(crypto_hash_sha256_BYTES) out,
                       const unsigned char *__counted_by_or_null(inlen) in,
                       unsigned long long inlen);
int crypto_hash_sha512(unsigned char *__counted_by(crypto_hash_sha512_BYTES) out,
                       const unsigned char *__counted_by_or_null(inlen) in,
                       unsigned long long inlen);

int crypto_generichash_blake2b_init(crypto_generichash_blake2b_state *state,
                                    const unsigned char *__counted_by_or_null(keylen) key,
                                    const size_t keylen, const size_t outlen);
int crypto_generichash_blake2b_update(crypto_generichash_blake2b_state *state,
                                      const unsigned char *__counted_by_or_null(inlen) in,
                                      unsigned long long inlen);
int crypto_generichash_blake2b_final(crypto_generichash_blake2b_state *state,
                                     unsigned char *__counted_by(outlen) out,
                                     const size_t outlen);

int crypto_aead_chacha20poly1305_ietf_encrypt(
    unsigned char *__counted_by(mlen + crypto_aead_chacha20poly1305_IETF_ABYTES) c,
    unsigned long long *_Nullable clen_p,
    const unsigned char *__counted_by_or_null(mlen) m, unsigned long long mlen,
    const unsigned char *__counted_by_or_null(adlen) ad, unsigned long long adlen,
    const unsigned char *_Nullable nsec,
    const unsigned char *__counted_by(crypto_aead_chacha20poly1305_IETF_NPUBBYTES) npub,
    const unsigned char *__counted_by(crypto_aead_chacha20poly1305_IETF_KEYBYTES) k);
int crypto_aead_chacha20poly1305_ietf_decrypt(
    unsigned char *__counted_by(clen - crypto_aead_chacha20poly1305_IETF_ABYTES) m,
    unsigned long long *_Nullable mlen_p,
    unsigned char *_Nullable nsec,
    const unsigned char *__counted_by(clen) c, unsigned long long clen,
    const unsigned char *__counted_by_or_null(adlen) ad, unsigned long long adlen,
    const unsigned char *__counted_by(crypto_aead_chacha20poly1305_IETF_NPUBBYTES) npub,
    const unsigned char *__counted_by(crypto_aead_chacha20poly1305_IETF_KEYBYTES) k);

int crypto_aead_xchacha20poly1305_ietf_encrypt(
    unsigned char *__counted_by(mlen + crypto_aead_xchacha20poly1305_ietf_ABYTES) c,
    unsigned long long *_Nullable clen_p,
    const unsigned char *__counted_by_or_null(mlen) m, unsigned long long mlen,
    const unsigned char *__counted_by_or_null(adlen) ad, unsigned long long adlen,
    const unsigned char *_Nullable nsec,
    const unsigned char *__counted_by(crypto_aead_xchacha20poly1305_ietf_NPUBBYTES) npub,
    const unsigned char *__counted_by(crypto_aead_xchacha20poly1305_ietf_KEYBYTES) k);
int crypto_aead_xchacha20poly1305_ietf_decrypt(
    unsigned char *__counted_by(clen - crypto_aead_xchacha20poly1305_ietf_ABYTES) m,
    unsigned long long *_Nullable mlen_p,
    unsigned char *_Nullable nsec,
    const unsigned char *__counted_by(clen) c, unsigned long long clen,
    const unsigned char *__counted_by_or_null(adlen) ad, unsigned long long adlen,
    const unsigned char *__counted_by(crypto_aead_xchacha20poly1305_ietf_NPUBBYTES) npub,
    const unsigned char *__counted_by(crypto_aead_xchacha20poly1305_ietf_KEYBYTES) k);

int crypto_pwhash_scryptsalsa208sha256(
    unsigned char *const __counted_by(outlen) out, unsigned long long outlen,
    const char *const __counted_by(passwdlen) passwd, unsigned long long passwdlen,
    const unsigned char *const __counted_by(crypto_pwhash_scryptsalsa208sha256_SALTBYTES) salt,
    unsigned long long opslimit, size_t memlimit);

#endif /* __SAFE_C__ */

#endif /* TOX_SAFEC_TYPES_SODIUM_H */

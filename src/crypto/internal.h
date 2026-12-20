/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CRYPTO_INTERNAL_H
#define MACSSH_CRYPTO_INTERNAL_H

/* Shared by the OpenSSL backend files only. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <openssl/types.h>

#include "crypto/crypto.h"

/* Every fetch and every key operation uses this context. */
struct ossl_lib_ctx_st *crypto_libctx(void);

/* Fetched by crypto_init(); NULL before it. */
const EVP_MD *crypto_md(enum crypto_hash_alg alg);
const EVP_CIPHER *crypto_cipher(enum crypto_aead_alg alg);
EVP_MAC *crypto_poly1305(void);
EVP_MAC *crypto_hmac(void);

/*
 * Plain AES-256-GCM with a 12-byte IV and any AAD, exposed so the tests
 * can check it against general vectors. @out may be @in.
 */
int crypto_gcm_seal(const uint8_t *key, const uint8_t *iv,
		    const uint8_t *aad, size_t aad_len,
		    const uint8_t *in, size_t n, uint8_t *out, uint8_t *tag);
int crypto_gcm_open(const uint8_t *key, const uint8_t *iv,
		    const uint8_t *aad, size_t aad_len,
		    const uint8_t *in, size_t n, const uint8_t *tag,
		    uint8_t *out);

/* True if all @n bytes are zero; the time taken depends only on @n. */
bool crypto_all_zero(const uint8_t *p, size_t n);

/* An ML-KEM client from an expanded FIPS 203 key, for vectors only. */
int crypto_kem_client_new_dk(struct crypto_kem **kp, const uint8_t *dk,
			     const uint8_t *x25519_priv,
			     uint8_t *init, size_t len);

/*
 * Plain ML-DSA-44 signing with an expanded FIPS 204 private key and any
 * context string, for vectors only: deterministic if @rnd is NULL, else
 * hedged with the 32 bytes at @rnd. Writes 2420 bytes to @sig.
 */
#define CRYPTO_MLDSA_SK_LEN	2560
#define CRYPTO_MLDSA_RND_LEN	32
int crypto_mldsa_sign_kat(const uint8_t *sk, const uint8_t *ctx,
			  size_t ctx_len, const uint8_t *rnd, const void *msg,
			  size_t n, uint8_t *sig);

/*
 * Run self-test @i with its input or its output broken, to check that it
 * can fail; 0 runs it as crypto_init() does. Needs crypto_init().
 */
#define CRYPTO_SELFTEST_BREAK_INPUT	1
#define CRYPTO_SELFTEST_BREAK_OUTPUT	2
int crypto_selftest_run(size_t i, unsigned int brk);

/* Run every self-test and keep the results; -EDOM if one fails. */
int crypto_selftest_all(void);

/* True if the OpenSSL_version_num() value @v is 3.5.0 or newer. */
bool crypto_version_ok(unsigned long v);

#endif

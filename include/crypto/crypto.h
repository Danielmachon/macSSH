/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CRYPTO_CRYPTO_H
#define MACSSH_CRYPTO_CRYPTO_H

/*
 * The crypto API. Everything outside src/crypto uses this header and
 * never includes OpenSSL headers.
 *
 * Functions return 0 or a negative errno value: -EINVAL for arguments
 * the caller got wrong, -EBADMSG for peer data that is malformed or
 * fails to verify, -ENOMEM, and -EIO for any other library failure.
 * Output that is not complete when a function fails is wiped.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * Check the OpenSSL version at run time and set up a library context
 * of our own with only the default provider; configuration files are
 * not read. Must succeed before any other crypto_ call. Returns
 * -ENOTSUP if OpenSSL is older than 3.5 or lacks an algorithm we use.
 * Every crypto object must be freed before crypto_exit().
 */
int crypto_init(void);
void crypto_exit(void);

/* Fill @p with @n random bytes from the OpenSSL DRBG. */
int crypto_random(void *p, size_t n);

/* Compare in constant time; true if the @n bytes are equal. */
bool crypto_memeq(const void *a, const void *b, size_t n);

enum crypto_hash_alg {
	CRYPTO_SHA256,
	CRYPTO_SHA512,
};

#define CRYPTO_SHA256_LEN	32
#define CRYPTO_SHA512_LEN	64
#define CRYPTO_HASH_MAX		64

struct crypto_hash;

/* Digest length of @alg, or 0 if @alg is not known. */
size_t crypto_hash_len(enum crypto_hash_alg alg);

/*
 * Incremental hashing. @len given to crypto_hash_final() must be the
 * digest length. A context cannot be used again after final; it is
 * still freed with crypto_hash_free(), which accepts NULL.
 */
int crypto_hash_new(struct crypto_hash **h, enum crypto_hash_alg alg);
int crypto_hash_update(struct crypto_hash *h, const void *p, size_t n);
int crypto_hash_final(struct crypto_hash *h, uint8_t *out, size_t len);
void crypto_hash_free(struct crypto_hash *h);

/* One-shot hash of @n bytes at @p. */
int crypto_hash(enum crypto_hash_alg alg, const void *p, size_t n,
		uint8_t *out, size_t len);

/*
 * mlkem768x25519-sha256 key exchange, RFC 10042. The client sends
 * C_INIT, the ML-KEM-768 public key followed by its X25519 public key.
 * The server answers with S_REPLY, the ML-KEM ciphertext followed by
 * its X25519 public key. Both sides get K = SHA-256(K_PQ || K_CL),
 * which goes into the exchange hash as a string.
 */
#define CRYPTO_KEM_INIT_LEN		1216
#define CRYPTO_KEM_REPLY_LEN		1120
#define CRYPTO_KEM_K_LEN		32

struct crypto_kem;

/* Client: make fresh keys and write C_INIT to @init. */
int crypto_kem_client_new(struct crypto_kem **kp, uint8_t *init, size_t len);

/*
 * Client: check S_REPLY and derive K. Returns -EBADMSG if @reply has the
 * wrong length, or the X25519 key is invalid or gives an all-zero
 * secret. Can be called once.
 */
int crypto_kem_client_finish(struct crypto_kem *k, const uint8_t *reply,
			     size_t reply_len, uint8_t *key, size_t key_len);

/* Free the client state and its private keys; accepts NULL. */
void crypto_kem_free(struct crypto_kem *k);

/*
 * Server: check C_INIT, including the FIPS 203 encapsulation key check,
 * and write S_REPLY and K. Fresh keys and randomness each call.
 */
int crypto_kem_server(const uint8_t *init, size_t init_len,
		      uint8_t *reply, size_t reply_len,
		      uint8_t *key, size_t key_len);

#endif

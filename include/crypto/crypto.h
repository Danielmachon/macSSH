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
 * not read. Then run the self-tests below. Must succeed before any
 * other crypto_ call. Returns -ENOTSUP if OpenSSL is older than 3.5 or
 * lacks an algorithm we use, and -EDOM if a self-test fails. Every
 * crypto object must be freed before crypto_exit().
 */
int crypto_init(void);
void crypto_exit(void);

/* The OpenSSL version string, such as "OpenSSL 3.5.0 8 Apr 2025". */
const char *crypto_version(void);

/*
 * Built-in self-tests: known answers for every algorithm we use, sign
 * and verify and both sides of the key exchange with fresh keys, and a
 * randomness check. crypto_init() runs them all. Results of that run
 * stay readable after crypto_exit() and after crypto_init() fails.
 */
size_t crypto_selftest_count(void);

/* Name of test @i, or NULL past the end. */
const char *crypto_selftest_name(size_t i);

/*
 * 0 if test @i passed, -EDOM if it gave a wrong answer, another negative
 * errno if a call failed, and -EAGAIN if it has not run. Its time in
 * nanoseconds goes to @ns, if not NULL.
 */
int crypto_selftest_result(size_t i, uint64_t *ns);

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
 * SHA-1 of @n bytes at @p, written to @out, also before crypto_init().
 * Not for security: it is used only for names OpenSSH makes with it, as
 * the %C of a configuration.
 */
#define CRYPTO_SHA1_LEN		20
int crypto_sha1(const void *p, size_t n, uint8_t out[CRYPTO_SHA1_LEN]);

/*
 * HMAC-SHA1 (RFC 2104) of @n bytes at @p, written to @out. It is used
 * only to match host names that OpenSSH hashes in known_hosts.
 */
#define CRYPTO_HMAC_SHA1_LEN	20
int crypto_hmac_sha1(const void *key, size_t key_len, const void *p,
		     size_t n, uint8_t out[CRYPTO_HMAC_SHA1_LEN]);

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

/*
 * ssh-mldsa44-ed25519 signatures, draft-ietf-sshm-composite-sigs-01.
 * The public key is the ML-DSA-44 key followed by the Ed25519 key. The
 * private key is the two 32-byte seeds, ML-DSA first. A signature is
 * the ML-DSA signature followed by the Ed25519 one, both over
 * M' = Prefix || Label || 0 || SHA-512(M); both must verify.
 */
#define CRYPTO_SIG_PUB_LEN	1344
#define CRYPTO_SIG_PRIV_LEN	64
#define CRYPTO_SIG_LEN		2484

struct crypto_sig_key;

/* Load a private key from its seeds. */
int crypto_sig_key_new(struct crypto_sig_key **kp, const uint8_t *priv,
		       size_t len);

/* Make a fresh key and write its seeds to @priv, for saving. */
int crypto_sig_key_generate(struct crypto_sig_key **kp, uint8_t *priv,
			    size_t len);

int crypto_sig_key_public(const struct crypto_sig_key *k, uint8_t *pub,
			  size_t len);

/* Free the key and wipe it; accepts NULL. */
void crypto_sig_key_free(struct crypto_sig_key *k);

/*
 * Sign @msg. ML-DSA signing is hedged with fresh randomness. The
 * signature is verified before it is returned.
 */
int crypto_sig_sign(const struct crypto_sig_key *k, const void *msg,
		    size_t n, uint8_t *sig, size_t len);

/*
 * Returns 0 if @sig is a valid signature of @msg by @pub, and -EBADMSG
 * if it is not, or if @pub or @sig has the wrong length or is invalid.
 */
int crypto_sig_verify(const uint8_t *pub, size_t pub_len, const void *msg,
		      size_t n, const uint8_t *sig, size_t sig_len);

/*
 * Packet ciphers: aes256-gcm@openssh.com (RFC 5647) and
 * chacha20-poly1305@openssh.com (draft-ietf-sshm-chacha20-poly1305).
 * Each call handles one whole binary packet, starting with its 4-byte
 * length, and its 16-byte tag. AES-GCM leaves the length in clear and
 * authenticates it; ChaCha20 encrypts it with a key of its own.
 *
 * AES-GCM ignores @seq: its nonce counts the calls instead, and every
 * seal or open that gets past the argument checks advances it, a
 * failed open included. Open each packet once, and drop the connection
 * when open fails.
 */
enum crypto_aead_alg {
	CRYPTO_AES256_GCM,
	CRYPTO_CHACHA20_POLY1305,
};

#define CRYPTO_AEAD_TAG_LEN	16
#define CRYPTO_AEAD_KEY_MAX	64
#define CRYPTO_AEAD_IV_MAX	12

struct crypto_aead;

/*
 * Key and IV bytes to derive, and the block size: padding must make the
 * packet without its 4-byte length a multiple of it. 0 for an unknown
 * @alg.
 */
size_t crypto_aead_key_len(enum crypto_aead_alg alg);
size_t crypto_aead_iv_len(enum crypto_aead_alg alg);
size_t crypto_aead_block_len(enum crypto_aead_alg alg);

int crypto_aead_new(struct crypto_aead **ap, enum crypto_aead_alg alg,
		    const uint8_t *key, size_t key_len,
		    const uint8_t *iv, size_t iv_len);

/* Free and wipe the keys; accepts NULL. */
void crypto_aead_free(struct crypto_aead *a);

/* The algorithm @a was made for. */
enum crypto_aead_alg crypto_aead_get_alg(const struct crypto_aead *a);

/*
 * The packet length from the first 4 bytes of a received packet, for
 * sequence number @seq. It is not authenticated until open succeeds.
 */
int crypto_aead_length(struct crypto_aead *a, uint32_t seq,
		       const uint8_t *in, size_t in_len, uint32_t *len);

/*
 * Encrypt the @n bytes of packet at @in into @out, which holds @n bytes
 * plus the tag. @out may be @in.
 */
int crypto_aead_seal(struct crypto_aead *a, uint32_t seq,
		     const uint8_t *in, size_t n,
		     uint8_t *out, size_t out_len);

/*
 * Check the tag of the @in_len bytes at @in, which end in the tag, and
 * decrypt into @out, which holds @in_len minus the tag. Returns -EBADMSG
 * and wipes @out if the tag is wrong. @out may be @in.
 */
int crypto_aead_open(struct crypto_aead *a, uint32_t seq,
		     const uint8_t *in, size_t in_len,
		     uint8_t *out, size_t out_len);

#endif

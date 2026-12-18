/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CRYPTO_KAT_H
#define MACSSH_CRYPTO_KAT_H

/*
 * Variants of crypto.h functions with fixed secrets or randomness, for
 * known-answer tests: the unit tests and the built-in self-tests. Only
 * those include this header; core never does.
 */

#include "crypto/crypto.h"

#define CRYPTO_KEM_MLKEM_SEED_LEN	64
#define CRYPTO_KEM_X25519_LEN		32
#define CRYPTO_KEM_MLKEM_COINS_LEN	32

/* Client keys from the ML-KEM seed d || z and the X25519 private key. */
int crypto_kem_client_new_seeded(struct crypto_kem **kp,
				 const uint8_t *mlkem_seed,
				 const uint8_t *x25519_priv,
				 uint8_t *init, size_t len);

/* Server with fixed ML-KEM encapsulation randomness and X25519 key. */
int crypto_kem_server_seeded(const uint8_t *init, size_t init_len,
			     const uint8_t *mlkem_coins,
			     const uint8_t *x25519_priv,
			     uint8_t *reply, size_t reply_len,
			     uint8_t *key, size_t key_len);

/* Signing with deterministic ML-DSA. */
int crypto_sig_sign_deterministic(const struct crypto_sig_key *k,
				  const void *msg, size_t n,
				  uint8_t *sig, size_t len);

#endif

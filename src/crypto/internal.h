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

/* True if all @n bytes are zero; the time taken depends only on @n. */
bool crypto_all_zero(const uint8_t *p, size_t n);

/* An ML-KEM client from an expanded FIPS 203 key, for vectors only. */
int crypto_kem_client_new_dk(struct crypto_kem **kp, const uint8_t *dk,
			     const uint8_t *x25519_priv,
			     uint8_t *init, size_t len);

/* True if the OpenSSL_version_num() value @v is 3.5.0 or newer. */
bool crypto_version_ok(unsigned long v);

#endif

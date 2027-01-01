// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdlib.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#include "crypto/crypto.h"
#include "internal.h"

struct crypto_hash {
	EVP_MD_CTX *ctx;
	size_t len;
	bool done;
};

size_t crypto_hash_len(enum crypto_hash_alg alg)
{
	switch (alg) {
	case CRYPTO_SHA256:
		return CRYPTO_SHA256_LEN;
	case CRYPTO_SHA512:
		return CRYPTO_SHA512_LEN;
	}

	return 0;
}

int crypto_hash_new(struct crypto_hash **hp, enum crypto_hash_alg alg)
{
	const EVP_MD *md = crypto_md(alg);
	struct crypto_hash *h;

	*hp = NULL;

	if (!md)
		return -EINVAL;

	h = calloc(1, sizeof(*h));
	if (!h)
		return -ENOMEM;

	h->len = crypto_hash_len(alg);

	h->ctx = EVP_MD_CTX_new();
	if (!h->ctx) {
		free(h);
		return -ENOMEM;
	}

	if (!EVP_DigestInit_ex2(h->ctx, md, NULL)) {
		crypto_hash_free(h);
		return -EIO;
	}

	*hp = h;

	return 0;
}

int crypto_hash_update(struct crypto_hash *h, const void *p, size_t n)
{
	if (h->done)
		return -EINVAL;

	if (!EVP_DigestUpdate(h->ctx, p, n))
		return -EIO;

	return 0;
}

int crypto_hash_final(struct crypto_hash *h, uint8_t *out, size_t len)
{
	if (h->done || len != h->len)
		return -EINVAL;

	h->done = true;

	if (!EVP_DigestFinal_ex(h->ctx, out, NULL)) {
		OPENSSL_cleanse(out, len);
		return -EIO;
	}

	return 0;
}

void crypto_hash_free(struct crypto_hash *h)
{
	if (!h)
		return;

	/* Frees and cleanses the digest state. */
	EVP_MD_CTX_free(h->ctx);
	free(h);
}

int crypto_hash(enum crypto_hash_alg alg, const void *p, size_t n,
		uint8_t *out, size_t len)
{
	const EVP_MD *md = crypto_md(alg);

	if (!md || len != crypto_hash_len(alg))
		return -EINVAL;

	if (!EVP_Digest(p, n, out, NULL, md, NULL)) {
		OPENSSL_cleanse(out, len);
		return -EIO;
	}

	return 0;
}

int crypto_sha1(const void *p, size_t n, uint8_t out[CRYPTO_SHA1_LEN])
{
	struct ossl_lib_ctx_st *ctx = crypto_libctx(), *own = NULL;
	int err = 0;

	if (!ctx) {
		if (!OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL))
			return -EIO;

		own = OSSL_LIB_CTX_new();
		if (!own)
			return -ENOMEM;

		ctx = own;
	}

	if (!EVP_Q_digest(ctx, "SHA1", NULL, p, n, out, NULL))
		err = -EIO;

	OSSL_LIB_CTX_free(own);

	return err;
}

int crypto_hmac_sha1(const void *key, size_t key_len, const void *p,
		     size_t n, uint8_t out[CRYPTO_HMAC_SHA1_LEN])
{
	OSSL_PARAM params[] = {
		OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST,
						 "SHA1", 0),
		OSSL_PARAM_construct_end(),
	};
	EVP_MAC_CTX *ctx;
	int err = -EIO;
	size_t len;

	if (!crypto_hmac())
		return -EINVAL;

	ctx = EVP_MAC_CTX_new(crypto_hmac());
	if (!ctx)
		return -ENOMEM;

	if (EVP_MAC_init(ctx, key, key_len, params) &&
	    EVP_MAC_update(ctx, p, n) &&
	    EVP_MAC_final(ctx, out, &len, CRYPTO_HMAC_SHA1_LEN))
		err = 0;

	if (err)
		OPENSSL_cleanse(out, CRYPTO_HMAC_SHA1_LEN);

	EVP_MAC_CTX_free(ctx);

	return err;
}

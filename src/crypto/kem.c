// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>

#include "crypto/crypto.h"
#include "crypto/kat.h"
#include "internal.h"

#define MLKEM_PK_LEN	1184
#define MLKEM_CT_LEN	1088
#define MLKEM_SS_LEN	32
#define MLKEM_DK_LEN	2400
#define X25519_LEN	CRYPTO_KEM_X25519_LEN

struct crypto_kem {
	EVP_PKEY *mlkem;
	EVP_PKEY *x25519;
	bool done;
};

bool crypto_all_zero(const uint8_t *p, size_t n)
{
	uint8_t acc = 0;

	for (size_t i = 0; i < n; i++)
		acc |= p[i];

	return !acc;
}

/* Make an X25519 key from its private bytes and write its public key. */
static int x25519_key(const uint8_t *priv, EVP_PKEY **pkp, uint8_t *pub)
{
	size_t len = X25519_LEN;
	EVP_PKEY *pk;

	pk = EVP_PKEY_new_raw_private_key_ex(crypto_libctx(), "X25519", NULL,
					     priv, X25519_LEN);
	if (!pk)
		return -EIO;
	if (!EVP_PKEY_get_raw_public_key(pk, pub, &len) || len != X25519_LEN) {
		EVP_PKEY_free(pk);
		return -EIO;
	}
	*pkp = pk;

	return 0;
}

/* X25519 with the peer's public key; refuses an all-zero result. */
static int x25519_derive(EVP_PKEY *priv, const uint8_t *peer_pub,
			 uint8_t *out)
{
	EVP_PKEY_CTX *ctx = NULL;
	EVP_PKEY *peer;
	size_t len = X25519_LEN;
	int err = -EBADMSG;

	peer = EVP_PKEY_new_raw_public_key_ex(crypto_libctx(), "X25519", NULL,
					      peer_pub, X25519_LEN);
	if (!peer)
		return -EBADMSG;

	ctx = EVP_PKEY_CTX_new_from_pkey(crypto_libctx(), priv, NULL);
	if (!ctx) {
		err = -ENOMEM;
		goto out;
	}
	if (EVP_PKEY_derive_init(ctx) != 1 ||
	    EVP_PKEY_derive_set_peer_ex(ctx, peer, 1) != 1 ||
	    EVP_PKEY_derive(ctx, out, &len) != 1 || len != X25519_LEN)
		goto out;

	if (!crypto_all_zero(out, X25519_LEN))
		err = 0;
out:
	if (err)
		OPENSSL_cleanse(out, X25519_LEN);
	EVP_PKEY_CTX_free(ctx);
	EVP_PKEY_free(peer);

	return err;
}

/*
 * ML-KEM-768 key from the seed d || z, or for tests from the expanded
 * decapsulation key @dk; writes the encapsulation key.
 */
static int mlkem_key(const uint8_t *seed, const uint8_t *dk, EVP_PKEY **pkp,
		     uint8_t *pub)
{
	const char *name = seed ? OSSL_PKEY_PARAM_ML_KEM_SEED :
				  OSSL_PKEY_PARAM_PRIV_KEY;
	size_t key_len = seed ? CRYPTO_KEM_MLKEM_SEED_LEN : MLKEM_DK_LEN;
	const uint8_t *key = seed ? seed : dk;
	OSSL_PARAM params[2];
	EVP_PKEY_CTX *ctx;
	EVP_PKEY *pk = NULL;
	size_t len = 0;
	int err = -EIO;

	params[0] = OSSL_PARAM_construct_octet_string(name, (void *)key,
						      key_len);
	params[1] = OSSL_PARAM_construct_end();

	ctx = EVP_PKEY_CTX_new_from_name(crypto_libctx(), "ML-KEM-768", NULL);
	if (!ctx)
		return -ENOMEM;
	if (seed) {
		if (EVP_PKEY_keygen_init(ctx) != 1 ||
		    EVP_PKEY_CTX_set_params(ctx, params) != 1 ||
		    EVP_PKEY_generate(ctx, &pk) != 1)
			goto out;
	} else {
		if (EVP_PKEY_fromdata_init(ctx) != 1 ||
		    EVP_PKEY_fromdata(ctx, &pk, EVP_PKEY_KEYPAIR, params) != 1)
			goto out;
	}
	if (EVP_PKEY_get_octet_string_param(pk, OSSL_PKEY_PARAM_PUB_KEY, pub,
					    MLKEM_PK_LEN, &len) != 1 ||
	    len != MLKEM_PK_LEN)
		goto out;

	*pkp = pk;
	pk = NULL;
	err = 0;
out:
	EVP_PKEY_free(pk);
	EVP_PKEY_CTX_free(ctx);

	return err;
}

/* K = SHA-256(K_PQ || K_CL), RFC 10042 section 2.4. */
static int combine(const uint8_t *k_pq, const uint8_t *k_cl, uint8_t *key)
{
	uint8_t both[MLKEM_SS_LEN + X25519_LEN];
	int err;

	memcpy(both, k_pq, MLKEM_SS_LEN);
	memcpy(both + MLKEM_SS_LEN, k_cl, X25519_LEN);
	err = crypto_hash(CRYPTO_SHA256, both, sizeof(both), key,
			  CRYPTO_KEM_K_LEN);
	OPENSSL_cleanse(both, sizeof(both));

	return err;
}

static int client_new(struct crypto_kem **kp, const uint8_t *seed,
		      const uint8_t *dk, const uint8_t *x25519_priv,
		      uint8_t *init, size_t len)
{
	struct crypto_kem *k;
	int err;

	*kp = NULL;
	if (len != CRYPTO_KEM_INIT_LEN)
		return -EINVAL;

	k = calloc(1, sizeof(*k));
	if (!k)
		return -ENOMEM;

	err = mlkem_key(seed, dk, &k->mlkem, init);
	if (err)
		goto fail;
	err = x25519_key(x25519_priv, &k->x25519, init + MLKEM_PK_LEN);
	if (err)
		goto fail;

	*kp = k;
	return 0;
fail:
	crypto_kem_free(k);
	OPENSSL_cleanse(init, len);

	return err;
}

int crypto_kem_client_new_seeded(struct crypto_kem **kp,
				 const uint8_t *mlkem_seed,
				 const uint8_t *x25519_priv,
				 uint8_t *init, size_t len)
{
	return client_new(kp, mlkem_seed, NULL, x25519_priv, init, len);
}

int crypto_kem_client_new_dk(struct crypto_kem **kp, const uint8_t *dk,
			     const uint8_t *x25519_priv,
			     uint8_t *init, size_t len)
{
	return client_new(kp, NULL, dk, x25519_priv, init, len);
}

int crypto_kem_client_new(struct crypto_kem **kp, uint8_t *init, size_t len)
{
	uint8_t seed[CRYPTO_KEM_MLKEM_SEED_LEN], x25519[X25519_LEN];
	int err;

	*kp = NULL;
	err = crypto_random(seed, sizeof(seed));
	if (!err)
		err = crypto_random(x25519, sizeof(x25519));
	if (!err)
		err = client_new(kp, seed, NULL, x25519, init, len);
	OPENSSL_cleanse(x25519, sizeof(x25519));
	OPENSSL_cleanse(seed, sizeof(seed));

	return err;
}

int crypto_kem_client_finish(struct crypto_kem *k, const uint8_t *reply,
			     size_t reply_len, uint8_t *key, size_t key_len)
{
	uint8_t k_pq[MLKEM_SS_LEN], k_cl[X25519_LEN];
	EVP_PKEY_CTX *ctx = NULL;
	size_t len = MLKEM_SS_LEN;
	int err;

	if (k->done || key_len != CRYPTO_KEM_K_LEN)
		return -EINVAL;
	k->done = true;
	if (reply_len != CRYPTO_KEM_REPLY_LEN)
		return -EBADMSG;

	err = x25519_derive(k->x25519, reply + MLKEM_CT_LEN, k_cl);
	if (err)
		goto out;

	err = -EIO;
	ctx = EVP_PKEY_CTX_new_from_pkey(crypto_libctx(), k->mlkem, NULL);
	if (!ctx) {
		err = -ENOMEM;
		goto out;
	}
	if (EVP_PKEY_decapsulate_init(ctx, NULL) != 1 ||
	    EVP_PKEY_decapsulate(ctx, k_pq, &len, reply, MLKEM_CT_LEN) != 1 ||
	    len != MLKEM_SS_LEN)
		goto out;

	err = combine(k_pq, k_cl, key);
out:
	if (err)
		OPENSSL_cleanse(key, key_len);
	OPENSSL_cleanse(k_pq, sizeof(k_pq));
	OPENSSL_cleanse(k_cl, sizeof(k_cl));
	EVP_PKEY_CTX_free(ctx);

	return err;
}

void crypto_kem_free(struct crypto_kem *k)
{
	if (!k)
		return;
	EVP_PKEY_free(k->mlkem);
	EVP_PKEY_free(k->x25519);
	free(k);
}

/* Import the client's ML-KEM encapsulation key; checks it as FIPS 203 7.2. */
static int mlkem_peer(const uint8_t *pub, EVP_PKEY **pkp)
{
	OSSL_PARAM params[] = {
		OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)pub,
					MLKEM_PK_LEN),
		OSSL_PARAM_END
	};
	EVP_PKEY_CTX *ctx;
	int err = -EBADMSG;

	*pkp = NULL;
	ctx = EVP_PKEY_CTX_new_from_name(crypto_libctx(), "ML-KEM-768", NULL);
	if (!ctx)
		return -ENOMEM;
	if (EVP_PKEY_fromdata_init(ctx) != 1)
		err = -EIO;
	else if (EVP_PKEY_fromdata(ctx, pkp, EVP_PKEY_PUBLIC_KEY, params) == 1)
		err = 0;
	EVP_PKEY_CTX_free(ctx);

	return err;
}

static int kem_server(const uint8_t *init, size_t init_len,
		      const uint8_t *coins, const uint8_t *x25519_priv,
		      uint8_t *reply, size_t reply_len,
		      uint8_t *key, size_t key_len)
{
	OSSL_PARAM params[] = {
		OSSL_PARAM_octet_string(OSSL_KEM_PARAM_IKME, (void *)coins,
					CRYPTO_KEM_MLKEM_COINS_LEN),
		OSSL_PARAM_END
	};
	uint8_t k_pq[MLKEM_SS_LEN], k_cl[X25519_LEN];
	size_t ct_len = MLKEM_CT_LEN, ss_len = MLKEM_SS_LEN;
	EVP_PKEY *peer = NULL, *x25519 = NULL;
	EVP_PKEY_CTX *ctx = NULL;
	int err;

	if (reply_len != CRYPTO_KEM_REPLY_LEN || key_len != CRYPTO_KEM_K_LEN)
		return -EINVAL;
	if (init_len != CRYPTO_KEM_INIT_LEN)
		return -EBADMSG;

	err = mlkem_peer(init, &peer);
	if (err)
		goto out;
	err = x25519_key(x25519_priv, &x25519, reply + MLKEM_CT_LEN);
	if (err)
		goto out;
	err = x25519_derive(x25519, init + MLKEM_PK_LEN, k_cl);
	if (err)
		goto out;

	err = -EIO;
	ctx = EVP_PKEY_CTX_new_from_pkey(crypto_libctx(), peer, NULL);
	if (!ctx) {
		err = -ENOMEM;
		goto out;
	}
	if (EVP_PKEY_encapsulate_init(ctx, coins ? params : NULL) != 1 ||
	    EVP_PKEY_encapsulate(ctx, reply, &ct_len, k_pq, &ss_len) != 1 ||
	    ct_len != MLKEM_CT_LEN || ss_len != MLKEM_SS_LEN)
		goto out;

	err = combine(k_pq, k_cl, key);
out:
	if (err) {
		OPENSSL_cleanse(reply, reply_len);
		OPENSSL_cleanse(key, key_len);
	}
	OPENSSL_cleanse(k_pq, sizeof(k_pq));
	OPENSSL_cleanse(k_cl, sizeof(k_cl));
	EVP_PKEY_CTX_free(ctx);
	EVP_PKEY_free(x25519);
	EVP_PKEY_free(peer);

	return err;
}

int crypto_kem_server_seeded(const uint8_t *init, size_t init_len,
			     const uint8_t *mlkem_coins,
			     const uint8_t *x25519_priv,
			     uint8_t *reply, size_t reply_len,
			     uint8_t *key, size_t key_len)
{
	return kem_server(init, init_len, mlkem_coins, x25519_priv, reply,
			  reply_len, key, key_len);
}

int crypto_kem_server(const uint8_t *init, size_t init_len,
		      uint8_t *reply, size_t reply_len,
		      uint8_t *key, size_t key_len)
{
	uint8_t priv[X25519_LEN];
	int err;

	err = crypto_random(priv, sizeof(priv));
	if (!err)
		err = kem_server(init, init_len, NULL, priv, reply, reply_len,
				 key, key_len);
	OPENSSL_cleanse(priv, sizeof(priv));

	return err;
}

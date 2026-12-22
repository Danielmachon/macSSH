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
#include "util/ct.h"

#define MLDSA_PK_LEN	1312
#define MLDSA_SIG_LEN	2420
#define ED25519_PK_LEN	32
#define ED25519_SIG_LEN	64
#define SEED_LEN	32
/* FIPS 204: an ML-DSA context string has at most 255 bytes. */
#define MLDSA_CTX_MAX	255
/* What mldsa_params() sets: context, deterministic, entropy, end. */
#define MLDSA_PARAMS	4

/* draft-ietf-sshm-composite-sigs-01 section 4.2.2. */
static const char prefix[] = "CompositeAlgorithmSignatures2025";
static const char label[] = "COMPSIG-MLDSA44-Ed25519-SHA512";

#define PREFIX_LEN	(sizeof(prefix) - 1)
#define LABEL_LEN	(sizeof(label) - 1)
#define MPRIME_LEN	(PREFIX_LEN + LABEL_LEN + 1 + CRYPTO_SHA512_LEN)

struct crypto_sig_key {
	EVP_PKEY *mldsa;
	EVP_PKEY *ed25519;
	uint8_t pub[CRYPTO_SIG_PUB_LEN];
};

/* M' = Prefix || Label || len(ctx) || ctx || SHA-512(M), ctx empty. */
static int message_rep(const void *msg, size_t n, uint8_t *mp)
{
	memcpy(mp, prefix, PREFIX_LEN);
	memcpy(mp + PREFIX_LEN, label, LABEL_LEN);
	mp[PREFIX_LEN + LABEL_LEN] = 0;

	return crypto_hash(CRYPTO_SHA512, msg, n,
			   mp + PREFIX_LEN + LABEL_LEN + 1, CRYPTO_SHA512_LEN);
}

static int mldsa_key(const uint8_t *seed, EVP_PKEY **pkp)
{
	OSSL_PARAM params[] = {
		OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED,
					(void *)seed, SEED_LEN),
		OSSL_PARAM_END
	};
	EVP_PKEY_CTX *ctx;
	int err = -EIO;

	*pkp = NULL;
	ctx = EVP_PKEY_CTX_new_from_name(crypto_libctx(), "ML-DSA-44", NULL);
	if (!ctx)
		return -ENOMEM;

	if (EVP_PKEY_keygen_init(ctx) == 1 &&
	    EVP_PKEY_CTX_set_params(ctx, params) == 1 &&
	    EVP_PKEY_generate(ctx, pkp) == 1)
		err = 0;

	EVP_PKEY_CTX_free(ctx);

	return err;
}

/* Import the two public keys of a composite key. */
static int public_keys(const uint8_t *pub, EVP_PKEY **mldsa,
		       EVP_PKEY **ed25519)
{
	OSSL_PARAM params[] = {
		OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)pub,
					MLDSA_PK_LEN),
		OSSL_PARAM_END
	};
	int err = -EBADMSG;
	EVP_PKEY_CTX *ctx;

	*mldsa = NULL;
	*ed25519 = NULL;
	ctx = EVP_PKEY_CTX_new_from_name(crypto_libctx(), "ML-DSA-44", NULL);
	if (!ctx)
		return -ENOMEM;

	if (EVP_PKEY_fromdata_init(ctx) != 1) {
		err = -EIO;
		goto out;
	}

	if (EVP_PKEY_fromdata(ctx, mldsa, EVP_PKEY_PUBLIC_KEY, params) != 1)
		goto out;

	*ed25519 = EVP_PKEY_new_raw_public_key_ex(crypto_libctx(), "ED25519",
						  NULL, pub + MLDSA_PK_LEN,
						  ED25519_PK_LEN);
	if (*ed25519)
		err = 0;

out:
	if (err) {
		EVP_PKEY_free(*mldsa);
		*mldsa = NULL;
	}

	EVP_PKEY_CTX_free(ctx);

	return err;
}

int crypto_sig_key_new(struct crypto_sig_key **kp, const uint8_t *priv,
		       size_t len)
{
	struct crypto_sig_key *k;
	size_t pk_len = 0;
	int err;

	*kp = NULL;

	if (len != CRYPTO_SIG_PRIV_LEN)
		return -EINVAL;

	k = calloc(1, sizeof(*k));
	if (!k)
		return -ENOMEM;

	err = mldsa_key(priv, &k->mldsa);
	if (err)
		goto fail;

	err = -EIO;

	if (EVP_PKEY_get_octet_string_param(k->mldsa, OSSL_PKEY_PARAM_PUB_KEY,
					    k->pub, MLDSA_PK_LEN,
					    &pk_len) != 1 ||
	    pk_len != MLDSA_PK_LEN)
		goto fail;

	k->ed25519 = EVP_PKEY_new_raw_private_key_ex(crypto_libctx(),
						     "ED25519", NULL,
						     priv + SEED_LEN, SEED_LEN);
	if (!k->ed25519)
		goto fail;

	pk_len = ED25519_PK_LEN;
	if (EVP_PKEY_get_raw_public_key(k->ed25519, k->pub + MLDSA_PK_LEN,
					&pk_len) != 1 ||
	    pk_len != ED25519_PK_LEN)
		goto fail;

	*kp = k;
	return 0;

fail:
	crypto_sig_key_free(k);

	return err;
}

int crypto_sig_key_generate(struct crypto_sig_key **kp, uint8_t *priv,
			    size_t len)
{
	int err;

	*kp = NULL;

	if (len != CRYPTO_SIG_PRIV_LEN)
		return -EINVAL;

	err = crypto_random(priv, len);
	if (!err)
		err = crypto_sig_key_new(kp, priv, len);

	if (err)
		OPENSSL_cleanse(priv, len);

	return err;
}

int crypto_sig_key_public(const struct crypto_sig_key *k, uint8_t *pub,
			  size_t len)
{
	if (len != CRYPTO_SIG_PUB_LEN)
		return -EINVAL;

	memcpy(pub, k->pub, len);

	return 0;
}

void crypto_sig_key_free(struct crypto_sig_key *k)
{
	if (!k)
		return;

	EVP_PKEY_free(k->mldsa);
	EVP_PKEY_free(k->ed25519);
	free(k);
}

/*
 * ML-DSA signing parameters: the context string, deterministic or
 * hedged, and for known answers a fixed rnd in place of fresh
 * randomness. @p holds 4.
 */
static OSSL_PARAM param_octets(const char *key, const void *p, size_t n)
{
	return OSSL_PARAM_construct_octet_string(key, (void *)p, n);
}

static void mldsa_params(OSSL_PARAM *p, const uint8_t *ctx, size_t ctx_len,
			 int *deterministic, const uint8_t *rnd)
{
	*p++ = param_octets(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, ctx, ctx_len);
	*p++ = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC,
					deterministic);

	if (rnd)
		*p++ = param_octets(OSSL_SIGNATURE_PARAM_TEST_ENTROPY, rnd,
				    CRYPTO_MLDSA_RND_LEN);

	*p = OSSL_PARAM_construct_end();
}

/* One signature with either key; Ed25519 takes no @params. */
static int sign_one(EVP_PKEY *pk, const OSSL_PARAM *params,
		    const void *msg, size_t n, uint8_t *sig, size_t len)
{
	size_t out = len;
	EVP_MD_CTX *ctx;
	int err = -EIO;

	ctx = EVP_MD_CTX_new();
	if (!ctx)
		return -ENOMEM;

	if (EVP_DigestSignInit_ex(ctx, NULL, NULL, crypto_libctx(), NULL, pk,
				  params) == 1 &&
	    EVP_DigestSign(ctx, sig, &out, msg, n) == 1 && out == len)
		err = 0;

	EVP_MD_CTX_free(ctx);

	return err;
}

/* Apart, so that make ct can tell the two algorithms' reports apart. */
static int sign_mldsa(const struct crypto_sig_key *k, int *deterministic,
		      const uint8_t *mp, uint8_t *sig)
{
	OSSL_PARAM params[MLDSA_PARAMS];

	/* ML-DSA takes the Label as its context string. */
	mldsa_params(params, (const uint8_t *)label, LABEL_LEN, deterministic,
		     NULL);

	return sign_one(k->mldsa, params, mp, MPRIME_LEN, sig, MLDSA_SIG_LEN);
}

static int sign_ed25519(const struct crypto_sig_key *k, const uint8_t *mp,
			uint8_t *sig)
{
	return sign_one(k->ed25519, NULL, mp, MPRIME_LEN, sig,
			ED25519_SIG_LEN);
}

static int verify_one(EVP_PKEY *pk, bool mldsa, const uint8_t *mp,
		      const uint8_t *sig, size_t len)
{
	OSSL_PARAM params[] = {
		OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
					(void *)label, LABEL_LEN),
		OSSL_PARAM_END
	};
	int err = -EBADMSG;
	EVP_MD_CTX *ctx;

	ctx = EVP_MD_CTX_new();
	if (!ctx)
		return -ENOMEM;

	if (EVP_DigestVerifyInit_ex(ctx, NULL, NULL, crypto_libctx(), NULL, pk,
				    mldsa ? params : NULL) != 1)
		err = -EIO;
	else if (EVP_DigestVerify(ctx, sig, len, mp, MPRIME_LEN) == 1)
		err = 0;

	EVP_MD_CTX_free(ctx);

	return err;
}

static int verify_keys(EVP_PKEY *mldsa, EVP_PKEY *ed25519, const uint8_t *mp,
		       const uint8_t *sig)
{
	int err;

	err = verify_one(mldsa, true, mp, sig, MLDSA_SIG_LEN);
	if (!err)
		err = verify_one(ed25519, false, mp, sig + MLDSA_SIG_LEN,
				 ED25519_SIG_LEN);

	return err;
}

static int sign(const struct crypto_sig_key *k, int deterministic,
		const void *msg, size_t n, uint8_t *sig, size_t len)
{
	uint8_t mp[MPRIME_LEN];
	int err;

	if (len != CRYPTO_SIG_LEN)
		return -EINVAL;

	err = message_rep(msg, n, mp);
	if (err)
		goto out;

	err = sign_mldsa(k, &deterministic, mp, sig);
	if (err)
		goto out;

	err = sign_ed25519(k, mp, sig + MLDSA_SIG_LEN);
	if (err)
		goto out;

	/*
	 * A faulty signature must not leave the process: it is checked as
	 * the server will, against the public key we send. Both are about
	 * to be sent, so checking them shows nothing.
	 */
	CT_PUBLIC(sig, len);
	CT_PUBLIC(k->pub, sizeof(k->pub));

	if (crypto_sig_verify(k->pub, sizeof(k->pub), msg, n, sig, len))
		err = -EIO;

out:
	if (err)
		OPENSSL_cleanse(sig, len);

	return err;
}

int crypto_sig_sign(const struct crypto_sig_key *k, const void *msg,
		    size_t n, uint8_t *sig, size_t len)
{
	return sign(k, 0, msg, n, sig, len);
}

int crypto_sig_sign_deterministic(const struct crypto_sig_key *k,
				  const void *msg, size_t n,
				  uint8_t *sig, size_t len)
{
	return sign(k, 1, msg, n, sig, len);
}

int crypto_sig_verify(const uint8_t *pub, size_t pub_len, const void *msg,
		      size_t n, const uint8_t *sig, size_t sig_len)
{
	EVP_PKEY *mldsa, *ed25519;
	uint8_t mp[MPRIME_LEN];
	int err;

	if (pub_len != CRYPTO_SIG_PUB_LEN || sig_len != CRYPTO_SIG_LEN)
		return -EBADMSG;

	err = message_rep(msg, n, mp);
	if (err)
		return err;

	err = public_keys(pub, &mldsa, &ed25519);
	if (err)
		return err;

	err = verify_keys(mldsa, ed25519, mp, sig);
	EVP_PKEY_free(mldsa);
	EVP_PKEY_free(ed25519);

	return err;
}

int crypto_mldsa_sign_kat(const uint8_t *sk, const uint8_t *ctx,
			  size_t ctx_len, const uint8_t *rnd, const void *msg,
			  size_t n, uint8_t *sig)
{
	OSSL_PARAM params[MLDSA_PARAMS];
	int det = !rnd, err = -EIO;
	OSSL_PARAM key[] = {
		OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, (void *)sk,
					CRYPTO_MLDSA_SK_LEN),
		OSSL_PARAM_END
	};
	EVP_PKEY *pk = NULL;
	EVP_PKEY_CTX *pctx;

	if (ctx_len > MLDSA_CTX_MAX)
		return -EINVAL;

	pctx = EVP_PKEY_CTX_new_from_name(crypto_libctx(), "ML-DSA-44", NULL);
	if (!pctx)
		return -ENOMEM;

	if (EVP_PKEY_fromdata_init(pctx) == 1 &&
	    EVP_PKEY_fromdata(pctx, &pk, EVP_PKEY_KEYPAIR, key) == 1) {
		mldsa_params(params, ctx, ctx_len, &det, rnd);
		err = sign_one(pk, params, msg, n, sig, MLDSA_SIG_LEN);
	}

	EVP_PKEY_free(pk);
	EVP_PKEY_CTX_free(pctx);

	if (err)
		OPENSSL_cleanse(sig, MLDSA_SIG_LEN);

	return err;
}

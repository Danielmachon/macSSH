// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>

#include "crypto/crypto.h"
#include "internal.h"

#define TAG_LEN		CRYPTO_AEAD_TAG_LEN
#define GCM_KEY_LEN	32
#define GCM_IV_LEN	12
#define CHACHA_KEY_LEN	32
#define POLY_KEY_LEN	32

struct crypto_aead {
	enum crypto_aead_alg alg;
	/* AES-GCM: the key and the IV, whose last 8 bytes count packets. */
	uint8_t key[GCM_KEY_LEN];
	uint8_t iv[GCM_IV_LEN];
	/* ChaCha20: K_1 for the payload and MAC key, K_2 for the length. */
	EVP_CIPHER_CTX *main;
	EVP_CIPHER_CTX *header;
	EVP_MAC_CTX *mac;
};

size_t crypto_aead_key_len(enum crypto_aead_alg alg)
{
	switch (alg) {
	case CRYPTO_AES256_GCM:
		return GCM_KEY_LEN;
	case CRYPTO_CHACHA20_POLY1305:
		return 2 * CHACHA_KEY_LEN;
	}

	return 0;
}

size_t crypto_aead_iv_len(enum crypto_aead_alg alg)
{
	return alg == CRYPTO_AES256_GCM ? GCM_IV_LEN : 0;
}

size_t crypto_aead_block_len(enum crypto_aead_alg alg)
{
	switch (alg) {
	case CRYPTO_AES256_GCM:
		return 16;
	case CRYPTO_CHACHA20_POLY1305:
		return 8;
	}

	return 0;
}

static int gcm(const uint8_t *key, const uint8_t *iv, bool enc,
	       const uint8_t *aad, size_t aad_len, const uint8_t *in, size_t n,
	       uint8_t *out, uint8_t *tag)
{
	const EVP_CIPHER *cipher = crypto_cipher(CRYPTO_AES256_GCM);
	EVP_CIPHER_CTX *ctx;
	int len, err = -EIO;

	if (n > INT_MAX || aad_len > INT_MAX)
		return -EINVAL;

	ctx = EVP_CIPHER_CTX_new();
	if (!ctx)
		return -ENOMEM;
	if (EVP_CipherInit_ex2(ctx, cipher, key, iv, enc, NULL) != 1 ||
	    (aad_len &&
	     EVP_CipherUpdate(ctx, NULL, &len, aad, aad_len) != 1) ||
	    (n && EVP_CipherUpdate(ctx, out, &len, in, n) != 1))
		goto out;

	if (enc) {
		if (EVP_CipherFinal_ex(ctx, out + n, &len) == 1 &&
		    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, TAG_LEN,
					tag) == 1)
			err = 0;
	} else {
		if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, TAG_LEN,
					tag) != 1)
			goto out;
		if (EVP_CipherFinal_ex(ctx, out + n, &len) == 1)
			err = 0;
		else
			err = -EBADMSG;
	}
out:
	if (err)
		OPENSSL_cleanse(out, n);
	EVP_CIPHER_CTX_free(ctx);

	return err;
}

int crypto_gcm_seal(const uint8_t *key, const uint8_t *iv,
		    const uint8_t *aad, size_t aad_len,
		    const uint8_t *in, size_t n, uint8_t *out, uint8_t *tag)
{
	return gcm(key, iv, true, aad, aad_len, in, n, out, tag);
}

int crypto_gcm_open(const uint8_t *key, const uint8_t *iv,
		    const uint8_t *aad, size_t aad_len,
		    const uint8_t *in, size_t n, const uint8_t *tag,
		    uint8_t *out)
{
	return gcm(key, iv, false, aad, aad_len, in, n, out, (uint8_t *)tag);
}

/* RFC 5647 section 7.1: the invocation counter is the last 8 bytes. */
static void gcm_next_iv(uint8_t *iv)
{
	for (int i = GCM_IV_LEN - 1; i >= GCM_IV_LEN - 8; i--) {
		if (++iv[i])
			break;
	}
}

/* A ChaCha20 cipher stream from 16-byte IV: LE counter, then BE seq. */
static int chacha_set(EVP_CIPHER_CTX *ctx, uint32_t seq, uint8_t counter)
{
	uint8_t iv[16] = { counter };

	iv[12] = seq >> 24;
	iv[13] = seq >> 16;
	iv[14] = seq >> 8;
	iv[15] = seq;

	return EVP_CipherInit_ex2(ctx, NULL, NULL, iv, 1, NULL) == 1 ? 0 : -EIO;
}

static int chacha_xor(EVP_CIPHER_CTX *ctx, uint32_t seq, uint8_t counter,
		      const uint8_t *in, size_t n, uint8_t *out)
{
	int len, err;

	if (n > INT_MAX)
		return -EINVAL;
	err = chacha_set(ctx, seq, counter);
	if (err || !n)
		return err;
	if (EVP_CipherUpdate(ctx, out, &len, in, n) != 1 || (size_t)len != n)
		return -EIO;

	return 0;
}

/* Poly1305 over @n bytes with the key from K_1 block 0. */
static int chacha_tag(struct crypto_aead *a, uint32_t seq,
		      const uint8_t *in, size_t n, uint8_t *tag)
{
	static const uint8_t zero[POLY_KEY_LEN];
	uint8_t key[POLY_KEY_LEN];
	size_t len;
	int err;

	err = chacha_xor(a->main, seq, 0, zero, sizeof(zero), key);
	if (err)
		goto out;
	err = -EIO;
	if (EVP_MAC_init(a->mac, key, sizeof(key), NULL) == 1 &&
	    EVP_MAC_update(a->mac, in, n) == 1 &&
	    EVP_MAC_final(a->mac, tag, &len, TAG_LEN) == 1 && len == TAG_LEN)
		err = 0;
out:
	OPENSSL_cleanse(key, sizeof(key));

	return err;
}

static EVP_CIPHER_CTX *chacha_new(const uint8_t *key)
{
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();

	if (ctx && EVP_CipherInit_ex2(ctx,
				      crypto_cipher(CRYPTO_CHACHA20_POLY1305),
				      key, NULL, 1, NULL) != 1) {
		EVP_CIPHER_CTX_free(ctx);
		ctx = NULL;
	}

	return ctx;
}

int crypto_aead_new(struct crypto_aead **ap, enum crypto_aead_alg alg,
		    const uint8_t *key, size_t key_len,
		    const uint8_t *iv, size_t iv_len)
{
	struct crypto_aead *a;

	*ap = NULL;
	if (!crypto_aead_key_len(alg) || key_len != crypto_aead_key_len(alg) ||
	    iv_len != crypto_aead_iv_len(alg))
		return -EINVAL;

	a = calloc(1, sizeof(*a));
	if (!a)
		return -ENOMEM;
	a->alg = alg;

	if (alg == CRYPTO_AES256_GCM) {
		memcpy(a->key, key, GCM_KEY_LEN);
		memcpy(a->iv, iv, GCM_IV_LEN);
	} else {
		a->main = chacha_new(key);
		a->header = chacha_new(key + CHACHA_KEY_LEN);
		a->mac = EVP_MAC_CTX_new(crypto_poly1305());
		if (!a->main || !a->header || !a->mac) {
			crypto_aead_free(a);
			return -ENOMEM;
		}
	}

	*ap = a;

	return 0;
}

void crypto_aead_free(struct crypto_aead *a)
{
	if (!a)
		return;
	EVP_CIPHER_CTX_free(a->main);
	EVP_CIPHER_CTX_free(a->header);
	EVP_MAC_CTX_free(a->mac);
	OPENSSL_clear_free(a, sizeof(*a));
}

enum crypto_aead_alg crypto_aead_get_alg(const struct crypto_aead *a)
{
	return a->alg;
}

int crypto_aead_length(struct crypto_aead *a, uint32_t seq,
		       const uint8_t *in, size_t in_len, uint32_t *len)
{
	uint8_t p[4];
	int err;

	if (in_len < 4)
		return -EINVAL;

	if (a->alg == CRYPTO_AES256_GCM) {
		memcpy(p, in, 4);
	} else {
		err = chacha_xor(a->header, seq, 0, in, 4, p);
		if (err)
			return err;
	}
	*len = (uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3];

	return 0;
}

int crypto_aead_seal(struct crypto_aead *a, uint32_t seq,
		     const uint8_t *in, size_t n,
		     uint8_t *out, size_t out_len)
{
	int err;

	if (n < 4 || n > SIZE_MAX - TAG_LEN || out_len != n + TAG_LEN)
		return -EINVAL;

	if (a->alg == CRYPTO_AES256_GCM) {
		uint8_t aad[4];

		memcpy(aad, in, 4);
		memmove(out, in, 4);
		err = crypto_gcm_seal(a->key, a->iv, aad, 4, in + 4, n - 4,
				      out + 4, out + n);
		gcm_next_iv(a->iv);
	} else {
		err = chacha_xor(a->header, seq, 0, in, 4, out);
		if (!err)
			err = chacha_xor(a->main, seq, 1, in + 4, n - 4,
					 out + 4);
		if (!err)
			err = chacha_tag(a, seq, out, n, out + n);
	}

	if (err)
		OPENSSL_cleanse(out, out_len);

	return err;
}

int crypto_aead_open(struct crypto_aead *a, uint32_t seq,
		     const uint8_t *in, size_t in_len,
		     uint8_t *out, size_t out_len)
{
	uint8_t tag[TAG_LEN], want[TAG_LEN];
	size_t n;
	int err;

	if (in_len < 4 + TAG_LEN || out_len != in_len - TAG_LEN)
		return -EINVAL;
	n = out_len;

	/* Copied first, since @out may be @in. */
	memcpy(tag, in + n, TAG_LEN);

	if (a->alg == CRYPTO_AES256_GCM) {
		uint8_t aad[4];

		memcpy(aad, in, 4);
		memmove(out, in, 4);
		err = crypto_gcm_open(a->key, a->iv, aad, 4, in + 4, n - 4, tag,
				      out + 4);
		gcm_next_iv(a->iv);
	} else {
		/* The tag is checked before anything is decrypted. */
		err = chacha_tag(a, seq, in, n, want);
		if (!err && !crypto_memeq(tag, want, TAG_LEN))
			err = -EBADMSG;
		if (!err)
			err = chacha_xor(a->header, seq, 0, in, 4, out);
		if (!err)
			err = chacha_xor(a->main, seq, 1, in + 4, n - 4,
					 out + 4);
	}

	if (err)
		OPENSSL_cleanse(out, out_len);

	return err;
}

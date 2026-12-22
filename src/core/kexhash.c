// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <string.h>

#include "core/kex.h"
#include "util/mem.h"

/* Hash @n bytes at @p as an SSH string. */
static int hash_string(struct crypto_hash *hs, const void *p, size_t n)
{
	uint8_t len[BUF_U32_LEN];
	int err;

	if (n > UINT32_MAX)
		return -EINVAL;

	buf_store_u32(len, n);
	err = crypto_hash_update(hs, len, sizeof(len));
	if (!err && n)
		err = crypto_hash_update(hs, p, n);

	return err;
}

int kex_exchange_hash(const struct kex_hash_input *in, uint8_t *h,
		      size_t len)
{
	struct crypto_hash *hs;
	int err;

	if (len != KEX_HASH_LEN)
		return -EINVAL;

	err = crypto_hash_new(&hs, CRYPTO_SHA256);
	if (err)
		return err;

	err = hash_string(hs, in->v_c, strlen(in->v_c));
	if (!err)
		err = hash_string(hs, in->v_s, strlen(in->v_s));

	if (!err)
		err = hash_string(hs, in->i_c, in->i_c_len);

	if (!err)
		err = hash_string(hs, in->i_s, in->i_s_len);

	if (!err)
		err = hash_string(hs, in->k_s, in->k_s_len);

	if (!err)
		err = hash_string(hs, in->c_init, in->c_init_len);

	if (!err)
		err = hash_string(hs, in->s_reply, in->s_reply_len);

	if (!err)
		err = hash_string(hs, in->k, in->k_len);

	if (!err)
		err = crypto_hash_final(hs, h, len);

	crypto_hash_free(hs);

	return err;
}

/*
 * K1 = HASH(K || H || letter || session_id), and each further block
 * HASH(K || H || K1 || ... ), so the material so far is hashed again.
 */
int kex_derive(const uint8_t *k, size_t k_len, const uint8_t *h,
	       const uint8_t *session_id, char letter, uint8_t *out,
	       size_t len)
{
	struct crypto_hash *hs = NULL;
	uint8_t block[KEX_HASH_LEN];
	size_t done = 0, n;
	int err = 0;

	if (letter < 'A' || letter > 'F')
		return -EINVAL;

	while (done < len && !err) {
		err = crypto_hash_new(&hs, CRYPTO_SHA256);
		if (err)
			break;

		err = hash_string(hs, k, k_len);
		if (!err)
			err = crypto_hash_update(hs, h, KEX_HASH_LEN);

		if (!err && !done)
			err = crypto_hash_update(hs, &letter, 1);

		if (!err && !done)
			err = crypto_hash_update(hs, session_id, KEX_HASH_LEN);

		if (!err && done)
			err = crypto_hash_update(hs, out, done);

		if (!err)
			err = crypto_hash_final(hs, block, sizeof(block));

		crypto_hash_free(hs);
		n = len - done < sizeof(block) ? len - done : sizeof(block);

		if (!err)
			memcpy(out + done, block, n);

		done += n;
	}

	mem_wipe(block, sizeof(block));

	if (err)
		mem_wipe(out, len);

	return err;
}

int kex_new_aead(struct crypto_aead **a, enum crypto_aead_alg alg, bool c2s,
		 const uint8_t *k, size_t k_len, const uint8_t *h,
		 const uint8_t *session_id)
{
	uint8_t key[CRYPTO_AEAD_KEY_MAX], iv[CRYPTO_AEAD_IV_MAX];
	size_t key_len = crypto_aead_key_len(alg);
	size_t iv_len = crypto_aead_iv_len(alg);
	int err;

	*a = NULL;

	if (!key_len || key_len > sizeof(key) || iv_len > sizeof(iv))
		return -EINVAL;

	err = kex_derive(k, k_len, h, session_id, c2s ? 'A' : 'B', iv,
			 iv_len);
	if (!err)
		err = kex_derive(k, k_len, h, session_id, c2s ? 'C' : 'D', key,
				 key_len);

	if (!err)
		err = crypto_aead_new(a, alg, key, key_len, iv, iv_len);

	mem_wipe(key, sizeof(key));
	mem_wipe(iv, sizeof(iv));

	return err;
}

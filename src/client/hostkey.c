// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <string.h>

#include "client/hostkey.h"
#include "util/base64.h"
#include "util/mem.h"

#define BYTE_BITS	8

static uint8_t *put_u32(uint8_t *p, uint32_t v)
{
	for (int i = 0; i < HOSTKEY_U32_LEN; i++)
		p[i] = v >> (BYTE_BITS * (HOSTKEY_U32_LEN - 1 - i));

	return p + HOSTKEY_U32_LEN;
}

void hostkey_blob(const uint8_t pub[CRYPTO_SIG_PUB_LEN],
		  uint8_t blob[HOSTKEY_BLOB_LEN])
{
	size_t name_len = strlen(KEX_HOST_KEY_ALG);
	uint8_t *p = put_u32(blob, name_len);

	memcpy(p, KEX_HOST_KEY_ALG, name_len);
	p = put_u32(p + name_len, CRYPTO_SIG_PUB_LEN);
	memcpy(p, pub, CRYPTO_SIG_PUB_LEN);
}

int hostkey_fingerprint(const uint8_t pub[CRYPTO_SIG_PUB_LEN],
			char fp[HOSTKEY_FP_SIZE])
{
	uint8_t blob[HOSTKEY_BLOB_LEN], d[CRYPTO_SHA256_LEN];
	size_t n = strlen(HOSTKEY_FP_PREFIX);
	int err;

	hostkey_blob(pub, blob);
	err = crypto_hash(CRYPTO_SHA256, blob, sizeof(blob), d, sizeof(d));
	if (!err) {
		memcpy(fp, HOSTKEY_FP_PREFIX, n);
		err = base64_encode(fp + n, HOSTKEY_FP_SIZE - n, d, sizeof(d),
				    false);
	}
	if (err)
		fp[0] = '\0';

	return err;
}

int hostkey_base64(const uint8_t pub[CRYPTO_SIG_PUB_LEN],
		   char out[HOSTKEY_BASE64_SIZE])
{
	uint8_t blob[HOSTKEY_BLOB_LEN];

	hostkey_blob(pub, blob);

	return base64_encode(out, HOSTKEY_BASE64_SIZE, blob, sizeof(blob),
			     true);
}

int hostkey_from_base64(const char *s, size_t len,
			uint8_t pub[CRYPTO_SIG_PUB_LEN])
{
	uint8_t blob[HOSTKEY_BLOB_LEN];
	const uint8_t *p;
	size_t n;
	int err;

	err = base64_decode(blob, sizeof(blob), &n, s, len);
	if (err == -EMSGSIZE)
		err = -EBADMSG;
	if (!err)
		err = kex_parse_blob(blob, n, CRYPTO_SIG_PUB_LEN, &p);
	if (!err)
		memcpy(pub, p, CRYPTO_SIG_PUB_LEN);

	return err;
}

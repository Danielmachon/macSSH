// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdint.h>

#include "test.h"
#include "crypto/crypto.h"
#include "util/mem.h"
#include "../../src/crypto/internal.h"
#include "vectors_aead.h"

#define TAG_LEN		CRYPTO_AEAD_TAG_LEN
#define MAX		1024

static uint8_t key[64], iv[12], aad[MAX], msg[MAX], ct[MAX], tag[TAG_LEN];
static uint8_t out[MAX + TAG_LEN], back[MAX + TAG_LEN];

static bool all_zero(const uint8_t *p, size_t n)
{
	for (size_t i = 0; i < n; i++) {
		if (p[i])
			return false;
	}

	return true;
}

TEST(gcm_wycheproof)
{
	for (size_t i = 0; i < ARRAY_SIZE(gcm_vectors); i++) {
		const struct gcm_vector *v = &gcm_vectors[i];
		uint8_t got[TAG_LEN];
		size_t aad_len, n;
		int err;

		CHECK_EQ(test_hex(v->key, key, sizeof(key)), 32);
		CHECK_EQ(test_hex(v->iv, iv, sizeof(iv)), 12);
		aad_len = test_hex(v->aad, aad, sizeof(aad));
		n = test_hex(v->msg, msg, sizeof(msg));
		CHECK_EQ(test_hex(v->ct, ct, sizeof(ct)), n);
		CHECK_EQ(test_hex(v->tag, tag, sizeof(tag)), TAG_LEN);

		if (v->valid) {
			CHECK_EQ(crypto_gcm_seal(key, iv, aad, aad_len, msg, n,
						 out, got), 0);
			CHECK_MEM(out, ct, n);
			CHECK_MEM(got, tag, TAG_LEN);
		}

		memset(out, 0xaa, n);
		err = crypto_gcm_open(key, iv, aad, aad_len, ct, n, tag, out);

		if (v->valid) {
			CHECK_EQ(err, 0);
			CHECK_MEM(out, msg, n);
		} else {
			CHECK_EQ(err, -EBADMSG);
			CHECK(all_zero(out, n));
		}

		if ((v->valid && err) || (!v->valid && err != -EBADMSG))
			fprintf(stderr, "Wycheproof tcId %d\n", v->tc_id);
	}
}

/* A packet whose length field is @n - 4, with a recognisable body. */
static void packet(uint8_t *p, size_t n, uint8_t fill)
{
	p[0] = 0;
	p[1] = 0;
	p[2] = (n - 4) >> 8;
	p[3] = n - 4;

	for (size_t i = 4; i < n; i++)
		p[i] = fill + i;
}

/* RFC 5647: the length is AAD and in clear; the IV counts packets. */
TEST(gcm_packets)
{
	uint8_t p[52], want[52], want_tag[TAG_LEN], next[12];
	static const uint8_t iv0[12] = {
		1, 2, 3, 4, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe
	};
	struct crypto_aead *a, *b;
	uint32_t len;

	memset(key, 0x42, 32);
	CHECK_EQ(crypto_aead_new(&a, CRYPTO_AES256_GCM, key, 32, iv0, 12), 0);
	CHECK_EQ(crypto_aead_new(&b, CRYPTO_AES256_GCM, key, 32, iv0, 12), 0);

	memcpy(next, iv0, 12);

	for (int i = 0; i < 3; i++) {
		packet(p, sizeof(p), i);
		CHECK_EQ(crypto_gcm_seal(key, next, p, 4, p + 4, 48, want,
					 want_tag), 0);
		CHECK_EQ(crypto_aead_seal(a, 99, p, sizeof(p), out,
					  sizeof(p) + TAG_LEN), 0);
		CHECK_MEM(out, p, 4);
		CHECK_MEM(out + 4, want, 48);
		CHECK_MEM(out + 52, want_tag, TAG_LEN);

		CHECK_EQ(crypto_aead_length(b, 0, out, 4, &len), 0);
		CHECK_EQ(len, 48);
		CHECK_EQ(crypto_aead_open(b, 0, out, sizeof(p) + TAG_LEN, back,
					  sizeof(p)), 0);
		CHECK_MEM(back, p, sizeof(p));

		/* fe, ff, then a wrap to 00 that leaves the fixed part. */
		next[11]++;

		if (i == 1)
			memset(next + 4, 0, 8);
	}

	crypto_aead_free(a);
	crypto_aead_free(b);
}

TEST(chacha_draft_example)
{
	uint8_t plain[76], wire[76 + TAG_LEN];
	struct crypto_aead *a;
	uint32_t len;

	CHECK_EQ(test_hex(chacha_key, key, sizeof(key)), 64);
	CHECK_EQ(test_hex(chacha_plain, plain, sizeof(plain)), 76);
	CHECK_EQ(test_hex(chacha_wire, wire, sizeof(wire)), sizeof(wire));

	CHECK_EQ(crypto_aead_new(&a, CRYPTO_CHACHA20_POLY1305, key, 64, NULL,
				 0), 0);
	CHECK_EQ(crypto_aead_seal(a, 7, plain, sizeof(plain), out,
				  sizeof(wire)), 0);
	CHECK_MEM(out, wire, sizeof(wire));

	CHECK_EQ(crypto_aead_length(a, 7, wire, 4, &len), 0);
	CHECK_EQ(len, 0x48);
	CHECK_EQ(crypto_aead_open(a, 7, wire, sizeof(wire), back,
				  sizeof(plain)), 0);
	CHECK_MEM(back, plain, sizeof(plain));

	/* Every byte of the sequence number reaches the nonce. */
	CHECK_EQ(test_hex(chacha_wire_seq, wire, sizeof(wire)), sizeof(wire));
	CHECK_EQ(crypto_aead_seal(a, 0xfedcba98, plain, sizeof(plain), out,
				  sizeof(wire)), 0);
	CHECK_MEM(out, wire, sizeof(wire));
	CHECK_EQ(crypto_aead_open(a, 0xfedcba98, wire, sizeof(wire), back,
				  sizeof(plain)), 0);
	CHECK_MEM(back, plain, sizeof(plain));
	CHECK_EQ(test_hex(chacha_wire, wire, sizeof(wire)), sizeof(wire));

	/* Another sequence number is another nonce. */
	CHECK_EQ(crypto_aead_open(a, 8, wire, sizeof(wire), back,
				  sizeof(plain)), -EBADMSG);
	CHECK_EQ(crypto_aead_length(a, 8, wire, 4, &len), 0);
	CHECK(len != 0x48);
	crypto_aead_free(a);
}

/* Every flipped bit, in length, body or tag, is refused. */
static void check_tampering(enum crypto_aead_alg alg)
{
	size_t klen = crypto_aead_key_len(alg), ivlen = crypto_aead_iv_len(alg);
	uint8_t p[36], wire[36 + TAG_LEN];
	struct crypto_aead *a, *b;

	memset(key, 0x17, sizeof(key));
	memset(iv, 0x29, sizeof(iv));
	packet(p, sizeof(p), 0x30);

	for (size_t bit = 0; bit < 8 * sizeof(wire); bit++) {
		CHECK_EQ(crypto_aead_new(&a, alg, key, klen, iv, ivlen), 0);
		CHECK_EQ(crypto_aead_new(&b, alg, key, klen, iv, ivlen), 0);
		CHECK_EQ(crypto_aead_seal(a, 3, p, sizeof(p), wire,
					  sizeof(wire)), 0);
		wire[bit / 8] ^= 1 << (bit % 8);
		memset(back, 0xaa, sizeof(p));
		CHECK_EQ(crypto_aead_open(b, 3, wire, sizeof(wire), back,
					  sizeof(p)), -EBADMSG);
		CHECK(all_zero(back, sizeof(p)));
		crypto_aead_free(a);
		crypto_aead_free(b);
	}
}

TEST(tampering)
{
	check_tampering(CRYPTO_AES256_GCM);
	check_tampering(CRYPTO_CHACHA20_POLY1305);
}

/* Sealing and opening in place, as the packet layer will. */
static void check_in_place(enum crypto_aead_alg alg)
{
	size_t klen = crypto_aead_key_len(alg), ivlen = crypto_aead_iv_len(alg);
	uint8_t p[68], buf[68 + TAG_LEN];
	struct crypto_aead *a, *b;

	memset(key, 0x5c, sizeof(key));
	memset(iv, 0x3a, sizeof(iv));
	packet(p, sizeof(p), 0x40);
	memcpy(buf, p, sizeof(p));

	CHECK_EQ(crypto_aead_new(&a, alg, key, klen, iv, ivlen), 0);
	CHECK_EQ(crypto_aead_new(&b, alg, key, klen, iv, ivlen), 0);
	CHECK_EQ(crypto_aead_seal(a, 0, buf, sizeof(p), buf, sizeof(buf)), 0);
	CHECK(memcmp(buf + 4, p + 4, sizeof(p) - 4));
	CHECK_EQ(crypto_aead_open(b, 0, buf, sizeof(buf), buf, sizeof(p)), 0);
	CHECK_MEM(buf, p, sizeof(p));
	crypto_aead_free(a);
	crypto_aead_free(b);
}

TEST(in_place)
{
	check_in_place(CRYPTO_AES256_GCM);
	check_in_place(CRYPTO_CHACHA20_POLY1305);
}

TEST(sizes_and_misuse)
{
	struct crypto_aead *a = (void *)1;
	uint8_t p[20 + TAG_LEN];
	uint32_t len;

	CHECK_EQ(crypto_aead_key_len(CRYPTO_AES256_GCM), 32);
	CHECK_EQ(crypto_aead_iv_len(CRYPTO_AES256_GCM), 12);
	CHECK_EQ(crypto_aead_block_len(CRYPTO_AES256_GCM), 16);
	CHECK_EQ(crypto_aead_key_len(CRYPTO_CHACHA20_POLY1305), 64);
	CHECK_EQ(crypto_aead_iv_len(CRYPTO_CHACHA20_POLY1305), 0);
	CHECK_EQ(crypto_aead_block_len(CRYPTO_CHACHA20_POLY1305), 8);
	CHECK_EQ(crypto_aead_key_len(99), 0);
	CHECK_EQ(crypto_aead_block_len(99), 0);

	CHECK_EQ(crypto_aead_new(&a, 99, key, 32, iv, 12), -EINVAL);
	CHECK(!a);
	CHECK_EQ(crypto_aead_new(&a, CRYPTO_AES256_GCM, key, 31, iv, 12),
		 -EINVAL);
	CHECK_EQ(crypto_aead_new(&a, CRYPTO_AES256_GCM, key, 32, iv, 0),
		 -EINVAL);
	CHECK_EQ(crypto_aead_new(&a, CRYPTO_CHACHA20_POLY1305, key, 32, NULL,
				 0), -EINVAL);

	CHECK_EQ(crypto_aead_new(&a, CRYPTO_CHACHA20_POLY1305, key, 64, NULL,
				 0), 0);
	packet(p, 20, 0);
	CHECK_EQ(crypto_aead_length(a, 0, p, 3, &len), -EINVAL);
	CHECK_EQ(crypto_aead_seal(a, 0, p, 3, out, 3 + TAG_LEN), -EINVAL);
	CHECK_EQ(crypto_aead_seal(a, 0, p, 20, out, 20), -EINVAL);
	CHECK_EQ(crypto_aead_seal(a, 0, p, 20, out, 20 + TAG_LEN), 0);
	CHECK_EQ(crypto_aead_open(a, 0, out, 20 + TAG_LEN, back, 19), -EINVAL);
	CHECK_EQ(crypto_aead_open(a, 0, out, 3 + TAG_LEN, back, 3), -EINVAL);
	CHECK_EQ(crypto_aead_open(a, 0, out, TAG_LEN - 1, back, 0), -EINVAL);
	CHECK_EQ(crypto_aead_open(a, 0, out, 20 + TAG_LEN, back, 20), 0);
	crypto_aead_free(a);
	crypto_aead_free(NULL);
}

int main(void)
{
	if (crypto_init()) {
		fprintf(stderr, "crypto_init failed\n");
		return EXIT_FAILURE;
	}

	RUN(gcm_wycheproof);
	RUN(gcm_packets);
	RUN(chacha_draft_example);
	RUN(tampering);
	RUN(in_place);
	RUN(sizes_and_misuse);
	crypto_exit();

	return test_result();
}

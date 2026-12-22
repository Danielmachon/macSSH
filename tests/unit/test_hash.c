// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdint.h>

#include "test.h"
#include "crypto/crypto.h"
#include "util/mem.h"

/* The longest key or data of the RFC 2202 vectors. */
#define HMAC_VECTOR_MAX	80

/* RFC 6234 section 8.5, tests 1 to 4. */
static const struct {
	const char *msg;
	size_t repeat;
	const char *sha256;
	const char *sha512;
} vectors[] = {
	{ "abc", 1,
	  "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
	  "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
	  "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f" },
	{ "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 1,
	  "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
	  NULL },
	{ "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"
	  "hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu", 1,
	  NULL,
	  "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018"
	  "501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909" },
	{ "a", 1000000,
	  "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
	  "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973eb"
	  "de0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b" },
	{ "0123456701234567012345670123456701234567012345670123456701234567",
	  10,
	  "594847328451bdfa85056225462cc1d867d877fb388df0ce35f25ab5562bfbb5",
	  "89d05ba632c699c31231ded4ffc127d5a894dad412c0e024db872d1abd2ba814"
	  "1a0f85072a9be1e2aa04cf33c765cb510813a39cd5a84c4acaa64d3f3fb7bae9" },
};

static void check_vector(enum crypto_hash_alg alg, const char *msg,
			 size_t repeat, const char *hex)
{
	uint8_t want[CRYPTO_HASH_MAX], got[CRYPTO_HASH_MAX];
	size_t len = crypto_hash_len(alg), n = strlen(msg);
	struct crypto_hash *h;

	CHECK_EQ(test_hex(hex, want, sizeof(want)), len);

	/* The whole message at once, then one byte per update. */
	if (repeat == 1) {
		memset(got, 0, sizeof(got));
		CHECK_EQ(crypto_hash(alg, msg, n, got, len), 0);
		CHECK_MEM(got, want, len);
	}

	CHECK_EQ(crypto_hash_new(&h, alg), 0);

	for (size_t r = 0; r < repeat; r++) {
		if (repeat > 1) {
			CHECK_EQ(crypto_hash_update(h, msg, n), 0);
			continue;
		}

		for (size_t i = 0; i < n; i++)
			CHECK_EQ(crypto_hash_update(h, msg + i, 1), 0);
	}

	memset(got, 0, sizeof(got));
	CHECK_EQ(crypto_hash_final(h, got, len), 0);
	CHECK_MEM(got, want, len);
	crypto_hash_free(h);
}

TEST(rfc6234_vectors)
{
	for (size_t i = 0; i < ARRAY_SIZE(vectors); i++) {
		if (vectors[i].sha256)
			check_vector(CRYPTO_SHA256, vectors[i].msg,
				     vectors[i].repeat, vectors[i].sha256);

		if (vectors[i].sha512)
			check_vector(CRYPTO_SHA512, vectors[i].msg,
				     vectors[i].repeat, vectors[i].sha512);
	}
}

TEST(empty_message)
{
	uint8_t want[CRYPTO_SHA256_LEN], got[CRYPTO_SHA256_LEN];
	struct crypto_hash *h;

	/* FIPS 180-4 SHA-256 of the empty string. */
	test_hex("e3b0c44298fc1c149afbf4c8996fb924"
		 "27ae41e4649b934ca495991b7852b855", want, sizeof(want));
	CHECK_EQ(crypto_hash(CRYPTO_SHA256, NULL, 0, got, sizeof(got)), 0);
	CHECK_MEM(got, want, sizeof(want));

	CHECK_EQ(crypto_hash_new(&h, CRYPTO_SHA256), 0);
	CHECK_EQ(crypto_hash_update(h, NULL, 0), 0);
	CHECK_EQ(crypto_hash_final(h, got, sizeof(got)), 0);
	CHECK_MEM(got, want, sizeof(want));
	crypto_hash_free(h);
}

TEST(misuse)
{
	struct crypto_hash *h = (void *)1;
	uint8_t out[CRYPTO_HASH_MAX];

	CHECK_EQ(crypto_hash_len(99), 0);
	CHECK_EQ(crypto_hash_new(&h, 99), -EINVAL);
	CHECK(!h);
	CHECK_EQ(crypto_hash(99, "", 0, out, 32), -EINVAL);
	CHECK_EQ(crypto_hash(CRYPTO_SHA256, "", 0, out, 31), -EINVAL);
	CHECK_EQ(crypto_hash(CRYPTO_SHA512, "", 0, out, 32), -EINVAL);

	CHECK_EQ(crypto_hash_new(&h, CRYPTO_SHA512), 0);
	CHECK_EQ(crypto_hash_final(h, out, CRYPTO_SHA256_LEN), -EINVAL);
	CHECK_EQ(crypto_hash_final(h, out, CRYPTO_SHA512_LEN), 0);
	CHECK_EQ(crypto_hash_update(h, "x", 1), -EINVAL);
	CHECK_EQ(crypto_hash_final(h, out, CRYPTO_SHA512_LEN), -EINVAL);
	crypto_hash_free(h);
	crypto_hash_free(NULL);
}

/* RFC 2202 section 3: key and data as repeated bytes or text. */
static const struct {
	uint8_t key_byte;	/* 0: key is the text at key */
	size_t key_len;
	const char *key;
	uint8_t data_byte;	/* 0: data is the text at data */
	size_t data_len;
	const char *data;
	const char *mac;
} hmac_vectors[] = {
	{ 0x0b, 20, NULL, 0, 0, "Hi There",
	  "b617318655057264e28bc0b6fb378c8ef146be00" },
	{ 0, 4, "Jefe", 0, 0, "what do ya want for nothing?",
	  "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79" },
	{ 0xaa, 20, NULL, 0xdd, 50, NULL,
	  "125d7342b9ac11cd91a39af48aa17b4f63f175d3" },
	{ 0, 25, "\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d"
	  "\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19", 0xcd, 50,
	  NULL, "4c9007f4026250c6bc8414f9bf50c86c2d7235da" },
	{ 0x0c, 20, NULL, 0, 0, "Test With Truncation",
	  "4c1a03424b55e07fe7f27be1d58bb9324a9a5a04" },
	{ 0xaa, 80, NULL, 0, 0,
	  "Test Using Larger Than Block-Size Key - Hash Key First",
	  "aa4ae5e15272d00e95705637ce8a3b55ed402112" },
	{ 0xaa, 80, NULL, 0, 0,
	  "Test Using Larger Than Block-Size Key and Larger Than One "
	  "Block-Size Data",
	  "e8e99d0f45237d786d6bbaa7965c7808bbff1a91" },
};

TEST(hmac_sha1)
{
	for (size_t i = 0; i < ARRAY_SIZE(hmac_vectors); i++) {
		uint8_t key[HMAC_VECTOR_MAX], data[HMAC_VECTOR_MAX];
		size_t data_len = hmac_vectors[i].data_len;
		size_t key_len = hmac_vectors[i].key_len;
		uint8_t want[CRYPTO_HMAC_SHA1_LEN];
		uint8_t got[CRYPTO_HMAC_SHA1_LEN];

		if (hmac_vectors[i].key_byte)
			memset(key, hmac_vectors[i].key_byte, key_len);
		else
			memcpy(key, hmac_vectors[i].key, key_len);

		if (hmac_vectors[i].data_byte) {
			memset(data, hmac_vectors[i].data_byte, data_len);
		} else {
			data_len = strlen(hmac_vectors[i].data);
			memcpy(data, hmac_vectors[i].data, data_len);
		}

		test_hex(hmac_vectors[i].mac, want, sizeof(want));
		CHECK_EQ(crypto_hmac_sha1(key, key_len, data, data_len, got),
			 0);
		CHECK_MEM(got, want, sizeof(want));
	}
}

/* The examples of FIPS 180: before crypto_init() as after it. */
static void sha1(void)
{
	static const struct {
		const char *text, *hash;
	} sums[] = {
		{ "", "da39a3ee5e6b4b0d3255bfef95601890afd80709" },
		{ "abc", "a9993e364706816aba3e25717850c26c9cd0d89d" },
		{ "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
		  "84983e441c3bd26ebaae4aa1f95129e5e54670f1" },
	};

	for (size_t i = 0; i < ARRAY_SIZE(sums); i++) {
		uint8_t want[CRYPTO_SHA1_LEN], got[CRYPTO_SHA1_LEN];
		const char *text = sums[i].text;

		test_hex(sums[i].hash, want, sizeof(want));
		CHECK_EQ(crypto_sha1(text, strlen(text), got), 0);
		CHECK_MEM(got, want, sizeof(want));
	}
}

int main(void)
{
	uint8_t mac[CRYPTO_HMAC_SHA1_LEN];

	/* Nothing else works before crypto_init(). */
	CHECK_EQ(crypto_hmac_sha1("k", 1, "m", 1, mac), -EINVAL);
	sha1();

	if (crypto_init()) {
		fprintf(stderr, "crypto_init failed\n");
		return EXIT_FAILURE;
	}

	RUN(rfc6234_vectors);
	RUN(empty_message);
	RUN(misuse);
	RUN(hmac_sha1);
	sha1();
	crypto_exit();

	return test_result();
}

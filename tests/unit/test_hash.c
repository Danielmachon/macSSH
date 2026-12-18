// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdint.h>

#include "test.h"
#include "crypto/crypto.h"
#include "util/mem.h"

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
	uint8_t out[CRYPTO_HASH_MAX];
	struct crypto_hash *h = (void *)1;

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

int main(void)
{
	if (crypto_init()) {
		fprintf(stderr, "crypto_init failed\n");
		return EXIT_FAILURE;
	}
	RUN(rfc6234_vectors);
	RUN(empty_message);
	RUN(misuse);
	crypto_exit();

	return test_result();
}

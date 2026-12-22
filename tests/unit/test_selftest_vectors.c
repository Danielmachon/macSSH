// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * The self-test data in src/crypto is a copy of these test vectors, as
 * bytes, with digests in place of large outputs. Check that the two do
 * not drift apart.
 */

#include <stdbool.h>
#include <stdint.h>

#include "test.h"
#include "crypto/crypto.h"
#include "util/mem.h"
#include "../../src/crypto/selftest_vectors.h"

/* Only some of each vector file is copied. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-const-variable"
#include "vectors_aead.h"
#include "vectors_kem.h"
#include "vectors_sig.h"
#pragma GCC diagnostic pop

static uint8_t buf[8192];

/* The @len bytes of @copy are the hex strings given, joined. */
static void check_copy(const char *what, const uint8_t *copy, size_t len,
		       const char *const *hex, size_t nhex)
{
	size_t n = 0;

	for (size_t i = 0; i < nhex; i++)
		n += test_hex(hex[i], buf + n, sizeof(buf) - n);

	if (n != len || memcmp(copy, buf, n)) {
		fprintf(stderr, "self-test copy of %s differs\n", what);
		test_failures++;
	}
}

/* @digest is the SHA-256 of the hex strings given, joined. */
static void check_digest(const char *what, const uint8_t *digest,
			 const char *const *hex, size_t nhex)
{
	uint8_t d[CRYPTO_SHA256_LEN];
	size_t n = 0;

	for (size_t i = 0; i < nhex; i++)
		n += test_hex(hex[i], buf + n, sizeof(buf) - n);

	CHECK_EQ(crypto_hash(CRYPTO_SHA256, buf, n, d, sizeof(d)), 0);

	if (memcmp(d, digest, sizeof(d))) {
		fprintf(stderr, "self-test digest of %s differs\n", what);
		test_failures++;
	}
}

#define COPY(st, ...)							\
	do {								\
		const char *const h[] = { __VA_ARGS__ };		\
		check_copy(#st, st, sizeof(st), h, ARRAY_SIZE(h));	\
	} while (0)

#define DIGEST(st, ...)							\
	do {								\
		const char *const h[] = { __VA_ARGS__ };		\
		check_digest(#st, st, h, ARRAY_SIZE(h));		\
	} while (0)

TEST(kem)
{
	COPY(st_x25519_a, x25519_a);

	COPY(st_x25519_a_pub, x25519_a_pub);

	COPY(st_x25519_b, x25519_b);

	COPY(st_x25519_b_pub, x25519_b_pub);

	COPY(st_keygen_seed, keygen_d, keygen_z);

	DIGEST(st_keygen_init_sha256, keygen_ek, x25519_a_pub);

	COPY(st_encap_ek, encap_ek);

	COPY(st_encap_m, encap_m);

	DIGEST(st_encap_reply_sha256, encap_c, x25519_b_pub);

	COPY(st_encap_k, hybrid_k);

	COPY(st_decap_dk, decap86_dk);

	COPY(st_decap_c, decap86_c);

	COPY(st_decap_k, decap86_hybrid_k);
}

TEST(sig)
{
	COPY(st_comp_sk, comp_sk);

	DIGEST(st_comp_pk_sha256, comp_pk);

	COPY(st_comp_sig, comp_sig);

	COPY(st_mldsa_sk, sg182_sk);

	COPY(st_mldsa_msg, sg182_msg);

	COPY(st_mldsa_ctx, sg182_ctx);

	COPY(st_mldsa_rnd, sg182_rnd);

	DIGEST(st_mldsa_sig_sha256, sg182_sig);
}

TEST(aead)
{
	const struct gcm_vector *v = NULL;

	for (size_t i = 0; i < ARRAY_SIZE(gcm_vectors); i++) {
		if (gcm_vectors[i].tc_id == 91)
			v = &gcm_vectors[i];
	}

	CHECK(v && v->valid);

	if (v) {
		COPY(st_gcm_key, v->key);

		COPY(st_gcm_iv, v->iv);

		COPY(st_gcm_aad, v->aad);

		COPY(st_gcm_msg, v->msg);

		COPY(st_gcm_ct, v->ct, v->tag);
	}

	COPY(st_chacha_key, chacha_key);

	COPY(st_chacha_plain, chacha_plain);

	COPY(st_chacha_wire, chacha_wire);

	COPY(st_chacha_wire_seq, chacha_wire_seq);
}

/* test_hash checks these against RFC 6234 and RFC 2202. */
TEST(hash)
{
	uint8_t d[CRYPTO_SHA512_LEN];

	CHECK_EQ(crypto_hash(CRYPTO_SHA256, "abc", 3, d, CRYPTO_SHA256_LEN),
		 0);
	CHECK_MEM(d, st_abc_sha256, sizeof(st_abc_sha256));
	CHECK_EQ(crypto_hash(CRYPTO_SHA512, "abc", 3, d, CRYPTO_SHA512_LEN),
		 0);
	CHECK_MEM(d, st_abc_sha512, sizeof(st_abc_sha512));

	COPY(st_hmac_sha1, "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
}

int main(void)
{
	if (crypto_init()) {
		fprintf(stderr, "crypto_init failed\n");
		return EXIT_FAILURE;
	}

	RUN(kem);
	RUN(sig);
	RUN(aead);
	RUN(hash);
	crypto_exit();

	return test_result();
}

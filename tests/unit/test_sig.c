// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdint.h>

#include "test.h"
#include "crypto/crypto.h"
#include "crypto/kat.h"
#include "util/mem.h"
#include "../../src/crypto/internal.h"
#include "vectors_sig.h"

#define PUB_LEN		CRYPTO_SIG_PUB_LEN
#define PRIV_LEN	CRYPTO_SIG_PRIV_LEN
#define SIG_LEN		CRYPTO_SIG_LEN
#define MLDSA_PK_LEN	1312
#define MLDSA_SIG_LEN	2420

static const char msg[] = "The quick brown fox jumps over the lazy dog.";
#define MSG_LEN		(sizeof(msg) - 1)

static uint8_t pub[PUB_LEN], priv[PRIV_LEN], sig[SIG_LEN];

static void load(uint8_t *out, const char *hex, size_t len)
{
	CHECK_EQ(test_hex(hex, out, len), len);
}

TEST(public_key_from_seeds)
{
	uint8_t want[PUB_LEN], got[PUB_LEN];
	struct crypto_sig_key *k;

	load(priv, mldsa_seed, 32);
	load(priv + 32, ed25519_seed, 32);
	load(want, mldsa_pk, MLDSA_PK_LEN);
	load(want + MLDSA_PK_LEN, ed25519_pk, 32);

	CHECK_EQ(crypto_sig_key_new(&k, priv, sizeof(priv)), 0);
	CHECK_EQ(crypto_sig_key_public(k, got, sizeof(got)), 0);
	CHECK_MEM(got, want, PUB_LEN);
	CHECK_EQ(crypto_sig_key_public(k, got, PUB_LEN - 1), -EINVAL);
	crypto_sig_key_free(k);
}

TEST(composite_known_answer)
{
	struct crypto_sig_key *k;
	uint8_t got[PUB_LEN];

	load(pub, comp_pk, PUB_LEN);
	load(priv, comp_sk, PRIV_LEN);
	CHECK_EQ(crypto_sig_key_new(&k, priv, sizeof(priv)), 0);
	CHECK_EQ(crypto_sig_key_public(k, got, sizeof(got)), 0);
	CHECK_MEM(got, pub, PUB_LEN);
	crypto_sig_key_free(k);

	load(sig, comp_sig, SIG_LEN);
	CHECK_EQ(crypto_sig_verify(pub, PUB_LEN, msg, MSG_LEN, sig, SIG_LEN),
		 0);

	/* Signed with a context string: not valid for SSH. */
	load(sig, comp_sig_ctx, SIG_LEN);
	CHECK_EQ(crypto_sig_verify(pub, PUB_LEN, msg, MSG_LEN, sig, SIG_LEN),
		 -EBADMSG);
}

/*
 * ML-DSA-44 signing on its own against NIST's answers, through the same
 * parameter code as the composite: deterministic, and hedged with a
 * fixed rnd as crypto_sig_sign() is with fresh randomness.
 */
static void check_mldsa_sign(const char *sk_hex, const char *msg_hex,
			     const char *ctx_hex, const char *rnd_hex,
			     const char *sig_hex)
{
	static uint8_t sk[CRYPTO_MLDSA_SK_LEN], m[16], ctx[255], rnd[32];
	static uint8_t want[MLDSA_SIG_LEN], got[MLDSA_SIG_LEN];
	size_t msg_len, ctx_len;

	load(sk, sk_hex, sizeof(sk));
	msg_len = test_hex(msg_hex, m, sizeof(m));
	ctx_len = test_hex(ctx_hex, ctx, sizeof(ctx));

	if (rnd_hex)
		load(rnd, rnd_hex, sizeof(rnd));

	load(want, sig_hex, sizeof(want));

	CHECK_EQ(crypto_mldsa_sign_kat(sk, ctx, ctx_len, rnd_hex ? rnd : NULL,
				       m, msg_len, got), 0);
	CHECK_MEM(got, want, sizeof(want));

	/* The context string counts. */
	CHECK_EQ(crypto_mldsa_sign_kat(sk, ctx, ctx_len - 1,
				       rnd_hex ? rnd : NULL, m, msg_len,
				       got), 0);
	CHECK(memcmp(got, want, sizeof(want)));
	CHECK_EQ(crypto_mldsa_sign_kat(sk, ctx, 256, NULL, m, msg_len, got),
		 -EINVAL);
}

TEST(mldsa_known_answer)
{
	check_mldsa_sign(sg6_sk, sg6_msg, sg6_ctx, NULL, sg6_sig);
	check_mldsa_sign(sg182_sk, sg182_msg, sg182_ctx, sg182_rnd,
			 sg182_sig);
}

/* Any flipped bit in the key, signature or message is refused. */
TEST(tampering)
{
	static const size_t at[] = { 0, MLDSA_SIG_LEN - 1, MLDSA_SIG_LEN,
				     SIG_LEN - 1 };
	static const size_t pk_at[] = { 0, MLDSA_PK_LEN - 1, MLDSA_PK_LEN,
					PUB_LEN - 1 };
	char m[MSG_LEN];

	load(pub, comp_pk, PUB_LEN);
	load(sig, comp_sig, SIG_LEN);

	for (size_t i = 0; i < ARRAY_SIZE(at); i++) {
		sig[at[i]] ^= 0x01;
		CHECK_EQ(crypto_sig_verify(pub, PUB_LEN, msg, MSG_LEN, sig,
					   SIG_LEN), -EBADMSG);
		sig[at[i]] ^= 0x01;
	}

	for (size_t i = 0; i < ARRAY_SIZE(pk_at); i++) {
		pub[pk_at[i]] ^= 0x01;
		CHECK_EQ(crypto_sig_verify(pub, PUB_LEN, msg, MSG_LEN, sig,
					   SIG_LEN), -EBADMSG);
		pub[pk_at[i]] ^= 0x01;
	}

	memcpy(m, msg, MSG_LEN);
	m[MSG_LEN - 1] = '!';
	CHECK_EQ(crypto_sig_verify(pub, PUB_LEN, m, MSG_LEN, sig, SIG_LEN),
		 -EBADMSG);
	CHECK_EQ(crypto_sig_verify(pub, PUB_LEN, msg, MSG_LEN - 1, sig,
				   SIG_LEN), -EBADMSG);
	CHECK_EQ(crypto_sig_verify(pub, PUB_LEN, msg, MSG_LEN, sig, SIG_LEN),
		 0);
}

/* Each half is checked: a valid half from another key does not pass. */
TEST(both_halves_must_verify)
{
	uint8_t priv2[PRIV_LEN], pub2[PUB_LEN], sig2[SIG_LEN], mix[SIG_LEN];
	struct crypto_sig_key *k;

	load(pub, comp_pk, PUB_LEN);
	load(sig, comp_sig, SIG_LEN);
	CHECK_EQ(crypto_sig_key_generate(&k, priv2, sizeof(priv2)), 0);
	CHECK_EQ(crypto_sig_key_public(k, pub2, sizeof(pub2)), 0);
	CHECK_EQ(crypto_sig_sign(k, msg, MSG_LEN, sig2, sizeof(sig2)), 0);
	crypto_sig_key_free(k);

	/*
	 * ML-DSA half from the vector, Ed25519 half from the fresh key:
	 * each key sees one wrong half.
	 */
	memcpy(mix, sig, MLDSA_SIG_LEN);
	memcpy(mix + MLDSA_SIG_LEN, sig2 + MLDSA_SIG_LEN, 64);
	CHECK_EQ(crypto_sig_verify(pub, PUB_LEN, msg, MSG_LEN, mix, SIG_LEN),
		 -EBADMSG);
	CHECK_EQ(crypto_sig_verify(pub2, PUB_LEN, msg, MSG_LEN, mix, SIG_LEN),
		 -EBADMSG);
	CHECK_EQ(crypto_sig_verify(pub2, PUB_LEN, msg, MSG_LEN, sig2, SIG_LEN),
		 0);
}

TEST(sign_and_verify)
{
	struct crypto_sig_key *k;
	uint8_t sig2[SIG_LEN];

	load(priv, comp_sk, PRIV_LEN);
	load(pub, comp_pk, PUB_LEN);
	CHECK_EQ(crypto_sig_key_new(&k, priv, sizeof(priv)), 0);

	CHECK_EQ(crypto_sig_sign(k, msg, MSG_LEN, sig, sizeof(sig)), 0);
	CHECK_EQ(crypto_sig_verify(pub, PUB_LEN, msg, MSG_LEN, sig, SIG_LEN),
		 0);

	/* Hedged ML-DSA differs each time; Ed25519 never does. */
	CHECK_EQ(crypto_sig_sign(k, msg, MSG_LEN, sig2, sizeof(sig2)), 0);
	CHECK(memcmp(sig, sig2, MLDSA_SIG_LEN));
	CHECK_MEM(sig + MLDSA_SIG_LEN, sig2 + MLDSA_SIG_LEN, 64);

	CHECK_EQ(crypto_sig_sign_deterministic(k, msg, MSG_LEN, sig,
					       sizeof(sig)), 0);
	CHECK_EQ(crypto_sig_sign_deterministic(k, msg, MSG_LEN, sig2,
					       sizeof(sig2)), 0);
	CHECK_MEM(sig, sig2, SIG_LEN);
	CHECK_EQ(crypto_sig_verify(pub, PUB_LEN, msg, MSG_LEN, sig, SIG_LEN),
		 0);

	/* Ed25519 over M' gives the vector's half: M' on the signing side. */
	load(sig2, comp_sig, SIG_LEN);
	CHECK_MEM(sig + MLDSA_SIG_LEN, sig2 + MLDSA_SIG_LEN, 64);

	CHECK_EQ(crypto_sig_sign(k, "", 0, sig, sizeof(sig)), 0);
	CHECK_EQ(crypto_sig_verify(pub, PUB_LEN, "", 0, sig, SIG_LEN), 0);
	crypto_sig_key_free(k);
	crypto_sig_key_free(NULL);
}

TEST(generate)
{
	uint8_t priv2[PRIV_LEN], pub2[PUB_LEN];
	struct crypto_sig_key *k, *k2;

	CHECK_EQ(crypto_sig_key_generate(&k, priv, sizeof(priv)), 0);
	CHECK_EQ(crypto_sig_key_public(k, pub, sizeof(pub)), 0);
	CHECK_EQ(crypto_sig_sign(k, msg, MSG_LEN, sig, sizeof(sig)), 0);
	CHECK_EQ(crypto_sig_verify(pub, PUB_LEN, msg, MSG_LEN, sig, SIG_LEN),
		 0);
	crypto_sig_key_free(k);

	/* The saved seeds give the same key back. */
	CHECK_EQ(crypto_sig_key_new(&k2, priv, sizeof(priv)), 0);
	CHECK_EQ(crypto_sig_key_public(k2, pub2, sizeof(pub2)), 0);
	CHECK_MEM(pub, pub2, PUB_LEN);
	crypto_sig_key_free(k2);

	CHECK_EQ(crypto_sig_key_generate(&k2, priv2, sizeof(priv2)), 0);
	CHECK(memcmp(priv, priv2, PRIV_LEN));
	crypto_sig_key_free(k2);
}

TEST(wrong_lengths)
{
	struct crypto_sig_key *k = (void *)1;

	load(pub, comp_pk, PUB_LEN);
	load(priv, comp_sk, PRIV_LEN);
	load(sig, comp_sig, SIG_LEN);

	CHECK_EQ(crypto_sig_key_new(&k, priv, PRIV_LEN - 1), -EINVAL);
	CHECK(!k);
	CHECK_EQ(crypto_sig_key_generate(&k, priv, PRIV_LEN + 1), -EINVAL);

	CHECK_EQ(crypto_sig_verify(pub, PUB_LEN - 1, msg, MSG_LEN, sig,
				   SIG_LEN), -EBADMSG);
	CHECK_EQ(crypto_sig_verify(pub, PUB_LEN + 1, msg, MSG_LEN, sig,
				   SIG_LEN), -EBADMSG);
	CHECK_EQ(crypto_sig_verify(pub, PUB_LEN, msg, MSG_LEN, sig,
				   SIG_LEN - 1), -EBADMSG);
	CHECK_EQ(crypto_sig_verify(pub, PUB_LEN, msg, MSG_LEN, sig,
				   SIG_LEN + 1), -EBADMSG);

	CHECK_EQ(crypto_sig_key_new(&k, priv, PRIV_LEN), 0);
	memset(sig, 0xaa, sizeof(sig));
	CHECK_EQ(crypto_sig_sign(k, msg, MSG_LEN, sig, SIG_LEN - 1), -EINVAL);
	crypto_sig_key_free(k);
}

int main(void)
{
	if (crypto_init()) {
		fprintf(stderr, "crypto_init failed\n");
		return EXIT_FAILURE;
	}

	RUN(public_key_from_seeds);
	RUN(composite_known_answer);
	RUN(mldsa_known_answer);
	RUN(tampering);
	RUN(both_halves_must_verify);
	RUN(sign_and_verify);
	RUN(generate);
	RUN(wrong_lengths);
	crypto_exit();

	return test_result();
}

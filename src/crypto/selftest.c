// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <string.h>
#include <time.h>

#include "crypto/crypto.h"
#include "crypto/kat.h"
#include "internal.h"
#include "util/mem.h"
#include "selftest_vectors.h"

/* FIPS 203 key generation takes d, then z. */
#define MLKEM_D_LEN	32
#define MLDSA_SIG_LEN	2420
#define ED25519_SIG_LEN	64
/* A byte inside the X25519 share of C_INIT, and of the Ed25519 signature. */
#define X25519_BYTE	16
#define ED25519_BYTE	10
/* The bit flipped in what a broken test takes or gives, and in a forgery. */
#define BREAK_BIT	0x10
#define FORGE_BIT	0x01
#define RANDOM_LEN	32
#define NS_PER_SEC	1000000000

static const char comp_msg[] = "The quick brown fox jumps over the lazy dog.";
#define COMP_MSG_LEN	(sizeof(comp_msg) - 1)

/* Copy an input, with one bit flipped if it is to be broken. */
static void input(uint8_t *dst, const uint8_t *src, size_t n,
		  unsigned int brk)
{
	memcpy(dst, src, n);

	if (brk & CRYPTO_SELFTEST_BREAK_INPUT)
		dst[n / 2] ^= BREAK_BIT;
}

/* Compare an output, with one bit flipped first if it is to be broken. */
static int expect(uint8_t *got, const uint8_t *want, size_t n,
		  unsigned int brk)
{
	if (brk & CRYPTO_SELFTEST_BREAK_OUTPUT)
		got[n / 2] ^= BREAK_BIT;

	return crypto_memeq(got, want, n) ? 0 : -EDOM;
}

/* The same, against the SHA-256 digest of the expected output. */
static int expect_digest(uint8_t *got, size_t n, const uint8_t *want,
			 unsigned int brk)
{
	uint8_t d[CRYPTO_SHA256_LEN];
	int err;

	if (brk & CRYPTO_SELFTEST_BREAK_OUTPUT)
		got[n / 2] ^= BREAK_BIT;

	err = crypto_hash(CRYPTO_SHA256, got, n, d, sizeof(d));
	if (err)
		return err;

	return crypto_memeq(d, want, sizeof(d)) ? 0 : -EDOM;
}

/* A verdict that should be @want, inverted if it is to be broken. */
static int expect_verdict(int err, int want, unsigned int brk)
{
	bool ok = err == want;

	if (brk & CRYPTO_SELFTEST_BREAK_OUTPUT)
		ok = !ok;

	return ok ? 0 : -EDOM;
}

/* An open of a forged packet must fail and leave its output wiped. */
static int expect_refused(int err, const uint8_t *out, size_t n)
{
	if (err != -EBADMSG)
		return err ? err : -EDOM;

	return crypto_all_zero(out, n) ? 0 : -EDOM;
}

static int hash_test(enum crypto_hash_alg alg, const uint8_t *want,
		     unsigned int brk)
{
	uint8_t msg[sizeof(ST_ABC) - 1], out[CRYPTO_HASH_MAX];
	size_t len = crypto_hash_len(alg);
	int err;

	input(msg, (const uint8_t *)ST_ABC, sizeof(msg), brk);
	err = crypto_hash(alg, msg, sizeof(msg), out, len);
	if (err)
		return err;

	return expect(out, want, len, brk);
}

static int st_sha256(unsigned int brk)
{
	return hash_test(CRYPTO_SHA256, st_abc_sha256, brk);
}

static int st_sha512(unsigned int brk)
{
	return hash_test(CRYPTO_SHA512, st_abc_sha512, brk);
}

static int st_hmac(unsigned int brk)
{
	static const char msg[] = "what do ya want for nothing?";
	uint8_t in[sizeof(msg) - 1], out[CRYPTO_HMAC_SHA1_LEN];
	static const char key[] = "Jefe";
	int err;

	input(in, (const uint8_t *)msg, sizeof(in), brk);
	err = crypto_hmac_sha1(key, sizeof(key) - 1, in, sizeof(in), out);
	if (err)
		return err;

	return expect(out, st_hmac_sha1, sizeof(out), brk);
}

/* Two draws are not all zero and differ: the generator is not stuck. */
static int st_random(unsigned int brk)
{
	uint8_t a[RANDOM_LEN], b[RANDOM_LEN];
	int err;

	err = crypto_random(a, sizeof(a));
	if (!err)
		err = crypto_random(b, sizeof(b));

	if (err)
		return err;

	if (brk & CRYPTO_SELFTEST_BREAK_INPUT)
		memcpy(b, a, sizeof(b));

	if (brk & CRYPTO_SELFTEST_BREAK_OUTPUT)
		memset(a, 0, sizeof(a));

	if (crypto_all_zero(a, sizeof(a)) || crypto_all_zero(b, sizeof(b)) ||
	    crypto_memeq(a, b, sizeof(a)))
		return -EDOM;

	return 0;
}

static int st_kem_keygen(unsigned int brk)
{
	uint8_t seed[sizeof(st_keygen_seed)], init[CRYPTO_KEM_INIT_LEN];
	struct crypto_kem *k;
	int err;

	/* Break d: z is only used to reject bad ciphertexts. */
	input(seed, st_keygen_seed, MLKEM_D_LEN, brk);
	memcpy(seed + MLKEM_D_LEN, st_keygen_seed + MLKEM_D_LEN,
	       sizeof(seed) - MLKEM_D_LEN);
	err = crypto_kem_client_new_seeded(&k, seed, st_x25519_a, init,
					   sizeof(init));
	mem_wipe(seed, sizeof(seed));

	if (err)
		return err;

	crypto_kem_free(k);

	return expect_digest(init, sizeof(init), st_keygen_init_sha256, brk);
}

static int st_kem_encaps(unsigned int brk)
{
	uint8_t init[CRYPTO_KEM_INIT_LEN], reply[CRYPTO_KEM_REPLY_LEN];
	uint8_t key[CRYPTO_KEM_K_LEN], m[sizeof(st_encap_m)];
	int err;

	/* Break m: a broken ek could fail the key check instead. */
	memcpy(init, st_encap_ek, MLKEM_PK_LEN);
	memcpy(init + MLKEM_PK_LEN, st_x25519_a_pub, sizeof(st_x25519_a_pub));
	input(m, st_encap_m, sizeof(m), brk);
	err = crypto_kem_server_seeded(init, sizeof(init), m,
				       st_x25519_b, reply, sizeof(reply), key,
				       sizeof(key));
	if (!err)
		err = expect_digest(reply, sizeof(reply),
				    st_encap_reply_sha256, brk);

	if (!err)
		err = expect(key, st_encap_k, sizeof(key), brk);

	mem_wipe(key, sizeof(key));

	return err;
}

static int st_kem_decaps(unsigned int brk)
{
	uint8_t init[CRYPTO_KEM_INIT_LEN], reply[CRYPTO_KEM_REPLY_LEN];
	uint8_t key[CRYPTO_KEM_K_LEN];
	struct crypto_kem *k;
	int err;

	err = crypto_kem_client_new_dk(&k, st_decap_dk, st_x25519_a, init,
				       sizeof(init));
	if (err)
		return err;

	/* Break c: implicit rejection then gives another K. */
	input(reply, st_decap_c, MLKEM_CT_LEN, brk);
	memcpy(reply + MLKEM_CT_LEN, st_x25519_b_pub, sizeof(st_x25519_b_pub));
	err = crypto_kem_client_finish(k, reply, sizeof(reply), key,
				       sizeof(key));
	crypto_kem_free(k);

	if (!err)
		err = expect(key, st_decap_k, sizeof(key), brk);

	mem_wipe(key, sizeof(key));

	return err;
}

/* Fresh keys: both sides derive the same K. */
static int st_kem_pairwise(unsigned int brk)
{
	uint8_t init[CRYPTO_KEM_INIT_LEN], reply[CRYPTO_KEM_REPLY_LEN];
	uint8_t key[CRYPTO_KEM_K_LEN], key2[CRYPTO_KEM_K_LEN];
	struct crypto_kem *k;
	int err;

	err = crypto_kem_client_new(&k, init, sizeof(init));
	if (err)
		return err;

	if (brk & CRYPTO_SELFTEST_BREAK_INPUT)
		init[MLKEM_PK_LEN + X25519_BYTE] ^= BREAK_BIT;

	err = crypto_kem_server(init, sizeof(init), reply, sizeof(reply),
				key, sizeof(key));
	if (!err)
		err = crypto_kem_client_finish(k, reply, sizeof(reply), key2,
					       sizeof(key2));

	crypto_kem_free(k);

	if (!err)
		err = expect(key2, key, sizeof(key), brk);

	mem_wipe(key, sizeof(key));
	mem_wipe(key2, sizeof(key2));

	return err;
}

static int comp_key(struct crypto_sig_key **k, unsigned int brk)
{
	uint8_t sk[sizeof(st_comp_sk)];
	int err;

	input(sk, st_comp_sk, sizeof(sk), brk);
	err = crypto_sig_key_new(k, sk, sizeof(sk));
	mem_wipe(sk, sizeof(sk));

	return err;
}

static int st_sig_keygen(unsigned int brk)
{
	uint8_t pub[CRYPTO_SIG_PUB_LEN];
	struct crypto_sig_key *k;
	int err;

	err = comp_key(&k, brk);
	if (err)
		return err;

	err = crypto_sig_key_public(k, pub, sizeof(pub));
	crypto_sig_key_free(k);

	if (err)
		return err;

	return expect_digest(pub, sizeof(pub), st_comp_pk_sha256, brk);
}

static int st_sig_verify(unsigned int brk)
{
	uint8_t pub[CRYPTO_SIG_PUB_LEN], sig[CRYPTO_SIG_LEN];
	struct crypto_sig_key *k;
	int err;

	err = comp_key(&k, 0);
	if (err)
		return err;

	err = crypto_sig_key_public(k, pub, sizeof(pub));
	crypto_sig_key_free(k);

	if (err)
		return err;

	input(sig, st_comp_sig, sizeof(sig), brk);
	err = crypto_sig_verify(pub, sizeof(pub), comp_msg, COMP_MSG_LEN, sig,
				sizeof(sig));
	err = expect_verdict(err, 0, brk);
	if (err)
		return err;

	/* Each half must verify: break the Ed25519 one. */
	sig[MLDSA_SIG_LEN + ED25519_BYTE] ^= FORGE_BIT;
	err = crypto_sig_verify(pub, sizeof(pub), comp_msg, COMP_MSG_LEN, sig,
				sizeof(sig));

	return expect_verdict(err, -EBADMSG, 0);
}

/*
 * Deterministic signing. Ed25519 always is, so its half must be the
 * vector's; the whole must verify.
 */
static int st_sig_sign(unsigned int brk)
{
	uint8_t pub[CRYPTO_SIG_PUB_LEN], sig[CRYPTO_SIG_LEN];
	struct crypto_sig_key *k;
	int err;

	err = comp_key(&k, brk);
	if (err)
		return err;

	err = crypto_sig_key_public(k, pub, sizeof(pub));
	if (!err)
		err = crypto_sig_sign_deterministic(k, comp_msg, COMP_MSG_LEN,
						    sig, sizeof(sig));

	crypto_sig_key_free(k);

	if (!err)
		err = expect(sig + MLDSA_SIG_LEN, st_comp_sig + MLDSA_SIG_LEN,
			     ED25519_SIG_LEN, brk);

	if (!err)
		err = crypto_sig_verify(pub, sizeof(pub), comp_msg,
					COMP_MSG_LEN, sig, sizeof(sig));

	return err;
}

/* Plain ML-DSA-44 signing, hedged with the vector's rnd. */
static int st_mldsa_sign(unsigned int brk)
{
	uint8_t msg[sizeof(st_mldsa_msg)], sig[MLDSA_SIG_LEN];
	int err;

	input(msg, st_mldsa_msg, sizeof(msg), brk);
	err = crypto_mldsa_sign_kat(st_mldsa_sk, st_mldsa_ctx,
				    sizeof(st_mldsa_ctx), st_mldsa_rnd, msg,
				    sizeof(msg), sig);
	if (err)
		return err;

	return expect_digest(sig, sizeof(sig), st_mldsa_sig_sha256, brk);
}

/* A fresh key signs with hedging; the signature verifies, once. */
static int st_sig_pairwise(unsigned int brk)
{
	uint8_t priv[CRYPTO_SIG_PRIV_LEN], pub[CRYPTO_SIG_PUB_LEN];
	uint8_t sig[CRYPTO_SIG_LEN], msg[COMP_MSG_LEN];
	struct crypto_sig_key *k;
	int err;

	err = crypto_sig_key_generate(&k, priv, sizeof(priv));
	mem_wipe(priv, sizeof(priv));

	if (err)
		return err;

	err = crypto_sig_key_public(k, pub, sizeof(pub));
	if (!err)
		err = crypto_sig_sign(k, comp_msg, COMP_MSG_LEN, sig,
				      sizeof(sig));

	crypto_sig_key_free(k);

	if (err)
		return err;

	input(msg, (const uint8_t *)comp_msg, sizeof(msg), brk);
	err = crypto_sig_verify(pub, sizeof(pub), msg, sizeof(msg), sig,
				sizeof(sig));
	err = expect_verdict(err, 0, brk);
	if (err)
		return err;

	/* Another message must not verify. */
	msg[0] ^= FORGE_BIT;
	err = crypto_sig_verify(pub, sizeof(pub), msg, sizeof(msg), sig,
				sizeof(sig));

	return expect_verdict(err, -EBADMSG, 0);
}

static int st_gcm(unsigned int brk)
{
	uint8_t msg[sizeof(st_gcm_msg)], ct[sizeof(st_gcm_ct)];
	uint8_t back[sizeof(st_gcm_msg)];
	const size_t n = sizeof(msg);
	int err;

	input(msg, st_gcm_msg, n, brk);
	err = crypto_gcm_seal(st_gcm_key, st_gcm_iv, st_gcm_aad,
			      sizeof(st_gcm_aad), msg, n, ct, ct + n);
	if (!err)
		err = expect(ct, st_gcm_ct, sizeof(ct), brk);

	if (!err)
		err = crypto_gcm_open(st_gcm_key, st_gcm_iv, st_gcm_aad,
				      sizeof(st_gcm_aad), st_gcm_ct, n,
				      st_gcm_ct + n, back);

	if (!err)
		err = expect(back, st_gcm_msg, n, 0);

	if (err)
		return err;

	/* A forged tag is refused. */
	memcpy(ct, st_gcm_ct, sizeof(ct));
	ct[n] ^= FORGE_BIT;
	err = crypto_gcm_open(st_gcm_key, st_gcm_iv, st_gcm_aad,
			      sizeof(st_gcm_aad), ct, n, ct + n, back);

	return expect_refused(err, back, n);
}

/* One packet both ways at sequence number @seq. */
static int chacha_packet(struct crypto_aead *a, uint32_t seq,
			 const uint8_t *want, unsigned int brk)
{
	uint8_t plain[sizeof(st_chacha_plain)], wire[sizeof(st_chacha_wire)];
	int err;

	input(plain, st_chacha_plain, sizeof(plain), brk);
	err = crypto_aead_seal(a, seq, plain, sizeof(plain), wire,
			       sizeof(wire));
	if (!err)
		err = expect(wire, want, sizeof(wire), brk);

	if (!err)
		err = crypto_aead_open(a, seq, want, sizeof(wire), plain,
				       sizeof(plain));

	if (!err)
		err = expect(plain, st_chacha_plain, sizeof(plain), 0);

	if (err)
		return err;

	/* A forged tag is refused. */
	memcpy(wire, want, sizeof(wire));
	wire[sizeof(wire) - 1] ^= FORGE_BIT;
	err = crypto_aead_open(a, seq, wire, sizeof(wire), plain,
			       sizeof(plain));

	return expect_refused(err, plain, sizeof(plain));
}

/* The draft's example, and again where every byte of seq counts. */
static int st_chacha(unsigned int brk)
{
	struct crypto_aead *a;
	int err;

	err = crypto_aead_new(&a, CRYPTO_CHACHA20_POLY1305, st_chacha_key,
			      sizeof(st_chacha_key), NULL, 0);
	if (err)
		return err;

	err = chacha_packet(a, ST_CHACHA_SEQ, st_chacha_wire, brk);
	if (!err)
		err = chacha_packet(a, ST_CHACHA_SEQ_HIGH, st_chacha_wire_seq,
				    brk);

	crypto_aead_free(a);

	return err;
}

static const struct {
	const char *name;
	int (*run)(unsigned int brk);
} tests[] = {
	{ "sha256", st_sha256 },
	{ "sha512", st_sha512 },
	{ "hmac-sha1", st_hmac },
	{ "random", st_random },
	{ "mlkem768x25519-keygen", st_kem_keygen },
	{ "mlkem768x25519-encaps", st_kem_encaps },
	{ "mlkem768x25519-decaps", st_kem_decaps },
	{ "mlkem768x25519-pairwise", st_kem_pairwise },
	{ "mldsa44-ed25519-keygen", st_sig_keygen },
	{ "mldsa44-ed25519-verify", st_sig_verify },
	{ "mldsa44-ed25519-sign", st_sig_sign },
	{ "mldsa44-ed25519-pairwise", st_sig_pairwise },
	{ "mldsa44-sign", st_mldsa_sign },
	{ "aes256-gcm", st_gcm },
	{ "chacha20-poly1305", st_chacha },
};

/* Process-wide results of the last run, kept after crypto_exit(). */
static struct {
	int err;
	uint64_t ns;
} results[ARRAY_SIZE(tests)] = {
	[0 ... ARRAY_SIZE(tests) - 1] = { -EAGAIN, 0 },
};

size_t crypto_selftest_count(void)
{
	return ARRAY_SIZE(tests);
}

const char *crypto_selftest_name(size_t i)
{
	return i < ARRAY_SIZE(tests) ? tests[i].name : NULL;
}

int crypto_selftest_result(size_t i, uint64_t *ns)
{
	if (i >= ARRAY_SIZE(tests))
		return -EINVAL;

	if (ns)
		*ns = results[i].ns;

	return results[i].err;
}

int crypto_selftest_run(size_t i, unsigned int brk)
{
	if (i >= ARRAY_SIZE(tests) || !crypto_libctx())
		return -EINVAL;

	return tests[i].run(brk);
}

static uint64_t now_ns(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts))
		return 0;

	return (uint64_t)ts.tv_sec * NS_PER_SEC + ts.tv_nsec;
}

int crypto_selftest_all(void)
{
	int ret = 0;

	for (size_t i = 0; i < ARRAY_SIZE(tests); i++) {
		uint64_t t = now_ns();

		results[i].err = crypto_selftest_run(i, 0);
		results[i].ns = now_ns() - t;

		if (results[i].err && !ret)
			ret = -EDOM;
	}

	return ret;
}

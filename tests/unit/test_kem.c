// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdint.h>

#include "test.h"
#include "crypto/crypto.h"
#include "crypto/kat.h"
#include "util/mem.h"
#include "../../src/crypto/internal.h"
#include "vectors_kem.h"

#define INIT_LEN	CRYPTO_KEM_INIT_LEN
#define REPLY_LEN	CRYPTO_KEM_REPLY_LEN
#define K_LEN		CRYPTO_KEM_K_LEN
#define PK_LEN		1184
#define CT_LEN		1088

static uint8_t buf[2][4096];

/* Decode @hex into one of two scratch buffers and check its length. */
static const uint8_t *hex(int i, const char *s, size_t len)
{
	CHECK_EQ(test_hex(s, buf[i], sizeof(buf[i])), len);

	return buf[i];
}

static bool all_zero(const uint8_t *p, size_t n)
{
	for (size_t i = 0; i < n; i++) {
		if (p[i])
			return false;
	}

	return true;
}

/* C_INIT for the ACVP encapsulation key and Alice's X25519 key. */
static void server_init(uint8_t *init)
{
	memcpy(init, hex(0, encap_ek, PK_LEN), PK_LEN);
	memcpy(init + PK_LEN, hex(0, x25519_a_pub, 32), 32);
}

TEST(client_known_answer)
{
	uint8_t seed[64], init[INIT_LEN];
	struct crypto_kem *k;

	memcpy(seed, hex(0, keygen_d, 32), 32);
	memcpy(seed + 32, hex(0, keygen_z, 32), 32);
	CHECK_EQ(crypto_kem_client_new_seeded(&k, seed, hex(1, x25519_a, 32),
					      init, sizeof(init)), 0);
	CHECK_MEM(init, hex(0, keygen_ek, PK_LEN), PK_LEN);
	CHECK_MEM(init + PK_LEN, hex(0, x25519_a_pub, 32), 32);
	crypto_kem_free(k);
}

TEST(server_known_answer)
{
	uint8_t init[INIT_LEN], reply[REPLY_LEN], key[K_LEN], m[32], b[32];

	server_init(init);
	memcpy(m, hex(0, encap_m, 32), 32);
	memcpy(b, hex(0, x25519_b, 32), 32);
	CHECK_EQ(crypto_kem_server_seeded(init, sizeof(init), m, b, reply,
					  sizeof(reply), key, sizeof(key)), 0);
	CHECK_MEM(reply, hex(0, encap_c, CT_LEN), CT_LEN);
	CHECK_MEM(reply + CT_LEN, hex(0, x25519_b_pub, 32), 32);
	CHECK_MEM(key, hex(0, hybrid_k, K_LEN), K_LEN);
}

/* The vectors' K is SHA-256(K_PQ || K_CL) of the parts they list. */
TEST(hybrid_k)
{
	uint8_t both[64], k[K_LEN];

	memcpy(both, hex(0, encap_k, 32), 32);
	memcpy(both + 32, hex(0, x25519_k, 32), 32);
	CHECK_EQ(crypto_hash(CRYPTO_SHA256, both, 64, k, K_LEN), 0);
	CHECK_MEM(k, hex(0, hybrid_k, K_LEN), K_LEN);
}

/*
 * The client against ACVP decapsulation cases: a valid ciphertext, and
 * a modified one that gives the FIPS 203 implicit rejection secret.
 */
static void check_decap(const char *dk, const char *c, const char *k)
{
	uint8_t init[INIT_LEN], reply[REPLY_LEN], key[K_LEN];
	struct crypto_kem *kem;

	CHECK_EQ(crypto_kem_client_new_dk(&kem, hex(0, dk, 2400),
					  hex(1, x25519_a, 32), init,
					  sizeof(init)), 0);
	CHECK_MEM(init + PK_LEN, hex(0, x25519_a_pub, 32), 32);
	memcpy(reply, hex(0, c, CT_LEN), CT_LEN);
	memcpy(reply + CT_LEN, hex(0, x25519_b_pub, 32), 32);
	CHECK_EQ(crypto_kem_client_finish(kem, reply, sizeof(reply), key,
					  sizeof(key)), 0);
	CHECK_MEM(key, hex(0, k, K_LEN), K_LEN);
	crypto_kem_free(kem);
}

TEST(client_decapsulation)
{
	check_decap(decap86_dk, decap86_c, decap86_hybrid_k);
	check_decap(decap87_dk, decap87_c, decap87_hybrid_k);
}

TEST(all_zero)
{
	uint8_t p[32] = { 0 };

	CHECK(crypto_all_zero(p, sizeof(p)));
	CHECK(crypto_all_zero(p, 0));

	for (size_t i = 0; i < sizeof(p); i++) {
		p[i] = 0x80;
		CHECK(!crypto_all_zero(p, sizeof(p)));
		p[i] = 0;
	}
}

TEST(round_trip)
{
	uint8_t init[INIT_LEN], reply[REPLY_LEN], kc[K_LEN], ks[K_LEN];
	struct crypto_kem *k, *k2;
	uint8_t init2[INIT_LEN];

	CHECK_EQ(crypto_kem_client_new(&k, init, sizeof(init)), 0);
	CHECK_EQ(crypto_kem_client_new(&k2, init2, sizeof(init2)), 0);
	CHECK(memcmp(init, init2, sizeof(init)));
	crypto_kem_free(k2);

	CHECK_EQ(crypto_kem_server(init, sizeof(init), reply, sizeof(reply),
				   ks, sizeof(ks)), 0);
	CHECK_EQ(crypto_kem_client_finish(k, reply, sizeof(reply), kc,
					  sizeof(kc)), 0);
	CHECK_MEM(kc, ks, K_LEN);
	CHECK(!all_zero(kc, K_LEN));

	/* One use only. */
	CHECK_EQ(crypto_kem_client_finish(k, reply, sizeof(reply), kc,
					  sizeof(kc)), -EINVAL);
	crypto_kem_free(k);
	crypto_kem_free(NULL);
}

/* A flipped bit in either half of S_REPLY gives the client another K. */
TEST(tampered_reply)
{
	static const size_t flips[] = { 0, CT_LEN - 1, CT_LEN, REPLY_LEN - 2 };
	uint8_t init[INIT_LEN], reply[REPLY_LEN], kc[K_LEN], ks[K_LEN];
	struct crypto_kem *k;

	for (size_t i = 0; i < ARRAY_SIZE(flips); i++) {
		CHECK_EQ(crypto_kem_client_new(&k, init, sizeof(init)), 0);
		CHECK_EQ(crypto_kem_server(init, sizeof(init), reply,
					   sizeof(reply), ks, sizeof(ks)), 0);
		reply[flips[i]] ^= 0x04;
		CHECK_EQ(crypto_kem_client_finish(k, reply, sizeof(reply), kc,
						  sizeof(kc)), 0);
		CHECK(memcmp(kc, ks, K_LEN));
		crypto_kem_free(k);
	}
}

TEST(wrong_lengths)
{
	uint8_t init[INIT_LEN + 1], reply[REPLY_LEN + 1], key[K_LEN + 1];
	struct crypto_kem *k = (void *)1;

	CHECK_EQ(crypto_kem_client_new(&k, init, INIT_LEN - 1), -EINVAL);
	CHECK(!k);

	CHECK_EQ(crypto_kem_client_new(&k, init, INIT_LEN), 0);
	CHECK_EQ(crypto_kem_server(init, INIT_LEN - 1, reply, REPLY_LEN,
				   key, K_LEN), -EBADMSG);
	CHECK_EQ(crypto_kem_server(init, INIT_LEN + 1, reply, REPLY_LEN,
				   key, K_LEN), -EBADMSG);
	CHECK_EQ(crypto_kem_server(init, INIT_LEN, reply, REPLY_LEN + 1,
				   key, K_LEN), -EINVAL);
	CHECK_EQ(crypto_kem_server(init, INIT_LEN, reply, REPLY_LEN,
				   key, K_LEN - 1), -EINVAL);
	CHECK_EQ(crypto_kem_server(init, INIT_LEN, reply, REPLY_LEN,
				   key, K_LEN), 0);

	CHECK_EQ(crypto_kem_client_finish(k, reply, REPLY_LEN, key, K_LEN + 1),
		 -EINVAL);
	CHECK_EQ(crypto_kem_client_finish(k, reply, REPLY_LEN + 1, key, K_LEN),
		 -EBADMSG);
	crypto_kem_free(k);

	CHECK_EQ(crypto_kem_client_new(&k, init, INIT_LEN), 0);
	CHECK_EQ(crypto_kem_client_finish(k, reply, REPLY_LEN - 1, key, K_LEN),
		 -EBADMSG);
	crypto_kem_free(k);
}

/* FIPS 203 section 7.2: coefficients of the key must be below q. */
TEST(encapsulation_key_check)
{
	uint8_t init[INIT_LEN], reply[REPLY_LEN], key[K_LEN];

	memcpy(init + PK_LEN, hex(0, x25519_a_pub, 32), 32);

	memcpy(init, hex(0, ek_good, PK_LEN), PK_LEN);
	CHECK_EQ(crypto_kem_server(init, sizeof(init), reply, sizeof(reply),
				   key, sizeof(key)), 0);

	memcpy(init, hex(0, ek_bad, PK_LEN), PK_LEN);
	memset(reply, 0xaa, sizeof(reply));
	memset(key, 0xaa, sizeof(key));
	CHECK_EQ(crypto_kem_server(init, sizeof(init), reply, sizeof(reply),
				   key, sizeof(key)), -EBADMSG);
	CHECK(all_zero(reply, sizeof(reply)));
	CHECK(all_zero(key, sizeof(key)));
}

/*
 * X25519 public keys of small order give an all-zero secret (RFC 7748
 * section 6.1): u = 0, u = 1, and a point of order 8 from the list at
 * https://cr.yp.to/ecdh.html. OpenSSL refuses these itself; the check
 * in kem.c does not rely on that and is tested on its own.
 */
static const char *const low_order[] = {
	"0000000000000000000000000000000000000000000000000000000000000000",
	"0100000000000000000000000000000000000000000000000000000000000000",
	"e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
};

TEST(x25519_low_order)
{
	uint8_t init[INIT_LEN], reply[REPLY_LEN], key[K_LEN];
	struct crypto_kem *k;

	for (size_t i = 0; i < ARRAY_SIZE(low_order); i++) {
		server_init(init);
		memcpy(init + PK_LEN, hex(0, low_order[i], 32), 32);
		memset(key, 0xaa, sizeof(key));
		CHECK_EQ(crypto_kem_server(init, sizeof(init), reply,
					   sizeof(reply), key, sizeof(key)),
			 -EBADMSG);
		CHECK(all_zero(key, sizeof(key)));

		CHECK_EQ(crypto_kem_client_new(&k, init, sizeof(init)), 0);
		CHECK_EQ(crypto_kem_server(init, sizeof(init), reply,
					   sizeof(reply), key, sizeof(key)), 0);
		memcpy(reply + CT_LEN, hex(0, low_order[i], 32), 32);
		memset(key, 0xaa, sizeof(key));
		CHECK_EQ(crypto_kem_client_finish(k, reply, sizeof(reply), key,
						  sizeof(key)), -EBADMSG);
		CHECK(all_zero(key, sizeof(key)));
		crypto_kem_free(k);
	}
}

int main(void)
{
	if (crypto_init()) {
		fprintf(stderr, "crypto_init failed\n");
		return EXIT_FAILURE;
	}

	RUN(client_known_answer);
	RUN(server_known_answer);
	RUN(hybrid_k);
	RUN(client_decapsulation);
	RUN(all_zero);
	RUN(round_trip);
	RUN(tampered_reply);
	RUN(wrong_lengths);
	RUN(encapsulation_key_check);
	RUN(x25519_low_order);
	crypto_exit();

	return test_result();
}

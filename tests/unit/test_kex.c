// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdbool.h>

#include "test.h"
#include "core/kex.h"
#include "core/ssh.h"
#include "crypto/crypto.h"
#include "util/mem.h"

/* The server lists of OpenSSH 10.6p2 with an ML-DSA host key. */
#define OPENSSH_CIPHERS	"chacha20-poly1305@openssh.com," \
			"aes128-gcm@openssh.com,aes256-gcm@openssh.com," \
			"aes128-ctr,aes192-ctr,aes256-ctr"
#define OPENSSH_MACS	"umac-64-etm@openssh.com,hmac-sha2-256-etm@openssh.com"

static const char *const openssh[KEX_LISTS] = {
	[KEX_LIST_KEX] = "mlkem768x25519-sha256,sntrup761x25519-sha512,"
			 "sntrup761x25519-sha512@openssh.com,curve25519-sha256,"
			 "curve25519-sha256@libssh.org,ecdh-sha2-nistp256,"
			 "ecdh-sha2-nistp384,ecdh-sha2-nistp521,ext-info-s,"
			 "kex-strict-s-v00@openssh.com",
	[KEX_LIST_HOST_KEY] = "ssh-mldsa44-ed25519,ssh-ed25519",
	[KEX_LIST_CIPHER_C2S] = OPENSSH_CIPHERS,
	[KEX_LIST_CIPHER_S2C] = OPENSSH_CIPHERS,
	[KEX_LIST_MAC_C2S] = OPENSSH_MACS,
	[KEX_LIST_MAC_S2C] = OPENSSH_MACS,
	[KEX_LIST_COMP_C2S] = "none,zlib@openssh.com",
	[KEX_LIST_COMP_S2C] = "none,zlib@openssh.com",
	[KEX_LIST_LANG_C2S] = "",
	[KEX_LIST_LANG_S2C] = "",
};

/* A server KEXINIT of @lists, with first_kex_packet_follows @follows. */
static size_t server_kexinit(uint8_t *out, size_t max,
			     const char *const *lists, bool follows)
{
	struct buf b;
	size_t len;

	buf_init(&b, max);
	CHECK_EQ(buf_put_u8(&b, SSH_MSG_KEXINIT), 0);
	CHECK_EQ(buf_put_bytes(&b, "0123456789abcdef", 16), 0);

	for (int i = 0; i < KEX_LISTS; i++)
		CHECK_EQ(buf_put_cstring(&b, lists[i]), 0);

	CHECK_EQ(buf_put_bool(&b, follows), 0);
	CHECK_EQ(buf_put_u32(&b, 0), 0);
	len = b.len;
	memcpy(out, b.data, len);
	buf_free(&b);

	return len;
}

static bool list_is(const struct kex_init *ki, enum kex_list l,
		    const char *s)
{
	return ki->list_len[l] == strlen(s) &&
	       !memcmp(ki->list[l], s, ki->list_len[l]);
}

/* Ours, as sent: every list in place, markers only the first time. */
TEST(ours)
{
	static const char *const want[KEX_LISTS] = {
		[KEX_LIST_KEX] = "mlkem768x25519-sha256,ext-info-c,"
				 "kex-strict-c-v00@openssh.com,kex-strict-c",
		[KEX_LIST_HOST_KEY] = "ssh-mldsa44-ed25519",
		[KEX_LIST_CIPHER_C2S] = "aes256-gcm@openssh.com,"
					"chacha20-poly1305@openssh.com",
		[KEX_LIST_CIPHER_S2C] = "aes256-gcm@openssh.com,"
					"chacha20-poly1305@openssh.com",
		[KEX_LIST_MAC_C2S] = "hmac-sha2-256-etm@openssh.com,"
				     "hmac-sha2-256",
		[KEX_LIST_MAC_S2C] = "hmac-sha2-256-etm@openssh.com,"
				     "hmac-sha2-256",
		[KEX_LIST_COMP_C2S] = "none",
		[KEX_LIST_COMP_S2C] = "none",
		[KEX_LIST_LANG_C2S] = "",
		[KEX_LIST_LANG_S2C] = "",
	};
	struct kex_init ki, ki2;
	struct buf b, b2;

	buf_init(&b, 4096);
	buf_init(&b2, 4096);
	CHECK_EQ(kex_put_kexinit(&b, true, false), 0);
	CHECK_EQ(kex_parse_kexinit(b.data, b.len, &ki), 0);

	for (int i = 0; i < KEX_LISTS; i++)
		CHECK(list_is(&ki, i, want[i]));

	CHECK(!ki.first_kex_packet_follows);
	CHECK_EQ(b.data[b.len - 1] | b.data[b.len - 2] | b.data[b.len - 3] |
		 b.data[b.len - 4], 0);

	/* A fresh cookie each time. */
	CHECK_EQ(kex_put_kexinit(&b2, false, false), 0);
	CHECK_EQ(kex_parse_kexinit(b2.data, b2.len, &ki2), 0);
	CHECK(memcmp(ki.cookie, ki2.cookie, 16));
	CHECK(list_is(&ki2, KEX_LIST_KEX, "mlkem768x25519-sha256"));

	for (int i = 1; i < KEX_LISTS; i++)
		CHECK(list_is(&ki2, i, want[i]));

	/* A full buffer leaves it as it was. */
	b2.max = b2.len + 20;
	CHECK_EQ(kex_put_kexinit(&b2, true, false), -EMSGSIZE);
	CHECK_EQ(b2.len, b2.max - 20);
	buf_free(&b);
	buf_free(&b2);
}

/* OpenSSH's server lists: our method, AES-GCM both ways. */
TEST(choose)
{
	const char *lists[KEX_LISTS];
	static uint8_t msg[4096];
	struct kex_algs algs;
	struct kex_init ki;
	size_t len;

	len = server_kexinit(msg, sizeof(msg), openssh, false);
	CHECK_EQ(kex_parse_kexinit(msg, len, &ki), 0);
	CHECK_EQ(kex_choose(&ki, true, &algs), KEX_OK);
	CHECK_EQ(algs.cipher_c2s, CRYPTO_AES256_GCM);
	CHECK_EQ(algs.cipher_s2c, CRYPTO_AES256_GCM);

	/* Each way on its own, by our order. */
	memcpy(lists, openssh, sizeof(lists));
	lists[KEX_LIST_CIPHER_C2S] = "chacha20-poly1305@openssh.com";
	lists[KEX_LIST_CIPHER_S2C] = "aes128-ctr,chacha20-poly1305@openssh.com,"
				     "aes256-gcm@openssh.com";
	len = server_kexinit(msg, sizeof(msg), lists, false);
	CHECK_EQ(kex_parse_kexinit(msg, len, &ki), 0);
	CHECK_EQ(kex_choose(&ki, true, &algs), KEX_OK);
	CHECK_EQ(algs.cipher_c2s, CRYPTO_CHACHA20_POLY1305);
	CHECK_EQ(algs.cipher_s2c, CRYPTO_AES256_GCM);

	/* The standard strict marker does as well; MACs do not matter. */
	lists[KEX_LIST_KEX] = "curve25519-sha256,mlkem768x25519-sha256,"
			      "kex-strict-s";
	lists[KEX_LIST_MAC_C2S] = "";
	lists[KEX_LIST_MAC_S2C] = "hmac-sha1";
	len = server_kexinit(msg, sizeof(msg), lists, false);
	CHECK_EQ(kex_parse_kexinit(msg, len, &ki), 0);
	CHECK_EQ(kex_choose(&ki, true, &algs), KEX_OK);
}

/* Each refusal, and strict KEX needed only the first time. */
TEST(refusals)
{
	const char *lists[KEX_LISTS];
	static uint8_t msg[4096];
	enum kex_refusal later;
	static const struct {
		enum kex_list list;
		const char *value;
		enum kex_refusal why;
	} cases[] = {
		{ KEX_LIST_KEX, "curve25519-sha256,sntrup761x25519-sha512,"
		  "ext-info-s,kex-strict-s-v00@openssh.com", KEX_NO_METHOD },
		/* A name that only starts like ours. */
		{ KEX_LIST_KEX, "mlkem768x25519-sha2560,"
		  "kex-strict-s-v00@openssh.com", KEX_NO_METHOD },
		{ KEX_LIST_KEX, "", KEX_NO_METHOD },
		{ KEX_LIST_HOST_KEY, "ssh-ed25519,rsa-sha2-512",
		  KEX_NO_HOST_KEY },
		{ KEX_LIST_HOST_KEY, "ssh-mldsa87-p384", KEX_NO_HOST_KEY },
		{ KEX_LIST_CIPHER_C2S, "aes128-gcm@openssh.com,aes256-ctr",
		  KEX_NO_CIPHER_C2S },
		{ KEX_LIST_CIPHER_S2C, "aes256-cbc", KEX_NO_CIPHER_S2C },
		{ KEX_LIST_COMP_C2S, "zlib@openssh.com", KEX_NO_COMPRESSION },
		{ KEX_LIST_COMP_S2C, "", KEX_NO_COMPRESSION },
		{ KEX_LIST_KEX, "mlkem768x25519-sha256,ext-info-s",
		  KEX_NO_STRICT },
		/* The client's marker is not the server's. */
		{ KEX_LIST_KEX, "mlkem768x25519-sha256,"
		  "kex-strict-c-v00@openssh.com,kex-strict-c", KEX_NO_STRICT },
	};
	struct kex_algs algs;
	struct kex_init ki;
	size_t len;

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		memcpy(lists, openssh, sizeof(lists));
		lists[cases[i].list] = cases[i].value;
		len = server_kexinit(msg, sizeof(msg), lists, false);
		CHECK_EQ(kex_parse_kexinit(msg, len, &ki), 0);
		CHECK_EQ(kex_choose(&ki, true, &algs), cases[i].why);

		/* Strict KEX counts only in the first exchange. */
		later = cases[i].why;
		if (later == KEX_NO_STRICT)
			later = KEX_OK;

		CHECK_EQ(kex_choose(&ki, false, &algs), later);
		CHECK(strcmp(kex_refusal_str(cases[i].why), "unknown"));
	}

	/* A guess of our method, whose first message is the client's. */
	len = server_kexinit(msg, sizeof(msg), openssh, true);
	CHECK_EQ(kex_parse_kexinit(msg, len, &ki), 0);
	CHECK_EQ(kex_choose(&ki, true, &algs), KEX_GUESS);
	CHECK_EQ(kex_choose(&ki, false, &algs), KEX_GUESS);

	/* A wrong one, by method or by host key type, is to be dropped. */
	for (int i = 0; i < 2; i++) {
		memcpy(lists, openssh, sizeof(lists));

		if (i)
			lists[KEX_LIST_HOST_KEY] = "ssh-ed25519,"
						   "ssh-mldsa44-ed25519";
		else
			lists[KEX_LIST_KEX] = "curve25519-sha256,"
					      "mlkem768x25519-sha256,"
					      "kex-strict-s-v00@openssh.com";

		len = server_kexinit(msg, sizeof(msg), lists, true);
		CHECK_EQ(kex_parse_kexinit(msg, len, &ki), 0);
		CHECK_EQ(kex_choose(&ki, true, &algs), KEX_OK);
		CHECK(algs.drop_guess);
		len = server_kexinit(msg, sizeof(msg), lists, false);
		CHECK_EQ(kex_parse_kexinit(msg, len, &ki), 0);
		CHECK_EQ(kex_choose(&ki, true, &algs), KEX_OK);
		CHECK(!algs.drop_guess);
	}

	CHECK(!strcmp(kex_refusal_str(KEX_HOST_KEY_CHANGED + 1), "unknown"));
}

/* Cut short anywhere, with bytes after it, or not a KEXINIT. */
TEST(malformed)
{
	static uint8_t msg[4096];
	struct kex_init ki;
	size_t len;

	len = server_kexinit(msg, sizeof(msg) - 1, openssh, false);
	for (size_t n = 0; n < len; n++)
		CHECK_EQ(kex_parse_kexinit(msg, n, &ki), -EBADMSG);

	msg[len] = 0;
	CHECK_EQ(kex_parse_kexinit(msg, len + 1, &ki), -EBADMSG);
	CHECK_EQ(kex_parse_kexinit(msg, len, &ki), 0);

	/* The reserved field may hold anything. */
	msg[len - 1] = 7;
	CHECK_EQ(kex_parse_kexinit(msg, len, &ki), 0);

	msg[0] = SSH_MSG_NEWKEYS;
	CHECK_EQ(kex_parse_kexinit(msg, len, &ki), -EBADMSG);
	msg[0] = SSH_MSG_KEXINIT;

	/* An empty name in a list. Any boolean but 0 is true (RFC 4251). */
	len = server_kexinit(msg, sizeof(msg), (const char *const[]){
		"a,,b", "", "", "", "", "", "", "", "", "" }, false);
	CHECK_EQ(kex_parse_kexinit(msg, len, &ki), -EBADMSG);
	len = server_kexinit(msg, sizeof(msg), openssh, false);
	msg[len - 5] = 2;
	CHECK_EQ(kex_parse_kexinit(msg, len, &ki), 0);
	CHECK(ki.first_kex_packet_follows);
}

/* The byte pattern the vectors were made from. */
static void pattern(uint8_t *p, size_t n, unsigned int seed)
{
	for (size_t i = 0; i < n; i++)
		p[i] = (uint8_t)(i * 7 + seed);
}

/*
 * Vectors computed apart from this code, with Python's hashlib, from
 * the patterns and lines below.
 */
static uint8_t i_c[50], i_s[60], k_s[100], c_init[1216], s_reply[1120];
static uint8_t k[32], sid[32];

static const struct kex_hash_input hash_input = {
	.v_c = "SSH-2.0-macSSH_test",
	.v_s = "SSH-2.0-OpenSSH_10.6",
	.i_c = i_c, .i_c_len = sizeof(i_c),
	.i_s = i_s, .i_s_len = sizeof(i_s),
	.k_s = k_s, .k_s_len = sizeof(k_s),
	.c_init = c_init, .c_init_len = sizeof(c_init),
	.s_reply = s_reply, .s_reply_len = sizeof(s_reply),
	.k = k, .k_len = sizeof(k),
};

#define H_HEX	"64710b17a818c0945956277f903c8c91" \
		"67ce69d31fa53fbfe378ffede401beb9"

static void vector_inputs(void)
{
	pattern(i_c, sizeof(i_c), 1);
	pattern(i_s, sizeof(i_s), 2);
	pattern(k_s, sizeof(k_s), 3);
	pattern(c_init, sizeof(c_init), 4);
	pattern(s_reply, sizeof(s_reply), 5);
	pattern(k, sizeof(k), 6);
	pattern(sid, sizeof(sid), 9);
}

TEST(exchange_hash)
{
	uint8_t h[KEX_HASH_LEN], want[KEX_HASH_LEN];
	struct kex_hash_input in = hash_input;

	vector_inputs();
	test_hex(H_HEX, want, sizeof(want));
	CHECK_EQ(kex_exchange_hash(&in, h, sizeof(h)), 0);
	CHECK_MEM(h, want, sizeof(h));
	CHECK_EQ(kex_exchange_hash(&in, h, sizeof(h) - 1), -EINVAL);

	/* Each input counts, and so does where one ends. */
	in.i_c_len--;
	CHECK_EQ(kex_exchange_hash(&in, h, sizeof(h)), 0);
	CHECK(memcmp(h, want, sizeof(h)));
	in = hash_input;
	in.v_s = "SSH-2.0-OpenSSH_10.7";
	CHECK_EQ(kex_exchange_hash(&in, h, sizeof(h)), 0);
	CHECK(memcmp(h, want, sizeof(h)));
}

TEST(derive)
{
	uint8_t h[KEX_HASH_LEN], out[96], want[96];
	static const struct {
		char letter;
		bool rekey;	/* a session ID other than H */
		size_t len;
		const char *hex;
	} cases[] = {
		{ 'A', false, 12, "79174e21710308e8da146c15" },
		{ 'C', false, 32, "b47654fcd652c2c25e1312bc9c66a4c2"
				  "79f012e142a8e791dda5fa4309d31d04" },
		{ 'D', false, 64, "adcb0fc4f99e85c597784ad71ff95838"
				  "30fdaadc064f9b155d705b50dcc6651d"
				  "fb0097a789a417695d06dd6563f0f1f7"
				  "11736beca72cfe86e85026294a288022" },
		{ 'B', true, 12, "acb62e6927d3258bb20ee8d9" },
		{ 'C', true, 64, "983af746323666f28803769916f0f4b6"
				 "9915b0d66f355179b744fd3ceb4f6c42"
				 "e48b1594c40a57e721781e5cef29002e"
				 "f4b48933f227770615f7844ee2f03cea" },
		/* Three blocks: the third hashes both before it. */
		{ 'E', false, 96, "7e3975d5b165fc2e3e7a5e65e0ab4a7c"
				  "8774fe0652763038a78dacc3970454cd"
				  "c04da42d2f6030be5e4665869ca18dc0"
				  "24594a972053649c001bb26f8c5c5d8f"
				  "d6373b87250f32975d6bdc13069f3964"
				  "dc123c16b6452e3fc0ff5b39fb47360f" },
	};

	vector_inputs();
	test_hex(H_HEX, h, sizeof(h));

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		size_t n = test_hex(cases[i].hex, want, sizeof(want));
		const uint8_t *id = h;

		if (cases[i].rekey)
			id = sid;

		CHECK_EQ(n, cases[i].len);
		CHECK_EQ(kex_derive(k, sizeof(k), h, id, cases[i].letter, out,
				    n), 0);
		CHECK_MEM(out, want, n);
	}

	CHECK_EQ(kex_derive(k, sizeof(k), h, h, 'G', out, 8), -EINVAL);
	CHECK_EQ(kex_derive(k, sizeof(k), h, h, '@', out, 8), -EINVAL);
}

/* The ciphers get the derived key and IV for their direction. */
TEST(new_aead)
{
	uint8_t pkt[32] = { 0, 0, 0, 28, 4 }, a_out[48], b_out[48];
	uint8_t h[KEX_HASH_LEN], key[64], iv[12];
	static const struct {
		enum crypto_aead_alg alg;
		bool c2s;
		const char *key, *iv;
	} cases[] = {
		{ CRYPTO_AES256_GCM, true,
		  "b47654fcd652c2c25e1312bc9c66a4c2"
		  "79f012e142a8e791dda5fa4309d31d04",
		  "79174e21710308e8da146c15" },
		{ CRYPTO_CHACHA20_POLY1305, false,
		  "adcb0fc4f99e85c597784ad71ff95838"
		  "30fdaadc064f9b155d705b50dcc6651d"
		  "fb0097a789a417695d06dd6563f0f1f7"
		  "11736beca72cfe86e85026294a288022", "" },
	};

	vector_inputs();
	test_hex(H_HEX, h, sizeof(h));

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		size_t key_len = test_hex(cases[i].key, key, sizeof(key));
		size_t iv_len = test_hex(cases[i].iv, iv, sizeof(iv));
		struct crypto_aead *a, *b;

		CHECK_EQ(kex_new_aead(&a, cases[i].alg, cases[i].c2s, k,
				      sizeof(k), h, h), 0);
		CHECK_EQ(crypto_aead_new(&b, cases[i].alg, key, key_len, iv,
					 iv_len), 0);
		CHECK_EQ(crypto_aead_seal(a, 3, pkt, sizeof(pkt), a_out,
					  sizeof(a_out)), 0);
		CHECK_EQ(crypto_aead_seal(b, 3, pkt, sizeof(pkt), b_out,
					  sizeof(b_out)), 0);
		CHECK_MEM(a_out, b_out, sizeof(a_out));
		crypto_aead_free(a);
		crypto_aead_free(b);
	}

	{
		struct crypto_aead *a = (struct crypto_aead *)1;

		CHECK_EQ(kex_new_aead(&a, 99, true, k, sizeof(k), h, h),
			 -EINVAL);
		CHECK(!a);
	}
}

int main(void)
{
	if (crypto_init()) {
		fprintf(stderr, "crypto_init failed\n");
		return EXIT_FAILURE;
	}

	RUN(ours);
	RUN(choose);
	RUN(refusals);
	RUN(malformed);
	RUN(exchange_hash);
	RUN(derive);
	RUN(new_aead);
	crypto_exit();

	return test_result();
}

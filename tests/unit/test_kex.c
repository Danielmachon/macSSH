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
		[KEX_LIST_MAC_C2S] = "",
		[KEX_LIST_MAC_S2C] = "",
		[KEX_LIST_COMP_C2S] = "none",
		[KEX_LIST_COMP_S2C] = "none",
		[KEX_LIST_LANG_C2S] = "",
		[KEX_LIST_LANG_S2C] = "",
	};
	struct kex_init ki, ki2;
	struct buf b, b2;

	buf_init(&b, 4096);
	buf_init(&b2, 4096);
	CHECK_EQ(kex_put_kexinit(&b, true), 0);
	CHECK_EQ(kex_parse_kexinit(b.data, b.len, &ki), 0);
	for (int i = 0; i < KEX_LISTS; i++)
		CHECK(list_is(&ki, i, want[i]));
	CHECK(!ki.first_kex_packet_follows);
	CHECK_EQ(b.data[b.len - 1] | b.data[b.len - 2] | b.data[b.len - 3] |
		 b.data[b.len - 4], 0);

	/* A fresh cookie each time. */
	CHECK_EQ(kex_put_kexinit(&b2, false), 0);
	CHECK_EQ(kex_parse_kexinit(b2.data, b2.len, &ki2), 0);
	CHECK(memcmp(ki.cookie, ki2.cookie, 16));
	CHECK(list_is(&ki2, KEX_LIST_KEX, "mlkem768x25519-sha256"));
	for (int i = 1; i < KEX_LISTS; i++)
		CHECK(list_is(&ki2, i, want[i]));

	/* A full buffer leaves it as it was. */
	b2.max = b2.len + 20;
	CHECK_EQ(kex_put_kexinit(&b2, true), -EMSGSIZE);
	CHECK_EQ(b2.len, b2.max - 20);
	buf_free(&b);
	buf_free(&b2);
}

/* OpenSSH's server lists: our method, AES-GCM both ways. */
TEST(choose)
{
	static uint8_t msg[4096];
	const char *lists[KEX_LISTS];
	struct kex_init ki;
	struct kex_algs algs;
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
	static uint8_t msg[4096];
	const char *lists[KEX_LISTS];
	struct kex_init ki;
	struct kex_algs algs;
	enum kex_refusal later;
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

	len = server_kexinit(msg, sizeof(msg), openssh, true);
	CHECK_EQ(kex_parse_kexinit(msg, len, &ki), 0);
	CHECK_EQ(kex_choose(&ki, true, &algs), KEX_GUESS);
	CHECK(!strcmp(kex_refusal_str(KEX_GUESS + 1), "unknown"));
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
	crypto_exit();

	return test_result();
}

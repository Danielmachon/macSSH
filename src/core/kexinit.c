// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <string.h>

#include "core/kex.h"
#include "core/ssh.h"
#include "util/mem.h"

#define KEX_COOKIE_LEN	16

/* What the client signals in its first KEXINIT, after the method. */
#define KEX_MARKERS	",ext-info-c,kex-strict-c-v00@openssh.com,kex-strict-c"

/* Either form of the server's strict KEX marker. */
#define KEX_STRICT_S_OPENSSH	"kex-strict-s-v00@openssh.com"
#define KEX_STRICT_S		"kex-strict-s"

static const struct {
	const char *name;
	enum crypto_aead_alg alg;
} ciphers[] = {
	{ KEX_AES256_GCM, CRYPTO_AES256_GCM },
	{ KEX_CHACHA20, CRYPTO_CHACHA20_POLY1305 },
};

static const char *const refusals[] = {
	[KEX_OK] = "agreed",
	[KEX_NO_METHOD] = "no " KEX_METHOD " key exchange",
	[KEX_NO_HOST_KEY] = "no " KEX_HOST_KEY_ALG " host key",
	[KEX_NO_CIPHER_C2S] = "no common cipher, client to server",
	[KEX_NO_CIPHER_S2C] = "no common cipher, server to client",
	[KEX_NO_COMPRESSION] = "no uncompressed mode",
	[KEX_NO_STRICT] = "no strict KEX (Terrapin protection)",
	[KEX_GUESS] = "a guessed key exchange packet",
	[KEX_BAD_HOST_KEY] = "a malformed or other host key",
	[KEX_BAD_SIGNATURE] = "a bad host key signature",
	[KEX_HOST_KEY_REFUSED] = "host key refused",
	[KEX_HOST_KEY_CHANGED] = "host key changed in a rekey",
};

const char *kex_refusal_str(enum kex_refusal why)
{
	if ((size_t)why >= ARRAY_SIZE(refusals))
		return "unknown";

	return refusals[why];
}

/* Our cipher list, the same each way. */
static int put_ciphers(struct buf *out)
{
	char list[64] = "";

	for (size_t i = 0; i < ARRAY_SIZE(ciphers); i++) {
		if (i)
			strcat(list, ",");
		strcat(list, ciphers[i].name);
	}

	return buf_put_cstring(out, list);
}

int kex_put_kexinit(struct buf *out, bool first)
{
	size_t start = out->len;
	uint8_t *cookie;
	int err;

	err = buf_put_u8(out, SSH_MSG_KEXINIT);
	if (!err)
		err = buf_reserve(out, KEX_COOKIE_LEN, &cookie);
	if (!err)
		err = crypto_random(cookie, KEX_COOKIE_LEN);
	if (!err)
		err = buf_put_cstring(out, first ? KEX_METHOD KEX_MARKERS :
					   KEX_METHOD);
	if (!err)
		err = buf_put_cstring(out, KEX_HOST_KEY_ALG);
	for (int i = 0; i < 2 && !err; i++)
		err = put_ciphers(out);
	/* Both ciphers carry their own MAC, so none is offered. */
	for (int i = 0; i < 2 && !err; i++)
		err = buf_put_cstring(out, "");
	for (int i = 0; i < 2 && !err; i++)
		err = buf_put_cstring(out, "none");
	for (int i = 0; i < 2 && !err; i++)
		err = buf_put_cstring(out, "");
	if (!err)
		err = buf_put_bool(out, false);
	if (!err)
		err = buf_put_u32(out, 0);
	if (err)
		out->len = start;

	return err;
}

int kex_parse_kexinit(const uint8_t *payload, size_t len,
		      struct kex_init *ki)
{
	struct rd r;
	uint8_t type;
	uint32_t reserved;
	int err;

	rd_init(&r, payload, len);
	err = rd_u8(&r, &type);
	if (!err && type != SSH_MSG_KEXINIT)
		err = -EBADMSG;
	if (!err)
		err = rd_bytes(&r, KEX_COOKIE_LEN, &ki->cookie);
	for (int i = 0; i < KEX_LISTS && !err; i++)
		err = rd_name_list(&r, &ki->list[i], &ki->list_len[i]);
	if (!err)
		err = rd_bool(&r, &ki->first_kex_packet_follows);
	/* Reserved for extensions: any value is taken. */
	if (!err)
		err = rd_u32(&r, &reserved);
	if (!err)
		err = rd_end(&r);

	return err;
}

static bool has(const struct kex_init *ki, enum kex_list l, const char *name)
{
	return name_list_has(ki->list[l], ki->list_len[l], name);
}

static int choose_cipher(const struct kex_init *ki, enum kex_list l,
			 enum crypto_aead_alg *alg)
{
	for (size_t i = 0; i < ARRAY_SIZE(ciphers); i++) {
		if (has(ki, l, ciphers[i].name)) {
			*alg = ciphers[i].alg;
			return 0;
		}
	}

	return -ENOENT;
}

enum kex_refusal kex_choose(const struct kex_init *ki, bool first,
			    struct kex_algs *algs)
{
	/* Ours is first in our list, so it is chosen if the server has it. */
	if (!has(ki, KEX_LIST_KEX, KEX_METHOD))
		return KEX_NO_METHOD;
	if (!has(ki, KEX_LIST_HOST_KEY, KEX_HOST_KEY_ALG))
		return KEX_NO_HOST_KEY;
	if (choose_cipher(ki, KEX_LIST_CIPHER_C2S, &algs->cipher_c2s))
		return KEX_NO_CIPHER_C2S;
	if (choose_cipher(ki, KEX_LIST_CIPHER_S2C, &algs->cipher_s2c))
		return KEX_NO_CIPHER_S2C;
	if (!has(ki, KEX_LIST_COMP_C2S, "none") ||
	    !has(ki, KEX_LIST_COMP_S2C, "none"))
		return KEX_NO_COMPRESSION;
	if (first && !has(ki, KEX_LIST_KEX, KEX_STRICT_S_OPENSSH) &&
	    !has(ki, KEX_LIST_KEX, KEX_STRICT_S))
		return KEX_NO_STRICT;
	/*
	 * The server never sends the first message of this method, so a
	 * guessed packet from it cannot be right.
	 */
	if (ki->first_kex_packet_follows)
		return KEX_GUESS;

	return KEX_OK;
}

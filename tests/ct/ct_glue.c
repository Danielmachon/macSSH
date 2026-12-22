// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * A constant-time check of macSSH's glue, run under valgrind's memcheck
 * (make ct). Secrets are marked undefined, so that any branch or memory
 * index that depends on them is reported; what the protocol reveals
 * anyway is marked defined again where it comes out. The reports that
 * remain and are accepted are in ct.supp, each with the reason.
 *
 * usage: valgrind --suppressions=tests/ct/ct.supp ct_glue KEYFILE
 */

#define _GNU_SOURCE	/* memmem */
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>

#include "client/keyfile.h"
#include "core/kex.h"
#include "crypto/crypto.h"
#include "util/base64.h"
#include "../../src/crypto/internal.h"

#define SECRET(p, n)	VALGRIND_MAKE_MEM_UNDEFINED(p, n)
#define PUBLIC(p, n)	VALGRIND_MAKE_MEM_DEFINED(p, n)
#define PACKET_LEN	64
#define FILE_MAX	16384
/* The packet length field, and the length it holds. */
#define LENGTH_LEN	4
#define LENGTH_LOW	3
/* Base64: 6 bits a character, 8 a byte. */
#define B64_BITS	6
#define BYTE_BITS	8
#define ARMOUR		"-----"

static int fails;

/* Run @x, whose result is public, and count a failure. */
#define OK(x)								\
	do {								\
		int ret_ = (x);						\
		PUBLIC(&ret_, sizeof(ret_));				\
		if (ret_) {						\
			fprintf(stderr, "%s:%d: %s: %d\n", __FILE__,	\
				__LINE__, #x, ret_);			\
			fails++;					\
		}							\
	} while (0)

static void ct_compare(void)
{
	uint8_t a[CRYPTO_KEM_K_LEN], b[CRYPTO_KEM_K_LEN];
	bool r;

	OK(crypto_random(a, sizeof(a)));

	memcpy(b, a, sizeof(b));
	SECRET(a, sizeof(a));
	SECRET(b, sizeof(b));
	r = crypto_all_zero(a, sizeof(a));
	PUBLIC(&r, sizeof(r));
	r = crypto_memeq(a, b, sizeof(a));
	PUBLIC(&r, sizeof(r));
}

static void ct_hash(void)
{
	uint8_t in[CRYPTO_HASH_MAX], out[CRYPTO_HASH_MAX];

	OK(crypto_random(in, sizeof(in)));

	SECRET(in, sizeof(in));

	OK(crypto_hash(CRYPTO_SHA256, in, sizeof(in), out, CRYPTO_SHA256_LEN));

	OK(crypto_hash(CRYPTO_SHA512, in, sizeof(in), out, CRYPTO_SHA512_LEN));
}

/* K into the key material of every letter, and into both ciphers. */
static void ct_derive(void)
{
	uint8_t k[CRYPTO_KEM_K_LEN], h[CRYPTO_SHA256_LEN];
	uint8_t out[CRYPTO_AEAD_KEY_MAX];
	struct crypto_aead *a;

	OK(crypto_random(k, sizeof(k)));

	OK(crypto_random(h, sizeof(h)));

	SECRET(k, sizeof(k));

	for (char letter = 'A'; letter <= 'F'; letter++)
		OK(kex_derive(k, sizeof(k), h, h, letter, out, sizeof(out)));

	for (int alg = CRYPTO_AES256_GCM; alg <= CRYPTO_CHACHA20_POLY1305;
	     alg++) {
		OK(kex_new_aead(&a, alg, true, k, sizeof(k), h, h));

		crypto_aead_free(a);
	}
}

/* Keys and payload secret; the length is on the wire anyway. */
static void ct_aead(enum crypto_aead_alg alg)
{
	uint8_t pkt[PACKET_LEN], out[PACKET_LEN + CRYPTO_AEAD_TAG_LEN];
	uint8_t key[CRYPTO_AEAD_KEY_MAX], iv[CRYPTO_AEAD_IV_MAX];
	struct crypto_aead *s, *r;
	uint8_t back[PACKET_LEN];
	uint32_t len;

	OK(crypto_random(key, sizeof(key)));

	OK(crypto_random(iv, sizeof(iv)));

	OK(crypto_random(pkt, sizeof(pkt)));

	memset(pkt, 0, LENGTH_LEN);
	pkt[LENGTH_LOW] = PACKET_LEN - LENGTH_LEN;
	SECRET(key, sizeof(key));
	SECRET(iv, sizeof(iv));
	SECRET(pkt + LENGTH_LEN, sizeof(pkt) - LENGTH_LEN);

	OK(crypto_aead_new(&s, alg, key, crypto_aead_key_len(alg), iv,
			   crypto_aead_iv_len(alg)));

	OK(crypto_aead_new(&r, alg, key, crypto_aead_key_len(alg), iv,
			   crypto_aead_iv_len(alg)));

	OK(crypto_aead_seal(s, 0, pkt, sizeof(pkt), out, sizeof(out)));

	/* What goes on the wire. */
	PUBLIC(out, sizeof(out));

	OK(crypto_aead_length(r, 0, out, sizeof(out), &len));

	PUBLIC(&len, sizeof(len));

	OK(crypto_aead_open(r, 0, out, sizeof(out), back, sizeof(back)));

	crypto_aead_free(s);
	crypto_aead_free(r);
}

static void ct_sign(void)
{
	static const char msg[] = "session id and userauth request";
	uint8_t priv[CRYPTO_SIG_PRIV_LEN], sig[CRYPTO_SIG_LEN];
	struct crypto_sig_key *k;

	OK(crypto_random(priv, sizeof(priv)));

	SECRET(priv, sizeof(priv));

	OK(crypto_sig_key_new(&k, priv, sizeof(priv)));

	OK(crypto_sig_sign(k, msg, sizeof(msg), sig, sizeof(sig)));

	crypto_sig_key_free(k);
}

/*
 * The characters of @text that hold only bits of the seeds are marked
 * secret; the rest of the file is structure and the public key. The
 * seeds are found by a first parse in the clear. Those that start or
 * end a line are left out: the line's length is worked out from them
 * (is it a CR?), and would carry their mark into every length after.
 */
static void mark_seeds(char *text, size_t n)
{
	size_t nb = 0, bl, off, first, last;
	static uint8_t blob[FILE_MAX];
	static size_t pos[FILE_MAX];
	static bool inner[FILE_MAX];
	static char body[FILE_MAX];
	struct keyfile kf;
	const uint8_t *at;
	bool skip = false;

	OK(keyfile_parse(text, n, &kf));

	for (size_t i = 0; i < n; i++) {
		if (!i || text[i - 1] == '\n')
			skip = !strncmp(text + i, ARMOUR, strlen(ARMOUR));

		if (!skip && text[i] != '\n' && text[i] != '\r') {
			pos[nb] = i;
			body[nb++] = text[i];
		}
	}

	OK(base64_decode(blob, sizeof(blob), &bl, body, nb));

	at = memmem(blob, bl, kf.priv, sizeof(kf.priv));
	keyfile_wipe(&kf);

	if (!at) {
		fprintf(stderr, "ct_glue: the seeds are not in the file\n");
		fails++;
		return;
	}

	off = at - blob;
	first = (off * BYTE_BITS + B64_BITS - 1) / B64_BITS;
	last = (off + CRYPTO_SIG_PRIV_LEN) * BYTE_BITS / B64_BITS;

	/* Chosen first, so that no mark is read before it is all done. */
	for (size_t c = first; c < last; c++) {
		size_t i = pos[c];

		inner[c] = i && text[i - 1] != '\n' && i + 1 < n &&
			   text[i + 1] != '\n';
	}

	for (size_t c = first; c < last; c++)
		if (inner[c])
			SECRET(text + pos[c], 1);
}

static void ct_keyfile(const char *path)
{
	static char text[FILE_MAX];
	FILE *f = fopen(path, "r");
	struct keyfile kf;
	size_t n;

	if (!f) {
		perror(path);
		fails++;
		return;
	}

	n = fread(text, 1, sizeof(text), f);
	fclose(f);
	mark_seeds(text, n);

	OK(keyfile_parse(text, n, &kf));

	keyfile_wipe(&kf);
}

int main(int argc, char **argv)
{
	if (argc != 2) {
		fputs("usage: ct_glue KEYFILE\n", stderr);
		return EXIT_FAILURE;
	}

	if (crypto_init())
		return EXIT_FAILURE;

	ct_compare();
	ct_hash();
	ct_derive();
	ct_aead(CRYPTO_AES256_GCM);
	ct_aead(CRYPTO_CHACHA20_POLY1305);
	ct_sign();
	ct_keyfile(argv[1]);
	crypto_exit();

	return fails ? EXIT_FAILURE : EXIT_SUCCESS;
}

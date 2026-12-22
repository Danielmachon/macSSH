// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "client/keyfile.h"
#include "core/kex.h"
#include "util/base64.h"
#include "util/buf.h"
#include "util/ct.h"
#include "util/mem.h"

#define KEYFILE_BEGIN	"-----BEGIN OPENSSH PRIVATE KEY-----"
#define KEYFILE_END	"-----END OPENSSH PRIVATE KEY-----"
/* With its NUL, which is part of it. */
#define KEYFILE_MAGIC	"openssh-key-v1"
#define KEYFILE_NONE	"none"
/* The private part of an unprotected file is padded to this. */
#define KEYFILE_BLOCK	8
/* Bits of the mode that let others at a file. */
#define KEYFILE_OTHERS	077

/* The line at @s, of at most @end - @s bytes, without its line end. */
static size_t line_len(const char *s, const char *end, const char **next)
{
	const char *nl = memchr(s, '\n', end - s);
	size_t n;

	n = nl ? (size_t)(nl - s) : (size_t)(end - s);

	*next = nl ? nl + 1 : end;

	if (n && s[n - 1] == '\r')
		n--;

	return n;
}

static bool is_line(const char *s, size_t n, const char *want)
{
	return n == strlen(want) && !memcmp(s, want, n);
}

/*
 * The base64 between the BEGIN and END lines, joined into @b64, which
 * holds @len bytes: its length, or 0 if there is no such part.
 */
static size_t armour(const char *text, size_t len, char *b64)
{
	const char *s = text, *end = text + len, *next;
	size_t n, out = 0;
	bool in = false;

	for (; s < end; s = next) {
		n = line_len(s, end, &next);

		if (!in) {
			in = is_line(s, n, KEYFILE_BEGIN);
			continue;
		}

		if (is_line(s, n, KEYFILE_END))
			return out;

		memcpy(b64 + out, s, n);
		out += n;
	}

	return 0;
}

static bool string_is(const uint8_t *s, size_t n, const char *want)
{
	return n == strlen(want) && !memcmp(s, want, n);
}

/* The public key from the @len bytes at @blob, an ML-DSA blob. */
static int take_public(const uint8_t *blob, size_t len, struct keyfile *k)
{
	const uint8_t *type, *pub;
	size_t type_len;
	struct rd r;

	rd_init(&r, blob, len);
	if (rd_string(&r, &type, &type_len))
		return -EBADMSG;

	if (!string_is(type, type_len, KEX_HOST_KEY_ALG))
		return -ENOKEY;

	if (kex_parse_blob(blob, len, CRYPTO_SIG_PUB_LEN, &pub))
		return -EBADMSG;

	memcpy(k->pub, pub, CRYPTO_SIG_PUB_LEN);

	return 0;
}

/* The private part: checkints, the key, its comment and padding. */
static int take_private(const uint8_t *p, size_t len, struct keyfile *k)
{
	size_t type_len, pub_len, priv_len, comment_len;
	const uint8_t *type, *pub, *priv, *comment;
	uint32_t check1, check2;
	uint8_t pad;
	struct rd r;

	if (len % KEYFILE_BLOCK)
		return -EBADMSG;

	rd_init(&r, p, len);
	if (rd_u32(&r, &check1) || rd_u32(&r, &check2) || check1 != check2 ||
	    rd_string(&r, &type, &type_len))
		return -EBADMSG;

	if (!string_is(type, type_len, KEX_HOST_KEY_ALG))
		return -ENOKEY;

	if (rd_string(&r, &pub, &pub_len) || pub_len != CRYPTO_SIG_PUB_LEN ||
	    memcmp(pub, k->pub, pub_len) ||
	    rd_string(&r, &priv, &priv_len) ||
	    priv_len != CRYPTO_SIG_PRIV_LEN ||
	    rd_string(&r, &comment, &comment_len))
		return -EBADMSG;

	/* Padding 1, 2, 3 and so on, to the end. */
	for (uint8_t want = 1; rd_left(&r); want++) {
		if (rd_u8(&r, &pad) || pad != want || want >= KEYFILE_BLOCK)
			return -EBADMSG;
	}

	memcpy(k->priv, priv, CRYPTO_SIG_PRIV_LEN);

	if (comment_len > KEYFILE_COMMENT_MAX)
		comment_len = KEYFILE_COMMENT_MAX;

	memcpy(k->comment, comment, comment_len);
	k->comment[comment_len] = '\0';

	return 0;
}

/* The public key the private one makes must be the one listed. */
static int check_pair(const struct keyfile *k)
{
	uint8_t pub[CRYPTO_SIG_PUB_LEN];
	struct crypto_sig_key *key;
	int err;

	err = crypto_sig_key_new(&key, k->priv, sizeof(k->priv));
	if (err)
		return err == -ENOMEM ? err : -EBADMSG;

	err = crypto_sig_key_public(key, pub, sizeof(pub));
	crypto_sig_key_free(key);
	CT_PUBLIC(pub, sizeof(pub));

	if (!err && memcmp(pub, k->pub, sizeof(pub)))
		err = -EBADMSG;

	return err;
}

static int parse_blob(const uint8_t *blob, size_t len, struct keyfile *k)
{
	size_t cipher_len, kdf_len, kdf_opts_len, pub_len, priv_len;
	const uint8_t *cipher, *kdf, *kdf_opts, *pub, *priv;
	size_t magic = sizeof(KEYFILE_MAGIC);
	const uint8_t *m;
	struct rd r;
	uint32_t n;
	int err;

	rd_init(&r, blob, len);
	if (rd_bytes(&r, magic, &m) || memcmp(m, KEYFILE_MAGIC, magic) ||
	    rd_string(&r, &cipher, &cipher_len) ||
	    rd_string(&r, &kdf, &kdf_len) ||
	    rd_string(&r, &kdf_opts, &kdf_opts_len))
		return -EBADMSG;

	if (!string_is(cipher, cipher_len, KEYFILE_NONE))
		return -EKEYREJECTED;

	if (!string_is(kdf, kdf_len, KEYFILE_NONE) || kdf_opts_len ||
	    rd_u32(&r, &n) || n != 1 || rd_string(&r, &pub, &pub_len) ||
	    rd_string(&r, &priv, &priv_len) || rd_end(&r))
		return -EBADMSG;

	err = take_public(pub, pub_len, k);
	if (!err)
		err = take_private(priv, priv_len, k);

	if (!err)
		err = check_pair(k);

	return err;
}

int keyfile_parse(const char *text, size_t len, struct keyfile *k)
{
	char *b64 = malloc(len ? len : 1);
	size_t b64_len, blob_len;
	int err = -ENOMEM;
	uint8_t *blob;

	blob = malloc(len ? len : 1);

	memset(k, 0, sizeof(*k));

	if (!b64 || !blob)
		goto out;

	err = -EBADMSG;
	b64_len = armour(text, len, b64);
	if (b64_len && !base64_decode(blob, len, &blob_len, b64, b64_len))
		err = parse_blob(blob, blob_len, k);

out:
	if (b64)
		mem_wipe(b64, len);

	if (blob)
		mem_wipe(blob, len);

	free(b64);
	free(blob);

	if (err)
		keyfile_wipe(k);

	return err;
}

int keyfile_read(const char *path, struct keyfile *k)
{
	struct stat st;
	ssize_t n = 0;
	int err, fd;
	char *text;

	memset(k, 0, sizeof(*k));
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -errno;

	if (fstat(fd, &st)) {
		err = -errno;
		goto out;
	}

	err = -EPERM;

	if (st.st_uid == getuid() && st.st_mode & KEYFILE_OTHERS)
		goto out;

	err = -EFBIG;

	if (st.st_size > KEYFILE_SIZE_MAX)
		goto out;

	err = -ENOMEM;
	text = malloc(st.st_size ? st.st_size : 1);
	if (!text)
		goto out;

	while (n < st.st_size) {
		ssize_t got = read(fd, text + n, st.st_size - n);

		if (got <= 0)
			break;

		n += got;
	}

	err = n < st.st_size ? -EIO : keyfile_parse(text, n, k);
	mem_wipe(text, st.st_size);
	free(text);

out:
	close(fd);

	return err;
}

void keyfile_wipe(struct keyfile *k)
{
	mem_wipe(k, sizeof(*k));
}

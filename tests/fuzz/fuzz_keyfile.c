// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * Private key files. The first byte picks a mode:
 *
 *   0  the input as the file's text
 *   1  the input as the decoded contents, put in base64 between the
 *      BEGIN and END lines
 *
 * Nothing may crash or leak, an error must leave nothing behind, and a
 * key taken must have a comment that ends within it.
 */

#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "client/keyfile.h"
#include "crypto/crypto.h"
#include "util/base64.h"

#define BEGIN	"-----BEGIN OPENSSH PRIVATE KEY-----\n"
#define END	"-----END OPENSSH PRIVATE KEY-----\n"

static bool started;

static void check(const char *text, size_t len)
{
	const uint8_t *p;
	struct keyfile k;
	int err;

	err = keyfile_parse(text, len, &k);
	assert(err == 0 || err == -EBADMSG || err == -ENOKEY ||
	       err == -EKEYREJECTED || err == -ENOMEM);

	if (err) {
		p = (const uint8_t *)&k;

		for (size_t i = 0; i < sizeof(k); i++)
			assert(!p[i]);

		return;
	}

	assert(memchr(k.comment, '\0', sizeof(k.comment)));
	keyfile_wipe(&k);
}

static void armoured(const uint8_t *blob, size_t n)
{
	size_t len = strlen(BEGIN) + BASE64_SIZE(n) + 1 + strlen(END);
	size_t off = strlen(BEGIN);
	char *text = malloc(len);

	assert(text);
	memcpy(text, BEGIN, off);
	assert(base64_encode(text + off, BASE64_SIZE(n), blob, n, true) == 0);
	off += strlen(text + off);
	text[off++] = '\n';
	memcpy(text + off, END, strlen(END));
	off += strlen(END);
	check(text, off);
	free(text);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char *copy;

	if (!started) {
		assert(crypto_init() == 0);
		started = true;
	}

	if (!size)
		return 0;

	/* A copy of the exact size, so that ASan sees any overread. */
	copy = malloc(size - 1 ? size - 1 : 1);
	assert(copy);
	memcpy(copy, data + 1, size - 1);

	if (data[0] & 1)
		armoured((const uint8_t *)copy, size - 1);
	else
		check(copy, size - 1);

	free(copy);

	return 0;
}

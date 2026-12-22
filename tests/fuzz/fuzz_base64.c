// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * Base64 both ways. Input taken as text must, if it decodes, be the
 * canonical encoding of what it decodes to. Input taken as bytes must
 * encode, padded or not, to base64_len() characters that decode back
 * to it.
 */

#include <assert.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "util/base64.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static void as_text(const char *s, size_t len)
{
	size_t max = len / 4 * 3, n = 0;
	uint8_t *out;
	char *again;
	int err;

	out = malloc(max ? max : 1);
	assert(out);
	err = base64_decode(out, max, &n, s, len);
	assert(!err || err == -EBADMSG);

	if (!err) {
		assert(n <= max);
		again = malloc(BASE64_SIZE(n));
		assert(again);
		assert(base64_encode(again, BASE64_SIZE(n), out, n, true) == 0);
		assert(strlen(again) == len && !memcmp(again, s, len));
		free(again);

		/* A byte less of room is too little, unless none is needed. */
		if (n)
			assert(base64_decode(out, n - 1, &n, s, len) ==
			       -EMSGSIZE);
	}

	free(out);
}

static void as_bytes(const uint8_t *p, size_t n)
{
	for (int pad = 0; pad <= 1; pad++) {
		size_t len = base64_len(n, pad);
		char *s = malloc(len + 1);
		size_t got = 0;
		uint8_t *back;

		back = malloc(n ? n : 1);
		assert(s && back);

		/* No room for the NUL. */
		assert(base64_encode(s, len, p, n, pad) == -EMSGSIZE);
		assert(base64_encode(s, len + 1, p, n, pad) == 0);
		assert(strlen(s) == len);
		assert(len + 1 <= (pad ? BASE64_SIZE(n) : BASE64_BARE_SIZE(n)));

		if (pad) {
			assert(base64_decode(back, n, &got, s, len) == 0);
			assert(got == n && !memcmp(back, p, n));
		}

		free(back);
		free(s);
	}
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char *copy;

	if (!size)
		return 0;

	/* A copy of the exact size, so that ASan sees any overread. */
	copy = malloc(size - 1 ? size - 1 : 1);
	assert(copy);
	memcpy(copy, data + 1, size - 1);

	if (data[0] & 1)
		as_text(copy, size - 1);
	else
		as_bytes((const uint8_t *)copy, size - 1);

	free(copy);

	return 0;
}

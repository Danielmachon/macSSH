// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * Text as messages show it, with UTF-8 off and on. Whatever the input,
 * what is shown holds no ASCII or C1 control, no DEL and no character
 * that reorders text, ends a line or cannot be seen: with UTF-8 off it
 * is printable ASCII alone, and with it on any other character must be
 * one that the C library's own UTF-8 decoder takes. Each \xNN stands
 * for a byte that could not be shown, and the input can be had back
 * from the output.
 */

#include <assert.h>
#include <locale.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <wctype.h>

#include "util/log.h"
#include "util/mem.h"

#define ESC_HEX_DIGITS	2
#define HEX		16

/* Characters that must never be shown as themselves. */
static const struct {
	wchar_t first, last;
} hidden[] = {
	{ 0x80, 0x9f },
	{ 0x61c, 0x61c },
	{ 0x200b, 0x200f },
	{ 0x2028, 0x202e },
	{ 0x2060, 0x2064 },
	{ 0x2066, 0x2069 },
	{ 0xfeff, 0xfeff },
	{ 0xe0000, 0xe007f },
};

static int hex_value(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';

	assert(c >= 'a' && c <= 'f');

	return c - 'a' + 10;
}

static void check(const char *out, size_t n, const char *in, bool utf8)
{
	size_t i = 0, j = 0, len = strlen(in);

	while (i < n) {
		unsigned char c = out[i];
		mbstate_t st;
		wchar_t wc;
		size_t k;

		if (c == '\\') {
			assert(i + 1 + ESC_HEX_DIGITS < n &&
			       out[i + 1] == 'x');
			c = hex_value(out[i + 2]) * HEX + hex_value(out[i + 3]);

			/* Only what could not be shown. */
			assert(c < ' ' || c > '~' || c == '\\');
			assert(j < len && (unsigned char)in[j] == c);
			i += 2 + ESC_HEX_DIGITS;
			j++;
			continue;
		}

		if (c < 0x80) {
			assert(c >= ' ' && c <= '~');
			assert(j < len && in[j] == (char)c);
			i++;
			j++;
			continue;
		}

		assert(utf8);
		memset(&st, 0, sizeof(st));
		k = mbrtowc(&wc, out + i, n - i, &st);
		assert(k != (size_t)-1 && k != (size_t)-2 && k > 1);
		assert(!iswcntrl(wc));

		for (size_t h = 0; h < ARRAY_SIZE(hidden); h++)
			assert(wc < hidden[h].first || wc > hidden[h].last);

		assert(j + k <= len && !memcmp(in + j, out + i, k));
		i += k;
		j += k;
	}

	assert(j == len);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char *in = malloc(size + 1);
	static bool ready;
	char *out;
	size_t n;

	out = malloc(LOG_ESC_LEN * size + 1);

	if (!ready) {
		/* The decoder that checks ours. */
		assert(setlocale(LC_CTYPE, "C.UTF-8"));
		ready = true;
	}

	assert(in && out);
	memcpy(in, data, size);
	in[size] = '\0';

	for (int utf8 = 0; utf8 < 2; utf8++) {
		log_set_utf8(utf8);
		n = log_escape(out, in);
		assert(n == strlen(out));
		check(out, n, in, utf8);
	}

	free(in);
	free(out);

	return 0;
}

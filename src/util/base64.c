// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <string.h>

#include "util/base64.h"
#include "util/ct.h"

#define B64_GROUP	3	/* bytes in a group */
#define B64_CHARS	4	/* characters for a group */
#define B64_BITS	6	/* bits a character holds */
#define B64_MASK	((1U << B64_BITS) - 1)
#define B64_PAD		'='
#define B64_PAD_MAX	2	/* a group has at least one byte */
#define BYTE_BITS	8
/* Where each run of the alphabet starts, and its last two characters. */
#define B64_LOWER	26
#define B64_DIGITS	52
#define B64_62		62
#define B64_63		63
#define B64_CHAR_62	'+'
#define B64_CHAR_63	'/'
#define TOP_BIT		31

static const char alphabet[] =
	"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

size_t base64_len(size_t n, bool pad)
{
	if (pad)
		return (n + B64_GROUP - 1) / B64_GROUP * B64_CHARS;

	return (n * B64_CHARS + B64_GROUP - 1) / B64_GROUP;
}

int base64_encode(char *out, size_t size, const void *in, size_t n,
		  bool pad)
{
	const uint8_t *p = in;
	size_t o = 0;

	if (size <= base64_len(n, pad))
		return -EMSGSIZE;

	for (size_t i = 0; i < n; i += B64_GROUP) {
		size_t left = n - i < B64_GROUP ? n - i : B64_GROUP;
		uint32_t v = 0;

		for (size_t j = 0; j < B64_GROUP; j++)
			v = v << BYTE_BITS | (j < left ? p[i + j] : 0);

		/* Each byte makes a character, and one more; then padding. */
		for (size_t j = 0; j < B64_CHARS; j++) {
			int shift = B64_BITS * (B64_CHARS - 1 - j);

			if (j <= left)
				out[o++] = alphabet[v >> shift & B64_MASK];
			else if (pad)
				out[o++] = B64_PAD;
		}
	}

	out[o] = '\0';

	return 0;
}

/*
 * All ones if @lo <= @c <= @hi, else 0, without a branch on @c: both
 * differences wrap, setting the top bit, only inside.
 */
static uint32_t in_range(uint32_t c, uint32_t lo, uint32_t hi)
{
	return 0U - (((lo - 1 - c) & (c - hi - 1)) >> TOP_BIT);
}

/*
 * The value of @c, or -1 if it is not in the alphabet. Private keys are
 * decoded too, so the time taken must not depend on @c: no search, no
 * table, no branch.
 */
static int value(unsigned char c)
{
	uint32_t v = 0, ok = 0, m;

	m = in_range(c, 'A', 'Z');
	v |= m & (c - 'A');
	ok |= m;
	m = in_range(c, 'a', 'z');
	v |= m & (c - 'a' + B64_LOWER);
	ok |= m;
	m = in_range(c, '0', '9');
	v |= m & (c - '0' + B64_DIGITS);
	ok |= m;
	m = in_range(c, B64_CHAR_62, B64_CHAR_62);
	v |= m & B64_62;
	ok |= m;
	m = in_range(c, B64_CHAR_63, B64_CHAR_63);
	v |= m & B64_63;
	ok |= m;

	return (int)(v & ok) - (int)(~ok & 1);
}

/*
 * In constant time but for the padding and the lengths: what is wrong
 * is gathered in @bad and only looked at once.
 */
int base64_decode(uint8_t *out, size_t max, size_t *n, const char *in,
		  size_t len)
{
	uint32_t bad = 0;
	size_t o = 0;

	if (len % B64_CHARS)
		return -EBADMSG;

	for (size_t i = 0; i < len; i += B64_CHARS) {
		const char *g = in + i;
		size_t pads = 0, bytes;
		uint32_t v = 0;

		/* Padding only at the end: "xx==" or "xxx=". */
		while (i + B64_CHARS == len && pads < B64_PAD_MAX &&
		       g[B64_CHARS - 1 - pads] == B64_PAD)
			pads++;

		bytes = B64_GROUP - pads;

		for (size_t j = 0; j < B64_CHARS; j++) {
			int c = j <= bytes ? value(g[j]) : 0;

			bad |= (uint32_t)c >> TOP_BIT;
			v = v << B64_BITS | ((uint32_t)c & B64_MASK);
		}

		/* Canonical: the bits that make no byte are zero. */
		bad |= v & ((1U << (BYTE_BITS * pads)) - 1);

		if (max - o < bytes) {
			CT_PUBLIC(&bad, sizeof(bad));
			return bad ? -EBADMSG : -EMSGSIZE;
		}

		for (size_t j = 0; j < bytes; j++)
			out[o++] = v >> (BYTE_BITS * (B64_GROUP - 1 - j));
	}

	/* Whether it is well formed is public. */
	CT_PUBLIC(&bad, sizeof(bad));
	if (bad)
		return -EBADMSG;

	*n = o;

	return 0;
}

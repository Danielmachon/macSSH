// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <string.h>

#include "util/base64.h"

#define B64_GROUP	3	/* bytes in a group */
#define B64_CHARS	4	/* characters for a group */
#define B64_BITS	6	/* bits a character holds */
#define B64_MASK	((1U << B64_BITS) - 1)
#define B64_PAD		'='
#define B64_PAD_MAX	2	/* a group has at least one byte */
#define BYTE_BITS	8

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

/* The value of @c, or -1 if it is not in the alphabet. */
static int value(char c)
{
	const char *p = c ? strchr(alphabet, c) : NULL;

	return p ? p - alphabet : -1;
}

int base64_decode(uint8_t *out, size_t max, size_t *n, const char *in,
		  size_t len)
{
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

			if (c < 0)
				return -EBADMSG;
			v = v << B64_BITS | c;
		}
		/* Canonical: the bits that make no byte are zero. */
		if (v & ((1U << (BYTE_BITS * pads)) - 1))
			return -EBADMSG;
		if (max - o < bytes)
			return -EMSGSIZE;
		for (size_t j = 0; j < bytes; j++)
			out[o++] = v >> (BYTE_BITS * (B64_GROUP - 1 - j));
	}
	*n = o;

	return 0;
}

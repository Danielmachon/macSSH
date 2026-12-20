/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_UTIL_BASE64_H
#define MACSSH_UTIL_BASE64_H

/*
 * Base64, RFC 4648 section 4, as OpenSSH writes it in key files and
 * known_hosts: padded, no line breaks. Fingerprints leave the padding
 * out.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Room for the base64 of @n bytes and a NUL, padded or not. */
#define BASE64_SIZE(n)		(((n) + 2) / 3 * 4 + 1)
#define BASE64_BARE_SIZE(n)	(((n) * 4 + 2) / 3 + 1)

/* Characters for @n bytes, with or without @pad, not counting a NUL. */
size_t base64_len(size_t n, bool pad);

/*
 * Write @n bytes at @in to @out as a NUL-terminated string: -EMSGSIZE
 * if @size has no room for it and the NUL.
 */
int base64_encode(char *out, size_t size, const void *in, size_t n,
		  bool pad);

/*
 * Decode @len characters at @in into @out, which holds @max bytes, and
 * set *@n to the count. Only the canonical padded form is taken: no
 * whitespace, and the bits after the last byte are zero. Returns
 * -EBADMSG for anything else, -EMSGSIZE if @max is too small. On error
 * @out may hold some bytes already, and *@n is left alone.
 */
int base64_decode(uint8_t *out, size_t max, size_t *n, const char *in,
		  size_t len);

#endif

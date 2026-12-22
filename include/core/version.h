/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CORE_VERSION_H
#define MACSSH_CORE_VERSION_H

/*
 * The protocol version exchange, RFC 4253 section 4.2. Each side sends
 * an identification line, "SSH-2.0-softwareversion SP comments CR LF".
 * The server may send other lines before it. Both lines, without the
 * CR LF, go into the exchange hash.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "util/buf.h"

/* 255 bytes with the CR LF. */
#define VERSION_LINE_MAX	253

/* What OpenSSH accepts in lines before the identification. */
#define VERSION_OTHER_LINE_MAX	8192
#define VERSION_OTHER_LINES_MAX	1024

struct version {
	/* Both identification lines without CR LF, NUL-terminated. */
	char local[VERSION_LINE_MAX + 1];
	char peer[VERSION_LINE_MAX + 1];
	/* The line being received; only identification lines are kept. */
	uint8_t line[VERSION_LINE_MAX + 1];
	size_t line_len;
	unsigned int other_lines;
	bool done;
	int err;
};

/* Set up our identification line. */
void version_init(struct version *v);

/* Append our identification line, with CR LF, to @out. */
int version_put(const struct version *v, struct buf *out);

/*
 * Take received bytes. *@used says how many were consumed: up to and
 * including the end of the peer's identification line, so the rest
 * belongs to the packet layer. Returns 0 once the line is in,
 * -EAGAIN if more is needed, or an error, which stays:
 *   -EBADMSG          a malformed line, or a NUL byte
 *   -EMSGSIZE         a line too long, or too many lines
 *   -EPROTONOSUPPORT  a protocol version other than 2.0
 */
int version_feed(struct version *v, const uint8_t *data, size_t len,
		 size_t *used);

/*
 * The peer's softwareversion and what follows it, such as
 * "OpenSSH_10.6 comments", once its line is in.
 */
const char *version_software(const struct version *v);

#endif

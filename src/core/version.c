// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "core/version.h"

#define IDENT_PREFIX	"SSH-"
#define LOCAL_PREFIX	"SSH-2.0-"
#define CRLF		"\r\n"
/* The protoversions taken: 1.99 means 2.0 (RFC 4253 section 5.1). */
#define PROTO_2		"2.0"
#define PROTO_1_99	"1.99"
/* What comments may hold: printable US-ASCII, the space too. */
#define ASCII_FIRST	' '
#define ASCII_LAST	'~'

/* Ours must fit, without being cut short. */
_Static_assert(sizeof(LOCAL_PREFIX "macSSH_" MACSSH_VERSION) - 1 <=
	       VERSION_LINE_MAX, "MACSSH_VERSION is too long");

void version_init(struct version *v)
{
	memset(v, 0, sizeof(*v));
	snprintf(v->local, sizeof(v->local), LOCAL_PREFIX "macSSH_%s",
		 MACSSH_VERSION);

	/* The softwareversion must not hold a minus sign or a space. */
	for (char *p = v->local + strlen(LOCAL_PREFIX); *p; p++) {
		if (*p == '-' || *p == ' ')
			*p = '.';
	}
}

int version_set_comments(struct version *v, const char *comments)
{
	size_t len = strlen(v->local), n = strlen(comments);

	if (!n)
		return 0;

	for (size_t i = 0; i < n; i++) {
		if (comments[i] < ASCII_FIRST || comments[i] > ASCII_LAST)
			return -EINVAL;
	}

	if (n > VERSION_LINE_MAX - 1 - len)
		return -EMSGSIZE;

	v->local[len] = ' ';
	memcpy(v->local + len + 1, comments, n + 1);

	return 0;
}

int version_put(const struct version *v, struct buf *out)
{
	size_t len = out->len;
	int err;

	err = buf_put_bytes(out, v->local, strlen(v->local));
	if (!err)
		err = buf_put_bytes(out, CRLF, strlen(CRLF));

	if (err)
		out->len = len;

	return err;
}

static bool equals(const uint8_t *p, size_t n, const char *s)
{
	return n == strlen(s) && !memcmp(p, s, n);
}

/*
 * Check the peer's identification line @s of @n bytes, without the
 * line end. RFC 4253 section 4.2 wants printable US-ASCII without
 * blanks in the protoversion and the softwareversion, which end at the
 * first space; the comments after it may hold anything but NUL, which
 * the line never holds, and a CR, which only ends a line: one CR, where
 * OpenSSH (kex.c) takes several. Like OpenSSH, accept a minus sign in the
 * softwareversion, which some servers send, and 1.99, which section
 * 5.1 says means 2.0.
 */
static int parse_ident(struct version *v, const uint8_t *s, size_t n)
{
	const uint8_t *proto = s + strlen(IDENT_PREFIX), *end, *dash, *sw;
	size_t proto_len, sw_len;

	if (n > VERSION_LINE_MAX)
		return -EMSGSIZE;

	if (memchr(s, '\r', n))
		return -EBADMSG;

	end = memchr(s, ' ', n);
	if (!end)
		end = s + n;

	for (const uint8_t *p = s; p < end; p++) {
		if (*p <= ' ' || *p > '~')
			return -EBADMSG;
	}

	dash = memchr(proto, '-', end - proto);
	if (!dash)
		return -EBADMSG;

	proto_len = dash - proto;
	if (!equals(proto, proto_len, PROTO_2) &&
	    !equals(proto, proto_len, PROTO_1_99))
		return -EPROTONOSUPPORT;

	sw = dash + 1;
	sw_len = end - sw;
	if (!sw_len)
		return -EBADMSG;

	memcpy(v->peer, s, n);
	v->peer[n] = 0;

	return 0;
}

static bool line_is_ident(const struct version *v)
{
	return v->line_len >= strlen(IDENT_PREFIX) &&
	       !memcmp(v->line, IDENT_PREFIX, strlen(IDENT_PREFIX));
}

/* The line has ended: 1 if it was the identification, else 0. */
static int line_end(struct version *v)
{
	size_t n = v->line_len;
	int err;

	if (!line_is_ident(v)) {
		if (++v->other_lines > VERSION_OTHER_LINES_MAX)
			return -EMSGSIZE;

		v->line_len = 0;
		return 0;
	}

	/* An identification line is short enough to be kept whole. */
	if (n && v->line[n - 1] == '\r')
		n--;

	err = parse_ident(v, v->line, n);
	if (err)
		return err;

	v->done = true;

	return 1;
}

/* Add byte @c to the line. */
static int line_add(struct version *v, uint8_t c)
{
	if (!c)
		return -EBADMSG;

	if (v->line_len < sizeof(v->line))
		v->line[v->line_len] = c;

	v->line_len++;

	/* Room for the CR. */
	if (line_is_ident(v) && v->line_len > VERSION_LINE_MAX + 1)
		return -EMSGSIZE;

	if (v->line_len > VERSION_OTHER_LINE_MAX)
		return -EMSGSIZE;

	return 0;
}

int version_feed(struct version *v, const uint8_t *data, size_t len,
		 size_t *used)
{
	int ret = 0;
	size_t i;

	*used = 0;

	if (v->err || v->done)
		return v->err;

	for (i = 0; i < len && !ret; i++) {
		if (data[i] == '\n')
			ret = line_end(v);
		else
			ret = line_add(v, data[i]);
	}

	*used = i;

	if (ret < 0) {
		v->err = ret;
		return ret;
	}

	return v->done ? 0 : -EAGAIN;
}

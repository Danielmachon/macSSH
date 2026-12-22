// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * An address as a URI. What is taken must have a host, of characters
 * that no shell and no option parser treats apart, and a port within
 * its range; and written again from its parts, it must be taken apart
 * the same.
 */

#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "client/config.h"
#include "client/uri.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

/* Each byte of @s at @out as %XX; its length. */
static size_t encode(char *out, const char *s)
{
	size_t n = 0;

	for (; s && *s; s++)
		n += sprintf(out + n, "%%%02x", (unsigned char)*s);

	return n;
}

static void same(const char *a, const char *b)
{
	assert(!a == !b && (!a || !strcmp(a, b)));
}

static void again(const struct uri *u, size_t size)
{
	char *text = malloc(3 * size + 64);
	struct uri v;
	size_t n;

	assert(text);
	n = sprintf(text, "ssh://");
	n += encode(text + n, u->user);

	if (u->params)
		n += sprintf(text + n, ";%s", u->params);

	if (u->user || u->params)
		n += sprintf(text + n, "@");

	if (strchr(u->host, ':')) {
		const char *scope = strchr(u->host, '%');

		n += sprintf(text + n, "[%.*s", (int)strcspn(u->host, "%"),
			     u->host);

		if (scope)
			n += sprintf(text + n, "%%25%s", scope + 1);

		n += sprintf(text + n, "]");
	} else {
		n += sprintf(text + n, "%s", u->host);
	}

	if (u->port)
		n += sprintf(text + n, ":%u", u->port);

	if (u->path) {
		n += sprintf(text + n, "/");
		n += encode(text + n, u->path);
	}

	assert(!uri_parse(&v, "ssh", text));
	same(u->user, v.user);
	same(u->params, v.params);
	same(u->path, v.path);
	same(u->host, v.host);
	assert(u->port == v.port);
	uri_free(&v);
	free(text);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char *text = malloc(size + sizeof("ssh://"));
	struct uri u;
	int err;

	assert(text);
	strcpy(text, "ssh://");
	memcpy(text + strlen("ssh://"), data, size);
	text[strlen("ssh://") + size] = '\0';
	err = uri_parse(&u, "ssh", text);
	assert(!err || err == -EINVAL);

	if (!err) {
		assert(u.host && *u.host && *u.host != '-');
		assert(!strpbrk(u.host, " \t\n'`\"\\$;&<>|(){}[]/@"));
		assert(u.port <= CONFIG_PORT_MAX);
		assert(!u.user || *u.user);
		assert(!u.path || *u.path);
		again(&u, size);
	}

	uri_free(&u);
	free(text);

	return 0;
}

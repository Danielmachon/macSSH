// SPDX-License-Identifier: GPL-3.0-or-later

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "client/config.h"
#include "client/uri.h"

#define DECIMAL		10
#define HEX_BITS	4
/* Where the second digit of a %XX is, and so its last character. */
#define SECOND_DIGIT	2
#define URI_MARK	"://"
/* What a host's name, or an address's scope, may hold, and start with. */
#define HOST_FIRST \
	"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
#define HOST_CHARS	HOST_FIRST "-_."
/* NAME=VALUE,...: a colon would start a password, RFC 3986 s. 3.2.1. */
#define PARAMS_CHARS	HOST_FIRST "-=,"
/* A scope's % as RFC 6874 had it, decoded; RFC 9844 dropped scopes. */
#define SCOPE_ENCODED	"25"

static int hex(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';

	c = c >= 'A' && c <= 'F' ? c - 'A' + 'a' : c;

	return c >= 'a' && c <= 'f' ? c - 'a' + DECIMAL : -1;
}

/* Decode each %XX of @s in place; a NUL, or a % without its XX, is wrong. */
static int decode(char *s)
{
	char *out = s;

	for (; *s; s++) {
		int hi, lo;

		if (*s != '%') {
			*out++ = *s;
			continue;
		}

		hi = hex(s[1]);
		lo = hi < 0 ? -1 : hex(s[SECOND_DIGIT]);
		if (lo < 0 || !(hi | lo))
			return -EINVAL;

		*out++ = hi << HEX_BITS | lo;
		s += SECOND_DIGIT;
	}

	*out = '\0';

	return 0;
}

/* An IPv6 address, perhaps with a scope; its % may be written as %25. */
static bool take_ipv6(char *s)
{
	char *scope = strchr(s, '%');
	struct in6_addr addr;
	bool ok;

	if (scope)
		*scope = '\0';

	ok = inet_pton(AF_INET6, s, &addr) == 1;
	if (!ok || !scope)
		return ok;

	*scope++ = '%';

	if (!strncmp(scope, SCOPE_ENCODED, strlen(SCOPE_ENCODED)))
		memmove(scope, scope + strlen(SCOPE_ENCODED),
			strlen(scope + strlen(SCOPE_ENCODED)) + 1);

	return *scope && strspn(scope, HOST_CHARS) == strlen(scope);
}

/* A name or an IPv4 address, as OpenSSH's valid_domain() takes them. */
static bool valid_name(const char *s)
{
	return *s && strchr(HOST_FIRST, *s) &&
	       strspn(s, HOST_CHARS) == strlen(s) && !strstr(s, "..");
}

/* The port at @s, 0 if there is none after its colon. */
static int take_port(struct uri *u, const char *s)
{
	unsigned long port;
	char *end;

	if (!*s)
		return 0;

	errno = 0;
	port = strtoul(s, &end, DECIMAL);
	if (*s < '0' || *s > '9' || *end || errno || !port ||
	    port > CONFIG_PORT_MAX)
		return -EINVAL;

	u->port = port;

	return 0;
}

/* "host", "host:port", "[IPv6]" or "[IPv6]:port". */
static int take_host(struct uri *u, char *s)
{
	bool ipv6 = *s == '[';
	char *rest;

	if (ipv6) {
		rest = strchr(++s, ']');
		if (!rest)
			return -EINVAL;

		*rest++ = '\0';
	} else {
		rest = s + strcspn(s, ":");
	}

	if (*rest && *rest != ':')
		return -EINVAL;

	if (*rest)
		*rest++ = '\0';

	if (ipv6 ? !take_ipv6(s) : !valid_name(s))
		return -EINVAL;

	u->host = s;

	return take_port(u, rest);
}

/* "user", "user;params" or ";params". */
static int take_user(struct uri *u, char *s)
{
	char *params = strchr(s, ';');

	if (params) {
		*params++ = '\0';

		if (strspn(params, PARAMS_CHARS) != strlen(params))
			return -EINVAL;

		u->params = params;
	}

	if (!*s)
		return params ? 0 : -EINVAL;

	/* A user's own colon is written %3A. */
	if (strchr(s, ':'))
		return -EINVAL;

	u->user = s;

	return decode(s);
}

int uri_parse(struct uri *u, const char *scheme, const char *text)
{
	size_t n = strlen(scheme);
	char *host, *path, *at;
	int err;

	memset(u, 0, sizeof(*u));

	/* A scheme's case does not count, RFC 3986 section 3.1. */
	if (strncasecmp(text, scheme, n) ||
	    strncmp(text + n, URI_MARK, strlen(URI_MARK)))
		return -ENOENT;

	u->buf = strdup(text + n + strlen(URI_MARK));
	if (!u->buf)
		return -ENOMEM;

	/* No query or fragment is defined for these. */
	if (strpbrk(u->buf, "?#"))
		return -EINVAL;

	host = u->buf;

	/* The path first: an @ in it is no user's. */
	path = strchr(host, '/');
	if (path)
		*path++ = '\0';

	at = strchr(host, '@');
	if (at) {
		*at++ = '\0';
		err = take_user(u, host);
		if (err)
			return err;

		host = at;
	}

	err = take_host(u, host);
	if (err)
		return err;

	if (!path || !*path)
		return 0;

	u->path = path;

	return decode(path);
}

void uri_free(struct uri *u)
{
	free(u->buf);
	memset(u, 0, sizeof(*u));
}

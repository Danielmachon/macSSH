// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "client/hostspec.h"
#include "client/proxyurl.h"
#include "util/mem.h"

#define KIND_END	"://"
#define USER_MARK	'@'
#define PASSWORD_MARK	':'
#define PATH_MARK	'/'
/* A path, a query or a fragment. */
#define HOST_END	"/?#"
/* The ports without one: IANA's for SOCKS, RFC 9110 section 4.2.1. */
#define SOCKS_PORT	1080
#define HTTP_PORT	80

static const struct {
	const char *name;
	enum proxy_kind kind;
	uint16_t port;
} kinds[] = {
	{ "socks4", PROXY_SOCKS4, SOCKS_PORT },
	{ "socks4a", PROXY_SOCKS4, SOCKS_PORT },
	{ "socks5", PROXY_SOCKS5, SOCKS_PORT },
	{ "socks5h", PROXY_SOCKS5, SOCKS_PORT },
	{ "http", PROXY_HTTP, HTTP_PORT },
};

/* Cut the kind off *@s: whether it is one we have. */
static bool cut_kind(struct proxyurl *u, char **s)
{
	char *end = strstr(*s, KIND_END);

	if (!end)
		return false;

	*end = '\0';

	for (size_t i = 0; i < ARRAY_SIZE(kinds); i++) {
		if (strcasecmp(*s, kinds[i].name))
			continue;

		u->proxy.kind = kinds[i].kind;
		u->port = kinds[i].port;
		*s = end + strlen(KIND_END);

		return true;
	}

	return false;
}

/* The same for the login, if there is one: whether it can be used. */
static bool cut_login(struct proxyurl *u, char **s)
{
	char *user = *s, *end = strchr(user, USER_MARK), *password;

	if (!end)
		return true;

	*end = '\0';
	*s = end + 1;
	password = strchr(user, PASSWORD_MARK);

	if (password) {
		*password++ = '\0';

		if (!hostspec_unescape(password))
			return false;
	}

	if (!hostspec_unescape(user))
		return false;

	u->proxy.user = user;
	u->proxy.password = password;

	return proxy_login_ok(&u->proxy);
}

/* Take @s apart, which is u->text or its end. */
static int parse(struct proxyurl *u, char *s, const char **why)
{
	struct hostspec h;
	char *end;
	int err;

	if (!cut_kind(u, &s)) {
		*why = "a proxy is socks4://, socks5:// or http:// and a host";
		return -EINVAL;
	}

	/*
	 * The first of these ends the host (RFC 3986 section 3.2), so an @
	 * after it marks no login. Only the empty path may follow.
	 */
	end = strpbrk(s, HOST_END);
	if (end && (*end != PATH_MARK || end[1])) {
		*why = "a path where only a host belongs; in a password, / is "
		       "%2F, ? is %3F and # is %23";
		return -EINVAL;
	}

	if (end)
		*end = '\0';

	if (!cut_login(u, &s)) {
		*why = "not a user name and password this proxy can be sent";
		return -EINVAL;
	}

	/* Of a login with an @ not escaped. */
	if (strchr(s, USER_MARK)) {
		*why = "not a host name";
		return -EINVAL;
	}

	err = hostspec_parse(&h, s, why);
	if (!err) {
		u->host = h.host;
		h.host = NULL;

		if (h.port)
			u->port = h.port;
	}

	hostspec_free(&h);

	return err;
}

int proxyurl_parse(struct proxyurl *u, const char *s, const char **why)
{
	memset(u, 0, sizeof(*u));
	u->text = strdup(s);
	if (!u->text)
		return -ENOMEM;

	u->len = strlen(s);

	return parse(u, u->text, why);
}

void proxyurl_free(struct proxyurl *u)
{
	if (u->text)
		mem_wipe(u->text, u->len);

	free(u->text);
	free(u->host);
	memset(u, 0, sizeof(*u));
}

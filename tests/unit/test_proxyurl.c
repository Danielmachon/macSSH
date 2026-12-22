// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>

#include "test.h"
#include "client/proxyurl.h"
#include "util/mem.h"

/* The same text, or none for both. */
static bool same(const char *a, const char *b)
{
	return a && b ? !strcmp(a, b) : a == b;
}

TEST(taken_and_not)
{
	static const struct {
		const char *s;
		enum proxy_kind kind;
		const char *user, *password, *host;
		unsigned int port;
	} cases[] = {
		{ "socks4://p", PROXY_SOCKS4, NULL, NULL, "p", 1080 },
		{ "socks4a://me@p:1", PROXY_SOCKS4, "me", NULL, "p", 1 },
		{ "socks5://p/", PROXY_SOCKS5, NULL, NULL, "p", 1080 },
		{ "SOCKS5h://p:9050", PROXY_SOCKS5, NULL, NULL, "p", 9050 },
		{ "http://p", PROXY_HTTP, NULL, NULL, "p", 80 },
		{ "http://[::1]:3128/", PROXY_HTTP, NULL, NULL, "::1", 3128 },
		{ "http://u:@p", PROXY_HTTP, "u", "", "p", 80 },
		{ "socks5://a%3ab%40:c%2F:d@p", PROXY_SOCKS5, "a:b@", "c/:d",
		  "p", 1080 },
	};
	static const struct {
		const char *s, *why;
	} bad[] = {
		{ "p:1080", "a proxy is socks4://" },
		{ "https://p", "a proxy is socks4://" },
		{ "://p", "a proxy is socks4://" },
		{ "socks5://", "not a host name" },
		{ "socks5://p:0", "not a port" },
		{ "socks5://p:1x", "not a port" },
		{ "http://p/x", "a path where only a host" },
		{ "socks4://h/x@p", "a path where only a host" },
		{ "http://h?x:y@p", "a path where only a host" },
		{ "http://h#x:y@p", "a path where only a host" },
		{ "http://p//", "a path where only a host" },
		{ "http://p?", "a path where only a host" },
		{ "http://u@p", "not a user name and password" },
		{ "http://u%zz:p@p", "not a user name and password" },
		{ "http://u:%00@p", "not a user name and password" },
		{ "http://u:p%0d%0a@p", "not a user name and password" },
		{ "http://@p", "not a user name and password" },
		{ "http://u:p@q@p", "not a host name" },
		{ "http://ssh://p", "a path where only a host" },
	};

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		const char *why = "";
		struct proxyurl u;

		CHECK_EQ(proxyurl_parse(&u, cases[i].s, &why), 0);
		CHECK_EQ(u.proxy.kind, cases[i].kind);
		CHECK(same(u.proxy.user, cases[i].user));
		CHECK(same(u.proxy.password, cases[i].password));
		CHECK(u.host && !strcmp(u.host, cases[i].host));
		CHECK_EQ(u.port, cases[i].port);
		proxyurl_free(&u);
	}

	for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
		const char *why = "";
		struct proxyurl u;

		CHECK_EQ(proxyurl_parse(&u, bad[i].s, &why), -EINVAL);

		if (!strstr(why, bad[i].why)) {
			fprintf(stderr, "%s: %s\n", bad[i].s, why);
			CHECK(!"why");
		}

		proxyurl_free(&u);
	}
}

int main(void)
{
	RUN(taken_and_not);

	return test_result();
}

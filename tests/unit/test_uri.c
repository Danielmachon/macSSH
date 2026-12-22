// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdbool.h>

#include "test.h"
#include "client/uri.h"
#include "util/mem.h"

static bool same(const char *a, const char *b)
{
	return a && b ? !strcmp(a, b) : a == b;
}

TEST(taken)
{
	static const struct {
		const char *text, *user, *params, *host;
		unsigned int port;
		const char *path;
	} cases[] = {
		{ "ssh://h", NULL, NULL, "h", 0, NULL },
		{ "SSH://h/", NULL, NULL, "h", 0, NULL },
		{ "ssh://u@h.example:2222", "u", NULL, "h.example", 2222,
		  NULL },
		{ "ssh://h:65535/a/b", NULL, NULL, "h", 65535, "a/b" },
		{ "ssh://h:/%7Eu", NULL, NULL, "h", 0, "~u" },
		{ "ssh://u%40x%3Ay@h", "u@x:y", NULL, "h", 0, NULL },
		{ "ssh://a+b@h_x-1", "a+b", NULL, "h_x-1", 0, NULL },
		{ "ssh://u;fingerprint=a-b,c=d@h", "u", "fingerprint=a-b,c=d",
		  "h", 0, NULL },
		{ "ssh://;c=d@h", NULL, "c=d", "h", 0, NULL },
		{ "ssh://u@[::1]:22", "u", NULL, "::1", 22, NULL },
		{ "ssh://[fe80::1%25eth0]", NULL, NULL, "fe80::1%eth0", 0,
		  NULL },
		{ "ssh://[fe80::1%eth0]/", NULL, NULL, "fe80::1%eth0", 0,
		  NULL },
		{ "ssh://1.2.3.4", NULL, NULL, "1.2.3.4", 0, NULL },
		/* An @ in the path is no user's; OpenSSH would go to b. */
		{ "ssh://h/a@b", NULL, NULL, "h", 0, "a@b" },
	};

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		struct uri u;

		CHECK_EQ(uri_parse(&u, "ssh", cases[i].text), 0);

		if (!same(u.user, cases[i].user) ||
		    !same(u.params, cases[i].params) ||
		    !same(u.host, cases[i].host) || u.port != cases[i].port ||
		    !same(u.path, cases[i].path)) {
			fprintf(stderr, "%s: user %s, params %s, host %s, "
				"port %u, path %s\n", cases[i].text, u.user,
				u.params, u.host, u.port, u.path);
			CHECK(!"taken apart wrong");
		}

		uri_free(&u);
	}
}

TEST(refused)
{
	static const char *const other[] = {
		"h", "u@h", "ssh:h", "ssh:/h", "sftp://h", "sshx://h", "",
	};
	static const char *const bad[] = {
		"ssh://", "ssh:///p", "ssh://@h", "ssh://u@", "ssh://:22",
		"ssh://h:0", "ssh://h:65536", "ssh://h:22x", "ssh://h:-1",
		"ssh://h:+1", "ssh://h: 1", "ssh://h:99999999999999999999",
		"ssh://a:pw@h", "ssh://a;x=y:pw@h", "ssh://;x=%41@h",
		"ssh://u@v@h", "ssh://u%00@h", "ssh://u%z0@h",
		"ssh://u%0z@h", "ssh://u%@h", "ssh://u%4", "ssh://h%41",
		"ssh://-h", "ssh://.h", "ssh://h..x", "ssh://h x",
		"ssh://h;x", "ssh://h?q", "ssh://h#f", "ssh://h/p?q",
		"ssh://h/p#f", "ssh://u%z1@h",
		"ssh://::1", "ssh://[::1", "ssh://[::1]x", "ssh://[]",
		"ssh://[h]", "ssh://[1.2.3.4]", "ssh://[::1%]",
		"ssh://[::1%25]", "ssh://[::1%a b]", "ssh://h/%00",
		"ssh://\xc3\xa6", "ssh://h\n",
	};
	struct uri u;

	for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
		int err = uri_parse(&u, "ssh", bad[i]);

		if (err != -EINVAL)
			fprintf(stderr, "%s: %d\n", bad[i], err);

		CHECK_EQ(err, -EINVAL);
		uri_free(&u);
	}

	for (size_t i = 0; i < ARRAY_SIZE(other); i++) {
		CHECK_EQ(uri_parse(&u, "ssh", other[i]), -ENOENT);
		uri_free(&u);
	}

	CHECK_EQ(uri_parse(&u, "sftp", "sftp://h/f"), 0);
	uri_free(&u);
}

int main(void)
{
	RUN(taken);
	RUN(refused);

	return test_result();
}

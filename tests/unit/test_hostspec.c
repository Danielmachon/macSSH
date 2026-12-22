// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>

#include "test.h"
#include "client/hostspec.h"
#include "util/mem.h"

TEST(taken)
{
	static const struct {
		const char *s, *user, *host;
		unsigned int port;
	} cases[] = {
		{ "h", NULL, "h", 0 },
		{ "u@h", "u", "h", 0 },
		{ "u@h:22", "u", "h", 22 },
		{ "h:65535", NULL, "h", 65535 },
		{ "h:ssh", NULL, "h", 22 },
		{ "h:", NULL, "h", 0 },
		{ "1.2.3.4:1", NULL, "1.2.3.4", 1 },
		{ "[::1]", NULL, "::1", 0 },
		{ "[::1]:22", NULL, "::1", 22 },
		{ "[h]:22", NULL, "h", 22 },
		{ "u@[fe80::1%%eth0]:22", "u", "fe80::1%%eth0", 22 },
		{ "j%h", NULL, "j%h", 0 },

		/* The last @ is the mark: a user's name may hold others. */
		{ "u@v@h", "u@v", "h", 0 },
		{ "u%41@h", "u%41", "h", 0 },

		{ "ssh://h", NULL, "h", 0 },
		{ "ssh://h/", NULL, "h", 0 },
		{ "ssh://h:22", NULL, "h", 22 },
		{ "ssh://h:22/", NULL, "h", 22 },
		{ "ssh://h:/", NULL, "h", 0 },
		{ "ssh://u@[::1]:22/", "u", "::1", 22 },
		{ "ssh://u%40v%2e@h", "u@v.", "h", 0 },
		{ "ssh://a+b%C3%a9@h", "a+b\303\251", "h", 0 },
		{ "ssh://u;fingerprint=x-y@h:1", "u", "h", 1 },

		/* No scheme but in lower case, as for OpenSSH: a user. */
		{ "sshx@h", "sshx", "h", 0 },
	};

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		const char *why = "", *user = cases[i].user;
		struct hostspec h;

		if (hostspec_parse(&h, cases[i].s, &why)) {
			fprintf(stderr, "%s: %s\n", cases[i].s, why);
			CHECK(!"taken");
			hostspec_free(&h);
			continue;
		}

		CHECK(user ? h.user && !strcmp(h.user, user) : !h.user);
		CHECK(!strcmp(h.host, cases[i].host));
		CHECK_EQ(h.port, cases[i].port);
		hostspec_free(&h);
		CHECK(!h.user && !h.host);
	}
}

TEST(refused)
{
	static const struct {
		const char *s, *why;
	} cases[] = {
		{ "", "not a host name macSSH takes" },
		{ "u@", "not a host name macSSH takes" },
		{ ":22", "not a host name macSSH takes" },
		{ "::1", "not a host name macSSH takes" },
		{ "[::1", "not a host name macSSH takes" },
		{ "[::1]x", "not a host name macSSH takes" },
		{ "[]:22", "not a host name macSSH takes" },
		{ "-h", "not a host name macSSH takes" },
		{ "h i", "not a host name macSSH takes" },
		{ "h#i", "not a host name macSSH takes" },
		{ "u#v@h", "not a user name macSSH takes" },
		{ "ssh://u@v@h", "not a host name macSSH takes" },
		{ "h\ti", "not a host name macSSH takes" },
		{ "h\x7f", "not a host name macSSH takes" },
		{ "a,b", "not a host name macSSH takes" },
		{ "$(x)", "not a host name macSSH takes" },
		{ "ssh://", "not a host name macSSH takes" },
		{ "@h", "not a user name macSSH takes" },
		{ "-u@h", "not a user name macSSH takes" },
		{ "u;x@h", "not a user name macSSH takes" },
		{ "ssh://@h", "not a user name macSSH takes" },
		{ "ssh://;x@h", "not a user name macSSH takes" },
		{ "ssh://u%@h", "not a user name macSSH takes" },
		{ "ssh://u%4@h", "not a user name macSSH takes" },
		{ "ssh://u%4g@h", "not a user name macSSH takes" },
		{ "ssh://u%g4@h", "not a user name macSSH takes" },
		{ "ssh://u%-1@h", "not a user name macSSH takes" },
		{ "ssh://u%fg@h", "not a user name macSSH takes" },
		{ "ssh://u% 4@h", "not a user name macSSH takes" },
		{ "ssh://u%0x@h", "not a user name macSSH takes" },
		{ "ssh://u%00@h", "not a user name macSSH takes" },
		{ "ssh://u%24@h", "not a user name macSSH takes" },
		{ "h:0", "not a port" },
		{ "h:65536", "not a port" },
		{ "h:99999999999999999999", "not a port" },
		{ "h:-1", "not a port" },
		{ "h:+1", "not a port" },
		{ "h:no-such-service", "not a port" },
		{ "h:22/", "not a port" },
		{ "ssh://h:22/x", "not a port" },
		{ "h/", "a path where only a host belongs" },
		{ "h/x", "a path where only a host belongs" },
		{ "ssh://h/x", "a path where only a host belongs" },
	};

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		const char *why = "";
		struct hostspec h;
		int err;

		err = hostspec_parse(&h, cases[i].s, &why);
		if (err != -EINVAL || strcmp(why, cases[i].why))
			fprintf(stderr, "%s: %d, %s\n", cases[i].s, err, why);

		CHECK_EQ(err, -EINVAL);
		CHECK(!strcmp(why, cases[i].why));
		hostspec_free(&h);
	}
}

/* One of a list, from its end. */
TEST(from_last)
{
	static const char list[] = "a:0,u@b:1,ssh://v%2cw@c/";
	const char *why = "";
	struct hostspec h;

	CHECK_EQ(hostspec_from_last(&h, list, 0, &why), 0);
	CHECK(!strcmp(h.user, "v,w"));
	CHECK(!strcmp(h.host, "c"));
	CHECK_EQ(h.port, 0);
	hostspec_free(&h);

	CHECK_EQ(hostspec_from_last(&h, list, 1, &why), 0);
	CHECK(!strcmp(h.user, "u"));
	CHECK(!strcmp(h.host, "b"));
	CHECK_EQ(h.port, 1);
	hostspec_free(&h);

	CHECK_EQ(hostspec_from_last(&h, list, 2, &why), -EINVAL);
	CHECK(!strcmp(why, "not a port"));
	hostspec_free(&h);

	for (size_t n = 3; n < 6; n++) {
		CHECK_EQ(hostspec_from_last(&h, list, n, &why), 0);
		CHECK(!h.host && !h.user);
	}

	/* Empty ones are not passed over. */
	CHECK_EQ(hostspec_from_last(&h, "", 0, &why), -EINVAL);
	CHECK_EQ(hostspec_from_last(&h, "a,", 0, &why), -EINVAL);
	CHECK_EQ(hostspec_from_last(&h, ",a", 1, &why), -EINVAL);
	CHECK_EQ(hostspec_from_last(&h, "a,,b", 1, &why), -EINVAL);
}

int main(void)
{
	RUN(taken);
	RUN(refused);
	RUN(from_last);

	return test_result();
}

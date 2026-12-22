// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <sys/stat.h>
#include <unistd.h>

#include "test.h"
#include "../lib/tmpdir.h"
#include "client/config.h"
#include "util/log.h"
#include "util/mem.h"

#define STR(x)		#x
#define XSTR(x)		STR(x)
/* A port to set, and two that tell Host blocks apart. */
#define TEST_PORT	2222
#define LOWER_PORT	2200
#define UPPER_PORT	2300
/* Modes for config files, and for the test directory. */
#define OWN_MODE	0600
#define SHARED_MODE	0644
#define GROUP_WRITE	0664
#define WORLD_WRITE	0646
#define DIR_MODE	0700
#define DIR_SIZE	TEST_DIR_MAX
#define PATH_SIZE	(DIR_SIZE + 64)

/* Parse @text for @host, expecting @want; on error, err must have @msg. */
static void parse(struct config *c, const char *text, const char *host,
		  int want, const char *msg)
{
	int err = config_parse(c, text, strlen(text), "cfg", host);

	if (err != want || (msg && !strstr(c->err, msg)))
		fprintf(stderr, "%s: got %d, %s\n", text, err, c->err);

	CHECK_EQ(err, want);

	if (msg)
		CHECK(strstr(c->err, msg));
}

static void option(struct config *c, const char *opt, int want,
		   const char *msg)
{
	int err = config_option(c, opt);

	if (err != want || (msg && !strstr(c->err, msg)))
		fprintf(stderr, "-o %s: got %d, %s\n", opt, err, c->err);

	CHECK_EQ(err, want);

	if (msg)
		CHECK(strstr(c->err, msg));
}

/* The files in @f are the @n at @want. */
static void check_files(const struct config_files *f,
			const char *const *want, size_t n)
{
	CHECK_EQ(f->n, n);

	for (size_t i = 0; i < n && i < f->n; i++)
		CHECK(!strcmp(f->path[i], want[i]));
}

static int finish(struct config *c, const char *host)
{
	return config_finish(c, host, NULL, "/home/u", "u");
}

TEST(forms)
{
	static const char *const forms[] = {
		"Port " XSTR(TEST_PORT), "Port=" XSTR(TEST_PORT),
		"Port = " XSTR(TEST_PORT), "port\t" XSTR(TEST_PORT),
		"  PORT  =" XSTR(TEST_PORT) "  ", "Port " XSTR(TEST_PORT) "\r",
		"Port " XSTR(TEST_PORT) " # comment",
		"Port \"" XSTR(TEST_PORT) "\"", "Port '" XSTR(TEST_PORT) "'",
	};

	for (size_t i = 0; i < ARRAY_SIZE(forms); i++) {
		struct config c;

		config_init(&c);
		option(&c, forms[i], 0, NULL);
		CHECK_EQ(c.port, TEST_PORT);
		config_free(&c);
	}
}

TEST(first_wins)
{
	struct config c;

	config_init(&c);
	option(&c, "Port " XSTR(TEST_PORT), 0, NULL);
	option(&c, "User a", 0, NULL);
	parse(&c, "Port 22\nUser b\nHostName x\nHostName y\n", "h", 0, NULL);
	CHECK_EQ(c.port, TEST_PORT);
	CHECK(!strcmp(c.user, "a"));
	CHECK(!strcmp(c.host_name, "x"));
	config_free(&c);
}

TEST(numbers)
{
	static const char *const bad[] = {
		"Port 0", "Port 65536", "Port 22x", "Port -1", "Port +22",
		"Port 0x16", "Port", "Port 22 23", "Port \"\"",
		"ConnectTimeout -1", "ConnectTimeout 2147484",
		"ConnectTimeout 1.5",
	};
	struct config c;

	for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
		config_init(&c);
		option(&c, bad[i], -EINVAL, NULL);
		CHECK(c.err[0]);
		CHECK_EQ(c.port, 0);
		CHECK_EQ(c.connect_timeout, -1);
		config_free(&c);
	}

	config_init(&c);
	option(&c, "Port " XSTR(CONFIG_PORT_MAX), 0, NULL);
	option(&c, "ConnectTimeout 2147483", 0, NULL);
	CHECK_EQ(c.port, CONFIG_PORT_MAX);
	CHECK_EQ(c.connect_timeout, CONFIG_TIMEOUT_MAX);
	config_free(&c);
	config_init(&c);
	option(&c, "ConnectTimeout none", 0, NULL);
	option(&c, "ConnectTimeout 5", 0, NULL);
	CHECK_EQ(c.connect_timeout, 0);
	config_free(&c);
}

TEST(hosts)
{
	static const char text[] =
		"User all\n"
		"Host *.example.com !bad.example.com\n"
		"  HostName named\n"
		"  Port 2200\n"
		"Host bad.example.com\n"
		"  Port 2300\n"
		"Host OTHER\n"
		"  Port 2400\n"
		"Host *\n"
		"  Port 2500\n"
		"  HostName last\n";
	static const struct {
		const char *host, *name;
		unsigned int port;
	} cases[] = {
		{ "a.example.com", "named", 2200 },
		{ "bad.example.com", "last", 2300 },
		{ "OTHER", "last", 2400 },
		{ "other", "last", 2500 },
		{ "x", "last", 2500 },
	};

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		struct config c;

		config_init(&c);
		parse(&c, text, cases[i].host, 0, NULL);
		CHECK(!strcmp(c.user, "all"));
		CHECK(!strcmp(c.host_name, cases[i].name));
		CHECK_EQ(c.port, cases[i].port);
		config_free(&c);
	}
}

TEST(errors)
{
	static const struct {
		const char *text, *msg;
	} cases[] = {
		{ "Bogus 1\n", "cfg:1: unknown keyword Bogus" },
		{ "Port:22\n", "cfg:1: a keyword must come first, and a" },
		{ "-Port 22\n", "cfg:1: a keyword must come first, and a" },
		{ "\n# x\nPort 22\nBogus\n", "cfg:4: unknown keyword" },
		{ "Host\n", "cfg:1: Host needs a pattern" },
		{ "User\n", "User needs an argument" },
		{ "User a b\n", "User takes one argument" },
		{ "User \"a\n", "unterminated quote" },
		{ "HashKnownHosts maybe\n", "takes yes or no" },
		{ "LogLevel LOUD\n", "unknown LogLevel LOUD" },
		{ "ProxyCommand\n", "ProxyCommand needs a command" },
		{ "UserKnownHostsFile\n", "needs a file" },
		{ "UserKnownHostsFile a b c d e\n", "at most 4 files" },
		{ "GlobalKnownHostsFile a none\n", "none must stand alone" },
		{ "StrictHostKeyChecking no\n", "always checks host keys" },
		{ "StrictHostKeyChecking off\n", "always checks host keys" },
		{ "StrictHostKeyChecking false\n", "always checks host keys" },
		{ "StrictHostKeyChecking maybe\n", "takes ask, yes or" },
		{ "KexAlgorithms +curve25519-sha256\n",
		  "KexAlgorithms: macSSH's algorithms are fixed" },
		{ "ciphers aes128-ctr\n", "Ciphers: macSSH's algorithms" },
		{ "MACs hmac-sha2-256\n", "MACs: macSSH's" },
		{ "HostKeyAlgorithms ssh-ed25519\n", "HostKeyAlgorithms:" },
		{ "PubkeyAcceptedAlgorithms x\n", "PubkeyAcceptedAlgorithms:" },
		{ "Compression yes\n", "Compression:" },
		/* Also where the line does not apply. */
		{ "Host nothing\nBogus 1\n", "cfg:2: unknown keyword" },
		{ "Host nothing\nPort 0\n", "cfg:2: Port must be a number" },
	};

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		struct config c;

		config_init(&c);
		parse(&c, cases[i].text, "h", -EINVAL, cases[i].msg);
		config_free(&c);
	}
}

TEST(limits)
{
	static const char nul[] = "User a\n\0", user[] = "User a";
	static char text[CONFIG_LINE_MAX + sizeof(user)];
	struct config c;

	config_init(&c);
	parse(&c, "Port 22\n\0", "h", 0, NULL);
	CHECK_EQ(config_parse(&c, nul, sizeof(nul) - 1, "cfg", "h"), -EINVAL);
	CHECK(strstr(c.err, "NUL"));
	CHECK(!c.user);

	/* The longest line, then one byte more. */
	memset(text, ' ', sizeof(text) - 1);
	memcpy(text, user, strlen(user));
	text[CONFIG_LINE_MAX] = '\0';
	parse(&c, text, "h", 0, NULL);
	CHECK(!strcmp(c.user, "a"));
	text[CONFIG_LINE_MAX] = ' ';
	text[CONFIG_LINE_MAX + 1] = '\0';
	parse(&c, text, "h", -EINVAL, "cfg:1: line too long");
	CHECK_EQ(config_option(&c, text), -EINVAL);
	config_free(&c);
}

TEST(quotes)
{
	/* What OpenSSH's argv_split() makes of each. */
	static const struct {
		const char *opt, *user;
	} cases[] = {
		{ "User \"a b\"", "a b" },
		{ "User a\\ b'c d'", "a bc d" },
		{ "User CORP\\jdoe", "CORP\\jdoe" },
		{ "User \"a\\nb\"", "a\\nb" },
		{ "User \"a\\\"b\"", "a\"b" },
		{ "User 'a\\'b'", "a'b" },
		{ "User a\\\\b", "a\\b" },
		{ "User \"a\\ b\"", "a\\ b" },
		{ "User \"a'b\"", "a'b" },
		{ "User a\\", "a\\" },
	};

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		struct config c;

		config_init(&c);
		option(&c, cases[i].opt, 0, NULL);
		if (!c.user || strcmp(c.user, cases[i].user))
			fprintf(stderr, "%s: [%s]\n", cases[i].opt, c.user);

		CHECK(c.user && !strcmp(c.user, cases[i].user));
		config_free(&c);
	}
}

/* A backslash before a tab stays, and the tab ends the word. */
TEST(backslash_tab)
{
	struct config c;

	config_init(&c);
	option(&c, "User a\\\tb", -EINVAL, "User takes one argument");
	config_free(&c);
}

TEST(host_case)
{
	struct config c;

	config_init(&c);
	parse(&c, "Host example.com\nPort " XSTR(LOWER_PORT) "\n"
		  "Host Example.COM\nPort " XSTR(UPPER_PORT) "\n",
		  "Example.COM", 0, NULL);
	CHECK_EQ(c.port, UPPER_PORT);
	config_free(&c);
	config_init(&c);
	parse(&c, "Host a \"\"\n", "h", -EINVAL, "Host: an empty pattern");
	config_free(&c);
}

/* What may reach a shell through ProxyCommand. */
TEST(names)
{
	static const char *const good_hosts[] = {
		"example.com", "fe80::1%eth0", "a_b", "[a]", "\xc3\xa6",
	};
	static const char *const bad_hosts[] = {
		"a;touch /tmp/x;", "-oProxyCommand=x", "a b", "a$b", "a`b`",
		"a\"b", "a'b", "a\\b", "a&b", "a|b", "a<b", "a>b", "a(b)",
		"a{b}", "a\x01", "a\x7f", "a\tb", "",
	};
	struct config c;

	for (size_t i = 0; i < ARRAY_SIZE(bad_hosts); i++) {
		config_init(&c);
		parse(&c, "ProxyCommand nc %h %p\n", bad_hosts[i], 0, NULL);
		CHECK_EQ(config_finish(&c, bad_hosts[i], NULL, "/h", "u"),
			 -EINVAL);
		CHECK(strstr(c.err, "not a host name"));
		CHECK(!c.host_name);
		config_free(&c);
		config_init(&c);
		CHECK_EQ(config_finish(&c, "h", bad_hosts[i], "/h", "u"),
			 -EINVAL);
		CHECK(strstr(c.err, "not a user name"));
		config_free(&c);
	}

	for (size_t i = 0; i < ARRAY_SIZE(good_hosts); i++) {
		config_init(&c);
		if (config_finish(&c, good_hosts[i], good_hosts[i], "/h", "u"))
			fprintf(stderr, "%s: %s\n", good_hosts[i], c.err);

		CHECK(!c.err[0]);
		config_free(&c);
	}

	/* A comma is no host name, as in OpenSSH, but may be in a user's. */
	config_init(&c);
	CHECK_EQ(config_finish(&c, "a,b", NULL, "/h", "u"), -EINVAL);
	config_free(&c);
	config_init(&c);
	CHECK_EQ(config_finish(&c, "h", "a,b", "/h", "u"), 0);
	config_free(&c);

	/* A User from -o is checked; one from a file, or a HostName, not. */
	config_init(&c);
	option(&c, "User '$(id)'", 0, NULL);
	parse(&c, "User file\n", "h", 0, NULL);
	CHECK_EQ(config_finish(&c, "h", NULL, "/h", "u"), -EINVAL);
	CHECK(strstr(c.err, "not a user name"));
	config_free(&c);
	config_init(&c);
	parse(&c, "User $(odd)\n", "h", 0, NULL);
	option(&c, "User x", 0, NULL);
	CHECK_EQ(config_finish(&c, "h", NULL, "/h", "u"), 0);
	config_free(&c);
	config_init(&c);
	option(&c, "HostName a;id", 0, NULL);
	CHECK_EQ(config_finish(&c, "h", NULL, "/h", "u"), 0);
	config_free(&c);

	/* The command line's user is taken over User; a User is not checked. */
	config_init(&c);
	parse(&c, "User file\n", "h", 0, NULL);
	CHECK_EQ(config_finish(&c, "h", "given", "/h", "u"), 0);
	CHECK(!strcmp(c.user, "given"));
	config_free(&c);
	config_init(&c);
	parse(&c, "User $(odd)\nProxyCommand x %r\n", "h", 0, NULL);
	CHECK_EQ(config_finish(&c, "h", NULL, "/h", "u"), 0);
	CHECK(!strcmp(c.proxy_command, "x $(odd)"));
	config_free(&c);
}

/* The jump hosts to @host are @want, the last first: user@host:port. */
static void jumps(struct config *c, const char *host, const char *const *want)
{
	size_t n = 0;

	for (;; n++) {
		struct hostspec h;
		char got[256];

		CHECK_EQ(config_jump(c, host, n, &h), 0);
		if (!h.host)
			break;

		snprintf(got, sizeof(got), "%s@%s:%u", h.user ? h.user : "",
			 h.host, h.port);
		hostspec_free(&h);

		if (!want[n] || strcmp(got, want[n])) {
			fprintf(stderr, "got %s\n", got);
			CHECK(!"wanted");
			return;
		}
	}

	CHECK(!want[n]);
}

#define JUMPS(c, host, ...) \
	jumps(c, host, (const char *const[]){ __VA_ARGS__ })

TEST(proxy_jump)
{
	static const struct {
		const char *text, *msg;
	} bad[] = {
		{ "ProxyJump\n", "ProxyJump needs an argument" },
		{ "ProxyJump a b\n", "ProxyJump takes one argument" },
		{ "ProxyJump a,\n", "cfg:1: ProxyJump: a,: not a host name" },
		{ "ProxyJump a:0,b\n", "ProxyJump: a:0,b: not a port" },
		{ "ProxyJump a/b\n", "a path where only a host belongs" },
		{ "ProxyJump -x@b\n", "not a user name" },
		{ "ProxyJump SSH://u@b\n", "or ssh://; a proxy goes in" },
		{ "ProxyJump sh://u@b\n", "a proxy goes in ProxyURL" },
		{ "ProxyJump xssh://u@b\n", "a proxy goes in ProxyURL" },
		{ "ProxyJump ssh://a,s://b\n", "a proxy goes in ProxyURL" },
		/* As OpenSSH, wrong for another host is wrong. */
		{ "Host other\nProxyJump a:0\n", "cfg:2: ProxyJump" },
		{ "ProxyJump none\nProxyJump a:0\n", "cfg:2: ProxyJump" },
	};
	struct hostspec h;
	struct config c;

	/* Its tokens are for the hosts' values, given at the end. */
	config_init(&c);
	parse(&c, "ProxyJump u@j%h:2200,%r@[::1]:ssh\nHostName real\n"
		  "Port 23\nProxyJump other\nProxyCommand nc\n", "Alias", 0,
	      NULL);
	CHECK_EQ(finish(&c, "Alias"), 0);
	CHECK(!strcmp(c.proxy_jump, "u@j%h:2200,%r@[::1]:ssh"));
	CHECK(!c.proxy_command);
	JUMPS(&c, "Alias", "u@::1:22", "u@jreal:2200", NULL);
	config_free(&c);

	config_init(&c);
	parse(&c, "ProxyJump %n-%p-%%x\n", "Alias", 0, NULL);
	CHECK_EQ(finish(&c, "Alias"), 0);
	JUMPS(&c, "Alias", "@Alias-22-%x:0", NULL);
	config_free(&c);

	config_init(&c);
	parse(&c, "ProxyJump ssh://u@a:2,b,ssh://c\n", "h", 0, NULL);
	CHECK_EQ(finish(&c, "h"), 0);
	JUMPS(&c, "h", "@c:0", "@b:0", "u@a:2", NULL);
	config_free(&c);

	/* A value cannot name a host: it is a user's, or a host's, name. */
	config_init(&c);
	parse(&c, "ProxyJump %r@j,%r@k\n", "h", 0, NULL);
	CHECK_EQ(config_finish(&c, "h", "evil,x@y:1", "/home/u", "u"), 0);
	JUMPS(&c, "h", "evil,x@y:1@k:0", "evil,x@y:1@j:0", NULL);
	config_free(&c);

	config_init(&c);
	parse(&c, "ProxyJump a%C\n", "h", 0, NULL);
	CHECK_EQ(finish(&c, "h"), 0);
	CHECK_EQ(config_jump(&c, "h", 0, &h), -EINVAL);
	hostspec_free(&h);
	CHECK(strstr(c.err, "ProxyJump: unknown token %C"));
	config_free(&c);

	/* The first of the two keywords counts. */
	config_init(&c);
	parse(&c, "ProxyCommand nc\nProxyJump j\n", "h", 0, NULL);
	CHECK(!strcmp(c.proxy_command, "nc"));
	CHECK(!c.proxy_jump);
	JUMPS(&c, "h", NULL);
	config_free(&c);

	config_init(&c);
	parse(&c, "ProxyJump j\nProxyJump none\nProxyCommand nc\n", "h", 0,
	      NULL);
	CHECK(!c.proxy_command);
	JUMPS(&c, "h", "@j:0", NULL);
	config_free(&c);

	/* As in OpenSSH, no jump hosts is not yet a way to the host... */
	config_init(&c);
	parse(&c, "ProxyJump NONE\nProxyJump j\nProxyCommand nc\n", "h", 0,
	      NULL);
	CHECK(!c.proxy_jump);
	CHECK(!strcmp(c.proxy_command, "nc"));
	JUMPS(&c, "h", NULL);
	config_free(&c);

	/* ...but no command is one: the network. */
	config_init(&c);
	parse(&c, "ProxyCommand none\nProxyJump j\n", "h", 0, NULL);
	CHECK(!c.proxy_jump && !c.proxy_command);
	config_free(&c);

	config_init(&c);
	parse(&c, "Host other\nProxyJump a\nHost h\nProxyJump b\n", "h", 0,
	      NULL);
	JUMPS(&c, "h", "@b:0", NULL);
	config_free(&c);

	for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
		config_init(&c);
		parse(&c, bad[i].text, "h", -EINVAL, bad[i].msg);
		CHECK(!c.proxy_jump);
		config_free(&c);
	}
}

/* The same text, or none for both. */
static bool same(const char *a, const char *b)
{
	return a && b ? !strcmp(a, b) : a == b;
}

TEST(proxy_url)
{
	static const char *const bad[] = {
		"ProxyURL ftp://u:secret@p\n",
		"ProxyURL u:secret@p\n",
		"ProxyURL http://u:secret@p/x\n",
		"ProxyURL http://u:secret%zz@p\n",
		"ProxyURL http://u:secret @p\n",
		"ProxyURL\n",
		"ProxyURL:http://u:secret@p\n",
		"ProxyURLs=http://u:secret@p\n",
		/* Wrong for another host is wrong, as for ProxyJump. */
		"Host other\nProxyURL http://u:secret@\n",
		"ProxyURL none\nProxyURL socks4://u:secret@p\n",
	};
	static const struct {
		const char *text, *url, *command;
	} cases[] = {
		{ "ProxyURL http://u:p%40@q:3128/\nProxyURL socks4://r\n"
		  "ProxyCommand nc\nProxyJump j\n", "http://u:p%40@q:3128/",
		  NULL },
		{ "ProxyCommand nc\nProxyURL http://q\n", NULL, "nc" },
		{ "ProxyURL None\nProxyURL http://q\nProxyCommand nc\n",
		  NULL, NULL },
		{ "ProxyJump none\nProxyURL http://q\nProxyCommand nc\n",
		  "http://q", NULL },
		{ "Host x\nProxyURL http://q\nHost h\nProxyCommand nc\n",
		  NULL, "nc" },
	};
	struct config c;

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		config_init(&c);
		parse(&c, cases[i].text, "h", 0, NULL);
		CHECK_EQ(finish(&c, "h"), 0);
		CHECK(same(c.proxy_url, cases[i].url));
		CHECK(same(c.proxy_command, cases[i].command));
		CHECK(!c.proxy_jump);
		config_free(&c);
	}

	/* What is wrong is said without the password. */
	for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
		config_init(&c);
		parse(&c, bad[i], "h", -EINVAL, "cfg:");
		CHECK(!strstr(c.err, "secret"));
		CHECK(!c.proxy_url);
		config_free(&c);
	}
}

TEST(proxy_command)
{
	struct config c;

	/* Taken whole, quotes and # too, and expanded at the end. */
	config_init(&c);
	parse(&c, "ProxyCommand  = exec nc '%h' %p # %r %n %%  \r\n"
		  "ProxyCommand other\n", "Alias", 0, NULL);
	CHECK(!strcmp(c.proxy_command, "exec nc '%h' %p # %r %n %%"));
	option(&c, "HostName real", 0, NULL);
	CHECK_EQ(finish(&c, "Alias"), 0);
	CHECK(!strcmp(c.proxy_command, "exec nc 'real' 22 # u Alias %"));
	config_free(&c);

	/* none stays none. */
	config_init(&c);
	parse(&c, "ProxyCommand none\nProxyCommand nc %h %p\n", "h", 0, NULL);
	CHECK(c.proxy_set);
	CHECK(!c.proxy_command);
	CHECK_EQ(finish(&c, "h"), 0);
	CHECK(!c.proxy_command);
	config_free(&c);

	config_init(&c);
	parse(&c, "ProxyCommand nc %x\n", "h", 0, NULL);
	CHECK_EQ(finish(&c, "h"), -EINVAL);
	CHECK(strstr(c.err, "ProxyCommand: unknown token %x"));
	config_free(&c);
	config_init(&c);
	parse(&c, "ProxyCommand nc %\n", "h", 0, NULL);
	CHECK_EQ(finish(&c, "h"), -EINVAL);
	config_free(&c);
}

TEST(host_name)
{
	struct config c;

	config_init(&c);
	parse(&c, "HostName %h.example.com%%\n", "Alias", 0, NULL);
	CHECK_EQ(finish(&c, "alias"), 0);
	CHECK(!strcmp(c.host_name, "alias.example.com%"));
	config_free(&c);

	config_init(&c);
	parse(&c, "HostName %p\n", "h", 0, NULL);
	CHECK_EQ(finish(&c, "h"), -EINVAL);
	CHECK(strstr(c.err, "HostName: unknown token %p"));
	config_free(&c);
	config_init(&c);
	parse(&c, "HostName %n\n", "h", 0, NULL);
	CHECK_EQ(finish(&c, "h"), -EINVAL);
	config_free(&c);

	/* An expansion that just fills what the template had. */
	config_init(&c);
	parse(&c, "HostName %h\n", "h", 0, NULL);
	CHECK_EQ(finish(&c, "abc"), 0);
	CHECK(!strcmp(c.host_name, "abc"));
	config_free(&c);
}

TEST(files)
{
	struct config c;

	config_init(&c);
	parse(&c, "UserKnownHostsFile ~/a /b ~ c\n"
		  "UserKnownHostsFile none\n"
		  "GlobalKnownHostsFile none\n", "h", 0, NULL);
	static const char *const want[] = { "/home/u/a", "/b", "/home/u", "c" };

	CHECK_EQ(finish(&c, "h"), 0);
	check_files(&c.user_known_hosts, want, ARRAY_SIZE(want));
	CHECK(c.global_known_hosts.set);
	CHECK_EQ(c.global_known_hosts.n, 0);
	config_free(&c);

	config_init(&c);
	parse(&c, "UserKnownHostsFile ~x/a\n", "h", 0, NULL);
	CHECK_EQ(finish(&c, "h"), -EINVAL);
	CHECK(strstr(c.err, "~user"));
	config_free(&c);
}

TEST(defaults)
{
	static const char *const global[] = {
		"/etc/ssh/ssh_known_hosts", "/etc/ssh/ssh_known_hosts2",
	};
	static const char *const user[] = {
		"/home/u/.ssh/known_hosts", "/home/u/.ssh/known_hosts2",
	};
	struct config c;

	config_init(&c);
	CHECK_EQ(finish(&c, "h"), 0);
	CHECK(!strcmp(c.host_name, "h"));
	CHECK_EQ(c.port, CONFIG_DEFAULT_PORT);
	CHECK(!strcmp(c.user, "u"));
	CHECK(!c.proxy_command);
	CHECK_EQ(c.connect_timeout, 0);
	CHECK_EQ(c.strict, CONFIG_STRICT_ASK);
	CHECK_EQ(c.hash_known_hosts, 0);
	CHECK_EQ(c.log_level, LOG_INFO);
	check_files(&c.user_known_hosts, user, ARRAY_SIZE(user));
	check_files(&c.global_known_hosts, global, ARRAY_SIZE(global));
	config_free(&c);
}

TEST(values)
{
	static const struct {
		const char *opt;
		enum config_strict strict;
		int hash, level;
	} cases[] = {
		{ "StrictHostKeyChecking ask", CONFIG_STRICT_ASK, -1, -1 },
		{ "StrictHostKeyChecking yes", CONFIG_STRICT_YES, -1, -1 },
		{ "StrictHostKeyChecking True", CONFIG_STRICT_YES, -1, -1 },
		{ "StrictHostKeyChecking accept-new",
		  CONFIG_STRICT_ACCEPT_NEW, -1, -1 },
		{ "HashKnownHosts yes", 0, 1, -1 },
		{ "HashKnownHosts false", 0, 0, -1 },
		{ "HashKnownHosts true", 0, 1, -1 },
		{ "HashKnownHosts NO", 0, 0, -1 },
		{ "LogLevel quiet", 0, -1, LOG_ERR },
		{ "LogLevel ERROR", 0, -1, LOG_ERR },
		{ "LogLevel INFO", 0, -1, LOG_INFO },
		{ "LogLevel VERBOSE", 0, -1, LOG_DEBUG },
		{ "LogLevel DEBUG3", 0, -1, LOG_TRACE },
	};

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		struct config c;

		config_init(&c);
		option(&c, cases[i].opt, 0, NULL);
		CHECK_EQ(c.strict, cases[i].strict);
		CHECK_EQ(c.hash_known_hosts, cases[i].hash);
		CHECK_EQ(c.log_level, cases[i].level);
		config_free(&c);
	}
}

/* Only the first value counts, and only where the lines apply. */
TEST(first_and_active)
{
	static const char *const want[] = { "/a", "/b" };
	static const char text[] =
		"Host other\n"
		"  UserKnownHostsFile /other\n"
		"  ProxyCommand other\n"
		"  StrictHostKeyChecking yes\n"
		"  HashKnownHosts yes\n"
		"  LogLevel DEBUG\n"
		"Host *\n"
		"  UserKnownHostsFile /a /b\n"
		"  UserKnownHostsFile /c\n"
		"  ProxyCommand first\n"
		"  ProxyCommand second\n"
		"  StrictHostKeyChecking accept-new\n"
		"  StrictHostKeyChecking ask\n"
		"  HashKnownHosts true\n"
		"  HashKnownHosts no\n"
		"  LogLevel ERROR\n"
		"  LogLevel INFO\n";
	struct config c;

	config_init(&c);
	parse(&c, text, "h", 0, NULL);
	check_files(&c.user_known_hosts, want, ARRAY_SIZE(want));
	CHECK(!strcmp(c.proxy_command, "first"));
	CHECK_EQ(c.strict, CONFIG_STRICT_ACCEPT_NEW);
	CHECK_EQ(c.hash_known_hosts, 1);
	CHECK_EQ(c.log_level, LOG_ERR);
	config_free(&c);
}

TEST(many_args)
{
	char text[CONFIG_LINE_MAX] = "Host";
	struct config c;

	/* All the words a line takes, with "Host" and "h"; then one more. */
	for (int i = 1; i < CONFIG_ARGS_MAX - 1; i++)
		strcat(text, " a");

	strcat(text, " h\nPort " XSTR(TEST_PORT) "\n");
	config_init(&c);
	parse(&c, text, "h", 0, NULL);
	CHECK_EQ(c.port, TEST_PORT);
	config_free(&c);

	strcpy(text, "Host");

	for (int i = 0; i < CONFIG_ARGS_MAX; i++)
		strcat(text, " a");

	config_init(&c);
	parse(&c, text, "h", -EINVAL, "too many arguments");
	config_free(&c);
}

TEST(not_options)
{
	struct config c;

	config_init(&c);
	option(&c, "Host x", -EINVAL, "Host is not an option");
	option(&c, "", 0, NULL);
	option(&c, "# x", 0, NULL);
	config_free(&c);
}

static char dir[DIR_SIZE];

static const char *put(const char *name, const char *text, mode_t mode)
{
	static char path[PATH_SIZE];
	FILE *f;

	snprintf(path, sizeof(path), "%s/%s", dir, name);
	f = fopen(path, "w");
	CHECK(f);

	if (f) {
		fputs(text, f);
		fclose(f);
	}

	CHECK_EQ(chmod(path, mode), 0);

	return path;
}

TEST(read)
{
	struct config c;
	const char *f;

	config_init(&c);
	CHECK_EQ(config_read(&c, "/nonexistent/config", "h", false), 0);
	CHECK_EQ(config_read(&c, "/dev/null", "h", true), 0);
	CHECK_EQ(config_read(&c, "/nonexistent/config", "h", true), -EINVAL);
	CHECK(strstr(c.err, "/nonexistent/config: cannot open"));

	f = put("good", "Host h\nPort " XSTR(TEST_PORT) "\n", SHARED_MODE);
	CHECK_EQ(config_read(&c, f, "h", true), 0);
	CHECK_EQ(c.port, TEST_PORT);
	f = put("bad", "Port 22\nBogus\n", OWN_MODE);
	CHECK_EQ(config_read(&c, f, "h", true), -EINVAL);
	CHECK(strstr(c.err, "/bad:2: unknown keyword Bogus"));

	f = put("group", "Port 22\n", GROUP_WRITE);
	CHECK_EQ(config_read(&c, f, "h", true), -EINVAL);
	CHECK(strstr(c.err, "bad owner or permissions"));
	f = put("world", "Port 22\n", WORLD_WRITE);
	CHECK_EQ(config_read(&c, f, "h", true), -EINVAL);
	CHECK(strstr(c.err, "bad owner or permissions"));
	CHECK_EQ(chmod(dir, DIR_MODE), 0);
	CHECK_EQ(config_read(&c, dir, "h", true), -EINVAL);
	CHECK(strstr(c.err, "bad owner or permissions"));
	f = put("empty", "", OWN_MODE);
	CHECK_EQ(config_read(&c, f, "h", true), 0);
	f = put("unreadable", "", 0);

	if (geteuid())
		CHECK_EQ(config_read(&c, f, "h", false), -EINVAL);

	config_free(&c);
}

/* Keywords for login and the session. */
TEST(session)
{
	char text[2048];
	struct config c;
	int n = 0;

	config_init(&c);
	CHECK_EQ(finish(&c, "h"), 0);
	CHECK_EQ(c.identities.n, 1);
	CHECK(!strcmp(c.identities.item[0],
		      "/home/u/.ssh/id_mldsa44_ed25519"));
	CHECK(!strcmp(c.identity_agent, CONFIG_AGENT_FROM_ENV));
	CHECK_EQ(c.request_tty, CONFIG_TTY_AUTO);
	CHECK_EQ(c.alive_interval, 0);
	CHECK_EQ(c.alive_count_max, CONFIG_ALIVE_COUNT_DEFAULT);
	CHECK_EQ(c.send_env.n, 0);
	CHECK_EQ(c.update_host_keys, 1);
	config_free(&c);

	/* UpdateHostKeys: yes for the user's known_hosts, as OpenSSH. */
	config_init(&c);
	parse(&c, "UserKnownHostsFile ~/.ssh/known_hosts\n", "h", 0, NULL);
	CHECK_EQ(finish(&c, "h"), 0);
	CHECK_EQ(c.update_host_keys, 1);
	config_free(&c);
	config_init(&c);
	parse(&c, "UserKnownHostsFile ~/.ssh/known_hosts ~/kh\n", "h", 0,
	      NULL);
	CHECK_EQ(finish(&c, "h"), 0);
	CHECK_EQ(c.update_host_keys, 0);
	config_free(&c);
	config_init(&c);
	parse(&c, "UserKnownHostsFile ~/kh\nUpdateHostKeys yes\n"
		  "UpdateHostKeys no\n", "h", 0, NULL);
	CHECK_EQ(finish(&c, "h"), 0);
	CHECK_EQ(c.update_host_keys, 1);
	config_free(&c);
	config_init(&c);
	parse(&c, "UpdateHostKeys no\n", "h", 0, NULL);
	CHECK_EQ(finish(&c, "h"), 0);
	CHECK_EQ(c.update_host_keys, 0);
	parse(&c, "UpdateHostKeys ask\n", "h", -EINVAL, "does not ask");
	parse(&c, "UpdateHostKeys maybe\n", "h", -EINVAL, "yes or no");
	config_free(&c);

	/* IdentityFile and SendEnv add up, once each; others: first. */
	config_init(&c);
	option(&c, "IdentityFile ~/a", 0, NULL);
	parse(&c, "IdentityFile /k/b\nIdentityFile ~/a\n"
		  "Host other\nIdentityFile /k/c\nSendEnv OTHER\n"
		  "Host *\nSendEnv LANG LC_*\nSendEnv GIT_PROTOCOL LANG\n"
		  "IdentityAgent ~/agent.sock\nIdentityAgent /x\n"
		  "RequestTTY force\nRequestTTY no\n"
		  "ServerAliveInterval 30\nServerAliveInterval 5\n"
		  "ServerAliveCountMax 0\n", "h", 0, NULL);
	CHECK_EQ(finish(&c, "h"), 0);
	CHECK_EQ(c.identities.n, 2);
	CHECK(!strcmp(c.identities.item[0], "/home/u/a"));
	CHECK(!strcmp(c.identities.item[1], "/k/b"));
	CHECK_EQ(c.send_env.n, 3);
	CHECK(!strcmp(c.send_env.item[0], "LANG"));
	CHECK(!strcmp(c.send_env.item[1], "LC_*"));
	CHECK(!strcmp(c.send_env.item[2], "GIT_PROTOCOL"));
	CHECK(!strcmp(c.identity_agent, "/home/u/agent.sock"));
	CHECK_EQ(c.request_tty, CONFIG_TTY_FORCE);
	CHECK_EQ(c.alive_interval, 30);
	CHECK_EQ(c.alive_count_max, 0);
	config_free(&c);

	config_init(&c);
	parse(&c, "IdentityAgent none\nIdentityAgent /x\nRequestTTY YES\n",
	      "h", 0, NULL);
	CHECK_EQ(finish(&c, "h"), 0);
	CHECK(!c.identity_agent);
	CHECK_EQ(c.request_tty, CONFIG_TTY_YES);
	config_free(&c);

	/* Mistakes. */
	config_init(&c);
	parse(&c, "SendEnv -LANG\n", "h", -EINVAL, "not a variable's name");
	parse(&c, "SendEnv A=B\n", "h", -EINVAL, "not a variable's name");
	parse(&c, "SendEnv\n", "h", -EINVAL, "SendEnv needs a pattern");
	parse(&c, "RequestTTY sometimes\n", "h", -EINVAL, "RequestTTY");
	parse(&c, "ServerAliveInterval -1\n", "h", -EINVAL, NULL);
	parse(&c, "ServerAliveCountMax x\n", "h", -EINVAL, NULL);
	parse(&c, "IdentityFile a b\n", "h", -EINVAL, NULL);
	parse(&c, "IdentityAgent\n", "h", -EINVAL, NULL);
	parse(&c, "IdentityFile ~x/k\n", "h", 0, NULL);
	CHECK_EQ(finish(&c, "h"), -EINVAL);
	config_free(&c);
	config_init(&c);

	for (int i = 0; i <= CONFIG_LIST_MAX; i++)
		n += snprintf(text + n, sizeof(text) - n,
			      "IdentityFile /k/%d\n", i);

	parse(&c, text, "h", -EINVAL, "at most 16 IdentityFile values");
	CHECK_EQ(c.identities.n, CONFIG_LIST_MAX);
	config_free(&c);
}

int main(void)
{
	test_tmpdir(dir, sizeof(dir), "test_config");
	RUN(forms);
	RUN(first_wins);
	RUN(numbers);
	RUN(hosts);
	RUN(errors);
	RUN(limits);
	RUN(quotes);
	RUN(backslash_tab);
	RUN(host_case);
	RUN(names);
	RUN(proxy_url);
	RUN(proxy_command);
	RUN(proxy_jump);
	RUN(host_name);
	RUN(files);
	RUN(defaults);
	RUN(values);
	RUN(first_and_active);
	RUN(many_args);
	RUN(not_options);
	RUN(read);
	RUN(session);

	return test_result();
}

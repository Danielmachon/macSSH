// SPDX-License-Identifier: GPL-3.0-or-later

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <strings.h>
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
#define UNSET		CONFIG_UNSET
#define A16		"aaaaaaaaaaaaaaaa"
/* Seconds for what must not wait at all. */
#define FIFO_WAIT	60

/* The name this machine is to have, or NULL for one that is not told. */
static const char *machine = "box.example.org";

/* In place of libc's. */
int gethostname(char *name, size_t len)
{
	if (!machine || strlen(machine) >= len) {
		errno = ENAMETOOLONG;
		return -1;
	}

	strcpy(name, machine);

	return 0;
}

/* Parse @text for @host, expecting @want; on error, err must have @msg. */
static void parse(struct config *c, const char *text, const char *host,
		  int want, const char *msg)
{
	int err;

	CHECK_EQ(config_target(c, host, NULL, "/home/u", "u"), 0);
	err = config_parse(c, text, strlen(text), "cfg");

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
	int err = config_target(c, host, NULL, "/home/u", "u");

	return err ? err : config_finish(c);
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

/* Sorted, so that keywords are added in their place; and each once. */
TEST(keywords_sorted)
{
	const char *prev = config_keyword(0), *name;

	CHECK(prev);

	for (size_t i = 1; (name = config_keyword(i)); i++) {
		if (strcasecmp(prev, name) >= 0)
			fprintf(stderr, "%s before %s\n", prev, name);

		CHECK(strcasecmp(prev, name) < 0);
		prev = name;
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

	/* As OpenSSH: none leaves it to a later line; 0 is a value. */
	option(&c, "ConnectTimeout none", 0, NULL);
	option(&c, "ConnectTimeout 5", 0, NULL);
	CHECK_EQ(c.connect_timeout, 5);
	config_free(&c);
	config_init(&c);
	option(&c, "ConnectTimeout 0", 0, NULL);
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
		{ "\n# x\nPort 22\nBogus\n", "cfg:4: unknown keyword" },
		{ "Host\n", "cfg:1: Host needs a pattern" },
		{ "User\n", "User needs an argument" },
		{ "HostName \"\"\n", "HostName needs an argument" },
		{ "IgnoreUnknown ''\n", "IgnoreUnknown needs an argument" },
		{ "User ''\n", "User needs an argument" },
		{ "IdentityAgent ''\n", "IdentityAgent needs an argument" },
		{ "IdentityFile \"\"\n", "IdentityFile needs an argument" },
		{ "Port ''\n", "Port needs an argument" },
		{ "RefuseConnection ''\n",
		  "RefuseConnection needs an argument" },
		{ "SendEnv LANG ''\n", "SendEnv needs a pattern" },
		{ "UserKnownHostsFile \"\"\n",
		  "UserKnownHostsFile needs a file" },
		{ "GlobalKnownHostsFile /a ''\n",
		  "GlobalKnownHostsFile needs a file" },
		{ "User a b\n", "User takes one argument" },
		{ "User \"a\n", "unterminated quote" },
		{ "HashKnownHosts maybe\n", "takes yes or no" },
		{ "LogLevel LOUD\n", "LogLevel takes QUIET, FATAL, ERROR" },
		{ "LogLevel LOUD\n", "DEBUG2 or DEBUG3, not LOUD" },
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
		{ "Compression yes\n",
		  "macSSH does not compress: Compression takes no" },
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
	CHECK_EQ(config_parse(&c, nul, sizeof(nul) - 1, "cfg"), -EINVAL);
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
		CHECK_EQ(config_target(&c, bad_hosts[i], NULL, "/h", "u"),
			 -EINVAL);
		CHECK(strstr(c.err, "not a host name"));
		config_free(&c);
		config_init(&c);
		CHECK_EQ(config_target(&c, "h", bad_hosts[i], "/h", "u"),
			 -EINVAL);
		CHECK(strstr(c.err, "not a user name"));
		config_free(&c);
	}

	for (size_t i = 0; i < ARRAY_SIZE(good_hosts); i++) {
		config_init(&c);
		if (config_target(&c, good_hosts[i], good_hosts[i], "/h",
				  "u") || config_finish(&c))
			fprintf(stderr, "%s: %s\n", good_hosts[i], c.err);

		CHECK(!c.err[0]);
		config_free(&c);
	}

	/* A comma is no host name, as in OpenSSH, but may be in a user's. */
	config_init(&c);
	CHECK_EQ(config_target(&c, "a,b", NULL, "/h", "u"), -EINVAL);
	config_free(&c);
	config_init(&c);
	CHECK_EQ(config_target(&c, "h", "a,b", "/h", "u"), 0);
	config_free(&c);

	/* A User from -o is checked; one from a file, or a HostName, not. */
	config_init(&c);
	option(&c, "User '$(id)'", 0, NULL);
	parse(&c, "User file\n", "h", 0, NULL);
	CHECK_EQ(finish(&c, "h"), -EINVAL);
	CHECK(strstr(c.err, "not a user name"));
	config_free(&c);
	config_init(&c);
	parse(&c, "User $(odd)\n", "h", 0, NULL);
	option(&c, "User x", 0, NULL);
	CHECK_EQ(finish(&c, "h"), 0);
	config_free(&c);
	config_init(&c);
	option(&c, "HostName a;id", 0, NULL);
	CHECK_EQ(finish(&c, "h"), 0);
	config_free(&c);

	/* The command line's user is taken over User; a User is not checked. */
	config_init(&c);
	CHECK_EQ(config_target(&c, "h", "given", "/h", "u"), 0);
	CHECK_EQ(config_parse(&c, "User file\n", strlen("User file\n"),
			      "cfg"), 0);
	CHECK_EQ(config_finish(&c), 0);
	CHECK(!strcmp(c.user, "given"));
	config_free(&c);
	config_init(&c);
	parse(&c, "User $(odd)\nProxyCommand x %r\n", "h", 0, NULL);
	CHECK_EQ(finish(&c, "h"), 0);
	CHECK(!strcmp(c.proxy_command, "x $(odd)"));
	config_free(&c);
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
	CHECK(c.proxy_command_set);
	CHECK(!c.proxy_command);
	CHECK_EQ(finish(&c, "h"), 0);
	CHECK(!c.proxy_command);
	config_free(&c);

	config_init(&c);
	parse(&c, "ProxyCommand = NONE\t\nProxyCommand nc\n", "h", 0, NULL);
	CHECK(!c.proxy_command);
	config_free(&c);

	/* As OpenSSH, every blank and = before it is passed over. */
	config_init(&c);
	parse(&c, "ProxyCommand = == a = b\n", "h", 0, NULL);
	CHECK(!strcmp(c.proxy_command, "a = b"));
	parse(&c, "ProxyCommand ==\n", "h", -EINVAL, "needs a command");
	config_free(&c);

	config_init(&c);
	parse(&c, "ProxyCommand = #42 x\n", "h", 0, NULL);
	CHECK(!strcmp(c.proxy_command, "#42 x"));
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

/* What -G prints as it was written; macssh connects with it expanded. */
TEST(as_written)
{
	static const char text[] =
		"HostName real\nUserKnownHostsFile ~/kh\nIdentityAgent ~/a\n"
		"GlobalKnownHostsFile ~/g\nIdentityFile ~/b\n"
		"ProxyCommand nc %h %p 100%%\nRemoteCommand echo %h 100%%\n";
	struct config c;

	for (int written = 0; written < 2; written++) {
		config_init(&c);
		c.as_written = written;
		parse(&c, text, "h", 0, NULL);
		CHECK_EQ(finish(&c, "h"), 0);
		CHECK(!strcmp(c.proxy_command, written ?
			      "nc %h %p 100%%" : "nc real 22 100%"));
		CHECK(!strcmp(c.identities.item[0], written ?
			      "~/b" : "/home/u/b"));
		CHECK(!strcmp(c.global_known_hosts.path[0], written ?
			      "~/g" : "/home/u/g"));
		CHECK(!strcmp(c.user_known_hosts.path[0], "/home/u/kh"));
		CHECK(!strcmp(c.identity_agent, "/home/u/a"));
		CHECK(!strcmp(c.remote_command, "echo real 100%"));
		config_free(&c);
	}
}

TEST(host_name)
{
	static const struct {
		const char *host, *name, *want;
	} cases[] = {
		{ "Example.COM", NULL, "example.com" },
		{ "h", "MiXeD.%h.Example.org", "mixed.h.example.org" },
		{ "Alias", "%h", "alias" },
		{ "FE80::1%ETH0", NULL, "FE80::1%ETH0" },
		{ "Host%X", NULL, "Host%X" },
		{ "h", "FE80::A", "FE80::A" },
		{ "h", "A:B", "A:B" },
		{ "10.0.0.1", NULL, "10.0.0.1" },
		{ "0X7F.1", NULL, "127.0.0.1" },
		{ "010.0.0.1", NULL, "8.0.0.1" },
		{ "FE80::0001", NULL, "fe80::1" },
		{ "h", "0:0:0:0:0:0:0:1", "::1" },
		{ "1.2.3.4.5", NULL, "1.2.3.4.5" },
	};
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

	/* One spelling, as OpenSSH: names in lower case, addresses short. */
	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		char opt[PATH_SIZE];

		config_init(&c);

		if (cases[i].name) {
			snprintf(opt, sizeof(opt), "HostName %s",
				 cases[i].name);
			option(&c, opt, 0, NULL);
		}

		parse(&c, "ProxyCommand nc %h\n", "h", 0, NULL);
		CHECK_EQ(finish(&c, cases[i].host), 0);
		if (strcmp(c.host_name, cases[i].want))
			fprintf(stderr, "%s: %s\n", cases[i].host, c.host_name);

		CHECK(!strcmp(c.host_name, cases[i].want));
		CHECK(!strncmp(c.proxy_command, "nc ", strlen("nc ")) &&
		      !strcmp(c.proxy_command + strlen("nc "), cases[i].want));
		config_free(&c);
	}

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
	CHECK_EQ(c.connect_timeout, CONFIG_UNSET);
	CHECK_EQ(c.strict, CONFIG_STRICT_ASK);
	CHECK_EQ(c.hash_known_hosts, 0);
	CHECK_EQ(c.log_level, CONFIG_LOG_INFO);
	CHECK_EQ(config_log_level(c.log_level), LOG_INFO);
	check_files(&c.user_known_hosts, user, ARRAY_SIZE(user));
	check_files(&c.global_known_hosts, global, ARRAY_SIZE(global));
	config_free(&c);
}

TEST(values)
{
	static const struct {
		const char *opt;
		int strict, hash, level;
	} cases[] = {
		{ "StrictHostKeyChecking ask", CONFIG_STRICT_ASK, UNSET,
		  UNSET },
		{ "StrictHostKeyChecking yes", CONFIG_STRICT_YES, UNSET,
		  UNSET },
		{ "StrictHostKeyChecking True", CONFIG_STRICT_YES, UNSET,
		  UNSET },
		{ "StrictHostKeyChecking accept-new",
		  CONFIG_STRICT_ACCEPT_NEW, UNSET, UNSET },
		{ "HashKnownHosts yes", UNSET, 1, UNSET },
		{ "HashKnownHosts false", UNSET, 0, UNSET },
		{ "HashKnownHosts true", UNSET, 1, UNSET },
		{ "HashKnownHosts NO", UNSET, 0, UNSET },
		{ "LogLevel quiet", UNSET, UNSET, CONFIG_LOG_QUIET },
		{ "LogLevel ERROR", UNSET, UNSET, CONFIG_LOG_ERROR },
		{ "LogLevel INFO", UNSET, UNSET, CONFIG_LOG_INFO },
		{ "LogLevel VERBOSE", UNSET, UNSET, CONFIG_LOG_VERBOSE },
		{ "LogLevel DEBUG", UNSET, UNSET, CONFIG_LOG_DEBUG1 },
		{ "LogLevel DEBUG3", UNSET, UNSET, CONFIG_LOG_DEBUG3 },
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
	CHECK_EQ(c.log_level, CONFIG_LOG_ERROR);
	config_free(&c);
}

/*
 * @keyword with twice the words another line may have, expecting @want:
 * for an error, the last word opens a quote.
 */
static void command_of_words(struct config *c, const char *keyword, int want)
{
	char text[CONFIG_LINE_MAX];

	strcpy(text, keyword);

	for (int i = 0; i < 2 * CONFIG_ARGS_MAX; i++)
		strcat(text, " a");

	if (want)
		strcat(text, " 'b");

	parse(c, text, "h", want, want ? "unterminated quote" : NULL);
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

	/* A command may have any number, but its quotes must end. */
	config_init(&c);
	command_of_words(&c, "ProxyCommand", 0);
	CHECK(!strncmp(c.proxy_command, "a a ", strlen("a a ")));
	CHECK_EQ(strlen(c.proxy_command), 4 * CONFIG_ARGS_MAX - 1);
	config_free(&c);
	config_init(&c);
	command_of_words(&c, "ProxyCommand", -EINVAL);
	config_free(&c);
	config_init(&c);
	command_of_words(&c, "RemoteCommand", 0);
	CHECK_EQ(strlen(c.remote_command), 4 * CONFIG_ARGS_MAX - 1);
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

/* What each LogLevel shows: macSSH has fewer levels than OpenSSH. */
TEST(log_levels)
{
	static const enum log_level want[] = {
		[CONFIG_LOG_QUIET] = LOG_ERR,
		[CONFIG_LOG_FATAL] = LOG_ERR,
		[CONFIG_LOG_ERROR] = LOG_ERR,
		[CONFIG_LOG_INFO] = LOG_INFO,
		[CONFIG_LOG_VERBOSE] = LOG_DEBUG,
		[CONFIG_LOG_DEBUG1] = LOG_DEBUG,
		[CONFIG_LOG_DEBUG2] = LOG_TRACE,
		[CONFIG_LOG_DEBUG3] = LOG_TRACE,
	};

	for (size_t i = 0; i < ARRAY_SIZE(want); i++)
		CHECK_EQ(config_log_level(i), want[i]);
}

/* IgnoreUnknown passes over the unknown keywords it names after it. */
TEST(ignore_unknown)
{
	static const struct {
		const char *text, *msg;
	} bad[] = {
		/* Only what comes after it. */
		{ "UseKeychain yes\nIgnoreUnknown UseKeychain\n",
		  "cfg:1: unknown keyword UseKeychain" },
		/* Never a keyword macSSH has, such as the algorithms. */
		{ "IgnoreUnknown *\nCiphers aes128-ctr\n",
		  "cfg:2: Ciphers: macSSH's algorithms are fixed" },
		{ "IgnoreUnknown *\nPort x\n", "cfg:2: Port must be" },
		{ "IgnoreUnknown *,!Bogus\nBogus 1\n",
		  "cfg:2: unknown keyword Bogus" },
		/* The first one counts, and only where it applies. */
		{ "IgnoreUnknown A\nIgnoreUnknown B\nB 1\n",
		  "cfg:3: unknown keyword B" },
		{ "Host other\nIgnoreUnknown X\nHost *\nX 1\n",
		  "cfg:4: unknown keyword X" },
		{ "IgnoreUnknown\n", "IgnoreUnknown needs an argument" },
	};
	struct config c;

	config_init(&c);
	parse(&c, "IgnoreUnknown UseKeychain,GSSAPI*\n"
		  "UseKeychain yes\ngssapiauthentication no\n"
		  "GSSAPIDelegateCredentials no extra words\n"
		  "Host other\nUseKeychain\nHost *\n"
		  "Port " XSTR(TEST_PORT) "\n", "h", 0, NULL);
	CHECK_EQ(c.port, TEST_PORT);
	CHECK(!strcmp(c.ignore_unknown, "UseKeychain,GSSAPI*"));
	config_free(&c);

	/* From -o, for the files after. */
	config_init(&c);
	option(&c, "IgnoreUnknown=usekeychain", 0, NULL);
	option(&c, "UseKeyChain yes", 0, NULL);
	parse(&c, "USEKEYCHAIN no\n", "h", 0, NULL);
	config_free(&c);

	for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
		config_init(&c);
		parse(&c, bad[i].text, "h", -EINVAL, bad[i].msg);
		config_free(&c);
	}
}

/*
 * The values that OpenSSH's scp and sftp pass to turn off what macSSH
 * does not do yet are taken; any other is refused, saying so.
 */
TEST(off_values)
{
	static const char *const off[] = {
		"ForwardX11 no", "PermitLocalCommand no",
		"ClearAllForwardings yes", "ControlMaster no",
		"ForwardAgent no", "forwardagent=false", "ControlMaster=false",
		"Compression no",
	};
	static const struct {
		const char *opt, *msg;
	} refused[] = {
		{ "ForwardAgent yes",
		  "not in macSSH yet: ForwardAgent takes no" },
		{ "ForwardAgent /tmp/agent", "ForwardAgent takes no, not" },
		{ "ForwardX11 true", "not in macSSH yet: ForwardX11 takes no" },
		{ "PermitLocalCommand yes", "PermitLocalCommand takes no" },
		{ "ControlMaster auto",
		  "macSSH does not share connections yet" },
		{ "ControlMaster yes", "ControlMaster takes no" },
		{ "ControlMaster true", "ControlMaster takes no" },
		{ "ControlMaster ask", "ControlMaster takes no" },
		{ "ControlMaster autoask", "ControlMaster takes no" },
		{ "ClearAllForwardings maybe", "takes yes or no" },
	};
	struct config c;

	config_init(&c);

	for (size_t i = 0; i < ARRAY_SIZE(off); i++)
		option(&c, off[i], 0, NULL);

	CHECK_EQ(finish(&c, "h"), 0);
	CHECK_EQ(c.forward_x11, 0);
	CHECK_EQ(c.permit_local_command, 0);
	CHECK_EQ(c.clear_forwardings, 1);
	CHECK_EQ(c.control_master, 0);
	CHECK_EQ(c.forward_agent, 0);
	config_free(&c);
	config_init(&c);
	CHECK_EQ(finish(&c, "h"), 0);
	CHECK_EQ(c.clear_forwardings, 0);
	CHECK_EQ(c.batch_mode, 0);
	config_free(&c);

	/* As scp -B and sftp -b pass it. */
	config_init(&c);
	option(&c, "Batchmode=yes", 0, NULL);
	option(&c, "batchmode no", 0, NULL);
	CHECK_EQ(c.batch_mode, 1);
	config_free(&c);

	for (size_t i = 0; i < ARRAY_SIZE(refused); i++) {
		config_init(&c);
		option(&c, refused[i].opt, -EINVAL, refused[i].msg);
		config_free(&c);
	}
}

/* Only none as it is turns a command off: this is a command, for a shell. */
TEST(command_none)
{
	static const char *const commands[] = {
		"none # x", "\"none\"", "'none'", "none x", "#none",
	};
	struct config c;
	char text[256];

	for (size_t i = 0; i < ARRAY_SIZE(commands); i++) {
		snprintf(text, sizeof(text), "ProxyCommand %s\n"
			 "RemoteCommand=%s\n", commands[i], commands[i]);
		config_init(&c);
		parse(&c, text, "h", 0, NULL);
		CHECK_EQ(finish(&c, "h"), 0);
		CHECK(c.proxy_command && c.remote_command);

		if (c.proxy_command && c.remote_command) {
			CHECK(!strcmp(c.proxy_command, commands[i]));
			CHECK(!strcmp(c.remote_command, commands[i]));
		}

		config_free(&c);
	}
}

/* RemoteCommand: the rest of the line, expanded; none is none. */
TEST(remote_command)
{
	struct config c;

	config_init(&c);
	parse(&c, "Host other\nRemoteCommand no\nHost *\n"
		  "RemoteCommand = cd '%h' && exec \"$SHELL\" -l "
		  "# %r %p %n %%\nRemoteCommand second\n", "Alias", 0, NULL);
	option(&c, "HostName real", 0, NULL);
	CHECK_EQ(finish(&c, "Alias"), 0);
	CHECK(!strcmp(c.remote_command,
		      "cd 'real' && exec \"$SHELL\" -l # u 22 Alias %"));
	config_free(&c);

	/* none, in any case, from -o first, as scp gives it. */
	config_init(&c);
	option(&c, "RemoteCommand=None", 0, NULL);
	parse(&c, "RemoteCommand ls\n", "h", 0, NULL);
	CHECK_EQ(finish(&c, "h"), 0);
	CHECK(!c.remote_command);
	config_free(&c);

	/* Only as the one word. */
	config_init(&c);
	parse(&c, "RemoteCommand none of it\n", "h", 0, NULL);
	CHECK_EQ(finish(&c, "h"), 0);
	CHECK(!strcmp(c.remote_command, "none of it"));
	config_free(&c);

	config_init(&c);
	parse(&c, "RemoteCommand #42\n", "h", 0, NULL);
	CHECK(!strcmp(c.remote_command, "#42"));
	config_free(&c);

	config_init(&c);
	parse(&c, "RemoteCommand\n", "h", -EINVAL,
	      "RemoteCommand needs a command");
	parse(&c, "RemoteCommand = =\n", "h", -EINVAL,
	      "RemoteCommand needs a command");
	parse(&c, "RemoteCommand echo %H\n", "h", 0, NULL);
	CHECK_EQ(finish(&c, "h"), -EINVAL);
	CHECK(strstr(c.err, "RemoteCommand: unknown token %H"));
	config_free(&c);
}

/*
 * %l, %L and %C: the hashes are sha1sum's, of the name, h, 22, u and nothing,
 * each with a NUL after it.
 */
TEST(machine_name)
{
	const char *usual = machine;
	static const struct {
		const char *name, *want;
	} names[] = {
		{ "box.example.org", "box.example.org box "
		  "96d149b540f11d27be42b9f3e1baebae11bf61fd" },
		/* The longest that Linux allows. */
		{ A16 A16 A16 A16, A16 A16 A16 A16 " " A16 A16 A16 A16 " "
		  "9e958cf852df3287338e73260bcd50f2579f233b" },
	};
	struct config c;

	for (size_t i = 0; i < ARRAY_SIZE(names); i++) {
		machine = names[i].name;
		config_init(&c);
		parse(&c, "RemoteCommand %l %L %C\n", "h", 0, NULL);
		CHECK_EQ(finish(&c, "h"), 0);
		CHECK(!strcmp(c.remote_command, names[i].want));
		config_free(&c);
	}

	machine = NULL;
	config_init(&c);
	CHECK_EQ(finish(&c, "h"), -ENAMETOOLONG);
	config_free(&c);
	machine = usual;
}

/* Hosts and ports that are the same text once joined. */
TEST(connection_name)
{
	static const struct {
		const char *host, *text;
	} at[] = {
		{ "10.0.0.1", "Port 2222\nRemoteCommand %C\n" },
		{ "10.0.0.12", "Port 222\nRemoteCommand %C\n" },
		{ "10.0.0.122", "Port 22\nRemoteCommand %C\n" },
	};
	struct config c[ARRAY_SIZE(at)];

	for (size_t i = 0; i < ARRAY_SIZE(at); i++) {
		config_init(&c[i]);
		parse(&c[i], at[i].text, at[i].host, 0, NULL);
		CHECK_EQ(finish(&c[i], at[i].host), 0);

		for (size_t j = 0; j < i; j++)
			CHECK(strcmp(c[i].remote_command,
				     c[j].remote_command));
	}

	for (size_t i = 0; i < ARRAY_SIZE(at); i++)
		config_free(&c[i]);
}

/* Every token, in every keyword that takes them. */
TEST(tokens)
{
	char want[1024];
	struct config c;

	config_init(&c);
	parse(&c, "HostName Real\nUser %u-%k-%h-%p\nPort 23\n"
		  "RemoteCommand %d %h %i %j %k %L %l %n %p %r %u %%u\n"
		  "ProxyCommand nc %k %h %n %p %r %%\n"
		  "IdentityFile ~/%r@%h\nIdentityAgent %d/%n.sock\n"
		  "UserKnownHostsFile ~/%k /%p\n"
		  "GlobalKnownHostsFile ~/%h /%%\n", "Alias", 0, NULL);
	CHECK_EQ(finish(&c, "Alias"), 0);
	CHECK(!strcmp(c.user, "u-Alias-real-23"));
	snprintf(want, sizeof(want), "/home/u real %lu  Alias box "
		 "box.example.org Alias 23 u-Alias-real-23 u %%u",
		 (unsigned long)getuid());
	CHECK(!strcmp(c.remote_command, want));
	CHECK(!strcmp(c.proxy_command,
		      "nc Alias real Alias 23 u-Alias-real-23 %"));
	CHECK(!strcmp(c.identities.item[0], "/home/u/u-Alias-real-23@real"));
	CHECK(!strcmp(c.identity_agent, "/home/u/Alias.sock"));
	CHECK(!strcmp(c.user_known_hosts.path[0], "/home/u/Alias"));
	CHECK(!strcmp(c.user_known_hosts.path[1], "/23"));

	/* Only its ~, as OpenSSH 10.7p2. */
	CHECK(!strcmp(c.global_known_hosts.path[0], "/home/u/%h"));
	CHECK(!strcmp(c.global_known_hosts.path[1], "/%%"));
	config_free(&c);

	/* An agent of none may come from a token as well. */
	config_init(&c);
	parse(&c, "IdentityAgent %n\n", "none", 0, NULL);
	CHECK_EQ(finish(&c, "none"), 0);
	CHECK(!c.identity_agent);
	config_free(&c);

	/* The user of the command line is no pattern. */
	config_init(&c);
	CHECK_EQ(config_target(&c, "h", "a%u", "/home/u", "u"), 0);
	CHECK_EQ(config_finish(&c), 0);
	CHECK(!strcmp(c.user, "a%u"));
	config_free(&c);

	/* One that tokens made is checked as that of the command line. */
	config_init(&c);
	parse(&c, "User a;%u\n", "h", 0, NULL);
	CHECK_EQ(finish(&c, "h"), -EINVAL);
	CHECK(strstr(c.err, "a;u: not a user name"));
	config_free(&c);
}

/* Each keyword takes its own tokens, and no others. */
TEST(token_sets)
{
	char line[64], want[64];
	static const struct {
		const char *keyword, *takes;
	} sets[] = {
		{ "HostName", "h" },
		{ "User", "dhijkLlnpu" },
		{ "ProxyCommand", "hknpr" },
		{ "RemoteCommand", "CdhijkLlnpru" },
		{ "IdentityFile", "CdhijkLlnpru" },
		{ "IdentityAgent", "CdhijkLlnpru" },
		{ "UserKnownHostsFile", "CdhijkLlnpru" },
	};
	struct config c;

	for (size_t i = 0; i < ARRAY_SIZE(sets); i++) {
		for (int k = ' ' + 1; isprint(k); k++) {
			bool takes = k == '%' || strchr(sets[i].takes, k);

			snprintf(line, sizeof(line), "%s x%%%c\n",
				 sets[i].keyword, k);
			config_init(&c);

			/* Some are not for the line itself, as a quote. */
			if (config_parse(&c, line, strlen(line), "f")) {
				CHECK(!isalnum(k));
				config_free(&c);
				continue;
			}

			CHECK_EQ(finish(&c, "h"), takes ? 0 : -EINVAL);
			snprintf(want, sizeof(want), "%s: unknown token %%%c",
				 sets[i].keyword, k);

			if (!takes && !strstr(c.err, want))
				fprintf(stderr, "%s%s\n", line, c.err);

			CHECK(takes || strstr(c.err, want));
			config_free(&c);
		}

		/* One without its letter. */
		snprintf(line, sizeof(line), "%s=x%%", sets[i].keyword);
		config_init(&c);
		CHECK_EQ(config_option(&c, line), 0);
		CHECK_EQ(finish(&c, "h"), -EINVAL);
		config_free(&c);
	}
}

/* What is put in is not expanded again: neither the home nor a user. */
TEST(expanded_once)
{
	struct config c;

	config_init(&c);
	parse(&c, "IdentityFile ~/%r\nIdentityFile %r/k\nIdentityAgent ~/s\n"
		  "UserKnownHostsFile ~ %d\nGlobalKnownHostsFile ~/%h\n",
	      "h", 0, NULL);
	CHECK_EQ(config_target(&c, "h", "~", "/h%2F%h", "u"), 0);
	CHECK_EQ(config_finish(&c), 0);
	CHECK(!strcmp(c.identities.item[0], "/h%2F%h/~"));
	CHECK(!strcmp(c.identities.item[1], "~/k"));
	CHECK(!strcmp(c.identity_agent, "/h%2F%h/s"));
	CHECK(!strcmp(c.user_known_hosts.path[0], "/h%2F%h"));
	CHECK(!strcmp(c.user_known_hosts.path[1], "/h%2F%h"));
	CHECK(!strcmp(c.global_known_hosts.path[0], "/h%2F%h/%h"));
	config_free(&c);
}

/* ${VARIABLE}: not in commands, where the shell has its own. */
TEST(variables)
{
	static const struct {
		const char *line, *want;
	} bad[] = {
		{ "User ${MACSSH_NONE}", "User: the variable MACSSH_NONE" },
		{ "User ${", "User: ${ is not ${VARIABLE}" },
		{ "IdentityAgent /${}", "IdentityAgent: ${} is not ${VAR" },
		{ "IdentityFile ~/${MACSSH_A", "IdentityFile: ${MACSSH_A is" },
		{ "IdentityFile /${MACSSH_A}%", "IdentityFile: unknown" },
		{ "User ${MACSSH_A}\\", "not a user name" },
		{ "IdentityAgent $", "IdentityAgent: $ names no variable" },
		{ "IdentityAgent $A-B", "IdentityAgent: $A-B names no" },
	};
	struct config c;

	CHECK_EQ(setenv("MACSSH_A", "a%h${B}", 1), 0);
	CHECK_EQ(setenv("MACSSH_EMPTY", "", 1), 0);
	unsetenv("MACSSH_NONE");

	/* What it holds is not expanded again. */
	config_init(&c);
	parse(&c, "IdentityFile ~/${MACSSH_A}/%u$x$\n"
		  "IdentityAgent /${MACSSH_EMPTY}.sock\n"
		  "UserKnownHostsFile /${MACSSH_A}${MACSSH_A}\n"
		  "RemoteCommand echo ${HOME}\nProxyCommand nc ${HOME}\n"
		  "HostName ${home}\n", "h", 0, NULL);
	CHECK_EQ(finish(&c, "h"), 0);
	CHECK(!strcmp(c.identities.item[0], "/home/u/a%h${B}/u$x$"));
	CHECK(!strcmp(c.identity_agent, "/.sock"));
	CHECK(!strcmp(c.user_known_hosts.path[0], "/a%h${B}a%h${B}"));
	CHECK(!strcmp(c.remote_command, "echo ${HOME}"));
	CHECK(!strcmp(c.proxy_command, "nc ${HOME}"));
	CHECK(!strcmp(c.host_name, "${home}"));
	config_free(&c);

	/* Nor is the home directory. */
	config_init(&c);
	parse(&c, "IdentityFile ~/k\n", "h", 0, NULL);
	CHECK_EQ(config_target(&c, "h", NULL, "/h${MACSSH_A}", "u"), 0);
	CHECK_EQ(config_finish(&c), 0);
	CHECK(!strcmp(c.identities.item[0], "/h${MACSSH_A}/k"));
	config_free(&c);

	/* A User of -o does not take them. */
	config_init(&c);
	CHECK_EQ(config_option(&c, "User=${MACSSH_EMPTY}u"), 0);
	CHECK_EQ(finish(&c, "h"), -EINVAL);
	CHECK(strstr(c.err, "${MACSSH_EMPTY}u: not a user name"));
	config_free(&c);

	for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
		config_init(&c);
		parse(&c, bad[i].line, "h", 0, NULL);
		CHECK_EQ(finish(&c, "h"), -EINVAL);

		if (!strstr(c.err, bad[i].want))
			fprintf(stderr, "%s: %s\n", bad[i].line, c.err);

		CHECK(strstr(c.err, bad[i].want));
		config_free(&c);
	}

	unsetenv("MACSSH_A");
	unsetenv("MACSSH_EMPTY");
}

/* $NAME, the older form for an agent's socket, and a ${NAME} of none. */
TEST(agent_variable)
{
	static const struct {
		const char *line, *value, *want;
		bool as_written;
	} agents[] = {
		{ "IdentityAgent $MACSSH_A", "/a%h${B}", "/a%h${B}", false },
		{ "IdentityAgent $MACSSH_A", "/a", "$MACSSH_A", true },
		{ "IdentityAgent $MACSSH_A", NULL, NULL, false },
		{ "IdentityAgent $MACSSH_A", NULL, "$MACSSH_A", true },
		{ "IdentityAgent ${MACSSH_A}", "none", NULL, false },
		{ "IdentityAgent ${MACSSH_A}", "none", NULL, true },
	};
	struct config c;

	for (size_t i = 0; i < ARRAY_SIZE(agents); i++) {
		const char *want = agents[i].want;

		unsetenv("MACSSH_A");

		if (agents[i].value)
			CHECK_EQ(setenv("MACSSH_A", agents[i].value, 1), 0);

		config_init(&c);
		parse(&c, agents[i].line, "h", 0, NULL);
		c.as_written = agents[i].as_written;
		CHECK_EQ(finish(&c, "h"), 0);
		CHECK_EQ(!c.identity_agent, !want);
		CHECK(!want || !strcmp(c.identity_agent, want));
		config_free(&c);
	}

	unsetenv("MACSSH_A");
}

/*
 * What OpenSSH has and macSSH not yet, where passing over a line would
 * change which lines apply, where macssh connects or which host keys it
 * refuses, is refused even under IgnoreUnknown; RefuseConnection refuses
 * where it applies.
 */
TEST(not_yet)
{
	static const struct {
		const char *text, *msg;
	} bad[] = {
		{ "IgnoreUnknown *\nProxyJump j\n",
		  "cfg:2: ProxyJump: not in macSSH yet" },
		{ "IgnoreUnknown *\nCanonicalDomains example.org\n",
		  "cfg:2: CanonicalDomains: not in macSSH yet" },
		{ "IgnoreUnknown *\nCanonicalizeHostname yes\n",
		  "cfg:2: CanonicalizeHostname: not in macSSH yet" },
		{ "IgnoreUnknown *\nRevokedHostKeys /keys/revoked\n",
		  "cfg:2: RevokedHostKeys: not in macSSH yet" },
		{ "Host h\nRefuseConnection \"use the VPN\"\n",
		  "cfg:2: RefuseConnection: use the VPN" },
		{ "Host other\nRefuseConnection\n",
		  "RefuseConnection needs an argument" },
	};
	struct config c;

	for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
		config_init(&c);
		parse(&c, bad[i].text, "h", -EINVAL, bad[i].msg);
		config_free(&c);
	}

	/* Only where it applies, as OpenSSH. */
	config_init(&c);
	parse(&c, "Host other\nRefuseConnection no\nHost *\nPort 2\n", "h", 0,
	      NULL);
	CHECK_EQ(c.port, 2);
	config_free(&c);
	config_init(&c);
	option(&c, "RefuseConnection=down for now", -EINVAL,
	       "RefuseConnection takes one argument");
	option(&c, "RefuseConnection='down for now'", -EINVAL,
	       "RefuseConnection: down for now");
	config_free(&c);
}

/* -G's lines, in OpenSSH's order and words, for a finished config. */
TEST(dump)
{
	static const char want[] =
		"host h\n"
		"user someone\n"
		"hostname real\n"
		"port 2222\n"
		"batchmode no\n"
		"compression no\n"
		"controlmaster false\n"
		"clearallforwardings no\n"
		"fingerprinthash SHA256\n"
		"forwardx11 no\n"
		"hashknownhosts yes\n"
		"permitlocalcommand no\n"
		"requesttty false\n"
		"stricthostkeychecking true\n"
		"updatehostkeys false\n"
		"serveralivecountmax 5\n"
		"serveraliveinterval 30\n"
		"ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com\n"
		"hostkeyalgorithms ssh-mldsa44-ed25519\n"
		"identityagent none\n"
		"kexalgorithms mlkem768x25519-sha256\n"
		"remotecommand echo someone\n"
		"loglevel DEBUG3\n"
		"pubkeyacceptedalgorithms ssh-mldsa44-ed25519\n"
		"identityfile /k/a\n"
		"identityfile /home/u/b\n"
		"globalknownhostsfile none\n"
		"userknownhostsfile /kh/1 /kh/2\n"
		"sendenv LANG\n"
		"sendenv LC_*\n"
		"forwardagent no\n"
		"connecttimeout 10\n"
		"proxycommand nc real 2222\n";
	struct config c;
	char out[2048];
	size_t n;
	FILE *f;

	config_init(&c);
	parse(&c, "HostName real\nPort 2222\nUser someone\n"
		  "HashKnownHosts yes\nRequestTTY no\n"
		  "StrictHostKeyChecking yes\nUpdateHostKeys no\n"
		  "ServerAliveCountMax 5\nServerAliveInterval 30\n"
		  "IdentityAgent none\nLogLevel DEBUG3\n"
		  "IdentityFile /k/a\nIdentityFile ~/b\n"
		  "GlobalKnownHostsFile none\nUserKnownHostsFile /kh/1 /kh/2\n"
		  "SendEnv LANG LC_*\nConnectTimeout 10\n"
		  "ProxyCommand nc %h %p\nRemoteCommand echo %r\n", "h", 0,
		  NULL);
	CHECK_EQ(finish(&c, "h"), 0);
	f = tmpfile();
	CHECK(f);

	if (!f)
		return;

	CHECK_EQ(config_dump(&c, f), 0);
	rewind(f);
	n = fread(out, 1, sizeof(out) - 1, f);
	out[n] = '\0';
	fclose(f);

	if (strcmp(out, want))
		fprintf(stderr, "-G printed:\n%s", out);

	CHECK(!strcmp(out, want));

	/* A stream that cannot be written. */
	f = fopen("/dev/full", "w");
	CHECK(f);

	if (f) {
		CHECK_EQ(config_dump(&c, f), -EIO);
		fclose(f);
	}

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
	CHECK_EQ(config_target(&c, "h", NULL, "/home/u", "u"), 0);
	CHECK_EQ(config_read(&c, "/nonexistent/config", false), 0);
	CHECK_EQ(config_read(&c, "/dev/null", true), 0);
	CHECK_EQ(config_read(&c, "/nonexistent/config", true), -EINVAL);
	CHECK(strstr(c.err, "/nonexistent/config: cannot open"));

	f = put("good", "Host h\nPort " XSTR(TEST_PORT) "\n", SHARED_MODE);
	CHECK_EQ(config_read(&c, f, true), 0);
	CHECK_EQ(c.port, TEST_PORT);
	f = put("bad", "Port 22\nBogus\n", OWN_MODE);
	CHECK_EQ(config_read(&c, f, true), -EINVAL);
	CHECK(strstr(c.err, "/bad:2: unknown keyword Bogus"));

	f = put("group", "Port 22\n", GROUP_WRITE);
	CHECK_EQ(config_read(&c, f, true), -EINVAL);
	CHECK(strstr(c.err, "bad owner or permissions"));
	f = put("world", "Port 22\n", WORLD_WRITE);
	CHECK_EQ(config_read(&c, f, true), -EINVAL);
	CHECK(strstr(c.err, "bad owner or permissions"));
	CHECK_EQ(chmod(dir, DIR_MODE), 0);
	CHECK_EQ(config_read(&c, dir, true), -EINVAL);
	CHECK(strstr(c.err, "bad owner or permissions"));
	f = put("empty", "", OWN_MODE);
	CHECK_EQ(config_read(&c, f, true), 0);
	f = put("unreadable", "", 0);

	if (geteuid())
		CHECK_EQ(config_read(&c, f, false), -EINVAL);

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

/* The Port and the error of @text, a file in our directory, for host h. */
static int include(struct config *c, const char *text)
{
	const char *f = put("config", text, SHARED_MODE);

	config_init(c);
	CHECK_EQ(config_target(c, "h", NULL, dir, "u"), 0);

	return config_read(c, f, true);
}

/* The descriptor after the next one, which the file itself has. */
static int second_fd(void)
{
	int fd = open("/dev/null", O_RDONLY), next = dup(fd);

	CHECK(fd >= 0 && next >= 0);
	close(fd);
	close(next);

	return next;
}

TEST(include)
{
	char text[PATH_SIZE + 128], path[PATH_SIZE], odd[PATH_SIZE];
	static const struct {
		const char *text, *err;
	} bad[] = {
		{ "Include\n", "config:1: Include needs a file" },
		{ "Include a ''\n", "config:1: Include: an empty name" },
		{ "\nInclude %x\n", "config:2: Include: unknown token %x" },
		{ "Include ${NO_SUCH}\n", "config:1: Include: the variable" },
		{ "Include ~other/x\n", "config:1: ~other/x: ~user is not" },
		{ "Include inc.d/bad\n", "/inc.d/bad:2: unknown keyword Foo" },
		{ "Host x\nInclude inc.d/bad\n", "/inc.d/bad:2: unknown" },
		{ "Host x\nInclude %x\n", "config:2: Include: unknown" },
		{ "Include open\n", "/open: bad owner or permissions" },
		{ "Include fifo\n", "/fifo: bad owner or permissions" },
		{ "Include shut/*\n", "config:1: Include: " },
		{ "Include shut/*\n", "/shut/*: cannot list a directory" },
		{ "Host x\nInclude shut/*\n", "/shut/*: cannot list" },
		{ "Host x\nInclude ~other/%x\n", "unknown token %x" },
		{ "Include config\n", "/config:1: Include: more than 16" },
	};
	struct config c;
	int fd, cwd;

	snprintf(path, sizeof(path), "%s/inc.d", dir);
	CHECK_EQ(mkdir(path, 0700), 0);
	snprintf(path, sizeof(path), "%s/inc.d/sub", dir);
	CHECK_EQ(mkdir(path, 0700), 0);
	snprintf(path, sizeof(path), "%s/fifo", dir);
	CHECK_EQ(mkfifo(path, 0600), 0);
	put("inc.d/1", "User one\nInclude inc.d/deeper\nHost none\n", 0600);
	put("inc.d/2", "User two\nPort 2\nHost none\n", 0600);
	put("inc.d/deeper", "ConnectTimeout 3\n", 0600);
	put("inc.d/bad", "\nFoo\n", 0600);
	put("inc.d/hosts", "Host h\nPort 7\nHost *\nUser all\n", 0600);
	put("inc.d/h-22", "Port 5\n", 0600);
	put("inc.d/real-9-me", "ConnectTimeout 9\n", 0600);
	put("open", "Port 5\n", 0622);
	put("u", "Port 21\n", 0600);

	/* Not by its mode, which does not count for root. */
	snprintf(path, sizeof(path), "%s/shut", dir);
	CHECK_EQ(symlink("shut", path), 0);

	/*
	 * In order, the first value counting; a name from the directory of
	 * the first file wherever it is; a Host only counts in its file.
	 */
	CHECK_EQ(include(&c, "Include inc.d/[0-9]\nPort 3\n"
			     "ServerAliveCountMax 4\n"), 0);
	CHECK(!strcmp(c.user, "one"));
	CHECK_EQ(c.port, 2);
	CHECK_EQ(c.connect_timeout, 3);
	CHECK_EQ(c.alive_count_max, 4);
	config_free(&c);
	CHECK_EQ(include(&c, "Include inc.d/2 inc.d/1\n"), 0);
	CHECK(!strcmp(c.user, "two"));
	config_free(&c);

	/* In a block that does not apply, no Host of the file does either. */
	CHECK_EQ(include(&c, "Host x\nInclude inc.d/hosts\nPort 8\n"
			     "Host h\nInclude inc.d/hosts\n"), 0);
	CHECK_EQ(c.port, 7);
	config_free(&c);
	CHECK_EQ(include(&c, "Host x\nInclude inc.d/hosts inc.d/2\n"), 0);
	CHECK(!c.port && !c.user);
	config_free(&c);

	/* None, a file in place of a directory, or a directory: no error. */
	CHECK_EQ(include(&c, "Include none none/* u/* inc.d/s*b\nPort 8\n"), 0);
	CHECK_EQ(c.port, 8);
	config_free(&c);

	/* It leaves no descriptor behind. */
	fd = second_fd();
	CHECK_EQ(include(&c, "Include inc.d/sub\n"), 0);
	config_free(&c);
	CHECK_EQ(second_fd(), fd);

	/* Nor is a link to a file that is gone. */
	snprintf(path, sizeof(path), "%s/inc.d/link1", dir);
	CHECK_EQ(symlink("gone", path), 0);
	put("inc.d/link2", "Port 3\n", 0600);
	CHECK_EQ(include(&c, "Include inc.d/link*\n"), 0);
	CHECK_EQ(c.port, 3);
	config_free(&c);

	/* Nor is what is not taken or not set, where it is not needed. */
	CHECK_EQ(include(&c, "Host x\nInclude ${NO_SUCH}/a ~root/a inc.d/2\n"
			     "Host h\nPort 8\n"), 0);
	CHECK_EQ(c.port, 8);
	CHECK(!c.user && !c.err[0]);
	config_free(&c);

	/* What is known so far, for the tokens. */
	CHECK_EQ(include(&c, "Include ~/inc.d/%h-%p\n"), 0);
	CHECK_EQ(c.port, 5);
	config_free(&c);
	CHECK_EQ(include(&c, "Include %r\n"), 0);
	CHECK_EQ(c.port, 21);
	config_free(&c);
	CHECK_EQ(setenv("SUB", "~/inc.d", 1), 0);
	CHECK_EQ(include(&c, "HostName real\nPort 9\nUser me\n"
			     "Include \"${SUB}/%k-%p-%r\"\n"), 0);
	CHECK_EQ(c.connect_timeout, 9);
	config_free(&c);

	/* The file itself named without its directory, the one we are in. */
	cwd = open(".", O_RDONLY | O_DIRECTORY);
	CHECK(cwd >= 0 && !chdir(dir));
	put("here", "Include inc.d/2\n", 0600);
	config_init(&c);
	CHECK_EQ(config_target(&c, "h", NULL, dir, "u"), 0);
	CHECK_EQ(config_read(&c, "here", true), 0);
	CHECK_EQ(c.port, 2);
	config_free(&c);
	CHECK_EQ(fchdir(cwd), 0);
	close(cwd);

	/* An absolute name, and a directory that looks like a pattern. */
	snprintf(text, sizeof(text), "Include %s/inc.d/2\n", dir);
	CHECK_EQ(include(&c, text), 0);
	CHECK_EQ(c.port, 2);
	config_free(&c);
	snprintf(odd, sizeof(odd), "%s/[a]*\\", dir);
	CHECK_EQ(mkdir(odd, 0700), 0);
	put("[a]*\\/x", "Port 6\n", 0600);
	snprintf(path, sizeof(path), "%s",
		 put("[a]*\\/config", "Include x\nInclude ~/y\n", 0600));
	put("[a]*\\/y", "User y\n", 0600);

	/* One that such a pattern would find as well. */
	snprintf(text, sizeof(text), "%s/[a]b\\", dir);
	CHECK_EQ(mkdir(text, 0700), 0);
	put("[a]b\\/x", "ConnectTimeout 4\n", 0600);
	config_init(&c);
	CHECK_EQ(config_target(&c, "h", NULL, odd, "u"), 0);
	CHECK_EQ(config_read(&c, path, true), 0);
	CHECK_EQ(c.port, 6);
	CHECK(c.user && !strcmp(c.user, "y"));
	CHECK_EQ(c.connect_timeout, CONFIG_UNSET);
	config_free(&c);

	/* A FIFO that it waits for would never end. */
	alarm(FIFO_WAIT);

	for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
		CHECK_EQ(include(&c, bad[i].text), -EINVAL);
		if (!strstr(c.err, bad[i].err))
			fprintf(stderr, "%s: %s\n", bad[i].text, c.err);

		CHECK(strstr(c.err, bad[i].err));
		config_free(&c);
	}

	alarm(0);

	/* The machine's: names from its directory, and none in a home. */
	config_init(&c);
	CHECK_EQ(config_target(&c, "h", NULL, odd, "u"), 0);
	snprintf(path, sizeof(path), "%s/nonexistent", dir);
	CHECK_EQ(config_read_system(&c, path), 0);
	snprintf(path, sizeof(path), "%s",
		 put("system", "Include inc.d/2 inc.d/home\n", 0600));
	put("inc.d/home", "Include ~/y\n", 0600);
	CHECK_EQ(config_read_system(&c, path), -EINVAL);
	CHECK_EQ(c.port, 2);
	CHECK(strstr(c.err, "/inc.d/home:1: Include: in the file for every "
			    "user a name cannot begin with ~"));
	config_free(&c);

	/* But by a token, for the home directory of each user. */
	config_init(&c);
	CHECK_EQ(config_target(&c, "h", NULL, dir, "u"), 0);
	put("system", "Include %d/inc.d/2\n", 0600);
	CHECK_EQ(config_read_system(&c, path), 0);
	CHECK_EQ(c.port, 2);
	config_free(&c);

	/* 16 deep, as OpenSSH; and not from -o. */
	for (int i = 0; i <= CONFIG_DEPTH_MAX; i++) {
		char name[16];

		snprintf(name, sizeof(name), "deep%d", i);
		snprintf(text, sizeof(text), "Include deep%d\nPort %d\n",
			 i + 1, i + 1);
		put(name, text, 0600);
	}

	CHECK_EQ(include(&c, "Include deep1\n"), 0);
	CHECK_EQ(c.port, CONFIG_DEPTH_MAX + 1);
	config_free(&c);
	CHECK_EQ(include(&c, "Include deep0\n"), -EINVAL);
	CHECK(strstr(c.err, "/deep15:1: Include: more than 16 deep"));
	config_free(&c);
	config_init(&c);
	option(&c, "Include x", -EINVAL, "Include is not an option");
	config_free(&c);
}

int main(void)
{
	test_tmpdir(dir, sizeof(dir), "test_config");
	RUN(keywords_sorted);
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
	RUN(proxy_command);
	RUN(as_written);
	RUN(host_name);
	RUN(files);
	RUN(defaults);
	RUN(values);
	RUN(first_and_active);
	RUN(many_args);
	RUN(not_options);
	RUN(read);
	RUN(include);
	RUN(session);
	RUN(dump);
	RUN(log_levels);
	RUN(ignore_unknown);
	RUN(not_yet);
	RUN(off_values);
	RUN(command_none);
	RUN(remote_command);
	RUN(machine_name);
	RUN(connection_name);
	RUN(tokens);
	RUN(token_sets);
	RUN(expanded_once);
	RUN(variables);
	RUN(agent_variable);

	return test_result();
}

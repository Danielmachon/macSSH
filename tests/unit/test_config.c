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
		{ "\n# x\nPort 22\nBogus\n", "cfg:4: unknown keyword" },
		{ "Host\n", "cfg:1: Host needs a pattern" },
		{ "User\n", "User needs an argument" },
		{ "User ''\n", "User needs an argument" },
		{ "HostName \"\"\n", "HostName needs an argument" },
		{ "Port ''\n", "Port needs an argument" },
		{ "IdentityAgent ''\n", "IdentityAgent needs an argument" },
		{ "IdentityFile \"\"\n", "IdentityFile needs an argument" },
		{ "SendEnv LANG ''\n", "SendEnv needs a pattern" },
		{ "UserKnownHostsFile \"\"\n",
		  "UserKnownHostsFile needs a file" },
		{ "UserKnownHostsFile '' /a\n",
		  "UserKnownHostsFile needs a file" },
		{ "GlobalKnownHostsFile /a ''\n",
		  "GlobalKnownHostsFile needs a file" },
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
		{ "Host nothing\nUserKnownHostsFile ''\n",
		  "cfg:2: UserKnownHostsFile needs a file" },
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

	/* One spelling: names in lower case, addresses short. */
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
	RUN(proxy_command);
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
